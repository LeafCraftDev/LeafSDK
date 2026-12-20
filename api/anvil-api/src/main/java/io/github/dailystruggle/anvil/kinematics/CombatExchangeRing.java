package io.github.dailystruggle.anvil.kinematics;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Bounded power-of-two off-heap ring storing {@link CombatExchange80B} records
 * ({@code [64, 2048]} slots, default {@code 256} = {@code 20 KiB}) backed by
 * {@link KinematicSlabPool} with per-slot monotonic seqlocks ({@code goldleaf-ADR-056}
 * {@code KTELEM-03}).
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-002
 * @trace S-004
 * @trace S-005
 */
public final class CombatExchangeRing implements AutoCloseable {

  public static final int MIN_SLOTS = 64;
  public static final int MAX_SLOTS = 2048;
  public static final int DEFAULT_SLOTS = 256;

  private static final VarHandle SEQLOCK_VH = MethodHandles.arrayElementVarHandle(long[].class);
  private static final VarHandle WRITE_SEQ_VH;

  static {
    try {
      WRITE_SEQ_VH =
          MethodHandles.lookup().findVarHandle(CombatExchangeRing.class, "writeSeq", long.class);
    } catch (ReflectiveOperationException e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  private final int capacity;
  private final int mask;
  private final KinematicSlabPool.SlabLease lease;
  private final ByteBuffer buffer;
  private final long[] slotSeqlocks;
  private final AtomicBoolean closed = new AtomicBoolean();
  private long writeSeq;

  public CombatExchangeRing(KinematicSlabPool pool, int slots) {
    Objects.requireNonNull(pool, "pool");
    if (slots < MIN_SLOTS || slots > MAX_SLOTS || Integer.bitCount(slots) != 1) {
      throw new IllegalArgumentException(
          "combat-ring-slots must be a power of two in ["
              + MIN_SLOTS
              + ", "
              + MAX_SLOTS
              + "], got "
              + slots);
    }
    KinematicSlabPool.SlabLease acquired = pool.acquire(slots * CombatExchange80B.BYTES);
    if (acquired == null) {
      throw new IllegalStateException(
          "KinematicSlabPool exhausted while allocating CombatExchangeRing (" + slots + " slots)");
    }
    this.capacity = slots;
    this.mask = slots - 1;
    this.lease = acquired;
    this.buffer = acquired.buffer();
    this.slotSeqlocks = new long[slots];
  }

  public int capacity() {
    return capacity;
  }

  public long writeSequence() {
    return (long) WRITE_SEQ_VH.getAcquire(this);
  }

  public long minAvailableSequence() {
    return Math.max(0L, writeSequence() - capacity);
  }

  public long append(
      long attackNanoTime,
      long serverTick,
      int attackerSlotId,
      int victimSlotId,
      int attackerEyeQx,
      int attackerEyeQy,
      int attackerEyeQz,
      long regionMutationSeqLow40,
      float attackerYaw,
      float attackerPitch,
      int rewoundCenterDxQ12,
      int rewoundCenterDyQ12,
      int rewoundCenterDzQ12,
      int rewoundHalfWidthQ12,
      int rewoundHeightQ12,
      int attackCooldownScaled,
      int rayEntryDistQ12,
      int angularMissMilliDeg,
      int rewindAppliedMicros,
      int combatFlags,
      int kbTransactionSeq,
      short kbVx,
      short kbVy,
      short kbVz,
      int rangedProjectileKind) {
    if (closed.get()) {
      throw new IllegalStateException("CombatExchangeRing is closed");
    }
    long seq = this.writeSeq;
    int idx = (int) (seq & mask);
    int offset = idx * CombatExchange80B.BYTES;

    SEQLOCK_VH.setRelease(slotSeqlocks, idx, (seq << 1) | 1L);
    VarHandle.storeStoreFence();

    CombatExchange80B.writeTo(
        buffer,
        offset,
        attackNanoTime,
        serverTick,
        attackerSlotId,
        victimSlotId,
        attackerEyeQx,
        attackerEyeQy,
        attackerEyeQz,
        regionMutationSeqLow40,
        attackerYaw,
        attackerPitch,
        rewoundCenterDxQ12,
        rewoundCenterDyQ12,
        rewoundCenterDzQ12,
        rewoundHalfWidthQ12,
        rewoundHeightQ12,
        attackCooldownScaled,
        rayEntryDistQ12,
        angularMissMilliDeg,
        rewindAppliedMicros,
        combatFlags,
        kbTransactionSeq,
        kbVx,
        kbVy,
        kbVz,
        rangedProjectileKind);

    SEQLOCK_VH.setRelease(slotSeqlocks, idx, (seq + 1L) << 1);
    WRITE_SEQ_VH.setRelease(this, seq + 1L);
    return seq;
  }

  /**
   * @return {@code 1} on consistent read, {@code 0} if unpublished, {@code -1} if overwritten
   */
  public int tryReadSequence(long seq, CombatExchangeCursor out) {
    if (closed.get() || seq < 0L) {
      return 0;
    }
    int idx = (int) (seq & mask);
    long expectedEven = (seq + 1L) << 1;
    long v1 = (long) SEQLOCK_VH.getAcquire(slotSeqlocks, idx);
    if (v1 < expectedEven) {
      return 0;
    }
    if (v1 > expectedEven) {
      return -1;
    }
    CombatExchange80B.readInto(buffer, idx * CombatExchange80B.BYTES, seq, out);
    VarHandle.loadLoadFence();
    long v2 = (long) SEQLOCK_VH.getAcquire(slotSeqlocks, idx);
    return v2 == expectedEven ? 1 : -1;
  }

  public boolean readLatest(CombatExchangeCursor out) {
    if (closed.get()) {
      return false;
    }
    for (int attempt = 0; attempt < 4; attempt++) {
      long w = writeSequence();
      if (w == 0L) {
        return false;
      }
      if (tryReadSequence(w - 1L, out) == 1) {
        return true;
      }
    }
    return false;
  }

  public boolean isClosed() {
    return closed.get();
  }

  @Override
  public void close() {
    if (closed.compareAndSet(false, true)) {
      lease.close();
    }
  }
}
