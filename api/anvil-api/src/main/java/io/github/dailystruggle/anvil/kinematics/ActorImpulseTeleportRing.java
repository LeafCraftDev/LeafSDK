package io.github.dailystruggle.anvil.kinematics;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Bounded power-of-two per-actor off-heap ring storing {@link ImpulseTeleport40B} records
 * ({@code [32, 512]} slots, default {@code 64} = {@code 2.5 KiB}, {@code goldleaf-ADR-056}
 * {@code KTELEM-03}).
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-002
 * @trace S-004
 * @trace S-005
 */
public final class ActorImpulseTeleportRing implements AutoCloseable {

  /** Zero-allocation callback invoked for each matching impulse or teleport record. */
  @FunctionalInterface
  public interface ImpulseTeleportVisitor {
    void accept(ImpulseTeleportCursor cursor);
  }

  public static final int MIN_SLOTS = 32;
  public static final int MAX_SLOTS = 512;
  public static final int DEFAULT_SLOTS = 64;

  private static final VarHandle SEQLOCK_VH = MethodHandles.arrayElementVarHandle(long[].class);
  private static final VarHandle WRITE_SEQ_VH;

  static {
    try {
      WRITE_SEQ_VH =
          MethodHandles.lookup()
              .findVarHandle(ActorImpulseTeleportRing.class, "writeSeq", long.class);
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

  public ActorImpulseTeleportRing(KinematicSlabPool pool, int slots) {
    Objects.requireNonNull(pool, "pool");
    if (slots < MIN_SLOTS || slots > MAX_SLOTS || Integer.bitCount(slots) != 1) {
      throw new IllegalArgumentException(
          "impulse-ring-slots must be a power of two in ["
              + MIN_SLOTS
              + ", "
              + MAX_SLOTS
              + "], got "
              + slots);
    }
    KinematicSlabPool.SlabLease acquired = pool.acquire(slots * ImpulseTeleport40B.BYTES);
    if (acquired == null) {
      throw new IllegalStateException(
          "KinematicSlabPool exhausted while allocating ActorImpulseTeleportRing ("
              + slots
              + " slots)");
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

  public long appendImpulse(
      long issueNanoTime,
      long serverTick,
      int impulseKind,
      int impulseSeq12,
      int flags4,
      int outboundTransactionSeq,
      float vx,
      float vy,
      float vz,
      int sourceActorSlotId) {
    if (closed.get()) {
      throw new IllegalStateException("ActorImpulseTeleportRing is closed");
    }
    long seq = this.writeSeq;
    int idx = (int) (seq & mask);
    int offset = idx * ImpulseTeleport40B.BYTES;

    SEQLOCK_VH.setRelease(slotSeqlocks, idx, (seq << 1) | 1L);
    VarHandle.storeStoreFence();

    ImpulseTeleport40B.writeImpulseTo(
        buffer,
        offset,
        issueNanoTime,
        serverTick,
        impulseKind,
        impulseSeq12,
        flags4,
        outboundTransactionSeq,
        vx,
        vy,
        vz,
        sourceActorSlotId);

    SEQLOCK_VH.setRelease(slotSeqlocks, idx, (seq + 1L) << 1);
    WRITE_SEQ_VH.setRelease(this, seq + 1L);
    return seq;
  }

  public long appendTeleport(
      long issueNanoTime,
      long serverTick,
      int impulseSeq12,
      int outboundTransactionSeq,
      int teleportId,
      int targetQx,
      int targetQy,
      int targetQz,
      int sourceActorSlotId,
      int relativeAxisMask) {
    if (closed.get()) {
      throw new IllegalStateException("ActorImpulseTeleportRing is closed");
    }
    long seq = this.writeSeq;
    int idx = (int) (seq & mask);
    int offset = idx * ImpulseTeleport40B.BYTES;

    SEQLOCK_VH.setRelease(slotSeqlocks, idx, (seq << 1) | 1L);
    VarHandle.storeStoreFence();

    ImpulseTeleport40B.writeTeleportTo(
        buffer,
        offset,
        issueNanoTime,
        serverTick,
        impulseSeq12,
        outboundTransactionSeq,
        teleportId,
        targetQx,
        targetQy,
        targetQz,
        sourceActorSlotId,
        relativeAxisMask);

    SEQLOCK_VH.setRelease(slotSeqlocks, idx, (seq + 1L) << 1);
    WRITE_SEQ_VH.setRelease(this, seq + 1L);
    return seq;
  }

  public int tryReadSequence(long seq, ImpulseTeleportCursor out) {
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
    ImpulseTeleport40B.readInto(buffer, idx * ImpulseTeleport40B.BYTES, seq, out);
    VarHandle.loadLoadFence();
    long v2 = (long) SEQLOCK_VH.getAcquire(slotSeqlocks, idx);
    return v2 == expectedEven ? 1 : -1;
  }

  /**
   * Visits all retained records in chronological order whose {@code outboundTransactionSeq} is
   * strictly greater than {@code sinceTransactionSeq} (modular 32-bit signed comparison
   * {@code (record.outboundTransactionSeq - sinceTransactionSeq) > 0}) with {@code 0} heap
   * allocations.
   *
   * @return number of records visited
   */
  public int forEachSinceTransactionSeq(
      int sinceTransactionSeq, ImpulseTeleportCursor scratch, ImpulseTeleportVisitor visitor) {
    Objects.requireNonNull(scratch, "scratch");
    Objects.requireNonNull(visitor, "visitor");
    if (closed.get()) {
      return 0;
    }
    long w = writeSequence();
    long min = Math.max(0L, w - capacity);
    int visited = 0;
    for (long seq = min; seq < w; seq++) {
      if (tryReadSequence(seq, scratch) == 1) {
        if ((scratch.outboundTransactionSeq - sinceTransactionSeq) > 0) {
          visitor.accept(scratch);
          visited++;
        }
      }
    }
    return visited;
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
