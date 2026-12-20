package io.github.dailystruggle.anvil.kinematics;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Single-writer, multi-reader (SPMC) power-of-two off-heap kinematic flight-recorder ring
 * partitioned into {@code 64}-tick aligned direct {@link ByteBuffer} slabs
 * ({@code goldleaf-ADR-056} {@code KTELEM-02}, {@code KTELEM-05}).
 *
 * <p>Uses per-slot monotonic seqlocks ({@code odd = writing}, {@code even = (seq + 1) << 1})
 * via {@link VarHandle} acquire/release fences so the single writer on a Netty or Folia region
 * thread never blocks, spins, or allocates heap objects ({@code S-005}), while concurrent
 * off-tick readers deterministically reject torn reads and report exact lap-drop counts.</p>
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy anvil-api-ADR-003
 * @governedBy anvil-api-ADR-007
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-002
 * @trace S-004
 * @trace S-005
 */
public final class ActorKinematicRing implements AutoCloseable {

  /** Minimum power-of-two slot capacity ({@code KTELEM-02}). */
  public static final int MIN_SLOTS = 128;

  /** Maximum power-of-two slot capacity ({@code KTELEM-02}). */
  public static final int MAX_SLOTS = 4096;

  /** Default slot capacity ({@code 1024} = {@code 51.2 s} at {@code 20 Hz}). */
  public static final int DEFAULT_SLOTS = 1024;

  private static final int SLAB_TICKS = KinematicSlabPool.SLAB_TICKS; // 64
  private static final int SLAB_SHIFT = 6;
  private static final int SLAB_MASK = SLAB_TICKS - 1;

  private static final VarHandle SEQLOCK_VH = MethodHandles.arrayElementVarHandle(long[].class);
  private static final VarHandle WRITE_SEQ_VH;

  static {
    try {
      WRITE_SEQ_VH =
          MethodHandles.lookup().findVarHandle(ActorKinematicRing.class, "writeSeq", long.class);
    } catch (ReflectiveOperationException e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  private final int capacity;
  private final int mask;
  private final boolean lossless;
  private final int strideBytes;
  private final KinematicSlabPool.SlabLease[] leases;
  private final ByteBuffer[] slabs;
  private final long[] slotSeqlocks;
  private final AtomicBoolean closed = new AtomicBoolean();

  // Slab coordinate anchor used only in 64 B Q12 mode.
  private volatile double anchorX;
  private volatile double anchorY;
  private volatile double anchorZ;
  private volatile boolean anchorInitialized;

  private long writeSeq;

  /**
   * Allocates a new {@link ActorKinematicRing} backed by {@code ringSlots / 64} off-heap slabs
   * from {@code pool}. Releases any partial leases fail-closed if pool capacity is exhausted
   * ({@code S-002}, {@code S-004}).
   */
  public ActorKinematicRing(KinematicSlabPool pool, int ringSlots, boolean lossless) {
    Objects.requireNonNull(pool, "pool");
    if (ringSlots < MIN_SLOTS || ringSlots > MAX_SLOTS || Integer.bitCount(ringSlots) != 1) {
      throw new IllegalArgumentException(
          "ringSlots must be a power of two in ["
              + MIN_SLOTS
              + ", "
              + MAX_SLOTS
              + "], got "
              + ringSlots);
    }
    this.capacity = ringSlots;
    this.mask = ringSlots - 1;
    this.lossless = lossless;
    this.strideBytes = lossless ? KinematicFrame80B.BYTES : KinematicFrame64B.BYTES;

    int slabCount = ringSlots >>> SLAB_SHIFT;
    int slabBytes = SLAB_TICKS * strideBytes;
    this.leases = new KinematicSlabPool.SlabLease[slabCount];
    this.slabs = new ByteBuffer[slabCount];
    for (int i = 0; i < slabCount; i++) {
      KinematicSlabPool.SlabLease lease = pool.acquire(slabBytes);
      if (lease == null) {
        for (int j = 0; j < i; j++) {
          leases[j].close();
        }
        throw new IllegalStateException(
            "KinematicSlabPool exhausted while allocating ActorKinematicRing ("
                + ringSlots
                + " slots, "
                + strideBytes
                + " B/slot)");
      }
      this.leases[i] = lease;
      this.slabs[i] = lease.buffer();
    }
    this.slotSeqlocks = new long[ringSlots];
  }

  public int capacity() {
    return capacity;
  }

  public boolean isLossless() {
    return lossless;
  }

  public int strideBytes() {
    return strideBytes;
  }

  public int slabCount() {
    return slabs.length;
  }

  /** Total frames appended so far (next sequence to be written). */
  public long writeSequence() {
    return (long) WRITE_SEQ_VH.getAcquire(this);
  }

  /** Earliest sequence number still potentially resident in the ring. */
  public long minAvailableSequence() {
    long w = writeSequence();
    return Math.max(0L, w - capacity);
  }

  public double anchorX() {
    return anchorX;
  }

  public double anchorY() {
    return anchorY;
  }

  public double anchorZ() {
    return anchorZ;
  }

  /**
   * Explicitly sets the {@code Q12} ring anchor (used when {@link #isLossless()} is
   * {@code false}). Must be called before appending frames.
   */
  public void setAnchor(double x, double y, double z) {
    this.anchorX = x;
    this.anchorY = y;
    this.anchorZ = z;
    this.anchorInitialized = true;
  }

  /**
   * Appends one kinematic frame on the single writer thread with {@code 0} heap allocations and
   * {@code 0} locks ({@code KTELEM-02}, {@code S-005}).
   *
   * @return the monotonic sequence number assigned to this frame
   */
  public long append(
      long arrivalNanoTime,
      long serverTick,
      int actorSlotId,
      int actorKind,
      int frameFlags,
      double x,
      double y,
      double z,
      float yaw,
      float pitch,
      int ackedTransactionSeq,
      int rttMicros,
      int rttJitterMicros,
      long inputAndPoseMask56,
      byte headYawDelta8,
      long physicsContextMask64,
      int residualDx,
      int residualDy,
      int residualDz,
      int regionMutationSeqLow28) {
    if (closed.get()) {
      throw new IllegalStateException("ActorKinematicRing is closed");
    }
    if (!lossless && !anchorInitialized) {
      setAnchor(x, y, z);
    }

    long seq = this.writeSeq;
    int idx = (int) (seq & mask);
    ByteBuffer slab = slabs[idx >>> SLAB_SHIFT];
    int offset = (idx & SLAB_MASK) * strideBytes;

    // Begin seqlock write (odd version).
    SEQLOCK_VH.setRelease(slotSeqlocks, idx, (seq << 1) | 1L);
    VarHandle.storeStoreFence();

    if (lossless) {
      KinematicFrame80B.writeTo(
          slab,
          offset,
          arrivalNanoTime,
          serverTick,
          actorSlotId,
          actorKind,
          frameFlags,
          x,
          y,
          z,
          yaw,
          pitch,
          ackedTransactionSeq,
          rttMicros,
          rttJitterMicros,
          inputAndPoseMask56,
          headYawDelta8,
          physicsContextMask64,
          residualDx,
          residualDy,
          residualDz,
          regionMutationSeqLow28);
    } else {
      KinematicFrame64B.writeTo(
          slab,
          offset,
          anchorX,
          anchorY,
          anchorZ,
          arrivalNanoTime,
          serverTick,
          actorSlotId,
          actorKind,
          frameFlags,
          x,
          y,
          z,
          yaw,
          pitch,
          ackedTransactionSeq,
          rttMicros,
          rttJitterMicros,
          inputAndPoseMask56,
          headYawDelta8,
          physicsContextMask64,
          residualDx,
          residualDy,
          residualDz,
          regionMutationSeqLow28);
    }

    // Complete seqlock write (even version encoding exact sequence) and publish writeSeq.
    SEQLOCK_VH.setRelease(slotSeqlocks, idx, (seq + 1L) << 1);
    WRITE_SEQ_VH.setRelease(this, seq + 1L);
    return seq;
  }

  /**
   * Attempts a lock-free, tear-free read of exact sequence {@code seq} into {@code out}.
   *
   * @return {@code 1} if read cleanly, {@code 0} if not yet published, or {@code -1} if the slot
   *     was overwritten (lapped) before or during the read
   */
  public int tryReadSequence(long seq, KinematicFrameCursor out) {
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

    ByteBuffer slab = slabs[idx >>> SLAB_SHIFT];
    int offset = (idx & SLAB_MASK) * strideBytes;
    if (lossless) {
      KinematicFrame80B.readInto(slab, offset, seq, out);
    } else {
      KinematicFrame64B.readInto(slab, offset, seq, anchorX, anchorY, anchorZ, out);
    }

    VarHandle.loadLoadFence();
    long v2 = (long) SEQLOCK_VH.getAcquire(slotSeqlocks, idx);
    return v2 == expectedEven ? 1 : -1;
  }

  /**
   * Reads the latest consistently published frame into {@code out}.
   *
   * @return {@code true} if a consistent frame was read, {@code false} if empty or closed
   */
  public boolean readLatest(KinematicFrameCursor out) {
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

  /**
   * Scans backward from the latest published frame to locate the most recent frame matching
   * {@code serverTick} and reads it into {@code out}.
   */
  public boolean readAtTick(long serverTick, KinematicFrameCursor out) {
    if (closed.get()) {
      return false;
    }
    long targetTick = serverTick & KinematicFrame80B.SERVER_TICK_MASK;
    long w = writeSequence();
    long min = Math.max(0L, w - capacity);
    for (long seq = w - 1L; seq >= min; seq--) {
      int idx = (int) (seq & mask);
      long expectedEven = (seq + 1L) << 1;
      long v1 = (long) SEQLOCK_VH.getAcquire(slotSeqlocks, idx);
      if (v1 != expectedEven) {
        continue;
      }
      ByteBuffer slab = slabs[idx >>> SLAB_SHIFT];
      int offset = (idx & SLAB_MASK) * strideBytes;
      long tick =
          lossless
              ? KinematicFrame80B.readServerTick(slab, offset)
              : KinematicFrame64B.readServerTick(slab, offset);
      if (tick == targetTick) {
        if (tryReadSequence(seq, out) == 1 && out.serverTick == targetTick) {
          return true;
        }
      } else if (tick < targetTick) {
        return false;
      }
    }
    return false;
  }

  /**
   * Returns a read-only little-endian view of {@code 64}-tick slab {@code slabIndex} for
   * zero-copy off-tick compaction ({@code goldleaf-ADR-057}, {@code anvil-api-ADR-007}).
   */
  public ByteBuffer readOnlySlabView(int slabIndex) {
    if (closed.get()) {
      throw new IllegalStateException("ActorKinematicRing is closed");
    }
    if (slabIndex < 0 || slabIndex >= slabs.length) {
      throw new IndexOutOfBoundsException("slabIndex=" + slabIndex + " slabs=" + slabs.length);
    }
    return slabs[slabIndex].asReadOnlyBuffer().order(ByteOrder.LITTLE_ENDIAN);
  }

  public boolean isClosed() {
    return closed.get();
  }

  @Override
  public void close() {
    if (closed.compareAndSet(false, true)) {
      for (KinematicSlabPool.SlabLease lease : leases) {
        lease.close();
      }
    }
  }
}
