package io.github.dailystruggle.anvil.kinematics;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Bounded power-of-two per-player off-heap ring storing {@link TransactionWatermark16B}
 * ({@code outboundTransactionSeq -> regionMutationSeqAtSend}) records captured at Netty outbound
 * send time ({@code [64, 1024]} slots, default {@code 256} = {@code 4 KiB},
 * {@code goldleaf-ADR-056} {@code KTELEM-04}).
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-002
 * @trace S-004
 * @trace S-005
 */
public final class OutboundTransactionWatermarkRing implements AutoCloseable {

  public static final int MIN_SLOTS = 64;
  public static final int MAX_SLOTS = 1024;
  public static final int DEFAULT_SLOTS = 256;

  private static final VarHandle SEQLOCK_VH = MethodHandles.arrayElementVarHandle(long[].class);
  private static final VarHandle WRITE_SEQ_VH;

  static {
    try {
      WRITE_SEQ_VH =
          MethodHandles.lookup()
              .findVarHandle(OutboundTransactionWatermarkRing.class, "writeSeq", long.class);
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

  public OutboundTransactionWatermarkRing(KinematicSlabPool pool, int slots) {
    Objects.requireNonNull(pool, "pool");
    if (slots < MIN_SLOTS || slots > MAX_SLOTS || Integer.bitCount(slots) != 1) {
      throw new IllegalArgumentException(
          "transaction-watermark-ring-slots must be a power of two in ["
              + MIN_SLOTS
              + ", "
              + MAX_SLOTS
              + "], got "
              + slots);
    }
    KinematicSlabPool.SlabLease acquired = pool.acquire(slots * TransactionWatermark16B.BYTES);
    if (acquired == null) {
      throw new IllegalStateException(
          "KinematicSlabPool exhausted while allocating OutboundTransactionWatermarkRing ("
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

  public long append(
      int outboundTransactionSeq,
      int pendingBlockInteractionSeq,
      long regionMutationSeqAtSend,
      int watermarkFlags) {
    if (closed.get()) {
      throw new IllegalStateException("OutboundTransactionWatermarkRing is closed");
    }
    if ((watermarkFlags & ~TransactionWatermark16B.VALID_FLAGS_MASK) != 0) {
      throw new IllegalArgumentException(
          "Reserved TransactionWatermark16B flags must be 0, got 0x"
              + Integer.toHexString(watermarkFlags));
    }

    long seq = this.writeSeq;
    int idx = (int) (seq & mask);
    int offset = idx * TransactionWatermark16B.BYTES;

    SEQLOCK_VH.setRelease(slotSeqlocks, idx, (seq << 1) | 1L);
    VarHandle.storeStoreFence();

    TransactionWatermark16B.writeTo(
        buffer,
        offset,
        outboundTransactionSeq,
        pendingBlockInteractionSeq,
        regionMutationSeqAtSend,
        watermarkFlags);

    SEQLOCK_VH.setRelease(slotSeqlocks, idx, (seq + 1L) << 1);
    WRITE_SEQ_VH.setRelease(this, seq + 1L);
    return seq;
  }

  public int tryReadSequence(long seq, TransactionWatermarkCursor out) {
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
    TransactionWatermark16B.readInto(buffer, idx * TransactionWatermark16B.BYTES, seq, out);
    VarHandle.loadLoadFence();
    long v2 = (long) SEQLOCK_VH.getAcquire(slotSeqlocks, idx);
    return v2 == expectedEven ? 1 : -1;
  }

  /**
   * Locates the most recent watermark with exact {@code outboundTransactionSeq == transactionSeq}.
   */
  public boolean readByTransactionSeq(int transactionSeq, TransactionWatermarkCursor out) {
    Objects.requireNonNull(out, "out");
    if (closed.get()) {
      return false;
    }
    long w = writeSequence();
    long min = Math.max(0L, w - capacity);
    for (long seq = w - 1L; seq >= min; seq--) {
      int idx = (int) (seq & mask);
      long expectedEven = (seq + 1L) << 1;
      long v1 = (long) SEQLOCK_VH.getAcquire(slotSeqlocks, idx);
      if (v1 != expectedEven) {
        continue;
      }
      int tx = TransactionWatermark16B.readOutboundTransactionSeq(
          buffer, idx * TransactionWatermark16B.BYTES);
      if (tx == transactionSeq) {
        if (tryReadSequence(seq, out) == 1 && out.outboundTransactionSeq == transactionSeq) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * Locates the most recent watermark whose {@code outboundTransactionSeq} is less than or equal
   * to {@code ackedTransactionSeq} (using modular 32-bit signed difference
   * {@code (ackedTransactionSeq - tx) >= 0}) so consumers can partition acknowledged vs. in-flight
   * voxel mutations.
   */
  public boolean readLatestAcked(int ackedTransactionSeq, TransactionWatermarkCursor out) {
    Objects.requireNonNull(out, "out");
    if (closed.get()) {
      return false;
    }
    long w = writeSequence();
    long min = Math.max(0L, w - capacity);
    for (long seq = w - 1L; seq >= min; seq--) {
      int idx = (int) (seq & mask);
      long expectedEven = (seq + 1L) << 1;
      long v1 = (long) SEQLOCK_VH.getAcquire(slotSeqlocks, idx);
      if (v1 != expectedEven) {
        continue;
      }
      int tx = TransactionWatermark16B.readOutboundTransactionSeq(
          buffer, idx * TransactionWatermark16B.BYTES);
      if ((ackedTransactionSeq - tx) >= 0) {
        if (tryReadSequence(seq, out) == 1 && (ackedTransactionSeq - out.outboundTransactionSeq) >= 0) {
          return true;
        }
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
