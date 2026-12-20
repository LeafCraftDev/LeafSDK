package io.github.dailystruggle.anvil.kinematics;

import java.nio.ByteBuffer;

/**
 * Fixed-width {@code 16 B} ({@code 2 x long}, little-endian) off-heap outbound
 * {@code transactionSeq -> regionMutationSeq} watermark record ({@code goldleaf-ADR-056}
 * section 3.4).
 *
 * <p>Reserved flag bits {@code 4..15} are validated {@code == 0} fail-closed ({@code S-004}).</p>
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-004
 */
public final class TransactionWatermark16B {

  /** Exact byte stride of one watermark record ({@code 16 B}). */
  public static final int BYTES = 16;

  /** Number of 64-bit words per record. */
  public static final int LONGS = 2;

  public static final int FLAG_HAS_PENDING_INTERACTION = 1 << 0;
  public static final int FLAG_CHUNK_BATCH_FLUSH = 1 << 1;
  public static final int FLAG_TELEPORT_SENT = 1 << 2;
  public static final int FLAG_VELOCITY_SENT = 1 << 3;
  public static final int VALID_FLAGS_MASK =
      FLAG_HAS_PENDING_INTERACTION
          | FLAG_CHUNK_BATCH_FLUSH
          | FLAG_TELEPORT_SENT
          | FLAG_VELOCITY_SENT;

  public static final long REGION_MUTATION_SEQ_MASK = 0xFFFF_FFFF_FFFFL; // u48

  private TransactionWatermark16B() {}

  public static void writeTo(
      ByteBuffer buf,
      int offset,
      int outboundTransactionSeq,
      int pendingBlockInteractionSeq,
      long regionMutationSeqAtSend,
      int watermarkFlags) {
    if ((watermarkFlags & ~VALID_FLAGS_MASK) != 0) {
      throw new IllegalArgumentException(
          "Reserved TransactionWatermark16B flags must be 0, got 0x"
              + Integer.toHexString(watermarkFlags));
    }
    long tw0 =
        Integer.toUnsignedLong(outboundTransactionSeq)
            | (Integer.toUnsignedLong(pendingBlockInteractionSeq) << 32);
    long tw1 =
        (regionMutationSeqAtSend & REGION_MUTATION_SEQ_MASK)
            | ((watermarkFlags & 0xFFFFL) << 48);
    buf.putLong(offset, tw0);
    buf.putLong(offset + 8, tw1);
  }

  public static void readInto(
      ByteBuffer buf, int offset, long sequence, TransactionWatermarkCursor out) {
    long tw0 = buf.getLong(offset);
    long tw1 = buf.getLong(offset + 8);
    int flags = (int) ((tw1 >>> 48) & 0xFFFFL);
    if ((flags & ~VALID_FLAGS_MASK) != 0) {
      throw new IllegalStateException(
          "Corrupt TransactionWatermark16B reserved flags: 0x" + Integer.toHexString(flags));
    }
    out.sequence = sequence;
    out.outboundTransactionSeq = (int) tw0;
    out.pendingBlockInteractionSeq = (int) (tw0 >>> 32);
    out.regionMutationSeqAtSend = tw1 & REGION_MUTATION_SEQ_MASK;
    out.watermarkFlags = flags;
  }

  /** Reads only {@code outboundTransactionSeq: u32} from a {@code 16 B} slot. */
  public static int readOutboundTransactionSeq(ByteBuffer buf, int offset) {
    return buf.getInt(offset);
  }
}
