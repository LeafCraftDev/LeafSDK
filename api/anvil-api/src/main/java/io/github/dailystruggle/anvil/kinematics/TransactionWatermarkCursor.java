package io.github.dailystruggle.anvil.kinematics;

/**
 * Reusable caller-allocated flyweight cursor for {@link TransactionWatermark16B} records
 * ({@code goldleaf-ADR-056} section 3.4).
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 */
public final class TransactionWatermarkCursor {

  public long sequence;
  public int outboundTransactionSeq;
  public int pendingBlockInteractionSeq;
  public long regionMutationSeqAtSend;
  public int watermarkFlags;

  public void reset() {
    sequence = -1L;
    outboundTransactionSeq = 0;
    pendingBlockInteractionSeq = 0;
    regionMutationSeqAtSend = 0L;
    watermarkFlags = 0;
  }

  public boolean hasPendingInteraction() {
    return (watermarkFlags & TransactionWatermark16B.FLAG_HAS_PENDING_INTERACTION) != 0;
  }
}
