package io.github.dailystruggle.anvil.kinematics;

/**
 * Reusable caller-allocated flyweight cursor for {@link ImpulseTeleport40B} records
 * ({@code goldleaf-ADR-056} section 3.5).
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 */
public final class ImpulseTeleportCursor {

  public long sequence;
  public long issueNanoTime;
  public long serverTick;
  public int recordKind;
  public int impulseKind;
  public int impulseSeq12;
  public int flags4;
  public int outboundTransactionSeq;
  public int teleportId;
  public int rawWord3Low32;
  public int rawWord3High32;
  public int rawWord4Low32;
  public int sourceActorSlotId;
  public int relativeAxisMask;

  public void reset() {
    sequence = -1L;
    issueNanoTime = 0L;
    serverTick = 0L;
    recordKind = ImpulseTeleport40B.RECORD_KIND_IMPULSE;
    impulseKind = ImpulseTeleport40B.IMPULSE_KIND_NONE;
    impulseSeq12 = 0;
    flags4 = 0;
    outboundTransactionSeq = 0;
    teleportId = 0;
    rawWord3Low32 = 0;
    rawWord3High32 = 0;
    rawWord4Low32 = 0;
    sourceActorSlotId = ImpulseTeleport40B.SOURCE_ENVIRONMENTAL;
    relativeAxisMask = 0;
  }

  public boolean isImpulse() {
    return recordKind == ImpulseTeleport40B.RECORD_KIND_IMPULSE;
  }

  public boolean isTeleport() {
    return recordKind == ImpulseTeleport40B.RECORD_KIND_TELEPORT;
  }

  public boolean isAdditiveImpulse() {
    return (flags4 & ImpulseTeleport40B.FLAG_ADDITIVE_IMPULSE) != 0;
  }

  /** Exact IEEE-754 X velocity in blocks/tick (valid when {@link #isImpulse()}). */
  public float vx() {
    return Float.intBitsToFloat(rawWord3Low32);
  }

  /** Exact IEEE-754 Y velocity in blocks/tick (valid when {@link #isImpulse()}). */
  public float vy() {
    return Float.intBitsToFloat(rawWord3High32);
  }

  /** Exact IEEE-754 Z velocity in blocks/tick (valid when {@link #isImpulse()}). */
  public float vz() {
    return Float.intBitsToFloat(rawWord4Low32);
  }

  /** Target {@code Q12} X relative to ring anchor (valid when {@link #isTeleport()}). */
  public int teleportTargetQx() {
    return rawWord3Low32;
  }

  /** Target {@code Q12} Y relative to ring anchor (valid when {@link #isTeleport()}). */
  public int teleportTargetQy() {
    return rawWord3High32;
  }

  /** Target {@code Q12} Z relative to ring anchor (valid when {@link #isTeleport()}). */
  public int teleportTargetQz() {
    return rawWord4Low32;
  }
}
