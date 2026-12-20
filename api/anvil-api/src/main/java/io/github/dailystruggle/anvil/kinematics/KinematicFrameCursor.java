package io.github.dailystruggle.anvil.kinematics;

/**
 * Reusable caller-allocated flyweight cursor populated from either {@link KinematicFrame80B}
 * (exact IEEE-754) or {@link KinematicFrame64B} ({@code Q12} quantized) off-heap slab slots
 * with zero per-frame heap allocation ({@code goldleaf-ADR-056} {@code KTELEM-02}, {@code KTELEM-05}).
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 */
public final class KinematicFrameCursor {

  public long sequence;
  public long arrivalNanoTime;
  public long serverTick;
  public int actorSlotId;
  public int actorKind;
  public int frameFlags;
  public double x;
  public double y;
  public double z;
  public float yaw;
  public float pitch;
  public int ackedTransactionSeq;
  public int rttMicros;
  public int rttJitterMicros;
  public long inputAndPoseMask56;
  public byte headYawDelta8;
  public long physicsContextMask64;
  public int residualDx;
  public int residualDy;
  public int residualDz;
  public int regionMutationSeqLow28;

  public void reset() {
    sequence = -1L;
    arrivalNanoTime = 0L;
    serverTick = 0L;
    actorSlotId = 0;
    actorKind = 0;
    frameFlags = 0;
    x = 0.0;
    y = 0.0;
    z = 0.0;
    yaw = 0.0f;
    pitch = 0.0f;
    ackedTransactionSeq = 0;
    rttMicros = 0;
    rttJitterMicros = 0;
    inputAndPoseMask56 = 0L;
    headYawDelta8 = 0;
    physicsContextMask64 = 0L;
    residualDx = 0;
    residualDy = 0;
    residualDz = 0;
    regionMutationSeqLow28 = 0;
  }

  public boolean isLosslessNative() {
    return (frameFlags & KinematicFrame80B.FLAG_LOSSLESS_NATIVE) != 0;
  }

  public boolean isSetbackPurge() {
    return (frameFlags & KinematicFrame80B.FLAG_SETBACK_PURGE) != 0;
  }

  public int impulseKind() {
    return KinematicFrame80B.unpackImpulseKind(physicsContextMask64);
  }

  public int impulseSeq12() {
    return KinematicFrame80B.unpackImpulseSeq12(physicsContextMask64);
  }
}
