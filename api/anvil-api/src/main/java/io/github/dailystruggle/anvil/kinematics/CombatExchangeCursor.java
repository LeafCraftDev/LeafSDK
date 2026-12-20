package io.github.dailystruggle.anvil.kinematics;

/**
 * Reusable caller-allocated flyweight cursor populated from {@link CombatExchange80B} off-heap
 * ring slots with zero per-record heap allocation ({@code goldleaf-ADR-056} section 3.3).
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 */
public final class CombatExchangeCursor {

  public long sequence;
  public long attackNanoTime;
  public long serverTick;
  public int attackerSlotId;
  public int victimSlotId;
  public int attackerEyeQx;
  public int attackerEyeQy;
  public int attackerEyeQz;
  public long regionMutationSeqLow40;
  public float attackerYaw;
  public float attackerPitch;
  public int rewoundCenterDxQ12;
  public int rewoundCenterDyQ12;
  public int rewoundCenterDzQ12;
  public int rewoundHalfWidthQ12;
  public int rewoundHeightQ12;
  public int attackCooldownScaled;
  public int rayEntryDistQ12;
  public int angularMissMilliDeg;
  public int rewindAppliedMicros;
  public int combatFlags;
  public int kbTransactionSeq;
  public short kbVx;
  public short kbVy;
  public short kbVz;
  public int rangedProjectileKind;

  public void reset() {
    sequence = -1L;
    attackNanoTime = 0L;
    serverTick = 0L;
    attackerSlotId = 0;
    victimSlotId = 0;
    attackerEyeQx = 0;
    attackerEyeQy = 0;
    attackerEyeQz = 0;
    regionMutationSeqLow40 = 0L;
    attackerYaw = 0.0f;
    attackerPitch = 0.0f;
    rewoundCenterDxQ12 = 0;
    rewoundCenterDyQ12 = 0;
    rewoundCenterDzQ12 = 0;
    rewoundHalfWidthQ12 = 0;
    rewoundHeightQ12 = 0;
    attackCooldownScaled = 0;
    rayEntryDistQ12 = CombatExchange80B.RAY_MISS_SENTINEL;
    angularMissMilliDeg = 0;
    rewindAppliedMicros = 0;
    combatFlags = 0;
    kbTransactionSeq = 0;
    kbVx = 0;
    kbVy = 0;
    kbVz = 0;
    rangedProjectileKind = CombatExchange80B.PROJECTILE_MELEE_NONE;
  }

  public boolean isRayMiss() {
    return rayEntryDistQ12 == CombatExchange80B.RAY_MISS_SENTINEL;
  }
}
