package io.github.dailystruggle.anvil.kinematics;

import java.nio.ByteBuffer;

/**
 * Fixed-width {@code 80 B} ({@code 10 x long}, little-endian) off-heap combat-exchange record
 * layout with uniform {@code Q12} ({@code 1/4096} block) spatial offsets, harmonized {@code u40}
 * {@code serverTick}, 3D ray-to-AABB entry distance ({@code u24} up to {@code 4,096} blocks),
 * full-sphere {@code 0..180 deg} angular miss ({@code u20} millidegrees), and knockback
 * transaction correlation ({@code goldleaf-ADR-056} section 3.3).
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-004
 */
public final class CombatExchange80B {

  /** Exact byte stride of one combat-exchange record ({@code 80 B}). */
  public static final int BYTES = 80;

  /** Number of 64-bit words per record. */
  public static final int LONGS = 10;

  /** Sentinel value for {@code rayEntryDistQ12} indicating the look ray missed the AABB. */
  public static final int RAY_MISS_SENTINEL = 0xFF_FFFF;

  /** Maximum representable angular miss in millidegrees ({@code 180.000 deg}). */
  public static final int MAX_ANGULAR_MISS_MILLI_DEG = 180_000;

  /** Maximum representable rewind applied in microseconds ({@code u20}). */
  public static final int MAX_REWIND_APPLIED_MICROS = (1 << 20) - 1;

  // --- Combat flags (c8 bits 0..31) ---
  public static final int FLAG_CRIT = 1 << 0;
  public static final int FLAG_SPRINT = 1 << 1;
  public static final int FLAG_SWEEP = 1 << 2;
  public static final int FLAG_SHIELD_BLOCK = 1 << 3;
  public static final int FLAG_TOTEM_POP = 1 << 4;
  public static final int FLAG_RANGED = 1 << 5;
  public static final int FLAG_DEFENSE_CANCELLED = 1 << 6;
  public static final int FLAG_OCCLUDED = 1 << 7;
  public static final int FLAG_KILL = 1 << 8;
  public static final int FLAG_HITBOX_PURGED_FALLBACK = 1 << 9;

  // --- Ranged projectile kinds (c9 bits 48..55) ---
  public static final int PROJECTILE_MELEE_NONE = 0;
  public static final int PROJECTILE_ARROW = 1;
  public static final int PROJECTILE_TRIDENT = 2;
  public static final int PROJECTILE_WIND_CHARGE = 3;
  public static final int PROJECTILE_END_CRYSTAL = 4;
  public static final int PROJECTILE_OTHER = 5;

  private CombatExchange80B() {}

  public static void writeTo(
      ByteBuffer buf,
      int offset,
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
    long tick40 = serverTick & KinematicFrame80B.SERVER_TICK_MASK;
    long c1 =
        (tick40 & 0xFFFF_FFFFL)
            | ((attackerSlotId & 0xFFFFL) << 32)
            | ((victimSlotId & 0xFFFFL) << 48);
    long c2 =
        Integer.toUnsignedLong(attackerEyeQx) | (Integer.toUnsignedLong(attackerEyeQz) << 32);
    long c3 =
        (attackerEyeQy & 0xFF_FFFFL) | ((regionMutationSeqLow40 & 0xFF_FFFF_FFFFL) << 24);
    long c4 = KinematicFrame80B.packW5(attackerYaw, attackerPitch);
    long c5 =
        Integer.toUnsignedLong(rewoundCenterDxQ12)
            | (Integer.toUnsignedLong(rewoundCenterDzQ12) << 32);
    long c6 =
        (rewoundCenterDyQ12 & 0xFF_FFFFL)
            | ((rewoundHalfWidthQ12 & 0xFFFFL) << 24)
            | ((rewoundHeightQ12 & 0xFFFFL) << 40)
            | ((attackCooldownScaled & 0xFFL) << 56);

    int clampedRay =
        rayEntryDistQ12 == RAY_MISS_SENTINEL
            ? RAY_MISS_SENTINEL
            : Math.max(0, Math.min(RAY_MISS_SENTINEL - 1, rayEntryDistQ12));
    int clampedAng = Math.max(0, Math.min(MAX_ANGULAR_MISS_MILLI_DEG, angularMissMilliDeg));
    int clampedRewind = Math.max(0, Math.min(MAX_REWIND_APPLIED_MICROS, rewindAppliedMicros));
    long c7 =
        (clampedRay & 0xFF_FFFFL)
            | ((clampedAng & 0xF_FFFFL) << 24)
            | ((clampedRewind & 0xF_FFFFL) << 44);
    long c8 =
        Integer.toUnsignedLong(combatFlags) | (Integer.toUnsignedLong(kbTransactionSeq) << 32);
    long c9 =
        (kbVx & 0xFFFFL)
            | ((kbVy & 0xFFFFL) << 16)
            | ((kbVz & 0xFFFFL) << 32)
            | ((rangedProjectileKind & 0xFFL) << 48)
            | (((tick40 >>> 32) & 0xFFL) << 56);

    buf.putLong(offset, attackNanoTime);
    buf.putLong(offset + 8, c1);
    buf.putLong(offset + 16, c2);
    buf.putLong(offset + 24, c3);
    buf.putLong(offset + 32, c4);
    buf.putLong(offset + 40, c5);
    buf.putLong(offset + 48, c6);
    buf.putLong(offset + 56, c7);
    buf.putLong(offset + 64, c8);
    buf.putLong(offset + 72, c9);
  }

  public static void readInto(ByteBuffer buf, int offset, long sequence, CombatExchangeCursor out) {
    long c0 = buf.getLong(offset);
    long c1 = buf.getLong(offset + 8);
    long c2 = buf.getLong(offset + 16);
    long c3 = buf.getLong(offset + 24);
    long c4 = buf.getLong(offset + 32);
    long c5 = buf.getLong(offset + 40);
    long c6 = buf.getLong(offset + 48);
    long c7 = buf.getLong(offset + 56);
    long c8 = buf.getLong(offset + 64);
    long c9 = buf.getLong(offset + 72);

    out.sequence = sequence;
    out.attackNanoTime = c0;
    out.serverTick = (c1 & 0xFFFF_FFFFL) | (((c9 >>> 56) & 0xFFL) << 32);
    out.attackerSlotId = (int) ((c1 >>> 32) & 0xFFFFL);
    out.victimSlotId = (int) ((c1 >>> 48) & 0xFFFFL);
    out.attackerEyeQx = (int) c2;
    out.attackerEyeQz = (int) (c2 >>> 32);
    out.attackerEyeQy = KinematicFrame64B.signExtend24((int) (c3 & 0xFF_FFFFL));
    out.regionMutationSeqLow40 = (c3 >>> 24) & 0xFF_FFFF_FFFFL;
    out.attackerYaw = Float.intBitsToFloat((int) c4);
    out.attackerPitch = Float.intBitsToFloat((int) (c4 >>> 32));
    out.rewoundCenterDxQ12 = (int) c5;
    out.rewoundCenterDzQ12 = (int) (c5 >>> 32);
    out.rewoundCenterDyQ12 = KinematicFrame64B.signExtend24((int) (c6 & 0xFF_FFFFL));
    out.rewoundHalfWidthQ12 = (int) ((c6 >>> 24) & 0xFFFFL);
    out.rewoundHeightQ12 = (int) ((c6 >>> 40) & 0xFFFFL);
    out.attackCooldownScaled = (int) ((c6 >>> 56) & 0xFFL);
    out.rayEntryDistQ12 = (int) (c7 & 0xFF_FFFFL);
    out.angularMissMilliDeg = (int) ((c7 >>> 24) & 0xF_FFFFL);
    out.rewindAppliedMicros = (int) ((c7 >>> 44) & 0xF_FFFFL);
    out.combatFlags = (int) c8;
    out.kbTransactionSeq = (int) (c8 >>> 32);
    out.kbVx = (short) c9;
    out.kbVy = (short) (c9 >>> 16);
    out.kbVz = (short) (c9 >>> 32);
    out.rangedProjectileKind = (int) ((c9 >>> 48) & 0xFFL);
  }

  /**
   * Computes 3D ray-to-AABB entry distance in {@code Q12} ({@code 1/4096} block) units using
   * Minecraft yaw/pitch convention ({@code dx = -sin(yaw)*cos(pitch)}, {@code dy = -sin(pitch)},
   * {@code dz = cos(yaw)*cos(pitch)}). Returns {@link #RAY_MISS_SENTINEL} if the forward ray does
   * not intersect the box, or {@code 0} if the eye lies inside the box.
   */
  public static int computeRayToAabbEntryDistQ12(
      double eyeX,
      double eyeY,
      double eyeZ,
      float yawDeg,
      float pitchDeg,
      double minX,
      double minY,
      double minZ,
      double maxX,
      double maxY,
      double maxZ) {
    double yawRad = Math.toRadians(yawDeg);
    double pitchRad = Math.toRadians(pitchDeg);
    double cosPitch = Math.cos(pitchRad);
    double dirX = -Math.sin(yawRad) * cosPitch;
    double dirY = -Math.sin(pitchRad);
    double dirZ = Math.cos(yawRad) * cosPitch;

    double tMin = 0.0;
    double tMax = Double.POSITIVE_INFINITY;

    // X slab
    if (Math.abs(dirX) < 1e-12) {
      if (eyeX < minX || eyeX > maxX) {
        return RAY_MISS_SENTINEL;
      }
    } else {
      double inv = 1.0 / dirX;
      double t1 = (minX - eyeX) * inv;
      double t2 = (maxX - eyeX) * inv;
      if (t1 > t2) {
        double tmp = t1;
        t1 = t2;
        t2 = tmp;
      }
      tMin = Math.max(tMin, t1);
      tMax = Math.min(tMax, t2);
      if (tMin > tMax) {
        return RAY_MISS_SENTINEL;
      }
    }

    // Y slab
    if (Math.abs(dirY) < 1e-12) {
      if (eyeY < minY || eyeY > maxY) {
        return RAY_MISS_SENTINEL;
      }
    } else {
      double inv = 1.0 / dirY;
      double t1 = (minY - eyeY) * inv;
      double t2 = (maxY - eyeY) * inv;
      if (t1 > t2) {
        double tmp = t1;
        t1 = t2;
        t2 = tmp;
      }
      tMin = Math.max(tMin, t1);
      tMax = Math.min(tMax, t2);
      if (tMin > tMax) {
        return RAY_MISS_SENTINEL;
      }
    }

    // Z slab
    if (Math.abs(dirZ) < 1e-12) {
      if (eyeZ < minZ || eyeZ > maxZ) {
        return RAY_MISS_SENTINEL;
      }
    } else {
      double inv = 1.0 / dirZ;
      double t1 = (minZ - eyeZ) * inv;
      double t2 = (maxZ - eyeZ) * inv;
      if (t1 > t2) {
        double tmp = t1;
        t1 = t2;
        t2 = tmp;
      }
      tMin = Math.max(tMin, t1);
      tMax = Math.min(tMax, t2);
      if (tMin > tMax) {
        return RAY_MISS_SENTINEL;
      }
    }

    long q12 = Math.round(tMin * KinematicFrame64B.Q12_SCALE);
    if (q12 < 0) {
      return 0;
    }
    if (q12 >= RAY_MISS_SENTINEL) {
      return RAY_MISS_SENTINEL - 1;
    }
    return (int) q12;
  }

  /**
   * Computes the full-sphere ({@code 0..180,000} millidegrees) angle between the attacker's look
   * vector and the vector from {@code eye} to the target point {@code (targetX, targetY, targetZ)}.
   */
  public static int computeAngularMissMilliDeg(
      double eyeX,
      double eyeY,
      double eyeZ,
      float yawDeg,
      float pitchDeg,
      double targetX,
      double targetY,
      double targetZ) {
    double toX = targetX - eyeX;
    double toY = targetY - eyeY;
    double toZ = targetZ - eyeZ;
    double len = Math.sqrt(toX * toX + toY * toY + toZ * toZ);
    if (len < 1e-12) {
      return 0;
    }

    double yawRad = Math.toRadians(yawDeg);
    double pitchRad = Math.toRadians(pitchDeg);
    double cosPitch = Math.cos(pitchRad);
    double dirX = -Math.sin(yawRad) * cosPitch;
    double dirY = -Math.sin(pitchRad);
    double dirZ = Math.cos(yawRad) * cosPitch;

    double dot = (dirX * toX + dirY * toY + dirZ * toZ) / len;
    dot = Math.max(-1.0, Math.min(1.0, dot));
    double deg = Math.toDegrees(Math.acos(dot));
    int milliDeg = (int) Math.round(deg * 1000.0);
    return Math.max(0, Math.min(MAX_ANGULAR_MISS_MILLI_DEG, milliDeg));
  }
}
