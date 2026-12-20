package io.github.dailystruggle.anvil.kinematics;

import java.nio.ByteBuffer;

/**
 * Single-plane lossless off-heap kinematic frame layout ({@code 10 x long = 80 B}, little-endian)
 * storing exact IEEE-754 {@code double x, y, z} and {@code float yaw, pitch} ({@code L_inf = 0})
 * alongside Netty timing, RTT, client input/pose masks, server physics context, movement residuals,
 * and {@code regionMutationSeqLow28} ({@code goldleaf-ADR-056} section 3.1).
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-004
 */
public final class KinematicFrame80B {

  /** Exact byte stride of one lossless frame slot ({@code 80 B}). */
  public static final int BYTES = 80;

  /** Number of 64-bit words per frame slot. */
  public static final int LONGS = 10;

  // --- Actor kinds (u3, w1 bits 56..58) ---
  public static final int ACTOR_KIND_PLAYER = 0;
  public static final int ACTOR_KIND_LIVING = 1;
  public static final int ACTOR_KIND_VEHICLE = 2;
  public static final int ACTOR_KIND_PROJECTILE = 3;
  public static final int ACTOR_KIND_VIRTUAL = 4;

  // --- Frame flags (u5, w1 bits 59..63) ---
  public static final int FLAG_LOSSLESS_NATIVE = 1 << 0;
  public static final int FLAG_SETBACK_PURGE = 1 << 1;
  public static final int FLAG_TELEPORT_ACK = 1 << 2;
  public static final int FLAG_VEHICLE_PASSENGER = 1 << 3;
  public static final int FLAG_WORLD_CHANGE = 1 << 4;

  // --- Physics context mask (w8) impulse correlation bit positions ---
  public static final int IMPULSE_KIND_SHIFT = 48;
  public static final int IMPULSE_SEQ_SHIFT = 52;
  public static final long IMPULSE_KIND_MASK = 0xFL << IMPULSE_KIND_SHIFT;
  public static final long IMPULSE_SEQ_MASK = 0xFFFL << IMPULSE_SEQ_SHIFT;

  public static final long SERVER_TICK_MASK = 0xFF_FFFF_FFFFL; // u40
  public static final int RESIDUAL_MIN = -2048;
  public static final int RESIDUAL_MAX = 2047;
  public static final int RTT_MICROS_MAX = (1 << 20) - 1;
  public static final int RTT_JITTER_MAX = (1 << 12) - 1;

  private KinematicFrame80B() {}

  public static long packW1(long serverTick, int actorSlotId, int actorKind, int frameFlags) {
    return (serverTick & SERVER_TICK_MASK)
        | ((actorSlotId & 0xFFFFL) << 40)
        | ((actorKind & 0x7L) << 56)
        | ((frameFlags & 0x1FL) << 59);
  }

  public static long unpackServerTick(long w1) {
    return w1 & SERVER_TICK_MASK;
  }

  public static int unpackActorSlotId(long w1) {
    return (int) ((w1 >>> 40) & 0xFFFFL);
  }

  public static int unpackActorKind(long w1) {
    return (int) ((w1 >>> 56) & 0x7L);
  }

  public static int unpackFrameFlags(long w1) {
    return (int) ((w1 >>> 59) & 0x1FL);
  }

  public static long packW5(float yaw, float pitch) {
    long yawBits = Integer.toUnsignedLong(Float.floatToRawIntBits(yaw));
    long pitchBits = Integer.toUnsignedLong(Float.floatToRawIntBits(pitch));
    return yawBits | (pitchBits << 32);
  }

  public static long packW6(int ackedTransactionSeq, int rttMicros, int rttJitterMicros) {
    int clampedRtt = Math.max(0, Math.min(RTT_MICROS_MAX, rttMicros));
    int clampedJitter = Math.max(0, Math.min(RTT_JITTER_MAX, rttJitterMicros));
    return Integer.toUnsignedLong(ackedTransactionSeq)
        | ((long) clampedRtt << 32)
        | ((long) clampedJitter << 52);
  }

  public static long packW7(long inputAndPoseMask56, byte headYawDelta8) {
    return (inputAndPoseMask56 & 0x00FF_FFFF_FFFF_FFFFL)
        | (Byte.toUnsignedLong(headYawDelta8) << 56);
  }

  public static long withImpulseCorrelation(long physicsContextMask64, int impulseKind, int impulseSeq12) {
    long base = physicsContextMask64 & ~(IMPULSE_KIND_MASK | IMPULSE_SEQ_MASK);
    return base
        | ((impulseKind & 0xFL) << IMPULSE_KIND_SHIFT)
        | ((impulseSeq12 & 0xFFFL) << IMPULSE_SEQ_SHIFT);
  }

  public static int unpackImpulseKind(long physicsContextMask64) {
    return (int) ((physicsContextMask64 >>> IMPULSE_KIND_SHIFT) & 0xFL);
  }

  public static int unpackImpulseSeq12(long physicsContextMask64) {
    return (int) ((physicsContextMask64 >>> IMPULSE_SEQ_SHIFT) & 0xFFFL);
  }

  public static int saturateSigned12(int value) {
    if (value < RESIDUAL_MIN) {
      return RESIDUAL_MIN;
    }
    if (value > RESIDUAL_MAX) {
      return RESIDUAL_MAX;
    }
    return value;
  }

  public static int signExtend12(int raw12) {
    return (raw12 << 20) >> 20;
  }

  public static long packW9(int residualDx, int residualDy, int residualDz, int regionMutationSeqLow28) {
    long dx = saturateSigned12(residualDx) & 0xFFFL;
    long dy = saturateSigned12(residualDy) & 0xFFFL;
    long dz = saturateSigned12(residualDz) & 0xFFFL;
    long mut = regionMutationSeqLow28 & 0x0FFF_FFFFL;
    return dx | (dy << 12) | (dz << 24) | (mut << 36);
  }

  public static void writeTo(
      ByteBuffer buf,
      int offset,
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
    int effectiveFlags = frameFlags | FLAG_LOSSLESS_NATIVE;
    buf.putLong(offset, arrivalNanoTime);
    buf.putLong(offset + 8, packW1(serverTick, actorSlotId, actorKind, effectiveFlags));
    buf.putLong(offset + 16, Double.doubleToRawLongBits(x));
    buf.putLong(offset + 24, Double.doubleToRawLongBits(y));
    buf.putLong(offset + 32, Double.doubleToRawLongBits(z));
    buf.putLong(offset + 40, packW5(yaw, pitch));
    buf.putLong(offset + 48, packW6(ackedTransactionSeq, rttMicros, rttJitterMicros));
    buf.putLong(offset + 56, packW7(inputAndPoseMask56, headYawDelta8));
    buf.putLong(offset + 64, physicsContextMask64);
    buf.putLong(offset + 72, packW9(residualDx, residualDy, residualDz, regionMutationSeqLow28));
  }

  public static void readInto(ByteBuffer buf, int offset, long sequence, KinematicFrameCursor out) {
    long w0 = buf.getLong(offset);
    long w1 = buf.getLong(offset + 8);
    long w2 = buf.getLong(offset + 16);
    long w3 = buf.getLong(offset + 24);
    long w4 = buf.getLong(offset + 32);
    long w5 = buf.getLong(offset + 40);
    long w6 = buf.getLong(offset + 48);
    long w7 = buf.getLong(offset + 56);
    long w8 = buf.getLong(offset + 64);
    long w9 = buf.getLong(offset + 72);

    out.sequence = sequence;
    out.arrivalNanoTime = w0;
    out.serverTick = unpackServerTick(w1);
    out.actorSlotId = unpackActorSlotId(w1);
    out.actorKind = unpackActorKind(w1);
    out.frameFlags = unpackFrameFlags(w1);
    out.x = Double.longBitsToDouble(w2);
    out.y = Double.longBitsToDouble(w3);
    out.z = Double.longBitsToDouble(w4);
    out.yaw = Float.intBitsToFloat((int) w5);
    out.pitch = Float.intBitsToFloat((int) (w5 >>> 32));
    out.ackedTransactionSeq = (int) w6;
    out.rttMicros = (int) ((w6 >>> 32) & 0xF_FFFFL);
    out.rttJitterMicros = (int) ((w6 >>> 52) & 0xFFFL);
    out.inputAndPoseMask56 = w7 & 0x00FF_FFFF_FFFF_FFFFL;
    out.headYawDelta8 = (byte) (w7 >>> 56);
    out.physicsContextMask64 = w8;
    out.residualDx = signExtend12((int) (w9 & 0xFFFL));
    out.residualDy = signExtend12((int) ((w9 >>> 12) & 0xFFFL));
    out.residualDz = signExtend12((int) ((w9 >>> 24) & 0xFFFL));
    out.regionMutationSeqLow28 = (int) ((w9 >>> 36) & 0x0FFF_FFFFL);
  }

  /** Reads only {@code serverTick: u40} from an {@code 80 B} slot without unpacking other words. */
  public static long readServerTick(ByteBuffer buf, int offset) {
    return unpackServerTick(buf.getLong(offset + 8));
  }
}
