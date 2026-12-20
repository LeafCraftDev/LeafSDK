package io.github.dailystruggle.anvil.kinematics;

import java.nio.ByteBuffer;

/**
 * Compact cache-line-aligned off-heap kinematic frame layout ({@code 8 x long = 64 B},
 * little-endian) storing {@code Q12} ({@code 1/4096} block = {@code 0.244 mm}) coordinates
 * relative to a ring slab anchor and 16-bit rotations when {@code lossless-residuals = false}
 * ({@code goldleaf-ADR-056} section 3.2).
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-004
 */
public final class KinematicFrame64B {

  /** Exact byte stride of one compact frame slot ({@code 64 B}). */
  public static final int BYTES = 64;

  /** Number of 64-bit words per compact frame slot. */
  public static final int LONGS = 8;

  /** Fixed-point {@code Q12} scale ({@code 1/4096} block). */
  public static final double Q12_SCALE = 4096.0;

  public static final int QY_MIN = -(1 << 23);
  public static final int QY_MAX = (1 << 23) - 1;

  private KinematicFrame64B() {}

  public static int quantizeQ12(double coord, double anchor) {
    long q = Math.round((coord - anchor) * Q12_SCALE);
    if (q < Integer.MIN_VALUE) {
      return Integer.MIN_VALUE;
    }
    if (q > Integer.MAX_VALUE) {
      return Integer.MAX_VALUE;
    }
    return (int) q;
  }

  public static int quantizeQ12Signed24(double coord, double anchor) {
    long q = Math.round((coord - anchor) * Q12_SCALE);
    if (q < QY_MIN) {
      return QY_MIN;
    }
    if (q > QY_MAX) {
      return QY_MAX;
    }
    return (int) q;
  }

  public static double dequantizeQ12(int q12, double anchor) {
    return anchor + (q12 / Q12_SCALE);
  }

  public static int signExtend24(int raw24) {
    return (raw24 << 8) >> 8;
  }

  public static int quantizeYawU16(float yawDeg) {
    double normalized = yawDeg % 360.0;
    if (normalized < 0.0) {
      normalized += 360.0;
    }
    return (int) Math.round(normalized * (65536.0 / 360.0)) & 0xFFFF;
  }

  public static float dequantizeYawU16(int yawU16) {
    return (float) ((yawU16 & 0xFFFF) * (360.0 / 65536.0));
  }

  public static int quantizePitchU16(float pitchDeg) {
    double clamped = Math.max(-90.0, Math.min(90.0, pitchDeg));
    return (int) Math.round(((clamped + 90.0) / 180.0) * 65535.0) & 0xFFFF;
  }

  public static float dequantizePitchU16(int pitchU16) {
    return (float) ((((pitchU16 & 0xFFFF) / 65535.0) * 180.0) - 90.0);
  }

  public static void writeTo(
      ByteBuffer buf,
      int offset,
      double anchorX,
      double anchorY,
      double anchorZ,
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
    int effectiveFlags = frameFlags & ~KinematicFrame80B.FLAG_LOSSLESS_NATIVE;
    int qx = quantizeQ12(x, anchorX);
    int qz = quantizeQ12(z, anchorZ);
    int qy = quantizeQ12Signed24(y, anchorY);
    int yawU16 = quantizeYawU16(yaw);
    int pitchU16 = quantizePitchU16(pitch);

    long w2 = Integer.toUnsignedLong(qx) | (Integer.toUnsignedLong(qz) << 32);
    long w3 =
        (qy & 0xFF_FFFFL)
            | ((yawU16 & 0xFFFFL) << 24)
            | ((pitchU16 & 0xFFFFL) << 40)
            | (Byte.toUnsignedLong(headYawDelta8) << 56);

    buf.putLong(offset, arrivalNanoTime);
    buf.putLong(offset + 8, KinematicFrame80B.packW1(serverTick, actorSlotId, actorKind, effectiveFlags));
    buf.putLong(offset + 16, w2);
    buf.putLong(offset + 24, w3);
    buf.putLong(offset + 32, KinematicFrame80B.packW6(ackedTransactionSeq, rttMicros, rttJitterMicros));
    buf.putLong(offset + 40, KinematicFrame80B.packW7(inputAndPoseMask56, headYawDelta8));
    buf.putLong(offset + 48, physicsContextMask64);
    buf.putLong(
        offset + 56,
        KinematicFrame80B.packW9(residualDx, residualDy, residualDz, regionMutationSeqLow28));
  }

  public static void readInto(
      ByteBuffer buf,
      int offset,
      long sequence,
      double anchorX,
      double anchorY,
      double anchorZ,
      KinematicFrameCursor out) {
    long w0 = buf.getLong(offset);
    long w1 = buf.getLong(offset + 8);
    long w2 = buf.getLong(offset + 16);
    long w3 = buf.getLong(offset + 24);
    long w4 = buf.getLong(offset + 32);
    long w5 = buf.getLong(offset + 40);
    long w6 = buf.getLong(offset + 48);
    long w7 = buf.getLong(offset + 56);

    int qx = (int) w2;
    int qz = (int) (w2 >>> 32);
    int qy = signExtend24((int) (w3 & 0xFF_FFFFL));
    int yawU16 = (int) ((w3 >>> 24) & 0xFFFFL);
    int pitchU16 = (int) ((w3 >>> 40) & 0xFFFFL);

    out.sequence = sequence;
    out.arrivalNanoTime = w0;
    out.serverTick = KinematicFrame80B.unpackServerTick(w1);
    out.actorSlotId = KinematicFrame80B.unpackActorSlotId(w1);
    out.actorKind = KinematicFrame80B.unpackActorKind(w1);
    out.frameFlags = KinematicFrame80B.unpackFrameFlags(w1);
    out.x = dequantizeQ12(qx, anchorX);
    out.y = dequantizeQ12(qy, anchorY);
    out.z = dequantizeQ12(qz, anchorZ);
    out.yaw = dequantizeYawU16(yawU16);
    out.pitch = dequantizePitchU16(pitchU16);
    out.ackedTransactionSeq = (int) w4;
    out.rttMicros = (int) ((w4 >>> 32) & 0xF_FFFFL);
    out.rttJitterMicros = (int) ((w4 >>> 52) & 0xFFFL);
    out.inputAndPoseMask56 = w5 & 0x00FF_FFFF_FFFF_FFFFL;
    out.headYawDelta8 = (byte) (w3 >>> 56);
    out.physicsContextMask64 = w6;
    out.residualDx = KinematicFrame80B.signExtend12((int) (w7 & 0xFFFL));
    out.residualDy = KinematicFrame80B.signExtend12((int) ((w7 >>> 12) & 0xFFFL));
    out.residualDz = KinematicFrame80B.signExtend12((int) ((w7 >>> 24) & 0xFFFL));
    out.regionMutationSeqLow28 = (int) ((w7 >>> 36) & 0x0FFF_FFFFL);
  }

  /** Reads only {@code serverTick: u40} from a {@code 64 B} slot. */
  public static long readServerTick(ByteBuffer buf, int offset) {
    return KinematicFrame80B.unpackServerTick(buf.getLong(offset + 8));
  }
}
