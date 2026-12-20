package io.github.dailystruggle.anvil.kinematics;

import java.nio.ByteBuffer;

/**
 * Fixed-width {@code 40 B} ({@code 5 x long}, little-endian) off-heap non-combat velocity impulse
 * and outbound server teleport correlation record ({@code goldleaf-ADR-056} section 3.5).
 *
 * <p>Harmonizes {@code serverTick: u40} with {@link KinematicFrame80B} and
 * {@link CombatExchange80B}, links to {@code KinematicFrame80B} {@code w8} via
 * {@code impulseSeq12}, and validates reserved bits fail-closed ({@code S-004}).</p>
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-004
 */
public final class ImpulseTeleport40B {

  /** Exact byte stride of one impulse/teleport record ({@code 40 B}). */
  public static final int BYTES = 40;

  /** Number of 64-bit words per record. */
  public static final int LONGS = 5;

  // --- recordKind: u4 ---
  public static final int RECORD_KIND_IMPULSE = 0;
  public static final int RECORD_KIND_TELEPORT = 1;

  // --- impulseKind: u4 ---
  public static final int IMPULSE_KIND_NONE = 0;
  public static final int IMPULSE_KIND_EXPLOSION = 1;
  public static final int IMPULSE_KIND_WIND_CHARGE = 2;
  public static final int IMPULSE_KIND_PISTON = 3;
  public static final int IMPULSE_KIND_FISHING_ROD = 4;
  public static final int IMPULSE_KIND_RIPTIDE = 5;
  public static final int IMPULSE_KIND_PLUGIN_SET_VELOCITY = 6;
  public static final int IMPULSE_KIND_OTHER = 7;

  // --- flags4: u4 (bits 1..3 reserved 0) ---
  public static final int FLAG_ADDITIVE_IMPULSE = 1 << 0;
  public static final int VALID_FLAGS4_MASK = FLAG_ADDITIVE_IMPULSE;

  /** Sentinel {@code sourceActorSlotId} for environmental/world impulses. */
  public static final int SOURCE_ENVIRONMENTAL = 0xFFFF;

  private ImpulseTeleport40B() {}

  public static void writeImpulseTo(
      ByteBuffer buf,
      int offset,
      long issueNanoTime,
      long serverTick,
      int impulseKind,
      int impulseSeq12,
      int flags4,
      int outboundTransactionSeq,
      float vx,
      float vy,
      float vz,
      int sourceActorSlotId) {
    writeRaw(
        buf,
        offset,
        issueNanoTime,
        serverTick,
        RECORD_KIND_IMPULSE,
        impulseKind,
        impulseSeq12,
        flags4,
        outboundTransactionSeq,
        0,
        Float.floatToRawIntBits(vx),
        Float.floatToRawIntBits(vy),
        Float.floatToRawIntBits(vz),
        sourceActorSlotId,
        0);
  }

  public static void writeTeleportTo(
      ByteBuffer buf,
      int offset,
      long issueNanoTime,
      long serverTick,
      int impulseSeq12,
      int outboundTransactionSeq,
      int teleportId,
      int targetQx,
      int targetQy,
      int targetQz,
      int sourceActorSlotId,
      int relativeAxisMask) {
    writeRaw(
        buf,
        offset,
        issueNanoTime,
        serverTick,
        RECORD_KIND_TELEPORT,
        IMPULSE_KIND_NONE,
        impulseSeq12,
        0,
        outboundTransactionSeq,
        teleportId,
        targetQx,
        targetQy,
        targetQz,
        sourceActorSlotId,
        relativeAxisMask);
  }

  private static void writeRaw(
      ByteBuffer buf,
      int offset,
      long issueNanoTime,
      long serverTick,
      int recordKind,
      int impulseKind,
      int impulseSeq12,
      int flags4,
      int outboundTransactionSeq,
      int teleportId,
      int word3Low32,
      int word3High32,
      int word4Low32,
      int sourceActorSlotId,
      int relativeAxisMask) {
    if (recordKind != RECORD_KIND_IMPULSE && recordKind != RECORD_KIND_TELEPORT) {
      throw new IllegalArgumentException("Invalid recordKind: " + recordKind);
    }
    if (impulseKind < IMPULSE_KIND_NONE || impulseKind > IMPULSE_KIND_OTHER) {
      throw new IllegalArgumentException("Invalid impulseKind: " + impulseKind);
    }
    if ((flags4 & ~VALID_FLAGS4_MASK) != 0) {
      throw new IllegalArgumentException(
          "Reserved ImpulseTeleport40B flags4 bits must be 0, got 0x" + Integer.toHexString(flags4));
    }

    long it1 =
        (serverTick & KinematicFrame80B.SERVER_TICK_MASK)
            | ((recordKind & 0xFL) << 40)
            | ((impulseKind & 0xFL) << 44)
            | ((impulseSeq12 & 0xFFFL) << 48)
            | ((flags4 & 0xFL) << 60);
    long it2 =
        Integer.toUnsignedLong(outboundTransactionSeq) | (Integer.toUnsignedLong(teleportId) << 32);
    long it3 =
        Integer.toUnsignedLong(word3Low32) | (Integer.toUnsignedLong(word3High32) << 32);
    long it4 =
        Integer.toUnsignedLong(word4Low32)
            | ((sourceActorSlotId & 0xFFFFL) << 32)
            | ((relativeAxisMask & 0xFFL) << 48);

    buf.putLong(offset, issueNanoTime);
    buf.putLong(offset + 8, it1);
    buf.putLong(offset + 16, it2);
    buf.putLong(offset + 24, it3);
    buf.putLong(offset + 32, it4);
  }

  public static void readInto(
      ByteBuffer buf, int offset, long sequence, ImpulseTeleportCursor out) {
    long it0 = buf.getLong(offset);
    long it1 = buf.getLong(offset + 8);
    long it2 = buf.getLong(offset + 16);
    long it3 = buf.getLong(offset + 24);
    long it4 = buf.getLong(offset + 32);

    int flags4 = (int) ((it1 >>> 60) & 0xFL);
    int reserved8 = (int) ((it4 >>> 56) & 0xFFL);
    if ((flags4 & ~VALID_FLAGS4_MASK) != 0 || reserved8 != 0) {
      throw new IllegalStateException(
          "Corrupt ImpulseTeleport40B reserved bits: flags4=0x"
              + Integer.toHexString(flags4)
              + " reserved8=0x"
              + Integer.toHexString(reserved8));
    }

    out.sequence = sequence;
    out.issueNanoTime = it0;
    out.serverTick = it1 & KinematicFrame80B.SERVER_TICK_MASK;
    out.recordKind = (int) ((it1 >>> 40) & 0xFL);
    out.impulseKind = (int) ((it1 >>> 44) & 0xFL);
    out.impulseSeq12 = (int) ((it1 >>> 48) & 0xFFFL);
    out.flags4 = flags4;
    out.outboundTransactionSeq = (int) it2;
    out.teleportId = (int) (it2 >>> 32);
    out.rawWord3Low32 = (int) it3;
    out.rawWord3High32 = (int) (it3 >>> 32);
    out.rawWord4Low32 = (int) it4;
    out.sourceActorSlotId = (int) ((it4 >>> 32) & 0xFFFFL);
    out.relativeAxisMask = (int) ((it4 >>> 48) & 0xFFL);
  }
}
