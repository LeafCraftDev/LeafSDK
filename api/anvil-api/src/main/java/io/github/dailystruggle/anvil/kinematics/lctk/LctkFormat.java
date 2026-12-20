package io.github.dailystruggle.anvil.kinematics.lctk;

import io.github.dailystruggle.anvil.substrate.LeafSubstrateFormat;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * Binary format constants, enums, alignment helpers, {@code (72, 64)} {@code SEC-DED} framing,
 * and forbidden solid-stream guards for {@code LCTK-ICD-1.0} ({@code .lctk},
 * {@code goldleaf-ADR-057} {@code LCTK-01}, {@code LCTK-02}, {@code goldleaf-ADR-058}
 * {@code SUB-01}).
 *
 * <p>Reuses {@link LeafSubstrateFormat} global magics ({@code "LCTK"}, {@code "LCAC"},
 * {@code "LCWL"}, {@code "LCWB"}, {@code "LCGP"}, {@code "LCDI"}), {@code 256 B} alignment,
 * {@code SEC-DED}, and {@code CRC-32C} with zero Zstd, Zlib, or LZ4 solid blocks.</p>
 *
 * @governedBy goldleaf-ADR-057
 * @governedBy goldleaf-ADR-058
 * @governedBy anvil-api-ADR-009
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-012
 * @trace S-004
 */
public final class LctkFormat {

  /** Current {@code LCTK-ICD-1.0} container format version. */
  public static final int FORMAT_VERSION = 1;

  /** Canonical slab alignment ({@code 256 B}, {@code LCTK-02}). */
  public static final int SLAB_ALIGNMENT = LeafSubstrateFormat.SLAB_ALIGNMENT;

  /** File header magic ({@code "LCTK"}, Little-Endian). */
  public static final int MAGIC_LCTK = LeafSubstrateFormat.MAGIC_LCTK;

  /** Actor manifest slab magic ({@code "LCAC"}, resolves {@code LCAM} collision). */
  public static final int MAGIC_LCAC = LeafSubstrateFormat.MAGIC_LCAC;

  /** Linked world descriptor slab magic ({@code "LCWL"}). */
  public static final int MAGIC_LCWL = LeafSubstrateFormat.MAGIC_LCWL;

  /** Baked self-contained arena slab magic ({@code "LCWB"}). */
  public static final int MAGIC_LCWB = LeafSubstrateFormat.MAGIC_LCWB;

  /** Direct-readable off-heap SoA GOP slab magic ({@code "LCGP"}). */
  public static final int MAGIC_LCGP = LeafSubstrateFormat.MAGIC_LCGP;

  /** Duplicated head/tail ClipDirectory & ChapterIndex magic ({@code "LCDI"}). */
  public static final int MAGIC_LCDI = LeafSubstrateFormat.MAGIC_LCDI;

  public static final int GOP_TICKS_32 = 32;
  public static final int GOP_TICKS_64 = 64;
  public static final int DEFAULT_GOP_TICKS = GOP_TICKS_64;

  // --- Track IDs (LCTK-ICD-1.0 section 2) ---
  public static final int TRACK_POSE_3D = 0x01;
  public static final int TRACK_POSE_EXACT_RESIDUAL = 0x02;
  public static final int TRACK_ROTATION_GCD = 0x03;
  public static final int TRACK_INPUT_STATE = 0x04;
  public static final int TRACK_COMBAT_EXCHANGE = 0x05;
  public static final int TRACK_VISUAL_DIFF = 0x06;
  public static final int TRACK_BALLISTIC_TRAJECTORY = 0x07;
  public static final int TRACK_WORLD_DELTA_INLINE = 0x08;
  public static final int TRACK_ANNOTATION_MARKER = 0x09;
  public static final int TRACK_EXT_MIN = 0x10;
  public static final int TRACK_EXT_MAX = 0x7F;

  /** Fixed header payload size in bytes ({@code 192 B = 24 x long}, padded to {@code 256 B} with 24 B SEC-DED + 4 B CRC-32C). */
  public static final int FILE_HEADER_PAYLOAD_BYTES = 192;

  /** Total aligned file header slab size ({@code 256 B}). */
  public static final int FILE_HEADER_TOTAL_BYTES = 256;

  /** Clip fidelity mode ({@code LCTK-01}). */
  public enum FidelityMode {
    QUANTIZED_REPLAY(0),
    LOSSLESS_FORENSIC(1);

    private final int code;

    FidelityMode(int code) {
      this.code = code;
    }

    public int code() {
      return code;
    }

    public static FidelityMode fromCode(int code) {
      return switch (code) {
        case 0 -> QUANTIZED_REPLAY;
        case 1 -> LOSSLESS_FORENSIC;
        default -> throw new IllegalArgumentException("Unknown LCTK FidelityMode code: " + code);
      };
    }
  }

  /** World terrain linkage mode ({@code LCTK-04}). */
  public enum WorldMode {
    LINKED(0),
    BAKED_SELF_CONTAINED(1);

    private final int code;

    WorldMode(int code) {
      this.code = code;
    }

    public int code() {
      return code;
    }

    public static WorldMode fromCode(int code) {
      return switch (code) {
        case 0 -> LINKED;
        case 1 -> BAKED_SELF_CONTAINED;
        default -> throw new IllegalArgumentException("Unknown LCTK WorldMode code: " + code);
      };
    }
  }

  private LctkFormat() {}

  public static void validateGopTicks(int gopTicks) {
    if (gopTicks != GOP_TICKS_32 && gopTicks != GOP_TICKS_64) {
      throw new IllegalArgumentException(
          "gop-ticks must be in {32, 64}, got " + gopTicks);
    }
  }

  public static int align256(int size) {
    return LeafSubstrateFormat.alignSlabSize(size);
  }

  public static long align256(long size) {
    if (size < 0L) {
      throw new IllegalArgumentException("size must be >= 0, got " + size);
    }
    return (size + (SLAB_ALIGNMENT - 1L)) & ~(SLAB_ALIGNMENT - 1L);
  }

  public static long trackBit(int trackId) {
    if (trackId < 0 || trackId >= 64) {
      return 0L;
    }
    return 1L << trackId;
  }

  /**
   * Fails closed if {@code bytes} begins with a forbidden Zstd, Zlib/Deflate, or LZ4 solid
   * compression frame magic ({@code LCTK-01}, {@code S-004}).
   */
  public static void assertNoForbiddenSolidMagic(byte[] bytes) {
    Objects.requireNonNull(bytes, "bytes");
    if (LeafSubstrateFormat.containsForbiddenSolidStreamMagic(bytes, 0, bytes.length)) {
      throw new IllegalArgumentException(
          "Forbidden solid compression stream magic detected in LCTK payload (LCTK-01)");
    }
  }

  /**
   * Computes {@code (72, 64)} {@code SEC-DED} word parities and {@code CRC-32C} over a
   * multiple-of-8 payload and returns a {@code 256 B}-aligned Little-Endian buffer containing:
   * {@code [payload (payloadLen B)] [secDedParities (payloadLen/8 B)] [crc32c (4 B)] [zero pad]}.
   */
  public static byte[] encodeSecDedSlab(byte[] payload) {
    Objects.requireNonNull(payload, "payload");
    if ((payload.length & 7) != 0) {
      throw new IllegalArgumentException(
          "SEC-DED payload length must be a multiple of 8, got " + payload.length);
    }
    byte[] parities = LeafSubstrateFormat.computeWordSecDedParities(payload, 0, payload.length);
    int crc = LeafSubstrateFormat.crc32c(payload, 0, payload.length);
    int rawLen = payload.length + parities.length + 4;
    int alignedLen = align256(rawLen);
    byte[] out = new byte[alignedLen];
    System.arraycopy(payload, 0, out, 0, payload.length);
    System.arraycopy(parities, 0, out, payload.length, parities.length);
    wrapLe(out).putInt(payload.length + parities.length, crc);
    return out;
  }

  /**
   * Result of decoding and optionally repairing a {@code SEC-DED}-protected slab.
   */
  public record SecDedDecodeResult(byte[] payload, int singleBitRepairs) {}

  /**
   * Decodes a {@code SEC-DED}-protected slab produced by {@link #encodeSecDedSlab(byte[])},
   * repairing any single-bit flips per 64-bit word in place and verifying {@code CRC-32C}.
   * Throws {@link IllegalStateException} fail-closed on uncorrectable multi-bit corruption
   * ({@code LCTK-02}, {@code S-004}).
   */
  public static SecDedDecodeResult decodeAndHealSecDedSlab(byte[] slabBytes, int payloadLen) {
    Objects.requireNonNull(slabBytes, "slabBytes");
    if ((payloadLen & 7) != 0 || payloadLen <= 0) {
      throw new IllegalArgumentException("Invalid SEC-DED payloadLen: " + payloadLen);
    }
    int parityLen = payloadLen >>> 3;
    if (slabBytes.length < payloadLen + parityLen + 4) {
      throw new IllegalStateException("Truncated SEC-DED slab: " + slabBytes.length);
    }
    byte[] payload = new byte[payloadLen];
    byte[] parities = new byte[parityLen];
    System.arraycopy(slabBytes, 0, payload, 0, payloadLen);
    System.arraycopy(slabBytes, payloadLen, parities, 0, parityLen);
    int expectedCrc = LeafSubstrateFormat.readLeInt(slabBytes, payloadLen + parityLen);

    int repairs = LeafSubstrateFormat.healBytesWithSecDed(payload, 0, payload.length, parities);
    if (repairs < 0) {
      throw new IllegalStateException(
          "Uncorrectable multi-bit SEC-DED fault in LCTK control slab (LCTK-02)");
    }
    int actualCrc = LeafSubstrateFormat.crc32c(payload, 0, payload.length);
    if (actualCrc != expectedCrc) {
      throw new IllegalStateException(
          "CRC-32C mismatch after SEC-DED decode in LCTK control slab: expected=0x"
              + Integer.toHexString(expectedCrc)
              + " actual=0x"
              + Integer.toHexString(actualCrc));
    }
    return new SecDedDecodeResult(payload, repairs);
  }

  /** Creates a Little-Endian heap {@link ByteBuffer} wrapping {@code bytes}. */
  public static ByteBuffer wrapLe(byte[] bytes) {
    return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
  }
}
