package io.github.dailystruggle.anvil.pitr;

import io.github.dailystruggle.anvil.substrate.LeafSubstrateFormat;
import io.github.dailystruggle.anvil.substrate.LeafVoxelGeometry;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Wire constants, hardware {@code CRC-32C}, Extended Hamming {@code (72, 64)} {@code SEC-DED},
 * 3D Morton Z-order, VarInt/ZigZag primitives, atomic file persistence, and fail-closed
 * configuration bounds for the lossless 4D spatiotemporal {@code .lcp} archive ({@code LCP-ICD-1.0}).
 *
 * <p>Prohibits Zstd, Zlib solid streams, LZ4 solid blocks, and external trained compression
 * dictionaries across all data and control planes ({@code PITR-01}, {@code S-004}).</p>
 *
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace S-002
 * @trace S-004
 */
public final class LcpArchiveFormat {

  /** 4-byte magic for immutable data pool slabs ({@code "LCPB"}). */
  public static final int SLAB_MAGIC = LeafSubstrateFormat.MAGIC_LCP_SLAB;

  /** 8-byte magic for duplicated {@code PitrEpochMap} checkpoints ({@code "LCP_MAP1"}). */
  public static final long EPOCH_MAP_MAGIC = LeafSubstrateFormat.MAGIC_LCP_EPOCH_MAP;

  /** 4-byte magic for atomic {@code pitr-head.meta} files ({@code "LCPH"}). */
  public static final int HEAD_MAGIC = LeafSubstrateFormat.MAGIC_LCP_HEAD;

  /** Current {@code LCP-ICD-1.0} binary format version. */
  public static final int FORMAT_VERSION = 1;

  /** Alignment stride for self-describing slab reverse-scan recovery ({@code 64 B}, cache-line aligned). */
  public static final int SLAB_ALIGNMENT = 64;

  /** Fixed header length of each {@code "LCPB"} data slab ({@code 48 B}). */
  public static final int SLAB_HEADER_BYTES = 48;

  /** Fail-closed upper bound on a single data slab payload ({@code 16 MiB}). */
  public static final int MAX_SLAB_BYTES = 16 * 1024 * 1024;

  /** Maximum dirty octants allowed in a star-anchored {@code SectionMerkleNode} delta. */
  public static final int MAX_STAR_DELTA_OCTANTS = 16;

  /** Maximum ratio of delta payload length to anchor payload length before re-anchoring. */
  public static final double MAX_DELTA_ANCHOR_RATIO = 0.65;

  /** Layer 0: Voxel sections, biomes, sky &amp; block light ({@code region/}). */
  public static final int LAYER_VOXEL = 0;

  /** Layer 1: Block entities, scheduled ticks, post-processing, structures. */
  public static final int LAYER_BLOCK_ENTITY_TICK = 1;

  /** Layer 2: Entities and Points of Interest ({@code entities/}, {@code poi/}). */
  public static final int LAYER_ENTITY_POI = 2;

  /** Layer 3: Lossless dictionary-coded playerdata ({@code playerdata/}). */
  public static final int LAYER_PLAYERDATA = 3;

  public static final int CODEC_UNIFORM_INLINE = 0;
  public static final int CODEC_LCA_V3_RANK_EXCLUDED = 1;
  public static final int CODEC_LCA_V3_GRAY_BITPLANES = 2;
  public static final int CODEC_VOXEL_DELTA_4D = 3;
  public static final int CODEC_COLUMNAR_BE_TICK = 4;
  public static final int CODEC_DICT_NBT_SNAPSHOT = 5;
  public static final int CODEC_DICT_NBT_DIFF = 6;
  public static final int CODEC_MERKLE_OCTANT = 7;
  public static final int CODEC_MERKLE_SECTION = 8;
  public static final int CODEC_CHUNK_MERKLE_ROOT = 9;
  public static final int CODEC_OCTANT_BUNDLE = 10;
  public static final int CODEC_FLAT_SECTION = 11;

  /** Self-healing XOR erasure parity stripe slab covering up to {@link #DEFAULT_PARITY_STRIPE_K} slabs. */
  public static final int CODEC_PARITY_XOR = 12;

  /** Packed per-epoch table of up to 256 {@link #CODEC_CHUNK_MERKLE_ROOT} entries sharing one slab. */
  public static final int CODEC_CHUNK_ROOT_TABLE = 13;

  /** Default number of data slabs protected by each {@link #CODEC_PARITY_XOR} parity slab. */
  public static final int DEFAULT_PARITY_STRIPE_K = 16;

  /** Forbidden solid-stream magic prefixes checked by fail-closed verification ({@code PITR-01}). */
  public static final int MAGIC_ZSTD_LE = LeafSubstrateFormat.MAGIC_ZSTD_LE;

  public static final int MAGIC_LZ4_FRAME_LE = LeafSubstrateFormat.MAGIC_LZ4_FRAME_LE;

  private LcpArchiveFormat() {}

  /** Retention tier classification for {@code PitrEpochMap} checkpoints ({@code PITR-06}). */
  public enum EpochTier {
    HOT(0),
    WARM(1),
    COLD(2);

    private final int code;

    EpochTier(int code) {
      this.code = code;
    }

    public int code() {
      return code;
    }

    public static EpochTier fromCode(int code) throws LcpCorruptionException {
      return switch (code) {
        case 0 -> HOT;
        case 1 -> WARM;
        case 2 -> COLD;
        default -> throw new LcpCorruptionException("Unknown LCP epoch tier code: " + code);
      };
    }
  }

  /** Container anti-dupe policy enforced during live surgical restores ({@code PITR-07}). */
  public enum ContainerPolicy {
    QUARANTINE_DIFF("quarantine-diff"),
    SKIP_CONTAINERS("skip-containers"),
    PAIRED_PLAYERDATA("paired-playerdata"),
    FORCE_WITH_AUDIT("force-with-audit");

    private final String configName;

    ContainerPolicy(String configName) {
      this.configName = configName;
    }

    public String configName() {
      return configName;
    }

    public static ContainerPolicy parse(String raw) {
      if (raw == null) {
        throw new IllegalArgumentException("container-policy must not be null");
      }
      String norm = raw.trim().toLowerCase(java.util.Locale.ROOT);
      for (ContainerPolicy policy : values()) {
        if (policy.configName.equals(norm)) {
          return policy;
        }
      }
      throw new IllegalArgumentException("Unsupported container-policy: " + raw);
    }
  }

  /** Fail-closed configuration bounds matching {@code goldleaf-ADR-054} section 7 ({@code S-004}). */
  public record PitrConfig(
      int hotEpochIntervalSeconds,
      int hotRetentionHours,
      int warmEpochIntervalMinutes,
      int warmRetentionDays,
      int coldRetentionDays,
      int maxArchiveGb,
      int maxWriteMbps,
      int flushBatchKb,
      int segmentMaxMb,
      double compactDeadRatio,
      ContainerPolicy defaultContainerPolicy) {

    public PitrConfig {
      if (hotEpochIntervalSeconds < 60 || hotEpochIntervalSeconds > 900) {
        throw new IllegalArgumentException(
            "hotEpochIntervalSeconds must be in [60, 900], got: " + hotEpochIntervalSeconds);
      }
      if (hotRetentionHours < 1) {
        throw new IllegalArgumentException("hotRetentionHours must be >= 1");
      }
      if (warmEpochIntervalMinutes < 1 || warmEpochIntervalMinutes * 60 < hotEpochIntervalSeconds) {
        throw new IllegalArgumentException(
            "warmEpochIntervalMinutes * 60 must be >= hotEpochIntervalSeconds");
      }
      if (warmRetentionDays < 0) {
        throw new IllegalArgumentException("warmRetentionDays must be >= 0");
      }
      if (coldRetentionDays < 0) {
        throw new IllegalArgumentException("coldRetentionDays must be >= 0");
      }
      if (maxArchiveGb < 1) {
        throw new IllegalArgumentException("maxArchiveGb must be >= 1");
      }
      if (maxWriteMbps < 1) {
        throw new IllegalArgumentException("maxWriteMbps must be >= 1");
      }
      if (flushBatchKb < 256) {
        throw new IllegalArgumentException(
            "flushBatchKb must be >= 256 KiB (ADR-043 E3-A WAF guard), got: " + flushBatchKb);
      }
      if (segmentMaxMb < 16 || segmentMaxMb > 1024) {
        throw new IllegalArgumentException(
            "segmentMaxMb must be in [16, 1024], got: " + segmentMaxMb);
      }
      if (!Double.isFinite(compactDeadRatio)
          || compactDeadRatio < 0.10
          || compactDeadRatio > 0.85) {
        throw new IllegalArgumentException(
            "compactDeadRatio must be in [0.10, 0.85], got: " + compactDeadRatio);
      }
      Objects.requireNonNull(defaultContainerPolicy, "defaultContainerPolicy");
    }

    public static PitrConfig defaults() {
      return new PitrConfig(
          300, 24, 60, 14, 30, 64, 16, 1024, 128, 0.40, ContainerPolicy.QUARANTINE_DIFF);
    }

    public long segmentMaxBytes() {
      return (long) segmentMaxMb * 1024L * 1024L;
    }

    public long maxArchiveBytes() {
      return (long) maxArchiveGb * 1024L * 1024L * 1024L;
    }

    public int flushBatchBytes() {
      return flushBatchKb * 1024;
    }
  }

  /** Structured fault record reported when Tier 4 quarantines a corrupt slab or octant. */
  public record LcpFault(
      int layerId,
      String worldId,
      int regionX,
      int regionZ,
      int chunkLocalIdx,
      int sectionY,
      int octantIdx,
      long epochId,
      long sourceBlockId,
      String detail) {}

  /** Outcome of Extended Hamming {@code (72, 64)} {@code SEC-DED} verification. */
  public record SecDedOutcome(long value, boolean singleBitRepaired, boolean doubleBitError) {}

  /** 128-bit SHA-256 content fingerprint eliminating write-path dedup verification disk reads. */
  public record Hash128(long hi, long lo) {}

  /** Computes a 128-bit SHA-256 content fingerprint over a raw byte slice ({@code DSN-1}). */
  public static Hash128 contentHash128(byte[] data, int off, int len) {
    LeafSubstrateFormat.Hash128 h = LeafSubstrateFormat.contentHash128(data, off, len);
    return new Hash128(h.hi(), h.lo());
  }

  /** Computes a 128-bit SHA-256 content fingerprint bound to slab envelope metadata and payload. */
  public static Hash128 contentHash128(
      int layerId, int codecKind, long anchorBlockId, int dictEpochId, byte[] payload) {
    byte[] hdr = new byte[20];
    ByteBuffer bb = ByteBuffer.wrap(hdr).order(ByteOrder.LITTLE_ENDIAN);
    bb.putInt(layerId);
    bb.putInt(codecKind);
    bb.putLong(anchorBlockId);
    bb.putInt(dictEpochId);
    LeafSubstrateFormat.Hash128 h =
        LeafSubstrateFormat.contentHash128(hdr, 0, hdr.length, payload, 0, payload.length);
    return new Hash128(h.hi(), h.lo());
  }

  /** Fail-closed exception thrown on uncorrectable {@code LCP-ICD-1.0} corruption ({@code S-004}). */
  public static final class LcpCorruptionException extends IOException {
    private static final long serialVersionUID = 1L;

    public LcpCorruptionException(String message) {
      super(message);
    }

    public LcpCorruptionException(String message, Throwable cause) {
      super(message, cause);
    }
  }

  /** Computes hardware-accelerated {@code CRC-32C} (Castagnoli) over a byte slice. */
  public static int crc32c(byte[] data, int off, int len) {
    return LeafSubstrateFormat.crc32c(data, off, len);
  }

  /** Computes {@code CRC-32C} over header prefix bytes concatenated with payload bytes. */
  public static int crc32c(byte[] header, int hOff, int hLen, byte[] payload, int pOff, int pLen) {
    return LeafSubstrateFormat.crc32c(header, hOff, hLen, payload, pOff, pLen);
  }

  /** Computes a 64-bit SplitMix-avalanched content hash over a payload slice. */
  public static long contentHash64(byte[] data, int off, int len) {
    long h = 0x9E3779B97F4A7C15L ^ ((long) len * 0xBF58476D1CE4E5B9L);
    int i = off;
    int end = off + len;
    while (i + 8 <= end) {
      long v =
          ((long) data[i] & 0xFFL)
              | (((long) data[i + 1] & 0xFFL) << 8)
              | (((long) data[i + 2] & 0xFFL) << 16)
              | (((long) data[i + 3] & 0xFFL) << 24)
              | (((long) data[i + 4] & 0xFFL) << 32)
              | (((long) data[i + 5] & 0xFFL) << 40)
              | (((long) data[i + 6] & 0xFFL) << 48)
              | (((long) data[i + 7] & 0xFFL) << 56);
      h = mix64(h ^ mix64(v));
      i += 8;
    }
    long tail = 0L;
    int shift = 0;
    while (i < end) {
      tail |= ((long) data[i++] & 0xFFL) << shift;
      shift += 8;
    }
    if (shift > 0) {
      h = mix64(h ^ mix64(tail));
    }
    return mix64(h);
  }

  /** SplitMix64 finalizer (Steele, Lea, Flood 2014). */
  public static long mix64(long z) {
    long x = z + 0x9E3779B97F4A7C15L;
    x = (x ^ (x >>> 30)) * 0xBF58476D1CE4E5B9L;
    x = (x ^ (x >>> 27)) * 0x94D049BB133111EBL;
    return x ^ (x >>> 31);
  }

  /** Encodes the 8-bit Extended Hamming {@code (72, 64)} {@code SEC-DED} parity byte. */
  public static byte encodeSecDedParity8(long word) {
    return LeafSubstrateFormat.encodeSecDedParity8(word);
  }

  /**
   * Verifies a 64-bit word against its 8-bit {@code SEC-DED} parity byte, repairing any single-bit
   * flip in either the 64-bit word or the 8-bit parity byte and flagging any double-bit error
   * ({@code PITR-04}).
   */
  public static SecDedOutcome decodeSecDed64(long word, byte storedParityByte) {
    LeafSubstrateFormat.SecDedResult res =
        LeafSubstrateFormat.decodeSecDed64(word, storedParityByte);
    return new SecDedOutcome(res.value(), res.singleBitRepaired(), res.doubleBitError());
  }

  /**
   * Batch-encodes {@code count} 64-bit words into {@code count * 9} little-endian
   * {@code SEC-DED (72, 64)} bytes, delegating to {@link LcpNativeCodecSpi} when active with
   * automatic bit-exact pure-Java fallback ({@code goldleaf-ADR-028}, {@code PITR-04}).
   */
  public static void secDedEncodeBatch(long[] words, int count, byte[] out9ByteWords) {
    if (count < 0 || words.length < count || out9ByteWords.length < count * 9) {
      throw new IllegalArgumentException("Invalid SEC-DED encode batch bounds: count=" + count);
    }
    if (count == 0) {
      return;
    }
    LcpNativeCodecSpi spi = LcpNativeCodecSpi.active();
    if (spi != null) {
      int st = spi.secDedEncodeBatch(words, count, out9ByteWords);
      if (st == LcpNativeCodecSpi.STATUS_OK) {
        return;
      }
      if (st == LcpNativeCodecSpi.STATUS_INVALID_INPUT) {
        throw new IllegalArgumentException("LcpNativeCodecSpi rejected SEC-DED encode batch");
      }
    }
    for (int i = 0; i < count; i++) {
      long w = words[i];
      int off = i * 9;
      out9ByteWords[off] = (byte) w;
      out9ByteWords[off + 1] = (byte) (w >>> 8);
      out9ByteWords[off + 2] = (byte) (w >>> 16);
      out9ByteWords[off + 3] = (byte) (w >>> 24);
      out9ByteWords[off + 4] = (byte) (w >>> 32);
      out9ByteWords[off + 5] = (byte) (w >>> 40);
      out9ByteWords[off + 6] = (byte) (w >>> 48);
      out9ByteWords[off + 7] = (byte) (w >>> 56);
      out9ByteWords[off + 8] = encodeSecDedParity8(w);
    }
  }

  /**
   * Batch-decodes and self-heals {@code count} 9-byte little-endian {@code SEC-DED (72, 64)} words
   * into {@code outWords[0 .. count)}, returning the count of single-bit flips repaired and throwing
   * {@link LcpCorruptionException} on any uncorrectable double-bit error (DED).
   */
  public static int secDedDecodeBatch(byte[] in9ByteWords, int count, long[] outWords)
      throws LcpCorruptionException {
    if (count < 0 || in9ByteWords.length < count * 9 || outWords.length < count) {
      throw new LcpCorruptionException("Invalid SEC-DED decode batch bounds: count=" + count);
    }
    if (count == 0) {
      return 0;
    }
    LcpNativeCodecSpi spi = LcpNativeCodecSpi.active();
    if (spi != null) {
      int[] corrected1 = new int[1];
      int st = spi.secDedDecodeBatch(in9ByteWords, count, outWords, corrected1);
      if (st == LcpNativeCodecSpi.STATUS_OK) {
        return corrected1[0];
      }
      if (st == LcpNativeCodecSpi.STATUS_INVALID_INPUT) {
        throw new LcpCorruptionException(
            "Uncorrectable double-bit error (DED) in SEC-DED batch decode");
      }
    }
    int corrected = 0;
    for (int i = 0; i < count; i++) {
      int off = i * 9;
      long word =
          ((long) in9ByteWords[off] & 0xFFL)
              | (((long) in9ByteWords[off + 1] & 0xFFL) << 8)
              | (((long) in9ByteWords[off + 2] & 0xFFL) << 16)
              | (((long) in9ByteWords[off + 3] & 0xFFL) << 24)
              | (((long) in9ByteWords[off + 4] & 0xFFL) << 32)
              | (((long) in9ByteWords[off + 5] & 0xFFL) << 40)
              | (((long) in9ByteWords[off + 6] & 0xFFL) << 48)
              | (((long) in9ByteWords[off + 7] & 0xFFL) << 56);
      SecDedOutcome out = decodeSecDed64(word, in9ByteWords[off + 8]);
      if (out.doubleBitError()) {
        throw new LcpCorruptionException(
            "Uncorrectable double-bit error (DED) in section SEC-DED header");
      }
      if (out.singleBitRepaired()) {
        corrected++;
      }
      outWords[i] = out.value();
    }
    return corrected;
  }

  /** Encodes a {@code 4x4x4} octant voxel coordinate {@code (x, y, z)} into 3D Morton Z-order. */
  public static int morton3D(int x, int y, int z) {
    return LeafVoxelGeometry.morton3D(x, y, z);
  }

  /** Decodes local X ({@code 0..3}) from a 6-bit 3D Morton index. */
  public static int mortonX(int m) {
    return LeafVoxelGeometry.mortonX(m);
  }

  /** Decodes local Y ({@code 0..3}) from a 6-bit 3D Morton index. */
  public static int mortonY(int m) {
    return LeafVoxelGeometry.mortonY(m);
  }

  /** Decodes local Z ({@code 0..3}) from a 6-bit 3D Morton index. */
  public static int mortonZ(int m) {
    return LeafVoxelGeometry.mortonZ(m);
  }

  /** Rounds {@code size} up to the next {@link #SLAB_ALIGNMENT} ({@code 64 B}) boundary. */
  public static int alignSlabSize(int size) {
    if (size < 0) {
      throw new IllegalArgumentException("size must be >= 0: " + size);
    }
    return (size + SLAB_ALIGNMENT - 1) & ~(SLAB_ALIGNMENT - 1);
  }

  /** Returns {@code true} if {@code data} begins with a forbidden Zstd or LZ4 frame magic. */
  public static boolean hasForbiddenCompressionMagic(byte[] data, int off, int len) {
    return LeafSubstrateFormat.hasForbiddenZstdOrLz4Magic(data, off, len);
  }

  public static void writeVarInt(ByteArrayOutputStream out, int value) {
    int v = value;
    while ((v & ~0x7F) != 0) {
      out.write((v & 0x7F) | 0x80);
      v >>>= 7;
    }
    out.write(v);
  }

  public static void writeZigZagVarInt(ByteArrayOutputStream out, int value) {
    writeVarInt(out, (value << 1) ^ (value >> 31));
  }

  public static void writeVarLong(ByteArrayOutputStream out, long value) {
    long v = value;
    while ((v & ~0x7FL) != 0L) {
      out.write((int) ((v & 0x7FL) | 0x80L));
      v >>>= 7;
    }
    out.write((int) v);
  }

  public static void writeZigZagVarLong(ByteArrayOutputStream out, long value) {
    writeVarLong(out, (value << 1) ^ (value >> 63));
  }

  public static int readVarInt(ByteBuffer buf) throws LcpCorruptionException {
    int result = 0;
    int shift = 0;
    while (shift < 35) {
      if (!buf.hasRemaining()) {
        throw new LcpCorruptionException("Truncated VarInt");
      }
      int b = buf.get() & 0xFF;
      result |= (b & 0x7F) << shift;
      if ((b & 0x80) == 0) {
        return result;
      }
      shift += 7;
    }
    throw new LcpCorruptionException("VarInt exceeded 5 bytes");
  }

  public static int readZigZagVarInt(ByteBuffer buf) throws LcpCorruptionException {
    int raw = readVarInt(buf);
    return (raw >>> 1) ^ -(raw & 1);
  }

  public static long readVarLong(ByteBuffer buf) throws LcpCorruptionException {
    long result = 0L;
    int shift = 0;
    while (shift < 70) {
      if (!buf.hasRemaining()) {
        throw new LcpCorruptionException("Truncated VarLong");
      }
      int b = buf.get() & 0xFF;
      result |= (long) (b & 0x7F) << shift;
      if ((b & 0x80) == 0) {
        return result;
      }
      shift += 7;
    }
    throw new LcpCorruptionException("VarLong exceeded 10 bytes");
  }

  public static long readZigZagVarLong(ByteBuffer buf) throws LcpCorruptionException {
    long raw = readVarLong(buf);
    return (raw >>> 1) ^ -(raw & 1L);
  }

  public static void writeLeInt(ByteArrayOutputStream out, int v) {
    out.write(v & 0xFF);
    out.write((v >>> 8) & 0xFF);
    out.write((v >>> 16) & 0xFF);
    out.write((v >>> 24) & 0xFF);
  }

  public static void writeLeLong(ByteArrayOutputStream out, long v) {
    for (int s = 0; s < 64; s += 8) {
      out.write((int) ((v >>> s) & 0xFFL));
    }
  }

  /**
   * Atomically writes {@code bytes} to {@code target} via a sibling temp file, {@code force(true)},
   * and {@link java.nio.file.StandardCopyOption#ATOMIC_MOVE} ({@code S-002}, {@code S-004}).
   */
  public static void writeAtomicFile(Path target, byte[] bytes) throws IOException {
    LeafSubstrateFormat.writeAtomicFile(target, bytes, true);
  }

  public static void writeAtomicFile(Path target, byte[] bytes, boolean fsync) throws IOException {
    LeafSubstrateFormat.writeAtomicFile(target, bytes, fsync);
  }

  public static void syncFile(Path target) throws IOException {
    LeafSubstrateFormat.syncFile(target);
  }

  /** Creates a little-endian {@link ByteBuffer} wrapping {@code bytes}. */
  public static ByteBuffer wrapLe(byte[] bytes) {
    return LeafSubstrateFormat.wrapLe(bytes);
  }
}
