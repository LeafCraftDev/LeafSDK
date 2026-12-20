package io.github.dailystruggle.anvil.substrate;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.zip.CRC32C;

/**
 * Tier 0 Shared LeafCraft Storage Substrate wire primitives ({@code SUBSTRATE-ICD-1.0}):
 * conflict-free global container magic registry, unified 8x256 LUT Extended Hamming
 * {@code (72, 64)} {@code SEC-DED}, hardware {@code CRC-32C}, stateless per-call 128-bit
 * {@code SHA-256} content hashing ({@code DSN-1}), forbidden solid-stream prefix checks,
 * {@code 256 B} slab alignment, and atomic file persistence.
 *
 * <p>This class is a leaf Tier 0 dependency with zero imports from {@code anvil},
 * {@code anvil.pitr}, or {@code anvil.audit} ({@code ADR-115}).</p>
 *
 * @governedBy anvil-api-ADR-009
 * @governedBy goldleaf-ADR-058
 * @governedBy ADR-115
 * @trace REQ-RTP-S-002
 * @trace REQ-RTP-S-004
 * @trace S-002
 * @trace S-004
 */
public final class LeafSubstrateFormat {

  /** Current {@code SUBSTRATE-ICD-1.0} binary format version. */
  public static final int SUBSTRATE_VERSION = 1;

  /** Canonical alignment stride for self-describing slabs across all planes ({@code 256 B}). */
  public static final int SLAB_ALIGNMENT = 256;

  // --- Global 8-byte Container Magic Registry (SUBSTRATE-ICD-1.0 section 2.1) ---

  /** Live {@code .lca} superblock magic ({@code "LCA_V001"}, Big-Endian). */
  public static final long MAGIC_LCA_SUPERBLOCK = 0x4C43415F_56303031L;

  /** Live {@code .lca} footer canary ({@code "LCA1_END"}, Big-Endian). */
  public static final long MAGIC_LCA_FOOTER = 0x4C434131_5F454E44L;

  /** PITR {@code .lcpm} duplicated epoch map magic ({@code "LCP_MAP1"}, Little-Endian). */
  public static final long MAGIC_LCP_EPOCH_MAP = 0x4C43505F_4D415031L;

  // --- Global 4-byte Container Magic Registry (SUBSTRATE-ICD-1.0 section 2.1) ---

  /** Host sequential WAL record magic ({@code "GWAL"}, Little-Endian). */
  public static final int MAGIC_GWAL = 0x4757414C;

  /** PITR {@code .lcpb} data slab magic ({@code "LCPB"}, Little-Endian). */
  public static final int MAGIC_LCP_SLAB = 0x4C435042;

  /** PITR {@code pitr-head.meta} magic ({@code "LCPH"}, Little-Endian). */
  public static final int MAGIC_LCP_HEAD = 0x4C435048;

  /** Audit {@code .lcau} immutable data segment magic ({@code "LCAU"}, Little-Endian). */
  public static final int MAGIC_LCAU = 0x4C434155;

  /** Audit {@code .lcax} rebuildable sidecar magic ({@code "LCAX"}, Little-Endian). */
  public static final int MAGIC_LCAX = 0x4C434158;

  /** Audit {@code .lcaz} zone map magic ({@code "LCAZ"}, Little-Endian). */
  public static final int MAGIC_LCAZ = 0x4C43415A;

  /** Audit {@code meta.lcam} metadata pool magic ({@code "LCAM"}, exclusive, Little-Endian). */
  public static final int MAGIC_LCAM = 0x4C43414D;

  /** Kinematic clip {@code .lctk} file header magic ({@code "LCTK"}, Little-Endian). */
  public static final int MAGIC_LCTK = 0x4C43544B;

  /** Kinematic clip {@code ActorManifest} slab magic ({@code "LCAC"}, resolves {@code LCAM}). */
  public static final int MAGIC_LCAC = 0x4C434143;

  /** Kinematic clip {@code WorldLinkDescriptor} slab magic ({@code "LCWL"}, Little-Endian). */
  public static final int MAGIC_LCWL = 0x4C43574C;

  /** Kinematic clip {@code BakedArena} slab magic ({@code "LCWB"}, Little-Endian). */
  public static final int MAGIC_LCWB = 0x4C435742;

  /** Kinematic clip off-heap SoA GOP slab magic ({@code "LCGP"}, Little-Endian). */
  public static final int MAGIC_LCGP = 0x4C434750;

  /** Kinematic clip duplicated tail directory magic ({@code "LCDI"}, Little-Endian). */
  public static final int MAGIC_LCDI = 0x4C434449;

  /** Tier 0 shared {@code world-registry.meta} magic ({@code "LCWR"}, Little-Endian). */
  public static final int MAGIC_LCWR = 0x4C435752;

  /** Tier 0 shared {@code actor-registry.meta} magic ({@code "LCAR"}, Little-Endian). */
  public static final int MAGIC_LCAR = 0x4C434152;

  /** Tier 0 shared {@code LeafBlobPool} slab magic ({@code "LCBP"}, Little-Endian). */
  public static final int MAGIC_LCBP = 0x4C434250;

  // --- Unified GWAL Typed Record Kinds (goldleaf-ADR-058 SUB-05, SUBSTRATE-ICD-1.0) ---

  /** {@code GWAL} typed record kind for live {@code .lca} chunk delta replication ({@code 0x01}). */
  public static final byte GWAL_KIND_LCA_DELTA = 0x01;

  /** {@code GWAL} typed record kind for {@code .lcp} PITR snapshot/playerdata ingest ({@code 0x02}). */
  public static final byte GWAL_KIND_LCP_EPOCH = 0x02;

  /** {@code GWAL} typed record kind for {@code .lcau} SoA causal audit batch ingest ({@code 0x03}). */
  public static final byte GWAL_KIND_LCAU_BATCH = 0x03;

  /** {@code GWAL} typed record kind for {@code .lctk} kinematic clip GOP fragment ingest ({@code 0x04}). */
  public static final byte GWAL_KIND_LCTK_GOP = 0x04;

  // --- Forbidden Solid-Stream Magic Prefixes (SUBSTRATE-ICD-1.0 section 2.3) ---

  /** Forbidden Zstandard frame magic in Little-Endian ({@code 28 B5 2F FD}). */
  public static final int MAGIC_ZSTD_LE = 0xFD2FB528;

  /** Forbidden LZ4 frame magic in Little-Endian ({@code 04 22 4D 18}). */
  public static final int MAGIC_LZ4_FRAME_LE = 0x184D2204;

  private static final int[] REGISTERED_4B_MAGICS = {
    MAGIC_GWAL,
    MAGIC_LCP_SLAB,
    MAGIC_LCP_HEAD,
    MAGIC_LCAU,
    MAGIC_LCAX,
    MAGIC_LCAZ,
    MAGIC_LCAM,
    MAGIC_LCTK,
    MAGIC_LCAC,
    MAGIC_LCWL,
    MAGIC_LCWB,
    MAGIC_LCGP,
    MAGIC_LCDI,
    MAGIC_LCWR,
    MAGIC_LCAR,
    MAGIC_LCBP
  };

  private static final long[] REGISTERED_8B_MAGICS = {
    MAGIC_LCA_SUPERBLOCK, MAGIC_LCA_FOOTER, MAGIC_LCP_EPOCH_MAP
  };

  private static final int[] SECDED_DATA_MASKS = new int[64];
  private static final int[] SECDED_SYNDROME_TO_BIT = new int[128];
  private static final byte[][] SECDED_BYTE_LUT = new byte[8][256];

  static {
    Arrays.fill(SECDED_SYNDROME_TO_BIT, -1);
    int bitIdx = 0;
    for (int code = 3; bitIdx < 64; code++) {
      if (Integer.bitCount(code) >= 2) {
        SECDED_DATA_MASKS[bitIdx] = code;
        SECDED_SYNDROME_TO_BIT[code] = bitIdx;
        bitIdx++;
      }
    }
    for (int bytePos = 0; bytePos < 8; bytePos++) {
      int baseBit = bytePos << 3;
      for (int v = 0; v < 256; v++) {
        int syn7 = 0;
        for (int b = 0; b < 8; b++) {
          if ((v & (1 << b)) != 0) {
            syn7 ^= SECDED_DATA_MASKS[baseBit + b];
          }
        }
        int overallParity = (Integer.bitCount(v) ^ Integer.bitCount(syn7)) & 1;
        SECDED_BYTE_LUT[bytePos][v] = (byte) ((overallParity << 7) | syn7);
      }
    }
  }

  private LeafSubstrateFormat() {}

  /** Outcome of Extended Hamming {@code (72, 64)} {@code SEC-DED} verification. */
  public record SecDedResult(long value, boolean singleBitRepaired, boolean doubleBitError) {}

  /** 128-bit SHA-256 content fingerprint (first 16 bytes of SHA-256, big-endian longs). */
  public record Hash128(long hi, long lo) {
    /** Formats this 128-bit digest as 32 lowercase hexadecimal characters. */
    public String toHex() {
      return String.format("%016x%016x", hi, lo);
    }
  }

  /** Returns a defensive copy of all registered 4-byte container magic constants. */
  public static int[] registered4ByteMagics() {
    return Arrays.copyOf(REGISTERED_4B_MAGICS, REGISTERED_4B_MAGICS.length);
  }

  /** Returns a defensive copy of all registered 8-byte container magic constants. */
  public static long[] registered8ByteMagics() {
    return Arrays.copyOf(REGISTERED_8B_MAGICS, REGISTERED_8B_MAGICS.length);
  }

  /**
   * Returns {@code true} if {@code recordKind} is a valid {@code SUB-05} {@code GWAL} typed record
   * kind ({@code 0x01..0x04}).
   */
  public static boolean isValidGwalRecordKind(int recordKind) {
    return recordKind >= GWAL_KIND_LCA_DELTA && recordKind <= GWAL_KIND_LCTK_GOP;
  }

  /** Returns the canonical symbolic name of a {@code SUB-05} {@code GWAL} typed record kind. */
  public static String gwalRecordKindName(int recordKind) {
    return switch (recordKind) {
      case GWAL_KIND_LCA_DELTA -> "LCA_DELTA";
      case GWAL_KIND_LCP_EPOCH -> "LCP_EPOCH";
      case GWAL_KIND_LCAU_BATCH -> "LCAU_BATCH";
      case GWAL_KIND_LCTK_GOP -> "LCTK_GOP";
      default -> "UNKNOWN(0x" + Integer.toHexString(recordKind & 0xFF) + ")";
    };
  }

  /**
   * Verifies that every registered 4-byte and 8-byte container magic constant in
   * {@code SUBSTRATE-ICD-1.0} is globally unique, throwing {@link IllegalStateException} on any
   * collision ({@code SUB-01}, {@code S-004}).
   */
  public static void validateMagicRegistryUniqueness() {
    Set<Integer> seen4 = new HashSet<>(REGISTERED_4B_MAGICS.length * 2);
    for (int m : REGISTERED_4B_MAGICS) {
      if (!seen4.add(m)) {
        throw new IllegalStateException(
            String.format("Duplicate 4-byte container magic registered: 0x%08X", m));
      }
    }
    Set<Long> seen8 = new HashSet<>(REGISTERED_8B_MAGICS.length * 2);
    for (long m : REGISTERED_8B_MAGICS) {
      if (!seen8.add(m)) {
        throw new IllegalStateException(
            String.format("Duplicate 8-byte container magic registered: 0x%016X", m));
      }
    }
  }

  /** Rounds {@code size} up to the next {@link #SLAB_ALIGNMENT} ({@code 256 B}) boundary. */
  public static int alignSlabSize(int size) {
    if (size < 0) {
      throw new IllegalArgumentException("size must be >= 0, got: " + size);
    }
    return (size + SLAB_ALIGNMENT - 1) & ~(SLAB_ALIGNMENT - 1);
  }

  /**
   * Returns {@code true} if {@code data[off .. off + len)} starts with a forbidden Zstd or LZ4
   * solid-stream magic header.
   */
  public static boolean hasForbiddenZstdOrLz4Magic(byte[] data, int off, int len) {
    if (data == null || len < 4 || off < 0 || off + len > data.length) {
      return false;
    }
    int le = readLeInt(data, off);
    return le == MAGIC_ZSTD_LE || le == MAGIC_LZ4_FRAME_LE;
  }

  /**
   * Returns {@code true} if {@code data[off .. off + len)} begins with a forbidden Zstd, LZ4, or
   * standard Zlib solid-stream magic header ({@code SUBSTRATE-ICD-1.0} section 2.3).
   */
  public static boolean containsForbiddenSolidStreamMagic(byte[] data, int off, int len) {
    if (data == null || len < 2 || off < 0 || off + len > data.length) {
      return false;
    }
    if (len >= 4 && hasForbiddenZstdOrLz4Magic(data, off, len)) {
      return true;
    }
    int b0 = data[off] & 0xFF;
    int b1 = data[off + 1] & 0xFF;
    return b0 == 0x78 && (b1 == 0x01 || b1 == 0x5E || b1 == 0x9C || b1 == 0xDA);
  }

  /**
   * Computes the unsigned 8-bit Extended Hamming {@code (72, 64)} {@code SEC-DED} parity byte
   * ({@code 0..255}) using the canonical 8x256 LUT ({@code SUBSTRATE-ICD-1.0} section 3.1).
   */
  public static int encodeSecDedParity8Unsigned(long word64) {
    return (SECDED_BYTE_LUT[0][(int) (word64 & 0xFFL)]
            ^ SECDED_BYTE_LUT[1][(int) ((word64 >>> 8) & 0xFFL)]
            ^ SECDED_BYTE_LUT[2][(int) ((word64 >>> 16) & 0xFFL)]
            ^ SECDED_BYTE_LUT[3][(int) ((word64 >>> 24) & 0xFFL)]
            ^ SECDED_BYTE_LUT[4][(int) ((word64 >>> 32) & 0xFFL)]
            ^ SECDED_BYTE_LUT[5][(int) ((word64 >>> 40) & 0xFFL)]
            ^ SECDED_BYTE_LUT[6][(int) ((word64 >>> 48) & 0xFFL)]
            ^ SECDED_BYTE_LUT[7][(int) ((word64 >>> 56) & 0xFFL)])
        & 0xFF;
  }

  /** Computes the 8-bit Extended Hamming {@code (72, 64)} {@code SEC-DED} parity byte. */
  public static byte encodeSecDedParity8(long word64) {
    return (byte) encodeSecDedParity8Unsigned(word64);
  }

  /**
   * Evaluates a 64-bit word against its stored 8-bit {@code SEC-DED} parity byte, repairing any
   * single-bit flip in either data or parity and reporting any double-bit ({@code DED}) fault.
   */
  public static SecDedResult decodeSecDed64(long word64, byte storedParityByte) {
    int stored = storedParityByte & 0xFF;
    int expected = encodeSecDedParity8Unsigned(word64);
    int diff8 = (expected ^ stored) & 0xFF;
    if (diff8 == 0) {
      return new SecDedResult(word64, false, false);
    }
    int errSyn7 = diff8 & 0x7F;
    int totalOnes =
        (Long.bitCount(word64) ^ Integer.bitCount(stored & 0x7F) ^ ((stored >>> 7) & 1)) & 1;
    if (totalOnes == 1) {
      if (Integer.bitCount(errSyn7) <= 1) {
        // Single-bit flip in one of the 7 Hamming parity bits or the overall parity bit.
        return new SecDedResult(word64, true, false);
      }
      int dataBit = SECDED_SYNDROME_TO_BIT[errSyn7];
      if (dataBit >= 0) {
        return new SecDedResult(word64 ^ (1L << dataBit), true, false);
      }
    }
    return new SecDedResult(word64, false, true);
  }

  /**
   * Single-word {@code SEC-DED} repair returning the healed 64-bit word or {@link Long#MIN_VALUE}
   * on an uncorrectable multi-bit ({@code DED}) error (bit-identical to {@code LcaSectionCodec}).
   */
  public static long healSingleBitFlip64(long word64, int storedSyndrome8) {
    int expectedSyn8 = encodeSecDedParity8Unsigned(word64);
    int diff8 = (expectedSyn8 ^ storedSyndrome8) & 0xFF;
    if (diff8 == 0) {
      return word64;
    }
    int errSyn7 = diff8 & 0x7F;
    int totalFlippedParity =
        (Long.bitCount(word64)
                ^ Integer.bitCount(storedSyndrome8 & 0x7F)
                ^ ((storedSyndrome8 >>> 7) & 1))
            & 1;
    if (totalFlippedParity == 1) {
      if (Integer.bitCount(errSyn7) <= 1) {
        return word64;
      }
      int corruptedBit = SECDED_SYNDROME_TO_BIT[errSyn7];
      if (corruptedBit >= 0) {
        return word64 ^ (1L << corruptedBit);
      }
    }
    return Long.MIN_VALUE;
  }

  /**
   * Computes one {@code (72, 64)} {@code SEC-DED} parity byte per 8-byte little-endian word over
   * {@code data[off .. off + len)}, zero-padding the trailing partial word if needed.
   */
  public static byte[] computeWordSecDedParities(byte[] data, int off, int len) {
    int words = (len + 7) >>> 3;
    byte[] parities = new byte[words];
    for (int w = 0; w < words; w++) {
      parities[w] = encodeSecDedParity8(readPaddedLeLong(data, off, len, w));
    }
    return parities;
  }

  /**
   * Repairs single-bit flips in-place across {@code data[off .. off + len)} using the supplied
   * per-word {@code SEC-DED} parity bytes.
   *
   * @return number of words repaired ({@code >= 0}), or {@code -1} on an uncorrectable DED fault
   */
  public static int healBytesWithSecDed(byte[] data, int off, int len, byte[] parities) {
    int words = (len + 7) >>> 3;
    if (parities == null || parities.length != words) {
      return -1;
    }
    int repaired = 0;
    for (int w = 0; w < words; w++) {
      long raw = readPaddedLeLong(data, off, len, w);
      SecDedResult res = decodeSecDed64(raw, parities[w]);
      if (res.doubleBitError()) {
        return -1;
      }
      if (res.singleBitRepaired()) {
        repaired++;
        writePaddedLeLong(data, off, len, w, res.value());
      }
    }
    return repaired;
  }

  /** Computes hardware-accelerated {@code CRC-32C} (Castagnoli) over a byte slice. */
  public static int crc32c(byte[] data, int off, int len) {
    CRC32C crc = new CRC32C();
    crc.update(data, off, len);
    return (int) crc.getValue();
  }

  /** Computes {@code CRC-32C} over header prefix bytes concatenated with payload bytes. */
  public static int crc32c(byte[] header, int hOff, int hLen, byte[] payload, int pOff, int pLen) {
    CRC32C crc = new CRC32C();
    crc.update(header, hOff, hLen);
    if (pLen > 0) {
      crc.update(payload, pOff, pLen);
    }
    return (int) crc.getValue();
  }

  /**
   * Computes a stateless 128-bit {@code SHA-256} content fingerprint over {@code data[off..off+len)}.
   *
   * <p>Instantiates {@link MessageDigest} per invocation without {@link ThreadLocal} state to
   * prevent provider retention across pooled worker threads ({@code DSN-1}).</p>
   */
  public static Hash128 contentHash128(byte[] data, int off, int len) {
    Objects.requireNonNull(data, "data");
    MessageDigest md = newSha256();
    md.update(data, off, len);
    byte[] digest = md.digest();
    return new Hash128(readBeLong(digest, 0), readBeLong(digest, 8));
  }

  /**
   * Computes a stateless 128-bit {@code SHA-256} fingerprint over a header slice concatenated with a
   * payload slice ({@code DSN-1}).
   */
  public static Hash128 contentHash128(
      byte[] header, int hOff, int hLen, byte[] payload, int pOff, int pLen) {
    Objects.requireNonNull(header, "header");
    Objects.requireNonNull(payload, "payload");
    MessageDigest md = newSha256();
    if (hLen > 0) {
      md.update(header, hOff, hLen);
    }
    if (pLen > 0) {
      md.update(payload, pOff, pLen);
    }
    byte[] digest = md.digest();
    return new Hash128(readBeLong(digest, 0), readBeLong(digest, 8));
  }

  /**
   * Atomically persists {@code bytes} to {@code target} via a sibling temp file,
   * {@link FileChannel#force(boolean)}, and {@link StandardCopyOption#ATOMIC_MOVE} ({@code S-002},
   * {@code S-004}).
   */
  public static void writeAtomicFile(Path target, byte[] bytes) throws IOException {
    writeAtomicFile(target, bytes, true);
  }

  /**
   * Atomically persists {@code bytes} to {@code target} via a sibling temp file and
   * {@link StandardCopyOption#ATOMIC_MOVE}, optionally issuing {@link FileChannel#force(boolean)}
   * before rename ({@code S-002}, {@code S-004}).
   */
  public static void writeAtomicFile(Path target, byte[] bytes, boolean fsync) throws IOException {
    Objects.requireNonNull(target, "target");
    Objects.requireNonNull(bytes, "bytes");
    Path parent = target.toAbsolutePath().getParent();
    if (parent != null) {
      Files.createDirectories(parent);
    }
    Path tmp = target.resolveSibling(target.getFileName() + ".tmp." + System.nanoTime());
    try {
      try (FileChannel ch =
          FileChannel.open(
              tmp,
              StandardOpenOption.CREATE_NEW,
              StandardOpenOption.WRITE,
              StandardOpenOption.TRUNCATE_EXISTING)) {
        ByteBuffer src = ByteBuffer.wrap(bytes);
        while (src.hasRemaining()) {
          ch.write(src);
        }
        if (fsync) {
          ch.force(true);
        }
      }
      try {
        Files.move(
            tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
      } catch (AtomicMoveNotSupportedException ex) {
        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
      }
    } finally {
      Files.deleteIfExists(tmp);
    }
  }

  /**
   * Issues a data-only {@code fdatasync} ({@link FileChannel#force(boolean) force(false)}) on an
   * existing file for coalesced durability barriers ({@code goldleaf-ADR-043} {@code E3-A},
   * {@code S-002}, {@code S-004}).
   */
  public static void syncFile(Path target) throws IOException {
    Objects.requireNonNull(target, "target");
    try (FileChannel ch = FileChannel.open(target, StandardOpenOption.WRITE)) {
      ch.force(false);
    }
  }

  /** Creates a little-endian {@link ByteBuffer} wrapping {@code bytes}. */
  public static ByteBuffer wrapLe(byte[] bytes) {
    return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
  }

  public static long readBeLong(byte[] b, int off) {
    return (((long) b[off] & 0xFFL) << 56)
        | (((long) b[off + 1] & 0xFFL) << 48)
        | (((long) b[off + 2] & 0xFFL) << 40)
        | (((long) b[off + 3] & 0xFFL) << 32)
        | (((long) b[off + 4] & 0xFFL) << 24)
        | (((long) b[off + 5] & 0xFFL) << 16)
        | (((long) b[off + 6] & 0xFFL) << 8)
        | ((long) b[off + 7] & 0xFFL);
  }

  public static int readLeInt(byte[] b, int off) {
    return (b[off] & 0xFF)
        | ((b[off + 1] & 0xFF) << 8)
        | ((b[off + 2] & 0xFF) << 16)
        | ((b[off + 3] & 0xFF) << 24);
  }

  public static void writeLeInt(ByteArrayOutputStream out, int v) {
    out.write(v & 0xFF);
    out.write((v >>> 8) & 0xFF);
    out.write((v >>> 16) & 0xFF);
    out.write((v >>> 24) & 0xFF);
  }

  public static void writeLeShort(ByteArrayOutputStream out, int v) {
    out.write(v & 0xFF);
    out.write((v >>> 8) & 0xFF);
  }

  public static void writeLeLong(ByteArrayOutputStream out, long v) {
    for (int s = 0; s < 64; s += 8) {
      out.write((int) ((v >>> s) & 0xFFL));
    }
  }

  private static MessageDigest newSha256() {
    try {
      return MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException("SHA-256 MessageDigest unavailable", ex);
    }
  }

  private static long readPaddedLeLong(byte[] data, int off, int len, int wordIdx) {
    int base = wordIdx << 3;
    long word = 0L;
    int count = Math.min(8, len - base);
    for (int i = 0; i < count; i++) {
      word |= ((long) data[off + base + i] & 0xFFL) << (i << 3);
    }
    return word;
  }

  private static void writePaddedLeLong(byte[] data, int off, int len, int wordIdx, long word) {
    int base = wordIdx << 3;
    int count = Math.min(8, len - base);
    for (int i = 0; i < count; i++) {
      data[off + base + i] = (byte) (word >>> (i << 3));
    }
  }
}
