package io.github.dailystruggle.anvil.pitr;

import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Optional native C11/SIMD accelerator SPI for {@code LCP-ICD-1.0} {@link LcpMerkleOctantPool}
 * voxel packing and Extended Hamming {@code (72, 64)} {@code SEC-DED} batch codecs
 * ({@code goldleaf-ADR-028}, {@code goldleaf-ADR-054}).
 *
 * <p>Keeps {@code :anvil-api} standalone pure Java 17 with zero platform, server, or
 * {@code java.lang.foreign} imports ({@code ADR-115}, {@code ADR-126}). Implementations are
 * discovered via {@link ServiceLoader} and must produce byte-for-byte identical output to the
 * pure-Java reference paths in {@link LcpMerkleOctantPool} and {@link LcpArchiveFormat}. When no
 * provider is registered or a provider returns {@link #STATUS_FALLBACK}, callers execute the
 * pure-Java path.</p>
 *
 * @governedBy ADR-115, ADR-126, goldleaf-ADR-028, goldleaf-ADR-054
 * @trace REQ-GL-STOR-010, REQ-RTP-S-004, REQ-RTP-S-005
 */
public interface LcpNativeCodecSpi {

  /** Native kernel succeeded and populated all output buffers. */
  int STATUS_OK = 0;

  /** Native backend is unavailable, buffer-bound, or declined; caller shall run pure Java. */
  int STATUS_FALLBACK = 1;

  /** Input data violated codec bounds or failed integrity checks; caller shall fail closed. */
  int STATUS_INVALID_INPUT = -1;

  /** Returns {@code true} if this native provider is active and ready for calls. */
  boolean isAvailable();

  /**
   * Encodes a non-uniform {@code 4x4x4} octant ({@code 64} Morton-ordered state IDs) into
   * {@code outBuf[0 .. outLen1[0])}, choosing the smaller of Morton RLE and raw bitpack.
   */
  int packOctant64(int[] mortonStates64, byte[] outBuf, int[] outLen1);

  /**
   * Decodes an encoded {@code 4x4x4} octant payload at {@code payload[offset .. offset + length)}
   * into {@code outMortonStates64[0..63]}.
   */
  int unpackOctant64(byte[] payload, int offset, int length, int[] outMortonStates64);

  /**
   * Encodes a {@code 4,096}-voxel section ({@code 64} contiguous {@code 64}-voxel Morton octants)
   * as a {@code SEC_MODE_FLAT_PALETTE} section payload into {@code outBuf[0 .. outLen1[0])}.
   * Writes {@code outLen1[0] = 0} with {@link #STATUS_OK} when the section palette has
   * {@code < 2} or {@code > 256} unique states (ineligible for {@code FLAT_PALETTE}).
   */
  int packFlatPaletteSection(
      int[] mortonStates4096, long merkleHash, byte[] outBuf, int[] outLen1);

  /**
   * Unpacks a single {@code 64}-voxel {@code SEC_MODE_FLAT_PALETTE} octant slice at
   * {@code slice[offset ..)} using {@code bits} per index and {@code palette[0 .. paletteLen)} into
   * {@code outMorton64[0..63]}.
   */
  int unpackFlatOctantSlice(
      byte[] slice, int offset, int bits, int[] palette, int paletteLen, int[] outMorton64);

  /**
   * Encodes a {@code 4,096}-voxel section ({@code 64} contiguous {@code 64}-voxel Morton octants)
   * as a {@code SEC_MODE_RAW_PACKED} section payload into {@code outBuf[0 .. outLen1[0])}.
   */
  int packRawSection(int[] mortonStates4096, long merkleHash, byte[] outBuf, int[] outLen1);

  /**
   * Encodes {@code count} 64-bit words from {@code dataWords[0 .. count)} into {@code count * 9}
   * little-endian {@code SEC-DED (72, 64)} bytes at {@code out9ByteWords}.
   */
  int secDedEncodeBatch(long[] dataWords, int count, byte[] out9ByteWords);

  /**
   * Decodes and heals {@code count} 9-byte {@code SEC-DED (72, 64)} words from
   * {@code in9ByteWords[0 .. count * 9)} into {@code outDataWords[0 .. count)}, writing the count
   * of healed single-bit flips to {@code outCorrectedCount1[0]}. Returns
   * {@link #STATUS_INVALID_INPUT} on any uncorrectable double-bit error (DED).
   */
  int secDedDecodeBatch(
      byte[] in9ByteWords, int count, long[] outDataWords, int[] outCorrectedCount1);

  /**
   * Returns the active {@link LcpNativeCodecSpi} provider, or {@code null} when pure Java is
   * active.
   */
  static LcpNativeCodecSpi active() {
    LcpNativeCodecSpi override = Registry.testOverride;
    if (override != null) {
      return override.isAvailable() ? override : null;
    }
    LcpNativeCodecSpi discovered = Registry.DISCOVERED;
    return (discovered != null && discovered.isAvailable()) ? discovered : null;
  }

  /** Test hook for deterministic SPI dispatch, parity, and fallback unit tests. */
  static void setTestOverride(LcpNativeCodecSpi override) {
    Registry.testOverride = override;
  }

  final class Registry {
    private static final Logger LOGGER = Logger.getLogger(LcpNativeCodecSpi.class.getName());
    private static volatile LcpNativeCodecSpi testOverride;
    private static final LcpNativeCodecSpi DISCOVERED = discover();

    private Registry() {}

    private static LcpNativeCodecSpi discover() {
      try {
        ServiceLoader<LcpNativeCodecSpi> loader =
            ServiceLoader.load(LcpNativeCodecSpi.class, LcpNativeCodecSpi.class.getClassLoader());
        for (LcpNativeCodecSpi candidate : loader) {
          if (candidate != null) {
            return candidate;
          }
        }
      } catch (ServiceConfigurationError | LinkageError ex) {
        LOGGER.log(
            Level.WARNING,
            "Failed to load LcpNativeCodecSpi provider; falling back to pure Java",
            ex);
      }
      return null;
    }
  }
}
