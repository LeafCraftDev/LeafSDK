package io.github.dailystruggle.anvil.audit;

import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Optional native C11/SIMD accelerator SPI for {@code LCAU-1.0} {@link CausalAstCodec} chunk-block
 * encoding ({@code goldleaf-ADR-028}, {@code goldleaf-ADR-055}).
 *
 * <p>Keeps {@code :anvil-api} standalone pure Java 17 with zero platform, server, or
 * {@code java.lang.foreign} imports ({@code ADR-115}, {@code ADR-126}). Implementations are
 * discovered via {@link ServiceLoader} and must produce byte-for-byte identical {@code LCAU-1.0}
 * frames to the pure-Java reference encoder in {@link CausalAstCodec}. When no provider is
 * registered or a provider returns {@link #STATUS_FALLBACK}, callers execute the pure-Java path.</p>
 *
 * @governedBy ADR-115, ADR-126, goldleaf-ADR-028, goldleaf-ADR-055
 * @trace REQ-GL-STOR-011, REQ-RTP-S-004, REQ-RTP-S-005
 */
public interface LcauNativeCodecSpi {

  /** Native kernel succeeded and populated {@code outBuf} and {@code outMeta2}. */
  int STATUS_OK = 0;

  /** Native backend is unavailable, buffer-bound, or declined; caller shall run pure Java. */
  int STATUS_FALLBACK = 1;

  /** Input data violated codec bounds; caller shall fail closed ({@code S-004}). */
  int STATUS_INVALID_INPUT = -1;

  /** Returns {@code true} if this native provider is active and ready for calls. */
  boolean isAvailable();

  /**
   * Encodes a single chunk's sorted SoA audit events directly into a {@code CRC-32C}-framed
   * zero-LZ {@code LCAU-1.0} chunk block at {@code outBuf[0 .. outMeta2[0])}.
   *
   * @param chunkX chunk X coordinate
   * @param chunkZ chunk Z coordinate
   * @param eventCount number of events ({@code > 0})
   * @param ticks event tick timestamps
   * @param xs event world X coordinates
   * @param ys event world Y coordinates
   * @param zs event world Z coordinates
   * @param actors event actor IDs
   * @param actions event action codes ({@code 0..7})
   * @param oldStates event old block/item states
   * @param newStates event new block/item states
   * @param amounts event container/entity amounts
   * @param metaIds pre-interned {@link LcauMetaPool} IDs
   * @param causeIds event causal root IDs
   * @param elideOldFlags per-event old-state elision flags ({@code 0} or {@code 1})
   * @param elideNewFlags per-event new-state elision flags ({@code 0} or {@code 1})
   * @param stateLinked {@code true} to emit {@code FLAG_STATE_LINKED} header and elision bitmaps
   * @param startRootId PITR start epoch chunk Merkle root ID
   * @param endRootId PITR end epoch chunk Merkle root ID
   * @param minSectionY chunk minimum section Y coordinate
   * @param outBuf caller-owned destination buffer
   * @param outMeta2 2-element output array receiving {@code [writtenBytes, liftedEventCount]}
   * @return {@link #STATUS_OK}, {@link #STATUS_FALLBACK}, or {@link #STATUS_INVALID_INPUT}
   */
  int encodeChunkBlockSoa(
      int chunkX,
      int chunkZ,
      int eventCount,
      long[] ticks,
      int[] xs,
      int[] ys,
      int[] zs,
      int[] actors,
      byte[] actions,
      int[] oldStates,
      int[] newStates,
      int[] amounts,
      int[] metaIds,
      long[] causeIds,
      byte[] elideOldFlags,
      byte[] elideNewFlags,
      boolean stateLinked,
      long startRootId,
      long endRootId,
      int minSectionY,
      byte[] outBuf,
      int[] outMeta2);

  /**
   * Returns the active {@link LcauNativeCodecSpi} provider, or {@code null} when pure Java is
   * active.
   */
  static LcauNativeCodecSpi active() {
    LcauNativeCodecSpi override = Registry.testOverride;
    if (override != null) {
      return override.isAvailable() ? override : null;
    }
    LcauNativeCodecSpi discovered = Registry.DISCOVERED;
    return (discovered != null && discovered.isAvailable()) ? discovered : null;
  }

  /** Test hook for deterministic SPI dispatch, parity, and fallback unit tests. */
  static void setTestOverride(LcauNativeCodecSpi override) {
    Registry.testOverride = override;
  }

  final class Registry {
    private static final Logger LOGGER = Logger.getLogger(LcauNativeCodecSpi.class.getName());
    private static volatile LcauNativeCodecSpi testOverride;
    private static final LcauNativeCodecSpi DISCOVERED = discover();

    private Registry() {}

    private static LcauNativeCodecSpi discover() {
      try {
        ServiceLoader<LcauNativeCodecSpi> loader =
            ServiceLoader.load(LcauNativeCodecSpi.class, LcauNativeCodecSpi.class.getClassLoader());
        for (LcauNativeCodecSpi candidate : loader) {
          if (candidate != null) {
            return candidate;
          }
        }
      } catch (ServiceConfigurationError | LinkageError ex) {
        LOGGER.log(
            Level.WARNING,
            "Failed to load LcauNativeCodecSpi provider; falling back to pure Java",
            ex);
      }
      return null;
    }
  }
}
