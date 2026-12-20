package io.github.dailystruggle.anvil.audit;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat;
import io.github.dailystruggle.anvil.substrate.LeafSubstrateFormat;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Wire constants, canonical audit event schema, Causal Action DAG node kinds, fail-closed config
 * validation, and deterministic {@code SHA-256} equivalence hashing for GoldLeaf's zero-Zstd Layer
 * 4 attributed audit plane ({@code LCAU-1.0} + {@code LCAX-1.0}) ({@code goldleaf-ADR-055},
 * {@code AUDIT-01..08}).
 *
 * @governedBy goldleaf-ADR-055
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-011
 * @trace S-004
 */
public final class LcauArchiveFormat {

  /** Magic for immutable zero-injection {@code LCAU-1.0} data segments ({@code "LCAU"}). */
  public static final int LCAU_MAGIC = LeafSubstrateFormat.MAGIC_LCAU;

  /** Magic for decoupled rebuildable {@code LCAX-1.0} sidecar indexes ({@code "LCAX"}). */
  public static final int LCAX_MAGIC = LeafSubstrateFormat.MAGIC_LCAX;

  /** Magic for {@code SEC-DED}-protected Zone Map files ({@code "LCAZ"}). */
  public static final int ZONE_MAGIC = LeafSubstrateFormat.MAGIC_LCAZ;

  /** Magic for content-addressed {@code CRC-32C} metadata pool files ({@code "LCAM"}). */
  public static final int META_MAGIC = LeafSubstrateFormat.MAGIC_LCAM;

  /** Current {@code LCAU-1.0} / {@code LCAX-1.0} binary format version. */
  public static final int FORMAT_VERSION = 1;

  /** Canonical action identifiers aligned with survival block, container, sign, and chat workloads. */
  public static final int ACTION_BLOCK_BREAK = 0;

  public static final int ACTION_BLOCK_PLACE = 1;
  public static final int ACTION_BLOCK_CHANGE = 2;
  public static final int ACTION_CONTAINER_ADD = 3;
  public static final int ACTION_CONTAINER_REMOVE = 4;
  public static final int ACTION_SIGN_EDIT = 5;
  public static final int ACTION_CHAT = 6;
  public static final int ACTION_COMMAND = 7;
  public static final int ACTION_ENTITY_KILL = 8;
  public static final int ACTION_HANGING_PLACE = 9;
  public static final int ACTION_HANGING_BREAK = 10;

  /** Composite action bitmasks matching CoreProtect-style grouped action filters ({@code a:block}, {@code a:container}, {@code a:hanging}). */
  public static final int ACTION_MASK_BLOCK =
      actionBit(ACTION_BLOCK_BREAK) | actionBit(ACTION_BLOCK_PLACE) | actionBit(ACTION_BLOCK_CHANGE);

  public static final int ACTION_MASK_CONTAINER =
      actionBit(ACTION_CONTAINER_ADD) | actionBit(ACTION_CONTAINER_REMOVE);

  public static final int ACTION_MASK_HANGING =
      actionBit(ACTION_HANGING_PLACE) | actionBit(ACTION_HANGING_BREAK);

  /** Returns the single-bit mask {@code 1 << action} for {@code 0 <= action <= 15}, or {@code 0}. */
  public static int actionBit(int action) {
    return (action >= 0 && action < 16) ? (1 << action) : 0;
  }

  private LcauArchiveFormat() {}

  /** Typed Causal Action DAG root kinds lifted during {@code LCAU-1.0} encoding ({@code AUDIT-01}). */
  public enum CauseKind {
    CAUSE_ATOMIC(0),
    CAUSE_BOX_FILL(1),
    CAUSE_EXPLOSION(2),
    CAUSE_PISTON_OSC(3),
    CAUSE_WATER_CYCLE(4),
    CAUSE_HOPPER_BURST(5),
    CAUSE_STROKE(6);

    private final int code;

    CauseKind(int code) {
      this.code = code;
    }

    public int code() {
      return code;
    }

    public static CauseKind fromCode(int code) throws LcauCorruptionException {
      for (CauseKind k : values()) {
        if (k.code == code) {
          return k;
        }
      }
      throw new LcauCorruptionException("Unknown CauseKind code: " + code);
    }
  }

  /** Audit capture mode controlling strict canonical parity vs intra-epoch netting ({@code AUDIT-01}). */
  public enum CaptureMode {
    STRICT("strict"),
    COALESCED("coalesced");

    private final String configName;

    CaptureMode(String configName) {
      this.configName = configName;
    }

    public String configName() {
      return configName;
    }

    public static CaptureMode parse(String raw) {
      if (raw == null) {
        throw new IllegalArgumentException("capture-mode must not be null");
      }
      String norm = raw.trim().toLowerCase(Locale.ROOT);
      for (CaptureMode m : values()) {
        if (m.configName.equals(norm)) {
          return m;
        }
      }
      throw new IllegalArgumentException("Unsupported capture-mode: " + raw);
    }
  }

  /** Decoupled {@code .lcax} sidecar filter modes ({@code AUDIT-03}). */
  public enum SidecarMode {
    NONE("none", 0),
    BLOOM_4B("bloom-4b", 4),
    BLOOM_6B("bloom-6b", 6),
    BLOOM_10B("bloom-10b", 10),
    EXACT_HASH("exact-hash", 0);

    private final String configName;
    private final int bitsPerKey;

    SidecarMode(String configName, int bitsPerKey) {
      this.configName = configName;
      this.bitsPerKey = bitsPerKey;
    }

    public String configName() {
      return configName;
    }

    public int bitsPerKey() {
      return bitsPerKey;
    }

    public static SidecarMode parse(String raw) {
      if (raw == null) {
        throw new IllegalArgumentException("sidecar-mode must not be null");
      }
      String norm = raw.trim().toLowerCase(Locale.ROOT);
      for (SidecarMode m : values()) {
        if (m.configName.equals(norm)) {
          return m;
        }
      }
      throw new IllegalArgumentException("Unsupported sidecar-mode: " + raw);
    }
  }

  /** Conflict resolution policy during selective player or {@code undoCause} rollbacks ({@code AUDIT-06}). */
  public enum ConflictPolicy {
    PRESERVE_NEWER("preserve-newer"),
    OVERWRITE_ALL("overwrite-all"),
    REPORT_ONLY("report-only");

    private final String configName;

    ConflictPolicy(String configName) {
      this.configName = configName;
    }

    public String configName() {
      return configName;
    }

    public static ConflictPolicy parse(String raw) {
      if (raw == null) {
        throw new IllegalArgumentException("conflict-policy must not be null");
      }
      String norm = raw.trim().toLowerCase(Locale.ROOT);
      for (ConflictPolicy p : values()) {
        if (p.configName.equals(norm)) {
          return p;
        }
      }
      throw new IllegalArgumentException("Unsupported conflict-policy: " + raw);
    }
  }

  /** Fail-closed configuration bounds matching {@code goldleaf-ADR-055} section 5 ({@code S-004}). */
  public record AuditConfig(
      CaptureMode captureMode,
      boolean linkPitrState,
      int regionRingSlots,
      int flushBatchKb,
      int retentionDays,
      SidecarMode sidecarMode,
      ConflictPolicy conflictPolicy,
      boolean coreProtectApiCompat) {

    public AuditConfig {
      Objects.requireNonNull(captureMode, "captureMode");
      if (regionRingSlots < 1024
          || regionRingSlots > 65536
          || (regionRingSlots & (regionRingSlots - 1)) != 0) {
        throw new IllegalArgumentException(
            "regionRingSlots must be a power of two in [1024, 65536], got: " + regionRingSlots);
      }
      if (flushBatchKb < 256) {
        throw new IllegalArgumentException(
            "flushBatchKb must be >= 256 KiB, got: " + flushBatchKb);
      }
      if (retentionDays < 1) {
        throw new IllegalArgumentException("retentionDays must be >= 1");
      }
      Objects.requireNonNull(sidecarMode, "sidecarMode");
      Objects.requireNonNull(conflictPolicy, "conflictPolicy");
    }

    public static AuditConfig defaults() {
      return new AuditConfig(
          CaptureMode.STRICT,
          true,
          4096,
          1024,
          30,
          SidecarMode.BLOOM_4B,
          ConflictPolicy.PRESERVE_NEWER,
          false);
    }
  }

  /**
   * Fail-closed configuration bounds for time-scaled action LOD compaction, adaptive anti-flood
   * burst coalescing, and pressure-triggered pruning ({@code goldleaf-ADR-055} {@code AUDIT-10},
   * {@code S-004}).
   */
  public record LodConfig(
      boolean enabled,
      int hotStrictHours,
      int warmBucketMinutes,
      int warmRetentionDays,
      int coldBucketHours,
      boolean dropColdSidecars,
      boolean adaptiveBurstCoalesce,
      int burstActorChunkThreshold,
      double prunePressureRatio) {

    public LodConfig {
      if (hotStrictHours < 1 || hotStrictHours > 168) {
        throw new IllegalArgumentException(
            "hotStrictHours must be in [1, 168], got: " + hotStrictHours);
      }
      if (warmBucketMinutes < 15 || warmBucketMinutes > 360) {
        throw new IllegalArgumentException(
            "warmBucketMinutes must be in [15, 360], got: " + warmBucketMinutes);
      }
      if (warmRetentionDays < 1 || warmRetentionDays > 90) {
        throw new IllegalArgumentException(
            "warmRetentionDays must be in [1, 90], got: " + warmRetentionDays);
      }
      if (coldBucketHours < 6 || coldBucketHours > 168) {
        throw new IllegalArgumentException(
            "coldBucketHours must be in [6, 168], got: " + coldBucketHours);
      }
      if (burstActorChunkThreshold < 64 || burstActorChunkThreshold > 16_384) {
        throw new IllegalArgumentException(
            "burstActorChunkThreshold must be in [64, 16384], got: " + burstActorChunkThreshold);
      }
      if (!Double.isFinite(prunePressureRatio)
          || prunePressureRatio < 0.50D
          || prunePressureRatio > 0.95D) {
        throw new IllegalArgumentException(
            "prunePressureRatio must be in [0.50, 0.95], got: " + prunePressureRatio);
      }
    }

    /** Default enabled LOD policy aligned with {@code goldleaf-ADR-055} {@code AUDIT-10}. */
    public static LodConfig defaults() {
      return new LodConfig(true, 24, 60, 7, 24, true, true, 256, 0.80D);
    }

    /** Disabled LOD policy preserving raw strict segments until retention expiry. */
    public static LodConfig disabled() {
      return new LodConfig(false, 24, 60, 7, 24, true, false, 256, 0.80D);
    }
  }

  /**
   * Canonical attributed audit event covering block, container, sign, chat, and command workloads
   * with optional causal root linkage ({@code rootCauseId}).
   */
  public record AuditEvent(
      long tick,
      String worldId,
      int x,
      int y,
      int z,
      int actorId,
      int action,
      int oldState,
      int newState,
      int amount,
      byte[] metaBytes,
      long rootCauseId) {

    public AuditEvent {
      Objects.requireNonNull(worldId, "worldId");
      metaBytes = metaBytes != null ? Arrays.copyOf(metaBytes, metaBytes.length) : new byte[0];
    }

    @Override
    public byte[] metaBytes() {
      return Arrays.copyOf(metaBytes, metaBytes.length);
    }

    public boolean isVoxelMutation() {
      return action == ACTION_BLOCK_BREAK
          || action == ACTION_BLOCK_PLACE
          || action == ACTION_BLOCK_CHANGE;
    }

    public boolean isContainerMutation() {
      return action == ACTION_CONTAINER_ADD || action == ACTION_CONTAINER_REMOVE;
    }

    @Override
    public boolean equals(Object o) {
      if (this == o) {
        return true;
      }
      if (!(o instanceof AuditEvent that)) {
        return false;
      }
      return tick == that.tick
          && x == that.x
          && y == that.y
          && z == that.z
          && actorId == that.actorId
          && action == that.action
          && oldState == that.oldState
          && newState == that.newState
          && amount == that.amount
          && rootCauseId == that.rootCauseId
          && worldId.equals(that.worldId)
          && Arrays.equals(metaBytes, that.metaBytes);
    }

    @Override
    public int hashCode() {
      int result =
          Objects.hash(
              tick, worldId, x, y, z, actorId, action, oldState, newState, amount, rootCauseId);
      return 31 * result + Arrays.hashCode(metaBytes);
    }
  }

  /** Structured fault record reported on chunk sub-block or sidecar verification failures. */
  public record LcauFault(
      String worldId, int rx, int rz, int chunkLocalIdx, long epochId, String detail) {}

  /** Fail-closed corruption exception for {@code LCAU-1.0} / {@code LCAX-1.0} ({@code S-004}). */
  public static final class LcauCorruptionException extends IOException {
    private static final long serialVersionUID = 1L;

    public LcauCorruptionException(String message) {
      super(message);
    }

    public LcauCorruptionException(String message, Throwable cause) {
      super(message, cause);
    }
  }

  /**
   * Computes a deterministic canonical {@code SHA-256} hex digest over an ordered event stream for
   * Proof 1 / Proof 4 same-data equivalence verification ({@code AUDIT-01}).
   */
  public static String canonicalSha256(List<AuditEvent> events) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      ByteBuffer hdr = ByteBuffer.allocate(52).order(ByteOrder.LITTLE_ENDIAN);
      for (AuditEvent e : events) {
        byte[] wBytes = e.worldId().getBytes(StandardCharsets.UTF_8);
        hdr.clear();
        hdr.putLong(e.tick());
        hdr.putInt(wBytes.length);
        hdr.putInt(e.x());
        hdr.putInt(e.y());
        hdr.putInt(e.z());
        hdr.putInt(e.actorId());
        hdr.putInt(e.action());
        hdr.putInt(e.oldState());
        hdr.putInt(e.newState());
        hdr.putInt(e.amount());
        hdr.putLong(e.rootCauseId());
        md.update(hdr.array(), 0, 52);
        md.update(wBytes);
        byte[] meta = e.metaBytes();
        ByteBuffer mLen = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(meta.length);
        md.update(mLen.array());
        if (meta.length > 0) {
          md.update(meta);
        }
      }
      byte[] digest = md.digest();
      StringBuilder sb = new StringBuilder(digest.length * 2);
      for (byte b : digest) {
        sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
        sb.append(Character.forDigit(b & 0xF, 16));
      }
      return sb.toString();
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException("SHA-256 unavailable", ex);
    }
  }

  /** Computes a 64-bit Bloom bit mask (2 SplitMix hash bits) for actor or material zone maps. */
  public static long bloomBit64(int value) {
    long h1 = LcpArchiveFormat.mix64(value * 0x9E3779B97F4A7C15L);
    long h2 = LcpArchiveFormat.mix64(h1 ^ 0xBF58476D1CE4E5B9L);
    return (1L << (h1 & 63L)) | (1L << (h2 & 63L));
  }

  /** Packs chunk-local {@code (lx, y, lz)} into a 24-bit unsigned coordinate key for skip filters. */
  public static int packChunkLocalPos24(int lx, int y, int lz) {
    int yShifted = (y + 2048) & 0xFFFF;
    return (yShifted << 8) | ((lz & 15) << 4) | (lx & 15);
  }
}
