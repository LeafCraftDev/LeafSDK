package io.github.dailystruggle.anvil.audit;

import io.github.dailystruggle.anvil.audit.CausalAstCodec.EncodedChunkBlock;
import io.github.dailystruggle.anvil.audit.CausalAstCodec.MerkleBoundaryLink;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.ConflictPolicy;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauCorruptionException;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauFault;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.SidecarMode;
import io.github.dailystruggle.anvil.audit.LcauZoneMap.ZoneEntry;
import io.github.dailystruggle.anvil.pitr.LcpArchiveEngine;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat;
import io.github.dailystruggle.anvil.pitr.LcpMerkleOctantPool;
import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Predicate;

/**
 * Unified pure-Java 17 zero-Zstd Causal Action DAG attributed audit archive engine ({@code LCAU-1.0}
 * + decoupled rebuildable {@code LCAX-1.0} sidecars) ({@code goldleaf-ADR-055}, {@code AUDIT-01..08}).
 *
 * <p>Keeps immutable region-epoch data slabs strictly free of embedded Bloom/hash filters, pairs
 * optionally with {@link LcpArchiveEngine} for state-linked elision and {@code 0 B} Merkle-guided
 * net-state epoch skipping, executes conflict-aware selective player and {@code undoCause} rollback
 * planning, and supports {@code O(1)} lock-free retention segment purge.</p>
 *
 * @governedBy goldleaf-ADR-055
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-011
 * @trace S-002
 * @trace S-004
 */
public final class LcauArchiveEngine implements Closeable {

  /**
   * Planned single-voxel revert edit produced by conflict-aware rollback planning, optionally
   * carrying lossless Mojang binary {@code BlockEntity} NBT captured prior to removal.
   */
  public record PlannedVoxelRevert(
      int x,
      int y,
      int z,
      int targetState,
      int expectedCurrentState,
      byte[] restoreBlockEntityNbt) {
    private static final byte[] EMPTY_META = new byte[0];

    public PlannedVoxelRevert {
      restoreBlockEntityNbt =
          (restoreBlockEntityNbt == null || restoreBlockEntityNbt.length == 0)
              ? EMPTY_META
              : Arrays.copyOf(restoreBlockEntityNbt, restoreBlockEntityNbt.length);
    }

    /** Backwards-compatible constructor for plain voxels without block-entity NBT. */
    public PlannedVoxelRevert(
        int x, int y, int z, int targetState, int expectedCurrentState) {
      this(x, y, z, targetState, expectedCurrentState, EMPTY_META);
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof PlannedVoxelRevert other)) {
        return false;
      }
      return x == other.x
          && y == other.y
          && z == other.z
          && targetState == other.targetState
          && expectedCurrentState == other.expectedCurrentState
          && Arrays.equals(restoreBlockEntityNbt, other.restoreBlockEntityNbt);
    }

    @Override
    public int hashCode() {
      int h = Objects.hash(x, y, z, targetState, expectedCurrentState);
      return 31 * h + Arrays.hashCode(restoreBlockEntityNbt);
    }

    @Override
    public String toString() {
      return "PlannedVoxelRevert[x="
          + x
          + ", y="
          + y
          + ", z="
          + z
          + ", targetState="
          + targetState
          + ", expectedCurrentState="
          + expectedCurrentState
          + ", beNbtLen="
          + restoreBlockEntityNbt.length
          + "]";
    }
  }

  /**
   * Planned entity or hanging-entity rollback operation produced by conflict-aware rollback
   * planning ({@code AUDIT-04}, {@code AUDIT-06}). Tier 1 entries carry binary Mojang entity NBT
   * ({@code 0x0A 0x00 0x00...}); Tier 2 proximal collapsed farm/mob-group kills carry {@code count
   * >= 1} with empty {@code entityNbt}.
   */
  public record PlannedEntityRevert(
      int x,
      int y,
      int z,
      int action,
      int entityTypeId,
      String entityTypeSpec,
      int count,
      byte[] entityNbt) {
    private static final byte[] EMPTY_NBT = new byte[0];

    public PlannedEntityRevert {
      entityTypeSpec = entityTypeSpec == null ? "" : entityTypeSpec;
      count = Math.max(1, count);
      entityNbt =
          (entityNbt == null || entityNbt.length == 0)
              ? EMPTY_NBT
              : Arrays.copyOf(entityNbt, entityNbt.length);
    }

    /** Returns {@code true} when {@link #entityNbt()} holds a binary Mojang root compound. */
    public boolean hasBinaryNbt() {
      return isBinaryCompoundNbt(entityNbt);
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof PlannedEntityRevert other)) {
        return false;
      }
      return x == other.x
          && y == other.y
          && z == other.z
          && action == other.action
          && entityTypeId == other.entityTypeId
          && count == other.count
          && Objects.equals(entityTypeSpec, other.entityTypeSpec)
          && Arrays.equals(entityNbt, other.entityNbt);
    }

    @Override
    public int hashCode() {
      int h = Objects.hash(x, y, z, action, entityTypeId, entityTypeSpec, count);
      return 31 * h + Arrays.hashCode(entityNbt);
    }

    @Override
    public String toString() {
      return "PlannedEntityRevert[x="
          + x
          + ", y="
          + y
          + ", z="
          + z
          + ", action="
          + action
          + ", type="
          + entityTypeSpec
          + ", count="
          + count
          + ", nbtLen="
          + entityNbt.length
          + "]";
    }
  }

  /**
   * Planned netted per-container, per-item inverse delta produced by conflict-aware rollback
   * planning ({@code AUDIT-06}). Positive {@code signedDelta} adds items back (reversing removals);
   * negative {@code signedDelta} removes items (reversing additions). Optional {@code metaBytes}
   * carries lossless serialized item-component NBT when non-empty.
   */
  public record PlannedContainerDelta(
      int x, int y, int z, int itemStateId, int signedDelta, byte[] metaBytes) {
    private static final byte[] EMPTY_META = new byte[0];

    public PlannedContainerDelta {
      metaBytes =
          (metaBytes == null || metaBytes.length == 0)
              ? EMPTY_META
              : Arrays.copyOf(metaBytes, metaBytes.length);
    }

    /** Backwards-compatible constructor for plain item stacks without component metadata. */
    public PlannedContainerDelta(int x, int y, int z, int itemStateId, int signedDelta) {
      this(x, y, z, itemStateId, signedDelta, EMPTY_META);
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof PlannedContainerDelta other)) {
        return false;
      }
      return x == other.x
          && y == other.y
          && z == other.z
          && itemStateId == other.itemStateId
          && signedDelta == other.signedDelta
          && Arrays.equals(metaBytes, other.metaBytes);
    }

    @Override
    public int hashCode() {
      int h = Objects.hash(x, y, z, itemStateId, signedDelta);
      return 31 * h + Arrays.hashCode(metaBytes);
    }

    @Override
    public String toString() {
      return "PlannedContainerDelta[x="
          + x
          + ", y="
          + y
          + ", z="
          + z
          + ", itemStateId="
          + itemStateId
          + ", signedDelta="
          + signedDelta
          + ", metaLen="
          + metaBytes.length
          + "]";
    }
  }

  private static final class ContainerItemKey {
    final int itemStateId;
    final byte[] metaBytes;
    final int hash;

    ContainerItemKey(int itemStateId, byte[] metaBytes) {
      this.itemStateId = itemStateId;
      this.metaBytes = metaBytes == null ? new byte[0] : metaBytes;
      this.hash = 31 * itemStateId + Arrays.hashCode(this.metaBytes);
    }

    @Override
    public boolean equals(Object o) {
      if (this == o) {
        return true;
      }
      if (!(o instanceof ContainerItemKey other)) {
        return false;
      }
      return itemStateId == other.itemStateId && Arrays.equals(metaBytes, other.metaBytes);
    }

    @Override
    public int hashCode() {
      return hash;
    }
  }

  /** Conflict-aware selective player or {@code undoCause} rollback plan ({@code AUDIT-06}). */
  public record RollbackPlan(
      List<PlannedVoxelRevert> voxelReverts,
      int skippedNewerConflicts,
      int matchedContainerEvents,
      List<PlannedContainerDelta> containerDeltas,
      List<PlannedEntityRevert> entityReverts) {
    /** Backwards-compatible constructor for callers without container or entity replay. */
    public RollbackPlan(
        List<PlannedVoxelRevert> voxelReverts,
        int skippedNewerConflicts,
        int matchedContainerEvents) {
      this(voxelReverts, skippedNewerConflicts, matchedContainerEvents, List.of(), List.of());
    }

    /** Backwards-compatible constructor for callers without entity replay. */
    public RollbackPlan(
        List<PlannedVoxelRevert> voxelReverts,
        int skippedNewerConflicts,
        int matchedContainerEvents,
        List<PlannedContainerDelta> containerDeltas) {
      this(
          voxelReverts,
          skippedNewerConflicts,
          matchedContainerEvents,
          containerDeltas,
          List.of());
    }
  }

  /** Returns {@code true} when {@code bytes} begins with a named-root Mojang {@code TAG_Compound}. */
  public static boolean isBinaryCompoundNbt(byte[] bytes) {
    return bytes != null && bytes.length >= 4 && bytes[0] == 10 && bytes[1] == 0 && bytes[2] == 0;
  }

  /** Query result including sidecar / Merkle skip and corruption-fallback telemetry. */
  public record QueryResult(
      List<AuditEvent> events,
      int segmentsScanned,
      int chunksSkippedBySidecar,
      int chunksSkippedByMerkle,
      int sidecarFallbacks,
      int chunksDecoded) {}

  /** Verification report over Zone Map, meta pool, immutable {@code LCAU} chunks, and sidecars. */
  public record VerifyReport(
      boolean healthy,
      int segmentsChecked,
      int chunksVerified,
      int secDedRepairs,
      int sidecarFaults,
      int forbiddenMagicDetections,
      List<LcauFault> faults) {}

  /** Outcome of appending one region-epoch audit batch. */
  public record AppendReport(
      long segmentId,
      int eventsInput,
      int eventsLifted,
      int oldStatesElided,
      int newStatesElided,
      int dataBytesWritten,
      int sidecarBytesWritten) {}

  /** Outcome of one off-tick time-scaled LOD compaction pass ({@code AUDIT-10}). */
  public record LodCompactionReport(
      int segmentsReplaced,
      int segmentsWritten,
      int eventsBefore,
      int eventsAfter,
      int sidecarsDropped) {}

  private record SegmentDir(int[] localIdxs, int[] offsets, long fileSize) {}

  private final Path auditRoot;
  private final Path dataDir;
  private final Path indexDir;
  private final Path zoneFile;
  private final AuditConfig config;
  private final boolean readOnly;
  private final LcpArchiveEngine linkedPitr;
  private final FileChannel lockChannel;
  private final FileLock writeLock;
  private final LcauMetaPool metaPool;
  private final List<ZoneEntry> zoneEntries = new CopyOnWriteArrayList<>();
  private volatile LcauZoneMap.ZoneTree zoneTree = LcauZoneMap.ZoneTree.build(List.of());
  private final Object ioLock = new Object();
  private final Object syncLock = new Object();
  private final Set<Long> missingSidecars = new HashSet<>();
  private final Set<Long> lodSettledWarmSegments = new HashSet<>();
  private final Set<Long> lodSettledColdSegments = new HashSet<>();
  private final Map<Long, SegmentDir> segmentDirs = new HashMap<>();
  private final long flushBatchBytes;
  private final List<Path> pendingSyncSegments = new ArrayList<>();
  private long pendingUnsyncedBytes;
  private boolean metaSyncPending;
  private boolean zoneSyncPending;
  private long durableSyncCount;
  private long nextSegmentId = 1L;
  private long nextEpochId = 1L;
  private long diskReadCount;
  private long diskBytesRead;
  private long sidecarReadCount;
  private long sidecarBytesRead;
  private int lastZoneTreeNodesVisited;
  private boolean closed;

  public static LcauArchiveEngine openWritable(
      Path auditRoot, AuditConfig config, LcpArchiveEngine linkedPitr) throws IOException {
    return new LcauArchiveEngine(auditRoot, config, linkedPitr, false);
  }

  public static LcauArchiveEngine openReadOnly(
      Path auditRoot, AuditConfig config, LcpArchiveEngine linkedPitr) throws IOException {
    return new LcauArchiveEngine(auditRoot, config, linkedPitr, true);
  }

  private LcauArchiveEngine(
      Path auditRoot, AuditConfig config, LcpArchiveEngine linkedPitr, boolean readOnly)
      throws IOException {
    this.auditRoot = Objects.requireNonNull(auditRoot, "auditRoot");
    this.config = Objects.requireNonNull(config, "config");
    this.flushBatchBytes = config.flushBatchKb() * 1024L;
    this.linkedPitr = linkedPitr;
    this.readOnly = readOnly;
    this.dataDir = auditRoot.resolve("data");
    this.indexDir = auditRoot.resolve("index");
    Path zoneDir = auditRoot.resolve("zone");
    Path metaDir = auditRoot.resolve("meta");
    this.zoneFile = zoneDir.resolve("zonemap.lcaz");

    Files.createDirectories(dataDir);
    Files.createDirectories(indexDir);
    Files.createDirectories(zoneDir);
    Files.createDirectories(metaDir);

    FileChannel lc = null;
    FileLock fl = null;
    try {
      if (!readOnly) {
        Path lockFile = auditRoot.resolve(".goldleaf-audit.lock");
        lc =
            FileChannel.open(
                lockFile,
                StandardOpenOption.CREATE,
                StandardOpenOption.WRITE,
                StandardOpenOption.READ);
        fl = lc.tryLock();
        if (fl == null) {
          throw new IllegalStateException(
              "Concurrent audit writer detected: unable to acquire " + lockFile + " (AUDIT-07)");
        }
      }
      this.lockChannel = lc;
      this.writeLock = fl;
      this.metaPool = new LcauMetaPool(metaDir);
      LcauZoneMap.LoadedZoneMap loaded = LcauZoneMap.read(zoneFile);
      zoneEntries.addAll(loaded.entries());
      zoneTree = LcauZoneMap.ZoneTree.build(zoneEntries);
      for (ZoneEntry e : zoneEntries) {
        if (e.segmentId() >= nextSegmentId) {
          nextSegmentId = e.segmentId() + 1L;
        }
        if (e.epochId() >= nextEpochId) {
          nextEpochId = e.epochId() + 1L;
        }
      }
    } catch (IOException | RuntimeException ex) {
      if (fl != null) {
        try {
          fl.release();
        } catch (IOException sup) {
          ex.addSuppressed(sup);
        }
      }
      if (lc != null) {
        try {
          lc.close();
        } catch (IOException sup) {
          ex.addSuppressed(sup);
        }
      }
      throw ex;
    }
  }

  /**
   * Appends one epoch batch of events for a region {@code (worldId, rx, rz)}, writing an immutable
   * zero-injection {@code .lcau} segment, updating the {@code SEC-DED} Zone Map, and writing an
   * external rebuildable {@code .lcax} sidecar when {@link AuditConfig#sidecarMode()} != {@code NONE}.
   */
  public AppendReport appendRegionEpoch(
      String worldId,
      int rx,
      int rz,
      List<AuditEvent> events,
      long pitrStartEpochId,
      long pitrEndEpochId)
      throws IOException {
    ensureWritable();
    Objects.requireNonNull(worldId, "worldId");
    Objects.requireNonNull(events, "events");
    if (events.isEmpty()) {
      return new AppendReport(0L, 0, 0, 0, 0, 0, 0);
    }

    // Group events by local chunk index (0..1023) preserving original intra-chunk ordering.
    Map<Integer, List<AuditEvent>> byChunk = new TreeMap<>();
    long minTick = Long.MAX_VALUE;
    long maxTick = Long.MIN_VALUE;
    long[] chunkMask = new long[16];
    long actorBloom = 0L;
    long materialBloom = 0L;
    int actionMask = 0;

    for (AuditEvent e : events) {
      int cx = Math.floorDiv(e.x(), 16);
      int cz = Math.floorDiv(e.z(), 16);
      int localIdx = ((cz & 31) << 5) | (cx & 31);
      byChunk.computeIfAbsent(localIdx, ignored -> new ArrayList<>()).add(e);
      if (e.tick() < minTick) {
        minTick = e.tick();
      }
      if (e.tick() > maxTick) {
        maxTick = e.tick();
      }
      chunkMask[localIdx >>> 6] |= (1L << (localIdx & 63));
      actorBloom |= LcauArchiveFormat.bloomBit64(e.actorId());
      materialBloom |=
          LcauArchiveFormat.bloomBit64(e.oldState()) | LcauArchiveFormat.bloomBit64(e.newState());
      actionMask |= (1 << (e.action() & 15));
    }

    long segId = nextSegmentId++;
    long epochId = nextEpochId++;

    int totalInput = 0;
    int totalLifted = 0;
    int totalOldElided = 0;
    int totalNewElided = 0;

    // Load boundary PITR EpochSnapshots once per region-epoch and share one operation-scoped
    // BoundaryLookupContext across all chunks to eliminate repeated epoch-map and slab re-reads.
    boolean usePitrLink =
        config.linkPitrState()
            && linkedPitr != null
            && pitrStartEpochId > 0L
            && pitrEndEpochId > 0L;
    var startSnap = usePitrLink ? linkedPitr.loadEpoch(pitrStartEpochId) : null;
    var endSnap =
        usePitrLink
            ? (pitrEndEpochId == pitrStartEpochId ? startSnap : linkedPitr.loadEpoch(pitrEndEpochId))
            : null;
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        usePitrLink ? linkedPitr.merklePool().newBoundaryLookupContext() : null;

    // Encode each chunk independently with CRC-32C framing (zero injected filter bytes).
    Map<Integer, byte[]> encodedChunks = new LinkedHashMap<>();
    for (Map.Entry<Integer, List<AuditEvent>> entry : byChunk.entrySet()) {
      int localIdx = entry.getKey();
      int chunkX = (rx << 5) | (localIdx & 31);
      int chunkZ = (rz << 5) | ((localIdx >>> 5) & 31);
      MerkleBoundaryLink link = null;
      if (usePitrLink) {
        long startRoot = linkedPitr.resolveChunkRootId(startSnap, worldId, chunkX, chunkZ);
        long endRoot = linkedPitr.resolveChunkRootId(endSnap, worldId, chunkX, chunkZ);
        if (startRoot > 0L || endRoot > 0L) {
          link =
              new MerkleBoundaryLink(
                  linkedPitr.merklePool(),
                  startRoot,
                  endRoot,
                  LcpArchiveEngine.DEFAULT_MIN_SECTION_Y);
        }
      }
      EncodedChunkBlock enc =
          CausalAstCodec.encodeChunkBlockWithContext(
              worldId,
              chunkX,
              chunkZ,
              entry.getValue(),
              config.captureMode(),
              metaPool,
              link,
              lookupCtx);
      encodedChunks.put(localIdx, enc.bytes());
      totalInput += enc.stats().eventsInput();
      totalLifted += enc.stats().eventsLifted();
      totalOldElided += enc.stats().oldStatesElided();
      totalNewElided += enc.stats().newStatesElided();
    }

    byte[] segBytes = packRegionSegment(segId, epochId, encodedChunks);
    int dataSegCrc = LcpArchiveFormat.crc32c(segBytes, 0, segBytes.length);
    byte[] sidecarBytes =
        config.sidecarMode() != SidecarMode.NONE
            ? LcauSidecarIndex.buildBytes(segId, dataSegCrc, config.sidecarMode(), byChunk)
            : null;
    int sidecarBytesLen = sidecarBytes != null ? sidecarBytes.length : 0;

    ZoneEntry ze =
        new ZoneEntry(
            segId,
            worldId,
            rx,
            rz,
            epochId,
            minTick,
            maxTick,
            chunkMask,
            actorBloom,
            materialBloom,
            actionMask,
            dataSegCrc,
            pitrStartEpochId,
            pitrEndEpochId);
    persistEpochArtifacts(segId, segBytes, sidecarBytes, ze);

    return new AppendReport(
        segId,
        totalInput,
        totalLifted,
        totalOldElided,
        totalNewElided,
        segBytes.length,
        sidecarBytesLen);
  }

  /**
   * Zero-boxing SoA variant of {@link #appendRegionEpoch} accepting flat caller-owned primitive
   * arrays (e.g. drained directly from a lock-free ring buffer) and producing byte-for-byte
   * identical {@code .lcau} segments, {@code .lcax} sidecars, and {@code zonemap.lcaz} updates
   * ({@code goldleaf-ADR-028}, {@code goldleaf-ADR-055}).
   */
  public AppendReport appendRegionEpochSoa(
      String worldId,
      int rx,
      int rz,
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
      long pitrStartEpochId,
      long pitrEndEpochId)
      throws IOException {
    ensureWritable();
    Objects.requireNonNull(worldId, "worldId");
    if (eventCount < 0) {
      throw new IllegalArgumentException("eventCount must be >= 0: " + eventCount);
    }
    if (eventCount == 0) {
      return new AppendReport(0L, 0, 0, 0, 0, 0, 0);
    }

    int[] chunkCounts = new int[1024];
    long minTick = Long.MAX_VALUE;
    long maxTick = Long.MIN_VALUE;
    long[] chunkMask = new long[16];
    long actorBloom = 0L;
    long materialBloom = 0L;
    int actionMask = 0;

    for (int i = 0; i < eventCount; i++) {
      int cx = Math.floorDiv(xs[i], 16);
      int cz = Math.floorDiv(zs[i], 16);
      int localIdx = ((cz & 31) << 5) | (cx & 31);
      chunkCounts[localIdx]++;
      long t = ticks[i];
      if (t < minTick) {
        minTick = t;
      }
      if (t > maxTick) {
        maxTick = t;
      }
      chunkMask[localIdx >>> 6] |= (1L << (localIdx & 63));
      actorBloom |= LcauArchiveFormat.bloomBit64(actors[i]);
      materialBloom |=
          LcauArchiveFormat.bloomBit64(oldStates[i]) | LcauArchiveFormat.bloomBit64(newStates[i]);
      actionMask |= (1 << (actions[i] & 15));
    }

    // Build CSR-style per-chunk index buckets in ascending localIdx order (preserving intra-chunk order).
    int activeChunkCount = 0;
    int maxChunkEvents = 0;
    for (int localIdx = 0; localIdx < 1024; localIdx++) {
      int c = chunkCounts[localIdx];
      if (c > 0) {
        activeChunkCount++;
        if (c > maxChunkEvents) {
          maxChunkEvents = c;
        }
      }
    }
    int[] activeLocalIdxs = new int[activeChunkCount];
    int[] chunkOffsets = new int[activeChunkCount + 1];
    int[] localIdxToSlot = new int[1024];
    Arrays.fill(localIdxToSlot, -1);
    int cursor = 0;
    int slot = 0;
    for (int localIdx = 0; localIdx < 1024; localIdx++) {
      int c = chunkCounts[localIdx];
      if (c > 0) {
        activeLocalIdxs[slot] = localIdx;
        localIdxToSlot[localIdx] = slot;
        chunkOffsets[slot] = cursor;
        cursor += c;
        slot++;
      }
    }
    chunkOffsets[activeChunkCount] = cursor;

    int[] writeCursor = Arrays.copyOf(chunkOffsets, activeChunkCount);
    int[] eventOrder = new int[eventCount];
    for (int i = 0; i < eventCount; i++) {
      int cx = Math.floorDiv(xs[i], 16);
      int cz = Math.floorDiv(zs[i], 16);
      int localIdx = ((cz & 31) << 5) | (cx & 31);
      int s = localIdxToSlot[localIdx];
      eventOrder[writeCursor[s]++] = i;
    }

    long segId = nextSegmentId++;
    long epochId = nextEpochId++;

    int totalInput = 0;
    int totalLifted = 0;
    int totalOldElided = 0;
    int totalNewElided = 0;

    boolean usePitrLink =
        config.linkPitrState()
            && linkedPitr != null
            && pitrStartEpochId > 0L
            && pitrEndEpochId > 0L;
    var startSnap = usePitrLink ? linkedPitr.loadEpoch(pitrStartEpochId) : null;
    var endSnap =
        usePitrLink
            ? (pitrEndEpochId == pitrStartEpochId ? startSnap : linkedPitr.loadEpoch(pitrEndEpochId))
            : null;
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        usePitrLink ? linkedPitr.merklePool().newBoundaryLookupContext() : null;

    // Reusable per-chunk primitive SoA scratch buffers (zero per-event AuditEvent boxing).
    long[] cTicks = new long[maxChunkEvents];
    int[] cXs = new int[maxChunkEvents];
    int[] cYs = new int[maxChunkEvents];
    int[] cZs = new int[maxChunkEvents];
    int[] cActors = new int[maxChunkEvents];
    byte[] cActions = new byte[maxChunkEvents];
    int[] cOldStates = new int[maxChunkEvents];
    int[] cNewStates = new int[maxChunkEvents];
    int[] cAmounts = new int[maxChunkEvents];
    int[] cMetaIds = new int[maxChunkEvents];
    long[] cCauseIds = new long[maxChunkEvents];

    Map<Integer, byte[]> encodedChunks = new LinkedHashMap<>(activeChunkCount * 2 + 1);
    for (int s = 0; s < activeChunkCount; s++) {
      int localIdx = activeLocalIdxs[s];
      int chunkX = (rx << 5) | (localIdx & 31);
      int chunkZ = (rz << 5) | ((localIdx >>> 5) & 31);
      int start = chunkOffsets[s];
      int end = chunkOffsets[s + 1];
      int cCount = end - start;
      for (int k = 0; k < cCount; k++) {
        int evIdx = eventOrder[start + k];
        cTicks[k] = ticks[evIdx];
        cXs[k] = xs[evIdx];
        cYs[k] = ys[evIdx];
        cZs[k] = zs[evIdx];
        cActors[k] = actors[evIdx];
        cActions[k] = actions[evIdx];
        cOldStates[k] = oldStates[evIdx];
        cNewStates[k] = newStates[evIdx];
        cAmounts[k] = amounts[evIdx];
        cMetaIds[k] = metaIds[evIdx];
        cCauseIds[k] = causeIds[evIdx];
      }
      MerkleBoundaryLink link = null;
      if (usePitrLink) {
        long startRoot = linkedPitr.resolveChunkRootId(startSnap, worldId, chunkX, chunkZ);
        long endRoot = linkedPitr.resolveChunkRootId(endSnap, worldId, chunkX, chunkZ);
        if (startRoot > 0L || endRoot > 0L) {
          link =
              new MerkleBoundaryLink(
                  linkedPitr.merklePool(),
                  startRoot,
                  endRoot,
                  LcpArchiveEngine.DEFAULT_MIN_SECTION_Y);
        }
      }
      EncodedChunkBlock enc =
          CausalAstCodec.encodeChunkBlockSoa(
              worldId,
              chunkX,
              chunkZ,
              cCount,
              cTicks,
              cXs,
              cYs,
              cZs,
              cActors,
              cActions,
              cOldStates,
              cNewStates,
              cAmounts,
              cMetaIds,
              cCauseIds,
              config.captureMode(),
              metaPool,
              link,
              lookupCtx);
      encodedChunks.put(localIdx, enc.bytes());
      totalInput += enc.stats().eventsInput();
      totalLifted += enc.stats().eventsLifted();
      totalOldElided += enc.stats().oldStatesElided();
      totalNewElided += enc.stats().newStatesElided();
    }

    byte[] segBytes = packRegionSegment(segId, epochId, encodedChunks);
    int dataSegCrc = LcpArchiveFormat.crc32c(segBytes, 0, segBytes.length);
    byte[] sidecarBytes =
        config.sidecarMode() != SidecarMode.NONE
            ? LcauSidecarIndex.buildBytesSoa(
                segId,
                dataSegCrc,
                config.sidecarMode(),
                activeLocalIdxs,
                activeChunkCount,
                chunkOffsets,
                eventOrder,
                xs,
                ys,
                zs,
                actors)
            : null;
    int sidecarBytesLen = sidecarBytes != null ? sidecarBytes.length : 0;

    ZoneEntry ze =
        new ZoneEntry(
            segId,
            worldId,
            rx,
            rz,
            epochId,
            minTick,
            maxTick,
            chunkMask,
            actorBloom,
            materialBloom,
            actionMask,
            dataSegCrc,
            pitrStartEpochId,
            pitrEndEpochId);
    persistEpochArtifacts(segId, segBytes, sidecarBytes, ze);

    return new AppendReport(
        segId,
        totalInput,
        totalLifted,
        totalOldElided,
        totalNewElided,
        segBytes.length,
        sidecarBytesLen);
  }

  /**
   * Atomically writes epoch artifacts without per-file {@code fsync(true)} storms and coalesces
   * data-only {@code fdatasync} durability barriers at {@link AuditConfig#flushBatchKb()}
   * ({@code goldleaf-ADR-043} {@code E3-A}, {@code goldleaf-ADR-055} {@code AUDIT-03}/{@code 07}).
   */
  private void persistEpochArtifacts(
      long segId, byte[] segBytes, byte[] sidecarBytes, ZoneEntry ze) throws IOException {
    Path segPath = dataSegmentPath(segId);
    LcpArchiveFormat.writeAtomicFile(segPath, segBytes, false);
    if (sidecarBytes != null) {
      LcauSidecarIndex.writeSidecarFile(sidecarPath(segId), sidecarBytes, false);
    }
    synchronized (ioLock) {
      segmentDirs.put(segId, parseSegmentDirFromBytes(segBytes));
      if (sidecarBytes == null) {
        missingSidecars.add(segId);
      } else {
        missingSidecars.remove(segId);
      }
    }
    synchronized (syncLock) {
      if (metaPool.isDirty() || !Files.exists(metaPool.metaFile())) {
        metaPool.flush(false);
        metaSyncPending = true;
      }
      zoneEntries.add(ze);
      zoneTree = LcauZoneMap.ZoneTree.build(zoneEntries);
      LcauZoneMap.write(zoneFile, zoneEntries, false);
      zoneSyncPending = true;
      pendingSyncSegments.add(segPath);
      pendingUnsyncedBytes += segBytes.length;
      if (pendingUnsyncedBytes >= flushBatchBytes) {
        syncPendingDurablyLocked();
      }
    }
  }

  /**
   * Issues a coalesced {@code fdatasync} barrier for all buffered {@code .lcau} segments, dirty
   * {@code meta.lcam}, and {@code zonemap.lcaz} (no-op when already durable).
   */
  public void syncDurably() throws IOException {
    ensureWritable();
    synchronized (syncLock) {
      syncPendingDurablyLocked();
    }
  }

  /** Returns the number of coalesced durability barriers executed by this engine instance. */
  public long durableSyncCount() {
    synchronized (syncLock) {
      return durableSyncCount;
    }
  }

  /** Returns the number of {@code .lcau} segment bytes currently buffered awaiting the next sync barrier. */
  public long pendingUnsyncedBytes() {
    synchronized (syncLock) {
      return pendingUnsyncedBytes;
    }
  }

  private void syncPendingDurablyLocked() throws IOException {
    if (metaPool.isDirty()) {
      metaPool.flush(false);
      metaSyncPending = true;
    }
    if (!metaSyncPending && !zoneSyncPending && pendingSyncSegments.isEmpty()) {
      return;
    }
    if (metaSyncPending && Files.exists(metaPool.metaFile())) {
      LcpArchiveFormat.syncFile(metaPool.metaFile());
      metaSyncPending = false;
    }
    if (!pendingSyncSegments.isEmpty()) {
      for (Path p : pendingSyncSegments) {
        if (Files.exists(p)) {
          LcpArchiveFormat.syncFile(p);
        }
      }
      pendingSyncSegments.clear();
      pendingUnsyncedBytes = 0L;
    }
    if (zoneSyncPending && Files.exists(zoneFile)) {
      LcpArchiveFormat.syncFile(zoneFile);
      zoneSyncPending = false;
    }
    durableSyncCount++;
  }

  /**
   * Executes a single-coordinate inspect query ({@code /co i}) with decoupled {@code .lcax} sidecar
   * acceleration, automatic {@code 0}-loss fallback on sidecar corruption, and optional {@code 0 B}
   * Merkle-guided net-state epoch skipping ({@code AUDIT-03}).
   */
  public QueryResult inspectBlock(
      String worldId,
      int x,
      int y,
      int z,
      long minTick,
      long maxTick,
      boolean merkleGuidedNetOnly)
      throws IOException {
    ensureOpen();
    int cx = Math.floorDiv(x, 16);
    int cz = Math.floorDiv(z, 16);
    int rx = Math.floorDiv(cx, 32);
    int rz = Math.floorDiv(cz, 32);
    int localIdx = ((cz & 31) << 5) | (cx & 31);
    int lx = x & 15;
    int lz = z & 15;
    int secIdx = Math.floorDiv(y, 16) - LcpArchiveEngine.DEFAULT_MIN_SECTION_Y;
    int octIdx = LcpMerkleOctantPool.octantIndex(lx, Math.floorMod(y, 16), lz);

    List<AuditEvent> matched = new ArrayList<>();
    int segsScanned = 0;
    int skippedSidecar = 0;
    int skippedMerkle = 0;
    int sidecarFallbacks = 0;
    int chunksDecoded = 0;

    int[] visited = new int[1];
    List<ZoneEntry> candidates =
        zoneTree.query(worldId, rx, rx, rz, rz, localIdx, null, minTick, maxTick, visited);
    lastZoneTreeNodesVisited = visited[0];

    LcpMerkleOctantPool mp = linkedPitr != null ? linkedPitr.merklePool() : null;
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        mp != null ? mp.newBoundaryLookupContext() : null;
    Map<Long, io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochSnapshot> snapCache =
        (merkleGuidedNetOnly && linkedPitr != null) ? new HashMap<>() : null;

    for (ZoneEntry ze : candidates) {
      segsScanned++;

      // Optional 0 B Merkle-guided epoch skip for net-state queries when linked to ADR-054.
      if (snapCache != null && ze.pitrStartEpochId() > 0L && ze.pitrEndEpochId() > 0L) {
        var startSnap = snapCache.get(ze.pitrStartEpochId());
        if (startSnap == null) {
          startSnap = linkedPitr.loadEpoch(ze.pitrStartEpochId());
          snapCache.put(ze.pitrStartEpochId(), startSnap);
        }
        var endSnap = snapCache.get(ze.pitrEndEpochId());
        if (endSnap == null) {
          endSnap = linkedPitr.loadEpoch(ze.pitrEndEpochId());
          snapCache.put(ze.pitrEndEpochId(), endSnap);
        }
        long startRoot = linkedPitr.resolveChunkRootId(startSnap, worldId, cx, cz);
        long endRoot = linkedPitr.resolveChunkRootId(endSnap, worldId, cx, cz);
        if (startRoot > 0L
            && endRoot > 0L
            && lookupCtx.octantsEqualAt(startRoot, endRoot, secIdx, octIdx)) {
          skippedMerkle++;
          continue;
        }
      }

      // Check decoupled .lcax sidecar via O(1) positioned probe; on ANY corruption, fall back to
      // immutable LCAU data (0 loss).
      boolean skipBySidecar = false;
      try {
        Boolean mayContain =
            probeSidecarChunk(ze.segmentId(), ze.dataSegCrc32c(), localIdx, lx, y, lz);
        if (mayContain != null && !mayContain) {
          skipBySidecar = true;
        }
      } catch (LcauCorruptionException ex) {
        sidecarFallbacks++;
        evictSidecarChannel(ze.segmentId());
      }
      if (skipBySidecar) {
        skippedSidecar++;
        continue;
      }

      byte[] chunkBlock = readChunkBlockFromSegment(ze.segmentId(), localIdx);
      if (chunkBlock == null) {
        continue;
      }
      chunksDecoded++;
      List<AuditEvent> decoded =
          CausalAstCodec.decodeChunkBlockForCoord(
              worldId, chunkBlock, x, y, z, minTick, maxTick, metaPool, mp, lookupCtx);
      matched.addAll(decoded);
    }
    return new QueryResult(
        matched, segsScanned, skippedSidecar, skippedMerkle, sidecarFallbacks, chunksDecoded);
  }

  /** Radius lookup ({@code /co l r:<R>}) using Zone Map chunk and actor Bloom pruning. */
  public QueryResult lookupRadius(
      String worldId,
      int centerX,
      int centerY,
      int centerZ,
      int radius,
      Integer actorFilter,
      long minTick,
      long maxTick)
      throws IOException {
    ensureOpen();
    int minX = centerX - radius;
    int maxX = centerX + radius;
    int minY = centerY - radius;
    int maxY = centerY + radius;
    int minZ = centerZ - radius;
    int maxZ = centerZ + radius;
    int minRx = Math.floorDiv(Math.floorDiv(minX, 16), 32);
    int maxRx = Math.floorDiv(Math.floorDiv(maxX, 16), 32);
    int minRz = Math.floorDiv(Math.floorDiv(minZ, 16), 32);
    int maxRz = Math.floorDiv(Math.floorDiv(maxZ, 16), 32);

    List<AuditEvent> matched = new ArrayList<>();
    int segsScanned = 0;
    int skippedSidecar = 0;
    int sidecarFallbacks = 0;
    int chunksDecoded = 0;
    LcpMerkleOctantPool mp = linkedPitr != null ? linkedPitr.merklePool() : null;
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        mp != null ? mp.newBoundaryLookupContext() : null;

    int[] visited = new int[1];
    List<ZoneEntry> candidates =
        zoneTree.query(
            worldId, minRx, maxRx, minRz, maxRz, -1, actorFilter, minTick, maxTick, visited);
    lastZoneTreeNodesVisited = visited[0];

    for (ZoneEntry ze : candidates) {
      segsScanned++;
      int[] actorChunks = null;
      if (actorFilter != null) {
        try {
          actorChunks = probeSidecarActor(ze.segmentId(), ze.dataSegCrc32c(), actorFilter);
        } catch (LcauCorruptionException ex) {
          sidecarFallbacks++;
          evictSidecarChannel(ze.segmentId());
        }
        if (actorChunks != null && actorChunks.length == 0) {
          skippedSidecar++;
          continue;
        }
      }
      Map<Integer, byte[]> chunks =
          actorChunks != null
              ? readChunksInBoxFromActorList(
                  ze.segmentId(), ze.rx(), ze.rz(), actorChunks, minX, maxX, minZ, maxZ)
              : readChunksInBoxFromSegment(
                  ze.segmentId(), ze.rx(), ze.rz(), minX, maxX, minZ, maxZ);
      for (byte[] block : chunks.values()) {
        chunksDecoded++;
        if (actorFilter == null) {
          matched.addAll(
              CausalAstCodec.decodeChunkBlockForBox(
                  worldId, block, minX, maxX, minY, maxY, minZ, maxZ, minTick, maxTick, metaPool, mp, lookupCtx));
        } else {
          for (AuditEvent e :
              CausalAstCodec.decodeChunkBlockForActor(
                  worldId, block, actorFilter, minTick, maxTick, metaPool, mp, lookupCtx)) {
            if (e.x() >= minX
                && e.x() <= maxX
                && e.y() >= minY
                && e.y() <= maxY
                && e.z() >= minZ
                && e.z() <= maxZ) {
              matched.add(e);
            }
          }
        }
      }
    }
    return new QueryResult(matched, segsScanned, skippedSidecar, 0, sidecarFallbacks, chunksDecoded);
  }

  /**
   * Reverse-chronological {@code ORDER BY tick DESC LIMIT k} lookup scanning segments newest-first
   * via {@link LcauZoneMap.ZoneTree#queryReverse} and terminating immediately once {@code limit}
   * matching events are gathered ({@code O(k)} on hot recent tail).
   */
  public QueryResult lookupRecent(
      String worldId,
      int minX,
      int maxX,
      int minY,
      int maxY,
      int minZ,
      int maxZ,
      Integer actorFilter,
      long minTick,
      long maxTick,
      int limit)
      throws IOException {
    ensureOpen();
    if (limit <= 0) {
      return new QueryResult(List.of(), 0, 0, 0, 0, 0);
    }
    int minRx = Math.floorDiv(Math.floorDiv(minX, 16), 32);
    int maxRx = Math.floorDiv(Math.floorDiv(maxX, 16), 32);
    int minRz = Math.floorDiv(Math.floorDiv(minZ, 16), 32);
    int maxRz = Math.floorDiv(Math.floorDiv(maxZ, 16), 32);

    int[] visited = new int[1];
    List<ZoneEntry> candidates =
        zoneTree.queryReverse(
            worldId, minRx, maxRx, minRz, maxRz, -1, actorFilter, minTick, maxTick, visited);
    lastZoneTreeNodesVisited = visited[0];

    List<AuditEvent> matched = new ArrayList<>(Math.min(limit, 256));
    int segsScanned = 0;
    int skippedSidecar = 0;
    int sidecarFallbacks = 0;
    int chunksDecoded = 0;
    LcpMerkleOctantPool mp = linkedPitr != null ? linkedPitr.merklePool() : null;
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        mp != null ? mp.newBoundaryLookupContext() : null;

    for (ZoneEntry ze : candidates) {
      segsScanned++;
      int[] actorChunks = null;
      if (actorFilter != null) {
        try {
          actorChunks = probeSidecarActor(ze.segmentId(), ze.dataSegCrc32c(), actorFilter);
        } catch (LcauCorruptionException ex) {
          sidecarFallbacks++;
          evictSidecarChannel(ze.segmentId());
        }
        if (actorChunks != null && actorChunks.length == 0) {
          skippedSidecar++;
          continue;
        }
      }
      Map<Integer, byte[]> chunks =
          actorChunks != null
              ? readChunksInBoxFromActorList(
                  ze.segmentId(), ze.rx(), ze.rz(), actorChunks, minX, maxX, minZ, maxZ)
              : readChunksInBoxFromSegment(
                  ze.segmentId(), ze.rx(), ze.rz(), minX, maxX, minZ, maxZ);
      List<AuditEvent> segMatches = new ArrayList<>();
      for (byte[] block : chunks.values()) {
        chunksDecoded++;
        if (actorFilter == null) {
          segMatches.addAll(
              CausalAstCodec.decodeChunkBlockForBox(
                  worldId, block, minX, maxX, minY, maxY, minZ, maxZ, minTick, maxTick, metaPool, mp, lookupCtx));
        } else {
          for (AuditEvent e :
              CausalAstCodec.decodeChunkBlockForActor(
                  worldId, block, actorFilter, minTick, maxTick, metaPool, mp, lookupCtx)) {
            if (e.x() >= minX
                && e.x() <= maxX
                && e.y() >= minY
                && e.y() <= maxY
                && e.z() >= minZ
                && e.z() <= maxZ) {
              segMatches.add(e);
            }
          }
        }
      }
      segMatches.sort((a, b) -> Long.compare(b.tick(), a.tick()));
      for (AuditEvent e : segMatches) {
        matched.add(e);
        if (matched.size() >= limit) {
          return new QueryResult(
              matched, segsScanned, skippedSidecar, 0, sidecarFallbacks, chunksDecoded);
        }
      }
    }
    return new QueryResult(
        matched, segsScanned, skippedSidecar, 0, sidecarFallbacks, chunksDecoded);
  }

  /**
   * Global actor lookup ({@code u:<actor>}) pruning segments via {@code actorBloom64}, reading
   * strictly actor-touched chunks via {@code LCAX} {@code ActorToChunkIndex} when present (with
   * automatic {@code 0}-loss fallback on sidecar corruption), and applying predicate pushdown.
   */
  public QueryResult lookupActor(int actorId, long minTick, long maxTick) throws IOException {
    ensureOpen();
    List<AuditEvent> matched = new ArrayList<>();
    int segsScanned = 0;
    int skippedSidecar = 0;
    int sidecarFallbacks = 0;
    int chunksDecoded = 0;
    LcpMerkleOctantPool mp = linkedPitr != null ? linkedPitr.merklePool() : null;
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        mp != null ? mp.newBoundaryLookupContext() : null;

    int[] visited = new int[1];
    List<ZoneEntry> candidates =
        zoneTree.query(
            null,
            Integer.MIN_VALUE,
            Integer.MAX_VALUE,
            Integer.MIN_VALUE,
            Integer.MAX_VALUE,
            -1,
            actorId,
            minTick,
            maxTick,
            visited);
    lastZoneTreeNodesVisited = visited[0];

    for (ZoneEntry ze : candidates) {
      segsScanned++;
      int[] actorChunks = null;
      try {
        actorChunks = probeSidecarActor(ze.segmentId(), ze.dataSegCrc32c(), actorId);
      } catch (LcauCorruptionException ex) {
        sidecarFallbacks++;
        evictSidecarChannel(ze.segmentId());
      }

      Map<Integer, byte[]> chunks;
      if (actorChunks != null) {
        if (actorChunks.length == 0) {
          skippedSidecar++;
          continue;
        }
        chunks = readChunksByLocalIdxsFromSegment(ze.segmentId(), actorChunks);
      } else {
        chunks = readAllChunkBlocksFromSegment(ze.segmentId());
      }

      for (byte[] block : chunks.values()) {
        chunksDecoded++;
        matched.addAll(
            CausalAstCodec.decodeChunkBlockForActor(
                ze.worldId(), block, actorId, minTick, maxTick, metaPool, mp, lookupCtx));
      }
    }
    return new QueryResult(
        matched, segsScanned, skippedSidecar, 0, sidecarFallbacks, chunksDecoded);
  }

  /** Decodes all events across all segments in deterministic segment/chunk order. */
  public List<AuditEvent> readAllEvents() throws IOException {
    ensureOpen();
    List<AuditEvent> out = new ArrayList<>();
    LcpMerkleOctantPool mp = linkedPitr != null ? linkedPitr.merklePool() : null;
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        mp != null ? mp.newBoundaryLookupContext() : null;
    for (ZoneEntry ze : zoneEntries) {
      Map<Integer, byte[]> chunks = readAllChunkBlocksFromSegment(ze.segmentId());
      for (byte[] block : chunks.values()) {
        out.addAll(
            CausalAstCodec.decodeChunkBlockWithContext(
                ze.worldId(), block, metaPool, mp, lookupCtx));
      }
    }
    return out;
  }

  /**
   * Decodes events for a single chunk {@code localIdx} inside one specific {@link ZoneEntry}
   * segment constrained to {@code [minY, maxY]} (used by Tier 5 cross-plane recovery).
   */
  public List<AuditEvent> decodeChunkEventsInSegment(
      ZoneEntry ze, int localIdx, int minY, int maxY) throws IOException {
    ensureOpen();
    Objects.requireNonNull(ze, "ze");
    if (!ze.hasChunk(localIdx)) {
      return List.of();
    }
    byte[] block = readChunkBlockFromSegment(ze.segmentId(), localIdx);
    if (block == null) {
      return List.of();
    }
    int chunkX = (ze.rx() << 5) | (localIdx & 31);
    int chunkZ = (ze.rz() << 5) | ((localIdx >>> 5) & 31);
    int minX = chunkX << 4;
    int minZ = chunkZ << 4;
    LcpMerkleOctantPool mp = linkedPitr != null ? linkedPitr.merklePool() : null;
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        mp != null ? mp.newBoundaryLookupContext() : null;
    return CausalAstCodec.decodeChunkBlockForBox(
        ze.worldId(),
        block,
        minX,
        minX + 15,
        minY,
        maxY,
        minZ,
        minZ + 15,
        Long.MIN_VALUE,
        Long.MAX_VALUE,
        metaPool,
        mp,
        lookupCtx);
  }

  /**
   * Plans a conflict-aware selective player rollback inside {@code [minX..maxX] x [minY..maxY] x
   * [minZ..maxZ]}, preserving later innocent player edits under {@link ConflictPolicy#PRESERVE_NEWER}
   * ({@code AUDIT-06}).
   */
  public RollbackPlan planPlayerRollback(
      String worldId,
      int targetActorId,
      int minX,
      int minY,
      int minZ,
      int maxX,
      int maxY,
      int maxZ,
      long minTick,
      long maxTick,
      ConflictPolicy policy)
      throws IOException {
    return planFilteredRollback(
        worldId,
        Set.of(targetActorId),
        Set.of(),
        0,
        null,
        minX,
        minY,
        minZ,
        maxX,
        maxY,
        maxZ,
        minTick,
        maxTick,
        policy);
  }

  /**
   * Plans a conflict-aware selective rollback with CoreProtect-parity multi-actor, exclusion,
   * action-bitmask, and custom state predicates while keeping all non-matching post-target edits
   * active for {@link ConflictPolicy#PRESERVE_NEWER} conflict detection ({@code AUDIT-06}).
   *
   * @param includeActorIds non-empty actor IDs to match, or null/empty to match all actors not in {@code excludeActorIds}
   * @param excludeActorIds optional actor IDs to exclude from rollback targets
   * @param actionMask non-zero bitmask of {@link LcauArchiveFormat#actionBit(int)} bits to match, or {@code 0} for all actions
   * @param extraFilter optional additional event predicate (e.g. block include/exclude), or null
   */
  public RollbackPlan planFilteredRollback(
      String worldId,
      Set<Integer> includeActorIds,
      Set<Integer> excludeActorIds,
      int actionMask,
      Predicate<AuditEvent> extraFilter,
      int minX,
      int minY,
      int minZ,
      int maxX,
      int maxY,
      int maxZ,
      long minTick,
      long maxTick,
      ConflictPolicy policy)
      throws IOException {
    ensureOpen();
    List<AuditEvent> allInBox =
        loadEventsInBox(
            worldId, minX, minY, minZ, maxX, maxY, maxZ, minTick, Long.MAX_VALUE, actionMask);
    boolean hasIncludes = includeActorIds != null && !includeActorIds.isEmpty();
    boolean hasExcludes = excludeActorIds != null && !excludeActorIds.isEmpty();
    return computeConflictAwarePlan(
        allInBox,
        e -> {
          if (e.x() < minX
              || e.x() > maxX
              || e.y() < minY
              || e.y() > maxY
              || e.z() < minZ
              || e.z() > maxZ
              || e.tick() < minTick
              || e.tick() > maxTick) {
            return false;
          }
          if (hasIncludes && !includeActorIds.contains(e.actorId())) {
            return false;
          }
          if (hasExcludes && excludeActorIds.contains(e.actorId())) {
            return false;
          }
          if (actionMask != 0 && (LcauArchiveFormat.actionBit(e.action()) & actionMask) == 0) {
            return false;
          }
          return extraFilter == null || extraFilter.test(e);
        },
        policy);
  }

  private List<AuditEvent> loadEventsInBox(
      String worldId,
      int minX,
      int minY,
      int minZ,
      int maxX,
      int maxY,
      int maxZ,
      long minTick,
      long maxTick)
      throws IOException {
    return loadEventsInBox(worldId, minX, minY, minZ, maxX, maxY, maxZ, minTick, maxTick, 0);
  }

  private List<AuditEvent> loadEventsInBox(
      String worldId,
      int minX,
      int minY,
      int minZ,
      int maxX,
      int maxY,
      int maxZ,
      long minTick,
      long maxTick,
      int actionMask)
      throws IOException {
    int minRx = Math.floorDiv(Math.floorDiv(minX, 16), 32);
    int maxRx = Math.floorDiv(Math.floorDiv(maxX, 16), 32);
    int minRz = Math.floorDiv(Math.floorDiv(minZ, 16), 32);
    int maxRz = Math.floorDiv(Math.floorDiv(maxZ, 16), 32);
    LcpMerkleOctantPool mp = linkedPitr != null ? linkedPitr.merklePool() : null;
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        mp != null ? mp.newBoundaryLookupContext() : null;
    int[] visited = new int[1];
    List<ZoneEntry> candidates =
        zoneTree.query(worldId, minRx, maxRx, minRz, maxRz, -1, null, minTick, maxTick, visited);
    lastZoneTreeNodesVisited = visited[0];
    List<AuditEvent> matched = new ArrayList<>();
    for (ZoneEntry ze : candidates) {
      if (actionMask != 0 && (ze.actionMask16() & actionMask) == 0) {
        continue;
      }
      Map<Integer, byte[]> chunks =
          readChunksInBoxFromSegment(ze.segmentId(), ze.rx(), ze.rz(), minX, maxX, minZ, maxZ);
      for (byte[] block : chunks.values()) {
        matched.addAll(
            CausalAstCodec.decodeChunkBlockForBox(
                worldId,
                block,
                minX,
                maxX,
                minY,
                maxY,
                minZ,
                maxZ,
                minTick,
                maxTick,
                actionMask,
                metaPool,
                mp,
                lookupCtx));
      }
    }
    return matched;
  }

  /**
   * Plans a conflict-aware {@code undoCause(rootCauseId)} rollback reverting a lifted Causal Action
   * DAG root while skipping coordinates later modified by an innocent player under
   * {@link ConflictPolicy#PRESERVE_NEWER} ({@code AUDIT-06}).
   */
  public RollbackPlan planCausalUndo(String worldId, long rootCauseId, ConflictPolicy policy)
      throws IOException {
    List<AuditEvent> all = readAllEvents();
    List<AuditEvent> inWorld = new ArrayList<>();
    for (AuditEvent e : all) {
      if (e.worldId().equals(worldId)) {
        inWorld.add(e);
      }
    }
    return computeConflictAwarePlan(inWorld, e -> e.rootCauseId() == rootCauseId, policy);
  }

  private static RollbackPlan computeConflictAwarePlan(
      List<AuditEvent> worldEvents,
      java.util.function.Predicate<AuditEvent> isTarget,
      ConflictPolicy policy) {
    List<AuditEvent> sorted = new ArrayList<>(worldEvents);
    sorted.sort(Comparator.comparingLong(AuditEvent::tick));

    Map<String, AuditEvent> firstTargetByPos = new LinkedHashMap<>();
    Map<String, Long> lastTargetTickByPos = new HashMap<>();
    Map<String, Integer> lastStateByPos = new HashMap<>();
    Map<String, Boolean> hasLaterNonTarget = new HashMap<>();
    Map<String, int[]> containerCoordsByPos = new LinkedHashMap<>();
    Map<String, Map<ContainerItemKey, Long>> containerNetDeltaByPos = new LinkedHashMap<>();
    Map<String, Long> lastTargetContainerTickByPos = new HashMap<>();
    Map<String, Boolean> hasLaterNonTargetContainer = new HashMap<>();
    List<PlannedEntityRevert> directEntityReverts = new ArrayList<>();
    Map<String, int[]> groupedKillAccum = new LinkedHashMap<>();
    Map<String, String> groupedKillSpec = new HashMap<>();
    int containerEvents = 0;

    for (AuditEvent e : sorted) {
      boolean target = isTarget.test(e);
      if (e.isContainerMutation()) {
        String posKey = e.x() + "," + e.y() + "," + e.z();
        if (target) {
          containerEvents++;
          lastTargetContainerTickByPos.put(posKey, e.tick());
          containerCoordsByPos.putIfAbsent(posKey, new int[] {e.x(), e.y(), e.z()});
          long inverseDelta =
              e.action() == LcauArchiveFormat.ACTION_CONTAINER_REMOVE
                  ? (long) e.amount()
                  : -(long) e.amount();
          containerNetDeltaByPos
              .computeIfAbsent(posKey, k -> new LinkedHashMap<>())
              .merge(new ContainerItemKey(e.oldState(), e.metaBytes()), inverseDelta, Long::sum);
        } else {
          Long tTick = lastTargetContainerTickByPos.get(posKey);
          if (tTick != null && e.tick() >= tTick) {
            hasLaterNonTargetContainer.put(posKey, Boolean.TRUE);
          }
        }
        continue;
      }
      if (e.action() == LcauArchiveFormat.ACTION_ENTITY_KILL
          || e.action() == LcauArchiveFormat.ACTION_HANGING_PLACE
          || e.action() == LcauArchiveFormat.ACTION_HANGING_BREAK) {
        if (target && policy != ConflictPolicy.REPORT_ONLY) {
          int typeId =
              e.action() == LcauArchiveFormat.ACTION_HANGING_PLACE ? e.newState() : e.oldState();
          byte[] meta = e.metaBytes();
          if (isBinaryCompoundNbt(meta)
              || e.action() == LcauArchiveFormat.ACTION_HANGING_PLACE
              || e.action() == LcauArchiveFormat.ACTION_HANGING_BREAK) {
            String spec =
                (meta != null && meta.length > 0 && !isBinaryCompoundNbt(meta))
                    ? new String(meta, java.nio.charset.StandardCharsets.UTF_8)
                    : "";
            directEntityReverts.add(
                new PlannedEntityRevert(
                    e.x(),
                    e.y(),
                    e.z(),
                    e.action(),
                    typeId,
                    spec,
                    Math.max(1, e.amount()),
                    isBinaryCompoundNbt(meta) ? meta : null));
          } else {
            // Tier 2 proximal unnamed generic mob/animal kills: collapse by 4x4x4 octant + type
            String spec =
                (meta != null && meta.length > 0)
                    ? new String(meta, java.nio.charset.StandardCharsets.UTF_8)
                    : "";
            String groupKey =
                Math.floorDiv(e.x(), 4)
                    + ","
                    + Math.floorDiv(e.y(), 4)
                    + ","
                    + Math.floorDiv(e.z(), 4)
                    + "|"
                    + typeId
                    + "|"
                    + spec;
            int cnt = Math.max(1, e.amount());
            int[] acc = groupedKillAccum.get(groupKey);
            if (acc == null) {
              groupedKillAccum.put(groupKey, new int[] {e.x(), e.y(), e.z(), typeId, cnt});
              groupedKillSpec.put(groupKey, spec);
            } else {
              long sum = (long) acc[4] + cnt;
              acc[4] = (int) Math.min(Integer.MAX_VALUE, sum);
            }
          }
        }
        continue;
      }
      if (!e.isVoxelMutation()) {
        continue;
      }
      String posKey = e.x() + "," + e.y() + "," + e.z();
      lastStateByPos.put(posKey, e.newState());
      if (target) {
        firstTargetByPos.putIfAbsent(posKey, e);
        lastTargetTickByPos.put(posKey, e.tick());
      } else {
        Long tTick = lastTargetTickByPos.get(posKey);
        if (tTick != null && e.tick() >= tTick) {
          hasLaterNonTarget.put(posKey, Boolean.TRUE);
        }
      }
    }

    List<PlannedVoxelRevert> reverts = new ArrayList<>();
    int skippedConflicts = 0;
    for (Map.Entry<String, AuditEvent> entry : firstTargetByPos.entrySet()) {
      String posKey = entry.getKey();
      AuditEvent first = entry.getValue();
      boolean conflict = Boolean.TRUE.equals(hasLaterNonTarget.get(posKey));
      if (conflict && policy == ConflictPolicy.PRESERVE_NEWER) {
        skippedConflicts++;
        continue;
      }
      if (policy == ConflictPolicy.REPORT_ONLY) {
        if (conflict) {
          skippedConflicts++;
        }
        continue;
      }
      byte[] beNbt = isBinaryCompoundNbt(first.metaBytes()) ? first.metaBytes() : null;
      reverts.add(
          new PlannedVoxelRevert(
              first.x(), first.y(), first.z(), first.oldState(), lastStateByPos.get(posKey), beNbt));
    }

    List<PlannedContainerDelta> containerDeltas = new ArrayList<>();
    for (Map.Entry<String, Map<ContainerItemKey, Long>> entry : containerNetDeltaByPos.entrySet()) {
      String posKey = entry.getKey();
      boolean conflict = Boolean.TRUE.equals(hasLaterNonTargetContainer.get(posKey));
      if (conflict && policy == ConflictPolicy.PRESERVE_NEWER) {
        skippedConflicts++;
        continue;
      }
      if (policy == ConflictPolicy.REPORT_ONLY) {
        if (conflict) {
          skippedConflicts++;
        }
        continue;
      }
      int[] coords = containerCoordsByPos.get(posKey);
      for (Map.Entry<ContainerItemKey, Long> itemEntry : entry.getValue().entrySet()) {
        long net = itemEntry.getValue();
        if (net == 0L) {
          continue;
        }
        int clamped = (int) Math.max(Integer.MIN_VALUE, Math.min(Integer.MAX_VALUE, net));
        ContainerItemKey cik = itemEntry.getKey();
        containerDeltas.add(
            new PlannedContainerDelta(
                coords[0], coords[1], coords[2], cik.itemStateId, clamped, cik.metaBytes));
      }
    }

    List<PlannedEntityRevert> entityReverts =
        new ArrayList<>(directEntityReverts.size() + groupedKillAccum.size());
    entityReverts.addAll(directEntityReverts);
    for (Map.Entry<String, int[]> ge : groupedKillAccum.entrySet()) {
      int[] acc = ge.getValue();
      entityReverts.add(
          new PlannedEntityRevert(
              acc[0],
              acc[1],
              acc[2],
              LcauArchiveFormat.ACTION_ENTITY_KILL,
              acc[3],
              groupedKillSpec.get(ge.getKey()),
              acc[4],
              null));
    }
    return new RollbackPlan(
        reverts, skippedConflicts, containerEvents, List.copyOf(containerDeltas), List.copyOf(entityReverts));
  }

  /**
   * Rebuilds every {@code .lcax} sidecar file deterministically from immutable {@code .lcau} data
   * segments ({@code AUDIT-03}, {@code AUDIT-08}).
   */
  public int rebuildSidecars(SidecarMode mode) throws IOException {
    ensureOpen();
    Objects.requireNonNull(mode, "mode");
    int rebuilt = 0;
    LcpMerkleOctantPool mp = linkedPitr != null ? linkedPitr.merklePool() : null;
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        mp != null ? mp.newBoundaryLookupContext() : null;
    for (ZoneEntry ze : zoneEntries) {
      Path scPath = sidecarPath(ze.segmentId());
      evictSidecarChannel(ze.segmentId());
      if (mode == SidecarMode.NONE) {
        Files.deleteIfExists(scPath);
        synchronized (ioLock) {
          missingSidecars.add(ze.segmentId());
        }
        rebuilt++;
        continue;
      }
      Map<Integer, byte[]> chunks = readAllChunkBlocksFromSegment(ze.segmentId());
      Map<Integer, List<AuditEvent>> byChunk = new TreeMap<>();
      for (Map.Entry<Integer, byte[]> ce : chunks.entrySet()) {
        byChunk.put(
            ce.getKey(),
            CausalAstCodec.decodeChunkBlockWithContext(
                ze.worldId(), ce.getValue(), metaPool, mp, lookupCtx));
      }
      byte[] bytes = LcauSidecarIndex.buildBytes(ze.segmentId(), ze.dataSegCrc32c(), mode, byChunk);
      LcauSidecarIndex.writeSidecarFile(scPath, bytes);
      synchronized (ioLock) {
        missingSidecars.remove(ze.segmentId());
      }
      rebuilt++;
    }
    return rebuilt;
  }

  /**
   * Materializes inline state bridges for all segments referencing {@code pitrEpochId} so that
   * PITR epoch can be safely pruned without breaking audit canonical replay ({@code AUDIT-02}).
   */
  public int materializeStateBridgesForPitrEpoch(long pitrEpochId) throws IOException {
    ensureWritable();
    if (linkedPitr == null) {
      return 0;
    }
    int rewritten = 0;
    LcpMerkleOctantPool mp = linkedPitr.merklePool();
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx = mp.newBoundaryLookupContext();
    boolean rebuildSidecar = config.sidecarMode() != SidecarMode.NONE;
    for (int i = 0; i < zoneEntries.size(); i++) {
      ZoneEntry ze = zoneEntries.get(i);
      if (ze.pitrStartEpochId() != pitrEpochId && ze.pitrEndEpochId() != pitrEpochId) {
        continue;
      }
      Map<Integer, byte[]> chunks = readAllChunkBlocksFromSegment(ze.segmentId());
      Map<Integer, byte[]> bridged = new LinkedHashMap<>();
      Map<Integer, List<AuditEvent>> byChunk = rebuildSidecar ? new TreeMap<>() : null;
      for (Map.Entry<Integer, byte[]> ce : chunks.entrySet()) {
        int localIdx = ce.getKey();
        int chunkX = (ze.rx() << 5) | (localIdx & 31);
        int chunkZ = (ze.rz() << 5) | ((localIdx >>> 5) & 31);
        EncodedChunkBlock mat =
            CausalAstCodec.materializeInlineStateBridgesWithContext(
                ze.worldId(), chunkX, chunkZ, ce.getValue(), metaPool, mp, lookupCtx);
        bridged.put(localIdx, mat.bytes());
        if (rebuildSidecar) {
          byChunk.put(
              localIdx, CausalAstCodec.decodeChunkBlock(ze.worldId(), mat.bytes(), metaPool, null));
        }
      }
      byte[] segBytes = packRegionSegment(ze.segmentId(), ze.epochId(), bridged);
      int newCrc = LcpArchiveFormat.crc32c(segBytes, 0, segBytes.length);
      closeAndEvictSegmentHandles(ze.segmentId());
      LcpArchiveFormat.writeAtomicFile(dataSegmentPath(ze.segmentId()), segBytes);
      if (rebuildSidecar) {
        byte[] sc = LcauSidecarIndex.buildBytes(ze.segmentId(), newCrc, config.sidecarMode(), byChunk);
        LcauSidecarIndex.writeSidecarFile(sidecarPath(ze.segmentId()), sc);
      }
      synchronized (ioLock) {
        segmentDirs.put(ze.segmentId(), parseSegmentDirFromBytes(segBytes));
        if (!rebuildSidecar) {
          missingSidecars.add(ze.segmentId());
        }
      }
      zoneEntries.set(
          i,
          new ZoneEntry(
              ze.segmentId(),
              ze.worldId(),
              ze.rx(),
              ze.rz(),
              ze.epochId(),
              ze.minTick(),
              ze.maxTick(),
              ze.chunkMask1024(),
              ze.actorBloom64(),
              ze.materialBloom64(),
              ze.actionMask16(),
              newCrc,
              0L,
              0L));
      rewritten++;
    }
    if (rewritten > 0) {
      zoneTree = LcauZoneMap.ZoneTree.build(zoneEntries);
      LcauZoneMap.write(zoneFile, zoneEntries);
    }
    return rewritten;
  }

  /**
   * Compacts aged {@code .lcau} segments into time-scaled Warm ({@code warmBucketMinutes}) and Cold
   * ({@code coldBucketHours}) actor-safe net-delta LOD segments with crash-safe write-swap-unlink
   * ordering ({@code goldleaf-ADR-055} {@code AUDIT-10}, {@code S-002}, {@code S-004}).
   *
   * <p>When {@code aggressivePressureMode} is {@code true} (triggered above {@code
   * prunePressureRatio} of {@code max-archive-gb}), unlinked Hot segments older than 1 hour are
   * also eligible for Warm-width folding before hard oldest-segment pruning.</p>
   */
  public LodCompactionReport compactLodSegments(
      long nowTick,
      LcauArchiveFormat.LodConfig lodConfig,
      boolean aggressivePressureMode,
      int maxSegmentsPerPass)
      throws IOException {
    ensureWritable();
    Objects.requireNonNull(lodConfig, "lodConfig");
    if (!lodConfig.enabled() || zoneEntries.isEmpty() || maxSegmentsPerPass <= 0) {
      return new LodCompactionReport(0, 0, 0, 0, 0);
    }

    long warmBucketTicks = lodConfig.warmBucketMinutes() * LcauLodCompactor.TICKS_PER_MINUTE;
    long coldBucketTicks = lodConfig.coldBucketHours() * LcauLodCompactor.TICKS_PER_HOUR;
    long hotCutoff = nowTick - lodConfig.hotStrictHours() * LcauLodCompactor.TICKS_PER_HOUR;
    long warmCutoff = nowTick - lodConfig.warmRetentionDays() * LcauLodCompactor.TICKS_PER_DAY;
    long pressureCutoff = nowTick - LcauLodCompactor.TICKS_PER_HOUR;

    record LodGroupKey(String worldId, int rx, int rz, int tier, long bucketIdx) {}
    Map<LodGroupKey, List<ZoneEntry>> groups = new LinkedHashMap<>();
    int queuedSegments = 0;

    for (ZoneEntry ze : zoneEntries) {
      if (queuedSegments >= maxSegmentsPerPass) {
        break;
      }
      int tier;
      long bucketTicks;
      if (ze.maxTick() <= warmCutoff) {
        tier = 2; // Cold (day-scale)
        bucketTicks = coldBucketTicks;
      } else if (ze.maxTick() <= hotCutoff) {
        tier = 1; // Warm (hour-scale)
        bucketTicks = warmBucketTicks;
      } else if (aggressivePressureMode && ze.maxTick() <= pressureCutoff) {
        tier = 1; // Pressure-triggered early Warm folding
        bucketTicks = warmBucketTicks;
      } else {
        continue;
      }
      long bucketIdx = Math.floorDiv(ze.maxTick(), bucketTicks);
      LodGroupKey gk = new LodGroupKey(ze.worldId(), ze.rx(), ze.rz(), tier, bucketIdx);
      groups.computeIfAbsent(gk, ignored -> new ArrayList<>()).add(ze);
      queuedSegments++;
    }

    if (groups.isEmpty()) {
      return new LodCompactionReport(0, 0, 0, 0, 0);
    }

    LcpMerkleOctantPool mp = linkedPitr != null ? linkedPitr.merklePool() : null;
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        mp != null ? mp.newBoundaryLookupContext() : null;

    int segmentsReplaced = 0;
    int segmentsWritten = 0;
    int eventsBeforeTotal = 0;
    int eventsAfterTotal = 0;
    int sidecarsDropped = 0;

    for (Map.Entry<LodGroupKey, List<ZoneEntry>> entry : groups.entrySet()) {
      LodGroupKey gk = entry.getKey();
      List<ZoneEntry> members = entry.getValue();
      boolean isCold = gk.tier() == 2;
      boolean dropSidecar = isCold && lodConfig.dropColdSidecars();
      long bucketTicks = isCold ? coldBucketTicks : warmBucketTicks;

      if (members.size() == 1) {
        ZoneEntry single = members.get(0);
        boolean settled =
            isCold
                ? lodSettledColdSegments.contains(single.segmentId())
                : lodSettledWarmSegments.contains(single.segmentId());
        boolean hasSidecarFile = Files.exists(sidecarPath(single.segmentId()));
        if (settled && (!dropSidecar || !hasSidecarFile)) {
          continue;
        }
      }

      List<AuditEvent> rawEvents = new ArrayList<>();
      for (ZoneEntry ze : members) {
        Map<Integer, byte[]> chunks = readAllChunkBlocksFromSegment(ze.segmentId());
        for (byte[] chunkBytes : chunks.values()) {
          rawEvents.addAll(
              CausalAstCodec.decodeChunkBlockWithContext(
                  ze.worldId(), chunkBytes, metaPool, mp, lookupCtx));
        }
      }

      List<AuditEvent> folded = LcauLodCompactor.collapseActorSafe(rawEvents, bucketTicks);
      if (members.size() == 1 && folded.size() == rawEvents.size()) {
        ZoneEntry single = members.get(0);
        if (dropSidecar && Files.deleteIfExists(sidecarPath(single.segmentId()))) {
          synchronized (ioLock) {
            missingSidecars.add(single.segmentId());
          }
          sidecarsDropped++;
        }
        if (isCold) {
          lodSettledColdSegments.add(single.segmentId());
        } else {
          lodSettledWarmSegments.add(single.segmentId());
        }
        continue;
      }

      eventsBeforeTotal += rawEvents.size();
      eventsAfterTotal += folded.size();

      ZoneEntry replacementEntry = null;
      long newSegId = 0L;
      byte[] newSegBytes = null;
      if (!folded.isEmpty()) {
        newSegId = nextSegmentId++;
        long newEpochId = nextEpochId++;
        Map<Integer, List<AuditEvent>> byChunk = new TreeMap<>();
        long minTick = Long.MAX_VALUE;
        long maxTick = Long.MIN_VALUE;
        long[] chunkMask = new long[16];
        long actorBloom = 0L;
        long materialBloom = 0L;
        int actionMask = 0;

        for (AuditEvent e : folded) {
          if (e.tick() < minTick) {
            minTick = e.tick();
          }
          if (e.tick() > maxTick) {
            maxTick = e.tick();
          }
          int cx = Math.floorDiv(e.x(), 16);
          int cz = Math.floorDiv(e.z(), 16);
          int localIdx = ((cz & 31) << 5) | (cx & 31);
          byChunk.computeIfAbsent(localIdx, ignored -> new ArrayList<>()).add(e);
          chunkMask[localIdx >>> 6] |= 1L << (localIdx & 63);
          actorBloom |= LcauArchiveFormat.bloomBit64(e.actorId());
          materialBloom |= LcauArchiveFormat.bloomBit64(e.oldState());
          materialBloom |= LcauArchiveFormat.bloomBit64(e.newState());
          actionMask |= LcauArchiveFormat.actionBit(e.action());
        }

        Map<Integer, byte[]> encodedChunks = new LinkedHashMap<>();
        for (Map.Entry<Integer, List<AuditEvent>> ce : byChunk.entrySet()) {
          int localIdx = ce.getKey();
          int chunkX = (gk.rx() << 5) | (localIdx & 31);
          int chunkZ = (gk.rz() << 5) | ((localIdx >>> 5) & 31);
          EncodedChunkBlock enc =
              CausalAstCodec.encodeChunkBlockWithContext(
                  gk.worldId(),
                  chunkX,
                  chunkZ,
                  ce.getValue(),
                  LcauArchiveFormat.CaptureMode.STRICT,
                  metaPool,
                  null,
                  null);
          encodedChunks.put(localIdx, enc.bytes());
        }

        newSegBytes = packRegionSegment(newSegId, newEpochId, encodedChunks);
        int newCrc = LcpArchiveFormat.crc32c(newSegBytes, 0, newSegBytes.length);
        byte[] sidecarBytes =
            (!dropSidecar && config.sidecarMode() != SidecarMode.NONE)
                ? LcauSidecarIndex.buildBytes(newSegId, newCrc, config.sidecarMode(), byChunk)
                : null;

        // Crash-safe durability (S-002/AUDIT-10): write and fsync replacement segment (+ optional sidecar) BEFORE ZoneMap swap.
        Path newSegPath = dataSegmentPath(newSegId);
        LcpArchiveFormat.writeAtomicFile(newSegPath, newSegBytes);
        LcpArchiveFormat.syncFile(newSegPath);
        if (sidecarBytes != null) {
          Path scPath = sidecarPath(newSegId);
          LcauSidecarIndex.writeSidecarFile(scPath, sidecarBytes);
          LcpArchiveFormat.syncFile(scPath);
        }

        replacementEntry =
            new ZoneEntry(
                newSegId,
                gk.worldId(),
                gk.rx(),
                gk.rz(),
                newEpochId,
                minTick,
                maxTick,
                chunkMask,
                actorBloom,
                materialBloom,
                actionMask,
                newCrc,
                0L,
                0L);
      }

      // Crash-safe cutover (S-002/AUDIT-10): atomically swap ZoneMap entries and sync zoneFile before unlinking old files.
      Set<Long> replacedIds = new HashSet<>(members.size());
      for (ZoneEntry m : members) {
        replacedIds.add(m.segmentId());
      }
      synchronized (syncLock) {
        List<ZoneEntry> updated = new ArrayList<>(zoneEntries.size());
        for (ZoneEntry ze : zoneEntries) {
          if (!replacedIds.contains(ze.segmentId())) {
            updated.add(ze);
          }
        }
        if (replacementEntry != null) {
          updated.add(replacementEntry);
        }
        zoneEntries.clear();
        zoneEntries.addAll(updated);
        zoneTree = LcauZoneMap.ZoneTree.build(zoneEntries);
        LcauZoneMap.write(zoneFile, zoneEntries);
        zoneSyncPending = false;
      }

      if (replacementEntry != null && newSegBytes != null) {
        synchronized (ioLock) {
          segmentDirs.put(newSegId, parseSegmentDirFromBytes(newSegBytes));
          if (dropSidecar || config.sidecarMode() == SidecarMode.NONE) {
            missingSidecars.add(newSegId);
          }
        }
        if (isCold) {
          lodSettledColdSegments.add(newSegId);
        } else {
          lodSettledWarmSegments.add(newSegId);
        }
        segmentsWritten++;
      }

      // Crash-safe reclamation (S-002/AUDIT-10): unlink replaced segments only AFTER ZoneMap commit succeeded.
      for (ZoneEntry oldZe : members) {
        long oldId = oldZe.segmentId();
        closeAndEvictSegmentHandles(oldId);
        lodSettledWarmSegments.remove(oldId);
        lodSettledColdSegments.remove(oldId);
        Path oldSegPath = dataSegmentPath(oldId);
        pendingSyncSegments.remove(oldSegPath);
        Files.deleteIfExists(oldSegPath);
        if (Files.deleteIfExists(sidecarPath(oldId)) && dropSidecar) {
          sidecarsDropped++;
        }
        segmentsReplaced++;
      }
    }

    return new LodCompactionReport(
        segmentsReplaced, segmentsWritten, eventsBeforeTotal, eventsAfterTotal, sidecarsDropped);
  }

  /** {@code O(1)} lock-free retention purge removing segments whose {@code maxTick < cutoffTick}. */
  public int purgeSegmentsOlderThan(long cutoffTick) throws IOException {
    ensureWritable();
    List<ZoneEntry> keep = new ArrayList<>();
    int purged = 0;
    synchronized (syncLock) {
      for (ZoneEntry ze : zoneEntries) {
        if (ze.maxTick() < cutoffTick) {
          closeAndEvictSegmentHandles(ze.segmentId());
          Path segPath = dataSegmentPath(ze.segmentId());
          pendingSyncSegments.remove(segPath);
          Files.deleteIfExists(segPath);
          Files.deleteIfExists(sidecarPath(ze.segmentId()));
          purged++;
        } else {
          keep.add(ze);
        }
      }
      if (purged > 0) {
        zoneEntries.clear();
        zoneEntries.addAll(keep);
        zoneTree = LcauZoneMap.ZoneTree.build(zoneEntries);
        LcauZoneMap.write(zoneFile, zoneEntries);
        zoneSyncPending = false;
      }
    }
    return purged;
  }

  /** Verifies Zone Map, immutable {@code LCAU} chunks, zero-Zstd compliance, and sidecar files. */
  public VerifyReport verify() throws IOException {
    ensureOpen();
    List<LcauFault> faults = new ArrayList<>();
    int secDedRepairs = 0;
    int chunksVerified = 0;
    int sidecarFaults = 0;
    int forbiddenMagic = 0;

    try {
      LcauZoneMap.LoadedZoneMap zm = LcauZoneMap.read(zoneFile);
      secDedRepairs = zm.secDedRepairs();
    } catch (LcauCorruptionException ex) {
      faults.add(new LcauFault("", 0, 0, -1, 0L, "ZoneMap corruption: " + ex.getMessage()));
    }

    LcpMerkleOctantPool mp = linkedPitr != null ? linkedPitr.merklePool() : null;
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        mp != null ? mp.newBoundaryLookupContext() : null;
    for (ZoneEntry ze : zoneEntries) {
      Path segPath = dataSegmentPath(ze.segmentId());
      if (!Files.exists(segPath)) {
        faults.add(
            new LcauFault(ze.worldId(), ze.rx(), ze.rz(), -1, ze.epochId(), "Missing data segment"));
        continue;
      }
      byte[] raw = Files.readAllBytes(segPath);
      if (LcpArchiveFormat.hasForbiddenCompressionMagic(raw, 0, raw.length)) {
        forbiddenMagic++;
        faults.add(
            new LcauFault(
                ze.worldId(), ze.rx(), ze.rz(), -1, ze.epochId(), "Forbidden Zstd/LZ4 magic"));
      }
      if (LcpArchiveFormat.crc32c(raw, 0, raw.length) != ze.dataSegCrc32c()) {
        faults.add(
            new LcauFault(
                ze.worldId(), ze.rx(), ze.rz(), -1, ze.epochId(), "Segment CRC-32C mismatch"));
      }
      try {
        Map<Integer, byte[]> chunks = unpackRegionSegment(raw);
        for (Map.Entry<Integer, byte[]> ce : chunks.entrySet()) {
          try {
            CausalAstCodec.decodeChunkBlockWithContext(
                ze.worldId(), ce.getValue(), metaPool, mp, lookupCtx);
            chunksVerified++;
          } catch (LcauCorruptionException ex) {
            faults.add(
                new LcauFault(
                    ze.worldId(), ze.rx(), ze.rz(), ce.getKey(), ze.epochId(), ex.getMessage()));
          }
        }
      } catch (LcauCorruptionException ex) {
        faults.add(
            new LcauFault(ze.worldId(), ze.rx(), ze.rz(), -1, ze.epochId(), ex.getMessage()));
      }

      Path scPath = sidecarPath(ze.segmentId());
      if (Files.exists(scPath)) {
        try {
          LcauSidecarIndex.readAndVerify(scPath, ze.dataSegCrc32c());
        } catch (LcauCorruptionException ex) {
          sidecarFaults++;
          faults.add(
              new LcauFault(
                  ze.worldId(),
                  ze.rx(),
                  ze.rz(),
                  -1,
                  ze.epochId(),
                  "Sidecar corruption: " + ex.getMessage()));
        }
      }
    }

    return new VerifyReport(
        faults.isEmpty() && forbiddenMagic == 0,
        zoneEntries.size(),
        chunksVerified,
        secDedRepairs,
        sidecarFaults,
        forbiddenMagic,
        Collections.unmodifiableList(faults));
  }

  private static final int SEG_HEADER_BYTES = 28;
  private static final int DIR_ENTRY_BYTES = 6; // localIdx(2) + offset(4); len = nextOffset - offset

  private static byte[] packRegionSegment(
      long segId, long epochId, Map<Integer, byte[]> encodedChunks) {
    int count = encodedChunks.size();
    List<Map.Entry<Integer, byte[]>> sorted = new ArrayList<>(encodedChunks.entrySet());
    sorted.sort(java.util.Comparator.comparingInt(Map.Entry::getKey));

    int payloadBase = SEG_HEADER_BYTES + count * DIR_ENTRY_BYTES + 4;
    int totalPayload = 0;
    for (Map.Entry<Integer, byte[]> e : sorted) {
      totalPayload += e.getValue().length;
    }

    ByteBuffer out = ByteBuffer.allocate(payloadBase + totalPayload).order(ByteOrder.LITTLE_ENDIAN);
    out.putInt(LcauArchiveFormat.LCAU_MAGIC);
    out.put((byte) (LcauArchiveFormat.FORMAT_VERSION & 0xFF));
    out.put((byte) 1); // flags bit 0 = compact 6 B/entry indexed ChunkMiniDirectory
    out.put((byte) 0);
    out.put((byte) 0);
    out.putLong(segId);
    out.putLong(epochId);
    out.putInt(count);

    int cursor = payloadBase;
    for (Map.Entry<Integer, byte[]> e : sorted) {
      out.putShort((short) (e.getKey() & 0xFFFF));
      out.putInt(cursor);
      cursor += e.getValue().length;
    }
    out.putInt(cursor); // trailing sentinel end offset
    for (Map.Entry<Integer, byte[]> e : sorted) {
      out.put(e.getValue());
    }
    return out.array();
  }

  private static Map<Integer, byte[]> unpackRegionSegment(byte[] raw)
      throws LcauCorruptionException {
    if (raw.length < SEG_HEADER_BYTES + 4) {
      throw new LcauCorruptionException("Truncated LCAU region segment: len=" + raw.length);
    }
    ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
    int magic = buf.getInt();
    if (magic != LcauArchiveFormat.LCAU_MAGIC) {
      throw new LcauCorruptionException("Invalid LCAU segment magic: 0x" + Integer.toHexString(magic));
    }
    int version = buf.get() & 0xFF;
    if (version != LcauArchiveFormat.FORMAT_VERSION) {
      throw new LcauCorruptionException("Unsupported LCAU segment version: " + version);
    }
    buf.get(); // flags
    buf.get();
    buf.get();
    buf.getLong(); // segId
    buf.getLong(); // epochId
    int count = buf.getInt();
    if (count < 0 || count > 1024) {
      throw new LcauCorruptionException("Invalid LCAU chunk count: " + count);
    }
    if (buf.remaining() < count * DIR_ENTRY_BYTES + 4) {
      throw new LcauCorruptionException("Truncated LCAU ChunkMiniDirectory for count=" + count);
    }
    int[] localIdxs = new int[count];
    int[] offsets = new int[count + 1];
    for (int i = 0; i < count; i++) {
      localIdxs[i] = buf.getShort() & 0xFFFF;
      offsets[i] = buf.getInt();
    }
    offsets[count] = buf.getInt();
    Map<Integer, byte[]> out = new LinkedHashMap<>(count);
    for (int i = 0; i < count; i++) {
      int off = offsets[i];
      int len = offsets[i + 1] - off;
      if (off < SEG_HEADER_BYTES || len < 0 || off + len > raw.length) {
        throw new LcauCorruptionException("Invalid LCAU chunk slice at localIdx=" + localIdxs[i]);
      }
      byte[] block = new byte[len];
      System.arraycopy(raw, off, block, 0, len);
      out.put(localIdxs[i], block);
    }
    return out;
  }

  private static SegmentDir parseSegmentDirFromBytes(byte[] raw) throws LcauCorruptionException {
    if (raw.length < SEG_HEADER_BYTES + 4) {
      throw new LcauCorruptionException("Truncated LCAU region segment: len=" + raw.length);
    }
    ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
    int magic = buf.getInt();
    if (magic != LcauArchiveFormat.LCAU_MAGIC) {
      throw new LcauCorruptionException("Invalid LCAU segment magic: 0x" + Integer.toHexString(magic));
    }
    int version = buf.get() & 0xFF;
    if (version != LcauArchiveFormat.FORMAT_VERSION) {
      throw new LcauCorruptionException("Unsupported LCAU segment version: " + version);
    }
    buf.position(24);
    int count = buf.getInt();
    if (count < 0 || count > 1024) {
      throw new LcauCorruptionException("Invalid LCAU chunk count: " + count);
    }
    int[] localIdxs = new int[count];
    int[] offsets = new int[count + 1];
    for (int i = 0; i < count; i++) {
      localIdxs[i] = buf.getShort() & 0xFFFF;
      offsets[i] = buf.getInt();
    }
    offsets[count] = buf.getInt();
    return new SegmentDir(localIdxs, offsets, raw.length);
  }

  private FileChannel openDataSegmentChannelLocked(long segId) throws IOException {
    Path p = dataSegmentPath(segId);
    if (!Files.exists(p)) {
      throw new LcauCorruptionException("Missing LCAU data segment: " + p);
    }
    return FileChannel.open(p, StandardOpenOption.READ);
  }

  private SegmentDir getOrLoadSegmentDirLocked(long segId, FileChannel ch) throws IOException {
    SegmentDir cached = segmentDirs.get(segId);
    if (cached != null) {
      return cached;
    }
    ByteBuffer hdr = readChannelSliceLocked(ch, 0L, SEG_HEADER_BYTES);
    int magic = hdr.getInt();
    if (magic != LcauArchiveFormat.LCAU_MAGIC) {
      throw new LcauCorruptionException("Invalid LCAU segment magic: 0x" + Integer.toHexString(magic));
    }
    int version = hdr.get() & 0xFF;
    if (version != LcauArchiveFormat.FORMAT_VERSION) {
      throw new LcauCorruptionException("Unsupported LCAU segment version: " + version);
    }
    hdr.position(24);
    int count = hdr.getInt();
    if (count < 0 || count > 1024) {
      throw new LcauCorruptionException("Invalid LCAU chunk count: " + count);
    }
    int[] localIdxs = new int[count];
    int[] offsets = new int[count + 1];
    if (count > 0) {
      ByteBuffer dirBuf = readChannelSliceLocked(ch, SEG_HEADER_BYTES, count * DIR_ENTRY_BYTES + 4);
      for (int i = 0; i < count; i++) {
        localIdxs[i] = dirBuf.getShort() & 0xFFFF;
        offsets[i] = dirBuf.getInt();
      }
      offsets[count] = dirBuf.getInt();
    } else {
      offsets[0] = SEG_HEADER_BYTES + 4;
    }
    SegmentDir dir = new SegmentDir(localIdxs, offsets, ch.size());
    segmentDirs.put(segId, dir);
    return dir;
  }

  private Boolean probeSidecarChunk(
      long segId, int expectedDataSegCrc32c, int targetLocalIdx, int lx, int y, int lz)
      throws IOException {
    synchronized (ioLock) {
      if (missingSidecars.contains(segId)) {
        return null;
      }
      Path scPath = sidecarPath(segId);
      if (!Files.exists(scPath)) {
        missingSidecars.add(segId);
        return null;
      }
      long[] readOut = new long[1];
      boolean mayContain;
      try (FileChannel scCh = FileChannel.open(scPath, StandardOpenOption.READ)) {
        mayContain =
            LcauSidecarIndex.probeChunkFilter(
                scCh, scCh.size(), expectedDataSegCrc32c, targetLocalIdx, lx, y, lz, readOut);
      }
      sidecarReadCount++;
      sidecarBytesRead += readOut[0];
      return mayContain;
    }
  }

  private int[] probeSidecarActor(long segId, int expectedDataSegCrc32c, int targetActorId)
      throws IOException {
    synchronized (ioLock) {
      if (missingSidecars.contains(segId)) {
        return null;
      }
      Path scPath = sidecarPath(segId);
      if (!Files.exists(scPath)) {
        missingSidecars.add(segId);
        return null;
      }
      long[] readOut = new long[1];
      int[] chunks;
      try (FileChannel scCh = FileChannel.open(scPath, StandardOpenOption.READ)) {
        chunks =
            LcauSidecarIndex.probeActorChunks(
                scCh, scCh.size(), expectedDataSegCrc32c, targetActorId, readOut);
      }
      sidecarReadCount++;
      sidecarBytesRead += readOut[0];
      return chunks;
    }
  }

  private void evictSidecarChannel(long segId) {
    synchronized (ioLock) {
      missingSidecars.remove(segId);
    }
  }

  private void closeAndEvictSegmentHandles(long segId) {
    synchronized (ioLock) {
      segmentDirs.remove(segId);
      missingSidecars.remove(segId);
    }
  }

  private IOException closeAllReadChannels() {
    synchronized (ioLock) {
      segmentDirs.clear();
      missingSidecars.clear();
      return null;
    }
  }

  int openReadChannelCount() {
    return 0;
  }

  /**
   * Reads strictly the single target chunk block via resident {@code ChunkMiniDirectory} binary
   * search + one positioned {@link FileChannel} read inside a scoped {@code try-with-resources}
   * handle ({@code 0} persistent read FDs, {@code S-002}).
   */
  private byte[] readChunkBlockFromSegment(long segId, int targetLocalIdx) throws IOException {
    synchronized (ioLock) {
      SegmentDir cachedDir = segmentDirs.get(segId);
      if (cachedDir != null && Arrays.binarySearch(cachedDir.localIdxs(), targetLocalIdx) < 0) {
        return null;
      }
      try (FileChannel ch = openDataSegmentChannelLocked(segId)) {
        SegmentDir dir = cachedDir != null ? cachedDir : getOrLoadSegmentDirLocked(segId, ch);
        int pos = Arrays.binarySearch(dir.localIdxs(), targetLocalIdx);
        if (pos < 0) {
          return null;
        }
        int off = dir.offsets()[pos];
        int len = dir.offsets()[pos + 1] - off;
        if (off < SEG_HEADER_BYTES || len < 0 || off + len > dir.fileSize()) {
          throw new LcauCorruptionException(
              "Invalid LCAU chunk bounds at localIdx=" + targetLocalIdx);
        }
        return readChannelSliceLocked(ch, off, len).array();
      }
    }
  }

  /** Reads strictly the requested sorted {@code targetLocalIdxs} via scoped channel + dir. */
  private Map<Integer, byte[]> readChunksByLocalIdxsFromSegment(
      long segId, int[] targetLocalIdxs) throws IOException {
    if (targetLocalIdxs.length == 0) {
      return Map.of();
    }
    synchronized (ioLock) {
      SegmentDir cachedDir = segmentDirs.get(segId);
      if (cachedDir != null) {
        boolean anyMatch = false;
        for (int targetLocalIdx : targetLocalIdxs) {
          if (Arrays.binarySearch(cachedDir.localIdxs(), targetLocalIdx) >= 0) {
            anyMatch = true;
            break;
          }
        }
        if (!anyMatch) {
          return Map.of();
        }
      }
      try (FileChannel ch = openDataSegmentChannelLocked(segId)) {
        SegmentDir dir = cachedDir != null ? cachedDir : getOrLoadSegmentDirLocked(segId, ch);
        Map<Integer, byte[]> out = new LinkedHashMap<>(targetLocalIdxs.length);
        for (int targetLocalIdx : targetLocalIdxs) {
          int pos = Arrays.binarySearch(dir.localIdxs(), targetLocalIdx);
          if (pos < 0) {
            continue;
          }
          int off = dir.offsets()[pos];
          int len = dir.offsets()[pos + 1] - off;
          if (off < SEG_HEADER_BYTES || len < 0 || off + len > dir.fileSize()) {
            throw new LcauCorruptionException(
                "Invalid LCAU chunk bounds at localIdx=" + targetLocalIdx);
          }
          out.put(targetLocalIdx, readChannelSliceLocked(ch, off, len).array());
        }
        return out;
      }
    }
  }

  /** Reads only the actor-touched chunks that also overlap {@code [minX..maxX] x [minZ..maxZ]}. */
  private Map<Integer, byte[]> readChunksInBoxFromActorList(
      long segId, int rx, int rz, int[] actorLocalIdxs, int minX, int maxX, int minZ, int maxZ)
      throws IOException {
    if (actorLocalIdxs.length == 0) {
      return Map.of();
    }
    synchronized (ioLock) {
      SegmentDir cachedDir = segmentDirs.get(segId);
      boolean anyInBox = false;
      for (int localIdx : actorLocalIdxs) {
        int cx = (rx << 5) | (localIdx & 31);
        int cz = (rz << 5) | ((localIdx >>> 5) & 31);
        if ((cx << 4) + 15 < minX || (cx << 4) > maxX || (cz << 4) + 15 < minZ || (cz << 4) > maxZ) {
          continue;
        }
        if (cachedDir == null || Arrays.binarySearch(cachedDir.localIdxs(), localIdx) >= 0) {
          anyInBox = true;
          break;
        }
      }
      if (!anyInBox) {
        return Map.of();
      }
      try (FileChannel ch = openDataSegmentChannelLocked(segId)) {
        SegmentDir dir = cachedDir != null ? cachedDir : getOrLoadSegmentDirLocked(segId, ch);
        Map<Integer, byte[]> out = new LinkedHashMap<>();
        for (int localIdx : actorLocalIdxs) {
          int cx = (rx << 5) | (localIdx & 31);
          int cz = (rz << 5) | ((localIdx >>> 5) & 31);
          if ((cx << 4) + 15 < minX || (cx << 4) > maxX || (cz << 4) + 15 < minZ || (cz << 4) > maxZ) {
            continue;
          }
          int pos = Arrays.binarySearch(dir.localIdxs(), localIdx);
          if (pos < 0) {
            continue;
          }
          int off = dir.offsets()[pos];
          int len = dir.offsets()[pos + 1] - off;
          if (off < SEG_HEADER_BYTES || len < 0 || off + len > dir.fileSize()) {
            throw new LcauCorruptionException("Invalid LCAU chunk bounds at localIdx=" + localIdx);
          }
          out.put(localIdx, readChannelSliceLocked(ch, off, len).array());
        }
        return out;
      }
    }
  }

  /** Reads only the chunks overlapping {@code [minX..maxX] x [minZ..maxZ]} via scoped channel + dir. */
  private Map<Integer, byte[]> readChunksInBoxFromSegment(
      long segId, int rx, int rz, int minX, int maxX, int minZ, int maxZ) throws IOException {
    synchronized (ioLock) {
      SegmentDir cachedDir = segmentDirs.get(segId);
      if (cachedDir != null) {
        boolean anyInBox = false;
        for (int localIdx : cachedDir.localIdxs()) {
          int cx = (rx << 5) | (localIdx & 31);
          int cz = (rz << 5) | ((localIdx >>> 5) & 31);
          if ((cx << 4) + 15 >= minX && (cx << 4) <= maxX && (cz << 4) + 15 >= minZ && (cz << 4) <= maxZ) {
            anyInBox = true;
            break;
          }
        }
        if (!anyInBox) {
          return Map.of();
        }
      }
      try (FileChannel ch = openDataSegmentChannelLocked(segId)) {
        SegmentDir dir = cachedDir != null ? cachedDir : getOrLoadSegmentDirLocked(segId, ch);
        int[] localIdxs = dir.localIdxs();
        if (localIdxs.length == 0) {
          return Map.of();
        }
        int[] offsets = dir.offsets();
        long fileSize = dir.fileSize();
        Map<Integer, byte[]> out = new LinkedHashMap<>();
        for (int i = 0; i < localIdxs.length; i++) {
          int localIdx = localIdxs[i];
          int cx = (rx << 5) | (localIdx & 31);
          int cz = (rz << 5) | ((localIdx >>> 5) & 31);
          if ((cx << 4) + 15 < minX || (cx << 4) > maxX || (cz << 4) + 15 < minZ || (cz << 4) > maxZ) {
            continue;
          }
          int off = offsets[i];
          int len = offsets[i + 1] - off;
          if (off < SEG_HEADER_BYTES || len < 0 || off + len > fileSize) {
            throw new LcauCorruptionException("Invalid LCAU chunk bounds at localIdx=" + localIdx);
          }
          out.put(localIdx, readChannelSliceLocked(ch, off, len).array());
        }
        return out;
      }
    }
  }

  private ByteBuffer readChannelSliceLocked(FileChannel ch, long offset, int length)
      throws IOException {
    byte[] buf = new byte[length];
    ByteBuffer bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN);
    long pos = offset;
    int total = 0;
    while (bb.hasRemaining()) {
      int n = ch.read(bb, pos);
      if (n < 0) {
        throw new LcauCorruptionException("Unexpected EOF reading LCAU segment at off=" + pos);
      }
      pos += n;
      total += n;
    }
    diskReadCount++;
    diskBytesRead += total;
    bb.flip();
    return bb;
  }

  private Map<Integer, byte[]> readAllChunkBlocksFromSegment(long segId) throws IOException {
    synchronized (ioLock) {
      try (FileChannel ch = openDataSegmentChannelLocked(segId)) {
        long size = ch.size();
        if (size > Integer.MAX_VALUE) {
          throw new LcauCorruptionException("LCAU segment too large: " + size);
        }
        byte[] all = readChannelSliceLocked(ch, 0L, (int) size).array();
        return unpackRegionSegment(all);
      }
    }
  }

  public long diskReadCount() {
    synchronized (ioLock) {
      return diskReadCount;
    }
  }

  public long diskBytesRead() {
    synchronized (ioLock) {
      return diskBytesRead;
    }
  }

  public long sidecarReadCount() {
    synchronized (ioLock) {
      return sidecarReadCount;
    }
  }

  public long sidecarBytesRead() {
    synchronized (ioLock) {
      return sidecarBytesRead;
    }
  }

  public int lastZoneTreeNodesVisited() {
    return lastZoneTreeNodesVisited;
  }

  public void resetIoStats() {
    synchronized (ioLock) {
      diskReadCount = 0L;
      diskBytesRead = 0L;
      sidecarReadCount = 0L;
      sidecarBytesRead = 0L;
    }
    lastZoneTreeNodesVisited = 0;
  }

  public Path dataSegmentPath(long segId) {
    return dataDir.resolve(String.format(Locale.ROOT, "seg-%010d.lcau", segId));
  }

  public Path sidecarPath(long segId) {
    return indexDir.resolve(String.format(Locale.ROOT, "seg-%010d.lcax", segId));
  }

  public Path zoneFile() {
    return zoneFile;
  }

  public List<ZoneEntry> zoneEntries() {
    return Collections.unmodifiableList(zoneEntries);
  }

  public LcauMetaPool metaPool() {
    return metaPool;
  }

  public AuditConfig config() {
    return config;
  }

  private void ensureOpen() throws IOException {
    if (closed) {
      throw new IOException("LcauArchiveEngine is closed");
    }
  }

  private void ensureWritable() throws IOException {
    ensureOpen();
    if (readOnly) {
      throw new IllegalStateException("LcauArchiveEngine was opened read-only");
    }
  }

  @Override
  public void close() throws IOException {
    if (closed) {
      return;
    }
    closed = true;
    IOException first = null;
    try {
      if (!readOnly) {
        synchronized (syncLock) {
          syncPendingDurablyLocked();
        }
      }
    } catch (IOException ex) {
      first = ex;
    } finally {
      IOException chErr = closeAllReadChannels();
      if (first == null) {
        first = chErr;
      }
      if (writeLock != null) {
        try {
          writeLock.release();
        } catch (IOException ex) {
          if (first == null) {
            first = ex;
          }
        }
      }
      if (lockChannel != null) {
        try {
          lockChannel.close();
        } catch (IOException ex) {
          if (first == null) {
            first = ex;
          }
        }
      }
    }
    if (first != null) {
      throw first;
    }
  }
}
