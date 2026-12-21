package io.github.dailystruggle.anvil.pitr;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpFault;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.CoordKey;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochIndexEntry;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochSnapshot;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.HeadMeta;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.MapEntry;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.SkipKind;
import io.github.dailystruggle.anvil.pitr.LcpMerkleDiffEngine.BoxDiffResult;
import io.github.dailystruggle.anvil.pitr.LcpMerkleDiffEngine.VoxelEpochTransition;
import java.io.Closeable;
import java.io.IOException;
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
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/**
 * Unified pure-Java 17 lossless 4D spatiotemporal PITR archive engine ({@code LCP-ICD-1.0}) shared
 * across standalone servers and storage daemons ({@code goldleaf-ADR-054}, {@code PITR-01..08}).
 *
 * <p>Enforces advisory single-writer POSIX fencing ({@code .goldleaf-pitr.lock}), zero-Zstd
 * structured lossless encoding across all four Minecraft layers, persistent CoW {@code 4x4x4}
 * Merkle octant trees, star-anchored {@code <= 2}-hop random-access time travel, 4-tier bit-rot
 * verification and healing, and tiered rolling compaction.</p>
 *
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace S-002
 * @trace S-004
 */
public final class LcpArchiveEngine implements Closeable {

  public static final int DEFAULT_MIN_SECTION_Y = -4;
  public static final int DEFAULT_SECTION_COUNT = 24;

  /**
   * Default per-section mutated voxel threshold below which sparse Hot-tier {@code .lcp} epochs may
   * elide intermediate Merkle slabs to strict {@code .lcau} ({@code goldleaf-ADR-058} {@code SUB-06}).
   */
  public static final int DEFAULT_HOT_ELISION_MAX_MUTATED_VOXELS_PER_SECTION = 16;

  /** Bounded slab count cap per segment-grouped batch during {@link #verify()} ({@code S-002}). */
  static final int VERIFY_BATCH_MAX_SLABS = 4_096;

  /** Bounded aligned-byte cap ({@code 16 MiB}) per segment-grouped batch during {@link #verify()}. */
  static final long VERIFY_BATCH_MAX_BYTES = 16L * 1024L * 1024L;

  /**
   * Read-only callback supplying live {@code .lca} chunk voxels for untouched chunks under
   * {@code SUB-06} copy-on-first-edit anchoring ({@code 0 B} baseline duplication in {@code .lcp}).
   */
  @FunctionalInterface
  public interface BaseChunkVoxelProvider {
    /**
     * Reads the current live chunk voxels ({@code sectionCount x 4096} in Mojang {@code YZX} order)
     * for {@code (worldId, chunkX, chunkZ)}, or returns {@code null} if the chunk does not exist.
     */
    int[][] readLiveChunkVoxels(String worldId, int chunkX, int chunkZ) throws IOException;
  }

  /**
   * Returns {@code true} if {@code entry} is a Layer 0 voxel entry whose Hot-tier delta was elided
   * to strict {@code .lcau} ({@code goldleaf-ADR-058} {@code SUB-06}).
   */
  public static boolean isVoxelEntryElidedToAudit(MapEntry entry) {
    return entry != null
        && entry.key().layerId() == LcpArchiveFormat.LAYER_VOXEL
        && entry.deltaBlockId() < 0L;
  }

  /**
   * Encodes a non-negative {@code auditEndTick} into the negative {@code SEC-DED}-protected
   * {@code MapEntry#deltaBlockId()} sentinel used for Hot-tier {@code SUB-06} elision.
   */
  public static long encodeElidedAuditEndTick(long auditEndTick) {
    if (auditEndTick < 0L || auditEndTick == Long.MAX_VALUE) {
      throw new IllegalArgumentException(
          "elidedAuditEndTick must be in [0, Long.MAX_VALUE - 1], got: " + auditEndTick);
    }
    return -(auditEndTick + 1L);
  }

  /**
   * Decodes the inclusive {@code auditEndTick} from a negative {@code SUB-06} elision sentinel
   * stored in {@code MapEntry#deltaBlockId()}.
   */
  public static long decodeElidedAuditEndTick(long deltaBlockId) {
    if (deltaBlockId >= 0L) {
      throw new IllegalArgumentException(
          "deltaBlockId is not an elided-audit sentinel (expected < 0): " + deltaBlockId);
    }
    return -(deltaBlockId + 1L);
  }

  /** Structured result of {@link #verify()} across pool slabs and epoch maps ({@code PITR-08}). */
  public record VerifyReport(
      boolean healthy,
      int epochsChecked,
      int slabsVerified,
      int secDedRepairs,
      int mirrorFailovers,
      int forbiddenMagicDetections,
      List<LcpFault> faults) {}

  /** Outcome of non-destructive 4-tier archive healing into a clean target directory ({@code PITR-08}). */
  public record HealReport(
      int epochsRecovered,
      int slabsRecovered,
      int secDedRepairs,
      int mirrorFailovers,
      List<LcpFault> unrecoverableFaults) {}

  /** Mutable epoch staging builder accumulating chunk and layer updates before atomic commit. */
  public final class EpochBuilder {
    private final long epochId;
    private final long wallTimeMillis;
    private final EpochTier tier;
    private final long parentEpochId;
    private final Map<CoordKey, MapEntry> entries;
    private final Map<CoordKey, long[]> pendingChunkRoots = new LinkedHashMap<>();
    private final Map<CoordKey, Long> pendingElidedAuditTicks = new LinkedHashMap<>();
    private final Map<CoordKey, Map<String, byte[]>> pendingAnchorNbtCache = new HashMap<>();
    private long anchorTick = -1L;
    private SkipKind skipKind = SkipKind.FULL;
    private long baseEpochId = 0L;
    private boolean committed;

    /** Stamps the server game tick watermark for {@code O(log E)} tick-based skip-point lookup. */
    public EpochBuilder withAnchorTick(long anchorTick) {
      this.anchorTick = anchorTick;
      return this;
    }

    /** Configures skip-point role and optional base anchor epoch ID for this epoch. */
    public EpochBuilder withSkipMeta(SkipKind skipKind, long baseEpochId) {
      this.skipKind = Objects.requireNonNull(skipKind, "skipKind");
      this.baseEpochId = baseEpochId;
      return this;
    }

    private EpochBuilder(
        long epochId,
        long wallTimeMillis,
        EpochTier tier,
        long parentEpochId,
        Map<CoordKey, MapEntry> baseEntries) {
      this.epochId = epochId;
      this.wallTimeMillis = wallTimeMillis;
      this.tier = tier;
      this.parentEpochId = parentEpochId;
      this.entries = new TreeMap<>(baseEntries);
    }

    /**
     * Records Layer 0 chunk voxels ({@code sectionCount} arrays of {@code int[4096]}) into the
     * persistent CoW {@code 4x4x4} Merkle octant tree, reusing unchanged octants and sections at
     * {@code 0 B} payload cost and emitting star-anchored section deltas when {@code <= 16} octants
     * differ from the previous anchor ({@code PITR-02}, {@code PITR-03}).
     */
    public EpochBuilder putChunkVoxels(String worldId, int chunkX, int chunkZ, int[][] sections)
        throws IOException {
      Objects.requireNonNull(worldId, "worldId");
      Objects.requireNonNull(sections, "sections");
      int rx = Math.floorDiv(chunkX, 32);
      int rz = Math.floorDiv(chunkZ, 32);
      int localIdx = ((chunkZ & 31) << 5) | (chunkX & 31);
      CoordKey key = new CoordKey(LcpArchiveFormat.LAYER_VOXEL, worldId, rx, rz, localIdx, 0);

      long[] prevSecRefs = pendingChunkRoots.get(key);
      MapEntry prev = entries.get(key);
      if (prevSecRefs == null && prev != null && prev.anchorBlockId() > 0L) {
        prevSecRefs = merklePool.decodeChunkRoot(prev.anchorBlockId());
      }
      long[] newSecRefs = new long[sections.length];
      for (int s = 0; s < sections.length; s++) {
        long prevRef = (prevSecRefs != null && s < prevSecRefs.length) ? prevSecRefs[s] : 0L;
        long starAnchor = (prevRef > 0L && pool.locationOf(prevRef) != null) ? prevRef : 0L;
        newSecRefs[s] = merklePool.putSection(sections[s], starAnchor);
      }
      if (!pendingChunkRoots.containsKey(key)
          && prev != null
          && prev.anchorBlockId() > 0L
          && prevSecRefs != null
          && Arrays.equals(prevSecRefs, newSecRefs)) {
        pendingElidedAuditTicks.remove(key);
        entries.put(key, new MapEntry(key, prev.anchorBlockId(), 0L));
        return this;
      }
      pendingChunkRoots.put(key, newSecRefs);
      pendingElidedAuditTicks.remove(key);
      return this;
    }

    /**
     * Returns {@code true} if {@code (worldId, chunkX, chunkZ)} already has a materialized Layer 0
     * voxel anchor in this epoch's map.
     */
    public boolean hasChunkVoxels(String worldId, int chunkX, int chunkZ) {
      Objects.requireNonNull(worldId, "worldId");
      int rx = Math.floorDiv(chunkX, 32);
      int rz = Math.floorDiv(chunkZ, 32);
      int localIdx = ((chunkZ & 31) << 5) | (chunkX & 31);
      CoordKey key = new CoordKey(LcpArchiveFormat.LAYER_VOXEL, worldId, rx, rz, localIdx, 0);
      if (pendingChunkRoots.containsKey(key)) {
        return true;
      }
      MapEntry prev = entries.get(key);
      return prev != null && prev.anchorBlockId() > 0L;
    }

    /**
     * Implements {@code SUB-06} copy-on-first-edit {@code .lcp} anchoring: if the chunk has not yet
     * been enrolled in {@code .lcp}, writes {@code preMutationSections} as its first materialized
     * baseline and returns {@code true}; otherwise performs a {@code 0 B} no-op and returns
     * {@code false}.
     */
    public boolean putCopyOnFirstEditBaselineIfUnenrolled(
        String worldId, int chunkX, int chunkZ, int[][] preMutationSections) throws IOException {
      Objects.requireNonNull(worldId, "worldId");
      Objects.requireNonNull(preMutationSections, "preMutationSections");
      if (hasChunkVoxels(worldId, chunkX, chunkZ)) {
        return false;
      }
      putChunkVoxels(worldId, chunkX, chunkZ, preMutationSections);
      return true;
    }

    /**
     * Implements {@code SUB-06} Hot-tier strict-{@code .lcau} elision: records zero new Merkle
     * slabs for {@code (worldId, chunkX, chunkZ)} and binds this Hot epoch entry to the existing
     * materialized anchor plus a {@code SEC-DED}-protected negative {@code elidedAuditEndTick}
     * sentinel.
     *
     * <p>Fails closed if the epoch tier is not {@link EpochTier#HOT} or if no materialized prior
     * anchor exists for the chunk ({@code S-004}).</p>
     */
    public EpochBuilder putChunkVoxelsElidedToAudit(
        String worldId, int chunkX, int chunkZ, long elidedAuditEndTick) {
      Objects.requireNonNull(worldId, "worldId");
      if (tier != EpochTier.HOT) {
        throw new IllegalStateException(
            "SUB-06 audit elision is permitted strictly for HOT epochs, got: " + tier);
      }
      int rx = Math.floorDiv(chunkX, 32);
      int rz = Math.floorDiv(chunkZ, 32);
      int localIdx = ((chunkZ & 31) << 5) | (chunkX & 31);
      CoordKey key = new CoordKey(LcpArchiveFormat.LAYER_VOXEL, worldId, rx, rz, localIdx, 0);
      if (pendingChunkRoots.containsKey(key)) {
        pendingElidedAuditTicks.put(key, elidedAuditEndTick);
        return this;
      }
      MapEntry prev = entries.get(key);
      if (prev == null || prev.anchorBlockId() <= 0L) {
        throw new IllegalStateException(
            "Cannot elide chunk ("
                + worldId
                + ", "
                + chunkX
                + ", "
                + chunkZ
                + ") without an existing materialized LCP anchor (SUB-06, S-004)");
      }
      entries.put(key, new MapEntry(key, prev.anchorBlockId(), encodeElidedAuditEndTick(elidedAuditEndTick)));
      return this;
    }

    /**
     * Records Layer 1 (block entities/ticks), Layer 2 (entities/POI), or Layer 3 (playerdata)
     * lossless dictionary-coded NBT maps using star-anchored or bounded dyadic
     * ({@code <= 4}-hop) {@code DictNbtDiff} when smaller than {@code 65%} of a fresh snapshot
     * ({@code PITR-01}, {@code PITR-03}).
     */
    public EpochBuilder putLayerNbt(
        int layerId, String worldId, int rx, int rz, int localIdx, Map<String, byte[]> nbtMap)
        throws IOException {
      if (layerId < LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK
          || layerId > LcpArchiveFormat.LAYER_PLAYERDATA) {
        throw new IllegalArgumentException("putLayerNbt requires layerId in [1..3], got " + layerId);
      }
      Objects.requireNonNull(worldId, "worldId");
      Objects.requireNonNull(nbtMap, "nbtMap");
      CoordKey key = new CoordKey(layerId, worldId, rx, rz, localIdx, 0);

      byte[] freshSnapshot = LcpDictNbtCodec.encodeDictNbtSnapshot(nbtMap, sharedTokenDict);
      MapEntry prev = entries.get(key);
      if (prev != null && prev.anchorBlockId() > 0L) {
        Map<String, byte[]> anchorMap = pendingAnchorNbtCache.get(key);
        if (anchorMap == null) {
          LcpSlabPool.DecodedSlab anchorSlab = pool.readSlab(prev.anchorBlockId());
          anchorMap =
              LcpDictNbtCodec.decodeDictNbtSnapshot(anchorSlab.payload(), sharedTokenDict);
          pendingAnchorNbtCache.put(key, anchorMap);
        }
        if (mapsEqual(anchorMap, nbtMap)) {
          entries.put(key, new MapEntry(key, prev.anchorBlockId(), 0L));
          return this;
        }
        byte[] chosenDiff = LcpDictNbtCodec.encodeDictNbtDiff(anchorMap, nbtMap, sharedTokenDict);
        long chosenParentId = prev.anchorBlockId();

        if (prev.deltaBlockId() > 0L) {
          int prevDepth = layerNbtDeltaDepth(prev.deltaBlockId());
          if (prevDepth > 0 && prevDepth < MAX_LAYER_NBT_DELTA_DEPTH) {
            Map<String, byte[]> prevMap =
                checkoutLayerNbtByBlocks(prev.anchorBlockId(), prev.deltaBlockId());
            if (mapsEqual(prevMap, nbtMap)) {
              entries.put(key, prev);
              return this;
            }
            byte[] incDiff = LcpDictNbtCodec.encodeDictNbtDiff(prevMap, nbtMap, sharedTokenDict);
            if (incDiff.length * 5 < chosenDiff.length * 4) {
              chosenDiff = incDiff;
              chosenParentId = prev.deltaBlockId();
            }
          }
        }

        if (chosenDiff.length <= freshSnapshot.length * LcpArchiveFormat.MAX_DELTA_ANCHOR_RATIO) {
          long deltaId =
              pool.putSlab(
                  layerId, LcpArchiveFormat.CODEC_DICT_NBT_DIFF, chosenParentId, 0, chosenDiff);
          entries.put(key, new MapEntry(key, prev.anchorBlockId(), deltaId));
          return this;
        }
      }
      long anchorId =
          pool.putSlab(layerId, LcpArchiveFormat.CODEC_DICT_NBT_SNAPSHOT, 0L, 0, freshSnapshot);
      pendingAnchorNbtCache.put(key, nbtMap);
      entries.put(key, new MapEntry(key, anchorId, 0L));
      return this;
    }

    /** Atomically commits the staged epoch map and updates {@code pitr-head.meta}. */
    public EpochSnapshot commit() throws IOException {
      if (committed) {
        throw new IllegalStateException("EpochBuilder already committed");
      }
      committed = true;
      if (!pendingChunkRoots.isEmpty()) {
        List<CoordKey> stagedKeys = new ArrayList<>(pendingChunkRoots.keySet());
        for (int off = 0;
            off < stagedKeys.size();
            off += LcpMerkleOctantPool.MAX_CHUNK_ROOT_TABLE_ENTRIES) {
          int end =
              Math.min(stagedKeys.size(), off + LcpMerkleOctantPool.MAX_CHUNK_ROOT_TABLE_ENTRIES);
          List<long[]> page = new ArrayList<>(end - off);
          for (int i = off; i < end; i++) {
            page.add(pendingChunkRoots.get(stagedKeys.get(i)));
          }
          long[] packedRefs = merklePool.putChunkRootTable(page);
          for (int i = off; i < end; i++) {
            CoordKey ck = stagedKeys.get(i);
            Long elidedTick = pendingElidedAuditTicks.remove(ck);
            long deltaField = elidedTick != null ? encodeElidedAuditEndTick(elidedTick) : 0L;
            entries.put(ck, new MapEntry(ck, packedRefs[i - off], deltaField));
          }
        }
        pendingChunkRoots.clear();
        pendingElidedAuditTicks.clear();
      }
      sharedTokenDict.saveAtomicIfDirty(dictFile);
      pool.flush();
      long watermarkHash = computeEntriesWatermarkHash(entries);
      Map<CoordKey, MapEntry> commitEntries = entries;
      SkipKind commitSkipKind = skipKind;
      long commitBaseEpochId = baseEpochId;
      if (skipKind == SkipKind.FULL
          && baseEpochId == 0L
          && !entries.isEmpty()
          && !LcpCompactor.hasElidedVoxelEntries(entries)) {
        int r = (int) Math.floorMod(epochId - 1L, DYADIC_ANCHOR_STRIDE);
        if (r > 0) {
          long candidateBaseId = epochId - Integer.lowestOneBit(r);
          EpochIndexEntry baseIdx = epochIndexMap.get(candidateBaseId);
          if (baseIdx != null
              && wallTimeMillis >= baseIdx.wallTimeMillis()
              && (wallTimeMillis - baseIdx.wallTimeMillis()) <= DYADIC_MAX_SPAN_MS) {
            EpochSnapshot baseSnap = loadEpochCached(candidateBaseId);
            if (!LcpCompactor.hasElidedVoxelEntries(baseSnap)) {
              Map<CoordKey, MapEntry> baseFull = materializeEntries(baseSnap);
              if (!LcpCompactor.hasElidedVoxelEntries(baseFull)) {
                Map<CoordKey, MapEntry> delta = computeDeltaEntries(entries, baseFull);
                if (delta.size() < (entries.size() * 4) / 5) {
                  commitEntries = delta;
                  commitSkipKind = SkipKind.WARM_1H_REVERSE_DIFF;
                  commitBaseEpochId = candidateBaseId;
                }
              }
            }
          }
        }
      }
      EpochSnapshot snap =
          new EpochSnapshot(
              epochId,
              wallTimeMillis,
              tier,
              parentEpochId,
              watermarkHash,
              commitEntries,
              0,
              false,
              anchorTick,
              commitSkipKind,
              commitBaseEpochId);
      LcpEpochMap.writeEpoch(mapsDir, snap);
      epochCache.put(epochId, snap);
      latestEpoch = snap;
      totalEpochsCommitted++;
      appendToEpochIndex(EpochIndexEntry.fromSnapshot(snap));
      LcpEpochMap.writeHeadMeta(
          archiveRoot, new HeadMeta(epochId, totalEpochsCommitted, watermarkHash));
      return snap;
    }
  }

  /** Periodic full collected-state anchor stride for dyadic {@code O(log W)} skip-point epochs. */
  public static final int DYADIC_ANCHOR_STRIDE = 24;

  private static final long DYADIC_MAX_SPAN_MS = 24L * 3_600_000L;
  private static final int MAX_SKIP_CHAIN_HOPS = 32;
  private static final int MAX_LAYER_NBT_DELTA_DEPTH = 4;
  private static final int EPOCH_CACHE_MAX_SIZE = 128;

  private final Path archiveRoot;
  private final Path poolDir;
  private final Path mapsDir;
  private final Path dictFile;
  private final PitrConfig config;
  private final boolean readOnly;
  private final FileChannel lockChannel;
  private final FileLock writeLock;
  private final LcpSlabPool pool;
  private final LcpMerkleOctantPool merklePool;
  private final LcpMerkleDiffEngine diffEngine;
  private final LcpCompactor compactor;
  private final LcpDictNbtCodec.SharedTokenDict sharedTokenDict;

  private EpochSnapshot latestEpoch;
  private long totalEpochsCommitted;
  private final List<EpochIndexEntry> epochIndexById = new ArrayList<>();
  private final List<EpochIndexEntry> epochIndexByWallTime = new ArrayList<>();
  private final List<EpochIndexEntry> epochIndexByTick = new ArrayList<>();
  private final Map<Long, EpochIndexEntry> epochIndexMap = new HashMap<>();
  private final Map<Long, EpochSnapshot> epochCache = new java.util.concurrent.ConcurrentHashMap<>(64);
  private boolean closed;

  public static LcpArchiveEngine openWritable(Path archiveRoot, PitrConfig config)
      throws IOException {
    return new LcpArchiveEngine(archiveRoot, config, false);
  }

  public static LcpArchiveEngine openReadOnly(Path archiveRoot, PitrConfig config)
      throws IOException {
    return new LcpArchiveEngine(archiveRoot, config, true);
  }

  private LcpArchiveEngine(Path archiveRoot, PitrConfig config, boolean readOnly)
      throws IOException {
    this.archiveRoot = Objects.requireNonNull(archiveRoot, "archiveRoot");
    this.config = Objects.requireNonNull(config, "config");
    this.readOnly = readOnly;
    this.poolDir = archiveRoot.resolve("pool");
    this.mapsDir = archiveRoot.resolve("maps");
    this.dictFile = archiveRoot.resolve("dict.lcpd");
    Files.createDirectories(poolDir);
    Files.createDirectories(mapsDir);

    FileChannel lc = null;
    FileLock fl = null;
    LcpSlabPool createdPool = null;
    try {
      if (!readOnly) {
        Path lockFile = archiveRoot.resolve(".goldleaf-pitr.lock");
        lc =
            FileChannel.open(
                lockFile,
                StandardOpenOption.CREATE,
                StandardOpenOption.WRITE,
                StandardOpenOption.READ);
        fl = lc.tryLock();
        if (fl == null) {
          throw new IllegalStateException(
              "Concurrent PITR writer detected: unable to acquire " + lockFile + " (PITR-05)");
        }
      }
      createdPool = new LcpSlabPool(poolDir, config.segmentMaxBytes(), config.flushBatchBytes());
      this.lockChannel = lc;
      this.writeLock = fl;
      this.pool = createdPool;
      this.merklePool = new LcpMerkleOctantPool(createdPool);
      this.diffEngine = new LcpMerkleDiffEngine(merklePool);
      this.compactor = new LcpCompactor(archiveRoot, mapsDir, createdPool, merklePool, config);
      this.sharedTokenDict = LcpDictNbtCodec.SharedTokenDict.loadOrEmpty(dictFile);

      HeadMeta head = LcpEpochMap.readHeadMeta(archiveRoot);
      if (head.latestEpochId() > 0L) {
        this.latestEpoch = LcpEpochMap.readEpoch(mapsDir, head.latestEpochId());
        this.totalEpochsCommitted = head.totalEpochsCommitted();
      } else {
        List<Long> ids = LcpEpochMap.listEpochIds(mapsDir);
        if (!ids.isEmpty()) {
          this.latestEpoch = LcpEpochMap.readEpoch(mapsDir, ids.get(ids.size() - 1));
          this.totalEpochsCommitted = ids.size();
        }
      }
      rebuildEpochIndex();
    } catch (IOException | RuntimeException ex) {
      if (createdPool != null) {
        try {
          createdPool.close();
        } catch (IOException suppressed) {
          ex.addSuppressed(suppressed);
        }
      }
      releaseLockQuietly(fl, lc, ex);
      throw ex;
    }
  }

  private static void releaseLockQuietly(FileLock fl, FileChannel lc, Throwable primary) {
    if (fl != null) {
      try {
        fl.release();
      } catch (IOException ex) {
        primary.addSuppressed(ex);
      }
    }
    if (lc != null) {
      try {
        lc.close();
      } catch (IOException ex) {
        primary.addSuppressed(ex);
      }
    }
  }

  /** Begins a new PITR epoch inheriting unchanged entries from the previous committed epoch. */
  public EpochBuilder beginEpoch(long wallTimeMillis, EpochTier tier) throws IOException {
    ensureWritable();
    Objects.requireNonNull(tier, "tier");
    long nextId = latestEpoch != null ? latestEpoch.epochId() + 1L : 1L;
    long parentId = latestEpoch != null ? latestEpoch.epochId() : 0L;
    Map<CoordKey, MapEntry> base =
        latestEpoch != null ? materializeEntries(latestEpoch) : Map.of();
    return new EpochBuilder(nextId, wallTimeMillis, tier, parentId, base);
  }

  /** Lists all retained epoch IDs in ascending order. */
  public List<Long> listEpochIds() throws IOException {
    ensureOpen();
    return LcpEpochMap.listEpochIds(mapsDir);
  }

  /** Returns an immutable snapshot of the in-memory epoch index ordered by ascending epoch ID. */
  public List<EpochIndexEntry> listEpochIndex() {
    ensureNotClosed();
    return List.copyOf(epochIndexById);
  }

  /** Resolves epoch index metadata by exact {@code epochId} in {@code O(1)} without disk I/O. */
  public EpochIndexEntry findIndexEntry(long epochId) {
    ensureNotClosed();
    return epochIndexMap.get(epochId);
  }

  /**
   * Resolves the nearest retained epoch with {@code wallTimeMillis <= targetWallTimeMillis} in
   * {@code O(log E)} time without reading epoch map files from disk.
   */
  public EpochIndexEntry resolveIndexAtOrBeforeWallTime(long targetWallTimeMillis) {
    ensureNotClosed();
    int lo = 0;
    int hi = epochIndexByWallTime.size() - 1;
    int best = -1;
    while (lo <= hi) {
      int mid = (lo + hi) >>> 1;
      if (epochIndexByWallTime.get(mid).wallTimeMillis() <= targetWallTimeMillis) {
        best = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return best >= 0 ? epochIndexByWallTime.get(best) : null;
  }

  /**
   * Resolves the nearest tick-stamped retained epoch with {@code anchorTick <= targetTick} in
   * {@code O(log E)} time without reading epoch map files from disk.
   */
  public EpochIndexEntry resolveIndexAtOrBeforeTick(long targetTick) {
    ensureNotClosed();
    if (targetTick < 0L) {
      return null;
    }
    int lo = 0;
    int hi = epochIndexByTick.size() - 1;
    int best = -1;
    while (lo <= hi) {
      int mid = (lo + hi) >>> 1;
      if (epochIndexByTick.get(mid).anchorTick() <= targetTick) {
        best = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return best >= 0 ? epochIndexByTick.get(best) : null;
  }

  private void ensureNotClosed() {
    if (closed) {
      throw new IllegalStateException("LcpArchiveEngine is closed");
    }
  }

  /**
   * Resolves and loads the nearest retained {@link EpochSnapshot} at or before
   * {@code targetWallTimeMillis} in {@code O(log E)} index lookup + 1 epoch map read.
   */
  public EpochSnapshot resolveSnapshotAtOrBeforeWallTime(long targetWallTimeMillis)
      throws IOException {
    EpochIndexEntry entry = resolveIndexAtOrBeforeWallTime(targetWallTimeMillis);
    return entry != null ? loadEpoch(entry.epochId()) : null;
  }

  /**
   * Resolves and loads the nearest tick-stamped retained {@link EpochSnapshot} at or before
   * {@code targetTick} in {@code O(log E)} index lookup + 1 epoch map read.
   */
  public EpochSnapshot resolveSnapshotAtOrBeforeTick(long targetTick) throws IOException {
    EpochIndexEntry entry = resolveIndexAtOrBeforeTick(targetTick);
    return entry != null ? loadEpoch(entry.epochId()) : null;
  }

  /** Loads the epoch checkpoint snapshot for {@code epochId}. */
  public EpochSnapshot loadEpoch(long epochId) throws IOException {
    ensureOpen();
    return loadEpochCached(epochId);
  }

  private EpochSnapshot loadEpochCached(long epochId) throws IOException {
    EpochSnapshot cached = epochCache.get(epochId);
    if (cached != null) {
      return cached;
    }
    EpochSnapshot loaded = LcpEpochMap.readEpoch(mapsDir, epochId);
    if (epochCache.size() >= EPOCH_CACHE_MAX_SIZE) {
      epochCache.clear();
    }
    epochCache.put(epochId, loaded);
    return loaded;
  }

  /**
   * Resolves a {@link MapEntry} for {@code key} in {@code snap}, transparently walking the dyadic
   * {@code baseEpochId} skip chain in {@code O(log W)} hops ({@code <= 32} hops, cycle-guarded,
   * {@code S-004}).
   */
  public MapEntry resolveMapEntry(EpochSnapshot snap, CoordKey key) throws IOException {
    Objects.requireNonNull(snap, "snap");
    Objects.requireNonNull(key, "key");
    EpochSnapshot cur = snap;
    Set<Long> visited = null;
    for (int hop = 0; hop <= MAX_SKIP_CHAIN_HOPS; hop++) {
      MapEntry direct = cur.entries().get(key);
      if (direct != null) {
        return direct.isTombstone() ? null : direct;
      }
      if (cur.skipKind() != SkipKind.WARM_1H_REVERSE_DIFF || cur.baseEpochId() <= 0L) {
        return null;
      }
      if (visited == null) {
        visited = new HashSet<>(8);
        visited.add(cur.epochId());
      }
      long nextBaseId = cur.baseEpochId();
      if (!visited.add(nextBaseId)) {
        throw new LcpCorruptionException(
            "Cycle detected in LCP epoch skip chain at epochId=" + nextBaseId);
      }
      cur = loadEpochCached(nextBaseId);
    }
    throw new LcpCorruptionException(
        "LCP epoch skip chain exceeded max depth " + MAX_SKIP_CHAIN_HOPS + " from epochId=" + snap.epochId());
  }

  /**
   * Materializes the full {@link CoordKey} map for {@code snap}, folding any multi-hop dyadic
   * {@code baseEpochId} skip chain from root anchor down to {@code snap} ({@code S-004}).
   */
  public Map<CoordKey, MapEntry> materializeEntries(EpochSnapshot snap) throws IOException {
    Objects.requireNonNull(snap, "snap");
    if (snap.skipKind() != SkipKind.WARM_1H_REVERSE_DIFF || snap.baseEpochId() <= 0L) {
      return snap.entries();
    }
    List<EpochSnapshot> chain = new ArrayList<>(6);
    Set<Long> visited = new HashSet<>(8);
    EpochSnapshot cur = snap;
    while (true) {
      if (!visited.add(cur.epochId())) {
        throw new LcpCorruptionException(
            "Cycle detected in LCP epoch skip chain at epochId=" + cur.epochId());
      }
      chain.add(cur);
      if (cur.skipKind() != SkipKind.WARM_1H_REVERSE_DIFF || cur.baseEpochId() <= 0L) {
        break;
      }
      if (chain.size() > MAX_SKIP_CHAIN_HOPS) {
        throw new LcpCorruptionException(
            "LCP epoch skip chain exceeded max depth " + MAX_SKIP_CHAIN_HOPS + " from epochId=" + snap.epochId());
      }
      cur = loadEpochCached(cur.baseEpochId());
    }
    Map<CoordKey, MapEntry> merged = new TreeMap<>(chain.get(chain.size() - 1).entries());
    for (int i = chain.size() - 2; i >= 0; i--) {
      for (Map.Entry<CoordKey, MapEntry> e : chain.get(i).entries().entrySet()) {
        if (e.getValue().isTombstone()) {
          merged.remove(e.getKey());
        } else {
          merged.put(e.getKey(), e.getValue());
        }
      }
    }
    return merged;
  }

  private EpochSnapshot materializeSnapshot(EpochSnapshot snap) throws IOException {
    if (snap.skipKind() != SkipKind.WARM_1H_REVERSE_DIFF || snap.baseEpochId() <= 0L) {
      return snap;
    }
    return new EpochSnapshot(
        snap.epochId(),
        snap.wallTimeMillis(),
        snap.tier(),
        snap.parentEpochId(),
        snap.watermarksHash(),
        materializeEntries(snap),
        snap.secDedRepairsOnLoad(),
        snap.loadedFromMirror(),
        snap.anchorTick(),
        SkipKind.FULL,
        0L);
  }

  private static Map<CoordKey, MapEntry> computeDeltaEntries(
      Map<CoordKey, MapEntry> targetFull, Map<CoordKey, MapEntry> baseFull) {
    Map<CoordKey, MapEntry> diff = new TreeMap<>();
    for (Map.Entry<CoordKey, MapEntry> e : targetFull.entrySet()) {
      MapEntry baseEntry = baseFull.get(e.getKey());
      if (!e.getValue().equals(baseEntry)) {
        diff.put(e.getKey(), e.getValue());
      }
    }
    for (CoordKey baseKey : baseFull.keySet()) {
      if (!targetFull.containsKey(baseKey)) {
        diff.put(baseKey, new MapEntry(baseKey, 0L, 0L));
      }
    }
    return diff;
  }

  private void rebuildEpochIndex() throws IOException {
    epochIndexById.clear();
    epochIndexByWallTime.clear();
    epochIndexByTick.clear();
    epochIndexMap.clear();
    for (long id : LcpEpochMap.listEpochIds(mapsDir)) {
      EpochSnapshot snap = LcpEpochMap.readEpoch(mapsDir, id);
      EpochIndexEntry entry = EpochIndexEntry.fromSnapshot(snap);
      epochIndexById.add(entry);
      epochIndexByWallTime.add(entry);
      if (entry.anchorTick() >= 0L) {
        epochIndexByTick.add(entry);
      }
      epochIndexMap.put(entry.epochId(), entry);
    }
    epochIndexByWallTime.sort(
        Comparator.comparingLong(EpochIndexEntry::wallTimeMillis)
            .thenComparingLong(EpochIndexEntry::epochId));
    epochIndexByTick.sort(
        Comparator.comparingLong(EpochIndexEntry::anchorTick)
            .thenComparingLong(EpochIndexEntry::epochId));
  }

  private void appendToEpochIndex(EpochIndexEntry entry) {
    epochIndexById.add(entry);
    epochIndexMap.put(entry.epochId(), entry);
    insertSorted(
        epochIndexByWallTime,
        entry,
        Comparator.comparingLong(EpochIndexEntry::wallTimeMillis)
            .thenComparingLong(EpochIndexEntry::epochId));
    if (entry.anchorTick() >= 0L) {
      insertSorted(
          epochIndexByTick,
          entry,
          Comparator.comparingLong(EpochIndexEntry::anchorTick)
              .thenComparingLong(EpochIndexEntry::epochId));
    }
  }

  private static void insertSorted(
      List<EpochIndexEntry> list, EpochIndexEntry entry, Comparator<EpochIndexEntry> cmp) {
    if (list.isEmpty() || cmp.compare(list.get(list.size() - 1), entry) <= 0) {
      list.add(entry);
      return;
    }
    int idx = Collections.binarySearch(list, entry, cmp);
    int insertAt = idx >= 0 ? idx : -(idx + 1);
    list.add(insertAt, entry);
  }

  /** Checks out Layer 0 chunk voxels ({@code sectionCount x 4096}) at {@code epochId} ({@code L_inf = 0}). */
  public int[][] checkoutChunkVoxels(String worldId, int chunkX, int chunkZ, long epochId)
      throws IOException {
    ensureOpen();
    EpochSnapshot snap = loadEpochCached(epochId);
    return checkoutChunkVoxels(worldId, chunkX, chunkZ, snap);
  }

  /** Checks out Layer 0 chunk voxels from a loaded {@link EpochSnapshot}. */
  public int[][] checkoutChunkVoxels(String worldId, int chunkX, int chunkZ, EpochSnapshot snap)
      throws IOException {
    int rx = Math.floorDiv(chunkX, 32);
    int rz = Math.floorDiv(chunkZ, 32);
    int localIdx = ((chunkZ & 31) << 5) | (chunkX & 31);
    CoordKey key = new CoordKey(LcpArchiveFormat.LAYER_VOXEL, worldId, rx, rz, localIdx, 0);
    MapEntry entry = resolveMapEntry(snap, key);
    if (entry == null || entry.anchorBlockId() <= 0L) {
      return null;
    }
    if (isVoxelEntryElidedToAudit(entry)) {
      throw new LcpCorruptionException(
          "Chunk ("
              + worldId
              + ", "
              + chunkX
              + ", "
              + chunkZ
              + ") at epoch "
              + snap.epochId()
              + " is elided to strict LCAU up to tick "
              + decodeElidedAuditEndTick(entry.deltaBlockId())
              + "; use CrossPlaneRecoveryEngine#checkoutChunkAtTick (SUB-06, S-004)");
    }
    long[] secRefs = merklePool.decodeChunkRoot(entry.anchorBlockId());
    return merklePool.decodeChunkSections(secRefs);
  }

  /**
   * Checks out Layer 0 chunk voxels at {@code epochId}, falling back to {@code baseProvider} for
   * chunks untouched since PITR enrollment under {@code SUB-06} copy-on-first-edit anchoring.
   */
  public int[][] checkoutChunkVoxelsWithBaseFallback(
      String worldId, int chunkX, int chunkZ, long epochId, BaseChunkVoxelProvider baseProvider)
      throws IOException {
    ensureOpen();
    EpochSnapshot snap = loadEpochCached(epochId);
    return checkoutChunkVoxelsWithBaseFallback(worldId, chunkX, chunkZ, snap, baseProvider);
  }

  /**
   * Checks out Layer 0 chunk voxels from a loaded {@link EpochSnapshot}, falling back to
   * {@code baseProvider} when no {@code .lcp} entry exists for the chunk ({@code SUB-06}).
   */
  public int[][] checkoutChunkVoxelsWithBaseFallback(
      String worldId,
      int chunkX,
      int chunkZ,
      EpochSnapshot snap,
      BaseChunkVoxelProvider baseProvider)
      throws IOException {
    int[][] fromPitr = checkoutChunkVoxels(worldId, chunkX, chunkZ, snap);
    if (fromPitr != null) {
      return fromPitr;
    }
    return baseProvider != null ? baseProvider.readLiveChunkVoxels(worldId, chunkX, chunkZ) : null;
  }

  /**
   * Returns the resolved Layer 0 {@link MapEntry} for {@code (worldId, chunkX, chunkZ)} in
   * {@code snap} (transparently walking dyadic {@code baseEpochId} skip chains), or {@code null}
   * if the chunk is absent.
   */
  public MapEntry resolveChunkVoxelEntry(
      EpochSnapshot snap, String worldId, int chunkX, int chunkZ) {
    Objects.requireNonNull(snap, "snap");
    int rx = Math.floorDiv(chunkX, 32);
    int rz = Math.floorDiv(chunkZ, 32);
    int localIdx = ((chunkZ & 31) << 5) | (chunkX & 31);
    CoordKey key = new CoordKey(LcpArchiveFormat.LAYER_VOXEL, worldId, rx, rz, localIdx, 0);
    if (snap.skipKind() != SkipKind.WARM_1H_REVERSE_DIFF || snap.baseEpochId() <= 0L) {
      MapEntry direct = snap.entries().get(key);
      return (direct != null && !direct.isTombstone()) ? direct : null;
    }
    try {
      return resolveMapEntry(snap, key);
    } catch (IOException ex) {
      throw new java.io.UncheckedIOException(
          "Failed resolving dyadic skip chain for chunk (" + worldId + "," + chunkX + "," + chunkZ + ")",
          ex);
    }
  }

  /**
   * Resolves the {@code ChunkMerkleRoot} block ID for {@code (worldId, chunkX, chunkZ)} at
   * {@code epochId} (used by {@code goldleaf-ADR-055} state-linked elision and {@code 0 B}
   * Merkle-guided epoch skipping). Returns {@code 0L} if absent or if the entry is elided to
   * strict {@code .lcau} ({@code SUB-06} fail-closed guard).
   */
  public long resolveChunkRootId(String worldId, int chunkX, int chunkZ, long epochId)
      throws IOException {
    ensureOpen();
    return resolveChunkRootId(loadEpochCached(epochId), worldId, chunkX, chunkZ);
  }

  /**
   * Resolves the materialized {@code ChunkMerkleRoot} block ID for {@code (worldId, chunkX, chunkZ)}
   * from an already-loaded {@link EpochSnapshot}. Returns {@code 0L} if absent or elided to strict
   * {@code .lcau} ({@code SUB-06}).
   */
  public long resolveChunkRootId(EpochSnapshot snap, String worldId, int chunkX, int chunkZ) {
    MapEntry entry = resolveChunkVoxelEntry(snap, worldId, chunkX, chunkZ);
    if (entry == null || isVoxelEntryElidedToAudit(entry)) {
      return 0L;
    }
    return entry.anchorBlockId();
  }

  /** Checks out Layer 1..3 lossless dictionary-coded NBT map at {@code epochId} in {@code <= 2} reads. */
  public Map<String, byte[]> checkoutLayerNbt(
      int layerId, String worldId, int rx, int rz, int localIdx, long epochId) throws IOException {
    ensureOpen();
    EpochSnapshot snap = loadEpochCached(epochId);
    return checkoutLayerNbt(layerId, worldId, rx, rz, localIdx, snap);
  }

  /**
   * Checks out Layer 1..3 lossless dictionary-coded NBT map from an already-loaded
   * {@link EpochSnapshot} in {@code <= 2} slab reads without reloading the epoch map.
   */
  public Map<String, byte[]> checkoutLayerNbt(
      int layerId, String worldId, int rx, int rz, int localIdx, EpochSnapshot snap)
      throws IOException {
    ensureOpen();
    Objects.requireNonNull(snap, "snap");
    CoordKey key = new CoordKey(layerId, worldId, rx, rz, localIdx, 0);
    MapEntry entry = resolveMapEntry(snap, key);
    if (entry == null || entry.anchorBlockId() <= 0L) {
      return null;
    }
    return checkoutLayerNbtByBlocks(entry.anchorBlockId(), entry.deltaBlockId());
  }

  private int layerNbtDeltaDepth(long deltaBlockId) {
    int depth = 0;
    long cur = deltaBlockId;
    Set<Long> visited = new HashSet<>(8);
    while (cur > 0L && depth <= MAX_SKIP_CHAIN_HOPS) {
      if (!visited.add(cur)) {
        return MAX_SKIP_CHAIN_HOPS + 1;
      }
      LcpSlabPool.BlockLocation loc = pool.locationOf(cur);
      if (loc == null || loc.codecKind() != LcpArchiveFormat.CODEC_DICT_NBT_DIFF) {
        break;
      }
      depth++;
      cur = loc.anchorBlockId();
    }
    return depth;
  }

  private Map<String, byte[]> checkoutLayerNbtByBlocks(long anchorBlockId, long deltaBlockId)
      throws IOException {
    if (deltaBlockId <= 0L) {
      LcpSlabPool.DecodedSlab anchorSlab = pool.readSlab(anchorBlockId);
      return LcpDictNbtCodec.decodeDictNbtSnapshot(anchorSlab.payload(), sharedTokenDict);
    }
    List<LcpSlabPool.DecodedSlab> diffs = new ArrayList<>(5);
    Set<Long> visited = new HashSet<>(8);
    long cur = deltaBlockId;
    LcpSlabPool.DecodedSlab rootSlab = null;
    for (int hop = 0; hop <= MAX_SKIP_CHAIN_HOPS; hop++) {
      if (!visited.add(cur)) {
        throw new LcpCorruptionException("Cycle detected in Layer NBT delta chain at blockId=" + cur);
      }
      LcpSlabPool.DecodedSlab slab = pool.readSlab(cur);
      if (slab.codecKind() == LcpArchiveFormat.CODEC_DICT_NBT_SNAPSHOT) {
        rootSlab = slab;
        break;
      }
      if (slab.codecKind() != LcpArchiveFormat.CODEC_DICT_NBT_DIFF) {
        throw new LcpCorruptionException(
            "Unexpected Layer NBT codecKind=" + slab.codecKind() + " at blockId=" + cur);
      }
      diffs.add(slab);
      long nextParent = slab.anchorBlockId() > 0L ? slab.anchorBlockId() : anchorBlockId;
      if (nextParent <= 0L) {
        throw new LcpCorruptionException("Missing parent anchor for Layer NBT diff blockId=" + cur);
      }
      cur = nextParent;
    }
    if (rootSlab == null) {
      throw new LcpCorruptionException(
          "Layer NBT delta chain exceeded max depth from blockId=" + deltaBlockId);
    }
    Map<String, byte[]> state =
        LcpDictNbtCodec.decodeDictNbtSnapshot(rootSlab.payload(), sharedTokenDict);
    for (int i = diffs.size() - 1; i >= 0; i--) {
      state = LcpDictNbtCodec.applyDictNbtDiff(state, diffs.get(i).payload(), sharedTokenDict);
    }
    return state;
  }

  /** Runs {@code O(1)} pointer-equality bounding-box diff between two epochs ({@code PITR-02}). */
  public BoxDiffResult diffBox(
      String worldId,
      long epochA,
      long epochB,
      int minX,
      int minY,
      int minZ,
      int maxX,
      int maxY,
      int maxZ,
      int minSectionY,
      int sectionCount)
      throws IOException {
    ensureOpen();
    EpochSnapshot rawA = loadEpochCached(epochA);
    EpochSnapshot rawB = loadEpochCached(epochB);
    Map<CoordKey, MapEntry> targetedA = new TreeMap<>();
    Map<CoordKey, MapEntry> targetedB = new TreeMap<>();
    if (minX <= maxX && minZ <= maxZ) {
      int minCx = Math.floorDiv(minX, 16);
      int maxCx = Math.floorDiv(maxX, 16);
      int minCz = Math.floorDiv(minZ, 16);
      int maxCz = Math.floorDiv(maxZ, 16);
      for (int cx = minCx; cx <= maxCx; cx++) {
        int rx = Math.floorDiv(cx, 32);
        int lx = cx & 31;
        for (int cz = minCz; cz <= maxCz; cz++) {
          int rz = Math.floorDiv(cz, 32);
          int localIdx = ((cz & 31) << 5) | lx;
          CoordKey ck = new CoordKey(LcpArchiveFormat.LAYER_VOXEL, worldId, rx, rz, localIdx, 0);
          MapEntry entryA = resolveMapEntry(rawA, ck);
          if (entryA != null) {
            targetedA.put(ck, entryA);
          }
          MapEntry entryB = resolveMapEntry(rawB, ck);
          if (entryB != null) {
            targetedB.put(ck, entryB);
          }
        }
      }
    }
    EpochSnapshot snapA =
        new EpochSnapshot(
            rawA.epochId(),
            rawA.wallTimeMillis(),
            rawA.tier(),
            rawA.parentEpochId(),
            rawA.watermarksHash(),
            targetedA,
            rawA.secDedRepairsOnLoad(),
            rawA.loadedFromMirror(),
            rawA.anchorTick(),
            SkipKind.FULL,
            0L);
    EpochSnapshot snapB =
        new EpochSnapshot(
            rawB.epochId(),
            rawB.wallTimeMillis(),
            rawB.tier(),
            rawB.parentEpochId(),
            rawB.watermarksHash(),
            targetedB,
            rawB.secDedRepairsOnLoad(),
            rawB.loadedFromMirror(),
            rawB.anchorTick(),
            SkipKind.FULL,
            0L);
    return diffEngine.diffBox(
        worldId, snapA, snapB, minX, minY, minZ, maxX, maxY, maxZ, minSectionY, sectionCount);
  }

  /** Runs zero-injection single-voxel 4D history scan across all retained epochs. */
  public List<VoxelEpochTransition> voxelHistory(
      String worldId, int x, int y, int z, int minSectionY) throws IOException {
    ensureOpen();
    List<EpochSnapshot> rawAll = LcpEpochMap.loadAllEpochs(mapsDir);
    List<EpochSnapshot> all = new ArrayList<>(rawAll.size());
    for (EpochSnapshot s : rawAll) {
      all.add(materializeSnapshot(s));
    }
    return diffEngine.voxelHistory(worldId, all, x, y, z, minSectionY);
  }

  /** Executes Hot -> Warm -> Cold retention rollover and mark-and-sweep segment compaction. */
  public LcpCompactor.CompactionReport compact(long nowWallTimeMillis, Set<Long> pinnedEpochIds)
      throws IOException {
    return compact(nowWallTimeMillis, pinnedEpochIds, null);
  }

  /**
   * Executes Hot -> Warm (1h star-reverse diff) -> Cold (24h Merkle anchor) interval-folding
   * compaction with optional audit-elided chunk materialization and mark-and-sweep reclamation.
   */
  public LcpCompactor.CompactionReport compact(
      long nowWallTimeMillis,
      Set<Long> pinnedEpochIds,
      LcpCompactor.ElidedChunkResolver elidedResolver)
      throws IOException {
    ensureWritable();
    LcpCompactor.CompactionReport report =
        compactor.compact(nowWallTimeMillis, pinnedEpochIds, elidedResolver);
    epochCache.clear();
    merklePool.clearReadCaches();
    HeadMeta head = LcpEpochMap.readHeadMeta(archiveRoot);
    if (head.latestEpochId() > 0L) {
      latestEpoch = loadEpochCached(head.latestEpochId());
      totalEpochsCommitted = head.totalEpochsCommitted();
    }
    rebuildEpochIndex();
    return report;
  }

  private record VoxelRootContext(CoordKey key, long epochId, long rootRef) {}

  private record SectionVerifyContext(CoordKey key, long epochId, int sectionIdx) {}

  private static final class PrimitiveLongList {
    long[] data;
    int size;

    PrimitiveLongList(int initialCapacity) {
      this.data = new long[Math.max(16, initialCapacity)];
    }

    void add(long value) {
      if (size == data.length) {
        data = Arrays.copyOf(data, data.length << 1);
      }
      data[size++] = value;
    }
  }

  /**
   * Verifies every epoch map, {@code SEC-DED} header/pointer, {@code CRC-32C} pool slab, and
   * zero-Zstd compliance using bounded ({@code <= 4,096} slabs and {@code <= 16 MiB}) segment-grouped,
   * offset-sorted primitive {@code long[]} batch reads with {@code 0} persistent read FDs
   * ({@code PITR-01}, {@code PITR-04}, {@code PITR-08}, {@code S-002}, {@code S-004}, {@code Rule D-011}).
   */
  public VerifyReport verify() throws IOException {
    ensureOpen();
    List<LcpFault> faults = new ArrayList<>();
    int epochsChecked = 0;
    int secDedRepairs = 0;
    int mirrorFailovers = 0;
    int[] forbiddenMagic = new int[1];

    Map<Long, List<VoxelRootContext>> uniqueChunkRootsBySlabId = new LinkedHashMap<>();
    Set<Long> seenChunkRootRefs = new HashSet<>();
    PrimitiveLongList chunkRootSlabIds = new PrimitiveLongList(64);
    Set<Long> otherBlockSet = new HashSet<>();
    PrimitiveLongList otherBlockIds = new PrimitiveLongList(64);

    if (Files.exists(dictFile)) {
      try {
        LcpDictNbtCodec.SharedTokenDict.loadOrEmpty(dictFile);
      } catch (LcpCorruptionException ex) {
        faults.add(new LcpFault(-1, "", 0, 0, 0, 0, -1, 0L, 0L, ex.getMessage()));
      }
    }

    List<Long> epochIds = LcpEpochMap.listEpochIds(mapsDir);
    for (long id : epochIds) {
      epochsChecked++;
      try {
        EpochSnapshot snap = LcpEpochMap.readEpoch(mapsDir, id);
        secDedRepairs += snap.secDedRepairsOnLoad();
        if (snap.loadedFromMirror()) {
          mirrorFailovers++;
        }
        for (Map.Entry<CoordKey, MapEntry> e : snap.entries().entrySet()) {
          CoordKey k = e.getKey();
          MapEntry entry = e.getValue();
          if (k.layerId() == LcpArchiveFormat.LAYER_VOXEL && entry.anchorBlockId() > 0L) {
            long rootRef = entry.anchorBlockId();
            if (seenChunkRootRefs.add(rootRef)) {
              long backingSlabId = LcpMerkleOctantPool.chunkRootSlabBlockId(rootRef);
              List<VoxelRootContext> list = uniqueChunkRootsBySlabId.get(backingSlabId);
              if (list == null) {
                list = new ArrayList<>(4);
                uniqueChunkRootsBySlabId.put(backingSlabId, list);
                chunkRootSlabIds.add(backingSlabId);
              }
              list.add(new VoxelRootContext(k, id, rootRef));
            }
          } else {
            if (entry.anchorBlockId() > 0L && otherBlockSet.add(entry.anchorBlockId())) {
              otherBlockIds.add(entry.anchorBlockId());
            }
            if (entry.deltaBlockId() > 0L && otherBlockSet.add(entry.deltaBlockId())) {
              otherBlockIds.add(entry.deltaBlockId());
            }
          }
        }
      } catch (LcpCorruptionException ex) {
        faults.add(new LcpFault(-1, "", 0, 0, 0, 0, -1, id, 0L, ex.getMessage()));
      }
    }

    Set<Long> verifiedSlabIds = new HashSet<>();
    Set<Long> verifiedOctantRefs = new HashSet<>();
    Map<Long, SectionVerifyContext> uniqueSections = new LinkedHashMap<>();
    PrimitiveLongList sectionIds = new PrimitiveLongList(256);

    // Pass 1: Verify all unique ChunkMerkleRoot / ChunkRootTable slabs in bounded segment-grouped batches.
    for (int pos = 0; pos < chunkRootSlabIds.size; ) {
      int batchLen = nextVerifyBatchCount(chunkRootSlabIds.data, pos, chunkRootSlabIds.size);
      long[] slice = Arrays.copyOfRange(chunkRootSlabIds.data, pos, pos + batchLen);
      LcpSlabPool.BatchReadResult batch = pool.readSlabsBatchTolerant(slice, batchLen);
      for (int i = 0; i < batchLen; i++) {
        long backingSlabId = slice[i];
        List<VoxelRootContext> ctxList = uniqueChunkRootsBySlabId.get(backingSlabId);
        VoxelRootContext primaryCtx = ctxList.get(0);
        LcpCorruptionException readErr = batch.failures().get(backingSlabId);
        if (readErr != null) {
          faults.add(
              new LcpFault(
                  primaryCtx.key().layerId(),
                  primaryCtx.key().worldId(),
                  primaryCtx.key().rx(),
                  primaryCtx.key().rz(),
                  primaryCtx.key().localIdx(),
                  0,
                  -1,
                  primaryCtx.epochId(),
                  backingSlabId,
                  readErr.getMessage()));
          continue;
        }
        LcpSlabPool.DecodedSlab slab = batch.slabs().get(backingSlabId);
        if (slab == null) {
          continue;
        }
        recordVerifiedSlabAndCheckMagic(slab, verifiedSlabIds, faults, forbiddenMagic);
        try {
          if (slab.codecKind() == LcpArchiveFormat.CODEC_CHUNK_ROOT_TABLE) {
            long[][] table = merklePool.decodeChunkRootTableFromSlab(slab);
            for (VoxelRootContext ctx : ctxList) {
              int slot = LcpMerkleOctantPool.chunkRootSlotIndex(ctx.rootRef());
              if (!LcpMerkleOctantPool.isPackedChunkRootRef(ctx.rootRef())
                  || slot < 0
                  || slot >= table.length) {
                faults.add(
                    new LcpFault(
                        ctx.key().layerId(),
                        ctx.key().worldId(),
                        ctx.key().rx(),
                        ctx.key().rz(),
                        ctx.key().localIdx(),
                        0,
                        -1,
                        ctx.epochId(),
                        backingSlabId,
                        "Packed ChunkRootTable slot out of bounds: slot=" + slot));
                continue;
              }
              long[] secRefs = table[slot];
              for (int s = 0; s < secRefs.length; s++) {
                long secRef = secRefs[s];
                if (secRef > 0L
                    && uniqueSections.putIfAbsent(
                            secRef, new SectionVerifyContext(ctx.key(), ctx.epochId(), s))
                        == null) {
                  sectionIds.add(secRef);
                }
              }
            }
          } else {
            long[] secRefs = merklePool.decodeChunkRootFromSlab(slab);
            for (int s = 0; s < secRefs.length; s++) {
              long secRef = secRefs[s];
              if (secRef > 0L
                  && uniqueSections.putIfAbsent(
                          secRef, new SectionVerifyContext(primaryCtx.key(), primaryCtx.epochId(), s))
                      == null) {
                sectionIds.add(secRef);
              }
            }
          }
        } catch (LcpCorruptionException ex) {
          faults.add(
              new LcpFault(
                  primaryCtx.key().layerId(),
                  primaryCtx.key().worldId(),
                  primaryCtx.key().rx(),
                  primaryCtx.key().rz(),
                  primaryCtx.key().localIdx(),
                  0,
                  -1,
                  primaryCtx.epochId(),
                  backingSlabId,
                  ex.getMessage()));
        }
      }
      pos += batchLen;
    }

    // Pass 2: Verify all unique SectionMerkleNode slabs and their octants in RAM in bounded batches.
    for (int pos = 0; pos < sectionIds.size; ) {
      int batchLen = nextVerifyBatchCount(sectionIds.data, pos, sectionIds.size);
      long[] slice = Arrays.copyOfRange(sectionIds.data, pos, pos + batchLen);
      LcpSlabPool.BatchReadResult batch = pool.readSlabsBatchTolerant(slice, batchLen);

      Map<Long, LcpMerkleOctantPool.ParsedSection> batchParsed = new HashMap<>(batchLen * 2 + 1);
      Set<Long> extraIdSet = new HashSet<>();
      PrimitiveLongList extraIds = new PrimitiveLongList(64);

      for (int i = 0; i < batchLen; i++) {
        long secRef = slice[i];
        SectionVerifyContext ctx = uniqueSections.get(secRef);
        LcpCorruptionException readErr = batch.failures().get(secRef);
        if (readErr != null) {
          faults.add(
              new LcpFault(
                  ctx.key().layerId(),
                  ctx.key().worldId(),
                  ctx.key().rx(),
                  ctx.key().rz(),
                  ctx.key().localIdx(),
                  DEFAULT_MIN_SECTION_Y + ctx.sectionIdx(),
                  -1,
                  ctx.epochId(),
                  secRef,
                  readErr.getMessage()));
          continue;
        }
        LcpSlabPool.DecodedSlab slab = batch.slabs().get(secRef);
        if (slab == null) {
          continue;
        }
        recordVerifiedSlabAndCheckMagic(slab, verifiedSlabIds, faults, forbiddenMagic);
        LcpMerkleOctantPool.ParsedSection parsed;
        try {
          parsed = merklePool.parseSectionFromSlab(slab);
        } catch (LcpCorruptionException ex) {
          faults.add(
              new LcpFault(
                  ctx.key().layerId(),
                  ctx.key().worldId(),
                  ctx.key().rx(),
                  ctx.key().rz(),
                  ctx.key().localIdx(),
                  DEFAULT_MIN_SECTION_Y + ctx.sectionIdx(),
                  -1,
                  ctx.epochId(),
                  secRef,
                  ex.getMessage()));
          continue;
        }
        batchParsed.put(secRef, parsed);
        if (parsed.starAnchorBlockId() > 0L
            && !batchParsed.containsKey(parsed.starAnchorBlockId())
            && extraIdSet.add(parsed.starAnchorBlockId())) {
          extraIds.add(parsed.starAnchorBlockId());
        }
        for (int oct = 0; oct < 64; oct++) {
          long octRef = parsed.octantRefs()[oct];
          if (octRef <= 0L) {
            continue;
          }
          if (LcpMerkleOctantPool.isBundledOctantRef(octRef)
              || LcpMerkleOctantPool.isFlatOctantRef(octRef)) {
            long backingId = LcpMerkleOctantPool.slabBlockId(octRef);
            if (backingId > 0L
                && backingId != secRef
                && !batchParsed.containsKey(backingId)
                && extraIdSet.add(backingId)) {
              extraIds.add(backingId);
            }
          } else if (extraIdSet.add(octRef)) {
            extraIds.add(octRef);
          }
        }
      }

      // Fetch any star-anchors, external section bundles, or standalone octants for this batch.
      Map<Long, LcpSlabPool.DecodedSlab> extraSlabs = new HashMap<>();
      Map<Long, LcpCorruptionException> extraFailures = new HashMap<>();
      for (int ePos = 0; ePos < extraIds.size; ) {
        int eLen = nextVerifyBatchCount(extraIds.data, ePos, extraIds.size);
        long[] eSlice = Arrays.copyOfRange(extraIds.data, ePos, ePos + eLen);
        LcpSlabPool.BatchReadResult eBatch = pool.readSlabsBatchTolerant(eSlice, eLen);
        extraFailures.putAll(eBatch.failures());
        for (LcpSlabPool.DecodedSlab eSlab : eBatch.slabs().values()) {
          recordVerifiedSlabAndCheckMagic(eSlab, verifiedSlabIds, faults, forbiddenMagic);
          extraSlabs.put(eSlab.sourceBlockId(), eSlab);
          if (eSlab.codecKind() == LcpArchiveFormat.CODEC_MERKLE_SECTION
              && !batchParsed.containsKey(eSlab.sourceBlockId())) {
            try {
              batchParsed.put(eSlab.sourceBlockId(), merklePool.parseSectionFromSlab(eSlab));
            } catch (LcpCorruptionException ex) {
              extraFailures.put(eSlab.sourceBlockId(), ex);
            }
          }
        }
        ePos += eLen;
      }

      // Check if any star-delta anchor brought in additional external octants not yet fetched.
      PrimitiveLongList anchorExtras = new PrimitiveLongList(16);
      for (int i = 0; i < batchLen; i++) {
        LcpMerkleOctantPool.ParsedSection parsed = batchParsed.get(slice[i]);
        if (parsed == null || parsed.mode() != LcpMerkleOctantPool.SEC_MODE_STAR_DELTA) {
          continue;
        }
        LcpMerkleOctantPool.ParsedSection anchor = batchParsed.get(parsed.starAnchorBlockId());
        if (anchor == null) {
          continue;
        }
        for (int oct = 0; oct < 64; oct++) {
          long octRef = parsed.octantRefs()[oct] != 0L ? parsed.octantRefs()[oct] : anchor.octantRefs()[oct];
          if (octRef <= 0L) {
            continue;
          }
          if (LcpMerkleOctantPool.isBundledOctantRef(octRef)
              || LcpMerkleOctantPool.isFlatOctantRef(octRef)) {
            long backingId = LcpMerkleOctantPool.slabBlockId(octRef);
            if (backingId > 0L
                && !batchParsed.containsKey(backingId)
                && !extraFailures.containsKey(backingId)
                && extraIdSet.add(backingId)) {
              anchorExtras.add(backingId);
            }
          } else if (!extraSlabs.containsKey(octRef)
              && !extraFailures.containsKey(octRef)
              && extraIdSet.add(octRef)) {
            anchorExtras.add(octRef);
          }
        }
      }
      for (int aPos = 0; aPos < anchorExtras.size; ) {
        int aLen = nextVerifyBatchCount(anchorExtras.data, aPos, anchorExtras.size);
        long[] aSlice = Arrays.copyOfRange(anchorExtras.data, aPos, aPos + aLen);
        LcpSlabPool.BatchReadResult aBatch = pool.readSlabsBatchTolerant(aSlice, aLen);
        extraFailures.putAll(aBatch.failures());
        for (LcpSlabPool.DecodedSlab aSlab : aBatch.slabs().values()) {
          recordVerifiedSlabAndCheckMagic(aSlab, verifiedSlabIds, faults, forbiddenMagic);
          extraSlabs.put(aSlab.sourceBlockId(), aSlab);
          if (aSlab.codecKind() == LcpArchiveFormat.CODEC_MERKLE_SECTION
              && !batchParsed.containsKey(aSlab.sourceBlockId())) {
            try {
              batchParsed.put(aSlab.sourceBlockId(), merklePool.parseSectionFromSlab(aSlab));
            } catch (LcpCorruptionException ex) {
              extraFailures.put(aSlab.sourceBlockId(), ex);
            }
          }
        }
        aPos += aLen;
      }

      // Verify every unique octant strictly in RAM against batchParsed / extraSlabs (0 extra disk I/O).
      for (int i = 0; i < batchLen; i++) {
        long secRef = slice[i];
        LcpMerkleOctantPool.ParsedSection parsed = batchParsed.get(secRef);
        if (parsed == null) {
          continue;
        }
        SectionVerifyContext ctx = uniqueSections.get(secRef);
        long[] effectiveOctRefs;
        if (parsed.mode() == LcpMerkleOctantPool.SEC_MODE_STAR_DELTA) {
          LcpMerkleOctantPool.ParsedSection anchor = batchParsed.get(parsed.starAnchorBlockId());
          if (anchor == null) {
            LcpCorruptionException anchorErr = extraFailures.get(parsed.starAnchorBlockId());
            String msg =
                anchorErr != null
                    ? anchorErr.getMessage()
                    : "Missing star-anchor section blockId=" + parsed.starAnchorBlockId();
            faults.add(
                new LcpFault(
                    ctx.key().layerId(),
                    ctx.key().worldId(),
                    ctx.key().rx(),
                    ctx.key().rz(),
                    ctx.key().localIdx(),
                    DEFAULT_MIN_SECTION_Y + ctx.sectionIdx(),
                    -1,
                    ctx.epochId(),
                    parsed.starAnchorBlockId(),
                    msg));
            continue;
          }
          if (anchor.starAnchorBlockId() != 0L) {
            faults.add(
                new LcpFault(
                    ctx.key().layerId(),
                    ctx.key().worldId(),
                    ctx.key().rx(),
                    ctx.key().rz(),
                    ctx.key().localIdx(),
                    DEFAULT_MIN_SECTION_Y + ctx.sectionIdx(),
                    -1,
                    ctx.epochId(),
                    secRef,
                    "Star topology violation: chained SectionMerkleNode delta at blockId=" + secRef));
            continue;
          }
          effectiveOctRefs = Arrays.copyOf(anchor.octantRefs(), 64);
          for (int o = 0; o < 64; o++) {
            if (parsed.octantRefs()[o] != 0L) {
              effectiveOctRefs[o] = parsed.octantRefs()[o];
            }
          }
        } else {
          effectiveOctRefs = parsed.octantRefs();
        }

        for (int oct = 0; oct < 64; oct++) {
          long octRef = effectiveOctRefs[oct];
          if (octRef <= 0L || !verifiedOctantRefs.add(octRef)) {
            continue;
          }
          long backingId = LcpMerkleOctantPool.slabBlockId(octRef);
          try {
            merklePool.verifyOctantInMemory(octRef, batchParsed, extraSlabs, extraFailures);
          } catch (LcpCorruptionException ex) {
            faults.add(
                new LcpFault(
                    ctx.key().layerId(),
                    ctx.key().worldId(),
                    ctx.key().rx(),
                    ctx.key().rz(),
                    ctx.key().localIdx(),
                    DEFAULT_MIN_SECTION_Y + ctx.sectionIdx(),
                    oct,
                    ctx.epochId(),
                    backingId,
                    ex.getMessage()));
          }
        }
      }
      pos += batchLen;
    }

    // Pass 3: Verify Layer 1..3 (and any other referenced) slabs in bounded segment-grouped batches.
    PrimitiveLongList unverifiedOther = new PrimitiveLongList(otherBlockIds.size);
    for (int i = 0; i < otherBlockIds.size; i++) {
      long blockId = otherBlockIds.data[i];
      if (!verifiedSlabIds.contains(blockId)) {
        unverifiedOther.add(blockId);
      }
    }
    for (int pos = 0; pos < unverifiedOther.size; ) {
      int batchLen = nextVerifyBatchCount(unverifiedOther.data, pos, unverifiedOther.size);
      long[] slice = Arrays.copyOfRange(unverifiedOther.data, pos, pos + batchLen);
      LcpSlabPool.BatchReadResult batch = pool.readSlabsBatchTolerant(slice, batchLen);
      for (int i = 0; i < batchLen; i++) {
        long blockId = slice[i];
        LcpCorruptionException readErr = batch.failures().get(blockId);
        if (readErr != null) {
          faults.add(new LcpFault(-1, "", 0, 0, 0, 0, -1, 0L, blockId, readErr.getMessage()));
          continue;
        }
        LcpSlabPool.DecodedSlab slab = batch.slabs().get(blockId);
        if (slab != null) {
          recordVerifiedSlabAndCheckMagic(slab, verifiedSlabIds, faults, forbiddenMagic);
        }
      }
      pos += batchLen;
    }

    return new VerifyReport(
        faults.isEmpty() && forbiddenMagic[0] == 0,
        epochsChecked,
        verifiedSlabIds.size(),
        secDedRepairs,
        mirrorFailovers,
        forbiddenMagic[0],
        Collections.unmodifiableList(faults));
  }

  private int nextVerifyBatchCount(long[] ids, int start, int total) {
    int count = 0;
    long bytes = 0L;
    while (start + count < total && count < VERIFY_BATCH_MAX_SLABS) {
      LcpSlabPool.BlockLocation loc = pool.locationOf(ids[start + count]);
      long slabBytes = loc != null ? loc.alignedLength() : 256L;
      if (count > 0 && bytes + slabBytes > VERIFY_BATCH_MAX_BYTES) {
        break;
      }
      bytes += slabBytes;
      count++;
    }
    return Math.max(1, count);
  }

  private static void recordVerifiedSlabAndCheckMagic(
      LcpSlabPool.DecodedSlab slab,
      Set<Long> verifiedSlabIds,
      List<LcpFault> faults,
      int[] forbiddenMagicOut) {
    if (!verifiedSlabIds.add(slab.sourceBlockId())) {
      return;
    }
    if (LcpArchiveFormat.hasForbiddenCompressionMagic(slab.payload(), 0, slab.payload().length)) {
      forbiddenMagicOut[0]++;
      faults.add(
          new LcpFault(
              slab.layerId(),
              "",
              0,
              0,
              0,
              0,
              -1,
              0L,
              slab.sourceBlockId(),
              "Forbidden Zstd/LZ4 compression magic detected (PITR-01)"));
    }
  }

  /**
   * Executes 4-tier bit-rot recovery into a fresh {@code outputDir} without mutating any file in
   * the source archive ({@code PITR-04}, {@code PITR-08}).
   */
  public HealReport heal(Path outputDir) throws IOException {
    ensureOpen();
    Objects.requireNonNull(outputDir, "outputDir");
    if (outputDir.toAbsolutePath().normalize().equals(archiveRoot.toAbsolutePath().normalize())) {
      throw new IllegalArgumentException("heal outputDir must not equal source archiveRoot");
    }
    LcpSlabPool.ReverseScanReport scan = LcpSlabPool.reverseScanSegments(poolDir);
    List<LcpFault> unrecoverable = new ArrayList<>();
    int epochsRecovered = 0;
    int secDedRepairs = 0;
    int mirrorFailovers = 0;
    int slabsCopied = 0;

    Path outPoolDir = outputDir.resolve("pool");
    Path outMapsDir = outputDir.resolve("maps");
    Files.createDirectories(outPoolDir);
    Files.createDirectories(outMapsDir);

    try (LcpSlabPool outPool =
        new LcpSlabPool(outPoolDir, config.segmentMaxBytes(), config.flushBatchBytes())) {
      Set<Long> recoveredIds = new HashSet<>();
      List<LcpSlabPool.BlockLocation> locs = new ArrayList<>(scan.recoveredLocations().values());
      locs.sort(java.util.Comparator.comparingLong(LcpSlabPool.BlockLocation::sourceBlockId));
      for (LcpSlabPool.BlockLocation loc : locs) {
        if (loc.codecKind() == LcpArchiveFormat.CODEC_PARITY_XOR) {
          continue;
        }
        try {
          LcpSlabPool.DecodedSlab slab = pool.readSlab(loc.sourceBlockId());
          outPool.putSlabPreservingId(
              slab.sourceBlockId(),
              slab.layerId(),
              slab.codecKind(),
              slab.anchorBlockId(),
              slab.dictEpochId(),
              slab.contentHash64(),
              slab.payload());
          recoveredIds.add(slab.sourceBlockId());
          slabsCopied++;
        } catch (LcpCorruptionException ex) {
          unrecoverable.add(
              new LcpFault(
                  loc.layerId(), "", 0, 0, 0, 0, -1, 0L, loc.sourceBlockId(), ex.getMessage()));
        }
      }
      // Recover any single corrupt data slabs protected by XOR parity stripes into outPool.
      List<Long> parityCandidates = pool.allParityProtectedMemberIds();
      Collections.sort(parityCandidates);
      for (long refId : parityCandidates) {
        if (refId > 0L && !recoveredIds.contains(refId)) {
          try {
            LcpSlabPool.DecodedSlab healedSlab = pool.readSlab(refId);
            outPool.putSlabPreservingId(
                healedSlab.sourceBlockId(),
                healedSlab.layerId(),
                healedSlab.codecKind(),
                healedSlab.anchorBlockId(),
                healedSlab.dictEpochId(),
                healedSlab.contentHash64(),
                healedSlab.payload());
            recoveredIds.add(healedSlab.sourceBlockId());
            slabsCopied++;
          } catch (LcpCorruptionException ex) {
            unrecoverable.add(
                new LcpFault(
                    -1, "", 0, 0, 0, 0, -1, 0L, refId, "XOR parity heal failed: " + ex.getMessage()));
          }
        }
      }
      outPool.flush();

      EpochSnapshot lastHealthy = null;
      Set<Long> healedEpochIds = new HashSet<>();
      for (long epochId : LcpEpochMap.listEpochIds(mapsDir)) {
        try {
          EpochSnapshot snap = LcpEpochMap.readEpoch(mapsDir, epochId);
          secDedRepairs += snap.secDedRepairsOnLoad();
          if (snap.loadedFromMirror()) {
            mirrorFailovers++;
          }
          Map<CoordKey, MapEntry> remapped = new TreeMap<>();
          for (Map.Entry<CoordKey, MapEntry> e : snap.entries().entrySet()) {
            MapEntry me = e.getValue();
            if (me.isTombstone()) {
              remapped.put(e.getKey(), me);
              continue;
            }
            long anchorCheckId =
                e.getKey().layerId() == LcpArchiveFormat.LAYER_VOXEL
                    ? LcpMerkleOctantPool.chunkRootSlabBlockId(me.anchorBlockId())
                    : me.anchorBlockId();
            long newAnchor =
                me.anchorBlockId() > 0L
                    ? (recoveredIds.contains(anchorCheckId) ? me.anchorBlockId() : 0L)
                    : me.anchorBlockId();
            long newDelta =
                me.deltaBlockId() > 0L
                    ? (recoveredIds.contains(me.deltaBlockId()) ? me.deltaBlockId() : 0L)
                    : me.deltaBlockId();
            if (me.anchorBlockId() > 0L && newAnchor == 0L) {
              unrecoverable.add(
                  new LcpFault(
                      e.getKey().layerId(),
                      e.getKey().worldId(),
                      e.getKey().rx(),
                      e.getKey().rz(),
                      e.getKey().localIdx(),
                      0,
                      -1,
                      epochId,
                      me.anchorBlockId(),
                      "Quarantined missing/corrupt anchor slab during heal"));
              continue;
            }
            if (me.deltaBlockId() > 0L && newDelta == 0L) {
              // Tier 4 delta loss fallback: expose intact anchor + explicit loss notice (PITR-04).
              unrecoverable.add(
                  new LcpFault(
                      e.getKey().layerId(),
                      e.getKey().worldId(),
                      e.getKey().rx(),
                      e.getKey().rz(),
                      e.getKey().localIdx(),
                      0,
                      -1,
                      epochId,
                      me.deltaBlockId(),
                      "Corrupt star delta quarantined; fell back to intact anchorBlockId=" + newAnchor));
            }
            remapped.put(e.getKey(), new MapEntry(e.getKey(), newAnchor, newDelta));
          }
          SkipKind healedSkip = snap.skipKind();
          long healedBase = snap.baseEpochId();
          if (healedBase > 0L && !healedEpochIds.contains(healedBase)) {
            // Preserve forward-reference anchors only if the epoch file exists; otherwise keep metadata.
            if (!Files.exists(LcpEpochMap.epochPath(mapsDir, healedBase))) {
              healedSkip = SkipKind.FULL;
              healedBase = 0L;
            }
          }
          EpochSnapshot healed =
              new EpochSnapshot(
                  snap.epochId(),
                  snap.wallTimeMillis(),
                  snap.tier(),
                  snap.parentEpochId(),
                  computeEntriesWatermarkHash(remapped),
                  remapped,
                  0,
                  false,
                  snap.anchorTick(),
                  healedSkip,
                  healedBase);
          LcpEpochMap.writeEpoch(outMapsDir, healed);
          healedEpochIds.add(healed.epochId());
          lastHealthy = healed;
          epochsRecovered++;
        } catch (LcpCorruptionException ex) {
          unrecoverable.add(new LcpFault(-1, "", 0, 0, 0, 0, -1, epochId, 0L, ex.getMessage()));
        }
      }
      if (!sharedTokenDict.isEmpty()) {
        sharedTokenDict.saveAtomicIfDirty(outputDir.resolve("dict.lcpd"));
      }
      if (lastHealthy != null) {
        LcpEpochMap.writeHeadMeta(
            outputDir,
            new HeadMeta(lastHealthy.epochId(), epochsRecovered, lastHealthy.watermarksHash()));
      }
    }
    return new HealReport(
        epochsRecovered, slabsCopied, secDedRepairs, mirrorFailovers, Collections.unmodifiableList(unrecoverable));
  }

  private static boolean mapsEqual(Map<String, byte[]> a, Map<String, byte[]> b) {
    if (a.size() != b.size()) {
      return false;
    }
    for (Map.Entry<String, byte[]> e : a.entrySet()) {
      byte[] bv = b.get(e.getKey());
      if (bv == null || !Arrays.equals(e.getValue(), bv)) {
        return false;
      }
    }
    return true;
  }

  private static long computeEntriesWatermarkHash(Map<CoordKey, MapEntry> entries) {
    long h = 0x243F6A8885A308D3L;
    for (MapEntry e : entries.values()) {
      h = LcpArchiveFormat.mix64(h ^ LcpArchiveFormat.mix64(e.anchorBlockId()) ^ e.deltaBlockId());
    }
    return h;
  }

  public LcpSlabPool slabPool() {
    return pool;
  }

  public LcpMerkleOctantPool merklePool() {
    return merklePool;
  }

  public Path archiveRoot() {
    return archiveRoot;
  }

  public PitrConfig config() {
    return config;
  }

  private void ensureOpen() throws IOException {
    if (closed) {
      throw new IOException("LcpArchiveEngine is closed");
    }
  }

  private void ensureWritable() throws IOException {
    ensureOpen();
    if (readOnly) {
      throw new IllegalStateException("LcpArchiveEngine was opened read-only");
    }
  }

  @Override
  public void close() throws IOException {
    if (closed) {
      return;
    }
    closed = true;
    epochCache.clear();
    merklePool.clearReadCaches();
    IOException first = null;
    try {
      pool.close();
    } catch (IOException ex) {
      first = ex;
    } finally {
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
