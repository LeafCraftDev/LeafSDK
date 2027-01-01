package io.github.dailystruggle.anvil.pitr;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.CoordKey;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochHeader;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochSnapshot;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.MapEntry;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.SkipKind;
import io.github.dailystruggle.anvil.pitr.LcpSlabPool.BlockLocation;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/**
 * Tiered rolling retention compactor ({@code Hot -> Warm -> Cold}) and mark-and-sweep segment
 * reclaimer enforcing bounded disk cap ({@code maxArchiveGb}) and token-bucket write pacing
 * ({@code maxWriteMbps}) via atomic sibling segment swaps ({@code goldleaf-ADR-054},
 * {@code PITR-06}).
 *
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace S-004
 */
public final class LcpCompactor {

  /**
   * Optional callback used during Warm/Cold interval folding to materialize Hot-tier
   * {@code SUB-06} audit-elided chunks into self-contained Merkle slabs.
   */
  @FunctionalInterface
  public interface ElidedChunkResolver {
    /**
     * Reconstructs the voxel sections ({@code sectionCount x 4096} in Mojang YZX order) for an
     * audit-elided chunk entry at {@code snap}, or returns {@code null} if unrecoverable.
     */
    int[][] resolveElidedChunk(EpochSnapshot snap, CoordKey key) throws IOException;
  }

  /** Outcome telemetry returned after a retention and mark-and-sweep compaction pass. */
  public record CompactionReport(
      int epochsRetained,
      int epochsPruned,
      int epochsPromotedWarm,
      int epochsPromotedCold,
      int segmentsRewritten,
      int liveBlocksCopied,
      long bytesBefore,
      long bytesAfter) {}

  private final Path archiveRoot;
  private final Path mapsDir;
  private final LcpSlabPool pool;
  private final LcpMerkleOctantPool merklePool;
  private final PitrConfig config;
  private boolean needsDeadSweep = true;

  public LcpCompactor(
      Path archiveRoot,
      Path mapsDir,
      LcpSlabPool pool,
      LcpMerkleOctantPool merklePool,
      PitrConfig config) {
    this.archiveRoot = Objects.requireNonNull(archiveRoot, "archiveRoot");
    this.mapsDir = Objects.requireNonNull(mapsDir, "mapsDir");
    this.pool = Objects.requireNonNull(pool, "pool");
    this.merklePool = Objects.requireNonNull(merklePool, "merklePool");
    this.config = Objects.requireNonNull(config, "config");
  }

  /**
   * Executes a deterministic Hot -> Warm -> Cold retention rollover and mark-and-sweep segment
   * compaction relative to {@code nowWallTimeMillis} ({@code PITR-06}).
   *
   * <p>Any epoch IDs in {@code pinnedEpochIds} (e.g., boundary epochs referenced by state-linked
   * {@code goldleaf-ADR-055} audit slabs) are never pruned.</p>
   */
  public CompactionReport compact(long nowWallTimeMillis, Set<Long> pinnedEpochIds)
      throws IOException {
    return compact(nowWallTimeMillis, pinnedEpochIds, null);
  }

  /**
   * Executes a deterministic Hot -> Warm (1h star-reverse diff) -> Cold (24h Merkle anchor)
   * interval-folding compaction pass relative to {@code nowWallTimeMillis} ({@code PITR-06}).
   *
   * <p>Any epoch IDs in {@code pinnedEpochIds} (plus any {@code baseEpochId} transitively
   * referenced by a retained or pinned {@link SkipKind#WARM_1H_REVERSE_DIFF}) are never pruned
   * ({@code S-002}).</p>
   */
  public CompactionReport compact(
      long nowWallTimeMillis, Set<Long> pinnedEpochIds, ElidedChunkResolver elidedResolver)
      throws IOException {
    Set<Long> pinned = new HashSet<>(pinnedEpochIds != null ? pinnedEpochIds : Set.of());
    long bytesBefore = pool.totalPoolBytes();
    List<EpochHeader> headers = LcpEpochMap.readAllEpochHeaders(mapsDir);
    if (headers.isEmpty()) {
      return new CompactionReport(0, 0, 0, 0, 0, 0, bytesBefore, bytesBefore);
    }

    Map<Long, EpochHeader> headerById = new HashMap<>(headers.size() * 2);
    for (EpochHeader hdr : headers) {
      headerById.put(hdr.epochId(), hdr);
    }
    // Transitively protect base anchors of any explicitly pinned skip-point chains (S-002).
    boolean addedPin = true;
    while (addedPin) {
      addedPin = false;
      for (long pid : List.copyOf(pinned)) {
        EpochHeader ph = headerById.get(pid);
        if (ph != null && ph.baseEpochId() > 0L && pinned.add(ph.baseEpochId())) {
          addedPin = true;
        }
      }
    }

    long hotCutoff = nowWallTimeMillis - config.hotRetentionHours() * 3_600_000L;
    long warmCutoff = nowWallTimeMillis - config.warmRetentionDays() * 86_400_000L;
    long coldCutoff =
        config.coldRetentionDays() > 0
            ? nowWallTimeMillis - config.coldRetentionDays() * 86_400_000L
            : warmCutoff;
    long warmBucketMs = config.warmEpochIntervalMinutes() * 60_000L;
    long coldBucketMs = 86_400_000L;

    List<EpochHeader> retained = new ArrayList<>(headers.size());
    List<Long> prunedIds = new ArrayList<>();
    int promotedWarm = 0;
    int promotedCold = 0;
    boolean anyMutated = false;

    Map<Long, Long> keptWarmBuckets = new HashMap<>();
    Map<Long, Long> keptColdBuckets = new HashMap<>();
    long newestEpochId = headers.get(headers.size() - 1).epochId();

    for (EpochHeader hdr : headers) {
      long ts = hdr.wallTimeMillis();
      boolean isNewest = hdr.epochId() == newestEpochId;
      boolean isPinned = pinned.contains(hdr.epochId());

      if (isNewest || isPinned || ts >= hotCutoff) {
        retained.add(hdr);
        continue;
      }
      if (ts >= warmCutoff) {
        long bucket = Math.floorDiv(ts, warmBucketMs);
        if (!keptWarmBuckets.containsKey(bucket)) {
          EpochSnapshot snap = LcpEpochMap.readEpoch(mapsDir, hdr.epochId());
          Map<CoordKey, MapEntry> fullEntries =
              materializeAndFoldElidedOnDemand(snap, elidedResolver);
          if (fullEntries != null) {
            keptWarmBuckets.put(bucket, snap.epochId());
            boolean changedTier = snap.tier() != EpochTier.WARM;
            EpochSnapshot updated =
                new EpochSnapshot(
                    snap.epochId(),
                    snap.wallTimeMillis(),
                    EpochTier.WARM,
                    snap.parentEpochId(),
                    snap.watermarksHash(),
                    fullEntries,
                    0,
                    false,
                    snap.anchorTick(),
                    SkipKind.FULL,
                    0L);
            if (changedTier || hasElidedVoxelEntries(snap)) {
              LcpEpochMap.writeEpoch(mapsDir, updated);
              anyMutated = true;
              if (changedTier) {
                promotedWarm++;
              }
              EpochHeader updatedHdr = EpochHeader.fromSnapshot(updated);
              retained.add(updatedHdr);
              headerById.put(updatedHdr.epochId(), updatedHdr);
            } else {
              retained.add(hdr);
            }
            continue;
          }
        }
        prunedIds.add(hdr.epochId());
        continue;
      }
      if (config.coldRetentionDays() > 0 && ts >= coldCutoff) {
        long bucket = Math.floorDiv(ts, coldBucketMs);
        if (!keptColdBuckets.containsKey(bucket)) {
          EpochSnapshot snap = LcpEpochMap.readEpoch(mapsDir, hdr.epochId());
          Map<CoordKey, MapEntry> fullEntries =
              materializeAndFoldElidedOnDemand(snap, elidedResolver);
          if (fullEntries != null) {
            keptColdBuckets.put(bucket, snap.epochId());
            boolean changedTier =
                snap.tier() != EpochTier.COLD || snap.skipKind() != SkipKind.COLD_24H_ANCHOR;
            EpochSnapshot updated =
                new EpochSnapshot(
                    snap.epochId(),
                    snap.wallTimeMillis(),
                    EpochTier.COLD,
                    snap.parentEpochId(),
                    snap.watermarksHash(),
                    fullEntries,
                    0,
                    false,
                    snap.anchorTick(),
                    SkipKind.COLD_24H_ANCHOR,
                    0L);
            if (changedTier || hasElidedVoxelEntries(snap)) {
              LcpEpochMap.writeEpoch(mapsDir, updated);
              anyMutated = true;
              if (snap.tier() != EpochTier.COLD) {
                promotedCold++;
              }
            }
            EpochHeader updatedHdr = EpochHeader.fromSnapshot(updated);
            retained.add(updatedHdr);
            headerById.put(updatedHdr.epochId(), updatedHdr);
            continue;
          }
        }
        prunedIds.add(hdr.epochId());
        continue;
      }
      prunedIds.add(hdr.epochId());
    }

    // Pass 2: Fold retained 1h Warm skip points into compact star-reverse diffs against the
    // nearest newer retained self-contained anchor (24h Cold anchor or newest full epoch).
    // Only loads full epoch maps when at least one non-newest WARM epoch exists.
    boolean hasFoldableWarm = false;
    int newestRetainedIdx = -1;
    for (int i = 0; i < retained.size(); i++) {
      EpochHeader h = retained.get(i);
      if (h.epochId() == newestEpochId) {
        newestRetainedIdx = i;
      }
      if (h.tier() == EpochTier.WARM && h.epochId() != newestEpochId) {
        hasFoldableWarm = true;
      }
    }
    if (hasFoldableWarm) {
      List<EpochHeader> candidateAnchors = new ArrayList<>();
      for (EpochHeader h : retained) {
        if ((h.skipKind() != SkipKind.WARM_1H_REVERSE_DIFF
                && h.baseEpochId() == 0L
                && (h.skipKind() == SkipKind.COLD_24H_ANCHOR || h.epochId() == newestEpochId))
            || h.epochId() == newestEpochId) {
          candidateAnchors.add(h);
        }
      }
      if (!candidateAnchors.isEmpty()) {
        long cachedAnchorId = -1L;
        EpochSnapshot cachedAnchorFullSnap = null;
        boolean cachedAnchorElided = false;
        for (int i = 0; i < retained.size(); i++) {
          EpochHeader wHdr = retained.get(i);
          if (wHdr.tier() != EpochTier.WARM || wHdr.epochId() == newestEpochId) {
            continue;
          }
          EpochHeader anchorHdr = findNearestNewerAnchorHeader(wHdr, candidateAnchors);
          if (anchorHdr == null) {
            continue;
          }
          if (cachedAnchorId != anchorHdr.epochId()) {
            EpochSnapshot rawAnchor = LcpEpochMap.readEpoch(mapsDir, anchorHdr.epochId());
            Map<CoordKey, MapEntry> anchorMat = materializeEntriesOnDemand(rawAnchor);
            cachedAnchorElided =
                hasElidedVoxelEntries(rawAnchor) || hasElidedVoxelEntries(anchorMat);
            if (!cachedAnchorElided) {
              cachedAnchorFullSnap =
                  rawAnchor.baseEpochId() > 0L
                      ? new EpochSnapshot(
                          rawAnchor.epochId(),
                          rawAnchor.wallTimeMillis(),
                          rawAnchor.tier(),
                          rawAnchor.parentEpochId(),
                          rawAnchor.watermarksHash(),
                          anchorMat,
                          0,
                          false,
                          rawAnchor.anchorTick(),
                          SkipKind.FULL,
                          0L)
                      : rawAnchor;
            } else {
              cachedAnchorFullSnap = null;
            }
            cachedAnchorId = anchorHdr.epochId();
          }
          if (cachedAnchorElided || cachedAnchorFullSnap == null) {
            continue;
          }
          EpochSnapshot w = LcpEpochMap.readEpoch(mapsDir, wHdr.epochId());
          Map<CoordKey, MapEntry> warmFull = materializeEntriesOnDemand(w);
          Map<CoordKey, MapEntry> anchorFull = cachedAnchorFullSnap.entries();
          Map<CoordKey, MapEntry> reverseDiff = computeStarReverseDiff(warmFull, anchorFull);
          boolean strictlySmaller =
              w.baseEpochId() > 0L
                  ? reverseDiff.size() < w.entries().size()
                  : reverseDiff.size() < warmFull.size();
          if (strictlySmaller) {
            if (cachedAnchorFullSnap.epochId() == newestEpochId
                && newestRetainedIdx >= 0
                && retained.get(newestRetainedIdx).baseEpochId() > 0L) {
              LcpEpochMap.writeEpoch(mapsDir, cachedAnchorFullSnap);
              EpochHeader newestHdr = EpochHeader.fromSnapshot(cachedAnchorFullSnap);
              retained.set(newestRetainedIdx, newestHdr);
              headerById.put(newestHdr.epochId(), newestHdr);
              anyMutated = true;
            }
            EpochSnapshot folded =
                new EpochSnapshot(
                    w.epochId(),
                    w.wallTimeMillis(),
                    EpochTier.WARM,
                    w.parentEpochId(),
                    w.watermarksHash(),
                    reverseDiff,
                    0,
                    false,
                    w.anchorTick(),
                    SkipKind.WARM_1H_REVERSE_DIFF,
                    cachedAnchorFullSnap.epochId());
            LcpEpochMap.writeEpoch(mapsDir, folded);
            EpochHeader foldedHdr = EpochHeader.fromSnapshot(folded);
            retained.set(i, foldedHdr);
            headerById.put(foldedHdr.epochId(), foldedHdr);
            pinned.add(cachedAnchorFullSnap.epochId());
            anyMutated = true;
          }
        }
      }
    }

    // Materialize any non-pinned retained dyadic delta whose baseEpochId is being pruned so
    // expired epochs and dead slabs are reclaimed cleanly without dangling skip references.
    Set<Long> retainedIds = new HashSet<>(retained.size() * 2);
    for (EpochHeader hdr : retained) {
      retainedIds.add(hdr.epochId());
    }
    for (int i = 0; i < retained.size(); i++) {
      EpochHeader hdr = retained.get(i);
      if (hdr.baseEpochId() > 0L
          && !retainedIds.contains(hdr.baseEpochId())
          && !pinned.contains(hdr.epochId())) {
        EpochSnapshot snap = LcpEpochMap.readEpoch(mapsDir, hdr.epochId());
        Map<CoordKey, MapEntry> full = materializeEntriesOnDemand(snap);
        EpochSnapshot materialized =
            new EpochSnapshot(
                snap.epochId(),
                snap.wallTimeMillis(),
                snap.tier(),
                snap.parentEpochId(),
                snap.watermarksHash(),
                full,
                0,
                false,
                snap.anchorTick(),
                SkipKind.FULL,
                0L);
        LcpEpochMap.writeEpoch(mapsDir, materialized);
        EpochHeader matHdr = EpochHeader.fromSnapshot(materialized);
        retained.set(i, matHdr);
        headerById.put(matHdr.epochId(), matHdr);
        anyMutated = true;
      }
    }

    // Transitively protect every baseEpochId still referenced by any retained epoch (S-002).
    boolean addedRetainedBase = true;
    while (addedRetainedBase) {
      addedRetainedBase = false;
      for (EpochHeader hdr : retained) {
        if (hdr.baseEpochId() > 0L && pinned.add(hdr.baseEpochId())) {
          addedRetainedBase = true;
        }
      }
      for (long pid : List.copyOf(pinned)) {
        EpochHeader ph = headerById.get(pid);
        if (ph != null && ph.baseEpochId() > 0L && pinned.add(ph.baseEpochId())) {
          addedRetainedBase = true;
        }
      }
    }
    prunedIds.removeIf(pinned::contains);

    // Delete pruned epoch map files only after promoted epochs are durably written.
    for (long id : prunedIds) {
      Files.deleteIfExists(LcpEpochMap.epochPath(mapsDir, id));
    }

    // Enforce maxArchiveBytes cap by pruning oldest non-pinned epochs while keeping newest intact.
    if (pool.totalPoolBytes() > config.maxArchiveBytes() && retained.size() > 1) {
      List<EpochHeader> trimmed = new ArrayList<>();
      int dropIdx = 0;
      while (dropIdx < retained.size() - 1) {
        EpochHeader candidate = retained.get(dropIdx);
        if (!pinned.contains(candidate.epochId())) {
          Files.deleteIfExists(LcpEpochMap.epochPath(mapsDir, candidate.epochId()));
          prunedIds.add(candidate.epochId());
          dropIdx++;
          break;
        }
        trimmed.add(candidate);
        dropIdx++;
      }
      for (int i = dropIdx; i < retained.size(); i++) {
        trimmed.add(retained.get(i));
      }
      retained = trimmed;
    }

    if (!prunedIds.isEmpty() || anyMutated) {
      this.needsDeadSweep = true;
    }

    int rewrittenSegmentCount = 0;
    int liveCopied = 0;
    if (this.needsDeadSweep) {
      // Stream mark-and-sweep one EpochSnapshot at a time so heap stays O(1) regardless of epoch count.
      Set<Long> liveIds = collectLiveBlockIdsStreaming(retained);

      // Determine dead ratio per segment and rewrite segments exceeding compactDeadRatio.
      Map<Integer, Long> totalBySeg = new HashMap<>();
      Map<Integer, Long> deadBySeg = new HashMap<>();
      for (BlockLocation loc : pool.allLocations().values()) {
        totalBySeg.merge(loc.segmentId(), (long) loc.alignedLength(), Long::sum);
        if (!liveIds.contains(loc.sourceBlockId())) {
          deadBySeg.merge(loc.segmentId(), (long) loc.alignedLength(), Long::sum);
        }
      }

      Set<Integer> segmentsToRewrite = new HashSet<>();
      for (Map.Entry<Integer, Long> e : totalBySeg.entrySet()) {
        int segId = e.getKey();
        long total = e.getValue();
        long dead = deadBySeg.getOrDefault(segId, 0L);
        if (total > 0L && ((double) dead / (double) total) >= config.compactDeadRatio()) {
          segmentsToRewrite.add(segId);
        }
      }

      rewrittenSegmentCount = segmentsToRewrite.size();
      if (!segmentsToRewrite.isEmpty()) {
        long maxBytesPerSec = (long) config.maxWriteMbps() * 1024L * 1024L;
        liveCopied = pool.rewriteLiveBlocksToFreshSegment(segmentsToRewrite, liveIds, maxBytesPerSec);
      } else {
        this.needsDeadSweep = false;
      }
    }

    // Persist updated head pointer atomically after compaction completes.
    EpochHeader latest = retained.get(retained.size() - 1);
    LcpEpochMap.writeHeadMeta(
        archiveRoot,
        new LcpEpochMap.HeadMeta(latest.epochId(), retained.size(), latest.watermarksHash()));

    long bytesAfter = pool.totalPoolBytes();
    return new CompactionReport(
        retained.size(),
        prunedIds.size(),
        promotedWarm,
        promotedCold,
        rewrittenSegmentCount,
        liveCopied,
        bytesBefore,
        bytesAfter);
  }

  private Set<Long> collectLiveBlockIdsStreaming(List<EpochHeader> retained) throws IOException {
    Set<Long> liveIds = new HashSet<>();
    Set<Long> visitedChunkRootRefs = new HashSet<>();
    Set<Long> visitedSections = new HashSet<>();
    for (EpochHeader hdr : retained) {
      EpochSnapshot snap = LcpEpochMap.readEpoch(mapsDir, hdr.epochId());
      collectLiveBlockIdsForSnapshot(snap, liveIds, visitedChunkRootRefs, visitedSections);
    }
    return liveIds;
  }

  /** Computes the complete set of live {@code sourceBlockId}s reachable from {@code retained}. */
  public Set<Long> collectLiveBlockIds(List<EpochSnapshot> retained) throws IOException {
    Set<Long> liveIds = new HashSet<>();
    Set<Long> visitedChunkRootRefs = new HashSet<>();
    Set<Long> visitedSections = new HashSet<>();
    for (EpochSnapshot snap : retained) {
      collectLiveBlockIdsForSnapshot(snap, liveIds, visitedChunkRootRefs, visitedSections);
    }
    return liveIds;
  }

  private void collectLiveBlockIdsForSnapshot(
      EpochSnapshot snap,
      Set<Long> liveIds,
      Set<Long> visitedChunkRootRefs,
      Set<Long> visitedSections)
      throws IOException {
    for (Map.Entry<CoordKey, MapEntry> e : snap.entries().entrySet()) {
      CoordKey key = e.getKey();
      MapEntry entry = e.getValue();
      if (key.layerId() == LcpArchiveFormat.LAYER_VOXEL) {
        if (entry.anchorBlockId() > 0L) {
          merklePool.collectReachableBlockIds(
              entry.anchorBlockId(), liveIds, visitedChunkRootRefs, visitedSections);
        }
        if (entry.deltaBlockId() > 0L) {
          liveIds.add(entry.deltaBlockId());
        }
      } else {
        if (entry.anchorBlockId() > 0L) {
          liveIds.add(entry.anchorBlockId());
        }
        long curDelta = entry.deltaBlockId();
        int hops = 0;
        while (curDelta > 0L && hops++ <= 32 && liveIds.add(curDelta)) {
          LcpSlabPool.BlockLocation loc = pool.locationOf(curDelta);
          if (loc == null || loc.codecKind() != LcpArchiveFormat.CODEC_DICT_NBT_DIFF) {
            break;
          }
          curDelta = loc.anchorBlockId();
        }
      }
    }
  }

  private Map<CoordKey, MapEntry> materializeEntriesOnDemand(EpochSnapshot snap)
      throws IOException {
    if (snap.skipKind() != SkipKind.WARM_1H_REVERSE_DIFF || snap.baseEpochId() <= 0L) {
      return snap.entries();
    }
    List<EpochSnapshot> chain = new ArrayList<>(6);
    Set<Long> visited = new HashSet<>(8);
    EpochSnapshot cur = snap;
    while (cur != null && visited.add(cur.epochId()) && chain.size() <= 32) {
      chain.add(cur);
      if (cur.skipKind() != SkipKind.WARM_1H_REVERSE_DIFF || cur.baseEpochId() <= 0L) {
        break;
      }
      long nextBase = cur.baseEpochId();
      cur =
          Files.exists(LcpEpochMap.epochPath(mapsDir, nextBase))
              ? LcpEpochMap.readEpoch(mapsDir, nextBase)
              : null;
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

  private Map<CoordKey, MapEntry> materializeAndFoldElidedOnDemand(
      EpochSnapshot snap, ElidedChunkResolver elidedResolver) throws IOException {
    Map<CoordKey, MapEntry> full = materializeEntriesOnDemand(snap);
    if (!hasElidedVoxelEntries(full)) {
      return full;
    }
    if (elidedResolver == null) {
      // Never promote an audit-elided Hot epoch without a resolver (SUB-06, S-004).
      return null;
    }
    Map<CoordKey, MapEntry> materialized = new TreeMap<>(full);
    for (Map.Entry<CoordKey, MapEntry> e : full.entrySet()) {
      MapEntry entry = e.getValue();
      if (!LcpArchiveEngine.isVoxelEntryElidedToAudit(entry)) {
        continue;
      }
      int[][] sections = elidedResolver.resolveElidedChunk(snap, e.getKey());
      if (sections == null) {
        return null;
      }
      long[] prevSecRefs =
          entry.anchorBlockId() > 0L ? merklePool.decodeChunkRoot(entry.anchorBlockId()) : null;
      long[] newSecRefs = new long[sections.length];
      for (int s = 0; s < sections.length; s++) {
        long prevRef = (prevSecRefs != null && s < prevSecRefs.length) ? prevSecRefs[s] : 0L;
        long starAnchor = (prevRef > 0L && pool.locationOf(prevRef) != null) ? prevRef : 0L;
        newSecRefs[s] = merklePool.putSection(sections[s], starAnchor);
      }
      long newRootId = merklePool.putChunkRoot(newSecRefs);
      materialized.put(e.getKey(), new MapEntry(e.getKey(), newRootId, 0L));
    }
    pool.flush();
    return materialized;
  }

  private static EpochHeader findNearestNewerAnchorHeader(
      EpochHeader warm, List<EpochHeader> anchors) {
    EpochHeader best = null;
    for (EpochHeader candidate : anchors) {
      if (candidate.epochId() > warm.epochId()) {
        if (best == null || candidate.epochId() < best.epochId()) {
          best = candidate;
        }
      }
    }
    return best;
  }

  private static Map<CoordKey, MapEntry> computeStarReverseDiff(
      Map<CoordKey, MapEntry> warmFull, Map<CoordKey, MapEntry> anchorFull) {
    Map<CoordKey, MapEntry> diff = new TreeMap<>();
    for (Map.Entry<CoordKey, MapEntry> e : warmFull.entrySet()) {
      MapEntry anchorEntry = anchorFull.get(e.getKey());
      if (!e.getValue().equals(anchorEntry)) {
        diff.put(e.getKey(), e.getValue());
      }
    }
    for (CoordKey anchorKey : anchorFull.keySet()) {
      if (!warmFull.containsKey(anchorKey)) {
        diff.put(anchorKey, new MapEntry(anchorKey, 0L, 0L));
      }
    }
    return diff;
  }

  /**
   * Returns {@code true} if {@code snap} contains any Layer 0 voxel entry elided to strict
   * {@code .lcau} ({@code SUB-06}), preventing promotion into self-contained Warm/Cold tiers.
   */
  public static boolean hasElidedVoxelEntries(EpochSnapshot snap) {
    return hasElidedVoxelEntries(snap.entries());
  }

  static boolean hasElidedVoxelEntries(Map<CoordKey, MapEntry> entries) {
    for (MapEntry entry : entries.values()) {
      if (LcpArchiveEngine.isVoxelEntryElidedToAudit(entry)) {
        return true;
      }
    }
    return false;
  }
}
