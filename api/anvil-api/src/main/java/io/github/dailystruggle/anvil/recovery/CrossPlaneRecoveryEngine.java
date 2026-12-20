package io.github.dailystruggle.anvil.recovery;

import io.github.dailystruggle.anvil.audit.LcauArchiveEngine;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauZoneMap.ZoneEntry;
import io.github.dailystruggle.anvil.pitr.LcpArchiveEngine;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochSnapshot;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.MapEntry;
import io.github.dailystruggle.anvil.pitr.LcpMerkleDiffEngine.BoxDiffResult;
import io.github.dailystruggle.anvil.pitr.LcpMerkleDiffEngine.VoxelDiff;
import io.github.dailystruggle.anvil.pitr.LcpMerkleOctantPool;
import io.github.dailystruggle.anvil.substrate.LeafBlobPool;
import io.github.dailystruggle.anvil.substrate.LeafSubstrateFormat;
import io.github.dailystruggle.anvil.substrate.LeafVoxelGeometry;
import io.github.dailystruggle.anvil.substrate.RecoveryProvenance;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Tier 5 Combinatorial Cross-Plane Fault Recovery Engine ({@code SUBSTRATE-ICD-1.0} section 6,
 * {@code anvil-api-ADR-009}, {@code goldleaf-ADR-058}).
 *
 * <p>Executes algebraic reconstruction across live {@code .lca} sections, {@code .lcp}
 * {@code 4x4x4} Merkle octants, {@code .lcau} chunk-epochs, and {@link LeafBlobPool} records using
 * strict state-continuity verification and intact Merkle / 128-bit {@code SHA-256} hashes, stamping
 * every result with an explicit {@link RecoveryProvenance} ({@code S-004}).</p>
 *
 * <p>Depends strictly downward on {@code anvil.pitr}, {@code anvil.audit}, and
 * {@code anvil.substrate} with zero reverse package edges ({@code ADR-115}).</p>
 *
 * @governedBy anvil-api-ADR-009
 * @governedBy goldleaf-ADR-058
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace REQ-GL-STOR-011
 * @trace S-004
 */
public final class CrossPlaneRecoveryEngine {

  /** Canonical synthetic actor name assigned to {@code SYNTHETIC_NET_DIFF} audit reconstructions. */
  public static final String RECOVERED_NET_DIFF_ACTOR_NAME = "#recovered_net_diff";

  /** Reserved actor ID assigned to {@code SYNTHETIC_NET_DIFF} records. */
  public static final int RECOVERED_NET_DIFF_ACTOR_ID = 0;

  /** Outcome of Tier 5 {@code .lca} chunk-section reconstruction. */
  public record SectionRecoveryResult(
      RecoveryProvenance provenance,
      int[] sectionVoxelsYzx,
      long anchorEpochId,
      int replayedEvents,
      int continuityMismatches,
      List<String> diagnostics) {
    public SectionRecoveryResult {
      Objects.requireNonNull(provenance, "provenance");
      diagnostics = List.copyOf(diagnostics);
    }
  }

  /** Outcome of Tier 5 {@code .lcp} {@code 4x4x4} octant reconstruction. */
  public record OctantRecoveryResult(
      RecoveryProvenance provenance,
      int[] mortonOctant64,
      long sourceEpochId,
      String direction,
      int replayedEvents,
      List<String> diagnostics) {
    public OctantRecoveryResult {
      Objects.requireNonNull(provenance, "provenance");
      diagnostics = List.copyOf(diagnostics);
    }
  }

  /** Outcome of Tier 5 {@code .lcau} chunk-epoch net-diff reconstruction. */
  public record AuditEpochRecoveryResult(
      RecoveryProvenance provenance,
      List<AuditEvent> syntheticEvents,
      long startEpochId,
      long endEpochId,
      List<String> diagnostics) {
    public AuditEpochRecoveryResult {
      Objects.requireNonNull(provenance, "provenance");
      syntheticEvents = List.copyOf(syntheticEvents);
      diagnostics = List.copyOf(diagnostics);
    }
  }

  /** Outcome of Tier 5 {@link LeafBlobPool} 128-bit hash-verified rehydration. */
  public record BlobRecoveryResult(
      RecoveryProvenance provenance,
      LeafSubstrateFormat.Hash128 hash128,
      byte[] payload,
      List<String> diagnostics) {
    public BlobRecoveryResult {
      Objects.requireNonNull(provenance, "provenance");
      Objects.requireNonNull(hash128, "hash128");
      diagnostics = List.copyOf(diagnostics);
    }
  }

  /**
   * Outcome of {@code SUB-06} cross-plane co-compressed single-tick ({@code 50 ms}) PITR checkout
   * combining {@code .lcp} anchors, copy-on-first-edit live {@code .lca} fallback, and strict
   * {@code .lcau} forward replay.
   */
  public record SingleTickCheckoutResult(
      RecoveryProvenance provenance,
      int[][] chunkSectionsYzx,
      long anchorEpochId,
      long targetTick,
      boolean resolvedFromLiveBase,
      int replayedEvents,
      int continuityMismatches,
      List<String> diagnostics) {
    public SingleTickCheckoutResult {
      Objects.requireNonNull(provenance, "provenance");
      diagnostics = List.copyOf(diagnostics);
    }
  }

  private record EventKey(
      long tick,
      int x,
      int y,
      int z,
      int actorId,
      int action,
      int oldState,
      int newState,
      long causeId) {}

  private record IndexedEvent(int order, AuditEvent event) {}

  /**
   * Reconstructs a multi-bit-corrupted live {@code .lca} {@code 16x16x16} section via
   * {@code S(T_now) = S(T_k) + Forward(LCAU(T_k..T_now])} using {@code DEFAULT_MIN_SECTION_Y = -4}.
   */
  public SectionRecoveryResult recoverCorruptLcaSection(
      String worldId,
      int chunkX,
      int chunkZ,
      int sectionY,
      LcpArchiveEngine pitr,
      LcauArchiveEngine audit,
      List<AuditEvent> extraStagedEvents,
      boolean strictAuditMode) throws IOException {
    return recoverCorruptLcaSection(
        worldId,
        chunkX,
        chunkZ,
        sectionY,
        LcpArchiveEngine.DEFAULT_MIN_SECTION_Y,
        Long.MIN_VALUE,
        pitr,
        audit,
        extraStagedEvents,
        strictAuditMode);
  }

  /**
   * Reconstructs a multi-bit-corrupted live {@code .lca} {@code 16x16x16} section with explicit
   * vertical origin and anchor minimum tick filter ({@code SUBSTRATE-ICD-1.0} section 6).
   */
  public SectionRecoveryResult recoverCorruptLcaSection(
      String worldId,
      int chunkX,
      int chunkZ,
      int sectionY,
      int minSectionY,
      long anchorMinTickExclusive,
      LcpArchiveEngine pitr,
      LcauArchiveEngine audit,
      List<AuditEvent> extraStagedEvents,
      boolean strictAuditMode) throws IOException {
    Objects.requireNonNull(worldId, "worldId");
    List<String> diagnostics = new ArrayList<>();
    if (pitr == null) {
      diagnostics.add("PITR archive unavailable for section recovery");
      return new SectionRecoveryResult(
          RecoveryProvenance.UNRECOVERABLE, null, 0L, 0, 0, diagnostics);
    }

    int secIdx = sectionY - minSectionY;
    if (secIdx < 0) {
      diagnostics.add("sectionY=" + sectionY + " below minSectionY=" + minSectionY);
      return new SectionRecoveryResult(
          RecoveryProvenance.UNRECOVERABLE, null, 0L, 0, 0, diagnostics);
    }

    List<Long> epochIds = new ArrayList<>(pitr.listEpochIds());
    epochIds.sort(Comparator.reverseOrder());
    long anchorEpochId = 0L;
    int[] anchorVoxels = null;
    for (long epochId : epochIds) {
      try {
        EpochSnapshot snap = pitr.loadEpoch(epochId);
        long rootId = pitr.resolveChunkRootId(snap, worldId, chunkX, chunkZ);
        if (rootId <= 0L) {
          continue;
        }
        long[] secRefs = pitr.merklePool().decodeChunkRoot(rootId);
        if (secIdx >= secRefs.length) {
          continue;
        }
        anchorVoxels = pitr.merklePool().decodeSection(secRefs[secIdx]);
        anchorEpochId = epochId;
        diagnostics.add("Selected intact LCP anchor epochId=" + epochId);
        break;
      } catch (IOException ex) {
        diagnostics.add("Skipped corrupt LCP epochId=" + epochId + ": " + ex.getMessage());
      }
    }

    if (anchorVoxels == null) {
      diagnostics.add(
          "No intact LCP anchor covers ("
              + worldId
              + ", cx="
              + chunkX
              + ", cz="
              + chunkZ
              + ", secY="
              + sectionY
              + ")");
      return new SectionRecoveryResult(
          RecoveryProvenance.UNRECOVERABLE, null, 0L, 0, 0, diagnostics);
    }

    boolean hasExtra = extraStagedEvents != null && !extraStagedEvents.isEmpty();
    if (audit == null && !hasExtra) {
      diagnostics.add("Audit archive unavailable; returning bounded stale LCP anchor");
      return new SectionRecoveryResult(
          RecoveryProvenance.BOUNDED_STALE_ANCHOR,
          Arrays.copyOf(anchorVoxels, anchorVoxels.length),
          anchorEpochId,
          0,
          0,
          diagnostics);
    }

    int minX = chunkX << 4;
    int maxX = minX + 15;
    int minY = sectionY << 4;
    int maxY = minY + 15;
    int minZ = chunkZ << 4;
    int maxZ = minZ + 15;
    int rx = Math.floorDiv(chunkX, 32);
    int rz = Math.floorDiv(chunkZ, 32);
    int localIdx = ((chunkZ & 31) << 5) | (chunkX & 31);

    List<IndexedEvent> collected = new ArrayList<>();
    Set<EventKey> seen = new HashSet<>();
    int seq = 0;
    boolean auditGapDetected = false;

    if (audit != null) {
      if (audit.config().captureMode() != LcauArchiveFormat.CaptureMode.STRICT) {
        strictAuditMode = false;
        diagnostics.add("Audit archive captureMode is not STRICT (" + audit.config().captureMode() + ")");
      }
      List<ZoneEntry> entries = audit.zoneEntries();
      for (ZoneEntry ze : entries) {
        if (!worldId.equals(ze.worldId()) || ze.rx() != rx || ze.rz() != rz) {
          continue;
        }
        if (ze.pitrEndEpochId() > 0L && ze.pitrEndEpochId() <= anchorEpochId) {
          continue;
        }
        if (ze.maxTick() <= anchorMinTickExclusive) {
          continue;
        }
        if (!ze.hasChunk(localIdx)) {
          continue;
        }
        try {
          List<AuditEvent> segEvents = audit.decodeChunkEventsInSegment(ze, localIdx, minY, maxY);
          for (AuditEvent e : segEvents) {
            if (e.tick() <= anchorMinTickExclusive) {
              continue;
            }
            if (isSectionBlockMutation(e, worldId, minX, maxX, minY, maxY, minZ, maxZ)) {
              EventKey key = toEventKey(e);
              if (seen.add(key)) {
                collected.add(new IndexedEvent(seq++, e));
              }
            }
          }
        } catch (IOException ex) {
          auditGapDetected = true;
          diagnostics.add(
              "Audit continuity gap in segmentId="
                  + ze.segmentId()
                  + " epochId="
                  + ze.epochId()
                  + ": "
                  + ex.getMessage());
        }
      }
    }

    if (hasExtra) {
      for (AuditEvent e : extraStagedEvents) {
        if (e == null || e.tick() <= anchorMinTickExclusive) {
          continue;
        }
        if (isSectionBlockMutation(e, worldId, minX, maxX, minY, maxY, minZ, maxZ)) {
          EventKey key = toEventKey(e);
          if (seen.add(key)) {
            collected.add(new IndexedEvent(seq++, e));
          }
        }
      }
    }

    collected.sort(
        Comparator.comparingLong((IndexedEvent ie) -> ie.event().tick())
            .thenComparingInt(IndexedEvent::order));

    int[] replayed = Arrays.copyOf(anchorVoxels, LeafVoxelGeometry.SECTION_VOXELS);
    int replayedCount = 0;
    int mismatches = 0;
    for (IndexedEvent ie : collected) {
      AuditEvent e = ie.event();
      int yzx = LeafVoxelGeometry.yzx(e.x() & 15, e.y() & 15, e.z() & 15);
      if (replayed[yzx] != e.oldState()) {
        mismatches++;
        diagnostics.add(
            "Continuity mismatch at ("
                + e.x()
                + ","
                + e.y()
                + ","
                + e.z()
                + ") tick="
                + e.tick()
                + ": expected oldState="
                + e.oldState()
                + ", actual="
                + replayed[yzx]);
      }
      replayed[yzx] = e.newState();
      replayedCount++;
    }

    if (!strictAuditMode || auditGapDetected || mismatches > 0) {
      if (!strictAuditMode) {
        diagnostics.add("Downgraded to BOUNDED_STALE_ANCHOR: strict audit mode disabled");
      }
      return new SectionRecoveryResult(
          RecoveryProvenance.BOUNDED_STALE_ANCHOR,
          Arrays.copyOf(anchorVoxels, anchorVoxels.length),
          anchorEpochId,
          replayedCount,
          mismatches,
          diagnostics);
    }

    return new SectionRecoveryResult(
        RecoveryProvenance.EXACT_REPLAY,
        replayed,
        anchorEpochId,
        replayedCount,
        0,
        diagnostics);
  }

  /**
   * Reconstructs a corrupted {@code .lcp} {@code 4x4x4} Morton octant at {@code targetEpochId}
   * forward from {@code T_{k-1} + Forward(LCAU)} or backward from {@code T_{k+1}} / live
   * {@code .lca} via {@code Inverse(LCAU)}, verifying against the intact {@code sectionMerkleHash}
   * ({@code SUBSTRATE-ICD-1.0} section 6, {@code S-004}).
   */
  public OctantRecoveryResult recoverCorruptLcpOctant(
      String worldId,
      int chunkX,
      int chunkZ,
      int sectionY,
      int mortonOctIdx,
      long targetEpochId,
      LcpArchiveEngine pitr,
      LcauArchiveEngine audit,
      int[] optionalLiveSectionVoxels) throws IOException {
    return recoverCorruptLcpOctant(
        worldId,
        chunkX,
        chunkZ,
        sectionY,
        LcpArchiveEngine.DEFAULT_MIN_SECTION_Y,
        mortonOctIdx,
        targetEpochId,
        pitr,
        audit,
        optionalLiveSectionVoxels,
        null);
  }

  /**
   * Reconstructs a corrupted {@code .lcp} {@code 4x4x4} Morton octant with explicit
   * {@code minSectionY} and optional expected 128-bit content hash verification.
   */
  public OctantRecoveryResult recoverCorruptLcpOctant(
      String worldId,
      int chunkX,
      int chunkZ,
      int sectionY,
      int minSectionY,
      int mortonOctIdx,
      long targetEpochId,
      LcpArchiveEngine pitr,
      LcauArchiveEngine audit,
      int[] optionalLiveSectionVoxels,
      LeafSubstrateFormat.Hash128 expectedOctantHash128) throws IOException {
    Objects.requireNonNull(worldId, "worldId");
    List<String> diagnostics = new ArrayList<>();
    if (pitr == null
        || mortonOctIdx < 0
        || mortonOctIdx >= LeafVoxelGeometry.OCTANT_COUNT) {
      diagnostics.add("Invalid PITR archive or mortonOctIdx=" + mortonOctIdx);
      return new OctantRecoveryResult(
          RecoveryProvenance.UNRECOVERABLE, null, 0L, "NONE", 0, diagnostics);
    }

    int secIdx = sectionY - minSectionY;
    long targetSecRef;
    try {
      EpochSnapshot targetSnap = pitr.loadEpoch(targetEpochId);
      long targetRootId = pitr.resolveChunkRootId(targetSnap, worldId, chunkX, chunkZ);
      if (targetRootId <= 0L) {
        diagnostics.add("Target epoch " + targetEpochId + " has no chunk root");
        return new OctantRecoveryResult(
            RecoveryProvenance.UNRECOVERABLE, null, 0L, "NONE", 0, diagnostics);
      }
      long[] targetSecRefs = pitr.merklePool().decodeChunkRoot(targetRootId);
      if (secIdx < 0 || secIdx >= targetSecRefs.length) {
        diagnostics.add("Target section index out of range: " + secIdx);
        return new OctantRecoveryResult(
            RecoveryProvenance.UNRECOVERABLE, null, 0L, "NONE", 0, diagnostics);
      }
      targetSecRef = targetSecRefs[secIdx];
    } catch (IOException ex) {
      diagnostics.add("Unable to read target epoch metadata: " + ex.getMessage());
      return new OctantRecoveryResult(
          RecoveryProvenance.UNRECOVERABLE, null, 0L, "NONE", 0, diagnostics);
    }

    int baseX = (chunkX << 4) | ((mortonOctIdx & 3) << 2);
    int baseY = (sectionY << 4) | (((mortonOctIdx >>> 4) & 3) << 2);
    int baseZ = (chunkZ << 4) | (((mortonOctIdx >>> 2) & 3) << 2);
    int rx = Math.floorDiv(chunkX, 32);
    int rz = Math.floorDiv(chunkZ, 32);
    int localIdx = ((chunkZ & 31) << 5) | (chunkX & 31);

    List<Long> allEpochs = pitr.listEpochIds();

    // Path A: Forward replay from nearest intact earlier epoch T_prev < targetEpochId.
    for (int i = allEpochs.size() - 1; i >= 0; i--) {
      long prevEpochId = allEpochs.get(i);
      if (prevEpochId >= targetEpochId) {
        continue;
      }
      int[] prevOctant =
          tryDecodeIntactOctant(pitr, worldId, chunkX, chunkZ, secIdx, mortonOctIdx, prevEpochId);
      if (prevOctant == null) {
        continue;
      }
      List<AuditEvent> spanEvents =
          collectOctantAuditEvents(
              audit,
              worldId,
              rx,
              rz,
              localIdx,
              baseX,
              baseY,
              baseZ,
              prevEpochId,
              targetEpochId,
              diagnostics);
      int[] candidate = Arrays.copyOf(prevOctant, LeafVoxelGeometry.OCTANT_VOXELS);
      boolean continuous = true;
      int applied = 0;
      for (AuditEvent e : spanEvents) {
        int m = LeafVoxelGeometry.morton3D(e.x() & 3, e.y() & 3, e.z() & 3);
        if (candidate[m] != e.oldState()) {
          continuous = false;
          break;
        }
        candidate[m] = e.newState();
        applied++;
      }
      if (continuous
          && verifyOctantCandidate(
              pitr.merklePool(), targetSecRef, mortonOctIdx, candidate, expectedOctantHash128)) {
        diagnostics.add(
            "Verified octant forward from epochId="
                + prevEpochId
                + " -> "
                + targetEpochId
                + " ("
                + applied
                + " events)");
        return new OctantRecoveryResult(
            RecoveryProvenance.EXACT_HASH_VERIFIED,
            candidate,
            prevEpochId,
            "FORWARD",
            applied,
            diagnostics);
      }
      diagnostics.add("Forward candidate from epochId=" + prevEpochId + " failed hash/continuity check");
    }

    // Path B1: Inverse replay from nearest intact later LCP epoch T_next > targetEpochId.
    for (long nextEpochId : allEpochs) {
      if (nextEpochId <= targetEpochId) {
        continue;
      }
      int[] nextOctant =
          tryDecodeIntactOctant(pitr, worldId, chunkX, chunkZ, secIdx, mortonOctIdx, nextEpochId);
      if (nextOctant == null) {
        continue;
      }
      List<AuditEvent> spanEvents =
          collectOctantAuditEvents(
              audit,
              worldId,
              rx,
              rz,
              localIdx,
              baseX,
              baseY,
              baseZ,
              targetEpochId,
              nextEpochId,
              diagnostics);
      int[] candidate = Arrays.copyOf(nextOctant, LeafVoxelGeometry.OCTANT_VOXELS);
      boolean continuous = true;
      int applied = 0;
      for (int k = spanEvents.size() - 1; k >= 0; k--) {
        AuditEvent e = spanEvents.get(k);
        int m = LeafVoxelGeometry.morton3D(e.x() & 3, e.y() & 3, e.z() & 3);
        if (candidate[m] != e.newState()) {
          continuous = false;
          break;
        }
        candidate[m] = e.oldState();
        applied++;
      }
      if (continuous
          && verifyOctantCandidate(
              pitr.merklePool(), targetSecRef, mortonOctIdx, candidate, expectedOctantHash128)) {
        diagnostics.add(
            "Verified octant backward from epochId="
                + nextEpochId
                + " -> "
                + targetEpochId
                + " ("
                + applied
                + " events)");
        return new OctantRecoveryResult(
            RecoveryProvenance.EXACT_HASH_VERIFIED,
            candidate,
            nextEpochId,
            "INVERSE_LCP",
            applied,
            diagnostics);
      }
      diagnostics.add("Inverse LCP candidate from epochId=" + nextEpochId + " failed hash/continuity check");
    }

    // Path B2: Inverse replay from intact live .lca section voxels at T_now.
    if (optionalLiveSectionVoxels != null
        && optionalLiveSectionVoxels.length == LeafVoxelGeometry.SECTION_VOXELS) {
      int[] liveOctant =
          LeafVoxelGeometry.extractMortonOctantFromYzx(optionalLiveSectionVoxels, mortonOctIdx);
      List<AuditEvent> spanEvents =
          collectOctantAuditEvents(
              audit,
              worldId,
              rx,
              rz,
              localIdx,
              baseX,
              baseY,
              baseZ,
              targetEpochId,
              Long.MAX_VALUE,
              diagnostics);
      int[] candidate = Arrays.copyOf(liveOctant, LeafVoxelGeometry.OCTANT_VOXELS);
      boolean continuous = true;
      int applied = 0;
      for (int k = spanEvents.size() - 1; k >= 0; k--) {
        AuditEvent e = spanEvents.get(k);
        int m = LeafVoxelGeometry.morton3D(e.x() & 3, e.y() & 3, e.z() & 3);
        if (candidate[m] != e.newState()) {
          continuous = false;
          break;
        }
        candidate[m] = e.oldState();
        applied++;
      }
      if (continuous
          && verifyOctantCandidate(
              pitr.merklePool(), targetSecRef, mortonOctIdx, candidate, expectedOctantHash128)) {
        diagnostics.add(
            "Verified octant backward from live .lca section -> epochId="
                + targetEpochId
                + " ("
                + applied
                + " events)");
        return new OctantRecoveryResult(
            RecoveryProvenance.EXACT_HASH_VERIFIED,
            candidate,
            0L,
            "INVERSE_LCA",
            applied,
            diagnostics);
      }
      diagnostics.add("Inverse live .lca candidate failed hash/continuity check");
    }

    diagnostics.add("All forward and inverse octant recovery candidates failed cryptographic verification");
    return new OctantRecoveryResult(
        RecoveryProvenance.UNRECOVERABLE, null, 0L, "NONE", 0, diagnostics);
  }

  /**
   * Reconstructs exact net-state block transitions for a corrupted {@code .lcau} chunk-epoch via
   * {@code LcpMerkleDiffEngine} across intact boundary epochs {@code S(startEpochId)} and
   * {@code S(endEpochId)} ({@link RecoveryProvenance#SYNTHETIC_NET_DIFF}).
   */
  public AuditEpochRecoveryResult recoverCorruptLcauChunkEpoch(
      String worldId,
      int chunkX,
      int chunkZ,
      long startEpochId,
      long endEpochId,
      long syntheticTick,
      LcpArchiveEngine pitr) throws IOException {
    return recoverCorruptLcauChunkEpoch(
        worldId,
        chunkX,
        chunkZ,
        startEpochId,
        endEpochId,
        syntheticTick,
        LcpArchiveEngine.DEFAULT_MIN_SECTION_Y,
        LcpArchiveEngine.DEFAULT_SECTION_COUNT,
        pitr);
  }

  /**
   * Reconstructs exact net-state block transitions for a corrupted {@code .lcau} chunk-epoch with
   * explicit section vertical range.
   */
  public AuditEpochRecoveryResult recoverCorruptLcauChunkEpoch(
      String worldId,
      int chunkX,
      int chunkZ,
      long startEpochId,
      long endEpochId,
      long syntheticTick,
      int minSectionY,
      int sectionCount,
      LcpArchiveEngine pitr) throws IOException {
    Objects.requireNonNull(worldId, "worldId");
    List<String> diagnostics = new ArrayList<>();
    if (pitr == null || startEpochId <= 0L || endEpochId <= 0L) {
      diagnostics.add("Invalid PITR archive or boundary epoch IDs");
      return new AuditEpochRecoveryResult(
          RecoveryProvenance.UNRECOVERABLE, List.of(), startEpochId, endEpochId, diagnostics);
    }
    int minX = chunkX << 4;
    int minZ = chunkZ << 4;
    int minY = minSectionY << 4;
    int maxY = ((minSectionY + sectionCount) << 4) - 1;
    try {
      BoxDiffResult diff =
          pitr.diffBox(
              worldId,
              startEpochId,
              endEpochId,
              minX,
              minY,
              minZ,
              minX + 15,
              maxY,
              minZ + 15,
              minSectionY,
              sectionCount);
      List<AuditEvent> synthetic = new ArrayList<>(diff.diffs().size());
      for (VoxelDiff d : diff.diffs()) {
        int action;
        if (d.newState() == 0) {
          action = LcauArchiveFormat.ACTION_BLOCK_BREAK;
        } else if (d.oldState() == 0) {
          action = LcauArchiveFormat.ACTION_BLOCK_PLACE;
        } else {
          action = LcauArchiveFormat.ACTION_BLOCK_CHANGE;
        }
        synthetic.add(
            new AuditEvent(
                syntheticTick,
                worldId,
                d.x(),
                d.y(),
                d.z(),
                RECOVERED_NET_DIFF_ACTOR_ID,
                action,
                d.oldState(),
                d.newState(),
                0,
                null,
                0L));
      }
      diagnostics.add(
          "Synthesized "
              + synthetic.size()
              + " net-diff block events from LCP epochs "
              + startEpochId
              + " -> "
              + endEpochId
              + " (actor="
              + RECOVERED_NET_DIFF_ACTOR_NAME
              + ")");
      return new AuditEpochRecoveryResult(
          RecoveryProvenance.SYNTHETIC_NET_DIFF, synthetic, startEpochId, endEpochId, diagnostics);
    } catch (IOException ex) {
      diagnostics.add("Boundary LCP diff failed: " + ex.getMessage());
      return new AuditEpochRecoveryResult(
          RecoveryProvenance.UNRECOVERABLE, List.of(), startEpochId, endEpochId, diagnostics);
    }
  }

  /**
   * Re-hydrates a missing or corrupted {@link LeafBlobPool} entry from the first candidate payload
   * whose stateless 128-bit {@code SHA-256} equals {@code (hash128Hi, hash128Lo)}
   * ({@link RecoveryProvenance#EXACT_HASH_VERIFIED}).
   */
  public BlobRecoveryResult recoverMissingBlob(
      long hash128Hi,
      long hash128Lo,
      LeafBlobPool targetPool,
      List<byte[]> candidatePayloads) throws IOException {
    return recoverMissingBlob(
        hash128Hi, hash128Lo, LeafBlobPool.BLOB_KIND_RAW, targetPool, candidatePayloads);
  }

  /** Re-hydrates a missing or corrupted {@link LeafBlobPool} entry with explicit {@code blobKind}. */
  public BlobRecoveryResult recoverMissingBlob(
      long hash128Hi,
      long hash128Lo,
      int blobKind,
      LeafBlobPool targetPool,
      List<byte[]> candidatePayloads) throws IOException {
    LeafSubstrateFormat.Hash128 expected = new LeafSubstrateFormat.Hash128(hash128Hi, hash128Lo);
    List<String> diagnostics = new ArrayList<>();
    if (candidatePayloads == null || candidatePayloads.isEmpty()) {
      diagnostics.add("No candidate payloads supplied for blob " + expected.toHex());
      return new BlobRecoveryResult(RecoveryProvenance.UNRECOVERABLE, expected, null, diagnostics);
    }
    int rejected = 0;
    for (byte[] candidate : candidatePayloads) {
      if (candidate == null
          || LeafSubstrateFormat.containsForbiddenSolidStreamMagic(
              candidate, 0, candidate.length)) {
        rejected++;
        continue;
      }
      LeafSubstrateFormat.Hash128 actual =
          LeafSubstrateFormat.contentHash128(candidate, 0, candidate.length);
      if (expected.equals(actual)) {
        if (targetPool != null) {
          boolean stored = targetPool.rehydrateBlob(blobKind, expected, candidate);
          if (!stored) {
            diagnostics.add("Target LeafBlobPool rejected rehydration for " + expected.toHex());
            return new BlobRecoveryResult(
                RecoveryProvenance.UNRECOVERABLE, expected, null, diagnostics);
          }
        }
        diagnostics.add(
            "Verified 128-bit SHA-256 blob "
                + expected.toHex()
                + " ("
                + candidate.length
                + " B; rejected "
                + rejected
                + " mismatched candidates)");
        return new BlobRecoveryResult(
            RecoveryProvenance.EXACT_HASH_VERIFIED,
            expected,
            Arrays.copyOf(candidate, candidate.length),
            diagnostics);
      }
      rejected++;
    }
    diagnostics.add(
        "All " + rejected + " candidate payloads failed 128-bit SHA-256 verification for " + expected.toHex());
    return new BlobRecoveryResult(RecoveryProvenance.UNRECOVERABLE, expected, null, diagnostics);
  }

  private static int[] tryDecodeIntactOctant(
      LcpArchiveEngine pitr,
      String worldId,
      int chunkX,
      int chunkZ,
      int secIdx,
      int mortonOctIdx,
      long epochId) {
    try {
      EpochSnapshot snap = pitr.loadEpoch(epochId);
      long rootId = pitr.resolveChunkRootId(snap, worldId, chunkX, chunkZ);
      if (rootId <= 0L) {
        return null;
      }
      long[] secRefs = pitr.merklePool().decodeChunkRoot(rootId);
      if (secIdx < 0 || secIdx >= secRefs.length) {
        return null;
      }
      int[] fullSection = pitr.merklePool().decodeSection(secRefs[secIdx]);
      return LeafVoxelGeometry.extractMortonOctantFromYzx(fullSection, mortonOctIdx);
    } catch (IOException ex) {
      return null;
    }
  }

  private static List<AuditEvent> collectOctantAuditEvents(
      LcauArchiveEngine audit,
      String worldId,
      int rx,
      int rz,
      int localIdx,
      int baseX,
      int baseY,
      int baseZ,
      long afterEpochExclusive,
      long upToEpochInclusive,
      List<String> diagnostics) {
    if (audit == null) {
      return Collections.emptyList();
    }
    int maxX = baseX + 3;
    int maxY = baseY + 3;
    int maxZ = baseZ + 3;
    List<IndexedEvent> out = new ArrayList<>();
    int seq = 0;
    for (ZoneEntry ze : audit.zoneEntries()) {
      if (!worldId.equals(ze.worldId()) || ze.rx() != rx || ze.rz() != rz) {
        continue;
      }
      if (!ze.hasChunk(localIdx)) {
        continue;
      }
      if (ze.pitrEndEpochId() > 0L) {
        if (ze.pitrEndEpochId() <= afterEpochExclusive
            || ze.pitrEndEpochId() > upToEpochInclusive) {
          continue;
        }
      } else if (ze.pitrStartEpochId() > 0L
          && (ze.pitrStartEpochId() < afterEpochExclusive
              || ze.pitrStartEpochId() >= upToEpochInclusive)) {
        continue;
      }
      try {
        List<AuditEvent> segEvents = audit.decodeChunkEventsInSegment(ze, localIdx, baseY, maxY);
        for (AuditEvent e : segEvents) {
          if (isSectionBlockMutation(e, worldId, baseX, maxX, baseY, maxY, baseZ, maxZ)) {
            out.add(new IndexedEvent(seq++, e));
          }
        }
      } catch (IOException ex) {
        diagnostics.add(
            "Skipped corrupt audit segmentId=" + ze.segmentId() + ": " + ex.getMessage());
      }
    }
    out.sort(
        Comparator.comparingLong((IndexedEvent ie) -> ie.event().tick())
            .thenComparingInt(IndexedEvent::order));
    List<AuditEvent> events = new ArrayList<>(out.size());
    for (IndexedEvent ie : out) {
      events.add(ie.event());
    }
    return events;
  }

  private static boolean verifyOctantCandidate(
      LcpMerkleOctantPool merklePool,
      long targetSecRef,
      int mortonOctIdx,
      int[] candidateMorton64,
      LeafSubstrateFormat.Hash128 expectedOctantHash128) throws IOException {
    if (expectedOctantHash128 != null) {
      LeafSubstrateFormat.Hash128 actual128 =
          LcpMerkleOctantPool.computeOctantContentHash128(candidateMorton64);
      if (!expectedOctantHash128.equals(actual128)) {
        return false;
      }
    }
    return merklePool.verifyCandidateOctantAgainstSection(
        targetSecRef, mortonOctIdx, candidateMorton64);
  }

  private static boolean isSectionBlockMutation(
      AuditEvent e,
      String worldId,
      int minX,
      int maxX,
      int minY,
      int maxY,
      int minZ,
      int maxZ) {
    int action = e.action();
    boolean isBlock =
        action == LcauArchiveFormat.ACTION_BLOCK_BREAK
            || action == LcauArchiveFormat.ACTION_BLOCK_PLACE
            || action == LcauArchiveFormat.ACTION_BLOCK_CHANGE;
    return isBlock
        && worldId.equals(e.worldId())
        && e.x() >= minX
        && e.x() <= maxX
        && e.y() >= minY
        && e.y() <= maxY
        && e.z() >= minZ
        && e.z() <= maxZ;
  }

  /**
   * Evaluates {@code SUB-06} Hot-tier strict-{@code .lcau} elision eligibility: returns
   * {@code true} strictly when {@code strictAuditMode} is enabled, both chunk voxel grids have
   * identical section counts, and every section differs in at most
   * {@code maxMutatedVoxelsPerSection} voxels relative to the prior materialized {@code .lcp}
   * anchor ({@code goldleaf-ADR-058} {@code SUB-06}).
   */
  public static boolean shouldElideHotChunk(
      int[][] previousAnchorSections,
      int[][] currentSections,
      boolean strictAuditMode,
      int maxMutatedVoxelsPerSection) {
    if (!strictAuditMode
        || previousAnchorSections == null
        || currentSections == null
        || maxMutatedVoxelsPerSection < 0
        || previousAnchorSections.length == 0
        || previousAnchorSections.length != currentSections.length) {
      return false;
    }
    for (int s = 0; s < previousAnchorSections.length; s++) {
      int[] prev = previousAnchorSections[s];
      int[] curr = currentSections[s];
      if (prev == null
          || curr == null
          || prev.length != LeafVoxelGeometry.SECTION_VOXELS
          || curr.length != LeafVoxelGeometry.SECTION_VOXELS) {
        return false;
      }
      int diffs = 0;
      for (int i = 0; i < LeafVoxelGeometry.SECTION_VOXELS; i++) {
        if (prev[i] != curr[i]) {
          diffs++;
          if (diffs > maxMutatedVoxelsPerSection) {
            return false;
          }
        }
      }
    }
    return true;
  }

  /**
   * Resolves an arbitrary {@code .lcp} epoch for {@code (worldId, chunkX, chunkZ)}, seamlessly
   * handling materialized epochs, {@code SUB-06} copy-on-first-edit live {@code .lca} fallback
   * ({@code 0 B} in {@code .lcp}), and Hot-tier strict-{@code .lcau} elided epochs
   * ({@code goldleaf-ADR-058} {@code SUB-06}).
   */
  public SingleTickCheckoutResult checkoutElidedEpochChunk(
      String worldId,
      int chunkX,
      int chunkZ,
      long epochId,
      long anchorTick,
      int minSectionY,
      LcpArchiveEngine pitr,
      LcauArchiveEngine audit,
      List<AuditEvent> extraStagedEvents,
      boolean strictAuditMode,
      LcpArchiveEngine.BaseChunkVoxelProvider liveBaseProvider) throws IOException {
    Objects.requireNonNull(worldId, "worldId");
    List<String> diagnostics = new ArrayList<>();
    if (pitr == null) {
      if (liveBaseProvider != null) {
        int[][] live = liveBaseProvider.readLiveChunkVoxels(worldId, chunkX, chunkZ);
        if (live != null) {
          diagnostics.add("PITR unavailable; resolved untouched chunk from live .lca base");
          return new SingleTickCheckoutResult(
              RecoveryProvenance.EXACT_HASH_VERIFIED,
              deepCopySections(live),
              0L,
              anchorTick,
              true,
              0,
              0,
              diagnostics);
        }
      }
      diagnostics.add("PITR archive and live .lca base unavailable");
      return new SingleTickCheckoutResult(
          RecoveryProvenance.UNRECOVERABLE, null, 0L, anchorTick, false, 0, 0, diagnostics);
    }

    EpochSnapshot snap = pitr.loadEpoch(epochId);
    MapEntry entry = pitr.resolveChunkVoxelEntry(snap, worldId, chunkX, chunkZ);
    if (entry == null || entry.anchorBlockId() <= 0L) {
      if (liveBaseProvider != null) {
        int[][] live = liveBaseProvider.readLiveChunkVoxels(worldId, chunkX, chunkZ);
        if (live != null) {
          diagnostics.add("Chunk unenrolled in LCP (copy-on-first-edit); resolved from live .lca base");
          return new SingleTickCheckoutResult(
              RecoveryProvenance.EXACT_HASH_VERIFIED,
              deepCopySections(live),
              epochId,
              anchorTick,
              true,
              0,
              0,
              diagnostics);
        }
      }
      diagnostics.add("Chunk absent from LCP epochId=" + epochId + " and live .lca base");
      return new SingleTickCheckoutResult(
          RecoveryProvenance.UNRECOVERABLE, null, epochId, anchorTick, false, 0, 0, diagnostics);
    }

    if (!LcpArchiveEngine.isVoxelEntryElidedToAudit(entry)) {
      int[][] materialized = pitr.checkoutChunkVoxels(worldId, chunkX, chunkZ, snap);
      diagnostics.add("Decoded materialized LCP chunk at epochId=" + epochId);
      return new SingleTickCheckoutResult(
          RecoveryProvenance.EXACT_HASH_VERIFIED,
          materialized,
          epochId,
          anchorTick,
          false,
          0,
          0,
          diagnostics);
    }

    long elidedEndTick = LcpArchiveEngine.decodeElidedAuditEndTick(entry.deltaBlockId());
    return checkoutChunkAtTick(
        worldId,
        chunkX,
        chunkZ,
        epochId,
        anchorTick,
        elidedEndTick,
        minSectionY,
        pitr,
        audit,
        extraStagedEvents,
        strictAuditMode,
        liveBaseProvider);
  }

  /**
   * Reconstructs exact {@code 50 ms} single-tick PITR chunk voxels at {@code targetTick} via
   * {@code S(targetTick) = S(T_anchor) + Forward(LCAU(anchorTick .. targetTick])} using
   * {@code DEFAULT_MIN_SECTION_Y = -4} ({@code goldleaf-ADR-058} {@code SUB-06}).
   */
  public SingleTickCheckoutResult checkoutChunkAtTick(
      String worldId,
      int chunkX,
      int chunkZ,
      long anchorEpochId,
      long anchorTick,
      long targetTick,
      LcpArchiveEngine pitr,
      LcauArchiveEngine audit,
      List<AuditEvent> extraStagedEvents,
      boolean strictAuditMode,
      LcpArchiveEngine.BaseChunkVoxelProvider liveBaseProvider) throws IOException {
    return checkoutChunkAtTick(
        worldId,
        chunkX,
        chunkZ,
        anchorEpochId,
        anchorTick,
        targetTick,
        LcpArchiveEngine.DEFAULT_MIN_SECTION_Y,
        pitr,
        audit,
        extraStagedEvents,
        strictAuditMode,
        liveBaseProvider);
  }

  /**
   * Reconstructs exact {@code 50 ms} single-tick PITR chunk voxels at {@code targetTick} with
   * strict {@code curState == event.oldState()} continuity checks and fail-closed
   * {@link RecoveryProvenance} reporting ({@code goldleaf-ADR-058} {@code SUB-06}, {@code S-004}).
   */
  public SingleTickCheckoutResult checkoutChunkAtTick(
      String worldId,
      int chunkX,
      int chunkZ,
      long anchorEpochId,
      long anchorTick,
      long targetTick,
      int minSectionY,
      LcpArchiveEngine pitr,
      LcauArchiveEngine audit,
      List<AuditEvent> extraStagedEvents,
      boolean strictAuditMode,
      LcpArchiveEngine.BaseChunkVoxelProvider liveBaseProvider) throws IOException {
    Objects.requireNonNull(worldId, "worldId");
    List<String> diagnostics = new ArrayList<>();
    if (targetTick < anchorTick) {
      diagnostics.add("targetTick=" + targetTick + " precedes anchorTick=" + anchorTick);
      return new SingleTickCheckoutResult(
          RecoveryProvenance.UNRECOVERABLE, null, anchorEpochId, targetTick, false, 0, 0, diagnostics);
    }

    long resolvedAnchorEpochId = anchorEpochId;
    int[][] anchorSections = null;
    boolean resolvedFromLiveBase = false;

    if (pitr != null && anchorEpochId > 0L) {
      try {
        EpochSnapshot snap = pitr.loadEpoch(anchorEpochId);
        MapEntry entry = pitr.resolveChunkVoxelEntry(snap, worldId, chunkX, chunkZ);
        if (entry != null && entry.anchorBlockId() > 0L) {
          anchorSections = decodeChunkRootSections(pitr, entry.anchorBlockId());
          diagnostics.add("Loaded LCP anchor root from epochId=" + anchorEpochId);
        }
      } catch (IOException ex) {
        diagnostics.add("Failed to load LCP anchor epochId=" + anchorEpochId + ": " + ex.getMessage());
      }
    } else if (pitr != null) {
      List<Long> epochIds = new ArrayList<>(pitr.listEpochIds());
      epochIds.sort(Comparator.reverseOrder());
      for (long id : epochIds) {
        try {
          EpochSnapshot snap = pitr.loadEpoch(id);
          long rootId = pitr.resolveChunkRootId(snap, worldId, chunkX, chunkZ);
          if (rootId > 0L) {
            anchorSections = decodeChunkRootSections(pitr, rootId);
            resolvedAnchorEpochId = id;
            diagnostics.add("Selected latest materialized LCP anchor epochId=" + id);
            break;
          }
        } catch (IOException ex) {
          diagnostics.add("Skipped corrupt LCP epochId=" + id + ": " + ex.getMessage());
        }
      }
    }

    if (anchorSections == null && liveBaseProvider != null) {
      int[][] live = liveBaseProvider.readLiveChunkVoxels(worldId, chunkX, chunkZ);
      if (live != null) {
        anchorSections = deepCopySections(live);
        resolvedFromLiveBase = true;
        diagnostics.add("Resolved unenrolled chunk from live .lca base (copy-on-first-edit)");
      }
    }

    if (anchorSections == null) {
      diagnostics.add("No intact LCP anchor or live .lca base covers (" + worldId + ", " + chunkX + ", " + chunkZ + ")");
      return new SingleTickCheckoutResult(
          RecoveryProvenance.UNRECOVERABLE, null, resolvedAnchorEpochId, targetTick, false, 0, 0, diagnostics);
    }

    if (targetTick == anchorTick) {
      return new SingleTickCheckoutResult(
          RecoveryProvenance.EXACT_HASH_VERIFIED,
          anchorSections,
          resolvedAnchorEpochId,
          targetTick,
          resolvedFromLiveBase,
          0,
          0,
          diagnostics);
    }

    boolean hasExtra = extraStagedEvents != null && !extraStagedEvents.isEmpty();
    if (audit == null && !hasExtra) {
      diagnostics.add("Audit archive unavailable for single-tick replay; returning BOUNDED_STALE_ANCHOR");
      return new SingleTickCheckoutResult(
          RecoveryProvenance.BOUNDED_STALE_ANCHOR,
          anchorSections,
          resolvedAnchorEpochId,
          targetTick,
          resolvedFromLiveBase,
          0,
          0,
          diagnostics);
    }

    int minX = chunkX << 4;
    int maxX = minX + 15;
    int minZ = chunkZ << 4;
    int maxZ = minZ + 15;
    int minY = minSectionY << 4;
    int maxY = ((minSectionY + anchorSections.length) << 4) - 1;
    int rx = Math.floorDiv(chunkX, 32);
    int rz = Math.floorDiv(chunkZ, 32);
    int localIdx = ((chunkZ & 31) << 5) | (chunkX & 31);

    List<IndexedEvent> collected = new ArrayList<>();
    Set<EventKey> seen = new HashSet<>();
    int seq = 0;
    boolean auditGapDetected = false;

    if (audit != null) {
      if (audit.config().captureMode() != LcauArchiveFormat.CaptureMode.STRICT) {
        strictAuditMode = false;
        diagnostics.add("Audit archive captureMode is not STRICT (" + audit.config().captureMode() + ")");
      }
      for (ZoneEntry ze : audit.zoneEntries()) {
        if (!worldId.equals(ze.worldId()) || ze.rx() != rx || ze.rz() != rz) {
          continue;
        }
        if (ze.maxTick() <= anchorTick || ze.minTick() > targetTick) {
          continue;
        }
        if (!ze.hasChunk(localIdx)) {
          continue;
        }
        try {
          List<AuditEvent> segEvents = audit.decodeChunkEventsInSegment(ze, localIdx, minY, maxY);
          for (AuditEvent e : segEvents) {
            if (e.tick() <= anchorTick || e.tick() > targetTick) {
              continue;
            }
            if (isSectionBlockMutation(e, worldId, minX, maxX, minY, maxY, minZ, maxZ)) {
              if (seen.add(toEventKey(e))) {
                collected.add(new IndexedEvent(seq++, e));
              }
            }
          }
        } catch (IOException ex) {
          auditGapDetected = true;
          diagnostics.add("Audit continuity gap in segmentId=" + ze.segmentId() + ": " + ex.getMessage());
        }
      }
    }

    if (hasExtra) {
      for (AuditEvent e : extraStagedEvents) {
        if (e == null || e.tick() <= anchorTick || e.tick() > targetTick) {
          continue;
        }
        if (isSectionBlockMutation(e, worldId, minX, maxX, minY, maxY, minZ, maxZ)) {
          if (seen.add(toEventKey(e))) {
            collected.add(new IndexedEvent(seq++, e));
          }
        }
      }
    }

    collected.sort(
        Comparator.comparingLong((IndexedEvent ie) -> ie.event().tick())
            .thenComparingInt(IndexedEvent::order));

    int[][] replayed = deepCopySections(anchorSections);
    int replayedCount = 0;
    int mismatches = 0;
    for (IndexedEvent ie : collected) {
      AuditEvent e = ie.event();
      int secIdx = Math.floorDiv(e.y(), 16) - minSectionY;
      if (secIdx < 0 || secIdx >= replayed.length) {
        continue;
      }
      int yzx = LeafVoxelGeometry.yzx(e.x() & 15, e.y() & 15, e.z() & 15);
      if (replayed[secIdx][yzx] != e.oldState()) {
        mismatches++;
        diagnostics.add(
            "Single-tick continuity mismatch at ("
                + e.x()
                + ","
                + e.y()
                + ","
                + e.z()
                + ") tick="
                + e.tick()
                + ": expected oldState="
                + e.oldState()
                + ", actual="
                + replayed[secIdx][yzx]);
      }
      replayed[secIdx][yzx] = e.newState();
      replayedCount++;
    }

    if (!strictAuditMode || auditGapDetected || mismatches > 0) {
      if (!strictAuditMode) {
        diagnostics.add("Downgraded to BOUNDED_STALE_ANCHOR: strict audit mode disabled");
      }
      return new SingleTickCheckoutResult(
          RecoveryProvenance.BOUNDED_STALE_ANCHOR,
          anchorSections,
          resolvedAnchorEpochId,
          targetTick,
          resolvedFromLiveBase,
          replayedCount,
          mismatches,
          diagnostics);
    }

    diagnostics.add(
        "Reconstructed exact 50 ms single-tick chunk at targetTick="
            + targetTick
            + " via "
            + replayedCount
            + " strict audit events");
    return new SingleTickCheckoutResult(
        RecoveryProvenance.EXACT_REPLAY,
        replayed,
        resolvedAnchorEpochId,
        targetTick,
        resolvedFromLiveBase,
        replayedCount,
        0,
        diagnostics);
  }

  private static int[][] decodeChunkRootSections(LcpArchiveEngine pitr, long chunkRootId)
      throws IOException {
    long[] secRefs = pitr.merklePool().decodeChunkRoot(chunkRootId);
    int[][] sections = new int[secRefs.length][];
    for (int s = 0; s < secRefs.length; s++) {
      sections[s] = pitr.merklePool().decodeSection(secRefs[s]);
    }
    return sections;
  }

  private static int[][] deepCopySections(int[][] src) {
    int[][] copy = new int[src.length][];
    for (int i = 0; i < src.length; i++) {
      copy[i] = Arrays.copyOf(src[i], src[i].length);
    }
    return copy;
  }

  private static EventKey toEventKey(AuditEvent e) {
    return new EventKey(
        e.tick(),
        e.x(),
        e.y(),
        e.z(),
        e.actorId(),
        e.action(),
        e.oldState(),
        e.newState(),
        e.rootCauseId());
  }
}
