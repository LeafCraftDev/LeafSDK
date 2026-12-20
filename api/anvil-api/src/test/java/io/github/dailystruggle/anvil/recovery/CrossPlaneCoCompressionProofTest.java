package io.github.dailystruggle.anvil.recovery;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.LcauArchiveEngine;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.pitr.LcpArchiveEngine;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.ContainerPolicy;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpCompactor;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochSnapshot;
import io.github.dailystruggle.anvil.recovery.CrossPlaneRecoveryEngine.SingleTickCheckoutResult;
import io.github.dailystruggle.anvil.substrate.LeafSubstrateFormat;
import io.github.dailystruggle.anvil.substrate.LeafVoxelGeometry;
import io.github.dailystruggle.anvil.substrate.RecoveryProvenance;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Mechanical proofs for {@code goldleaf-ADR-058} {@code SUB-06} cross-plane co-compression:
 * copy-on-first-edit {@code .lcp} anchoring against live {@code .lca}, Hot-tier strict-{@code .lcau}
 * slab elision, {@code 50 ms} single-tick PITR checkout, and {@code LcpCompactor} Warm/Cold safety.
 */
class CrossPlaneCoCompressionProofTest {

  private static final String WORLD = "minecraft:overworld";

  @Test
  @DisplayName("Copy-on-first-edit keeps untouched chunks at 0 B in LCP and enrolls pre-edit baseline once")
  void copyOnFirstEditAnchoring(@TempDir Path tmp) throws IOException {
    int[][] untouchedLive = buildTerrainChunk(10, 4);
    int[][] mutatedPreEdit = buildTerrainChunk(20, 4);
    int[][] mutatedPostEdit = copyChunk(mutatedPreEdit);
    mutatedPostEdit[1][LeafVoxelGeometry.yzx(3, 2, 5)] = 999;

    Map<String, int[][]> liveLca = new HashMap<>();
    liveLca.put("0:0", untouchedLive);
    liveLca.put("1:0", mutatedPostEdit);
    LcpArchiveEngine.BaseChunkVoxelProvider liveBase =
        (w, cx, cz) -> liveLca.get(cx + ":" + cz);

    try (LcpArchiveEngine pitr =
        LcpArchiveEngine.openWritable(tmp.resolve("pitr"), PitrConfig.defaults())) {
      // Epoch 1: enroll only chunk (1,0) on its first mutation; chunk (0,0) stays 0 B in LCP.
      LcpArchiveEngine.EpochBuilder b1 = pitr.beginEpoch(1_000L, EpochTier.HOT);
      assertFalse(b1.hasChunkVoxels(WORLD, 0, 0));
      assertTrue(b1.putCopyOnFirstEditBaselineIfUnenrolled(WORLD, 1, 0, mutatedPreEdit));
      // Second call for already-enrolled chunk is a 0 B no-op.
      assertFalse(b1.putCopyOnFirstEditBaselineIfUnenrolled(WORLD, 1, 0, mutatedPostEdit));
      EpochSnapshot ep1 = b1.commit();

      // Epoch 2: post-edit state for chunk (1,0); chunk (0,0) still absent from LCP.
      LcpArchiveEngine.EpochBuilder b2 = pitr.beginEpoch(2_000L, EpochTier.HOT);
      b2.putChunkVoxels(WORLD, 1, 0, mutatedPostEdit);
      EpochSnapshot ep2 = b2.commit();

      assertNull(pitr.checkoutChunkVoxels(WORLD, 0, 0, ep1.epochId()));
      int[][] fallbackUntouched =
          pitr.checkoutChunkVoxelsWithBaseFallback(WORLD, 0, 0, ep1.epochId(), liveBase);
      assertNotNull(fallbackUntouched);
      assertChunksEqual(untouchedLive, fallbackUntouched);

      // Chunk (1,0) at ep1 recovers exact pre-edit baseline; at ep2 recovers post-edit state.
      assertChunksEqual(mutatedPreEdit, pitr.checkoutChunkVoxels(WORLD, 1, 0, ep1.epochId()));
      assertChunksEqual(mutatedPostEdit, pitr.checkoutChunkVoxels(WORLD, 1, 0, ep2.epochId()));

      // CrossPlaneRecoveryEngine resolves untouched chunk from live base with EXACT_HASH_VERIFIED.
      CrossPlaneRecoveryEngine recovery = new CrossPlaneRecoveryEngine();
      SingleTickCheckoutResult res =
          recovery.checkoutElidedEpochChunk(
              WORLD, 0, 0, ep2.epochId(), 100L, -4, pitr, null, List.of(), true, liveBase);
      assertEquals(RecoveryProvenance.EXACT_HASH_VERIFIED, res.provenance());
      assertTrue(res.resolvedFromLiveBase());
      assertChunksEqual(untouchedLive, res.chunkSectionsYzx());
    }
  }

  @Test
  @DisplayName("Hot-tier strict-LCAU elision writes 0 B new LCP slabs and reconstructs exact 50 ms ticks")
  void hotTierElisionAndSingleTickPitr(@TempDir Path tmp) throws IOException {
    int[][] anchor = buildTerrainChunk(30, 4);
    int[][] tick101 = copyChunk(anchor);
    int[][] tick102 = copyChunk(anchor);
    int[][] tick103 = copyChunk(anchor);

    // Three sequential strict mutations across ticks 101, 102, 103 (sectionY = -3 -> secIdx = 1, y in [-48..-33]).
    int y = -45;
    int secIdx = Math.floorDiv(y, 16) - LcpArchiveEngine.DEFAULT_MIN_SECTION_Y; // 1
    int yzx0 = LeafVoxelGeometry.yzx(2, y & 15, 3);
    int yzx1 = LeafVoxelGeometry.yzx(4, y & 15, 5);
    int old0 = anchor[secIdx][yzx0];
    int old1 = anchor[secIdx][yzx1];

    tick101[secIdx][yzx0] = 501;
    tick102[secIdx][yzx0] = 501;
    tick102[secIdx][yzx1] = 502;
    tick103[secIdx][yzx0] = 503;
    tick103[secIdx][yzx1] = 502;

    assertTrue(CrossPlaneRecoveryEngine.shouldElideHotChunk(anchor, tick103, true, 16));
    assertFalse(CrossPlaneRecoveryEngine.shouldElideHotChunk(anchor, tick103, false, 16));
    assertFalse(CrossPlaneRecoveryEngine.shouldElideHotChunk(anchor, tick103, true, 1));

    // > 16 mutated voxels in a single section rejects elision.
    int[][] denseEdit = copyChunk(anchor);
    for (int i = 0; i < 17; i++) {
      denseEdit[secIdx][i] = 700 + i;
    }
    assertFalse(CrossPlaneRecoveryEngine.shouldElideHotChunk(anchor, denseEdit, true, 16));

    AuditConfig strictCfg = AuditConfig.defaults();

    try (LcpArchiveEngine pitr =
            LcpArchiveEngine.openWritable(tmp.resolve("pitr"), PitrConfig.defaults());
        LcauArchiveEngine audit =
            LcauArchiveEngine.openWritable(tmp.resolve("audit"), strictCfg, pitr)) {
      EpochSnapshot ep1 =
          pitr.beginEpoch(10_000L, EpochTier.HOT).putChunkVoxels(WORLD, 0, 0, anchor).commit();
      long poolBytesAfterAnchor = pitr.slabPool().totalPoolBytes();

      // Persist ticks 101 and 102 on disk; keep tick 103 in uncommitted staged events.
      audit.appendRegionEpoch(
          WORLD,
          0,
          0,
          List.of(
              new AuditEvent(
                  101L, WORLD, 2, y, 3, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, old0, 501, 1, null, 1L),
              new AuditEvent(
                  102L, WORLD, 4, y, 5, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, old1, 502, 1, null, 2L)),
          ep1.epochId(),
          0L);
      List<AuditEvent> staged =
          List.of(
              new AuditEvent(
                  103L, WORLD, 2, y, 3, 1, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 501, 503, 1, null, 3L));

      // Commit elided Hot epoch 2 covering up to tick 103: must write 0 B new pool slabs.
      EpochSnapshot ep2 =
          pitr.beginEpoch(15_000L, EpochTier.HOT)
              .putChunkVoxelsElidedToAudit(WORLD, 0, 0, 103L)
              .commit();
      assertEquals(poolBytesAfterAnchor, pitr.slabPool().totalPoolBytes());
      assertEquals(0L, pitr.resolveChunkRootId(ep2, WORLD, 0, 0));
      assertTrue(pitr.verify().healthy());

      // Fail-closed: plain LCP checkout refuses to silently return stale anchor voxels.
      assertThrows(
          LcpCorruptionException.class,
          () -> pitr.checkoutChunkVoxels(WORLD, 0, 0, ep2.epochId()));

      // Fail-closed: WARM/COLD epochs cannot be elided, and unenrolled chunks cannot be elided.
      assertThrows(
          IllegalStateException.class,
          () -> pitr.beginEpoch(20_000L, EpochTier.WARM).putChunkVoxelsElidedToAudit(WORLD, 0, 0, 105L));
      assertThrows(
          IllegalStateException.class,
          () -> pitr.beginEpoch(20_000L, EpochTier.HOT).putChunkVoxelsElidedToAudit(WORLD, 9, 9, 105L));

      // Reconstruct exact 50 ms single-tick states for ticks 100, 101, 102, and 103.
      CrossPlaneRecoveryEngine recovery = new CrossPlaneRecoveryEngine();
      SingleTickCheckoutResult r100 =
          recovery.checkoutChunkAtTick(WORLD, 0, 0, ep1.epochId(), 100L, 100L, pitr, audit, staged, true, null);
      assertEquals(RecoveryProvenance.EXACT_HASH_VERIFIED, r100.provenance());
      assertChunksEqual(anchor, r100.chunkSectionsYzx());

      SingleTickCheckoutResult r101 =
          recovery.checkoutChunkAtTick(WORLD, 0, 0, ep1.epochId(), 100L, 101L, pitr, audit, staged, true, null);
      assertEquals(RecoveryProvenance.EXACT_REPLAY, r101.provenance());
      assertEquals(1, r101.replayedEvents());
      assertChunksEqual(tick101, r101.chunkSectionsYzx());

      SingleTickCheckoutResult r102 =
          recovery.checkoutChunkAtTick(WORLD, 0, 0, ep1.epochId(), 100L, 102L, pitr, audit, staged, true, null);
      assertEquals(RecoveryProvenance.EXACT_REPLAY, r102.provenance());
      assertEquals(2, r102.replayedEvents());
      assertChunksEqual(tick102, r102.chunkSectionsYzx());

      SingleTickCheckoutResult rElided =
          recovery.checkoutElidedEpochChunk(
              WORLD, 0, 0, ep2.epochId(), 100L, -4, pitr, audit, staged, true, null);
      assertEquals(RecoveryProvenance.EXACT_REPLAY, rElided.provenance());
      assertEquals(3, rElided.replayedEvents());
      assertChunksEqual(tick103, rElided.chunkSectionsYzx());

      // Continuity mismatch downgrades fail-closed to BOUNDED_STALE_ANCHOR.
      List<AuditEvent> tampered =
          List.of(
              new AuditEvent(
                  103L, WORLD, 2, y, 3, 1, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 888, 503, 1, null, 4L));
      SingleTickCheckoutResult rBad =
          recovery.checkoutChunkAtTick(WORLD, 0, 0, ep1.epochId(), 100L, 103L, pitr, audit, tampered, true, null);
      assertEquals(RecoveryProvenance.BOUNDED_STALE_ANCHOR, rBad.provenance());
      assertEquals(1, rBad.continuityMismatches());
      assertChunksEqual(anchor, rBad.chunkSectionsYzx());
    }
  }

  @Test
  @DisplayName("LcpCompactor never promotes audit-elided Hot epochs to Warm or Cold tiers")
  void compactorSkipsElidedEpochsForWarmColdPromotion(@TempDir Path tmp) throws IOException {
    int[][] anchor = buildTerrainChunk(40, 4);
    PitrConfig cfg =
        new PitrConfig(300, 1, 60, 7, 30, 64, 64, 1024, 64, 0.35D, ContainerPolicy.QUARANTINE_DIFF);

    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(tmp.resolve("pitr"), cfg)) {
      long baseMs = 1_700_000_000_000L;
      // Epoch 1: elided Hot (after materialized epoch 0? Let's make ep1 materialized, ep2 elided in next bucket, ep3 materialized in same bucket as ep2, ep4 newest).
      EpochSnapshot ep1 =
          pitr.beginEpoch(baseMs, EpochTier.HOT).putChunkVoxels(WORLD, 0, 0, anchor).commit();
      EpochSnapshot ep2Elided =
          pitr.beginEpoch(baseMs + 3_600_000L, EpochTier.HOT)
              .putChunkVoxelsElidedToAudit(WORLD, 0, 0, 500L)
              .commit();
      EpochSnapshot ep3Materialized =
          pitr.beginEpoch(baseMs + 3_660_000L, EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, anchor)
              .commit();
      EpochSnapshot ep4Newest =
          pitr.beginEpoch(baseMs + 20_000_000L, EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, anchor)
              .commit();

      assertTrue(LcpCompactor.hasElidedVoxelEntries(ep2Elided));
      assertFalse(LcpCompactor.hasElidedVoxelEntries(ep3Materialized));

      // Advance now by 48 hours so ep1..ep3 fall into WARM range (hotRetentionHours = 1).
      LcpCompactor.CompactionReport rep = pitr.compact(baseMs + 48L * 3_600_000L, Set.of());
      assertTrue(rep.epochsPromotedWarm() >= 1);

      List<Long> remaining = pitr.listEpochIds();
      assertFalse(remaining.contains(ep2Elided.epochId()), "Elided Hot epoch must not promote to Warm");
      assertTrue(remaining.contains(ep3Materialized.epochId()), "Materialized epoch promotes to Warm");
      assertTrue(remaining.contains(ep4Newest.epochId()));
      assertEquals(EpochTier.WARM, pitr.loadEpoch(ep3Materialized.epochId()).tier());
    }
  }

  @Test
  @DisplayName("LeafSubstrateFormat GWAL recordKind validation accepts strictly 0x01..0x04")
  void gwalRecordKindContract() {
    assertFalse(LeafSubstrateFormat.isValidGwalRecordKind(0x00));
    assertTrue(LeafSubstrateFormat.isValidGwalRecordKind(LeafSubstrateFormat.GWAL_KIND_LCA_DELTA));
    assertTrue(LeafSubstrateFormat.isValidGwalRecordKind(LeafSubstrateFormat.GWAL_KIND_LCP_EPOCH));
    assertTrue(LeafSubstrateFormat.isValidGwalRecordKind(LeafSubstrateFormat.GWAL_KIND_LCAU_BATCH));
    assertTrue(LeafSubstrateFormat.isValidGwalRecordKind(LeafSubstrateFormat.GWAL_KIND_LCTK_GOP));
    assertFalse(LeafSubstrateFormat.isValidGwalRecordKind(0x05));
    assertEquals("LCA_DELTA", LeafSubstrateFormat.gwalRecordKindName(LeafSubstrateFormat.GWAL_KIND_LCA_DELTA));
    assertEquals("LCP_EPOCH", LeafSubstrateFormat.gwalRecordKindName(LeafSubstrateFormat.GWAL_KIND_LCP_EPOCH));
    assertEquals("LCAU_BATCH", LeafSubstrateFormat.gwalRecordKindName(LeafSubstrateFormat.GWAL_KIND_LCAU_BATCH));
    assertEquals("LCTK_GOP", LeafSubstrateFormat.gwalRecordKindName(LeafSubstrateFormat.GWAL_KIND_LCTK_GOP));
    assertTrue(LeafSubstrateFormat.gwalRecordKindName(0x7F).startsWith("UNKNOWN"));
  }

  @Test
  @DisplayName("SUB-06 sentinel bounds, elision edge cases, and fail-closed checkout branches")
  void coCompressionDefensiveAndBoundaryBranches(@TempDir Path tmp) throws IOException {
    // Sentinel encode/decode bounds
    assertThrows(IllegalArgumentException.class, () -> LcpArchiveEngine.encodeElidedAuditEndTick(-1L));
    assertThrows(IllegalArgumentException.class, () -> LcpArchiveEngine.encodeElidedAuditEndTick(Long.MAX_VALUE));
    assertThrows(IllegalArgumentException.class, () -> LcpArchiveEngine.decodeElidedAuditEndTick(0L));
    assertThrows(IllegalArgumentException.class, () -> LcpArchiveEngine.decodeElidedAuditEndTick(42L));
    assertFalse(LcpArchiveEngine.isVoxelEntryElidedToAudit(null));
    assertEquals(123L, LcpArchiveEngine.decodeElidedAuditEndTick(LcpArchiveEngine.encodeElidedAuditEndTick(123L)));

    // shouldElideHotChunk defensive branches
    int[][] valid = buildTerrainChunk(1, 2);
    assertFalse(CrossPlaneRecoveryEngine.shouldElideHotChunk(null, valid, true, 16));
    assertFalse(CrossPlaneRecoveryEngine.shouldElideHotChunk(valid, null, true, 16));
    assertFalse(CrossPlaneRecoveryEngine.shouldElideHotChunk(valid, valid, true, -1));
    assertFalse(CrossPlaneRecoveryEngine.shouldElideHotChunk(new int[0][], new int[0][], true, 16));
    assertFalse(CrossPlaneRecoveryEngine.shouldElideHotChunk(valid, buildTerrainChunk(1, 3), true, 16));
    assertFalse(CrossPlaneRecoveryEngine.shouldElideHotChunk(new int[][] {null, valid[1]}, valid, true, 16));
    assertFalse(CrossPlaneRecoveryEngine.shouldElideHotChunk(valid, new int[][] {new int[10], valid[1]}, true, 16));

    // checkoutElidedEpochChunk and checkoutChunkAtTick edge branches
    CrossPlaneRecoveryEngine recovery = new CrossPlaneRecoveryEngine();
    LcpArchiveEngine.BaseChunkVoxelProvider liveBase = (w, cx, cz) -> (cx == 0 && cz == 0) ? valid : null;

    // pitr == null with and without liveBaseProvider
    SingleTickCheckoutResult nullPitrWithBase =
        recovery.checkoutElidedEpochChunk(WORLD, 0, 0, 1L, 10L, -4, null, null, List.of(), true, liveBase);
    assertEquals(RecoveryProvenance.EXACT_HASH_VERIFIED, nullPitrWithBase.provenance());
    assertTrue(nullPitrWithBase.resolvedFromLiveBase());

    SingleTickCheckoutResult nullPitrNoBase =
        recovery.checkoutElidedEpochChunk(WORLD, 5, 5, 1L, 10L, -4, null, null, List.of(), true, liveBase);
    assertEquals(RecoveryProvenance.UNRECOVERABLE, nullPitrNoBase.provenance());

    // targetTick < anchorTick fails closed
    SingleTickCheckoutResult backTick =
        recovery.checkoutChunkAtTick(WORLD, 0, 0, 0L, 50L, 40L, null, null, List.of(), true, liveBase);
    assertEquals(RecoveryProvenance.UNRECOVERABLE, backTick.provenance());

    // pitr == null + liveBase == null -> UNRECOVERABLE
    SingleTickCheckoutResult noSources =
        recovery.checkoutChunkAtTick(WORLD, 5, 5, 0L, 10L, 20L, null, null, List.of(), true, null);
    assertEquals(RecoveryProvenance.UNRECOVERABLE, noSources.provenance());

    // pitr == null + liveBase != null + audit == null -> BOUNDED_STALE_ANCHOR
    SingleTickCheckoutResult staleNoAudit =
        recovery.checkoutChunkAtTick(WORLD, 0, 0, 0L, 10L, 20L, null, null, List.of(), true, liveBase);
    assertEquals(RecoveryProvenance.BOUNDED_STALE_ANCHOR, staleNoAudit.provenance());
    assertTrue(staleNoAudit.resolvedFromLiveBase());

    // Materialized epoch + auto-selected anchor (anchorEpochId == 0L) + non-strict downgrade
    try (LcpArchiveEngine pitr =
        LcpArchiveEngine.openWritable(tmp.resolve("pitr2"), PitrConfig.defaults())) {
      EpochSnapshot ep =
          pitr.beginEpoch(1_000L, EpochTier.HOT).putChunkVoxels(WORLD, 0, 0, valid).commit();
      assertNull(pitr.checkoutChunkVoxelsWithBaseFallback(WORLD, 7, 7, ep.epochId(), null));

      SingleTickCheckoutResult mat =
          recovery.checkoutElidedEpochChunk(WORLD, 0, 0, ep.epochId(), 10L, -4, pitr, null, List.of(), true, null);
      assertEquals(RecoveryProvenance.EXACT_HASH_VERIFIED, mat.provenance());
      assertFalse(mat.resolvedFromLiveBase());

      SingleTickCheckoutResult absent =
          recovery.checkoutElidedEpochChunk(WORLD, 7, 7, ep.epochId(), 10L, -4, pitr, null, List.of(), true, null);
      assertEquals(RecoveryProvenance.UNRECOVERABLE, absent.provenance());

      SingleTickCheckoutResult autoAnchorNonStrict =
          recovery.checkoutChunkAtTick(
              WORLD,
              0,
              0,
              0L,
              10L,
              20L,
              pitr,
              null,
              List.of(
                  new AuditEvent(
                      15L, WORLD, 1, -64, 1, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, 1, 55, 1, null, 1L)),
              false,
              null);
      assertEquals(RecoveryProvenance.BOUNDED_STALE_ANCHOR, autoAnchorNonStrict.provenance());
      assertEquals(ep.epochId(), autoAnchorNonStrict.anchorEpochId());
    }
  }

  private static int[][] buildTerrainChunk(int baseState, int sectionCount) {
    int[][] sections = new int[sectionCount][4096];
    for (int s = 0; s < sectionCount; s++) {
      Arrays.fill(sections[s], baseState + s);
      sections[s][LeafVoxelGeometry.yzx(0, 0, 0)] = baseState + s + 100;
    }
    return sections;
  }

  private static int[][] copyChunk(int[][] src) {
    int[][] copy = new int[src.length][];
    for (int i = 0; i < src.length; i++) {
      copy[i] = Arrays.copyOf(src[i], src[i].length);
    }
    return copy;
  }

  private static void assertChunksEqual(int[][] expected, int[][] actual) {
    assertEquals(expected.length, actual.length);
    for (int s = 0; s < expected.length; s++) {
      assertArrayEquals(expected[s], actual[s], "Mismatch in section " + s);
    }
  }
}
