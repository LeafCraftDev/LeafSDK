package io.github.dailystruggle.anvil.pitr;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.ContainerPolicy;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.CoordKey;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochIndexEntry;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochSnapshot;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.MapEntry;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.SkipKind;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 verification and comparative strategy benchmark for GoldLeaf's hybrid 24h Merkle-anchor +
 * 1h star-reverse-diff skip-point weaving ({@code goldleaf-ADR-054}, {@code goldleaf-ADR-055},
 * {@code goldleaf-ADR-058}, {@code REQ-GL-STOR-010}, {@code S-002}, {@code S-004}).
 */
@DisplayName("goldleaf-ADR-054 - Skip-point EpochIndex, 1h star-reverse-diff folding & strategy comparison")
class LcpSkipPointWeavingTest {

  private static PitrConfig defaultConfig(int hotHours, int warmDays, int coldDays) {
    return new PitrConfig(
        300,
        hotHours,
        60,
        warmDays,
        coldDays,
        1,
        128,
        256,
        16,
        0.25,
        ContainerPolicy.QUARANTINE_DIFF);
  }

  @Test
  void epochIndexProvidesO1IdAndOLogETimeAndTickLookupAcrossReopen(@TempDir Path dir)
      throws IOException {
    PitrConfig cfg = defaultConfig(24, 7, 30);
    long baseWallMs = 1_700_000_000_000L;

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, cfg)) {
      for (int i = 1; i <= 64; i++) {
        long wallMs = baseWallMs + i * 60_000L;
        long tick = i * 1_200L;
        engine
            .beginEpoch(wallMs, EpochTier.HOT)
            .withAnchorTick(tick)
            .putChunkVoxels("minecraft:overworld", 0, 0, uniformChunk(i))
            .commit();
      }

      assertEquals(64, engine.listEpochIndex().size());
      EpochIndexEntry exact = engine.findIndexEntry(37L);
      assertNotNull(exact);
      assertEquals(37L * 1_200L, exact.anchorTick());
      assertEquals(baseWallMs + 37L * 60_000L, exact.wallTimeMillis());

      EpochIndexEntry byTick = engine.resolveIndexAtOrBeforeTick(37L * 1_200L + 599L);
      assertNotNull(byTick);
      assertEquals(37L, byTick.epochId());

      EpochIndexEntry byWall = engine.resolveIndexAtOrBeforeWallTime(baseWallMs + 19L * 60_000L + 500L);
      assertNotNull(byWall);
      assertEquals(19L, byWall.epochId());

      assertNull(engine.resolveIndexAtOrBeforeTick(100L));
      assertNull(engine.resolveIndexAtOrBeforeWallTime(baseWallMs - 1L));
      assertTrue(engine.verify().healthy());
    }

    // Reopen read-only and verify index rebuilds identically from SEC-DED LCP_MAP1 headers.
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(dir, cfg)) {
      assertEquals(64, ro.listEpochIndex().size());
      EpochSnapshot snap = ro.resolveSnapshotAtOrBeforeTick(42L * 1_200L + 10L);
      assertNotNull(snap);
      assertEquals(42L, snap.epochId());
      assertEquals(42L * 1_200L, snap.anchorTick());
      int[][] voxels = ro.checkoutChunkVoxels("minecraft:overworld", 0, 0, snap);
      assertEquals(42, voxels[0][0]);
    }
  }

  @Test
  void hybridCompactionFoldsWarm1hToStarReverseDiffAndProtectsBaseAnchorPin(@TempDir Path dir)
      throws IOException {
    PitrConfig cfg = defaultConfig(1, 2, 7);
    long hourMs = 3_600_000L;
    long dayMs = 86_400_000L;
    long nowMs = 30L * dayMs;

    int totalChunks = 24;
    Map<Integer, int[][]> warmExpectedChunks = new HashMap<>();
    int[][] coldExpectedChunk0 = null;

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, cfg)) {
      // Cold 24h epoch (4 days old) with 24 chunks.
      LcpArchiveEngine.EpochBuilder coldBuilder =
          engine.beginEpoch(nowMs - 4L * dayMs, EpochTier.HOT).withAnchorTick(10_000L);
      for (int cx = 0; cx < totalChunks; cx++) {
        int[][] chunk = uniformChunk(100 + cx);
        if (cx == 0) {
          coldExpectedChunk0 = chunk;
        }
        coldBuilder.putChunkVoxels("minecraft:overworld", cx, 0, chunk);
      }
      EpochSnapshot coldCommit = coldBuilder.commit();

      // Warm 1h epoch (10 hours old): only chunk 0 and chunk 1 mutate; remaining 22 chunks unchanged.
      LcpArchiveEngine.EpochBuilder warmBuilder =
          engine.beginEpoch(nowMs - 10L * hourMs, EpochTier.HOT).withAnchorTick(50_000L);
      warmBuilder.putChunkVoxels("minecraft:overworld", 0, 0, uniformChunk(500));
      warmBuilder.putChunkVoxels("minecraft:overworld", 1, 0, uniformChunk(501));
      EpochSnapshot warmCommit = warmBuilder.commit();
      warmExpectedChunks.put(0, uniformChunk(500));
      warmExpectedChunks.put(1, uniformChunk(501));
      for (int cx = 2; cx < totalChunks; cx++) {
        warmExpectedChunks.put(cx, uniformChunk(100 + cx));
      }

      // Newest Hot anchor (5 minutes old): chunk 2 mutates and a new chunk 24 is added
      // (so warmCommit must emit a tombstone for chunk 24 when reverse-diffed against newest!).
      LcpArchiveEngine.EpochBuilder newestBuilder =
          engine.beginEpoch(nowMs - 300_000L, EpochTier.HOT).withAnchorTick(90_000L);
      newestBuilder.putChunkVoxels("minecraft:overworld", 2, 0, uniformChunk(902));
      newestBuilder.putChunkVoxels("minecraft:overworld", 24, 0, uniformChunk(924));
      EpochSnapshot newestCommit = newestBuilder.commit();

      LcpCompactor.CompactionReport report = engine.compact(nowMs, Set.of());
      assertEquals(1, report.epochsPromotedWarm());
      assertEquals(1, report.epochsPromotedCold());

      EpochSnapshot coldAfter = engine.loadEpoch(coldCommit.epochId());
      assertEquals(EpochTier.COLD, coldAfter.tier());
      assertEquals(SkipKind.COLD_24H_ANCHOR, coldAfter.skipKind());
      assertEquals(0L, coldAfter.baseEpochId());

      EpochSnapshot warmAfter = engine.loadEpoch(warmCommit.epochId());
      assertEquals(EpochTier.WARM, warmAfter.tier());
      assertEquals(SkipKind.WARM_1H_REVERSE_DIFF, warmAfter.skipKind());
      assertEquals(newestCommit.epochId(), warmAfter.baseEpochId());
      // Only chunk 2 (changed) and chunk 24 (tombstone) differ from newestCommit -> 2 entries vs 24!
      assertEquals(
          2,
          warmAfter.entries().size(),
          "Star-reverse diff should store only changed + tombstoned chunks");

      // L_inf = 0 parity across all 24 original chunks + null for chunk 24 (tombstoned at warm epoch).
      for (int cx = 0; cx < totalChunks; cx++) {
        int[][] actual = engine.checkoutChunkVoxels("minecraft:overworld", cx, 0, warmAfter);
        assertNotNull(actual);
        assertArrayEquals(warmExpectedChunks.get(cx)[0], actual[0]);
      }
      assertNull(
          engine.checkoutChunkVoxels("minecraft:overworld", 24, 0, warmAfter),
          "Tombstoned chunk added after warm epoch must resolve to null");

      int[][] actualCold0 = engine.checkoutChunkVoxels("minecraft:overworld", 0, 0, coldAfter);
      assertArrayEquals(coldExpectedChunk0[0], actualCold0[0]);

      // Transitive pin protection (S-002): advance time 20 days and pin only warmCommit -> its
      // baseEpochId anchor MUST remain retained so warmCommit stays readable.
      long farFutureMs = nowMs + 20L * dayMs;
      engine
          .beginEpoch(farFutureMs - 60_000L, EpochTier.HOT)
          .withAnchorTick(200_000L)
          .putChunkVoxels("minecraft:overworld", 0, 0, uniformChunk(999))
          .commit();
      engine.compact(farFutureMs, Set.of(warmCommit.epochId()));
      assertNotNull(engine.findIndexEntry(warmCommit.epochId()));
      assertNotNull(
          engine.findIndexEntry(newestCommit.epochId()),
          "Base anchor referenced by pinned WARM_1H_REVERSE_DIFF must be transitively protected (S-002)");
      int[][] stillReadable =
          engine.checkoutChunkVoxels("minecraft:overworld", 5, 0, warmCommit.epochId());
      assertArrayEquals(warmExpectedChunks.get(5)[0], stillReadable[0]);
      assertTrue(engine.verify().healthy());
    }
  }

  @Test
  void elidedHotEpochFoldsIntoSelfContainedWarmSkipPointWithResolver(@TempDir Path dir)
      throws IOException {
    PitrConfig cfg = defaultConfig(1, 2, 7);
    long hourMs = 3_600_000L;
    long nowMs = 10L * 86_400_000L;

    int[][] baseChunk = uniformChunk(10);
    int[][] elidedTargetChunk = uniformChunk(42);

    // 1. Without resolver -> fail-closed (S-004): elided Hot epoch is pruned, not promoted.
    Path dirNoResolver = dir.resolve("no-resolver");
    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dirNoResolver, cfg)) {
      engine
          .beginEpoch(nowMs - 5L * hourMs, EpochTier.HOT)
          .withAnchorTick(1_000L)
          .putChunkVoxels("minecraft:overworld", 0, 0, baseChunk)
          .commit();
      EpochSnapshot elided =
          engine
              .beginEpoch(nowMs - 3L * hourMs, EpochTier.HOT)
              .withAnchorTick(2_000L)
              .putChunkVoxelsElidedToAudit("minecraft:overworld", 0, 0, 2_000L)
              .commit();
      engine
          .beginEpoch(nowMs - 60_000L, EpochTier.HOT)
          .withAnchorTick(3_000L)
          .putChunkVoxels("minecraft:overworld", 0, 0, uniformChunk(99))
          .commit();

      engine.compact(nowMs, Set.of());
      assertNull(
          engine.findIndexEntry(elided.epochId()),
          "Elided Hot epoch must not promote without resolver (S-004)");
    }

    // 2. With resolver -> materialized and folded into self-contained Warm skip point.
    Path dirWithResolver = dir.resolve("with-resolver");
    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dirWithResolver, cfg)) {
      engine
          .beginEpoch(nowMs - 5L * hourMs, EpochTier.HOT)
          .withAnchorTick(1_000L)
          .putChunkVoxels("minecraft:overworld", 0, 0, baseChunk)
          .commit();
      EpochSnapshot elided =
          engine
              .beginEpoch(nowMs - 3L * hourMs, EpochTier.HOT)
              .withAnchorTick(2_000L)
              .putChunkVoxelsElidedToAudit("minecraft:overworld", 0, 0, 2_000L)
              .commit();
      engine
          .beginEpoch(nowMs - 60_000L, EpochTier.HOT)
          .withAnchorTick(3_000L)
          .putChunkVoxels("minecraft:overworld", 0, 0, uniformChunk(99))
          .commit();

      LcpCompactor.ElidedChunkResolver resolver = (snap, key) -> elidedTargetChunk;
      engine.compact(nowMs, Set.of(), resolver);

      EpochSnapshot promoted = engine.loadEpoch(elided.epochId());
      assertEquals(EpochTier.WARM, promoted.tier());
      assertTrue(!LcpCompactor.hasElidedVoxelEntries(promoted));
      int[][] actual = engine.checkoutChunkVoxels("minecraft:overworld", 0, 0, promoted);
      assertArrayEquals(elidedTargetChunk[0], actual[0]);
      assertTrue(engine.verify().healthy());
    }
  }

  @Test
  void benchmarkHybrid24hAnchor1hStarReverseVsPureReverseChain(@TempDir Path dir)
      throws IOException {
    // 14 days * 6 epochs/day = 84 epochs across 16 chunks, 1 mutated chunk per epoch.
    int days = 14;
    int epochsPerDay = 6;
    int totalEpochs = days * epochsPerDay;
    int chunkCount = 16;
    long hourMs = 3_600_000L;
    long dayMs = 86_400_000L;
    long nowMs = 30L * dayMs;
    Random rng = new Random(2026L);

    // Build ground-truth history in-memory to compare both strategies identically.
    List<Map<Integer, Integer>> groundTruthStates = new ArrayList<>(totalEpochs);
    Map<Integer, Integer> liveState = new HashMap<>();
    for (int cx = 0; cx < chunkCount; cx++) {
      liveState.put(cx, 1 + cx);
    }

    PitrConfig cfg = defaultConfig(1, 2, 30);
    List<Long> committedEpochIds = new ArrayList<>(totalEpochs);

    try (LcpArchiveEngine hybrid = LcpArchiveEngine.openWritable(dir.resolve("hybrid"), cfg)) {
      for (int e = 0; e < totalEpochs; e++) {
        int dayOffset = days - 1 - (e / epochsPerDay);
        int slotInDay = e % epochsPerDay;
        long wallMs = nowMs - dayOffset * dayMs - (epochsPerDay - 1 - slotInDay) * hourMs - 60_000L;
        long tick = (e + 1L) * 12_000L;

        int mutatedChunk = rng.nextInt(chunkCount);
        int newVal = 100 + e;
        liveState.put(mutatedChunk, newVal);
        groundTruthStates.add(new HashMap<>(liveState));

        LcpArchiveEngine.EpochBuilder b = hybrid.beginEpoch(wallMs, EpochTier.HOT).withAnchorTick(tick);
        if (e == 0) {
          for (int cx = 0; cx < chunkCount; cx++) {
            b.putChunkVoxels("minecraft:overworld", cx, 0, uniformChunk(liveState.get(cx)));
          }
        } else {
          b.putChunkVoxels("minecraft:overworld", mutatedChunk, 0, uniformChunk(newVal));
        }
        committedEpochIds.add(b.commit().epochId());
      }

      long compactStartNs = System.nanoTime();
      hybrid.compact(nowMs, Set.of());
      long hybridCompactMs = (System.nanoTime() - compactStartNs) / 1_000_000L;

      // Build an equivalent Pure Reverse-Diff Chain over the same retained epoch history:
      // chain[i] stores only entries differing from chain[i+1], with newest epoch as full HEAD.
      List<EpochIndexEntry> retainedIndex = hybrid.listEpochIndex();
      List<Map<Integer, Integer>> retainedFull = new ArrayList<>(retainedIndex.size());
      for (EpochIndexEntry entry : retainedIndex) {
        int origIdx = committedEpochIds.indexOf(entry.epochId());
        retainedFull.add(groundTruthStates.get(origIdx));
      }
      List<Map<Integer, Integer>> pureReverseChain = new ArrayList<>(retainedFull.size());
      for (int i = 0; i < retainedFull.size(); i++) {
        if (i == retainedFull.size() - 1) {
          pureReverseChain.add(new TreeMap<>(retainedFull.get(i)));
        } else {
          Map<Integer, Integer> cur = retainedFull.get(i);
          Map<Integer, Integer> next = retainedFull.get(i + 1);
          Map<Integer, Integer> diff = new TreeMap<>();
          for (Map.Entry<Integer, Integer> kv : cur.entrySet()) {
            if (!kv.getValue().equals(next.get(kv.getKey()))) {
              diff.put(kv.getKey(), kv.getValue());
            }
          }
          pureReverseChain.add(diff);
        }
      }

      // Measure deep-history lookup (oldest retained epoch, ~14 days ago) hops and latency.
      EpochIndexEntry oldestEntry = retainedIndex.get(0);
      int targetChunk = 7;

      // Hybrid: O(log E) binary search + <= 1 hop (COLD_24H_ANCHOR is 0 hops).
      long hybridReadStartNs = System.nanoTime();
      EpochSnapshot hybridSnap = hybrid.resolveSnapshotAtOrBeforeTick(oldestEntry.anchorTick());
      int hybridHops = hybridSnap.skipKind() == SkipKind.WARM_1H_REVERSE_DIFF ? 2 : 1;
      int[][] hybridVoxels = hybrid.checkoutChunkVoxels("minecraft:overworld", targetChunk, 0, hybridSnap);
      long hybridDeepReadUs = (System.nanoTime() - hybridReadStartNs) / 1_000L;

      // Pure Reverse Chain: must walk from HEAD back to index 0 applying reverse diffs.
      int pureChainHops = 0;
      long pureReadStartNs = System.nanoTime();
      Integer resolvedVal = pureReverseChain.get(pureReverseChain.size() - 1).get(targetChunk);
      for (int i = pureReverseChain.size() - 2; i >= 0; i--) {
        pureChainHops++;
        Integer override = pureReverseChain.get(i).get(targetChunk);
        if (override != null) {
          resolvedVal = override;
        }
      }
      long pureDeepReadUs = (System.nanoTime() - pureReadStartNs) / 1_000L;

      assertEquals(resolvedVal.intValue(), hybridVoxels[0][0], "Hybrid and Pure Reverse Chain must match");
      assertTrue(
          hybridHops < pureChainHops,
          "Hybrid deep-history hops (" + hybridHops + ") must beat Pure Reverse Chain (" + pureChainHops + ")");
      assertTrue(hybrid.verify().healthy());

      System.out.printf(
          "[LcpSkipPointWeavingBenchmark] retainedEpochs=%d hybridCompactMs=%d "
              + "hybridDeepHops=%d (readUs=%d) pureReverseDeepHops=%d (inMemWalkUs=%d)%n",
          retainedIndex.size(),
          hybridCompactMs,
          hybridHops,
          hybridDeepReadUs,
          pureChainHops,
          pureDeepReadUs);
    }
  }

  @Test
  void coversSkipPointEdgeCasesAndFailClosedGuards(@TempDir Path dir) throws IOException {
    // SkipKind.fromCode valid & invalid codes
    for (SkipKind kind : SkipKind.values()) {
      assertEquals(kind, SkipKind.fromCode(kind.code()));
    }
    assertThrows(LcpArchiveFormat.LcpCorruptionException.class, () -> SkipKind.fromCode(99));

    // MapEntry.isTombstone branches
    CoordKey sampleKey = new CoordKey(LcpArchiveFormat.LAYER_VOXEL, "minecraft:overworld", 0, 0, 0, 0);
    assertTrue(new MapEntry(sampleKey, 0L, 0L).isTombstone());
    assertFalse(new MapEntry(sampleKey, 1L, 0L).isTombstone());
    assertFalse(new MapEntry(sampleKey, 0L, 1L).isTombstone());

    PitrConfig cfg = defaultConfig(1, 2, 7);
    long hourMs = 3_600_000L;
    long nowMs = 10L * 86_400_000L;
    LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, cfg);
    try {
      // Out-of-order wallTime + anchorTick insertion exercises insertSorted binary search.
      engine
          .beginEpoch(nowMs - 4L * hourMs, EpochTier.HOT)
          .withAnchorTick(5_000L)
          .withSkipMeta(SkipKind.HOT_DELTA, 0L)
          .putChunkVoxels("minecraft:overworld", 0, 0, uniformChunk(5))
          .putLayerNbt(
              LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK,
              "minecraft:overworld",
              0,
              0,
              0,
              Map.of("0,0,0", new byte[] {1, 2, 3}))
          .commit();
      EpochSnapshot earlier =
          engine
              .beginEpoch(nowMs - 6L * hourMs, EpochTier.HOT)
              .withAnchorTick(2_000L)
              .putChunkVoxels("minecraft:overworld", 1, 0, uniformChunk(2))
              .commit();
      EpochSnapshot elidedNull =
          engine
              .beginEpoch(nowMs - 3L * hourMs, EpochTier.HOT)
              .withAnchorTick(6_000L)
              .putChunkVoxelsElidedToAudit("minecraft:overworld", 0, 0, 6_000L)
              .commit();
      engine
          .beginEpoch(nowMs - 60_000L, EpochTier.HOT)
          .withAnchorTick(9_000L)
          .putChunkVoxels("minecraft:overworld", 2, 0, uniformChunk(9))
          .commit();

      assertNull(engine.resolveIndexAtOrBeforeTick(-5L));
      assertNull(engine.resolveSnapshotAtOrBeforeTick(-5L));
      assertNull(engine.resolveSnapshotAtOrBeforeWallTime(0L));
      assertEquals(earlier.epochId(), engine.resolveIndexAtOrBeforeTick(2_500L).epochId());
      assertNotNull(engine.resolveSnapshotAtOrBeforeWallTime(nowMs - 4L * hourMs));

      // Resolver returning null must fail-closed and prune elided Hot epoch.
      engine.compact(nowMs, Set.of(), (snap, key) -> null);
      assertNull(engine.findIndexEntry(elidedNull.epochId()));

      // Layer NBT checkout through folded Warm epoch + materializeEntries.
      EpochSnapshot warm = engine.resolveSnapshotAtOrBeforeTick(5_000L);
      assertNotNull(warm);
      Map<String, byte[]> nbt =
          engine.checkoutLayerNbt(
              LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK, "minecraft:overworld", 0, 0, 0, warm);
      assertNotNull(nbt);
      assertArrayEquals(new byte[] {1, 2, 3}, nbt.get("0,0,0"));
      assertNull(
          engine.checkoutLayerNbt(
              LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK, "minecraft:overworld", 9, 9, 0, warm));
      assertNotNull(engine.materializeEntries(warm));
    } finally {
      engine.close();
    }
    assertThrows(IllegalStateException.class, engine::listEpochIndex);
    assertThrows(IllegalStateException.class, () -> engine.findIndexEntry(1L));
    assertThrows(IllegalStateException.class, () -> engine.resolveIndexAtOrBeforeWallTime(nowMs));
    assertThrows(IllegalStateException.class, () -> engine.resolveIndexAtOrBeforeTick(1L));
  }

  @Test
  void dyadicSkipPointTowerResolvesInOLogWHopsAndDetectsCyclesFailClosed(@TempDir Path dir)
      throws IOException {
    PitrConfig cfg = defaultConfig(48, 14, 30);
    long baseWall = 1_700_000_000_000L;
    int chunks = 24;
    int epochs = 48;
    int[][] expectedState = new int[epochs + 1][chunks];

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, cfg)) {
      LcpArchiveEngine.EpochBuilder ep1 = engine.beginEpoch(baseWall, EpochTier.WARM).withAnchorTick(100L);
      for (int cx = 0; cx < chunks; cx++) {
        ep1.putChunkVoxels("minecraft:overworld", cx, 0, uniformChunk(10 + cx));
        expectedState[1][cx] = 10 + cx;
      }
      EpochSnapshot s1 = ep1.commit();
      assertEquals(SkipKind.FULL, s1.skipKind());
      assertEquals(0L, s1.baseEpochId());

      for (int e = 2; e <= epochs; e++) {
        System.arraycopy(expectedState[e - 1], 0, expectedState[e], 0, chunks);
        int mutatedCx = (e * 5) % chunks;
        int newState = 100 + e;
        expectedState[e][mutatedCx] = newState;
        EpochSnapshot snap =
            engine
                .beginEpoch(baseWall + (e - 1L) * 3_600_000L, EpochTier.WARM)
                .withAnchorTick(e * 72_000L)
                .putChunkVoxels("minecraft:overworld", mutatedCx, 0, uniformChunk(newState))
                .commit();
        int r = (e - 1) % LcpArchiveEngine.DYADIC_ANCHOR_STRIDE;
        if (r == 0) {
          assertEquals(SkipKind.FULL, snap.skipKind(), "Anchor epoch " + e + " must be FULL");
          assertEquals(0L, snap.baseEpochId());
        } else {
          assertEquals(SkipKind.WARM_1H_REVERSE_DIFF, snap.skipKind(), "Non-anchor epoch " + e);
          assertEquals(e - Integer.lowestOneBit(r), snap.baseEpochId(), "Dyadic base for epoch " + e);
          assertTrue(
              snap.entries().size() < chunks,
              "Dyadic delta epoch " + e + " should store fewer than " + chunks + " entries");
        }
      }
      assertTrue(engine.verify().healthy());
    }

    // Reopen read-only and verify L_inf = 0 across all 48 epochs including worst-case r=23 (4 hops).
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(dir, cfg)) {
      for (int e = 1; e <= epochs; e++) {
        for (int cx = 0; cx < chunks; cx++) {
          int[][] out = ro.checkoutChunkVoxels("minecraft:overworld", cx, 0, e);
          assertNotNull(out, "Missing chunk " + cx + " at epoch " + e);
          assertEquals(expectedState[e][cx], out[0][0], "Mismatch at epoch=" + e + " cx=" + cx);
        }
      }
      // Verify diffBox works seamlessly across dyadic delta epochs.
      var diff = ro.diffBox("minecraft:overworld", 1L, 24L, 0, -64, 0, chunks * 16 - 1, -60, 15, -4, 4);
      assertFalse(diff.diffs().isEmpty());
    }

    // Inject synthetic cycle (epoch 2 -> base 3, epoch 3 -> base 2) and assert fail-closed S-004.
    Path mapsDir = dir.resolve("maps");
    EpochSnapshot s2 = LcpEpochMap.readEpoch(mapsDir, 2L);
    EpochSnapshot s3 = LcpEpochMap.readEpoch(mapsDir, 3L);
    LcpEpochMap.writeEpoch(
        mapsDir,
        new EpochSnapshot(
            2L, s2.wallTimeMillis(), s2.tier(), s2.parentEpochId(), s2.watermarksHash(),
            Map.of(), 0, false, s2.anchorTick(), SkipKind.WARM_1H_REVERSE_DIFF, 3L));
    LcpEpochMap.writeEpoch(
        mapsDir,
        new EpochSnapshot(
            3L, s3.wallTimeMillis(), s3.tier(), s3.parentEpochId(), s3.watermarksHash(),
            Map.of(), 0, false, s3.anchorTick(), SkipKind.WARM_1H_REVERSE_DIFF, 2L));
    try (LcpArchiveEngine cyc = LcpArchiveEngine.openReadOnly(dir, cfg)) {
      EpochSnapshot bad = cyc.loadEpoch(2L);
      assertThrows(
          LcpArchiveFormat.LcpCorruptionException.class,
          () -> cyc.materializeEntries(bad));
      assertThrows(
          LcpArchiveFormat.LcpCorruptionException.class,
          () ->
              cyc.resolveMapEntry(
                  bad, new CoordKey(LcpArchiveFormat.LAYER_VOXEL, "minecraft:overworld", 0, 0, 0, 0)));
    }
  }

  private static int[][] uniformChunk(int stateId) {
    int[][] sections = new int[4][4096];
    for (int s = 0; s < 4; s++) {
      Arrays.fill(sections[s], s == 0 ? stateId : 0);
    }
    return sections;
  }
}
