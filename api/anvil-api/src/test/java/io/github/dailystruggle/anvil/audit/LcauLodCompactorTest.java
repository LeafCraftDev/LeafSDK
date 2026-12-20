package io.github.dailystruggle.anvil.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.LcauArchiveEngine.LodCompactionReport;
import io.github.dailystruggle.anvil.audit.LcauArchiveEngine.RollbackPlan;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.ConflictPolicy;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LodConfig;
import io.github.dailystruggle.anvil.audit.LcauLodCompactor.BurstCoalesceResult;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 tests for {@link LcauLodCompactor}, {@link LodConfig}, and
 * {@link LcauArchiveEngine#compactLodSegments} ({@code goldleaf-ADR-055} {@code AUDIT-10}).
 */
class LcauLodCompactorTest {

  private static final String WORLD = "minecraft:overworld";

  @Test
  void lodConfigDefaultsEnabledAndEnforcesFailClosedBounds() {
    LodConfig def = LodConfig.defaults();
    assertTrue(def.enabled());
    assertEquals(24, def.hotStrictHours());
    assertEquals(60, def.warmBucketMinutes());
    assertEquals(7, def.warmRetentionDays());
    assertEquals(24, def.coldBucketHours());
    assertTrue(def.dropColdSidecars());
    assertTrue(def.adaptiveBurstCoalesce());
    assertEquals(256, def.burstActorChunkThreshold());
    assertEquals(0.80D, def.prunePressureRatio());
    assertFalse(LodConfig.disabled().enabled());

    assertThrows(IllegalArgumentException.class, () -> new LodConfig(true, 0, 60, 7, 24, true, true, 256, 0.80));
    assertThrows(IllegalArgumentException.class, () -> new LodConfig(true, 24, 5, 7, 24, true, true, 256, 0.80));
    assertThrows(IllegalArgumentException.class, () -> new LodConfig(true, 24, 60, 0, 24, true, true, 256, 0.80));
    assertThrows(IllegalArgumentException.class, () -> new LodConfig(true, 24, 60, 7, 2, true, true, 256, 0.80));
    assertThrows(IllegalArgumentException.class, () -> new LodConfig(true, 24, 60, 7, 24, true, true, 16, 0.80));
    assertThrows(IllegalArgumentException.class, () -> new LodConfig(true, 24, 60, 7, 24, true, true, 256, 0.40));
    assertThrows(IllegalArgumentException.class, () -> new LodConfig(true, 24, 60, 7, 24, true, true, 256, 0.99));
  }

  @Test
  void collapseActorSafeCancelsThrashPreservesCrossActorBoundariesAndForensics() {
    int alice = 1;
    int bob = 2;
    List<AuditEvent> events =
        List.of(
            // (1,64,1): Alice spams air -> cobble -> air -> cobble -> air -> cancels to 0 events
            new AuditEvent(10L, WORLD, 1, 64, 1, alice, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, null, 0L),
            new AuditEvent(11L, WORLD, 1, 64, 1, alice, LcauArchiveFormat.ACTION_BLOCK_BREAK, 4, 0, 0, null, 0L),
            new AuditEvent(12L, WORLD, 1, 64, 1, alice, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, null, 0L),
            new AuditEvent(13L, WORLD, 1, 64, 1, alice, LcauArchiveFormat.ACTION_BLOCK_BREAK, 4, 0, 0, null, 0L),
            // (2,64,2): Alice places cobble then changes to stone -> single net (0 -> 1)
            new AuditEvent(14L, WORLD, 2, 64, 2, alice, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, null, 0L),
            new AuditEvent(15L, WORLD, 2, 64, 2, alice, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 4, 1, 0, null, 0L),
            // (3,64,3): Alice breaks stone -> air, then Bob places diamond -> BOTH actors preserved
            new AuditEvent(16L, WORLD, 3, 64, 3, alice, LcauArchiveFormat.ACTION_BLOCK_BREAK, 1, 0, 0, null, 0L),
            new AuditEvent(17L, WORLD, 3, 64, 3, bob, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 57, 0, null, 0L),
            // (4,64,4): Alice steals 10 diamonds, puts back 3 (+7 net remove), and cycles 5 dirt (+5/-5 -> 0 cancelled)
            new AuditEvent(18L, WORLD, 4, 64, 4, alice, LcauArchiveFormat.ACTION_CONTAINER_REMOVE, 777, 0, 10, null, 0L),
            new AuditEvent(19L, WORLD, 4, 64, 4, alice, LcauArchiveFormat.ACTION_CONTAINER_ADD, 777, 0, 3, null, 0L),
            new AuditEvent(20L, WORLD, 4, 64, 4, alice, LcauArchiveFormat.ACTION_CONTAINER_ADD, 778, 0, 5, null, 0L),
            new AuditEvent(21L, WORLD, 4, 64, 4, alice, LcauArchiveFormat.ACTION_CONTAINER_REMOVE, 778, 0, 5, null, 0L),
            // Irreversible forensic chat event passes through verbatim
            new AuditEvent(
                22L,
                WORLD,
                0,
                64,
                0,
                alice,
                LcauArchiveFormat.ACTION_CHAT,
                0,
                0,
                0,
                "forensic chat".getBytes(StandardCharsets.UTF_8),
                0L));

    List<AuditEvent> folded = LcauLodCompactor.collapseActorSafe(events, LcauLodCompactor.TICKS_PER_HOUR);
    // Expected: (2,64,2) net 0->1, (3,64,3) Alice 1->0, (3,64,3) Bob 0->57, (4,64,4) Alice -7 diamonds, chat = 5 events
    assertEquals(5, folded.size());
    assertTrue(folded.stream().noneMatch(e -> e.x() == 1 && e.z() == 1));
    AuditEvent netVoxel = folded.stream().filter(e -> e.x() == 2).findFirst().orElseThrow();
    assertEquals(0, netVoxel.oldState());
    assertEquals(1, netVoxel.newState());
    assertEquals(2, folded.stream().filter(e -> e.x() == 3).count());
    AuditEvent netChest = folded.stream().filter(e -> e.x() == 4).findFirst().orElseThrow();
    assertEquals(LcauArchiveFormat.ACTION_CONTAINER_REMOVE, netChest.action());
    assertEquals(777, netChest.oldState());
    assertEquals(7, netChest.amount());
    assertEquals(1, folded.stream().filter(e -> e.action() == LcauArchiveFormat.ACTION_CHAT).count());
  }

  @Test
  void coalesceBurstActorsFoldsOnlyFloodingActorChunkWhileKeepingInnocentStrict() {
    int flooder = 10;
    int innocent = 11;
    List<AuditEvent> batch = new ArrayList<>();
    // Flooder spams 400 place/break cycles on (1,64,1) inside chunk (0,0) -> cancels to 0 events
    for (int i = 0; i < 200; i++) {
      long t = 100L + i * 2L;
      batch.add(new AuditEvent(t, WORLD, 1, 64, 1, flooder, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, null, 0L));
      batch.add(new AuditEvent(t + 1, WORLD, 1, 64, 1, flooder, LcauArchiveFormat.ACTION_BLOCK_BREAK, 4, 0, 0, null, 0L));
    }
    // Innocent does a legitimate 2-step edit on (2,64,2) in the SAME chunk (0,0) -> stays strictly 2 events
    batch.add(new AuditEvent(150L, WORLD, 2, 64, 2, innocent, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 5, 0, null, 0L));
    batch.add(new AuditEvent(151L, WORLD, 2, 64, 2, innocent, LcauArchiveFormat.ACTION_BLOCK_BREAK, 5, 0, 0, null, 0L));

    BurstCoalesceResult res = LcauLodCompactor.coalesceBurstActors(batch, 128);
    assertEquals(1, res.flaggedActorChunks());
    assertEquals(400, res.eventsCollapsed());
    assertEquals(2, res.events().size());
    assertTrue(res.events().stream().allMatch(e -> e.actorId() == innocent));
  }

  @Test
  void engineCompactLodSegmentsMergesWarmColdDropsColdSidecarsAndPreservesConflictParity(
      @TempDir Path dir) throws IOException {
    int alice = 1;
    int bob = 2;
    long day = LcauLodCompactor.TICKS_PER_DAY;
    long hour = LcauLodCompactor.TICKS_PER_HOUR;
    long now = 15L * day;

    try (LcauArchiveEngine engine =
        LcauArchiveEngine.openWritable(dir.resolve("lod-audit"), AuditConfig.defaults(), null)) {
      // 1. Cold segments (10 days ago, two segments in same day bucket):
      //    seg1: Alice spams (1,64,1) + breaks (3,64,3)
      //    seg2: Bob rebuilds (3,64,3) + Alice finishes net change on (2,64,2)
      long coldBase = 5L * day + 100L;
      engine.appendRegionEpoch(
          WORLD,
          0,
          0,
          List.of(
              new AuditEvent(coldBase, WORLD, 1, 64, 1, alice, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, null, 0L),
              new AuditEvent(coldBase + 1, WORLD, 1, 64, 1, alice, LcauArchiveFormat.ACTION_BLOCK_BREAK, 4, 0, 0, null, 0L),
              new AuditEvent(coldBase + 2, WORLD, 3, 64, 3, alice, LcauArchiveFormat.ACTION_BLOCK_BREAK, 1, 0, 0, null, 0L)),
          0L,
          0L);
      engine.appendRegionEpoch(
          WORLD,
          0,
          0,
          List.of(
              new AuditEvent(coldBase + hour, WORLD, 3, 64, 3, bob, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 57, 0, null, 0L),
              new AuditEvent(coldBase + hour + 1, WORLD, 2, 64, 2, alice, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 5, 0, null, 0L)),
          0L,
          0L);

      // 2. Warm segments (2 days ago, two segments in same 1h bucket)
      long warmBase = 13L * day + 100L;
      engine.appendRegionEpoch(
          WORLD,
          0,
          0,
          List.of(
              new AuditEvent(warmBase, WORLD, 5, 64, 5, alice, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, null, 0L)),
          0L,
          0L);
      engine.appendRegionEpoch(
          WORLD,
          0,
          0,
          List.of(
              new AuditEvent(warmBase + 500L, WORLD, 5, 64, 5, alice, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 4, 1, 0, null, 0L)),
          0L,
          0L);

      // 3. Hot segment (2 hours ago) — untouched in normal mode, folded in aggressive pressure mode
      long hotTick = now - 2L * hour;
      engine.appendRegionEpoch(
          WORLD,
          0,
          0,
          List.of(
              new AuditEvent(hotTick, WORLD, 7, 64, 7, alice, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, null, 0L),
              new AuditEvent(hotTick + 1, WORLD, 7, 64, 7, alice, LcauArchiveFormat.ACTION_BLOCK_BREAK, 4, 0, 0, null, 0L)),
          0L,
          0L);

      // Capture conflict-aware rollback plan BEFORE compaction
      RollbackPlan beforePlan =
          engine.planFilteredRollback(
              WORLD, Set.of(alice), Set.of(), 0, null, 0, 60, 0, 10, 70, 10, 0L, now, ConflictPolicy.PRESERVE_NEWER);

      // Normal LOD pass: merges 2 Cold segments -> 1 (dropping Cold .lcax), merges 2 Warm -> 1, leaves Hot untouched
      LodCompactionReport rep = engine.compactLodSegments(now, LodConfig.defaults(), false, 16);
      assertEquals(4, rep.segmentsReplaced());
      assertEquals(2, rep.segmentsWritten());
      assertTrue(rep.eventsAfter() < rep.eventsBefore());
      assertTrue(rep.sidecarsDropped() >= 1);
      assertEquals(3, engine.zoneEntries().size()); // 1 Cold + 1 Warm + 1 Hot
      assertTrue(engine.verify().healthy());

      // Verify conflict-aware rollback parity after LOD compaction (Bob's contested edit at (3,64,3) still skipped)
      RollbackPlan afterPlan =
          engine.planFilteredRollback(
              WORLD, Set.of(alice), Set.of(), 0, null, 0, 60, 0, 10, 70, 10, 0L, now, ConflictPolicy.PRESERVE_NEWER);
      assertEquals(beforePlan.skippedNewerConflicts(), afterPlan.skippedNewerConflicts());
      assertEquals(1, afterPlan.skippedNewerConflicts());

      // Verify Cold segment has no .lcax sidecar on disk yet remains queryable via ZoneMap
      long coldSegId =
          engine.zoneEntries().stream()
              .filter(z -> z.maxTick() < 10L * day)
              .findFirst()
              .orElseThrow()
              .segmentId();
      assertFalse(Files.exists(dir.resolve("lod-audit/index").resolve(String.format("sidecar-%08d.lcax", coldSegId))));
      assertEquals(1, engine.inspectBlock(WORLD, 2, 64, 2, 0L, now, false).events().size());

      // Second normal pass is an idempotent 0-write no-op
      LodCompactionReport idle = engine.compactLodSegments(now, LodConfig.defaults(), false, 16);
      assertEquals(0, idle.segmentsReplaced());
      assertEquals(0, idle.segmentsWritten());

      // Aggressive pressure pass folds the 2h-old pure-thrash Hot segment completely to 0 events
      LodCompactionReport pressure = engine.compactLodSegments(now, LodConfig.defaults(), true, 16);
      assertEquals(1, pressure.segmentsReplaced());
      assertEquals(0, pressure.segmentsWritten());
      assertEquals(2, engine.zoneEntries().size());
      assertTrue(engine.verify().healthy());
    }
  }
}
