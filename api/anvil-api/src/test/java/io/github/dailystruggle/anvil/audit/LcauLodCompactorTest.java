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

  @Test
  void containerNettingAndRollbackPreservesDistinctItemMetadata(@TempDir Path dir)
      throws IOException {
    int alice = 1;
    byte[] enchantedMeta = "{\"minecraft:enchantments\":{\"levels\":{\"minecraft:efficiency\":5}}}".getBytes(StandardCharsets.UTF_8);
    List<AuditEvent> events =
        List.of(
            // Alice removes 1 enchanted pickaxe and adds 1 plain pickaxe of the SAME itemStateId (777)
            new AuditEvent(10L, WORLD, 4, 64, 4, alice, LcauArchiveFormat.ACTION_CONTAINER_REMOVE, 777, 0, 1, enchantedMeta, 0L),
            new AuditEvent(11L, WORLD, 4, 64, 4, alice, LcauArchiveFormat.ACTION_CONTAINER_ADD, 777, 0, 1, null, 0L));

    List<AuditEvent> folded = LcauLodCompactor.collapseActorSafe(events, LcauLodCompactor.TICKS_PER_HOUR);
    assertEquals(2, folded.size(), "Enchanted and plain stacks of the same item must not cancel each other");
    assertTrue(folded.stream().anyMatch(e -> java.util.Arrays.equals(enchantedMeta, e.metaBytes())));

    try (LcauArchiveEngine engine =
        LcauArchiveEngine.openWritable(dir.resolve("meta-rollback"), AuditConfig.defaults(), null)) {
      engine.appendRegionEpoch(WORLD, 0, 0, events, 0L, 0L);
      RollbackPlan plan =
          engine.planFilteredRollback(
              WORLD, Set.of(alice), Set.of(), 0, null, 0, 60, 0, 10, 70, 10, 0L, 100L, ConflictPolicy.PRESERVE_NEWER);
      assertEquals(2, plan.containerDeltas().size());
      assertTrue(
          plan.containerDeltas().stream()
              .anyMatch(d -> d.signedDelta() == 1 && java.util.Arrays.equals(enchantedMeta, d.metaBytes())));
      assertTrue(
          plan.containerDeltas().stream()
              .anyMatch(d -> d.signedDelta() == -1 && d.metaBytes().length == 0));
    }
  }

  @Test
  void blockEntityNbtPreservedAndTier2ProximalEntityKillsCollapseWhileTier1StaysExact(
      @TempDir Path dir) throws IOException {
    int alice = 1;
    java.util.LinkedHashMap<String, Object> chestTag = new java.util.LinkedHashMap<>();
    chestTag.put("id", "minecraft:chest");
    chestTag.put("x", 2);
    chestTag.put("y", 64);
    chestTag.put("z", 2);
    byte[] chestNbt = io.github.dailystruggle.anvil.Nbt.writeNamedRoot("", chestTag);

    java.util.LinkedHashMap<String, Object> villagerTag = new java.util.LinkedHashMap<>();
    villagerTag.put("id", "minecraft:villager");
    villagerTag.put("CustomName", "\"MendingBob\"");
    byte[] villagerNbt = io.github.dailystruggle.anvil.Nbt.writeNamedRoot("", villagerTag);

    List<AuditEvent> events = new java.util.ArrayList<>();
    // Broken chest carrying binary BlockEntity NBT
    events.add(
        new AuditEvent(
            10L, WORLD, 2, 64, 2, alice, LcauArchiveFormat.ACTION_BLOCK_BREAK, 12, 0, 0, chestNbt, 0L));
    // Tier 1 named villager kill with binary entity NBT
    events.add(
        new AuditEvent(
            11L, WORLD, 3, 64, 3, alice, LcauArchiveFormat.ACTION_ENTITY_KILL, 99, 0, 1, villagerNbt, 0L));
    // Hanging place & hanging break (both exact, never collapsed)
    events.add(
        new AuditEvent(
            12L, WORLD, 1, 64, 1, alice, LcauArchiveFormat.ACTION_HANGING_PLACE, 0, 88, 1, villagerNbt, 0L));
    events.add(
        new AuditEvent(
            13L, WORLD, 1, 65, 1, alice, LcauArchiveFormat.ACTION_HANGING_BREAK, 88, 0, 1, "minecraft:item_frame".getBytes(StandardCharsets.UTF_8), 0L));
    // Tier 2: 25 unnamed zombie kills inside the same 4x4x4 octant (x=4..7, y=64..67, z=4..7)
    byte[] zombieSpec = "minecraft:zombie".getBytes(StandardCharsets.UTF_8);
    for (int i = 0; i < 25; i++) {
      events.add(
          new AuditEvent(
              20L + i,
              WORLD,
              4 + (i % 4),
              64,
              4 + ((i / 4) % 4),
              alice,
              LcauArchiveFormat.ACTION_ENTITY_KILL,
              55,
              0,
              1,
              zombieSpec,
              0L));
    }

    List<AuditEvent> folded =
        LcauLodCompactor.collapseActorSafe(events, LcauLodCompactor.TICKS_PER_HOUR);
    // 1 chest break + 1 Tier-1 villager + 2 hanging + 1 collapsed Tier-2 zombie group (count=25) = 5 events
    assertEquals(5, folded.size(), "Expected 25 proximal unnamed zombie kills to collapse to 1 event");
    assertTrue(
        folded.stream()
            .anyMatch(
                e ->
                    e.action() == LcauArchiveFormat.ACTION_ENTITY_KILL
                        && e.oldState() == 55
                        && e.amount() == 25));

    try (LcauArchiveEngine engine =
        LcauArchiveEngine.openWritable(dir.resolve("entity-be-plan"), AuditConfig.defaults(), null)) {
      engine.appendRegionEpoch(WORLD, 0, 0, events, 0L, 0L);
      RollbackPlan plan =
          engine.planFilteredRollback(
              WORLD,
              Set.of(alice),
              Set.of(),
              0,
              null,
              0,
              60,
              0,
              10,
              70,
              10,
              0L,
              200L,
              ConflictPolicy.PRESERVE_NEWER);
      assertEquals(1, plan.voxelReverts().size());
      assertTrue(java.util.Arrays.equals(chestNbt, plan.voxelReverts().get(0).restoreBlockEntityNbt()));
      assertEquals(4, plan.entityReverts().size(), "Expected 1 Tier-1 villager + 2 hanging + 1 collapsed Tier-2 zombie group");
      assertTrue(
          plan.entityReverts().stream()
              .anyMatch(er -> er.hasBinaryNbt() && java.util.Arrays.equals(villagerNbt, er.entityNbt())));
      assertTrue(
          plan.entityReverts().stream()
              .anyMatch(er -> er.action() == LcauArchiveFormat.ACTION_HANGING_PLACE && er.hasBinaryNbt()));
      assertTrue(
          plan.entityReverts().stream()
              .anyMatch(er -> er.action() == LcauArchiveFormat.ACTION_HANGING_BREAK && "minecraft:item_frame".equals(er.entityTypeSpec())));
      assertTrue(
          plan.entityReverts().stream()
              .anyMatch(
                  er ->
                      !er.hasBinaryNbt()
                          && "minecraft:zombie".equals(er.entityTypeSpec())
                          && er.count() == 25));
      // Verify legacy 5-arg PlannedVoxelRevert and 3-arg/4-arg RollbackPlan constructors
      assertEquals(0, new LcauArchiveEngine.PlannedVoxelRevert(0, 0, 0, 1, 2).restoreBlockEntityNbt().length);
      assertTrue(new RollbackPlan(List.of(), 0, 0).entityReverts().isEmpty());
      assertTrue(new RollbackPlan(List.of(), 0, 0, List.of()).entityReverts().isEmpty());
    }
  }

  @Test
  void frequencyCodedPeriodicCycleLiftsMultiBlockRedstoneClockLosslessly(@TempDir Path dir)
      throws IOException {
    // 8-event multi-block 4-repeater redstone clock cycling every 8 ticks for 500 cycles (4,000 events)
    int redstoneActor = 42;
    List<AuditEvent> clockEvents = new ArrayList<>(4000);
    int[][] coords = {{2, 64, 2}, {3, 64, 2}, {3, 64, 3}, {2, 64, 3}};
    for (int r = 0; r < 500; r++) {
      long base = 1000L + r * 8L;
      for (int c = 0; c < 4; c++) {
        // Repeater turns ON, then OFF 4 ticks later
        clockEvents.add(
            new AuditEvent(
                base + c * 2L,
                WORLD,
                coords[c][0],
                coords[c][1],
                coords[c][2],
                redstoneActor,
                LcauArchiveFormat.ACTION_BLOCK_CHANGE,
                100 + c,
                200 + c,
                0,
                null,
                0L));
        clockEvents.add(
            new AuditEvent(
                base + c * 2L + 1L,
                WORLD,
                coords[c][0],
                coords[c][1],
                coords[c][2],
                redstoneActor,
                LcauArchiveFormat.ACTION_BLOCK_CHANGE,
                200 + c,
                100 + c,
                0,
                null,
                0L));
      }
    }

    LcauMetaPool metaPool = new LcauMetaPool(dir.resolve("clock-meta"));
    CausalAstCodec.EncodedChunkBlock enc =
        CausalAstCodec.encodeChunkBlock(
            WORLD, 0, 0, clockEvents, LcauArchiveFormat.CaptureMode.STRICT, metaPool, null);
    assertEquals(4000, enc.stats().eventsLifted(), "All 4,000 redstone clock events must lift into PERIODIC_CYCLE");
    assertTrue(
        enc.bytes().length < 160,
        "Frequency-coded 4,000-event redstone clock should encode in < 160 bytes, got " + enc.bytes().length);

    // Exact bit-for-bit lossless decode round-trip
    List<AuditEvent> decoded = CausalAstCodec.decodeChunkBlock(WORLD, enc.bytes(), metaPool, null);
    assertEquals(clockEvents, decoded);

    // O(1) predicate pushdown: miss returns 0, hit returns exact 1,000 events at (3,64,2)
    assertTrue(
        CausalAstCodec.decodeChunkBlockForCoord(
                WORLD, enc.bytes(), 9, 64, 9, 0L, Long.MAX_VALUE, metaPool, null, null)
            .isEmpty());
    assertEquals(
        1000,
        CausalAstCodec.decodeChunkBlockForCoord(
                WORLD, enc.bytes(), 3, 64, 2, 0L, Long.MAX_VALUE, metaPool, null, null)
            .size());
  }
}
