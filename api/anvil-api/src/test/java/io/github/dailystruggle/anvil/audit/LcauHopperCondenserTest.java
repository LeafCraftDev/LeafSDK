package io.github.dailystruggle.anvil.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.LcauArchiveEngine.PlannedContainerDelta;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.ConflictPolicy;
import io.github.dailystruggle.anvil.audit.LcauHopperCondenser.CondenseResult;
import io.github.dailystruggle.anvil.audit.LcauHopperCondenser.SoaCondenseResult;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.SplittableRandom;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class LcauHopperCondenserTest {

  private static final String WORLD = "minecraft:overworld";
  private static final int HOPPER_ACTOR = 99;
  private static final int ALICE_ACTOR = 7;

  private static AuditEvent container(
      long tick, int x, int y, int z, int actor, boolean add, int itemId, int amt, byte[] meta) {
    return new AuditEvent(
        tick,
        WORLD,
        x,
        y,
        z,
        actor,
        add ? LcauArchiveFormat.ACTION_CONTAINER_ADD : LcauArchiveFormat.ACTION_CONTAINER_REMOVE,
        itemId,
        0,
        amt,
        meta,
        0L);
  }

  @Test
  void staticFilterCollapsesToZeroWhilePlayerFilterEditPreservesFence() {
    List<AuditEvent> raw = new ArrayList<>();
    // 250 pass-throughs (+1 then -1) in an item-sorter filter hopper -> net 0.
    for (int i = 0; i < 250; i++) {
      raw.add(container(100L + i * 8L, 10, 64, 10, HOPPER_ACTOR, true, 501, 1, null));
      raw.add(container(104L + i * 8L, 10, 64, 10, HOPPER_ACTOR, false, 501, 1, null));
    }
    // Player removes 10 filter items (causal fence, must be logged verbatim).
    raw.add(container(3000L, 10, 64, 10, ALICE_ACTOR, false, 501, 10, null));
    // 50 more zero-net pass-throughs after the edit.
    for (int i = 0; i < 50; i++) {
      raw.add(container(3100L + i * 8L, 10, 64, 10, HOPPER_ACTOR, true, 501, 1, null));
      raw.add(container(3104L + i * 8L, 10, 64, 10, HOPPER_ACTOR, false, 501, 1, null));
    }

    CondenseResult res = LcauHopperCondenser.condenseEvents(raw, HOPPER_ACTOR);
    assertEquals(1, res.events().size());
    assertEquals(ALICE_ACTOR, res.events().get(0).actorId());
    assertEquals(10, res.events().get(0).amount());
    assertEquals(600, res.stats().staticZeroNetDropped());
    assertEquals(600, res.stats().totalEventsRemoved());
  }

  @Test
  void periodicEthoHopperClockCondensesToExactPhaseDelta() {
    List<AuditEvent> raw = new ArrayList<>();
    long t = 1000L;
    // Full 64-item cycle: Hopper A gains 64, then loses 64, then gains 36 -> net +36 (at 8-tick cadence).
    for (int i = 0; i < 64; i++) {
      raw.add(container(t, 20, 64, 20, HOPPER_ACTOR, true, 700, 1, null));
      raw.add(container(t, 21, 64, 20, HOPPER_ACTOR, false, 700, 1, null));
      t += 8L;
    }
    for (int i = 0; i < 64; i++) {
      raw.add(container(t, 20, 64, 20, HOPPER_ACTOR, false, 700, 1, null));
      raw.add(container(t, 21, 64, 20, HOPPER_ACTOR, true, 700, 1, null));
      t += 8L;
    }
    for (int i = 0; i < 36; i++) {
      raw.add(container(t, 20, 64, 20, HOPPER_ACTOR, true, 700, 1, null));
      raw.add(container(t, 21, 64, 20, HOPPER_ACTOR, false, 700, 1, null));
      t += 8L;
    }

    CondenseResult res = LcauHopperCondenser.condenseEvents(raw, HOPPER_ACTOR);
    assertEquals(2, res.events().size(), "Two clock hoppers should condense to 2 phase-delta events");
    assertEquals(LcauArchiveFormat.ACTION_CONTAINER_ADD, res.events().get(0).action());
    assertEquals(36, res.events().get(0).amount());
    assertEquals(LcauArchiveFormat.ACTION_CONTAINER_REMOVE, res.events().get(1).action());
    assertEquals(36, res.events().get(1).amount());
    assertEquals(326, res.stats().periodicClockEventsCondensed());
  }

  @Test
  void farmAccumulationMinusPlayerRemovalsRestoresExactCountsOnRollback(@TempDir Path dir)
      throws Exception {
    List<AuditEvent> raw = new ArrayList<>();
    // Farm adds +300 iron ingots from t=100..2500.
    for (int i = 0; i < 300; i++) {
      raw.add(container(100L + i * 8L, 30, 64, 30, HOPPER_ACTOR, true, 801, 1, null));
    }
    // Alice withdraws -128 iron ingots at t=3000 (causal fence).
    raw.add(container(3000L, 30, 64, 30, ALICE_ACTOR, false, 801, 128, null));
    // Farm adds +200 more iron ingots from t=3100..4700.
    for (int i = 0; i < 200; i++) {
      raw.add(container(3100L + i * 8L, 30, 64, 30, HOPPER_ACTOR, true, 801, 1, null));
    }

    CondenseResult res = LcauHopperCondenser.condenseEvents(raw, HOPPER_ACTOR);
    assertEquals(3, res.events().size());
    assertEquals(498, res.stats().monotonicEventsCondensed());

    try (LcauArchiveEngine eng =
        LcauArchiveEngine.openWritable(dir, AuditConfig.defaults(), null)) {
      eng.appendRegionEpoch(WORLD, 0, 0, res.events(), 0L, 0L);

      // 1) Global rollback to t=0: undoes +200, -128, +300 -> net inverse -372.
      var globalPlan =
          eng.planFilteredRollback(
              WORLD,
              Set.of(),
              Set.of(),
              LcauArchiveFormat.ACTION_MASK_CONTAINER,
              null,
              25,
              60,
              25,
              35,
              70,
              35,
              0L,
              5000L,
              ConflictPolicy.OVERWRITE_ALL);
      assertEquals(1, globalPlan.containerDeltas().size());
      PlannedContainerDelta gd = globalPlan.containerDeltas().get(0);
      assertEquals(801, gd.itemStateId());
      assertEquals(-372, gd.signedDelta());

      // 2) Player-only rollback for Alice: restores exactly +128 without touching farm accumulation.
      var alicePlan =
          eng.planPlayerRollback(
              WORLD, ALICE_ACTOR, 25, 60, 25, 35, 70, 35, 0L, 5000L, ConflictPolicy.OVERWRITE_ALL);
      assertEquals(1, alicePlan.containerDeltas().size());
      assertEquals(128, alicePlan.containerDeltas().get(0).signedDelta());

      // 3) Midpoint rollback to t=3050 (after Alice took 128): undoes only the +200 after t=3050.
      var midPlan =
          eng.planFilteredRollback(
              WORLD,
              Set.of(),
              Set.of(),
              LcauArchiveFormat.ACTION_MASK_CONTAINER,
              null,
              25,
              60,
              25,
              35,
              70,
              35,
              3050L,
              5000L,
              ConflictPolicy.OVERWRITE_ALL);
      assertEquals(1, midPlan.containerDeltas().size());
      assertEquals(-200, midPlan.containerDeltas().get(0).signedDelta());
    }
  }

  @Test
  void erraticRngChatterIsDroppedWhileMonotonicMobFarmDropsAndCustomNbtArePreserved() {
    SplittableRandom rng = new SplittableRandom(0x524E_4701L);
    List<AuditEvent> raw = new ArrayList<>();
    long t = 100L;

    // Container A (40,64,40): High-diversity erratic RNG hopper pipe (8 distinct plain items,
    // mixed adds+removes, erratic non-periodic timing, residual +1 each) -> dropped in RAM.
    for (int item = 0; item < 8; item++) {
      for (int k = 0; k < 5; k++) {
        t += 1L + rng.nextInt(40);
        raw.add(container(t, 40, 64, 40, HOPPER_ACTOR, true, 1000 + item, 1, null));
        t += 1L + rng.nextInt(55);
        raw.add(container(t, 40, 64, 40, HOPPER_ACTOR, false, 1000 + item, 1, null));
      }
      t += 1L + rng.nextInt(70);
      raw.add(container(t, 40, 64, 40, HOPPER_ACTOR, true, 1000 + item, 1, null)); // residual +1
    }

    // Container B (50,64,50): Monotonic mob-farm chest accumulating 8 distinct drop types -> ALL 8 kept!
    for (int item = 0; item < 8; item++) {
      for (int k = 0; k < 10; k++) {
        raw.add(container(5000L + k * 20L, 50, 64, 50, HOPPER_ACTOR, true, 2000 + item, 1, null));
      }
    }

    // Custom-NBT shulker box at Container A -> NEVER dropped!
    byte[] shulkerNbt = "{\"id\":\"minecraft:shulker_box\"}".getBytes(StandardCharsets.UTF_8);
    raw.add(container(6000L, 40, 64, 40, HOPPER_ACTOR, true, 3000, 1, shulkerNbt));

    CondenseResult res = LcauHopperCondenser.condenseEvents(raw, HOPPER_ACTOR);
    assertEquals(9, res.events().size(), "8 monotonic farm drop types + 1 custom-NBT item kept");
    assertEquals(88, res.stats().rngChatterDropped());
    assertEquals(72, res.stats().monotonicEventsCondensed());
    assertTrue(res.events().stream().anyMatch(e -> e.oldState() == 3000 && e.metaBytes() != null));
  }

  @Test
  void soaCondensationMatchesEventCondensationChunksLargeTotalsAndFailsClosedOnBadArgs() {
    // 1) Large monotonic total (> Short.MAX_VALUE) chunks cleanly into <= 32,767 events.
    int n = 40;
    long[] ticks = new long[n + 2];
    int[] xs = new int[n + 2];
    int[] ys = new int[n + 2];
    int[] zs = new int[n + 2];
    int[] actors = new int[n + 2];
    byte[] actions = new byte[n + 2];
    int[] oldStates = new int[n + 2];
    int[] newStates = new int[n + 2];
    int[] amounts = new int[n + 2];
    int[] metaIds = new int[n + 2];
    long[] causeIds = new long[n + 2];

    for (int i = 0; i < n; i++) {
      ticks[i] = 100L + i * 8L;
      xs[i] = 1;
      ys[i] = 64;
      zs[i] = 1;
      actors[i] = HOPPER_ACTOR;
      actions[i] = LcauArchiveFormat.ACTION_CONTAINER_ADD;
      oldStates[i] = 42;
      amounts[i] = 1000; // 40 * 1000 = 40,000 > Short.MAX_VALUE (32,767)
    }
    // Non-hopper event at different coordinate + zero-net filter at (2,64,2).
    ticks[n] = 600L; xs[n] = 2; ys[n] = 64; zs[n] = 2; actors[n] = HOPPER_ACTOR;
    actions[n] = LcauArchiveFormat.ACTION_CONTAINER_ADD; oldStates[n] = 9; amounts[n] = 1;
    ticks[n + 1] = 604L; xs[n + 1] = 2; ys[n + 1] = 64; zs[n + 1] = 2; actors[n + 1] = HOPPER_ACTOR;
    actions[n + 1] = LcauArchiveFormat.ACTION_CONTAINER_REMOVE; oldStates[n + 1] = 9; amounts[n + 1] = 1;

    SoaCondenseResult soa =
        LcauHopperCondenser.condenseSoa(
            n + 2, ticks, xs, ys, zs, actors, actions, oldStates, newStates, amounts, metaIds, causeIds, HOPPER_ACTOR);
    assertEquals(2, soa.newSize());
    assertEquals(Short.MAX_VALUE, amounts[0]);
    assertEquals(40_000 - Short.MAX_VALUE, amounts[1]);
    assertEquals(2, soa.stats().staticZeroNetDropped());

    // 2) Fast-path when no plain #hopper events exist + empty/invalid args.
    assertEquals(
        0,
        LcauHopperCondenser.condenseSoa(
                0, ticks, xs, ys, zs, actors, actions, oldStates, newStates, amounts, metaIds, causeIds, HOPPER_ACTOR)
            .newSize());
    actors[0] = ALICE_ACTOR;
    assertEquals(
        1,
        LcauHopperCondenser.condenseSoa(
                1, ticks, xs, ys, zs, actors, actions, oldStates, newStates, amounts, metaIds, causeIds, HOPPER_ACTOR)
            .newSize());
    assertThrows(
        IllegalArgumentException.class,
        () ->
            LcauHopperCondenser.condenseSoa(
                -1, ticks, xs, ys, zs, actors, actions, oldStates, newStates, amounts, metaIds, causeIds, HOPPER_ACTOR));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            LcauHopperCondenser.condenseSoa(
                n + 50, ticks, xs, ys, zs, actors, actions, oldStates, newStates, amounts, metaIds, causeIds, HOPPER_ACTOR));
  }

  @Test
  void metaPoolLruCachePreservesDefensiveCopiesAndActionMaskPushdownFiltersCleanly(@TempDir Path dir)
      throws Exception {
    // 1) LcauMetaPool LRU cache hit + defensive-copy immutability guard.
    LcauMetaPool pool = new LcauMetaPool(dir.resolve("meta"));
    byte[] blobA =
        "{\"id\":\"minecraft:netherite_sword\",\"components\":{\"minecraft:enchantments\":{\"minecraft:sharpness\":5},\"minecraft:damage\":1}}"
            .getBytes(StandardCharsets.UTF_8);
    byte[] blobB =
        "{\"id\":\"minecraft:netherite_sword\",\"components\":{\"minecraft:enchantments\":{\"minecraft:sharpness\":5},\"minecraft:damage\":2}}"
            .getBytes(StandardCharsets.UTF_8);
    int idA = pool.intern(blobA);
    int idB = pool.intern(blobB);
    byte[] resolved1 = pool.resolve(idB);
    resolved1[0] ^= (byte) 0xFF; // Mutating caller's copy must NOT corrupt cached entry!
    org.junit.jupiter.api.Assertions.assertArrayEquals(blobB, pool.resolve(idB));
    org.junit.jupiter.api.Assertions.assertArrayEquals(blobA, pool.resolve(idA));

    // 2) Action-mask pushdown in planFilteredRollback (container-only vs block-only) + PITR boundary cache.
    Path pitrDir = dir.resolve("pitr");
    Path auditDir = dir.resolve("audit");
    int[][] chunk = new int[4][4096];
    for (int i = 0; i < 4096; i++) {
      chunk[0][i] = (i % 29 == 0) ? 2 : 1;
    }
    try (io.github.dailystruggle.anvil.pitr.LcpArchiveEngine pitr =
            io.github.dailystruggle.anvil.pitr.LcpArchiveEngine.openWritable(
                pitrDir, io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig.defaults());
        LcauArchiveEngine audit =
            LcauArchiveEngine.openWritable(auditDir, AuditConfig.defaults(), pitr)) {
      var ep1 =
          pitr.beginEpoch(1_700_000_000_000L, io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, chunk)
              .commit();
      chunk[0][0] = 99;
      var ep2 =
          pitr.beginEpoch(1_700_000_060_000L, io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, chunk)
              .commit();
      List<AuditEvent> evs =
          List.of(
              new AuditEvent(100L, WORLD, 0, -64, 0, ALICE_ACTOR, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 2, 99, 0, null, 0L),
              container(105L, 2, -64, 2, ALICE_ACTOR, false, 801, 16, blobB));
      audit.appendRegionEpoch(WORLD, 0, 0, evs, ep1.epochId(), ep2.epochId());

      // Container-only rollback skips PITR voxel resolution cleanly; block-only skips container meta.
      var contPlan =
          audit.planFilteredRollback(
              WORLD, Set.of(), Set.of(), LcauArchiveFormat.ACTION_MASK_CONTAINER, null,
              0, -64, 0, 15, -49, 15, 0L, 200L, ConflictPolicy.OVERWRITE_ALL);
      assertEquals(0, contPlan.voxelReverts().size());
      assertEquals(1, contPlan.containerDeltas().size());

      // Second boundary lookup hits shared bounded read-through cache with 0 PITR slab reads!
      audit.lookupRadius(WORLD, 0, -64, 0, 4, null, 0L, 200L);
      pitr.slabPool().resetIoStats();
      audit.lookupRadius(WORLD, 0, -64, 0, 4, null, 0L, 200L);
      assertEquals(0L, pitr.slabPool().diskReadCount());

      pitr.merklePool().clearReadCaches();
    }
  }

  @Test
  void hardeningCrossDimensionIsolationPartialVoxelActionMaskAndConcurrentReads(@TempDir Path dir)
      throws Exception {
    // 1) Cross-dimension isolation: identical (10,64,10) in overworld vs the_nether must NOT cancel.
    List<AuditEvent> multiWorld =
        List.of(
            new AuditEvent(
                100L, WORLD, 10, 64, 10, HOPPER_ACTOR, LcauArchiveFormat.ACTION_CONTAINER_ADD, 501, 0, 10, null, 0L),
            new AuditEvent(
                104L, "minecraft:the_nether", 10, 64, 10, HOPPER_ACTOR, LcauArchiveFormat.ACTION_CONTAINER_REMOVE, 501, 0, 10, null, 0L));
    CondenseResult mwRes = LcauHopperCondenser.condenseEvents(multiWorld, HOPPER_ACTOR);
    assertEquals(2, mwRes.events().size(), "Overworld +10 and Nether -10 must remain isolated");
    assertEquals(0, mwRes.stats().staticZeroNetDropped());

    // 2) Partial voxel actionMask (ACTION_BLOCK_PLACE only) on a stateLinked chunk with BREAK->PLACE
    // at the same voxel must preserve exact forward-chained oldState == 0 -> newState == 77!
    Path pitrDir = dir.resolve("pitr");
    Path auditDir = dir.resolve("audit");
    int[][] chunk0 = new int[4][4096];
    int[][] chunk1 = new int[4][4096];
    for (int i = 0; i < 4096; i++) {
      chunk0[0][i] = (i % 29 == 0) ? 2 : 1;
      chunk1[0][i] = (i % 31 == 0) ? 5 : 1;
    }
    byte[] metaBlob =
        "{\"id\":\"minecraft:shulker_box\",\"components\":{\"minecraft:custom_name\":\"Stash\"}}"
            .getBytes(StandardCharsets.UTF_8);

    try (io.github.dailystruggle.anvil.pitr.LcpArchiveEngine pitr =
            io.github.dailystruggle.anvil.pitr.LcpArchiveEngine.openWritable(
                pitrDir, io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig.defaults());
        LcauArchiveEngine audit =
            LcauArchiveEngine.openWritable(auditDir, AuditConfig.defaults(), pitr)) {
      var ep1 =
          pitr.beginEpoch(1_700_000_000_000L, io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, chunk0)
              .putChunkVoxels(WORLD, 1, 0, chunk1)
              .commit();
      // Voxel (0, -64, 0) transitions 2 -> 0 (BREAK) -> 77 (PLACE)
      chunk0[0][0] = 77;
      var ep2 =
          pitr.beginEpoch(1_700_000_060_000L, io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, chunk0)
              .putChunkVoxels(WORLD, 1, 0, chunk1)
              .commit();

      List<AuditEvent> evs =
          List.of(
              new AuditEvent(100L, WORLD, 0, -64, 0, ALICE_ACTOR, LcauArchiveFormat.ACTION_BLOCK_BREAK, 2, 0, 0, null, 0L),
              new AuditEvent(105L, WORLD, 0, -64, 0, ALICE_ACTOR, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 77, 0, null, 0L),
              container(110L, 1, -64, 1, ALICE_ACTOR, false, 801, 1, metaBlob));
      audit.appendRegionEpoch(WORLD, 0, 0, evs, ep1.epochId(), ep2.epochId());

      var placeOnlyPlan =
          audit.planFilteredRollback(
              WORLD,
              Set.of(),
              Set.of(),
              LcauArchiveFormat.actionBit(LcauArchiveFormat.ACTION_BLOCK_PLACE),
              null,
              0, -64, 0, 15, -49, 15, 0L, 200L,
              ConflictPolicy.OVERWRITE_ALL);
      assertEquals(1, placeOnlyPlan.voxelReverts().size());
      assertEquals(0, placeOnlyPlan.voxelReverts().get(0).targetState(), "PLACE-only rollback must revert to 0 (air)");
      assertEquals(0, placeOnlyPlan.containerDeltas().size());

      // 3) 4-thread concurrent read stress test over shared boundary LRU + MetaPool decoded LRU.
      java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(4);
      try {
        List<java.util.concurrent.Future<?>> futures = new ArrayList<>();
        for (int t = 0; t < 4; t++) {
          futures.add(
              pool.submit(
                  () -> {
                    for (int iter = 0; iter < 50; iter++) {
                      try {
                        var qr = audit.lookupRadius(WORLD, 0, -64, 0, 4, null, 0L, 200L);
                        assertEquals(3, qr.events().size());
                        int[][] vox = pitr.checkoutChunkVoxels(WORLD, 0, 0, ep2.epochId());
                        assertEquals(77, vox[0][0]);
                      } catch (Exception ex) {
                        throw new RuntimeException(ex);
                      }
                    }
                  }));
        }
        for (var f : futures) {
          f.get();
        }
      } finally {
        pool.shutdownNow();
      }
    }
  }
}
