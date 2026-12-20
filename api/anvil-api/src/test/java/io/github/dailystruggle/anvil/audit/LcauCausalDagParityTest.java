package io.github.dailystruggle.anvil.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.LcauArchiveEngine.AppendReport;
import io.github.dailystruggle.anvil.audit.LcauArchiveEngine.RollbackPlan;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.CaptureMode;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.CauseKind;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.ConflictPolicy;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauCorruptionException;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.SidecarMode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 verification suite for {@code goldleaf-ADR-055} ({@code REQ-GL-STOR-011}):
 * exact canonical {@code SHA-256} parity across all 6 lifted Causal Action DAG kinds,
 * {@code COALESCED} churn netting, {@code SEC-DED} Zone Map 1-bit repair, conflict-aware
 * selective player &amp; {@code undoCause} rollbacks, {@code O(1)} segment purge, config bounds,
 * and single-writer fencing.
 */
@DisplayName("goldleaf-ADR-055 - Causal Action DAG SHA-256 parity, ZoneMap SEC-DED & rollback")
class LcauCausalDagParityTest {

  @Test
  void configBoundsAndEnumsFailClosed() throws Exception {
    AuditConfig defaults = AuditConfig.defaults();
    assertEquals(CaptureMode.STRICT, defaults.captureMode());
    assertEquals(CaptureMode.COALESCED, CaptureMode.parse("coalesced"));
    assertEquals(SidecarMode.EXACT_HASH, SidecarMode.parse("exact-hash"));
    assertEquals(ConflictPolicy.PRESERVE_NEWER, ConflictPolicy.parse("preserve-newer"));
    assertEquals(CauseKind.CAUSE_EXPLOSION, CauseKind.fromCode(2));

    assertThrows(IllegalArgumentException.class, () -> CaptureMode.parse("bad"));
    assertThrows(IllegalArgumentException.class, () -> SidecarMode.parse("bad"));
    assertThrows(IllegalArgumentException.class, () -> ConflictPolicy.parse("bad"));
    assertThrows(LcauCorruptionException.class, () -> CauseKind.fromCode(99));
    assertThrows(
        IllegalArgumentException.class,
        () -> new AuditConfig(CaptureMode.STRICT, true, 5000, 1024, 30, SidecarMode.BLOOM_4B, ConflictPolicy.PRESERVE_NEWER, false));
    assertThrows(
        IllegalArgumentException.class,
        () -> new AuditConfig(CaptureMode.STRICT, true, 4096, 128, 30, SidecarMode.BLOOM_4B, ConflictPolicy.PRESERVE_NEWER, false));
    assertThrows(
        IllegalArgumentException.class,
        () -> new AuditConfig(CaptureMode.STRICT, true, 4096, 1024, 0, SidecarMode.BLOOM_4B, ConflictPolicy.PRESERVE_NEWER, false));
  }

  @Test
  void causalDagLiftingPreservesExactCanonicalSha256AndCoalescingNetsChurn(@TempDir Path dir)
      throws IOException {
    List<AuditEvent> events = buildMixedSurvivalEvents();
    String expectedSha = LcauArchiveFormat.canonicalSha256(events);

    Path strictDir = dir.resolve("strict");
    try (LcauArchiveEngine engine =
        LcauArchiveEngine.openWritable(strictDir, AuditConfig.defaults(), null)) {
      // Concurrent writer fencing fails closed (AUDIT-07).
      assertThrows(
          IllegalStateException.class,
          () -> LcauArchiveEngine.openWritable(strictDir, AuditConfig.defaults(), null));

      AppendReport rep = engine.appendRegionEpoch("minecraft:overworld", 0, 0, events, 0L, 0L);
      assertEquals(events.size(), rep.eventsInput());
      assertTrue(rep.eventsLifted() > events.size() / 2, "Expected majority of burst events lifted");
      assertTrue(engine.metaPool().dedupHits() > 0, "Expected metadata deduplication");

      List<AuditEvent> decoded = engine.readAllEvents();
      assertEquals(events.size(), decoded.size());
      assertEquals(expectedSha, LcauArchiveFormat.canonicalSha256(decoded));
      assertEquals(events, decoded);

      LcauArchiveEngine.VerifyReport vr = engine.verify();
      assertTrue(vr.healthy(), "Faults: " + vr.faults());
      assertEquals(0, vr.forbiddenMagicDetections());
    }

    // Reopen read-only and verify ZoneMap SEC-DED 1-bit flip repair!
    Path zoneFile = strictDir.resolve("zone").resolve("zonemap.lcaz");
    byte[] zmBytes = Files.readAllBytes(zoneFile);
    // Header is magic(4)+ver(1)+pad(3)+varint(count=1)(1) = 9 bytes -> segId SEC-DED word starts at offset 9.
    zmBytes[9] ^= 0x08;
    Files.write(zoneFile, zmBytes);
    LcauZoneMap.LoadedZoneMap healedZm = LcauZoneMap.read(zoneFile);
    assertEquals(1, healedZm.entries().size());
    assertEquals(1L, healedZm.entries().get(0).segmentId());
    assertEquals(1, healedZm.secDedRepairs());

    // Coalesced mode cancels net-zero piston/water churn and nets hopper flows.
    Path coalDir = dir.resolve("coalesced");
    AuditConfig coalCfg =
        new AuditConfig(
            CaptureMode.COALESCED,
            false,
            4096,
            1024,
            30,
            SidecarMode.NONE,
            ConflictPolicy.PRESERVE_NEWER,
            false);
    try (LcauArchiveEngine coalEngine = LcauArchiveEngine.openWritable(coalDir, coalCfg, null)) {
      AppendReport rep = coalEngine.appendRegionEpoch("minecraft:overworld", 0, 0, events, 0L, 0L);
      assertTrue(
          rep.eventsInput() < events.size(),
          "Coalesced mode should cancel net-zero churn and net hopper transfers");
    }
  }

  @Test
  void conflictAwareSelectiveRollbackAndCausalUndoPreserveLaterInnocentEdits(@TempDir Path dir)
      throws IOException {
    int griefer = 7;
    int innocent = 42;
    long tntCauseId = 9001L;

    List<AuditEvent> epoch1 = new ArrayList<>();
    // Griefer detonates TNT (rootCauseId = 9001) breaking 6 blocks from stone(1) -> air(0).
    for (int i = 0; i < 6; i++) {
      epoch1.add(
          new AuditEvent(
              100L,
              "minecraft:overworld",
              10 + i,
              64,
              10,
              griefer,
              LcauArchiveFormat.ACTION_BLOCK_BREAK,
              1,
              0,
              0,
              new byte[0],
              tntCauseId));
    }
    // Griefer also steals 16 diamonds from chest at (10, 65, 10).
    epoch1.add(
        new AuditEvent(
            105L,
            "minecraft:overworld",
            10,
            65,
            10,
            griefer,
            LcauArchiveFormat.ACTION_CONTAINER_REMOVE,
            0,
            15,
            16,
            "diamond".getBytes(StandardCharsets.UTF_8),
            tntCauseId));

    // Later, innocent player builds oak_planks(4) on two of the griefed coordinates: (10,64,10) & (11,64,10).
    List<AuditEvent> epoch2 =
        List.of(
            new AuditEvent(
                200L,
                "minecraft:overworld",
                10,
                64,
                10,
                innocent,
                LcauArchiveFormat.ACTION_BLOCK_PLACE,
                0,
                4,
                0,
                new byte[0],
                0L),
            new AuditEvent(
                201L,
                "minecraft:overworld",
                11,
                64,
                10,
                innocent,
                LcauArchiveFormat.ACTION_BLOCK_PLACE,
                0,
                4,
                0,
                new byte[0],
                0L));

    try (LcauArchiveEngine engine = LcauArchiveEngine.openWritable(dir, AuditConfig.defaults(), null)) {
      engine.appendRegionEpoch("minecraft:overworld", 0, 0, epoch1, 0L, 0L);
      engine.appendRegionEpoch("minecraft:overworld", 0, 0, epoch2, 0L, 0L);

      // 1. undoCause(9001) under PRESERVE_NEWER skips the 2 innocent blocks and reverts the other 4.
      RollbackPlan undoPreserve =
          engine.planCausalUndo("minecraft:overworld", tntCauseId, ConflictPolicy.PRESERVE_NEWER);
      assertEquals(4, undoPreserve.voxelReverts().size());
      assertEquals(2, undoPreserve.skippedNewerConflicts());
      assertEquals(1, undoPreserve.matchedContainerEvents());
      for (LcauArchiveEngine.PlannedVoxelRevert r : undoPreserve.voxelReverts()) {
        assertTrue(r.x() >= 12 && r.x() <= 15, "Must not touch innocent blocks at x=10,11");
        assertEquals(1, r.targetState());
      }

      // 2. OVERWRITE_ALL reverts all 6 blocks.
      RollbackPlan undoOverwrite =
          engine.planCausalUndo("minecraft:overworld", tntCauseId, ConflictPolicy.OVERWRITE_ALL);
      assertEquals(6, undoOverwrite.voxelReverts().size());
      assertEquals(0, undoOverwrite.skippedNewerConflicts());

      // 3. planPlayerRollback for griefer matches exact conflict preservation.
      RollbackPlan playerPlan =
          engine.planPlayerRollback(
              "minecraft:overworld",
              griefer,
              0,
              60,
              0,
              20,
              70,
              20,
              0L,
              150L,
              ConflictPolicy.PRESERVE_NEWER);
      assertEquals(4, playerPlan.voxelReverts().size());
      assertEquals(2, playerPlan.skippedNewerConflicts());

      // 4. REPORT_ONLY emits 0 reverts while reporting conflicts.
      RollbackPlan reportOnly =
          engine.planCausalUndo("minecraft:overworld", tntCauseId, ConflictPolicy.REPORT_ONLY);
      assertEquals(0, reportOnly.voxelReverts().size());
      assertEquals(2, reportOnly.skippedNewerConflicts());

      // 5. O(1) retention segment purge deletes epoch 1 while keeping epoch 2 intact.
      int purged = engine.purgeSegmentsOlderThan(150L);
      assertEquals(1, purged);
      assertEquals(1, engine.zoneEntries().size());
      assertFalse(Files.exists(engine.dataSegmentPath(1L)));
      assertTrue(Files.exists(engine.dataSegmentPath(2L)));
      assertNotEquals(0, engine.lookupActor(innocent, 0L, 500L).events().size());
    }
  }

  private static List<AuditEvent> buildMixedSurvivalEvents() {
    List<AuditEvent> list = new ArrayList<>();
    byte[] chestMeta = "chest_item_nbt:diamond_sword".getBytes(StandardCharsets.UTF_8);
    byte[] signMeta = "Welcome to GoldLeaf".getBytes(StandardCharsets.UTF_8);
    // 1. CAUSE_BOX_FILL (WorldEdit fill of 8 oak_planks)
    for (int x = 0; x < 8; x++) {
      list.add(
          new AuditEvent(
              10L, "minecraft:overworld", x, 64, 0, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, new byte[0], 100L));
    }
    // 2. CAUSE_EXPLOSION (same tick break to air)
    for (int x = 0; x < 6; x++) {
      list.add(
          new AuditEvent(
              20L, "minecraft:overworld", x, 65, 1, 2, LcauArchiveFormat.ACTION_BLOCK_BREAK, 1, 0, 0, new byte[0], 101L));
    }
    // 3. CAUSE_WATER_CYCLE (net-zero oscillation)
    for (int i = 0; i < 4; i++) {
      int oldS = (i & 1) == 0 ? 0 : 9;
      int newS = (i & 1) == 0 ? 9 : 0;
      list.add(
          new AuditEvent(
              30L + i, "minecraft:overworld", 4, 64, 4, 3, LcauArchiveFormat.ACTION_BLOCK_CHANGE, oldS, newS, 0, new byte[0], 0L));
    }
    // 4. CAUSE_PISTON_OSC (net-zero oscillation)
    for (int i = 0; i < 4; i++) {
      int oldS = (i & 1) == 0 ? 1 : 5;
      int newS = (i & 1) == 0 ? 5 : 1;
      list.add(
          new AuditEvent(
              40L + i, "minecraft:overworld", 6, 64, 6, 4, LcauArchiveFormat.ACTION_BLOCK_CHANGE, oldS, newS, 0, new byte[0], 0L));
    }
    // 5. CAUSE_HOPPER_BURST (repeated container transfers with duplicated metadata)
    for (int i = 0; i < 6; i++) {
      list.add(
          new AuditEvent(
              50L + i, "minecraft:overworld", 8, 64, 8, 5, LcauArchiveFormat.ACTION_CONTAINER_ADD, 0, 15, 2, chestMeta, 102L));
    }
    // 6. CAUSE_STROKE (varied newState building stroke)
    for (int i = 0; i < 5; i++) {
      list.add(
          new AuditEvent(
              60L + i, "minecraft:overworld", i, 66, 2, 6, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 2 + i, 0, new byte[0], 103L));
    }
    // 7. Atomic sign + chat + command events
    list.add(
        new AuditEvent(
            70L, "minecraft:overworld", 2, 67, 2, 6, LcauArchiveFormat.ACTION_SIGN_EDIT, 0, 0, 0, signMeta, 0L));
    list.add(
        new AuditEvent(
            71L, "minecraft:overworld", 2, 67, 2, 6, LcauArchiveFormat.ACTION_CHAT, 0, 0, 0, "hello world".getBytes(StandardCharsets.UTF_8), 0L));
    list.add(
        new AuditEvent(
            72L, "minecraft:overworld", 2, 67, 2, 6, LcauArchiveFormat.ACTION_COMMAND, 0, 0, 0, "/goldleaf status".getBytes(StandardCharsets.UTF_8), 0L));
    return list;
  }

  @Test
  void failClosedGuardsRejectCorruptMetaZoneMapChunksAndReadOnlyWrites(@TempDir Path dir)
      throws IOException {
    // AuditEvent equals/hashCode coverage
    AuditEvent ev1 =
        new AuditEvent(
            1L, "w", 1, 2, 3, 4, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 1, 0, new byte[] {9}, 0L);
    AuditEvent ev2 =
        new AuditEvent(
            1L, "w", 1, 2, 3, 4, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 1, 0, new byte[] {9}, 0L);
    AuditEvent ev3 =
        new AuditEvent(
            2L, "w", 1, 2, 3, 4, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 1, 0, new byte[] {8}, 0L);
    assertEquals(ev1, ev2);
    assertEquals(ev1.hashCode(), ev2.hashCode());
    assertNotEquals(ev1, ev3);
    assertNotEquals(ev1, "not-an-event");

    // LcauMetaPool persistence, out-of-bounds, and CRC corruption checks
    Path metaDir = dir.resolve("meta");
    LcauMetaPool mp = new LcauMetaPool(metaDir);
    assertEquals(0, mp.intern(null));
    assertEquals(0, mp.intern(new byte[0]));
    int id = mp.intern("hello-meta".getBytes(StandardCharsets.UTF_8));
    assertEquals(1, mp.size());
    mp.flush();
    LcauMetaPool reloaded = new LcauMetaPool(metaDir);
    assertEquals(1, reloaded.size());
    assertThrows(LcauCorruptionException.class, () -> reloaded.resolve(-1));
    assertThrows(LcauCorruptionException.class, () -> reloaded.resolve(99));
    byte[] badMeta = Files.readAllBytes(reloaded.metaFile());
    badMeta[0] ^= 0x11;
    Files.write(reloaded.metaFile(), badMeta);
    assertThrows(LcauCorruptionException.class, () -> new LcauMetaPool(metaDir));

    // LcauZoneMap DED & invalid mask checks
    assertThrows(
        IllegalArgumentException.class,
        () -> new LcauZoneMap.ZoneEntry(1L, "w", 0, 0, 1L, 0L, 1L, new long[4], 0L, 0L, 0, 0, 0L, 0L));
    Path zFile = dir.resolve("zonemap.lcaz");
    LcauZoneMap.ZoneEntry ze =
        new LcauZoneMap.ZoneEntry(
            1L,
            "w",
            0,
            0,
            1L,
            10L,
            20L,
            new long[16],
            LcauArchiveFormat.bloomBit64(5),
            LcauArchiveFormat.bloomBit64(9),
            1,
            1234,
            0L,
            0L);
    assertTrue(ze.mayContainMaterial(9));
    LcauZoneMap.write(zFile, List.of(ze));
    byte[] zRaw = Files.readAllBytes(zFile);
    zRaw[9] ^= 0x03; // double-bit DED error in segmentId word
    Files.write(zFile, zRaw);
    assertThrows(LcauCorruptionException.class, () -> LcauZoneMap.read(zFile));

    // CausalAstCodec corruption checks
    assertThrows(
        LcauCorruptionException.class,
        () -> CausalAstCodec.decodeChunkBlock("w", new byte[10], mp, null));
    byte[] badChunk = new byte[64];
    assertThrows(
        LcauCorruptionException.class,
        () -> CausalAstCodec.decodeChunkBlock("w", badChunk, mp, null));

    // Read-only engine rejects writes, empty batch is no-op, missing segment flagged by verify()
    Path arch = dir.resolve("arch");
    try (LcauArchiveEngine w = LcauArchiveEngine.openWritable(arch, AuditConfig.defaults(), null)) {
      assertEquals(0, w.appendRegionEpoch("minecraft:overworld", 0, 0, List.of(), 0L, 0L).eventsInput());
      w.appendRegionEpoch("minecraft:overworld", 0, 0, List.of(ev1), 0L, 0L);
    }
    Files.delete(arch.resolve("data").resolve("seg-0000000001.lcau"));
    LcauArchiveEngine ro = LcauArchiveEngine.openReadOnly(arch, AuditConfig.defaults(), null);
    try {
      assertThrows(
          IllegalStateException.class,
          () -> ro.appendRegionEpoch("minecraft:overworld", 0, 0, List.of(ev1), 0L, 0L));
      assertFalse(ro.verify().healthy());
    } finally {
      ro.close();
      ro.close();
    }
    assertThrows(IOException.class, ro::readAllEvents);
  }

  @Test
  void reservedFlagBit3FailsClosedAcrossAllDecoders(@TempDir Path dir) throws IOException {
    LcauMetaPool mp = new LcauMetaPool(dir.resolve("meta"));
    List<AuditEvent> events = buildMixedSurvivalEvents();
    byte[] valid =
        CausalAstCodec.encodeChunkBlock(
                "minecraft:overworld", 0, 0, events, CaptureMode.STRICT, mp, null)
            .bytes();
    assertEquals(0, valid[4] & 0x08, "Zero-LZ direct-access format must keep reserved bit 3 = 0");

    // Flip reserved bit 3 and re-sign CRC-32C so only the reserved-bit guard triggers.
    byte[] withReservedBit = valid.clone();
    withReservedBit[4] |= 0x08;
    int payloadLen = withReservedBit.length - 4;
    int crc = io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.crc32c(withReservedBit, 0, payloadLen);
    withReservedBit[payloadLen] = (byte) (crc & 0xFF);
    withReservedBit[payloadLen + 1] = (byte) ((crc >>> 8) & 0xFF);
    withReservedBit[payloadLen + 2] = (byte) ((crc >>> 16) & 0xFF);
    withReservedBit[payloadLen + 3] = (byte) ((crc >>> 24) & 0xFF);

    assertThrows(
        LcauCorruptionException.class,
        () -> CausalAstCodec.decodeChunkBlock("minecraft:overworld", withReservedBit, mp, null));
    assertThrows(
        LcauCorruptionException.class,
        () ->
            CausalAstCodec.decodeChunkBlockForCoord(
                "minecraft:overworld", withReservedBit, 0, 64, 0, 0L, Long.MAX_VALUE, mp, null, null));
    assertThrows(
        LcauCorruptionException.class,
        () ->
            CausalAstCodec.decodeChunkBlockForActor(
                "minecraft:overworld", withReservedBit, 1, 0L, Long.MAX_VALUE, mp, null, null));
    assertThrows(
        LcauCorruptionException.class,
        () ->
            CausalAstCodec.decodeChunkBlockForBox(
                "minecraft:overworld",
                withReservedBit,
                0,
                15,
                0,
                100,
                0,
                15,
                0L,
                Long.MAX_VALUE,
                mp,
                null,
                null));
    assertThrows(
        LcauCorruptionException.class,
        () ->
            CausalAstCodec.materializeInlineStateBridges(
                "minecraft:overworld", 0, 0, withReservedBit, mp, null));
  }

  @Test
  void predicatePushdownMatchesFullDecodeAcrossAllModesAndAstOpcodes(@TempDir Path dir)
      throws IOException {
    LcauMetaPool mp = new LcauMetaPool(dir.resolve("meta"));
    String world = "minecraft:overworld";

    // Case 1: MODE_CAUSAL_BITPACK covering all 8 AST opcodes in a negative chunk (-3, -2) with extreme Y (-64..319).
    int cx = -3;
    int cz = -2;
    int bx = cx << 4;
    int bz = cz << 4;
    List<AuditEvent> causalEvents = new ArrayList<>();
    // OP_BOX_FILL (2x2x2 = 8 events)
    for (int y = -64; y < -62; y++) {
      for (int z = 0; z < 2; z++) {
        for (int x = 0; x < 2; x++) {
          causalEvents.add(
              new AuditEvent(
                  10L, world, bx + x, y, bz + z, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, new byte[0], 100L));
        }
      }
    }
    // OP_RAY_STROKE (const dt, 5 events)
    for (int i = 0; i < 5; i++) {
      causalEvents.add(
          new AuditEvent(
              20L + i * 2L, world, bx + 2 + i, 64 + i, bz + 3, 2, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 7, 0, new byte[0], 101L));
    }
    // OP_PISTON_OSC (6 events at fixed coord)
    for (int i = 0; i < 6; i++) {
      int o = (i & 1) == 0 ? 1 : 5;
      int n = (i & 1) == 0 ? 5 : 1;
      causalEvents.add(
          new AuditEvent(
              40L + i, world, bx + 8, 70, bz + 8, 3, LcauArchiveFormat.ACTION_BLOCK_CHANGE, o, n, 0, new byte[0], 0L));
    }
    // OP_WATER_MIRROR (forward spread + reverse recede, k = 4 -> 8 events)
    for (int j = 0; j < 4; j++) {
      causalEvents.add(
          new AuditEvent(
              60L + j, world, bx + 4 + j, 80, bz + 4, 4, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 0, 9, 0, new byte[0], 0L));
    }
    for (int j = 0; j < 4; j++) {
      int src = 3 - j;
      causalEvents.add(
          new AuditEvent(
              70L + j, world, bx + 4 + src, 80, bz + 4, 4, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 9, 0, 0, new byte[0], 0L));
    }
    // OP_FIXED_POS_BURST (5 events)
    byte[] hopperMeta = "hopper_iron".getBytes(StandardCharsets.UTF_8);
    for (int i = 0; i < 5; i++) {
      causalEvents.add(
          new AuditEvent(
              90L + i, world, bx + 10, 90, bz + 10, 5, LcauArchiveFormat.ACTION_CONTAINER_ADD, 0, 12, 3, hopperMeta, 102L));
    }
    // OP_BOX_BITMASK (dense 3D cluster with holes, 6 events)
    int[][] crater = {{0, 0, 0}, {1, 0, 0}, {2, 0, 0}, {0, 0, 1}, {2, 0, 1}, {1, 1, 1}};
    for (int[] c : crater) {
      causalEvents.add(
          new AuditEvent(
              110L, world, bx + 11 + c[0], 100 + c[1], bz + 11 + c[2], 6, LcauArchiveFormat.ACTION_BLOCK_BREAK, 1, 0, 0, new byte[0], 103L));
    }
    // OP_LIFTED_RUN (varying states + non-ray positions, 4 events)
    for (int i = 0; i < 4; i++) {
      causalEvents.add(
          new AuditEvent(
              120L + i * 2L, world, bx + 1 + (i * 2), 120 + (i & 1), bz + 14 - i, 7, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 10 + i, 0, new byte[0], 104L));
    }
    // OP_ATOMIC at extreme max Y = 319
    causalEvents.add(
        new AuditEvent(
            150L, world, bx + 15, 319, bz + 15, 8, LcauArchiveFormat.ACTION_SIGN_EDIT, 0, 0, 0, "top".getBytes(StandardCharsets.UTF_8), 0L));

    // Case 2: MODE_COLUMNAR_BITPACK (pure uncorrelated random events).
    java.util.Random rng = new java.util.Random(42L);
    List<AuditEvent> columnarEvents = new ArrayList<>();
    long t = 1000L;
    for (int i = 0; i < 80; i++) {
      t += rng.nextInt(50);
      columnarEvents.add(
          new AuditEvent(
              t,
              world,
              bx + rng.nextInt(16),
              -64 + rng.nextInt(384),
              bz + rng.nextInt(16),
              1 + rng.nextInt(12),
              rng.nextInt(3),
              rng.nextInt(200),
              rng.nextInt(200),
              0,
              new byte[0],
              0L));
    }

    // Case 3: MODE_MICRO_INLINE (3 events) + empty chunk (0 events).
    List<AuditEvent> microEvents = causalEvents.subList(0, 3);
    List<AuditEvent> emptyEvents = List.of();

    for (List<AuditEvent> batch : List.of(causalEvents, columnarEvents, microEvents, emptyEvents)) {
      byte[] encoded =
          CausalAstCodec.encodeChunkBlock(world, cx, cz, batch, CaptureMode.STRICT, mp, null).bytes();
      List<AuditEvent> full = CausalAstCodec.decodeChunkBlock(world, encoded, mp, null);
      assertEquals(batch, full);

      // Verify coord pushdown for every touched coord, untouched coords, and narrow tick windows.
      for (AuditEvent sample : full) {
        List<AuditEvent> expectedAllTicks =
            full.stream()
                .filter(e -> e.x() == sample.x() && e.y() == sample.y() && e.z() == sample.z())
                .toList();
        assertEquals(
            expectedAllTicks,
            CausalAstCodec.decodeChunkBlockForCoord(
                world, encoded, sample.x(), sample.y(), sample.z(), Long.MIN_VALUE, Long.MAX_VALUE, mp, null, null));

        long loT = sample.tick();
        long hiT = sample.tick() + 5L;
        List<AuditEvent> expectedWindow =
            expectedAllTicks.stream().filter(e -> e.tick() >= loT && e.tick() <= hiT).toList();
        assertEquals(
            expectedWindow,
            CausalAstCodec.decodeChunkBlockForCoord(
                world, encoded, sample.x(), sample.y(), sample.z(), loT, hiT, mp, null, null));
      }
      // Untouched coord inside chunk, wrong section, and outside chunk
      assertTrue(
          CausalAstCodec.decodeChunkBlockForCoord(
                  world, encoded, bx + 9, 200, bz + 9, Long.MIN_VALUE, Long.MAX_VALUE, mp, null, null)
              .isEmpty());
      assertTrue(
          CausalAstCodec.decodeChunkBlockForCoord(
                  world, encoded, 999, 64, 999, Long.MIN_VALUE, Long.MAX_VALUE, mp, null, null)
              .isEmpty());

      // Verify actor pushdown for present & absent actors + narrow tick window.
      for (int actorId = 1; actorId <= 14; actorId++) {
        final int aid = actorId;
        List<AuditEvent> expectedActor = full.stream().filter(e -> e.actorId() == aid).toList();
        assertEquals(
            expectedActor,
            CausalAstCodec.decodeChunkBlockForActor(
                world, encoded, aid, Long.MIN_VALUE, Long.MAX_VALUE, mp, null, null));

        List<AuditEvent> expectedActorWindow =
            expectedActor.stream().filter(e -> e.tick() >= 40L && e.tick() <= 125L).toList();
        assertEquals(
            expectedActorWindow,
            CausalAstCodec.decodeChunkBlockForActor(
                world, encoded, aid, 40L, 125L, mp, null, null));
      }

      // Verify box pushdown for overlapping and disjoint boxes.
      List<AuditEvent> expectedBox =
          full.stream()
              .filter(
                  e ->
                      e.x() >= bx + 2
                          && e.x() <= bx + 12
                          && e.y() >= 60
                          && e.y() <= 110
                          && e.z() >= bz + 2
                          && e.z() <= bz + 12)
              .toList();
      assertEquals(
          expectedBox,
          CausalAstCodec.decodeChunkBlockForBox(
              world,
              encoded,
              bx + 2,
              bx + 12,
              60,
              110,
              bz + 2,
              bz + 12,
              Long.MIN_VALUE,
              Long.MAX_VALUE,
              mp,
              null,
              null));
      assertTrue(
          CausalAstCodec.decodeChunkBlockForBox(
                  world, encoded, 500, 520, 0, 100, 500, 520, Long.MIN_VALUE, Long.MAX_VALUE, mp, null, null)
              .isEmpty());
    }
  }

  @Test
  void fourBitActionCodes8Through10RoundTripAcrossAllChunkModes(@TempDir Path dir) throws IOException {
    String world = "minecraft:overworld";
    LcauMetaPool mp = new LcauMetaPool(dir.resolve("meta4b"));
    byte[] villager = "minecraft:villager".getBytes(StandardCharsets.UTF_8);
    byte[] frame = "minecraft:item_frame".getBytes(StandardCharsets.UTF_8);
    byte[] painting = "minecraft:painting".getBytes(StandardCharsets.UTF_8);

    // 1. MODE_MICRO_INLINE (3 events)
    List<AuditEvent> micro =
        List.of(
            new AuditEvent(10L, world, 1, 64, 1, 1, LcauArchiveFormat.ACTION_ENTITY_KILL, 801, 0, 0, villager, 0L),
            new AuditEvent(11L, world, 2, 65, 2, 1, LcauArchiveFormat.ACTION_HANGING_PLACE, 0, 901, 0, frame, 0L),
            new AuditEvent(12L, world, 3, 66, 3, 2, LcauArchiveFormat.ACTION_HANGING_BREAK, 1001, 0, 0, painting, 0L));

    // 2. MODE_CAUSAL_BITPACK (lifted bursts + atomic)
    List<AuditEvent> causal = new ArrayList<>();
    for (int i = 0; i < 8; i++) {
      causal.add(
          new AuditEvent(
              20L + i, world, 4 + i, 64, 4, 3, LcauArchiveFormat.ACTION_ENTITY_KILL, 801, 0, 0, villager, 77L));
    }
    for (int i = 0; i < 6; i++) {
      causal.add(
          new AuditEvent(
              40L + i, world, 5, 65, 5, 4, LcauArchiveFormat.ACTION_HANGING_PLACE, 0, 901, 0, frame, 88L));
    }
    causal.add(new AuditEvent(60L, world, 9, 70, 9, 5, LcauArchiveFormat.ACTION_HANGING_BREAK, 1001, 0, 0, painting, 0L));

    // 3. MODE_COLUMNAR_BITPACK (uncorrelated random mix covering action codes 0..10)
    java.util.Random rng = new java.util.Random(1337L);
    List<AuditEvent> columnar = new ArrayList<>();
    long tick = 100L;
    for (int i = 0; i < 64; i++) {
      tick += 1 + rng.nextInt(30);
      int act = rng.nextInt(11);
      byte[] meta =
          act == LcauArchiveFormat.ACTION_ENTITY_KILL
              ? villager
              : (act == LcauArchiveFormat.ACTION_HANGING_PLACE
                  ? frame
                  : (act == LcauArchiveFormat.ACTION_HANGING_BREAK ? painting : new byte[0]));
      columnar.add(
          new AuditEvent(
              tick, world, rng.nextInt(16), 32 + rng.nextInt(96), rng.nextInt(16), 1 + rng.nextInt(8), act, rng.nextInt(50), rng.nextInt(50), 0, meta, 0L));
    }

    for (List<AuditEvent> batch : List.of(micro, causal, columnar)) {
      byte[] encoded =
          CausalAstCodec.encodeChunkBlock(world, 0, 0, batch, CaptureMode.STRICT, mp, null).bytes();
      List<AuditEvent> decoded = CausalAstCodec.decodeChunkBlock(world, encoded, mp, null);
      assertEquals(batch, decoded);
      for (AuditEvent sample : batch) {
        List<AuditEvent> byCoord =
            CausalAstCodec.decodeChunkBlockForCoord(
                world, encoded, sample.x(), sample.y(), sample.z(), Long.MIN_VALUE, Long.MAX_VALUE, mp, null, null);
        assertTrue(byCoord.contains(sample), "Missing event on coord pushdown for action=" + sample.action());
        List<AuditEvent> byActor =
            CausalAstCodec.decodeChunkBlockForActor(
                world, encoded, sample.actorId(), Long.MIN_VALUE, Long.MAX_VALUE, mp, null, null);
        assertTrue(byActor.contains(sample), "Missing event on actor pushdown for action=" + sample.action());
      }
    }
  }

  @Test
  void coalescedDurabilityRespectsFlushBatchKbAndSkipsCleanMetaPoolFlush(@TempDir Path dir)
      throws IOException {
    String world = "minecraft:overworld";
    AuditConfig cfg =
        new AuditConfig(
            CaptureMode.STRICT,
            false,
            4096,
            256,
            30,
            SidecarMode.BLOOM_4B,
            ConflictPolicy.PRESERVE_NEWER,
            false);
    Path root = dir.resolve("coalesced");
    List<AuditEvent> all = new ArrayList<>();
    try (LcauArchiveEngine eng = LcauArchiveEngine.openWritable(root, cfg, null)) {
      // Epoch 1 with a single meta entry writes meta.lcam once and stays below 256 KiB sync floor.
      List<AuditEvent> ep1 =
          List.of(
              new AuditEvent(
                  10L,
                  world,
                  4,
                  64,
                  4,
                  1,
                  LcauArchiveFormat.ACTION_CHAT,
                  0,
                  0,
                  0,
                  "hello".getBytes(StandardCharsets.UTF_8),
                  0L));
      all.addAll(ep1);
      eng.appendRegionEpoch(world, 0, 0, ep1, 0L, 0L);
      assertEquals(0L, eng.durableSyncCount(), "Small epoch below 256 KiB must defer fdatasync barrier");
      assertTrue(eng.pendingUnsyncedBytes() > 0L);
      assertFalse(eng.metaPool().isDirty());

      // Second epoch with zero new meta payloads must NOT rewrite meta.lcam on disk.
      java.nio.file.attribute.FileTime metaMtimeAfterEp1 =
          Files.getLastModifiedTime(eng.metaPool().metaFile());
      List<AuditEvent> ep2 =
          List.of(
              new AuditEvent(
                  20L,
                  world,
                  5,
                  64,
                  5,
                  1,
                  LcauArchiveFormat.ACTION_BLOCK_PLACE,
                  0,
                  1,
                  1,
                  new byte[0],
                  0L));
      all.addAll(ep2);
      eng.appendRegionEpoch(world, 0, 0, ep2, 0L, 0L);
      assertEquals(
          metaMtimeAfterEp1,
          Files.getLastModifiedTime(eng.metaPool().metaFile()),
          "Clean LcauMetaPool must skip rewriting meta.lcam");
      assertEquals(0L, eng.durableSyncCount());

      // External reader sees atomically renamed epochs even before coalesced fdatasync fires.
      try (LcauArchiveEngine ro = LcauArchiveEngine.openReadOnly(root, cfg, null)) {
        assertEquals(
            LcauArchiveFormat.canonicalSha256(all),
            LcauArchiveFormat.canonicalSha256(ro.readAllEvents()));
      }

      // Explicit syncDurably() drains pending unsynced bytes in one coalesced barrier.
      eng.syncDurably();
      assertEquals(1L, eng.durableSyncCount());
      assertEquals(0L, eng.pendingUnsyncedBytes());
      // Second syncDurably() with zero pending writes is a no-op.
      eng.syncDurably();
      assertEquals(1L, eng.durableSyncCount());

      // Auto-sync trigger once buffered segment bytes reach flushBatchKb (256 KiB).
      java.util.Random rng = new java.util.Random(42L);
      for (int batchIdx = 0; batchIdx < 16 && eng.durableSyncCount() < 2L; batchIdx++) {
        List<AuditEvent> bigEp = new ArrayList<>(4096);
        for (int i = 0; i < 4096; i++) {
          bigEp.add(
              new AuditEvent(
                  100L + batchIdx * 5000L + i,
                  world,
                  rng.nextInt(16),
                  rng.nextInt(256) - 64,
                  rng.nextInt(16),
                  1 + rng.nextInt(16),
                  LcauArchiveFormat.ACTION_BLOCK_PLACE,
                  rng.nextInt(500),
                  rng.nextInt(500),
                  1,
                  new byte[0],
                  0L));
        }
        all.addAll(bigEp);
        eng.appendRegionEpoch(world, 0, 0, bigEp, 0L, 0L);
      }
      assertTrue(
          eng.durableSyncCount() >= 2L,
          "Crossing 256 KiB flushBatchKb must auto-trigger coalesced fdatasync");

      // Leave one final small unsynced epoch so close() exercises automatic shutdown sync.
      List<AuditEvent> tail =
          List.of(
              new AuditEvent(
                  999_999L,
                  world,
                  7,
                  64,
                  7,
                  1,
                  LcauArchiveFormat.ACTION_CHAT,
                  0,
                  0,
                  0,
                  "tail-meta".getBytes(StandardCharsets.UTF_8),
                  0L));
      all.addAll(tail);
      eng.appendRegionEpoch(world, 0, 0, tail, 0L, 0L);
      assertTrue(eng.pendingUnsyncedBytes() > 0L);
    }

    // Reopen after close and verify archive integrity and exact canonical SHA-256.
    try (LcauArchiveEngine ro = LcauArchiveEngine.openReadOnly(root, cfg, null)) {
      assertEquals(0, ro.verify().faults().size());
      assertEquals(
          LcauArchiveFormat.canonicalSha256(all),
          LcauArchiveFormat.canonicalSha256(ro.readAllEvents()));
    }
  }

  @Test
  void filteredRollbackSupportsMultiActorExclusionsActionMasksAndBlockPredicates(@TempDir Path dir)
      throws IOException {
    String world = "minecraft:overworld";
    int grieferA = 10;
    int grieferB = 11;
    int innocent = 12;
    int stateAir = 0;
    int stateStone = 1;
    int stateTnt = 46;
    int stateOakPlanks = 5;

    List<AuditEvent> events =
        List.of(
            // GrieferA places TNT at (1,64,1) and breaks stone at (2,64,1)
            new AuditEvent(
                10L, world, 1, 64, 1, grieferA, LcauArchiveFormat.ACTION_BLOCK_PLACE, stateAir, stateTnt, 0, new byte[0], 0L),
            new AuditEvent(
                11L, world, 2, 64, 1, grieferA, LcauArchiveFormat.ACTION_BLOCK_BREAK, stateStone, stateAir, 0, new byte[0], 0L),
            // GrieferB places TNT at (3,64,1) and oak planks at (4,64,1)
            new AuditEvent(
                12L, world, 3, 64, 1, grieferB, LcauArchiveFormat.ACTION_BLOCK_PLACE, stateAir, stateTnt, 0, new byte[0], 0L),
            new AuditEvent(
                13L, world, 4, 64, 1, grieferB, LcauArchiveFormat.ACTION_BLOCK_PLACE, stateAir, stateOakPlanks, 0, new byte[0], 0L),
            // Innocent later replaces (3,64,1) with stone -> preserve-newer conflict
            new AuditEvent(
                20L, world, 3, 64, 1, innocent, LcauArchiveFormat.ACTION_BLOCK_PLACE, stateTnt, stateStone, 0, new byte[0], 0L));

    try (LcauArchiveEngine engine =
        LcauArchiveEngine.openWritable(dir.resolve("filtered"), AuditConfig.defaults(), null)) {
      engine.appendRegionEpoch(world, 0, 0, events, 0L, 0L);

      // 1. Multi-actor (grieferA + grieferB) + actionMask(+block) + TNT-only filter:
      //    reverts (1,64,1), skips (3,64,1) due to innocent's newer edit, ignores break at (2,64,1) and planks at (4,64,1).
      RollbackPlan tntPlacePlan =
          engine.planFilteredRollback(
              world,
              java.util.Set.of(grieferA, grieferB),
              java.util.Set.of(),
              LcauArchiveFormat.actionBit(LcauArchiveFormat.ACTION_BLOCK_PLACE),
              e -> e.newState() == stateTnt || e.oldState() == stateTnt,
              0,
              60,
              0,
              10,
              70,
              10,
              0L,
              100L,
              ConflictPolicy.PRESERVE_NEWER);
      assertEquals(1, tntPlacePlan.voxelReverts().size());
      assertEquals(1, tntPlacePlan.voxelReverts().get(0).x());
      assertEquals(stateAir, tntPlacePlan.voxelReverts().get(0).targetState());
      assertEquals(1, tntPlacePlan.skippedNewerConflicts());

      // 2. Actor-less area rollback excluding innocent + composite ACTION_MASK_BLOCK + excluding oak planks:
      //    reverts (1,64,1) and (2,64,1); skips (3,64,1) conflict and excludes (4,64,1) oak planks.
      RollbackPlan areaExcludePlan =
          engine.planFilteredRollback(
              world,
              java.util.Set.of(),
              java.util.Set.of(innocent),
              LcauArchiveFormat.ACTION_MASK_BLOCK,
              e -> e.newState() != stateOakPlanks && e.oldState() != stateOakPlanks,
              0,
              60,
              0,
              10,
              70,
              10,
              0L,
              100L,
              ConflictPolicy.PRESERVE_NEWER);
      assertEquals(2, areaExcludePlan.voxelReverts().size());
      assertEquals(1, areaExcludePlan.skippedNewerConflicts());

      // 3. Same query under OVERWRITE_ALL reverts contested (3,64,1) as well.
      RollbackPlan overwritePlan =
          engine.planFilteredRollback(
              world,
              java.util.Set.of(grieferA, grieferB),
              java.util.Set.of(),
              LcauArchiveFormat.actionBit(LcauArchiveFormat.ACTION_BLOCK_PLACE),
              e -> e.newState() == stateTnt,
              0,
              60,
              0,
              10,
              70,
              10,
              0L,
              100L,
              ConflictPolicy.OVERWRITE_ALL);
      assertEquals(2, overwritePlan.voxelReverts().size());
      assertEquals(0, overwritePlan.skippedNewerConflicts());
    }
  }

  @Test
  void plannedContainerDeltasNetPerItemCancelZeroAndRespectConflictPolicy(@TempDir Path dir)
      throws IOException {
    final String world = "minecraft:overworld";
    final int griefer = 1;
    final int innocent = 2;
    final int itemDiamond = 777;
    final int itemEmerald = 778;
    final int itemDirt = 779;

    List<AuditEvent> events =
        List.of(
            // Chest A (2,64,2): griefer steals 10 diamonds, adds 3 diamonds back -> net inverse +7
            // and adds 5 dirt -> net inverse -5; steals 4 emeralds and adds 4 emeralds -> net 0 (cancelled)
            new AuditEvent(
                10L, world, 2, 64, 2, griefer, LcauArchiveFormat.ACTION_CONTAINER_REMOVE, itemDiamond, 0, 10, new byte[0], 0L),
            new AuditEvent(
                11L, world, 2, 64, 2, griefer, LcauArchiveFormat.ACTION_CONTAINER_ADD, itemDiamond, 0, 3, new byte[0], 0L),
            new AuditEvent(
                12L, world, 2, 64, 2, griefer, LcauArchiveFormat.ACTION_CONTAINER_ADD, itemDirt, 0, 5, new byte[0], 0L),
            new AuditEvent(
                13L, world, 2, 64, 2, griefer, LcauArchiveFormat.ACTION_CONTAINER_REMOVE, itemEmerald, 0, 4, new byte[0], 0L),
            new AuditEvent(
                14L, world, 2, 64, 2, griefer, LcauArchiveFormat.ACTION_CONTAINER_ADD, itemEmerald, 0, 4, new byte[0], 0L),
            // Chest B (4,64,4): griefer steals 6 diamonds, then innocent modifies chest later
            new AuditEvent(
                15L, world, 4, 64, 4, griefer, LcauArchiveFormat.ACTION_CONTAINER_REMOVE, itemDiamond, 0, 6, new byte[0], 0L),
            new AuditEvent(
                20L, world, 4, 64, 4, innocent, LcauArchiveFormat.ACTION_CONTAINER_ADD, itemDiamond, 0, 2, new byte[0], 0L));

    try (LcauArchiveEngine engine =
        LcauArchiveEngine.openWritable(dir.resolve("container-deltas"), AuditConfig.defaults(), null)) {
      engine.appendRegionEpoch(world, 0, 0, events, 0L, 0L);

      RollbackPlan preservePlan =
          engine.planFilteredRollback(
              world,
              java.util.Set.of(griefer),
              java.util.Set.of(),
              LcauArchiveFormat.ACTION_MASK_CONTAINER,
              null,
              0,
              60,
              0,
              10,
              70,
              10,
              0L,
              100L,
              ConflictPolicy.PRESERVE_NEWER);
      assertEquals(6, preservePlan.matchedContainerEvents());
      assertEquals(1, preservePlan.skippedNewerConflicts());
      assertEquals(2, preservePlan.containerDeltas().size());
      assertTrue(
          preservePlan.containerDeltas().contains(new LcauArchiveEngine.PlannedContainerDelta(2, 64, 2, itemDiamond, 7)));
      assertTrue(
          preservePlan.containerDeltas().contains(new LcauArchiveEngine.PlannedContainerDelta(2, 64, 2, itemDirt, -5)));

      RollbackPlan overwritePlan =
          engine.planFilteredRollback(
              world,
              java.util.Set.of(griefer),
              java.util.Set.of(),
              LcauArchiveFormat.ACTION_MASK_CONTAINER,
              null,
              0,
              60,
              0,
              10,
              70,
              10,
              0L,
              100L,
              ConflictPolicy.OVERWRITE_ALL);
      assertEquals(0, overwritePlan.skippedNewerConflicts());
      assertEquals(3, overwritePlan.containerDeltas().size());
      assertTrue(
          overwritePlan.containerDeltas().contains(new LcauArchiveEngine.PlannedContainerDelta(4, 64, 4, itemDiamond, 6)));

      // REPORT_ONLY counts conflicts without emitting container deltas, and null include/exclude + out-of-box coords filter cleanly
      RollbackPlan reportOnlyPlan =
          engine.planFilteredRollback(
              world,
              null,
              null,
              0,
              null,
              3,
              64,
              3,
              5,
              64,
              5,
              15L,
              19L,
              ConflictPolicy.REPORT_ONLY);
      assertEquals(0, reportOnlyPlan.containerDeltas().size());
      assertEquals(1, reportOnlyPlan.skippedNewerConflicts());
    }
  }
}
