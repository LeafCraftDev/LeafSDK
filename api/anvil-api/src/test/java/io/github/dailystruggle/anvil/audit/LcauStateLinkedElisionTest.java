package io.github.dailystruggle.anvil.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.LcauArchiveEngine.AppendReport;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.CaptureMode;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.ConflictPolicy;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.SidecarMode;
import io.github.dailystruggle.anvil.pitr.LcpArchiveEngine;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 verification suite for {@code goldleaf-ADR-055} ({@code REQ-GL-STOR-011}, {@code AUDIT-02}):
 * verifies exact canonical {@code SHA-256} replay under {@code goldleaf-ADR-054} Merkle boundary
 * state-linked elision (including multi-touch intra-epoch mutations and unrecorded silent state
 * transitions) plus safe inline bridge materialization prior to PITR epoch retention rollover.
 */
@DisplayName("goldleaf-ADR-055 - State-linked Merkle elision & inline bridge materialization")
class LcauStateLinkedElisionTest {

  @Test
  void stateLinkedElisionPreservesExactSha256AndMaterializesSafelyForRetention(@TempDir Path dir)
      throws IOException {
    Path pitrDir = dir.resolve("pitr");
    Path linkedAuditDir = dir.resolve("audit-linked");
    Path soloAuditDir = dir.resolve("audit-solo");

    int[][] startChunk = new int[8][4096];
    int[][] endChunk = new int[8][4096];
    for (int s = 0; s < 8; s++) {
      Arrays.fill(startChunk[s], s < 4 ? 1 : 0);
      Arrays.fill(endChunk[s], s < 4 ? 1 : 0);
    }

    // Build events in section 4 (y = 0..15, initial state = 0 air):
    // - 20 single-touch placements (start=0 -> end=4): BOTH oldState and newState elide cleanly!
    // - 1 multi-touch voxel (0 -> 4 -> 5 -> 6): first oldState elides via startRoot, middle oldStates
    //   elide via forward running state, final newState elides via endRoot!
    // - 1 unrecorded silent transition (start=0, event claims oldState=7 -> newState=8, endRoot=9):
    //   automatically writes inline bridge values instead of eliding!
    List<AuditEvent> events = new ArrayList<>();
    for (int i = 0; i < 20; i++) {
      int lx = i & 15;
      int lz = (i >>> 4) + 1;
      events.add(
          new AuditEvent(
              100L + i,
              "minecraft:overworld",
              lx,
              2,
              lz,
              10,
              LcauArchiveFormat.ACTION_BLOCK_PLACE,
              0,
              4,
              0,
              new byte[0],
              500L));
      endChunk[4][(2 << 8) | (lz << 4) | lx] = 4;
    }

    // Multi-touch coordinate (3, 5, 3)
    events.add(
        new AuditEvent(
            200L, "minecraft:overworld", 3, 5, 3, 10, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, new byte[0], 0L));
    events.add(
        new AuditEvent(
            201L, "minecraft:overworld", 3, 5, 3, 11, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 4, 5, 0, new byte[0], 0L));
    events.add(
        new AuditEvent(
            202L, "minecraft:overworld", 3, 5, 3, 12, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 5, 6, 0, new byte[0], 0L));
    endChunk[4][(5 << 8) | (3 << 4) | 3] = 6;

    // Silent unrecorded transition at (7, 5, 7): startChunk=0, event says 7->8, endChunk=9.
    events.add(
        new AuditEvent(
            210L, "minecraft:overworld", 7, 5, 7, 13, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 7, 8, 0, new byte[0], 0L));
    endChunk[4][(5 << 8) | (7 << 4) | 7] = 9;

    String expectedSha = LcauArchiveFormat.canonicalSha256(events);

    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(pitrDir, PitrConfig.defaults())) {
      pitr.beginEpoch(1000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, startChunk).commit();
      pitr.beginEpoch(2000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, endChunk).commit();

      AuditConfig linkedCfg =
          new AuditConfig(
              CaptureMode.STRICT,
              true,
              4096,
              1024,
              30,
              SidecarMode.BLOOM_4B,
              ConflictPolicy.PRESERVE_NEWER,
              false);
      AuditConfig soloCfg =
          new AuditConfig(
              CaptureMode.STRICT,
              false,
              4096,
              1024,
              30,
              SidecarMode.BLOOM_4B,
              ConflictPolicy.PRESERVE_NEWER,
              false);

      try (LcauArchiveEngine linked = LcauArchiveEngine.openWritable(linkedAuditDir, linkedCfg, pitr);
          LcauArchiveEngine solo = LcauArchiveEngine.openWritable(soloAuditDir, soloCfg, null)) {
        AppendReport linkedRep = linked.appendRegionEpoch("minecraft:overworld", 0, 0, events, 1L, 2L);
        AppendReport soloRep = solo.appendRegionEpoch("minecraft:overworld", 0, 0, events, 0L, 0L);

        assertTrue(linkedRep.oldStatesElided() >= 22, "Expected oldState elision via startRoot + forward chain");
        assertTrue(linkedRep.newStatesElided() >= 21, "Expected newState elision via endRoot");
        assertTrue(linkedRep.dataBytesWritten() <= soloRep.dataBytesWritten());

        // Exact SHA-256 parity while linked to PITR.
        List<AuditEvent> decodedLinked = linked.readAllEvents();
        assertEquals(expectedSha, LcauArchiveFormat.canonicalSha256(decodedLinked));
        assertEquals(events, decodedLinked);

        // Materialize inline state bridges before PITR epoch 1 is retired!
        int rewritten = linked.materializeStateBridgesForPitrEpoch(1L);
        assertEquals(1, rewritten);
      }
    }

    // Reopen audit archive COMPLETELY STANDALONE (linkedPitr = null) and prove SHA-256 stays exact!
    try (LcauArchiveEngine decoupled =
        LcauArchiveEngine.openReadOnly(linkedAuditDir, AuditConfig.defaults(), null)) {
      List<AuditEvent> decodedStandalone = decoupled.readAllEvents();
      assertEquals(expectedSha, LcauArchiveFormat.canonicalSha256(decodedStandalone));
      assertEquals(events, decodedStandalone);
      assertTrue(decoupled.verify().healthy());
    }
  }

  @Test
  void minimaxSoloFallbackNeverBloatsBurstChunksAndPreservesMerkleInspectSkipping(@TempDir Path dir)
      throws IOException {
    Path pitrDir = dir.resolve("pitr-burst");
    Path linkedAuditDir = dir.resolve("audit-linked-burst");
    Path soloAuditDir = dir.resolve("audit-solo-burst");

    int[][] startChunk = new int[8][4096];
    int[][] endChunk = new int[8][4096];
    for (int s = 0; s < 8; s++) {
      Arrays.fill(startChunk[s], s < 4 ? 1 : 0);
      Arrays.fill(endChunk[s], s < 4 ? 1 : 0);
    }

    // 8x4x8 = 256-voxel uniform cuboid fill (collapsed into 1 OP_BOX_FILL node): Solo has 0 PITR
    // header bytes and already collapses all states, so minimax must never make StateLinked larger.
    List<AuditEvent> events = new ArrayList<>();
    long tick = 1000L;
    for (int y = 0; y < 4; y++) {
      for (int z = 0; z < 8; z++) {
        for (int x = 0; x < 8; x++) {
          events.add(
              new AuditEvent(
                  tick,
                  "minecraft:overworld",
                  x,
                  y,
                  z,
                  10,
                  LcauArchiveFormat.ACTION_BLOCK_PLACE,
                  0,
                  4,
                  0,
                  new byte[0],
                  777L));
          endChunk[4][(y << 8) | (z << 4) | x] = 4;
        }
      }
    }
    String expectedSha = LcauArchiveFormat.canonicalSha256(events);

    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(pitrDir, PitrConfig.defaults())) {
      pitr.beginEpoch(1000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, startChunk).commit();
      pitr.beginEpoch(2000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, endChunk).commit();

      AuditConfig linkedCfg =
          new AuditConfig(
              CaptureMode.STRICT,
              true,
              4096,
              1024,
              30,
              SidecarMode.NONE,
              ConflictPolicy.PRESERVE_NEWER,
              false);
      AuditConfig soloCfg =
          new AuditConfig(
              CaptureMode.STRICT,
              false,
              4096,
              1024,
              30,
              SidecarMode.NONE,
              ConflictPolicy.PRESERVE_NEWER,
              false);

      try (LcauArchiveEngine linked = LcauArchiveEngine.openWritable(linkedAuditDir, linkedCfg, pitr);
          LcauArchiveEngine solo = LcauArchiveEngine.openWritable(soloAuditDir, soloCfg, null)) {
        AppendReport linkedRep = linked.appendRegionEpoch("minecraft:overworld", 0, 0, events, 1L, 2L);
        AppendReport soloRep = solo.appendRegionEpoch("minecraft:overworld", 0, 0, events, 0L, 0L);

        assertTrue(
            linkedRep.dataBytesWritten() <= soloRep.dataBytesWritten(),
            "Minimax StateLinked must never exceed Solo bytes: linked="
                + linkedRep.dataBytesWritten()
                + " solo="
                + soloRep.dataBytesWritten());

        // Even when chunk fell back to Solo, ZoneEntry retains PITR epoch IDs so Merkle-guided
        // point inspect on an untouched octant (12, 2, 12) skips the segment with 0 chunk decodes.
        LcauArchiveEngine.QueryResult untouched =
            linked.inspectBlock("minecraft:overworld", 12, 2, 12, 0L, Long.MAX_VALUE, true);
        assertEquals(0, untouched.events().size());
        assertEquals(1, untouched.chunksSkippedByMerkle());
        assertEquals(0, untouched.chunksDecoded());

        assertEquals(expectedSha, LcauArchiveFormat.canonicalSha256(linked.readAllEvents()));
        assertEquals(1, linked.materializeStateBridgesForPitrEpoch(1L));
      }
    }

    try (LcauArchiveEngine decoupled =
        LcauArchiveEngine.openReadOnly(linkedAuditDir, AuditConfig.defaults(), null)) {
      assertEquals(expectedSha, LcauArchiveFormat.canonicalSha256(decoupled.readAllEvents()));
      assertTrue(decoupled.verify().healthy());
    }
  }

  @Test
  void boundaryLookupContextBoundsSlabReadsAcrossManyDistinctVoxels(@TempDir Path dir)
      throws IOException {
    Path pitrDir = dir.resolve("pitr-io");
    Path linkedAuditDir = dir.resolve("audit-io");

    int[][] startChunk = new int[8][4096];
    int[][] endChunk = new int[8][4096];
    for (int s = 0; s < 8; s++) {
      Arrays.fill(startChunk[s], s < 4 ? 1 : 0);
      Arrays.fill(endChunk[s], s < 4 ? 1 : 0);
    }

    // 120 distinct scattered voxels with high state variety (states 2..41) inside one section so
    // StateLinked wins minimax and requires 120 start + 120 end boundary voxel resolutions on decode.
    List<AuditEvent> events = new ArrayList<>();
    for (int i = 0; i < 120; i++) {
      int lx = (i * 5) & 15;
      int lz = (i * 3 + (i / 16)) & 15;
      int ly = (i / 16) % 8;
      int pos = (ly << 8) | (lz << 4) | lx;
      int oldSt = 2 + (i % 20);
      int newSt = 22 + (i % 20);
      startChunk[4][pos] = oldSt;
      endChunk[4][pos] = newSt;
      events.add(
          new AuditEvent(
              500L + i * 3L,
              "minecraft:overworld",
              lx,
              ly,
              lz,
              1 + (i % 5),
              LcauArchiveFormat.ACTION_BLOCK_CHANGE,
              oldSt,
              newSt,
              0,
              new byte[0],
              0L));
    }
    String expectedSha = LcauArchiveFormat.canonicalSha256(events);

    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(pitrDir, PitrConfig.defaults())) {
      pitr.beginEpoch(1000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, startChunk).commit();
      pitr.beginEpoch(2000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, endChunk).commit();

      AuditConfig linkedCfg =
          new AuditConfig(
              CaptureMode.STRICT,
              true,
              4096,
              1024,
              30,
              SidecarMode.NONE,
              ConflictPolicy.PRESERVE_NEWER,
              false);
      try (LcauArchiveEngine linked = LcauArchiveEngine.openWritable(linkedAuditDir, linkedCfg, pitr)) {
        AppendReport rep = linked.appendRegionEpoch("minecraft:overworld", 0, 0, events, 1L, 2L);
        assertEquals(120, rep.oldStatesElided());
        assertEquals(120, rep.newStatesElided());
      }
    }

    // Reopen completely cold (empty in-memory ChunkMerkleRoot map) and verify that resolving 240
    // boundary voxels across 120 distinct coordinates reads at most 6 PITR slabs (2 roots + 2..3
    // sections) instead of 240+ repeated slab reads.
    try (LcpArchiveEngine pitrRo = LcpArchiveEngine.openReadOnly(pitrDir, PitrConfig.defaults());
        LcauArchiveEngine linkedRo =
            LcauArchiveEngine.openReadOnly(linkedAuditDir, AuditConfig.defaults(), pitrRo)) {
      pitrRo.slabPool().resetIoStats();
      List<AuditEvent> decoded = linkedRo.readAllEvents();
      long slabReads = pitrRo.slabPool().diskReadCount();
      assertEquals(expectedSha, LcauArchiveFormat.canonicalSha256(decoded));
      assertEquals(events, decoded);
      assertTrue(
          slabReads <= 6,
          "Expected operation-scoped BoundaryLookupContext to bound slab reads <= 6 for 240 voxel lookups, got "
              + slabReads);

      // Verify octantsEqualAt short-circuits with 0 slab reads when startRoot == endRoot.
      long root1 = pitrRo.resolveChunkRootId("minecraft:overworld", 0, 0, 1L);
      pitrRo.slabPool().resetIoStats();
      var ctx = pitrRo.merklePool().newBoundaryLookupContext();
      assertTrue(ctx.octantsEqualAt(root1, root1, 4, 0));
      assertEquals(0L, pitrRo.slabPool().diskReadCount());
    }
  }

  @Test
  void stateLinkedPredicatePushdownSkipsUnrelatedPitrReadsAndPreservesMultiActorChains(
      @TempDir Path dir) throws IOException {
    Path pitrDir = dir.resolve("pitr-pushdown");
    Path metaDir = dir.resolve("meta-pushdown");

    int[][] startChunk = new int[8][4096];
    int[][] endChunk = new int[8][4096];
    for (int s = 0; s < 8; s++) {
      Arrays.fill(startChunk[s], s < 4 ? 1 : 0);
      Arrays.fill(endChunk[s], s < 4 ? 1 : 0);
    }

    List<AuditEvent> events = new ArrayList<>();
    // 60 distinct voxels in section 4 (y = 0..7) so StateLinked wins minimax.
    for (int i = 0; i < 60; i++) {
      int lx = (i * 3) & 15;
      int lz = (i * 5 + (i / 16)) & 15;
      int ly = (i / 16) % 4;
      if (lx == 3 && ly == 5 && lz == 3) {
        continue;
      }
      int pos = (ly << 8) | (lz << 4) | lx;
      int oldSt = 2 + (i % 15);
      int newSt = 20 + (i % 15);
      startChunk[4][pos] = oldSt;
      endChunk[4][pos] = newSt;
      events.add(
          new AuditEvent(
              100L + i * 2L,
              "minecraft:overworld",
              lx,
              ly,
              lz,
              1 + (i % 4),
              LcauArchiveFormat.ACTION_BLOCK_CHANGE,
              oldSt,
              newSt,
              0,
              new byte[0],
              0L));
    }
    // Multi-actor forward chain on (3, 5, 3): actor 10 (0->4), actor 11 (4->5), actor 12 (5->6).
    events.add(
        new AuditEvent(
            400L, "minecraft:overworld", 3, 5, 3, 10, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, new byte[0], 0L));
    events.add(
        new AuditEvent(
            410L, "minecraft:overworld", 3, 5, 3, 11, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 4, 5, 0, new byte[0], 0L));
    events.add(
        new AuditEvent(
            420L, "minecraft:overworld", 3, 5, 3, 12, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 5, 6, 0, new byte[0], 0L));
    endChunk[4][(5 << 8) | (3 << 4) | 3] = 6;

    LcauMetaPool mp = new LcauMetaPool(metaDir);
    byte[] block;
    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(pitrDir, PitrConfig.defaults())) {
      pitr.beginEpoch(1000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, startChunk).commit();
      pitr.beginEpoch(2000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, endChunk).commit();
      long r1 = pitr.resolveChunkRootId("minecraft:overworld", 0, 0, 1L);
      long r2 = pitr.resolveChunkRootId("minecraft:overworld", 0, 0, 2L);
      CausalAstCodec.MerkleBoundaryLink link =
          new CausalAstCodec.MerkleBoundaryLink(pitr.merklePool(), r1, r2, -4);
      CausalAstCodec.EncodedChunkBlock enc =
          CausalAstCodec.encodeChunkBlock(
              "minecraft:overworld", 0, 0, events, CaptureMode.STRICT, mp, link);
      block = enc.bytes();
      assertTrue((block[4] & 0x04) != 0, "Expected StateLinked encoding to win minimax");
    }

    try (LcpArchiveEngine pitrRo = LcpArchiveEngine.openReadOnly(pitrDir, PitrConfig.defaults())) {
      // 1. Coordinate miss (outside micro-header Y bounds) does 0 PITR slab reads.
      pitrRo.slabPool().resetIoStats();
      assertTrue(
          CausalAstCodec.decodeChunkBlockForCoord(
                  "minecraft:overworld", block, 3, 15, 3, 0L, Long.MAX_VALUE, mp, pitrRo.merklePool(), null)
              .isEmpty());
      assertEquals(0L, pitrRo.slabPool().diskReadCount());

      // 2. Absent actor miss (micro-header actorDict skip) does 0 PITR slab reads.
      pitrRo.slabPool().resetIoStats();
      assertTrue(
          CausalAstCodec.decodeChunkBlockForActor(
                  "minecraft:overworld", block, 999, 0L, Long.MAX_VALUE, mp, pitrRo.merklePool(), null)
              .isEmpty());
      assertEquals(0L, pitrRo.slabPool().diskReadCount());

      // 3. Multi-actor forward chain on (3, 5, 3) stays exact even when querying ONLY actor 11
      //    or a narrow tick window [405, 415] that excludes actor 10's earlier touch!
      List<AuditEvent> actor11 =
          CausalAstCodec.decodeChunkBlockForActor(
              "minecraft:overworld", block, 11, 405L, 415L, mp, pitrRo.merklePool(), null);
      assertEquals(1, actor11.size());
      assertEquals(4, actor11.get(0).oldState());
      assertEquals(5, actor11.get(0).newState());

      List<AuditEvent> actor12 =
          CausalAstCodec.decodeChunkBlockForActor(
              "minecraft:overworld", block, 12, 415L, 425L, mp, pitrRo.merklePool(), null);
      assertEquals(1, actor12.size());
      assertEquals(5, actor12.get(0).oldState());
      assertEquals(6, actor12.get(0).newState());

      List<AuditEvent> coordMiddleTick =
          CausalAstCodec.decodeChunkBlockForCoord(
              "minecraft:overworld", block, 3, 5, 3, 405L, 415L, mp, pitrRo.merklePool(), null);
      assertEquals(actor11, coordMiddleTick);
    }
  }
}
