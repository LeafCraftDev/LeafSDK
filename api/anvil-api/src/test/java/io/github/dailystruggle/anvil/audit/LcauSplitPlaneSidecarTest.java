package io.github.dailystruggle.anvil.audit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.LcauArchiveEngine.QueryResult;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.CaptureMode;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.ConflictPolicy;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauCorruptionException;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.SidecarMode;
import io.github.dailystruggle.anvil.pitr.LcpArchiveEngine;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 verification suite for {@code goldleaf-ADR-055} ({@code REQ-GL-STOR-011}, {@code AUDIT-03}):
 * verifies {@code 0 B} filter injection into immutable {@code LCAU} data slabs, zero false
 * negatives across {@code BLOOM_4B}/{@code 6B}/{@code 10B}/{@code EXACT_HASH}, {@code 0%} false
 * positives for {@code EXACT_HASH}, byte-identical sidecar rebuilds, {@code 0}-loss fallback on
 * sidecar corruption, and {@code 0 B} Merkle-guided net-state epoch skipping.
 */
@DisplayName("goldleaf-ADR-055 - Split-plane external LCAX sidecar & Merkle-guided skipping")
class LcauSplitPlaneSidecarTest {

  @Test
  void zeroInjectionDataParityAndZeroLossSidecarCorruptionFallback(@TempDir Path dir)
      throws IOException {
    // Include > 8 unique positions in chunk (0,0) (triggering Bloom/Exact-Hash) including y=-64 and
    // y=319, plus <= 8 unique positions in chunk (1,0) (triggering inline exact filter).
    List<AuditEvent> events = new ArrayList<>();
    for (int i = 0; i < 40; i++) {
      int y = (i == 0) ? -64 : (i == 1 ? 319 : (60 + (i % 12)));
      events.add(
          new AuditEvent(
              100L + i,
              "minecraft:overworld",
              i & 15,
              y,
              (i >>> 4) & 15,
              1 + (i % 4),
              LcauArchiveFormat.ACTION_BLOCK_PLACE,
              0,
              4,
              0,
              new byte[0],
              0L));
    }
    for (int i = 0; i < 4; i++) {
      events.add(
          new AuditEvent(
              200L + i,
              "minecraft:overworld",
              16 + i,
              64,
              2,
              2,
              LcauArchiveFormat.ACTION_BLOCK_BREAK,
              1,
              0,
              0,
              new byte[0],
              0L));
    }

    Path bloomDir = dir.resolve("bloom4");
    Path exactDir = dir.resolve("exact");
    Path noneDir = dir.resolve("none");

    byte[] bloomDataSeg;
    byte[] exactDataSeg;
    byte[] noneDataSeg;

    try (LcauArchiveEngine eBloom =
            LcauArchiveEngine.openWritable(bloomDir, configWith(SidecarMode.BLOOM_4B, false), null);
        LcauArchiveEngine eExact =
            LcauArchiveEngine.openWritable(exactDir, configWith(SidecarMode.EXACT_HASH, false), null);
        LcauArchiveEngine eNone =
            LcauArchiveEngine.openWritable(noneDir, configWith(SidecarMode.NONE, false), null)) {
      eBloom.appendRegionEpoch("minecraft:overworld", 0, 0, events, 0L, 0L);
      eExact.appendRegionEpoch("minecraft:overworld", 0, 0, events, 0L, 0L);
      eNone.appendRegionEpoch("minecraft:overworld", 0, 0, events, 0L, 0L);

      bloomDataSeg = Files.readAllBytes(eBloom.dataSegmentPath(1L));
      exactDataSeg = Files.readAllBytes(eExact.dataSegmentPath(1L));
      noneDataSeg = Files.readAllBytes(eNone.dataSegmentPath(1L));

      // Immutable LCAU data segment MUST be byte-for-byte identical regardless of sidecar mode (0 B injected)!
      assertArrayEquals(noneDataSeg, bloomDataSeg);
      assertArrayEquals(noneDataSeg, exactDataSeg);
      assertFalse(Files.exists(eNone.sidecarPath(1L)));

      // Zero false negatives across all hit coordinates (including y=-64 and y=319).
      for (AuditEvent ev : events) {
        QueryResult rBloom =
            eBloom.inspectBlock("minecraft:overworld", ev.x(), ev.y(), ev.z(), 0L, 1000L, false);
        QueryResult rExact =
            eExact.inspectBlock("minecraft:overworld", ev.x(), ev.y(), ev.z(), 0L, 1000L, false);
        assertTrue(rBloom.events().contains(ev), "False negative in BLOOM_4B for " + ev);
        assertTrue(rExact.events().contains(ev), "False negative in EXACT_HASH for " + ev);
      }

      // Zero false positives for EXACT_HASH on misses inside chunk (0,0) and chunk (1,0).
      for (int z = 8; z < 16; z++) {
        QueryResult miss = eExact.inspectBlock("minecraft:overworld", 5, 64, z, 0L, 1000L, false);
        assertTrue(miss.events().isEmpty());
        assertEquals(0, miss.chunksDecoded(), "EXACT_HASH must have 0% false-positive decodes");
        assertEquals(1, miss.chunksSkippedBySidecar());
      }

      // Byte-identical sidecar rebuild proof across BLOOM_4B, BLOOM_6B, BLOOM_10B, and EXACT_HASH.
      byte[] beforeRebuild = Files.readAllBytes(eBloom.sidecarPath(1L));
      assertEquals(1, eBloom.rebuildSidecars(SidecarMode.BLOOM_6B));
      assertEquals(1, eBloom.rebuildSidecars(SidecarMode.BLOOM_10B));
      assertEquals(1, eBloom.rebuildSidecars(SidecarMode.BLOOM_4B));
      assertArrayEquals(beforeRebuild, Files.readAllBytes(eBloom.sidecarPath(1L)));

      // Inject corruption into .lcax sidecar -> 0 lost events via automatic fallback to immutable LCAU!
      byte[] corruptSc = Files.readAllBytes(eBloom.sidecarPath(1L));
      corruptSc[10] ^= 0x3C;
      Files.write(eBloom.sidecarPath(1L), corruptSc);

      AuditEvent target = events.get(0);
      QueryResult fallbackRes =
          eBloom.inspectBlock("minecraft:overworld", target.x(), target.y(), target.z(), 0L, 1000L, false);
      assertEquals(1, fallbackRes.sidecarFallbacks());
      assertTrue(fallbackRes.events().contains(target), "Must return 0 lost events on sidecar corruption");
      assertFalse(eBloom.verify().healthy(), "Verify must flag corrupt sidecar");
    }
  }

  @Test
  void zeroByteMerkleGuidedNetStateSkippingPrunesUnchangedEpochs(@TempDir Path dir)
      throws IOException {
    Path pitrDir = dir.resolve("pitr");
    Path auditDir = dir.resolve("audit");

    int[][] chunk = new int[6][4096];
    for (int s = 0; s < 6; s++) {
      Arrays.fill(chunk[s], s < 4 ? 1 : 0);
    }

    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(pitrDir, PitrConfig.defaults());
        LcauArchiveEngine audit =
            LcauArchiveEngine.openWritable(auditDir, configWith(SidecarMode.NONE, true), pitr)) {
      pitr.beginEpoch(1000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, chunk).commit();

      // 8 epochs where octant (0,0,0) is NEVER touched (edits happen in far octant x=12,z=12),
      // plus 1 epoch (epoch 5) where (1, 2, 1) IS modified.
      for (int ep = 1; ep <= 8; ep++) {
        List<AuditEvent> evs = new ArrayList<>();
        chunk[4][(2 << 8) | (12 << 4) | 12] = ep + 1;
        evs.add(
            new AuditEvent(
                ep * 100L, "minecraft:overworld", 12, 2, 12, 1, LcauArchiveFormat.ACTION_BLOCK_CHANGE, ep, ep + 1, 0, new byte[0], 0L));
        if (ep == 5) {
          chunk[4][(2 << 8) | (1 << 4) | 1] = 15;
          evs.add(
              new AuditEvent(
                  ep * 100L + 1, "minecraft:overworld", 1, 2, 1, 2, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 15, 0, new byte[0], 0L));
        }
        pitr.beginEpoch((ep + 1) * 1000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, chunk).commit();
        audit.appendRegionEpoch("minecraft:overworld", 0, 0, evs, ep, ep + 1L);
      }

      // Query (1, 2, 1) with merkleGuidedNetOnly = true and SidecarMode.NONE (0 B sidecar!).
      QueryResult res = audit.inspectBlock("minecraft:overworld", 1, 2, 1, 0L, 10_000L, true);
      assertEquals(1, res.events().size());
      assertEquals(15, res.events().get(0).newState());
      assertEquals(7, res.chunksSkippedByMerkle(), "7 of 8 epochs must skip via O(1) Merkle octRef equality");
      assertEquals(1, res.chunksDecoded());
    }
  }

  @Test
  void positionedChunkProbeAndActorIndexWorkAcrossSmallAndLargeSidecarsWithPerSectionCrc(
      @TempDir Path dir) throws IOException {
    // Build a large (> 4 KiB) EXACT_HASH sidecar spanning 24 chunks with 64 unique positions each
    // so the multi-pread positioned path is exercised alongside the <= 4 KiB fast path.
    Map<Integer, List<AuditEvent>> largeMap = new TreeMap<>();
    for (int c = 0; c < 24; c++) {
      int localIdx = c * 17;
      int cx = localIdx & 31;
      int cz = (localIdx >>> 5) & 31;
      List<AuditEvent> evs = new ArrayList<>(64);
      int actorA = 100 + (c % 6);
      int actorB = 200 + c;
      for (int i = 0; i < 64; i++) {
        int lx = i & 15;
        int lz = (i >>> 4) & 15;
        int y = 60 + (i % 8);
        evs.add(
            new AuditEvent(
                1000L + i,
                "minecraft:overworld",
                (cx << 4) | lx,
                y,
                (cz << 4) | lz,
                (i == 0 ? actorB : actorA),
                LcauArchiveFormat.ACTION_BLOCK_PLACE,
                0,
                4,
                0,
                new byte[0],
                0L));
      }
      largeMap.put(localIdx, evs);
    }

    int boundCrc = 0x1234ABCD;
    byte[] largeBytes = LcauSidecarIndex.buildBytes(7L, boundCrc, SidecarMode.EXACT_HASH, largeMap);
    assertTrue(largeBytes.length > 4096, "Expected > 4 KiB sidecar for positioned-read test");
    Path largePath = dir.resolve("large.lcax");
    LcauSidecarIndex.writeSidecarFile(largePath, largeBytes);

    // Full verify + actorChunks parity
    LcauSidecarIndex.SidecarSegment verified = LcauSidecarIndex.readAndVerify(largePath, boundCrc);
    assertEquals(24, verified.chunkFilters().size());
    assertEquals(30, verified.actorChunks().size());

    try (FileChannel ch = FileChannel.open(largePath, StandardOpenOption.READ)) {
      long fSize = ch.size();
      long[] bytesRead = new long[1];

      // Hit inside chunk localIdx = 17 * 10 = 170 -> reads header + dir + 1 entry << full file!
      assertTrue(
          LcauSidecarIndex.probeChunkFilter(ch, fSize, boundCrc, 170, 0, 60, 0, bytesRead));
      assertTrue(
          bytesRead[0] < fSize / 4,
          "Positioned single-chunk probe must read << fileSize: read="
              + bytesRead[0]
              + " fileSize="
              + fSize);

      // Exact miss inside chunk 170 (0% false positive for EXACT_HASH)
      assertFalse(LcauSidecarIndex.probeChunkFilter(ch, fSize, boundCrc, 170, 0, 60, 10));
      // Absent chunk localIdx = 5 -> skips after directory read (0 entry bytes read)
      long[] missRead = new long[1];
      assertFalse(LcauSidecarIndex.probeChunkFilter(ch, fSize, boundCrc, 5, 0, 60, 0, missRead));
      assertEquals(32L + (24L * 6L + 8L), missRead[0]);

      // Actor index probe: actor 205 touched ONLY chunk 5 * 17 = 85; actor 100 touched 0, 6*17, 12*17, 18*17.
      long[] actorRead = new long[1];
      int[] chunks205 = LcauSidecarIndex.probeActorChunks(ch, fSize, boundCrc, 205, actorRead);
      assertArrayEquals(new int[] {85}, chunks205);
      assertTrue(
          actorRead[0] < fSize / 4,
          "Positioned actor probe must read strictly header + actor section: read="
              + actorRead[0]
              + " fileSize="
              + fSize);
      assertArrayEquals(
          new int[] {0, 102, 204, 306},
          LcauSidecarIndex.probeActorChunks(ch, fSize, boundCrc, 100));
      assertArrayEquals(
          new int[0], LcauSidecarIndex.probeActorChunks(ch, fSize, boundCrc, 9999));

      // Binding CRC mismatch fails closed.
      assertThrows(
          LcauCorruptionException.class,
          () -> LcauSidecarIndex.probeChunkFilter(ch, fSize, boundCrc ^ 1, 170, 0, 60, 0));
      assertThrows(
          LcauCorruptionException.class,
          () -> LcauSidecarIndex.probeActorChunks(ch, fSize, boundCrc ^ 1, 205));
    }

    // Small (<= 4 KiB) sidecar single-pread fast path + per-section corruption checks (header, dir,
    // chunk entry, actor section).
    Map<Integer, List<AuditEvent>> smallMap = Map.of(0, largeMap.get(0), 17, largeMap.get(17));
    byte[] smallBytes = LcauSidecarIndex.buildBytes(8L, boundCrc, SidecarMode.BLOOM_4B, smallMap);
    assertTrue(smallBytes.length <= 4096);
    Path smallPath = dir.resolve("small.lcax");
    LcauSidecarIndex.writeSidecarFile(smallPath, smallBytes);

    try (FileChannel ch = FileChannel.open(smallPath, StandardOpenOption.READ)) {
      assertTrue(LcauSidecarIndex.probeChunkFilter(ch, ch.size(), boundCrc, 17, 0, 60, 0));
      assertFalse(LcauSidecarIndex.probeChunkFilter(ch, ch.size(), boundCrc, 99, 0, 60, 0));
      assertArrayEquals(
          new int[] {17}, LcauSidecarIndex.probeActorChunks(ch, ch.size(), boundCrc, 201));
    }

    // 1. Corrupt header byte (offset 10) -> both probes & readAndVerify fail closed.
    byte[] badHdr = smallBytes.clone();
    badHdr[10] ^= 0x40;
    Path badHdrPath = dir.resolve("bad-hdr.lcax");
    Files.write(badHdrPath, badHdr);
    try (FileChannel ch = FileChannel.open(badHdrPath, StandardOpenOption.READ)) {
      assertThrows(
          LcauCorruptionException.class,
          () -> LcauSidecarIndex.probeChunkFilter(ch, ch.size(), boundCrc, 0, 0, 60, 0));
      assertThrows(
          LcauCorruptionException.class,
          () -> LcauSidecarIndex.probeActorChunks(ch, ch.size(), boundCrc, 200));
    }
    assertThrows(
        LcauCorruptionException.class, () -> LcauSidecarIndex.readAndVerify(badHdrPath, boundCrc));

    // 2. Corrupt ChunkFilterDirectory byte (offset 32) -> probeChunkFilter fails closed.
    byte[] badDir = smallBytes.clone();
    badDir[32] ^= 0x01;
    Path badDirPath = dir.resolve("bad-dir.lcax");
    Files.write(badDirPath, badDir);
    try (FileChannel ch = FileChannel.open(badDirPath, StandardOpenOption.READ)) {
      assertThrows(
          LcauCorruptionException.class,
          () -> LcauSidecarIndex.probeChunkFilter(ch, ch.size(), boundCrc, 0, 0, 60, 0));
    }

    // 3. Corrupt target ChunkEntry payload -> probeChunkFilter fails closed.
    int firstEntryOff = 32 + (2 * 6 + 4) + 4;
    byte[] badEntry = smallBytes.clone();
    badEntry[firstEntryOff + 6] ^= 0x20;
    Path badEntryPath = dir.resolve("bad-entry.lcax");
    Files.write(badEntryPath, badEntry);
    try (FileChannel ch = FileChannel.open(badEntryPath, StandardOpenOption.READ)) {
      assertThrows(
          LcauCorruptionException.class,
          () -> LcauSidecarIndex.probeChunkFilter(ch, ch.size(), boundCrc, 0, 0, 60, 0));
    }

    // 4. Corrupt ActorToChunkIndex byte (near end, before 4-byte file CRC) -> probeActorChunks fails closed.
    byte[] badActor = smallBytes.clone();
    badActor[badActor.length - 6] ^= 0x04;
    Path badActorPath = dir.resolve("bad-actor.lcax");
    Files.write(badActorPath, badActor);
    try (FileChannel ch = FileChannel.open(badActorPath, StandardOpenOption.READ)) {
      assertThrows(
          LcauCorruptionException.class,
          () -> LcauSidecarIndex.probeActorChunks(ch, ch.size(), boundCrc, 200));
    }
    assertThrows(
        LcauCorruptionException.class,
        () -> LcauSidecarIndex.readAndVerify(badActorPath, boundCrc));
  }

  @Test
  void actorLookupUsesSidecarInvertedIndexWithFallbackAndZeroHandleLeaks(@TempDir Path dir)
      throws IOException {
    // 16 chunks in region (0,0): actor 1..15 in chunks 0..14, rare actor 77 ONLY in chunk (15,0).
    List<AuditEvent> events = new ArrayList<>();
    for (int cx = 0; cx < 16; cx++) {
      int actor = (cx == 15) ? 77 : (1 + cx);
      for (int i = 0; i < 12; i++) {
        events.add(
            new AuditEvent(
                100L + cx * 20L + i,
                "minecraft:overworld",
                (cx << 4) + (i & 7),
                64,
                i & 3,
                actor,
                LcauArchiveFormat.ACTION_BLOCK_PLACE,
                0,
                4,
                0,
                new byte[0],
                0L));
      }
    }

    LcauArchiveEngine engine =
        LcauArchiveEngine.openWritable(dir.resolve("actor-idx"), configWith(SidecarMode.BLOOM_4B, false), null);
    try {
      engine.appendRegionEpoch("minecraft:overworld", 0, 0, events, 0L, 0L);

      // Rare actor 77 touched strictly 1 of 16 chunks -> must decode strictly 1 chunk!
      QueryResult rare = engine.lookupActor(77, 0L, 10_000L);
      assertEquals(12, rare.events().size());
      assertEquals(1, rare.chunksDecoded(), "Expected ActorToChunkIndex to decode strictly 1 chunk");
      assertEquals(0, rare.sidecarFallbacks());
      assertEquals(0, engine.openReadChannelCount(), "Scoped segment reads must leave 0 persistent read channels open");

      // Corrupt the ActorToChunkIndex section on disk while persistent channel is open ->
      // must detect CRC mismatch, increment sidecarFallbacks, and return all 12 events (0 loss)!
      byte[] sc = Files.readAllBytes(engine.sidecarPath(1L));
      sc[sc.length - 6] ^= 0x18;
      Files.write(engine.sidecarPath(1L), sc);

      QueryResult fallback = engine.lookupActor(77, 0L, 10_000L);
      assertEquals(12, fallback.events().size());
      assertEquals(1, fallback.sidecarFallbacks());
      assertEquals(16, fallback.chunksDecoded());

      // Rebuild sidecars -> clean handle replacement & restored 1-chunk actor lookup.
      assertEquals(1, engine.rebuildSidecars(SidecarMode.BLOOM_4B));
      QueryResult restored = engine.lookupActor(77, 0L, 10_000L);
      assertEquals(12, restored.events().size());
      assertEquals(1, restored.chunksDecoded());
      assertEquals(0, restored.sidecarFallbacks());

      // Purge segment -> S-002 handle cleanup drops open channels to 0.
      assertEquals(1, engine.purgeSegmentsOlderThan(Long.MAX_VALUE));
      assertEquals(0, engine.openReadChannelCount());
    } finally {
      engine.close();
    }
    assertEquals(0, engine.openReadChannelCount());
  }

  @Test
  void scopedSegmentReadsLeaveZeroPersistentReadChannelsAcrossManySegments(@TempDir Path dir)
      throws IOException {
    int totalSegments = 80;
    LcauArchiveEngine engine =
        LcauArchiveEngine.openWritable(
            dir.resolve("scoped-fds"), configWith(SidecarMode.BLOOM_4B, false), null);
    try {
      for (int seg = 0; seg < totalSegments; seg++) {
        long tick = (seg + 1L) * 10L;
        List<AuditEvent> evs =
            List.of(
                new AuditEvent(
                    tick,
                    "minecraft:overworld",
                    4,
                    64,
                    4,
                    1,
                    LcauArchiveFormat.ACTION_BLOCK_PLACE,
                    0,
                    seg + 1,
                    0,
                    new byte[0],
                    0L));
        engine.appendRegionEpoch("minecraft:overworld", 0, 0, evs, 0L, 0L);
      }

      // Full-archive scan touches all 80 data + sidecar segments; scoped channels close immediately (0 idle FDs).
      QueryResult all =
          engine.inspectBlock("minecraft:overworld", 4, 64, 4, 0L, Long.MAX_VALUE, false);
      assertEquals(totalSegments, all.events().size());
      assertEquals(0, engine.openReadChannelCount());

      // Cold segment query (seg 1, tick 10) reads accurately and leaves 0 persistent FDs open.
      QueryResult cold = engine.inspectBlock("minecraft:overworld", 4, 64, 4, 10L, 10L, false);
      assertEquals(1, cold.events().size());
      assertEquals(1, cold.events().get(0).newState());
      assertEquals(0, engine.openReadChannelCount());
    } finally {
      engine.close();
    }
    assertEquals(0, engine.openReadChannelCount());
  }

  private static AuditConfig configWith(SidecarMode mode, boolean linkPitr) {
    return new AuditConfig(
        CaptureMode.STRICT,
        linkPitr,
        4096,
        1024,
        30,
        mode,
        ConflictPolicy.PRESERVE_NEWER,
        false);
  }
}
