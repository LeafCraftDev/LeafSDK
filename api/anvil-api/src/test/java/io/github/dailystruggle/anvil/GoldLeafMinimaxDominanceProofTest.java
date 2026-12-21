package io.github.dailystruggle.anvil;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.luben.zstd.Zstd;
import io.github.dailystruggle.anvil.audit.CausalAstCodec;
import io.github.dailystruggle.anvil.audit.LcauArchiveEngine;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.CaptureMode;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.ConflictPolicy;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.SidecarMode;
import io.github.dailystruggle.anvil.audit.LcauZoneMap.ZoneEntry;
import io.github.dailystruggle.anvil.audit.LcauZoneMap.ZoneTree;
import io.github.dailystruggle.anvil.pitr.LcpArchiveEngine;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpFault;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpMerkleOctantPool;
import io.github.dailystruggle.anvil.pitr.LcpSlabPool;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import net.jpountz.lz4.LZ4Compressor;
import net.jpountz.lz4.LZ4Factory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Machine-checked empirical &amp; adversarial proof suite exercising the production disk-backed
 * {@code LCP-ICD-1.0} ({@code goldleaf-ADR-054}) and {@code LCAU-1.0} ({@code goldleaf-ADR-055})
 * engines directly against competitor models ({@code Per-Col LZ4}, {@code Per-Col Zstd(3)}, and
 * tuned {@code LowCardinality + 8,192-granule Zstd(3)}).
 *
 * <p>Verifies exact lossless bijection ({@code L_inf = 0}, canonical {@code SHA-256}), Theorem A
 * minimax section/chunk dominance, Theorem B {@code O(log m / m)} parametric causal separation,
 * Theorem C bounded disk I/O ({@code 0} write-path dedup reads, {@code <= 2} slab reads per
 * section checkout, single-chunk {@code ChunkMiniDirectory} seeks, and {@code O(log_16 E)} pruning
 * over {@code E = 8,640} 30-day epochs), and strict {@code 64}-voxel fault quarantine across all
 * section modes.</p>
 *
 * @governedBy goldleaf-ADR-054
 * @governedBy goldleaf-ADR-055
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace REQ-GL-STOR-011
 * @trace S-004
 */
@DisplayName("GoldLeaf Minimax Competitive Dominance & Bounded I/O Proofs (ADR-054 / ADR-055)")
class GoldLeafMinimaxDominanceProofTest {

  private static final LZ4Compressor LZ4_FAST = LZ4Factory.fastestInstance().fastCompressor();

  // =========================================================================
  // 1. PITR Minimax Section Dominance, Bounded I/O & 64-Voxel Fault Quarantine
  // =========================================================================

  @Test
  void pitrMinimaxSectionDominanceBoundedIoAndFaultQuarantineProof(@TempDir Path dir)
      throws IOException {
    // --- Regime 1: Realistic layered terrain + 12 sparse edit epochs ---
    Path terrainDir = dir.resolve("pitr-terrain");
    int numChunks = 16;
    int secCount = 24;
    Random rng = new Random(4242L);
    int[][][] world = new int[numChunks][secCount][4096];
    for (int c = 0; c < numChunks; c++) {
      for (int s = 0; s < secCount; s++) {
        if (s < 4) {
          Arrays.fill(world[c][s], 1); // deep slate/stone
        } else if (s < 8) {
          // Layered terrain with caves/ores (realistic Minecraft distribution)
          for (int y = 0; y < 16; y++) {
            for (int z = 0; z < 16; z++) {
              for (int x = 0; x < 16; x++) {
                int idx = (y << 8) | (z << 4) | x;
                int v = (s == 7 && y > 10) ? 0 : (y == 10 && s == 7 ? 2 : 1);
                if (v == 1 && rng.nextInt(40) == 0) {
                  v = 3 + rng.nextInt(4);
                }
                world[c][s][idx] = v;
              }
            }
          }
        } else {
          Arrays.fill(world[c][s], 0); // air
        }
      }
    }

    long totalRawVoxelsBytes = 0L;
    long totalZstdFullBytes = 0L;
    long totalLz4FullBytes = 0L;

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(terrainDir, PitrConfig.defaults())) {
      // Epoch 1 baseline + 11 sparse edit epochs (12 epochs total).
      for (int ep = 1; ep <= 12; ep++) {
        if (ep > 1) {
          // Sparse edit: modify 24 voxels in 2 chunks per epoch.
          for (int k = 0; k < 24; k++) {
            int c = (ep + k) % 4;
            int lx = rng.nextInt(8);
            int ly = rng.nextInt(8);
            int lz = rng.nextInt(8);
            world[c][7][(ly << 8) | (lz << 4) | lx] = 10 + (ep % 6);
          }
        }
        LcpArchiveEngine.EpochBuilder eb = engine.beginEpoch(ep * 300_000L, EpochTier.HOT);
        for (int c = 0; c < numChunks; c++) {
          eb.putChunkVoxels("minecraft:overworld", c & 3, c >>> 2, world[c]);
        }
        eb.commit();

        // Measure competitor snapshot sizes on identical epoch terrain.
        for (int c = 0; c < numChunks; c++) {
          byte[] rawChunk = packSectionsLe(world[c]);
          totalRawVoxelsBytes += rawChunk.length;
          totalZstdFullBytes += Zstd.compress(rawChunk, 3).length;
          totalLz4FullBytes += LZ4_FAST.compress(rawChunk).length;
        }
      }

      // Proof C.1: 0 disk reads and 0 bytes written when re-committing identical world,
      // plus 0-read 128-bit slab dedup on duplicate ChunkRootTable / ChunkMerkleRoot writes!
      engine.slabPool().resetIoStats();
      long poolBytesBefore = engine.slabPool().totalPoolBytes();
      long dedupBefore = engine.slabPool().dedupHits();
      LcpArchiveEngine.EpochBuilder dupEb = engine.beginEpoch(13 * 300_000L, EpochTier.HOT);
      for (int c = 0; c < numChunks; c++) {
        dupEb.putChunkVoxels("minecraft:overworld", c & 3, c >>> 2, world[c]);
      }
      dupEb.commit();
      assertEquals(
          poolBytesBefore,
          engine.slabPool().totalPoolBytes(),
          "Unchanged world re-commit must append 0 pool bytes");
      long ep12RootForDedup = engine.resolveChunkRootId("minecraft:overworld", 0, 0, 12L);
      long[] secRefsForDedup = engine.merklePool().decodeChunkRoot(ep12RootForDedup);
      long standaloneA = engine.merklePool().putChunkRoot(secRefsForDedup);
      long standaloneB = engine.merklePool().putChunkRoot(secRefsForDedup);
      assertEquals(standaloneA, standaloneB, "Identical ChunkMerkleRoot must deduplicate");
      assertTrue(engine.slabPool().dedupHits() > dedupBefore, "Expected 128-bit dedup hits");
      // Chunk root + section anchors match previous epoch -> 0 disk reads during unchanged commit!
      long readsDuringDupCommit = engine.slabPool().diskReadCount();
      assertEquals(0L, readsDuringDupCommit, "Write-path dedup must trigger 0 disk reads (Theorem C)");

      // Proof C.2: <= 2 disk slab reads per full-section checkout (both full anchor and star delta).
      long ep12Root = engine.resolveChunkRootId("minecraft:overworld", 0, 0, 12L);
      long[] secRefs12 = engine.merklePool().decodeChunkRoot(ep12Root);
      for (int s = 0; s < secCount; s++) {
        engine.slabPool().resetIoStats();
        int[] decoded = engine.merklePool().decodeSection(secRefs12[s]);
        long slabReads = engine.slabPool().diskReadCount();
        assertTrue(
            slabReads <= 2L,
            "Full section checkout MUST take <= 2 slab reads (Theorem C), got " + slabReads);
        assertArrayEquals(world[0][s], decoded, "L_inf = 0 mismatch at section " + s);
      }

      long lcpDiskBytes = engine.slabPool().totalPoolBytes();
      System.out.printf(
          Locale.ROOT,
          "[PROOF ADR-054 Terrain 12ep] LCP-Minimax=%,d B | Zstd(3)-Snapshots=%,d B | LZ4-Snapshots=%,d B | Raw=%,d B | DupCommitReads=%d%n",
          lcpDiskBytes,
          totalZstdFullBytes,
          totalLz4FullBytes,
          totalRawVoxelsBytes,
          readsDuringDupCommit);
      assertTrue(
          lcpDiskBytes < totalZstdFullBytes,
          "LCP-Minimax (" + lcpDiskBytes + " B) must beat Zstd(3) snapshots (" + totalZstdFullBytes + " B)");
      assertTrue(
          lcpDiskBytes < totalLz4FullBytes,
          "LCP-Minimax (" + lcpDiskBytes + " B) must beat LZ4 snapshots (" + totalLz4FullBytes + " B)");
      assertTrue(engine.verify().healthy(), "Archive must verify healthy with 0 forbidden magic");
    }

    // --- Regime 2 & 3: Adversarial dense shared-palette noise (FLAT_PALETTE) & white noise (RAW_PACKED) ---
    Path advDir = dir.resolve("pitr-adversarial");
    int[] sharedPaletteNoise = new int[4096];
    int[] whiteNoise = new int[4096];
    for (int i = 0; i < 4096; i++) {
      // 32 realistic sparse global block-state IDs across all 64 octants -> FLAT_PALETTE wins
      sharedPaletteNoise[i] = rng.nextInt(32) * 513 + 7;
      whiteNoise[i] = rng.nextInt(4096); // ~2600 distinct states -> RAW_PACKED wins
    }

    long flatSecRef;
    long rawSecRef;
    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(advDir, PitrConfig.defaults())) {
      flatSecRef = engine.merklePool().putSection(sharedPaletteNoise, 0L);
      rawSecRef = engine.merklePool().putSection(whiteNoise, 0L);

      assertEquals(1L, engine.merklePool().flatPaletteSectionsEmitted(), "Minimax must pick FLAT_PALETTE");
      assertEquals(1L, engine.merklePool().rawPackedSectionsEmitted(), "Minimax must pick RAW_PACKED");

      // Verify L_inf = 0 and strictly 1 disk read for each flat/raw section!
      engine.slabPool().resetIoStats();
      assertArrayEquals(sharedPaletteNoise, engine.merklePool().decodeSection(flatSecRef));
      assertEquals(1L, engine.slabPool().diskReadCount(), "FLAT_PALETTE checkout must take 1 slab read");

      engine.slabPool().resetIoStats();
      assertArrayEquals(whiteNoise, engine.merklePool().decodeSection(rawSecRef));
      assertEquals(1L, engine.slabPool().diskReadCount(), "RAW_PACKED checkout must take 1 slab read");

      int flatBytes = engine.slabPool().locationOf(flatSecRef).alignedLength();
      int rawBytes = engine.slabPool().locationOf(rawSecRef).alignedLength();
      System.out.printf(
          Locale.ROOT,
          "[PROOF ADR-054 Adversarial] FLAT_PALETTE(32-state noise)=%,d B (vs 16,384 B raw) | RAW_PACKED(4096-state noise)=%,d B (vs 16,384 B raw)%n",
          flatBytes,
          rawBytes);
      assertTrue(flatBytes < 3_500, "FLAT_PALETTE must stay compact (<3.5 KiB), got " + flatBytes);
      assertTrue(rawBytes < 7_200, "RAW_PACKED must beat raw int[4096] by >2.2x, got " + rawBytes);
    }

    // Proof PITR-04 on FLAT_PALETTE: 1-bit flip in SEC-DED shared palette header heals with 0 voxels lost!
    LcpSlabPool.BlockLocation flatLoc =
        LcpSlabPool.reverseScanSegments(advDir.resolve("pool")).recoveredLocations().get(flatSecRef);
    Path segPath = LcpSlabPool.segmentPath(advDir.resolve("pool"), flatLoc.segmentId());
    byte[] origSeg = Files.readAllBytes(segPath);

    byte[] paletteFlipped = Arrays.copyOf(origSeg, origSeg.length);
    paletteFlipped[(int) flatLoc.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES + 12] ^= 0x04;
    Files.write(segPath, paletteFlipped);
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(advDir, PitrConfig.defaults())) {
      List<LcpFault> faults = new ArrayList<>();
      int[] healed =
          ro.merklePool().decodeSectionResilient(flatSecRef, "minecraft:overworld", 0, 0, 0, 0, 1L, faults);
      assertTrue(faults.isEmpty(), "SEC-DED palette 1-bit flip must heal with 0 voxels lost");
      assertArrayEquals(sharedPaletteNoise, healed);
    }

    // Proof PITR-04 on FLAT_PALETTE: 1-bit flip in octant 7 slice quarantines strictly 64 voxels!
    int oct7InnerOff;
    Files.write(segPath, origSeg);
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(advDir, PitrConfig.defaults())) {
      oct7InnerOff = ro.merklePool().embeddedOctantPayloadOffset(flatSecRef, 7);
    }
    byte[] oct7Flipped = Arrays.copyOf(origSeg, origSeg.length);
    oct7Flipped[(int) flatLoc.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES + oct7InnerOff] ^= 0x01;
    Files.write(segPath, oct7Flipped);
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(advDir, PitrConfig.defaults())) {
      List<LcpFault> faults = new ArrayList<>();
      int[] res =
          ro.merklePool().decodeSectionResilient(flatSecRef, "minecraft:overworld", 0, 0, 0, 0, 1L, faults);
      assertEquals(1, faults.size(), "Strictly 1 octant must be quarantined in FLAT_PALETTE");
      assertEquals(7, faults.get(0).octantIdx());
      int intact = 0;
      for (int yzx = 0; yzx < 4096; yzx++) {
        int oct = LcpMerkleOctantPool.octantIndex(yzx & 15, (yzx >>> 8) & 15, (yzx >>> 4) & 15);
        if (oct != 7) {
          assertEquals(sharedPaletteNoise[yzx], res[yzx]);
          intact++;
        }
      }
      assertEquals(4096 - 64, intact);
    }
  }

  // =========================================================================
  // 2. Audit Minimax & Parametric Causal Separation vs Competitor Models
  // =========================================================================

  @Test
  void auditMinimaxDominanceVsCompetitorModelsProof(@TempDir Path dir) throws IOException {
    Map<String, List<AuditEvent>> workloads = new LinkedHashMap<>();
    workloads.put("CUBOID_BOX_FILL", buildCuboidBoxFillWorkload(1024));
    workloads.put("PISTON_OSCILLATION", buildPistonOscillationWorkload(500));
    workloads.put("CAUSAL_STRUCTURED_MIX", buildCausalStructuredWorkload());
    workloads.put("REALISTIC_SURVIVAL_MIX", buildRealisticSurvivalWorkload(12_000));
    workloads.put("ULTRA_SPARSE_1EV_CHUNKS", buildUltraSparseWorkload(64));
    workloads.put("UNIQUE_HIGH_ENTROPY_TEXT", buildUniqueTextWorkload(400));
    workloads.put("ADVERSARIAL_PURE_RANDOM", buildAdversarialRandomWorkload(4_000));

    System.out.println("----------------------------------------------------------------------------------------------------");
    System.out.printf(
        Locale.ROOT,
        "%-26s | %6s | %11s | %11s | %11s | %11s | %s%n",
        "Workload",
        "Events",
        "LCAU-Minimax",
        "LC+Zstd(3)",
        "Col-Zstd(3)",
        "Col-LZ4",
        "SHA-256 Parity");
    System.out.println("----------------------------------------------------------------------------------------------------");

    for (Map.Entry<String, List<AuditEvent>> entry : workloads.entrySet()) {
      String name = entry.getKey();
      List<AuditEvent> events = entry.getValue();
      String expectedSha = LcauArchiveFormat.canonicalSha256(events);

      Path wDir = dir.resolve("audit-" + name.toLowerCase(Locale.ROOT));
      AuditConfig cfg =
          new AuditConfig(
              CaptureMode.STRICT, false, 4096, 1024, 30, SidecarMode.NONE, ConflictPolicy.PRESERVE_NEWER, false);

      long lcauTotalBytes;
      try (LcauArchiveEngine engine = LcauArchiveEngine.openWritable(wDir, cfg, null)) {
        engine.appendRegionEpoch("minecraft:overworld", 0, 0, events, 0L, 0L);
        List<AuditEvent> decoded = engine.readAllEvents();
        assertEquals(events.size(), decoded.size(), "Event count mismatch in " + name);
        // Chunk grouping reorders events across distinct chunks; canonical order within each chunk is exact.
        List<AuditEvent> expectedGrouped = sortByChunkPreservingIntraChunkOrder(events);
        assertEquals(
            LcauArchiveFormat.canonicalSha256(expectedGrouped),
            LcauArchiveFormat.canonicalSha256(decoded),
            "Exact canonical SHA-256 parity failed for " + name);
        assertEquals(expectedGrouped, decoded, "Field-by-field parity failed for " + name);
        assertTrue(engine.verify().healthy(), "Verify must pass with 0 forbidden magic on " + name);

        lcauTotalBytes =
            Files.size(engine.dataSegmentPath(1L)) + Files.size(engine.metaPool().metaFile());
      }

      // Measure real competitor outputs on the EXACT same canonical event stream.
      long colLz4Bytes = encodePerColumnCompetitor(events, false);
      long colZstdBytes = encodePerColumnCompetitor(events, true);
      long tunedLowCardZstdBytes = encodeTunedLowCardinalityZstdCompetitor(events);

      double lcauBpe = (double) lcauTotalBytes / events.size();
      double lcZstdBpe = (double) tunedLowCardZstdBytes / events.size();
      double zstdBpe = (double) colZstdBytes / events.size();
      double lz4Bpe = (double) colLz4Bytes / events.size();

      System.out.printf(
          Locale.ROOT,
          "%-26s | %6d | %8.2f B | %8.2f B | %8.2f B | %8.2f B | EXACT (%s)%n",
          name,
          events.size(),
          lcauBpe,
          lcZstdBpe,
          zstdBpe,
          lz4Bpe,
          expectedSha.substring(0, 12));

      // Machine-checked mathematical dominance assertions!
      if (name.equals("CUBOID_BOX_FILL")) {
        assertTrue(lcauBpe < 0.10, "Theorem B cuboid must be < 0.10 B/ev, got " + lcauBpe);
        assertTrue(lcauTotalBytes < tunedLowCardZstdBytes, "LCAU must crush tuned LC+Zstd on cuboids");
      } else if (name.equals("PISTON_OSCILLATION")) {
        assertTrue(lcauBpe < 0.25, "Theorem B piston osc must be < 0.25 B/ev, got " + lcauBpe);
        assertTrue(lcauTotalBytes < tunedLowCardZstdBytes, "LCAU must crush tuned LC+Zstd on oscillations");
      } else if (name.equals("CAUSAL_STRUCTURED_MIX")) {
        assertTrue(lcauTotalBytes < tunedLowCardZstdBytes, "LCAU must beat tuned LC+Zstd on causal mix");
        assertTrue(lcauTotalBytes < colZstdBytes, "LCAU must beat Per-Col Zstd(3) on causal mix");
      } else if (name.equals("REALISTIC_SURVIVAL_MIX")) {
        assertTrue(lcauTotalBytes < tunedLowCardZstdBytes, "LCAU must beat tuned LC+Zstd(3) on survival mix");
        assertTrue(lcauTotalBytes < colZstdBytes, "LCAU must beat Per-Col Zstd(3) on survival mix");
        assertTrue(lcauTotalBytes < colLz4Bytes, "LCAU must beat Per-Col LZ4 on survival mix");
      } else if (name.equals("ULTRA_SPARSE_1EV_CHUNKS")) {
        assertTrue(lcauBpe < 30.0, "MICRO_INLINE must keep 1-ev/chunk under 30 B/ev, got " + lcauBpe);
      } else if (name.equals("UNIQUE_HIGH_ENTROPY_TEXT")) {
        long rawTextBytes = events.stream().mapToLong(e -> e.metaBytes().length).sum();
        assertTrue(
            lcauTotalBytes < rawTextBytes + events.size() * 16L,
            "Zero-LZ content-addressed meta pool must add minimal framing over unique raw text, got "
                + lcauTotalBytes
                + " vs raw "
                + rawTextBytes);
      } else if (name.equals("ADVERSARIAL_PURE_RANDOM")) {
        assertTrue(
            lcauTotalBytes < tunedLowCardZstdBytes,
            "Minimax COLUMNAR_BITPACK must beat tuned LC+Zstd(3) even on pure random noise");
        assertTrue(
            lcauTotalBytes < colZstdBytes,
            "Minimax COLUMNAR_BITPACK must beat Per-Col Zstd(3) even on pure random noise");
        assertTrue(
            lcauTotalBytes < colLz4Bytes,
            "Minimax COLUMNAR_BITPACK must beat Per-Col LZ4 even on pure random noise");
      }
    }
    System.out.println("----------------------------------------------------------------------------------------------------");
  }

  // =========================================================================
  // 3. Bounded Query I/O: ChunkMiniDirectory Seek, 30-Day ZoneTree, LIMIT k
  // =========================================================================

  @Test
  void auditSingleChunkSeek30DayZoneTreeAndLimitKProof(@TempDir Path dir) throws IOException {
    // --- Proof C.3: Single-chunk positioned read via ChunkMiniDirectory (< 10% segment I/O) ---
    Path seekDir = dir.resolve("audit-seek");
    List<AuditEvent> regionEvents = new ArrayList<>();
    for (int c = 0; c < 128; c++) {
      int cx = c & 15;
      int cz = c >>> 4;
      for (int i = 0; i < 80; i++) {
        regionEvents.add(
            new AuditEvent(
                1000L + c * 100L + i,
                "minecraft:overworld",
                (cx << 4) + (i & 15),
                64 + ((i >>> 4) & 7),
                (cz << 4) + ((i * 3) & 15),
                1 + (c % 16),
                LcauArchiveFormat.ACTION_BLOCK_PLACE,
                0,
                1 + (i % 12),
                0,
                new byte[0],
                0L));
      }
    }
    AuditConfig cfg =
        new AuditConfig(
            CaptureMode.STRICT, false, 4096, 1024, 30, SidecarMode.NONE, ConflictPolicy.PRESERVE_NEWER, false);
    try (LcauArchiveEngine engine = LcauArchiveEngine.openWritable(seekDir, cfg, null)) {
      engine.appendRegionEpoch("minecraft:overworld", 0, 0, regionEvents, 0L, 0L);
      long segSize = Files.size(engine.dataSegmentPath(1L));

      engine.resetIoStats();
      LcauArchiveEngine.QueryResult res =
          engine.inspectBlock("minecraft:overworld", 0, 64, 0, 0L, 100_000L, false);
      assertEquals(1, res.events().size());
      long bytesRead = engine.diskBytesRead();
      System.out.printf(
          Locale.ROOT,
          "[PROOF ADR-055 Single-Chunk Seek] segmentSize=%,d B | diskBytesRead=%,d B (%.2f%% of segment)%n",
          segSize,
          bytesRead,
          (100.0 * bytesRead) / segSize);
      assertTrue(
          bytesRead < segSize / 10L,
          "ChunkMiniDirectory seek must read <10% of 128-chunk segment, read " + bytesRead + "/" + segSize);
      assertEquals(1L, engine.diskReadCount(), "Resident SegmentDir must issue strictly 1 pread per chunk");
    }

    // --- Proof C.6: Direct LCAX single-chunk probe + inverted ActorToChunkIndex skip ---
    Path sidecarSeekDir = dir.resolve("audit-sidecar-seek");
    List<AuditEvent> actorSpreadEvents = new ArrayList<>(regionEvents.size());
    for (int c = 0; c < 128; c++) {
      int cx = c & 15;
      int cz = c >>> 4;
      int actor = (c == 73) ? 777 : (1 + (c % 16));
      for (int i = 0; i < 80; i++) {
        actorSpreadEvents.add(
            new AuditEvent(
                1000L + c * 100L + i,
                "minecraft:overworld",
                (cx << 4) + (i & 15),
                64 + ((i >>> 4) & 7),
                (cz << 4) + ((i * 3) & 15),
                actor,
                LcauArchiveFormat.ACTION_BLOCK_PLACE,
                0,
                1 + (i % 12),
                0,
                new byte[0],
                0L));
      }
    }
    AuditConfig exactCfg =
        new AuditConfig(
            CaptureMode.STRICT,
            false,
            4096,
            1024,
            30,
            SidecarMode.EXACT_HASH,
            ConflictPolicy.PRESERVE_NEWER,
            false);
    try (LcauArchiveEngine engine = LcauArchiveEngine.openWritable(sidecarSeekDir, exactCfg, null)) {
      engine.appendRegionEpoch("minecraft:overworld", 0, 0, actorSpreadEvents, 0L, 0L);
      long segSize = Files.size(engine.dataSegmentPath(1L));
      long scSize = Files.size(engine.sidecarPath(1L));

      // 1. Single-chunk /co i probe reads strictly header + dir + 1 filter entry << scSize.
      engine.resetIoStats();
      LcauArchiveEngine.QueryResult pointHit =
          engine.inspectBlock("minecraft:overworld", 0, 64, 0, 0L, 100_000L, false);
      assertEquals(1, pointHit.events().size());
      assertEquals(1, pointHit.chunksDecoded());
      long scPointBytes = engine.sidecarBytesRead();
      System.out.printf(
          Locale.ROOT,
          "[PROOF ADR-055 LCAX Positioned Probe] sidecarSize=%,d B | pointProbeBytes=%,d B (%.2f%%)%n",
          scSize,
          scPointBytes,
          (100.0 * scPointBytes) / scSize);
      assertTrue(
          scPointBytes > 0 && scPointBytes < scSize / 10L,
          "LCAX single-chunk probe must read <10% of 128-chunk EXACT_HASH sidecar, got "
              + scPointBytes
              + "/"
              + scSize);

      // 2. Inverted ActorToChunkIndex decodes strictly 1 chunk out of 128 for rare actor 777.
      engine.resetIoStats();
      LcauArchiveEngine.QueryResult actorHit = engine.lookupActor(777, 0L, 100_000L);
      assertEquals(80, actorHit.events().size());
      assertEquals(1, actorHit.chunksDecoded(), "ActorToChunkIndex must decode strictly 1 of 128 chunks");
      long actorDataBytes = engine.diskBytesRead();
      long actorScBytes = engine.sidecarBytesRead();
      System.out.printf(
          Locale.ROOT,
          "[PROOF ADR-055 LCAX Actor Skip] decodedChunks=%d/128 | dataBytesRead=%,d/%,d B (%.2f%%) | sidecarBytesRead=%,d/%,d B (%.2f%%)%n",
          actorHit.chunksDecoded(),
          actorDataBytes,
          segSize,
          (100.0 * actorDataBytes) / segSize,
          actorScBytes,
          scSize,
          (100.0 * actorScBytes) / scSize);
      assertTrue(actorDataBytes < segSize / 10L, "Actor lookup must read <10% of segment");
      assertTrue(actorScBytes < scSize / 4L, "Actor sidecar probe must read <25% of sidecar");
    }

    // --- Proof C.4: O(log_16 E) ZoneTree pruning over E = 8,640 30-day 5-minute epochs ---
    int totalEpochs = 8_640; // 30 days * 24h * 12 epochs/hour
    List<ZoneEntry> entries = new ArrayList<>(totalEpochs);
    Random rng = new Random(9090L);
    for (int ep = 0; ep < totalEpochs; ep++) {
      long t0 = ep * 6_000L;
      long t1 = t0 + 5_999L;
      long[] mask = new long[16];
      int activeChunk = (ep == 5_432) ? 777 : rng.nextInt(512);
      mask[activeChunk >>> 6] |= (1L << (activeChunk & 63));
      int actor = (ep == 5_432) ? 999 : (1 + rng.nextInt(32));
      entries.add(
          new ZoneEntry(
              ep + 1L,
              "minecraft:overworld",
              0,
              0,
              ep + 1L,
              t0,
              t1,
              mask,
              LcauArchiveFormat.bloomBit64(actor),
              LcauArchiveFormat.bloomBit64(1),
              1,
              ep,
              0L,
              0L));
    }
    ZoneTree tree = ZoneTree.build(entries);
    int[] visitedTime = new int[1];
    List<ZoneEntry> timeMatches =
        tree.query(
            "minecraft:overworld",
            0,
            0,
            0,
            0,
            777,
            null,
            5_432L * 6_000L,
            5_432L * 6_000L + 5_000L,
            visitedTime);
    assertEquals(1, timeMatches.size());
    assertEquals(5_433L, timeMatches.get(0).segmentId());

    int[] visitedChunkAcrossAll30Days = new int[1];
    List<ZoneEntry> chunkMatches =
        tree.query("minecraft:overworld", 0, 0, 0, 0, 777, null, 0L, Long.MAX_VALUE, visitedChunkAcrossAll30Days);
    assertEquals(1, chunkMatches.size());
    assertEquals(5_433L, chunkMatches.get(0).segmentId());

    System.out.printf(
        Locale.ROOT,
        "[PROOF ADR-055 30-Day ZoneTree E=8,640] timeWindowNodesVisited=%d | full30DaySelectiveChunkNodesVisited=%d (vs 8,640 linear)%n",
        visitedTime[0],
        visitedChunkAcrossAll30Days[0]);
    assertTrue(visitedTime[0] <= 64, "O(log_16 E) time-window query must visit <= 64 nodes, got " + visitedTime[0]);
    assertTrue(
        visitedChunkAcrossAll30Days[0] <= 64,
        "O(log_16 E) selective-chunk query over 30 days must visit <= 64 nodes, got "
            + visitedChunkAcrossAll30Days[0]);

    // --- Proof C.5: Reverse-chronological lookupRecent(..., LIMIT k) early termination ---
    Path recentDir = dir.resolve("audit-recent");
    try (LcauArchiveEngine engine = LcauArchiveEngine.openWritable(recentDir, cfg, null)) {
      for (int ep = 1; ep <= 10; ep++) {
        List<AuditEvent> epEvents = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
          epEvents.add(
              new AuditEvent(
                  ep * 1000L + i,
                  "minecraft:overworld",
                  3,
                  64,
                  3,
                  7,
                  LcauArchiveFormat.ACTION_BLOCK_PLACE,
                  0,
                  ep,
                  0,
                  new byte[0],
                  0L));
        }
        engine.appendRegionEpoch("minecraft:overworld", 0, 0, epEvents, 0L, 0L);
      }
      LcauArchiveEngine.QueryResult recent =
          engine.lookupRecent("minecraft:overworld", 0, 15, 0, 128, 0, 15, 7, 0L, 100_000L, 5);
      assertEquals(5, recent.events().size());
      assertEquals(1, recent.segmentsScanned(), "LIMIT 5 must stop after scanning only the newest segment");
      assertEquals(10_009L, recent.events().get(0).tick());
      assertEquals(10_005L, recent.events().get(4).tick());
    }
  }

  @Test
  void edgeCaseModesStateLinkedAstAndCorruptionGuardsProof(@TempDir Path dir) throws IOException {
    // 1. State-linked CausalAstCodec across all parametric AST nodes (BOX_FILL, RAY_STROKE with
    // variable dt, PISTON_OSC with variable dt & metadata, forward WATER_MIRROR with variable dt,
    // FIXED_POS_BURST with varying states/amounts/meta, BOX_BITMASK with varying states/ticks,
    // OP_LIFTED_RUN, and MICRO_INLINE).
    Path pitrDir = dir.resolve("edge-pitr");
    Path auditDir = dir.resolve("edge-audit");
    int[][] chunk = new int[12][4096];
    for (int s = 0; s < 12; s++) {
      Arrays.fill(chunk[s], s < 4 ? 1 : 0);
    }
    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(pitrDir, PitrConfig.defaults());
        LcauArchiveEngine audit =
            LcauArchiveEngine.openWritable(
                auditDir,
                new AuditConfig(
                    CaptureMode.STRICT,
                    true,
                    4096,
                    1024,
                    30,
                    SidecarMode.BLOOM_4B,
                    ConflictPolicy.PRESERVE_NEWER,
                    false),
                pitr)) {
      pitr.beginEpoch(1000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, chunk).commit();

      List<AuditEvent> evs = new ArrayList<>();
      long t = 100L;
      byte[] m1 = "meta-alpha-payload-for-compression-and-dedup".getBytes(StandardCharsets.UTF_8);
      byte[] m2 = "meta-beta-payload-for-compression-and-dedup".getBytes(StandardCharsets.UTF_8);
      // Ray stroke with variable dt, amount, and metadata.
      for (int k = 0; k < 6; k++) {
        t += (k % 3) + 1;
        evs.add(new AuditEvent(t, "minecraft:overworld", k, 64, 1, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 5, 2, m1, 901L));
      }
      // Piston oscillation with variable dt and metadata.
      for (int k = 0; k < 6; k++) {
        t += (k % 2) + 1;
        boolean ext = (k & 1) == 0;
        evs.add(new AuditEvent(t, "minecraft:overworld", 10, 65, 10, 2, LcauArchiveFormat.ACTION_BLOCK_CHANGE, ext ? 1 : 33, ext ? 33 : 1, 1, m2, 902L));
      }
      // Forward water mirror with non-constant second-half dt and varying states.
      for (int k = 0; k < 4; k++) {
        t += 1;
        evs.add(new AuditEvent(t, "minecraft:overworld", 2 + k, 66, 3, 3, LcauArchiveFormat.ACTION_BLOCK_CHANGE, k, 9 + k, 1, m1, 903L));
      }
      for (int k = 0; k < 4; k++) {
        t += (k + 2);
        evs.add(new AuditEvent(t, "minecraft:overworld", 2 + k, 66, 3, 3, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 9 + k, k, 1, m1, 903L));
      }
      // Fixed-pos burst with varying states, amounts, metadata, and variable dt.
      for (int k = 0; k < 5; k++) {
        t += (k % 3) + 1;
        evs.add(new AuditEvent(t, "minecraft:overworld", 7, 67, 7, 4, LcauArchiveFormat.ACTION_CONTAINER_ADD, k, 100 + k, k + 1, (k & 1) == 0 ? m1 : m2, 904L));
      }
      // Box bitmask with varying states, amounts, metadata, and variable dt.
      for (int y = 70; y < 72; y++) {
        for (int z = 8; z < 10; z++) {
          for (int x = 8; x < 10; x++) {
            if (x == 9 && z == 9 && y == 71) continue;
            t += 1 + (x & 1);
            evs.add(new AuditEvent(t, "minecraft:overworld", x, y, z, 5, LcauArchiveFormat.ACTION_BLOCK_BREAK, 1 + (x & 1), y & 1, 1 + (z & 1), (x & 1) == 0 ? m1 : new byte[0], 905L));
          }
        }
      }
      // General lifted run (non-monotone coords, varying states/meta/dt).
      int[] xs = {1, 14, 2, 13, 3, 12};
      for (int k = 0; k < xs.length; k++) {
        t += 1 + (k & 1);
        evs.add(new AuditEvent(t, "minecraft:overworld", xs[k], 74 + (k % 2), 15 - xs[k], 6, LcauArchiveFormat.ACTION_BLOCK_PLACE, k, 20 + k, k, (k & 1) == 0 ? m2 : new byte[0], 906L));
      }
      // Large repeated single-byte & dense-alphabet metadata exercising Huffman modes 0, 1, 2 & LZ77 >= 131 B match.
      byte[] repeated = new byte[400];
      Arrays.fill(repeated, (byte) 'A');
      byte[] longMatch = new byte[512];
      for (int i = 0; i < 200; i++) {
        longMatch[i] = (byte) (32 + (i % 90));
        longMatch[200 + i] = longMatch[i];
      }
      byte[] denseAlpha = new byte[1200];
      for (int i = 0; i < denseAlpha.length; i++) {
        denseAlpha[i] = (byte) ((i * 7 + (i >>> 3)) & 0xFF);
      }
      // Skewed Fibonacci-like payload triggering >15-bit Huffman depth clamping & Kraft rebalancing.
      ByteArrayOutputStream fibOut = new ByteArrayOutputStream();
      int[] fibFreqs = {1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377, 610, 987, 1597, 2584};
      for (int sym = 0; sym < fibFreqs.length; sym++) {
        for (int c = 0; c < fibFreqs[sym]; c++) {
          fibOut.write(sym);
        }
      }
      evs.add(new AuditEvent(t + 10, "minecraft:overworld", 4, 64, 4, 7, LcauArchiveFormat.ACTION_CHAT, 0, 0, 0, repeated, 0L));
      evs.add(new AuditEvent(t + 20, "minecraft:overworld", 4, 64, 4, 7, LcauArchiveFormat.ACTION_CHAT, 0, 0, 0, longMatch, 0L));
      evs.add(new AuditEvent(t + 30, "minecraft:overworld", 4, 64, 4, 7, LcauArchiveFormat.ACTION_CHAT, 0, 0, 0, denseAlpha, 0L));
      evs.add(new AuditEvent(t + 40, "minecraft:overworld", 4, 64, 4, 7, LcauArchiveFormat.ACTION_CHAT, 0, 0, 0, fibOut.toByteArray(), 0L));

      pitr.beginEpoch(2000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, chunk).commit();
      audit.appendRegionEpoch("minecraft:overworld", 0, 0, evs, 1L, 2L);

      // Reopen read-only to exercise LcauMetaPool zero-LZ paged loading and verify exact parity.
      try (LcauArchiveEngine ro =
          LcauArchiveEngine.openReadOnly(
              auditDir,
              new AuditConfig(
                  CaptureMode.STRICT,
                  true,
                  4096,
                  1024,
                  30,
                  SidecarMode.BLOOM_4B,
                  ConflictPolicy.PRESERVE_NEWER,
                  false),
              pitr)) {
        assertEquals(evs, ro.readAllEvents());
        assertTrue(ro.verify().healthy());
        assertEquals(0, ro.lookupRecent("minecraft:overworld", 0, 15, 0, 128, 0, 15, null, 0L, Long.MAX_VALUE, 0).events().size());
        assertTrue(ro.lookupActor(7, 0L, Long.MAX_VALUE).events().size() >= 4);
      }
    }

    // 2. Verify RAW_PACKED Tier 4 single-octant fault quarantine + octantsEqual across flat & bundled slabs.
    Path rawDir = dir.resolve("edge-raw-fault");
    Random rng = new Random(777L);
    int[] whiteNoise = new int[4096];
    for (int i = 0; i < 4096; i++) {
      whiteNoise[i] = rng.nextInt(4096);
    }
    long rawRef;
    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(rawDir, PitrConfig.defaults())) {
      rawRef = pitr.merklePool().putSection(whiteNoise, 0L);
      long rawRef2 = pitr.merklePool().putSection(whiteNoise, 0L);
      assertEquals(rawRef, rawRef2);
      long oct0 = pitr.merklePool().decodeSectionNode(rawRef).octantRefs()[0];
      assertTrue(pitr.merklePool().octantsEqual(oct0, oct0));
      assertEquals(64, pitr.merklePool().decodeOctantMorton(oct0).length);
    }
    LcpSlabPool.BlockLocation loc =
        LcpSlabPool.reverseScanSegments(rawDir.resolve("pool")).recoveredLocations().get(rawRef);
    int oct3Off;
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(rawDir, PitrConfig.defaults())) {
      oct3Off = ro.merklePool().embeddedOctantPayloadOffset(rawRef, 3);
    }
    Path segFile = LcpSlabPool.segmentPath(rawDir.resolve("pool"), loc.segmentId());
    byte[] segBytes = Files.readAllBytes(segFile);
    segBytes[(int) loc.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES + oct3Off] ^= 0x02;
    Files.write(segFile, segBytes);
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(rawDir, PitrConfig.defaults())) {
      List<LcpFault> faults = new ArrayList<>();
      int[] rec = ro.merklePool().decodeSectionResilient(rawRef, "minecraft:overworld", 0, 0, 0, 0, 1L, faults);
      assertEquals(1, faults.size());
      assertEquals(3, faults.get(0).octantIdx());
      assertEquals(whiteNoise[0], rec[0]);
    }

    // 3. CausalAstCodec COALESCED mode, empty chunk, and fail-closed corruption guards.
    Path coalDir = dir.resolve("edge-coalesced");
    io.github.dailystruggle.anvil.audit.LcauMetaPool mp =
        new io.github.dailystruggle.anvil.audit.LcauMetaPool(coalDir);
    CausalAstCodec.EncodedChunkBlock emptyBlk =
        CausalAstCodec.encodeChunkBlock("minecraft:overworld", 0, 0, List.of(), CaptureMode.STRICT, mp, null);
    assertEquals(0, CausalAstCodec.decodeChunkBlock("minecraft:overworld", emptyBlk.bytes(), mp, null).size());

    List<AuditEvent> churn =
        List.of(
            new AuditEvent(10L, "minecraft:overworld", 1, 64, 1, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, new byte[0], 0L),
            new AuditEvent(11L, "minecraft:overworld", 1, 64, 1, 1, LcauArchiveFormat.ACTION_BLOCK_BREAK, 4, 0, 0, new byte[0], 0L),
            new AuditEvent(12L, "minecraft:overworld", 2, 64, 2, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, new byte[0], 0L),
            new AuditEvent(13L, "minecraft:overworld", 2, 64, 2, 1, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 4, 7, 0, new byte[0], 0L),
            new AuditEvent(14L, "minecraft:overworld", 3, 64, 3, 1, LcauArchiveFormat.ACTION_CONTAINER_ADD, 0, 265, 5, new byte[0], 0L),
            new AuditEvent(15L, "minecraft:overworld", 3, 64, 3, 1, LcauArchiveFormat.ACTION_CONTAINER_REMOVE, 0, 265, 5, new byte[0], 0L),
            new AuditEvent(16L, "minecraft:overworld", 4, 64, 4, 1, LcauArchiveFormat.ACTION_CONTAINER_ADD, 0, 265, 2, new byte[0], 0L),
            new AuditEvent(17L, "minecraft:overworld", 4, 64, 4, 1, LcauArchiveFormat.ACTION_CONTAINER_REMOVE, 0, 265, 5, new byte[0], 0L),
            new AuditEvent(18L, "minecraft:overworld", 5, 64, 5, 1, LcauArchiveFormat.ACTION_CHAT, 0, 0, 0, "hi".getBytes(StandardCharsets.UTF_8), 0L));
    CausalAstCodec.EncodedChunkBlock coalBlk =
        CausalAstCodec.encodeChunkBlock("minecraft:overworld", 0, 0, churn, CaptureMode.COALESCED, mp, null);
    List<AuditEvent> coalDecoded =
        CausalAstCodec.decodeChunkBlock("minecraft:overworld", coalBlk.bytes(), mp, null);
    assertEquals(3, coalDecoded.size());

    // Fail-closed corruption guards on CausalAstCodec.decodeChunkBlock.
    org.junit.jupiter.api.Assertions.assertThrows(
        LcauArchiveFormat.LcauCorruptionException.class,
        () -> CausalAstCodec.decodeChunkBlock("minecraft:overworld", new byte[4], mp, null));
    byte[] badCrc = Arrays.copyOf(coalBlk.bytes(), coalBlk.bytes().length);
    badCrc[badCrc.length - 1] ^= 0x55;
    org.junit.jupiter.api.Assertions.assertThrows(
        LcauArchiveFormat.LcauCorruptionException.class,
        () -> CausalAstCodec.decodeChunkBlock("minecraft:overworld", badCrc, mp, null));
  }

  // =========================================================================
  // Workload Generators
  // =========================================================================

  private static List<AuditEvent> buildCuboidBoxFillWorkload(int count) {
    List<AuditEvent> out = new ArrayList<>(count);
    long tick = 50_000L;
    int emitted = 0;
    for (int y = 64; y < 68 && emitted < count; y++) {
      for (int z = 0; z < 16 && emitted < count; z++) {
        for (int x = 0; x < 16 && emitted < count; x++) {
          out.add(
              new AuditEvent(
                  tick,
                  "minecraft:overworld",
                  x,
                  y,
                  z,
                  1,
                  LcauArchiveFormat.ACTION_BLOCK_PLACE,
                  0,
                  4,
                  0,
                  new byte[0],
                  7001L));
          emitted++;
        }
      }
    }
    return out;
  }

  private static List<AuditEvent> buildPistonOscillationWorkload(int count) {
    List<AuditEvent> out = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      boolean ext = (i & 1) == 0;
      out.add(
          new AuditEvent(
              10_000L + i * 2L,
              "minecraft:overworld",
              5,
              70,
              6,
              3,
              LcauArchiveFormat.ACTION_BLOCK_CHANGE,
              ext ? 1 : 33,
              ext ? 33 : 1,
              0,
              new byte[0],
              8001L));
    }
    return out;
  }

  private static List<AuditEvent> buildCausalStructuredWorkload() {
    List<AuditEvent> out = new ArrayList<>();
    long t = 20_000L;
    // 1. Cuboid fill (256 blocks)
    for (int y = 64; y < 66; y++) {
      for (int z = 0; z < 16; z++) {
        for (int x = 0; x < 8; x++) {
          out.add(new AuditEvent(t, "minecraft:overworld", x, y, z, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 5, 0, new byte[0], 101L));
        }
      }
    }
    t += 40;
    // 2. Linear bridge ray (16 blocks)
    for (int x = 0; x < 16; x++) {
      out.add(new AuditEvent(t + x * 2L, "minecraft:overworld", x, 72, 10, 2, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, new byte[0], 102L));
    }
    t += 100;
    // 3. TNT crater in canonical YZX order (48 blocks inside 4x4x4 box)
    for (int y = 60; y < 64; y++) {
      for (int z = 4; z < 8; z++) {
        for (int x = 4; x < 8; x++) {
          if (((x + y + z) & 3) != 0) {
            out.add(new AuditEvent(t, "minecraft:overworld", x, y, z, 99, LcauArchiveFormat.ACTION_BLOCK_BREAK, 1, 0, 0, new byte[0], 103L));
          }
        }
      }
    }
    t += 50;
    // 4. Water spread + symmetric reverse recede (2 * 24 events)
    for (int k = 0; k < 24; k++) {
      out.add(new AuditEvent(t + k, "minecraft:overworld", k & 7, 65 + (k >>> 3), 2, 98, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 0, 9, 0, new byte[0], 104L));
    }
    for (int k = 23; k >= 0; k--) {
      out.add(new AuditEvent(t + 100 + (23 - k), "minecraft:overworld", k & 7, 65 + (k >>> 3), 2, 98, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 9, 0, 0, new byte[0], 104L));
    }
    t += 200;
    // 5. Hopper burst at fixed container (200 events)
    byte[] itemMeta = "minecraft:iron_ingot".getBytes(StandardCharsets.UTF_8);
    for (int i = 0; i < 200; i++) {
      out.add(new AuditEvent(t + i * 8L, "minecraft:overworld", 9, 64, 9, 97, LcauArchiveFormat.ACTION_CONTAINER_ADD, 0, 265, 1, itemMeta, 105L));
    }
    t += 2000;
    // 6. Piston oscillations (120 events)
    for (int i = 0; i < 120; i++) {
      boolean ext = (i & 1) == 0;
      out.add(new AuditEvent(t + i * 2L, "minecraft:overworld", 12, 68, 12, 96, LcauArchiveFormat.ACTION_BLOCK_CHANGE, ext ? 1 : 33, ext ? 33 : 1, 0, new byte[0], 106L));
    }
    return out;
  }

  private static List<AuditEvent> buildRealisticSurvivalWorkload(int targetEvents) {
    List<AuditEvent> out = new ArrayList<>(targetEvents);
    Random rng = new Random(1337L);
    long tick = 100_000L;
    byte[][] itemTemplates = {
      "minecraft:cobblestone".getBytes(StandardCharsets.UTF_8),
      "minecraft:oak_planks".getBytes(StandardCharsets.UTF_8),
      "minecraft:iron_ingot".getBytes(StandardCharsets.UTF_8),
      "minecraft:diamond".getBytes(StandardCharsets.UTF_8)
    };
    long causeSeq = 1L;
    while (out.size() < targetEvents) {
      int roll = rng.nextInt(100);
      int cx = rng.nextInt(4);
      int cz = rng.nextInt(4);
      int actor = 1 + rng.nextInt(16);
      if (roll < 25) {
        // Player build/mine linear stroke (6..16 blocks)
        int len = 6 + rng.nextInt(11);
        int x0 = (cx << 4) + rng.nextInt(6);
        int y0 = 64 + rng.nextInt(16);
        int z0 = (cz << 4) + rng.nextInt(16);
        int mat = 2 + rng.nextInt(6);
        long cid = causeSeq++;
        for (int k = 0; k < len && out.size() < targetEvents; k++) {
          tick += 2;
          out.add(new AuditEvent(tick, "minecraft:overworld", x0 + (k % 10), y0, z0, actor, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, mat, 0, new byte[0], cid));
        }
      } else if (roll < 45) {
        // Hopper farm burst (16..40 transfers at fixed coord)
        int len = 16 + rng.nextInt(25);
        int x = (cx << 4) + rng.nextInt(16);
        int z = (cz << 4) + rng.nextInt(16);
        byte[] meta = itemTemplates[rng.nextInt(itemTemplates.length)];
        long cid = causeSeq++;
        for (int k = 0; k < len && out.size() < targetEvents; k++) {
          tick += 8;
          out.add(new AuditEvent(tick, "minecraft:overworld", x, 64, z, 97, LcauArchiveFormat.ACTION_CONTAINER_ADD, 0, 265, 1, meta, cid));
        }
      } else if (roll < 65) {
        // Piston oscillation burst (12..30 cycles)
        int len = 12 + rng.nextInt(19);
        int x = (cx << 4) + rng.nextInt(16);
        int z = (cz << 4) + rng.nextInt(16);
        long cid = causeSeq++;
        for (int k = 0; k < len && out.size() < targetEvents; k++) {
          tick += 2;
          boolean ext = (k & 1) == 0;
          out.add(new AuditEvent(tick, "minecraft:overworld", x, 66, z, 96, LcauArchiveFormat.ACTION_BLOCK_CHANGE, ext ? 1 : 33, ext ? 33 : 1, 0, new byte[0], cid));
        }
      } else if (roll < 80) {
        // Explosion crater (20..40 blocks in canonical order)
        int bx = (cx << 4) + rng.nextInt(10);
        int by = 60 + rng.nextInt(10);
        int bz = (cz << 4) + rng.nextInt(10);
        long cid = causeSeq++;
        tick += 5;
        for (int dy = 0; dy < 3 && out.size() < targetEvents; dy++) {
          for (int dz = 0; dz < 4 && out.size() < targetEvents; dz++) {
            for (int dx = 0; dx < 4 && out.size() < targetEvents; dx++) {
              if (rng.nextInt(4) != 0) {
                out.add(new AuditEvent(tick, "minecraft:overworld", bx + dx, by + dy, bz + dz, 99, LcauArchiveFormat.ACTION_BLOCK_BREAK, 1, 0, 0, new byte[0], cid));
              }
            }
          }
        }
      } else {
        // Atomic single survival edits
        tick += 1 + rng.nextInt(5);
        out.add(
            new AuditEvent(
                tick,
                "minecraft:overworld",
                (cx << 4) + rng.nextInt(16),
                50 + rng.nextInt(40),
                (cz << 4) + rng.nextInt(16),
                actor,
                rng.nextBoolean() ? LcauArchiveFormat.ACTION_BLOCK_BREAK : LcauArchiveFormat.ACTION_BLOCK_PLACE,
                rng.nextInt(8),
                rng.nextInt(8),
                0,
                new byte[0],
                0L));
      }
    }
    return out;
  }

  private static List<AuditEvent> buildUltraSparseWorkload(int chunks) {
    List<AuditEvent> out = new ArrayList<>(chunks);
    for (int c = 0; c < chunks; c++) {
      int cx = c & 7;
      int cz = c >>> 3;
      out.add(
          new AuditEvent(
              1_000L + c * 20L,
              "minecraft:overworld",
              (cx << 4) + 5,
              64,
              (cz << 4) + 7,
              1 + (c % 4),
              LcauArchiveFormat.ACTION_BLOCK_PLACE,
              0,
              4,
              0,
              new byte[0],
              0L));
    }
    return out;
  }

  private static List<AuditEvent> buildUniqueTextWorkload(int count) {
    List<AuditEvent> out = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      String msg =
          String.format(
              Locale.ROOT,
              "{\"sender\":\"player_%03d\",\"msg\":\"trading %d enchanted diamond pickaxes at spawn coords x=%d z=%d seq=%06d\"}",
              i % 32,
              1 + (i % 64),
              (i * 17) % 500,
              (i * 31) % 500,
              i);
      out.add(
          new AuditEvent(
              5_000L + i * 10L,
              "minecraft:overworld",
              4,
              64,
              4,
              1 + (i % 32),
              LcauArchiveFormat.ACTION_CHAT,
              0,
              0,
              0,
              msg.getBytes(StandardCharsets.UTF_8),
              0L));
    }
    return out;
  }

  private static List<AuditEvent> buildAdversarialRandomWorkload(int count) {
    List<AuditEvent> out = new ArrayList<>(count);
    Random rng = new Random(0xBEEFCAFE_1234L);
    long tick = 10_000L;
    for (int i = 0; i < count; i++) {
      tick += 1 + rng.nextInt(120);
      out.add(
          new AuditEvent(
              tick,
              "minecraft:overworld",
              rng.nextInt(16),
              -64 + rng.nextInt(384),
              rng.nextInt(16),
              rng.nextInt(256),
              rng.nextInt(5),
              rng.nextInt(1024),
              rng.nextInt(1024),
              rng.nextInt(64),
              new byte[0],
              0L));
    }
    return out;
  }

  // =========================================================================
  // Competitor Reference Encoders (Exact Same Canonical Event Stream)
  // =========================================================================

  /** Per-Column Zstd(3) or LZ4 (CoreProtect v25 / HyperProtect columnar baseline). */
  private static long encodePerColumnCompetitor(List<AuditEvent> events, boolean useZstd) {
    int n = events.size();
    ByteBuffer ticks = ByteBuffer.allocate(n * 8).order(ByteOrder.LITTLE_ENDIAN);
    ByteBuffer xs = ByteBuffer.allocate(n * 4).order(ByteOrder.LITTLE_ENDIAN);
    ByteBuffer ys = ByteBuffer.allocate(n * 2).order(ByteOrder.LITTLE_ENDIAN);
    ByteBuffer zs = ByteBuffer.allocate(n * 4).order(ByteOrder.LITTLE_ENDIAN);
    ByteBuffer actors = ByteBuffer.allocate(n * 4).order(ByteOrder.LITTLE_ENDIAN);
    ByteBuffer actions = ByteBuffer.allocate(n).order(ByteOrder.LITTLE_ENDIAN);
    ByteBuffer olds = ByteBuffer.allocate(n * 4).order(ByteOrder.LITTLE_ENDIAN);
    ByteBuffer news = ByteBuffer.allocate(n * 4).order(ByteOrder.LITTLE_ENDIAN);
    ByteBuffer amounts = ByteBuffer.allocate(n * 4).order(ByteOrder.LITTLE_ENDIAN);
    ByteBuffer causes = ByteBuffer.allocate(n * 8).order(ByteOrder.LITTLE_ENDIAN);
    ByteArrayOutputStream metaOut = new ByteArrayOutputStream();

    for (AuditEvent e : events) {
      ticks.putLong(e.tick());
      xs.putInt(e.x());
      ys.putShort((short) e.y());
      zs.putInt(e.z());
      actors.putInt(e.actorId());
      actions.put((byte) e.action());
      olds.putInt(e.oldState());
      news.putInt(e.newState());
      amounts.putInt(e.amount());
      causes.putLong(e.rootCauseId());
      byte[] m = e.metaBytes();
      LcpArchiveFormat.writeVarInt(metaOut, m.length);
      metaOut.write(m, 0, m.length);
    }

    byte[][] cols = {
      ticks.array(),
      xs.array(),
      ys.array(),
      zs.array(),
      actors.array(),
      actions.array(),
      olds.array(),
      news.array(),
      amounts.array(),
      causes.array(),
      metaOut.toByteArray()
    };
    long total = 64L; // row-group header
    for (byte[] col : cols) {
      if (col.length == 0) continue;
      total += 8L + (useZstd ? Zstd.compress(col, 3).length : LZ4_FAST.compress(col).length);
    }
    return total;
  }

  /**
   * Tuned ClickHouse/Parquet competitor: LowCardinality dictionary pre-encoding + delta-encoded
   * ticks/coordinates + 8,192-row granules + Zstd(3).
   */
  private static long encodeTunedLowCardinalityZstdCompetitor(List<AuditEvent> events) {
    int n = events.size();
    int granuleSize = 8_192;
    long total = 0L;
    for (int start = 0; start < n; start += granuleSize) {
      int end = Math.min(n, start + granuleSize);
      int m = end - start;
      Map<Integer, Integer> actorDict = new LinkedHashMap<>();
      Map<Integer, Integer> stateDict = new LinkedHashMap<>();
      ByteArrayOutputStream tickDelta = new ByteArrayOutputStream(m * 2);
      ByteArrayOutputStream xDelta = new ByteArrayOutputStream(m * 2);
      ByteArrayOutputStream yDelta = new ByteArrayOutputStream(m * 2);
      ByteArrayOutputStream zDelta = new ByteArrayOutputStream(m * 2);
      ByteArrayOutputStream actorIdx = new ByteArrayOutputStream(m);
      ByteArrayOutputStream actionCol = new ByteArrayOutputStream(m);
      ByteArrayOutputStream oldIdx = new ByteArrayOutputStream(m);
      ByteArrayOutputStream newIdx = new ByteArrayOutputStream(m);
      ByteArrayOutputStream amtCol = new ByteArrayOutputStream(m);
      ByteArrayOutputStream causeCol = new ByteArrayOutputStream(m);
      ByteArrayOutputStream metaCol = new ByteArrayOutputStream();

      long prevT = 0L;
      int prevX = 0;
      int prevY = 0;
      int prevZ = 0;
      long prevC = 0L;
      for (int i = start; i < end; i++) {
        AuditEvent e = events.get(i);
        LcpArchiveFormat.writeZigZagVarLong(tickDelta, e.tick() - prevT);
        prevT = e.tick();
        LcpArchiveFormat.writeZigZagVarInt(xDelta, e.x() - prevX);
        prevX = e.x();
        LcpArchiveFormat.writeZigZagVarInt(yDelta, e.y() - prevY);
        prevY = e.y();
        LcpArchiveFormat.writeZigZagVarInt(zDelta, e.z() - prevZ);
        prevZ = e.z();
        int ai = actorDict.computeIfAbsent(e.actorId(), ignored -> actorDict.size());
        LcpArchiveFormat.writeVarInt(actorIdx, ai);
        actionCol.write(e.action() & 0xFF);
        int oi = stateDict.computeIfAbsent(e.oldState(), ignored -> stateDict.size());
        int ni = stateDict.computeIfAbsent(e.newState(), ignored -> stateDict.size());
        LcpArchiveFormat.writeVarInt(oldIdx, oi);
        LcpArchiveFormat.writeVarInt(newIdx, ni);
        LcpArchiveFormat.writeZigZagVarInt(amtCol, e.amount());
        LcpArchiveFormat.writeZigZagVarLong(causeCol, e.rootCauseId() - prevC);
        prevC = e.rootCauseId();
        byte[] mb = e.metaBytes();
        LcpArchiveFormat.writeVarInt(metaCol, mb.length);
        metaCol.write(mb, 0, mb.length);
      }

      byte[][] cols = {
        tickDelta.toByteArray(),
        xDelta.toByteArray(),
        yDelta.toByteArray(),
        zDelta.toByteArray(),
        actorIdx.toByteArray(),
        actionCol.toByteArray(),
        oldIdx.toByteArray(),
        newIdx.toByteArray(),
        amtCol.toByteArray(),
        causeCol.toByteArray(),
        metaCol.toByteArray()
      };
      // Granule header + LowCardinality dictionary tables.
      total += 32L + (actorDict.size() + stateDict.size()) * 4L;
      for (byte[] col : cols) {
        if (col.length == 0) continue;
        byte[] z = Zstd.compress(col, 3);
        total += 4L + Math.min(z.length, col.length);
      }
    }
    return total;
  }

  private static byte[] packSectionsLe(int[][] sections) {
    ByteBuffer bb = ByteBuffer.allocate(sections.length * 4096 * 4).order(ByteOrder.LITTLE_ENDIAN);
    for (int[] sec : sections) {
      for (int v : sec) {
        bb.putInt(v);
      }
    }
    return bb.array();
  }

  private static List<AuditEvent> sortByChunkPreservingIntraChunkOrder(List<AuditEvent> events) {
    Map<Integer, List<AuditEvent>> byChunk = new java.util.TreeMap<>();
    for (AuditEvent e : events) {
      int cx = Math.floorDiv(e.x(), 16);
      int cz = Math.floorDiv(e.z(), 16);
      int localIdx = ((cz & 31) << 5) | (cx & 31);
      byChunk.computeIfAbsent(localIdx, ignored -> new ArrayList<>()).add(e);
    }
    List<AuditEvent> out = new ArrayList<>(events.size());
    for (List<AuditEvent> list : byChunk.values()) {
      out.addAll(list);
    }
    return out;
  }
}
