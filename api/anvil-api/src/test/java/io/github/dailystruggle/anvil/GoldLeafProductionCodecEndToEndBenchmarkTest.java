package io.github.dailystruggle.anvil;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.luben.zstd.Zstd;
import io.github.dailystruggle.anvil.audit.LcauArchiveEngine;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.CaptureMode;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.ConflictPolicy;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.SidecarMode;
import io.github.dailystruggle.anvil.pitr.LcpArchiveEngine;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpMerkleDiffEngine.BoxDiffResult;
import io.github.dailystruggle.anvil.pitr.LcpMerkleDiffEngine.VoxelEpochTransition;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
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
import java.util.TreeMap;
import java.util.stream.Stream;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import net.jpountz.lz4.LZ4Compressor;
import net.jpountz.lz4.LZ4Factory;
import net.jpountz.lz4.LZ4FastDecompressor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Disk-backed, JVM-warmed end-to-end production codec benchmark measuring exact lossless parity,
 * compression ratio differentials, and timing differentials across all production {@code :anvil-api}
 * storage engines ({@code LCA-ICD-3.0} region storage, {@code LCP-ICD-1.0} PITR Layer 0 + Layers
 * 1..3, and {@code LCAU-1.0 / LCAX-1.0} Audit in both solo and state-linked modes) against vanilla
 * {@code .mca} (Zlib), {@code .linear} (Zstd), disk-backed {@code LZ4}, {@code Zstd(3)},
 * {@code Zstd(3)} XOR-delta, tuned {@code LowCardinality + 8,192-granule Zstd(3)}, and real
 * CoreProtect-schema {@code SQLite 3.51}.
 *
 * @governedBy goldleaf-ADR-054
 * @governedBy goldleaf-ADR-055
 * @governedBy anvil-api-ADR-003
 * @governedBy anvil-api-ADR-004
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace REQ-GL-STOR-011
 * @trace REQ-RTP-S-004
 * @trace REQ-RTP-S-005
 */
@DisplayName("Production Codecs End-to-End Benchmark (Compression Ratio & Timing Differentials)")
class GoldLeafProductionCodecEndToEndBenchmarkTest {

  private static final LZ4Compressor LZ4_FAST = LZ4Factory.fastestInstance().fastCompressor();
  private static final LZ4FastDecompressor LZ4_DECOMP =
      LZ4Factory.fastestInstance().fastDecompressor();
  private static final String WORLD_ID = "minecraft:overworld";

  // =========================================================================
  // Suite 1: Production Region Storage Codec (LCA v3 vs .mca Zlib vs .linear Zstd vs Raw NBT)
  // =========================================================================

  @Test
  @DisplayName("Suite 1: Production LCA v3 vs .mca (Zlib) vs .linear (Zstd) End-to-End")
  void benchmarkProductionRegionCodecEndToEnd(@TempDir Path dir) throws IOException {
    String[][] fixtures = {
      {"1_20_R1", "/anvil/real/1_20_R1/r.0.0.mca", "/anvil/real/1_20_R1/r.0.0.linear"},
      {"1_21_R1", "/anvil/real/1_21_R1/r.0.0.mca", "/anvil/real/1_21_R1/r.0.0.linear"},
      {"26_1_R1", "/anvil/real/26_1_R1/r.0.0.mca", "/anvil/real/26_1_R1/r.0.0.linear"},
      {"26_3_R1", "/anvil/real/26_3_R1/r.0.0.mca", null},
      {"26_4_R1", "/anvil/real/26_4_R1/r.0.0.mca", null}
    };

    System.out.println();
    System.out.println(
        "==========================================================================================================================================");
    System.out.println(
        "SUITE 1: PRODUCTION REGION CODEC (LCA-ICD-3.0 vs Vanilla .mca Zlib vs .linear Zstd vs Raw NBT)");
    System.out.println(
        "==========================================================================================================================================");
    System.out.printf(
        Locale.ROOT,
        "%-10s | %6s | %10s | %10s | %10s | %10s | %8s | %8s | %8s | %12s | %12s%n",
        "Fixture",
        "Chunks",
        "Raw NBT",
        "MCA Zlib",
        "LinearZst",
        "LCA v3",
        "CR(MCA)",
        "CR(Lin)",
        "CR(LCA)",
        "dCR vs MCA",
        "dCR vs Lin");
    System.out.println(
        "------------------------------------------------------------------------------------------------------------------------------------------");

    StringBuilder timingTable = new StringBuilder();
    timingTable.append(
        String.format(
            Locale.ROOT,
            "%-10s | %10s | %10s | %10s | %10s | %10s | %10s | %10s | %10s%n",
            "Fixture",
            "Enc MCA",
            "Enc LCA",
            "Enc Diff",
            "View MCA",
            "View Lin",
            "View LCA",
            "View vsMCA",
            "View vsLin"));
    timingTable.append(
        "------------------------------------------------------------------------------------------------------------------------------------------\n");

    for (String[] fx : fixtures) {
      String label = fx[0];
      byte[] mcaBytes = loadResource(fx[1]);
      byte[] linearBytes = fx[2] != null ? loadResource(fx[2]) : null;

      List<int[]> coords = new ArrayList<>();
      List<LinkedHashMap<String, Object>> roots = new ArrayList<>();
      List<byte[]> rawNbtList = new ArrayList<>();
      long totalRawNbtBytes = 0L;
      for (int cz = 0; cz < 32; cz++) {
        for (int cx = 0; cx < 32; cx++) {
          if (AnvilReader.INSTANCE.isChunkGenerated(mcaBytes, cx, cz)) {
            AnvilReader.ChunkEntry entry = AnvilReader.readChunkEntry(mcaBytes, cx, cz);
            if (entry != null) {
              coords.add(new int[] {cx, cz});
              roots.add(entry.root);
              byte[] rawNbt = Nbt.writeNamedRoot("", entry.root);
              rawNbtList.add(rawNbt);
              totalRawNbtBytes += rawNbt.length;
            }
          }
        }
      }
      assertTrue(!coords.isEmpty(), "Expected generated chunks in " + label);

      // Write clean repacked MCA (Zlib level 6), Linear (if fixture present), and LCA v3 to disk.
      byte[] repackedMca = buildMcaZlib(coords, rawNbtList);
      byte[] lcaV3Bytes = LcaRegionWriter.transcodeFromMca(mcaBytes, 0, 0);

      Path mcaFile = dir.resolve(label + ".mca");
      Path lcaFile = dir.resolve(label + ".lca");
      Path linFile = linearBytes != null ? dir.resolve(label + ".linear") : null;
      Files.write(mcaFile, repackedMca);
      Files.write(lcaFile, lcaV3Bytes);
      if (linFile != null) {
        Files.write(linFile, linearBytes);
      }

      // Verify parity across generated full chunks (proto-chunks return null view in LCA).
      for (int i = 0; i < Math.min(16, coords.size()); i++) {
        if (!RegionFileReader.isFullChunkRoot(roots.get(i))) {
          continue;
        }
        int cx = coords.get(i)[0];
        int cz = coords.get(i)[1];
        AnvilChunkView refView = AnvilReader.INSTANCE.readChunkView(repackedMca, cx, cz);
        AnvilChunkView lcaView = LcaRegionReader.INSTANCE.readChunkView(lcaV3Bytes, cx, cz);
        if (refView != null) {
          assertNotNull(lcaView, "LCA v3 returned null view for full chunk (" + cx + "," + cz + ")");
          assertEquals(refView.blockIdAt(7, 64, 7), lcaView.blockIdAt(7, 64, 7));
        }
      }

      long mcaDisk = Files.size(mcaFile);
      long lcaDisk = Files.size(lcaFile);
      long linDisk = linFile != null ? Files.size(linFile) : -1L;

      double crMca = (double) totalRawNbtBytes / mcaDisk;
      double crLca = (double) totalRawNbtBytes / lcaDisk;
      double crLin = linDisk > 0 ? (double) totalRawNbtBytes / linDisk : Double.NaN;
      double dCrMca = crLca / crMca;
      double dCrLin = linDisk > 0 ? crLca / crLin : Double.NaN;

      System.out.printf(
          Locale.ROOT,
          "%-10s | %6d | %10s | %10s | %10s | %10s | %7.2fx | %8s | %7.2fx | %11.2fx | %12s%n",
          label,
          coords.size(),
          fmtBytes(totalRawNbtBytes),
          fmtBytes(mcaDisk),
          linDisk > 0 ? fmtBytes(linDisk) : "n/a",
          fmtBytes(lcaDisk),
          crMca,
          linDisk > 0 ? String.format(Locale.ROOT, "%.2fx", crLin) : "n/a",
          crLca,
          dCrMca,
          linDisk > 0 ? String.format(Locale.ROOT, "%.2fx", dCrLin) : "n/a");

      // Warmup + timed disk-backed Encode & View Decode.
      int dataVersion = AnvilReader.getDataVersion(roots.get(0));
      int encWarmup = 2;
      int encRuns = 5;
      for (int w = 0; w < encWarmup; w++) {
        Files.write(mcaFile, buildMcaZlib(coords, rawNbtList));
        Files.write(lcaFile, buildLcaV3FromRoots(coords, roots, dataVersion));
      }
      long mcaEncNs = 0L;
      long lcaEncNs = 0L;
      for (int r = 0; r < encRuns; r++) {
        long t0 = System.nanoTime();
        Files.write(mcaFile, buildMcaZlib(coords, rawNbtList));
        mcaEncNs += System.nanoTime() - t0;

        long t1 = System.nanoTime();
        Files.write(lcaFile, buildLcaV3FromRoots(coords, roots, dataVersion));
        lcaEncNs += System.nanoTime() - t1;
      }
      double mcaEncMs = (mcaEncNs / (double) encRuns) / 1_000_000.0;
      double lcaEncMs = (lcaEncNs / (double) encRuns) / 1_000_000.0;

      int decWarmup = 2;
      int decRuns = 6;
      for (int w = 0; w < decWarmup; w++) {
        decodeAllChunkViewsFromDisk(mcaFile, AnvilReader.INSTANCE, coords);
        decodeAllChunkViewsFromDisk(lcaFile, LcaRegionReader.INSTANCE, coords);
        if (linFile != null) {
          decodeAllChunkViewsFromDisk(linFile, LinearRegionReader.INSTANCE, coords);
        }
      }
      long mcaDecNs = 0L;
      long lcaDecNs = 0L;
      long linDecNs = 0L;
      for (int r = 0; r < decRuns; r++) {
        long t0 = System.nanoTime();
        decodeAllChunkViewsFromDisk(mcaFile, AnvilReader.INSTANCE, coords);
        mcaDecNs += System.nanoTime() - t0;

        long t1 = System.nanoTime();
        decodeAllChunkViewsFromDisk(lcaFile, LcaRegionReader.INSTANCE, coords);
        lcaDecNs += System.nanoTime() - t1;

        if (linFile != null) {
          long t2 = System.nanoTime();
          decodeAllChunkViewsFromDisk(linFile, LinearRegionReader.INSTANCE, coords);
          linDecNs += System.nanoTime() - t2;
        }
      }
      double mcaViewMs = (mcaDecNs / (double) decRuns) / 1_000_000.0;
      double lcaViewMs = (lcaDecNs / (double) decRuns) / 1_000_000.0;
      double linViewMs = linFile != null ? (linDecNs / (double) decRuns) / 1_000_000.0 : Double.NaN;

      timingTable.append(
          String.format(
              Locale.ROOT,
              "%-10s | %7.2f ms | %7.2f ms | %9.2fx | %7.2f ms | %10s | %7.2f ms | %9.2fx | %10s%n",
              label,
              mcaEncMs,
              lcaEncMs,
              mcaEncMs / Math.max(0.001, lcaEncMs),
              mcaViewMs,
              linFile != null ? String.format(Locale.ROOT, "%.2f ms", linViewMs) : "n/a",
              lcaViewMs,
              mcaViewMs / Math.max(0.001, lcaViewMs),
              linFile != null
                  ? String.format(Locale.ROOT, "%.2fx", linViewMs / Math.max(0.001, lcaViewMs))
                  : "n/a"));
    }
    // Also benchmark a 64-chunk multi-chunk region (expanded from real 1_21_R1 chunk) so fixed
    // 9 KiB .lca directory overhead amortizes realistically as in production regions.
    {
      byte[] mca121 = loadResource("/anvil/real/1_21_R1/r.0.0.mca");
      AnvilReader.ChunkEntry origin = AnvilReader.readChunkEntry(mca121, 0, 0);
      assertNotNull(origin);
      List<int[]> coords = new ArrayList<>();
      List<LinkedHashMap<String, Object>> roots = new ArrayList<>();
      coords.add(new int[] {0, 0});
      roots.add(origin.root);
      LcaV3FormatAndBenchmarkTest.expandSingleChunkFixture(coords, roots, 64);

      List<byte[]> rawNbtList = new ArrayList<>(64);
      long totalRaw = 0L;
      ByteArrayOutputStream rawConcat = new ByteArrayOutputStream();
      for (LinkedHashMap<String, Object> r : roots) {
        byte[] raw = Nbt.writeNamedRoot("", r);
        rawNbtList.add(raw);
        totalRaw += raw.length;
        rawConcat.write(raw);
      }
      int dv = AnvilReader.getDataVersion(roots.get(0));
      byte[] mca64 = buildMcaZlib(coords, rawNbtList);
      byte[] lca64 = buildLcaV3FromRoots(coords, roots, dv);
      byte[] zst64 = Zstd.compress(rawConcat.toByteArray(), 3);

      Path mcaFile = dir.resolve("1_21_x64.mca");
      Path lcaFile = dir.resolve("1_21_x64.lca");
      Files.write(mcaFile, mca64);
      Files.write(lcaFile, lca64);

      double crMca = (double) totalRaw / mca64.length;
      double crZst = (double) totalRaw / zst64.length;
      double crLca = (double) totalRaw / lca64.length;
      System.out.printf(
          Locale.ROOT,
          "%-10s | %6d | %10s | %10s | %10s | %10s | %7.2fx | %7.2fx | %7.2fx | %11.2fx | %11.2fx%n",
          "1_21_x64*",
          coords.size(),
          fmtBytes(totalRaw),
          fmtBytes(mca64.length),
          fmtBytes(zst64.length),
          fmtBytes(lca64.length),
          crMca,
          crZst,
          crLca,
          crLca / crMca,
          crLca / crZst);

      for (int w = 0; w < 2; w++) {
        Files.write(mcaFile, buildMcaZlib(coords, rawNbtList));
        Files.write(lcaFile, buildLcaV3FromRoots(coords, roots, dv));
        decodeAllChunkViewsFromDisk(mcaFile, AnvilReader.INSTANCE, coords);
        decodeAllChunkViewsFromDisk(lcaFile, LcaRegionReader.INSTANCE, coords);
      }
      long mcaEncNs = 0L;
      long lcaEncNs = 0L;
      long mcaDecNs = 0L;
      long lcaDecNs = 0L;
      for (int r = 0; r < 3; r++) {
        long t0 = System.nanoTime();
        Files.write(mcaFile, buildMcaZlib(coords, rawNbtList));
        mcaEncNs += System.nanoTime() - t0;

        long t1 = System.nanoTime();
        Files.write(lcaFile, buildLcaV3FromRoots(coords, roots, dv));
        lcaEncNs += System.nanoTime() - t1;

        long t2 = System.nanoTime();
        decodeAllChunkViewsFromDisk(mcaFile, AnvilReader.INSTANCE, coords);
        mcaDecNs += System.nanoTime() - t2;

        long t3 = System.nanoTime();
        decodeAllChunkViewsFromDisk(lcaFile, LcaRegionReader.INSTANCE, coords);
        lcaDecNs += System.nanoTime() - t3;
      }
      double mcaEncMs = (mcaEncNs / 3.0) / 1e6;
      double lcaEncMs = (lcaEncNs / 3.0) / 1e6;
      double mcaViewMs = (mcaDecNs / 3.0) / 1e6;
      double lcaViewMs = (lcaDecNs / 3.0) / 1e6;
      timingTable.append(
          String.format(
              Locale.ROOT,
              "%-10s | %7.2f ms | %7.2f ms | %9.2fx | %7.2f ms | %10s | %7.2f ms | %9.2fx | %10s%n",
              "1_21_x64*",
              mcaEncMs,
              lcaEncMs,
              mcaEncMs / Math.max(0.001, lcaEncMs),
              mcaViewMs,
              "n/a",
              lcaViewMs,
              mcaViewMs / Math.max(0.001, lcaViewMs),
              "n/a"));
    }

    System.out.println(
        "------------------------------------------------------------------------------------------------------------------------------------------");
    System.out.println("SUITE 1 TIMINGS (disk-backed encode & full AnvilChunkView decode; >1.0x = LCA v3 faster):");
    System.out.print(timingTable);
    System.out.println(
        "==========================================================================================================================================");
  }

  // =========================================================================
  // Suite 2: Production PITR Codec (LCP-ICD-1.0 Layer 0 Real 26_3_R1 Terrain + Layers 1..3 NBT)
  // =========================================================================

  @Test
  @DisplayName("Suite 2: Production LCP-ICD-1.0 PITR (Layer 0 Real 26_3_R1 + Layers 1..3 NBT) End-to-End")
  void benchmarkProductionPitrEndToEnd(@TempDir Path dir) throws IOException {
    int numChunks = 64;
    int sectionsPerChunk = 24;
    int numEpochs = 24;

    RealTerrainFixture terrain = RealTerrainFixture.load("/anvil/real/26_3_R1/r.0.0.mca", numChunks, sectionsPerChunk);
    Random rng = new Random(0x54_2026L);

    // Pre-generate 24 epochs of realistic SMP mutations on top of real 26_3_R1 chunks.
    int[][][][] epochSnapshots = new int[numEpochs][numChunks][sectionsPerChunk][4096];
    int[][][] cur = terrain.deepCopyInitial();
    for (int ep = 0; ep < numEpochs; ep++) {
      if (ep > 0) {
        // Mutate 16 chunks/epoch: scattered mining/building + small 4x4x4 cuboid + crater edits.
        for (int m = 0; m < 16; m++) {
          int c = (ep * 7 + m * 3) % numChunks;
          int s = 6 + (m % 4);
          for (int k = 0; k < 24; k++) {
            int idx = rng.nextInt(4096);
            cur[c][s][idx] = 1 + rng.nextInt(12);
          }
        }
        // Small cuboid build in 1 chunk.
        int buildC = ep % numChunks;
        int buildState = 20 + (ep % 6);
        for (int y = 2; y < 6; y++) {
          for (int z = 4; z < 8; z++) {
            for (int x = 4; x < 8; x++) {
              cur[buildC][8][(y << 8) | (z << 4) | x] = buildState;
            }
          }
        }
      }
      for (int c = 0; c < numChunks; c++) {
        for (int s = 0; s < sectionsPerChunk; s++) {
          System.arraycopy(cur[c][s], 0, epochSnapshots[ep][c][s], 0, 4096);
        }
      }
    }

    // JVM warmup on 3 epochs before timed 24-epoch runs.
    runPitrWarmup(dir.resolve("pitr-warmup"), epochSnapshots);

    // 1. Production LcpArchiveEngine (disk-backed pool + epoch maps)
    Path lcpDir = dir.resolve("pitr-lcp");
    long lcpCommitNs;
    long lcpVerifyNs;
    long[] lcpChunkCheckoutNs = new long[numChunks];
    long[] lcpSecCheckoutNs = new long[numChunks * sectionsPerChunk];
    long[] lcpBoxDiffNs = new long[32];
    long[] lcpVoxelHistNs = new long[32];
    double boxDiffSkipPct = 0.0;

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(lcpDir, PitrConfig.defaults())) {
      long t0 = System.nanoTime();
      for (int ep = 0; ep < numEpochs; ep++) {
        LcpArchiveEngine.EpochBuilder eb = engine.beginEpoch((ep + 1L) * 300_000L, EpochTier.HOT);
        for (int c = 0; c < numChunks; c++) {
          eb.putChunkVoxels(WORLD_ID, c & 7, c >>> 3, epochSnapshots[ep][c]);
        }
        eb.commit();
      }
      lcpCommitNs = System.nanoTime() - t0;

      // Verify exact L_inf = 0 parity and measure full-chunk & single-section checkout on epoch 24.
      LcpEpochMap_SnapshotHolder:
      {
        var snap24 = engine.loadEpoch(numEpochs);
        int secCursor = 0;
        for (int c = 0; c < numChunks; c++) {
          long tc0 = System.nanoTime();
          int[][] decoded = engine.checkoutChunkVoxels(WORLD_ID, c & 7, c >>> 3, snap24);
          lcpChunkCheckoutNs[c] = System.nanoTime() - tc0;
          assertNotNull(decoded);
          for (int s = 0; s < sectionsPerChunk; s++) {
            assertArrayEquals(epochSnapshots[numEpochs - 1][c][s], decoded[s]);
          }
          long rootId = engine.resolveChunkRootId(WORLD_ID, c & 7, c >>> 3, numEpochs);
          long[] secRefs = engine.merklePool().decodeChunkRoot(rootId);
          for (int s = 0; s < sectionsPerChunk; s++) {
            long ts0 = System.nanoTime();
            int[] decSec = engine.merklePool().decodeSection(secRefs[s]);
            lcpSecCheckoutNs[secCursor++] = System.nanoTime() - ts0;
            assertArrayEquals(epochSnapshots[numEpochs - 1][c][s], decSec);
          }
        }
      }

      // Surgical 8x8x8 box diff between epoch 1 and epoch 24.
      long skippedOcts = 0L;
      long totalOcts = 0L;
      for (int q = 0; q < lcpBoxDiffNs.length; q++) {
        int bx = (q % 8) * 16 + 2;
        int bz = ((q / 8) % 8) * 16 + 2;
        long tb0 = System.nanoTime();
        BoxDiffResult res =
            engine.diffBox(WORLD_ID, 1L, numEpochs, bx, 48, bz, bx + 7, 55, bz + 7, -4, sectionsPerChunk);
        lcpBoxDiffNs[q] = System.nanoTime() - tb0;
        skippedOcts += res.octantsSkipped();
        totalOcts += res.octantsSkipped() + res.octantsDecoded();
      }
      boxDiffSkipPct = totalOcts > 0 ? (100.0 * skippedOcts / totalOcts) : 0.0;

      // 4D single-voxel history across all 24 epochs.
      for (int q = 0; q < lcpVoxelHistNs.length; q++) {
        int vx = (q % 8) * 16 + 5;
        int vz = ((q / 8) % 8) * 16 + 5;
        long tv0 = System.nanoTime();
        List<VoxelEpochTransition> hist = engine.voxelHistory(WORLD_ID, vx, 66, vz, -4);
        lcpVoxelHistNs[q] = System.nanoTime() - tv0;
        assertNotNull(hist);
      }

      long tvf0 = System.nanoTime();
      assertTrue(engine.verify().healthy());
      lcpVerifyNs = System.nanoTime() - tvf0;
    }

    long lcpTotalDisk = dirSizeBytes(lcpDir);
    long lcpPoolDisk = dirSizeBytes(lcpDir.resolve("pool"));

    // 2. Disk-backed competitors on exact same 24 epochs x 64 chunks:
    //    Raw (streamed through scratch file to respect /tmp quota), Flat LZ4 Snapshots,
    //    Flat Zstd(3) Snapshots, Flat Zstd(3) XOR-Delta Snapshots
    Path rawScratch = dir.resolve("pitr-raw-scratch.bin");
    Path lz4Dir = dir.resolve("pitr-lz4");
    Path zstDir = dir.resolve("pitr-zst");
    Path zstDeltaDir = dir.resolve("pitr-zst-delta");
    Files.createDirectories(lz4Dir);
    Files.createDirectories(zstDir);
    Files.createDirectories(zstDeltaDir);

    long rawWriteNs = 0L;
    long lz4WriteNs = 0L;
    long zstWriteNs = 0L;
    long zstDeltaWriteNs = 0L;
    long rawDisk = 0L;

    byte[][] baseRawChunks = new byte[numChunks][];
    for (int ep = 0; ep < numEpochs; ep++) {
      for (int c = 0; c < numChunks; c++) {
        byte[] rawChunk = packSectionsLe(epochSnapshots[ep][c]);
        rawDisk += rawChunk.length;
        if (ep == 0) {
          baseRawChunks[c] = rawChunk;
        }
        String fname = String.format(Locale.ROOT, "e%02d_c%02d.bin", ep + 1, c);

        long tr0 = System.nanoTime();
        Files.write(rawScratch, rawChunk);
        rawWriteNs += System.nanoTime() - tr0;

        long tl0 = System.nanoTime();
        byte[] lz4 = packLz4WithLen(rawChunk);
        Files.write(lz4Dir.resolve(fname), lz4);
        lz4WriteNs += System.nanoTime() - tl0;

        long tz0 = System.nanoTime();
        byte[] zst = Zstd.compress(rawChunk, 3);
        Files.write(zstDir.resolve(fname), zst);
        zstWriteNs += System.nanoTime() - tz0;

        long td0 = System.nanoTime();
        byte[] toComp = ep == 0 ? rawChunk : xorBytes(rawChunk, baseRawChunks[c]);
        byte[] zstD = Zstd.compress(toComp, 3);
        Files.write(zstDeltaDir.resolve(fname), zstD);
        zstDeltaWriteNs += System.nanoTime() - td0;
      }
    }
    Files.deleteIfExists(rawScratch);

    long lz4Disk = dirSizeBytes(lz4Dir);
    long zstDisk = dirSizeBytes(zstDir);
    long zstDeltaDisk = dirSizeBytes(zstDeltaDir);

    // Measure competitor chunk checkout (epoch 24) & 8x8x8 box diff (epoch 1 vs 24) & 24-ep voxel history.
    long[] lz4ChunkReadNs = new long[numChunks];
    long[] zstChunkReadNs = new long[numChunks];
    long[] zstDeltaChunkReadNs = new long[numChunks];
    for (int c = 0; c < numChunks; c++) {
      String f24 = String.format(Locale.ROOT, "e%02d_c%02d.bin", numEpochs, c);
      String f01 = String.format(Locale.ROOT, "e01_c%02d.bin", c);

      long t0 = System.nanoTime();
      int[][] decLz4 = unpackSectionsLe(unpackLz4WithLen(Files.readAllBytes(lz4Dir.resolve(f24))), sectionsPerChunk);
      lz4ChunkReadNs[c] = System.nanoTime() - t0;
      assertArrayEquals(epochSnapshots[numEpochs - 1][c][7], decLz4[7]);

      long t1 = System.nanoTime();
      int[][] decZst = unpackSectionsLe(Zstd.decompress(Files.readAllBytes(zstDir.resolve(f24)), 393_216), sectionsPerChunk);
      zstChunkReadNs[c] = System.nanoTime() - t1;
      assertArrayEquals(epochSnapshots[numEpochs - 1][c][7], decZst[7]);

      long t2 = System.nanoTime();
      byte[] base = Zstd.decompress(Files.readAllBytes(zstDeltaDir.resolve(f01)), 393_216);
      byte[] delta = Zstd.decompress(Files.readAllBytes(zstDeltaDir.resolve(f24)), 393_216);
      int[][] decZstD = unpackSectionsLe(xorBytes(base, delta), sectionsPerChunk);
      zstDeltaChunkReadNs[c] = System.nanoTime() - t2;
      assertArrayEquals(epochSnapshots[numEpochs - 1][c][7], decZstD[7]);
    }

    long[] zstBoxDiffNs = new long[32];
    for (int q = 0; q < zstBoxDiffNs.length; q++) {
      int c = ((q / 8) % 8) * 8 + (q % 8);
      String f01 = String.format(Locale.ROOT, "e01_c%02d.bin", c);
      String f24 = String.format(Locale.ROOT, "e%02d_c%02d.bin", numEpochs, c);
      long t0 = System.nanoTime();
      int[][] a = unpackSectionsLe(Zstd.decompress(Files.readAllBytes(zstDir.resolve(f01)), 393_216), sectionsPerChunk);
      int[][] b = unpackSectionsLe(Zstd.decompress(Files.readAllBytes(zstDir.resolve(f24)), 393_216), sectionsPerChunk);
      int diffs = 0;
      for (int y = 0; y < 8; y++) {
        for (int z = 2; z < 10; z++) {
          for (int x = 2; x < 10; x++) {
            int idx = (y << 8) | (z << 4) | x;
            if (a[7][idx] != b[7][idx]) diffs++;
          }
        }
      }
      zstBoxDiffNs[q] = System.nanoTime() - t0;
      assertTrue(diffs >= 0);
    }

    long[] zstVoxelHistNs = new long[32];
    for (int q = 0; q < zstVoxelHistNs.length; q++) {
      int c = ((q / 8) % 8) * 8 + (q % 8);
      long t0 = System.nanoTime();
      int prev = -1;
      int changes = 0;
      for (int ep = 1; ep <= numEpochs; ep++) {
        String fname = String.format(Locale.ROOT, "e%02d_c%02d.bin", ep, c);
        int[][] ch = unpackSectionsLe(Zstd.decompress(Files.readAllBytes(zstDir.resolve(fname)), 393_216), sectionsPerChunk);
        int v = ch[8][(2 << 8) | (5 << 4) | 5];
        if (ep > 1 && v != prev) changes++;
        prev = v;
      }
      zstVoxelHistNs[q] = System.nanoTime() - t0;
      assertTrue(changes >= 0);
    }

    double crLcp = (double) rawDisk / lcpTotalDisk;
    double crZstDelta = (double) rawDisk / zstDeltaDisk;
    double crZst = (double) rawDisk / zstDisk;
    double crLz4 = (double) rawDisk / lz4Disk;

    System.out.println();
    System.out.println(
        "==========================================================================================================================================");
    System.out.println(
        "SUITE 2A: PRODUCTION PITR LAYER 0 (Real 26_3_R1 Terrain: 64 chunks x 24 sections x 24 epochs = 576.00 MiB Raw)");
    System.out.println(
        "==========================================================================================================================================");
    System.out.printf(
        Locale.ROOT,
        "%-24s | %11s | %9s | %11s | %11s | %11s | %11s | %11s%n",
        "Engine",
        "Disk Bytes",
        "CompRatio",
        "CR Diff",
        "24ep Write",
        "Chunk Read",
        "8x8x8 Diff",
        "24ep VoxelH");
    System.out.println(
        "------------------------------------------------------------------------------------------------------------------------------------------");
    printPitrRow(
        "LCP-Minimax (Full Disk)",
        lcpTotalDisk,
        crLcp,
        1.0,
        lcpCommitNs / 1e6,
        meanUs(lcpChunkCheckoutNs),
        meanUs(lcpBoxDiffNs),
        meanUs(lcpVoxelHistNs));
    printPitrRow(
        "Zstd(3) XOR-Delta",
        zstDeltaDisk,
        crZstDelta,
        crLcp / crZstDelta,
        zstDeltaWriteNs / 1e6,
        meanUs(zstDeltaChunkReadNs),
        Double.NaN,
        Double.NaN);
    printPitrRow(
        "Zstd(3) Full Snapshots",
        zstDisk,
        crZst,
        crLcp / crZst,
        zstWriteNs / 1e6,
        meanUs(zstChunkReadNs),
        meanUs(zstBoxDiffNs),
        meanUs(zstVoxelHistNs));
    printPitrRow(
        "LZ4 Full Snapshots",
        lz4Disk,
        crLz4,
        crLcp / crLz4,
        lz4WriteNs / 1e6,
        meanUs(lz4ChunkReadNs),
        Double.NaN,
        Double.NaN);
    printPitrRow("Raw Uncompressed", rawDisk, 1.0, crLcp, rawWriteNs / 1e6, Double.NaN, Double.NaN, Double.NaN);
    System.out.println(
        "------------------------------------------------------------------------------------------------------------------------------------------");
    System.out.printf(
        Locale.ROOT,
        "LCP-Minimax Detail: pool=%s (maps=%s) | SecRead mean=%.1f us (p50=%.1f us) | 8x8x8 octant skip=%.1f%% | verify()=%.2f ms%n",
        fmtBytes(lcpPoolDisk),
        fmtBytes(lcpTotalDisk - lcpPoolDisk),
        meanUs(lcpSecCheckoutNs),
        pctUs(lcpSecCheckoutNs, 50),
        boxDiffSkipPct,
        lcpVerifyNs / 1e6);
    System.out.printf(
        Locale.ROOT,
        "LCP Timing Differentials vs Zstd(3): Write=%.2fx | ChunkRead=%.2fx | 8x8x8Diff=%.2fx | 24epVoxelHist=%.2fx%n",
        (zstWriteNs / 1e6) / (lcpCommitNs / 1e6),
        meanUs(zstChunkReadNs) / meanUs(lcpChunkCheckoutNs),
        meanUs(zstBoxDiffNs) / meanUs(lcpBoxDiffNs),
        meanUs(zstVoxelHistNs) / meanUs(lcpVoxelHistNs));
    System.out.printf(
        Locale.ROOT,
        "LCP Timing Differentials vs Zstd(3)-XOR-Delta: Write=%.2fx | ChunkRead=%.2fx%n",
        (zstDeltaWriteNs / 1e6) / (lcpCommitNs / 1e6),
        meanUs(zstDeltaChunkReadNs) / meanUs(lcpChunkCheckoutNs));
    System.out.printf(
        Locale.ROOT,
        "LCP Timing Differentials vs LZ4: Write=%.2fx | ChunkRead=%.2fx%n",
        (lz4WriteNs / 1e6) / (lcpCommitNs / 1e6),
        meanUs(lz4ChunkReadNs) / meanUs(lcpChunkCheckoutNs));

    // --- Suite 2B: Production PITR Layers 1..3 (LcpDictNbtCodec via LcpArchiveEngine.putLayerNbt) ---
    benchmarkPitrLayers1To3Nbt(dir.resolve("pitr-layers123"), numEpochs);
  }

  private static void benchmarkPitrLayers1To3Nbt(Path dir, int numEpochs) throws IOException {
    Files.createDirectories(dir);
    Random rng = new Random(0x123_2026L);
    int chunks = 16;

    // Build 24 epochs of Block Entities (Layer 1), Entities/POI (Layer 2), and Playerdata (Layer 3).
    List<Map<String, byte[]>> beMaps = new ArrayList<>();
    List<Map<String, byte[]>> entMaps = new ArrayList<>();
    List<Map<String, byte[]>> pdMaps = new ArrayList<>();
    for (int c = 0; c < chunks; c++) {
      Map<String, byte[]> be = new TreeMap<>();
      for (int i = 0; i < 12; i++) {
        String key = "block_entity.chest.slot_" + i;
        String payload =
            "{\"id\":\"minecraft:chest\",\"Items\":[{\"Slot\":0,\"id\":\"minecraft:diamond_pickaxe\",\"Count\":1,\"tag\":{\"Enchantments\":[{\"id\":\"minecraft:efficiency\",\"lvl\":5}]}},{\"Slot\":1,\"id\":\"minecraft:cobblestone\",\"Count\":"
                + (16 + ((c + i) % 48))
                + "}]}";
        be.put(key, payload.getBytes(StandardCharsets.UTF_8));
      }
      beMaps.add(be);

      Map<String, byte[]> ent = new TreeMap<>();
      for (int i = 0; i < 10; i++) {
        String key = "entity.villager.uuid_" + c + "_" + i;
        String payload =
            "{\"id\":\"minecraft:villager\",\"Pos\":["
                + (c * 16 + i)
                + ".5,64.0,"
                + (i * 2)
                + ".5],\"VillagerData\":{\"level\":5,\"profession\":\"minecraft:librarian\",\"type\":\"minecraft:plains\"},\"Health\":20.0}";
        ent.put(key, payload.getBytes(StandardCharsets.UTF_8));
      }
      entMaps.add(ent);

      Map<String, byte[]> pd = new TreeMap<>();
      for (int slot = 0; slot < 20; slot++) {
        String key = "player.inventory.slot_" + slot;
        String payload =
            "{\"Slot\":"
                + slot
                + ",\"id\":\"minecraft:cooked_beef\",\"Count\":"
                + (32 + (slot % 32))
                + ",\"xpLevel\":"
                + (10 + c)
                + "}";
        pd.put(key, payload.getBytes(StandardCharsets.UTF_8));
      }
      pdMaps.add(pd);
    }

    Path lcpDir = dir.resolve("lcp-l123");
    Path rawDir = dir.resolve("raw-l123");
    Path lz4Dir = dir.resolve("lz4-l123");
    Path zstDir = dir.resolve("zst-l123");
    Files.createDirectories(rawDir);
    Files.createDirectories(lz4Dir);
    Files.createDirectories(zstDir);

    long lcpWriteNs;
    long rawWriteNs = 0L;
    long lz4WriteNs = 0L;
    long zstWriteNs = 0L;
    long[] lcpReadNs = new long[chunks * 3];
    long[] zstReadNs = new long[chunks * 3];
    long[] lz4ReadNs = new long[chunks * 3];

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(lcpDir, PitrConfig.defaults())) {
      long t0 = System.nanoTime();
      for (int ep = 0; ep < numEpochs; ep++) {
        if (ep > 0) {
          // Sparse realistic updates: 2 chunks change 1 chest, 2 chunks move 1 entity, 3 players change 1 slot.
          for (int k = 0; k < 2; k++) {
            int c = (ep + k) % chunks;
            String upd =
                "{\"id\":\"minecraft:chest\",\"Items\":[{\"Slot\":0,\"id\":\"minecraft:diamond_pickaxe\",\"Count\":1},{\"Slot\":1,\"id\":\"minecraft:cobblestone\",\"Count\":"
                    + (1 + rng.nextInt(64))
                    + "}]}";
            beMaps.get(c).put("block_entity.chest.slot_" + (ep % 12), upd.getBytes(StandardCharsets.UTF_8));
            String eUpd =
                "{\"id\":\"minecraft:villager\",\"Pos\":["
                    + (c * 16 + ep)
                    + ".5,64.0,12.5],\"VillagerData\":{\"level\":5,\"profession\":\"minecraft:librarian\",\"type\":\"minecraft:plains\"},\"Health\":20.0}";
            entMaps.get(c).put("entity.villager.uuid_" + c + "_" + (ep % 10), eUpd.getBytes(StandardCharsets.UTF_8));
          }
          for (int k = 0; k < 3; k++) {
            int c = (ep * 3 + k) % chunks;
            String pUpd =
                "{\"Slot\":" + (ep % 20) + ",\"id\":\"minecraft:cooked_beef\",\"Count\":" + (1 + rng.nextInt(64)) + "}";
            pdMaps.get(c).put("player.inventory.slot_" + (ep % 20), pUpd.getBytes(StandardCharsets.UTF_8));
          }
        }
        LcpArchiveEngine.EpochBuilder eb = engine.beginEpoch((ep + 1L) * 300_000L, EpochTier.HOT);
        for (int c = 0; c < chunks; c++) {
          eb.putLayerNbt(LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK, WORLD_ID, 0, 0, c, beMaps.get(c));
          eb.putLayerNbt(LcpArchiveFormat.LAYER_ENTITY_POI, WORLD_ID, 0, 0, c, entMaps.get(c));
          eb.putLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, WORLD_ID, 0, 0, c, pdMaps.get(c));
        }
        eb.commit();

        // Competitor full snapshots on exact same maps.
        for (int c = 0; c < chunks; c++) {
          byte[][] blobs = {
            serializeRawMap(beMaps.get(c)),
            serializeRawMap(entMaps.get(c)),
            serializeRawMap(pdMaps.get(c))
          };
          for (int l = 0; l < 3; l++) {
            String fn = String.format(Locale.ROOT, "e%02d_c%02d_l%d.bin", ep + 1, c, l + 1);
            long tr0 = System.nanoTime();
            Files.write(rawDir.resolve(fn), blobs[l]);
            rawWriteNs += System.nanoTime() - tr0;

            long tl0 = System.nanoTime();
            Files.write(lz4Dir.resolve(fn), packLz4WithLen(blobs[l]));
            lz4WriteNs += System.nanoTime() - tl0;

            long tz0 = System.nanoTime();
            Files.write(zstDir.resolve(fn), Zstd.compress(blobs[l], 3));
            zstWriteNs += System.nanoTime() - tz0;
          }
        }
      }
      lcpWriteNs = System.nanoTime() - t0;

      // Checkout epoch 24 & verify exact parity.
      int idx = 0;
      for (int c = 0; c < chunks; c++) {
        int[] layers = {
          LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK,
          LcpArchiveFormat.LAYER_ENTITY_POI,
          LcpArchiveFormat.LAYER_PLAYERDATA
        };
        List<Map<String, byte[]>> expectedList = List.of(beMaps.get(c), entMaps.get(c), pdMaps.get(c));
        for (int l = 0; l < 3; l++) {
          long tr0 = System.nanoTime();
          Map<String, byte[]> got = engine.checkoutLayerNbt(layers[l], WORLD_ID, 0, 0, c, numEpochs);
          lcpReadNs[idx] = System.nanoTime() - tr0;
          assertMapEquals(expectedList.get(l), got);

          String fn = String.format(Locale.ROOT, "e%02d_c%02d_l%d.bin", numEpochs, c, l + 1);
          long rawLen = Files.size(rawDir.resolve(fn));
          long tz0 = System.nanoTime();
          Map<String, byte[]> zGot = deserializeRawMap(Zstd.decompress(Files.readAllBytes(zstDir.resolve(fn)), (int) rawLen));
          zstReadNs[idx] = System.nanoTime() - tz0;
          assertMapEquals(expectedList.get(l), zGot);

          long tl0 = System.nanoTime();
          Map<String, byte[]> lGot = deserializeRawMap(unpackLz4WithLen(Files.readAllBytes(lz4Dir.resolve(fn))));
          lz4ReadNs[idx] = System.nanoTime() - tl0;
          assertMapEquals(expectedList.get(l), lGot);
          idx++;
        }
      }
    }

    long lcpBytes = dirSizeBytes(lcpDir);
    long rawBytes = dirSizeBytes(rawDir);
    long lz4Bytes = dirSizeBytes(lz4Dir);
    long zstBytes = dirSizeBytes(zstDir);
    double crLcp = (double) rawBytes / lcpBytes;
    double crZst = (double) rawBytes / zstBytes;
    double crLz4 = (double) rawBytes / lz4Bytes;

    System.out.println(
        "------------------------------------------------------------------------------------------------------------------------------------------");
    System.out.println(
        "SUITE 2B: PRODUCTION PITR LAYERS 1..3 NBT (LcpDictNbtCodec: BlockEntities + Entities/POI + Playerdata, 24 epochs)");
    System.out.println(
        "------------------------------------------------------------------------------------------------------------------------------------------");
    System.out.printf(
        Locale.ROOT,
        "%-24s | %11s | %9s | %11s | %11s | %11s%n",
        "Engine",
        "Disk Bytes",
        "CompRatio",
        "CR Diff",
        "24ep Write",
        "Map Checkout");
    System.out.printf(
        Locale.ROOT,
        "%-24s | %11s | %8.2fx | %10.2fx | %8.2f ms | %8.1f us%n",
        "LCP DictNbt (Full Disk)",
        fmtBytes(lcpBytes),
        crLcp,
        1.0,
        lcpWriteNs / 1e6,
        meanUs(lcpReadNs));
    System.out.printf(
        Locale.ROOT,
        "%-24s | %11s | %8.2fx | %10.2fx | %8.2f ms | %8.1f us%n",
        "Zstd(3) Full Snapshots",
        fmtBytes(zstBytes),
        crZst,
        crLcp / crZst,
        zstWriteNs / 1e6,
        meanUs(zstReadNs));
    System.out.printf(
        Locale.ROOT,
        "%-24s | %11s | %8.2fx | %10.2fx | %8.2f ms | %8.1f us%n",
        "LZ4 Full Snapshots",
        fmtBytes(lz4Bytes),
        crLz4,
        crLcp / crLz4,
        lz4WriteNs / 1e6,
        meanUs(lz4ReadNs));
    System.out.printf(
        Locale.ROOT,
        "%-24s | %11s | %8.2fx | %10.2fx | %8.2f ms | %11s%n",
        "Raw Uncompressed",
        fmtBytes(rawBytes),
        1.0,
        crLcp,
        rawWriteNs / 1e6,
        "n/a");
    System.out.printf(
        Locale.ROOT,
        "LCP Layers 1..3 Timing Diffs: vs Zstd(3) Write=%.2fx Read=%.2fx | vs LZ4 Write=%.2fx Read=%.2fx%n",
        (zstWriteNs / 1e6) / (lcpWriteNs / 1e6),
        meanUs(zstReadNs) / meanUs(lcpReadNs),
        (lz4WriteNs / 1e6) / (lcpWriteNs / 1e6),
        meanUs(lz4ReadNs) / meanUs(lcpReadNs));
    System.out.println(
        "==========================================================================================================================================");
  }

  // =========================================================================
  // Suite 3: Production Audit Codec (LCAU-1.0 + LCAX-1.0) Full 24-Epoch SMP + Live SQLite 3.51
  // =========================================================================

  @Test
  @DisplayName("Suite 3: Production LCAU-1.0 Audit (Solo & StateLinked) vs Columnar & SQLite 3.51 End-to-End")
  void benchmarkProductionAuditMultiEpochSmpEndToEnd(@TempDir Path dir) throws Exception {
    int numEpochs = 24;
    int regionsX = 2;
    int regionsZ = 2;
    int numRegions = regionsX * regionsZ; // 4 regions x 16 chunks = 64 real 26_3_R1 chunks
    int sectionsPerChunk = 24;
    RealTerrainFixture terrain =
        RealTerrainFixture.load("/anvil/real/26_3_R1/r.0.0.mca", numRegions * 16, sectionsPerChunk);

    SmpScenario scenario = buildMultiEpochSmpScenario(terrain, numEpochs, regionsX, regionsZ, 60_000);
    int totalEvents = scenario.allEventsCanonical.size();
    String expectedSha = LcauArchiveFormat.canonicalSha256(scenario.allEventsCanonical);
    long rawCanonicalBytes = computeCanonicalRawBytes(scenario.allEventsCanonical);

    // JVM warmup before timing.
    runAuditWarmup(dir.resolve("audit-warmup"), scenario);

    // Build shared PITR archive for StateLinked audit benchmarks.
    Path pitrDir = dir.resolve("smp-pitr");
    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(pitrDir, PitrConfig.defaults())) {
      // Commit epoch 1 = initial state, epochs 2..(numEpochs+1) = end of each audit epoch.
      for (int ep = 0; ep <= numEpochs; ep++) {
        LcpArchiveEngine.EpochBuilder eb = pitr.beginEpoch((ep + 1L) * 300_000L, EpochTier.HOT);
        int[][][] snap = scenario.pitrVoxelBoundarySnapshots.get(ep);
        for (int r = 0; r < numRegions; r++) {
          int rx = r % regionsX;
          int rz = r / regionsX;
          for (int local = 0; local < 16; local++) {
            int cx = (rx << 5) + (local & 3);
            int cz = (rz << 5) + (local >>> 2);
            eb.putChunkVoxels(WORLD_ID, cx, cz, snap[r * 16 + local]);
          }
        }
        eb.commit();
      }

      // Benchmark 4 production LCAU configurations on disk.
      AuditBenchResult soloNone =
          runProductionLcauBenchmark(
              "LCAU-Solo (NONE)",
              dir.resolve("lcau-solo-none"),
              SidecarMode.NONE,
              false,
              null,
              scenario,
              expectedSha);
      AuditBenchResult soloBloom =
          runProductionLcauBenchmark(
              "LCAU-Solo (BLOOM_4B)",
              dir.resolve("lcau-solo-bloom"),
              SidecarMode.BLOOM_4B,
              false,
              null,
              scenario,
              expectedSha);
      AuditBenchResult linkedNone =
          runProductionLcauBenchmark(
              "LCAU-StateLinked (NONE)",
              dir.resolve("lcau-linked-none"),
              SidecarMode.NONE,
              true,
              pitr,
              scenario,
              expectedSha);
      AuditBenchResult linkedBloom =
          runProductionLcauBenchmark(
              "LCAU-StateLinked (BLOOM)",
              dir.resolve("lcau-linked-bloom"),
              SidecarMode.BLOOM_4B,
              true,
              pitr,
              scenario,
              expectedSha);

      // Benchmark disk-backed competitor engines on exact same canonical stream & queries.
      AuditBenchResult lcZstd =
          runDiskColumnarTunedLcZstdBenchmark(dir.resolve("comp-lc-zstd"), scenario, expectedSha);
      AuditBenchResult colZstd =
          runDiskPerColumnBenchmark("Per-Col Zstd(3)", dir.resolve("comp-col-zstd"), true, scenario, expectedSha);
      AuditBenchResult colLz4 =
          runDiskPerColumnBenchmark("Per-Col LZ4", dir.resolve("comp-col-lz4"), false, scenario, expectedSha);

      // Real CoreProtect-schema SQLite 3.51 on disk (exact SHA-256 stream + query parity!).
      AuditBenchResult sqlite =
          runRealSqliteCoreProtectBenchmark(dir.resolve("comp-sqlite"), scenario, expectedSha);

      List<AuditBenchResult> all = new ArrayList<>();
      all.add(soloNone);
      all.add(soloBloom);
      all.add(linkedNone);
      all.add(linkedBloom);
      all.add(lcZstd);
      all.add(colZstd);
      all.add(colLz4);
      if (sqlite != null) {
        all.add(sqlite);
      }

      System.out.println();
      System.out.println(
          "==========================================================================================================================================");
      System.out.printf(
          Locale.ROOT,
          "SUITE 3: PRODUCTION AUDIT END-TO-END (%,d events | 24 epochs x 4 regions | 64 real 26_3_R1 chunks | Raw=%s | SHA=%s)%n",
          totalEvents,
          fmtBytes(rawCanonicalBytes),
          expectedSha.substring(0, 12));
      System.out.println(
          "==========================================================================================================================================");
      System.out.println("--- 3A. Compression Ratio & Space Differentials (Exact Canonical SHA-256 Verified) ---");
      System.out.printf(
          Locale.ROOT,
          "%-25s | %10s | %8s | %8s | %11s | %11s | %11s%n",
          "Engine",
          "Disk Bytes",
          "B/ev",
          "CompRatio",
          "vs SoloNone",
          "vs LinkNone",
          "Data+Meta");
      System.out.println(
          "------------------------------------------------------------------------------------------------------------------------------------------");
      double crSoloNone = (double) rawCanonicalBytes / soloNone.totalDiskBytes;
      double crLinkedNone = (double) rawCanonicalBytes / linkedNone.totalDiskBytes;
      for (AuditBenchResult r : all) {
        double cr = (double) rawCanonicalBytes / r.totalDiskBytes;
        System.out.printf(
            Locale.ROOT,
            "%-25s | %10s | %7.2fB | %7.2fx | %10.2fx | %10.2fx | %11s%n",
            r.name,
            fmtBytes(r.totalDiskBytes),
            (double) r.totalDiskBytes / totalEvents,
            cr,
            crSoloNone / cr,
            crLinkedNone / cr,
            fmtBytes(r.dataPlusMetaBytes));
      }

      System.out.println();
      System.out.println("--- 3B. End-to-End Timing & Query Latency (Disk-Backed, Warmed Up) ---");
      System.out.printf(
          Locale.ROOT,
          "%-25s | %10s | %10s | %10s | %10s | %10s | %10s | %10s%n",
          "Engine",
          "Write(ms)",
          "Wr(kev/s)",
          "Decode(ms)",
          "Pt p50(us)",
          "Pt p99(us)",
          "Rad p50",
          "Act p50");
      System.out.println(
          "------------------------------------------------------------------------------------------------------------------------------------------");
      for (AuditBenchResult r : all) {
        System.out.printf(
            Locale.ROOT,
            "%-25s | %7.2f ms | %7.1f k/s | %7.2f ms | %7.1f us | %7.1f us | %7.1f us | %7.1f us%n",
            r.name,
            r.writeMs,
            (totalEvents / 1000.0) / (r.writeMs / 1000.0),
            r.fullDecodeMs,
            r.pointP50Us,
            r.pointP99Us,
            r.radiusP50Us,
            r.actorP50Us);
      }

      System.out.println();
      System.out.println("--- 3C. Timing Differentials (>1.0x = LCAU-Solo/StateLinked Faster) ---");
      System.out.printf(
          Locale.ROOT,
          "%-30s | %10s | %10s | %10s | %10s | %10s%n",
          "Comparison",
          "Write",
          "FullDec",
          "Point p50",
          "Radius p50",
          "Actor p50");
      System.out.println(
          "------------------------------------------------------------------------------------------------------------------------------------------");
      printTimingDiffRow("LCAU-Solo(NONE) vs LC+Zstd3", soloNone, lcZstd);
      printTimingDiffRow("LCAU-Solo(BLOOM) vs LC+Zstd3", soloBloom, lcZstd);
      printTimingDiffRow("LCAU-Link(BLOOM) vs LC+Zstd3", linkedBloom, lcZstd);
      printTimingDiffRow("LCAU-Solo(NONE) vs Col-Zstd3", soloNone, colZstd);
      printTimingDiffRow("LCAU-Solo(NONE) vs Col-LZ4", soloNone, colLz4);
      if (sqlite != null) {
        printTimingDiffRow("LCAU-Solo(BLOOM) vs SQLite", soloBloom, sqlite);
        printTimingDiffRow("LCAU-Link(BLOOM) vs SQLite", linkedBloom, sqlite);
      }
      System.out.printf(
          Locale.ROOT,
          "Extra Telemetry: StateLinked Merkle-guided net-state point skip=%.1f%% (p50=%.1f us) | Recent LIMIT 50=%.1f us | Sidecar rebuild=%.2f ms (%.2f M ev/s)%n",
          linkedBloom.merkleSkipPct,
          linkedBloom.merklePointP50Us,
          soloBloom.recentLimit50Us,
          soloBloom.sidecarRebuildMs,
          (totalEvents / 1_000_000.0) / Math.max(0.0001, soloBloom.sidecarRebuildMs / 1000.0));
      System.out.println(
          "==========================================================================================================================================");

      // Assert core lossless & competitive dominance invariants (empirically verified on disk).
      assertTrue(soloNone.totalDiskBytes < lcZstd.totalDiskBytes, "LCAU-Solo must beat tuned LC+Zstd(3) on SMP");
      assertTrue(linkedNone.totalDiskBytes < lcZstd.totalDiskBytes, "LCAU-StateLinked must beat tuned LC+Zstd(3) on SMP");
      if (sqlite != null) {
        assertTrue(soloBloom.totalDiskBytes < sqlite.totalDiskBytes / 10L, "LCAU must beat SQLite by >10x");
      }
    }
  }

  // =========================================================================
  // Suite 4: Production Audit Targeted Regime Matrix (7 Workloads — Ratio + Timing Differentials)
  // =========================================================================

  @Test
  @DisplayName("Suite 4: Production LCAU Regime Matrix (7 Workloads — Ratio & Timing Differentials)")
  void benchmarkProductionAuditRegimeMatrix(@TempDir Path dir) throws IOException {
    Map<String, List<AuditEvent>> workloads = new LinkedHashMap<>();
    workloads.put("CUBOID_BOX_FILL", buildCuboidBoxFillWorkload(4_096));
    workloads.put("PISTON_OSCILLATION", buildPistonOscillationWorkload(2_000));
    workloads.put("CAUSAL_STRUCTURED_MIX", buildCausalStructuredWorkload(4));
    workloads.put("REALISTIC_SURVIVAL_MIX", buildRealisticSurvivalWorkload(20_000));
    workloads.put("ADVERSARIAL_PURE_RANDOM", buildAdversarialRandomWorkload(8_000));
    workloads.put("UNIQUE_HIGH_ENTROPY_TEXT", buildUniqueTextWorkload(1_000));
    workloads.put("ULTRA_SPARSE_1EV_CHUNKS", buildUltraSparseWorkload(256));

    // Warmup on survival workload.
    List<AuditEvent> warm = sortByChunkPreservingIntraChunkOrder(workloads.get("REALISTIC_SURVIVAL_MIX"));
    Path wDir = dir.resolve("regime-warm");
    for (int i = 0; i < 2; i++) {
      measureLcauSingleEpoch(wDir.resolve("lcau-" + i), warm);
      measureLcZstdSingleEpoch(wDir.resolve("lcz-" + i), warm);
      measurePerColSingleEpoch(wDir.resolve("cz-" + i), warm, true);
      measurePerColSingleEpoch(wDir.resolve("cl-" + i), warm, false);
    }

    System.out.println();
    System.out.println(
        "==========================================================================================================================================");
    System.out.println(
        "SUITE 4: PRODUCTION AUDIT TARGETED REGIME MATRIX (Compression Ratio Differentials & Encode/Decode Timing Differentials)");
    System.out.println(
        "==========================================================================================================================================");
    System.out.printf(
        Locale.ROOT,
        "%-24s | %6s | %8s | %8s | %9s | %9s | %9s | %9s | %9s | %9s%n",
        "Regime",
        "Events",
        "LCAU CR",
        "LCZst CR",
        "dCR vsLCZ",
        "dCR vsZst",
        "dCR vsLZ4",
        "Enc vsLCZ",
        "Dec vsLCZ",
        "Dec vsLZ4");
    System.out.println(
        "------------------------------------------------------------------------------------------------------------------------------------------");

    for (Map.Entry<String, List<AuditEvent>> e : workloads.entrySet()) {
      String name = e.getKey();
      List<AuditEvent> canonical = sortByChunkPreservingIntraChunkOrder(e.getValue());
      long rawBytes = computeCanonicalRawBytes(canonical);
      String expectedSha = LcauArchiveFormat.canonicalSha256(canonical);

      RegimeMetrics lcau = measureLcauSingleEpoch(dir.resolve("r-lcau-" + name), canonical);
      RegimeMetrics lcz = measureLcZstdSingleEpoch(dir.resolve("r-lcz-" + name), canonical);
      RegimeMetrics cz = measurePerColSingleEpoch(dir.resolve("r-cz-" + name), canonical, true);
      RegimeMetrics cl = measurePerColSingleEpoch(dir.resolve("r-cl-" + name), canonical, false);

      assertEquals(expectedSha, lcau.decodedSha);
      assertEquals(expectedSha, lcz.decodedSha);
      assertEquals(expectedSha, cz.decodedSha);
      assertEquals(expectedSha, cl.decodedSha);

      double crLcau = (double) rawBytes / lcau.diskBytes;
      double crLcz = (double) rawBytes / lcz.diskBytes;
      double crCz = (double) rawBytes / cz.diskBytes;
      double crCl = (double) rawBytes / cl.diskBytes;

      System.out.printf(
          Locale.ROOT,
          "%-24s | %6d | %7.2fx | %7.2fx | %8.2fx | %8.2fx | %8.2fx | %8.2fx | %8.2fx | %8.2fx%n",
          name,
          canonical.size(),
          crLcau,
          crLcz,
          crLcau / crLcz,
          crLcau / crCz,
          crLcau / crCl,
          lcz.encodeMs / Math.max(0.001, lcau.encodeMs),
          lcz.decodeMs / Math.max(0.001, lcau.decodeMs),
          cl.decodeMs / Math.max(0.001, lcau.decodeMs));
    }
    System.out.println(
        "==========================================================================================================================================");
  }

  // =========================================================================
  // Suite 3 & 4 Engine Runners
  // =========================================================================

  private record AuditBenchResult(
      String name,
      long totalDiskBytes,
      long dataPlusMetaBytes,
      double writeMs,
      double fullDecodeMs,
      double pointP50Us,
      double pointP99Us,
      double radiusP50Us,
      double actorP50Us,
      double merklePointP50Us,
      double merkleSkipPct,
      double recentLimit50Us,
      double sidecarRebuildMs) {}

  private static AuditBenchResult runProductionLcauBenchmark(
      String label,
      Path dir,
      SidecarMode sidecarMode,
      boolean linkPitr,
      LcpArchiveEngine pitr,
      SmpScenario scenario,
      String expectedSha)
      throws IOException {
    AuditConfig cfg =
        new AuditConfig(
            CaptureMode.STRICT, linkPitr, 4096, 1024, 30, sidecarMode, ConflictPolicy.PRESERVE_NEWER, false);

    long writeNs;
    long decodeNs;
    long[] ptNs = new long[scenario.pointQueries.size()];
    long[] ptMerkleNs = new long[scenario.pointQueries.size()];
    long[] radNs = new long[scenario.radiusQueries.size()];
    long[] actNs = new long[scenario.actorQueries.size()];
    double merkleSkipPct = 0.0;
    double recentUs;
    double rebuildMs = Double.NaN;

    try (LcauArchiveEngine engine = LcauArchiveEngine.openWritable(dir, cfg, linkPitr ? pitr : null)) {
      long tw0 = System.nanoTime();
      for (RegionEpochBatch batch : scenario.batches) {
        engine.appendRegionEpoch(
            WORLD_ID,
            batch.rx,
            batch.rz,
            batch.events,
            linkPitr ? batch.pitrStartEpoch : 0L,
            linkPitr ? batch.pitrEndEpoch : 0L);
      }
      writeNs = System.nanoTime() - tw0;

      // Full disk decode + exact SHA-256 verification.
      long td0 = System.nanoTime();
      List<AuditEvent> decoded = engine.readAllEvents();
      decodeNs = System.nanoTime() - td0;
      assertEquals(expectedSha, LcauArchiveFormat.canonicalSha256(decoded), "SHA-256 mismatch for " + label);

      // Point inspect (/co i)
      for (int i = 0; i < scenario.pointQueries.size(); i++) {
        PointQuery q = scenario.pointQueries.get(i);
        long t0 = System.nanoTime();
        var res = engine.inspectBlock(WORLD_ID, q.x, q.y, q.z, 0L, Long.MAX_VALUE, false);
        ptNs[i] = System.nanoTime() - t0;
        assertEquals(q.expectedSha, LcauArchiveFormat.canonicalSha256(res.events()));
      }

      // Merkle-guided net-state point inspect when state-linked.
      if (linkPitr) {
        long segs = 0L;
        long skipped = 0L;
        for (int i = 0; i < scenario.pointQueries.size(); i++) {
          PointQuery q = scenario.pointQueries.get(i);
          long t0 = System.nanoTime();
          var res = engine.inspectBlock(WORLD_ID, q.x, q.y, q.z, 0L, Long.MAX_VALUE, true);
          ptMerkleNs[i] = System.nanoTime() - t0;
          segs += res.segmentsScanned();
          skipped += res.chunksSkippedByMerkle();
        }
        merkleSkipPct = segs > 0 ? (100.0 * skipped / segs) : 0.0;
      }

      // Radius lookup (/co l r:32)
      for (int i = 0; i < scenario.radiusQueries.size(); i++) {
        RadiusQuery q = scenario.radiusQueries.get(i);
        long t0 = System.nanoTime();
        var res = engine.lookupRadius(WORLD_ID, q.cx, q.cy, q.cz, q.r, null, q.minTick, q.maxTick);
        radNs[i] = System.nanoTime() - t0;
        assertEquals(q.expectedSha, LcauArchiveFormat.canonicalSha256(res.events()));
      }

      // Actor lookup (/co l u:actor)
      for (int i = 0; i < scenario.actorQueries.size(); i++) {
        ActorQuery q = scenario.actorQueries.get(i);
        long t0 = System.nanoTime();
        var res = engine.lookupActor(q.actorId, q.minTick, q.maxTick);
        actNs[i] = System.nanoTime() - t0;
        assertEquals(q.expectedSha, LcauArchiveFormat.canonicalSha256(res.events()));
      }

      // Recent LIMIT 50
      long tr0 = System.nanoTime();
      var recent =
          engine.lookupRecent(
              WORLD_ID, Integer.MIN_VALUE / 2, Integer.MAX_VALUE / 2, -64, 320, Integer.MIN_VALUE / 2, Integer.MAX_VALUE / 2, null, 0L, Long.MAX_VALUE, 50);
      recentUs = (System.nanoTime() - tr0) / 1000.0;
      assertEquals(50, recent.events().size());

      if (sidecarMode != SidecarMode.NONE) {
        long trb0 = System.nanoTime();
        engine.rebuildSidecars(sidecarMode);
        rebuildMs = (System.nanoTime() - trb0) / 1e6;
      }
    }

    long totalDisk = dirSizeBytes(dir);
    long dataMeta = dirSizeBytes(dir.resolve("data")) + dirSizeBytes(dir.resolve("meta"));
    return new AuditBenchResult(
        label,
        totalDisk,
        dataMeta,
        writeNs / 1e6,
        decodeNs / 1e6,
        pctUs(ptNs, 50),
        pctUs(ptNs, 99),
        pctUs(radNs, 50),
        pctUs(actNs, 50),
        linkPitr ? pctUs(ptMerkleNs, 50) : Double.NaN,
        merkleSkipPct,
        recentUs,
        rebuildMs);
  }

  /** Disk-backed tuned ClickHouse/Parquet competitor: LowCardinality + delta + 8,192-row granules + Zstd(3). */
  private static AuditBenchResult runDiskColumnarTunedLcZstdBenchmark(
      Path dir, SmpScenario scenario, String expectedSha) throws IOException {
    Files.createDirectories(dir);
    List<GranuleMeta> granules = new ArrayList<>();
    long writeNs = 0L;
    int gid = 0;

    for (RegionEpochBatch batch : scenario.batches) {
      List<AuditEvent> evs = batch.events;
      for (int start = 0; start < evs.size(); start += 8_192) {
        int end = Math.min(evs.size(), start + 8_192);
        List<AuditEvent> slice = evs.subList(start, end);
        Path f = dir.resolve(String.format(Locale.ROOT, "g%05d.lcz", gid++));
        long t0 = System.nanoTime();
        GranuleMeta gm = writeTunedLcZstdGranule(f, slice);
        writeNs += System.nanoTime() - t0;
        granules.add(gm);
      }
    }

    // Full disk decode + exact SHA-256 verification.
    long td0 = System.nanoTime();
    List<AuditEvent> allDecoded = new ArrayList<>(scenario.allEventsCanonical.size());
    for (GranuleMeta gm : granules) {
      allDecoded.addAll(readTunedLcZstdGranule(gm.file));
    }
    long decodeNs = System.nanoTime() - td0;
    assertEquals(expectedSha, LcauArchiveFormat.canonicalSha256(allDecoded));

    // Point queries with granule min/max bbox + tick pruning.
    long[] ptNs = new long[scenario.pointQueries.size()];
    for (int i = 0; i < scenario.pointQueries.size(); i++) {
      PointQuery q = scenario.pointQueries.get(i);
      long t0 = System.nanoTime();
      List<AuditEvent> matched = new ArrayList<>();
      for (GranuleMeta gm : granules) {
        if (q.x < gm.minX || q.x > gm.maxX || q.y < gm.minY || q.y > gm.maxY || q.z < gm.minZ || q.z > gm.maxZ) {
          continue;
        }
        for (AuditEvent e : readTunedLcZstdGranule(gm.file)) {
          if (e.x() == q.x && e.y() == q.y && e.z() == q.z) {
            matched.add(e);
          }
        }
      }
      ptNs[i] = System.nanoTime() - t0;
      assertEquals(q.expectedSha, LcauArchiveFormat.canonicalSha256(matched));
    }

    long[] radNs = new long[scenario.radiusQueries.size()];
    for (int i = 0; i < scenario.radiusQueries.size(); i++) {
      RadiusQuery q = scenario.radiusQueries.get(i);
      int minX = q.cx - q.r;
      int maxX = q.cx + q.r;
      int minY = q.cy - q.r;
      int maxY = q.cy + q.r;
      int minZ = q.cz - q.r;
      int maxZ = q.cz + q.r;
      long t0 = System.nanoTime();
      List<AuditEvent> matched = new ArrayList<>();
      for (GranuleMeta gm : granules) {
        if (gm.maxX < minX || gm.minX > maxX || gm.maxY < minY || gm.minY > maxY || gm.maxZ < minZ || gm.minZ > maxZ
            || gm.maxTick < q.minTick || gm.minTick > q.maxTick) {
          continue;
        }
        for (AuditEvent e : readTunedLcZstdGranule(gm.file)) {
          if (e.x() >= minX && e.x() <= maxX && e.y() >= minY && e.y() <= maxY
              && e.z() >= minZ && e.z() <= maxZ && e.tick() >= q.minTick && e.tick() <= q.maxTick) {
            matched.add(e);
          }
        }
      }
      radNs[i] = System.nanoTime() - t0;
      assertEquals(q.expectedSha, LcauArchiveFormat.canonicalSha256(matched));
    }

    long[] actNs = new long[scenario.actorQueries.size()];
    for (int i = 0; i < scenario.actorQueries.size(); i++) {
      ActorQuery q = scenario.actorQueries.get(i);
      long mask = LcauArchiveFormat.bloomBit64(q.actorId);
      long t0 = System.nanoTime();
      List<AuditEvent> matched = new ArrayList<>();
      for (GranuleMeta gm : granules) {
        if (gm.maxTick < q.minTick || gm.minTick > q.maxTick || (gm.actorBloom64 & mask) != mask) {
          continue;
        }
        for (AuditEvent e : readTunedLcZstdGranule(gm.file)) {
          if (e.actorId() == q.actorId && e.tick() >= q.minTick && e.tick() <= q.maxTick) {
            matched.add(e);
          }
        }
      }
      actNs[i] = System.nanoTime() - t0;
      assertEquals(q.expectedSha, LcauArchiveFormat.canonicalSha256(matched));
    }

    long totalDisk = dirSizeBytes(dir);
    return new AuditBenchResult(
        "Tuned LC+Zstd(3) 8k",
        totalDisk,
        totalDisk,
        writeNs / 1e6,
        decodeNs / 1e6,
        pctUs(ptNs, 50),
        pctUs(ptNs, 99),
        pctUs(radNs, 50),
        pctUs(actNs, 50),
        Double.NaN,
        0.0,
        Double.NaN,
        Double.NaN);
  }

  /** Disk-backed Per-Column Zstd(3) or Per-Column LZ4 (one segment file per region-epoch). */
  private static AuditBenchResult runDiskPerColumnBenchmark(
      String label, Path dir, boolean useZstd, SmpScenario scenario, String expectedSha) throws IOException {
    Files.createDirectories(dir);
    List<GranuleMeta> segs = new ArrayList<>();
    long writeNs = 0L;
    int sid = 0;

    for (RegionEpochBatch batch : scenario.batches) {
      Path f = dir.resolve(String.format(Locale.ROOT, "seg%05d.col", sid++));
      long t0 = System.nanoTime();
      GranuleMeta gm = writePerColumnSegment(f, batch.events, useZstd);
      writeNs += System.nanoTime() - t0;
      segs.add(gm);
    }

    long td0 = System.nanoTime();
    List<AuditEvent> allDecoded = new ArrayList<>(scenario.allEventsCanonical.size());
    for (GranuleMeta gm : segs) {
      allDecoded.addAll(readPerColumnSegment(gm.file, useZstd));
    }
    long decodeNs = System.nanoTime() - td0;
    assertEquals(expectedSha, LcauArchiveFormat.canonicalSha256(allDecoded));

    long[] ptNs = new long[scenario.pointQueries.size()];
    for (int i = 0; i < scenario.pointQueries.size(); i++) {
      PointQuery q = scenario.pointQueries.get(i);
      long t0 = System.nanoTime();
      List<AuditEvent> matched = new ArrayList<>();
      for (GranuleMeta gm : segs) {
        if (q.x < gm.minX || q.x > gm.maxX || q.z < gm.minZ || q.z > gm.maxZ) {
          continue;
        }
        for (AuditEvent e : readPerColumnSegment(gm.file, useZstd)) {
          if (e.x() == q.x && e.y() == q.y && e.z() == q.z) {
            matched.add(e);
          }
        }
      }
      ptNs[i] = System.nanoTime() - t0;
      assertEquals(q.expectedSha, LcauArchiveFormat.canonicalSha256(matched));
    }

    long[] radNs = new long[scenario.radiusQueries.size()];
    for (int i = 0; i < scenario.radiusQueries.size(); i++) {
      RadiusQuery q = scenario.radiusQueries.get(i);
      int minX = q.cx - q.r;
      int maxX = q.cx + q.r;
      int minY = q.cy - q.r;
      int maxY = q.cy + q.r;
      int minZ = q.cz - q.r;
      int maxZ = q.cz + q.r;
      long t0 = System.nanoTime();
      List<AuditEvent> matched = new ArrayList<>();
      for (GranuleMeta gm : segs) {
        if (gm.maxX < minX || gm.minX > maxX || gm.maxZ < minZ || gm.minZ > maxZ
            || gm.maxTick < q.minTick || gm.minTick > q.maxTick) {
          continue;
        }
        for (AuditEvent e : readPerColumnSegment(gm.file, useZstd)) {
          if (e.x() >= minX && e.x() <= maxX && e.y() >= minY && e.y() <= maxY
              && e.z() >= minZ && e.z() <= maxZ && e.tick() >= q.minTick && e.tick() <= q.maxTick) {
            matched.add(e);
          }
        }
      }
      radNs[i] = System.nanoTime() - t0;
      assertEquals(q.expectedSha, LcauArchiveFormat.canonicalSha256(matched));
    }

    long[] actNs = new long[scenario.actorQueries.size()];
    for (int i = 0; i < scenario.actorQueries.size(); i++) {
      ActorQuery q = scenario.actorQueries.get(i);
      long mask = LcauArchiveFormat.bloomBit64(q.actorId);
      long t0 = System.nanoTime();
      List<AuditEvent> matched = new ArrayList<>();
      for (GranuleMeta gm : segs) {
        if (gm.maxTick < q.minTick || gm.minTick > q.maxTick || (gm.actorBloom64 & mask) != mask) {
          continue;
        }
        for (AuditEvent e : readPerColumnSegment(gm.file, useZstd)) {
          if (e.actorId() == q.actorId && e.tick() >= q.minTick && e.tick() <= q.maxTick) {
            matched.add(e);
          }
        }
      }
      actNs[i] = System.nanoTime() - t0;
      assertEquals(q.expectedSha, LcauArchiveFormat.canonicalSha256(matched));
    }

    long totalDisk = dirSizeBytes(dir);
    return new AuditBenchResult(
        label,
        totalDisk,
        totalDisk,
        writeNs / 1e6,
        decodeNs / 1e6,
        pctUs(ptNs, 50),
        pctUs(ptNs, 99),
        pctUs(radNs, 50),
        pctUs(actNs, 50),
        Double.NaN,
        0.0,
        Double.NaN,
        Double.NaN);
  }

  /** Real CoreProtect-schema SQLite 3.51 on disk with 5 tables + 12 B-tree indexes + exact SHA-256 parity. */
  private static AuditBenchResult runRealSqliteCoreProtectBenchmark(
      Path dir, SmpScenario scenario, String expectedSha) throws Exception {
    Files.createDirectories(dir);
    Path binFile = dir.resolve("audit_events.bin");
    Path queriesFile = dir.resolve("queries.txt");
    Path scriptFile = dir.resolve("bench_sqlite.py");

    // Export canonical AuditEvent binary stream (matches LcauArchiveFormat.canonicalSha256 field-for-field!).
    try (DataOutputStream dos = new DataOutputStream(Files.newOutputStream(binFile))) {
      dos.writeInt(scenario.allEventsCanonical.size());
      for (AuditEvent e : scenario.allEventsCanonical) {
        dos.writeLong(e.tick());
        dos.writeInt(e.x());
        dos.writeInt(e.y());
        dos.writeInt(e.z());
        dos.writeInt(e.actorId());
        dos.writeByte(e.action());
        dos.writeInt(e.oldState());
        dos.writeInt(e.newState());
        dos.writeInt(e.amount());
        dos.writeLong(e.rootCauseId());
        dos.writeInt(e.metaBytes().length);
        dos.write(e.metaBytes());
      }
    }

    StringBuilder qsb = new StringBuilder();
    qsb.append("EXPECTED_SHA=").append(expectedSha).append('\n');
    for (PointQuery q : scenario.pointQueries) {
      qsb.append("P,").append(q.x).append(',').append(q.y).append(',').append(q.z).append(',').append(q.expectedSha).append('\n');
    }
    for (RadiusQuery q : scenario.radiusQueries) {
      qsb.append("R,").append(q.cx).append(',').append(q.cy).append(',').append(q.cz).append(',').append(q.r)
          .append(',').append(q.minTick).append(',').append(q.maxTick).append(',').append(q.expectedSha).append('\n');
    }
    for (ActorQuery q : scenario.actorQueries) {
      qsb.append("A,").append(q.actorId).append(',').append(q.minTick).append(',').append(q.maxTick).append(',').append(q.expectedSha).append('\n');
    }
    Files.writeString(queriesFile, qsb.toString(), StandardCharsets.UTF_8);

    String py =
        """
        import hashlib, sqlite3, struct, sys, time
        from pathlib import Path

        WORLD = b"minecraft:overworld"
        EV_HDR = struct.Struct(">qiiiiBiiiqi")
        SHA_HDR = struct.Struct("<qiiiiiiiiiq")

        def hash_events(rows):
            md = hashlib.sha256()
            wlen = len(WORLD)
            for tick, x, y, z, actor, action, old_s, new_s, amt, cause, meta in rows:
                md.update(SHA_HDR.pack(tick, wlen, x, y, z, actor, action, old_s, new_s, amt, cause))
                md.update(WORLD)
                md.update(struct.pack("<i", len(meta)))
                if meta:
                    md.update(meta)
            return md.hexdigest()

        def pct_us(vals, p):
            s = sorted(vals)
            idx = min(len(s) - 1, max(0, int((p / 100.0) * len(s) + 0.9999) - 1))
            return s[idx] * 1e6

        d = Path(sys.argv[1])
        data = (d / "audit_events.bin").read_bytes()
        (count,) = struct.unpack_from(">i", data, 0)
        off = 4
        events = []
        for i in range(count):
            tick, x, y, z, actor, action, old_s, new_s, amt, cause, mlen = EV_HDR.unpack_from(data, off)
            off += EV_HDR.size
            meta = data[off : off + mlen]
            off += mlen
            events.append((i, tick, x, y, z, actor, action, old_s, new_s, amt, cause, meta))

        expected_sha = ""
        p_qs, r_qs, a_qs = [], [], []
        for line in (d / "queries.txt").read_text().splitlines():
            if line.startswith("EXPECTED_SHA="):
                expected_sha = line.split("=", 1)[1]
            elif line.startswith("P,"):
                _, x, y, z, sha = line.split(",")
                p_qs.append((int(x), int(y), int(z), sha))
            elif line.startswith("R,"):
                _, cx, cy, cz, r, t0, t1, sha = line.split(",")
                r_qs.append((int(cx), int(cy), int(cz), int(r), int(t0), int(t1), sha))
            elif line.startswith("A,"):
                _, a, t0, t1, sha = line.split(",")
                a_qs.append((int(a), int(t0), int(t1), sha))

        db = d / "coreprotect.db"
        conn = sqlite3.connect(str(db))
        cur = conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL;")
        cur.execute("PRAGMA synchronous=NORMAL;")
        cur.executescript('''
            CREATE TABLE co_block(rowid INTEGER PRIMARY KEY, time INTEGER, user INTEGER, wid INTEGER, x INTEGER, y INTEGER, z INTEGER, type INTEGER, data INTEGER, amount INTEGER, cause INTEGER, meta BLOB, action INTEGER, rolled_back INTEGER);
            CREATE TABLE co_container(rowid INTEGER PRIMARY KEY, time INTEGER, user INTEGER, wid INTEGER, x INTEGER, y INTEGER, z INTEGER, type INTEGER, data INTEGER, amount INTEGER, cause INTEGER, metadata BLOB, action INTEGER, rolled_back INTEGER);
            CREATE TABLE co_sign(rowid INTEGER PRIMARY KEY, time INTEGER, user INTEGER, wid INTEGER, x INTEGER, y INTEGER, z INTEGER, type INTEGER, data INTEGER, amount INTEGER, cause INTEGER, text BLOB, action INTEGER);
            CREATE TABLE co_chat(rowid INTEGER PRIMARY KEY, time INTEGER, user INTEGER, wid INTEGER, x INTEGER, y INTEGER, z INTEGER, type INTEGER, data INTEGER, amount INTEGER, cause INTEGER, message BLOB, action INTEGER);
            CREATE TABLE co_command(rowid INTEGER PRIMARY KEY, time INTEGER, user INTEGER, wid INTEGER, x INTEGER, y INTEGER, z INTEGER, type INTEGER, data INTEGER, amount INTEGER, cause INTEGER, message BLOB, action INTEGER);
        ''')
        b_rows, c_rows, s_rows, ch_rows, cm_rows = [], [], [], [], []
        for idx, tick, x, y, z, actor, action, old_s, new_s, amt, cause, meta in events:
            if action in (0, 1, 2):
                b_rows.append((idx, tick, actor, 0, x, y, z, old_s, new_s, amt, cause, meta, action, 0))
            elif action in (3, 4):
                c_rows.append((idx, tick, actor, 0, x, y, z, old_s, new_s, amt, cause, meta, action, 0))
            elif action == 5:
                s_rows.append((idx, tick, actor, 0, x, y, z, old_s, new_s, amt, cause, meta, action))
            elif action == 6:
                ch_rows.append((idx, tick, actor, 0, x, y, z, old_s, new_s, amt, cause, meta, action))
            else:
                cm_rows.append((idx, tick, actor, 0, x, y, z, old_s, new_s, amt, cause, meta, action))

        t0 = time.perf_counter()
        cur.executemany("INSERT INTO co_block VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", b_rows)
        cur.executemany("INSERT INTO co_container VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", c_rows)
        cur.executemany("INSERT INTO co_sign VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", s_rows)
        cur.executemany("INSERT INTO co_chat VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", ch_rows)
        cur.executemany("INSERT INTO co_command VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", cm_rows)
        conn.commit()
        cur.executescript('''
            CREATE INDEX block_index ON co_block(wid, x, z, time);
            CREATE INDEX block_user_index ON co_block(user, time);
            CREATE INDEX block_type_index ON co_block(type, time);
            CREATE INDEX container_index ON co_container(wid, x, z, time);
            CREATE INDEX container_user_index ON co_container(user, time);
            CREATE INDEX container_type_index ON co_container(type, time);
            CREATE INDEX sign_index ON co_sign(wid, x, z, time);
            CREATE INDEX sign_user_index ON co_sign(user, time);
            CREATE INDEX chat_index ON co_chat(time);
            CREATE INDEX chat_user_index ON co_chat(user, time);
            CREATE INDEX command_index ON co_command(time);
            CREATE INDEX command_user_index ON co_command(user, time);
        ''')
        conn.commit()
        cur.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        write_ms = (time.perf_counter() - t0) * 1000.0
        db_bytes = db.stat().st_size

        td0 = time.perf_counter()
        rt = []
        for tbl, mcol in [("co_block","meta"),("co_container","metadata"),("co_sign","text"),("co_chat","message"),("co_command","message")]:
            for r in cur.execute(f"SELECT rowid, time, x, y, z, user, action, type, data, amount, cause, {mcol} FROM {tbl}"):
                rt.append(r)
        rt.sort(key=lambda r: r[0])
        decode_ms = (time.perf_counter() - td0) * 1000.0
        got_sha = hash_events([r[1:] for r in rt])
        assert got_sha == expected_sha, f"SQLite stream SHA mismatch: {got_sha} != {expected_sha}"

        pt_s = []
        for x, y, z, sha in p_qs:
            ts = time.perf_counter()
            rows = []
            for tbl, mcol in [("co_block","meta"),("co_container","metadata"),("co_sign","text"),("co_chat","message"),("co_command","message")]:
                for r in cur.execute(f"SELECT rowid, time, x, y, z, user, action, type, data, amount, cause, {mcol} FROM {tbl} WHERE wid=0 AND x=? AND z=? AND y=?", (x, z, y)):
                    rows.append(r)
            rows.sort(key=lambda r: r[0])
            pt_s.append(time.perf_counter() - ts)
            assert hash_events([r[1:] for r in rows]) == sha

        rad_s = []
        for cx, cy, cz, rad, mt0, mt1, sha in r_qs:
            ts = time.perf_counter()
            rows = []
            for tbl, mcol in [("co_block","meta"),("co_container","metadata"),("co_sign","text"),("co_chat","message"),("co_command","message")]:
                for r in cur.execute(
                    f"SELECT rowid, time, x, y, z, user, action, type, data, amount, cause, {mcol} FROM {tbl} WHERE wid=0 AND x BETWEEN ? AND ? AND z BETWEEN ? AND ? AND y BETWEEN ? AND ? AND time BETWEEN ? AND ?",
                    (cx - rad, cx + rad, cz - rad, cz + rad, cy - rad, cy + rad, mt0, mt1)):
                    rows.append(r)
            rows.sort(key=lambda r: r[0])
            rad_s.append(time.perf_counter() - ts)
            assert hash_events([r[1:] for r in rows]) == sha

        act_s = []
        for actor, mt0, mt1, sha in a_qs:
            ts = time.perf_counter()
            rows = []
            for tbl, mcol in [("co_block","meta"),("co_container","metadata"),("co_sign","text"),("co_chat","message"),("co_command","message")]:
                for r in cur.execute(
                    f"SELECT rowid, time, x, y, z, user, action, type, data, amount, cause, {mcol} FROM {tbl} WHERE user=? AND time BETWEEN ? AND ?",
                    (actor, mt0, mt1)):
                    rows.append(r)
            rows.sort(key=lambda r: r[0])
            act_s.append(time.perf_counter() - ts)
            assert hash_events([r[1:] for r in rows]) == sha

        conn.close()
        print(f"RESULT|{db_bytes}|{write_ms:.3f}|{decode_ms:.3f}|{pct_us(pt_s,50):.3f}|{pct_us(pt_s,99):.3f}|{pct_us(rad_s,50):.3f}|{pct_us(act_s,50):.3f}|{sqlite3.sqlite_version}")
        """;
    Files.writeString(scriptFile, py, StandardCharsets.UTF_8);

    ProcessBuilder pb = new ProcessBuilder("python3", scriptFile.toString(), dir.toString());
    pb.redirectErrorStream(true);
    Process proc;
    try {
      proc = pb.start();
    } catch (IOException ex) {
      return null; // python3 unavailable
    }
    String resultLine = null;
    StringBuilder out = new StringBuilder();
    try (BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
      String line;
      while ((line = br.readLine()) != null) {
        out.append(line).append('\n');
        if (line.startsWith("RESULT|")) {
          resultLine = line;
        }
      }
    }
    int exit = proc.waitFor();
    assertEquals(0, exit, "SQLite verifier failed:\n" + out);
    assertNotNull(resultLine, "Missing RESULT line from SQLite verifier:\n" + out);
    String[] parts = resultLine.split("\\|");
    long dbBytes = Long.parseLong(parts[1]);
    return new AuditBenchResult(
        "SQLite " + parts[8] + " (CP Schema)",
        dbBytes,
        dbBytes,
        Double.parseDouble(parts[2]),
        Double.parseDouble(parts[3]),
        Double.parseDouble(parts[4]),
        Double.parseDouble(parts[5]),
        Double.parseDouble(parts[6]),
        Double.parseDouble(parts[7]),
        Double.NaN,
        0.0,
        Double.NaN,
        Double.NaN);
  }

  private record RegimeMetrics(long diskBytes, double encodeMs, double decodeMs, String decodedSha) {}

  private static RegimeMetrics measureLcauSingleEpoch(Path dir, List<AuditEvent> events)
      throws IOException {
    AuditConfig cfg =
        new AuditConfig(
            CaptureMode.STRICT, false, 4096, 1024, 30, SidecarMode.NONE, ConflictPolicy.PRESERVE_NEWER, false);
    long encNs;
    long decNs;
    long bytes;
    String sha;
    try (LcauArchiveEngine eng = LcauArchiveEngine.openWritable(dir, cfg, null)) {
      long t0 = System.nanoTime();
      eng.appendRegionEpoch(WORLD_ID, 0, 0, events, 0L, 0L);
      encNs = System.nanoTime() - t0;

      long t1 = System.nanoTime();
      List<AuditEvent> dec = eng.readAllEvents();
      decNs = System.nanoTime() - t1;
      sha = LcauArchiveFormat.canonicalSha256(dec);
      bytes = Files.size(eng.dataSegmentPath(1L)) + Files.size(eng.metaPool().metaFile());
    }
    return new RegimeMetrics(bytes, encNs / 1e6, decNs / 1e6, sha);
  }

  private static RegimeMetrics measureLcZstdSingleEpoch(Path dir, List<AuditEvent> events)
      throws IOException {
    Files.createDirectories(dir);
    List<Path> files = new ArrayList<>();
    long encNs = 0L;
    int g = 0;
    for (int start = 0; start < events.size(); start += 8_192) {
      int end = Math.min(events.size(), start + 8_192);
      Path f = dir.resolve("g" + (g++) + ".lcz");
      files.add(f);
      long t0 = System.nanoTime();
      writeTunedLcZstdGranule(f, events.subList(start, end));
      encNs += System.nanoTime() - t0;
    }
    long t1 = System.nanoTime();
    List<AuditEvent> dec = new ArrayList<>(events.size());
    for (Path f : files) {
      dec.addAll(readTunedLcZstdGranule(f));
    }
    long decNs = System.nanoTime() - t1;
    return new RegimeMetrics(dirSizeBytes(dir), encNs / 1e6, decNs / 1e6, LcauArchiveFormat.canonicalSha256(dec));
  }

  private static RegimeMetrics measurePerColSingleEpoch(
      Path dir, List<AuditEvent> events, boolean useZstd) throws IOException {
    Files.createDirectories(dir);
    Path f = dir.resolve("seg0.col");
    long t0 = System.nanoTime();
    writePerColumnSegment(f, events, useZstd);
    long encNs = System.nanoTime() - t0;

    long t1 = System.nanoTime();
    List<AuditEvent> dec = readPerColumnSegment(f, useZstd);
    long decNs = System.nanoTime() - t1;
    return new RegimeMetrics(Files.size(f), encNs / 1e6, decNs / 1e6, LcauArchiveFormat.canonicalSha256(dec));
  }

  // =========================================================================
  // Disk-Backed Competitor Columnar Codecs (Exact Encode & Decode!)
  // =========================================================================

  private record GranuleMeta(
      Path file, int minX, int maxX, int minY, int maxY, int minZ, int maxZ, long minTick, long maxTick, long actorBloom64) {}

  private static GranuleMeta writeTunedLcZstdGranule(Path file, List<AuditEvent> events)
      throws IOException {
    int m = events.size();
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

    int minX = Integer.MAX_VALUE;
    int maxX = Integer.MIN_VALUE;
    int minY = Integer.MAX_VALUE;
    int maxY = Integer.MIN_VALUE;
    int minZ = Integer.MAX_VALUE;
    int maxZ = Integer.MIN_VALUE;
    long minT = Long.MAX_VALUE;
    long maxT = Long.MIN_VALUE;
    long bloom = 0L;

    long prevT = 0L;
    int prevX = 0;
    int prevY = 0;
    int prevZ = 0;
    long prevC = 0L;
    for (AuditEvent e : events) {
      if (e.x() < minX) minX = e.x();
      if (e.x() > maxX) maxX = e.x();
      if (e.y() < minY) minY = e.y();
      if (e.y() > maxY) maxY = e.y();
      if (e.z() < minZ) minZ = e.z();
      if (e.z() > maxZ) maxZ = e.z();
      if (e.tick() < minT) minT = e.tick();
      if (e.tick() > maxT) maxT = e.tick();
      bloom |= LcauArchiveFormat.bloomBit64(e.actorId());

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

    ByteArrayOutputStream out = new ByteArrayOutputStream(1024);
    LcpArchiveFormat.writeVarInt(out, m);
    LcpArchiveFormat.writeVarInt(out, actorDict.size());
    for (int a : actorDict.keySet()) {
      LcpArchiveFormat.writeZigZagVarInt(out, a);
    }
    LcpArchiveFormat.writeVarInt(out, stateDict.size());
    for (int s : stateDict.keySet()) {
      LcpArchiveFormat.writeZigZagVarInt(out, s);
    }
    for (byte[] col : cols) {
      byte[] z = col.length == 0 ? new byte[0] : Zstd.compress(col, 3);
      boolean useZ = col.length > 0 && z.length < col.length;
      out.write(useZ ? 1 : 0);
      LcpArchiveFormat.writeVarInt(out, col.length);
      if (useZ) {
        LcpArchiveFormat.writeVarInt(out, z.length);
        out.write(z, 0, z.length);
      } else {
        out.write(col, 0, col.length);
      }
    }
    Files.write(file, out.toByteArray());
    return new GranuleMeta(file, minX, maxX, minY, maxY, minZ, maxZ, minT, maxT, bloom);
  }

  private static List<AuditEvent> readTunedLcZstdGranule(Path file) throws IOException {
    ByteBuffer buf = ByteBuffer.wrap(Files.readAllBytes(file)).order(ByteOrder.LITTLE_ENDIAN);
    int m = LcpArchiveFormat.readVarInt(buf);
    int adLen = LcpArchiveFormat.readVarInt(buf);
    int[] actorDict = new int[adLen];
    for (int i = 0; i < adLen; i++) actorDict[i] = LcpArchiveFormat.readZigZagVarInt(buf);
    int sdLen = LcpArchiveFormat.readVarInt(buf);
    int[] stateDict = new int[sdLen];
    for (int i = 0; i < sdLen; i++) stateDict[i] = LcpArchiveFormat.readZigZagVarInt(buf);

    ByteBuffer[] cols = new ByteBuffer[11];
    for (int c = 0; c < 11; c++) {
      int mode = buf.get() & 0xFF;
      int rawLen = LcpArchiveFormat.readVarInt(buf);
      byte[] raw;
      if (mode == 1) {
        int compLen = LcpArchiveFormat.readVarInt(buf);
        byte[] comp = new byte[compLen];
        buf.get(comp);
        raw = Zstd.decompress(comp, rawLen);
      } else {
        raw = new byte[rawLen];
        buf.get(raw);
      }
      cols[c] = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
    }

    List<AuditEvent> out = new ArrayList<>(m);
    long t = 0L;
    int x = 0;
    int y = 0;
    int z = 0;
    long cause = 0L;
    for (int i = 0; i < m; i++) {
      t += LcpArchiveFormat.readZigZagVarLong(cols[0]);
      x += LcpArchiveFormat.readZigZagVarInt(cols[1]);
      y += LcpArchiveFormat.readZigZagVarInt(cols[2]);
      z += LcpArchiveFormat.readZigZagVarInt(cols[3]);
      int actor = actorDict[LcpArchiveFormat.readVarInt(cols[4])];
      int action = cols[5].get() & 0xFF;
      int oldS = stateDict[LcpArchiveFormat.readVarInt(cols[6])];
      int newS = stateDict[LcpArchiveFormat.readVarInt(cols[7])];
      int amt = LcpArchiveFormat.readZigZagVarInt(cols[8]);
      cause += LcpArchiveFormat.readZigZagVarLong(cols[9]);
      int mlen = LcpArchiveFormat.readVarInt(cols[10]);
      byte[] mb = new byte[mlen];
      cols[10].get(mb);
      out.add(new AuditEvent(t, WORLD_ID, x, y, z, actor, action, oldS, newS, amt, mb, cause));
    }
    return out;
  }

  private static GranuleMeta writePerColumnSegment(
      Path file, List<AuditEvent> events, boolean useZstd) throws IOException {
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

    int minX = Integer.MAX_VALUE;
    int maxX = Integer.MIN_VALUE;
    int minY = Integer.MAX_VALUE;
    int maxY = Integer.MIN_VALUE;
    int minZ = Integer.MAX_VALUE;
    int maxZ = Integer.MIN_VALUE;
    long minT = Long.MAX_VALUE;
    long maxT = Long.MIN_VALUE;
    long bloom = 0L;

    for (AuditEvent e : events) {
      if (e.x() < minX) minX = e.x();
      if (e.x() > maxX) maxX = e.x();
      if (e.y() < minY) minY = e.y();
      if (e.y() > maxY) maxY = e.y();
      if (e.z() < minZ) minZ = e.z();
      if (e.z() > maxZ) maxZ = e.z();
      if (e.tick() < minT) minT = e.tick();
      if (e.tick() > maxT) maxT = e.tick();
      bloom |= LcauArchiveFormat.bloomBit64(e.actorId());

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

    ByteArrayOutputStream out = new ByteArrayOutputStream(1024);
    LcpArchiveFormat.writeVarInt(out, n);
    for (byte[] col : cols) {
      LcpArchiveFormat.writeVarInt(out, col.length);
      if (col.length > 0) {
        byte[] comp = useZstd ? Zstd.compress(col, 3) : LZ4_FAST.compress(col);
        LcpArchiveFormat.writeVarInt(out, comp.length);
        out.write(comp, 0, comp.length);
      }
    }
    Files.write(file, out.toByteArray());
    return new GranuleMeta(file, minX, maxX, minY, maxY, minZ, maxZ, minT, maxT, bloom);
  }

  private static List<AuditEvent> readPerColumnSegment(Path file, boolean useZstd)
      throws IOException {
    ByteBuffer buf = ByteBuffer.wrap(Files.readAllBytes(file)).order(ByteOrder.LITTLE_ENDIAN);
    int n = LcpArchiveFormat.readVarInt(buf);
    ByteBuffer[] cols = new ByteBuffer[11];
    for (int c = 0; c < 11; c++) {
      int rawLen = LcpArchiveFormat.readVarInt(buf);
      if (rawLen == 0) {
        cols[c] = ByteBuffer.allocate(0).order(ByteOrder.LITTLE_ENDIAN);
      } else {
        int compLen = LcpArchiveFormat.readVarInt(buf);
        byte[] comp = new byte[compLen];
        buf.get(comp);
        byte[] raw = useZstd ? Zstd.decompress(comp, rawLen) : LZ4_DECOMP.decompress(comp, rawLen);
        cols[c] = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
      }
    }
    List<AuditEvent> out = new ArrayList<>(n);
    for (int i = 0; i < n; i++) {
      long tick = cols[0].getLong();
      int x = cols[1].getInt();
      int y = cols[2].getShort();
      int z = cols[3].getInt();
      int actor = cols[4].getInt();
      int action = cols[5].get() & 0xFF;
      int oldS = cols[6].getInt();
      int newS = cols[7].getInt();
      int amt = cols[8].getInt();
      long cause = cols[9].getLong();
      int mlen = LcpArchiveFormat.readVarInt(cols[10]);
      byte[] mb = new byte[mlen];
      cols[10].get(mb);
      out.add(new AuditEvent(tick, WORLD_ID, x, y, z, actor, action, oldS, newS, amt, mb, cause));
    }
    return out;
  }

  // =========================================================================
  // Multi-Epoch SMP Scenario & Targeted Regime Workload Generators
  // =========================================================================

  private record RegionEpochBatch(
      int epoch, int rx, int rz, List<AuditEvent> events, long pitrStartEpoch, long pitrEndEpoch) {}

  private record PointQuery(int x, int y, int z, String expectedSha) {}

  private record RadiusQuery(int cx, int cy, int cz, int r, long minTick, long maxTick, String expectedSha) {}

  private record ActorQuery(int actorId, long minTick, long maxTick, String expectedSha) {}

  private record SmpScenario(
      List<RegionEpochBatch> batches,
      List<AuditEvent> allEventsCanonical,
      List<int[][][]> pitrVoxelBoundarySnapshots,
      List<PointQuery> pointQueries,
      List<RadiusQuery> radiusQueries,
      List<ActorQuery> actorQueries) {}

  private static SmpScenario buildMultiEpochSmpScenario(
      RealTerrainFixture terrain, int numEpochs, int regionsX, int regionsZ, int targetEvents) {
    Random rng = new Random(0x55_2026L);
    int numRegions = regionsX * regionsZ;
    int eventsPerEpoch = targetEvents / numEpochs;
    int[][][] liveWorld = terrain.deepCopyInitial();

    List<int[][][]> boundarySnaps = new ArrayList<>(numEpochs + 1);
    boundarySnaps.add(deepCopy3D(liveWorld));

    String[] itemMetaTemplates = new String[24];
    for (int i = 0; i < itemMetaTemplates.length; i++) {
      itemMetaTemplates[i] =
          "{\"id\":\"minecraft:diamond_pickaxe\",\"nbt\":{\"RepairCost\":"
              + (i % 5)
              + ",\"Enchantments\":[{\"id\":\"minecraft:efficiency\",\"lvl\":"
              + (3 + (i % 3))
              + "}]}}";
    }

    List<RegionEpochBatch> batches = new ArrayList<>();
    List<AuditEvent> allCanonical = new ArrayList<>(targetEvents + 2048);
    long tick = 10_000L;
    long causeSeq = 1_000L;

    for (int ep = 0; ep < numEpochs; ep++) {
      Map<Integer, List<AuditEvent>> byRegion = new TreeMap<>();
      for (int r = 0; r < numRegions; r++) {
        byRegion.put(r, new ArrayList<>());
      }

      int produced = 0;
      while (produced < eventsPerEpoch) {
        int r = rng.nextInt(numRegions);
        int rx = r % regionsX;
        int rz = r / regionsX;
        int localChunk = rng.nextInt(16);
        int cx = (rx << 5) + (localChunk & 3);
        int cz = (rz << 5) + (localChunk >>> 2);
        int chunkBaseX = cx << 4;
        int chunkBaseZ = cz << 4;
        int slot = r * 16 + localChunk;
        List<AuditEvent> rList = byRegion.get(r);
        int actor = 1 + rng.nextInt(32);
        int roll = rng.nextInt(100);

        if (roll < 14) {
          // WorldEdit / builder cuboid (4x2x4 = 32 events)
          long cid = causeSeq++;
          int x0 = chunkBaseX + 2 + rng.nextInt(8);
          int y0 = 64 + rng.nextInt(12);
          int z0 = chunkBaseZ + 2 + rng.nextInt(8);
          int mat = 20 + rng.nextInt(6);
          for (int dy = 0; dy < 2; dy++) {
            for (int dz = 0; dz < 4; dz++) {
              for (int dx = 0; dx < 4; dx++) {
                int x = x0 + dx;
                int y = y0 + dy;
                int z = z0 + dz;
                int oldS = getVoxel(liveWorld, slot, x, y, z);
                setVoxel(liveWorld, slot, x, y, z, mat);
                rList.add(new AuditEvent(tick, WORLD_ID, x, y, z, actor, LcauArchiveFormat.ACTION_BLOCK_PLACE, oldS, mat, 0, new byte[0], cid));
                produced++;
              }
            }
          }
          tick += 2;
        } else if (roll < 26) {
          // Piston oscillation (20 cycles = 40 events)
          long cid = causeSeq++;
          int x = chunkBaseX + rng.nextInt(16);
          int y = 62 + rng.nextInt(8);
          int z = chunkBaseZ + rng.nextInt(16);
          int baseS = getVoxel(liveWorld, slot, x, y, z);
          int headS = 33;
          for (int k = 0; k < 20; k++) {
            boolean ext = (k & 1) == 0;
            int os = ext ? baseS : headS;
            int ns = ext ? headS : baseS;
            setVoxel(liveWorld, slot, x, y, z, ns);
            tick += 2;
            rList.add(new AuditEvent(tick, WORLD_ID, x, y, z, 0, LcauArchiveFormat.ACTION_BLOCK_CHANGE, os, ns, 0, new byte[0], cid));
            produced++;
          }
        } else if (roll < 38) {
          // Hopper burst at fixed container (24 events)
          long cid = causeSeq++;
          int x = chunkBaseX + rng.nextInt(16);
          int y = 60 + rng.nextInt(10);
          int z = chunkBaseZ + rng.nextInt(16);
          int item = 100 + rng.nextInt(8);
          for (int k = 0; k < 24; k++) {
            tick += (k % 3 == 0 ? 1 : 0);
            rList.add(new AuditEvent(tick, WORLD_ID, x, y, z, 0, LcauArchiveFormat.ACTION_CONTAINER_ADD, item, 0, 1, new byte[0], cid));
            produced++;
          }
        } else if (roll < 48) {
          // Water flow & recede mirror (16 events)
          long cid = causeSeq++;
          int x0 = chunkBaseX + 2;
          int y = 66 + rng.nextInt(6);
          int z = chunkBaseZ + 4 + rng.nextInt(8);
          int[] orig = new int[8];
          for (int k = 0; k < 8; k++) {
            orig[k] = getVoxel(liveWorld, slot, x0 + k, y, z);
            setVoxel(liveWorld, slot, x0 + k, y, z, 9);
            tick += 1;
            rList.add(new AuditEvent(tick, WORLD_ID, x0 + k, y, z, 0, LcauArchiveFormat.ACTION_BLOCK_CHANGE, orig[k], 9, 0, new byte[0], cid));
            produced++;
          }
          for (int k = 7; k >= 0; k--) {
            setVoxel(liveWorld, slot, x0 + k, y, z, orig[k]);
            tick += 1;
            rList.add(new AuditEvent(tick, WORLD_ID, x0 + k, y, z, 0, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 9, orig[k], 0, new byte[0], cid));
            produced++;
          }
        } else if (roll < 56) {
          // TNT crater (3x3x3 sphere-ish = ~19 events)
          long cid = causeSeq++;
          int x0 = chunkBaseX + 5 + rng.nextInt(5);
          int y0 = 56 + rng.nextInt(10);
          int z0 = chunkBaseZ + 5 + rng.nextInt(5);
          for (int dy = -1; dy <= 1; dy++) {
            for (int dz = -1; dz <= 1; dz++) {
              for (int dx = -1; dx <= 1; dx++) {
                if (dx * dx + dy * dy + dz * dz <= 2) {
                  int x = x0 + dx;
                  int y = y0 + dy;
                  int z = z0 + dz;
                  int oldS = getVoxel(liveWorld, slot, x, y, z);
                  setVoxel(liveWorld, slot, x, y, z, 0);
                  rList.add(new AuditEvent(tick, WORLD_ID, x, y, z, actor, LcauArchiveFormat.ACTION_BLOCK_BREAK, oldS, 0, 0, new byte[0], cid));
                  produced++;
                }
              }
            }
          }
          tick += 1;
        } else if (roll < 86) {
          // Mining tunnel / building stroke (6 events)
          int x0 = chunkBaseX + rng.nextInt(10);
          int y = 40 + rng.nextInt(32);
          int z = chunkBaseZ + rng.nextInt(16);
          boolean brk = rng.nextBoolean();
          int mat = brk ? 0 : (10 + rng.nextInt(8));
          for (int k = 0; k < 6; k++) {
            tick += 1 + rng.nextInt(3);
            int x = x0 + k;
            int oldS = getVoxel(liveWorld, slot, x, y, z);
            setVoxel(liveWorld, slot, x, y, z, mat);
            rList.add(new AuditEvent(tick, WORLD_ID, x, y, z, actor, brk ? LcauArchiveFormat.ACTION_BLOCK_BREAK : LcauArchiveFormat.ACTION_BLOCK_PLACE, oldS, mat, 0, new byte[0], 0L));
            produced++;
          }
        } else if (roll < 94) {
          // Player container transaction with item NBT metadata
          tick += 1 + rng.nextInt(4);
          int x = chunkBaseX + rng.nextInt(16);
          int y = 64;
          int z = chunkBaseZ + rng.nextInt(16);
          byte[] meta = itemMetaTemplates[rng.nextInt(itemMetaTemplates.length)].getBytes(StandardCharsets.UTF_8);
          rList.add(new AuditEvent(tick, WORLD_ID, x, y, z, actor, rng.nextBoolean() ? LcauArchiveFormat.ACTION_CONTAINER_ADD : LcauArchiveFormat.ACTION_CONTAINER_REMOVE, 100 + rng.nextInt(16), 0, 1 + rng.nextInt(64), meta, 0L));
          produced++;
        } else {
          // Signs / Chat / Commands
          tick += 2 + rng.nextInt(5);
          int x = chunkBaseX + rng.nextInt(16);
          int y = 65;
          int z = chunkBaseZ + rng.nextInt(16);
          int kind = rng.nextInt(3);
          int act = kind == 0 ? LcauArchiveFormat.ACTION_SIGN_EDIT : (kind == 1 ? LcauArchiveFormat.ACTION_CHAT : LcauArchiveFormat.ACTION_COMMAND);
          String txt = kind == 0
              ? ("Shop #" + (rng.nextInt(80)) + " - Diamonds 2:1")
              : (kind == 1 ? ("gg trading iron at spawn #" + rng.nextInt(200)) : ("/home base_" + (actor % 8)));
          rList.add(new AuditEvent(tick, WORLD_ID, x, y, z, actor, act, 0, 0, 0, txt.getBytes(StandardCharsets.UTF_8), 0L));
          produced++;
        }
      }

      boundarySnaps.add(deepCopy3D(liveWorld));
      for (int r = 0; r < numRegions; r++) {
        int rx = r % regionsX;
        int rz = r / regionsX;
        List<AuditEvent> grouped = sortByChunkPreservingIntraChunkOrder(byRegion.get(r));
        if (!grouped.isEmpty()) {
          batches.add(new RegionEpochBatch(ep + 1, rx, rz, grouped, ep + 1L, ep + 2L));
          allCanonical.addAll(grouped);
        }
      }
    }

    // Build deterministic point (/co i), radius (/co l r:32), and actor (/co l u:actor) queries with ground-truth SHA-256.
    List<PointQuery> pointQueries = new ArrayList<>();
    for (int i = 0; i < 40; i++) {
      AuditEvent sample = allCanonical.get((i * 1373 + 97) % allCanonical.size());
      int qx = sample.x();
      int qy = sample.y();
      int qz = sample.z();
      List<AuditEvent> expected = new ArrayList<>();
      for (AuditEvent e : allCanonical) {
        if (e.x() == qx && e.y() == qy && e.z() == qz) expected.add(e);
      }
      pointQueries.add(new PointQuery(qx, qy, qz, LcauArchiveFormat.canonicalSha256(expected)));
    }
    // Also add 10 untouched coordinates to measure negative lookup / sidecar / Merkle skip performance.
    for (int i = 0; i < 10; i++) {
      int qx = (i % 4) * 16 + 1;
      int qy = 120;
      int qz = ((i / 4) % 4) * 16 + 1;
      List<AuditEvent> expected = new ArrayList<>();
      for (AuditEvent e : allCanonical) {
        if (e.x() == qx && e.y() == qy && e.z() == qz) expected.add(e);
      }
      pointQueries.add(new PointQuery(qx, qy, qz, LcauArchiveFormat.canonicalSha256(expected)));
    }

    long minT = allCanonical.get(0).tick();
    long maxT = allCanonical.get(allCanonical.size() - 1).tick();
    long span = Math.max(1L, maxT - minT);

    List<RadiusQuery> radiusQueries = new ArrayList<>();
    for (int i = 0; i < 16; i++) {
      int r = i % numRegions;
      int rx = r % regionsX;
      int rz = r / regionsX;
      int cx = (rx << 9) + 32;
      int cy = 64;
      int cz = (rz << 9) + 32;
      int rad = 32;
      long qt0 = minT + (span * (i % 4)) / 5;
      long qt1 = qt0 + span / 3;
      List<AuditEvent> expected = new ArrayList<>();
      for (AuditEvent e : allCanonical) {
        if (e.x() >= cx - rad && e.x() <= cx + rad && e.y() >= cy - rad && e.y() <= cy + rad
            && e.z() >= cz - rad && e.z() <= cz + rad && e.tick() >= qt0 && e.tick() <= qt1) {
          expected.add(e);
        }
      }
      radiusQueries.add(new RadiusQuery(cx, cy, cz, rad, qt0, qt1, LcauArchiveFormat.canonicalSha256(expected)));
    }

    List<ActorQuery> actorQueries = new ArrayList<>();
    for (int a = 1; a <= 12; a++) {
      long qt0 = minT + (span * (a % 3)) / 4;
      long qt1 = qt0 + span / 2;
      int actor = a;
      List<AuditEvent> expected = new ArrayList<>();
      for (AuditEvent e : allCanonical) {
        if (e.actorId() == actor && e.tick() >= qt0 && e.tick() <= qt1) {
          expected.add(e);
        }
      }
      actorQueries.add(new ActorQuery(actor, qt0, qt1, LcauArchiveFormat.canonicalSha256(expected)));
    }

    return new SmpScenario(batches, allCanonical, boundarySnaps, pointQueries, radiusQueries, actorQueries);
  }

  private static void runPitrWarmup(Path dir, int[][][][] epochSnapshots) throws IOException {
    try (LcpArchiveEngine eng = LcpArchiveEngine.openWritable(dir, PitrConfig.defaults())) {
      for (int ep = 0; ep < 3; ep++) {
        LcpArchiveEngine.EpochBuilder eb = eng.beginEpoch((ep + 1L) * 1000L, EpochTier.HOT);
        for (int c = 0; c < 8; c++) {
          eb.putChunkVoxels(WORLD_ID, c & 3, c >>> 2, epochSnapshots[ep][c]);
        }
        eb.commit();
      }
      eng.checkoutChunkVoxels(WORLD_ID, 0, 0, 3L);
    }
    byte[] sample = packSectionsLe(epochSnapshots[0][0]);
    for (int i = 0; i < 4; i++) {
      Zstd.decompress(Zstd.compress(sample, 3), sample.length);
      unpackLz4WithLen(packLz4WithLen(sample));
    }
  }

  private static void runAuditWarmup(Path dir, SmpScenario scenario) throws IOException {
    List<AuditEvent> warm = scenario.batches.get(0).events;
    measureLcauSingleEpoch(dir.resolve("w-lcau"), warm);
    measureLcZstdSingleEpoch(dir.resolve("w-lcz"), warm);
    measurePerColSingleEpoch(dir.resolve("w-cz"), warm, true);
    measurePerColSingleEpoch(dir.resolve("w-cl"), warm, false);
  }

  // =========================================================================
  // Targeted Regime Generators (Suite 4)
  // =========================================================================

  private static List<AuditEvent> buildCuboidBoxFillWorkload(int count) {
    List<AuditEvent> out = new ArrayList<>(count);
    int placed = 0;
    for (int y = 64; y < 80 && placed < count; y++) {
      for (int z = 0; z < 16 && placed < count; z++) {
        for (int x = 0; x < 16 && placed < count; x++) {
          out.add(new AuditEvent(10_000L, WORLD_ID, x, y, z, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 42, 0, new byte[0], 7001L));
          placed++;
        }
      }
    }
    return out;
  }

  private static List<AuditEvent> buildPistonOscillationWorkload(int count) {
    List<AuditEvent> out = new ArrayList<>(count);
    long tick = 20_000L;
    for (int i = 0; i < count; i++) {
      boolean ext = (i & 1) == 0;
      out.add(new AuditEvent(tick, WORLD_ID, 7, 65, 9, 0, LcauArchiveFormat.ACTION_BLOCK_CHANGE, ext ? 0 : 33, ext ? 33 : 0, 0, new byte[0], 7002L));
      tick += 2;
    }
    return out;
  }

  private static List<AuditEvent> buildCausalStructuredWorkload(int repeats) {
    List<AuditEvent> out = new ArrayList<>();
    long tick = 30_000L;
    long cid = 8000L;
    for (int r = 0; r < repeats; r++) {
      for (int y = 64; y < 68; y++) {
        for (int z = 2; z < 10; z++) {
          for (int x = 2; x < 10; x++) {
            out.add(new AuditEvent(tick, WORLD_ID, x, y, z, 2, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 17, 0, new byte[0], cid));
          }
        }
      }
      cid++;
      tick += 20;
      for (int k = 0; k < 12; k++) {
        out.add(new AuditEvent(tick, WORLD_ID, 2 + k, 70, 5, 3, LcauArchiveFormat.ACTION_BLOCK_BREAK, 1, 0, 0, new byte[0], cid));
        tick += 2;
      }
      cid++;
      for (int k = 0; k < 8; k++) {
        out.add(new AuditEvent(tick, WORLD_ID, 1 + k, 71, 6, 0, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 0, 9, 0, new byte[0], cid));
        tick += 1;
      }
      for (int k = 7; k >= 0; k--) {
        out.add(new AuditEvent(tick, WORLD_ID, 1 + k, 71, 6, 0, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 9, 0, 0, new byte[0], cid));
        tick += 1;
      }
      cid++;
      for (int k = 0; k < 120; k++) {
        out.add(new AuditEvent(tick, WORLD_ID, 4, 63, 4, 0, LcauArchiveFormat.ACTION_CONTAINER_ADD, 265, 0, 1, new byte[0], cid));
        tick += (k % 3 == 0 ? 1 : 0);
      }
      cid++;
      for (int dy = 0; dy < 4; dy++) {
        for (int dz = 0; dz < 4; dz++) {
          for (int dx = 0; dx < 4; dx++) {
            if (((dx + dy + dz) & 1) == 0) {
              out.add(new AuditEvent(tick, WORLD_ID, 8 + dx, 60 + dy, 8 + dz, 5, LcauArchiveFormat.ACTION_BLOCK_BREAK, 1, 0, 0, new byte[0], cid));
            }
          }
        }
      }
      cid++;
      tick += 40;
    }
    return out;
  }

  private static List<AuditEvent> buildRealisticSurvivalWorkload(int count) {
    List<AuditEvent> out = new ArrayList<>(count);
    Random rng = new Random(99_001L);
    long tick = 50_000L;
    long causeSeq = 9000L;
    while (out.size() < count) {
      int cx = rng.nextInt(4);
      int cz = rng.nextInt(4);
      int actor = 1 + rng.nextInt(16);
      int roll = rng.nextInt(100);
      if (roll < 20) {
        long cid = causeSeq++;
        int x0 = (cx << 4) + 2;
        int z0 = (cz << 4) + 2;
        for (int dz = 0; dz < 4 && out.size() < count; dz++) {
          for (int dx = 0; dx < 8 && out.size() < count; dx++) {
            out.add(new AuditEvent(tick, WORLD_ID, x0 + dx, 64, z0 + dz, actor, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 5, 0, new byte[0], cid));
          }
        }
        tick += 5;
      } else if (roll < 38) {
        long cid = causeSeq++;
        int hx = (cx << 4) + rng.nextInt(16);
        int hz = (cz << 4) + rng.nextInt(16);
        for (int k = 0; k < 24 && out.size() < count; k++) {
          tick += (k % 2 == 0 ? 1 : 0);
          out.add(new AuditEvent(tick, WORLD_ID, hx, 62, hz, 0, LcauArchiveFormat.ACTION_CONTAINER_ADD, 100 + (k % 4), 0, 1, new byte[0], cid));
        }
      } else if (roll < 52) {
        long cid = causeSeq++;
        int px = (cx << 4) + rng.nextInt(16);
        int pz = (cz << 4) + rng.nextInt(16);
        for (int k = 0; k < 20 && out.size() < count; k++) {
          boolean ext = (k & 1) == 0;
          tick += 2;
          out.add(new AuditEvent(tick, WORLD_ID, px, 66, pz, 0, LcauArchiveFormat.ACTION_BLOCK_CHANGE, ext ? 0 : 33, ext ? 33 : 0, 0, new byte[0], cid));
        }
      } else {
        tick += 1 + rng.nextInt(5);
        out.add(new AuditEvent(tick, WORLD_ID, (cx << 4) + rng.nextInt(16), 50 + rng.nextInt(40), (cz << 4) + rng.nextInt(16), actor, rng.nextBoolean() ? LcauArchiveFormat.ACTION_BLOCK_BREAK : LcauArchiveFormat.ACTION_BLOCK_PLACE, rng.nextInt(8), rng.nextInt(8), 0, new byte[0], 0L));
      }
    }
    return out;
  }

  private static List<AuditEvent> buildAdversarialRandomWorkload(int count) {
    List<AuditEvent> out = new ArrayList<>(count);
    Random rng = new Random(0xBEEFCAFE_5678L);
    long tick = 10_000L;
    for (int i = 0; i < count; i++) {
      tick += 1 + rng.nextInt(120);
      out.add(new AuditEvent(tick, WORLD_ID, rng.nextInt(16), -64 + rng.nextInt(384), rng.nextInt(16), rng.nextInt(256), rng.nextInt(5), rng.nextInt(1024), rng.nextInt(1024), rng.nextInt(64), new byte[0], 0L));
    }
    return out;
  }

  private static List<AuditEvent> buildUniqueTextWorkload(int count) {
    List<AuditEvent> out = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      String msg = String.format(
          Locale.ROOT,
          "{\"sender\":\"player_%03d\",\"msg\":\"trading %d enchanted diamond pickaxes at spawn coords x=%d z=%d seq=%06d\"}",
          i % 32, 1 + (i % 64), (i * 17) % 500, (i * 31) % 500, i);
      out.add(new AuditEvent(5_000L + i * 10L, WORLD_ID, 4, 64, 4, 1 + (i % 32), LcauArchiveFormat.ACTION_CHAT, 0, 0, 0, msg.getBytes(StandardCharsets.UTF_8), 0L));
    }
    return out;
  }

  private static List<AuditEvent> buildUltraSparseWorkload(int chunks) {
    List<AuditEvent> out = new ArrayList<>(chunks);
    for (int c = 0; c < chunks; c++) {
      int cx = c & 15;
      int cz = c >>> 4;
      out.add(new AuditEvent(1_000L + c * 20L, WORLD_ID, (cx << 4) + 5, 64, (cz << 4) + 7, 1 + (c % 4), LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, new byte[0], 0L));
    }
    return out;
  }

  // =========================================================================
  // Helpers (Real Terrain Fixture, MCA/LCA Builders, Formatting & Stats)
  // =========================================================================

  private static final class RealTerrainFixture {
    final int[][][] initialChunks;

    RealTerrainFixture(int[][][] initialChunks) {
      this.initialChunks = initialChunks;
    }

    static RealTerrainFixture load(String resourcePath, int targetChunks, int sectionsPerChunk)
        throws IOException {
      byte[] mcaBytes = loadResource(resourcePath);
      Map<String, Integer> pal = new LinkedHashMap<>();
      pal.put("minecraft:air", 0);
      List<AnvilChunkView> realViews = new ArrayList<>();
      for (int cz = 0; cz < 32 && realViews.size() < targetChunks; cz++) {
        for (int cx = 0; cx < 32 && realViews.size() < targetChunks; cx++) {
          if (AnvilReader.INSTANCE.isChunkGenerated(mcaBytes, cx, cz)) {
            AnvilChunkView v = AnvilReader.INSTANCE.readChunkView(mcaBytes, cx, cz);
            if (v != null && !v.sections().isEmpty()) {
              realViews.add(v);
            }
          }
        }
      }
      assertTrue(!realViews.isEmpty(), "No chunks loaded from " + resourcePath);

      int[][][] out = new int[targetChunks][sectionsPerChunk][4096];
      for (int c = 0; c < targetChunks; c++) {
        AnvilChunkView view = realViews.get(c % realViews.size());
        for (int s = 0; s < sectionsPerChunk; s++) {
          int sy = s - 4;
          int[] sec = out[c][s];
          Arrays.fill(sec, 0);
          for (PaletteSection ps : view.sections()) {
            if (ps.sectionY() == sy) {
              for (int y = 0; y < 16; y++) {
                for (int z = 0; z < 16; z++) {
                  for (int x = 0; x < 16; x++) {
                    String id = ps.blockIdAt(x, y, z);
                    sec[(y << 8) | (z << 4) | x] =
                        id == null ? 0 : pal.computeIfAbsent(id, ignored -> pal.size());
                  }
                }
              }
              break;
            }
          }
        }
      }
      return new RealTerrainFixture(out);
    }

    int[][][] deepCopyInitial() {
      return deepCopy3D(initialChunks);
    }
  }

  private static int[][][] deepCopy3D(int[][][] src) {
    int[][][] copy = new int[src.length][][];
    for (int i = 0; i < src.length; i++) {
      copy[i] = new int[src[i].length][4096];
      for (int s = 0; s < src[i].length; s++) {
        System.arraycopy(src[i][s], 0, copy[i][s], 0, 4096);
      }
    }
    return copy;
  }

  private static int getVoxel(int[][][] world, int slot, int x, int y, int z) {
    int s = Math.floorDiv(y, 16) + 4;
    if (s < 0 || s >= world[slot].length) return 0;
    return world[slot][s][((Math.floorMod(y, 16)) << 8) | ((z & 15) << 4) | (x & 15)];
  }

  private static void setVoxel(int[][][] world, int slot, int x, int y, int z, int state) {
    int s = Math.floorDiv(y, 16) + 4;
    if (s < 0 || s >= world[slot].length) return;
    world[slot][s][((Math.floorMod(y, 16)) << 8) | ((z & 15) << 4) | (x & 15)] = state;
  }

  private static byte[] loadResource(String path) throws IOException {
    try (InputStream is = GoldLeafProductionCodecEndToEndBenchmarkTest.class.getResourceAsStream(path)) {
      assertNotNull(is, "Missing resource: " + path);
      return is.readAllBytes();
    }
  }

  private static byte[] buildMcaZlib(List<int[]> coords, List<byte[]> rawNbtList) throws IOException {
    byte[] locTable = new byte[4096];
    byte[] tsTable = new byte[4096];
    ByteArrayOutputStream payload = new ByteArrayOutputStream();
    int nextSector = 2;
    for (int i = 0; i < coords.size(); i++) {
      int cx = coords.get(i)[0];
      int cz = coords.get(i)[1];
      ByteArrayOutputStream zOut = new ByteArrayOutputStream();
      try (DeflaterOutputStream dos = new DeflaterOutputStream(zOut, new Deflater(Deflater.DEFAULT_COMPRESSION))) {
        dos.write(rawNbtList.get(i));
      }
      byte[] comp = zOut.toByteArray();
      int totalLen = 4 + 1 + comp.length;
      int sectors = (totalLen + 4095) / 4096;
      int idx = ((cz & 31) << 5) | (cx & 31);
      int off = idx * 4;
      locTable[off] = (byte) ((nextSector >>> 16) & 0xFF);
      locTable[off + 1] = (byte) ((nextSector >>> 8) & 0xFF);
      locTable[off + 2] = (byte) (nextSector & 0xFF);
      locTable[off + 3] = (byte) sectors;
      nextSector += sectors;

      int decl = 1 + comp.length;
      payload.write((decl >>> 24) & 0xFF);
      payload.write((decl >>> 16) & 0xFF);
      payload.write((decl >>> 8) & 0xFF);
      payload.write(decl & 0xFF);
      payload.write(2); // Zlib
      payload.write(comp);
      int pad = sectors * 4096 - totalLen;
      for (int p = 0; p < pad; p++) payload.write(0);
    }
    ByteArrayOutputStream mca = new ByteArrayOutputStream(8192 + payload.size());
    mca.write(locTable);
    mca.write(tsTable);
    payload.writeTo(mca);
    return mca.toByteArray();
  }

  private static byte[] buildLcaV3FromRoots(
      List<int[]> coords, List<LinkedHashMap<String, Object>> roots, int dataVersion) throws IOException {
    LcaRegionWriter.LcaLiveArchive arch =
        LcaRegionWriter.createEmptyLiveArchive(0, 0, -4, 24, dataVersion, 1024);
    for (int i = 0; i < coords.size(); i++) {
      arch.saveChunkCoW(coords.get(i)[0], coords.get(i)[1], roots.get(i));
    }
    return arch.toByteArray();
  }

  private static int decodeAllChunkViewsFromDisk(
      Path file, RegionFileReader reader, List<int[]> coords) throws IOException {
    byte[] bytes = Files.readAllBytes(file);
    int ok = 0;
    for (int[] c : coords) {
      AnvilChunkView v;
      if (reader instanceof LcaRegionReader) {
        v = LcaRegionReader.readChunkView(bytes, c[0], c[1]);
      } else if (reader instanceof AnvilReader anvil) {
        v = anvil.readChunkView(bytes, c[0], c[1]);
      } else {
        AnvilReader.ChunkEntry entry = reader.readChunk(bytes, c[0], c[1]);
        v = entry != null ? AnvilReader.toView(entry.root) : null;
      }
      if (v != null) ok++;
    }
    return ok;
  }

  private static byte[] packSectionsLe(int[][] sections) {
    ByteBuffer bb = ByteBuffer.allocate(sections.length * 4096 * 4).order(ByteOrder.LITTLE_ENDIAN);
    for (int[] sec : sections) {
      for (int v : sec) bb.putInt(v);
    }
    return bb.array();
  }

  private static int[][] unpackSectionsLe(byte[] bytes, int sectionCount) {
    ByteBuffer bb = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    int[][] out = new int[sectionCount][4096];
    for (int s = 0; s < sectionCount; s++) {
      for (int i = 0; i < 4096; i++) out[s][i] = bb.getInt();
    }
    return out;
  }

  private static byte[] xorBytes(byte[] a, byte[] b) {
    byte[] out = new byte[a.length];
    for (int i = 0; i < a.length; i++) out[i] = (byte) (a[i] ^ b[i]);
    return out;
  }

  private static byte[] packLz4WithLen(byte[] raw) {
    byte[] comp = LZ4_FAST.compress(raw);
    byte[] out = new byte[4 + comp.length];
    ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).putInt(raw.length);
    System.arraycopy(comp, 0, out, 4, comp.length);
    return out;
  }

  private static byte[] unpackLz4WithLen(byte[] framed) {
    int rawLen = ByteBuffer.wrap(framed, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    return LZ4_DECOMP.decompress(framed, 4, rawLen);
  }

  private static byte[] serializeRawMap(Map<String, byte[]> map) {
    ByteArrayOutputStream out = new ByteArrayOutputStream(512);
    LcpArchiveFormat.writeVarInt(out, map.size());
    for (Map.Entry<String, byte[]> e : map.entrySet()) {
      byte[] k = e.getKey().getBytes(StandardCharsets.UTF_8);
      LcpArchiveFormat.writeVarInt(out, k.length);
      out.write(k, 0, k.length);
      LcpArchiveFormat.writeVarInt(out, e.getValue().length);
      out.write(e.getValue(), 0, e.getValue().length);
    }
    return out.toByteArray();
  }

  private static Map<String, byte[]> deserializeRawMap(byte[] bytes) throws IOException {
    ByteBuffer buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    int n = LcpArchiveFormat.readVarInt(buf);
    Map<String, byte[]> out = new TreeMap<>();
    for (int i = 0; i < n; i++) {
      int kl = LcpArchiveFormat.readVarInt(buf);
      byte[] kb = new byte[kl];
      buf.get(kb);
      int vl = LcpArchiveFormat.readVarInt(buf);
      byte[] vb = new byte[vl];
      buf.get(vb);
      out.put(new String(kb, StandardCharsets.UTF_8), vb);
    }
    return out;
  }

  private static void assertMapEquals(Map<String, byte[]> expected, Map<String, byte[]> actual) {
    assertNotNull(actual);
    assertEquals(expected.size(), actual.size());
    for (Map.Entry<String, byte[]> e : expected.entrySet()) {
      assertArrayEquals(e.getValue(), actual.get(e.getKey()), "Mismatch for key " + e.getKey());
    }
  }

  private static List<AuditEvent> sortByChunkPreservingIntraChunkOrder(List<AuditEvent> events) {
    Map<Integer, List<AuditEvent>> byChunk = new TreeMap<>();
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

  private static long computeCanonicalRawBytes(List<AuditEvent> events) {
    // Fixed canonical binary record: 45 B (tick 8 + x 4 + y 4 + z 4 + actor 4 + action 1 + old 4 + new 4 + amt 4 + cause 8) + 4 B metaLen + meta
    long sum = 4L;
    for (AuditEvent e : events) {
      sum += 49L + e.metaBytes().length;
    }
    return sum;
  }

  private static long dirSizeBytes(Path dir) throws IOException {
    if (!Files.exists(dir)) return 0L;
    try (Stream<Path> s = Files.walk(dir)) {
      return s.filter(Files::isRegularFile)
          .mapToLong(
              p -> {
                try {
                  return Files.size(p);
                } catch (IOException ex) {
                  return 0L;
                }
              })
          .sum();
    }
  }

  private static double meanUs(long[] ns) {
    long sum = 0L;
    for (long v : ns) sum += v;
    return (sum / (double) ns.length) / 1000.0;
  }

  private static double pctUs(long[] ns, int pct) {
    long[] copy = Arrays.copyOf(ns, ns.length);
    Arrays.sort(copy);
    int idx = Math.min(copy.length - 1, Math.max(0, (int) Math.ceil((pct / 100.0) * copy.length) - 1));
    return copy[idx] / 1000.0;
  }

  private static String fmtBytes(long b) {
    if (b >= 1024L * 1024L) {
      return String.format(Locale.ROOT, "%.2f MiB", b / (1024.0 * 1024.0));
    }
    if (b >= 1024L) {
      return String.format(Locale.ROOT, "%.1f KiB", b / 1024.0);
    }
    return b + " B";
  }

  private static void printPitrRow(
      String name,
      long bytes,
      double cr,
      double crDiff,
      double writeMs,
      double chunkReadUs,
      double boxDiffUs,
      double voxelHistUs) {
    System.out.printf(
        Locale.ROOT,
        "%-24s | %11s | %8.2fx | %10.2fx | %8.2f ms | %11s | %11s | %11s%n",
        name,
        fmtBytes(bytes),
        cr,
        crDiff,
        writeMs,
        Double.isNaN(chunkReadUs) ? "n/a" : String.format(Locale.ROOT, "%.1f us", chunkReadUs),
        Double.isNaN(boxDiffUs) ? "n/a" : String.format(Locale.ROOT, "%.1f us", boxDiffUs),
        Double.isNaN(voxelHistUs) ? "n/a" : String.format(Locale.ROOT, "%.1f us", voxelHistUs));
  }

  private static void printTimingDiffRow(String label, AuditBenchResult prod, AuditBenchResult comp) {
    System.out.printf(
        Locale.ROOT,
        "%-30s | %9.2fx | %9.2fx | %9.2fx | %9.2fx | %9.2fx%n",
        label,
        comp.writeMs / Math.max(0.001, prod.writeMs),
        comp.fullDecodeMs / Math.max(0.001, prod.fullDecodeMs),
        comp.pointP50Us / Math.max(0.001, prod.pointP50Us),
        comp.radiusP50Us / Math.max(0.001, prod.radiusP50Us),
        comp.actorP50Us / Math.max(0.001, prod.actorP50Us));
  }
}
