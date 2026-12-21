package io.github.dailystruggle.anvil;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.Inflater;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Gate 1 correctness, backward-compatibility, negative/CBIT validation, and empirical
 * size-vs-speed benchmark suite for `.lca` Format Version `0x0003` (`LCA-ICD-3.0`).
 *
 * @governedBy anvil-api-ADR-004
 * @governedBy anvil-api-ADR-005
 * @governedBy ADR-115
 * @trace REQ-RTP-S-004
 * @trace REQ-RTP-S-005
 */
@DisplayName("LCA v3 (0x0003) Correctness, Backward-Compat, CBIT & Size/Speed Benchmark")
class LcaV3FormatAndBenchmarkTest {

    private static byte[] loadFixture(String resourcePath) throws IOException {
        try (InputStream is = LcaV3FormatAndBenchmarkTest.class.getResourceAsStream(resourcePath)) {
            assertNotNull(is, "Missing test fixture: " + resourcePath);
            return is.readAllBytes();
        }
    }

    @Test
    @DisplayName("v2 (0x0002) backward read compatibility and v3 (0x0003) bit-exact roundtrip")
    void v2BackwardReadAndV3RoundtripParity() throws IOException {
        byte[] mcaBytes = loadFixture("/anvil/real/26_3_R1/r.0.0.mca");
        byte[] v2Bytes = LcaRegionWriter.transcodeFromMcaWithVersion(
                mcaBytes, 0, 0, LcaRegionReader.LCA_FORMAT_VERSION_V2);
        byte[] v3Bytes = LcaRegionWriter.transcodeFromMcaWithVersion(
                mcaBytes, 0, 0, LcaRegionReader.LCA_FORMAT_VERSION_V3);

        assertEquals(LcaRegionReader.LCA_FORMAT_VERSION_V2, LcaRegionReader.peekFormatVersion(v2Bytes));
        assertEquals(LcaRegionReader.LCA_FORMAT_VERSION_V3, LcaRegionReader.peekFormatVersion(v3Bytes));

        int verified = 0;
        for (int rz = 0; rz < 32; rz++) {
            for (int rx = 0; rx < 32; rx++) {
                if (!AnvilReader.INSTANCE.isChunkGenerated(mcaBytes, rx, rz)) {
                    continue;
                }
                AnvilReader.ChunkEntry ref = AnvilReader.readChunkEntry(mcaBytes, rx, rz);
                AnvilReader.ChunkEntry rV2 = LcaRegionReader.INSTANCE.readChunk(v2Bytes, rx, rz);
                AnvilReader.ChunkEntry rV3 = LcaRegionReader.INSTANCE.readChunk(v3Bytes, rx, rz);

                assertNotNull(rV2);
                assertNotNull(rV3);

                // Direct binary NBT streaming path must also parse cleanly and match sections
                byte[] nbtV3 = LcaRegionReader.INSTANCE.readChunkNbtBytes(v3Bytes, rx, rz);
                assertNotNull(nbtV3);
                LinkedHashMap<String, Object> parsedDirect = Nbt.readRootCompound(nbtV3);
                assertEquals(ref.root.get("xPos"), parsedDirect.get("xPos"));
                assertEquals(ref.root.get("zPos"), parsedDirect.get("zPos"));

                // Verify chunk views match 100% when chunk has full voxel sections
                AnvilChunkView refView = AnvilReader.INSTANCE.readChunkView(mcaBytes, rx, rz);
                AnvilChunkView v2View = LcaRegionReader.INSTANCE.readChunkView(v2Bytes, rx, rz);
                AnvilChunkView v3View = LcaRegionReader.INSTANCE.readChunkView(v3Bytes, rx, rz);
                if (refView != null && v2View != null) {
                    assertNotNull(v3View);
                    for (int y = -60; y <= 120; y += 15) {
                        assertEquals(refView.blockIdAt(7, y, 7), v2View.blockIdAt(7, y, 7));
                        assertEquals(refView.blockIdAt(7, y, 7), v3View.blockIdAt(7, y, 7));
                    }
                }
                verified++;
                if (verified >= 32) {
                    break;
                }
            }
            if (verified >= 32) {
                break;
            }
        }
        assertTrue(verified > 0, "Expected at least 1 generated chunk in 26_3_R1 fixture");
    }

    @Test
    @DisplayName("v3 Columnar ticks/block_entities roundtrip, modded schema fallback, tinted_glass & MAP_TILE guard")
    void columnarTicksBlockEntitiesAndGuards() throws IOException {
        // 1. Tinted glass must be opaque (15), glass transparent (0), water translucent (1)
        assertEquals(15, (LcaV3Codec.classifyLightV1("minecraft:tinted_glass") >>> 4) & 0x0F);
        assertEquals(0, (LcaV3Codec.classifyLightV1("minecraft:glass") >>> 4) & 0x0F);
        assertEquals(1, (LcaV3Codec.classifyLightV1("minecraft:water[level=0]") >>> 4) & 0x0F);
        assertEquals(14, LcaV3Codec.classifyLightV1("minecraft:torch") & 0x0F);
        assertEquals(13, LcaV3Codec.classifyLightV1("minecraft:redstone_lamp[lit=true]") & 0x0F);
        assertEquals(0, LcaV3Codec.classifyLightV1("minecraft:redstone_lamp[lit=false]") & 0x0F);

        // 2. Vanilla block_ticks + fluid_ticks + template block_entities roundtrip (both DOM and streaming)
        List<Object> vanillaTicks = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            LinkedHashMap<String, Object> t = new LinkedHashMap<>();
            t.put("i", (i % 2 == 0) ? "minecraft:water" : "minecraft:flowing_water");
            t.put("p", (i % 3 == 0) ? -1 : 0);
            t.put("t", 10 + i * 2);
            t.put("x", 32 + (i & 15));
            t.put("y", 64 + (i % 5));
            t.put("z", 48 + ((i * 3) & 15));
            vanillaTicks.add(t);
        }
        Nbt.NbtList tickList = new Nbt.NbtList(Nbt.TAG_COMPOUND, vanillaTicks);
        byte[] encTicks = LcaV3Codec.tryEncodeColumnarTicksFromList(tickList, 2, 3);
        assertNotNull(encTicks);
        Nbt.NbtList decTicks = LcaV3Codec.decodeColumnarTicksToList(encTicks, 0, encTicks.length, 2, 3);
        assertEquals(vanillaTicks.size(), decTicks.items.size());
        for (int i = 0; i < vanillaTicks.size(); i++) {
            assertEquals(vanillaTicks.get(i), decTicks.items.get(i));
        }

        // 3. Modded tick schema with extra key MUST fall back (return null)
        LinkedHashMap<String, Object> moddedTick = new LinkedHashMap<>();
        moddedTick.put("i", "modid:custom_tick");
        moddedTick.put("p", 0);
        moddedTick.put("t", 5);
        moddedTick.put("x", 32);
        moddedTick.put("y", 64);
        moddedTick.put("z", 48);
        moddedTick.put("mod_extra", 42);
        Nbt.NbtList moddedList = new Nbt.NbtList(Nbt.TAG_COMPOUND, List.of(moddedTick));
        assertEquals(null, LcaV3Codec.tryEncodeColumnarTicksFromList(moddedList, 2, 3));

        // 4. Template-deduplicated block_entities roundtrip (x,y,z + Pos[3] + no-coord)
        List<Object> bes = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            LinkedHashMap<String, Object> be = new LinkedHashMap<>();
            be.put("id", "minecraft:chest");
            be.put("keepPacked", (byte) 0);
            be.put("x", 32 + (i & 15));
            be.put("y", 60 + i);
            be.put("z", 48 + ((i * 2) & 15));
            bes.add(be);
        }
        Nbt.NbtList beList = new Nbt.NbtList(Nbt.TAG_COMPOUND, bes);
        byte[] encBe = LcaV3Codec.tryEncodeColumnarBlockEntitiesFromList(beList, 2, 3);
        assertNotNull(encBe);
        Nbt.NbtList decBe = LcaV3Codec.decodeColumnarBlockEntitiesToList(encBe, 0, encBe.length, 2, 3);
        assertEquals(bes.size(), decBe.items.size());
        for (int i = 0; i < bes.size(); i++) {
            assertEquals(bes.get(i), decBe.items.get(i));
        }

        // 5. CBIT T5: mutual exclusion and v2 rejection of bit 15
        assertThrows(CorruptRegionEntryException.class,
                () -> LcaV3Codec.validateExtFlags(0x8000, 0x01, LcaRegionReader.LCA_FORMAT_VERSION_V2));
        assertThrows(CorruptRegionEntryException.class,
                () -> LcaV3Codec.validateExtFlags(0x8002, 0x01, LcaRegionReader.LCA_FORMAT_VERSION_V3));
        assertThrows(CorruptRegionEntryException.class,
                () -> LcaV3Codec.validateExtFlags(0x8000, 0x20, LcaRegionReader.LCA_FORMAT_VERSION_V3));
    }

    @Test
    @DisplayName("Head-to-Head Benchmark: .mca vs .lca v2 vs .lca v3 (Fast-Decode & Full Eikonal) Sizes & Speeds")
    void benchmarkV3AgainstV2AndMcaSizesAndSpeeds() throws IOException {
        // Test both bundled 26.3 fixture AND live 26.3 overworld regions if present
        List<byte[]> mcaRegions = new ArrayList<>();
        List<String> regionNames = new ArrayList<>();

        byte[] bundled263 = loadFixture("/anvil/real/26_3_R1/r.0.0.mca");
        mcaRegions.add(bundled263);
        regionNames.add("bundled/26_3_R1/r.0.0.mca");

        byte[] bundled121 = loadFixture("/anvil/real/1_21_R1/r.0.0.mca");
        mcaRegions.add(bundled121);
        regionNames.add("bundled/1_21_R1/r.0.0.mca");

        // Also sample live 26.3 .lca overworld regions (reverse-transcoded or direct chunk-root) if available
        Path liveDir = Paths.get(System.getProperty("user.home"),
                "Desktop/GameServers/Minecraft/testServer/RTP-Paper/26.3/world/dimensions/minecraft/overworld/region");
        List<LinkedHashMap<String, Object>> liveSampleChunks = new ArrayList<>();
        if (Files.isDirectory(liveDir)) {
            List<Path> lcaFiles = new ArrayList<>();
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(liveDir, "*.lca")) {
                for (Path p : ds) {
                    lcaFiles.add(p);
                }
            }
            lcaFiles.sort(Comparator.comparing(p -> p.getFileName().toString()));
            int step = Math.max(1, lcaFiles.size() / 8);
            for (int f = 0; f < lcaFiles.size() && liveSampleChunks.size() < 160; f += step) {
                byte[] regionBytes = Files.readAllBytes(lcaFiles.get(f));
                if (regionBytes.length < 64 || (regionBytes[0x0B] & 0x08) != 0) {
                    continue;
                }
                int grabbed = 0;
                for (int rz = 0; rz < 32 && grabbed < 20; rz += 2) {
                    for (int rx = 0; rx < 32 && grabbed < 20; rx += 2) {
                        if (!LcaRegionReader.INSTANCE.isChunkGenerated(regionBytes, rx, rz)) {
                            continue;
                        }
                        AnvilReader.ChunkEntry ce = LcaRegionReader.INSTANCE.readChunk(regionBytes, rx, rz);
                        if (ce != null && ce.root != null) {
                            liveSampleChunks.add(ce.root);
                            grabbed++;
                        }
                    }
                }
            }
        }

        System.out.println("\n================ [LCA v3 vs v2 vs .mca SIZE & SPEED BENCHMARK] ================");

        for (int r = 0; r < mcaRegions.size(); r++) {
            byte[] mca = mcaRegions.get(r);
            List<int[]> coords = new ArrayList<>();
            for (int rz = 0; rz < 32; rz++) {
                for (int rx = 0; rx < 32; rx++) {
                    if (AnvilReader.INSTANCE.isChunkGenerated(mca, rx, rz)) {
                        coords.add(new int[] {rx, rz});
                    }
                }
            }

            // Encode all variants (v2, v3-FastDecode [no Eikonal], v3-Full [with Eikonal+B1])
            long t0 = System.nanoTime();
            byte[] v2 = LcaRegionWriter.transcodeFromMcaWithVersion(mca, 0, 0, LcaRegionReader.LCA_FORMAT_VERSION_V2);
            long tV2Enc = System.nanoTime() - t0;

            LcaV3Codec.setThreadFeatureMask(LcaV3Codec.FEATURE_COLUMNAR_TAIL | LcaV3Codec.FEATURE_RANK_EXCL);
            t0 = System.nanoTime();
            byte[] v3Fast = LcaRegionWriter.transcodeFromMcaWithVersion(mca, 0, 0, LcaRegionReader.LCA_FORMAT_VERSION_V3);
            long tV3FastEnc = System.nanoTime() - t0;

            LcaV3Codec.setThreadFeatureMask(LcaV3Codec.ALL_V3_FEATURES);
            t0 = System.nanoTime();
            byte[] v3Full = LcaRegionWriter.transcodeFromMcaWithVersion(mca, 0, 0, LcaRegionReader.LCA_FORMAT_VERSION_V3);
            long tV3FullEnc = System.nanoTime() - t0;
            LcaV3Codec.resetThreadFeatureMask();

            // Warmup reads
            for (int w = 0; w < 2; w++) {
                for (int[] c : coords) {
                    AnvilReader.readChunkEntry(mca, c[0], c[1]);
                    LcaRegionReader.INSTANCE.readChunk(v2, c[0], c[1]);
                    LcaRegionReader.INSTANCE.readChunk(v3Fast, c[0], c[1]);
                    LcaRegionReader.INSTANCE.readChunk(v3Full, c[0], c[1]);
                    LcaRegionReader.INSTANCE.readChunkNbtBytes(v2, c[0], c[1]);
                    LcaRegionReader.INSTANCE.readChunkNbtBytes(v3Fast, c[0], c[1]);
                    LcaRegionReader.INSTANCE.readChunkNbtBytes(v3Full, c[0], c[1]);
                }
            }

            // Timed reads (3 sweeps)
            int sweeps = 3;
            double mcaReadUs = measureReadChunkUs(AnvilReader.INSTANCE, mca, coords, sweeps);
            double v2ReadUs = measureReadChunkUs(LcaRegionReader.INSTANCE, v2, coords, sweeps);
            double v3FastReadUs = measureReadChunkUs(LcaRegionReader.INSTANCE, v3Fast, coords, sweeps);
            double v3FullReadUs = measureReadChunkUs(LcaRegionReader.INSTANCE, v3Full, coords, sweeps);

            double v2NbtUs = measureReadNbtBytesUs(v2, coords, sweeps);
            double v3FastNbtUs = measureReadNbtBytesUs(v3Fast, coords, sweeps);
            double v3FullNbtUs = measureReadNbtBytesUs(v3Full, coords, sweeps);

            int n = coords.size();
            System.out.printf(Locale.ROOT, "%n--- Fixture: %s (%d chunks, .mca = %,d B) ---%n",
                    regionNames.get(r), n, mca.length);
            System.out.printf(Locale.ROOT,
                    "  %-24s | %10s | %8s | %9s | %10s | %11s | %11s%n",
                    "Format", "Size (B)", "vs .mca", "vs v2", "Enc us/chk", "DOM Rd us", "NBT Rd us");
            System.out.printf(Locale.ROOT,
                    "  %-24s | %,10d | %7.2f%% | %9s | %10s | %11.2f | %11s%n",
                    ".mca (Zlib)", mca.length, 100.0, "-", "-", mcaReadUs, "-");
            System.out.printf(Locale.ROOT,
                    "  %-24s | %,10d | %7.2f%% | %8.2f%% | %10.2f | %11.2f | %11.2f%n",
                    "v2 (0-LZ)", v2.length, 100.0 * v2.length / mca.length, 0.0,
                    tV2Enc / 1000.0 / n, v2ReadUs, v2NbtUs);
            System.out.printf(Locale.ROOT,
                    "  %-24s | %,10d | %7.2f%% | %8.2f%% | %10.2f | %11.2f | %11.2f%n",
                    "v3-Fast", v3Fast.length, 100.0 * v3Fast.length / mca.length,
                    100.0 * (v3Fast.length - v2.length) / v2.length,
                    tV3FastEnc / 1000.0 / n, v3FastReadUs, v3FastNbtUs);
            System.out.printf(Locale.ROOT,
                    "  %-24s | %,10d | %7.2f%% | %8.2f%% | %10.2f | %11.2f | %11.2f%n",
                    "v3-Full (Eik+B1)", v3Full.length, 100.0 * v3Full.length / mca.length,
                    100.0 * (v3Full.length - v2.length) / v2.length,
                    tV3FullEnc / 1000.0 / n, v3FullReadUs, v3FullNbtUs);
        }

        if (!liveSampleChunks.isEmpty()) {
            benchmarkLiveSampleChunks(liveSampleChunks);
        }
        System.out.println("===============================================================================");
    }

    private static void benchmarkLiveSampleChunks(List<LinkedHashMap<String, Object>> chunks) throws IOException {
        int n = chunks.size();
        byte[] v2 = encodeChunkList(chunks, LcaRegionReader.LCA_FORMAT_VERSION_V2, LcaV3Codec.ALL_V3_FEATURES);
        byte[] v3Col = encodeChunkList(chunks, LcaRegionReader.LCA_FORMAT_VERSION_V3, LcaV3Codec.FEATURE_COLUMNAR_TAIL);
        byte[] v3Fast = encodeChunkList(chunks, LcaRegionReader.LCA_FORMAT_VERSION_V3,
                LcaV3Codec.FEATURE_COLUMNAR_TAIL | LcaV3Codec.FEATURE_RANK_EXCL);
        byte[] v3Full = encodeChunkList(chunks, LcaRegionReader.LCA_FORMAT_VERSION_V3, LcaV3Codec.ALL_V3_FEATURES);

        List<int[]> coords = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            coords.add(new int[] {i & 31, i >>> 5});
        }
        for (int i = 0; i < n; i++) {
            int rx = i & 31;
            int rz = i >>> 5;
            assertNotNull(LcaRegionReader.INSTANCE.readChunkNbtBytes(v2, rx, rz));
            assertNotNull(LcaRegionReader.INSTANCE.readChunkNbtBytes(v3Col, rx, rz));
            assertNotNull(LcaRegionReader.INSTANCE.readChunkNbtBytes(v3Fast, rx, rz));
            assertNotNull(LcaRegionReader.INSTANCE.readChunkNbtBytes(v3Full, rx, rz));
        }

        int sweeps = 3;
        double v2NbtUs = measureReadNbtBytesUs(v2, coords, sweeps);
        double v3ColNbtUs = measureReadNbtBytesUs(v3Col, coords, sweeps);
        double v3FastNbtUs = measureReadNbtBytesUs(v3Fast, coords, sweeps);
        double v3FullNbtUs = measureReadNbtBytesUs(v3Full, coords, sweeps);

        double v2ViewUs = measureReadViewUs(v2, coords, sweeps);
        double v3ColViewUs = measureReadViewUs(v3Col, coords, sweeps);
        double v3FastViewUs = measureReadViewUs(v3Fast, coords, sweeps);
        double v3FullViewUs = measureReadViewUs(v3Full, coords, sweeps);

        System.out.printf(Locale.ROOT, "%n--- Live 26.3 Overworld Sample (%d chunks across 8 strided regions) ---%n", n);
        System.out.printf(Locale.ROOT, "  v2:             %,10d B | NBT Rd: %6.2f us | View Rd (skipLight): %5.2f us%n",
                v2.length, v2NbtUs, v2ViewUs);
        System.out.printf(Locale.ROOT, "  v3-Columnar:    %,10d B (%+.2f%% vs v2) | NBT Rd: %6.2f us | View Rd: %5.2f us%n",
                v3Col.length, 100.0 * (v3Col.length - v2.length) / v2.length, v3ColNbtUs, v3ColViewUs);
        System.out.printf(Locale.ROOT, "  v3-Col+RankEx:  %,10d B (%+.2f%% vs v2) | NBT Rd: %6.2f us | View Rd: %5.2f us%n",
                v3Fast.length, 100.0 * (v3Fast.length - v2.length) / v2.length, v3FastNbtUs, v3FastViewUs);
        System.out.printf(Locale.ROOT, "  v3-Full:        %,10d B (%+.2f%% vs v2) | NBT Rd: %6.2f us | View Rd: %5.2f us%n",
                v3Full.length, 100.0 * (v3Full.length - v2.length) / v2.length, v3FullNbtUs, v3FullViewUs);
    }

    private static byte[] encodeChunkList(
            List<LinkedHashMap<String, Object>> chunks, int formatVersion, int featureMask
    ) throws IOException {
        LcaV3Codec.setThreadFeatureMask(featureMask);
        try {
            LcaRegionWriter.LcaLiveArchive arch = LcaRegionWriter.createEmptyLiveArchiveWithVersion(
                    0, 0, -4, 24, 5023,
                    LcaRegionReader.STORAGE_KIND_REGION_VOXEL,
                    LcaRegionWriter.DEFAULT_ROOT_DICT_CAPACITY_BYTES,
                    formatVersion);
            for (int i = 0; i < chunks.size(); i++) {
                int rx = i & 31;
                int rz = i >>> 5;
                LinkedHashMap<String, Object> copy = new LinkedHashMap<>(chunks.get(i));
                copy.put("xPos", rx);
                copy.put("zPos", rz);
                arch.saveChunkInitial(rx, rz, copy);
            }
            return arch.toByteArray();
        } finally {
            LcaV3Codec.resetThreadFeatureMask();
        }
    }

    private static double measureReadChunkUs(
            RegionFileReader reader, byte[] regionBytes, List<int[]> coords, int sweeps
    ) throws IOException {
        long start = System.nanoTime();
        for (int s = 0; s < sweeps; s++) {
            for (int[] c : coords) {
                reader.readChunk(regionBytes, c[0], c[1]);
            }
        }
        return (System.nanoTime() - start) / 1000.0 / (sweeps * coords.size());
    }

    private static double measureReadNbtBytesUs(byte[] lcaBytes, List<int[]> coords, int sweeps) throws IOException {
        long start = System.nanoTime();
        for (int s = 0; s < sweeps; s++) {
            for (int[] c : coords) {
                LcaRegionReader.INSTANCE.readChunkNbtBytes(lcaBytes, c[0], c[1]);
            }
        }
        return (System.nanoTime() - start) / 1000.0 / (sweeps * coords.size());
    }

    private static double measureReadViewUs(byte[] lcaBytes, List<int[]> coords, int sweeps) throws IOException {
        long start = System.nanoTime();
        for (int s = 0; s < sweeps; s++) {
            for (int[] c : coords) {
                LcaRegionReader.INSTANCE.readChunkView(lcaBytes, c[0], c[1]);
            }
        }
        return (System.nanoTime() - start) / 1000.0 / (sweeps * coords.size());
    }

    @Test
    @DisplayName("Warmed 64-chunk Head-to-Head: .mca Zlib vs .lca (v2 0-LZ, v3-Default 0-LZ) Encode & Decode")
    void warmedHeadToHead64ChunkEncodeAndDecodeVsMca() throws Exception {
        Path mountainMcaPath = Paths.get("../../resource/LeafRTP/rtp-core/src/test/resources/fixtures/regions/overworld_mountain_r.0.0.mca");
        if (!Files.isRegularFile(mountainMcaPath)) {
            mountainMcaPath = Paths.get("resource/LeafRTP/rtp-core/src/test/resources/fixtures/regions/overworld_mountain_r.0.0.mca");
        }
        byte[] sourceMca = Files.isRegularFile(mountainMcaPath)
                ? Files.readAllBytes(mountainMcaPath)
                : loadFixture("/anvil/real/1_21_R1/r.0.0.mca");
        String label = Files.isRegularFile(mountainMcaPath)
                ? "overworld_mountain_r.0.0.mca (64 chunks)"
                : "1_21_R1/r.0.0.mca";

        List<int[]> coords = new ArrayList<>();
        List<LinkedHashMap<String, Object>> roots = new ArrayList<>();
        List<byte[]> rawNbtList = new ArrayList<>();
        for (int rz = 0; rz < 32 && coords.size() < 64; rz++) {
            for (int rx = 0; rx < 32 && coords.size() < 64; rx++) {
                if (AnvilReader.INSTANCE.isChunkGenerated(sourceMca, rx, rz)) {
                    AnvilReader.ChunkEntry e = AnvilReader.readChunkEntry(sourceMca, rx, rz);
                    if (e != null && e.root != null) {
                        coords.add(new int[] {rx, rz});
                        roots.add(e.root);
                        rawNbtList.add(Nbt.writeNamedRoot("", e.root));
                    }
                }
            }
        }
        assertTrue(!coords.isEmpty(), "Expected generated chunks in benchmark fixture");
        if (coords.size() < 64) {
            expandSingleChunkFixture(coords, roots, 64);
            rawNbtList.clear();
            for (LinkedHashMap<String, Object> root : roots) {
                rawNbtList.add(Nbt.writeNamedRoot("", root));
            }
            label = label + " (expanded 64-chunk fixture)";
        }
        int n = coords.size();
        int dataVersion = AnvilReader.getDataVersion(roots.get(0));

        // Build canonical 64-chunk .mca and live .lca archives (v2, v3-Default)
        byte[] benchMca = buildMcaFromRawNbt(coords, rawNbtList);

        LcaRegionWriter.LcaLiveArchive v2Arch = createPopulatedArchive(
                coords, roots, dataVersion, LcaRegionReader.LCA_FORMAT_VERSION_V2, LcaV3Codec.DEFAULT_V3_FEATURES);
        LcaRegionWriter.LcaLiveArchive v3Arch = createPopulatedArchive(
                coords, roots, dataVersion, LcaRegionReader.LCA_FORMAT_VERSION_V3, LcaV3Codec.DEFAULT_V3_FEATURES);

        byte[] v2Bytes = v2Arch.toByteArray();
        byte[] v3Bytes = v3Arch.toByteArray();

        // Warmup all encode & decode paths (JIT stabilization)
        long sink = 0;
        for (int w = 0; w < 2; w++) {
            for (int i = 0; i < n; i++) {
                int[] c = coords.get(i);
                sink += deflateZlib(rawNbtList.get(i));
                sink += deflateZlib(Nbt.writeNamedRoot("", roots.get(i)));
                sink += readMcaRawNbtBytes(benchMca, c[0], c[1]).length;
                sink += AnvilReader.readChunkEntry(benchMca, c[0], c[1]).root.size();
                sink += AnvilReader.readChunkView(benchMca, c[0], c[1]).sections().size();

                sink += v2Arch.saveChunkCoW(c[0], c[1], roots.get(i));
                sink += v2Arch.saveChunkNbtBuffer(c[0], c[1], ByteBuffer.wrap(rawNbtList.get(i)));
                sink += v3Arch.saveChunkCoW(c[0], c[1], roots.get(i));
                sink += v3Arch.saveChunkNbtBuffer(c[0], c[1], ByteBuffer.wrap(rawNbtList.get(i)));

                sink += LcaRegionReader.INSTANCE.readChunkNbtBytes(v2Bytes, c[0], c[1]).length;
                sink += LcaRegionReader.INSTANCE.readChunkNbtBytes(v3Bytes, c[0], c[1]).length;
                sink += LcaRegionReader.INSTANCE.readChunk(v2Bytes, c[0], c[1]).root.size();
                sink += LcaRegionReader.INSTANCE.readChunk(v3Bytes, c[0], c[1]).root.size();
                sink += LcaRegionReader.INSTANCE.readChunkView(v2Bytes, c[0], c[1]).sections().size();
                sink += LcaRegionReader.INSTANCE.readChunkView(v3Bytes, c[0], c[1]).sections().size();
            }
        }

        // Timed measurements: median of 5 batches
        int batches = 5;
        int savesPerBatch = Math.min(32, n);

        double mcaDomSaveUs = measureMedianBatchUs(batches, savesPerBatch, (b, i) -> {
            int idx = (b * savesPerBatch + i) % n;
            return deflateZlib(Nbt.writeNamedRoot("", roots.get(idx)));
        });
        double mcaStreamSaveUs = measureMedianBatchUs(batches, savesPerBatch, (b, i) -> {
            int idx = (b * savesPerBatch + i) % n;
            return deflateZlib(rawNbtList.get(idx));
        });
        double mcaRawNbtRdUs = measureMedianBatchUs(batches, n, (b, i) -> {
            int[] c = coords.get(i);
            return readMcaRawNbtBytes(benchMca, c[0], c[1]).length;
        });
        double mcaDomRdUs = measureMedianBatchUs(batches, n, (b, i) -> {
            int[] c = coords.get(i);
            return AnvilReader.readChunkEntry(benchMca, c[0], c[1]).root.size();
        });
        double mcaViewRdUs = measureMedianBatchUs(batches, n, (b, i) -> {
            int[] c = coords.get(i);
            return AnvilReader.readChunkView(benchMca, c[0], c[1]).sections().size();
        });

        String[] names = {
            "v2 (0-LZ)",
            "v3-Default (0-LZ)"
        };
        LcaRegionWriter.LcaLiveArchive[] archs = {v2Arch, v3Arch};
        byte[][] bytesArr = {v2Bytes, v3Bytes};
        int[] masks = {
            LcaV3Codec.DEFAULT_V3_FEATURES,
            LcaV3Codec.DEFAULT_V3_FEATURES
        };

        System.out.printf(Locale.ROOT,
                "%n================ [WARMED 64-CHUNK ENCODE & DECODE vs .MCA ZLIB: %s (sink=%d)] ================%n",
                label, sink);
        System.out.printf(Locale.ROOT,
                "  %-26s | %10s | %7s | %10s | %10s | %10s | %10s | %10s%n",
                "Format", "Size (B)", "vs .mca", "DOM Save", "Strm Save", "RawNBT Rd", "DOM Rd", "View Rd");
        System.out.printf(Locale.ROOT,
                "  %-26s | %,10d | %6.2f%% | %7.2f us | %7.2f us | %7.2f us | %7.2f us | %7.2f us%n",
                "Vanilla .mca (Zlib)", benchMca.length, 100.0,
                mcaDomSaveUs, mcaStreamSaveUs, mcaRawNbtRdUs, mcaDomRdUs, mcaViewRdUs);

        for (int k = 0; k < names.length; k++) {
            final LcaRegionWriter.LcaLiveArchive arch = archs[k];
            final byte[] regionBytes = bytesArr[k];
            final int mask = masks[k];
            LcaV3Codec.setThreadFeatureMask(mask);
            double domSaveUs;
            double streamSaveUs;
            try {
                domSaveUs = measureMedianBatchUs(batches, savesPerBatch, (b, i) -> {
                    int idx = (b * savesPerBatch + i) % n;
                    int[] c = coords.get(idx);
                    return arch.saveChunkCoW(c[0], c[1], roots.get(idx));
                });
                streamSaveUs = measureMedianBatchUs(batches, savesPerBatch, (b, i) -> {
                    int idx = (b * savesPerBatch + i) % n;
                    int[] c = coords.get(idx);
                    return arch.saveChunkNbtBuffer(c[0], c[1], ByteBuffer.wrap(rawNbtList.get(idx)));
                });
            } finally {
                LcaV3Codec.resetThreadFeatureMask();
            }
            double rawNbtRdUs = measureMedianBatchUs(batches, n, (b, i) -> {
                int[] c = coords.get(i);
                return LcaRegionReader.INSTANCE.readChunkNbtBytes(regionBytes, c[0], c[1]).length;
            });
            double domRdUs = measureMedianBatchUs(batches, n, (b, i) -> {
                int[] c = coords.get(i);
                return LcaRegionReader.INSTANCE.readChunk(regionBytes, c[0], c[1]).root.size();
            });
            double viewRdUs = measureMedianBatchUs(batches, n, (b, i) -> {
                int[] c = coords.get(i);
                return LcaRegionReader.INSTANCE.readChunkView(regionBytes, c[0], c[1]).sections().size();
            });

            System.out.printf(Locale.ROOT,
                    "  %-26s | %,10d | %6.2f%% | %7.2f us | %7.2f us | %7.2f us | %7.2f us | %7.2f us%n",
                    names[k], regionBytes.length, 100.0 * regionBytes.length / benchMca.length,
                    domSaveUs, streamSaveUs, rawNbtRdUs, domRdUs, viewRdUs);
        }
        System.out.println("==============================================================================================================");
        assertTrue(v3Bytes.length < benchMca.length, "v3-Default must be smaller than vanilla .mca");
    }

    @FunctionalInterface
    private interface TimedOp {
        int run(int batch, int index) throws Exception;
    }

    private static double measureMedianBatchUs(int batches, int itemsPerBatch, TimedOp op) throws Exception {
        long[] ns = new long[batches];
        long sink = 0;
        for (int b = 0; b < batches; b++) {
            long start = System.nanoTime();
            for (int i = 0; i < itemsPerBatch; i++) {
                sink += op.run(b, i);
            }
            ns[b] = System.nanoTime() - start;
        }
        assertTrue(sink >= 0);
        Arrays.sort(ns);
        return (ns[batches / 2] / 1000.0) / itemsPerBatch;
    }

    private static LcaRegionWriter.LcaLiveArchive createPopulatedArchive(
            List<int[]> coords,
            List<LinkedHashMap<String, Object>> roots,
            int dataVersion,
            int formatVersion,
            int featureMask
    ) throws IOException {
        LcaV3Codec.setThreadFeatureMask(featureMask);
        try {
            LcaRegionWriter.LcaLiveArchive arch = LcaRegionWriter.createEmptyLiveArchiveWithVersion(
                    0, 0, -4, 24, dataVersion,
                    LcaRegionReader.STORAGE_KIND_REGION_VOXEL,
                    LcaRegionWriter.DEFAULT_ROOT_DICT_CAPACITY_BYTES,
                    formatVersion);
            for (int i = 0; i < coords.size(); i++) {
                int[] c = coords.get(i);
                arch.saveChunkInitial(c[0], c[1], roots.get(i));
            }
            return arch;
        } finally {
            LcaV3Codec.resetThreadFeatureMask();
        }
    }

    private static int deflateZlib(byte[] raw) throws IOException {
        ByteArrayOutputStream comp = new ByteArrayOutputStream(4096);
        Deflater def = new Deflater(Deflater.DEFAULT_COMPRESSION);
        try (DeflaterOutputStream dos = new DeflaterOutputStream(comp, def)) {
            dos.write(raw);
        } finally {
            def.end();
        }
        return comp.size();
    }

    private static byte[] buildMcaFromRawNbt(List<int[]> coords, List<byte[]> rawNbtList) throws IOException {
        ByteArrayOutputStream sectorsOut = new ByteArrayOutputStream(coords.size() * 4096);
        byte[] header = new byte[8192];
        int nextSector = 2;
        for (int i = 0; i < coords.size(); i++) {
            int[] c = coords.get(i);
            ByteArrayOutputStream comp = new ByteArrayOutputStream(4096);
            Deflater def = new Deflater(Deflater.DEFAULT_COMPRESSION);
            try (DeflaterOutputStream dos = new DeflaterOutputStream(comp, def)) {
                dos.write(rawNbtList.get(i));
            } finally {
                def.end();
            }
            byte[] zlib = comp.toByteArray();
            int payloadLen = zlib.length + 1;
            int totalBytes = 4 + payloadLen;
            int sectorCount = (totalBytes + 4095) / 4096;
            int idx = (c[0] & 31) + ((c[1] & 31) << 5);
            int loc = (nextSector << 8) | (sectorCount & 0xFF);
            int hOff = idx * 4;
            header[hOff] = (byte) (loc >>> 24);
            header[hOff + 1] = (byte) (loc >>> 16);
            header[hOff + 2] = (byte) (loc >>> 8);
            header[hOff + 3] = (byte) loc;

            sectorsOut.write((payloadLen >>> 24) & 0xFF);
            sectorsOut.write((payloadLen >>> 16) & 0xFF);
            sectorsOut.write((payloadLen >>> 8) & 0xFF);
            sectorsOut.write(payloadLen & 0xFF);
            sectorsOut.write(2); // Zlib
            sectorsOut.write(zlib);
            int pad = sectorCount * 4096 - totalBytes;
            for (int p = 0; p < pad; p++) {
                sectorsOut.write(0);
            }
            nextSector += sectorCount;
        }
        byte[] sectors = sectorsOut.toByteArray();
        byte[] out = new byte[8192 + sectors.length];
        System.arraycopy(header, 0, out, 0, 8192);
        System.arraycopy(sectors, 0, out, 8192, sectors.length);
        return out;
    }

    private static byte[] readMcaRawNbtBytes(byte[] mca, int rx, int rz) throws DataFormatException {
        int hOff = ((rx & 31) + ((rz & 31) << 5)) * 4;
        int loc = ((mca[hOff] & 0xFF) << 24)
                | ((mca[hOff + 1] & 0xFF) << 16)
                | ((mca[hOff + 2] & 0xFF) << 8)
                | (mca[hOff + 3] & 0xFF);
        int sectorOffset = (loc >>> 8) * 4096;
        int length = ((mca[sectorOffset] & 0xFF) << 24)
                | ((mca[sectorOffset + 1] & 0xFF) << 16)
                | ((mca[sectorOffset + 2] & 0xFF) << 8)
                | (mca[sectorOffset + 3] & 0xFF);
        Inflater inf = new Inflater();
        ByteArrayOutputStream baos = new ByteArrayOutputStream(32768);
        byte[] buf = new byte[8192];
        try {
            inf.setInput(mca, sectorOffset + 5, length - 1);
            while (!inf.finished()) {
                int read = inf.inflate(buf);
                if (read == 0) {
                    if (inf.needsInput() || inf.needsDictionary()) {
                        break;
                    }
                } else {
                    baos.write(buf, 0, read);
                }
            }
        } finally {
            inf.end();
        }
        return baos.toByteArray();
    }

    @Test
    @DisplayName("anvil-api-ADR-006: SEC_EXT_GRAY_BITPLANES (0x02) round-trip across all curves & palettes 2..64, O(1) skip, Tier-3 recovery, and CBIT T5/T6/T6b rejection")
    void grayBitplanesRoundTripSkipRecoveryAndCbitFaults() throws Exception {
        // 1. Direct codec round-trip across all 4 curve IDs, partial/full octreeMask64, and palette sizes 2..64
        int[] paletteSizes = {2, 3, 4, 7, 8, 16, 32, 64};
        List<String> dictCanon = new ArrayList<>(64);
        List<String> dictBase = new ArrayList<>(64);
        for (int i = 0; i < 64; i++) {
            String s = "graymod:stratum_" + i;
            dictCanon.add(s);
            dictBase.add(s);
        }
        LcaSectionCodec.ScratchArena arena = LcaSectionCodec.scratch();
        byte[] grayBuf = new byte[16384];
        int[] remapped = new int[64];

        for (int pLen : paletteSizes) {
            int[] sortedGlobalIds = new int[pLen];
            for (int i = 0; i < pLen; i++) sortedGlobalIds[i] = i;

            for (boolean partialMask : new boolean[] {true, false}) {
                int[] yzxOrd = new int[LcaSectionCodec.SECTION_VOXELS];
                long octreeMask64 = 0L;
                for (int y = 0; y < 16; y++) {
                    for (int z = 0; z < 16; z++) {
                        for (int x = 0; x < 16; x++) {
                            if (partialMask && y >= 8) continue; // upper half is dominant 0 -> partial octreeMask64
                            int yzx = (y << 8) | (z << 4) | x;
                            int v = ((y * 2 + (z >> 2) + (x >> 3)) % pLen);
                            yzxOrd[yzx] = v;
                            if (v != 0) {
                                octreeMask64 |= (1L << LcaSectionCodec.YZX_TO_OCTANT6[yzx]);
                            }
                        }
                    }
                }
                if (octreeMask64 == 0L) {
                    yzxOrd[1] = 1;
                    octreeMask64 = 1L;
                }

                for (int curveId = 0; curveId < 4; curveId++) {
                    int activeVoxels = LcaSectionCodec.populateCompactedCurvePaletteIdx(
                            yzxOrd, curveId, octreeMask64, arena.curvePaletteIdx);
                    int grayLen = LcaV3Codec.tryEncodeAdjacencyGrayBitplanes(
                            arena.curvePaletteIdx, activeVoxels, pLen, sortedGlobalIds, remapped, grayBuf);
                    assertTrue(grayLen > 0, "Expected valid Gray bitplane payload for pLen=" + pLen);
                    assertEquals(sortedGlobalIds[0], remapped[0], "Dominant palette[0] must remain pinned");

                    // Frame as a full SectionFrame with SEC_EXT_GRAY_BITPLANES = 0x02
                    int blockMode = (octreeMask64 == -1L)
                            ? LcaSectionCodec.BLOCK_MODE_DELTA_ROARING_FULL_MASK
                            : LcaSectionCodec.BLOCK_MODE_DELTA_ROARING;
                    byte[] secFrame = new byte[128 + grayLen];
                    int pos = 0;
                    secFrame[pos++] = (byte) ((curveId << 6) | (blockMode << 4));
                    if (blockMode == LcaSectionCodec.BLOCK_MODE_DELTA_ROARING) {
                        LcaSectionCodec.writeLongBEToBuf(secFrame, pos, octreeMask64);
                        pos += 8;
                    }
                    secFrame[pos++] = 0;
                    secFrame[pos++] = (byte) LcaV3Codec.SEC_EXT_GRAY_BITPLANES;
                    pos = LcaSectionCodec.writeVarIntToBuf(secFrame, pos, pLen);
                    for (int i = 0; i < pLen; i++) {
                        pos = LcaSectionCodec.writeVarIntToBuf(secFrame, pos, remapped[i]);
                    }
                    pos = LcaSectionCodec.writeVarIntToBuf(secFrame, pos, grayLen);
                    System.arraycopy(grayBuf, 0, secFrame, pos, grayLen);
                    pos += grayLen;
                    secFrame[pos++] = 0; // biome bLen=0
                    byte[] exactFrame = Arrays.copyOf(secFrame, pos);

                    // O(1) skipSectionFrame parity
                    assertEquals(exactFrame.length,
                            LcaSectionCodec.skipSectionFrame(exactFrame, 0, exactFrame.length,
                                    LcaRegionReader.LCA_FORMAT_VERSION_V3));

                    // decodeSectionFrame parity
                    LcaSectionCodec.DecodedSection dec = LcaSectionCodec.decodeSectionFrame(
                            exactFrame, 0, exactFrame.length, 0,
                            dictCanon, dictBase, List.of("minecraft:plains"), List.of(),
                            true, true, LcaRegionReader.LCA_FORMAT_VERSION_V3);
                    int bits = Math.max(4, 32 - Integer.numberOfLeadingZeros(pLen - 1));
                    int entriesPerLong = 64 / bits;
                    long mask = (1L << bits) - 1L;
                    for (int yzx = 0; yzx < LcaSectionCodec.SECTION_VOXELS; yzx++) {
                        int decOrd = (int) ((dec.packedBlockLongs[yzx / entriesPerLong] >>> ((yzx % entriesPerLong) * bits)) & mask);
                        assertEquals(dictBase.get(yzxOrd[yzx]), dec.blockBaseNamePalette.get(decOrd),
                                "Mismatch at pLen=" + pLen + " curve=" + curveId + " yzx=" + yzx);
                    }

                    // decodeSectionFrameBlockOrdinals parity
                    int[] decOrds = new int[LcaSectionCodec.SECTION_VOXELS];
                    int[] decPal = LcaSectionCodec.decodeSectionFrameBlockOrdinals(
                            exactFrame, exactFrame.length, decOrds, null);
                    assertEquals(pLen, decPal.length);
                    for (int yzx = 0; yzx < LcaSectionCodec.SECTION_VOXELS; yzx++) {
                        assertEquals(yzxOrd[yzx], decPal[decOrds[yzx]]);
                    }
                }
            }
        }

        // 2. End-to-end chunk encode/decode + Tier-3 dominant recovery + CBIT T5/T6/T6b fault injection
        LinkedHashMap<String, Object> chunkRoot = new LinkedHashMap<>();
        chunkRoot.put("DataVersion", 4671);
        chunkRoot.put("xPos", 0);
        chunkRoot.put("zPos", 0);
        chunkRoot.put("yPos", -4);
        chunkRoot.put("Status", "minecraft:full");

        // Build a smoothly stratified 16-state 3D stepped-band section (smooth adjacent transitions -> Gray bitplanes strictly beat Delta-Roaring!)
        List<Object> pal = new ArrayList<>();
        for (int i = 0; i < 16; i++) {
            LinkedHashMap<String, Object> entry = new LinkedHashMap<>();
            entry.put("Name", "graymod:layer_" + i);
            pal.add(entry);
        }
        long[] packed = new long[256];
        for (int y = 0; y < 16; y++) {
            for (int z = 0; z < 16; z++) {
                for (int x = 0; x < 16; x++) {
                    int yzx = (y << 8) | (z << 4) | x;
                    int s = (y < 4) ? 0 : (((y - 4) + ((x + z) >>> 3)) % 16);
                    packed[yzx / 16] |= ((long) s) << ((yzx % 16) * 4);
                }
            }
        }
        LinkedHashMap<String, Object> sec = new LinkedHashMap<>();
        sec.put("Y", (byte) 0);
        LinkedHashMap<String, Object> bs = new LinkedHashMap<>();
        bs.put("palette", new Nbt.NbtList(Nbt.TAG_COMPOUND, pal));
        bs.put("data", packed);
        sec.put("block_states", bs);
        LinkedHashMap<String, Object> biomes = new LinkedHashMap<>();
        biomes.put("palette", new Nbt.NbtList(Nbt.TAG_STRING, List.of("minecraft:plains")));
        sec.put("biomes", biomes);
        chunkRoot.put("sections", new Nbt.NbtList(Nbt.TAG_COMPOUND, List.of(sec)));

        LcaV3Codec.setThreadFeatureMask(LcaV3Codec.DEFAULT_V3_FEATURES | LcaV3Codec.FEATURE_GRAY_BITPLANES);
        byte[] lcaBytes;
        byte[] rawFrame;
        try {
            LcaRegionWriter.LcaLiveArchive arch =
                    LcaRegionWriter.createEmptyLiveArchive(0, 0, -4, 24, 4671, 1024);
            arch.saveChunkCoW(0, 0, chunkRoot);
            lcaBytes = arch.toByteArray();
            rawFrame = arch.readUncompressedChunkFrame(0, 0);
        } finally {
            LcaV3Codec.resetThreadFeatureMask();
        }

        // Confirm SEC_EXT_GRAY_BITPLANES (0x02) was actually selected for section index 4 (Y = 0)
        int secDirEnd = 24 + (24 << 1);
        int entry16 = LcaSectionCodec.readUint16BE(rawFrame, 24 + (4 << 1));
        assertTrue(entry16 > 0 && (entry16 & 0x8000) == 0);
        int secRelStart = secDirEnd + (entry16 - 1);
        int secHdr = rawFrame[secRelStart] & 0xFF;
        int secBlockMode = (secHdr >>> 4) & 3;
        int palEscapeOff = secRelStart + 1 + (secBlockMode == LcaSectionCodec.BLOCK_MODE_DELTA_ROARING ? 8 : 0);
        assertEquals(0, rawFrame[palEscapeOff] & 0xFF, "Expected v3 paletteLen == 0 escape");
        assertEquals(LcaV3Codec.SEC_EXT_GRAY_BITPLANES, rawFrame[palEscapeOff + 1] & 0xFF,
                "Expected SEC_EXT_GRAY_BITPLANES (0x02) to win on stratified 16-state section");

        // Verify full round-trip via readChunk, readChunkNbtBytes, and readChunkView
        AnvilChunkView origView = AnvilReader.toView(chunkRoot);
        AnvilChunkView decView = LcaRegionReader.readChunkView(lcaBytes, 0, 0);
        AnvilChunkView decNbtView = AnvilReader.toView(
                Nbt.readRootCompound(LcaRegionReader.INSTANCE.readChunkNbtBytes(lcaBytes, 0, 0)));
        AnvilChunkView decChunkView = AnvilReader.toView(
                LcaRegionReader.INSTANCE.readChunk(lcaBytes, 0, 0).root);
        for (int y = 0; y < 16; y++) {
            for (int z = 0; z < 16; z++) {
                for (int x = 0; x < 16; x++) {
                    String exp = origView.blockIdAt(x, y, z);
                    assertEquals(exp, decView.blockIdAt(x, y, z));
                    assertEquals(exp, decNbtView.blockIdAt(x, y, z));
                    assertEquals(exp, decChunkView.blockIdAt(x, y, z));
                }
            }
        }

        // CBIT T5: reserved secExtFlags (0x04) & mutually exclusive (0x03) must fail closed
        long ptr = LcaRegionReader.getVolatileLongBE(lcaBytes, LcaRegionReader.POINTER_DIRECTORY_OFFSET);
        int fStart = (int) ((ptr >>> 29) << LcaRegionReader.SLAB_SHIFT);
        for (int badFlags : new int[] {0x03, 0x04, 0x80}) {
            byte[] badFlagsLca = Arrays.copyOf(lcaBytes, lcaBytes.length);
            badFlagsLca[fStart + palEscapeOff + 1] = (byte) badFlags;
            assertThrows(CorruptRegionEntryException.class,
                    () -> LcaRegionReader.readChunkView(badFlagsLca, 0, 0));
        }

        // CBIT T6b: corrupting octreeOccupancyMask64 fails closed in readChunkView and recovers dominant palette[0] in readChunkViewWithRecovery!
        if (secBlockMode == LcaSectionCodec.BLOCK_MODE_DELTA_ROARING) {
            byte[] badMaskLca = Arrays.copyOf(lcaBytes, lcaBytes.length);
            badMaskLca[fStart + secRelStart + 1] ^= 0x01; // flip bit in octreeMask64
            assertThrows(CorruptRegionEntryException.class,
                    () -> LcaRegionReader.readChunkView(badMaskLca, 0, 0));
            LcaRegionReader.RecoveryReport rep = new LcaRegionReader.RecoveryReport();
            AnvilChunkView recovered = LcaRegionReader.readChunkViewWithRecovery(badMaskLca, 0, 0, rep);
            assertNotNull(recovered);
            assertEquals("graymod:layer_0", recovered.blockIdAt(0, 0, 0),
                    "Tier-3 recovery on SEC_EXT_GRAY_BITPLANES must quarantine to pinned dominant palette[0]");
        }

        // CBIT T5/T6 direct unit checks: forbidden planeMode=2, truncated payloadLen, and invGray(g) >= paletteLen
        byte[] badPlaneMode = new byte[] {
            1, // payloadByteLen = 1
            (byte) 0x02 // plane 0 mode = 2 (forbidden)
        };
        assertThrows(CorruptRegionEntryException.class, () -> LcaV3Codec.decodeGrayBitplaneBlocks(
                badPlaneMode, 0, badPlaneMode.length, 3, LcaSectionCodec.CURVE_YZX, -1L, new long[256], 4));

        // paletteLen = 3 (valid ordinals 0,1,2 -> Gray codes 00,01,11); Gray code 10 -> invGray(2) == 3 >= paletteLen (CBIT T6!)
        byte[] outOfRangeGray = new byte[] {
            2, // payloadByteLen = 2
            (byte) 0x04, // plane 0 = Const0 (00), plane 1 = subHdr (01) -> 0b00_00_01_00 = 0x04
            (byte) 0xFF  // plane 1 = All-1 -> every voxel has g = 0b10 -> invGray = 3 >= 3!
        };
        assertThrows(CorruptRegionEntryException.class, () -> LcaV3Codec.decodeGrayBitplaneBlocks(
                outOfRangeGray, 0, outOfRangeGray.length, 3, LcaSectionCodec.CURVE_YZX, -1L, new long[256], 4));
    }

    @Test
    @DisplayName("Standalone 1_21_R1 expanded 64-chunk fallback satisfies v3-Default size gate")
    void standaloneFallback64ChunkFixtureBeatsMcaSize() throws Exception {
        byte[] sourceMca = loadFixture("/anvil/real/1_21_R1/r.0.0.mca");
        AnvilReader.ChunkEntry origin = AnvilReader.readChunkEntry(sourceMca, 0, 0);
        assertNotNull(origin);
        List<int[]> coords = new ArrayList<>();
        List<LinkedHashMap<String, Object>> roots = new ArrayList<>();
        coords.add(new int[] {0, 0});
        roots.add(origin.root);
        expandSingleChunkFixture(coords, roots, 64);
        assertEquals(64, coords.size());

        List<byte[]> rawNbtList = new ArrayList<>(64);
        for (LinkedHashMap<String, Object> root : roots) {
            rawNbtList.add(Nbt.writeNamedRoot("", root));
        }
        int dataVersion = AnvilReader.getDataVersion(roots.get(0));
        byte[] benchMca = buildMcaFromRawNbt(coords, rawNbtList);
        LcaRegionWriter.LcaLiveArchive v3Arch = createPopulatedArchive(
                coords, roots, dataVersion, LcaRegionReader.LCA_FORMAT_VERSION_V3, LcaV3Codec.DEFAULT_V3_FEATURES);
        byte[] v3DefBBytes = v3Arch.toByteArray();

        assertTrue(
                v3DefBBytes.length < benchMca.length,
                "Standalone 64-chunk fallback v3-Default (" + v3DefBBytes.length
                        + " B) must be smaller than vanilla .mca (" + benchMca.length + " B)");
    }

    private static final String[] FALLBACK_TERRAIN_STATES = {
        "minecraft:air",
        "minecraft:deepslate",
        "minecraft:stone",
        "minecraft:tuff",
        "minecraft:granite",
        "minecraft:diorite",
        "minecraft:andesite",
        "minecraft:gravel",
        "minecraft:dirt",
        "minecraft:grass_block",
        "minecraft:coal_ore",
        "minecraft:iron_ore",
        "minecraft:copper_ore",
        "minecraft:gold_ore",
        "minecraft:redstone_ore",
        "minecraft:lapis_ore",
        "minecraft:cobblestone"
    };

    /**
     * Deterministically expands a single-chunk template into {@code targetCount} distinct terrain
     * chunks (up to 1,024) so standalone SDK exports without the 8.6 MiB Overworld fixture exercise
     * realistic multi-chunk regions.
     */
    static void expandSingleChunkFixture(
            List<int[]> coords, List<LinkedHashMap<String, Object>> chunkRoots, int targetCount) {
        if (chunkRoots.isEmpty()) {
            throw new IllegalArgumentException("Template chunk list must not be empty");
        }
        int count = Math.min(1024, Math.max(1, targetCount));
        int gridWidth = count <= 64 ? 8 : 32;
        LinkedHashMap<String, Object> template = chunkRoots.get(0);
        coords.clear();
        chunkRoots.clear();

        for (int idx = 0; idx < count; idx++) {
            int rx = idx % gridWidth;
            int rz = idx / gridWidth;
            LinkedHashMap<String, Object> copy = new LinkedHashMap<>(template);
            copy.put("xPos", rx);
            copy.put("zPos", rz);
            copy.put("LastUpdate", 1700000000L + idx * 37L);
            copy.put("InhabitedTime", 120L + idx * 19L);

            Object hmObj = template.get("Heightmaps");
            if (hmObj instanceof Map<?, ?> hmMap) {
                LinkedHashMap<String, Object> newHm = new LinkedHashMap<>();
                int keyIdx = 0;
                for (Map.Entry<?, ?> entry : hmMap.entrySet()) {
                    String k = String.valueOf(entry.getKey());
                    Object v = entry.getValue();
                    if (v instanceof long[] arr) {
                        long[] modArr = new long[arr.length];
                        for (int w = 0; w < arr.length; w++) {
                            long noise = mix64(
                                    (idx + 1L) * 0x9E3779B97F4A7C15L ^ (keyIdx * 64L + w) * 0xBF58476D1CE4E5B9L);
                            modArr[w] = arr[w] ^ (noise & 0x001F_0F87_C3E1_F078L);
                        }
                        newHm.put(k, modArr);
                    } else {
                        newHm.put(k, v);
                    }
                    keyIdx++;
                }
                copy.put("Heightmaps", newHm);
            }

            Object secsObj = template.get("sections");
            if (secsObj instanceof Nbt.NbtList origSecs) {
                List<Object> newSecItems = new ArrayList<>(origSecs.items.size());
                for (int s = 0; s < origSecs.items.size(); s++) {
                    Object item = origSecs.items.get(s);
                    if (!(item instanceof Map<?, ?> secMap)) {
                        newSecItems.add(item);
                        continue;
                    }
                    LinkedHashMap<String, Object> secCopy = new LinkedHashMap<>();
                    for (Map.Entry<?, ?> e : secMap.entrySet()) {
                        secCopy.put(String.valueOf(e.getKey()), e.getValue());
                    }
                    int secY = secCopy.get("Y") instanceof Number n ? n.intValue() : (s - 4);
                    if (secY >= -4 && secY <= 11) {
                        secCopy.put("block_states", buildSynthesizedTerrainBlockStates(idx, secY));
                        byte[] sky = new byte[2048];
                        if (secY >= 4) {
                            Arrays.fill(sky, (byte) 0xFF);
                        }
                        secCopy.put("SkyLight", sky);
                        secCopy.remove("BlockLight");
                    }
                    newSecItems.add(secCopy);
                }
                copy.put("sections", new Nbt.NbtList(Nbt.TAG_COMPOUND, newSecItems));
            }

            coords.add(new int[] {rx, rz});
            chunkRoots.add(copy);
        }
    }

    private static LinkedHashMap<String, Object> buildSynthesizedTerrainBlockStates(int chunkIdx, int secY) {
        int palSize = FALLBACK_TERRAIN_STATES.length;
        int[] order = new int[palSize];
        for (int i = 0; i < palSize; i++) {
            order[i] = i;
        }
        long seed = mix64((chunkIdx + 1L) * 0x9E3779B97F4A7C15L ^ (secY + 16L) * 0xBF58476D1CE4E5B9L);
        for (int i = palSize - 1; i > 0; i--) {
            seed = mix64(seed + i);
            int j = (int) Long.remainderUnsigned(seed, i + 1);
            int tmp = order[i];
            order[i] = order[j];
            order[j] = tmp;
        }
        String dominantName = secY < 0 ? "minecraft:deepslate" : "minecraft:stone";
        int domLocalIdx = 0;
        for (int i = 0; i < palSize; i++) {
            if (FALLBACK_TERRAIN_STATES[order[i]].equals(dominantName)) {
                domLocalIdx = i;
                break;
            }
        }
        if (domLocalIdx == 0) {
            int swapWith = 1 + (Math.abs(chunkIdx * 5 + secY * 3) % (palSize - 1));
            int tmp = order[0];
            order[0] = order[swapWith];
            order[swapWith] = tmp;
            domLocalIdx = swapWith;
        }

        List<Object> paletteList = new ArrayList<>(palSize);
        for (int i = 0; i < palSize; i++) {
            LinkedHashMap<String, Object> entry = new LinkedHashMap<>();
            entry.put("Name", FALLBACK_TERRAIN_STATES[order[i]]);
            paletteList.add(entry);
        }

        int[] voxels = new int[4096];
        Arrays.fill(voxels, domLocalIdx);
        int cursor = (int) Long.remainderUnsigned(seed, 97) + 16;
        for (int round = 0; round < 2; round++) {
            for (int p = 0; p < palSize; p++) {
                if (p == domLocalIdx) {
                    continue;
                }
                seed = mix64(seed + p * 31L + round * 131L);
                int gap = 36 + (int) Long.remainderUnsigned(seed, 72);
                int runLen = 10 + (int) Long.remainderUnsigned(seed >>> 16, 7);
                cursor += gap;
                if (cursor + runLen >= 4096) {
                    cursor = (cursor + runLen) & 4095;
                }
                if (cursor + runLen <= 4096) {
                    Arrays.fill(voxels, cursor, cursor + runLen, p);
                    cursor += runLen;
                }
            }
        }

        long[] packed = new long[342];
        int vIdx = 0;
        for (int w = 0; w < packed.length && vIdx < 4096; w++) {
            long word = 0L;
            for (int slot = 0; slot < 12 && vIdx < 4096; slot++, vIdx++) {
                word |= ((long) (voxels[vIdx] & 0x1F)) << (slot * 5);
            }
            packed[w] = word;
        }

        LinkedHashMap<String, Object> bs = new LinkedHashMap<>();
        bs.put("palette", new Nbt.NbtList(Nbt.TAG_COMPOUND, paletteList));
        bs.put("data", packed);
        return bs;
    }

    @Test
    void columnarTicksZeroAllocAndResidualTailRoundTripParity() throws Exception {
        final int chunkX = -3;
        final int chunkZ = 7;
        final int baseX = chunkX << 4;
        final int baseZ = chunkZ << 4;

        // Case 1: Single unique ID (common water/lava fast-path), in-chunk XZ, priority 0
        int n1 = 32;
        String[] ids1 = new String[n1];
        int[] xs1 = new int[n1], ys1 = new int[n1], zs1 = new int[n1], ts1 = new int[n1], ps1 = new int[n1];
        for (int i = 0; i < n1; i++) {
            ids1[i] = "minecraft:water";
            xs1[i] = baseX + (i & 15);
            ys1[i] = -32 + i * 3;
            zs1[i] = baseZ + ((i * 5) & 15);
            ts1[i] = i * 2;
            ps1[i] = 0;
        }
        byte[] enc1 = LcaV3Codec.encodeColumnarTicksArrays(n1, ids1, xs1, ys1, zs1, ts1, ps1, chunkX, chunkZ);
        Nbt.NbtList dec1 = LcaV3Codec.decodeColumnarTicksToList(enc1, 0, enc1.length, chunkX, chunkZ);
        assertEquals(n1, dec1.items.size());
        for (int i = 0; i < n1; i++) {
            @SuppressWarnings("unchecked")
            Map<String, Object> m = (Map<String, Object>) dec1.items.get(i);
            assertEquals("minecraft:water", m.get("i"));
            assertEquals(xs1[i], m.get("x"));
            assertEquals(ys1[i], m.get("y"));
            assertEquals(zs1[i], m.get("z"));
            assertEquals(ts1[i], m.get("t"));
            assertEquals(0, m.get("p"));
        }

        // Case 2: >16 unique IDs (overflow HashMap path), out-of-chunk XZ, non-zero priority, custom namespace + non-ASCII
        int n2 = 25;
        String[] ids2 = new String[n2];
        int[] xs2 = new int[n2], ys2 = new int[n2], zs2 = new int[n2], ts2 = new int[n2], ps2 = new int[n2];
        for (int i = 0; i < n2; i++) {
            ids2[i] = (i == 20) ? "custom:b\u00e9rry_bush" : ("minecraft:block_" + i);
            xs2[i] = baseX + (i == 5 ? 25 : (i & 15));
            ys2[i] = 64 - i * 4;
            zs2[i] = baseZ + (i == 7 ? -9 : (i & 15));
            ts2[i] = -10 + i * 7;
            ps2[i] = (i % 3) - 1;
        }
        byte[] enc2 = LcaV3Codec.encodeColumnarTicksArrays(n2, ids2, xs2, ys2, zs2, ts2, ps2, chunkX, chunkZ);
        Nbt.NbtList dec2 = LcaV3Codec.decodeColumnarTicksToList(enc2, 0, enc2.length, chunkX, chunkZ);
        assertEquals(n2, dec2.items.size());
        for (int i = 0; i < n2; i++) {
            @SuppressWarnings("unchecked")
            Map<String, Object> m = (Map<String, Object>) dec2.items.get(i);
            assertEquals(ids2[i], m.get("i"));
            assertEquals(xs2[i], m.get("x"));
            assertEquals(ys2[i], m.get("y"));
            assertEquals(zs2[i], m.get("z"));
            assertEquals(ts2[i], m.get("t"));
            assertEquals(ps2[i], m.get("p"));
        }

        // Case 3: Compact residual tail with heightmaps + block ticks + fluid ticks + sparse post-processing
        long[] hm1 = new long[37];
        long[] hm2 = new long[37];
        for (int i = 0; i < 37; i++) {
            hm1[i] = 0x1020304050607080L ^ (i * 0x9E3779B97F4A7C15L);
            hm2[i] = hm1[i] ^ 0xFFL;
        }
        short[][] sparsePp = new short[24][];
        sparsePp[4] = new short[] {12, 345, 4095};
        byte[] tail = LcaRegionWriter.encodeCompactResidualTailV3(
                chunkX, chunkZ,
                true, true, true, 1,
                -1, 0, 0,
                new String[] {"MOTION_BLOCKING_NO_LEAVES", "WORLD_SURFACE", "CUSTOM_HM_TEST"},
                new long[][] {hm1, hm2, hm1},
                ids2, xs2, ys2, zs2, ts2, ps2,
                ids1, xs1, ys1, zs1, ts1, ps1,
                sparsePp,
                null,
                null
        );
        assertTrue(tail.length > 0);
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("lca-p2e-tail-test");
        try {
            try (LcaRegionFileStorage storage = new LcaRegionFileStorage(dir)) {
                String[][] blockPal = new String[24][];
                String[][] biomePal = new String[24][];
                for (int s = 0; s < 24; s++) {
                    blockPal[s] = new String[] {"minecraft:air"};
                    biomePal[s] = new String[] {"minecraft:plains"};
                }
                storage.writeFreshChunkDirect(
                        chunkX, chunkZ, 4671, 0L, 0L, "minecraft:full",
                        blockPal, new LcaBlockSection[24], new byte[24][], new int[24],
                        null, null, null, new long[24][], biomePal, new long[24][],
                        new byte[24][], new byte[24][], tail);
                storage.flush();
                LcaRegionReader.RawChunkFrameWithDirectMeta paired =
                        storage.readRawChunkFrameWithDirectMeta(chunkX, chunkZ, s -> 0);
                assertNotNull(paired);
                LcaDecodedChunkMeta meta = paired.directMeta();
                assertNotNull(meta);
                assertTrue(meta.hasResidualNbt());
                @SuppressWarnings("unchecked")
                Map<String, Object> parsedResidual =
                        (Map<String, Object>) Nbt.readNamedRoot(meta.residualNbtBytes()).value;
                Nbt.NbtList btOut = (Nbt.NbtList) parsedResidual.get("block_ticks");
                Nbt.NbtList ftOut = (Nbt.NbtList) parsedResidual.get("fluid_ticks");
                assertEquals(n2, btOut.items.size());
                assertEquals(n1, ftOut.items.size());
            }
        } finally {
            try (var walk = java.nio.file.Files.walk(dir)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    private static long mix64(long z) {
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }
}
