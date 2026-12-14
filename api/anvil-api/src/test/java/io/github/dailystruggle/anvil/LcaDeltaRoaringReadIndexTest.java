package io.github.dailystruggle.anvil;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.HashMap;
import java.util.SplittableRandom;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies {@link LcaDeltaRoaringReadIndex} and lazy {@link LcaOffHeapSectionView} integration
 * across real {@code .mca} fixtures, high-cardinality palettes, endianness, and eviction invariants.
 */
final class LcaDeltaRoaringReadIndexTest {

    private static final int SECTION_VOXELS = LcaSectionCodec.SECTION_VOXELS;

    @Test
    @DisplayName("Lazy readIndex stays null on dominant-only octants, builds on first occupied read, and evicts cleanly")
    void lazyInitAndEvictionInvariants() {
        int[] voxels = new int[SECTION_VOXELS];
        Arrays.fill(voxels, 100);
        // Populate only octant 0 (x,y,z in 0..3) and octant 63 (x,y,z in 12..15) so middle octants are dominant-only
        for (int y = 0; y < 4; y++) {
            for (int z = 0; z < 4; z++) {
                for (int x = 0; x < 4; x++) {
                    int yzx = (y << 8) | (z << 4) | x;
                    voxels[yzx] = ((x + y + z) % 3 == 0) ? 200 : 100;
                }
            }
        }
        voxels[(15 << 8) | (15 << 4) | 15] = 300;

        LcaOffHeapSectionView view = encodeToOffHeapView(voxels, ByteOrder.BIG_ENDIAN);
        assertFalse(view.hasReadIndex(), "Unread section must not allocate R5b index");
        int baseFootprint = view.estimatedFootprintBytes();

        // Query a dominant-only octant (x=8, y=8, z=8 -> octant bit is 0 in octreeMask64)
        int domYzx = (8 << 8) | (8 << 4) | 8;
        assertEquals(100, view.getStateId(domYzx));
        assertEquals(0, view.queryVoxelOrdinal(domYzx));
        assertFalse(view.hasReadIndex(), "Dominant-only octant query must not trigger R5b build");
        assertEquals(baseFootprint, view.estimatedFootprintBytes());

        // Query an occupied octant -> triggers lazy R5b build
        assertEquals(200, view.getStateId(0));
        assertTrue(view.hasReadIndex(), "Occupied-octant query must lazily build R5b index");
        assertTrue(view.estimatedFootprintBytes() > baseFootprint);

        // Verify all 4,096 voxels match
        for (int yzx = 0; yzx < SECTION_VOXELS; yzx++) {
            assertEquals(voxels[yzx], view.getStateId(yzx), "Mismatch at yzx=" + yzx);
        }

        // Evict under memory pressure and verify transparent rebuild
        view.clearReadIndex();
        assertFalse(view.hasReadIndex());
        assertEquals(baseFootprint, view.estimatedFootprintBytes());
        assertEquals(300, view.getStateId((15 << 8) | (15 << 4) | 15));
        assertTrue(view.hasReadIndex());
    }

    @Test
    @DisplayName("High palette cardinality (mCount > 16, > 32, and > 127) and uniform minority words match 100%")
    void highCardinalityOverflowAndUniformWords() {
        int[] cardinalities = {18, 48, 140};
        SplittableRandom rng = new SplittableRandom(0x5EED_CAFE_1234L);

        for (int paletteSize : cardinalities) {
            int[] voxels = new int[SECTION_VOXELS];
            Arrays.fill(voxels, 1000);

            // Make octant 1 (H3 word 1) pure minority ordinal 1, and octant 2 pure high ordinal (paletteSize - 1)
            for (int yzx = 0; yzx < SECTION_VOXELS; yzx++) {
                int oct = LcaSectionCodec.YZX_TO_OCTANT6[yzx];
                if (oct == 1) {
                    voxels[yzx] = 1001;
                } else if (oct == 2) {
                    voxels[yzx] = 1000 + (paletteSize - 1);
                } else if (oct == 3 || oct == 4 || oct == 5) {
                    // Mix all minority states across octants 3..5
                    int ord = 1 + rng.nextInt(paletteSize - 1);
                    voxels[yzx] = 1000 + ord;
                } else if ((yzx & 31) == 7) {
                    voxels[yzx] = 1000 + 1 + ((yzx >>> 5) % (paletteSize - 1));
                }
            }

            // Ensure every palette state appears at least once
            for (int ord = 1; ord < paletteSize; ord++) {
                voxels[2048 + ord] = 1000 + ord;
            }

            for (ByteOrder order : new ByteOrder[]{ByteOrder.BIG_ENDIAN, ByteOrder.LITTLE_ENDIAN}) {
                LcaOffHeapSectionView view = encodeToOffHeapView(voxels, order);
                int[] expectedOrd = new int[SECTION_VOXELS];
                view.materializeOrdinals(expectedOrd);

                for (int yzx = 0; yzx < SECTION_VOXELS; yzx++) {
                    assertEquals(expectedOrd[yzx], view.queryVoxelOrdinal(yzx),
                            "Ordinal mismatch for paletteSize=" + paletteSize + " order=" + order + " yzx=" + yzx);
                    assertEquals(voxels[yzx], view.getStateId(yzx),
                            "State mismatch for paletteSize=" + paletteSize + " order=" + order + " yzx=" + yzx);
                }

                // Also test direct R5b build with both aggressive skip (minRuns=1) and no-skip (MAX_VALUE)
                LcaBlockSection.OffHeapSectionSlice slice = view.slice();
                if ((slice.blockMode() & 3) != LcaSectionCodec.BLOCK_MODE_FLAT_BITPACK) {
                    assertReadIndexWithThresholds(slice, view);
                }
            }
        }
    }

    @Test
    @DisplayName("Direct ByteBuffer endianness and all container tags (SINGLETON, BITMAP, DELTA_ARRAY, DELTA_RUN)")
    void endiannessAndContainerTagCoverage() {
        SplittableRandom rng = new SplittableRandom(0xBEEF_4242L);
        int[] voxels = new int[SECTION_VOXELS];
        Arrays.fill(voxels, 10);

        // State 11: single voxel (TAG_SINGLETON subTag 0)
        voxels[5] = 11;
        // State 12: short contiguous run (TAG_SINGLETON subTag 1)
        for (int i = 20; i < 35; i++) {
            voxels[i] = 12;
        }
        // State 13: two runs (TAG_SINGLETON subTag 3)
        for (int i = 100; i < 106; i++) {
            voxels[i] = 13;
        }
        for (int i = 120; i < 125; i++) {
            voxels[i] = 13;
        }
        // State 14: dense noisy checkerboard (triggers TAG_BITMAP)
        for (int i = 512; i < 1536; i += 2) {
            voxels[i] = 14;
        }
        // State 15: sparse isolated points (triggers TAG_DELTA_ARRAY)
        for (int i = 1600; i < 2400; i += 23) {
            voxels[i] = 15;
        }
        // State 16: many medium runs (triggers TAG_DELTA_RUN with >= 16 runs -> skip table)
        for (int i = 2500; i < 4000; i += 19) {
            for (int k = 0; k < 5 && i + k < SECTION_VOXELS; k++) {
                voxels[i + k] = 16;
            }
        }
        // State 17: random scattered runs
        for (int i = 0; i < 200; i++) {
            int pos = rng.nextInt(SECTION_VOXELS);
            if (voxels[pos] == 10) {
                voxels[pos] = 17;
            }
        }

        for (ByteOrder order : new ByteOrder[]{ByteOrder.BIG_ENDIAN, ByteOrder.LITTLE_ENDIAN}) {
            LcaOffHeapSectionView view = encodeToOffHeapView(voxels, order);
            for (int yzx = 0; yzx < SECTION_VOXELS; yzx++) {
                assertEquals(voxels[yzx], view.getStateId(yzx), "Mismatch at order=" + order + " yzx=" + yzx);
            }
            if ((view.slice().blockMode() & 3) != LcaSectionCodec.BLOCK_MODE_FLAT_BITPACK) {
                assertReadIndexWithThresholds(view.slice(), view);
            }
        }
    }

    @Test
    @DisplayName("100% bit-exactness across real Overworld, Nether, and End .mca -> LCA v3 Mode A fixtures")
    void realMcaFixturesBitExactParity() throws IOException {
        int totalSectionsVerified = 0;

        // 1. Bundled :anvil-api real .mca resources
        String[] bundled = {
                "/anvil/real/1_20_R1/r.0.0.mca",
                "/anvil/real/1_21_R1/r.0.0.mca",
                "/anvil/real/26_1_R1/r.0.0.mca",
                "/anvil/real/26_3_R1/r.0.0.mca"
        };
        for (String res : bundled) {
            try (InputStream in = LcaDeltaRoaringReadIndexTest.class.getResourceAsStream(res)) {
                if (in == null) {
                    continue;
                }
                Path tmp = Files.createTempFile("lca-r5b-res-", ".mca");
                try {
                    Files.write(tmp, in.readAllBytes());
                    totalSectionsVerified += verifyMcaFixture(tmp, 60);
                } finally {
                    Files.deleteIfExists(tmp);
                }
            }
        }

        // 2. Monorepo Overworld Mountain, Nether Lava, and End Void fixtures (when present)
        String[] monorepoFixtures = {
                "resource/LeafRTP/rtp-core/src/test/resources/fixtures/regions/overworld_mountain_r.0.0.mca",
                "resource/LeafRTP/rtp-core/src/test/resources/fixtures/regions/nether_lava_r.0.0.mca",
                "resource/LeafRTP/rtp-core/src/test/resources/fixtures/regions/end_void_r.0.0.mca"
        };
        for (String rel : monorepoFixtures) {
            Path p = resolveRepoPath(rel);
            if (p != null) {
                totalSectionsVerified += verifyMcaFixture(p, 80);
            }
        }

        assertTrue(totalSectionsVerified > 0, "Expected at least one real Delta-Roaring section verified");
    }

    @Test
    @DisplayName("R6 16-bit mixed ordinals (mCount > 255) and R5b cap fallback match 100%")
    void r6WideOrdinalsAndCapFallbackParity() {
        // 1. 270 distinct states placed sparsely in 12 mixed words -> fits in R6 with mixedOrdinals16
        int[] sparseWide = new int[SECTION_VOXELS];
        Arrays.fill(sparseWide, 5000);
        for (int ord = 1; ord <= 120; ord++) {
            // 120 distinct states spread across 60 words -> <= 120 pairs (< MAX_MIXED_BITMAP_PAIRS)
            int yzx = (ord * 31) & 4095;
            sparseWide[yzx] = 5000 + ord;
        }
        // Also test 265 states with 1 voxel each (180 in 180 pairs -> exceeds 192 only if > 192)
        int[] wide265 = new int[SECTION_VOXELS];
        Arrays.fill(wide265, 6000);
        for (int ord = 1; ord <= 265; ord++) {
            int yzx = (ord * 13) & 4095;
            wide265[yzx] = 6000 + ord;
        }
        for (int[] sample : new int[][]{sparseWide, wide265}) {
            LcaOffHeapSectionView view = encodeToOffHeapView(sample, ByteOrder.LITTLE_ENDIAN);
            int[] expected = new int[SECTION_VOXELS];
            view.materializeOrdinals(expected);
            for (int yzx = 0; yzx < SECTION_VOXELS; yzx++) {
                assertEquals(expected[yzx], view.queryVoxelOrdinal(yzx));
                assertEquals(sample[yzx], view.getStateId(yzx));
            }
            if ((view.slice().blockMode() & 3) != LcaSectionCodec.BLOCK_MODE_FLAT_BITPACK) {
                assertReadIndexWithThresholds(view.slice(), view);
            }
        }
    }

    private static final String[] BUNDLED_REAL_MCA_RESOURCES = {
            "/anvil/real/1_20_R1/r.0.0.mca",
            "/anvil/real/1_21_R1/r.0.0.mca",
            "/anvil/real/26_1_R1/r.0.0.mca",
            "/anvil/real/26_3_R1/r.0.0.mca",
            "/anvil/real/26_4_R1/r.0.0.mca"
    };

    @Test
    @DisplayName("Bundled :anvil-api real .mca R6 vs R5b coverage and query parity (standalone SDK path)")
    void bundledRealMcaR6VsR5bCoverageAndParity() throws IOException {
        java.util.ArrayList<LcaBlockSection.OffHeapSectionSlice> slices = new java.util.ArrayList<>();
        java.util.ArrayList<Integer> activeWordsList = new java.util.ArrayList<>();
        HashMap<String, Integer> idMap = new HashMap<>();
        Function<String, Integer> lookup =
                s -> idMap.computeIfAbsent(s, k -> k.equals("minecraft:air") ? 0 : idMap.size() + 1);
        collectBundledMcaBenchmarkSlices(150, lookup, slices, activeWordsList);
        assertFalse(slices.isEmpty(), "Expected bundled real .mca resources for standalone R6 coverage test");

        int covered = 0;
        SplittableRandom rng = new SplittableRandom(0x2026_1214L);
        for (int i = 0; i < slices.size(); i++) {
            LcaBlockSection.OffHeapSectionSlice sl = slices.get(i);
            int activeWords = activeWordsList.get(i);
            LcaDeltaRoaringReadIndex r6 = LcaDeltaRoaringReadIndex.build(
                    sl.slabBuf(), sl.payloadOffset(), sl.payloadLength(),
                    sl.containerOffsets(), activeWords);
            LcaDeltaRoaringReadIndex r5 = LcaDeltaRoaringReadIndex.buildWithMaxBitmapPairs(
                    sl.slabBuf(), sl.payloadOffset(), sl.payloadLength(),
                    sl.containerOffsets(), activeWords,
                    LcaDeltaRoaringReadIndex.DEFAULT_MIN_RUNS_FOR_SKIP, 0);
            if (r6.isInMemoryBitsets()) {
                covered++;
            }
            int limit = Math.max(1, activeWords << 6);
            for (int p = 0; p < 64; p++) {
                int idx = rng.nextInt(limit);
                int q6 = r6.queryOrdinalInMemory(idx);
                if (q6 < 0) {
                    q6 = r6.queryOrdinal(sl.slabBuf(), sl.payloadOffset(), sl.payloadLength(), sl.containerOffsets(), idx);
                }
                int q5 = r5.queryOrdinal(sl.slabBuf(), sl.payloadOffset(), sl.payloadLength(), sl.containerOffsets(), idx);
                assertEquals(q5, q6, "Standalone R6 vs R5b mismatch at sec=" + i + " idx=" + idx);
            }
        }
        double coveragePct = 100.0 * covered / slices.size();
        System.out.printf("[R6-Standalone] sections=%d r6Covered=%d (%.1f%%)%n", slices.size(), covered, coveragePct);
        assertTrue(coveragePct >= 90.0, "Expected >=90% of bundled real .mca sections covered by R6 bitsets, got " + coveragePct);
    }

    @Test
    @DisplayName("Real .mca Overworld/Nether/End R6 vs R5b coverage, heap footprint, and latency comparison")
    void realMcaR6VsR5bCoverageAndMicrobench() throws IOException {
        String[] monorepoFixtures = {
                "resource/LeafRTP/rtp-core/src/test/resources/fixtures/regions/overworld_mountain_r.0.0.mca",
                "resource/LeafRTP/rtp-core/src/test/resources/fixtures/regions/nether_lava_r.0.0.mca",
                "resource/LeafRTP/rtp-core/src/test/resources/fixtures/regions/end_void_r.0.0.mca"
        };
        java.util.ArrayList<LcaBlockSection.OffHeapSectionSlice> slices = new java.util.ArrayList<>();
        java.util.ArrayList<Integer> activeWordsList = new java.util.ArrayList<>();
        HashMap<String, Integer> idMap = new HashMap<>();
        Function<String, Integer> lookup =
                s -> idMap.computeIfAbsent(s, k -> k.equals("minecraft:air") ? 0 : idMap.size() + 1);

        for (String rel : monorepoFixtures) {
            Path p = resolveRepoPath(rel);
            if (p == null) {
                continue;
            }
            collectMcaBenchmarkSlices(Files.readAllBytes(p), 150, lookup, slices, activeWordsList);
        }
        if (slices.isEmpty()) {
            // Standalone SDK fallback (e.g. LeafSDK where resource/LeafRTP is absent)
            collectBundledMcaBenchmarkSlices(150, lookup, slices, activeWordsList);
        }
        assertFalse(slices.isEmpty(), "Expected real .mca fixtures for R6 benchmark");

        int n = slices.size();
        LcaDeltaRoaringReadIndex[] r6Idx = new LcaDeltaRoaringReadIndex[n];
        LcaDeltaRoaringReadIndex[] r5Idx = new LcaDeltaRoaringReadIndex[n];
        long r6Heap = 0L;
        long r5Heap = 0L;
        int r6Covered = 0;

        // Warmup build JIT before measuring steady-state build time
        for (int warm = 0; warm < 2; warm++) {
            for (int i = 0; i < n; i++) {
                LcaBlockSection.OffHeapSectionSlice sl = slices.get(i);
                r6Idx[i] = LcaDeltaRoaringReadIndex.build(
                        sl.slabBuf(), sl.payloadOffset(), sl.payloadLength(),
                        sl.containerOffsets(), activeWordsList.get(i));
                r5Idx[i] = LcaDeltaRoaringReadIndex.buildWithMaxBitmapPairs(
                        sl.slabBuf(), sl.payloadOffset(), sl.payloadLength(),
                        sl.containerOffsets(), activeWordsList.get(i),
                        LcaDeltaRoaringReadIndex.DEFAULT_MIN_RUNS_FOR_SKIP, 0);
            }
        }

        long t0 = System.nanoTime();
        for (int i = 0; i < n; i++) {
            LcaBlockSection.OffHeapSectionSlice sl = slices.get(i);
            r6Idx[i] = LcaDeltaRoaringReadIndex.build(
                    sl.slabBuf(), sl.payloadOffset(), sl.payloadLength(),
                    sl.containerOffsets(), activeWordsList.get(i));
            r6Heap += r6Idx[i].estimatedHeapBytes();
            if (r6Idx[i].isInMemoryBitsets()) {
                r6Covered++;
            }
        }
        long r6BuildNs = System.nanoTime() - t0;

        long t1 = System.nanoTime();
        for (int i = 0; i < n; i++) {
            LcaBlockSection.OffHeapSectionSlice sl = slices.get(i);
            r5Idx[i] = LcaDeltaRoaringReadIndex.buildWithMaxBitmapPairs(
                    sl.slabBuf(), sl.payloadOffset(), sl.payloadLength(),
                    sl.containerOffsets(), activeWordsList.get(i),
                    LcaDeltaRoaringReadIndex.DEFAULT_MIN_RUNS_FOR_SKIP, 0);
            r5Heap += r5Idx[i].estimatedHeapBytes();
        }
        long r5BuildNs = System.nanoTime() - t1;

        // Warmup + scattered random point queries across all sections (simulating 2,375 mobs)
        SplittableRandom rng = new SplittableRandom(0x2026_1211L);
        int probes = 200_000;
        int[] probeSec = new int[probes];
        int[] probeIdx = new int[probes];
        for (int i = 0; i < probes; i++) {
            int s = rng.nextInt(n);
            probeSec[i] = s;
            probeIdx[i] = rng.nextInt(Math.max(1, activeWordsList.get(s) << 6));
        }

        long sinkR6 = 0L;
        long sinkR5 = 0L;
        for (int iter = 0; iter < 3; iter++) {
            for (int i = 0; i < probes; i++) {
                int s = probeSec[i];
                int idx = probeIdx[i];
                LcaBlockSection.OffHeapSectionSlice sl = slices.get(s);
                int q6 = r6Idx[s].queryOrdinalInMemory(idx);
                if (q6 < 0) {
                    q6 = r6Idx[s].queryOrdinal(sl.slabBuf(), sl.payloadOffset(), sl.payloadLength(), sl.containerOffsets(), idx);
                }
                int q5 = r5Idx[s].queryOrdinal(sl.slabBuf(), sl.payloadOffset(), sl.payloadLength(), sl.containerOffsets(), idx);
                assertEquals(q5, q6, "R6 vs R5b mismatch at sec=" + s + " idx=" + idx);
                sinkR6 += q6;
                sinkR5 += q5;
            }
        }
        assertEquals(sinkR5, sinkR6);

        long q6Start = System.nanoTime();
        long sum6 = 0L;
        for (int i = 0; i < probes; i++) {
            int s = probeSec[i];
            int idx = probeIdx[i];
            int q6 = r6Idx[s].queryOrdinalInMemory(idx);
            if (q6 < 0) {
                LcaBlockSection.OffHeapSectionSlice sl = slices.get(s);
                q6 = r6Idx[s].queryOrdinal(sl.slabBuf(), sl.payloadOffset(), sl.payloadLength(), sl.containerOffsets(), idx);
            }
            sum6 += q6;
        }
        long q6Ns = System.nanoTime() - q6Start;

        long q5Start = System.nanoTime();
        long sum5 = 0L;
        for (int i = 0; i < probes; i++) {
            int s = probeSec[i];
            LcaBlockSection.OffHeapSectionSlice sl = slices.get(s);
            sum5 += r5Idx[s].queryOrdinal(sl.slabBuf(), sl.payloadOffset(), sl.payloadLength(), sl.containerOffsets(), probeIdx[i]);
        }
        long q5Ns = System.nanoTime() - q5Start;
        assertEquals(sum5, sum6);

        double r6CoveragePct = 100.0 * r6Covered / n;
        System.out.printf(
                "[R6-Bench] sections=%d r6Covered=%d (%.1f%%) avgHeap: R5b=%.1fB R6=%.1fB | build: R5b=%.2fus R6=%.2fus | randQuery: R5b=%.2fns R6=%.2fns (%.2fx)%n",
                n, r6Covered, r6CoveragePct,
                (double) r5Heap / n, (double) r6Heap / n,
                r5BuildNs / 1000.0 / n, r6BuildNs / 1000.0 / n,
                (double) q5Ns / probes, (double) q6Ns / probes,
                (double) q5Ns / Math.max(1L, q6Ns));

        assertTrue(r6CoveragePct >= 90.0, "Expected >=90% of real .mca sections covered by R6 bitsets, got " + r6CoveragePct);
    }

    private static Path resolveRepoPath(String relativeFromRoot) {
        Path direct = Path.of(relativeFromRoot);
        if (Files.exists(direct)) {
            return direct;
        }
        Path fromModule = Path.of("..", "..", relativeFromRoot);
        if (Files.exists(fromModule)) {
            return fromModule;
        }
        return null;
    }

    private static void collectBundledMcaBenchmarkSlices(
            int maxSectionsPerFixture,
            Function<String, Integer> lookup,
            java.util.List<LcaBlockSection.OffHeapSectionSlice> slices,
            java.util.List<Integer> activeWordsList) throws IOException {
        for (String res : BUNDLED_REAL_MCA_RESOURCES) {
            try (InputStream in = LcaDeltaRoaringReadIndexTest.class.getResourceAsStream(res)) {
                if (in == null) {
                    continue;
                }
                collectMcaBenchmarkSlices(in.readAllBytes(), maxSectionsPerFixture, lookup, slices, activeWordsList);
            }
        }
    }

    private static void collectMcaBenchmarkSlices(
            byte[] mcaBytes,
            int maxSections,
            Function<String, Integer> lookup,
            java.util.List<LcaBlockSection.OffHeapSectionSlice> slices,
            java.util.List<Integer> activeWordsList) throws IOException {
        byte[] lcaV3 = LcaRegionWriter.transcodeFromMcaWithVersion(
                mcaBytes, 0, 0, LcaRegionReader.LCA_FORMAT_VERSION_V3);
        Path tmpLca = Files.createTempFile("lca-r6-bench-", ".lca");
        Files.write(tmpLca, lcaV3);
        int addedFromFixture = 0;
        try (FileChannel ch = FileChannel.open(tmpLca, StandardOpenOption.READ)) {
            for (int rz = 0; rz < 32 && addedFromFixture < maxSections; rz++) {
                for (int rx = 0; rx < 32 && addedFromFixture < maxSections; rx++) {
                    LcaRegionReader.DirectOffHeapChunkView chunk =
                            LcaRegionReader.readDirectOffHeapChunkViewFromChannel(tmpLca, ch, rx, rz, lookup);
                    if (chunk == null) {
                        continue;
                    }
                    chunk.bind();
                    for (int s = 0; s < chunk.sectionCount() && addedFromFixture < maxSections; s++) {
                        LcaBlockSection.OffHeapSectionSlice slice = chunk.trySliceOffHeapSection(s);
                        if (slice == null
                                || slice.blockMode() == LcaSectionCodec.BLOCK_MODE_UNIFORM
                                || slice.blockMode() == LcaSectionCodec.BLOCK_MODE_FLAT_BITPACK
                                || slice.paletteRuntimeIds().length <= 1) {
                            continue;
                        }
                        int activeVoxels = computeActiveVoxels(slice.curveId() & 3, slice.octreeMask64());
                        slices.add(slice);
                        activeWordsList.add((activeVoxels + 63) >>> 6);
                        addedFromFixture++;
                    }
                }
            }
        } finally {
            Files.deleteIfExists(tmpLca);
        }
    }

    private static int verifyMcaFixture(Path mcaPath, int maxSections) throws IOException {
        byte[] mcaBytes = Files.readAllBytes(mcaPath);
        byte[] lcaV3 = LcaRegionWriter.transcodeFromMcaWithVersion(
                mcaBytes, 0, 0, LcaRegionReader.LCA_FORMAT_VERSION_V3);
        Path tmpLca = Files.createTempFile("lca-r5b-fixture-", ".lca");
        Files.write(tmpLca, lcaV3);

        HashMap<String, Integer> idMap = new HashMap<>();
        Function<String, Integer> lookup =
                s -> idMap.computeIfAbsent(s, k -> k.equals("minecraft:air") ? 0 : idMap.size() + 1);

        int verified = 0;
        try (FileChannel ch = FileChannel.open(tmpLca, StandardOpenOption.READ)) {
            for (int rz = 0; rz < 32 && verified < maxSections; rz++) {
                for (int rx = 0; rx < 32 && verified < maxSections; rx++) {
                    LcaRegionReader.DirectOffHeapChunkView chunk =
                            LcaRegionReader.readDirectOffHeapChunkViewFromChannel(tmpLca, ch, rx, rz, lookup);
                    if (chunk == null) {
                        continue;
                    }
                    chunk.bind();
                    int secCount = chunk.sectionCount();
                    for (int s = 0; s < secCount && verified < maxSections; s++) {
                        LcaBlockSection.OffHeapSectionSlice slice = chunk.trySliceOffHeapSection(s);
                        if (slice == null) {
                            continue;
                        }
                        if (slice.blockMode() == LcaSectionCodec.BLOCK_MODE_UNIFORM
                                || slice.blockMode() == LcaSectionCodec.BLOCK_MODE_FLAT_BITPACK
                                || slice.paletteRuntimeIds().length <= 1) {
                            continue;
                        }
                        LcaOffHeapSectionView view = new LcaOffHeapSectionView(slice);
                        int[] materializedOrd = new int[SECTION_VOXELS];
                        int[] materializedStates = new int[SECTION_VOXELS];
                        view.materializeOrdinals(materializedOrd);
                        view.materializeStateIds(materializedStates);

                        assertFalse(view.hasReadIndex(), "Materialize must not build lazy R5b index");
                        for (int yzx = 0; yzx < SECTION_VOXELS; yzx++) {
                            assertEquals(materializedOrd[yzx], view.queryVoxelOrdinal(yzx),
                                    "Fixture " + mcaPath.getFileName() + " chunk(" + rx + "," + rz + ") s=" + s + " yzx=" + yzx);
                            assertEquals(materializedStates[yzx], view.getStateId(yzx));
                        }
                        assertReadIndexWithThresholds(slice, view);
                        verified++;
                    }
                }
            }
        } finally {
            Files.deleteIfExists(tmpLca);
        }
        return verified;
    }

    private static void assertReadIndexWithThresholds(
            LcaBlockSection.OffHeapSectionSlice slice,
            LcaOffHeapSectionView view) {
        int curveId = slice.curveId() & 3;
        long octreeMask = slice.octreeMask64();
        int activeVoxels = computeActiveVoxels(curveId, octreeMask);
        int activeWords = (activeVoxels + 63) >>> 6;

        int[] thresholds = {1, LcaDeltaRoaringReadIndex.DEFAULT_MIN_RUNS_FOR_SKIP, Integer.MAX_VALUE};
        int[] materializedOrd = new int[SECTION_VOXELS];
        view.materializeOrdinals(materializedOrd);

        for (int threshold : thresholds) {
            for (int maxPairs : new int[]{LcaDeltaRoaringReadIndex.MAX_MIXED_BITMAP_PAIRS, 0}) {
                LcaDeltaRoaringReadIndex idx = LcaDeltaRoaringReadIndex.buildWithMaxBitmapPairs(
                        slice.slabBuf(),
                        slice.payloadOffset(),
                        slice.payloadLength(),
                        slice.containerOffsets(),
                        activeWords,
                        threshold,
                        maxPairs);
                assertTrue(idx.estimatedHeapBytes() > 0);
                assertEquals(activeWords, idx.activeWords());
                if (maxPairs == 0) {
                    assertFalse(idx.isInMemoryBitsets());
                }

                // Verify decodeActiveWord64 & decodeActiveWord64Ordinals for every active word
                int[] out64 = new int[64];
                byte[] outOrd64 = new byte[64];
                boolean bytePalette = slice.paletteRuntimeIds().length <= 255;
                for (int w = 0; w < activeWords; w++) {
                    idx.decodeActiveWord64(
                            slice.slabBuf(),
                            slice.payloadOffset(),
                            slice.payloadLength(),
                            slice.containerOffsets(),
                            w,
                            slice.paletteRuntimeIds(),
                            out64);
                    if (bytePalette) {
                        idx.decodeActiveWord64Ordinals(
                                slice.slabBuf(),
                                slice.payloadOffset(),
                                slice.payloadLength(),
                                slice.containerOffsets(),
                                w,
                                outOrd64,
                                0);
                    }
                    int wordLo = w << 6;
                    for (int b = 0; b < 64; b++) {
                        int activeIdx = wordLo + b;
                        int ord = idx.queryOrdinal(
                                slice.slabBuf(),
                                slice.payloadOffset(),
                                slice.payloadLength(),
                                slice.containerOffsets(),
                                activeIdx);
                        int memOrd = idx.queryOrdinalInMemory(activeIdx);
                        if (idx.isInMemoryBitsets()) {
                            assertEquals(ord, memOrd, "queryOrdinalInMemory mismatch at w=" + w + " b=" + b);
                        } else {
                            assertTrue(memOrd == -1 || memOrd == ord);
                        }
                        assertEquals(slice.paletteRuntimeIds()[ord], out64[b],
                                "decodeActiveWord64 mismatch at w=" + w + " b=" + b + " threshold=" + threshold);
                        if (bytePalette) {
                            assertEquals(ord, outOrd64[b] & 0xFF,
                                    "decodeActiveWord64Ordinals mismatch at w=" + w + " b=" + b);
                        }
                    }
                }
            }
        }
    }

    private static int computeActiveVoxels(int curveId, long octreeMask64) {
        if (octreeMask64 == -1L || octreeMask64 == 0L) {
            return SECTION_VOXELS;
        }
        if (curveId == LcaSectionCodec.CURVE_H3) {
            return Long.bitCount(octreeMask64) << 6;
        }
        if (curveId == LcaSectionCodec.CURVE_YZX || curveId == LcaSectionCodec.CURVE_Y_H2) {
            int sCount = 0;
            for (int octY = 0; octY < 4; octY++) {
                if (((octreeMask64 >>> (octY << 4)) & 0xFFFFL) != 0L) {
                    sCount++;
                }
            }
            if (sCount > 0 && sCount < 4) {
                return sCount << 10;
            }
        }
        return SECTION_VOXELS;
    }

    private static LcaOffHeapSectionView encodeToOffHeapView(int[] voxels, ByteOrder order) {
        LcaBlockSection encoded = LcaBlockSection.encodeFromRuntimeVoxels(voxels);
        byte[] payload = encoded.blockPayloadRaw();
        ByteBuffer direct = ByteBuffer.allocateDirect(payload.length + 16).order(order);
        direct.position(8);
        direct.put(payload);
        try {
            LcaBlockSection.OffHeapSectionSlice slice = LcaBlockSection.validateAndSlicePayloadFromBuffer(
                    direct,
                    8,
                    8 + payload.length,
                    encoded.curveId(),
                    encoded.blockMode(),
                    encoded.octreeMask64(),
                    encoded.paletteRuntimeIds(),
                    null);
            return new LcaOffHeapSectionView(slice);
        } catch (CorruptRegionEntryException ex) {
            throw new AssertionError("Failed to slice freshly encoded Mode A payload", ex);
        }
    }
}
