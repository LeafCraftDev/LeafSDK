package io.github.dailystruggle.anvil;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Random;
import java.util.function.Function;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Verifies exact bit-for-bit parity of {@link LcaBlockSection} direct queries, container
 * header counting, selective coordinate emission, materialization, and {@link RawChunkFrameSnapshot}
 * extraction across all standard LCA Mode A curves and container tags.
 *
 * @governedBy anvil-api-ADR-003
 * @governedBy ADR-115
 * @trace REQ-RTP-S-004
 * @trace REQ-RTP-S-005
 */
class LcaBlockSectionTest {

    private static void assertSectionMatchesVoxels(LcaBlockSection sec, int[] expected) {
        assertNotNull(sec);
        assertEquals(4096, expected.length);

        // 1. Direct queryVoxelRuntimeId parity on all 4,096 voxels
        for (int yzx = 0; yzx < 4096; yzx++) {
            assertEquals(expected[yzx], sec.queryVoxelRuntimeId(yzx), "Mismatch at yzx=" + yzx);
        }

        // 2. countOrdinals parity (zero 4,096 unpack)
        int[] counts = new int[sec.paletteLength()];
        sec.countOrdinals(counts);
        int[] expectedCounts = new int[sec.paletteLength()];
        int totalCount = 0;
        for (int i = 0; i < counts.length; i++) {
            totalCount += counts[i];
        }
        assertEquals(4096, totalCount);
        for (int yzx = 0; yzx < 4096; yzx++) {
            int ord = sec.queryVoxelOrdinal(yzx);
            expectedCounts[ord]++;
        }
        assertArrayEquals(expectedCounts, counts, "countOrdinals mismatch");

        // 3. materializeOrdinals parity
        int[] mat = new int[4096];
        sec.materializeOrdinals(mat);
        for (int yzx = 0; yzx < 4096; yzx++) {
            assertEquals(expected[yzx], sec.paletteRuntimeId(mat[yzx]), "materialize mismatch at yzx=" + yzx);
        }

        // 4. forEachMatchingCoordinate parity for minority-only predicate (e.g. randomly ticking)
        boolean[] minorityPred = new boolean[sec.paletteLength()];
        for (int p = 1; p < minorityPred.length; p += 2) {
            minorityPred[p] = true;
        }
        BitSet actualMinorityCoords = new BitSet(4096);
        sec.forEachMatchingCoordinate(minorityPred, actualMinorityCoords::set);
        BitSet expectedMinorityCoords = new BitSet(4096);
        for (int yzx = 0; yzx < 4096; yzx++) {
            int ord = mat[yzx];
            if (minorityPred[ord]) {
                expectedMinorityCoords.set(yzx);
            }
        }
        assertEquals(expectedMinorityCoords, actualMinorityCoords, "Minority forEachMatchingCoordinate mismatch");

        // 5. forEachMatchingCoordinate parity when majority ordinal 0 also matches
        boolean[] majorityPred = new boolean[sec.paletteLength()];
        majorityPred[0] = true;
        BitSet actualMajCoords = new BitSet(4096);
        sec.forEachMatchingCoordinate(majorityPred, actualMajCoords::set);
        BitSet expectedMajCoords = new BitSet(4096);
        for (int yzx = 0; yzx < 4096; yzx++) {
            if (mat[yzx] == 0) {
                expectedMajCoords.set(yzx);
            }
        }
        assertEquals(expectedMajCoords, actualMajCoords, "Majority forEachMatchingCoordinate mismatch");
    }

    @Test
    @DisplayName("encodeFromRuntimeVoxels covers uniform, sparse singletons, runs, delta-arrays, bitmaps, and dense flat fallback")
    void encodeAndQueryAllModeAPatterns() {
        // Uniform -> null
        int[] uniform = new int[4096];
        Arrays.fill(uniform, 42);
        assertNull(LcaBlockSection.encodeFromRuntimeVoxels(uniform));

        // Pattern A: Sparse terrain with singletons, two-runs, short runs, and octant compaction
        int[] sparse = new int[4096];
        Arrays.fill(sparse, 10);
        sparse[5] = 20; // singleton
        for (int i = 100; i < 112; i++) sparse[i] = 30; // single run
        for (int i = 300; i < 305; i++) sparse[i] = 40; // two-run
        for (int i = 320; i < 326; i++) sparse[i] = 40;
        for (int i = 0; i < 40; i++) sparse[1024 + i * 7] = 50; // delta array
        LcaBlockSection secA = LcaBlockSection.encodeFromRuntimeVoxels(sparse);
        assertSectionMatchesVoxels(secA, sparse);
        assertTrue(secA.payloadByteLength() < 256, "Sparse Mode A payload must stay compact: " + secA.payloadByteLength());

        // Pattern B: Layered Overworld surface (10 states, full octree mask, Delta-Roaring + runs + bitmaps)
        int[] surface = new int[4096];
        Random rng = new Random(0x5EED1234L);
        for (int y = 0; y < 16; y++) {
            for (int z = 0; z < 16; z++) {
                for (int x = 0; x < 16; x++) {
                    int yzx = (y << 8) | (z << 4) | x;
                    if (y < 6) surface[yzx] = 1; // stone
                    else if (y < 9) surface[yzx] = (rng.nextInt(8) == 0) ? 4 : 2; // dirt + gravel
                    else if (y == 9) surface[yzx] = 3; // grass_block
                    else if (y == 10 && rng.nextInt(5) == 0) surface[yzx] = 5 + rng.nextInt(4); // flowers/grass
                    else surface[yzx] = 0; // air
                }
            }
        }
        LcaBlockSection secB = LcaBlockSection.encodeFromRuntimeVoxels(surface);
        assertSectionMatchesVoxels(secB, surface);
        assertTrue(secB.payloadByteLength() < 1200, "Layered surface Mode A payload should beat flat 4-bit (2048 B): " + secB.payloadByteLength());

        // Pattern C: High-entropy random 16-state noise (triggers BLOCK_MODE_FLAT_BITPACK ceiling)
        int[] noisy = new int[4096];
        for (int i = 0; i < 4096; i++) {
            noisy[i] = 100 + rng.nextInt(16);
        }
        LcaBlockSection secC = LcaBlockSection.encodeFromRuntimeVoxels(noisy);
        assertSectionMatchesVoxels(secC, noisy);
        assertEquals(LcaSectionCodec.BLOCK_MODE_FLAT_BITPACK, secC.blockMode());
        assertEquals(4, secC.flatBits());
        assertEquals(2048, secC.payloadByteLength());

        // Pattern D: >32 distinct states (exercises hash-table palette builder)
        int[] highCard = new int[4096];
        Arrays.fill(highCard, 1);
        for (int i = 0; i < 64; i++) {
            highCard[i * 19] = 1000 + i;
        }
        LcaBlockSection secD = LcaBlockSection.encodeFromRuntimeVoxels(highCard);
        assertSectionMatchesVoxels(secD, highCard);
    }

    @Test
    @DisplayName("RawChunkFrameSnapshot#tryExtractBlockSection reads standard Mode A .lca disk sections with zero disk bloat")
    void rawChunkFrameSnapshotExtractsStandardModeADiskSection(@TempDir Path tempDir) throws Exception {
        Path regionDir = tempDir.resolve("mode_a_direct_extract");
        Files.createDirectories(regionDir);

        // Build a chunk with a realistic non-uniform layered section (4 states)
        LinkedHashMap<String, Object> root = new LinkedHashMap<>();
        root.put("DataVersion", 4189);
        root.put("xPos", 0);
        root.put("zPos", 0);
        root.put("yPos", -4);
        root.put("Status", "minecraft:full");
        root.put("LastUpdate", 10L);
        root.put("InhabitedTime", 5L);

        List<LinkedHashMap<String, Object>> palette = new ArrayList<>();
        String[] names = {"minecraft:stone", "minecraft:dirt", "minecraft:grass_block", "minecraft:air"};
        for (String name : names) {
            LinkedHashMap<String, Object> entry = new LinkedHashMap<>();
            entry.put("Name", name);
            palette.add(entry);
        }
        int[] expectedRuntime = new int[4096];
        int[] ordinals = new int[4096];
        for (int y = 0; y < 16; y++) {
            for (int z = 0; z < 16; z++) {
                for (int x = 0; x < 16; x++) {
                    int yzx = (y << 8) | (z << 4) | x;
                    int ord = y < 10 ? 0 : (y < 12 ? 1 : (y == 12 ? 2 : 3));
                    ordinals[yzx] = ord;
                    expectedRuntime[yzx] = ord + 100;
                }
            }
        }
        long[] packedLongs = LcaSectionCodec.packBlockLongs(ordinals, 4);
        LinkedHashMap<String, Object> blockStates = new LinkedHashMap<>();
        blockStates.put("palette", palette);
        blockStates.put("data", packedLongs);

        LinkedHashMap<String, Object> sec0 = new LinkedHashMap<>();
        sec0.put("Y", (byte) 0);
        sec0.put("block_states", blockStates);
        root.put("sections", List.of(sec0));

        Function<String, Integer> lookup = name -> switch (name) {
            case "minecraft:stone" -> 100;
            case "minecraft:dirt" -> 101;
            case "minecraft:grass_block" -> 102;
            case "minecraft:air" -> 103;
            default -> 0;
        };

        try (LcaRegionFileStorage storage = new LcaRegionFileStorage(regionDir)) {
            assertFalse(storage.isDirectFlatBitPack());
            storage.writeChunkNbtBytes(0, 0, Nbt.writeNamedRoot("", root));
            RawChunkFrameSnapshot snap = storage.readRawChunkFrame(0, 0, lookup);
            assertNotNull(snap);

            int secIdx = 0 - snap.minSectionY();
            LcaBlockSection extracted = snap.tryExtractBlockSection(secIdx, lookup);
            assertSectionMatchesVoxels(extracted, expectedRuntime);
            assertNotEquals(LcaSectionCodec.BLOCK_MODE_FLAT_BITPACK, extracted.blockMode(),
                    "Standard Mode A should encode layered terrain with Delta-Roaring, not FlatBitPack");
            assertTrue(extracted.payloadByteLength() < 128,
                    "Layered section should compress to < 128 B in Mode A, got " + extracted.payloadByteLength());
        }
    }

    @Test
    @DisplayName("Direct SWAR Gray-plane light decoding matches reference decoder bit-for-bit across gradients and refCodes")
    void directSwarGrayPlaneLightDecodingMatchesBitForBit(@TempDir Path tempDir) throws Exception {
        Path regionDir = tempDir.resolve("gray_plane_swar");
        Files.createDirectories(regionDir);

        LinkedHashMap<String, Object> root = new LinkedHashMap<>();
        root.put("DataVersion", 4189);
        root.put("xPos", 0);
        root.put("zPos", 0);
        root.put("yPos", -4);
        root.put("Status", "minecraft:full");
        root.put("LastUpdate", 10L);
        root.put("InhabitedTime", 5L);

        List<LinkedHashMap<String, Object>> palette = new ArrayList<>();
        LinkedHashMap<String, Object> stone = new LinkedHashMap<>();
        stone.put("Name", "minecraft:stone");
        palette.add(stone);
        LinkedHashMap<String, Object> blockStates = new LinkedHashMap<>();
        blockStates.put("palette", palette);

        // 4 distinct lighting patterns that trigger mode=1 refCode=0/1/2, split62, all-1s (0xFF), and single-run planes
        byte[][] expectedSky = new byte[4][2048];
        byte[][] expectedBlk = new byte[4][2048];
        Random rng = new Random(0xC0FFEE42L);
        List<LinkedHashMap<String, Object>> sections = new ArrayList<>();
        for (int s = 0; s < 4; s++) {
            for (int y = 0; y < 16; y++) {
                for (int z = 0; z < 16; z++) {
                    for (int x = 0; x < 16; x++) {
                        int yzx = (y << 8) | (z << 4) | x;
                        int skyNib = switch (s) {
                            case 0 -> Math.min(15, Math.max(0, y)); // smooth vertical gradient (triggers refCode=1/2)
                            case 1 -> (y >= 8) ? 15 : Math.max(0, 15 - (8 - y) * 2 - (x >> 2)); // cave mouth gradient
                            case 2 -> ((x + z) < 16) ? 14 : 6; // high-value plateau (all-1s plane 3 + refCode=1/2)
                            default -> (y == 5 && x > 4 && x < 12) ? 12 : ((y > 5) ? 15 : rng.nextInt(4));
                        };
                        int blkNib = switch (s) {
                            case 0 -> Math.max(0, 14 - Math.abs(x - 8) - Math.abs(z - 8) - Math.abs(y - 8)); // torch falloff
                            case 1 -> (y < 4) ? 15 : ((y < 8) ? 7 : 0); // lava pool glow
                            case 2 -> (x & 1) == 0 ? 11 : 10; // alternating Gray bit 0 with shared upper planes
                            default -> Math.max(0, 15 - ((x + y + z) >> 1));
                        };
                        int byteIdx = yzx >>> 1;
                        if ((yzx & 1) == 0) {
                            expectedSky[s][byteIdx] = (byte) ((expectedSky[s][byteIdx] & 0xF0) | (skyNib & 0x0F));
                            expectedBlk[s][byteIdx] = (byte) ((expectedBlk[s][byteIdx] & 0xF0) | (blkNib & 0x0F));
                        } else {
                            expectedSky[s][byteIdx] = (byte) ((expectedSky[s][byteIdx] & 0x0F) | ((skyNib & 0x0F) << 4));
                            expectedBlk[s][byteIdx] = (byte) ((expectedBlk[s][byteIdx] & 0x0F) | ((blkNib & 0x0F) << 4));
                        }
                    }
                }
            }
            LinkedHashMap<String, Object> sec = new LinkedHashMap<>();
            sec.put("Y", (byte) s);
            sec.put("block_states", blockStates);
            sec.put("SkyLight", expectedSky[s]);
            sec.put("BlockLight", expectedBlk[s]);
            sections.add(sec);
        }
        root.put("sections", sections);

        try (LcaRegionFileStorage storage = new LcaRegionFileStorage(regionDir)) {
            storage.writeChunkNbtBytes(0, 0, Nbt.writeNamedRoot("", root));
            LcaRegionReader.DeferredChunkSlab slab = storage.readDeferredChunkSlab(0, 0, name -> 1);
            assertNotNull(slab);
            LcaDecodedChunkMeta meta = slab.decodeToDirectMeta().directMeta();
            assertNotNull(meta);
            for (int s = 0; s < 4; s++) {
                LcaDecodedChunkMeta.DecodedSectionMeta decSec = null;
                for (LcaDecodedChunkMeta.DecodedSectionMeta candidate : meta.sections()) {
                    if (candidate.sectionY() == s) {
                        decSec = candidate;
                        break;
                    }
                }
                assertNotNull(decSec, "Missing decoded section Y=" + s);
                assertEquals(LcaDecodedChunkMeta.LIGHT_ARRAY, decSec.skyLightKind());
                assertEquals(LcaDecodedChunkMeta.LIGHT_ARRAY, decSec.blockLightKind());
                assertArrayEquals(expectedSky[s], decSec.skyLightBytes(), "SkyLight mismatch at section Y=" + s);
                assertArrayEquals(expectedBlk[s], decSec.blockLightBytes(), "BlockLight mismatch at section Y=" + s);
            }
        }
    }

    @Test
    @DisplayName("ThreadLocal 4-slot L1 ordinal cache preserves exact parity across alternating pairs and slot eviction")
    void threadLocalReadCacheMaintainsParityAcrossAlternatingPairsAndEviction() {
        int[][] expected = new int[6][4096];
        LcaBlockSection[] sections = new LcaBlockSection[6];
        Random rng = new Random(0x13579BDF0L);
        for (int s = 0; s < 6; s++) {
            for (int y = 0; y < 16; y++) {
                for (int z = 0; z < 16; z++) {
                    for (int x = 0; x < 16; x++) {
                        int yzx = (y << 8) | (z << 4) | x;
                        expected[s][yzx] = (y < 6 + (s % 4)) ? 10 : ((rng.nextInt(11) == 0) ? (20 + (s * 3) + rng.nextInt(5)) : 11);
                    }
                }
            }
            sections[s] = LcaBlockSection.encodeFromRuntimeVoxels(expected[s]);
            assertNotNull(sections[s]);
            assertNotEquals(LcaSectionCodec.BLOCK_MODE_FLAT_BITPACK, sections[s].blockMode());
        }

        // Simulate Starlight checkChunkEdge alternating across adjacent pairs (0,1), (2,3), (4,5) -> triggers promotion + eviction
        for (int pair = 0; pair < 3; pair++) {
            int a = pair * 2;
            int b = a + 1;
            for (int yzx = 0; yzx < 4096; yzx++) {
                assertEquals(expected[a][yzx], sections[a].queryVoxelRuntimeId(yzx), "Pair A mismatch s=" + a + " yzx=" + yzx);
                assertEquals(expected[b][yzx], sections[b].queryVoxelRuntimeId(yzx), "Pair B mismatch s=" + b + " yzx=" + yzx);
            }
        }
        // Re-query evicted section 0 to verify clean re-promotion
        for (int yzx = 0; yzx < 4096; yzx += 17) {
            assertEquals(expected[0][yzx], sections[0].queryVoxelRuntimeId(yzx));
        }
        LcaBlockSection.clearThreadLocalScratch();
        LcaSectionBacking.clearThreadLocalScratch();
        LcaSectionCodec.clearThreadLocalScratch();
        assertEquals(expected[0][0], sections[0].queryVoxelRuntimeId(0));
    }

    @Test
    @DisplayName("toWireSectionFrameBytes and encodeFlatBitpackFromSimpleBitStorage round-trip all bit widths and fail closed")
    void toWireAndEncodeFlatBitpackFromSimpleBitStorageParity() {
        // Empty palette guard
        assertThrows(
                IllegalArgumentException.class,
                () -> new LcaBlockSection(
                        LcaSectionCodec.CURVE_YZX,
                        LcaSectionCodec.BLOCK_MODE_FLAT_BITPACK,
                        1,
                        0L,
                        new int[0],
                        new byte[512],
                        null));

        // Fail-closed guards on encodeFlatBitpackFromSimpleBitStorage
        assertNull(LcaBlockSection.encodeFlatBitpackFromSimpleBitStorage(null, 4, new long[256]));
        assertNull(LcaBlockSection.encodeFlatBitpackFromSimpleBitStorage(new int[] {1, 2}, 4, null));
        assertNull(LcaBlockSection.encodeFlatBitpackFromSimpleBitStorage(new int[] {1}, 4, new long[256]));
        assertNull(LcaBlockSection.encodeFlatBitpackFromSimpleBitStorage(new int[257], 4, new long[256]));
        assertNull(LcaBlockSection.encodeFlatBitpackFromSimpleBitStorage(new int[] {1, 2}, 3, new long[256]));
        assertNull(LcaBlockSection.encodeFlatBitpackFromSimpleBitStorage(new int[] {1, 2}, 9, new long[512]));
        assertNull(LcaBlockSection.encodeFlatBitpackFromSimpleBitStorage(new int[] {1, 2}, 4, new long[10]));
        assertNull(LcaBlockSection.encodeFlatBitpackFromSimpleBitStorage(new int[] {-1, 2}, 4, new long[256]));
        assertNull(LcaBlockSection.encodeFlatBitpackFromSimpleBitStorage(
                new int[] {1, LcaSectionBacking.MAX_STATE_ID_19 + 1}, 4, new long[256]));

        // Cover storageBits=4->flatBits=1,2,3,4; storageBits=5->5; storageBits=6->6; storageBits=7->7; storageBits=8->8
        int[][] configs = {
            {4, 2},   // flatBits=1 (repack)
            {4, 4},   // flatBits=2 (repack)
            {4, 7},   // flatBits=3 (repack, cross-byte)
            {4, 12},  // flatBits=4 (1:1 fast path with palLen < 16 check)
            {4, 16},  // flatBits=4 (1:1 fast path with palLen == 16)
            {5, 20},  // flatBits=5 (repack, cross-byte)
            {6, 40},  // flatBits=6 (repack, cross-byte)
            {7, 80},  // flatBits=7 (repack, cross-byte)
            {8, 160}  // flatBits=8 (1:1 fast path)
        };
        Random rng = new Random(0xC0FFEE42L);
        for (int[] cfg : configs) {
            int storageBits = cfg[0];
            int palLen = cfg[1];
            int[] palette = new int[palLen];
            for (int i = 0; i < palLen; i++) {
                palette[i] = 100 + i * 3;
            }
            int entriesPerLong = 64 / storageBits;
            int expectedLongs = (4096 + entriesPerLong - 1) / entriesPerLong;
            long[] storageRaw = new long[expectedLongs];
            int[] expectedVoxels = new int[4096];
            for (int v = 0; v < 4096; v++) {
                // Leave first 256 voxels as ordinal 0 to exercise word == 0L skip branches
                int ord = (v < 256) ? 0 : rng.nextInt(palLen);
                expectedVoxels[v] = palette[ord];
                int longIdx = v / entriesPerLong;
                int bitIdx = (v % entriesPerLong) * storageBits;
                storageRaw[longIdx] |= ((long) ord) << bitIdx;
            }
            byte[] wire = LcaBlockSection.encodeFlatBitpackFromSimpleBitStorage(palette, storageBits, storageRaw);
            assertNotNull(wire, "Failed for storageBits=" + storageBits + " palLen=" + palLen);

            int[] identityMap = new int[100 + palLen * 3 + 1];
            for (int i = 0; i < identityMap.length; i++) {
                identityMap[i] = i;
            }
            LcaBlockSection parsed =
                    LcaBlockSection.tryExtractFromChunkFrame(wire, 0, wire.length, identityMap);
            assertNotNull(parsed, "Parse failed for storageBits=" + storageBits + " palLen=" + palLen);
            assertEquals(LcaSectionCodec.BLOCK_MODE_FLAT_BITPACK, parsed.blockMode());
            assertEquals(palette[0], parsed.majorityRuntimeId());
            assertSectionMatchesVoxels(parsed, expectedVoxels);

            // toWireSectionFrameBytes round-trip
            byte[] rewired = parsed.toWireSectionFrameBytes();
            assertArrayEquals(wire, rewired);

            // Out-of-range ordinal inside storageRaw must fail closed with null
            if (palLen < (1 << storageBits)) {
                long[] badRaw = Arrays.copyOf(storageRaw, storageRaw.length);
                badRaw[badRaw.length - 1] |= ((long) palLen);
                assertNull(
                        LcaBlockSection.encodeFlatBitpackFromSimpleBitStorage(palette, storageBits, badRaw),
                        "Out-of-range ordinal must return null for storageBits=" + storageBits + " palLen=" + palLen);
            }
        }
    }

    @Test
    @DisplayName("toWireSectionFrameBytes, validation guards, and all container tags maintain exact parity")
    void toWireValidationAndContainerEdgeCases() {
        // Build a Delta-Roaring section with multiple container types (singleton, long run, two-run, delta-array, bitmap)
        int[] voxels = new int[4096];
        Arrays.fill(voxels, 10);
        voxels[3] = 20; // singleton
        for (int i = 20; i < 300; i++) voxels[i] = 30; // long run (>257 -> subTag 2)
        for (int i = 400; i < 406; i++) voxels[i] = 40; // two-run with wide gap (>=240)
        for (int i = 700; i < 705; i++) voxels[i] = 40;
        for (int i = 0; i < 900; i += 2) voxels[1024 + i] = 50; // dense bitmap / delta-run
        for (int i = 0; i < 35; i++) voxels[2100 + i * 19] = 60; // delta-array
        LcaBlockSection sec = LcaBlockSection.encodeFromRuntimeVoxels(voxels);
        assertNotNull(sec);
        assertSectionMatchesVoxels(sec, voxels);

        // toWireSectionFrameBytes round-trip for Delta-Roaring
        byte[] wire = sec.toWireSectionFrameBytes();
        int[] idMap = new int[100];
        for (int i = 0; i < idMap.length; i++) idMap[i] = i;
        LcaBlockSection roundTripped =
                LcaBlockSection.tryExtractFromChunkFrame(wire, 0, wire.length, idMap);
        assertNotNull(roundTripped);
        assertSectionMatchesVoxels(roundTripped, voxels);

        // Validation guards on countOrdinals / materializeOrdinals / forEachMatchingCoordinate
        assertThrows(IllegalArgumentException.class, () -> sec.countOrdinals(null));
        assertThrows(IllegalArgumentException.class, () -> sec.countOrdinals(new int[1]));
        assertThrows(IllegalArgumentException.class, () -> sec.materializeOrdinals(null));
        assertThrows(IllegalArgumentException.class, () -> sec.materializeOrdinals(new int[100]));
        List<Integer> emitted = new ArrayList<>();
        sec.forEachMatchingCoordinate(new boolean[1], emitted::add); // shorter than palette -> no-op
        assertTrue(emitted.isEmpty());
        sec.forEachMatchingCoordinate(new boolean[sec.paletteLength()], emitted::add); // all false -> no-op
        assertTrue(emitted.isEmpty());

        // Direct hand-crafted FLAT_BITPACK section with 3-bit packing to exercise tail bytes in readFlatOrdinal
        byte[] flat3 = new byte[1536];
        int[] pal3 = {10, 11, 12, 13, 14};
        LcaBlockSection flatSec3 = new LcaBlockSection(
                LcaSectionCodec.CURVE_YZX,
                LcaSectionCodec.BLOCK_MODE_FLAT_BITPACK,
                3,
                -1L,
                pal3,
                flat3,
                null);
        assertEquals(10, flatSec3.queryVoxelRuntimeId(4095));
        int[] counts3 = new int[5];
        flatSec3.countOrdinals(counts3);
        assertEquals(4096, counts3[0]);
    }

    @Test
    @DisplayName("Array-bearing records implement deep value equality, hashCode, and readable toString")
    void arrayBearingRecordEqualityAndRawChunkFrameSnapshotEdgeCases() {
        // RawChunkFrameSnapshot.FlatBitPackSection
        RawChunkFrameSnapshot.FlatBitPackSection f1 =
                new RawChunkFrameSnapshot.FlatBitPackSection(new int[] {1, 2}, 4, new byte[] {3, 4});
        RawChunkFrameSnapshot.FlatBitPackSection f2 =
                new RawChunkFrameSnapshot.FlatBitPackSection(new int[] {1, 2}, 4, new byte[] {3, 4});
        RawChunkFrameSnapshot.FlatBitPackSection f3 =
                new RawChunkFrameSnapshot.FlatBitPackSection(new int[] {1, 3}, 4, new byte[] {3, 4});
        RawChunkFrameSnapshot.FlatBitPackSection f4 =
                new RawChunkFrameSnapshot.FlatBitPackSection(new int[] {1, 2}, 8, new byte[] {3, 4});
        RawChunkFrameSnapshot.FlatBitPackSection f5 =
                new RawChunkFrameSnapshot.FlatBitPackSection(new int[] {1, 2}, 4, new byte[] {3, 5});
        assertEquals(f1, f1);
        assertEquals(f1, f2);
        assertEquals(f1.hashCode(), f2.hashCode());
        assertNotEquals(f1, f3);
        assertNotEquals(f1, f4);
        assertNotEquals(f1, f5);
        assertNotEquals("other", f1);
        assertTrue(f1.toString().contains("FlatBitPackSection"));

        // LcaDecodedChunkMeta.DecodedSectionMeta
        LcaDecodedChunkMeta.DecodedSectionMeta s1 = new LcaDecodedChunkMeta.DecodedSectionMeta(
                0,
                new int[] {0, 1},
                new long[] {10L, 20L},
                LcaDecodedChunkMeta.LIGHT_ARRAY,
                new byte[] {1, 2},
                2,
                LcaDecodedChunkMeta.LIGHT_UNINIT_ZERO,
                null,
                1);
        LcaDecodedChunkMeta.DecodedSectionMeta s2 = new LcaDecodedChunkMeta.DecodedSectionMeta(
                0,
                new int[] {0, 1},
                new long[] {10L, 20L},
                LcaDecodedChunkMeta.LIGHT_ARRAY,
                new byte[] {1, 2},
                2,
                LcaDecodedChunkMeta.LIGHT_UNINIT_ZERO,
                null,
                1);
        LcaDecodedChunkMeta.DecodedSectionMeta sDiff = new LcaDecodedChunkMeta.DecodedSectionMeta(
                1,
                new int[] {2},
                new long[] {30L},
                LcaDecodedChunkMeta.LIGHT_FULL_15,
                new byte[] {9},
                0,
                LcaDecodedChunkMeta.LIGHT_ABSENT,
                new byte[] {8},
                0);
        assertEquals(s1, s1);
        assertEquals(s1, s2);
        assertEquals(s1.hashCode(), s2.hashCode());
        assertNotEquals(s1, sDiff);
        assertNotEquals(s1, new LcaDecodedChunkMeta.DecodedSectionMeta(
                0, new int[] {9}, new long[] {10L, 20L}, LcaDecodedChunkMeta.LIGHT_ARRAY, new byte[] {1, 2}, 2,
                LcaDecodedChunkMeta.LIGHT_UNINIT_ZERO, null, 1));
        assertNotEquals(s1, new LcaDecodedChunkMeta.DecodedSectionMeta(
                0, new int[] {0, 1}, new long[] {99L}, LcaDecodedChunkMeta.LIGHT_ARRAY, new byte[] {1, 2}, 2,
                LcaDecodedChunkMeta.LIGHT_UNINIT_ZERO, null, 1));
        assertNotEquals(s1, new LcaDecodedChunkMeta.DecodedSectionMeta(
                0, new int[] {0, 1}, new long[] {10L, 20L}, LcaDecodedChunkMeta.LIGHT_ABSENT, new byte[] {1, 2}, 2,
                LcaDecodedChunkMeta.LIGHT_UNINIT_ZERO, null, 1));
        assertNotEquals(s1, new LcaDecodedChunkMeta.DecodedSectionMeta(
                0, new int[] {0, 1}, new long[] {10L, 20L}, LcaDecodedChunkMeta.LIGHT_ARRAY, new byte[] {9, 9}, 2,
                LcaDecodedChunkMeta.LIGHT_UNINIT_ZERO, null, 1));
        assertNotEquals(s1, new LcaDecodedChunkMeta.DecodedSectionMeta(
                0, new int[] {0, 1}, new long[] {10L, 20L}, LcaDecodedChunkMeta.LIGHT_ARRAY, new byte[] {1, 2}, 3,
                LcaDecodedChunkMeta.LIGHT_UNINIT_ZERO, null, 1));
        assertNotEquals(s1, new LcaDecodedChunkMeta.DecodedSectionMeta(
                0, new int[] {0, 1}, new long[] {10L, 20L}, LcaDecodedChunkMeta.LIGHT_ARRAY, new byte[] {1, 2}, 2,
                LcaDecodedChunkMeta.LIGHT_ARRAY, null, 1));
        assertNotEquals(s1, new LcaDecodedChunkMeta.DecodedSectionMeta(
                0, new int[] {0, 1}, new long[] {10L, 20L}, LcaDecodedChunkMeta.LIGHT_ARRAY, new byte[] {1, 2}, 2,
                LcaDecodedChunkMeta.LIGHT_UNINIT_ZERO, new byte[] {5}, 1));
        assertNotEquals(s1, new LcaDecodedChunkMeta.DecodedSectionMeta(
                0, new int[] {0, 1}, new long[] {10L, 20L}, LcaDecodedChunkMeta.LIGHT_ARRAY, new byte[] {1, 2}, 2,
                LcaDecodedChunkMeta.LIGHT_UNINIT_ZERO, null, 9));
        assertNotEquals("other", s1);
        assertTrue(s1.toString().contains("DecodedSectionMeta"));

        // LcaDecodedChunkMeta
        LcaDecodedChunkMeta m1 = new LcaDecodedChunkMeta(
                3953, 0, 0, -4, "minecraft:full", 100L, 20L, 72, 24, 2,
                List.of("minecraft:plains"), new int[] {0}, new String[] {"WORLD_SURFACE"},
                new long[][] {{1L, 2L}}, new LcaDecodedChunkMeta.DecodedSectionMeta[] {s1}, new byte[] {7, 8});
        LcaDecodedChunkMeta m2 = new LcaDecodedChunkMeta(
                3953, 0, 0, -4, "minecraft:full", 100L, 20L, 72, 24, 2,
                List.of("minecraft:plains"), new int[] {0}, new String[] {"WORLD_SURFACE"},
                new long[][] {{1L, 2L}}, new LcaDecodedChunkMeta.DecodedSectionMeta[] {s2}, new byte[] {7, 8});
        LcaDecodedChunkMeta mDiff = new LcaDecodedChunkMeta(
                3953, 1, 0, -4, "minecraft:full", 100L, 20L, 0, 0, 0,
                List.of("minecraft:desert"), new int[] {1}, new String[] {"MOTION_BLOCKING"},
                new long[][] {{3L}}, new LcaDecodedChunkMeta.DecodedSectionMeta[] {sDiff}, null);
        assertEquals(m1, m1);
        assertEquals(m1, m2);
        assertEquals(m1.hashCode(), m2.hashCode());
        assertNotEquals(m1, mDiff);
        assertNotEquals("other", m1);
        assertTrue(m1.hasIsLightOn());
        assertTrue(m1.hasStarlightVersion());
        assertTrue(m1.hasResidualNbt());
        assertFalse(mDiff.hasIsLightOn());
        assertFalse(mDiff.hasStarlightVersion());
        assertFalse(mDiff.hasResidualNbt());
        assertTrue(m1.toString().contains("LcaDecodedChunkMeta"));

        // RawChunkFrameSnapshot constructor guard, accessors, and RawChunkFrameWithMetadata
        assertThrows(
                IllegalArgumentException.class,
                () -> new RawChunkFrameSnapshot(new byte[10], 3953, -4, 4, 0, new int[0]));
        byte[] minimalFrame = new byte[24 + 8];
        RawChunkFrameSnapshot snap = new RawChunkFrameSnapshot(minimalFrame, 3953, -4, 4, 0, new int[] {0, 1});
        assertEquals(0L, snap.lastUpdateTick());
        assertEquals(0L, snap.inhabitedTimeTicks());
        assertEquals(0, snap.statusOrdinal());
        assertFalse(snap.hasResidualNbt());
        assertFalse(snap.hasIsLightOn());
        assertThrows(IndexOutOfBoundsException.class, () -> snap.sectionDirectoryEntry16(-1));
        assertThrows(IndexOutOfBoundsException.class, () -> snap.sectionDirectoryEntry16(4));
        assertNull(snap.tryExtractBlockSection(-1, new int[4], new int[2]));
        assertNull(snap.tryExtractBlockSection(0, null, new int[2]));
        assertNull(snap.tryExtractBlockSection(0, new int[4], null));
        assertNull(snap.tryExtractFlatBitPackSection(-1, new int[4], new int[2]));
        assertNull(snap.tryExtractFlatBitPackSection(0, null, new int[2]));
        assertNull(snap.tryExtractFlatBitPackSection(0, new int[4], null));
        assertEquals(0, snap.sliceBlockOnlySectionFrameWithRuntimePalette(0, s -> 0).length);
        assertNull(RawChunkFrameSnapshot.rewriteBlockOnlySectionFramePaletteHeaderBytes(null, new int[2]));
        assertNull(RawChunkFrameSnapshot.rewriteBlockOnlySectionFramePaletteHeaderBytes(new byte[1], new int[2]));
        assertNull(RawChunkFrameSnapshot.rewriteBlockOnlySectionFramePaletteHeaderBytes(new byte[4], null));

        LcaRegionReader.RawChunkFrameWithMetadata rm1 =
                new LcaRegionReader.RawChunkFrameWithMetadata(snap, new byte[] {1, 2, 3});
        LcaRegionReader.RawChunkFrameWithMetadata rm2 =
                new LcaRegionReader.RawChunkFrameWithMetadata(snap, new byte[] {1, 2, 3});
        LcaRegionReader.RawChunkFrameWithMetadata rm3 =
                new LcaRegionReader.RawChunkFrameWithMetadata(snap, new byte[] {1, 2, 4});
        assertEquals(rm1, rm1);
        assertEquals(rm1, rm2);
        assertEquals(rm1.hashCode(), rm2.hashCode());
        assertNotEquals(rm1, rm3);
        assertNotEquals("other", rm1);
        assertTrue(rm1.toString().contains("RawChunkFrameWithMetadata"));
    }

    @Test
    @DisplayName("fromPreEncodedDeltaRoaring and encodeSectionPassthroughToBuf enforce compact Delta-Roaring and Gray-Planes")
    void preEncodedDeltaRoaringAndModeAPassthroughGuardrail() {
        // Build a realistic Overworld surface section: 75% air, 20% stone, 4% dirt, 1% grass_block
        int[] voxels = new int[4096];
        for (int ly = 0; ly < 16; ly++) {
            for (int lz = 0; lz < 16; lz++) {
                for (int lx = 0; lx < 16; lx++) {
                    int yzx = (ly << 8) | (lz << 4) | lx;
                    if (ly < 3) {
                        voxels[yzx] = 10; // stone
                    } else if (ly == 3) {
                        voxels[yzx] = (lx == 5 && lz == 7) ? 30 : 20; // dirt + 1 grass
                    } else {
                        voxels[yzx] = 1; // air (majority)
                    }
                }
            }
        }
        LcaBlockSection encoded = LcaBlockSection.encodeFromRuntimeVoxels(voxels);
        assertNotNull(encoded);
        assertTrue(
                encoded.blockMode() == LcaSectionCodec.BLOCK_MODE_DELTA_ROARING
                        || encoded.blockMode() == LcaSectionCodec.BLOCK_MODE_DELTA_ROARING_FULL_MASK);

        // 1. Verify fromPreEncodedDeltaRoaring validates and wraps raw payload directly
        LcaBlockSection wrapped = LcaBlockSection.fromPreEncodedDeltaRoaring(
                encoded.blockPayloadRaw(),
                0,
                encoded.blockPayloadRaw().length,
                encoded.curveId(),
                encoded.blockMode(),
                encoded.octreeMask64(),
                encoded.paletteRuntimeIds());
        assertSectionMatchesVoxels(wrapped, voxels);
        assertNull(LcaBlockSection.fromPreEncodedDeltaRoaring(
                encoded.blockPayloadRaw(), 0, 1, encoded.curveId(), encoded.blockMode(),
                encoded.octreeMask64(), encoded.paletteRuntimeIds()));
        assertNull(LcaBlockSection.fromPreEncodedDeltaRoaring(
                encoded.blockPayloadRaw(), 0, encoded.blockPayloadRaw().length, encoded.curveId(),
                LcaSectionCodec.BLOCK_MODE_FLAT_BITPACK, encoded.octreeMask64(), encoded.paletteRuntimeIds()));

        // 2. Build realistic non-constant sky light (top layers lit=15, bottom layers dark=0) and block light (1 torch)
        byte[] skyLight = new byte[2048];
        byte[] blkLight = new byte[2048];
        for (int ly = 0; ly < 16; ly++) {
            int sVal = ly >= 4 ? 15 : 0;
            for (int lz = 0; lz < 16; lz++) {
                for (int lx = 0; lx < 16; lx += 2) {
                    int yzx = (ly << 8) | (lz << 4) | lx;
                    int bVal0 = (ly == 4 && lx == 8 && lz == 8) ? 14 : 0;
                    int bVal1 = (ly == 4 && lx == 8 && lz == 8) ? 13 : 0;
                    skyLight[yzx >>> 1] = (byte) ((sVal << 4) | sVal);
                    blkLight[yzx >>> 1] = (byte) ((bVal1 << 4) | bVal0);
                }
            }
        }

        // 3. Verify encodeSectionPassthroughToBuf from rawBlockDataLongs (CPU worldgen path)
        //    NEVER regresses to uncompressed FLAT_BITPACK or RAW_2048B light on compressible sections.
        int[] blockDictIds = {10, 20, 30, 1}; // unsorted palette (air is at index 3, not 0)
        long[] rawBlockLongs = new long[256];
        for (int yzx = 0; yzx < 4096; yzx++) {
            int palIdx = voxels[yzx] == 10 ? 0 : (voxels[yzx] == 20 ? 1 : (voxels[yzx] == 30 ? 2 : 3));
            rawBlockLongs[yzx >>> 4] |= ((long) palIdx) << ((yzx & 15) << 2);
        }
        byte[] dst = new byte[8192];
        LcaSectionCodec.ScratchArena arena = LcaSectionCodec.scratch();
        int len = LcaSectionCodec.encodeSectionPassthroughToBuf(
                blockDictIds, null, null, 0, false, 0L, rawBlockLongs,
                new int[] {0}, null, skyLight, blkLight, 0, -1, arena, dst, 0);
        assertTrue(len > 0 && len < 600,
                "Mode A passthrough must stay compact (Delta-Roaring + Gray-Planes), got " + len + " B");
        int hdr = dst[0] & 0xFF;
        int blkMode = (hdr >>> 4) & 3;
        int skyMode = (hdr >>> 2) & 3;
        int blklMode = hdr & 3;
        assertTrue(
                blkMode == LcaSectionCodec.BLOCK_MODE_DELTA_ROARING
                        || blkMode == LcaSectionCodec.BLOCK_MODE_DELTA_ROARING_FULL_MASK,
                "Compressible Mode A section must NOT emit FLAT_BITPACK, got blockMode=" + blkMode);
        assertEquals(LcaSectionCodec.LIGHT_MODE_GRAY_PLANES, skyMode,
                "Compressible sky light must emit LIGHT_MODE_GRAY_PLANES, not LIGHT_MODE_RAW");
        assertEquals(LcaSectionCodec.LIGHT_MODE_GRAY_PLANES, blklMode,
                "Compressible block light must emit LIGHT_MODE_GRAY_PLANES, not LIGHT_MODE_RAW");
        // Verify caller's blockDictIds was not mutated
        assertArrayEquals(new int[] {10, 20, 30, 1}, blockDictIds);
    }

    @Test
    @DisplayName("encodeCompactResidualTailV3 round-trips O(1) heightmaps, columnar ticks, compact boundaries, and empty PostProcessing")
    void compactResidualTailV3RoundTrip() throws Exception {
        // 4 realistic 37-long heightmaps (2 identical, 1 near-identical with +1 delta, 1 slightly shifted)
        long[] hmBase = new long[37];
        long[] hmDelta = new long[37];
        for (int c = 0; c < 256; c++) {
            int val = 128 + ((c & 15) >> 2);
            int w = c / 7;
            int s = c % 7;
            hmBase[w] |= ((long) val) << (s * 9);
            hmDelta[w] |= ((long) (val + (c == 42 ? 2 : 0))) << (s * 9);
        }
        String[] hmKeys = {
            "MOTION_BLOCKING_NO_LEAVES", "MOTION_BLOCKING", "WORLD_SURFACE", "OCEAN_FLOOR"
        };
        long[][] hmLongs = {hmBase, hmBase.clone(), hmDelta, hmBase.clone()};

        // 8 block ticks + 2 fluid ticks
        String[] btIds = new String[8];
        int[] btX = new int[8], btY = new int[8], btZ = new int[8], btT = new int[8], btP = new int[8];
        for (int i = 0; i < 8; i++) {
            btIds[i] = (i % 2 == 0) ? "minecraft:water" : "minecraft:grass_block";
            btX[i] = 32 + i;
            btY[i] = 64 + i;
            btZ[i] = 48 + i;
            btT[i] = 5 + i;
            btP[i] = 0;
        }
        String[] ftIds = {"minecraft:water", "minecraft:lava"};
        int[] ftX = {33, 34}, ftY = {60, 12}, ftZ = {49, 50}, ftT = {2, 10}, ftP = {0, 1};

        int lowFlags = LcaRegionWriter.encodeCompactBoundaryLightFlags(
                null, 1, new byte[2048], 2);
        assertEquals(1 | (1 << 2), lowFlags);
        byte[] nonUniform = new byte[2048];
        nonUniform[17] = 0x55;
        assertEquals(-1, LcaRegionWriter.encodeCompactBoundaryLightFlags(null, 1, nonUniform, 2));

        byte[] compactTail = LcaRegionWriter.encodeCompactResidualTailV3(
                2, 3, true, true, false, 10, 24, lowFlags, -1,
                hmKeys, hmLongs,
                btIds, btX, btY, btZ, btT, btP,
                ftIds, ftX, ftY, ftZ, ftT, ftP,
                null);
        // Raw NBT for 4 heightmaps (1,184 B) + 10 ticks (~750 B) + 24 empty PostProcessing (~120 B)
        // + 2,048 B boundary light would be > 4,100 B; compact O(1) tail must be < 250 B.
        assertTrue(compactTail.length < 250,
                "Compact LCA-ICD-3.0 residual tail should be < 250 B, got " + compactTail.length);

        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("lca-compact-tail-test");
        try {
            try (LcaRegionFileStorage storage = new LcaRegionFileStorage(dir)) {
                String[][] blockPal = new String[24][];
                String[][] biomePal = new String[24][];
                for (int s = 0; s < 24; s++) {
                    blockPal[s] = new String[] {"minecraft:air"};
                    biomePal[s] = new String[] {"minecraft:plains"};
                }
                storage.writeFreshChunkDirect(
                        2, 3, 3953, 100L, 50L, "minecraft:full",
                        blockPal, new LcaBlockSection[24], new byte[24][], new int[24],
                        null, null, null, new long[24][], biomePal, new long[24][],
                        new byte[24][], new byte[24][], compactTail);
                storage.flush();
                LcaRegionReader.RawChunkFrameWithDirectMeta paired =
                        storage.readRawChunkFrameWithDirectMeta(2, 3, s -> 0);
                assertNotNull(paired);
                LcaDecodedChunkMeta meta = paired.directMeta();
                assertNotNull(meta);
                assertTrue(meta.hasStarlightVersion());
                assertEquals(10, meta.starlightLightVersion());
                assertEquals(24, meta.postProcessingCount());
                assertEquals(4, meta.heightmapCodes().length);
                assertArrayEquals(hmBase, meta.heightmapLongs()[0]);
                assertArrayEquals(hmBase, meta.heightmapLongs()[1]);
                assertArrayEquals(hmDelta, meta.heightmapLongs()[2]);
                assertArrayEquals(hmBase, meta.heightmapLongs()[3]);
                // Verify boundary section Y=-5 was decoded from 1-byte compact flags
                assertTrue(meta.sections().length >= 1 && meta.sections()[0].sectionY() == -5);
                // Verify columnar ticks were decoded back into residualNbtBytes
                assertTrue(meta.hasResidualNbt());
                @SuppressWarnings("unchecked")
                java.util.Map<String, Object> parsedResidual =
                        (java.util.Map<String, Object>) Nbt.readNamedRoot(meta.residualNbtBytes()).value;
                Object btObj = parsedResidual.get("block_ticks");
                assertTrue(btObj instanceof Nbt.NbtList && ((Nbt.NbtList) btObj).items.size() == 8);
                Object ftObj = parsedResidual.get("fluid_ticks");
                assertTrue(ftObj instanceof Nbt.NbtList && ((Nbt.NbtList) ftObj).items.size() == 2);
            }
        } finally {
            try (var walk = java.nio.file.Files.walk(dir)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    @Test
    @DisplayName("EXT_FLAG_SPARSE_POST_PROCESSING and EXT_FLAG_DICT_STRUCTURES round-trip losslessly and fail closed")
    void sparsePostProcessingAndDictStructuresRoundTripAndFailClosed() throws Exception {
        // Build realistic sparse PostProcessing (3 active sections out of 24, including negative/high short edge cases)
        short[][] sparsePp = new short[24][];
        sparsePp[2] = new short[] {0, 17, 18, 256, 4095};
        sparsePp[9] = new short[] {(short) 0x8001, 42, (short) 0xFFFF};
        sparsePp[23] = new short[] {123};

        // Build realistic nested structures compound (jigsaw + mineshaft children + BB int[6] + references + custom key)
        LinkedHashMap<String, Object> structures = new LinkedHashMap<>();
        LinkedHashMap<String, Object> starts = new LinkedHashMap<>();
        LinkedHashMap<String, Object> mineshaft = new LinkedHashMap<>();
        mineshaft.put("id", "minecraft:mineshaft");
        mineshaft.put("ChunkX", 5);
        mineshaft.put("ChunkZ", -3);
        List<Object> children = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            LinkedHashMap<String, Object> piece = new LinkedHashMap<>();
            piece.put("id", "minecraft:mineshaft_corridor");
            piece.put("GD", i);
            piece.put("O", i & 3);
            piece.put("BB", new int[] {80 + i * 4, 24, -48 + i * 3, 85 + i * 4, 29, -43 + i * 3});
            piece.put("hps", (byte) (i & 1));
            piece.put("hr", (byte) 0);
            piece.put("sc", (byte) 1);
            piece.put("Num", i + 2);
            piece.put("custom_mod_tag", "custom:vault_room_" + (i % 3));
            children.add(piece);
        }
        mineshaft.put("Children", new Nbt.NbtList(Nbt.TAG_COMPOUND, children));
        starts.put("minecraft:mineshaft", mineshaft);
        structures.put("starts", starts);
        LinkedHashMap<String, Object> refs = new LinkedHashMap<>();
        refs.put("minecraft:mineshaft", new long[] {(5L & 0xFFFFFFFFL) | ((-3L) << 32)});
        structures.put("references", refs);

        byte[] rawStructNbt = Nbt.writeNamedRoot("", structures);
        byte[] compactTail = LcaRegionWriter.encodeCompactResidualTailV3(
                5, -3, true, false, true, 10, -1, -1, -1,
                null, null,
                new String[0], null, null, null, null, null,
                new String[0], null, null, null, null, null,
                sparsePp, rawStructNbt, null);

        // Expect dramatic O(1) reduction vs raw NBT (structures alone is > 1,300 B + PostProcessing > 140 B)
        assertTrue(rawStructNbt.length > 1000, "Test fixture raw structures should be > 1000 B, got " + rawStructNbt.length);
        assertTrue(compactTail.length < rawStructNbt.length / 2,
                "Dictionary structures + sparse PostProcessing tail (" + compactTail.length
                        + " B) must be < 50% of raw structures NBT (" + rawStructNbt.length + " B)");

        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("lca-dict-struct-pp-test");
        try {
            try (LcaRegionFileStorage storage = new LcaRegionFileStorage(dir)) {
                String[][] blockPal = new String[24][];
                String[][] biomePal = new String[24][];
                for (int s = 0; s < 24; s++) {
                    blockPal[s] = new String[] {"minecraft:air"};
                    biomePal[s] = new String[] {"minecraft:plains"};
                }
                storage.writeFreshChunkDirect(
                        5, -3, 3953, 200L, 75L, "minecraft:full",
                        blockPal, new LcaBlockSection[24], new byte[24][], new int[24],
                        null, null, null, new long[24][], biomePal, new long[24][],
                        new byte[24][], new byte[24][], compactTail);
                storage.flush();

                // 1) Verify direct-meta fast NBT decode path (GoldLeaf reload path)
                LcaRegionReader.RawChunkFrameWithDirectMeta paired =
                        storage.readRawChunkFrameWithDirectMeta(5, -3, s -> 0);
                assertNotNull(paired);
                LcaDecodedChunkMeta meta = paired.directMeta();
                assertNotNull(meta);
                assertTrue(meta.hasResidualNbt());
                @SuppressWarnings("unchecked")
                java.util.Map<String, Object> parsedDirect =
                        (java.util.Map<String, Object>) Nbt.readNamedRoot(meta.residualNbtBytes()).value;
                verifyDecodedPpAndStructures(parsedDirect, sparsePp, mineshaft);

                // 2) Verify full map decode path (LcaRegionReader#readChunk)
                byte[] fullNbt = storage.readChunkNbtBytes(5, -3);
                assertNotNull(fullNbt);
                @SuppressWarnings("unchecked")
                java.util.Map<String, Object> parsedFull =
                        (java.util.Map<String, Object>) Nbt.readNamedRoot(fullNbt).value;
                verifyDecodedPpAndStructures(parsedFull, sparsePp, mineshaft);
            }
        } finally {
            try (var walk = java.nio.file.Files.walk(dir)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }

        // 3) Fail-closed CBIT T5 validation guards
        assertThrows(CorruptRegionEntryException.class,
                () -> LcaV3Codec.validateExtFlags(32, LcaV3Codec.EXT_FLAG_SPARSE_POST_PROCESSING, 3));
        assertThrows(CorruptRegionEntryException.class,
                () -> LcaV3Codec.validateExtFlags(16, LcaV3Codec.EXT_FLAG_DICT_STRUCTURES, 3));
        assertThrows(CorruptRegionEntryException.class,
                () -> LcaV3Codec.validateExtFlags(0, 0x20, 3));
        assertThrows(CorruptRegionEntryException.class,
                () -> LcaV3Codec.decodeSparsePostProcessingToList(new byte[] {24, 1, 24}, 0, 3));
        assertThrows(CorruptRegionEntryException.class,
                () -> LcaV3Codec.decodeDictStructuresToMap(new byte[] {0, 8, (byte) 0x7F, (byte) 0x05}, 0, 4, 0, 0));
    }

    @SuppressWarnings("unchecked")
    private static void verifyDecodedPpAndStructures(
            java.util.Map<String, Object> root, short[][] expectedPp, java.util.Map<String, Object> expectedMineshaft) {
        Object ppObj = root.get("PostProcessing");
        assertTrue(ppObj instanceof Nbt.NbtList, "Missing PostProcessing list");
        Nbt.NbtList outer = (Nbt.NbtList) ppObj;
        assertEquals(24, outer.items.size());
        for (int s = 0; s < 24; s++) {
            Nbt.NbtList sub = (Nbt.NbtList) outer.items.get(s);
            if (expectedPp[s] == null) {
                assertTrue(sub.items.isEmpty(), "Expected empty PostProcessing at section " + s);
            } else {
                assertEquals(expectedPp[s].length, sub.items.size(), "Short count mismatch at section " + s);
                for (int i = 0; i < expectedPp[s].length; i++) {
                    assertEquals(expectedPp[s][i], ((Short) sub.items.get(i)).shortValue());
                }
            }
        }

        Object stObj = root.get("structures");
        assertTrue(stObj instanceof java.util.Map<?, ?>, "Missing structures compound");
        java.util.Map<String, Object> stMap = (java.util.Map<String, Object>) stObj;
        java.util.Map<String, Object> stStarts = (java.util.Map<String, Object>) stMap.get("starts");
        java.util.Map<String, Object> decMs = (java.util.Map<String, Object>) stStarts.get("minecraft:mineshaft");
        assertEquals("minecraft:mineshaft", decMs.get("id"));
        assertEquals(5, decMs.get("ChunkX"));
        assertEquals(-3, decMs.get("ChunkZ"));
        Nbt.NbtList decChildren = (Nbt.NbtList) decMs.get("Children");
        Nbt.NbtList expChildren = (Nbt.NbtList) expectedMineshaft.get("Children");
        assertEquals(expChildren.items.size(), decChildren.items.size());
        for (int i = 0; i < expChildren.items.size(); i++) {
            java.util.Map<String, Object> expP = (java.util.Map<String, Object>) expChildren.items.get(i);
            java.util.Map<String, Object> decP = (java.util.Map<String, Object>) decChildren.items.get(i);
            assertArrayEquals((int[]) expP.get("BB"), (int[]) decP.get("BB"), "BB mismatch at piece " + i);
            assertEquals(expP.get("custom_mod_tag"), decP.get("custom_mod_tag"));
            assertEquals(expP.get("GD"), decP.get("GD"));
        }
        java.util.Map<String, Object> decRefs = (java.util.Map<String, Object>) stMap.get("references");
        assertArrayEquals(
                new long[] {(5L & 0xFFFFFFFFL) | ((-3L) << 32)},
                (long[]) decRefs.get("minecraft:mineshaft"));
    }

    @Test
    @DisplayName("encodeFromRuntimeVoxelsToScratch matches encodeFromRuntimeVoxels across cardinalities, ties, and reuse")
    void encodeScratchParityTiesAndReuse() {
        LcaBlockSection.EncodeScratch scratch = new LcaBlockSection.EncodeScratch();
        LcaBlockSection.EncodedPayloadResult out = new LcaBlockSection.EncodedPayloadResult();

        // 1. Null / short / uniform inputs return false and reset out
        assertFalse(LcaBlockSection.encodeFromRuntimeVoxelsToScratch(null, scratch, out));
        assertNull(out.payloadBuf);
        assertNull(out.paletteRuntimeIds);
        assertFalse(LcaBlockSection.encodeFromRuntimeVoxelsToScratch(new int[10], scratch, out));

        int[] uniform = new int[4096];
        Arrays.fill(uniform, 77);
        assertFalse(LcaBlockSection.encodeFromRuntimeVoxelsToScratch(uniform, scratch, out));
        assertNull(out.payloadBuf);

        // 2. Sweep cardinalities across linear (<=32), hash boundary (33), medium (64, 256), and max (4096)
        int[] cardinalities = {2, 5, 16, 32, 33, 48, 128, 300, 1024, 4096};
        Random rng = new Random(0x5EED_CAFE_1234L);
        for (int card : cardinalities) {
            int[] voxels = new int[4096];
            if (card == 4096) {
                for (int i = 0; i < 4096; i++) {
                    voxels[i] = 10_000 - i; // reverse order tests full sort & hash growth
                }
                // Include Integer.MIN_VALUE / Integer.MAX_VALUE edge keys
                voxels[0] = Integer.MIN_VALUE;
                voxels[1] = Integer.MAX_VALUE;
            } else {
                // Inject deliberate frequency ties and reversed runtime IDs
                int[] ids = new int[card];
                for (int c = 0; c < card; c++) {
                    ids[c] = (card - c) * 17 + 3;
                }
                for (int i = 0; i < 4096; i++) {
                    int idx = (i < card * 2) ? (i % card) : rng.nextInt(Math.min(card, 6));
                    voxels[i] = ids[idx];
                }
            }

            LcaBlockSection expected = LcaBlockSection.encodeFromRuntimeVoxels(voxels);
            assertNotNull(expected, "Expected non-null section for card=" + card);
            assertSectionMatchesVoxels(expected, voxels);

            assertTrue(LcaBlockSection.encodeFromRuntimeVoxelsToScratch(voxels, scratch, out),
                    "Scratch encode must succeed for card=" + card);
            assertEquals(expected.curveId(), out.curveId, "curveId mismatch card=" + card);
            assertEquals(expected.blockMode(), out.blockMode, "blockMode mismatch card=" + card);
            assertEquals(expected.flatBits(), out.flatBits, "flatBits mismatch card=" + card);
            assertEquals(expected.octreeMask64(), out.octreeMask64, "octreeMask64 mismatch card=" + card);
            assertEquals(expected.paletteLength(), out.paletteRuntimeIds.length, "paletteLen mismatch card=" + card);
            for (int p = 0; p < expected.paletteLength(); p++) {
                assertEquals(expected.paletteRuntimeId(p), out.paletteRuntimeIds[p],
                        "palette order mismatch card=" + card + " p=" + p);
            }

            // Byte-exact payload parity vs wire frame tail
            byte[] wire = expected.toWireSectionFrameBytes();
            int expectedPayLen = expected.payloadByteLength();
            byte[] expectedPayload = Arrays.copyOfRange(wire, wire.length - expectedPayLen, wire.length);
            byte[] actualPayload = Arrays.copyOfRange(
                    out.payloadBuf, out.payloadOffset, out.payloadOffset + out.payloadLength);
            assertArrayEquals(expectedPayload, actualPayload, "Payload byte mismatch card=" + card);

            // Verify frequency-descending, runtimeId-ascending tie-break invariant directly
            int[] counts = new int[expected.paletteLength()];
            expected.countOrdinals(counts);
            for (int p = 1; p < counts.length; p++) {
                assertTrue(counts[p - 1] >= counts[p], "Palette must be frequency-descending card=" + card);
                if (counts[p - 1] == counts[p]) {
                    assertTrue(out.paletteRuntimeIds[p - 1] < out.paletteRuntimeIds[p],
                            "Equal-frequency tie must break ascending by runtime ID card=" + card);
                }
            }

            out.reset();
            assertNull(out.payloadBuf);
            assertNull(out.paletteRuntimeIds);
        }

        // 3. Reusing the grown scratch for a small 3-state section must have zero state bleed
        int[] small = new int[4096];
        Arrays.fill(small, 500);
        small[10] = 600;
        small[20] = 400;
        assertTrue(LcaBlockSection.encodeFromRuntimeVoxelsToScratch(small, scratch, out));
        assertArrayEquals(new int[] {500, 400, 600}, out.paletteRuntimeIds);
        out.reset();

        // 4. Subsequent uniform section must return false cleanly
        assertFalse(LcaBlockSection.encodeFromRuntimeVoxelsToScratch(uniform, scratch, out));
        assertNull(out.payloadBuf);
        assertNull(out.paletteRuntimeIds);
    }

    @Test
    @DisplayName("Concurrent pooled encodeFromRuntimeVoxels and clearThreadLocalScratch stay thread-safe")
    void concurrentPooledEncodeIsThreadSafe() throws Exception {
        int threads = 8;
        int iters = 150;
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(threads);
        try {
            List<java.util.concurrent.Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                final int tid = t;
                futures.add(pool.submit(() -> {
                    Random rng = new Random(0xBEEFL + tid * 997L);
                    int[] voxels = new int[4096];
                    for (int i = 0; i < iters; i++) {
                        int card = 2 + (i % 70);
                        for (int v = 0; v < 4096; v++) {
                            voxels[v] = (v < card) ? (v * 13 + tid) : rng.nextInt(Math.min(card, 8)) * 13 + tid;
                        }
                        LcaBlockSection sec = LcaBlockSection.encodeFromRuntimeVoxels(voxels);
                        assertNotNull(sec);
                        for (int v = 0; v < 4096; v += 64) {
                            assertEquals(voxels[v], sec.queryVoxelRuntimeId(v));
                        }
                        if (i % 50 == 0) {
                            LcaBlockSection.clearThreadLocalScratch();
                        }
                    }
                }));
            }
            for (java.util.concurrent.Future<?> f : futures) {
                f.get();
            }
        } finally {
            pool.shutdownNow();
            LcaBlockSection.clearThreadLocalScratch();
        }
    }

    @Test
    @DisplayName("encodeFromPrePalettedOrdinals matches encodeFromRuntimeVoxels bit-exact across uniform, unused, sorted, unsorted, and >256-state cases")
    void encodeFromPrePalettedOrdinalsMatchesRuntimeVoxelsBitExact() {
        LcaBlockSection.EncodeScratch scratch = new LcaBlockSection.EncodeScratch();

        // 1. Uniform via all-ordinal-0 and via single-entry palette -> null
        int[] allZero = new int[4096];
        assertNull(LcaBlockSection.encodeFromPrePalettedOrdinals(allZero, new int[] {7}, scratch));
        assertNull(LcaBlockSection.encodeFromPrePalettedOrdinals(allZero, new int[] {7, 99, 123}, scratch));

        // 2. Unused palette entries + unsorted frequencies + ties -> exact wire parity
        int[] pal = new int[] {100, 200, 300, 400, 500, 600, 700, 800, 900, 1000};
        int[] ords = new int[4096];
        int[] voxels = new int[4096];
        // Make ordinal 3 majority, ordinal 1 and 5 tied, ordinal 0,2,4,6,8 unused!
        for (int i = 0; i < 4096; i++) {
            int o;
            if (i < 50) o = 5;
            else if (i < 100) o = 1;
            else if (i < 120) o = 7;
            else if (i < 130) o = 9;
            else o = 3;
            ords[i] = o;
            voxels[i] = pal[o];
        }
        LcaBlockSection expected = LcaBlockSection.encodeFromRuntimeVoxels(voxels, scratch);
        LcaBlockSection actual = LcaBlockSection.encodeFromPrePalettedOrdinals(ords, pal, scratch);
        assertNotNull(expected);
        assertNotNull(actual);
        assertArrayEquals(expected.paletteRuntimeIds(), actual.paletteRuntimeIds());
        assertArrayEquals(expected.toWireSectionFrameBytes(), actual.toWireSectionFrameBytes());

        // 3. Already-sorted identity-order palette (skips remap loop)
        int[] sortedPal = new int[] {10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120};
        for (int i = 0; i < 4096; i++) {
            int o = (i < 3000) ? 0 : (1 + ((i - 3000) % 11));
            ords[i] = o;
            voxels[i] = sortedPal[o];
        }
        LcaBlockSection expId = LcaBlockSection.encodeFromRuntimeVoxels(voxels, scratch);
        LcaBlockSection actId = LcaBlockSection.encodeFromPrePalettedOrdinals(ords, sortedPal, scratch);
        assertNotNull(expId);
        assertNotNull(actId);
        assertArrayEquals(expId.paletteRuntimeIds(), actId.paletteRuntimeIds());
        assertArrayEquals(expId.toWireSectionFrameBytes(), actId.toWireSectionFrameBytes());

        // 4. High cardinality (>256 unique states) exercising hash growth and >8-bit flat/roaring
        int[] bigPal = new int[280];
        for (int i = 0; i < bigPal.length; i++) {
            bigPal[i] = 1000 + i * 7;
        }
        for (int i = 0; i < 4096; i++) {
            int o = (i < 2500) ? 0 : (1 + ((i * 13) % 279));
            ords[i] = o;
            voxels[i] = bigPal[o];
        }
        LcaBlockSection expBig = LcaBlockSection.encodeFromRuntimeVoxels(voxels, scratch);
        LcaBlockSection actBig = LcaBlockSection.encodeFromPrePalettedOrdinals(ords, bigPal, scratch);
        assertNotNull(expBig);
        assertNotNull(actBig);
        assertArrayEquals(expBig.paletteRuntimeIds(), actBig.paletteRuntimeIds());
        assertArrayEquals(expBig.toWireSectionFrameBytes(), actBig.toWireSectionFrameBytes());
    }
}
