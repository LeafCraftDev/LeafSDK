package io.github.dailystruggle.anvil;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * Verification tests for Mode A single-pass encoder paths in {@link LcaSectionCodec}: SWAR 64-bit
 * word bitplane Gray-light encoding, single-pass context-driven curve selection across all four
 * curves, specialized 4-bit and 5-bit block unpacking, and backward-prepend minority container
 * emission (including isolated-singleton and forced-bitmap fast paths).
 *
 * @governedBy anvil-api-ADR-003
 * @governedBy anvil-api-ADR-007
 * @trace REQ-RTP-S-004
 * @trace REQ-RTP-S-005
 */
class LcaEncoderOptimizationsTest {

    private static byte[] packLightNibbles(byte[] nibbles4096) {
        byte[] out = new byte[2048];
        for (int i = 0; i < 2048; i++) {
            out[i] = (byte) ((nibbles4096[i << 1] & 0x0F) | ((nibbles4096[(i << 1) | 1] & 0x0F) << 4));
        }
        return out;
    }

    private static byte[] buildLightFromCurvePattern(int curveId, int[] curveValues4096) {
        int[] curveToYzx = LcaSectionCodec.CURVE_TO_YZX[curveId];
        byte[] nibbles = new byte[4096];
        for (int h = 0; h < 4096; h++) {
            nibbles[curveToYzx[h]] = (byte) (curveValues4096[h] & 0x0F);
        }
        return packLightNibbles(nibbles);
    }

    @Test
    @DisplayName("selectOptimalCurve1Pass selects all four curves in one pass from section geometry")
    void selectOptimalCurve1PassCoversAllFourCurves() {
        // 1. Vertical pillars -> CURVE_XZY
        int[] vertical = new int[4096];
        for (int y = 0; y < 16; y++) {
            vertical[(y << 8) | (2 << 4) | 2] = 1;
            vertical[(y << 8) | (10 << 4) | 10] = 1;
        }
        assertEquals(LcaSectionCodec.CURVE_XZY, LcaSectionCodec.selectOptimalCurve1Pass(vertical, 0));

        // 2. Sparse 3D cluster spanning 12 octants (within [5..28]) -> CURVE_H3
        int[] sparse3d = new int[4096];
        int[] h3ToYzx = LcaSectionCodec.CURVE_TO_YZX[LcaSectionCodec.CURVE_H3];
        for (int k = 16; k < 768; k++) {
            sparse3d[h3ToYzx[k]] = 1;
        }
        assertEquals(LcaSectionCodec.CURVE_H3, LcaSectionCodec.selectOptimalCurve1Pass(sparse3d, 0));

        // 3. X-aligned horizontal strips across > 28 octants -> CURVE_YZX
        int[] xStrips = new int[4096];
        for (int y = 0; y < 16; y += 2) {
            for (int z = 0; z < 16; z += 2) {
                for (int x = 0; x < 16; x++) {
                    xStrips[(y << 8) | (z << 4) | x] = 1;
                }
            }
        }
        assertEquals(LcaSectionCodec.CURVE_YZX, LcaSectionCodec.selectOptimalCurve1Pass(xStrips, 0));

        // 4. General horizontal strata across > 28 octants -> CURVE_Y_H2
        int[] strata = new int[4096];
        for (int y = 0; y < 10; y++) {
            for (int z = 0; z < 16; z++) {
                for (int x = 0; x < 16; x++) {
                    strata[(y << 8) | (z << 4) | x] = (y < 6) ? 1 : 2;
                }
            }
        }
        assertEquals(LcaSectionCodec.CURVE_Y_H2, LcaSectionCodec.selectOptimalCurve1Pass(strata, 0));
    }

    @Test
    @DisplayName("SWAR 64-bit Gray-light encoder round-trips word-boundary, single-run, raw-512B, and random patterns bit-exactly")
    void swarGrayLightRoundTripsEdgeAndRandomPatterns(@TempDir Path tempDir) throws Exception {
        byte[][] skyPatterns = new byte[8][];
        byte[][] blkPatterns = new byte[8][];

        // 0: single prefix run ending across word boundary (0..65)
        int[] p0 = new int[4096];
        Arrays.fill(p0, 0, 66, 15);
        skyPatterns[0] = buildLightFromCurvePattern(LcaSectionCodec.CURVE_Y_H2, p0);

        // 1: single suffix run starting at bit 63 (63..4095)
        int[] p1 = new int[4096];
        Arrays.fill(p1, 63, 4096, 12);
        skyPatterns[1] = buildLightFromCurvePattern(LcaSectionCodec.CURVE_Y_H2, p1);

        // 2: single middle run spanning multiple full 64-bit words (64..255)
        int[] p2 = new int[4096];
        Arrays.fill(p2, 64, 256, 9);
        skyPatterns[2] = buildLightFromCurvePattern(LcaSectionCodec.CURVE_Y_H2, p2);

        // 3: runs touching bit 0, bit 63, bit 64, bit 127, bit 4095
        int[] p3 = new int[4096];
        p3[0] = 7;
        p3[63] = 7;
        p3[64] = 7;
        p3[127] = 7;
        p3[4095] = 7;
        skyPatterns[3] = buildLightFromCurvePattern(LcaSectionCodec.CURVE_Y_H2, p3);

        // 4: checkerboard forcing raw 512B bitmap fallback on all 4 planes
        int[] p4 = new int[4096];
        for (int i = 0; i < 4096; i++) {
            p4[i] = ((i & 1) == 0) ? 10 : 5;
        }
        skyPatterns[4] = buildLightFromCurvePattern(LcaSectionCodec.CURVE_Y_H2, p4);

        // 5..7: deterministic random + gradient light patterns
        Random rnd = new Random(0x51A2_2026L);
        for (int idx = 5; idx < 8; idx++) {
            byte[] arr = new byte[2048];
            rnd.nextBytes(arr);
            skyPatterns[idx] = arr;
        }
        for (int idx = 0; idx < 8; idx++) {
            int[] bp = new int[4096];
            for (int h = 0; h < 4096; h++) {
                bp[h] = ((h / (idx + 3)) + (h >>> 6) + idx) & 0x0F;
            }
            blkPatterns[idx] = buildLightFromCurvePattern(LcaSectionCodec.CURVE_H3, bp);
        }

        String[][] blockPals = new String[24][];
        long[][] blockData = new long[24][];
        String[][] biomePals = new String[24][];
        long[][] biomeData = new long[24][];
        byte[][] sky = new byte[24][];
        byte[][] blk = new byte[24][];
        for (int i = 0; i < 24; i++) {
            blockPals[i] = new String[] {"minecraft:air", "minecraft:stone"};
            int[] vox = new int[4096];
            vox[i * 17] = 1;
            blockData[i] = LcaSectionCodec.packBlockLongs(vox, 2);
            biomePals[i] = new String[] {"minecraft:plains"};
            if (i < 8) {
                sky[i] = skyPatterns[i];
                blk[i] = blkPatterns[i];
            }
        }

        try (LcaRegionFileStorage storage = new LcaRegionFileStorage(
                tempDir, LcaRegionReader.STORAGE_KIND_REGION_VOXEL, -4, 24, 4671, false, false, 16, 1.0)) {
            storage.writeFreshChunkDirect(
                    0, 0, 4671, 1L, 2L, "minecraft:full",
                    blockPals, blockData, biomePals, biomeData, sky, blk, new byte[0]);
            storage.writeFreshChunkDirectOffHeap(
                    1, 0, 4671, 1L, 2L, "minecraft:full",
                    blockPals, null, null, null, null, null, null, null, blockData,
                    biomePals, null, biomeData, sky, blk, new byte[0], null);
            storage.flush();

            for (int cx = 0; cx <= 1; cx++) {
                LcaRegionReader.DirectOffHeapChunkView view =
                        storage.readDirectOffHeapChunkView(cx, 0, s -> "minecraft:stone".equals(s) ? 1 : 0);
                assertNotNull(view);
                view.decode();
                LcaDecodedChunkMeta meta = view.directMeta();
                assertNotNull(meta);
                for (int i = 0; i < 8; i++) {
                    LcaDecodedChunkMeta.DecodedSectionMeta secMeta = meta.sections()[i];
                    assertArrayEquals(skyPatterns[i], secMeta.skyLightBytes(), "SkyLight mismatch at chunk=" + cx + " sec=" + i);
                    assertArrayEquals(blkPatterns[i], secMeta.blockLightBytes(), "BlockLight mismatch at chunk=" + cx + " sec=" + i);
                }
            }
        }
    }

    @Test
    @DisplayName("Mode A fast 4/5/6-bit unpack and backward-prepend minority containers round-trip bit-exact across all container modes")
    void fastUnpackAndBackwardPrependContainersRoundTripBitExact(@TempDir Path tempDir) throws Exception {
        int[] paletteSizes = {6, 16, 20, 40}; // 4-bit (<16), 4-bit (==16), 5-bit, 6-bit
        String[][] blockPals = new String[24][];
        long[][] blockData = new long[24][];
        int[][] expectedVoxels = new int[paletteSizes.length][4096];
        String[][] biomePals = new String[24][];
        long[][] biomeData = new long[24][];
        byte[][] sky = new byte[24][];
        byte[][] blk = new byte[24][];

        Map<String, Integer> nameToRuntime = new HashMap<>();
        nameToRuntime.put("minecraft:air", 0);
        for (int p = 1; p < 64; p++) {
            nameToRuntime.put("minecraft:test_block_" + p, p);
        }

        for (int i = 0; i < 24; i++) {
            blockPals[i] = new String[] {"minecraft:air"};
            biomePals[i] = new String[] {"minecraft:plains"};
        }

        Random rnd = new Random(0xBEEF_1234L);
        for (int s = 0; s < paletteSizes.length; s++) {
            int palLen = paletteSizes[s];
            String[] pal = new String[palLen];
            pal[0] = "minecraft:air";
            for (int p = 1; p < palLen; p++) {
                pal[p] = "minecraft:test_block_" + p;
            }
            int[] yzx = new int[4096];
            // State 1: single voxel (rCount == 1, tVox == 1)
            yzx[7] = 1;
            // State 2: two short runs (rCount == 2)
            yzx[20] = 2;
            yzx[21] = 2;
            yzx[300] = 2;
            yzx[301] = 2;
            // State 3: isolated singletons (tVox == rCount -> TAG_DELTA_ARRAY fast path)
            for (int v = 40; v < 800; v += 19) {
                yzx[v] = 3;
            }
            // State 4: dense alternating (> 500 runs -> forced TAG_BITMAP 1-pass fast path)
            for (int v = 1024; v < 3072; v += 2) {
                yzx[v] = 4;
            }
            // State 5: long single run (> 257 voxels -> TAG_SINGLETON subTag 2)
            for (int v = 3200; v < 3500; v++) {
                yzx[v] = 5;
            }
            // Remaining states: mixed multi-runs across remaining space
            for (int p = 6; p < palLen; p++) {
                int base = 3500 + ((p - 6) * 15);
                if (base + 5 < 4096) {
                    yzx[base] = p;
                    yzx[base + 1] = p;
                    yzx[base + 4] = p;
                } else {
                    yzx[100 + rnd.nextInt(800)] = p;
                }
            }
            // Ensure palette[0] is NOT always dominant on section 1 (tests non-zero dominant remap)
            if (s == 1) {
                for (int v = 0; v < 4096; v++) {
                    if (yzx[v] == 0) {
                        yzx[v] = 15;
                    }
                }
                yzx[0] = 0;
            }

            blockPals[s] = pal;
            blockData[s] = LcaSectionCodec.packBlockLongs(yzx, palLen);
            for (int v = 0; v < 4096; v++) {
                expectedVoxels[s][v] = nameToRuntime.get(pal[yzx[v]]);
            }
        }

        try (LcaRegionFileStorage storage = new LcaRegionFileStorage(
                tempDir, LcaRegionReader.STORAGE_KIND_REGION_VOXEL, -4, 24, 4671, false, false, 16, 1.0)) {
            storage.writeFreshChunkDirect(
                    0, 0, 4671, 10L, 20L, "minecraft:full",
                    blockPals, blockData, biomePals, biomeData, sky, blk, new byte[0]);
            storage.writeFreshChunkDirectOffHeap(
                    1, 0, 4671, 10L, 20L, "minecraft:full",
                    blockPals, null, null, null, null, null, null, null, blockData,
                    biomePals, null, biomeData, sky, blk, new byte[0], null);
            storage.flush();

            for (int cx = 0; cx <= 1; cx++) {
                LcaRegionReader.DirectOffHeapChunkView view =
                        storage.readDirectOffHeapChunkView(cx, 0, nameToRuntime::get);
                assertNotNull(view);
                view.decode();
                for (int s = 0; s < paletteSizes.length; s++) {
                    LcaBlockSection sec = view.materializeSnapshot().tryExtractBlockSection(s, nameToRuntime::get);
                    assertNotNull(sec, "Expected non-uniform Mode A section at cx=" + cx + " sec=" + s);
                    int[] palRuntime = sec.paletteRuntimeIds();
                    for (int v = 0; v < 4096; v++) {
                        int actualRuntime = palRuntime[sec.queryVoxelOrdinal(v)];
                        assertEquals(expectedVoxels[s][v], actualRuntime,
                                "Voxel mismatch at cx=" + cx + " sec=" + s + " v=" + v);
                    }
                }
            }
        }
    }
}
