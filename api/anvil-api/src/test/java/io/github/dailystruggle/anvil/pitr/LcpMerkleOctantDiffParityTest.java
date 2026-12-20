package io.github.dailystruggle.anvil.pitr;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpMerkleDiffEngine.BoxDiffResult;
import io.github.dailystruggle.anvil.pitr.LcpMerkleDiffEngine.VoxelDiff;
import io.github.dailystruggle.anvil.pitr.LcpMerkleDiffEngine.VoxelEpochTransition;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 verification suite for {@code goldleaf-ADR-054} ({@code REQ-GL-STOR-010}):
 * bit-exact {@code L_inf = 0} parity between {@code O(1)} pointer-equality Merkle octant
 * bounding-box diffing and brute-force dense diffing, zero-injection 24-epoch voxel history, and
 * {@code 0 B} inline uniform octant/section accounting.
 */
@DisplayName("goldleaf-ADR-054 - Merkle Octant O(1) diff & zero-injection history parity")
class LcpMerkleOctantDiffParityTest {

  @Test
  void merkleBoxDiffMatchesBruteForceAndSkipsUnchangedSubtrees(@TempDir Path dir)
      throws IOException {
    int secCount = 8;
    int minSecY = -4;
    Map<Long, int[][]> epoch1World = new HashMap<>();
    Map<Long, int[][]> epoch2World = new HashMap<>();
    Random rng = new Random(2026L);

    // Populate a 2x2 chunk area spanning negative and positive coordinates (-1..0, -1..0).
    for (int cx = -1; cx <= 0; cx++) {
      for (int cz = -1; cz <= 0; cz++) {
        int[][] secs = new int[secCount][4096];
        for (int s = 0; s < secCount; s++) {
          if (s < 3) {
            Arrays.fill(secs[s], 1); // uniform stone
          } else if (s == 3) {
            for (int i = 0; i < 4096; i++) {
              secs[s][i] = (i % 7 == 0) ? 2 : 1;
            }
          } else {
            Arrays.fill(secs[s], 0); // uniform air
          }
        }
        epoch1World.put(chunkKey(cx, cz), secs);
        int[][] clone = new int[secCount][4096];
        for (int s = 0; s < secCount; s++) {
          clone[s] = Arrays.copyOf(secs[s], 4096);
        }
        epoch2World.put(chunkKey(cx, cz), clone);
      }
    }

    // Apply surgical edits only inside chunk (0, 0) section 3 (y = -16..-1) and chunk (-1, -1) section 4.
    int[][] c00 = epoch2World.get(chunkKey(0, 0));
    for (int k = 0; k < 18; k++) {
      int lx = rng.nextInt(8);
      int ly = rng.nextInt(8);
      int lz = rng.nextInt(8);
      c00[3][(ly << 8) | (lz << 4) | lx] = 5;
    }
    int[][] cm1m1 = epoch2World.get(chunkKey(-1, -1));
    cm1m1[4][(2 << 8) | (3 << 4) | 4] = 12; // chest placed in air section

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, PitrConfig.defaults())) {
      LcpArchiveEngine.EpochBuilder b1 = engine.beginEpoch(1000L, EpochTier.HOT);
      for (int cx = -1; cx <= 0; cx++) {
        for (int cz = -1; cz <= 0; cz++) {
          b1.putChunkVoxels("minecraft:overworld", cx, cz, epoch1World.get(chunkKey(cx, cz)));
        }
      }
      b1.commit();

      LcpArchiveEngine.EpochBuilder b2 = engine.beginEpoch(2000L, EpochTier.HOT);
      for (int cx = -1; cx <= 0; cx++) {
        for (int cz = -1; cz <= 0; cz++) {
          b2.putChunkVoxels("minecraft:overworld", cx, cz, epoch2World.get(chunkKey(cx, cz)));
        }
      }
      b2.commit();

      int minX = -16;
      int maxX = 15;
      int minY = minSecY * 16;
      int maxY = (minSecY + secCount) * 16 - 1;
      int minZ = -16;
      int maxZ = 15;

      BoxDiffResult merkleDiff =
          engine.diffBox(
              "minecraft:overworld", 1L, 2L, minX, minY, minZ, maxX, maxY, maxZ, minSecY, secCount);

      // Compute brute-force ground-truth voxel diff across all 4 chunks.
      Map<String, VoxelDiff> truth = new HashMap<>();
      for (int cx = -1; cx <= 0; cx++) {
        for (int cz = -1; cz <= 0; cz++) {
          int[][] a = epoch1World.get(chunkKey(cx, cz));
          int[][] b = epoch2World.get(chunkKey(cx, cz));
          for (int s = 0; s < secCount; s++) {
            int baseY = (minSecY + s) << 4;
            for (int yzx = 0; yzx < 4096; yzx++) {
              if (a[s][yzx] != b[s][yzx]) {
                int wx = (cx << 4) | (yzx & 15);
                int wy = baseY | ((yzx >>> 8) & 15);
                int wz = (cz << 4) | ((yzx >>> 4) & 15);
                truth.put(wx + "," + wy + "," + wz, new VoxelDiff(wx, wy, wz, a[s][yzx], b[s][yzx]));
              }
            }
          }
        }
      }

      assertEquals(truth.size(), merkleDiff.diffs().size(), "Exact diff count parity");
      for (VoxelDiff d : merkleDiff.diffs()) {
        assertEquals(truth.get(d.x() + "," + d.y() + "," + d.z()), d);
      }
      assertEquals(2, merkleDiff.chunksSkipped(), "2 untouched chunks must skip in O(1)");
      assertTrue(merkleDiff.sectionsSkipped() >= 12, "Untouched sections must skip in O(1)");
      assertTrue(merkleDiff.octantsSkipped() >= 100, "Untouched 4x4x4 octants must skip in O(1)");
      assertTrue(engine.merklePool().inlineUniformOctants() > 0);
    }
  }

  @Test
  void zeroInjection24EpochSingleVoxelHistoryMatchesGroundTruth(@TempDir Path dir)
      throws IOException {
    int secCount = 6;
    int minSecY = -4;
    int[][] chunk = new int[secCount][4096];
    for (int s = 0; s < secCount; s++) {
      Arrays.fill(chunk[s], s < 2 ? 1 : 0);
    }

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, PitrConfig.defaults())) {
      for (int ep = 1; ep <= 24; ep++) {
        if (ep == 5) {
          chunk[2][(3 << 8) | (4 << 4) | 5] = 4; // oak_planks at (5, -29, 4)
        } else if (ep == 12) {
          chunk[2][(3 << 8) | (4 << 4) | 5] = 12; // chest at (5, -29, 4)
        } else if (ep == 20) {
          chunk[2][(3 << 8) | (4 << 4) | 5] = 0; // broken back to air
        }
        // Unrelated edit in a different octant every epoch
        chunk[2][(15 << 8) | (15 << 4) | 15] = ep % 5;
        engine.beginEpoch(ep * 60_000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, chunk).commit();
      }

      int targetY = (minSecY + 2) * 16 + 3;
      List<VoxelEpochTransition> hist =
          engine.voxelHistory("minecraft:overworld", 5, targetY, 4, minSecY);
      assertEquals(3, hist.size());
      assertEquals(new VoxelEpochTransition(5L, 0, 4), hist.get(0));
      assertEquals(new VoxelEpochTransition(12L, 4, 12), hist.get(1));
      assertEquals(new VoxelEpochTransition(20L, 12, 0), hist.get(2));

      // Untouched coordinate yields empty history with zero false transitions.
      assertTrue(engine.voxelHistory("minecraft:overworld", 1, targetY, 1, minSecY).isEmpty());
    }
  }

  private static long chunkKey(int cx, int cz) {
    return (((long) cx) << 32) ^ (cz & 0xFFFFFFFFL);
  }
}
