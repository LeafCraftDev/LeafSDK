package io.github.dailystruggle.anvil.pitr;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 verification suite for {@code goldleaf-ADR-054} ({@code REQ-GL-STOR-010}):
 * flattened star topology ({@code <= 2} node reads across 100+ epochs), automatic re-anchoring
 * above {@code 16} dirty octants, {@code 0 B} reuse on unchanged/reverted epochs, and forced
 * 64-bit {@code contentHash64} collision exact-byte verification ({@code S-004}).
 */
@DisplayName("goldleaf-ADR-054 - Star delta <= 2-hop invariant & hash-collision guard")
class LcpStarDeltaParityTest {

  @Test
  void starTopologyBoundsReadsToAtMostTwoAcross100EpochsAndReanchorsOnDenseEdit(@TempDir Path dir)
      throws IOException {
    int[][] sections = new int[4][4096];
    // Populate section 1 with non-uniform alternating stone/dirt across all 64 octants so a full
    // SectionMerkleNode is sizable and sparse star deltas easily stay under the 65% threshold.
    for (int y = 0; y < 16; y++) {
      for (int z = 0; z < 16; z++) {
        for (int x = 0; x < 16; x++) {
          int oct = LcpMerkleOctantPool.octantIndex(x, y, z);
          sections[1][(y << 8) | (z << 4) | x] = ((x + y + z) & 1) == 0 ? (oct % 11 + 1) : (oct % 7 + 2);
        }
      }
    }
    int[] initialSec1 = Arrays.copyOf(sections[1], 4096);

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, PitrConfig.defaults())) {
      engine.beginEpoch(1000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, sections).commit();
      long initialRootId = engine.resolveChunkRootId("minecraft:overworld", 0, 0, 1L);

      // Commit 100 consecutive sparse epochs modifying only 1 voxel in octant 0.
      for (int ep = 2; ep <= 101; ep++) {
        sections[1][0] = 20 + ep;
        engine
            .beginEpoch(ep * 1000L, EpochTier.HOT)
            .putChunkVoxels("minecraft:overworld", 0, 0, sections)
            .commit();
        long rootId = engine.resolveChunkRootId("minecraft:overworld", 0, 0, ep);
        long[] secRefs = engine.merklePool().decodeChunkRoot(rootId);
        LcpMerkleOctantPool.DecodedSectionNode node = engine.merklePool().decodeSectionNode(secRefs[1]);
        assertTrue(node.nodeReadsUsed() <= 2, "Star topology exceeded 2 reads at epoch " + ep);
        assertArrayEquals(sections[1], engine.merklePool().decodeSection(secRefs[1]));
      }
      assertTrue(engine.merklePool().starDeltaSectionsEmitted() >= 90);

      // Revert back to epoch 1 state -> exact content-addressed ChunkMerkleRoot reuse (0 B new slabs).
      int poolCountBeforeRevert = engine.slabPool().allLocations().size();
      sections[1] = Arrays.copyOf(initialSec1, 4096);
      engine.beginEpoch(102_000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, sections).commit();
      assertEquals(initialRootId, engine.resolveChunkRootId("minecraft:overworld", 0, 0, 102L));
      assertEquals(poolCountBeforeRevert, engine.slabPool().allLocations().size());

      // Dense edit modifying 24 octants (> 16) forces fresh self-contained anchor (nodeReadsUsed == 1).
      for (int oct = 0; oct < 24; oct++) {
        int baseY = ((oct >>> 4) & 3) << 2;
        int baseZ = ((oct >>> 2) & 3) << 2;
        int baseX = (oct & 3) << 2;
        sections[1][(baseY << 8) | (baseZ << 4) | baseX] = 99;
      }
      engine.beginEpoch(103_000L, EpochTier.HOT).putChunkVoxels("minecraft:overworld", 0, 0, sections).commit();
      long denseRoot = engine.resolveChunkRootId("minecraft:overworld", 0, 0, 103L);
      long denseSecRef = engine.merklePool().decodeChunkRoot(denseRoot)[1];
      LcpMerkleOctantPool.DecodedSectionNode denseNode = engine.merklePool().decodeSectionNode(denseSecRef);
      assertEquals(1, denseNode.nodeReadsUsed(), "Dense edit (>16 octants) must re-anchor");
      assertEquals(0L, denseNode.starAnchorBlockId());
    }
  }

  @Test
  void forcedContentHashCollisionIsRejectedByExactByteCheck(@TempDir Path dir) throws IOException {
    try (LcpSlabPool pool = new LcpSlabPool(dir.resolve("pool"), 16L * 1024 * 1024, 256 * 1024)) {
      byte[] payloadA = "exact-payload-alpha-0001".getBytes(StandardCharsets.UTF_8);
      byte[] payloadB = "exact-payload-bravo-0002".getBytes(StandardCharsets.UTF_8);
      long forcedHash = 0x1122334455667788L;

      long idA = pool.putSlabWithHash(0, LcpArchiveFormat.CODEC_MERKLE_OCTANT, 0L, 0, payloadA, forcedHash);
      long idA2 = pool.putSlabWithHash(0, LcpArchiveFormat.CODEC_MERKLE_OCTANT, 0L, 0, payloadA, forcedHash);
      long idB = pool.putSlabWithHash(0, LcpArchiveFormat.CODEC_MERKLE_OCTANT, 0L, 0, payloadB, forcedHash);

      assertEquals(idA, idA2, "Identical bytes must deduplicate");
      assertNotEquals(idA, idB, "Colliding 64-bit hash with different bytes MUST NOT alias (S-004)");
      assertEquals(1L, pool.dedupHits());
      assertEquals(1L, pool.hashCollisionsAvoided());
      assertArrayEquals(payloadA, pool.readSlab(idA).payload());
      assertArrayEquals(payloadB, pool.readSlab(idB).payload());
    }
  }

  @Test
  void layerNbtStarDiffReanchorsWhenExceedingRatioAndReusesAnchorOnRevert(@TempDir Path dir)
      throws IOException {
    Map<String, byte[]> base = new LinkedHashMap<>();
    for (int i = 0; i < 12; i++) {
      base.put("inv.slot" + i, ("item-payload-value-" + i).getBytes(StandardCharsets.UTF_8));
    }
    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, PitrConfig.defaults())) {
      engine
          .beginEpoch(1000L, EpochTier.HOT)
          .putLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, base)
          .commit();

      // Sparse edit (1 key changed) -> star delta
      Map<String, byte[]> sparse = new LinkedHashMap<>(base);
      sparse.put("inv.slot0", "changed-once".getBytes(StandardCharsets.UTF_8));
      engine
          .beginEpoch(2000L, EpochTier.HOT)
          .putLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, sparse)
          .commit();
      LcpEpochMap.CoordKey key =
          new LcpEpochMap.CoordKey(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, 0);
      assertTrue(engine.loadEpoch(2L).entries().get(key).deltaBlockId() > 0L);

      // Revert back to exact base -> drops deltaBlockId to 0
      engine
          .beginEpoch(3000L, EpochTier.HOT)
          .putLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, base)
          .commit();
      assertEquals(0L, engine.loadEpoch(3L).entries().get(key).deltaBlockId());

      // Dense rewrite (all keys replaced) -> re-anchors with deltaBlockId == 0
      Map<String, byte[]> dense = new LinkedHashMap<>();
      for (int i = 0; i < 12; i++) {
        dense.put("new.slot" + i, ("brand-new-dense-payload-" + i).getBytes(StandardCharsets.UTF_8));
      }
      engine
          .beginEpoch(4000L, EpochTier.HOT)
          .putLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, dense)
          .commit();
      assertEquals(0L, engine.loadEpoch(4L).entries().get(key).deltaBlockId());
      assertArrayEquals(
          dense.get("new.slot3"),
          engine.checkoutLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, 4L)
              .get("new.slot3"));

      // Snapshot-pinned checkoutLayerNbt overload must match epoch-ID checkout for both delta and anchor epochs.
      LcpEpochMap.EpochSnapshot snap2 = engine.loadEpoch(2L);
      LcpEpochMap.EpochSnapshot snap4 = engine.loadEpoch(4L);
      assertArrayEquals(
          sparse.get("inv.slot0"),
          engine
              .checkoutLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, snap2)
              .get("inv.slot0"));
      assertArrayEquals(
          dense.get("new.slot3"),
          engine
              .checkoutLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, snap4)
              .get("new.slot3"));
    }
  }

  @Test
  void flatRleAndSparseVoxelDelta4dAndDyadicLayerNbtPreserveExactParityThroughCompaction(
      @TempDir Path dir) throws IOException {
    // Realistic layered Minecraft terrain section -> FLAT_RLE full anchor + RLE VoxelDelta4D diffs.
    int[][] secs = new int[4][4096];
    for (int y = 0; y < 16; y++) {
      for (int z = 0; z < 16; z++) {
        for (int x = 0; x < 16; x++) {
          secs[1][(y << 8) | (z << 4) | x] = (y < 8) ? 1 : ((y == 8) ? 2 : 0);
        }
      }
    }
    Map<String, byte[]> liveBe = new LinkedHashMap<>();
    for (int i = 0; i < 8; i++) {
      liveBe.put(i + ",64," + i, ("chest-initial-inventory-contents-" + i).getBytes(StandardCharsets.UTF_8));
    }

    int[][] expectedSec1 = new int[9][];
    List<Map<String, byte[]>> expectedBe = new ArrayList<>();
    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, PitrConfig.defaults())) {
      expectedSec1[0] = Arrays.copyOf(secs[1], 4096);
      expectedBe.add(new LinkedHashMap<>(liveBe));
      engine
          .beginEpoch(1_700_000_000_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, secs)
          .putLayerNbt(LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK, "minecraft:overworld", 0, 0, 0, liveBe)
          .commit();

      // 8 sequential epochs each carving a distinct 3x3x3 box + updating 2 distinct chests so
      // dyadic incremental diffs beat cumulative root diffs on both Layer 0 and Layer 1.
      for (int ep = 1; ep <= 8; ep++) {
        int bx = (ep * 2) % 12;
        int bz = ((ep / 2) * 3) % 12;
        for (int dy = 0; dy < 3; dy++) {
          for (int dz = 0; dz < 3; dz++) {
            for (int dx = 0; dx < 3; dx++) {
              secs[1][((6 + dy) << 8) | ((bz + dz) << 4) | (bx + dx)] = 3 + ep;
            }
          }
        }
        expectedSec1[ep] = Arrays.copyOf(secs[1], 4096);
        liveBe.put("ep" + ep + ",64,0", ("updated-chest-payload-epoch-" + ep + "-extra-data").getBytes(StandardCharsets.UTF_8));
        liveBe.remove(((ep - 1) % 8) + ",64," + ((ep - 1) % 8));
        expectedBe.add(new LinkedHashMap<>(liveBe));

        engine
            .beginEpoch(1_700_000_000_000L + ep * 3_600_000L, EpochTier.HOT)
            .putChunkVoxels("minecraft:overworld", 0, 0, secs)
            .putLayerNbt(LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK, "minecraft:overworld", 0, 0, 0, liveBe)
            .commit();
      }

      assertTrue(engine.merklePool().flatRleSectionsEmitted() >= 1L, "Expected FLAT_RLE anchor");
      assertTrue(engine.merklePool().voxelDelta4dSectionsEmitted() >= 1L, "Expected VOXEL_DELTA_4D deltas");
      assertTrue(engine.verify().healthy(), "Expected healthy archive with FLAT_RLE + VOXEL_DELTA_4D");

      // Verify exact L_inf = 0 checkout across all 9 epochs (including after reopen).
      for (int ep = 0; ep <= 8; ep++) {
        int[][] dec = engine.checkoutChunkVoxels("minecraft:overworld", 0, 0, ep + 1L);
        assertArrayEquals(expectedSec1[ep], dec[1], "Voxel mismatch at epoch " + (ep + 1));
        Map<String, byte[]> beOut =
            engine.checkoutLayerNbt(LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK, "minecraft:overworld", 0, 0, 0, ep + 1L);
        assertEquals(expectedBe.get(ep).keySet(), beOut.keySet());
        for (var entry : expectedBe.get(ep).entrySet()) {
          assertArrayEquals(entry.getValue(), beOut.get(entry.getKey()));
        }
      }
    }

    // Reopen read-only and verify full parity + diffBox across FLAT_RLE and VOXEL_DELTA_4D.
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(dir, PitrConfig.defaults())) {
      assertTrue(ro.verify().healthy());
      for (int ep = 0; ep <= 8; ep++) {
        assertArrayEquals(expectedSec1[ep], ro.checkoutChunkVoxels("minecraft:overworld", 0, 0, ep + 1L)[1]);
      }
      assertFalse(ro.diffBox("minecraft:overworld", 1L, 9L, 0, -48, 0, 15, -33, 15, -4, 4).diffs().isEmpty());
    }
  }

  @Test
  void compactionReachabilityPreservesAllLiveSectionsAcrossPruneAndRewrite(@TempDir Path dir)
      throws IOException {
    PitrConfig cfg =
        new PitrConfig(
            300,
            1, // 1h hot retention so older epochs prune during compaction
            60,
            1,
            1,
            1,
            64,
            1024,
            16,
            0.10,
            LcpArchiveFormat.ContainerPolicy.QUARANTINE_DIFF);
    int[][] latestExpected = new int[4][4096];
    long baseWall = 1_700_000_000_000L;
    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, cfg)) {
      int[][] secs = new int[4][4096];
      // Section 0: dominant stone + scattered ores (DOM_BITPLANE / FLAT_RLE)
      Arrays.fill(secs[0], 1);
      for (int i = 0; i < 4096; i += 17) {
        secs[0][i] = 14 + (i % 5);
      }
      // Section 1: layered terrain + fine mutations (FLAT_RLE + VOXEL_DELTA_4D)
      for (int y = 0; y < 16; y++) {
        Arrays.fill(secs[1], y * 256, (y + 1) * 256, (y < 8) ? 1 : (y < 14 ? 3 : 2));
      }
      // Section 2: high-entropy noise (triggers octant-tree / STAR_DELTA / FULL_RLE)
      for (int i = 0; i < 4096; i++) {
        secs[2][i] = ((i * 31) ^ (i >>> 3)) & 0xFF;
      }

      for (int ep = 0; ep < 6; ep++) {
        secs[1][100 + ep] = 50 + ep;
        secs[2][ep] = 500 + ep;
        engine
            .beginEpoch(baseWall + ep * 1_800_000L, EpochTier.HOT)
            .putChunkVoxels("minecraft:overworld", 0, 0, secs)
            .putChunkVoxels("minecraft:overworld", 1, 0, secs)
            .commit();
      }
      for (int s = 0; s < 4; s++) {
        latestExpected[s] = Arrays.copyOf(secs[s], 4096);
      }

      // Advance past hot retention for early epochs and compact with segment rewrite.
      engine.compact(baseWall + 10 * 1_800_000L, java.util.Set.of());
      assertTrue(engine.verify().healthy(), "Archive must remain healthy after header-only reachability sweep");

      List<Long> remaining = engine.listEpochIds();
      assertFalse(remaining.isEmpty());
      long newestId = remaining.get(remaining.size() - 1);
      int[][] decoded = engine.checkoutChunkVoxels("minecraft:overworld", 0, 0, newestId);
      for (int s = 0; s < 4; s++) {
        assertArrayEquals(latestExpected[s], decoded[s], "Section " + s + " mismatch after compaction");
      }
    }
  }

  @Test
  void epochHeaderReadsFixedPrefixAndFallsBackToMirrorOnPrimaryHeaderCorruption(@TempDir Path dir)
      throws IOException {
    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, PitrConfig.defaults())) {
      int[][] secs = new int[2][4096];
      Arrays.fill(secs[0], 1);
      var snap =
          engine
              .beginEpoch(1_700_000_000_000L, EpochTier.HOT)
              .withAnchorTick(12345L)
              .putChunkVoxels("minecraft:overworld", 0, 0, secs)
              .commit();

      Path mapsDir = dir.resolve("maps");
      LcpEpochMap.EpochHeader fastHdr = LcpEpochMap.readEpochHeader(mapsDir, snap.epochId());
      assertEquals(snap.epochId(), fastHdr.epochId());
      assertEquals(snap.wallTimeMillis(), fastHdr.wallTimeMillis());
      assertEquals(snap.tier(), fastHdr.tier());
      assertEquals(snap.anchorTick(), fastHdr.anchorTick());
      assertEquals(snap.skipKind(), fastHdr.skipKind());
      assertEquals(snap.baseEpochId(), fastHdr.baseEpochId());

      // Corrupt primary magic bytes so prefix reader must fail over to Tier-2 tail mirror.
      Path epFile = LcpEpochMap.epochPath(mapsDir, snap.epochId());
      byte[] raw = java.nio.file.Files.readAllBytes(epFile);
      raw[4] ^= (byte) 0xFF;
      raw[5] ^= (byte) 0xFF;
      java.nio.file.Files.write(epFile, raw);

      LcpEpochMap.EpochHeader mirrorHdr = LcpEpochMap.readEpochHeader(mapsDir, snap.epochId());
      assertEquals(fastHdr, mirrorHdr, "Corrupt primary header must fail over to tail mirror");
    }
  }
}
