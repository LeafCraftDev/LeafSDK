package io.github.dailystruggle.anvil.pitr;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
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
}
