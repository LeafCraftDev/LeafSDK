package io.github.dailystruggle.anvil.kinematics;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Gate 1 tests for {@link VoxelDeltaRing} ({@code goldleaf-ADR-056} {@code KTELEM-04},
 * {@code REQ-GL-OPS-010}).
 */
final class VoxelDeltaRingTest {

  @Test
  void voxelDeltaRingRoundTripsExtremeCoordsShortCircuitsViaBloomMaskAndFiltersBySeq() {
    try (KinematicSlabPool pool = KinematicSlabPool.ofMaxMegabytes(4)) {
      assertThrows(IllegalArgumentException.class, () -> new VoxelDeltaRing(pool, 256));
      assertThrows(IllegalArgumentException.class, () -> new VoxelDeltaRing(pool, 3000));

      try (VoxelDeltaRing ring = new VoxelDeltaRing(pool, 512)) {
        long tick = (1L << 34) + 100L;
        long seq0 = ring.append(tick, 29_999_900, -64, -29_999_900, 1, 2, 0x05);
        long seq1 = ring.append(tick, 10, 70, 10, 100, 200, 0x01);
        long seq2 = ring.append(tick + 1, 12, 72, 12, 200, 300, 0x02);
        assertEquals(0L, seq0);
        assertEquals(1L, seq1);
        assertEquals(2L, seq2);

        // Query extreme world coordinate.
        List<Long> hits = new ArrayList<>();
        int matched =
            ring.forEachInAabb(
                29_999_890,
                -100,
                -29_999_910,
                29_999_910,
                0,
                -29_999_890,
                -1L,
                (t, mSeq, x, y, z, oldId, newId, flags) -> {
                  assertEquals(tick, t);
                  assertEquals(0L, mSeq);
                  assertEquals(29_999_900, x);
                  assertEquals(-64, y);
                  assertEquals(-29_999_900, z);
                  assertEquals(1, oldId);
                  assertEquals(2, newId);
                  assertEquals(0x05, flags);
                  hits.add(mSeq);
                });
        assertEquals(1, matched);
        assertEquals(List.of(0L), hits);

        // Query since seq1 -> only seq2 returned.
        hits.clear();
        matched =
            ring.forEachInAabb(
                0,
                60,
                0,
                20,
                80,
                20,
                seq1,
                (t, mSeq, x, y, z, oldId, newId, flags) -> hits.add(mSeq));
        assertEquals(1, matched);
        assertEquals(List.of(seq2), hits);

        // Find a chunk coordinate whose 64-bit Bloom bit does not collide with the 2 mutated chunks
        // and verify O(1) bucket short-circuiting.
        int cleanChunkX = 500;
        while (ring.countIntersectingTickBuckets(
                cleanChunkX << 4, 0, (cleanChunkX << 4) + 15, 15)
            != 0) {
          cleanChunkX++;
        }
        assertEquals(
            0,
            ring.countIntersectingTickBuckets(cleanChunkX << 4, 0, (cleanChunkX << 4) + 15, 15));
        assertEquals(
            0,
            ring.forEachInAabb(
                cleanChunkX << 4,
                -64,
                0,
                (cleanChunkX << 4) + 15,
                320,
                15,
                -1L,
                (t, mSeq, x, y, z, oldId, newId, flags) -> {
                  throw new AssertionError("Should not visit clean chunk");
                }));

        // Inverted AABB bounds and large AABB (>= 64 chunks => full mask -1L).
        assertEquals(0, ring.forEachInAabb(10, 0, 0, 5, 10, 10, -1L, (a, b, c, d, e, f, g, h) -> {}));
        assertEquals(0, ring.countIntersectingTickBuckets(10, 0, 5, 10));
        assertEquals(-1L, VoxelDeltaRing.queryChunkMask64(0, 0, 256, 256));
        assertEquals(0L, VoxelDeltaRing.queryChunkMask64(10, 0, 5, 10));

        // Append > 256 distinct ticks to exercise unbucketed tail fallback scan.
        for (int i = 0; i < 270; i++) {
          ring.append(tick + 10 + i, 10, 70, 10, i, i + 1, 0);
        }
        int totalAfterWrap =
            ring.forEachInAabb(
                10, 70, 10, 10, 70, 10, -1L, (a, b, c, d, e, f, g, h) -> {});
        assertEquals(271, totalAfterWrap);

        ring.close();
        assertEquals(0, ring.forEachInAabb(0, 0, 0, 20, 80, 20, -1L, (a, b, c, d, e, f, g, h) -> {}));
        assertEquals(0, ring.countIntersectingTickBuckets(0, 0, 20, 20));
        assertThrows(IllegalStateException.class, () -> ring.append(1L, 0, 0, 0, 0, 1, 0));
      }
      assertEquals(0, pool.activeLeaseCount());
      assertEquals(0L, pool.leasedBytes());
    }
    try (KinematicSlabPool tiny = KinematicSlabPool.ofMaxBytes(1024L)) {
      assertThrows(IllegalStateException.class, () -> new VoxelDeltaRing(tiny, 512));
    }
  }
}
