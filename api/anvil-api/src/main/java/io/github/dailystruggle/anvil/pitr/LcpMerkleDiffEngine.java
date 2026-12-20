package io.github.dailystruggle.anvil.pitr;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Zero-injection {@code O(1)} pointer-equality Merkle Octant diff engine and single-voxel 4D
 * history scanner ({@code goldleaf-ADR-054}, {@code PITR-02}, {@code PITR-07}).
 *
 * <p>Skips identical chunks, sections, and {@code 4x4x4} octants purely via content-addressed ID
 * equality without requiring any embedded Bloom or hash structures inside {@code .lcp} slabs.</p>
 *
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace S-004
 */
public final class LcpMerkleDiffEngine {

  /** Single voxel state change discovered between two epochs. */
  public record VoxelDiff(int x, int y, int z, int oldState, int newState) {}

  /** Bounding-box diff result including subtree skip telemetry. */
  public record BoxDiffResult(
      List<VoxelDiff> diffs,
      int chunksSkipped,
      int sectionsSkipped,
      int octantsSkipped,
      int octantsDecoded) {}

  /** Single-voxel transition recorded across retained epochs without embedded skip filters. */
  public record VoxelEpochTransition(long epochId, int oldState, int newState) {}

  private final LcpMerkleOctantPool merklePool;

  public LcpMerkleDiffEngine(LcpMerkleOctantPool merklePool) {
    this.merklePool = Objects.requireNonNull(merklePool, "merklePool");
  }

  /**
   * Computes the exact {@code L_inf = 0} voxel difference inside {@code [minX..maxX] x [minY..maxY]
   * x [minZ..maxZ]} between {@code snapA} and {@code snapB} using {@code O(1)} pointer equality at
   * chunk, section, and {@code 4x4x4} octant levels.
   */
  public BoxDiffResult diffBox(
      String worldId,
      LcpEpochMap.EpochSnapshot snapA,
      LcpEpochMap.EpochSnapshot snapB,
      int minX,
      int minY,
      int minZ,
      int maxX,
      int maxY,
      int maxZ,
      int minSectionY,
      int sectionCount)
      throws IOException {
    List<VoxelDiff> diffs = new ArrayList<>();
    int chunksSkipped = 0;
    int sectionsSkipped = 0;
    int octantsSkipped = 0;
    int octantsDecoded = 0;

    int minCx = Math.floorDiv(minX, 16);
    int maxCx = Math.floorDiv(maxX, 16);
    int minCz = Math.floorDiv(minZ, 16);
    int maxCz = Math.floorDiv(maxZ, 16);
    int minSec = Math.max(0, Math.floorDiv(minY, 16) - minSectionY);
    int maxSec = Math.min(sectionCount - 1, Math.floorDiv(maxY, 16) - minSectionY);

    for (int cx = minCx; cx <= maxCx; cx++) {
      for (int cz = minCz; cz <= maxCz; cz++) {
        int rx = Math.floorDiv(cx, 32);
        int rz = Math.floorDiv(cz, 32);
        int localIdx = ((cz & 31) << 5) | (cx & 31);
        LcpEpochMap.CoordKey key =
            new LcpEpochMap.CoordKey(LcpArchiveFormat.LAYER_VOXEL, worldId, rx, rz, localIdx, 0);
        LcpEpochMap.MapEntry entryA = snapA.entries().get(key);
        LcpEpochMap.MapEntry entryB = snapB.entries().get(key);
        long rootA = entryA != null ? entryA.anchorBlockId() : 0L;
        long rootB = entryB != null ? entryB.anchorBlockId() : 0L;
        if (rootA == rootB) {
          chunksSkipped++;
          continue;
        }
        long[] secsA = rootA > 0L ? merklePool.decodeChunkRoot(rootA) : null;
        long[] secsB = rootB > 0L ? merklePool.decodeChunkRoot(rootB) : null;

        int lx0 = Math.max(0, minX - (cx << 4));
        int lx1 = Math.min(15, maxX - (cx << 4));
        int lz0 = Math.max(0, minZ - (cz << 4));
        int lz1 = Math.min(15, maxZ - (cz << 4));

        for (int s = minSec; s <= maxSec; s++) {
          long secRefA = (secsA != null && s < secsA.length) ? secsA[s] : LcpMerkleOctantPool.inlineUniformRef(0);
          long secRefB = (secsB != null && s < secsB.length) ? secsB[s] : LcpMerkleOctantPool.inlineUniformRef(0);
          if (secRefA == secRefB) {
            sectionsSkipped++;
            continue;
          }
          int secBaseY = (minSectionY + s) << 4;
          int ly0 = Math.max(0, minY - secBaseY);
          int ly1 = Math.min(15, maxY - secBaseY);

          LcpMerkleOctantPool.DecodedSectionNode nodeA = merklePool.decodeSectionNode(secRefA);
          LcpMerkleOctantPool.DecodedSectionNode nodeB = merklePool.decodeSectionNode(secRefB);

          for (int oy = ly0 >>> 2; oy <= (ly1 >>> 2); oy++) {
            for (int oz = lz0 >>> 2; oz <= (lz1 >>> 2); oz++) {
              for (int ox = lx0 >>> 2; ox <= (lx1 >>> 2); ox++) {
                int octIdx = (oy << 4) | (oz << 2) | ox;
                long octRefA = nodeA.octantRefs()[octIdx];
                long octRefB = nodeB.octantRefs()[octIdx];
                if (merklePool.octantsEqual(octRefA, octRefB)) {
                  octantsSkipped++;
                  continue;
                }
                octantsDecoded++;
                int[] mA = merklePool.decodeOctantMorton(octRefA);
                int[] mB = merklePool.decodeOctantMorton(octRefB);
                int baseX = (cx << 4) | (ox << 2);
                int baseY = secBaseY | (oy << 2);
                int baseZ = (cz << 4) | (oz << 2);
                for (int m = 0; m < 64; m++) {
                  if (mA[m] != mB[m]) {
                    int wx = baseX | LcpArchiveFormat.mortonX(m);
                    int wy = baseY | LcpArchiveFormat.mortonY(m);
                    int wz = baseZ | LcpArchiveFormat.mortonZ(m);
                    if (wx >= minX && wx <= maxX && wy >= minY && wy <= maxY && wz >= minZ && wz <= maxZ) {
                      diffs.add(new VoxelDiff(wx, wy, wz, mA[m], mB[m]));
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
    return new BoxDiffResult(diffs, chunksSkipped, sectionsSkipped, octantsSkipped, octantsDecoded);
  }

  /**
   * Walks retained epochs in ascending order to extract every net state change at {@code (x, y, z)}
   * skipping unchanged octants via {@code O(1)} {@code octRef} pointer equality ({@code 0 B}
   * injected filter metadata).
   */
  public List<VoxelEpochTransition> voxelHistory(
      String worldId,
      List<LcpEpochMap.EpochSnapshot> orderedEpochs,
      int x,
      int y,
      int z,
      int minSectionY)
      throws IOException {
    List<VoxelEpochTransition> transitions = new ArrayList<>();
    if (orderedEpochs.isEmpty()) {
      return transitions;
    }
    int cx = Math.floorDiv(x, 16);
    int cz = Math.floorDiv(z, 16);
    int rx = Math.floorDiv(cx, 32);
    int rz = Math.floorDiv(cz, 32);
    int localIdx = ((cz & 31) << 5) | (cx & 31);
    int secIdx = Math.floorDiv(y, 16) - minSectionY;
    int lx = Math.floorMod(x, 16);
    int ly = Math.floorMod(y, 16);
    int lz = Math.floorMod(z, 16);
    int octIdx = LcpMerkleOctantPool.octantIndex(lx, ly, lz);
    int mortonIdx = LcpArchiveFormat.morton3D(lx & 3, ly & 3, lz & 3);
    LcpEpochMap.CoordKey key =
        new LcpEpochMap.CoordKey(LcpArchiveFormat.LAYER_VOXEL, worldId, rx, rz, localIdx, 0);

    boolean initialized = false;
    long prevOctRef = Long.MIN_VALUE;
    int prevState = 0;

    for (LcpEpochMap.EpochSnapshot snap : orderedEpochs) {
      LcpEpochMap.MapEntry entry = snap.entries().get(key);
      long octRef =
          entry != null && entry.anchorBlockId() > 0L
              ? merklePool.resolveOctantRef(entry.anchorBlockId(), secIdx, octIdx)
              : LcpMerkleOctantPool.inlineUniformRef(0);
      if (initialized && octRef == prevOctRef) {
        continue;
      }
      int state =
          LcpMerkleOctantPool.isInlineUniform(octRef)
              ? LcpMerkleOctantPool.uniformStateId(octRef)
              : merklePool.decodeOctantMorton(octRef)[mortonIdx];
      if (!initialized) {
        initialized = true;
      } else if (state != prevState) {
        transitions.add(new VoxelEpochTransition(snap.epochId(), prevState, state));
      }
      prevOctRef = octRef;
      prevState = state;
    }
    return transitions;
  }
}
