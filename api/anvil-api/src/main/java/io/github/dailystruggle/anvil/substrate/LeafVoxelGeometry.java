package io.github.dailystruggle.anvil.substrate;

/**
 * Canonical zero-allocation {@code 4,096}-voxel coordinate bijections for Minecraft
 * {@code 16x16x16} chunk sections ({@code SUBSTRATE-ICD-1.0} section 4).
 *
 * <p>Provides exact precomputed bijective mappings between:
 * <ul>
 *   <li>Mojang {@code YZX} linear indices ({@code (y << 8) | (z << 4) | x})</li>
 *   <li>{@code .lca} {@code CURVE_H3} / {@code octreeOccupancyMask64} coordinates
 *       ({@code LcaSectionCodec#xyzToOctreeHilbert12})</li>
 *   <li>{@code .lcp} 3D Morton {@code 4x4x4} octant coordinates
 *       ({@code (mortonOctIdx << 6) | mortonLocal6})</li>
 * </ul>
 * Live {@code .lca} sections remain single-palette and section-framed (never split into 64
 * per-octant slab frames); this class strictly performs coordinate translation for cross-plane
 * tools and Tier 5 recovery.</p>
 *
 * @governedBy anvil-api-ADR-009
 * @governedBy goldleaf-ADR-058
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 */
public final class LeafVoxelGeometry {

  /** Voxels in a {@code 16x16x16} chunk section. */
  public static final int SECTION_VOXELS = 4096;

  /** Number of axis-aligned {@code 4x4x4} octants per section. */
  public static final int OCTANT_COUNT = 64;

  /** Voxels in one {@code 4x4x4} octant. */
  public static final int OCTANT_VOXELS = 64;

  private static final int[] YZX_TO_H3 = new int[SECTION_VOXELS];
  private static final int[] H3_TO_YZX = new int[SECTION_VOXELS];
  private static final int[] YZX_TO_MORTON12 = new int[SECTION_VOXELS];
  private static final int[] MORTON12_TO_YZX = new int[SECTION_VOXELS];
  private static final int[] H3_TO_MORTON12 = new int[SECTION_VOXELS];
  private static final int[] MORTON12_TO_H3 = new int[SECTION_VOXELS];
  private static final int[] H3_OCTANT_TO_MORTON_OCTANT = new int[OCTANT_COUNT];
  private static final int[] MORTON_OCTANT_TO_H3_OCTANT = new int[OCTANT_COUNT];

  static {
    for (int y = 0; y < 16; y++) {
      for (int z = 0; z < 16; z++) {
        for (int x = 0; x < 16; x++) {
          int yzx = (y << 8) | (z << 4) | x;
          int h3 = computeXyzToH3(x, y, z);
          int mOct = (((y >>> 2) & 3) << 4) | (((z >>> 2) & 3) << 2) | ((x >>> 2) & 3);
          int mLoc = morton3D(x & 3, y & 3, z & 3);
          int m12 = (mOct << 6) | mLoc;

          YZX_TO_H3[yzx] = h3;
          H3_TO_YZX[h3] = yzx;
          YZX_TO_MORTON12[yzx] = m12;
          MORTON12_TO_YZX[m12] = yzx;
          H3_TO_MORTON12[h3] = m12;
          MORTON12_TO_H3[m12] = h3;
        }
      }
    }
    for (int oy = 0; oy < 4; oy++) {
      for (int oz = 0; oz < 4; oz++) {
        for (int ox = 0; ox < 4; ox++) {
          int h3Oct = (oy << 4) | xyToHilbert2D4(ox, oz);
          int mOct = (oy << 4) | (oz << 2) | ox;
          H3_OCTANT_TO_MORTON_OCTANT[h3Oct] = mOct;
          MORTON_OCTANT_TO_H3_OCTANT[mOct] = h3Oct;
        }
      }
    }
  }

  private LeafVoxelGeometry() {}

  /** Computes Mojang {@code YZX} linear index {@code (y << 8) | (z << 4) | x}. */
  public static int yzx(int x, int y, int z) {
    return ((y & 15) << 8) | ((z & 15) << 4) | (x & 15);
  }

  /** Extracts local {@code x} ({@code 0..15}) from a {@code YZX} index. */
  public static int yzxToX(int yzx) {
    return yzx & 15;
  }

  /** Extracts local {@code y} ({@code 0..15}) from a {@code YZX} index. */
  public static int yzxToY(int yzx) {
    return (yzx >>> 8) & 15;
  }

  /** Extracts local {@code z} ({@code 0..15}) from a {@code YZX} index. */
  public static int yzxToZ(int yzx) {
    return (yzx >>> 4) & 15;
  }

  /** Maps {@code (x, y, z)} in {@code [0..15]^3} to {@code .lca} {@code CURVE_H3} ({@code 0..4095}). */
  public static int xyzToH3(int x, int y, int z) {
    return YZX_TO_H3[yzx(x, y, z)];
  }

  /** Maps a Mojang {@code YZX} index to {@code .lca} {@code CURVE_H3} ({@code 0..4095}). */
  public static int yzxToH3(int yzx) {
    return YZX_TO_H3[yzx & 0x0FFF];
  }

  /** Maps an {@code .lca} {@code CURVE_H3} index to Mojang {@code YZX} ({@code 0..4095}). */
  public static int h3ToYzx(int h3) {
    return H3_TO_YZX[h3 & 0x0FFF];
  }

  /** Returns the {@code .lca} {@code octreeOccupancyMask64} bit index ({@code 0..63}) for {@code yzx}. */
  public static int yzxToH3Octant6(int yzx) {
    return YZX_TO_H3[yzx & 0x0FFF] >>> 6;
  }

  /** Encodes a {@code 4x4x4} local voxel coordinate {@code (lx, ly, lz)} into 6-bit 3D Morton order. */
  public static int morton3D(int lx, int ly, int lz) {
    return (lx & 1)
        | ((ly & 1) << 1)
        | ((lz & 1) << 2)
        | (((lx >>> 1) & 1) << 3)
        | (((ly >>> 1) & 1) << 4)
        | (((lz >>> 1) & 1) << 5);
  }

  /** Decodes local {@code x} ({@code 0..3}) from a 6-bit 3D Morton index. */
  public static int mortonX(int m) {
    return (m & 1) | ((m >>> 2) & 2);
  }

  /** Decodes local {@code y} ({@code 0..3}) from a 6-bit 3D Morton index. */
  public static int mortonY(int m) {
    return ((m >>> 1) & 1) | ((m >>> 3) & 2);
  }

  /** Decodes local {@code z} ({@code 0..3}) from a 6-bit 3D Morton index. */
  public static int mortonZ(int m) {
    return ((m >>> 2) & 1) | ((m >>> 4) & 2);
  }

  /** Computes the {@code .lcp} {@code 4x4x4} octant index ({@code 0..63}) for {@code (x, y, z)}. */
  public static int xyzToMortonOctant(int x, int y, int z) {
    return (((y >>> 2) & 3) << 4) | (((z >>> 2) & 3) << 2) | ((x >>> 2) & 3);
  }

  /** Maps {@code (x, y, z)} to packed {@code (mortonOctIdx << 6) | mortonLocal6} ({@code 0..4095}). */
  public static int xyzToMorton12(int x, int y, int z) {
    return YZX_TO_MORTON12[yzx(x, y, z)];
  }

  /** Maps a Mojang {@code YZX} index to {@code .lcp} {@code morton12} ({@code 0..4095}). */
  public static int yzxToMorton12(int yzx) {
    return YZX_TO_MORTON12[yzx & 0x0FFF];
  }

  /** Maps an {@code .lcp} {@code morton12} index to Mojang {@code YZX} ({@code 0..4095}). */
  public static int morton12ToYzx(int morton12) {
    return MORTON12_TO_YZX[morton12 & 0x0FFF];
  }

  /** Maps an {@code .lca} {@code CURVE_H3} index to {@code .lcp} {@code morton12} ({@code 0..4095}). */
  public static int h3ToMorton12(int h3) {
    return H3_TO_MORTON12[h3 & 0x0FFF];
  }

  /** Maps an {@code .lcp} {@code morton12} index to {@code .lca} {@code CURVE_H3} ({@code 0..4095}). */
  public static int morton12ToH3(int morton12) {
    return MORTON12_TO_H3[morton12 & 0x0FFF];
  }

  /** Maps an {@code .lca} {@code octreeOccupancyMask64} bit ({@code 0..63}) to {@code .lcp} octant index. */
  public static int h3OctantToMortonOctant(int h3Octant6) {
    return H3_OCTANT_TO_MORTON_OCTANT[h3Octant6 & 63];
  }

  /** Maps an {@code .lcp} octant index ({@code 0..63}) to {@code .lca} {@code octreeOccupancyMask64} bit. */
  public static int mortonOctantToH3Octant(int mortonOctant) {
    return MORTON_OCTANT_TO_H3_OCTANT[mortonOctant & 63];
  }

  /**
   * Extracts a 64-voxel {@code .lcp} Morton-ordered octant from a {@code 4,096}-entry Mojang
   * {@code YZX} voxel array.
   */
  public static int[] extractMortonOctantFromYzx(int[] yzxVoxels, int mortonOctIdx) {
    if (yzxVoxels == null || yzxVoxels.length != SECTION_VOXELS) {
      throw new IllegalArgumentException("Expected 4096-element YZX voxel array");
    }
    if (mortonOctIdx < 0 || mortonOctIdx >= OCTANT_COUNT) {
      throw new IllegalArgumentException("mortonOctIdx out of range: " + mortonOctIdx);
    }
    int[] oct = new int[OCTANT_VOXELS];
    int base = mortonOctIdx << 6;
    for (int m = 0; m < OCTANT_VOXELS; m++) {
      oct[m] = yzxVoxels[MORTON12_TO_YZX[base | m]];
    }
    return oct;
  }

  /**
   * Writes a 64-voxel {@code .lcp} Morton-ordered octant into a {@code 4,096}-entry Mojang
   * {@code YZX} voxel array.
   */
  public static void writeMortonOctantIntoYzx(int[] yzxVoxels, int mortonOctIdx, int[] mortonOct64) {
    if (yzxVoxels == null || yzxVoxels.length != SECTION_VOXELS) {
      throw new IllegalArgumentException("Expected 4096-element YZX voxel array");
    }
    if (mortonOct64 == null || mortonOct64.length != OCTANT_VOXELS) {
      throw new IllegalArgumentException("Expected 64-element Morton octant array");
    }
    if (mortonOctIdx < 0 || mortonOctIdx >= OCTANT_COUNT) {
      throw new IllegalArgumentException("mortonOctIdx out of range: " + mortonOctIdx);
    }
    int base = mortonOctIdx << 6;
    for (int m = 0; m < OCTANT_VOXELS; m++) {
      yzxVoxels[MORTON12_TO_YZX[base | m]] = mortonOct64[m];
    }
  }

  /**
   * Computes the {@code .lca} {@code octreeOccupancyMask64} bitmask for a Mojang {@code YZX}
   * section relative to its dominant background state ({@code ICD.md} section 7.1).
   */
  public static long computeLcaOctreeMask64(int[] yzxVoxels, int dominantState) {
    if (yzxVoxels == null || yzxVoxels.length != SECTION_VOXELS) {
      throw new IllegalArgumentException("Expected 4096-element YZX voxel array");
    }
    long mask = 0L;
    for (int yzx = 0; yzx < SECTION_VOXELS; yzx++) {
      if (yzxVoxels[yzx] != dominantState) {
        mask |= 1L << (YZX_TO_H3[yzx] >>> 6);
      }
    }
    return mask;
  }

  private static int computeXyzToH3(int x, int y, int z) {
    int octX = (x >>> 2) & 3;
    int octY = (y >>> 2) & 3;
    int octZ = (z >>> 2) & 3;
    int octant6 = (octY << 4) | xyToHilbert2D4(octX, octZ);
    int lx = x & 3;
    int ly = y & 3;
    int lz = z & 3;
    int local6 = (ly << 4) | xyToHilbert2D4(lx, lz);
    return (octant6 << 6) | local6;
  }

  private static int xyToHilbert2D4(int x, int z) {
    int d = 0;
    for (int s = 2; s > 0; s >>= 1) {
      int rx = (x & s) != 0 ? 1 : 0;
      int rz = (z & s) != 0 ? 1 : 0;
      d += s * s * ((3 * rx) ^ rz);
      if (rz == 0) {
        if (rx == 1) {
          x = s - 1 - x;
          z = s - 1 - z;
        }
        int t = x;
        x = z;
        z = t;
      }
    }
    return d;
  }
}
