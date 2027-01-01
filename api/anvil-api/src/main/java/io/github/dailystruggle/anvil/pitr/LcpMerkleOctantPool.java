package io.github.dailystruggle.anvil.pitr;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpFault;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.SecDedOutcome;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Persistent Copy-on-Write 3-level {@code 4x4x4} Merkle Octant Tree ({@code ChunkMerkleRoot ->
 * SectionMerkleNode -> Octant}) with co-located {@code SEC-DED}-protected octant bundles and
 * minimax section dispatch backed by {@link LcpSlabPool} ({@code goldleaf-ADR-054}, {@code PITR-02},
 * {@code PITR-03}, {@code PITR-04}).
 *
 * <p>Every {@code 16x16x16} section selects the smallest valid encoding among {@code 0 B} inline
 * uniform, star-anchored CoW delta ({@code <= 16} dirty octants), co-located bundled Merkle octants,
 * {@code SEC-DED}-palette flat section, and bit-packed raw section. Full section checkout completes
 * in at most {@code 2} sequential slab reads ({@code 1} for anchors/flat sections, {@code 2} for
 * star deltas) while per-octant {@code CRC-32C} framing preserves strict {@code 64}-voxel fault
 * quarantine under single-bit corruption.</p>
 *
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace S-004
 */
public final class LcpMerkleOctantPool {

  private static final int OCTANT_VOXELS = 64;
  private static final int SECTION_OCTANTS = 64;
  private static final int SECTION_VOXELS = 4096;

  private static final int OCT_ENC_RAW_BITPACK = 0;
  private static final int OCT_ENC_MORTON_RLE = 1;

  public static final int SEC_MODE_FULL_RLE = 0;
  public static final int SEC_MODE_STAR_DELTA = 1;
  public static final int SEC_MODE_FLAT_PALETTE = 2;
  public static final int SEC_MODE_RAW_PACKED = 3;
  /** Sparse RLE-coalesced block-level voxel delta ({@code VoxelDelta4D}) with bounded dyadic chain. */
  public static final int SEC_MODE_VOXEL_DELTA_4D = 4;
  /** Section-wide palette + YZX RLE flat anchor (zero {@code 4x4x4} octant splitting overhead). */
  public static final int SEC_MODE_FLAT_RLE = 5;
  /** Dominant-pinned 1-bit RLE mask + rank-excluded bit-packed non-dominant flat anchor. */
  public static final int SEC_MODE_DOM_BITPLANE = 6;

  /** Maximum chunk roots packed into one {@code CODEC_CHUNK_ROOT_TABLE} slab. */
  public static final int MAX_CHUNK_ROOT_TABLE_ENTRIES = 256;
  private static final int CHUNK_ROOT_TABLE_CACHE_LIMIT = 256;
  private static final int MAX_BOUNDARY_VOXEL_CACHE = 512;
  private static final int MAX_BOUNDARY_PARSED_CACHE = 512;
  private static final long BIT_PACKED_CHUNK_ROOT = 1L << 62;
  private static final long CHUNK_ROOT_SLAB_ID_MASK = 0x0000_FFFF_FFFF_FFFFL;

  private static final int MAX_FLAT_PALETTE_SIZE = 512;
  /** Strictly 1-hop delta (<= 2 slab reads total, preserving goldleaf-ADR-054 Theorem C). */
  private static final int MAX_VOXEL_DELTA_DEPTH = 1;
  private static final int MAX_VOXEL_CHAIN_GUARD = 32;
  private static final int SECTION_CACHE_LIMIT = 512;

  /** High-bit tag identifying an embedded octant slot inside a section slab. */
  private static final long BIT_BUNDLED = 1L << 62;

  /** High-bit tag identifying an octant slice inside a flat-palette or raw-packed section slab. */
  private static final long BIT_FLAT_OCTANT = 1L << 61;

  /** Internal wire sentinel inside a section header referring to a local embedded slot. */
  private static final long BIT_LOCAL_SLOT = 1L << 60;

  private static final long TAG_MASK = BIT_BUNDLED | BIT_FLAT_OCTANT | BIT_LOCAL_SLOT;

  /** Decoded {@code SectionMerkleNode} exposing its 64 octant refs, anchor metadata, and mode. */
  public record DecodedSectionNode(
      long[] octantRefs,
      long merkleHash64,
      long starAnchorBlockId,
      int nodeReadsUsed,
      int sectionMode) {

    public boolean isFlatSection() {
      return sectionMode == SEC_MODE_FLAT_PALETTE
          || sectionMode == SEC_MODE_RAW_PACKED
          || sectionMode == SEC_MODE_FLAT_RLE
          || sectionMode == SEC_MODE_DOM_BITPLANE;
    }
  }

  /** Internal parsed representation of one section slab including its embedded octant bytes. */
  record ParsedSection(
      long sectionBlockId,
      int mode,
      long merkleHash64,
      long starAnchorBlockId,
      long[] octantRefs,
      int embeddedCount,
      int[] slotOffsets,
      int dataBaseOffset,
      byte[] rawSlabPayload,
      int[] flatPalette,
      int rawMinState,
      int rawBitWidth) {

    byte[] extractSlotPayloadStrict(int slotIdx) throws LcpCorruptionException {
      if (slotIdx < 0 || slotIdx >= embeddedCount) {
        throw new LcpCorruptionException(
            "Bundled octant slot out of range: " + slotIdx + " / " + embeddedCount);
      }
      int start = dataBaseOffset + slotOffsets[slotIdx];
      int end = dataBaseOffset + slotOffsets[slotIdx + 1];
      if (start < dataBaseOffset || end - start < 4 || end > rawSlabPayload.length) {
        throw new LcpCorruptionException("Invalid embedded octant slot bounds for slot=" + slotIdx);
      }
      int storedCrc = readLeInt(rawSlabPayload, start);
      int payloadLen = (end - start) - 4;
      int computedCrc = LcpArchiveFormat.crc32c(rawSlabPayload, start + 4, payloadLen);
      if (computedCrc != storedCrc) {
        throw new LcpCorruptionException(
            "CRC-32C mismatch on bundled octant slot="
                + slotIdx
                + " in sectionBlockId="
                + sectionBlockId);
      }
      return Arrays.copyOfRange(rawSlabPayload, start + 4, end);
    }

    int slotPayloadOffset(int slotIdx) throws LcpCorruptionException {
      if (slotIdx < 0 || slotIdx >= embeddedCount) {
        throw new LcpCorruptionException("Bundled octant slot out of range: " + slotIdx);
      }
      return dataBaseOffset + slotOffsets[slotIdx] + 4;
    }

    int[] decodeFlatOctantStrict(int octIdx) throws LcpCorruptionException {
      if (octIdx < 0 || octIdx >= SECTION_OCTANTS) {
        throw new LcpCorruptionException("Flat octant index out of range: " + octIdx);
      }
      if (mode == SEC_MODE_FLAT_PALETTE) {
        int bits = Math.max(1, 32 - Integer.numberOfLeadingZeros(flatPalette.length - 1));
        int sliceBytes = (OCTANT_VOXELS * bits + 7) >>> 3;
        int stride = 4 + sliceBytes;
        int start = dataBaseOffset + octIdx * stride;
        if (start + stride > rawSlabPayload.length) {
          throw new LcpCorruptionException("Truncated FLAT_PALETTE octant slice: " + octIdx);
        }
        int storedCrc = readLeInt(rawSlabPayload, start);
        int computedCrc = LcpArchiveFormat.crc32c(rawSlabPayload, start + 4, sliceBytes);
        if (computedCrc != storedCrc) {
          throw new LcpCorruptionException(
              "CRC-32C mismatch on FLAT_PALETTE octant=" + octIdx + " blockId=" + sectionBlockId);
        }
        int[] out = new int[OCTANT_VOXELS];
        int base = start + 4;
        LcpNativeCodecSpi spi = LcpNativeCodecSpi.active();
        if (spi != null) {
          int st =
              spi.unpackFlatOctantSlice(
                  rawSlabPayload, base, bits, flatPalette, flatPalette.length, out);
          if (st == LcpNativeCodecSpi.STATUS_OK) {
            return out;
          }
          if (st == LcpNativeCodecSpi.STATUS_INVALID_INPUT) {
            throw new LcpCorruptionException(
                "FLAT_PALETTE native unpack rejected octant=" + octIdx + " blockId=" + sectionBlockId);
          }
        }
        int bitPos = 0;
        for (int m = 0; m < OCTANT_VOXELS; m++) {
          int idx = 0;
          for (int b = 0; b < bits; b++) {
            if (((rawSlabPayload[base + (bitPos >>> 3)] >>> (bitPos & 7)) & 1) != 0) {
              idx |= (1 << b);
            }
            bitPos++;
          }
          if (idx >= flatPalette.length) {
            throw new LcpCorruptionException("FLAT_PALETTE index out of bounds: " + idx);
          }
          out[m] = flatPalette[idx];
        }
        return out;
      }
      if (mode == SEC_MODE_RAW_PACKED) {
        int bits = rawBitWidth;
        int sliceBytes = (OCTANT_VOXELS * bits + 7) >>> 3;
        int stride = 4 + sliceBytes;
        int start = dataBaseOffset + octIdx * stride;
        if (start + stride > rawSlabPayload.length) {
          throw new LcpCorruptionException("Truncated RAW_PACKED octant slice: " + octIdx);
        }
        int storedCrc = readLeInt(rawSlabPayload, start);
        int computedCrc = LcpArchiveFormat.crc32c(rawSlabPayload, start + 4, sliceBytes);
        if (computedCrc != storedCrc) {
          throw new LcpCorruptionException(
              "CRC-32C mismatch on RAW_PACKED octant=" + octIdx + " blockId=" + sectionBlockId);
        }
        int[] out = new int[OCTANT_VOXELS];
        int bitPos = 0;
        int base = start + 4;
        for (int m = 0; m < OCTANT_VOXELS; m++) {
          int delta = 0;
          for (int b = 0; b < bits; b++) {
            if (((rawSlabPayload[base + (bitPos >>> 3)] >>> (bitPos & 7)) & 1) != 0) {
              delta |= (1 << b);
            }
            bitPos++;
          }
          out[m] = rawMinState + delta;
        }
        return out;
      }
      if (mode == SEC_MODE_FLAT_RLE || mode == SEC_MODE_DOM_BITPLANE) {
        int[] full = decodeFlatAnchorSection(this);
        return extractOctantMortonFromSection(full, octIdx);
      }
      throw new LcpCorruptionException("Not a flat section mode: " + mode);
    }
  }

  private final LcpSlabPool pool;
  private final Object boundaryCacheLock = new Object();
  private final Map<Long, int[]> boundarySectionVoxelCache =
      new LinkedHashMap<>(64, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Long, int[]> eldest) {
          return size() > MAX_BOUNDARY_VOXEL_CACHE;
        }
      };
  private final Map<Long, ParsedSection> boundaryParsedSectionCache =
      new LinkedHashMap<>(64, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Long, ParsedSection> eldest) {
          return size() > MAX_BOUNDARY_PARSED_CACHE;
        }
      };
  private final Map<Long, LcpArchiveFormat.Hash128> sectionVoxelHashByBlockId = new HashMap<>();
  private final Map<Long, long[]> chunkRootSectionsByBlockId = new HashMap<>();
  private final Map<Long, long[][]> chunkRootTableCache = new HashMap<>(64);
  private final Map<Long, int[]> recentSectionVoxels = new HashMap<>(128);
  private long inlineUniformOctants;
  private long pooledNonUniformOctants;
  private long starDeltaSectionsEmitted;
  private long voxelDelta4dSectionsEmitted;
  private long fullAnchorSectionsEmitted;
  private long flatPaletteSectionsEmitted;
  private long flatRleSectionsEmitted;
  private long domBitplaneSectionsEmitted;
  private long rawPackedSectionsEmitted;

  public LcpMerkleOctantPool(LcpSlabPool pool) {
    this.pool = Objects.requireNonNull(pool, "pool");
  }

  /** Clears all bounded read-through boundary and table caches (called on compaction and close, {@code S-002}). */
  public void clearReadCaches() {
    synchronized (boundaryCacheLock) {
      boundarySectionVoxelCache.clear();
      boundaryParsedSectionCache.clear();
      chunkRootTableCache.clear();
      chunkRootSectionsByBlockId.clear();
      recentSectionVoxels.clear();
    }
  }

  private int[] getCachedBoundarySectionVoxels(long secId) {
    if (pool.locationOf(secId) == null) {
      return null;
    }
    synchronized (boundaryCacheLock) {
      return boundarySectionVoxelCache.get(secId);
    }
  }

  private void putCachedBoundarySectionVoxels(long secId, int[] voxels) {
    synchronized (boundaryCacheLock) {
      boundarySectionVoxelCache.put(secId, voxels);
    }
  }

  private ParsedSection getCachedBoundaryParsedSection(long secId) {
    if (pool.locationOf(secId) == null) {
      return null;
    }
    synchronized (boundaryCacheLock) {
      return boundaryParsedSectionCache.get(secId);
    }
  }

  private void putCachedBoundaryParsedSection(long secId, ParsedSection parsed) {
    synchronized (boundaryCacheLock) {
      boundaryParsedSectionCache.put(secId, parsed);
    }
  }

  /** Returns {@code true} iff {@code chunkRootRef} addresses a slot inside a packed {@code ChunkRootTable}. */
  public static boolean isPackedChunkRootRef(long chunkRootRef) {
    return chunkRootRef > 0L && (chunkRootRef & BIT_PACKED_CHUNK_ROOT) != 0L;
  }

  /** Extracts the underlying physical slab block ID for either a standalone or packed chunk root ref. */
  public static long chunkRootSlabBlockId(long chunkRootRef) {
    return isPackedChunkRootRef(chunkRootRef) ? (chunkRootRef & CHUNK_ROOT_SLAB_ID_MASK) : chunkRootRef;
  }

  /** Extracts the slot index within a packed {@code ChunkRootTable} slab (0 for standalone roots). */
  public static int chunkRootSlotIndex(long chunkRootRef) {
    return isPackedChunkRootRef(chunkRootRef) ? (int) ((chunkRootRef >>> 48) & 0x3FFFL) : 0;
  }

  /** Encodes a positive bit-62 tagged reference to {@code slotIdx} inside {@code tableSlabBlockId}. */
  public static long packedChunkRootRef(long tableSlabBlockId, int slotIdx) {
    if (tableSlabBlockId <= 0L || (tableSlabBlockId & ~CHUNK_ROOT_SLAB_ID_MASK) != 0L) {
      throw new IllegalArgumentException("tableSlabBlockId out of 48-bit range: " + tableSlabBlockId);
    }
    if (slotIdx < 0 || slotIdx > 0x3FFF) {
      throw new IllegalArgumentException("slotIdx out of 14-bit range: " + slotIdx);
    }
    return BIT_PACKED_CHUNK_ROOT | ((long) slotIdx << 48) | tableSlabBlockId;
  }

  /** Encodes an inline negative uniform ref for a non-negative {@code globalStateId}. */
  public static long inlineUniformRef(int globalStateId) {
    if (globalStateId < 0) {
      throw new IllegalArgumentException("globalStateId must be >= 0: " + globalStateId);
    }
    return -((long) globalStateId + 1L);
  }

  /** Returns {@code true} when {@code ref} is an inline uniform state reference ({@code 0 B}). */
  public static boolean isInlineUniform(long ref) {
    return ref < 0L;
  }

  /** Returns {@code true} when {@code ref} points to an octant embedded inside a section slab. */
  public static boolean isBundledOctantRef(long ref) {
    return ref > 0L && (ref & BIT_BUNDLED) != 0L;
  }

  /** Returns {@code true} when {@code ref} points to an octant slice inside a flat section slab. */
  public static boolean isFlatOctantRef(long ref) {
    return ref > 0L && (ref & BIT_FLAT_OCTANT) != 0L;
  }

  /** Extracts the underlying {@link LcpSlabPool} {@code sourceBlockId} from any octant ref. */
  public static long slabBlockId(long octantRef) {
    if (octantRef <= 0L) {
      return 0L;
    }
    if ((octantRef & (BIT_BUNDLED | BIT_FLAT_OCTANT)) != 0L) {
      return (octantRef & ~TAG_MASK) >>> 8;
    }
    return octantRef;
  }

  /** Extracts the {@code 0..63} embedded slot or octant index from a tagged octant ref. */
  public static int bundleSlotIndex(long octantRef) {
    return (int) (octantRef & 0xFFL);
  }

  private static long bundledOctantRef(long sectionBlockId, int slotIdx) {
    return BIT_BUNDLED | (sectionBlockId << 8) | (slotIdx & 0xFFL);
  }

  private static long flatOctantRef(long sectionBlockId, int octIdx) {
    return BIT_FLAT_OCTANT | (sectionBlockId << 8) | (octIdx & 0x3FL);
  }

  /** Extracts the {@code globalStateId} from a negative inline uniform reference. */
  public static int uniformStateId(long ref) {
    return (int) (-ref - 1L);
  }

  /** Computes the {@code 0..63} octant index for section-local coordinates {@code (lx, ly, lz)}. */
  public static int octantIndex(int lx, int ly, int lz) {
    return ((ly >>> 2) << 4) | ((lz >>> 2) << 2) | (lx >>> 2);
  }

  /**
   * Stores a single standalone {@code 4x4x4} octant ({@code 64} voxels in local {@code yzx} order)
   * into the pool or returns a {@code 0 B} inline uniform ref when all 64 voxels match.
   */
  public long putOctant(int[] sectionVoxels, int octIdx) throws IOException {
    EncodedOctant enc = encodeSingleOctant(sectionVoxels, octIdx);
    if (enc.uniform()) {
      inlineUniformOctants++;
      return inlineUniformRef(enc.uniformState());
    }
    pooledNonUniformOctants++;
    return pool.putSlab(
        LcpArchiveFormat.LAYER_VOXEL, LcpArchiveFormat.CODEC_MERKLE_OCTANT, 0L, 0, enc.payload());
  }

  private record EncodedOctant(boolean uniform, int uniformState, byte[] payload, int[] mortonStates) {}

  private static EncodedOctant encodeSingleOctant(int[] sectionVoxels, int octIdx) {
    int oy = (octIdx >>> 4) & 3;
    int oz = (octIdx >>> 2) & 3;
    int ox = octIdx & 3;
    int baseY = oy << 2;
    int baseZ = oz << 2;
    int baseX = ox << 2;

    int[] mortonStates = new int[OCTANT_VOXELS];
    int first = sectionVoxels[(baseY << 8) | (baseZ << 4) | baseX];
    boolean uniform = true;
    for (int m = 0; m < OCTANT_VOXELS; m++) {
      int lx = baseX | LcpArchiveFormat.mortonX(m);
      int ly = baseY | LcpArchiveFormat.mortonY(m);
      int lz = baseZ | LcpArchiveFormat.mortonZ(m);
      int st = sectionVoxels[(ly << 8) | (lz << 4) | lx];
      mortonStates[m] = st;
      if (st != first) {
        uniform = false;
      }
    }
    if (uniform) {
      return new EncodedOctant(true, first, null, mortonStates);
    }

    LcpNativeCodecSpi spi = LcpNativeCodecSpi.active();
    if (spi != null) {
      byte[] nativeOut = new byte[512];
      int[] outLen1 = new int[1];
      int st = spi.packOctant64(mortonStates, nativeOut, outLen1);
      if (st == LcpNativeCodecSpi.STATUS_OK) {
        int written = outLen1[0];
        if (written <= 0 || written > nativeOut.length) {
          throw new IllegalArgumentException(
              "LcpNativeCodecSpi.packOctant64 returned invalid length: " + written);
        }
        return new EncodedOctant(false, 0, Arrays.copyOf(nativeOut, written), mortonStates);
      }
      if (st == LcpNativeCodecSpi.STATUS_INVALID_INPUT) {
        throw new IllegalArgumentException("LcpNativeCodecSpi rejected octant input");
      }
    }

    int[] palette = new int[OCTANT_VOXELS];
    int paletteSize = 0;
    int[] localIndices = new int[OCTANT_VOXELS];
    for (int m = 0; m < OCTANT_VOXELS; m++) {
      int st = mortonStates[m];
      int idx = -1;
      for (int p = 0; p < paletteSize; p++) {
        if (palette[p] == st) {
          idx = p;
          break;
        }
      }
      if (idx < 0) {
        idx = paletteSize;
        palette[paletteSize++] = st;
      }
      localIndices[m] = idx;
    }

    byte[] payload = encodeOctantPayload(palette, paletteSize, localIndices);
    return new EncodedOctant(false, 0, payload, mortonStates);
  }

  private static byte[] encodeOctantPayload(int[] palette, int paletteSize, int[] localIndices) {
    int bits = Math.max(1, 32 - Integer.numberOfLeadingZeros(paletteSize - 1));
    int rawBytes = (OCTANT_VOXELS * bits + 7) >>> 3;

    // Encode Morton RLE candidate.
    ByteArrayOutputStream rle = new ByteArrayOutputStream(rawBytes + 16);
    int pos = 0;
    while (pos < OCTANT_VOXELS) {
      int sym = localIndices[pos];
      int run = 1;
      while (pos + run < OCTANT_VOXELS && localIndices[pos + run] == sym) {
        run++;
      }
      LcpArchiveFormat.writeVarInt(rle, run);
      LcpArchiveFormat.writeVarInt(rle, sym);
      pos += run;
    }
    byte[] rleBytes = rle.toByteArray();

    ByteArrayOutputStream out = new ByteArrayOutputStream(16 + Math.min(rawBytes, rleBytes.length));
    LcpArchiveFormat.writeVarInt(out, paletteSize);
    for (int p = 0; p < paletteSize; p++) {
      LcpArchiveFormat.writeVarInt(out, palette[p]);
    }
    if (rleBytes.length < rawBytes) {
      out.write(OCT_ENC_MORTON_RLE);
      LcpArchiveFormat.writeVarInt(out, rleBytes.length);
      out.write(rleBytes, 0, rleBytes.length);
    } else {
      out.write(OCT_ENC_RAW_BITPACK);
      byte[] packed = new byte[rawBytes];
      int bitPos = 0;
      for (int m = 0; m < OCTANT_VOXELS; m++) {
        int val = localIndices[m];
        for (int b = 0; b < bits; b++) {
          if (((val >>> b) & 1) != 0) {
            packed[bitPos >>> 3] |= (byte) (1 << (bitPos & 7));
          }
          bitPos++;
        }
      }
      out.write(packed, 0, packed.length);
    }
    return out.toByteArray();
  }

  /** Decodes a single octant reference (uniform, bundled, flat, or standalone) in 3D Morton order. */
  public int[] decodeOctantMorton(long octantRef) throws IOException {
    int[] out = new int[OCTANT_VOXELS];
    if (isInlineUniform(octantRef)) {
      Arrays.fill(out, uniformStateId(octantRef));
      return out;
    }
    if (isBundledOctantRef(octantRef)) {
      long secId = slabBlockId(octantRef);
      int slotIdx = bundleSlotIndex(octantRef);
      ParsedSection parsed = readParsedSection(secId, false);
      return decodeOctantPayloadBytes(parsed.extractSlotPayloadStrict(slotIdx));
    }
    if (isFlatOctantRef(octantRef)) {
      long secId = slabBlockId(octantRef);
      int octIdx = bundleSlotIndex(octantRef);
      ParsedSection parsed = readParsedSection(secId, false);
      if (parsed.mode() == SEC_MODE_VOXEL_DELTA_4D) {
        return extractOctantMortonFromSection(decodeSection(secId), octIdx);
      }
      return parsed.decodeFlatOctantStrict(octIdx);
    }
    LcpSlabPool.DecodedSlab slab = pool.readSlab(octantRef);
    if (slab.codecKind() != LcpArchiveFormat.CODEC_MERKLE_OCTANT) {
      throw new LcpCorruptionException(
          "Expected CODEC_MERKLE_OCTANT for blockId=" + octantRef + ", got " + slab.codecKind());
    }
    return decodeOctantPayloadBytes(slab.payload());
  }

  private static int[] decodeOctantPayloadBytes(byte[] payload) throws LcpCorruptionException {
    int[] out = new int[OCTANT_VOXELS];
    LcpNativeCodecSpi spi = LcpNativeCodecSpi.active();
    if (spi != null) {
      int st = spi.unpackOctant64(payload, 0, payload.length, out);
      if (st == LcpNativeCodecSpi.STATUS_OK) {
        return out;
      }
      if (st == LcpNativeCodecSpi.STATUS_INVALID_INPUT) {
        throw new LcpCorruptionException("Native LcpNativeCodecSpi rejected corrupt OctantSlab");
      }
    }
    ByteBuffer buf = LcpArchiveFormat.wrapLe(payload);
    int paletteSize = LcpArchiveFormat.readVarInt(buf);
    if (paletteSize < 2 || paletteSize > OCTANT_VOXELS) {
      throw new LcpCorruptionException("Invalid OctantSlab paletteSize: " + paletteSize);
    }
    int[] palette = new int[paletteSize];
    for (int p = 0; p < paletteSize; p++) {
      palette[p] = LcpArchiveFormat.readVarInt(buf);
    }
    if (!buf.hasRemaining()) {
      throw new LcpCorruptionException("Truncated OctantSlab encoding mode");
    }
    int encMode = buf.get() & 0xFF;
    if (encMode == OCT_ENC_MORTON_RLE) {
      int rleLen = LcpArchiveFormat.readVarInt(buf);
      if (rleLen < 0 || rleLen > buf.remaining()) {
        throw new LcpCorruptionException("Invalid OctantSlab RLE byte length: " + rleLen);
      }
      int endPos = buf.position() + rleLen;
      int cursor = 0;
      while (cursor < OCTANT_VOXELS) {
        if (buf.position() >= endPos) {
          throw new LcpCorruptionException("Truncated OctantSlab RLE stream at cursor=" + cursor);
        }
        int run = LcpArchiveFormat.readVarInt(buf);
        int sym = LcpArchiveFormat.readVarInt(buf);
        if (run < 1 || cursor + run > OCTANT_VOXELS || sym < 0 || sym >= paletteSize) {
          throw new LcpCorruptionException("Corrupt OctantSlab RLE run=" + run + " sym=" + sym);
        }
        int state = palette[sym];
        for (int k = 0; k < run; k++) {
          out[cursor++] = state;
        }
      }
    } else if (encMode == OCT_ENC_RAW_BITPACK) {
      int bits = Math.max(1, 32 - Integer.numberOfLeadingZeros(paletteSize - 1));
      int rawBytes = (OCTANT_VOXELS * bits + 7) >>> 3;
      if (buf.remaining() < rawBytes) {
        throw new LcpCorruptionException("Truncated OctantSlab bitpack payload");
      }
      byte[] packed = new byte[rawBytes];
      buf.get(packed);
      int bitPos = 0;
      for (int m = 0; m < OCTANT_VOXELS; m++) {
        int idx = 0;
        for (int b = 0; b < bits; b++) {
          if (((packed[bitPos >>> 3] >>> (bitPos & 7)) & 1) != 0) {
            idx |= (1 << b);
          }
          bitPos++;
        }
        if (idx >= paletteSize) {
          throw new LcpCorruptionException("Out-of-bounds OctantSlab palette index: " + idx);
        }
        out[m] = palette[idx];
      }
    } else {
      throw new LcpCorruptionException("Unknown OctantSlab encoding mode: " + encMode);
    }
    return out;
  }

  /**
   * Stores a {@code 16x16x16} voxel section ({@code 4,096} voxels) using minimax mode selection:
   * {@code 0 B} inline uniform, star-anchored CoW delta ({@code <= 16} dirty octants), co-located
   * bundled Merkle octants, {@code SEC-DED}-palette flat section, or bit-packed raw section
   * ({@code goldleaf-ADR-054}, {@code PITR-02}, {@code PITR-03}, {@code PITR-04}).
   */
  public long putSection(int[] sectionVoxels, long starAnchorSectionId) throws IOException {
    if (sectionVoxels.length != SECTION_VOXELS) {
      throw new IllegalArgumentException("Section voxels length must be 4096");
    }

    // 0 B inline uniform section check.
    int firstVox = sectionVoxels[0];
    boolean sectionUniform = true;
    for (int i = 1; i < SECTION_VOXELS; i++) {
      if (sectionVoxels[i] != firstVox) {
        sectionUniform = false;
        break;
      }
    }
    if (sectionUniform) {
      inlineUniformOctants += SECTION_OCTANTS;
      return inlineUniformRef(firstVox);
    }

    // Zero-disk-read fast path when section voxels are bit-identical to starAnchorSectionId.
    LcpArchiveFormat.Hash128 voxelHash = hashSectionVoxels(sectionVoxels);
    if (starAnchorSectionId > 0L) {
      LcpArchiveFormat.Hash128 prevHash = sectionVoxelHashByBlockId.get(starAnchorSectionId);
      if (voxelHash.equals(prevHash) && pool.locationOf(starAnchorSectionId) != null) {
        return starAnchorSectionId;
      }
    }

    // Encode all 64 4x4x4 octants once.
    EncodedOctant[] octants = new EncodedOctant[SECTION_OCTANTS];
    long[] contentHashes = new long[SECTION_OCTANTS];
    for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
      EncodedOctant eo = encodeSingleOctant(sectionVoxels, oct);
      octants[oct] = eo;
      if (eo.uniform()) {
        inlineUniformOctants++;
        contentHashes[oct] = inlineUniformRef(eo.uniformState());
      } else {
        pooledNonUniformOctants++;
        contentHashes[oct] = LcpArchiveFormat.contentHash64(eo.payload(), 0, eo.payload().length);
      }
    }
    long merkleHash = computeSectionMerkleHash(contentHashes);

    // Build Candidate 1: Full co-located bundled Merkle section (deduping identical local octants).
    List<byte[]> fullEmbedded = new ArrayList<>();
    Map<ByteArrayKey, Integer> fullSlotByBytes = new HashMap<>();
    long[] fullLocalRefs = new long[SECTION_OCTANTS];
    for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
      EncodedOctant eo = octants[oct];
      if (eo.uniform()) {
        fullLocalRefs[oct] = inlineUniformRef(eo.uniformState());
      } else {
        ByteArrayKey key = new ByteArrayKey(eo.payload());
        Integer slot = fullSlotByBytes.get(key);
        if (slot == null) {
          slot = fullEmbedded.size();
          fullEmbedded.add(eo.payload());
          fullSlotByBytes.put(key, slot);
        }
        fullLocalRefs[oct] = BIT_LOCAL_SLOT | slot;
      }
    }
    byte[] fullMerklePayload = encodeFullSectionPayload(fullLocalRefs, fullEmbedded, merkleHash);

    // Build full-anchor candidates first so deltas compete against the true best full anchor.
    byte[] bestFullPayload = fullMerklePayload;
    int winningFullMode = SEC_MODE_FULL_RLE;

    byte[] flatRlePayload = tryEncodeFlatRleSection(sectionVoxels, merkleHash);
    if (flatRlePayload != null && flatRlePayload.length < bestFullPayload.length) {
      bestFullPayload = flatRlePayload;
      winningFullMode = SEC_MODE_FLAT_RLE;
    }

    byte[] domBitplanePayload = tryEncodeDomBitplaneSection(sectionVoxels, merkleHash);
    if (domBitplanePayload != null && domBitplanePayload.length < bestFullPayload.length) {
      bestFullPayload = domBitplanePayload;
      winningFullMode = SEC_MODE_DOM_BITPLANE;
    }

    byte[] flatPayload = tryEncodeFlatPaletteSection(octants, merkleHash);
    if (flatPayload != null && flatPayload.length < bestFullPayload.length) {
      bestFullPayload = flatPayload;
      winningFullMode = SEC_MODE_FLAT_PALETTE;
    }

    byte[] rawPayload = encodeRawPackedSection(octants, merkleHash);
    if (rawPayload.length < bestFullPayload.length) {
      bestFullPayload = rawPayload;
      winningFullMode = SEC_MODE_RAW_PACKED;
    }

    // Build 1-hop delta candidates (<= 2 slab reads total, preserving goldleaf-ADR-054 Theorem C):
    // (a) STAR_DELTA (for FULL_RLE anchors) and (b) sparse RLE-coalesced VoxelDelta4D against root.
    byte[] bestDeltaPayload = null;
    long bestDeltaParentId = 0L;
    int bestDeltaMode = -1;

    if (starAnchorSectionId > 0L) {
      ParsedSection baseParsed = readParsedSection(starAnchorSectionId, false);
      long trueAnchorId = resolveRootSectionAnchorId(starAnchorSectionId, baseParsed);
      ParsedSection anchorParsed =
          trueAnchorId == starAnchorSectionId ? baseParsed : readParsedSection(trueAnchorId, false);

      if (anchorParsed.mode() == SEC_MODE_FULL_RLE) {
        long dirtyMask = 0L;
        int dirtyCount = 0;
        List<byte[]> deltaEmbedded = new ArrayList<>();
        Map<ByteArrayKey, Integer> deltaSlotByBytes = new HashMap<>();
        long[] dirtyRefs = new long[SECTION_OCTANTS];

        for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
          long anchorRef = anchorParsed.octantRefs()[oct];
          EncodedOctant eo = octants[oct];
          boolean matches;
          if (eo.uniform()) {
            matches = isInlineUniform(anchorRef) && uniformStateId(anchorRef) == eo.uniformState();
          } else if (isInlineUniform(anchorRef)) {
            matches = false;
          } else if (isBundledOctantRef(anchorRef) && slabBlockId(anchorRef) == trueAnchorId) {
            byte[] anchorOctBytes =
                anchorParsed.extractSlotPayloadStrict(bundleSlotIndex(anchorRef));
            matches = Arrays.equals(anchorOctBytes, eo.payload());
          } else {
            int[] anchorMorton = decodeOctantMorton(anchorRef);
            matches = Arrays.equals(anchorMorton, eo.mortonStates());
          }
          if (!matches) {
            dirtyMask |= (1L << oct);
            dirtyCount++;
            if (eo.uniform()) {
              dirtyRefs[oct] = inlineUniformRef(eo.uniformState());
            } else {
              ByteArrayKey key = new ByteArrayKey(eo.payload());
              Integer slot = deltaSlotByBytes.get(key);
              if (slot == null) {
                slot = deltaEmbedded.size();
                deltaEmbedded.add(eo.payload());
                deltaSlotByBytes.put(key, slot);
              }
              dirtyRefs[oct] = BIT_LOCAL_SLOT | slot;
            }
          }
        }
        if (dirtyCount == 0) {
          return trueAnchorId;
        }
        if (dirtyCount <= LcpArchiveFormat.MAX_STAR_DELTA_OCTANTS) {
          bestDeltaPayload =
              encodeStarDeltaSectionPayload(
                  trueAnchorId, dirtyMask, dirtyRefs, deltaEmbedded, merkleHash);
          bestDeltaParentId = trueAnchorId;
          bestDeltaMode = SEC_MODE_STAR_DELTA;
        }
      }

      // Sparse RLE-coalesced VoxelDelta4D against 1-hop root anchor (<= 2 slab reads).
      int[] rootVoxels = getOrDecodeSectionVoxels(trueAnchorId);
      long rootDirtyMask = computeDirtyOctantMask(rootVoxels, sectionVoxels);
      if (rootDirtyMask == 0L) {
        return trueAnchorId;
      }
      if (Long.bitCount(rootDirtyMask) <= LcpArchiveFormat.MAX_STAR_DELTA_OCTANTS) {
        byte[] vd = LcpDictNbtCodec.encodeVoxelDelta4D(rootVoxels, sectionVoxels);
        byte[] starVoxelPayload =
            encodeVoxelDelta4dSectionPayload(trueAnchorId, rootDirtyMask, vd, merkleHash);
        if (bestDeltaPayload == null || starVoxelPayload.length < bestDeltaPayload.length) {
          bestDeltaPayload = starVoxelPayload;
          bestDeltaParentId = trueAnchorId;
          bestDeltaMode = SEC_MODE_VOXEL_DELTA_4D;
        }
      }

      boolean fitsWithinAlignedFull =
          bestDeltaMode == SEC_MODE_VOXEL_DELTA_4D
              && LcpArchiveFormat.alignSlabSize(
                      LcpArchiveFormat.SLAB_HEADER_BYTES + bestDeltaPayload.length)
                  <= LcpArchiveFormat.alignSlabSize(
                      LcpArchiveFormat.SLAB_HEADER_BYTES + bestFullPayload.length);
      if (bestDeltaPayload != null
          && (bestDeltaPayload.length
                  <= bestFullPayload.length * LcpArchiveFormat.MAX_DELTA_ANCHOR_RATIO
              || fitsWithinAlignedFull)) {
        starDeltaSectionsEmitted++;
        if (bestDeltaMode == SEC_MODE_VOXEL_DELTA_4D) {
          voxelDelta4dSectionsEmitted++;
        }
        long id =
            pool.putSlab(
                LcpArchiveFormat.LAYER_VOXEL,
                LcpArchiveFormat.CODEC_MERKLE_SECTION,
                bestDeltaParentId,
                0,
                bestDeltaPayload);
        sectionVoxelHashByBlockId.put(id, voxelHash);
        cacheSectionVoxels(id, sectionVoxels);
        return id;
      }
    }

    fullAnchorSectionsEmitted++;
    if (winningFullMode == SEC_MODE_FLAT_PALETTE) {
      flatPaletteSectionsEmitted++;
    } else if (winningFullMode == SEC_MODE_FLAT_RLE) {
      flatRleSectionsEmitted++;
    } else if (winningFullMode == SEC_MODE_DOM_BITPLANE) {
      domBitplaneSectionsEmitted++;
    } else if (winningFullMode == SEC_MODE_RAW_PACKED) {
      rawPackedSectionsEmitted++;
    }
    long id =
        pool.putSlab(
            LcpArchiveFormat.LAYER_VOXEL,
            LcpArchiveFormat.CODEC_MERKLE_SECTION,
            0L,
            0,
            bestFullPayload);
    sectionVoxelHashByBlockId.put(id, voxelHash);
    cacheSectionVoxels(id, sectionVoxels);
    return id;
  }

  private static LcpArchiveFormat.Hash128 hashSectionVoxels(int[] voxels) {
    byte[] raw = new byte[SECTION_VOXELS * 4];
    for (int i = 0; i < SECTION_VOXELS; i++) {
      int v = voxels[i];
      int off = i << 2;
      raw[off] = (byte) v;
      raw[off + 1] = (byte) (v >>> 8);
      raw[off + 2] = (byte) (v >>> 16);
      raw[off + 3] = (byte) (v >>> 24);
    }
    return LcpArchiveFormat.contentHash128(raw, 0, raw.length);
  }

  /** Persists a {@code SectionMerkleNode} from 64 resolved octant refs with optional star anchor. */
  public long putSectionFromOctantRefs(long[] octRefs, long starAnchorSectionId) throws IOException {
    if (octRefs.length != SECTION_OCTANTS) {
      throw new IllegalArgumentException("octRefs length must be 64");
    }
    long merkleHash = computeSectionMerkleHash(octRefs);
    if (starAnchorSectionId > 0L) {
      DecodedSectionNode base = decodeSectionNode(starAnchorSectionId);
      long trueAnchorId =
          base.starAnchorBlockId() > 0L ? base.starAnchorBlockId() : starAnchorSectionId;
      DecodedSectionNode anchorNode =
          trueAnchorId == starAnchorSectionId ? base : decodeSectionNode(trueAnchorId);
      if (!anchorNode.isFlatSection()) {
        long dirtyMask = 0L;
        int dirtyCount = 0;
        for (int i = 0; i < SECTION_OCTANTS; i++) {
          if (octRefs[i] != anchorNode.octantRefs()[i]) {
            dirtyMask |= (1L << i);
            dirtyCount++;
          }
        }
        if (dirtyCount == 0) {
          return trueAnchorId;
        }
        if (dirtyCount <= LcpArchiveFormat.MAX_STAR_DELTA_OCTANTS) {
          byte[] deltaPayload =
              encodeStarDeltaSectionPayload(trueAnchorId, dirtyMask, octRefs, List.of(), merkleHash);
          byte[] fullPayload = encodeFullSectionPayload(octRefs, List.of(), merkleHash);
          if (deltaPayload.length <= fullPayload.length * LcpArchiveFormat.MAX_DELTA_ANCHOR_RATIO) {
            starDeltaSectionsEmitted++;
            return pool.putSlab(
                LcpArchiveFormat.LAYER_VOXEL,
                LcpArchiveFormat.CODEC_MERKLE_SECTION,
                trueAnchorId,
                0,
                deltaPayload);
          }
        }
      }
    }

    fullAnchorSectionsEmitted++;
    byte[] fullPayload = encodeFullSectionPayload(octRefs, List.of(), merkleHash);
    return pool.putSlab(
        LcpArchiveFormat.LAYER_VOXEL, LcpArchiveFormat.CODEC_MERKLE_SECTION, 0L, 0, fullPayload);
  }

  private static byte[] tryEncodeFlatPaletteSection(EncodedOctant[] octants, long merkleHash) {
    LcpNativeCodecSpi spi = LcpNativeCodecSpi.active();
    if (spi != null) {
      int[] morton4096 = flattenOctantsToMorton4096(octants);
      byte[] nativeOut = new byte[8192];
      int[] outLen1 = new int[1];
      int st = spi.packFlatPaletteSection(morton4096, merkleHash, nativeOut, outLen1);
      if (st == LcpNativeCodecSpi.STATUS_OK) {
        int written = outLen1[0];
        if (written == 0) {
          return null;
        }
        if (written < 0 || written > nativeOut.length) {
          throw new IllegalArgumentException(
              "LcpNativeCodecSpi.packFlatPaletteSection returned invalid length: " + written);
        }
        return Arrays.copyOf(nativeOut, written);
      }
      if (st == LcpNativeCodecSpi.STATUS_INVALID_INPUT) {
        throw new IllegalArgumentException("LcpNativeCodecSpi rejected FLAT_PALETTE section input");
      }
    }
    Map<Integer, Integer> stateToIdx = new LinkedHashMap<>();
    int[] palette = new int[MAX_FLAT_PALETTE_SIZE];
    int paletteSize = 0;
    for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
      int[] morton = octants[oct].mortonStates();
      for (int m = 0; m < OCTANT_VOXELS; m++) {
        int st = morton[m];
        if (!stateToIdx.containsKey(st)) {
          if (paletteSize >= MAX_FLAT_PALETTE_SIZE) {
            return null;
          }
          stateToIdx.put(st, paletteSize);
          palette[paletteSize++] = st;
        }
      }
    }
    if (paletteSize < 2) {
      return null;
    }

    int bits = Math.max(1, 32 - Integer.numberOfLeadingZeros(paletteSize - 1));
    int sliceBytes = (OCTANT_VOXELS * bits + 7) >>> 3;

    ByteArrayOutputStream ctrl = new ByteArrayOutputStream(16 + paletteSize * 2);
    ctrl.write(SEC_MODE_FLAT_PALETTE);
    LcpArchiveFormat.writeLeLong(ctrl, merkleHash);
    LcpArchiveFormat.writeVarInt(ctrl, paletteSize);
    for (int p = 0; p < paletteSize; p++) {
      LcpArchiveFormat.writeVarInt(ctrl, palette[p]);
    }

    ByteArrayOutputStream out = new ByteArrayOutputStream(ctrl.size() + 32 + SECTION_OCTANTS * (4 + sliceBytes));
    writeSecDedBlob(out, ctrl.toByteArray());
    byte[] packed = new byte[sliceBytes];
    for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
      Arrays.fill(packed, (byte) 0);
      int[] morton = octants[oct].mortonStates();
      int bitPos = 0;
      for (int m = 0; m < OCTANT_VOXELS; m++) {
        int idx = stateToIdx.get(morton[m]);
        for (int b = 0; b < bits; b++) {
          if (((idx >>> b) & 1) != 0) {
            packed[bitPos >>> 3] |= (byte) (1 << (bitPos & 7));
          }
          bitPos++;
        }
      }
      int crc = LcpArchiveFormat.crc32c(packed, 0, sliceBytes);
      LcpArchiveFormat.writeLeInt(out, crc);
      out.write(packed, 0, sliceBytes);
    }
    return out.toByteArray();
  }

  private static byte[] encodeRawPackedSection(EncodedOctant[] octants, long merkleHash) {
    LcpNativeCodecSpi spi = LcpNativeCodecSpi.active();
    if (spi != null) {
      int[] morton4096 = flattenOctantsToMorton4096(octants);
      byte[] nativeOut = new byte[18_432];
      int[] outLen1 = new int[1];
      int st = spi.packRawSection(morton4096, merkleHash, nativeOut, outLen1);
      if (st == LcpNativeCodecSpi.STATUS_OK) {
        int written = outLen1[0];
        if (written <= 0 || written > nativeOut.length) {
          throw new IllegalArgumentException(
              "LcpNativeCodecSpi.packRawSection returned invalid length: " + written);
        }
        return Arrays.copyOf(nativeOut, written);
      }
      if (st == LcpNativeCodecSpi.STATUS_INVALID_INPUT) {
        throw new IllegalArgumentException("LcpNativeCodecSpi rejected RAW_PACKED section input");
      }
    }
    int minState = Integer.MAX_VALUE;
    int maxState = Integer.MIN_VALUE;
    for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
      int[] morton = octants[oct].mortonStates();
      for (int m = 0; m < OCTANT_VOXELS; m++) {
        int st = morton[m];
        if (st < minState) {
          minState = st;
        }
        if (st > maxState) {
          maxState = st;
        }
      }
    }
    long range = (long) maxState - (long) minState;
    int bitWidth = range <= 0L ? 1 : Math.min(32, 64 - Long.numberOfLeadingZeros(range));
    int sliceBytes = (OCTANT_VOXELS * bitWidth + 7) >>> 3;

    ByteArrayOutputStream ctrl = new ByteArrayOutputStream(24);
    ctrl.write(SEC_MODE_RAW_PACKED);
    LcpArchiveFormat.writeLeLong(ctrl, merkleHash);
    LcpArchiveFormat.writeZigZagVarInt(ctrl, minState);
    ctrl.write(bitWidth & 0xFF);

    ByteArrayOutputStream out = new ByteArrayOutputStream(48 + SECTION_OCTANTS * (4 + sliceBytes));
    writeSecDedBlob(out, ctrl.toByteArray());
    byte[] packed = new byte[sliceBytes];
    for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
      Arrays.fill(packed, (byte) 0);
      int[] morton = octants[oct].mortonStates();
      int bitPos = 0;
      for (int m = 0; m < OCTANT_VOXELS; m++) {
        int delta = morton[m] - minState;
        for (int b = 0; b < bitWidth; b++) {
          if (((delta >>> b) & 1) != 0) {
            packed[bitPos >>> 3] |= (byte) (1 << (bitPos & 7));
          }
          bitPos++;
        }
      }
      int crc = LcpArchiveFormat.crc32c(packed, 0, sliceBytes);
      LcpArchiveFormat.writeLeInt(out, crc);
      out.write(packed, 0, sliceBytes);
    }
    return out.toByteArray();
  }

  private static long computeSectionMerkleHash(long[] octRefs) {
    long h = 0x517CC1B727220A95L;
    for (int i = 0; i < SECTION_OCTANTS; i++) {
      h = LcpArchiveFormat.mix64(h ^ LcpArchiveFormat.mix64(octRefs[i] + i * 0x9E3779B97F4A7C15L));
    }
    return h;
  }

  private static byte[] encodeFullSectionPayload(
      long[] octRefs, List<byte[]> embeddedSlots, long merkleHash) {
    ByteArrayOutputStream ctrl = new ByteArrayOutputStream(160);
    ctrl.write(SEC_MODE_FULL_RLE);
    LcpArchiveFormat.writeLeLong(ctrl, merkleHash);
    int i = 0;
    while (i < SECTION_OCTANTS) {
      long ref = octRefs[i];
      int run = 1;
      while (i + run < SECTION_OCTANTS && octRefs[i + run] == ref) {
        run++;
      }
      LcpArchiveFormat.writeVarInt(ctrl, run);
      writeSectionOctantRef(ctrl, ref);
      i += run;
    }
    ctrl.write(embeddedSlots.size() & 0xFF);
    int off = 0;
    LcpArchiveFormat.writeVarInt(ctrl, 0);
    for (byte[] slotPayload : embeddedSlots) {
      off += 4 + slotPayload.length;
      LcpArchiveFormat.writeVarInt(ctrl, off);
    }

    ByteArrayOutputStream out = new ByteArrayOutputStream(ctrl.size() + 32 + off);
    writeSecDedBlob(out, ctrl.toByteArray());
    for (byte[] slotPayload : embeddedSlots) {
      int crc = LcpArchiveFormat.crc32c(slotPayload, 0, slotPayload.length);
      LcpArchiveFormat.writeLeInt(out, crc);
      out.write(slotPayload, 0, slotPayload.length);
    }
    return out.toByteArray();
  }

  private static byte[] encodeStarDeltaSectionPayload(
      long trueAnchorId,
      long dirtyMask,
      long[] dirtyRefs,
      List<byte[]> embeddedSlots,
      long merkleHash) {
    ByteArrayOutputStream ctrl = new ByteArrayOutputStream(96);
    ctrl.write(SEC_MODE_STAR_DELTA);
    LcpArchiveFormat.writeLeLong(ctrl, merkleHash);
    LcpArchiveFormat.writeVarLong(ctrl, trueAnchorId);
    LcpArchiveFormat.writeLeLong(ctrl, dirtyMask);
    for (int i = 0; i < SECTION_OCTANTS; i++) {
      if (((dirtyMask >>> i) & 1L) != 0L) {
        writeSectionOctantRef(ctrl, dirtyRefs[i]);
      }
    }
    ctrl.write(embeddedSlots.size() & 0xFF);
    int off = 0;
    LcpArchiveFormat.writeVarInt(ctrl, 0);
    for (byte[] slotPayload : embeddedSlots) {
      off += 4 + slotPayload.length;
      LcpArchiveFormat.writeVarInt(ctrl, off);
    }

    ByteArrayOutputStream out = new ByteArrayOutputStream(ctrl.size() + 32 + off);
    writeSecDedBlob(out, ctrl.toByteArray());
    for (byte[] slotPayload : embeddedSlots) {
      int crc = LcpArchiveFormat.crc32c(slotPayload, 0, slotPayload.length);
      LcpArchiveFormat.writeLeInt(out, crc);
      out.write(slotPayload, 0, slotPayload.length);
    }
    return out.toByteArray();
  }

  /** Compact tagged wire encoding for octant refs inside section headers. */
  private static void writeSectionOctantRef(ByteArrayOutputStream out, long ref) {
    if (isInlineUniform(ref)) {
      out.write(0);
      LcpArchiveFormat.writeVarInt(out, uniformStateId(ref));
    } else if ((ref & BIT_LOCAL_SLOT) != 0L) {
      out.write(1);
      out.write((int) (ref & 0xFFL));
    } else if (isBundledOctantRef(ref)) {
      out.write(2);
      LcpArchiveFormat.writeVarLong(out, slabBlockId(ref));
      out.write(bundleSlotIndex(ref) & 0xFF);
    } else {
      out.write(3);
      LcpArchiveFormat.writeZigZagVarLong(out, ref);
    }
  }

  private static long readSectionOctantRef(ByteBuffer buf, long sectionBlockId)
      throws LcpCorruptionException {
    if (!buf.hasRemaining()) {
      throw new LcpCorruptionException("Truncated section octant ref tag");
    }
    int tag = buf.get() & 0xFF;
    return switch (tag) {
      case 0 -> inlineUniformRef(LcpArchiveFormat.readVarInt(buf));
      case 1 -> {
        if (!buf.hasRemaining()) {
          throw new LcpCorruptionException("Truncated local slot index");
        }
        yield bundledOctantRef(sectionBlockId, buf.get() & 0xFF);
      }
      case 2 -> {
        long bId = LcpArchiveFormat.readVarLong(buf);
        if (!buf.hasRemaining()) {
          throw new LcpCorruptionException("Truncated external bundle slot index");
        }
        yield bundledOctantRef(bId, buf.get() & 0xFF);
      }
      case 3 -> LcpArchiveFormat.readZigZagVarLong(buf);
      default -> throw new LcpCorruptionException("Unknown section octant ref tag: " + tag);
    };
  }

  private static int[] flattenOctantsToMorton4096(EncodedOctant[] octants) {
    int[] morton4096 = new int[SECTION_VOXELS];
    for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
      System.arraycopy(octants[oct].mortonStates(), 0, morton4096, oct << 6, OCTANT_VOXELS);
    }
    return morton4096;
  }

  /** Writes a byte slice protected by Extended Hamming (72, 64) SEC-DED words (1-bit self-healing). */
  private static void writeSecDedBlob(ByteArrayOutputStream out, byte[] raw) {
    int dataWords = (raw.length + 7) >>> 3;
    int totalWords = 1 + dataWords;
    long[] words = new long[totalWords];
    words[0] = raw.length & 0xFFFFFFFFL;
    int pos = 0;
    for (int wIdx = 1; wIdx < totalWords; wIdx++) {
      long word = 0L;
      for (int b = 0; b < 8 && pos < raw.length; b++, pos++) {
        word |= ((long) raw[pos] & 0xFFL) << (b * 8);
      }
      words[wIdx] = word;
    }
    byte[] encoded = new byte[totalWords * 9];
    LcpArchiveFormat.secDedEncodeBatch(words, totalWords, encoded);
    out.write(encoded, 0, encoded.length);
  }

  private static byte[] readSecDedBlob(ByteBuffer buf) throws LcpCorruptionException {
    long lenWord = readAndHealSecDedWord(buf);
    if (lenWord < 0L || lenWord > 2 * 1024 * 1024) {
      throw new LcpCorruptionException("Corrupt SEC-DED control header length: " + lenWord);
    }
    int len = (int) lenWord;
    if (len == 0) {
      return new byte[0];
    }
    int wordCount = (len + 7) >>> 3;
    int neededBytes = wordCount * 9;
    if (buf.remaining() < neededBytes) {
      throw new LcpCorruptionException("Truncated SEC-DED word in section header");
    }
    byte[] inBytes = new byte[neededBytes];
    buf.get(inBytes);
    long[] words = new long[wordCount];
    LcpArchiveFormat.secDedDecodeBatch(inBytes, wordCount, words);
    byte[] raw = new byte[len];
    int pos = 0;
    for (int wIdx = 0; wIdx < wordCount; wIdx++) {
      long word = words[wIdx];
      for (int b = 0; b < 8 && pos < len; b++, pos++) {
        raw[pos] = (byte) ((word >>> (b * 8)) & 0xFFL);
      }
    }
    return raw;
  }

  private static long readAndHealSecDedWord(ByteBuffer buf) throws LcpCorruptionException {
    if (buf.remaining() < 9) {
      throw new LcpCorruptionException("Truncated SEC-DED word in section header");
    }
    long word = buf.getLong();
    byte parity = buf.get();
    SecDedOutcome out = LcpArchiveFormat.decodeSecDed64(word, parity);
    if (out.doubleBitError()) {
      throw new LcpCorruptionException("Uncorrectable double-bit error (DED) in section SEC-DED header");
    }
    return out.value();
  }

  private ParsedSection readParsedSection(long sectionRef, boolean allowTier4Recovery)
      throws IOException {
    LcpSlabPool.DecodedSlab slab;
    try {
      slab = pool.readSlab(sectionRef);
    } catch (LcpCorruptionException ex) {
      if (!allowTier4Recovery) {
        throw ex;
      }
      slab = pool.readSlabPayloadForTier4Recovery(sectionRef, ex);
    }
    return parseSectionFromSlab(slab);
  }

  /** Parses an already-fetched {@code CODEC_MERKLE_SECTION} slab in RAM with zero disk I/O. */
  ParsedSection parseSectionFromSlab(LcpSlabPool.DecodedSlab slab) throws IOException {
    if (slab.codecKind() != LcpArchiveFormat.CODEC_MERKLE_SECTION) {
      throw new LcpCorruptionException(
          "Expected CODEC_MERKLE_SECTION for blockId="
              + slab.sourceBlockId()
              + ", got "
              + slab.codecKind());
    }
    return parseSectionPayload(slab.sourceBlockId(), slab.payload());
  }

  /**
   * Verifies a single octant reference strictly in RAM against prefetched section/octant slabs
   * (zero additional disk reads during batched {@link LcpArchiveEngine#verify()}).
   */
  void verifyOctantInMemory(
      long octantRef,
      Map<Long, ParsedSection> parsedSections,
      Map<Long, LcpSlabPool.DecodedSlab> extraSlabs,
      Map<Long, LcpCorruptionException> extraFailures)
      throws LcpCorruptionException {
    if (isInlineUniform(octantRef)) {
      return;
    }
    if (isBundledOctantRef(octantRef)) {
      long secId = slabBlockId(octantRef);
      ParsedSection ps = parsedSections.get(secId);
      if (ps == null) {
        LcpCorruptionException err = extraFailures.get(secId);
        if (err != null) {
          throw err;
        }
        throw new LcpCorruptionException("Missing bundled octant backing section blockId=" + secId);
      }
      decodeOctantPayloadBytes(ps.extractSlotPayloadStrict(bundleSlotIndex(octantRef)));
      return;
    }
    if (isFlatOctantRef(octantRef)) {
      long secId = slabBlockId(octantRef);
      ParsedSection ps = parsedSections.get(secId);
      if (ps == null) {
        LcpCorruptionException err = extraFailures.get(secId);
        if (err != null) {
          throw err;
        }
        throw new LcpCorruptionException("Missing flat octant backing section blockId=" + secId);
      }
      if (ps.mode() == SEC_MODE_VOXEL_DELTA_4D) {
        LcpDictNbtCodec.applyVoxelDelta4D(
            new int[SECTION_VOXELS],
            ps.rawSlabPayload(),
            ps.dataBaseOffset(),
            ps.rawSlabPayload().length - ps.dataBaseOffset());
        return;
      }
      ps.decodeFlatOctantStrict(bundleSlotIndex(octantRef));
      return;
    }
    LcpSlabPool.DecodedSlab slab = extraSlabs.get(octantRef);
    if (slab == null) {
      LcpCorruptionException err = extraFailures.get(octantRef);
      if (err != null) {
        throw err;
      }
      throw new LcpCorruptionException("Missing standalone octant slab blockId=" + octantRef);
    }
    if (slab.codecKind() != LcpArchiveFormat.CODEC_MERKLE_OCTANT) {
      throw new LcpCorruptionException(
          "Expected CODEC_MERKLE_OCTANT for blockId=" + octantRef + ", got " + slab.codecKind());
    }
    decodeOctantPayloadBytes(slab.payload());
  }

  private ParsedSection parseSectionPayload(long sectionRef, byte[] payload)
      throws IOException {
    ByteBuffer outer = LcpArchiveFormat.wrapLe(payload);
    byte[] ctrlBytes = readSecDedBlob(outer);
    int dataBaseOffset = outer.position();

    ByteBuffer buf = LcpArchiveFormat.wrapLe(ctrlBytes);
    if (buf.remaining() < 9) {
      throw new LcpCorruptionException("Truncated SectionMerkleNode control header");
    }
    int mode = buf.get() & 0xFF;
    long storedHash = buf.getLong();

    if (mode == SEC_MODE_FULL_RLE) {
      long[] octs = new long[SECTION_OCTANTS];
      int cursor = 0;
      while (cursor < SECTION_OCTANTS) {
        int run = LcpArchiveFormat.readVarInt(buf);
        long ref = readSectionOctantRef(buf, sectionRef);
        if (run < 1 || cursor + run > SECTION_OCTANTS) {
          throw new LcpCorruptionException("Invalid SectionMerkleNode RLE run: " + run);
        }
        for (int k = 0; k < run; k++) {
          octs[cursor++] = ref;
        }
      }
      if (!buf.hasRemaining()) {
        throw new LcpCorruptionException("Truncated embedded slot count");
      }
      int embeddedCount = buf.get() & 0xFF;
      if (embeddedCount > SECTION_OCTANTS) {
        throw new LcpCorruptionException("Invalid embedded slot count: " + embeddedCount);
      }
      int[] offsets = new int[embeddedCount + 1];
      for (int s = 0; s <= embeddedCount; s++) {
        offsets[s] = LcpArchiveFormat.readVarInt(buf);
      }
      return new ParsedSection(
          sectionRef, mode, storedHash, 0L, octs, embeddedCount, offsets, dataBaseOffset, payload, null, 0, 0);
    }

    if (mode == SEC_MODE_STAR_DELTA) {
      long anchorId = LcpArchiveFormat.readVarLong(buf);
      if (buf.remaining() < 8) {
        throw new LcpCorruptionException("Truncated SectionMerkleNode star delta mask");
      }
      long dirtyMask = buf.getLong();
      long[] dirtyRefs = new long[SECTION_OCTANTS];
      for (int i = 0; i < SECTION_OCTANTS; i++) {
        if (((dirtyMask >>> i) & 1L) != 0L) {
          dirtyRefs[i] = readSectionOctantRef(buf, sectionRef);
        }
      }
      if (!buf.hasRemaining()) {
        throw new LcpCorruptionException("Truncated star delta embedded slot count");
      }
      int embeddedCount = buf.get() & 0xFF;
      if (embeddedCount > SECTION_OCTANTS) {
        throw new LcpCorruptionException("Invalid star delta embedded slot count: " + embeddedCount);
      }
      int[] offsets = new int[embeddedCount + 1];
      for (int s = 0; s <= embeddedCount; s++) {
        offsets[s] = LcpArchiveFormat.readVarInt(buf);
      }
      return new ParsedSection(
          sectionRef, mode, storedHash, anchorId, dirtyRefs, embeddedCount, offsets, dataBaseOffset, payload, null, 0, 0);
    }

    if (mode == SEC_MODE_FLAT_PALETTE) {
      int paletteSize = LcpArchiveFormat.readVarInt(buf);
      if (paletteSize < 2 || paletteSize > MAX_FLAT_PALETTE_SIZE) {
        throw new LcpCorruptionException("Invalid FLAT_PALETTE size: " + paletteSize);
      }
      int[] palette = new int[paletteSize];
      for (int p = 0; p < paletteSize; p++) {
        palette[p] = LcpArchiveFormat.readVarInt(buf);
      }
      long[] octs = new long[SECTION_OCTANTS];
      for (int o = 0; o < SECTION_OCTANTS; o++) {
        octs[o] = flatOctantRef(sectionRef, o);
      }
      return new ParsedSection(
          sectionRef, mode, storedHash, 0L, octs, 0, null, dataBaseOffset, payload, palette, 0, 0);
    }

    if (mode == SEC_MODE_RAW_PACKED) {
      int minState = LcpArchiveFormat.readZigZagVarInt(buf);
      if (!buf.hasRemaining()) {
        throw new LcpCorruptionException("Truncated RAW_PACKED bitWidth");
      }
      int bitWidth = buf.get() & 0xFF;
      if (bitWidth < 1 || bitWidth > 32) {
        throw new LcpCorruptionException("Invalid RAW_PACKED bitWidth: " + bitWidth);
      }
      long[] octs = new long[SECTION_OCTANTS];
      for (int o = 0; o < SECTION_OCTANTS; o++) {
        octs[o] = flatOctantRef(sectionRef, o);
      }
      return new ParsedSection(
          sectionRef, mode, storedHash, 0L, octs, 0, null, dataBaseOffset, payload, null, minState, bitWidth);
    }

    if (mode == SEC_MODE_VOXEL_DELTA_4D) {
      long parentId = LcpArchiveFormat.readVarLong(buf);
      if (buf.remaining() < 8) {
        throw new LcpCorruptionException("Truncated VOXEL_DELTA_4D dirtyMask");
      }
      long dirtyMask = buf.getLong();
      long[] octs = new long[SECTION_OCTANTS];
      for (int o = 0; o < SECTION_OCTANTS; o++) {
        if (((dirtyMask >>> o) & 1L) != 0L) {
          octs[o] = flatOctantRef(sectionRef, o);
        }
      }
      return new ParsedSection(
          sectionRef, mode, storedHash, parentId, octs, 0, null, dataBaseOffset, payload, null, 0, 0);
    }

    if (mode == SEC_MODE_FLAT_RLE || mode == SEC_MODE_DOM_BITPLANE) {
      int paletteSize = LcpArchiveFormat.readVarInt(buf);
      if (paletteSize < 2 || paletteSize > MAX_FLAT_PALETTE_SIZE) {
        throw new LcpCorruptionException("Invalid flat anchor paletteSize: " + paletteSize);
      }
      int[] palette = new int[paletteSize];
      for (int p = 0; p < paletteSize; p++) {
        palette[p] = LcpArchiveFormat.readVarInt(buf);
      }
      long[] octs = new long[SECTION_OCTANTS];
      for (int o = 0; o < SECTION_OCTANTS; o++) {
        octs[o] = flatOctantRef(sectionRef, o);
      }
      return new ParsedSection(
          sectionRef, mode, storedHash, 0L, octs, 0, null, dataBaseOffset, payload, palette, 0, 0);
    }

    throw new LcpCorruptionException("Unknown SectionMerkleNode mode: " + mode);
  }

  /**
   * Returns the byte offset inside a section slab's payload where embedded octant {@code slotIdx}
   * begins (after its 4-byte per-octant CRC-32C), useful for deterministic fault-isolation tests.
   */
  public int embeddedOctantPayloadOffset(long sectionRef, int slotIdx) throws IOException {
    ParsedSection parsed = readParsedSection(sectionRef, false);
    if (parsed.mode() == SEC_MODE_FLAT_PALETTE) {
      int bits = Math.max(1, 32 - Integer.numberOfLeadingZeros(parsed.flatPalette().length - 1));
      int sliceBytes = (OCTANT_VOXELS * bits + 7) >>> 3;
      return parsed.dataBaseOffset() + slotIdx * (4 + sliceBytes) + 4;
    }
    if (parsed.mode() == SEC_MODE_RAW_PACKED) {
      int sliceBytes = (OCTANT_VOXELS * parsed.rawBitWidth() + 7) >>> 3;
      return parsed.dataBaseOffset() + slotIdx * (4 + sliceBytes) + 4;
    }
    if (parsed.mode() == SEC_MODE_VOXEL_DELTA_4D
        || parsed.mode() == SEC_MODE_FLAT_RLE
        || parsed.mode() == SEC_MODE_DOM_BITPLANE) {
      return parsed.dataBaseOffset();
    }
    return parsed.slotPayloadOffset(slotIdx);
  }

  /**
   * Decodes a {@code SectionMerkleNode} in at most {@code 2} slab reads ({@code 1} for full anchor
   * or flat section, {@code 2} for star delta, {@code PITR-03}).
   */
  public DecodedSectionNode decodeSectionNode(long sectionRef) throws IOException {
    if (isInlineUniform(sectionRef)) {
      long[] octs = new long[SECTION_OCTANTS];
      Arrays.fill(octs, sectionRef);
      return new DecodedSectionNode(octs, computeSectionMerkleHash(octs), 0L, 0, SEC_MODE_FULL_RLE);
    }
    ParsedSection parsed = readParsedSection(sectionRef, false);
    if (parsed.mode() == SEC_MODE_STAR_DELTA) {
      ParsedSection anchor = readParsedSection(parsed.starAnchorBlockId(), false);
      if (anchor.starAnchorBlockId() != 0L) {
        throw new LcpCorruptionException(
            "Star topology violation: chained SectionMerkleNode delta at blockId=" + sectionRef);
      }
      long[] merged = Arrays.copyOf(anchor.octantRefs(), SECTION_OCTANTS);
      for (int i = 0; i < SECTION_OCTANTS; i++) {
        if (parsed.octantRefs()[i] != 0L) {
          merged[i] = parsed.octantRefs()[i];
        }
      }
      return new DecodedSectionNode(
          merged, parsed.merkleHash64(), parsed.starAnchorBlockId(), 2, SEC_MODE_STAR_DELTA);
    }
    if (parsed.mode() == SEC_MODE_VOXEL_DELTA_4D) {
      List<ParsedSection> chain = collectVoxelDeltaChain(parsed, false);
      ParsedSection root = chain.get(chain.size() - 1);
      long[] merged = Arrays.copyOf(root.octantRefs(), SECTION_OCTANTS);
      for (int idx = chain.size() - 2; idx >= 0; idx--) {
        ParsedSection step = chain.get(idx);
        for (int o = 0; o < SECTION_OCTANTS; o++) {
          if (step.octantRefs()[o] != 0L) {
            merged[o] = step.octantRefs()[o];
          }
        }
      }
      return new DecodedSectionNode(
          merged, parsed.merkleHash64(), parsed.starAnchorBlockId(), chain.size(), SEC_MODE_VOXEL_DELTA_4D);
    }
    if (parsed.mode() == SEC_MODE_FLAT_RLE || parsed.mode() == SEC_MODE_DOM_BITPLANE) {
      int[] full = decodeFlatAnchorSection(parsed);
      long[] octs = new long[SECTION_OCTANTS];
      for (int o = 0; o < SECTION_OCTANTS; o++) {
        int baseY = ((o >>> 4) & 3) << 2;
        int baseZ = ((o >>> 2) & 3) << 2;
        int baseX = (o & 3) << 2;
        int first = full[(baseY << 8) | (baseZ << 4) | baseX];
        boolean uniform = true;
        for (int dy = 0; dy < 4 && uniform; dy++) {
          int yOff = (baseY | dy) << 8;
          for (int dz = 0; dz < 4 && uniform; dz++) {
            int yzOff = yOff | ((baseZ | dz) << 4);
            for (int dx = 0; dx < 4; dx++) {
              if (full[yzOff | (baseX | dx)] != first) {
                uniform = false;
                break;
              }
            }
          }
        }
        octs[o] = uniform ? inlineUniformRef(first) : flatOctantRef(sectionRef, o);
      }
      return new DecodedSectionNode(octs, parsed.merkleHash64(), 0L, 1, parsed.mode());
    }
    return new DecodedSectionNode(
        parsed.octantRefs(), parsed.merkleHash64(), 0L, 1, parsed.mode());
  }

  /**
   * Decodes a full {@code 16x16x16} section strictly ({@code L_inf = 0}) in at most {@code 2}
   * sequential slab reads ({@code 1} for full/flat sections, {@code 2} for star deltas,
   * {@code <= 5} for dyadic {@code VoxelDelta4D}).
   */
  public int[] decodeSection(long sectionRef) throws IOException {
    int[] voxels = new int[SECTION_VOXELS];
    if (isInlineUniform(sectionRef)) {
      Arrays.fill(voxels, uniformStateId(sectionRef));
      return voxels;
    }
    ParsedSection parsed = readParsedSection(sectionRef, false);
    if (parsed.mode() == SEC_MODE_FLAT_RLE || parsed.mode() == SEC_MODE_DOM_BITPLANE) {
      return decodeFlatAnchorSection(parsed);
    }
    if (parsed.mode() == SEC_MODE_VOXEL_DELTA_4D) {
      List<ParsedSection> chain = collectVoxelDeltaChain(parsed, false);
      int[] baseVoxels = decodeSectionFromParsedRoot(chain.get(chain.size() - 1));
      for (int idx = chain.size() - 2; idx >= 0; idx--) {
        ParsedSection step = chain.get(idx);
        baseVoxels =
            LcpDictNbtCodec.applyVoxelDelta4D(
                baseVoxels,
                step.rawSlabPayload(),
                step.dataBaseOffset(),
                step.rawSlabPayload().length - step.dataBaseOffset());
      }
      return baseVoxels;
    }
    if (parsed.mode() == SEC_MODE_FLAT_PALETTE || parsed.mode() == SEC_MODE_RAW_PACKED) {
      for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
        scatterOctantIntoSection(voxels, oct, parsed.decodeFlatOctantStrict(oct));
      }
      return voxels;
    }
    Map<Long, ParsedSection> sectionCache = new HashMap<>(2);
    sectionCache.put(sectionRef, parsed);
    long[] octRefs;
    if (parsed.mode() == SEC_MODE_STAR_DELTA) {
      ParsedSection anchor = readParsedSection(parsed.starAnchorBlockId(), false);
      if (anchor.starAnchorBlockId() != 0L) {
        throw new LcpCorruptionException(
            "Star topology violation: chained SectionMerkleNode delta at blockId=" + sectionRef);
      }
      sectionCache.put(parsed.starAnchorBlockId(), anchor);
      octRefs = Arrays.copyOf(anchor.octantRefs(), SECTION_OCTANTS);
      for (int i = 0; i < SECTION_OCTANTS; i++) {
        if (parsed.octantRefs()[i] != 0L) {
          octRefs[i] = parsed.octantRefs()[i];
        }
      }
    } else {
      octRefs = parsed.octantRefs();
    }

    for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
      int[] morton = decodeOctantWithCache(octRefs[oct], sectionCache);
      scatterOctantIntoSection(voxels, oct, morton);
    }
    return voxels;
  }

  /**
   * Decodes all sections of a chunk in at most {@code 2} segment-grouped, offset-sorted batch
   * reads ({@link LcpSlabPool#readSlabsBatch(long[], int)}), eliminating per-section open/close
   * churn and requiring {@code 0} persistent read FDs ({@code PITR-03}, {@code Rule D-011}).
   */
  public int[][] decodeChunkSections(long[] secRefs) throws IOException {
    Objects.requireNonNull(secRefs, "secRefs");
    int[][] out = new int[secRefs.length][];
    long[] primaryIds = new long[secRefs.length];
    int primaryCount = 0;
    for (int s = 0; s < secRefs.length; s++) {
      long ref = secRefs[s];
      if (isInlineUniform(ref)) {
        int[] uniform = new int[SECTION_VOXELS];
        Arrays.fill(uniform, uniformStateId(ref));
        out[s] = uniform;
      } else if (ref > 0L) {
        primaryIds[primaryCount++] = ref;
      } else {
        out[s] = new int[SECTION_VOXELS];
      }
    }
    if (primaryCount == 0) {
      return out;
    }

    Map<Long, LcpSlabPool.DecodedSlab> primarySlabs = pool.readSlabsBatch(primaryIds, primaryCount);
    Map<Long, ParsedSection> parsedSections = new HashMap<>(primarySlabs.size() * 2 + 1);
    for (LcpSlabPool.DecodedSlab slab : primarySlabs.values()) {
      parsedSections.put(slab.sourceBlockId(), parseSectionFromSlab(slab));
    }

    long[] secondaryIds = new long[Math.max(16, primaryCount * 2)];
    int secondaryCount = 0;
    for (ParsedSection ps : parsedSections.values()) {
      if (ps.mode() == SEC_MODE_STAR_DELTA || ps.mode() == SEC_MODE_VOXEL_DELTA_4D) {
        long anchorId = ps.starAnchorBlockId();
        if (anchorId > 0L && !parsedSections.containsKey(anchorId)) {
          if (secondaryCount == secondaryIds.length) {
            secondaryIds = Arrays.copyOf(secondaryIds, secondaryIds.length << 1);
          }
          secondaryIds[secondaryCount++] = anchorId;
        }
      }
      if (ps.mode() == SEC_MODE_FULL_RLE || ps.mode() == SEC_MODE_STAR_DELTA) {
        for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
          long octRef = ps.octantRefs()[oct];
          if (octRef <= 0L) {
            continue;
          }
          if (isBundledOctantRef(octRef) || isFlatOctantRef(octRef)) {
            long backingId = slabBlockId(octRef);
            if (backingId > 0L && !parsedSections.containsKey(backingId)) {
              if (secondaryCount == secondaryIds.length) {
                secondaryIds = Arrays.copyOf(secondaryIds, secondaryIds.length << 1);
              }
              secondaryIds[secondaryCount++] = backingId;
            }
          } else {
            if (secondaryCount == secondaryIds.length) {
              secondaryIds = Arrays.copyOf(secondaryIds, secondaryIds.length << 1);
            }
            secondaryIds[secondaryCount++] = octRef;
          }
        }
      }
    }

    Map<Long, LcpSlabPool.DecodedSlab> secondarySlabs =
        secondaryCount > 0 ? pool.readSlabsBatch(secondaryIds, secondaryCount) : Map.of();
    for (LcpSlabPool.DecodedSlab slab : secondarySlabs.values()) {
      if (slab.codecKind() == LcpArchiveFormat.CODEC_MERKLE_SECTION) {
        parsedSections.putIfAbsent(slab.sourceBlockId(), parseSectionFromSlab(slab));
      }
    }

    // Check if any star-delta anchor referenced an external octant not yet fetched.
    long[] tertiaryIds = null;
    int tertiaryCount = 0;
    for (ParsedSection ps : parsedSections.values()) {
      if (ps.mode() != SEC_MODE_STAR_DELTA) {
        continue;
      }
      ParsedSection anchor = parsedSections.get(ps.starAnchorBlockId());
      if (anchor == null) {
        throw new LcpCorruptionException(
            "Missing star-anchor section blockId=" + ps.starAnchorBlockId());
      }
      if (anchor.starAnchorBlockId() != 0L) {
        throw new LcpCorruptionException(
            "Star topology violation: chained SectionMerkleNode delta at blockId="
                + ps.sectionBlockId());
      }
      for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
        long octRef = ps.octantRefs()[oct] != 0L ? ps.octantRefs()[oct] : anchor.octantRefs()[oct];
        if (octRef <= 0L) {
          continue;
        }
        if (isBundledOctantRef(octRef) || isFlatOctantRef(octRef)) {
          long backingId = slabBlockId(octRef);
          if (backingId > 0L && !parsedSections.containsKey(backingId)) {
            if (tertiaryIds == null) {
              tertiaryIds = new long[16];
            } else if (tertiaryCount == tertiaryIds.length) {
              tertiaryIds = Arrays.copyOf(tertiaryIds, tertiaryIds.length << 1);
            }
            tertiaryIds[tertiaryCount++] = backingId;
          }
        } else if (!secondarySlabs.containsKey(octRef)) {
          if (tertiaryIds == null) {
            tertiaryIds = new long[16];
          } else if (tertiaryCount == tertiaryIds.length) {
            tertiaryIds = Arrays.copyOf(tertiaryIds, tertiaryIds.length << 1);
          }
          tertiaryIds[tertiaryCount++] = octRef;
        }
      }
    }
    Map<Long, LcpSlabPool.DecodedSlab> standaloneOctants = secondarySlabs;
    if (tertiaryCount > 0) {
      Map<Long, LcpSlabPool.DecodedSlab> extra = pool.readSlabsBatch(tertiaryIds, tertiaryCount);
      Map<Long, LcpSlabPool.DecodedSlab> merged = new HashMap<>(secondarySlabs.size() + extra.size());
      merged.putAll(secondarySlabs);
      merged.putAll(extra);
      standaloneOctants = merged;
      for (LcpSlabPool.DecodedSlab slab : extra.values()) {
        if (slab.codecKind() == LcpArchiveFormat.CODEC_MERKLE_SECTION) {
          parsedSections.putIfAbsent(slab.sourceBlockId(), parseSectionFromSlab(slab));
        }
      }
    }

    for (int s = 0; s < secRefs.length; s++) {
      if (out[s] != null) {
        continue;
      }
      long ref = secRefs[s];
      ParsedSection parsed = parsedSections.get(ref);
      if (parsed == null) {
        throw new LcpCorruptionException("Missing section slab blockId=" + ref);
      }
      if (parsed.mode() == SEC_MODE_FLAT_RLE || parsed.mode() == SEC_MODE_DOM_BITPLANE) {
        out[s] = decodeFlatAnchorSection(parsed);
        continue;
      }
      if (parsed.mode() == SEC_MODE_VOXEL_DELTA_4D) {
        out[s] = decodeVoxelDelta4dFromPrefetched(parsed, parsedSections, standaloneOctants);
        continue;
      }
      int[] voxels = new int[SECTION_VOXELS];
      if (parsed.mode() == SEC_MODE_FLAT_PALETTE || parsed.mode() == SEC_MODE_RAW_PACKED) {
        for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
          scatterOctantIntoSection(voxels, oct, parsed.decodeFlatOctantStrict(oct));
        }
        out[s] = voxels;
        continue;
      }
      long[] octRefs;
      if (parsed.mode() == SEC_MODE_STAR_DELTA) {
        ParsedSection anchor = parsedSections.get(parsed.starAnchorBlockId());
        if (anchor == null) {
          throw new LcpCorruptionException(
              "Missing star-anchor section blockId=" + parsed.starAnchorBlockId());
        }
        octRefs = Arrays.copyOf(anchor.octantRefs(), SECTION_OCTANTS);
        for (int i = 0; i < SECTION_OCTANTS; i++) {
          if (parsed.octantRefs()[i] != 0L) {
            octRefs[i] = parsed.octantRefs()[i];
          }
        }
      } else {
        octRefs = parsed.octantRefs();
      }
      for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
        int[] morton = decodeOctantFromPrefetched(octRefs[oct], parsedSections, standaloneOctants);
        scatterOctantIntoSection(voxels, oct, morton);
      }
      out[s] = voxels;
    }
    return out;
  }

  private static int[] decodeOctantFromPrefetched(
      long octRef,
      Map<Long, ParsedSection> parsedSections,
      Map<Long, LcpSlabPool.DecodedSlab> standaloneOctants)
      throws LcpCorruptionException {
    if (isInlineUniform(octRef)) {
      int[] out = new int[OCTANT_VOXELS];
      Arrays.fill(out, uniformStateId(octRef));
      return out;
    }
    if (isBundledOctantRef(octRef)) {
      long secId = slabBlockId(octRef);
      ParsedSection ps = parsedSections.get(secId);
      if (ps == null) {
        throw new LcpCorruptionException("Missing bundled octant section blockId=" + secId);
      }
      return decodeOctantPayloadBytes(ps.extractSlotPayloadStrict(bundleSlotIndex(octRef)));
    }
    if (isFlatOctantRef(octRef)) {
      long secId = slabBlockId(octRef);
      ParsedSection ps = parsedSections.get(secId);
      if (ps == null) {
        throw new LcpCorruptionException("Missing flat octant section blockId=" + secId);
      }
      return ps.decodeFlatOctantStrict(bundleSlotIndex(octRef));
    }
    LcpSlabPool.DecodedSlab slab = standaloneOctants.get(octRef);
    if (slab == null) {
      throw new LcpCorruptionException("Missing standalone octant slab blockId=" + octRef);
    }
    if (slab.codecKind() != LcpArchiveFormat.CODEC_MERKLE_OCTANT) {
      throw new LcpCorruptionException(
          "Expected CODEC_MERKLE_OCTANT for blockId=" + octRef + ", got " + slab.codecKind());
    }
    return decodeOctantPayloadBytes(slab.payload());
  }

  private int[] decodeOctantWithCache(long octRef, Map<Long, ParsedSection> sectionCache)
      throws IOException {
    if (isInlineUniform(octRef)) {
      int[] out = new int[OCTANT_VOXELS];
      Arrays.fill(out, uniformStateId(octRef));
      return out;
    }
    if (isBundledOctantRef(octRef)) {
      long secId = slabBlockId(octRef);
      ParsedSection ps = sectionCache.get(secId);
      if (ps == null) {
        ps = readParsedSection(secId, false);
        sectionCache.put(secId, ps);
      }
      return decodeOctantPayloadBytes(ps.extractSlotPayloadStrict(bundleSlotIndex(octRef)));
    }
    if (isFlatOctantRef(octRef)) {
      long secId = slabBlockId(octRef);
      ParsedSection ps = sectionCache.get(secId);
      if (ps == null) {
        ps = readParsedSection(secId, false);
        sectionCache.put(secId, ps);
      }
      return ps.decodeFlatOctantStrict(bundleSlotIndex(octRef));
    }
    return decodeOctantMorton(octRef);
  }

  /**
   * Tier 4 resilient section decode: heals {@code SEC-DED}-protected control headers with zero data
   * loss and quarantines strictly the {@code 64} voxels of any corrupt octant into {@code faults}
   * while decoding all healthy octants intact ({@code PITR-04}).
   */
  public int[] decodeSectionResilient(
      long sectionRef,
      String worldId,
      int rx,
      int rz,
      int chunkLocalIdx,
      int sectionY,
      long epochId,
      List<LcpFault> faults)
      throws IOException {
    int[] voxels = new int[SECTION_VOXELS];
    if (isInlineUniform(sectionRef)) {
      Arrays.fill(voxels, uniformStateId(sectionRef));
      return voxels;
    }
    ParsedSection parsed = readParsedSection(sectionRef, true);
    if (parsed.mode() == SEC_MODE_FLAT_RLE || parsed.mode() == SEC_MODE_DOM_BITPLANE) {
      try {
        return decodeFlatAnchorSection(parsed);
      } catch (LcpCorruptionException ex) {
        faults.add(
            new LcpFault(
                LcpArchiveFormat.LAYER_VOXEL,
                worldId,
                rx,
                rz,
                chunkLocalIdx,
                sectionY,
                -1,
                epochId,
                sectionRef,
                ex.getMessage()));
        return voxels;
      }
    }
    if (parsed.mode() == SEC_MODE_VOXEL_DELTA_4D) {
      // Try full strict decode first; if delta payload is corrupt, decode healthy parent anchor
      // and quarantine strictly the octants marked dirty in the SEC-DED protected header (PITR-04).
      try {
        return decodeSection(sectionRef);
      } catch (LcpCorruptionException ex) {
        int[] parentVoxels =
            decodeSectionResilient(
                parsed.starAnchorBlockId(),
                worldId,
                rx,
                rz,
                chunkLocalIdx,
                sectionY,
                epochId,
                faults);
        for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
          if (parsed.octantRefs()[oct] != 0L) {
            faults.add(
                new LcpFault(
                    LcpArchiveFormat.LAYER_VOXEL,
                    worldId,
                    rx,
                    rz,
                    chunkLocalIdx,
                    sectionY,
                    oct,
                    epochId,
                    sectionRef,
                    ex.getMessage()));
          }
        }
        return parentVoxels;
      }
    }
    if (parsed.mode() == SEC_MODE_FLAT_PALETTE || parsed.mode() == SEC_MODE_RAW_PACKED) {
      for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
        try {
          scatterOctantIntoSection(voxels, oct, parsed.decodeFlatOctantStrict(oct));
        } catch (LcpCorruptionException ex) {
          faults.add(
              new LcpFault(
                  LcpArchiveFormat.LAYER_VOXEL,
                  worldId,
                  rx,
                  rz,
                  chunkLocalIdx,
                  sectionY,
                  oct,
                  epochId,
                  sectionRef,
                  ex.getMessage()));
        }
      }
      return voxels;
    }

    Map<Long, ParsedSection> sectionCache = new HashMap<>(2);
    sectionCache.put(sectionRef, parsed);
    long[] octRefs;
    if (parsed.mode() == SEC_MODE_STAR_DELTA) {
      ParsedSection anchor = readParsedSection(parsed.starAnchorBlockId(), true);
      sectionCache.put(parsed.starAnchorBlockId(), anchor);
      octRefs = Arrays.copyOf(anchor.octantRefs(), SECTION_OCTANTS);
      for (int i = 0; i < SECTION_OCTANTS; i++) {
        if (parsed.octantRefs()[i] != 0L) {
          octRefs[i] = parsed.octantRefs()[i];
        }
      }
    } else {
      octRefs = parsed.octantRefs();
    }

    for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
      long octRef = octRefs[oct];
      try {
        int[] morton = decodeOctantWithCache(octRef, sectionCache);
        scatterOctantIntoSection(voxels, oct, morton);
      } catch (LcpCorruptionException ex) {
        faults.add(
            new LcpFault(
                LcpArchiveFormat.LAYER_VOXEL,
                worldId,
                rx,
                rz,
                chunkLocalIdx,
                sectionY,
                oct,
                epochId,
                slabBlockId(octRef),
                ex.getMessage()));
      }
    }
    return voxels;
  }

  /**
   * Computes a deterministic 128-bit {@code SHA-256} fingerprint over the canonical wire encoding
   * of a 64-voxel Morton-ordered octant ({@code SUBSTRATE-ICD-1.0} section 6).
   */
  public static io.github.dailystruggle.anvil.substrate.LeafSubstrateFormat.Hash128
      computeOctantContentHash128(int[] morton64) {
    if (morton64 == null || morton64.length != OCTANT_VOXELS) {
      throw new IllegalArgumentException("Expected 64-element Morton octant array");
    }
    int[] yzx = new int[SECTION_VOXELS];
    scatterOctantIntoSection(yzx, 0, morton64);
    EncodedOctant eo = encodeSingleOctant(yzx, 0);
    if (eo.uniform()) {
      byte[] raw = new byte[5];
      raw[0] = 1;
      raw[1] = (byte) eo.uniformState();
      raw[2] = (byte) (eo.uniformState() >>> 8);
      raw[3] = (byte) (eo.uniformState() >>> 16);
      raw[4] = (byte) (eo.uniformState() >>> 24);
      return io.github.dailystruggle.anvil.substrate.LeafSubstrateFormat.contentHash128(
          raw, 0, raw.length);
    }
    return io.github.dailystruggle.anvil.substrate.LeafSubstrateFormat.contentHash128(
        eo.payload(), 0, eo.payload().length);
  }

  /**
   * Verifies a Tier 5 reconstructed 64-voxel Morton octant against the intact {@code SEC-DED}
   * {@code merkleHash64} (and surviving per-octant {@code CRC-32C} when present) of a damaged
   * {@code SectionMerkleNode} ({@code SUBSTRATE-ICD-1.0} section 6, {@code S-004}).
   */
  public boolean verifyCandidateOctantAgainstSection(
      long sectionRef, int mortonOctIdx, int[] candidateMorton64) throws IOException {
    if (candidateMorton64 == null
        || candidateMorton64.length != OCTANT_VOXELS
        || mortonOctIdx < 0
        || mortonOctIdx >= SECTION_OCTANTS) {
      return false;
    }
    if (isInlineUniform(sectionRef)) {
      int expected = uniformStateId(sectionRef);
      for (int i = 0; i < OCTANT_VOXELS; i++) {
        if (candidateMorton64[i] != expected) {
          return false;
        }
      }
      return true;
    }
    ParsedSection parsed;
    try {
      parsed = readParsedSection(sectionRef, true);
    } catch (LcpCorruptionException ex) {
      return false;
    }
    List<LcpFault> faults = new ArrayList<>();
    int[] resilient =
        decodeSectionResilient(sectionRef, "", 0, 0, 0, 0, 0L, faults);
    // Require that no octant other than mortonOctIdx failed resilient decode so merkleHash64
    // verification is strictly unambiguous.
    for (LcpFault f : faults) {
      if (f.octantIdx() != mortonOctIdx) {
        return false;
      }
    }
    scatterOctantIntoSection(resilient, mortonOctIdx, candidateMorton64);
    long[] contentHashes = new long[SECTION_OCTANTS];
    for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
      EncodedOctant eo = encodeSingleOctant(resilient, oct);
      if (eo.uniform()) {
        contentHashes[oct] = inlineUniformRef(eo.uniformState());
      } else {
        contentHashes[oct] = LcpArchiveFormat.contentHash64(eo.payload(), 0, eo.payload().length);
      }
    }
    return computeSectionMerkleHash(contentHashes) == parsed.merkleHash64();
  }

  private static void scatterOctantIntoSection(int[] voxels, int octIdx, int[] morton) {
    int baseY = ((octIdx >>> 4) & 3) << 2;
    int baseZ = ((octIdx >>> 2) & 3) << 2;
    int baseX = (octIdx & 3) << 2;
    for (int m = 0; m < OCTANT_VOXELS; m++) {
      int lx = baseX | LcpArchiveFormat.mortonX(m);
      int ly = baseY | LcpArchiveFormat.mortonY(m);
      int lz = baseZ | LcpArchiveFormat.mortonZ(m);
      voxels[(ly << 8) | (lz << 4) | lx] = morton[m];
    }
  }

  /** Persists a {@code ChunkMerkleRoot} ({@code codecKind = 9}) referencing {@code sectionRefs}. */
  public long putChunkRoot(long[] sectionRefs) throws IOException {
    if (sectionRefs.length < 1 || sectionRefs.length > 64) {
      throw new IllegalArgumentException("Invalid sectionCount: " + sectionRefs.length);
    }
    ByteArrayOutputStream out = new ByteArrayOutputStream(64);
    LcpArchiveFormat.writeVarInt(out, sectionRefs.length);
    int i = 0;
    while (i < sectionRefs.length) {
      long ref = sectionRefs[i];
      int run = 1;
      while (i + run < sectionRefs.length && sectionRefs[i + run] == ref) {
        run++;
      }
      LcpArchiveFormat.writeVarInt(out, run);
      LcpArchiveFormat.writeZigZagVarLong(out, ref);
      i += run;
    }
    long id =
        pool.putSlab(
            LcpArchiveFormat.LAYER_VOXEL,
            LcpArchiveFormat.CODEC_CHUNK_MERKLE_ROOT,
            0L,
            0,
            out.toByteArray());
    synchronized (boundaryCacheLock) {
      chunkRootSectionsByBlockId.put(id, Arrays.copyOf(sectionRefs, sectionRefs.length));
    }
    return id;
  }

  /**
   * Packs {@code sectionRefsList} ({@code >= 1} chunks) into a single {@code CODEC_CHUNK_ROOT_TABLE}
   * slab (or a standalone {@code CODEC_CHUNK_MERKLE_ROOT} when {@code size == 1}) and returns one
   * positive reference per input chunk.
   */
  public long[] putChunkRootTable(List<long[]> sectionRefsList) throws IOException {
    Objects.requireNonNull(sectionRefsList, "sectionRefsList");
    if (sectionRefsList.isEmpty()) {
      return new long[0];
    }
    if (sectionRefsList.size() == 1) {
      return new long[] {putChunkRoot(sectionRefsList.get(0))};
    }
    if (sectionRefsList.size() > 0x3FFF) {
      throw new IllegalArgumentException(
          "ChunkRootTable entry count exceeds 16383: " + sectionRefsList.size());
    }
    ByteArrayOutputStream out = new ByteArrayOutputStream(sectionRefsList.size() * 24 + 8);
    LcpArchiveFormat.writeVarInt(out, sectionRefsList.size());
    long[][] copyTable = new long[sectionRefsList.size()][];
    for (int idx = 0; idx < sectionRefsList.size(); idx++) {
      long[] sectionRefs = sectionRefsList.get(idx);
      if (sectionRefs == null || sectionRefs.length < 1 || sectionRefs.length > 64) {
        throw new IllegalArgumentException("Invalid sectionCount in table slot " + idx);
      }
      copyTable[idx] = Arrays.copyOf(sectionRefs, sectionRefs.length);
      writeChunkRootRle(out, sectionRefs);
    }
    long tableSlabId =
        pool.putSlab(
            LcpArchiveFormat.LAYER_VOXEL,
            LcpArchiveFormat.CODEC_CHUNK_ROOT_TABLE,
            0L,
            0,
            out.toByteArray());
    cacheChunkRootTable(tableSlabId, copyTable);
    long[] refs = new long[sectionRefsList.size()];
    for (int idx = 0; idx < refs.length; idx++) {
      refs[idx] = packedChunkRootRef(tableSlabId, idx);
    }
    return refs;
  }

  private void cacheChunkRootTable(long tableSlabId, long[][] table) {
    synchronized (boundaryCacheLock) {
      if (chunkRootTableCache.size() >= CHUNK_ROOT_TABLE_CACHE_LIMIT) {
        chunkRootTableCache.clear();
      }
      chunkRootTableCache.put(tableSlabId, table);
    }
  }

  private static void writeChunkRootRle(ByteArrayOutputStream out, long[] sectionRefs) {
    LcpArchiveFormat.writeVarInt(out, sectionRefs.length);
    int i = 0;
    while (i < sectionRefs.length) {
      long ref = sectionRefs[i];
      int run = 1;
      while (i + run < sectionRefs.length && sectionRefs[i + run] == ref) {
        run++;
      }
      LcpArchiveFormat.writeVarInt(out, run);
      LcpArchiveFormat.writeZigZagVarLong(out, ref);
      i += run;
    }
  }

  private static long[] readChunkRootRle(ByteBuffer buf) throws LcpCorruptionException {
    int sectionCount = LcpArchiveFormat.readVarInt(buf);
    if (sectionCount < 1 || sectionCount > 64) {
      throw new LcpCorruptionException("Invalid ChunkMerkleRoot sectionCount: " + sectionCount);
    }
    long[] refs = new long[sectionCount];
    int cursor = 0;
    while (cursor < sectionCount) {
      int run = LcpArchiveFormat.readVarInt(buf);
      long ref = LcpArchiveFormat.readZigZagVarLong(buf);
      if (run < 1 || cursor + run > sectionCount) {
        throw new LcpCorruptionException("Invalid ChunkMerkleRoot RLE run: " + run);
      }
      for (int k = 0; k < run; k++) {
        refs[cursor++] = ref;
      }
    }
    return refs;
  }

  /** Decodes a {@code ChunkMerkleRoot} or packed {@code ChunkRootTable} entry into its section refs. */
  public long[] decodeChunkRoot(long chunkRootId) throws IOException {
    if (isPackedChunkRootRef(chunkRootId)) {
      long tableSlabId = chunkRootSlabBlockId(chunkRootId);
      int slotIdx = chunkRootSlotIndex(chunkRootId);
      long[][] cachedTable;
      synchronized (boundaryCacheLock) {
        cachedTable = chunkRootTableCache.get(tableSlabId);
      }
      if (cachedTable == null || pool.locationOf(tableSlabId) == null) {
        cachedTable = decodeChunkRootTableFromSlab(pool.readSlab(tableSlabId));
        cacheChunkRootTable(tableSlabId, cachedTable);
      }
      if (slotIdx < 0 || slotIdx >= cachedTable.length) {
        throw new LcpCorruptionException(
            "Packed ChunkRootTable slot out of bounds: slot="
                + slotIdx
                + " size="
                + cachedTable.length
                + " tableSlabId="
                + tableSlabId);
      }
      return Arrays.copyOf(cachedTable[slotIdx], cachedTable[slotIdx].length);
    }
    long[] cached;
    synchronized (boundaryCacheLock) {
      cached = chunkRootSectionsByBlockId.get(chunkRootId);
    }
    if (cached != null && pool.locationOf(chunkRootId) != null) {
      return Arrays.copyOf(cached, cached.length);
    }
    return decodeChunkRootFromSlab(pool.readSlab(chunkRootId));
  }

  /** Decodes an already-fetched {@code ChunkRootTable} slab in RAM with zero disk I/O. */
  long[][] decodeChunkRootTableFromSlab(LcpSlabPool.DecodedSlab slab) throws LcpCorruptionException {
    if (slab.codecKind() != LcpArchiveFormat.CODEC_CHUNK_ROOT_TABLE) {
      throw new LcpCorruptionException(
          "Expected CODEC_CHUNK_ROOT_TABLE for blockId="
              + slab.sourceBlockId()
              + ", got "
              + slab.codecKind());
    }
    ByteBuffer buf = LcpArchiveFormat.wrapLe(slab.payload());
    int entryCount = LcpArchiveFormat.readVarInt(buf);
    if (entryCount < 1 || entryCount > 0x3FFF) {
      throw new LcpCorruptionException("Invalid ChunkRootTable entryCount: " + entryCount);
    }
    long[][] table = new long[entryCount][];
    for (int i = 0; i < entryCount; i++) {
      table[i] = readChunkRootRle(buf);
    }
    if (buf.hasRemaining()) {
      throw new LcpCorruptionException("Trailing bytes in CODEC_CHUNK_ROOT_TABLE payload");
    }
    return table;
  }

  /** Decodes an already-fetched {@code ChunkMerkleRoot} slab in RAM with zero disk I/O. */
  long[] decodeChunkRootFromSlab(LcpSlabPool.DecodedSlab slab) throws LcpCorruptionException {
    if (slab.codecKind() != LcpArchiveFormat.CODEC_CHUNK_MERKLE_ROOT) {
      throw new LcpCorruptionException(
          "Expected CODEC_CHUNK_MERKLE_ROOT for blockId="
              + slab.sourceBlockId()
              + ", got "
              + slab.codecKind());
    }
    return readChunkRootRle(LcpArchiveFormat.wrapLe(slab.payload()));
  }

  /**
   * Resolves the content-addressed {@code octantRef} for {@code (secIdx, octIdx)} under
   * {@code chunkRootId} without decoding any voxel payloads ({@code O(1)} pointer lookup).
   */
  public long resolveOctantRef(long chunkRootId, int secIdx, int octIdx) throws IOException {
    long[] secRefs = decodeChunkRoot(chunkRootId);
    if (secIdx < 0 || secIdx >= secRefs.length) {
      throw new IllegalArgumentException("secIdx out of range: " + secIdx);
    }
    long secRef = secRefs[secIdx];
    if (isInlineUniform(secRef)) {
      return secRef;
    }
    return decodeSectionNode(secRef).octantRefs()[octIdx];
  }

  /**
   * Returns {@code true} iff {@code octRefA} and {@code octRefB} represent identical {@code 4x4x4}
   * octant contents, checking {@code O(1)} reference equality first and comparing raw encoded slot
   * bytes without voxel decoding across re-anchored section bundles.
   */
  public boolean octantsEqual(long octRefA, long octRefB) throws IOException {
    if (octRefA == octRefB) {
      return true;
    }
    if (isInlineUniform(octRefA) || isInlineUniform(octRefB)) {
      if (isInlineUniform(octRefA) && isFlatOctantRef(octRefB)) {
        return isUniformMorton(decodeOctantMorton(octRefB), uniformStateId(octRefA));
      }
      if (isInlineUniform(octRefB) && isFlatOctantRef(octRefA)) {
        return isUniformMorton(decodeOctantMorton(octRefA), uniformStateId(octRefB));
      }
      return false;
    }
    if (isBundledOctantRef(octRefA) && isBundledOctantRef(octRefB)) {
      ParsedSection psA = readParsedSection(slabBlockId(octRefA), false);
      ParsedSection psB = readParsedSection(slabBlockId(octRefB), false);
      byte[] slotA = psA.extractSlotPayloadStrict(bundleSlotIndex(octRefA));
      byte[] slotB = psB.extractSlotPayloadStrict(bundleSlotIndex(octRefB));
      return Arrays.equals(slotA, slotB);
    }
    return Arrays.equals(decodeOctantMorton(octRefA), decodeOctantMorton(octRefB));
  }

  /**
   * Decodes a single voxel at chunk-local {@code (lx, y, lz)} reading at most {@code 2} slabs
   * ({@code 0} octant reads if uniform, {@code PITR-03}).
   */
  public int decodeVoxel(long chunkRootId, int lx, int y, int lz, int minSectionY)
      throws IOException {
    int secIdx = Math.floorDiv(y, 16) - minSectionY;
    int ly = Math.floorMod(y, 16);
    int octIdx = octantIndex(lx & 15, ly, lz & 15);
    long octRef = resolveOctantRef(chunkRootId, secIdx, octIdx);
    if (isInlineUniform(octRef)) {
      return uniformStateId(octRef);
    }
    int[] morton = decodeOctantMorton(octRef);
    return morton[LcpArchiveFormat.morton3D(lx & 3, ly & 3, lz & 3)];
  }

  /** Creates an ephemeral, operation-scoped lookup context for batched Merkle boundary queries. */
  public BoundaryLookupContext newBoundaryLookupContext() {
    return new BoundaryLookupContext(this);
  }

  /**
   * Operation-scoped structural memo for batched Merkle boundary lookups ({@code decodeVoxel} and
   * {@code octantsEqualAt}) across a single encode, decode, or query invocation. Strictly local to
   * one operation (garbage-collected on return; never retained across compactions or heals).
   */
  public static final class BoundaryLookupContext {
    private final LcpMerkleOctantPool owner;
    private final Map<Long, long[]> chunkRootSections = new HashMap<>();
    private final Map<Long, ParsedSection> parsedSections = new HashMap<>();
    private final Map<Long, int[]> decodedOctants = new HashMap<>();

    private BoundaryLookupContext(LcpMerkleOctantPool owner) {
      this.owner = owner;
    }

    private long[] getChunkRootSections(long chunkRootId) throws IOException {
      long[] cached = chunkRootSections.get(chunkRootId);
      if (cached != null) {
        return cached;
      }
      long[] decoded = owner.decodeChunkRoot(chunkRootId);
      chunkRootSections.put(chunkRootId, decoded);
      return decoded;
    }

    private ParsedSection getParsedSection(long sectionRef) throws IOException {
      ParsedSection cached = parsedSections.get(sectionRef);
      if (cached != null) {
        return cached;
      }
      ParsedSection shared = owner.getCachedBoundaryParsedSection(sectionRef);
      if (shared != null) {
        parsedSections.put(sectionRef, shared);
        return shared;
      }
      ParsedSection parsed = owner.readParsedSection(sectionRef, false);
      parsedSections.put(sectionRef, parsed);
      owner.putCachedBoundaryParsedSection(sectionRef, parsed);
      return parsed;
    }

    private int[] getOrDecodeFullSectionForBoundary(long secId, ParsedSection ps)
        throws IOException {
      int[] cached = owner.getCachedBoundarySectionVoxels(secId);
      if (cached != null) {
        return cached;
      }
      int[] decoded;
      if (ps.mode() == SEC_MODE_FLAT_RLE || ps.mode() == SEC_MODE_DOM_BITPLANE) {
        decoded = decodeFlatAnchorSection(ps);
      } else {
        decoded = owner.decodeSection(secId);
      }
      owner.putCachedBoundarySectionVoxels(secId, decoded);
      return decoded;
    }

    private long resolveOctantRefForSection(long secRef, int octIdx) throws IOException {
      if (isInlineUniform(secRef)) {
        return secRef;
      }
      ParsedSection parsed = getParsedSection(secRef);
      if (parsed.mode() == SEC_MODE_STAR_DELTA) {
        long deltaRef = parsed.octantRefs()[octIdx];
        if (deltaRef != 0L) {
          return deltaRef;
        }
        ParsedSection anchor = getParsedSection(parsed.starAnchorBlockId());
        if (anchor.starAnchorBlockId() != 0L) {
          throw new LcpCorruptionException(
              "Star topology violation: chained SectionMerkleNode delta at blockId=" + secRef);
        }
        return anchor.octantRefs()[octIdx];
      }
      if (parsed.mode() == SEC_MODE_VOXEL_DELTA_4D) {
        ParsedSection cur = parsed;
        Set<Long> visited = new HashSet<>(8);
        for (int hop = 0; hop <= MAX_VOXEL_CHAIN_GUARD; hop++) {
          if (!visited.add(cur.sectionBlockId())) {
            throw new LcpCorruptionException(
                "Cycle detected in VOXEL_DELTA_4D chain at blockId=" + cur.sectionBlockId());
          }
          long deltaRef = cur.octantRefs()[octIdx];
          if (deltaRef != 0L) {
            return deltaRef;
          }
          if (cur.mode() != SEC_MODE_VOXEL_DELTA_4D || cur.starAnchorBlockId() <= 0L) {
            return cur.octantRefs()[octIdx];
          }
          cur = getParsedSection(cur.starAnchorBlockId());
        }
        throw new LcpCorruptionException("VOXEL_DELTA_4D chain exceeded max depth at " + secRef);
      }
      return parsed.octantRefs()[octIdx];
    }

    private int[] getDecodedOctantMorton(long octRef) throws IOException {
      int[] cached = decodedOctants.get(octRef);
      if (cached != null) {
        return cached;
      }
      int[] morton;
      if (isBundledOctantRef(octRef)) {
        ParsedSection ps = getParsedSection(slabBlockId(octRef));
        morton =
            owner.decodeOctantPayloadBytes(ps.extractSlotPayloadStrict(bundleSlotIndex(octRef)));
      } else if (isFlatOctantRef(octRef)) {
        long secId = slabBlockId(octRef);
        ParsedSection ps = getParsedSection(secId);
        if (ps.mode() == SEC_MODE_VOXEL_DELTA_4D
            || ps.mode() == SEC_MODE_FLAT_RLE
            || ps.mode() == SEC_MODE_DOM_BITPLANE) {
          morton =
              extractOctantMortonFromSection(
                  getOrDecodeFullSectionForBoundary(secId, ps), bundleSlotIndex(octRef));
        } else {
          morton = ps.decodeFlatOctantStrict(bundleSlotIndex(octRef));
        }
      } else {
        morton = owner.decodeOctantMorton(octRef);
      }
      decodedOctants.put(octRef, morton);
      return morton;
    }

    /**
     * Decodes a single voxel at chunk-local {@code (lx, y, lz)}, reusing any
     * {@code ChunkMerkleRoot}, {@code ParsedSection}, and {@code 4x4x4} octant already decoded
     * within this operation.
     */
    public int decodeVoxel(long chunkRootId, int lx, int y, int lz, int minSectionY)
        throws IOException {
      long[] secRefs = getChunkRootSections(chunkRootId);
      int secIdx = Math.floorDiv(y, 16) - minSectionY;
      if (secIdx < 0 || secIdx >= secRefs.length) {
        throw new IllegalArgumentException("secIdx out of range: " + secIdx);
      }
      long secRef = secRefs[secIdx];
      if (isInlineUniform(secRef)) {
        return uniformStateId(secRef);
      }
      int ly = Math.floorMod(y, 16);
      int[] flatVoxels = owner.getCachedBoundarySectionVoxels(secRef);
      if (flatVoxels != null) {
        return flatVoxels[(ly << 8) | ((lz & 15) << 4) | (lx & 15)];
      }
      ParsedSection ps = getParsedSection(secRef);
      int mode = ps.mode();
      if (mode == SEC_MODE_FLAT_RLE
          || mode == SEC_MODE_DOM_BITPLANE
          || mode == SEC_MODE_VOXEL_DELTA_4D) {
        flatVoxels = getOrDecodeFullSectionForBoundary(secRef, ps);
        return flatVoxels[(ly << 8) | ((lz & 15) << 4) | (lx & 15)];
      }
      int octIdx = octantIndex(lx & 15, ly, lz & 15);
      long octRef = resolveOctantRefForSection(secRef, octIdx);
      if (isInlineUniform(octRef)) {
        return uniformStateId(octRef);
      }
      int[] morton = getDecodedOctantMorton(octRef);
      return morton[LcpArchiveFormat.morton3D(lx & 3, ly & 3, lz & 3)];
    }

    /**
     * Returns {@code true} iff the {@code 4x4x4} octant at {@code (secIdx, octIdx)} is identical
     * between {@code startRootId} and {@code endRootId}, short-circuiting on equal chunk roots or
     * section refs with zero section/octant reads.
     */
    public boolean octantsEqualAt(long startRootId, long endRootId, int secIdx, int octIdx)
        throws IOException {
      if (startRootId == endRootId) {
        return true;
      }
      long[] startSecRefs = getChunkRootSections(startRootId);
      long[] endSecRefs = getChunkRootSections(endRootId);
      if (secIdx < 0 || secIdx >= startSecRefs.length || secIdx >= endSecRefs.length) {
        throw new IllegalArgumentException("secIdx out of range: " + secIdx);
      }
      long startSecRef = startSecRefs[secIdx];
      long endSecRef = endSecRefs[secIdx];
      if (startSecRef == endSecRef) {
        return true;
      }
      if (isInlineUniform(startSecRef) && isInlineUniform(endSecRef)) {
        return false;
      }
      long octA = resolveOctantRefForSection(startSecRef, octIdx);
      long octB = resolveOctantRefForSection(endSecRef, octIdx);
      if (octA == octB) {
        return true;
      }
      if (isInlineUniform(octA) || isInlineUniform(octB)) {
        if (isInlineUniform(octA) && isFlatOctantRef(octB)) {
          return isUniformMorton(getDecodedOctantMorton(octB), uniformStateId(octA));
        }
        if (isInlineUniform(octB) && isFlatOctantRef(octA)) {
          return isUniformMorton(getDecodedOctantMorton(octA), uniformStateId(octB));
        }
        return false;
      }
      if (isBundledOctantRef(octA) && isBundledOctantRef(octB)) {
        ParsedSection psA = getParsedSection(slabBlockId(octA));
        ParsedSection psB = getParsedSection(slabBlockId(octB));
        return Arrays.equals(
            psA.extractSlotPayloadStrict(bundleSlotIndex(octA)),
            psB.extractSlotPayloadStrict(bundleSlotIndex(octB)));
      }
      return Arrays.equals(getDecodedOctantMorton(octA), getDecodedOctantMorton(octB));
    }
  }

  /** Marks all pool block IDs transitively reachable from {@code chunkRootId} for compaction. */
  public void collectReachableBlockIds(long chunkRootId, Set<Long> liveIds) throws IOException {
    collectReachableBlockIds(chunkRootId, liveIds, null, null);
  }

  /**
   * Collects all physical slab block IDs reachable from {@code chunkRootId} (unwrapping packed
   * {@code ChunkRootTable} refs so {@code liveIds} strictly contains physical slab IDs, {@code S-002}).
   */
  public void collectReachableBlockIds(
      long chunkRootId, Set<Long> liveIds, Set<Long> visitedRootRefs) throws IOException {
    collectReachableBlockIds(chunkRootId, liveIds, visitedRootRefs, null);
  }

  /**
   * Collects all physical slab block IDs reachable from {@code chunkRootId} using header-only
   * section parsing (never full-decoding flat voxel payloads) and an optional sweep-wide
   * {@code visitedSections} set so deduplicated sections are scanned once across all epochs.
   */
  public void collectReachableBlockIds(
      long chunkRootId,
      Set<Long> liveIds,
      Set<Long> visitedRootRefs,
      Set<Long> visitedSections)
      throws IOException {
    if (chunkRootId <= 0L) {
      return;
    }
    if (visitedRootRefs != null) {
      if (!visitedRootRefs.add(chunkRootId)) {
        return;
      }
      liveIds.add(chunkRootSlabBlockId(chunkRootId));
    } else if (isPackedChunkRootRef(chunkRootId)) {
      liveIds.add(chunkRootSlabBlockId(chunkRootId));
    } else if (!liveIds.add(chunkRootId)) {
      return;
    }
    long[] secRefs = decodeChunkRoot(chunkRootId);
    Set<Long> sectionSeen = visitedSections != null ? visitedSections : new HashSet<>();
    for (long secRef : secRefs) {
      if (secRef <= 0L || !sectionSeen.add(secRef)) {
        continue;
      }
      liveIds.add(secRef);
      ParsedSection ps = readParsedSection(secRef, false);
      int mode = ps.mode();
      if (mode == SEC_MODE_FLAT_RLE || mode == SEC_MODE_DOM_BITPLANE) {
        // Self-contained flat anchor: zero external octant slabs and starAnchorBlockId == 0.
        continue;
      }
      if (mode == SEC_MODE_VOXEL_DELTA_4D) {
        List<ParsedSection> chain = collectVoxelDeltaChain(ps, false);
        for (ParsedSection step : chain) {
          long stepId = step.sectionBlockId();
          liveIds.add(stepId);
          sectionSeen.add(stepId);
          if (step.starAnchorBlockId() > 0L) {
            liveIds.add(step.starAnchorBlockId());
          }
          addOctantBackingBlockIds(step.octantRefs(), liveIds);
        }
        continue;
      }
      if (mode == SEC_MODE_STAR_DELTA) {
        long anchorId = ps.starAnchorBlockId();
        if (anchorId > 0L) {
          liveIds.add(anchorId);
          if (sectionSeen.add(anchorId)) {
            ParsedSection anchor = readParsedSection(anchorId, false);
            addOctantBackingBlockIds(anchor.octantRefs(), liveIds);
          }
        }
        addOctantBackingBlockIds(ps.octantRefs(), liveIds);
        continue;
      }
      if (ps.starAnchorBlockId() > 0L) {
        liveIds.add(ps.starAnchorBlockId());
      }
      addOctantBackingBlockIds(ps.octantRefs(), liveIds);
    }
  }

  private static void addOctantBackingBlockIds(long[] octantRefs, Set<Long> liveIds) {
    if (octantRefs == null) {
      return;
    }
    for (long octRef : octantRefs) {
      long backingId = slabBlockId(octRef);
      if (backingId > 0L) {
        liveIds.add(backingId);
      }
    }
  }

  private void cacheSectionVoxels(long blockId, int[] sectionVoxels) {
    synchronized (boundaryCacheLock) {
      if (recentSectionVoxels.size() >= SECTION_CACHE_LIMIT) {
        recentSectionVoxels.clear();
      }
      recentSectionVoxels.put(blockId, Arrays.copyOf(sectionVoxels, SECTION_VOXELS));
    }
  }

  private int[] getOrDecodeSectionVoxels(long sectionId) throws IOException {
    int[] cached;
    synchronized (boundaryCacheLock) {
      cached = recentSectionVoxels.get(sectionId);
    }
    if (cached != null && pool.locationOf(sectionId) != null) {
      return cached;
    }
    int[] decoded = decodeSection(sectionId);
    cacheSectionVoxels(sectionId, decoded);
    return decoded;
  }

  private long resolveRootSectionAnchorId(long sectionId, ParsedSection parsed) throws IOException {
    if (parsed.starAnchorBlockId() <= 0L) {
      return sectionId;
    }
    if (parsed.mode() == SEC_MODE_STAR_DELTA) {
      return parsed.starAnchorBlockId();
    }
    List<ParsedSection> chain = collectVoxelDeltaChain(parsed, false);
    return chain.get(chain.size() - 1).sectionBlockId();
  }

  private List<ParsedSection> collectVoxelDeltaChain(
      ParsedSection leaf, boolean allowTier4Recovery) throws IOException {
    List<ParsedSection> chain = new ArrayList<>(6);
    Set<Long> visited = new HashSet<>(8);
    ParsedSection cur = leaf;
    while (true) {
      if (!visited.add(cur.sectionBlockId())) {
        throw new LcpCorruptionException(
            "Cycle detected in VOXEL_DELTA_4D chain at blockId=" + cur.sectionBlockId());
      }
      chain.add(cur);
      if (cur.mode() != SEC_MODE_VOXEL_DELTA_4D || cur.starAnchorBlockId() <= 0L) {
        break;
      }
      if (chain.size() > MAX_VOXEL_CHAIN_GUARD) {
        throw new LcpCorruptionException(
            "VOXEL_DELTA_4D chain exceeded max depth at blockId=" + leaf.sectionBlockId());
      }
      cur = readParsedSection(cur.starAnchorBlockId(), allowTier4Recovery);
    }
    return chain;
  }

  private int[] decodeSectionFromParsedRoot(ParsedSection root) throws IOException {
    if (root.mode() == SEC_MODE_FLAT_RLE || root.mode() == SEC_MODE_DOM_BITPLANE) {
      return decodeFlatAnchorSection(root);
    }
    if (root.mode() == SEC_MODE_FLAT_PALETTE || root.mode() == SEC_MODE_RAW_PACKED) {
      int[] voxels = new int[SECTION_VOXELS];
      for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
        scatterOctantIntoSection(voxels, oct, root.decodeFlatOctantStrict(oct));
      }
      return voxels;
    }
    return decodeSection(root.sectionBlockId());
  }

  private int[] decodeVoxelDelta4dFromPrefetched(
      ParsedSection leaf,
      Map<Long, ParsedSection> parsedSections,
      Map<Long, LcpSlabPool.DecodedSlab> standaloneOctants)
      throws IOException {
    List<ParsedSection> chain = new ArrayList<>(6);
    Set<Long> visited = new HashSet<>(8);
    ParsedSection cur = leaf;
    while (true) {
      if (!visited.add(cur.sectionBlockId())) {
        throw new LcpCorruptionException(
            "Cycle detected in VOXEL_DELTA_4D chain at blockId=" + cur.sectionBlockId());
      }
      chain.add(cur);
      if (cur.mode() != SEC_MODE_VOXEL_DELTA_4D || cur.starAnchorBlockId() <= 0L) {
        break;
      }
      if (chain.size() > MAX_VOXEL_CHAIN_GUARD) {
        throw new LcpCorruptionException(
            "VOXEL_DELTA_4D chain exceeded max depth at blockId=" + leaf.sectionBlockId());
      }
      ParsedSection parent = parsedSections.get(cur.starAnchorBlockId());
      if (parent == null) {
        parent = readParsedSection(cur.starAnchorBlockId(), false);
        parsedSections.put(cur.starAnchorBlockId(), parent);
      }
      cur = parent;
    }
    ParsedSection root = chain.get(chain.size() - 1);
    int[] voxels;
    if (root.mode() == SEC_MODE_FLAT_RLE || root.mode() == SEC_MODE_DOM_BITPLANE) {
      voxels = decodeFlatAnchorSection(root);
    } else if (root.mode() == SEC_MODE_FLAT_PALETTE || root.mode() == SEC_MODE_RAW_PACKED) {
      voxels = new int[SECTION_VOXELS];
      for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
        scatterOctantIntoSection(voxels, oct, root.decodeFlatOctantStrict(oct));
      }
    } else if (root.mode() == SEC_MODE_FULL_RLE) {
      voxels = new int[SECTION_VOXELS];
      for (int oct = 0; oct < SECTION_OCTANTS; oct++) {
        scatterOctantIntoSection(
            voxels,
            oct,
            decodeOctantFromPrefetched(root.octantRefs()[oct], parsedSections, standaloneOctants));
      }
    } else {
      voxels = decodeSection(root.sectionBlockId());
    }
    for (int idx = chain.size() - 2; idx >= 0; idx--) {
      ParsedSection step = chain.get(idx);
      voxels =
          LcpDictNbtCodec.applyVoxelDelta4D(
              voxels,
              step.rawSlabPayload(),
              step.dataBaseOffset(),
              step.rawSlabPayload().length - step.dataBaseOffset());
    }
    return voxels;
  }

  private static long computeDirtyOctantMask(int[] baseVoxels, int[] targetVoxels) {
    long mask = 0L;
    for (int yzx = 0; yzx < SECTION_VOXELS; yzx++) {
      if (baseVoxels[yzx] != targetVoxels[yzx]) {
        int y = (yzx >>> 8) & 15;
        int z = (yzx >>> 4) & 15;
        int x = yzx & 15;
        mask |= (1L << octantIndex(x, y, z));
      }
    }
    return mask;
  }

  private static int[] extractOctantMortonFromSection(int[] voxels, int octIdx) {
    int[] out = new int[OCTANT_VOXELS];
    int baseY = ((octIdx >>> 4) & 3) << 2;
    int baseZ = ((octIdx >>> 2) & 3) << 2;
    int baseX = (octIdx & 3) << 2;
    for (int m = 0; m < OCTANT_VOXELS; m++) {
      int lx = baseX | LcpArchiveFormat.mortonX(m);
      int ly = baseY | LcpArchiveFormat.mortonY(m);
      int lz = baseZ | LcpArchiveFormat.mortonZ(m);
      out[m] = voxels[(ly << 8) | (lz << 4) | lx];
    }
    return out;
  }

  private static byte[] encodeVoxelDelta4dSectionPayload(
      long parentId, long dirtyMask, byte[] voxelDeltaBytes, long merkleHash) {
    ByteArrayOutputStream ctrl = new ByteArrayOutputStream(32);
    ctrl.write(SEC_MODE_VOXEL_DELTA_4D);
    LcpArchiveFormat.writeLeLong(ctrl, merkleHash);
    LcpArchiveFormat.writeVarLong(ctrl, parentId);
    LcpArchiveFormat.writeLeLong(ctrl, dirtyMask);
    ByteArrayOutputStream out = new ByteArrayOutputStream(ctrl.size() + 32 + voxelDeltaBytes.length);
    writeSecDedBlob(out, ctrl.toByteArray());
    out.write(voxelDeltaBytes, 0, voxelDeltaBytes.length);
    return out.toByteArray();
  }

  private static final int FLAT_HASH_SIZE = 1024;
  private static final int FLAT_HASH_MASK = FLAT_HASH_SIZE - 1;

  private static final class FlatEncodeScratch {
    final int[] tableKeys = new int[FLAT_HASH_SIZE];
    final int[] tableSlot = new int[FLAT_HASH_SIZE];
    final int[] usedBuckets = new int[MAX_FLAT_PALETTE_SIZE];
    final int[] palette = new int[MAX_FLAT_PALETTE_SIZE];
    final int[] counts = new int[MAX_FLAT_PALETTE_SIZE];
    final int[] remIndex = new int[MAX_FLAT_PALETTE_SIZE];

    FlatEncodeScratch() {
      Arrays.fill(this.tableSlot, -1);
    }

    int lookupSlot(int state) {
      int pos = (state * 0x9E3779B9) & FLAT_HASH_MASK;
      while (true) {
        int slot = this.tableSlot[pos];
        if (slot < 0) {
          return -1;
        }
        if (this.tableKeys[pos] == state) {
          return slot;
        }
        pos = (pos + 1) & FLAT_HASH_MASK;
      }
    }

    void reset(int paletteSize) {
      for (int i = 0; i < paletteSize; i++) {
        this.tableSlot[this.usedBuckets[i]] = -1;
      }
    }
  }

  private static final ThreadLocal<FlatEncodeScratch> FLAT_ENCODE_SCRATCH =
      ThreadLocal.withInitial(FlatEncodeScratch::new);

  static byte[] tryEncodeFlatRleSection(int[] sectionVoxels, long merkleHash) {
    FlatEncodeScratch scratch = FLAT_ENCODE_SCRATCH.get();
    int[] tableKeys = scratch.tableKeys;
    int[] tableSlot = scratch.tableSlot;
    int[] usedBuckets = scratch.usedBuckets;
    int[] palette = scratch.palette;
    int paletteSize = 0;
    try {
      for (int i = 0; i < SECTION_VOXELS; i++) {
        int st = sectionVoxels[i];
        int pos = (st * 0x9E3779B9) & FLAT_HASH_MASK;
        while (true) {
          int slot = tableSlot[pos];
          if (slot < 0) {
            if (paletteSize >= MAX_FLAT_PALETTE_SIZE) {
              return null;
            }
            tableKeys[pos] = st;
            tableSlot[pos] = paletteSize;
            usedBuckets[paletteSize] = pos;
            palette[paletteSize++] = st;
            break;
          }
          if (tableKeys[pos] == st) {
            break;
          }
          pos = (pos + 1) & FLAT_HASH_MASK;
        }
      }
      if (paletteSize < 2) {
        return null;
      }
      ByteArrayOutputStream ctrl = new ByteArrayOutputStream(16 + paletteSize * 2);
      ctrl.write(SEC_MODE_FLAT_RLE);
      LcpArchiveFormat.writeLeLong(ctrl, merkleHash);
      LcpArchiveFormat.writeVarInt(ctrl, paletteSize);
      for (int p = 0; p < paletteSize; p++) {
        LcpArchiveFormat.writeVarInt(ctrl, palette[p]);
      }
      ByteArrayOutputStream body = new ByteArrayOutputStream(512);
      int i = 0;
      while (i < SECTION_VOXELS) {
        int st = sectionVoxels[i];
        int j = i + 1;
        while (j < SECTION_VOXELS && sectionVoxels[j] == st) {
          j++;
        }
        int runLen = j - i;
        int idx = scratch.lookupSlot(st);
        if (runLen == 1) {
          LcpArchiveFormat.writeVarInt(body, idx << 1);
        } else {
          LcpArchiveFormat.writeVarInt(body, (idx << 1) | 1);
          LcpArchiveFormat.writeVarInt(body, runLen - 2);
        }
        i = j;
      }
      ByteArrayOutputStream out = new ByteArrayOutputStream(ctrl.size() + 32 + body.size());
      writeSecDedBlob(out, ctrl.toByteArray());
      byte[] bodyBytes = body.toByteArray();
      out.write(bodyBytes, 0, bodyBytes.length);
      return out.toByteArray();
    } finally {
      scratch.reset(paletteSize);
    }
  }

  private static int[] decodeFlatRleSection(byte[] raw, int dataBaseOffset, int[] palette)
      throws LcpCorruptionException {
    if (palette == null || palette.length < 2) {
      throw new LcpCorruptionException("Missing FLAT_RLE palette");
    }
    ByteBuffer buf = ByteBuffer.wrap(raw, dataBaseOffset, raw.length - dataBaseOffset);
    int[] out = new int[SECTION_VOXELS];
    int cursor = 0;
    while (cursor < SECTION_VOXELS) {
      if (!buf.hasRemaining()) {
        throw new LcpCorruptionException("Truncated FLAT_RLE stream at cursor=" + cursor);
      }
      int token = LcpArchiveFormat.readVarInt(buf);
      int idx = token >>> 1;
      int runLen = (token & 1) == 0 ? 1 : (LcpArchiveFormat.readVarInt(buf) + 2);
      if (idx < 0 || idx >= palette.length || runLen < 1 || cursor + runLen > SECTION_VOXELS) {
        throw new LcpCorruptionException(
            "Corrupt FLAT_RLE entry idx=" + idx + " runLen=" + runLen + " cursor=" + cursor);
      }
      int st = palette[idx];
      Arrays.fill(out, cursor, cursor + runLen, st);
      cursor += runLen;
    }
    return out;
  }

  private static int[] decodeFlatAnchorSection(ParsedSection ps) throws LcpCorruptionException {
    if (ps.mode() == SEC_MODE_DOM_BITPLANE) {
      return decodeDomBitplaneSection(ps.rawSlabPayload(), ps.dataBaseOffset(), ps.flatPalette());
    }
    return decodeFlatRleSection(ps.rawSlabPayload(), ps.dataBaseOffset(), ps.flatPalette());
  }

  static byte[] tryEncodeDomBitplaneSection(int[] sectionVoxels, long merkleHash) {
    FlatEncodeScratch scratch = FLAT_ENCODE_SCRATCH.get();
    int[] tableKeys = scratch.tableKeys;
    int[] tableSlot = scratch.tableSlot;
    int[] usedBuckets = scratch.usedBuckets;
    int[] seenStates = scratch.palette;
    int[] counts = scratch.counts;
    int[] remIndex = scratch.remIndex;
    int paletteSize = 0;
    try {
      for (int i = 0; i < SECTION_VOXELS; i++) {
        int st = sectionVoxels[i];
        int pos = (st * 0x9E3779B9) & FLAT_HASH_MASK;
        while (true) {
          int slot = tableSlot[pos];
          if (slot < 0) {
            if (paletteSize >= MAX_FLAT_PALETTE_SIZE) {
              return null;
            }
            tableKeys[pos] = st;
            tableSlot[pos] = paletteSize;
            usedBuckets[paletteSize] = pos;
            seenStates[paletteSize] = st;
            counts[paletteSize] = 1;
            paletteSize++;
            break;
          }
          if (tableKeys[pos] == st) {
            counts[slot]++;
            break;
          }
          pos = (pos + 1) & FLAT_HASH_MASK;
        }
      }
      if (paletteSize < 2) {
        return null;
      }
      int dominantSlot = 0;
      int dominantCount = counts[0];
      for (int p = 1; p < paletteSize; p++) {
        if (counts[p] > dominantCount) {
          dominantCount = counts[p];
          dominantSlot = p;
        }
      }
      if (dominantCount * 4 < SECTION_VOXELS) {
        return null;
      }
      int dominantState = seenStates[dominantSlot];
      int[] palette = new int[paletteSize];
      palette[0] = dominantState;
      int remPos = 0;
      for (int p = 0; p < paletteSize; p++) {
        if (p != dominantSlot) {
          palette[1 + remPos] = seenStates[p];
          remIndex[p] = remPos;
          remPos++;
        }
      }
      ByteArrayOutputStream ctrl = new ByteArrayOutputStream(16 + paletteSize * 2);
      ctrl.write(SEC_MODE_DOM_BITPLANE);
      LcpArchiveFormat.writeLeLong(ctrl, merkleHash);
      LcpArchiveFormat.writeVarInt(ctrl, paletteSize);
      for (int p = 0; p < paletteSize; p++) {
        LcpArchiveFormat.writeVarInt(ctrl, palette[p]);
      }
      ByteArrayOutputStream body = new ByteArrayOutputStream(384);
      int curBit = sectionVoxels[0] == dominantState ? 1 : 0;
      body.write(curBit);
      int i = 0;
      while (i < SECTION_VOXELS) {
        int j = i + 1;
        while (j < SECTION_VOXELS && ((sectionVoxels[j] == dominantState ? 1 : 0) == curBit)) {
          j++;
        }
        LcpArchiveFormat.writeVarInt(body, j - i);
        curBit ^= 1;
        i = j;
      }
      int nonDomCount = SECTION_VOXELS - dominantCount;
      if (remPos > 1 && nonDomCount > 0) {
        int bits = Math.max(1, 32 - Integer.numberOfLeadingZeros(remPos - 1));
        byte[] packed = new byte[(nonDomCount * bits + 7) >>> 3];
        int bitPos = 0;
        for (int k = 0; k < SECTION_VOXELS; k++) {
          int st = sectionVoxels[k];
          if (st == dominantState) {
            continue;
          }
          int idx = remIndex[scratch.lookupSlot(st)];
          for (int b = 0; b < bits; b++) {
            if (((idx >>> b) & 1) != 0) {
              packed[bitPos >>> 3] |= (byte) (1 << (bitPos & 7));
            }
            bitPos++;
          }
        }
        body.write(packed, 0, packed.length);
      }
      ByteArrayOutputStream out = new ByteArrayOutputStream(ctrl.size() + 32 + body.size());
      writeSecDedBlob(out, ctrl.toByteArray());
      byte[] bodyBytes = body.toByteArray();
      out.write(bodyBytes, 0, bodyBytes.length);
      return out.toByteArray();
    } finally {
      scratch.reset(paletteSize);
    }
  }

  private static int[] decodeDomBitplaneSection(byte[] raw, int dataBaseOffset, int[] palette)
      throws LcpCorruptionException {
    if (palette == null || palette.length < 2) {
      throw new LcpCorruptionException("Missing DOM_BITPLANE palette");
    }
    if (dataBaseOffset < 0 || dataBaseOffset >= raw.length) {
      throw new LcpCorruptionException("Truncated DOM_BITPLANE body");
    }
    ByteBuffer buf =
        ByteBuffer.wrap(raw, dataBaseOffset, raw.length - dataBaseOffset)
            .order(java.nio.ByteOrder.LITTLE_ENDIAN);
    int firstBit = buf.get() & 0xFF;
    if (firstBit != 0 && firstBit != 1) {
      throw new LcpCorruptionException("Invalid DOM_BITPLANE start bit: " + firstBit);
    }
    int dominantState = palette[0];
    int remCount = palette.length - 1;
    int[] out = new int[SECTION_VOXELS];
    int curBit = firstBit;
    int cursor = 0;
    int nonDomCount = 0;
    while (cursor < SECTION_VOXELS) {
      int runLen = LcpArchiveFormat.readVarInt(buf);
      if (runLen < 1 || cursor + runLen > SECTION_VOXELS) {
        throw new LcpCorruptionException("Invalid DOM_BITPLANE mask runLen: " + runLen);
      }
      if (curBit == 1) {
        Arrays.fill(out, cursor, cursor + runLen, dominantState);
      } else {
        Arrays.fill(out, cursor, cursor + runLen, -1);
        nonDomCount += runLen;
      }
      curBit ^= 1;
      cursor += runLen;
    }
    if (remCount == 1) {
      if (buf.hasRemaining()) {
        throw new LcpCorruptionException("Trailing bytes in 2-state DOM_BITPLANE section");
      }
      int altState = palette[1];
      for (int k = 0; k < SECTION_VOXELS; k++) {
        if (out[k] == -1) {
          out[k] = altState;
        }
      }
      return out;
    }
    int bits = Math.max(1, 32 - Integer.numberOfLeadingZeros(remCount - 1));
    int expectedPackedBytes = (nonDomCount * bits + 7) >>> 3;
    if (buf.remaining() != expectedPackedBytes) {
      throw new LcpCorruptionException(
          "DOM_BITPLANE non-dominant stream length mismatch: expected="
              + expectedPackedBytes
              + " actual="
              + buf.remaining());
    }
    byte[] packed = new byte[expectedPackedBytes];
    buf.get(packed);
    int bitPos = 0;
    for (int k = 0; k < SECTION_VOXELS; k++) {
      if (out[k] != -1) {
        continue;
      }
      int idx = 0;
      for (int b = 0; b < bits; b++) {
        if (((packed[bitPos >>> 3] >>> (bitPos & 7)) & 1) != 0) {
          idx |= (1 << b);
        }
        bitPos++;
      }
      if (idx >= remCount) {
        throw new LcpCorruptionException("Out-of-bounds DOM_BITPLANE palette index: " + idx);
      }
      out[k] = palette[1 + idx];
    }
    return out;
  }

  public long voxelDelta4dSectionsEmitted() {
    return voxelDelta4dSectionsEmitted;
  }

  public long flatRleSectionsEmitted() {
    return flatRleSectionsEmitted;
  }

  public long domBitplaneSectionsEmitted() {
    return domBitplaneSectionsEmitted;
  }

  public long inlineUniformOctants() {
    return inlineUniformOctants;
  }

  public long pooledNonUniformOctants() {
    return pooledNonUniformOctants;
  }

  public long starDeltaSectionsEmitted() {
    return starDeltaSectionsEmitted;
  }

  public long fullAnchorSectionsEmitted() {
    return fullAnchorSectionsEmitted;
  }

  public long flatPaletteSectionsEmitted() {
    return flatPaletteSectionsEmitted;
  }

  public long rawPackedSectionsEmitted() {
    return rawPackedSectionsEmitted;
  }

  public LcpSlabPool pool() {
    return pool;
  }

  private static boolean isUniformMorton(int[] morton64, int expectedState) {
    for (int i = 0; i < OCTANT_VOXELS; i++) {
      if (morton64[i] != expectedState) {
        return false;
      }
    }
    return true;
  }

  private static int readLeInt(byte[] b, int off) {
    return (b[off] & 0xFF)
        | ((b[off + 1] & 0xFF) << 8)
        | ((b[off + 2] & 0xFF) << 16)
        | ((b[off + 3] & 0xFF) << 24);
  }

  private static final class ByteArrayKey {
    private final byte[] bytes;
    private final int hash;

    ByteArrayKey(byte[] bytes) {
      this.bytes = bytes;
      this.hash = Arrays.hashCode(bytes);
    }

    @Override
    public int hashCode() {
      return hash;
    }

    @Override
    public boolean equals(Object obj) {
      return obj instanceof ByteArrayKey other && Arrays.equals(this.bytes, other.bytes);
    }
  }
}
