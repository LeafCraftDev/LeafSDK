package io.github.dailystruggle.anvil.kinematics;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Non-allocating off-heap recent voxel-delta ring ({@code 24 B} packed primitive entries,
 * {@code [512, 16384]} slots, default {@code 2048} = {@code 48 KiB}) with per-tick tail offsets
 * and a 64-bit {@code (chunkX, chunkZ)} spatial Bloom bitmask per recent-tick bucket for
 * {@code O(1)} short-circuited AABB movement queries ({@code goldleaf-ADR-056} {@code KTELEM-04},
 * {@code Rule D-011}).
 *
 * <p>Packed {@code 24 B} ({@code 3 x long}, little-endian) layout per entry:</p>
 * <ul>
 *   <li>{@code e0}: {@code x: i26} (bits {@code 0..25}, covers {@code +/- 33.5M}) |
 *       {@code z: i26} (bits {@code 26..51}) | {@code y: i12} (bits {@code 52..63}, covers
 *       {@code [-2048, +2047]})</li>
 *   <li>{@code e1}: {@code oldStateId: i32} (bits {@code 0..31}) | {@code newStateId: i32}
 *       (bits {@code 32..63})</li>
 *   <li>{@code e2}: {@code serverTick: u40} (bits {@code 0..39}) | {@code flags: u8}
 *       (bits {@code 40..47}) | {@code reserved: u16} (bits {@code 48..63})</li>
 * </ul>
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-002
 * @trace S-004
 * @trace S-005
 */
public final class VoxelDeltaRing implements AutoCloseable {

  /** Zero-allocation callback invoked for each matching voxel mutation inside the query AABB. */
  @FunctionalInterface
  public interface VoxelDeltaVisitor {
    void accept(
        long tick,
        long mutationSeq,
        int x,
        int y,
        int z,
        int oldStateId,
        int newStateId,
        int flags);
  }

  /** Exact byte stride of one packed voxel-delta record ({@code 24 B}). */
  public static final int ENTRY_BYTES = 24;

  public static final int MIN_SLOTS = 512;
  public static final int MAX_SLOTS = 16384;
  public static final int DEFAULT_SLOTS = 2048;

  private static final int TICK_BUCKETS = 256;
  private static final int TICK_BUCKET_MASK = TICK_BUCKETS - 1;

  private static final VarHandle SEQLOCK_VH = MethodHandles.arrayElementVarHandle(long[].class);
  private static final VarHandle WRITE_SEQ_VH;
  private static final VarHandle BUCKET_COUNT_VH;

  static {
    try {
      MethodHandles.Lookup lookup = MethodHandles.lookup();
      WRITE_SEQ_VH = lookup.findVarHandle(VoxelDeltaRing.class, "writeSeq", long.class);
      BUCKET_COUNT_VH = lookup.findVarHandle(VoxelDeltaRing.class, "bucketWriteCount", long.class);
    } catch (ReflectiveOperationException e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  private final int capacity;
  private final int mask;
  private final KinematicSlabPool.SlabLease lease;
  private final ByteBuffer buffer;
  private final long[] slotSeqlocks;

  // Fixed-capacity primitive ring of recent tick buckets (zero allocation, Rule D-011).
  private final long[] bucketTicks = new long[TICK_BUCKETS];
  private final long[] bucketStartSeqs = new long[TICK_BUCKETS];
  private final long[] bucketEndSeqs = new long[TICK_BUCKETS];
  private final long[] bucketChunkMasks = new long[TICK_BUCKETS];

  private final AtomicBoolean closed = new AtomicBoolean();
  private long writeSeq;
  private long bucketWriteCount;
  private long lastBucketTick = Long.MIN_VALUE;

  public VoxelDeltaRing(KinematicSlabPool pool, int slots) {
    Objects.requireNonNull(pool, "pool");
    if (slots < MIN_SLOTS || slots > MAX_SLOTS || Integer.bitCount(slots) != 1) {
      throw new IllegalArgumentException(
          "voxel-delta-ring-slots must be a power of two in ["
              + MIN_SLOTS
              + ", "
              + MAX_SLOTS
              + "], got "
              + slots);
    }
    KinematicSlabPool.SlabLease acquired = pool.acquire(slots * ENTRY_BYTES);
    if (acquired == null) {
      throw new IllegalStateException(
          "KinematicSlabPool exhausted while allocating VoxelDeltaRing (" + slots + " slots)");
    }
    this.capacity = slots;
    this.mask = slots - 1;
    this.lease = acquired;
    this.buffer = acquired.buffer();
    this.slotSeqlocks = new long[slots];
  }

  public int capacity() {
    return capacity;
  }

  public long writeSequence() {
    return (long) WRITE_SEQ_VH.getAcquire(this);
  }

  /** Computes the 64-bit spatial Bloom bit for chunk coordinates {@code (chunkX, chunkZ)}. */
  public static long chunkBloomBit(int chunkX, int chunkZ) {
    int mix = (chunkX * 0x9E3779B9) ^ (chunkZ * 0x85EBCA6B);
    return 1L << ((mix >>> 26) & 63);
  }

  /** Computes the combined 64-bit spatial Bloom mask covering block AABB {@code [minX..maxX, minZ..maxZ]}. */
  public static long queryChunkMask64(int minX, int minZ, int maxX, int maxZ) {
    if (minX > maxX || minZ > maxZ) {
      return 0L;
    }
    int minCx = minX >> 4;
    int maxCx = maxX >> 4;
    int minCz = minZ >> 4;
    int maxCz = maxZ >> 4;
    long dx = (long) maxCx - minCx + 1L;
    long dz = (long) maxCz - minCz + 1L;
    if (dx * dz >= 64L) {
      return -1L;
    }
    long mask64 = 0L;
    for (int cx = minCx; cx <= maxCx; cx++) {
      for (int cz = minCz; cz <= maxCz; cz++) {
        mask64 |= chunkBloomBit(cx, cz);
      }
    }
    return mask64;
  }

  /**
   * Appends one voxel mutation into the off-heap ring and updates the current tick bucket's
   * 64-bit spatial chunk mask with {@code 0} heap allocations.
   *
   * @return the monotonic {@code mutationSeq} assigned to this entry
   */
  public long append(
      long serverTick, int x, int y, int z, int oldStateId, int newStateId, int flags) {
    if (closed.get()) {
      throw new IllegalStateException("VoxelDeltaRing is closed");
    }
    long seq = this.writeSeq;
    int idx = (int) (seq & mask);
    int offset = idx * ENTRY_BYTES;

    long e0 = (x & 0x3FF_FFFFL) | ((z & 0x3FF_FFFFL) << 26) | ((y & 0xFFFL) << 52);
    long e1 = Integer.toUnsignedLong(oldStateId) | (Integer.toUnsignedLong(newStateId) << 32);
    long tick40 = serverTick & KinematicFrame80B.SERVER_TICK_MASK;
    long e2 = tick40 | ((flags & 0xFFL) << 40);

    SEQLOCK_VH.setRelease(slotSeqlocks, idx, (seq << 1) | 1L);
    VarHandle.storeStoreFence();
    buffer.putLong(offset, e0);
    buffer.putLong(offset + 8, e1);
    buffer.putLong(offset + 16, e2);
    SEQLOCK_VH.setRelease(slotSeqlocks, idx, (seq + 1L) << 1);

    long bit = chunkBloomBit(x >> 4, z >> 4);
    if (this.bucketWriteCount == 0L || tick40 != this.lastBucketTick) {
      int bIdx = (int) (this.bucketWriteCount & TICK_BUCKET_MASK);
      bucketTicks[bIdx] = tick40;
      bucketStartSeqs[bIdx] = seq;
      bucketEndSeqs[bIdx] = seq + 1L;
      bucketChunkMasks[bIdx] = bit;
      this.lastBucketTick = tick40;
      BUCKET_COUNT_VH.setRelease(this, this.bucketWriteCount + 1L);
    } else {
      int bIdx = (int) ((this.bucketWriteCount - 1L) & TICK_BUCKET_MASK);
      bucketChunkMasks[bIdx] |= bit;
      bucketEndSeqs[bIdx] = seq + 1L;
    }

    WRITE_SEQ_VH.setRelease(this, seq + 1L);
    return seq;
  }

  /**
   * Queries recent voxel deltas inside {@code [minX..maxX, minY..maxY, minZ..maxZ]} with
   * {@code mutationSeq > sinceMutationSeq}. Uses per-tick 64-bit spatial chunk masks to
   * short-circuit non-intersecting tick buckets in {@code O(1)} with {@code 0} heap allocations.
   *
   * @return number of matching voxel deltas delivered to {@code visitor}
   */
  public int forEachInAabb(
      int minX,
      int minY,
      int minZ,
      int maxX,
      int maxY,
      int maxZ,
      long sinceMutationSeq,
      VoxelDeltaVisitor visitor) {
    Objects.requireNonNull(visitor, "visitor");
    if (closed.get() || minX > maxX || minY > maxY || minZ > maxZ) {
      return 0;
    }

    long w = writeSequence();
    if (w == 0L || sinceMutationSeq >= w - 1L) {
      return 0;
    }
    long minAvail = Math.max(0L, w - capacity);
    long startFloor = Math.max(minAvail, sinceMutationSeq + 1L);
    long queryMask = queryChunkMask64(minX, minZ, maxX, maxZ);

    long bCount = (long) BUCKET_COUNT_VH.getAcquire(this);
    long oldestBucket = Math.max(0L, bCount - TICK_BUCKETS);

    // If the oldest retained bucket starts after startFloor, scan the unbucketed tail directly.
    long scannedUpTo = startFloor;
    int matched = 0;
    if (bCount > 0L) {
      long oldestBucketStart = bucketStartSeqs[(int) (oldestBucket & TICK_BUCKET_MASK)];
      if (oldestBucketStart > startFloor) {
        matched += scanRange(startFloor, Math.min(oldestBucketStart, w), minX, minY, minZ, maxX, maxY, maxZ, visitor);
        scannedUpTo = Math.min(oldestBucketStart, w);
      }
      for (long b = oldestBucket; b < bCount; b++) {
        int bIdx = (int) (b & TICK_BUCKET_MASK);
        long bEnd = bucketEndSeqs[bIdx];
        if (bEnd <= scannedUpTo) {
          continue;
        }
        long bStart = Math.max(bucketStartSeqs[bIdx], scannedUpTo);
        long bMask = bucketChunkMasks[bIdx];
        if ((bMask & queryMask) == 0L) {
          scannedUpTo = bEnd;
          continue;
        }
        matched += scanRange(bStart, Math.min(bEnd, w), minX, minY, minZ, maxX, maxY, maxZ, visitor);
        scannedUpTo = Math.min(bEnd, w);
      }
    }
    if (scannedUpTo < w) {
      matched += scanRange(scannedUpTo, w, minX, minY, minZ, maxX, maxY, maxZ, visitor);
    }
    return matched;
  }

  /**
   * Diagnostic helper returning the number of retained tick buckets whose 64-bit spatial chunk
   * mask intersects {@code [minX..maxX, minZ..maxZ]}.
   */
  public int countIntersectingTickBuckets(int minX, int minZ, int maxX, int maxZ) {
    if (closed.get() || minX > maxX || minZ > maxZ) {
      return 0;
    }
    long queryMask = queryChunkMask64(minX, minZ, maxX, maxZ);
    long bCount = (long) BUCKET_COUNT_VH.getAcquire(this);
    long oldestBucket = Math.max(0L, bCount - TICK_BUCKETS);
    int hits = 0;
    for (long b = oldestBucket; b < bCount; b++) {
      int bIdx = (int) (b & TICK_BUCKET_MASK);
      if ((bucketChunkMasks[bIdx] & queryMask) != 0L) {
        hits++;
      }
    }
    return hits;
  }

  private int scanRange(
      long fromSeq,
      long toSeqExclusive,
      int minX,
      int minY,
      int minZ,
      int maxX,
      int maxY,
      int maxZ,
      VoxelDeltaVisitor visitor) {
    int matched = 0;
    for (long seq = fromSeq; seq < toSeqExclusive; seq++) {
      int idx = (int) (seq & mask);
      long expectedEven = (seq + 1L) << 1;
      long v1 = (long) SEQLOCK_VH.getAcquire(slotSeqlocks, idx);
      if (v1 != expectedEven) {
        continue;
      }
      int offset = idx * ENTRY_BYTES;
      long e0 = buffer.getLong(offset);
      long e1 = buffer.getLong(offset + 8);
      long e2 = buffer.getLong(offset + 16);
      VarHandle.loadLoadFence();
      long v2 = (long) SEQLOCK_VH.getAcquire(slotSeqlocks, idx);
      if (v2 != expectedEven) {
        continue;
      }

      int x = signExtend26((int) (e0 & 0x3FF_FFFFL));
      int z = signExtend26((int) ((e0 >>> 26) & 0x3FF_FFFFL));
      int y = KinematicFrame80B.signExtend12((int) ((e0 >>> 52) & 0xFFFL));
      if (x < minX || x > maxX || y < minY || y > maxY || z < minZ || z > maxZ) {
        continue;
      }
      int oldStateId = (int) e1;
      int newStateId = (int) (e1 >>> 32);
      long tick = e2 & KinematicFrame80B.SERVER_TICK_MASK;
      int flags = (int) ((e2 >>> 40) & 0xFFL);
      visitor.accept(tick, seq, x, y, z, oldStateId, newStateId, flags);
      matched++;
    }
    return matched;
  }

  private static int signExtend26(int raw26) {
    return (raw26 << 6) >> 6;
  }

  public boolean isClosed() {
    return closed.get();
  }

  @Override
  public void close() {
    if (closed.compareAndSet(false, true)) {
      lease.close();
    }
  }
}
