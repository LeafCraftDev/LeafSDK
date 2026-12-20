package io.github.dailystruggle.anvil.kinematics;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Bounded pool of off-heap little-endian direct {@link ByteBuffer} slabs backing Tier 0
 * kinematic, combat, watermark, impulse/teleport, and voxel-delta ring buffers
 * ({@code goldleaf-ADR-056} {@code KTELEM-02}).
 *
 * <p>All allocations are capped fail-closed at {@link #maxPoolBytes()} against static memory
 * envelopes ({@code goldleaf-ADR-053}). Released leases are zeroed and recycled by exact slab
 * byte length with zero LRU eviction caches ({@code Rule D-011}) and idempotent
 * {@link SlabLease#close()} release accounting ({@code S-002}).</p>
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy anvil-api-ADR-003
 * @governedBy anvil-api-ADR-007
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-002
 * @trace S-004
 */
public final class KinematicSlabPool implements AutoCloseable {

  /** Canonical tick count per aligned kinematic slab block (matches {@code ADR-057} GOP). */
  public static final int SLAB_TICKS = 64;

  /** Minimum configured pool ceiling in MiB ({@code KTELEM-02}). */
  public static final int MIN_POOL_MB = 4;

  /** Maximum configured pool ceiling in MiB ({@code KTELEM-02}). */
  public static final int MAX_POOL_MB = 512;

  /** Default configured pool ceiling in MiB ({@code KTELEM-02}). */
  public static final int DEFAULT_POOL_MB = 32;

  private static final long BYTES_PER_MIB = 1024L * 1024L;
  private static final long MIN_RAW_POOL_BYTES = 1024L;

  private final long maxPoolBytes;
  private final AtomicLong allocatedBytes = new AtomicLong();
  private final AtomicLong leasedBytes = new AtomicLong();
  private final AtomicInteger activeLeaseCount = new AtomicInteger();
  private final AtomicLong capRejectionCount = new AtomicLong();
  private final AtomicBoolean closed = new AtomicBoolean();
  private final ConcurrentHashMap<Integer, ConcurrentLinkedDeque<ByteBuffer>> freeLists =
      new ConcurrentHashMap<>();

  private KinematicSlabPool(long maxPoolBytes) {
    this.maxPoolBytes = maxPoolBytes;
  }

  /**
   * Creates a pool capped at {@code maxMb} MiB, validated fail-closed within
   * {@code [4, 512]} MiB ({@code S-004}).
   */
  public static KinematicSlabPool ofMaxMegabytes(int maxMb) {
    if (maxMb < MIN_POOL_MB || maxMb > MAX_POOL_MB) {
      throw new IllegalArgumentException(
          "slab-pool-max-mb must be in [" + MIN_POOL_MB + ", " + MAX_POOL_MB + "], got " + maxMb);
    }
    return new KinematicSlabPool(maxMb * BYTES_PER_MIB);
  }

  /**
   * Creates a pool with an explicit byte ceiling ({@code >= 1024} bytes), primarily for
   * deterministic cap-exhaustion tests.
   */
  public static KinematicSlabPool ofMaxBytes(long maxBytes) {
    if (maxBytes < MIN_RAW_POOL_BYTES) {
      throw new IllegalArgumentException(
          "maxPoolBytes must be >= " + MIN_RAW_POOL_BYTES + ", got " + maxBytes);
    }
    return new KinematicSlabPool(maxBytes);
  }

  /**
   * Acquires an off-heap little-endian direct {@link ByteBuffer} slab of exactly
   * {@code byteLength} bytes, or returns {@code null} fail-closed if the pool is closed or
   * acquiring would exceed {@link #maxPoolBytes()} ({@code S-004}).
   */
  public SlabLease acquire(int byteLength) {
    if (byteLength <= 0) {
      throw new IllegalArgumentException("byteLength must be > 0, got " + byteLength);
    }
    if (closed.get()) {
      capRejectionCount.incrementAndGet();
      return null;
    }

    // Reserve lease budget atomically before touching freelists or allocating direct memory.
    while (true) {
      long currentLeased = leasedBytes.get();
      if (currentLeased + byteLength > maxPoolBytes) {
        capRejectionCount.incrementAndGet();
        return null;
      }
      if (leasedBytes.compareAndSet(currentLeased, currentLeased + byteLength)) {
        break;
      }
    }

    ByteBuffer buf = pollReusableBuffer(byteLength);
    if (buf == null) {
      // Check total allocated budget; evict idle buffers of other sizes if needed.
      if (!reserveAllocatedBudget(byteLength)) {
        leasedBytes.addAndGet(-byteLength);
        capRejectionCount.incrementAndGet();
        return null;
      }
      buf = ByteBuffer.allocateDirect(byteLength).order(ByteOrder.LITTLE_ENDIAN);
    } else {
      zeroBuffer(buf);
    }

    if (closed.get()) {
      leasedBytes.addAndGet(-byteLength);
      allocatedBytes.addAndGet(-byteLength);
      capRejectionCount.incrementAndGet();
      return null;
    }

    activeLeaseCount.incrementAndGet();
    return new SlabLease(this, buf, byteLength);
  }

  private ByteBuffer pollReusableBuffer(int byteLength) {
    ConcurrentLinkedDeque<ByteBuffer> deque = freeLists.get(byteLength);
    if (deque == null) {
      return null;
    }
    ByteBuffer buf = deque.pollFirst();
    if (buf != null) {
      buf.clear().order(ByteOrder.LITTLE_ENDIAN);
    }
    return buf;
  }

  private boolean reserveAllocatedBudget(int byteLength) {
    while (true) {
      long curAlloc = allocatedBytes.get();
      if (curAlloc + byteLength <= maxPoolBytes) {
        if (allocatedBytes.compareAndSet(curAlloc, curAlloc + byteLength)) {
          return true;
        }
        continue;
      }
      // Attempt to reclaim idle slabs of other sizes before failing closed.
      if (!reclaimOneIdleSlab()) {
        return false;
      }
    }
  }

  private boolean reclaimOneIdleSlab() {
    for (var entry : freeLists.entrySet()) {
      ByteBuffer evicted = entry.getValue().pollLast();
      if (evicted != null) {
        allocatedBytes.addAndGet(-entry.getKey());
        return true;
      }
    }
    return false;
  }

  private void releaseLease(ByteBuffer buffer, int byteLength) {
    activeLeaseCount.decrementAndGet();
    leasedBytes.addAndGet(-byteLength);
    if (closed.get()) {
      allocatedBytes.addAndGet(-byteLength);
      return;
    }
    buffer.clear().order(ByteOrder.LITTLE_ENDIAN);
    freeLists.computeIfAbsent(byteLength, k -> new ConcurrentLinkedDeque<>()).offerFirst(buffer);
    if (closed.get()) {
      // Pool closed concurrently with return; drain idle list cleanly.
      drainIdleBuffers();
    }
  }

  private void drainIdleBuffers() {
    for (var entry : freeLists.entrySet()) {
      int size = entry.getKey();
      ConcurrentLinkedDeque<ByteBuffer> deque = entry.getValue();
      while (deque.pollFirst() != null) {
        allocatedBytes.addAndGet(-size);
      }
    }
  }

  private static void zeroBuffer(ByteBuffer buf) {
    int limit = buf.capacity();
    int offset = 0;
    while (offset + 8 <= limit) {
      buf.putLong(offset, 0L);
      offset += 8;
    }
    while (offset < limit) {
      buf.put(offset, (byte) 0);
      offset++;
    }
  }

  public long maxPoolBytes() {
    return maxPoolBytes;
  }

  public long allocatedBytes() {
    return allocatedBytes.get();
  }

  public long leasedBytes() {
    return leasedBytes.get();
  }

  public int activeLeaseCount() {
    return activeLeaseCount.get();
  }

  public long capRejectionCount() {
    return capRejectionCount.get();
  }

  public boolean isClosed() {
    return closed.get();
  }

  @Override
  public void close() {
    if (closed.compareAndSet(false, true)) {
      drainIdleBuffers();
    }
  }

  /**
   * Deterministic off-heap slab lease handle. Closing is idempotent ({@code S-002}).
   */
  public static final class SlabLease implements AutoCloseable {
    private final KinematicSlabPool pool;
    private final ByteBuffer buffer;
    private final int byteLength;
    private final AtomicBoolean released = new AtomicBoolean();

    private SlabLease(KinematicSlabPool pool, ByteBuffer buffer, int byteLength) {
      this.pool = pool;
      this.buffer = buffer;
      this.byteLength = byteLength;
    }

    /** Returns the underlying little-endian direct {@link ByteBuffer}. */
    public ByteBuffer buffer() {
      if (released.get()) {
        throw new IllegalStateException("SlabLease already released");
      }
      return buffer;
    }

    public int byteLength() {
      return byteLength;
    }

    public boolean isReleased() {
      return released.get();
    }

    @Override
    public void close() {
      if (released.compareAndSet(false, true)) {
        pool.releaseLease(buffer, byteLength);
      }
    }
  }
}
