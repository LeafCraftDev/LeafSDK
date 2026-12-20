package io.github.dailystruggle.anvil.substrate;

import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

/**
 * Shared Tier 0 append-only, {@code 256 B}-aligned content-addressed blob pool keyed by stateless
 * 128-bit {@code SHA-256} fingerprints ({@code history/blobs/pool-%04d.lcbp}, magic
 * {@code "LCBP"}, {@code SUBSTRATE-ICD-1.0} section 5.3).
 *
 * <p>Deduplication hits execute with {@code 0} disk reads under {@code ioLock}. Forbidden solid-stream
 * compression prefixes (Zstd, LZ4, Zlib) are rejected fail-closed on both write and read
 * ({@code S-004}). All underlying {@link FileChannel} handles release deterministically in
 * {@link #close()} ({@code S-002}).</p>
 *
 * @governedBy anvil-api-ADR-009
 * @governedBy goldleaf-ADR-058
 * @governedBy ADR-115
 * @trace S-002
 * @trace S-004
 */
public final class LeafBlobPool implements Closeable {

  /** Blob classification codes ({@code SUBSTRATE-ICD-1.0} section 5.3). */
  public static final int BLOB_KIND_NBT = 1;

  public static final int BLOB_KIND_TEXT = 2;
  public static final int BLOB_KIND_SKIN = 3;
  public static final int BLOB_KIND_RAW = 4;

  /** Fixed {@code "LCBP"} record header size in bytes. */
  public static final int HEADER_BYTES = 32;

  /** Fail-closed maximum payload size per blob ({@code 16 MiB}). */
  public static final int MAX_BLOB_BYTES = 16 * 1024 * 1024;

  /** Default pool segment rotation threshold ({@code 128 MiB}). */
  public static final long DEFAULT_SEGMENT_MAX_BYTES = 128L * 1024L * 1024L;

  /** Physical coordinates of an indexed blob record inside a {@code pool-%04d.lcbp} segment. */
  public record BlobLocation(int segmentId, long fileOffset, int blobKind, int payloadLen) {}

  /** Decoded blob entry returned by {@link #readBlobRecord}. */
  public record BlobRecord(LeafSubstrateFormat.Hash128 hash128, int blobKind, byte[] payload) {}

  private final Path blobsDir;
  private final long segmentMaxBytes;
  private final Object ioLock = new Object();
  private final Map<LeafSubstrateFormat.Hash128, BlobLocation> index = new HashMap<>();
  private final Map<Integer, FileChannel> readChannels = new HashMap<>();
  private final AtomicLong diskReadCount = new AtomicLong();

  private int activeSegmentId = 1;
  private FileChannel activeWriteChannel;
  private long activeWriteOffset;
  private boolean closed;

  private LeafBlobPool(Path blobsDir, long segmentMaxBytes) {
    this.blobsDir = Objects.requireNonNull(blobsDir, "blobsDir");
    this.segmentMaxBytes = segmentMaxBytes;
  }

  /** Opens or creates a {@link LeafBlobPool} under {@code blobsDir}. */
  public static LeafBlobPool open(Path blobsDir) throws IOException {
    return open(blobsDir, DEFAULT_SEGMENT_MAX_BYTES);
  }

  /** Opens or creates a {@link LeafBlobPool} with a custom segment rotation size. */
  public static LeafBlobPool open(Path blobsDir, long segmentMaxBytes) throws IOException {
    if (segmentMaxBytes < LeafSubstrateFormat.SLAB_ALIGNMENT * 4L) {
      throw new IllegalArgumentException("segmentMaxBytes too small: " + segmentMaxBytes);
    }
    Files.createDirectories(blobsDir);
    LeafBlobPool pool = new LeafBlobPool(blobsDir, segmentMaxBytes);
    synchronized (pool.ioLock) {
      pool.scanExistingSegmentsLocked();
      pool.openActiveWriteChannelLocked();
    }
    return pool;
  }

  /**
   * Stores {@code payload} under its 128-bit {@code SHA-256} fingerprint with {@code 0} disk reads
   * on deduplication hits ({@code DSN-1}, {@code S-004}).
   */
  public LeafSubstrateFormat.Hash128 putBlob(int blobKind, byte[] payload) throws IOException {
    Objects.requireNonNull(payload, "payload");
    validateBlobKind(blobKind);
    if (payload.length > MAX_BLOB_BYTES) {
      throw new IOException("Blob payload exceeds MAX_BLOB_BYTES: " + payload.length);
    }
    if (LeafSubstrateFormat.containsForbiddenSolidStreamMagic(payload, 0, payload.length)) {
      throw new IOException("Forbidden solid-stream compression magic rejected by LeafBlobPool");
    }
    LeafSubstrateFormat.Hash128 hash =
        LeafSubstrateFormat.contentHash128(payload, 0, payload.length);
    synchronized (ioLock) {
      ensureOpen();
      if (index.containsKey(hash)) {
        return hash;
      }
      appendSlabLocked(blobKind, hash, payload);
      return hash;
    }
  }

  /**
   * Re-hydrates a corrupted or missing blob by appending a verified candidate payload whose 128-bit
   * {@code SHA-256} matches {@code expectedHash} and updating the active location table.
   */
  public boolean rehydrateBlob(
      int blobKind, LeafSubstrateFormat.Hash128 expectedHash, byte[] candidatePayload)
      throws IOException {
    Objects.requireNonNull(expectedHash, "expectedHash");
    Objects.requireNonNull(candidatePayload, "candidatePayload");
    validateBlobKind(blobKind);
    if (candidatePayload.length > MAX_BLOB_BYTES
        || LeafSubstrateFormat.containsForbiddenSolidStreamMagic(
            candidatePayload, 0, candidatePayload.length)) {
      return false;
    }
    LeafSubstrateFormat.Hash128 actual =
        LeafSubstrateFormat.contentHash128(candidatePayload, 0, candidatePayload.length);
    if (!expectedHash.equals(actual)) {
      return false;
    }
    synchronized (ioLock) {
      ensureOpen();
      appendSlabLocked(blobKind, expectedHash, candidatePayload);
      return true;
    }
  }

  /** Reads and verifies a blob payload by its 128-bit {@code SHA-256} fingerprint ({@code S-004}). */
  public byte[] readBlob(LeafSubstrateFormat.Hash128 hash128) throws IOException {
    return readBlobRecord(hash128).payload();
  }

  /** Reads and verifies a full {@link BlobRecord} by its 128-bit {@code SHA-256} fingerprint. */
  public BlobRecord readBlobRecord(LeafSubstrateFormat.Hash128 hash128) throws IOException {
    Objects.requireNonNull(hash128, "hash128");
    synchronized (ioLock) {
      ensureOpen();
      BlobLocation loc = index.get(hash128);
      if (loc == null) {
        throw new IOException("Blob not found in LeafBlobPool: " + hash128.toHex());
      }
      FileChannel ch = getReadChannelLocked(loc.segmentId());
      int frameLen = HEADER_BYTES + loc.payloadLen() + 4;
      byte[] buf = new byte[frameLen];
      readFully(ch, loc.fileOffset(), buf);
      diskReadCount.incrementAndGet();

      ByteBuffer bb = LeafSubstrateFormat.wrapLe(buf);
      int magic = bb.getInt();
      int version = bb.getShort() & 0xFFFF;
      int kind = bb.getShort() & 0xFFFF;
      long hi = bb.getLong();
      long lo = bb.getLong();
      int payloadLen = bb.getInt();
      int headerCrc = bb.getInt();
      if (magic != LeafSubstrateFormat.MAGIC_LCBP
          || version != LeafSubstrateFormat.SUBSTRATE_VERSION
          || payloadLen != loc.payloadLen()
          || hi != hash128.hi()
          || lo != hash128.lo()) {
        throw new IOException("Corrupt LeafBlobPool header for " + hash128.toHex());
      }
      if (LeafSubstrateFormat.crc32c(buf, 0, HEADER_BYTES - 4) != headerCrc) {
        throw new IOException("LeafBlobPool header CRC-32C mismatch for " + hash128.toHex());
      }
      int storedPayloadCrc = LeafSubstrateFormat.readLeInt(buf, HEADER_BYTES + payloadLen);
      int actualPayloadCrc = LeafSubstrateFormat.crc32c(buf, HEADER_BYTES, payloadLen);
      if (storedPayloadCrc != actualPayloadCrc) {
        throw new IOException("LeafBlobPool payload CRC-32C mismatch for " + hash128.toHex());
      }
      byte[] payload = new byte[payloadLen];
      System.arraycopy(buf, HEADER_BYTES, payload, 0, payloadLen);
      if (LeafSubstrateFormat.containsForbiddenSolidStreamMagic(payload, 0, payload.length)) {
        throw new IOException("Forbidden solid-stream magic encountered on read");
      }
      LeafSubstrateFormat.Hash128 recomputed =
          LeafSubstrateFormat.contentHash128(payload, 0, payload.length);
      if (!hash128.equals(recomputed)) {
        throw new IOException("LeafBlobPool SHA-256 verification failed for " + hash128.toHex());
      }
      return new BlobRecord(hash128, kind, payload);
    }
  }

  public boolean contains(LeafSubstrateFormat.Hash128 hash128) {
    synchronized (ioLock) {
      return index.containsKey(hash128);
    }
  }

  public BlobLocation locationOf(LeafSubstrateFormat.Hash128 hash128) {
    synchronized (ioLock) {
      return index.get(hash128);
    }
  }

  public Path segmentPath(int segmentId) {
    return blobsDir.resolve(String.format("pool-%04d.lcbp", segmentId));
  }

  public int blobCount() {
    synchronized (ioLock) {
      return index.size();
    }
  }

  public long diskReadCount() {
    return diskReadCount.get();
  }

  public void flush() throws IOException {
    synchronized (ioLock) {
      ensureOpen();
      if (activeWriteChannel != null) {
        activeWriteChannel.force(false);
      }
    }
  }

  @Override
  public void close() throws IOException {
    synchronized (ioLock) {
      if (closed) {
        return;
      }
      closed = true;
      IOException firstErr = null;
      if (activeWriteChannel != null) {
        try {
          activeWriteChannel.force(false);
        } catch (IOException ex) {
          firstErr = ex;
        }
        try {
          activeWriteChannel.close();
        } catch (IOException ex) {
          if (firstErr == null) {
            firstErr = ex;
          } else {
            firstErr.addSuppressed(ex);
          }
        }
        activeWriteChannel = null;
      }
      for (FileChannel ch : readChannels.values()) {
        try {
          ch.close();
        } catch (IOException ex) {
          if (firstErr == null) {
            firstErr = ex;
          } else {
            firstErr.addSuppressed(ex);
          }
        }
      }
      readChannels.clear();
      if (firstErr != null) {
        throw firstErr;
      }
    }
  }

  private void appendSlabLocked(int blobKind, LeafSubstrateFormat.Hash128 hash, byte[] payload)
      throws IOException {
    int alignedLen = LeafSubstrateFormat.alignSlabSize(HEADER_BYTES + payload.length + 4);
    if (activeWriteOffset > 0L && activeWriteOffset + alignedLen > segmentMaxBytes) {
      activeWriteChannel.force(false);
      activeWriteChannel.close();
      activeSegmentId++;
      openActiveWriteChannelLocked();
    }
    byte[] frame = new byte[alignedLen];
    ByteBuffer bb = ByteBuffer.wrap(frame).order(ByteOrder.LITTLE_ENDIAN);
    bb.putInt(LeafSubstrateFormat.MAGIC_LCBP);
    bb.putShort((short) LeafSubstrateFormat.SUBSTRATE_VERSION);
    bb.putShort((short) blobKind);
    bb.putLong(hash.hi());
    bb.putLong(hash.lo());
    bb.putInt(payload.length);
    int headerCrc = LeafSubstrateFormat.crc32c(frame, 0, HEADER_BYTES - 4);
    bb.putInt(headerCrc);
    bb.put(payload);
    int payloadCrc = LeafSubstrateFormat.crc32c(payload, 0, payload.length);
    bb.putInt(payloadCrc);

    long recordOffset = activeWriteOffset;
    ByteBuffer src = ByteBuffer.wrap(frame);
    while (src.hasRemaining()) {
      int written = activeWriteChannel.write(src, activeWriteOffset);
      if (written <= 0) {
        throw new IOException("Zero-byte write to LeafBlobPool segment " + activeSegmentId);
      }
      activeWriteOffset += written;
    }
    index.put(hash, new BlobLocation(activeSegmentId, recordOffset, blobKind, payload.length));
  }

  private void scanExistingSegmentsLocked() throws IOException {
    List<Integer> segIds = new ArrayList<>();
    try (Stream<Path> s = Files.list(blobsDir)) {
      s.forEach(
          p -> {
            String name = p.getFileName().toString();
            if (name.startsWith("pool-") && name.endsWith(".lcbp")) {
              String digits = name.substring(5, name.length() - 5);
              if (isAsciiDigits(digits)) {
                segIds.add(Integer.parseInt(digits));
              }
            }
          });
    }
    segIds.sort(Comparator.naturalOrder());
    int maxSeg = 0;
    for (int segId : segIds) {
      if (segId > maxSeg) {
        maxSeg = segId;
      }
      Path p = segmentPath(segId);
      try (FileChannel ch = FileChannel.open(p, StandardOpenOption.READ)) {
        long size = ch.size();
        long off = 0L;
        byte[] hdr = new byte[HEADER_BYTES];
        while (off + HEADER_BYTES <= size) {
          readFully(ch, off, hdr);
          ByteBuffer bb = LeafSubstrateFormat.wrapLe(hdr);
          int magic = bb.getInt();
          int version = bb.getShort() & 0xFFFF;
          int kind = bb.getShort() & 0xFFFF;
          long hi = bb.getLong();
          long lo = bb.getLong();
          int payloadLen = bb.getInt();
          int headerCrc = bb.getInt();
          if (magic != LeafSubstrateFormat.MAGIC_LCBP
              || version != LeafSubstrateFormat.SUBSTRATE_VERSION
              || payloadLen < 0
              || payloadLen > MAX_BLOB_BYTES
              || LeafSubstrateFormat.crc32c(hdr, 0, HEADER_BYTES - 4) != headerCrc) {
            // Advance to next 256 B alignment boundary to recover intact downstream slabs.
            off += LeafSubstrateFormat.SLAB_ALIGNMENT;
            continue;
          }
          int alignedLen = LeafSubstrateFormat.alignSlabSize(HEADER_BYTES + payloadLen + 4);
          if (off + HEADER_BYTES + payloadLen + 4 > size) {
            break;
          }
          index.put(
              new LeafSubstrateFormat.Hash128(hi, lo),
              new BlobLocation(segId, off, kind, payloadLen));
          off += alignedLen;
        }
      }
    }
    activeSegmentId = Math.max(1, maxSeg);
  }

  private void openActiveWriteChannelLocked() throws IOException {
    Path p = segmentPath(activeSegmentId);
    activeWriteChannel =
        FileChannel.open(
            p,
            StandardOpenOption.CREATE,
            StandardOpenOption.READ,
            StandardOpenOption.WRITE);
    long sz = activeWriteChannel.size();
    long aligned =
        (sz + LeafSubstrateFormat.SLAB_ALIGNMENT - 1L)
            & ~(LeafSubstrateFormat.SLAB_ALIGNMENT - 1L);
    activeWriteOffset = aligned;
  }

  private FileChannel getReadChannelLocked(int segId) throws IOException {
    if (segId == activeSegmentId && activeWriteChannel != null) {
      return activeWriteChannel;
    }
    FileChannel existing = readChannels.get(segId);
    if (existing != null && existing.isOpen()) {
      return existing;
    }
    FileChannel opened = FileChannel.open(segmentPath(segId), StandardOpenOption.READ);
    readChannels.put(segId, opened);
    return opened;
  }

  private static void readFully(FileChannel ch, long offset, byte[] dst) throws IOException {
    ByteBuffer bb = ByteBuffer.wrap(dst);
    long pos = offset;
    while (bb.hasRemaining()) {
      int n = ch.read(bb, pos);
      if (n < 0) {
        throw new IOException("Unexpected EOF in LeafBlobPool at offset " + pos);
      }
      pos += n;
    }
  }

  private static void validateBlobKind(int blobKind) {
    if (blobKind < BLOB_KIND_NBT || blobKind > BLOB_KIND_RAW) {
      throw new IllegalArgumentException("Unsupported blobKind: " + blobKind);
    }
  }

  private static boolean isAsciiDigits(String s) {
    if (s == null || s.isEmpty() || s.length() > 9) {
      return false;
    }
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c < '0' || c > '9') {
        return false;
      }
    }
    return true;
  }

  private void ensureOpen() throws IOException {
    if (closed) {
      throw new IOException("LeafBlobPool is closed");
    }
  }
}
