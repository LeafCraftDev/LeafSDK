package io.github.dailystruggle.anvil.pitr;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpCorruptionException;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Append-only, content-addressed, {@code 256 B}-aligned {@code "LCPB"} data slab pool with hardware
 * {@code CRC-32C} framing, exact-byte collision verification, coalesced {@code fdatasync}, and
 * Tier 3 reverse-scan recovery ({@code goldleaf-ADR-054}, {@code PITR-02}, {@code PITR-04}).
 *
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace S-002
 * @trace S-004
 */
public final class LcpSlabPool implements Closeable {

  private static final Pattern SEG_FILE_PATTERN = Pattern.compile("seg-(\\d{6})\\.lcpb");

  /** Result of a segment-grouped fault-tolerant batch read ({@code PITR-04}, {@code S-002}). */
  public record BatchReadResult(
      Map<Long, DecodedSlab> slabs,
      Map<Long, LcpCorruptionException> failures) {}

  /** On-disk location and header metadata of an immutable data slab. */
  public record BlockLocation(
      long sourceBlockId,
      int segmentId,
      long fileOffset,
      int alignedLength,
      int payloadLength,
      int layerId,
      int codecKind,
      long anchorBlockId,
      int dictEpochId,
      long contentHash64) {}

  /** Decoded immutable slab envelope read from the pool after {@code CRC-32C} validation. */
  public record DecodedSlab(
      long sourceBlockId,
      int layerId,
      int codecKind,
      long anchorBlockId,
      int dictEpochId,
      long contentHash64,
      byte[] payload) {}

  /** Result of Tier 3 reverse-scan recovery across all pool segments. */
  public record ReverseScanReport(
      Map<Long, BlockLocation> recoveredLocations,
      int validSlabs,
      int corruptSlabsSkipped,
      int segmentsScanned) {}

  /** Synchronized 128-bit strong content key eliminating write-path verification disk reads. */
  private record ContentKey128(
      long hashHi,
      long hashLo,
      int payloadLength,
      int layerId,
      int codecKind,
      long anchorBlockId,
      int dictEpochId) {}

  /** Metadata for one data slab inside an XOR erasure parity stripe ({@code CODEC_PARITY_XOR}). */
  private record StripeMember(
      long sourceBlockId,
      int layerId,
      int codecKind,
      long anchorBlockId,
      int dictEpochId,
      long contentHash64,
      int payloadLen) {}

  private record ParsedParityStripe(
      List<StripeMember> members, int xorOffset, int maxPayloadLen) {}

  private static final int PARITY_WIRE_VERSION = 1;
  private static final int PARITY_WIRE_VERSION_V2 = 2;
  private static final int PARITY_MEMBER_BYTES = 34;
  private static final int PARITY_SIZE_BUCKETS = 4;

  /** Size-homogeneous pending stripe accumulator preventing large slabs from inflating small-slab parity. */
  private static final class PendingStripe {
    final List<StripeMember> members = new ArrayList<>(LcpArchiveFormat.DEFAULT_PARITY_STRIPE_K);
    byte[] xorBuf = new byte[0];
    int maxLen;

    void clear() {
      members.clear();
      maxLen = 0;
      if (xorBuf.length > 65_536) {
        xorBuf = new byte[0];
      } else {
        Arrays.fill(xorBuf, (byte) 0);
      }
    }
  }

  private static int paritySizeBucket(int payloadLen) {
    if (payloadLen <= 128) {
      return 0;
    }
    if (payloadLen <= 512) {
      return 1;
    }
    if (payloadLen <= 2048) {
      return 2;
    }
    return 3;
  }

  private final Path poolDir;
  private final long segmentMaxBytes;
  private final int flushBatchBytes;
  private final Object ioLock = new Object();

  private final Map<Long, BlockLocation> locations = new HashMap<>();
  private final Map<Long, BlockLocation> corruptSlabLocations = new HashMap<>();
  private final Map<Long, BlockLocation> parityLocations = new HashMap<>();
  private final Map<Long, Long> parityBlockIdByMemberId = new HashMap<>();
  private final Map<Long, List<Long>> hashIndex = new HashMap<>();
  private final Map<ContentKey128, Long> contentKey128Index = new HashMap<>();
  private final Map<Long, ContentKey128> blockIdToKey128 = new HashMap<>();

  private final PendingStripe[] pendingStripes = {
    new PendingStripe(), new PendingStripe(), new PendingStripe(), new PendingStripe()
  };

  private int activeSegmentId;
  private FileChannel activeWriteChannel;
  private long activeWriteOffset;
  private long nextSourceBlockId = 1L;
  private int pendingUnflushedBytes;
  private long dedupHits;
  private long hashCollisionsAvoided;
  private long diskReadCount;
  private long diskBytesRead;
  private long segmentOpenCount;
  private long parityRepairs;
  private boolean reconstructingParity;
  private boolean closed;

  public LcpSlabPool(Path poolDir, long segmentMaxBytes, int flushBatchBytes) throws IOException {
    this.poolDir = Objects.requireNonNull(poolDir, "poolDir");
    if (segmentMaxBytes < 4096L) {
      throw new IllegalArgumentException("segmentMaxBytes must be >= 4096");
    }
    if (flushBatchBytes < 256) {
      throw new IllegalArgumentException("flushBatchBytes must be >= 256");
    }
    this.segmentMaxBytes = segmentMaxBytes;
    this.flushBatchBytes = flushBatchBytes;
    Files.createDirectories(poolDir);
    loadExistingSegments();
  }

  private void loadExistingSegments() throws IOException {
    synchronized (ioLock) {
      List<Integer> segIds = listSegmentIds(poolDir);
      if (segIds.isEmpty()) {
        openActiveSegment(1);
        return;
      }
      for (int segId : segIds) {
        Path segPath = segmentPath(poolDir, segId);
        byte[] bytes = Files.readAllBytes(segPath);
        int pos = 0;
        while (pos + LcpArchiveFormat.SLAB_HEADER_BYTES <= bytes.length) {
          int magic =
              (bytes[pos] & 0xFF)
                  | ((bytes[pos + 1] & 0xFF) << 8)
                  | ((bytes[pos + 2] & 0xFF) << 16)
                  | ((bytes[pos + 3] & 0xFF) << 24);
          if (magic != LcpArchiveFormat.SLAB_MAGIC) {
            pos += LcpArchiveFormat.SLAB_ALIGNMENT;
            continue;
          }
          try {
            DecodedSlab slab = parseAndVerifySlabBytes(bytes, pos, bytes.length - pos);
            int aligned =
                LcpArchiveFormat.alignSlabSize(
                    LcpArchiveFormat.SLAB_HEADER_BYTES + slab.payload().length);
            BlockLocation loc =
                new BlockLocation(
                    slab.sourceBlockId(),
                    segId,
                    pos,
                    aligned,
                    slab.payload().length,
                    slab.layerId(),
                    slab.codecKind(),
                    slab.anchorBlockId(),
                    slab.dictEpochId(),
                    slab.contentHash64());
            if (slab.codecKind() == LcpArchiveFormat.CODEC_PARITY_XOR) {
              registerParityLocationLocked(loc, slab.payload());
            } else {
              LcpArchiveFormat.Hash128 h128 =
                  LcpArchiveFormat.contentHash128(
                      slab.layerId(),
                      slab.codecKind(),
                      slab.anchorBlockId(),
                      slab.dictEpochId(),
                      slab.payload());
              ContentKey128 key128 =
                  new ContentKey128(
                      h128.hi(),
                      h128.lo(),
                      slab.payload().length,
                      slab.layerId(),
                      slab.codecKind(),
                      slab.anchorBlockId(),
                      slab.dictEpochId());
              registerLocation(loc, key128);
            }
            if (loc.sourceBlockId() >= nextSourceBlockId) {
              nextSourceBlockId = loc.sourceBlockId() + 1L;
            }
            pos += aligned;
          } catch (LcpCorruptionException ex) {
            BlockLocation suspect = parseHeaderWithoutCrcForTier4(bytes, pos, bytes.length - pos, segId);
            if (suspect != null) {
              corruptSlabLocations.put(suspect.sourceBlockId(), suspect);
              if (suspect.sourceBlockId() >= nextSourceBlockId) {
                nextSourceBlockId = suspect.sourceBlockId() + 1L;
              }
              pos += suspect.alignedLength();
            } else {
              pos += LcpArchiveFormat.SLAB_ALIGNMENT;
            }
          }
        }
      }
      int lastSegId = segIds.get(segIds.size() - 1);
      Path lastPath = segmentPath(poolDir, lastSegId);
      long size = Files.size(lastPath);
      if (size >= segmentMaxBytes || (size & (LcpArchiveFormat.SLAB_ALIGNMENT - 1)) != 0L) {
        openActiveSegment(lastSegId + 1);
      } else {
        openActiveSegment(lastSegId);
      }
    }
  }

  private void openActiveSegment(int segId) throws IOException {
    synchronized (ioLock) {
      if (activeWriteChannel != null) {
        activeWriteChannel.force(false);
        activeWriteChannel.close();
        activeWriteChannel = null;
      }
      Path path = segmentPath(poolDir, segId);
      activeWriteChannel =
          FileChannel.open(
              path, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE);
      activeWriteOffset = activeWriteChannel.size();
      long rem = activeWriteOffset & (LcpArchiveFormat.SLAB_ALIGNMENT - 1);
      if (rem != 0L) {
        int pad = (int) (LcpArchiveFormat.SLAB_ALIGNMENT - rem);
        writeFully(activeWriteChannel, ByteBuffer.allocate(pad), activeWriteOffset);
        activeWriteOffset += pad;
      }
      activeSegmentId = segId;
    }
  }

  private void registerLocation(BlockLocation loc, ContentKey128 key128) {
    synchronized (ioLock) {
      locations.put(loc.sourceBlockId(), loc);
      hashIndex.computeIfAbsent(loc.contentHash64(), k -> new ArrayList<>(1)).add(loc.sourceBlockId());
      if (key128 != null) {
        contentKey128Index.putIfAbsent(key128, loc.sourceBlockId());
        blockIdToKey128.put(loc.sourceBlockId(), key128);
      }
    }
  }

  /**
   * Stores an immutable slab into the pool using synchronized 128-bit SHA-256 content addressing
   * ({@code 0} disk reads on write-path deduplication hits, {@code PITR-02}, {@code S-004}).
   */
  public long putSlab(
      int layerId, int codecKind, long anchorBlockId, int dictEpochId, byte[] payload)
      throws IOException {
    Objects.requireNonNull(payload, "payload");
    validatePutArgs(layerId, payload);
    LcpArchiveFormat.Hash128 h128 =
        LcpArchiveFormat.contentHash128(layerId, codecKind, anchorBlockId, dictEpochId, payload);
    ContentKey128 key128 =
        new ContentKey128(
            h128.hi(), h128.lo(), payload.length, layerId, codecKind, anchorBlockId, dictEpochId);
    synchronized (ioLock) {
      ensureOpen();
      Long existingId = contentKey128Index.get(key128);
      if (existingId != null && locations.containsKey(existingId)) {
        dedupHits++;
        return existingId;
      }
      return appendNewSlabLocked(
          layerId, codecKind, anchorBlockId, dictEpochId, payload, h128.hi(), key128);
    }
  }

  /**
   * Package-visible overload allowing deterministic forced 64-bit collision tests ({@code S-004}
   * exact-byte verification).
   */
  long putSlabWithHash(
      int layerId,
      int codecKind,
      long anchorBlockId,
      int dictEpochId,
      byte[] payload,
      long contentHash64)
      throws IOException {
    Objects.requireNonNull(payload, "payload");
    validatePutArgs(layerId, payload);
    LcpArchiveFormat.Hash128 h128 =
        LcpArchiveFormat.contentHash128(layerId, codecKind, anchorBlockId, dictEpochId, payload);
    ContentKey128 key128 =
        new ContentKey128(
            h128.hi(), h128.lo(), payload.length, layerId, codecKind, anchorBlockId, dictEpochId);
    synchronized (ioLock) {
      ensureOpen();
      List<Long> candidates = hashIndex.get(contentHash64);
      if (candidates != null) {
        for (long candidateId : candidates) {
          BlockLocation loc = locations.get(candidateId);
          if (loc == null
              || loc.layerId() != layerId
              || loc.codecKind() != codecKind
              || loc.anchorBlockId() != anchorBlockId
              || loc.dictEpochId() != dictEpochId
              || loc.payloadLength() != payload.length) {
            hashCollisionsAvoided++;
            continue;
          }
          DecodedSlab existing = readSlabLocked(candidateId);
          if (Arrays.equals(existing.payload(), payload)) {
            dedupHits++;
            return candidateId;
          }
          hashCollisionsAvoided++;
        }
      }
      return appendNewSlabLocked(
          layerId, codecKind, anchorBlockId, dictEpochId, payload, contentHash64, key128);
    }
  }

  private static void validatePutArgs(int layerId, byte[] payload) {
    if (payload.length < 1 || payload.length > LcpArchiveFormat.MAX_SLAB_BYTES) {
      throw new IllegalArgumentException(
          "Slab payloadLen out of bounds [1, "
              + LcpArchiveFormat.MAX_SLAB_BYTES
              + "]: "
              + payload.length);
    }
    if (layerId < LcpArchiveFormat.LAYER_VOXEL || layerId > LcpArchiveFormat.LAYER_PLAYERDATA) {
      throw new IllegalArgumentException("Invalid layerId: " + layerId);
    }
  }

  private long appendNewSlabLocked(
      int layerId,
      int codecKind,
      long anchorBlockId,
      int dictEpochId,
      byte[] payload,
      long contentHash64,
      ContentKey128 key128)
      throws IOException {
    int alignedLen =
        LcpArchiveFormat.alignSlabSize(LcpArchiveFormat.SLAB_HEADER_BYTES + payload.length);
    if (activeWriteOffset + alignedLen > segmentMaxBytes && activeWriteOffset > 0L) {
      openActiveSegment(activeSegmentId + 1);
    }

    long sourceBlockId = nextSourceBlockId++;
    byte[] frame =
        buildSlabFrame(
            sourceBlockId,
            layerId,
            codecKind,
            anchorBlockId,
            dictEpochId,
            contentHash64,
            payload,
            alignedLen);
    long offset = activeWriteOffset;
    writeFully(activeWriteChannel, ByteBuffer.wrap(frame), offset);
    activeWriteOffset += alignedLen;
    pendingUnflushedBytes += alignedLen;
    if (pendingUnflushedBytes >= flushBatchBytes) {
      activeWriteChannel.force(false);
      pendingUnflushedBytes = 0;
    }

    BlockLocation loc =
        new BlockLocation(
            sourceBlockId,
            activeSegmentId,
            offset,
            alignedLen,
            payload.length,
            layerId,
            codecKind,
            anchorBlockId,
            dictEpochId,
            contentHash64);
    registerLocation(loc, key128);
    if (codecKind != LcpArchiveFormat.CODEC_PARITY_XOR) {
      recordDataSlabForParityLocked(
          sourceBlockId, layerId, codecKind, anchorBlockId, dictEpochId, contentHash64, payload);
    }
    return sourceBlockId;
  }

  /**
   * Preserves an existing {@code sourceBlockId} verbatim when copying verified slabs during
   * non-destructive Tier 3/4 healing ({@code PITR-04}, {@code PITR-08}).
   */
  long putSlabPreservingId(
      long explicitBlockId,
      int layerId,
      int codecKind,
      long anchorBlockId,
      int dictEpochId,
      long contentHash64,
      byte[] payload)
      throws IOException {
    if (explicitBlockId <= 0L) {
      throw new IllegalArgumentException("explicitBlockId must be > 0: " + explicitBlockId);
    }
    LcpArchiveFormat.Hash128 h128 =
        LcpArchiveFormat.contentHash128(layerId, codecKind, anchorBlockId, dictEpochId, payload);
    ContentKey128 key128 =
        new ContentKey128(
            h128.hi(), h128.lo(), payload.length, layerId, codecKind, anchorBlockId, dictEpochId);
    synchronized (ioLock) {
      ensureOpen();
      int alignedLen =
          LcpArchiveFormat.alignSlabSize(LcpArchiveFormat.SLAB_HEADER_BYTES + payload.length);
      if (activeWriteOffset + alignedLen > segmentMaxBytes && activeWriteOffset > 0L) {
        openActiveSegment(activeSegmentId + 1);
      }
      byte[] frame =
          buildSlabFrame(
              explicitBlockId,
              layerId,
              codecKind,
              anchorBlockId,
              dictEpochId,
              contentHash64,
              payload,
              alignedLen);
      long offset = activeWriteOffset;
      writeFully(activeWriteChannel, ByteBuffer.wrap(frame), offset);
      activeWriteOffset += alignedLen;
      pendingUnflushedBytes += alignedLen;
      if (pendingUnflushedBytes >= flushBatchBytes) {
        activeWriteChannel.force(false);
        pendingUnflushedBytes = 0;
      }
      if (explicitBlockId >= nextSourceBlockId) {
        nextSourceBlockId = explicitBlockId + 1L;
      }
      BlockLocation loc =
          new BlockLocation(
              explicitBlockId,
              activeSegmentId,
              offset,
              alignedLen,
              payload.length,
              layerId,
              codecKind,
              anchorBlockId,
              dictEpochId,
              contentHash64);
      registerLocation(loc, key128);
      return explicitBlockId;
    }
  }

  static byte[] buildSlabFrame(
      long sourceBlockId,
      int layerId,
      int codecKind,
      long anchorBlockId,
      int dictEpochId,
      long contentHash64,
      byte[] payload,
      int alignedLen) {
    byte[] frame = new byte[alignedLen];
    ByteBuffer bb = ByteBuffer.wrap(frame).order(ByteOrder.LITTLE_ENDIAN);
    bb.putInt(LcpArchiveFormat.SLAB_MAGIC);
    bb.putShort((short) LcpArchiveFormat.FORMAT_VERSION);
    bb.put((byte) layerId);
    bb.put((byte) codecKind);
    bb.putLong(sourceBlockId);
    bb.putLong(contentHash64);
    bb.putLong(anchorBlockId);
    bb.putInt(dictEpochId);
    bb.putInt(payload.length);
    int crc = LcpArchiveFormat.crc32c(frame, 0, 0x28, payload, 0, payload.length);
    bb.putInt(crc);
    bb.putInt(0); // reserved0 must be 0
    System.arraycopy(payload, 0, frame, LcpArchiveFormat.SLAB_HEADER_BYTES, payload.length);
    return frame;
  }

  /** Reads and strictly verifies a single slab by {@code sourceBlockId} ({@code PITR-04}, {@code S-004}). */
  public DecodedSlab readSlab(long sourceBlockId) throws IOException {
    synchronized (ioLock) {
      return readSlabLocked(sourceBlockId);
    }
  }

  /**
   * Gathers and verifies all requested {@code sourceBlockIds} (sorted and deduplicated in place via
   * primitive {@code long[]} with zero {@link Long} input boxing) grouped by {@code segmentId} and
   * sorted by ascending {@code fileOffset}, opening each touched non-active segment at most once
   * inside a scoped {@code try-with-resources} block ({@code 0} persistent read FDs, {@code S-002}).
   */
  public Map<Long, DecodedSlab> readSlabsBatch(long[] sourceBlockIds) throws IOException {
    return readSlabsBatch(sourceBlockIds, sourceBlockIds != null ? sourceBlockIds.length : 0);
  }

  /** Primitive slice overload of {@link #readSlabsBatch(long[])} reading {@code sourceBlockIds[0..count)}. */
  public Map<Long, DecodedSlab> readSlabsBatch(long[] sourceBlockIds, int count)
      throws IOException {
    synchronized (ioLock) {
      return readSlabsBatchLocked(sourceBlockIds, count, true).slabs();
    }
  }

  /**
   * Fault-tolerant variant of {@link #readSlabsBatch(long[])} used by archive verification:
   * reads all healthy slabs grouped by {@code (segmentId, fileOffset)} while recording per-slab
   * {@link LcpCorruptionException} failures without aborting the batch ({@code PITR-04}, {@code S-002}).
   */
  public BatchReadResult readSlabsBatchTolerant(long[] sourceBlockIds) throws IOException {
    return readSlabsBatchTolerant(
        sourceBlockIds, sourceBlockIds != null ? sourceBlockIds.length : 0);
  }

  /** Primitive slice overload of {@link #readSlabsBatchTolerant(long[])}. */
  public BatchReadResult readSlabsBatchTolerant(long[] sourceBlockIds, int count)
      throws IOException {
    synchronized (ioLock) {
      return readSlabsBatchLocked(sourceBlockIds, count, false);
    }
  }

  private BatchReadResult readSlabsBatchLocked(
      long[] sourceBlockIds, int count, boolean failFast) throws IOException {
    ensureOpen();
    if (sourceBlockIds == null || count <= 0) {
      return new BatchReadResult(Map.of(), Map.of());
    }
    int len = Math.min(count, sourceBlockIds.length);
    long[] sortedIds = Arrays.copyOf(sourceBlockIds, len);
    Arrays.sort(sortedIds);

    Map<Integer, List<BlockLocation>> bySegment = new TreeMap<>();
    Map<Long, DecodedSlab> out = new HashMap<>(len);
    Map<Long, LcpCorruptionException> failures = failFast ? null : new LinkedHashMap<>();
    for (int i = 0; i < len; i++) {
      long blockId = sortedIds[i];
      if (i > 0 && blockId == sortedIds[i - 1]) {
        continue;
      }
      if (blockId <= 0L) {
        continue;
      }
      BlockLocation loc = locations.get(blockId);
      if (loc == null) {
        LcpCorruptionException missing =
            new LcpCorruptionException("Missing sourceBlockId in pool: " + blockId);
        DecodedSlab healed = tryReconstructFromParityLocked(blockId, missing);
        if (healed != null) {
          out.put(blockId, healed);
          continue;
        }
        if (failFast) {
          throw missing;
        }
        failures.put(blockId, missing);
        continue;
      }
      bySegment.computeIfAbsent(loc.segmentId(), ignored -> new ArrayList<>()).add(loc);
    }

    for (Map.Entry<Integer, List<BlockLocation>> entry : bySegment.entrySet()) {
      int segId = entry.getKey();
      List<BlockLocation> segLocs = entry.getValue();
      segLocs.sort(Comparator.comparingLong(BlockLocation::fileOffset));
      if (segId == activeSegmentId && activeWriteChannel != null) {
        // Active segment reads reuse activeWriteChannel directly (never closed by try-with-resources).
        readSegmentBatchFromChannelLocked(
            activeWriteChannel, segId, segLocs, out, failures, failFast);
      } else {
        Path p = segmentPath(poolDir, segId);
        if (!Files.exists(p)) {
          LcpCorruptionException missingFile =
              new LcpCorruptionException("Missing pool segment file: " + p);
          if (failFast) {
            throw missingFile;
          }
          for (BlockLocation loc : segLocs) {
            failures.put(loc.sourceBlockId(), missingFile);
          }
          continue;
        }
        segmentOpenCount++;
        try (FileChannel ch = FileChannel.open(p, StandardOpenOption.READ)) {
          readSegmentBatchFromChannelLocked(ch, segId, segLocs, out, failures, failFast);
        }
      }
    }
    return new BatchReadResult(out, failures != null ? failures : Map.of());
  }

  private void readSegmentBatchFromChannelLocked(
      FileChannel ch,
      int segId,
      List<BlockLocation> segLocs,
      Map<Long, DecodedSlab> out,
      Map<Long, LcpCorruptionException> failures,
      boolean failFast)
      throws IOException {
    for (BlockLocation loc : segLocs) {
      try {
        DecodedSlab decoded =
            readSlabFromChannelLocked(
                ch, segId, loc.fileOffset(), loc.alignedLength(), loc.sourceBlockId());
        out.put(loc.sourceBlockId(), decoded);
      } catch (LcpCorruptionException ex) {
        DecodedSlab healed = tryReconstructFromParityLocked(loc.sourceBlockId(), ex);
        if (healed != null) {
          out.put(loc.sourceBlockId(), healed);
          continue;
        }
        if (failFast) {
          throw ex;
        }
        failures.put(loc.sourceBlockId(), ex);
      }
    }
  }

  private DecodedSlab readSlabLocked(long sourceBlockId) throws IOException {
    ensureOpen();
    BlockLocation loc = locations.get(sourceBlockId);
    if (loc == null) {
      LcpCorruptionException missing =
          new LcpCorruptionException("Missing sourceBlockId in pool: " + sourceBlockId);
      DecodedSlab healed = tryReconstructFromParityLocked(sourceBlockId, missing);
      if (healed != null) {
        return healed;
      }
      throw missing;
    }
    try {
      return readSlabAtLocked(loc.segmentId(), loc.fileOffset(), loc.alignedLength(), sourceBlockId);
    } catch (LcpCorruptionException ex) {
      DecodedSlab healed = tryReconstructFromParityLocked(sourceBlockId, ex);
      if (healed != null) {
        return healed;
      }
      throw ex;
    }
  }

  /**
   * Package-private Tier 4 recovery read invoked strictly after outer slab {@code CRC-32C} failure
   * to enable inner {@code SEC-DED} directory healing and per-octant {@code CRC-32C} quarantine
   * ({@code PITR-04}, {@code S-004}).
   */
  DecodedSlab readSlabPayloadForTier4Recovery(long sourceBlockId, LcpCorruptionException trigger)
      throws IOException {
    Objects.requireNonNull(trigger, "trigger");
    synchronized (ioLock) {
      ensureOpen();
      BlockLocation loc = locations.get(sourceBlockId);
      if (loc == null) {
        loc = corruptSlabLocations.get(sourceBlockId);
      }
      if (loc == null) {
        throw new LcpCorruptionException("Missing sourceBlockId in pool: " + sourceBlockId, trigger);
      }
      byte[] raw = new byte[loc.alignedLength()];
      int read;
      if (loc.segmentId() == activeSegmentId && activeWriteChannel != null) {
        read = readFully(activeWriteChannel, ByteBuffer.wrap(raw), loc.fileOffset());
      } else {
        Path p = segmentPath(poolDir, loc.segmentId());
        if (!Files.exists(p)) {
          throw new LcpCorruptionException("Missing pool segment file: " + p, trigger);
        }
        segmentOpenCount++;
        try (FileChannel ch = FileChannel.open(p, StandardOpenOption.READ)) {
          read = readFully(ch, ByteBuffer.wrap(raw), loc.fileOffset());
        }
      }
      diskReadCount++;
      diskBytesRead += read;
      if (read < LcpArchiveFormat.SLAB_HEADER_BYTES) {
        throw new LcpCorruptionException("Truncated slab during Tier 4 recovery", trigger);
      }
      int payloadLen = loc.payloadLength();
      if (payloadLen < 1 || LcpArchiveFormat.SLAB_HEADER_BYTES + payloadLen > read) {
        throw new LcpCorruptionException("Invalid payloadLen during Tier 4 recovery", trigger);
      }
      byte[] payload =
          Arrays.copyOfRange(
              raw,
              LcpArchiveFormat.SLAB_HEADER_BYTES,
              LcpArchiveFormat.SLAB_HEADER_BYTES + payloadLen);
      return new DecodedSlab(
          loc.sourceBlockId(),
          loc.layerId(),
          loc.codecKind(),
          loc.anchorBlockId(),
          loc.dictEpochId(),
          loc.contentHash64(),
          payload);
    }
  }

  /** Reads and verifies a slab directly at a physical {@code (segmentId, offset, alignedLength)}. */
  public DecodedSlab readSlabAt(
      int segmentId, long fileOffset, int alignedLength, long expectedBlockId) throws IOException {
    synchronized (ioLock) {
      return readSlabAtLocked(segmentId, fileOffset, alignedLength, expectedBlockId);
    }
  }

  private DecodedSlab readSlabAtLocked(
      int segmentId, long fileOffset, int alignedLength, long expectedBlockId) throws IOException {
    ensureOpen();
    if (segmentId == activeSegmentId && activeWriteChannel != null) {
      return readSlabFromChannelLocked(
          activeWriteChannel, segmentId, fileOffset, alignedLength, expectedBlockId);
    }
    Path p = segmentPath(poolDir, segmentId);
    if (!Files.exists(p)) {
      throw new LcpCorruptionException("Missing pool segment file: " + p);
    }
    segmentOpenCount++;
    try (FileChannel ch = FileChannel.open(p, StandardOpenOption.READ)) {
      return readSlabFromChannelLocked(ch, segmentId, fileOffset, alignedLength, expectedBlockId);
    }
  }

  private DecodedSlab readSlabFromChannelLocked(
      FileChannel ch, int segmentId, long fileOffset, int alignedLength, long expectedBlockId)
      throws IOException {
    if (alignedLength < LcpArchiveFormat.SLAB_HEADER_BYTES
        || alignedLength > LcpArchiveFormat.alignSlabSize(
            LcpArchiveFormat.SLAB_HEADER_BYTES + LcpArchiveFormat.MAX_SLAB_BYTES)) {
      throw new LcpCorruptionException("Invalid slab alignedLength: " + alignedLength);
    }
    byte[] raw = new byte[alignedLength];
    int read = readFully(ch, ByteBuffer.wrap(raw), fileOffset);
    diskReadCount++;
    diskBytesRead += read;
    if (read < LcpArchiveFormat.SLAB_HEADER_BYTES) {
      throw new LcpCorruptionException(
          "Truncated slab read at seg=" + segmentId + " off=" + fileOffset);
    }
    DecodedSlab decoded = parseAndVerifySlabBytes(raw, 0, read);
    if (expectedBlockId > 0L && decoded.sourceBlockId() != expectedBlockId) {
      throw new LcpCorruptionException(
          "Slab sourceBlockId mismatch: expected "
              + expectedBlockId
              + ", got "
              + decoded.sourceBlockId());
    }
    return decoded;
  }

  private static BlockLocation parseHeaderWithoutCrcForTier4(
      byte[] raw, int off, int availableLen, int segId) {
    if (availableLen < LcpArchiveFormat.SLAB_HEADER_BYTES) {
      return null;
    }
    ByteBuffer bb = ByteBuffer.wrap(raw, off, availableLen).order(ByteOrder.LITTLE_ENDIAN);
    int magic = bb.getInt();
    int version = bb.getShort() & 0xFFFF;
    if (magic != LcpArchiveFormat.SLAB_MAGIC || version != LcpArchiveFormat.FORMAT_VERSION) {
      return null;
    }
    int layerId = bb.get() & 0xFF;
    int codecKind = bb.get() & 0xFF;
    long sourceBlockId = bb.getLong();
    long contentHash64 = bb.getLong();
    long anchorBlockId = bb.getLong();
    int dictEpochId = bb.getInt();
    int payloadLen = bb.getInt();
    bb.getInt(); // storedCrc
    int reserved0 = bb.getInt();
    if (reserved0 != 0
        || sourceBlockId <= 0L
        || payloadLen < 1
        || payloadLen > LcpArchiveFormat.MAX_SLAB_BYTES
        || LcpArchiveFormat.SLAB_HEADER_BYTES + payloadLen > availableLen) {
      return null;
    }
    int aligned =
        LcpArchiveFormat.alignSlabSize(LcpArchiveFormat.SLAB_HEADER_BYTES + payloadLen);
    return new BlockLocation(
        sourceBlockId,
        segId,
        off,
        aligned,
        payloadLen,
        layerId,
        codecKind,
        anchorBlockId,
        dictEpochId,
        contentHash64);
  }

  static DecodedSlab parseAndVerifySlabBytes(byte[] raw, int off, int availableLen)
      throws LcpCorruptionException {
    if (availableLen < LcpArchiveFormat.SLAB_HEADER_BYTES) {
      throw new LcpCorruptionException("Slab buffer shorter than 48 B header");
    }
    ByteBuffer bb = ByteBuffer.wrap(raw, off, availableLen).order(ByteOrder.LITTLE_ENDIAN);
    int magic = bb.getInt();
    if (magic != LcpArchiveFormat.SLAB_MAGIC) {
      throw new LcpCorruptionException("Invalid LCPB slab magic: 0x" + Integer.toHexString(magic));
    }
    int version = bb.getShort() & 0xFFFF;
    if (version != LcpArchiveFormat.FORMAT_VERSION) {
      throw new LcpCorruptionException("Unsupported LCP slab formatVersion: " + version);
    }
    int layerId = bb.get() & 0xFF;
    int codecKind = bb.get() & 0xFF;
    long sourceBlockId = bb.getLong();
    long contentHash64 = bb.getLong();
    long anchorBlockId = bb.getLong();
    int dictEpochId = bb.getInt();
    int payloadLen = bb.getInt();
    int storedCrc = bb.getInt();
    int reserved0 = bb.getInt();
    if (reserved0 != 0) {
      throw new LcpCorruptionException("Non-zero reserved0 in LCPB slab header: " + reserved0);
    }
    if (payloadLen < 1
        || payloadLen > LcpArchiveFormat.MAX_SLAB_BYTES
        || LcpArchiveFormat.SLAB_HEADER_BYTES + payloadLen > availableLen) {
      throw new LcpCorruptionException("Invalid LCPB payloadLen: " + payloadLen);
    }
    int computedCrc =
        LcpArchiveFormat.crc32c(
            raw, off, 0x28, raw, off + LcpArchiveFormat.SLAB_HEADER_BYTES, payloadLen);
    if (computedCrc != storedCrc) {
      throw new LcpCorruptionException(
          "CRC-32C mismatch on LCPB slab sourceBlockId="
              + sourceBlockId
              + " expected=0x"
              + Integer.toHexString(storedCrc)
              + " actual=0x"
              + Integer.toHexString(computedCrc));
    }
    byte[] payload = Arrays.copyOfRange(
        raw,
        off + LcpArchiveFormat.SLAB_HEADER_BYTES,
        off + LcpArchiveFormat.SLAB_HEADER_BYTES + payloadLen);
    return new DecodedSlab(
        sourceBlockId, layerId, codecKind, anchorBlockId, dictEpochId, contentHash64, payload);
  }

  /**
   * Tier 3 recovery: scans all {@code seg-*.lcpb} files at {@code 256 B} stride for valid
   * {@code "LCPB"} headers and passing {@code CRC-32C} payloads ({@code PITR-04}).
   */
  public static ReverseScanReport reverseScanSegments(Path poolDir) throws IOException {
    List<Integer> segIds = listSegmentIds(poolDir);
    Map<Long, BlockLocation> recovered = new HashMap<>();
    int valid = 0;
    int corrupt = 0;
    for (int segId : segIds) {
      Path segPath = segmentPath(poolDir, segId);
      byte[] bytes = Files.readAllBytes(segPath);
      int pos = 0;
      while (pos + LcpArchiveFormat.SLAB_HEADER_BYTES <= bytes.length) {
        int magic =
            (bytes[pos] & 0xFF)
                | ((bytes[pos + 1] & 0xFF) << 8)
                | ((bytes[pos + 2] & 0xFF) << 16)
                | ((bytes[pos + 3] & 0xFF) << 24);
        if (magic != LcpArchiveFormat.SLAB_MAGIC) {
          pos += LcpArchiveFormat.SLAB_ALIGNMENT;
          continue;
        }
        try {
          DecodedSlab slab = parseAndVerifySlabBytes(bytes, pos, bytes.length - pos);
          int aligned =
              LcpArchiveFormat.alignSlabSize(
                  LcpArchiveFormat.SLAB_HEADER_BYTES + slab.payload().length);
          BlockLocation loc =
              new BlockLocation(
                  slab.sourceBlockId(),
                  segId,
                  pos,
                  aligned,
                  slab.payload().length,
                  slab.layerId(),
                  slab.codecKind(),
                  slab.anchorBlockId(),
                  slab.dictEpochId(),
                  slab.contentHash64());
          recovered.put(slab.sourceBlockId(), loc);
          valid++;
          pos += aligned;
        } catch (LcpCorruptionException ex) {
          corrupt++;
          pos += LcpArchiveFormat.SLAB_ALIGNMENT;
        }
      }
    }
    return new ReverseScanReport(recovered, valid, corrupt, segIds.size());
  }

  /**
   * Rewrites live blocks from a set of source segments into a fresh compacted segment via atomic
   * sibling write, updating the pool directory in memory before removing obsolete segments
   * ({@code PITR-06}).
   */
  public int rewriteLiveBlocksToFreshSegment(
      Set<Integer> sourceSegmentIds, Set<Long> liveBlockIds, long maxBytesPerSecond)
      throws IOException {
    synchronized (ioLock) {
      return rewriteLiveBlocksToFreshSegmentLocked(
          sourceSegmentIds, liveBlockIds, maxBytesPerSecond);
    }
  }

  private int rewriteLiveBlocksToFreshSegmentLocked(
      Set<Integer> sourceSegmentIds, Set<Long> liveBlockIds, long maxBytesPerSecond)
      throws IOException {
    ensureOpen();
    flush();
    int newSegId = Math.max(activeSegmentId + 1, nextAvailableSegmentId());
    Path targetSeg = segmentPath(poolDir, newSegId);
    Path tmpSeg = targetSeg.resolveSibling(targetSeg.getFileName() + ".compact.tmp");
    Map<Long, BlockLocation> relocated = new HashMap<>();
    Map<Long, BlockLocation> newParityLocs = new HashMap<>();
    Map<Long, Long> newParityByMember = new HashMap<>();
    PendingStripe[] compactStripes = {
      new PendingStripe(), new PendingStripe(), new PendingStripe(), new PendingStripe()
    };
    int copied = 0;
    long startNanos = System.nanoTime();
    long writtenBytes = 0L;

    try {
      try (FileChannel out =
          FileChannel.open(
              tmpSeg,
              StandardOpenOption.CREATE_NEW,
              StandardOpenOption.WRITE,
              StandardOpenOption.TRUNCATE_EXISTING)) {
        long outOff = 0L;
        Map<Integer, List<BlockLocation>> bySegment = new TreeMap<>();
        for (long blockId : liveBlockIds) {
          BlockLocation loc = locations.get(blockId);
          if (loc != null && sourceSegmentIds.contains(loc.segmentId())) {
            bySegment.computeIfAbsent(loc.segmentId(), ignored -> new ArrayList<>()).add(loc);
          }
        }
        for (Map.Entry<Integer, List<BlockLocation>> segEntry : bySegment.entrySet()) {
          int segId = segEntry.getKey();
          List<BlockLocation> segLocs = segEntry.getValue();
          segLocs.sort(Comparator.comparingLong(BlockLocation::fileOffset));
          boolean useActive = segId == activeSegmentId && activeWriteChannel != null;
          FileChannel owned = null;
          try {
            FileChannel srcCh;
            if (useActive) {
              srcCh = activeWriteChannel;
            } else {
              Path srcPath = segmentPath(poolDir, segId);
              if (!Files.exists(srcPath)) {
                throw new LcpCorruptionException("Missing pool segment file: " + srcPath);
              }
              segmentOpenCount++;
              owned = FileChannel.open(srcPath, StandardOpenOption.READ);
              srcCh = owned;
            }
            for (BlockLocation loc : segLocs) {
              DecodedSlab slab;
              try {
                slab =
                    readSlabFromChannelLocked(
                        srcCh, segId, loc.fileOffset(), loc.alignedLength(), loc.sourceBlockId());
              } catch (LcpCorruptionException ex) {
                DecodedSlab healed = tryReconstructFromParityLocked(loc.sourceBlockId(), ex);
                if (healed == null) {
                  throw ex;
                }
                slab = healed;
              }
              int aligned =
                  LcpArchiveFormat.alignSlabSize(
                      LcpArchiveFormat.SLAB_HEADER_BYTES + slab.payload().length);
              byte[] frame =
                  buildSlabFrame(
                      slab.sourceBlockId(),
                      slab.layerId(),
                      slab.codecKind(),
                      slab.anchorBlockId(),
                      slab.dictEpochId(),
                      slab.contentHash64(),
                      slab.payload(),
                      aligned);
              writeFully(out, ByteBuffer.wrap(frame), outOff);
              relocated.put(
                  slab.sourceBlockId(),
                  new BlockLocation(
                      slab.sourceBlockId(),
                      newSegId,
                      outOff,
                      aligned,
                      slab.payload().length,
                      slab.layerId(),
                      slab.codecKind(),
                      slab.anchorBlockId(),
                      slab.dictEpochId(),
                      slab.contentHash64()));
              outOff += aligned;
              writtenBytes += aligned;
              copied++;
              if (slab.codecKind() != LcpArchiveFormat.CODEC_PARITY_XOR
                  && slab.payload().length <= LcpArchiveFormat.MAX_SLAB_BYTES / 2) {
                byte[] pl = slab.payload();
                PendingStripe cs = compactStripes[paritySizeBucket(pl.length)];
                if (cs.xorBuf.length < pl.length) {
                  cs.xorBuf = Arrays.copyOf(cs.xorBuf, pl.length);
                }
                for (int i = 0; i < pl.length; i++) {
                  cs.xorBuf[i] ^= pl[i];
                }
                cs.maxLen = Math.max(cs.maxLen, pl.length);
                cs.members.add(
                    new StripeMember(
                        slab.sourceBlockId(),
                        slab.layerId(),
                        slab.codecKind(),
                        slab.anchorBlockId(),
                        slab.dictEpochId(),
                        slab.contentHash64(),
                        pl.length));
                if (cs.members.size() >= LcpArchiveFormat.DEFAULT_PARITY_STRIPE_K) {
                  byte[] parityPayload =
                      encodeParityStripePayload(cs.members, cs.xorBuf, cs.maxLen);
                  long parityId = nextSourceBlockId++;
                  LcpArchiveFormat.Hash128 ph =
                      LcpArchiveFormat.contentHash128(
                          LcpArchiveFormat.LAYER_VOXEL,
                          LcpArchiveFormat.CODEC_PARITY_XOR,
                          0L,
                          0,
                          parityPayload);
                  int pAligned =
                      LcpArchiveFormat.alignSlabSize(
                          LcpArchiveFormat.SLAB_HEADER_BYTES + parityPayload.length);
                  byte[] pFrame =
                      buildSlabFrame(
                          parityId,
                          LcpArchiveFormat.LAYER_VOXEL,
                          LcpArchiveFormat.CODEC_PARITY_XOR,
                          0L,
                          0,
                          ph.hi(),
                          parityPayload,
                          pAligned);
                  writeFully(out, ByteBuffer.wrap(pFrame), outOff);
                  BlockLocation pLoc =
                      new BlockLocation(
                          parityId,
                          newSegId,
                          outOff,
                          pAligned,
                          parityPayload.length,
                          LcpArchiveFormat.LAYER_VOXEL,
                          LcpArchiveFormat.CODEC_PARITY_XOR,
                          0L,
                          0,
                          ph.hi());
                  newParityLocs.put(parityId, pLoc);
                  for (StripeMember m : cs.members) {
                    newParityByMember.put(m.sourceBlockId(), parityId);
                  }
                  outOff += pAligned;
                  writtenBytes += pAligned;
                  cs.clear();
                }
              }
              paceCompactionWrite(writtenBytes, startNanos, maxBytesPerSecond);
            }
          } finally {
            if (owned != null) {
              owned.close();
            }
          }
        }
        out.force(true);
      }
      if (copied > 0) {
        Files.move(
            tmpSeg,
            targetSeg,
            java.nio.file.StandardCopyOption.REPLACE_EXISTING,
            java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        for (Map.Entry<Long, BlockLocation> entry : relocated.entrySet()) {
          locations.put(entry.getKey(), entry.getValue());
        }
        parityLocations.putAll(newParityLocs);
        parityBlockIdByMemberId.putAll(newParityByMember);
      } else {
        Files.deleteIfExists(tmpSeg);
      }
    } finally {
      Files.deleteIfExists(tmpSeg);
    }

    // Remove retired segment files after atomic swap and prune dead directory entries.
    boolean activeRetired = sourceSegmentIds.contains(activeSegmentId);
    if (activeRetired) {
      for (PendingStripe ps : pendingStripes) {
        ps.clear();
      }
      openActiveSegment(newSegId + 1);
    }
    for (int oldSegId : sourceSegmentIds) {
      Files.deleteIfExists(segmentPath(poolDir, oldSegId));
    }
    List<Long> deadParityIds = new ArrayList<>();
    for (BlockLocation pLoc : parityLocations.values()) {
      if (sourceSegmentIds.contains(pLoc.segmentId())) {
        deadParityIds.add(pLoc.sourceBlockId());
      }
    }
    for (long deadPid : deadParityIds) {
      parityLocations.remove(deadPid);
    }
    if (!deadParityIds.isEmpty()) {
      Set<Long> deadParitySet = new java.util.HashSet<>(deadParityIds);
      parityBlockIdByMemberId.entrySet().removeIf(e -> deadParitySet.contains(e.getValue()));
    }
    // Remove dead block locations pointing at retired segments.
    List<Long> deadIds = new ArrayList<>();
    for (BlockLocation loc : locations.values()) {
      if (sourceSegmentIds.contains(loc.segmentId())) {
        deadIds.add(loc.sourceBlockId());
      }
    }
    for (long deadId : deadIds) {
      BlockLocation removed = locations.remove(deadId);
      if (removed != null) {
        List<Long> bucket = hashIndex.get(removed.contentHash64());
        if (bucket != null) {
          bucket.remove(deadId);
          if (bucket.isEmpty()) {
            hashIndex.remove(removed.contentHash64());
          }
        }
        ContentKey128 k128 = blockIdToKey128.remove(deadId);
        if (k128 != null) {
          contentKey128Index.remove(k128, deadId);
        }
      }
    }
    return copied;
  }

  private static void paceCompactionWrite(
      long writtenBytes, long startNanos, long maxBytesPerSecond) {
    if (maxBytesPerSecond <= 0L) {
      return;
    }
    long expectedNanos = (writtenBytes * 1_000_000_000L) / maxBytesPerSecond;
    long elapsedNanos = System.nanoTime() - startNanos;
    long sleepNanos = expectedNanos - elapsedNanos;
    if (sleepNanos > 1_000_000L) {
      try {
        Thread.sleep(sleepNanos / 1_000_000L, (int) (sleepNanos % 1_000_000L));
      } catch (InterruptedException ex) {
        Thread.currentThread().interrupt();
      }
    }
  }

  private int nextAvailableSegmentId() throws IOException {
    List<Integer> ids = listSegmentIds(poolDir);
    return ids.isEmpty() ? 1 : ids.get(ids.size() - 1) + 1;
  }

  public void flush() throws IOException {
    synchronized (ioLock) {
      ensureOpen();
      if (activeWriteChannel != null && pendingUnflushedBytes > 0) {
        activeWriteChannel.force(false);
        pendingUnflushedBytes = 0;
      }
    }
  }

  public Path poolDir() {
    return poolDir;
  }

  public BlockLocation locationOf(long sourceBlockId) {
    synchronized (ioLock) {
      return locations.get(sourceBlockId);
    }
  }

  public Map<Long, BlockLocation> allLocations() {
    synchronized (ioLock) {
      return Collections.unmodifiableMap(new HashMap<>(locations));
    }
  }

  public long dedupHits() {
    synchronized (ioLock) {
      return dedupHits;
    }
  }

  public long hashCollisionsAvoided() {
    synchronized (ioLock) {
      return hashCollisionsAvoided;
    }
  }

  public long diskReadCount() {
    synchronized (ioLock) {
      return diskReadCount;
    }
  }

  public long diskBytesRead() {
    synchronized (ioLock) {
      return diskBytesRead;
    }
  }

  public long segmentOpenCount() {
    synchronized (ioLock) {
      return segmentOpenCount;
    }
  }

  /** Returns total single-slab corruptions transparently healed via XOR erasure parity stripes. */
  public long parityRepairs() {
    synchronized (ioLock) {
      return parityRepairs;
    }
  }

  /** Returns the count of indexed {@code CODEC_PARITY_XOR} erasure stripe slabs in the pool. */
  public int parityStripeCount() {
    synchronized (ioLock) {
      return parityLocations.size();
    }
  }

  /** Returns a snapshot of all data block IDs currently protected by XOR parity stripes. */
  public List<Long> allParityProtectedMemberIds() {
    synchronized (ioLock) {
      return new ArrayList<>(parityBlockIdByMemberId.keySet());
    }
  }

  private void recordDataSlabForParityLocked(
      long sourceBlockId,
      int layerId,
      int codecKind,
      long anchorBlockId,
      int dictEpochId,
      long contentHash64,
      byte[] payload)
      throws IOException {
    synchronized (ioLock) {
      if (payload.length > LcpArchiveFormat.MAX_SLAB_BYTES / 2) {
        return;
      }
      PendingStripe stripe = pendingStripes[paritySizeBucket(payload.length)];
      if (stripe.xorBuf.length < payload.length) {
        stripe.xorBuf = Arrays.copyOf(stripe.xorBuf, payload.length);
      }
      for (int i = 0; i < payload.length; i++) {
        stripe.xorBuf[i] ^= payload[i];
      }
      if (payload.length > stripe.maxLen) {
        stripe.maxLen = payload.length;
      }
      stripe.members.add(
          new StripeMember(
              sourceBlockId,
              layerId,
              codecKind,
              anchorBlockId,
              dictEpochId,
              contentHash64,
              payload.length));
      if (stripe.members.size() >= LcpArchiveFormat.DEFAULT_PARITY_STRIPE_K) {
        emitPendingParitySlabLocked(stripe);
      }
    }
  }

  private void emitPendingParitySlabLocked(PendingStripe stripe) throws IOException {
    synchronized (ioLock) {
      if (stripe.members.size() < 2) {
        stripe.clear();
        return;
      }
      byte[] parityPayload =
          encodeParityStripePayload(stripe.members, stripe.xorBuf, stripe.maxLen);
      int alignedLen =
          LcpArchiveFormat.alignSlabSize(LcpArchiveFormat.SLAB_HEADER_BYTES + parityPayload.length);
      if (activeWriteOffset + alignedLen > segmentMaxBytes && activeWriteOffset > 0L) {
        openActiveSegment(activeSegmentId + 1);
      }
      long parityId = nextSourceBlockId++;
      LcpArchiveFormat.Hash128 h128 =
          LcpArchiveFormat.contentHash128(
              LcpArchiveFormat.LAYER_VOXEL,
              LcpArchiveFormat.CODEC_PARITY_XOR,
              0L,
              0,
              parityPayload);
      byte[] frame =
          buildSlabFrame(
              parityId,
              LcpArchiveFormat.LAYER_VOXEL,
              LcpArchiveFormat.CODEC_PARITY_XOR,
              0L,
              0,
              h128.hi(),
              parityPayload,
              alignedLen);
      long offset = activeWriteOffset;
      writeFully(activeWriteChannel, ByteBuffer.wrap(frame), offset);
      activeWriteOffset += alignedLen;
      pendingUnflushedBytes += alignedLen;
      if (pendingUnflushedBytes >= flushBatchBytes) {
        activeWriteChannel.force(false);
        pendingUnflushedBytes = 0;
      }
      BlockLocation pLoc =
          new BlockLocation(
              parityId,
              activeSegmentId,
              offset,
              alignedLen,
              parityPayload.length,
              LcpArchiveFormat.LAYER_VOXEL,
              LcpArchiveFormat.CODEC_PARITY_XOR,
              0L,
              0,
              h128.hi());
      parityLocations.put(parityId, pLoc);
      for (StripeMember m : stripe.members) {
        parityBlockIdByMemberId.put(m.sourceBlockId(), parityId);
      }
      stripe.clear();
    }
  }

  private void registerParityLocationLocked(BlockLocation pLoc, byte[] parityPayload)
      throws LcpCorruptionException {
    synchronized (ioLock) {
      ParsedParityStripe stripe = parseParityStripe(parityPayload);
      parityLocations.put(pLoc.sourceBlockId(), pLoc);
      for (StripeMember m : stripe.members()) {
        parityBlockIdByMemberId.put(m.sourceBlockId(), pLoc.sourceBlockId());
      }
    }
  }

  private DecodedSlab tryReconstructFromParityLocked(
      long missingBlockId, LcpCorruptionException trigger) throws IOException {
    synchronized (ioLock) {
      if (reconstructingParity) {
        return null;
      }
      Long parityId = parityBlockIdByMemberId.get(missingBlockId);
      if (parityId == null) {
        return null;
      }
      BlockLocation pLoc = parityLocations.get(parityId);
      if (pLoc == null) {
        return null;
      }
      reconstructingParity = true;
      try {
        DecodedSlab paritySlab =
            readSlabAtLocked(pLoc.segmentId(), pLoc.fileOffset(), pLoc.alignedLength(), parityId);
        if (paritySlab.codecKind() != LcpArchiveFormat.CODEC_PARITY_XOR) {
          return null;
        }
        byte[] raw = paritySlab.payload();
        ParsedParityStripe stripe = parseParityStripe(raw);
        List<StripeMember> members = stripe.members();
        int headerBytes = stripe.xorOffset();
        int maxPayloadLen = stripe.maxPayloadLen();
        if (maxPayloadLen < 0 || headerBytes + maxPayloadLen != raw.length) {
          return null;
        }
        StripeMember target = null;
        for (StripeMember m : members) {
          if (m.sourceBlockId() == missingBlockId) {
            target = m;
            break;
          }
        }
        if (target == null || target.payloadLen() < 0 || target.payloadLen() > maxPayloadLen) {
          return null;
        }
        byte[] acc = Arrays.copyOfRange(raw, headerBytes, headerBytes + maxPayloadLen);
        for (StripeMember m : members) {
          if (m.sourceBlockId() == missingBlockId) {
            continue;
          }
          BlockLocation mLoc = locations.get(m.sourceBlockId());
          if (mLoc == null) {
            return null;
          }
          DecodedSlab peer =
              readSlabAtLocked(
                  mLoc.segmentId(), mLoc.fileOffset(), mLoc.alignedLength(), m.sourceBlockId());
          byte[] peerBytes = peer.payload();
          if (peerBytes.length != m.payloadLen()) {
            return null;
          }
          for (int i = 0; i < peerBytes.length; i++) {
            acc[i] ^= peerBytes[i];
          }
        }
        byte[] recovered = Arrays.copyOf(acc, target.payloadLen());
        LcpArchiveFormat.Hash128 check =
            LcpArchiveFormat.contentHash128(
                target.layerId(),
                target.codecKind(),
                target.anchorBlockId(),
                target.dictEpochId(),
                recovered);
        if (check.hi() != target.contentHash64()) {
          return null;
        }
        parityRepairs++;
        return new DecodedSlab(
            target.sourceBlockId(),
            target.layerId(),
            target.codecKind(),
            target.anchorBlockId(),
            target.dictEpochId(),
            target.contentHash64(),
            recovered);
      } catch (LcpCorruptionException secondary) {
        trigger.addSuppressed(secondary);
        return null;
      } finally {
        reconstructingParity = false;
      }
    }
  }

  private static byte[] encodeParityStripePayload(
      List<StripeMember> members, byte[] xorBuf, int maxPayloadLen) {
    ByteArrayOutputStream out =
        new ByteArrayOutputStream(16 + members.size() * 18 + Math.max(0, maxPayloadLen));
    out.write(PARITY_WIRE_VERSION_V2);
    out.write(members.size());
    LcpArchiveFormat.writeVarInt(out, maxPayloadLen);
    long prevBlockId = 0L;
    for (StripeMember m : members) {
      LcpArchiveFormat.writeZigZagVarLong(out, m.sourceBlockId() - prevBlockId);
      prevBlockId = m.sourceBlockId();
      out.write(((m.layerId() & 0x0F) << 4) | (m.codecKind() & 0x0F));
      LcpArchiveFormat.writeVarLong(out, m.anchorBlockId());
      LcpArchiveFormat.writeZigZagVarInt(out, m.dictEpochId());
      LcpArchiveFormat.writeVarInt(out, m.payloadLen());
      LcpArchiveFormat.writeLeLong(out, m.contentHash64());
    }
    if (maxPayloadLen > 0) {
      out.write(xorBuf, 0, maxPayloadLen);
    }
    return out.toByteArray();
  }

  private static ParsedParityStripe parseParityStripe(byte[] payload) throws LcpCorruptionException {
    if (payload == null || payload.length < 3) {
      throw new LcpCorruptionException("Truncated CODEC_PARITY_XOR header");
    }
    ByteBuffer bb = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN);
    int ver = bb.get() & 0xFF;
    int count = bb.get() & 0xFF;
    if (count < 2 || count > 64) {
      throw new LcpCorruptionException("Invalid CODEC_PARITY_XOR stripe member count: " + count);
    }
    if (ver == PARITY_WIRE_VERSION) {
      if (payload.length < 6) {
        throw new LcpCorruptionException("Truncated CODEC_PARITY_XOR v1 header");
      }
      int maxPayloadLen = bb.getInt();
      if (maxPayloadLen < 0) {
        throw new LcpCorruptionException("Invalid CODEC_PARITY_XOR v1 maxPayloadLen");
      }
      int headerBytes = 6 + count * PARITY_MEMBER_BYTES;
      if (payload.length != headerBytes + maxPayloadLen) {
        throw new LcpCorruptionException("Truncated CODEC_PARITY_XOR v1 stripe payload");
      }
      List<StripeMember> members = new ArrayList<>(count);
      for (int i = 0; i < count; i++) {
        long blockId = bb.getLong();
        int layerId = bb.get() & 0xFF;
        int codecKind = bb.get() & 0xFF;
        long anchorId = bb.getLong();
        int dictEpochId = bb.getInt();
        long contentHash64 = bb.getLong();
        int payloadLen = bb.getInt();
        members.add(
            new StripeMember(
                blockId, layerId, codecKind, anchorId, dictEpochId, contentHash64, payloadLen));
      }
      return new ParsedParityStripe(members, headerBytes, maxPayloadLen);
    }
    if (ver == PARITY_WIRE_VERSION_V2) {
      int maxPayloadLen = LcpArchiveFormat.readVarInt(bb);
      if (maxPayloadLen < 0) {
        throw new LcpCorruptionException("Invalid CODEC_PARITY_XOR v2 maxPayloadLen");
      }
      List<StripeMember> members = new ArrayList<>(count);
      long prevBlockId = 0L;
      for (int i = 0; i < count; i++) {
        long blockId = prevBlockId + LcpArchiveFormat.readZigZagVarLong(bb);
        prevBlockId = blockId;
        if (!bb.hasRemaining()) {
          throw new LcpCorruptionException("Truncated CODEC_PARITY_XOR v2 member header");
        }
        int packedLc = bb.get() & 0xFF;
        int layerId = (packedLc >>> 4) & 0x0F;
        int codecKind = packedLc & 0x0F;
        long anchorId = LcpArchiveFormat.readVarLong(bb);
        int dictEpochId = LcpArchiveFormat.readZigZagVarInt(bb);
        int payloadLen = LcpArchiveFormat.readVarInt(bb);
        if (blockId <= 0L
            || anchorId < 0L
            || payloadLen < 0
            || payloadLen > maxPayloadLen
            || bb.remaining() < 8) {
          throw new LcpCorruptionException("Corrupt CODEC_PARITY_XOR v2 member bounds");
        }
        long contentHash64 = bb.getLong();
        members.add(
            new StripeMember(
                blockId, layerId, codecKind, anchorId, dictEpochId, contentHash64, payloadLen));
      }
      int headerBytes = bb.position();
      if (payload.length != headerBytes + maxPayloadLen) {
        throw new LcpCorruptionException("Truncated CODEC_PARITY_XOR v2 stripe payload");
      }
      return new ParsedParityStripe(members, headerBytes, maxPayloadLen);
    }
    throw new LcpCorruptionException("Unsupported CODEC_PARITY_XOR version: " + ver);
  }

  public void resetIoStats() {
    synchronized (ioLock) {
      diskReadCount = 0L;
      diskBytesRead = 0L;
      segmentOpenCount = 0L;
    }
  }

  public long totalPoolBytes() throws IOException {
    long total = 0L;
    for (int segId : listSegmentIds(poolDir)) {
      Path p = segmentPath(poolDir, segId);
      if (Files.exists(p)) {
        total += Files.size(p);
      }
    }
    return total;
  }

  public static Path segmentPath(Path poolDir, int segId) {
    return poolDir.resolve(String.format(java.util.Locale.ROOT, "seg-%06d.lcpb", segId));
  }

  public static List<Integer> listSegmentIds(Path poolDir) throws IOException {
    if (!Files.exists(poolDir)) {
      return List.of();
    }
    List<Integer> ids = new ArrayList<>();
    try (Stream<Path> stream = Files.list(poolDir)) {
      stream.forEach(
          p -> {
            Matcher m = SEG_FILE_PATTERN.matcher(p.getFileName().toString());
            if (m.matches()) {
              ids.add(Integer.parseInt(m.group(1)));
            }
          });
    }
    Collections.sort(ids);
    return ids;
  }

  int openReadChannelCount() {
    return 0;
  }

  private static void writeFully(FileChannel ch, ByteBuffer src, long position) throws IOException {
    long pos = position;
    while (src.hasRemaining()) {
      int n = ch.write(src, pos);
      if (n <= 0) {
        throw new IOException("Zero-byte write to LCPB pool channel");
      }
      pos += n;
    }
  }

  private static int readFully(FileChannel ch, ByteBuffer dst, long position) throws IOException {
    long pos = position;
    int total = 0;
    while (dst.hasRemaining()) {
      int n = ch.read(dst, pos);
      if (n < 0) {
        break;
      }
      pos += n;
      total += n;
    }
    return total;
  }

  private void ensureOpen() throws IOException {
    if (closed) {
      throw new IOException("LcpSlabPool is closed");
    }
  }

  @Override
  public void close() throws IOException {
    synchronized (ioLock) {
      if (closed) {
        return;
      }
      closed = true;
      IOException firstError = null;
      if (activeWriteChannel != null) {
        try {
          if (pendingUnflushedBytes > 0) {
            activeWriteChannel.force(false);
            pendingUnflushedBytes = 0;
          }
        } catch (IOException ex) {
          firstError = ex;
        } finally {
          try {
            activeWriteChannel.close();
          } catch (IOException ex) {
            if (firstError == null) {
              firstError = ex;
            }
          }
          activeWriteChannel = null;
        }
      }
      if (firstError != null) {
        throw firstError;
      }
    }
  }
}
