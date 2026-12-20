package io.github.dailystruggle.anvil.audit;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauCorruptionException;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.SidecarMode;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Decoupled, rebuildable external sidecar index ({@code LCAX-1.0}, {@code audit/index/seg-*.lcax})
 * strictly isolated from immutable zero-injection {@code LCAU-1.0} data segments
 * ({@code goldleaf-ADR-055}, {@code AUDIT-03}).
 *
 * <p>Supports {@code O(1)} positioned single-chunk filter probing via a sorted {@code 6 B/entry}
 * {@code ChunkFilterDirectory} and {@code O(log A)} inverted {@code actorId -> localIdx[]} lookup
 * via {@code ActorToChunkIndex}. Header, directory, every chunk filter entry, actor index section,
 * and full-file trailer carry independent {@code CRC-32C} checksums so any corruption triggers
 * fail-closed fallback to immutable {@code LCAU} data slabs with {@code 0} lost events.</p>
 *
 * @governedBy goldleaf-ADR-055
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-011
 * @trace S-004
 */
public final class LcauSidecarIndex {

  static final int HEADER_SIZE = 32;
  private static final int SINGLE_PREAD_THRESHOLD = 4096;
  private static final int FILTER_INLINE_EXACT = 1;
  private static final int FILTER_BLOOM = 2;
  private static final int FILTER_EXACT_HASH = 3;
  private static final int INLINE_EXACT_THRESHOLD = 8;
  private static final int EMPTY_SLOT = -1;
  private static final int[] EMPTY_INT_ARRAY = new int[0];

  /** Per-chunk skip filter entry loaded from a verified {@code .lcax} sidecar file. */
  public record ChunkFilter(
      int chunkLocalIdx, int sectionYMask32, int filterKind, int param, int[] tableOrWords) {

    /**
     * Tests whether {@code (lx, y, lz)} may exist in this chunk. Guarantees zero false negatives;
     * {@link SidecarMode#EXACT_HASH} and inline exact lists also guarantee zero false positives.
     */
    public boolean mayContain(int lx, int y, int lz) {
      int secBit = Math.floorDiv(y, 16) + 8;
      if (secBit >= 0 && secBit < 32 && ((sectionYMask32 >>> secBit) & 1) == 0) {
        return false;
      }
      int key24 = LcauArchiveFormat.packChunkLocalPos24(lx, y, lz);
      if (filterKind == FILTER_INLINE_EXACT) {
        for (int v : tableOrWords) {
          if (v == key24) {
            return true;
          }
        }
        return false;
      }
      if (filterKind == FILTER_BLOOM) {
        int wordCount = tableOrWords.length / 2;
        if (wordCount <= 0) {
          return true;
        }
        long h = LcpArchiveFormat.mix64(key24 * 0x9E3779B97F4A7C15L);
        int block = (int) (Long.remainderUnsigned(h >>> 32, wordCount));
        long word =
            ((long) tableOrWords[block * 2] & 0xFFFFFFFFL)
                | (((long) tableOrWords[block * 2 + 1] & 0xFFFFFFFFL) << 32);
        long mask = bloomMaskForKey(h, param);
        return (word & mask) == mask;
      }
      if (filterKind == FILTER_EXACT_HASH) {
        int cap = tableOrWords.length;
        if (cap <= 0) {
          return false;
        }
        int mask = cap - 1;
        int slot = ((int) LcpArchiveFormat.mix64(key24)) & mask;
        for (int probe = 0; probe < cap; probe++) {
          int v = tableOrWords[slot];
          if (v == EMPTY_SLOT) {
            return false;
          }
          if (v == key24) {
            return true;
          }
          slot = (slot + 1) & mask;
        }
        return false;
      }
      return true;
    }
  }

  /** Verified loaded {@code .lcax} sidecar bound to one immutable {@code LCAU} segment. */
  public record SidecarSegment(
      long segmentId,
      SidecarMode mode,
      int boundDataSegCrc32c,
      Map<Integer, ChunkFilter> chunkFilters,
      Map<Integer, int[]> actorChunks) {}

  private record ParsedHeader(
      SidecarMode mode,
      int chunkCount,
      long segmentId,
      int boundDataSegCrc32c,
      int actorSectionOffset,
      int actorCount) {}

  private LcauSidecarIndex() {}

  /**
   * Deterministically encodes an {@code LCAX-1.0} direct-access sidecar byte payload from
   * per-chunk event lists bound to {@code boundDataSegCrc32c} (byte-identical across rebuilds,
   * {@code AUDIT-03}).
   */
  public static byte[] buildBytes(
      long segmentId,
      int boundDataSegCrc32c,
      SidecarMode mode,
      Map<Integer, List<AuditEvent>> eventsByChunkLocalIdx) {
    Objects.requireNonNull(mode, "mode");
    Objects.requireNonNull(eventsByChunkLocalIdx, "eventsByChunkLocalIdx");
    TreeMap<Integer, List<AuditEvent>> sorted = new TreeMap<>(eventsByChunkLocalIdx);
    int chunkCount = sorted.size();
    if (chunkCount > 1024) {
      throw new IllegalArgumentException("chunkCount exceeds 1024: " + chunkCount);
    }

    int[] chunkIdxs = new int[chunkCount];
    List<byte[]> framedEntries = new ArrayList<>(chunkCount);
    TreeMap<Integer, TreeSet<Integer>> actorToChunks = new TreeMap<>();

    int idx = 0;
    for (Map.Entry<Integer, List<AuditEvent>> e : sorted.entrySet()) {
      int chunkIdx = e.getKey();
      if (chunkIdx < 0 || chunkIdx > 1023) {
        throw new IllegalArgumentException("chunkLocalIdx out of range [0..1023]: " + chunkIdx);
      }
      chunkIdxs[idx++] = chunkIdx;
      List<AuditEvent> evs = e.getValue();
      int secMask = 0;
      TreeSet<Integer> uniquePos = new TreeSet<>();
      for (AuditEvent ev : evs) {
        int secBit = Math.floorDiv(ev.y(), 16) + 8;
        if (secBit >= 0 && secBit < 32) {
          secMask |= (1 << secBit);
        }
        uniquePos.add(LcauArchiveFormat.packChunkLocalPos24(ev.x() & 15, ev.y(), ev.z() & 15));
        actorToChunks.computeIfAbsent(ev.actorId(), ignored -> new TreeSet<>()).add(chunkIdx);
      }

      framedEntries.add(buildChunkFilterEntry(chunkIdx, secMask, uniquePos, mode));
    }

    return assembleSidecarBytes(segmentId, boundDataSegCrc32c, mode, chunkIdxs, framedEntries, actorToChunks);
  }

  /**
   * Zero-boxing SoA variant of {@link #buildBytes} producing byte-for-byte identical
   * {@code LCAX-1.0} sidecar bytes from primitive region-epoch SoA arrays.
   */
  public static byte[] buildBytesSoa(
      long segmentId,
      int boundDataSegCrc32c,
      SidecarMode mode,
      int[] activeLocalIdxs,
      int activeChunkCount,
      int[] chunkOffsets,
      int[] eventOrder,
      int[] xs,
      int[] ys,
      int[] zs,
      int[] actors) {
    Objects.requireNonNull(mode, "mode");
    if (activeChunkCount < 0 || activeChunkCount > 1024) {
      throw new IllegalArgumentException("chunkCount exceeds 1024: " + activeChunkCount);
    }
    int[] chunkIdxs = Arrays.copyOf(activeLocalIdxs, activeChunkCount);
    List<byte[]> framedEntries = new ArrayList<>(activeChunkCount);
    TreeMap<Integer, TreeSet<Integer>> actorToChunks = new TreeMap<>();

    for (int i = 0; i < activeChunkCount; i++) {
      int chunkIdx = chunkIdxs[i];
      if (chunkIdx < 0 || chunkIdx > 1023) {
        throw new IllegalArgumentException("chunkLocalIdx out of range [0..1023]: " + chunkIdx);
      }
      int start = chunkOffsets[i];
      int end = chunkOffsets[i + 1];
      int secMask = 0;
      TreeSet<Integer> uniquePos = new TreeSet<>();
      for (int p = start; p < end; p++) {
        int evIdx = eventOrder[p];
        int y = ys[evIdx];
        int secBit = Math.floorDiv(y, 16) + 8;
        if (secBit >= 0 && secBit < 32) {
          secMask |= (1 << secBit);
        }
        uniquePos.add(LcauArchiveFormat.packChunkLocalPos24(xs[evIdx] & 15, y, zs[evIdx] & 15));
        actorToChunks.computeIfAbsent(actors[evIdx], ignored -> new TreeSet<>()).add(chunkIdx);
      }
      framedEntries.add(buildChunkFilterEntry(chunkIdx, secMask, uniquePos, mode));
    }

    return assembleSidecarBytes(segmentId, boundDataSegCrc32c, mode, chunkIdxs, framedEntries, actorToChunks);
  }

  private static byte[] buildChunkFilterEntry(
      int chunkIdx, int secMask, TreeSet<Integer> uniquePos, SidecarMode mode) {
    ByteArrayOutputStream entryPayload = new ByteArrayOutputStream(64);
    writeLeUShort(entryPayload, chunkIdx);
    LcpArchiveFormat.writeLeInt(entryPayload, secMask);
    if (uniquePos.size() <= INLINE_EXACT_THRESHOLD) {
      entryPayload.write(FILTER_INLINE_EXACT);
      entryPayload.write(0);
      LcpArchiveFormat.writeLeInt(entryPayload, uniquePos.size());
      for (int key24 : uniquePos) {
        LcpArchiveFormat.writeLeInt(entryPayload, key24);
      }
    } else if (mode == SidecarMode.EXACT_HASH) {
      int cap = Integer.highestOneBit(Math.max(16, uniquePos.size() * 2 - 1)) << 1;
      int[] table = new int[cap];
      Arrays.fill(table, EMPTY_SLOT);
      int mask = cap - 1;
      for (int key24 : uniquePos) {
        int slot = ((int) LcpArchiveFormat.mix64(key24)) & mask;
        while (table[slot] != EMPTY_SLOT) {
          slot = (slot + 1) & mask;
        }
        table[slot] = key24;
      }
      entryPayload.write(FILTER_EXACT_HASH);
      entryPayload.write(0);
      LcpArchiveFormat.writeLeInt(entryPayload, cap);
      for (int v : table) {
        LcpArchiveFormat.writeLeInt(entryPayload, v);
      }
    } else {
      int bitsPerKey = Math.max(4, mode.bitsPerKey());
      int totalBits = Math.max(64, uniquePos.size() * bitsPerKey);
      int wordCount = Math.max(1, (totalBits + 63) / 64);
      int kHashes = Math.max(2, Math.min(6, (int) Math.round(bitsPerKey * 0.693)));
      long[] words = new long[wordCount];
      for (int key24 : uniquePos) {
        long h = LcpArchiveFormat.mix64(key24 * 0x9E3779B97F4A7C15L);
        int block = (int) (Long.remainderUnsigned(h >>> 32, wordCount));
        words[block] |= bloomMaskForKey(h, kHashes);
      }
      entryPayload.write(FILTER_BLOOM);
      entryPayload.write(kHashes & 0xFF);
      LcpArchiveFormat.writeLeInt(entryPayload, wordCount * 2);
      for (long w : words) {
        LcpArchiveFormat.writeLeInt(entryPayload, (int) (w & 0xFFFFFFFFL));
        LcpArchiveFormat.writeLeInt(entryPayload, (int) (w >>> 32));
      }
    }

    byte[] payloadBytes = entryPayload.toByteArray();
    int entryCrc = LcpArchiveFormat.crc32c(payloadBytes, 0, payloadBytes.length);
    byte[] framedEntry = new byte[4 + payloadBytes.length];
    putLeInt(framedEntry, 0, entryCrc);
    System.arraycopy(payloadBytes, 0, framedEntry, 4, payloadBytes.length);
    return framedEntry;
  }

  private static byte[] assembleSidecarBytes(
      long segmentId,
      int boundDataSegCrc32c,
      SidecarMode mode,
      int[] chunkIdxs,
      List<byte[]> framedEntries,
      TreeMap<Integer, TreeSet<Integer>> actorToChunks) {
    int chunkCount = chunkIdxs.length;
    // Compute exact section offsets.
    int dirPayloadLen = chunkCount * 6 + 4;
    int firstEntryOffset = HEADER_SIZE + dirPayloadLen + 4; // +4 for dirCrc32c
    int[] entryOffsets = new int[chunkCount + 1];
    int curOff = firstEntryOffset;
    for (int i = 0; i < chunkCount; i++) {
      entryOffsets[i] = curOff;
      curOff += framedEntries.get(i).length;
    }
    entryOffsets[chunkCount] = curOff;
    int actorSectionOffset = curOff;

    // Build sorted inverted ActorToChunkIndex payload.
    int actorCount = actorToChunks.size();
    ByteArrayOutputStream actorPayloadOut = new ByteArrayOutputStream(actorCount * 12 + 8);
    int relListOff = 0;
    for (Map.Entry<Integer, TreeSet<Integer>> ae : actorToChunks.entrySet()) {
      LcpArchiveFormat.writeLeInt(actorPayloadOut, ae.getKey());
      LcpArchiveFormat.writeLeInt(actorPayloadOut, relListOff);
      relListOff += ae.getValue().size() * 2;
    }
    LcpArchiveFormat.writeLeInt(actorPayloadOut, relListOff);
    for (TreeSet<Integer> cSet : actorToChunks.values()) {
      for (int cIdx : cSet) {
        writeLeUShort(actorPayloadOut, cIdx);
      }
    }
    byte[] actorPayload = actorPayloadOut.toByteArray();
    int actorSectionCrc = LcpArchiveFormat.crc32c(actorPayload, 0, actorPayload.length);

    // Build fixed 32-byte header with independent headerCrc32c.
    byte[] header = new byte[HEADER_SIZE];
    putLeInt(header, 0, LcauArchiveFormat.LCAX_MAGIC);
    header[4] = (byte) (LcauArchiveFormat.FORMAT_VERSION & 0xFF);
    header[5] = (byte) (mode.ordinal() & 0xFF);
    putLeUShort(header, 6, chunkCount);
    putLeLong(header, 8, segmentId);
    putLeInt(header, 16, boundDataSegCrc32c);
    putLeInt(header, 20, actorSectionOffset);
    putLeInt(header, 24, actorCount);
    int headerCrc = LcpArchiveFormat.crc32c(header, 0, 28);
    putLeInt(header, 28, headerCrc);

    // Build sorted ChunkFilterDirectory with independent dirCrc32c.
    byte[] dirPayload = new byte[dirPayloadLen];
    for (int i = 0; i < chunkCount; i++) {
      int p = i * 6;
      putLeUShort(dirPayload, p, chunkIdxs[i]);
      putLeInt(dirPayload, p + 2, entryOffsets[i]);
    }
    putLeInt(dirPayload, chunkCount * 6, entryOffsets[chunkCount]);
    int dirCrc = LcpArchiveFormat.crc32c(dirPayload, 0, dirPayloadLen);

    int totalPayloadLen = actorSectionOffset + 4 + actorPayload.length;
    byte[] full = new byte[totalPayloadLen + 4];
    System.arraycopy(header, 0, full, 0, HEADER_SIZE);
    System.arraycopy(dirPayload, 0, full, HEADER_SIZE, dirPayloadLen);
    putLeInt(full, HEADER_SIZE + dirPayloadLen, dirCrc);
    for (int i = 0; i < chunkCount; i++) {
      byte[] fe = framedEntries.get(i);
      System.arraycopy(fe, 0, full, entryOffsets[i], fe.length);
    }
    putLeInt(full, actorSectionOffset, actorSectionCrc);
    System.arraycopy(actorPayload, 0, full, actorSectionOffset + 4, actorPayload.length);
    int fileCrc = LcpArchiveFormat.crc32c(full, 0, totalPayloadLen);
    putLeInt(full, totalPayloadLen, fileCrc);
    return full;
  }

  /** Atomically writes a rebuildable sidecar file for {@code segmentId} without {@code fsync} ({@code AUDIT-03}). */
  public static void writeSidecarFile(Path sidecarPath, byte[] bytes) throws IOException {
    writeSidecarFile(sidecarPath, bytes, false);
  }

  /** Atomically writes a sidecar file for {@code segmentId} with optional {@code fsync} ({@code AUDIT-03}). */
  public static void writeSidecarFile(Path sidecarPath, byte[] bytes, boolean fsync)
      throws IOException {
    LcpArchiveFormat.writeAtomicFile(sidecarPath, bytes, fsync);
  }

  /**
   * Probes strictly the single chunk filter for {@code targetLocalIdx} at {@code (lx, y, lz)} via
   * positioned {@link FileChannel} reads, validating the header, directory, and target entry
   * {@code CRC-32C} checksums without parsing unrelated chunks or allocating filter maps
   * ({@code AUDIT-03}, {@code S-004}).
   *
   * <p>Returns {@code true} if {@code (lx, y, lz)} may exist in {@code targetLocalIdx} and
   * {@code false} when the chunk or coordinate is provably absent. Throws
   * {@link LcauCorruptionException} on any integrity or binding fault so callers fall back safely
   * to immutable {@code LCAU} data slabs.</p>
   */
  public static boolean probeChunkFilter(
      FileChannel channel,
      long fileSize,
      int expectedDataSegCrc32c,
      int targetLocalIdx,
      int lx,
      int y,
      int lz)
      throws IOException {
    return probeChunkFilter(channel, fileSize, expectedDataSegCrc32c, targetLocalIdx, lx, y, lz, null);
  }

  static boolean probeChunkFilter(
      FileChannel channel,
      long fileSize,
      int expectedDataSegCrc32c,
      int targetLocalIdx,
      int lx,
      int y,
      int lz,
      long[] bytesReadOut)
      throws IOException {
    if (fileSize < HEADER_SIZE + 12L || fileSize > Integer.MAX_VALUE) {
      throw new LcauCorruptionException("Invalid sidecar file size: " + fileSize);
    }
    int fLen = (int) fileSize;

    // Single-pread fast path for typical <= 4 KiB region sidecars.
    if (fLen <= SINGLE_PREAD_THRESHOLD) {
      byte[] raw = readPositioned(channel, 0L, fLen, bytesReadOut);
      ParsedHeader h = parseAndVerifyHeader(raw, 0, fLen, expectedDataSegCrc32c);
      if (h.chunkCount() == 0) {
        return false;
      }
      int dirPayloadLen = h.chunkCount() * 6 + 4;
      verifyDirectoryCrc(raw, HEADER_SIZE, dirPayloadLen);
      int pos = binarySearchChunkDir(raw, HEADER_SIZE, h.chunkCount(), targetLocalIdx);
      if (pos < 0) {
        return false;
      }
      int entryOff = getLeInt(raw, HEADER_SIZE + pos * 6 + 2);
      int nextOff =
          (pos + 1 < h.chunkCount())
              ? getLeInt(raw, HEADER_SIZE + (pos + 1) * 6 + 2)
              : getLeInt(raw, HEADER_SIZE + h.chunkCount() * 6);
      validateEntrySpan(entryOff, nextOff, HEADER_SIZE + dirPayloadLen + 4, h.actorSectionOffset());
      return verifyAndEvalChunkEntry(raw, entryOff, nextOff - entryOff, targetLocalIdx, lx, y, lz);
    }

    // Large sidecar positioned path: header -> directory -> single target entry.
    byte[] headerBytes = readPositioned(channel, 0L, HEADER_SIZE, bytesReadOut);
    ParsedHeader h = parseAndVerifyHeader(headerBytes, 0, fLen, expectedDataSegCrc32c);
    if (h.chunkCount() == 0) {
      return false;
    }
    int dirPayloadLen = h.chunkCount() * 6 + 4;
    byte[] dirBytes = readPositioned(channel, HEADER_SIZE, dirPayloadLen + 4, bytesReadOut);
    verifyDirectoryCrc(dirBytes, 0, dirPayloadLen);
    int pos = binarySearchChunkDir(dirBytes, 0, h.chunkCount(), targetLocalIdx);
    if (pos < 0) {
      return false;
    }
    int entryOff = getLeInt(dirBytes, pos * 6 + 2);
    int nextOff =
        (pos + 1 < h.chunkCount())
            ? getLeInt(dirBytes, (pos + 1) * 6 + 2)
            : getLeInt(dirBytes, h.chunkCount() * 6);
    validateEntrySpan(entryOff, nextOff, HEADER_SIZE + dirPayloadLen + 4, h.actorSectionOffset());
    byte[] entryBytes = readPositioned(channel, entryOff, nextOff - entryOff, bytesReadOut);
    return verifyAndEvalChunkEntry(entryBytes, 0, entryBytes.length, targetLocalIdx, lx, y, lz);
  }

  /**
   * Probes the inverted {@code ActorToChunkIndex} section of a {@code .lcax} sidecar via
   * positioned {@link FileChannel} reads, validating the header and actor-section {@code CRC-32C}
   * and returning the exact sorted chunk {@code localIdx[]} touched by {@code targetActorId}
   * (empty array when absent, {@code AUDIT-03}, {@code S-004}).
   */
  public static int[] probeActorChunks(
      FileChannel channel, long fileSize, int expectedDataSegCrc32c, int targetActorId)
      throws IOException {
    return probeActorChunks(channel, fileSize, expectedDataSegCrc32c, targetActorId, null);
  }

  static int[] probeActorChunks(
      FileChannel channel,
      long fileSize,
      int expectedDataSegCrc32c,
      int targetActorId,
      long[] bytesReadOut)
      throws IOException {
    if (fileSize < HEADER_SIZE + 12L || fileSize > Integer.MAX_VALUE) {
      throw new LcauCorruptionException("Invalid sidecar file size: " + fileSize);
    }
    int fLen = (int) fileSize;

    // Single-pread fast path for <= 4 KiB sidecars.
    if (fLen <= SINGLE_PREAD_THRESHOLD) {
      byte[] raw = readPositioned(channel, 0L, fLen, bytesReadOut);
      ParsedHeader h = parseAndVerifyHeader(raw, 0, fLen, expectedDataSegCrc32c);
      if (h.actorCount() == 0) {
        return EMPTY_INT_ARRAY;
      }
      int actorSecLen = (fLen - 4) - h.actorSectionOffset();
      return verifyAndLookupActor(raw, h.actorSectionOffset(), actorSecLen, h.actorCount(), targetActorId);
    }

    byte[] headerBytes = readPositioned(channel, 0L, HEADER_SIZE, bytesReadOut);
    ParsedHeader h = parseAndVerifyHeader(headerBytes, 0, fLen, expectedDataSegCrc32c);
    if (h.actorCount() == 0) {
      return EMPTY_INT_ARRAY;
    }
    int actorSecLen = (fLen - 4) - h.actorSectionOffset();
    byte[] actorSec = readPositioned(channel, h.actorSectionOffset(), actorSecLen, bytesReadOut);
    return verifyAndLookupActor(actorSec, 0, actorSecLen, h.actorCount(), targetActorId);
  }

  /**
   * Loads and strictly verifies an entire {@code .lcax} sidecar file against
   * {@code expectedDataSegCrc32c} ({@code AUDIT-03}, {@code S-004}). Throws
   * {@link LcauCorruptionException} on any mismatch so callers fall back cleanly to immutable
   * {@code LCAU} data slabs.
   */
  public static SidecarSegment readAndVerify(Path sidecarPath, int expectedDataSegCrc32c)
      throws IOException {
    if (!Files.exists(sidecarPath)) {
      throw new LcauCorruptionException("Missing sidecar file: " + sidecarPath);
    }
    byte[] raw = Files.readAllBytes(sidecarPath);
    if (raw.length < HEADER_SIZE + 12) {
      throw new LcauCorruptionException("Truncated sidecar file: " + sidecarPath);
    }
    int payloadLen = raw.length - 4;
    int storedFileCrc = getLeInt(raw, payloadLen);
    int computedFileCrc = LcpArchiveFormat.crc32c(raw, 0, payloadLen);
    if (computedFileCrc != storedFileCrc) {
      throw new LcauCorruptionException("File CRC-32C mismatch on sidecar: " + sidecarPath);
    }

    ParsedHeader h = parseAndVerifyHeader(raw, 0, raw.length, expectedDataSegCrc32c);
    int chunkCount = h.chunkCount();
    int dirPayloadLen = chunkCount * 6 + 4;
    verifyDirectoryCrc(raw, HEADER_SIZE, dirPayloadLen);
    int firstEntryOffset = HEADER_SIZE + dirPayloadLen + 4;

    Map<Integer, ChunkFilter> filters = new LinkedHashMap<>(chunkCount);
    int prevChunkIdx = -1;
    int prevEnd = firstEntryOffset;
    for (int i = 0; i < chunkCount; i++) {
      int dirEntryOff = HEADER_SIZE + i * 6;
      int localIdx = getLeUShort(raw, dirEntryOff);
      int entryOff = getLeInt(raw, dirEntryOff + 2);
      int nextOff =
          (i + 1 < chunkCount)
              ? getLeInt(raw, HEADER_SIZE + (i + 1) * 6 + 2)
              : getLeInt(raw, HEADER_SIZE + chunkCount * 6);
      if (localIdx <= prevChunkIdx || localIdx > 1023) {
        throw new LcauCorruptionException("Unsorted or out-of-range sidecar chunk idx=" + localIdx);
      }
      if (entryOff != prevEnd) {
        throw new LcauCorruptionException(
            "Non-contiguous sidecar entry offset at idx=" + i + ": " + entryOff + " != " + prevEnd);
      }
      validateEntrySpan(entryOff, nextOff, firstEntryOffset, h.actorSectionOffset());
      prevChunkIdx = localIdx;
      prevEnd = nextOff;

      int entryTotalLen = nextOff - entryOff;
      int storedEntryCrc = getLeInt(raw, entryOff);
      int entryPayloadLen = entryTotalLen - 4;
      if (LcpArchiveFormat.crc32c(raw, entryOff + 4, entryPayloadLen) != storedEntryCrc) {
        throw new LcauCorruptionException("Chunk filter CRC-32C mismatch in sidecar at idx=" + i);
      }
      int payloadStart = entryOff + 4;
      int entryLocalIdx = getLeUShort(raw, payloadStart);
      if (entryLocalIdx != localIdx) {
        throw new LcauCorruptionException(
            "Sidecar chunk localIdx mismatch: dir=" + localIdx + " entry=" + entryLocalIdx);
      }
      int secMask = getLeInt(raw, payloadStart + 2);
      int kind = raw[payloadStart + 6] & 0xFF;
      int param = raw[payloadStart + 7] & 0xFF;
      int wordCount = getLeInt(raw, payloadStart + 8);
      if (wordCount < 0 || entryPayloadLen != 12 + wordCount * 4) {
        throw new LcauCorruptionException("Invalid sidecar wordCount=" + wordCount);
      }
      if (kind != FILTER_INLINE_EXACT && kind != FILTER_BLOOM && kind != FILTER_EXACT_HASH) {
        throw new LcauCorruptionException("Unknown sidecar filterKind=" + kind);
      }
      int[] data = new int[wordCount];
      int wordsStart = payloadStart + 12;
      for (int k = 0; k < wordCount; k++) {
        data[k] = getLeInt(raw, wordsStart + k * 4);
      }
      filters.put(localIdx, new ChunkFilter(localIdx, secMask, kind, param, data));
    }
    if (prevEnd != h.actorSectionOffset()) {
      throw new LcauCorruptionException(
          "Sidecar chunk entries end mismatch: " + prevEnd + " != " + h.actorSectionOffset());
    }

    int actorSecLen = payloadLen - h.actorSectionOffset();
    Map<Integer, int[]> actorChunks =
        verifyAndParseActorSection(raw, h.actorSectionOffset(), actorSecLen, h.actorCount());

    return new SidecarSegment(
        h.segmentId(), h.mode(), h.boundDataSegCrc32c(), filters, actorChunks);
  }

  private static ParsedHeader parseAndVerifyHeader(
      byte[] buf, int off, int totalFileLen, int expectedDataSegCrc32c)
      throws LcauCorruptionException {
    int storedHdrCrc = getLeInt(buf, off + 28);
    int computedHdrCrc = LcpArchiveFormat.crc32c(buf, off, 28);
    if (computedHdrCrc != storedHdrCrc) {
      throw new LcauCorruptionException("Header CRC-32C mismatch on LCAX sidecar");
    }
    int magic = getLeInt(buf, off);
    if (magic != LcauArchiveFormat.LCAX_MAGIC) {
      throw new LcauCorruptionException("Invalid LCAX sidecar magic: 0x" + Integer.toHexString(magic));
    }
    int version = buf[off + 4] & 0xFF;
    if (version != LcauArchiveFormat.FORMAT_VERSION) {
      throw new LcauCorruptionException("Unsupported LCAX sidecar version: " + version);
    }
    int modeOrd = buf[off + 5] & 0xFF;
    SidecarMode[] modes = SidecarMode.values();
    if (modeOrd >= modes.length) {
      throw new LcauCorruptionException("Unknown LCAX SidecarMode ordinal: " + modeOrd);
    }
    int chunkCount = getLeUShort(buf, off + 6);
    if (chunkCount > 1024) {
      throw new LcauCorruptionException("Invalid sidecar chunkCount: " + chunkCount);
    }
    long segmentId = getLeLong(buf, off + 8);
    int boundCrc = getLeInt(buf, off + 16);
    if (boundCrc != expectedDataSegCrc32c) {
      throw new LcauCorruptionException(
          "Sidecar boundDataSegCrc32c mismatch: expected=0x"
              + Integer.toHexString(expectedDataSegCrc32c)
              + " actual=0x"
              + Integer.toHexString(boundCrc));
    }
    int actorSectionOffset = getLeInt(buf, off + 20);
    int actorCount = getLeInt(buf, off + 24);
    int minActorOffset = HEADER_SIZE + chunkCount * 6 + 8;
    int maxActorOffset = totalFileLen - 4 - (4 + actorCount * 8 + 4);
    if (actorCount < 0
        || actorCount > 4_000_000
        || actorSectionOffset < minActorOffset
        || actorSectionOffset > maxActorOffset) {
      throw new LcauCorruptionException(
          "Invalid sidecar actorSectionOffset="
              + actorSectionOffset
              + " actorCount="
              + actorCount);
    }
    return new ParsedHeader(
        modes[modeOrd], chunkCount, segmentId, boundCrc, actorSectionOffset, actorCount);
  }

  private static void verifyDirectoryCrc(byte[] buf, int dirOff, int dirPayloadLen)
      throws LcauCorruptionException {
    int stored = getLeInt(buf, dirOff + dirPayloadLen);
    int computed = LcpArchiveFormat.crc32c(buf, dirOff, dirPayloadLen);
    if (computed != stored) {
      throw new LcauCorruptionException("ChunkFilterDirectory CRC-32C mismatch in LCAX sidecar");
    }
  }

  private static int binarySearchChunkDir(
      byte[] buf, int dirOff, int chunkCount, int targetLocalIdx) {
    int lo = 0;
    int hi = chunkCount - 1;
    while (lo <= hi) {
      int mid = (lo + hi) >>> 1;
      int midKey = getLeUShort(buf, dirOff + mid * 6);
      if (midKey == targetLocalIdx) {
        return mid;
      }
      if (midKey < targetLocalIdx) {
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return -1;
  }

  private static void validateEntrySpan(
      int entryOff, int nextOff, int minEntryOff, int actorSectionOffset)
      throws LcauCorruptionException {
    if (entryOff < minEntryOff
        || nextOff < entryOff + 16
        || nextOff > actorSectionOffset) {
      throw new LcauCorruptionException(
          "Invalid sidecar chunk entry span: [" + entryOff + ", " + nextOff + ")");
    }
  }

  private static boolean verifyAndEvalChunkEntry(
      byte[] buf,
      int entryOff,
      int entryTotalLen,
      int expectedLocalIdx,
      int lx,
      int y,
      int lz)
      throws LcauCorruptionException {
    int payloadLen = entryTotalLen - 4;
    if (payloadLen < 12) {
      throw new LcauCorruptionException("Truncated sidecar chunk entry: len=" + entryTotalLen);
    }
    int storedCrc = getLeInt(buf, entryOff);
    int payloadStart = entryOff + 4;
    if (LcpArchiveFormat.crc32c(buf, payloadStart, payloadLen) != storedCrc) {
      throw new LcauCorruptionException(
          "Chunk filter CRC-32C mismatch in sidecar for localIdx=" + expectedLocalIdx);
    }
    int localIdx = getLeUShort(buf, payloadStart);
    if (localIdx != expectedLocalIdx) {
      throw new LcauCorruptionException(
          "Sidecar chunk localIdx mismatch: expected=" + expectedLocalIdx + " actual=" + localIdx);
    }
    int secMask = getLeInt(buf, payloadStart + 2);
    int kind = buf[payloadStart + 6] & 0xFF;
    int param = buf[payloadStart + 7] & 0xFF;
    int wordCount = getLeInt(buf, payloadStart + 8);
    if (wordCount < 0 || payloadLen != 12 + wordCount * 4) {
      throw new LcauCorruptionException("Invalid sidecar entry wordCount=" + wordCount);
    }

    int secBit = Math.floorDiv(y, 16) + 8;
    if (secBit >= 0 && secBit < 32 && ((secMask >>> secBit) & 1) == 0) {
      return false;
    }
    int key24 = LcauArchiveFormat.packChunkLocalPos24(lx, y, lz);
    int wordsStart = payloadStart + 12;

    if (kind == FILTER_INLINE_EXACT) {
      for (int i = 0; i < wordCount; i++) {
        if (getLeInt(buf, wordsStart + i * 4) == key24) {
          return true;
        }
      }
      return false;
    }
    if (kind == FILTER_BLOOM) {
      int blockCount = wordCount / 2;
      if (blockCount <= 0) {
        return true;
      }
      long h = LcpArchiveFormat.mix64(key24 * 0x9E3779B97F4A7C15L);
      int block = (int) (Long.remainderUnsigned(h >>> 32, blockCount));
      int wordPos = wordsStart + block * 8;
      long word =
          ((long) getLeInt(buf, wordPos) & 0xFFFFFFFFL)
              | (((long) getLeInt(buf, wordPos + 4) & 0xFFFFFFFFL) << 32);
      long mask = bloomMaskForKey(h, param);
      return (word & mask) == mask;
    }
    if (kind == FILTER_EXACT_HASH) {
      if (wordCount <= 0 || (wordCount & (wordCount - 1)) != 0) {
        throw new LcauCorruptionException("Invalid EXACT_HASH capacity: " + wordCount);
      }
      int mask = wordCount - 1;
      int slot = ((int) LcpArchiveFormat.mix64(key24)) & mask;
      for (int probe = 0; probe < wordCount; probe++) {
        int v = getLeInt(buf, wordsStart + slot * 4);
        if (v == EMPTY_SLOT) {
          return false;
        }
        if (v == key24) {
          return true;
        }
        slot = (slot + 1) & mask;
      }
      return false;
    }
    throw new LcauCorruptionException("Unknown sidecar filterKind=" + kind);
  }

  private static int[] verifyAndLookupActor(
      byte[] buf, int secOff, int secLen, int actorCount, int targetActorId)
      throws LcauCorruptionException {
    int dirBytesLen = actorCount * 8 + 4;
    if (secLen < 4 + dirBytesLen) {
      throw new LcauCorruptionException("Truncated ActorToChunkIndex section: len=" + secLen);
    }
    int storedCrc = getLeInt(buf, secOff);
    int payloadOff = secOff + 4;
    int payloadLen = secLen - 4;
    if (LcpArchiveFormat.crc32c(buf, payloadOff, payloadLen) != storedCrc) {
      throw new LcauCorruptionException("ActorToChunkIndex CRC-32C mismatch in LCAX sidecar");
    }
    int listsStart = payloadOff + dirBytesLen;
    int listsBytesLen = payloadLen - dirBytesLen;
    int totalListEnd = getLeInt(buf, payloadOff + actorCount * 8);
    if (totalListEnd != listsBytesLen || (totalListEnd & 1) != 0) {
      throw new LcauCorruptionException(
          "Invalid ActorToChunkIndex listEndOffset=" + totalListEnd + " expected=" + listsBytesLen);
    }

    int lo = 0;
    int hi = actorCount - 1;
    int found = -1;
    while (lo <= hi) {
      int mid = (lo + hi) >>> 1;
      int midActor = getLeInt(buf, payloadOff + mid * 8);
      if (midActor == targetActorId) {
        found = mid;
        break;
      }
      if (midActor < targetActorId) {
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    if (found < 0) {
      return EMPTY_INT_ARRAY;
    }

    int listOff = getLeInt(buf, payloadOff + found * 8 + 4);
    int nextListOff =
        (found + 1 < actorCount)
            ? getLeInt(buf, payloadOff + (found + 1) * 8 + 4)
            : totalListEnd;
    if (listOff < 0 || nextListOff < listOff || nextListOff > totalListEnd || ((nextListOff - listOff) & 1) != 0) {
      throw new LcauCorruptionException(
          "Invalid ActorToChunkIndex list span: [" + listOff + ", " + nextListOff + ")");
    }
    int count = (nextListOff - listOff) >>> 1;
    int[] chunks = new int[count];
    int p = listsStart + listOff;
    for (int i = 0; i < count; i++) {
      int cIdx = getLeUShort(buf, p + i * 2);
      if (cIdx > 1023) {
        throw new LcauCorruptionException("Out-of-range actor chunk localIdx=" + cIdx);
      }
      chunks[i] = cIdx;
    }
    return chunks;
  }

  private static Map<Integer, int[]> verifyAndParseActorSection(
      byte[] buf, int secOff, int secLen, int actorCount) throws LcauCorruptionException {
    int dirBytesLen = actorCount * 8 + 4;
    if (secLen < 4 + dirBytesLen) {
      throw new LcauCorruptionException("Truncated ActorToChunkIndex section: len=" + secLen);
    }
    int storedCrc = getLeInt(buf, secOff);
    int payloadOff = secOff + 4;
    int payloadLen = secLen - 4;
    if (LcpArchiveFormat.crc32c(buf, payloadOff, payloadLen) != storedCrc) {
      throw new LcauCorruptionException("ActorToChunkIndex CRC-32C mismatch in LCAX sidecar");
    }
    int listsStart = payloadOff + dirBytesLen;
    int listsBytesLen = payloadLen - dirBytesLen;
    int totalListEnd = getLeInt(buf, payloadOff + actorCount * 8);
    if (totalListEnd != listsBytesLen || (totalListEnd & 1) != 0) {
      throw new LcauCorruptionException(
          "Invalid ActorToChunkIndex listEndOffset=" + totalListEnd + " expected=" + listsBytesLen);
    }

    Map<Integer, int[]> out = new LinkedHashMap<>(actorCount);
    int prevListOff = 0;
    for (int i = 0; i < actorCount; i++) {
      int actorId = getLeInt(buf, payloadOff + i * 8);
      if (i > 0 && actorId <= getLeInt(buf, payloadOff + (i - 1) * 8)) {
        throw new LcauCorruptionException("Unsorted ActorToChunkIndex actorId=" + actorId);
      }
      int listOff = getLeInt(buf, payloadOff + i * 8 + 4);
      int nextListOff =
          (i + 1 < actorCount) ? getLeInt(buf, payloadOff + (i + 1) * 8 + 4) : totalListEnd;
      if (listOff != prevListOff
          || nextListOff < listOff
          || nextListOff > totalListEnd
          || ((nextListOff - listOff) & 1) != 0) {
        throw new LcauCorruptionException(
            "Invalid ActorToChunkIndex span at i=" + i + ": [" + listOff + ", " + nextListOff + ")");
      }
      prevListOff = nextListOff;
      int count = (nextListOff - listOff) >>> 1;
      int[] chunks = new int[count];
      int p = listsStart + listOff;
      int prevChunk = -1;
      for (int k = 0; k < count; k++) {
        int cIdx = getLeUShort(buf, p + k * 2);
        if (cIdx <= prevChunk || cIdx > 1023) {
          throw new LcauCorruptionException("Invalid actor chunk localIdx=" + cIdx);
        }
        prevChunk = cIdx;
        chunks[k] = cIdx;
      }
      out.put(actorId, chunks);
    }
    return out;
  }

  private static byte[] readPositioned(
      FileChannel channel, long position, int length, long[] bytesReadOut) throws IOException {
    byte[] out = new byte[length];
    ByteBuffer bb = ByteBuffer.wrap(out);
    long pos = position;
    while (bb.hasRemaining()) {
      int n = channel.read(bb, pos);
      if (n < 0) {
        throw new LcauCorruptionException("Unexpected EOF while reading LCAX sidecar at pos=" + pos);
      }
      pos += n;
    }
    if (bytesReadOut != null && bytesReadOut.length > 0) {
      bytesReadOut[0] += length;
    }
    return out;
  }

  private static long bloomMaskForKey(long h, int kHashes) {
    long mask = 0L;
    long cur = h;
    for (int i = 0; i < kHashes; i++) {
      mask |= (1L << (cur & 63L));
      cur = LcpArchiveFormat.mix64(cur ^ 0x9E3779B97F4A7C15L);
    }
    return mask;
  }

  private static void writeLeUShort(ByteArrayOutputStream out, int v) {
    out.write(v & 0xFF);
    out.write((v >>> 8) & 0xFF);
  }

  private static void putLeUShort(byte[] buf, int off, int v) {
    buf[off] = (byte) (v & 0xFF);
    buf[off + 1] = (byte) ((v >>> 8) & 0xFF);
  }

  private static void putLeInt(byte[] buf, int off, int v) {
    buf[off] = (byte) (v & 0xFF);
    buf[off + 1] = (byte) ((v >>> 8) & 0xFF);
    buf[off + 2] = (byte) ((v >>> 16) & 0xFF);
    buf[off + 3] = (byte) ((v >>> 24) & 0xFF);
  }

  private static void putLeLong(byte[] buf, int off, long v) {
    putLeInt(buf, off, (int) v);
    putLeInt(buf, off + 4, (int) (v >>> 32));
  }

  private static int getLeUShort(byte[] buf, int off) {
    return (buf[off] & 0xFF) | ((buf[off + 1] & 0xFF) << 8);
  }

  private static int getLeInt(byte[] buf, int off) {
    return (buf[off] & 0xFF)
        | ((buf[off + 1] & 0xFF) << 8)
        | ((buf[off + 2] & 0xFF) << 16)
        | ((buf[off + 3] & 0xFF) << 24);
  }

  private static long getLeLong(byte[] buf, int off) {
    return ((long) getLeInt(buf, off) & 0xFFFFFFFFL)
        | (((long) getLeInt(buf, off + 4) & 0xFFFFFFFFL) << 32);
  }
}
