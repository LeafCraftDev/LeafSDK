package io.github.dailystruggle.anvil.audit;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Content-addressed, hardware {@code CRC-32C}-framed metadata pool ({@code audit/meta/meta.lcam})
 * eliminating per-row sign, container-item NBT, chat, and command duplication with exact byte
 * collision verification ({@code goldleaf-ADR-055}, {@code AUDIT-01}, {@code S-004}).
 *
 * @governedBy goldleaf-ADR-055
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-011
 * @trace S-004
 */
public final class LcauMetaPool {

  private final Path metaFile;
  private final List<byte[]> entries = new ArrayList<>();
  private final Map<Long, List<Integer>> hashIndex = new HashMap<>();
  private long dedupHits;
  private int persistedCount = 1;

  public LcauMetaPool(Path metaDir) throws IOException {
    Objects.requireNonNull(metaDir, "metaDir");
    Files.createDirectories(metaDir);
    this.metaFile = metaDir.resolve("meta.lcam");
    // Entry 0 is always the empty payload sentinel.
    entries.add(new byte[0]);
    if (Files.exists(metaFile)) {
      loadFromDisk();
      this.persistedCount = entries.size();
    }
  }

  /** Returns {@code true} when newly interned entries have not yet been written to disk. */
  public boolean isDirty() {
    return entries.size() > persistedCount;
  }

  /** Interns {@code payload}, returning {@code 0} for empty bytes or a monotonic {@code metaId > 0}. */
  public int intern(byte[] payload) {
    if (payload == null || payload.length == 0) {
      return 0;
    }
    long hash = LcpArchiveFormat.contentHash64(payload, 0, payload.length);
    List<Integer> candidates = hashIndex.get(hash);
    if (candidates != null) {
      for (int id : candidates) {
        if (Arrays.equals(entries.get(id), payload)) {
          dedupHits++;
          return id;
        }
      }
    }
    int id = entries.size();
    entries.add(Arrays.copyOf(payload, payload.length));
    hashIndex.computeIfAbsent(hash, ignored -> new ArrayList<>(1)).add(id);
    return id;
  }

  /** Resolves {@code metaId} to a defensive copy of its exact payload bytes ({@code S-004}). */
  public byte[] resolve(int metaId) throws LcauCorruptionException {
    if (metaId < 0 || metaId >= entries.size()) {
      throw new LcauCorruptionException("Out-of-bounds LcauMetaPool metaId: " + metaId);
    }
    byte[] raw = entries.get(metaId);
    return raw.length == 0 ? raw : Arrays.copyOf(raw, raw.length);
  }

  private static final int PAGE_ENTRIES = 64;

  /** Atomically flushes the metadata pool in raw 64-entry {@code CRC-32C}-isolated zero-LZ pages. */
  public void flush() throws IOException {
    flush(true);
  }

  /**
   * Atomically flushes dirty metadata pool entries in raw 64-entry {@code CRC-32C}-isolated zero-LZ
   * pages; no-ops with zero disk I/O when no new entries were interned since the previous flush.
   */
  public void flush(boolean fsync) throws IOException {
    if (!isDirty() && Files.exists(metaFile)) {
      return;
    }
    ByteArrayOutputStream out = new ByteArrayOutputStream(256 + entries.size() * 16);
    LcpArchiveFormat.writeLeInt(out, LcauArchiveFormat.META_MAGIC);
    out.write(LcauArchiveFormat.FORMAT_VERSION & 0xFF);
    out.write((LcauArchiveFormat.FORMAT_VERSION >>> 8) & 0xFF);
    out.write(1); // flags bit 0 = fault-isolated 64-entry paged meta pool (zero-LZ)
    out.write(0);
    LcpArchiveFormat.writeLeInt(out, entries.size() - 1);
    for (int start = 1; start < entries.size(); start += PAGE_ENTRIES) {
      int end = Math.min(entries.size(), start + PAGE_ENTRIES);
      int pageCount = end - start;
      ByteArrayOutputStream pageRaw = new ByteArrayOutputStream(pageCount * 32);
      LcpArchiveFormat.writeVarInt(pageRaw, pageCount);
      for (int id = start; id < end; id++) {
        byte[] p = entries.get(id);
        LcpArchiveFormat.writeVarInt(pageRaw, p.length);
        pageRaw.write(p, 0, p.length);
      }
      byte[] rawBytes = pageRaw.toByteArray();
      // Bit 31 of lenField is reserved 0 (strictly zero-LZ content-addressed pages).
      LcpArchiveFormat.writeLeInt(out, rawBytes.length);
      LcpArchiveFormat.writeLeInt(out, LcpArchiveFormat.crc32c(rawBytes, 0, rawBytes.length));
      out.write(rawBytes, 0, rawBytes.length);
    }
    byte[] body = out.toByteArray();
    int fileCrc = LcpArchiveFormat.crc32c(body, 0, body.length);
    ByteArrayOutputStream framed = new ByteArrayOutputStream(body.length + 4);
    framed.write(body, 0, body.length);
    LcpArchiveFormat.writeLeInt(framed, fileCrc);
    LcpArchiveFormat.writeAtomicFile(metaFile, framed.toByteArray(), fsync);
    persistedCount = entries.size();
  }

  private void loadFromDisk() throws IOException {
    byte[] raw = Files.readAllBytes(metaFile);
    if (raw.length < 16) {
      throw new LcauCorruptionException("Truncated meta.lcam file: len=" + raw.length);
    }
    int payloadLen = raw.length - 4;
    int storedFileCrc =
        ByteBuffer.wrap(raw, payloadLen, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    int computedFileCrc = LcpArchiveFormat.crc32c(raw, 0, payloadLen);
    if (computedFileCrc != storedFileCrc) {
      throw new LcauCorruptionException("CRC-32C mismatch on meta.lcam");
    }
    ByteBuffer buf = ByteBuffer.wrap(raw, 0, payloadLen).order(ByteOrder.LITTLE_ENDIAN);
    int magic = buf.getInt();
    if (magic != LcauArchiveFormat.META_MAGIC) {
      throw new LcauCorruptionException("Invalid meta.lcam magic: 0x" + Integer.toHexString(magic));
    }
    int version = buf.getShort() & 0xFFFF;
    if (version != LcauArchiveFormat.FORMAT_VERSION) {
      throw new LcauCorruptionException("Unsupported meta.lcam version: " + version);
    }
    buf.getShort(); // flags + reserved
    int totalCount = buf.getInt();
    if (totalCount < 0 || totalCount > 10_000_000) {
      throw new LcauCorruptionException("Invalid meta.lcam count: " + totalCount);
    }
    int loaded = 0;
    try {
      while (loaded < totalCount) {
        if (buf.remaining() < 8) {
          throw new LcauCorruptionException("Truncated meta.lcam page header at loaded=" + loaded);
        }
        int lenField = buf.getInt();
        if ((lenField & 0x8000_0000) != 0) {
          throw new LcauCorruptionException(
              "Reserved meta.lcam compression bit 31 must be 0 at loaded=" + loaded);
        }
        int len = lenField;
        int pageCrc = buf.getInt();
        if (len < 0 || len > buf.remaining()) {
          throw new LcauCorruptionException("Truncated meta.lcam page payload at loaded=" + loaded);
        }
        byte[] pageBytes = new byte[len];
        buf.get(pageBytes);
        if (LcpArchiveFormat.crc32c(pageBytes, 0, len) != pageCrc) {
          throw new LcauCorruptionException("Page CRC-32C mismatch in meta.lcam at loaded=" + loaded);
        }
        ByteBuffer pbuf = ByteBuffer.wrap(pageBytes).order(ByteOrder.LITTLE_ENDIAN);
        int pageCount = LcpArchiveFormat.readVarInt(pbuf);
        if (pageCount < 1 || loaded + pageCount > totalCount) {
          throw new LcauCorruptionException("Invalid meta.lcam pageCount=" + pageCount);
        }
        for (int i = 0; i < pageCount; i++) {
          int eLen = LcpArchiveFormat.readVarInt(pbuf);
          if (eLen < 0 || eLen > pbuf.remaining()) {
            throw new LcauCorruptionException("Truncated meta.lcam entry at id=" + (loaded + 1));
          }
          byte[] p = new byte[eLen];
          pbuf.get(p);
          int id = entries.size();
          entries.add(p);
          long h = LcpArchiveFormat.contentHash64(p, 0, p.length);
          hashIndex.computeIfAbsent(h, ignored -> new ArrayList<>(1)).add(id);
          loaded++;
        }
      }
    } catch (LcpArchiveFormat.LcpCorruptionException ex) {
      throw new LcauCorruptionException("Corrupt meta.lcam page stream: " + ex.getMessage(), ex);
    }
  }

  public int size() {
    return entries.size() - 1;
  }

  public long dedupHits() {
    return dedupHits;
  }

  public Path metaFile() {
    return metaFile;
  }
}
