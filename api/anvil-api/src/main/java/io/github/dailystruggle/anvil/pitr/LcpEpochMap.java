package io.github.dailystruggle.anvil.pitr;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.SecDedOutcome;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Duplicated Head/Tail {@code PitrEpochMap} ({@code "LCP_MAP1"}) control plane protected by
 * Extended Hamming {@code (72, 64)} {@code SEC-DED} pointers, hardware {@code CRC-32C}, and atomic
 * {@code pitr-head.meta} / {@code .bak} mirror failover ({@code goldleaf-ADR-054}, {@code PITR-02},
 * {@code PITR-04}).
 *
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace S-004
 */
public final class LcpEpochMap {

  private static final Pattern EPOCH_FILE_PATTERN = Pattern.compile("epoch-(\\d{10})\\.lcpm");

  /** Logical 4D key uniquely identifying a chunk or player entry inside a checkpoint map. */
  public record CoordKey(int layerId, String worldId, int rx, int rz, int localIdx, int subKey)
      implements Comparable<CoordKey> {
    @Override
    public int compareTo(CoordKey o) {
      int c = Integer.compare(layerId, o.layerId);
      if (c != 0) {
        return c;
      }
      c = worldId.compareTo(o.worldId);
      if (c != 0) {
        return c;
      }
      c = Integer.compare(rx, o.rx);
      if (c != 0) {
        return c;
      }
      c = Integer.compare(rz, o.rz);
      if (c != 0) {
        return c;
      }
      c = Integer.compare(localIdx, o.localIdx);
      if (c != 0) {
        return c;
      }
      return Integer.compare(subKey, o.subKey);
    }
  }

  /** Skip-point encoding role for an epoch map in the hybrid 24h-anchor / 1h-reverse-diff layout. */
  public enum SkipKind {
    /** Self-contained full epoch map (Hot or un-folded Warm/Cold epoch). */
    FULL(0),
    /** 1h Warm skip point storing only reverse-diff entries relative to {@code baseEpochId}. */
    WARM_1H_REVERSE_DIFF(1),
    /** Self-contained 24h Cold Merkle-shared anchor root ({@code baseEpochId == 0}). */
    COLD_24H_ANCHOR(2),
    /** Hot delta epoch stamped with an explicit {@code anchorTick}. */
    HOT_DELTA(3);

    private final int code;

    SkipKind(int code) {
      this.code = code;
    }

    public int code() {
      return code;
    }

    public static SkipKind fromCode(int code) throws LcpCorruptionException {
      return switch (code) {
        case 0 -> FULL;
        case 1 -> WARM_1H_REVERSE_DIFF;
        case 2 -> COLD_24H_ANCHOR;
        case 3 -> HOT_DELTA;
        default -> throw new LcpCorruptionException("Unknown LCP_MAP1 SkipKind code: " + code);
      };
    }
  }

  /** Compact in-memory index entry enabling {@code O(1)} ID and {@code O(log E)} time/tick lookups. */
  public record EpochIndexEntry(
      long epochId,
      long wallTimeMillis,
      long anchorTick,
      EpochTier tier,
      SkipKind skipKind,
      long baseEpochId) {
    public static EpochIndexEntry fromSnapshot(EpochSnapshot snap) {
      return new EpochIndexEntry(
          snap.epochId(),
          snap.wallTimeMillis(),
          snap.anchorTick(),
          snap.tier(),
          snap.skipKind(),
          snap.baseEpochId());
    }
  }

  /**
   * Lightweight epoch header read from the fixed 70-byte prefix of {@code epoch-<id>.lcpm}
   * without allocating the full {@code TreeMap<CoordKey, MapEntry>} ({@code goldleaf-ADR-054}).
   */
  public record EpochHeader(
      long epochId,
      long wallTimeMillis,
      EpochTier tier,
      long parentEpochId,
      long watermarksHash,
      long anchorTick,
      SkipKind skipKind,
      long baseEpochId) {
    public static EpochHeader fromSnapshot(EpochSnapshot snap) {
      return new EpochHeader(
          snap.epochId(),
          snap.wallTimeMillis(),
          snap.tier(),
          snap.parentEpochId(),
          snap.watermarksHash(),
          snap.anchorTick(),
          snap.skipKind(),
          snap.baseEpochId());
    }
  }

  /** Indirection entry mapping a 4D coordinate to its anchor and optional star delta block IDs. */
  public record MapEntry(CoordKey key, long anchorBlockId, long deltaBlockId) {
    /** Returns {@code true} if this entry is a reverse-diff tombstone (key absent at this epoch). */
    public boolean isTombstone() {
      return anchorBlockId == 0L && deltaBlockId == 0L;
    }
  }

  /** Materialized epoch checkpoint loaded from {@code epoch-<id>.lcpm}. */
  public record EpochSnapshot(
      long epochId,
      long wallTimeMillis,
      EpochTier tier,
      long parentEpochId,
      long watermarksHash,
      Map<CoordKey, MapEntry> entries,
      int secDedRepairsOnLoad,
      boolean loadedFromMirror,
      long anchorTick,
      SkipKind skipKind,
      long baseEpochId) {

    public EpochSnapshot {
      Objects.requireNonNull(tier, "tier");
      Objects.requireNonNull(entries, "entries");
      skipKind = skipKind != null ? skipKind : SkipKind.FULL;
    }

    /** Convenience constructor for full epochs without explicit tick/skip-point metadata. */
    public EpochSnapshot(
        long epochId,
        long wallTimeMillis,
        EpochTier tier,
        long parentEpochId,
        long watermarksHash,
        Map<CoordKey, MapEntry> entries,
        int secDedRepairsOnLoad,
        boolean loadedFromMirror) {
      this(
          epochId,
          wallTimeMillis,
          tier,
          parentEpochId,
          watermarksHash,
          entries,
          secDedRepairsOnLoad,
          loadedFromMirror,
          -1L,
          SkipKind.FULL,
          0L);
    }
  }

  /** Atomic head metadata stored in {@code pitr-head.meta} and {@code pitr-head.meta.bak}. */
  public record HeadMeta(long latestEpochId, long totalEpochsCommitted, long watermarksHash) {}

  private LcpEpochMap() {}

  public static Path epochPath(Path mapsDir, long epochId) {
    return mapsDir.resolve(String.format(java.util.Locale.ROOT, "epoch-%010d.lcpm", epochId));
  }

  /** Lists all persisted epoch IDs in ascending order. */
  public static List<Long> listEpochIds(Path mapsDir) throws IOException {
    if (!Files.exists(mapsDir)) {
      return List.of();
    }
    List<Long> ids = new ArrayList<>();
    try (Stream<Path> stream = Files.list(mapsDir)) {
      stream.forEach(
          p -> {
            Matcher m = EPOCH_FILE_PATTERN.matcher(p.getFileName().toString());
            if (m.matches()) {
              ids.add(Long.parseLong(m.group(1)));
            }
          });
    }
    Collections.sort(ids);
    return ids;
  }

  /**
   * Serializes an {@link EpochSnapshot} as duplicated {@code [PrimaryCopy][MirrorCopy]} with
   * {@code SEC-DED} parity bytes on every 64-bit pointer/metadata word and hardware {@code CRC-32C}
   * framing, persisting atomically to {@code maps/epoch-<id>.lcpm} ({@code PITR-02}, {@code PITR-04}).
   */
  public static void writeEpoch(Path mapsDir, EpochSnapshot snapshot) throws IOException {
    Objects.requireNonNull(snapshot, "snapshot");
    byte[] copy = encodeSingleCopy(snapshot);
    ByteArrayOutputStream full = new ByteArrayOutputStream(copy.length * 2 + 8);
    LcpArchiveFormat.writeLeInt(full, copy.length);
    full.write(copy, 0, copy.length);
    LcpArchiveFormat.writeLeInt(full, copy.length);
    full.write(copy, 0, copy.length);
    LcpArchiveFormat.writeAtomicFile(epochPath(mapsDir, snapshot.epochId()), full.toByteArray());
  }

  /**
   * Reads an {@link EpochSnapshot}, transparently healing Tier 1 single-bit {@code SEC-DED} flips
   * and failing over to the Tail Mirror copy on Tier 2 {@code DED} or {@code CRC-32C} faults
   * ({@code PITR-04}, {@code S-004}).
   */
  public static EpochSnapshot readEpoch(Path mapsDir, long epochId) throws IOException {
    Path p = epochPath(mapsDir, epochId);
    if (!Files.exists(p)) {
      throw new LcpCorruptionException("Missing epoch map file: " + p);
    }
    byte[] raw = Files.readAllBytes(p);
    if (raw.length < 16) {
      throw new LcpCorruptionException("Truncated epoch map file: " + p);
    }
    ByteBuffer bb = LcpArchiveFormat.wrapLe(raw);
    int primaryLen = bb.getInt();
    LcpCorruptionException primaryErr = null;
    if (primaryLen > 0 && 4 + primaryLen <= raw.length) {
      try {
        return decodeSingleCopy(raw, 4, primaryLen, false);
      } catch (LcpCorruptionException ex) {
        primaryErr = ex;
      }
    } else {
      primaryErr = new LcpCorruptionException("Corrupt primary copy length: " + primaryLen);
    }

    // Tier 2 failover: locate mirror copy (either right after primaryLen or by scanning tail magic).
    int mirrorHeaderPos = (primaryLen > 0 && 4 + primaryLen + 4 <= raw.length) ? 4 + primaryLen : -1;
    if (mirrorHeaderPos >= 0) {
      int mirrorLen = ByteBuffer.wrap(raw, mirrorHeaderPos, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
      if (mirrorLen > 0 && mirrorHeaderPos + 4 + mirrorLen <= raw.length) {
        try {
          return decodeSingleCopy(raw, mirrorHeaderPos + 4, mirrorLen, true);
        } catch (LcpCorruptionException mirrorEx) {
          throw new LcpCorruptionException(
              "Both Primary and Mirror copies of epoch "
                  + epochId
                  + " are corrupt: primary=["
                  + primaryErr.getMessage()
                  + "], mirror=["
                  + mirrorEx.getMessage()
                  + "]");
        }
      }
    }

    // Fallback scan for tail mirror copy when primaryLen field itself was corrupted.
    for (int pos = 4; pos + 12 <= raw.length; pos++) {
      long m = ByteBuffer.wrap(raw, pos, 8).order(ByteOrder.LITTLE_ENDIAN).getLong();
      if (m == LcpArchiveFormat.EPOCH_MAP_MAGIC && pos >= 4) {
        int len = ByteBuffer.wrap(raw, pos - 4, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        if (len > 0 && pos + len <= raw.length) {
          try {
            return decodeSingleCopy(raw, pos, len, true);
          } catch (LcpCorruptionException ignored) {
            // Continue searching for valid tail mirror.
          }
        }
      }
    }
    throw primaryErr;
  }

  private static byte[] encodeSingleCopy(EpochSnapshot snap) {
    TreeMap<CoordKey, MapEntry> sorted = new TreeMap<>(snap.entries());
    List<String> worlds = new ArrayList<>();
    Map<String, Integer> worldIdx = new LinkedHashMap<>();
    for (CoordKey k : sorted.keySet()) {
      if (!worldIdx.containsKey(k.worldId())) {
        worldIdx.put(k.worldId(), worlds.size());
        worlds.add(k.worldId());
      }
    }

    ByteArrayOutputStream body = new ByteArrayOutputStream(256 + sorted.size() * 32);
    // Header: magic (8B), version (2B), tier (1B), skipKindFlags (1B)
    LcpArchiveFormat.writeLeLong(body, LcpArchiveFormat.EPOCH_MAP_MAGIC);
    body.write(LcpArchiveFormat.FORMAT_VERSION & 0xFF);
    body.write((LcpArchiveFormat.FORMAT_VERSION >>> 8) & 0xFF);
    body.write(snap.tier().code());
    body.write(snap.skipKind().code() & 0x03);

    // SEC-DED protected 64-bit header metadata words (9 B each: 8 B word + 1 B parity)
    writeSecDedWord(body, snap.epochId());
    writeSecDedWord(body, snap.wallTimeMillis());
    writeSecDedWord(body, snap.parentEpochId());
    writeSecDedWord(body, snap.watermarksHash());
    writeSecDedWord(body, snap.anchorTick());
    writeSecDedWord(body, snap.baseEpochId());

    // World table
    LcpArchiveFormat.writeVarInt(body, worlds.size());
    for (String w : worlds) {
      byte[] utf8 = w.getBytes(StandardCharsets.UTF_8);
      LcpArchiveFormat.writeVarInt(body, utf8.length);
      body.write(utf8, 0, utf8.length);
    }

    // Sorted SEC-DED protected MapEntries
    LcpArchiveFormat.writeVarInt(body, sorted.size());
    for (MapEntry e : sorted.values()) {
      CoordKey k = e.key();
      body.write(k.layerId() & 0xFF);
      LcpArchiveFormat.writeVarInt(body, worldIdx.get(k.worldId()));
      LcpArchiveFormat.writeZigZagVarInt(body, k.rx());
      LcpArchiveFormat.writeZigZagVarInt(body, k.rz());
      LcpArchiveFormat.writeZigZagVarInt(body, k.localIdx());
      LcpArchiveFormat.writeZigZagVarInt(body, k.subKey());
      writeSecDedWord(body, e.anchorBlockId());
      writeSecDedWord(body, e.deltaBlockId());
    }

    byte[] payload = body.toByteArray();
    int crc = LcpArchiveFormat.crc32c(payload, 0, payload.length);
    ByteArrayOutputStream framed = new ByteArrayOutputStream(payload.length + 4);
    framed.write(payload, 0, payload.length);
    LcpArchiveFormat.writeLeInt(framed, crc);
    return framed.toByteArray();
  }

  private static EpochSnapshot decodeSingleCopy(
      byte[] raw, int off, int len, boolean fromMirror) throws LcpCorruptionException {
    if (len < 12 + 6 * 9 + 4) {
      throw new LcpCorruptionException("Truncated LCP_MAP1 copy: len=" + len);
    }
    int payloadLen = len - 4;
    int storedCrc =
        ByteBuffer.wrap(raw, off + payloadLen, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    int computedCrc = LcpArchiveFormat.crc32c(raw, off, payloadLen);
    // Note: if CRC fails ONLY because a SEC-DED protected word suffered a 1-bit flip, we still
    // validate magic/version/SEC-DED words and recompute CRC over the repaired buffer!
    byte[] work = new byte[payloadLen];
    System.arraycopy(raw, off, work, 0, payloadLen);

    ByteBuffer buf = ByteBuffer.wrap(work).order(ByteOrder.LITTLE_ENDIAN);
    long magic = buf.getLong();
    if (magic != LcpArchiveFormat.EPOCH_MAP_MAGIC) {
      throw new LcpCorruptionException("Invalid LCP_MAP1 magic: 0x" + Long.toHexString(magic));
    }
    int version = buf.getShort() & 0xFFFF;
    if (version != LcpArchiveFormat.FORMAT_VERSION) {
      throw new LcpCorruptionException("Unsupported LCP_MAP1 formatVersion: " + version);
    }
    EpochTier tier = EpochTier.fromCode(buf.get() & 0xFF);
    int skipFlags = buf.get() & 0xFF;
    if ((skipFlags & ~0x03) != 0) {
      throw new LcpCorruptionException("Non-zero reserved bits in LCP_MAP1 header: " + skipFlags);
    }
    SkipKind skipKind = SkipKind.fromCode(skipFlags & 0x03);

    int[] repairs = new int[1];
    long epochId = readAndHealSecDedWord(buf, work, repairs);
    long wallTimeMillis = readAndHealSecDedWord(buf, work, repairs);
    long parentEpochId = readAndHealSecDedWord(buf, work, repairs);
    long watermarksHash = readAndHealSecDedWord(buf, work, repairs);
    long anchorTick = readAndHealSecDedWord(buf, work, repairs);
    long baseEpochId = readAndHealSecDedWord(buf, work, repairs);

    int worldCount = LcpArchiveFormat.readVarInt(buf);
    if (worldCount < 0 || worldCount > 4096) {
      throw new LcpCorruptionException("Invalid worldCount in LCP_MAP1: " + worldCount);
    }
    String[] worlds = new String[worldCount];
    for (int i = 0; i < worldCount; i++) {
      int wLen = LcpArchiveFormat.readVarInt(buf);
      if (wLen < 0 || wLen > buf.remaining()) {
        throw new LcpCorruptionException("Truncated world name in LCP_MAP1");
      }
      byte[] wb = new byte[wLen];
      buf.get(wb);
      worlds[i] = new String(wb, StandardCharsets.UTF_8);
    }

    int entryCount = LcpArchiveFormat.readVarInt(buf);
    if (entryCount < 0 || entryCount > 4_000_000) {
      throw new LcpCorruptionException("Invalid entryCount in LCP_MAP1: " + entryCount);
    }
    Map<CoordKey, MapEntry> entries = new TreeMap<>();
    for (int i = 0; i < entryCount; i++) {
      if (!buf.hasRemaining()) {
        throw new LcpCorruptionException("Truncated MapEntry in LCP_MAP1");
      }
      int layerId = buf.get() & 0xFF;
      int wIdx = LcpArchiveFormat.readVarInt(buf);
      if (wIdx < 0 || wIdx >= worldCount) {
        throw new LcpCorruptionException("Out-of-bounds world index in LCP_MAP1: " + wIdx);
      }
      int rx = LcpArchiveFormat.readZigZagVarInt(buf);
      int rz = LcpArchiveFormat.readZigZagVarInt(buf);
      int localIdx = LcpArchiveFormat.readZigZagVarInt(buf);
      int subKey = LcpArchiveFormat.readZigZagVarInt(buf);
      long anchorId = readAndHealSecDedWord(buf, work, repairs);
      long deltaId = readAndHealSecDedWord(buf, work, repairs);
      CoordKey key = new CoordKey(layerId, worlds[wIdx], rx, rz, localIdx, subKey);
      entries.put(key, new MapEntry(key, anchorId, deltaId));
    }

    // Verify CRC-32C after any Tier 1 SEC-DED single-bit repairs.
    int finalCrc = LcpArchiveFormat.crc32c(work, 0, payloadLen);
    if (finalCrc != storedCrc) {
      throw new LcpCorruptionException(
          "CRC-32C mismatch in LCP_MAP1 copy (initial=0x"
              + Integer.toHexString(computedCrc)
              + ", postSecDed=0x"
              + Integer.toHexString(finalCrc)
              + ", stored=0x"
              + Integer.toHexString(storedCrc)
              + ")");
    }
    return new EpochSnapshot(
        epochId,
        wallTimeMillis,
        tier,
        parentEpochId,
        watermarksHash,
        entries,
        repairs[0],
        fromMirror,
        anchorTick,
        skipKind,
        baseEpochId);
  }

  private static void writeSecDedWord(ByteArrayOutputStream out, long word) {
    LcpArchiveFormat.writeLeLong(out, word);
    out.write(LcpArchiveFormat.encodeSecDedParity8(word) & 0xFF);
  }

  private static long readAndHealSecDedWord(ByteBuffer buf, byte[] backing, int[] repairs)
      throws LcpCorruptionException {
    if (buf.remaining() < 9) {
      throw new LcpCorruptionException("Truncated SEC-DED word");
    }
    int pos = buf.position();
    long rawWord = buf.getLong();
    byte parity = buf.get();
    SecDedOutcome outcome = LcpArchiveFormat.decodeSecDed64(rawWord, parity);
    if (outcome.doubleBitError()) {
      throw new LcpCorruptionException("Uncorrectable SEC-DED double-bit error at offset=" + pos);
    }
    if (outcome.singleBitRepaired()) {
      repairs[0]++;
      // Write healed word + parity back into work buffer so post-SEC-DED CRC-32C matches!
      ByteBuffer.wrap(backing, pos, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(outcome.value());
      backing[pos + 8] = LcpArchiveFormat.encodeSecDedParity8(outcome.value());
    }
    return outcome.value();
  }

  /** Atomically writes {@code pitr-head.meta} and its backup mirror {@code pitr-head.meta.bak}. */
  public static void writeHeadMeta(Path archiveRoot, HeadMeta meta) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream(48);
    LcpArchiveFormat.writeLeInt(out, LcpArchiveFormat.HEAD_MAGIC);
    out.write(LcpArchiveFormat.FORMAT_VERSION & 0xFF);
    out.write((LcpArchiveFormat.FORMAT_VERSION >>> 8) & 0xFF);
    out.write(0);
    out.write(0);
    writeSecDedWord(out, meta.latestEpochId());
    writeSecDedWord(out, meta.totalEpochsCommitted());
    writeSecDedWord(out, meta.watermarksHash());
    byte[] payload = out.toByteArray();
    int crc = LcpArchiveFormat.crc32c(payload, 0, payload.length);
    ByteArrayOutputStream framed = new ByteArrayOutputStream(payload.length + 4);
    framed.write(payload, 0, payload.length);
    LcpArchiveFormat.writeLeInt(framed, crc);
    byte[] bytes = framed.toByteArray();

    Path head = archiveRoot.resolve("pitr-head.meta");
    Path bak = archiveRoot.resolve("pitr-head.meta.bak");
    LcpArchiveFormat.writeAtomicFile(bak, bytes);
    LcpArchiveFormat.writeAtomicFile(head, bytes);
  }

  /** Reads {@code pitr-head.meta} with automatic Tier 2 failover to {@code pitr-head.meta.bak}. */
  public static HeadMeta readHeadMeta(Path archiveRoot) throws IOException {
    Path head = archiveRoot.resolve("pitr-head.meta");
    Path bak = archiveRoot.resolve("pitr-head.meta.bak");
    LcpCorruptionException primaryErr = null;
    if (Files.exists(head)) {
      try {
        return decodeHeadMeta(Files.readAllBytes(head));
      } catch (LcpCorruptionException ex) {
        primaryErr = ex;
      }
    }
    if (Files.exists(bak)) {
      return decodeHeadMeta(Files.readAllBytes(bak));
    }
    if (primaryErr != null) {
      throw primaryErr;
    }
    return new HeadMeta(0L, 0L, 0L);
  }

  private static HeadMeta decodeHeadMeta(byte[] raw) throws LcpCorruptionException {
    if (raw.length != 8 + 3 * 9 + 4) {
      throw new LcpCorruptionException("Invalid pitr-head.meta length: " + raw.length);
    }
    int payloadLen = raw.length - 4;
    int storedCrc = ByteBuffer.wrap(raw, payloadLen, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    byte[] work = new byte[payloadLen];
    System.arraycopy(raw, 0, work, 0, payloadLen);
    ByteBuffer buf = ByteBuffer.wrap(work).order(ByteOrder.LITTLE_ENDIAN);
    int magic = buf.getInt();
    if (magic != LcpArchiveFormat.HEAD_MAGIC) {
      throw new LcpCorruptionException("Invalid pitr-head.meta magic: 0x" + Integer.toHexString(magic));
    }
    int version = buf.getShort() & 0xFFFF;
    if (version != LcpArchiveFormat.FORMAT_VERSION) {
      throw new LcpCorruptionException("Unsupported pitr-head.meta version: " + version);
    }
    int reserved = buf.getShort() & 0xFFFF;
    if (reserved != 0) {
      throw new LcpCorruptionException("Non-zero reserved field in pitr-head.meta");
    }
    int[] repairs = new int[1];
    long latest = readAndHealSecDedWord(buf, work, repairs);
    long total = readAndHealSecDedWord(buf, work, repairs);
    long watermarks = readAndHealSecDedWord(buf, work, repairs);
    int finalCrc = LcpArchiveFormat.crc32c(work, 0, payloadLen);
    if (finalCrc != storedCrc) {
      throw new LcpCorruptionException("CRC-32C mismatch in pitr-head.meta");
    }
    return new HeadMeta(latest, total, watermarks);
  }

  private static final int EPOCH_HEADER_PREFIX_BYTES = 4 + 12 + 6 * 9;

  /**
   * Reads only the fixed 70-byte metadata prefix of {@code epoch-<id>.lcpm} without materializing
   * its entry map, falling back to full {@link #readEpoch(Path, long)} (including Tier 2 mirror
   * failover) if the primary header fails validation ({@code PITR-04}, {@code S-004}).
   */
  public static EpochHeader readEpochHeader(Path mapsDir, long epochId) throws IOException {
    Path p = epochPath(mapsDir, epochId);
    if (!Files.exists(p)) {
      throw new LcpCorruptionException("Missing epoch map file: " + p);
    }
    byte[] prefix = new byte[EPOCH_HEADER_PREFIX_BYTES];
    int totalRead = 0;
    try (FileChannel ch = FileChannel.open(p, StandardOpenOption.READ)) {
      ByteBuffer dst = ByteBuffer.wrap(prefix);
      while (dst.hasRemaining()) {
        int n = ch.read(dst);
        if (n < 0) {
          break;
        }
        totalRead += n;
      }
    }
    if (totalRead == EPOCH_HEADER_PREFIX_BYTES) {
      try {
        ByteBuffer buf = ByteBuffer.wrap(prefix).order(ByteOrder.LITTLE_ENDIAN);
        int primaryLen = buf.getInt();
        if (primaryLen >= 12 + 6 * 9 + 4) {
          long magic = buf.getLong();
          int version = buf.getShort() & 0xFFFF;
          int tierCode = buf.get() & 0xFF;
          int skipFlags = buf.get() & 0xFF;
          if (magic == LcpArchiveFormat.EPOCH_MAP_MAGIC
              && version == LcpArchiveFormat.FORMAT_VERSION
              && (skipFlags & ~0x03) == 0) {
            EpochTier tier = EpochTier.fromCode(tierCode);
            SkipKind skipKind = SkipKind.fromCode(skipFlags & 0x03);
            int[] repairs = new int[1];
            long parsedId = readAndHealSecDedWord(buf, prefix, repairs);
            long wallTimeMillis = readAndHealSecDedWord(buf, prefix, repairs);
            long parentEpochId = readAndHealSecDedWord(buf, prefix, repairs);
            long watermarksHash = readAndHealSecDedWord(buf, prefix, repairs);
            long anchorTick = readAndHealSecDedWord(buf, prefix, repairs);
            long baseEpochId = readAndHealSecDedWord(buf, prefix, repairs);
            if (parsedId == epochId) {
              return new EpochHeader(
                  parsedId,
                  wallTimeMillis,
                  tier,
                  parentEpochId,
                  watermarksHash,
                  anchorTick,
                  skipKind,
                  baseEpochId);
            }
          }
        }
      } catch (LcpCorruptionException ignored) {
        // Fall through to full readEpoch() for Tier 2 tail-mirror failover.
      }
    }
    return EpochHeader.fromSnapshot(readEpoch(mapsDir, epochId));
  }

  /** Loads lightweight headers for all persisted epochs in ascending {@code epochId} order. */
  public static List<EpochHeader> readAllEpochHeaders(Path mapsDir) throws IOException {
    List<Long> ids = listEpochIds(mapsDir);
    List<EpochHeader> out = new ArrayList<>(ids.size());
    for (long id : ids) {
      out.add(readEpochHeader(mapsDir, id));
    }
    out.sort(Comparator.comparingLong(EpochHeader::epochId));
    return out;
  }

  /** Helper returning the newest epoch snapshot whose {@code epochId <= targetEpochId}. */
  public static List<EpochSnapshot> loadAllEpochs(Path mapsDir) throws IOException {
    List<Long> ids = listEpochIds(mapsDir);
    List<EpochSnapshot> out = new ArrayList<>(ids.size());
    for (long id : ids) {
      out.add(readEpoch(mapsDir, id));
    }
    out.sort(Comparator.comparingLong(EpochSnapshot::epochId));
    return out;
  }
}
