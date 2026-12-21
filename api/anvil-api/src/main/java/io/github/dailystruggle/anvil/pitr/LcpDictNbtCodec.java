package io.github.dailystruggle.anvil.pitr;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpCorruptionException;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * Lossless zero-Zstd structured codecs for {@code VoxelDelta4D} ({@code codecKind = 3}) and
 * dictionary-coded columnar NBT snapshots/diffs ({@code codecKind = 5, 6}) serving Layers 1..3
 * (block entities/ticks, entities/POI, and playerdata) ({@code goldleaf-ADR-054}, {@code PITR-01},
 * {@code PITR-03}).
 *
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace S-004
 */
public final class LcpDictNbtCodec {

  private static final int SNAPSHOT_V2_SENTINEL = 0x01_00_00_00;
  private static final int SHARED_DICT_SENTINEL = 0x02_00_00_00;
  private static final int SHARED_DICT_MAGIC = 0x4C435044; // "LCPD"
  private static final int SHARED_DICT_WIRE_VERSION = 1;
  private static final int SHARED_DICT_PROMOTE_COUNT = 4;
  private static final int SHARED_DICT_CANDIDATE_CAP = 4096;
  private static final int TOKEN_LIT_TAG = 254;
  private static final int TOKEN_END_TAG = 255;
  private static final int MAX_VALUE_DICT_TOKENS = 254;
  private static final int MIN_TOKEN_LEN = 6;
  private static final int MAX_TOKEN_LEN = 48;

  private static final int DIFF_OP_PUT = 1;
  private static final int DIFF_OP_DELETE = 2;
  private static final int DIFF_OP_PATCH = 3;
  private static final int PATCH_RESYNC_WINDOW = 32;
  private static final int PATCH_MIN_MATCH = 6;

  private LcpDictNbtCodec() {}

  /**
   * Archive-wide, monotonically append-only RAM-resident repeated-token dictionary (up to 254
   * tokens) persisted atomically with {@code CRC-32C} + head/tail mirror ({@code dict.lcpd}).
   * Token indices are immutable once assigned so older slabs decode forever without re-encoding.
   */
  public static final class SharedTokenDict {
    private final List<byte[]> tokens = new ArrayList<>(MAX_VALUE_DICT_TOKENS);
    private final java.util.HashMap<TokenKey, Integer> tokenMap =
        new java.util.HashMap<>(MAX_VALUE_DICT_TOKENS * 2);
    private final java.util.HashMap<TokenKey, Integer> candidateCounts =
        new java.util.HashMap<>(512);
    private volatile byte[][] snapshotTokens = new byte[0][];
    private boolean dirty;

    public SharedTokenDict() {}

    public int size() {
      return snapshotTokens.length;
    }

    public boolean isEmpty() {
      return snapshotTokens.length == 0;
    }

    public synchronized boolean isDirty() {
      return dirty;
    }

    byte[][] tokensArray() {
      return snapshotTokens;
    }

    /**
     * Observes tokens from a serialized Layer 1..3 payload while dictionary slots remain open,
     * promoting repeated tokens ({@code >= 6 B}) monotonically without renumbering existing IDs.
     */
    synchronized void observePayload(byte[] payload) {
      if (payload == null || payload.length < MIN_TOKEN_LEN || tokens.size() >= MAX_VALUE_DICT_TOKENS) {
        return;
      }
      boolean added = false;
      int i = 0;
      while (i < payload.length && tokens.size() < MAX_VALUE_DICT_TOKENS) {
        if (!isTokenChar(payload[i] & 0xFF)) {
          i++;
          continue;
        }
        int end = scanTokenEnd(payload, i);
        int len = end - i;
        if (len >= MIN_TOKEN_LEN) {
          TokenKey key = new TokenKey(Arrays.copyOfRange(payload, i, end));
          if (!tokenMap.containsKey(key)) {
            Integer prev = candidateCounts.get(key);
            if (prev != null || candidateCounts.size() < SHARED_DICT_CANDIDATE_CAP) {
              int cnt = (prev == null ? 0 : prev) + 1;
              if (cnt >= SHARED_DICT_PROMOTE_COUNT && (long) (len - 2) * cnt > len + 16L) {
                int newId = tokens.size();
                tokens.add(key.bytes);
                tokenMap.put(key, newId);
                candidateCounts.remove(key);
                added = true;
              } else {
                candidateCounts.put(key, cnt);
              }
            }
          }
          i = end;
        } else {
          while (i < payload.length && isTokenChar(payload[i] & 0xFF)) {
            i++;
          }
        }
      }
      if (added) {
        if (tokens.size() >= MAX_VALUE_DICT_TOKENS) {
          candidateCounts.clear();
        }
        snapshotTokens = tokens.toArray(new byte[0][]);
        dirty = true;
      }
    }

    synchronized byte[] encodeIfSmaller(byte[] rawPayload) {
      observePayload(rawPayload);
      if (tokenMap.isEmpty()) {
        return rawPayload;
      }
      ByteArrayOutputStream out = new ByteArrayOutputStream(rawPayload.length);
      LcpArchiveFormat.writeVarInt(out, SHARED_DICT_SENTINEL);
      encodeTokenCodedValue(out, rawPayload, tokenMap);
      byte[] coded = out.toByteArray();
      return coded.length < rawPayload.length ? coded : rawPayload;
    }

    /** Atomically persists the dictionary with CRC-32C and head+tail mirror when dirty. */
    public synchronized void saveAtomicIfDirty(Path dictFile) throws IOException {
      if (!dirty && Files.exists(dictFile)) {
        return;
      }
      if (tokens.isEmpty() && !Files.exists(dictFile)) {
        return;
      }
      ByteArrayOutputStream body = new ByteArrayOutputStream(256 + tokens.size() * 24);
      LcpArchiveFormat.writeLeInt(body, SHARED_DICT_MAGIC);
      body.write(SHARED_DICT_WIRE_VERSION);
      LcpArchiveFormat.writeVarInt(body, tokens.size());
      for (byte[] tok : tokens) {
        LcpArchiveFormat.writeVarInt(body, tok.length);
        body.write(tok, 0, tok.length);
      }
      byte[] bodyCore = body.toByteArray();
      int crc = LcpArchiveFormat.crc32c(bodyCore, 0, bodyCore.length);
      ByteArrayOutputStream framed = new ByteArrayOutputStream((bodyCore.length + 8) * 2);
      int entryLen = bodyCore.length + 4;
      for (int copy = 0; copy < 2; copy++) {
        LcpArchiveFormat.writeLeInt(framed, entryLen);
        framed.write(bodyCore, 0, bodyCore.length);
        LcpArchiveFormat.writeLeInt(framed, crc);
      }
      LcpArchiveFormat.writeAtomicFile(dictFile, framed.toByteArray());
      dirty = false;
    }

    /** Loads a persisted {@code dict.lcpd} (with mirror failover) or returns an empty dict if absent. */
    public static SharedTokenDict loadOrEmpty(Path dictFile) throws IOException {
      if (dictFile == null || !Files.exists(dictFile)) {
        return new SharedTokenDict();
      }
      byte[] raw = Files.readAllBytes(dictFile);
      if (raw.length < 8) {
        throw new LcpCorruptionException("Truncated SharedTokenDict file: " + dictFile);
      }
      LcpCorruptionException headErr = null;
      int headLen = ByteBuffer.wrap(raw, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
      if (headLen > 0 && 4L + headLen <= raw.length) {
        try {
          return parseBody(raw, 4, headLen);
        } catch (LcpCorruptionException ex) {
          headErr = ex;
        }
      }
      // Fail over to tail mirror copy.
      int tailOffset = (headLen > 0 && 4L + headLen + 4L <= raw.length) ? (4 + headLen) : (raw.length / 2);
      if (tailOffset >= 4 && tailOffset + 4 <= raw.length) {
        int tailLen = ByteBuffer.wrap(raw, tailOffset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        if (tailLen > 0 && (long) tailOffset + 4L + tailLen <= raw.length) {
          return parseBody(raw, tailOffset + 4, tailLen);
        }
      }
      throw headErr != null
          ? headErr
          : new LcpCorruptionException("Corrupt SharedTokenDict head and mirror: " + dictFile);
    }

    private static SharedTokenDict parseBody(byte[] raw, int off, int len)
        throws LcpCorruptionException {
      if (len < 10) {
        throw new LcpCorruptionException("Truncated SharedTokenDict body");
      }
      int storedCrc = ByteBuffer.wrap(raw, off + len - 4, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
      int actualCrc = LcpArchiveFormat.crc32c(raw, off, len - 4);
      if (storedCrc != actualCrc) {
        throw new LcpCorruptionException("SharedTokenDict CRC-32C mismatch");
      }
      ByteBuffer buf = ByteBuffer.wrap(raw, off, len - 4).order(ByteOrder.LITTLE_ENDIAN);
      int magic = buf.getInt();
      if (magic != SHARED_DICT_MAGIC) {
        throw new LcpCorruptionException("Invalid SharedTokenDict magic: " + magic);
      }
      int ver = buf.get() & 0xFF;
      if (ver != SHARED_DICT_WIRE_VERSION) {
        throw new LcpCorruptionException("Unsupported SharedTokenDict version: " + ver);
      }
      int count = LcpArchiveFormat.readVarInt(buf);
      if (count < 0 || count > MAX_VALUE_DICT_TOKENS) {
        throw new LcpCorruptionException("Invalid SharedTokenDict token count: " + count);
      }
      SharedTokenDict dict = new SharedTokenDict();
      for (int i = 0; i < count; i++) {
        int tLen = LcpArchiveFormat.readVarInt(buf);
        if (tLen < 1 || tLen > buf.remaining()) {
          throw new LcpCorruptionException("Truncated SharedTokenDict token entry");
        }
        byte[] tok = new byte[tLen];
        buf.get(tok);
        dict.tokens.add(tok);
        dict.tokenMap.put(new TokenKey(tok), i);
      }
      if (buf.hasRemaining()) {
        throw new LcpCorruptionException("Trailing bytes in SharedTokenDict body");
      }
      dict.snapshotTokens = dict.tokens.toArray(new byte[0][]);
      dict.dirty = false;
      return dict;
    }
  }

  /**
   * Encodes a keyed byte-payload map (e.g., block entities keyed by {@code yzx12}, entities keyed
   * by UUID, or playerdata inventory/attribute slots keyed by path) using a self-contained string
   * dictionary and optional zero-LZ per-slab repeated-token coding ({@code L_inf = 0}).
   */
  public static byte[] encodeDictNbtSnapshot(Map<String, byte[]> entries) {
    return encodeDictNbtSnapshot(entries, null);
  }

  /**
   * Encodes a keyed byte-payload map, additionally competing an archive-wide RAM-resident
   * {@link SharedTokenDict} via minimax ({@code L_inf = 0}, zero-LZ).
   */
  public static byte[] encodeDictNbtSnapshot(
      Map<String, byte[]> entries, SharedTokenDict sharedDict) {
    Objects.requireNonNull(entries, "entries");
    TreeMap<String, byte[]> sorted = new TreeMap<>(entries);
    List<String> dict = new ArrayList<>();
    Map<String, Integer> dictIdx = new LinkedHashMap<>();
    for (String key : sorted.keySet()) {
      for (String seg : key.split("\\.", -1)) {
        if (!dictIdx.containsKey(seg)) {
          dictIdx.put(seg, dict.size());
          dict.add(seg);
        }
      }
    }

    ByteArrayOutputStream v1Out = new ByteArrayOutputStream(256);
    writeKeyDictAndKeys(v1Out, dict, dictIdx, sorted, null, null);
    byte[] v1Bytes = v1Out.toByteArray();

    byte[] best = v1Bytes;
    // Candidate 2: Zero-LZ per-slab repeated-token dictionary for uncompressed NBT/JSON values.
    List<byte[]> valTokens = extractRepeatedValueTokens(sorted);
    if (!valTokens.isEmpty()) {
      java.util.HashMap<TokenKey, Integer> tokenMap = new java.util.HashMap<>(valTokens.size() * 2);
      for (int i = 0; i < valTokens.size(); i++) {
        tokenMap.put(new TokenKey(valTokens.get(i)), i);
      }
      ByteArrayOutputStream v2Out = new ByteArrayOutputStream(v1Bytes.length);
      LcpArchiveFormat.writeVarInt(v2Out, SNAPSHOT_V2_SENTINEL);
      LcpArchiveFormat.writeVarInt(v2Out, valTokens.size());
      for (byte[] tok : valTokens) {
        LcpArchiveFormat.writeVarInt(v2Out, tok.length);
        v2Out.write(tok, 0, tok.length);
      }
      writeKeyDictAndKeys(v2Out, dict, dictIdx, sorted, valTokens, tokenMap);
      byte[] v2Bytes = v2Out.toByteArray();
      if (v2Bytes.length < best.length) {
        best = v2Bytes;
      }
    }
    if (sharedDict != null) {
      byte[] sharedCoded = sharedDict.encodeIfSmaller(v1Bytes);
      if (sharedCoded.length < best.length) {
        best = sharedCoded;
      }
    }
    return best;
  }

  private static void writeKeyDictAndKeys(
      ByteArrayOutputStream out,
      List<String> dict,
      Map<String, Integer> dictIdx,
      TreeMap<String, byte[]> sorted,
      List<byte[]> valTokens,
      java.util.HashMap<TokenKey, Integer> tokenMap) {
    LcpArchiveFormat.writeVarInt(out, dict.size());
    for (String token : dict) {
      byte[] utf8 = token.getBytes(StandardCharsets.UTF_8);
      LcpArchiveFormat.writeVarInt(out, utf8.length);
      out.write(utf8, 0, utf8.length);
    }
    LcpArchiveFormat.writeVarInt(out, sorted.size());
    for (Map.Entry<String, byte[]> e : sorted.entrySet()) {
      String[] segs = e.getKey().split("\\.", -1);
      LcpArchiveFormat.writeVarInt(out, segs.length);
      for (String seg : segs) {
        LcpArchiveFormat.writeVarInt(out, dictIdx.get(seg));
      }
      byte[] val = e.getValue();
      if (valTokens == null) {
        LcpArchiveFormat.writeVarInt(out, val.length);
        out.write(val, 0, val.length);
      } else {
        encodeTokenCodedValue(out, val, tokenMap);
      }
    }
  }

  /** Decodes a {@code DictNbtSnapshot} slab back to an exact {@code Map<String, byte[]>}. */
  public static Map<String, byte[]> decodeDictNbtSnapshot(byte[] encoded)
      throws LcpCorruptionException {
    return decodeDictNbtSnapshot(encoded, null);
  }

  /** Decodes a {@code DictNbtSnapshot} slab using an optional archive-wide {@link SharedTokenDict}. */
  public static Map<String, byte[]> decodeDictNbtSnapshot(
      byte[] encoded, SharedTokenDict sharedDict) throws LcpCorruptionException {
    ByteBuffer buf = LcpArchiveFormat.wrapLe(encoded);
    int first = LcpArchiveFormat.readVarInt(buf);
    if (first == SHARED_DICT_SENTINEL) {
      if (sharedDict == null) {
        throw new LcpCorruptionException(
            "SharedTokenDict required to decode shared-dict DictNbtSnapshot");
      }
      byte[] inner = decodeTokenCodedValue(buf, sharedDict.tokensArray());
      if (buf.hasRemaining()) {
        throw new LcpCorruptionException("Trailing bytes after shared-dict DictNbtSnapshot stream");
      }
      return decodeDictNbtSnapshot(inner, null);
    }
    byte[][] valTokens = null;
    int dictSize;
    if (first == SNAPSHOT_V2_SENTINEL) {
      int tokCount = LcpArchiveFormat.readVarInt(buf);
      if (tokCount < 0 || tokCount > MAX_VALUE_DICT_TOKENS) {
        throw new LcpCorruptionException("Invalid DictNbt v2 value token count: " + tokCount);
      }
      valTokens = new byte[tokCount][];
      for (int i = 0; i < tokCount; i++) {
        int tLen = LcpArchiveFormat.readVarInt(buf);
        if (tLen < 1 || tLen > buf.remaining()) {
          throw new LcpCorruptionException("Truncated DictNbt v2 value token");
        }
        byte[] tok = new byte[tLen];
        buf.get(tok);
        valTokens[i] = tok;
      }
      dictSize = LcpArchiveFormat.readVarInt(buf);
    } else {
      dictSize = first;
    }
    if (dictSize < 0 || dictSize > 1_000_000) {
      throw new LcpCorruptionException("Invalid DictNbt dictionary size: " + dictSize);
    }
    String[] dict = new String[dictSize];
    for (int i = 0; i < dictSize; i++) {
      int len = LcpArchiveFormat.readVarInt(buf);
      if (len < 0 || len > buf.remaining()) {
        throw new LcpCorruptionException("Truncated DictNbt token");
      }
      byte[] utf8 = new byte[len];
      buf.get(utf8);
      dict[i] = new String(utf8, StandardCharsets.UTF_8);
    }
    int count = LcpArchiveFormat.readVarInt(buf);
    if (count < 0 || count > 1_000_000) {
      throw new LcpCorruptionException("Invalid DictNbt entry count: " + count);
    }
    Map<String, byte[]> out = new TreeMap<>();
    for (int i = 0; i < count; i++) {
      int segCount = LcpArchiveFormat.readVarInt(buf);
      if (segCount < 1 || segCount > 256) {
        throw new LcpCorruptionException("Invalid DictNbt key segment count: " + segCount);
      }
      StringBuilder key = new StringBuilder();
      for (int s = 0; s < segCount; s++) {
        int idx = LcpArchiveFormat.readVarInt(buf);
        if (idx < 0 || idx >= dictSize) {
          throw new LcpCorruptionException("Out-of-bounds DictNbt token index: " + idx);
        }
        if (s > 0) {
          key.append('.');
        }
        key.append(dict[idx]);
      }
      byte[] val = valTokens == null ? readRawValue(buf) : decodeTokenCodedValue(buf, valTokens);
      out.put(key.toString(), val);
    }
    return out;
  }

  private static byte[] readRawValue(ByteBuffer buf) throws LcpCorruptionException {
    int valLen = LcpArchiveFormat.readVarInt(buf);
    if (valLen < 0 || valLen > buf.remaining()) {
      throw new LcpCorruptionException("Truncated DictNbt value");
    }
    byte[] val = new byte[valLen];
    buf.get(val);
    return val;
  }

  private static final class TokenKey {
    final byte[] bytes;
    final int hash;

    TokenKey(byte[] bytes) {
      this.bytes = bytes;
      this.hash = Arrays.hashCode(bytes);
    }

    @Override
    public int hashCode() {
      return hash;
    }

    @Override
    public boolean equals(Object o) {
      return (o instanceof TokenKey other) && Arrays.equals(bytes, other.bytes);
    }
  }

  private static boolean isTokenChar(int b) {
    return b >= 0x21 && b <= 0x7E && b != '"' && b != ',' && b != '{' && b != '}' && b != '[' && b != ']';
  }

  private static int scanTokenEnd(byte[] val, int start) {
    int maxEnd = Math.min(val.length, start + MAX_TOKEN_LEN);
    int end = start;
    while (end < maxEnd && isTokenChar(val[end] & 0xFF)) {
      end++;
    }
    // Trim trailing digits so prefixes like "minecraft:story/adv_" share a single dictionary token.
    int trim = end;
    while (trim > start + MIN_TOKEN_LEN && val[trim - 1] >= '0' && val[trim - 1] <= '9') {
      trim--;
    }
    return trim;
  }

  private static List<byte[]> extractRepeatedValueTokens(TreeMap<String, byte[]> sorted) {
    long totalBytes = 0L;
    for (byte[] v : sorted.values()) {
      totalBytes += v.length;
    }
    if (totalBytes < 128L) {
      return List.of();
    }
    java.util.HashMap<TokenKey, Integer> counts = new java.util.HashMap<>(128);
    for (byte[] val : sorted.values()) {
      int i = 0;
      while (i < val.length) {
        if (!isTokenChar(val[i] & 0xFF)) {
          i++;
          continue;
        }
        int end = scanTokenEnd(val, i);
        int len = end - i;
        if (len >= MIN_TOKEN_LEN) {
          TokenKey k = new TokenKey(Arrays.copyOfRange(val, i, end));
          counts.merge(k, 1, Integer::sum);
          i = end;
        } else {
          while (i < val.length && isTokenChar(val[i] & 0xFF)) {
            i++;
          }
        }
      }
    }
    List<Map.Entry<TokenKey, Integer>> winners = new ArrayList<>();
    for (Map.Entry<TokenKey, Integer> e : counts.entrySet()) {
      int len = e.getKey().bytes.length;
      int cnt = e.getValue();
      if (cnt >= 2 && (long) (len - 2) * cnt > len + 3L) {
        winners.add(e);
      }
    }
    if (winners.isEmpty()) {
      return List.of();
    }
    winners.sort(
        (a, b) -> {
          long gainA = (long) (a.getKey().bytes.length - 2) * a.getValue() - a.getKey().bytes.length;
          long gainB = (long) (b.getKey().bytes.length - 2) * b.getValue() - b.getKey().bytes.length;
          return Long.compare(gainB, gainA);
        });
    int limit = Math.min(MAX_VALUE_DICT_TOKENS, winners.size());
    List<byte[]> out = new ArrayList<>(limit);
    for (int i = 0; i < limit; i++) {
      out.add(winners.get(i).getKey().bytes);
    }
    return out;
  }

  private static void encodeTokenCodedValue(
      ByteArrayOutputStream out, byte[] val, java.util.HashMap<TokenKey, Integer> tokenMap) {
    int litStart = 0;
    int i = 0;
    while (i < val.length) {
      if (isTokenChar(val[i] & 0xFF)) {
        int end = scanTokenEnd(val, i);
        int len = end - i;
        if (len >= MIN_TOKEN_LEN) {
          Integer tid = tokenMap.get(new TokenKey(Arrays.copyOfRange(val, i, end)));
          if (tid != null) {
            if (i > litStart) {
              out.write(TOKEN_LIT_TAG);
              LcpArchiveFormat.writeVarInt(out, i - litStart);
              out.write(val, litStart, i - litStart);
            }
            out.write(tid);
            i = end;
            litStart = i;
            continue;
          }
        }
      }
      i++;
    }
    if (litStart < val.length) {
      out.write(TOKEN_LIT_TAG);
      LcpArchiveFormat.writeVarInt(out, val.length - litStart);
      out.write(val, litStart, val.length - litStart);
    }
    out.write(TOKEN_END_TAG);
  }

  private static byte[] decodeTokenCodedValue(ByteBuffer buf, byte[][] valTokens)
      throws LcpCorruptionException {
    ByteArrayOutputStream out = new ByteArrayOutputStream(256);
    while (true) {
      if (!buf.hasRemaining()) {
        throw new LcpCorruptionException("Unterminated DictNbt v2 token stream");
      }
      int tag = buf.get() & 0xFF;
      if (tag == TOKEN_END_TAG) {
        return out.toByteArray();
      }
      if (tag == TOKEN_LIT_TAG) {
        int litLen = LcpArchiveFormat.readVarInt(buf);
        if (litLen < 0 || litLen > buf.remaining()) {
          throw new LcpCorruptionException("Truncated DictNbt v2 literal run");
        }
        if (out.size() + litLen > LcpArchiveFormat.MAX_SLAB_BYTES) {
          throw new LcpCorruptionException("DictNbt v2 decoded value exceeds MAX_SLAB_BYTES");
        }
        byte[] lit = new byte[litLen];
        buf.get(lit);
        out.write(lit, 0, litLen);
      } else {
        if (tag >= valTokens.length) {
          throw new LcpCorruptionException("Out-of-bounds DictNbt v2 token id: " + tag);
        }
        byte[] tok = valTokens[tag];
        if (out.size() + tok.length > LcpArchiveFormat.MAX_SLAB_BYTES) {
          throw new LcpCorruptionException("DictNbt v2 decoded value exceeds MAX_SLAB_BYTES");
        }
        out.write(tok, 0, tok.length);
      }
    }
  }

  /**
   * Encodes a star-anchored {@code DictNbtDiff} relative to an immutable anchor map ({@code Anchor
   * -> Epoch t}, {@code PITR-03}).
   */
  public static byte[] encodeDictNbtDiff(
      Map<String, byte[]> anchor, Map<String, byte[]> current) {
    return encodeDictNbtDiff(anchor, current, null);
  }

  /**
   * Encodes a {@code DictNbtDiff}, optionally competing an archive-wide {@link SharedTokenDict}
   * via minimax ({@code L_inf = 0}, zero-LZ).
   */
  public static byte[] encodeDictNbtDiff(
      Map<String, byte[]> anchor, Map<String, byte[]> current, SharedTokenDict sharedDict) {
    Objects.requireNonNull(anchor, "anchor");
    Objects.requireNonNull(current, "current");
    TreeMap<String, byte[]> puts = new TreeMap<>();
    List<String> deletes = new ArrayList<>();
    for (Map.Entry<String, byte[]> e : current.entrySet()) {
      byte[] old = anchor.get(e.getKey());
      if (old == null || !Arrays.equals(old, e.getValue())) {
        puts.put(e.getKey(), e.getValue());
      }
    }
    for (String oldKey : anchor.keySet()) {
      if (!current.containsKey(oldKey)) {
        deletes.add(oldKey);
      }
    }
    deletes.sort(String::compareTo);

    ByteArrayOutputStream out = new ByteArrayOutputStream(128);
    LcpArchiveFormat.writeVarInt(out, puts.size() + deletes.size());
    for (Map.Entry<String, byte[]> e : puts.entrySet()) {
      byte[] k = e.getKey().getBytes(StandardCharsets.UTF_8);
      byte[] v = e.getValue();
      byte[] old = anchor.get(e.getKey());
      byte[] patch = (old != null && old.length >= 32 && v.length >= 32)
          ? encodeSparseBytePatch(old, v)
          : null;
      if (patch != null && patch.length < (v.length * 3) / 4) {
        out.write(DIFF_OP_PATCH);
        LcpArchiveFormat.writeVarInt(out, k.length);
        out.write(k, 0, k.length);
        LcpArchiveFormat.writeVarInt(out, patch.length);
        out.write(patch, 0, patch.length);
      } else {
        out.write(DIFF_OP_PUT);
        LcpArchiveFormat.writeVarInt(out, k.length);
        out.write(k, 0, k.length);
        LcpArchiveFormat.writeVarInt(out, v.length);
        out.write(v, 0, v.length);
      }
    }
    for (String delKey : deletes) {
      out.write(DIFF_OP_DELETE);
      byte[] k = delKey.getBytes(StandardCharsets.UTF_8);
      LcpArchiveFormat.writeVarInt(out, k.length);
      out.write(k, 0, k.length);
    }
    byte[] raw = out.toByteArray();
    return sharedDict != null ? sharedDict.encodeIfSmaller(raw) : raw;
  }

  /** Applies a star-anchored {@code DictNbtDiff} payload onto a decoded anchor map. */
  public static Map<String, byte[]> applyDictNbtDiff(
      Map<String, byte[]> anchor, byte[] diffEncoded) throws LcpCorruptionException {
    return applyDictNbtDiff(anchor, diffEncoded, null);
  }

  /** Applies a {@code DictNbtDiff} payload using an optional archive-wide {@link SharedTokenDict}. */
  public static Map<String, byte[]> applyDictNbtDiff(
      Map<String, byte[]> anchor, byte[] diffEncoded, SharedTokenDict sharedDict)
      throws LcpCorruptionException {
    ByteBuffer peek = LcpArchiveFormat.wrapLe(diffEncoded);
    int first = LcpArchiveFormat.readVarInt(peek);
    if (first == SHARED_DICT_SENTINEL) {
      if (sharedDict == null) {
        throw new LcpCorruptionException(
            "SharedTokenDict required to decode shared-dict DictNbtDiff");
      }
      byte[] inner = decodeTokenCodedValue(peek, sharedDict.tokensArray());
      if (peek.hasRemaining()) {
        throw new LcpCorruptionException("Trailing bytes after shared-dict DictNbtDiff stream");
      }
      return applyDictNbtDiff(anchor, inner, null);
    }
    Map<String, byte[]> out = new TreeMap<>();
    for (Map.Entry<String, byte[]> e : anchor.entrySet()) {
      out.put(e.getKey(), Arrays.copyOf(e.getValue(), e.getValue().length));
    }
    ByteBuffer buf = peek;
    int opCount = first;
    if (opCount < 0 || opCount > 1_000_000) {
      throw new LcpCorruptionException("Invalid DictNbtDiff opCount: " + opCount);
    }
    for (int i = 0; i < opCount; i++) {
      if (!buf.hasRemaining()) {
        throw new LcpCorruptionException("Truncated DictNbtDiff op");
      }
      int op = buf.get() & 0xFF;
      int keyLen = LcpArchiveFormat.readVarInt(buf);
      if (keyLen < 0 || keyLen > buf.remaining()) {
        throw new LcpCorruptionException("Truncated DictNbtDiff key");
      }
      byte[] kb = new byte[keyLen];
      buf.get(kb);
      String key = new String(kb, StandardCharsets.UTF_8);
      if (op == DIFF_OP_PUT) {
        int valLen = LcpArchiveFormat.readVarInt(buf);
        if (valLen < 0 || valLen > buf.remaining()) {
          throw new LcpCorruptionException("Truncated DictNbtDiff value");
        }
        byte[] vb = new byte[valLen];
        buf.get(vb);
        out.put(key, vb);
      } else if (op == DIFF_OP_PATCH) {
        int patchLen = LcpArchiveFormat.readVarInt(buf);
        if (patchLen < 0 || patchLen > buf.remaining()) {
          throw new LcpCorruptionException("Truncated DictNbtDiff patch");
        }
        byte[] base = anchor.get(key);
        if (base == null) {
          throw new LcpCorruptionException("Missing anchor entry for DictNbtDiff patch key: " + key);
        }
        byte[] patchBytes = new byte[patchLen];
        buf.get(patchBytes);
        out.put(key, applySparseBytePatch(base, patchBytes));
      } else if (op == DIFF_OP_DELETE) {
        out.remove(key);
      } else {
        throw new LcpCorruptionException("Unknown DictNbtDiff op: " + op);
      }
    }
    return out;
  }

  /**
   * Encodes a zero-LZ star-anchored byte-level patch {@code anchor -> target} using linear
   * matching with a bounded {@value #PATCH_RESYNC_WINDOW}-byte resync window so shifted JSON/NBT
   * fields still delta-encode tightly ({@code PITR-01}, {@code PITR-03}).
   */
  static byte[] encodeSparseBytePatch(byte[] anchor, byte[] target) {
    ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(target.length, 256));
    LcpArchiveFormat.writeVarInt(out, target.length);
    int aLen = anchor.length;
    int tLen = target.length;
    int ai = 0;
    int ti = 0;
    int limit = (tLen * 3) / 4;
    while (ti < tLen) {
      int copyStart = ai;
      while (ai < aLen && ti < tLen && anchor[ai] == target[ti]) {
        ai++;
        ti++;
      }
      int copyLen = ai - copyStart;
      if (ti >= tLen) {
        LcpArchiveFormat.writeVarInt(out, copyLen);
        LcpArchiveFormat.writeVarInt(out, 0);
        LcpArchiveFormat.writeVarInt(out, 0);
        break;
      }
      // Scan ahead up to PATCH_RESYNC_WINDOW bytes to resync anchor/target after sparse mutation
      int skipA = -1;
      int skipT = -1;
      int maxA = Math.min(PATCH_RESYNC_WINDOW, aLen - ai);
      int maxT = Math.min(PATCH_RESYNC_WINDOW, tLen - ti);
      resync:
      for (int dist = 1; dist <= maxA + maxT; dist++) {
        int loA = Math.max(0, dist - maxT);
        int hiA = Math.min(dist, maxA);
        for (int da = loA; da <= hiA; da++) {
          int dt = dist - da;
          if (ai + da + PATCH_MIN_MATCH <= aLen && ti + dt + PATCH_MIN_MATCH <= tLen) {
            boolean match = true;
            for (int k = 0; k < PATCH_MIN_MATCH; k++) {
              if (anchor[ai + da + k] != target[ti + dt + k]) {
                match = false;
                break;
              }
            }
            if (match) {
              skipA = da;
              skipT = dt;
              break resync;
            }
          }
        }
      }
      if (skipA < 0) {
        // No resync within window -> emit remaining tail literal
        int insLen = tLen - ti;
        LcpArchiveFormat.writeVarInt(out, copyLen);
        LcpArchiveFormat.writeVarInt(out, aLen - ai);
        LcpArchiveFormat.writeVarInt(out, insLen);
        out.write(target, ti, insLen);
        break;
      }
      LcpArchiveFormat.writeVarInt(out, copyLen);
      LcpArchiveFormat.writeVarInt(out, skipA);
      LcpArchiveFormat.writeVarInt(out, skipT);
      if (skipT > 0) {
        out.write(target, ti, skipT);
      }
      ai += skipA;
      ti += skipT;
      if (out.size() >= limit) {
        return null;
      }
    }
    return out.size() < limit ? out.toByteArray() : null;
  }

  static byte[] applySparseBytePatch(byte[] anchor, byte[] patchBytes)
      throws LcpCorruptionException {
    ByteBuffer buf = LcpArchiveFormat.wrapLe(patchBytes);
    int expectedLen = LcpArchiveFormat.readVarInt(buf);
    if (expectedLen < 0 || expectedLen > LcpArchiveFormat.MAX_SLAB_BYTES) {
      throw new LcpCorruptionException("Invalid DictNbtDiff patch target length: " + expectedLen);
    }
    byte[] out = new byte[expectedLen];
    int ai = 0;
    int ti = 0;
    while (buf.hasRemaining()) {
      int copyLen = LcpArchiveFormat.readVarInt(buf);
      int skipA = LcpArchiveFormat.readVarInt(buf);
      int insLen = LcpArchiveFormat.readVarInt(buf);
      if (copyLen < 0
          || skipA < 0
          || insLen < 0
          || ai + copyLen > anchor.length
          || ti + copyLen + insLen > expectedLen
          || insLen > buf.remaining()) {
        throw new LcpCorruptionException("Corrupt DictNbtDiff sparse byte patch bounds");
      }
      if (copyLen > 0) {
        System.arraycopy(anchor, ai, out, ti, copyLen);
        ai += copyLen;
        ti += copyLen;
      }
      ai += skipA;
      if (ai > anchor.length) {
        throw new LcpCorruptionException("DictNbtDiff patch skip exceeds anchor length");
      }
      if (insLen > 0) {
        buf.get(out, ti, insLen);
        ti += insLen;
      }
    }
    if (ti != expectedLen) {
      throw new LcpCorruptionException(
          "DictNbtDiff patch output length mismatch: expected=" + expectedLen + " actual=" + ti);
    }
    return out;
  }

  /**
   * Encodes a star-anchored {@code VoxelDelta4D} ({@code codecKind = 3}) capturing sparse voxel
   * edits between an anchor {@code int[4096]} section and a target {@code int[4096]} section.
   */
  public static byte[] encodeVoxelDelta4D(int[] anchorVoxels, int[] currentVoxels) {
    if (anchorVoxels.length != 4096 || currentVoxels.length != 4096) {
      throw new IllegalArgumentException("Voxel sections must have length 4096");
    }
    long dirtyOctantMask = 0L;
    int[] changedPos = new int[4096];
    int[] changedState = new int[4096];
    int count = 0;
    Map<Integer, Integer> stateDict = new LinkedHashMap<>();
    List<Integer> states = new ArrayList<>();

    for (int yzx = 0; yzx < 4096; yzx++) {
      int cur = currentVoxels[yzx];
      if (cur != anchorVoxels[yzx]) {
        int y = (yzx >>> 8) & 15;
        int z = (yzx >>> 4) & 15;
        int x = yzx & 15;
        int octIdx = ((y >>> 2) << 4) | ((z >>> 2) << 2) | (x >>> 2);
        dirtyOctantMask |= (1L << octIdx);
        changedPos[count] = yzx;
        Integer local = stateDict.get(cur);
        if (local == null) {
          local = states.size();
          stateDict.put(cur, local);
          states.add(cur);
        }
        changedState[count] = local;
        count++;
      }
    }

    ByteArrayOutputStream rleOut = new ByteArrayOutputStream(64 + count * 2);
    LcpArchiveFormat.writeVarInt(rleOut, states.size());
    for (int st : states) {
      LcpArchiveFormat.writeVarInt(rleOut, st);
    }
    rleOut.write(0x03); // deltaFlags bit0=voxelPatch, bit1=contiguous RLE runs
    LcpArchiveFormat.writeLeLong(rleOut, dirtyOctantMask);

    // Count contiguous runs of identical state edits first.
    int runCount = 0;
    for (int i = 0; i < count; ) {
      int j = i + 1;
      while (j < count
          && changedPos[j] == changedPos[j - 1] + 1
          && changedState[j] == changedState[i]) {
        j++;
      }
      runCount++;
      i = j;
    }
    LcpArchiveFormat.writeVarInt(rleOut, runCount);
    int prevYzx = 0;
    for (int i = 0; i < count; ) {
      int j = i + 1;
      while (j < count
          && changedPos[j] == changedPos[j - 1] + 1
          && changedState[j] == changedState[i]) {
        j++;
      }
      int runLen = j - i;
      int delta = changedPos[i] - prevYzx;
      if (runLen == 1) {
        LcpArchiveFormat.writeVarInt(rleOut, delta << 1);
      } else {
        LcpArchiveFormat.writeVarInt(rleOut, (delta << 1) | 1);
        LcpArchiveFormat.writeVarInt(rleOut, runLen);
      }
      LcpArchiveFormat.writeVarInt(rleOut, changedState[i]);
      prevYzx = changedPos[j - 1];
      i = j;
    }
    byte[] rleBytes = rleOut.toByteArray();
    if (runCount < count) {
      return rleBytes;
    }

    ByteArrayOutputStream out = new ByteArrayOutputStream(64 + count * 3);
    LcpArchiveFormat.writeVarInt(out, states.size());
    for (int st : states) {
      LcpArchiveFormat.writeVarInt(out, st);
    }
    out.write(0x01); // deltaFlags bit0 = voxelPatch
    LcpArchiveFormat.writeLeLong(out, dirtyOctantMask);
    LcpArchiveFormat.writeVarInt(out, count);
    prevYzx = 0;
    for (int i = 0; i < count; i++) {
      LcpArchiveFormat.writeVarInt(out, changedPos[i] - prevYzx);
      prevYzx = changedPos[i];
      LcpArchiveFormat.writeVarInt(out, changedState[i]);
    }
    byte[] plainBytes = out.toByteArray();
    return rleBytes.length < plainBytes.length ? rleBytes : plainBytes;
  }

  /** Applies a {@code VoxelDelta4D} payload onto an anchor {@code int[4096]} section. */
  public static int[] applyVoxelDelta4D(int[] anchorVoxels, byte[] deltaEncoded)
      throws LcpCorruptionException {
    return applyVoxelDelta4D(anchorVoxels, deltaEncoded, 0, deltaEncoded.length);
  }

  /** Applies a {@code VoxelDelta4D} payload slice onto an anchor {@code int[4096]} section. */
  public static int[] applyVoxelDelta4D(
      int[] anchorVoxels, byte[] deltaEncoded, int off, int len) throws LcpCorruptionException {
    if (anchorVoxels.length != 4096) {
      throw new IllegalArgumentException("Anchor section must have length 4096");
    }
    if (off < 0 || len < 0 || off + len > deltaEncoded.length) {
      throw new LcpCorruptionException("Invalid VoxelDelta4D slice bounds");
    }
    int[] out = Arrays.copyOf(anchorVoxels, 4096);
    ByteBuffer buf = ByteBuffer.wrap(deltaEncoded, off, len).order(java.nio.ByteOrder.LITTLE_ENDIAN);
    int stateCount = LcpArchiveFormat.readVarInt(buf);
    if (stateCount < 0 || stateCount > 4096) {
      throw new LcpCorruptionException("Invalid VoxelDelta4D stateCount: " + stateCount);
    }
    int[] states = new int[stateCount];
    for (int i = 0; i < stateCount; i++) {
      states[i] = LcpArchiveFormat.readVarInt(buf);
    }
    if (!buf.hasRemaining()) {
      throw new LcpCorruptionException("Truncated VoxelDelta4D flags");
    }
    int flags = buf.get() & 0xFF;
    if ((flags & 0x01) != 0) {
      if (buf.remaining() < 8) {
        throw new LcpCorruptionException("Truncated VoxelDelta4D dirtyOctantMask");
      }
      buf.getLong(); // dirtyOctantMask64
      int entryCount = LcpArchiveFormat.readVarInt(buf);
      if (entryCount < 0 || entryCount > 4096) {
        throw new LcpCorruptionException("Invalid VoxelDelta4D deltaCount: " + entryCount);
      }
      boolean isRle = (flags & 0x02) != 0;
      int yzx = 0;
      for (int i = 0; i < entryCount; i++) {
        int rawDelta = LcpArchiveFormat.readVarInt(buf);
        int runLen = 1;
        if (isRle) {
          boolean hasRun = (rawDelta & 1) != 0;
          rawDelta >>>= 1;
          if (hasRun) {
            runLen = LcpArchiveFormat.readVarInt(buf);
          }
        }
        int localIdx = LcpArchiveFormat.readVarInt(buf);
        yzx += rawDelta;
        if (runLen < 1 || yzx < 0 || yzx + runLen > 4096 || localIdx < 0 || localIdx >= stateCount) {
          throw new LcpCorruptionException(
              "Out-of-bounds VoxelDelta4D entry yzx=" + yzx + " runLen=" + runLen + " localIdx=" + localIdx);
        }
        int st = states[localIdx];
        for (int k = 0; k < runLen; k++) {
          out[yzx + k] = st;
        }
        yzx += runLen - 1;
      }
    }
    return out;
  }
}
