package io.github.dailystruggle.anvil.audit;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Content-addressed, hardware {@code CRC-32C}-framed zero-LZ metadata pool
 * ({@code audit/meta/meta.lcam}) using predefined Minecraft token dictionaries, dynamic append-only
 * sub-token interning, and {@code <= 1}-hop star-anchored prior-reference patches so both RAM and
 * disk stay compact with direct {@code O(1)} random access and zero generic unpacking
 * ({@code goldleaf-ADR-055}, {@code AUDIT-01}, {@code S-004}).
 *
 * <p>Format compatibility: {@code flags = 0x01} (legacy raw 64-entry {@code CRC-32C} pages) remains
 * fully readable; {@code flags = 0x03} ({@code FLAG_PAGED_ZERO_LZ | FLAG_DICT_PRIOR_POOL}) writes
 * compact dictionary/prior-reference records inside the same 64-entry {@code CRC-32C}-isolated
 * pages (with reserved compression bit 31 strictly {@code 0}) followed by a {@code CRC-32C}-framed
 * dynamic token table.</p>
 *
 * @governedBy goldleaf-ADR-055
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-011
 * @trace S-004
 */
public final class LcauMetaPool {

  private static final int PAGE_ENTRIES = 64;
  private static final int FLAG_PAGED_ZERO_LZ = 0x01;
  private static final int FLAG_DICT_PRIOR_POOL = 0x02;

  private static final byte KIND_RAW = 0;
  private static final byte KIND_TOKENIZED_ANCHOR = 1;
  private static final byte KIND_PRIOR_PATCH = 2;

  private static final int MAX_DYNAMIC_TOKENS = 16_384;
  private static final int MAX_SEEN_ONCE_TOKENS = 32_768;
  private static final int PATCH_RESYNC_WINDOW = 24;
  private static final int PATCH_MIN_MATCH = 3;

  /**
   * Predefined static Minecraft SNBT/JSON/NBT/sign/command token dictionary ({@code <= 128} entries,
   * 1-byte direct index, {@code 0 B} stored on disk and {@code 0 B} per-archive heap).
   */
  private static final String[] STATIC_TOKEN_STRINGS = {
    // Compound JSON/SNBT structural phrases (longest-first within shared prefixes)
    "\"minecraft:enchantments\":{\"levels\":{",
    "\"minecraft:stored_enchantments\":",
    "\"minecraft:attribute_modifiers\":",
    "\"minecraft:written_book_content\":",
    "\"minecraft:potion_contents\":",
    "\"minecraft:enchantments\":",
    "\"minecraft:custom_name\":",
    "\"minecraft:repair_cost\":",
    "\"minecraft:unbreakable\":",
    "\"minecraft:container\":",
    "\"minecraft:damage\":",
    "\"minecraft:lore\":",
    "\"minecraft:feather_falling\":",
    "\"minecraft:sweeping_edge\":",
    "\"minecraft:aqua_affinity\":",
    "\"minecraft:depth_strider\":",
    "\"minecraft:respiration\":",
    "\"minecraft:fire_aspect\":",
    "\"minecraft:efficiency\":",
    "\"minecraft:unbreaking\":",
    "\"minecraft:protection\":",
    "\"minecraft:silk_touch\":",
    "\"minecraft:sharpness\":",
    "\"minecraft:knockback\":",
    "\"minecraft:infinity\":",
    "\"minecraft:mending\":",
    "\"minecraft:fortune\":",
    "\"minecraft:looting\":",
    "\"minecraft:power\":",
    "\"minecraft:flame\":",
    "\"minecraft:punch\":",
    "{\"id\":\"minecraft:",
    ",\"components\":{",
    "\"components\":{",
    "\"levels\":{",
    "{\"text\":\"",
    "\"text\":\"",
    "{\\\"text\\\":\\\"",
    // Bare identifiers (match both JSON/SNBT and binary Mojang NBT tag names/values)
    "minecraft:stored_enchantments",
    "minecraft:attribute_modifiers",
    "minecraft:written_book_content",
    "minecraft:netherite_pickaxe",
    "minecraft:totem_of_undying",
    "minecraft:diamond_pickaxe",
    "minecraft:feather_falling",
    "minecraft:netherite_ingot",
    "minecraft:netherite_sword",
    "minecraft:potion_contents",
    "minecraft:enchanted_book",
    "minecraft:firework_rocket",
    "minecraft:netherite_axe",
    "minecraft:diamond_sword",
    "minecraft:sweeping_edge",
    "minecraft:aqua_affinity",
    "minecraft:depth_strider",
    "minecraft:enchantments",
    "minecraft:golden_apple",
    "minecraft:custom_name",
    "minecraft:repair_cost",
    "minecraft:diamond_axe",
    "minecraft:shulker_box",
    "minecraft:cobblestone",
    "minecraft:respiration",
    "minecraft:fire_aspect",
    "minecraft:unbreakable",
    "minecraft:efficiency",
    "minecraft:unbreaking",
    "minecraft:protection",
    "minecraft:silk_touch",
    "minecraft:iron_ingot",
    "minecraft:gold_ingot",
    "minecraft:oak_planks",
    "minecraft:sharpness",
    "minecraft:knockback",
    "minecraft:container",
    "minecraft:crossbow",
    "minecraft:infinity",
    "minecraft:mending",
    "minecraft:fortune",
    "minecraft:looting",
    "minecraft:trident",
    "minecraft:diamond",
    "minecraft:emerald",
    "minecraft:damage",
    "minecraft:elytra",
    "minecraft:power",
    "minecraft:flame",
    "minecraft:punch",
    "minecraft:lore",
    "minecraft:mace",
    "minecraft:bow",
    "minecraft:",
    "Enchantments",
    "RepairCost",
    "components",
    "display",
    "levels",
    "Items",
    "Count",
    "Slot",
    "Lore",
    "Name",
    "FRONT:",
    "BACK:",
    "\\\"",
    "\":\"",
    "\",\"",
    "\":",
    ",\"",
    "}}",
    "]}",
    "\"}",
    "\"}"
  };

  private static final byte[][] STATIC_TOKENS;
  private static final int[][] STATIC_BY_FIRST_BYTE = new int[256][];

  static {
    // Deduplicate static tokens cleanly and cap at 128 (0x00..0x7F 1-byte direct opcode).
    List<byte[]> unique = new ArrayList<>();
    Set<String> seen = new HashSet<>();
    for (String s : STATIC_TOKEN_STRINGS) {
      if (seen.add(s) && unique.size() < 128) {
        unique.add(s.getBytes(StandardCharsets.UTF_8));
      }
    }
    STATIC_TOKENS = unique.toArray(new byte[0][]);
    @SuppressWarnings("unchecked")
    List<Integer>[] buckets = new List[256];
    for (int i = 0; i < STATIC_TOKENS.length; i++) {
      int b0 = STATIC_TOKENS[i][0] & 0xFF;
      if (buckets[b0] == null) {
        buckets[b0] = new ArrayList<>();
      }
      buckets[b0].add(i);
    }
    for (int b = 0; b < 256; b++) {
      if (buckets[b] != null) {
        buckets[b].sort((a, c) -> Integer.compare(STATIC_TOKENS[c].length, STATIC_TOKENS[a].length));
        STATIC_BY_FIRST_BYTE[b] = buckets[b].stream().mapToInt(Integer::intValue).toArray();
      }
    }
  }

  private final Path metaFile;

  // Compact in-RAM arena storing exact encoded records (Disk = Memory, zero raw List<byte[]> bloat).
  private byte[] arena = new byte[4096];
  private int arenaLen = 0;
  private int[] entryOffsets = new int[256];
  private byte[] entryKinds = new byte[256];
  private int entryCount = 1; // Entry 0 is always the empty sentinel.

  private final Map<Long, List<Integer>> hashIndex = new HashMap<>();
  private final Map<Long, Integer> templateAnchorIndex = new HashMap<>();

  // Dynamic append-only sub-token dictionary (promoted only on >= 2nd occurrence -> zero dead tokens).
  private final List<byte[]> dynamicTokens = new ArrayList<>();
  private final Map<Long, List<Integer>> dynamicTokenIndex = new HashMap<>();
  private final Set<Long> seenCandidateTokensOnce = new HashSet<>();

  // Strictly byte-budgeted decoded-blob LRU cache (<= 4 MiB RAM, S-002) eliminating repeated
  // tokenized-anchor + prior-patch decoding during multi-thousand-row radius queries.
  private static final int MAX_DECODED_CACHE_BYTES = 4 * 1024 * 1024;
  private static final int MAX_SINGLE_CACHED_BLOB_BYTES = 256 * 1024;
  private final java.util.LinkedHashMap<Integer, byte[]> decodedCache =
      new java.util.LinkedHashMap<>(256, 0.75f, true);
  private int decodedCacheBytes = 0;

  private long dedupHits;
  private long priorPatchHits;
  private int persistedCount = 1;
  private int persistedDictCount = 0;

  public LcauMetaPool(Path metaDir) throws IOException {
    Objects.requireNonNull(metaDir, "metaDir");
    Files.createDirectories(metaDir);
    this.metaFile = metaDir.resolve("meta.lcam");
    // Entry 0 = empty sentinel occupying [0, 0).
    entryOffsets[0] = 0;
    entryOffsets[1] = 0;
    entryKinds[0] = KIND_RAW;
    if (Files.exists(metaFile)) {
      loadFromDisk();
      this.persistedCount = entryCount;
      this.persistedDictCount = dynamicTokens.size();
    }
  }

  /** Returns {@code true} when newly interned entries have not yet been written to disk. */
  public boolean isDirty() {
    return entryCount > persistedCount || dynamicTokens.size() > persistedDictCount;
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
        try {
          if (Arrays.equals(resolveInternal(id), payload)) {
            dedupHits++;
            return id;
          }
        } catch (LcauCorruptionException ex) {
          throw new IllegalStateException("Corrupt in-memory LcauMetaPool entry id=" + id, ex);
        }
      }
    }

    // 1. Check for a <= 1-hop star-anchored prior reference matching this structural template.
    long templateSig = templateSignature64(payload);
    Integer priorAnchorId = templateAnchorIndex.get(templateSig);
    byte[] priorPatchBytes = null;
    if (priorAnchorId != null && priorAnchorId > 0 && priorAnchorId < entryCount) {
      try {
        byte[] anchorPayload = resolveInternal(priorAnchorId);
        priorPatchBytes = encodePriorPatch(priorAnchorId, anchorPayload, payload);
      } catch (LcauCorruptionException ex) {
        priorPatchBytes = null;
      }
    }

    // 2. Encode as tokenized anchor (static + dynamic dict) if no compact prior patch beat raw.
    byte[] tokenizedBytes = encodeTokenizedAnchor(payload, priorPatchBytes == null);

    byte chosenKind;
    byte[] chosenRecord;
    int rawLen = payload.length;
    int tokLen = tokenizedBytes.length;
    int patchLen = priorPatchBytes != null ? priorPatchBytes.length : Integer.MAX_VALUE;

    if (patchLen < tokLen && patchLen < rawLen) {
      chosenKind = KIND_PRIOR_PATCH;
      chosenRecord = priorPatchBytes;
      priorPatchHits++;
    } else if (tokLen < rawLen) {
      chosenKind = KIND_TOKENIZED_ANCHOR;
      chosenRecord = tokenizedBytes;
    } else {
      chosenKind = KIND_RAW;
      chosenRecord = payload;
    }

    int id = appendRecord(chosenKind, chosenRecord);
    hashIndex.computeIfAbsent(hash, ignored -> new ArrayList<>(1)).add(id);
    if (chosenKind != KIND_PRIOR_PATCH) {
      templateAnchorIndex.putIfAbsent(templateSig, id);
    }
    return id;
  }

  /** Resolves {@code metaId} to a defensive copy of its exact payload bytes ({@code S-004}). */
  public byte[] resolve(int metaId) throws LcauCorruptionException {
    byte[] shared = resolveShared(metaId);
    return shared.length == 0 ? shared : Arrays.copyOf(shared, shared.length);
  }

  /**
   * Package-private read-only resolution returning a cached immutable array (callers such as
   * {@link LcauArchiveFormat.AuditEvent} perform their own defensive copy, avoiding double-copy).
   */
  byte[] resolveShared(int metaId) throws LcauCorruptionException {
    if (metaId < 0 || metaId >= entryCount) {
      throw new LcauCorruptionException("Out-of-bounds LcauMetaPool metaId: " + metaId);
    }
    if (metaId == 0) {
      return new byte[0];
    }
    return resolveInternal(metaId);
  }

  private byte[] resolveInternal(int metaId) throws LcauCorruptionException {
    synchronized (decodedCache) {
      byte[] hit = decodedCache.get(metaId);
      if (hit != null) {
        return hit;
      }
    }
    int start = entryOffsets[metaId];
    int end = entryOffsets[metaId + 1];
    byte kind = entryKinds[metaId];
    byte[] decoded;
    if (kind == KIND_RAW) {
      decoded = Arrays.copyOfRange(arena, start, end);
    } else if (kind == KIND_TOKENIZED_ANCHOR) {
      decoded = decodeTokenizedAnchor(arena, start, end);
    } else if (kind == KIND_PRIOR_PATCH) {
      decoded = decodePriorPatch(arena, start, end);
    } else {
      throw new LcauCorruptionException("Unknown LcauMetaPool entry kind: " + kind);
    }
    if (decoded.length <= MAX_SINGLE_CACHED_BLOB_BYTES) {
      synchronized (decodedCache) {
        byte[] prev = decodedCache.put(metaId, decoded);
        if (prev != null) {
          decodedCacheBytes -= prev.length;
        }
        decodedCacheBytes += decoded.length;
        while (decodedCacheBytes > MAX_DECODED_CACHE_BYTES && decodedCache.size() > 1) {
          var it = decodedCache.entrySet().iterator();
          byte[] evicted = it.next().getValue();
          it.remove();
          decodedCacheBytes -= evicted.length;
        }
      }
    }
    return decoded;
  }

  private int appendRecord(byte kind, byte[] record) {
    int id = entryCount;
    if (id + 2 > entryOffsets.length) {
      int next = entryOffsets.length << 1;
      entryOffsets = Arrays.copyOf(entryOffsets, next);
      entryKinds = Arrays.copyOf(entryKinds, next);
    }
    int needed = arenaLen + record.length;
    if (needed > arena.length) {
      int next = Math.max(needed, arena.length << 1);
      arena = Arrays.copyOf(arena, next);
    }
    System.arraycopy(record, 0, arena, arenaLen, record.length);
    entryOffsets[id] = arenaLen;
    arenaLen += record.length;
    entryOffsets[id + 1] = arenaLen;
    entryKinds[id] = kind;
    entryCount = id + 1;
    return id;
  }

  // =========================================================================
  // Zero-LZ Direct-Access Tokenization & 1-Hop Prior-Reference Codec
  // =========================================================================

  private byte[] encodeTokenizedAnchor(byte[] payload, boolean allowPromoteDynamic) {
    ByteArrayOutputStream out = new ByteArrayOutputStream(payload.length);
    int pos = 0;
    int len = payload.length;
    int litStart = 0;

    while (pos < len) {
      // 1. Check predefined static dictionary (1 byte opcode 0x00..0x7F).
      int staticId = matchStaticToken(payload, pos, len);
      if (staticId >= 0) {
        flushLiteral(out, payload, litStart, pos);
        out.write(staticId & 0x7F);
        pos += STATIC_TOKENS[staticId].length;
        litStart = pos;
        continue;
      }

      // 2. Check structural word/identifier run for dynamic dictionary (2 byte opcode 0x80..0xBF).
      int tokenEnd = scanDynamicCandidateEnd(payload, pos, len);
      if (tokenEnd - pos >= 5) {
        int tokLen = tokenEnd - pos;
        long tokHash = LcpArchiveFormat.contentHash64(payload, pos, tokLen);
        int dynId = findDynamicToken(tokHash, payload, pos, tokLen);
        if (dynId >= 0) {
          flushLiteral(out, payload, litStart, pos);
          out.write(0x80 | ((dynId >>> 8) & 0x3F));
          out.write(dynId & 0xFF);
          pos = tokenEnd;
          litStart = pos;
          continue;
        }
        if (allowPromoteDynamic && dynamicTokens.size() < MAX_DYNAMIC_TOKENS) {
          if (seenCandidateTokensOnce.contains(tokHash)) {
            int newDynId = registerDynamicToken(tokHash, Arrays.copyOfRange(payload, pos, tokenEnd));
            flushLiteral(out, payload, litStart, pos);
            out.write(0x80 | ((newDynId >>> 8) & 0x3F));
            out.write(newDynId & 0xFF);
            pos = tokenEnd;
            litStart = pos;
            continue;
          } else if (seenCandidateTokensOnce.size() < MAX_SEEN_ONCE_TOKENS) {
            seenCandidateTokensOnce.add(tokHash);
          }
        }
      }
      pos++;
    }
    flushLiteral(out, payload, litStart, len);
    return out.toByteArray();
  }

  private byte[] decodeTokenizedAnchor(byte[] buf, int start, int end)
      throws LcauCorruptionException {
    ByteArrayOutputStream out = new ByteArrayOutputStream((end - start) * 2);
    int pos = start;
    while (pos < end) {
      int b0 = buf[pos++] & 0xFF;
      if (b0 < 0x80) {
        if (b0 >= STATIC_TOKENS.length) {
          throw new LcauCorruptionException("Invalid static meta token id=" + b0);
        }
        byte[] tok = STATIC_TOKENS[b0];
        out.write(tok, 0, tok.length);
      } else if (b0 < 0xC0) {
        if (pos >= end) {
          throw new LcauCorruptionException("Truncated dynamic meta token reference");
        }
        int b1 = buf[pos++] & 0xFF;
        int dynId = ((b0 & 0x3F) << 8) | b1;
        if (dynId >= dynamicTokens.size()) {
          throw new LcauCorruptionException("Out-of-bounds dynamic meta token id=" + dynId);
        }
        byte[] tok = dynamicTokens.get(dynId);
        out.write(tok, 0, tok.length);
      } else if (b0 < 0xFF) {
        int litLen = (b0 - 0xC0) + 1;
        if (pos + litLen > end) {
          throw new LcauCorruptionException("Truncated short literal in meta token stream");
        }
        out.write(buf, pos, litLen);
        pos += litLen;
      } else {
        ByteBuffer bb = ByteBuffer.wrap(buf, pos, end - pos).order(ByteOrder.LITTLE_ENDIAN);
        int litLen;
        try {
          litLen = LcpArchiveFormat.readVarInt(bb);
        } catch (LcpArchiveFormat.LcpCorruptionException ex) {
          throw new LcauCorruptionException("Corrupt long literal length in meta stream", ex);
        }
        pos = bb.position();
        if (litLen < 0 || pos + litLen > end) {
          throw new LcauCorruptionException("Truncated long literal in meta token stream");
        }
        out.write(buf, pos, litLen);
        pos += litLen;
      }
    }
    return out.toByteArray();
  }

  /**
   * Encodes a {@code <= 1}-hop star-anchored sparse patch from immutable {@code anchor} to
   * {@code target}. Returns {@code null} if the patch is not compact.
   */
  private static byte[] encodePriorPatch(int anchorId, byte[] anchor, byte[] target) {
    ByteArrayOutputStream ops = new ByteArrayOutputStream(32);
    int ai = 0;
    int ti = 0;
    int aLen = anchor.length;
    int tLen = target.length;
    int patchCount = 0;

    while (ai < aLen || ti < tLen) {
      int matchStartA = ai;
      while (ai < aLen && ti < tLen && anchor[ai] == target[ti]) {
        ai++;
        ti++;
      }
      int skip = ai - matchStartA;
      if (ai == aLen && ti == tLen) {
        break;
      }

      // Find nearest resync point within bounded window [0..PATCH_RESYNC_WINDOW].
      int bestDa = aLen - ai;
      int bestDt = tLen - ti;
      int bestCost = bestDa + bestDt;
      int maxDa = Math.min(PATCH_RESYNC_WINDOW, aLen - ai);
      int maxDt = Math.min(PATCH_RESYNC_WINDOW, tLen - ti);
      boolean found = false;

      for (int sum = 1; sum <= maxDa + maxDt && !found; sum++) {
        int daMin = Math.max(0, sum - maxDt);
        int daMax = Math.min(sum, maxDa);
        for (int da = daMin; da <= daMax; da++) {
          int dt = sum - da;
          int na = ai + da;
          int nt = ti + dt;
          if (na == aLen && nt == tLen) {
            bestDa = da;
            bestDt = dt;
            bestCost = sum;
            found = true;
            break;
          }
          if (matchesAhead(anchor, na, target, nt, PATCH_MIN_MATCH)) {
            bestDa = da;
            bestDt = dt;
            bestCost = sum;
            found = true;
            break;
          }
        }
      }

      if (!found && bestCost > 64) {
        return null; // Divergent payload — fall back to tokenized anchor cleanly.
      }
      LcpArchiveFormat.writeVarInt(ops, skip);
      LcpArchiveFormat.writeVarInt(ops, bestDa);
      LcpArchiveFormat.writeVarInt(ops, bestDt);
      if (bestDt > 0) {
        ops.write(target, ti, bestDt);
      }
      ai += bestDa;
      ti += bestDt;
      patchCount++;
      if (ops.size() >= target.length) {
        return null;
      }
    }

    ByteArrayOutputStream framed = new ByteArrayOutputStream(ops.size() + 8);
    LcpArchiveFormat.writeVarInt(framed, anchorId);
    LcpArchiveFormat.writeVarInt(framed, patchCount);
    byte[] opBytes = ops.toByteArray();
    framed.write(opBytes, 0, opBytes.length);
    return framed.toByteArray();
  }

  private byte[] decodePriorPatch(byte[] buf, int start, int end) throws LcauCorruptionException {
    ByteBuffer bb = ByteBuffer.wrap(buf, start, end - start).order(ByteOrder.LITTLE_ENDIAN);
    final int anchorId;
    final int patchCount;
    try {
      anchorId = LcpArchiveFormat.readVarInt(bb);
      patchCount = LcpArchiveFormat.readVarInt(bb);
    } catch (LcpArchiveFormat.LcpCorruptionException ex) {
      throw new LcauCorruptionException("Corrupt prior patch header", ex);
    }
    if (anchorId <= 0 || anchorId >= entryCount) {
      throw new LcauCorruptionException("Out-of-bounds prior anchorId=" + anchorId);
    }
    if (entryKinds[anchorId] == KIND_PRIOR_PATCH) {
      throw new LcauCorruptionException("Illegal chained prior patch reference anchorId=" + anchorId);
    }
    byte[] anchor = resolveInternal(anchorId);
    ByteArrayOutputStream out = new ByteArrayOutputStream(anchor.length + 16);
    int ai = 0;
    for (int p = 0; p < patchCount; p++) {
      final int skip;
      final int delLen;
      final int insLen;
      try {
        skip = LcpArchiveFormat.readVarInt(bb);
        delLen = LcpArchiveFormat.readVarInt(bb);
        insLen = LcpArchiveFormat.readVarInt(bb);
      } catch (LcpArchiveFormat.LcpCorruptionException ex) {
        throw new LcauCorruptionException("Corrupt prior patch op", ex);
      }
      if (skip < 0 || delLen < 0 || insLen < 0 || ai + skip + delLen > anchor.length || insLen > bb.remaining()) {
        throw new LcauCorruptionException("Out-of-bounds prior patch op on anchorId=" + anchorId);
      }
      if (skip > 0) {
        out.write(anchor, ai, skip);
        ai += skip;
      }
      ai += delLen;
      if (insLen > 0) {
        out.write(buf, bb.position(), insLen);
        bb.position(bb.position() + insLen);
      }
    }
    if (ai < anchor.length) {
      out.write(anchor, ai, anchor.length - ai);
    }
    return out.toByteArray();
  }

  private static boolean matchesAhead(byte[] a, int ai, byte[] b, int bi, int minMatch) {
    int remA = a.length - ai;
    int remB = b.length - bi;
    int need = Math.min(minMatch, Math.min(remA, remB));
    if (need <= 0) {
      return remA == 0 && remB == 0;
    }
    if (need < minMatch && remA != remB) {
      return false;
    }
    for (int k = 0; k < need; k++) {
      if (a[ai + k] != b[bi + k]) {
        return false;
      }
    }
    return true;
  }

  /**
   * Computes a fast structural template fingerprint for 1-hop prior-anchor lookup, stripping
   * numeric digits (SNBT/JSON/sign counters) and non-identifier binary bytes (binary NBT ints).
   */
  private static long templateSignature64(byte[] payload) {
    boolean binaryNbt = payload.length >= 3 && payload[0] == 0x0A;
    long h = 0x9E3779B97F4A7C15L ^ ((long) (payload.length >>> 5) * 0xBF58476D1CE4E5B9L);
    boolean inDigits = false;
    for (int i = 0; i < payload.length; i++) {
      int b = payload[i] & 0xFF;
      if (b >= '0' && b <= '9') {
        if (!inDigits) {
          h = mix64(h ^ '#');
          inDigits = true;
        }
        continue;
      }
      inDigits = false;
      if (binaryNbt && (b < 0x20 || b > 0x7E)) {
        continue;
      }
      h = mix64(h ^ b);
    }
    return h;
  }

  private static long mix64(long z) {
    z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
    z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
    return z ^ (z >>> 31);
  }

  private static int matchStaticToken(byte[] buf, int pos, int len) {
    int[] candidates = STATIC_BY_FIRST_BYTE[buf[pos] & 0xFF];
    if (candidates == null) {
      return -1;
    }
    for (int id : candidates) {
      byte[] tok = STATIC_TOKENS[id];
      int tLen = tok.length;
      if (pos + tLen <= len && Arrays.equals(buf, pos, pos + tLen, tok, 0, tLen)) {
        return id;
      }
    }
    return -1;
  }

  private static int scanDynamicCandidateEnd(byte[] buf, int pos, int len) {
    int b0 = buf[pos] & 0xFF;
    if (!isTokenChar(b0)) {
      return pos;
    }
    int end = pos + 1;
    int max = Math.min(len, pos + 48);
    boolean hasAlpha = (b0 >= 'a' && b0 <= 'z') || (b0 >= 'A' && b0 <= 'Z');
    while (end < max) {
      int b = buf[end] & 0xFF;
      if (!isTokenChar(b)) {
        break;
      }
      if ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) {
        hasAlpha = true;
      }
      end++;
    }
    return hasAlpha ? end : pos;
  }

  private static boolean isTokenChar(int b) {
    return (b >= 'a' && b <= 'z')
        || (b >= 'A' && b <= 'Z')
        || b == '_'
        || b == ':'
        || b == '.'
        || b == '-'
        || b == '/';
  }

  private int findDynamicToken(long tokHash, byte[] buf, int pos, int len) {
    List<Integer> ids = dynamicTokenIndex.get(tokHash);
    if (ids == null) {
      return -1;
    }
    for (int id : ids) {
      byte[] tok = dynamicTokens.get(id);
      if (tok.length == len && Arrays.equals(buf, pos, pos + len, tok, 0, len)) {
        return id;
      }
    }
    return -1;
  }

  private int registerDynamicToken(long tokHash, byte[] token) {
    int id = dynamicTokens.size();
    dynamicTokens.add(token);
    dynamicTokenIndex.computeIfAbsent(tokHash, ignored -> new ArrayList<>(1)).add(id);
    return id;
  }

  private static void flushLiteral(ByteArrayOutputStream out, byte[] buf, int start, int end) {
    int pos = start;
    while (pos < end) {
      int rem = end - pos;
      if (rem <= 63) {
        out.write(0xC0 + (rem - 1));
        out.write(buf, pos, rem);
        pos += rem;
      } else {
        out.write(0xFF);
        LcpArchiveFormat.writeVarInt(out, rem);
        out.write(buf, pos, rem);
        pos += rem;
      }
    }
  }

  // =========================================================================
  // Fault-Isolated 64-Entry CRC-32C Paged Persistence (Zero-LZ, bit 31 == 0)
  // =========================================================================

  /** Atomically flushes the metadata pool in 64-entry {@code CRC-32C}-isolated zero-LZ pages. */
  public void flush() throws IOException {
    flush(true);
  }

  /**
   * Atomically flushes dirty metadata pool entries in 64-entry {@code CRC-32C}-isolated zero-LZ
   * pages with compact dictionary/prior-reference records; no-ops with zero disk I/O when clean.
   */
  public void flush(boolean fsync) throws IOException {
    if (!isDirty() && Files.exists(metaFile)) {
      return;
    }
    ByteArrayOutputStream out = new ByteArrayOutputStream(256 + arenaLen + dynamicTokens.size() * 16);
    LcpArchiveFormat.writeLeInt(out, LcauArchiveFormat.META_MAGIC);
    out.write(LcauArchiveFormat.FORMAT_VERSION & 0xFF);
    out.write((LcauArchiveFormat.FORMAT_VERSION >>> 8) & 0xFF);
    out.write(FLAG_PAGED_ZERO_LZ | FLAG_DICT_PRIOR_POOL);
    out.write(0);
    LcpArchiveFormat.writeLeInt(out, entryCount - 1);

    for (int start = 1; start < entryCount; start += PAGE_ENTRIES) {
      int end = Math.min(entryCount, start + PAGE_ENTRIES);
      int pageCount = end - start;
      ByteArrayOutputStream pageRaw = new ByteArrayOutputStream(pageCount * 24);
      LcpArchiveFormat.writeVarInt(pageRaw, pageCount);
      for (int id = start; id < end; id++) {
        int off = entryOffsets[id];
        int len = entryOffsets[id + 1] - off;
        pageRaw.write(entryKinds[id] & 0xFF);
        LcpArchiveFormat.writeVarInt(pageRaw, len);
        pageRaw.write(arena, off, len);
      }
      byte[] rawBytes = pageRaw.toByteArray();
      // Bit 31 of lenField is reserved 0 (strictly zero-LZ content-addressed pages).
      LcpArchiveFormat.writeLeInt(out, rawBytes.length);
      LcpArchiveFormat.writeLeInt(out, LcpArchiveFormat.crc32c(rawBytes, 0, rawBytes.length));
      out.write(rawBytes, 0, rawBytes.length);
    }

    // Trailing CRC-32C-framed dynamic sub-token dictionary (bit 31 == 0).
    ByteArrayOutputStream dictRaw = new ByteArrayOutputStream(16 + dynamicTokens.size() * 16);
    LcpArchiveFormat.writeVarInt(dictRaw, dynamicTokens.size());
    for (byte[] tok : dynamicTokens) {
      LcpArchiveFormat.writeVarInt(dictRaw, tok.length);
      dictRaw.write(tok, 0, tok.length);
    }
    byte[] dictBytes = dictRaw.toByteArray();
    LcpArchiveFormat.writeLeInt(out, dictBytes.length);
    LcpArchiveFormat.writeLeInt(out, LcpArchiveFormat.crc32c(dictBytes, 0, dictBytes.length));
    out.write(dictBytes, 0, dictBytes.length);

    byte[] body = out.toByteArray();
    int fileCrc = LcpArchiveFormat.crc32c(body, 0, body.length);
    ByteArrayOutputStream framed = new ByteArrayOutputStream(body.length + 4);
    framed.write(body, 0, body.length);
    LcpArchiveFormat.writeLeInt(framed, fileCrc);
    LcpArchiveFormat.writeAtomicFile(metaFile, framed.toByteArray(), fsync);
    persistedCount = entryCount;
    persistedDictCount = dynamicTokens.size();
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
    int flags = buf.get() & 0xFF;
    int reserved = buf.get() & 0xFF;
    if (reserved != 0 || (flags & ~(FLAG_PAGED_ZERO_LZ | FLAG_DICT_PRIOR_POOL)) != 0) {
      throw new LcauCorruptionException("Unsupported meta.lcam flags=0x" + Integer.toHexString(flags));
    }
    boolean hasDictPrior = (flags & FLAG_DICT_PRIOR_POOL) != 0;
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
          byte kind = KIND_RAW;
          if (hasDictPrior) {
            if (!pbuf.hasRemaining()) {
              throw new LcauCorruptionException("Truncated meta.lcam entry kind at id=" + (loaded + 1));
            }
            kind = pbuf.get();
            if (kind < KIND_RAW || kind > KIND_PRIOR_PATCH) {
              throw new LcauCorruptionException("Invalid meta.lcam entry kind=" + kind);
            }
          }
          int eLen = LcpArchiveFormat.readVarInt(pbuf);
          if (eLen < 0 || eLen > pbuf.remaining()) {
            throw new LcauCorruptionException("Truncated meta.lcam entry at id=" + (loaded + 1));
          }
          byte[] rec = new byte[eLen];
          pbuf.get(rec);
          appendRecord(kind, rec);
          loaded++;
        }
      }

      if (hasDictPrior) {
        if (buf.remaining() < 8) {
          throw new LcauCorruptionException("Truncated meta.lcam dynamic dictionary header");
        }
        int dictLenField = buf.getInt();
        if ((dictLenField & 0x8000_0000) != 0) {
          throw new LcauCorruptionException("Reserved meta.lcam dict bit 31 must be 0");
        }
        int dictCrc = buf.getInt();
        if (dictLenField < 0 || dictLenField > buf.remaining()) {
          throw new LcauCorruptionException("Truncated meta.lcam dynamic dictionary payload");
        }
        byte[] dictBytes = new byte[dictLenField];
        buf.get(dictBytes);
        if (LcpArchiveFormat.crc32c(dictBytes, 0, dictLenField) != dictCrc) {
          throw new LcauCorruptionException("Dynamic dictionary CRC-32C mismatch in meta.lcam");
        }
        ByteBuffer dbuf = ByteBuffer.wrap(dictBytes).order(ByteOrder.LITTLE_ENDIAN);
        int dictCount = LcpArchiveFormat.readVarInt(dbuf);
        if (dictCount < 0 || dictCount > MAX_DYNAMIC_TOKENS) {
          throw new LcauCorruptionException("Invalid meta.lcam dynamic dictionary count=" + dictCount);
        }
        for (int i = 0; i < dictCount; i++) {
          int tLen = LcpArchiveFormat.readVarInt(dbuf);
          if (tLen < 0 || tLen > dbuf.remaining()) {
            throw new LcauCorruptionException("Truncated dynamic token at index=" + i);
          }
          byte[] tok = new byte[tLen];
          dbuf.get(tok);
          long h = LcpArchiveFormat.contentHash64(tok, 0, tok.length);
          registerDynamicToken(h, tok);
        }
      }

      // Rebuild in-RAM dedup and template-anchor lookup indexes directly from loaded records.
      for (int id = 1; id < entryCount; id++) {
        byte[] decoded = resolveInternal(id);
        long h = LcpArchiveFormat.contentHash64(decoded, 0, decoded.length);
        hashIndex.computeIfAbsent(h, ignored -> new ArrayList<>(1)).add(id);
        if (entryKinds[id] != KIND_PRIOR_PATCH) {
          templateAnchorIndex.putIfAbsent(templateSignature64(decoded), id);
        }
      }
    } catch (LcpArchiveFormat.LcpCorruptionException ex) {
      throw new LcauCorruptionException("Corrupt meta.lcam page stream: " + ex.getMessage(), ex);
    }
  }

  public int size() {
    return entryCount - 1;
  }

  public long dedupHits() {
    return dedupHits;
  }

  /** Number of entries stored as {@code <= 1}-hop star-anchored prior-reference patches. */
  public long priorPatchHits() {
    return priorPatchHits;
  }

  /** Current compact in-RAM arena size in bytes ({@code Disk = Memory}). */
  public int arenaBytes() {
    return arenaLen;
  }

  /** Number of interned dynamic sub-tokens in the dictionary. */
  public int dynamicTokenCount() {
    return dynamicTokens.size();
  }

  public Path metaFile() {
    return metaFile;
  }
}
