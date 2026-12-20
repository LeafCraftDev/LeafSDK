package io.github.dailystruggle.anvil.audit;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.SecDedOutcome;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Extended Hamming {@code (72, 64)} {@code SEC-DED}-protected Zone Map directory
 * ({@code audit/zone/zonemap.lcaz}) enabling sub-millisecond region, chunk, actor, material, and
 * time-range pruning before reading any immutable {@code LCAU-1.0} data slab
 * ({@code goldleaf-ADR-055}, {@code AUDIT-03}, {@code AUDIT-05}).
 *
 * @governedBy goldleaf-ADR-055
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-011
 * @trace S-004
 */
public final class LcauZoneMap {

  /** Immutable metadata entry indexing one region-epoch {@code LCAU-1.0} segment. */
  public record ZoneEntry(
      long segmentId,
      String worldId,
      int rx,
      int rz,
      long epochId,
      long minTick,
      long maxTick,
      long[] chunkMask1024,
      long actorBloom64,
      long materialBloom64,
      int actionMask16,
      int dataSegCrc32c,
      long pitrStartEpochId,
      long pitrEndEpochId) {

    public ZoneEntry {
      Objects.requireNonNull(worldId, "worldId");
      if (chunkMask1024 == null || chunkMask1024.length != 16) {
        throw new IllegalArgumentException("chunkMask1024 must have length 16 (1024 bits)");
      }
      chunkMask1024 = Arrays.copyOf(chunkMask1024, 16);
    }

    @Override
    public long[] chunkMask1024() {
      return Arrays.copyOf(chunkMask1024, 16);
    }

    /** Returns {@code true} if local chunk index {@code 0..1023} has events in this segment. */
    public boolean hasChunk(int chunkLocalIdx) {
      int word = chunkLocalIdx >>> 6;
      int bit = chunkLocalIdx & 63;
      return ((chunkMask1024[word] >>> bit) & 1L) != 0L;
    }

    /** Returns {@code true} if {@code actorId} passes the 64-bit actor Bloom filter. */
    public boolean mayContainActor(int actorId) {
      long mask = LcauArchiveFormat.bloomBit64(actorId);
      return (actorBloom64 & mask) == mask;
    }

    /** Returns {@code true} if {@code stateId} passes the 64-bit material Bloom filter. */
    public boolean mayContainMaterial(int stateId) {
      long mask = LcauArchiveFormat.bloomBit64(stateId);
      return (materialBloom64 & mask) == mask;
    }

    /** Returns {@code true} if {@code [queryMinTick, queryMaxTick]} overlaps this segment. */
    public boolean overlapsTicks(long queryMinTick, long queryMaxTick) {
      return maxTick >= queryMinTick && minTick <= queryMaxTick;
    }
  }

  /** Loaded Zone Map snapshot including Tier 1 {@code SEC-DED} repair telemetry. */
  public record LoadedZoneMap(List<ZoneEntry> entries, int secDedRepairs) {}

  /**
   * {@code B}-ary ({@code B = 16}) hierarchical summary tree over {@link ZoneEntry} records
   * providing {@code O(log_16 E)} spatial, temporal, chunk-mask, and actor-Bloom pruning across
   * multi-week retention archives ({@code goldleaf-ADR-055}, {@code AUDIT-03}).
   */
  public static final class ZoneTree {

    public static final int FANOUT = 16;

    private static final class Node {
      final int minRx;
      final int maxRx;
      final int minRz;
      final int maxRz;
      final long minTick;
      final long maxTick;
      final long[] chunkMask1024;
      final long actorBloom64;
      final long materialBloom64;
      final int actionMask16;
      final List<Node> children;
      final List<ZoneEntry> leaves;

      Node(List<ZoneEntry> leaves, List<Node> children) {
        this.leaves = leaves;
        this.children = children;
        int loRx = Integer.MAX_VALUE;
        int hiRx = Integer.MIN_VALUE;
        int loRz = Integer.MAX_VALUE;
        int hiRz = Integer.MIN_VALUE;
        long loT = Long.MAX_VALUE;
        long hiT = Long.MIN_VALUE;
        long[] cm = new long[16];
        long ab = 0L;
        long mb = 0L;
        int am = 0;
        if (leaves != null) {
          for (ZoneEntry e : leaves) {
            if (e.rx() < loRx) loRx = e.rx();
            if (e.rx() > hiRx) hiRx = e.rx();
            if (e.rz() < loRz) loRz = e.rz();
            if (e.rz() > hiRz) hiRz = e.rz();
            if (e.minTick() < loT) loT = e.minTick();
            if (e.maxTick() > hiT) hiT = e.maxTick();
            long[] ecm = e.chunkMask1024();
            for (int w = 0; w < 16; w++) {
              cm[w] |= ecm[w];
            }
            ab |= e.actorBloom64();
            mb |= e.materialBloom64();
            am |= e.actionMask16();
          }
        } else {
          for (Node c : children) {
            if (c.minRx < loRx) loRx = c.minRx;
            if (c.maxRx > hiRx) hiRx = c.maxRx;
            if (c.minRz < loRz) loRz = c.minRz;
            if (c.maxRz > hiRz) hiRz = c.maxRz;
            if (c.minTick < loT) loT = c.minTick;
            if (c.maxTick > hiT) hiT = c.maxTick;
            for (int w = 0; w < 16; w++) {
              cm[w] |= c.chunkMask1024[w];
            }
            ab |= c.actorBloom64;
            mb |= c.materialBloom64;
            am |= c.actionMask16;
          }
        }
        this.minRx = loRx;
        this.maxRx = hiRx;
        this.minRz = loRz;
        this.maxRz = hiRz;
        this.minTick = loT;
        this.maxTick = hiT;
        this.chunkMask1024 = cm;
        this.actorBloom64 = ab;
        this.materialBloom64 = mb;
        this.actionMask16 = am;
      }

      boolean matches(
          int qMinRx,
          int qMaxRx,
          int qMinRz,
          int qMaxRz,
          int chunkLocalIdx,
          Long actorBloomMask,
          long qMinTick,
          long qMaxTick) {
        if (maxTick < qMinTick || minTick > qMaxTick) {
          return false;
        }
        if (maxRx < qMinRx || minRx > qMaxRx || maxRz < qMinRz || minRz > qMaxRz) {
          return false;
        }
        if (chunkLocalIdx >= 0) {
          int w = chunkLocalIdx >>> 6;
          int b = chunkLocalIdx & 63;
          if (((chunkMask1024[w] >>> b) & 1L) == 0L) {
            return false;
          }
        }
        if (actorBloomMask != null && (actorBloom64 & actorBloomMask) != actorBloomMask) {
          return false;
        }
        return true;
      }
    }

    private final Map<String, Node> worldRoots;
    private final Node globalRoot;

    private ZoneTree(Map<String, Node> worldRoots, Node globalRoot) {
      this.worldRoots = worldRoots;
      this.globalRoot = globalRoot;
    }

    /** Builds a balanced {@code B = 16} summary tree in {@code O(E)} over {@code entries}. */
    public static ZoneTree build(List<ZoneEntry> entries) {
      if (entries == null || entries.isEmpty()) {
        return new ZoneTree(Map.of(), null);
      }
      Map<String, List<ZoneEntry>> byWorld = new LinkedHashMap<>();
      for (ZoneEntry e : entries) {
        byWorld.computeIfAbsent(e.worldId(), ignored -> new ArrayList<>()).add(e);
      }
      Map<String, Node> roots = new LinkedHashMap<>(byWorld.size() * 2 + 1);
      for (Map.Entry<String, List<ZoneEntry>> we : byWorld.entrySet()) {
        roots.put(we.getKey(), buildHierarchy(we.getValue()));
      }
      return new ZoneTree(roots, buildHierarchy(entries));
    }

    private static Node buildHierarchy(List<ZoneEntry> entries) {
      List<Node> level = new ArrayList<>((entries.size() + FANOUT - 1) / FANOUT);
      for (int i = 0; i < entries.size(); i += FANOUT) {
        int end = Math.min(entries.size(), i + FANOUT);
        level.add(new Node(new ArrayList<>(entries.subList(i, end)), null));
      }
      while (level.size() > 1) {
        List<Node> next = new ArrayList<>((level.size() + FANOUT - 1) / FANOUT);
        for (int i = 0; i < level.size(); i += FANOUT) {
          int end = Math.min(level.size(), i + FANOUT);
          next.add(new Node(null, new ArrayList<>(level.subList(i, end))));
        }
        level = next;
      }
      return level.get(0);
    }

    /** Returns matching {@link ZoneEntry} candidates in ascending chronological order. */
    public List<ZoneEntry> query(
        String worldIdOrNull,
        int minRx,
        int maxRx,
        int minRz,
        int maxRz,
        int chunkLocalIdxOrNeg1,
        Integer actorFilter,
        long minTick,
        long maxTick,
        int[] nodesVisitedOut) {
      return runQuery(
          worldIdOrNull, minRx, maxRx, minRz, maxRz, chunkLocalIdxOrNeg1, actorFilter, minTick,
          maxTick, false, nodesVisitedOut);
    }

    /** Returns matching {@link ZoneEntry} candidates in reverse chronological order ({@code LIMIT k}). */
    public List<ZoneEntry> queryReverse(
        String worldIdOrNull,
        int minRx,
        int maxRx,
        int minRz,
        int maxRz,
        int chunkLocalIdxOrNeg1,
        Integer actorFilter,
        long minTick,
        long maxTick,
        int[] nodesVisitedOut) {
      return runQuery(
          worldIdOrNull, minRx, maxRx, minRz, maxRz, chunkLocalIdxOrNeg1, actorFilter, minTick,
          maxTick, true, nodesVisitedOut);
    }

    private List<ZoneEntry> runQuery(
        String worldIdOrNull,
        int minRx,
        int maxRx,
        int minRz,
        int maxRz,
        int chunkLocalIdx,
        Integer actorFilter,
        long minTick,
        long maxTick,
        boolean reverse,
        int[] nodesVisitedOut) {
      Node root = worldIdOrNull != null ? worldRoots.get(worldIdOrNull) : globalRoot;
      List<ZoneEntry> out = new ArrayList<>();
      int[] visited = new int[1];
      if (root != null) {
        Long actorMask = actorFilter != null ? LcauArchiveFormat.bloomBit64(actorFilter) : null;
        descend(
            root, worldIdOrNull, minRx, maxRx, minRz, maxRz, chunkLocalIdx, actorMask, minTick,
            maxTick, reverse, out, visited);
      }
      if (nodesVisitedOut != null && nodesVisitedOut.length > 0) {
        nodesVisitedOut[0] = visited[0];
      }
      return out;
    }

    private static void descend(
        Node node,
        String worldIdOrNull,
        int minRx,
        int maxRx,
        int minRz,
        int maxRz,
        int chunkLocalIdx,
        Long actorMask,
        long minTick,
        long maxTick,
        boolean reverse,
        List<ZoneEntry> out,
        int[] visited) {
      visited[0]++;
      if (!node.matches(minRx, maxRx, minRz, maxRz, chunkLocalIdx, actorMask, minTick, maxTick)) {
        return;
      }
      if (node.leaves != null) {
        if (reverse) {
          for (int i = node.leaves.size() - 1; i >= 0; i--) {
            maybeCollect(
                node.leaves.get(i), worldIdOrNull, minRx, maxRx, minRz, maxRz, chunkLocalIdx,
                actorMask, minTick, maxTick, out);
          }
        } else {
          for (int i = 0; i < node.leaves.size(); i++) {
            maybeCollect(
                node.leaves.get(i), worldIdOrNull, minRx, maxRx, minRz, maxRz, chunkLocalIdx,
                actorMask, minTick, maxTick, out);
          }
        }
        return;
      }
      if (reverse) {
        for (int i = node.children.size() - 1; i >= 0; i--) {
          descend(
              node.children.get(i), worldIdOrNull, minRx, maxRx, minRz, maxRz, chunkLocalIdx,
              actorMask, minTick, maxTick, true, out, visited);
        }
      } else {
        for (int i = 0; i < node.children.size(); i++) {
          descend(
              node.children.get(i), worldIdOrNull, minRx, maxRx, minRz, maxRz, chunkLocalIdx,
              actorMask, minTick, maxTick, false, out, visited);
        }
      }
    }

    private static void maybeCollect(
        ZoneEntry e,
        String worldIdOrNull,
        int minRx,
        int maxRx,
        int minRz,
        int maxRz,
        int chunkLocalIdx,
        Long actorMask,
        long minTick,
        long maxTick,
        List<ZoneEntry> out) {
      if (worldIdOrNull != null && !e.worldId().equals(worldIdOrNull)) {
        return;
      }
      if (e.rx() < minRx
          || e.rx() > maxRx
          || e.rz() < minRz
          || e.rz() > maxRz
          || !e.overlapsTicks(minTick, maxTick)) {
        return;
      }
      if (chunkLocalIdx >= 0 && !e.hasChunk(chunkLocalIdx)) {
        return;
      }
      if (actorMask != null && (e.actorBloom64() & actorMask) != actorMask) {
        return;
      }
      out.add(e);
    }
  }

  private LcauZoneMap() {}

  /** Persists all {@link ZoneEntry} records atomically with {@code SEC-DED} + {@code CRC-32C}. */
  public static void write(Path zoneFile, List<ZoneEntry> entries) throws IOException {
    write(zoneFile, entries, true);
  }

  /**
   * Persists all {@link ZoneEntry} records atomically with {@code SEC-DED} + {@code CRC-32C},
   * optionally skipping per-write {@code fsync} for coalesced durability barriers.
   */
  public static void write(Path zoneFile, List<ZoneEntry> entries, boolean fsync)
      throws IOException {
    ByteArrayOutputStream body = new ByteArrayOutputStream(128 + entries.size() * 256);
    LcpArchiveFormat.writeLeInt(body, LcauArchiveFormat.ZONE_MAGIC);
    body.write(LcauArchiveFormat.FORMAT_VERSION & 0xFF);
    body.write(0);
    body.write(0);
    body.write(0);
    LcpArchiveFormat.writeVarInt(body, entries.size());
    for (ZoneEntry e : entries) {
      writeSecDedWord(body, e.segmentId());
      byte[] wb = e.worldId().getBytes(StandardCharsets.UTF_8);
      LcpArchiveFormat.writeVarInt(body, wb.length);
      body.write(wb, 0, wb.length);
      LcpArchiveFormat.writeZigZagVarInt(body, e.rx());
      LcpArchiveFormat.writeZigZagVarInt(body, e.rz());
      writeSecDedWord(body, e.epochId());
      writeSecDedWord(body, e.minTick());
      writeSecDedWord(body, e.maxTick());
      for (int w = 0; w < 16; w++) {
        writeSecDedWord(body, e.chunkMask1024()[w]);
      }
      writeSecDedWord(body, e.actorBloom64());
      writeSecDedWord(body, e.materialBloom64());
      LcpArchiveFormat.writeLeInt(body, e.actionMask16());
      LcpArchiveFormat.writeLeInt(body, e.dataSegCrc32c());
      writeSecDedWord(body, e.pitrStartEpochId());
      writeSecDedWord(body, e.pitrEndEpochId());
    }
    byte[] payload = body.toByteArray();
    int crc = LcpArchiveFormat.crc32c(payload, 0, payload.length);
    ByteArrayOutputStream framed = new ByteArrayOutputStream(payload.length + 4);
    framed.write(payload, 0, payload.length);
    LcpArchiveFormat.writeLeInt(framed, crc);
    LcpArchiveFormat.writeAtomicFile(zoneFile, framed.toByteArray(), fsync);
  }

  /**
   * Reads and verifies the Zone Map, transparently repairing any single-bit {@code SEC-DED} flips
   * in 64-bit metadata/pointer/Bloom words and failing closed on {@code DED} or {@code CRC-32C}
   * mismatches ({@code AUDIT-05}, {@code S-004}).
   */
  public static LoadedZoneMap read(Path zoneFile) throws IOException {
    if (!Files.exists(zoneFile)) {
      return new LoadedZoneMap(List.of(), 0);
    }
    byte[] raw = Files.readAllBytes(zoneFile);
    if (raw.length < 16) {
      throw new LcauCorruptionException("Truncated ZoneMap file: len=" + raw.length);
    }
    int payloadLen = raw.length - 4;
    int storedCrc = ByteBuffer.wrap(raw, payloadLen, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    byte[] work = Arrays.copyOf(raw, payloadLen);
    ByteBuffer buf = ByteBuffer.wrap(work).order(ByteOrder.LITTLE_ENDIAN);

    int magic = buf.getInt();
    if (magic != LcauArchiveFormat.ZONE_MAGIC) {
      throw new LcauCorruptionException("Invalid ZoneMap magic: 0x" + Integer.toHexString(magic));
    }
    int version = buf.get() & 0xFF;
    if (version != LcauArchiveFormat.FORMAT_VERSION) {
      throw new LcauCorruptionException("Unsupported ZoneMap version: " + version);
    }
    buf.get();
    buf.get();
    buf.get();

    int[] repairs = new int[1];
    try {
      int count = LcpArchiveFormat.readVarInt(buf);
      if (count < 0 || count > 2_000_000) {
        throw new LcauCorruptionException("Invalid ZoneMap entry count: " + count);
      }
      List<ZoneEntry> entries = new ArrayList<>(count);
      for (int i = 0; i < count; i++) {
        long segId = readAndHealSecDedWord(buf, work, repairs);
        int wLen = LcpArchiveFormat.readVarInt(buf);
        if (wLen < 0 || wLen > buf.remaining()) {
          throw new LcauCorruptionException("Truncated ZoneMap worldId");
        }
        byte[] wb = new byte[wLen];
        buf.get(wb);
        String worldId = new String(wb, StandardCharsets.UTF_8);
        int rx = LcpArchiveFormat.readZigZagVarInt(buf);
        int rz = LcpArchiveFormat.readZigZagVarInt(buf);
        long epochId = readAndHealSecDedWord(buf, work, repairs);
        long minTick = readAndHealSecDedWord(buf, work, repairs);
        long maxTick = readAndHealSecDedWord(buf, work, repairs);
        long[] mask = new long[16];
        for (int w = 0; w < 16; w++) {
          mask[w] = readAndHealSecDedWord(buf, work, repairs);
        }
        long actorBloom = readAndHealSecDedWord(buf, work, repairs);
        long matBloom = readAndHealSecDedWord(buf, work, repairs);
        if (buf.remaining() < 8) {
          throw new LcauCorruptionException("Truncated ZoneMap trailing fields");
        }
        int actionMask = buf.getInt();
        int dataCrc = buf.getInt();
        long pitrStart = readAndHealSecDedWord(buf, work, repairs);
        long pitrEnd = readAndHealSecDedWord(buf, work, repairs);
        entries.add(
            new ZoneEntry(
                segId,
                worldId,
                rx,
                rz,
                epochId,
                minTick,
                maxTick,
                mask,
                actorBloom,
                matBloom,
                actionMask,
                dataCrc,
                pitrStart,
                pitrEnd));
      }

      int finalCrc = LcpArchiveFormat.crc32c(work, 0, payloadLen);
      if (finalCrc != storedCrc) {
        throw new LcauCorruptionException("CRC-32C mismatch in ZoneMap");
      }
      return new LoadedZoneMap(Collections.unmodifiableList(entries), repairs[0]);
    } catch (LcpCorruptionException ex) {
      throw new LcauCorruptionException("Corrupt ZoneMap stream: " + ex.getMessage(), ex);
    }
  }

  private static void writeSecDedWord(ByteArrayOutputStream out, long word) {
    LcpArchiveFormat.writeLeLong(out, word);
    out.write(LcpArchiveFormat.encodeSecDedParity8(word) & 0xFF);
  }

  private static long readAndHealSecDedWord(ByteBuffer buf, byte[] backing, int[] repairs)
      throws LcauCorruptionException {
    if (buf.remaining() < 9) {
      throw new LcauCorruptionException("Truncated SEC-DED word in ZoneMap");
    }
    int pos = buf.position();
    long rawWord = buf.getLong();
    byte parity = buf.get();
    SecDedOutcome outcome = LcpArchiveFormat.decodeSecDed64(rawWord, parity);
    if (outcome.doubleBitError()) {
      throw new LcauCorruptionException("Uncorrectable SEC-DED double-bit error in ZoneMap at " + pos);
    }
    if (outcome.singleBitRepaired()) {
      repairs[0]++;
      ByteBuffer.wrap(backing, pos, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(outcome.value());
      backing[pos + 8] = LcpArchiveFormat.encodeSecDedParity8(outcome.value());
    }
    return outcome.value();
  }
}
