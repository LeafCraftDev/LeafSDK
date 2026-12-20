package io.github.dailystruggle.anvil.pitr;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpCorruptionException;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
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

  private static final int DIFF_OP_PUT = 1;
  private static final int DIFF_OP_DELETE = 2;

  private LcpDictNbtCodec() {}

  /**
   * Encodes a keyed byte-payload map (e.g., block entities keyed by {@code yzx12}, entities keyed
   * by UUID, or playerdata inventory/attribute slots keyed by path) using a self-contained string
   * dictionary and delta-free exact byte payloads (zero Zstd, {@code L_inf = 0}).
   */
  public static byte[] encodeDictNbtSnapshot(Map<String, byte[]> entries) {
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

    ByteArrayOutputStream out = new ByteArrayOutputStream(256);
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
      LcpArchiveFormat.writeVarInt(out, val.length);
      out.write(val, 0, val.length);
    }
    return out.toByteArray();
  }

  /** Decodes a {@code DictNbtSnapshot} slab back to an exact {@code Map<String, byte[]>}. */
  public static Map<String, byte[]> decodeDictNbtSnapshot(byte[] encoded)
      throws LcpCorruptionException {
    ByteBuffer buf = LcpArchiveFormat.wrapLe(encoded);
    int dictSize = LcpArchiveFormat.readVarInt(buf);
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
      int valLen = LcpArchiveFormat.readVarInt(buf);
      if (valLen < 0 || valLen > buf.remaining()) {
        throw new LcpCorruptionException("Truncated DictNbt value");
      }
      byte[] val = new byte[valLen];
      buf.get(val);
      out.put(key.toString(), val);
    }
    return out;
  }

  /**
   * Encodes a star-anchored {@code DictNbtDiff} relative to an immutable anchor map ({@code Anchor
   * -> Epoch t}, {@code PITR-03}).
   */
  public static byte[] encodeDictNbtDiff(
      Map<String, byte[]> anchor, Map<String, byte[]> current) {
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
      out.write(DIFF_OP_PUT);
      byte[] k = e.getKey().getBytes(StandardCharsets.UTF_8);
      LcpArchiveFormat.writeVarInt(out, k.length);
      out.write(k, 0, k.length);
      byte[] v = e.getValue();
      LcpArchiveFormat.writeVarInt(out, v.length);
      out.write(v, 0, v.length);
    }
    for (String delKey : deletes) {
      out.write(DIFF_OP_DELETE);
      byte[] k = delKey.getBytes(StandardCharsets.UTF_8);
      LcpArchiveFormat.writeVarInt(out, k.length);
      out.write(k, 0, k.length);
    }
    return out.toByteArray();
  }

  /** Applies a star-anchored {@code DictNbtDiff} payload onto a decoded anchor map. */
  public static Map<String, byte[]> applyDictNbtDiff(
      Map<String, byte[]> anchor, byte[] diffEncoded) throws LcpCorruptionException {
    Map<String, byte[]> out = new TreeMap<>();
    for (Map.Entry<String, byte[]> e : anchor.entrySet()) {
      out.put(e.getKey(), Arrays.copyOf(e.getValue(), e.getValue().length));
    }
    ByteBuffer buf = LcpArchiveFormat.wrapLe(diffEncoded);
    int opCount = LcpArchiveFormat.readVarInt(buf);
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
      } else if (op == DIFF_OP_DELETE) {
        out.remove(key);
      } else {
        throw new LcpCorruptionException("Unknown DictNbtDiff op: " + op);
      }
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

    ByteArrayOutputStream out = new ByteArrayOutputStream(64 + count * 3);
    LcpArchiveFormat.writeVarInt(out, states.size());
    for (int st : states) {
      LcpArchiveFormat.writeVarInt(out, st);
    }
    out.write(0x01); // deltaFlags bit0 = voxelPatch
    LcpArchiveFormat.writeLeLong(out, dirtyOctantMask);
    LcpArchiveFormat.writeVarInt(out, count);
    int prevYzx = 0;
    for (int i = 0; i < count; i++) {
      LcpArchiveFormat.writeVarInt(out, changedPos[i] - prevYzx);
      prevYzx = changedPos[i];
      LcpArchiveFormat.writeVarInt(out, changedState[i]);
    }
    return out.toByteArray();
  }

  /** Applies a {@code VoxelDelta4D} payload onto an anchor {@code int[4096]} section. */
  public static int[] applyVoxelDelta4D(int[] anchorVoxels, byte[] deltaEncoded)
      throws LcpCorruptionException {
    if (anchorVoxels.length != 4096) {
      throw new IllegalArgumentException("Anchor section must have length 4096");
    }
    int[] out = Arrays.copyOf(anchorVoxels, 4096);
    ByteBuffer buf = LcpArchiveFormat.wrapLe(deltaEncoded);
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
      int deltaCount = LcpArchiveFormat.readVarInt(buf);
      if (deltaCount < 0 || deltaCount > 4096) {
        throw new LcpCorruptionException("Invalid VoxelDelta4D deltaCount: " + deltaCount);
      }
      int yzx = 0;
      for (int i = 0; i < deltaCount; i++) {
        yzx += LcpArchiveFormat.readVarInt(buf);
        int localIdx = LcpArchiveFormat.readVarInt(buf);
        if (yzx < 0 || yzx >= 4096 || localIdx < 0 || localIdx >= stateCount) {
          throw new LcpCorruptionException(
              "Out-of-bounds VoxelDelta4D entry yzx=" + yzx + " localIdx=" + localIdx);
        }
        out[yzx] = states[localIdx];
      }
    }
    return out;
  }
}
