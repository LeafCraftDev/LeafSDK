package io.github.dailystruggle.anvil.audit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.BitEntropyCodec.BitReader;
import io.github.dailystruggle.anvil.audit.BitEntropyCodec.BitWriter;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 unit and fail-closed corruption suite for {@link BitEntropyCodec} and zero-LZ
 * {@link LcauMetaPool} framing ({@code goldleaf-ADR-055}, {@code AUDIT-01}, {@code S-004}).
 */
@DisplayName("goldleaf-ADR-055 - BitEntropyCodec zero-LZ bitpack, Rice & LcauMetaPool fail-closed guards")
class BitEntropyCodecTest {

  @Test
  void bitWriterAndReaderCoverTieredDictSizesRiceEscapeAndTruncation() throws Exception {
    BitWriter bw = new BitWriter(16);
    bw.writeTieredIdx(0, 1);
    bw.writeTieredIdx(0, 2);
    bw.writeTieredIdx(1, 2);
    for (int idx : new int[] {0, 1, 2, 3, 6, 7, 42}) {
      bw.writeTieredIdx(idx, 64);
    }
    bw.writeUnsignedRice(0L, 2);
    bw.writeUnsignedRice(5L, 2);
    bw.writeUnsignedRice(5000L, 1); // triggers RICE_UNARY_CAP escape
    bw.writeSignedRice(0L, 0);
    bw.writeSignedRice(-17L, 2);
    bw.writeSignedRice(100_000L, 1); // triggers signed escape
    bw.writeVarInt(123_456);
    bw.writeZigZagVarInt(-98_765);
    bw.writeVarLong(1L << 45);
    bw.writeZigZagVarLong(-(1L << 40));

    byte[] raw = bw.toByteArray();
    BitReader br = new BitReader(raw, 0, raw.length);
    assertEquals(0, br.readTieredIdx(1));
    assertEquals(0, br.readTieredIdx(2));
    assertEquals(1, br.readTieredIdx(2));
    for (int idx : new int[] {0, 1, 2, 3, 6, 7, 42}) {
      assertEquals(idx, br.readTieredIdx(64));
    }
    assertEquals(0L, br.readUnsignedRice(2));
    assertEquals(5L, br.readUnsignedRice(2));
    assertEquals(5000L, br.readUnsignedRice(1));
    assertEquals(0L, br.readSignedRice(0));
    assertEquals(-17L, br.readSignedRice(2));
    assertEquals(100_000L, br.readSignedRice(1));
    assertEquals(123_456, br.readVarInt());
    assertEquals(-98_765, br.readZigZagVarInt());
    assertEquals(1L << 45, br.readVarLong());
    assertEquals(-(1L << 40), br.readZigZagVarLong());

    assertEquals(0, BitEntropyCodec.bitsRequired(0));
    assertEquals(0, BitEntropyCodec.bitsRequired(1));
    assertEquals(1, BitEntropyCodec.bitsRequired(2));
    assertEquals(6, BitEntropyCodec.bitsRequired(64));

    // Fail-closed truncation and out-of-bounds tiered index.
    BitReader empty = new BitReader(new byte[0], 0, 0);
    assertThrows(LcauCorruptionException.class, empty::readBit);
    byte[] badVar = {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF};
    assertThrows(LcauCorruptionException.class, () -> new BitReader(badVar, 0, badVar.length).readVarInt());
    byte[] badVarL = new byte[12];
    Arrays.fill(badVarL, (byte) 0xFF);
    assertThrows(LcauCorruptionException.class, () -> new BitReader(badVarL, 0, badVarL.length).readVarLong());

    BitWriter oobBw = new BitWriter(8);
    oobBw.writeBits(0b111, 3);
    oobBw.writeBits(15, 4); // dictSize=10 -> out of bounds
    byte[] oobBytes = oobBw.toByteArray();
    assertThrows(
        LcauCorruptionException.class,
        () -> new BitReader(oobBytes, 0, oobBytes.length).readTieredIdx(10));
  }

  @Test
  void metaPoolZeroLzPagesRoundTripDedupAndFailClosedOnReservedBit31(@TempDir Path tempDir)
      throws Exception {
    LcauMetaPool pool = new LcauMetaPool(tempDir);
    byte[] p1 = "{\"text\":\"sign-line-1-repeated\"}".getBytes(StandardCharsets.UTF_8);
    byte[] p2 = "{\"text\":\"sign-line-2-unique\"}".getBytes(StandardCharsets.UTF_8);
    assertEquals(0, pool.intern(new byte[0]));
    int id1 = pool.intern(p1);
    int id1Dup = pool.intern(p1);
    int id2 = pool.intern(p2);
    assertEquals(id1, id1Dup);
    assertEquals(1L, pool.dedupHits());
    for (int i = 0; i < 80; i++) {
      pool.intern(("meta-entry-" + i).getBytes(StandardCharsets.UTF_8));
    }
    pool.flush();

    LcauMetaPool reloaded = new LcauMetaPool(tempDir);
    assertEquals(pool.size(), reloaded.size());
    assertArrayEquals(p1, reloaded.resolve(id1));
    assertArrayEquals(p2, reloaded.resolve(id2));

    // Flip reserved compression bit 31 on the first page lenField (offset 12) and recompute file CRC.
    byte[] raw = Files.readAllBytes(pool.metaFile());
    ByteBuffer bb = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
    int origLenField = bb.getInt(12);
    assertEquals(0, origLenField & 0x8000_0000, "Zero-LZ meta.lcam must emit reserved bit 31 == 0");
    bb.putInt(12, origLenField | 0x8000_0000);
    int newFileCrc = LcpArchiveFormat.crc32c(raw, 0, raw.length - 4);
    bb.putInt(raw.length - 4, newFileCrc);
    Files.write(pool.metaFile(), raw);

    assertThrows(LcauCorruptionException.class, () -> new LcauMetaPool(tempDir));
  }

  @Test
  void metaPoolDictionaryAndPriorReferenceEncodingPreservesExactRoundTripAndCompactsHighCardinalityNbt(
      @TempDir Path tempDir) throws Exception {
    LcauMetaPool pool = new LcauMetaPool(tempDir);
    int n = 500;
    int[] ids = new int[n];
    byte[][] originals = new byte[n][];
    long rawTotal = 0L;
    for (int i = 0; i < n; i++) {
      String snbt =
          "{\"id\":\"minecraft:diamond_pickaxe\",\"components\":{\"minecraft:damage\":"
              + i
              + ",\"minecraft:custom_name\":\"{\\\"text\\\":\\\"Tool #"
              + i
              + "\\\"}\",\"minecraft:enchantments\":{\"levels\":{\"minecraft:efficiency\":5,\"minecraft:unbreaking\":3,\"minecraft:mending\":1}},\"minecraft:repair_cost\":"
              + (i % 39)
              + "}}";
      originals[i] = snbt.getBytes(StandardCharsets.UTF_8);
      rawTotal += originals[i].length;
      ids[i] = pool.intern(originals[i]);
    }

    // Also test binary Mojang NBT payloads with varying integer fields.
    byte[][] binOriginals = new byte[32][];
    int[] binIds = new int[32];
    for (int i = 0; i < 32; i++) {
      java.util.LinkedHashMap<String, Object> root = new java.util.LinkedHashMap<>();
      root.put("minecraft:damage", i * 17);
      root.put("minecraft:repair_cost", i % 7);
      root.put("minecraft:custom_name", "Pickaxe #" + i);
      binOriginals[i] = io.github.dailystruggle.anvil.Nbt.writeNamedRoot("", root);
      rawTotal += binOriginals[i].length;
      binIds[i] = pool.intern(binOriginals[i]);
    }

    assertTrue(pool.priorPatchHits() >= 450, "Expected 1-hop prior-reference patches for recurring templates");
    assertTrue(
        pool.arenaBytes() < rawTotal / 6L,
        "Compact in-RAM arena must beat raw bytes by >6x, got arena=" + pool.arenaBytes() + " raw=" + rawTotal);
    pool.flush();
    assertTrue(Files.size(pool.metaFile()) < rawTotal / 5L, "Disk meta.lcam must beat raw bytes by >5x");

    LcauMetaPool reloaded = new LcauMetaPool(tempDir);
    assertEquals(pool.size(), reloaded.size());
    for (int i = 0; i < n; i++) {
      assertArrayEquals(originals[i], reloaded.resolve(ids[i]), "Mismatch on SNBT entry " + i);
    }
    for (int i = 0; i < 32; i++) {
      assertArrayEquals(binOriginals[i], reloaded.resolve(binIds[i]), "Mismatch on binary NBT entry " + i);
    }
  }
}
