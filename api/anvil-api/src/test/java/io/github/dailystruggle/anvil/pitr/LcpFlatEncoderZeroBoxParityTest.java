package io.github.dailystruggle.anvil.pitr;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.nio.file.Path;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 parity tests for the zero-boxing primitive open-addressed encoders in
 * {@link LcpMerkleOctantPool#tryEncodeFlatRleSection} and
 * {@link LcpMerkleOctantPool#tryEncodeDomBitplaneSection} ({@code goldleaf-ADR-054}, {@code S-002}).
 */
class LcpFlatEncoderZeroBoxParityTest {

  @Test
  void flatRleAndDomBitplaneEncodeDecodeRoundTripAndResetScratchCleanly(@TempDir Path tmp)
      throws Exception {
    try (LcpSlabPool slabPool =
        new LcpSlabPool(tmp.resolve("zero_box"), 64L * 1024L * 1024L, 1024 * 1024)) {
      LcpMerkleOctantPool pool = new LcpMerkleOctantPool(slabPool);

      // 1. Single uniform state -> both flat encoders return null
      int[] uniform = new int[4096];
      Arrays.fill(uniform, 7);
      assertNull(LcpMerkleOctantPool.tryEncodeFlatRleSection(uniform, 0x11L));
      assertNull(LcpMerkleOctantPool.tryEncodeDomBitplaneSection(uniform, 0x11L));

      // 2. Dominant state (>75%) with mixed high/zero/low IDs -> both encode and round-trip via pool
      int[] dominant = new int[4096];
      Arrays.fill(dominant, 0);
      for (int i = 0; i < 400; i++) {
        dominant[i * 7] = (i % 19) * 1000 + 3;
      }
      dominant[1] = 200_000;
      dominant[2] = 0;
      byte[] rle = LcpMerkleOctantPool.tryEncodeFlatRleSection(dominant, 0x22L);
      byte[] dom = LcpMerkleOctantPool.tryEncodeDomBitplaneSection(dominant, 0x22L);
      assertNotNull(rle);
      assertNotNull(dom);

      long ref1 = pool.putSection(dominant, 0L);
      assertArrayEquals(dominant, pool.decodeSection(ref1));

      // 3. Exact 512 distinct states (MAX_FLAT_PALETTE_SIZE boundary) -> flat RLE succeeds, 513 -> null
      int[] exact512 = new int[4096];
      for (int i = 0; i < 4096; i++) {
        exact512[i] = i % 512;
      }
      assertNotNull(LcpMerkleOctantPool.tryEncodeFlatRleSection(exact512, 0x33L));
      // No state has >= 25% share in exact512 (each is 8/4096) -> dom bitplane returns null cleanly
      assertNull(LcpMerkleOctantPool.tryEncodeDomBitplaneSection(exact512, 0x33L));

      int[] over512 = Arrays.copyOf(exact512, 4096);
      over512[4095] = 999_999;
      assertNull(LcpMerkleOctantPool.tryEncodeFlatRleSection(over512, 0x44L));
      assertNull(LcpMerkleOctantPool.tryEncodeDomBitplaneSection(over512, 0x44L));

      // 4. Subsequent encode after early-abort must see a clean scratch table and match byte-for-byte
      byte[] rleRepeat = LcpMerkleOctantPool.tryEncodeFlatRleSection(dominant, 0x22L);
      byte[] domRepeat = LcpMerkleOctantPool.tryEncodeDomBitplaneSection(dominant, 0x22L);
      assertArrayEquals(rle, rleRepeat);
      assertArrayEquals(dom, domRepeat);

      long ref2 = pool.putSection(exact512, 0L);
      assertArrayEquals(exact512, pool.decodeSection(ref2));
    }
  }
}
