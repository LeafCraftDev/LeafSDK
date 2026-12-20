package io.github.dailystruggle.anvil.pitr;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import java.nio.file.Path;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 unit tests for {@link LcpNativeCodecSpi} dispatch, invalid-input fail-closed behavior,
 * and automatic pure-Java fallback ({@code goldleaf-ADR-028}, {@code goldleaf-ADR-054},
 * {@code S-004}).
 */
@DisplayName("goldleaf-ADR-028/054 - LcpNativeCodecSpi dispatch, SEC-DED batch & fallback guards")
class LcpNativeCodecSpiTest {

  @AfterEach
  void tearDown() {
    LcpNativeCodecSpi.setTestOverride(null);
  }

  @Test
  void fallbackWhenProviderDeclinesMatchesPureJavaAcrossAllKernels(@TempDir Path dir)
      throws Exception {
    int[] flatVoxels = new int[4096];
    int[] rawVoxels = new int[4096];
    Random rng = new Random(42L);
    for (int i = 0; i < 4096; i++) {
      flatVoxels[i] = rng.nextInt(32) * 1000; // sparse IDs -> triggers FLAT_PALETTE over RAW_PACKED
      rawVoxels[i] = rng.nextInt(4096); // > 256 states -> triggers RAW_PACKED
    }

    AtomicInteger octPackCalls = new AtomicInteger();
    AtomicInteger octUnpackCalls = new AtomicInteger();
    AtomicInteger flatPackCalls = new AtomicInteger();
    AtomicInteger flatUnpackCalls = new AtomicInteger();
    AtomicInteger rawPackCalls = new AtomicInteger();
    AtomicInteger secEncCalls = new AtomicInteger();
    AtomicInteger secDecCalls = new AtomicInteger();

    LcpNativeCodecSpi.setTestOverride(
        new LcpNativeCodecSpi() {
          @Override
          public boolean isAvailable() {
            return true;
          }

          @Override
          public int packOctant64(int[] mortonStates64, byte[] outBuf, int[] outLen1) {
            octPackCalls.incrementAndGet();
            outBuf[0] = (byte) 0xAA;
            return STATUS_FALLBACK;
          }

          @Override
          public int unpackOctant64(byte[] payload, int offset, int length, int[] outMortonStates64) {
            octUnpackCalls.incrementAndGet();
            return STATUS_FALLBACK;
          }

          @Override
          public int packFlatPaletteSection(
              int[] mortonStates4096, long merkleHash, byte[] outBuf, int[] outLen1) {
            flatPackCalls.incrementAndGet();
            return STATUS_FALLBACK;
          }

          @Override
          public int unpackFlatOctantSlice(
              byte[] slice, int offset, int bits, int[] palette, int paletteLen, int[] outMorton64) {
            flatUnpackCalls.incrementAndGet();
            return STATUS_FALLBACK;
          }

          @Override
          public int packRawSection(
              int[] mortonStates4096, long merkleHash, byte[] outBuf, int[] outLen1) {
            rawPackCalls.incrementAndGet();
            return STATUS_FALLBACK;
          }

          @Override
          public int secDedEncodeBatch(long[] dataWords, int count, byte[] out9ByteWords) {
            secEncCalls.incrementAndGet();
            return STATUS_FALLBACK;
          }

          @Override
          public int secDedDecodeBatch(
              byte[] in9ByteWords, int count, long[] outDataWords, int[] outCorrectedCount1) {
            secDecCalls.incrementAndGet();
            return STATUS_FALLBACK;
          }
        });

    try (LcpArchiveEngine pitr =
        LcpArchiveEngine.openWritable(dir.resolve("fallback"), PitrConfig.defaults())) {
      long flatRef = pitr.merklePool().putSection(flatVoxels, 0L);
      long rawRef = pitr.merklePool().putSection(rawVoxels, 0L);
      int[] sparseVoxels = new int[4096];
      sparseVoxels[0] = 1;
      sparseVoxels[1] = 2;
      long octRef = pitr.merklePool().putOctant(sparseVoxels, 0);

      assertArrayEquals(flatVoxels, pitr.merklePool().decodeSection(flatRef));
      assertArrayEquals(rawVoxels, pitr.merklePool().decodeSection(rawRef));
      int[] decodedOct = pitr.merklePool().decodeOctantMorton(octRef);
      assertEquals(1, decodedOct[0]);
      assertEquals(2, decodedOct[1]);
    }

    assertTrue(octPackCalls.get() > 0);
    assertTrue(octUnpackCalls.get() > 0);
    assertTrue(flatPackCalls.get() > 0);
    assertTrue(flatUnpackCalls.get() > 0);
    assertTrue(rawPackCalls.get() > 0);
    assertTrue(secEncCalls.get() > 0);
    assertTrue(secDecCalls.get() > 0);
  }

  @Test
  void secDedBatchHealsSingleBitAndFailsClosedOnInvalidInput() throws Exception {
    long[] words = {0L, 0x0123_4567_89AB_CDEFL, -1L, 0xDEAD_BEEF_CAFE_BABEL};
    byte[] encoded = new byte[words.length * 9];
    LcpArchiveFormat.secDedEncodeBatch(words, words.length, encoded);

    // Flip 1 bit in word 1 and 1 bit in parity byte of word 2 -> heals cleanly.
    encoded[9] ^= 0x04;
    encoded[2 * 9 + 8] ^= 0x80;
    long[] decoded = new long[words.length];
    int healed = LcpArchiveFormat.secDedDecodeBatch(encoded, words.length, decoded);
    assertEquals(2, healed);
    assertArrayEquals(words, decoded);

    // Flip 2 bits in word 0 -> fails closed with LcpCorruptionException.
    encoded[0] ^= 0x03;
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpArchiveFormat.secDedDecodeBatch(encoded, words.length, decoded));

    // Provider returning STATUS_INVALID_INPUT fails closed on both encode and decode.
    LcpNativeCodecSpi.setTestOverride(
        new LcpNativeCodecSpi() {
          @Override
          public boolean isAvailable() {
            return true;
          }

          @Override
          public int packOctant64(int[] mortonStates64, byte[] outBuf, int[] outLen1) {
            return STATUS_INVALID_INPUT;
          }

          @Override
          public int unpackOctant64(byte[] payload, int offset, int length, int[] outMortonStates64) {
            return STATUS_INVALID_INPUT;
          }

          @Override
          public int packFlatPaletteSection(
              int[] mortonStates4096, long merkleHash, byte[] outBuf, int[] outLen1) {
            return STATUS_INVALID_INPUT;
          }

          @Override
          public int unpackFlatOctantSlice(
              byte[] slice, int offset, int bits, int[] palette, int paletteLen, int[] outMorton64) {
            return STATUS_INVALID_INPUT;
          }

          @Override
          public int packRawSection(
              int[] mortonStates4096, long merkleHash, byte[] outBuf, int[] outLen1) {
            return STATUS_INVALID_INPUT;
          }

          @Override
          public int secDedEncodeBatch(long[] dataWords, int count, byte[] out9ByteWords) {
            return STATUS_INVALID_INPUT;
          }

          @Override
          public int secDedDecodeBatch(
              byte[] in9ByteWords, int count, long[] outDataWords, int[] outCorrectedCount1) {
            return STATUS_INVALID_INPUT;
          }
        });
    assertThrows(
        IllegalArgumentException.class,
        () -> LcpArchiveFormat.secDedEncodeBatch(words, words.length, encoded));
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpArchiveFormat.secDedDecodeBatch(encoded, words.length, decoded));
  }
}
