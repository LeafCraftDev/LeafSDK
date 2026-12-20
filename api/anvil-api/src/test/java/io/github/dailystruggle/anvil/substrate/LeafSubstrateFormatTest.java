package io.github.dailystruggle.anvil.substrate;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 verification for Tier 0 Shared LeafCraft Storage Substrate ({@code SUBSTRATE-ICD-1.0},
 * {@code anvil-api-ADR-009}, {@code goldleaf-ADR-058}): global magic registry uniqueness,
 * exhaustive {@code 72/72} Extended Hamming {@code (72, 64)} {@code SEC-DED} parity, exhaustive
 * {@code 4,096/4,096} {@code YZX}/{@code H_3}/Morton coordinate bijections, A/B mirrored world and
 * actor registries, and synchronized 128-bit {@code LeafBlobPool} deduplication.
 */
final class LeafSubstrateFormatTest {

  @TempDir Path tempDir;

  @Test
  void globalMagicRegistryIsConflictFreeAndFixesLcamCollision() {
    assertDoesNotThrow(LeafSubstrateFormat::validateMagicRegistryUniqueness);
    assertEquals(LeafSubstrateFormat.MAGIC_LCAM, LcauArchiveFormat.META_MAGIC);
    assertNotEquals(LeafSubstrateFormat.MAGIC_LCAM, LeafSubstrateFormat.MAGIC_LCAC);
    assertEquals(0x4C434143, LeafSubstrateFormat.MAGIC_LCAC);
    assertEquals(LeafSubstrateFormat.MAGIC_LCP_SLAB, LcpArchiveFormat.SLAB_MAGIC);
    assertEquals(LeafSubstrateFormat.MAGIC_LCP_EPOCH_MAP, LcpArchiveFormat.EPOCH_MAP_MAGIC);
    assertEquals(LeafSubstrateFormat.MAGIC_LCP_HEAD, LcpArchiveFormat.HEAD_MAGIC);
    assertTrue(LeafSubstrateFormat.registered4ByteMagics().length >= 16);
    assertEquals(3, LeafSubstrateFormat.registered8ByteMagics().length);
  }

  @Test
  void secDed72Of64RepairsAll72SingleBitFlipsAndDetectsDoubleBitErrors() {
    long[] sampleWords = {
      0L, -1L, 0x0123456789ABCDEFL, 0xFEDCBA9876543210L, 0x55555555AAAAAAAAL, 1L, Long.MIN_VALUE
    };
    for (long word : sampleWords) {
      byte parity = LeafSubstrateFormat.encodeSecDedParity8(word);
      assertEquals(parity, LcpArchiveFormat.encodeSecDedParity8(word));

      LeafSubstrateFormat.SecDedResult clean = LeafSubstrateFormat.decodeSecDed64(word, parity);
      assertEquals(word, clean.value());
      assertFalse(clean.singleBitRepaired());
      assertFalse(clean.doubleBitError());
      assertEquals(word, LeafSubstrateFormat.healSingleBitFlip64(word, parity & 0xFF));

      // All 64 single-bit flips in data word.
      for (int bit = 0; bit < 64; bit++) {
        long flipped = word ^ (1L << bit);
        LeafSubstrateFormat.SecDedResult res = LeafSubstrateFormat.decodeSecDed64(flipped, parity);
        assertEquals(word, res.value(), "Failed SEC repair at data bit " + bit);
        assertTrue(res.singleBitRepaired());
        assertFalse(res.doubleBitError());
        assertEquals(word, LeafSubstrateFormat.healSingleBitFlip64(flipped, parity & 0xFF));

        LcpArchiveFormat.SecDedOutcome lcpRes = LcpArchiveFormat.decodeSecDed64(flipped, parity);
        assertEquals(word, lcpRes.value());
        assertTrue(lcpRes.singleBitRepaired());
        assertFalse(lcpRes.doubleBitError());
      }

      // All 8 single-bit flips in parity byte.
      for (int pBit = 0; pBit < 8; pBit++) {
        byte flippedParity = (byte) (parity ^ (1 << pBit));
        LeafSubstrateFormat.SecDedResult res =
            LeafSubstrateFormat.decodeSecDed64(word, flippedParity);
        assertEquals(word, res.value(), "Failed SEC repair at parity bit " + pBit);
        assertTrue(res.singleBitRepaired());
        assertFalse(res.doubleBitError());
        assertEquals(word, LeafSubstrateFormat.healSingleBitFlip64(word, flippedParity & 0xFF));
      }

      // Representative double-bit flips (DED).
      for (int b1 = 0; b1 < 64; b1 += 7) {
        int b2 = (b1 + 13) & 63;
        long flipped2 = word ^ (1L << b1) ^ (1L << b2);
        LeafSubstrateFormat.SecDedResult ded = LeafSubstrateFormat.decodeSecDed64(flipped2, parity);
        assertTrue(ded.doubleBitError(), "Expected DED for bits " + b1 + "," + b2);
        assertFalse(ded.singleBitRepaired());
        assertEquals(
            Long.MIN_VALUE, LeafSubstrateFormat.healSingleBitFlip64(flipped2, parity & 0xFF));
      }
      // 1 data flip + 1 parity flip -> DED.
      long dataFlip = word ^ (1L << 19);
      byte parityFlip = (byte) (parity ^ 0x80);
      assertTrue(LeafSubstrateFormat.decodeSecDed64(dataFlip, parityFlip).doubleBitError());
    }
  }

  @Test
  void voxelGeometryBijectionsAreExactAcrossAll4096Coordinates() {
    BitSet seenH3 = new BitSet(LeafVoxelGeometry.SECTION_VOXELS);
    BitSet seenMorton12 = new BitSet(LeafVoxelGeometry.SECTION_VOXELS);
    BitSet seenH3Oct = new BitSet(LeafVoxelGeometry.OCTANT_COUNT);
    BitSet seenMortonOct = new BitSet(LeafVoxelGeometry.OCTANT_COUNT);

    int[] sectionYzx = new int[LeafVoxelGeometry.SECTION_VOXELS];
    for (int y = 0; y < 16; y++) {
      for (int z = 0; z < 16; z++) {
        for (int x = 0; x < 16; x++) {
          int yzx = LeafVoxelGeometry.yzx(x, y, z);
          assertEquals(x, LeafVoxelGeometry.yzxToX(yzx));
          assertEquals(y, LeafVoxelGeometry.yzxToY(yzx));
          assertEquals(z, LeafVoxelGeometry.yzxToZ(yzx));
          sectionYzx[yzx] = 100 + yzx;

          int h3 = LeafVoxelGeometry.xyzToH3(x, y, z);
          int m12 = LeafVoxelGeometry.xyzToMorton12(x, y, z);
          assertFalse(seenH3.get(h3));
          assertFalse(seenMorton12.get(m12));
          seenH3.set(h3);
          seenMorton12.set(m12);

          assertEquals(h3, LeafVoxelGeometry.yzxToH3(yzx));
          assertEquals(yzx, LeafVoxelGeometry.h3ToYzx(h3));
          assertEquals(m12, LeafVoxelGeometry.yzxToMorton12(yzx));
          assertEquals(yzx, LeafVoxelGeometry.morton12ToYzx(m12));
          assertEquals(m12, LeafVoxelGeometry.h3ToMorton12(h3));
          assertEquals(h3, LeafVoxelGeometry.morton12ToH3(m12));

          // Verify exact parity with LcpArchiveFormat 3D Morton coordinates.
          int expectedMortonLoc = LcpArchiveFormat.morton3D(x & 3, y & 3, z & 3);
          assertEquals(expectedMortonLoc, m12 & 63);
          assertEquals(x & 3, LeafVoxelGeometry.mortonX(expectedMortonLoc));
          assertEquals(y & 3, LeafVoxelGeometry.mortonY(expectedMortonLoc));
          assertEquals(z & 3, LeafVoxelGeometry.mortonZ(expectedMortonLoc));

          // Verify H_3 octant <-> Morton octant bijection covers the exact same 4x4x4 cell.
          int h3Oct = LeafVoxelGeometry.yzxToH3Octant6(yzx);
          int mOct = LeafVoxelGeometry.xyzToMortonOctant(x, y, z);
          assertEquals(mOct, LeafVoxelGeometry.h3OctantToMortonOctant(h3Oct));
          assertEquals(h3Oct, LeafVoxelGeometry.mortonOctantToH3Octant(mOct));
          seenH3Oct.set(h3Oct);
          seenMortonOct.set(mOct);
        }
      }
    }
    assertEquals(4096, seenH3.cardinality());
    assertEquals(4096, seenMorton12.cardinality());
    assertEquals(64, seenH3Oct.cardinality());
    assertEquals(64, seenMortonOct.cardinality());

    // Round-trip every 4x4x4 Morton octant extract/write back into YZX.
    int[] rebuilt = new int[LeafVoxelGeometry.SECTION_VOXELS];
    for (int oct = 0; oct < LeafVoxelGeometry.OCTANT_COUNT; oct++) {
      int[] slice = LeafVoxelGeometry.extractMortonOctantFromYzx(sectionYzx, oct);
      LeafVoxelGeometry.writeMortonOctantIntoYzx(rebuilt, oct, slice);
    }
    assertArrayEquals(sectionYzx, rebuilt);

    // Verify octreeOccupancyMask64 computation.
    int[] sparse = new int[LeafVoxelGeometry.SECTION_VOXELS];
    int targetYzx = LeafVoxelGeometry.yzx(9, 13, 5);
    sparse[targetYzx] = 42;
    long mask = LeafVoxelGeometry.computeLcaOctreeMask64(sparse, 0);
    assertEquals(1L << LeafVoxelGeometry.yzxToH3Octant6(targetYzx), mask);
  }

  @Test
  void forbiddenSolidStreamChecksAndSlabAlignment() {
    assertEquals(0, LeafSubstrateFormat.alignSlabSize(0));
    assertEquals(256, LeafSubstrateFormat.alignSlabSize(1));
    assertEquals(256, LeafSubstrateFormat.alignSlabSize(256));
    assertEquals(512, LeafSubstrateFormat.alignSlabSize(257));

    assertTrue(
        LeafSubstrateFormat.containsForbiddenSolidStreamMagic(
            new byte[] {0x28, (byte) 0xB5, 0x2F, (byte) 0xFD, 0x00}, 0, 5));
    assertTrue(
        LeafSubstrateFormat.containsForbiddenSolidStreamMagic(
            new byte[] {0x04, 0x22, 0x4D, 0x18, 0x00}, 0, 5));
    assertTrue(
        LeafSubstrateFormat.containsForbiddenSolidStreamMagic(
            new byte[] {0x78, (byte) 0x9C, 0x01}, 0, 3));
    assertFalse(
        LeafSubstrateFormat.containsForbiddenSolidStreamMagic(
            "plain-minecraft-nbt".getBytes(StandardCharsets.UTF_8), 0, 19));
  }

  @Test
  void worldRegistryPersistsNonRecycledSlotsAndHealsSingleBitOrMirrorCorruption()
      throws IOException {
    Path file = tempDir.resolve("world-registry.meta");
    LeafWorldRegistry reg = LeafWorldRegistry.open(file);
    UUID overworldId = UUID.randomUUID();
    UUID netherId = UUID.randomUUID();
    UUID endId = UUID.randomUUID();

    LeafWorldRegistry.WorldEntry w1 = reg.registerOrGet(overworldId, "minecraft:overworld");
    LeafWorldRegistry.WorldEntry w2 = reg.registerOrGet(netherId, "minecraft:the_nether");
    assertEquals(1, w1.worldSlot());
    assertEquals(2, w2.worldSlot());
    assertEquals(w1, reg.registerOrGet(overworldId, "minecraft:overworld"));
    assertTrue(reg.tombstone(w2.worldSlot()));
    assertThrows(IOException.class, () -> reg.registerOrGet(netherId, "minecraft:the_nether"));
    // Tombstoned slot 2 is never recycled.
    LeafWorldRegistry.WorldEntry w3 = reg.registerOrGet(endId, "minecraft:the_end");
    assertEquals(3, w3.worldSlot());
    reg.save();

    // 1. Clean reload.
    LeafWorldRegistry reloaded = LeafWorldRegistry.open(file);
    assertEquals(3, reloaded.entries().size());
    assertTrue(reloaded.findBySlot(2).tombstoned());
    assertEquals(3, reloaded.findByKey("minecraft:the_end").worldSlot());

    // 2. Inject a single-bit flip in Copy A -> repaired by SEC-DED.
    byte[] bytes = Files.readAllBytes(file);
    bytes[12] ^= 0x04;
    Files.write(file, bytes);
    LeafWorldRegistry secDedHealed = LeafWorldRegistry.open(file);
    assertEquals(overworldId, secDedHealed.findBySlot(1).worldUuid());

    // 3. Inject multi-bit corruption across Copy A -> fails over to Copy B.
    bytes[12] ^= (byte) 0xFF;
    bytes[13] ^= (byte) 0xFF;
    Files.write(file, bytes);
    LeafWorldRegistry copyBHealed = LeafWorldRegistry.open(file);
    assertEquals(endId, copyBHealed.findBySlot(3).worldUuid());

    // 4. Corrupt Copy B as well -> fail closed (S-004).
    int copyLen = LeafSubstrateFormat.readLeInt(bytes, 4);
    bytes[8 + copyLen + 4] ^= (byte) 0xFF;
    bytes[8 + copyLen + 5] ^= (byte) 0xFF;
    Files.write(file, bytes);
    assertThrows(IOException.class, () -> LeafWorldRegistry.open(file));
  }

  @Test
  void actorRegistryImportsLegacyActorsMetaAndSurvivesMirrorCorruption() throws IOException {
    Path legacy = tempDir.resolve("actors.meta");
    UUID aliceUuid = UUID.randomUUID();
    Files.writeString(
        legacy,
        "# legacy actors\n1\t" + aliceUuid + "\tAlice\n2\t#tnt\n5=Bob\n",
        StandardCharsets.UTF_8);

    Path file = tempDir.resolve("actor-registry.meta");
    LeafActorRegistry reg = LeafActorRegistry.open(file);
    assertEquals(3, reg.importLegacyActorsMeta(legacy));
    assertEquals(aliceUuid, reg.findById(1).uuid());
    assertNull(reg.findById(2).uuid());
    assertEquals("#tnt", reg.findById(2).name());
    assertEquals("Bob", reg.findById(5).name());

    LeafSubstrateFormat.Hash128 skinHash =
        LeafSubstrateFormat.contentHash128("skin-png".getBytes(StandardCharsets.UTF_8), 0, 8);
    LeafActorRegistry.ActorEntry updatedAlice =
        reg.registerOrUpdate(aliceUuid, "Alice", skinHash.hi(), skinHash.lo(), 0x01);
    assertEquals(1, updatedAlice.actorId());
    assertEquals(skinHash, updatedAlice.skinBlobHash128());
    LeafActorRegistry.ActorEntry carol = reg.registerOrGetByName("Carol");
    assertEquals(6, carol.actorId());
    reg.save();

    // Corrupt Copy A heavily -> recover via Copy B.
    byte[] bytes = Files.readAllBytes(file);
    bytes[10] ^= (byte) 0xFF;
    bytes[11] ^= (byte) 0xFF;
    Files.write(file, bytes);

    LeafActorRegistry reloaded = LeafActorRegistry.open(file);
    assertEquals(skinHash, reloaded.findByUuid(aliceUuid).skinBlobHash128());
    assertEquals(0x01, reloaded.findByUuid(aliceUuid).clientFlags());
    assertEquals(6, reloaded.findByName("Carol").actorId());
  }

  @Test
  void blobPoolDeduplicatesWithZeroDiskReadsAndHandlesConcurrentWrites() throws Exception {
    Path blobsDir = tempDir.resolve("blobs");
    byte[] payloadA = "custom-shulker-nbt-payload-alpha".getBytes(StandardCharsets.UTF_8);
    byte[] payloadB = "signed-player-skin-texture-beta".getBytes(StandardCharsets.UTF_8);
    byte[] zstdForbidden = new byte[] {0x28, (byte) 0xB5, 0x2F, (byte) 0xFD, 0x11, 0x22};

    LeafSubstrateFormat.Hash128 hashA;
    LeafSubstrateFormat.Hash128 hashB;
    try (LeafBlobPool pool = LeafBlobPool.open(blobsDir, 2048L)) {
      assertThrows(IOException.class, () -> pool.putBlob(LeafBlobPool.BLOB_KIND_RAW, zstdForbidden));

      hashA = pool.putBlob(LeafBlobPool.BLOB_KIND_NBT, payloadA);
      hashB = pool.putBlob(LeafBlobPool.BLOB_KIND_SKIN, payloadB);
      assertEquals(0L, pool.diskReadCount(), "Initial puts must perform 0 disk reads");

      // Duplicate puts perform 0 disk reads (128-bit SHA-256 dedup).
      for (int i = 0; i < 10; i++) {
        assertEquals(hashA, pool.putBlob(LeafBlobPool.BLOB_KIND_NBT, payloadA));
        assertEquals(hashB, pool.putBlob(LeafBlobPool.BLOB_KIND_SKIN, payloadB));
      }
      assertEquals(0L, pool.diskReadCount(), "Dedup hits must perform 0 disk reads");
      assertEquals(2, pool.blobCount());
      assertEquals(0L, pool.locationOf(hashA).fileOffset() % LeafSubstrateFormat.SLAB_ALIGNMENT);
      assertEquals(0L, pool.locationOf(hashB).fileOffset() % LeafSubstrateFormat.SLAB_ALIGNMENT);

      // Concurrent 8-worker stress test (DSN-1 stateless MessageDigest + synchronized ioLock).
      ExecutorService exec = Executors.newFixedThreadPool(8);
      try {
        List<Callable<Void>> tasks = new ArrayList<>();
        for (int w = 0; w < 8; w++) {
          final int worker = w;
          tasks.add(
              () -> {
                Random rng = new Random(1000L + worker);
                for (int i = 0; i < 20; i++) {
                  byte[] data = ("worker-" + worker + "-blob-" + (i % 5) + "-" + rng.nextInt(4))
                      .getBytes(StandardCharsets.UTF_8);
                  LeafSubstrateFormat.Hash128 h = pool.putBlob(LeafBlobPool.BLOB_KIND_TEXT, data);
                  assertArrayEquals(data, pool.readBlob(h));
                }
                return null;
              });
        }
        List<Future<Void>> futures = exec.invokeAll(tasks);
        for (Future<Void> f : futures) {
          f.get();
        }
      } finally {
        exec.shutdownNow();
      }
    }

    // Reopen and verify CRC-32C corruption detection + rehydration.
    try (LeafBlobPool reopened = LeafBlobPool.open(blobsDir, 2048L)) {
      assertArrayEquals(payloadA, reopened.readBlob(hashA));
      assertArrayEquals(payloadB, reopened.readBlob(hashB));

      LeafBlobPool.BlobLocation locA = reopened.locationOf(hashA);
      assertNotNull(locA);
      Path segFile = reopened.segmentPath(locA.segmentId());
      byte[] rawSeg = Files.readAllBytes(segFile);
      rawSeg[(int) locA.fileOffset() + LeafBlobPool.HEADER_BYTES + 2] ^= (byte) 0xFF;
      Files.write(segFile, rawSeg);

      assertThrows(IOException.class, () -> reopened.readBlob(hashA));
      // Wrong candidate rejected.
      assertFalse(reopened.rehydrateBlob(LeafBlobPool.BLOB_KIND_NBT, hashA, payloadB));
      // Exact SHA-256 candidate accepted and readable again.
      assertTrue(reopened.rehydrateBlob(LeafBlobPool.BLOB_KIND_NBT, hashA, payloadA));
      assertArrayEquals(payloadA, reopened.readBlob(hashA));
    }

    // Verify RecoveryProvenance helper gates.
    assertTrue(RecoveryProvenance.EXACT_HASH_VERIFIED.allowsAutomaticDiskPersistence());
    assertTrue(RecoveryProvenance.EXACT_REPLAY.allowsAutomaticDiskPersistence());
    assertFalse(RecoveryProvenance.BOUNDED_STALE_ANCHOR.allowsAutomaticDiskPersistence());
    assertFalse(RecoveryProvenance.SYNTHETIC_NET_DIFF.allowsAutomaticDiskPersistence());
    assertFalse(RecoveryProvenance.UNRECOVERABLE.allowsAutomaticDiskPersistence());
  }

  @Test
  void defensiveErrorGuardsAndEdgeBranchesFailClosed() throws IOException {
    // LeafSubstrateFormat edge cases.
    assertThrows(IllegalArgumentException.class, () -> LeafSubstrateFormat.alignSlabSize(-1));
    assertFalse(LeafSubstrateFormat.hasForbiddenZstdOrLz4Magic(null, 0, 4));
    assertFalse(LeafSubstrateFormat.hasForbiddenZstdOrLz4Magic(new byte[2], 0, 2));
    assertFalse(LeafSubstrateFormat.containsForbiddenSolidStreamMagic(null, 0, 2));
    assertFalse(LeafSubstrateFormat.containsForbiddenSolidStreamMagic(new byte[1], 0, 1));
    assertTrue(
        LeafSubstrateFormat.containsForbiddenSolidStreamMagic(new byte[] {0x78, 0x01}, 0, 2));
    assertTrue(
        LeafSubstrateFormat.containsForbiddenSolidStreamMagic(new byte[] {0x78, 0x5E}, 0, 2));
    assertTrue(
        LeafSubstrateFormat.containsForbiddenSolidStreamMagic(
            new byte[] {0x78, (byte) 0xDA}, 0, 2));
    byte[] h = "hdr".getBytes(StandardCharsets.UTF_8);
    byte[] p = "payload".getBytes(StandardCharsets.UTF_8);
    assertEquals(
        LeafSubstrateFormat.crc32c("hdrpayload".getBytes(StandardCharsets.UTF_8), 0, 10),
        LeafSubstrateFormat.crc32c(h, 0, h.length, p, 0, p.length));
    assertEquals(
        LeafSubstrateFormat.contentHash128("hdrpayload".getBytes(StandardCharsets.UTF_8), 0, 10),
        LeafSubstrateFormat.contentHash128(h, 0, h.length, p, 0, p.length));
    assertEquals(32, LeafSubstrateFormat.contentHash128(h, 0, h.length).toHex().length());
    byte[] wordBuf = new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 9};
    byte[] parities = LeafSubstrateFormat.computeWordSecDedParities(wordBuf, 0, wordBuf.length);
    assertEquals(0, LeafSubstrateFormat.healBytesWithSecDed(wordBuf, 0, wordBuf.length, parities));
    assertEquals(-1, LeafSubstrateFormat.healBytesWithSecDed(wordBuf, 0, wordBuf.length, null));
    assertEquals(
        -1, LeafSubstrateFormat.healBytesWithSecDed(wordBuf, 0, wordBuf.length, new byte[1]));
    wordBuf[0] ^= 0x03; // double-bit flip in word 0 -> DED (-1)
    assertEquals(-1, LeafSubstrateFormat.healBytesWithSecDed(wordBuf, 0, wordBuf.length, parities));

    // LeafVoxelGeometry invalid arguments.
    assertThrows(
        IllegalArgumentException.class,
        () -> LeafVoxelGeometry.extractMortonOctantFromYzx(new int[10], 0));
    assertThrows(
        IllegalArgumentException.class,
        () -> LeafVoxelGeometry.extractMortonOctantFromYzx(new int[4096], -1));
    assertThrows(
        IllegalArgumentException.class,
        () -> LeafVoxelGeometry.extractMortonOctantFromYzx(new int[4096], 64));
    assertThrows(
        IllegalArgumentException.class,
        () -> LeafVoxelGeometry.writeMortonOctantIntoYzx(new int[10], 0, new int[64]));
    assertThrows(
        IllegalArgumentException.class,
        () -> LeafVoxelGeometry.writeMortonOctantIntoYzx(new int[4096], 0, new int[10]));
    assertThrows(
        IllegalArgumentException.class,
        () -> LeafVoxelGeometry.writeMortonOctantIntoYzx(new int[4096], 64, new int[64]));
    assertThrows(
        IllegalArgumentException.class,
        () -> LeafVoxelGeometry.computeLcaOctreeMask64(new int[10], 0));

    // LeafWorldRegistry edge cases.
    assertThrows(
        IllegalArgumentException.class,
        () -> new LeafWorldRegistry.WorldEntry(0, UUID.randomUUID(), "w", false));
    assertThrows(
        IllegalArgumentException.class,
        () -> new LeafWorldRegistry.WorldEntry(65535, UUID.randomUUID(), "w", false));
    Path badWorld = tempDir.resolve("bad-world.meta");
    Files.write(badWorld, new byte[4]);
    assertThrows(IOException.class, () -> LeafWorldRegistry.open(badWorld));
    LeafWorldRegistry wReg = LeafWorldRegistry.open(tempDir.resolve("w2.meta"));
    assertThrows(
        IllegalArgumentException.class, () -> wReg.registerOrGet(UUID.randomUUID(), "   "));
    assertFalse(wReg.tombstone(99));
    assertNull(wReg.findByUuid(UUID.randomUUID()));
    assertNull(wReg.findByKey("missing"));
    assertEquals(0L, wReg.generation());

    // LeafActorRegistry edge cases.
    assertThrows(
        IllegalArgumentException.class,
        () -> new LeafActorRegistry.ActorEntry(0, null, "x", 0L, 0L, 0));
    LeafActorRegistry.ActorEntry noSkin = new LeafActorRegistry.ActorEntry(1, null, "x", 0L, 0L, 0);
    assertFalse(noSkin.hasSkinBlobHash());
    assertNull(noSkin.skinBlobHash128());
    Path badActor = tempDir.resolve("bad-actor.meta");
    Files.write(badActor, new byte[4]);
    assertThrows(IOException.class, () -> LeafActorRegistry.open(badActor));
    LeafActorRegistry aReg = LeafActorRegistry.open(tempDir.resolve("a2.meta"));
    assertThrows(IllegalArgumentException.class, () -> aReg.registerOrGetByName("  "));
    assertEquals(0, aReg.importLegacyActorsMeta(tempDir.resolve("nonexistent-actors.meta")));
    assertNull(aReg.findByUuid(UUID.randomUUID()));
    assertNull(aReg.findByName("missing"));
    Path malformedLegacy = tempDir.resolve("malformed-actors.meta");
    Files.writeString(malformedLegacy, "not-a-valid-line\n", StandardCharsets.UTF_8);
    assertThrows(IOException.class, () -> aReg.importLegacyActorsMeta(malformedLegacy));
    UUID u1 = UUID.randomUUID();
    aReg.registerOrUpdate(u1, "Dave", 0L, 0L, 0);
    aReg.save();
    assertEquals(1L, aReg.generation());
    assertEquals(1, aReg.entries().size());
    // Single-bit flip in Copy A repaired via SEC-DED.
    Path a2Path = tempDir.resolve("a2.meta");
    byte[] aBytes = Files.readAllBytes(a2Path);
    aBytes[12] ^= 0x02;
    Files.write(a2Path, aBytes);
    assertEquals("Dave", LeafActorRegistry.open(a2Path).findByUuid(u1).name());
    // Dual-copy corruption fails closed.
    int aCopyLen = LeafSubstrateFormat.readLeInt(aBytes, 4);
    aBytes[12] ^= (byte) 0xFF;
    aBytes[13] ^= (byte) 0xFF;
    aBytes[8 + aCopyLen + 4] ^= (byte) 0xFF;
    aBytes[8 + aCopyLen + 5] ^= (byte) 0xFF;
    Files.write(a2Path, aBytes);
    assertThrows(IOException.class, () -> LeafActorRegistry.open(a2Path));

    // LeafBlobPool edge cases & damaged-slab recovery scan.
    assertThrows(
        IllegalArgumentException.class,
        () -> LeafBlobPool.open(tempDir.resolve("tiny-pool"), 128L));
    Path edgePoolDir = tempDir.resolve("edge-pool");
    LeafSubstrateFormat.Hash128 h1;
    LeafSubstrateFormat.Hash128 h2;
    try (LeafBlobPool pool = LeafBlobPool.open(edgePoolDir)) {
      assertThrows(
          IllegalArgumentException.class, () -> pool.putBlob(0, "x".getBytes(StandardCharsets.UTF_8)));
      assertThrows(
          IllegalArgumentException.class, () -> pool.putBlob(9, "x".getBytes(StandardCharsets.UTF_8)));
      h1 = pool.putBlob(LeafBlobPool.BLOB_KIND_RAW, "first-blob".getBytes(StandardCharsets.UTF_8));
      h2 = pool.putBlob(LeafBlobPool.BLOB_KIND_RAW, "second-blob".getBytes(StandardCharsets.UTF_8));
      assertTrue(pool.contains(h1));
      assertFalse(pool.contains(new LeafSubstrateFormat.Hash128(123L, 456L)));
      assertThrows(
          IOException.class, () -> pool.readBlob(new LeafSubstrateFormat.Hash128(123L, 456L)));
      pool.flush();
      pool.close();
      pool.close(); // idempotent close
      assertThrows(IOException.class, () -> pool.readBlob(h1));
    }
    // Corrupt slab 0 header on disk -> reopen skips damaged 256B slab and recovers h2 downstream!
    Path seg1 = edgePoolDir.resolve("pool-0001.lcbp");
    byte[] segRaw = Files.readAllBytes(seg1);
    segRaw[0] ^= (byte) 0xFF;
    Files.write(seg1, segRaw);
    try (LeafBlobPool reopened = LeafBlobPool.open(edgePoolDir)) {
      assertFalse(reopened.contains(h1));
      assertTrue(reopened.contains(h2));
      assertArrayEquals("second-blob".getBytes(StandardCharsets.UTF_8), reopened.readBlob(h2));
    }
  }
}
