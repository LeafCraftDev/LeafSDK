package io.github.dailystruggle.anvil.pitr;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.ContainerPolicy;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpFault;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.SecDedOutcome;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochSnapshot;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 verification suite for {@code goldleaf-ADR-054} ({@code REQ-GL-STOR-010}):
 * zero-Zstd lossless round-trip across all 4 layers, Extended Hamming {@code (72, 64)}
 * {@code SEC-DED} 1-bit repair / 2-bit {@code DED}, 4-tier bit-rot isolation ({@code 64}-voxel
 * octant quarantine &amp; {@code 4 KiB} sector zeroing), config bounds, and single-writer fencing.
 */
@DisplayName("goldleaf-ADR-054 - LCP-ICD-1.0 format, SEC-DED, and 4-tier fault isolation")
class LcpFormatAndFaultIsolationTest {

  @Test
  void secDedHealsAll72SingleBitFlipsAndDetectsDoubleBitErrors() {
    long[] words = {0L, -1L, 0x0123456789ABCDEFL, 0xCAFEBABE_DEADBEEFL, 42L};
    for (long word : words) {
      byte parity = LcpArchiveFormat.encodeSecDedParity8(word);
      SecDedOutcome clean = LcpArchiveFormat.decodeSecDed64(word, parity);
      assertEquals(word, clean.value());
      assertFalse(clean.singleBitRepaired());
      assertFalse(clean.doubleBitError());

      // Every single-bit flip in the 64-bit data word heals transparently.
      for (int bit = 0; bit < 64; bit++) {
        SecDedOutcome healed = LcpArchiveFormat.decodeSecDed64(word ^ (1L << bit), parity);
        assertEquals(word, healed.value(), "Failed healing data bit " + bit);
        assertTrue(healed.singleBitRepaired());
        assertFalse(healed.doubleBitError());
      }
      // Every single-bit flip in the 8-bit parity byte heals transparently.
      for (int bit = 0; bit < 8; bit++) {
        byte flippedParity = (byte) (parity ^ (1 << bit));
        SecDedOutcome healed = LcpArchiveFormat.decodeSecDed64(word, flippedParity);
        assertEquals(word, healed.value(), "Failed healing parity bit " + bit);
        assertTrue(healed.singleBitRepaired());
        assertFalse(healed.doubleBitError());
      }
      // Double-bit flips are strictly detected (DED).
      for (int b1 = 0; b1 < 64; b1 += 7) {
        int b2 = (b1 + 13) % 64;
        SecDedOutcome ded =
            LcpArchiveFormat.decodeSecDed64(word ^ (1L << b1) ^ (1L << b2), parity);
        assertTrue(ded.doubleBitError(), "Missed DED for bits " + b1 + "," + b2);
      }
    }
  }

  @Test
  void configBoundsAndEnumsFailClosed() throws Exception {
    PitrConfig defaults = PitrConfig.defaults();
    assertEquals(1024 * 1024, defaults.flushBatchBytes());
    assertEquals(128L * 1024 * 1024, defaults.segmentMaxBytes());
    assertEquals(64L * 1024 * 1024 * 1024, defaults.maxArchiveBytes());
    assertEquals(ContainerPolicy.QUARANTINE_DIFF, ContainerPolicy.parse("quarantine-diff"));
    assertEquals(ContainerPolicy.PAIRED_PLAYERDATA, ContainerPolicy.parse("PAIRED-PLAYERDATA"));
    assertEquals(EpochTier.WARM, EpochTier.fromCode(1));

    assertThrows(IllegalArgumentException.class, () -> ContainerPolicy.parse(null));
    assertThrows(IllegalArgumentException.class, () -> ContainerPolicy.parse("invalid-policy"));
    assertThrows(LcpCorruptionException.class, () -> EpochTier.fromCode(99));
    assertThrows(
        IllegalArgumentException.class,
        () -> new PitrConfig(30, 24, 60, 14, 30, 64, 16, 1024, 128, 0.40, ContainerPolicy.QUARANTINE_DIFF));
    assertThrows(
        IllegalArgumentException.class,
        () -> new PitrConfig(300, 0, 60, 14, 30, 64, 16, 1024, 128, 0.40, ContainerPolicy.QUARANTINE_DIFF));
    assertThrows(
        IllegalArgumentException.class,
        () -> new PitrConfig(300, 24, 1, 14, 30, 64, 16, 1024, 128, 0.40, ContainerPolicy.QUARANTINE_DIFF));
    assertThrows(
        IllegalArgumentException.class,
        () -> new PitrConfig(300, 24, 60, -1, 30, 64, 16, 1024, 128, 0.40, ContainerPolicy.QUARANTINE_DIFF));
    assertThrows(
        IllegalArgumentException.class,
        () -> new PitrConfig(300, 24, 60, 14, -1, 64, 16, 1024, 128, 0.40, ContainerPolicy.QUARANTINE_DIFF));
    assertThrows(
        IllegalArgumentException.class,
        () -> new PitrConfig(300, 24, 60, 14, 30, 0, 16, 1024, 128, 0.40, ContainerPolicy.QUARANTINE_DIFF));
    assertThrows(
        IllegalArgumentException.class,
        () -> new PitrConfig(300, 24, 60, 14, 30, 64, 0, 1024, 128, 0.40, ContainerPolicy.QUARANTINE_DIFF));
    assertThrows(
        IllegalArgumentException.class,
        () -> new PitrConfig(300, 24, 60, 14, 30, 64, 16, 128, 128, 0.40, ContainerPolicy.QUARANTINE_DIFF));
    assertThrows(
        IllegalArgumentException.class,
        () -> new PitrConfig(300, 24, 60, 14, 30, 64, 16, 1024, 8, 0.40, ContainerPolicy.QUARANTINE_DIFF));
    assertThrows(
        IllegalArgumentException.class,
        () -> new PitrConfig(300, 24, 60, 14, 30, 64, 16, 1024, 128, 0.95, ContainerPolicy.QUARANTINE_DIFF));
  }

  @Test
  void allFourLayersRoundTripLosslesslyWithZeroZstdAndSingleWriterFencing(@TempDir Path dir)
      throws IOException {
    int[][] chunk0 = buildSyntheticChunk(24, 1234L);
    Map<String, byte[]> blockEntities = new LinkedHashMap<>();
    blockEntities.put("chest.0.64.0.slot0", "diamond:64".getBytes(StandardCharsets.UTF_8));
    blockEntities.put("sign.1.65.2.line0", "Welcome to Spawn".getBytes(StandardCharsets.UTF_8));

    Map<String, byte[]> entities = new LinkedHashMap<>();
    entities.put("villager.uuid-1.pos", new byte[] {1, 2, 3, 4, 5});

    Map<String, byte[]> playerData = new LinkedHashMap<>();
    playerData.put("inv.slot0", "netherite_pickaxe".getBytes(StandardCharsets.UTF_8));
    playerData.put("inv.slot1", "steak:32".getBytes(StandardCharsets.UTF_8));
    playerData.put("pos.xyz", new byte[] {10, 64, -20});

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, PitrConfig.defaults())) {
      // Single-writer POSIX fencing rejects concurrent writable open (PITR-05).
      assertThrows(
          IllegalStateException.class,
          () -> LcpArchiveEngine.openWritable(dir, PitrConfig.defaults()));

      EpochSnapshot ep1 =
          engine
              .beginEpoch(1_700_000_000_000L, EpochTier.HOT)
              .putChunkVoxels("minecraft:overworld", 0, 0, chunk0)
              .putLayerNbt(LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK, "minecraft:overworld", 0, 0, 0, blockEntities)
              .putLayerNbt(LcpArchiveFormat.LAYER_ENTITY_POI, "minecraft:overworld", 0, 0, 0, entities)
              .putLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 77, playerData)
              .commit();
      assertEquals(1L, ep1.epochId());

      // Modify 1 slot of playerdata and 1 chest slot in epoch 2 -> star DictNbtDiff.
      Map<String, byte[]> playerData2 = new LinkedHashMap<>(playerData);
      playerData2.put("inv.slot1", "steak:16".getBytes(StandardCharsets.UTF_8));
      playerData2.remove("pos.xyz");
      EpochSnapshot ep2 =
          engine
              .beginEpoch(1_700_000_300_000L, EpochTier.HOT)
              .putLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 77, playerData2)
              .commit();
      assertEquals(2L, ep2.epochId());

      // Verify exact L_inf = 0 round-trip across all 4 layers for both epochs.
      int[][] outChunk = engine.checkoutChunkVoxels("minecraft:overworld", 0, 0, 1L);
      assertNotNull(outChunk);
      for (int s = 0; s < chunk0.length; s++) {
        assertArrayEquals(chunk0[s], outChunk[s], "Voxel mismatch at section " + s);
      }
      assertByteMapEquals(
          blockEntities,
          engine.checkoutLayerNbt(LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK, "minecraft:overworld", 0, 0, 0, 1L));
      assertByteMapEquals(
          entities,
          engine.checkoutLayerNbt(LcpArchiveFormat.LAYER_ENTITY_POI, "minecraft:overworld", 0, 0, 0, 1L));
      assertByteMapEquals(
          playerData,
          engine.checkoutLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 77, 1L));
      assertByteMapEquals(
          playerData2,
          engine.checkoutLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 77, 2L));

      // Verify VoxelDelta4D star delta standalone parity.
      int[] secA = chunk0[4];
      int[] secB = Arrays.copyOf(secA, 4096);
      for (int k = 0; k < 25; k++) {
        secB[(k * 137) & 4095] = 15;
      }
      byte[] vd = LcpDictNbtCodec.encodeVoxelDelta4D(secA, secB);
      assertArrayEquals(secB, LcpDictNbtCodec.applyVoxelDelta4D(secA, vd));

      // Verify clean archive and zero forbidden Zstd/LZ4 magic anywhere on disk (PITR-01).
      LcpArchiveEngine.VerifyReport vr = engine.verify();
      assertTrue(vr.healthy(), "Expected healthy archive, got faults: " + vr.faults());
      assertEquals(0, vr.forbiddenMagicDetections());
    }
  }

  @Test
  void fourTierBitRotRecoveryAnd64VoxelOctantQuarantine(@TempDir Path dir) throws IOException {
    int[][] chunk0 = buildSyntheticChunk(4, 999L);
    long targetOctantBlockId;
    long targetSectionRef;
    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, PitrConfig.defaults())) {
      engine
          .beginEpoch(1_700_000_000_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, chunk0)
          .commit();
      long rootId = engine.resolveChunkRootId("minecraft:overworld", 0, 0, 1L);
      long[] secs = engine.merklePool().decodeChunkRoot(rootId);
      targetSectionRef = secs[1];
      LcpMerkleOctantPool.DecodedSectionNode node = engine.merklePool().decodeSectionNode(targetSectionRef);
      targetOctantBlockId = -1L;
      for (long ref : node.octantRefs()) {
        if (ref > 0L) {
          targetOctantBlockId = ref;
          break;
        }
      }
      assertTrue(targetOctantBlockId > 0L);
    }

    // Tier 1: Flip 1 bit inside a SEC-DED protected header word of epoch-0000000001.lcpm Primary copy.
    Path epFile = dir.resolve("maps").resolve("epoch-0000000001.lcpm");
    byte[] epBytes = Files.readAllBytes(epFile);
    // Primary copy starts at offset 4; header magic(8)+ver(2)+tier(1)+res(1)=12 -> epochId word at 4+12=16.
    epBytes[16] ^= 0x04;
    Files.write(epFile, epBytes);
    EpochSnapshot healedEp = LcpEpochMap.readEpoch(dir.resolve("maps"), 1L);
    assertEquals(1L, healedEp.epochId());
    assertTrue(healedEp.secDedRepairsOnLoad() >= 1);
    assertFalse(healedEp.loadedFromMirror());

    // Tier 2: Destroy Primary copy completely -> automatic Mirror copy failover.
    epBytes[4] ^= 0x7F; // corrupt magic of Primary copy
    epBytes[16] ^= 0x03; // double-bit error
    Files.write(epFile, epBytes);
    EpochSnapshot mirrorEp = LcpEpochMap.readEpoch(dir.resolve("maps"), 1L);
    assertEquals(1L, mirrorEp.epochId());
    assertTrue(mirrorEp.loadedFromMirror());

    // Also test pitr-head.meta failover to pitr-head.meta.bak.
    Files.write(dir.resolve("pitr-head.meta"), new byte[] {1, 2, 3, 4});
    assertEquals(1L, LcpEpochMap.readHeadMeta(dir).latestEpochId());

    // Tier 4: Flip 1 bit inside one non-uniform octant payload inside the co-located section bundle
    // -> strictly 64 voxels quarantined, all other 63 octants in the same 16x16x16 section decode
    // bit-exact intact!
    long backingSlabId = LcpMerkleOctantPool.slabBlockId(targetOctantBlockId);
    int payloadInnerOffset;
    try (LcpArchiveEngine roPre = LcpArchiveEngine.openReadOnly(dir, PitrConfig.defaults())) {
      payloadInnerOffset =
          roPre
              .merklePool()
              .embeddedOctantPayloadOffset(
                  backingSlabId, LcpMerkleOctantPool.bundleSlotIndex(targetOctantBlockId));
    }
    LcpSlabPool.ReverseScanReport beforeScan = LcpSlabPool.reverseScanSegments(dir.resolve("pool"));
    LcpSlabPool.BlockLocation octLoc = beforeScan.recoveredLocations().get(backingSlabId);
    assertNotNull(octLoc);
    Path segFile = LcpSlabPool.segmentPath(dir.resolve("pool"), octLoc.segmentId());
    byte[] segBytes = Files.readAllBytes(segFile);
    int flipOffset = (int) octLoc.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES + payloadInnerOffset;
    segBytes[flipOffset] ^= 0x01;
    Files.write(segFile, segBytes);

    // Tier 3 reverse scan skips only the 1 corrupt slab while recovering all remaining slabs.
    LcpSlabPool.ReverseScanReport afterScan = LcpSlabPool.reverseScanSegments(dir.resolve("pool"));
    assertEquals(1, afterScan.corruptSlabsSkipped());
    assertEquals(beforeScan.validSlabs() - 1, afterScan.validSlabs());

    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(dir, PitrConfig.defaults())) {
      List<LcpFault> faults = new ArrayList<>();
      int[] resilient =
          ro.merklePool()
              .decodeSectionResilient(
                  targetSectionRef, "minecraft:overworld", 0, 0, 0, -3, 1L, faults);
      assertEquals(1, faults.size(), "Strictly 1 octant should be quarantined");
      int corruptOct = faults.get(0).octantIdx();
      int intactVoxels = 0;
      for (int yzx = 0; yzx < 4096; yzx++) {
        int ly = (yzx >>> 8) & 15;
        int lz = (yzx >>> 4) & 15;
        int lx = yzx & 15;
        int oct = LcpMerkleOctantPool.octantIndex(lx, ly, lz);
        if (oct != corruptOct) {
          assertEquals(chunk0[1][yzx], resilient[yzx], "Healthy octant corrupted at yzx=" + yzx);
          intactVoxels++;
        }
      }
      assertEquals(4096 - 64, intactVoxels, "63 of 64 octants (4032 voxels) must decode intact");
    }
  }

  private static int[][] buildSyntheticChunk(int sectionCount, long seed) {
    Random rng = new Random(seed);
    int[][] sections = new int[sectionCount][4096];
    for (int s = 0; s < sectionCount; s++) {
      if (s == 0) {
        Arrays.fill(sections[s], 8); // uniform bedrock
      } else if (s == 1) {
        // Mixed octants: some uniform, some 2-state RLE, some high-palette bitpack
        for (int y = 0; y < 16; y++) {
          for (int z = 0; z < 16; z++) {
            for (int x = 0; x < 16; x++) {
              int idx = (y << 8) | (z << 4) | x;
              if (x < 4 && y < 4 && z < 4) {
                sections[s][idx] = (x + y + z) % 12 + 1;
              } else if (x >= 8 && z >= 8) {
                sections[s][idx] = 1;
              } else {
                sections[s][idx] = rng.nextInt(3) + 1;
              }
            }
          }
        }
      } else {
        Arrays.fill(sections[s], 0); // uniform air
      }
    }
    return sections;
  }

  private static void assertByteMapEquals(Map<String, byte[]> expected, Map<String, byte[]> actual) {
    assertNotNull(actual);
    assertEquals(expected.keySet(), actual.keySet());
    for (Map.Entry<String, byte[]> e : expected.entrySet()) {
      assertArrayEquals(e.getValue(), actual.get(e.getKey()), "Mismatch at key=" + e.getKey());
    }
  }

  @Test
  void failClosedGuardsRejectCorruptSlabsMapsCodecsAndForbiddenMagic(@TempDir Path dir)
      throws IOException {
    // Forbidden compression magic detection (PITR-01)
    assertTrue(
        LcpArchiveFormat.hasForbiddenCompressionMagic(
            new byte[] {0x28, (byte) 0xB5, 0x2F, (byte) 0xFD}, 0, 4));
    assertTrue(
        LcpArchiveFormat.hasForbiddenCompressionMagic(
            new byte[] {0x04, 0x22, 0x4D, 0x18}, 0, 4));
    assertFalse(LcpArchiveFormat.hasForbiddenCompressionMagic(new byte[] {1, 2}, 0, 2));

    // Malformed slab framing checks
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpSlabPool.parseAndVerifySlabBytes(new byte[16], 0, 16));
    byte[] badMagic = new byte[64];
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpSlabPool.parseAndVerifySlabBytes(badMagic, 0, badMagic.length));
    byte[] validFrame =
        LcpSlabPool.buildSlabFrame(1L, 0, 7, 0L, 0, 99L, new byte[] {1, 2, 3, 4}, 256);
    byte[] badVer = Arrays.copyOf(validFrame, validFrame.length);
    badVer[4] = 99;
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpSlabPool.parseAndVerifySlabBytes(badVer, 0, badVer.length));
    byte[] badRes = Arrays.copyOf(validFrame, validFrame.length);
    badRes[44] = 1;
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpSlabPool.parseAndVerifySlabBytes(badRes, 0, badRes.length));

    // Malformed DictNbt & VoxelDelta4D codecs
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.decodeDictNbtSnapshot(new byte[] {(byte) 0x80}));
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.applyDictNbtDiff(Map.of(), new byte[] {1, 99, 1, 'a'}));
    assertThrows(
        IllegalArgumentException.class,
        () -> LcpDictNbtCodec.encodeVoxelDelta4D(new int[10], new int[4096]));
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.applyVoxelDelta4D(new int[4096], new byte[] {0, 1}));

    // EpochMap missing/truncated/both-corrupt checks
    assertThrows(
        LcpCorruptionException.class, () -> LcpEpochMap.readEpoch(dir.resolve("maps"), 999L));
    Files.createDirectories(dir.resolve("maps"));
    Files.write(LcpEpochMap.epochPath(dir.resolve("maps"), 77L), new byte[] {1, 2, 3});
    assertThrows(
        LcpCorruptionException.class, () -> LcpEpochMap.readEpoch(dir.resolve("maps"), 77L));

    // Read-only engine rejects writes, closed engine rejects reads, heal rejects self-overwrite,
    // and Tier 4 delta-loss fallback exposes intact anchor.
    Path arch = dir.resolve("arch");
    Map<String, byte[]> nbt1 = Map.of("k1", "alpha-value-long-0001".getBytes(StandardCharsets.UTF_8),
        "k2", "bravo-value-long-0002".getBytes(StandardCharsets.UTF_8),
        "k3", "charlie-value-long-0003".getBytes(StandardCharsets.UTF_8),
        "k4", "delta-value-long-0004".getBytes(StandardCharsets.UTF_8));
    Map<String, byte[]> nbt2 = new LinkedHashMap<>(nbt1);
    nbt2.put("k1", "edited".getBytes(StandardCharsets.UTF_8));
    long deltaId;
    try (LcpArchiveEngine w = LcpArchiveEngine.openWritable(arch, PitrConfig.defaults())) {
      w.beginEpoch(1000L, EpochTier.HOT)
          .putLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, nbt1)
          .commit();
      w.beginEpoch(2000L, EpochTier.HOT)
          .putLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, nbt2)
          .commit();
      LcpEpochMap.CoordKey ck =
          new LcpEpochMap.CoordKey(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, 0);
      deltaId = w.loadEpoch(2L).entries().get(ck).deltaBlockId();
      assertTrue(deltaId > 0L);
    }

    // Corrupt only the star delta slab -> heal must fall back to intact anchor with explicit fault notice.
    LcpSlabPool.BlockLocation deltaLoc =
        LcpSlabPool.reverseScanSegments(arch.resolve("pool")).recoveredLocations().get(deltaId);
    assertNotNull(deltaLoc);
    Path seg = LcpSlabPool.segmentPath(arch.resolve("pool"), deltaLoc.segmentId());
    byte[] raw = Files.readAllBytes(seg);
    raw[(int) deltaLoc.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES] ^= 0x10;
    Files.write(seg, raw);

    LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(arch, PitrConfig.defaults());
    try {
      assertThrows(IllegalStateException.class, () -> ro.beginEpoch(3000L, EpochTier.HOT));
      assertThrows(IllegalArgumentException.class, () -> ro.heal(arch));
      LcpArchiveEngine.HealReport hr = ro.heal(dir.resolve("healed-delta-fallback"));
      assertEquals(2, hr.epochsRecovered());
      assertFalse(hr.unrecoverableFaults().isEmpty());
    } finally {
      ro.close();
      ro.close(); // idempotent close (S-002)
    }
    assertThrows(IOException.class, ro::listEpochIds);
  }

  @Test
  void verifySkipsAlreadyVerifiedMerkleNodesAcrossEpochsAndDetectsCorruptSharedOctant(
      @TempDir Path dir) throws IOException {
    int[][] chunk0 = buildSyntheticChunk(6, 4242L);
    long targetOctantRef;
    long singleEpochReads;
    int singleEpochSlabs;
    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, PitrConfig.defaults())) {
      engine
          .beginEpoch(1_700_000_000_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, chunk0)
          .commit();

      long rootId = engine.resolveChunkRootId("minecraft:overworld", 0, 0, 1L);
      long[] secs = engine.merklePool().decodeChunkRoot(rootId);
      LcpMerkleOctantPool.DecodedSectionNode node = engine.merklePool().decodeSectionNode(secs[1]);
      targetOctantRef = -1L;
      for (long ref : node.octantRefs()) {
        if (ref > 0L) {
          targetOctantRef = ref;
          break;
        }
      }
      assertTrue(targetOctantRef > 0L);

      engine.slabPool().resetIoStats();
      LcpArchiveEngine.VerifyReport vr1 = engine.verify();
      assertTrue(vr1.healthy(), "Expected healthy 1-epoch archive: " + vr1.faults());
      singleEpochReads = engine.slabPool().diskReadCount();
      singleEpochSlabs = vr1.slabsVerified();
      assertEquals(
          singleEpochSlabs,
          singleEpochReads,
          "Batched verify() must read each unique slab strictly once (no 64x octant or final-pass re-reads)");
      assertEquals(0, engine.slabPool().openReadChannelCount());

      // Commit 19 more epochs sharing the exact same immutable CoW chunk root/sections/octants.
      for (int ep = 2; ep <= 20; ep++) {
        engine.beginEpoch(1_700_000_000_000L + ep * 60_000L, EpochTier.HOT).commit();
      }

      engine.slabPool().resetIoStats();
      LcpArchiveEngine.VerifyReport vr20 = engine.verify();
      assertTrue(vr20.healthy(), "Expected healthy 20-epoch archive: " + vr20.faults());
      assertEquals(20, vr20.epochsChecked());
      assertEquals(singleEpochSlabs, vr20.slabsVerified(), "Unique slabsVerified count must match");
      assertEquals(
          singleEpochReads,
          engine.slabPool().diskReadCount(),
          "Shared immutable CoW Merkle nodes/octants must be verified strictly once across epochs");
      assertEquals(0, engine.slabPool().openReadChannelCount());
    }

    // Corrupt one shared bundled octant slab -> verify() must still report fault cleanly.
    long backingSlabId = LcpMerkleOctantPool.slabBlockId(targetOctantRef);
    int payloadInnerOffset;
    try (LcpArchiveEngine roPre = LcpArchiveEngine.openReadOnly(dir, PitrConfig.defaults())) {
      payloadInnerOffset =
          roPre
              .merklePool()
              .embeddedOctantPayloadOffset(
                  backingSlabId, LcpMerkleOctantPool.bundleSlotIndex(targetOctantRef));
    }
    LcpSlabPool.BlockLocation loc =
        LcpSlabPool.reverseScanSegments(dir.resolve("pool")).recoveredLocations().get(backingSlabId);
    assertNotNull(loc);
    Path segFile = LcpSlabPool.segmentPath(dir.resolve("pool"), loc.segmentId());
    byte[] segBytes = Files.readAllBytes(segFile);
    segBytes[(int) loc.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES + payloadInnerOffset] ^= 0x01;
    Files.write(segFile, segBytes);

    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(dir, PitrConfig.defaults())) {
      LcpArchiveEngine.VerifyReport corruptReport = ro.verify();
      assertFalse(corruptReport.healthy(), "Corrupt shared octant must still fail verify()");
      assertFalse(corruptReport.faults().isEmpty());
      assertEquals(0, ro.slabPool().openReadChannelCount());
    }
  }

  @Test
  void slabPoolBatchesReadsBySegmentWithZeroPersistentReadChannelsAndPreservesActiveWriteChannel(
      @TempDir Path dir) throws IOException {
    // Write 18 slabs (~1000 B each, 1280 B aligned -> 3 slabs per 4096 B segment => 6 segments total,
    // with the final segment still open as activeWriteChannel).
    int totalSlabs = 18;
    long[] blockIds = new long[totalSlabs];
    byte[][] payloads = new byte[totalSlabs][];
    try (LcpSlabPool pool = new LcpSlabPool(dir.resolve("pool"), 4096L, 256)) {
      for (int i = 0; i < totalSlabs; i++) {
        byte[] data = new byte[1000];
        Arrays.fill(data, (byte) (i + 1));
        data[0] = (byte) (i & 0xFF);
        data[1] = (byte) ((i >>> 8) & 0xFF);
        payloads[i] = data;
        blockIds[i] =
            pool.putSlab(
                LcpArchiveFormat.LAYER_VOXEL, LcpArchiveFormat.CODEC_MERKLE_OCTANT, 0L, 0, data);
      }
      pool.flush();

      // Build an unsorted primitive long[] with intentional duplicates to verify in-place sort+dedup.
      long[] shuffledWithDups = new long[totalSlabs + 4];
      for (int i = 0; i < totalSlabs; i++) {
        shuffledWithDups[i] = blockIds[totalSlabs - 1 - i];
      }
      shuffledWithDups[totalSlabs] = blockIds[0];
      shuffledWithDups[totalSlabs + 1] = blockIds[5];
      shuffledWithDups[totalSlabs + 2] = blockIds[totalSlabs - 1];
      shuffledWithDups[totalSlabs + 3] = blockIds[2];

      int distinctSegments =
          (int)
              Arrays.stream(blockIds)
                  .map(id -> pool.locationOf(id).segmentId())
                  .distinct()
                  .count();
      assertTrue(distinctSegments >= 4, "Expected multiple rolled segments, got " + distinctSegments);

      pool.resetIoStats();
      Map<Long, LcpSlabPool.DecodedSlab> batch = pool.readSlabsBatch(shuffledWithDups);
      assertEquals(totalSlabs, batch.size());
      for (int i = 0; i < totalSlabs; i++) {
        assertArrayEquals(payloads[i], batch.get(blockIds[i]).payload());
      }
      assertEquals(
          totalSlabs,
          pool.diskReadCount(),
          "Duplicate IDs in primitive long[] batch must be deduplicated in place");
      assertEquals(
          distinctSegments - 1,
          pool.segmentOpenCount(),
          "Batch read must open each non-active segment strictly once and reuse activeWriteChannel");
      assertEquals(0, pool.openReadChannelCount(), "Zero persistent read channels must remain open");

      // Active write channel must remain open and writable after reading active-segment slabs in a batch.
      byte[] afterBatch = new byte[512];
      Arrays.fill(afterBatch, (byte) 0x5A);
      long postId =
          pool.putSlab(
              LcpArchiveFormat.LAYER_VOXEL, LcpArchiveFormat.CODEC_MERKLE_OCTANT, 0L, 0, afterBatch);
      assertArrayEquals(afterBatch, pool.readSlab(postId).payload());
      assertEquals(0, pool.openReadChannelCount());
    }
  }

  @Test
  void xorParityStripeHealsSingleSlabCorruptionAndFailsClosedOnDoubleSlabCorruption(
      @TempDir Path dir) throws IOException {
    Path poolDir = dir.resolve("pool");
    int k = LcpArchiveFormat.DEFAULT_PARITY_STRIPE_K;
    int count = k * 2;
    long[] ids = new long[count];
    byte[][] payloads = new byte[count][];
    try (LcpSlabPool pool = new LcpSlabPool(poolDir, 1024L * 1024L, 4096)) {
      for (int i = 0; i < count; i++) {
        // First K slabs are 16 B (size bucket 0, matching CHUNK_MERKLE_ROOT -> exact 64 B alignment);
        // next K slabs are 200..350 B (size bucket 1, all <= 512 B).
        byte[] pl = new byte[i < k ? 16 : (200 + (i - k) * 10)];
        for (int b = 0; b < pl.length; b++) {
          pl[b] = (byte) ((i * 31 + b * 13) & 0xFF);
        }
        payloads[i] = pl;
        ids[i] =
            pool.putSlab(
                LcpArchiveFormat.LAYER_VOXEL, LcpArchiveFormat.CODEC_MERKLE_OCTANT, 0L, 0, pl);
      }
      assertEquals(64, pool.locationOf(ids[0]).alignedLength());
      assertEquals(0L, pool.locationOf(ids[0]).fileOffset() % LcpArchiveFormat.SLAB_ALIGNMENT);
      assertEquals(2, pool.parityStripeCount());
      pool.flush();
    }

    // Corrupt 1 slab in stripe 0 (index 3) and 2 slabs in stripe 1 (indices k+1 and k+2).
    LcpSlabPool.ReverseScanReport scan = LcpSlabPool.reverseScanSegments(poolDir);
    LcpSlabPool.BlockLocation loc3 = scan.recoveredLocations().get(ids[3]);
    LcpSlabPool.BlockLocation loc9 = scan.recoveredLocations().get(ids[k + 1]);
    LcpSlabPool.BlockLocation loc10 = scan.recoveredLocations().get(ids[k + 2]);
    assertNotNull(loc3);
    assertNotNull(loc9);
    assertNotNull(loc10);
    Path segPath = LcpSlabPool.segmentPath(poolDir, loc3.segmentId());
    byte[] raw = Files.readAllBytes(segPath);
    raw[(int) loc3.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES + 10] ^= (byte) 0xFF;
    raw[(int) loc9.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES + 10] ^= (byte) 0xFF;
    raw[(int) loc10.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES + 10] ^= (byte) 0xFF;
    Files.write(segPath, raw);

    try (LcpSlabPool reopened = new LcpSlabPool(poolDir, 1024L * 1024L, 4096)) {
      assertEquals(2, reopened.parityStripeCount());
      // Single-slab corruption in stripe 0 heals transparently via XOR parity.
      LcpSlabPool.DecodedSlab healed = reopened.readSlab(ids[3]);
      assertArrayEquals(payloads[3], healed.payload());
      assertTrue(reopened.parityRepairs() >= 1L);

      // Batch read also heals stripe 0 seamlessly.
      Map<Long, LcpSlabPool.DecodedSlab> batch = reopened.readSlabsBatch(new long[] {ids[0], ids[3], ids[7]});
      assertArrayEquals(payloads[3], batch.get(ids[3]).payload());

      // Double-slab corruption in stripe 1 fails closed (S-004).
      assertThrows(LcpCorruptionException.class, () -> reopened.readSlab(ids[k + 1]));
      assertThrows(LcpCorruptionException.class, () -> reopened.readSlab(ids[k + 2]));
    }
  }

  @Test
  void dictNbtSnapshotV2TokenCodingRoundTripsAndShrinksRawUncompressedNbt() throws IOException {
    Map<String, byte[]> playerMap = new LinkedHashMap<>();
    StringBuilder adv = new StringBuilder("{");
    for (int i = 0; i < 40; i++) {
      if (i > 0) {
        adv.append(',');
      }
      adv.append("\"minecraft:story/adv_")
          .append(i)
          .append("\":{\"criteria\":{\"done\":\"2026-12-21\"},\"done\":true}");
    }
    adv.append("}");
    StringBuilder stats = new StringBuilder("{\"stats\":{\"minecraft:mined\":{");
    for (int i = 0; i < 30; i++) {
      if (i > 0) {
        stats.append(',');
      }
      stats.append("\"minecraft:deepslate_block_").append(i).append("\":").append(100 + i);
    }
    stats.append("}}}");
    playerMap.put("advancements/player-1.json", adv.toString().getBytes(StandardCharsets.UTF_8));
    playerMap.put("stats/player-1.json", stats.toString().getBytes(StandardCharsets.UTF_8));

    byte[] encoded = LcpDictNbtCodec.encodeDictNbtSnapshot(playerMap);
    long rawSum =
        playerMap.values().stream().mapToLong(v -> v.length).sum();
    assertTrue(
        encoded.length < rawSum,
        "Zero-LZ token-coded snapshot should shrink repeated NBT/JSON tokens: encoded="
            + encoded.length
            + " raw="
            + rawSum);
    assertByteMapEquals(playerMap, LcpDictNbtCodec.decodeDictNbtSnapshot(encoded));

    // Malformed DictNbt v2 and VoxelDelta4D streams fail closed (S-004).
    java.io.ByteArrayOutputStream badTokCount = new java.io.ByteArrayOutputStream();
    LcpArchiveFormat.writeVarInt(badTokCount, 0x01_00_00_00);
    LcpArchiveFormat.writeVarInt(badTokCount, 300);
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.decodeDictNbtSnapshot(badTokCount.toByteArray()));

    java.io.ByteArrayOutputStream badTruncTok = new java.io.ByteArrayOutputStream();
    LcpArchiveFormat.writeVarInt(badTruncTok, 0x01_00_00_00);
    LcpArchiveFormat.writeVarInt(badTruncTok, 1);
    LcpArchiveFormat.writeVarInt(badTruncTok, 50);
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.decodeDictNbtSnapshot(badTruncTok.toByteArray()));

    // VoxelDelta4D contiguous RLE vs single-voxel fallback + slice bounds fail-closed checks.
    int[] secA = new int[4096];
    int[] secB = new int[4096];
    Arrays.fill(secA, 1);
    Arrays.fill(secB, 1);
    Arrays.fill(secB, 100, 140, 7); // contiguous run -> RLE 0x03
    byte[] rleVd = LcpDictNbtCodec.encodeVoxelDelta4D(secA, secB);
    assertArrayEquals(secB, LcpDictNbtCodec.applyVoxelDelta4D(secA, rleVd));

    int[] secC = Arrays.copyOf(secA, 4096);
    secC[5] = 9;
    secC[999] = 10; // non-contiguous -> plain 0x01
    byte[] plainVd = LcpDictNbtCodec.encodeVoxelDelta4D(secA, secC);
    assertArrayEquals(secC, LcpDictNbtCodec.applyVoxelDelta4D(secA, plainVd));
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.applyVoxelDelta4D(secA, rleVd, -1, rleVd.length));
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.applyVoxelDelta4D(secA, new byte[] {1, 5, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 5}));
  }

  @Test
  void compactionRebuildsParityStripesAndHealRecoversCorruptDataSlabViaXorParity(@TempDir Path dir)
      throws IOException {
    Path srcDir = dir.resolve("src");
    Path healedDir = dir.resolve("healed");
    int[][] chunk = new int[4][4096];
    for (int y = 0; y < 16; y++) {
      for (int z = 0; z < 16; z++) {
        for (int x = 0; x < 16; x++) {
          chunk[1][(y << 8) | (z << 4) | x] = (y < 8) ? 1 : 0;
        }
      }
    }
    long targetBlockId = -1L;
    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(srcDir, PitrConfig.defaults())) {
      // Write enough epochs/chunks to populate >= 1 full K=8 XOR parity stripe.
      for (int e = 1; e <= 10; e++) {
        chunk[1][e * 17] = 10 + e;
        engine
            .beginEpoch(1_700_000_000_000L + e * 60_000L, EpochTier.HOT)
            .putChunkVoxels("minecraft:overworld", e % 3, 0, chunk)
            .commit();
      }
      assertTrue(engine.slabPool().parityStripeCount() >= 1);
      // Rewrite live blocks into a fresh segment to exercise compaction parity regeneration.
      List<Long> protectedIds = engine.slabPool().allParityProtectedMemberIds();
      assertFalse(protectedIds.isEmpty());
      targetBlockId = protectedIds.get(0);
      int segId = engine.slabPool().locationOf(targetBlockId).segmentId();
      engine
          .slabPool()
          .rewriteLiveBlocksToFreshSegment(
              java.util.Set.of(segId), engine.slabPool().allLocations().keySet(), 0L);
      assertTrue(engine.slabPool().parityStripeCount() >= 1);
      targetBlockId = engine.slabPool().allParityProtectedMemberIds().get(0);
    }

    // Corrupt that single parity-protected slab on disk and verify heal() recovers it losslessly.
    LcpSlabPool.BlockLocation loc =
        LcpSlabPool.reverseScanSegments(srcDir.resolve("pool")).recoveredLocations().get(targetBlockId);
    assertNotNull(loc);
    Path segFile = LcpSlabPool.segmentPath(srcDir.resolve("pool"), loc.segmentId());
    byte[] segBytes = Files.readAllBytes(segFile);
    segBytes[(int) loc.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES] ^= (byte) 0xFF;
    Files.write(segFile, segBytes);

    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(srcDir, PitrConfig.defaults())) {
      LcpArchiveEngine.HealReport report = ro.heal(healedDir);
      assertTrue(report.epochsRecovered() >= 10);
      assertTrue(ro.slabPool().parityRepairs() >= 1L);
    }
    try (LcpArchiveEngine healed = LcpArchiveEngine.openReadOnly(healedDir, PitrConfig.defaults())) {
      assertTrue(healed.verify().healthy());
    }
  }

  @Test
  void allSectionModesDecodeVerifyAndResilientlyQuarantineCleanly(@TempDir Path dir)
      throws IOException {
    // Section 0: uniform; Section 1: layered terrain (FLAT_RLE + VOXEL_DELTA_4D);
    // Section 2: high-entropy >512 distinct states (RAW_PACKED);
    // Section 3: noisy 4-state checkerboard (FULL_RLE / FLAT_PALETTE + STAR_DELTA).
    int[][] secs = new int[4][4096];
    Arrays.fill(secs[0], 7);
    for (int y = 0; y < 16; y++) {
      for (int z = 0; z < 16; z++) {
        for (int x = 0; x < 16; x++) {
          int yzx = (y << 8) | (z << 4) | x;
          secs[1][yzx] = (y < 8) ? 1 : 0;
          secs[2][yzx] = (yzx * 13) % 700 + 1;
          secs[3][yzx] = ((x + y + z) & 1) == 0 ? (LcpMerkleOctantPool.octantIndex(x, y, z) % 9 + 1) : 2;
        }
      }
    }
    long flatRleSecId;
    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, PitrConfig.defaults())) {
      engine.beginEpoch(1_700_000_000_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, secs)
          .commit();
      long r1 = engine.resolveChunkRootId("minecraft:overworld", 0, 0, 1L);
      flatRleSecId = engine.merklePool().decodeChunkRoot(r1)[1];

      // Mutate 1 voxel in section 1 (VOXEL_DELTA_4D) and 1 voxel in section 3 (STAR_DELTA / VOXEL_DELTA_4D).
      secs[1][10] = 42;
      secs[3][0] = 99;
      engine.beginEpoch(1_700_000_060_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, secs)
          .commit();

      long r2 = engine.resolveChunkRootId("minecraft:overworld", 0, 0, 2L);
      int[][] dec2 = engine.checkoutChunkVoxels("minecraft:overworld", 0, 0, 2L);
      for (int s = 0; s < 4; s++) {
        assertArrayEquals(secs[s], dec2[s], "Mismatch at section " + s);
      }
      assertEquals(42, engine.merklePool().decodeVoxel(r2, 10, -48, 0, -4));
      LcpMerkleOctantPool.BoundaryLookupContext ctx = engine.merklePool().newBoundaryLookupContext();
      assertEquals(42, ctx.decodeVoxel(r2, 10, -48, 0, -4));
      assertTrue(ctx.octantsEqualAt(r1, r2, 1, 63));
      assertFalse(ctx.octantsEqualAt(r1, r2, 1, 2));
      assertTrue(engine.merklePool().octantsEqual(
          engine.merklePool().resolveOctantRef(r1, 1, 63),
          LcpMerkleOctantPool.inlineUniformRef(0)));
      assertTrue(engine.verify().healthy());

      // Exercise putSectionFromOctantRefs + LcpCompactor live-block walk over FLAT_RLE/VOXEL_DELTA_4D.
      long[] octRefs = new long[64];
      Arrays.fill(octRefs, LcpMerkleOctantPool.inlineUniformRef(1));
      octRefs[0] = engine.merklePool().putOctant(secs[3], 0);
      long assembled = engine.merklePool().putSectionFromOctantRefs(octRefs, 0L);
      assertTrue(assembled > 0L);
      assertEquals(secs[3][0], engine.merklePool().decodeSection(assembled)[0]);
      engine.compact(1_700_000_060_000L, java.util.Set.of());
    }

    // Corrupt payload of the FLAT_RLE anchor -> resilient decode records fault without uncaught exception.
    LcpSlabPool.BlockLocation loc =
        LcpSlabPool.reverseScanSegments(dir.resolve("pool")).recoveredLocations().get(flatRleSecId);
    assertNotNull(loc);
    Path segFile = LcpSlabPool.segmentPath(dir.resolve("pool"), loc.segmentId());
    byte[] segBytes = Files.readAllBytes(segFile);
    int relOff;
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(dir, PitrConfig.defaults())) {
      relOff = ro.merklePool().embeddedOctantPayloadOffset(flatRleSecId, 0);
    }
    Arrays.fill(
        segBytes,
        (int) loc.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES + relOff,
        (int) loc.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES + loc.payloadLength(),
        (byte) 0xFF);
    Files.write(segFile, segBytes);
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(dir, PitrConfig.defaults())) {
      List<LcpFault> faults = new ArrayList<>();
      ro.merklePool().decodeSectionResilient(flatRleSecId, "minecraft:overworld", 0, 0, 0, -3, 1L, faults);
      assertFalse(faults.isEmpty());
    }
  }

  @Test
  void sharedTokenDictPackedChunkRootTablesDomBitplaneAndTargetedDiffBoxRoundTripAndHeal(
      @TempDir Path dir) throws IOException {
    Path srcDir = dir.resolve("src");
    Path healedDir = dir.resolve("healed");

    // 1) SharedTokenDict mirror failover + missing-dict fail-closed guard (S-004).
    LcpDictNbtCodec.SharedTokenDict dict = new LcpDictNbtCodec.SharedTokenDict();
    Map<String, byte[]> sampleA = new java.util.TreeMap<>();
    Map<String, byte[]> sampleB = new java.util.TreeMap<>();
    String repeatedJson =
        "{\"minecraft:enchantments\":{\"minecraft:unbreaking\":3,\"minecraft:mending\":1},\"minecraft:custom_name\":\"GodKit\"}";
    for (int i = 0; i < 6; i++) {
      sampleA.put("slot." + i, (repeatedJson + i).getBytes(StandardCharsets.UTF_8));
      sampleB.put("slot." + i, (repeatedJson + (i + 1)).getBytes(StandardCharsets.UTF_8));
    }
    sampleB.put("slot.99", (repeatedJson + "extra").getBytes(StandardCharsets.UTF_8));
    byte[] snapBytes = LcpDictNbtCodec.encodeDictNbtSnapshot(sampleA, dict);
    byte[] diffBytes = LcpDictNbtCodec.encodeDictNbtDiff(sampleA, sampleB, dict);
    // Single-entry snapshot after dict is populated strictly prefers SharedTokenDict over inline v2.
    Map<String, byte[]> singleEntry = Map.of("slot.0", sampleA.get("slot.0"));
    byte[] singleSnapBytes = LcpDictNbtCodec.encodeDictNbtSnapshot(singleEntry, dict);
    assertFalse(dict.isEmpty());
    assertByteMapEquals(sampleA, LcpDictNbtCodec.decodeDictNbtSnapshot(snapBytes, dict));
    assertByteMapEquals(singleEntry, LcpDictNbtCodec.decodeDictNbtSnapshot(singleSnapBytes, dict));
    assertByteMapEquals(sampleB, LcpDictNbtCodec.applyDictNbtDiff(sampleA, diffBytes, dict));
    assertThrows(
        LcpCorruptionException.class, () -> LcpDictNbtCodec.decodeDictNbtSnapshot(singleSnapBytes));
    assertThrows(
        LcpCorruptionException.class, () -> LcpDictNbtCodec.applyDictNbtDiff(sampleA, diffBytes));

    Path dictFile = dir.resolve("dict.lcpd");
    dict.saveAtomicIfDirty(dictFile);
    // Corrupt head copy -> tail mirror must recover cleanly.
    byte[] rawDict = Files.readAllBytes(dictFile);
    rawDict[8] ^= (byte) 0xFF;
    Files.write(dictFile, rawDict);
    LcpDictNbtCodec.SharedTokenDict recoveredDict = LcpDictNbtCodec.SharedTokenDict.loadOrEmpty(dictFile);
    assertEquals(dict.size(), recoveredDict.size());
    assertByteMapEquals(sampleA, LcpDictNbtCodec.decodeDictNbtSnapshot(snapBytes, recoveredDict));

    // 2) Full engine round-trip: multi-chunk packed ChunkRootTable, DOM_BITPLANE (2-state & 5-state),
    // SharedTokenDict on L1..L3, compaction liveness, verify(), heal(), and targeted diffBox().
    int[][] chunk0 = new int[4][4096];
    int[][] chunk1 = new int[4][4096];
    for (int i = 0; i < 4096; i++) {
      chunk0[0][i] = (i % 29 == 0) ? 2 : 1; // 2-state dominant terrain (~96.5% stone + sparse ore)
      chunk0[1][i] = (i % 17 == 0) ? (3 + (i % 4)) : 1; // 5-state dominant (~94% stone + 4 ores)
      chunk1[0][i] = (i % 31 == 0) ? 5 : 1;
      chunk1[1][i] = (i % 19 == 0) ? (10 + (i % 3)) : 2;
    }
    try (LcpArchiveEngine eng = LcpArchiveEngine.openWritable(srcDir, PitrConfig.defaults())) {
      eng.beginEpoch(1_700_000_000_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, chunk0)
          .putChunkVoxels("minecraft:overworld", 1, 0, chunk1)
          .putLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, sampleA)
          .commit();

      long packedRef0 = eng.resolveChunkRootId("minecraft:overworld", 0, 0, 1L);
      long packedRef1 = eng.resolveChunkRootId("minecraft:overworld", 1, 0, 1L);
      assertTrue(LcpMerkleOctantPool.isPackedChunkRootRef(packedRef0));
      assertTrue(LcpMerkleOctantPool.isPackedChunkRootRef(packedRef1));
      assertEquals(
          LcpMerkleOctantPool.chunkRootSlabBlockId(packedRef0),
          LcpMerkleOctantPool.chunkRootSlabBlockId(packedRef1));
      assertTrue(eng.merklePool().domBitplaneSectionsEmitted() >= 2L);

      chunk0[1][42] = 77;
      eng.beginEpoch(1_700_000_060_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, chunk0)
          .putChunkVoxels("minecraft:overworld", 1, 0, chunk1) // untouched -> preserves exact ref
          .putLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, sampleB)
          .commit();

      assertEquals(packedRef1, eng.resolveChunkRootId("minecraft:overworld", 1, 0, 2L));
      var diff = eng.diffBox("minecraft:overworld", 1L, 2L, 0, -64, 0, 31, -1, 15, -4, 4);
      assertEquals(1, diff.diffs().size());
      assertEquals(77, diff.diffs().get(0).newState());
      assertEquals(1, diff.chunksSkipped());

      assertTrue(eng.verify().healthy());
      eng.compact(1_700_000_060_000L, java.util.Set.of());
      assertTrue(eng.verify().healthy());
    }

    // Reopen read-only + heal() must preserve dict.lcpd and packed ChunkRootTables cleanly.
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(srcDir, PitrConfig.defaults())) {
      assertByteMapEquals(
          sampleB,
          ro.checkoutLayerNbt(LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, 2L));
      assertArrayEquals(chunk0[1], ro.checkoutChunkVoxels("minecraft:overworld", 0, 0, 2L)[1]);
      assertArrayEquals(chunk1[1], ro.checkoutChunkVoxels("minecraft:overworld", 1, 0, 2L)[1]);
      LcpArchiveEngine.HealReport hr = ro.heal(healedDir);
      assertEquals(2, hr.epochsRecovered());
      assertTrue(hr.unrecoverableFaults().isEmpty());
    }
    try (LcpArchiveEngine healed = LcpArchiveEngine.openReadOnly(healedDir, PitrConfig.defaults())) {
      assertTrue(healed.verify().healthy());
      assertByteMapEquals(
          sampleB,
          healed.checkoutLayerNbt(
              LcpArchiveFormat.LAYER_PLAYERDATA, "minecraft:overworld", 0, 0, 1, 2L));
    }
  }

  @Test
  void newCodecEdgeCasesAndFailClosedGuards(@TempDir Path dir) throws Exception {
    // 1) SharedTokenDict saturation (254 tokens) + saveAtomicIfDirty idempotency + corrupt dict.lcpd guards.
    LcpDictNbtCodec.SharedTokenDict fullDict = new LcpDictNbtCodec.SharedTokenDict();
    Path emptyDictFile = dir.resolve("empty.lcpd");
    fullDict.saveAtomicIfDirty(emptyDictFile);
    assertFalse(Files.exists(emptyDictFile));
    assertTrue(LcpDictNbtCodec.SharedTokenDict.loadOrEmpty(emptyDictFile).isEmpty());

    Map<String, byte[]> big = new java.util.TreeMap<>();
    StringBuilder sb = new StringBuilder();
    for (int t = 0; t < 270; t++) {
      String tok = "minecraft:custom_token_alpha_" + t + "_suffix";
      for (int r = 0; r < 5; r++) {
        sb.append(' ').append(tok);
      }
    }
    big.put("k", sb.toString().getBytes(StandardCharsets.UTF_8));
    byte[] satEnc = LcpDictNbtCodec.encodeDictNbtSnapshot(big, fullDict);
    assertEquals(254, fullDict.size());
    assertTrue(fullDict.isDirty());
    assertByteMapEquals(big, LcpDictNbtCodec.decodeDictNbtSnapshot(satEnc, fullDict));
    Path satFile = dir.resolve("sat.lcpd");
    fullDict.saveAtomicIfDirty(satFile);
    assertFalse(fullDict.isDirty());
    fullDict.saveAtomicIfDirty(satFile); // no-op when clean & file exists

    // Trailing bytes after SHARED_DICT_SENTINEL stream fail closed (S-004).
    byte[] satSingle = LcpDictNbtCodec.encodeDictNbtSnapshot(Map.of("k", "minecraft:custom_token_alpha_0_suffix minecraft:custom_token_alpha_1_suffix".getBytes(StandardCharsets.UTF_8)), fullDict);
    byte[] withTrail = Arrays.copyOf(satSingle, satSingle.length + 1);
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.decodeDictNbtSnapshot(withTrail, fullDict));

    // Corrupt dict.lcpd files (truncated, bad CRC both copies, bad magic, bad version, bad count).
    Path truncDict = dir.resolve("trunc.lcpd");
    Files.write(truncDict, new byte[] {1, 2, 3});
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.SharedTokenDict.loadOrEmpty(truncDict));

    byte[] bothBad = Files.readAllBytes(satFile);
    bothBad[8] ^= (byte) 0xFF;
    bothBad[bothBad.length - 6] ^= (byte) 0xFF;
    Path bothBadFile = dir.resolve("both_bad.lcpd");
    Files.write(bothBadFile, bothBad);
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.SharedTokenDict.loadOrEmpty(bothBadFile));

    // 2) ChunkRootTable edge cases & argument guards + DOM_BITPLANE resilient corruption quarantine.
    Path arcDir = dir.resolve("arc");
    int[][] chunk = new int[4][4096];
    for (int i = 0; i < 4096; i++) {
      chunk[0][i] = (i % 29 == 0) ? 2 : 1;
      chunk[1][i] = (i % 17 == 0) ? (3 + (i % 4)) : 1;
    }
    long domSecId;
    try (LcpArchiveEngine eng = LcpArchiveEngine.openWritable(arcDir, PitrConfig.defaults())) {
      assertEquals(0, eng.merklePool().putChunkRootTable(List.of()).length);
      long singleRef = eng.merklePool().putChunkRootTable(List.of(new long[] {-1L, -2L}))[0];
      assertFalse(LcpMerkleOctantPool.isPackedChunkRootRef(singleRef));
      assertThrows(
          IllegalArgumentException.class,
          () -> LcpMerkleOctantPool.packedChunkRootRef(0L, 0));
      assertThrows(
          IllegalArgumentException.class,
          () -> LcpMerkleOctantPool.packedChunkRootRef(1L, -1));
      assertThrows(
          IllegalArgumentException.class,
          () -> LcpMerkleOctantPool.packedChunkRootRef(1L, 0x4000));

      // Same-epoch baseline + audit elision (exercises pendingElidedAuditTicks) + empty diffBox.
      LcpArchiveEngine.EpochBuilder eb = eng.beginEpoch(1_700_000_000_000L, EpochTier.HOT);
      assertTrue(eb.putCopyOnFirstEditBaselineIfUnenrolled("minecraft:overworld", 0, 0, chunk));
      assertFalse(eb.putCopyOnFirstEditBaselineIfUnenrolled("minecraft:overworld", 0, 0, chunk));
      eb.putChunkVoxelsElidedToAudit("minecraft:overworld", 0, 0, 1200L);
      eb.putChunkVoxels("minecraft:overworld", 1, 0, chunk);
      eb.commit();

      long r1 = eng.resolveChunkRootId("minecraft:overworld", 1, 0, 1L);
      domSecId = eng.merklePool().decodeChunkRoot(r1)[0];
      assertTrue(eng.merklePool().domBitplaneSectionsEmitted() >= 1L);
      assertTrue(eng.merklePool().decodeSectionNode(domSecId).isFlatSection());
      assertEquals(chunk[0][0], eng.merklePool().newBoundaryLookupContext().decodeVoxel(r1, 0, -64, 0, -4));
      assertTrue(eng.diffBox("minecraft:overworld", 1L, 1L, 10, -64, 10, 5, 0, 5, -4, 4).diffs().isEmpty());
      assertTrue(eng.verify().healthy());
    }

    // Corrupt DOM_BITPLANE body -> decodeSectionResilient records fault cleanly.
    LcpSlabPool.BlockLocation loc =
        LcpSlabPool.reverseScanSegments(arcDir.resolve("pool")).recoveredLocations().get(domSecId);
    assertNotNull(loc);
    Path segFile = LcpSlabPool.segmentPath(arcDir.resolve("pool"), loc.segmentId());
    byte[] segBytes = Files.readAllBytes(segFile);
    int relOff;
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(arcDir, PitrConfig.defaults())) {
      relOff = ro.merklePool().embeddedOctantPayloadOffset(domSecId, 0);
    }
    Arrays.fill(
        segBytes,
        (int) loc.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES + relOff,
        (int) loc.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES + loc.payloadLength(),
        (byte) 0xFF);
    Files.write(segFile, segBytes);
    try (LcpArchiveEngine ro = LcpArchiveEngine.openReadOnly(arcDir, PitrConfig.defaults())) {
      List<LcpFault> faults = new ArrayList<>();
      ro.merklePool().decodeSectionResilient(domSecId, "minecraft:overworld", 0, 0, 1, -3, 1L, faults);
      assertFalse(faults.isEmpty());
    }

    // Corrupt dict.lcpd in archiveRoot -> verify() fails closed cleanly (S-004).
    Files.write(arcDir.resolve("dict.lcpd"), new byte[] {9, 9, 9});
    assertThrows(LcpCorruptionException.class, () -> LcpArchiveEngine.openReadOnly(arcDir, PitrConfig.defaults()));

    // 3) SharedTokenDict parseBody corrupt magic / version / tokenCount / trailing bytes (valid CRC).
    java.util.function.Function<byte[], byte[]> frameDictWithCrc =
        core -> {
          int crc = LcpArchiveFormat.crc32c(core, 0, core.length);
          java.io.ByteArrayOutputStream f = new java.io.ByteArrayOutputStream();
          for (int c = 0; c < 2; c++) {
            LcpArchiveFormat.writeLeInt(f, core.length + 4);
            f.write(core, 0, core.length);
            LcpArchiveFormat.writeLeInt(f, crc);
          }
          return f.toByteArray();
        };
    Path badDictDir = dir.resolve("bad-dicts");
    Files.createDirectories(badDictDir);
    // Bad magic
    java.io.ByteArrayOutputStream badMagic = new java.io.ByteArrayOutputStream();
    LcpArchiveFormat.writeLeInt(badMagic, 0x11223344);
    badMagic.write(1);
    LcpArchiveFormat.writeVarInt(badMagic, 0);
    Files.write(badDictDir.resolve("bad_magic.lcpd"), frameDictWithCrc.apply(badMagic.toByteArray()));
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.SharedTokenDict.loadOrEmpty(badDictDir.resolve("bad_magic.lcpd")));
    // Bad version
    java.io.ByteArrayOutputStream badVer = new java.io.ByteArrayOutputStream();
    LcpArchiveFormat.writeLeInt(badVer, 0x4C435044);
    badVer.write(9);
    LcpArchiveFormat.writeVarInt(badVer, 0);
    Files.write(badDictDir.resolve("bad_ver.lcpd"), frameDictWithCrc.apply(badVer.toByteArray()));
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.SharedTokenDict.loadOrEmpty(badDictDir.resolve("bad_ver.lcpd")));
    // Bad token count > 254
    java.io.ByteArrayOutputStream badCnt = new java.io.ByteArrayOutputStream();
    LcpArchiveFormat.writeLeInt(badCnt, 0x4C435044);
    badCnt.write(1);
    LcpArchiveFormat.writeVarInt(badCnt, 300);
    Files.write(badDictDir.resolve("bad_cnt.lcpd"), frameDictWithCrc.apply(badCnt.toByteArray()));
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.SharedTokenDict.loadOrEmpty(badDictDir.resolve("bad_cnt.lcpd")));
    // Trailing bytes
    java.io.ByteArrayOutputStream trail = new java.io.ByteArrayOutputStream();
    LcpArchiveFormat.writeLeInt(trail, 0x4C435044);
    trail.write(1);
    LcpArchiveFormat.writeVarInt(trail, 0);
    trail.write(0x55);
    Files.write(badDictDir.resolve("trail.lcpd"), frameDictWithCrc.apply(trail.toByteArray()));
    assertThrows(
        LcpCorruptionException.class,
        () -> LcpDictNbtCodec.SharedTokenDict.loadOrEmpty(badDictDir.resolve("trail.lcpd")));

    // 4) Legacy v1 parity stripe backward-compatibility + corrupt parity header fail-closed checks.
    Path v1PoolDir = dir.resolve("v1-parity-pool");
    byte[] plA = new byte[] {1, 2, 3, 4, 5, 6, 7, 8};
    byte[] plB = new byte[] {9, 10, 11, 12, 13, 14, 15, 16};
    byte[] xorAb = new byte[8];
    for (int i = 0; i < 8; i++) {
      xorAb[i] = (byte) (plA[i] ^ plB[i]);
    }
    long idA;
    long idB;
    try (LcpSlabPool pool = new LcpSlabPool(v1PoolDir, 1024L * 1024L, 4096)) {
      idA = pool.putSlab(LcpArchiveFormat.LAYER_VOXEL, LcpArchiveFormat.CODEC_MERKLE_OCTANT, 0L, 0, plA);
      idB = pool.putSlab(LcpArchiveFormat.LAYER_VOXEL, LcpArchiveFormat.CODEC_MERKLE_OCTANT, 0L, 0, plB);
      LcpSlabPool.BlockLocation locA = pool.locationOf(idA);
      LcpSlabPool.BlockLocation locB = pool.locationOf(idB);
      // Hand-craft a legacy v1 CODEC_PARITY_XOR slab (header=6+2*34=74 bytes + 8 bytes XOR).
      java.nio.ByteBuffer v1 = java.nio.ByteBuffer.allocate(6 + 2 * 34 + 8).order(java.nio.ByteOrder.LITTLE_ENDIAN);
      v1.put((byte) 1).put((byte) 2).putInt(8);
      for (LcpSlabPool.BlockLocation m : new LcpSlabPool.BlockLocation[] {locA, locB}) {
        v1.putLong(m.sourceBlockId()).put((byte) m.layerId()).put((byte) m.codecKind())
            .putLong(m.anchorBlockId()).putInt(m.dictEpochId()).putLong(m.contentHash64()).putInt(m.payloadLength());
      }
      v1.put(xorAb);
      byte[] v1Payload = v1.array();
      LcpArchiveFormat.Hash128 h128 =
          LcpArchiveFormat.contentHash128(
              LcpArchiveFormat.LAYER_VOXEL, LcpArchiveFormat.CODEC_PARITY_XOR, 0L, 0, v1Payload);
      pool.putSlabPreservingId(
          999L, LcpArchiveFormat.LAYER_VOXEL, LcpArchiveFormat.CODEC_PARITY_XOR, 0L, 0, h128.hi(), v1Payload);
      pool.flush();
    }
    // Corrupt idA on disk and verify reopening heals it via legacy v1 parity stripe!
    LcpSlabPool.BlockLocation v1LocA =
        LcpSlabPool.reverseScanSegments(v1PoolDir).recoveredLocations().get(idA);
    Path v1Seg = LcpSlabPool.segmentPath(v1PoolDir, v1LocA.segmentId());
    byte[] v1SegBytes = Files.readAllBytes(v1Seg);
    v1SegBytes[(int) v1LocA.fileOffset() + LcpArchiveFormat.SLAB_HEADER_BYTES] ^= (byte) 0xFF;
    Files.write(v1Seg, v1SegBytes);
    try (LcpSlabPool reopened = new LcpSlabPool(v1PoolDir, 1024L * 1024L, 4096)) {
      assertArrayEquals(plA, reopened.readSlab(idA).payload());
      // Exercise decodeChunkRootTableFromSlab fail-closed guards (wrong codec, bad count, trailing bytes).
      LcpMerkleOctantPool mp = new LcpMerkleOctantPool(reopened);
      assertThrows(
          LcpCorruptionException.class,
          () -> mp.decodeChunkRootTableFromSlab(new LcpSlabPool.DecodedSlab(1L, 0, LcpArchiveFormat.CODEC_CHUNK_MERKLE_ROOT, 0L, 0, 0L, new byte[] {1})));
      assertThrows(
          LcpCorruptionException.class,
          () -> mp.decodeChunkRootTableFromSlab(new LcpSlabPool.DecodedSlab(1L, 0, LcpArchiveFormat.CODEC_CHUNK_ROOT_TABLE, 0L, 0, 0L, new byte[] {0})));
      assertThrows(
          LcpCorruptionException.class,
          () -> mp.decodeChunkRootTableFromSlab(new LcpSlabPool.DecodedSlab(1L, 0, LcpArchiveFormat.CODEC_CHUNK_ROOT_TABLE, 0L, 0, 0L, new byte[] {1, 1, 1, 0, 99})));
    }

    // 5) Cross-epoch shared ChunkRootTable survival under epoch pruning + live-block segment compaction!
    Path compDir = dir.resolve("shared-table-compact");
    int[][] cA = new int[4][4096];
    int[][] cB = new int[4][4096];
    for (int i = 0; i < 4096; i++) {
      cA[0][i] = (i % 29 == 0) ? 2 : 1;
      cB[0][i] = (i % 31 == 0) ? 5 : 1;
    }
    PitrConfig compactCfg =
        new PitrConfig(300, 1, 60, 14, 30, 64, 128, 1024, 128, 0.15, ContainerPolicy.QUARANTINE_DIFF);
    try (LcpArchiveEngine eng = LcpArchiveEngine.openWritable(compDir, compactCfg)) {
      long t0 = 1_700_000_000_000L;
      // Epoch 1: writes cA + cB into ONE shared ChunkRootTable slab (slot 0 = cA, slot 1 = cB).
      eng.beginEpoch(t0, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, cA)
          .putChunkVoxels("minecraft:overworld", 1, 0, cB)
          .commit();
      long ep1RefA = eng.resolveChunkRootId("minecraft:overworld", 0, 0, 1L);
      assertTrue(LcpMerkleOctantPool.isPackedChunkRootRef(ep1RefA));

      // Epoch 2 (+5m, falls in same Warm bucket -> pruned when Epoch 3 is +2h later): mutates cB only.
      cB[0][5] = 88;
      eng.beginEpoch(t0 + 5L * 60_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, cA) // still points to Epoch 1's table slot 0!
          .putChunkVoxels("minecraft:overworld", 1, 0, cB)
          .commit();

      // Epoch 3 (+3h): cA STILL untouched (pinned to Epoch 1's table slot 0!), cB mutates again.
      cB[0][6] = 99;
      eng.beginEpoch(t0 + 3L * 3_600_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, cA)
          .putChunkVoxels("minecraft:overworld", 1, 0, cB)
          .commit();
      assertEquals(ep1RefA, eng.resolveChunkRootId("minecraft:overworld", 0, 0, 3L));

      // Compact at t0 + 3h (Epoch 1 & 2 are >1h old -> Warm 60m collapses Epoch 2, keeps Epoch 1 & 3,
      // and rewrites live slabs to a fresh segment). Both cA and cB must verify and decode L_inf = 0!
      eng.compact(t0 + 3L * 3_600_000L, java.util.Set.of());
      assertTrue(eng.verify().healthy());
      assertArrayEquals(cA[0], eng.checkoutChunkVoxels("minecraft:overworld", 0, 0, 3L)[0]);
      assertArrayEquals(cB[0], eng.checkoutChunkVoxels("minecraft:overworld", 1, 0, 3L)[0]);
    }
  }
}
