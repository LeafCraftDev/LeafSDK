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
}
