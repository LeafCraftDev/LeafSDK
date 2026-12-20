package io.github.dailystruggle.anvil.recovery;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.LcauArchiveEngine;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.pitr.LcpArchiveEngine;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpMerkleOctantPool;
import io.github.dailystruggle.anvil.pitr.LcpSlabPool;
import io.github.dailystruggle.anvil.substrate.LeafBlobPool;
import io.github.dailystruggle.anvil.substrate.LeafSubstrateFormat;
import io.github.dailystruggle.anvil.substrate.LeafVoxelGeometry;
import io.github.dailystruggle.anvil.substrate.RecoveryProvenance;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 combinatorial fault-injection proofs for Tier 5 {@link CrossPlaneRecoveryEngine}
 * ({@code SUBSTRATE-ICD-1.0} section 6, {@code anvil-api-ADR-009}, {@code goldleaf-ADR-058}).
 */
final class CrossPlaneRecoveryProofTest {

  private static final String WORLD = "minecraft:overworld";

  @TempDir Path tempDir;

  @Test
  void scenarioA_recoverCorruptLcaSectionExactReplayWithDiskAndRamStagedEvents()
      throws IOException {
    Path pitrDir = tempDir.resolve("pitr");
    Path auditDir = tempDir.resolve("audit");
    int[][] sectionsT1 = buildBaselineSections();
    // Section index 4 corresponds to sectionY = 0 (y = 0..15).
    int[] expectedLiveSection = Arrays.copyOf(sectionsT1[4], 4096);

    // Apply 3 disk-committed mutations and 2 uncommitted RAM-staged mutations.
    int yzx0 = LeafVoxelGeometry.yzx(2, 3, 4);
    int yzx1 = LeafVoxelGeometry.yzx(5, 6, 7);
    int yzx2 = LeafVoxelGeometry.yzx(2, 3, 4); // second edit at same coord
    int yzx3 = LeafVoxelGeometry.yzx(11, 12, 13);
    int yzx4 = LeafVoxelGeometry.yzx(14, 1, 9);

    int prev0 = expectedLiveSection[yzx0];
    expectedLiveSection[yzx0] = 21;
    int prev1 = expectedLiveSection[yzx1];
    expectedLiveSection[yzx1] = 22;
    expectedLiveSection[yzx2] = 23;
    int prev3 = expectedLiveSection[yzx3];
    expectedLiveSection[yzx3] = 24;
    int prev4 = expectedLiveSection[yzx4];
    expectedLiveSection[yzx4] = 25;

    List<AuditEvent> diskEvents =
        List.of(
            new AuditEvent(
                10L, WORLD, 2, 3, 4, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, prev0, 21, 0, null, 1L),
            new AuditEvent(
                12L, WORLD, 5, 6, 7, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, prev1, 22, 0, null, 2L),
            new AuditEvent(
                15L, WORLD, 2, 3, 4, 2, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 21, 23, 0, null, 3L));
    List<AuditEvent> stagedRamEvents =
        List.of(
            new AuditEvent(
                18L, WORLD, 11, 12, 13, 2, LcauArchiveFormat.ACTION_BLOCK_PLACE, prev3, 24, 0, null, 4L),
            new AuditEvent(
                20L, WORLD, 14, 1, 9, 3, LcauArchiveFormat.ACTION_BLOCK_PLACE, prev4, 25, 0, null, 5L));

    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(pitrDir, PitrConfig.defaults());
        LcauArchiveEngine audit =
            LcauArchiveEngine.openWritable(auditDir, AuditConfig.defaults(), pitr)) {
      long e1 =
          pitr.beginEpoch(1_700_000_000_000L, EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, sectionsT1)
              .commit()
              .epochId();
      audit.appendRegionEpoch(WORLD, 0, 0, diskEvents, e1, 0L);

      CrossPlaneRecoveryEngine engine = new CrossPlaneRecoveryEngine();
      CrossPlaneRecoveryEngine.SectionRecoveryResult result =
          engine.recoverCorruptLcaSection(WORLD, 0, 0, 0, pitr, audit, stagedRamEvents, true);

      assertEquals(RecoveryProvenance.EXACT_REPLAY, result.provenance());
      assertTrue(result.provenance().allowsAutomaticDiskPersistence());
      assertEquals(e1, result.anchorEpochId());
      assertEquals(5, result.replayedEvents());
      assertEquals(0, result.continuityMismatches());
      assertArrayEquals(expectedLiveSection, result.sectionVoxelsYzx());

      // Edge Case: Continuity mismatch (e.g., dropped ring event) downgrades fail-closed to BOUNDED_STALE_ANCHOR.
      List<AuditEvent> brokenStaged =
          List.of(
              new AuditEvent(
                  25L,
                  WORLD,
                  11,
                  12,
                  13,
                  2,
                  LcauArchiveFormat.ACTION_BLOCK_CHANGE,
                  999,
                  77,
                  0,
                  null,
                  9L));
      CrossPlaneRecoveryEngine.SectionRecoveryResult degraded =
          engine.recoverCorruptLcaSection(WORLD, 0, 0, 0, pitr, audit, brokenStaged, true);
      assertEquals(RecoveryProvenance.BOUNDED_STALE_ANCHOR, degraded.provenance());
      assertFalse(degraded.provenance().allowsAutomaticDiskPersistence());
      assertEquals(1, degraded.continuityMismatches());
      assertArrayEquals(sectionsT1[4], degraded.sectionVoxelsYzx());

      // Edge Case: Coalesced (non-strict) audit mode downgrades fail-closed.
      CrossPlaneRecoveryEngine.SectionRecoveryResult coalesced =
          engine.recoverCorruptLcaSection(WORLD, 0, 0, 0, pitr, audit, stagedRamEvents, false);
      assertEquals(RecoveryProvenance.BOUNDED_STALE_ANCHOR, coalesced.provenance());

      // Edge Case: Missing anchor (dual-plane loss) returns UNRECOVERABLE.
      CrossPlaneRecoveryEngine.SectionRecoveryResult missing =
          engine.recoverCorruptLcaSection(WORLD, 99, 99, 0, pitr, audit, stagedRamEvents, true);
      assertEquals(RecoveryProvenance.UNRECOVERABLE, missing.provenance());
      assertNull(missing.sectionVoxelsYzx());
    }
  }

  @Test
  void scenarioB_recoverCorruptLcpOctantForwardAndInverseCryptographicallyVerified()
      throws IOException {
    Path pitrDir = tempDir.resolve("pitr-octant");
    Path auditDir = tempDir.resolve("audit-octant");

    int[][] secT1 = buildBaselineSections();
    // Make octant 0 (x=0..3, y=0..3, z=0..3) non-uniform in T1, T2, T3.
    secT1[4][LeafVoxelGeometry.yzx(0, 0, 0)] = 10;
    secT1[4][LeafVoxelGeometry.yzx(1, 0, 0)] = 11;
    secT1[4][LeafVoxelGeometry.yzx(2, 1, 2)] = 12;

    int[][] secT2 = copySections(secT1);
    secT2[4][LeafVoxelGeometry.yzx(1, 0, 0)] = 30;
    secT2[4][LeafVoxelGeometry.yzx(3, 2, 1)] = 31;
    int[] expectedOct0T2 = LeafVoxelGeometry.extractMortonOctantFromYzx(secT2[4], 0);
    LeafSubstrateFormat.Hash128 expectedHash128 =
        LcpMerkleOctantPool.computeOctantContentHash128(expectedOct0T2);

    int[][] secT3 = copySections(secT2);
    secT3[4][LeafVoxelGeometry.yzx(3, 2, 1)] = 40;
    secT3[4][LeafVoxelGeometry.yzx(0, 3, 3)] = 41;

    List<AuditEvent> ev1To2 =
        List.of(
            new AuditEvent(
                100L, WORLD, 1, 0, 0, 1, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 11, 30, 0, null, 1L),
            new AuditEvent(
                101L,
                WORLD,
                3,
                2,
                1,
                1,
                LcauArchiveFormat.ACTION_BLOCK_CHANGE,
                secT1[4][LeafVoxelGeometry.yzx(3, 2, 1)],
                31,
                0,
                null,
                2L));
    List<AuditEvent> ev2To3 =
        List.of(
            new AuditEvent(
                200L, WORLD, 3, 2, 1, 2, LcauArchiveFormat.ACTION_BLOCK_CHANGE, 31, 40, 0, null, 3L),
            new AuditEvent(
                201L,
                WORLD,
                0,
                3,
                3,
                2,
                LcauArchiveFormat.ACTION_BLOCK_CHANGE,
                secT2[4][LeafVoxelGeometry.yzx(0, 3, 3)],
                41,
                0,
                null,
                4L));

    long e1;
    long e2;
    long e3;
    long t2SecRef;
    int corruptByteOffset;
    int corruptSegId;
    AuditConfig independentStrictAudit =
        new AuditConfig(
            LcauArchiveFormat.CaptureMode.STRICT,
            false,
            4096,
            1024,
            30,
            LcauArchiveFormat.SidecarMode.BLOOM_4B,
            LcauArchiveFormat.ConflictPolicy.PRESERVE_NEWER,
            false);
    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(pitrDir, PitrConfig.defaults());
        LcauArchiveEngine audit =
            LcauArchiveEngine.openWritable(auditDir, independentStrictAudit, pitr)) {
      e1 =
          pitr.beginEpoch(1_700_000_000_000L, EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, secT1)
              .commit()
              .epochId();
      e2 =
          pitr.beginEpoch(1_700_000_300_000L, EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, secT2)
              .commit()
              .epochId();
      e3 =
          pitr.beginEpoch(1_700_000_600_000L, EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, secT3)
              .commit()
              .epochId();
      audit.appendRegionEpoch(WORLD, 0, 0, ev1To2, e1, e2);
      audit.appendRegionEpoch(WORLD, 0, 0, ev2To3, e2, e3);

      long t2Root = pitr.resolveChunkRootId(WORLD, 0, 0, e2);
      t2SecRef = pitr.merklePool().decodeChunkRoot(t2Root)[4];
      LcpMerkleOctantPool.DecodedSectionNode node = pitr.merklePool().decodeSectionNode(t2SecRef);
      long oct0Ref = node.octantRefs()[0];
      long slabId = LcpMerkleOctantPool.slabBlockId(oct0Ref);
      int slotIdx = LcpMerkleOctantPool.bundleSlotIndex(oct0Ref);
      int relOff = pitr.merklePool().embeddedOctantPayloadOffset(slabId, slotIdx);
      LcpSlabPool.BlockLocation loc = pitr.slabPool().locationOf(slabId);
      assertNotNull(loc);
      corruptSegId = loc.segmentId();
      corruptByteOffset = (int) loc.fileOffset() + 48 + relOff;
    }

    // Inject multi-bit payload corruption into T2 octant 0 on disk!
    Path segFile = pitrDir.resolve("pool").resolve(String.format("seg-%06d.lcpb", corruptSegId));
    byte[] raw = Files.readAllBytes(segFile);
    raw[corruptByteOffset] ^= (byte) 0xFF;
    raw[corruptByteOffset + 1] ^= (byte) 0xAA;
    Files.write(segFile, raw);

    try (LcpArchiveEngine pitr = LcpArchiveEngine.openReadOnly(pitrDir, PitrConfig.defaults());
        LcauArchiveEngine audit =
            LcauArchiveEngine.openReadOnly(auditDir, AuditConfig.defaults(), pitr)) {
      // Confirm T2 strict decode fails with corruption!
      assertThrows(IOException.class, () -> pitr.checkoutChunkVoxels(WORLD, 0, 0, e2));

      CrossPlaneRecoveryEngine engine = new CrossPlaneRecoveryEngine();

      // 1. Forward recovery (T1 + Forward(LCAU)) verified against intact merkleHash64 + Hash128!
      CrossPlaneRecoveryEngine.OctantRecoveryResult fwd =
          engine.recoverCorruptLcpOctant(
              WORLD, 0, 0, 0, -4, 0, e2, pitr, audit, null, expectedHash128);
      assertEquals(RecoveryProvenance.EXACT_HASH_VERIFIED, fwd.provenance());
      assertEquals("FORWARD", fwd.direction());
      assertEquals(e1, fwd.sourceEpochId());
      assertArrayEquals(expectedOct0T2, fwd.mortonOctant64());

      // 2. Tampered expected hash fails closed (never emits EXACT_HASH_VERIFIED).
      LeafSubstrateFormat.Hash128 wrongHash =
          new LeafSubstrateFormat.Hash128(expectedHash128.hi() ^ 1L, expectedHash128.lo());
      CrossPlaneRecoveryEngine.OctantRecoveryResult wrong =
          engine.recoverCorruptLcpOctant(WORLD, 0, 0, 0, -4, 0, e2, pitr, audit, null, wrongHash);
      assertEquals(RecoveryProvenance.UNRECOVERABLE, wrong.provenance());
    }

    // 3. Remove T1's epoch map so ONLY backward/inverse recovery from T3 or live .lca works!
    Files.delete(
        io.github.dailystruggle.anvil.pitr.LcpEpochMap.epochPath(pitrDir.resolve("maps"), e1));
    try (LcpArchiveEngine pitr = LcpArchiveEngine.openReadOnly(pitrDir, PitrConfig.defaults());
        LcauArchiveEngine audit =
            LcauArchiveEngine.openReadOnly(auditDir, AuditConfig.defaults(), pitr)) {
      CrossPlaneRecoveryEngine engine = new CrossPlaneRecoveryEngine();
      CrossPlaneRecoveryEngine.OctantRecoveryResult invLcp =
          engine.recoverCorruptLcpOctant(
              WORLD, 0, 0, 0, -4, 0, e2, pitr, audit, null, expectedHash128);
      assertEquals(RecoveryProvenance.EXACT_HASH_VERIFIED, invLcp.provenance());
      assertEquals("INVERSE_LCP", invLcp.direction());
      assertEquals(e3, invLcp.sourceEpochId());
      assertArrayEquals(expectedOct0T2, invLcp.mortonOctant64());

      // Also verify inverse recovery directly from live .lca section voxels when T3 is gone!
      Files.delete(
          io.github.dailystruggle.anvil.pitr.LcpEpochMap.epochPath(pitrDir.resolve("maps"), e3));
      CrossPlaneRecoveryEngine.OctantRecoveryResult invLca =
          engine.recoverCorruptLcpOctant(
              WORLD, 0, 0, 0, -4, 0, e2, pitr, audit, secT3[4], expectedHash128);
      assertEquals(RecoveryProvenance.EXACT_HASH_VERIFIED, invLca.provenance());
      assertEquals("INVERSE_LCA", invLca.direction());
      assertArrayEquals(expectedOct0T2, invLca.mortonOctant64());
    }
  }

  @Test
  void scenarioC_recoverCorruptLcauChunkEpochSynthesizesExactNetDiff() throws IOException {
    Path pitrDir = tempDir.resolve("pitr-netdiff");
    int[][] secT1 = buildBaselineSections();
    int[][] secT2 = copySections(secT1);
    int yzxA = LeafVoxelGeometry.yzx(4, 5, 6);
    int yzxB = LeafVoxelGeometry.yzx(8, 2, 10);
    secT2[4][yzxA] = 0; // broken to air
    secT2[4][yzxB] = 55; // changed state

    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(pitrDir, PitrConfig.defaults())) {
      long e1 =
          pitr.beginEpoch(1_700_000_000_000L, EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, secT1)
              .commit()
              .epochId();
      long e2 =
          pitr.beginEpoch(1_700_000_300_000L, EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, secT2)
              .commit()
              .epochId();

      CrossPlaneRecoveryEngine engine = new CrossPlaneRecoveryEngine();
      CrossPlaneRecoveryEngine.AuditEpochRecoveryResult res =
          engine.recoverCorruptLcauChunkEpoch(WORLD, 0, 0, e1, e2, 500L, pitr);

      assertEquals(RecoveryProvenance.SYNTHETIC_NET_DIFF, res.provenance());
      assertFalse(res.provenance().allowsAutomaticDiskPersistence());
      assertEquals(2, res.syntheticEvents().size());

      // Applying the synthesized net-diff events to secT1[4] reproduces secT2[4] bit-for-bit (L_inf = 0).
      int[] rebuilt = Arrays.copyOf(secT1[4], 4096);
      for (AuditEvent e : res.syntheticEvents()) {
        assertEquals(CrossPlaneRecoveryEngine.RECOVERED_NET_DIFF_ACTOR_ID, e.actorId());
        assertEquals(500L, e.tick());
        int yzx = LeafVoxelGeometry.yzx(e.x() & 15, e.y() & 15, e.z() & 15);
        assertEquals(e.oldState(), rebuilt[yzx]);
        rebuilt[yzx] = e.newState();
      }
      assertArrayEquals(secT2[4], rebuilt);
    }
  }

  @Test
  void scenarioD_recoverMissingBlobVerifies128BitSha256AndRejectsTamperedCandidates()
      throws IOException {
    Path blobsDir = tempDir.resolve("blobs-recovery");
    byte[] original = "enchanted-shulker-nbt-payload-v1".getBytes(StandardCharsets.UTF_8);
    byte[] tampered = "enchanted-shulker-nbt-payload-v2".getBytes(StandardCharsets.UTF_8);

    LeafSubstrateFormat.Hash128 hash;
    try (LeafBlobPool pool = LeafBlobPool.open(blobsDir)) {
      hash = pool.putBlob(LeafBlobPool.BLOB_KIND_NBT, original);
      LeafBlobPool.BlobLocation loc = pool.locationOf(hash);
      Path seg = pool.segmentPath(loc.segmentId());
      byte[] raw = Files.readAllBytes(seg);
      raw[(int) loc.fileOffset() + LeafBlobPool.HEADER_BYTES + 3] ^= (byte) 0xFF;
      Files.write(seg, raw);

      assertThrows(IOException.class, () -> pool.readBlob(hash));

      CrossPlaneRecoveryEngine engine = new CrossPlaneRecoveryEngine();
      // Only tampered candidate -> fail closed UNRECOVERABLE.
      CrossPlaneRecoveryEngine.BlobRecoveryResult bad =
          engine.recoverMissingBlob(hash.hi(), hash.lo(), pool, List.of(tampered));
      assertEquals(RecoveryProvenance.UNRECOVERABLE, bad.provenance());
      assertNull(bad.payload());

      // Sibling copy matches 128-bit SHA-256 -> EXACT_HASH_VERIFIED and rehydrated!
      CrossPlaneRecoveryEngine.BlobRecoveryResult healed =
          engine.recoverMissingBlob(
              hash.hi(), hash.lo(), LeafBlobPool.BLOB_KIND_NBT, pool, List.of(tampered, original));
      assertEquals(RecoveryProvenance.EXACT_HASH_VERIFIED, healed.provenance());
      assertArrayEquals(original, healed.payload());
      assertArrayEquals(original, pool.readBlob(hash));

      // Edge cases: empty candidates, null element, forbidden Zstd magic, null targetPool.
      assertEquals(
          RecoveryProvenance.UNRECOVERABLE,
          engine.recoverMissingBlob(hash.hi(), hash.lo(), pool, List.of()).provenance());
      byte[] zstd = new byte[] {0x28, (byte) 0xB5, 0x2F, (byte) 0xFD, 0x00};
      assertEquals(
          RecoveryProvenance.UNRECOVERABLE,
          engine
              .recoverMissingBlob(hash.hi(), hash.lo(), pool, Arrays.asList(null, zstd))
              .provenance());
      assertEquals(
          RecoveryProvenance.EXACT_HASH_VERIFIED,
          engine.recoverMissingBlob(hash.hi(), hash.lo(), null, List.of(original)).provenance());
    }
  }

  @Test
  void failClosedGuardsForNullArchivesInvalidBoundsAndUnlinkedAudits() throws IOException {
    CrossPlaneRecoveryEngine engine = new CrossPlaneRecoveryEngine();

    // Null PITR / invalid sectionY / invalid octant / invalid epoch IDs.
    assertEquals(
        RecoveryProvenance.UNRECOVERABLE,
        engine.recoverCorruptLcaSection(WORLD, 0, 0, 0, null, null, List.of(), true).provenance());
    assertEquals(
        RecoveryProvenance.UNRECOVERABLE,
        engine.recoverCorruptLcpOctant(WORLD, 0, 0, 0, 0, 1L, null, null, null).provenance());
    assertEquals(
        RecoveryProvenance.UNRECOVERABLE,
        engine.recoverCorruptLcauChunkEpoch(WORLD, 0, 0, 1L, 2L, 10L, null).provenance());

    Path pitrDir = tempDir.resolve("pitr-guards");
    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(pitrDir, PitrConfig.defaults())) {
      int[][] secT1 = buildBaselineSections();
      int[][] secT2 = copySections(secT1);
      secT2[4][LeafVoxelGeometry.yzx(0, 0, 0)] = 0;
      secT2[4][LeafVoxelGeometry.yzx(1, 0, 0)] = 9;
      secT1[4][LeafVoxelGeometry.yzx(1, 0, 0)] = 0; // 0 -> 9 exercises ACTION_BLOCK_PLACE
      long e1 =
          pitr.beginEpoch(1_700_000_000_000L, EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, secT1)
              .commit()
              .epochId();
      long e2 =
          pitr.beginEpoch(1_700_000_300_000L, EpochTier.HOT)
              .putChunkVoxels(WORLD, 0, 0, secT2)
              .commit()
              .epochId();

      // sectionY below minSectionY -> UNRECOVERABLE.
      assertEquals(
          RecoveryProvenance.UNRECOVERABLE,
          engine
              .recoverCorruptLcaSection(WORLD, 0, 0, -10, -4, Long.MIN_VALUE, pitr, null, List.of(), true)
              .provenance());
      // audit == null & no staged events -> BOUNDED_STALE_ANCHOR returning intact T2 anchor.
      CrossPlaneRecoveryEngine.SectionRecoveryResult noAudit =
          engine.recoverCorruptLcaSection(WORLD, 0, 0, 0, pitr, null, List.of(), true);
      assertEquals(RecoveryProvenance.BOUNDED_STALE_ANCHOR, noAudit.provenance());
      assertArrayEquals(secT2[4], noAudit.sectionVoxelsYzx());

      // Non-block events (ACTION_CHAT) and below-minTick events are filtered cleanly.
      List<AuditEvent> chatAndOld =
          List.of(
              new AuditEvent(
                  5L, WORLD, 0, 0, 0, 1, LcauArchiveFormat.ACTION_BLOCK_PLACE, 999, 888, 0, null, 0L),
              new AuditEvent(
                  50L, WORLD, 0, 0, 0, 1, LcauArchiveFormat.ACTION_CHAT, 0, 0, 0, null, 0L));
      CrossPlaneRecoveryEngine.SectionRecoveryResult filtered =
          engine.recoverCorruptLcaSection(WORLD, 0, 0, 0, -4, 10L, pitr, null, chatAndOld, true);
      assertEquals(RecoveryProvenance.EXACT_REPLAY, filtered.provenance());
      assertEquals(0, filtered.replayedEvents());

      // Invalid octant index / invalid boundary epochs / missing epoch -> UNRECOVERABLE.
      assertEquals(
          RecoveryProvenance.UNRECOVERABLE,
          engine.recoverCorruptLcpOctant(WORLD, 0, 0, 0, -1, e1, pitr, null, null).provenance());
      assertEquals(
          RecoveryProvenance.UNRECOVERABLE,
          engine.recoverCorruptLcpOctant(WORLD, 99, 99, 0, 0, e1, pitr, null, null).provenance());
      assertEquals(
          RecoveryProvenance.UNRECOVERABLE,
          engine.recoverCorruptLcauChunkEpoch(WORLD, 0, 0, 0L, e2, 10L, pitr).provenance());
      assertEquals(
          RecoveryProvenance.UNRECOVERABLE,
          engine.recoverCorruptLcauChunkEpoch(WORLD, 0, 0, e1, 999L, 10L, pitr).provenance());

      // Verify ACTION_BLOCK_PLACE and ACTION_BLOCK_BREAK classification in SYNTHETIC_NET_DIFF.
      CrossPlaneRecoveryEngine.AuditEpochRecoveryResult diffRes =
          engine.recoverCorruptLcauChunkEpoch(WORLD, 0, 0, e1, e2, 777L, pitr);
      assertEquals(RecoveryProvenance.SYNTHETIC_NET_DIFF, diffRes.provenance());
      assertEquals(2, diffRes.syntheticEvents().size());
      assertTrue(
          diffRes.syntheticEvents().stream()
              .anyMatch(ev -> ev.action() == LcauArchiveFormat.ACTION_BLOCK_PLACE));
      assertTrue(
          diffRes.syntheticEvents().stream()
              .anyMatch(ev -> ev.action() == LcauArchiveFormat.ACTION_BLOCK_BREAK));
    }
  }

  private static int[][] buildBaselineSections() {
    int[][] sections = new int[LcpArchiveEngine.DEFAULT_SECTION_COUNT][4096];
    Arrays.fill(sections[4], 1); // stone baseline at sectionY = 0
    return sections;
  }

  private static int[][] copySections(int[][] src) {
    int[][] copy = new int[src.length][];
    for (int i = 0; i < src.length; i++) {
      copy[i] = Arrays.copyOf(src[i], src[i].length);
    }
    return copy;
  }
}
