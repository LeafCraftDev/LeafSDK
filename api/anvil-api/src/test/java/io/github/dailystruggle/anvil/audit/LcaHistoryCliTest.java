package io.github.dailystruggle.anvil.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.pitr.LcpArchiveEngine;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 tests for the unified offline {@link LcaHistoryCli} ({@code --goldleaf-history}) shared by
 * {@code goldleaf-ADR-054} and {@code goldleaf-ADR-055} ({@code PITR-08}, {@code AUDIT-08}).
 */
class LcaHistoryCliTest {

  @Test
  void unifiedHistoryCliCoversSnapshotsCheckoutVerifyHealQueryExportAndRebuildIndex(
      @TempDir Path tempDir) throws Exception {
    Path historyRoot = tempDir.resolve("history");
    Path snapshotsDir = historyRoot.resolve("snapshots");
    Path actionsDir = historyRoot.resolve("actions");

    int[][] sections = new int[24][4096];
    for (int i = 0; i < 4096; i++) {
      sections[4][i] = 1; // stone
    }
    sections[4][0] = 3; // grass_block

    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(snapshotsDir, PitrConfig.defaults());
        LcauArchiveEngine audit =
            LcauArchiveEngine.openWritable(actionsDir, AuditConfig.defaults(), pitr)) {
      long e1 =
          pitr.beginEpoch(1_700_000_000_000L, EpochTier.HOT)
              .putChunkVoxels("minecraft:overworld", 0, 0, sections)
              .commit()
              .epochId();
      sections[4][0] = 4; // oak_planks
      long e2 =
          pitr.beginEpoch(1_700_000_300_000L, EpochTier.HOT)
              .putChunkVoxels("minecraft:overworld", 0, 0, sections)
              .commit()
              .epochId();
      audit.appendRegionEpoch(
          "minecraft:overworld",
          0,
          0,
          List.of(
              new AuditEvent(
                  100L,
                  "minecraft:overworld",
                  0,
                  0,
                  0,
                  7,
                  LcauArchiveFormat.ACTION_BLOCK_PLACE,
                  3,
                  4,
                  0,
                  null,
                  42L)),
          e1,
          e2);
    }

    // 1. snapshots (text & json)
    ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
    ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
    int rc =
        LcaHistoryCli.run(
            new String[] {
              "snapshots", "--archive", historyRoot.toString(), "--format", "json"
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc, errBuf.toString(StandardCharsets.UTF_8));
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("\"epochId\":2"));

    // 2. checkout by --time into valid .lca output
    Path checkoutDir = tempDir.resolve("checkout");
    outBuf.reset();
    errBuf.reset();
    rc =
        LcaHistoryCli.run(
            new String[] {
              "checkout",
              "--archive",
              historyRoot.toString(),
              "--time",
              "1700000300000",
              "--scope",
              "region:0,0",
              "--output",
              checkoutDir.toString()
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc, errBuf.toString(StandardCharsets.UTF_8));
    assertTrue(Files.isDirectory(checkoutDir));

    // 3. verify with --deep-decode across both snapshots and actions
    outBuf.reset();
    errBuf.reset();
    rc =
        LcaHistoryCli.run(
            new String[] {"verify", "--archive", historyRoot.toString(), "--deep-decode"},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc, errBuf.toString(StandardCharsets.UTF_8));
    String verifyOut = outBuf.toString(StandardCharsets.UTF_8);
    assertTrue(verifyOut.contains("snapshots verify healthy=true"));
    assertTrue(verifyOut.contains("actions verify healthy=true"));

    // 4. heal into clean output dir
    Path healedDir = tempDir.resolve("healed");
    outBuf.reset();
    errBuf.reset();
    rc =
        LcaHistoryCli.run(
            new String[] {
              "heal", "--archive", historyRoot.toString(), "--output", healedDir.toString()
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc, errBuf.toString(StandardCharsets.UTF_8));
    assertTrue(Files.isDirectory(healedDir));

    // 5. query with unified key:value filters
    outBuf.reset();
    errBuf.reset();
    rc =
        LcaHistoryCli.run(
            new String[] {"query", "--archive", historyRoot.toString(), "u:7", "cause:42"},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc, errBuf.toString(StandardCharsets.UTF_8));
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("matched=1"));

    // 6. export JSONL & CSV
    Path jsonl = tempDir.resolve("export.jsonl");
    Path csv = tempDir.resolve("export.csv");
    rc =
        LcaHistoryCli.run(
            new String[] {
              "export",
              "--archive",
              historyRoot.toString(),
              "--output",
              jsonl.toString(),
              "--format",
              "jsonl"
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc);
    assertTrue(Files.readString(jsonl).contains("\"causeId\":42"));

    rc =
        LcaHistoryCli.run(
            new String[] {
              "export",
              "--archive",
              historyRoot.toString(),
              "--output",
              csv.toString(),
              "--format",
              "csv"
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc);
    assertTrue(Files.readString(csv).contains("tick,world,x,y,z"));

    // 7. rebuild-index
    outBuf.reset();
    errBuf.reset();
    rc =
        LcaHistoryCli.run(
            new String[] {
              "rebuild-index", "--archive", historyRoot.toString(), "--mode", "exact-full"
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc, errBuf.toString(StandardCharsets.UTF_8));
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("rebuilt=1"));

    // 8. Fail-closed on invalid args (S-004)
    assertNotEquals(
        0,
        LcaHistoryCli.run(
            new String[] {"unknown-verb"},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8)));

    // 9. Named actor, action, and block filters + human-readable query output via actors.tsv + state-palette.tsv
    Files.writeString(
        actionsDir.resolve("actors.tsv"),
        "7\tAlice\t00000000-0000-0000-0000-000000000007\n",
        StandardCharsets.UTF_8);
    io.github.dailystruggle.anvil.pitr.LcaPitrCli.writeStatePalette(
        actionsDir, java.util.Map.of(0, "minecraft:air", 3, "minecraft:grass_block", 4, "minecraft:oak_planks"));
    outBuf.reset();
    errBuf.reset();
    rc =
        LcaHistoryCli.run(
            new String[] {
              "query", "--archive", historyRoot.toString(), "--actor", "Alice", "a:block_place", "b:oak_planks"
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc, errBuf.toString(StandardCharsets.UTF_8));
    String qOut = outBuf.toString(StandardCharsets.UTF_8);
    assertTrue(qOut.contains("actor=Alice"), qOut);
    assertTrue(qOut.contains("action=block_place"), qOut);
    assertTrue(qOut.contains("old=minecraft:grass_block"), qOut);
    assertTrue(qOut.contains("new=minecraft:oak_planks"), qOut);
    assertTrue(qOut.contains("matched=1"), qOut);
  }

  @Test
  void crossPlaneHealCliHealsCorruptPitrOctantAndGatesDegradedAuditRecovery(@TempDir Path tempDir)
      throws Exception {
    Path pitrDir = tempDir.resolve("pitr");
    Path auditDir = tempDir.resolve("audit");

    int[][] secT1 = new int[24][4096];
    java.util.Arrays.fill(secT1[4], 1);
    secT1[4][0] = 10;
    secT1[4][1] = 11;

    int[][] secT2 = new int[24][4096];
    for (int i = 0; i < 24; i++) {
      secT2[i] = java.util.Arrays.copyOf(secT1[i], 4096);
    }
    secT2[4][1] = 30;

    long e1;
    long e2;
    int corruptSegId;
    int corruptOff;
    long auditSegId;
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
              .putChunkVoxels("minecraft:overworld", 0, 0, secT1)
              .commit()
              .epochId();
      e2 =
          pitr.beginEpoch(1_700_000_300_000L, EpochTier.HOT)
              .putChunkVoxels("minecraft:overworld", 0, 0, secT2)
              .commit()
              .epochId();
      auditSegId =
          audit
              .appendRegionEpoch(
                  "minecraft:overworld",
                  0,
                  0,
                  List.of(
                      new AuditEvent(
                          100L,
                          "minecraft:overworld",
                          1,
                          0,
                          0,
                          7,
                          LcauArchiveFormat.ACTION_BLOCK_CHANGE,
                          11,
                          30,
                          0,
                          null,
                          1L)),
                  e1,
                  e2)
              .segmentId();

      long t2Root = pitr.resolveChunkRootId("minecraft:overworld", 0, 0, e2);
      long t2SecRef = pitr.merklePool().decodeChunkRoot(t2Root)[4];
      long oct0Ref = pitr.merklePool().decodeSectionNode(t2SecRef).octantRefs()[0];
      long slabId = io.github.dailystruggle.anvil.pitr.LcpMerkleOctantPool.slabBlockId(oct0Ref);
      int slotIdx = io.github.dailystruggle.anvil.pitr.LcpMerkleOctantPool.bundleSlotIndex(oct0Ref);
      int relOff = pitr.merklePool().embeddedOctantPayloadOffset(slabId, slotIdx);
      io.github.dailystruggle.anvil.pitr.LcpSlabPool.BlockLocation loc =
          pitr.slabPool().locationOf(slabId);
      corruptSegId = loc.segmentId();
      corruptOff = (int) loc.fileOffset() + 48 + relOff;
    }

    // 1. Corrupt PITR T2 octant 0 -> cross-plane heal recovers EXACT_HASH_VERIFIED and exits 0 without mutating source.
    Path pitrSegFile = pitrDir.resolve("pool").resolve(String.format("seg-%06d.lcpb", corruptSegId));
    byte[] corruptPitrBytes = Files.readAllBytes(pitrSegFile);
    corruptPitrBytes[corruptOff] ^= (byte) 0xFF;
    corruptPitrBytes[corruptOff + 1] ^= (byte) 0x55;
    Files.write(pitrSegFile, corruptPitrBytes);

    Path outExact = tempDir.resolve("healed-exact");
    ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
    ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
    int rc =
        LcaHistoryCli.run(
            new String[] {
              "heal",
              "--cross-plane",
              "--pitr-dir",
              pitrDir.toString(),
              "--audit-dir",
              auditDir.toString(),
              "--output",
              outExact.toString()
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    String exactReport = outBuf.toString(StandardCharsets.UTF_8);
    assertEquals(0, rc, exactReport + "\n" + errBuf.toString(StandardCharsets.UTF_8));
    assertTrue(exactReport.contains("EXACT_HASH_VERIFIED"), exactReport);
    assertTrue(Files.exists(outExact.resolve("cross-plane-heal-report.txt")));
    // Verify source file was NOT mutated.
    assertTrue(java.util.Arrays.equals(corruptPitrBytes, Files.readAllBytes(pitrSegFile)));

    // 2. Restore PITR & corrupt LCAU chunk -> degraded SYNTHETIC_NET_DIFF exits 1 without --allow-degraded, 0 with it.
    corruptPitrBytes[corruptOff] ^= (byte) 0xFF;
    corruptPitrBytes[corruptOff + 1] ^= (byte) 0x55;
    Files.write(pitrSegFile, corruptPitrBytes);

    Path auditSegFile =
        auditDir.resolve("data").resolve(String.format("seg-%010d.lcau", auditSegId));
    byte[] auditBytes = Files.readAllBytes(auditSegFile);
    auditBytes[auditBytes.length - 6] ^= (byte) 0xFF;
    Files.write(auditSegFile, auditBytes);

    Path outDegradedStrict = tempDir.resolve("healed-degraded-strict");
    outBuf.reset();
    errBuf.reset();
    int rcStrict =
        LcaHistoryCli.run(
            new String[] {
              "heal",
              "--cross-plane",
              "--pitr-dir",
              pitrDir.toString(),
              "--audit-dir",
              auditDir.toString(),
              "--output",
              outDegradedStrict.toString()
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(1, rcStrict, outBuf.toString(StandardCharsets.UTF_8));
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("SYNTHETIC_NET_DIFF"));

    Path outDegradedAllowed = tempDir.resolve("healed-degraded-allowed");
    outBuf.reset();
    errBuf.reset();
    int rcAllowed =
        LcaHistoryCli.run(
            new String[] {
              "heal",
              "--cross-plane",
              "--pitr-dir",
              pitrDir.toString(),
              "--audit-dir",
              auditDir.toString(),
              "--output",
              outDegradedAllowed.toString(),
              "--allow-degraded"
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rcAllowed, outBuf.toString(StandardCharsets.UTF_8));
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("SYNTHETIC_NET_DIFF"));

    // 3. Validate CLI argument guards & --lca-dir Tier 5 path (corrupt .lca file recovered via PITR anchor).
    outBuf.reset();
    errBuf.reset();
    assertEquals(
        2,
        LcaHistoryCli.run(
            new String[] {"heal", "--cross-plane", "--pitr-dir", pitrDir.toString()},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8)));
    assertEquals(
        2,
        LcaHistoryCli.run(
            new String[] {
              "heal", "--cross-plane", "--pitr-dir", pitrDir.toString(), "--output", pitrDir.toString()
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8)));
    assertEquals(
        2,
        LcaHistoryCli.run(
            new String[] {
              "heal",
              "--cross-plane",
              "--lca-dir",
              tempDir.resolve("missing-lca").toString(),
              "--output",
              tempDir.resolve("out-missing").toString()
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8)));

    Path lcaDir = tempDir.resolve("region");
    Files.createDirectories(lcaDir);
    Files.write(lcaDir.resolve("r.0.0.lca"), new byte[64]); // corrupt superblock -> Tier 5 probe
    Path outLca = tempDir.resolve("healed-lca");
    outBuf.reset();
    errBuf.reset();
    int rcLca =
        LcaHistoryCli.run(
            new String[] {
              "heal",
              "--cross-plane",
              "--lca-dir",
              lcaDir.toString(),
              "--pitr-dir",
              pitrDir.toString(),
              "--output",
              outLca.toString(),
              "--allow-degraded"
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rcLca, outBuf.toString(StandardCharsets.UTF_8));
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("plane=LCA"));
  }
}
