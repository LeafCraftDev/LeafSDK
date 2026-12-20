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

  @Test
  void cliArgumentParsingAndValidationBranchesCoverAllOptionsAndErrorPaths(@TempDir Path tempDir) {
    ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
    ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
    PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
    PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8);

    // Null / empty args and clips delegation
    assertEquals(2, LcaHistoryCli.run(null, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[0], out, err));
    assertNotEquals(0, LcaHistoryCli.run(new String[] {"clips"}, out, err));

    // Missing value for every flag that requires one
    String[] valueFlags = {
      "--archive",
      "--snapshots",
      "--pitr-dir",
      "--actions",
      "--audit-dir",
      "--lca-dir",
      "--output",
      "--out",
      "--format",
      "--scope",
      "--time",
      "--epoch",
      "--world",
      "--actor",
      "--mode",
      "--layers"
    };
    for (String flag : valueFlags) {
      assertEquals(2, LcaHistoryCli.run(new String[] {"verify", flag}, out, err), flag);
    }

    // Invalid option values, unknown option, positional arg, and malformed k:v filters
    assertEquals(2, LcaHistoryCli.run(new String[] {"verify", "--epoch", "not-a-num"}, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"verify", "--mode", "invalid-mode"}, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"verify", "--bogus-flag"}, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"verify", "unexpected-positional"}, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"query", "unknownkey:val"}, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"query", "cause:notnum"}, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"query", "r:1,2,3"}, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"query", "box:1,2,3,4,5"}, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"query", "t:1..2..3"}, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"query", "t:bad"}, out, err));

    // Missing directories / required arguments for each verb
    Path missing = tempDir.resolve("does-not-exist");
    Path outPath = tempDir.resolve("out-file");
    assertEquals(2, LcaHistoryCli.run(new String[] {"snapshots"}, out, err));
    assertEquals(
        2, LcaHistoryCli.run(new String[] {"snapshots", "--archive", missing.toString()}, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"checkout"}, out, err));
    assertEquals(
        2,
        LcaHistoryCli.run(
            new String[] {"checkout", "--snapshots", missing.toString(), "--out", outPath.toString()},
            out,
            err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"verify"}, out, err));
    assertEquals(
        2, LcaHistoryCli.run(new String[] {"verify", "--archive", missing.toString()}, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"heal"}, out, err));
    assertEquals(
        2,
        LcaHistoryCli.run(
            new String[] {"heal", "--snapshots", missing.toString(), "--out", outPath.toString()},
            out,
            err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"query"}, out, err));
    assertEquals(
        2, LcaHistoryCli.run(new String[] {"query", "--actions", missing.toString()}, out, err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"export"}, out, err));
    assertEquals(
        2,
        LcaHistoryCli.run(
            new String[] {"export", "--actions", missing.toString(), "--out", outPath.toString()},
            out,
            err));
    assertEquals(2, LcaHistoryCli.run(new String[] {"rebuild-index"}, out, err));
    assertEquals(
        2,
        LcaHistoryCli.run(
            new String[] {"rebuild-index", "--actions", missing.toString(), "--mode", "bloom-full"},
            out,
            err));
    assertEquals(
        2,
        LcaHistoryCli.run(
            new String[] {"rebuild-index", "--actions", missing.toString(), "--mode", "bloom-hot"},
            out,
            err));
    assertEquals(
        2,
        LcaHistoryCli.run(
            new String[] {"rebuild-index", "--actions", missing.toString(), "--mode", "none"},
            out,
            err));
  }

  @Test
  void queryExportSnapshotsCheckoutAndVerifyExerciseAllFilterAndFallbackBranches(
      @TempDir Path tempDir) throws Exception {
    Path historyRoot = tempDir.resolve("history");
    Path snapshotsDir = historyRoot.resolve("snapshots");
    Path actionsDir = historyRoot.resolve("actions");

    int[][] sections = new int[24][4096];
    sections[4][0] = 3;

    try (LcpArchiveEngine pitr = LcpArchiveEngine.openWritable(snapshotsDir, PitrConfig.defaults());
        LcauArchiveEngine audit =
            LcauArchiveEngine.openWritable(actionsDir, AuditConfig.defaults(), pitr)) {
      long e1 =
          pitr.beginEpoch(1_700_000_000_000L, EpochTier.HOT)
              .putChunkVoxels("minecraft:overworld", 0, 0, sections)
              .commit()
              .epochId();
      sections[4][0] = 4;
      long e2 =
          pitr.beginEpoch(1_700_000_600_000L, EpochTier.HOT)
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
                  1,
                  64,
                  1,
                  7,
                  LcauArchiveFormat.ACTION_BLOCK_BREAK,
                  3,
                  0,
                  0,
                  null,
                  10L),
              new AuditEvent(
                  110L,
                  "minecraft:overworld",
                  2,
                  65,
                  2,
                  7,
                  LcauArchiveFormat.ACTION_BLOCK_PLACE,
                  0,
                  4,
                  0,
                  null,
                  11L),
              new AuditEvent(
                  120L,
                  "minecraft:overworld",
                  3,
                  66,
                  3,
                  8,
                  LcauArchiveFormat.ACTION_BLOCK_CHANGE,
                  4,
                  999,
                  0,
                  null,
                  12L),
              new AuditEvent(
                  130L,
                  "minecraft:overworld",
                  4,
                  67,
                  4,
                  8,
                  LcauArchiveFormat.ACTION_CONTAINER_ADD,
                  0,
                  0,
                  5,
                  null,
                  13L),
              new AuditEvent(
                  140L,
                  "minecraft:overworld",
                  5,
                  68,
                  5,
                  9,
                  LcauArchiveFormat.ACTION_CONTAINER_REMOVE,
                  0,
                  0,
                  2,
                  null,
                  14L),
              new AuditEvent(
                  150L,
                  "minecraft:overworld",
                  6,
                  69,
                  6,
                  9,
                  LcauArchiveFormat.ACTION_SIGN_EDIT,
                  0,
                  0,
                  0,
                  null,
                  15L),
              new AuditEvent(
                  160L,
                  "minecraft:overworld",
                  7,
                  70,
                  7,
                  10,
                  LcauArchiveFormat.ACTION_CHAT,
                  0,
                  0,
                  0,
                  null,
                  16L),
              new AuditEvent(
                  170L,
                  "minecraft:overworld",
                  8,
                  71,
                  8,
                  10,
                  LcauArchiveFormat.ACTION_COMMAND,
                  0,
                  0,
                  0,
                  null,
                  17L),
              new AuditEvent(
                  180L,
                  "minecraft:overworld",
                  9,
                  72,
                  9,
                  11,
                  LcauArchiveFormat.ACTION_ENTITY_KILL,
                  0,
                  0,
                  0,
                  null,
                  18L)),
          e1,
          e2);
    }

    // Write state palette ONLY in snapshotsDir so query exercises fallback to snapshotsDir
    io.github.dailystruggle.anvil.pitr.LcaPitrCli.writeStatePalette(
        snapshotsDir, java.util.Map.of(3, "minecraft:grass_block", 4, "minecraft:oak_planks"));
    // Write actors.tsv with malformed / comment / blank / zero-id lines alongside valid entries
    Files.writeString(
        actionsDir.resolve("actors.tsv"),
        "\n# comment line\nsinglecol\nabc\tBadId\n0\tZeroId\n7\t  \n7\tAlice\n8\tBob\n",
        StandardCharsets.UTF_8);

    ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
    ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
    PrintStream out = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
    PrintStream err = new PrintStream(errBuf, true, StandardCharsets.UTF_8);

    // snapshots text format + direct archive pointing at snapshotsDir (maps/pool auto-detect)
    assertEquals(
        0,
        LcaHistoryCli.run(
            new String[] {"snapshots", "--archive", snapshotsDir.toString(), "--format", "text"},
            out,
            err));
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("epoch=1"));

    // checkout with ISO-8601 --time, --layers, --world, and --time too early (rc=1)
    assertEquals(
        1,
        LcaHistoryCli.run(
            new String[] {
              "checkout",
              "--archive",
              historyRoot.toString(),
              "--time",
              "2020-01-01T00:00:00Z",
              "--output",
              tempDir.resolve("early-checkout").toString()
            },
            out,
            err));
    assertEquals(
        0,
        LcaHistoryCli.run(
            new String[] {
              "checkout",
              "--archive",
              historyRoot.toString(),
              "--epoch",
              "2",
              "--world",
              "minecraft:overworld",
              "--layers",
              "voxels",
              "--out",
              tempDir.resolve("explicit-checkout").toString()
            },
            out,
            err));

    // export unsupported format -> 2; export text format -> 0
    assertEquals(
        2,
        LcaHistoryCli.run(
            new String[] {
              "export",
              "--archive",
              historyRoot.toString(),
              "--output",
              tempDir.resolve("bad.xml").toString(),
              "--format",
              "xml"
            },
            out,
            err));
    Path textExport = tempDir.resolve("nested/export.txt");
    assertEquals(
        0,
        LcaHistoryCli.run(
            new String[] {
              "export",
              "--archive",
              actionsDir.toString(),
              "--output",
              textExport.toString(),
              "--format",
              "text"
            },
            out,
            err));
    assertTrue(Files.exists(textExport));

    // query: unknown actor name -> matched=0; unknown action filter -> 2
    outBuf.reset();
    assertEquals(
        0,
        LcaHistoryCli.run(
            new String[] {"query", "--archive", historyRoot.toString(), "u:Nobody"}, out, err));
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("matched=0"));
    assertEquals(
        2,
        LcaHistoryCli.run(
            new String[] {"query", "--archive", historyRoot.toString(), "a:bogus_action"},
            out,
            err));

    // query: readAllEvents printing every action label + unmapped state + unknown action code
    outBuf.reset();
    assertEquals(
        0, LcaHistoryCli.run(new String[] {"query", "--archive", historyRoot.toString()}, out, err));
    String allOut = outBuf.toString(StandardCharsets.UTF_8);
    assertTrue(allOut.contains("action=block_break"));
    assertTrue(allOut.contains("action=block_change"));
    assertTrue(allOut.contains("action=container_add"));
    assertTrue(allOut.contains("action=container_remove"));
    assertTrue(allOut.contains("action=sign_edit"));
    assertTrue(allOut.contains("action=chat"));
    assertTrue(allOut.contains("action=command"));
    assertTrue(allOut.contains("action=action#8"), allOut);
    assertTrue(allOut.contains("new=#999"));
    assertTrue(allOut.contains("matched=9"));

    // query: radius, box, world mismatch, time range, single minTick, block filter, and all action aliases
    String[] actionAliases = {
      "break",
      "place",
      "change",
      "container_add",
      "container_remove",
      "sign",
      "chat",
      "command",
      "1"
    };
    for (String alias : actionAliases) {
      outBuf.reset();
      assertEquals(
          0,
          LcaHistoryCli.run(
              new String[] {"query", "--archive", historyRoot.toString(), "a:" + alias}, out, err),
          alias);
      assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("matched=1"), alias);
    }

    outBuf.reset();
    assertEquals(
        0,
        LcaHistoryCli.run(
            new String[] {
              "query",
              "--archive",
              historyRoot.toString(),
              "r:2,65,2,5",
              "box:1,64,1,4,67,4",
              "t:100..130",
              "w:minecraft:overworld",
              "b:oak_planks"
            },
            out,
            err));
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("matched=2"));

    outBuf.reset();
    assertEquals(
        0,
        LcaHistoryCli.run(
            new String[] {
              "query",
              "--archive",
              historyRoot.toString(),
              "w:minecraft:the_nether",
              "t:150"
            },
            out,
            err));
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("matched=0"));

    // Corrupt both a snapshot pool segment and an action segment beyond ECC recovery to exercise
    // both SNAPSHOT FAULT and ACTION FAULT paths in verify (rc=1).
    Path poolDir = snapshotsDir.resolve("pool");
    try (var stream = Files.list(poolDir)) {
      Path seg =
          stream.filter(p -> p.getFileName().toString().endsWith(".lcpb")).findFirst().orElseThrow();
      byte[] raw = Files.readAllBytes(seg);
      for (int i = 1; i <= Math.min(16, raw.length); i++) {
        raw[raw.length - i] ^= (byte) 0xFF;
      }
      Files.write(seg, raw);
    }
    Path dataDir = actionsDir.resolve("data");
    try (var stream = Files.list(dataDir)) {
      Path seg =
          stream.filter(p -> p.getFileName().toString().endsWith(".lcau")).findFirst().orElseThrow();
      byte[] raw = Files.readAllBytes(seg);
      for (int i = 1; i <= Math.min(16, raw.length); i++) {
        raw[raw.length - i] ^= (byte) 0xFF;
      }
      Files.write(seg, raw);
    }
    outBuf.reset();
    errBuf.reset();
    assertEquals(
        1,
        LcaHistoryCli.run(
            new String[] {"verify", "--archive", historyRoot.toString()}, out, err));
  }
}
