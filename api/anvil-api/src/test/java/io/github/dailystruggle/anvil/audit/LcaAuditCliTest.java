package io.github.dailystruggle.anvil.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 verification suite for {@code goldleaf-ADR-055} ({@code REQ-GL-STOR-011}, {@code AUDIT-08}):
 * offline {@code LcaAuditCli} {@code --verify}, {@code --rebuild-index}, {@code --query}, and
 * {@code --export}.
 */
@DisplayName("goldleaf-ADR-055 - Offline LcaAuditCli verify, rebuild-index, query, and export")
class LcaAuditCliTest {

  @Test
  void cliVerifyRebuildQueryExportAndFailClosedCorruption(@TempDir Path tmp) throws IOException {
    Path auditDir = tmp.resolve("audit");
    Path exportFile = tmp.resolve("export.tsv");

    List<AuditEvent> events =
        List.of(
            new AuditEvent(
                100L, "minecraft:overworld", 4, 64, 5, 9, LcauArchiveFormat.ACTION_BLOCK_PLACE, 0, 4, 0, new byte[0], 0L),
            new AuditEvent(
                105L, "minecraft:overworld", 4, 64, 5, 9, LcauArchiveFormat.ACTION_BLOCK_BREAK, 4, 0, 0, new byte[0], 0L),
            new AuditEvent(
                110L, "minecraft:overworld", 6, 65, 7, 12, LcauArchiveFormat.ACTION_CHAT, 0, 0, 0, "gg".getBytes(StandardCharsets.UTF_8), 0L));
    String expectedSha = LcauArchiveFormat.canonicalSha256(events);

    try (LcauArchiveEngine engine =
        LcauArchiveEngine.openWritable(auditDir, AuditConfig.defaults(), null)) {
      engine.appendRegionEpoch("minecraft:overworld", 0, 0, events, 0L, 0L);
    }

    ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
    ByteArrayOutputStream errBuf = new ByteArrayOutputStream();

    // 1. --verify clean -> 0
    int rc =
        LcaAuditCli.run(
            new String[] {"--verify", "--archive", auditDir.toString()},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc);
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("healthy=true"));

    // 2. --rebuild-index --mode exact-hash -> 0
    outBuf.reset();
    rc =
        LcaAuditCli.run(
            new String[] {"--rebuild-index", "--archive", auditDir.toString(), "--mode", "exact-hash"},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc);
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("mode=exact-hash"));

    // 3. --query --block 4,64,5 and --query --actor 12
    outBuf.reset();
    rc =
        LcaAuditCli.run(
            new String[] {"--query", "--archive", auditDir.toString(), "--block", "4,64,5", "--from", "0", "--to", "200"},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc);
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("matched=2"));

    outBuf.reset();
    rc =
        LcaAuditCli.run(
            new String[] {"--query", "--archive", auditDir.toString(), "--actor", "12"},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc);
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("matched=1"));

    // 4. --export produces TSV with matching canonical SHA-256
    outBuf.reset();
    rc =
        LcaAuditCli.run(
            new String[] {"--export", "--archive", auditDir.toString(), "--out", exportFile.toString()},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc);
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("sha256=" + expectedSha));
    assertEquals(4, Files.readAllLines(exportFile, StandardCharsets.UTF_8).size());

    // 5. Corrupt data segment -> --verify returns nonzero (S-004)
    Path seg = auditDir.resolve("data").resolve("seg-0000000001.lcau");
    byte[] raw = Files.readAllBytes(seg);
    raw[raw.length - 6] ^= 0x0F;
    Files.write(seg, raw);

    errBuf.reset();
    rc =
        LcaAuditCli.run(
            new String[] {"--verify", "--archive", auditDir.toString()},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertNotEquals(0, rc, "--verify must return nonzero on injected segment corruption");

    // 6. Invalid usage and missing-argument branches return 2
    PrintStream outPs = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
    PrintStream errPs = new PrintStream(errBuf, true, StandardCharsets.UTF_8);
    assertEquals(2, LcaAuditCli.run(new String[0], outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--bogus"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--verify"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--verify", "--archive"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--verify", "--archive", auditDir.toString(), "--pitr"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--export", "--archive", auditDir.toString()}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--export", "--archive", auditDir.toString(), "--out"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--rebuild-index", "--archive", auditDir.toString(), "--mode"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--rebuild-index", "--archive", auditDir.toString(), "--mode", "bad"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--query", "--archive", auditDir.toString()}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--query", "--archive", auditDir.toString(), "--world"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--query", "--archive", auditDir.toString(), "--block"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--query", "--archive", auditDir.toString(), "--block", "1,2"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--query", "--archive", auditDir.toString(), "--block", "a,b,c"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--query", "--archive", auditDir.toString(), "--actor"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--query", "--archive", auditDir.toString(), "--actor", "nope"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--query", "--archive", auditDir.toString(), "--from"}, outPs, errPs));
    assertEquals(2, LcaAuditCli.run(new String[] {"--query", "--archive", auditDir.toString(), "--to"}, outPs, errPs));
  }
}
