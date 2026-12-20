package io.github.dailystruggle.anvil.kinematics.lctk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.LcaHistoryCli;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 offline CLI tests for {@code --goldleaf-history clips list|inspect|verify|bake|heal|export}
 * ({@code goldleaf-ADR-057} {@code LCTK-06}, {@code REQ-GL-STOR-012}).
 */
final class LcaHistoryCliClipsTest {

  @TempDir Path tempDir;

  @Test
  void clipsCliListInspectVerifyBakeHealAndAnonymizedExport() throws Exception {
    Path clipsDir = tempDir.resolve("clips");
    Files.createDirectories(clipsDir);
    Path clipPath = clipsDir.resolve("match-001.lctk");
    UUID realUuid = UUID.randomUUID();

    List<LctkOffHeapGopView.ActorTickInput> ticks = new ArrayList<>();
    for (int i = 0; i < 32; i++) {
      ticks.add(
          new LctkOffHeapGopView.ActorTickInput(
              i * 50_000_000L, 0, 0, i * 0.5, 64.0, 0.0, 0f, 0f, i, 0, 0, 0L, (byte) 0, 0L));
    }
    ByteBuffer gop0 =
        LctkOffHeapGopView.encodeGopDirect(
            0,
            0L,
            32,
            LctkFormat.FidelityMode.LOSSLESS_FORENSIC,
            0.0,
            64.0,
            0.0,
            List.of(new LctkOffHeapGopView.ActorGopInput(7, 0.15f, ticks)),
            List.of(),
            List.of(),
            List.of(),
            List.of());
    ByteBuffer gop1 =
        LctkOffHeapGopView.encodeGopDirect(
            1,
            32L,
            32,
            LctkFormat.FidelityMode.LOSSLESS_FORENSIC,
            0.0,
            64.0,
            0.0,
            List.of(new LctkOffHeapGopView.ActorGopInput(7, 0.15f, ticks)),
            List.of(),
            List.of(),
            List.of(),
            List.of());

    try (LctkClipWriter writer =
        LctkClipWriter.create(
            clipPath,
            UUID.randomUUID(),
            1,
            1L,
            1000L,
            LctkFormat.FidelityMode.LOSSLESS_FORENSIC,
            32,
            LctkFormat.trackBit(LctkFormat.TRACK_POSE_3D),
            List.of(
                new LctkClipWriter.ActorManifestEntry(
                    7, realUuid, 0, "SecretPlayerName", 770, 0, 0.15f)),
            new LctkClipWriter.WorldLinkDescriptor(
                "minecraft:overworld", 0, 0, 0, 0, 1L, 0L, 63L, 0L, 0L),
            null)) {
      writer.appendGop(gop0);
      writer.appendGop(gop1);
      writer.finish(4200L, false);
    }

    // 1. list
    String listOut = runCli(0, "clips", "list", "--dir", clipsDir.toString());
    assertTrue(listOut.contains("match-001.lctk"));

    // 2. inspect
    String inspectOut = runCli(0, "clips", "inspect", clipPath.toString());
    assertTrue(inspectOut.contains("SecretPlayerName"));
    assertTrue(inspectOut.contains("gops=2"));

    // 3. verify clean -> exit 0
    String verifyOk = runCli(0, "clips", "verify", clipPath.toString());
    assertTrue(verifyOk.contains("verify=OK"));

    // 4. bake
    Path bakedPath = tempDir.resolve("baked.lctk");
    String bakeOut = runCli(0, "clips", "bake", clipPath.toString(), "--output", bakedPath.toString());
    assertTrue(bakeOut.contains("gops=2"));
    assertTrue(Files.isRegularFile(bakedPath));

    // 5. export --format csv --anonymize (must strip real UUID and display name)
    Path csvOut = tempDir.resolve("export.csv");
    runCli(
        0,
        "clips",
        "export",
        clipPath.toString(),
        "--format",
        "csv",
        "--anonymize",
        "--output",
        csvOut.toString());
    String csvText = Files.readString(csvOut, StandardCharsets.UTF_8);
    assertTrue(csvText.contains("anon-7,Actor_7"));
    assertFalse(csvText.contains("SecretPlayerName"));
    assertFalse(csvText.contains(realUuid.toString()));

    // 6. export --format jsonl (non-anonymized)
    String jsonlOut = runCli(0, "clips", "export", clipPath.toString(), "--format", "jsonl");
    assertTrue(jsonlOut.contains("SecretPlayerName"));

    // 7. Corrupt GOP 0 -> verify exits 1 (S-004), non-mutating heal produces clean 1-GOP clip.
    long gop0Off;
    try (LctkClipReader r = LctkClipReader.open(clipPath)) {
      gop0Off = r.gopDirectory().get(0).byteOffset();
    }
    byte[] raw = Files.readAllBytes(clipPath);
    raw[(int) gop0Off + 48] ^= (byte) 0xFF;
    Files.write(clipPath, raw);

    String verifyFail = runCli(1, "clips", "verify", clipPath.toString());
    assertTrue(verifyFail.contains("verify=FAULT"));

    Path healedPath = tempDir.resolve("healed.lctk");
    String healOut = runCli(0, "clips", "heal", clipPath.toString(), "--output", healedPath.toString());
    assertTrue(healOut.contains("healthyGops=1"));
    assertTrue(healOut.contains("quarantinedGops=[0]"));
    runCli(0, "clips", "verify", healedPath.toString());
  }

  private static String runCli(int expectedExit, String... args) {
    ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
    ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
    int code =
        LcaHistoryCli.run(
            args,
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(
        expectedExit,
        code,
        "stderr=" + errBuf.toString(StandardCharsets.UTF_8) + " stdout=" + outBuf.toString(StandardCharsets.UTF_8));
    return outBuf.toString(StandardCharsets.UTF_8);
  }
}
