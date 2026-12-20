package io.github.dailystruggle.anvil.pitr;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.AnvilChunkView;
import io.github.dailystruggle.anvil.LcaRegionReader;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 verification suite for {@code goldleaf-ADR-054} ({@code REQ-GL-STOR-010}, {@code PITR-08}):
 * offline {@code LcaPitrCli} {@code --list-epochs}, {@code --checkout} emitting valid
 * {@code LCA-ICD-3.0} {@code .lca} files readable by {@link LcaRegionReader}, fail-closed
 * {@code --verify}, and non-destructive {@code --heal}.
 */
@DisplayName("goldleaf-ADR-054 - Offline LcaPitrCli checkout, verify, and heal")
class LcaPitrCliTest {

  @Test
  void cliListCheckoutVerifyAndNonDestructiveHeal(@TempDir Path tmp) throws IOException {
    Path archiveDir = tmp.resolve("pitr");
    Path checkoutDir = tmp.resolve("checkout");
    Path healedDir = tmp.resolve("healed");

    int[][] chunk = new int[24][4096];
    Arrays.fill(chunk[0], 8); // bedrock
    Arrays.fill(chunk[4], 1); // stone
    chunk[4][(2 << 8) | (3 << 4) | 4] = 15; // diamond_ore

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(archiveDir, PitrConfig.defaults())) {
      engine
          .beginEpoch(1_700_000_000_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, chunk)
          .putLayerNbt(
              LcpArchiveFormat.LAYER_PLAYERDATA,
              "minecraft:overworld",
              0,
              0,
              5,
              Map.of("inv.0", "emerald:8".getBytes(StandardCharsets.UTF_8)))
          .commit();
    }

    // 1. --list-epochs
    ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
    ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
    int rc =
        LcaPitrCli.run(
            new String[] {"--list-epochs", "--archive", archiveDir.toString()},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc);
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("epoch=1"));

    // 2. --verify on clean archive returns 0
    outBuf.reset();
    rc =
        LcaPitrCli.run(
            new String[] {"--verify", "--archive", archiveDir.toString()},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc);
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("healthy=true"));

    // 3. --checkout produces a valid LCA-ICD-3.0 r.0.0.lca readable by LcaRegionReader
    outBuf.reset();
    rc =
        LcaPitrCli.run(
            new String[] {
              "--checkout",
              "--archive",
              archiveDir.toString(),
              "--epoch",
              "1",
              "--out",
              checkoutDir.toString(),
              "--world",
              "minecraft:overworld",
              "--region",
              "0,0"
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc, "Checkout failed: " + errBuf.toString(StandardCharsets.UTF_8));
    Path lcaFile = checkoutDir.resolve("minecraft_overworld").resolve("region").resolve("r.0.0.lca");
    assertTrue(Files.exists(lcaFile), "Expected exported r.0.0.lca");
    byte[] lcaBytes = Files.readAllBytes(lcaFile);
    AnvilChunkView view = LcaRegionReader.readChunkView(lcaBytes, 0, 0);
    assertNotNull(view);
    assertEquals("minecraft:diamond_ore", view.blockIdAt(4, 2, 3));
    assertEquals("minecraft:stone", view.blockIdAt(0, 0, 0));
    Path layer3File =
        checkoutDir.resolve("minecraft_overworld").resolve("layer-3").resolve("r.0.0.5.lcpnbt");
    assertTrue(Files.exists(layer3File));

    // 4. Corrupt Primary copy of epoch map + inject pool corruption -> --verify fails closed, --heal
    //    recovers into healedDir WITHOUT mutating source archive bytes.
    Path epFile = archiveDir.resolve("maps").resolve("epoch-0000000001.lcpm");
    byte[] epBefore = Files.readAllBytes(epFile);
    epBefore[4] ^= 0x55; // break primary magic so mirror is used
    Files.write(epFile, epBefore);
    byte[] sourceSnapshot = Files.readAllBytes(epFile);

    // Corrupt a pool slab -> verify must return nonzero (S-004).
    Path segFile = LcpSlabPool.segmentPath(archiveDir.resolve("pool"), 1);
    byte[] segBytes = Files.readAllBytes(segFile);
    segBytes[LcpArchiveFormat.SLAB_HEADER_BYTES] ^= 0x01;
    Files.write(segFile, segBytes);
    byte[] sourceSegSnapshot = Files.readAllBytes(segFile);

    errBuf.reset();
    rc =
        LcaPitrCli.run(
            new String[] {"--verify", "--archive", archiveDir.toString()},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertNotEquals(0, rc, "--verify must return nonzero on injected corruption (S-004)");

    outBuf.reset();
    rc =
        LcaPitrCli.run(
            new String[] {"--heal", "--archive", archiveDir.toString(), "--out", healedDir.toString()},
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc);
    assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains("healed epochs=1"));
    // Source archive files must remain byte-for-byte untouched!
    assertArrayEquals(sourceSnapshot, Files.readAllBytes(epFile));
    assertArrayEquals(sourceSegSnapshot, Files.readAllBytes(segFile));

    // 5. Invalid CLI usage and missing-argument branches return 2
    PrintStream outPs = new PrintStream(outBuf, true, StandardCharsets.UTF_8);
    PrintStream errPs = new PrintStream(errBuf, true, StandardCharsets.UTF_8);
    assertEquals(2, LcaPitrCli.run(new String[0], outPs, errPs));
    assertEquals(2, LcaPitrCli.run(new String[] {"--unknown-flag"}, outPs, errPs));
    assertEquals(2, LcaPitrCli.run(new String[] {"--verify"}, outPs, errPs));
    assertEquals(2, LcaPitrCli.run(new String[] {"--verify", "--archive"}, outPs, errPs));
    assertEquals(2, LcaPitrCli.run(new String[] {"--heal", "--archive", archiveDir.toString()}, outPs, errPs));
    assertEquals(2, LcaPitrCli.run(new String[] {"--heal", "--archive", archiveDir.toString(), "--out"}, outPs, errPs));
    assertEquals(2, LcaPitrCli.run(new String[] {"--checkout", "--archive", archiveDir.toString()}, outPs, errPs));
    assertEquals(2, LcaPitrCli.run(new String[] {"--checkout", "--archive", archiveDir.toString(), "--epoch"}, outPs, errPs));
    assertEquals(2, LcaPitrCli.run(new String[] {"--checkout", "--archive", archiveDir.toString(), "--epoch", "abc"}, outPs, errPs));
    assertEquals(2, LcaPitrCli.run(new String[] {"--checkout", "--archive", archiveDir.toString(), "--world"}, outPs, errPs));
    assertEquals(2, LcaPitrCli.run(new String[] {"--checkout", "--archive", archiveDir.toString(), "--region"}, outPs, errPs));
    assertEquals(2, LcaPitrCli.run(new String[] {"--checkout", "--archive", archiveDir.toString(), "--region", "bad"}, outPs, errPs));
    assertEquals(2, LcaPitrCli.run(new String[] {"--checkout", "--archive", archiveDir.toString(), "--region", "a,b"}, outPs, errPs));
  }

  @Test
  void checkoutDecodesStatePaletteManifestWithBlockProperties(@TempDir Path tmp) throws IOException {
    Path archiveDir = tmp.resolve("pitr-palette");
    Path checkoutDir = tmp.resolve("checkout-palette");

    int[][] chunk = new int[24][4096];
    chunk[4][(1 << 8) | (2 << 4) | 3] = 4321;

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(archiveDir, PitrConfig.defaults())) {
      engine
          .beginEpoch(1_700_000_000_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, chunk)
          .commit();
    }
    LcaPitrCli.writeStatePalette(
        archiveDir, Map.of(0, "minecraft:air", 4321, "minecraft:oak_stairs[facing=east,half=top]"));

    ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
    ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
    int rc =
        LcaPitrCli.run(
            new String[] {
              "--checkout",
              "--archive",
              archiveDir.toString(),
              "--epoch",
              "1",
              "--out",
              checkoutDir.toString(),
              "--world",
              "minecraft:overworld",
              "--region",
              "0,0"
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc, errBuf.toString(StandardCharsets.UTF_8));
    Path lcaFile = checkoutDir.resolve("minecraft_overworld").resolve("region").resolve("r.0.0.lca");
    AnvilChunkView view = LcaRegionReader.readChunkView(Files.readAllBytes(lcaFile), 0, 0);
    assertNotNull(view);
    assertEquals("minecraft:oak_stairs", view.blockIdAt(3, 1, 2));
  }
}
