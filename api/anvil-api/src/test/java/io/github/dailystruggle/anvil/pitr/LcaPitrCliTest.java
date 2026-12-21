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

  @Test
  void checkoutMergesBlockEntitiesBiomesPlayerDatAndFiltersBoxScope(@TempDir Path tmp)
      throws IOException {
    Path archiveDir = tmp.resolve("pitr-full");
    Path checkoutWorld = tmp.resolve("checkout-world");
    Path checkoutBox = tmp.resolve("checkout-box");

    int[][] chunk0 = new int[24][4096];
    Arrays.fill(chunk0[4], 1); // stone
    chunk0[4][0] = 12; // chest
    int[][] chunk1 = new int[24][4096];
    Arrays.fill(chunk1[4], 15); // diamond_ore (outside box 0..15)

    java.util.LinkedHashMap<String, Object> chestTag = new java.util.LinkedHashMap<>();
    chestTag.put("id", "minecraft:chest");
    chestTag.put("x", 0);
    chestTag.put("y", 0);
    chestTag.put("z", 0);
    byte[] chestNbt = io.github.dailystruggle.anvil.Nbt.writeNamedRoot("", chestTag);

    java.util.List<LcaPitrCli.SectionBiomes> biomes = new java.util.ArrayList<>(24);
    for (int s = 0; s < 24; s++) {
      biomes.add(new LcaPitrCli.SectionBiomes(java.util.List.of("minecraft:cherry_grove"), null));
    }
    byte[] biomeBlob = LcaPitrCli.encodeBiomesMetadata(biomes);
    byte[] playerDat = "PLAYER_DAT_PAYLOAD".getBytes(StandardCharsets.UTF_8);
    byte[] advJson = "{\"minecraft:story/root\":{\"done\":true}}".getBytes(StandardCharsets.UTF_8);
    byte[] statsJson = "{\"stats\":{\"minecraft:custom\":{\"minecraft:jump\":42}}}".getBytes(StandardCharsets.UTF_8);
    byte[] levelDat = "LEVEL_DAT_BYTES".getBytes(StandardCharsets.UTF_8);
    byte[] raidsDat = "RAIDS_DAT_BYTES".getBytes(StandardCharsets.UTF_8);

    java.util.LinkedHashMap<String, Object> entityChunkTag = new java.util.LinkedHashMap<>();
    entityChunkTag.put("DataVersion", 4189);
    entityChunkTag.put("Position", new int[] {0, 0});
    byte[] entityChunkNbt = io.github.dailystruggle.anvil.Nbt.writeNamedRoot("", entityChunkTag);

    java.util.LinkedHashMap<String, Object> poiChunkTag = new java.util.LinkedHashMap<>();
    poiChunkTag.put("DataVersion", 4189);
    byte[] poiChunkNbt = io.github.dailystruggle.anvil.Nbt.writeNamedRoot("", poiChunkTag);

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(archiveDir, PitrConfig.defaults())) {
      engine
          .beginEpoch(1_700_000_000_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, chunk0)
          .putChunkVoxels("minecraft:overworld", 1, 0, chunk1)
          .putLayerNbt(
              LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK,
              "minecraft:overworld",
              0,
              0,
              0,
              Map.of("0,0,0", chestNbt, LcaPitrCli.BIOMES_METADATA_KEY, biomeBlob))
          .putLayerNbt(
              LcpArchiveFormat.LAYER_ENTITY_POI,
              "minecraft:overworld",
              0,
              0,
              0,
              Map.of("entities", entityChunkNbt, "poi", poiChunkNbt))
          .putLayerNbt(
              LcpArchiveFormat.LAYER_PLAYERDATA,
              "global",
              0,
              0,
              1,
              Map.of(
                  "11111111-2222-3333-4444-555555555555.dat", playerDat,
                  "advancements/11111111-2222-3333-4444-555555555555.json", advJson,
                  "stats/11111111-2222-3333-4444-555555555555.json", statsJson))
          .putLayerNbt(
              LcpArchiveFormat.LAYER_PLAYERDATA,
              LcaPitrCli.WORLD_META_WORLD_ID,
              0,
              0,
              0,
              Map.of("level.dat", levelDat, "data/raids.dat", raidsDat))
          .commit();
    }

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
              checkoutWorld.toString()
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc, errBuf.toString(StandardCharsets.UTF_8));

    Path lcaFile = checkoutWorld.resolve("minecraft_overworld").resolve("region").resolve("r.0.0.lca");
    byte[] lcaBytes = Files.readAllBytes(lcaFile);
    AnvilChunkView view0 = LcaRegionReader.readChunkView(lcaBytes, 0, 0);
    assertNotNull(view0);
    assertEquals("minecraft:cherry_grove", view0.getBiomeAt(0, 0, 0));
    byte[] rawChunkNbt = LcaRegionReader.INSTANCE.readChunkNbtBytes(lcaBytes, 0, 0);
    java.util.LinkedHashMap<String, Object> root =
        io.github.dailystruggle.anvil.Nbt.readRootCompound(rawChunkNbt);
    assertTrue(root.containsKey("block_entities"), "Expected merged block_entities inside exported .lca");
    assertTrue(root.containsKey("Heightmaps"), "Expected computed Heightmaps inside exported .lca");
    Path entLca = checkoutWorld.resolve("minecraft_overworld").resolve("entities").resolve("r.0.0.lca");
    Path poiLca = checkoutWorld.resolve("minecraft_overworld").resolve("poi").resolve("r.0.0.lca");
    assertTrue(Files.isRegularFile(entLca), "Expected playable entities/r.0.0.lca");
    assertTrue(Files.isRegularFile(poiLca), "Expected playable poi/r.0.0.lca");
    assertTrue(LcaRegionReader.INSTANCE.isChunkGenerated(Files.readAllBytes(entLca), 0, 0));
    assertTrue(LcaRegionReader.INSTANCE.isChunkGenerated(Files.readAllBytes(poiLca), 0, 0));

    Path exportedPlayerDat =
        checkoutWorld.resolve("playerdata").resolve("11111111-2222-3333-4444-555555555555.dat");
    assertTrue(Files.isRegularFile(exportedPlayerDat));
    assertArrayEquals(playerDat, Files.readAllBytes(exportedPlayerDat));
    assertArrayEquals(
        advJson,
        Files.readAllBytes(
            checkoutWorld.resolve("advancements").resolve("11111111-2222-3333-4444-555555555555.json")));
    assertArrayEquals(
        statsJson,
        Files.readAllBytes(
            checkoutWorld.resolve("stats").resolve("11111111-2222-3333-4444-555555555555.json")));
    assertArrayEquals(levelDat, Files.readAllBytes(checkoutWorld.resolve("level.dat")));
    assertArrayEquals(raidsDat, Files.readAllBytes(checkoutWorld.resolve("data").resolve("raids.dat")));

    // --box 0,0,0,15,15,15 must export chunk (0,0) and exclude chunk (1,0)
    outBuf.reset();
    errBuf.reset();
    rc =
        LcaPitrCli.run(
            new String[] {
              "--checkout",
              "--archive",
              archiveDir.toString(),
              "--epoch",
              "1",
              "--box",
              "0,0,0,15,15,15",
              "--out",
              checkoutBox.toString()
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc, errBuf.toString(StandardCharsets.UTF_8));
    byte[] boxBytes =
        Files.readAllBytes(
            checkoutBox.resolve("minecraft_overworld").resolve("region").resolve("r.0.0.lca"));
    assertTrue(LcaRegionReader.INSTANCE.isChunkGenerated(boxBytes, 0, 0));
    assertTrue(!LcaRegionReader.INSTANCE.isChunkGenerated(boxBytes, 1, 0), "Chunk (1,0) must be excluded by --box");
  }

  @Test
  void checkoutHandlesHeightmapBlockClassesAndRejectsUnsafePathsAndMalformedNbt(@TempDir Path tmp)
      throws IOException {
    Path archiveDir = tmp.resolve("pitr-edge");
    Path outDir = tmp.resolve("checkout-edge");
    Files.createDirectories(archiveDir);
    // Palette covering air variants, water, lava, leaves, and solid stone for Heightmaps coverage
    Files.writeString(
        archiveDir.resolve(LcaPitrCli.STATE_PALETTE_FILE_NAME),
        "0\tminecraft:air\n"
            + "1\tminecraft:stone\n"
            + "2\tminecraft:water[level=0]\n"
            + "3\tminecraft:oak_leaves[persistent=true]\n"
            + "4\tminecraft:cave_air\n"
            + "5\tminecraft:lava[level=0]\n"
            + "6\tminecraft:void_air\n",
        StandardCharsets.UTF_8);

    int[][] chunk = new int[24][4096];
    // Column (0,0): stone at y=0, water at y=2, oak_leaves at y=4, cave_air at y=5, void_air at y=6
    chunk[4][(0 << 8) | 0] = 1;
    chunk[4][(2 << 8) | 0] = 2;
    chunk[4][(4 << 8) | 0] = 3;
    chunk[4][(5 << 8) | 0] = 4;
    chunk[4][(6 << 8) | 0] = 6;
    // Column (1,0): lava at y=3
    chunk[4][(3 << 8) | 1] = 5;

    byte[] badNbt = new byte[] {10, 0, 0, 99, 99}; // truncated invalid tag
    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(archiveDir, PitrConfig.defaults())) {
      engine
          .beginEpoch(1_700_000_000_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, chunk)
          .putLayerNbt(
              LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK,
              "minecraft:overworld",
              0,
              0,
              0,
              Map.of(
                  LcaPitrCli.BIOMES_METADATA_KEY, new byte[] {99, 1, 2}, // invalid biome version
                  "bad_be", badNbt))
          .putLayerNbt(
              LcpArchiveFormat.LAYER_ENTITY_POI,
              "minecraft:overworld",
              0,
              0,
              0,
              Map.of("entities", badNbt, "poi", "not-nbt".getBytes(StandardCharsets.UTF_8)))
          .putLayerNbt(
              LcpArchiveFormat.LAYER_PLAYERDATA,
              "global",
              0,
              0,
              2,
              Map.of(
                  "../escape.dat", new byte[] {1},
                  "advancements/sub/bad.json", new byte[] {1},
                  "stats/sub/bad.json", new byte[] {1},
                  "weird.txt", new byte[] {1}))
          .putLayerNbt(
              LcpArchiveFormat.LAYER_PLAYERDATA,
              LcaPitrCli.WORLD_META_WORLD_ID,
              0,
              0,
              0,
              Map.of(
                  "../escape.dat", new byte[] {1},
                  "data/sub/bad.dat", new byte[] {1},
                  "other.txt", new byte[] {1}))
          .commit();
    }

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
              outDir.toString()
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8));
    assertEquals(0, rc, errBuf.toString(StandardCharsets.UTF_8));
    assertTrue(!Files.exists(outDir.resolve("escape.dat")));
    assertTrue(!Files.exists(outDir.resolve("other.txt")));
    assertTrue(!Files.exists(outDir.resolve("minecraft_overworld").resolve("entities").resolve("r.0.0.lca")));
    assertTrue(!Files.exists(outDir.resolve("minecraft_overworld").resolve("poi").resolve("r.0.0.lca")));
    // Also verify invalid --box syntax returns exit code 2
    assertEquals(
        2,
        LcaPitrCli.run(
            new String[] {
              "--checkout", "--archive", archiveDir.toString(), "--epoch", "1", "--box", "bad", "--out", outDir.toString()
            },
            new PrintStream(outBuf, true, StandardCharsets.UTF_8),
            new PrintStream(errBuf, true, StandardCharsets.UTF_8)));

    // Verify compact front-coded #LCP_PALETTE_V2 round-trip (consecutive + sparse IDs) and idempotent rewrite
    Path palDir = tmp.resolve("palette-v2");
    java.util.Map<Integer, String> pal = new java.util.LinkedHashMap<>();
    pal.put(0, "minecraft:air");
    pal.put(1, "minecraft:oak_stairs[facing=north,half=bottom,shape=straight,waterlogged=false]");
    pal.put(2, "minecraft:oak_stairs[facing=north,half=bottom,shape=straight,waterlogged=true]");
    pal.put(10, "minecraft:oak_stairs[facing=south,half=top,shape=outer_left,waterlogged=false]");
    LcaPitrCli.writeStatePalette(palDir, pal);
    LcaPitrCli.writeStatePalette(palDir, pal); // idempotent skip path
    assertEquals(pal, LcaPitrCli.loadStatePalette(palDir));
    assertTrue(
        Files.size(palDir.resolve(LcaPitrCli.STATE_PALETTE_FILE_NAME)) < 200,
        "Front-coded palette should stay compact");

    // Verify LcpDictNbtCodec sparse byte-level DIFF_OP_PATCH round-trip on shifted JSON/NBT payloads
    StringBuilder baseJson = new StringBuilder(2048);
    baseJson.append("{\"stats\":{\"minecraft:mined\":{");
    for (int i = 0; i < 40; i++) {
      if (i > 0) baseJson.append(',');
      baseJson.append("\"minecraft:block_").append(i).append("\":").append(100 + i);
    }
    baseJson.append("}},\"DataVersion\":4440}");
    String v1 = baseJson.toString();
    String v2 = v1.replace("\"minecraft:block_12\":112", "\"minecraft:block_12\":123456");
    java.util.Map<String, byte[]> anchor = java.util.Map.of("stats/p1.json", v1.getBytes(StandardCharsets.UTF_8));
    java.util.Map<String, byte[]> updated = java.util.Map.of("stats/p1.json", v2.getBytes(StandardCharsets.UTF_8));
    byte[] diff = LcpDictNbtCodec.encodeDictNbtDiff(anchor, updated);
    assertTrue(diff.length < v2.length() / 4, "Expected sparse byte patch < 25% of full payload, got " + diff.length);
    java.util.Map<String, byte[]> restored = LcpDictNbtCodec.applyDictNbtDiff(anchor, diff);
    assertArrayEquals(updated.get("stats/p1.json"), restored.get("stats/p1.json"));
  }
}
