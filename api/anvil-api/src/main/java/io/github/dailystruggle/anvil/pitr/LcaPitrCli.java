package io.github.dailystruggle.anvil.pitr;

import io.github.dailystruggle.anvil.LcaRegionFileStorage;
import io.github.dailystruggle.anvil.Nbt;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.CoordKey;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochSnapshot;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.MapEntry;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Offline {@code --goldleaf-pitr} CLI supporting {@code --list-epochs}, {@code --checkout}
 * (emitting valid {@code LCA-ICD-3.0} {@code .lca} region files and Layer 1..3 snapshots),
 * {@code --verify} (fail-closed nonzero exit on any corruption, {@code S-004}), and {@code --heal}
 * (non-destructive 4-tier recovery into a clean directory) ({@code goldleaf-ADR-054},
 * {@code PITR-08}).
 *
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace S-002
 * @trace S-004
 */
public final class LcaPitrCli {

  public static final String STATE_PALETTE_FILE_NAME = "state-palette.tsv";
  /** Reserved Layer 1 key storing per-section biome palettes/indices for lossless offline checkout. */
  public static final String BIOMES_METADATA_KEY = "__biomes__";
  /** Reserved Layer 3 worldId storing world-level {@code level.dat} and {@code data/*.dat} blobs. */
  public static final String WORLD_META_WORLD_ID = "__world_meta__";
  private static final int BIOMES_BLOB_MAGIC = 0x4C43424D; // "LCBM"
  private static final int DEFAULT_DATA_VERSION = 4189;

  /** Per-section Mojang biome palette + optional packed long[] indices for lossless checkout. */
  public record SectionBiomes(List<String> palette, long[] data) {}
  private static final String[] DEFAULT_STATE_NAMES = {
    "minecraft:air",
    "minecraft:stone",
    "minecraft:dirt",
    "minecraft:grass_block",
    "minecraft:oak_planks",
    "minecraft:cobblestone",
    "minecraft:oak_log",
    "minecraft:glass",
    "minecraft:bedrock",
    "minecraft:water",
    "minecraft:sand",
    "minecraft:deepslate",
    "minecraft:chest",
    "minecraft:tnt",
    "minecraft:oak_leaves",
    "minecraft:diamond_ore"
  };

  private LcaPitrCli() {}

  public static void main(String[] args) {
    int code = run(args, System.out, System.err);
    if (code != 0) {
      System.exit(code);
    }
  }

  /** Executes CLI arguments returning {@code 0} on success and nonzero on error/corruption. */
  public static int run(String[] args, PrintStream out, PrintStream err) {
    if (args == null || args.length == 0) {
      printUsage(err);
      return 2;
    }
    String mode = null;
    Path archiveDir = null;
    Path outDir = null;
    long epochId = -1L;
    String worldFilter = null;
    Integer filterRx = null;
    Integer filterRz = null;
    int[] filterBox = null;

    for (int i = 0; i < args.length; i++) {
      String a = args[i];
      switch (a) {
        case "--list-epochs", "--checkout", "--verify", "--heal" -> mode = a;
        case "--archive" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --archive");
            return 2;
          }
          archiveDir = Path.of(args[++i]);
        }
        case "--out" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --out");
            return 2;
          }
          outDir = Path.of(args[++i]);
        }
        case "--epoch" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --epoch");
            return 2;
          }
          try {
            epochId = Long.parseLong(args[++i]);
          } catch (NumberFormatException ex) {
            err.println("Invalid --epoch: " + ex.getMessage());
            return 2;
          }
        }
        case "--world" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --world");
            return 2;
          }
          worldFilter = args[++i];
        }
        case "--region" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --region");
            return 2;
          }
          String[] parts = args[++i].split(",");
          if (parts.length != 2) {
            err.println("Invalid --region format (expected rx,rz)");
            return 2;
          }
          try {
            filterRx = Integer.parseInt(parts[0].trim());
            filterRz = Integer.parseInt(parts[1].trim());
          } catch (NumberFormatException ex) {
            err.println("Invalid --region coordinates: " + ex.getMessage());
            return 2;
          }
        }
        case "--box" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --box");
            return 2;
          }
          String[] parts = args[++i].split(",");
          if (parts.length != 6) {
            err.println("Invalid --box format (expected x1,y1,z1,x2,y2,z2)");
            return 2;
          }
          try {
            int x1 = Integer.parseInt(parts[0].trim());
            int y1 = Integer.parseInt(parts[1].trim());
            int z1 = Integer.parseInt(parts[2].trim());
            int x2 = Integer.parseInt(parts[3].trim());
            int y2 = Integer.parseInt(parts[4].trim());
            int z2 = Integer.parseInt(parts[5].trim());
            filterBox =
                new int[] {
                  Math.min(x1, x2),
                  Math.min(y1, y2),
                  Math.min(z1, z2),
                  Math.max(x1, x2),
                  Math.max(y1, y2),
                  Math.max(z1, z2)
                };
          } catch (NumberFormatException ex) {
            err.println("Invalid --box coordinates: " + ex.getMessage());
            return 2;
          }
        }
        default -> {
          err.println("Unknown option: " + a);
          printUsage(err);
          return 2;
        }
      }
    }

    if (mode == null || archiveDir == null) {
      printUsage(err);
      return 2;
    }

    try (LcpArchiveEngine engine = LcpArchiveEngine.openReadOnly(archiveDir, PitrConfig.defaults())) {
      return switch (mode) {
        case "--list-epochs" -> handleListEpochs(engine, out);
        case "--verify" -> handleVerify(engine, out, err);
        case "--heal" -> {
          if (outDir == null) {
            err.println("--heal requires --out <dir>");
            yield 2;
          }
          yield handleHeal(engine, outDir, out);
        }
        case "--checkout" -> {
          if (outDir == null || epochId <= 0L) {
            err.println("--checkout requires --epoch <id> and --out <dir>");
            yield 2;
          }
          yield handleCheckout(
              engine, archiveDir, epochId, outDir, worldFilter, filterRx, filterRz, filterBox, out);
        }
        default -> 2;
      };
    } catch (Exception ex) {
      err.println("PITR CLI failure: " + ex.getMessage());
      return 1;
    }
  }

  private static int handleListEpochs(LcpArchiveEngine engine, PrintStream out) throws IOException {
    List<Long> ids = engine.listEpochIds();
    out.println("epochs=" + ids.size());
    for (long id : ids) {
      EpochSnapshot snap = engine.loadEpoch(id);
      out.println(
          "epoch="
              + snap.epochId()
              + " tier="
              + snap.tier()
              + " wallTimeMillis="
              + snap.wallTimeMillis()
              + " entries="
              + snap.entries().size());
    }
    return 0;
  }

  private static int handleVerify(LcpArchiveEngine engine, PrintStream out, PrintStream err)
      throws IOException {
    LcpArchiveEngine.VerifyReport report = engine.verify();
    out.println(
        "healthy="
            + report.healthy()
            + " epochs="
            + report.epochsChecked()
            + " slabs="
            + report.slabsVerified()
            + " secDedRepairs="
            + report.secDedRepairs()
            + " mirrorFailovers="
            + report.mirrorFailovers()
            + " faults="
            + report.faults().size());
    if (!report.healthy()) {
      for (LcpArchiveFormat.LcpFault fault : report.faults()) {
        err.println("FAULT: " + fault);
      }
      return 1;
    }
    return 0;
  }

  private static int handleHeal(LcpArchiveEngine engine, Path outDir, PrintStream out)
      throws IOException {
    LcpArchiveEngine.HealReport report = engine.heal(outDir);
    out.println(
        "healed epochs="
            + report.epochsRecovered()
            + " slabs="
            + report.slabsRecovered()
            + " secDedRepairs="
            + report.secDedRepairs()
            + " mirrorFailovers="
            + report.mirrorFailovers()
            + " unrecoverable="
            + report.unrecoverableFaults().size());
    return 0;
  }

  private static int handleCheckout(
      LcpArchiveEngine engine,
      Path archiveDir,
      long epochId,
      Path outDir,
      String worldFilter,
      Integer filterRx,
      Integer filterRz,
      int[] filterBox,
      PrintStream out)
      throws IOException {
    EpochSnapshot snap = engine.loadEpoch(epochId);
    Map<Integer, String> statePalette = loadStatePalette(archiveDir);
    Files.createDirectories(outDir);
    int chunksExported = 0;
    int entityChunksExported = 0;
    int poiChunksExported = 0;
    int nbtRecordsExported = 0;
    int playerDatExported = 0;
    int worldMetaExported = 0;

    int minCx = filterBox != null ? Math.floorDiv(filterBox[0], 16) : Integer.MIN_VALUE;
    int maxCx = filterBox != null ? Math.floorDiv(filterBox[3], 16) : Integer.MAX_VALUE;
    int minCz = filterBox != null ? Math.floorDiv(filterBox[2], 16) : Integer.MIN_VALUE;
    int maxCz = filterBox != null ? Math.floorDiv(filterBox[5], 16) : Integer.MAX_VALUE;

    Map<String, List<CoordKey>> voxelByWorld = new LinkedHashMap<>();
    Map<String, Map<Long, Map<String, byte[]>>> layer1ByWorldChunk = new LinkedHashMap<>();
    Map<String, Map<Long, byte[]>> entitiesByWorldChunk = new LinkedHashMap<>();
    Map<String, Map<Long, byte[]>> poiByWorldChunk = new LinkedHashMap<>();
    for (Map.Entry<CoordKey, MapEntry> e : engine.materializeEntries(snap).entrySet()) {
      CoordKey k = e.getKey();
      if (worldFilter != null && !worldFilter.equals(k.worldId())) {
        continue;
      }
      if (filterRx != null && (k.rx() != filterRx || k.rz() != filterRz)) {
        continue;
      }
      int chunkX = (k.rx() << 5) | (k.localIdx() & 31);
      int chunkZ = (k.rz() << 5) | ((k.localIdx() >>> 5) & 31);
      if (filterBox != null
          && k.layerId() != LcpArchiveFormat.LAYER_PLAYERDATA
          && (chunkX < minCx || chunkX > maxCx || chunkZ < minCz || chunkZ > maxCz)) {
        continue;
      }
      if (k.layerId() == LcpArchiveFormat.LAYER_VOXEL) {
        voxelByWorld.computeIfAbsent(k.worldId(), ignored -> new ArrayList<>()).add(k);
      } else {
        Map<String, byte[]> nbt =
            engine.checkoutLayerNbt(k.layerId(), k.worldId(), k.rx(), k.rz(), k.localIdx(), epochId);
        if (nbt != null) {
          long cKey = (((long) chunkZ) << 32) | (chunkX & 0xFFFF_FFFFL);
          if (k.layerId() == LcpArchiveFormat.LAYER_BLOCK_ENTITY_TICK) {
            layer1ByWorldChunk
                .computeIfAbsent(k.worldId(), ignored -> new LinkedHashMap<>())
                .put(cKey, nbt);
          } else if (k.layerId() == LcpArchiveFormat.LAYER_ENTITY_POI) {
            byte[] entBytes = nbt.get("entities");
            if (isValidNbtCompound(entBytes)) {
              entitiesByWorldChunk
                  .computeIfAbsent(k.worldId(), ignored -> new LinkedHashMap<>())
                  .put(cKey, entBytes);
            }
            byte[] poiBytes = nbt.get("poi");
            if (isValidNbtCompound(poiBytes)) {
              poiByWorldChunk
                  .computeIfAbsent(k.worldId(), ignored -> new LinkedHashMap<>())
                  .put(cKey, poiBytes);
            }
          } else if (k.layerId() == LcpArchiveFormat.LAYER_PLAYERDATA) {
            if (WORLD_META_WORLD_ID.equals(k.worldId())) {
              for (Map.Entry<String, byte[]> we : nbt.entrySet()) {
                Path target = resolveSafeWorldMetaPath(outDir, we.getKey());
                if (target != null && we.getValue() != null) {
                  if (target.getParent() != null) {
                    Files.createDirectories(target.getParent());
                  }
                  LcpArchiveFormat.writeAtomicFile(
                      target, wrapVanillaDatGzipIfUncompressedNbt(we.getKey(), we.getValue()));
                  worldMetaExported++;
                }
              }
            } else {
              for (Map.Entry<String, byte[]> pe : nbt.entrySet()) {
                Path target = resolveSafePlayerLayerPath(outDir, pe.getKey());
                if (target != null && pe.getValue() != null) {
                  if (target.getParent() != null) {
                    Files.createDirectories(target.getParent());
                  }
                  LcpArchiveFormat.writeAtomicFile(
                      target, wrapVanillaDatGzipIfUncompressedNbt(pe.getKey(), pe.getValue()));
                  playerDatExported++;
                }
              }
            }
          }
          Path layerDir =
              outDir.resolve(sanitizeWorldName(k.worldId())).resolve("layer-" + k.layerId());
          Files.createDirectories(layerDir);
          Path outFile =
              layerDir.resolve("r." + k.rx() + "." + k.rz() + "." + k.localIdx() + ".lcpnbt");
          LcpArchiveFormat.writeAtomicFile(outFile, LcpDictNbtCodec.encodeDictNbtSnapshot(nbt));
          nbtRecordsExported++;
        }
      }
    }

    for (Map.Entry<String, List<CoordKey>> entry : voxelByWorld.entrySet()) {
      String worldId = entry.getKey();
      Path regionDir = outDir.resolve(sanitizeWorldName(worldId)).resolve("region");
      Files.createDirectories(regionDir);
      Map<Long, Map<String, byte[]>> chunkLayer1 = layer1ByWorldChunk.get(worldId);
      try (LcaRegionFileStorage lcaStorage = new LcaRegionFileStorage(regionDir)) {
        for (CoordKey k : entry.getValue()) {
          int localX = k.localIdx() & 31;
          int localZ = (k.localIdx() >>> 5) & 31;
          int chunkX = (k.rx() << 5) | localX;
          int chunkZ = (k.rz() << 5) | localZ;
          int[][] sections = engine.checkoutChunkVoxels(worldId, chunkX, chunkZ, snap);
          if (sections != null) {
            long cKey = (((long) chunkZ) << 32) | (chunkX & 0xFFFF_FFFFL);
            Map<String, byte[]> l1 = chunkLayer1 != null ? chunkLayer1.get(cKey) : null;
            byte[] nbtBytes = buildMinimalChunkNbt(chunkX, chunkZ, sections, statePalette, l1);
            lcaStorage.writeChunkNbtBytes(chunkX, chunkZ, nbtBytes);
            chunksExported++;
          }
        }
      }
    }

    for (Map.Entry<String, Map<Long, byte[]>> entry : entitiesByWorldChunk.entrySet()) {
      Path entitiesDir = outDir.resolve(sanitizeWorldName(entry.getKey())).resolve("entities");
      Files.createDirectories(entitiesDir);
      try (LcaRegionFileStorage entStorage = new LcaRegionFileStorage(entitiesDir)) {
        for (Map.Entry<Long, byte[]> ce : entry.getValue().entrySet()) {
          int cx = (int) ce.getKey().longValue();
          int cz = (int) (ce.getKey().longValue() >>> 32);
          entStorage.writeChunkNbtBytes(cx, cz, ce.getValue());
          entityChunksExported++;
        }
      }
    }

    for (Map.Entry<String, Map<Long, byte[]>> entry : poiByWorldChunk.entrySet()) {
      Path poiDir = outDir.resolve(sanitizeWorldName(entry.getKey())).resolve("poi");
      Files.createDirectories(poiDir);
      try (LcaRegionFileStorage poiStorage = new LcaRegionFileStorage(poiDir)) {
        for (Map.Entry<Long, byte[]> ce : entry.getValue().entrySet()) {
          int cx = (int) ce.getKey().longValue();
          int cz = (int) (ce.getKey().longValue() >>> 32);
          poiStorage.writeChunkNbtBytes(cx, cz, ce.getValue());
          poiChunksExported++;
        }
      }
    }

    out.println(
        "checkout epoch="
            + epochId
            + " chunksExported="
            + chunksExported
            + " entityChunksExported="
            + entityChunksExported
            + " poiChunksExported="
            + poiChunksExported
            + " nbtRecordsExported="
            + nbtRecordsExported
            + " playerDatExported="
            + playerDatExported
            + " worldMetaExported="
            + worldMetaExported);
    return 0;
  }

  private static boolean isValidNbtCompound(byte[] raw) {
    if (raw == null || raw.length < 4 || raw[0] != Nbt.TAG_COMPOUND || raw[1] != 0 || raw[2] != 0) {
      return false;
    }
    try {
      Nbt.readRootCompound(raw);
      return true;
    } catch (IOException ex) {
      return false;
    }
  }

  private static byte[] wrapVanillaDatGzipIfUncompressedNbt(String key, byte[] raw)
      throws IOException {
    if (key == null || !key.endsWith(".dat") || raw == null || raw.length < 3) {
      return raw;
    }
    if ((raw[0] & 0xFF) == 0x1F && (raw[1] & 0xFF) == 0x8B) {
      return raw;
    }
    if (!isValidNbtCompound(raw)) {
      return raw;
    }
    ByteArrayOutputStream baos = new ByteArrayOutputStream(Math.min(raw.length, 4096));
    try (java.util.zip.GZIPOutputStream gz = new java.util.zip.GZIPOutputStream(baos)) {
      gz.write(raw);
    }
    return baos.toByteArray();
  }

  private static Path resolveSafePlayerLayerPath(Path outDir, String key) {
    if (key == null || key.isEmpty() || key.contains("\\") || key.contains("..")) {
      return null;
    }
    if (key.endsWith(".dat") && !key.contains("/")) {
      return outDir.resolve("playerdata").resolve(key);
    }
    if (key.startsWith("advancements/") && key.endsWith(".json") && key.indexOf('/', 13) < 0) {
      return outDir.resolve("advancements").resolve(key.substring(13));
    }
    if (key.startsWith("stats/") && key.endsWith(".json") && key.indexOf('/', 6) < 0) {
      return outDir.resolve("stats").resolve(key.substring(6));
    }
    return null;
  }

  private static Path resolveSafeWorldMetaPath(Path outDir, String key) {
    if (key == null || key.isEmpty() || key.contains("\\") || key.contains("..")) {
      return null;
    }
    if ("level.dat".equals(key)) {
      return outDir.resolve("level.dat");
    }
    if (key.startsWith("data/") && key.endsWith(".dat") && key.indexOf('/', 5) < 0) {
      return outDir.resolve("data").resolve(key.substring(5));
    }
    return null;
  }

  private static String sanitizeWorldName(String worldId) {
    return worldId.replace(':', '_').replace('/', '_').replace('\\', '_');
  }

  private static final String PALETTE_V2_HEADER = "#LCP_PALETTE_V2";

  /**
   * Loads a canonical {@code state-palette.tsv} (legacy {@code id\tspec} or compact front-coded
   * {@code #LCP_PALETTE_V2}) from {@code archiveDir} or its immediate parent history directory.
   */
  public static Map<Integer, String> loadStatePalette(Path archiveDir) throws IOException {
    if (archiveDir == null) {
      return Map.of();
    }
    Path candidate = archiveDir.resolve(STATE_PALETTE_FILE_NAME);
    if (!Files.isRegularFile(candidate) && archiveDir.getParent() != null) {
      candidate = archiveDir.getParent().resolve(STATE_PALETTE_FILE_NAME);
    }
    if (!Files.isRegularFile(candidate)) {
      return Map.of();
    }
    List<String> lines = Files.readAllLines(candidate, StandardCharsets.UTF_8);
    if (lines.isEmpty()) {
      return Map.of();
    }
    Map<Integer, String> out = new LinkedHashMap<>();
    if (lines.get(0).startsWith(PALETTE_V2_HEADER)) {
      int prevId = -1;
      String prevSpec = "";
      for (int i = 1; i < lines.size(); i++) {
        String line = lines.get(i);
        if (line.isBlank() || line.startsWith("#")) {
          continue;
        }
        int id;
        int restStart;
        if (line.charAt(0) == '=') {
          int t1 = line.indexOf('\t');
          if (t1 <= 1) {
            continue;
          }
          String rawId = line.substring(1, t1);
          if (!isAllAsciiDigits(rawId)) {
            continue;
          }
          id = Integer.parseInt(rawId);
          restStart = t1 + 1;
        } else {
          id = prevId + 1;
          restStart = 0;
        }
        int t2 = line.indexOf('\t', restStart);
        if (t2 <= restStart) {
          continue;
        }
        String rawPrefix = line.substring(restStart, t2);
        if (!isAllAsciiDigits(rawPrefix)) {
          continue;
        }
        int prefixLen = Integer.parseInt(rawPrefix);
        if (prefixLen < 0 || prefixLen > prevSpec.length()) {
          continue;
        }
        String spec = prevSpec.substring(0, prefixLen) + line.substring(t2 + 1);
        if (!spec.isEmpty() && id >= 0) {
          out.put(id, spec);
          prevId = id;
          prevSpec = spec;
        }
      }
      return out;
    }
    for (String line : lines) {
      if (line.isBlank() || line.startsWith("#")) {
        continue;
      }
      int tab = line.indexOf('\t');
      if (tab <= 0 || tab + 1 >= line.length()) {
        continue;
      }
      String rawId = line.substring(0, tab).trim();
      String spec = line.substring(tab + 1).trim();
      if (rawId.isEmpty() || spec.isEmpty() || !isAllAsciiDigits(rawId)) {
        continue;
      }
      int id = Integer.parseInt(rawId);
      if (id >= 0) {
        out.put(id, spec);
      }
    }
    return out;
  }

  private static boolean isAllAsciiDigits(String value) {
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (c < '0' || c > '9') {
        return false;
      }
    }
    return !value.isEmpty();
  }

  /**
   * Atomically persists a compact front-coded {@code state-palette.tsv} ({@code #LCP_PALETTE_V2},
   * zero LZ) manifest, skipping redundant disk writes when an identical count header already exists.
   */
  public static void writeStatePalette(Path archiveDir, Map<Integer, String> idToSpec)
      throws IOException {
    if (archiveDir == null || idToSpec == null || idToSpec.isEmpty()) {
      return;
    }
    Files.createDirectories(archiveDir);
    Path target = archiveDir.resolve(STATE_PALETTE_FILE_NAME);
    String expectedHeader = PALETTE_V2_HEADER + "\t" + idToSpec.size();
    if (Files.isRegularFile(target)) {
      try (var reader = Files.newBufferedReader(target, StandardCharsets.UTF_8)) {
        String firstLine = reader.readLine();
        if (expectedHeader.equals(firstLine)) {
          return;
        }
      } catch (IOException ignored) {
        // Rewrite cleanly below
      }
    }
    StringBuilder sb = new StringBuilder(Math.max(256, idToSpec.size() * 14));
    sb.append(expectedHeader).append('\n');
    int prevId = -1;
    String prevSpec = "";
    for (Map.Entry<Integer, String> entry : idToSpec.entrySet()) {
      if (entry.getKey() == null || entry.getKey() < 0 || entry.getValue() == null) {
        continue;
      }
      int id = entry.getKey();
      String spec = entry.getValue().replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
      int maxPrefix = Math.min(prevSpec.length(), spec.length());
      int shared = 0;
      while (shared < maxPrefix && prevSpec.charAt(shared) == spec.charAt(shared)) {
        shared++;
      }
      if (id != prevId + 1) {
        sb.append('=').append(id).append('\t');
      }
      sb.append(shared).append('\t').append(spec, shared, spec.length()).append('\n');
      prevId = id;
      prevSpec = spec;
    }
    LcpArchiveFormat.writeAtomicFile(target, sb.toString().getBytes(StandardCharsets.UTF_8));
  }

  /** Encodes per-section biome palettes and optional packed indices into a compact {@code __biomes__} blob. */
  public static byte[] encodeBiomesMetadata(List<SectionBiomes> sections) throws IOException {
    ByteArrayOutputStream baos = new ByteArrayOutputStream(128);
    try (DataOutputStream dos = new DataOutputStream(baos)) {
      dos.writeInt(BIOMES_BLOB_MAGIC);
      dos.writeShort(sections.size());
      for (SectionBiomes sb : sections) {
        List<String> pal = (sb == null || sb.palette() == null || sb.palette().isEmpty())
            ? List.of("minecraft:plains")
            : sb.palette();
        dos.writeShort(pal.size());
        for (String b : pal) {
          dos.writeUTF(b != null && !b.isBlank() ? b : "minecraft:plains");
        }
        long[] data = sb != null ? sb.data() : null;
        if (pal.size() > 1 && data != null && data.length > 0) {
          dos.writeShort(data.length);
          for (long v : data) {
            dos.writeLong(v);
          }
        } else {
          dos.writeShort(0);
        }
      }
    }
    return baos.toByteArray();
  }

  /** Decodes a {@code __biomes__} blob into per-section biome palettes/indices, or {@code null} if invalid. */
  public static List<SectionBiomes> decodeBiomesMetadata(byte[] raw) {
    if (raw == null || raw.length < 6) {
      return null;
    }
    try (DataInputStream dis = new DataInputStream(new ByteArrayInputStream(raw))) {
      if (dis.readInt() != BIOMES_BLOB_MAGIC) {
        return null;
      }
      int secCount = dis.readUnsignedShort();
      List<SectionBiomes> out = new ArrayList<>(secCount);
      for (int s = 0; s < secCount; s++) {
        int palSize = dis.readUnsignedShort();
        List<String> pal = new ArrayList<>(Math.max(1, palSize));
        for (int i = 0; i < palSize; i++) {
          pal.add(dis.readUTF());
        }
        int dataLen = dis.readUnsignedShort();
        long[] data = dataLen > 0 ? new long[dataLen] : null;
        for (int i = 0; i < dataLen; i++) {
          data[i] = dis.readLong();
        }
        out.add(new SectionBiomes(pal.isEmpty() ? List.of("minecraft:plains") : pal, data));
      }
      return out;
    } catch (IOException ex) {
      return null;
    }
  }

  /** Builds standard uncompressed Mojang Chunk NBT consumable by {@link LcaRegionFileStorage}. */
  static byte[] buildMinimalChunkNbt(int chunkX, int chunkZ, int[][] sections) throws IOException {
    return buildMinimalChunkNbt(chunkX, chunkZ, sections, Map.of(), null);
  }

  /**
   * Builds standard uncompressed Mojang Chunk NBT with full block names and {@code Properties}
   * decoded from {@code statePalette} when present.
   */
  static byte[] buildMinimalChunkNbt(
      int chunkX, int chunkZ, int[][] sections, Map<Integer, String> statePalette)
      throws IOException {
    return buildMinimalChunkNbt(chunkX, chunkZ, sections, statePalette, null);
  }

  /**
   * Builds standard uncompressed Mojang Chunk NBT merging staged Layer 1 {@code block_entities}
   * compounds and per-section {@code __biomes__} palettes when available.
   */
  static byte[] buildMinimalChunkNbt(
      int chunkX,
      int chunkZ,
      int[][] sections,
      Map<Integer, String> statePalette,
      Map<String, byte[]> layer1Nbt)
      throws IOException {
    List<SectionBiomes> stagedBiomes =
        layer1Nbt != null ? decodeBiomesMetadata(layer1Nbt.get(BIOMES_METADATA_KEY)) : null;

    ByteArrayOutputStream baos = new ByteArrayOutputStream(4096);
    DataOutputStream dos = new DataOutputStream(baos);
    // Root TAG_Compound("")
    dos.writeByte(10);
    dos.writeUTF("");

    writeTagInt(dos, "DataVersion", DEFAULT_DATA_VERSION);
    writeTagInt(dos, "xPos", chunkX);
    writeTagInt(dos, "zPos", chunkZ);
    writeTagInt(dos, "yPos", LcpArchiveEngine.DEFAULT_MIN_SECTION_Y);
    writeTagString(dos, "Status", "minecraft:full");

    // TAG_List("sections") of TAG_Compound
    dos.writeByte(9);
    dos.writeUTF("sections");
    dos.writeByte(10);
    dos.writeInt(sections.length);

    for (int s = 0; s < sections.length; s++) {
      int[] voxels = sections[s];
      writeTagByte(dos, "Y", (byte) (LcpArchiveEngine.DEFAULT_MIN_SECTION_Y + s));

      // Build section palette
      Map<Integer, Integer> paletteMap = new LinkedHashMap<>();
      List<Integer> paletteStates = new ArrayList<>();
      for (int v : voxels) {
        if (!paletteMap.containsKey(v)) {
          paletteMap.put(v, paletteStates.size());
          paletteStates.add(v);
        }
      }

      // block_states compound
      dos.writeByte(10);
      dos.writeUTF("block_states");

      dos.writeByte(9);
      dos.writeUTF("palette");
      dos.writeByte(10);
      dos.writeInt(paletteStates.size());
      for (int stateId : paletteStates) {
        writePaletteEntry(dos, stateSpecForId(stateId, statePalette));
        dos.writeByte(0); // end palette entry compound
      }

      if (paletteStates.size() > 1) {
        int bits = Math.max(4, 32 - Integer.numberOfLeadingZeros(paletteStates.size() - 1));
        int perLong = 64 / bits;
        int longCount = (4096 + perLong - 1) / perLong;
        long[] data = new long[longCount];
        for (int i = 0; i < 4096; i++) {
          int idx = paletteMap.get(voxels[i]);
          int li = i / perLong;
          int bitOff = (i % perLong) * bits;
          data[li] |= ((long) idx) << bitOff;
        }
        dos.writeByte(12); // TAG_Long_Array
        dos.writeUTF("data");
        dos.writeInt(longCount);
        for (long v : data) {
          dos.writeLong(v);
        }
      }
      dos.writeByte(0); // end block_states

      // biomes compound (staged real biomes when present, uniform minecraft:plains fallback)
      SectionBiomes sb = (stagedBiomes != null && s < stagedBiomes.size()) ? stagedBiomes.get(s) : null;
      List<String> biomePal = (sb != null && sb.palette() != null && !sb.palette().isEmpty())
          ? sb.palette()
          : List.of("minecraft:plains");
      dos.writeByte(10);
      dos.writeUTF("biomes");
      dos.writeByte(9);
      dos.writeUTF("palette");
      dos.writeByte(8);
      dos.writeInt(biomePal.size());
      for (String biomeId : biomePal) {
        dos.writeUTF(biomeId);
      }
      if (biomePal.size() > 1 && sb != null && sb.data() != null && sb.data().length > 0) {
        dos.writeByte(12); // TAG_Long_Array
        dos.writeUTF("data");
        dos.writeInt(sb.data().length);
        for (long v : sb.data()) {
          dos.writeLong(v);
        }
      }
      dos.writeByte(0); // end biomes

      dos.writeByte(0); // end section compound
    }

    // Write valid Mojang 9-bit packed Heightmaps (WORLD_SURFACE, MOTION_BLOCKING, OCEAN_FLOOR, MOTION_BLOCKING_NO_LEAVES)
    writeComputedHeightmaps(dos, sections, statePalette);

    // Merge valid Layer 1 block-entity TAG_Compounds directly into chunk NBT
    if (layer1Nbt != null && !layer1Nbt.isEmpty()) {
      List<byte[]> validBePayloads = new ArrayList<>();
      for (Map.Entry<String, byte[]> beEntry : layer1Nbt.entrySet()) {
        if (BIOMES_METADATA_KEY.equals(beEntry.getKey())) {
          continue;
        }
        byte[] raw = beEntry.getValue();
        if (raw != null && raw.length >= 4 && raw[0] == Nbt.TAG_COMPOUND && raw[1] == 0 && raw[2] == 0) {
          try {
            Nbt.readRootCompound(raw); // Verify valid Mojang NBT compound before splicing (S-004)
            validBePayloads.add(raw);
          } catch (IOException ignoredMalformed) {
            // Non-NBT custom Layer 1 entry remains preserved in layer-1/*.lcpnbt
          }
        }
      }
      if (!validBePayloads.isEmpty()) {
        dos.writeByte(9); // TAG_List("block_entities") of TAG_Compound
        dos.writeUTF("block_entities");
        dos.writeByte(10);
        dos.writeInt(validBePayloads.size());
        for (byte[] rawBe : validBePayloads) {
          // Strip the 3-byte named root header (TAG_Compound + empty UTF name) -> compound body + TAG_End
          dos.write(rawBe, 3, rawBe.length - 3);
        }
      }
    }

    dos.writeByte(0); // end root compound
    dos.flush();
    return baos.toByteArray();
  }

  private static void writeComputedHeightmaps(
      DataOutputStream dos, int[][] sections, Map<Integer, String> statePalette) throws IOException {
    int[] worldSurface = new int[256];
    int[] motionBlocking = new int[256];
    int[] oceanFloor = new int[256];
    int[] motionNoLeaves = new int[256];
    for (int s = sections.length - 1; s >= 0; s--) {
      int[] voxels = sections[s];
      if (voxels == null || voxels.length < 4096) {
        continue;
      }
      int baseHeight = s * 16;
      for (int ly = 15; ly >= 0; ly--) {
        int h = baseHeight + ly + 1;
        int yOff = ly << 8;
        for (int lz = 0; lz < 16; lz++) {
          int colBase = lz << 4;
          int yzOff = yOff | colBase;
          for (int lx = 0; lx < 16; lx++) {
            int col = colBase | lx;
            if (worldSurface[col] != 0
                && motionBlocking[col] != 0
                && oceanFloor[col] != 0
                && motionNoLeaves[col] != 0) {
              continue;
            }
            int stateId = voxels[yzOff | lx];
            if (stateId == 0) {
              continue;
            }
            String spec = stateSpecForId(stateId, statePalette);
            if (spec.endsWith(":air") || spec.endsWith(":cave_air") || spec.endsWith(":void_air")) {
              continue;
            }
            if (worldSurface[col] == 0) {
              worldSurface[col] = h;
            }
            boolean isFluid = spec.startsWith("minecraft:water") || spec.startsWith("minecraft:lava");
            boolean isLeaves = spec.contains("_leaves");
            if (motionBlocking[col] == 0) {
              motionBlocking[col] = h;
            }
            if (!isFluid && oceanFloor[col] == 0) {
              oceanFloor[col] = h;
            }
            if (!isLeaves && motionNoLeaves[col] == 0) {
              motionNoLeaves[col] = h;
            }
          }
        }
      }
    }
    dos.writeByte(10); // TAG_Compound("Heightmaps")
    dos.writeUTF("Heightmaps");
    writeHeightmapArray(dos, "WORLD_SURFACE", packHeightmap9Bit(worldSurface));
    writeHeightmapArray(dos, "MOTION_BLOCKING", packHeightmap9Bit(motionBlocking));
    writeHeightmapArray(dos, "OCEAN_FLOOR", packHeightmap9Bit(oceanFloor));
    writeHeightmapArray(dos, "MOTION_BLOCKING_NO_LEAVES", packHeightmap9Bit(motionNoLeaves));
    dos.writeByte(0); // end Heightmaps
  }

  private static long[] packHeightmap9Bit(int[] heights256) {
    // Mojang 1.16+ non-spanning 9-bit packing: floor(64 / 9) = 7 values per long -> ceil(256 / 7) = 37 longs
    long[] out = new long[37];
    for (int i = 0; i < 256; i++) {
      int v = heights256[i] & 0x1FF;
      int li = i / 7;
      int bit = (i % 7) * 9;
      out[li] |= ((long) v) << bit;
    }
    return out;
  }

  private static void writeHeightmapArray(DataOutputStream dos, String name, long[] data)
      throws IOException {
    dos.writeByte(12); // TAG_Long_Array
    dos.writeUTF(name);
    dos.writeInt(data.length);
    for (long v : data) {
      dos.writeLong(v);
    }
  }

  private static String stateSpecForId(int stateId, Map<Integer, String> statePalette) {
    if (statePalette != null && !statePalette.isEmpty()) {
      String mapped = statePalette.get(stateId);
      if (mapped != null && !mapped.isEmpty()) {
        return mapped;
      }
    }
    if (stateId >= 0 && stateId < DEFAULT_STATE_NAMES.length) {
      return DEFAULT_STATE_NAMES[stateId];
    }
    return "minecraft:stone";
  }

  private static void writePaletteEntry(DataOutputStream dos, String stateSpec) throws IOException {
    int openBracket = stateSpec.indexOf('[');
    int closeBracket = stateSpec.lastIndexOf(']');
    if (openBracket <= 0 || closeBracket <= openBracket) {
      writeTagString(dos, "Name", stateSpec);
      return;
    }
    writeTagString(dos, "Name", stateSpec.substring(0, openBracket).trim());
    String propsBody = stateSpec.substring(openBracket + 1, closeBracket).trim();
    if (propsBody.isEmpty()) {
      return;
    }
    dos.writeByte(10); // TAG_Compound("Properties")
    dos.writeUTF("Properties");
    for (String pair : propsBody.split(",")) {
      int eq = pair.indexOf('=');
      if (eq > 0 && eq + 1 < pair.length()) {
        writeTagString(dos, pair.substring(0, eq).trim(), pair.substring(eq + 1).trim());
      }
    }
    dos.writeByte(0); // end Properties
  }

  private static void writeTagByte(DataOutputStream dos, String name, byte val) throws IOException {
    dos.writeByte(1);
    dos.writeUTF(name);
    dos.writeByte(val);
  }

  private static void writeTagInt(DataOutputStream dos, String name, int val) throws IOException {
    dos.writeByte(3);
    dos.writeUTF(name);
    dos.writeInt(val);
  }

  private static void writeTagString(DataOutputStream dos, String name, String val)
      throws IOException {
    dos.writeByte(8);
    dos.writeUTF(name);
    byte[] utf = val.getBytes(StandardCharsets.UTF_8);
    dos.writeShort(utf.length);
    dos.write(utf);
  }

  private static void printUsage(PrintStream err) {
    err.println(
        "Usage: --list-epochs|--checkout|--verify|--heal --archive <dir> [--epoch <id>] [--out <dir>] [--world <id>] [--region <rx,rz>]");
  }
}
