package io.github.dailystruggle.anvil.pitr;

import io.github.dailystruggle.anvil.LcaRegionFileStorage;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.CoordKey;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochSnapshot;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.MapEntry;
import java.io.ByteArrayOutputStream;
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
  private static final int DEFAULT_DATA_VERSION = 4189;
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
              engine, archiveDir, epochId, outDir, worldFilter, filterRx, filterRz, out);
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
      PrintStream out)
      throws IOException {
    EpochSnapshot snap = engine.loadEpoch(epochId);
    Map<Integer, String> statePalette = loadStatePalette(archiveDir);
    Files.createDirectories(outDir);
    int chunksExported = 0;
    int nbtRecordsExported = 0;

    Map<String, List<CoordKey>> voxelByWorld = new LinkedHashMap<>();
    for (Map.Entry<CoordKey, MapEntry> e : snap.entries().entrySet()) {
      CoordKey k = e.getKey();
      if (worldFilter != null && !worldFilter.equals(k.worldId())) {
        continue;
      }
      if (filterRx != null && (k.rx() != filterRx || k.rz() != filterRz)) {
        continue;
      }
      if (k.layerId() == LcpArchiveFormat.LAYER_VOXEL) {
        voxelByWorld.computeIfAbsent(k.worldId(), ignored -> new ArrayList<>()).add(k);
      } else {
        Map<String, byte[]> nbt =
            engine.checkoutLayerNbt(k.layerId(), k.worldId(), k.rx(), k.rz(), k.localIdx(), epochId);
        if (nbt != null) {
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
      try (LcaRegionFileStorage lcaStorage = new LcaRegionFileStorage(regionDir)) {
        for (CoordKey k : entry.getValue()) {
          int localX = k.localIdx() & 31;
          int localZ = (k.localIdx() >>> 5) & 31;
          int chunkX = (k.rx() << 5) | localX;
          int chunkZ = (k.rz() << 5) | localZ;
          int[][] sections = engine.checkoutChunkVoxels(worldId, chunkX, chunkZ, snap);
          if (sections != null) {
            byte[] nbtBytes = buildMinimalChunkNbt(chunkX, chunkZ, sections, statePalette);
            lcaStorage.writeChunkNbtBytes(chunkX, chunkZ, nbtBytes);
            chunksExported++;
          }
        }
      }
    }

    out.println(
        "checkout epoch="
            + epochId
            + " chunksExported="
            + chunksExported
            + " nbtRecordsExported="
            + nbtRecordsExported);
    return 0;
  }

  private static String sanitizeWorldName(String worldId) {
    return worldId.replace(':', '_').replace('/', '_').replace('\\', '_');
  }

  /**
   * Loads a canonical {@code state-palette.tsv} ({@code id\tspec}) from {@code archiveDir} or its
   * immediate parent history directory if present.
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
    Map<Integer, String> out = new LinkedHashMap<>();
    for (String line : Files.readAllLines(candidate, StandardCharsets.UTF_8)) {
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

  /** Atomically persists a canonical {@code state-palette.tsv} ({@code id\tspec}) manifest. */
  public static void writeStatePalette(Path archiveDir, Map<Integer, String> idToSpec)
      throws IOException {
    if (archiveDir == null || idToSpec == null || idToSpec.isEmpty()) {
      return;
    }
    Files.createDirectories(archiveDir);
    StringBuilder sb = new StringBuilder(idToSpec.size() * 48);
    for (Map.Entry<Integer, String> entry : idToSpec.entrySet()) {
      if (entry.getKey() == null || entry.getKey() < 0 || entry.getValue() == null) {
        continue;
      }
      String spec = entry.getValue().replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
      sb.append(entry.getKey()).append('\t').append(spec).append('\n');
    }
    LcpArchiveFormat.writeAtomicFile(
        archiveDir.resolve(STATE_PALETTE_FILE_NAME), sb.toString().getBytes(StandardCharsets.UTF_8));
  }

  /** Builds standard uncompressed Mojang Chunk NBT consumable by {@link LcaRegionFileStorage}. */
  static byte[] buildMinimalChunkNbt(int chunkX, int chunkZ, int[][] sections) throws IOException {
    return buildMinimalChunkNbt(chunkX, chunkZ, sections, Map.of());
  }

  /**
   * Builds standard uncompressed Mojang Chunk NBT with full block names and {@code Properties}
   * decoded from {@code statePalette} when present.
   */
  static byte[] buildMinimalChunkNbt(
      int chunkX, int chunkZ, int[][] sections, Map<Integer, String> statePalette)
      throws IOException {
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

      // biomes compound (uniform minecraft:plains)
      dos.writeByte(10);
      dos.writeUTF("biomes");
      dos.writeByte(9);
      dos.writeUTF("palette");
      dos.writeByte(8);
      dos.writeInt(1);
      dos.writeUTF("minecraft:plains");
      dos.writeByte(0); // end biomes

      dos.writeByte(0); // end section compound
    }

    dos.writeByte(0); // end root compound
    dos.flush();
    return baos.toByteArray();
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
