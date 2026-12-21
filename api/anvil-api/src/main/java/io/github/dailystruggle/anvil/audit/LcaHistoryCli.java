package io.github.dailystruggle.anvil.audit;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.SidecarMode;
import io.github.dailystruggle.anvil.kinematics.lctk.LctkHistoryCli;
import io.github.dailystruggle.anvil.pitr.LcaPitrCli;
import io.github.dailystruggle.anvil.pitr.LcpArchiveEngine;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochSnapshot;
import io.github.dailystruggle.anvil.substrate.CrossPlaneHealCliSpi;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.ServiceLoader;

/**
 * Unified offline {@code --goldleaf-history} CLI shared by {@code goldleaf-ADR-054}
 * ({@code LCP-ICD-1.0} snapshots) and {@code goldleaf-ADR-055} ({@code LCAU-1.0} / {@code LCAX-1.0}
 * action history) ({@code PITR-08}, {@code AUDIT-08}).
 *
 * <p>Supports {@code snapshots}, {@code checkout}, {@code verify}, {@code heal}, {@code query},
 * {@code export}, and {@code rebuild-index}. Pointing {@code --archive} at a parent
 * {@code history/} directory auto-discovers {@code snapshots/} and {@code actions/} subdirectories
 * (overridable via {@code --snapshots} and {@code --actions}). Exits {@code 0} on success,
 * {@code 1} on fail-closed integrity fault ({@code S-004}), and {@code 2} on invalid arguments.</p>
 *
 * @governedBy goldleaf-ADR-054
 * @governedBy goldleaf-ADR-055
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace REQ-GL-STOR-011
 * @trace S-002
 * @trace S-004
 */
public final class LcaHistoryCli {

  private LcaHistoryCli() {}

  public static void main(String[] args) {
    int code = run(args, System.out, System.err);
    if (code != 0) {
      System.exit(code);
    }
  }

  /** Executes {@code --goldleaf-history} arguments returning {@code 0}, {@code 1}, or {@code 2}. */
  public static int run(String[] args, PrintStream out, PrintStream err) {
    if (args == null || args.length == 0) {
      printUsage(err);
      return 2;
    }
    String verb = args[0].toLowerCase(Locale.ROOT);
    if ("clips".equals(verb)) {
      return LctkHistoryCli.run(java.util.Arrays.copyOfRange(args, 1, args.length), out, err);
    }
    Path archiveDir = null;
    Path snapshotsDir = null;
    Path actionsDir = null;
    Path lcaDir = null;
    Path outputPath = null;
    String format = "text";
    String scope = "world";
    String timeSpec = null;
    long explicitEpoch = -1L;
    String worldFilter = "minecraft:overworld";
    boolean explicitWorld = false;
    String actorFilterRaw = null;
    String actionFilterRaw = null;
    String blockFilterRaw = null;
    Long causeFilter = null;
    int[] radiusSpec = null;
    int[] boxSpec = null;
    long minTick = Long.MIN_VALUE;
    long maxTick = Long.MAX_VALUE;
    boolean deepDecode = false;
    boolean crossPlane = false;
    boolean allowDegraded = false;
    SidecarMode sidecarMode = SidecarMode.BLOOM_4B;

    for (int i = 1; i < args.length; i++) {
      String token = args[i];
      if (token.startsWith("--")) {
        switch (token) {
          case "--archive" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for --archive");
              return 2;
            }
            archiveDir = Path.of(args[++i]);
          }
          case "--snapshots", "--pitr-dir" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for " + token);
              return 2;
            }
            snapshotsDir = Path.of(args[++i]);
          }
          case "--actions", "--audit-dir" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for " + token);
              return 2;
            }
            actionsDir = Path.of(args[++i]);
          }
          case "--lca-dir" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for --lca-dir");
              return 2;
            }
            lcaDir = Path.of(args[++i]);
          }
          case "--output", "--out" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for --output");
              return 2;
            }
            outputPath = Path.of(args[++i]);
          }
          case "--format" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for --format");
              return 2;
            }
            format = args[++i].toLowerCase(Locale.ROOT);
          }
          case "--scope" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for --scope");
              return 2;
            }
            scope = args[++i];
          }
          case "--time" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for --time");
              return 2;
            }
            timeSpec = args[++i];
          }
          case "--epoch" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for --epoch");
              return 2;
            }
            try {
              explicitEpoch = Long.parseLong(args[++i]);
            } catch (NumberFormatException ex) {
              err.println("Invalid --epoch value: " + ex.getMessage());
              return 2;
            }
          }
          case "--world" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for --world");
              return 2;
            }
            worldFilter = args[++i];
            explicitWorld = true;
          }
          case "--actor" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for --actor");
              return 2;
            }
            actorFilterRaw = args[++i];
          }
          case "--mode" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for --mode");
              return 2;
            }
            try {
              sidecarMode = parseSidecarMode(args[++i]);
            } catch (IllegalArgumentException ex) {
              err.println(ex.getMessage());
              return 2;
            }
          }
          case "--layers" -> {
            if (i + 1 >= args.length) {
              err.println("Missing value for --layers");
              return 2;
            }
            i++; // Accepted for ADR-054 CLI parity
          }
          case "--deep-decode" -> deepDecode = true;
          case "--cross-plane" -> crossPlane = true;
          case "--allow-degraded" -> allowDegraded = true;
          default -> {
            err.println("Unknown option: " + token);
            printUsage(err);
            return 2;
          }
        }
      } else if (token.contains(":")) {
        int sep = token.indexOf(':');
        String k = token.substring(0, sep).toLowerCase(Locale.ROOT);
        String v = token.substring(sep + 1);
        try {
          switch (k) {
            case "u" -> actorFilterRaw = v;
            case "a" -> actionFilterRaw = v;
            case "b" -> blockFilterRaw = v;
            case "w" -> {
              worldFilter = v;
              explicitWorld = true;
            }
            case "cause" -> causeFilter = Long.parseLong(v);
            case "r" -> radiusSpec = parseInts(v, 4);
            case "box" -> boxSpec = parseInts(v, 6);
            case "t" -> {
              if (v.contains("..")) {
                String[] parts = v.split("\\.\\.");
                if (parts.length != 2) {
                  throw new IllegalArgumentException("Expected t:<min>..<max>");
                }
                minTick = Long.parseLong(parts[0]);
                maxTick = Long.parseLong(parts[1]);
              } else {
                minTick = Long.parseLong(v);
              }
            }
            default -> {
              err.println("Unknown filter key: " + token);
              return 2;
            }
          }
        } catch (IllegalArgumentException ex) {
          err.println("Invalid filter '" + token + "': " + ex.getMessage());
          return 2;
        }
      } else {
        err.println("Unexpected positional argument: " + token);
        printUsage(err);
        return 2;
      }
    }

    Path resolvedSnapshots = resolveSnapshotsDir(archiveDir, snapshotsDir);
    Path resolvedActions = resolveActionsDir(archiveDir, actionsDir);

    try {
      return switch (verb) {
        case "snapshots" -> runSnapshots(resolvedSnapshots, format, out, err);
        case "checkout" ->
            runCheckout(
                resolvedSnapshots,
                timeSpec,
                explicitEpoch,
                scope,
                explicitWorld ? worldFilter : null,
                outputPath,
                out,
                err);
        case "verify" -> runVerify(resolvedSnapshots, resolvedActions, deepDecode, out, err);
        case "heal" ->
            crossPlane
                ? runCrossPlaneHeal(
                    lcaDir,
                    resolvedSnapshots,
                    resolvedActions,
                    outputPath,
                    worldFilter,
                    allowDegraded,
                    out,
                    err)
                : runHeal(resolvedSnapshots, outputPath, out, err);
        case "query" ->
            runQuery(
                resolvedActions,
                resolvedSnapshots,
                worldFilter,
                explicitWorld,
                actorFilterRaw,
                actionFilterRaw,
                blockFilterRaw,
                causeFilter,
                radiusSpec,
                boxSpec,
                minTick,
                maxTick,
                out,
                err);
        case "export" -> runExport(resolvedActions, resolvedSnapshots, outputPath, format, out, err);
        case "rebuild-index" ->
            runRebuildIndex(resolvedActions, resolvedSnapshots, sidecarMode, out, err);
        default -> {
          err.println("Unknown history CLI verb: " + verb);
          printUsage(err);
          yield 2;
        }
      };
    } catch (IOException | RuntimeException ex) {
      err.println("History CLI failed: " + ex.getMessage());
      return 1;
    }
  }

  private static int runSnapshots(Path snapshotsDir, String format, PrintStream out, PrintStream err)
      throws IOException {
    if (snapshotsDir == null || !Files.isDirectory(snapshotsDir)) {
      err.println("Missing snapshots directory (--archive or --snapshots)");
      return 2;
    }
    try (LcpArchiveEngine engine = LcpArchiveEngine.openReadOnly(snapshotsDir, PitrConfig.defaults())) {
      List<Long> epochIds = engine.listEpochIds();
      List<EpochSnapshot> epochs = new ArrayList<>(epochIds.size());
      for (long id : epochIds) {
        epochs.add(engine.loadEpoch(id));
      }
      if ("json".equals(format)) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"snapshots\":[");
        for (int i = 0; i < epochs.size(); i++) {
          EpochSnapshot e = epochs.get(i);
          if (i > 0) {
            sb.append(',');
          }
          sb.append("{\"epochId\":")
              .append(e.epochId())
              .append(",\"wallTimeMs\":")
              .append(e.wallTimeMillis())
              .append(",\"tier\":\"")
              .append(e.tier().name())
              .append("\",\"entries\":")
              .append(e.entries().size())
              .append(",\"secDedRepairs\":")
              .append(e.secDedRepairsOnLoad())
              .append(",\"mirror\":")
              .append(e.loadedFromMirror())
              .append('}');
        }
        sb.append("]}");
        out.println(sb);
      } else {
        for (EpochSnapshot e : epochs) {
          out.printf(
              "epoch=%d wallTimeMs=%d tier=%s entries=%d secDedRepairs=%d mirror=%s%n",
              e.epochId(),
              e.wallTimeMillis(),
              e.tier().name(),
              e.entries().size(),
              e.secDedRepairsOnLoad(),
              e.loadedFromMirror());
        }
      }
      return 0;
    }
  }

  private static int runCheckout(
      Path snapshotsDir,
      String timeSpec,
      long explicitEpoch,
      String scope,
      String worldFilter,
      Path outputPath,
      PrintStream out,
      PrintStream err)
      throws IOException {
    if (snapshotsDir == null || !Files.isDirectory(snapshotsDir) || outputPath == null) {
      err.println("checkout requires --archive/--snapshots and --output");
      return 2;
    }
    long targetEpoch = explicitEpoch;
    if (targetEpoch <= 0L && timeSpec != null) {
      long targetMs = parseTimeMillis(timeSpec);
      try (LcpArchiveEngine engine =
          LcpArchiveEngine.openReadOnly(snapshotsDir, PitrConfig.defaults())) {
        for (long id : engine.listEpochIds()) {
          EpochSnapshot snap = engine.loadEpoch(id);
          if (snap.wallTimeMillis() <= targetMs) {
            targetEpoch = snap.epochId();
          }
        }
        if (targetEpoch <= 0L) {
          err.println("No snapshot found at or before --time " + timeSpec);
          return 1;
        }
      }
    }
    List<String> delegate = new ArrayList<>();
    delegate.add("--checkout");
    delegate.add("--archive");
    delegate.add(snapshotsDir.toString());
    delegate.add("--out");
    delegate.add(outputPath.toString());
    if (targetEpoch > 0L) {
      delegate.add("--epoch");
      delegate.add(Long.toString(targetEpoch));
    }
    if (worldFilter != null && !worldFilter.isBlank()) {
      delegate.add("--world");
      delegate.add(worldFilter);
    }
    if (scope != null && scope.startsWith("region:")) {
      delegate.add("--region");
      delegate.add(scope.substring("region:".length()));
    } else if (scope != null && scope.startsWith("box:")) {
      delegate.add("--box");
      delegate.add(scope.substring("box:".length()));
    }
    return LcaPitrCli.run(delegate.toArray(String[]::new), out, err);
  }

  private static int runVerify(
      Path snapshotsDir, Path actionsDir, boolean deepDecode, PrintStream out, PrintStream err)
      throws IOException {
    boolean checkedAny = false;
    boolean healthy = true;

    LcpArchiveEngine pitr = null;
    try {
      if (snapshotsDir != null && Files.isDirectory(snapshotsDir)) {
        checkedAny = true;
        pitr = LcpArchiveEngine.openReadOnly(snapshotsDir, PitrConfig.defaults());
        LcpArchiveEngine.VerifyReport report = pitr.verify();
        if (deepDecode) {
          for (long id : pitr.listEpochIds()) {
            EpochSnapshot snap = pitr.loadEpoch(id);
            for (var entry : snap.entries().entrySet()) {
              var k = entry.getKey();
              if (k.layerId() == io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LAYER_VOXEL) {
                int cx = (k.rx() << 5) | (k.localIdx() & 31);
                int cz = (k.rz() << 5) | ((k.localIdx() >>> 5) & 31);
                pitr.checkoutChunkVoxels(k.worldId(), cx, cz, snap.epochId());
              }
            }
          }
        }
        out.printf(
            "snapshots verify healthy=%s epochs=%d slabs=%d secDedRepairs=%d faults=%d%n",
            report.healthy(),
            report.epochsChecked(),
            report.slabsVerified(),
            report.secDedRepairs(),
            report.faults().size());
        if (!report.healthy()) {
          healthy = false;
          for (var f : report.faults()) {
            err.println("SNAPSHOT FAULT: " + f);
          }
        }
      }
      if (actionsDir != null && Files.isDirectory(actionsDir)) {
        checkedAny = true;
        try (LcauArchiveEngine audit =
            LcauArchiveEngine.openReadOnly(actionsDir, AuditConfig.defaults(), pitr)) {
          LcauArchiveEngine.VerifyReport report = audit.verify();
          if (deepDecode) {
            audit.readAllEvents();
          }
          out.printf(
              "actions verify healthy=%s segments=%d chunks=%d secDedRepairs=%d sidecarFaults=%d faults=%d%n",
              report.healthy(),
              report.segmentsChecked(),
              report.chunksVerified(),
              report.secDedRepairs(),
              report.sidecarFaults(),
              report.faults().size());
          if (!report.healthy()) {
            healthy = false;
            for (var f : report.faults()) {
              err.println("ACTION FAULT: " + f);
            }
          }
        }
      }
    } finally {
      if (pitr != null) {
        pitr.close();
      }
    }
    if (!checkedAny) {
      err.println("No snapshots or actions archive found under --archive");
      return 2;
    }
    return healthy ? 0 : 1;
  }

  private static int runCrossPlaneHeal(
      Path lcaDir,
      Path snapshotsDir,
      Path actionsDir,
      Path outputPath,
      String worldId,
      boolean allowDegraded,
      PrintStream out,
      PrintStream err)
      throws IOException {
    for (CrossPlaneHealCliSpi provider : ServiceLoader.load(CrossPlaneHealCliSpi.class)) {
      return provider.runCrossPlaneHeal(
          lcaDir, snapshotsDir, actionsDir, outputPath, worldId, allowDegraded, out, err);
    }
    err.println("CrossPlaneHealCliSpi provider not found on classpath");
    return 1;
  }

  private static int runHeal(Path snapshotsDir, Path outputPath, PrintStream out, PrintStream err) {
    if (snapshotsDir == null || !Files.isDirectory(snapshotsDir) || outputPath == null) {
      err.println("heal requires --archive/--snapshots and --output");
      return 2;
    }
    return LcaPitrCli.run(
        new String[] {
          "--heal", "--archive", snapshotsDir.toString(), "--out", outputPath.toString()
        },
        out,
        err);
  }

  private static int runQuery(
      Path actionsDir,
      Path snapshotsDir,
      String worldFilter,
      boolean explicitWorld,
      String actorFilterRaw,
      String actionFilterRaw,
      String blockFilterRaw,
      Long causeFilter,
      int[] radiusSpec,
      int[] boxSpec,
      long minTick,
      long maxTick,
      PrintStream out,
      PrintStream err)
      throws IOException {
    if (actionsDir == null || !Files.isDirectory(actionsDir)) {
      err.println("Missing actions directory (--archive or --actions)");
      return 2;
    }
    Map<Integer, String> actorIdToName = new HashMap<>();
    Map<String, Integer> actorNameToId = new HashMap<>();
    loadActorsManifest(actionsDir, actorIdToName, actorNameToId);
    Map<Integer, String> statePalette = LcaPitrCli.loadStatePalette(actionsDir);
    if (statePalette.isEmpty() && snapshotsDir != null) {
      statePalette = LcaPitrCli.loadStatePalette(snapshotsDir);
    }

    Integer actorFilter = null;
    if (actorFilterRaw != null && !actorFilterRaw.isBlank()) {
      if (isAllAsciiDigits(actorFilterRaw)) {
        actorFilter = Integer.parseInt(actorFilterRaw);
      } else {
        actorFilter = actorNameToId.get(actorFilterRaw.trim().toLowerCase(Locale.ROOT));
        if (actorFilter == null) {
          out.println("matched=0");
          return 0;
        }
      }
    }
    Integer actionFilter = parseActionFilter(actionFilterRaw);
    if (actionFilterRaw != null && !actionFilterRaw.isBlank() && actionFilter == null) {
      err.println("Unknown action filter: " + actionFilterRaw);
      return 2;
    }
    String normalizedBlockFilter =
        blockFilterRaw != null && !blockFilterRaw.isBlank()
            ? blockFilterRaw.trim().toLowerCase(Locale.ROOT)
            : null;

    LcpArchiveEngine pitr = null;
    try {
      if (snapshotsDir != null && Files.isDirectory(snapshotsDir)) {
        pitr = LcpArchiveEngine.openReadOnly(snapshotsDir, PitrConfig.defaults());
      }
      try (LcauArchiveEngine audit =
          LcauArchiveEngine.openReadOnly(actionsDir, AuditConfig.defaults(), pitr)) {
        List<AuditEvent> matched;
        if (radiusSpec != null) {
          matched =
              audit
                  .lookupRadius(
                      worldFilter,
                      radiusSpec[0],
                      radiusSpec[1],
                      radiusSpec[2],
                      radiusSpec[3],
                      actorFilter,
                      minTick,
                      maxTick)
                  .events();
        } else if (actorFilter != null) {
          matched = audit.lookupActor(actorFilter, minTick, maxTick).events();
        } else {
          matched = audit.readAllEvents();
        }
        int count = 0;
        for (AuditEvent e : matched) {
          if (e.tick() < minTick || e.tick() > maxTick) {
            continue;
          }
          if (explicitWorld && worldFilter != null && !worldFilter.equals(e.worldId())) {
            continue;
          }
          if (actorFilter != null && e.actorId() != actorFilter) {
            continue;
          }
          if (actionFilter != null && e.action() != actionFilter) {
            continue;
          }
          if (causeFilter != null && e.rootCauseId() != causeFilter) {
            continue;
          }
          if (boxSpec != null
              && (e.x() < boxSpec[0]
                  || e.y() < boxSpec[1]
                  || e.z() < boxSpec[2]
                  || e.x() > boxSpec[3]
                  || e.y() > boxSpec[4]
                  || e.z() > boxSpec[5])) {
            continue;
          }
          String oldSpec = formatStateLabel(e.oldState(), statePalette);
          String newSpec = formatStateLabel(e.newState(), statePalette);
          if (normalizedBlockFilter != null
              && !oldSpec.toLowerCase(Locale.ROOT).contains(normalizedBlockFilter)
              && !newSpec.toLowerCase(Locale.ROOT).contains(normalizedBlockFilter)) {
            continue;
          }
          String actorLabel = actorIdToName.getOrDefault(e.actorId(), "#" + e.actorId());
          out.printf(
              "tick=%d world=%s pos=(%d,%d,%d) action=%s actor=%s old=%s new=%s cause=%d%n",
              e.tick(),
              e.worldId(),
              e.x(),
              e.y(),
              e.z(),
              actionLabel(e.action()),
              actorLabel,
              oldSpec,
              newSpec,
              e.rootCauseId());
          count++;
        }
        out.printf("matched=%d%n", count);
        return 0;
      }
    } finally {
      if (pitr != null) {
        pitr.close();
      }
    }
  }

  private static void loadActorsManifest(
      Path actionsDir, Map<Integer, String> idToName, Map<String, Integer> nameToId)
      throws IOException {
    Path actorsFile = actionsDir.resolve("actors.tsv");
    if (!Files.isRegularFile(actorsFile)) {
      return;
    }
    for (String line : Files.readAllLines(actorsFile, StandardCharsets.UTF_8)) {
      if (line.isBlank() || line.startsWith("#")) {
        continue;
      }
      String[] cols = line.split("\t");
      if (cols.length < 2) {
        continue;
      }
      String rawId = cols[0].trim();
      String name = cols[1].trim();
      if (!isAllAsciiDigits(rawId) || name.isEmpty()) {
        continue;
      }
      int id = Integer.parseInt(rawId);
      if (id > 0) {
        idToName.put(id, name);
        nameToId.put(name.toLowerCase(Locale.ROOT), id);
      }
    }
  }

  private static String formatStateLabel(int stateId, Map<Integer, String> palette) {
    if (stateId == 0) {
      return "minecraft:air";
    }
    String mapped = palette.get(stateId);
    return mapped != null ? mapped : ("#" + stateId);
  }

  private static String actionLabel(int code) {
    return switch (code) {
      case LcauArchiveFormat.ACTION_BLOCK_BREAK -> "block_break";
      case LcauArchiveFormat.ACTION_BLOCK_PLACE -> "block_place";
      case LcauArchiveFormat.ACTION_BLOCK_CHANGE -> "block_change";
      case LcauArchiveFormat.ACTION_CONTAINER_ADD -> "container_add";
      case LcauArchiveFormat.ACTION_CONTAINER_REMOVE -> "container_remove";
      case LcauArchiveFormat.ACTION_SIGN_EDIT -> "sign_edit";
      case LcauArchiveFormat.ACTION_CHAT -> "chat";
      case LcauArchiveFormat.ACTION_COMMAND -> "command";
      default -> "action#" + code;
    };
  }

  private static Integer parseActionFilter(String raw) {
    if (raw == null || raw.isBlank()) {
      return null;
    }
    String norm = raw.trim().toLowerCase(Locale.ROOT);
    if (isAllAsciiDigits(norm)) {
      return Integer.parseInt(norm);
    }
    return switch (norm) {
      case "break", "block_break", "-block" -> LcauArchiveFormat.ACTION_BLOCK_BREAK;
      case "place", "block_place", "+block" -> LcauArchiveFormat.ACTION_BLOCK_PLACE;
      case "change", "block_change" -> LcauArchiveFormat.ACTION_BLOCK_CHANGE;
      case "container_add", "+container" -> LcauArchiveFormat.ACTION_CONTAINER_ADD;
      case "container_remove", "-container" -> LcauArchiveFormat.ACTION_CONTAINER_REMOVE;
      case "sign", "sign_edit" -> LcauArchiveFormat.ACTION_SIGN_EDIT;
      case "chat" -> LcauArchiveFormat.ACTION_CHAT;
      case "command", "cmd" -> LcauArchiveFormat.ACTION_COMMAND;
      default -> null;
    };
  }

  private static int runExport(
      Path actionsDir,
      Path snapshotsDir,
      Path outputPath,
      String format,
      PrintStream out,
      PrintStream err)
      throws IOException {
    if (actionsDir == null || !Files.isDirectory(actionsDir) || outputPath == null) {
      err.println("export requires --archive/--actions and --output");
      return 2;
    }
    if (!"jsonl".equals(format) && !"csv".equals(format) && !"text".equals(format)) {
      err.println("Unsupported --format for export: " + format + " (expected jsonl or csv)");
      return 2;
    }
    boolean csv = "csv".equals(format);
    LcpArchiveEngine pitr = null;
    try {
      if (snapshotsDir != null && Files.isDirectory(snapshotsDir)) {
        pitr = LcpArchiveEngine.openReadOnly(snapshotsDir, PitrConfig.defaults());
      }
      try (LcauArchiveEngine audit =
          LcauArchiveEngine.openReadOnly(actionsDir, AuditConfig.defaults(), pitr)) {
        List<AuditEvent> all = audit.readAllEvents();
        StringBuilder sb = new StringBuilder(all.size() * 64);
        if (csv) {
          sb.append("tick,world,x,y,z,action,actor,oldState,newState,amount,causeId\n");
        }
        for (AuditEvent e : all) {
          if (csv) {
            sb.append(e.tick())
                .append(',')
                .append(e.worldId())
                .append(',')
                .append(e.x())
                .append(',')
                .append(e.y())
                .append(',')
                .append(e.z())
                .append(',')
                .append(e.action())
                .append(',')
                .append(e.actorId())
                .append(',')
                .append(e.oldState())
                .append(',')
                .append(e.newState())
                .append(',')
                .append(e.amount())
                .append(',')
                .append(e.rootCauseId())
                .append('\n');
          } else {
            sb.append("{\"tick\":")
                .append(e.tick())
                .append(",\"world\":\"")
                .append(e.worldId())
                .append("\",\"x\":")
                .append(e.x())
                .append(",\"y\":")
                .append(e.y())
                .append(",\"z\":")
                .append(e.z())
                .append(",\"action\":")
                .append(e.action())
                .append(",\"actor\":")
                .append(e.actorId())
                .append(",\"oldState\":")
                .append(e.oldState())
                .append(",\"newState\":")
                .append(e.newState())
                .append(",\"amount\":")
                .append(e.amount())
                .append(",\"causeId\":")
                .append(e.rootCauseId())
                .append("}\n");
          }
        }
        if (outputPath.getParent() != null) {
          Files.createDirectories(outputPath.getParent());
        }
        Files.writeString(outputPath, sb.toString(), StandardCharsets.UTF_8);
        out.printf("exported=%d format=%s out=%s%n", all.size(), csv ? "csv" : "jsonl", outputPath);
        return 0;
      }
    } finally {
      if (pitr != null) {
        pitr.close();
      }
    }
  }

  private static int runRebuildIndex(
      Path actionsDir,
      Path snapshotsDir,
      SidecarMode mode,
      PrintStream out,
      PrintStream err)
      throws IOException {
    if (actionsDir == null || !Files.isDirectory(actionsDir)) {
      err.println("rebuild-index requires --archive or --actions");
      return 2;
    }
    LcpArchiveEngine pitr = null;
    try {
      if (snapshotsDir != null && Files.isDirectory(snapshotsDir)) {
        pitr = LcpArchiveEngine.openReadOnly(snapshotsDir, PitrConfig.defaults());
      }
      try (LcauArchiveEngine audit =
          LcauArchiveEngine.openReadOnly(actionsDir, AuditConfig.defaults(), pitr)) {
        int rebuilt = audit.rebuildSidecars(mode);
        out.printf("rebuilt=%d mode=%s%n", rebuilt, mode.configName());
        return 0;
      }
    } finally {
      if (pitr != null) {
        pitr.close();
      }
    }
  }

  private static Path resolveSnapshotsDir(Path archiveDir, Path explicit) {
    if (explicit != null) {
      return explicit;
    }
    if (archiveDir == null) {
      return null;
    }
    Path sub = archiveDir.resolve("snapshots");
    if (Files.isDirectory(sub)) {
      return sub;
    }
    if (Files.isDirectory(archiveDir.resolve("maps"))
        || Files.isDirectory(archiveDir.resolve("pool"))) {
      return archiveDir;
    }
    return null;
  }

  private static Path resolveActionsDir(Path archiveDir, Path explicit) {
    if (explicit != null) {
      return explicit;
    }
    if (archiveDir == null) {
      return null;
    }
    Path sub = archiveDir.resolve("actions");
    if (Files.isDirectory(sub)) {
      return sub;
    }
    if (Files.isDirectory(archiveDir.resolve("data"))
        || Files.isDirectory(archiveDir.resolve("zone"))) {
      return archiveDir;
    }
    return null;
  }

  private static SidecarMode parseSidecarMode(String raw) {
    String norm = raw.trim().toLowerCase(Locale.ROOT);
    return switch (norm) {
      case "bloom-full", "bloom-hot" -> SidecarMode.BLOOM_4B;
      case "exact-full" -> SidecarMode.EXACT_HASH;
      default -> SidecarMode.parse(norm);
    };
  }

  private static long parseTimeMillis(String raw) {
    if (isAllAsciiDigits(raw)) {
      return Long.parseLong(raw);
    }
    return Instant.parse(raw).toEpochMilli();
  }

  private static boolean isAllAsciiDigits(String s) {
    if (s == null || s.isEmpty()) {
      return false;
    }
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c < '0' || c > '9') {
        return false;
      }
    }
    return true;
  }

  private static int[] parseInts(String csv, int expected) {
    String[] parts = csv.split(",");
    if (parts.length != expected) {
      throw new IllegalArgumentException("Expected " + expected + " comma-separated integers");
    }
    int[] out = new int[expected];
    for (int i = 0; i < expected; i++) {
      out[i] = Integer.parseInt(parts[i].trim());
    }
    return out;
  }

  private static void printUsage(PrintStream err) {
    err.println(
        "Usage: --goldleaf-history <snapshots|checkout|verify|heal|query|export|rebuild-index> "
            + "--archive <history-dir> [--snapshots <dir>] [--actions <dir>] [--output <path>] "
            + "[--time <iso8601|ms>] [--scope world|region:rx,rz] [--format text|json|jsonl|csv] "
            + "[--mode none|bloom-full|exact-full] [--deep-decode]");
  }
}
