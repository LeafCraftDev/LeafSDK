package io.github.dailystruggle.anvil.audit;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.SidecarMode;
import io.github.dailystruggle.anvil.pitr.LcpArchiveEngine;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

/**
 * Offline {@code --goldleaf-audit} CLI supporting {@code --verify} (fail-closed nonzero exit on
 * corruption, {@code S-004}), {@code --rebuild-index} (deterministic byte-identical {@code .lcax}
 * rebuild), {@code --query} (block, actor, or radius), and {@code --export} (TSV dump)
 * ({@code goldleaf-ADR-055}, {@code AUDIT-08}).
 *
 * @governedBy goldleaf-ADR-055
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-011
 * @trace S-002
 * @trace S-004
 */
public final class LcaAuditCli {

  private LcaAuditCli() {}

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
    Path pitrDir = null;
    Path outFile = null;
    SidecarMode sidecarMode = SidecarMode.BLOOM_4B;
    String worldId = "minecraft:overworld";
    int[] blockCoords = null;
    Integer actorFilter = null;
    long minTick = Long.MIN_VALUE;
    long maxTick = Long.MAX_VALUE;

    for (int i = 0; i < args.length; i++) {
      String a = args[i];
      switch (a) {
        case "--verify", "--rebuild-index", "--query", "--export" -> mode = a;
        case "--archive" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --archive");
            return 2;
          }
          archiveDir = Path.of(args[++i]);
        }
        case "--pitr" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --pitr");
            return 2;
          }
          pitrDir = Path.of(args[++i]);
        }
        case "--out" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --out");
            return 2;
          }
          outFile = Path.of(args[++i]);
        }
        case "--mode" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --mode");
            return 2;
          }
          try {
            sidecarMode = SidecarMode.parse(args[++i]);
          } catch (IllegalArgumentException ex) {
            err.println(ex.getMessage());
            return 2;
          }
        }
        case "--world" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --world");
            return 2;
          }
          worldId = args[++i];
        }
        case "--block" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --block");
            return 2;
          }
          String[] parts = args[++i].split(",");
          if (parts.length != 3) {
            err.println("Invalid --block format (expected x,y,z)");
            return 2;
          }
          try {
            blockCoords =
                new int[] {
                  Integer.parseInt(parts[0].trim()),
                  Integer.parseInt(parts[1].trim()),
                  Integer.parseInt(parts[2].trim())
                };
          } catch (NumberFormatException ex) {
            err.println("Invalid --block coords: " + ex.getMessage());
            return 2;
          }
        }
        case "--actor" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --actor");
            return 2;
          }
          try {
            actorFilter = Integer.parseInt(args[++i]);
          } catch (NumberFormatException ex) {
            err.println("Invalid --actor: " + ex.getMessage());
            return 2;
          }
        }
        case "--from" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --from");
            return 2;
          }
          minTick = Long.parseLong(args[++i]);
        }
        case "--to" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --to");
            return 2;
          }
          maxTick = Long.parseLong(args[++i]);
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

    LcpArchiveEngine pitr = null;
    try {
      if (pitrDir != null) {
        pitr = LcpArchiveEngine.openReadOnly(pitrDir, PitrConfig.defaults());
      }
      try (LcauArchiveEngine engine =
          LcauArchiveEngine.openReadOnly(archiveDir, AuditConfig.defaults(), pitr)) {
        return switch (mode) {
          case "--verify" -> handleVerify(engine, out, err);
          case "--rebuild-index" -> {
            int count = engine.rebuildSidecars(sidecarMode);
            out.println("rebuilt sidecars=" + count + " mode=" + sidecarMode.configName());
            yield 0;
          }
          case "--query" -> handleQuery(engine, worldId, blockCoords, actorFilter, minTick, maxTick, out, err);
          case "--export" -> {
            if (outFile == null) {
              err.println("--export requires --out <file>");
              yield 2;
            }
            yield handleExport(engine, outFile, out);
          }
          default -> 2;
        };
      }
    } catch (Exception ex) {
      err.println("Audit CLI failure: " + ex.getMessage());
      return 1;
    } finally {
      if (pitr != null) {
        try {
          pitr.close();
        } catch (IOException ex) {
          err.println("Failed closing linked PITR archive: " + ex.getMessage());
        }
      }
    }
  }

  private static int handleVerify(LcauArchiveEngine engine, PrintStream out, PrintStream err)
      throws IOException {
    LcauArchiveEngine.VerifyReport report = engine.verify();
    out.println(
        "healthy="
            + report.healthy()
            + " segments="
            + report.segmentsChecked()
            + " chunks="
            + report.chunksVerified()
            + " secDedRepairs="
            + report.secDedRepairs()
            + " sidecarFaults="
            + report.sidecarFaults()
            + " faults="
            + report.faults().size());
    if (!report.healthy()) {
      for (LcauArchiveFormat.LcauFault fault : report.faults()) {
        err.println("FAULT: " + fault);
      }
      return 1;
    }
    return 0;
  }

  private static int handleQuery(
      LcauArchiveEngine engine,
      String worldId,
      int[] blockCoords,
      Integer actorFilter,
      long minTick,
      long maxTick,
      PrintStream out,
      PrintStream err)
      throws IOException {
    LcauArchiveEngine.QueryResult res;
    if (blockCoords != null) {
      res =
          engine.inspectBlock(
              worldId, blockCoords[0], blockCoords[1], blockCoords[2], minTick, maxTick, false);
    } else if (actorFilter != null) {
      res = engine.lookupActor(actorFilter, minTick, maxTick);
    } else {
      err.println("--query requires --block x,y,z or --actor <id>");
      return 2;
    }
    out.println(
        "matched="
            + res.events().size()
            + " segments="
            + res.segmentsScanned()
            + " sidecarSkips="
            + res.chunksSkippedBySidecar()
            + " fallbacks="
            + res.sidecarFallbacks());
    for (AuditEvent e : res.events()) {
      out.println(
          e.tick()
              + "\t"
              + e.worldId()
              + "\t"
              + e.x()
              + ","
              + e.y()
              + ","
              + e.z()
              + "\tactor="
              + e.actorId()
              + "\taction="
              + e.action()
              + "\t"
              + e.oldState()
              + "->"
              + e.newState());
    }
    return 0;
  }

  private static int handleExport(LcauArchiveEngine engine, Path outFile, PrintStream out)
      throws IOException {
    List<AuditEvent> all = engine.readAllEvents();
    StringBuilder sb = new StringBuilder(all.size() * 64 + 64);
    sb.append("tick\tworld\tx\ty\tz\tactor\taction\toldState\tnewState\tamount\trootCauseId\n");
    for (AuditEvent e : all) {
      sb.append(e.tick())
          .append('\t')
          .append(e.worldId())
          .append('\t')
          .append(e.x())
          .append('\t')
          .append(e.y())
          .append('\t')
          .append(e.z())
          .append('\t')
          .append(e.actorId())
          .append('\t')
          .append(e.action())
          .append('\t')
          .append(e.oldState())
          .append('\t')
          .append(e.newState())
          .append('\t')
          .append(e.amount())
          .append('\t')
          .append(e.rootCauseId())
          .append('\n');
    }
    LcpArchiveFormat.writeAtomicFile(outFile, sb.toString().getBytes(StandardCharsets.UTF_8));
    out.println("exported events=" + all.size() + " sha256=" + LcauArchiveFormat.canonicalSha256(all));
    return 0;
  }

  private static void printUsage(PrintStream err) {
    err.println(
        "Usage: --verify|--rebuild-index|--query|--export --archive <dir> [--pitr <dir>] [--mode <mode>] [--block x,y,z] [--actor <id>] [--out <file>]");
  }
}
