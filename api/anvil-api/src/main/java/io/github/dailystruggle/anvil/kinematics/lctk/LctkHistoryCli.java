package io.github.dailystruggle.anvil.kinematics.lctk;

import io.github.dailystruggle.anvil.kinematics.KinematicFrameCursor;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

/**
 * Offline {@code --goldleaf-history clips ...} CLI handler for {@code LCTK-ICD-1.0} archives
 * ({@code goldleaf-ADR-057} {@code LCTK-06}): {@code list}, {@code inspect}, {@code verify}
 * (nonzero exit on any fault, {@code S-004}), {@code bake}, {@code heal} (non-mutating
 * single-GOP quarantine), and {@code export [--format jsonl|csv] [--anonymize]}.
 *
 * @governedBy goldleaf-ADR-057
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-012
 * @trace S-004
 */
public final class LctkHistoryCli {

  private LctkHistoryCli() {}

  /** Executes {@code --goldleaf-history clips ...} arguments returning {@code 0}, {@code 1}, or {@code 2}. */
  public static int run(String[] args, PrintStream out, PrintStream err) {
    if (args == null || args.length == 0) {
      printUsage(err);
      return 2;
    }
    String sub = args[0].toLowerCase(Locale.ROOT);
    Path target = null;
    Path output = null;
    Path lcpPath = null;
    Path lcauPath = null;
    String format = "jsonl";
    boolean anonymize = false;

    for (int i = 1; i < args.length; i++) {
      String tok = args[i];
      switch (tok) {
        case "--dir", "--clip", "--archive" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for " + tok);
            return 2;
          }
          target = Path.of(args[++i]);
        }
        case "--output", "--out" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for " + tok);
            return 2;
          }
          output = Path.of(args[++i]);
        }
        case "--lcp" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --lcp");
            return 2;
          }
          lcpPath = Path.of(args[++i]);
        }
        case "--lcau" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --lcau");
            return 2;
          }
          lcauPath = Path.of(args[++i]);
        }
        case "--format" -> {
          if (i + 1 >= args.length) {
            err.println("Missing value for --format");
            return 2;
          }
          format = args[++i].toLowerCase(Locale.ROOT);
        }
        case "--anonymize" -> anonymize = true;
        default -> {
          if (tok.startsWith("--")) {
            err.println("Unknown clips option: " + tok);
            return 2;
          }
          if (target == null) {
            target = Path.of(tok);
          } else {
            err.println("Unexpected positional argument: " + tok);
            return 2;
          }
        }
      }
    }

    try {
      return switch (sub) {
        case "list" -> runList(target, out, err);
        case "inspect" -> runInspect(target, out, err);
        case "verify" -> runVerify(target, out, err);
        case "bake" -> runBake(target, output, lcpPath, lcauPath, out, err);
        case "heal" -> runHeal(target, output, out, err);
        case "export" -> runExport(target, output, format, anonymize, out, err);
        default -> {
          err.println("Unknown clips subcommand: " + sub);
          printUsage(err);
          yield 2;
        }
      };
    } catch (IOException | RuntimeException ex) {
      err.println("Clips CLI failed: " + ex.getMessage());
      return 1;
    }
  }

  private static int runList(Path dir, PrintStream out, PrintStream err) throws IOException {
    if (dir == null || !Files.isDirectory(dir)) {
      err.println("Missing clips directory (--dir <path>)");
      return 2;
    }
    List<Path> files = new ArrayList<>();
    try (Stream<Path> walk = Files.list(dir)) {
      walk.filter(p -> p.getFileName().toString().endsWith(".lctk"))
          .sorted(Comparator.comparing(p -> p.getFileName().toString()))
          .forEach(files::add);
    }
    for (Path file : files) {
      try (LctkClipReader reader = LctkClipReader.open(file)) {
        LctkClipReader.ClipHeader h = reader.header();
        out.printf(
            Locale.ROOT,
            "%s clipId=%s fidelity=%s worldMode=%s gops=%d actors=%d ticks=[%d..%d]%n",
            file.getFileName(),
            h.clipId(),
            h.fidelityMode(),
            h.worldMode(),
            reader.gopCount(),
            h.actorCount(),
            reader.firstTick(),
            reader.lastTick());
      }
    }
    return 0;
  }

  private static int runInspect(Path clipPath, PrintStream out, PrintStream err)
      throws IOException {
    if (clipPath == null || !Files.isRegularFile(clipPath)) {
      err.println("Missing clip file path");
      return 2;
    }
    try (LctkClipReader reader = LctkClipReader.open(clipPath)) {
      LctkClipReader.ClipHeader h = reader.header();
      out.printf(
          Locale.ROOT,
          "clipId=%s version=%d fidelity=%s worldMode=%s gopTicks=%d gops=%d actors=%d markers=%d%n",
          h.clipId(),
          h.formatVersion(),
          h.fidelityMode(),
          h.worldMode(),
          h.gopTicks(),
          reader.gopCount(),
          h.actorCount(),
          reader.chapterMarkers().size());
      LctkClipWriter.WorldLinkDescriptor wl = reader.worldLink();
      out.printf(
          Locale.ROOT,
          "world=%s chunks=[%d,%d..%d,%d] pitrEpoch=%d auditTicks=[%d..%d]%n",
          wl.worldId(),
          wl.minChunkX(),
          wl.minChunkZ(),
          wl.maxChunkX(),
          wl.maxChunkZ(),
          wl.pitrEpochId(),
          wl.auditStartTick(),
          wl.auditEndTick());
      for (LctkClipWriter.ActorManifestEntry a : reader.actors()) {
        out.printf(
            Locale.ROOT,
            "actor slot=%d uuid=%s name=%s kind=%d proto=%d flags=0x%x gcd=%f%n",
            a.actorSlotId(),
            a.actorUuid(),
            a.displayName(),
            a.actorKind(),
            a.clientProtocolVersion(),
            a.clientFlags(),
            a.sensitivityGcdFloat());
      }
    }
    return 0;
  }

  private static int runVerify(Path clipPath, PrintStream out, PrintStream err) throws IOException {
    if (clipPath == null || !Files.isRegularFile(clipPath)) {
      err.println("Missing clip file path");
      return 2;
    }
    try (LctkClipReader reader = LctkClipReader.open(clipPath)) {
      LctkClipReader.VerifyReport report = reader.verifyAll();
      out.printf(
          Locale.ROOT,
          "verify=%s healthyGops=%d corruptGops=%s headerRepairs=%d dirRepairs=%d usedMirrorDir=%s%n",
          report.valid() ? "OK" : "FAULT",
          report.healthyGops(),
          report.corruptGopIndices(),
          report.headerSecDedRepairs(),
          report.directorySecDedRepairs(),
          report.usedMirrorDirectory());
      return report.valid() ? 0 : 1;
    }
  }

  private static int runBake(
      Path clipPath,
      Path outputPath,
      Path lcpPath,
      Path lcauPath,
      PrintStream out,
      PrintStream err)
      throws IOException {
    if (clipPath == null || !Files.isRegularFile(clipPath) || outputPath == null) {
      err.println("Usage: clips bake <clip.lctk> --output <baked.lctk> [--lcp <file>] [--lcau <file>]");
      return 2;
    }
    byte[] lcp = lcpPath != null ? Files.readAllBytes(lcpPath) : new byte[0];
    byte[] lcau = lcauPath != null ? Files.readAllBytes(lcauPath) : new byte[0];
    int gops = LctkClipBaker.bakeToFile(clipPath, outputPath, lcp, lcau, true);
    out.printf(
        Locale.ROOT,
        "baked=%s gops=%d lcpBytes=%d lcauBytes=%d%n",
        outputPath,
        gops,
        lcp.length,
        lcau.length);
    return 0;
  }

  private static int runHeal(Path clipPath, Path outputPath, PrintStream out, PrintStream err)
      throws IOException {
    if (clipPath == null || !Files.isRegularFile(clipPath) || outputPath == null) {
      err.println("Usage: clips heal <clip.lctk> --output <healed.lctk>");
      return 2;
    }
    try (LctkClipReader reader = LctkClipReader.open(clipPath)) {
      LctkClipReader.VerifyReport report = reader.healNonMutating(outputPath, true);
      out.printf(
          Locale.ROOT,
          "healed=%s healthyGops=%d quarantinedGops=%s headerRepairs=%d dirRepairs=%d%n",
          outputPath,
          report.healthyGops(),
          report.corruptGopIndices(),
          report.headerSecDedRepairs(),
          report.directorySecDedRepairs());
      return 0;
    }
  }

  private static int runExport(
      Path clipPath,
      Path outputPath,
      String format,
      boolean anonymize,
      PrintStream out,
      PrintStream err)
      throws IOException {
    if (clipPath == null || !Files.isRegularFile(clipPath)) {
      err.println("Missing clip file path");
      return 2;
    }
    if (!"jsonl".equals(format) && !"csv".equals(format)) {
      err.println("Unsupported export format: " + format + " (expected jsonl or csv)");
      return 2;
    }
    PrintStream sink = out;
    PrintStream owned = null;
    if (outputPath != null) {
      Path parent = outputPath.toAbsolutePath().getParent();
      if (parent != null) {
        Files.createDirectories(parent);
      }
      owned =
          new PrintStream(
              new BufferedOutputStream(Files.newOutputStream(outputPath)),
              false,
              StandardCharsets.UTF_8);
      sink = owned;
    }
    try (LctkClipReader reader = LctkClipReader.open(clipPath)) {
      List<LctkClipWriter.ActorManifestEntry> actors = reader.actors();
      if ("csv".equals(format)) {
        sink.println("tick,actorSlot,actorId,actorName,x,y,z,yaw,pitch,arrivalNs");
      }
      KinematicFrameCursor cursor = new KinematicFrameCursor();
      for (int g = 0; g < reader.gopCount(); g++) {
        LctkOffHeapGopView gop = reader.tryOpenGop(g);
        if (gop == null) {
          continue;
        }
        for (int t = 0; t < gop.tickCount(); t++) {
          for (int a = 0; a < gop.actorCount(); a++) {
            gop.readActorFrameAt(a, t, cursor);
            LctkClipWriter.ActorManifestEntry meta = actors.get(a);
            String actorId = anonymize ? ("anon-" + meta.actorSlotId()) : meta.actorUuid().toString();
            String actorName = anonymize ? ("Actor_" + meta.actorSlotId()) : meta.displayName();
            if ("csv".equals(format)) {
              sink.printf(
                  Locale.ROOT,
                  "%d,%d,%s,%s,%.6f,%.6f,%.6f,%.6f,%.6f,%d%n",
                  cursor.serverTick,
                  cursor.actorSlotId,
                  actorId,
                  actorName,
                  cursor.x,
                  cursor.y,
                  cursor.z,
                  cursor.yaw,
                  cursor.pitch,
                  cursor.arrivalNanoTime);
            } else {
              sink.printf(
                  Locale.ROOT,
                  "{\"tick\":%d,\"actorSlot\":%d,\"actorId\":\"%s\",\"actorName\":\"%s\",\"x\":%.6f,\"y\":%.6f,\"z\":%.6f,\"yaw\":%.6f,\"pitch\":%.6f,\"arrivalNs\":%d}%n",
                  cursor.serverTick,
                  cursor.actorSlotId,
                  actorId,
                  actorName,
                  cursor.x,
                  cursor.y,
                  cursor.z,
                  cursor.yaw,
                  cursor.pitch,
                  cursor.arrivalNanoTime);
            }
          }
        }
      }
      sink.flush();
    } finally {
      if (owned != null) {
        owned.close();
      }
    }
    return 0;
  }

  private static void printUsage(PrintStream err) {
    err.println(
        "Usage: --goldleaf-history clips <list|inspect|verify|bake|heal|export> [options]");
  }
}
