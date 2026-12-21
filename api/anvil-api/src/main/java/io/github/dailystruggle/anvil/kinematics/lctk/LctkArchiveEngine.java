package io.github.dailystruggle.anvil.kinematics.lctk;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;

/**
 * Pure-Java 17 {@code LCTK-ICD-1.0} clip archive engine shared by standalone
 * {@code GoldLeafClipArchiveService} and clustered {@code DaemonClipArchiver}
 * ({@code goldleaf-ADR-057} {@code LCTK-03..06}, {@code REQ-GL-STOR-012}, {@code ADR-115}).
 *
 * <p>Provides atomic off-tick {@code .lctk} clip creation from pre-encoded {@code 256 B}-aligned
 * off-heap {@code "LCGP"} GOP slabs, verbatim zero-copy {@code bake-on-pin} via
 * {@link LctkClipBaker}, {@code O(1)} clip unlinking, retention/disk-cap sweeping, and fail-closed
 * archive verification ({@code S-002}, {@code S-004}, {@code S-005}).</p>
 *
 * @governedBy goldleaf-ADR-057
 * @governedBy anvil-api-ADR-007
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-012
 * @trace S-002
 * @trace S-004
 * @trace S-005
 */
public final class LctkArchiveEngine implements AutoCloseable {

  private static final long MILLIS_PER_DAY = 86_400_000L;

  /** Read-only metadata descriptor for an archived {@code .lctk} clip on disk. */
  public record ClipMetadata(
      UUID clipId,
      Path path,
      boolean pinned,
      long sizeBytes,
      long startWallMs,
      long endWallMs,
      LctkFormat.FidelityMode fidelityMode,
      LctkFormat.WorldMode worldMode,
      int gopCount,
      int actorCount) {}

  /** Outcome of a retention and disk-cap sweep. */
  public record RetentionReport(int expiredDeleted, int capEvicted, long remainingBytes) {}

  /** Summary of verifying all {@code .lctk} clips under {@link #archiveRoot()}. */
  public record VerifySummary(
      int totalFiles, int validFiles, int corruptFiles, List<String> corruptFileNames) {}

  private final Path archiveRoot;
  private final AtomicBoolean closed = new AtomicBoolean();

  public LctkArchiveEngine(Path archiveRoot) throws IOException {
    this.archiveRoot = Objects.requireNonNull(archiveRoot, "archiveRoot").toAbsolutePath().normalize();
    Files.createDirectories(this.archiveRoot);
  }

  public Path archiveRoot() {
    return archiveRoot;
  }

  public Path clipPathFor(UUID clipId) {
    return archiveRoot.resolve(Objects.requireNonNull(clipId, "clipId") + ".lctk");
  }

  public Path pinMarkerFor(UUID clipId) {
    return archiveRoot.resolve(Objects.requireNonNull(clipId, "clipId") + ".pin");
  }

  /**
   * Writes a complete {@code .lctk} clip atomically from pre-encoded {@code 256 B}-aligned
   * {@code "LCGP"} GOP buffers into {@code <archiveRoot>/<clipId>.lctk}.
   */
  public Path writeClip(
      UUID clipId,
      int originNodeId,
      long leaseEpoch,
      long startWallMs,
      long endWallMs,
      LctkFormat.FidelityMode fidelityMode,
      int gopTicks,
      long trackMask64,
      List<LctkClipWriter.ActorManifestEntry> actors,
      LctkClipWriter.WorldLinkDescriptor worldLink,
      List<ByteBuffer> alignedGops,
      List<LctkClipWriter.ChapterMarker> markers,
      boolean fsync)
      throws IOException {
    ensureOpen();
    Objects.requireNonNull(clipId, "clipId");
    Objects.requireNonNull(alignedGops, "alignedGops");
    Path target = clipPathFor(clipId);
    Path temp = archiveRoot.resolve(clipId + ".lctk.tmp");
    try {
      try (LctkClipWriter writer =
          LctkClipWriter.create(
              temp,
              clipId,
              originNodeId,
              leaseEpoch,
              startWallMs,
              fidelityMode,
              gopTicks,
              trackMask64,
              actors,
              worldLink,
              null)) {
        for (ByteBuffer gop : alignedGops) {
          writer.appendGop(gop);
        }
        if (markers != null) {
          for (LctkClipWriter.ChapterMarker marker : markers) {
            writer.addChapterMarker(marker);
          }
        }
        writer.finish(endWallMs, fsync);
      }
      Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
      return target;
    } catch (IOException | RuntimeException ex) {
      try {
        Files.deleteIfExists(temp);
      } catch (IOException suppressed) {
        ex.addSuppressed(suppressed);
      }
      throw ex;
    }
  }

  /**
   * Pins {@code clipId} and optionally runs verbatim zero-copy {@code bake-on-pin}
   * ({@code LCTK-04}) when {@code lcpSlabBytes} or {@code lcauBlockBytes} are supplied.
   */
  public Path pinAndBake(
      UUID clipId, byte[] lcpSlabBytes, byte[] lcauBlockBytes, boolean fsync)
      throws IOException {
    ensureOpen();
    Path clipPath = clipPathFor(clipId);
    if (!Files.isRegularFile(clipPath)) {
      throw new IllegalArgumentException("Unknown clipId: " + clipId);
    }
    if ((lcpSlabBytes != null && lcpSlabBytes.length > 0)
        || (lcauBlockBytes != null && lcauBlockBytes.length > 0)) {
      Path bakedTemp = archiveRoot.resolve(clipId + ".baked.lctk");
      try {
        LctkClipBaker.bakeToFile(clipPath, bakedTemp, lcpSlabBytes, lcauBlockBytes, fsync);
        Files.move(
            bakedTemp, clipPath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
      } catch (IOException | RuntimeException ex) {
        try {
          Files.deleteIfExists(bakedTemp);
        } catch (IOException suppressed) {
          ex.addSuppressed(suppressed);
        }
        throw ex;
      }
    }
    Path pinMarker = pinMarkerFor(clipId);
    if (!Files.exists(pinMarker)) {
      Files.writeString(pinMarker, "pinned\n");
    }
    return clipPath;
  }

  public boolean unpin(UUID clipId) throws IOException {
    ensureOpen();
    return Files.deleteIfExists(pinMarkerFor(clipId));
  }

  public boolean isPinned(UUID clipId) {
    return Files.exists(pinMarkerFor(clipId));
  }

  public boolean purge(UUID clipId) throws IOException {
    ensureOpen();
    Files.deleteIfExists(pinMarkerFor(clipId));
    return Files.deleteIfExists(clipPathFor(clipId));
  }

  /** Opens an existing clip for zero-decode direct reading ({@code LCTK-02}). */
  public LctkClipReader openClip(UUID clipId) throws IOException {
    ensureOpen();
    Path clipPath = clipPathFor(clipId);
    if (!Files.isRegularFile(clipPath)) {
      throw new IllegalArgumentException("Unknown clipId: " + clipId);
    }
    return LctkClipReader.open(clipPath);
  }

  /** Lists all healthy {@code .lctk} clips under {@link #archiveRoot()} ordered by {@code endWallMs}. */
  public List<ClipMetadata> listClips() throws IOException {
    ensureOpen();
    List<ClipMetadata> out = new ArrayList<>();
    try (Stream<Path> walk = Files.list(archiveRoot)) {
      List<Path> files =
          walk.filter(p -> p.getFileName().toString().endsWith(".lctk"))
              .sorted(Comparator.comparing(p -> p.getFileName().toString()))
              .toList();
      for (Path file : files) {
        try (LctkClipReader reader = LctkClipReader.open(file)) {
          LctkClipReader.ClipHeader hdr = reader.header();
          out.add(
              new ClipMetadata(
                  hdr.clipId(),
                  file,
                  isPinned(hdr.clipId()),
                  Files.size(file),
                  hdr.startWallMs(),
                  hdr.endWallMs(),
                  hdr.fidelityMode(),
                  hdr.worldMode(),
                  reader.gopCount(),
                  hdr.actorCount()));
        } catch (IOException | IllegalStateException ignoredCorrupt) {
          // Corrupt files are surfaced by verifyAll() and offline heal (S-004).
        }
      }
    }
    out.sort(Comparator.comparingLong(ClipMetadata::endWallMs));
    return out;
  }

  /** Verifies every {@code .lctk} file in {@link #archiveRoot()} fail-closed ({@code S-004}). */
  public VerifySummary verifyAll() throws IOException {
    ensureOpen();
    int total = 0;
    int valid = 0;
    int corrupt = 0;
    List<String> corruptNames = new ArrayList<>();
    try (Stream<Path> walk = Files.list(archiveRoot)) {
      List<Path> files =
          walk.filter(p -> p.getFileName().toString().endsWith(".lctk"))
              .sorted(Comparator.comparing(p -> p.getFileName().toString()))
              .toList();
      for (Path file : files) {
        total++;
        try (LctkClipReader reader = LctkClipReader.open(file)) {
          if (reader.verifyAll().valid()) {
            valid++;
          } else {
            corrupt++;
            corruptNames.add(file.getFileName().toString());
          }
        } catch (IOException | IllegalStateException ex) {
          corrupt++;
          corruptNames.add(file.getFileName().toString());
        }
      }
    }
    return new VerifySummary(total, valid, corrupt, List.copyOf(corruptNames));
  }

  /**
   * Unlinks expired clips in {@code O(1)} per clip and evicts oldest unpinned clips when total
   * bytes exceed {@code maxArchiveBytes} ({@code LCTK-03}).
   */
  public RetentionReport enforceRetentionAndCap(
      long nowWallMs, int retentionDays, int pinnedRetentionDays, long maxArchiveBytes)
      throws IOException {
    ensureOpen();
    if (retentionDays < 1 || pinnedRetentionDays < 1 || maxArchiveBytes < 1024L) {
      throw new IllegalArgumentException("Invalid retention/cap bounds");
    }
    long autoCutoff = nowWallMs - retentionDays * MILLIS_PER_DAY;
    long pinnedCutoff = nowWallMs - pinnedRetentionDays * MILLIS_PER_DAY;

    int expired = 0;
    int evicted = 0;
    List<ClipMetadata> survivingUnpinned = new ArrayList<>();
    long totalBytes = 0L;

    for (ClipMetadata clip : listClips()) {
      long cutoff = clip.pinned() ? pinnedCutoff : autoCutoff;
      if (clip.endWallMs() < cutoff) {
        purge(clip.clipId());
        expired++;
        continue;
      }
      totalBytes += clip.sizeBytes();
      if (!clip.pinned()) {
        survivingUnpinned.add(clip);
      }
    }

    for (ClipMetadata unpinned : survivingUnpinned) {
      if (totalBytes <= maxArchiveBytes) {
        break;
      }
      purge(unpinned.clipId());
      totalBytes -= unpinned.sizeBytes();
      evicted++;
    }
    return new RetentionReport(expired, evicted, Math.max(0L, totalBytes));
  }

  private void ensureOpen() {
    if (closed.get()) {
      throw new IllegalStateException("LctkArchiveEngine is closed");
    }
  }

  @Override
  public void close() {
    closed.set(true);
  }
}
