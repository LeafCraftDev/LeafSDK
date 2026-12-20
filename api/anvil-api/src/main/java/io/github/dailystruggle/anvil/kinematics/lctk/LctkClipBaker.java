package io.github.dailystruggle.anvil.kinematics.lctk;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Verbatim zero-copy {@code bake-on-pin} converter producing portable
 * {@link LctkFormat.WorldMode#BAKED_SELF_CONTAINED} {@code .lctk} clips from pointer-linked
 * {@link LctkFormat.WorldMode#LINKED} clips ({@code goldleaf-ADR-057} {@code LCTK-04},
 * {@code anvil-api-ADR-007}).
 *
 * <p>Copies verified {@code .lcp} {@code "LCPB"} slabs and {@code [t_start, t_end]} {@code LCAU}
 * sub-blocks verbatim into the {@code "LCWB"} BakedArena slab and transfers every verified
 * {@code "LCGP"} GOP slab directly off-heap without re-encoding or solid compression.</p>
 *
 * @governedBy goldleaf-ADR-057
 * @governedBy anvil-api-ADR-007
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-012
 * @trace S-002
 * @trace S-004
 */
public final class LctkClipBaker {

  /** Maximum allowed baked arena chunk radius ({@code LCTK-04}, {@code [1, 8]}). */
  public static final int MIN_BAKE_CHUNK_RADIUS = 1;

  public static final int MAX_BAKE_CHUNK_RADIUS = 8;
  public static final int DEFAULT_BAKE_CHUNK_RADIUS = 3;

  private LctkClipBaker() {}

  /** Validates {@code max-bake-chunk-radius} fail-closed within {@code [1, 8]} ({@code S-004}). */
  public static void validateBakeChunkRadius(int radius) {
    if (radius < MIN_BAKE_CHUNK_RADIUS || radius > MAX_BAKE_CHUNK_RADIUS) {
      throw new IllegalArgumentException(
          "max-bake-chunk-radius must be in ["
              + MIN_BAKE_CHUNK_RADIUS
              + ", "
              + MAX_BAKE_CHUNK_RADIUS
              + "], got "
              + radius);
    }
  }

  /**
   * Bakes {@code sourceClip} together with verified {@code lcpSlabBytes} and
   * {@code lcauBlockBytes} into a portable {@code BAKED_SELF_CONTAINED} clip at
   * {@code bakedTarget}.
   *
   * @return number of healthy GOP slabs transferred verbatim
   */
  public static int bakeToFile(
      Path sourceClip,
      Path bakedTarget,
      byte[] lcpSlabBytes,
      byte[] lcauBlockBytes,
      boolean fsync)
      throws IOException {
    Objects.requireNonNull(sourceClip, "sourceClip");
    Objects.requireNonNull(bakedTarget, "bakedTarget");
    if (lcpSlabBytes != null && lcpSlabBytes.length > 0) {
      LctkFormat.assertNoForbiddenSolidMagic(lcpSlabBytes);
    }
    if (lcauBlockBytes != null && lcauBlockBytes.length > 0) {
      LctkFormat.assertNoForbiddenSolidMagic(lcauBlockBytes);
    }

    try (LctkClipReader reader = LctkClipReader.open(sourceClip)) {
      LctkClipReader.ClipHeader hdr = reader.header();
      LctkClipWriter.BakedArenaPayload baked =
          new LctkClipWriter.BakedArenaPayload(reader.worldLink(), lcpSlabBytes, lcauBlockBytes);

      int copiedGops = 0;
      FileChannel srcChannel = reader.rawChannel();
      try (LctkClipWriter writer =
          LctkClipWriter.create(
              bakedTarget,
              hdr.clipId(),
              hdr.originNodeId(),
              hdr.leaseEpoch(),
              hdr.startWallMs(),
              hdr.fidelityMode(),
              hdr.gopTicks(),
              hdr.trackMask64(),
              reader.actors(),
              reader.worldLink(),
              baked)) {
        for (LctkClipWriter.GopDirEntry gop : reader.gopDirectory()) {
          ByteBuffer direct = ByteBuffer.allocateDirect(gop.byteLength()).order(ByteOrder.LITTLE_ENDIAN);
          long pos = gop.byteOffset();
          while (direct.hasRemaining()) {
            int n = srcChannel.read(direct, pos);
            if (n < 0) {
              throw new IllegalStateException("Unexpected EOF transferring GOP at offset " + pos);
            }
            pos += n;
          }
          direct.flip();
          writer.appendGop(direct);
          copiedGops++;
        }
        for (LctkClipWriter.ChapterMarker marker : reader.chapterMarkers()) {
          writer.addChapterMarker(marker);
        }
        writer.finish(hdr.endWallMs(), fsync);
      }
      return copiedGops;
    }
  }
}
