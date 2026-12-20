package io.github.dailystruggle.anvil.kinematics.lctk;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Streaming {@code 256 B}-aligned writer for {@code LCTK-ICD-1.0} ({@code .lctk}) spatiotemporal
 * kinematic clip files ({@code goldleaf-ADR-057} {@code LCTK-01..04}).
 *
 * <p>Emits a {@code SEC-DED}-protected {@code "LCTK"} header, {@code "LCAC"} ActorManifest,
 * {@code "LCWL"} WorldLinkDescriptor (or {@code "LCWB"} BakedArena), a stream of direct-readable
 * {@code "LCGP"} off-heap GOP slabs written via {@link FileChannel} without heap staging copies,
 * and duplicated {@code SEC-DED}-protected {@code "LCDI"} tail directories, finalized atomically
 * via temporary file + rename ({@code S-002}, {@code S-004}).</p>
 *
 * @governedBy goldleaf-ADR-057
 * @governedBy goldleaf-ADR-058
 * @governedBy anvil-api-ADR-007
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-012
 * @trace S-002
 * @trace S-004
 */
public final class LctkClipWriter implements AutoCloseable {

  /** Immutable actor entry stored in the {@code "LCAC"} ActorManifest slab. */
  public record ActorManifestEntry(
      int actorSlotId,
      UUID actorUuid,
      int actorKind,
      String displayName,
      int clientProtocolVersion,
      int clientFlags,
      float sensitivityGcdFloat) {}

  /** Linked world pointer stored in {@code "LCWL"} ({@code WorldMode.LINKED}). */
  public record WorldLinkDescriptor(
      String worldId,
      int minChunkX,
      int minChunkZ,
      int maxChunkX,
      int maxChunkZ,
      long pitrEpochId,
      long auditStartTick,
      long auditEndTick,
      long minMutationSeq,
      long maxMutationSeq) {}

  /** Optional baked payload blobs stored in {@code "LCWB"} ({@code WorldMode.BAKED_SELF_CONTAINED}). */
  public record BakedArenaPayload(
      WorldLinkDescriptor worldLink, byte[] lcpSlabBytes, byte[] lcauBlockBytes) {}

  /** Directory entry for one {@code "LCGP"} GOP inside {@code "LCDI"}. */
  public record GopDirEntry(
      long byteOffset, int byteLength, long startTick, long endTick, int gopCrc32c) {}

  /** Chapter marker stored in {@code "LCDI"} ChapterIndex. */
  public record ChapterMarker(
      long tick, int gopIndex, int markerKind, int actorSlotId, int tagId) {}

  private final Path targetPath;
  private final Path tempPath;
  private final FileChannel channel;
  private final UUID clipId;
  private final int originNodeId;
  private final long leaseEpoch;
  private final long startWallMs;
  private final LctkFormat.FidelityMode fidelityMode;
  private final LctkFormat.WorldMode worldMode;
  private final int gopTicks;
  private final int actorCount;
  private final long trackMask64;
  private final long actorManifestOffset;
  private final int actorManifestBytes;
  private final long worldSlabOffset;
  private final int worldSlabBytes;
  private final List<GopDirEntry> gopEntries = new ArrayList<>();
  private final List<ChapterMarker> chapterMarkers = new ArrayList<>();
  private long endWallMs;
  private boolean finalized;
  private boolean closed;

  private LctkClipWriter(
      Path targetPath,
      Path tempPath,
      FileChannel channel,
      UUID clipId,
      int originNodeId,
      long leaseEpoch,
      long startWallMs,
      LctkFormat.FidelityMode fidelityMode,
      LctkFormat.WorldMode worldMode,
      int gopTicks,
      int actorCount,
      long trackMask64,
      long actorManifestOffset,
      int actorManifestBytes,
      long worldSlabOffset,
      int worldSlabBytes) {
    this.targetPath = targetPath;
    this.tempPath = tempPath;
    this.channel = channel;
    this.clipId = clipId;
    this.originNodeId = originNodeId;
    this.leaseEpoch = leaseEpoch;
    this.startWallMs = startWallMs;
    this.endWallMs = startWallMs;
    this.fidelityMode = fidelityMode;
    this.worldMode = worldMode;
    this.gopTicks = gopTicks;
    this.actorCount = actorCount;
    this.trackMask64 = trackMask64;
    this.actorManifestOffset = actorManifestOffset;
    this.actorManifestBytes = actorManifestBytes;
    this.worldSlabOffset = worldSlabOffset;
    this.worldSlabBytes = worldSlabBytes;
  }

  /**
   * Opens a new streaming {@code .lctk} writer targeting {@code targetPath} (written via sibling
   * {@code .tmp} file and atomically moved on {@link #finish(long, boolean)}).
   */
  public static LctkClipWriter create(
      Path targetPath,
      UUID clipId,
      int originNodeId,
      long leaseEpoch,
      long startWallMs,
      LctkFormat.FidelityMode fidelityMode,
      int gopTicks,
      long trackMask64,
      List<ActorManifestEntry> actors,
      WorldLinkDescriptor worldLink,
      BakedArenaPayload bakedArena)
      throws IOException {
    Objects.requireNonNull(targetPath, "targetPath");
    Objects.requireNonNull(clipId, "clipId");
    Objects.requireNonNull(fidelityMode, "fidelityMode");
    Objects.requireNonNull(actors, "actors");
    Objects.requireNonNull(worldLink, "worldLink");
    LctkFormat.validateGopTicks(gopTicks);

    LctkFormat.WorldMode worldMode =
        bakedArena != null ? LctkFormat.WorldMode.BAKED_SELF_CONTAINED : LctkFormat.WorldMode.LINKED;
    Path parent = targetPath.toAbsolutePath().getParent();
    if (parent != null) {
      Files.createDirectories(parent);
    }
    Path tempPath =
        targetPath.resolveSibling(targetPath.getFileName().toString() + "." + UUID.randomUUID() + ".tmp");
    FileChannel ch =
        FileChannel.open(
            tempPath,
            StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE,
            StandardOpenOption.READ);
    try {
      // Reserve 256 B file header slot at offset 0.
      writeFully(ch, ByteBuffer.allocate(LctkFormat.FILE_HEADER_TOTAL_BYTES));

      long manifestOffset = ch.position();
      byte[] manifestSlab = encodeActorManifestSlab(actors);
      writeFully(ch, ByteBuffer.wrap(manifestSlab));

      long worldOffset = ch.position();
      byte[] worldSlab =
          bakedArena != null ? encodeBakedArenaSlab(bakedArena) : encodeWorldLinkSlab(worldLink);
      writeFully(ch, ByteBuffer.wrap(worldSlab));

      return new LctkClipWriter(
          targetPath,
          tempPath,
          ch,
          clipId,
          originNodeId,
          leaseEpoch,
          startWallMs,
          fidelityMode,
          worldMode,
          gopTicks,
          actors.size(),
          trackMask64,
          manifestOffset,
          manifestSlab.length,
          worldOffset,
          worldSlab.length);
    } catch (IOException | RuntimeException e) {
      try {
        ch.close();
      } finally {
        Files.deleteIfExists(tempPath);
      }
      throw e;
    }
  }

  /**
   * Appends a pre-encoded, {@code 256 B}-aligned {@code "LCGP"} direct off-heap GOP buffer
   * directly to the channel without heap staging copies ({@code anvil-api-ADR-007}).
   */
  public GopDirEntry appendGop(ByteBuffer alignedGopSlab) throws IOException {
    ensureOpen();
    Objects.requireNonNull(alignedGopSlab, "alignedGopSlab");
    LctkOffHeapGopView verified = LctkOffHeapGopView.wrapAndVerify(alignedGopSlab);
    long offset = chPositionAligned();
    ByteBuffer dup = alignedGopSlab.duplicate();
    dup.position(0).limit(alignedGopSlab.capacity());
    writeFully(channel, dup);

    long endTick = verified.startTick() + verified.tickCount() - 1L;
    GopDirEntry entry =
        new GopDirEntry(
            offset, alignedGopSlab.capacity(), verified.startTick(), endTick, verified.crc32c());
    gopEntries.add(entry);
    return entry;
  }

  public void addChapterMarker(ChapterMarker marker) {
    ensureOpen();
    chapterMarkers.add(Objects.requireNonNull(marker, "marker"));
  }

  /**
   * Writes duplicated {@code SEC-DED}-protected {@code "LCDI"} tail directories, patches the
   * {@code SEC-DED}-protected {@code "LCTK"} header at offset {@code 0}, optionally calls
   * {@code fdatasync}, and atomically replaces {@code targetPath}.
   */
  public void finish(long endWallMs, boolean fsync) throws IOException {
    ensureOpen();
    this.endWallMs = endWallMs;

    byte[] dirPayload = encodeDirectoryPayload(gopEntries, chapterMarkers);
    byte[] dirSlab = LctkFormat.encodeSecDedSlab(dirPayload);

    long dirPrimaryOffset = chPositionAligned();
    writeFully(channel, ByteBuffer.wrap(dirSlab));
    long dirMirrorOffset = chPositionAligned();
    writeFully(channel, ByteBuffer.wrap(dirSlab));

    byte[] headerPayload =
        encodeFileHeaderPayload(
            clipId,
            originNodeId,
            leaseEpoch,
            startWallMs,
            this.endWallMs,
            fidelityMode,
            worldMode,
            gopTicks,
            actorCount,
            trackMask64,
            actorManifestOffset,
            actorManifestBytes,
            worldSlabOffset,
            worldSlabBytes,
            dirPrimaryOffset,
            dirMirrorOffset,
            dirPayload.length,
            dirSlab.length);
    byte[] headerSlab = LctkFormat.encodeSecDedSlab(headerPayload);
    channel.position(0L);
    writeFully(channel, ByteBuffer.wrap(headerSlab));

    if (fsync) {
      channel.force(false);
    }
    channel.close();
    finalized = true;
    closed = true;
    Files.move(
        tempPath,
        targetPath,
        StandardCopyOption.REPLACE_EXISTING,
        StandardCopyOption.ATOMIC_MOVE);
  }

  @Override
  public void close() throws IOException {
    if (!closed) {
      closed = true;
      try {
        channel.close();
      } finally {
        if (!finalized) {
          Files.deleteIfExists(tempPath);
        }
      }
    }
  }

  private void ensureOpen() {
    if (closed || finalized) {
      throw new IllegalStateException("LctkClipWriter is already closed or finalized");
    }
  }

  private long chPositionAligned() throws IOException {
    long pos = channel.position();
    long aligned = LctkFormat.align256(pos);
    if (aligned > pos) {
      writeFully(channel, ByteBuffer.allocate((int) (aligned - pos)));
    }
    return aligned;
  }

  private static byte[] encodeFileHeaderPayload(
      UUID clipId,
      int originNodeId,
      long leaseEpoch,
      long startWallMs,
      long endWallMs,
      LctkFormat.FidelityMode fidelityMode,
      LctkFormat.WorldMode worldMode,
      int gopTicks,
      int actorCount,
      long trackMask64,
      long actorManifestOffset,
      int actorManifestBytes,
      long worldSlabOffset,
      int worldSlabBytes,
      long dirPrimaryOffset,
      long dirMirrorOffset,
      int dirPayloadLen,
      int dirSlabBytes) {
    byte[] payload = new byte[LctkFormat.FILE_HEADER_PAYLOAD_BYTES];
    ByteBuffer b = LctkFormat.wrapLe(payload);
    b.putInt(0, LctkFormat.MAGIC_LCTK);
    b.putShort(4, (short) LctkFormat.FORMAT_VERSION);
    b.put(6, (byte) fidelityMode.code());
    b.put(7, (byte) worldMode.code());
    b.putInt(8, 0); // flags32
    b.putInt(12, originNodeId);
    b.putLong(16, clipId.getMostSignificantBits());
    b.putLong(24, clipId.getLeastSignificantBits());
    b.putLong(32, leaseEpoch);
    b.putLong(40, startWallMs);
    b.putLong(48, endWallMs);
    b.putInt(56, gopTicks);
    b.putInt(60, actorCount);
    b.putLong(64, trackMask64);
    b.putLong(72, actorManifestOffset);
    b.putInt(80, actorManifestBytes);
    b.putInt(84, worldSlabBytes);
    b.putLong(88, worldSlabOffset);
    b.putLong(96, dirPrimaryOffset);
    b.putLong(104, dirMirrorOffset);
    b.putInt(112, dirPayloadLen);
    b.putInt(116, dirSlabBytes);
    return payload;
  }

  static byte[] encodeActorManifestSlab(List<ActorManifestEntry> actors) {
    ByteArrayOutputStream out = new ByteArrayOutputStream(256);
    int count = actors.size();
    int headerBytes = 16 + count * 4;
    int alignedHeader = (headerBytes + 7) & ~7;
    for (int i = 0; i < alignedHeader; i++) {
      out.write(0);
    }

    int[] offsets = new int[count];
    for (int i = 0; i < count; i++) {
      ActorManifestEntry a = actors.get(i);
      offsets[i] = out.size();
      byte[] nameBytes = a.displayName().getBytes(StandardCharsets.UTF_8);
      int recLen = 36 + nameBytes.length;
      int padded = (recLen + 7) & ~7;
      byte[] rec = new byte[padded];
      ByteBuffer rb = LctkFormat.wrapLe(rec);
      rb.putShort(0, (short) a.actorSlotId());
      rb.putShort(2, (short) a.actorKind());
      rb.putLong(4, a.actorUuid().getMostSignificantBits());
      rb.putLong(12, a.actorUuid().getLeastSignificantBits());
      rb.putInt(20, a.clientProtocolVersion());
      rb.putInt(24, a.clientFlags());
      rb.putFloat(28, a.sensitivityGcdFloat());
      rb.putInt(32, nameBytes.length);
      rb.put(36, nameBytes);
      out.write(rec, 0, rec.length);
    }

    int payloadBytes = out.size();
    int totalAligned = LctkFormat.align256(payloadBytes);
    byte[] slab = new byte[totalAligned];
    byte[] raw = out.toByteArray();
    System.arraycopy(raw, 0, slab, 0, raw.length);
    ByteBuffer b = LctkFormat.wrapLe(slab);
    b.putInt(0, LctkFormat.MAGIC_LCAC);
    b.putInt(4, count);
    b.putInt(8, payloadBytes);
    b.putInt(12, 0); // CRC placeholder
    for (int i = 0; i < count; i++) {
      b.putInt(16 + i * 4, offsets[i]);
    }
    int crc = computeSlabCrcSkipField(slab, 12, payloadBytes);
    b.putInt(12, crc);
    return slab;
  }

  static byte[] encodeWorldLinkSlab(WorldLinkDescriptor link) {
    byte[] worldBytes = link.worldId().getBytes(StandardCharsets.UTF_8);
    int payloadBytes = 76 + worldBytes.length;
    int aligned = LctkFormat.align256(payloadBytes);
    byte[] slab = new byte[aligned];
    ByteBuffer b = LctkFormat.wrapLe(slab);
    b.putInt(0, LctkFormat.MAGIC_LCWL);
    b.putInt(4, payloadBytes);
    b.putInt(8, 0); // CRC placeholder
    b.putInt(12, link.minChunkX());
    b.putInt(16, link.minChunkZ());
    b.putInt(20, link.maxChunkX());
    b.putInt(24, link.maxChunkZ());
    b.putLong(28, link.pitrEpochId());
    b.putLong(36, link.auditStartTick());
    b.putLong(44, link.auditEndTick());
    b.putLong(52, link.minMutationSeq());
    b.putLong(60, link.maxMutationSeq());
    b.putInt(68, worldBytes.length);
    b.putInt(72, 0);
    b.put(76, worldBytes);
    b.putInt(8, computeSlabCrcSkipField(slab, 8, payloadBytes));
    return slab;
  }

  static byte[] encodeBakedArenaSlab(BakedArenaPayload baked) {
    byte[] linkSlab = encodeWorldLinkSlab(baked.worldLink());
    byte[] lcp = baked.lcpSlabBytes() != null ? baked.lcpSlabBytes() : new byte[0];
    byte[] lcau = baked.lcauBlockBytes() != null ? baked.lcauBlockBytes() : new byte[0];
    if (lcp.length > 0) {
      LctkFormat.assertNoForbiddenSolidMagic(lcp);
    }
    if (lcau.length > 0) {
      LctkFormat.assertNoForbiddenSolidMagic(lcau);
    }
    int payloadBytes = 24 + linkSlab.length + lcp.length + lcau.length;
    int aligned = LctkFormat.align256(payloadBytes);
    byte[] slab = new byte[aligned];
    ByteBuffer b = LctkFormat.wrapLe(slab);
    b.putInt(0, LctkFormat.MAGIC_LCWB);
    b.putInt(4, payloadBytes);
    b.putInt(8, 0); // CRC placeholder
    b.putInt(12, linkSlab.length);
    b.putInt(16, lcp.length);
    b.putInt(20, lcau.length);
    b.put(24, linkSlab);
    b.put(24 + linkSlab.length, lcp);
    b.put(24 + linkSlab.length + lcp.length, lcau);
    b.putInt(8, computeSlabCrcSkipField(slab, 8, payloadBytes));
    return slab;
  }

  private static byte[] encodeDirectoryPayload(
      List<GopDirEntry> gops, List<ChapterMarker> markers) {
    int rawLen = 16 + gops.size() * 32 + markers.size() * 16;
    int payloadLen = (rawLen + 7) & ~7; // multiple of 8 for (72, 64) SEC-DED
    byte[] payload = new byte[payloadLen];
    ByteBuffer b = LctkFormat.wrapLe(payload);
    b.putInt(0, LctkFormat.MAGIC_LCDI);
    b.putInt(4, gops.size());
    b.putInt(8, markers.size());
    b.putInt(12, 0);
    int pos = 16;
    for (GopDirEntry g : gops) {
      b.putLong(pos, g.byteOffset());
      b.putInt(pos + 8, g.byteLength());
      b.putInt(pos + 12, g.gopCrc32c());
      b.putLong(pos + 16, g.startTick());
      b.putLong(pos + 24, g.endTick());
      pos += 32;
    }
    for (ChapterMarker m : markers) {
      b.putLong(pos, m.tick());
      b.putShort(pos + 8, (short) m.gopIndex());
      b.putShort(pos + 10, (short) m.markerKind());
      b.putShort(pos + 12, (short) m.actorSlotId());
      b.putShort(pos + 14, (short) m.tagId());
      pos += 16;
    }
    return payload;
  }

  static int computeSlabCrcSkipField(byte[] slab, int crcOffset, int payloadBytes) {
    java.util.zip.CRC32C crc = new java.util.zip.CRC32C();
    crc.update(slab, 0, crcOffset);
    crc.update(slab, crcOffset + 4, payloadBytes - (crcOffset + 4));
    return (int) crc.getValue();
  }

  static void writeFully(FileChannel ch, ByteBuffer src) throws IOException {
    while (src.hasRemaining()) {
      ch.write(src);
    }
  }
}
