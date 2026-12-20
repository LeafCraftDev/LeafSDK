package io.github.dailystruggle.anvil.kinematics.lctk;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Zero-allocation read-only reader for {@code LCTK-ICD-1.0} ({@code .lctk}) clips
 * ({@code goldleaf-ADR-057} {@code LCTK-02}, {@code LCTK-05}).
 *
 * <p>Performs Extended Hamming {@code (72, 64)} {@code SEC-DED} 1-bit pointer repair on the
 * {@code "LCTK"} file header and duplicated {@code "LCDI"} directories (with automatic fallback
 * to the mirror directory on uncorrectable primary faults) and isolates single-GOP
 * {@code CRC-32C} payload corruption without affecting healthy GOPs ({@code S-004}).</p>
 *
 * @governedBy goldleaf-ADR-057
 * @governedBy goldleaf-ADR-058
 * @governedBy anvil-api-ADR-003
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-012
 * @trace S-002
 * @trace S-004
 */
public final class LctkClipReader implements AutoCloseable {

  /** Immutable clip header metadata decoded from the {@code SEC-DED}-protected {@code "LCTK"} slab. */
  public record ClipHeader(
      int formatVersion,
      LctkFormat.FidelityMode fidelityMode,
      LctkFormat.WorldMode worldMode,
      int flags32,
      int originNodeId,
      UUID clipId,
      long leaseEpoch,
      long startWallMs,
      long endWallMs,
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
      int dirSlabBytes) {}

  /** Verification summary returned by {@link #verifyAll()}. */
  public record VerifyReport(
      boolean valid,
      int headerSecDedRepairs,
      int directorySecDedRepairs,
      boolean usedMirrorDirectory,
      int healthyGops,
      List<Integer> corruptGopIndices) {}

  private final Path path;
  private final FileChannel channel;
  private final ClipHeader header;
  private final int headerSecDedRepairs;
  private final int directorySecDedRepairs;
  private final boolean usedMirrorDirectory;
  private final List<LctkClipWriter.ActorManifestEntry> actors;
  private final LctkClipWriter.WorldLinkDescriptor worldLink;
  private final byte[] bakedLcpSlabBytes;
  private final byte[] bakedLcauBlockBytes;
  private final List<LctkClipWriter.GopDirEntry> gopDirectory;
  private final List<LctkClipWriter.ChapterMarker> chapterMarkers;
  private boolean closed;

  private LctkClipReader(
      Path path,
      FileChannel channel,
      ClipHeader header,
      int headerSecDedRepairs,
      int directorySecDedRepairs,
      boolean usedMirrorDirectory,
      List<LctkClipWriter.ActorManifestEntry> actors,
      LctkClipWriter.WorldLinkDescriptor worldLink,
      byte[] bakedLcpSlabBytes,
      byte[] bakedLcauBlockBytes,
      List<LctkClipWriter.GopDirEntry> gopDirectory,
      List<LctkClipWriter.ChapterMarker> chapterMarkers) {
    this.path = path;
    this.channel = channel;
    this.header = header;
    this.headerSecDedRepairs = headerSecDedRepairs;
    this.directorySecDedRepairs = directorySecDedRepairs;
    this.usedMirrorDirectory = usedMirrorDirectory;
    this.actors = Collections.unmodifiableList(actors);
    this.worldLink = worldLink;
    this.bakedLcpSlabBytes = bakedLcpSlabBytes;
    this.bakedLcauBlockBytes = bakedLcauBlockBytes;
    this.gopDirectory = Collections.unmodifiableList(gopDirectory);
    this.chapterMarkers = Collections.unmodifiableList(chapterMarkers);
  }

  /** Opens and validates the control slabs of an {@code LCTK-ICD-1.0} clip file. */
  public static LctkClipReader open(Path path) throws IOException {
    Objects.requireNonNull(path, "path");
    FileChannel ch = FileChannel.open(path, StandardOpenOption.READ);
    try {
      byte[] headerSlab = readBytesAt(ch, 0L, LctkFormat.FILE_HEADER_TOTAL_BYTES);
      LctkFormat.SecDedDecodeResult hdrRes =
          LctkFormat.decodeAndHealSecDedSlab(headerSlab, LctkFormat.FILE_HEADER_PAYLOAD_BYTES);
      ClipHeader header = decodeHeaderPayload(hdrRes.payload());

      byte[] manifestSlab = readBytesAt(ch, header.actorManifestOffset(), header.actorManifestBytes());
      List<LctkClipWriter.ActorManifestEntry> actors = decodeActorManifestSlab(manifestSlab);

      byte[] worldSlab = readBytesAt(ch, header.worldSlabOffset(), header.worldSlabBytes());
      DecodedWorld world = decodeWorldSlab(worldSlab, header.worldMode());

      // Decode duplicated LCDI directory with automatic failover to mirror copy on uncorrectable fault.
      LctkFormat.SecDedDecodeResult dirRes;
      boolean usedMirror = false;
      try {
        byte[] primaryDir = readBytesAt(ch, header.dirPrimaryOffset(), header.dirSlabBytes());
        dirRes = LctkFormat.decodeAndHealSecDedSlab(primaryDir, header.dirPayloadLen());
      } catch (IllegalStateException primaryFault) {
        byte[] mirrorDir = readBytesAt(ch, header.dirMirrorOffset(), header.dirSlabBytes());
        dirRes = LctkFormat.decodeAndHealSecDedSlab(mirrorDir, header.dirPayloadLen());
        usedMirror = true;
      }
      DecodedDirectory dir = decodeDirectoryPayload(dirRes.payload());

      return new LctkClipReader(
          path,
          ch,
          header,
          hdrRes.singleBitRepairs(),
          dirRes.singleBitRepairs(),
          usedMirror,
          actors,
          world.link,
          world.lcpBytes,
          world.lcauBytes,
          dir.gops,
          dir.markers);
    } catch (IOException | RuntimeException e) {
      ch.close();
      throw e;
    }
  }

  public Path path() {
    return path;
  }

  public ClipHeader header() {
    return header;
  }

  public int headerSecDedRepairs() {
    return headerSecDedRepairs;
  }

  public int directorySecDedRepairs() {
    return directorySecDedRepairs;
  }

  public boolean usedMirrorDirectory() {
    return usedMirrorDirectory;
  }

  public List<LctkClipWriter.ActorManifestEntry> actors() {
    return actors;
  }

  public LctkClipWriter.WorldLinkDescriptor worldLink() {
    return worldLink;
  }

  public byte[] bakedLcpSlabBytes() {
    return bakedLcpSlabBytes == null ? null : bakedLcpSlabBytes.clone();
  }

  public byte[] bakedLcauBlockBytes() {
    return bakedLcauBlockBytes == null ? null : bakedLcauBlockBytes.clone();
  }

  public List<LctkClipWriter.GopDirEntry> gopDirectory() {
    return gopDirectory;
  }

  public List<LctkClipWriter.ChapterMarker> chapterMarkers() {
    return chapterMarkers;
  }

  public int gopCount() {
    return gopDirectory.size();
  }

  public long firstTick() {
    return gopDirectory.isEmpty() ? 0L : gopDirectory.get(0).startTick();
  }

  public long lastTick() {
    return gopDirectory.isEmpty() ? -1L : gopDirectory.get(gopDirectory.size() - 1).endTick();
  }

  /**
   * Loads GOP {@code gopIndex} directly into an off-heap Little-Endian {@link ByteBuffer} and
   * verifies its {@code CRC-32C} against both the GOP header and directory entry ({@code LCTK-02}).
   */
  public LctkOffHeapGopView openGop(int gopIndex) throws IOException {
    ensureOpen();
    if (gopIndex < 0 || gopIndex >= gopDirectory.size()) {
      throw new IndexOutOfBoundsException("gopIndex=" + gopIndex + " gopCount=" + gopDirectory.size());
    }
    LctkClipWriter.GopDirEntry entry = gopDirectory.get(gopIndex);
    ByteBuffer direct = ByteBuffer.allocateDirect(entry.byteLength()).order(ByteOrder.LITTLE_ENDIAN);
    readFullyAt(channel, direct, entry.byteOffset());
    direct.flip();
    LctkOffHeapGopView view = LctkOffHeapGopView.wrapAndVerify(direct);
    if (view.crc32c() != entry.gopCrc32c()) {
      throw new IllegalStateException(
          "Directory CRC-32C mismatch for gopIndex="
              + gopIndex
              + ": dir=0x"
              + Integer.toHexString(entry.gopCrc32c())
              + " gop=0x"
              + Integer.toHexString(view.crc32c()));
    }
    return view;
  }

  /**
   * Attempts to open GOP {@code gopIndex}, returning {@code null} instead of throwing if that
   * single GOP is corrupt (single-GOP fault quarantine, {@code LCTK-02}, {@code S-004}).
   */
  public LctkOffHeapGopView tryOpenGop(int gopIndex) throws IOException {
    try {
      return openGop(gopIndex);
    } catch (IllegalStateException corrupt) {
      return null;
    }
  }

  /** Finds the GOP index containing {@code tick} in {@code O(log N)}, or {@code -1} if out of range. */
  public int findGopIndexForTick(long tick) {
    int lo = 0;
    int hi = gopDirectory.size() - 1;
    while (lo <= hi) {
      int mid = (lo + hi) >>> 1;
      LctkClipWriter.GopDirEntry e = gopDirectory.get(mid);
      if (tick < e.startTick()) {
        hi = mid - 1;
      } else if (tick > e.endTick()) {
        lo = mid + 1;
      } else {
        return mid;
      }
    }
    return -1;
  }

  /** Verifies every GOP in the clip and returns a structured fault report. */
  public VerifyReport verifyAll() throws IOException {
    ensureOpen();
    int healthy = 0;
    List<Integer> corrupt = new ArrayList<>();
    for (int i = 0; i < gopDirectory.size(); i++) {
      if (tryOpenGop(i) != null) {
        healthy++;
      } else {
        corrupt.add(i);
      }
    }
    boolean ok = corrupt.isEmpty() && headerSecDedRepairs == 0 && directorySecDedRepairs == 0 && !usedMirrorDirectory;
    return new VerifyReport(
        ok,
        headerSecDedRepairs,
        directorySecDedRepairs,
        usedMirrorDirectory,
        healthy,
        Collections.unmodifiableList(corrupt));
  }

  /**
   * Non-mutating heal: writes a clean repaired clip containing healed header/directory metadata
   * and all verified healthy GOPs (quarantining corrupt GOPs) into {@code outputPath} without
   * modifying the source file ({@code LCTK-06}, {@code S-004}).
   */
  public VerifyReport healNonMutating(Path outputPath, boolean fsync) throws IOException {
    ensureOpen();
    Objects.requireNonNull(outputPath, "outputPath");
    LctkClipWriter.BakedArenaPayload baked =
        header.worldMode() == LctkFormat.WorldMode.BAKED_SELF_CONTAINED
            ? new LctkClipWriter.BakedArenaPayload(worldLink, bakedLcpSlabBytes, bakedLcauBlockBytes)
            : null;

    int healthy = 0;
    List<Integer> corrupt = new ArrayList<>();
    try (LctkClipWriter writer =
        LctkClipWriter.create(
            outputPath,
            header.clipId(),
            header.originNodeId(),
            header.leaseEpoch(),
            header.startWallMs(),
            header.fidelityMode(),
            header.gopTicks(),
            header.trackMask64(),
            actors,
            worldLink,
            baked)) {
      for (int i = 0; i < gopDirectory.size(); i++) {
        LctkClipWriter.GopDirEntry entry = gopDirectory.get(i);
        ByteBuffer direct = ByteBuffer.allocateDirect(entry.byteLength()).order(ByteOrder.LITTLE_ENDIAN);
        readFullyAt(channel, direct, entry.byteOffset());
        direct.flip();
        try {
          LctkOffHeapGopView view = LctkOffHeapGopView.wrapAndVerify(direct);
          if (view.crc32c() != entry.gopCrc32c()) {
            corrupt.add(i);
            continue;
          }
          writer.appendGop(direct);
          healthy++;
        } catch (IllegalStateException badGop) {
          corrupt.add(i);
        }
      }
      for (LctkClipWriter.ChapterMarker marker : chapterMarkers) {
        if (!corrupt.contains(marker.gopIndex())) {
          writer.addChapterMarker(marker);
        }
      }
      writer.finish(header.endWallMs(), fsync);
    }
    return new VerifyReport(
        corrupt.isEmpty(),
        headerSecDedRepairs,
        directorySecDedRepairs,
        usedMirrorDirectory,
        healthy,
        Collections.unmodifiableList(corrupt));
  }

  FileChannel rawChannel() {
    ensureOpen();
    return channel;
  }

  private void ensureOpen() {
    if (closed) {
      throw new IllegalStateException("LctkClipReader is closed");
    }
  }

  @Override
  public void close() throws IOException {
    if (!closed) {
      closed = true;
      channel.close();
    }
  }

  private static ClipHeader decodeHeaderPayload(byte[] payload) {
    ByteBuffer b = LctkFormat.wrapLe(payload);
    int magic = b.getInt(0);
    if (magic != LctkFormat.MAGIC_LCTK) {
      throw new IllegalStateException("Invalid LCTK file magic: 0x" + Integer.toHexString(magic));
    }
    int version = b.getShort(4) & 0xFFFF;
    if (version != LctkFormat.FORMAT_VERSION) {
      throw new IllegalStateException("Unsupported LCTK format version: " + version);
    }
    LctkFormat.FidelityMode fidelity = LctkFormat.FidelityMode.fromCode(b.get(6) & 0xFF);
    LctkFormat.WorldMode worldMode = LctkFormat.WorldMode.fromCode(b.get(7) & 0xFF);
    int flags32 = b.getInt(8);
    int originNodeId = b.getInt(12);
    UUID clipId = new UUID(b.getLong(16), b.getLong(24));
    long leaseEpoch = b.getLong(32);
    long startWallMs = b.getLong(40);
    long endWallMs = b.getLong(48);
    int gopTicks = b.getInt(56);
    LctkFormat.validateGopTicks(gopTicks);
    int actorCount = b.getInt(60);
    long trackMask64 = b.getLong(64);
    long actorManifestOffset = b.getLong(72);
    int actorManifestBytes = b.getInt(80);
    int worldSlabBytes = b.getInt(84);
    long worldSlabOffset = b.getLong(88);
    long dirPrimaryOffset = b.getLong(96);
    long dirMirrorOffset = b.getLong(104);
    int dirPayloadLen = b.getInt(112);
    int dirSlabBytes = b.getInt(116);
    return new ClipHeader(
        version,
        fidelity,
        worldMode,
        flags32,
        originNodeId,
        clipId,
        leaseEpoch,
        startWallMs,
        endWallMs,
        gopTicks,
        actorCount,
        trackMask64,
        actorManifestOffset,
        actorManifestBytes,
        worldSlabOffset,
        worldSlabBytes,
        dirPrimaryOffset,
        dirMirrorOffset,
        dirPayloadLen,
        dirSlabBytes);
  }

  private static List<LctkClipWriter.ActorManifestEntry> decodeActorManifestSlab(byte[] slab) {
    ByteBuffer b = LctkFormat.wrapLe(slab);
    int magic = b.getInt(0);
    if (magic != LctkFormat.MAGIC_LCAC) {
      throw new IllegalStateException("Invalid LCAC ActorManifest magic: 0x" + Integer.toHexString(magic));
    }
    int count = b.getInt(4);
    int payloadBytes = b.getInt(8);
    int expectedCrc = b.getInt(12);
    int actualCrc = LctkClipWriter.computeSlabCrcSkipField(slab, 12, payloadBytes);
    if (actualCrc != expectedCrc) {
      throw new IllegalStateException("LCAC ActorManifest CRC-32C mismatch");
    }
    List<LctkClipWriter.ActorManifestEntry> list = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      int off = b.getInt(16 + i * 4);
      int slotId = b.getShort(off) & 0xFFFF;
      int kind = b.getShort(off + 2) & 0xFFFF;
      UUID uuid = new UUID(b.getLong(off + 4), b.getLong(off + 12));
      int proto = b.getInt(off + 20);
      int clientFlags = b.getInt(off + 24);
      float gcd = b.getFloat(off + 28);
      int nameLen = b.getInt(off + 32);
      String name = new String(slab, off + 36, nameLen, StandardCharsets.UTF_8);
      list.add(new LctkClipWriter.ActorManifestEntry(slotId, uuid, kind, name, proto, clientFlags, gcd));
    }
    return list;
  }

  private record DecodedWorld(
      LctkClipWriter.WorldLinkDescriptor link, byte[] lcpBytes, byte[] lcauBytes) {}

  private static DecodedWorld decodeWorldSlab(byte[] slab, LctkFormat.WorldMode expectedMode) {
    ByteBuffer b = LctkFormat.wrapLe(slab);
    int magic = b.getInt(0);
    int payloadBytes = b.getInt(4);
    int expectedCrc = b.getInt(8);
    int actualCrc = LctkClipWriter.computeSlabCrcSkipField(slab, 8, payloadBytes);
    if (actualCrc != expectedCrc) {
      throw new IllegalStateException("World slab CRC-32C mismatch");
    }
    if (magic == LctkFormat.MAGIC_LCWL && expectedMode == LctkFormat.WorldMode.LINKED) {
      return new DecodedWorld(decodeWorldLinkRaw(slab, 0), null, null);
    }
    if (magic == LctkFormat.MAGIC_LCWB && expectedMode == LctkFormat.WorldMode.BAKED_SELF_CONTAINED) {
      int linkLen = b.getInt(12);
      int lcpLen = b.getInt(16);
      int lcauLen = b.getInt(20);
      byte[] linkSlab = new byte[linkLen];
      System.arraycopy(slab, 24, linkSlab, 0, linkLen);
      LctkClipWriter.WorldLinkDescriptor link = decodeWorldLinkRaw(linkSlab, 0);
      byte[] lcp = new byte[lcpLen];
      System.arraycopy(slab, 24 + linkLen, lcp, 0, lcpLen);
      byte[] lcau = new byte[lcauLen];
      System.arraycopy(slab, 24 + linkLen + lcpLen, lcau, 0, lcauLen);
      return new DecodedWorld(link, lcp, lcau);
    }
    throw new IllegalStateException(
        "World slab magic 0x" + Integer.toHexString(magic) + " does not match mode " + expectedMode);
  }

  private static LctkClipWriter.WorldLinkDescriptor decodeWorldLinkRaw(byte[] slab, int offset) {
    ByteBuffer b = LctkFormat.wrapLe(slab);
    int magic = b.getInt(offset);
    if (magic != LctkFormat.MAGIC_LCWL) {
      throw new IllegalStateException("Invalid LCWL magic: 0x" + Integer.toHexString(magic));
    }
    int minCx = b.getInt(offset + 12);
    int minCz = b.getInt(offset + 16);
    int maxCx = b.getInt(offset + 20);
    int maxCz = b.getInt(offset + 24);
    long pitrEpochId = b.getLong(offset + 28);
    long auditStartTick = b.getLong(offset + 36);
    long auditEndTick = b.getLong(offset + 44);
    long minMut = b.getLong(offset + 52);
    long maxMut = b.getLong(offset + 60);
    int worldLen = b.getInt(offset + 68);
    String worldId = new String(slab, offset + 76, worldLen, StandardCharsets.UTF_8);
    return new LctkClipWriter.WorldLinkDescriptor(
        worldId, minCx, minCz, maxCx, maxCz, pitrEpochId, auditStartTick, auditEndTick, minMut, maxMut);
  }

  private record DecodedDirectory(
      List<LctkClipWriter.GopDirEntry> gops, List<LctkClipWriter.ChapterMarker> markers) {}

  private static DecodedDirectory decodeDirectoryPayload(byte[] payload) {
    ByteBuffer b = LctkFormat.wrapLe(payload);
    int magic = b.getInt(0);
    if (magic != LctkFormat.MAGIC_LCDI) {
      throw new IllegalStateException("Invalid LCDI directory magic: 0x" + Integer.toHexString(magic));
    }
    int gopCount = b.getInt(4);
    int markerCount = b.getInt(8);
    List<LctkClipWriter.GopDirEntry> gops = new ArrayList<>(gopCount);
    int pos = 16;
    for (int i = 0; i < gopCount; i++) {
      long off = b.getLong(pos);
      int len = b.getInt(pos + 8);
      int crc = b.getInt(pos + 12);
      long startTick = b.getLong(pos + 16);
      long endTick = b.getLong(pos + 24);
      gops.add(new LctkClipWriter.GopDirEntry(off, len, startTick, endTick, crc));
      pos += 32;
    }
    List<LctkClipWriter.ChapterMarker> markers = new ArrayList<>(markerCount);
    for (int i = 0; i < markerCount; i++) {
      long tick = b.getLong(pos);
      int gopIndex = b.getShort(pos + 8) & 0xFFFF;
      int kind = b.getShort(pos + 10) & 0xFFFF;
      int actorSlot = b.getShort(pos + 12) & 0xFFFF;
      int tagId = b.getShort(pos + 14) & 0xFFFF;
      markers.add(new LctkClipWriter.ChapterMarker(tick, gopIndex, kind, actorSlot, tagId));
      pos += 16;
    }
    return new DecodedDirectory(gops, markers);
  }

  private static byte[] readBytesAt(FileChannel ch, long offset, int length) throws IOException {
    if (offset < 0L || length <= 0) {
      throw new IllegalStateException("Invalid read span offset=" + offset + " length=" + length);
    }
    byte[] out = new byte[length];
    readFullyAt(ch, ByteBuffer.wrap(out), offset);
    return out;
  }

  private static void readFullyAt(FileChannel ch, ByteBuffer dst, long position) throws IOException {
    long pos = position;
    while (dst.hasRemaining()) {
      int n = ch.read(dst, pos);
      if (n < 0) {
        throw new IllegalStateException("Unexpected EOF reading LCTK file at offset " + pos);
      }
      pos += n;
    }
  }
}
