package io.github.dailystruggle.anvil.substrate;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Shared Tier 0 immutable monotonic {@code worldUuid <-> uint16 worldSlot} registry persisted as an
 * A/B duplicated mirror with Extended Hamming {@code (72, 64)} {@code SEC-DED} and hardware
 * {@code CRC-32C} ({@code history/world-registry.meta}, magic {@code "LCWR"},
 * {@code SUBSTRATE-ICD-1.0} section 5.1).
 *
 * <p>Slots {@code 0} and {@code 65535} are reserved fail-closed. Deleted worlds are tombstoned and
 * their {@code uint16} slots are never recycled ({@code PITR-02}, {@code S-004}).</p>
 *
 * @governedBy anvil-api-ADR-009
 * @governedBy goldleaf-ADR-058
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-010
 * @trace S-004
 */
public final class LeafWorldRegistry {

  /** Maximum valid world slot ID ({@code 0} and {@code 65535} reserved fail-closed). */
  public static final int MAX_WORLD_SLOT = 65534;

  private static final int FLAG_TOMBSTONED = 0x01;

  /** Immutable registry entry for one world slot. */
  public record WorldEntry(int worldSlot, UUID worldUuid, String worldKey, boolean tombstoned) {
    public WorldEntry {
      if (worldSlot < 1 || worldSlot > MAX_WORLD_SLOT) {
        throw new IllegalArgumentException("worldSlot out of range [1..65534]: " + worldSlot);
      }
      Objects.requireNonNull(worldUuid, "worldUuid");
      Objects.requireNonNull(worldKey, "worldKey");
    }
  }

  private final Path registryFile;
  private final Map<Integer, WorldEntry> bySlot = new LinkedHashMap<>();
  private final Map<UUID, Integer> byUuid = new HashMap<>();
  private final Map<String, Integer> byKey = new HashMap<>();
  private int nextSlot = 1;
  private long generation;

  private LeafWorldRegistry(Path registryFile) {
    this.registryFile = Objects.requireNonNull(registryFile, "registryFile");
  }

  /** Opens an existing {@code world-registry.meta} file or initializes an empty registry. */
  public static LeafWorldRegistry open(Path registryFile) throws IOException {
    LeafWorldRegistry reg = new LeafWorldRegistry(registryFile);
    if (Files.exists(registryFile)) {
      reg.loadFromDisk();
    }
    return reg;
  }

  /**
   * Resolves an existing slot for {@code worldUuid} or allocates the next monotonic {@code uint16}
   * slot in {@code [1..65534]} without recycling tombstoned slots ({@code S-004}).
   */
  public synchronized WorldEntry registerOrGet(UUID worldUuid, String worldKey) throws IOException {
    Objects.requireNonNull(worldUuid, "worldUuid");
    Objects.requireNonNull(worldKey, "worldKey");
    if (worldKey.isBlank()) {
      throw new IllegalArgumentException("worldKey must not be blank");
    }
    Integer existingSlot = byUuid.get(worldUuid);
    if (existingSlot != null) {
      WorldEntry existing = bySlot.get(existingSlot);
      if (existing.tombstoned()) {
        throw new IOException("World UUID is tombstoned and cannot be re-enrolled: " + worldUuid);
      }
      return existing;
    }
    if (nextSlot > MAX_WORLD_SLOT) {
      throw new IOException(
          "LeafWorldRegistry exhausted max non-recycled world slots (" + MAX_WORLD_SLOT + ")");
    }
    int slot = nextSlot++;
    WorldEntry entry = new WorldEntry(slot, worldUuid, worldKey, false);
    bySlot.put(slot, entry);
    byUuid.put(worldUuid, slot);
    byKey.put(worldKey, slot);
    return entry;
  }

  /** Tombstones a world slot permanently so its numeric ID is never reused. */
  public synchronized boolean tombstone(int worldSlot) {
    WorldEntry existing = bySlot.get(worldSlot);
    if (existing == null || existing.tombstoned()) {
      return false;
    }
    WorldEntry tomb =
        new WorldEntry(existing.worldSlot(), existing.worldUuid(), existing.worldKey(), true);
    bySlot.put(worldSlot, tomb);
    return true;
  }

  public synchronized WorldEntry findBySlot(int worldSlot) {
    return bySlot.get(worldSlot);
  }

  public synchronized WorldEntry findByUuid(UUID worldUuid) {
    Integer slot = byUuid.get(worldUuid);
    return slot == null ? null : bySlot.get(slot);
  }

  public synchronized WorldEntry findByKey(String worldKey) {
    Integer slot = byKey.get(worldKey);
    return slot == null ? null : bySlot.get(slot);
  }

  public synchronized List<WorldEntry> entries() {
    return Collections.unmodifiableList(new ArrayList<>(bySlot.values()));
  }

  public synchronized long generation() {
    return generation;
  }

  /** Atomically writes the A/B duplicated {@code "LCWR"} mirror to disk ({@code S-002}, {@code S-004}). */
  public synchronized void save() throws IOException {
    generation++;
    byte[] copy = encodeSingleCopy();
    ByteArrayOutputStream mirror = new ByteArrayOutputStream(8 + copy.length * 2);
    LeafSubstrateFormat.writeLeInt(mirror, LeafSubstrateFormat.MAGIC_LCWR);
    LeafSubstrateFormat.writeLeInt(mirror, copy.length);
    mirror.write(copy);
    mirror.write(copy);
    LeafSubstrateFormat.writeAtomicFile(registryFile, mirror.toByteArray());
  }

  private byte[] encodeSingleCopy() throws IOException {
    ByteArrayOutputStream payload = new ByteArrayOutputStream(64 + bySlot.size() * 40);
    LeafSubstrateFormat.writeLeInt(payload, LeafSubstrateFormat.MAGIC_LCWR);
    LeafSubstrateFormat.writeLeShort(payload, LeafSubstrateFormat.SUBSTRATE_VERSION);
    LeafSubstrateFormat.writeLeShort(payload, bySlot.size());
    LeafSubstrateFormat.writeLeLong(payload, generation);
    for (WorldEntry e : bySlot.values()) {
      byte[] keyUtf8 = e.worldKey().getBytes(StandardCharsets.UTF_8);
      if (keyUtf8.length > 0xFFFF) {
        throw new IOException("worldKey UTF-8 length exceeds 65535 bytes: " + e.worldKey());
      }
      LeafSubstrateFormat.writeLeShort(payload, e.worldSlot());
      LeafSubstrateFormat.writeLeLong(payload, e.worldUuid().getMostSignificantBits());
      LeafSubstrateFormat.writeLeLong(payload, e.worldUuid().getLeastSignificantBits());
      payload.write(e.tombstoned() ? FLAG_TOMBSTONED : 0);
      LeafSubstrateFormat.writeLeShort(payload, keyUtf8.length);
      payload.write(keyUtf8);
    }
    byte[] body = payload.toByteArray();
    byte[] secDed = LeafSubstrateFormat.computeWordSecDedParities(body, 0, body.length);

    ByteArrayOutputStream framed = new ByteArrayOutputStream(body.length + 4 + secDed.length + 4);
    framed.write(body);
    LeafSubstrateFormat.writeLeInt(framed, secDed.length);
    framed.write(secDed);
    byte[] withoutCrc = framed.toByteArray();
    int crc = LeafSubstrateFormat.crc32c(withoutCrc, 0, withoutCrc.length);
    LeafSubstrateFormat.writeLeInt(framed, crc);
    return framed.toByteArray();
  }

  private void loadFromDisk() throws IOException {
    byte[] raw = Files.readAllBytes(registryFile);
    if (raw.length < 16) {
      throw new IOException("Truncated LeafWorldRegistry file: " + registryFile);
    }
    int outerMagic = LeafSubstrateFormat.readLeInt(raw, 0);
    int copyLen = LeafSubstrateFormat.readLeInt(raw, 4);
    if (outerMagic != LeafSubstrateFormat.MAGIC_LCWR
        || copyLen <= 20
        || 8L + (long) copyLen * 2L != raw.length) {
      throw new IOException("Corrupt LeafWorldRegistry mirror header: " + registryFile);
    }
    byte[] copyA = new byte[copyLen];
    System.arraycopy(raw, 8, copyA, 0, copyLen);
    IOException errA = null;
    try {
      decodeSingleCopy(copyA);
      return;
    } catch (IOException ex) {
      errA = ex;
    }
    byte[] copyB = new byte[copyLen];
    System.arraycopy(raw, 8 + copyLen, copyB, 0, copyLen);
    try {
      decodeSingleCopy(copyB);
    } catch (IOException errB) {
      IOException combined =
          new IOException("Both Copy A and Copy B of LeafWorldRegistry are corrupt", errB);
      if (errA != null) {
        combined.addSuppressed(errA);
      }
      throw combined;
    }
  }

  private void decodeSingleCopy(byte[] copy) throws IOException {
    if (copy.length < 24) {
      throw new IOException("LeafWorldRegistry copy truncated");
    }
    int storedCrc = LeafSubstrateFormat.readLeInt(copy, copy.length - 4);
    int actualCrc = LeafSubstrateFormat.crc32c(copy, 0, copy.length - 4);
    if (storedCrc != actualCrc) {
      // Attempt Tier 1 SEC-DED single-bit repair on body words before failing over to Copy B.
      if (!tryHealCopyWithSecDed(copy, storedCrc)) {
        throw new IOException("LeafWorldRegistry copy CRC-32C mismatch");
      }
    }
    ByteBuffer bb = LeafSubstrateFormat.wrapLe(copy);
    int magic = bb.getInt();
    int version = bb.getShort() & 0xFFFF;
    int count = bb.getShort() & 0xFFFF;
    long gen = bb.getLong();
    if (magic != LeafSubstrateFormat.MAGIC_LCWR
        || version != LeafSubstrateFormat.SUBSTRATE_VERSION
        || count > MAX_WORLD_SLOT) {
      throw new IOException("Invalid LeafWorldRegistry header");
    }
    Map<Integer, WorldEntry> parsedSlots = new LinkedHashMap<>(count * 2);
    Map<UUID, Integer> parsedUuid = new HashMap<>(count * 2);
    Map<String, Integer> parsedKey = new HashMap<>(count * 2);
    int maxSlot = 0;
    for (int i = 0; i < count; i++) {
      if (bb.remaining() < 21) {
        throw new IOException("Truncated LeafWorldRegistry entry " + i);
      }
      int slot = bb.getShort() & 0xFFFF;
      long msb = bb.getLong();
      long lsb = bb.getLong();
      int flags = bb.get() & 0xFF;
      int keyLen = bb.getShort() & 0xFFFF;
      if (slot < 1 || slot > MAX_WORLD_SLOT || bb.remaining() < keyLen) {
        throw new IOException("Invalid LeafWorldRegistry entry " + i);
      }
      byte[] keyBytes = new byte[keyLen];
      bb.get(keyBytes);
      String key = new String(keyBytes, StandardCharsets.UTF_8);
      UUID uuid = new UUID(msb, lsb);
      WorldEntry entry = new WorldEntry(slot, uuid, key, (flags & FLAG_TOMBSTONED) != 0);
      if (parsedSlots.put(slot, entry) != null) {
        throw new IOException("Duplicate worldSlot in LeafWorldRegistry: " + slot);
      }
      parsedUuid.put(uuid, slot);
      parsedKey.put(key, slot);
      if (slot > maxSlot) {
        maxSlot = slot;
      }
    }
    if (bb.remaining() < 8) {
      throw new IOException("Missing SEC-DED trailer in LeafWorldRegistry");
    }
    int bodyLen = bb.position();
    int parityLen = bb.getInt();
    if (parityLen != ((bodyLen + 7) >>> 3) || bb.remaining() != parityLen + 4) {
      throw new IOException("Corrupt SEC-DED trailer length in LeafWorldRegistry");
    }
    bySlot.clear();
    bySlot.putAll(parsedSlots);
    byUuid.clear();
    byUuid.putAll(parsedUuid);
    byKey.clear();
    byKey.putAll(parsedKey);
    generation = gen;
    nextSlot = maxSlot + 1;
  }

  private static boolean tryHealCopyWithSecDed(byte[] copy, int storedCrc) {
    // Locate bodyLen by solving bodyLen + 4 + ceil(bodyLen/8) + 4 == copy.length.
    int totalNoCrc = copy.length - 4;
    for (int bodyLen = Math.max(16, totalNoCrc - 4 - ((totalNoCrc >>> 3) + 2));
        bodyLen <= totalNoCrc - 4;
        bodyLen++) {
      int parityLen = (bodyLen + 7) >>> 3;
      if (bodyLen + 4 + parityLen != totalNoCrc) {
        continue;
      }
      int encodedParityLen = LeafSubstrateFormat.readLeInt(copy, bodyLen);
      if (encodedParityLen != parityLen) {
        continue;
      }
      byte[] candidate = copy.clone();
      byte[] parities = new byte[parityLen];
      System.arraycopy(candidate, bodyLen + 4, parities, 0, parityLen);
      int repaired = LeafSubstrateFormat.healBytesWithSecDed(candidate, 0, bodyLen, parities);
      if (repaired >= 0
          && LeafSubstrateFormat.crc32c(candidate, 0, totalNoCrc) == storedCrc) {
        System.arraycopy(candidate, 0, copy, 0, copy.length);
        return true;
      }
    }
    return false;
  }
}
