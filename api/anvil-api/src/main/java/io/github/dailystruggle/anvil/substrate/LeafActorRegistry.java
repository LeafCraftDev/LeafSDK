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
 * Shared Tier 0 actor registry persisted as an A/B duplicated mirror with Extended Hamming
 * {@code (72, 64)} {@code SEC-DED} and hardware {@code CRC-32C} ({@code history/actor-registry.meta},
 * magic {@code "LCAR"}, {@code SUBSTRATE-ICD-1.0} section 5.2).
 *
 * <p>Unifies {@code actorId <-> (uuid, name, skinBlobHash128, clientFlags)} across {@code .lcau},
 * {@code .lcp}, and {@code .lctk}, and supports importing legacy tab-delimited {@code actors.meta}
 * files.</p>
 *
 * @governedBy anvil-api-ADR-009
 * @governedBy goldleaf-ADR-058
 * @governedBy goldleaf-ADR-055
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-011
 * @trace S-004
 */
public final class LeafActorRegistry {

  /** Immutable actor descriptor stored in {@code actor-registry.meta}. */
  public record ActorEntry(
      int actorId,
      UUID uuid,
      String name,
      long skinBlobHashHi,
      long skinBlobHashLo,
      int clientFlags) {
    public ActorEntry {
      if (actorId < 1) {
        throw new IllegalArgumentException("actorId must be >= 1, got: " + actorId);
      }
      Objects.requireNonNull(name, "name");
    }

    public boolean hasSkinBlobHash() {
      return skinBlobHashHi != 0L || skinBlobHashLo != 0L;
    }

    public LeafSubstrateFormat.Hash128 skinBlobHash128() {
      return hasSkinBlobHash()
          ? new LeafSubstrateFormat.Hash128(skinBlobHashHi, skinBlobHashLo)
          : null;
    }
  }

  private final Path registryFile;
  private final Map<Integer, ActorEntry> byId = new LinkedHashMap<>();
  private final Map<UUID, Integer> byUuid = new HashMap<>();
  private final Map<String, Integer> byName = new HashMap<>();
  private int nextActorId = 1;
  private long generation;

  private LeafActorRegistry(Path registryFile) {
    this.registryFile = Objects.requireNonNull(registryFile, "registryFile");
  }

  /** Opens an existing {@code actor-registry.meta} file or initializes an empty registry. */
  public static LeafActorRegistry open(Path registryFile) throws IOException {
    LeafActorRegistry reg = new LeafActorRegistry(registryFile);
    if (Files.exists(registryFile)) {
      reg.loadFromDisk();
    }
    return reg;
  }

  /**
   * Registers a new actor or updates an existing actor matched by {@code uuid} (or by {@code name}
   * when {@code uuid == null}, such as synthetic environmental actors {@code #tnt} or
   * {@code #hopper}).
   */
  public synchronized ActorEntry registerOrUpdate(
      UUID uuid, String name, long skinBlobHashHi, long skinBlobHashLo, int clientFlags) {
    Objects.requireNonNull(name, "name");
    if (name.isBlank()) {
      throw new IllegalArgumentException("Actor name must not be blank");
    }
    Integer existingId = uuid != null ? byUuid.get(uuid) : byName.get(name);
    if (existingId != null) {
      ActorEntry prev = byId.get(existingId);
      long hi = skinBlobHashHi != 0L || skinBlobHashLo != 0L ? skinBlobHashHi : prev.skinBlobHashHi();
      long lo = skinBlobHashHi != 0L || skinBlobHashLo != 0L ? skinBlobHashLo : prev.skinBlobHashLo();
      int mergedFlags = clientFlags != 0 ? clientFlags : prev.clientFlags();
      ActorEntry updated = new ActorEntry(existingId, uuid != null ? uuid : prev.uuid(), name, hi, lo, mergedFlags);
      byId.put(existingId, updated);
      if (updated.uuid() != null) {
        byUuid.put(updated.uuid(), existingId);
      }
      byName.put(name, existingId);
      return updated;
    }
    int id = nextActorId++;
    ActorEntry fresh = new ActorEntry(id, uuid, name, skinBlobHashHi, skinBlobHashLo, clientFlags);
    byId.put(id, fresh);
    if (uuid != null) {
      byUuid.put(uuid, id);
    }
    byName.put(name, id);
    return fresh;
  }

  /** Convenience registration for synthetic or name-only actors. */
  public synchronized ActorEntry registerOrGetByName(String name) {
    return registerOrUpdate(null, name, 0L, 0L, 0);
  }

  /**
   * Imports entries from a legacy UTF-8 {@code actors.meta} file ({@code id\tname},
   * {@code id\tuuid\tname}, or {@code id=name} per line) preserving explicit numeric actor IDs.
   *
   * @return number of newly imported actor entries
   */
  public synchronized int importLegacyActorsMeta(Path legacyFile) throws IOException {
    Objects.requireNonNull(legacyFile, "legacyFile");
    if (!Files.exists(legacyFile)) {
      return 0;
    }
    List<String> lines = Files.readAllLines(legacyFile, StandardCharsets.UTF_8);
    int imported = 0;
    for (String rawLine : lines) {
      String line = rawLine.trim();
      if (line.isEmpty() || line.startsWith("#")) {
        continue;
      }
      int id;
      UUID uuid = null;
      String name;
      String[] tabParts = line.split("\t");
      if (tabParts.length >= 3) {
        id = Integer.parseInt(tabParts[0].trim());
        String uuidRaw = tabParts[1].trim();
        if (!uuidRaw.isEmpty() && !"-".equals(uuidRaw)) {
          uuid = UUID.fromString(uuidRaw);
        }
        name = tabParts[2].trim();
      } else if (tabParts.length == 2) {
        id = Integer.parseInt(tabParts[0].trim());
        name = tabParts[1].trim();
      } else {
        int eq = line.indexOf('=');
        if (eq <= 0 || eq == line.length() - 1) {
          throw new IOException("Malformed legacy actors.meta line: " + line);
        }
        id = Integer.parseInt(line.substring(0, eq).trim());
        name = line.substring(eq + 1).trim();
      }
      if (id < 1 || name.isEmpty()) {
        throw new IOException("Invalid legacy actors.meta entry: " + line);
      }
      if (!byId.containsKey(id)) {
        ActorEntry entry = new ActorEntry(id, uuid, name, 0L, 0L, 0);
        byId.put(id, entry);
        if (uuid != null) {
          byUuid.put(uuid, id);
        }
        byName.put(name, id);
        if (id >= nextActorId) {
          nextActorId = id + 1;
        }
        imported++;
      }
    }
    return imported;
  }

  public synchronized ActorEntry findById(int actorId) {
    return byId.get(actorId);
  }

  public synchronized ActorEntry findByUuid(UUID uuid) {
    Integer id = byUuid.get(uuid);
    return id == null ? null : byId.get(id);
  }

  public synchronized ActorEntry findByName(String name) {
    Integer id = byName.get(name);
    return id == null ? null : byId.get(id);
  }

  public synchronized List<ActorEntry> entries() {
    return Collections.unmodifiableList(new ArrayList<>(byId.values()));
  }

  public synchronized long generation() {
    return generation;
  }

  /** Atomically writes the A/B duplicated {@code "LCAR"} mirror to disk ({@code S-002}, {@code S-004}). */
  public synchronized void save() throws IOException {
    generation++;
    byte[] copy = encodeSingleCopy();
    ByteArrayOutputStream mirror = new ByteArrayOutputStream(8 + copy.length * 2);
    LeafSubstrateFormat.writeLeInt(mirror, LeafSubstrateFormat.MAGIC_LCAR);
    LeafSubstrateFormat.writeLeInt(mirror, copy.length);
    mirror.write(copy);
    mirror.write(copy);
    LeafSubstrateFormat.writeAtomicFile(registryFile, mirror.toByteArray());
  }

  private byte[] encodeSingleCopy() throws IOException {
    ByteArrayOutputStream payload = new ByteArrayOutputStream(64 + byId.size() * 56);
    LeafSubstrateFormat.writeLeInt(payload, LeafSubstrateFormat.MAGIC_LCAR);
    LeafSubstrateFormat.writeLeShort(payload, LeafSubstrateFormat.SUBSTRATE_VERSION);
    LeafSubstrateFormat.writeLeInt(payload, byId.size());
    LeafSubstrateFormat.writeLeLong(payload, generation);
    for (ActorEntry e : byId.values()) {
      byte[] nameUtf8 = e.name().getBytes(StandardCharsets.UTF_8);
      if (nameUtf8.length > 0xFFFF) {
        throw new IOException("Actor name UTF-8 exceeds 65535 bytes: " + e.name());
      }
      LeafSubstrateFormat.writeLeInt(payload, e.actorId());
      long msb = e.uuid() != null ? e.uuid().getMostSignificantBits() : 0L;
      long lsb = e.uuid() != null ? e.uuid().getLeastSignificantBits() : 0L;
      LeafSubstrateFormat.writeLeLong(payload, msb);
      LeafSubstrateFormat.writeLeLong(payload, lsb);
      LeafSubstrateFormat.writeLeShort(payload, nameUtf8.length);
      payload.write(nameUtf8);
      LeafSubstrateFormat.writeLeLong(payload, e.skinBlobHashHi());
      LeafSubstrateFormat.writeLeLong(payload, e.skinBlobHashLo());
      LeafSubstrateFormat.writeLeInt(payload, e.clientFlags());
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
      throw new IOException("Truncated LeafActorRegistry file: " + registryFile);
    }
    int outerMagic = LeafSubstrateFormat.readLeInt(raw, 0);
    int copyLen = LeafSubstrateFormat.readLeInt(raw, 4);
    if (outerMagic != LeafSubstrateFormat.MAGIC_LCAR
        || copyLen <= 22
        || 8L + (long) copyLen * 2L != raw.length) {
      throw new IOException("Corrupt LeafActorRegistry mirror header: " + registryFile);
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
          new IOException("Both Copy A and Copy B of LeafActorRegistry are corrupt", errB);
      if (errA != null) {
        combined.addSuppressed(errA);
      }
      throw combined;
    }
  }

  private void decodeSingleCopy(byte[] copy) throws IOException {
    if (copy.length < 26) {
      throw new IOException("LeafActorRegistry copy truncated");
    }
    int storedCrc = LeafSubstrateFormat.readLeInt(copy, copy.length - 4);
    int actualCrc = LeafSubstrateFormat.crc32c(copy, 0, copy.length - 4);
    if (storedCrc != actualCrc && !tryHealCopyWithSecDed(copy, storedCrc)) {
      throw new IOException("LeafActorRegistry copy CRC-32C mismatch");
    }
    ByteBuffer bb = LeafSubstrateFormat.wrapLe(copy);
    int magic = bb.getInt();
    int version = bb.getShort() & 0xFFFF;
    int count = bb.getInt();
    long gen = bb.getLong();
    if (magic != LeafSubstrateFormat.MAGIC_LCAR
        || version != LeafSubstrateFormat.SUBSTRATE_VERSION
        || count < 0) {
      throw new IOException("Invalid LeafActorRegistry header");
    }
    Map<Integer, ActorEntry> parsedId = new LinkedHashMap<>(count * 2);
    Map<UUID, Integer> parsedUuid = new HashMap<>(count * 2);
    Map<String, Integer> parsedName = new HashMap<>(count * 2);
    int maxId = 0;
    for (int i = 0; i < count; i++) {
      if (bb.remaining() < 42) {
        throw new IOException("Truncated LeafActorRegistry entry " + i);
      }
      int id = bb.getInt();
      long msb = bb.getLong();
      long lsb = bb.getLong();
      int nameLen = bb.getShort() & 0xFFFF;
      if (id < 1 || bb.remaining() < nameLen + 20) {
        throw new IOException("Invalid LeafActorRegistry entry " + i);
      }
      byte[] nameBytes = new byte[nameLen];
      bb.get(nameBytes);
      String name = new String(nameBytes, StandardCharsets.UTF_8);
      long skinHi = bb.getLong();
      long skinLo = bb.getLong();
      int clientFlags = bb.getInt();
      UUID uuid = (msb == 0L && lsb == 0L) ? null : new UUID(msb, lsb);
      ActorEntry entry = new ActorEntry(id, uuid, name, skinHi, skinLo, clientFlags);
      if (parsedId.put(id, entry) != null) {
        throw new IOException("Duplicate actorId in LeafActorRegistry: " + id);
      }
      if (uuid != null) {
        parsedUuid.put(uuid, id);
      }
      parsedName.put(name, id);
      if (id > maxId) {
        maxId = id;
      }
    }
    if (bb.remaining() < 8) {
      throw new IOException("Missing SEC-DED trailer in LeafActorRegistry");
    }
    int bodyLen = bb.position();
    int parityLen = bb.getInt();
    if (parityLen != ((bodyLen + 7) >>> 3) || bb.remaining() != parityLen + 4) {
      throw new IOException("Corrupt SEC-DED trailer length in LeafActorRegistry");
    }
    byId.clear();
    byId.putAll(parsedId);
    byUuid.clear();
    byUuid.putAll(parsedUuid);
    byName.clear();
    byName.putAll(parsedName);
    generation = gen;
    nextActorId = maxId + 1;
  }

  private static boolean tryHealCopyWithSecDed(byte[] copy, int storedCrc) {
    int totalNoCrc = copy.length - 4;
    for (int bodyLen = Math.max(18, totalNoCrc - 4 - ((totalNoCrc >>> 3) + 2));
        bodyLen <= totalNoCrc - 4;
        bodyLen++) {
      int parityLen = (bodyLen + 7) >>> 3;
      if (bodyLen + 4 + parityLen != totalNoCrc) {
        continue;
      }
      if (LeafSubstrateFormat.readLeInt(copy, bodyLen) != parityLen) {
        continue;
      }
      byte[] candidate = copy.clone();
      byte[] parities = new byte[parityLen];
      System.arraycopy(candidate, bodyLen + 4, parities, 0, parityLen);
      int repaired = LeafSubstrateFormat.healBytesWithSecDed(candidate, 0, bodyLen, parities);
      if (repaired >= 0 && LeafSubstrateFormat.crc32c(candidate, 0, totalNoCrc) == storedCrc) {
        System.arraycopy(candidate, 0, copy, 0, copy.length);
        return true;
      }
    }
    return false;
  }
}
