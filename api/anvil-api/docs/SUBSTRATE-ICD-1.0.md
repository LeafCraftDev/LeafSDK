# Tier 0 Shared LeafCraft Storage Substrate Interface Control Document (ICD)

- **Document ID:** `SUBSTRATE-ICD-1.0`
- **Format Version:** `0x0001` (Major `1`, Minor `0`)
- **Governing Specifications:** [`anvil-api-ADR-009`](adr/anvil-api-ADR-009-tier0-shared-storage-substrate-and-cross-plane-recovery.md), [`anvil-api-ADR-008`](adr/anvil-api-ADR-008-single-authoritative-on-disk-lca-format.md), [`ICD.md`](ICD.md) (`LCA-ICD-3.0`), `goldleaf-ADR-043` (`GWAL`), `goldleaf-ADR-054` (`LCP-ICD-1.0`), `goldleaf-ADR-055` (`LCAU-1.0` / `LCAX-1.0`), `goldleaf-ADR-057` (`LCTK-ICD-1.0`), `goldleaf-ADR-058`
- **Reference Implementation:** `io.github.dailystruggle.anvil.substrate.*` and `io.github.dailystruggle.anvil.recovery.*` (`api/anvil-api`, Java 17, MIT License)

---

## 1. Purpose and Scope

This Interface Control Document (ICD) defines the **Tier 0 Shared LeafCraft Storage Substrate (`SUBSTRATE-ICD-1.0`)** and the **Tier 5 Combinatorial Cross-Plane Fault Recovery** contracts shared across all LeafCraft binary storage planes:

1. **Live World Region Plane (`.lca`, `LCA-ICD-3.0`):** Single-palette, section-framed active world state (`r.<rx>.<rz>.lca`, `Disk = Memory`).
2. **Host Sequential Write-Ahead Log (`GWAL`, `goldleaf-ADR-043`):** Single-segment coalesced host replication and ingest WAL (`wal/seg-*.wal`).
3. **4D Spatiotemporal PITR Plane (`.lcp`, `LCP-ICD-1.0`):** Content-addressed `4x4x4` Merkle octant snapshots (`history/snapshots/`).
4. **Causal Attributed Audit Plane (`.lcau` / `.lcax` / `.lcaz`, `LCAU-1.0` / `LCAX-1.0`):** Immutable chunk-granular Causal Action DAG logs and decoupled rebuildable sidecars (`history/actions/`).
5. **Spatiotemporal Kinematic Clip Data Plane (`.lctk`, `LCTK-ICD-1.0`, `goldleaf-ADR-057`):** Server-produced trigger-captured off-heap Bitpacked SoA clip data (`history/clips/`); in-game replay playback remains strictly in external plugins.

Physical files remain partitioned by retention lifecycle so disabled planes cost `0 B` on disk, live `.lca` working sets remain free of historical bloat, `.lcax` sidecars remain rebuildable without rewriting `.lcau` slabs, and `.lcau` retention purges execute by `O(1)` file unlink. All planes depend downward on the shared Tier 0 wire primitives, coordinate bijections, registries, and 128-bit content-addressed blob pool defined below.

---

## 2. Global Container Magic Registry and Endianness Boundaries

### 2.1 Conflict-Free Global Magic Table

Every LeafCraft container header, slab frame, directory, registry, and footer shall use a globally unique 4-byte (`int32`) or 8-byte (`int64`) ASCII magic constant. `"LCAM"` (`0x4C43414D`) is reserved exclusively for `LcauMetaPool` (`meta.lcam`); `LCTK` `ActorManifest` is assigned `"LCAC"` (`0x4C434143`).

| Plane | Magic (ASCII) | Hex Constant | Width | Endianness | Canonical File / Structure |
| :--- | :--- | :--- | ---: | :--- | :--- |
| Live `.lca` | `"LCA_V001"` | `0x4C43415F56303031L` | `8 B` | Big-Endian (`BE`) | `r.<rx>.<rz>.lca` Superblock (`0x0000`) |
| Live `.lca` | `"LCA1_END"` | `0x4C4341315F454E44L` | `8 B` | Big-Endian (`BE`) | `r.<rx>.<rz>.lca` Footer Canary (`EOF - 8`) |
| Host WAL | `"GWAL"` | `0x4757414C` | `4 B` | Little-Endian (`LE`) | `wal/seg-*.wal` typed ingest records (`0x01..0x04`) |
| PITR `.lcp` | `"LCPB"` | `0x4C435042` | `4 B` | Little-Endian (`LE`) | `history/snapshots/pool/seg-*.lcpb` `256 B` data slabs |
| PITR `.lcp` | `"LCP_MAP1"` | `0x4C43505F4D415031L` | `8 B` | Little-Endian (`LE`) | `history/snapshots/maps/epoch-*.lcpm` duplicated `SEC-DED` map |
| PITR `.lcp` | `"LCPH"` | `0x4C435048` | `4 B` | Little-Endian (`LE`) | `history/snapshots/pitr-head.meta` |
| Audit `.lcau` | `"LCAU"` | `0x4C434155` | `4 B` | Little-Endian (`LE`) | `history/actions/data/seg-*.lcau` direct-access chunk slabs |
| Audit `.lcax` | `"LCAX"` | `0x4C434158` | `4 B` | Little-Endian (`LE`) | `history/actions/sidecar/seg-*.lcax` split-plane sidecar |
| Audit `.lcaz` | `"LCAZ"` | `0x4C43415A` | `4 B` | Little-Endian (`LE`) | `history/actions/zone/zonemap.lcaz` `SEC-DED` zone map |
| Audit `.lcam` | `"LCAM"` | `0x4C43414D` | `4 B` | Little-Endian (`LE`) | `history/actions/meta/meta.lcam` (`LcauMetaPool`, exclusive) |
| Clips `.lctk` | `"LCTK"` | `0x4C43544B` | `4 B` | Little-Endian (`LE`) | `history/clips/*.lctk` file header |
| Clips `.lctk` | `"LCAC"` | `0x4C434143` | `4 B` | Little-Endian (`LE`) | `LCTK` `ActorManifest` slab (resolves `"LCAM"` collision) |
| Clips `.lctk` | `"LCWL"` | `0x4C43574C` | `4 B` | Little-Endian (`LE`) | `LCTK` `WorldLinkDescriptor` slab |
| Clips `.lctk` | `"LCWB"` | `0x4C435742` | `4 B` | Little-Endian (`LE`) | `LCTK` `BakedArena` slab |
| Clips `.lctk` | `"LCGP"` | `0x4C434750` | `4 B` | Little-Endian (`LE`) | `LCTK` off-heap SoA GOP slab |
| Clips `.lctk` | `"LCDI"` | `0x4C434449` | `4 B` | Little-Endian (`LE`) | `LCTK` duplicated tail `ClipDirectory` / `ChapterIndex` |
| Tier 0 Registry | `"LCWR"` | `0x4C435752` | `4 B` | Little-Endian (`LE`) | `history/world-registry.meta` (`LeafWorldRegistry`) |
| Tier 0 Registry | `"LCAR"` | `0x4C434152` | `4 B` | Little-Endian (`LE`) | `history/actor-registry.meta` (`LeafActorRegistry`) |
| Tier 0 Pool | `"LCBP"` | `0x4C434250` | `4 B` | Little-Endian (`LE`) | `history/blobs/pool-%04d.lcbp` (`LeafBlobPool`) |

### 2.2 Endianness Rules

- **`LCA-ICD-3.0` (`r.<rx>.<rz>.lca`):** Big-Endian (`BE`) fixed-width integers are preserved unchanged for wire compatibility with `ICD.md` section 2.
- **All History, Telemetry, WAL, and Tier 0 Containers (`.lcp`, `.lcau`, `.lcax`, `.lcaz`, `.lcam`, `.lctk`, `GWAL`, `LCWR`, `LCAR`, `LCBP`):** Little-Endian (`LE`) fixed-width integers (`ByteOrder.LITTLE_ENDIAN`) for direct native load/store alignment on `x86_64` and `aarch64`.

### 2.3 Forbidden Solid-Stream Magic Prefixes

All Tier 0 pools and on-disk storage planes prohibit Zstandard (`RFC 8878`), LZ4 Frame, and Zlib solid-stream headers to keep single-bit corruption bounded to a single framed unit. Verification utilities (`LeafSubstrateFormat#containsForbiddenSolidStreamMagic`) shall fail closed (`S-004`) if any slab payload begins with:

- Zstandard frame magic (`LE`): `0xFD2FB528` (`28 B5 2F FD`)
- LZ4 frame magic (`LE`): `0x184D2204` (`04 22 4D 18`)
- Zlib standard headers (`BE` prefix): `0x7801`, `0x785E`, `0x789C`, `0x78DA`

---

## 3. Unified Integrity, Alignment, and Hashing Primitives

### 3.1 Extended Hamming `(72, 64)` `SEC-DED` Parity Matrix

All control-plane directories, pointer tables, zone maps, and registry words across `.lca`, `.lcp`, `.lcau`, `.lcaz`, `.lctk`, and Tier 0 registries share one exact Extended Hamming `(72, 64)` Single-Error-Correction, Double-Error-Detection (`SEC-DED`) code (`LeafSubstrateFormat#encodeSecDedParity8`, `#decodeSecDed64`):

1. **Bit Assignment:** Data bits `b = 0 .. 63` of `uint64 word64` map in ascending order to Hamming bit positions `pos in [3 .. 71]` skipping power-of-two parity positions `{1, 2, 4, 8, 16, 32, 64}`:
   `SECDED_DATA_MASKS[0..63] = {3, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 17, ..., 71}`.
2. **Parity Byte Computation (`uint8 parity8`):**
   - `syn7 = XOR_{b: ((word64 >>> b) & 1) != 0} SECDED_DATA_MASKS[b]` (bits `6..0`).
   - `overallParity = (popcnt(word64) ^ popcnt(syn7)) & 1` (bit `7`).
   - `parity8 = (overallParity << 7) | syn7`.
   - Implementations may accelerate `syn7` via an 8x256 byte lookup table (`SECDED_BYTE_LUT[byteIdx][byteVal]`) producing bit-identical results to per-bit evaluation.
3. **Decode, Single-Bit Repair (`SEC`), and Double-Bit Detection (`DED`):**
   - `diff8 = (encodeSecDedParity8(word64) ^ storedParity8) & 0xFF`.
   - If `diff8 == 0`: `STATUS_CLEAN` (`word64` valid).
   - Compute `errSyn7 = diff8 & 0x7F` and `totalParity = (popcnt(word64) ^ popcnt(storedParity8 & 0x7F) ^ ((storedParity8 >>> 7) & 1)) & 1`.
   - If `totalParity == 1`:
     - If `popcnt(errSyn7) <= 1`: single-bit flip in `storedParity8` itself; return `STATUS_CORRECTED_PARITY` with original `word64`.
     - Else if `SYNDROME_TO_BIT[errSyn7] >= 0`: flip `word64 ^= (1L << SYNDROME_TO_BIT[errSyn7])`; return `STATUS_CORRECTED_DATA`.
     - Else: uncorrectable multi-bit fault; fail closed (`STATUS_UNCORRECTABLE`).
   - If `totalParity == 0` and `diff8 != 0`: double-bit (even-weight) error (`DED`); fail closed (`STATUS_UNCORRECTABLE`, `S-004`).

### 3.2 Hardware `CRC-32C`, `256 B` Slab Alignment, and Stateless 128-Bit `SHA-256`

- **Checksum:** Hardware-accelerated `CRC-32C` (Castagnoli polynomial `0x1EDC6F41`, `java.util.zip.CRC32C`).
- **Slab Stride:** `SLAB_ALIGNMENT = 256` bytes (`alignSlabSize(rawLen) = (rawLen + 255) & ~255`). Every self-describing slab begins on a `256 B` offset boundary so reverse-scan recovery can locate intact slabs past damaged sectors.
- **128-Bit Content Digest (`contentHash128`):** First `16` bytes of `SHA-256(payload)` parsed as two big-endian `long` values `(hashHi, hashLo)`. Per `DSN-1`, implementations shall instantiate `MessageDigest.getInstance("SHA-256")` per invocation without `ThreadLocal<MessageDigest>` retention across worker pools.
- **Atomic File Writes:** Metadata and registry files (`LCWR`, `LCAR`, `LCPH`, `wal-checkpoint.meta`) write to a sibling `.tmp` file, call `FileChannel#force(true)`, atomically rename (`ATOMIC_MOVE` with `REPLACE_EXISTING` fallback), and `fsync` the parent directory when supported (`S-002`, `S-004`).

---

## 4. Canonical Voxel Coordinate Bijections (`LeafVoxelGeometry`)

A Minecraft `16x16x16` chunk section contains `4,096` voxels `(x, y, z) in [0, 15]^3`. `.lca` (`LCA-ICD-3.0`) remains single-palette and section-framed (never splitting sections into 64 per-octant slab frames or per-octant palettes), while keeping an optional 8-byte `octreeOccupancyMask64` and selectable `CURVE_H3` traversal (`ICD.md` section 7.1). `.lcp` (`LCP-ICD-1.0`) addresses `4x4x4` sub-cells using 3D Morton indices.

`LeafVoxelGeometry` defines exact `4,096`-entry bijective lookup tables converting between all three coordinate systems with zero heap allocation:

1. **Mojang `YZX` Linear Index (`0 .. 4095`):**
   `yzx(x, y, z) = (y << 8) | (z << 4) | x`
2. **`.lca` `CURVE_H3` and `octreeOccupancyMask64` (`0 .. 4095`):**
   - `h3Octant6 = (((y >>> 2) & 3) << 4) | H2_4((x >>> 2) & 3, (z >>> 2) & 3)` (`0 .. 63`)
   - `h3Local6  = ((y & 3) << 4) | H2_4(x & 3, z & 3)` (`0 .. 63`)
   - `h3(x, y, z) = (h3Octant6 << 6) | h3Local6` (matches `LcaSectionCodec#xyzToOctreeHilbert12` verbatim)
3. **`.lcp` 3D Morton Octant and Local Index (`0 .. 4095`):**
   - `mortonOctIdx = (((y >>> 2) & 3) << 4) | (((z >>> 2) & 3) << 2) | ((x >>> 2) & 3)` (`0 .. 63`)
   - `mortonLocal6 = morton3D(x & 3, y & 3, z & 3)` (`0 .. 63`, bit-interleaving `(x0, y0, z0, x1, y1, z1)`)
   - `morton12(x, y, z) = (mortonOctIdx << 6) | mortonLocal6`

Because `h3Octant6` and `mortonOctIdx` partition the exact same `64` axis-aligned `4x4x4` spatial cells (permuted only in `(ox, oz)` order within each `oy` layer via `H2_4`), `LeafVoxelGeometry` also provides a direct `64`-entry `h3Octant <-> mortonOctIdx` permutation table for `O(1)` cross-plane octant mapping between `.lca` `octreeOccupancyMask64` bits and `.lcp` `SectionMerkleNode` octant slots.

---

## 5. Tier 0 Shared Registries and Content-Addressed Blob Pool

### 5.1 `LeafWorldRegistry` (`history/world-registry.meta`, Magic `"LCWR"`, `LE`)

Maps canonical `(worldUuid, worldKey)` pairs to immutable, monotonic, non-recycled `uint16 worldSlot` IDs in `[1, 65534]` (`0` and `65535` reserved fail-closed; exhausting `65,534` entries fails closed with `IOException`, `S-004`). Persisted as an A/B duplicated mirror so single-copy corruption recovers automatically from the surviving copy:

```text
// Outer A/B Mirror Wrapper (LE)
int32   mirrorMagic     = 0x4C435752 ("LCWR")
int32   copyLen         // exact byte length of Copy A (and Copy B)
byte    copyA[copyLen]
byte    copyB[copyLen]  // bit-identical mirror of copyA

// Inside Copy A / Copy B (LE)
int32   magic           = 0x4C435752 ("LCWR")
uint16  version         = 1
uint16  worldCount      // 0 .. 65534
int64   generation      // monotonic commit counter
Entry[worldCount]:
  uint16  worldSlot     // 1 .. 65534
  int64   uuidMsb
  int64   uuidLsb
  uint8   flags         // bit 0 = tombstoned (never recycled)
  uint16  keyUtf8Len
  byte    keyUtf8[keyUtf8Len]
uint8   secDedParity[wordCount] // (72, 64) SEC-DED parity over 64-bit header+entry words
int32   crc32c          // CRC-32C over copy bytes [0 .. copyLen - 4)
```

### 5.2 `LeafActorRegistry` (`history/actor-registry.meta`, Magic `"LCAR"`, `LE`)

Unifies actor identity across `.lcau`, `.lcp` playerdata links, and `.lctk` manifests (`actorId <-> (uuid, name, skinBlobHash128, clientFlags)`). Supports one-way import from legacy `actors.meta` UTF-8 line files (`actorId\tname`). Uses the same A/B duplicated mirror and `SEC-DED` + `CRC-32C` verification:

```text
// Outer A/B Mirror Wrapper (LE)
int32   mirrorMagic     = 0x4C434152 ("LCAR")
int32   copyLen
byte    copyA[copyLen]
byte    copyB[copyLen]

// Inside Copy A / Copy B (LE)
int32   magic           = 0x4C434152 ("LCAR")
uint16  version         = 1
int32   actorCount
int64   generation
Entry[actorCount]:
  int32   actorId       // >= 1
  int64   uuidMsb       // 0 if synthetic/environmental actor (#tnt, #hopper)
  int64   uuidLsb       // 0 if synthetic/environmental actor
  uint16  nameUtf8Len
  byte    nameUtf8[nameUtf8Len]
  int64   skinBlobHashHi // 128-bit LeafBlobPool SHA-256 hash (0 if absent)
  int64   skinBlobHashLo
  int32   clientFlags   // ADR-056 client capability flags (e.g., CLIENT_FLAG_BEDROCK_GEYSER)
uint8   secDedParity[wordCount]
int32   crc32c
```

### 5.3 `LeafBlobPool` (`history/blobs/pool-%04d.lcbp`, Magic `"LCBP"`, `LE`, `256 B` Aligned)

Shared append-only, content-addressed blob pool keyed by 128-bit `SHA-256` `(hashHi, hashLo)`. Synchronized in-memory `BlobKey -> SlabLocation` lookup eliminates write-path disk reads on deduplication hits (`0` disk reads on duplicate `putBlob`). Rejects forbidden solid-stream headers (`section 2.3`) on write and read:

```text
// Each blob record starts on a 256 B aligned offset inside pool-%04d.lcbp (LE)
0x00 int32   magic          = 0x4C434250 ("LCBP")
0x04 uint16  version        = 1
0x06 uint16  blobKind       // 1=NBT, 2=TEXT, 3=SKIN, 4=RAW
0x08 int64   hash128Hi      // SHA-256 bytes [0..7] BE
0x10 int64   hash128Lo      // SHA-256 bytes [8..15] BE
0x18 int32   payloadLen     // 0 .. MAX_BLOB_BYTES (16 MiB)
0x1C int32   headerCrc32c   // CRC-32C over bytes [0x00 .. 0x1C)
0x20 byte    payload[payloadLen]
     int32   payloadCrc32c  // CRC-32C over payload[0 .. payloadLen)
     byte    padTo256[...]  // zero-filled padding to next 256 B boundary
```

---

## 6. Tier 5 Combinatorial Cross-Plane Fault Recovery

Single-plane recovery stops at Tier 2 for `.lca` (multi-bit section payload rot fails `CBIT` / `CorruptRegionEntryException`), Tier 4 for `.lcp` (quarantining `64` voxels in a damaged `OctantSlab`), and single-chunk quarantine for `.lcau`. When multiple planes coexist on the Tier 0 substrate, their state-transition conservation laws form an algebraic recovery graph:

1. **Corrupt Live `.lca` Section (`recoverCorruptLcaSection`):**
   $$S(T_{\text{now}}) = S(T_k) \oplus \operatorname{Forward}(\text{LCAU}(T_k \dots T_{\text{now}}])$$
   - Locate the nearest intact `.lcp` section state $S(T_k)$ for `(worldId, chunkX, chunkZ, sectionY)` with epoch timestamp $T_k$.
   - Collect all `.lcau` block mutation events (`ACTION_BLOCK_BREAK`, `ACTION_BLOCK_PLACE`, `ACTION_BLOCK_CHANGE`) for that section in `(T_k .. T_now]` (merged with any uncommitted off-tick RAM staged events) sorted by `(tick, sequence)`.
   - Replay each event in order, verifying state continuity `curState == event.oldState()` before applying `curState = event.newState()`.
   - **Provenance Assignment (`S-004`):**
     - If `strictAuditMode == true`, no audit segment covering `(T_k .. T_now]` is corrupt/missing, and every replayed event satisfies `curState == event.oldState()`: return **`EXACT_REPLAY`**.
     - If `strictAuditMode == false`, an audit gap/corruption exists, or any event fails `curState == event.oldState()`: return the intact anchor $S(T_k)$ (or best-effort replay metadata) downgraded to **`BOUNDED_STALE_ANCHOR`** with explicit mismatch diagnostics; callers shall not overwrite authoritative `.lca` files with a `BOUNDED_STALE_ANCHOR` payload.
     - If no intact `.lcp` anchor covers `(worldId, chunkX, chunkZ, sectionY)`: return **`UNRECOVERABLE`**.

2. **Corrupt `.lcp` `4x4x4` Octant (`recoverCorruptLcpOctant`):**
   $$O(T_k) = O(T_{k-1}) \oplus \operatorname{Forward}(\text{LCAU}(T_{k-1} \dots T_k]) \quad \text{or} \quad O(T_{k+1}) \oplus \operatorname{Inverse}(\text{LCAU}(T_k \dots T_{k+1}])$$
   - Because strict `.lcau` records both `oldState` and `newState`, a damaged 64-voxel octant at epoch `T_k` can be reconstructed forward from an intact earlier epoch `T_{k-1}` or backward from an intact later epoch `T_{k+1}` (or intact live `.lca` section voxels at `T_now`).
   - Every candidate `int[64]` octant is checked against the target epoch's intact `contentHash128` / `sectionMerkleHash` (when available from the surviving `SectionMerkleNode` / slab header). A 128-bit digest match proves bit-exact reconstruction with **`EXACT_HASH_VERIFIED`** (`P(false match) < 2^-128`). Without an intact hash, verified continuity replay returns **`EXACT_REPLAY`**; tampered or mismatched candidates fail closed (`UNRECOVERABLE`).

3. **Corrupt `.lcau` Chunk-Epoch (`recoverCorruptLcauChunkEpoch`):**
   $$\operatorname{NetDiff}(T_k \to T_{k+1}) = S(T_{k+1}) \ominus S(T_k)$$
   - When an `.lcau` chunk sub-block covering `[T_k, T_{k+1}]` fails `CRC-32C`, `LcpMerkleDiffEngine` diffs the intact boundary `.lcp` epochs `S(T_k)` and `S(T_{k+1})` to emit synthetic net-state block transitions attributed to `#recovered_net_diff` tagged **`SYNTHETIC_NET_DIFF`** (preserving net state continuity while marking lost per-player/intermediate-tick attribution).

4. **Corrupt `LeafBlobPool` Entry (`recoverMissingBlob`):**
   - Given `(hash128Hi, hash128Lo)` of a damaged blob record, inspect candidate byte payloads from intact sibling pools or plane replicas; accept and re-append strictly the first candidate whose `LeafSubstrateFormat#contentHash128` equals `(hash128Hi, hash128Lo)` (**`EXACT_HASH_VERIFIED`**).

### 6.1 `RecoveryProvenance` Lattice

| Provenance Value | Meaning | Permitted for Automated Disk Overwrite? |
| :--- | :--- | :--- |
| `EXACT_HASH_VERIFIED` | Reconstructed bytes match an intact 128-bit `SHA-256` or Merkle hash digest | Yes |
| `EXACT_REPLAY` | Strict forward or inverse replay passed `curState == expectedState` on every event with unbroken epoch coverage | Yes |
| `BOUNDED_STALE_ANCHOR` | Intact prior `.lcp` snapshot returned; post-anchor audit stream was absent, coalesced, or had a continuity mismatch | **No** (read-only opt-in fallback only) |
| `SYNTHETIC_NET_DIFF` | Net state change reconstructed across intact `.lcp` boundaries; per-player attribution and intermediate ticks unavailable | **No** (synthetic audit bridge only) |
| `UNRECOVERABLE` | No intact sibling plane covers the corrupted target, or candidate verification failed | **No** (fail closed, `S-004`) |
