# anvil-api-ADR-009: Tier 0 Shared Storage Substrate and Tier 5 Combinatorial Cross-Plane Recovery

- **Status:** Accepted
- **Date:** 2026-12-18
- **Applies To:** `:anvil-api` (`io.github.dailystruggle.anvil.substrate`, `io.github.dailystruggle.anvil.recovery`, `LcaSectionCodec`, `LcpArchiveFormat`, `LcaHistoryCli`)
- **Related:** [`SUBSTRATE-ICD-1.0`](../SUBSTRATE-ICD-1.0.md), [`anvil-api-ADR-008`](anvil-api-ADR-008-single-authoritative-on-disk-lca-format.md), [`ICD.md`](../ICD.md), [`ADR-115`](../../../docs/adr/ADR-115-package-dag-disentanglement-and-decision-preservation-hypergraph.md), [`ADR-126`](../../../docs/adr/ADR-126-multi-product-monorepo-release-architecture.md), `goldleaf-ADR-054`, `goldleaf-ADR-055`, `goldleaf-ADR-057`, `goldleaf-ADR-058`
- **Requirements:** `REQ-RTP-S-002`, `REQ-RTP-S-004`, `REQ-GL-STOR-010`, `REQ-GL-STOR-011`

---

## Context

`:anvil-api` hosts the pure Java 17 MIT reference codecs for multiple LeafCraft storage formats: live `.lca` regions (`io.github.dailystruggle.anvil`), 4D Merkle-octant PITR snapshots (`io.github.dailystruggle.anvil.pitr`), causal action audit logs and split-plane sidecars (`io.github.dailystruggle.anvil.audit`), and planned kinematic clip containers (`LCTK-ICD-1.0`). As each plane matured independently, four structural issues appeared:

1. **Duplicate Identical `(72, 64)` `SEC-DED` Implementations:** `LcaSectionCodec` and `LcpArchiveFormat` each maintained their own copy of the exact same Extended Hamming `(72, 64)` parity matrix, plus duplicated `CRC-32C`, `256 B` alignment, and atomic-write helpers.
2. **Container Magic Collision:** `LcauArchiveFormat.META_MAGIC` (`0x4C43414D`, `"LCAM"`) collided with `goldleaf-ADR-057`'s `ActorManifest` magic (`"LCAM"`).
3. **Unshared Registries and Content-Addressed Blobs:** World IDs (`world-registry.meta`), actor profiles (`actors.meta` vs `LCTK` manifests), and binary payloads (NBT, text, skins) lacked a unified Tier 0 substrate with 128-bit `SHA-256` deduplication.
4. **Single-Plane Bit-Rot Ceiling:** `LcaRegionReader#healRegionBitRot` stops at Tier 2 when multi-bit corruption hits a chunk section payload, `LcpArchiveEngine#heal` stops at Tier 4 (`64`-voxel quarantine), and `LcauArchiveEngine` quarantines `<= 1` chunk-epoch, even though intact sibling planes often hold sufficient algebraic information to reconstruct the damaged payload bit-for-bit.

---

## Decision

1. **Leaf-Pure Tier 0 Substrate Package (`io.github.dailystruggle.anvil.substrate`):**
   - Introduce `io.github.dailystruggle.anvil.substrate` as a leaf package inside `:anvil-api` with zero imports from `io.github.dailystruggle.anvil`, `anvil.pitr`, or `anvil.audit` (`ADR-115` acyclic package DAG):
     - `LeafSubstrateFormat`: Global magic registry (`"LCAM"` reserved for `LcauMetaPool`, `"LCAC"` assigned to `LCTK` `ActorManifest`, `"LCWR"` / `"LCAR"` / `"LCBP"` for Tier 0), unified 8x256 LUT Extended Hamming `(72, 64)` `SEC-DED`, hardware `CRC-32C`, stateless per-call 128-bit `SHA-256` (`contentHash128`, avoiding `ThreadLocal<MessageDigest>` retention per `DSN-1`), forbidden solid-stream magic checks, `256 B` alignment, and atomic file persistence.
     - `LeafVoxelGeometry`: Precomputed `4,096`-entry zero-allocation bijections between Mojang `YZX`, `.lca` `CURVE_H3` / `octreeOccupancyMask64` (`LcaSectionCodec#xyzToOctreeHilbert12`), and `.lcp` 3D Morton `(octIdx, morton6)` plus a `64`-entry `h3Octant <-> mortonOctIdx` permutation table. `.lca` stays single-palette and section-framed with zero per-octant slab splitting.
     - `LeafWorldRegistry` (`"LCWR"`, A/B duplicated mirror + `SEC-DED` + `CRC-32C`, non-recycled `uint16` slots `1..65534`), `LeafActorRegistry` (`"LCAR"`, A/B duplicated mirror + legacy `actors.meta` import), `LeafBlobPool` (`"LCBP"`, `256 B`-aligned slabs, synchronized 128-bit `SHA-256` zero-read write deduplication, deterministic `AutoCloseable` release per `S-002`), and `RecoveryProvenance`.
   - Refactor `LcaSectionCodec` and `LcpArchiveFormat` to delegate shared `SEC-DED`, `CRC-32C`, `contentHash128`, `alignSlabSize`, and atomic persistence helpers to `LeafSubstrateFormat` without changing a single wire byte or `LcpNativeCodecSpi` dispatch contract.

2. **Upper-Tier Combinatorial Recovery Package (`io.github.dailystruggle.anvil.recovery`):**
   - Place `CrossPlaneRecoveryEngine` in `io.github.dailystruggle.anvil.recovery`, depending downward on `anvil`, `anvil.pitr`, `anvil.audit`, and `anvil.substrate` with zero reverse dependencies (`ADR-115`).
   - Implement the four algebraic Tier 5 recovery laws defined in [`SUBSTRATE-ICD-1.0`](../SUBSTRATE-ICD-1.0.md) section 6 (`recoverCorruptLcaSection`, `recoverCorruptLcpOctant`, `recoverCorruptLcauChunkEpoch`, `recoverMissingBlob`), stamping every outcome with `RecoveryProvenance` (`EXACT_HASH_VERIFIED`, `EXACT_REPLAY`, `BOUNDED_STALE_ANCHOR`, `SYNTHETIC_NET_DIFF`, `UNRECOVERABLE`) and failing closed on continuity mismatches or hash mismatches (`S-004`).

3. **Offline Non-Mutating CLI Support (`LcaHistoryCli`):**
   - Extend `LcaHistoryCli heal` with `--cross-plane` (`--lca-dir`, `--pitr-dir`, `--audit-dir`, `--output`, `--allow-degraded`) to run Tier 5 recovery into a fresh output directory without mutating source archives, printing per-fault provenance summaries and exiting nonzero when any degraded or unrecoverable fault remains unless `--allow-degraded` is passed.

4. **Strict Tier 1 Java 17 Purity (`ADR-115`, `ADR-126`):**
   - Both new packages compile to Java 17 bytecode (`verifyJava17Bytecode`) with zero external dependencies and zero Folia, Paper, or NMS imports.

---

## Consequences

- **Positive:**
  - One canonical magic registry and one `(72, 64)` `SEC-DED` / `CRC-32C` / `256 B` slab framing implementation eliminate wire drift and resolve the `"LCAM"` collision prior to `LCTK` implementation.
  - Multi-bit payload corruption inside `.lca` sections, `.lcp` `4x4x4` octants, `.lcau` chunk-epochs, and `LeafBlobPool` slabs becomes algebraically recoverable across intact sibling planes with explicit cryptographic or state-continuity proof.
  - Strict downward package edges (`anvil.substrate` at the bottom, `anvil.recovery` at the top) keep `:anvil-api`'s module graph acyclic.
- **Trade-offs:**
  - Forward `.lca` reconstruction (`EXACT_REPLAY`) requires `strict` `.lcau` capture across the interval `(T_k .. T_now]`; coalesced or ring-dropped audit streams downgrade provenance to `BOUNDED_STALE_ANCHOR` and forbid automatic disk overwrite.
  - Stateless per-call `MessageDigest.getInstance("SHA-256")` trades a small per-slab object allocation (~200 ns) to avoid `ThreadLocal` provider retention across pooled worker threads (`DSN-1`).
