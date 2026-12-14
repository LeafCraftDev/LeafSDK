# anvil-api-ADR-008: Single Authoritative On-Disk `.lca` Format & Removal of Mode A / Mode B Differentiation

- **Status:** Accepted
- **Date:** 2026-12-12
- **Applies To:** `:anvil-api` (`io.github.dailystruggle.anvil`), `:resource:LeafAnvil:*`, `:resource:LeafMap:leafmap-common`, and `GoldLeaf` (`:folia-server`)
- **Amends:** [`anvil-api-ADR-003`](anvil-api-ADR-003-hilbert-roaring-gray-chunk-archive.md), [`anvil-api-ADR-004`](anvil-api-ADR-004-overlaid-eikonal-light-columnar-residuals-and-adaptive-rank-exclusion.md), [`anvil-api-ADR-005`](anvil-api-ADR-005-performance-gated-entropy-and-prediction-carryovers.md), [`anvil-api-ADR-006`](anvil-api-ADR-006-factored-layer2-pure-id-palettes-and-local-gray-bitplanes.md), [`anvil-api-ADR-007`](anvil-api-ADR-007-zero-copy-offheap-mode-a-io-gather-write-and-prioritized-dictionaries.md)
- **Related:** `goldleaf-ADR-005`, [`ADR-115`](../../../docs/adr/ADR-115-package-dag-disentanglement-and-decision-preservation-hypergraph.md)
- **Requirements:** `REQ-RTP-S-002`, `REQ-RTP-S-004`, `REQ-RTP-S-005`

---

## Context

Earlier `.lca` iterations (`anvil-api-ADR-003`..`006`) exposed two distinct on-disk storage modes:
1. **Mode A (`codec1 = 0`):** Direct-access uncompressed `ChunkFrame` slabs with zero outer LZ/Huffman decompression, identical binary representation across disk and active off-heap memory (`Disk = Memory`), and vectored gather writes (`anvil-api-ADR-007`).
2. **Mode B (`codec1 = 1`):** An outer pure-Java `LCD2` (`0x4C44`) + 12-bit Canonical Huffman wrapper backed by a mutable region-level `dictPatternArena` inside Layer 2 dictionary segments, selected by `lcd2-level` / `mode-b-lcd2` / `storage.lca-mode`.

With `LCA-ICD-3.0` (`formatVersion = 0x0003`: factored Layer 2 dictionaries, pure-ID micro-palettes, SWAR 64-bit Gray-light bitplanes, columnar `extFlags` residuals, and single-pass Delta-Roaring), the direct zero-LZ on-disk representation already achieves `-60.9%` disk size vs vanilla `.mca` (`6.48 MiB` vs `16.57 MiB` on MC 26.3 Overworld) while delivering `2.84x` faster view reads and zero outer decompression. Maintaining dual on-disk storage modes added substantial codec complexity, prevented zero-copy off-heap direct bind whenever `codec1 == 1`, coupled chunks to a mutable Layer 2 pattern arena, and forced users and downstream callers to carry `Mode A` / `Mode B` configuration flags and symbol names.

---

## Decision

1. **Single Authoritative On-Disk `.lca` Format:**
   - `.lca` on disk has **no storage-mode differentiation**. Every on-disk `ChunkFrame` uses the direct zero-LZ `LCA-ICD-3.0` layout (`BLOCK_MODE_DELTA_ROARING` / `BLOCK_MODE_FLAT_BITPACK`, `LIGHT_MODE_GRAY_PLANES` / opt-in Eikonal `B1`, columnar `extFlags` residuals).
   - Outer on-disk `LCD2` compression (`Mode B`), `dictPatternArena`, per-chunk inline header SEC-DED wrappers, and `lcd2-level` / `mode-b-lcd2` / `storage.lca-mode` configuration toggles are removed.
2. **Fail-Closed Reserved Header & Pointer Bits (`REQ-RTP-S-004`):**
   - Superblock `flags` (`0x0B`) bit `3` (`0x08`, formerly `DEFAULT_MODE_B`) is **reserved `0`**. Writers always emit `0`, and readers fail closed (`CBIT T1`) if set.
   - Atomic chunk pointer directory (`uint64[1024]`) bit `28` (formerly `codec1`) is **reserved `0`**. Writers (`LcaRegionWriter`, `LeafMapSubChunkPacketCodec`) always emit `0`, and readers (`LcaRegionReader#verifyReservedPointerBitZero`) fail closed (`CBIT T3`) if non-zero.
3. **Stateless Wire-Layer `LCD2` Scope:**
   - Pure-Java `LCD2` (`0x4C44`) framing is retained **exclusively** for stateless network streaming (`LcaRemoteStreamCodec`, `LcaWireStreamProtocol`, and `GoldLeaf` `LcaNetWireEngine`), never for on-disk `.lca` region files.
4. **Mode-Neutral API Surface:**
   - Public and internal Java identifiers drop the obsolete `ModeA` qualifier across `:anvil-api`, `:resource:LeafAnvil:*`, and `GoldLeaf`:
     - `LcaModeABlockSection` $\to$ `LcaBlockSection` (`OffHeapSectionSlice`, `DirectSectionRef`)
     - `LcaOffHeapModeAView` $\to$ `LcaOffHeapSectionView`
     - `LcaSectionBacking#fromOffHeapSectionSlice`, `isOffHeapLcaBacked`, `toDirectSectionRef`
     - `RawChunkFrameSnapshot#tryExtractBlockSection`, `DirectOffHeapChunkView#trySliceOffHeapSection`
     - `LcaRegionFileStorage#writeFreshChunkDirect`, `writeFreshChunkDirectOffHeap`
     - `LcaLiveArchive#saveFreshChunkDirect`, `saveFreshChunkDirectOffHeap`
     - `LcaV3Codec` removes `FEATURE_EIKONAL_MODE_A` and unifies write-side Eikonal gating under `FEATURE_EIKONAL_LIGHT` (opt-in on write, unconditionally supported on decode)
     - `GoldLeaf`: `LcaSectionPackKernel` (`goldleaf:lca_pack_sections`), `AutosaveLcaPackCoordinator`, `GoldLeafDirectBlockSectionBacking`, `GoldLeafOffHeapBlockSectionBacking`, `SectionLifecycleSpi#isStrictActiveLcaEnabled` / `strictActiveLcaEnabled`, and `storage.lca-active-strict`.

---

## Consequences

- **Positive:** Single canonical disk = memory representation; zero outer decompression on every read; simpler bit-rot recovery (`healRegionBitRot`) and zero-copy off-heap I/O without Mode B fallbacks; cleaner public API and user configuration.
- **Trade-off / Compatibility:** Any legacy on-disk archive written with bit `28 == 1` or superblock flags bit `3 == 1` is rejected fail-closed rather than silently unpacked. Callers upgrading to the renamed `:anvil-api` symbols update to the mode-neutral class and method names above.
