package io.github.dailystruggle.bytecode;

import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable zero-classloading static compatibility analysis report produced by
 * {@link CompatStaticAnalyzer} in pure Java 17 ({@code goldleaf-ADR-044} §4, §7.2, §8.1, §10.3;
 * {@code ADR-113}, {@code ADR-115}).
 *
 * <p>Consumed identically by GoldLeaf's boot-time preflight, zero-boot {@code --audit-plugins} CLI,
 * and JDK 25 load-time {@code PaperCompatIntakeTransformer} so preflight and runtime enforcement
 * remain deterministic and bit-for-bit aligned ({@code COMPAT-08}, {@code COMPAT-10}).</p>
 *
 * @governedBy goldleaf-ADR-044, ADR-113, ADR-115
 */
public record CompatStaticAnalysisReport(
        String artifactName,
        boolean declaredFoliaSupported,
        CompatTier compatTier,
        ClusterCompatibility clusterCompatibility,
        Set<DeviationCode> deviationCodes,
        List<CompatDiagnostic> diagnostics,
        List<HardeningFieldCandidate> safeInterfaceCollections,
        List<String> escalatedCollectionFields,
        List<String> cancellableEventHandlers,
        boolean usesVersionedCraftBukkit,
        boolean usesBukkitScheduler,
        boolean usesSyncTeleport,
        boolean usesReflection,
        boolean usesUnsafeOrJni,
        boolean autoDisableAiBitmaskGate,
        boolean corruptArchive,
        List<OwnershipCausalDiagnostic> ownershipDiagnostics
) {
    /**
     * Backward-compatible 16-argument constructor preserving callers that do not attach
     * server-ownership causal diagnostics.
     */
    public CompatStaticAnalysisReport(
            String artifactName,
            boolean declaredFoliaSupported,
            CompatTier compatTier,
            ClusterCompatibility clusterCompatibility,
            Set<DeviationCode> deviationCodes,
            List<CompatDiagnostic> diagnostics,
            List<HardeningFieldCandidate> safeInterfaceCollections,
            List<String> escalatedCollectionFields,
            List<String> cancellableEventHandlers,
            boolean usesVersionedCraftBukkit,
            boolean usesBukkitScheduler,
            boolean usesSyncTeleport,
            boolean usesReflection,
            boolean usesUnsafeOrJni,
            boolean autoDisableAiBitmaskGate,
            boolean corruptArchive
    ) {
        this(
                artifactName,
                declaredFoliaSupported,
                compatTier,
                clusterCompatibility,
                deviationCodes,
                diagnostics,
                safeInterfaceCollections,
                escalatedCollectionFields,
                cancellableEventHandlers,
                usesVersionedCraftBukkit,
                usesBukkitScheduler,
                usesSyncTeleport,
                usesReflection,
                usesUnsafeOrJni,
                autoDisableAiBitmaskGate,
                corruptArchive,
                List.of()
        );
    }
    /**
     * 5-tier deterministic plugin compatibility classification ({@code goldleaf-ADR-044} §10.3).
     */
    public enum CompatTier {
        NATIVE_FOLIA,
        COMPAT_AUTO_BRIDGED,
        COMPAT_INTAKE_REWRITTEN,
        COMPAT_ESCALATED_WARN,
        COMPAT_REJECTED_UNSAFE
    }

    /**
     * Additive multi-machine sharding classification ({@code goldleaf-ADR-044} §7.2).
     */
    public enum ClusterCompatibility {
        SHARD_READY,
        SHARD_WARN_LOCAL_HEAP,
        SHARD_UNSUPPORTED_LOCAL_CLOSURE
    }

    /**
     * Deliberate Paper-deviation diagnostic codes ({@code goldleaf-ADR-044} §8.1, {@code COMPAT-10}).
     */
    public enum DeviationCode {
        DEVIATION_SPARSE_LCA_RESIDENCY(true, "Use standard WorldEdit + PaperBulkBlockEditSpi instead of raw chunk/section array surgery."),
        DEVIATION_LCA_DISK_FORMAT(true, "Use PaperChunkDataReadSpi, LeafMap, api/anvil-api .lca adapters (LcaRegionReader/AnvilChunkView), or Bukkit/Paper async chunk APIs instead of raw .mca disk writes or NMS RegionFileStorage internals (or set storage.format: mca for legacy disk tools)."),
        DEVIATION_LCA_READ_ONLY_MCA(false, "Read-only .mca disk reader detected on an .lca world (unmodified Chunky falls back to World#isChunkGenerated). For map renderers, use PaperChunkDataReadSpi, LeafMap, the standalone BlueMap .lca RegionType addon (bluemap-lca-addon), api/anvil-api .lca adapters, or storage.format: mca."),
        DEVIATION_ZERO_ALLOC_CONNECTION(true, "Use Folia-native PacketEvents (Netty pipeline handlers) instead of ByteBuddy/reflective Connection surgery."),
        DEVIATION_REGIONIZER_INTERNALS(true, "Use public Bukkit World/Chunk async APIs instead of Moonrise/ThreadedRegionizer internal reflection."),
        DEVIATION_ENTITY_AI_BITMASK(false, "AI bitmask gate auto-disabled for compatibility; prefer GoldLeaf FakePlayer SPI or Folia-native entity releases."),
        DEVIATION_NATIVE_WORLDGEN_PIPELINE(true, "Use pure Bukkit ChunkGenerator/BiomeProvider or datapack worldgen instead of NMS NoiseChunk/ChunkStatus reflection.");

        private final boolean hardReject;
        private final String recommendedAlternative;

        DeviationCode(boolean hardReject, String recommendedAlternative) {
            this.hardReject = hardReject;
            this.recommendedAlternative = recommendedAlternative;
        }

        public boolean isHardReject() {
            return this.hardReject;
        }

        public String recommendedAlternative() {
            return this.recommendedAlternative;
        }
    }

    /**
     * Diagnostic entry identifying the exact class, method/member, code, severity, and recommendation.
     */
    public record CompatDiagnostic(
            String code,
            String severity,
            String className,
            String memberName,
            String message
    ) {
        public CompatDiagnostic {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(severity, "severity");
            Objects.requireNonNull(className, "className");
            Objects.requireNonNull(memberName, "memberName");
            Objects.requireNonNull(message, "message");
        }
    }

    /**
     * Interface-typed mutable collection field eligible for null-safe concurrent substitution on intake.
     */
    public record HardeningFieldCandidate(
            String ownerClass,
            String fieldName,
            String fieldDescriptor,
            String recommendedAdapter
    ) {
        public HardeningFieldCandidate {
            Objects.requireNonNull(ownerClass, "ownerClass");
            Objects.requireNonNull(fieldName, "fieldName");
            Objects.requireNonNull(fieldDescriptor, "fieldDescriptor");
            Objects.requireNonNull(recommendedAdapter, "recommendedAdapter");
        }
    }

    /**
     * Ownership-causal diagnostic produced by joining a plugin's call graph against a persisted
     * {@link io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot} ({@code REQ-OWN-005}).
     */
    public record OwnershipCausalDiagnostic(
            String code,
            String severity,
            String entrypoint,
            List<String> callChain,
            String targetServerMethod,
            String bridgeStatus,
            String message
    ) {
        public OwnershipCausalDiagnostic {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(severity, "severity");
            Objects.requireNonNull(entrypoint, "entrypoint");
            callChain = callChain == null ? List.of() : List.copyOf(callChain);
            targetServerMethod = targetServerMethod == null ? "" : targetServerMethod;
            bridgeStatus = bridgeStatus == null ? "NONE" : bridgeStatus;
            Objects.requireNonNull(message, "message");
        }
    }

    public CompatStaticAnalysisReport {
        Objects.requireNonNull(artifactName, "artifactName");
        Objects.requireNonNull(compatTier, "compatTier");
        Objects.requireNonNull(clusterCompatibility, "clusterCompatibility");
        deviationCodes = Set.copyOf(deviationCodes);
        diagnostics = List.copyOf(diagnostics);
        safeInterfaceCollections = List.copyOf(safeInterfaceCollections);
        escalatedCollectionFields = List.copyOf(escalatedCollectionFields);
        cancellableEventHandlers = List.copyOf(cancellableEventHandlers);
        ownershipDiagnostics = ownershipDiagnostics == null ? List.of() : List.copyOf(ownershipDiagnostics);
    }
}
