package io.github.dailystruggle.bytecode;

import io.github.dailystruggle.bytecode.BytecodeCausalGraphScanner.FieldDescriptorMeta;
import io.github.dailystruggle.bytecode.BytecodeCausalGraphScanner.MethodNode;
import io.github.dailystruggle.bytecode.BytecodeCausalGraphScanner.ParsedClass;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.ClusterCompatibility;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.CompatDiagnostic;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.CompatTier;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.DeviationCode;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.HardeningFieldCandidate;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.OwnershipCausalDiagnostic;
import io.github.dailystruggle.bytecode.ServerBoundaryPolicy.BoundaryVerdict;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.BridgeStatus;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.ObjectOwnership;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.ThreadDomain;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.MethodOwnershipSummary;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.AnalysisBudget;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.ClassSsaAnalysis;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.FieldAccessEvent;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.MethodCallEvent;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.MethodSsaAnalysis;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.SsaValue;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.ValueKind;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.MethodRef;

import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Pure Java 17 zero-classloading static compatibility &amp; deliberate-deviation analyzer for
 * Paper/Folia plugin JARs ({@code goldleaf-ADR-044} §4, §7.2, §8.1, §10.3; {@code ADR-113},
 * {@code ADR-115}).
 *
 * <p>Consumes an immutable {@link PluginArchiveIndex} once, retains per-class
 * {@link ClassSsaAnalysis} across the entire pass with {@code S-004} fail-loud handling, enforces
 * target-anchored {@link ServerBoundaryPolicy} checks for {@code Unsafe}, JNI, reflection, and
 * {@link DeviationCode} dataflow rules, and performs descriptor-exact
 * {@link ServerOwnershipSnapshot#resolveMethodWithHierarchy} ownership joins.</p>
 *
 * @governedBy goldleaf-ADR-044
 * @governedBy goldleaf-ADR-007
 * @governedBy ADR-113
 * @governedBy ADR-115
 * @trace REQ-RTP-S-003
 * @trace REQ-RTP-S-004
 * @trace REQ-RTP-S-005
 * @trace REQ-OWN-001
 * @trace REQ-OWN-005
 */
public final class CompatStaticAnalyzer {

    public static final String CODE_PACKED_RUNTIME_PAYLOAD = "COMPAT_PACKED_RUNTIME_PAYLOAD";
    public static final String CODE_LCA_SPI_ADAPTER_PRESENT = "COMPAT_LCA_SPI_ADAPTER_PRESENT";
    public static final String CODE_SPARSE_LCA_EAGER_MATERIALIZATION = "SPARSE_LCA_EAGER_MATERIALIZATION";
    public static final String CODE_COMPAT_PACKET_DTO_UNSAFE = "COMPAT_PACKET_DTO_UNSAFE";
    public static final String CODE_COMPAT_OPAQUE_UNSAFE = "COMPAT_OPAQUE_UNSAFE";
    public static final String CODE_COMPAT_OPAQUE_REFLECTION = "COMPAT_OPAQUE_REFLECTION";
    public static final String CODE_COMPAT_SERVER_REFLECTION = "COMPAT_SERVER_REFLECTION";
    public static final String CODE_SSA_PARSE_FAULT = "SSA_PARSE_FAULT";
    public static final String CODE_OWNERSHIP_OFF_THREAD_CALL = "OWNERSHIP_OFF_THREAD_CALL";
    public static final String CODE_OWNERSHIP_CROSS_REGION_CALL = "OWNERSHIP_CROSS_REGION_CALL";
    public static final String CODE_OWNERSHIP_UNSAFE_SHARED_STATE = "OWNERSHIP_UNSAFE_SHARED_STATE";
    public static final String CODE_OWNERSHIP_ADR044_BRIDGED = "OWNERSHIP_ADR044_BRIDGED";

    private static final int ACC_NATIVE = 0x0100;

    private static final Set<String> CANCELLABLE_EVENTS = Set.of(
            "BlockBreakEvent",
            "BlockPlaceEvent",
            "PlayerInteractEvent",
            "PlayerInteractEntityEvent",
            "EntityDamageEvent",
            "EntityDamageByEntityEvent",
            "InventoryClickEvent",
            "PlayerDropItemEvent",
            "PlayerMoveEvent",
            "PlayerTeleportEvent",
            "AsyncPlayerChatEvent",
            "PlayerChatEvent",
            "EntityExplodeEvent",
            "BlockExplodeEvent",
            "CreatureSpawnEvent"
    );

    private static final Set<String> COLLECTION_MUTATOR_METHODS = Set.of(
            "put",
            "putAll",
            "putIfAbsent",
            "compute",
            "computeIfAbsent",
            "computeIfPresent",
            "merge",
            "replace",
            "replaceAll",
            "remove",
            "removeAll",
            "removeIf",
            "retainAll",
            "clear",
            "add",
            "addAll",
            "addFirst",
            "addLast",
            "set",
            "push",
            "pop",
            "offer",
            "poll"
    );

    private static final Set<String> FOREIGN_TAINT_PROPAGATING_GETTERS = Set.of(
            "getLocation",
            "getBlock",
            "getChunk",
            "getWorld",
            "getEyeLocation",
            "getVehicle",
            "getPassenger",
            "getPassengers",
            "getTargetBlock",
            "getRelative",
            "getState",
            "getInventory",
            "getHandle"
    );

    private CompatStaticAnalyzer() {
    }

    /**
     * Scans a plugin {@code .jar} archive off-thread with zero classloading. Fails closed on
     * corrupt or truncated archives ({@code S-004}).
     */
    public static CompatStaticAnalysisReport analyzeJar(Path jarPath) {
        return analyzeJar(jarPath, null);
    }

    /**
     * Scans a plugin {@code .jar} archive off-thread with zero classloading, joining its call
     * graph and {@code invokedynamic} lambdas against a persisted {@link ServerOwnershipSnapshot}.
     */
    public static CompatStaticAnalysisReport analyzeJar(Path jarPath, ServerOwnershipSnapshot serverContracts) {
        Objects.requireNonNull(jarPath, "jarPath");
        PluginArchiveIndex index = PluginArchiveIndex.indexJar(jarPath, serverContracts);
        return analyzeArchive(index, serverContracts);
    }

    /**
     * Analyzes an in-memory map of raw {@code .class} bytecode arrays (useful for deterministic
     * unit tests and load-time inspection).
     */
    public static CompatStaticAnalysisReport analyzeClassBytes(
            String artifactName,
            boolean declaredFoliaSupported,
            Map<String, byte[]> classBytesByName) {
        return analyzeClassBytes(artifactName, declaredFoliaSupported, classBytesByName, null);
    }

    /**
     * Analyzes an in-memory map of raw {@code .class} bytecode arrays against an optional persisted
     * {@link ServerOwnershipSnapshot} ({@code REQ-OWN-005}).
     */
    public static CompatStaticAnalysisReport analyzeClassBytes(
            String artifactName,
            boolean declaredFoliaSupported,
            Map<String, byte[]> classBytesByName,
            ServerOwnershipSnapshot serverContracts) {
        Objects.requireNonNull(artifactName, "artifactName");
        Objects.requireNonNull(classBytesByName, "classBytesByName");
        PluginArchiveIndex index = PluginArchiveIndex.fromClassBytes(
                artifactName, declaredFoliaSupported, classBytesByName, Set.of(), serverContracts);
        return analyzeArchive(index, serverContracts);
    }

    /**
     * Analyzes a pre-indexed immutable {@link PluginArchiveIndex} using retained
     * {@link ClassSsaAnalysis}, {@link ServerBoundaryPolicy}, and optional descriptor-exact
     * {@link ServerOwnershipSnapshot} contracts.
     */
    public static CompatStaticAnalysisReport analyzeArchive(
            PluginArchiveIndex index,
            ServerOwnershipSnapshot serverContracts) {
        Objects.requireNonNull(index, "index");
        if (index.corruptArchive()) {
            return corruptArchiveReport(index.artifactName(), index.corruptEntry(), index.corruptReason());
        }

        String artifactName = index.artifactName();
        boolean declaredFoliaSupported = index.declaredFoliaSupported();
        Map<String, ParsedClass> classes = index.reachableParsedClasses();
        Map<String, byte[]> rawBytesByBinaryName = index.reachableClassBytes();

        EnumSet<DeviationCode> deviations = EnumSet.noneOf(DeviationCode.class);
        List<CompatDiagnostic> diagnostics = new ArrayList<>(index.archiveDiagnostics());
        List<HardeningFieldCandidate> safeInterfaceCollections = new ArrayList<>();
        List<String> escalatedCollectionFields = new ArrayList<>();
        List<String> cancellableEventHandlers = new ArrayList<>();

        // 1. Lift and RETAIN per-class SSA analysis across the full pass with S-004 fail-loud reporting.
        Map<String, ClassSsaAnalysis> ssaByClass = new LinkedHashMap<>(classes.size());
        Map<String, MethodSsaAnalysis> ssaMethodsByExactKey = new LinkedHashMap<>();
        for (Map.Entry<String, ParsedClass> entry : classes.entrySet()) {
            String binName = entry.getKey();
            byte[] bytes = rawBytesByBinaryName.get(binName);
            if (bytes == null) {
                continue;
            }
            try {
                ClassSsaAnalysis clsSsa = SsaReferenceOwnershipAnalyzer.analyzeClassBytes(bytes, AnalysisBudget.DEFAULT);
                if (clsSsa == null) {
                    diagnostics.add(new CompatDiagnostic(
                            CODE_SSA_PARSE_FAULT,
                            "WARNING",
                            binName,
                            "<class>",
                            "SSA lifter returned null for reachable class " + binName + "; falling back to descriptor metadata."));
                    continue;
                }
                ssaByClass.put(binName, clsSsa);
                for (MethodSsaAnalysis ms : clsSsa.methods()) {
                    ssaMethodsByExactKey.put(ms.methodKey(), ms);
                    if (ms.budgetExceeded()) {
                        diagnostics.add(new CompatDiagnostic(
                                SsaReferenceOwnershipAnalyzer.ANALYSIS_BUDGET_EXCEEDED,
                                "WARNING",
                                binName,
                                ms.methodName(),
                                "SSA method budget exceeded (" + ms.budgetReason()
                                        + "); falling back to conservative descriptor checks for this method."));
                    }
                }
            } catch (RuntimeException ex) {
                diagnostics.add(new CompatDiagnostic(
                        CODE_SSA_PARSE_FAULT,
                        "WARNING",
                        binName,
                        "<class>",
                        "SSA analysis fault in " + binName + " (" + ex.getClass().getSimpleName()
                                + "): " + ex.getMessage()));
            }
        }

        // 2. Compute transitive protected-server interaction cone, inter-procedural caller-arg types,
        //    sparse inter-procedural .mca/.lca path-fragment propagation, and SPI/.lca adapter presence.
        Set<String> serverInteractingClasses = computeServerInteractingClasses(classes, ssaByClass);
        Map<String, Map<Integer, Set<String>>> propagatedParamTypes = computePropagatedParamTypes(ssaByClass);
        boolean hasLcaOrSpiAdapter = archiveProvidesLcaOrChunkReadSpiAdapter(classes, ssaByClass);
        PropagatedPathFragments propagatedPathFragments = computePropagatedStringFragments(
                classes, ssaByClass, ssaMethodsByExactKey);

        // 3. Collect thread-safe field initializers across <clinit>, <init>, and onEnable.
        Set<String> threadSafeInitializedFields = collectThreadSafeInitializedFields(ssaByClass);

        // 4. Track collection field access sites across methods/domains for shared-state escalation.
        Map<String, Set<String>> fieldAccessingMethods = new HashMap<>();
        Map<String, Boolean> fieldAccessedInLambdaOrAsync = new HashMap<>();
        for (ClassSsaAnalysis clsSsa : ssaByClass.values()) {
            String binOwner = clsSsa.rawClass().thisClass().replace('/', '.');
            for (MethodSsaAnalysis ms : clsSsa.methods()) {
                String mKey = ms.methodKey();
                boolean isLambdaOrRun = ms.methodName().startsWith("lambda$")
                        || "run".equals(ms.methodName())
                        || "call".equals(ms.methodName());
                for (FieldAccessEvent fa : ms.fieldAccesses()) {
                    String fKey = fa.fieldRef().owner().replace('/', '.') + "#" + fa.fieldRef().name();
                    if (!"<clinit>".equals(ms.methodName()) && !"<init>".equals(ms.methodName())) {
                        fieldAccessingMethods.computeIfAbsent(fKey, ignored -> new HashSet<>()).add(mKey);
                        if (isLambdaOrRun) {
                            fieldAccessedInLambdaOrAsync.put(fKey, Boolean.TRUE);
                        }
                    }
                }
            }
            ParsedClass pc = classes.get(binOwner);
            if (pc != null) {
                for (MethodNode mn : pc.methods().values()) {
                    if (mn.isEventHandler() && mn.eventTypeSimpleName() != null
                            && mn.eventTypeSimpleName().startsWith("Async")) {
                        MethodSsaAnalysis ms = ssaMethodsByExactKey.get(
                                pc.binaryClassName().replace('.', '/') + "#" + mn.name() + mn.descriptor());
                        if (ms != null) {
                            for (FieldAccessEvent fa : ms.fieldAccesses()) {
                                String fKey = fa.fieldRef().owner().replace('/', '.') + "#" + fa.fieldRef().name();
                                fieldAccessedInLambdaOrAsync.put(fKey, Boolean.TRUE);
                            }
                        }
                    }
                }
            }
        }

        boolean usesVersionedCb = false;
        boolean usesBukkitScheduler = false;
        boolean usesSyncTeleport = false;
        boolean usesReflection = false;
        boolean usesUnsafeOrJni = false;
        boolean autoDisableAiBitmaskGate = false;
        boolean hasUnliftableSyncTrap = false;
        boolean hasMutableLocalHeapState = false;
        boolean hasNonSerializableCrossRegionClosure = false;

        Set<String> emittedDiagKeys = new HashSet<>();

        // 5. Analyze each reachable class using retained SSA + ServerBoundaryPolicy.
        for (Map.Entry<String, ParsedClass> entry : classes.entrySet()) {
            String className = entry.getKey();
            ParsedClass pc = entry.getValue();
            boolean classTouchesProtectedServer = serverInteractingClasses.contains(className);
            boolean classRefsByteBuddy = false;
            boolean classRefsConnectionInternal = false;

            for (String ref : pc.referencedClasses()) {
                if (ref.startsWith("org.bukkit.craftbukkit.v1_")) {
                    usesVersionedCb = true;
                }
                if (ref.startsWith("net.bytebuddy.") || ref.contains(".bytebuddy.")) {
                    classRefsByteBuddy = true;
                }
                if (ref.endsWith("net.minecraft.network.Connection")
                        || ref.endsWith("ClientboundLevelChunkPacketData")) {
                    classRefsConnectionInternal = true;
                }
            }

            // Interface-only safe collection hardening vs shared mutable concrete collection escalation.
            for (FieldDescriptorMeta field : pc.declaredFieldMeta().values()) {
                String desc = field.descriptor();
                String fKey = className + "#" + field.name();
                if (field.isThreadSafeType() || threadSafeInitializedFields.contains(fKey)) {
                    if (!field.isFinal() || desc.contains("Map") || desc.contains("Set") || desc.contains("List")) {
                        hasMutableLocalHeapState = true;
                    }
                    continue;
                }
                if (desc.equals("Ljava/util/Map;")) {
                    hasMutableLocalHeapState = true;
                    safeInterfaceCollections.add(new HardeningFieldCandidate(
                            className, field.name(), desc, "NullSafeConcurrentMap"));
                } else if (desc.equals("Ljava/util/Set;")) {
                    hasMutableLocalHeapState = true;
                    safeInterfaceCollections.add(new HardeningFieldCandidate(
                            className, field.name(), desc, "NullSafeConcurrentSet"));
                } else if (desc.equals("Ljava/util/List;")) {
                    hasMutableLocalHeapState = true;
                    safeInterfaceCollections.add(new HardeningFieldCandidate(
                            className, field.name(), desc, "ConcurrentListAdapter"));
                } else if (field.isUnsafeCollection()) {
                    hasMutableLocalHeapState = true;
                    boolean isSharedField = field.isStatic()
                            || Boolean.TRUE.equals(fieldAccessedInLambdaOrAsync.get(fKey))
                            || fieldAccessingMethods.getOrDefault(fKey, Set.of()).size() > 1;
                    if (isSharedField) {
                        escalatedCollectionFields.add(fKey + ":" + desc);
                    }
                }
            }

            // Cancellable events, accessOrderLinkedHashMap, and JNI declarations from ParsedClass + SSA.
            for (MethodNode method : pc.methods().values()) {
                if ((method.accessFlags() & ACC_NATIVE) != 0) {
                    Set<String> sigTypes = extractMethodSignatureTypes(method.descriptor());
                    BoundaryVerdict jniVerdict = ServerBoundaryPolicy.classifyNativeJniMethod(
                            sigTypes, classTouchesProtectedServer);
                    if (jniVerdict == BoundaryVerdict.PROVEN_SERVER_CROSSING) {
                        usesUnsafeOrJni = true;
                        diagnostics.add(new CompatDiagnostic(
                                "COMPAT_NATIVE_JNI",
                                "CRITICAL",
                                className,
                                method.name(),
                                "Native JNI method signature interacts with protected server internals (COMPAT-08)."));
                    } else if (jniVerdict == BoundaryVerdict.OPAQUE_WARN) {
                        diagnostics.add(new CompatDiagnostic(
                                "COMPAT_SHADED_UTILITY_JNI",
                                "WARNING",
                                className,
                                method.name(),
                                "Native JNI method inside server-interacting class; signature does not expose protected server types."));
                    } else {
                        diagnostics.add(new CompatDiagnostic(
                                "COMPAT_SHADED_UTILITY_JNI",
                                "INFO",
                                className,
                                method.name(),
                                "Self-contained non-server native JNI method (codec/driver/utility)."));
                    }
                }

                if (method.isEventHandler() && isCancellableEvent(method.eventTypeSimpleName(), method.descriptor())) {
                    cancellableEventHandlers.add(className + "#" + method.name());
                }
                if (method.callsAccessOrderLinkedHashMap()) {
                    escalatedCollectionFields.add(className + "#" + method.name() + ":accessOrderLinkedHashMap");
                }
            }

            ClassSsaAnalysis clsSsa = ssaByClass.get(className);
            if (clsSsa == null) {
                continue;
            }

            for (MethodSsaAnalysis ms : clsSsa.methods()) {
                boolean methodCallsBukkitSyncScheduler = false;
                boolean methodCallsTeleport = false;
                boolean methodCallsTeleportAsync = false;
                boolean methodHasIteratorRemove = false;
                Map<Integer, Set<String>> paramHints = propagatedParamTypes.getOrDefault(ms.methodKey(), Map.of());

                for (MethodCallEvent ev : ms.methodCalls()) {
                    if (ev.lambdaMetafactory()) {
                        continue;
                    }
                    MethodRef target = ev.target();
                    String owner = target.owner();
                    String name = target.name();
                    String desc = target.descriptor();

                    if (owner.startsWith("org/bukkit/craftbukkit/v1_")) {
                        usesVersionedCb = true;
                    }
                    if (owner.endsWith("/BukkitScheduler") || owner.endsWith("/BukkitRunnable")) {
                        usesBukkitScheduler = true;
                        if (!name.contains("Asynchronously")) {
                            methodCallsBukkitSyncScheduler = true;
                        }
                    }
                    if ("teleportAsync".equals(name)) {
                        methodCallsTeleportAsync = true;
                    } else if (ServerBoundaryPolicy.isExactBukkitSyncTeleportCall(owner, name, desc)) {
                        usesSyncTeleport = true;
                        methodCallsTeleport = true;
                    }
                    if ("java/util/Iterator".equals(owner) && "remove".equals(name)) {
                        methodHasIteratorRemove = true;
                    }

                    // Direct (non-reflective) protected-server deviation calls
                    if (ServerBoundaryPolicy.isProtectedServerInternal(owner)) {
                        DeviationCode directDev = ServerBoundaryPolicy.classifyDeviationForServerTypeOrSymbol(
                                Set.of(owner), null);
                        if (directDev == DeviationCode.DEVIATION_LCA_DISK_FORMAT
                                || directDev == DeviationCode.DEVIATION_REGIONIZER_INTERNALS) {
                            addDeviationOnce(emittedDiagKeys, deviations, diagnostics, directDev, className, ms.methodName());
                        }
                    }

                    // Direct LevelChunk#getSections() / ChunkAccess#getSections() eagerly materializes sparse LcaNativeChunk sections
                    if ("getSections".equals(name)
                            && ("net/minecraft/world/level/chunk/LevelChunk".equals(owner)
                                    || "net/minecraft/world/level/chunk/ChunkAccess".equals(owner))) {
                        addDiagOnce(emittedDiagKeys, diagnostics, new CompatDiagnostic(
                                CODE_SPARSE_LCA_EAGER_MATERIALIZATION,
                                "WARNING",
                                className,
                                ms.methodName(),
                                "Direct " + owner + "#getSections() eagerly materializes sparse LcaNativeChunk sections "
                                        + "(DEVIATION_SPARSE_LCA_RESIDENCY); prefer PaperChunkDataReadSpi or proxy-tier translation."));
                    }

                    // ByteBuddy targeting Connection internals
                    if (classRefsByteBuddy && classRefsConnectionInternal
                            && (owner.startsWith("net/bytebuddy/") || owner.contains("/bytebuddy/"))) {
                        addDeviationOnce(emittedDiagKeys, deviations, diagnostics,
                                DeviationCode.DEVIATION_ZERO_ALLOC_CONNECTION, className, ms.methodName());
                    }

                    // Dataflow-backed DEVIATION_LCA_DISK_FORMAT / DEVIATION_LCA_READ_ONLY_MCA at file-open sinks
                    if (ServerBoundaryPolicy.isFileOpenSink(owner, name, desc) && !ev.arguments().isEmpty()) {
                        Set<String> pathFragments = resolvePropagatedStringFragments(
                                ms, ev.arguments().get(0), propagatedPathFragments);
                        if (ServerBoundaryPolicy.isMcaRegionPathFragments(pathFragments)) {
                            if (hasLcaOrSpiAdapter) {
                                addDiagOnce(emittedDiagKeys, diagnostics, new CompatDiagnostic(
                                        CODE_LCA_SPI_ADAPTER_PRESENT,
                                        "INFO",
                                        className,
                                        ms.methodName(),
                                        "Raw .mca file-open fallback detected alongside PaperChunkDataReadSpi / .lca adapter."));
                            } else if (ServerBoundaryPolicy.isPluginPrivateSidecarMcaPath(pathFragments)) {
                                addDiagOnce(emittedDiagKeys, diagnostics, new CompatDiagnostic(
                                        "COMPAT_PLUGIN_SIDECAR_MCA",
                                        "INFO",
                                        className,
                                        ms.methodName(),
                                        "Plugin-private .mca sidecar storage detected outside Minecraft world region/ directory."));
                            } else {
                                boolean writeMode = isWriteModeFileOpenSite(ms, ev, owner, name);
                                DeviationCode code = writeMode
                                        ? DeviationCode.DEVIATION_LCA_DISK_FORMAT
                                        : DeviationCode.DEVIATION_LCA_READ_ONLY_MCA;
                                addDeviationOnce(emittedDiagKeys, deviations, diagnostics,
                                        code, className, ms.methodName());
                            }
                        }
                    }

                    // Target-anchored Unsafe evaluation
                    if ("sun/misc/Unsafe".equals(owner) || "jdk/internal/misc/Unsafe".equals(owner)) {
                        Set<String> targetTypes = resolveUnsafeTargetTypes(ms, ev, paramHints);
                        BoundaryVerdict verdict = ServerBoundaryPolicy.classifyUnsafeSite(
                                name, targetTypes, classTouchesProtectedServer);
                        if (verdict == BoundaryVerdict.PROVEN_SERVER_CROSSING) {
                            usesUnsafeOrJni = true;
                            addDiagOnce(emittedDiagKeys, diagnostics, new CompatDiagnostic(
                                    "COMPAT_UNSAFE_MEMORY",
                                    "CRITICAL",
                                    className,
                                    ms.methodName(),
                                    "Unsafe#" + name + " targets protected server type(s) " + targetTypes
                                            + " (COMPAT-08)."));
                            DeviationCode unsafeDev = ServerBoundaryPolicy.classifyDeviationForServerTypeOrSymbol(
                                    targetTypes, null);
                            if (unsafeDev != null) {
                                if (unsafeDev == DeviationCode.DEVIATION_ENTITY_AI_BITMASK) {
                                    autoDisableAiBitmaskGate = true;
                                }
                                addDeviationOnce(emittedDiagKeys, deviations, diagnostics,
                                        unsafeDev, className, ms.methodName());
                            }
                        } else if (verdict == BoundaryVerdict.OPAQUE_WARN) {
                            boolean isPacketDto = !targetTypes.isEmpty()
                                    && targetTypes.stream().allMatch(ServerBoundaryPolicy::isPacketDtoServerType);
                            String code = isPacketDto ? CODE_COMPAT_PACKET_DTO_UNSAFE : CODE_COMPAT_OPAQUE_UNSAFE;
                            addDiagOnce(emittedDiagKeys, diagnostics, new CompatDiagnostic(
                                    code,
                                    "WARNING",
                                    className,
                                    ms.methodName(),
                                    isPacketDto
                                            ? "Scoped Unsafe#" + name + " on NMS packet DTO type(s) " + targetTypes
                                            : "Unsafe#" + name + " with opaque target provenance inside server-interacting class."));
                        }
                        continue;
                    }

                    // Receiver-anchored & specificity-tiered reflection evaluation
                    if (isReflectionCall(owner, name)) {
                        usesReflection = true;
                        ReflectionEvaluation refEval = evaluateReflectionCall(ms, ev, paramHints);
                        if (refEval.versionedCraftBukkit) {
                            usesVersionedCb = true;
                        }
                        if (refEval.verdict == BoundaryVerdict.PROVEN_SERVER_CROSSING) {
                            if (refEval.deviationCode != null) {
                                if (refEval.deviationCode == DeviationCode.DEVIATION_ENTITY_AI_BITMASK) {
                                    autoDisableAiBitmaskGate = true;
                                }
                                addDeviationOnce(emittedDiagKeys, deviations, diagnostics,
                                        refEval.deviationCode, className, ms.methodName());
                            } else if (!refEval.versionedCraftBukkit) {
                                boolean onlyPacketDto = !refEval.resolvedTypes.isEmpty()
                                        && refEval.resolvedTypes.stream().allMatch(ServerBoundaryPolicy::isPacketDtoServerType);
                                boolean targetsGoldLeafEngine = refEval.resolvedTypes.stream()
                                        .anyMatch(t -> t != null && t.startsWith("dev/leafcraft/"));
                                boolean isReadOnlyClassProbe = "java/lang/Class".equals(owner) && "forName".equals(name);
                                if (onlyPacketDto) {
                                    addDiagOnce(emittedDiagKeys, diagnostics, new CompatDiagnostic(
                                            CODE_COMPAT_PACKET_DTO_UNSAFE,
                                            "WARNING",
                                            className,
                                            ms.methodName(),
                                            "Reflective access (" + owner + "#" + name
                                                    + ") targets NMS packet DTO type(s) " + refEval.resolvedTypes + "."));
                                } else if (targetsGoldLeafEngine && !isReadOnlyClassProbe) {
                                    usesUnsafeOrJni = true;
                                    addDiagOnce(emittedDiagKeys, diagnostics, new CompatDiagnostic(
                                            "COMPAT_UNSAFE_MEMORY",
                                            "CRITICAL",
                                            className,
                                            ms.methodName(),
                                            "Reflective access (" + owner + "#" + name
                                                    + ") targets GoldLeaf internal engine type(s) " + refEval.resolvedTypes + "."));
                                } else if (!isReadOnlyClassProbe) {
                                    // Non-deviation Mojang/CraftBukkit reflection is handled by GoldLeafReflectionIntake
                                    // (COMPAT_INTAKE_REWRITTEN) rather than hard-rejecting as sun.misc.Unsafe corruption.
                                    addDiagOnce(emittedDiagKeys, diagnostics, new CompatDiagnostic(
                                            CODE_COMPAT_SERVER_REFLECTION,
                                            "WARNING",
                                            className,
                                            ms.methodName(),
                                            "Reflective access (" + owner + "#" + name
                                                    + ") targets server type(s) " + refEval.resolvedTypes
                                                    + "; monitor/rewrite via GoldLeafReflectionIntake."));
                                }
                            }
                        } else if (refEval.verdict == BoundaryVerdict.OPAQUE_WARN) {
                            addDiagOnce(emittedDiagKeys, diagnostics, new CompatDiagnostic(
                                    CODE_COMPAT_OPAQUE_REFLECTION,
                                    "WARNING",
                                    className,
                                    ms.methodName(),
                                    "Opaque reflective access (" + owner + "#" + name
                                            + ") without proven server-type receiver; monitor via TickHazardMonitor."));
                        }
                    }
                }

                if (methodHasIteratorRemove) {
                    safeInterfaceCollections.removeIf(
                            c -> c.ownerClass().equals(className) && c.fieldDescriptor().equals("Ljava/util/List;"));
                }

                if (methodCallsTeleport && !methodCallsTeleportAsync && !ms.descriptor().endsWith(")V")) {
                    hasUnliftableSyncTrap = true;
                    diagnostics.add(new CompatDiagnostic(
                            "COMPAT_UNLIFTABLE_SYNC_CONTINUATION",
                            "WARNING",
                            className,
                            ms.methodName(),
                            "Non-void method invokes synchronous teleport; cannot be auto-lifted into a void tail continuation (COMPAT-05)."));
                }

                if (methodCallsBukkitSyncScheduler && !pc.indyFunctionalSites().isEmpty()) {
                    hasNonSerializableCrossRegionClosure = true;
                }
            }
        }

        // 6. Descriptor-exact ServerOwnershipSnapshot join using retained ClassSsaAnalysis (REQ-OWN-005).
        List<OwnershipCausalDiagnostic> ownershipDiagnostics = new ArrayList<>();
        boolean hasOwnershipEscalation = false;
        if (serverContracts != null) {
            Set<String> hardeningFieldKeys = new HashSet<>();
            for (HardeningFieldCandidate hfc : safeInterfaceCollections) {
                hardeningFieldKeys.add(hfc.ownerClass() + "#" + hfc.fieldName());
            }
            hasOwnershipEscalation = joinWithServerOwnershipContracts(
                    classes,
                    ssaByClass,
                    ssaMethodsByExactKey,
                    threadSafeInitializedFields,
                    declaredFoliaSupported,
                    hardeningFieldKeys,
                    serverContracts,
                    diagnostics,
                    ownershipDiagnostics);
        }

        // 7. Compute deterministic 5-tier classification (COMPAT-08, §10.3).
        CompatTier tier = computeCompatTier(
                declaredFoliaSupported,
                deviations,
                usesUnsafeOrJni,
                usesVersionedCb,
                usesBukkitScheduler,
                usesSyncTeleport,
                usesReflection,
                !safeInterfaceCollections.isEmpty(),
                !escalatedCollectionFields.isEmpty() || hasUnliftableSyncTrap || hasOwnershipEscalation);

        // 8. Compute additive clusterCompatibility (§7.2).
        ClusterCompatibility clusterCompat;
        if (hasNonSerializableCrossRegionClosure || hasUnliftableSyncTrap) {
            clusterCompat = ClusterCompatibility.SHARD_UNSUPPORTED_LOCAL_CLOSURE;
        } else if (hasMutableLocalHeapState) {
            clusterCompat = ClusterCompatibility.SHARD_WARN_LOCAL_HEAP;
        } else {
            clusterCompat = ClusterCompatibility.SHARD_READY;
        }

        return new CompatStaticAnalysisReport(
                artifactName,
                declaredFoliaSupported,
                tier,
                clusterCompat,
                deviations,
                diagnostics,
                safeInterfaceCollections,
                escalatedCollectionFields,
                cancellableEventHandlers,
                usesVersionedCb,
                usesBukkitScheduler,
                usesSyncTeleport,
                usesReflection,
                usesUnsafeOrJni,
                autoDisableAiBitmaskGate,
                false,
                ownershipDiagnostics);
    }

    // -------------------------------------------------------------------------
    // Server-Interaction Call Cone & Inter-Procedural Parameter Provenance
    // -------------------------------------------------------------------------

    private static Set<String> computeServerInteractingClasses(
            Map<String, ParsedClass> classes,
            Map<String, ClassSsaAnalysis> ssaByClass) {
        Set<String> touching = new LinkedHashSet<>();
        Map<String, Set<String>> reverseEdges = new HashMap<>();

        for (Map.Entry<String, ParsedClass> e : classes.entrySet()) {
            String bin = e.getKey();
            ParsedClass pc = e.getValue();
            if (ServerBoundaryPolicy.isProtectedServerInternal(pc.superClassName())) {
                touching.add(bin);
            }
            for (String iface : pc.interfaces()) {
                if (ServerBoundaryPolicy.isProtectedServerInternal(iface)) {
                    touching.add(bin);
                }
            }
            for (String ref : pc.referencedClasses()) {
                if (ServerBoundaryPolicy.isProtectedServerInternal(ref)) {
                    touching.add(bin);
                }
                if (classes.containsKey(ref) && !ref.equals(bin)) {
                    reverseEdges.computeIfAbsent(ref, ignored -> new HashSet<>()).add(bin);
                }
            }
        }

        // Also propagate from callers passing protected server types into helper classes (callee -> caller and caller -> callee for Unsafe helpers).
        Map<String, Set<String>> forwardEdges = new HashMap<>();
        for (Map.Entry<String, ClassSsaAnalysis> e : ssaByClass.entrySet()) {
            String callerBin = e.getKey();
            for (MethodSsaAnalysis ms : e.getValue().methods()) {
                for (MethodCallEvent ev : ms.methodCalls()) {
                    if (ev.lambdaMetafactory()) {
                        continue;
                    }
                    String targetOwnerBin = ev.target().owner().replace('/', '.');
                    if (ServerBoundaryPolicy.isProtectedServerInternal(ev.target().owner())) {
                        touching.add(callerBin);
                    }
                    if (classes.containsKey(targetOwnerBin) && !targetOwnerBin.equals(callerBin)) {
                        reverseEdges.computeIfAbsent(targetOwnerBin, ignored -> new HashSet<>()).add(callerBin);
                        forwardEdges.computeIfAbsent(callerBin, ignored -> new HashSet<>()).add(targetOwnerBin);
                    }
                }
            }
        }

        // Propagate backwards: if A calls B and B touches protected server internals, A touches protected server internals.
        Deque<String> queue = new ArrayDeque<>(touching);
        while (!queue.isEmpty()) {
            String cur = queue.removeFirst();
            for (String caller : reverseEdges.getOrDefault(cur, Set.of())) {
                if (touching.add(caller)) {
                    queue.addLast(caller);
                }
            }
        }

        // Propagate 1 hop forward only when a caller directly passes a protected-server argument to a callee!
        for (ClassSsaAnalysis clsSsa : ssaByClass.values()) {
            for (MethodSsaAnalysis ms : clsSsa.methods()) {
                for (MethodCallEvent ev : ms.methodCalls()) {
                    if (ev.lambdaMetafactory()) {
                        continue;
                    }
                    String targetBin = ev.target().owner().replace('/', '.');
                    if (!classes.containsKey(targetBin)) {
                        continue;
                    }
                    for (SsaValue arg : ev.arguments()) {
                        for (String cls : SsaReferenceOwnershipAnalyzer.resolveTargetClassNames(ms, arg)) {
                            if (ServerBoundaryPolicy.isProtectedServerInternal(cls)) {
                                touching.add(targetBin);
                            }
                        }
                    }
                }
            }
        }
        return touching;
    }

    /**
     * Propagates concrete SSA target class names from callers into archive helper method parameters
     * (bounded fixpoint, max 3 rounds) so helper-wrapped {@code Unsafe} and reflection sites retain
     * full target-type provenance.
     */
    private static Map<String, Map<Integer, Set<String>>> computePropagatedParamTypes(
            Map<String, ClassSsaAnalysis> ssaByClass) {
        Map<String, Map<Integer, Set<String>>> paramTypesByMethod = new HashMap<>();
        for (int round = 0; round < 3; round++) {
            boolean changed = false;
            for (ClassSsaAnalysis clsSsa : ssaByClass.values()) {
                for (MethodSsaAnalysis ms : clsSsa.methods()) {
                    Map<Integer, Set<String>> callerHints = paramTypesByMethod.getOrDefault(ms.methodKey(), Map.of());
                    for (MethodCallEvent ev : ms.methodCalls()) {
                        if (ev.lambdaMetafactory()) {
                            continue;
                        }
                        String calleeKey = ev.target().owner() + "#" + ev.target().name() + ev.target().descriptor();
                        List<SsaValue> args = ev.arguments();
                        for (int i = 0; i < args.size(); i++) {
                            Set<String> argTypes = resolveTypesWithParamHints(ms, args.get(i), callerHints);
                            for (String t : argTypes) {
                                if (!ServerBoundaryPolicy.isOpaqueType(t)) {
                                    boolean added = paramTypesByMethod
                                            .computeIfAbsent(calleeKey, ignored -> new HashMap<>())
                                            .computeIfAbsent(i, ignored -> new LinkedHashSet<>())
                                            .add(t);
                                    if (added) {
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (!changed) {
                break;
            }
        }
        return paramTypesByMethod;
    }

    private static Set<String> resolveTypesWithParamHints(
            MethodSsaAnalysis ms,
            SsaValue val,
            Map<Integer, Set<String>> paramHints) {
        Set<String> direct = SsaReferenceOwnershipAnalyzer.resolveTargetClassNames(ms, val);
        Set<String> out = new LinkedHashSet<>(direct);
        if (val != null) {
            addParamHintsForValue(ms, val, paramHints, out, new HashSet<>(), 0);
        }
        // If we have concrete propagated types from callers, drop pure java/lang/Object opacity when all callers are concrete.
        if (out.size() > 1 && out.contains("java/lang/Object")) {
            Set<String> nonOpaque = new LinkedHashSet<>();
            for (String t : out) {
                if (!ServerBoundaryPolicy.isOpaqueType(t)) {
                    nonOpaque.add(t);
                }
            }
            if (!nonOpaque.isEmpty()) {
                return nonOpaque;
            }
        }
        return out;
    }

    private static void addParamHintsForValue(
            MethodSsaAnalysis ms,
            SsaValue val,
            Map<Integer, Set<String>> paramHints,
            Set<String> out,
            Set<Integer> visited,
            int depth) {
        if (val == null || depth > 8 || (val.id() > 0 && !visited.add(val.id()))) {
            return;
        }
        if (val.kind() == ValueKind.PARAM && val.paramIndex() >= 0) {
            Set<String> hints = paramHints.get(val.paramIndex());
            if (hints != null) {
                out.addAll(hints);
            }
            return;
        }
        Map<Integer, SsaValue> byId = ms.valuesById();
        if (val.kind() == ValueKind.CHECKCAST || val.kind() == ValueKind.PHI) {
            for (int id : val.argValueIds()) {
                addParamHintsForValue(ms, byId.get(id), paramHints, out, visited, depth + 1);
            }
        } else if (val.kind() == ValueKind.CALL_RESULT) {
            if ("java/lang/Object".equals(val.ownerClass()) && "getClass".equals(val.memberName())
                    && val.receiverValueId() > 0) {
                addParamHintsForValue(ms, byId.get(val.receiverValueId()), paramHints, out, visited, depth + 1);
            } else if ("java/lang/Class".equals(val.ownerClass())
                    && ("getDeclaredField".equals(val.memberName()) || "getField".equals(val.memberName())
                    || "getDeclaredMethod".equals(val.memberName()) || "getMethod".equals(val.memberName()))
                    && val.receiverValueId() > 0) {
                addParamHintsForValue(ms, byId.get(val.receiverValueId()), paramHints, out, visited, depth + 1);
            } else if (("sun/misc/Unsafe".equals(val.ownerClass()) || "jdk/internal/misc/Unsafe".equals(val.ownerClass()))
                    && "allocateInstance".equals(val.memberName())
                    && !val.argValueIds().isEmpty()) {
                addParamHintsForValue(ms, byId.get(val.argValueIds().get(0)), paramHints, out, visited, depth + 1);
            }
        }
    }

    private static final int MAX_PROPAGATED_PATH_FRAGMENTS_PER_SLOT = 16;
    private static final int MAX_PATH_PROPAGATION_ROUNDS = 6;
    private static final int ACC_STATIC = 0x0008;

    private record SamBinding(
            String targetMethodKey,
            int capturedArgCount,
            int targetParamCount,
            boolean constructor) {
    }

    private record PropagatedPathFragments(
            Map<String, Set<String>> returnFragments,
            Map<String, Map<Integer, Set<String>>> paramFragments,
            Map<String, Set<String>> fieldFragments,
            Map<String, Set<String>> subtypeKeysByDeclaredOwner,
            Map<String, List<SamBinding>> samBindingsByInterfaceMethod) {

        static final PropagatedPathFragments EMPTY = new PropagatedPathFragments(
                Map.of(), Map.of(), Map.of(), Map.of(), Map.of());
    }

    private static boolean archiveProvidesLcaOrChunkReadSpiAdapter(
            Map<String, ParsedClass> classes,
            Map<String, ClassSsaAnalysis> ssaByClass) {
        for (ParsedClass pc : classes.values()) {
            if (pc.superClassName() != null && ServerBoundaryPolicy.isLcaOrChunkReadSpiAdapter(pc.superClassName())) {
                return true;
            }
            for (String iface : pc.interfaces()) {
                if (ServerBoundaryPolicy.isLcaOrChunkReadSpiAdapter(iface)) {
                    return true;
                }
            }
            for (String ref : pc.referencedClasses()) {
                if (ServerBoundaryPolicy.isLcaOrChunkReadSpiAdapter(ref)) {
                    return true;
                }
            }
        }
        for (ClassSsaAnalysis clsSsa : ssaByClass.values()) {
            for (MethodSsaAnalysis ms : clsSsa.methods()) {
                for (MethodCallEvent ev : ms.methodCalls()) {
                    if (ServerBoundaryPolicy.isLcaOrChunkReadSpiAdapter(ev.target().owner())) {
                        return true;
                    }
                }
                for (FieldAccessEvent fa : ms.fieldAccesses()) {
                    if (ServerBoundaryPolicy.isLcaOrChunkReadSpiAdapter(fa.fieldRef().owner())) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * Sparse, early-exiting bounded inter-procedural SSA fixpoint propagating {@code .mca},
     * {@code .lca}, and {@code region/} path fragments across method returns, call arguments,
     * fields, archive subtype overrides, and {@code LambdaMetafactory} SAM bindings.
     */
    private static PropagatedPathFragments computePropagatedStringFragments(
            Map<String, ParsedClass> classes,
            Map<String, ClassSsaAnalysis> ssaByClass,
            Map<String, MethodSsaAnalysis> ssaMethodsByExactKey) {
        boolean hasFileOpenSink = false;
        boolean hasPathLiteral = false;
        outer:
        for (ClassSsaAnalysis clsSsa : ssaByClass.values()) {
            for (MethodSsaAnalysis ms : clsSsa.methods()) {
                if (!hasFileOpenSink) {
                    for (MethodCallEvent ev : ms.methodCalls()) {
                        if (ServerBoundaryPolicy.isFileOpenSink(
                                ev.target().owner(), ev.target().name(), ev.target().descriptor())) {
                            hasFileOpenSink = true;
                            break;
                        }
                    }
                }
                if (!hasPathLiteral) {
                    for (SsaValue v : ms.valuesById().values()) {
                        if ((v.constantString() != null
                                && ServerBoundaryPolicy.isMcaOrLcaPathFragment(v.constantString()))
                                || (v.provenanceKey() != null
                                && v.provenanceKey().startsWith("CONCAT_RECIPE:")
                                && ServerBoundaryPolicy.isMcaOrLcaPathFragment(v.provenanceKey()))) {
                            hasPathLiteral = true;
                            break;
                        }
                    }
                }
                if (hasFileOpenSink && hasPathLiteral) {
                    break outer;
                }
            }
        }
        if (!hasFileOpenSink || !hasPathLiteral) {
            return PropagatedPathFragments.EMPTY;
        }

        Map<String, Set<String>> subtypeKeysByDeclaredOwner = buildArchiveSubtypeMap(classes);
        Map<String, List<SamBinding>> samBindingsByInterfaceMethod = collectSamBindings(classes, ssaByClass);

        Map<String, Set<String>> returnFragments = new HashMap<>();
        Map<String, Map<Integer, Set<String>>> paramFragments = new HashMap<>();
        Map<String, Set<String>> fieldFragments = new HashMap<>();
        PropagatedPathFragments state = new PropagatedPathFragments(
                returnFragments,
                paramFragments,
                fieldFragments,
                subtypeKeysByDeclaredOwner,
                samBindingsByInterfaceMethod);

        for (int round = 0; round < MAX_PATH_PROPAGATION_ROUNDS; round++) {
            boolean changed = false;
            for (ClassSsaAnalysis clsSsa : ssaByClass.values()) {
                for (MethodSsaAnalysis ms : clsSsa.methods()) {
                    for (FieldAccessEvent fa : ms.fieldAccesses()) {
                        if (fa.write() && fa.writtenValue() != null) {
                            Set<String> frags = resolvePropagatedStringFragments(ms, fa.writtenValue(), state);
                            if (!frags.isEmpty()) {
                                String fieldKey = fa.fieldRef().owner() + "#" + fa.fieldRef().name();
                                if (addBoundedFragments(fieldFragments, fieldKey, frags)) {
                                    changed = true;
                                }
                            }
                        }
                    }
                    for (SsaValue ret : ms.returnValues()) {
                        Set<String> frags = resolvePropagatedStringFragments(ms, ret, state);
                        if (!frags.isEmpty()) {
                            if (addBoundedFragments(returnFragments, ms.methodKey(), frags)) {
                                changed = true;
                            }
                        }
                    }
                    for (MethodCallEvent ev : ms.methodCalls()) {
                        List<SsaValue> args = ev.arguments();
                        if (args.isEmpty()) {
                            continue;
                        }
                        if (ev.lambdaMetafactory()) {
                            MethodRef target = ev.lambdaTarget();
                            if (target == null) {
                                continue;
                            }
                            String targetKey = target.owner() + "#" + target.name() + target.descriptor();
                            boolean boundInstance = !"<init>".equals(target.name())
                                    && isInstanceMethod(ssaMethodsByExactKey, targetKey)
                                    && args.size() > 0;
                            int baseOffset = boundInstance ? -1 : 0;
                            for (int i = 0; i < args.size(); i++) {
                                int paramIdx = i + baseOffset;
                                if (paramIdx < 0) {
                                    continue;
                                }
                                Set<String> frags = resolvePropagatedStringFragments(ms, args.get(i), state);
                                if (!frags.isEmpty() && addBoundedParamFragments(paramFragments, targetKey, paramIdx, frags)) {
                                    changed = true;
                                }
                            }
                            continue;
                        }
                        String owner = ev.target().owner();
                        String name = ev.target().name();
                        String desc = ev.target().descriptor();
                        String calleeKey = owner + "#" + name + desc;
                        Set<String> subtypes = subtypeKeysByDeclaredOwner.getOrDefault(owner, Set.of());
                        List<SamBinding> samBindings = samBindingsByInterfaceMethod.getOrDefault(
                                owner + "#" + name, List.of());

                        for (int i = 0; i < args.size(); i++) {
                            Set<String> frags = resolvePropagatedStringFragments(ms, args.get(i), state);
                            if (frags.isEmpty()) {
                                continue;
                            }
                            if (ssaMethodsByExactKey.containsKey(calleeKey)
                                    && addBoundedParamFragments(paramFragments, calleeKey, i, frags)) {
                                changed = true;
                            }
                            for (String subInternal : subtypes) {
                                String subKey = subInternal + "#" + name + desc;
                                if (ssaMethodsByExactKey.containsKey(subKey)
                                        && addBoundedParamFragments(paramFragments, subKey, i, frags)) {
                                    changed = true;
                                }
                            }
                            for (SamBinding sb : samBindings) {
                                boolean dropReceiver = !sb.constructor()
                                        && isInstanceMethod(ssaMethodsByExactKey, sb.targetMethodKey())
                                        && (sb.capturedArgCount() + args.size() == sb.targetParamCount() + 1);
                                int paramIdx = sb.capturedArgCount() + i - (dropReceiver ? 1 : 0);
                                if (paramIdx >= 0
                                        && addBoundedParamFragments(paramFragments, sb.targetMethodKey(), paramIdx, frags)) {
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
            if (!changed) {
                break;
            }
        }
        return state;
    }

    private static Map<String, Set<String>> buildArchiveSubtypeMap(Map<String, ParsedClass> classes) {
        Map<String, Set<String>> subtypesBySuper = new HashMap<>();
        for (ParsedClass pc : classes.values()) {
            String subInternal = pc.binaryClassName().replace('.', '/');
            Deque<String> queue = new ArrayDeque<>();
            Set<String> visited = new HashSet<>();
            if (pc.superClassName() != null) {
                queue.add(pc.superClassName());
            }
            queue.addAll(pc.interfaces());
            while (!queue.isEmpty()) {
                String supBin = queue.poll();
                if (supBin == null || "java.lang.Object".equals(supBin) || !visited.add(supBin)) {
                    continue;
                }
                String supInternal = supBin.replace('.', '/');
                ParsedClass supParsed = classes.get(supBin);
                if (supParsed != null) {
                    subtypesBySuper.computeIfAbsent(supInternal, ignored -> new LinkedHashSet<>()).add(subInternal);
                    if (supParsed.superClassName() != null) {
                        queue.add(supParsed.superClassName());
                    }
                    queue.addAll(supParsed.interfaces());
                }
            }
        }
        return subtypesBySuper;
    }

    private static Map<String, List<SamBinding>> collectSamBindings(
            Map<String, ParsedClass> classes,
            Map<String, ClassSsaAnalysis> ssaByClass) {
        Map<String, List<SamBinding>> bindings = new HashMap<>();
        for (ClassSsaAnalysis clsSsa : ssaByClass.values()) {
            for (MethodSsaAnalysis ms : clsSsa.methods()) {
                for (MethodCallEvent ev : ms.methodCalls()) {
                    if (!ev.lambdaMetafactory() || ev.lambdaTarget() == null) {
                        continue;
                    }
                    String samInterface = extractReturnInternalClassName(ev.target().descriptor());
                    if (samInterface == null || !classes.containsKey(samInterface.replace('/', '.'))) {
                        continue;
                    }
                    MethodRef target = ev.lambdaTarget();
                    String targetKey = target.owner() + "#" + target.name() + target.descriptor();
                    int targetParamCount = BytecodeSsaLifter.parseMethodParamDescriptors(target.descriptor()).size();
                    SamBinding binding = new SamBinding(
                            targetKey,
                            ev.arguments().size(),
                            targetParamCount,
                            "<init>".equals(target.name()));
                    List<SamBinding> list = bindings.computeIfAbsent(
                            samInterface + "#" + ev.target().name(), ignored -> new ArrayList<>());
                    if (!list.contains(binding)) {
                        list.add(binding);
                    }
                }
            }
        }
        return bindings;
    }

    private static String extractReturnInternalClassName(String methodDescriptor) {
        if (methodDescriptor == null) {
            return null;
        }
        int close = methodDescriptor.lastIndexOf(')');
        if (close < 0 || close + 1 >= methodDescriptor.length()) {
            return null;
        }
        String ret = methodDescriptor.substring(close + 1);
        if (ret.startsWith("L") && ret.endsWith(";") && ret.length() > 2) {
            return ret.substring(1, ret.length() - 1);
        }
        return null;
    }

    private static boolean isInstanceMethod(
            Map<String, MethodSsaAnalysis> ssaMethodsByExactKey,
            String methodKey) {
        MethodSsaAnalysis ms = ssaMethodsByExactKey.get(methodKey);
        return ms != null && (ms.accessFlags() & ACC_STATIC) == 0;
    }

    private static boolean addBoundedFragments(
            Map<String, Set<String>> map,
            String key,
            Set<String> incoming) {
        Set<String> slot = map.computeIfAbsent(key, ignored -> new LinkedHashSet<>());
        boolean changed = false;
        for (String frag : incoming) {
            if (slot.size() >= MAX_PROPAGATED_PATH_FRAGMENTS_PER_SLOT) {
                break;
            }
            if (slot.add(frag)) {
                changed = true;
            }
        }
        return changed;
    }

    private static boolean addBoundedParamFragments(
            Map<String, Map<Integer, Set<String>>> map,
            String methodKey,
            int paramIndex,
            Set<String> incoming) {
        Map<Integer, Set<String>> byParam = map.computeIfAbsent(methodKey, ignored -> new HashMap<>());
        Set<String> slot = byParam.computeIfAbsent(paramIndex, ignored -> new LinkedHashSet<>());
        boolean changed = false;
        for (String frag : incoming) {
            if (slot.size() >= MAX_PROPAGATED_PATH_FRAGMENTS_PER_SLOT) {
                break;
            }
            if (slot.add(frag)) {
                changed = true;
            }
        }
        return changed;
    }

    private static Set<String> resolvePropagatedStringFragments(
            MethodSsaAnalysis method,
            SsaValue value,
            PropagatedPathFragments state) {
        if (method == null || value == null || value.kind() == ValueKind.UNKNOWN) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        resolvePropagatedStringFragmentsRec(method, value, state, out, new HashSet<>(), 0);
        return out.isEmpty() ? Set.of() : Collections.unmodifiableSet(out);
    }

    private static void resolvePropagatedStringFragmentsRec(
            MethodSsaAnalysis method,
            SsaValue value,
            PropagatedPathFragments state,
            Set<String> out,
            Set<Integer> visited,
            int depth) {
        if (value == null || depth > 20 || out.size() >= MAX_PROPAGATED_PATH_FRAGMENTS_PER_SLOT) {
            return;
        }
        if (value.id() > 0 && !visited.add(value.id())) {
            return;
        }
        if (value.constantString() != null && ServerBoundaryPolicy.isMcaOrLcaPathFragment(value.constantString())) {
            out.add(value.constantString());
        }
        String prov = value.provenanceKey();
        if (prov != null && prov.startsWith("CONCAT_RECIPE:")) {
            extractRelevantRecipeParts(prov.substring("CONCAT_RECIPE:".length()), out);
        }
        Map<Integer, SsaValue> byId = method.valuesById();
        switch (value.kind()) {
            case PARAM -> {
                if (value.paramIndex() >= 0) {
                    Map<Integer, Set<String>> byParam = state.paramFragments().get(method.methodKey());
                    if (byParam != null) {
                        copyBounded(byParam.get(value.paramIndex()), out);
                    }
                }
            }
            case INSTANCE_FIELD, STATIC_FIELD -> {
                if (value.ownerClass() != null && value.memberName() != null) {
                    copyBounded(state.fieldFragments().get(value.ownerClass() + "#" + value.memberName()), out);
                }
            }
            case CHECKCAST, PHI -> {
                for (int argId : value.argValueIds()) {
                    resolvePropagatedStringFragmentsRec(method, byId.get(argId), state, out, visited, depth + 1);
                }
            }
            case FRESH_NEW -> {
                boolean isFileCtor = "java/io/File".equals(value.typeDescriptor())
                        || "Ljava/io/File;".equals(value.typeDescriptor());
                for (MethodCallEvent call : method.methodCalls()) {
                    if ("<init>".equals(call.target().name())
                            && call.receiver() != null
                            && call.receiver().id() == value.id()) {
                        for (SsaValue arg : call.arguments()) {
                            if (isFileCtor && arg.constantString() != null
                                    && ServerBoundaryPolicy.isPluginPrivateSubdirName(arg.constantString())) {
                                out.add(ServerBoundaryPolicy.PLUGIN_PRIVATE_SUBDIR_MARKER
                                        + arg.constantString().toLowerCase(java.util.Locale.ROOT));
                            }
                            resolvePropagatedStringFragmentsRec(method, arg, state, out, visited, depth + 1);
                        }
                    }
                }
            }
            case CALL_RESULT -> {
                String owner = value.ownerClass();
                boolean jdkPathOrStringOp = "java/lang/String".equals(owner)
                        || "java/lang/StringBuilder".equals(owner)
                        || "java/lang/StringBuffer".equals(owner)
                        || "java/io/File".equals(owner)
                        || "java/nio/file/Path".equals(owner)
                        || "java/nio/file/Paths".equals(owner)
                        || "java/net/URI".equals(owner)
                        || ("java/util/Objects".equals(owner)
                        && value.memberName() != null
                        && value.memberName().startsWith("requireNonNull"))
                        || (prov != null && (prov.startsWith("CONCAT_RECIPE:") || prov.startsWith("INDY@")));
                if (jdkPathOrStringOp) {
                    boolean isPathResolve = ("java/nio/file/Path".equals(owner) && "resolve".equals(value.memberName()))
                            || ("java/nio/file/Paths".equals(owner) && "get".equals(value.memberName()));
                    if (value.receiverValueId() > 0) {
                        resolvePropagatedStringFragmentsRec(
                                method, byId.get(value.receiverValueId()), state, out, visited, depth + 1);
                    }
                    for (int argId : value.argValueIds()) {
                        SsaValue argVal = byId.get(argId);
                        if (isPathResolve && argVal != null && argVal.constantString() != null
                                && ServerBoundaryPolicy.isPluginPrivateSubdirName(argVal.constantString())) {
                            out.add(ServerBoundaryPolicy.PLUGIN_PRIVATE_SUBDIR_MARKER
                                    + argVal.constantString().toLowerCase(java.util.Locale.ROOT));
                        }
                        resolvePropagatedStringFragmentsRec(
                                method, argVal, state, out, visited, depth + 1);
                    }
                }
                if (owner != null && value.memberName() != null && value.memberDescriptor() != null) {
                    String exactKey = owner + "#" + value.memberName() + value.memberDescriptor();
                    copyBounded(state.returnFragments().get(exactKey), out);
                    for (String subInternal : state.subtypeKeysByDeclaredOwner().getOrDefault(owner, Set.of())) {
                        copyBounded(state.returnFragments().get(
                                subInternal + "#" + value.memberName() + value.memberDescriptor()), out);
                    }
                    for (SamBinding sb : state.samBindingsByInterfaceMethod().getOrDefault(
                            owner + "#" + value.memberName(), List.of())) {
                        copyBounded(state.returnFragments().get(sb.targetMethodKey()), out);
                    }
                }
            }
            default -> { /* no path fragments */ }
        }
    }

    private static void extractRelevantRecipeParts(String recipe, Set<String> out) {
        if (recipe == null || recipe.isEmpty()) {
            return;
        }
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < recipe.length(); i++) {
            char c = recipe.charAt(i);
            if (c == '\u0001' || c == '\u0002') {
                if (!current.isEmpty() && out.size() < MAX_PROPAGATED_PATH_FRAGMENTS_PER_SLOT) {
                    String part = current.toString();
                    if (ServerBoundaryPolicy.isMcaOrLcaPathFragment(part)) {
                        out.add(part);
                    }
                }
                current.setLength(0);
            } else {
                current.append(c);
            }
        }
        if (!current.isEmpty() && out.size() < MAX_PROPAGATED_PATH_FRAGMENTS_PER_SLOT) {
            String part = current.toString();
            if (ServerBoundaryPolicy.isMcaOrLcaPathFragment(part)) {
                out.add(part);
            }
        }
    }

    private static boolean isWriteModeFileOpenSite(
            MethodSsaAnalysis ms,
            MethodCallEvent ev,
            String owner,
            String name) {
        Set<String> modeFragments = Set.of();
        if ("java/io/RandomAccessFile".equals(owner) && "<init>".equals(name) && ev.arguments().size() >= 2) {
            modeFragments = SsaReferenceOwnershipAnalyzer.resolveStringFragments(ms, ev.arguments().get(1));
        }
        Set<String> openOptions = Set.of();
        if (("java/nio/channels/FileChannel".equals(owner) && "open".equals(name))
                || ("java/nio/file/Files".equals(owner) && "newByteChannel".equals(name))) {
            openOptions = collectOpenOptionFieldNames(ms, ev);
        }
        return ServerBoundaryPolicy.isWriteModeFileOpen(owner, name, modeFragments, openOptions);
    }

    private static Set<String> collectOpenOptionFieldNames(MethodSsaAnalysis ms, MethodCallEvent ev) {
        Set<String> options = new LinkedHashSet<>();
        Map<Integer, SsaValue> byId = ms.valuesById();
        for (int i = 1; i < ev.arguments().size(); i++) {
            collectOpenOptionsFromValue(byId, ev.arguments().get(i), options, new HashSet<>(), 0);
        }
        for (FieldAccessEvent fa : ms.fieldAccesses()) {
            if (!fa.write()
                    && "java/nio/file/StandardOpenOption".equals(fa.fieldRef().owner())
                    && fa.pc() <= ev.pc()) {
                options.add(fa.fieldRef().name());
            }
        }
        return options;
    }

    private static void collectOpenOptionsFromValue(
            Map<Integer, SsaValue> byId,
            SsaValue val,
            Set<String> out,
            Set<Integer> visited,
            int depth) {
        if (val == null || depth > 8 || (val.id() > 0 && !visited.add(val.id()))) {
            return;
        }
        if (val.kind() == ValueKind.STATIC_FIELD
                && "java/nio/file/StandardOpenOption".equals(val.ownerClass())
                && val.memberName() != null) {
            out.add(val.memberName());
            return;
        }
        for (int argId : val.argValueIds()) {
            collectOpenOptionsFromValue(byId, byId.get(argId), out, visited, depth + 1);
        }
    }

    private static void copyBounded(Set<String> source, Set<String> target) {
        if (source == null || source.isEmpty()) {
            return;
        }
        for (String frag : source) {
            if (target.size() >= MAX_PROPAGATED_PATH_FRAGMENTS_PER_SLOT) {
                break;
            }
            target.add(frag);
        }
    }

    // -------------------------------------------------------------------------
    // Target-Anchored Unsafe & Reflection Helpers
    // -------------------------------------------------------------------------

    private static Set<String> resolveUnsafeTargetTypes(
            MethodSsaAnalysis ms,
            MethodCallEvent ev,
            Map<Integer, Set<String>> paramHints) {
        String name = ev.target().name();
        List<SsaValue> args = ev.arguments();
        if (args.isEmpty()) {
            return Set.of();
        }
        if ("allocateInstance".equals(name)) {
            return resolveTypesWithParamHints(ms, args.get(0), paramHints);
        }
        if ("objectFieldOffset".equals(name) || "staticFieldOffset".equals(name) || "staticFieldBase".equals(name)) {
            Set<String> ownerTypes = new LinkedHashSet<>(
                    SsaReferenceOwnershipAnalyzer.resolveReflectiveOwnerClassNames(ms, args.get(0)));
            addParamHintsForValue(ms, args.get(0), paramHints, ownerTypes, new HashSet<>(), 0);
            return ownerTypes;
        }
        // put*/get*/compareAndSwap*/getAndSet* with object base (first arg is Object, not primitive long address)
        List<String> paramDescs = BytecodeSsaLifter.parseMethodParamDescriptors(ev.target().descriptor());
        if (!paramDescs.isEmpty() && paramDescs.get(0).startsWith("L")) {
            return resolveTypesWithParamHints(ms, args.get(0), paramHints);
        }
        return Set.of();
    }

    private static boolean isReflectionCall(String owner, String name) {
        if ("java/lang/Class".equals(owner)) {
            return "forName".equals(name)
                    || "getDeclaredField".equals(name)
                    || "getField".equals(name)
                    || "getDeclaredMethod".equals(name)
                    || "getMethod".equals(name)
                    || "getDeclaredFields".equals(name)
                    || "getDeclaredMethods".equals(name);
        }
        if ("java/lang/reflect/Field".equals(owner)) {
            return name.startsWith("get") || name.startsWith("set");
        }
        if ("java/lang/reflect/Method".equals(owner)) {
            return "invoke".equals(name);
        }
        return "java/lang/invoke/MethodHandles$Lookup".equals(owner)
                && (name.startsWith("find") || name.startsWith("unreflect"));
    }

    private record ReflectionEvaluation(
            BoundaryVerdict verdict,
            DeviationCode deviationCode,
            Set<String> resolvedTypes,
            boolean versionedCraftBukkit
    ) {
    }

    private static ReflectionEvaluation evaluateReflectionCall(
            MethodSsaAnalysis ms,
            MethodCallEvent ev,
            Map<Integer, Set<String>> paramHints) {
        String owner = ev.target().owner();
        String name = ev.target().name();
        List<SsaValue> args = ev.arguments();

        Set<String> resolvedTypes = new LinkedHashSet<>();
        Set<String> memberNames = new LinkedHashSet<>();
        Set<String> targetClassLiterals = new LinkedHashSet<>();
        boolean versionedCb = false;

        if ("java/lang/Class".equals(owner) && "forName".equals(name)) {
            if (!args.isEmpty()) {
                targetClassLiterals.addAll(SsaReferenceOwnershipAnalyzer.resolveStringConstants(ms, args.get(0)));
                for (String clsLit : targetClassLiterals) {
                    if (clsLit.contains("org.bukkit.craftbukkit.v1_")) {
                        versionedCb = true;
                    }
                    resolvedTypes.add(clsLit.replace('.', '/'));
                }
            }
        } else if ("java/lang/Class".equals(owner)) {
            resolvedTypes.addAll(resolveTypesWithParamHints(ms, ev.receiver(), paramHints));
            if (!args.isEmpty() && ("getDeclaredField".equals(name) || "getField".equals(name)
                    || "getDeclaredMethod".equals(name) || "getMethod".equals(name))) {
                memberNames.addAll(SsaReferenceOwnershipAnalyzer.resolveStringConstants(ms, args.get(0)));
            }
        } else if ("java/lang/reflect/Field".equals(owner) || "java/lang/reflect/Method".equals(owner)) {
            resolvedTypes.addAll(SsaReferenceOwnershipAnalyzer.resolveReflectiveOwnerClassNames(ms, ev.receiver()));
            addParamHintsForValue(ms, ev.receiver(), paramHints, resolvedTypes, new HashSet<>(), 0);
            memberNames.addAll(SsaReferenceOwnershipAnalyzer.resolveReflectiveMemberNames(ms, ev.receiver()));
            if (!args.isEmpty() && args.get(0) != null && !"NULL".equals(args.get(0).provenanceKey())) {
                resolvedTypes.addAll(resolveTypesWithParamHints(ms, args.get(0), paramHints));
            }
        } else if ("java/lang/invoke/MethodHandles$Lookup".equals(owner)) {
            if (name.startsWith("find") && !args.isEmpty()) {
                resolvedTypes.addAll(resolveTypesWithParamHints(ms, args.get(0), paramHints));
                if (args.size() >= 2) {
                    memberNames.addAll(SsaReferenceOwnershipAnalyzer.resolveStringConstants(ms, args.get(1)));
                }
            } else if (name.startsWith("unreflect") && !args.isEmpty()) {
                resolvedTypes.addAll(SsaReferenceOwnershipAnalyzer.resolveReflectiveOwnerClassNames(ms, args.get(0)));
                memberNames.addAll(SsaReferenceOwnershipAnalyzer.resolveReflectiveMemberNames(ms, args.get(0)));
            }
        }

        for (String t : resolvedTypes) {
            if (t.startsWith("org/bukkit/craftbukkit/v1_")) {
                versionedCb = true;
            }
        }

        // Remove java/lang/Object if we already have concrete types resolved from either the Field or target arg.
        if (resolvedTypes.size() > 1 && resolvedTypes.contains("java/lang/Object")) {
            Set<String> concrete = new LinkedHashSet<>();
            for (String t : resolvedTypes) {
                if (!ServerBoundaryPolicy.isOpaqueType(t)) {
                    concrete.add(t);
                }
            }
            if (!concrete.isEmpty()) {
                resolvedTypes = concrete;
            }
        }

        BoundaryVerdict worst = BoundaryVerdict.SAFE_NON_SERVER;
        DeviationCode dev = null;

        if (!targetClassLiterals.isEmpty()) {
            for (String clsLit : targetClassLiterals) {
                BoundaryVerdict v = ServerBoundaryPolicy.classifyReflectionSite(resolvedTypes, null, clsLit);
                if (v.ordinal() > worst.ordinal()) {
                    worst = v;
                }
                if (dev == null && v == BoundaryVerdict.PROVEN_SERVER_CROSSING) {
                    dev = ServerBoundaryPolicy.classifyDeviationForServerTypeOrSymbol(resolvedTypes, clsLit);
                }
            }
        } else if (!memberNames.isEmpty()) {
            for (String mName : memberNames) {
                BoundaryVerdict v = ServerBoundaryPolicy.classifyReflectionSite(resolvedTypes, mName, null);
                if (v.ordinal() > worst.ordinal()) {
                    worst = v;
                }
                if (dev == null && v == BoundaryVerdict.PROVEN_SERVER_CROSSING) {
                    dev = ServerBoundaryPolicy.classifyDeviationForServerTypeOrSymbol(resolvedTypes, mName);
                }
            }
        } else {
            worst = ServerBoundaryPolicy.classifyReflectionSite(resolvedTypes, null, null);
            if (worst == BoundaryVerdict.PROVEN_SERVER_CROSSING) {
                dev = ServerBoundaryPolicy.classifyDeviationForServerTypeOrSymbol(resolvedTypes, null);
            }
        }

        return new ReflectionEvaluation(worst, dev, resolvedTypes, versionedCb);
    }

    // -------------------------------------------------------------------------
    // Thread-Safe Initializers (<clinit>, <init>, onEnable)
    // -------------------------------------------------------------------------

    private static Set<String> collectThreadSafeInitializedFields(Map<String, ClassSsaAnalysis> ssaByClass) {
        Set<String> safeFields = new HashSet<>();
        for (ClassSsaAnalysis clsSsa : ssaByClass.values()) {
            for (MethodSsaAnalysis ms : clsSsa.methods()) {
                String mn = ms.methodName();
                if (!"<clinit>".equals(mn) && !"<init>".equals(mn) && !"onEnable".equals(mn)) {
                    continue;
                }
                for (FieldAccessEvent fa : ms.fieldAccesses()) {
                    if (fa.write() && isThreadSafePluginInitValue(fa.writtenValue())) {
                        String ownerBin = fa.fieldRef().owner().replace('/', '.');
                        safeFields.add(ownerBin + "#" + fa.fieldRef().name());
                    }
                }
            }
        }
        return safeFields;
    }

    // -------------------------------------------------------------------------
    // Descriptor-Exact Ownership Join, SSA Cross-Region, Caller Locks & Wrappers
    // -------------------------------------------------------------------------

    private record PluginReachNode(
            String methodKey,
            String methodDisplaySymbol,
            String entrypointSymbol,
            ThreadDomain domain,
            boolean callerHoldsLock,
            List<String> callChain
    ) {
    }

    private static boolean joinWithServerOwnershipContracts(
            Map<String, ParsedClass> classes,
            Map<String, ClassSsaAnalysis> ssaByClass,
            Map<String, MethodSsaAnalysis> ssaMethodsByExactKey,
            Set<String> threadSafeInitializedFields,
            boolean declaredFoliaSupported,
            Set<String> hardeningFieldKeys,
            ServerOwnershipSnapshot serverContracts,
            List<CompatDiagnostic> diagnostics,
            List<OwnershipCausalDiagnostic> ownershipDiagnostics) {
        // Map exact SSA method keys ("pkg/Cls#name(desc)") to ParsedClass and MethodNode.
        Map<String, ParsedClass> ownerByExactKey = new HashMap<>();
        Map<String, MethodNode> parsedNodeByExactKey = new HashMap<>();
        for (ParsedClass pc : classes.values()) {
            String ownerInternal = pc.binaryClassName().replace('.', '/');
            for (MethodNode mn : pc.methods().values()) {
                String exactKey = ownerInternal + "#" + mn.name() + mn.descriptor();
                ownerByExactKey.put(exactKey, pc);
                parsedNodeByExactKey.put(exactKey, mn);
            }
        }

        // 1. Structurally resolve custom plugin scheduler wrappers via transitive functional-param forwarding!
        Map<String, ThreadDomain> customSchedulerWrappers = resolveCustomSchedulerWrappers(ssaMethodsByExactKey);

        // 2. Extract exact SSA lambda & Runnable handoffs using OwnershipLattice + resolved custom wrappers.
        Map<String, ThreadDomain> lambdaHandoffDomains = new HashMap<>();
        Set<String> asyncRunnableClasses = new HashSet<>();
        Set<String> syncRunnableClasses = new HashSet<>();

        for (MethodSsaAnalysis ms : ssaMethodsByExactKey.values()) {
            for (MethodCallEvent ev : ms.methodCalls()) {
                if (ev.lambdaMetafactory()) {
                    continue;
                }
                ThreadDomain targetDomain = classifyCallHandoffDomain(ev, customSchedulerWrappers);
                if (targetDomain == null) {
                    continue;
                }
                for (SsaValue arg : ev.arguments()) {
                    if (arg == null) {
                        continue;
                    }
                    if (arg.lambdaTarget() != null) {
                        String lamExactKey = arg.lambdaTarget().owner() + "#"
                                + arg.lambdaTarget().name() + arg.lambdaTarget().descriptor();
                        lambdaHandoffDomains.put(lamExactKey, targetDomain);
                    } else if (arg.typeDescriptor() != null
                            && arg.typeDescriptor().startsWith("L")
                            && arg.typeDescriptor().endsWith(";")) {
                        String argCls = arg.typeDescriptor()
                                .substring(1, arg.typeDescriptor().length() - 1)
                                .replace('/', '.');
                        if (targetDomain == ThreadDomain.ASYNC_POOL) {
                            asyncRunnableClasses.add(argCls);
                        } else if (targetDomain == ThreadDomain.REGION_TICK
                                || targetDomain == ThreadDomain.GLOBAL_REGION) {
                            syncRunnableClasses.add(argCls);
                        }
                    }
                }
            }
        }

        // 3. Seed plugin entrypoints with their execution ThreadDomain.
        Deque<PluginReachNode> queue = new ArrayDeque<>();
        Map<String, PluginReachNode> visited = new LinkedHashMap<>();

        for (Map.Entry<String, MethodSsaAnalysis> e : ssaMethodsByExactKey.entrySet()) {
            String exactKey = e.getKey();
            MethodSsaAnalysis ms = e.getValue();
            ParsedClass pc = ownerByExactKey.get(exactKey);
            MethodNode mn = parsedNodeByExactKey.get(exactKey);
            if (pc == null || mn == null) {
                continue;
            }
            ThreadDomain rootDomain = classifyPluginEntrypointDomain(
                    pc.binaryClassName(), mn, exactKey, pc.superClassName(), pc.interfaces(),
                    lambdaHandoffDomains, asyncRunnableClasses, syncRunnableClasses);
            if (rootDomain != null) {
                String disp = pc.binaryClassName() + "#" + ms.methodName();
                boolean initLock = (ms.accessFlags() & 0x0020) != 0; // ACC_SYNCHRONIZED
                String visitKey = exactKey + "|" + rootDomain.name() + "|" + initLock;
                if (!visited.containsKey(visitKey)) {
                    PluginReachNode node = new PluginReachNode(
                            exactKey, disp, disp, rootDomain, initLock, List.of(disp));
                    visited.put(visitKey, node);
                    queue.addLast(node);
                }
            }
        }

        // 4. Descriptor-exact BFS through plugin call graph & lambdas with caller lock propagation (depth <= 10).
        while (!queue.isEmpty()) {
            PluginReachNode cur = queue.removeFirst();
            if (cur.callChain().size() >= 10) {
                continue;
            }
            MethodSsaAnalysis ms = ssaMethodsByExactKey.get(cur.methodKey());
            if (ms == null) {
                continue;
            }
            for (MethodCallEvent ev : ms.methodCalls()) {
                boolean edgeLocked = cur.callerHoldsLock() || !ev.activeLocks().isEmpty();
                if (ev.lambdaMetafactory() && ev.lambdaTarget() != null) {
                    String lamKey = ev.lambdaTarget().owner() + "#"
                            + ev.lambdaTarget().name() + ev.lambdaTarget().descriptor();
                    if (ssaMethodsByExactKey.containsKey(lamKey)) {
                        ThreadDomain lamDomain = lambdaHandoffDomains.getOrDefault(lamKey, cur.domain());
                        // Lambdas passed to async/region schedulers do NOT inherit the caller's monitor lock.
                        boolean lamLocked = !lambdaHandoffDomains.containsKey(lamKey) && edgeLocked;
                        enqueueReachNode(queue, visited, cur, lamKey,
                                ev.lambdaTarget().owner().replace('/', '.') + "#" + ev.lambdaTarget().name(),
                                lamDomain, lamLocked);
                    }
                    continue;
                }
                MethodRef target = ev.target();
                String calleeKey = target.owner() + "#" + target.name() + target.descriptor();
                if (ssaMethodsByExactKey.containsKey(calleeKey)) {
                    enqueueReachNode(queue, visited, cur, calleeKey,
                            target.owner().replace('/', '.') + "#" + target.name(),
                            cur.domain(), edgeLocked);
                }
            }
        }

        // 5. Evaluate exact server contracts, per-SsaValue cross-region provenance, and locked shared-state mutations.
        boolean hasEscalation = false;
        Set<String> emittedKeys = new HashSet<>();

        for (PluginReachNode node : visited.values()) {
            MethodSsaAnalysis ms = ssaMethodsByExactKey.get(node.methodKey());
            ParsedClass pc = ownerByExactKey.get(node.methodKey());
            if (ms == null || pc == null) {
                continue;
            }

            // Track per-SsaValue foreign lookup origins within this method.
            Map<Integer, String> foreignOriginsByValId = computeForeignValueOrigins(ms, serverContracts);

            for (MethodCallEvent ev : ms.methodCalls()) {
                if (ev.lambdaMetafactory()) {
                    continue;
                }
                MethodRef target = ev.target();
                String calleeKey = target.owner() + "#" + target.name() + target.descriptor();
                if (ssaMethodsByExactKey.containsKey(calleeKey)) {
                    continue; // internal plugin call already traversed
                }

                String internalOwner = target.owner();
                String methodName = target.name();
                String descriptor = target.descriptor();
                String displayCall = internalOwner.replace('/', '.') + "#" + methodName;

                // Descriptor-exact join against persisted ServerOwnershipSnapshot!
                MethodOwnershipSummary contract = serverContracts.resolveMethodWithHierarchy(
                        internalOwner, methodName, descriptor);
                BridgeStatus bridge = contract != null && contract.bridgeStatus() != BridgeStatus.NONE
                        ? contract.bridgeStatus()
                        : OwnershipLattice.classifyAdr044BridgeStatus(internalOwner, methodName, descriptor);

                // A. Auto-discharge calls covered by an active goldleaf-ADR-044 bridge.
                if (bridge != BridgeStatus.NONE) {
                    String dedupKey = CODE_OWNERSHIP_ADR044_BRIDGED + "|" + node.methodDisplaySymbol() + "|" + displayCall;
                    if (emittedKeys.add(dedupKey)) {
                        ownershipDiagnostics.add(new OwnershipCausalDiagnostic(
                                CODE_OWNERSHIP_ADR044_BRIDGED,
                                "INFO",
                                node.entrypointSymbol(),
                                appendChain(node.callChain(), displayCall),
                                displayCall,
                                bridge.name(),
                                "Call to " + displayCall + " auto-discharged via goldleaf-ADR-044 bridge " + bridge.name() + "."));
                    }
                    continue;
                }

                // B. Check static mutable collection mutations on exact SSA receiver field with caller+local locks.
                if (node.domain() != ThreadDomain.SINGLE_THREAD_LIFECYCLE
                        && COLLECTION_MUTATOR_METHODS.contains(methodName)
                        && ev.receiver() != null
                        && ev.receiver().kind() == ValueKind.STATIC_FIELD
                        && ev.activeLocks().isEmpty()
                        && !node.callerHoldsLock()) {
                    if (checkUnsafeStaticCollectionMutation(
                            ev.receiver().ownerClass().replace('/', '.'),
                            ev.receiver().memberName(),
                            classes,
                            threadSafeInitializedFields,
                            declaredFoliaSupported,
                            hardeningFieldKeys,
                            node,
                            pc,
                            ms.methodName(),
                            emittedKeys,
                            diagnostics,
                            ownershipDiagnostics)) {
                        hasEscalation = true;
                    }
                }

                if (contract == null) {
                    continue;
                }

                // C. Unbridged off-thread call violating exact ThreadDomain contract.
                boolean guardedAtSite = !ev.activeGuardKeys().isEmpty();
                if (ThreadDomain.isDomainConflict(node.domain(), contract.requiredThreadDomain())
                        && !guardedAtSite) {
                    String dedupKey = CODE_OWNERSHIP_OFF_THREAD_CALL + "|" + node.methodDisplaySymbol() + "|" + displayCall;
                    if (emittedKeys.add(dedupKey)) {
                        List<String> chain = appendChain(node.callChain(), displayCall);
                        String msg = "Unbridged off-thread call from " + node.domain() + " entrypoint "
                                + node.entrypointSymbol() + " to server method " + displayCall
                                + " requiring " + contract.requiredThreadDomain()
                                + " (chain: " + String.join(" -> ", chain) + ").";
                        ownershipDiagnostics.add(new OwnershipCausalDiagnostic(
                                CODE_OWNERSHIP_OFF_THREAD_CALL,
                                "WARNING",
                                node.entrypointSymbol(),
                                chain,
                                displayCall,
                                BridgeStatus.NONE.name(),
                                msg));
                        diagnostics.add(new CompatDiagnostic(
                                CODE_OWNERSHIP_OFF_THREAD_CALL,
                                "WARNING",
                                pc.binaryClassName(),
                                ms.methodName(),
                                msg));
                        hasEscalation = true;
                    }
                }

                // D. Per-SsaValue cross-region check: ONLY fire when the SPECIFIC receiver/arg passed to THIS
                //    call has foreign provenance AND is NOT covered by a dominating guard at this exact PC!
                boolean requiresOwned = contract.paramOwnershipReqs().contains(ObjectOwnership.OWNED_CURRENT_REGION)
                        || OwnershipLattice.isKnownRegionTrapSink(internalOwner, methodName);
                if (requiresOwned) {
                    String violatingOrigin = findUnguardedForeignTargetOrigin(ev, contract, foreignOriginsByValId);
                    if (violatingOrigin != null) {
                        String dedupKey = CODE_OWNERSHIP_CROSS_REGION_CALL + "|" + node.methodDisplaySymbol() + "|" + displayCall;
                        if (emittedKeys.add(dedupKey)) {
                            List<String> chain = appendChain(node.callChain(), displayCall);
                            String msg = "Unbridged cross-region call to " + displayCall
                                    + " on foreign-owned value from " + violatingOrigin
                                    + " without dominating region-ownership guard (chain: "
                                    + String.join(" -> ", chain) + ").";
                            ownershipDiagnostics.add(new OwnershipCausalDiagnostic(
                                    CODE_OWNERSHIP_CROSS_REGION_CALL,
                                    "WARNING",
                                    node.entrypointSymbol(),
                                    chain,
                                    displayCall,
                                    BridgeStatus.NONE.name(),
                                    msg));
                            diagnostics.add(new CompatDiagnostic(
                                    CODE_OWNERSHIP_CROSS_REGION_CALL,
                                    "WARNING",
                                    pc.binaryClassName(),
                                    ms.methodName(),
                                    msg));
                            hasEscalation = true;
                        }
                    }
                }
            }
        }
        return hasEscalation;
    }

    /**
     * Resolves custom plugin scheduler wrappers structurally by tracing functional-interface
     * parameters ({@code Runnable}, {@code Consumer}, {@code Supplier}, {@code Callable}) that
     * flow transitively into an {@link OwnershipLattice} scheduler handoff sink.
     */
    private static Map<String, ThreadDomain> resolveCustomSchedulerWrappers(
            Map<String, MethodSsaAnalysis> ssaMethodsByExactKey) {
        Map<String, ThreadDomain> wrappers = new HashMap<>();
        for (int round = 0; round < 4; round++) {
            boolean changed = false;
            for (MethodSsaAnalysis ms : ssaMethodsByExactKey.values()) {
                if (wrappers.containsKey(ms.methodKey())) {
                    continue;
                }
                List<String> paramDescs = BytecodeSsaLifter.parseMethodParamDescriptors(ms.descriptor());
                Set<Integer> functionalParamIndices = new HashSet<>();
                for (int i = 0; i < paramDescs.size(); i++) {
                    if (isFunctionalParamDescriptor(paramDescs.get(i))) {
                        functionalParamIndices.add(i);
                    }
                }
                if (functionalParamIndices.isEmpty()) {
                    continue;
                }
                for (MethodCallEvent ev : ms.methodCalls()) {
                    if (ev.lambdaMetafactory()) {
                        continue;
                    }
                    ThreadDomain sinkDomain = classifyCallHandoffDomain(ev, wrappers);
                    if (sinkDomain == null) {
                        continue;
                    }
                    for (SsaValue arg : ev.arguments()) {
                        if (arg != null && arg.kind() == ValueKind.PARAM
                                && functionalParamIndices.contains(arg.paramIndex())) {
                            wrappers.put(ms.methodKey(), sinkDomain);
                            changed = true;
                            break;
                        }
                    }
                    if (wrappers.containsKey(ms.methodKey())) {
                        break;
                    }
                }
            }
            if (!changed) {
                break;
            }
        }
        return wrappers;
    }

    private static boolean isFunctionalParamDescriptor(String desc) {
        return "Ljava/lang/Runnable;".equals(desc)
                || "Ljava/util/concurrent/Callable;".equals(desc)
                || (desc != null && desc.startsWith("Ljava/util/function/"));
    }

    private static ThreadDomain classifyCallHandoffDomain(
            MethodCallEvent ev,
            Map<String, ThreadDomain> customSchedulerWrappers) {
        MethodRef ref = ev.target();
        String owner = ref.owner();
        String name = ref.name();
        if (owner == null || name == null) {
            return null;
        }
        String exactKey = owner + "#" + name + ref.descriptor();
        ThreadDomain wrapperDomain = customSchedulerWrappers.get(exactKey);
        if (wrapperDomain != null) {
            return wrapperDomain;
        }
        ThreadDomain latticeHandoff = OwnershipLattice.classifySchedulerHandoffTargetDomain(owner, name);
        if (latticeHandoff != null) {
            return latticeHandoff;
        }
        if (("java/lang/Thread".equals(owner) && "<init>".equals(name))
                || ("java/util/concurrent/CompletableFuture".equals(owner)
                && ("runAsync".equals(name) || "supplyAsync".equals(name)))
                || (owner.endsWith("/AsyncScheduler")
                && ("runNow".equals(name) || "runDelayed".equals(name) || "runAtFixedRate".equals(name)))
                || ((owner.contains("Executor") || owner.contains("ThreadPool"))
                && ("execute".equals(name) || "submit".equals(name)))) {
            return ThreadDomain.ASYNC_POOL;
        }
        if (owner.endsWith("/GlobalRegionScheduler")
                && ("run".equals(name) || "execute".equals(name)
                || "runDelayed".equals(name) || "runAtFixedRate".equals(name))) {
            return ThreadDomain.GLOBAL_REGION;
        }
        if ((owner.endsWith("/RegionScheduler") || owner.endsWith("/EntityScheduler"))
                && ("run".equals(name) || "execute".equals(name)
                || "runDelayed".equals(name) || "runAtFixedRate".equals(name))) {
            return ThreadDomain.REGION_TICK;
        }
        if (owner.endsWith("/BukkitScheduler") && !name.contains("Async")
                && ("runTask".equals(name) || "runTaskLater".equals(name) || "runTaskTimer".equals(name)
                || "scheduleSyncDelayedTask".equals(name) || "scheduleSyncRepeatingTask".equals(name)
                || "callSyncMethod".equals(name))) {
            return ThreadDomain.REGION_TICK;
        }
        // Paper/Folia World#getChunkAtAsync(...).thenAccept/thenApply/thenRun/whenComplete runs on REGION_TICK.
        if (("java/util/concurrent/CompletableFuture".equals(owner)
                || "java/util/concurrent/CompletionStage".equals(owner))
                && ("thenAccept".equals(name) || "thenApply".equals(name)
                || "thenRun".equals(name) || "whenComplete".equals(name))
                && isChunkAtAsyncFutureValue(ev.receiver())) {
            return ThreadDomain.REGION_TICK;
        }
        return null;
    }

    private static boolean isChunkAtAsyncFutureValue(SsaValue val) {
        return val != null
                && val.kind() == ValueKind.CALL_RESULT
                && ("getChunkAtAsync".equals(val.memberName())
                || "getChunkAtAsyncUrgently".equals(val.memberName()));
    }

    private static Map<Integer, String> computeForeignValueOrigins(
            MethodSsaAnalysis ms,
            ServerOwnershipSnapshot serverContracts) {
        Map<Integer, String> origins = new HashMap<>();
        // Pass 1: seed from foreign-returning calls
        for (MethodCallEvent ev : ms.methodCalls()) {
            if (ev.lambdaMetafactory() || ev.returnValue() == null) {
                continue;
            }
            MethodRef t = ev.target();
            MethodOwnershipSummary contract = serverContracts.resolveMethodWithHierarchy(
                    t.owner(), t.name(), t.descriptor());
            ObjectOwnership retOwn = contract != null && contract.returnOwnership() != ObjectOwnership.UNKNOWN
                    ? contract.returnOwnership()
                    : OwnershipLattice.classifyKnownReturnOwnership(t.owner(), t.name(), t.descriptor());
            if (retOwn == ObjectOwnership.FOREIGN_OR_ANY_REGION) {
                String origin = t.owner().replace('/', '.') + "#" + t.name();
                origins.put(ev.returnValue().id(), origin);
                if (ev.returnValue().rootValueId() > 0) {
                    origins.put(ev.returnValue().rootValueId(), origin);
                }
            }
        }
        if (origins.isEmpty()) {
            return origins;
        }
        // Pass 2: propagate through CHECKCAST, PHI, and derived location/block/chunk getters on foreign objects.
        boolean changed = true;
        int rounds = 0;
        while (changed && rounds++ < 6) {
            changed = false;
            for (SsaValue v : ms.valuesById().values()) {
                if (origins.containsKey(v.id())) {
                    continue;
                }
                if (v.kind() == ValueKind.CHECKCAST || v.kind() == ValueKind.PHI) {
                    for (int argId : v.argValueIds()) {
                        String orig = origins.get(argId);
                        if (orig != null) {
                            origins.put(v.id(), orig);
                            changed = true;
                            break;
                        }
                    }
                } else if (v.kind() == ValueKind.CALL_RESULT
                        && v.receiverValueId() > 0
                        && v.memberName() != null
                        && FOREIGN_TAINT_PROPAGATING_GETTERS.contains(v.memberName())) {
                    String orig = origins.get(v.receiverValueId());
                    if (orig != null) {
                        origins.put(v.id(), orig);
                        changed = true;
                    }
                }
            }
        }
        return origins;
    }

    private static String findUnguardedForeignTargetOrigin(
            MethodCallEvent ev,
            MethodOwnershipSummary contract,
            Map<Integer, String> foreignOriginsByValId) {
        if (foreignOriginsByValId.isEmpty()) {
            return null;
        }
        // Check receiver first (for instance calls like foreignPlayer.teleport(...) or foreignBlock.setType(...))
        SsaValue recv = ev.receiver();
        if (recv != null) {
            String orig = lookupForeignOrigin(recv, foreignOriginsByValId);
            if (orig != null && !ev.isValueGuarded(recv)) {
                return orig;
            }
        }
        // Check arguments whose contract slot requires OWNED_CURRENT_REGION (or any arg for known region-trap sinks)
        List<ObjectOwnership> paramReqs = contract.paramOwnershipReqs();
        boolean isTrapSink = OwnershipLattice.isKnownRegionTrapSink(ev.target().owner(), ev.target().name());
        List<SsaValue> args = ev.arguments();
        for (int i = 0; i < args.size(); i++) {
            boolean slotRequiresOwned = isTrapSink
                    || (i < paramReqs.size() && paramReqs.get(i) == ObjectOwnership.OWNED_CURRENT_REGION)
                    || (i + 1 < paramReqs.size() && paramReqs.get(i + 1) == ObjectOwnership.OWNED_CURRENT_REGION);
            if (!slotRequiresOwned) {
                continue;
            }
            SsaValue arg = args.get(i);
            if (arg == null) {
                continue;
            }
            String orig = lookupForeignOrigin(arg, foreignOriginsByValId);
            if (orig != null && !ev.isValueGuarded(arg)) {
                return orig;
            }
        }
        return null;
    }

    private static String lookupForeignOrigin(SsaValue val, Map<Integer, String> foreignOriginsByValId) {
        String orig = foreignOriginsByValId.get(val.id());
        if (orig != null) {
            return orig;
        }
        if (val.rootValueId() > 0) {
            return foreignOriginsByValId.get(val.rootValueId());
        }
        return null;
    }

    private static boolean checkUnsafeStaticCollectionMutation(
            String ownerBin,
            String simpleFieldName,
            Map<String, ParsedClass> classes,
            Set<String> threadSafeInitializedFields,
            boolean declaredFoliaSupported,
            Set<String> hardeningFieldKeys,
            PluginReachNode node,
            ParsedClass callingClass,
            String callingMethodName,
            Set<String> emittedKeys,
            List<CompatDiagnostic> diagnostics,
            List<OwnershipCausalDiagnostic> ownershipDiagnostics) {
        ParsedClass fieldOwnerClass = classes.get(ownerBin);
        if (fieldOwnerClass == null) {
            return false;
        }
        FieldDescriptorMeta meta = fieldOwnerClass.declaredFieldMeta().get(simpleFieldName);
        if (meta == null || !meta.isStatic()) {
            return false;
        }
        if (!OwnershipLattice.isUnsyncMutableCollectionType(meta.descriptor())
                || OwnershipLattice.isThreadSafeType(meta.descriptor())) {
            return false;
        }
        String targetField = fieldOwnerClass.binaryClassName() + "#" + simpleFieldName;
        if (threadSafeInitializedFields.contains(targetField)) {
            return false;
        }
        if (!declaredFoliaSupported && hardeningFieldKeys.contains(targetField)) {
            String bridgeKey = CODE_OWNERSHIP_ADR044_BRIDGED + "|" + node.methodDisplaySymbol() + "|" + targetField;
            if (emittedKeys.add(bridgeKey)) {
                ownershipDiagnostics.add(new OwnershipCausalDiagnostic(
                        CODE_OWNERSHIP_ADR044_BRIDGED,
                        "INFO",
                        node.entrypointSymbol(),
                        node.callChain(),
                        targetField,
                        BridgeStatus.ADR044_HARDENED_COLLECTION.name(),
                        "Interface-typed static collection " + targetField
                                + " auto-hardened via goldleaf-ADR-044 intake collection bridge."));
            }
            return false;
        }
        String dedupKey = CODE_OWNERSHIP_UNSAFE_SHARED_STATE + "|" + node.methodDisplaySymbol() + "|" + targetField;
        if (emittedKeys.add(dedupKey)) {
            String msg = "Unsynchronized static mutable collection " + targetField
                    + " (" + meta.descriptor() + ") mutated without locks from "
                    + node.domain() + " entrypoint " + node.entrypointSymbol() + ".";
            ownershipDiagnostics.add(new OwnershipCausalDiagnostic(
                    CODE_OWNERSHIP_UNSAFE_SHARED_STATE,
                    "WARNING",
                    node.entrypointSymbol(),
                    node.callChain(),
                    targetField,
                    BridgeStatus.NONE.name(),
                    msg));
            diagnostics.add(new CompatDiagnostic(
                    CODE_OWNERSHIP_UNSAFE_SHARED_STATE,
                    "WARNING",
                    callingClass.binaryClassName(),
                    callingMethodName,
                    msg));
            return true;
        }
        return false;
    }

    private static void enqueueReachNode(
            Deque<PluginReachNode> queue,
            Map<String, PluginReachNode> visited,
            PluginReachNode cur,
            String calleeExactKey,
            String calleeDisplaySymbol,
            ThreadDomain calleeDomain,
            boolean calleeLocked) {
        String visitKey = calleeExactKey + "|" + calleeDomain.name() + "|" + calleeLocked;
        if (visited.containsKey(visitKey)) {
            return;
        }
        PluginReachNode next = new PluginReachNode(
                calleeExactKey,
                calleeDisplaySymbol,
                cur.entrypointSymbol(),
                calleeDomain,
                calleeLocked,
                appendChain(cur.callChain(), calleeDisplaySymbol));
        visited.put(visitKey, next);
        queue.addLast(next);
    }

    private static ThreadDomain classifyPluginEntrypointDomain(
            String binaryClassName,
            MethodNode m,
            String exactKey,
            String superClassName,
            Set<String> interfaces,
            Map<String, ThreadDomain> ssaLambdaHandoffDomains,
            Set<String> asyncRunnableClasses,
            Set<String> syncRunnableClasses) {
        if ("<init>".equals(m.name()) || "<clinit>".equals(m.name())) {
            return null;
        }
        ThreadDomain ssaDomain = ssaLambdaHandoffDomains.get(exactKey);
        if (ssaDomain != null) {
            return ssaDomain;
        }
        if (m.isEventHandler()) {
            String ev = m.eventTypeSimpleName();
            if (ev != null && ev.startsWith("Async")) {
                return ThreadDomain.ASYNC_POOL;
            }
            return ThreadDomain.REGION_TICK;
        }
        if (m.isCommandAnnotated()
                || ("onCommand".equals(m.name()) && interfaces != null
                && (interfaces.contains("org.bukkit.command.CommandExecutor")
                || interfaces.contains("org.bukkit.command.TabExecutor")))) {
            return ThreadDomain.REGION_TICK;
        }
        if (("onEnable".equals(m.name()) || "onDisable".equals(m.name()))
                && superClassName != null && superClassName.endsWith("JavaPlugin")) {
            return ThreadDomain.SINGLE_THREAD_LIFECYCLE;
        }
        if ("run".equals(m.name())) {
            if ("java.lang.Thread".equals(superClassName) || asyncRunnableClasses.contains(binaryClassName)) {
                return ThreadDomain.ASYNC_POOL;
            }
            if (syncRunnableClasses.contains(binaryClassName)) {
                return ThreadDomain.REGION_TICK;
            }
        }
        return null;
    }

    private static boolean isThreadSafePluginInitValue(SsaValue val) {
        if (val == null) {
            return false;
        }
        if (val.typeDescriptor() != null
                && (OwnershipLattice.isThreadSafeType(val.typeDescriptor())
                || OwnershipLattice.isQsbrOrRegionLocalType(val.typeDescriptor()))) {
            return true;
        }
        if (val.kind() == ValueKind.CALL_RESULT && val.ownerClass() != null) {
            String owner = val.ownerClass();
            String m = val.memberName();
            if ("java/util/Collections".equals(owner) && m != null) {
                return m.startsWith("synchronized") || m.startsWith("unmodifiable")
                        || m.startsWith("empty") || m.startsWith("singleton")
                        || "newSetFromMap".equals(m);
            }
            if ("java/util/concurrent/ConcurrentHashMap".equals(owner) && "newKeySet".equals(m)) {
                return true;
            }
            if (("java/util/Map".equals(owner) || "java/util/List".equals(owner) || "java/util/Set".equals(owner))
                    && ("of".equals(m) || "copyOf".equals(m))) {
                return true;
            }
            if (owner.startsWith("com/google/common/collect/Immutable")
                    || owner.contains("/google/common/collect/Immutable")) {
                return true;
            }
            if ((owner.endsWith("/Maps") || owner.endsWith("/Sets"))
                    && m != null && m.contains("Concurrent")) {
                return true;
            }
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // Utility & Tier Classification Helpers
    // -------------------------------------------------------------------------

    private static Set<String> extractMethodSignatureTypes(String descriptor) {
        if (descriptor == null || descriptor.isEmpty()) {
            return Set.of();
        }
        Set<String> types = new LinkedHashSet<>();
        for (String p : BytecodeSsaLifter.parseMethodParamDescriptors(descriptor)) {
            String cls = SsaReferenceOwnershipAnalyzer.extractInternalClassName(p);
            if (cls != null) {
                types.add(cls);
            }
        }
        String ret = SsaReferenceOwnershipAnalyzer.extractInternalClassName(
                BytecodeSsaLifter.parseReturnDescriptor(descriptor));
        if (ret != null) {
            types.add(ret);
        }
        return types;
    }

    private static boolean isCancellableEvent(String simpleName, String descriptor) {
        if (simpleName != null && CANCELLABLE_EVENTS.contains(simpleName)) {
            return true;
        }
        if (descriptor != null) {
            for (String ev : CANCELLABLE_EVENTS) {
                if (descriptor.contains(ev + ";")) {
                    return true;
                }
            }
        }
        return false;
    }

    private static List<String> appendChain(List<String> chain, String next) {
        List<String> copy = new ArrayList<>(chain.size() + 1);
        copy.addAll(chain);
        copy.add(next);
        return Collections.unmodifiableList(copy);
    }

    private static void addDeviationOnce(
            Set<String> emittedKeys,
            EnumSet<DeviationCode> deviations,
            List<CompatDiagnostic> diagnostics,
            DeviationCode code,
            String className,
            String methodName) {
        deviations.add(code);
        String key = code.name() + "|" + className + "|" + methodName;
        if (emittedKeys.add(key)) {
            diagnostics.add(new CompatDiagnostic(
                    code.name(),
                    code.isHardReject() ? "CRITICAL" : "WARNING",
                    className,
                    methodName,
                    code.name() + " detected in " + className + "#" + methodName + ". " + code.recommendedAlternative()));
        }
    }

    private static void addDiagOnce(
            Set<String> emittedKeys,
            List<CompatDiagnostic> diagnostics,
            CompatDiagnostic diag) {
        String key = diag.code() + "|" + diag.className() + "|" + diag.memberName() + "|" + diag.severity();
        if (emittedKeys.add(key)) {
            diagnostics.add(diag);
        }
    }

    private static CompatTier computeCompatTier(
            boolean declaredFoliaSupported,
            Set<DeviationCode> deviations,
            boolean usesUnsafeOrJni,
            boolean usesVersionedCb,
            boolean usesBukkitScheduler,
            boolean usesSyncTeleport,
            boolean usesReflection,
            boolean hasHardeningCandidates,
            boolean hasEscalations) {
        for (DeviationCode code : deviations) {
            if (code.isHardReject()) {
                return CompatTier.COMPAT_REJECTED_UNSAFE;
            }
        }
        if (usesUnsafeOrJni) {
            return CompatTier.COMPAT_REJECTED_UNSAFE;
        }
        if (!deviations.isEmpty()) {
            return CompatTier.COMPAT_ESCALATED_WARN;
        }
        if (declaredFoliaSupported) {
            return CompatTier.NATIVE_FOLIA;
        }
        if (hasEscalations) {
            return CompatTier.COMPAT_ESCALATED_WARN;
        }
        if (usesVersionedCb || usesReflection || hasHardeningCandidates || usesSyncTeleport) {
            return CompatTier.COMPAT_INTAKE_REWRITTEN;
        }
        if (usesBukkitScheduler) {
            return CompatTier.COMPAT_AUTO_BRIDGED;
        }
        return CompatTier.COMPAT_AUTO_BRIDGED;
    }

    private static CompatStaticAnalysisReport corruptArchiveReport(String artifactName, String entry, String reason) {
        List<CompatDiagnostic> diags = List.of(new CompatDiagnostic(
                "CORRUPT_ARCHIVE",
                "CRITICAL",
                "<archive>",
                entry != null ? entry : "<archive>",
                reason != null ? reason : "Corrupt or unreadable plugin archive"));
        return new CompatStaticAnalysisReport(
                artifactName,
                false,
                CompatTier.COMPAT_REJECTED_UNSAFE,
                ClusterCompatibility.SHARD_UNSUPPORTED_LOCAL_CLOSURE,
                Set.of(),
                diags,
                List.of(),
                List.of(),
                List.of(),
                false,
                false,
                false,
                false,
                true,
                false,
                true);
    }
}
