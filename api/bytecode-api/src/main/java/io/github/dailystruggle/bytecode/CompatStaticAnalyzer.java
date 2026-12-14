package io.github.dailystruggle.bytecode;

import io.github.dailystruggle.bytecode.BytecodeCausalGraphScanner.FieldDescriptorMeta;
import io.github.dailystruggle.bytecode.BytecodeCausalGraphScanner.MethodNode;
import io.github.dailystruggle.bytecode.BytecodeCausalGraphScanner.ParsedClass;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.ClusterCompatibility;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.CompatDiagnostic;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.CompatTier;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.DeviationCode;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.HardeningFieldCandidate;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

/**
 * Pure Java 17 zero-classloading static compatibility &amp; deliberate-deviation analyzer for
 * Paper/Folia plugin JARs ({@code goldleaf-ADR-044} §4, §7.2, §8.1, §10.3; {@code ADR-113},
 * {@code ADR-115}).
 *
 * <p>Reuses {@link BytecodeCausalGraphScanner#parseClassBytes(byte[])} with zero ASM or Minecraft
 * dependencies. Classifies archives deterministically into the 5-tier compatibility model, emits
 * {@link DeviationCode} diagnostics for encapsulation-bypassing patterns, identifies interface-only
 * null-safe collection hardening candidates, and flags synchronous {@code Cancellable} event
 * handlers that must never be deferred off the calling region thread ({@code S-003}).</p>
 *
 * @governedBy goldleaf-ADR-044, ADR-113, ADR-115
 * @trace REQ-RTP-S-003, REQ-RTP-S-004, REQ-RTP-S-005
 */
public final class CompatStaticAnalyzer {

    public static final String CODE_PACKED_RUNTIME_PAYLOAD = "COMPAT_PACKED_RUNTIME_PAYLOAD";
    public static final String CODE_OPTIONAL_MCA_UTILITY = "COMPAT_OPTIONAL_MCA_UTILITY";

    private static final int MAX_CLASS_BYTES = 2 * 1024 * 1024;
    private static final int MAX_NESTED_ARCHIVE_BYTES = 16 * 1024 * 1024;
    private static final int MAX_NESTED_TOTAL_BYTES = 32 * 1024 * 1024;
    private static final int MAX_NESTED_DEPTH = 2;
    private static final int MAX_NESTED_ENTRIES = 8192;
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

    private CompatStaticAnalyzer() {
    }

    /**
     * Scans a plugin {@code .jar} archive off-thread with zero classloading. Fails closed on
     * corrupt or truncated archives ({@code S-004}).
     */
    public static CompatStaticAnalysisReport analyzeJar(Path jarPath) {
        Objects.requireNonNull(jarPath, "jarPath");
        String artifactName = jarPath.getFileName() != null ? jarPath.getFileName().toString() : jarPath.toString();
        boolean declaredFolia = false;
        Map<String, ParsedClass> parsedClasses = new LinkedHashMap<>();
        List<CompatDiagnostic> archiveDiagnostics = new ArrayList<>();
        int[] nestedBudget = new int[] {MAX_NESTED_TOTAL_BYTES, MAX_NESTED_ENTRIES};

        try (ZipFile zip = new ZipFile(jarPath.toFile())) {
            ZipEntry paperYml = zip.getEntry("paper-plugin.yml");
            ZipEntry pluginYml = zip.getEntry("plugin.yml");
            if (paperYml != null) {
                declaredFolia |= descriptorDeclaresFoliaSupported(zip, paperYml);
            }
            if (pluginYml != null) {
                declaredFolia |= descriptorDeclaresFoliaSupported(zip, pluginYml);
            }

            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (entry.isDirectory()) {
                    continue;
                }
                if (isOpaquePackedRuntimePayload(name)) {
                    archiveDiagnostics.add(new CompatDiagnostic(
                            CODE_PACKED_RUNTIME_PAYLOAD,
                            "WARNING",
                            "<archive>",
                            name,
                            "Opaque compressed runtime payload '" + name
                                    + "' cannot be statically unpacked in pure Java 17; unpack and audit embedded classes separately."
                    ));
                    continue;
                }
                if (isNestedArchiveEntry(name)) {
                    if (entry.getSize() > MAX_NESTED_ARCHIVE_BYTES || nestedBudget[0] <= 0 || nestedBudget[1] <= 0) {
                        archiveDiagnostics.add(new CompatDiagnostic(
                                CODE_PACKED_RUNTIME_PAYLOAD,
                                "WARNING",
                                "<archive>",
                                name,
                                "Nested archive '" + name + "' exceeded bounded preflight inspection budget."
                        ));
                        continue;
                    }
                    byte[] nestedBytes;
                    try (InputStream in = zip.getInputStream(entry)) {
                        nestedBytes = in.readNBytes(Math.min(MAX_NESTED_ARCHIVE_BYTES, nestedBudget[0]));
                    }
                    nestedBudget[0] -= nestedBytes.length;
                    String nestedErr = scanNestedZip(name, nestedBytes, 1, parsedClasses, archiveDiagnostics, nestedBudget);
                    if (nestedErr != null) {
                        return corruptArchiveReport(artifactName, name, nestedErr);
                    }
                    continue;
                }
                if (!name.endsWith(".class") || name.startsWith("META-INF/")) {
                    continue;
                }
                if (entry.getSize() > MAX_CLASS_BYTES) {
                    continue;
                }
                byte[] classBytes;
                try (InputStream in = zip.getInputStream(entry)) {
                    classBytes = in.readNBytes(MAX_CLASS_BYTES);
                }
                ParsedClass parsed = BytecodeCausalGraphScanner.parseClassBytes(classBytes);
                if (parsed == null) {
                    return corruptArchiveReport(artifactName, name, "Unparseable or truncated classfile entry: " + name);
                }
                parsedClasses.put(parsed.binaryClassName(), parsed);
            }
        } catch (IOException | RuntimeException ex) {
            return corruptArchiveReport(
                    artifactName,
                    "<archive>",
                    "Corrupt or unreadable plugin archive (" + ex.getClass().getSimpleName() + "): " + ex.getMessage()
            );
        }

        return analyzeParsedClasses(artifactName, declaredFolia, parsedClasses, archiveDiagnostics);
    }

    private static boolean isNestedArchiveEntry(String entryName) {
        String lower = entryName.toLowerCase(Locale.ROOT);
        return lower.endsWith(".jar") || lower.endsWith(".zip");
    }

    private static boolean isOpaquePackedRuntimePayload(String entryName) {
        String lower = entryName.toLowerCase(Locale.ROOT);
        return lower.endsWith(".xz")
                || lower.endsWith(".zst")
                || lower.endsWith(".zstd")
                || lower.endsWith(".lz4")
                || lower.endsWith(".pack");
    }

    private static String scanNestedZip(
            String containerPath,
            byte[] zipBytes,
            int depth,
            Map<String, ParsedClass> parsedClasses,
            List<CompatDiagnostic> archiveDiagnostics,
            int[] nestedBudget
    ) {
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (nestedBudget[1]-- <= 0 || nestedBudget[0] <= 0) {
                    archiveDiagnostics.add(new CompatDiagnostic(
                            CODE_PACKED_RUNTIME_PAYLOAD,
                            "WARNING",
                            "<archive>",
                            containerPath,
                            "Nested archive '" + containerPath + "' exceeded bounded preflight entry/byte budget."
                    ));
                    return null;
                }
                String name = entry.getName();
                String fullPath = containerPath + "!/" + name;
                if (entry.isDirectory()) {
                    continue;
                }
                if (isOpaquePackedRuntimePayload(name)) {
                    archiveDiagnostics.add(new CompatDiagnostic(
                            CODE_PACKED_RUNTIME_PAYLOAD,
                            "WARNING",
                            "<archive>",
                            fullPath,
                            "Opaque compressed runtime payload '" + fullPath
                                    + "' cannot be statically unpacked in pure Java 17; unpack and audit embedded classes separately."
                    ));
                    continue;
                }
                if (isNestedArchiveEntry(name)) {
                    if (depth >= MAX_NESTED_DEPTH) {
                        archiveDiagnostics.add(new CompatDiagnostic(
                                CODE_PACKED_RUNTIME_PAYLOAD,
                                "WARNING",
                                "<archive>",
                                fullPath,
                                "Nested archive '" + fullPath + "' exceeded max inspection depth (" + MAX_NESTED_DEPTH + ")."
                        ));
                        continue;
                    }
                    byte[] childBytes = zis.readNBytes(Math.min(MAX_NESTED_ARCHIVE_BYTES, nestedBudget[0]));
                    nestedBudget[0] -= childBytes.length;
                    String childErr = scanNestedZip(fullPath, childBytes, depth + 1, parsedClasses, archiveDiagnostics, nestedBudget);
                    if (childErr != null) {
                        return childErr;
                    }
                    continue;
                }
                if (!name.endsWith(".class") || name.startsWith("META-INF/")) {
                    continue;
                }
                int limit = Math.min(MAX_CLASS_BYTES, nestedBudget[0]);
                byte[] classBytes = zis.readNBytes(limit);
                nestedBudget[0] -= classBytes.length;
                ParsedClass parsed = BytecodeCausalGraphScanner.parseClassBytes(classBytes);
                if (parsed == null) {
                    return "Unparseable or truncated nested classfile entry: " + fullPath;
                }
                parsedClasses.putIfAbsent(parsed.binaryClassName(), parsed);
            }
        } catch (IOException | RuntimeException ex) {
            return "Corrupt nested archive '" + containerPath + "' (" + ex.getClass().getSimpleName() + "): " + ex.getMessage();
        }
        return null;
    }

    /**
     * Analyzes an in-memory map of raw {@code .class} bytecode arrays (useful for deterministic
     * unit tests and load-time inspection).
     */
    public static CompatStaticAnalysisReport analyzeClassBytes(
            String artifactName,
            boolean declaredFoliaSupported,
            Map<String, byte[]> classBytesByName
    ) {
        Objects.requireNonNull(artifactName, "artifactName");
        Objects.requireNonNull(classBytesByName, "classBytesByName");
        Map<String, ParsedClass> parsedClasses = new LinkedHashMap<>();
        for (Map.Entry<String, byte[]> entry : classBytesByName.entrySet()) {
            ParsedClass parsed = BytecodeCausalGraphScanner.parseClassBytes(entry.getValue());
            if (parsed == null) {
                return corruptArchiveReport(
                        artifactName,
                        entry.getKey(),
                        "Unparseable or truncated classfile bytes: " + entry.getKey()
                );
            }
            parsedClasses.put(parsed.binaryClassName(), parsed);
        }
        return analyzeParsedClasses(artifactName, declaredFoliaSupported, parsedClasses, List.of());
    }

    private static CompatStaticAnalysisReport analyzeParsedClasses(
            String artifactName,
            boolean declaredFoliaSupported,
            Map<String, ParsedClass> classes,
            List<CompatDiagnostic> archiveDiagnostics
    ) {
        EnumSet<DeviationCode> deviations = EnumSet.noneOf(DeviationCode.class);
        List<CompatDiagnostic> diagnostics = new ArrayList<>(archiveDiagnostics);
        List<HardeningFieldCandidate> safeInterfaceCollections = new ArrayList<>();
        List<String> escalatedCollectionFields = new ArrayList<>();
        List<String> cancellableEventHandlers = new ArrayList<>();

        boolean usesVersionedCb = false;
        boolean usesBukkitScheduler = false;
        boolean usesSyncTeleport = false;
        boolean usesReflection = false;
        boolean usesUnsafeOrJni = false;
        boolean autoDisableAiBitmaskGate = false;
        boolean hasMutableLocalHeapState = false;
        boolean hasNonSerializableCrossRegionClosure = false;
        boolean hasUnliftableSyncTrap = false;
        boolean archiveUsesAsyncChunkApi = archiveUsesAsyncChunkApi(classes);
        Map<String, List<MethodNode>> reverseCallers = buildReverseCallerIndex(classes);

        for (ParsedClass pc : classes.values()) {
            String className = pc.binaryClassName();
            boolean pureShadedUtility = isPureShadedUtilityClass(className, pc.referencedClasses());
            boolean guardedFallbackUnsafe = !pureShadedUtility
                    && isGuardedPaperOrFoliaUnsafeFallbackClass(className, pc, reverseCallers);

            // Scan referenced classes for versioned CraftBukkit, Unsafe, ByteBuddy, and internal NMS/Moonrise types.
            boolean refsUnsafe = false;
            boolean refsByteBuddy = false;
            boolean refsPalettedOrSection = false;
            boolean refsNmsRegionStorage = false;
            boolean refsConnectionInternal = false;
            boolean refsClientboundChunkPacketData = false;
            boolean refsRegionizerInternal = false;
            boolean refsAiInternal = false;

            for (String ref : pc.referencedClasses()) {
                if (ref.startsWith("org.bukkit.craftbukkit.v1_")) {
                    usesVersionedCb = true;
                }
                if (ref.equals("sun.misc.Unsafe") || ref.equals("jdk.internal.misc.Unsafe")) {
                    refsUnsafe = true;
                    if (pureShadedUtility) {
                        diagnostics.add(new CompatDiagnostic(
                                "COMPAT_SHADED_UTILITY_UNSAFE",
                                "WARNING",
                                className,
                                "<class>",
                                "Pure non-Minecraft shaded utility class references " + ref
                                        + " (does not touch NMS/Bukkit/Moonrise internals)."
                        ));
                    } else if (guardedFallbackUnsafe) {
                        diagnostics.add(new CompatDiagnostic(
                                "COMPAT_GUARDED_FALLBACK_UNSAFE",
                                "WARNING",
                                className,
                                "<class>",
                                "Legacy fallback referencing " + ref
                                        + " is causally unreachable on Paper/Folia (all callers guarded by Paper/Folia capability/platform checks)."
                        ));
                    } else {
                        usesUnsafeOrJni = true;
                        diagnostics.add(new CompatDiagnostic(
                                "COMPAT_UNSAFE_MEMORY",
                                "CRITICAL",
                                className,
                                "<class>",
                                "Unguarded " + ref + " access bypasses GoldLeaf safety verification (COMPAT-08)."
                        ));
                    }
                }
                if (ref.startsWith("net.bytebuddy.") || ref.contains(".bytebuddy.")) {
                    refsByteBuddy = true;
                }
                if (ref.endsWith("PalettedContainer")
                        || ref.endsWith("SimpleBitStorage")
                        || ref.endsWith("SWMRNibbleArray")
                        || ref.endsWith("LevelChunkSection")
                        || ref.endsWith("ChunkAccess")) {
                    refsPalettedOrSection = true;
                }
                if (isNmsRegionStorageClass(ref)) {
                    refsNmsRegionStorage = true;
                }
                if (ref.endsWith("net.minecraft.network.Connection")
                        || ref.endsWith("ClientboundLevelChunkPacketData")) {
                    refsConnectionInternal = true;
                }
                if (ref.endsWith("ClientboundLevelChunkPacketData")) {
                    refsClientboundChunkPacketData = true;
                }
                if (ref.endsWith("ThreadedRegionizer")
                        || ref.endsWith("ChunkHolderManager")
                        || ref.endsWith("NewChunkHolder")
                        || ref.endsWith("RegionizedPlayerChunkLoader")
                        || ref.endsWith("RegionizedWorldData")) {
                    refsRegionizerInternal = true;
                }
                if (ref.endsWith("net.minecraft.world.entity.ai.Brain")
                        || ref.endsWith("net.minecraft.world.entity.ai.goal.GoalSelector")) {
                    refsAiInternal = true;
                }
            }

            // Inspect declared fields for interface-only safe collection hardening vs concrete/LRU escalation.
            for (FieldDescriptorMeta field : pc.declaredFieldMeta().values()) {
                String desc = field.descriptor();
                if (field.isThreadSafeType()) {
                    if (!field.isFinal() || desc.contains("Map") || desc.contains("Set") || desc.contains("List")) {
                        hasMutableLocalHeapState = true;
                    }
                    continue;
                }
                if (desc.equals("Ljava/util/Map;")) {
                    hasMutableLocalHeapState = true;
                    safeInterfaceCollections.add(new HardeningFieldCandidate(
                            className, field.name(), desc, "NullSafeConcurrentMap"
                    ));
                } else if (desc.equals("Ljava/util/Set;")) {
                    hasMutableLocalHeapState = true;
                    safeInterfaceCollections.add(new HardeningFieldCandidate(
                            className, field.name(), desc, "NullSafeConcurrentSet"
                    ));
                } else if (desc.equals("Ljava/util/List;")) {
                    hasMutableLocalHeapState = true;
                    safeInterfaceCollections.add(new HardeningFieldCandidate(
                            className, field.name(), desc, "ConcurrentListAdapter"
                    ));
                } else if (field.isUnsafeCollection()) {
                    hasMutableLocalHeapState = true;
                    escalatedCollectionFields.add(className + "#" + field.name() + ":" + desc);
                }
            }

            boolean reportedNmsRegionStorageInClass = false;

            // Inspect methods for calls, literals, reflection, JNI, cancellable events, and deviations.
            for (MethodNode method : pc.methods().values()) {
                if ((method.accessFlags() & ACC_NATIVE) != 0) {
                    if (pureShadedUtility) {
                        diagnostics.add(new CompatDiagnostic(
                                "COMPAT_SHADED_UTILITY_JNI",
                                "WARNING",
                                className,
                                method.name(),
                                "Pure non-Minecraft shaded utility class declares native JNI method (codec/driver)."
                        ));
                    } else {
                        usesUnsafeOrJni = true;
                        diagnostics.add(new CompatDiagnostic(
                                "COMPAT_NATIVE_JNI",
                                "CRITICAL",
                                className,
                                method.name(),
                                "Native JNI method bypasses GoldLeaf safety verification (COMPAT-08)."
                        ));
                    }
                }

                if (method.isEventHandler() && isCancellableEvent(method.eventTypeSimpleName(), method.descriptor())) {
                    cancellableEventHandlers.add(className + "#" + method.name());
                }

                boolean methodUsesReflection = false;
                boolean methodUsesMemberLookupReflection = false;
                boolean methodUsesFileChannel = false;
                boolean methodCallsNmsRegionStorage = false;
                boolean methodCallsSectionOrPaletteInternal = false;
                boolean methodCallsNoiseWorldgenInternal = false;
                boolean methodCallsConnectionInternal = false;
                boolean methodHasMcaLiteral = false;
                boolean methodHasNmsRegionStorageLiteral = false;
                boolean methodHasSectionFieldLiteral = false;
                boolean methodHasPendingActionsLiteral = false;
                boolean methodHasRegionizerLiteral = false;
                boolean methodHasAiCollectionLiteral = false;
                boolean methodHasWorldgenLiteral = false;
                boolean methodCallsBukkitSyncScheduler = false;
                boolean methodCallsTeleport = false;
                boolean methodCallsTeleportAsync = false;
                boolean methodHasIteratorRemove = false;

                for (String lit : method.stringLiterals()) {
                    String lower = lit.toLowerCase(Locale.ROOT);
                    if (lower.endsWith(".mca") || lower.contains("region/") || lower.contains(".mca")) {
                        methodHasMcaLiteral = true;
                    }
                    if (lit.contains("net.minecraft.world.level.chunk.storage.RegionFile")
                            || lit.contains("MoonriseRegionFileIO")) {
                        methodHasNmsRegionStorageLiteral = true;
                    }
                    if (lit.equals("sections") || lit.equals("states") || lit.equals("data")
                            || lit.contains("PalettedContainer")
                            || lit.contains("SimpleBitStorage")
                            || lit.contains("SWMRNibbleArray")
                            || lit.contains("LevelChunkSection")) {
                        methodHasSectionFieldLiteral = true;
                    }
                    if (lit.equals("pendingActions")
                            || lit.contains("ClientboundLevelChunkPacketData")
                            || lit.contains("net.minecraft.network.Connection")
                            || lit.contains("PacketSendListener")) {
                        methodHasPendingActionsLiteral = true;
                    }
                    if (lit.contains("ThreadedRegionizer") || lit.contains("ChunkHolderManager")
                            || lit.contains("NewChunkHolder") || lit.contains("RegionizedWorldData")
                            || lit.contains("RegionizedPlayerChunkLoader")) {
                        methodHasRegionizerLiteral = true;
                    }
                    if (lit.equals("memories") || lit.equals("availableGoals")) {
                        methodHasAiCollectionLiteral = true;
                    }
                    if (lit.contains("NoiseChunk")
                            || lit.contains("NoiseBasedChunkGenerator")
                            || lit.contains("WorldGenRegion")
                            || lit.contains("net.minecraft.world.level.chunk.status.ChunkStatus")
                            || lit.contains("net.minecraft.world.level.chunk.ChunkGenerator")) {
                        methodHasWorldgenLiteral = true;
                    }
                    if (lit.contains("org.bukkit.craftbukkit.v1_")) {
                        usesVersionedCb = true;
                    }
                }

                for (String call : method.calledMethods()) {
                    if (call.contains("org.bukkit.craftbukkit.v1_")) {
                        usesVersionedCb = true;
                    }
                    if (call.contains("BukkitScheduler#") || call.contains("BukkitRunnable#")) {
                        usesBukkitScheduler = true;
                        if (!call.contains("Asynchronously")) {
                            methodCallsBukkitSyncScheduler = true;
                        }
                    }
                    if (call.endsWith("#teleportAsync")) {
                        methodCallsTeleportAsync = true;
                    } else if (call.endsWith("#teleport")) {
                        usesSyncTeleport = true;
                        methodCallsTeleport = true;
                    }
                    if (call.contains("java.lang.Class#getDeclaredField")
                            || call.contains("java.lang.Class#getField")
                            || call.contains("java.lang.Class#getDeclaredMethod")
                            || call.contains("java.lang.Class#getMethod")
                            || call.contains("java.lang.Class#forName")
                            || call.contains("MethodHandles$Lookup#")) {
                        usesReflection = true;
                        methodUsesReflection = true;
                        methodUsesMemberLookupReflection = true;
                    } else if (call.contains("java.lang.reflect.Field#")
                            || call.contains("java.lang.reflect.Method#invoke")) {
                        usesReflection = true;
                        methodUsesReflection = true;
                    }
                    if (call.contains("sun.misc.Unsafe#") || call.contains("jdk.internal.misc.Unsafe#")) {
                        refsUnsafe = true;
                        if (!pureShadedUtility && !guardedFallbackUnsafe) {
                            usesUnsafeOrJni = true;
                        }
                    }
                    if (call.contains("FileChannel#") || call.contains("RandomAccessFile#")) {
                        methodUsesFileChannel = true;
                    }
                    if (call.contains("Iterator#remove")) {
                        methodHasIteratorRemove = true;
                    }
                    if (isNmsRegionStorageCall(call)) {
                        refsNmsRegionStorage = true;
                        methodCallsNmsRegionStorage = true;
                    }
                    if (call.contains("PalettedContainer#")
                            || call.contains("SimpleBitStorage#")
                            || call.contains("SWMRNibbleArray#")
                            || call.contains("LevelChunkSection#")) {
                        methodCallsSectionOrPaletteInternal = true;
                    }
                    if (call.contains("NoiseChunk#")
                            || call.contains("NoiseBasedChunkGenerator#")
                            || call.contains("WorldGenRegion#")
                            || call.contains("ChunkStep#")) {
                        methodCallsNoiseWorldgenInternal = true;
                    }
                    if (call.contains("net.minecraft.network.Connection#")
                            || call.contains("ClientboundLevelChunkPacketData#")) {
                        methodCallsConnectionInternal = true;
                    }
                    if (call.contains("ThreadedRegionizer#")
                            || call.contains("ChunkHolderManager#")
                            || call.contains("NewChunkHolder#")) {
                        refsRegionizerInternal = true;
                    }
                }

                if (method.callsAccessOrderLinkedHashMap()) {
                    escalatedCollectionFields.add(className + "#" + method.name() + ":accessOrderLinkedHashMap");
                }
                if (methodHasIteratorRemove) {
                    safeInterfaceCollections.removeIf(
                            c -> c.ownerClass().equals(className) && c.fieldDescriptor().equals("Ljava/util/List;")
                    );
                }

                // Deviation 1: Sparse LCA residency bypass (FAWE / Unsafe / raw section or PalettedContainer surgery)
                if ((refsUnsafe && (refsPalettedOrSection || methodHasSectionFieldLiteral))
                        || (methodUsesReflection && (methodHasSectionFieldLiteral || methodCallsSectionOrPaletteInternal))) {
                    addDeviation(deviations, diagnostics, DeviationCode.DEVIATION_SPARSE_LCA_RESIDENCY, className, method.name());
                }

                // Deviation 2: NMS/Moonrise region storage surgery or standalone raw .mca disk parsing
                if (methodCallsNmsRegionStorage || (methodUsesReflection && methodHasNmsRegionStorageLiteral)) {
                    reportedNmsRegionStorageInClass = true;
                    addDeviation(deviations, diagnostics, DeviationCode.DEVIATION_LCA_DISK_FORMAT, className, method.name());
                } else if (methodUsesFileChannel && methodHasMcaLiteral) {
                    if (archiveUsesAsyncChunkApi) {
                        diagnostics.add(new CompatDiagnostic(
                                CODE_OPTIONAL_MCA_UTILITY,
                                "WARNING",
                                className,
                                method.name(),
                                "Optional pure-Java .mca disk utility in " + className + "#" + method.name()
                                        + " alongside Bukkit/Paper async chunk APIs; "
                                        + "core chunk generation remains .lca-compatible while .mca-only utilities (e.g. trim) skip .lca archives."
                        ));
                    } else {
                        addDeviation(deviations, diagnostics, DeviationCode.DEVIATION_LCA_DISK_FORMAT, className, method.name());
                    }
                }

                // Deviation 3: Zero-alloc Connection / ProtocolLib ByteBuddy / pendingActions reflection
                if ((refsByteBuddy && (refsConnectionInternal || methodHasPendingActionsLiteral))
                        || (methodUsesReflection && (methodHasPendingActionsLiteral
                                || (methodUsesMemberLookupReflection && (methodCallsConnectionInternal || refsClientboundChunkPacketData))))) {
                    addDeviation(deviations, diagnostics, DeviationCode.DEVIATION_ZERO_ALLOC_CONNECTION, className, method.name());
                }

                // Deviation 4: Moonrise / ThreadedRegionizer internal reflection
                if (refsRegionizerInternal || (methodUsesReflection && methodHasRegionizerLiteral)) {
                    addDeviation(deviations, diagnostics, DeviationCode.DEVIATION_REGIONIZER_INTERNALS, className, method.name());
                }

                // Deviation 5: AI bitmask reflective mutation (escalated warn + auto-disable bitmask gate)
                if (methodUsesReflection && (refsAiInternal || methodHasAiCollectionLiteral)) {
                    autoDisableAiBitmaskGate = true;
                    addDeviation(deviations, diagnostics, DeviationCode.DEVIATION_ENTITY_AI_BITMASK, className, method.name());
                }

                // Deviation 6: NMS worldgen pipeline reflection (Iris / NoiseChunk / ChunkGenerator surgery)
                if (methodUsesReflection && (methodHasWorldgenLiteral || methodCallsNoiseWorldgenInternal)) {
                    addDeviation(deviations, diagnostics, DeviationCode.DEVIATION_NATIVE_WORLDGEN_PIPELINE, className, method.name());
                }

                // Unliftable synchronous cross-region teleport return trap (non-void method calling sync teleport)
                if (methodCallsTeleport && !methodCallsTeleportAsync && !method.descriptor().endsWith(")V")) {
                    hasUnliftableSyncTrap = true;
                    diagnostics.add(new CompatDiagnostic(
                            "COMPAT_UNLIFTABLE_SYNC_CONTINUATION",
                            "WARNING",
                            className,
                            method.name(),
                            "Non-void method invokes synchronous teleport; cannot be auto-lifted into a void tail continuation (COMPAT-05)."
                    ));
                }

                if (methodCallsBukkitSyncScheduler && !pc.indyFunctionalSites().isEmpty()) {
                    hasNonSerializableCrossRegionClosure = true;
                }
            }

            if (refsNmsRegionStorage && !reportedNmsRegionStorageInClass) {
                addDeviation(deviations, diagnostics, DeviationCode.DEVIATION_LCA_DISK_FORMAT, className, "<class>");
            }
        }

        // Compute deterministic 5-tier classification (COMPAT-08, §10.3).
        CompatTier tier = computeCompatTier(
                declaredFoliaSupported,
                deviations,
                usesUnsafeOrJni,
                usesVersionedCb,
                usesBukkitScheduler,
                usesSyncTeleport,
                usesReflection,
                !safeInterfaceCollections.isEmpty(),
                !escalatedCollectionFields.isEmpty() || hasUnliftableSyncTrap
        );

        // Compute additive clusterCompatibility (§7.2).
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
                false
        );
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
            boolean hasEscalations
    ) {
        for (DeviationCode code : deviations) {
            if (code.isHardReject()) {
                return CompatTier.COMPAT_REJECTED_UNSAFE;
            }
        }
        if (usesUnsafeOrJni) {
            return CompatTier.COMPAT_REJECTED_UNSAFE;
        }
        if (declaredFoliaSupported) {
            return CompatTier.NATIVE_FOLIA;
        }
        if (!deviations.isEmpty() || hasEscalations) {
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

    private static void addDeviation(
            EnumSet<DeviationCode> deviations,
            List<CompatDiagnostic> diagnostics,
            DeviationCode code,
            String className,
            String methodName
    ) {
        deviations.add(code);
        diagnostics.add(new CompatDiagnostic(
                code.name(),
                code.isHardReject() ? "CRITICAL" : "WARNING",
                className,
                methodName,
                code.name() + " detected in " + className + "#" + methodName + ". " + code.recommendedAlternative()
        ));
    }

    private static boolean isPureShadedUtilityClass(String className, Set<String> referencedClasses) {
        if (className == null) {
            return false;
        }
        String lower = className.toLowerCase(Locale.ROOT);
        boolean shadedOrKnownLib = lower.contains(".libs.")
                || lower.contains(".lib.")
                || lower.contains(".shadow.")
                || lower.contains(".shaded.")
                || lower.contains(".relocated.")
                || lower.contains(".reloc.")
                || lower.contains(".vendor.")
                || lower.contains(".jpountz.")
                || lower.contains(".nashorn.")
                || lower.contains(".airlift.compress.")
                || lower.contains(".sqlite.")
                || lower.contains(".zstd.")
                || lower.contains(".snappy.")
                || lower.contains(".google.common.")
                || lower.contains(".google.gson.")
                || lower.contains(".google.protobuf.")
                || lower.contains(".benmanes.caffeine.")
                || lower.contains(".clickhouse.client.internal.")
                || lower.contains(".xerial.snappy.")
                || lower.contains(".luben.zstd.")
                || lower.contains(".lmax.disruptor.")
                || lower.startsWith("com.lmax.disruptor.")
                || lower.startsWith("net.jpountz.")
                || lower.startsWith("org.openjdk.nashorn.")
                || lower.startsWith("org.sqlite.")
                || lower.startsWith("com.github.luben.zstd.")
                || lower.startsWith("org.xerial.snappy.")
                || lower.startsWith("io.airlift.compress.")
                || lower.startsWith("com.google.common.")
                || lower.startsWith("com.google.gson.")
                || lower.startsWith("com.google.protobuf.")
                || lower.startsWith("com.github.benmanes.caffeine.")
                || lower.startsWith("io.netty.")
                || lower.startsWith("org.h2.")
                || lower.startsWith("com.zaxxer.");
        if (!shadedOrKnownLib) {
            return false;
        }
        for (String ref : referencedClasses) {
            if (ref.startsWith("net.minecraft.")
                    || ref.startsWith("org.bukkit.")
                    || ref.startsWith("io.papermc.")
                    || ref.startsWith("ca.spottedleaf.")
                    || ref.startsWith("org.spigotmc.")
                    || ref.startsWith("com.destroystokyo.paper.")) {
                return false;
            }
        }
        return true;
    }

    private static Map<String, List<MethodNode>> buildReverseCallerIndex(Map<String, ParsedClass> classes) {
        Map<String, List<MethodNode>> callers = new LinkedHashMap<>();
        for (ParsedClass pc : classes.values()) {
            for (MethodNode method : pc.methods().values()) {
                for (String call : method.calledMethods()) {
                    callers.computeIfAbsent(call, ignored -> new ArrayList<>(2)).add(method);
                }
            }
        }
        return callers;
    }

    private static boolean methodTouchesUnsafe(MethodNode method) {
        for (String call : method.calledMethods()) {
            if (call.contains("sun.misc.Unsafe#") || call.contains("jdk.internal.misc.Unsafe#")) {
                return true;
            }
        }
        for (String lit : method.stringLiterals()) {
            if (lit.equals("sun.misc.Unsafe") || lit.equals("jdk.internal.misc.Unsafe") || lit.equals("theUnsafe")) {
                return true;
            }
        }
        return false;
    }

    private static boolean isPaperOrFoliaGuardedCaller(MethodNode caller) {
        for (String field : caller.readFields()) {
            if (field.contains("Platform#FOLIA")
                    || field.endsWith("#FOLIA")
                    || field.contains("HAS_TICK_END_EVENT")
                    || field.contains("HAS_TELEPORT_ASYNC")) {
                return true;
            }
        }
        for (String call : caller.calledMethods()) {
            if (call.endsWith("#registerTickEndEvent")
                    || call.endsWith("#isFolia")
                    || call.endsWith("#isPaper")
                    || call.contains("ServerTickEndEvent")
                    || call.contains("GlobalRegionScheduler")
                    || call.contains("RegionizedServer")
                    || call.contains("PaperLib#")) {
                return true;
            }
        }
        for (String guard : caller.guards()) {
            if (guard.contains("FOLIA") || guard.contains("HAS_TICK_END_EVENT") || guard.contains("isFolia")) {
                return true;
            }
        }
        return false;
    }

    /**
     * Causal caller-reachability check for {@code sun.misc.Unsafe} references: returns {@code true}
     * only when every method in {@code pc} that touches {@code Unsafe} is a non-entrypoint helper
     * whose archive callers are all guarded behind Paper/Folia capability or platform checks
     * (e.g. {@code GrimAC}'s {@code BukkitTickEndEvent#injectWithReflection}). Fails closed on
     * unguarded, public-entry, {@code <clinit>}, or callerless {@code Unsafe} usage.
     */
    private static boolean isGuardedPaperOrFoliaUnsafeFallbackClass(
            String className,
            ParsedClass pc,
            Map<String, List<MethodNode>> reverseCallers
    ) {
        List<MethodNode> unsafeMethods = new ArrayList<>();
        for (MethodNode m : pc.methods().values()) {
            if (methodTouchesUnsafe(m)) {
                unsafeMethods.add(m);
            }
        }
        if (unsafeMethods.isEmpty()) {
            return false;
        }
        for (MethodNode m : unsafeMethods) {
            String mn = m.name();
            if (m.isEventHandler()
                    || "<clinit>".equals(mn)
                    || "<init>".equals(mn)
                    || "onEnable".equals(mn)
                    || "onLoad".equals(mn)) {
                return false;
            }
            List<MethodNode> callers = reverseCallers.get(className + "#" + mn);
            if (callers == null || callers.isEmpty()) {
                return false;
            }
            int nonSelfCallers = 0;
            for (MethodNode caller : callers) {
                if (caller == m) {
                    continue;
                }
                nonSelfCallers++;
                if (!isPaperOrFoliaGuardedCaller(caller)) {
                    return false;
                }
            }
            if (nonSelfCallers == 0) {
                return false;
            }
        }
        return true;
    }

    private static boolean archiveUsesAsyncChunkApi(Map<String, ParsedClass> classes) {
        for (ParsedClass pc : classes.values()) {
            for (MethodNode method : pc.methods().values()) {
                for (String call : method.calledMethods()) {
                    if (call.contains("org.bukkit.World#getChunkAtAsync")
                            || call.contains("org.bukkit.World#isChunkGenerated")
                            || call.endsWith("#getChunkAtAsync")
                            || call.endsWith("#getChunkAtAsyncUrgently")) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static boolean isNmsRegionStorageClass(String ref) {
        return ref.equals("net.minecraft.world.level.chunk.storage.RegionFile")
                || ref.equals("net.minecraft.world.level.chunk.storage.RegionFileStorage")
                || ref.equals("net.minecraft.world.level.chunk.storage.IOWorker")
                || ref.equals("ca.spottedleaf.moonrise.patches.chunk_system.io.MoonriseRegionFileIO")
                || ref.endsWith(".world.level.chunk.storage.RegionFile")
                || ref.endsWith(".world.level.chunk.storage.RegionFileStorage");
    }

    private static boolean isNmsRegionStorageCall(String call) {
        return call.startsWith("net.minecraft.world.level.chunk.storage.RegionFile#")
                || call.startsWith("net.minecraft.world.level.chunk.storage.RegionFileStorage#")
                || call.startsWith("net.minecraft.world.level.chunk.storage.IOWorker#")
                || call.startsWith("ca.spottedleaf.moonrise.patches.chunk_system.io.MoonriseRegionFileIO#");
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

    private static boolean descriptorDeclaresFoliaSupported(ZipFile zip, ZipEntry entry) throws IOException {
        try (InputStream in = zip.getInputStream(entry)) {
            String text = new String(in.readNBytes(256 * 1024), StandardCharsets.UTF_8);
            for (String rawLine : text.split("\\R")) {
                String line = rawLine.trim();
                if (line.startsWith("#") || !line.startsWith("folia-supported")) {
                    continue;
                }
                int colon = line.indexOf(':');
                if (colon > 0) {
                    String value = line.substring(colon + 1).trim();
                    int commentIdx = value.indexOf('#');
                    if (commentIdx >= 0) {
                        value = value.substring(0, commentIdx).trim();
                    }
                    if ("true".equalsIgnoreCase(value) || "'true'".equalsIgnoreCase(value)
                            || "\"true\"".equalsIgnoreCase(value)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static CompatStaticAnalysisReport corruptArchiveReport(
            String artifactName,
            String className,
            String message
    ) {
        return new CompatStaticAnalysisReport(
                artifactName,
                false,
                CompatTier.COMPAT_REJECTED_UNSAFE,
                ClusterCompatibility.SHARD_UNSUPPORTED_LOCAL_CLOSURE,
                Set.of(),
                List.of(new CompatDiagnostic("CORRUPT_ARCHIVE", "CRITICAL", className, "<init>", message)),
                List.of(),
                List.of(),
                List.of(),
                false,
                false,
                false,
                false,
                false,
                false,
                true
        );
    }
}
