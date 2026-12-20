package io.github.dailystruggle.bytecode;

import io.github.dailystruggle.bytecode.BytecodeCausalGraphScanner.MethodNode;
import io.github.dailystruggle.bytecode.BytecodeCausalGraphScanner.ParsedClass;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.CompatDiagnostic;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.BasicBlock;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.BootstrapMethodEntry;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.ExceptionHandlerEntry;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.FieldRef;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.InvokeDynamicEntry;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.MethodHandleEntry;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.MethodRef;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.RawClassFile;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.RawMethod;
import io.github.dailystruggle.yaml.YamlConfig;
import io.github.dailystruggle.yaml.YamlSection;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Objects;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

/**
 * Strictly immutable single-pass, zero-classloading archive index shared between
 * {@link CompatStaticAnalyzer}, {@link BytecodeCausalGraphScanner}, and GoldLeaf preflight
 * ({@code goldleaf-ADR-007}, {@code goldleaf-ADR-044}, {@code ADR-113}, {@code ADR-115}).
 *
 * <p>Opens each plugin {@code .jar} once off-thread ({@code S-005}), parses loader descriptors,
 * applies a strict nested-archive library/classloader boundary (ignoring bundled non-code
 * {@code .zip}, {@code .xz}, {@code .zst}, {@code .lz4}, and {@code .pack} data assets), prunes
 * foreign-platform/client classes, and runs a bounded Sparse Conditional Constant Propagation
 * (SCCP) reachability pass over static {@link HostEnvironmentFacts} derived purely from
 * {@link ServerOwnershipSnapshot} without ever invoking {@code Class.forName}.</p>
 *
 * @governedBy goldleaf-ADR-007
 * @governedBy goldleaf-ADR-044
 * @governedBy ADR-113
 * @governedBy ADR-115
 * @trace REQ-OWN-001
 * @trace REQ-OWN-005
 */
public record PluginArchiveIndex(
        String artifactName,
        boolean declaredFoliaSupported,
        boolean corruptArchive,
        String corruptReason,
        String corruptEntry,
        Set<String> declaredEntrypoints,
        Map<String, byte[]> reachableClassBytes,
        Map<String, ParsedClass> reachableParsedClasses,
        Set<String> prunedDeadAdapterClasses,
        List<CompatDiagnostic> archiveDiagnostics,
        Map<String, String> embeddedConfigs,
        List<JarConfigScanner.CommandDescriptor> commandDescriptors
) {

    private static final Logger LOGGER = Logger.getLogger(PluginArchiveIndex.class.getName());
    private static final int MAX_CLASS_BYTES = 1024 * 1024;
    private static final int MAX_RESOURCE_BYTES = 1024 * 1024;
    private static final int MAX_NESTED_ARCHIVE_BYTES = 16 * 1024 * 1024;
    private static final int MAX_NESTED_TOTAL_BYTES = 64 * 1024 * 1024;
    private static final int MAX_NESTED_ENTRIES = 8192;
    private static final int MAX_NESTED_DEPTH = 2;
    private static final int MAX_SCCP_BLOCKS = 1024;
    private static final int MAX_SCCP_STEPS = 16384;
    private static final int MAX_SCCP_VISITS_PER_BLOCK = 6;
    private static final int MAX_SCCP_HELPER_DEPTH = 3;
    private static final int MAX_CONST_STRING_LEN = 256;
    private static final Pattern LINE_BREAK_PATTERN = Pattern.compile("\\R");

    /**
     * Pure-static, immutable host environment oracle used by the SCCP reachability pass.
     *
     * <p>All lookups are strictly static (backed by {@link ServerOwnershipSnapshot#classes()} and
     * optional host runtime version metadata) with zero JVM classloading ({@code goldleaf-ADR-007}).</p>
     */
    public record HostEnvironmentFacts(
            String minecraftVersion,
            String bukkitVersion,
            String serverVersion,
            String craftBukkitPackage,
            Set<String> hostServerClasses
    ) {
        public static final HostEnvironmentFacts EMPTY = new HostEnvironmentFacts(null, null, null, null, Set.of());

        public HostEnvironmentFacts {
            hostServerClasses = hostServerClasses == null ? Set.of() : Set.copyOf(hostServerClasses);
        }

        /**
         * Derives static host environment facts purely from a persisted
         * {@link ServerOwnershipSnapshot} without loading any classes.
         */
        public static HostEnvironmentFacts fromSnapshot(ServerOwnershipSnapshot snapshot) {
            return fromSnapshot(snapshot, null, null, null);
        }

        /**
         * Derives static host environment facts from a {@link ServerOwnershipSnapshot} combined
         * with optional explicit host version strings (e.g. {@code "26.3"},
         * {@code "26.3-R0.1-SNAPSHOT"}).
         */
        public static HostEnvironmentFacts fromSnapshot(
                ServerOwnershipSnapshot snapshot,
                String minecraftVersion,
                String bukkitVersion,
                String serverVersion) {
            Set<String> classes = snapshot != null && snapshot.classes() != null
                    ? Set.copyOf(snapshot.classes().keySet())
                    : Set.of();
            String cbPkg = detectCraftBukkitPackage(classes);
            if (minecraftVersion == null && bukkitVersion == null && serverVersion == null
                    && cbPkg == null && classes.isEmpty()) {
                return EMPTY;
            }
            return new HostEnvironmentFacts(minecraftVersion, bukkitVersion, serverVersion, cbPkg, classes);
        }

        public boolean hasFacts() {
            return !this.hostServerClasses.isEmpty()
                    || this.minecraftVersion != null
                    || this.bukkitVersion != null
                    || this.serverVersion != null
                    || this.craftBukkitPackage != null;
        }

        /**
         * Static class-existence query: returns {@link Boolean#TRUE} if provably present,
         * {@link Boolean#FALSE} if provably absent on the host server runtime, or {@code null}
         * when unknown (conservative fallback).
         */
        public Boolean classExists(String binaryOrInternalName, Set<String> archiveBinaryClasses) {
            if (binaryOrInternalName == null || binaryOrInternalName.isEmpty()) {
                return null;
            }
            String binary = binaryOrInternalName.replace('/', '.');
            if (archiveBinaryClasses != null && archiveBinaryClasses.contains(binary)) {
                return Boolean.TRUE;
            }
            String internal = binaryOrInternalName.replace('.', '/');
            if (this.hostServerClasses.isEmpty()) {
                return null;
            }
            if (this.hostServerClasses.contains(internal)) {
                return Boolean.TRUE;
            }
            if (ServerBoundaryPolicy.isMinecraftPlatformType(internal)) {
                return Boolean.FALSE;
            }
            return null;
        }

        private static String detectCraftBukkitPackage(Set<String> hostClasses) {
            if (hostClasses.contains("org/bukkit/craftbukkit/CraftServer")) {
                return "org.bukkit.craftbukkit";
            }
            for (String cls : hostClasses) {
                if (cls.startsWith("org/bukkit/craftbukkit/") && cls.endsWith("/CraftServer")) {
                    int slash = cls.lastIndexOf('/');
                    if (slash > 0) {
                        return cls.substring(0, slash).replace('/', '.');
                    }
                }
            }
            return null;
        }
    }

    public PluginArchiveIndex {
        Objects.requireNonNull(artifactName, "artifactName");
        declaredEntrypoints = declaredEntrypoints == null ? Set.of() : Set.copyOf(declaredEntrypoints);
        if (reachableClassBytes == null || reachableClassBytes.isEmpty()) {
            reachableClassBytes = Map.of();
        } else {
            Map<String, byte[]> copied = new LinkedHashMap<>(reachableClassBytes.size());
            for (Map.Entry<String, byte[]> e : reachableClassBytes.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    copied.put(e.getKey(), e.getValue().clone());
                }
            }
            reachableClassBytes = Collections.unmodifiableMap(copied);
        }
        reachableParsedClasses = reachableParsedClasses == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(reachableParsedClasses));
        prunedDeadAdapterClasses = prunedDeadAdapterClasses == null ? Set.of() : Set.copyOf(prunedDeadAdapterClasses);
        archiveDiagnostics = archiveDiagnostics == null ? List.of() : List.copyOf(archiveDiagnostics);
        embeddedConfigs = embeddedConfigs == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(embeddedConfigs));
        commandDescriptors = commandDescriptors == null ? List.of() : List.copyOf(commandDescriptors);
    }

    /**
     * Indexes a plugin {@code .jar} archive off-thread with zero classloading using no host
     * environment snapshot (conservative reachability).
     */
    public static PluginArchiveIndex indexJar(Path jarPath) {
        return indexJar(jarPath, null, null);
    }

    /**
     * Indexes a plugin {@code .jar} archive off-thread with zero classloading using static host
     * facts derived from {@code snapshot}.
     */
    public static PluginArchiveIndex indexJar(Path jarPath, ServerOwnershipSnapshot snapshot) {
        return indexJar(jarPath, snapshot, HostEnvironmentFacts.fromSnapshot(snapshot));
    }

    /**
     * Indexes a plugin {@code .jar} archive off-thread with zero classloading using explicit
     * immutable {@link HostEnvironmentFacts}.
     */
    public static PluginArchiveIndex indexJar(
            Path jarPath,
            ServerOwnershipSnapshot snapshot,
            HostEnvironmentFacts explicitFacts) {
        Objects.requireNonNull(jarPath, "jarPath");
        String artifactName = jarPath.getFileName() != null ? jarPath.getFileName().toString() : jarPath.toString();
        HostEnvironmentFacts facts = explicitFacts != null
                ? explicitFacts
                : HostEnvironmentFacts.fromSnapshot(snapshot);

        boolean declaredFolia = false;
        Set<String> declaredEntrypoints = new LinkedHashSet<>();
        Map<String, ParsedClass> parsedClasses = new LinkedHashMap<>();
        Map<String, byte[]> rawBytesByBinaryName = new LinkedHashMap<>();
        List<CompatDiagnostic> archiveDiagnostics = new ArrayList<>();
        Map<String, String> embeddedConfigs = new LinkedHashMap<>();
        List<JarConfigScanner.CommandDescriptor> commandDescriptors = new ArrayList<>();
        List<ZipEntry> deferredNestedJars = new ArrayList<>();
        int[] nestedBudget = new int[] {MAX_NESTED_TOTAL_BYTES, MAX_NESTED_ENTRIES};

        try (ZipFile zip = new ZipFile(jarPath.toFile())) {
            String pluginDisplayName = artifactName;
            ZipEntry paperYml = zip.getEntry("paper-plugin.yml");
            ZipEntry pluginYml = zip.getEntry("plugin.yml");
            if (paperYml != null) {
                String text = readBoundedUtf8(zip, paperYml, MAX_RESOURCE_BYTES);
                if (text != null) {
                    embeddedConfigs.put("paper-plugin.yml", text);
                    declaredFolia |= parsePluginDescriptorText(text, declaredEntrypoints);
                    String parsedName = extractDescriptorMetadata(
                            text, "paper-plugin.yml", pluginDisplayName, commandDescriptors, archiveDiagnostics);
                    if (parsedName != null && !parsedName.isBlank()) {
                        pluginDisplayName = parsedName;
                    }
                }
            }
            if (pluginYml != null) {
                String text = readBoundedUtf8(zip, pluginYml, MAX_RESOURCE_BYTES);
                if (text != null) {
                    embeddedConfigs.put("plugin.yml", text);
                    declaredFolia |= parsePluginDescriptorText(text, declaredEntrypoints);
                    extractDescriptorMetadata(
                            text, "plugin.yml", pluginDisplayName, commandDescriptors, archiveDiagnostics);
                }
            }

            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (entry.isDirectory()) {
                    continue;
                }
                if (name.startsWith("META-INF/services/") && name.length() > "META-INF/services/".length()) {
                    parseServiceProviderEntrypoints(zip, entry, declaredEntrypoints);
                    continue;
                }
                if (isEmbeddedConfigEntry(name) && !embeddedConfigs.containsKey(name)) {
                    String cfgText = readBoundedUtf8(zip, entry, MAX_RESOURCE_BYTES);
                    if (cfgText != null) {
                        embeddedConfigs.put(name, cfgText);
                    }
                    continue;
                }
                // Nested-archive boundary: non-code data assets (.zip, .xz, .zst, .lz4, .pack) are skipped cleanly.
                if (isNestedJarEntry(name)) {
                    if (isLibraryNestedJarPath(name)) {
                        String err = scanNestedLibraryJarEntry(
                                zip, entry, name, parsedClasses, rawBytesByBinaryName, archiveDiagnostics, nestedBudget);
                        if (err != null) {
                            return corruptIndex(artifactName, name, err);
                        }
                    } else {
                        deferredNestedJars.add(entry);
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
                    return corruptIndex(artifactName, name, "Unparseable or truncated classfile entry: " + name);
                }
                parsedClasses.put(parsed.binaryClassName(), parsed);
                rawBytesByBinaryName.put(parsed.binaryClassName(), classBytes);
            }

            // Inspect non-library nested .jar entries ONLY if top-level bytecode explicitly classloads them.
            if (!deferredNestedJars.isEmpty()) {
                Set<String> classloadedJarRefs = collectClassloadedNestedJarReferences(parsedClasses);
                if (!classloadedJarRefs.isEmpty()) {
                    for (ZipEntry nested : deferredNestedJars) {
                        String name = nested.getName();
                        if (matchesClassloadedJarReference(name, classloadedJarRefs)) {
                            String err = scanNestedLibraryJarEntry(
                                    zip, nested, name, parsedClasses, rawBytesByBinaryName, archiveDiagnostics, nestedBudget);
                            if (err != null) {
                                return corruptIndex(artifactName, name, err);
                            }
                        }
                    }
                }
            }
        } catch (IOException | RuntimeException ex) {
            return corruptIndex(
                    artifactName,
                    "<archive>",
                    "Corrupt or unreadable plugin archive (" + ex.getClass().getSimpleName() + "): " + ex.getMessage());
        }

        return buildPrunedIndex(
                artifactName,
                declaredFolia,
                declaredEntrypoints,
                parsedClasses,
                rawBytesByBinaryName,
                archiveDiagnostics,
                embeddedConfigs,
                commandDescriptors,
                facts);
    }

    /**
     * Constructs an immutable {@link PluginArchiveIndex} directly from an in-memory map of raw
     * {@code .class} bytecode arrays (useful for deterministic unit tests and load-time checks).
     */
    public static PluginArchiveIndex fromClassBytes(
            String artifactName,
            boolean declaredFoliaSupported,
            Map<String, byte[]> classBytesByName,
            Set<String> declaredEntrypoints,
            ServerOwnershipSnapshot snapshot) {
        return fromClassBytes(
                artifactName,
                declaredFoliaSupported,
                classBytesByName,
                declaredEntrypoints,
                HostEnvironmentFacts.fromSnapshot(snapshot));
    }

    /**
     * Constructs an immutable {@link PluginArchiveIndex} directly from an in-memory map of raw
     * {@code .class} bytecode arrays with explicit {@link HostEnvironmentFacts}.
     */
    public static PluginArchiveIndex fromClassBytes(
            String artifactName,
            boolean declaredFoliaSupported,
            Map<String, byte[]> classBytesByName,
            Set<String> declaredEntrypoints,
            HostEnvironmentFacts explicitFacts) {
        Objects.requireNonNull(artifactName, "artifactName");
        Objects.requireNonNull(classBytesByName, "classBytesByName");
        HostEnvironmentFacts facts = explicitFacts != null ? explicitFacts : HostEnvironmentFacts.EMPTY;
        Map<String, ParsedClass> parsedClasses = new LinkedHashMap<>();
        Map<String, byte[]> rawBytesByBinaryName = new LinkedHashMap<>();

        for (Map.Entry<String, byte[]> entry : classBytesByName.entrySet()) {
            byte[] bytes = entry.getValue();
            if (bytes == null) {
                continue;
            }
            ParsedClass parsed = BytecodeCausalGraphScanner.parseClassBytes(bytes);
            if (parsed == null) {
                return corruptIndex(artifactName, entry.getKey(), "Unparseable classfile bytes: " + entry.getKey());
            }
            parsedClasses.put(parsed.binaryClassName(), parsed);
            rawBytesByBinaryName.put(parsed.binaryClassName(), bytes);
        }

        return buildPrunedIndex(
                artifactName,
                declaredFoliaSupported,
                declaredEntrypoints != null ? declaredEntrypoints : Set.of(),
                parsedClasses,
                rawBytesByBinaryName,
                List.of(),
                Map.of(),
                List.of(),
                facts);
    }

    /**
     * Returns defensive copies of raw bytes for a single reachable binary class name, or
     * {@code null} if absent.
     */
    public byte[] classBytesCopy(String binaryClassName) {
        byte[] raw = this.reachableClassBytes.get(binaryClassName);
        return raw == null ? null : raw.clone();
    }

    /**
     * Returns the binary class name of the first reachable class invoking legacy
     * {@code BukkitScheduler} APIs, or {@code null} if none of the reachable classes do.
     */
    public String firstCallerOfBukkitScheduler() {
        for (Map.Entry<String, ParsedClass> entry : this.reachableParsedClasses.entrySet()) {
            for (MethodNode method : entry.getValue().methods().values()) {
                for (MethodRef ref : method.calledMethodRefs()) {
                    if ((("org/bukkit/Bukkit".equals(ref.owner()) || "org/bukkit/Server".equals(ref.owner()))
                            && "getScheduler".equals(ref.name()))
                            || "org/bukkit/scheduler/BukkitScheduler".equals(ref.owner())) {
                        return entry.getKey();
                    }
                }
            }
        }
        return null;
    }

    /**
     * Returns the binary class name of the first reachable class invoking synchronous
     * {@code org.bukkit.World#getChunkAt}, or {@code null} if none of the reachable classes do.
     */
    public String firstCallerOfSyncChunkLoad() {
        for (Map.Entry<String, ParsedClass> entry : this.reachableParsedClasses.entrySet()) {
            for (MethodNode method : entry.getValue().methods().values()) {
                for (MethodRef ref : method.calledMethodRefs()) {
                    if ("org/bukkit/World".equals(ref.owner()) && "getChunkAt".equals(ref.name())) {
                        return entry.getKey();
                    }
                }
            }
        }
        return null;
    }

    private static PluginArchiveIndex corruptIndex(String artifactName, String entry, String reason) {
        CompatDiagnostic diag = new CompatDiagnostic(
                "CORRUPT_ARCHIVE",
                "CRITICAL",
                "<archive>",
                entry != null ? entry : "<archive>",
                reason != null ? reason : "Corrupt or unreadable plugin archive");
        return new PluginArchiveIndex(
                artifactName,
                false,
                true,
                reason,
                entry,
                Set.of(),
                Map.of(),
                Map.of(),
                Set.of(),
                List.of(diag),
                Map.of(),
                List.of());
    }

    // -------------------------------------------------------------------------
    // Nested-Archive Boundary Helpers
    // -------------------------------------------------------------------------

    private static boolean isNestedJarEntry(String entryName) {
        return entryName != null && entryName.toLowerCase(Locale.ROOT).endsWith(".jar");
    }

    private static boolean isLibraryNestedJarPath(String entryName) {
        String lower = entryName.toLowerCase(Locale.ROOT);
        return lower.startsWith("meta-inf/jars/")
                || lower.startsWith("libs/")
                || lower.startsWith("lib/")
                || lower.startsWith("libraries/")
                || lower.startsWith("paper-libraries/")
                || lower.contains("/meta-inf/jars/")
                || lower.contains("/libs/")
                || lower.contains("/libraries/")
                || lower.contains("/paper-libraries/");
    }

    private static Set<String> collectClassloadedNestedJarReferences(Map<String, ParsedClass> parsedClasses) {
        Set<String> refs = new LinkedHashSet<>();
        for (ParsedClass pc : parsedClasses.values()) {
            boolean usesClassloader = false;
            for (String ref : pc.referencedClasses()) {
                if ("java.net.URLClassLoader".equals(ref)
                        || "java.util.jar.JarFile".equals(ref)
                        || "java.util.jar.JarInputStream".equals(ref)
                        || ref.endsWith("PluginClassLoader")) {
                    usesClassloader = true;
                    break;
                }
            }
            if (!usesClassloader) {
                continue;
            }
            for (MethodNode m : pc.methods().values()) {
                for (String lit : m.stringLiterals()) {
                    if (lit != null && lit.toLowerCase(Locale.ROOT).endsWith(".jar")) {
                        refs.add(lit.replace('\\', '/').toLowerCase(Locale.ROOT));
                    }
                }
            }
        }
        return refs;
    }

    private static boolean matchesClassloadedJarReference(String entryName, Set<String> classloadedRefs) {
        String lower = entryName.replace('\\', '/').toLowerCase(Locale.ROOT);
        int slash = lower.lastIndexOf('/');
        String fileName = slash >= 0 ? lower.substring(slash + 1) : lower;
        for (String ref : classloadedRefs) {
            if (lower.equals(ref) || lower.endsWith("/" + ref) || fileName.equals(ref)) {
                return true;
            }
        }
        return false;
    }

    private static String scanNestedLibraryJarEntry(
            ZipFile zip,
            ZipEntry entry,
            String name,
            Map<String, ParsedClass> parsedClasses,
            Map<String, byte[]> rawBytesByBinaryName,
            List<CompatDiagnostic> archiveDiagnostics,
            int[] nestedBudget) throws IOException {
        if (entry.getSize() > MAX_NESTED_ARCHIVE_BYTES || nestedBudget[0] <= 0 || nestedBudget[1] <= 0) {
            archiveDiagnostics.add(new CompatDiagnostic(
                    "PACKED_RUNTIME_PAYLOAD",
                    "WARNING",
                    "<archive>",
                    name,
                    "Nested library JAR '" + name + "' exceeded bounded preflight inspection budget."));
            return null;
        }
        byte[] nestedBytes;
        try (InputStream in = zip.getInputStream(entry)) {
            nestedBytes = in.readNBytes(Math.min(MAX_NESTED_ARCHIVE_BYTES, nestedBudget[0]));
        }
        nestedBudget[0] -= nestedBytes.length;
        return scanNestedJarBytes(name, nestedBytes, 1, parsedClasses, rawBytesByBinaryName, archiveDiagnostics, nestedBudget);
    }

    private static String scanNestedJarBytes(
            String containerPath,
            byte[] jarBytes,
            int depth,
            Map<String, ParsedClass> parsedClasses,
            Map<String, byte[]> rawBytesByBinaryName,
            List<CompatDiagnostic> archiveDiagnostics,
            int[] nestedBudget) {
        boolean sawAnyEntry = false;
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(jarBytes))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                sawAnyEntry = true;
                if (nestedBudget[1]-- <= 0 || nestedBudget[0] <= 0) {
                    archiveDiagnostics.add(new CompatDiagnostic(
                            "PACKED_RUNTIME_PAYLOAD",
                            "WARNING",
                            "<archive>",
                            containerPath,
                            "Nested library JAR '" + containerPath + "' exceeded bounded preflight entry/byte budget."));
                    return null;
                }
                String name = entry.getName();
                String fullPath = containerPath + "!/" + name;
                if (entry.isDirectory()) {
                    continue;
                }
                if (isNestedJarEntry(name) && isLibraryNestedJarPath(name)) {
                    if (depth >= MAX_NESTED_DEPTH) {
                        archiveDiagnostics.add(new CompatDiagnostic(
                                "PACKED_RUNTIME_PAYLOAD",
                                "WARNING",
                                "<archive>",
                                fullPath,
                                "Nested library JAR '" + fullPath + "' exceeded max inspection depth (" + MAX_NESTED_DEPTH + ")."));
                        continue;
                    }
                    byte[] childBytes = zis.readNBytes(Math.min(MAX_NESTED_ARCHIVE_BYTES, nestedBudget[0]));
                    nestedBudget[0] -= childBytes.length;
                    String childErr = scanNestedJarBytes(
                            fullPath, childBytes, depth + 1, parsedClasses, rawBytesByBinaryName, archiveDiagnostics, nestedBudget);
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
                rawBytesByBinaryName.putIfAbsent(parsed.binaryClassName(), classBytes);
            }
        } catch (IOException | RuntimeException ex) {
            return "Corrupt nested library JAR '" + containerPath + "' ("
                    + ex.getClass().getSimpleName() + "): " + ex.getMessage();
        }
        if (!sawAnyEntry && jarBytes.length > 0 && (jarBytes.length < 4
                || jarBytes[0] != 0x50 || jarBytes[1] != 0x4B)) {
            return "Corrupt nested library JAR '" + containerPath + "': invalid ZIP header";
        }
        return null;
    }

    // -------------------------------------------------------------------------
    // Descriptor & Config Metadata Parsing
    // -------------------------------------------------------------------------

    private static boolean isEmbeddedConfigEntry(String name) {
        if (name == null || name.startsWith("META-INF/")) {
            return false;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".yml") || lower.endsWith(".yaml");
    }

    private static String readBoundedUtf8(ZipFile zip, ZipEntry entry, int maxBytes) throws IOException {
        if (entry.getSize() > maxBytes) {
            return null;
        }
        try (InputStream in = zip.getInputStream(entry)) {
            return new String(in.readNBytes(maxBytes), StandardCharsets.UTF_8);
        }
    }

    private static boolean parsePluginDescriptorText(String text, Set<String> declaredEntrypoints) {
        boolean foliaSupported = false;
        for (String rawLine : LINE_BREAK_PATTERN.split(text)) {
            if (rawLine.isEmpty() || Character.isWhitespace(rawLine.charAt(0))) {
                continue;
            }
            String line = rawLine.trim();
            if (line.startsWith("#")) {
                continue;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String key = line.substring(0, colon).trim();
            String value = line.substring(colon + 1).trim();
            int commentIdx = value.indexOf('#');
            if (commentIdx >= 0) {
                value = value.substring(0, commentIdx).trim();
            }
            value = stripYamlQuotes(value);
            if ("folia-supported".equals(key) && "true".equalsIgnoreCase(value)) {
                foliaSupported = true;
            } else if (("main".equals(key) || "bootstrapper".equals(key) || "loader".equals(key))
                    && !value.isEmpty() && value.indexOf('.') > 0) {
                declaredEntrypoints.add(value);
            }
        }
        return foliaSupported;
    }

    private static String extractDescriptorMetadata(
            String yamlText,
            String entryName,
            String fallbackPluginName,
            List<JarConfigScanner.CommandDescriptor> outCommands,
            List<CompatDiagnostic> archiveDiagnostics) {
        try {
            YamlConfig yml = YamlConfig.parseLenient(yamlText);
            String rawName = yml.getString("name", fallbackPluginName);
            YamlSection cmdSec = yml.getConfigurationSection("commands");
            if (cmdSec != null) {
                for (String cmdName : cmdSec.getKeys(false)) {
                    String desc = "";
                    String usage = "";
                    List<String> aliases = List.of();
                    String perm = "";
                    String permDef = "";
                    if (cmdSec.isConfigurationSection(cmdName)) {
                        desc = cmdSec.getString(cmdName + ".description", "");
                        usage = cmdSec.getString(cmdName + ".usage", "");
                        aliases = cmdSec.getStringList(cmdName + ".aliases");
                        perm = cmdSec.getString(cmdName + ".permission", "");
                        permDef = cmdSec.getString(cmdName + ".permission-default", "");
                    }
                    outCommands.add(new JarConfigScanner.CommandDescriptor(
                            cmdName,
                            rawName,
                            desc,
                            usage,
                            aliases,
                            perm,
                            permDef));
                }
            }
            return rawName;
        } catch (RuntimeException ex) {
            LOGGER.log(Level.WARNING, "Failed parsing plugin descriptor " + entryName + " for " + fallbackPluginName, ex);
            archiveDiagnostics.add(new CompatDiagnostic(
                    "DESCRIPTOR_PARSE_FAULT",
                    "WARNING",
                    "<archive>",
                    entryName,
                    "Failed parsing plugin descriptor YAML '" + entryName + "': " + ex.getMessage()));
            return fallbackPluginName;
        }
    }

    private static void parseServiceProviderEntrypoints(
            ZipFile zip,
            ZipEntry entry,
            Set<String> declaredEntrypoints) throws IOException {
        try (InputStream in = zip.getInputStream(entry)) {
            String text = new String(in.readNBytes(64 * 1024), StandardCharsets.UTF_8);
            for (String rawLine : LINE_BREAK_PATTERN.split(text)) {
                String line = rawLine.trim();
                int hash = line.indexOf('#');
                if (hash >= 0) {
                    line = line.substring(0, hash).trim();
                }
                if (!line.isEmpty() && line.indexOf('.') > 0) {
                    declaredEntrypoints.add(line);
                }
            }
        }
    }

    private static String stripYamlQuotes(String value) {
        if (value.length() >= 2
                && ((value.startsWith("\"") && value.endsWith("\""))
                || (value.startsWith("'") && value.endsWith("'")))) {
            return value.substring(1, value.length() - 1).trim();
        }
        return value;
    }

    // -------------------------------------------------------------------------
    // Foreign-Platform Pruning + Standard Bounded SCCP Reachability Pass
    // -------------------------------------------------------------------------

    private static PluginArchiveIndex buildPrunedIndex(
            String artifactName,
            boolean declaredFolia,
            Set<String> declaredEntrypoints,
            Map<String, ParsedClass> allClasses,
            Map<String, byte[]> allRawBytes,
            List<CompatDiagnostic> initialDiagnostics,
            Map<String, String> embeddedConfigs,
            List<JarConfigScanner.CommandDescriptor> commandDescriptors,
            HostEnvironmentFacts hostFacts) {
        List<CompatDiagnostic> diagnostics = new ArrayList<>(initialDiagnostics);

        // Pass 1: exclude classes linking foreign platforms or Minecraft client APIs.
        Map<String, ParsedClass> serverLoadable = new LinkedHashMap<>(allClasses.size());
        for (Map.Entry<String, ParsedClass> e : allClasses.entrySet()) {
            if (!linksForeignPlatformOrClient(e.getValue())) {
                serverLoadable.put(e.getKey(), e.getValue());
            }
        }

        if (serverLoadable.isEmpty()) {
            return new PluginArchiveIndex(
                    artifactName, declaredFolia, false, null, null,
                    declaredEntrypoints, Map.of(), Map.of(), Set.of(),
                    diagnostics, embeddedConfigs, commandDescriptors);
        }

        // Determine root classes for reachability traversal.
        Set<String> roots = new LinkedHashSet<>();
        if (declaredEntrypoints != null && !declaredEntrypoints.isEmpty()) {
            for (String ep : declaredEntrypoints) {
                if (serverLoadable.containsKey(ep)) {
                    roots.add(ep);
                }
            }
        }
        if (!roots.isEmpty()) {
            for (ParsedClass pc : serverLoadable.values()) {
                if (isBukkitFrameworkSubclass(pc) && !isForeignPlatformPackageName(pc.binaryClassName())) {
                    roots.add(pc.binaryClassName());
                }
            }
        } else {
            // No declared entrypoints found in archive (e.g. standalone class-bytes test):
            // if hostFacts are active, seed from Bukkit framework subclasses if present, otherwise all classes.
            for (ParsedClass pc : serverLoadable.values()) {
                if (isBukkitFrameworkSubclass(pc) && !isForeignPlatformPackageName(pc.binaryClassName())) {
                    roots.add(pc.binaryClassName());
                }
            }
            if (roots.isEmpty()) {
                roots.addAll(serverLoadable.keySet());
            }
        }

        // Parse RawClassFiles lazily for bounded SCCP executable-block reachability.
        Map<String, RawClassFile> rawCache = new HashMap<>();
        Set<String> archiveBinaryNames = serverLoadable.keySet();
        SccpInterproceduralContext sccpCtx = new SccpInterproceduralContext(
                allRawBytes, rawCache, hostFacts, archiveBinaryNames, diagnostics);

        // Pre-seed static final field constants from <clinit> of root/helper classes lazily on demand.
        Deque<String> queue = new ArrayDeque<>(roots);
        Set<String> reachable = new LinkedHashSet<>(roots);
        Set<String> deadCandidateRefs = new LinkedHashSet<>();

        boolean useSccpPruning = hostFacts != null && hostFacts.hasFacts();

        while (!queue.isEmpty()) {
            String curName = queue.removeFirst();
            ParsedClass pc = serverLoadable.get(curName);
            if (pc == null) {
                continue;
            }
            enqueueClass(pc.superClassName(), serverLoadable, reachable, queue);
            for (String iface : pc.interfaces()) {
                enqueueClass(iface, serverLoadable, reachable, queue);
            }
            for (BytecodeCausalGraphScanner.FieldDescriptorMeta fm : pc.declaredFieldMeta().values()) {
                String fType = extractBinaryTypeFromDescriptor(fm.descriptor());
                enqueueClass(fType, serverLoadable, reachable, queue);
            }

            enqueueJarScannedPackagePrefixClasses(
                    pc, serverLoadable, hostFacts, reachable, queue, deadCandidateRefs);

            if (!useSccpPruning) {
                enqueueAllClassEdgesUnpruned(pc, serverLoadable, reachable, queue);
                continue;
            }

            RawClassFile raw = sccpCtx.getRawClass(curName);
            if (raw == null) {
                enqueueAllClassEdgesUnpruned(pc, serverLoadable, reachable, queue);
                continue;
            }

            // First fold <clinit> so static final fields in this class are available to its methods.
            sccpCtx.ensureClinitEvaluated(raw);

            for (RawMethod method : raw.methods()) {
                // Method signature types stay reachable for linking/verification.
                for (String paramDesc : BytecodeSsaLifter.parseMethodParamDescriptors(method.descriptor())) {
                    enqueueClass(extractBinaryTypeFromDescriptor(paramDesc), serverLoadable, reachable, queue);
                }
                enqueueClass(extractBinaryTypeFromDescriptor(
                        BytecodeSsaLifter.parseReturnDescriptor(method.descriptor())),
                        serverLoadable, reachable, queue);

                if (method.code() == null || method.code().length == 0) {
                    continue;
                }
                SccpMethodResult result = sccpCtx.evaluateMethod(raw, method, List.of(), 0);
                // Conservative preservation for single-version legacy plugins:
                // if executable blocks reference ZERO other archive classes while dead blocks reference
                // archive classes AND the method's executable path doesn't return normally with a sibling,
                // keep the dead-block references so single-version legacy adapters are not pruned away.
                boolean preserveSingleVersionFallback = !result.deadBlockClassRefs.isEmpty()
                        && result.executableBlockArchiveClassRefs.isEmpty()
                        && !result.hasNormalNonThrowingReturn;
                if (preserveSingleVersionFallback) {
                    for (String cls : result.deadBlockClassRefs) {
                        enqueueClass(cls, serverLoadable, reachable, queue);
                    }
                } else {
                    for (String cls : result.executableBlockClassRefs) {
                        enqueueClass(cls, serverLoadable, reachable, queue);
                    }
                    deadCandidateRefs.addAll(result.deadBlockClassRefs);
                }
            }
        }

        // Classes referenced strictly in dead branches and never reached by any live branch.
        Set<String> prunedDead = new LinkedHashSet<>();
        for (String cand : deadCandidateRefs) {
            if (serverLoadable.containsKey(cand) && !reachable.contains(cand)) {
                prunedDead.add(cand);
            }
        }

        Map<String, ParsedClass> reachableParsed = new LinkedHashMap<>(reachable.size());
        Map<String, byte[]> reachableBytes = new LinkedHashMap<>(reachable.size());
        for (String name : reachable) {
            ParsedClass pc = serverLoadable.get(name);
            byte[] rawBytes = allRawBytes.get(name);
            if (pc != null) {
                reachableParsed.put(name, pc);
            }
            if (rawBytes != null) {
                reachableBytes.put(name, rawBytes);
            }
        }

        return new PluginArchiveIndex(
                artifactName,
                declaredFolia,
                false,
                null,
                null,
                declaredEntrypoints,
                reachableBytes,
                reachableParsed,
                prunedDead,
                diagnostics,
                embeddedConfigs,
                commandDescriptors);
    }

    private static void enqueueAllClassEdgesUnpruned(
            ParsedClass pc,
            Map<String, ParsedClass> serverLoadable,
            Set<String> reachable,
            Deque<String> queue) {
        for (String ref : pc.referencedClasses()) {
            enqueueClass(ref, serverLoadable, reachable, queue);
        }
        for (MethodNode m : pc.methods().values()) {
            for (String inst : m.instantiatedClasses()) {
                enqueueClass(inst, serverLoadable, reachable, queue);
            }
            for (String call : m.calledMethods()) {
                int hash = call.indexOf('#');
                if (hash > 0) {
                    enqueueClass(call.substring(0, hash), serverLoadable, reachable, queue);
                }
            }
            for (String lit : m.stringLiterals()) {
                if (lit.indexOf('.') > 0 && serverLoadable.containsKey(lit)) {
                    enqueueClass(lit, serverLoadable, reachable, queue);
                }
            }
        }
    }

    private static void enqueueJarScannedPackagePrefixClasses(
            ParsedClass pc,
            Map<String, ParsedClass> serverLoadable,
            HostEnvironmentFacts hostFacts,
            Set<String> reachable,
            Deque<String> queue,
            Set<String> deadCandidateRefs) {
        boolean scansArchiveEntries = false;
        for (MethodNode m : pc.methods().values()) {
            for (MethodRef ref : m.calledMethodRefs()) {
                if (("java/util/jar/JarFile".equals(ref.owner()) || "java/util/zip/ZipFile".equals(ref.owner()))
                        && ("entries".equals(ref.name()) || "stream".equals(ref.name()))) {
                    scansArchiveEntries = true;
                    break;
                }
            }
            if (scansArchiveEntries) {
                break;
            }
        }
        if (!scansArchiveEntries) {
            return;
        }
        Set<String> packagePrefixes = new LinkedHashSet<>();
        for (MethodNode m : pc.methods().values()) {
            for (String lit : m.stringLiterals()) {
                String prefix = normalizePackagePrefixLiteral(lit);
                if (prefix != null) {
                    packagePrefixes.add(prefix);
                }
            }
        }
        if (packagePrefixes.isEmpty()) {
            return;
        }
        boolean hasHostClassTable = hostFacts != null && !hostFacts.hostServerClasses().isEmpty();
        for (String prefix : packagePrefixes) {
            List<String> matching = new ArrayList<>();
            for (String binaryName : serverLoadable.keySet()) {
                if (binaryName.startsWith(prefix)) {
                    matching.add(binaryName);
                }
            }
            if (matching.isEmpty()) {
                continue;
            }
            if (!hasHostClassTable) {
                for (String cls : matching) {
                    enqueueClass(cls, serverLoadable, reachable, queue);
                }
                continue;
            }
            List<String> linkable = new ArrayList<>();
            List<String> unlinkable = new ArrayList<>();
            for (String cls : matching) {
                ParsedClass cand = serverLoadable.get(cls);
                if (cand != null && isStaticallyLinkableAgainstHost(cand, hostFacts, serverLoadable.keySet())) {
                    linkable.add(cls);
                } else {
                    unlinkable.add(cls);
                }
            }
            if (linkable.isEmpty()) {
                // Conservative fallback: keep matching classes if host snapshot is partial/legacy.
                for (String cls : matching) {
                    enqueueClass(cls, serverLoadable, reachable, queue);
                }
            } else {
                for (String cls : linkable) {
                    enqueueClass(cls, serverLoadable, reachable, queue);
                }
                deadCandidateRefs.addAll(unlinkable);
            }
        }
    }

    private static String normalizePackagePrefixLiteral(String raw) {
        if (raw == null || raw.length() < 4 || raw.length() > MAX_CONST_STRING_LEN) {
            return null;
        }
        char last = raw.charAt(raw.length() - 1);
        if (last != '.' && last != '/') {
            return null;
        }
        String dotted = raw.replace('/', '.');
        int dots = 0;
        boolean expectIdentStart = true;
        for (int i = 0; i < dotted.length(); i++) {
            char c = dotted.charAt(i);
            if (c == '.') {
                if (expectIdentStart) {
                    return null;
                }
                dots++;
                expectIdentStart = true;
            } else if (expectIdentStart) {
                if (!Character.isJavaIdentifierStart(c)) {
                    return null;
                }
                expectIdentStart = false;
            } else if (!Character.isJavaIdentifierPart(c)) {
                return null;
            }
        }
        return dots >= 2 ? dotted : null;
    }

    private static boolean isStaticallyLinkableAgainstHost(
            ParsedClass candidate,
            HostEnvironmentFacts hostFacts,
            Set<String> archiveBinaryClasses) {
        if (!isTypeLinkableAgainstHost(candidate.superClassName(), hostFacts, archiveBinaryClasses)) {
            return false;
        }
        for (String iface : candidate.interfaces()) {
            if (!isTypeLinkableAgainstHost(iface, hostFacts, archiveBinaryClasses)) {
                return false;
            }
        }
        for (String ref : candidate.referencedClasses()) {
            if (!isTypeLinkableAgainstHost(ref, hostFacts, archiveBinaryClasses)) {
                return false;
            }
        }
        for (BytecodeCausalGraphScanner.FieldDescriptorMeta fm : candidate.declaredFieldMeta().values()) {
            String fType = extractBinaryTypeFromDescriptor(fm.descriptor());
            if (!isTypeLinkableAgainstHost(fType, hostFacts, archiveBinaryClasses)) {
                return false;
            }
        }
        for (MethodNode m : candidate.methods().values()) {
            for (String pDesc : BytecodeSsaLifter.parseMethodParamDescriptors(m.descriptor())) {
                if (!isTypeLinkableAgainstHost(extractBinaryTypeFromDescriptor(pDesc), hostFacts, archiveBinaryClasses)) {
                    return false;
                }
            }
            if (!isTypeLinkableAgainstHost(
                    extractBinaryTypeFromDescriptor(BytecodeSsaLifter.parseReturnDescriptor(m.descriptor())),
                    hostFacts, archiveBinaryClasses)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isTypeLinkableAgainstHost(
            String typeName,
            HostEnvironmentFacts hostFacts,
            Set<String> archiveBinaryClasses) {
        if (typeName == null || typeName.isEmpty()) {
            return true;
        }
        String internal = typeName.replace('.', '/');
        if (!ServerBoundaryPolicy.isProtectedServerInternal(internal)) {
            return true;
        }
        return !Boolean.FALSE.equals(hostFacts.classExists(internal, archiveBinaryClasses));
    }

    private static void enqueueClass(
            String candidate,
            Map<String, ParsedClass> serverLoadable,
            Set<String> reachable,
            Deque<String> queue) {
        if (candidate != null && serverLoadable.containsKey(candidate) && reachable.add(candidate)) {
            queue.addLast(candidate);
        }
    }

    private static String extractBinaryTypeFromDescriptor(String descriptor) {
        String internal = SsaReferenceOwnershipAnalyzer.extractInternalClassName(descriptor);
        return internal != null ? internal.replace('/', '.') : null;
    }

    private static boolean isBukkitFrameworkSubclass(ParsedClass pc) {
        String sup = pc.superClassName();
        if ("org.bukkit.plugin.java.JavaPlugin".equals(sup)) {
            return true;
        }
        Set<String> ifaces = pc.interfaces();
        return ifaces.contains("org.bukkit.event.Listener")
                || ifaces.contains("org.bukkit.command.CommandExecutor")
                || ifaces.contains("org.bukkit.command.TabExecutor")
                || ifaces.contains("io.papermc.paper.plugin.bootstrap.PluginBootstrap")
                || ifaces.contains("io.papermc.paper.plugin.loader.PluginLoader");
    }

    private static boolean isForeignPlatformPackageName(String binaryClassName) {
        String lower = binaryClassName.toLowerCase(Locale.ROOT);
        return lower.contains(".fabric.")
                || lower.contains(".neoforge.")
                || lower.contains(".forge.")
                || lower.contains(".client.")
                || lower.contains(".velocity.")
                || lower.contains(".bungee.");
    }

    private static boolean linksForeignPlatformOrClient(ParsedClass pc) {
        if ("org.bukkit.plugin.java.JavaPlugin".equals(pc.superClassName())) {
            return false;
        }
        for (String ref : pc.referencedClasses()) {
            if (ref.startsWith("net.minecraft.client.")
                    || ref.startsWith("net.fabricmc.")
                    || ref.startsWith("net.neoforged.")
                    || ref.startsWith("net.minecraftforge.")
                    || ref.startsWith("com.velocitypowered.")
                    || ref.startsWith("net.md_5.bungee.api.plugin.")) {
                return true;
            }
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // Bounded Sparse Conditional Constant Propagation (SCCP) Compiler Pass
    // -------------------------------------------------------------------------

    private enum ConstKind {
        TOP,
        INT,
        STRING,
        STRING_ARRAY,
        CLASS,
        PACKAGE,
        NULL,
        NON_NULL_OBJ,
        BOTTOM
    }

    private record ConstVal(
            ConstKind kind,
            int intValue,
            String strValue,
            List<String> strArrayValue,
            String typeInternalName
    ) {
        static final ConstVal TOP = new ConstVal(ConstKind.TOP, 0, null, List.of(), null);
        static final ConstVal BOTTOM = new ConstVal(ConstKind.BOTTOM, 0, null, List.of(), null);
        static final ConstVal NULL = new ConstVal(ConstKind.NULL, 0, null, List.of(), null);

        static ConstVal ofInt(int v) {
            return new ConstVal(ConstKind.INT, v, null, List.of(), null);
        }

        static ConstVal ofBool(boolean b) {
            return ofInt(b ? 1 : 0);
        }

        static ConstVal ofString(String s) {
            if (s == null) {
                return NULL;
            }
            String bounded = s.length() > MAX_CONST_STRING_LEN ? s.substring(0, MAX_CONST_STRING_LEN) : s;
            return new ConstVal(ConstKind.STRING, 0, bounded, List.of(), "java/lang/String");
        }

        static ConstVal ofStringArray(List<String> items) {
            List<String> bounded = items.size() > 16 ? items.subList(0, 16) : items;
            return new ConstVal(ConstKind.STRING_ARRAY, 0, null, List.copyOf(bounded), "[Ljava/lang/String;");
        }

        static ConstVal ofClass(String internalName) {
            if (internalName == null || internalName.isEmpty()) {
                return BOTTOM;
            }
            return new ConstVal(ConstKind.CLASS, 0, internalName.replace('.', '/'), List.of(), "java/lang/Class");
        }

        static ConstVal ofPackage(String pkgBinaryName) {
            if (pkgBinaryName == null) {
                return NULL;
            }
            return new ConstVal(ConstKind.PACKAGE, 0, pkgBinaryName, List.of(), "java/lang/Package");
        }

        static ConstVal ofNonNullObj(String typeInternal) {
            return new ConstVal(ConstKind.NON_NULL_OBJ, 0, null, List.of(), typeInternal);
        }

        boolean isKnownNonNull() {
            return this.kind == ConstKind.STRING
                    || this.kind == ConstKind.STRING_ARRAY
                    || this.kind == ConstKind.CLASS
                    || this.kind == ConstKind.PACKAGE
                    || this.kind == ConstKind.NON_NULL_OBJ;
        }

        static ConstVal join(ConstVal a, ConstVal b) {
            if (a == null || a.kind == ConstKind.TOP) {
                return b == null ? BOTTOM : b;
            }
            if (b == null || b.kind == ConstKind.TOP) {
                return a;
            }
            if (a.equals(b)) {
                return a;
            }
            if (a.kind == ConstKind.NON_NULL_OBJ && b.kind == ConstKind.NON_NULL_OBJ) {
                return Objects.equals(a.typeInternalName, b.typeInternalName)
                        ? a
                        : ofNonNullObj("java/lang/Object");
            }
            return BOTTOM;
        }
    }

    private record SccpMethodResult(
            Set<String> executableBlockClassRefs,
            Set<String> executableBlockArchiveClassRefs,
            Set<String> deadBlockClassRefs,
            ConstVal joinedReturnValue,
            boolean hasNormalNonThrowingReturn
    ) {
    }

    private static final class SccpBlockState {
        final List<ConstVal> stack;
        final ConstVal[] locals;
        final Map<Integer, StringBuilder> stringBuilders;

        SccpBlockState(List<ConstVal> stack, ConstVal[] locals, Map<Integer, StringBuilder> stringBuilders) {
            this.stack = stack;
            this.locals = locals;
            this.stringBuilders = stringBuilders;
        }

        SccpBlockState copy() {
            Map<Integer, StringBuilder> sbCopy = new HashMap<>(this.stringBuilders.size());
            for (Map.Entry<Integer, StringBuilder> e : this.stringBuilders.entrySet()) {
                sbCopy.put(e.getKey(), new StringBuilder(e.getValue()));
            }
            return new SccpBlockState(new ArrayList<>(this.stack), this.locals.clone(), sbCopy);
        }
    }

    private static final class SccpInterproceduralContext {
        final Map<String, byte[]> allRawBytes;
        final Map<String, RawClassFile> rawCache;
        final HostEnvironmentFacts hostFacts;
        final Set<String> archiveBinaryClasses;
        final List<CompatDiagnostic> diagnostics;
        final Map<String, ConstVal> staticFieldConstants = new HashMap<>();
        final Set<String> evaluatedClinits = new HashSet<>();
        final Set<String> activeHelperKeys = new HashSet<>();
        final Map<String, ConstVal> helperResultCache = new HashMap<>();

        SccpInterproceduralContext(
                Map<String, byte[]> allRawBytes,
                Map<String, RawClassFile> rawCache,
                HostEnvironmentFacts hostFacts,
                Set<String> archiveBinaryClasses,
                List<CompatDiagnostic> diagnostics) {
            this.allRawBytes = allRawBytes;
            this.rawCache = rawCache;
            this.hostFacts = hostFacts;
            this.archiveBinaryClasses = archiveBinaryClasses;
            this.diagnostics = diagnostics;
        }

        RawClassFile getRawClass(String binaryName) {
            if (binaryName == null) {
                return null;
            }
            if (this.rawCache.containsKey(binaryName)) {
                return this.rawCache.get(binaryName);
            }
            byte[] bytes = this.allRawBytes.get(binaryName);
            RawClassFile raw = bytes != null ? BytecodeSsaLifter.parseRawClassBytes(bytes) : null;
            this.rawCache.put(binaryName, raw);
            return raw;
        }

        void ensureClinitEvaluated(RawClassFile raw) {
            if (raw == null || !this.evaluatedClinits.add(raw.thisClass())) {
                return;
            }
            for (RawMethod m : raw.methods()) {
                if ("<clinit>".equals(m.name()) && m.code() != null && m.code().length > 0) {
                    evaluateMethod(raw, m, List.of(), 0);
                    break;
                }
            }
        }

        ConstVal resolveStaticField(String ownerInternal, String name) {
            String key = ownerInternal + "#" + name;
            if (this.staticFieldConstants.containsKey(key)) {
                return this.staticFieldConstants.get(key);
            }
            String binaryOwner = ownerInternal.replace('/', '.');
            if (this.archiveBinaryClasses.contains(binaryOwner)) {
                RawClassFile ownerRaw = getRawClass(binaryOwner);
                if (ownerRaw != null) {
                    ensureClinitEvaluated(ownerRaw);
                    return this.staticFieldConstants.getOrDefault(key, ConstVal.BOTTOM);
                }
            }
            return ConstVal.BOTTOM;
        }

        void recordClinitStaticFieldWrite(String ownerInternal, String name, ConstVal val) {
            String key = ownerInternal + "#" + name;
            if (this.staticFieldConstants.containsKey(key)) {
                this.staticFieldConstants.put(key, ConstVal.join(this.staticFieldConstants.get(key), val));
            } else {
                this.staticFieldConstants.put(key, val);
            }
        }

        ConstVal tryFoldArchiveHelperCall(MethodRef ref, List<ConstVal> args, int depth) {
            if (depth >= MAX_SCCP_HELPER_DEPTH) {
                return ConstVal.BOTTOM;
            }
            String ownerBinary = ref.owner().replace('/', '.');
            if (!this.archiveBinaryClasses.contains(ownerBinary)) {
                return ConstVal.BOTTOM;
            }
            // Only fold when all supplied args are constant (or zero-arg static helpers).
            for (ConstVal arg : args) {
                if (arg == null || arg.kind == ConstKind.BOTTOM || arg.kind == ConstKind.TOP) {
                    return ConstVal.BOTTOM;
                }
            }
            String cacheKey = ref.owner() + "#" + ref.name() + ref.descriptor() + args;
            if (this.helperResultCache.containsKey(cacheKey)) {
                return this.helperResultCache.get(cacheKey);
            }
            if (!this.activeHelperKeys.add(cacheKey)) {
                return ConstVal.BOTTOM;
            }
            try {
                RawClassFile targetRaw = getRawClass(ownerBinary);
                if (targetRaw == null) {
                    return ConstVal.BOTTOM;
                }
                ensureClinitEvaluated(targetRaw);
                for (RawMethod m : targetRaw.methods()) {
                    if (ref.name().equals(m.name()) && ref.descriptor().equals(m.descriptor())) {
                        if (m.code() == null || m.code().length == 0) {
                            return ConstVal.BOTTOM;
                        }
                        SccpMethodResult res = evaluateMethod(targetRaw, m, args, depth + 1);
                        ConstVal folded = res.joinedReturnValue != null ? res.joinedReturnValue : ConstVal.BOTTOM;
                        this.helperResultCache.put(cacheKey, folded);
                        return folded;
                    }
                }
                return ConstVal.BOTTOM;
            } finally {
                this.activeHelperKeys.remove(cacheKey);
            }
        }

        SccpMethodResult evaluateMethod(
                RawClassFile raw,
                RawMethod method,
                List<ConstVal> staticArgBindings,
                int depth) {
            byte[] code = method.code();
            NavigableMap<Integer, BasicBlock> blocks = BytecodeSsaLifter.buildExceptionAwareCfgBlocks(
                    code, method.exceptionTable());
            if (blocks.isEmpty()) {
                return new SccpMethodResult(Set.of(), Set.of(), Set.of(), ConstVal.BOTTOM, true);
            }
            if (blocks.size() > MAX_SCCP_BLOCKS) {
                this.diagnostics.add(new CompatDiagnostic(
                        SsaReferenceOwnershipAnalyzer.ANALYSIS_BUDGET_EXCEEDED,
                        "WARNING",
                        raw.thisClass().replace('/', '.'),
                        method.name(),
                        "SCCP reachability block budget exceeded (" + blocks.size() + " > " + MAX_SCCP_BLOCKS
                                + "); falling back conservatively to all blocks executable."));
                Set<String> allRefs = collectAllBlockClassRefs(raw, method, blocks.values());
                Set<String> archiveRefs = filterArchiveRefs(allRefs);
                return new SccpMethodResult(allRefs, archiveRefs, Set.of(), ConstVal.BOTTOM, true);
            }

            boolean isClinit = "<clinit>".equals(method.name());
            boolean isStatic = (method.accessFlags() & 0x0008) != 0;
            int localCount = Math.max(method.maxLocals(), 16);
            ConstVal[] initLocals = new ConstVal[localCount];
            Arrays.fill(initLocals, ConstVal.BOTTOM);
            int slot = 0;
            if (!isStatic) {
                initLocals[0] = ConstVal.ofNonNullObj(raw.thisClass());
                slot = 1;
            }
            List<String> paramDescs = BytecodeSsaLifter.parseMethodParamDescriptors(method.descriptor());
            for (int i = 0; i < paramDescs.size() && slot < localCount; i++) {
                String pd = paramDescs.get(i);
                boolean wide = BytecodeSsaLifter.isWideDescriptor(pd);
                if (i < staticArgBindings.size()) {
                    initLocals[slot] = staticArgBindings.get(i);
                } else {
                    String internal = SsaReferenceOwnershipAnalyzer.extractInternalClassName(pd);
                    initLocals[slot] = internal != null ? ConstVal.ofNonNullObj(internal) : ConstVal.BOTTOM;
                }
                slot += wide ? 2 : 1;
            }

            int entryPc = blocks.containsKey(0) ? 0 : blocks.firstKey();
            Map<Integer, SccpBlockState> entryStates = new HashMap<>();
            Map<Integer, Integer> visitCounts = new HashMap<>();
            Deque<Integer> worklist = new ArrayDeque<>();
            Set<Integer> queued = new HashSet<>();
            Map<Integer, Integer> executableBlockEndPc = new LinkedHashMap<>();

            entryStates.put(entryPc, new SccpBlockState(new ArrayList<>(), initLocals, new HashMap<>()));
            worklist.addLast(entryPc);
            queued.add(entryPc);

            ConstVal joinedReturn = ConstVal.TOP;
            boolean hasNormalReturn = false;
            int steps = 0;
            int nextBuilderId = 1;
            boolean budgetExceeded = false;

            while (!worklist.isEmpty()) {
                int blockPc = worklist.removeFirst();
                queued.remove(blockPc);
                BasicBlock block = blocks.get(blockPc);
                SccpBlockState entryState = entryStates.get(blockPc);
                if (block == null || entryState == null) {
                    continue;
                }
                int visits = visitCounts.getOrDefault(blockPc, 0) + 1;
                if (visits > MAX_SCCP_VISITS_PER_BLOCK) {
                    continue;
                }
                visitCounts.put(blockPc, visits);

                SccpBlockState state = entryState.copy();
                int pc = block.startPc();
                boolean terminatedByAlwaysThrow = false;
                int blockExecEndPc = block.endPc();
                Set<Integer> alwaysThrowHandlers = null;
                boolean suppressedClassNotFoundCatch = false;
                Integer prunedNormalTarget = null;
                boolean hasBranchDecision = false;

                while (pc < block.endPc()) {
                    int opcode = code[pc] & 0xFF;
                    int len = BytecodeSsaLifter.instructionLength(code, pc);
                    if (len <= 0) {
                        break;
                    }
                    steps++;
                    if (steps > MAX_SCCP_STEPS) {
                        budgetExceeded = true;
                        break;
                    }

                    // Handle control-flow branches at block tail.
                    if (pc == block.lastInsnPc()) {
                        if (opcode >= 0x99 && opcode <= 0x9E) { // ifeq..ifle
                            ConstVal v = popSafe(state.stack);
                            if (v.kind == ConstKind.INT) {
                                boolean taken = evalUnaryIntBranch(opcode, v.intValue);
                                prunedNormalTarget = taken ? block.branchTargetPc() : block.fallthroughPc();
                                hasBranchDecision = true;
                            }
                            pc += len;
                            continue;
                        }
                        if (opcode >= 0x9F && opcode <= 0xA4) { // if_icmpeq..if_icmple
                            ConstVal b = popSafe(state.stack);
                            ConstVal a = popSafe(state.stack);
                            if (a.kind == ConstKind.INT && b.kind == ConstKind.INT) {
                                boolean taken = evalBinaryIntBranch(opcode, a.intValue, b.intValue);
                                prunedNormalTarget = taken ? block.branchTargetPc() : block.fallthroughPc();
                                hasBranchDecision = true;
                            }
                            pc += len;
                            continue;
                        }
                        if (opcode == 0xC6 || opcode == 0xC7) { // ifnull / ifnonnull
                            ConstVal v = popSafe(state.stack);
                            if (v.kind == ConstKind.NULL || v.isKnownNonNull()) {
                                boolean taken = (opcode == 0xC6) ? (v.kind == ConstKind.NULL) : v.isKnownNonNull();
                                prunedNormalTarget = taken ? block.branchTargetPc() : block.fallthroughPc();
                                hasBranchDecision = true;
                            }
                            pc += len;
                            continue;
                        }
                        if (opcode == 0xAA || opcode == 0xAB) { // tableswitch / lookupswitch
                            ConstVal sel = popSafe(state.stack);
                            if (sel.kind == ConstKind.INT) {
                                prunedNormalTarget = resolveSwitchTarget(code, pc, opcode, sel.intValue);
                                hasBranchDecision = true;
                            }
                            pc += len;
                            continue;
                        }
                    }

                    // Normal instructions
                    if (opcode >= 0xAC && opcode <= 0xB0) { // ireturn..areturn
                        ConstVal ret = popSafe(state.stack);
                        joinedReturn = ConstVal.join(joinedReturn, ret);
                        hasNormalReturn = true;
                        pc += len;
                        continue;
                    }
                    if (opcode == 0xB1) { // return
                        hasNormalReturn = true;
                        pc += len;
                        continue;
                    }
                    if (opcode == 0xBF) { // athrow
                        popSafe(state.stack);
                        pc += len;
                        continue;
                    }

                    if (opcode >= 0xB6 && opcode <= 0xB9) { // invoke*
                        int cpIdx = BytecodeSsaLifter.readUnsignedShort(code, pc + 1);
                        MethodRef ref = raw.resolveMethodRef(cpIdx);
                        if (ref != null) {
                            List<String> pDescs = BytecodeSsaLifter.parseMethodParamDescriptors(ref.descriptor());
                            List<ConstVal> args = new ArrayList<>(pDescs.size());
                            for (int i = 0; i < pDescs.size(); i++) {
                                args.add(popSafe(state.stack));
                            }
                            Collections.reverse(args);
                            ConstVal recv = (opcode == 0xB8) ? null : popSafe(state.stack);

                            // Special static probe: Class.forName(constName) inside try/catch!
                            if ("java/lang/Class".equals(ref.owner())
                                    && "forName".equals(ref.name())
                                    && !args.isEmpty()
                                    && args.get(0).kind == ConstKind.STRING) {
                                Boolean exists = this.hostFacts.classExists(args.get(0).strValue, this.archiveBinaryClasses);
                                if (Boolean.FALSE.equals(exists)) {
                                    // Provably throws ClassNotFoundException on this host!
                                    terminatedByAlwaysThrow = true;
                                    blockExecEndPc = pc + len;
                                    alwaysThrowHandlers = findMatchingHandlers(
                                            method.exceptionTable(), pc, "java/lang/ClassNotFoundException");
                                    break;
                                } else if (Boolean.TRUE.equals(exists)) {
                                    suppressedClassNotFoundCatch = true;
                                    state.stack.add(ConstVal.ofClass(args.get(0).strValue));
                                    pc += len;
                                    continue;
                                }
                            }

                            String retDesc = BytecodeSsaLifter.parseReturnDescriptor(ref.descriptor());
                            ConstVal folded = evalPureCall(ref, recv, args, state, depth);
                            if (!"V".equals(retDesc)) {
                                state.stack.add(folded);
                            }
                        }
                        pc += len;
                        continue;
                    }

                    nextBuilderId = simulateSimpleInsn(
                            raw, code, pc, opcode, state, isClinit, nextBuilderId);
                    pc += len;
                }

                if (budgetExceeded) {
                    break;
                }
                executableBlockEndPc.merge(blockPc, blockExecEndPc, Math::max);

                // Propagate exception edges.
                if (terminatedByAlwaysThrow) {
                    if (alwaysThrowHandlers != null) {
                        for (int hpc : alwaysThrowHandlers) {
                            SccpBlockState exState = new SccpBlockState(
                                    new ArrayList<>(List.of(ConstVal.ofNonNullObj("java/lang/Throwable"))),
                                    state.locals.clone(),
                                    new HashMap<>());
                            if (mergeBlockState(entryStates, hpc, exState, true) && queued.add(hpc)) {
                                worklist.addLast(hpc);
                            }
                        }
                    }
                    continue;
                }

                for (int exSucc : block.exceptionSuccessors()) {
                    if (exSucc == block.startPc()) {
                        continue;
                    }
                    BasicBlock handler = blocks.get(exSucc);
                    if (handler == null) {
                        continue;
                    }
                    if (suppressedClassNotFoundCatch && isClassNotFoundOnlyHandler(handler.caughtExceptionType())) {
                        continue;
                    }
                    SccpBlockState exState = new SccpBlockState(
                            new ArrayList<>(List.of(ConstVal.ofNonNullObj(
                                    handler.caughtExceptionType() != null ? handler.caughtExceptionType() : "java/lang/Throwable"))),
                            entryState.locals.clone(),
                            new HashMap<>());
                    if (mergeBlockState(entryStates, exSucc, exState, true) && queued.add(exSucc)) {
                        worklist.addLast(exSucc);
                    }
                }

                // Propagate normal CFG edges (pruned when branch predicate folded to a constant!).
                Set<Integer> exSet = block.exceptionSuccessors().isEmpty()
                        ? Set.of()
                        : new HashSet<>(block.exceptionSuccessors());
                if (hasBranchDecision && prunedNormalTarget != null && prunedNormalTarget >= 0) {
                    if (mergeBlockState(entryStates, prunedNormalTarget, state.copy(), false)
                            && queued.add(prunedNormalTarget)) {
                        worklist.addLast(prunedNormalTarget);
                    }
                } else {
                    for (int succ : block.successors()) {
                        if (exSet.contains(succ)
                                && succ != block.fallthroughPc()
                                && succ != block.branchTargetPc()
                                && succ != block.unconditionalTargetPc()) {
                            continue;
                        }
                        if (mergeBlockState(entryStates, succ, state.copy(), false) && queued.add(succ)) {
                            worklist.addLast(succ);
                        }
                    }
                }
            }

            if (budgetExceeded) {
                this.diagnostics.add(new CompatDiagnostic(
                        SsaReferenceOwnershipAnalyzer.ANALYSIS_BUDGET_EXCEEDED,
                        "WARNING",
                        raw.thisClass().replace('/', '.'),
                        method.name(),
                        "SCCP reachability simulation budget exceeded; falling back conservatively to all blocks executable."));
                Set<String> allRefs = collectAllBlockClassRefs(raw, method, blocks.values());
                return new SccpMethodResult(allRefs, filterArchiveRefs(allRefs), Set.of(), ConstVal.BOTTOM, true);
            }

            Set<String> execRefs = new LinkedHashSet<>();
            Set<String> deadRefs = new LinkedHashSet<>();
            for (BasicBlock b : blocks.values()) {
                Integer execEnd = executableBlockEndPc.get(b.startPc());
                if (execEnd == null) {
                    collectBlockClassRefsRange(raw, code, b.startPc(), b.endPc(), deadRefs);
                } else if (execEnd < b.endPc()) {
                    collectBlockClassRefsRange(raw, code, b.startPc(), execEnd, execRefs);
                    collectBlockClassRefsRange(raw, code, execEnd, b.endPc(), deadRefs);
                } else {
                    collectBlockClassRefsRange(raw, code, b.startPc(), b.endPc(), execRefs);
                }
            }
            deadRefs.removeAll(execRefs);
            return new SccpMethodResult(
                    execRefs,
                    filterArchiveRefs(execRefs),
                    deadRefs,
                    joinedReturn == ConstVal.TOP ? ConstVal.BOTTOM : joinedReturn,
                    hasNormalReturn);
        }

        private Set<String> filterArchiveRefs(Set<String> refs) {
            Set<String> out = new LinkedHashSet<>();
            for (String r : refs) {
                if (this.archiveBinaryClasses.contains(r)) {
                    out.add(r);
                }
            }
            return out;
        }

        private int simulateSimpleInsn(
                RawClassFile raw,
                byte[] code,
                int pc,
                int opcode,
                SccpBlockState state,
                boolean isClinit,
                int nextBuilderId) {
            switch (opcode) {
                case 0x00 -> { /* nop */ }
                case 0x01 -> state.stack.add(ConstVal.NULL);
                case 0x02 -> state.stack.add(ConstVal.ofInt(-1));
                case 0x03 -> state.stack.add(ConstVal.ofInt(0));
                case 0x04 -> state.stack.add(ConstVal.ofInt(1));
                case 0x05 -> state.stack.add(ConstVal.ofInt(2));
                case 0x06 -> state.stack.add(ConstVal.ofInt(3));
                case 0x07 -> state.stack.add(ConstVal.ofInt(4));
                case 0x08 -> state.stack.add(ConstVal.ofInt(5));
                case 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F -> state.stack.add(ConstVal.BOTTOM);
                case 0x10 -> state.stack.add(ConstVal.ofInt(code[pc + 1])); // bipush (signed byte)
                case 0x11 -> state.stack.add(ConstVal.ofInt(BytecodeSsaLifter.readSignedShort(code, pc + 1)));
                case 0x12 -> pushLdcConst(raw, state, code[pc + 1] & 0xFF);
                case 0x13, 0x14 -> pushLdcConst(raw, state, BytecodeSsaLifter.readUnsignedShort(code, pc + 1));

                case 0x15, 0x16, 0x17, 0x18, 0x19 -> loadLocal(state, code[pc + 1] & 0xFF);
                case 0x1A, 0x1E, 0x22, 0x26, 0x2A -> loadLocal(state, 0);
                case 0x1B, 0x1F, 0x23, 0x27, 0x2B -> loadLocal(state, 1);
                case 0x1C, 0x20, 0x24, 0x28, 0x2C -> loadLocal(state, 2);
                case 0x1D, 0x21, 0x25, 0x29, 0x2D -> loadLocal(state, 3);

                case 0x32 -> { // aaload
                    ConstVal idx = popSafe(state.stack);
                    ConstVal arr = popSafe(state.stack);
                    if (arr.kind == ConstKind.STRING_ARRAY && idx.kind == ConstKind.INT
                            && idx.intValue >= 0 && idx.intValue < arr.strArrayValue.size()) {
                        state.stack.add(ConstVal.ofString(arr.strArrayValue.get(idx.intValue)));
                    } else {
                        state.stack.add(ConstVal.BOTTOM);
                    }
                }
                case 0x2E, 0x2F, 0x30, 0x31, 0x33, 0x34, 0x35 -> {
                    popSafe(state.stack);
                    popSafe(state.stack);
                    state.stack.add(ConstVal.BOTTOM);
                }

                case 0x36, 0x37, 0x38, 0x39, 0x3A -> storeLocal(state, code[pc + 1] & 0xFF);
                case 0x3B, 0x3F, 0x43, 0x47, 0x4B -> storeLocal(state, 0);
                case 0x3C, 0x40, 0x44, 0x48, 0x4C -> storeLocal(state, 1);
                case 0x3D, 0x41, 0x45, 0x49, 0x4D -> storeLocal(state, 2);
                case 0x3E, 0x42, 0x46, 0x4A, 0x4E -> storeLocal(state, 3);

                case 0x4F, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56 -> {
                    popSafe(state.stack);
                    popSafe(state.stack);
                    popSafe(state.stack);
                }

                case 0x57 -> popSafe(state.stack);
                case 0x58 -> {
                    popSafe(state.stack);
                    if (!state.stack.isEmpty()) {
                        popSafe(state.stack);
                    }
                }
                case 0x59 -> { // dup
                    if (!state.stack.isEmpty()) {
                        state.stack.add(state.stack.get(state.stack.size() - 1));
                    }
                }
                case 0x5A -> { // dup_x1
                    if (state.stack.size() >= 2) {
                        ConstVal top = state.stack.get(state.stack.size() - 1);
                        state.stack.add(state.stack.size() - 2, top);
                    }
                }
                case 0x5F -> { // swap
                    if (state.stack.size() >= 2) {
                        int n = state.stack.size();
                        ConstVal a = state.stack.get(n - 1);
                        state.stack.set(n - 1, state.stack.get(n - 2));
                        state.stack.set(n - 2, a);
                    }
                }

                // Int arithmetic
                case 0x60, 0x64, 0x68, 0x6C, 0x70, 0x78, 0x7A, 0x7C, 0x7E, 0x80, 0x82 -> {
                    ConstVal b = popSafe(state.stack);
                    ConstVal a = popSafe(state.stack);
                    if (a.kind == ConstKind.INT && b.kind == ConstKind.INT) {
                        state.stack.add(evalIntBinaryOp(opcode, a.intValue, b.intValue));
                    } else {
                        state.stack.add(ConstVal.BOTTOM);
                    }
                }
                case 0x74 -> { // ineg
                    ConstVal a = popSafe(state.stack);
                    state.stack.add(a.kind == ConstKind.INT ? ConstVal.ofInt(-a.intValue) : ConstVal.BOTTOM);
                }
                case 0x84 -> { // iinc
                    int idx = code[pc + 1] & 0xFF;
                    int delta = code[pc + 2];
                    if (idx < state.locals.length) {
                        ConstVal cur = state.locals[idx];
                        state.locals[idx] = (cur != null && cur.kind == ConstKind.INT)
                                ? ConstVal.ofInt(cur.intValue + delta)
                                : ConstVal.BOTTOM;
                    }
                }
                case 0x61, 0x62, 0x63, 0x65, 0x66, 0x67, 0x69, 0x6A, 0x6B, 0x6D, 0x6E, 0x6F,
                        0x71, 0x72, 0x73, 0x79, 0x7B, 0x7D, 0x7F, 0x81, 0x83,
                        0x94, 0x95, 0x96, 0x97, 0x98 -> {
                    popSafe(state.stack);
                    popSafe(state.stack);
                    state.stack.add(ConstVal.BOTTOM);
                }
                case 0x75, 0x76, 0x77, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D,
                        0x8E, 0x8F, 0x90, 0x91, 0x92, 0x93 -> {
                    popSafe(state.stack);
                    state.stack.add(ConstVal.BOTTOM);
                }
                case 0xA5, 0xA6 -> { // if_acmpeq / if_acmpne
                    popSafe(state.stack);
                    popSafe(state.stack);
                }

                // Fields
                case 0xB2 -> { // getstatic
                    FieldRef ref = raw.resolveFieldRef(BytecodeSsaLifter.readUnsignedShort(code, pc + 1));
                    if (ref != null) {
                        state.stack.add(resolveStaticField(ref.owner(), ref.name()));
                    } else {
                        state.stack.add(ConstVal.BOTTOM);
                    }
                }
                case 0xB3 -> { // putstatic
                    FieldRef ref = raw.resolveFieldRef(BytecodeSsaLifter.readUnsignedShort(code, pc + 1));
                    ConstVal val = popSafe(state.stack);
                    if (isClinit && ref != null && raw.thisClass().equals(ref.owner())) {
                        recordClinitStaticFieldWrite(ref.owner(), ref.name(), val);
                    }
                }
                case 0xB4 -> { // getfield
                    popSafe(state.stack);
                    state.stack.add(ConstVal.BOTTOM);
                }
                case 0xB5 -> { // putfield
                    popSafe(state.stack);
                    popSafe(state.stack);
                }

                // invokedynamic
                case 0xBA -> {
                    int cpIdx = BytecodeSsaLifter.readUnsignedShort(code, pc + 1);
                    InvokeDynamicEntry indy = raw.resolveInvokeDynamic(cpIdx);
                    if (indy != null) {
                        List<String> pDescs = BytecodeSsaLifter.parseMethodParamDescriptors(indy.descriptor());
                        List<ConstVal> args = new ArrayList<>(pDescs.size());
                        for (int i = 0; i < pDescs.size(); i++) {
                            args.add(popSafe(state.stack));
                        }
                        Collections.reverse(args);
                        String retDesc = BytecodeSsaLifter.parseReturnDescriptor(indy.descriptor());
                        if (!"V".equals(retDesc)) {
                            ConstVal folded = tryFoldIndyStringConcat(raw, indy, args);
                            state.stack.add(folded);
                        }
                    }
                }

                // Allocations / arrays / casts
                case 0xBB -> { // new
                    String clsName = raw.resolveClassName(BytecodeSsaLifter.readUnsignedShort(code, pc + 1));
                    if ("java/lang/StringBuilder".equals(clsName) || "java/lang/StringBuffer".equals(clsName)) {
                        int bid = nextBuilderId++;
                        state.stringBuilders.put(bid, new StringBuilder());
                        state.stack.add(new ConstVal(ConstKind.NON_NULL_OBJ, bid, null, List.of(), clsName));
                    } else {
                        state.stack.add(ConstVal.ofNonNullObj(clsName != null ? clsName : "java/lang/Object"));
                    }
                }
                case 0xBC, 0xBD -> {
                    popSafe(state.stack);
                    state.stack.add(ConstVal.ofNonNullObj("[Ljava/lang/Object;"));
                }
                case 0xBE -> { // arraylength
                    ConstVal arr = popSafe(state.stack);
                    if (arr.kind == ConstKind.STRING_ARRAY) {
                        state.stack.add(ConstVal.ofInt(arr.strArrayValue.size()));
                    } else {
                        state.stack.add(ConstVal.BOTTOM);
                    }
                }
                case 0xC0 -> { // checkcast: keep underlying constant if already constant
                    ConstVal top = popSafe(state.stack);
                    String targetCls = raw.resolveClassName(BytecodeSsaLifter.readUnsignedShort(code, pc + 1));
                    if (top.kind == ConstKind.BOTTOM && targetCls != null) {
                        state.stack.add(ConstVal.BOTTOM);
                    } else {
                        state.stack.add(top);
                    }
                }
                case 0xC1 -> { // instanceof
                    popSafe(state.stack);
                    state.stack.add(ConstVal.BOTTOM);
                }
                case 0xC2, 0xC3 -> popSafe(state.stack);
                case 0xC4 -> { // wide
                    int subOp = code[pc + 1] & 0xFF;
                    int idx = BytecodeSsaLifter.readUnsignedShort(code, pc + 2);
                    if (subOp >= 0x15 && subOp <= 0x19) {
                        loadLocal(state, idx);
                    } else if (subOp >= 0x36 && subOp <= 0x3A) {
                        storeLocal(state, idx);
                    }
                }
                case 0xC5 -> { // multianewarray
                    int dims = code[pc + 3] & 0xFF;
                    for (int d = 0; d < dims; d++) {
                        popSafe(state.stack);
                    }
                    state.stack.add(ConstVal.ofNonNullObj("[[Ljava/lang/Object;"));
                }
                default -> { /* ignore */ }
            }
            return nextBuilderId;
        }

        private void pushLdcConst(RawClassFile raw, SccpBlockState state, int cpIdx) {
            String clsName = raw.resolveClassName(cpIdx);
            if (clsName != null) {
                state.stack.add(ConstVal.ofClass(clsName));
                return;
            }
            Object val = raw.resolveConstant(cpIdx);
            if (val instanceof String s) {
                state.stack.add(ConstVal.ofString(s));
            } else if (val instanceof Integer i) {
                state.stack.add(ConstVal.ofInt(i));
            } else {
                state.stack.add(ConstVal.BOTTOM);
            }
        }

        private ConstVal evalPureCall(
                MethodRef ref,
                ConstVal recv,
                List<ConstVal> args,
                SccpBlockState state,
                int depth) {
            String owner = ref.owner();
            String name = ref.name();

            // Host environment version/server queries (strictly static from HostEnvironmentFacts).
            if ("org/bukkit/Bukkit".equals(owner) || "org/bukkit/Server".equals(owner)
                    || owner.endsWith("/CraftServer")) {
                if ("getBukkitVersion".equals(name) && args.isEmpty() && this.hostFacts.bukkitVersion != null) {
                    return ConstVal.ofString(this.hostFacts.bukkitVersion);
                }
                if ("getMinecraftVersion".equals(name) && args.isEmpty() && this.hostFacts.minecraftVersion != null) {
                    return ConstVal.ofString(this.hostFacts.minecraftVersion);
                }
                if ("getVersion".equals(name) && args.isEmpty() && this.hostFacts.serverVersion != null) {
                    return ConstVal.ofString(this.hostFacts.serverVersion);
                }
                if ("getServer".equals(name) && args.isEmpty() && this.hostFacts.craftBukkitPackage != null) {
                    return ConstVal.ofNonNullObj(this.hostFacts.craftBukkitPackage.replace('.', '/') + "/CraftServer");
                }
            }
            if ((owner.endsWith("/SharedConstants") && "getCurrentVersion".equals(name))
                    || (owner.endsWith("/WorldVersion") && ("getName".equals(name) || "id".equals(name)))) {
                if (this.hostFacts.minecraftVersion != null) {
                    return "getCurrentVersion".equals(name)
                            ? ConstVal.ofNonNullObj("net/minecraft/WorldVersion")
                            : ConstVal.ofString(this.hostFacts.minecraftVersion);
                }
            }

            // Object#getClass / Class#getPackage / Package#getName
            if ("java/lang/Object".equals(owner) && "getClass".equals(name) && recv != null) {
                if (recv.typeInternalName != null && !"java/lang/Object".equals(recv.typeInternalName)) {
                    return ConstVal.ofClass(recv.typeInternalName);
                }
                return ConstVal.BOTTOM;
            }
            if ("java/lang/Class".equals(owner) && recv != null && recv.kind == ConstKind.CLASS) {
                if ("getPackage".equals(name)) {
                    String cls = recv.strValue;
                    int slash = cls.lastIndexOf('/');
                    return ConstVal.ofPackage(slash > 0 ? cls.substring(0, slash).replace('/', '.') : "");
                }
                if ("getName".equals(name)) {
                    return ConstVal.ofString(recv.strValue.replace('/', '.'));
                }
                if ("getSimpleName".equals(name)) {
                    int slash = recv.strValue.lastIndexOf('/');
                    return ConstVal.ofString(slash >= 0 ? recv.strValue.substring(slash + 1) : recv.strValue);
                }
            }
            if ("java/lang/Package".equals(owner) && "getName".equals(name)
                    && recv != null && recv.kind == ConstKind.PACKAGE) {
                return ConstVal.ofString(recv.strValue);
            }

            // Pure JDK String operations
            if ("java/lang/String".equals(owner) && recv != null && recv.kind == ConstKind.STRING) {
                return evalStringMethod(recv.strValue, name, args);
            }

            // Pure StringBuilder / StringBuffer operations
            if (("java/lang/StringBuilder".equals(owner) || "java/lang/StringBuffer".equals(owner))
                    && recv != null && recv.kind == ConstKind.NON_NULL_OBJ && recv.intValue > 0) {
                StringBuilder sb = state.stringBuilders.get(recv.intValue);
                if (sb != null) {
                    if ("<init>".equals(name)) {
                        if (args.size() == 1 && args.get(0).kind == ConstKind.STRING) {
                            sb.append(args.get(0).strValue);
                        } else if (!args.isEmpty()) {
                            state.stringBuilders.remove(recv.intValue);
                        }
                        return ConstVal.BOTTOM;
                    }
                    if ("append".equals(name) && args.size() == 1) {
                        ConstVal a = args.get(0);
                        if (a.kind == ConstKind.STRING) {
                            sb.append(a.strValue);
                        } else if (a.kind == ConstKind.INT) {
                            sb.append(a.intValue);
                        } else {
                            state.stringBuilders.remove(recv.intValue);
                        }
                        return recv;
                    }
                    if ("toString".equals(name) && args.isEmpty()) {
                        return ConstVal.ofString(sb.toString());
                    }
                }
            }

            // Pure Integer / Boolean parsing & boxing
            if ("java/lang/Integer".equals(owner)) {
                if ("parseInt".equals(name) && args.size() == 1 && args.get(0).kind == ConstKind.STRING) {
                    Integer parsed = tryParseIntExact(args.get(0).strValue);
                    return parsed != null ? ConstVal.ofInt(parsed) : ConstVal.BOTTOM;
                }
                if ("valueOf".equals(name) && args.size() == 1) {
                    if (args.get(0).kind == ConstKind.INT) {
                        return args.get(0);
                    }
                    if (args.get(0).kind == ConstKind.STRING) {
                        Integer parsed = tryParseIntExact(args.get(0).strValue);
                        return parsed != null ? ConstVal.ofInt(parsed) : ConstVal.BOTTOM;
                    }
                }
                if ("intValue".equals(name) && recv != null && recv.kind == ConstKind.INT) {
                    return recv;
                }
            }
            if ("java/lang/Boolean".equals(owner)) {
                if ("valueOf".equals(name) && args.size() == 1 && args.get(0).kind == ConstKind.INT) {
                    return args.get(0);
                }
                if ("booleanValue".equals(name) && recv != null && recv.kind == ConstKind.INT) {
                    return recv;
                }
            }

            // Inter-procedural static helper folding within the plugin archive (bounded depth).
            if (recv == null) {
                return tryFoldArchiveHelperCall(ref, args, depth);
            }
            return ConstVal.BOTTOM;
        }

        private static Integer tryParseIntExact(String raw) {
            if (raw == null) {
                return null;
            }
            String s = raw.trim();
            if (s.isEmpty() || s.length() > 11) {
                return null;
            }
            int idx = 0;
            boolean negative = false;
            char first = s.charAt(0);
            if (first == '-' || first == '+') {
                negative = first == '-';
                idx = 1;
                if (idx >= s.length()) {
                    return null;
                }
            }
            long acc = 0;
            for (; idx < s.length(); idx++) {
                char c = s.charAt(idx);
                if (c < '0' || c > '9') {
                    return null;
                }
                acc = acc * 10 + (c - '0');
                if (!negative && acc > Integer.MAX_VALUE) {
                    return null;
                }
                if (negative && -acc < Integer.MIN_VALUE) {
                    return null;
                }
            }
            return (int) (negative ? -acc : acc);
        }

        private static ConstVal evalStringMethod(String s, String name, List<ConstVal> args) {
            return switch (name) {
                case "length" -> args.isEmpty() ? ConstVal.ofInt(s.length()) : ConstVal.BOTTOM;
                case "isEmpty" -> args.isEmpty() ? ConstVal.ofBool(s.isEmpty()) : ConstVal.BOTTOM;
                case "hashCode" -> args.isEmpty() ? ConstVal.ofInt(s.hashCode()) : ConstVal.BOTTOM;
                case "trim" -> args.isEmpty() ? ConstVal.ofString(s.trim()) : ConstVal.BOTTOM;
                case "toLowerCase" -> args.isEmpty() ? ConstVal.ofString(s.toLowerCase(Locale.ROOT)) : ConstVal.BOTTOM;
                case "toUpperCase" -> args.isEmpty() ? ConstVal.ofString(s.toUpperCase(Locale.ROOT)) : ConstVal.BOTTOM;
                case "equals" -> args.size() == 1 && args.get(0).kind == ConstKind.STRING
                        ? ConstVal.ofBool(s.equals(args.get(0).strValue))
                        : (args.size() == 1 && args.get(0).kind == ConstKind.NULL ? ConstVal.ofBool(false) : ConstVal.BOTTOM);
                case "equalsIgnoreCase" -> args.size() == 1 && args.get(0).kind == ConstKind.STRING
                        ? ConstVal.ofBool(s.equalsIgnoreCase(args.get(0).strValue))
                        : ConstVal.BOTTOM;
                case "startsWith" -> args.size() == 1 && args.get(0).kind == ConstKind.STRING
                        ? ConstVal.ofBool(s.startsWith(args.get(0).strValue))
                        : ConstVal.BOTTOM;
                case "endsWith" -> args.size() == 1 && args.get(0).kind == ConstKind.STRING
                        ? ConstVal.ofBool(s.endsWith(args.get(0).strValue))
                        : ConstVal.BOTTOM;
                case "contains" -> args.size() == 1 && args.get(0).kind == ConstKind.STRING
                        ? ConstVal.ofBool(s.contains(args.get(0).strValue))
                        : ConstVal.BOTTOM;
                case "concat" -> args.size() == 1 && args.get(0).kind == ConstKind.STRING
                        ? ConstVal.ofString(s + args.get(0).strValue)
                        : ConstVal.BOTTOM;
                case "indexOf" -> {
                    if (args.size() == 1 && args.get(0).kind == ConstKind.STRING) {
                        yield ConstVal.ofInt(s.indexOf(args.get(0).strValue));
                    }
                    if (args.size() == 1 && args.get(0).kind == ConstKind.INT) {
                        yield ConstVal.ofInt(s.indexOf(args.get(0).intValue));
                    }
                    yield ConstVal.BOTTOM;
                }
                case "lastIndexOf" -> {
                    if (args.size() == 1 && args.get(0).kind == ConstKind.STRING) {
                        yield ConstVal.ofInt(s.lastIndexOf(args.get(0).strValue));
                    }
                    if (args.size() == 1 && args.get(0).kind == ConstKind.INT) {
                        yield ConstVal.ofInt(s.lastIndexOf(args.get(0).intValue));
                    }
                    yield ConstVal.BOTTOM;
                }
                case "substring" -> {
                    if (args.size() == 1 && args.get(0).kind == ConstKind.INT) {
                        int begin = args.get(0).intValue;
                        yield (begin >= 0 && begin <= s.length())
                                ? ConstVal.ofString(s.substring(begin))
                                : ConstVal.BOTTOM;
                    }
                    if (args.size() == 2 && args.get(0).kind == ConstKind.INT && args.get(1).kind == ConstKind.INT) {
                        int b = args.get(0).intValue;
                        int e = args.get(1).intValue;
                        yield (b >= 0 && e >= b && e <= s.length())
                                ? ConstVal.ofString(s.substring(b, e))
                                : ConstVal.BOTTOM;
                    }
                    yield ConstVal.BOTTOM;
                }
                case "replace" -> {
                    if (args.size() == 2 && args.get(0).kind == ConstKind.STRING && args.get(1).kind == ConstKind.STRING) {
                        yield ConstVal.ofString(s.replace(args.get(0).strValue, args.get(1).strValue));
                    }
                    if (args.size() == 2 && args.get(0).kind == ConstKind.INT && args.get(1).kind == ConstKind.INT) {
                        yield ConstVal.ofString(s.replace((char) args.get(0).intValue, (char) args.get(1).intValue));
                    }
                    yield ConstVal.BOTTOM;
                }
                case "split" -> {
                    if (!args.isEmpty() && args.get(0).kind == ConstKind.STRING) {
                        String regex = args.get(0).strValue;
                        if (regex.length() <= 32) {
                            try {
                                Pattern compiled = Pattern.compile(regex);
                                String[] parts = (args.size() == 2 && args.get(1).kind == ConstKind.INT)
                                        ? compiled.split(s, args.get(1).intValue)
                                        : compiled.split(s);
                                yield ConstVal.ofStringArray(Arrays.asList(parts));
                            } catch (PatternSyntaxException ex) {
                                LOGGER.log(Level.WARNING, "Invalid regex constant in SCCP String#split folding: " + regex, ex);
                            }
                        }
                    }
                    yield ConstVal.BOTTOM;
                }
                default -> ConstVal.BOTTOM;
            };
        }

        private static ConstVal tryFoldIndyStringConcat(
                RawClassFile raw,
                InvokeDynamicEntry indy,
                List<ConstVal> args) {
            int bsmIdx = indy.bootstrapMethodAttrIndex();
            List<BootstrapMethodEntry> bsms = raw.bootstrapMethods();
            if (bsmIdx < 0 || bsmIdx >= bsms.size()) {
                return ConstVal.BOTTOM;
            }
            BootstrapMethodEntry bsm = bsms.get(bsmIdx);
            MethodHandleEntry handle = raw.resolveMethodHandle(bsm.methodHandleCpIdx());
            if (handle == null) {
                return ConstVal.BOTTOM;
            }
            MethodRef bsmRef = raw.resolveMethodRef(handle.referenceIndex());
            if (bsmRef == null || !"java/lang/invoke/StringConcatFactory".equals(bsmRef.owner())) {
                return ConstVal.BOTTOM;
            }
            String recipe;
            if ("makeConcatWithConstants".equals(bsmRef.name()) && bsm.argumentCpIndices().length >= 1) {
                Object r = raw.resolveConstant(bsm.argumentCpIndices()[0]);
                if (!(r instanceof String s)) {
                    return ConstVal.BOTTOM;
                }
                recipe = s;
            } else if ("makeConcat".equals(bsmRef.name())) {
                recipe = "\u0001".repeat(args.size());
            } else {
                return ConstVal.BOTTOM;
            }

            int[] bsmArgs = bsm.argumentCpIndices();
            int dynIdx = 0;
            int constIdx = 1;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < recipe.length(); i++) {
                char c = recipe.charAt(i);
                if (c == '\u0001') {
                    if (dynIdx >= args.size()) {
                        return ConstVal.BOTTOM;
                    }
                    ConstVal a = args.get(dynIdx++);
                    if (a.kind == ConstKind.STRING) {
                        sb.append(a.strValue);
                    } else if (a.kind == ConstKind.INT) {
                        sb.append(a.intValue);
                    } else {
                        return ConstVal.BOTTOM;
                    }
                } else if (c == '\u0002') {
                    if (constIdx >= bsmArgs.length) {
                        return ConstVal.BOTTOM;
                    }
                    Object cv = raw.resolveConstant(bsmArgs[constIdx++]);
                    if (cv == null) {
                        return ConstVal.BOTTOM;
                    }
                    sb.append(cv);
                } else {
                    sb.append(c);
                }
                if (sb.length() > MAX_CONST_STRING_LEN) {
                    return ConstVal.BOTTOM;
                }
            }
            return ConstVal.ofString(sb.toString());
        }

        private static Set<Integer> findMatchingHandlers(
                List<ExceptionHandlerEntry> table,
                int pc,
                String thrownInternal) {
            Set<Integer> matched = new LinkedHashSet<>();
            for (ExceptionHandlerEntry e : table) {
                if (pc >= e.startPc() && pc < e.endPc()) {
                    String ct = e.catchType();
                    if (ct == null
                            || thrownInternal.equals(ct)
                            || "java/lang/ReflectiveOperationException".equals(ct)
                            || "java/lang/Exception".equals(ct)
                            || "java/lang/Throwable".equals(ct)) {
                        matched.add(e.handlerPc());
                        break; // JVM dispatches to first matching handler in table order.
                    }
                }
            }
            return matched;
        }

        private static boolean isClassNotFoundOnlyHandler(String caughtType) {
            return "java/lang/ClassNotFoundException".equals(caughtType)
                    || "java/lang/ReflectiveOperationException".equals(caughtType);
        }

        private static boolean evalUnaryIntBranch(int opcode, int v) {
            return switch (opcode) {
                case 0x99 -> v == 0;
                case 0x9A -> v != 0;
                case 0x9B -> v < 0;
                case 0x9C -> v >= 0;
                case 0x9D -> v > 0;
                case 0x9E -> v <= 0;
                default -> false;
            };
        }

        private static boolean evalBinaryIntBranch(int opcode, int a, int b) {
            return switch (opcode) {
                case 0x9F -> a == b;
                case 0xA0 -> a != b;
                case 0xA1 -> a < b;
                case 0xA2 -> a >= b;
                case 0xA3 -> a > b;
                case 0xA4 -> a <= b;
                default -> false;
            };
        }

        private static ConstVal evalIntBinaryOp(int opcode, int a, int b) {
            return switch (opcode) {
                case 0x60 -> ConstVal.ofInt(a + b);
                case 0x64 -> ConstVal.ofInt(a - b);
                case 0x68 -> ConstVal.ofInt(a * b);
                case 0x6C -> b != 0 ? ConstVal.ofInt(a / b) : ConstVal.BOTTOM;
                case 0x70 -> b != 0 ? ConstVal.ofInt(a % b) : ConstVal.BOTTOM;
                case 0x78 -> ConstVal.ofInt(a << b);
                case 0x7A -> ConstVal.ofInt(a >> b);
                case 0x7C -> ConstVal.ofInt(a >>> b);
                case 0x7E -> ConstVal.ofInt(a & b);
                case 0x80 -> ConstVal.ofInt(a | b);
                case 0x82 -> ConstVal.ofInt(a ^ b);
                default -> ConstVal.BOTTOM;
            };
        }

        private static int resolveSwitchTarget(byte[] code, int pc, int opcode, int key) {
            int pad = (4 - ((pc + 1) % 4)) % 4;
            int pos = pc + 1 + pad;
            if (opcode == 0xAA) { // tableswitch
                int defaultRel = BytecodeSsaLifter.readSignedInt(code, pos);
                int low = BytecodeSsaLifter.readSignedInt(code, pos + 4);
                int high = BytecodeSsaLifter.readSignedInt(code, pos + 8);
                if (key >= low && key <= high) {
                    int rel = BytecodeSsaLifter.readSignedInt(code, pos + 12 + (key - low) * 4);
                    return pc + rel;
                }
                return pc + defaultRel;
            }
            // lookupswitch
            int defaultRel = BytecodeSsaLifter.readSignedInt(code, pos);
            int npairs = BytecodeSsaLifter.readSignedInt(code, pos + 4);
            for (int i = 0; i < npairs; i++) {
                int match = BytecodeSsaLifter.readSignedInt(code, pos + 8 + i * 8);
                if (match == key) {
                    int rel = BytecodeSsaLifter.readSignedInt(code, pos + 12 + i * 8);
                    return pc + rel;
                }
            }
            return pc + defaultRel;
        }

        private static boolean mergeBlockState(
                Map<Integer, SccpBlockState> entryStates,
                int targetPc,
                SccpBlockState incoming,
                boolean isExceptionEdge) {
            SccpBlockState existing = entryStates.get(targetPc);
            if (existing == null) {
                entryStates.put(targetPc, incoming);
                return true;
            }
            boolean changed = false;
            int len = Math.min(existing.locals.length, incoming.locals.length);
            for (int i = 0; i < len; i++) {
                ConstVal merged = ConstVal.join(existing.locals[i], incoming.locals[i]);
                if (!merged.equals(existing.locals[i])) {
                    existing.locals[i] = merged;
                    changed = true;
                }
            }
            if (!isExceptionEdge && existing.stack.size() == incoming.stack.size()) {
                for (int i = 0; i < existing.stack.size(); i++) {
                    ConstVal merged = ConstVal.join(existing.stack.get(i), incoming.stack.get(i));
                    if (!merged.equals(existing.stack.get(i))) {
                        existing.stack.set(i, merged);
                        changed = true;
                    }
                }
            }
            return changed;
        }

        private static void loadLocal(SccpBlockState state, int slot) {
            if (slot >= 0 && slot < state.locals.length) {
                state.stack.add(state.locals[slot]);
            } else {
                state.stack.add(ConstVal.BOTTOM);
            }
        }

        private static void storeLocal(SccpBlockState state, int slot) {
            ConstVal v = popSafe(state.stack);
            if (slot >= 0 && slot < state.locals.length) {
                state.locals[slot] = v;
            }
        }

        private static ConstVal popSafe(List<ConstVal> stack) {
            if (stack.isEmpty()) {
                return ConstVal.BOTTOM;
            }
            return stack.remove(stack.size() - 1);
        }

        private Set<String> collectAllBlockClassRefs(
                RawClassFile raw,
                RawMethod method,
                Iterable<BasicBlock> blocks) {
            Set<String> out = new LinkedHashSet<>();
            for (BasicBlock b : blocks) {
                collectBlockClassRefs(raw, method.code(), b, out);
            }
            return out;
        }

        private void collectBlockClassRefs(
                RawClassFile raw,
                byte[] code,
                BasicBlock block,
                Set<String> out) {
            collectBlockClassRefsRange(raw, code, block.startPc(), block.endPc(), out);
        }

        private void collectBlockClassRefsRange(
                RawClassFile raw,
                byte[] code,
                int startPc,
                int endPc,
                Set<String> out) {
            int pc = startPc;
            while (pc < endPc) {
                int opcode = code[pc] & 0xFF;
                int len = BytecodeSsaLifter.instructionLength(code, pc);
                if (len <= 0) {
                    break;
                }
                switch (opcode) {
                    case 0x12 -> collectLdcClassRef(raw, code[pc + 1] & 0xFF, out);
                    case 0x13, 0x14 -> collectLdcClassRef(raw, BytecodeSsaLifter.readUnsignedShort(code, pc + 1), out);
                    case 0xB2, 0xB3, 0xB4, 0xB5 -> {
                        FieldRef f = raw.resolveFieldRef(BytecodeSsaLifter.readUnsignedShort(code, pc + 1));
                        if (f != null) {
                            addBinaryClass(f.owner(), out);
                            String ft = extractBinaryTypeFromDescriptor(f.descriptor());
                            if (ft != null) {
                                out.add(ft);
                            }
                        }
                    }
                    case 0xB6, 0xB7, 0xB8, 0xB9 -> {
                        MethodRef m = raw.resolveMethodRef(BytecodeSsaLifter.readUnsignedShort(code, pc + 1));
                        if (m != null) {
                            addBinaryClass(m.owner(), out);
                        }
                    }
                    case 0xBA -> {
                        MethodRef lambda = raw.resolveLambdaTarget(BytecodeSsaLifter.readUnsignedShort(code, pc + 1));
                        if (lambda != null) {
                            addBinaryClass(lambda.owner(), out);
                        }
                    }
                    case 0xBB, 0xBD, 0xC0, 0xC1, 0xC5 -> {
                        String cls = raw.resolveClassName(BytecodeSsaLifter.readUnsignedShort(code, pc + 1));
                        if (cls != null) {
                            String norm = SsaReferenceOwnershipAnalyzer.extractInternalClassName(cls);
                            addBinaryClass(norm != null ? norm : cls, out);
                        }
                    }
                    default -> { /* no class refs */ }
                }
                pc += len;
            }
        }

        private void collectLdcClassRef(RawClassFile raw, int cpIdx, Set<String> out) {
            String cls = raw.resolveClassName(cpIdx);
            if (cls != null) {
                addBinaryClass(cls, out);
                return;
            }
            Object c = raw.resolveConstant(cpIdx);
            if (c instanceof String s && s.indexOf('.') > 0 && this.archiveBinaryClasses.contains(s)) {
                out.add(s);
            }
        }

        private static void addBinaryClass(String internal, Set<String> out) {
            if (internal != null && !internal.isEmpty()) {
                String clean = internal.startsWith("[")
                        ? SsaReferenceOwnershipAnalyzer.extractInternalClassName(internal)
                        : internal;
                if (clean != null && !clean.isEmpty()) {
                    out.add(clean.replace('/', '.'));
                }
            }
        }
    }
}
