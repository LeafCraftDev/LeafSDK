package io.github.dailystruggle.bytecode;

import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.DeviationCode;

import java.util.Locale;
import java.util.Set;

/**
 * Single finite source of truth defining GoldLeaf-protected server internals, exact public
 * Bukkit/Paper main-thread API sinks, specificity-tiered reflection rules, and target-anchored
 * {@code Unsafe}/JNI boundary classification ({@code goldleaf-ADR-044}, {@code ADR-113},
 * {@code ADR-115}).
 *
 * <p>Rather than enumerating unbounded safe third-party library package allowlists or matching
 * main-thread sinks by class-name substrings, all safety decisions anchor on the finite set of
 * protected Minecraft, Moonrise, CraftBukkit, Folia, and GoldLeaf internal types.</p>
 *
 * @governedBy goldleaf-ADR-044
 * @governedBy goldleaf-ADR-007
 * @governedBy ADR-113
 * @governedBy ADR-115
 * @trace REQ-OWN-001
 * @trace REQ-OWN-005
 */
public final class ServerBoundaryPolicy {

    /**
     * Proof-strength verdict for a static boundary check at a reflection, {@code Unsafe}, or JNI
     * call site.
     */
    public enum BoundaryVerdict {
        /** Proven to operate exclusively on non-server types (plugin DTOs, JDK, shaded utilities). */
        SAFE_NON_SERVER,
        /** Target provenance is opaque or dynamic with no proven server-internal mutation. */
        OPAQUE_WARN,
        /** Proven crossing into GoldLeaf-protected server internals (hard-reject / CRITICAL). */
        PROVEN_SERVER_CROSSING
    }

    private static final String[] PROTECTED_INTERNAL_PREFIXES = {
            "net/minecraft/",
            "ca/spottedleaf/",
            "org/bukkit/craftbukkit/",
            "io/papermc/paper/threadedregions/",
            "dev/leafcraft/"
    };

    private static final String[] PUBLIC_PLATFORM_PREFIXES = {
            "org/bukkit/",
            "io/papermc/",
            "com/destroystokyo/paper/",
            "org/spigotmc/"
    };

    private static final Set<String> OPAQUE_TYPES = Set.of(
            "java/lang/Object",
            "java/lang/Class",
            "java/io/Serializable",
            "java/lang/Cloneable",
            "java/lang/Comparable"
    );

    private static final Set<String> UNAMBIGUOUS_SERVER_MEMBER_LITERALS = Set.of(
            "pendingActions",
            "availableGoals"
    );

    private static final String[] UNAMBIGUOUS_SERVER_SYMBOL_MARKERS = {
            "net.minecraft.",
            "net/minecraft/",
            "ca.spottedleaf.",
            "ca/spottedleaf/",
            "org.bukkit.craftbukkit.",
            "org/bukkit/craftbukkit/",
            "io.papermc.paper.threadedregions.",
            "io/papermc/paper/threadedregions/",
            "dev.leafcraft.goldleaf.",
            "dev/leafcraft/goldleaf/",
            "ThreadedRegionizer",
            "ChunkHolderManager",
            "NewChunkHolder",
            "RegionizedWorldData",
            "RegionizedPlayerChunkLoader",
            "PalettedContainer",
            "SimpleBitStorage",
            "SWMRNibbleArray",
            "LevelChunkSection",
            "ClientboundLevelChunkPacketData",
            "PacketSendListener",
            "MoonriseRegionFileIO",
            "NoiseChunk",
            "NoiseBasedChunkGenerator",
            "WorldGenRegion"
    };

    private static final Set<String> GENERIC_SERVER_FIELD_WORDS = Set.of(
            "sections",
            "states",
            "data",
            "memories",
            "brain",
            "goalSelector",
            "channel",
            "connection",
            "packetListener"
    );

    private static final Set<String> WORLD_MUTATION_METHODS = Set.of(
            "setType",
            "setBlockData",
            "breakNaturally",
            "spawnEntity",
            "createExplosion",
            "setHealth",
            "setFoodLevel",
            "setBlock",
            "removeBlock",
            "addFreshEntity",
            "hurt",
            "kill",
            "discard"
    );

    private static final Set<String> INVENTORY_OPEN_METHODS = Set.of(
            "openInventory",
            "openBook",
            "openMerchant",
            "openWorkbench",
            "openEnchanting",
            "openAnvil"
    );

    private static final Set<String> SYNC_CHUNK_LOAD_METHODS = Set.of(
            "getChunkAt",
            "loadChunk",
            "getChunkNow"
    );

    private static final Set<String> PURE_OFFHEAP_OR_METADATA_UNSAFE_METHODS = Set.of(
            "arrayBaseOffset",
            "arrayIndexScale",
            "addressSize",
            "pageSize",
            "allocateMemory",
            "reallocateMemory",
            "freeMemory",
            "setMemory",
            "copyMemory",
            "loadFence",
            "storeFence",
            "fullFence",
            "getByte",
            "putByte",
            "getShort",
            "putShort",
            "getChar",
            "putChar",
            "getInt",
            "putInt",
            "getLong",
            "putLong",
            "getFloat",
            "putFloat",
            "getDouble",
            "putDouble",
            "getAddress",
            "putAddress"
    );

    private ServerBoundaryPolicy() {
    }

    /**
     * Normalizes a JVM internal name, binary class name, or descriptor into a slash-delimited
     * internal class name (e.g. {@code net/minecraft/world/level/Level}), or {@code null} if blank.
     */
    public static String normalizeInternalName(String internalOrBinaryName) {
        if (internalOrBinaryName == null || internalOrBinaryName.isEmpty()) {
            return null;
        }
        String s = internalOrBinaryName.trim();
        int idx = 0;
        while (idx < s.length() && s.charAt(idx) == '[') {
            idx++;
        }
        if (idx < s.length() && s.charAt(idx) == 'L' && s.endsWith(";") && s.length() > idx + 2) {
            s = s.substring(idx + 1, s.length() - 1);
        } else if (idx > 0) {
            s = s.substring(idx);
        }
        return s.replace('.', '/');
    }

    /**
     * Returns {@code true} if the type resides inside a GoldLeaf-protected internal server package
     * ({@code net.minecraft.*}, {@code ca.spottedleaf.*}, {@code org.bukkit.craftbukkit.*},
     * {@code io.papermc.paper.threadedregions.*}, {@code dev.leafcraft.*}).
     */
    public static boolean isProtectedServerInternal(String internalOrBinaryName) {
        String norm = normalizeInternalName(internalOrBinaryName);
        if (norm == null || norm.isEmpty()) {
            return false;
        }
        if (norm.startsWith("io/papermc/paper/threadedregions/scheduler/")) {
            return false;
        }
        for (String prefix : PROTECTED_INTERNAL_PREFIXES) {
            if (norm.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns {@code true} if the type belongs to either a protected server internal package or
     * a public Bukkit/Paper/Spigot server API package.
     */
    public static boolean isMinecraftPlatformType(String internalOrBinaryName) {
        String norm = normalizeInternalName(internalOrBinaryName);
        if (norm == null || norm.isEmpty()) {
            return false;
        }
        if (isProtectedServerInternal(norm)) {
            return true;
        }
        for (String prefix : PUBLIC_PLATFORM_PREFIXES) {
            if (norm.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns {@code true} if the given class is an opaque top type carrying no concrete
     * server-vs-plugin proof ({@code java/lang/Object}, {@code java/lang/Class}, etc.).
     */
    public static boolean isOpaqueType(String internalOrBinaryName) {
        String norm = normalizeInternalName(internalOrBinaryName);
        return norm == null || norm.isEmpty() || OPAQUE_TYPES.contains(norm);
    }

    /**
     * Returns {@code true} if the type is a protected NMS packet DTO under
     * {@code net/minecraft/network/protocol/} (freshly constructed packet payloads rather than
     * live world, chunk, regionizer, or {@code Connection} state).
     */
    public static boolean isPacketDtoServerType(String internalOrBinaryName) {
        String norm = normalizeInternalName(internalOrBinaryName);
        if (norm == null) {
            return false;
        }
        return norm.startsWith("net/minecraft/network/protocol/")
                && !norm.endsWith("ClientboundLevelChunkPacketData");
    }

    /**
     * Returns {@code true} when {@code ownerInternal#methodName(descriptor)} is an exact public
     * Bukkit/Paper or NMS main-thread/region-thread sink (never matching plugin-internal types
     * like {@code com/example/PlayerData#teleport} or {@code com/example/WorldCache#loadChunk}).
     */
    public static boolean isMainThreadBukkitOrNmsSink(
            String ownerInternal,
            String methodName,
            String descriptor) {
        if (ownerInternal == null || methodName == null) {
            return false;
        }
        if (returnsFutureLike(descriptor)) {
            return false;
        }
        String owner = normalizeInternalName(ownerInternal);
        if (owner == null || !isMinecraftPlatformType(owner)) {
            return false;
        }
        if (isExactBukkitSyncTeleportCall(owner, methodName, descriptor)) {
            return true;
        }
        if (WORLD_MUTATION_METHODS.contains(methodName)) {
            if (owner.equals("org/bukkit/block/BlockState")
                    || owner.endsWith("/BlockState")
                    || owner.endsWith("$BlockState")) {
                return false;
            }
            return owner.equals("org/bukkit/World")
                    || owner.equals("org/bukkit/RegionAccessor")
                    || owner.equals("org/bukkit/block/Block")
                    || owner.startsWith("org/bukkit/entity/")
                    || owner.startsWith("org/bukkit/craftbukkit/")
                    || owner.startsWith("net/minecraft/world/level/")
                    || owner.startsWith("net/minecraft/server/level/")
                    || owner.startsWith("net/minecraft/world/entity/");
        }
        if (SYNC_CHUNK_LOAD_METHODS.contains(methodName)
                && !methodName.toLowerCase(Locale.ROOT).contains("async")) {
            return owner.equals("org/bukkit/World")
                    || owner.startsWith("org/bukkit/craftbukkit/")
                    || owner.equals("net/minecraft/world/level/Level")
                    || owner.equals("net/minecraft/server/level/ServerLevel")
                    || owner.equals("net/minecraft/server/level/ServerChunkCache");
        }
        if (INVENTORY_OPEN_METHODS.contains(methodName)) {
            return owner.equals("org/bukkit/entity/HumanEntity")
                    || owner.equals("org/bukkit/entity/Player")
                    || owner.startsWith("org/bukkit/craftbukkit/");
        }
        return false;
    }

    /**
     * Returns {@code true} when the invocation is a synchronous Bukkit/NMS entity teleport call.
     */
    public static boolean isExactBukkitSyncTeleportCall(
            String ownerInternal,
            String methodName,
            String descriptor) {
        if (!"teleport".equals(methodName) || returnsFutureLike(descriptor)) {
            return false;
        }
        String owner = normalizeInternalName(ownerInternal);
        if (owner == null) {
            return false;
        }
        return owner.startsWith("org/bukkit/entity/")
                || owner.startsWith("org/bukkit/craftbukkit/")
                || owner.startsWith("net/minecraft/world/entity/")
                || owner.equals("net/minecraft/server/level/ServerPlayer");
    }

    /**
     * Returns {@code true} if {@code literal} is an unambiguous internal server class, package,
     * or member symbol that warrants hard rejection even when accessed through an opaque
     * {@code java.lang.Object} receiver.
     */
    public static boolean isUnambiguousServerSymbol(String literal) {
        if (literal == null || literal.isEmpty()) {
            return false;
        }
        if (literal.contains("io.papermc.paper.threadedregions.scheduler.")
                || literal.contains("io/papermc/paper/threadedregions/scheduler/")) {
            return false;
        }
        if (UNAMBIGUOUS_SERVER_MEMBER_LITERALS.contains(literal)) {
            return true;
        }
        for (String marker : UNAMBIGUOUS_SERVER_SYMBOL_MARKERS) {
            if (literal.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns {@code true} if {@code literal} is a generic English word (e.g. {@code "data"},
     * {@code "sections"}, {@code "states"}, {@code "memories"}) that only implies a server
     * internal crossing when paired with a protected server-type receiver.
     */
    public static boolean isGenericServerFieldWord(String literal) {
        return literal != null && GENERIC_SERVER_FIELD_WORDS.contains(literal);
    }

    /**
     * Classifies a reflection call site using SSA-resolved receiver/target class provenance and
     * specificity-tiered direct literal rules:
     * <ul>
     *   <li>Protected server receiver or target class -> {@link BoundaryVerdict#PROVEN_SERVER_CROSSING}
     *       (even when member name is computed dynamically).</li>
     *   <li>All concrete non-server receiver types -> {@link BoundaryVerdict#SAFE_NON_SERVER}.</li>
     *   <li>Opaque {@code Object}/{@code Class} receiver -> {@link BoundaryVerdict#PROVEN_SERVER_CROSSING}
     *       only on unambiguous server symbols; {@link BoundaryVerdict#OPAQUE_WARN} on generic
     *       field words or dynamic member names; {@link BoundaryVerdict#SAFE_NON_SERVER} on
     *       unrelated literal member names.</li>
     * </ul>
     */
    public static BoundaryVerdict classifyReflectionSite(
            Set<String> resolvedReceiverTypes,
            String directMemberLiteral,
            String targetClassLiteral) {
        if (targetClassLiteral != null && !targetClassLiteral.isEmpty()) {
            if (isProtectedServerInternal(targetClassLiteral) || isUnambiguousServerSymbol(targetClassLiteral)) {
                return BoundaryVerdict.PROVEN_SERVER_CROSSING;
            }
            if (!isOpaqueType(targetClassLiteral)
                    && (resolvedReceiverTypes == null || resolvedReceiverTypes.isEmpty())) {
                return BoundaryVerdict.SAFE_NON_SERVER;
            }
        }

        boolean hasProtectedServerReceiver = false;
        boolean hasOpaqueReceiver = false;
        boolean hasConcreteNonServerReceiver = false;

        if (resolvedReceiverTypes != null && !resolvedReceiverTypes.isEmpty()) {
            for (String type : resolvedReceiverTypes) {
                if (isProtectedServerInternal(type)) {
                    hasProtectedServerReceiver = true;
                } else if (isOpaqueType(type)) {
                    hasOpaqueReceiver = true;
                } else {
                    hasConcreteNonServerReceiver = true;
                }
            }
        } else {
            hasOpaqueReceiver = true;
        }

        if (hasProtectedServerReceiver) {
            return BoundaryVerdict.PROVEN_SERVER_CROSSING;
        }
        if (hasConcreteNonServerReceiver && !hasOpaqueReceiver) {
            return BoundaryVerdict.SAFE_NON_SERVER;
        }

        // Opaque receiver: apply specificity-tiered rules.
        if (directMemberLiteral != null && !directMemberLiteral.isEmpty()) {
            if (isUnambiguousServerSymbol(directMemberLiteral)) {
                return BoundaryVerdict.PROVEN_SERVER_CROSSING;
            }
            if (isGenericServerFieldWord(directMemberLiteral)) {
                return BoundaryVerdict.OPAQUE_WARN;
            }
            return BoundaryVerdict.SAFE_NON_SERVER;
        }
        return BoundaryVerdict.OPAQUE_WARN;
    }

    /**
     * Classifies a {@code sun.misc.Unsafe} or {@code jdk.internal.misc.Unsafe} call site using
     * SSA target-type provenance and transitive server-interaction reachability, without relying
     * on package allowlists.
     */
    public static BoundaryVerdict classifyUnsafeSite(
            String unsafeMethod,
            Set<String> resolvedTargetTypes,
            boolean callConeTouchesServer) {
        boolean hasProtectedServerTarget = false;
        boolean hasNonPacketProtectedTarget = false;
        boolean hasOpaqueTarget = false;
        boolean hasConcreteNonServerTarget = false;

        if (resolvedTargetTypes != null && !resolvedTargetTypes.isEmpty()) {
            for (String type : resolvedTargetTypes) {
                if (isProtectedServerInternal(type)) {
                    hasProtectedServerTarget = true;
                    if (!isPacketDtoServerType(type)) {
                        hasNonPacketProtectedTarget = true;
                    }
                } else if (isOpaqueType(type)) {
                    hasOpaqueTarget = true;
                } else {
                    hasConcreteNonServerTarget = true;
                }
            }
        }

        if (hasProtectedServerTarget) {
            if (!hasNonPacketProtectedTarget) {
                return BoundaryVerdict.OPAQUE_WARN;
            }
            return BoundaryVerdict.PROVEN_SERVER_CROSSING;
        }

        if (!callConeTouchesServer) {
            return BoundaryVerdict.SAFE_NON_SERVER;
        }

        if (hasConcreteNonServerTarget && !hasOpaqueTarget) {
            return BoundaryVerdict.SAFE_NON_SERVER;
        }

        if (unsafeMethod != null && PURE_OFFHEAP_OR_METADATA_UNSAFE_METHODS.contains(unsafeMethod)) {
            return BoundaryVerdict.SAFE_NON_SERVER;
        }

        return BoundaryVerdict.OPAQUE_WARN;
    }

    /**
     * Classifies a {@code native} (JNI) method declaration using its signature types and whether
     * its class/call cone interacts with protected server internals.
     */
    public static BoundaryVerdict classifyNativeJniMethod(
            Set<String> signatureTypes,
            boolean callConeTouchesServer) {
        if (signatureTypes != null) {
            for (String type : signatureTypes) {
                if (isProtectedServerInternal(type)) {
                    return BoundaryVerdict.PROVEN_SERVER_CROSSING;
                }
            }
        }
        return callConeTouchesServer ? BoundaryVerdict.OPAQUE_WARN : BoundaryVerdict.SAFE_NON_SERVER;
    }

    /**
     * Maps a proven protected server type set or unambiguous server symbol to its deliberate
     * Paper-deviation code ({@code goldleaf-ADR-044} §8.1), or {@code null} if the crossing does
     * not map to one of the six deliberate deviations.
     */
    public static DeviationCode classifyDeviationForServerTypeOrSymbol(
            Set<String> resolvedTypes,
            String symbol) {
        if (resolvedTypes != null) {
            for (String raw : resolvedTypes) {
                String t = normalizeInternalName(raw);
                if (t == null) {
                    continue;
                }
                DeviationCode byType = matchDeviationBySymbol(t);
                if (byType != null) {
                    return byType;
                }
            }
        }
        if (symbol != null && !symbol.isEmpty()) {
            return matchDeviationBySymbol(symbol);
        }
        return null;
    }

    private static DeviationCode matchDeviationBySymbol(String s) {
        if (s.contains("ThreadedRegionizer")
                || s.contains("ChunkHolderManager")
                || s.contains("NewChunkHolder")
                || s.contains("RegionizedWorldData")
                || s.contains("RegionizedPlayerChunkLoader")) {
            return DeviationCode.DEVIATION_REGIONIZER_INTERNALS;
        }
        if (s.contains("PalettedContainer")
                || s.contains("SimpleBitStorage")
                || s.contains("SWMRNibbleArray")
                || s.contains("LevelChunkSection")
                || s.endsWith("/ChunkAccess")
                || s.endsWith("/LevelChunk")) {
            return DeviationCode.DEVIATION_SPARSE_LCA_RESIDENCY;
        }
        if (s.contains("net/minecraft/world/level/chunk/storage/RegionFile")
                || s.contains("net.minecraft.world.level.chunk.storage.RegionFile")
                || s.contains("MoonriseRegionFileIO")
                || s.endsWith("/RegionFileStorage")
                || s.endsWith("/IOWorker")) {
            return DeviationCode.DEVIATION_LCA_DISK_FORMAT;
        }
        if (s.equals("pendingActions")
                || s.contains("net/minecraft/network/Connection")
                || s.contains("net.minecraft.network.Connection")
                || s.contains("ClientboundLevelChunkPacketData")
                || s.contains("PacketSendListener")) {
            return DeviationCode.DEVIATION_ZERO_ALLOC_CONNECTION;
        }
        if (s.equals("availableGoals")
                || s.contains("net/minecraft/world/entity/ai/Brain")
                || s.contains("net.minecraft.world.entity.ai.Brain")
                || s.contains("net/minecraft/world/entity/ai/goal/GoalSelector")
                || s.contains("net.minecraft.world.entity.ai.goal.GoalSelector")) {
            return DeviationCode.DEVIATION_ENTITY_AI_BITMASK;
        }
        if (s.contains("NoiseChunk")
                || s.contains("NoiseBasedChunkGenerator")
                || s.contains("WorldGenRegion")
                || s.contains("ChunkStep")
                || s.contains("net/minecraft/world/level/chunk/status/ChunkStatus")
                || s.contains("net.minecraft.world.level.chunk.status.ChunkStatus")
                || s.contains("net/minecraft/world/level/chunk/ChunkGenerator")
                || s.contains("net.minecraft.world.level.chunk.ChunkGenerator")) {
            return DeviationCode.DEVIATION_NATIVE_WORLDGEN_PIPELINE;
        }
        return null;
    }

    /**
     * Returns {@code true} when a method invocation is a file-open sink inspected for raw
     * {@code .mca} region disk access ({@link DeviationCode#DEVIATION_LCA_DISK_FORMAT}).
     */
    public static boolean isFileOpenSink(String ownerInternal, String methodName, String descriptor) {
        if (ownerInternal == null || methodName == null) {
            return false;
        }
        String owner = normalizeInternalName(ownerInternal);
        if ("java/nio/channels/FileChannel".equals(owner) && "open".equals(methodName)) {
            return true;
        }
        if ("java/io/RandomAccessFile".equals(owner) && "<init>".equals(methodName)) {
            return true;
        }
        if ("java/io/FileInputStream".equals(owner) && "<init>".equals(methodName)) {
            return true;
        }
        return "java/nio/file/Files".equals(owner) && "newByteChannel".equals(methodName);
    }

    /**
     * Returns {@code true} when SSA string fragments flowing into a file-open path argument
     * reference raw Anvil {@code .mca} or {@code region/} storage without targeting {@code .lca}.
     */
    public static boolean isMcaRegionPathFragments(Set<String> fragments) {
        if (fragments == null || fragments.isEmpty()) {
            return false;
        }
        boolean seesMcaOrRegion = false;
        boolean seesLca = false;
        for (String frag : fragments) {
            if (frag == null || frag.isEmpty()) {
                continue;
            }
            String lower = frag.toLowerCase(Locale.ROOT);
            if (lower.contains(".lca")) {
                seesLca = true;
            }
            if (lower.contains(".mca") || lower.contains("region/") || lower.contains("region\\")) {
                seesMcaOrRegion = true;
            }
        }
        return seesMcaOrRegion && !seesLca;
    }

    /** Prefix tagging a propagated plugin-private subdirectory segment (e.g. {@code world/craftengine/}). */
    public static final String PLUGIN_PRIVATE_SUBDIR_MARKER = "__plugin_subdir:";

    private static final Set<String> VANILLA_WORLD_SUBDIRS = Set.of(
            "region", "entities", "poi", "dim-1", "dim1", "dimensions",
            "overworld", "the_nether", "the_end", "minecraft",
            "world", "world_nether", "world_the_end",
            "data", "playerdata", "stats", "advancements", "datapacks"
    );

    /**
     * Returns {@code true} when {@code segment} is a single-component subdirectory name belonging
     * to a plugin-private sidecar directory rather than a vanilla Minecraft world/region directory.
     */
    public static boolean isPluginPrivateSubdirName(String segment) {
        if (segment == null || segment.length() < 2 || segment.length() > 48) {
            return false;
        }
        String lower = segment.toLowerCase(Locale.ROOT);
        if (lower.contains("/") || lower.contains("\\") || lower.contains("..")
                || lower.endsWith(".mca") || lower.endsWith(".lca")
                || lower.startsWith("r.") || lower.contains("%")) {
            return false;
        }
        if (VANILLA_WORLD_SUBDIRS.contains(lower)) {
            return false;
        }
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /**
     * Returns {@code true} when propagated path fragments show an isolated plugin-private sidecar
     * subdirectory (e.g. {@code world/craftengine/r.x.z.mca}) rather than vanilla Minecraft
     * {@code region/}, {@code entities/}, or {@code poi/} storage.
     */
    public static boolean isPluginPrivateSidecarMcaPath(Set<String> fragments) {
        if (fragments == null || fragments.isEmpty()) {
            return false;
        }
        boolean hasPluginSubdir = false;
        for (String frag : fragments) {
            if (frag == null || frag.isEmpty()) {
                continue;
            }
            if (frag.startsWith(PLUGIN_PRIVATE_SUBDIR_MARKER)) {
                hasPluginSubdir = true;
                continue;
            }
            String lower = frag.toLowerCase(Locale.ROOT);
            if (lower.contains("region/") || lower.contains("region\\")
                    || lower.contains("entities/") || lower.contains("entities\\")
                    || lower.contains("poi/") || lower.contains("poi\\")) {
                return false;
            }
        }
        return hasPluginSubdir;
    }

    /**
     * Returns {@code true} when a single constant string fragment mentions raw Anvil {@code .mca},
     * {@code .lca}, or {@code region/} storage paths and should participate in sparse
     * inter-procedural SSA path propagation.
     */
    public static boolean isMcaOrLcaPathFragment(String fragment) {
        if (fragment == null || fragment.isEmpty()) {
            return false;
        }
        String lower = fragment.toLowerCase(Locale.ROOT);
        return lower.contains(".mca")
                || lower.contains(".lca")
                || lower.contains("region/")
                || lower.contains("region\\");
    }

    /**
     * Returns {@code true} when a referenced class or interface belongs to GoldLeaf's
     * {@code PaperChunkDataReadSpi} or {@code api/anvil-api} {@code .lca} region/chunk reader SPI,
     * indicating the archive integrates native {@code .lca} / SPI chunk access alongside any legacy
     * {@code .mca} fallback.
     */
    public static boolean isLcaOrChunkReadSpiAdapter(String ownerInternal) {
        if (ownerInternal == null || ownerInternal.isEmpty()) {
            return false;
        }
        String norm = normalizeInternalName(ownerInternal);
        if ("io/papermc/paper/spi/PaperChunkDataReadSpi".equals(norm)
                || norm.startsWith("io/papermc/paper/spi/PaperChunkDataReadSpi$")) {
            return true;
        }
        return norm.startsWith("io/github/dailystruggle/anvil/Lca")
                || "io/github/dailystruggle/anvil/AnvilChunkView".equals(norm)
                || norm.startsWith("io/github/dailystruggle/anvil/AnvilChunkView$");
    }

    /**
     * Returns {@code true} when a file-open sink opens a file with write/create/truncate semantics
     * rather than strictly read-only access.
     *
     * <p>For {@code RandomAccessFile#<init>}, opaque (empty) mode fragments fail closed as
     * write-capable; explicit read-only {@code "r"} returns {@code false}. For {@code FileChannel#open}
     * and {@code Files#newByteChannel}, any {@code StandardOpenOption} write/create/truncate/append
     * option returns {@code true}.</p>
     */
    public static boolean isWriteModeFileOpen(
            String ownerInternal,
            String methodName,
            Set<String> modeStringFragments,
            Set<String> openOptionFieldNames) {
        if (ownerInternal == null || methodName == null) {
            return false;
        }
        String owner = normalizeInternalName(ownerInternal);
        if ("java/io/FileInputStream".equals(owner)) {
            return false;
        }
        if ("java/io/RandomAccessFile".equals(owner) && "<init>".equals(methodName)) {
            if (modeStringFragments == null || modeStringFragments.isEmpty()) {
                return true;
            }
            for (String mode : modeStringFragments) {
                if (mode != null && (mode.contains("w") || mode.contains("W"))) {
                    return true;
                }
            }
            return false;
        }
        if (("java/nio/channels/FileChannel".equals(owner) && "open".equals(methodName))
                || ("java/nio/file/Files".equals(owner) && "newByteChannel".equals(methodName))) {
            if (openOptionFieldNames != null) {
                for (String opt : openOptionFieldNames) {
                    if ("WRITE".equals(opt)
                            || "CREATE".equals(opt)
                            || "CREATE_NEW".equals(opt)
                            || "TRUNCATE_EXISTING".equals(opt)
                            || "APPEND".equals(opt)
                            || "DELETE_ON_CLOSE".equals(opt)) {
                        return true;
                    }
                }
            }
            return false;
        }
        return false;
    }

    private static boolean returnsFutureLike(String descriptor) {
        return descriptor != null && (
                descriptor.endsWith(")Ljava/util/concurrent/CompletableFuture;")
                || descriptor.endsWith(")Ljava/util/concurrent/Future;")
                || descriptor.endsWith(")Ljava/util/concurrent/CompletionStage;"));
    }
}
