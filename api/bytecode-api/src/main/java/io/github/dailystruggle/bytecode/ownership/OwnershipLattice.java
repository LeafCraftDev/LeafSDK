package io.github.dailystruggle.bytecode.ownership;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 4-dimensional server thread-ownership lattice ({@link ThreadDomain}, {@link ObjectOwnership},
 * {@link SafetyDischargeKind}, and {@link BridgeStatus}) plus pure-Java descriptor classifiers
 * for thread-safe types, Folia region-ownership contracts, and {@code goldleaf-ADR-044} bridges.
 *
 * <p>Uses string-based JVM internal class/method descriptors exclusively so {@code :bytecode-api}
 * remains strictly zero-classloading and free of {@code org.bukkit} / {@code net.minecraft}
 * compile-time imports ({@code BytecodeApiBoundaryArchTest}, {@code ADR-125}, {@code ADR-126}).
 *
 * @governedBy ADR-113
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @governedBy ADR-126
 * @governedBy goldleaf-ADR-044
 * @trace REQ-OWN-001
 * @trace REQ-OWN-002
 */
public final class OwnershipLattice {

    private OwnershipLattice() {
    }

    /**
     * Execution thread domain required or occupied by a server or plugin method.
     */
    public enum ThreadDomain {
        REGION_TICK,
        GLOBAL_REGION,
        NETTY_IO,
        WORLDGEN_WORKER,
        CHUNK_IO_WORKER,
        ASYNC_POOL,
        SINGLE_THREAD_LIFECYCLE,
        ANY;

        /**
         * Joins two thread-domain requirements into the stricter combined contract.
         */
        public static ThreadDomain joinRequirement(ThreadDomain a, ThreadDomain b) {
            if (a == null || a == ANY) {
                return b == null ? ANY : b;
            }
            if (b == null || b == ANY || a == b) {
                return a;
            }
            if (a == SINGLE_THREAD_LIFECYCLE) {
                return b;
            }
            if (b == SINGLE_THREAD_LIFECYCLE) {
                return a;
            }
            if (a == GLOBAL_REGION || b == GLOBAL_REGION) {
                return GLOBAL_REGION;
            }
            if (a == REGION_TICK || b == REGION_TICK) {
                return REGION_TICK;
            }
            return a;
        }

        /**
         * Returns {@code true} if invoking a method requiring {@code required} from a caller
         * executing on {@code callerDomain} is a thread-domain violation.
         */
        public static boolean isDomainConflict(ThreadDomain callerDomain, ThreadDomain required) {
            if (callerDomain == null || required == null
                    || callerDomain == ANY || required == ANY
                    || callerDomain == SINGLE_THREAD_LIFECYCLE || required == SINGLE_THREAD_LIFECYCLE) {
                return false;
            }
            if (callerDomain == required) {
                return false;
            }
            if (required == REGION_TICK) {
                return callerDomain == ASYNC_POOL
                        || callerDomain == NETTY_IO
                        || callerDomain == WORLDGEN_WORKER
                        || callerDomain == CHUNK_IO_WORKER;
            }
            if (required == GLOBAL_REGION) {
                return callerDomain == REGION_TICK
                        || callerDomain == ASYNC_POOL
                        || callerDomain == NETTY_IO
                        || callerDomain == WORLDGEN_WORKER
                        || callerDomain == CHUNK_IO_WORKER;
            }
            return false;
        }
    }

    /**
     * Relational ownership classification of a JVM reference value relative to the active region.
     */
    public enum ObjectOwnership {
        OWNED_LOCAL,
        OWNED_CURRENT_REGION,
        FOREIGN_OR_ANY_REGION,
        GLOBAL_SHARED,
        UNKNOWN;

        /**
         * Joins two ownership provenance states conservatively (widening toward foreign/shared).
         */
        public static ObjectOwnership join(ObjectOwnership a, ObjectOwnership b) {
            if (a == null || a == UNKNOWN) {
                return b == null ? UNKNOWN : b;
            }
            if (b == null || b == UNKNOWN || a == b) {
                return a;
            }
            if (a == FOREIGN_OR_ANY_REGION || b == FOREIGN_OR_ANY_REGION) {
                return FOREIGN_OR_ANY_REGION;
            }
            if (a == GLOBAL_SHARED || b == GLOBAL_SHARED) {
                return GLOBAL_SHARED;
            }
            if (a == OWNED_CURRENT_REGION || b == OWNED_CURRENT_REGION) {
                return OWNED_CURRENT_REGION;
            }
            return OWNED_LOCAL;
        }
    }

    /**
     * Pre-emission thread-safe practice discharge reason ({@code REQ-OWN-002}).
     */
    public enum SafetyDischargeKind {
        NONE,
        FINAL_IMMUTABLE,
        LIFECYCLE_CONFINED,
        THREAD_SAFE_TYPE,
        LOCK_GUARDED,
        CAUSALLY_SERIALIZED,
        REGION_GUARD_DOMINATED,
        QSBR_OR_REGION_LOCAL
    }

    /**
     * {@code goldleaf-ADR-044} first-read compatibility bridge status attached to server APIs.
     */
    public enum BridgeStatus {
        NONE,
        ADR044_AFFINITY_SCHEDULER,
        ADR044_TAIL_CONTINUATION,
        ADR044_LOCALITY_SPI,
        ADR044_STATUS_PLANE_READ,
        ADR044_HARDENED_COLLECTION
    }

    private static final Set<String> IMMUTABLE_TYPES = Set.of(
            "java/lang/String",
            "java/lang/Boolean",
            "java/lang/Byte",
            "java/lang/Short",
            "java/lang/Character",
            "java/lang/Integer",
            "java/lang/Long",
            "java/lang/Float",
            "java/lang/Double",
            "java/lang/Class",
            "java/lang/Enum",
            "java/math/BigInteger",
            "java/math/BigDecimal",
            "java/util/UUID",
            "java/time/Instant",
            "java/time/Duration",
            "java/time/LocalDate",
            "java/time/LocalDateTime",
            "java/nio/file/Path",
            "java/util/regex/Pattern",
            "net/minecraft/resources/ResourceLocation",
            "net/minecraft/resources/Identifier",
            "net/minecraft/resources/ResourceKey",
            "net/minecraft/core/BlockPos",
            "net/minecraft/world/level/ChunkPos",
            "net/minecraft/world/phys/Vec3",
            "net/minecraft/world/level/block/state/BlockState",
            "net/minecraft/world/level/material/FluidState",
            "net/minecraft/network/chat/Component",
            "org/bukkit/NamespacedKey",
            "org/bukkit/Material",
            "org/bukkit/SoundGroup",
            "org/bukkit/block/data/BlockData",
            "com/google/common/collect/ImmutableList",
            "com/google/common/collect/ImmutableMap",
            "com/google/common/collect/ImmutableSet",
            "com/google/common/collect/ImmutableBiMap",
            "com/google/common/collect/ImmutableMultimap",
            "org/slf4j/Logger",
            "org/apache/logging/log4j/Logger",
            "java/util/logging/Logger"
    );

    private static final Set<String> UNSYNC_MUTABLE_COLLECTIONS = Set.of(
            "java/util/HashMap",
            "java/util/LinkedHashMap",
            "java/util/TreeMap",
            "java/util/WeakHashMap",
            "java/util/IdentityHashMap",
            "java/util/EnumMap",
            "java/util/HashSet",
            "java/util/LinkedHashSet",
            "java/util/TreeSet",
            "java/util/ArrayList",
            "java/util/LinkedList",
            "java/util/ArrayDeque",
            "java/util/PriorityQueue",
            "java/util/Map",
            "java/util/List",
            "java/util/Set",
            "java/util/Collection",
            "java/util/Queue",
            "java/util/Deque",
            "it/unimi/dsi/fastutil/objects/Object2ObjectOpenHashMap",
            "it/unimi/dsi/fastutil/objects/Object2IntOpenHashMap",
            "it/unimi/dsi/fastutil/objects/Object2LongOpenHashMap",
            "it/unimi/dsi/fastutil/objects/Object2BooleanOpenHashMap",
            "it/unimi/dsi/fastutil/objects/Reference2ObjectOpenHashMap",
            "it/unimi/dsi/fastutil/objects/Reference2IntOpenHashMap",
            "it/unimi/dsi/fastutil/objects/ObjectOpenHashSet",
            "it/unimi/dsi/fastutil/objects/ReferenceOpenHashSet",
            "it/unimi/dsi/fastutil/objects/ObjectArrayList",
            "it/unimi/dsi/fastutil/ints/Int2ObjectOpenHashMap",
            "it/unimi/dsi/fastutil/ints/Int2IntOpenHashMap",
            "it/unimi/dsi/fastutil/ints/IntOpenHashSet",
            "it/unimi/dsi/fastutil/ints/IntArrayList",
            "it/unimi/dsi/fastutil/longs/Long2ObjectOpenHashMap",
            "it/unimi/dsi/fastutil/longs/Long2LongOpenHashMap",
            "it/unimi/dsi/fastutil/longs/Long2IntOpenHashMap",
            "it/unimi/dsi/fastutil/longs/LongOpenHashSet",
            "it/unimi/dsi/fastutil/longs/LongArrayList",
            "it/unimi/dsi/fastutil/longs/Long2ObjectLinkedOpenHashMap"
    );

    private static final Set<String> COLLECTION_MUTATION_METHODS = Set.of(
            "put", "putAll", "putIfAbsent", "compute", "computeIfAbsent", "computeIfPresent",
            "merge", "remove", "replace", "replaceAll", "clear",
            "add", "addAll", "addFirst", "addLast", "offer", "offerFirst", "offerLast",
            "poll", "pollFirst", "pollLast", "pop", "push", "set", "removeIf", "retainAll", "sort"
    );

    /**
     * Extracts the internal class name (e.g. {@code java/util/HashMap}) from a JVM field descriptor,
     * or returns {@code null} for primitives and arrays.
     */
    public static String internalNameFromDescriptor(String descriptor) {
        if (descriptor == null || descriptor.length() < 3) {
            return null;
        }
        if (descriptor.charAt(0) == 'L' && descriptor.charAt(descriptor.length() - 1) == ';') {
            return descriptor.substring(1, descriptor.length() - 1);
        }
        return null;
    }

    /**
     * Returns {@code true} if the JVM field descriptor represents a primitive or known immutable value type.
     */
    public static boolean isImmutableDescriptor(String descriptor) {
        if (descriptor == null || descriptor.isEmpty()) {
            return false;
        }
        char first = descriptor.charAt(0);
        if (first != 'L' && first != '[') {
            return true; // primitive
        }
        String internal = internalNameFromDescriptor(descriptor);
        if (internal == null) {
            return false;
        }
        if (IMMUTABLE_TYPES.contains(internal)) {
            return true;
        }
        return internal.startsWith("com/google/common/collect/Immutable")
                || internal.endsWith("Codec")
                || internal.startsWith("com/mojang/serialization/");
    }

    /**
     * Returns {@code true} if the JVM field descriptor represents a primitive or immutable
     * non-coordinate value type (such as {@code BlockState}, {@code BlockData}, {@code String},
     * or {@code UUID}) that cannot carry mutable foreign-region ownership when returned.
     *
     * <p>Coordinate descriptors ({@code BlockPos}, {@code ChunkPos}, {@code SectionPos},
     * {@code Vec3}, {@code Location}) are deliberately excluded so packet/foreign coordinates
     * retain {@link ObjectOwnership#FOREIGN_OR_ANY_REGION}.
     */
    public static boolean isNonCoordinateImmutableValueDescriptor(String descriptor) {
        if (!isImmutableDescriptor(descriptor)) {
            return false;
        }
        String internal = internalNameFromDescriptor(descriptor);
        if (internal == null) {
            return true; // primitive
        }
        return !internal.endsWith("/BlockPos")
                && !internal.endsWith("/ChunkPos")
                && !internal.endsWith("/SectionPos")
                && !internal.endsWith("/Vec3")
                && !internal.endsWith("/Vec3i")
                && !internal.endsWith("/Location");
    }

    /**
     * Returns {@code true} if the internal class name or field descriptor denotes a thread-safe
     * concurrency type ({@code Concurrent*}, {@code Atomic*}, {@code VarHandle}, {@code ThreadLocal},
     * {@code CopyOnWrite*}, {@code NullSafeConcurrentMap}, etc.).
     */
    public static boolean isThreadSafeType(String descriptorOrInternalName) {
        if (descriptorOrInternalName == null || descriptorOrInternalName.isEmpty()) {
            return false;
        }
        String internal = descriptorOrInternalName.startsWith("L")
                ? internalNameFromDescriptor(descriptorOrInternalName)
                : descriptorOrInternalName;
        if (internal == null) {
            return false;
        }
        return internal.startsWith("java/util/concurrent/")
                || internal.equals("java/lang/ThreadLocal")
                || internal.equals("java/lang/InheritableThreadLocal")
                || internal.equals("java/lang/invoke/VarHandle")
                || internal.equals("java/lang/invoke/MethodHandle")
                || internal.contains("ConcurrentHashMap")
                || internal.contains("ConcurrentLinked")
                || internal.contains("ConcurrentSkipList")
                || internal.contains("CopyOnWrite")
                || internal.contains("NullSafeConcurrentMap")
                || internal.contains("SynchronizedMap")
                || internal.contains("SynchronizedSet")
                || internal.contains("SynchronizedList")
                || internal.startsWith("ca/spottedleaf/concurrentutil/")
                || internal.contains("AtomicInteger")
                || internal.contains("AtomicLong")
                || internal.contains("AtomicBoolean")
                || internal.contains("AtomicReference");
    }

    /**
     * Returns {@code true} if the type represents a Folia/GoldLeaf region-local or QSBR off-heap
     * residency structure whose synchronization is guaranteed by region confinement or QSBR epochs.
     */
    public static boolean isQsbrOrRegionLocalType(String descriptorOrInternalName) {
        if (descriptorOrInternalName == null || descriptorOrInternalName.isEmpty()) {
            return false;
        }
        String internal = descriptorOrInternalName.startsWith("L")
                ? internalNameFromDescriptor(descriptorOrInternalName)
                : descriptorOrInternalName;
        if (internal == null) {
            return false;
        }
        return internal.endsWith("/RegionLocal")
                || internal.endsWith("/RegionizedData")
                || internal.endsWith("/RegionizedWorldData")
                || internal.endsWith("/QsbrReclaimer")
                || internal.endsWith("/ActiveSlab")
                || internal.endsWith("/SectionFolio")
                || internal.contains("RegionLocal")
                || internal.contains("QsbrReclaimer")
                || internal.contains("ActiveSlab");
    }

    /**
     * Returns {@code true} if the internal type or descriptor is a known unsynchronized mutable
     * JDK or fastutil collection.
     */
    public static boolean isUnsyncMutableCollectionType(String descriptorOrInternalName) {
        if (descriptorOrInternalName == null || descriptorOrInternalName.isEmpty()) {
            return false;
        }
        String internal = descriptorOrInternalName.startsWith("L")
                ? internalNameFromDescriptor(descriptorOrInternalName)
                : descriptorOrInternalName;
        if (internal == null) {
            return false;
        }
        if (isThreadSafeType(internal)) {
            return false;
        }
        if (UNSYNC_MUTABLE_COLLECTIONS.contains(internal)) {
            return true;
        }
        return internal.startsWith("it/unimi/dsi/fastutil/")
                && (internal.endsWith("OpenHashMap")
                || internal.endsWith("OpenHashSet")
                || internal.endsWith("ArrayList")
                || internal.endsWith("LinkedOpenHashMap"));
    }

    /**
     * Returns {@code true} if the method name mutates a Java/fastutil collection.
     */
    public static boolean isCollectionMutationMethod(String ownerInternalName, String methodName) {
        if (methodName == null || !COLLECTION_MUTATION_METHODS.contains(methodName)) {
            return false;
        }
        return isUnsyncMutableCollectionType(ownerInternalName);
    }

    /**
     * Classifies whether a server method call returns an object whose ownership may belong to a
     * foreign region or dimension ({@link ObjectOwnership#FOREIGN_OR_ANY_REGION}) or is proven
     * owned by the current region ({@link ObjectOwnership#OWNED_CURRENT_REGION}).
     */
    public static ObjectOwnership classifyKnownReturnOwnership(String owner, String methodName, String descriptor) {
        if (owner == null || methodName == null) {
            return ObjectOwnership.UNKNOWN;
        }
        // World-wide lookups returning entities/chunks across ALL regions/dimensions
        if ("getEntityInAnyDimension".equals(methodName)
                || "getOwner".equals(methodName)
                || ("getEntity".equals(methodName)
                && (owner.endsWith("/EntityReference")
                || owner.endsWith("/ServerLevel")
                || owner.endsWith("/Level")
                || owner.endsWith("/LevelEntityGetter")))
                || (("getChunkNow".equals(methodName) || "getChunkAt".equals(methodName)
                || "getBlockEntity".equals(methodName) || "getChunkIfLoaded".equals(methodName))
                && (owner.endsWith("/ServerChunkCache") || owner.endsWith("/ServerLevel") || owner.endsWith("/Level")))
                || ("getPlayerByName".equals(methodName) || "getPlayer".equals(methodName)
                || "getPlayerExact".equals(methodName))
                && (owner.endsWith("/PlayerList") || owner.endsWith("/Bukkit") || owner.endsWith("/Server"))) {
            return ObjectOwnership.FOREIGN_OR_ANY_REGION;
        }

        // Untrusted client-supplied packet coordinates / entity IDs
        if (owner.contains("Serverbound") && owner.contains("Packet")) {
            if ("pos".equals(methodName) || "getPos".equals(methodName)
                    || "getBlockPos".equals(methodName) || "getEntityId".equals(methodName)
                    || (descriptor != null && (descriptor.endsWith("BlockPos;")
                    || descriptor.endsWith("ChunkPos;") || descriptor.endsWith("SectionPos;")))) {
                return ObjectOwnership.FOREIGN_OR_ANY_REGION;
            }
        }

        // Explicitly region-local lookups
        if ("getLocalPlayers".equals(methodName)
                || "getCurrentWorldData".equals(methodName)
                || "getCurrentRegionizedWorldData".equals(methodName)) {
            return ObjectOwnership.OWNED_CURRENT_REGION;
        }

        return ObjectOwnership.UNKNOWN;
    }

    /**
     * Returns {@code true} if the target method performs deep unsynchronized entity or
     * block-entity NBT serialization across region-owned state (e.g. {@code Entity#saveWithoutId},
     * {@code BlockEntity#saveWithoutMetadata}).
     */
    public static boolean isEntitySerializationSink(String owner, String methodName) {
        if (owner == null || methodName == null) {
            return false;
        }
        if (("saveWithoutId".equals(methodName) || "saveAsPassenger".equals(methodName)
                || "save".equals(methodName) || "addAdditionalSaveData".equals(methodName))
                && (owner.endsWith("/Entity") || owner.endsWith("/LivingEntity")
                || owner.endsWith("/ServerPlayer") || owner.endsWith("/Player")
                || owner.endsWith("/Mob"))) {
            return true;
        }
        return ("saveWithoutMetadata".equals(methodName) || "saveWithFullMetadata".equals(methodName)
                || "saveWithId".equals(methodName) || "saveAdditional".equals(methodName))
                && (owner.endsWith("/BlockEntity") || owner.endsWith("/SignBlockEntity"));
    }

    /**
     * Returns {@code true} if the target method traps or mutates specifically on its
     * <em>receiver</em> (requiring the receiver itself, not auxiliary metadata arguments such as
     * {@code addEffect}'s {@code effectSource}, to be owned by the current region).
     */
    public static boolean isReceiverOnlyRegionTrapSink(String owner, String methodName) {
        if (owner == null || methodName == null) {
            return false;
        }
        if (("getCurrentWorldData".equals(methodName) || "getRedstoneGameTime".equals(methodName))
                && (owner.endsWith("/Level") || owner.endsWith("/ServerLevel"))) {
            return true;
        }
        if (("addEffect".equals(methodName) || "setPos".equals(methodName)
                || "teleportTo".equals(methodName) || "discard".equals(methodName)
                || "getLastDamageSource".equals(methodName))
                && (owner.endsWith("/LivingEntity") || owner.endsWith("/Entity")
                || owner.endsWith("/ServerPlayer") || owner.endsWith("/Player")
                || owner.endsWith("/Mob"))) {
            return true;
        }
        return isEntitySerializationSink(owner, methodName);
    }

    /**
     * Returns {@code true} if the target method is a known Folia world-mismatch or region-assertion
     * trap sink (e.g. {@code Level#getCurrentWorldData}, {@code Level#getRedstoneGameTime},
     * {@code TickThread#ensureTickThread}).
     */
    public static boolean isKnownRegionTrapSink(String owner, String methodName) {
        if (owner == null || methodName == null) {
            return false;
        }
        if (isReceiverOnlyRegionTrapSink(owner, methodName)) {
            return true;
        }
        if (("sendBlockUpdated".equals(methodName) || "blockChanged".equals(methodName)
                || "setBlock".equals(methodName) || "setBlockAndUpdate".equals(methodName)
                || "updateSignText".equals(methodName))
                && (owner.endsWith("/Level") || owner.endsWith("/ServerLevel")
                || owner.endsWith("/ServerChunkCache") || owner.endsWith("/SignBlockEntity"))) {
            return true;
        }
        return false;
    }

    /**
     * Classifies known {@code goldleaf-ADR-044} compatibility bridge coverage for Bukkit/Paper/CraftBukkit
     * server API methods so {@code CompatStaticAnalyzer} auto-discharges bridged plugin calls.
     */
    public static BridgeStatus classifyAdr044BridgeStatus(String owner, String methodName, String descriptor) {
        if (owner == null || methodName == null) {
            return BridgeStatus.NONE;
        }
        // AffinitySchedulerBridge: BukkitScheduler sync task methods when affinity is captured
        if (owner.equals("org/bukkit/scheduler/BukkitScheduler")
                || owner.equals("org/bukkit/craftbukkit/scheduler/CraftScheduler")
                || owner.equals("org/bukkit/scheduler/BukkitRunnable")
                || owner.endsWith("/AffinitySchedulerBridge")) {
            if (methodName.startsWith("runTask") || methodName.startsWith("scheduleSync")) {
                return BridgeStatus.ADR044_AFFINITY_SCHEDULER;
            }
        }
        // BoundedTailContinuationLifter: Entity#teleport / Player#teleport straight-line tails
        if ((owner.equals("org/bukkit/entity/Entity")
                || owner.equals("org/bukkit/entity/Player")
                || owner.equals("org/bukkit/craftbukkit/entity/CraftEntity")
                || owner.equals("org/bukkit/craftbukkit/entity/CraftPlayer"))
                && "teleport".equals(methodName)) {
            return BridgeStatus.ADR044_TAIL_CONTINUATION;
        }
        // Direct GoldLeaf PaperCompatLocalitySpi / CraftEntity off-region routers & audit hooks (goldleaf-ADR-044)
        if (owner.equals("io/papermc/paper/spi/PaperCompatLocalitySpi")) {
            if ("recordImplicitReadAudit".equals(methodName)) {
                return BridgeStatus.ADR044_STATUS_PLANE_READ;
            }
            if ("recordImplicitMutationAudit".equals(methodName) || methodName.startsWith("dispatch")) {
                return BridgeStatus.ADR044_LOCALITY_SPI;
            }
        }
        if (owner.startsWith("org/bukkit/craftbukkit/entity/Craft")) {
            if ("routeEntityMutationIfOffRegion".equals(methodName)) {
                return BridgeStatus.ADR044_LOCALITY_SPI;
            }
            if ("canReadEntityStateOffRegion".equals(methodName)) {
                return BridgeStatus.ADR044_STATUS_PLANE_READ;
            }
        }
        if (owner.equals("io/papermc/paper/spi/PaperScoreboardSpi")
                || owner.equals("io/papermc/paper/spi/PaperBulkBlockEditSpi")) {
            return BridgeStatus.ADR044_LOCALITY_SPI;
        }
        // PaperCompatLocalitySpi: off-region CraftPlayer/CraftEntity setters & messages
        if (owner.equals("org/bukkit/entity/Player")
                || owner.equals("org/bukkit/entity/HumanEntity")
                || owner.equals("org/bukkit/entity/Entity")
                || owner.equals("org/bukkit/entity/LivingEntity")
                || owner.equals("org/bukkit/command/CommandSender")
                || owner.equals("org/bukkit/craftbukkit/entity/CraftPlayer")
                || owner.equals("org/bukkit/craftbukkit/entity/CraftHumanEntity")
                || owner.equals("org/bukkit/craftbukkit/entity/CraftEntity")
                || owner.equals("org/bukkit/craftbukkit/entity/CraftLivingEntity")
                || owner.endsWith("/PaperCompatLocalitySpi")) {
            if ("sendMessage".equals(methodName)
                    || "sendActionBar".equals(methodName)
                    || "playSound".equals(methodName)
                    || "setGameMode".equals(methodName)
                    || "setAllowFlight".equals(methodName)
                    || "setFlying".equals(methodName)
                    || "setVelocity".equals(methodName)
                    || "setHealth".equals(methodName)
                    || "setFoodLevel".equals(methodName)
                    || "addPotionEffect".equals(methodName)
                    || "removePotionEffect".equals(methodName)
                    || "closeInventory".equals(methodName)
                    || "hidePlayer".equals(methodName)
                    || "showPlayer".equals(methodName)
                    || "hideEntity".equals(methodName)
                    || "showEntity".equals(methodName)) {
                return BridgeStatus.ADR044_LOCALITY_SPI;
            }
            // PaperCompatStatusSpi: Class-1 read-only snapshot getters
            if ("getLocation".equals(methodName)
                    || "getEyeLocation".equals(methodName)
                    || "getEyeHeight".equals(methodName)
                    || "getWorld".equals(methodName)
                    || "getName".equals(methodName)
                    || "getUniqueId".equals(methodName)
                    || "isOnline".equals(methodName)
                    || "isDead".equals(methodName)
                    || "isValid".equals(methodName)
                    || "getHealth".equals(methodName)
                    || "getFoodLevel".equals(methodName)
                    || "getGameMode".equals(methodName)
                    || "hasPermission".equals(methodName)
                    || "isOp".equals(methodName)) {
                return BridgeStatus.ADR044_STATUS_PLANE_READ;
            }
        }
        if (owner.endsWith("/PaperCompatStatusSpi")) {
            return BridgeStatus.ADR044_STATUS_PLANE_READ;
        }
        if ((owner.equals("org/bukkit/Bukkit")
                || owner.equals("org/bukkit/Server")
                || owner.equals("org/bukkit/craftbukkit/CraftServer"))
                && "dispatchCommand".equals(methodName)) {
            return BridgeStatus.ADR044_LOCALITY_SPI;
        }
        if (owner.endsWith("/NullSafeConcurrentMap")) {
            return BridgeStatus.ADR044_HARDENED_COLLECTION;
        }
        return BridgeStatus.NONE;
    }

    /**
     * Classifies the target {@link ThreadDomain} of a scheduler handoff call so scheduled lambdas
     * are re-rooted in their actual execution domain rather than inheriting the caller's domain.
     *
     * @return target {@link ThreadDomain}, or {@code null} if {@code owner#methodName} is not a scheduler handoff
     */
    public static ThreadDomain classifySchedulerHandoffTargetDomain(String owner, String methodName) {
        if (owner == null || methodName == null) {
            return null;
        }
        // Global-region schedulers
        if ((owner.endsWith("/RegionizedServer") && "addTask".equals(methodName))
                || (owner.endsWith("/GlobalRegionScheduler")
                && ("execute".equals(methodName) || methodName.startsWith("run")))) {
            return ThreadDomain.GLOBAL_REGION;
        }
        // Region/entity/chunk-owned tick schedulers
        if ((owner.endsWith("/RegionizedTaskQueue") && "queueTickTaskQueue".equals(methodName))
                || (owner.endsWith("/EntityScheduler")
                && ("schedule".equals(methodName) || "execute".equals(methodName) || methodName.startsWith("run")))
                || (owner.endsWith("/RegionScheduler")
                && ("execute".equals(methodName) || methodName.startsWith("run")))
                || (owner.endsWith("/ChunkTaskScheduler") && "scheduleChunkLoad".equals(methodName))
                || (owner.endsWith("/ServerPlayer") && "queuePacketTask".equals(methodName))) {
            return ThreadDomain.REGION_TICK;
        }
        // Async worker pools
        if ("runAsync".equals(methodName)
                || "supplyAsync".equals(methodName)
                || "runTaskAsynchronously".equals(methodName)
                || "runTaskLaterAsynchronously".equals(methodName)
                || "runTaskTimerAsynchronously".equals(methodName)
                || (owner.endsWith("/AsyncScheduler")
                && ("runNow".equals(methodName) || "runDelayed".equals(methodName) || "runAtFixedRate".equals(methodName)))
                || ((owner.endsWith("/Executor") || owner.endsWith("/ExecutorService")
                || owner.endsWith("/ThreadPoolExecutor") || owner.endsWith("/ForkJoinPool"))
                && ("execute".equals(methodName) || "submit".equals(methodName)))) {
            return ThreadDomain.ASYNC_POOL;
        }
        return null;
    }

    /**
     * Returns {@code true} if {@code className#methodName} is a single-threaded startup, bootstrap,
     * configuration initialization, or JVM shutdown lifecycle entrypoint rather than a concurrent
     * multi-region runtime root.
     */
    public static boolean isLifecycleBootstrapEntrypoint(String className, String methodName, String descriptor) {
        if (className == null || methodName == null) {
            return false;
        }
        if ("main".equals(methodName)
                && ("([Ljava/lang/String;)V".equals(descriptor)
                || "(Ljoptsimple/OptionSet;)V".equals(descriptor))) {
            return true;
        }
        if (className.endsWith("/PaperBootstrap")
                || className.endsWith("/PluginInitializerManager")
                || className.contains("ShutdownThread")) {
            return true;
        }
        if (className.endsWith("/TickRegions")
                && ("init".equals(methodName) || "start".equals(methodName))) {
            return true;
        }
        if ((className.endsWith("/GlobalConfiguration") && "set".equals(methodName))
                || (className.endsWith("/Configurations") && methodName.startsWith("initialize"))
                || (className.endsWith("/SpigotConfig") && "init".equals(methodName))
                || (className.endsWith("/WatchdogThread") && "doStart".equals(methodName))
                || (className.endsWith("/Bukkit") && "setServer".equals(methodName))
                || (className.endsWith("/CraftRegistry") && "setMinecraftRegistry".equals(methodName))) {
            return true;
        }
        return false;
    }

    private static boolean isAnonymousInnerClass(String className) {
        int dollar = className.lastIndexOf('$');
        if (dollar < 0 || dollar + 1 >= className.length()) {
            return false;
        }
        for (int i = dollar + 1; i < className.length(); i++) {
            char c = className.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    /**
     * Classifies the execution {@link ThreadDomain} of a concrete server runtime entrypoint, or
     * returns {@code null} if the method is not a recognized runtime root.
     */
    public static ThreadDomain classifyRuntimeEntrypointDomain(
            String className,
            String superClass,
            List<String> interfaces,
            String methodName,
            String descriptor,
            int accessFlags) {
        if (className == null || methodName == null) {
            return null;
        }
        // Constructors, static initializers, and bootstrap/shutdown lifecycle entrypoints are single-threaded
        if ("<init>".equals(methodName) || "<clinit>".equals(methodName)
                || isLifecycleBootstrapEntrypoint(className, methodName, descriptor)) {
            return null;
        }
        boolean isPublic = (accessFlags & 0x0001) != 0;

        // 0. Moonrise chunk-system tasks execute on the owning chunk's region tick queue
        if (className.startsWith("ca/spottedleaf/moonrise/patches/chunk_system/scheduling/task/")
                && "run".equals(methodName)) {
            return ThreadDomain.REGION_TICK;
        }

        // 1. Packet handlers (queued to owning player's region tick thread)
        if ((className.endsWith("ServerGamePacketListenerImpl")
                || className.endsWith("ServerCommonPacketListenerImpl")
                || className.endsWith("ServerConfigurationPacketListenerImpl")
                || className.endsWith("ServerLoginPacketListenerImpl")
                || (className.contains("Serverbound") && className.contains("Packet")))
                && (methodName.startsWith("handle") || methodName.startsWith("update"))) {
            return ThreadDomain.REGION_TICK;
        }

        // 2. Region, world, entity, and AI Goal tick roots
        if (className.endsWith("/RegionizedWorldData") && methodName.startsWith("tick")) {
            return ThreadDomain.REGION_TICK;
        }
        if ((className.endsWith("/ServerLevel") || className.endsWith("/Level")
                || className.endsWith("/Entity") || className.endsWith("/LivingEntity")
                || className.endsWith("/Mob"))
                && (methodName.startsWith("tick") || "aiStep".equals(methodName) || "serverAiStep".equals(methodName))) {
            return ThreadDomain.REGION_TICK;
        }
        if ((className.endsWith("Goal") || (superClass != null && superClass.endsWith("Goal")))
                && ("canUse".equals(methodName)
                || "canContinueToUse".equals(methodName)
                || "start".equals(methodName)
                || "tick".equals(methodName)
                || "stop".equals(methodName))) {
            return ThreadDomain.REGION_TICK;
        }

        // 3. Global region tick roots
        if (className.endsWith("/GlobalRegionScheduler") || className.endsWith("/MinecraftServer")) {
            if ("tickServer".equals(methodName) || "tickChildren".equals(methodName)
                    || "tickGlobalRegion".equals(methodName)) {
                return ThreadDomain.GLOBAL_REGION;
            }
        }

        // 4. Netty I/O channel handlers
        if ((className.contains("netty") || (superClass != null && superClass.contains("ChannelInboundHandler"))
                || (superClass != null && superClass.contains("ChannelDuplexHandler"))
                || className.endsWith("Connection"))
                && ("channelRead".equals(methodName) || "channelRead0".equals(methodName)
                || "decode".equals(methodName) || "encode".equals(methodName))) {
            return ThreadDomain.NETTY_IO;
        }

        // 5. Worldgen & Chunk I/O workers
        if (className.contains("worldgen") && ("buildSurface".equals(methodName)
                || "fillFromNoise".equals(methodName) || "applyCarvers".equals(methodName))) {
            return ThreadDomain.WORLDGEN_WORKER;
        }
        if ((className.contains("RegionFile") || className.contains("ChunkTaskScheduler"))
                && (methodName.startsWith("load") || methodName.startsWith("save"))) {
            return ThreadDomain.CHUNK_IO_WORKER;
        }

        // 6. CraftBukkit / Paper public API entrypoints (honor explicit GLOBAL_REGION seeds)
        if (isPublic && (className.startsWith("org/bukkit/craftbukkit/")
                || className.startsWith("com/destroystokyo/paper/")
                || className.startsWith("io/papermc/paper/"))) {
            if (!methodName.startsWith("lambda$") && (accessFlags & 0x1000) == 0) {
                ThreadDomain seeded = seedKnownMethodRequiredDomain(className, methodName, descriptor);
                return seeded == ThreadDomain.GLOBAL_REGION ? ThreadDomain.GLOBAL_REGION : ThreadDomain.REGION_TICK;
            }
        }

        // 7. Generic async/worker & synthetic test-fixture entrypoints
        if (isPublic && ("runAsync".equals(methodName) || methodName.startsWith("async"))) {
            return ThreadDomain.ASYNC_POOL;
        }
        if (isPublic && (methodName.startsWith("handle") && className.toLowerCase(Locale.ROOT).contains("packet"))) {
            return ThreadDomain.REGION_TICK;
        }
        if (isPublic && methodName.startsWith("tick") && !className.startsWith("java/")) {
            return ThreadDomain.REGION_TICK;
        }
        if (isPublic && "run".equals(methodName) && !isAnonymousInnerClass(className)
                && ("java/lang/Thread".equals(superClass)
                || (interfaces != null && interfaces.contains("java/lang/Runnable")))) {
            return ThreadDomain.ASYNC_POOL;
        }
        return null;
    }

    /**
     * Classifies a baseline {@link ThreadDomain} requirement directly from known server APIs
     * (used to seed the fixpoint worklist even for abstract/interface/external declarations).
     */
    public static ThreadDomain seedKnownMethodRequiredDomain(String owner, String methodName, String descriptor) {
        if (owner == null || methodName == null) {
            return ThreadDomain.ANY;
        }
        if ((owner.endsWith("/Level") || owner.endsWith("/ServerLevel") || owner.endsWith("/World"))
                && ("getCurrentWorldData".equals(methodName)
                || "getRedstoneGameTime".equals(methodName)
                || "setBlock".equals(methodName)
                || "setBlockAndUpdate".equals(methodName)
                || "getBlockEntity".equals(methodName)
                || "getBlockAt".equals(methodName)
                || "getChunkAt".equals(methodName)
                || "spawnEntity".equals(methodName)
                || "dropItem".equals(methodName))) {
            return ThreadDomain.REGION_TICK;
        }
        if ((owner.endsWith("/Entity") || owner.endsWith("/LivingEntity") || owner.endsWith("/Player")
                || owner.endsWith("/ServerPlayer") || owner.endsWith("/CraftEntity")
                || owner.endsWith("/CraftPlayer"))
                && ("addEffect".equals(methodName)
                || "remove".equals(methodName)
                || "discard".equals(methodName)
                || "teleport".equals(methodName)
                || "teleportTo".equals(methodName)
                || "setHealth".equals(methodName)
                || "damage".equals(methodName))) {
            return ThreadDomain.REGION_TICK;
        }
        if ((owner.equals("org/bukkit/Bukkit") || owner.equals("org/bukkit/Server")
                || owner.equals("org/bukkit/craftbukkit/CraftServer"))
                && ("reload".equals(methodName)
                || "reloadData".equals(methodName)
                || "resetRecipes".equals(methodName)
                || "createWorld".equals(methodName)
                || "unloadWorld".equals(methodName))) {
            return ThreadDomain.GLOBAL_REGION;
        }
        return ThreadDomain.ANY;
    }
}
