package io.github.dailystruggle.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.DeviationCode;
import io.github.dailystruggle.bytecode.ServerBoundaryPolicy.BoundaryVerdict;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;

/**
 * Unit tests for {@link ServerBoundaryPolicy} covering protected server boundaries, exact
 * Bukkit/NMS main-thread sinks, specificity-tiered reflection classification, and target-anchored
 * {@code Unsafe}/JNI rules without package allowlists.
 *
 * @governedBy goldleaf-ADR-044
 * @governedBy ADR-115
 * @trace REQ-OWN-001
 * @trace REQ-OWN-005
 */
@DisplayName("bytecode-api: Server Boundary Policy")
class ServerBoundaryPolicyTest {

    @Test
    @DisplayName("Identifies protected server internals vs public Bukkit API and unknown packages")
    void classifiesProtectedServerInternals() {
        assertTrue(ServerBoundaryPolicy.isProtectedServerInternal("net/minecraft/world/level/chunk/LevelChunkSection"));
        assertTrue(ServerBoundaryPolicy.isProtectedServerInternal("ca.spottedleaf.moonrise.patches.chunk_system.scheduling.NewChunkHolder"));
        assertTrue(ServerBoundaryPolicy.isProtectedServerInternal("org/bukkit/craftbukkit/CraftWorld"));
        assertTrue(ServerBoundaryPolicy.isProtectedServerInternal("io/papermc/paper/threadedregions/ThreadedRegionizer"));
        assertTrue(ServerBoundaryPolicy.isProtectedServerInternal("dev/leafcraft/goldleaf/compat/PaperCompat"));

        assertFalse(ServerBoundaryPolicy.isProtectedServerInternal("org/bukkit/entity/Player"));
        assertFalse(ServerBoundaryPolicy.isProtectedServerInternal("io/papermc/paper/threadedregions/scheduler/GlobalRegionScheduler"));
        assertFalse(ServerBoundaryPolicy.isProtectedServerInternal("io/papermc/paper/threadedregions/scheduler/EntityScheduler"));
        assertFalse(ServerBoundaryPolicy.isUnambiguousServerSymbol("io.papermc.paper.threadedregions.scheduler.GlobalRegionScheduler"));
        assertFalse(ServerBoundaryPolicy.isProtectedServerInternal("com/unseen/customcodec/FastBuffer"));
        assertFalse(ServerBoundaryPolicy.isProtectedServerInternal("java/net/URLClassLoader"));

        assertTrue(ServerBoundaryPolicy.isMinecraftPlatformType("org/bukkit/entity/Player"));
        assertTrue(ServerBoundaryPolicy.isMinecraftPlatformType("io/papermc/paper/threadedregions/scheduler/GlobalRegionScheduler"));
        assertFalse(ServerBoundaryPolicy.isMinecraftPlatformType("com/unseen/customcodec/FastBuffer"));
    }

    @Test
    @DisplayName("Matches exact Bukkit/NMS main-thread sinks and rejects plugin-internal *Player*/*World* types")
    void matchesExactMainThreadSinksWithoutSubstringFalsePositives() {
        assertTrue(ServerBoundaryPolicy.isMainThreadBukkitOrNmsSink(
                "org/bukkit/entity/Player", "teleport", "(Lorg/bukkit/Location;)Z"));
        assertTrue(ServerBoundaryPolicy.isMainThreadBukkitOrNmsSink(
                "org/bukkit/World", "setBlockData", "(IIILorg/bukkit/block/data/BlockData;)V"));
        assertTrue(ServerBoundaryPolicy.isMainThreadBukkitOrNmsSink(
                "org/bukkit/World", "getChunkAt", "(II)Lorg/bukkit/Chunk;"));
        assertTrue(ServerBoundaryPolicy.isMainThreadBukkitOrNmsSink(
                "net/minecraft/server/level/ServerLevel", "setBlock", "(Lnet/minecraft/core/BlockPos;Lnet/minecraft/world/level/block/state/BlockState;I)Z"));

        // Plugin-internal classes whose names contain Player/World/Entity/Block must NEVER match.
        assertFalse(ServerBoundaryPolicy.isMainThreadBukkitOrNmsSink(
                "com/example/PlayerData", "teleport", "(Ljava/lang/String;)V"));
        assertFalse(ServerBoundaryPolicy.isMainThreadBukkitOrNmsSink(
                "com/example/WorldCache", "loadChunk", "(II)V"));
        assertFalse(ServerBoundaryPolicy.isMainThreadBukkitOrNmsSink(
                "com/example/EntityModel", "setHealth", "(D)V"));
        assertFalse(ServerBoundaryPolicy.isMainThreadBukkitOrNmsSink(
                "org/bukkit/block/BlockState", "setType", "(Lorg/bukkit/Material;)V"));
        assertFalse(ServerBoundaryPolicy.isMainThreadBukkitOrNmsSink(
                "org/bukkit/entity/Player", "teleport", "(Lorg/bukkit/Location;)Ljava/util/concurrent/CompletableFuture;"));
    }

    @Test
    @DisplayName("Applies receiver-anchored and specificity-tiered rules for reflection call sites")
    void classifiesReflectionSitesByProvenanceAndSpecificity() {
        // Proven server receiver hard-rejects even with dynamic (null) member name.
        assertEquals(BoundaryVerdict.PROVEN_SERVER_CROSSING,
                ServerBoundaryPolicy.classifyReflectionSite(
                        Set.of("net/minecraft/world/level/chunk/PalettedContainer"), null, null));
        assertEquals(BoundaryVerdict.PROVEN_SERVER_CROSSING,
                ServerBoundaryPolicy.classifyReflectionSite(
                        Set.of("net/minecraft/network/Connection"), "anything", null));

        // Proven non-server DTO receiver is SAFE even for generic words like "data" or "sections".
        assertEquals(BoundaryVerdict.SAFE_NON_SERVER,
                ServerBoundaryPolicy.classifyReflectionSite(
                        Set.of("com/example/MyPluginDto"), "data", null));
        assertEquals(BoundaryVerdict.SAFE_NON_SERVER,
                ServerBoundaryPolicy.classifyReflectionSite(
                        Set.of("com/example/MyPluginDto"), "sections", null));
        assertEquals(BoundaryVerdict.SAFE_NON_SERVER,
                ServerBoundaryPolicy.classifyReflectionSite(
                        Set.of("java/net/URLClassLoader"), "ucp", null));

        // Opaque Object receiver: unambiguous server symbols reject; generic words downgrade to WARN.
        assertEquals(BoundaryVerdict.PROVEN_SERVER_CROSSING,
                ServerBoundaryPolicy.classifyReflectionSite(
                        Set.of("java/lang/Object"), "pendingActions", null));
        assertEquals(BoundaryVerdict.PROVEN_SERVER_CROSSING,
                ServerBoundaryPolicy.classifyReflectionSite(
                        Set.of(), null, "io.papermc.paper.threadedregions.ThreadedRegionizer"));
        assertEquals(BoundaryVerdict.OPAQUE_WARN,
                ServerBoundaryPolicy.classifyReflectionSite(
                        Set.of("java/lang/Object"), "data", null));
        assertEquals(BoundaryVerdict.OPAQUE_WARN,
                ServerBoundaryPolicy.classifyReflectionSite(
                        Set.of("java/lang/Object"), "sections", null));
        assertEquals(BoundaryVerdict.OPAQUE_WARN,
                ServerBoundaryPolicy.classifyReflectionSite(
                        Set.of("java/lang/Object"), "memories", null));
        assertEquals(BoundaryVerdict.SAFE_NON_SERVER,
                ServerBoundaryPolicy.classifyReflectionSite(
                        Set.of("java/lang/Object"), "displayName", null));
    }

    @Test
    @DisplayName("Classifies Unsafe and JNI by target provenance and server call cone without package allowlists")
    void classifiesUnsafeAndJniByTargetProvenance() {
        // Arbitrary unseen package with no server call cone is SAFE without any allowlist entry.
        assertEquals(BoundaryVerdict.SAFE_NON_SERVER,
                ServerBoundaryPolicy.classifyUnsafeSite(
                        "putLong", Set.of("com/unseen/customcodec/FastBuffer"), false));
        assertEquals(BoundaryVerdict.SAFE_NON_SERVER,
                ServerBoundaryPolicy.classifyUnsafeSite(
                        "objectFieldOffset", Set.of("java/net/URLClassLoader"), true));

        // Fresh NMS packet DTO allocation downgrades to OPAQUE_WARN rather than hard-reject.
        assertEquals(BoundaryVerdict.OPAQUE_WARN,
                ServerBoundaryPolicy.classifyUnsafeSite(
                        "allocateInstance",
                        Set.of("net/minecraft/network/protocol/game/ClientboundSystemChatPacket"),
                        true));

        // Live protected server type mutation hard-rejects regardless of package.
        assertEquals(BoundaryVerdict.PROVEN_SERVER_CROSSING,
                ServerBoundaryPolicy.classifyUnsafeSite(
                        "putObject",
                        Set.of("net/minecraft/world/level/chunk/LevelChunkSection"),
                        true));
        assertEquals(BoundaryVerdict.PROVEN_SERVER_CROSSING,
                ServerBoundaryPolicy.classifyUnsafeSite(
                        "objectFieldOffset",
                        Set.of("net/minecraft/network/Connection"),
                        true));

        // Native JNI anchored on signature types & server call cone.
        assertEquals(BoundaryVerdict.SAFE_NON_SERVER,
                ServerBoundaryPolicy.classifyNativeJniMethod(Set.of("java/nio/ByteBuffer"), false));
        assertEquals(BoundaryVerdict.PROVEN_SERVER_CROSSING,
                ServerBoundaryPolicy.classifyNativeJniMethod(
                        Set.of("net/minecraft/world/level/chunk/LevelChunk"), true));
    }

    @Test
    @DisplayName("Maps protected types and .mca SSA path fragments to exact DeviationCodes")
    void mapsDeviationsAndMcaFragments() {
        assertEquals(DeviationCode.DEVIATION_SPARSE_LCA_RESIDENCY,
                ServerBoundaryPolicy.classifyDeviationForServerTypeOrSymbol(
                        Set.of("net/minecraft/world/level/chunk/PalettedContainer"), null));
        assertEquals(DeviationCode.DEVIATION_ZERO_ALLOC_CONNECTION,
                ServerBoundaryPolicy.classifyDeviationForServerTypeOrSymbol(Set.of(), "pendingActions"));
        assertEquals(DeviationCode.DEVIATION_REGIONIZER_INTERNALS,
                ServerBoundaryPolicy.classifyDeviationForServerTypeOrSymbol(
                        Set.of("io/papermc/paper/threadedregions/ThreadedRegionizer"), null));
        assertEquals(DeviationCode.DEVIATION_ENTITY_AI_BITMASK,
                ServerBoundaryPolicy.classifyDeviationForServerTypeOrSymbol(
                        Set.of("net/minecraft/world/entity/ai/Brain"), "memories"));
        assertEquals(DeviationCode.DEVIATION_NATIVE_WORLDGEN_PIPELINE,
                ServerBoundaryPolicy.classifyDeviationForServerTypeOrSymbol(
                        Set.of("net/minecraft/world/level/levelgen/NoiseChunk"), null));
        assertNull(ServerBoundaryPolicy.classifyDeviationForServerTypeOrSymbol(
                Set.of("com/example/MyPluginDto"), "data"));

        assertTrue(ServerBoundaryPolicy.isMcaRegionPathFragments(Set.of("region/r.", ".mca")));
        assertFalse(ServerBoundaryPolicy.isMcaRegionPathFragments(Set.of("config.yml")));
        assertFalse(ServerBoundaryPolicy.isMcaRegionPathFragments(Set.of("region/r.", ".lca")));

        assertTrue(ServerBoundaryPolicy.isPluginPrivateSubdirName("craftengine"));
        assertFalse(ServerBoundaryPolicy.isPluginPrivateSubdirName("region"));
        assertFalse(ServerBoundaryPolicy.isPluginPrivateSubdirName("entities"));
        assertFalse(ServerBoundaryPolicy.isPluginPrivateSubdirName("poi"));
        assertFalse(ServerBoundaryPolicy.isPluginPrivateSubdirName("r.0.0.mca"));
        assertTrue(ServerBoundaryPolicy.isPluginPrivateSidecarMcaPath(Set.of("__plugin_subdir:craftengine", ".mca")));
        assertFalse(ServerBoundaryPolicy.isPluginPrivateSidecarMcaPath(Set.of("region/", ".mca")));
        assertFalse(ServerBoundaryPolicy.isPluginPrivateSidecarMcaPath(Set.of("__plugin_subdir:craftengine", "region/", ".mca")));

        assertTrue(ServerBoundaryPolicy.isFileOpenSink("java/nio/channels/FileChannel", "open", "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;"));
        assertTrue(ServerBoundaryPolicy.isFileOpenSink("java/io/RandomAccessFile", "<init>", "(Ljava/io/File;Ljava/lang/String;)V"));
        assertTrue(ServerBoundaryPolicy.isFileOpenSink("java/nio/file/Files", "newByteChannel", "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/SeekableByteChannel;"));
        assertFalse(ServerBoundaryPolicy.isFileOpenSink("java/nio/file/Files", "newInputStream", "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/InputStream;"));
        assertFalse(ServerBoundaryPolicy.isFileOpenSink("java/nio/file/Files", "readAllBytes", "(Ljava/nio/file/Path;)[B"));

        assertTrue(ServerBoundaryPolicy.isLcaOrChunkReadSpiAdapter("io/papermc/paper/spi/PaperChunkDataReadSpi"));
        assertTrue(ServerBoundaryPolicy.isLcaOrChunkReadSpiAdapter("io.github.dailystruggle.anvil.LcaRegionReader"));
        assertTrue(ServerBoundaryPolicy.isLcaOrChunkReadSpiAdapter("io/github/dailystruggle/anvil/AnvilChunkView"));
        assertFalse(ServerBoundaryPolicy.isLcaOrChunkReadSpiAdapter("com/example/McaReader"));

        assertFalse(ServerBoundaryPolicy.isWriteModeFileOpen("java/io/RandomAccessFile", "<init>", Set.of("r"), Set.of()));
        assertTrue(ServerBoundaryPolicy.isWriteModeFileOpen("java/io/RandomAccessFile", "<init>", Set.of("rw"), Set.of()));
        assertTrue(ServerBoundaryPolicy.isWriteModeFileOpen("java/io/RandomAccessFile", "<init>", Set.of(), Set.of()));
        assertFalse(ServerBoundaryPolicy.isWriteModeFileOpen("java/nio/channels/FileChannel", "open", Set.of(), Set.of("READ")));
        assertTrue(ServerBoundaryPolicy.isWriteModeFileOpen("java/nio/channels/FileChannel", "open", Set.of(), Set.of("READ", "WRITE")));
        assertFalse(ServerBoundaryPolicy.isWriteModeFileOpen("java/io/FileInputStream", "<init>", Set.of(), Set.of()));
    }
}
