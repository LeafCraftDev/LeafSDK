package io.github.dailystruggle.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.ClusterCompatibility;
import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.CompatTier;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.BridgeStatus;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.ObjectOwnership;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.ThreadDomain;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.ClassOwnershipEntry;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.MethodOwnershipSummary;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import javax.tools.JavaCompiler;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Unit tests for causal caller-reachability filtering in {@link CompatStaticAnalyzer}
 * ({@code goldleaf-ADR-044}, {@code ADR-115}, {@code S-004}).
 */
class CompatStaticAnalyzerTest {

    private static Map<String, byte[]> compileClasses(
            @TempDir Path tempDir,
            String subDir,
            Map<String, String> sourcesByFqcn
    ) throws IOException {
        Path srcRoot = tempDir.resolve("src_" + subDir);
        Path outRoot = tempDir.resolve("out_" + subDir);
        Files.createDirectories(outRoot);
        List<Path> files = new java.util.ArrayList<>();
        for (Map.Entry<String, String> entry : sourcesByFqcn.entrySet()) {
            Path f = srcRoot.resolve(entry.getKey().replace('.', '/') + ".java");
            Files.createDirectories(f.getParent());
            Files.writeString(f, entry.getValue(), StandardCharsets.UTF_8);
            files.add(f);
        }
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertTrue(compiler != null, "JDK compiler must be available for bytecode test synthesis");
        try (StandardJavaFileManager fm = compiler.getStandardFileManager(null, null, StandardCharsets.UTF_8)) {
            boolean ok = compiler.getTask(
                    null,
                    fm,
                    null,
                    List.of("-d", outRoot.toString(), "-Xlint:-removal"),
                    null,
                    fm.getJavaFileObjectsFromPaths(files)
            ).call();
            assertTrue(ok, "Synthetic test classes must compile cleanly");
        }
        Map<String, byte[]> compiled = new LinkedHashMap<>();
        try (var stream = Files.walk(outRoot)) {
            stream.filter(p -> p.toString().endsWith(".class")).forEach(p -> {
                String rel = outRoot.relativize(p).toString().replace('\\', '/');
                try {
                    compiled.put(rel, Files.readAllBytes(p));
                } catch (IOException ex) {
                    throw new RuntimeException(ex);
                }
            });
        }
        return compiled;
    }

    @Test
    void targetAnchoredUnsafeAllowsSelfContainedNonServerLibrariesAndRejectsProtectedServerMutation(
            @TempDir Path tempDir
    ) throws Exception {
        // 1. Unseen package off-heap/utility Unsafe touching zero protected server types -> SAFE (no allowlist!)
        Map<String, byte[]> unseenUtility = compileClasses(tempDir, "unseen_utility", Map.of(
                "com.unseen.customcodec.FastBuffer",
                "package com.unseen.customcodec;\n"
                        + "public final class FastBuffer {\n"
                        + "  public int addrSize() {\n"
                        + "    try {\n"
                        + "      java.lang.reflect.Field f = sun.misc.Unsafe.class.getDeclaredField(\"theUnsafe\");\n"
                        + "      f.setAccessible(true);\n"
                        + "      sun.misc.Unsafe u = (sun.misc.Unsafe) f.get(null);\n"
                        + "      return u.addressSize();\n"
                        + "    } catch (Throwable t) { return 0; }\n"
                        + "  }\n"
                        + "}\n"
        ));

        CompatStaticAnalysisReport unseenReport =
                CompatStaticAnalyzer.analyzeClassBytes("unseen-codec.jar", true, unseenUtility);
        assertNotEquals(CompatTier.COMPAT_REJECTED_UNSAFE, unseenReport.compatTier(),
                "Self-contained non-server Unsafe in arbitrary unseen package must not hard-reject");
        assertFalse(unseenReport.usesUnsafeOrJni());

        // 2. Direct Unsafe mutation targeting a protected server type -> MUST fail-closed as COMPAT_REJECTED_UNSAFE
        Map<String, byte[]> serverMutation = compileClasses(tempDir, "server_unsafe_mutation", Map.of(
                "net.minecraft.world.level.chunk.LevelChunkSection",
                "package net.minecraft.world.level.chunk;\n"
                        + "public final class LevelChunkSection { public Object states; }\n",
                "sample.UnsafeServerMutator",
                "package sample;\n"
                        + "import net.minecraft.world.level.chunk.LevelChunkSection;\n"
                        + "public final class UnsafeServerMutator {\n"
                        + "  public void corrupt(LevelChunkSection section, Object replacement) throws Exception {\n"
                        + "    java.lang.reflect.Field f = sun.misc.Unsafe.class.getDeclaredField(\"theUnsafe\");\n"
                        + "    f.setAccessible(true);\n"
                        + "    sun.misc.Unsafe u = (sun.misc.Unsafe) f.get(null);\n"
                        + "    long off = u.objectFieldOffset(LevelChunkSection.class.getDeclaredField(\"states\"));\n"
                        + "    u.putObject(section, off, replacement);\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport serverMutationReport =
                CompatStaticAnalyzer.analyzeClassBytes("server-mutator.jar", true, serverMutation);
        assertEquals(CompatTier.COMPAT_REJECTED_UNSAFE, serverMutationReport.compatTier());
        assertTrue(serverMutationReport.usesUnsafeOrJni());
        assertTrue(serverMutationReport.diagnostics().stream()
                .anyMatch(d -> "CRITICAL".equals(d.severity()) && "COMPAT_UNSAFE_MEMORY".equals(d.code())));
    }

    @Test
    void capabilityWrappedTeleportAsyncSuppressesCompat05WhileBareSyncTeleportStillFlags(
            @TempDir Path tempDir
    ) throws Exception {
        Map<String, byte[]> wrapped = compileClasses(tempDir, "tpwrap", Map.of(
                "org.bukkit.entity.Entity",
                "package org.bukkit.entity;\n"
                        + "import java.util.concurrent.CompletableFuture;\n"
                        + "public interface Entity {\n"
                        + "  boolean teleport(Object loc);\n"
                        + "  CompletableFuture<Boolean> teleportAsync(Object loc);\n"
                        + "}\n",
                "sample.PaperTeleportWrapper",
                "package sample;\n"
                        + "import java.util.concurrent.CompletableFuture;\n"
                        + "import org.bukkit.entity.Entity;\n"
                        + "public final class PaperTeleportWrapper {\n"
                        + "  public static boolean HAS_TELEPORT_ASYNC = true;\n"
                        + "  public static CompletableFuture<Boolean> teleportAsync(Entity e, Object loc) {\n"
                        + "    return HAS_TELEPORT_ASYNC ? e.teleportAsync(loc) : CompletableFuture.completedFuture(e.teleport(loc));\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport wrappedReport =
                CompatStaticAnalyzer.analyzeClassBytes("tpwrap.jar", true, wrapped);
        assertFalse(wrappedReport.diagnostics().stream()
                .anyMatch(d -> "COMPAT_UNLIFTABLE_SYNC_CONTINUATION".equals(d.code())),
                "Capability-wrapped teleportAsync must not emit COMPAT-05 warning");

        Map<String, byte[]> bare = compileClasses(tempDir, "tpbare", Map.of(
                "org.bukkit.entity.Entity",
                "package org.bukkit.entity;\n"
                        + "public interface Entity { boolean teleport(Object loc); }\n",
                "sample.BareSyncTeleport",
                "package sample;\n"
                        + "import org.bukkit.entity.Entity;\n"
                        + "public final class BareSyncTeleport {\n"
                        + "  public static boolean moveNow(Entity e, Object loc) { return e.teleport(loc); }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport bareReport =
                CompatStaticAnalyzer.analyzeClassBytes("tpbare.jar", false, bare);
        assertTrue(bareReport.usesSyncTeleport(),
                "Bare Bukkit Entity#teleport must mark usesSyncTeleport");
        assertTrue(bareReport.diagnostics().stream()
                .anyMatch(d -> "COMPAT_UNLIFTABLE_SYNC_CONTINUATION".equals(d.code())),
                "Bare non-void sync teleport must still emit COMPAT-05 warning");
        assertEquals(ClusterCompatibility.SHARD_UNSUPPORTED_LOCAL_CLOSURE, bareReport.clusterCompatibility());
    }

    @Test
    void nonBukkitTeleportMethodDoesNotTriggerCompat05OrDemoteClusterCompatibility(
            @TempDir Path tempDir
    ) throws Exception {
        Map<String, byte[]> nonBukkit = compileClasses(tempDir, "nonbukkit_tp", Map.of(
                "sample.PEEntityStateReconciliationTask",
                "package sample;\n"
                        + "public final class PEEntityStateReconciliationTask {\n"
                        + "  public static PEEntityStateReconciliationTask teleport(int entityId, double x, double y, double z) {\n"
                        + "    return new PEEntityStateReconciliationTask();\n"
                        + "  }\n"
                        + "}\n",
                "sample.LocalMover",
                "package sample;\n"
                        + "public final class LocalMover {\n"
                        + "  public boolean teleport(double x, double y, double z) { return x + y + z > 0; }\n"
                        + "}\n",
                "sample.PacketEventsEntityViewController",
                "package sample;\n"
                        + "public final class PacketEventsEntityViewController {\n"
                        + "  public int processTeleportPacket(int entityId, LocalMover mover) {\n"
                        + "    PEEntityStateReconciliationTask task = PEEntityStateReconciliationTask.teleport(entityId, 1.0, 2.0, 3.0);\n"
                        + "    return task != null && mover.teleport(1.0, 2.0, 3.0) ? 1 : 0;\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport nonBukkitReport =
                CompatStaticAnalyzer.analyzeClassBytes("nonbukkit-tp.jar", true, nonBukkit);
        assertFalse(nonBukkitReport.usesSyncTeleport(),
                "Non-Bukkit #teleport factories/helpers must not set usesSyncTeleport");
        assertFalse(nonBukkitReport.diagnostics().stream()
                .anyMatch(d -> "COMPAT_UNLIFTABLE_SYNC_CONTINUATION".equals(d.code())),
                "Non-Bukkit #teleport must not emit COMPAT_UNLIFTABLE_SYNC_CONTINUATION");
        assertNotEquals(ClusterCompatibility.SHARD_UNSUPPORTED_LOCAL_CLOSURE, nonBukkitReport.clusterCompatibility(),
                "Non-Bukkit #teleport must not demote clusterCompatibility");

        Map<String, byte[]> playerTp = compileClasses(tempDir, "player_tp", Map.of(
                "org.bukkit.entity.Player",
                "package org.bukkit.entity;\n"
                        + "public interface Player { boolean teleport(Object loc); }\n",
                "sample.PlayerTeleportCaller",
                "package sample;\n"
                        + "import org.bukkit.entity.Player;\n"
                        + "public final class PlayerTeleportCaller {\n"
                        + "  public static boolean warp(Player p, Object loc) { return p.teleport(loc); }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport playerReport =
                CompatStaticAnalyzer.analyzeClassBytes("player-tp.jar", false, playerTp);
        assertTrue(playerReport.usesSyncTeleport(), "Bukkit Player#teleport must set usesSyncTeleport");
        assertTrue(playerReport.diagnostics().stream()
                .anyMatch(d -> "COMPAT_UNLIFTABLE_SYNC_CONTINUATION".equals(d.code())),
                "Non-void Bukkit Player#teleport must emit COMPAT-05");
        assertEquals(ClusterCompatibility.SHARD_UNSUPPORTED_LOCAL_CLOSURE, playerReport.clusterCompatibility());

        Map<String, byte[]> craftPlayerTp = compileClasses(tempDir, "craftplayer_tp", Map.of(
                "org.bukkit.craftbukkit.entity.CraftPlayer",
                "package org.bukkit.craftbukkit.entity;\n"
                        + "public final class CraftPlayer { public boolean teleport(Object loc) { return true; } }\n",
                "sample.CraftPlayerTeleportCaller",
                "package sample;\n"
                        + "import org.bukkit.craftbukkit.entity.CraftPlayer;\n"
                        + "public final class CraftPlayerTeleportCaller {\n"
                        + "  public static boolean warp(CraftPlayer p, Object loc) { return p.teleport(loc); }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport craftPlayerReport =
                CompatStaticAnalyzer.analyzeClassBytes("craftplayer-tp.jar", false, craftPlayerTp);
        assertTrue(craftPlayerReport.usesSyncTeleport(), "CraftBukkit CraftPlayer#teleport must set usesSyncTeleport");
        assertTrue(craftPlayerReport.diagnostics().stream()
                .anyMatch(d -> "COMPAT_UNLIFTABLE_SYNC_CONTINUATION".equals(d.code())),
                "Non-void CraftBukkit CraftPlayer#teleport must emit COMPAT-05");
        assertEquals(ClusterCompatibility.SHARD_UNSUPPORTED_LOCAL_CLOSURE, craftPlayerReport.clusterCompatibility());

        Map<String, byte[]> versionedCraftTp = compileClasses(tempDir, "versioned_craft_tp", Map.of(
                "org.bukkit.craftbukkit.v1_21_R1.entity.CraftEntity",
                "package org.bukkit.craftbukkit.v1_21_R1.entity;\n"
                        + "public final class CraftEntity { public boolean teleport(Object loc) { return true; } }\n",
                "sample.VersionedCraftTeleportCaller",
                "package sample;\n"
                        + "import org.bukkit.craftbukkit.v1_21_R1.entity.CraftEntity;\n"
                        + "public final class VersionedCraftTeleportCaller {\n"
                        + "  public static boolean warp(CraftEntity e, Object loc) { return e.teleport(loc); }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport versionedReport =
                CompatStaticAnalyzer.analyzeClassBytes("versioned-craft-tp.jar", false, versionedCraftTp);
        assertTrue(versionedReport.usesSyncTeleport(), "Versioned CraftBukkit CraftEntity#teleport must set usesSyncTeleport");
        assertTrue(versionedReport.diagnostics().stream()
                .anyMatch(d -> "COMPAT_UNLIFTABLE_SYNC_CONTINUATION".equals(d.code())),
                "Non-void versioned CraftBukkit CraftEntity#teleport must emit COMPAT-05");
        assertEquals(ClusterCompatibility.SHARD_UNSUPPORTED_LOCAL_CLOSURE, versionedReport.clusterCompatibility());
    }

    @Test
    void shadedLmaxDisruptorIsTreatedAsPureShadedUtility(@TempDir Path tempDir) throws Exception {
        Map<String, byte[]> disruptor = compileClasses(tempDir, "disruptor", Map.of(
                "com.lmax.disruptor.SampleRing",
                "package com.lmax.disruptor;\n"
                        + "public final class SampleRing {\n"
                        + "  public int addrSize() throws Exception {\n"
                        + "    java.lang.reflect.Field f = sun.misc.Unsafe.class.getDeclaredField(\"theUnsafe\");\n"
                        + "    f.setAccessible(true);\n"
                        + "    return ((sun.misc.Unsafe) f.get(null)).addressSize();\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport report =
                CompatStaticAnalyzer.analyzeClassBytes("disruptor.jar", true, disruptor);
        assertNotEquals(CompatTier.COMPAT_REJECTED_UNSAFE, report.compatTier());
        assertFalse(report.usesUnsafeOrJni());
    }

    @Test
    void serverOwnershipSnapshotAutoDischargesAdr044BridgesAndFlagsUnbridgedHazards(
            @TempDir Path tempDir
    ) throws Exception {
        // Build a compact ServerOwnershipSnapshot containing bridged and unbridged server contracts.
        MethodOwnershipSummary playerSendMessage = new MethodOwnershipSummary(
                "org/bukkit/entity/Player", "sendMessage", "(Ljava/lang/String;)V",
                ThreadDomain.REGION_TICK, List.of(ObjectOwnership.UNKNOWN), ObjectOwnership.UNKNOWN,
                BridgeStatus.ADR044_LOCALITY_SPI, Set.of(), false, false, "fp1");
        MethodOwnershipSummary schedulerRunTask = new MethodOwnershipSummary(
                "org/bukkit/scheduler/BukkitScheduler", "runTask", "(Ljava/lang/Object;Ljava/lang/Runnable;)V",
                ThreadDomain.REGION_TICK, List.of(ObjectOwnership.UNKNOWN, ObjectOwnership.UNKNOWN),
                ObjectOwnership.UNKNOWN, BridgeStatus.ADR044_AFFINITY_SCHEDULER, Set.of(), false, false, "fp2");
        MethodOwnershipSummary worldSetBlock = new MethodOwnershipSummary(
                "org/bukkit/World", "setBlock", "(Ljava/lang/Object;)V",
                ThreadDomain.REGION_TICK, List.of(ObjectOwnership.OWNED_CURRENT_REGION),
                ObjectOwnership.UNKNOWN, BridgeStatus.NONE, Set.of(), false, true, "fp3");
        MethodOwnershipSummary bukkitGetPlayer = new MethodOwnershipSummary(
                "org/bukkit/Bukkit", "getPlayer", "(Ljava/lang/String;)Lorg/bukkit/entity/Player;",
                ThreadDomain.ANY, List.of(ObjectOwnership.UNKNOWN),
                ObjectOwnership.FOREIGN_OR_ANY_REGION, BridgeStatus.NONE, Set.of(), false, false, "fp4");

        Map<String, ClassOwnershipEntry> serverClasses = new LinkedHashMap<>();
        serverClasses.put("org/bukkit/entity/Player", new ClassOwnershipEntry(
                "org/bukkit/entity/Player", "sha1", null, List.of(), List.of(playerSendMessage)));
        serverClasses.put("org/bukkit/scheduler/BukkitScheduler", new ClassOwnershipEntry(
                "org/bukkit/scheduler/BukkitScheduler", "sha2", null, List.of(), List.of(schedulerRunTask)));
        serverClasses.put("org/bukkit/World", new ClassOwnershipEntry(
                "org/bukkit/World", "sha3", null, List.of(), List.of(worldSetBlock)));
        serverClasses.put("org/bukkit/Bukkit", new ClassOwnershipEntry(
                "org/bukkit/Bukkit", "sha4", null, List.of(), List.of(bukkitGetPlayer)));

        ServerOwnershipSnapshot snapshot = new ServerOwnershipSnapshot(
                ServerOwnershipSnapshot.SCHEMA_VERSION, true, 1L, "test", serverClasses, List.of(), Map.of());

        // 1. Bridged plugin: calls Player#sendMessage and BukkitScheduler#runTask from async/command
        Map<String, byte[]> bridgedClasses = compileClasses(tempDir, "bridged_plugin", Map.of(
                "org.bukkit.entity.Player",
                "package org.bukkit.entity; public interface Player { void sendMessage(String msg); }\n",
                "org.bukkit.scheduler.BukkitScheduler",
                "package org.bukkit.scheduler;\n"
                        + "public interface BukkitScheduler {\n"
                        + "  void runTask(Object p, Runnable r);\n"
                        + "  void runTaskAsynchronously(Object p, Runnable r);\n"
                        + "}\n",
                "org.bukkit.command.CommandExecutor",
                "package org.bukkit.command;\n"
                        + "public interface CommandExecutor { boolean onCommand(Object s, Object c, String l, String[] a); }\n",
                "sample.BridgedPluginCmd",
                "package sample;\n"
                        + "import org.bukkit.command.CommandExecutor;\n"
                        + "import org.bukkit.entity.Player;\n"
                        + "import org.bukkit.scheduler.BukkitScheduler;\n"
                        + "public final class BridgedPluginCmd implements CommandExecutor {\n"
                        + "  private BukkitScheduler sched;\n"
                        + "  private Player player;\n"
                        + "  @Override\n"
                        + "  public boolean onCommand(Object s, Object c, String l, String[] a) {\n"
                        + "    sched.runTaskAsynchronously(this, () -> player.sendMessage(\"hi\"));\n"
                        + "    sched.runTask(this, () -> player.sendMessage(\"sync\"));\n"
                        + "    return true;\n"
                        + "  }\n"
                        + "}\n"
        ));

        Path bridgedJar = writePluginJar(tempDir.resolve("bridged-plugin.jar"),
                "name: BridgedPlugin\nversion: 1.0\n", bridgedClasses);
        CompatStaticAnalysisReport bridgedReport = CompatStaticAnalyzer.analyzeJar(bridgedJar, snapshot);
        assertEquals(CompatTier.COMPAT_AUTO_BRIDGED, bridgedReport.compatTier(),
                "ADR-044 bridged calls must auto-discharge to COMPAT_AUTO_BRIDGED: " + bridgedReport.ownershipDiagnostics());
        assertTrue(bridgedReport.ownershipDiagnostics().stream()
                .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_ADR044_BRIDGED.equals(d.code())
                        && BridgeStatus.ADR044_LOCALITY_SPI.name().equals(d.bridgeStatus())));
        assertFalse(bridgedReport.ownershipDiagnostics().stream()
                .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_OFF_THREAD_CALL.equals(d.code())));

        // 2. Unbridged plugin: async lambda calls World#setBlock (REGION_TICK), plus foreign lookup + static HashMap
        Map<String, byte[]> unsafeClasses = compileClasses(tempDir, "unsafe_plugin", Map.of(
                "org.bukkit.entity.Player",
                "package org.bukkit.entity; public interface Player {}\n",
                "org.bukkit.World",
                "package org.bukkit; public interface World { void setBlock(Object pos); }\n",
                "org.bukkit.Bukkit",
                "package org.bukkit;\n"
                        + "import org.bukkit.entity.Player;\n"
                        + "public final class Bukkit { public static Player getPlayer(String n) { return null; } }\n",
                "org.bukkit.scheduler.BukkitScheduler",
                "package org.bukkit.scheduler;\n"
                        + "public interface BukkitScheduler { void runTaskAsynchronously(Object p, Runnable r); }\n",
                "org.bukkit.command.CommandExecutor",
                "package org.bukkit.command;\n"
                        + "public interface CommandExecutor { boolean onCommand(Object s, Object c, String l, String[] a); }\n",
                "sample.UnsafePluginCmd",
                "package sample;\n"
                        + "import java.util.HashMap;\n"
                        + "import org.bukkit.Bukkit;\n"
                        + "import org.bukkit.World;\n"
                        + "import org.bukkit.command.CommandExecutor;\n"
                        + "import org.bukkit.entity.Player;\n"
                        + "import org.bukkit.scheduler.BukkitScheduler;\n"
                        + "public final class UnsafePluginCmd implements CommandExecutor {\n"
                        + "  private static final HashMap<String, String> UNSAFE_CACHE = new HashMap<>();\n"
                        + "  private BukkitScheduler sched;\n"
                        + "  private World world;\n"
                        + "  @Override\n"
                        + "  public boolean onCommand(Object s, Object c, String l, String[] a) {\n"
                        + "    UNSAFE_CACHE.put(l, \"hit\");\n"
                        + "    Player other = Bukkit.getPlayer(\"bob\");\n"
                        + "    world.setBlock(other);\n"
                        + "    sched.runTaskAsynchronously(this, () -> world.setBlock(l));\n"
                        + "    return true;\n"
                        + "  }\n"
                        + "}\n"
        ));

        Path unsafeJar = writePluginJar(tempDir.resolve("unsafe-plugin.jar"),
                "name: UnsafePlugin\nversion: 1.0\n", unsafeClasses);
        CompatStaticAnalysisReport withContracts = CompatStaticAnalyzer.analyzeJar(unsafeJar, snapshot);
        assertEquals(CompatTier.COMPAT_ESCALATED_WARN, withContracts.compatTier(),
                "Unbridged off-thread/cross-region plugin must escalate: " + withContracts.ownershipDiagnostics());
        assertTrue(withContracts.ownershipDiagnostics().stream()
                .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_OFF_THREAD_CALL.equals(d.code())),
                "Expected OWNERSHIP_OFF_THREAD_CALL: " + withContracts.ownershipDiagnostics());
        assertTrue(withContracts.ownershipDiagnostics().stream()
                .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_CROSS_REGION_CALL.equals(d.code())),
                "Expected OWNERSHIP_CROSS_REGION_CALL: " + withContracts.ownershipDiagnostics());
        assertTrue(withContracts.ownershipDiagnostics().stream()
                .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_UNSAFE_SHARED_STATE.equals(d.code())),
                "Expected OWNERSHIP_UNSAFE_SHARED_STATE: " + withContracts.ownershipDiagnostics());

        // 3. Backward compatibility: 1-arg analyzeJar(Path) leaves ownershipDiagnostics empty.
        CompatStaticAnalysisReport legacyReport = CompatStaticAnalyzer.analyzeJar(unsafeJar);
        assertTrue(legacyReport.ownershipDiagnostics().isEmpty());
    }

    @Test
    void leadingLibsConstantUnsafeUrlInjectorAndAllocateInstanceNotHardRejectedWhileRawMemoryUnsafeStillRejects(
            @TempDir Path tempDir
    ) throws Exception {
        // 1. Leading libs.* native JNI + io.smallrye constant-only Unsafe.ADDRESS_SIZE + URLClassLoader injector + allocateInstance
        Map<String, byte[]> safeVariants = compileClasses(tempDir, "safe_unsafe_variants", Map.of(
                "libs.net.jpountz.lz4.LZ4JNI",
                "package libs.net.jpountz.lz4;\n"
                        + "public final class LZ4JNI {\n"
                        + "  public static native int compress(byte[] src);\n"
                        + "}\n",
                "io.smallrye.common.cpu.JDK22Specific",
                "package io.smallrye.common.cpu;\n"
                        + "public final class JDK22Specific {\n"
                        + "  static final int ADDRESS_SIZE = sun.misc.Unsafe.ADDRESS_SIZE;\n"
                        + "}\n",
                "sample.maven.UnsafeURLInjector",
                "package sample.maven;\n"
                        + "import java.net.URLClassLoader;\n"
                        + "public final class UnsafeURLInjector {\n"
                        + "  public static Object inspect(URLClassLoader cl) throws Exception {\n"
                        + "    java.lang.reflect.Field f = sun.misc.Unsafe.class.getDeclaredField(\"theUnsafe\");\n"
                        + "    f.setAccessible(true);\n"
                        + "    sun.misc.Unsafe u = (sun.misc.Unsafe) f.get(null);\n"
                        + "    return u.getObject(cl, u.objectFieldOffset(URLClassLoader.class.getDeclaredField(\"ucp\")));\n"
                        + "  }\n"
                        + "}\n",
                "sample.packet.PacketAllocator",
                "package sample.packet;\n"
                        + "public final class PacketAllocator {\n"
                        + "  public static Object alloc(Class<?> c) throws Exception {\n"
                        + "    java.lang.reflect.Field f = sun.misc.Unsafe.class.getDeclaredField(\"theUnsafe\");\n"
                        + "    f.setAccessible(true);\n"
                        + "    sun.misc.Unsafe u = (sun.misc.Unsafe) f.get(null);\n"
                        + "    return u.allocateInstance(c);\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport safeReport = CompatStaticAnalyzer.analyzeClassBytes(
                "safe-variants.jar", true, safeVariants);
        assertNotEquals(CompatTier.COMPAT_REJECTED_UNSAFE, safeReport.compatTier(),
                "Leading libs.*, constant-only Unsafe.ADDRESS_SIZE, URLClassLoader injector, and allocateInstance-only must not hard-reject: "
                        + safeReport.diagnostics());

        // 2. Real raw memory writer via Unsafe.putObject targeting protected server internals MUST STILL hard-reject!
        Map<String, byte[]> rawWriter = compileClasses(tempDir, "raw_memory_unsafe", Map.of(
                "net.minecraft.network.Connection",
                "package net.minecraft.network; public final class Connection { public Object channel; }\n",
                "sample.bad.MemoryCorruptor",
                "package sample.bad;\n"
                        + "import net.minecraft.network.Connection;\n"
                        + "public final class MemoryCorruptor {\n"
                        + "  public static void smash(Connection target, long offset, Object val) throws Exception {\n"
                        + "    java.lang.reflect.Field f = sun.misc.Unsafe.class.getDeclaredField(\"theUnsafe\");\n"
                        + "    f.setAccessible(true);\n"
                        + "    sun.misc.Unsafe u = (sun.misc.Unsafe) f.get(null);\n"
                        + "    u.putObject(target, offset, val);\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport badReport = CompatStaticAnalyzer.analyzeClassBytes(
                "raw-memory-unsafe.jar", true, rawWriter);
        assertEquals(CompatTier.COMPAT_REJECTED_UNSAFE, badReport.compatTier(),
                "Unguarded Unsafe.putObject mutating protected server internals must remain COMPAT_REJECTED_UNSAFE");
    }

    @Test
    void ownershipJoinDischargesChunkAtAsyncSyncRunnableLifecycleAndConcurrentMapWhileCatchingRealViolations(
            @TempDir Path tempDir
    ) throws Exception {
        MethodOwnershipSummary worldGetBlockAt = new MethodOwnershipSummary(
                "org/bukkit/World", "getBlockAt", "(III)Ljava/lang/Object;",
                ThreadDomain.REGION_TICK, List.of(ObjectOwnership.UNKNOWN, ObjectOwnership.UNKNOWN, ObjectOwnership.UNKNOWN),
                ObjectOwnership.OWNED_CURRENT_REGION, BridgeStatus.NONE, Set.of(), false, true, "fp-getblock");
        MethodOwnershipSummary blockSetType = new MethodOwnershipSummary(
                "org/bukkit/block/Block", "setType", "(Ljava/lang/Object;)V",
                ThreadDomain.REGION_TICK, List.of(ObjectOwnership.OWNED_CURRENT_REGION),
                ObjectOwnership.UNKNOWN, BridgeStatus.NONE, Set.of(), true, true, "fp-settype");
        ServerOwnershipSnapshot snapshot = new ServerOwnershipSnapshot(
                ServerOwnershipSnapshot.SCHEMA_VERSION, true, 1L, "test-fp-fn",
                Map.of(
                        "org/bukkit/World", new ClassOwnershipEntry("org/bukkit/World", "sha-w", null, List.of(), List.of(worldGetBlockAt)),
                        "org/bukkit/block/Block", new ClassOwnershipEntry("org/bukkit/block/Block", "sha-b", null, List.of(), List.of(blockSetType))
                ),
                List.of(), Map.of());

        // 1. Safe Folia plugin: getChunkAtAsync().thenAccept(...), sync Runnable, ConcurrentHashMap static field, onEnable-only HashMap
        Map<String, byte[]> safeClasses = compileClasses(tempDir, "safe_folia_fp_regression", Map.of(
                "org.bukkit.World",
                "package org.bukkit;\n"
                        + "import java.util.concurrent.CompletableFuture;\n"
                        + "public interface World {\n"
                        + "  Object getBlockAt(int x, int y, int z);\n"
                        + "  CompletableFuture<Object> getChunkAtAsync(int x, int z);\n"
                        + "}\n",
                "org.bukkit.plugin.java.JavaPlugin",
                "package org.bukkit.plugin.java; public class JavaPlugin { public void onEnable() {} }\n",
                "org.bukkit.command.CommandExecutor",
                "package org.bukkit.command; public interface CommandExecutor { boolean onCommand(Object s, Object c, String l, String[] a); }\n",
                "io.papermc.paper.threadedregions.scheduler.RegionScheduler",
                "package io.papermc.paper.threadedregions.scheduler;\n"
                        + "public interface RegionScheduler { void execute(Object plugin, Runnable task); }\n",
                "io.papermc.paper.threadedregions.scheduler.AsyncScheduler",
                "package io.papermc.paper.threadedregions.scheduler;\n"
                        + "public interface AsyncScheduler { void runNow(Object plugin, Runnable task); }\n",
                "sample.SafeFoliaPlugin",
                "package sample;\n"
                        + "import io.papermc.paper.threadedregions.scheduler.AsyncScheduler;\n"
                        + "import io.papermc.paper.threadedregions.scheduler.RegionScheduler;\n"
                        + "import java.util.HashMap;\n"
                        + "import java.util.Map;\n"
                        + "import java.util.concurrent.ConcurrentHashMap;\n"
                        + "import org.bukkit.World;\n"
                        + "import org.bukkit.command.CommandExecutor;\n"
                        + "import org.bukkit.plugin.java.JavaPlugin;\n"
                        + "public final class SafeFoliaPlugin extends JavaPlugin implements CommandExecutor {\n"
                        + "  private static final Map<String, String> SAFE_MAP = new ConcurrentHashMap<>();\n"
                        + "  private static final Map<String, String> LIFECYCLE_MAP = new HashMap<>();\n"
                        + "  private World world;\n"
                        + "  private RegionScheduler regionScheduler;\n"
                        + "  private AsyncScheduler asyncScheduler;\n"
                        + "  @Override\n"
                        + "  public void onEnable() {\n"
                        + "    LIFECYCLE_MAP.put(\"boot\", \"ok\");\n"
                        + "  }\n"
                        + "  @Override\n"
                        + "  public boolean onCommand(Object s, Object c, String l, String[] a) {\n"
                        + "    SAFE_MAP.put(l, \"ok\");\n"
                        + "    asyncScheduler.runNow(this, () -> {\n"
                        + "      world.getChunkAtAsync(0, 0).thenAccept(chunk -> world.getBlockAt(0, 64, 0));\n"
                        + "    });\n"
                        + "    regionScheduler.execute(this, new SyncBlockTask(world));\n"
                        + "    return true;\n"
                        + "  }\n"
                        + "  static final class SyncBlockTask implements Runnable {\n"
                        + "    private final World w;\n"
                        + "    SyncBlockTask(World w) { this.w = w; }\n"
                        + "    @Override public void run() { w.getBlockAt(1, 64, 1); }\n"
                        + "  }\n"
                        + "}\n"
        ));

        Path safeJar = writePluginJar(tempDir.resolve("safe-folia-fp.jar"),
                "name: SafeFoliaPlugin\nversion: 1.0\nfolia-supported: true\n", safeClasses);
        CompatStaticAnalysisReport safeRep = CompatStaticAnalyzer.analyzeJar(safeJar, snapshot);
        assertFalse(safeRep.ownershipDiagnostics().stream()
                .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_OFF_THREAD_CALL.equals(d.code())),
                "getChunkAtAsync().thenAccept(...) and sync RegionScheduler Runnable must not emit OWNERSHIP_OFF_THREAD_CALL: "
                        + safeRep.ownershipDiagnostics());
        assertFalse(safeRep.ownershipDiagnostics().stream()
                .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_UNSAFE_SHARED_STATE.equals(d.code())),
                "ConcurrentHashMap interface field and onEnable-only HashMap must not emit OWNERSHIP_UNSAFE_SHARED_STATE: "
                        + safeRep.ownershipDiagnostics());

        // 2. Real async Runnable submitted to ExecutorService calling Block#setType MUST still be caught!
        Map<String, byte[]> asyncRunnableClasses = compileClasses(tempDir, "async_runnable_tp", Map.of(
                "org.bukkit.block.Block",
                "package org.bukkit.block; public interface Block { void setType(Object mat); }\n",
                "org.bukkit.command.CommandExecutor",
                "package org.bukkit.command; public interface CommandExecutor { boolean onCommand(Object s, Object c, String l, String[] a); }\n",
                "sample.AsyncRunnablePlugin",
                "package sample;\n"
                        + "import java.util.concurrent.ExecutorService;\n"
                        + "import org.bukkit.block.Block;\n"
                        + "import org.bukkit.command.CommandExecutor;\n"
                        + "public final class AsyncRunnablePlugin implements CommandExecutor {\n"
                        + "  private ExecutorService pool;\n"
                        + "  private Block block;\n"
                        + "  @Override\n"
                        + "  public boolean onCommand(Object s, Object c, String l, String[] a) {\n"
                        + "    pool.submit(new BadWorker(block));\n"
                        + "    return true;\n"
                        + "  }\n"
                        + "  static final class BadWorker implements Runnable {\n"
                        + "    private final Block b;\n"
                        + "    BadWorker(Block b) { this.b = b; }\n"
                        + "    @Override public void run() { b.setType(\"STONE\"); }\n"
                        + "  }\n"
                        + "}\n"
        ));
        Path asyncRunnableJar = writePluginJar(tempDir.resolve("async-runnable-tp.jar"),
                "name: AsyncRunnablePlugin\nversion: 1.0\nfolia-supported: true\n", asyncRunnableClasses);
        CompatStaticAnalysisReport asyncRunnableRep = CompatStaticAnalyzer.analyzeJar(asyncRunnableJar, snapshot);
        assertTrue(asyncRunnableRep.ownershipDiagnostics().stream()
                .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_OFF_THREAD_CALL.equals(d.code())),
                "Async Runnable submitted to ExecutorService calling Block#setType must emit OWNERSHIP_OFF_THREAD_CALL: "
                        + asyncRunnableRep.ownershipDiagnostics());
    }

    @Test
    void entrypointReachabilityPrunesUnreachableFabricAndClientClassesAndAllowsPacketDtoUnsafeAndCustomSyncHandoffs(
            @TempDir Path tempDir
    ) throws Exception {
        MethodOwnershipSummary worldGetBlock = new MethodOwnershipSummary(
                "org/bukkit/World", "getBlockAt", "(III)Ljava/lang/Object;",
                ThreadDomain.REGION_TICK, List.of(ObjectOwnership.UNKNOWN, ObjectOwnership.UNKNOWN, ObjectOwnership.UNKNOWN),
                ObjectOwnership.OWNED_CURRENT_REGION, BridgeStatus.NONE, Set.of(), false, true, "p2-getblock");
        ServerOwnershipSnapshot snapshot = new ServerOwnershipSnapshot(
                ServerOwnershipSnapshot.SCHEMA_VERSION, true, 1L, "test-p2",
                Map.of("org/bukkit/World", new ClassOwnershipEntry("org/bukkit/World", "sha-w", null, List.of(), List.of(worldGetBlock))),
                List.of(), Map.of());

        Map<String, byte[]> uberClasses = compileClasses(tempDir, "uber_jar_reachability", Map.ofEntries(
                Map.entry("org.bukkit.World", "package org.bukkit; public interface World { Object getBlockAt(int x, int y, int z); }\n"),
                Map.entry("org.bukkit.plugin.java.JavaPlugin", "package org.bukkit.plugin.java; public class JavaPlugin { public void onEnable() {} }\n"),
                Map.entry("net.minecraft.client.Minecraft", "package net.minecraft.client; public class Minecraft { public static Minecraft getInstance() { return null; } }\n"),
                Map.entry("net.minecraft.network.protocol.game.ClientboundAnimatePacket",
                        "package net.minecraft.network.protocol.game; public class ClientboundAnimatePacket { public final int id = 0; }\n"),
                Map.entry("io.papermc.paper.threadedregions.scheduler.RegionScheduler",
                        "package io.papermc.paper.threadedregions.scheduler; public interface RegionScheduler { void execute(Object plugin, Runnable task); }\n"),
                Map.entry("sample.bukkit.CustomScheduler",
                        "package sample.bukkit;\n"
                                + "import io.papermc.paper.threadedregions.scheduler.RegionScheduler;\n"
                                + "public final class CustomScheduler {\n"
                                + "  private RegionScheduler region;\n"
                                + "  public void dispatchOnWorldThread(Runnable r) { region.execute(this, r); }\n"
                                + "  public void dispatchLabeled(Runnable r, String label) { dispatchOnWorldThread(r); }\n"
                                + "}\n"),
                Map.entry("sample.bukkit.PacketUnsafeHelper",
                        "package sample.bukkit;\n"
                                + "import java.lang.reflect.Field;\n"
                                + "public final class PacketUnsafeHelper {\n"
                                + "  private static sun.misc.Unsafe u() throws Exception {\n"
                                + "    Field f = sun.misc.Unsafe.class.getDeclaredField(\"theUnsafe\"); f.setAccessible(true);\n"
                                + "    return (sun.misc.Unsafe) f.get(null);\n"
                                + "  }\n"
                                + "  public static <T> T alloc(Class<T> c) throws Exception { return (T) u().allocateInstance(c); }\n"
                                + "  public static void setField(Object o, String name, int v) throws Exception {\n"
                                + "    sun.misc.Unsafe un = u(); Field f = o.getClass().getDeclaredField(name);\n"
                                + "    un.putInt(o, un.objectFieldOffset(f), v);\n"
                                + "  }\n"
                                + "}\n"),
                Map.entry("sample.bukkit.PacketBuilder",
                        "package sample.bukkit;\n"
                                + "import net.minecraft.network.protocol.game.ClientboundAnimatePacket;\n"
                                + "public final class PacketBuilder {\n"
                                + "  public static ClientboundAnimatePacket build(int id) throws Exception {\n"
                                + "    ClientboundAnimatePacket pkt = PacketUnsafeHelper.alloc(ClientboundAnimatePacket.class);\n"
                                + "    PacketUnsafeHelper.setField(pkt, \"id\", id);\n"
                                + "    return pkt;\n"
                                + "  }\n"
                                + "}\n"),
                Map.entry("sample.bukkit.MainPlugin",
                        "package sample.bukkit;\n"
                                + "import java.util.concurrent.CompletableFuture;\n"
                                + "import org.bukkit.World;\n"
                                + "import org.bukkit.plugin.java.JavaPlugin;\n"
                                + "public final class MainPlugin extends JavaPlugin {\n"
                                + "  private World world;\n"
                                + "  private CustomScheduler sched;\n"
                                + "  @Override public void onEnable() {\n"
                                + "    try { PacketBuilder.build(1); } catch (Exception ignored) {}\n"
                                + "    CompletableFuture.runAsync(() -> {\n"
                                + "      sched.dispatchOnWorldThread(() -> world.getBlockAt(0, 64, 0));\n"
                                + "      sched.dispatchLabeled(() -> world.getBlockAt(1, 64, 1), \"evict\");\n"
                                + "    });\n"
                                + "    sample.client.ClientOnlyLayer.touchClient(world);\n"
                                + "  }\n"
                                + "}\n"),
                // Unreachable Fabric adapter with raw async World#getBlockAt & raw Unsafe
                Map.entry("sample.fabric.FabricAdapter",
                        "package sample.fabric;\n"
                                + "import java.util.concurrent.CompletableFuture;\n"
                                + "import org.bukkit.World;\n"
                                + "public final class FabricAdapter {\n"
                                + "  public static void runAsyncBad(World w) {\n"
                                + "    CompletableFuture.runAsync(() -> w.getBlockAt(0, 0, 0));\n"
                                + "  }\n"
                                + "}\n"),
                // Client-linked class referenced by MainPlugin (like JourneyMap ClientPermissionsPacket -> BlockInfoLayer)
                Map.entry("sample.client.ClientOnlyLayer",
                        "package sample.client;\n"
                                + "import java.util.concurrent.CompletableFuture;\n"
                                + "import net.minecraft.client.Minecraft;\n"
                                + "import org.bukkit.World;\n"
                                + "public final class ClientOnlyLayer {\n"
                                + "  public static void touchClient(World w) {\n"
                                + "    if (Minecraft.getInstance() != null) {\n"
                                + "      CompletableFuture.runAsync(() -> w.getBlockAt(2, 64, 2));\n"
                                + "    }\n"
                                + "  }\n"
                                + "}\n")
        ));

        Path uberJar = writePluginJar(tempDir.resolve("uber-plugin.jar"),
                "name: UberPlugin\nversion: 1.0\nmain: sample.bukkit.MainPlugin\nfolia-supported: true\n", uberClasses);
        CompatStaticAnalysisReport rep = CompatStaticAnalyzer.analyzeJar(uberJar, snapshot);

        assertNotEquals(CompatTier.COMPAT_REJECTED_UNSAFE, rep.compatTier(),
                "Scoped packet-DTO Unsafe must not hard-reject: " + rep.diagnostics());
        assertTrue(rep.diagnostics().stream()
                .anyMatch(d -> CompatStaticAnalyzer.CODE_COMPAT_PACKET_DTO_UNSAFE.equals(d.code())),
                "Scoped packet-DTO Unsafe must emit COMPAT_PACKET_DTO_UNSAFE warning: " + rep.diagnostics());
        assertFalse(rep.ownershipDiagnostics().stream()
                .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_OFF_THREAD_CALL.equals(d.code())),
                "Unreachable FabricAdapter, client-linked ClientOnlyLayer, and custom sync handoffs must not emit OWNERSHIP_OFF_THREAD_CALL: "
                        + rep.ownershipDiagnostics());
    }

    @Test
    void enumWithManyConstantsDoesNotAbortStackDataflow(@TempDir Path tempDir) throws Exception {
        Map<String, byte[]> enumClasses = compileClasses(tempDir, "large_enum", Map.of(
                "sample.LargeEnum",
                "package sample;\n"
                        + "public enum LargeEnum {\n"
                        + "  E01, E02, E03, E04, E05, E06, E07, E08, E09, E10, E11, E12, E13, E14\n"
                        + "}\n"
        ));
        byte[] bytes = enumClasses.values().iterator().next();
        BytecodeCausalGraphScanner.ParsedClass pc = BytecodeCausalGraphScanner.parseClassBytes(bytes);
        assertTrue(pc != null);
        BytecodeCausalGraphScanner.MethodNode valuesMethod = pc.methods().values().stream()
                .filter(m -> "$values".equals(m.name()))
                .findFirst()
                .orElseThrow();
        assertFalse(valuesMethod.dynamicFunctionalDispatches().stream()
                .anyMatch(s -> s.startsWith("UNRESOLVED_CALLBACK:")),
                "Synthetic enum $values() must not abort stack dataflow: " + valuesMethod.dynamicFunctionalDispatches());
    }

    @Test
    void nativeFoliaAsyncWorldMutationFlagsUnbridgedAndDischargesAdr044BridgedWorldSave(
            @TempDir Path tempDir
    ) throws Exception {
        MethodOwnershipSummary worldSetStorm = new MethodOwnershipSummary(
                "org/bukkit/World", "setStorm", "(Z)V",
                ThreadDomain.REGION_TICK, List.of(ObjectOwnership.UNKNOWN),
                ObjectOwnership.UNKNOWN, BridgeStatus.NONE, Set.of(), false, true, "fp_storm");
        MethodOwnershipSummary worldSaveZeroArg = new MethodOwnershipSummary(
                "org/bukkit/World", "save", "()V",
                ThreadDomain.ANY, List.of(),
                ObjectOwnership.UNKNOWN, BridgeStatus.ADR044_LOCALITY_SPI, Set.of(), false, false, "fp_save0");
        MethodOwnershipSummary worldSaveBool = new MethodOwnershipSummary(
                "org/bukkit/World", "save", "(Z)V",
                ThreadDomain.ANY, List.of(ObjectOwnership.UNKNOWN),
                ObjectOwnership.UNKNOWN, BridgeStatus.ADR044_LOCALITY_SPI, Set.of(), false, false, "fp_save1");

        Map<String, ClassOwnershipEntry> serverClasses = new LinkedHashMap<>();
        serverClasses.put("org/bukkit/World", new ClassOwnershipEntry(
                "org/bukkit/World", "sha_world", null, List.of(),
                List.of(worldSetStorm, worldSaveZeroArg, worldSaveBool)));
        ServerOwnershipSnapshot snapshot = new ServerOwnershipSnapshot(
                ServerOwnershipSnapshot.SCHEMA_VERSION, true, 1L, "test", serverClasses, List.of(), Map.of());

        Map<String, String> commonStubs = Map.of(
                "io.papermc.paper.threadedregions.scheduler.AsyncScheduler",
                "package io.papermc.paper.threadedregions.scheduler;\n"
                        + "import java.util.function.Consumer;\n"
                        + "public interface AsyncScheduler { void runNow(Object plugin, Consumer<Object> task); }\n",
                "org.bukkit.Bukkit",
                "package org.bukkit;\n"
                        + "import io.papermc.paper.threadedregions.scheduler.AsyncScheduler;\n"
                        + "public final class Bukkit { public static AsyncScheduler getAsyncScheduler() { return null; } }\n",
                "org.bukkit.World",
                "package org.bukkit;\n"
                        + "public interface World {\n"
                        + "  default void save() { save(false); }\n"
                        + "  void save(boolean flush);\n"
                        + "  void setStorm(boolean storm);\n"
                        + "}\n",
                "org.bukkit.command.CommandExecutor",
                "package org.bukkit.command;\n"
                        + "public interface CommandExecutor { boolean onCommand(Object s, Object c, String l, String[] a); }\n",
                "org.bukkit.plugin.java.JavaPlugin",
                "package org.bukkit.plugin.java; public abstract class JavaPlugin {}\n"
        );

        Map<String, String> unbridgedSrc = new LinkedHashMap<>(commonStubs);
        unbridgedSrc.put("sample.AsyncStormPlugin",
                "package sample;\n"
                        + "import org.bukkit.Bukkit;\n"
                        + "import org.bukkit.World;\n"
                        + "import org.bukkit.command.CommandExecutor;\n"
                        + "import org.bukkit.plugin.java.JavaPlugin;\n"
                        + "public final class AsyncStormPlugin extends JavaPlugin implements CommandExecutor {\n"
                        + "  private World world;\n"
                        + "  @Override public boolean onCommand(Object s, Object c, String l, String[] a) {\n"
                        + "    Bukkit.getAsyncScheduler().runNow(this, task -> world.setStorm(true));\n"
                        + "    return true;\n"
                        + "  }\n"
                        + "}\n");
        Path unbridgedJar = writePluginJar(
                tempDir.resolve("folia-async-storm.jar"),
                "name: AsyncStorm\nversion: 1.0\nmain: sample.AsyncStormPlugin\nfolia-supported: true\n",
                compileClasses(tempDir, "folia_async_storm", unbridgedSrc));
        CompatStaticAnalysisReport unbridgedReport = CompatStaticAnalyzer.analyzeJar(unbridgedJar, snapshot);
        assertTrue(unbridgedReport.diagnostics().stream()
                        .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_OFF_THREAD_CALL.equals(d.code())),
                "Unbridged async World#setStorm must emit OWNERSHIP_OFF_THREAD_CALL: " + unbridgedReport.diagnostics());

        Map<String, String> bridgedSrc = new LinkedHashMap<>(commonStubs);
        bridgedSrc.put("sample.AsyncSavePlugin",
                "package sample;\n"
                        + "import org.bukkit.Bukkit;\n"
                        + "import org.bukkit.World;\n"
                        + "import org.bukkit.command.CommandExecutor;\n"
                        + "import org.bukkit.plugin.java.JavaPlugin;\n"
                        + "public final class AsyncSavePlugin extends JavaPlugin implements CommandExecutor {\n"
                        + "  private World world;\n"
                        + "  @Override public boolean onCommand(Object s, Object c, String l, String[] a) {\n"
                        + "    Bukkit.getAsyncScheduler().runNow(this, task -> world.save());\n"
                        + "    return true;\n"
                        + "  }\n"
                        + "}\n");
        Path bridgedJar = writePluginJar(
                tempDir.resolve("folia-async-save.jar"),
                "name: AsyncSave\nversion: 1.0\nmain: sample.AsyncSavePlugin\nfolia-supported: true\n",
                compileClasses(tempDir, "folia_async_save", bridgedSrc));
        CompatStaticAnalysisReport bridgedReport = CompatStaticAnalyzer.analyzeJar(bridgedJar, snapshot);
        assertTrue(bridgedReport.ownershipDiagnostics().stream()
                        .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_ADR044_BRIDGED.equals(d.code())
                                && BridgeStatus.ADR044_LOCALITY_SPI.name().equals(d.bridgeStatus())),
                "GoldLeaf ADR-044 bridged World#save must auto-discharge as OWNERSHIP_ADR044_BRIDGED: "
                        + bridgedReport.ownershipDiagnostics());
        assertFalse(bridgedReport.diagnostics().stream()
                        .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_OFF_THREAD_CALL.equals(d.code())),
                "GoldLeaf ADR-044 bridged World#save must not emit OWNERSHIP_OFF_THREAD_CALL: "
                        + bridgedReport.diagnostics());
    }

    @Test
    void pureNonMinecraftAudioCodecJniDowngradesWhileCustomJniStillRejects(@TempDir Path tempDir) throws Exception {
        // Any unseen package with non-server JNI passes without a package allowlist.
        Map<String, byte[]> codecClasses = compileClasses(tempDir, "unseen_jni", Map.of(
                "com.unseen.customcodec.FastAudioDecoder",
                "package com.unseen.customcodec;\n"
                        + "public final class FastAudioDecoder {\n"
                        + "  private static native long createNative(int sampleRate, boolean stereo, int mtu);\n"
                        + "  private native short[] decodeNative(byte[] input);\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport codecReport = CompatStaticAnalyzer.analyzeClassBytes(
                "unseen-codec-jni.jar", true, codecClasses);
        assertNotEquals(CompatTier.COMPAT_REJECTED_UNSAFE, codecReport.compatTier(),
                "Self-contained non-server JNI in arbitrary package must not hard-reject: " + codecReport.diagnostics());
        assertFalse(codecReport.diagnostics().stream()
                        .anyMatch(d -> "CRITICAL".equals(d.severity()) && "COMPAT_NATIVE_JNI".equals(d.code())),
                "Self-contained non-server JNI must not emit CRITICAL COMPAT_NATIVE_JNI: " + codecReport.diagnostics());

        // Native JNI method accepting a protected server internal type MUST still hard-reject!
        Map<String, byte[]> serverJni = compileClasses(tempDir, "server_jni", Map.of(
                "net.minecraft.world.level.chunk.LevelChunk",
                "package net.minecraft.world.level.chunk; public final class LevelChunk {}\n",
                "sample.ServerNativeHook",
                "package sample;\n"
                        + "import net.minecraft.world.level.chunk.LevelChunk;\n"
                        + "public final class ServerNativeHook {\n"
                        + "  private static native void hookChunk(LevelChunk chunk);\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport serverJniReport = CompatStaticAnalyzer.analyzeClassBytes(
                "server-jni-test.jar", false, serverJni);
        assertEquals(CompatTier.COMPAT_REJECTED_UNSAFE, serverJniReport.compatTier(),
                "Native JNI touching protected server types must still hard-reject: " + serverJniReport.diagnostics());
        assertTrue(serverJniReport.diagnostics().stream()
                        .anyMatch(d -> "CRITICAL".equals(d.severity()) && "COMPAT_NATIVE_JNI".equals(d.code())),
                "Server JNI must emit CRITICAL COMPAT_NATIVE_JNI: " + serverJniReport.diagnostics());
    }

    @Test
    void ssaPathDataflowFlagsRawMcaOpenAndIgnoresUnrelatedMcaStrings(@TempDir Path tempDir)
            throws Exception {
        Map<String, byte[]> mcaFlow = compileClasses(tempDir, "ssa_mca_flow", Map.of(
                "sample.McaReader",
                "package sample;\n"
                        + "import java.io.File;\n"
                        + "import java.io.RandomAccessFile;\n"
                        + "public final class McaReader {\n"
                        + "  public RandomAccessFile open(File worldDir, int rx, int rz) throws Exception {\n"
                        + "    File f = new File(worldDir, \"region/r.\" + rx + \".\" + rz + \".mca\");\n"
                        + "    return new RandomAccessFile(f, \"r\");\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport mcaReport = CompatStaticAnalyzer.analyzeClassBytes(
                "ssa-mca-flow.jar", true, mcaFlow);
        assertEquals(CompatTier.COMPAT_ESCALATED_WARN, mcaReport.compatTier(),
                "Read-only RandomAccessFile(\"r\") .mca reader must classify as COMPAT_ESCALATED_WARN: " + mcaReport.diagnostics());
        assertTrue(mcaReport.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_READ_ONLY_MCA),
                "Read-only SSA .mca path dataflow into RandomAccessFile#<init>(\"r\") must trigger DEVIATION_LCA_READ_ONLY_MCA");
        assertFalse(mcaReport.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_DISK_FORMAT));

        Map<String, byte[]> mcaWriteFlow = compileClasses(tempDir, "ssa_mca_write_flow", Map.of(
                "sample.McaWriter",
                "package sample;\n"
                        + "import java.io.File;\n"
                        + "import java.io.RandomAccessFile;\n"
                        + "public final class McaWriter {\n"
                        + "  public RandomAccessFile openWrite(File worldDir, int rx, int rz) throws Exception {\n"
                        + "    File f = new File(worldDir, \"region/r.\" + rx + \".\" + rz + \".mca\");\n"
                        + "    return new RandomAccessFile(f, \"rw\");\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport mcaWriteReport = CompatStaticAnalyzer.analyzeClassBytes(
                "ssa-mca-write-flow.jar", true, mcaWriteFlow);
        assertEquals(CompatTier.COMPAT_REJECTED_UNSAFE, mcaWriteReport.compatTier());
        assertTrue(mcaWriteReport.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_DISK_FORMAT),
                "Write-mode SSA .mca path dataflow into RandomAccessFile#<init>(\"rw\") must hard-reject with DEVIATION_LCA_DISK_FORMAT");

        Map<String, byte[]> unrelatedLog = compileClasses(tempDir, "unrelated_mca_log", Map.of(
                "sample.ConfigReader",
                "package sample;\n"
                        + "import java.io.File;\n"
                        + "import java.io.RandomAccessFile;\n"
                        + "public final class ConfigReader {\n"
                        + "  public RandomAccessFile openConfig(File dir) throws Exception {\n"
                        + "    String note = \"Skipping legacy .mca region/ backup\";\n"
                        + "    if (note.isEmpty()) throw new IllegalStateException();\n"
                        + "    return new RandomAccessFile(new File(dir, \"config.yml\"), \"r\");\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport logReport = CompatStaticAnalyzer.analyzeClassBytes(
                "unrelated-mca-log.jar", true, unrelatedLog);
        assertNotEquals(CompatTier.COMPAT_REJECTED_UNSAFE, logReport.compatTier());
        assertFalse(logReport.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_DISK_FORMAT),
                "Unrelated .mca string literal not flowing into file-open sink must not trigger DEVIATION_LCA_DISK_FORMAT");
    }

    @Test
    void interproceduralSsaDetectsSplitClassMcaReadersGuidesOperatorsAndRespectsLcaAdapters(@TempDir Path tempDir)
            throws Exception {
        // 1. Split-class return -> constructor param -> instance field -> getter -> RandomAccessFile (Pl3xMap shape)
        Map<String, byte[]> pl3xShape = compileClasses(tempDir, "split_pl3x_mca", Map.of(
                "sample.WorldPaths",
                "package sample;\n"
                        + "import java.nio.file.Path;\n"
                        + "public final class WorldPaths {\n"
                        + "  private final Path regionDir;\n"
                        + "  public WorldPaths(Path regionDir) { this.regionDir = regionDir; }\n"
                        + "  public Path getMcaFile(int rx, int rz) {\n"
                        + "    return regionDir.resolve(\"r.\" + rx + \".\" + rz + \".mca\");\n"
                        + "  }\n"
                        + "  public RegionHandle loadRegion(int rx, int rz) {\n"
                        + "    return new RegionHandle(getMcaFile(rx, rz));\n"
                        + "  }\n"
                        + "}\n",
                "sample.RegionHandle",
                "package sample;\n"
                        + "import java.io.File;\n"
                        + "import java.io.RandomAccessFile;\n"
                        + "import java.nio.file.Path;\n"
                        + "public final class RegionHandle {\n"
                        + "  private final File regionFile;\n"
                        + "  public RegionHandle(Path p) { this.regionFile = p.toFile(); }\n"
                        + "  public File getRegionFile() { return this.regionFile; }\n"
                        + "  public long readHeader() throws Exception {\n"
                        + "    try (RandomAccessFile raf = new RandomAccessFile(getRegionFile(), \"r\")) {\n"
                        + "      return raf.length();\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport pl3xReport = CompatStaticAnalyzer.analyzeClassBytes(
                "split-pl3x-mca.jar", true, pl3xShape);
        assertEquals(CompatTier.COMPAT_ESCALATED_WARN, pl3xReport.compatTier(),
                "Split-class read-only return->field->RandomAccessFile(\"r\") .mca reader must classify as COMPAT_ESCALATED_WARN: "
                        + pl3xReport.diagnostics());
        assertTrue(pl3xReport.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_READ_ONLY_MCA));
        String guidance = CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_DISK_FORMAT.recommendedAlternative();
        assertTrue(guidance.contains("PaperChunkDataReadSpi") && guidance.contains("LeafMap") && guidance.contains(".lca"),
                "DEVIATION_LCA_DISK_FORMAT guidance must direct operators to PaperChunkDataReadSpi / LeafMap / .lca adapters: " + guidance);
        String readOnlyGuidance = CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_READ_ONLY_MCA.recommendedAlternative();
        assertTrue(readOnlyGuidance.contains("PaperChunkDataReadSpi") && readOnlyGuidance.contains("LeafMap") && readOnlyGuidance.contains(".lca"),
                "DEVIATION_LCA_READ_ONLY_MCA guidance must reference PaperChunkDataReadSpi / LeafMap / .lca: " + readOnlyGuidance);

        // 2. Split-class SAM/method-reference factory -> instance field -> FileChannel#open (BlueMap shape)
        Map<String, byte[]> bluemapShape = compileClasses(tempDir, "split_bluemap_mca", Map.of(
                "sample.RegionType",
                "package sample;\n"
                        + "import java.nio.file.Path;\n"
                        + "public interface RegionType {\n"
                        + "  @FunctionalInterface interface Factory { McaDiskRegion create(Path file); }\n"
                        + "  @FunctionalInterface interface NameFn { String fileName(int rx, int rz); }\n"
                        + "  RegionType MCA = new Impl(McaDiskRegion::new, McaDiskRegion::regionFileName);\n"
                        + "  McaDiskRegion createRegion(Path file);\n"
                        + "  String getRegionFileName(int rx, int rz);\n"
                        + "  default McaDiskRegion loadRegion(Path regionFolder, int rx, int rz) {\n"
                        + "    return createRegion(regionFolder.resolve(getRegionFileName(rx, rz)));\n"
                        + "  }\n"
                        + "  final class Impl implements RegionType {\n"
                        + "    private final Factory factory;\n"
                        + "    private final NameFn nameFn;\n"
                        + "    Impl(Factory f, NameFn n) { this.factory = f; this.nameFn = n; }\n"
                        + "    @Override public McaDiskRegion createRegion(Path file) { return factory.create(file); }\n"
                        + "    @Override public String getRegionFileName(int rx, int rz) { return nameFn.fileName(rx, rz); }\n"
                        + "  }\n"
                        + "}\n",
                "sample.McaDiskRegion",
                "package sample;\n"
                        + "import java.nio.channels.FileChannel;\n"
                        + "import java.nio.file.Path;\n"
                        + "import java.nio.file.StandardOpenOption;\n"
                        + "public final class McaDiskRegion {\n"
                        + "  private final Path regionFile;\n"
                        + "  public McaDiskRegion(Path regionFile) { this.regionFile = regionFile; }\n"
                        + "  public static String regionFileName(int rx, int rz) { return \"r.\" + rx + \".\" + rz + \".mca\"; }\n"
                        + "  public long openAndSize() throws Exception {\n"
                        + "    try (FileChannel ch = FileChannel.open(this.regionFile, StandardOpenOption.READ)) {\n"
                        + "      return ch.size();\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport bluemapReport = CompatStaticAnalyzer.analyzeClassBytes(
                "split-bluemap-mca.jar", true, bluemapShape);
        assertEquals(CompatTier.COMPAT_ESCALATED_WARN, bluemapReport.compatTier(),
                "Split-class read-only method-reference factory .mca reader must classify as COMPAT_ESCALATED_WARN: "
                        + bluemapReport.diagnostics());
        assertTrue(bluemapReport.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_READ_ONLY_MCA));

        // 3. Split-class constructor delegation chain -> FileChannel#open (Chunky shape)
        Map<String, byte[]> chunkyShape = compileClasses(tempDir, "split_chunky_mca", Map.of(
                "sample.StatusReader",
                "package sample;\n"
                        + "import java.nio.file.Path;\n"
                        + "public final class StatusReader {\n"
                        + "  public RegionReader open(Path dir, int rx, int rz) throws Exception {\n"
                        + "    return new RegionReader(dir.resolve(String.format(\"r.%d.%d.mca\", rx, rz)).toFile());\n"
                        + "  }\n"
                        + "}\n",
                "sample.RegionReader",
                "package sample;\n"
                        + "import java.io.File;\n"
                        + "import java.nio.channels.FileChannel;\n"
                        + "import java.nio.file.StandardOpenOption;\n"
                        + "public final class RegionReader {\n"
                        + "  public RegionReader(File file) throws Exception { this(file, true); }\n"
                        + "  public RegionReader(File file, boolean readOnly) throws Exception {\n"
                        + "    try (FileChannel ch = FileChannel.open(file.toPath(), StandardOpenOption.READ)) {\n"
                        + "      ch.size();\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport chunkyReport = CompatStaticAnalyzer.analyzeClassBytes(
                "split-chunky-mca.jar", true, chunkyShape);
        assertEquals(CompatTier.COMPAT_ESCALATED_WARN, chunkyReport.compatTier(),
                "Split-class read-only constructor-delegation .mca reader must classify as COMPAT_ESCALATED_WARN: "
                        + chunkyReport.diagnostics());
        assertTrue(chunkyReport.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_READ_ONLY_MCA));

        // 3b. Split-class write-mode FileChannel#open(WRITE) -> hard-reject DEVIATION_LCA_DISK_FORMAT
        Map<String, byte[]> writeChannelShape = compileClasses(tempDir, "split_write_channel_mca", Map.of(
                "sample.WritePaths",
                "package sample;\n"
                        + "import java.nio.file.Path;\n"
                        + "public final class WritePaths {\n"
                        + "  public Path regionFile(Path dir, int rx, int rz) { return dir.resolve(\"r.\" + rx + \".\" + rz + \".mca\"); }\n"
                        + "}\n",
                "sample.WriteChannelOpener",
                "package sample;\n"
                        + "import java.nio.channels.FileChannel;\n"
                        + "import java.nio.file.Path;\n"
                        + "import java.nio.file.StandardOpenOption;\n"
                        + "public final class WriteChannelOpener {\n"
                        + "  public long openRw(WritePaths wp, Path dir, int rx, int rz) throws Exception {\n"
                        + "    try (FileChannel ch = FileChannel.open(wp.regionFile(dir, rx, rz), StandardOpenOption.READ, StandardOpenOption.WRITE)) {\n"
                        + "      return ch.size();\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport writeChannelReport = CompatStaticAnalyzer.analyzeClassBytes(
                "split-write-channel-mca.jar", true, writeChannelShape);
        assertEquals(CompatTier.COMPAT_REJECTED_UNSAFE, writeChannelReport.compatTier(),
                "Split-class FileChannel#open(WRITE) .mca mutator must hard-reject: " + writeChannelReport.diagnostics());
        assertTrue(writeChannelReport.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_DISK_FORMAT));

        // 4. Negative: split-class non-.mca file reader with unrelated .mca log AND polymorphic JDK Function/Supplier
        //    lambda mentioning .mca in another class must NOT leak across java/util/function/* SAM interfaces
        Map<String, byte[]> cleanSplit = compileClasses(tempDir, "split_clean_io", Map.of(
                "sample.ConfigPaths",
                "package sample;\n"
                        + "import java.nio.file.Path;\n"
                        + "import java.util.function.Function;\n"
                        + "import java.util.function.Supplier;\n"
                        + "public final class ConfigPaths {\n"
                        + "  public Path dataFile(Path dir) {\n"
                        + "    Function<Path, Path> fn = p -> p.resolve(\"storage.bin\");\n"
                        + "    return fn.apply(dir);\n"
                        + "  }\n"
                        + "  public String helpText() {\n"
                        + "    Supplier<String> mcaNote = () -> \"Legacy region/r.0.0.mca files are ignored\";\n"
                        + "    Function<String, String> fmt = s -> s + \".mca\";\n"
                        + "    return fmt.apply(mcaNote.get());\n"
                        + "  }\n"
                        + "}\n",
                "sample.ConfigStore",
                "package sample;\n"
                        + "import java.nio.channels.FileChannel;\n"
                        + "import java.nio.file.Path;\n"
                        + "import java.nio.file.StandardOpenOption;\n"
                        + "import java.util.function.Supplier;\n"
                        + "public final class ConfigStore {\n"
                        + "  private final Path storePath;\n"
                        + "  public ConfigStore(ConfigPaths paths, Path dir) {\n"
                        + "    Supplier<Path> s = () -> paths.dataFile(dir);\n"
                        + "    this.storePath = s.get();\n"
                        + "  }\n"
                        + "  public long size() throws Exception {\n"
                        + "    try (FileChannel ch = FileChannel.open(this.storePath, StandardOpenOption.READ)) { return ch.size(); }\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport cleanSplitReport = CompatStaticAnalyzer.analyzeClassBytes(
                "split-clean-io.jar", true, cleanSplit);
        assertNotEquals(CompatTier.COMPAT_REJECTED_UNSAFE, cleanSplitReport.compatTier(),
                "Clean split-class non-.mca FileChannel reader must not false-positive: " + cleanSplitReport.diagnostics());
        assertFalse(cleanSplitReport.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_DISK_FORMAT));

        // 5. Hybrid plugin shipping PaperChunkDataReadSpi adapter alongside legacy .mca fallback must NOT hard-reject
        Map<String, byte[]> hybridSpi = compileClasses(tempDir, "hybrid_spi_mca", Map.of(
                "io.papermc.paper.spi.PaperChunkDataReadSpi",
                "package io.papermc.paper.spi;\n"
                        + "public final class PaperChunkDataReadSpi {\n"
                        + "  public static Object get() { return null; }\n"
                        + "}\n",
                "sample.HybridMapReader",
                "package sample;\n"
                        + "import io.papermc.paper.spi.PaperChunkDataReadSpi;\n"
                        + "import java.io.File;\n"
                        + "import java.io.RandomAccessFile;\n"
                        + "public final class HybridMapReader {\n"
                        + "  public long read(File worldDir, int rx, int rz) throws Exception {\n"
                        + "    if (PaperChunkDataReadSpi.get() != null) { return 0L; }\n"
                        + "    File f = new File(worldDir, \"region/r.\" + rx + \".\" + rz + \".mca\");\n"
                        + "    try (RandomAccessFile raf = new RandomAccessFile(f, \"r\")) { return raf.length(); }\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport hybridReport = CompatStaticAnalyzer.analyzeClassBytes(
                "hybrid-spi-mca.jar", true, hybridSpi);
        assertNotEquals(CompatTier.COMPAT_REJECTED_UNSAFE, hybridReport.compatTier(),
                "Plugin integrating PaperChunkDataReadSpi alongside .mca fallback must not hard-reject: "
                        + hybridReport.diagnostics());
        assertFalse(hybridReport.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_DISK_FORMAT));
    }

    @Test
    void structuralInvariantsForReflectionOverloadsCrossRegionSsaCallerLocksAndPrivateMaps(@TempDir Path tempDir)
            throws Exception {
        // 1. Generic words ("data", "sections", "states", "memories") on a plugin DTO produce ZERO DEVIATION_* findings,
        //    while dynamic reflection on a protected server receiver hard-rejects even with a non-constant field name.
        Map<String, byte[]> dtoReflection = compileClasses(tempDir, "dto_reflection", Map.of(
                "sample.MyDto",
                "package sample; public final class MyDto { public String id; public String data; }\n",
                "sample.CleanPlugin",
                "package sample;\n"
                        + "import java.util.HashMap;\n"
                        + "public final class CleanPlugin {\n"
                        + "  private final HashMap<String, String> localOnly = new HashMap<>();\n"
                        + "  public Object readDto(MyDto dto) throws Exception {\n"
                        + "    String k1 = \"data\"; String k2 = \"sections\"; String k3 = \"states\"; String k4 = \"memories\";\n"
                        + "    localOnly.put(k1 + k2 + k3 + k4, \"ok\");\n"
                        + "    return MyDto.class.getDeclaredField(\"id\").get(dto);\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport dtoReport = CompatStaticAnalyzer.analyzeClassBytes(
                "dto-reflection.jar", false, dtoReflection);
        assertTrue(dtoReport.deviationCodes().isEmpty(),
                "Generic words + non-server DTO reflection must produce zero DEVIATION_* findings: " + dtoReport.deviationCodes());
        assertTrue(dtoReport.escalatedCollectionFields().isEmpty(),
                "Private single-method instance-local HashMap must not inflate escalatedCollectionFields: "
                        + dtoReport.escalatedCollectionFields());

        Map<String, byte[]> dynamicServerReflect = compileClasses(tempDir, "dyn_server_reflect", Map.of(
                "net.minecraft.world.level.chunk.PalettedContainer",
                "package net.minecraft.world.level.chunk; public final class PalettedContainer { public Object data; }\n",
                "sample.DynamicServerReflect",
                "package sample;\n"
                        + "import net.minecraft.world.level.chunk.PalettedContainer;\n"
                        + "public final class DynamicServerReflect {\n"
                        + "  public Object poke(PalettedContainer pc, String dynamicFieldName) throws Exception {\n"
                        + "    return pc.getClass().getDeclaredField(dynamicFieldName).get(pc);\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport dynReport = CompatStaticAnalyzer.analyzeClassBytes(
                "dyn-server-reflect.jar", true, dynamicServerReflect);
        assertEquals(CompatTier.COMPAT_REJECTED_UNSAFE, dynReport.compatTier(),
                "Dynamic reflection on proven protected server receiver must hard-reject");
        assertTrue(dynReport.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_SPARSE_LCA_RESIDENCY));

        // 2. Descriptor-exact overload disambiguation + SSA cross-region separation + caller lock propagation!
        MethodOwnershipSummary safeOverload = new MethodOwnershipSummary(
                "org/bukkit/Server", "bar", "(Ljava/lang/String;)V",
                ThreadDomain.ANY, List.of(ObjectOwnership.UNKNOWN),
                ObjectOwnership.UNKNOWN, BridgeStatus.NONE, Set.of(), false, false, "ov-safe");
        MethodOwnershipSummary unsafeOverload = new MethodOwnershipSummary(
                "org/bukkit/Server", "bar", "(Lorg/bukkit/World;II)V",
                ThreadDomain.REGION_TICK, List.of(ObjectOwnership.OWNED_CURRENT_REGION, ObjectOwnership.UNKNOWN, ObjectOwnership.UNKNOWN),
                ObjectOwnership.UNKNOWN, BridgeStatus.NONE, Set.of(), true, true, "ov-unsafe");
        MethodOwnershipSummary bukkitGetPlayer = new MethodOwnershipSummary(
                "org/bukkit/Bukkit", "getPlayer", "(Ljava/lang/String;)Lorg/bukkit/entity/Player;",
                ThreadDomain.ANY, List.of(ObjectOwnership.UNKNOWN),
                ObjectOwnership.FOREIGN_OR_ANY_REGION, BridgeStatus.NONE, Set.of(), false, false, "ov-gp");
        MethodOwnershipSummary blockSetType = new MethodOwnershipSummary(
                "org/bukkit/block/Block", "setType", "(Ljava/lang/String;)V",
                ThreadDomain.REGION_TICK, List.of(ObjectOwnership.OWNED_CURRENT_REGION),
                ObjectOwnership.UNKNOWN, BridgeStatus.NONE, Set.of(), true, true, "ov-bst");

        ServerOwnershipSnapshot snapshot = new ServerOwnershipSnapshot(
                ServerOwnershipSnapshot.SCHEMA_VERSION, true, 1L, "test-exact",
                Map.of(
                        "org/bukkit/Server", new ClassOwnershipEntry("org/bukkit/Server", "s1", null, List.of(), List.of(safeOverload, unsafeOverload)),
                        "org/bukkit/Bukkit", new ClassOwnershipEntry("org/bukkit/Bukkit", "s2", null, List.of(), List.of(bukkitGetPlayer)),
                        "org/bukkit/block/Block", new ClassOwnershipEntry("org/bukkit/block/Block", "s3", null, List.of(), List.of(blockSetType))
                ),
                List.of(), Map.of());

        Map<String, byte[]> exactClasses = compileClasses(tempDir, "exact_ownership", Map.of(
                "org.bukkit.World", "package org.bukkit; public interface World {}\n",
                "org.bukkit.entity.Player", "package org.bukkit.entity; public interface Player { org.bukkit.block.Block getBlock(); }\n",
                "org.bukkit.block.Block", "package org.bukkit.block; public interface Block { void setType(String m); }\n",
                "org.bukkit.Server", "package org.bukkit; public interface Server { void bar(String s); void bar(World w, int x, int z); }\n",
                "org.bukkit.Bukkit", "package org.bukkit; public final class Bukkit { public static org.bukkit.entity.Player getPlayer(String n) { return null; } }\n",
                "org.bukkit.command.CommandExecutor", "package org.bukkit.command; public interface CommandExecutor { boolean onCommand(Object s, Object c, String l, String[] a); }\n",
                "sample.ExactPlugin",
                "package sample;\n"
                        + "import java.util.HashMap;\n"
                        + "import java.util.concurrent.CompletableFuture;\n"
                        + "import org.bukkit.Bukkit;\n"
                        + "import org.bukkit.Server;\n"
                        + "import org.bukkit.block.Block;\n"
                        + "import org.bukkit.command.CommandExecutor;\n"
                        + "import org.bukkit.entity.Player;\n"
                        + "public final class ExactPlugin implements CommandExecutor {\n"
                        + "  private static final HashMap<String, String> LOCKED_CACHE = new HashMap<>();\n"
                        + "  private Server server;\n"
                        + "  private Block localEventBlock;\n"
                        + "  @Override public boolean onCommand(Object s, Object c, String l, String[] a) {\n"
                        + "    // Safe overload Server#bar(String) called from async must NOT inherit REGION_TICK from Server#bar(World,int,int)\n"
                        + "    CompletableFuture.runAsync(() -> server.bar(\"ok\"));\n"
                        + "    // Foreign lookup + mutation on UNRELATED locally owned block must NOT fire OWNERSHIP_CROSS_REGION_CALL\n"
                        + "    Player foreign = Bukkit.getPlayer(\"other\");\n"
                        + "    if (foreign != null) { localEventBlock.setType(\"STONE\"); }\n"
                        + "    // Caller holds monitor lock when delegating to helper that mutates static HashMap\n"
                        + "    synchronized (LOCKED_CACHE) { putLocked(\"k\", \"v\"); }\n"
                        + "    return true;\n"
                        + "  }\n"
                        + "  private void putLocked(String k, String v) { LOCKED_CACHE.put(k, v); }\n"
                        + "}\n"
        ));

        Path exactJar = writePluginJar(tempDir.resolve("exact-ownership.jar"),
                "name: ExactPlugin\nversion: 1.0\nmain: sample.ExactPlugin\nfolia-supported: true\n", exactClasses);
        CompatStaticAnalysisReport exactReport = CompatStaticAnalyzer.analyzeJar(exactJar, snapshot);
        assertFalse(exactReport.ownershipDiagnostics().stream()
                        .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_OFF_THREAD_CALL.equals(d.code())),
                "Safe overload Server#bar(String) must not inherit REGION_TICK from Server#bar(World,int,int): "
                        + exactReport.ownershipDiagnostics());
        assertFalse(exactReport.ownershipDiagnostics().stream()
                        .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_CROSS_REGION_CALL.equals(d.code())),
                "Mutating unrelated localEventBlock after Bukkit#getPlayer must not fire OWNERSHIP_CROSS_REGION_CALL: "
                        + exactReport.ownershipDiagnostics());
        assertFalse(exactReport.ownershipDiagnostics().stream()
                        .anyMatch(d -> CompatStaticAnalyzer.CODE_OWNERSHIP_UNSAFE_SHARED_STATE.equals(d.code())),
                "Caller-synchronized delegation to putLocked must propagate activeLocks and suppress OWNERSHIP_UNSAFE_SHARED_STATE: "
                        + exactReport.ownershipDiagnostics());
    }

    @Test
    void sequentialSnapshotInputStreamAndNonDeviationNmsReflectionDoNotHardReject(
            @TempDir Path tempDir
    ) throws Exception {
        // 1. Offline backup snapshot reader using Files.newInputStream with .mca/.mcr fallback (WorldEdit FolderSnapshot shape)
        //    must NOT hard-reject as DEVIATION_LCA_DISK_FORMAT.
        Map<String, byte[]> snapshotClasses = compileClasses(tempDir, "snapshot_stream", Map.of(
                "sample.BackupSnapshotReader",
                "package sample;\n"
                        + "import java.io.InputStream;\n"
                        + "import java.nio.file.Files;\n"
                        + "import java.nio.file.Path;\n"
                        + "public final class BackupSnapshotReader {\n"
                        + "  public InputStream readBackup(Path dir) throws Exception {\n"
                        + "    Path p = dir.resolve(\"r.0.0.mca\");\n"
                        + "    if (!Files.exists(p)) {\n"
                        + "      p = p.resolveSibling(p.getFileName().toString().replace(\".mca\", \".mcr\"));\n"
                        + "    }\n"
                        + "    return Files.newInputStream(p);\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport snapshotReport = CompatStaticAnalyzer.analyzeClassBytes(
                "backup-snapshot.jar", true, snapshotClasses);
        assertNotEquals(CompatTier.COMPAT_REJECTED_UNSAFE, snapshotReport.compatTier(),
                "Files#newInputStream on offline backup snapshot path must not hard-reject: "
                        + snapshotReport.diagnostics());
        assertFalse(snapshotReport.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_DISK_FORMAT));

        // 2. Standard reflection on non-deviation Mojang/CraftBukkit classes and public Folia scheduler API
        //    must NOT hard-reject as COMPAT_UNSAFE_MEMORY; non-Folia plugins route to COMPAT_INTAKE_REWRITTEN.
        Map<String, byte[]> nonDeviationReflect = compileClasses(tempDir, "non_dev_reflect", Map.of(
                "net.minecraft.server.MinecraftServer",
                "package net.minecraft.server; public final class MinecraftServer { public long nextTickTime; }\n",
                "io.papermc.paper.threadedregions.scheduler.GlobalRegionScheduler",
                "package io.papermc.paper.threadedregions.scheduler; public interface GlobalRegionScheduler { void execute(Object plugin, Runnable r); }\n",
                "sample.StandardNmsReflector",
                "package sample;\n"
                        + "import io.papermc.paper.threadedregions.scheduler.GlobalRegionScheduler;\n"
                        + "import net.minecraft.server.MinecraftServer;\n"
                        + "public final class StandardNmsReflector {\n"
                        + "  public Object inspect() throws Exception {\n"
                        + "    Object f = MinecraftServer.class.getDeclaredField(\"nextTickTime\");\n"
                        + "    Object m = GlobalRegionScheduler.class.getMethod(\"execute\", Object.class, Runnable.class);\n"
                        + "    return f != null ? f : m;\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport nmsReflectReport = CompatStaticAnalyzer.analyzeClassBytes(
                "std-nms-reflect.jar", false, nonDeviationReflect);
        assertEquals(CompatTier.COMPAT_INTAKE_REWRITTEN, nmsReflectReport.compatTier(),
                "Non-deviation NMS + public Folia scheduler reflection should route to COMPAT_INTAKE_REWRITTEN: "
                        + nmsReflectReport.diagnostics());
        assertFalse(nmsReflectReport.usesUnsafeOrJni());
        assertTrue(nmsReflectReport.diagnostics().stream().noneMatch(d -> "CRITICAL".equals(d.severity())));
    }

    @Test
    void pluginPrivateSubdirectoryMcaSidecarDoesNotTriggerDeviationLcaDiskFormat(@TempDir Path tempDir) throws Exception {
        Map<String, byte[]> sidecarClasses = compileClasses(tempDir, "plugin_sidecar_mca", Map.of(
                "sample.SidecarStorageAdaptor",
                "package sample;\n"
                        + "import java.nio.file.Path;\n"
                        + "public final class SidecarStorageAdaptor {\n"
                        + "  public SidecarRegionStorage adapt(Path worldDir) {\n"
                        + "    return new SidecarRegionStorage(worldDir.resolve(\"craftengine\"));\n"
                        + "  }\n"
                        + "}\n",
                "sample.SidecarRegionStorage",
                "package sample;\n"
                        + "import java.nio.file.Path;\n"
                        + "public final class SidecarRegionStorage {\n"
                        + "  private final Path dir;\n"
                        + "  public SidecarRegionStorage(Path dir) { this.dir = dir; }\n"
                        + "  public SidecarRegionFile openRegion(int rx, int rz) throws Exception {\n"
                        + "    return new SidecarRegionFile(this.dir.resolve(\"r.\" + rx + \".\" + rz + \".mca\"));\n"
                        + "  }\n"
                        + "}\n",
                "sample.SidecarRegionFile",
                "package sample;\n"
                        + "import java.nio.channels.FileChannel;\n"
                        + "import java.nio.file.Path;\n"
                        + "import java.nio.file.StandardOpenOption;\n"
                        + "public final class SidecarRegionFile {\n"
                        + "  public SidecarRegionFile(Path file) throws Exception {\n"
                        + "    try (FileChannel ch = FileChannel.open(file, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE)) {\n"
                        + "      ch.size();\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport report = CompatStaticAnalyzer.analyzeClassBytes(
                "craftengine-sidecar.jar", true, sidecarClasses);
        assertNotEquals(CompatTier.COMPAT_REJECTED_UNSAFE, report.compatTier(),
                "Plugin-private subdirectory .mca sidecar must not hard-reject: " + report.diagnostics());
        assertFalse(report.deviationCodes().contains(CompatStaticAnalysisReport.DeviationCode.DEVIATION_LCA_DISK_FORMAT),
                "Plugin-private sidecar .mca outside world/region/ must not emit DEVIATION_LCA_DISK_FORMAT");
        assertTrue(report.diagnostics().stream().anyMatch(d -> "COMPAT_PLUGIN_SIDECAR_MCA".equals(d.code())),
                "Expected INFO COMPAT_PLUGIN_SIDECAR_MCA diagnostic: " + report.diagnostics());
    }

    @Test
    void directLevelChunkGetSectionsEmitsSparseLcaEagerMaterializationWarning(@TempDir Path tempDir) throws Exception {
        Map<String, byte[]> classes = compileClasses(tempDir, "sparse_lca_sections", Map.of(
                "net.minecraft.world.level.chunk.LevelChunkSection",
                "package net.minecraft.world.level.chunk;\n"
                        + "public final class LevelChunkSection {}\n",
                "net.minecraft.world.level.chunk.ChunkAccess",
                "package net.minecraft.world.level.chunk;\n"
                        + "public class ChunkAccess {\n"
                        + "  public LevelChunkSection[] getSections() { return new LevelChunkSection[0]; }\n"
                        + "}\n",
                "net.minecraft.world.level.chunk.LevelChunk",
                "package net.minecraft.world.level.chunk;\n"
                        + "public final class LevelChunk extends ChunkAccess {}\n",
                "sample.WorldAdapterSample",
                "package sample;\n"
                        + "import net.minecraft.world.level.chunk.LevelChunk;\n"
                        + "import net.minecraft.world.level.chunk.LevelChunkSection;\n"
                        + "public final class WorldAdapterSample {\n"
                        + "  public int countSections(LevelChunk chunk) {\n"
                        + "    LevelChunkSection[] sections = chunk.getSections();\n"
                        + "    return sections == null ? 0 : sections.length;\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport report = CompatStaticAnalyzer.analyzeClassBytes(
                "world-adapter.jar", true, classes);
        assertNotEquals(CompatTier.COMPAT_REJECTED_UNSAFE, report.compatTier(),
                "Direct LevelChunk#getSections() must warn rather than hard-reject: " + report.diagnostics());
        assertTrue(report.diagnostics().stream().anyMatch(d ->
                        CompatStaticAnalyzer.CODE_SPARSE_LCA_EAGER_MATERIALIZATION.equals(d.code())
                                && "WARNING".equals(d.severity())),
                "Expected WARNING SPARSE_LCA_EAGER_MATERIALIZATION diagnostic: " + report.diagnostics());
    }

    private static Path writePluginJar(
            Path jarPath,
            String pluginYmlContent,
            Map<String, byte[]> classBytesByRelPath
    ) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(jarPath))) {
            zos.putNextEntry(new ZipEntry("plugin.yml"));
            zos.write(pluginYmlContent.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            for (Map.Entry<String, byte[]> entry : classBytesByRelPath.entrySet()) {
                // Only package sample/* plugin classes (not stub org/bukkit/* classes)
                if (!entry.getKey().startsWith("sample/")) {
                    continue;
                }
                zos.putNextEntry(new ZipEntry(entry.getKey()));
                zos.write(entry.getValue());
                zos.closeEntry();
            }
        }
        return jarPath;
    }
}
