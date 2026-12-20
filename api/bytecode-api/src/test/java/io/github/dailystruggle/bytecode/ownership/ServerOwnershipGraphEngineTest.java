package io.github.dailystruggle.bytecode.ownership;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.BridgeStatus;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.ObjectOwnership;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.SafetyDischargeKind;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.ThreadDomain;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipGraphEngine.ScanResult;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.MethodOwnershipSummary;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.OwnershipFinding;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.AnalysisBudget;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Gate 1 tests for {@link ServerOwnershipGraphEngine}, {@link OwnershipLattice},
 * {@link ServerOwnershipSnapshotCodec}, and {@link ServerOwnershipCli}.
 *
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @governedBy ADR-126
 * @trace REQ-OWN-001
 * @trace REQ-OWN-002
 * @trace REQ-OWN-003
 * @trace REQ-OWN-004
 */
@DisplayName("bytecode-api: 4-D Server Ownership Graph Engine & Codec")
class ServerOwnershipGraphEngineTest {

    @TempDir
    Path tempDir;

    @Test
    @DisplayName("S1: Discharges all valid thread-safe practices before reporting (zero false positives)")
    void dischargesThreadSafePracticesWithZeroFindings() throws Exception {
        Map<String, byte[]> classes = compileFixtures(Map.of(
                "stub/TickThread.java", """
                        package stub;
                        public final class TickThread {
                            public static boolean isTickThreadFor(Object level, Object pos) { return true; }
                        }
                        """,
                "stub/RegionLocal.java", """
                        package stub;
                        public final class RegionLocal<T> {
                            private T value;
                            public T get() { return value; }
                            public void set(T v) { value = v; }
                        }
                        """,
                "stub/ServerboundSafePacket.java", """
                        package stub;
                        public final class ServerboundSafePacket {
                            public Object pos() { return new Object(); }
                        }
                        """,
                "stub/Level.java", """
                        package stub;
                        public class Level {
                            public Object getBlockEntity(Object pos) { return null; }
                        }
                        """,
                "fixture/SafePracticesFixture.java", """
                        package fixture;
                        import java.util.Collections;
                        import java.util.HashMap;
                        import java.util.Map;
                        import java.util.WeakHashMap;
                        import java.util.concurrent.ConcurrentHashMap;
                        import java.util.concurrent.atomic.AtomicInteger;
                        import stub.Level;
                        import stub.RegionLocal;
                        import stub.ServerboundSafePacket;
                        import stub.TickThread;

                        public class SafePracticesFixture {
                            private static final String IMMUTABLE_NAME = "goldleaf";
                            private static final ConcurrentHashMap<String, String> SAFE_MAP = new ConcurrentHashMap<>();
                            private static final AtomicInteger SAFE_COUNTER = new AtomicInteger();
                            private static final Map<String, Object> SYNC_WRAPPED =
                                    Collections.synchronizedMap(new WeakHashMap<>());
                            private static final RegionLocal<Object> REGION_LOCAL = new RegionLocal<>();
                            private static final Object STATIC_LOCK = new Object();
                            private static int lockedValue;
                            private static volatile int volatileLockedValue;
                            private static int lifecycleOnlyValue;

                            static {
                                lifecycleOnlyValue = 42;
                            }

                            public void tickSafe(Level level, ServerboundSafePacket packet) {
                                SAFE_MAP.put(IMMUTABLE_NAME, "ok");
                                SAFE_COUNTER.incrementAndGet();
                                SYNC_WRAPPED.put("k", "v");
                                REGION_LOCAL.set(IMMUTABLE_NAME);
                                synchronized (STATIC_LOCK) {
                                    lockedValue++;
                                    volatileLockedValue++;
                                }
                                Object pos = packet.pos();
                                if (TickThread.isTickThreadFor(level, pos)) {
                                    level.getBlockEntity(pos);
                                }
                            }

                            public int tickReadSafe() {
                                int a;
                                synchronized (STATIC_LOCK) {
                                    a = lockedValue;
                                }
                                return a + volatileLockedValue + lifecycleOnlyValue;
                            }
                        }
                        """
        ));

        ScanResult result = ServerOwnershipGraphEngine.scanBytes(classes, null, AnalysisBudget.DEFAULT, "test");
        assertEquals(0, result.snapshot().findings().size(),
                "Thread-safe practices must produce 0 findings, got: " + result.snapshot().findings());

        MethodOwnershipSummary tickSafe = result.snapshot().findMethod(
                "fixture/SafePracticesFixture",
                "tickSafe",
                "(Lstub/Level;Lstub/ServerboundSafePacket;)V");
        assertNotNull(tickSafe);
        assertTrue(tickSafe.discharges().contains(SafetyDischargeKind.THREAD_SAFE_TYPE),
                "Expected THREAD_SAFE_TYPE discharge: " + tickSafe.discharges());
        assertTrue(tickSafe.discharges().contains(SafetyDischargeKind.QSBR_OR_REGION_LOCAL),
                "Expected QSBR_OR_REGION_LOCAL discharge: " + tickSafe.discharges());
        assertTrue(tickSafe.discharges().contains(SafetyDischargeKind.LOCK_GUARDED),
                "Expected LOCK_GUARDED discharge: " + tickSafe.discharges());
        assertTrue(tickSafe.discharges().contains(SafetyDischargeKind.REGION_GUARD_DOMINATED),
                "Expected REGION_GUARD_DOMINATED discharge: " + tickSafe.discharges());
    }

    @Test
    @DisplayName("S2 & S3: Detects HIGH cross-region packet write, world-mismatch goal, off-thread call, and HYGIENE static HashMap")
    void detectsRealServerOwnershipPatternsAndStratifiesTiers() throws Exception {
        Map<String, byte[]> classes = compileFixtures(Map.ofEntries(
                Map.entry("stub/TickThread.java", """
                        package stub;
                        public final class TickThread {
                            public static boolean isTickThreadFor(Object level, Object pos) { return true; }
                        }
                        """),
                Map.entry("stub/BlockPos.java", """
                        package stub;
                        public final class BlockPos {}
                        """),
                Map.entry("stub/Level.java", """
                        package stub;
                        public class Level {
                            public long getRedstoneGameTime() { return 0L; }
                            public Object getBlockEntity(BlockPos pos) { return null; }
                        }
                        """),
                Map.entry("stub/LivingEntity.java", """
                        package stub;
                        public class LivingEntity {
                            private final Level lvl = new Level();
                            public Level level() { return lvl; }
                            public Object getLastDamageSource(int timeout) {
                                return lvl.getRedstoneGameTime();
                            }
                        }
                        """),
                Map.entry("stub/EntityReference.java", """
                        package stub;
                        public final class EntityReference {
                            public static LivingEntity getEntity(Object ref, Level level) { return null; }
                        }
                        """),
                Map.entry("stub/Goal.java", """
                        package stub;
                        public abstract class Goal {
                            public abstract boolean canUse();
                        }
                        """),
                Map.entry("fixture/OwnerHurtByTargetGoal.java", """
                        package fixture;
                        import stub.EntityReference;
                        import stub.Goal;
                        import stub.Level;
                        import stub.LivingEntity;

                        public class OwnerHurtByTargetGoal extends Goal {
                            private final Level level = new Level();
                            private final Object ref = new Object();

                            @Override
                            public boolean canUse() {
                                LivingEntity owner = EntityReference.getEntity(this.ref, this.level);
                                if (owner == null) {
                                    return false;
                                }
                                return owner.getLastDamageSource(100) != null;
                            }
                        }
                        """),
                Map.entry("stub/ServerboundSignUpdatePacket.java", """
                        package stub;
                        public final class ServerboundSignUpdatePacket {
                            public BlockPos pos() { return new BlockPos(); }
                            public BlockPos altPos() { return new BlockPos(); }
                        }
                        """),
                Map.entry("fixture/ServerGamePacketListenerImpl.java", """
                        package fixture;
                        import stub.BlockPos;
                        import stub.Level;
                        import stub.ServerboundSignUpdatePacket;
                        import stub.TickThread;

                        public class ServerGamePacketListenerImpl {
                            private final Level level = new Level();

                            public void updateSignText(ServerboundSignUpdatePacket packet) {
                                BlockPos pos = packet.pos();
                                this.level.getBlockEntity(pos);
                            }

                            public void updateSignGuardMismatch(ServerboundSignUpdatePacket packet) {
                                BlockPos posA = packet.pos();
                                BlockPos posB = packet.altPos();
                                if (TickThread.isTickThreadFor(this.level, posA)) {
                                    this.level.getBlockEntity(posB);
                                }
                            }
                        }
                        """),
                Map.entry("org/bukkit/craftbukkit/CraftSoundGroup.java", """
                        package org.bukkit.craftbukkit;
                        import java.util.HashMap;

                        public class CraftSoundGroup {
                            private static final HashMap<String, CraftSoundGroup> SOUND_GROUPS = new HashMap<>();

                            public static CraftSoundGroup getSoundGroup(String key) {
                                return SOUND_GROUPS.computeIfAbsent(key, k -> new CraftSoundGroup());
                            }
                        }
                        """),
                Map.entry("fixture/AsyncWorker.java", """
                        package fixture;
                        import stub.BlockPos;
                        import stub.Level;

                        public class AsyncWorker implements Runnable {
                            private final Level level = new Level();

                            @Override
                            public void run() {
                                this.level.getBlockEntity(new BlockPos());
                            }
                        }
                        """)
        ));

        ScanResult result = ServerOwnershipGraphEngine.scanBytes(classes, null, AnalysisBudget.DEFAULT, "rev1");
        List<OwnershipFinding> findings = result.snapshot().findings();

        // 1. OwnerHurtByTargetGoal -> HIGH OWN-WORLD-MISMATCH
        assertTrue(findings.stream().anyMatch(f ->
                ServerOwnershipGraphEngine.TIER_HIGH.equals(f.severityTier())
                        && ServerOwnershipGraphEngine.RULE_WORLD_MISMATCH.equals(f.ruleId())
                        && "fixture/OwnerHurtByTargetGoal".equals(f.className())),
                "Expected HIGH OWN-WORLD-MISMATCH in OwnerHurtByTargetGoal, got: " + findings);

        // 2. ServerGamePacketListenerImpl#updateSignText -> HIGH OWN-CROSS-REGION-WRITE
        assertTrue(findings.stream().anyMatch(f ->
                ServerOwnershipGraphEngine.TIER_HIGH.equals(f.severityTier())
                        && ServerOwnershipGraphEngine.RULE_CROSS_REGION_WRITE.equals(f.ruleId())
                        && "fixture/ServerGamePacketListenerImpl".equals(f.className())
                        && f.entrypointMethod().contains("updateSignText")),
                "Expected HIGH OWN-CROSS-REGION-WRITE in updateSignText, got: " + findings);

        // 3. ServerGamePacketListenerImpl#updateSignGuardMismatch -> HIGH OWN-CROSS-REGION-WRITE (guard mismatch!)
        assertTrue(findings.stream().anyMatch(f ->
                ServerOwnershipGraphEngine.TIER_HIGH.equals(f.severityTier())
                        && ServerOwnershipGraphEngine.RULE_CROSS_REGION_WRITE.equals(f.ruleId())
                        && f.entrypointMethod().contains("updateSignGuardMismatch")
                        && f.sourceLine() > 0),
                "Expected HIGH OWN-CROSS-REGION-WRITE for posA-guarded/posB-used mismatch, got: " + findings);

        // 4. CraftSoundGroup -> HYGIENE OWN-STATIC-UNSYNC-COLLECTION
        assertTrue(findings.stream().anyMatch(f ->
                ServerOwnershipGraphEngine.TIER_HYGIENE.equals(f.severityTier())
                        && ServerOwnershipGraphEngine.RULE_STATIC_UNSYNC_COLLECTION.equals(f.ruleId())
                        && "org/bukkit/craftbukkit/CraftSoundGroup".equals(f.className())),
                "Expected HYGIENE OWN-STATIC-UNSYNC-COLLECTION in CraftSoundGroup, got: " + findings);

        // 5. AsyncWorker#run -> HIGH OWN-OFF-THREAD-CALL
        assertTrue(findings.stream().anyMatch(f ->
                ServerOwnershipGraphEngine.TIER_HIGH.equals(f.severityTier())
                        && ServerOwnershipGraphEngine.RULE_OFF_THREAD_CALL.equals(f.ruleId())
                        && "fixture/AsyncWorker".equals(f.className())),
                "Expected HIGH OWN-OFF-THREAD-CALL in AsyncWorker, got: " + findings);
    }

    @Test
    @DisplayName("S4: Cold vs incremental 0-hop, k-hop contract delta, and deleted-class pruning produce identical results")
    void coldVsIncrementalParityAndDeletionPruning() throws Exception {
        Map<String, String> v1Sources = new LinkedHashMap<>();
        v1Sources.put("stub/Level.java", """
                package stub;
                public class Level {
                    public Object getBlockEntity(Object pos) { return null; }
                }
                """);
        v1Sources.put("fixture/Helper.java", """
                package fixture;
                import stub.Level;
                public class Helper {
                    public Object lookup(Level level, Object pos) {
                        return pos;
                    }
                    public int pureMath(int a) {
                        return a + 1;
                    }
                }
                """);
        v1Sources.put("fixture/Caller.java", """
                package fixture;
                import stub.Level;
                public class Caller implements Runnable {
                    private final Helper helper = new Helper();
                    private final Level level = new Level();
                    @Override
                    public void run() {
                        helper.lookup(level, new Object());
                        helper.pureMath(5);
                    }
                }
                """);
        v1Sources.put("fixture/TransientClass.java", """
                package fixture;
                import java.util.HashMap;
                public class TransientClass {
                    private static final HashMap<String, String> CACHE = new HashMap<>();
                    public void tickTemp() {
                        CACHE.put("a", "b");
                    }
                }
                """);

        Map<String, byte[]> v1Classes = compileFixtures(v1Sources);
        ScanResult coldV1 = ServerOwnershipGraphEngine.scanBytes(v1Classes, null, AnalysisBudget.DEFAULT, "v1");
        assertEquals(4, coldV1.metrics().totalClasses());
        assertEquals(4, coldV1.metrics().reanalyzedClasses());
        assertTrue(coldV1.snapshot().findings().stream()
                .anyMatch(f -> "fixture/TransientClass".equals(f.className())));

        // 1. No-op incremental scan -> 0 reanalyzed, 0-hop short-circuit
        ScanResult noopInc = ServerOwnershipGraphEngine.scanBytes(
                v1Classes, coldV1.snapshot(), AnalysisBudget.DEFAULT, "v1");
        assertEquals(0, noopInc.metrics().reanalyzedClasses());
        assertTrue(noopInc.metrics().zeroHopShortCircuit());
        assertEquals(coldV1.snapshot().findings(), noopInc.snapshot().findings());

        // 2. 0-hop body edit (pureMath changes a + 1 -> a + 2; summary fingerprint unchanged!)
        Map<String, String> v2Sources = new LinkedHashMap<>(v1Sources);
        v2Sources.put("fixture/Helper.java", """
                package fixture;
                import stub.Level;
                public class Helper {
                    public Object lookup(Level level, Object pos) {
                        return pos;
                    }
                    public int pureMath(int a) {
                        return a + 2;
                    }
                }
                """);
        Map<String, byte[]> v2Classes = compileFixtures(v2Sources);
        ScanResult incZeroHop = ServerOwnershipGraphEngine.scanBytes(
                v2Classes, coldV1.snapshot(), AnalysisBudget.DEFAULT, "v2");
        ScanResult coldV2 = ServerOwnershipGraphEngine.scanBytes(
                v2Classes, null, AnalysisBudget.DEFAULT, "v2");
        assertEquals(1, incZeroHop.metrics().reanalyzedClasses());
        assertEquals(3, incZeroHop.metrics().unchangedClasses());
        assertTrue(incZeroHop.metrics().zeroHopShortCircuit(),
                "Unchanged method contract must short-circuit at 0 hops");
        assertEquals(0, incZeroHop.metrics().fixpointIterations());
        assertEquals(coldV2.snapshot().findings(), incZeroHop.snapshot().findings());

        // 3. K-hop contract delta: Helper#lookup now calls level.getBlockEntity(pos) -> requires REGION_TICK!
        // Caller#run (ASYNC_POOL) must now inherit a HIGH OWN-OFF-THREAD-CALL finding!
        Map<String, String> v3Sources = new LinkedHashMap<>(v2Sources);
        v3Sources.put("fixture/Helper.java", """
                package fixture;
                import stub.Level;
                public class Helper {
                    public Object lookup(Level level, Object pos) {
                        return level.getBlockEntity(pos);
                    }
                    public int pureMath(int a) {
                        return a + 2;
                    }
                }
                """);
        Map<String, byte[]> v3Classes = compileFixtures(v3Sources);
        ScanResult incDelta = ServerOwnershipGraphEngine.scanBytes(
                v3Classes, incZeroHop.snapshot(), AnalysisBudget.DEFAULT, "v3");
        ScanResult coldV3 = ServerOwnershipGraphEngine.scanBytes(
                v3Classes, null, AnalysisBudget.DEFAULT, "v3");

        assertFalse(incDelta.metrics().zeroHopShortCircuit());
        assertTrue(incDelta.metrics().fixpointIterations() > 0);
        assertEquals(coldV3.snapshot().findings(), incDelta.snapshot().findings(),
                "Incremental k-hop propagation must match fresh cold scan bit-for-bit");
        assertTrue(incDelta.snapshot().findings().stream().anyMatch(f ->
                ServerOwnershipGraphEngine.RULE_OFF_THREAD_CALL.equals(f.ruleId())
                        && "fixture/Caller".equals(f.className())),
                "Caller#run must flag OWN-OFF-THREAD-CALL after Helper#lookup contract changed");

        // 4. Delete TransientClass -> stale summaries and findings must be pruned
        Map<String, byte[]> v4Classes = new LinkedHashMap<>(v3Classes);
        v4Classes.remove("fixture/TransientClass");
        ScanResult incDeleted = ServerOwnershipGraphEngine.scanBytes(
                v4Classes, incDelta.snapshot(), AnalysisBudget.DEFAULT, "v4");
        ScanResult coldV4 = ServerOwnershipGraphEngine.scanBytes(
                v4Classes, null, AnalysisBudget.DEFAULT, "v4");

        assertEquals(1, incDeleted.metrics().deletedClasses());
        assertFalse(incDeleted.snapshot().classes().containsKey("fixture/TransientClass"));
        assertEquals(coldV4.snapshot().findings(), incDeleted.snapshot().findings());
    }

    @Test
    @DisplayName("S5: Snapshot binary/JSON codec round-trips cleanly, runs via CLI, and fails closed on corruption (S-004)")
    void codecRoundTripCliAndFailClosedCorruption() throws Exception {
        Path classDir = this.tempDir.resolve("cli_classes");
        compileFixturesInto(classDir, Map.of(
                "org/bukkit/entity/Player.java", """
                        package org.bukkit.entity;
                        public interface Player {
                            void sendMessage(String msg);
                            String getName();
                            boolean teleport(Object loc);
                        }
                        """
        ));

        Path cachePath = this.tempDir.resolve("cache/full.bin");
        Path compactPath = this.tempDir.resolve("out/contracts.bin");
        Path jsonPath = this.tempDir.resolve("out/report.json");

        int rc = ServerOwnershipCli.run(new String[]{
                "--classes", classDir.toString(),
                "--cache", cachePath.toString(),
                "--out-contracts", compactPath.toString(),
                "--out-json", jsonPath.toString(),
                "--git-rev", "abc1234",
                "--quiet"
        });
        assertEquals(0, rc);
        assertTrue(Files.exists(cachePath));
        assertTrue(Files.exists(compactPath));
        assertTrue(Files.exists(jsonPath));

        ServerOwnershipSnapshot loadedFull = ServerOwnershipSnapshotCodec.readBinary(cachePath);
        assertFalse(loadedFull.isCompact());
        assertEquals("abc1234", loadedFull.gitRev());
        assertFalse(loadedFull.rawFactsByClass().isEmpty());

        ServerOwnershipSnapshot loadedCompact = ServerOwnershipSnapshotCodec.readBinary(compactPath);
        assertTrue(loadedCompact.isCompact());
        assertTrue(loadedCompact.rawFactsByClass().isEmpty());
        MethodOwnershipSummary sendMsg = loadedCompact.findMethod(
                "org/bukkit/entity/Player", "sendMessage", "(Ljava/lang/String;)V");
        assertNotNull(sendMsg);
        assertEquals(BridgeStatus.ADR044_LOCALITY_SPI, sendMsg.bridgeStatus());
        MethodOwnershipSummary teleport = loadedCompact.findMethod(
                "org/bukkit/entity/Player", "teleport", "(Ljava/lang/Object;)Z");
        assertNotNull(teleport);
        assertEquals(BridgeStatus.ADR044_TAIL_CONTINUATION, teleport.bridgeStatus());

        String json = Files.readString(jsonPath, StandardCharsets.UTF_8);
        assertTrue(json.contains("\"schema_version\": 1"));
        assertTrue(json.contains("\"org/bukkit/entity/Player\""));

        // Fail-closed corruption checks (S-004):
        byte[] validBytes = Files.readAllBytes(compactPath);

        // 1. Bad magic
        byte[] badMagic = validBytes.clone();
        badMagic[0] = 'X';
        assertThrows(IOException.class, () ->
                ServerOwnershipSnapshotCodec.readBinary(new ByteArrayInputStream(badMagic)));

        // 2. Bad schema version
        byte[] badVersion = validBytes.clone();
        badVersion[5] = 99;
        assertThrows(IOException.class, () ->
                ServerOwnershipSnapshotCodec.readBinary(new ByteArrayInputStream(badVersion)));

        // 3. Tampered payload byte -> SHA-256 mismatch
        byte[] tamperedPayload = validBytes.clone();
        tamperedPayload[tamperedPayload.length - 1] ^= 0xFF;
        assertThrows(IOException.class, () ->
                ServerOwnershipSnapshotCodec.readBinary(new ByteArrayInputStream(tamperedPayload)));

        // 4. Truncated stream
        byte[] truncated = java.util.Arrays.copyOf(validBytes, 20);
        assertThrows(IOException.class, () ->
                ServerOwnershipSnapshotCodec.readBinary(new ByteArrayInputStream(truncated)));
    }

    @Test
    @DisplayName("Precision: catches handleEntityTagQuery serialization while eliminating Moonrise/anonymous Runnable, receiver-vs-arg, shift-guard, and scheduler-handoff false positives")
    void precisionRefinementsEliminateNoiseAndCatchEntityTagQuery() throws Exception {
        Map<String, byte[]> classes = compileFixtures(Map.ofEntries(
                Map.entry("stub/BlockPos.java", """
                        package stub;
                        public final class BlockPos {
                            public int getX() { return 0; }
                            public int getZ() { return 0; }
                        }
                        """),
                Map.entry("net/minecraft/world/level/block/state/BlockState.java", """
                        package net.minecraft.world.level.block.state;
                        public final class BlockState {}
                        """),
                Map.entry("stub/TickThread.java", """
                        package stub;
                        public final class TickThread {
                            public static boolean isTickThreadFor(Object level, int cx, int cz, int r) { return true; }
                        }
                        """),
                Map.entry("stub/Entity.java", """
                        package stub;
                        public class Entity {
                            public void saveWithoutId(Object out) {}
                            public boolean addEffect(Object effect, Entity source) { return true; }
                        }
                        """),
                Map.entry("stub/ServerLevel.java", """
                        package stub;
                        public class ServerLevel {
                            public Entity getEntity(int id) { return null; }
                            public Object getBlockEntity(BlockPos pos) { return null; }
                            public Object getChunkIfLoaded(int cx, int cz) { return null; }
                        }
                        """),
                Map.entry("stub/ServerboundEntityTagQueryPacket.java", """
                        package stub;
                        public final class ServerboundEntityTagQueryPacket {
                            public int getEntityId() { return 1; }
                            public BlockPos getPos() { return new BlockPos(); }
                        }
                        """),
                Map.entry("fixture/ServerGamePacketListenerImpl.java", """
                        package fixture;
                        import stub.BlockPos;
                        import stub.Entity;
                        import stub.ServerLevel;
                        import stub.ServerboundEntityTagQueryPacket;
                        import stub.TickThread;

                        public class ServerGamePacketListenerImpl {
                            private final ServerLevel level = new ServerLevel();

                            public void handleEntityTagQuery(ServerboundEntityTagQueryPacket packet) {
                                Entity entity = this.level.getEntity(packet.getEntityId());
                                if (entity != null) {
                                    entity.saveWithoutId(new Object());
                                }
                            }

                            public void handlePlayerAction(ServerboundEntityTagQueryPacket packet) {
                                BlockPos pos = packet.getPos();
                                if (!TickThread.isTickThreadFor(this.level, pos.getX() >> 4, pos.getZ() >> 4, 8)) {
                                    return;
                                }
                                this.level.getBlockEntity(pos);
                            }
                        }
                        """),
                Map.entry("fixture/ReceiverVsArgFixture.java", """
                        package fixture;
                        import java.util.HashSet;
                        import java.util.Set;
                        import net.minecraft.world.level.block.state.BlockState;
                        import stub.BlockPos;
                        import stub.Entity;
                        import stub.ServerLevel;

                        public class ReceiverVsArgFixture {
                            private final ServerLevel level = new ServerLevel();

                            public BlockState getBlockState(int cx, int cz) {
                                Object chunk = this.level.getChunkIfLoaded(cx, cz);
                                return chunk != null ? new BlockState() : new BlockState();
                            }

                            public void tickArrowAndLocalSet(Entity ownedTarget, int shooterId) {
                                Entity foreignShooter = this.level.getEntity(shooterId);
                                // Receiver is ownedTarget; foreignShooter is only metadata arg -> must NOT flag
                                ownedTarget.addEffect(new Object(), foreignShooter);
                                // Adding foreign entity into a method-local HashSet -> must NOT flag
                                Set<Entity> localSet = new HashSet<>();
                                localSet.add(foreignShooter);
                                // Immutable BlockState passed alongside owned level/pos -> must NOT flag
                                BlockState st = this.getBlockState(0, 0);
                                consumeState(st, this.level, new BlockPos());
                            }

                            private void consumeState(BlockState st, ServerLevel lvl, BlockPos pos) {
                                lvl.getBlockEntity(pos);
                            }
                        }
                        """),
                Map.entry("ca/spottedleaf/moonrise/patches/chunk_system/scheduling/task/ChunkFullTask.java", """
                        package ca.spottedleaf.moonrise.patches.chunk_system.scheduling.task;
                        import stub.BlockPos;
                        import stub.ServerLevel;

                        public class ChunkFullTask implements Runnable {
                            private final ServerLevel level = new ServerLevel();
                            @Override
                            public void run() {
                                this.level.getBlockEntity(new BlockPos());
                            }
                        }
                        """),
                Map.entry("io/papermc/paper/threadedregions/RegionizedServer.java", """
                        package io.papermc.paper.threadedregions;
                        public class RegionizedServer {
                            public void addTask(Runnable task) {}
                        }
                        """),
                Map.entry("io/papermc/paper/threadedregions/scheduler/AsyncScheduler.java", """
                        package io.papermc.paper.threadedregions.scheduler;
                        public class AsyncScheduler {
                            public void runNow(Runnable task) {}
                        }
                        """),
                Map.entry("org/bukkit/craftbukkit/CraftServer.java", """
                        package org.bukkit.craftbukkit;
                        import io.papermc.paper.threadedregions.RegionizedServer;
                        import io.papermc.paper.threadedregions.scheduler.AsyncScheduler;
                        import stub.BlockPos;
                        import stub.ServerLevel;

                        public class CraftServer {
                            private final RegionizedServer regionized = new RegionizedServer();
                            private final AsyncScheduler asyncScheduler = new AsyncScheduler();
                            private final ServerLevel level = new ServerLevel();

                            public void reload() {
                                this.reloadData();
                            }

                            public void reloadData() {}

                            public void tickSafeGlobalHandoff() {
                                // Scheduled onto GLOBAL_REGION -> calling reloadData() is valid (0 findings)
                                this.regionized.addTask(() -> this.reloadData());
                            }

                            public void tickUnsafeAsyncHandoff() {
                                // Scheduled onto ASYNC_POOL -> calling level.getBlockEntity() MUST be caught (DSN-1)
                                this.asyncScheduler.runNow(() -> this.level.getBlockEntity(new BlockPos()));
                            }
                        }
                        """)
        ));

        ScanResult result = ServerOwnershipGraphEngine.scanBytes(classes, null, AnalysisBudget.DEFAULT, "rev-prec");
        List<OwnershipFinding> findings = result.snapshot().findings();

        // 1. handleEntityTagQuery -> entity.saveWithoutId caught as HIGH OWN-CROSS-REGION-WRITE
        assertTrue(findings.stream().anyMatch(f ->
                ServerOwnershipGraphEngine.TIER_HIGH.equals(f.severityTier())
                        && ServerOwnershipGraphEngine.RULE_CROSS_REGION_WRITE.equals(f.ruleId())
                        && "fixture/ServerGamePacketListenerImpl".equals(f.className())
                        && f.entrypointMethod().contains("handleEntityTagQuery")
                        && f.violatedSink().contains("saveWithoutId")),
                "Expected HIGH OWN-CROSS-REGION-WRITE for handleEntityTagQuery#saveWithoutId, got: " + findings);

        // 2. handlePlayerAction with pos.getX() >> 4 guard -> 0 findings
        assertFalse(findings.stream().anyMatch(f -> f.entrypointMethod().contains("handlePlayerAction")),
                "Shifted coordinate guard must discharge handlePlayerAction, got: " + findings);

        // 3. ReceiverVsArgFixture (ownedTarget.addEffect(..., foreignShooter), localSet.add, immutable BlockState) -> 0 findings
        assertFalse(findings.stream().anyMatch(f -> "fixture/ReceiverVsArgFixture".equals(f.className())),
                "ReceiverVsArgFixture must produce 0 findings, got: " + findings);

        // 4. Moonrise ChunkFullTask#run -> REGION_TICK (0 OWN-OFF-THREAD-CALL findings)
        assertFalse(findings.stream().anyMatch(f -> f.className().contains("ChunkFullTask")),
                "Moonrise ChunkFullTask#run executes on REGION_TICK and must not flag off-thread, got: " + findings);

        // 5. CraftServer#reload -> GLOBAL_REGION root calling reloadData -> 0 findings
        assertFalse(findings.stream().anyMatch(f -> f.entrypointMethod().contains("CraftServer#reload(")),
                "GLOBAL_REGION CraftServer#reload calling reloadData must not self-conflict, got: " + findings);

        // 6. CraftServer#tickSafeGlobalHandoff -> lambda re-rooted at GLOBAL_REGION -> 0 findings
        assertFalse(findings.stream().anyMatch(f -> f.callChain().stream().anyMatch(c -> c.contains("tickSafeGlobalHandoff"))),
                "Lambda handed to RegionizedServer#addTask must run in GLOBAL_REGION, got: " + findings);

        // 7. CraftServer#tickUnsafeAsyncHandoff -> lambda re-rooted at ASYNC_POOL -> MUST catch OWN-OFF-THREAD-CALL (DSN-1)
        assertTrue(findings.stream().anyMatch(f ->
                ServerOwnershipGraphEngine.RULE_OFF_THREAD_CALL.equals(f.ruleId())
                        && f.callChain().stream().anyMatch(c -> c.contains("tickUnsafeAsyncHandoff"))
                        && f.violatedSink().contains("getBlockEntity")),
                "Lambda handed to AsyncScheduler#runNow must be re-rooted in ASYNC_POOL and catch off-thread sink, got: " + findings);
    }

    @Test
    void projectsCraftBukkitContractsOntoBukkitApiInterfaces() throws IOException {
        Map<String, byte[]> classes = compileFixtures(Map.ofEntries(
                Map.entry("ca/spottedleaf/moonrise/common/util/TickThread.java", """
                        package ca.spottedleaf.moonrise.common.util;
                        public final class TickThread {
                            public static void ensureTickThread(Object target, String reason) {}
                        }
                        """),
                Map.entry("org/bukkit/block/Block.java", """
                        package org.bukkit.block;
                        public interface Block {
                            void setType(Object mat);
                        }
                        """),
                Map.entry("org/bukkit/craftbukkit/block/CraftBlock.java", """
                        package org.bukkit.craftbukkit.block;
                        import ca.spottedleaf.moonrise.common.util.TickThread;
                        import org.bukkit.block.Block;
                        public class CraftBlock implements Block {
                            @Override
                            public void setType(Object mat) {
                                TickThread.ensureTickThread(mat, "setType");
                            }
                        }
                        """),
                Map.entry("org/bukkit/entity/Damageable.java", """
                        package org.bukkit.entity;
                        public interface Damageable {
                            void damage(double amount);
                        }
                        """),
                Map.entry("org/bukkit/entity/LivingEntity.java", """
                        package org.bukkit.entity;
                        public interface LivingEntity extends Damageable {}
                        """),
                Map.entry("org/bukkit/craftbukkit/entity/CraftLivingEntity.java", """
                        package org.bukkit.craftbukkit.entity;
                        import ca.spottedleaf.moonrise.common.util.TickThread;
                        import org.bukkit.entity.LivingEntity;
                        public class CraftLivingEntity implements LivingEntity {
                            @Override
                            public void damage(double amount) {
                                TickThread.ensureTickThread(this, "damage");
                            }
                        }
                        """)
        ));

        ScanResult result = ServerOwnershipGraphEngine.scanBytes(classes, null, AnalysisBudget.DEFAULT, "rev-proj");
        ServerOwnershipSnapshot snapshot = result.snapshot();

        MethodOwnershipSummary blockSetType = snapshot.resolveMethodByOwnerAndName("org/bukkit/block/Block", "setType");
        assertNotNull(blockSetType, "org/bukkit/block/Block#setType must be present in snapshot");
        assertEquals(ThreadDomain.REGION_TICK, blockSetType.requiredThreadDomain(),
                "CraftBlock#setType REGION_TICK contract must project onto org/bukkit/block/Block#setType");
        assertTrue(blockSetType.paramOwnershipReqs().contains(ObjectOwnership.OWNED_CURRENT_REGION),
                "CraftBlock#setType OWNED_CURRENT_REGION param contract must project onto Block#setType: " + blockSetType);

        MethodOwnershipSummary livingDamage = snapshot.resolveMethodByOwnerAndName("org/bukkit/entity/LivingEntity", "damage");
        assertNotNull(livingDamage, "LivingEntity#damage must resolve via superinterface Damageable");
        assertEquals(ThreadDomain.REGION_TICK, livingDamage.requiredThreadDomain(),
                "CraftLivingEntity#damage REGION_TICK contract must project onto Damageable/LivingEntity#damage");
    }

    @Test
    void detectsGoldLeafLocalitySpiRoutersFromCompiledServerBytecodeWhileKeepingUnbridgedSinksFlagged() throws IOException {
        Map<String, byte[]> classes = compileFixtures(Map.ofEntries(
                Map.entry("ca/spottedleaf/moonrise/common/util/TickThread.java", """
                        package ca.spottedleaf.moonrise.common.util;
                        public final class TickThread {
                            public static void ensureTickThread(Object target, String reason) {}
                        }
                        """),
                Map.entry("io/papermc/paper/spi/PaperCompatLocalitySpi.java", """
                        package io.papermc.paper.spi;
                        public final class PaperCompatLocalitySpi {
                            public static void recordImplicitMutationAudit(String api) {}
                        }
                        """),
                Map.entry("org/bukkit/block/Block.java", """
                        package org.bukkit.block;
                        public interface Block {
                            void setType(Object mat);
                            void unbridgedMutate(Object arg);
                        }
                        """),
                Map.entry("org/bukkit/craftbukkit/block/CraftBlock.java", """
                        package org.bukkit.craftbukkit.block;
                        import ca.spottedleaf.moonrise.common.util.TickThread;
                        import io.papermc.paper.spi.PaperCompatLocalitySpi;
                        import org.bukkit.block.Block;
                        public class CraftBlock implements Block {
                            @Override
                            public void setType(Object mat) {
                                setTypeAndData(mat);
                            }
                            private void setTypeAndData(Object mat) {
                                PaperCompatLocalitySpi.recordImplicitMutationAudit("Block#setTypeAndData");
                                TickThread.ensureTickThread(mat, "setTypeAndData");
                            }
                            @Override
                            public void unbridgedMutate(Object arg) {
                                TickThread.ensureTickThread(arg, "unbridgedMutate");
                            }
                        }
                        """)
        ));

        ScanResult result = ServerOwnershipGraphEngine.scanBytes(classes, null, AnalysisBudget.DEFAULT, "rev-goldleaf-bridge");
        ServerOwnershipSnapshot snapshot = result.snapshot();

        MethodOwnershipSummary setType = snapshot.resolveMethodByOwnerAndName("org/bukkit/block/Block", "setType");
        assertNotNull(setType);
        assertEquals(BridgeStatus.ADR044_LOCALITY_SPI, setType.bridgeStatus(),
                "GoldLeaf PaperCompatLocalitySpi-routed CraftBlock#setType must project ADR044_LOCALITY_SPI onto Block#setType: " + setType);

        MethodOwnershipSummary unbridged = snapshot.resolveMethodByOwnerAndName("org/bukkit/block/Block", "unbridgedMutate");
        assertNotNull(unbridged);
        assertEquals(BridgeStatus.NONE, unbridged.bridgeStatus(),
                "Unbridged CraftBlock#unbridgedMutate must remain BridgeStatus.NONE: " + unbridged);
        assertEquals(ThreadDomain.REGION_TICK, unbridged.requiredThreadDomain(),
                "Unbridged CraftBlock#unbridgedMutate must remain REGION_TICK: " + unbridged);
    }

    @Test
    void detectsSubclassCraftEntityRouterHooksDelegatingDamageBridgeAndThreadSafeRegionScheduler() throws IOException {
        Map<String, byte[]> classes = compileFixtures(Map.ofEntries(
                Map.entry("ca/spottedleaf/moonrise/common/util/TickThread.java", """
                        package ca.spottedleaf.moonrise.common.util;
                        public final class TickThread {
                            public static void ensureTickThread(Object target, String reason) {}
                        }
                        """),
                Map.entry("org/bukkit/entity/Damageable.java", """
                        package org.bukkit.entity;
                        public interface Damageable {
                            void damage(double amount);
                        }
                        """),
                Map.entry("org/bukkit/entity/LivingEntity.java", """
                        package org.bukkit.entity;
                        public interface LivingEntity extends Damageable {
                            double getEyeHeight();
                        }
                        """),
                Map.entry("org/bukkit/entity/Player.java", """
                        package org.bukkit.entity;
                        public interface Player extends LivingEntity {
                            void giveExp(int exp, boolean mending);
                        }
                        """),
                Map.entry("org/bukkit/craftbukkit/entity/CraftEntity.java", """
                        package org.bukkit.craftbukkit.entity;
                        public abstract class CraftEntity {
                            protected final boolean routeEntityMutationIfOffRegion(String api, Runnable r) { return false; }
                            protected final boolean canReadEntityStateOffRegion(String api) { return false; }
                        }
                        """),
                Map.entry("org/bukkit/craftbukkit/entity/CraftLivingEntity.java", """
                        package org.bukkit.craftbukkit.entity;
                        import ca.spottedleaf.moonrise.common.util.TickThread;
                        import org.bukkit.entity.LivingEntity;
                        public class CraftLivingEntity extends CraftEntity implements LivingEntity {
                            @Override
                            public void damage(double amount) {
                                if (this.routeEntityMutationIfOffRegion("LivingEntity#damage", () -> this.damage(amount))) return;
                                TickThread.ensureTickThread(this, "damage");
                            }
                            @Override
                            public double getEyeHeight() {
                                if (this.canReadEntityStateOffRegion("LivingEntity#getEyeHeight")) return 1.62;
                                TickThread.ensureTickThread(this, "getEyeHeight");
                                return 1.62;
                            }
                        }
                        """),
                Map.entry("org/bukkit/craftbukkit/entity/CraftPlayer.java", """
                        package org.bukkit.craftbukkit.entity;
                        import ca.spottedleaf.moonrise.common.util.TickThread;
                        import org.bukkit.entity.Player;
                        public class CraftPlayer extends CraftLivingEntity implements Player {
                            @Override
                            public void giveExp(int exp, boolean mending) {
                                if (this.routeEntityMutationIfOffRegion("Player#giveExp", () -> this.giveExp(exp, mending))) return;
                                TickThread.ensureTickThread(this, "giveExp");
                            }
                        }
                        """),
                Map.entry("org/bukkit/craftbukkit/entity/CraftEnderDragonPart.java", """
                        package org.bukkit.craftbukkit.entity;
                        import org.bukkit.entity.Damageable;
                        import org.bukkit.entity.LivingEntity;
                        public class CraftEnderDragonPart extends CraftEntity implements Damageable {
                            private LivingEntity parent;
                            @Override
                            public void damage(double amount) {
                                parent.damage(amount);
                            }
                        }
                        """),
                Map.entry("io/papermc/paper/threadedregions/scheduler/RegionScheduler.java", """
                        package io.papermc.paper.threadedregions.scheduler;
                        public interface RegionScheduler {
                            void run(Object plugin, Object world, int cx, int cz, Runnable task);
                        }
                        """),
                Map.entry("io/papermc/paper/threadedregions/scheduler/FoliaRegionScheduler.java", """
                        package io.papermc.paper.threadedregions.scheduler;
                        import ca.spottedleaf.moonrise.common.util.TickThread;
                        public class FoliaRegionScheduler implements RegionScheduler {
                            @Override
                            public void run(Object plugin, Object world, int cx, int cz, Runnable task) {
                                internalHelper(world);
                            }
                            private void internalHelper(Object world) {
                                TickThread.ensureTickThread(world, "internal");
                            }
                        }
                        """)
        ));

        ScanResult result = ServerOwnershipGraphEngine.scanBytes(classes, null, AnalysisBudget.DEFAULT, "rev-p2");
        ServerOwnershipSnapshot snapshot = result.snapshot();

        MethodOwnershipSummary giveExp = snapshot.resolveMethodByOwnerAndName("org/bukkit/entity/Player", "giveExp");
        assertNotNull(giveExp);
        assertEquals(BridgeStatus.ADR044_LOCALITY_SPI, giveExp.bridgeStatus(),
                "Subclass CraftPlayer#giveExp calling inherited routeEntityMutationIfOffRegion must project ADR044_LOCALITY_SPI: " + giveExp);

        MethodOwnershipSummary eyeHeight = snapshot.resolveMethodByOwnerAndName("org/bukkit/entity/LivingEntity", "getEyeHeight");
        assertNotNull(eyeHeight);
        assertEquals(BridgeStatus.ADR044_STATUS_PLANE_READ, eyeHeight.bridgeStatus(),
                "CraftLivingEntity#getEyeHeight calling canReadEntityStateOffRegion must project ADR044_STATUS_PLANE_READ: " + eyeHeight);

        MethodOwnershipSummary damage = snapshot.resolveMethodByOwnerAndName("org/bukkit/entity/Damageable", "damage");
        assertNotNull(damage);
        assertEquals(BridgeStatus.ADR044_LOCALITY_SPI, damage.bridgeStatus(),
                "Damageable#damage must project ADR044_LOCALITY_SPI through delegating CraftEnderDragonPart#damage: " + damage);

        MethodOwnershipSummary regionRun = snapshot.resolveMethodByOwnerAndName(
                "io/papermc/paper/threadedregions/scheduler/RegionScheduler", "run");
        assertNotNull(regionRun);
        assertEquals(ThreadDomain.ANY, regionRun.requiredThreadDomain(),
                "RegionScheduler#run must be ThreadDomain.ANY: " + regionRun);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private Map<String, byte[]> compileFixtures(Map<String, String> sources) throws IOException {
        Path outRoot = this.tempDir.resolve("out_" + System.nanoTime());
        compileFixturesInto(outRoot, sources);
        Map<String, byte[]> classes = new LinkedHashMap<>();
        try (var stream = Files.walk(outRoot)) {
            stream.filter(p -> p.toString().endsWith(".class")).forEach(p -> {
                String rel = outRoot.relativize(p).toString().replace('\\', '/');
                String internalName = rel.substring(0, rel.length() - ".class".length());
                try {
                    classes.put(internalName, Files.readAllBytes(p));
                } catch (IOException e) {
                    throw new RuntimeException(e);
                }
            });
        }
        return classes;
    }

    private void compileFixturesInto(Path outRoot, Map<String, String> sources) throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler);
        Path srcRoot = this.tempDir.resolve("src_" + System.nanoTime());
        Files.createDirectories(srcRoot);
        Files.createDirectories(outRoot);

        List<String> args = new ArrayList<>();
        args.add("-g");
        args.add("-d");
        args.add(outRoot.toString());
        for (Map.Entry<String, String> entry : sources.entrySet()) {
            Path file = srcRoot.resolve(entry.getKey());
            Files.createDirectories(file.getParent());
            Files.writeString(file, entry.getValue(), StandardCharsets.UTF_8);
            args.add(file.toString());
        }
        int rc = compiler.run(null, null, null, args.toArray(new String[0]));
        assertEquals(0, rc, "Fixture compilation failed");
    }
}
