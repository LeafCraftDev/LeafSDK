package io.github.dailystruggle.bytecode.ownership;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.AnalysisBudget;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.ClassSsaAnalysis;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.FieldAccessEvent;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.MethodCallEvent;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.MethodSsaAnalysis;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.ValueKind;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.BasicBlock;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.RawClassFile;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.RawMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;

/**
 * Unit tests for {@link BytecodeSsaLifter} exception-aware CFGs, forward dominators,
 * {@code LineNumberTable} decoding, and {@link SsaReferenceOwnershipAnalyzer} reference-SSA
 * provenance, lock-set tracking, dominating region-guard matching, and budget enforcement.
 *
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @trace REQ-OWN-001
 * @trace REQ-OWN-002
 */
@DisplayName("bytecode-api: SSA Reference Ownership Analyzer & Dominators")
class SsaReferenceOwnershipAnalyzerTest {

    @TempDir
    Path tempDir;

    @Test
    @DisplayName("Decodes exception_table, LineNumberTable, exception CFG edges, and forward dominators")
    void decodesExceptionTableLineNumbersAndDominators() throws Exception {
        Map<String, byte[]> compiled = compileFixtures(Map.of(
                "fixture/SyncFixture.java", """
                        package fixture;
                        public class SyncFixture {
                            private final Object lock = new Object();
                            private int value;

                            public void writeGuarded(int next) {
                                synchronized (this.lock) {
                                    this.value = next;
                                }
                            }

                            public void writeAfterUnlock(int next) {
                                synchronized (this.lock) {
                                    this.value = next;
                                }
                                this.value = next + 1;
                            }
                        }
                        """
        ));

        RawClassFile raw = BytecodeSsaLifter.parseRawClassBytes(compiled.get("fixture/SyncFixture"));
        assertNotNull(raw);
        assertEquals("fixture/SyncFixture", raw.thisClass());

        RawMethod writeGuarded = findRawMethod(raw, "writeGuarded");
        assertNotNull(writeGuarded);
        assertFalse(writeGuarded.exceptionTable().isEmpty(),
                "synchronized block must decode Code.exception_table entries");
        assertFalse(writeGuarded.lineNumbers().isEmpty(),
                "compiled method must decode LineNumberTable");
        assertTrue(writeGuarded.lineNumberForPc(0) >= 6,
                "PC 0 line number should resolve to method body line");

        NavigableMap<Integer, BasicBlock> blocks = BytecodeSsaLifter.buildExceptionAwareCfgBlocks(
                writeGuarded.code(), writeGuarded.exceptionTable());
        boolean hasHandlerBlock = blocks.values().stream().anyMatch(BasicBlock::isExceptionHandler);
        assertTrue(hasHandlerBlock, "CFG must mark exception handler blocks");

        Map<Integer, Set<Integer>> dom = BytecodeSsaLifter.computeDominators(blocks);
        assertFalse(dom.isEmpty());
        for (Map.Entry<Integer, Set<Integer>> entry : dom.entrySet()) {
            assertTrue(entry.getValue().contains(0), "Entry block 0 must dominate every reachable block");
            assertTrue(entry.getValue().contains(entry.getKey()), "Every block must dominate itself");
        }

        ClassSsaAnalysis analysis = SsaReferenceOwnershipAnalyzer.analyzeClass(raw);
        MethodSsaAnalysis guardedAnalysis = findMethod(analysis, "writeGuarded");
        assertFalse(guardedAnalysis.budgetExceeded());
        assertTrue(guardedAnalysis.acquiresAnyLock());

        List<FieldAccessEvent> guardedWrites = guardedAnalysis.fieldAccesses().stream()
                .filter(e -> e.write() && "value".equals(e.fieldRef().name()))
                .toList();
        assertEquals(1, guardedWrites.size());
        assertFalse(guardedWrites.get(0).activeLocks().isEmpty(),
                "putfield inside synchronized(this.lock) must hold lock");
        assertTrue(guardedWrites.get(0).activeLocks().stream().anyMatch(k -> k.contains("lock")),
                "Lock key should preserve this.lock provenance: " + guardedWrites.get(0).activeLocks());
        assertTrue(guardedWrites.get(0).sourceLine() >= 7);

        MethodSsaAnalysis afterUnlockAnalysis = findMethod(analysis, "writeAfterUnlock");
        List<FieldAccessEvent> twoWrites = afterUnlockAnalysis.fieldAccesses().stream()
                .filter(e -> e.write() && "value".equals(e.fieldRef().name()))
                .toList();
        assertEquals(2, twoWrites.size());
        assertFalse(twoWrites.get(0).activeLocks().isEmpty(), "First write inside synchronized must be locked");
        assertTrue(twoWrites.get(1).activeLocks().isEmpty(),
                "Second write after monitorexit must not retain lock: " + twoWrites.get(1).activeLocks());
    }

    @Test
    @DisplayName("Distinguishes dominating region guard on same SSA value vs distinct SSA value")
    void distinguishesGuardedSameValueVsGuardMismatch() throws Exception {
        Map<String, byte[]> compiled = compileFixtures(Map.of(
                "stub/TickThread.java", """
                        package stub;
                        public final class TickThread {
                            public static boolean isTickThreadFor(Object level, Object pos) { return true; }
                            public static boolean isTickThread() { return true; }
                            public static void ensureTickThread(Object level, Object pos, String msg) {}
                        }
                        """,
                "fixture/GuardFixture.java", """
                        package fixture;
                        import stub.TickThread;

                        public class GuardFixture {
                            public static final class Pos { int x; }
                            public static final class Level {
                                public void mutate(Pos pos) {}
                            }

                            public void guardedIfSamePos(Level level, Pos pos) {
                                if (TickThread.isTickThreadFor(level, pos)) {
                                    level.mutate(pos);
                                }
                            }

                            public void guardedEarlyReturnSamePos(Level level, Pos pos) {
                                if (!TickThread.isTickThreadFor(level, pos)) {
                                    return;
                                }
                                Object boxed = pos;
                                Pos castBack = (Pos) boxed;
                                level.mutate(castBack);
                            }

                            public void guardedMismatchPosAUsedPosB(Level level, Pos posA, Pos posB) {
                                if (TickThread.isTickThreadFor(level, posA)) {
                                    level.mutate(posB);
                                }
                            }

                            public void ensureTickThreadAssertion(Level level, Pos pos) {
                                TickThread.ensureTickThread(level, pos, "check");
                                level.mutate(pos);
                            }

                            public void weakIsTickThreadOnly(Level level, Pos pos) {
                                if (TickThread.isTickThread()) {
                                    level.mutate(pos);
                                }
                            }
                        }
                        """
        ));

        ClassSsaAnalysis analysis = SsaReferenceOwnershipAnalyzer.analyzeClassBytes(
                compiled.get("fixture/GuardFixture"));
        assertNotNull(analysis);

        // 1. if (isTickThreadFor(level, pos)) { level.mutate(pos); } -> GUARDED
        MethodCallEvent samePosCall = findCall(findMethod(analysis, "guardedIfSamePos"), "mutate");
        assertTrue(samePosCall.isValueGuarded(samePosCall.arguments().get(0)),
                "pos must be guarded inside isTickThreadFor(level, pos) true branch");

        // 2. if (!isTickThreadFor(level, pos)) return; castBack = (Pos) pos; level.mutate(castBack); -> GUARDED
        MethodCallEvent earlyRetCall = findCall(findMethod(analysis, "guardedEarlyReturnSamePos"), "mutate");
        assertTrue(earlyRetCall.isValueGuarded(earlyRetCall.arguments().get(0)),
                "pos must stay guarded after early return and checkcast");

        // 3. if (isTickThreadFor(level, posA)) { level.mutate(posB); } -> NOT GUARDED (guard mismatch!)
        MethodCallEvent mismatchCall = findCall(findMethod(analysis, "guardedMismatchPosAUsedPosB"), "mutate");
        assertFalse(mismatchCall.isValueGuarded(mismatchCall.arguments().get(0)),
                "Guarding posA must NOT discharge mutation on distinct SSA value posB");
        assertTrue(mismatchCall.sourceLine() >= 25,
                "Mismatch call must report exact LineNumberTable source line");

        // 4. TickThread.ensureTickThread(level, pos, "check"); level.mutate(pos); -> GUARDED
        MethodSsaAnalysis ensureMethod = findMethod(analysis, "ensureTickThreadAssertion");
        assertTrue(ensureMethod.invokesRegionAssertion());
        MethodCallEvent ensureCall = findCall(ensureMethod, "mutate");
        assertTrue(ensureCall.isValueGuarded(ensureCall.arguments().get(0)),
                "ensureTickThread(level, pos, msg) must guard subsequent use of pos");

        // 5. TickThread.isTickThread() alone does NOT prove target pos ownership!
        MethodCallEvent weakCall = findCall(findMethod(analysis, "weakIsTickThreadOnly"), "mutate");
        assertFalse(weakCall.isValueGuarded(weakCall.arguments().get(0)),
                "Zero-arg isTickThread() must NOT discharge target-specific ownership of pos");
        assertTrue(weakCall.activeGuardKeys().contains(
                SsaReferenceOwnershipAnalyzer.GUARD_KEY_CURRENT_TICK_THREAD));
    }

    @Test
    @DisplayName("Resolves invokedynamic LambdaMetafactory targets and JUC ReentrantLock lock/unlock")
    void resolvesLambdaMetafactoryAndJucLocks() throws Exception {
        Map<String, byte[]> compiled = compileFixtures(Map.of(
                "fixture/LambdaAndLockFixture.java", """
                        package fixture;
                        import java.util.concurrent.locks.ReentrantLock;

                        public class LambdaAndLockFixture {
                            private final ReentrantLock lock = new ReentrantLock();
                            private int count;

                            public Runnable createWorker() {
                                return () -> incrementLocked();
                            }

                            public void incrementLocked() {
                                this.lock.lock();
                                try {
                                    this.count++;
                                } finally {
                                    this.lock.unlock();
                                }
                            }
                        }
                        """
        ));

        ClassSsaAnalysis analysis = SsaReferenceOwnershipAnalyzer.analyzeClassBytes(
                compiled.get("fixture/LambdaAndLockFixture"));
        assertNotNull(analysis);

        MethodSsaAnalysis createWorker = findMethod(analysis, "createWorker");
        List<MethodCallEvent> lambdas = createWorker.methodCalls().stream()
                .filter(MethodCallEvent::lambdaMetafactory)
                .toList();
        assertEquals(1, lambdas.size(), "createWorker must decode LambdaMetafactory invokedynamic");
        assertNotNull(lambdas.get(0).lambdaTarget());
        assertTrue(lambdas.get(0).lambdaTarget().name().startsWith("lambda$createWorker$"));
        assertEquals(1, createWorker.returnValues().size());
        assertEquals(ValueKind.LAMBDA, createWorker.returnValues().get(0).kind());

        MethodSsaAnalysis incLocked = findMethod(analysis, "incrementLocked");
        assertTrue(incLocked.acquiresAnyLock());
        FieldAccessEvent countWrite = incLocked.fieldAccesses().stream()
                .filter(e -> e.write() && "count".equals(e.fieldRef().name()))
                .findFirst()
                .orElseThrow();
        assertTrue(countWrite.activeLocks().stream().anyMatch(k -> k.startsWith("JUC_LOCK:")),
                "Write inside ReentrantLock must record JUC_LOCK key: " + countWrite.activeLocks());
    }

    @Test
    @DisplayName("Enforces explicit ANALYSIS_BUDGET_EXCEEDED fail-loud when per-method budget is exceeded")
    void enforcesFailLoudBudgetExceeded() throws Exception {
        Map<String, byte[]> compiled = compileFixtures(Map.of(
                "fixture/BranchyFixture.java", """
                        package fixture;
                        public class BranchyFixture {
                            public int branchy(int x) {
                                int acc = 0;
                                if (x > 1) acc += 1;
                                if (x > 2) acc += 2;
                                if (x > 3) acc += 3;
                                if (x > 4) acc += 4;
                                return acc;
                            }
                        }
                        """
        ));

        RawClassFile raw = BytecodeSsaLifter.parseRawClassBytes(compiled.get("fixture/BranchyFixture"));
        assertNotNull(raw);
        RawMethod branchy = findRawMethod(raw, "branchy");
        assertNotNull(branchy);

        // Tight maxBlocks budget must fail loud with ANALYSIS_BUDGET_EXCEEDED
        MethodSsaAnalysis blockOverflow = SsaReferenceOwnershipAnalyzer.analyzeMethod(
                raw, branchy, new AnalysisBudget(2, 1000, 4));
        assertTrue(blockOverflow.budgetExceeded());
        assertNotNull(blockOverflow.budgetReason());
        assertTrue(blockOverflow.budgetReason().contains(SsaReferenceOwnershipAnalyzer.ANALYSIS_BUDGET_EXCEEDED));

        // Tight maxSimulationSteps budget must also fail loud with ANALYSIS_BUDGET_EXCEEDED
        MethodSsaAnalysis stepOverflow = SsaReferenceOwnershipAnalyzer.analyzeMethod(
                raw, branchy, new AnalysisBudget(100, 3, 4));
        assertTrue(stepOverflow.budgetExceeded());
        assertNotNull(stepOverflow.budgetReason());
        assertTrue(stepOverflow.budgetReason().contains(SsaReferenceOwnershipAnalyzer.ANALYSIS_BUDGET_EXCEEDED));
    }

    @Test
    @DisplayName("Propagates coordinate-derived guard keys across shifts and guarded chunk lookups while catching mismatches")
    void propagatesCoordinateDerivedGuardKeysAndGuardedChunkLookups() throws Exception {
        Map<String, byte[]> compiled = compileFixtures(Map.of(
                "stub/BlockPos.java", """
                        package stub;
                        public final class BlockPos {
                            public int getX() { return 0; }
                            public int getZ() { return 0; }
                        }
                        """,
                "stub/LevelChunk.java", """
                        package stub;
                        public final class LevelChunk {
                            public Object getBlockEntity(BlockPos pos) { return null; }
                        }
                        """,
                "stub/ServerLevel.java", """
                        package stub;
                        public final class ServerLevel {
                            public LevelChunk getChunkIfLoaded(int cx, int cz) { return null; }
                            public Object getBlockEntity(BlockPos pos) { return null; }
                        }
                        """,
                "stub/TickThread.java", """
                        package stub;
                        public final class TickThread {
                            public static boolean isTickThread() { return false; }
                            public static boolean isTickThreadFor(ServerLevel level, int cx, int cz) { return true; }
                            public static boolean isTickThreadFor(ServerLevel level, int cx, int cz, int radius) { return true; }
                        }
                        """,
                "fixture/DerivedCoordGuardFixture.java", """
                        package fixture;
                        import stub.BlockPos;
                        import stub.LevelChunk;
                        import stub.ServerLevel;
                        import stub.TickThread;

                        public class DerivedCoordGuardFixture {
                            public Object handleShiftedGuard(ServerLevel level, BlockPos pos) {
                                if (!TickThread.isTickThreadFor(level, pos.getX() >> 4, pos.getZ() >> 4, 8)) {
                                    return null;
                                }
                                return level.getBlockEntity(pos);
                            }

                            public Object handleShiftedGuardMismatch(ServerLevel level, BlockPos posA, BlockPos posB) {
                                if (!TickThread.isTickThreadFor(level, posA.getX() >> 4, posA.getZ() >> 4, 8)) {
                                    return null;
                                }
                                return level.getBlockEntity(posB);
                            }

                            public Object inspectGuardedChunk(ServerLevel level, BlockPos pos) {
                                int cx = pos.getX() >> 4;
                                int cz = pos.getZ() >> 4;
                                if (!TickThread.isTickThreadFor(level, cx, cz)) {
                                    return null;
                                }
                                LevelChunk chunk = level.getChunkIfLoaded(cx, cz);
                                if (chunk == null) {
                                    return null;
                                }
                                return chunk.getBlockEntity(pos);
                            }

                            public void ensureOffTick() {
                                if (TickThread.isTickThread()) {
                                    throw new IllegalStateException("S-005: must run off-tick");
                                }
                            }
                        }
                        """
        ));

        ClassSsaAnalysis analysis = SsaReferenceOwnershipAnalyzer.analyzeClassBytes(
                compiled.get("fixture/DerivedCoordGuardFixture"));
        assertNotNull(analysis);

        MethodSsaAnalysis offTick = findMethod(analysis, "ensureOffTick");
        assertFalse(offTick.invokesRegionAssertion(),
                "Negative TickThread.isTickThread() predicate check must NOT mark method as requiring REGION_TICK");

        MethodSsaAnalysis shifted = findMethod(analysis, "handleShiftedGuard");
        MethodCallEvent guardedCall = findCall(shifted, "getBlockEntity");
        assertTrue(guardedCall.isValueGuarded(guardedCall.arguments().get(0)),
                "pos.getX() >> 4 / pos.getZ() >> 4 guard must discharge pos");

        MethodSsaAnalysis mismatch = findMethod(analysis, "handleShiftedGuardMismatch");
        MethodCallEvent mismatchCall = findCall(mismatch, "getBlockEntity");
        assertFalse(mismatchCall.isValueGuarded(mismatchCall.arguments().get(0)),
                "Guarding posA.getX() >> 4 must NOT discharge distinct SSA value posB");

        MethodSsaAnalysis chunkInspect = findMethod(analysis, "inspectGuardedChunk");
        MethodCallEvent chunkBeCall = findCall(chunkInspect, "getBlockEntity");
        assertTrue(chunkBeCall.isValueGuarded(chunkBeCall.receiver()),
                "LevelChunk returned from guarded getChunkIfLoaded(cx, cz) must inherit region guard");
        assertTrue(chunkBeCall.isValueGuarded(chunkBeCall.arguments().get(0)),
                "pos must remain guarded at chunk.getBlockEntity(pos)");
    }

    @Test
    @DisplayName("Propagates dominating coordinate guards through getBlockEntity lookups while rejecting unguarded lookups")
    void propagatesCoordinateGuardsThroughGetBlockEntityLookups() throws Exception {
        Map<String, byte[]> compiled = compileFixtures(Map.of(
                "fixture/TickThread.java", """
                        package fixture;
                        public final class TickThread {
                            public static boolean isTickThreadFor(ServerLevel level, BlockPos pos) { return true; }
                            public static void ensureTickThread(ServerLevel level, BlockPos pos, String msg) {}
                        }
                        """,
                "fixture/BlockPos.java", """
                        package fixture;
                        public final class BlockPos {
                            public int getX() { return 0; }
                            public int getZ() { return 0; }
                        }
                        """,
                "fixture/BlockEntity.java", """
                        package fixture;
                        public class BlockEntity {
                            public void saveWithFullMetadata() {}
                            public void saveWithoutMetadata() {}
                        }
                        """,
                "fixture/ServerLevel.java", """
                        package fixture;
                        public class ServerLevel {
                            public boolean isLoaded(BlockPos pos) { return true; }
                            public BlockEntity getBlockEntity(BlockPos pos) { return null; }
                        }
                        """,
                "fixture/BlockEntityGuardFixture.java", """
                        package fixture;
                        public class BlockEntityGuardFixture {
                            public boolean predicateGuardedSave(ServerLevel level, BlockPos pos) {
                                if (!TickThread.isTickThreadFor(level, pos) || !level.isLoaded(pos)) {
                                    return false;
                                }
                                BlockEntity be = level.getBlockEntity(pos);
                                if (be != null) {
                                    be.saveWithFullMetadata();
                                }
                                return true;
                            }

                            public void assertionGuardedSave(ServerLevel level, BlockPos pos) {
                                TickThread.ensureTickThread(level, pos, "Cannot capture block entity");
                                BlockEntity be = level.getBlockEntity(pos);
                                if (be != null) {
                                    be.saveWithoutMetadata();
                                }
                            }

                            public boolean predicateGuardedArg(ServerLevel level, BlockPos pos) {
                                if (!TickThread.isTickThreadFor(level, pos)) {
                                    return false;
                                }
                                BlockEntity be = level.getBlockEntity(pos);
                                return matchesBlockEntity(level, be);
                            }

                            private boolean matchesBlockEntity(ServerLevel level, BlockEntity be) {
                                return be != null;
                            }

                            public void unguardedSave(ServerLevel level, BlockPos pos) {
                                BlockEntity be = level.getBlockEntity(pos);
                                if (be != null) {
                                    be.saveWithoutMetadata();
                                }
                            }

                            public void mismatchedPosSave(ServerLevel level, BlockPos posA, BlockPos posB) {
                                if (!TickThread.isTickThreadFor(level, posA)) {
                                    return;
                                }
                                BlockEntity be = level.getBlockEntity(posB);
                                if (be != null) {
                                    be.saveWithoutMetadata();
                                }
                            }
                        }
                        """
        ));

        ClassSsaAnalysis analysis = SsaReferenceOwnershipAnalyzer.analyzeClassBytes(
                compiled.get("fixture/BlockEntityGuardFixture"));
        assertNotNull(analysis);

        MethodCallEvent predSave = findCall(findMethod(analysis, "predicateGuardedSave"), "saveWithFullMetadata");
        assertTrue(predSave.isValueGuarded(predSave.receiver()),
                "BlockEntity returned from getBlockEntity(pos) after isTickThreadFor(level, pos) must inherit guard");

        MethodCallEvent assertSave = findCall(findMethod(analysis, "assertionGuardedSave"), "saveWithoutMetadata");
        assertTrue(assertSave.isValueGuarded(assertSave.receiver()),
                "BlockEntity returned from getBlockEntity(pos) after ensureTickThread(level, pos) must inherit guard");

        MethodCallEvent predArg = findCall(findMethod(analysis, "predicateGuardedArg"), "matchesBlockEntity");
        assertTrue(predArg.isValueGuarded(predArg.arguments().get(1)),
                "BlockEntity returned from guarded getBlockEntity(pos) must be guarded when passed as an argument");

        MethodCallEvent unguarded = findCall(findMethod(analysis, "unguardedSave"), "saveWithoutMetadata");
        assertFalse(unguarded.isValueGuarded(unguarded.receiver()),
                "Unguarded getBlockEntity(pos) must NOT be marked guarded");

        MethodCallEvent mismatched = findCall(findMethod(analysis, "mismatchedPosSave"), "saveWithoutMetadata");
        assertFalse(mismatched.isValueGuarded(mismatched.receiver()),
                "Guarding posA must NOT discharge getBlockEntity(posB)");
    }

    @Test
    @DisplayName("Propagates bounded String constants, path fragments, and target class provenance through SSA")
    void propagatesStringConstantsFragmentsAndReceiverTypeProvenance() throws Exception {
        Map<String, byte[]> compiled = compileFixtures(Map.of(
                "net/minecraft/world/level/chunk/LevelChunkSection.java", """
                        package net.minecraft.world.level.chunk;
                        public class LevelChunkSection {
                            public Object states;
                        }
                        """,
                "fixture/DtoTarget.java", """
                        package fixture;
                        public class DtoTarget {
                            public String data;
                        }
                        """,
                "fixture/ProvenanceFixture.java", """
                        package fixture;
                        import java.io.File;
                        import java.io.RandomAccessFile;
                        import java.lang.reflect.Field;
                        import net.minecraft.world.level.chunk.LevelChunkSection;

                        public class ProvenanceFixture {
                            public Object reflectServerWithPhiField(LevelChunkSection section, boolean useStates) throws Exception {
                                String fieldName = useStates ? "states" : "sections";
                                Field f = section.getClass().getDeclaredField(fieldName);
                                return f.get(section);
                            }

                            public Object reflectServerDynamicName(LevelChunkSection section, String dynamicName) throws Exception {
                                Field f = section.getClass().getDeclaredField(dynamicName);
                                return f.get(section);
                            }

                            public Object reflectDtoStaticClass(DtoTarget dto) throws Exception {
                                Field f = DtoTarget.class.getDeclaredField("data");
                                return f.get(dto);
                            }

                            public Class<?> loadViaForName() throws Exception {
                                return Class.forName("net.minecraft.world.level.chunk.LevelChunkSection");
                            }

                            public RandomAccessFile openRegionMca(File worldDir, int rx, int rz) throws Exception {
                                File mca = new File(worldDir, "region/r." + rx + "." + rz + ".mca");
                                return new RandomAccessFile(mca, "r");
                            }

                            public RandomAccessFile openUnrelatedConfig(File pluginDir) throws Exception {
                                String logNote = "ignored .mca mention in log";
                                if (logNote.isEmpty()) {
                                    throw new IllegalStateException();
                                }
                                File cfg = new File(pluginDir, "config.yml");
                                return new RandomAccessFile(cfg, "r");
                            }
                        }
                        """
        ));

        ClassSsaAnalysis analysis = SsaReferenceOwnershipAnalyzer.analyzeClassBytes(
                compiled.get("fixture/ProvenanceFixture"));
        assertNotNull(analysis);

        MethodSsaAnalysis phiReflect = findMethod(analysis, "reflectServerWithPhiField");
        MethodCallEvent getDeclPhi = findCall(phiReflect, "getDeclaredField");
        assertEquals(Set.of("net/minecraft/world/level/chunk/LevelChunkSection"),
                SsaReferenceOwnershipAnalyzer.resolveTargetClassNames(phiReflect, getDeclPhi.receiver()));
        assertEquals(Set.of("states", "sections"),
                SsaReferenceOwnershipAnalyzer.resolveStringConstants(phiReflect, getDeclPhi.arguments().get(0)));
        MethodCallEvent fieldGetPhi = findCall(phiReflect, "get");
        assertEquals(Set.of("net/minecraft/world/level/chunk/LevelChunkSection"),
                SsaReferenceOwnershipAnalyzer.resolveReflectiveOwnerClassNames(phiReflect, fieldGetPhi.receiver()));
        assertEquals(Set.of("states", "sections"),
                SsaReferenceOwnershipAnalyzer.resolveReflectiveMemberNames(phiReflect, fieldGetPhi.receiver()));

        MethodSsaAnalysis dynReflect = findMethod(analysis, "reflectServerDynamicName");
        MethodCallEvent getDeclDyn = findCall(dynReflect, "getDeclaredField");
        assertEquals(Set.of("net/minecraft/world/level/chunk/LevelChunkSection"),
                SsaReferenceOwnershipAnalyzer.resolveTargetClassNames(dynReflect, getDeclDyn.receiver()));
        assertTrue(SsaReferenceOwnershipAnalyzer.resolveStringConstants(dynReflect, getDeclDyn.arguments().get(0)).isEmpty());

        MethodSsaAnalysis dtoReflect = findMethod(analysis, "reflectDtoStaticClass");
        MethodCallEvent getDeclDto = findCall(dtoReflect, "getDeclaredField");
        assertEquals(Set.of("fixture/DtoTarget"),
                SsaReferenceOwnershipAnalyzer.resolveTargetClassNames(dtoReflect, getDeclDto.receiver()));
        assertEquals(Set.of("data"),
                SsaReferenceOwnershipAnalyzer.resolveStringConstants(dtoReflect, getDeclDto.arguments().get(0)));

        MethodSsaAnalysis forNameMethod = findMethod(analysis, "loadViaForName");
        MethodCallEvent forNameCall = findCall(forNameMethod, "forName");
        assertEquals(Set.of("net/minecraft/world/level/chunk/LevelChunkSection"),
                SsaReferenceOwnershipAnalyzer.resolveTargetClassNames(forNameMethod, forNameCall.returnValue()));

        MethodSsaAnalysis mcaMethod = findMethod(analysis, "openRegionMca");
        MethodCallEvent rafMca = mcaMethod.methodCalls().stream()
                .filter(c -> "java/io/RandomAccessFile".equals(c.target().owner()) && "<init>".equals(c.target().name()))
                .findFirst()
                .orElseThrow();
        Set<String> mcaFrags = SsaReferenceOwnershipAnalyzer.resolveStringFragments(mcaMethod, rafMca.arguments().get(0));
        assertTrue(mcaFrags.stream().anyMatch(s -> s.contains("region/") || s.contains(".mca")),
                "Expected region/.mca fragments flowing into RandomAccessFile#<init>, got: " + mcaFrags);

        MethodSsaAnalysis cfgMethod = findMethod(analysis, "openUnrelatedConfig");
        MethodCallEvent rafCfg = cfgMethod.methodCalls().stream()
                .filter(c -> "java/io/RandomAccessFile".equals(c.target().owner()) && "<init>".equals(c.target().name()))
                .findFirst()
                .orElseThrow();
        Set<String> cfgFrags = SsaReferenceOwnershipAnalyzer.resolveStringFragments(cfgMethod, rafCfg.arguments().get(0));
        assertEquals(Set.of("config.yml"), cfgFrags,
                "Unrelated .mca string literal in same method must NOT flow into RandomAccessFile path argument");
    }

    // -------------------------------------------------------------------------
    // Fixture Compilation Helpers
    // -------------------------------------------------------------------------

    private Map<String, byte[]> compileFixtures(Map<String, String> sources) throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "JDK JavaCompiler must be available in test runtime");

        Path srcRoot = this.tempDir.resolve("src_" + System.nanoTime());
        Path outRoot = this.tempDir.resolve("out_" + System.nanoTime());
        Files.createDirectories(srcRoot);
        Files.createDirectories(outRoot);

        List<String> args = new ArrayList<>();
        args.add("-g"); // include LineNumberTable and LocalVariableTable
        args.add("-d");
        args.add(outRoot.toString());

        for (Map.Entry<String, String> entry : sources.entrySet()) {
            Path file = srcRoot.resolve(entry.getKey());
            Files.createDirectories(file.getParent());
            Files.writeString(file, entry.getValue(), StandardCharsets.UTF_8);
            args.add(file.toString());
        }

        int rc = compiler.run(null, null, null, args.toArray(new String[0]));
        assertEquals(0, rc, "Synthetic fixture compilation failed");

        Map<String, byte[]> classes = new java.util.LinkedHashMap<>();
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

    private static RawMethod findRawMethod(RawClassFile raw, String name) {
        return raw.methods().stream()
                .filter(m -> name.equals(m.name()))
                .findFirst()
                .orElse(null);
    }

    private static MethodSsaAnalysis findMethod(ClassSsaAnalysis cls, String name) {
        return cls.methods().stream()
                .filter(m -> name.equals(m.methodName()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Method not found: " + name));
    }

    private static MethodCallEvent findCall(MethodSsaAnalysis method, String targetName) {
        return method.methodCalls().stream()
                .filter(c -> targetName.equals(c.target().name()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Call not found: " + targetName + " in " + method.methodName()));
    }
}
