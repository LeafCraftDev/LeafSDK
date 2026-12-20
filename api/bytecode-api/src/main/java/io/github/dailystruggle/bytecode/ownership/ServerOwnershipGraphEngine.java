package io.github.dailystruggle.bytecode.ownership;

import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.BridgeStatus;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.ObjectOwnership;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.SafetyDischargeKind;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.ThreadDomain;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.CachedCallEdge;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.CachedFieldAccess;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.CachedFieldDecl;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.CachedMethodFacts;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.ClassCachedRawFacts;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.ClassOwnershipEntry;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.MethodOwnershipSummary;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.OwnershipFinding;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.AnalysisBudget;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.ClassSsaAnalysis;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.FieldAccessEvent;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.MethodCallEvent;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.MethodSsaAnalysis;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.SsaValue;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.ValueKind;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.FieldRef;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.RawClassFile;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.EnumSet;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.stream.Stream;

/**
 * Facade for incremental, content-addressed 4-dimensional server thread-ownership graph scanning.
 *
 * <p>Enforces the strict two-stage concurrency boundary ({@code DSN-3}):
 * <ol>
 *   <li><strong>Stage A (Parallel, stateless):</strong> Compute per-class {@code SHA-256} hashes,
 *       reuse unchanged classes from the previous {@link ServerOwnershipSnapshot}, and run
 *       {@link SsaReferenceOwnershipAnalyzer} in parallel only on new or changed classes into
 *       immutable {@link ClassCachedRawFacts} records.</li>
 *   <li><strong>Stage B (Serial, deterministic):</strong> Merge records in sorted canonical class
 *       order, build CHA + call graph, diff method summary signatures, short-circuit at 0 hops
 *       when contracts are unchanged, or run a single-threaded bounded worklist fixpoint over the
 *       affected caller/callee cone.</li>
 *   <li><strong>Stage C (Serial, pre-emission exclusion):</strong> Discharge thread-safe practices
 *       ({@code final}/immutable, lifecycle-confined, thread-safe/QSBR/region-local types,
 *       consistent locks, causal serialization, SSA-dominating region guards on the exact target
 *       value) <em>before</em> emitting reachable tiered findings ({@code HIGH}, {@code HYGIENE},
 *       {@code BUDGET_EXCEEDED}).</li>
 * </ol>
 *
 * @governedBy ADR-113
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @governedBy ADR-126
 * @governedBy goldleaf-ADR-044
 * @trace REQ-OWN-001
 * @trace REQ-OWN-002
 * @trace REQ-OWN-003
 * @trace REQ-OWN-004
 */
public final class ServerOwnershipGraphEngine {

    public static final String TIER_HIGH = "HIGH";
    public static final String TIER_HYGIENE = "HYGIENE";
    public static final String TIER_BUDGET_EXCEEDED = "BUDGET_EXCEEDED";

    public static final String RULE_WORLD_MISMATCH = "OWN-WORLD-MISMATCH";
    public static final String RULE_CROSS_REGION_WRITE = "OWN-CROSS-REGION-WRITE";
    public static final String RULE_OFF_THREAD_CALL = "OWN-OFF-THREAD-CALL";
    public static final String RULE_STATIC_UNSYNC_COLLECTION = "OWN-STATIC-UNSYNC-COLLECTION";
    public static final String RULE_SHARED_MUTABLE_FIELD = "OWN-SHARED-MUTABLE-FIELD";
    public static final String RULE_ANALYSIS_BUDGET_EXCEEDED = "OWN-ANALYSIS-BUDGET-EXCEEDED";

    private static final int ACC_STATIC = 0x0008;
    private static final int ACC_FINAL = 0x0010;
    private static final int ACC_VOLATILE = 0x0040;
    private static final int ACC_BRIDGE = 0x0040;
    private static final int ACC_INTERFACE = 0x0200;
    private static final int ACC_ABSTRACT = 0x0400;
    private static final int ACC_SYNTHETIC = 0x1000;
    private static final int MAX_CHA_FANOUT = 16;
    private static final int MAX_CALL_CHAIN_DEPTH = 12;

    private ServerOwnershipGraphEngine() {
    }

    /**
     * Execution metrics reported alongside a {@link ServerOwnershipSnapshot}.
     */
    public record ScanMetrics(
            int totalClasses,
            int reanalyzedClasses,
            int unchangedClasses,
            int deletedClasses,
            int dirtyContractMethods,
            int fixpointIterations,
            boolean zeroHopShortCircuit,
            long elapsedMs
    ) {
    }

    /**
     * Complete result of an incremental or cold server ownership scan.
     */
    public record ScanResult(
            ServerOwnershipSnapshot snapshot,
            ScanMetrics metrics
    ) {
    }

    /**
     * Scans one or more class directories and/or JAR files incrementally against an optional
     * previous {@code FULL_CACHE} snapshot.
     */
    public static ScanResult scan(
            List<Path> classInputs,
            ServerOwnershipSnapshot previousSnapshot,
            AnalysisBudget budget,
            String gitRev) throws IOException {
        Objects.requireNonNull(classInputs, "classInputs");
        AnalysisBudget effectiveBudget = budget == null ? AnalysisBudget.DEFAULT : budget;
        long startNanos = System.nanoTime();

        Map<String, byte[]> classBytes = collectClassBytes(classInputs);
        return scanBytesInternal(classBytes, previousSnapshot, effectiveBudget, gitRev, startNanos);
    }

    /**
     * Scans an in-memory map of {@code internalClassName -> classBytes} incrementally against an
     * optional previous {@code FULL_CACHE} snapshot.
     */
    public static ScanResult scanBytes(
            Map<String, byte[]> classBytesByName,
            ServerOwnershipSnapshot previousSnapshot,
            AnalysisBudget budget,
            String gitRev) {
        Objects.requireNonNull(classBytesByName, "classBytesByName");
        AnalysisBudget effectiveBudget = budget == null ? AnalysisBudget.DEFAULT : budget;
        long startNanos = System.nanoTime();
        return scanBytesInternal(classBytesByName, previousSnapshot, effectiveBudget, gitRev, startNanos);
    }

    // -------------------------------------------------------------------------
    // Core Two-Stage Engine (Parallel Extract -> Serial Merge & Fixpoint)
    // -------------------------------------------------------------------------

    private static ScanResult scanBytesInternal(
            Map<String, byte[]> classBytesByName,
            ServerOwnershipSnapshot previousSnapshot,
            AnalysisBudget budget,
            String gitRev,
            long startNanos) {
        boolean hasIncrementalCache = previousSnapshot != null
                && !previousSnapshot.isCompact()
                && !previousSnapshot.rawFactsByClass().isEmpty();
        Map<String, ClassCachedRawFacts> prevRaw = hasIncrementalCache
                ? previousSnapshot.rawFactsByClass()
                : Map.of();

        // Stage A: Parallel stateless SHA-256 hashing + SSA extraction ONLY for changed/new classes.
        List<String> sortedNames = new ArrayList<>(classBytesByName.keySet());
        Collections.sort(sortedNames);

        Map<String, ClassCachedRawFacts> extracted = extractInParallel(
                sortedNames, classBytesByName, prevRaw, budget);

        // Stage B: Deterministic serial merge in canonical class name order.
        TreeMap<String, ClassCachedRawFacts> allRawFacts = new TreeMap<>();
        Set<String> changedClasses = new LinkedHashSet<>();
        int unchangedCount = 0;

        for (String clsName : sortedNames) {
            ClassCachedRawFacts facts = extracted.get(clsName);
            if (facts == null) {
                continue;
            }
            allRawFacts.put(clsName, facts);
            ClassCachedRawFacts prior = prevRaw.get(clsName);
            if (prior != null && prior.classSha256().equals(facts.classSha256())) {
                unchangedCount++;
            } else {
                changedClasses.add(clsName);
            }
        }

        Set<String> deletedClasses = new LinkedHashSet<>();
        if (hasIncrementalCache) {
            for (String prevCls : prevRaw.keySet()) {
                if (!allRawFacts.containsKey(prevCls)) {
                    deletedClasses.add(prevCls);
                }
            }
        }

        // Fast no-op path: zero changed and zero deleted classes -> reuse previous snapshot verbatim.
        if (hasIncrementalCache && changedClasses.isEmpty() && deletedClasses.isEmpty()) {
            long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
            return new ScanResult(
                    previousSnapshot,
                    new ScanMetrics(
                            allRawFacts.size(),
                            0,
                            unchangedCount,
                            0,
                            0,
                            0,
                            true,
                            elapsedMs));
        }

        // Build deterministic Class Hierarchy (CHA), field registry, and method call graph.
        Map<String, String> superByClass = new HashMap<>(allRawFacts.size() * 2);
        Map<String, List<String>> interfacesByClass = new HashMap<>(allRawFacts.size() * 2);
        Map<String, List<String>> subTypesByClass = new HashMap<>(allRawFacts.size() * 2);
        Map<String, CachedFieldDecl> declaredFields = new HashMap<>();
        Map<String, CachedMethodFacts> methodFactsByKey = new HashMap<>();
        Map<String, String> methodOwnerByKey = new HashMap<>();
        Map<String, List<String>> forwardCalls = new HashMap<>();
        Map<String, Set<String>> reverseCallers = new HashMap<>();

        for (ClassCachedRawFacts cls : allRawFacts.values()) {
            String clsName = cls.className();
            superByClass.put(clsName, cls.superClass());
            interfacesByClass.put(clsName, cls.interfaces());
            if (cls.superClass() != null) {
                subTypesByClass.computeIfAbsent(cls.superClass(), k -> new ArrayList<>()).add(clsName);
            }
            for (String iface : cls.interfaces()) {
                subTypesByClass.computeIfAbsent(iface, k -> new ArrayList<>()).add(clsName);
            }
            for (CachedFieldDecl fd : cls.declaredFields()) {
                declaredFields.put(clsName + "#" + fd.name(), fd);
            }
            for (CachedMethodFacts mf : cls.methods()) {
                String mKey = ServerOwnershipSnapshot.methodKeyOf(clsName, mf.methodName(), mf.descriptor());
                methodFactsByKey.put(mKey, mf);
                methodOwnerByKey.put(mKey, clsName);
            }
        }

        // Populate call edges (exact targets + bounded CHA dispatch for abstract/interface calls).
        Map<String, List<ScheduledLambdaEdge>> scheduledLambdasByCaller = new HashMap<>();
        for (Map.Entry<String, CachedMethodFacts> entry : methodFactsByKey.entrySet()) {
            String callerKey = entry.getKey();
            CachedMethodFacts mf = entry.getValue();
            if (mf.callEdges().isEmpty()) {
                continue;
            }
            List<String> targets = new ArrayList<>(mf.callEdges().size());
            Set<String> seenTargets = new HashSet<>();
            for (CachedCallEdge edge : mf.callEdges()) {
                String exactKey = edge.targetKey();
                if (edge.lambdaEdge()) {
                    ThreadDomain handoff = parseHandoffDomain(edge.receiverProvenance());
                    if (handoff != null && methodFactsByKey.containsKey(exactKey)) {
                        scheduledLambdasByCaller
                                .computeIfAbsent(callerKey, k -> new ArrayList<>())
                                .add(new ScheduledLambdaEdge(exactKey, handoff));
                        continue;
                    }
                }
                if (methodFactsByKey.containsKey(exactKey)) {
                    if (seenTargets.add(exactKey)) {
                        targets.add(exactKey);
                        reverseCallers.computeIfAbsent(exactKey, k -> new LinkedHashSet<>()).add(callerKey);
                    }
                } else {
                    // Resolve inherited concrete target up the hierarchy
                    String resolved = resolveMethodKeyUpHierarchy(
                            edge.targetOwner(), edge.targetName(), edge.targetDescriptor(),
                            superByClass, interfacesByClass, methodFactsByKey);
                    if (resolved != null && seenTargets.add(resolved)) {
                        targets.add(resolved);
                        reverseCallers.computeIfAbsent(resolved, k -> new LinkedHashSet<>()).add(callerKey);
                    }
                }
                // Bounded CHA downward dispatch for virtual/interface calls (0xB6 / 0xB9)
                if ((edge.opcode() == 0xB6 || edge.opcode() == 0xB9) && !edge.lambdaEdge()) {
                    List<String> subs = subTypesByClass.get(edge.targetOwner());
                    if (subs != null && subs.size() <= MAX_CHA_FANOUT) {
                        for (String sub : subs) {
                            String subKey = ServerOwnershipSnapshot.methodKeyOf(
                                    sub, edge.targetName(), edge.targetDescriptor());
                            if (methodFactsByKey.containsKey(subKey) && seenTargets.add(subKey)) {
                                targets.add(subKey);
                                reverseCallers.computeIfAbsent(subKey, k -> new LinkedHashSet<>()).add(callerKey);
                            }
                        }
                    }
                }
            }
            if (!targets.isEmpty()) {
                forwardCalls.put(callerKey, targets);
            }
        }

        // Seed method summaries: reuse unchanged summaries from previousSnapshot, compute changed ones.
        Map<String, MethodOwnershipSummary> summaries = new HashMap<>(methodFactsByKey.size() * 2);
        Set<String> dirtyMethods = new LinkedHashSet<>();

        if (hasIncrementalCache) {
            for (Map.Entry<String, MethodOwnershipSummary> prevEntry : previousSnapshot.methodsByKey().entrySet()) {
                String mKey = prevEntry.getKey();
                String owner = prevEntry.getValue().ownerClass();
                if (!deletedClasses.contains(owner) && !changedClasses.contains(owner)
                        && methodFactsByKey.containsKey(mKey)) {
                    summaries.put(mKey, prevEntry.getValue());
                }
            }
            // Invalidate callers of any deleted class's methods
            for (String delCls : deletedClasses) {
                ClassCachedRawFacts delFacts = prevRaw.get(delCls);
                if (delFacts == null) {
                    continue;
                }
                for (CachedMethodFacts mf : delFacts.methods()) {
                    String oldKey = ServerOwnershipSnapshot.methodKeyOf(delCls, mf.methodName(), mf.descriptor());
                    Set<String> callers = reverseCallers.get(oldKey);
                    if (callers != null) {
                        dirtyMethods.addAll(callers);
                    }
                }
            }
            // Recompute changed classes' methods and diff their summary fingerprints!
            for (String chCls : changedClasses) {
                ClassCachedRawFacts clsFacts = allRawFacts.get(chCls);
                if (clsFacts == null) {
                    continue;
                }
                for (CachedMethodFacts mf : clsFacts.methods()) {
                    String mKey = ServerOwnershipSnapshot.methodKeyOf(chCls, mf.methodName(), mf.descriptor());
                    MethodOwnershipSummary recomputed = computeMethodSummary(
                            chCls, mf, summaries, superByClass, interfacesByClass, declaredFields);
                    summaries.put(mKey, recomputed);
                    MethodOwnershipSummary prior = previousSnapshot.methodsByKey().get(mKey);
                    if (prior == null || !prior.summaryFingerprint().equals(recomputed.summaryFingerprint())) {
                        dirtyMethods.add(mKey);
                        Set<String> callers = reverseCallers.get(mKey);
                        if (callers != null) {
                            dirtyMethods.addAll(callers);
                        }
                    }
                }
            }
        } else {
            // Cold scan: initialize all methods and seed entire worklist
            for (ClassCachedRawFacts cls : allRawFacts.values()) {
                for (CachedMethodFacts mf : cls.methods()) {
                    String mKey = ServerOwnershipSnapshot.methodKeyOf(
                            cls.className(), mf.methodName(), mf.descriptor());
                    MethodOwnershipSummary init = computeMethodSummary(
                            cls.className(), mf, summaries, superByClass, interfacesByClass, declaredFields);
                    summaries.put(mKey, init);
                    dirtyMethods.add(mKey);
                }
            }
        }

        boolean zeroHopShortCircuit = hasIncrementalCache && deletedClasses.isEmpty() && dirtyMethods.isEmpty();
        int fixpointIterations = 0;

        // Single-threaded bounded fixpoint propagation over the dirty caller/callee cone (DSN-3).
        if (!zeroHopShortCircuit) {
            Deque<String> worklist = new ArrayDeque<>(dirtyMethods);
            Set<String> inQueue = new HashSet<>(dirtyMethods);
            int maxFixpointSteps = Math.max(20_000, methodFactsByKey.size() * 8);

            while (!worklist.isEmpty() && fixpointIterations < maxFixpointSteps) {
                String mKey = worklist.removeFirst();
                inQueue.remove(mKey);
                CachedMethodFacts mf = methodFactsByKey.get(mKey);
                String owner = methodOwnerByKey.get(mKey);
                if (mf == null || owner == null) {
                    continue;
                }
                fixpointIterations++;
                MethodOwnershipSummary prev = summaries.get(mKey);
                MethodOwnershipSummary next = computeMethodSummary(
                        owner, mf, summaries, superByClass, interfacesByClass, declaredFields);
                if (prev == null || !prev.summaryFingerprint().equals(next.summaryFingerprint())) {
                    summaries.put(mKey, next);
                    Set<String> callers = reverseCallers.get(mKey);
                    if (callers != null) {
                        for (String caller : callers) {
                            if (inQueue.add(caller)) {
                                worklist.addLast(caller);
                            }
                        }
                    }
                    // Also propagate to direct supertypes/interfaces declaring the same signature
                    String sup = superByClass.get(owner);
                    if (sup != null) {
                        String supKey = ServerOwnershipSnapshot.methodKeyOf(sup, mf.methodName(), mf.descriptor());
                        if (methodFactsByKey.containsKey(supKey) && inQueue.add(supKey)) {
                            worklist.addLast(supKey);
                        }
                    }
                }
            }
            // Project concrete CraftBukkit/server implementation contracts onto Bukkit/Paper API interfaces (REQ-OWN-005).
            projectServerImplementationsToApiInterfaces(
                    allRawFacts, summaries, superByClass, interfacesByClass, declaredFields);
        }

        // Stage C: Live Entrypoint Reachability + Pre-Emission Thread-Safe Exclusion Filter + Findings.
        ReachabilityIndex reachability = computeRuntimeReachability(
                allRawFacts, superByClass, interfacesByClass, forwardCalls, scheduledLambdasByCaller);

        FieldDischargeIndex fieldDischarges = computeFieldDischarges(
                allRawFacts, declaredFields, reachability, forwardCalls);

        // Attach computed field discharges back into MethodOwnershipSummary for full transparency
        Map<String, Set<SafetyDischargeKind>> extraDischargesByMethod = fieldDischarges.methodDischarges;
        if (!extraDischargesByMethod.isEmpty()) {
            for (Map.Entry<String, Set<SafetyDischargeKind>> e : extraDischargesByMethod.entrySet()) {
                MethodOwnershipSummary cur = summaries.get(e.getKey());
                if (cur != null && !cur.discharges().containsAll(e.getValue())) {
                    EnumSet<SafetyDischargeKind> merged = EnumSet.noneOf(SafetyDischargeKind.class);
                    merged.addAll(cur.discharges());
                    merged.addAll(e.getValue());
                    summaries.put(e.getKey(), withDischarges(cur, merged));
                }
            }
        }

        List<OwnershipFinding> findings = emitReachableUndischargedFindings(
                allRawFacts,
                summaries,
                declaredFields,
                reachability,
                fieldDischarges,
                superByClass,
                interfacesByClass);

        // Build final deterministic ClassOwnershipEntry map in sorted class order.
        Map<String, ClassOwnershipEntry> classEntries = new LinkedHashMap<>(allRawFacts.size() * 2);
        for (ClassCachedRawFacts cls : allRawFacts.values()) {
            List<MethodOwnershipSummary> clsSummaries = new ArrayList<>(cls.methods().size());
            for (CachedMethodFacts mf : cls.methods()) {
                String mKey = ServerOwnershipSnapshot.methodKeyOf(
                        cls.className(), mf.methodName(), mf.descriptor());
                MethodOwnershipSummary ms = summaries.get(mKey);
                if (ms != null) {
                    clsSummaries.add(ms);
                }
            }
            classEntries.put(cls.className(), new ClassOwnershipEntry(
                    cls.className(),
                    cls.classSha256(),
                    cls.superClass(),
                    cls.interfaces(),
                    clsSummaries));
        }

        ServerOwnershipSnapshot snapshot = new ServerOwnershipSnapshot(
                ServerOwnershipSnapshot.SCHEMA_VERSION,
                false,
                System.currentTimeMillis(),
                gitRev == null ? "" : gitRev,
                classEntries,
                findings,
                allRawFacts);

        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
        return new ScanResult(
                snapshot,
                new ScanMetrics(
                        allRawFacts.size(),
                        changedClasses.size(),
                        unchangedCount,
                        deletedClasses.size(),
                        dirtyMethods.size(),
                        fixpointIterations,
                        zeroHopShortCircuit,
                        elapsedMs));
    }

    // -------------------------------------------------------------------------
    // Stage A: Parallel Stateless SHA-256 + SSA Fact Extraction (DSN-3)
    // -------------------------------------------------------------------------

    private static Map<String, ClassCachedRawFacts> extractInParallel(
            List<String> sortedNames,
            Map<String, byte[]> classBytesByName,
            Map<String, ClassCachedRawFacts> prevRaw,
            AnalysisBudget budget) {
        if (sortedNames.isEmpty()) {
            return Map.of();
        }
        int threads = Math.min(8, Math.max(1, Runtime.getRuntime().availableProcessors()));
        if (sortedNames.size() < 32 || threads == 1) {
            Map<String, ClassCachedRawFacts> result = new HashMap<>(sortedNames.size() * 2);
            for (String name : sortedNames) {
                ClassCachedRawFacts facts = extractOne(name, classBytesByName.get(name), prevRaw.get(name), budget);
                if (facts != null) {
                    result.put(name, facts);
                }
            }
            return result;
        }

        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            int chunkSize = Math.max(16, (sortedNames.size() + threads * 4 - 1) / (threads * 4));
            List<Callable<Map<String, ClassCachedRawFacts>>> tasks = new ArrayList<>();
            for (int start = 0; start < sortedNames.size(); start += chunkSize) {
                int from = start;
                int to = Math.min(sortedNames.size(), start + chunkSize);
                tasks.add(() -> {
                    Map<String, ClassCachedRawFacts> local = new HashMap<>((to - from) * 2);
                    for (int i = from; i < to; i++) {
                        String name = sortedNames.get(i);
                        ClassCachedRawFacts facts = extractOne(
                                name, classBytesByName.get(name), prevRaw.get(name), budget);
                        if (facts != null) {
                            local.put(name, facts);
                        }
                    }
                    return local;
                });
            }

            List<Future<Map<String, ClassCachedRawFacts>>> futures = pool.invokeAll(tasks);
            Map<String, ClassCachedRawFacts> merged = new HashMap<>(sortedNames.size() * 2);
            for (Future<Map<String, ClassCachedRawFacts>> f : futures) {
                merged.putAll(f.get());
            }
            return merged;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted during parallel class ownership extraction", e);
        } catch (ExecutionException e) {
            throw new IllegalStateException("Failed during parallel class ownership extraction", e.getCause());
        } finally {
            pool.shutdownNow();
        }
    }

    private static ClassCachedRawFacts extractOne(
            String expectedName,
            byte[] bytes,
            ClassCachedRawFacts cachedPrior,
            AnalysisBudget budget) {
        if (bytes == null || bytes.length < 24) {
            return null;
        }
        String sha256 = sha256Hex(bytes);
        if (cachedPrior != null && sha256.equals(cachedPrior.classSha256())) {
            return cachedPrior;
        }
        ClassSsaAnalysis ssa = SsaReferenceOwnershipAnalyzer.analyzeClassBytes(bytes, budget);
        if (ssa == null) {
            return null;
        }
        RawClassFile raw = ssa.rawClass();
        String clsName = raw.thisClass() != null ? raw.thisClass() : expectedName;

        List<CachedFieldDecl> fieldDecls = new ArrayList<>(raw.declaredFields().size());
        for (FieldRef fd : raw.declaredFields()) {
            fieldDecls.add(new CachedFieldDecl(fd.name(), fd.descriptor(), fd.accessFlags()));
        }

        List<CachedMethodFacts> methodFacts = new ArrayList<>(ssa.methods().size());
        for (MethodSsaAnalysis ms : ssa.methods()) {
            methodFacts.add(toCachedMethodFacts(ms));
        }

        return new ClassCachedRawFacts(
                clsName,
                sha256,
                raw.accessFlags(),
                raw.superClass(),
                raw.interfaces(),
                fieldDecls,
                methodFacts);
    }

    private static CachedMethodFacts toCachedMethodFacts(MethodSsaAnalysis ms) {
        List<CachedFieldAccess> fieldAccesses = new ArrayList<>(ms.fieldAccesses().size());
        for (FieldAccessEvent ev : ms.fieldAccesses()) {
            boolean recvIsThis = ev.receiver() != null && ev.receiver().kind() == ValueKind.THIS;
            boolean recvIsFresh = ev.receiver() != null && ev.receiver().kind() == ValueKind.FRESH_NEW;
            boolean recvGuarded = !ev.staticAccess() && ev.isValueGuarded(ev.receiver());
            boolean initSyncWrapper = ev.write() && isThreadSafeInitValue(ev.writtenValue());
            fieldAccesses.add(new CachedFieldAccess(
                    ev.sourceLine(),
                    ev.write(),
                    ev.staticAccess(),
                    ev.fieldRef().owner(),
                    ev.fieldRef().name(),
                    ev.fieldRef().descriptor(),
                    ev.receiver() != null ? ev.receiver().provenanceKey() : null,
                    ev.receiver() != null ? ev.receiver().typeDescriptor() : null,
                    recvGuarded,
                    recvIsThis,
                    recvIsFresh,
                    new ArrayList<>(ev.activeLocks()),
                    initSyncWrapper));
        }

        // Pre-scan scheduler handoff calls so lambdas passed to RegionizedServer#addTask /
        // EntityScheduler#schedule / AsyncScheduler#runNow are re-rooted in their target domain (DSN-1).
        Map<String, ThreadDomain> handoffDomainByLambdaKey = new HashMap<>();
        for (MethodCallEvent ev : ms.methodCalls()) {
            if (ev.lambdaMetafactory()) {
                continue;
            }
            ThreadDomain targetDomain = OwnershipLattice.classifySchedulerHandoffTargetDomain(
                    ev.target().owner(), ev.target().name());
            if (targetDomain == null) {
                continue;
            }
            for (SsaValue arg : ev.arguments()) {
                if (arg != null && arg.lambdaTarget() != null) {
                    String lKey = ServerOwnershipSnapshot.methodKeyOf(
                            arg.lambdaTarget().owner(),
                            arg.lambdaTarget().name(),
                            arg.lambdaTarget().descriptor());
                    handoffDomainByLambdaKey.put(lKey, targetDomain);
                }
            }
        }

        List<CachedCallEdge> callEdges = new ArrayList<>(ms.methodCalls().size());
        for (MethodCallEvent ev : ms.methodCalls()) {
            String targetOwner = ev.lambdaMetafactory() && ev.lambdaTarget() != null
                    ? ev.lambdaTarget().owner()
                    : ev.target().owner();
            String targetName = ev.lambdaMetafactory() && ev.lambdaTarget() != null
                    ? ev.lambdaTarget().name()
                    : ev.target().name();
            String targetDesc = ev.lambdaMetafactory() && ev.lambdaTarget() != null
                    ? ev.lambdaTarget().descriptor()
                    : ev.target().descriptor();

            String recvKind = originKindOf(ev.receiver());
            String recvMethod = originMethodOf(ev.receiver());
            boolean recvGuarded = ev.isValueGuarded(ev.receiver());

            List<String> argKinds = new ArrayList<>(ev.arguments().size());
            List<String> argMethods = new ArrayList<>(ev.arguments().size());
            List<Boolean> argGuarded = new ArrayList<>(ev.arguments().size());
            for (SsaValue arg : ev.arguments()) {
                argKinds.add(originKindOf(arg));
                argMethods.add(originMethodOf(arg));
                argGuarded.add(ev.isValueGuarded(arg));
            }

            // ADR-044 Class-1 read-only compatibility path: PaperCompatLocalitySpi-guarded CHECK lookup
            if ("getBlockEntity".equals(targetName)
                    && ev.activeGuardKeys().contains(SsaReferenceOwnershipAnalyzer.GUARD_KEY_ADR044_LOCALITY_ACTIVE)
                    && argKinds.size() >= 2
                    && argKinds.get(1) != null
                    && argKinds.get(1).endsWith("#CHECK")) {
                recvGuarded = true;
                argGuarded.set(0, true);
            }

            String recvProv = ev.receiver() != null ? ev.receiver().provenanceKey() : null;
            if (ev.lambdaMetafactory() && ev.lambdaTarget() != null) {
                String lKey = ServerOwnershipSnapshot.methodKeyOf(targetOwner, targetName, targetDesc);
                ThreadDomain handoff = handoffDomainByLambdaKey.get(lKey);
                if (handoff != null) {
                    recvProv = HANDOFF_PREFIX + handoff.name();
                }
            }

            callEdges.add(new CachedCallEdge(
                    ev.sourceLine(),
                    ev.opcode(),
                    targetOwner,
                    targetName,
                    targetDesc,
                    ev.lambdaMetafactory(),
                    recvProv,
                    recvKind,
                    recvMethod,
                    recvGuarded,
                    argKinds,
                    argMethods,
                    argGuarded,
                    new ArrayList<>(ev.activeLocks())));
        }

        ObjectOwnership localRet = OwnershipLattice.classifyKnownReturnOwnership(
                ms.ownerClass(), ms.methodName(), ms.descriptor());
        if (localRet == ObjectOwnership.UNKNOWN) {
            for (SsaValue ret : ms.returnValues()) {
                if (ret.kind() == ValueKind.FRESH_NEW) {
                    localRet = ObjectOwnership.join(localRet, ObjectOwnership.OWNED_LOCAL);
                } else if (ret.kind() == ValueKind.STATIC_FIELD) {
                    localRet = ObjectOwnership.join(localRet, ObjectOwnership.GLOBAL_SHARED);
                } else if (ret.kind() == ValueKind.CALL_RESULT && ret.ownerClass() != null) {
                    ObjectOwnership known = OwnershipLattice.classifyKnownReturnOwnership(
                            ret.ownerClass(), ret.memberName(), ret.memberDescriptor());
                    localRet = ObjectOwnership.join(localRet, known);
                }
            }
        }

        return new CachedMethodFacts(
                ms.methodName(),
                ms.descriptor(),
                ms.accessFlags(),
                ms.firstSourceLine(),
                ms.budgetExceeded(),
                ms.budgetReason(),
                ms.invokesRegionAssertion(),
                ms.acquiresAnyLock(),
                localRet,
                fieldAccesses,
                callEdges);
    }

    private static boolean isThreadSafeInitValue(SsaValue val) {
        if (val == null) {
            return false;
        }
        if (val.typeDescriptor() != null
                && (OwnershipLattice.isThreadSafeType(val.typeDescriptor())
                || OwnershipLattice.isQsbrOrRegionLocalType(val.typeDescriptor()))) {
            return true;
        }
        if (val.kind() == ValueKind.CALL_RESULT && "java/util/Collections".equals(val.ownerClass())) {
            String m = val.memberName();
            return m != null && (m.startsWith("synchronized") || m.startsWith("unmodifiable")
                    || m.startsWith("empty") || m.startsWith("singleton"));
        }
        if (val.kind() == ValueKind.CALL_RESULT && val.ownerClass() != null) {
            if ("java/util/Map".equals(val.ownerClass())
                    || "java/util/List".equals(val.ownerClass())
                    || "java/util/Set".equals(val.ownerClass())) {
                return "of".equals(val.memberName()) || "copyOf".equals(val.memberName());
            }
            if (val.ownerClass().startsWith("com/google/common/collect/Immutable")) {
                return true;
            }
        }
        return false;
    }

    private static String originKindOf(SsaValue v) {
        if (v == null || v.kind() == ValueKind.UNKNOWN) {
            return "UNKNOWN";
        }
        return switch (v.kind()) {
            case THIS -> "THIS";
            case PARAM -> "PARAM:" + v.paramIndex();
            case FRESH_NEW -> "FRESH";
            case STATIC_FIELD -> "STATIC:" + v.ownerClass() + "#" + v.memberName();
            case INSTANCE_FIELD -> "FIELD:" + v.ownerClass() + "#" + v.memberName();
            case CALL_RESULT -> "CALL";
            case CHECKCAST -> v.paramIndex() >= 0
                    ? "PARAM:" + v.paramIndex()
                    : (v.memberName() != null ? "CALL" : "CAST");
            case LAMBDA -> "LAMBDA";
            case CONST -> "CONST";
            default -> "UNKNOWN";
        };
    }

    private static String originMethodOf(SsaValue v) {
        if (v == null) {
            return null;
        }
        if ((v.kind() == ValueKind.CALL_RESULT || v.kind() == ValueKind.CHECKCAST)
                && v.ownerClass() != null && v.memberName() != null && v.memberDescriptor() != null) {
            return ServerOwnershipSnapshot.methodKeyOf(v.ownerClass(), v.memberName(), v.memberDescriptor());
        }
        return null;
    }

    // -------------------------------------------------------------------------
    // Stage B: Deterministic Method Summary Computation
    // -------------------------------------------------------------------------

    private static MethodOwnershipSummary computeMethodSummary(
            String ownerClass,
            CachedMethodFacts mf,
            Map<String, MethodOwnershipSummary> currentSummaries,
            Map<String, String> superByClass,
            Map<String, List<String>> interfacesByClass,
            Map<String, CachedFieldDecl> declaredFields) {
        if ("<init>".equals(mf.methodName()) || "<clinit>".equals(mf.methodName())) {
            EnumSet<SafetyDischargeKind> discharges = EnumSet.of(SafetyDischargeKind.LIFECYCLE_CONFINED);
            return buildSummary(
                    ownerClass, mf.methodName(), mf.descriptor(),
                    ThreadDomain.SINGLE_THREAD_LIFECYCLE,
                    defaultParamReqs(mf.descriptor()),
                    ObjectOwnership.OWNED_LOCAL,
                    BridgeStatus.NONE,
                    discharges,
                    false,
                    mf.invokesRegionAssertion());
        }

        // Folia/Paper scheduler submission methods (RegionScheduler#run, GlobalRegionScheduler#run,
        // EntityScheduler#run, AsyncScheduler#runNow) are thread-safe entrypoints callable from any thread.
        if (isThreadSafeSchedulerSubmissionMethod(ownerClass, mf.methodName())) {
            return buildSummary(
                    ownerClass, mf.methodName(), mf.descriptor(),
                    ThreadDomain.ANY,
                    defaultParamReqs(mf.descriptor()),
                    ObjectOwnership.UNKNOWN,
                    BridgeStatus.NONE,
                    EnumSet.noneOf(SafetyDischargeKind.class),
                    false,
                    false);
        }

        ThreadDomain reqDomain = OwnershipLattice.seedKnownMethodRequiredDomain(
                ownerClass, mf.methodName(), mf.descriptor());
        if (mf.invokesRegionAssertion()) {
            reqDomain = ThreadDomain.joinRequirement(reqDomain, ThreadDomain.REGION_TICK);
        }

        List<String> paramDescs = BytecodeSsaLifter.parseMethodParamDescriptors(mf.descriptor());
        List<ObjectOwnership> paramReqs = new ArrayList<>(paramDescs.size());
        for (int i = 0; i < paramDescs.size(); i++) {
            paramReqs.add(ObjectOwnership.UNKNOWN);
        }

        ObjectOwnership retOwnership = mf.localReturnOwnership();
        BridgeStatus bridge = OwnershipLattice.classifyAdr044BridgeStatus(
                ownerClass, mf.methodName(), mf.descriptor());
        EnumSet<SafetyDischargeKind> discharges = EnumSet.noneOf(SafetyDischargeKind.class);
        if (mf.acquiresAnyLock()) {
            discharges.add(SafetyDischargeKind.LOCK_GUARDED);
        }

        boolean mutatesShared = false;
        BridgeStatus delegatedBridge = BridgeStatus.NONE;
        boolean sawUnbridgedDomainReq = reqDomain != ThreadDomain.ANY && reqDomain != ThreadDomain.SINGLE_THREAD_LIFECYCLE;
        for (CachedFieldAccess fa : mf.fieldAccesses()) {
            if (fa.write() && fa.staticAccess()) {
                CachedFieldDecl decl = declaredFields.get(fa.fieldOwner() + "#" + fa.fieldName());
                boolean isFinal = decl != null && (decl.accessFlags() & ACC_FINAL) != 0;
                if (!isFinal
                        && !OwnershipLattice.isThreadSafeType(fa.fieldDescriptor())
                        && !OwnershipLattice.isQsbrOrRegionLocalType(fa.fieldDescriptor())) {
                    mutatesShared = true;
                }
            }
            if (fa.receiverGuarded()) {
                discharges.add(SafetyDischargeKind.REGION_GUARD_DOMINATED);
            }
        }

        for (CachedCallEdge edge : mf.callEdges()) {
            if (edge.receiverGuarded() || edge.argGuarded().contains(Boolean.TRUE)) {
                discharges.add(SafetyDischargeKind.REGION_GUARD_DOMINATED);
            }
            // Detect direct GoldLeaf ADR-044 locality routing/read-audit hooks inside the method body itself.
            BridgeStatus directRouterBridge = classifyDirectGoldLeafRouterHook(
                    edge.targetOwner(), edge.targetName());
            if (directRouterBridge != BridgeStatus.NONE && bridge == BridgeStatus.NONE) {
                bridge = directRouterBridge;
            }
            // Do not propagate thread domain requirements across async/scheduler handoff calls or handoff lambdas
            boolean isHandoff = isAsyncDispatchCall(edge.targetOwner(), edge.targetName())
                    || OwnershipLattice.classifySchedulerHandoffTargetDomain(edge.targetOwner(), edge.targetName()) != null
                    || (edge.lambdaEdge() && parseHandoffDomain(edge.receiverProvenance()) != null);
            MethodOwnershipSummary callee = lookupSummaryWithHierarchy(
                    edge.targetOwner(), edge.targetName(), edge.targetDescriptor(),
                    currentSummaries, superByClass, interfacesByClass);
            if (!isHandoff) {
                ThreadDomain calleeDomain = callee != null
                        ? callee.requiredThreadDomain()
                        : OwnershipLattice.seedKnownMethodRequiredDomain(
                                edge.targetOwner(), edge.targetName(), edge.targetDescriptor());
                BridgeStatus calleeBridge = callee != null && callee.bridgeStatus() != BridgeStatus.NONE
                        ? callee.bridgeStatus()
                        : OwnershipLattice.classifyAdr044BridgeStatus(
                                edge.targetOwner(), edge.targetName(), edge.targetDescriptor());
                if (calleeBridge != BridgeStatus.NONE && delegatedBridge == BridgeStatus.NONE) {
                    delegatedBridge = calleeBridge;
                }
                // Only propagate REGION_TICK / GLOBAL_REGION if not explicitly bridged or guarded
                if (calleeDomain != ThreadDomain.ANY && calleeDomain != ThreadDomain.SINGLE_THREAD_LIFECYCLE) {
                    if (calleeBridge == BridgeStatus.NONE) {
                        reqDomain = ThreadDomain.joinRequirement(reqDomain, calleeDomain);
                        sawUnbridgedDomainReq = true;
                    }
                }
            }

            // Propagate parameter ownership requirements from callees, region assertions, and region trap sinks
            boolean calleeTrap = OwnershipLattice.isKnownRegionTrapSink(edge.targetOwner(), edge.targetName());
            boolean calleeReceiverOnlyTrap = OwnershipLattice.isReceiverOnlyRegionTrapSink(edge.targetOwner(), edge.targetName());
            boolean calleeCoordTrap = (calleeTrap && !calleeReceiverOnlyTrap)
                    || isForeignBlockEntityOrChunkSink(edge.targetOwner(), edge.targetName());
            boolean isRegionAssertionCall = (edge.targetOwner().endsWith("/TickThread")
                    || "TickThread".equals(edge.targetOwner()))
                    && ("ensureTickThread".equals(edge.targetName())
                    || "ensureTickThreadFor".equals(edge.targetName()));
            List<String> targetArgDescs = isRegionAssertionCall
                    ? BytecodeSsaLifter.parseMethodParamDescriptors(edge.targetDescriptor())
                    : List.of();
            if (calleeTrap && edge.receiverOriginKind() != null
                    && edge.receiverOriginKind().startsWith("PARAM:")
                    && !edge.receiverGuarded()) {
                int pIdx = parseParamIndex(edge.receiverOriginKind());
                if (pIdx >= 0 && pIdx < paramReqs.size()) {
                    paramReqs.set(pIdx, ObjectOwnership.OWNED_CURRENT_REGION);
                }
            }
            for (int a = 0; a < edge.argOriginKinds().size(); a++) {
                String ak = edge.argOriginKinds().get(a);
                boolean guarded = a < edge.argGuarded().size() && edge.argGuarded().get(a);
                if (guarded || ak == null || !ak.startsWith("PARAM:")) {
                    continue;
                }
                int pIdx = parseParamIndex(ak);
                if (pIdx < 0 || pIdx >= paramReqs.size()) {
                    continue;
                }
                boolean assertionTargetArg = false;
                if (isRegionAssertionCall && a < targetArgDescs.size()) {
                    String td = targetArgDescs.get(a);
                    assertionTargetArg = td.startsWith("L")
                            && !"Ljava/lang/String;".equals(td)
                            && !"Lnet/minecraft/world/level/Level;".equals(td)
                            && !"Lnet/minecraft/server/level/ServerLevel;".equals(td)
                            && !"Lorg/bukkit/World;".equals(td);
                }
                boolean argRequiresOwned = calleeCoordTrap
                        || assertionTargetArg
                        || (callee != null && a < callee.paramOwnershipReqs().size()
                        && callee.paramOwnershipReqs().get(a) == ObjectOwnership.OWNED_CURRENT_REGION);
                if (argRequiresOwned) {
                    paramReqs.set(pIdx, ObjectOwnership.OWNED_CURRENT_REGION);
                }
            }

            // Detect static unsynchronized collection mutation
            if (OwnershipLattice.isCollectionMutationMethod(edge.targetOwner(), edge.targetName())
                    && edge.receiverOriginKind() != null
                    && edge.receiverOriginKind().startsWith("STATIC:")) {
                mutatesShared = true;
            }

            // Propagate return ownership only when the return type is not an immutable non-coordinate value
            // and is descriptor-compatible with the foreign callee return type.
            if (callee != null && callee.returnOwnership() == ObjectOwnership.FOREIGN_OR_ANY_REGION
                    && !mf.descriptor().endsWith(")V")) {
                String myRet = BytecodeSsaLifter.parseReturnDescriptor(mf.descriptor());
                String calleeRet = BytecodeSsaLifter.parseReturnDescriptor(edge.targetDescriptor());
                if (myRet.startsWith("L") && calleeRet.startsWith("L")
                        && !OwnershipLattice.isNonCoordinateImmutableValueDescriptor(myRet)
                        && (myRet.equals(calleeRet) || "Ljava/lang/Object;".equals(myRet)
                        || isAssignableDescriptor(calleeRet, myRet, superByClass, interfacesByClass))) {
                    retOwnership = ObjectOwnership.join(retOwnership, ObjectOwnership.FOREIGN_OR_ANY_REGION);
                }
            }
        }

        if (bridge == BridgeStatus.NONE && !sawUnbridgedDomainReq && delegatedBridge != BridgeStatus.NONE) {
            bridge = delegatedBridge;
        }
        return buildSummary(
                ownerClass, mf.methodName(), mf.descriptor(),
                reqDomain, paramReqs, retOwnership, bridge,
                discharges, mutatesShared, mf.invokesRegionAssertion());
    }

    private static BridgeStatus classifyDirectGoldLeafRouterHook(String targetOwner, String targetName) {
        if (targetOwner == null || targetName == null) {
            return BridgeStatus.NONE;
        }
        if ("io/papermc/paper/spi/PaperCompatLocalitySpi".equals(targetOwner)) {
            if ("recordImplicitReadAudit".equals(targetName)) {
                return BridgeStatus.ADR044_STATUS_PLANE_READ;
            }
            if ("recordImplicitMutationAudit".equals(targetName) || targetName.startsWith("dispatch")) {
                return BridgeStatus.ADR044_LOCALITY_SPI;
            }
        }
        if (targetOwner.startsWith("org/bukkit/craftbukkit/entity/Craft")) {
            if ("routeEntityMutationIfOffRegion".equals(targetName)) {
                return BridgeStatus.ADR044_LOCALITY_SPI;
            }
            if ("canReadEntityStateOffRegion".equals(targetName)) {
                return BridgeStatus.ADR044_STATUS_PLANE_READ;
            }
        }
        return BridgeStatus.NONE;
    }

    private static boolean isThreadSafeSchedulerSubmissionMethod(String ownerClass, String methodName) {
        if (ownerClass == null || methodName == null) {
            return false;
        }
        if (ownerClass.startsWith("io/papermc/paper/threadedregions/scheduler/")
                && (ownerClass.endsWith("RegionScheduler")
                || ownerClass.endsWith("GlobalRegionScheduler")
                || ownerClass.endsWith("EntityScheduler")
                || ownerClass.endsWith("AsyncScheduler"))) {
            return "run".equals(methodName)
                    || "execute".equals(methodName)
                    || "runDelayed".equals(methodName)
                    || "runAtFixedRate".equals(methodName)
                    || "runNow".equals(methodName)
                    || "schedule".equals(methodName);
        }
        return false;
    }

    /**
     * Deterministic serial post-fixpoint projection from concrete CraftBukkit/Paper/NMS server
     * implementors up onto public Bukkit/Paper API interfaces so first-read plugin analysis
     * resolves exact server thread-domain and parameter-ownership contracts through API calls.
     */
    private static void projectServerImplementationsToApiInterfaces(
            TreeMap<String, ClassCachedRawFacts> allRawFacts,
            Map<String, MethodOwnershipSummary> summaries,
            Map<String, String> superByClass,
            Map<String, List<String>> interfacesByClass,
            Map<String, CachedFieldDecl> declaredFields) {
        // 1. Reset API interface base summaries from raw facts so incremental & cold scans stay bit-identical.
        for (ClassCachedRawFacts cls : allRawFacts.values()) {
            if (!isApiContractTarget(cls)) {
                continue;
            }
            for (CachedMethodFacts mf : cls.methods()) {
                String apiKey = ServerOwnershipSnapshot.methodKeyOf(
                        cls.className(), mf.methodName(), mf.descriptor());
                MethodOwnershipSummary base = computeMethodSummary(
                        cls.className(), mf, summaries, superByClass, interfacesByClass, declaredFields);
                summaries.put(apiKey, base);
            }
        }

        // 2. Collect concrete server implementor summaries mapped to each declared API method key.
        Map<String, List<MethodOwnershipSummary>> implsByApiMethod = new LinkedHashMap<>();
        for (ClassCachedRawFacts cls : allRawFacts.values()) {
            if (!isConcreteServerImplementor(cls)) {
                continue;
            }
            List<String> apiSupertypes = collectApiSupertypes(
                    cls.className(), allRawFacts, superByClass, interfacesByClass);
            if (apiSupertypes.isEmpty()) {
                continue;
            }
            for (CachedMethodFacts mf : cls.methods()) {
                if ("<init>".equals(mf.methodName()) || "<clinit>".equals(mf.methodName())) {
                    continue;
                }
                if ((mf.accessFlags() & (ACC_SYNTHETIC | ACC_BRIDGE | ACC_ABSTRACT)) != 0) {
                    continue;
                }
                String implKey = ServerOwnershipSnapshot.methodKeyOf(
                        cls.className(), mf.methodName(), mf.descriptor());
                MethodOwnershipSummary implSummary = summaries.get(implKey);
                if (implSummary == null) {
                    continue;
                }
                for (String apiCls : apiSupertypes) {
                    String apiKey = ServerOwnershipSnapshot.methodKeyOf(
                            apiCls, mf.methodName(), mf.descriptor());
                    if (summaries.containsKey(apiKey)) {
                        implsByApiMethod.computeIfAbsent(apiKey, ignored -> new ArrayList<>(2)).add(implSummary);
                    }
                }
            }
        }

        // 3. Deterministically join implementor contracts onto each API interface method summary.
        for (Map.Entry<String, List<MethodOwnershipSummary>> e : implsByApiMethod.entrySet()) {
            String apiKey = e.getKey();
            MethodOwnershipSummary base = summaries.get(apiKey);
            if (base == null) {
                continue;
            }
            ThreadDomain reqDomain = base.requiredThreadDomain();
            List<ObjectOwnership> paramReqs = new ArrayList<>(base.paramOwnershipReqs());
            ObjectOwnership retOwn = base.returnOwnership();
            BridgeStatus bridge = base.bridgeStatus();
            EnumSet<SafetyDischargeKind> discharges = EnumSet.noneOf(SafetyDischargeKind.class);
            discharges.addAll(base.discharges());
            boolean mutatesShared = base.mutatesSharedState();
            boolean invokesAssert = base.invokesRegionAssertion();

            BridgeStatus commonImplBridge = null;
            boolean sawUnbridgedRestrictedImpl = false;

            for (MethodOwnershipSummary impl : e.getValue()) {
                ThreadDomain id = impl.requiredThreadDomain();
                boolean restricted = id != ThreadDomain.ANY && id != ThreadDomain.SINGLE_THREAD_LIFECYCLE;
                if (impl.bridgeStatus() == BridgeStatus.NONE && restricted) {
                    reqDomain = ThreadDomain.joinRequirement(reqDomain, id);
                    sawUnbridgedRestrictedImpl = true;
                }
                List<ObjectOwnership> implParams = impl.paramOwnershipReqs();
                for (int i = 0; i < Math.min(paramReqs.size(), implParams.size()); i++) {
                    if (implParams.get(i) == ObjectOwnership.OWNED_CURRENT_REGION) {
                        paramReqs.set(i, ObjectOwnership.OWNED_CURRENT_REGION);
                    }
                }
                retOwn = ObjectOwnership.join(retOwn, impl.returnOwnership());
                mutatesShared |= impl.mutatesSharedState();
                invokesAssert |= impl.invokesRegionAssertion();
                if (impl.bridgeStatus() != BridgeStatus.NONE && commonImplBridge == null) {
                    commonImplBridge = impl.bridgeStatus();
                }
            }
            if (bridge == BridgeStatus.NONE && !sawUnbridgedRestrictedImpl && commonImplBridge != null) {
                bridge = commonImplBridge;
            }
            MethodOwnershipSummary projected = buildSummary(
                    base.ownerClass(), base.methodName(), base.descriptor(),
                    reqDomain, paramReqs, retOwn, bridge,
                    discharges, mutatesShared, invokesAssert);
            summaries.put(apiKey, projected);
        }

        // Second pass: propagate newly-projected API bridges through pure delegating concrete overrides
        // (e.g., CraftEnderDragonPart#damage delegating to EnderDragon#damage -> CraftLivingEntity#damage).
        boolean promotedAnyDelegator = false;
        for (ClassCachedRawFacts cls : allRawFacts.values()) {
            if (!isConcreteServerImplementor(cls)) {
                continue;
            }
            for (CachedMethodFacts mf : cls.methods()) {
                String implKey = ServerOwnershipSnapshot.methodKeyOf(cls.className(), mf.methodName(), mf.descriptor());
                MethodOwnershipSummary cur = summaries.get(implKey);
                if (cur == null || cur.bridgeStatus() != BridgeStatus.NONE) {
                    continue;
                }
                if (cur.requiredThreadDomain() == ThreadDomain.ANY
                        || cur.requiredThreadDomain() == ThreadDomain.SINGLE_THREAD_LIFECYCLE) {
                    continue;
                }
                BridgeStatus delegated = BridgeStatus.NONE;
                boolean sawUnbridgedCall = false;
                for (CachedCallEdge edge : mf.callEdges()) {
                    MethodOwnershipSummary callee = lookupSummaryWithHierarchy(
                            edge.targetOwner(), edge.targetName(), edge.targetDescriptor(),
                            summaries, superByClass, interfacesByClass);
                    if (callee == null) {
                        continue;
                    }
                    if (callee.bridgeStatus() != BridgeStatus.NONE) {
                        if (delegated == BridgeStatus.NONE) {
                            delegated = callee.bridgeStatus();
                        }
                    } else if (callee.requiredThreadDomain() != ThreadDomain.ANY
                            && callee.requiredThreadDomain() != ThreadDomain.SINGLE_THREAD_LIFECYCLE) {
                        sawUnbridgedCall = true;
                    }
                }
                if (!sawUnbridgedCall && delegated != BridgeStatus.NONE) {
                    summaries.put(implKey, buildSummary(
                            cur.ownerClass(), cur.methodName(), cur.descriptor(),
                            ThreadDomain.ANY, cur.paramOwnershipReqs(), cur.returnOwnership(),
                            delegated, cur.discharges(), cur.mutatesSharedState(), cur.invokesRegionAssertion()));
                    promotedAnyDelegator = true;
                }
            }
        }
        if (promotedAnyDelegator) {
            for (Map.Entry<String, List<MethodOwnershipSummary>> e : implsByApiMethod.entrySet()) {
                String apiKey = e.getKey();
                MethodOwnershipSummary base = summaries.get(apiKey);
                if (base == null || base.bridgeStatus() != BridgeStatus.NONE) {
                    continue;
                }
                BridgeStatus commonBridge = null;
                boolean sawUnbridged = false;
                for (MethodOwnershipSummary staleImpl : e.getValue()) {
                    MethodOwnershipSummary fresh = summaries.get(staleImpl.methodKey());
                    MethodOwnershipSummary impl = fresh != null ? fresh : staleImpl;
                    ThreadDomain id = impl.requiredThreadDomain();
                    boolean restricted = id != ThreadDomain.ANY && id != ThreadDomain.SINGLE_THREAD_LIFECYCLE;
                    if (impl.bridgeStatus() == BridgeStatus.NONE && restricted) {
                        sawUnbridged = true;
                    } else if (impl.bridgeStatus() != BridgeStatus.NONE && commonBridge == null) {
                        commonBridge = impl.bridgeStatus();
                    }
                }
                if (!sawUnbridged && commonBridge != null) {
                    summaries.put(apiKey, buildSummary(
                            base.ownerClass(), base.methodName(), base.descriptor(),
                            ThreadDomain.ANY, base.paramOwnershipReqs(), base.returnOwnership(),
                            commonBridge, base.discharges(), base.mutatesSharedState(), base.invokesRegionAssertion()));
                }
            }
        }
    }

    private static boolean isApiContractTarget(ClassCachedRawFacts cls) {
        String name = cls.className();
        if (name.startsWith("org/bukkit/") && !name.startsWith("org/bukkit/craftbukkit/")) {
            return true;
        }
        boolean isInterfaceOrAbstract = (cls.accessFlags() & (ACC_INTERFACE | ACC_ABSTRACT)) != 0;
        return isInterfaceOrAbstract
                && (name.startsWith("io/papermc/paper/") || name.startsWith("com/destroystokyo/paper/"));
    }

    private static boolean isConcreteServerImplementor(ClassCachedRawFacts cls) {
        if ((cls.accessFlags() & (ACC_INTERFACE | ACC_ABSTRACT)) != 0) {
            return false;
        }
        String name = cls.className();
        if (name.endsWith("Test") || name.contains("Test$")) {
            return false;
        }
        return name.startsWith("org/bukkit/craftbukkit/")
                || name.startsWith("io/papermc/paper/")
                || name.startsWith("com/destroystokyo/paper/")
                || name.startsWith("net/minecraft/");
    }

    private static List<String> collectApiSupertypes(
            String startClass,
            TreeMap<String, ClassCachedRawFacts> allRawFacts,
            Map<String, String> superByClass,
            Map<String, List<String>> interfacesByClass) {
        List<String> targets = new ArrayList<>();
        Deque<String> queue = new ArrayDeque<>();
        Set<String> visited = new HashSet<>();
        queue.addLast(startClass);
        visited.add(startClass);
        while (!queue.isEmpty()) {
            String cur = queue.removeFirst();
            if (!cur.equals(startClass)) {
                ClassCachedRawFacts facts = allRawFacts.get(cur);
                if (facts != null && isApiContractTarget(facts)) {
                    targets.add(cur);
                }
            }
            String sup = superByClass.get(cur);
            if (sup != null && visited.add(sup)) {
                queue.addLast(sup);
            }
            List<String> ifaces = interfacesByClass.get(cur);
            if (ifaces != null) {
                for (String iface : ifaces) {
                    if (visited.add(iface)) {
                        queue.addLast(iface);
                    }
                }
            }
        }
        return targets;
    }

    private static MethodOwnershipSummary buildSummary(
            String ownerClass,
            String methodName,
            String descriptor,
            ThreadDomain reqDomain,
            List<ObjectOwnership> paramReqs,
            ObjectOwnership retOwnership,
            BridgeStatus bridge,
            Set<SafetyDischargeKind> discharges,
            boolean mutatesShared,
            boolean invokesRegionAssertion) {
        String fp = computeSummaryFingerprint(
                reqDomain, paramReqs, retOwnership, bridge, mutatesShared, invokesRegionAssertion);
        return new MethodOwnershipSummary(
                ownerClass, methodName, descriptor,
                reqDomain, paramReqs, retOwnership, bridge,
                discharges, mutatesShared, invokesRegionAssertion, fp);
    }

    private static MethodOwnershipSummary withDischarges(
            MethodOwnershipSummary base,
            Set<SafetyDischargeKind> discharges) {
        return new MethodOwnershipSummary(
                base.ownerClass(),
                base.methodName(),
                base.descriptor(),
                base.requiredThreadDomain(),
                base.paramOwnershipReqs(),
                base.returnOwnership(),
                base.bridgeStatus(),
                discharges,
                base.mutatesSharedState(),
                base.invokesRegionAssertion(),
                base.summaryFingerprint());
    }

    private static String computeSummaryFingerprint(
            ThreadDomain reqDomain,
            List<ObjectOwnership> paramReqs,
            ObjectOwnership retOwnership,
            BridgeStatus bridge,
            boolean mutatesShared,
            boolean invokesRegionAssertion) {
        StringBuilder sb = new StringBuilder(96);
        sb.append(reqDomain.ordinal()).append('|');
        for (ObjectOwnership oo : paramReqs) {
            sb.append(oo.ordinal()).append(',');
        }
        sb.append('|').append(retOwnership.ordinal())
                .append('|').append(bridge.ordinal())
                .append('|').append(mutatesShared ? '1' : '0')
                .append('|').append(invokesRegionAssertion ? '1' : '0');
        return sha256Hex(sb.toString().getBytes(StandardCharsets.UTF_8)).substring(0, 16);
    }

    // -------------------------------------------------------------------------
    // Stage C: Reachability, Pre-Emission Exclusion Filter & Finding Emission
    // -------------------------------------------------------------------------

    private static final String HANDOFF_PREFIX = "HANDOFF:";

    private record ScheduledLambdaEdge(String lambdaMethodKey, ThreadDomain targetDomain) {
    }

    private record ForeignArgMatch(int argIndex, String originDescription) {
    }

    private static ThreadDomain parseHandoffDomain(String receiverProvenance) {
        if (receiverProvenance == null || !receiverProvenance.startsWith(HANDOFF_PREFIX)) {
            return null;
        }
        String raw = receiverProvenance.substring(HANDOFF_PREFIX.length());
        try {
            return ThreadDomain.valueOf(raw);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private record ReachabilityRecord(
            String entrypointMethod,
            ThreadDomain rootDomain,
            List<String> callChain
    ) {
    }

    private static final class ReachabilityIndex {
        final Map<String, ReachabilityRecord> byMethod = new HashMap<>();
    }

    private static ReachabilityIndex computeRuntimeReachability(
            TreeMap<String, ClassCachedRawFacts> allRawFacts,
            Map<String, String> superByClass,
            Map<String, List<String>> interfacesByClass,
            Map<String, List<String>> forwardCalls,
            Map<String, List<ScheduledLambdaEdge>> scheduledLambdasByCaller) {
        ReachabilityIndex idx = new ReachabilityIndex();
        Deque<String> queue = new ArrayDeque<>();

        for (ClassCachedRawFacts cls : allRawFacts.values()) {
            boolean isGoalSubtype = isSubtypeOfSuffix(cls.className(), "Goal", superByClass, interfacesByClass);
            for (CachedMethodFacts mf : cls.methods()) {
                ThreadDomain rootDomain = OwnershipLattice.classifyRuntimeEntrypointDomain(
                        cls.className(), cls.superClass(), cls.interfaces(),
                        mf.methodName(), mf.descriptor(), mf.accessFlags());
                if (rootDomain == null && isGoalSubtype
                        && ("canUse".equals(mf.methodName())
                        || "canContinueToUse".equals(mf.methodName())
                        || "start".equals(mf.methodName())
                        || "tick".equals(mf.methodName()))) {
                    rootDomain = ThreadDomain.REGION_TICK;
                }
                if (rootDomain != null) {
                    String mKey = ServerOwnershipSnapshot.methodKeyOf(
                            cls.className(), mf.methodName(), mf.descriptor());
                    if (!idx.byMethod.containsKey(mKey)) {
                        idx.byMethod.put(mKey, new ReachabilityRecord(mKey, rootDomain, List.of(mKey)));
                        queue.addLast(mKey);
                    }
                }
            }
        }

        while (!queue.isEmpty()) {
            String cur = queue.removeFirst();
            ReachabilityRecord rec = idx.byMethod.get(cur);
            if (rec == null || rec.callChain().size() >= MAX_CALL_CHAIN_DEPTH) {
                continue;
            }
            // Re-root scheduled lambdas in their target scheduler's ThreadDomain (DSN-1)
            List<ScheduledLambdaEdge> handoffs = scheduledLambdasByCaller.get(cur);
            if (handoffs != null) {
                for (ScheduledLambdaEdge handoff : handoffs) {
                    if (!idx.byMethod.containsKey(handoff.lambdaMethodKey())) {
                        idx.byMethod.put(handoff.lambdaMethodKey(), new ReachabilityRecord(
                                handoff.lambdaMethodKey(),
                                handoff.targetDomain(),
                                List.of(cur, handoff.lambdaMethodKey())));
                        queue.addLast(handoff.lambdaMethodKey());
                    }
                }
            }
            List<String> callees = forwardCalls.get(cur);
            if (callees == null) {
                continue;
            }
            for (String callee : callees) {
                if (!idx.byMethod.containsKey(callee)) {
                    List<String> nextChain = new ArrayList<>(rec.callChain().size() + 1);
                    nextChain.addAll(rec.callChain());
                    nextChain.add(callee);
                    idx.byMethod.put(callee, new ReachabilityRecord(
                            rec.entrypointMethod(), rec.rootDomain(), Collections.unmodifiableList(nextChain)));
                    queue.addLast(callee);
                }
            }
        }
        return idx;
    }

    private static final class FieldDischargeIndex {
        final Map<String, SafetyDischargeKind> fieldDischarge = new HashMap<>();
        final Set<String> synchronizedWrappedFields = new HashSet<>();
        final Map<String, Set<SafetyDischargeKind>> methodDischarges = new HashMap<>();

        void recordMethodDischarge(String methodKey, SafetyDischargeKind kind) {
            this.methodDischarges
                    .computeIfAbsent(methodKey, k -> EnumSet.noneOf(SafetyDischargeKind.class))
                    .add(kind);
        }
    }

    private static FieldDischargeIndex computeFieldDischarges(
            TreeMap<String, ClassCachedRawFacts> allRawFacts,
            Map<String, CachedFieldDecl> declaredFields,
            ReachabilityIndex reachability,
            Map<String, List<String>> forwardCalls) {
        FieldDischargeIndex idx = new FieldDischargeIndex();

        // Collect all accesses per fieldKey ("owner#name") across all classes
        Map<String, List<FieldAccessSite>> allSitesByField = new HashMap<>();
        for (ClassCachedRawFacts cls : allRawFacts.values()) {
            for (CachedMethodFacts mf : cls.methods()) {
                String mKey = ServerOwnershipSnapshot.methodKeyOf(
                        cls.className(), mf.methodName(), mf.descriptor());
                boolean isLifecycle = "<init>".equals(mf.methodName()) || "<clinit>".equals(mf.methodName());
                boolean isReachable = reachability.byMethod.containsKey(mKey);
                for (CachedFieldAccess fa : mf.fieldAccesses()) {
                    String fKey = fa.fieldOwner() + "#" + fa.fieldName();
                    if (isLifecycle && fa.initializedSynchronizedWrapper()) {
                        idx.synchronizedWrappedFields.add(fKey);
                    }
                    allSitesByField.computeIfAbsent(fKey, k -> new ArrayList<>())
                            .add(new FieldAccessSite(mKey, mf.methodName(), isLifecycle, isReachable, fa));
                }
            }
        }

        // Also detect static fields whose unsync collection is mutated via method calls (e.g. MAP.put(...))
        Set<String> mutatedStaticCollections = new HashSet<>();
        for (ClassCachedRawFacts cls : allRawFacts.values()) {
            for (CachedMethodFacts mf : cls.methods()) {
                String mKey = ServerOwnershipSnapshot.methodKeyOf(
                        cls.className(), mf.methodName(), mf.descriptor());
                if (!reachability.byMethod.containsKey(mKey)) {
                    continue;
                }
                for (CachedCallEdge edge : mf.callEdges()) {
                    if (OwnershipLattice.isCollectionMutationMethod(edge.targetOwner(), edge.targetName())
                            && edge.receiverOriginKind() != null
                            && edge.receiverOriginKind().startsWith("STATIC:")) {
                        String fKey = edge.receiverOriginKind().substring("STATIC:".length());
                        mutatedStaticCollections.add(fKey);
                    }
                }
            }
        }

        for (Map.Entry<String, List<FieldAccessSite>> entry : allSitesByField.entrySet()) {
            String fKey = entry.getKey();
            List<FieldAccessSite> sites = entry.getValue();
            CachedFieldDecl decl = declaredFields.get(fKey);
            String desc = decl != null ? decl.descriptor() : sites.get(0).access().fieldDescriptor();
            String owner = sites.get(0).access().fieldOwner();
            int fFlags = decl != null ? decl.accessFlags() : 0;
            boolean isFinal = (fFlags & ACC_FINAL) != 0;
            boolean isVolatile = (fFlags & ACC_VOLATILE) != 0;
            boolean isStatic = (fFlags & ACC_STATIC) != 0 || sites.get(0).access().staticAccess();

            // 1. QSBR / RegionLocal discharge
            if (OwnershipLattice.isQsbrOrRegionLocalType(desc)
                    || OwnershipLattice.isQsbrOrRegionLocalType(owner)) {
                markFieldDischarged(idx, fKey, sites, SafetyDischargeKind.QSBR_OR_REGION_LOCAL);
                continue;
            }

            // 2. Thread-safe concurrency type or Collections.synchronized* wrapper
            if (OwnershipLattice.isThreadSafeType(desc) || idx.synchronizedWrappedFields.contains(fKey)) {
                markFieldDischarged(idx, fKey, sites, SafetyDischargeKind.THREAD_SAFE_TYPE);
                continue;
            }

            // 3. Lifecycle-confined: never accessed from any reachable concurrent runtime root
            boolean anyReachableAccess = false;
            boolean anyNonLifecycleWrite = false;
            for (FieldAccessSite s : sites) {
                if (s.reachable() && !s.lifecycle()) {
                    anyReachableAccess = true;
                    if (s.access().write()) {
                        anyNonLifecycleWrite = true;
                    }
                }
            }
            if (!anyReachableAccess) {
                markFieldDischarged(idx, fKey, sites, SafetyDischargeKind.LIFECYCLE_CONFINED);
                continue;
            }

            // 4. Final / effectively immutable after <init>/<clinit> (unless mutable static collection mutated)
            if ((isFinal && OwnershipLattice.isImmutableDescriptor(desc))
                    || (!anyNonLifecycleWrite && !mutatedStaticCollections.contains(fKey))) {
                markFieldDischarged(idx, fKey, sites, SafetyDischargeKind.FINAL_IMMUTABLE);
                continue;
            }

            // 5. Consistent monitor / JUC lock protection (including JCIP §3.1.4 volatile read + locked write)
            Set<String> commonWriterLocks = null;
            Set<String> commonReaderLocks = null;
            boolean writerLockOk = true;
            boolean readerLockOk = true;
            for (FieldAccessSite s : sites) {
                if (!s.reachable() || s.lifecycle()) {
                    continue;
                }
                List<String> locks = s.access().activeLocks();
                if (s.access().write()) {
                    if (locks.isEmpty()) {
                        writerLockOk = false;
                        break;
                    }
                    if (commonWriterLocks == null) {
                        commonWriterLocks = new LinkedHashSet<>(locks);
                    } else {
                        commonWriterLocks.retainAll(locks);
                    }
                } else {
                    if (locks.isEmpty()) {
                        readerLockOk = false;
                    } else if (commonReaderLocks == null) {
                        commonReaderLocks = new LinkedHashSet<>(locks);
                    } else {
                        commonReaderLocks.retainAll(locks);
                    }
                }
            }
            if (writerLockOk && commonWriterLocks != null && !commonWriterLocks.isEmpty()) {
                if (isVolatile) {
                    markFieldDischarged(idx, fKey, sites, SafetyDischargeKind.LOCK_GUARDED);
                    continue;
                }
                if (readerLockOk && (commonReaderLocks == null
                        || !Collections.disjoint(commonWriterLocks, commonReaderLocks))) {
                    markFieldDischarged(idx, fKey, sites, SafetyDischargeKind.LOCK_GUARDED);
                    continue;
                }
            }

            // 6. Causal pipeline serialization for non-static fields
            if (!isStatic && !OwnershipLattice.isUnsyncMutableCollectionType(desc)) {
                Set<String> writerMethods = new LinkedHashSet<>();
                boolean hasAsyncLambdaWriter = false;
                for (FieldAccessSite s : sites) {
                    if (s.reachable() && !s.lifecycle() && s.access().write()) {
                        writerMethods.add(s.methodKey());
                        ReachabilityRecord rec = reachability.byMethod.get(s.methodKey());
                        if (s.methodName().contains("lambda$") && rec != null
                                && rec.rootDomain() == ThreadDomain.ASYNC_POOL) {
                            hasAsyncLambdaWriter = true;
                        }
                    }
                }
                if (!hasAsyncLambdaWriter && (writerMethods.size() <= 1
                        || areWritersCausallySerialized(writerMethods, reachability))) {
                    markFieldDischarged(idx, fKey, sites, SafetyDischargeKind.CAUSALLY_SERIALIZED);
                }
            }
        }
        return idx;
    }

    private static boolean areWritersCausallySerialized(
            Set<String> writerMethods,
            ReachabilityIndex reachability) {
        String singleRoot = null;
        for (String w : writerMethods) {
            ReachabilityRecord rec = reachability.byMethod.get(w);
            if (rec == null || rec.rootDomain() == ThreadDomain.ASYNC_POOL) {
                return false;
            }
            if (singleRoot == null) {
                singleRoot = rec.entrypointMethod();
            } else if (!singleRoot.equals(rec.entrypointMethod())) {
                return false;
            }
        }
        return singleRoot != null;
    }

    private static void markFieldDischarged(
            FieldDischargeIndex idx,
            String fKey,
            List<FieldAccessSite> sites,
            SafetyDischargeKind kind) {
        idx.fieldDischarge.put(fKey, kind);
        for (FieldAccessSite s : sites) {
            idx.recordMethodDischarge(s.methodKey(), kind);
        }
    }

    private record FieldAccessSite(
            String methodKey,
            String methodName,
            boolean lifecycle,
            boolean reachable,
            CachedFieldAccess access
    ) {
    }

    private static List<OwnershipFinding> emitReachableUndischargedFindings(
            TreeMap<String, ClassCachedRawFacts> allRawFacts,
            Map<String, MethodOwnershipSummary> summaries,
            Map<String, CachedFieldDecl> declaredFields,
            ReachabilityIndex reachability,
            FieldDischargeIndex fieldDischarges,
            Map<String, String> superByClass,
            Map<String, List<String>> interfacesByClass) {
        Map<String, OwnershipFinding> findingsByFingerprint = new LinkedHashMap<>();

        for (ClassCachedRawFacts cls : allRawFacts.values()) {
            String clsName = cls.className();
            boolean isGoalClass = isSubtypeOfSuffix(clsName, "Goal", superByClass, interfacesByClass);
            for (CachedMethodFacts mf : cls.methods()) {
                String mKey = ServerOwnershipSnapshot.methodKeyOf(clsName, mf.methodName(), mf.descriptor());

                // 0. S-004 fail-loud budget diagnostics (reported regardless of reachability)
                if (mf.budgetExceeded()) {
                    String fp = findingFingerprint(
                            RULE_ANALYSIS_BUDGET_EXCEEDED, clsName, mKey, mKey, "BUDGET");
                    findingsByFingerprint.putIfAbsent(fp, new OwnershipFinding(
                            fp,
                            TIER_BUDGET_EXCEEDED,
                            RULE_ANALYSIS_BUDGET_EXCEEDED,
                            mKey,
                            List.of(mKey),
                            mf.budgetReason() != null ? mf.budgetReason() : SsaReferenceOwnershipAnalyzer.ANALYSIS_BUDGET_EXCEEDED,
                            mKey,
                            clsName,
                            mf.firstSourceLine()));
                    continue;
                }

                // Skip unreachable / lifecycle-only methods (REQ-OWN-003)
                ReachabilityRecord reach = reachability.byMethod.get(mKey);
                if (reach == null) {
                    continue;
                }

                // 1. Inspect call edges for HIGH cross-region, world-mismatch, off-thread, and HYGIENE static collections
                for (CachedCallEdge edge : mf.callEdges()) {
                    String targetKey = edge.targetKey();
                    MethodOwnershipSummary callee = lookupSummaryWithHierarchy(
                            edge.targetOwner(), edge.targetName(), edge.targetDescriptor(),
                            summaries, superByClass, interfacesByClass);
                    BridgeStatus calleeBridge = callee != null
                            ? callee.bridgeStatus()
                            : OwnershipLattice.classifyAdr044BridgeStatus(
                                    edge.targetOwner(), edge.targetName(), edge.targetDescriptor());

                    // 1a. Check foreign-origin receiver or arguments flowing unguarded into role-matched region sinks
                    boolean isLevelSelfGetBlockEntity = (clsName.endsWith("/Level") || clsName.endsWith("/ServerLevel"))
                            && "getBlockEntity".equals(mf.methodName())
                            && "getBlockEntity".equals(edge.targetName());
                    if (!isLevelSelfGetBlockEntity && calleeBridge == BridgeStatus.NONE) {
                        String recvForeign = detectUnguardedForeignReceiver(
                                edge, summaries, superByClass, interfacesByClass, isGoalClass);
                        boolean isWorldMismatch = isWorldMismatchSink(edge.targetOwner(), edge.targetName());
                        boolean isReceiverSink = isWorldMismatch
                                || OwnershipLattice.isReceiverOnlyRegionTrapSink(edge.targetOwner(), edge.targetName())
                                || isForeignBlockEntityOrChunkSink(edge.targetOwner(), edge.targetName())
                                || OwnershipLattice.isCollectionMutationMethod(edge.targetOwner(), edge.targetName());

                        String matchedOrigin = null;
                        String matchedRule = RULE_CROSS_REGION_WRITE;
                        if (recvForeign != null && isReceiverSink) {
                            matchedOrigin = recvForeign;
                            matchedRule = isWorldMismatch ? RULE_WORLD_MISMATCH : RULE_CROSS_REGION_WRITE;
                        } else {
                            ForeignArgMatch argForeign = detectUnguardedForeignArg(
                                    edge, summaries, superByClass, interfacesByClass, isGoalClass);
                            if (argForeign != null) {
                                boolean isCoordSink = isForeignBlockEntityOrChunkSink(edge.targetOwner(), edge.targetName());
                                boolean argIndexRequiresOwned = callee != null
                                        && argForeign.argIndex() < callee.paramOwnershipReqs().size()
                                        && callee.paramOwnershipReqs().get(argForeign.argIndex())
                                        == ObjectOwnership.OWNED_CURRENT_REGION;
                                if (isCoordSink || argIndexRequiresOwned) {
                                    matchedOrigin = argForeign.originDescription();
                                    matchedRule = isWorldMismatch ? RULE_WORLD_MISMATCH : RULE_CROSS_REGION_WRITE;
                                }
                            }
                        }

                        if (matchedOrigin != null) {
                            String sink = edge.targetOwner() + "#" + edge.targetName() + edge.targetDescriptor();
                            String fp = findingFingerprint(matchedRule, clsName, mKey, sink, matchedOrigin);
                            findingsByFingerprint.putIfAbsent(fp, new OwnershipFinding(
                                    fp,
                                    TIER_HIGH,
                                    matchedRule,
                                    reach.entrypointMethod(),
                                    appendSinkIfAbsent(reach.callChain(), targetKey),
                                    matchedOrigin,
                                    sink,
                                    clsName,
                                    edge.sourceLine() > 0 ? edge.sourceLine() : mf.firstSourceLine()));
                        }
                    }

                    // 1b. Off-thread domain conflict (e.g. ASYNC_POOL / NETTY_IO calling REGION_TICK / GLOBAL_REGION)
                    boolean isHandoffEdge = isAsyncDispatchCall(edge.targetOwner(), edge.targetName())
                            || OwnershipLattice.classifySchedulerHandoffTargetDomain(edge.targetOwner(), edge.targetName()) != null
                            || (edge.lambdaEdge() && parseHandoffDomain(edge.receiverProvenance()) != null);
                    if (!isHandoffEdge && calleeBridge == BridgeStatus.NONE) {
                        ThreadDomain required = callee != null
                                ? callee.requiredThreadDomain()
                                : OwnershipLattice.seedKnownMethodRequiredDomain(
                                        edge.targetOwner(), edge.targetName(), edge.targetDescriptor());
                        if (ThreadDomain.isDomainConflict(reach.rootDomain(), required)) {
                            String sink = edge.targetOwner() + "#" + edge.targetName() + edge.targetDescriptor();
                            String origin = "ThreadDomain " + reach.rootDomain() + " via " + reach.entrypointMethod();
                            String fp = findingFingerprint(RULE_OFF_THREAD_CALL, clsName, mKey, sink, origin);
                            findingsByFingerprint.putIfAbsent(fp, new OwnershipFinding(
                                    fp,
                                    TIER_HIGH,
                                    RULE_OFF_THREAD_CALL,
                                    reach.entrypointMethod(),
                                    appendSinkIfAbsent(reach.callChain(), targetKey),
                                    origin,
                                    sink,
                                    clsName,
                                    edge.sourceLine() > 0 ? edge.sourceLine() : mf.firstSourceLine()));
                        }
                    }

                    // 1c. Static unsynchronized mutable collection mutation (Tier 2 HYGIENE)
                    if (OwnershipLattice.isCollectionMutationMethod(edge.targetOwner(), edge.targetName())
                            && edge.receiverOriginKind() != null
                            && edge.receiverOriginKind().startsWith("STATIC:")
                            && edge.activeLocks().isEmpty()) {
                        String fKey = edge.receiverOriginKind().substring("STATIC:".length());
                        SafetyDischargeKind fieldDisc = fieldDischarges.fieldDischarge.get(fKey);
                        if (fieldDisc == null || fieldDisc == SafetyDischargeKind.NONE) {
                            String sink = edge.targetOwner() + "#" + edge.targetName();
                            String origin = "GLOBAL_SHARED static unsynchronized collection " + fKey;
                            String fp = findingFingerprint(RULE_STATIC_UNSYNC_COLLECTION, clsName, mKey, sink, fKey);
                            findingsByFingerprint.putIfAbsent(fp, new OwnershipFinding(
                                    fp,
                                    TIER_HYGIENE,
                                    RULE_STATIC_UNSYNC_COLLECTION,
                                    reach.entrypointMethod(),
                                    reach.callChain(),
                                    origin,
                                    sink,
                                    clsName,
                                    edge.sourceLine() > 0 ? edge.sourceLine() : mf.firstSourceLine()));
                        }
                    }
                }

                // 2. Inspect static field writes not discharged by pre-emission exclusion filter (Tier 2 HYGIENE)
                for (CachedFieldAccess fa : mf.fieldAccesses()) {
                    if (!fa.write() || !fa.staticAccess()) {
                        continue;
                    }
                    String fKey = fa.fieldOwner() + "#" + fa.fieldName();
                    SafetyDischargeKind fieldDisc = fieldDischarges.fieldDischarge.get(fKey);
                    if (fieldDisc != null && fieldDisc != SafetyDischargeKind.NONE) {
                        continue;
                    }
                    CachedFieldDecl decl = declaredFields.get(fKey);
                    if (decl != null && (decl.accessFlags() & (ACC_FINAL | ACC_VOLATILE | ACC_SYNTHETIC)) != 0) {
                        continue;
                    }
                    if (!fa.activeLocks().isEmpty()) {
                        continue;
                    }
                    String sink = "putstatic " + fKey + ":" + fa.fieldDescriptor();
                    String origin = "GLOBAL_SHARED unsynchronized static write in " + mKey;
                    String fp = findingFingerprint(RULE_SHARED_MUTABLE_FIELD, clsName, mKey, sink, fKey);
                    findingsByFingerprint.putIfAbsent(fp, new OwnershipFinding(
                            fp,
                            TIER_HYGIENE,
                            RULE_SHARED_MUTABLE_FIELD,
                            reach.entrypointMethod(),
                            reach.callChain(),
                            origin,
                            sink,
                            clsName,
                            fa.sourceLine() > 0 ? fa.sourceLine() : mf.firstSourceLine()));
                }
            }
        }

        List<OwnershipFinding> sorted = new ArrayList<>(findingsByFingerprint.values());
        sorted.sort(Comparator
                .comparingInt((OwnershipFinding f) -> tierRank(f.severityTier()))
                .thenComparing(OwnershipFinding::ruleId)
                .thenComparing(OwnershipFinding::className)
                .thenComparingInt(OwnershipFinding::sourceLine)
                .thenComparing(OwnershipFinding::fingerprint));
        return Collections.unmodifiableList(sorted);
    }

    private static String detectUnguardedForeignReceiver(
            CachedCallEdge edge,
            Map<String, MethodOwnershipSummary> summaries,
            Map<String, String> superByClass,
            Map<String, List<String>> interfacesByClass,
            boolean isGoalClass) {
        if (edge.receiverGuarded()) {
            return null;
        }
        return classifyForeignOrigin(
                edge.receiverOriginKind(), edge.receiverOriginMethod(),
                summaries, superByClass, interfacesByClass, isGoalClass);
    }

    private static ForeignArgMatch detectUnguardedForeignArg(
            CachedCallEdge edge,
            Map<String, MethodOwnershipSummary> summaries,
            Map<String, String> superByClass,
            Map<String, List<String>> interfacesByClass,
            boolean isGoalClass) {
        for (int i = 0; i < edge.argOriginKinds().size(); i++) {
            boolean guarded = i < edge.argGuarded().size() && edge.argGuarded().get(i);
            if (guarded) {
                continue;
            }
            String aKind = edge.argOriginKinds().get(i);
            String aMethod = i < edge.argOriginMethods().size() ? edge.argOriginMethods().get(i) : null;
            String argForeign = classifyForeignOrigin(
                    aKind, aMethod, summaries, superByClass, interfacesByClass, isGoalClass);
            if (argForeign != null) {
                return new ForeignArgMatch(i, argForeign);
            }
        }
        return null;
    }

    private static String classifyForeignOrigin(
            String originKind,
            String originMethodKey,
            Map<String, MethodOwnershipSummary> summaries,
            Map<String, String> superByClass,
            Map<String, List<String>> interfacesByClass,
            boolean isGoalClass) {
        if (originKind == null) {
            return null;
        }
        if ("CALL".equals(originKind) && originMethodKey != null) {
            int hash = originMethodKey.indexOf('#');
            int paren = originMethodKey.indexOf('(');
            if (hash > 0 && paren > hash) {
                String owner = originMethodKey.substring(0, hash);
                String name = originMethodKey.substring(hash + 1, paren);
                String desc = originMethodKey.substring(paren);
                ObjectOwnership known = OwnershipLattice.classifyKnownReturnOwnership(owner, name, desc);
                if (known == ObjectOwnership.FOREIGN_OR_ANY_REGION) {
                    return "FOREIGN_OR_ANY_REGION via " + owner + "#" + name;
                }
                MethodOwnershipSummary originSummary = lookupSummaryWithHierarchy(
                        owner, name, desc, summaries, superByClass, interfacesByClass);
                if (originSummary != null
                        && originSummary.returnOwnership() == ObjectOwnership.FOREIGN_OR_ANY_REGION) {
                    return "FOREIGN_OR_ANY_REGION via " + owner + "#" + name;
                }
            }
        }
        if (isGoalClass && originKind.startsWith("FIELD:")) {
            String fieldSpec = originKind.substring("FIELD:".length());
            int hash = fieldSpec.indexOf('#');
            String fname = hash >= 0 ? fieldSpec.substring(hash + 1) : fieldSpec;
            if ("player".equals(fname) || "owner".equals(fname) || "target".equals(fname)
                    || "targetMob".equals(fname) || "ownerLastHurtBy".equals(fname)) {
                return "FOREIGN_OR_ANY_REGION cross-tick cached Goal field " + fieldSpec;
            }
        }
        return null;
    }

    private static boolean isWorldMismatchSink(String owner, String methodName) {
        if (owner == null || methodName == null) {
            return false;
        }
        return (("getCurrentWorldData".equals(methodName) || "getRedstoneGameTime".equals(methodName))
                && (owner.endsWith("/Level") || owner.endsWith("/ServerLevel")))
                || ("getLastDamageSource".equals(methodName)
                && (owner.endsWith("/LivingEntity") || owner.endsWith("/Entity") || owner.endsWith("/ServerPlayer")));
    }

    private static boolean isForeignBlockEntityOrChunkSink(String owner, String methodName) {
        if (owner == null || methodName == null) {
            return false;
        }
        if ("handleBlockBreakAction".equals(methodName) && owner.endsWith("/ServerPlayerGameMode")) {
            return true;
        }
        return ("getBlockEntity".equals(methodName)
                || "setBlock".equals(methodName)
                || "setBlockAndUpdate".equals(methodName)
                || "sendBlockUpdated".equals(methodName)
                || "blockChanged".equals(methodName)
                || "updateSignText".equals(methodName))
                && (owner.endsWith("/Level")
                || owner.endsWith("/ServerLevel")
                || owner.endsWith("/LevelChunk")
                || owner.endsWith("/ServerChunkCache")
                || owner.endsWith("/SignBlockEntity"));
    }

    private static boolean isAssignableDescriptor(
            String subDesc,
            String superDesc,
            Map<String, String> superByClass,
            Map<String, List<String>> interfacesByClass) {
        String sub = OwnershipLattice.internalNameFromDescriptor(subDesc);
        String sup = OwnershipLattice.internalNameFromDescriptor(superDesc);
        if (sub == null || sup == null) {
            return false;
        }
        if (sub.equals(sup)) {
            return true;
        }
        Deque<String> q = new ArrayDeque<>();
        Set<String> seen = new HashSet<>();
        q.addLast(sub);
        seen.add(sub);
        while (!q.isEmpty()) {
            String cur = q.removeFirst();
            if (cur.equals(sup)) {
                return true;
            }
            String parent = superByClass.get(cur);
            if (parent != null && seen.add(parent)) {
                q.addLast(parent);
            }
            List<String> ifaces = interfacesByClass.get(cur);
            if (ifaces != null) {
                for (String iface : ifaces) {
                    if (seen.add(iface)) {
                        q.addLast(iface);
                    }
                }
            }
        }
        return false;
    }

    private static boolean isAsyncDispatchCall(String owner, String name) {
        if (owner == null || name == null) {
            return false;
        }
        if ("runAsync".equals(name) || "supplyAsync".equals(name)
                || "runTaskAsynchronously".equals(name) || "runTaskLaterAsynchronously".equals(name)
                || "runTaskTimerAsynchronously".equals(name) || "runNow".equals(name)) {
            return true;
        }
        return (owner.contains("Executor") || owner.contains("Scheduler") || owner.contains("CompletableFuture"))
                && ("execute".equals(name) || "submit".equals(name) || "schedule".equals(name));
    }

    // -------------------------------------------------------------------------
    // Hierarchy & I/O Helpers
    // -------------------------------------------------------------------------

    private static String resolveMethodKeyUpHierarchy(
            String owner,
            String name,
            String descriptor,
            Map<String, String> superByClass,
            Map<String, List<String>> interfacesByClass,
            Map<String, CachedMethodFacts> methodFactsByKey) {
        Deque<String> queue = new ArrayDeque<>();
        Set<String> visited = new HashSet<>();
        queue.addLast(owner);
        visited.add(owner);
        while (!queue.isEmpty()) {
            String cur = queue.removeFirst();
            String key = ServerOwnershipSnapshot.methodKeyOf(cur, name, descriptor);
            if (methodFactsByKey.containsKey(key)) {
                return key;
            }
            String sup = superByClass.get(cur);
            if (sup != null && visited.add(sup)) {
                queue.addLast(sup);
            }
            List<String> ifaces = interfacesByClass.get(cur);
            if (ifaces != null) {
                for (String iface : ifaces) {
                    if (visited.add(iface)) {
                        queue.addLast(iface);
                    }
                }
            }
        }
        return null;
    }

    private static MethodOwnershipSummary lookupSummaryWithHierarchy(
            String owner,
            String name,
            String descriptor,
            Map<String, MethodOwnershipSummary> summaries,
            Map<String, String> superByClass,
            Map<String, List<String>> interfacesByClass) {
        MethodOwnershipSummary exact = summaries.get(
                ServerOwnershipSnapshot.methodKeyOf(owner, name, descriptor));
        if (exact != null) {
            return exact;
        }
        Deque<String> queue = new ArrayDeque<>();
        Set<String> visited = new HashSet<>();
        queue.addLast(owner);
        visited.add(owner);
        while (!queue.isEmpty()) {
            String cur = queue.removeFirst();
            if (!cur.equals(owner)) {
                MethodOwnershipSummary inherited = summaries.get(
                        ServerOwnershipSnapshot.methodKeyOf(cur, name, descriptor));
                if (inherited != null) {
                    return inherited;
                }
            }
            String sup = superByClass.get(cur);
            if (sup != null && visited.add(sup)) {
                queue.addLast(sup);
            }
            List<String> ifaces = interfacesByClass.get(cur);
            if (ifaces != null) {
                for (String iface : ifaces) {
                    if (visited.add(iface)) {
                        queue.addLast(iface);
                    }
                }
            }
        }
        return null;
    }

    private static boolean isSubtypeOfSuffix(
            String className,
            String suffix,
            Map<String, String> superByClass,
            Map<String, List<String>> interfacesByClass) {
        Deque<String> queue = new ArrayDeque<>();
        Set<String> visited = new HashSet<>();
        queue.addLast(className);
        visited.add(className);
        while (!queue.isEmpty()) {
            String cur = queue.removeFirst();
            if (cur.endsWith(suffix)) {
                return true;
            }
            String sup = superByClass.get(cur);
            if (sup != null && visited.add(sup)) {
                queue.addLast(sup);
            }
            List<String> ifaces = interfacesByClass.get(cur);
            if (ifaces != null) {
                for (String iface : ifaces) {
                    if (visited.add(iface)) {
                        queue.addLast(iface);
                    }
                }
            }
        }
        return false;
    }

    private static Map<String, byte[]> collectClassBytes(List<Path> inputs) throws IOException {
        Map<String, byte[]> out = new TreeMap<>();
        for (Path input : inputs) {
            if (input == null || !Files.exists(input)) {
                throw new IOException("Class input path does not exist: " + input);
            }
            if (Files.isDirectory(input)) {
                try (Stream<Path> walk = Files.walk(input)) {
                    List<Path> classFiles = walk
                            .filter(Files::isRegularFile)
                            .filter(p -> p.getFileName().toString().endsWith(".class"))
                            .sorted()
                            .toList();
                    for (Path cf : classFiles) {
                        String rel = input.relativize(cf).toString().replace('\\', '/');
                        if (rel.startsWith("META-INF/") || rel.endsWith("module-info.class")) {
                            continue;
                        }
                        String internal = rel.substring(0, rel.length() - ".class".length());
                        out.put(internal, Files.readAllBytes(cf));
                    }
                }
            } else if (input.toString().endsWith(".jar") || input.toString().endsWith(".zip")) {
                try (JarFile jar = new JarFile(input.toFile())) {
                    Enumeration<JarEntry> entries = jar.entries();
                    while (entries.hasMoreElements()) {
                        JarEntry je = entries.nextElement();
                        String name = je.getName();
                        if (je.isDirectory() || !name.endsWith(".class")
                                || name.startsWith("META-INF/") || name.endsWith("module-info.class")) {
                            continue;
                        }
                        String internal = name.substring(0, name.length() - ".class".length());
                        try (InputStream is = jar.getInputStream(je)) {
                            out.put(internal, is.readAllBytes());
                        }
                    }
                }
            } else if (input.toString().endsWith(".class")) {
                byte[] bytes = Files.readAllBytes(input);
                RawClassFile raw = BytecodeSsaLifter.parseRawClassBytes(bytes);
                if (raw != null && raw.thisClass() != null) {
                    out.put(raw.thisClass(), bytes);
                }
            }
        }
        return out;
    }

    private static List<ObjectOwnership> defaultParamReqs(String descriptor) {
        int count = BytecodeSsaLifter.parseMethodParamDescriptors(descriptor).size();
        if (count == 0) {
            return List.of();
        }
        return Collections.nCopies(count, ObjectOwnership.UNKNOWN);
    }

    private static int parseParamIndex(String paramOriginKind) {
        try {
            return Integer.parseInt(paramOriginKind.substring("PARAM:".length()));
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static List<String> appendSinkIfAbsent(List<String> chain, String sinkKey) {
        if (chain.isEmpty() || !chain.get(chain.size() - 1).equals(sinkKey)) {
            List<String> next = new ArrayList<>(chain.size() + 1);
            next.addAll(chain);
            next.add(sinkKey);
            return Collections.unmodifiableList(next);
        }
        return chain;
    }

    private static int tierRank(String tier) {
        if (TIER_HIGH.equals(tier)) return 0;
        if (TIER_BUDGET_EXCEEDED.equals(tier)) return 1;
        return 2;
    }

    private static String findingFingerprint(
            String ruleId,
            String className,
            String methodKey,
            String sink,
            String origin) {
        String raw = ruleId + "|" + className + "|" + methodKey + "|" + sink + "|" + origin;
        return sha256Hex(raw.getBytes(StandardCharsets.UTF_8)).substring(0, 20);
    }

    private static String sha256Hex(byte[] data) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
