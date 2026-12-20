package io.github.dailystruggle.bytecode.ownership;

import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.BridgeStatus;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.ObjectOwnership;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.SafetyDischargeKind;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.ThreadDomain;

import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable content-addressed snapshot of server thread-ownership summaries, class hierarchy,
 * findings, and optional incremental raw-fact cache.
 *
 * <p>Operates in two wire profiles:
 * <ul>
 *   <li>{@code FULL_CACHE}: retains per-class raw extracted facts ({@link ClassCachedRawFacts})
 *       and findings so incremental rescans re-analyze only changed classes and their affected
 *       fixpoint cone.</li>
 *   <li>{@code COMPACT_CONTRACTS}: strips bulky raw-fact caches for fast single-pass bundling
 *       inside {@code folia-server.jar} ({@code META-INF/goldleaf/server-ownership-contracts.bin})
 *       and first-read plugin compatibility classification.</li>
 * </ul>
 *
 * @governedBy ADR-113
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @governedBy ADR-126
 * @governedBy goldleaf-ADR-044
 * @trace REQ-OWN-001
 * @trace REQ-OWN-004
 * @trace REQ-OWN-005
 */
public final class ServerOwnershipSnapshot {

    public static final int SCHEMA_VERSION = 1;

    /**
     * Persisted 4-D ownership contract for a single JVM method.
     */
    public record MethodOwnershipSummary(
            String ownerClass,
            String methodName,
            String descriptor,
            ThreadDomain requiredThreadDomain,
            List<ObjectOwnership> paramOwnershipReqs,
            ObjectOwnership returnOwnership,
            BridgeStatus bridgeStatus,
            Set<SafetyDischargeKind> discharges,
            boolean mutatesSharedState,
            boolean invokesRegionAssertion,
            String summaryFingerprint
    ) {
        public MethodOwnershipSummary {
            Objects.requireNonNull(ownerClass, "ownerClass");
            Objects.requireNonNull(methodName, "methodName");
            Objects.requireNonNull(descriptor, "descriptor");
            requiredThreadDomain = requiredThreadDomain == null ? ThreadDomain.ANY : requiredThreadDomain;
            paramOwnershipReqs = paramOwnershipReqs == null ? List.of() : List.copyOf(paramOwnershipReqs);
            returnOwnership = returnOwnership == null ? ObjectOwnership.UNKNOWN : returnOwnership;
            bridgeStatus = bridgeStatus == null ? BridgeStatus.NONE : bridgeStatus;
            discharges = discharges == null ? Set.of() : Collections.unmodifiableSet(new java.util.LinkedHashSet<>(discharges));
            summaryFingerprint = summaryFingerprint == null ? "" : summaryFingerprint;
        }

        public String methodKey() {
            return methodKeyOf(this.ownerClass, this.methodName, this.descriptor);
        }
    }

    /**
     * Reachable, undischarged server thread-ownership finding (or explicit budget diagnostic).
     */
    public record OwnershipFinding(
            String fingerprint,
            String severityTier,
            String ruleId,
            String entrypointMethod,
            List<String> callChain,
            String offendingOrigin,
            String violatedSink,
            String className,
            int sourceLine
    ) {
        public OwnershipFinding {
            Objects.requireNonNull(fingerprint, "fingerprint");
            Objects.requireNonNull(severityTier, "severityTier");
            Objects.requireNonNull(ruleId, "ruleId");
            Objects.requireNonNull(entrypointMethod, "entrypointMethod");
            callChain = callChain == null ? List.of() : List.copyOf(callChain);
            offendingOrigin = offendingOrigin == null ? "" : offendingOrigin;
            violatedSink = violatedSink == null ? "" : violatedSink;
            Objects.requireNonNull(className, "className");
        }
    }

    /**
     * Persisted per-class hierarchy and method ownership summaries keyed by content SHA-256.
     */
    public record ClassOwnershipEntry(
            String className,
            String classSha256,
            String superClass,
            List<String> interfaces,
            List<MethodOwnershipSummary> methods
    ) {
        public ClassOwnershipEntry {
            Objects.requireNonNull(className, "className");
            Objects.requireNonNull(classSha256, "classSha256");
            interfaces = interfaces == null ? List.of() : List.copyOf(interfaces);
            methods = methods == null ? List.of() : List.copyOf(methods);
        }
    }

    // -------------------------------------------------------------------------
    // Incremental Raw-Fact Cache Records (FULL_CACHE mode only)
    // -------------------------------------------------------------------------

    public record CachedFieldDecl(String name, String descriptor, int accessFlags) {
    }

    public record CachedFieldAccess(
            int sourceLine,
            boolean write,
            boolean staticAccess,
            String fieldOwner,
            String fieldName,
            String fieldDescriptor,
            String receiverProvenance,
            String receiverTypeDesc,
            boolean receiverGuarded,
            boolean receiverIsThis,
            boolean receiverIsFresh,
            List<String> activeLocks,
            boolean initializedSynchronizedWrapper
    ) {
        public CachedFieldAccess {
            activeLocks = activeLocks == null ? List.of() : List.copyOf(activeLocks);
        }
    }

    public record CachedCallEdge(
            int sourceLine,
            int opcode,
            String targetOwner,
            String targetName,
            String targetDescriptor,
            boolean lambdaEdge,
            String receiverProvenance,
            String receiverOriginKind,
            String receiverOriginMethod,
            boolean receiverGuarded,
            List<String> argOriginKinds,
            List<String> argOriginMethods,
            List<Boolean> argGuarded,
            List<String> activeLocks
    ) {
        public CachedCallEdge {
            argOriginKinds = argOriginKinds == null
                    ? List.of()
                    : Collections.unmodifiableList(new java.util.ArrayList<>(argOriginKinds));
            argOriginMethods = argOriginMethods == null
                    ? List.of()
                    : Collections.unmodifiableList(new java.util.ArrayList<>(argOriginMethods));
            argGuarded = argGuarded == null
                    ? List.of()
                    : Collections.unmodifiableList(new java.util.ArrayList<>(argGuarded));
            activeLocks = activeLocks == null
                    ? List.of()
                    : Collections.unmodifiableList(new java.util.ArrayList<>(activeLocks));
        }

        public String targetKey() {
            return methodKeyOf(this.targetOwner, this.targetName, this.targetDescriptor);
        }
    }

    public record CachedMethodFacts(
            String methodName,
            String descriptor,
            int accessFlags,
            int firstSourceLine,
            boolean budgetExceeded,
            String budgetReason,
            boolean invokesRegionAssertion,
            boolean acquiresAnyLock,
            ObjectOwnership localReturnOwnership,
            List<CachedFieldAccess> fieldAccesses,
            List<CachedCallEdge> callEdges
    ) {
        public CachedMethodFacts {
            localReturnOwnership = localReturnOwnership == null ? ObjectOwnership.UNKNOWN : localReturnOwnership;
            fieldAccesses = fieldAccesses == null ? List.of() : List.copyOf(fieldAccesses);
            callEdges = callEdges == null ? List.of() : List.copyOf(callEdges);
        }
    }

    public record ClassCachedRawFacts(
            String className,
            String classSha256,
            int accessFlags,
            String superClass,
            List<String> interfaces,
            List<CachedFieldDecl> declaredFields,
            List<CachedMethodFacts> methods
    ) {
        public ClassCachedRawFacts {
            interfaces = interfaces == null ? List.of() : List.copyOf(interfaces);
            declaredFields = declaredFields == null ? List.of() : List.copyOf(declaredFields);
            methods = methods == null ? List.of() : List.copyOf(methods);
        }
    }

    private final int schemaVersion;
    private final boolean compact;
    private final long buildTimestampEpochMs;
    private final String gitRev;
    private final Map<String, ClassOwnershipEntry> classes;
    private final Map<String, MethodOwnershipSummary> methodsByKey;
    private final List<OwnershipFinding> findings;
    private final Map<String, ClassCachedRawFacts> rawFactsByClass;

    public ServerOwnershipSnapshot(
            int schemaVersion,
            boolean compact,
            long buildTimestampEpochMs,
            String gitRev,
            Map<String, ClassOwnershipEntry> classes,
            List<OwnershipFinding> findings,
            Map<String, ClassCachedRawFacts> rawFactsByClass) {
        this.schemaVersion = schemaVersion;
        this.compact = compact;
        this.buildTimestampEpochMs = buildTimestampEpochMs;
        this.gitRev = gitRev == null ? "" : gitRev;
        Map<String, ClassOwnershipEntry> copyClasses = new LinkedHashMap<>();
        Map<String, MethodOwnershipSummary> byKey = new LinkedHashMap<>();
        if (classes != null) {
            for (Map.Entry<String, ClassOwnershipEntry> e : classes.entrySet()) {
                copyClasses.put(e.getKey(), e.getValue());
                for (MethodOwnershipSummary ms : e.getValue().methods()) {
                    byKey.put(ms.methodKey(), ms);
                }
            }
        }
        this.classes = Collections.unmodifiableMap(copyClasses);
        this.methodsByKey = Collections.unmodifiableMap(byKey);
        this.findings = findings == null ? List.of() : List.copyOf(findings);
        this.rawFactsByClass = (compact || rawFactsByClass == null)
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(rawFactsByClass));
    }

    public static String methodKeyOf(String ownerClass, String methodName, String descriptor) {
        return ownerClass + "#" + methodName + descriptor;
    }

    public int schemaVersion() {
        return this.schemaVersion;
    }

    public boolean isCompact() {
        return this.compact;
    }

    public long buildTimestampEpochMs() {
        return this.buildTimestampEpochMs;
    }

    public String gitRev() {
        return this.gitRev;
    }

    public Map<String, ClassOwnershipEntry> classes() {
        return this.classes;
    }

    public Map<String, MethodOwnershipSummary> methodsByKey() {
        return this.methodsByKey;
    }

    public List<OwnershipFinding> findings() {
        return this.findings;
    }

    public Map<String, ClassCachedRawFacts> rawFactsByClass() {
        return this.rawFactsByClass;
    }

    /**
     * Returns an exact method summary lookup by internal owner, method name, and JVM descriptor.
     */
    public MethodOwnershipSummary findMethod(String ownerClass, String methodName, String descriptor) {
        if (ownerClass == null || methodName == null || descriptor == null) {
            return null;
        }
        return this.methodsByKey.get(methodKeyOf(ownerClass, methodName, descriptor));
    }

    /**
     * Resolves a method summary across the persisted class hierarchy (exact owner, superclasses,
     * and interfaces in BFS order) to support virtual/interface calls from plugins and callers.
     */
    public MethodOwnershipSummary resolveMethodWithHierarchy(
            String ownerClass,
            String methodName,
            String descriptor) {
        MethodOwnershipSummary exact = findMethod(ownerClass, methodName, descriptor);
        if (exact != null) {
            return exact;
        }
        if (ownerClass == null) {
            return null;
        }
        Deque<String> queue = new ArrayDeque<>();
        Set<String> visited = new HashSet<>();
        queue.addLast(ownerClass);
        visited.add(ownerClass);
        while (!queue.isEmpty()) {
            String cur = queue.removeFirst();
            ClassOwnershipEntry entry = this.classes.get(cur);
            if (entry == null) {
                continue;
            }
            if (!cur.equals(ownerClass)) {
                MethodOwnershipSummary inherited = findMethod(cur, methodName, descriptor);
                if (inherited != null) {
                    return inherited;
                }
            }
            if (entry.superClass() != null && visited.add(entry.superClass())) {
                queue.addLast(entry.superClass());
            }
            for (String iface : entry.interfaces()) {
                if (visited.add(iface)) {
                    queue.addLast(iface);
                }
            }
        }
        return null;
    }

    /**
     * Resolves a method summary across the persisted class hierarchy by internal owner name and
     * method name (descriptor-agnostic overload join, used when matching call-graph symbols that
     * omit JVM descriptors).
     */
    public MethodOwnershipSummary resolveMethodByOwnerAndName(
            String ownerClass,
            String methodName) {
        if (ownerClass == null || methodName == null) {
            return null;
        }
        Deque<String> queue = new ArrayDeque<>();
        Set<String> visited = new HashSet<>();
        queue.addLast(ownerClass);
        visited.add(ownerClass);
        MethodOwnershipSummary matched = null;
        while (!queue.isEmpty()) {
            String cur = queue.removeFirst();
            ClassOwnershipEntry entry = this.classes.get(cur);
            if (entry == null) {
                continue;
            }
            for (MethodOwnershipSummary ms : entry.methods()) {
                if (!methodName.equals(ms.methodName())) {
                    continue;
                }
                if (matched == null) {
                    matched = ms;
                } else {
                    // Join overload requirements conservatively; preserve explicit ADR-044 bridge if present.
                    ThreadDomain joinedDomain = ThreadDomain.joinRequirement(
                            matched.requiredThreadDomain(), ms.requiredThreadDomain());
                    ObjectOwnership joinedRet = ObjectOwnership.join(
                            matched.returnOwnership(), ms.returnOwnership());
                    BridgeStatus joinedBridge = matched.bridgeStatus() != BridgeStatus.NONE
                            ? matched.bridgeStatus()
                            : ms.bridgeStatus();
                    List<ObjectOwnership> joinedParams = matched.paramOwnershipReqs().size() >= ms.paramOwnershipReqs().size()
                            ? matched.paramOwnershipReqs()
                            : ms.paramOwnershipReqs();
                    matched = new MethodOwnershipSummary(
                            matched.ownerClass(),
                            matched.methodName(),
                            matched.descriptor(),
                            joinedDomain,
                            joinedParams,
                            joinedRet,
                            joinedBridge,
                            matched.discharges(),
                            matched.mutatesSharedState() || ms.mutatesSharedState(),
                            matched.invokesRegionAssertion() || ms.invokesRegionAssertion(),
                            matched.summaryFingerprint());
                }
            }
            if (matched != null) {
                return matched;
            }
            if (entry.superClass() != null && visited.add(entry.superClass())) {
                queue.addLast(entry.superClass());
            }
            for (String iface : entry.interfaces()) {
                if (visited.add(iface)) {
                    queue.addLast(iface);
                }
            }
        }
        return null;
    }

    /**
     * Produces a compact read-only contract view suitable for bundling inside {@code folia-server.jar}.
     * Strips bulky raw-fact incremental caches and keeps only method contracts + hierarchy + findings.
     */
    public ServerOwnershipSnapshot toCompactContracts() {
        if (this.compact) {
            return this;
        }
        return new ServerOwnershipSnapshot(
                this.schemaVersion,
                true,
                this.buildTimestampEpochMs,
                this.gitRev,
                this.classes,
                List.of(),
                Map.of());
    }
}
