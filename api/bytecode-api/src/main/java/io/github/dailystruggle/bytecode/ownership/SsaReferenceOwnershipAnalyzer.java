package io.github.dailystruggle.bytecode.ownership;

import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.BasicBlock;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.FieldRef;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.InvokeDynamicEntry;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.MethodRef;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.RawClassFile;
import io.github.dailystruggle.bytecode.transpile.BytecodeSsaLifter.RawMethod;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Objects;
import java.util.Set;

/**
 * Reusable reference-typed SSA stack/local simulator and dominating-guard / lock-set analyzer
 * built directly on {@link BytecodeSsaLifter}'s classfile parser, exception-aware CFG, and
 * forward dominator solver.
 *
 * <p>Tracks exact JVM SSA reference provenance ({@code this}, parameters, field loads, method call
 * results, {@code invokedynamic} {@code LambdaMetafactory} targets, {@code checkcast} narrowing,
 * and {@code phi} merges), monitor/JUC lock sets across {@code try/finally} exception edges, and
 * edge-sensitive dominating region-ownership guards ({@code isTickThreadFor},
 * {@code ensureTickThread}, {@code isOwnedByCurrentRegion}).
 *
 * <p>Per-method analysis enforces explicit block and step budgets and surfaces overflow explicitly
 * via {@link #ANALYSIS_BUDGET_EXCEEDED} ({@code S-004} fail-loud).
 *
 * @governedBy ADR-113
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @governedBy ADR-126
 * @governedBy corpus-atlas-ADR-002
 * @trace REQ-OWN-001
 * @trace REQ-OWN-002
 */
public final class SsaReferenceOwnershipAnalyzer {

    public static final String ANALYSIS_BUDGET_EXCEEDED = "ANALYSIS_BUDGET_EXCEEDED";
    public static final String GUARD_KEY_GLOBAL_REGION = "GLOBAL_REGION";
    public static final String GUARD_KEY_CURRENT_TICK_THREAD = "CURRENT_TICK_THREAD";
    public static final String GUARD_KEY_ADR044_LOCALITY_ACTIVE = "ADR044_LOCALITY_ACTIVE";
    public static final int MAX_CONSTANT_STRING_LENGTH = 256;

    private static final int ACC_STATIC = 0x0008;
    private static final int ACC_SYNCHRONIZED = 0x0020;

    private SsaReferenceOwnershipAnalyzer() {
    }

    /**
     * Explicit per-method analysis budget enforcing bounded termination and {@code S-004}
     * fail-loud reporting when oversized methods exceed configured limits.
     */
    public record AnalysisBudget(int maxBlocks, int maxSimulationSteps, int maxVisitsPerBlock) {
        public static final AnalysisBudget DEFAULT = new AnalysisBudget(2048, 32768, 6);

        public AnalysisBudget {
            if (maxBlocks <= 0) {
                throw new IllegalArgumentException("maxBlocks must be > 0");
            }
            if (maxSimulationSteps <= 0) {
                throw new IllegalArgumentException("maxSimulationSteps must be > 0");
            }
            if (maxVisitsPerBlock <= 0) {
                throw new IllegalArgumentException("maxVisitsPerBlock must be > 0");
            }
        }
    }

    /**
     * Provenance category for a simulated JVM operand-stack or local-variable SSA value.
     */
    public enum ValueKind {
        THIS,
        PARAM,
        STATIC_FIELD,
        INSTANCE_FIELD,
        CALL_RESULT,
        LAMBDA,
        FRESH_NEW,
        CHECKCAST,
        ARRAY_LOAD,
        CONST,
        CAUGHT_EXCEPTION,
        PHI,
        UNKNOWN
    }

    /**
     * Immutable reference/scalar SSA value carrying provenance, type narrowing, lambda targets,
     * optional boolean region-guard payload, and bounded {@code String} constant payload.
     */
    public record SsaValue(
            int id,
            ValueKind kind,
            boolean wide,
            String typeDescriptor,
            int paramIndex,
            int rootValueId,
            String provenanceKey,
            String ownerClass,
            String memberName,
            String memberDescriptor,
            int receiverValueId,
            List<Integer> argValueIds,
            MethodRef lambdaTarget,
            Set<String> guardTargetKeys,
            String tryLockKey,
            String constantString
    ) {
        /**
         * Backward-compatible 15-argument constructor for non-string-constant SSA values.
         */
        public SsaValue(
                int id,
                ValueKind kind,
                boolean wide,
                String typeDescriptor,
                int paramIndex,
                int rootValueId,
                String provenanceKey,
                String ownerClass,
                String memberName,
                String memberDescriptor,
                int receiverValueId,
                List<Integer> argValueIds,
                MethodRef lambdaTarget,
                Set<String> guardTargetKeys,
                String tryLockKey) {
            this(
                    id,
                    kind,
                    wide,
                    typeDescriptor,
                    paramIndex,
                    rootValueId,
                    provenanceKey,
                    ownerClass,
                    memberName,
                    memberDescriptor,
                    receiverValueId,
                    argValueIds,
                    lambdaTarget,
                    guardTargetKeys,
                    tryLockKey,
                    null);
        }

        public static final SsaValue UNKNOWN = new SsaValue(
                0,
                ValueKind.UNKNOWN,
                false,
                null,
                -1,
                0,
                "UNKNOWN",
                null,
                null,
                null,
                -1,
                List.of(),
                null,
                Set.of(),
                null,
                null);

        public static final SsaValue UNKNOWN_WIDE = new SsaValue(
                -1,
                ValueKind.UNKNOWN,
                true,
                null,
                -1,
                -1,
                "UNKNOWN",
                null,
                null,
                null,
                -1,
                List.of(),
                null,
                Set.of(),
                null,
                null);

        public SsaValue {
            Objects.requireNonNull(kind, "kind");
            provenanceKey = provenanceKey == null ? "UNKNOWN" : provenanceKey;
            argValueIds = argValueIds == null ? List.of() : List.copyOf(argValueIds);
            guardTargetKeys = guardTargetKeys == null ? Set.of() : Set.copyOf(guardTargetKeys);
            if (constantString != null && constantString.length() > MAX_CONSTANT_STRING_LENGTH) {
                constantString = constantString.substring(0, MAX_CONSTANT_STRING_LENGTH);
            }
        }

        /**
         * Returns the canonical target keys used to match this SSA value against dominating
         * region-guard sets.
         */
        public Set<String> matchKeys() {
            if (this.kind == ValueKind.UNKNOWN) {
                return Set.of();
            }
            Set<String> keys = new LinkedHashSet<>(2);
            if (this.rootValueId > 0) {
                keys.add("ID:" + this.rootValueId);
            }
            if (!"UNKNOWN".equals(this.provenanceKey)) {
                keys.add(this.provenanceKey);
            }
            return keys;
        }
    }

    /**
     * Recorded field read or write instruction with SSA receiver/value provenance, lock set, and
     * dominating region-guard set at the exact bytecode PC.
     */
    public record FieldAccessEvent(
            int pc,
            int sourceLine,
            boolean write,
            boolean staticAccess,
            FieldRef fieldRef,
            SsaValue receiver,
            SsaValue writtenValue,
            Set<String> activeLocks,
            Set<String> activeGuardKeys
    ) {
        public FieldAccessEvent {
            Objects.requireNonNull(fieldRef, "fieldRef");
            activeLocks = activeLocks == null ? Set.of() : Set.copyOf(activeLocks);
            activeGuardKeys = activeGuardKeys == null ? Set.of() : Set.copyOf(activeGuardKeys);
        }

        /**
         * Returns {@code true} if the given SSA value is directly covered by a dominating
         * target-specific region guard at this instruction PC.
         */
        public boolean isValueGuarded(SsaValue value) {
            return isValueCoveredByGuards(value, this.activeGuardKeys);
        }
    }

    /**
     * Recorded method invocation or {@code invokedynamic} lambda creation with SSA receiver,
     * arguments, return value, lock set, and dominating region-guard set at the call PC.
     */
    public record MethodCallEvent(
            int pc,
            int sourceLine,
            int opcode,
            MethodRef target,
            boolean lambdaMetafactory,
            MethodRef lambdaTarget,
            SsaValue receiver,
            List<SsaValue> arguments,
            SsaValue returnValue,
            Set<String> activeLocks,
            Set<String> activeGuardKeys
    ) {
        public MethodCallEvent {
            Objects.requireNonNull(target, "target");
            arguments = arguments == null ? List.of() : List.copyOf(arguments);
            activeLocks = activeLocks == null ? Set.of() : Set.copyOf(activeLocks);
            activeGuardKeys = activeGuardKeys == null ? Set.of() : Set.copyOf(activeGuardKeys);
        }

        /**
         * Returns {@code true} if the given SSA value is directly covered by a dominating
         * target-specific region guard at this call site PC.
         */
        public boolean isValueGuarded(SsaValue value) {
            return isValueCoveredByGuards(value, this.activeGuardKeys);
        }
    }

    /**
     * Complete intra-method SSA ownership extraction result.
     */
    public record MethodSsaAnalysis(
            String ownerClass,
            String methodName,
            String descriptor,
            int accessFlags,
            int firstSourceLine,
            boolean budgetExceeded,
            String budgetReason,
            NavigableMap<Integer, BasicBlock> blocks,
            Map<Integer, Set<Integer>> dominators,
            Map<Integer, Integer> immediateDominators,
            List<FieldAccessEvent> fieldAccesses,
            List<MethodCallEvent> methodCalls,
            List<SsaValue> returnValues,
            boolean invokesRegionAssertion,
            boolean acquiresAnyLock,
            Map<Integer, SsaValue> valuesById
    ) {
        /**
         * Backward-compatible 15-argument constructor.
         */
        public MethodSsaAnalysis(
                String ownerClass,
                String methodName,
                String descriptor,
                int accessFlags,
                int firstSourceLine,
                boolean budgetExceeded,
                String budgetReason,
                NavigableMap<Integer, BasicBlock> blocks,
                Map<Integer, Set<Integer>> dominators,
                Map<Integer, Integer> immediateDominators,
                List<FieldAccessEvent> fieldAccesses,
                List<MethodCallEvent> methodCalls,
                List<SsaValue> returnValues,
                boolean invokesRegionAssertion,
                boolean acquiresAnyLock) {
            this(
                    ownerClass,
                    methodName,
                    descriptor,
                    accessFlags,
                    firstSourceLine,
                    budgetExceeded,
                    budgetReason,
                    blocks,
                    dominators,
                    immediateDominators,
                    fieldAccesses,
                    methodCalls,
                    returnValues,
                    invokesRegionAssertion,
                    acquiresAnyLock,
                    Map.of());
        }

        public MethodSsaAnalysis {
            valuesById = valuesById == null ? Map.of() : Map.copyOf(valuesById);
        }

        public String methodKey() {
            return this.ownerClass + "#" + this.methodName + this.descriptor;
        }
    }

    /**
     * Per-class immutable extraction bundle produced by stateless parallel class scanning.
     */
    public record ClassSsaAnalysis(
            RawClassFile rawClass,
            List<MethodSsaAnalysis> methods
    ) {
    }

    /**
     * Returns {@code true} if any canonical match key of {@code value} appears in {@code guardKeys}.
     */
    public static boolean isValueCoveredByGuards(SsaValue value, Set<String> guardKeys) {
        if (value == null || guardKeys == null || guardKeys.isEmpty() || value.kind() == ValueKind.UNKNOWN) {
            return false;
        }
        for (String key : value.matchKeys()) {
            if (guardKeys.contains(key)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Extracts a JVM internal class name (e.g. {@code net/minecraft/world/level/Level}) from a JVM
     * type descriptor (e.g. {@code Lnet/minecraft/world/level/Level;} or array descriptor), or
     * returns {@code null} for primitives and malformed descriptors.
     */
    public static String extractInternalClassName(String typeDescriptor) {
        if (typeDescriptor == null || typeDescriptor.isEmpty()) {
            return null;
        }
        int idx = 0;
        while (idx < typeDescriptor.length() && typeDescriptor.charAt(idx) == '[') {
            idx++;
        }
        if (idx >= typeDescriptor.length()) {
            return null;
        }
        if (typeDescriptor.charAt(idx) == 'L' && typeDescriptor.endsWith(";") && typeDescriptor.length() > idx + 2) {
            return typeDescriptor.substring(idx + 1, typeDescriptor.length() - 1);
        }
        if (idx == 0 && (typeDescriptor.indexOf('/') >= 0 || typeDescriptor.indexOf('.') >= 0)) {
            return typeDescriptor.replace('.', '/');
        }
        return null;
    }

    /**
     * Traces an SSA value through constants, casts, phis, and pure string operations to recover
     * exact compile-time {@code String} constant values (bounded by {@link #MAX_CONSTANT_STRING_LENGTH}).
     */
    public static Set<String> resolveStringConstants(MethodSsaAnalysis method, SsaValue value) {
        if (method == null || value == null || value.kind() == ValueKind.UNKNOWN) {
            return Set.of();
        }
        Set<String> results = new LinkedHashSet<>();
        resolveStringConstantsRec(method, value, results, new HashSet<>(), 0);
        return results.isEmpty() ? Set.of() : Collections.unmodifiableSet(results);
    }

    private static void resolveStringConstantsRec(
            MethodSsaAnalysis method,
            SsaValue value,
            Set<String> out,
            Set<Integer> visited,
            int depth) {
        if (value == null || depth > 16 || out.size() >= 16) {
            return;
        }
        if (value.id() > 0 && !visited.add(value.id())) {
            return;
        }
        if (value.constantString() != null) {
            out.add(value.constantString());
            return;
        }
        Map<Integer, SsaValue> byId = method.valuesById();
        switch (value.kind()) {
            case CHECKCAST, PHI -> {
                for (int argId : value.argValueIds()) {
                    SsaValue dep = byId.get(argId);
                    if (dep != null) {
                        resolveStringConstantsRec(method, dep, out, new HashSet<>(visited), depth + 1);
                    }
                }
            }
            case CALL_RESULT -> {
                String owner = value.ownerClass();
                String name = value.memberName();
                if ("java/lang/String".equals(owner)) {
                    if ("concat".equals(name) && value.receiverValueId() > 0 && value.argValueIds().size() == 1) {
                        Set<String> left = resolveStringConstants(method, byId.get(value.receiverValueId()));
                        Set<String> right = resolveStringConstants(method, byId.get(value.argValueIds().get(0)));
                        for (String l : left) {
                            for (String r : right) {
                                if (out.size() < 16) {
                                    out.add(boundString(l + r));
                                }
                            }
                        }
                    } else if (("trim".equals(name) || "toLowerCase".equals(name) || "toUpperCase".equals(name))
                            && value.receiverValueId() > 0) {
                        Set<String> base = resolveStringConstants(method, byId.get(value.receiverValueId()));
                        for (String s : base) {
                            if ("trim".equals(name)) {
                                out.add(s.trim());
                            } else if ("toLowerCase".equals(name)) {
                                out.add(s.toLowerCase(java.util.Locale.ROOT));
                            } else {
                                out.add(s.toUpperCase(java.util.Locale.ROOT));
                            }
                        }
                    }
                } else if (("java/lang/StringBuilder".equals(owner) || "java/lang/StringBuffer".equals(owner))
                        && "toString".equals(name)
                        && value.receiverValueId() > 0) {
                    String folded = foldStringBuilderExact(method, byId.get(value.receiverValueId()), new HashSet<>(), depth + 1);
                    if (folded != null) {
                        out.add(boundString(folded));
                    }
                } else if ("java/lang/Class".equals(owner) && value.receiverValueId() > 0) {
                    if ("getName".equals(name)) {
                        for (String cls : resolveTargetClassNames(method, byId.get(value.receiverValueId()))) {
                            out.add(cls.replace('/', '.'));
                        }
                    } else if ("getSimpleName".equals(name)) {
                        for (String cls : resolveTargetClassNames(method, byId.get(value.receiverValueId()))) {
                            int slash = cls.lastIndexOf('/');
                            out.add(slash >= 0 ? cls.substring(slash + 1) : cls);
                        }
                    }
                }
            }
            default -> { /* non-constant */ }
        }
    }

    private static String foldStringBuilderExact(
            MethodSsaAnalysis method,
            SsaValue builderVal,
            Set<Integer> visited,
            int depth) {
        if (builderVal == null || depth > 24) {
            return null;
        }
        if (builderVal.id() > 0 && !visited.add(builderVal.id())) {
            return null;
        }
        Map<Integer, SsaValue> byId = method.valuesById();
        if (builderVal.kind() == ValueKind.FRESH_NEW) {
            for (MethodCallEvent call : method.methodCalls()) {
                if ("<init>".equals(call.target().name())
                        && call.receiver() != null
                        && call.receiver().id() == builderVal.id()) {
                    if (call.arguments().isEmpty()) {
                        return "";
                    }
                    if (call.arguments().size() == 1
                            && "Ljava/lang/String;".equals(call.arguments().get(0).typeDescriptor())) {
                        Set<String> initStrs = resolveStringConstants(method, call.arguments().get(0));
                        return initStrs.size() == 1 ? initStrs.iterator().next() : null;
                    }
                    return null;
                }
            }
            return "";
        }
        if (builderVal.kind() == ValueKind.CALL_RESULT
                && ("java/lang/StringBuilder".equals(builderVal.ownerClass())
                || "java/lang/StringBuffer".equals(builderVal.ownerClass()))
                && "append".equals(builderVal.memberName())
                && builderVal.receiverValueId() > 0
                && builderVal.argValueIds().size() == 1) {
            String prefix = foldStringBuilderExact(method, byId.get(builderVal.receiverValueId()), visited, depth + 1);
            if (prefix == null) {
                return null;
            }
            Set<String> part = resolveStringConstants(method, byId.get(builderVal.argValueIds().get(0)));
            if (part.size() != 1) {
                return null;
            }
            return boundString(prefix + part.iterator().next());
        }
        return null;
    }

    /**
     * Collects all constant {@code String} fragments flowing via SSA dataflow into {@code value}
     * across string concatenation ({@code StringBuilder}, {@code StringConcatFactory},
     * {@code String#concat}), {@code File}/{@code Path}/{@code Paths} construction and resolution,
     * casts, and {@code phi} merges.
     */
    public static Set<String> resolveStringFragments(MethodSsaAnalysis method, SsaValue value) {
        if (method == null || value == null || value.kind() == ValueKind.UNKNOWN) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        resolveStringFragmentsRec(method, value, out, new HashSet<>(), 0);
        return out.isEmpty() ? Set.of() : Collections.unmodifiableSet(out);
    }

    private static void resolveStringFragmentsRec(
            MethodSsaAnalysis method,
            SsaValue value,
            Set<String> out,
            Set<Integer> visited,
            int depth) {
        if (value == null || depth > 20 || out.size() >= 32) {
            return;
        }
        if (value.id() > 0 && !visited.add(value.id())) {
            return;
        }
        if (value.constantString() != null && !value.constantString().isEmpty()) {
            out.add(value.constantString());
        }
        String prov = value.provenanceKey();
        if (prov != null && prov.startsWith("CONCAT_RECIPE:")) {
            String recipe = prov.substring("CONCAT_RECIPE:".length());
            extractRecipeLiteralParts(recipe, out);
        }
        Map<Integer, SsaValue> byId = method.valuesById();
        switch (value.kind()) {
            case CHECKCAST, PHI -> {
                for (int argId : value.argValueIds()) {
                    resolveStringFragmentsRec(method, byId.get(argId), out, visited, depth + 1);
                }
            }
            case FRESH_NEW -> {
                for (MethodCallEvent call : method.methodCalls()) {
                    if ("<init>".equals(call.target().name())
                            && call.receiver() != null
                            && call.receiver().id() == value.id()) {
                        for (SsaValue arg : call.arguments()) {
                            resolveStringFragmentsRec(method, arg, out, visited, depth + 1);
                        }
                    }
                }
            }
            case CALL_RESULT -> {
                String owner = value.ownerClass();
                boolean stringOrPathOp = "java/lang/String".equals(owner)
                        || "java/lang/StringBuilder".equals(owner)
                        || "java/lang/StringBuffer".equals(owner)
                        || "java/io/File".equals(owner)
                        || "java/nio/file/Path".equals(owner)
                        || "java/nio/file/Paths".equals(owner)
                        || "java/net/URI".equals(owner)
                        || (prov != null && (prov.startsWith("CONCAT_RECIPE:") || prov.startsWith("INDY@")));
                if (stringOrPathOp) {
                    if (value.receiverValueId() > 0) {
                        resolveStringFragmentsRec(method, byId.get(value.receiverValueId()), out, visited, depth + 1);
                    }
                    for (int argId : value.argValueIds()) {
                        resolveStringFragmentsRec(method, byId.get(argId), out, visited, depth + 1);
                    }
                }
            }
            default -> { /* no string fragments */ }
        }
    }

    private static void extractRecipeLiteralParts(String recipe, Set<String> out) {
        if (recipe == null || recipe.isEmpty()) {
            return;
        }
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < recipe.length(); i++) {
            char c = recipe.charAt(i);
            if (c == '\u0001' || c == '\u0002') {
                if (!current.isEmpty() && out.size() < 32) {
                    out.add(current.toString());
                }
                current.setLength(0);
            } else {
                current.append(c);
            }
        }
        if (!current.isEmpty() && out.size() < 32) {
            out.add(current.toString());
        }
    }

    /**
     * Traces an SSA value back through {@code THIS}, {@code PARAM}, {@code FIELD},
     * {@code FRESH_NEW}, {@code CHECKCAST}, {@code PHI}, {@code ARRAY_LOAD}, {@code CLASS:}
     * literals, {@code Object#getClass}, {@code Class#forName}, {@code Class#cast}, and
     * {@code Unsafe#allocateInstance} to recover its resolved JVM internal class name(s)
     * (e.g. {@code net/minecraft/world/level/chunk/LevelChunkSection}).
     */
    public static Set<String> resolveTargetClassNames(MethodSsaAnalysis method, SsaValue value) {
        if (method == null || value == null || value.kind() == ValueKind.UNKNOWN) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        resolveTargetClassNamesRec(method, value, out, new HashSet<>(), 0);
        return out.isEmpty() ? Set.of() : Collections.unmodifiableSet(out);
    }

    private static void resolveTargetClassNamesRec(
            MethodSsaAnalysis method,
            SsaValue value,
            Set<String> out,
            Set<Integer> visited,
            int depth) {
        if (value == null || depth > 16 || out.size() >= 16) {
            return;
        }
        if (value.id() > 0 && !visited.add(value.id())) {
            return;
        }
        Map<Integer, SsaValue> byId = method.valuesById();
        switch (value.kind()) {
            case CONST -> {
                String prov = value.provenanceKey();
                if (prov != null && prov.startsWith("CLASS:")) {
                    String cls = prov.substring("CLASS:".length());
                    if (!cls.isEmpty()) {
                        out.add(cls);
                    }
                } else if (value.constantString() != null) {
                    out.add("java/lang/String");
                }
            }
            case THIS -> {
                String cls = value.ownerClass() != null
                        ? value.ownerClass()
                        : extractInternalClassName(value.typeDescriptor());
                if (cls != null) {
                    out.add(cls);
                }
            }
            case PARAM, STATIC_FIELD, INSTANCE_FIELD, FRESH_NEW, CAUGHT_EXCEPTION -> {
                String cls = extractInternalClassName(value.typeDescriptor());
                if (cls != null) {
                    out.add(cls);
                }
            }
            case CHECKCAST -> {
                String target = value.ownerClass() != null
                        ? extractInternalClassName(value.ownerClass())
                        : extractInternalClassName(value.typeDescriptor());
                if (target != null && !"java/lang/Object".equals(target) && !"java/lang/Class".equals(target)) {
                    out.add(target);
                } else if (!value.argValueIds().isEmpty()) {
                    resolveTargetClassNamesRec(method, byId.get(value.argValueIds().get(0)), out, visited, depth + 1);
                    if (out.isEmpty() && target != null) {
                        out.add(target);
                    }
                } else if (target != null) {
                    out.add(target);
                }
            }
            case PHI -> {
                for (int argId : value.argValueIds()) {
                    resolveTargetClassNamesRec(method, byId.get(argId), out, new HashSet<>(visited), depth + 1);
                }
            }
            case ARRAY_LOAD -> {
                SsaValue arr = value.receiverValueId() > 0 ? byId.get(value.receiverValueId()) : null;
                if (arr != null && arr.typeDescriptor() != null && arr.typeDescriptor().startsWith("[")) {
                    String elem = extractInternalClassName(arr.typeDescriptor().substring(1));
                    if (elem != null) {
                        out.add(elem);
                        return;
                    }
                }
                String cls = extractInternalClassName(value.typeDescriptor());
                if (cls != null) {
                    out.add(cls);
                }
            }
            case CALL_RESULT -> {
                String owner = value.ownerClass();
                String name = value.memberName();
                if ("java/lang/Object".equals(owner) && "getClass".equals(name) && value.receiverValueId() > 0) {
                    resolveTargetClassNamesRec(method, byId.get(value.receiverValueId()), out, visited, depth + 1);
                    return;
                }
                if (("java/lang/Class".equals(owner) && "forName".equals(name))
                        || ("java/lang/ClassLoader".equals(owner) && "loadClass".equals(name))) {
                    if (!value.argValueIds().isEmpty()) {
                        Set<String> names = resolveStringConstants(method, byId.get(value.argValueIds().get(0)));
                        for (String clsName : names) {
                            if (!clsName.isEmpty()) {
                                out.add(clsName.replace('.', '/'));
                            }
                        }
                    }
                    if (out.isEmpty()) {
                        out.add("java/lang/Object");
                    }
                    return;
                }
                if ("java/lang/Class".equals(owner)
                        && ("getSuperclass".equals(name) || "getComponentType".equals(name) || "cast".equals(name))
                        && value.receiverValueId() > 0) {
                    resolveTargetClassNamesRec(method, byId.get(value.receiverValueId()), out, visited, depth + 1);
                    return;
                }
                if (("java/lang/reflect/Field".equals(owner)
                        || "java/lang/reflect/Method".equals(owner)
                        || "java/lang/reflect/Constructor".equals(owner))
                        && "getDeclaringClass".equals(name)
                        && value.receiverValueId() > 0) {
                    out.addAll(resolveReflectiveOwnerClassNames(method, byId.get(value.receiverValueId())));
                    return;
                }
                if (("sun/misc/Unsafe".equals(owner) || "jdk/internal/misc/Unsafe".equals(owner))
                        && "allocateInstance".equals(name)
                        && !value.argValueIds().isEmpty()) {
                    resolveTargetClassNamesRec(method, byId.get(value.argValueIds().get(0)), out, visited, depth + 1);
                    return;
                }
                String retCls = extractInternalClassName(value.typeDescriptor());
                if (retCls != null) {
                    out.add(retCls);
                }
            }
            case LAMBDA -> {
                String retCls = extractInternalClassName(value.typeDescriptor());
                if (retCls != null) {
                    out.add(retCls);
                }
            }
            default -> { /* unknown */ }
        }
    }

    /**
     * Resolves the declaring/target JVM internal class name(s) represented by a reflective handle
     * ({@code java.lang.Class}, {@code Field}, {@code Method}, {@code Constructor},
     * {@code VarHandle}, or {@code MethodHandle}).
     */
    public static Set<String> resolveReflectiveOwnerClassNames(MethodSsaAnalysis method, SsaValue value) {
        if (method == null || value == null || value.kind() == ValueKind.UNKNOWN) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        resolveReflectiveOwnerClassNamesRec(method, value, out, new HashSet<>(), 0);
        return out.isEmpty() ? Set.of() : Collections.unmodifiableSet(out);
    }

    private static void resolveReflectiveOwnerClassNamesRec(
            MethodSsaAnalysis method,
            SsaValue value,
            Set<String> out,
            Set<Integer> visited,
            int depth) {
        if (value == null || depth > 16 || out.size() >= 16) {
            return;
        }
        if (value.id() > 0 && !visited.add(value.id())) {
            return;
        }
        Map<Integer, SsaValue> byId = method.valuesById();
        if (value.kind() == ValueKind.PHI || value.kind() == ValueKind.CHECKCAST) {
            for (int argId : value.argValueIds()) {
                resolveReflectiveOwnerClassNamesRec(method, byId.get(argId), out, new HashSet<>(visited), depth + 1);
            }
            return;
        }
        if (value.kind() == ValueKind.CALL_RESULT) {
            String owner = value.ownerClass();
            String name = value.memberName();
            if ("java/lang/Class".equals(owner)
                    && ("getDeclaredField".equals(name)
                    || "getField".equals(name)
                    || "getDeclaredFields".equals(name)
                    || "getFields".equals(name)
                    || "getDeclaredMethod".equals(name)
                    || "getMethod".equals(name)
                    || "getDeclaredMethods".equals(name)
                    || "getMethods".equals(name)
                    || "getDeclaredConstructor".equals(name)
                    || "getConstructor".equals(name))
                    && value.receiverValueId() > 0) {
                out.addAll(resolveTargetClassNames(method, byId.get(value.receiverValueId())));
                return;
            }
            if ("java/lang/invoke/MethodHandles$Lookup".equals(owner) && !value.argValueIds().isEmpty()) {
                if (name != null && name.startsWith("find")) {
                    out.addAll(resolveTargetClassNames(method, byId.get(value.argValueIds().get(0))));
                    return;
                }
                if (name != null && name.startsWith("unreflect")) {
                    resolveReflectiveOwnerClassNamesRec(method, byId.get(value.argValueIds().get(0)), out, visited, depth + 1);
                    return;
                }
            }
        }
        if ("Ljava/lang/Class;".equals(value.typeDescriptor())) {
            out.addAll(resolveTargetClassNames(method, value));
        }
    }

    /**
     * Resolves exact reflective member name literal(s) (field or method name) associated with a
     * {@code Field}, {@code Method}, {@code VarHandle}, or {@code MethodHandle} SSA value.
     */
    public static Set<String> resolveReflectiveMemberNames(MethodSsaAnalysis method, SsaValue value) {
        if (method == null || value == null || value.kind() == ValueKind.UNKNOWN) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        resolveReflectiveMemberNamesRec(method, value, out, new HashSet<>(), 0);
        return out.isEmpty() ? Set.of() : Collections.unmodifiableSet(out);
    }

    private static void resolveReflectiveMemberNamesRec(
            MethodSsaAnalysis method,
            SsaValue value,
            Set<String> out,
            Set<Integer> visited,
            int depth) {
        if (value == null || depth > 16 || out.size() >= 16) {
            return;
        }
        if (value.id() > 0 && !visited.add(value.id())) {
            return;
        }
        Map<Integer, SsaValue> byId = method.valuesById();
        if (value.kind() == ValueKind.PHI || value.kind() == ValueKind.CHECKCAST) {
            for (int argId : value.argValueIds()) {
                resolveReflectiveMemberNamesRec(method, byId.get(argId), out, new HashSet<>(visited), depth + 1);
            }
            return;
        }
        if (value.kind() == ValueKind.CALL_RESULT) {
            String owner = value.ownerClass();
            String name = value.memberName();
            if ("java/lang/Class".equals(owner)
                    && ("getDeclaredField".equals(name)
                    || "getField".equals(name)
                    || "getDeclaredMethod".equals(name)
                    || "getMethod".equals(name))
                    && !value.argValueIds().isEmpty()) {
                out.addAll(resolveStringConstants(method, byId.get(value.argValueIds().get(0))));
                return;
            }
            if ("java/lang/invoke/MethodHandles$Lookup".equals(owner)) {
                if (name != null && name.startsWith("find") && value.argValueIds().size() >= 2) {
                    out.addAll(resolveStringConstants(method, byId.get(value.argValueIds().get(1))));
                    return;
                }
                if (name != null && name.startsWith("unreflect") && !value.argValueIds().isEmpty()) {
                    resolveReflectiveMemberNamesRec(method, byId.get(value.argValueIds().get(0)), out, visited, depth + 1);
                }
            }
        }
    }

    private static String boundString(String value) {
        if (value == null) {
            return null;
        }
        return value.length() > MAX_CONSTANT_STRING_LENGTH
                ? value.substring(0, MAX_CONSTANT_STRING_LENGTH)
                : value;
    }

    /**
     * Parses raw classfile bytes and analyzes all concrete methods using {@link AnalysisBudget#DEFAULT}.
     */
    public static ClassSsaAnalysis analyzeClassBytes(byte[] classBytes) {
        return analyzeClassBytes(classBytes, AnalysisBudget.DEFAULT);
    }

    /**
     * Parses raw classfile bytes and analyzes all methods under the given {@link AnalysisBudget}.
     */
    public static ClassSsaAnalysis analyzeClassBytes(byte[] classBytes, AnalysisBudget budget) {
        RawClassFile raw = BytecodeSsaLifter.parseRawClassBytes(classBytes);
        if (raw == null) {
            return null;
        }
        return analyzeClass(raw, budget);
    }

    /**
     * Analyzes every method in a parsed {@link RawClassFile} under {@link AnalysisBudget#DEFAULT}.
     */
    public static ClassSsaAnalysis analyzeClass(RawClassFile rawClass) {
        return analyzeClass(rawClass, AnalysisBudget.DEFAULT);
    }

    /**
     * Analyzes every method in a parsed {@link RawClassFile} under the supplied {@link AnalysisBudget}.
     */
    public static ClassSsaAnalysis analyzeClass(RawClassFile rawClass, AnalysisBudget budget) {
        Objects.requireNonNull(rawClass, "rawClass");
        Objects.requireNonNull(budget, "budget");
        List<MethodSsaAnalysis> results = new ArrayList<>(rawClass.methods().size());
        for (RawMethod method : rawClass.methods()) {
            results.add(analyzeMethod(rawClass, method, budget));
        }
        return new ClassSsaAnalysis(rawClass, Collections.unmodifiableList(results));
    }

    /**
     * Runs exception-aware CFG construction, forward dominator computation, and reference-SSA
     * stack/local/lock/guard simulation on a single {@link RawMethod}.
     */
    public static MethodSsaAnalysis analyzeMethod(
            RawClassFile rawClass,
            RawMethod method,
            AnalysisBudget budget) {
        Objects.requireNonNull(rawClass, "rawClass");
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(budget, "budget");

        int firstLine = method.lineNumbers().isEmpty() ? -1 : method.lineNumbers().get(0).lineNumber();
        byte[] code = method.code();
        if (code == null || code.length == 0) {
            return new MethodSsaAnalysis(
                    rawClass.thisClass(),
                    method.name(),
                    method.descriptor(),
                    method.accessFlags(),
                    firstLine,
                    false,
                    null,
                    new java.util.TreeMap<>(),
                    Map.of(),
                    Map.of(),
                    List.of(),
                    List.of(),
                    List.of(),
                    false,
                    (method.accessFlags() & ACC_SYNCHRONIZED) != 0);
        }

        NavigableMap<Integer, BasicBlock> blocks = BytecodeSsaLifter.buildExceptionAwareCfgBlocks(
                code, method.exceptionTable());
        if (blocks.size() > budget.maxBlocks()) {
            return new MethodSsaAnalysis(
                    rawClass.thisClass(),
                    method.name(),
                    method.descriptor(),
                    method.accessFlags(),
                    firstLine,
                    true,
                    ANALYSIS_BUDGET_EXCEEDED + ": blocks=" + blocks.size() + " > maxBlocks=" + budget.maxBlocks(),
                    blocks,
                    Map.of(),
                    Map.of(),
                    List.of(),
                    List.of(),
                    List.of(),
                    false,
                    (method.accessFlags() & ACC_SYNCHRONIZED) != 0);
        }

        Map<Integer, Set<Integer>> dominators = BytecodeSsaLifter.computeDominators(blocks);
        Map<Integer, Integer> idom = BytecodeSsaLifter.computeImmediateDominators(blocks);

        MethodSimulator sim = new MethodSimulator(rawClass, method, blocks, budget);
        return sim.run(firstLine, dominators, idom);
    }

    // -------------------------------------------------------------------------
    // Intra-Method Reference-SSA Dataflow Simulator
    // -------------------------------------------------------------------------

    private static final class BlockState {
        final List<SsaValue> stack;
        final SsaValue[] locals;
        final Map<String, Integer> locks;
        final Set<String> guards;

        BlockState(
                List<SsaValue> stack,
                SsaValue[] locals,
                Map<String, Integer> locks,
                Set<String> guards) {
            this.stack = stack;
            this.locals = locals;
            this.locks = locks;
            this.guards = guards;
        }

        BlockState copy() {
            return new BlockState(
                    new ArrayList<>(this.stack),
                    this.locals.clone(),
                    new LinkedHashMap<>(this.locks),
                    new LinkedHashSet<>(this.guards));
        }

        Set<String> activeLockKeys() {
            if (this.locks.isEmpty()) {
                return Set.of();
            }
            Set<String> keys = new LinkedHashSet<>();
            for (Map.Entry<String, Integer> e : this.locks.entrySet()) {
                if (e.getValue() > 0) {
                    keys.add(e.getKey());
                }
            }
            return keys.isEmpty() ? Set.of() : Collections.unmodifiableSet(keys);
        }
    }

    private static final class MethodSimulator {
        private final RawClassFile rawClass;
        private final RawMethod method;
        private final byte[] code;
        private final NavigableMap<Integer, BasicBlock> blocks;
        private final AnalysisBudget budget;

        private int nextValueId = 1;
        private final Map<Integer, SsaValue> valuesById = new HashMap<>();
        private final Map<Long, SsaValue> phiCache = new HashMap<>();
        private final Map<Integer, SsaValue> caughtExceptionCache = new HashMap<>();
        private final Map<String, Integer> fieldWriteEpoch = new HashMap<>();
        private final Map<Integer, Set<String>> derivedGuardKeysById = new HashMap<>();

        private final Map<Integer, FieldAccessEvent> fieldAccessesByPc = new LinkedHashMap<>();
        private final Map<Integer, MethodCallEvent> methodCallsByPc = new LinkedHashMap<>();
        private final Map<Integer, SsaValue> returnsByPc = new LinkedHashMap<>();
        private boolean invokesRegionAssertion;
        private boolean acquiresAnyLock;

        MethodSimulator(
                RawClassFile rawClass,
                RawMethod method,
                NavigableMap<Integer, BasicBlock> blocks,
                AnalysisBudget budget) {
            this.rawClass = rawClass;
            this.method = method;
            this.code = method.code();
            this.blocks = blocks;
            this.budget = budget;
            this.acquiresAnyLock = (method.accessFlags() & ACC_SYNCHRONIZED) != 0;
        }

        MethodSsaAnalysis run(
                int firstLine,
                Map<Integer, Set<Integer>> dominators,
                Map<Integer, Integer> idom) {
            int entryPc = this.blocks.containsKey(0) ? 0 : this.blocks.firstKey();
            int localCount = Math.max(this.method.maxLocals(), 16);
            BlockState initial = buildInitialState(localCount);

            Map<Integer, BlockState> entryStates = new HashMap<>();
            Map<Integer, Integer> visitCounts = new HashMap<>();
            Deque<Integer> worklist = new ArrayDeque<>();
            Set<Integer> queued = new HashSet<>();

            entryStates.put(entryPc, initial);
            worklist.addLast(entryPc);
            queued.add(entryPc);

            boolean budgetExceeded = false;
            String budgetReason = null;
            int steps = 0;

            while (!worklist.isEmpty()) {
                int blockPc = worklist.removeFirst();
                queued.remove(blockPc);

                BasicBlock block = this.blocks.get(blockPc);
                BlockState entryState = entryStates.get(blockPc);
                if (block == null || entryState == null) {
                    continue;
                }

                int visits = visitCounts.getOrDefault(blockPc, 0) + 1;
                if (visits > this.budget.maxVisitsPerBlock()) {
                    continue;
                }
                visitCounts.put(blockPc, visits);

                steps++;
                if (steps > this.budget.maxSimulationSteps()) {
                    budgetExceeded = true;
                    budgetReason = ANALYSIS_BUDGET_EXCEEDED + ": steps=" + steps
                            + " > maxSimulationSteps=" + this.budget.maxSimulationSteps();
                    break;
                }

                BlockState state = entryState.copy();
                // Snapshot locks/guards held at block entry for exception edges originating from this block.
                Map<String, Integer> entryLocksSnapshot = new LinkedHashMap<>(entryState.locks);
                Set<String> entryGuardsSnapshot = new LinkedHashSet<>(entryState.guards);

                SsaValue lastBranchCond = null;
                int lastBranchOpcode = -1;

                int pc = block.startPc();
                while (pc < block.endPc()) {
                    int opcode = this.code[pc] & 0xFF;
                    int len = BytecodeSsaLifter.instructionLength(this.code, pc);
                    if (len <= 0) {
                        break;
                    }
                    steps++;
                    if (steps > this.budget.maxSimulationSteps()) {
                        budgetExceeded = true;
                        budgetReason = ANALYSIS_BUDGET_EXCEEDED + ": steps=" + steps
                                + " > maxSimulationSteps=" + this.budget.maxSimulationSteps();
                        break;
                    }

                    if (pc == block.lastInsnPc() && isSingleValBranch(opcode)) {
                        lastBranchOpcode = opcode;
                        lastBranchCond = popSafe(state.stack);
                    } else {
                        simulateInstruction(pc, opcode, state);
                    }
                    pc += len;
                }
                if (budgetExceeded) {
                    break;
                }

                // Propagate exceptional edges using entry locks/guards (conservative & sound across try/finally).
                for (int exSucc : block.exceptionSuccessors()) {
                    if (exSucc == block.startPc()) {
                        continue;
                    }
                    BasicBlock handlerBlock = this.blocks.get(exSucc);
                    if (handlerBlock == null) {
                        continue;
                    }
                    SsaValue caught = this.caughtExceptionCache.computeIfAbsent(exSucc, hpc -> {
                        String exType = handlerBlock.caughtExceptionType() != null
                                ? "L" + handlerBlock.caughtExceptionType() + ";"
                                : "Ljava/lang/Throwable;";
                        int id = nextId();
                        return track(new SsaValue(
                                id,
                                ValueKind.CAUGHT_EXCEPTION,
                                false,
                                exType,
                                -1,
                                id,
                                "CATCH@" + hpc,
                                handlerBlock.caughtExceptionType(),
                                null,
                                null,
                                -1,
                                List.of(),
                                null,
                                Set.of(),
                                null));
                    });
                    List<SsaValue> exStack = new ArrayList<>(1);
                    exStack.add(caught);
                    BlockState exEdgeState = new BlockState(
                            exStack,
                            state.locals.clone(),
                            new LinkedHashMap<>(entryLocksSnapshot),
                            new LinkedHashSet<>(entryGuardsSnapshot));
                    if (mergeIntoSuccessor(entryStates, exSucc, exEdgeState, true) && queued.add(exSucc)) {
                        worklist.addLast(exSucc);
                    }
                }

                // Propagate normal CFG edges with branch-sensitive guard/tryLock refinement.
                Set<Integer> exceptionSuccSet = block.exceptionSuccessors().isEmpty()
                        ? Set.of()
                        : new HashSet<>(block.exceptionSuccessors());
                for (int succ : block.successors()) {
                    if (exceptionSuccSet.contains(succ)
                            && succ != block.fallthroughPc()
                            && succ != block.branchTargetPc()
                            && succ != block.unconditionalTargetPc()) {
                        continue;
                    }
                    BlockState edgeState = state.copy();
                    applyBranchRefinement(block, succ, lastBranchOpcode, lastBranchCond, edgeState);
                    if (mergeIntoSuccessor(entryStates, succ, edgeState, false) && queued.add(succ)) {
                        worklist.addLast(succ);
                    }
                }
            }

            return new MethodSsaAnalysis(
                    this.rawClass.thisClass(),
                    this.method.name(),
                    this.method.descriptor(),
                    this.method.accessFlags(),
                    firstLine,
                    budgetExceeded,
                    budgetReason,
                    this.blocks,
                    dominators,
                    idom,
                    List.copyOf(this.fieldAccessesByPc.values()),
                    List.copyOf(this.methodCallsByPc.values()),
                    List.copyOf(this.returnsByPc.values()),
                    this.invokesRegionAssertion,
                    this.acquiresAnyLock,
                    Map.copyOf(this.valuesById));
        }

        private BlockState buildInitialState(int localCount) {
            SsaValue[] locals = new SsaValue[localCount];
            for (int i = 0; i < locals.length; i++) {
                locals[i] = SsaValue.UNKNOWN;
            }
            int slot = 0;
            boolean isStatic = (this.method.accessFlags() & ACC_STATIC) != 0;
            if (!isStatic) {
                int id = nextId();
                locals[0] = track(new SsaValue(
                        id,
                        ValueKind.THIS,
                        false,
                        "L" + this.rawClass.thisClass() + ";",
                        -1,
                        id,
                        "THIS",
                        this.rawClass.thisClass(),
                        null,
                        null,
                        -1,
                        List.of(),
                        null,
                        Set.of(),
                        null));
                slot = 1;
            }

            List<String> paramDescs = BytecodeSsaLifter.parseMethodParamDescriptors(this.method.descriptor());
            for (int p = 0; p < paramDescs.size(); p++) {
                String pDesc = paramDescs.get(p);
                boolean wide = BytecodeSsaLifter.isWideDescriptor(pDesc);
                if (slot < locals.length) {
                    int id = nextId();
                    locals[slot] = track(new SsaValue(
                            id,
                            ValueKind.PARAM,
                            wide,
                            pDesc,
                            p,
                            id,
                            "PARAM:" + p,
                            null,
                            null,
                            null,
                            -1,
                            List.of(),
                            null,
                            Set.of(),
                            null));
                }
                slot += wide ? 2 : 1;
            }

            Map<String, Integer> initLocks = new LinkedHashMap<>();
            if ((this.method.accessFlags() & ACC_SYNCHRONIZED) != 0) {
                String monitorKey = isStatic
                        ? "MONITOR:CLASS:" + this.rawClass.thisClass()
                        : "MONITOR:THIS";
                initLocks.put(monitorKey, 1);
            }
            return new BlockState(new ArrayList<>(), locals, initLocks, new LinkedHashSet<>());
        }

        private static boolean isSingleValBranch(int opcode) {
            return opcode == 0x99 // ifeq
                    || opcode == 0x9A // ifne
                    || opcode == 0x9B // iflt
                    || opcode == 0x9C // ifge
                    || opcode == 0x9D // ifgt
                    || opcode == 0x9E // ifle
                    || opcode == 0xC6 // ifnull
                    || opcode == 0xC7; // ifnonnull
        }

        private static void applyBranchRefinement(
                BasicBlock block,
                int succ,
                int branchOpcode,
                SsaValue cond,
                BlockState edgeState) {
            if (cond == null || (cond.guardTargetKeys().isEmpty() && cond.tryLockKey() == null)) {
                return;
            }
            // ifeq jumps when condition == 0 (false), so fallthrough is TRUE.
            // ifne jumps when condition != 0 (true), so branchTarget is TRUE.
            boolean isTrueBranch = (branchOpcode == 0x99 && succ == block.fallthroughPc())
                    || (branchOpcode == 0x9A && succ == block.branchTargetPc());
            if (isTrueBranch) {
                if (!cond.guardTargetKeys().isEmpty()) {
                    edgeState.guards.addAll(cond.guardTargetKeys());
                }
                if (cond.tryLockKey() != null) {
                    edgeState.locks.merge(cond.tryLockKey(), 1, Integer::sum);
                }
            }
        }

        private boolean mergeIntoSuccessor(
                Map<Integer, BlockState> entryStates,
                int succPc,
                BlockState incoming,
                boolean isExceptionEdge) {
            BlockState existing = entryStates.get(succPc);
            if (existing == null) {
                entryStates.put(succPc, incoming);
                return true;
            }
            boolean changed = false;

            int minLocals = Math.min(existing.locals.length, incoming.locals.length);
            for (int i = 0; i < minLocals; i++) {
                SsaValue a = existing.locals[i];
                SsaValue b = incoming.locals[i];
                if (a.id() != b.id()) {
                    SsaValue merged = mergeValue(succPc, i, a, b);
                    if (merged.id() != a.id() || !merged.argValueIds().equals(a.argValueIds())) {
                        existing.locals[i] = merged;
                        changed = true;
                    }
                }
            }

            if (!isExceptionEdge && existing.stack.size() == incoming.stack.size()) {
                for (int i = 0; i < existing.stack.size(); i++) {
                    SsaValue a = existing.stack.get(i);
                    SsaValue b = incoming.stack.get(i);
                    if (a.id() != b.id()) {
                        SsaValue merged = mergeValue(succPc, -1 - i, a, b);
                        if (merged.id() != a.id() || !merged.argValueIds().equals(a.argValueIds())) {
                            existing.stack.set(i, merged);
                            changed = true;
                        }
                    }
                }
            }

            // Intersection of lock sets (monotonically shrinking).
            Set<String> locksToRemove = null;
            for (Map.Entry<String, Integer> entry : existing.locks.entrySet()) {
                Integer inCount = incoming.locks.get(entry.getKey());
                if (inCount == null || inCount <= 0) {
                    if (locksToRemove == null) {
                        locksToRemove = new HashSet<>();
                    }
                    locksToRemove.add(entry.getKey());
                } else if (inCount < entry.getValue()) {
                    entry.setValue(inCount);
                    changed = true;
                }
            }
            if (locksToRemove != null) {
                for (String k : locksToRemove) {
                    existing.locks.remove(k);
                }
                changed = true;
            }

            // Intersection of dominating guard sets (monotonically shrinking).
            if (existing.guards.retainAll(incoming.guards)) {
                changed = true;
            }
            return changed;
        }

        private SsaValue mergeValue(int blockPc, int slotKey, SsaValue existing, SsaValue incoming) {
            if (existing.kind() == ValueKind.UNKNOWN && incoming.kind() != ValueKind.UNKNOWN) {
                return incoming;
            }
            if (incoming.kind() == ValueKind.UNKNOWN) {
                return existing;
            }
            long cacheKey = (((long) blockPc) << 32) ^ (slotKey & 0xFFFFFFFFL);
            SsaValue cached = this.phiCache.get(cacheKey);
            Set<Integer> inputs = new LinkedHashSet<>();
            if (existing.kind() == ValueKind.PHI) {
                inputs.addAll(existing.argValueIds());
            } else {
                inputs.add(existing.id());
            }
            if (incoming.kind() == ValueKind.PHI) {
                inputs.addAll(incoming.argValueIds());
            } else {
                inputs.add(incoming.id());
            }
            // Cap phi input fan-in to guarantee rapid convergence on large switch tables.
            List<Integer> bounded = inputs.size() <= 8
                    ? new ArrayList<>(inputs)
                    : new ArrayList<>(inputs).subList(0, 8);
            int phiId = cached != null ? cached.id() : nextId();
            boolean wide = existing.wide() || incoming.wide();
            String desc = Objects.equals(existing.typeDescriptor(), incoming.typeDescriptor())
                    ? existing.typeDescriptor()
                    : "Ljava/lang/Object;";
            SsaValue phi = track(new SsaValue(
                    phiId,
                    ValueKind.PHI,
                    wide,
                    desc,
                    -1,
                    phiId,
                    "PHI@" + blockPc + ":" + slotKey,
                    null,
                    null,
                    null,
                    -1,
                    bounded,
                    null,
                    Set.of(),
                    null));
            this.phiCache.put(cacheKey, phi);
            Set<String> dExisting = this.derivedGuardKeysById.get(existing.id());
            Set<String> dIncoming = this.derivedGuardKeysById.get(incoming.id());
            if (dExisting != null && !dExisting.isEmpty() && dIncoming != null && !dIncoming.isEmpty()) {
                Set<String> intersection = new LinkedHashSet<>(dExisting);
                intersection.retainAll(dIncoming);
                if (!intersection.isEmpty()) {
                    this.derivedGuardKeysById.put(phiId, intersection);
                }
            }
            return phi;
        }

        private void simulateInstruction(int pc, int opcode, BlockState state) {
            switch (opcode) {
                case 0x00 -> { /* nop */ }
                case 0x01 -> state.stack.add(newConst("Ljava/lang/Object;", false, "NULL"));
                case 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x10, 0x11 ->
                        state.stack.add(newConst("I", false, "INT"));
                case 0x09, 0x0A -> state.stack.add(newConst("J", true, "LONG"));
                case 0x0B, 0x0C, 0x0D -> state.stack.add(newConst("F", false, "FLOAT"));
                case 0x0E, 0x0F -> state.stack.add(newConst("D", true, "DOUBLE"));
                case 0x12 -> pushLdc(state, this.code[pc + 1] & 0xFF, false);
                case 0x13 -> pushLdc(state, BytecodeSsaLifter.readUnsignedShort(this.code, pc + 1), false);
                case 0x14 -> pushLdc(state, BytecodeSsaLifter.readUnsignedShort(this.code, pc + 1), true);

                // Local loads
                case 0x15, 0x17, 0x19 -> loadLocal(state, this.code[pc + 1] & 0xFF, false);
                case 0x16, 0x18 -> loadLocal(state, this.code[pc + 1] & 0xFF, true);
                case 0x1A, 0x22, 0x2A -> loadLocal(state, 0, false);
                case 0x1B, 0x23, 0x2B -> loadLocal(state, 1, false);
                case 0x1C, 0x24, 0x2C -> loadLocal(state, 2, false);
                case 0x1D, 0x25, 0x2D -> loadLocal(state, 3, false);
                case 0x1E, 0x26 -> loadLocal(state, 0, true);
                case 0x1F, 0x27 -> loadLocal(state, 1, true);
                case 0x20, 0x28 -> loadLocal(state, 2, true);
                case 0x21, 0x29 -> loadLocal(state, 3, true);

                // Array loads
                case 0x2E, 0x30, 0x32, 0x33, 0x34, 0x35 -> {
                    popSafe(state.stack); // index
                    SsaValue arr = popSafe(state.stack);
                    int id = nextId();
                    state.stack.add(track(new SsaValue(
                            id,
                            ValueKind.ARRAY_LOAD,
                            false,
                            opcode == 0x32 ? "Ljava/lang/Object;" : "I",
                            -1,
                            id,
                            "ALOAD@" + pc + ":" + arr.provenanceKey(),
                            null,
                            null,
                            null,
                            arr.id(),
                            List.of(),
                            null,
                            Set.of(),
                            null)));
                }
                case 0x2F, 0x31 -> {
                    popSafe(state.stack); // index
                    SsaValue arr = popSafe(state.stack);
                    int id = nextId();
                    state.stack.add(track(new SsaValue(
                            id,
                            ValueKind.ARRAY_LOAD,
                            true,
                            opcode == 0x2F ? "J" : "D",
                            -1,
                            id,
                            "ALOAD@" + pc + ":" + arr.provenanceKey(),
                            null,
                            null,
                            null,
                            arr.id(),
                            List.of(),
                            null,
                            Set.of(),
                            null)));
                }

                // Local stores
                case 0x36, 0x37, 0x38, 0x39, 0x3A -> storeLocal(state, this.code[pc + 1] & 0xFF);
                case 0x3B, 0x3F, 0x43, 0x47, 0x4B -> storeLocal(state, 0);
                case 0x3C, 0x40, 0x44, 0x48, 0x4C -> storeLocal(state, 1);
                case 0x3D, 0x41, 0x45, 0x49, 0x4D -> storeLocal(state, 2);
                case 0x3E, 0x42, 0x46, 0x4A, 0x4E -> storeLocal(state, 3);

                // Array stores
                case 0x4F, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56 -> {
                    popSafe(state.stack); // value
                    popSafe(state.stack); // index
                    popSafe(state.stack); // arrayref
                }

                // Stack manipulation (category-2 aware)
                case 0x57 -> popSafe(state.stack);
                case 0x58 -> {
                    SsaValue top = popSafe(state.stack);
                    if (!top.wide()) {
                        popSafe(state.stack);
                    }
                }
                case 0x59 -> {
                    SsaValue v1 = popSafe(state.stack);
                    state.stack.add(v1);
                    state.stack.add(v1);
                }
                case 0x5A -> {
                    SsaValue v1 = popSafe(state.stack);
                    SsaValue v2 = popSafe(state.stack);
                    state.stack.add(v1);
                    state.stack.add(v2);
                    state.stack.add(v1);
                }
                case 0x5B -> {
                    SsaValue v1 = popSafe(state.stack);
                    SsaValue v2 = popSafe(state.stack);
                    if (v2.wide()) {
                        state.stack.add(v1);
                        state.stack.add(v2);
                        state.stack.add(v1);
                    } else {
                        SsaValue v3 = popSafe(state.stack);
                        state.stack.add(v1);
                        state.stack.add(v3);
                        state.stack.add(v2);
                        state.stack.add(v1);
                    }
                }
                case 0x5C -> {
                    SsaValue v1 = popSafe(state.stack);
                    if (v1.wide()) {
                        state.stack.add(v1);
                        state.stack.add(v1);
                    } else {
                        SsaValue v2 = popSafe(state.stack);
                        state.stack.add(v2);
                        state.stack.add(v1);
                        state.stack.add(v2);
                        state.stack.add(v1);
                    }
                }
                case 0x5D -> {
                    SsaValue v1 = popSafe(state.stack);
                    if (v1.wide()) {
                        SsaValue v2 = popSafe(state.stack);
                        state.stack.add(v1);
                        state.stack.add(v2);
                        state.stack.add(v1);
                    } else {
                        SsaValue v2 = popSafe(state.stack);
                        SsaValue v3 = popSafe(state.stack);
                        state.stack.add(v2);
                        state.stack.add(v1);
                        state.stack.add(v3);
                        state.stack.add(v2);
                        state.stack.add(v1);
                    }
                }
                case 0x5E -> {
                    SsaValue v1 = popSafe(state.stack);
                    if (v1.wide()) {
                        SsaValue v2 = popSafe(state.stack);
                        if (v2.wide()) {
                            state.stack.add(v1);
                            state.stack.add(v2);
                            state.stack.add(v1);
                        } else {
                            SsaValue v3 = popSafe(state.stack);
                            state.stack.add(v1);
                            state.stack.add(v3);
                            state.stack.add(v2);
                            state.stack.add(v1);
                        }
                    } else {
                        SsaValue v2 = popSafe(state.stack);
                        SsaValue v3 = popSafe(state.stack);
                        if (v3.wide()) {
                            state.stack.add(v2);
                            state.stack.add(v1);
                            state.stack.add(v3);
                            state.stack.add(v2);
                            state.stack.add(v1);
                        } else {
                            SsaValue v4 = popSafe(state.stack);
                            state.stack.add(v2);
                            state.stack.add(v1);
                            state.stack.add(v4);
                            state.stack.add(v3);
                            state.stack.add(v2);
                            state.stack.add(v1);
                        }
                    }
                }
                case 0x5F -> {
                    SsaValue v1 = popSafe(state.stack);
                    SsaValue v2 = popSafe(state.stack);
                    state.stack.add(v1);
                    state.stack.add(v2);
                }

                // Binary arithmetic & bitwise (preserve coordinate-derived SSA guard keys across shifts/masks)
                case 0x60, 0x62, 0x64, 0x66, 0x68, 0x6A, 0x6C, 0x6E, 0x70, 0x72,
                        0x78, 0x7A, 0x7C, 0x7E, 0x80, 0x82 -> {
                    SsaValue rhs = popSafe(state.stack);
                    SsaValue lhs = popSafe(state.stack);
                    SsaValue res = newConst("I", false, "ARITH");
                    propagateDerivedGuardKeys(res.id(), lhs, rhs);
                    state.stack.add(res);
                }
                case 0x61, 0x63, 0x65, 0x67, 0x69, 0x6B, 0x6D, 0x6F, 0x71, 0x73,
                        0x79, 0x7B, 0x7D, 0x7F, 0x81, 0x83 -> {
                    SsaValue rhs = popSafe(state.stack);
                    SsaValue lhs = popSafe(state.stack);
                    SsaValue res = newConst("J", true, "ARITH");
                    propagateDerivedGuardKeys(res.id(), lhs, rhs);
                    state.stack.add(res);
                }
                // Unary neg
                case 0x74, 0x76 -> {
                    SsaValue op = popSafe(state.stack);
                    SsaValue res = newConst("I", false, "NEG");
                    propagateDerivedGuardKeys(res.id(), op, null);
                    state.stack.add(res);
                }
                case 0x75, 0x77 -> {
                    SsaValue op = popSafe(state.stack);
                    SsaValue res = newConst("J", true, "NEG");
                    propagateDerivedGuardKeys(res.id(), op, null);
                    state.stack.add(res);
                }
                case 0x84 -> { /* iinc */ }

                // Type conversions
                case 0x85, 0x87, 0x8B, 0x8D, 0x8F -> {
                    SsaValue op = popSafe(state.stack);
                    SsaValue res = newConst("J", true, "CONV");
                    propagateDerivedGuardKeys(res.id(), op, null);
                    state.stack.add(res);
                }
                case 0x86, 0x88, 0x89, 0x8A, 0x8C, 0x8E, 0x90, 0x91, 0x92, 0x93 -> {
                    SsaValue op = popSafe(state.stack);
                    SsaValue res = newConst("I", false, "CONV");
                    propagateDerivedGuardKeys(res.id(), op, null);
                    state.stack.add(res);
                }
                // Comparisons
                case 0x94, 0x95, 0x96, 0x97, 0x98 -> {
                    popSafe(state.stack);
                    popSafe(state.stack);
                    state.stack.add(newConst("I", false, "CMP"));
                }
                // Branches
                case 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0xC6, 0xC7 -> popSafe(state.stack);
                case 0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6 -> {
                    popSafe(state.stack);
                    popSafe(state.stack);
                }
                case 0xA7, 0xA9, 0xC8 -> { /* goto / ret */ }
                case 0xA8, 0xC9 -> state.stack.add(newConst("Ljava/lang/Object;", false, "RETADDR"));
                case 0xAA, 0xAB -> popSafe(state.stack); // tableswitch / lookupswitch

                // Returns & throw
                case 0xAC, 0xAD, 0xAE, 0xAF, 0xB0 -> {
                    SsaValue ret = popSafe(state.stack);
                    this.returnsByPc.put(pc, ret);
                }
                case 0xB1 -> { /* return */ }
                case 0xBF -> popSafe(state.stack); // athrow

                // Field accesses
                case 0xB2 -> handleGetStatic(pc, state);
                case 0xB3 -> handlePutStatic(pc, state);
                case 0xB4 -> handleGetField(pc, state);
                case 0xB5 -> handlePutField(pc, state);

                // Method invocations
                case 0xB6, 0xB7, 0xB8, 0xB9 -> handleInvoke(pc, opcode, state);
                case 0xBA -> handleInvokeDynamic(pc, state);

                // Allocation & type checks
                case 0xBB -> {
                    int cpIdx = BytecodeSsaLifter.readUnsignedShort(this.code, pc + 1);
                    String clsName = this.rawClass.resolveClassName(cpIdx);
                    int id = nextId();
                    state.stack.add(track(new SsaValue(
                            id,
                            ValueKind.FRESH_NEW,
                            false,
                            clsName != null ? "L" + clsName + ";" : "Ljava/lang/Object;",
                            -1,
                            id,
                            "NEW@" + pc + ":" + (clsName != null ? clsName : "Object"),
                            clsName,
                            null,
                            null,
                            -1,
                            List.of(),
                            null,
                            Set.of(),
                            null)));
                }
                case 0xBC -> {
                    popSafe(state.stack); // count
                    int id = nextId();
                    state.stack.add(track(new SsaValue(
                            id, ValueKind.FRESH_NEW, false, "[I", -1, id,
                            "NEWARR@" + pc, null, null, null, -1, List.of(), null, Set.of(), null)));
                }
                case 0xBD -> {
                    popSafe(state.stack); // count
                    int cpIdx = BytecodeSsaLifter.readUnsignedShort(this.code, pc + 1);
                    String clsName = this.rawClass.resolveClassName(cpIdx);
                    int id = nextId();
                    state.stack.add(track(new SsaValue(
                            id, ValueKind.FRESH_NEW, false,
                            clsName != null ? "[L" + clsName + ";" : "[Ljava/lang/Object;",
                            -1, id, "ANEWARR@" + pc, clsName, null, null, -1, List.of(), null, Set.of(), null)));
                }
                case 0xBE -> {
                    popSafe(state.stack);
                    state.stack.add(newConst("I", false, "ARRLEN"));
                }
                case 0xC0 -> {
                    int cpIdx = BytecodeSsaLifter.readUnsignedShort(this.code, pc + 1);
                    String targetCls = this.rawClass.resolveClassName(cpIdx);
                    SsaValue src = popSafe(state.stack);
                    int id = nextId();
                    int rootId = src.rootValueId() > 0 ? src.rootValueId() : id;
                    String provKey = !"UNKNOWN".equals(src.provenanceKey()) ? src.provenanceKey() : "CAST@" + pc;
                    state.stack.add(track(new SsaValue(
                            id,
                            ValueKind.CHECKCAST,
                            false,
                            targetCls != null ? (targetCls.startsWith("[") ? targetCls : "L" + targetCls + ";")
                                    : src.typeDescriptor(),
                            src.paramIndex(),
                            rootId,
                            provKey,
                            targetCls,
                            src.memberName(),
                            src.memberDescriptor(),
                            src.receiverValueId(),
                            List.of(src.id()),
                            src.lambdaTarget(),
                            src.guardTargetKeys(),
                            src.tryLockKey(),
                            src.constantString())));
                }
                case 0xC1 -> {
                    popSafe(state.stack);
                    state.stack.add(newConst("Z", false, "INSTANCEOF"));
                }
                case 0xC2 -> { // monitorenter
                    SsaValue lockObj = popSafe(state.stack);
                    String key = "MONITOR:" + canonicalLockTarget(lockObj);
                    state.locks.merge(key, 1, Integer::sum);
                    this.acquiresAnyLock = true;
                }
                case 0xC3 -> { // monitorexit
                    SsaValue lockObj = popSafe(state.stack);
                    String key = "MONITOR:" + canonicalLockTarget(lockObj);
                    Integer cur = state.locks.get(key);
                    if (cur != null) {
                        if (cur <= 1) {
                            state.locks.remove(key);
                        } else {
                            state.locks.put(key, cur - 1);
                        }
                    }
                }
                case 0xC4 -> { // wide
                    int subOp = this.code[pc + 1] & 0xFF;
                    int slot = BytecodeSsaLifter.readUnsignedShort(this.code, pc + 2);
                    if (subOp == 0x15 || subOp == 0x17 || subOp == 0x19) {
                        loadLocal(state, slot, false);
                    } else if (subOp == 0x16 || subOp == 0x18) {
                        loadLocal(state, slot, true);
                    } else if (subOp >= 0x36 && subOp <= 0x3A) {
                        storeLocal(state, slot);
                    }
                }
                case 0xC5 -> { // multianewarray
                    int cpIdx = BytecodeSsaLifter.readUnsignedShort(this.code, pc + 1);
                    int dims = this.code[pc + 3] & 0xFF;
                    for (int d = 0; d < dims; d++) {
                        popSafe(state.stack);
                    }
                    String clsName = this.rawClass.resolveClassName(cpIdx);
                    int id = nextId();
                    state.stack.add(track(new SsaValue(
                            id, ValueKind.FRESH_NEW, false,
                            clsName != null ? clsName : "[[Ljava/lang/Object;",
                            -1, id, "MULTIANEWARR@" + pc, clsName, null, null, -1, List.of(), null, Set.of(), null)));
                }
                default -> { /* unsupported/reserved opcode: ignore safely */ }
            }
        }

        private void pushLdc(BlockState state, int cpIdx, boolean forceWide) {
            String className = this.rawClass.resolveClassName(cpIdx);
            if (className != null) {
                state.stack.add(newConst("Ljava/lang/Class;", false, "CLASS:" + className));
                return;
            }
            Object val = this.rawClass.resolveConstant(cpIdx);
            if (val instanceof Long || val instanceof Double || forceWide) {
                state.stack.add(newConst(val instanceof Double ? "D" : "J", true, "CONST_WIDE"));
            } else if (val instanceof String s) {
                String bounded = boundString(s);
                state.stack.add(newConst("Ljava/lang/String;", false, "STR:" + bounded, bounded));
            } else {
                state.stack.add(newConst("I", false, "CONST"));
            }
        }

        private void handleGetStatic(int pc, BlockState state) {
            int cpIdx = BytecodeSsaLifter.readUnsignedShort(this.code, pc + 1);
            FieldRef ref = this.rawClass.resolveFieldRef(cpIdx);
            if (ref == null) {
                state.stack.add(SsaValue.UNKNOWN);
                return;
            }
            int line = this.method.lineNumberForPc(pc);
            this.fieldAccessesByPc.put(pc, new FieldAccessEvent(
                    pc,
                    line,
                    false,
                    true,
                    ref,
                    null,
                    null,
                    state.activeLockKeys(),
                    Set.copyOf(state.guards)));
            boolean wide = BytecodeSsaLifter.isWideDescriptor(ref.descriptor());
            int id = nextId();
            String fieldKey = ref.owner() + "#" + ref.name();
            int epoch = this.fieldWriteEpoch.getOrDefault(fieldKey, 0);
            String prov = "STATIC:" + fieldKey + (epoch > 0 ? "@" + epoch : "");
            state.stack.add(track(new SsaValue(
                    id,
                    ValueKind.STATIC_FIELD,
                    wide,
                    ref.descriptor(),
                    -1,
                    id,
                    prov,
                    ref.owner(),
                    ref.name(),
                    ref.descriptor(),
                    -1,
                    List.of(),
                    null,
                    Set.of(),
                    null)));
        }

        private void handlePutStatic(int pc, BlockState state) {
            int cpIdx = BytecodeSsaLifter.readUnsignedShort(this.code, pc + 1);
            FieldRef ref = this.rawClass.resolveFieldRef(cpIdx);
            SsaValue val = popSafe(state.stack);
            if (ref == null) {
                return;
            }
            String fieldKey = ref.owner() + "#" + ref.name();
            this.fieldWriteEpoch.merge(fieldKey, 1, Integer::sum);
            int line = this.method.lineNumberForPc(pc);
            this.fieldAccessesByPc.put(pc, new FieldAccessEvent(
                    pc,
                    line,
                    true,
                    true,
                    ref,
                    null,
                    val,
                    state.activeLockKeys(),
                    Set.copyOf(state.guards)));
        }

        private void handleGetField(int pc, BlockState state) {
            int cpIdx = BytecodeSsaLifter.readUnsignedShort(this.code, pc + 1);
            FieldRef ref = this.rawClass.resolveFieldRef(cpIdx);
            SsaValue recv = popSafe(state.stack);
            if (ref == null) {
                state.stack.add(SsaValue.UNKNOWN);
                return;
            }
            int line = this.method.lineNumberForPc(pc);
            this.fieldAccessesByPc.put(pc, new FieldAccessEvent(
                    pc,
                    line,
                    false,
                    false,
                    ref,
                    recv,
                    null,
                    state.activeLockKeys(),
                    Set.copyOf(state.guards)));
            boolean wide = BytecodeSsaLifter.isWideDescriptor(ref.descriptor());
            int id = nextId();
            String fieldKey = ref.owner() + "#" + ref.name();
            int epoch = this.fieldWriteEpoch.getOrDefault(fieldKey, 0);
            String prov = "FIELD:" + recv.provenanceKey() + ":" + fieldKey + (epoch > 0 ? "@" + epoch : "");
            state.stack.add(track(new SsaValue(
                    id,
                    ValueKind.INSTANCE_FIELD,
                    wide,
                    ref.descriptor(),
                    -1,
                    id,
                    prov,
                    ref.owner(),
                    ref.name(),
                    ref.descriptor(),
                    recv.id(),
                    List.of(),
                    null,
                    Set.of(),
                    null)));
        }

        private void handlePutField(int pc, BlockState state) {
            int cpIdx = BytecodeSsaLifter.readUnsignedShort(this.code, pc + 1);
            FieldRef ref = this.rawClass.resolveFieldRef(cpIdx);
            SsaValue val = popSafe(state.stack);
            SsaValue recv = popSafe(state.stack);
            if (ref == null) {
                return;
            }
            String fieldKey = ref.owner() + "#" + ref.name();
            this.fieldWriteEpoch.merge(fieldKey, 1, Integer::sum);
            int line = this.method.lineNumberForPc(pc);
            this.fieldAccessesByPc.put(pc, new FieldAccessEvent(
                    pc,
                    line,
                    true,
                    false,
                    ref,
                    recv,
                    val,
                    state.activeLockKeys(),
                    Set.copyOf(state.guards)));
        }

        private void handleInvoke(int pc, int opcode, BlockState state) {
            int cpIdx = BytecodeSsaLifter.readUnsignedShort(this.code, pc + 1);
            MethodRef ref = this.rawClass.resolveMethodRef(cpIdx);
            if (ref == null) {
                return;
            }
            List<String> paramDescs = BytecodeSsaLifter.parseMethodParamDescriptors(ref.descriptor());
            List<SsaValue> args = new ArrayList<>(paramDescs.size());
            for (int i = 0; i < paramDescs.size(); i++) {
                args.add(popSafe(state.stack));
            }
            Collections.reverse(args);
            SsaValue recv = (opcode == 0xB8) ? null : popSafe(state.stack);

            Set<String> locksBefore = state.activeLockKeys();
            Set<String> guardsBefore = Set.copyOf(state.guards);

            // Detect assertion-style region guards & JUC Lock acquire/release.
            Set<String> assertionGuards = extractAssertionGuardKeys(ref, args);
            if (!assertionGuards.isEmpty()) {
                state.guards.addAll(assertionGuards);
                this.invokesRegionAssertion = true;
            }
            updateJucLocks(ref, recv, state);

            String retDesc = BytecodeSsaLifter.parseReturnDescriptor(ref.descriptor());
            SsaValue retVal = null;
            if (!"V".equals(retDesc)) {
                boolean wide = BytecodeSsaLifter.isWideDescriptor(retDesc);
                int id = nextId();
                List<Integer> argIds = new ArrayList<>(args.size());
                for (SsaValue a : args) {
                    argIds.add(a.id());
                }
                Set<String> predicateGuards = extractPredicateGuardKeys(ref, args);
                // Boolean predicates (isTickThread/isTickThreadFor/isOwnedByCurrentRegion) do not
                // unconditionally assert REGION_TICK (e.g. ensureOffTick checks `if (isTickThread()) throw`
                // and dual-path adapters branch safely). Only ensureTickThread* sets invokesRegionAssertion.
                String tryLockKey = extractTryLockKey(ref, recv);
                if (tryLockKey != null) {
                    this.acquiresAnyLock = true;
                }
                String prov = "CALL@" + pc + ":" + ref.owner() + "#" + ref.name();
                retVal = track(new SsaValue(
                        id,
                        ValueKind.CALL_RESULT,
                        wide,
                        retDesc,
                        -1,
                        id,
                        prov,
                        ref.owner(),
                        ref.name(),
                        ref.descriptor(),
                        recv != null ? recv.id() : -1,
                        argIds,
                        null,
                        predicateGuards,
                        tryLockKey));
                recordCoordinateDerivedKeys(ref, recv, args, retVal);
                propagateGuardedChunkLookup(ref, args, retVal, state);
                state.stack.add(retVal);
            }

            int line = this.method.lineNumberForPc(pc);
            this.methodCallsByPc.put(pc, new MethodCallEvent(
                    pc,
                    line,
                    opcode,
                    ref,
                    false,
                    null,
                    recv,
                    args,
                    retVal,
                    locksBefore,
                    guardsBefore));
        }

        private void handleInvokeDynamic(int pc, BlockState state) {
            int cpIdx = BytecodeSsaLifter.readUnsignedShort(this.code, pc + 1);
            InvokeDynamicEntry indy = this.rawClass.resolveInvokeDynamic(cpIdx);
            if (indy == null) {
                return;
            }
            List<String> paramDescs = BytecodeSsaLifter.parseMethodParamDescriptors(indy.descriptor());
            List<SsaValue> capturedArgs = new ArrayList<>(paramDescs.size());
            for (int i = 0; i < paramDescs.size(); i++) {
                capturedArgs.add(popSafe(state.stack));
            }
            Collections.reverse(capturedArgs);

            MethodRef lambdaTarget = this.rawClass.resolveLambdaTarget(cpIdx);
            boolean isLambda = lambdaTarget != null;
            String retDesc = BytecodeSsaLifter.parseReturnDescriptor(indy.descriptor());
            MethodRef syntheticRef = new MethodRef(
                    this.rawClass.thisClass(), indy.name(), indy.descriptor());

            SsaValue retVal = null;
            if (!"V".equals(retDesc)) {
                boolean wide = BytecodeSsaLifter.isWideDescriptor(retDesc);
                int id = nextId();
                List<Integer> argIds = new ArrayList<>(capturedArgs.size());
                for (SsaValue a : capturedArgs) {
                    argIds.add(a.id());
                }
                String provKey = (isLambda ? "LAMBDA@" : "INDY@") + pc + ":" + indy.name();
                String foldedConcat = null;
                if (!isLambda) {
                    String concatRecipe = resolveStringConcatRecipe(indy);
                    if (concatRecipe != null) {
                        foldedConcat = tryFoldStringConcat(indy, concatRecipe, capturedArgs);
                        provKey = "CONCAT_RECIPE:" + boundString(concatRecipe);
                    }
                }
                retVal = track(new SsaValue(
                        id,
                        isLambda ? ValueKind.LAMBDA : ValueKind.CALL_RESULT,
                        wide,
                        retDesc,
                        -1,
                        id,
                        provKey,
                        isLambda ? lambdaTarget.owner() : this.rawClass.thisClass(),
                        isLambda ? lambdaTarget.name() : indy.name(),
                        isLambda ? lambdaTarget.descriptor() : indy.descriptor(),
                        -1,
                        argIds,
                        lambdaTarget,
                        Set.of(),
                        null,
                        foldedConcat));
                state.stack.add(retVal);
            }

            int line = this.method.lineNumberForPc(pc);
            this.methodCallsByPc.put(pc, new MethodCallEvent(
                    pc,
                    line,
                    0xBA,
                    syntheticRef,
                    isLambda,
                    lambdaTarget,
                    null,
                    capturedArgs,
                    retVal,
                    state.activeLockKeys(),
                    Set.copyOf(state.guards)));
        }

        private void propagateDerivedGuardKeys(int targetId, SsaValue op1, SsaValue op2) {
            Set<String> k1 = op1 != null ? this.derivedGuardKeysById.get(op1.id()) : null;
            Set<String> k2 = op2 != null ? this.derivedGuardKeysById.get(op2.id()) : null;
            if ((k1 == null || k1.isEmpty()) && (k2 == null || k2.isEmpty())) {
                return;
            }
            Set<String> merged = new LinkedHashSet<>();
            if (k1 != null) {
                merged.addAll(k1);
            }
            if (k2 != null) {
                merged.addAll(k2);
            }
            if (!merged.isEmpty()) {
                this.derivedGuardKeysById.put(targetId, merged);
            }
        }

        private void recordCoordinateDerivedKeys(
                MethodRef ref,
                SsaValue recv,
                List<SsaValue> args,
                SsaValue retVal) {
            String name = ref.name();
            String owner = ref.owner();
            if (recv != null && isCoordinateExtractorMethod(name)) {
                Set<String> keys = new LinkedHashSet<>();
                if (isGuardTargetArg(recv)) {
                    keys.addAll(recv.matchKeys());
                }
                Set<String> inherited = this.derivedGuardKeysById.get(recv.id());
                if (inherited != null) {
                    keys.addAll(inherited);
                }
                if (!keys.isEmpty()) {
                    this.derivedGuardKeysById.put(retVal.id(), keys);
                }
                return;
            }
            if (isStaticCoordinateHelper(owner, name)) {
                Set<String> keys = new LinkedHashSet<>();
                for (SsaValue arg : args) {
                    if (isGuardTargetArg(arg)) {
                        keys.addAll(arg.matchKeys());
                    }
                    Set<String> inherited = this.derivedGuardKeysById.get(arg.id());
                    if (inherited != null) {
                        keys.addAll(inherited);
                    }
                }
                if (!keys.isEmpty()) {
                    this.derivedGuardKeysById.put(retVal.id(), keys);
                }
            }
        }

        private static boolean isCoordinateExtractorMethod(String name) {
            return "getX".equals(name)
                    || "getY".equals(name)
                    || "getZ".equals(name)
                    || "getBlockX".equals(name)
                    || "getBlockY".equals(name)
                    || "getBlockZ".equals(name)
                    || "blockX".equals(name)
                    || "blockY".equals(name)
                    || "blockZ".equals(name)
                    || "x".equals(name)
                    || "y".equals(name)
                    || "z".equals(name)
                    || "chunkX".equals(name)
                    || "chunkZ".equals(name)
                    || "asLong".equals(name)
                    || "position".equals(name)
                    || "blockPosition".equals(name)
                    || "getOnPos".equals(name)
                    || "getPosition".equals(name)
                    || "getLocation".equals(name);
        }

        private static boolean isStaticCoordinateHelper(String owner, String name) {
            if (owner == null || name == null) {
                return false;
            }
            if (owner.endsWith("/CoordinateUtils")) {
                return "getChunkX".equals(name)
                        || "getChunkZ".equals(name)
                        || "getChunkKey".equals(name)
                        || "getChunkCoordinate".equals(name);
            }
            if (owner.endsWith("/SectionPos")) {
                return "blockToSectionCoord".equals(name) || "asLong".equals(name);
            }
            if (owner.endsWith("/ChunkPos")) {
                return "asLong".equals(name);
            }
            return owner.endsWith("/Mth") && "floor".equals(name);
        }

        private void propagateGuardedChunkLookup(
                MethodRef ref,
                List<SsaValue> args,
                SsaValue retVal,
                BlockState state) {
            if (state.guards.isEmpty() || args.isEmpty()) {
                return;
            }
            String owner = ref.owner();
            String name = ref.name();
            boolean isChunkLookup = ("getChunkIfLoaded".equals(name)
                    || "getChunkIfLoadedImmediately".equals(name)
                    || "getChunkNow".equals(name)
                    || "getChunkAt".equals(name))
                    && (owner.endsWith("/Level")
                    || owner.endsWith("/ServerLevel")
                    || owner.endsWith("/ServerChunkCache"));
            boolean isBlockEntityLookup = ("getBlockEntity".equals(name)
                    || "getExistingBlockEntity".equals(name))
                    && (owner.endsWith("/Level")
                    || owner.endsWith("/ServerLevel")
                    || owner.endsWith("/LevelReader")
                    || owner.endsWith("/BlockGetter")
                    || owner.endsWith("/LevelChunk")
                    || owner.endsWith("/ChunkAccess"));
            if (!isChunkLookup && !isBlockEntityLookup) {
                return;
            }
            int coordArgsChecked = 0;
            for (SsaValue arg : args) {
                String desc = arg.typeDescriptor();
                boolean isCoordArg = "I".equals(desc) || "J".equals(desc)
                        || (desc != null && (desc.endsWith("/BlockPos;")
                        || desc.endsWith("/ChunkPos;") || desc.endsWith("/SectionPos;")));
                if (!isCoordArg) {
                    continue;
                }
                coordArgsChecked++;
                boolean covered = isValueCoveredByGuards(arg, state.guards)
                        || isDerivedCoveredByGuards(arg, state.guards);
                if (!covered) {
                    return;
                }
            }
            if (coordArgsChecked > 0) {
                state.guards.addAll(retVal.matchKeys());
            }
        }

        private boolean isDerivedCoveredByGuards(SsaValue arg, Set<String> guardKeys) {
            if (arg == null || guardKeys == null || guardKeys.isEmpty()) {
                return false;
            }
            Set<String> derived = this.derivedGuardKeysById.get(arg.id());
            if (derived == null || derived.isEmpty()) {
                return false;
            }
            for (String key : derived) {
                if (guardKeys.contains(key)) {
                    return true;
                }
            }
            return false;
        }

        private Set<String> extractAssertionGuardKeys(MethodRef ref, List<SsaValue> args) {
            String owner = ref.owner();
            String name = ref.name();
            boolean isTickThreadOwner = owner.endsWith("/TickThread") || "TickThread".equals(owner);
            if (!isTickThreadOwner) {
                return Set.of();
            }
            if (!"ensureTickThread".equals(name) && !"ensureTickThreadFor".equals(name)) {
                return Set.of();
            }
            Set<String> keys = new LinkedHashSet<>();
            keys.add(GUARD_KEY_CURRENT_TICK_THREAD);
            for (SsaValue arg : args) {
                if (isGuardTargetArg(arg)) {
                    keys.addAll(arg.matchKeys());
                }
                Set<String> derived = this.derivedGuardKeysById.get(arg.id());
                if (derived != null) {
                    keys.addAll(derived);
                }
            }
            return keys;
        }

        private Set<String> extractPredicateGuardKeys(MethodRef ref, List<SsaValue> args) {
            String owner = ref.owner();
            String name = ref.name();
            boolean isTickThreadOwner = owner.endsWith("/TickThread") || "TickThread".equals(owner);
            boolean isRegionApiOwner = owner.endsWith("/Bukkit")
                    || owner.endsWith("/Server")
                    || owner.endsWith("/CraftServer")
                    || owner.endsWith("/RegionScheduler");

            if ((isTickThreadOwner && "isTickThreadFor".equals(name))
                    || (isRegionApiOwner && "isOwnedByCurrentRegion".equals(name))) {
                Set<String> keys = new LinkedHashSet<>();
                keys.add(GUARD_KEY_CURRENT_TICK_THREAD);
                for (SsaValue arg : args) {
                    if (isGuardTargetArg(arg)) {
                        keys.addAll(arg.matchKeys());
                    }
                    Set<String> derived = this.derivedGuardKeysById.get(arg.id());
                    if (derived != null) {
                        keys.addAll(derived);
                    }
                }
                return keys;
            }
            if (owner.endsWith("/PaperCompatLocalitySpi")
                    && "isEngineManagedLocalityActive".equals(name)) {
                return Set.of(GUARD_KEY_ADR044_LOCALITY_ACTIVE);
            }
            if ((isTickThreadOwner || isRegionApiOwner) && "isGlobalTickThread".equals(name)) {
                return Set.of(GUARD_KEY_GLOBAL_REGION, GUARD_KEY_CURRENT_TICK_THREAD);
            }
            if (isTickThreadOwner && "isTickThread".equals(name)) {
                return Set.of(GUARD_KEY_CURRENT_TICK_THREAD);
            }
            return Set.of();
        }

        private static boolean isGuardTargetArg(SsaValue arg) {
            if (arg == null || arg.kind() == ValueKind.UNKNOWN || arg.kind() == ValueKind.CONST) {
                return false;
            }
            String desc = arg.typeDescriptor();
            if ("Ljava/lang/String;".equals(desc)) {
                return false;
            }
            return desc == null || desc.startsWith("L") || desc.startsWith("[");
        }

        private void updateJucLocks(MethodRef ref, SsaValue recv, BlockState state) {
            if (recv == null || !isJucLockOwner(ref.owner())) {
                return;
            }
            String name = ref.name();
            if ("lock".equals(name) || "lockInterruptibly".equals(name)) {
                String key = "JUC_LOCK:" + canonicalLockTarget(recv);
                state.locks.merge(key, 1, Integer::sum);
                this.acquiresAnyLock = true;
            } else if ("unlock".equals(name)) {
                String key = "JUC_LOCK:" + canonicalLockTarget(recv);
                Integer cur = state.locks.get(key);
                if (cur != null) {
                    if (cur <= 1) {
                        state.locks.remove(key);
                    } else {
                        state.locks.put(key, cur - 1);
                    }
                }
            }
        }

        private static String extractTryLockKey(MethodRef ref, SsaValue recv) {
            if (recv == null || !isJucLockOwner(ref.owner())) {
                return null;
            }
            if ("tryLock".equals(ref.name()) && ref.descriptor().endsWith(")Z")) {
                return "JUC_LOCK:" + canonicalLockTarget(recv);
            }
            return null;
        }

        private static boolean isJucLockOwner(String owner) {
            return "java/util/concurrent/locks/Lock".equals(owner)
                    || "java/util/concurrent/locks/ReentrantLock".equals(owner)
                    || owner.startsWith("java/util/concurrent/locks/ReentrantReadWriteLock$");
        }

        private static String canonicalLockTarget(SsaValue lockObj) {
            if (lockObj == null || lockObj.kind() == ValueKind.UNKNOWN) {
                return "UNKNOWN";
            }
            return lockObj.provenanceKey();
        }

        private void loadLocal(BlockState state, int slot, boolean expectWide) {
            if (slot >= 0 && slot < state.locals.length) {
                SsaValue v = state.locals[slot];
                if (v == SsaValue.UNKNOWN && expectWide) {
                    state.stack.add(SsaValue.UNKNOWN_WIDE);
                } else {
                    state.stack.add(v);
                }
            } else {
                state.stack.add(expectWide ? SsaValue.UNKNOWN_WIDE : SsaValue.UNKNOWN);
            }
        }

        private void storeLocal(BlockState state, int slot) {
            SsaValue val = popSafe(state.stack);
            if (slot >= 0 && slot < state.locals.length) {
                state.locals[slot] = val;
            }
        }

        private SsaValue newConst(String descriptor, boolean wide, String prov) {
            return newConst(descriptor, wide, prov, null);
        }

        private SsaValue newConst(String descriptor, boolean wide, String prov, String constantString) {
            int id = nextId();
            return track(new SsaValue(
                    id,
                    ValueKind.CONST,
                    wide,
                    descriptor,
                    -1,
                    id,
                    prov,
                    null,
                    null,
                    null,
                    -1,
                    List.of(),
                    null,
                    Set.of(),
                    null,
                    constantString));
        }

        private SsaValue track(SsaValue value) {
            if (value != null && value.id() > 0) {
                this.valuesById.put(value.id(), value);
            }
            return value;
        }

        private String resolveStringConcatRecipe(InvokeDynamicEntry indy) {
            int bsmIdx = indy.bootstrapMethodAttrIndex();
            List<BytecodeSsaLifter.BootstrapMethodEntry> bsms = this.rawClass.bootstrapMethods();
            if (bsmIdx < 0 || bsmIdx >= bsms.size()) {
                return null;
            }
            BytecodeSsaLifter.BootstrapMethodEntry bsm = bsms.get(bsmIdx);
            BytecodeSsaLifter.MethodHandleEntry handle = this.rawClass.resolveMethodHandle(bsm.methodHandleCpIdx());
            if (handle == null) {
                return null;
            }
            MethodRef bsmRef = this.rawClass.resolveMethodRef(handle.referenceIndex());
            if (bsmRef == null || !"java/lang/invoke/StringConcatFactory".equals(bsmRef.owner())) {
                return null;
            }
            if ("makeConcatWithConstants".equals(bsmRef.name()) && bsm.argumentCpIndices().length >= 1) {
                Object recipeObj = this.rawClass.resolveConstant(bsm.argumentCpIndices()[0]);
                return recipeObj instanceof String s ? s : null;
            }
            if ("makeConcat".equals(bsmRef.name())) {
                return "\u0001".repeat(BytecodeSsaLifter.parseMethodParamDescriptors(indy.descriptor()).size());
            }
            return null;
        }

        private String tryFoldStringConcat(
                InvokeDynamicEntry indy,
                String recipe,
                List<SsaValue> capturedArgs) {
            int bsmIdx = indy.bootstrapMethodAttrIndex();
            BytecodeSsaLifter.BootstrapMethodEntry bsm = this.rawClass.bootstrapMethods().get(bsmIdx);
            int[] bsmArgs = bsm.argumentCpIndices();
            int dynIdx = 0;
            int constIdx = 1;
            StringBuilder out = new StringBuilder();
            for (int i = 0; i < recipe.length(); i++) {
                char c = recipe.charAt(i);
                if (c == '\u0001') {
                    if (dynIdx >= capturedArgs.size()) {
                        return null;
                    }
                    SsaValue arg = capturedArgs.get(dynIdx++);
                    if (arg == null || arg.constantString() == null) {
                        return null;
                    }
                    out.append(arg.constantString());
                } else if (c == '\u0002') {
                    if (constIdx >= bsmArgs.length) {
                        return null;
                    }
                    Object cVal = this.rawClass.resolveConstant(bsmArgs[constIdx++]);
                    if (cVal == null) {
                        return null;
                    }
                    out.append(cVal);
                } else {
                    out.append(c);
                }
                if (out.length() > MAX_CONSTANT_STRING_LENGTH) {
                    return null;
                }
            }
            return boundString(out.toString());
        }

        private static SsaValue popSafe(List<SsaValue> stack) {
            if (stack.isEmpty()) {
                return SsaValue.UNKNOWN;
            }
            return stack.remove(stack.size() - 1);
        }

        private int nextId() {
            return this.nextValueId++;
        }
    }
}
