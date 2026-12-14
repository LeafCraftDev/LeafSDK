package io.github.dailystruggle.bytecode.transpile;

import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.BinaryOperator;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptExpr;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptFunction;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptKernel3D;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptLut;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptModule;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptParam;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptStmt;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptType;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.UnaryOperator;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Primary native CPU C11/SIMD backend emitter implementing {@link ConceptBackendEmitter}
 * ({@code goldleaf-ADR-029}).
 *
 * <p>Emits portable, UBSan-clean C11 source with {@code __restrict__} pointers, 64-byte aligned
 * deduplicated {@code static const} lookup tables, bit-exact JVM two's-complement wrapping
 * arithmetic and unsigned shift ({@code >>>}) helpers, and compiler auto-vectorization pragmas
 * ({@code clang loop vectorize(enable)} / {@code GCC ivdep}).
 *
 * <p><b>Strict IR-only emission ({@code goldleaf-ADR-029} §1.2):</b> Zero raw datapack strings,
 * module names, file paths, or comments are interpolated into generated C11 source. Every emitted
 * identifier is strictly validated against {@code ^[A-Za-z_][A-Za-z0-9_]*$} and C11 reserved words.
 *
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @governedBy corpus-atlas-ADR-002
 * @trace REQ-CFG-ATLAS-001
 */
public final class CpuSimdCBackendEmitter implements ConceptBackendEmitter {

    public static final String BACKEND_ID = "c-simd";
    public static final int ABI_VERSION = 1;
    public static final String BIOME_CLIMATE6_KERNEL_NAME = "gl_cpu_biome_climate6_chunk";
    public static final String SECTION_PALETTE_FILL_KERNEL_NAME = "gl_cpu_section_palette_fill_chunk";
    public static final String TERRAIN_U8_KERNEL_NAME = "gl_cpu_terrain_u8_chunk";
    public static final String TERRAIN_U8_BEARD_KERNEL_NAME = "gl_cpu_terrain_u8_chunk_beard";
    public static final int TERRAIN_U8_FLAG_DEFAULT_FLUID_IS_AIR = 1;
    public static final int TERRAIN_U8_FLAG_USE_AQUIFER = 2;
    public static final String LUT_PERLIN_PADJ = "gl_perlin_padj_all";
    public static final String LUT_PERLIN_ORIGINS = "gl_perlin_origins";
    private static final String DYN_SEED_PARAMS =
            "const int32_t* GL_RESTRICT gl_perlin_padj_all, const double* GL_RESTRICT gl_perlin_origins";
    private static final String DYN_SEED_ARGS = "gl_perlin_padj_all, gl_perlin_origins";

    /**
     * Configures seed-independent C emission for precompiled Vanilla worldgen bundles
     * ({@code goldleaf-ADR-029} §1.2). When {@code enabled} is {@code true}, {@code gl_perlin_padj_all}
     * and {@code gl_perlin_origins} are passed as explicit function parameters (thread-safe across
     * Folia workers and multi-world servers) rather than baked {@code static const} literals. When
     * {@code symbolPrefix} is non-empty, exported kernel names are prefixed and the duplicate
     * {@code goldleaf_worldgen_abi_version} export is omitted for multi-TU linking.
     */
    public record DynamicSeedConfig(boolean enabled, String symbolPrefix) {
        public static final DynamicSeedConfig NONE = new DynamicSeedConfig(false, "");

        public DynamicSeedConfig {
            symbolPrefix = symbolPrefix == null ? "" : symbolPrefix;
            if (!symbolPrefix.isEmpty()) {
                validateIdentifier(symbolPrefix + "k", "dynamicSeed.symbolPrefix");
            }
        }
    }

    /**
     * Self-contained standard C helper source and per-entry call expressions keyed to {@code (bx, by, bz)}
     * (plus optional 8-wide AVX2 {@code __m256} call expressions keyed to {@code (bx_v8, by_v8, bz_v8)})
     * emitted directly from a shared {@link ConceptModule} with zero OpenCL qualifiers or Q32 shims.
     */
    public record MultiEntryHelpersC(
            String helpersSource,
            List<String> entryCallExprs,
            List<String> entryVec8CallExprs) {
        public MultiEntryHelpersC {
            Objects.requireNonNull(helpersSource, "helpersSource");
            entryCallExprs = List.copyOf(Objects.requireNonNull(entryCallExprs, "entryCallExprs"));
            entryVec8CallExprs = List.copyOf(Objects.requireNonNull(entryVec8CallExprs, "entryVec8CallExprs"));
        }

        public MultiEntryHelpersC(String helpersSource, List<String> entryCallExprs) {
            this(helpersSource, entryCallExprs, List.of());
        }
    }

    private static final Pattern VALID_C_IDENT = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*$");
    private static final Set<String> C_RESERVED_KEYWORDS = Set.of(
            "auto", "break", "case", "char", "const", "continue", "default", "do",
            "double", "else", "enum", "extern", "float", "for", "goto", "if",
            "inline", "int", "long", "register", "restrict", "return", "short", "signed",
            "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void",
            "volatile", "while", "_Alignas", "_Alignof", "_Atomic", "_Bool", "_Complex",
            "_Generic", "_Imaginary", "_Noreturn", "_Static_assert", "_Thread_local");

    @Override
    public String backendId() {
        return BACKEND_ID;
    }

    @Override
    public String fileExtension() {
        return ".c";
    }

    @Override
    public TranspiledArtifact emit(ConceptModule module, EmitOptions options) {
        Objects.requireNonNull(module, "module");
        Objects.requireNonNull(options, "options");

        String entryName = validateIdentifier(module.entryFunction().name(), "entryFunction.name");

        StringBuilder sb = new StringBuilder(4096);
        emitPreamble(sb, true, !useFp32(options));

        Map<String, String> lutAliasBySymbol = new HashMap<>();
        Map<String, String> lutSymbolByContentKey = new HashMap<>();
        for (ConceptLut lut : module.lookupTables()) {
            String sym = validateIdentifier(lut.symbolName(), "lut.symbolName");
            String contentKey = lut.contentKey();
            String existing = lutSymbolByContentKey.get(contentKey);
            if (existing != null) {
                lutAliasBySymbol.put(sym, existing);
                continue;
            }
            lutSymbolByContentKey.put(contentKey, sym);
            lutAliasBySymbol.put(sym, sym);
            emitLut(sb, lut, sym, options);
            sb.append('\n');
        }

        for (ConceptFunction helper : module.helperFunctions()) {
            emitFunctionPrototype(sb, helper, options, false);
        }
        if (!module.helperFunctions().isEmpty()) {
            sb.append('\n');
        }
        for (ConceptFunction helper : module.helperFunctions()) {
            emitFunction(sb, helper, options, lutAliasBySymbol, false);
            sb.append('\n');
        }

        emitFunction(sb, module.entryFunction(), options, lutAliasBySymbol, true);

        String kernelName = null;
        if (options.emit3DKernel() && module.kernel3D() != null) {
            sb.append('\n');
            kernelName = validateIdentifier(module.kernel3D().kernelName(), "kernel3D.kernelName");
            emitGrid3DFunction(sb, module.kernel3D(), kernelName, options);
        }

        return new TranspiledArtifact(
                BACKEND_ID,
                fileExtension(),
                module.moduleName(),
                entryName,
                kernelName,
                options.fpPrecision(),
                sb.toString(),
                module);
    }

    /**
     * Emits self-contained standard C helpers (preamble, deduplicated {@code static const} LUTs,
     * shared helpers, and all named entry functions) directly from a shared {@link ConceptModule},
     * returning {@code float}-typed call expressions keyed to {@code (bx, by, bz)} for each name in
     * {@code entryFunctionNames} ({@code goldleaf-ADR-029}).
     */
    public MultiEntryHelpersC emitMultiEntryHelpers(
            ConceptModule sharedModule,
            List<String> entryFunctionNames,
            EmitOptions options) {
        return emitMultiEntryHelpers(sharedModule, entryFunctionNames, options, false);
    }

    /**
     * Emits self-contained standard C helpers with optional {@code #if defined(__AVX2__)} 8-wide
     * vectorized {@code _v8} counterparts for all vectorizable helpers and entry functions
     * ({@code goldleaf-ADR-029}).
     */
    public MultiEntryHelpersC emitMultiEntryHelpers(
            ConceptModule sharedModule,
            List<String> entryFunctionNames,
            EmitOptions options,
            boolean emitVectorized8) {
        return emitMultiEntryHelpers(sharedModule, entryFunctionNames, options, emitVectorized8, DynamicSeedConfig.NONE);
    }

    /**
     * Emits self-contained standard C helpers with optional 8-wide AVX2 {@code _v8} counterparts
     * and optional seed-independent {@link DynamicSeedConfig} parameterization ({@code goldleaf-ADR-029}).
     */
    public MultiEntryHelpersC emitMultiEntryHelpers(
            ConceptModule sharedModule,
            List<String> entryFunctionNames,
            EmitOptions options,
            boolean emitVectorized8,
            DynamicSeedConfig dynamicSeed) {
        Objects.requireNonNull(sharedModule, "sharedModule");
        Objects.requireNonNull(entryFunctionNames, "entryFunctionNames");
        Objects.requireNonNull(options, "options");
        Objects.requireNonNull(dynamicSeed, "dynamicSeed");
        if (entryFunctionNames.isEmpty()) {
            throw new IllegalArgumentException("emitMultiEntryHelpers requires at least one entry function name");
        }
        boolean dyn = dynamicSeed.enabled();
        boolean emitAbi = dynamicSeed.symbolPrefix().isEmpty();

        StringBuilder sb = new StringBuilder(8192);
        emitPreamble(sb, emitAbi, !useFp32(options));
        if (emitVectorized8) {
            emitAvx2Preamble(sb);
        }
        Map<String, String> lutAliasBySymbol = emitDeduplicatedLuts(sb, sharedModule, options, dyn);

        Map<String, ConceptFunction> fnByName = new LinkedHashMap<>();
        List<ConceptFunction> allFns = new ArrayList<>(sharedModule.helperFunctions().size() + 1);
        for (ConceptFunction helper : sharedModule.helperFunctions()) {
            fnByName.put(helper.name(), helper);
            allFns.add(helper);
            emitFunctionPrototype(sb, helper, options, false, dyn);
        }
        ConceptFunction primaryEntry = sharedModule.entryFunction();
        boolean emitPrimary = !fnByName.containsKey(primaryEntry.name());
        if (emitPrimary) {
            fnByName.put(primaryEntry.name(), primaryEntry);
            allFns.add(primaryEntry);
            emitFunctionPrototype(sb, primaryEntry, options, false, dyn);
        }
        sb.append('\n');

        for (ConceptFunction helper : sharedModule.helperFunctions()) {
            emitFunction(sb, helper, options, lutAliasBySymbol, false, dyn);
            sb.append('\n');
        }
        if (emitPrimary) {
            emitFunction(sb, primaryEntry, options, lutAliasBySymbol, false, dyn);
            sb.append('\n');
        }

        Set<String> vec8Fns = Set.of();
        if (emitVectorized8) {
            Map<String, ConceptType> lutTypeBySymbol = collectLutTypes(sharedModule, lutAliasBySymbol, dyn);
            vec8Fns = computeVectorizableHelpers(allFns, lutTypeBySymbol, options);
            if (!vec8Fns.isEmpty()) {
                sb.append("#if defined(GL_HAS_VEC8)\n");
                for (ConceptFunction fn : allFns) {
                    if (vec8Fns.contains(fn.name())) {
                        emitVec8FunctionPrototype(sb, fn, options, dyn);
                    }
                }
                sb.append('\n');
                for (ConceptFunction fn : allFns) {
                    if (vec8Fns.contains(fn.name())) {
                        emitVec8Function(sb, fn, options, lutAliasBySymbol, lutTypeBySymbol, dyn);
                        sb.append('\n');
                    }
                }
                sb.append("#endif\n\n");
            }
        }

        String[] coordNames = new String[] { "bx", "by", "bz" };
        String[] coordVec8Names = new String[] { "bx_v8", "by_v8", "bz_v8" };
        List<String> callExprs = new ArrayList<>(entryFunctionNames.size());
        List<String> vec8CallExprs = new ArrayList<>(entryFunctionNames.size());
        for (String name : entryFunctionNames) {
            ConceptFunction target = fnByName.get(name);
            if (target == null) {
                throw new IllegalArgumentException(
                        "emitMultiEntryHelpers entry function not found in module: " + name);
            }
            String fnIdent = validateIdentifier(target.name(), "multiEntry.name");
            List<ConceptParam> params = target.parameters();
            StringBuilder call = new StringBuilder(64);
            call.append("(float)(").append(fnIdent).append('(');
            for (int i = 0; i < params.size(); i++) {
                if (i > 0) {
                    call.append(", ");
                }
                String raw = i < coordNames.length ? coordNames[i] : "0";
                ConceptType pType = params.get(i).type();
                if (pType == ConceptType.F64 && !useFp32(options)) {
                    call.append("(double)").append(raw);
                } else if (pType == ConceptType.F32 || pType == ConceptType.F64) {
                    call.append("(float)").append(raw);
                } else if (pType == ConceptType.I64) {
                    call.append("(int64_t)").append(raw);
                } else {
                    call.append(raw);
                }
            }
            if (dyn) {
                if (!params.isEmpty()) {
                    call.append(", ");
                }
                call.append(DYN_SEED_ARGS);
            }
            call.append("))");
            callExprs.add(call.toString());

            if (emitVectorized8 && vec8Fns.contains(target.name())) {
                StringBuilder vcall = new StringBuilder(96);
                boolean retF64 = target.returnType() == ConceptType.F64 && !useFp32(options);
                if (retF64) {
                    vcall.append("gl_f64x8_to_f32x8(");
                } else if (target.returnType() == ConceptType.I32) {
                    vcall.append("_mm256_cvtepi32_ps(");
                }
                vcall.append(fnIdent).append("_v8(");
                for (int i = 0; i < params.size(); i++) {
                    if (i > 0) {
                        vcall.append(", ");
                    }
                    String raw = i < coordVec8Names.length ? coordVec8Names[i] : "_mm256_setzero_si256()";
                    ConceptType pType = params.get(i).type();
                    if (pType == ConceptType.F64 && !useFp32(options)) {
                        vcall.append("gl_f64x8_from_i32x8(").append(raw).append(')');
                    } else if (pType == ConceptType.F32 || pType == ConceptType.F64) {
                        vcall.append("_mm256_cvtepi32_ps(").append(raw).append(')');
                    } else {
                        vcall.append(raw);
                    }
                }
                if (dyn) {
                    if (!params.isEmpty()) {
                        vcall.append(", ");
                    }
                    vcall.append(DYN_SEED_ARGS);
                }
                vcall.append(')');
                if (retF64 || target.returnType() == ConceptType.I32) {
                    vcall.append(')');
                }
                vec8CallExprs.add(vcall.toString());
            } else {
                vec8CallExprs.add("");
            }
        }

        return new MultiEntryHelpersC(sb.toString(), callExprs, vec8CallExprs);
    }

    /**
     * Emits a self-contained C11/SIMD chunk biome-climate kernel ({@value #BIOME_CLIMATE6_KERNEL_NAME})
     * from a shared-DAG 6-channel {@link ConceptModule} produced by
     * {@code DensityFunctionIrLowerer.lowerSharedBiomeClimate6} ({@code goldleaf-ADR-029}).
     */
    public TranspiledArtifact emitFusedBiomeClimate6Module(ConceptModule sharedModule, EmitOptions options) {
        return emitFusedBiomeClimate6Module(sharedModule, options, DynamicSeedConfig.NONE);
    }

    /**
     * Emits a self-contained C11/SIMD chunk biome-climate kernel with optional seed-independent
     * {@link DynamicSeedConfig} parameterization ({@code goldleaf-ADR-029}).
     */
    public TranspiledArtifact emitFusedBiomeClimate6Module(
            ConceptModule sharedModule,
            EmitOptions options,
            DynamicSeedConfig dynamicSeed) {
        Objects.requireNonNull(sharedModule, "sharedModule");
        Objects.requireNonNull(options, "options");
        Objects.requireNonNull(dynamicSeed, "dynamicSeed");
        boolean dyn = dynamicSeed.enabled();
        boolean emitAbi = dynamicSeed.symbolPrefix().isEmpty();
        String kernelName = dynamicSeed.symbolPrefix() + BIOME_CLIMATE6_KERNEL_NAME;

        ConceptFunction entry = sharedModule.entryFunction();
        List<ConceptParam> params = entry.parameters();
        if (params.size() != 9
                || params.get(0).type() != ConceptType.I32
                || params.get(1).type() != ConceptType.I32
                || params.get(2).type() != ConceptType.I32) {
            throw new IllegalArgumentException(
                    "emitFusedBiomeClimate6Module requires 3 I32 coordinate params + 6 F32 output params, got "
                            + params.size());
        }
        for (int c = 0; c < 6; c++) {
            if (params.get(3 + c).type() != ConceptType.F32) {
                throw new IllegalArgumentException(
                        "emitFusedBiomeClimate6Module output param " + (3 + c) + " must be F32, got "
                                + params.get(3 + c).type());
            }
        }
        List<ConceptStmt> rawBody = entry.body();
        int bodyEnd = rawBody.size();
        if (bodyEnd > 0 && rawBody.get(bodyEnd - 1) instanceof ConceptStmt.Return) {
            bodyEnd--;
        }
        List<ConceptStmt> effectiveBody = rawBody.subList(0, bodyEnd);

        StringBuilder sb = new StringBuilder(8192);
        emitPreamble(sb, emitAbi, !useFp32(options));
        emitAvx2Preamble(sb);
        Map<String, String> lutAliasBySymbol = emitDeduplicatedLuts(sb, sharedModule, options, dyn);
        Map<String, ConceptType> lutTypeBySymbol = collectLutTypes(sharedModule, lutAliasBySymbol, dyn);
        Set<String> vec8Helpers = computeVectorizableHelpers(sharedModule.helperFunctions(), lutTypeBySymbol, options);

        for (ConceptFunction helper : sharedModule.helperFunctions()) {
            emitFunctionPrototype(sb, helper, options, false, dyn);
        }
        if (!sharedModule.helperFunctions().isEmpty()) {
            sb.append('\n');
        }
        for (ConceptFunction helper : sharedModule.helperFunctions()) {
            emitFunction(sb, helper, options, lutAliasBySymbol, false, dyn);
            sb.append('\n');
        }
        if (!vec8Helpers.isEmpty()) {
            sb.append("#if defined(GL_HAS_VEC8)\n");
            for (ConceptFunction helper : sharedModule.helperFunctions()) {
                if (vec8Helpers.contains(helper.name())) {
                    emitVec8FunctionPrototype(sb, helper, options, dyn);
                }
            }
            sb.append('\n');
            for (ConceptFunction helper : sharedModule.helperFunctions()) {
                if (vec8Helpers.contains(helper.name())) {
                    emitVec8Function(sb, helper, options, lutAliasBySymbol, lutTypeBySymbol, dyn);
                    sb.append('\n');
                }
            }
            sb.append("#endif\n\n");
        }

        String p0 = validateIdentifier(params.get(0).name(), "biome.param0");
        String p1 = validateIdentifier(params.get(1).name(), "biome.param1");
        String p2 = validateIdentifier(params.get(2).name(), "biome.param2");
        String[] outNames = new String[6];
        for (int c = 0; c < 6; c++) {
            outNames[c] = validateIdentifier(params.get(3 + c).name(), "biome.out" + c);
        }

        // Explicitly hoist Y-invariant 2D (bx, bz) statements out of the vertical ly loop so
        // 2D climate channels (temperature, vegetation, continents, erosion, ridges, offset)
        // execute strictly 16 times per chunk (2x in 8-wide AVX2) instead of 1,536 times.
        YHoistSplit split = splitYInvariant(effectiveBody, p1);
        boolean canVec8Biome = canVectorizeStmts8(effectiveBody, entry.localTypes(), vec8Helpers, lutTypeBySymbol, options);

        sb.append("GL_EXPORT int32_t ").append(kernelName).append("(\n")
                .append("    int32_t origin_bx,\n")
                .append("    int32_t origin_by,\n")
                .append("    int32_t origin_bz,\n")
                .append("    int32_t quart_size_y,\n")
                .append("    float* GL_RESTRICT out_interleaved6");
        if (dyn) {
            sb.append(",\n    ").append(DYN_SEED_PARAMS);
        }
        sb.append("\n) {\n");
        if (dyn) {
            sb.append("    (void)gl_perlin_padj_all; (void)gl_perlin_origins;\n");
        }
        sb.append("    if (out_interleaved6 == NULL || quart_size_y <= 0) {\n")
                .append("        return -1;\n")
                .append("    }\n");

        if (canVec8Biome) {
            Map<String, ConceptType> biomeVarTypes = new LinkedHashMap<>();
            biomeVarTypes.put(p0, ConceptType.I32);
            biomeVarTypes.put(p1, ConceptType.I32);
            biomeVarTypes.put(p2, ConceptType.I32);
            for (String outName : outNames) {
                biomeVarTypes.put(outName, ConceptType.F32);
            }
            if (entry.localTypes() != null) {
                biomeVarTypes.putAll(entry.localTypes());
            }
            Set<String> outLiveSet = new HashSet<>(List.of(outNames));
            Set<String> yVarReads = new HashSet<>(outLiveSet);
            for (ConceptStmt st : split.yVariant()) {
                collectStmtVars(st, yVarReads, new HashSet<>());
            }

            sb.append("#if defined(GL_HAS_VEC8)\n")
                    .append("    const __m256i gl_lx_off = _mm256_setr_epi32(0, 4, 8, 12, 0, 4, 8, 12);\n")
                    .append("    const __m256i ").append(p0).append("_v8 = _mm256_add_epi32(_mm256_set1_epi32(origin_bx), gl_lx_off);\n")
                    .append("    (void)").append(p0).append("_v8;\n")
                    .append("    for (int32_t gl_batch = 0; gl_batch < 2; ++gl_batch) {\n")
                    .append("        const int32_t gl_z0 = gl_i32_add(origin_bz, gl_batch << 3);\n")
                    .append("        const __m256i ").append(p2).append("_v8 = _mm256_add_epi32(_mm256_set1_epi32(gl_z0), _mm256_setr_epi32(0, 0, 0, 0, 4, 4, 4, 4));\n")
                    .append("        (void)").append(p2).append("_v8;\n")
                    .append("        const size_t gl_col_start = (size_t)gl_batch << 3;\n");
            Set<String> v8Declared = new HashSet<>();
            v8Declared.add(p0);
            v8Declared.add(p1);
            v8Declared.add(p2);
            for (int c = 0; c < 6; c++) {
                v8Declared.add(outNames[c]);
                sb.append("        __m256 ").append(outNames[c]).append("_v8 = _mm256_setzero_ps();\n");
            }
            emitVec8LocalDeclarations(sb, entry.localTypes(), options, v8Declared, "_v8", 2);
            int[] maskSeq = new int[1];
            emitVec8Statements(sb, split.yInvariant(), options, lutAliasBySymbol, lutTypeBySymbol, biomeVarTypes, "_v8", yVarReads, maskSeq, 2, dyn);
            sb.append("        for (int32_t ly = 0; ly < quart_size_y; ++ly) {\n")
                    .append("            const __m256i ").append(p1).append("_v8 = _mm256_set1_epi32(gl_i32_add(origin_by, ly << 2));\n")
                    .append("            (void)").append(p1).append("_v8;\n");
            emitVec8Statements(sb, split.yVariant(), options, lutAliasBySymbol, lutTypeBySymbol, biomeVarTypes, "_v8", outLiveSet, maskSeq, 3, dyn);
            sb.append("            GL_ALIGNAS(32) float gl_ch_tmp[6][8];\n");
            for (int c = 0; c < 6; c++) {
                sb.append("            _mm256_store_ps(gl_ch_tmp[").append(c).append("], ").append(outNames[c]).append("_v8);\n");
            }
            sb.append("            for (int32_t lane = 0; lane < 8; ++lane) {\n")
                    .append("                float* GL_RESTRICT gl_out6 = out_interleaved6 + ((gl_col_start + (size_t)lane) * (size_t)quart_size_y + (size_t)ly) * 6u;\n")
                    .append("                gl_out6[0] = gl_ch_tmp[0][lane];\n")
                    .append("                gl_out6[1] = gl_ch_tmp[1][lane];\n")
                    .append("                gl_out6[2] = gl_ch_tmp[2][lane];\n")
                    .append("                gl_out6[3] = gl_ch_tmp[3][lane];\n")
                    .append("                gl_out6[4] = gl_ch_tmp[4][lane];\n")
                    .append("                gl_out6[5] = gl_ch_tmp[5][lane];\n")
                    .append("            }\n")
                    .append("        }\n")
                    .append("    }\n")
                    .append("    return 0;\n")
                    .append("#else\n");
        }

        sb.append("    for (int32_t lz = 0; lz < 4; ++lz) {\n")
                .append("        const int32_t ").append(p2).append(" = gl_i32_add(origin_bz, lz << 2);\n")
                .append("        (void)").append(p2).append(";\n")
                .append("        for (int32_t lx = 0; lx < 4; ++lx) {\n")
                .append("            const int32_t ").append(p0).append(" = gl_i32_add(origin_bx, lx << 2);\n")
                .append("            (void)").append(p0).append(";\n")
                .append("            const size_t col_base = ((size_t)lx + (size_t)lz * 4u) * (size_t)quart_size_y;\n");

        Set<String> declared = new HashSet<>();
        declared.add(p0);
        declared.add(p1);
        declared.add(p2);
        for (int c = 0; c < 6; c++) {
            declared.add(outNames[c]);
            sb.append("            float ").append(outNames[c]).append(" = 0.0f;\n");
        }
        emitLocalDeclarationsIndented(sb, entry.localTypes(), options, declared, 3);
        emitStatements(sb, split.yInvariant(), options, lutAliasBySymbol, declared, 3, dyn);
        sb.append("            for (int32_t ly = 0; ly < quart_size_y; ++ly) {\n")
                .append("                const int32_t ").append(p1).append(" = gl_i32_add(origin_by, ly << 2);\n")
                .append("                (void)").append(p1).append(";\n");
        emitStatements(sb, split.yVariant(), options, lutAliasBySymbol, declared, 4, dyn);
        sb.append("                float* GL_RESTRICT gl_out6 = out_interleaved6 + (col_base + (size_t)ly) * 6u;\n");
        for (int c = 0; c < 6; c++) {
            sb.append("                gl_out6[").append(c).append("] = ").append(outNames[c]).append(";\n");
        }
        sb.append("            }\n")
                .append("        }\n")
                .append("    }\n")
                .append("    return 0;\n");
        if (canVec8Biome) {
            sb.append("#endif\n");
        }
        sb.append("}\n");

        return new TranspiledArtifact(
                BACKEND_ID,
                fileExtension(),
                sharedModule.moduleName(),
                kernelName,
                kernelName,
                options.fpPrecision(),
                sb.toString(),
                sharedModule);
    }

    /**
     * Emits a self-contained C11/SIMD chunk section-palette fill kernel
     * ({@value #SECTION_PALETTE_FILL_KERNEL_NAME}) matching {@code CompactSectionWritebackBuffer}'s
     * exact 2-bit YZX word ({@code 256 uint32/section}) and metadata ({@code 4 uint16/section}:
     * {@code [nonEmpty, fluid, codeMask, 0]}) layout ({@code goldleaf-ADR-029}, {@code goldleaf-ADR-017}).
     */
    public TranspiledArtifact emitSectionPaletteFillModule(
            ConceptModule module,
            OpenClBackendEmitter.CoarseInterpSpec coarseSpec,
            EmitOptions options) {
        return emitTerrainFillModuleInternal(module, coarseSpec, options, false, DynamicSeedConfig.NONE);
    }

    /**
     * Emits a self-contained C11/SIMD chunk terrain u8 fill kernel ({@value #TERRAIN_U8_KERNEL_NAME})
     * writing 1-byte voxel codes ({@code 0=air, 1=defaultBlock, 2=defaultFluid, 3=deepFluid}) in
     * {@code (ly << 8) | (lz << 4) | lx} order ({@code 4096 bytes/section}) for in-place consumption
     * by the host-adapted {@code apply_vanilla_surface_u8} pass ({@code goldleaf-ADR-029}).
     */
    public TranspiledArtifact emitTerrainU8Module(
            ConceptModule module,
            OpenClBackendEmitter.CoarseInterpSpec coarseSpec,
            EmitOptions options) {
        return emitTerrainFillModuleInternal(module, coarseSpec, options, true, DynamicSeedConfig.NONE);
    }

    /**
     * Emits a self-contained C11/SIMD chunk terrain u8 fill kernel with optional seed-independent
     * {@link DynamicSeedConfig} parameterization ({@code goldleaf-ADR-029}).
     */
    public TranspiledArtifact emitTerrainU8Module(
            ConceptModule module,
            OpenClBackendEmitter.CoarseInterpSpec coarseSpec,
            EmitOptions options,
            DynamicSeedConfig dynamicSeed) {
        return emitTerrainFillModuleInternal(module, coarseSpec, options, true, dynamicSeed);
    }

    private TranspiledArtifact emitTerrainFillModuleInternal(
            ConceptModule module,
            OpenClBackendEmitter.CoarseInterpSpec coarseSpec,
            EmitOptions options,
            boolean u8Output,
            DynamicSeedConfig dynamicSeed) {
        Objects.requireNonNull(module, "module");
        Objects.requireNonNull(options, "options");
        Objects.requireNonNull(dynamicSeed, "dynamicSeed");
        boolean dyn = dynamicSeed.enabled();
        boolean emitAbi = dynamicSeed.symbolPrefix().isEmpty();

        ConceptFunction entry = module.entryFunction();
        String entryName = validateIdentifier(entry.name(), "entryFunction.name");
        int expectedParams = 3 + (coarseSpec != null ? coarseSpec.coarseFunctionNames().size() : 0);
        if (entry.parameters().size() != expectedParams) {
            throw new IllegalArgumentException(
                    "emitSectionPaletteFillModule entry '" + entryName + "' expected " + expectedParams
                            + " params, got " + entry.parameters().size());
        }

        StringBuilder sb = new StringBuilder(8192);
        emitPreamble(sb, emitAbi, !useFp32(options));
        emitAvx2Preamble(sb);
        Map<String, String> lutAliasBySymbol = emitDeduplicatedLuts(sb, module, options, dyn);
        Map<String, ConceptType> lutTypeBySymbol = collectLutTypes(module, lutAliasBySymbol, dyn);
        Set<String> vec8Helpers = computeVectorizableHelpers(module.helperFunctions(), lutTypeBySymbol, options);
        boolean canVec8Entry = canVectorizeFunction8(entry, vec8Helpers, lutTypeBySymbol, options);

        Map<String, ConceptFunction> helperByName = new HashMap<>();
        for (ConceptFunction h : module.helperFunctions()) {
            helperByName.put(h.name(), h);
        }
        Set<String> outlinedCoarseNames = new HashSet<>();
        boolean[] hasOutlinedCol = coarseSpec != null ? new boolean[coarseSpec.coarseFunctionNames().size()] : new boolean[0];
        if (coarseSpec != null) {
            for (int k = 0; k < coarseSpec.coarseFunctionNames().size(); k++) {
                String cFnName = validateIdentifier(coarseSpec.coarseFunctionNames().get(k), "coarseSpec.fn" + k);
                ConceptFunction cFn = helperByName.get(cFnName);
                if (cFn != null && cFn.parameters().size() == 3 && endsWithSingleReturn(cFn.body())) {
                    hasOutlinedCol[k] = true;
                    outlinedCoarseNames.add(cFnName);
                }
            }
        }

        for (ConceptFunction helper : module.helperFunctions()) {
            if (!outlinedCoarseNames.contains(helper.name())) {
                emitFunctionPrototype(sb, helper, options, false, dyn);
            }
        }
        if (!module.helperFunctions().isEmpty()) {
            sb.append('\n');
        }
        for (ConceptFunction helper : module.helperFunctions()) {
            if (!outlinedCoarseNames.contains(helper.name())) {
                emitFunction(sb, helper, options, lutAliasBySymbol, false, dyn);
                sb.append('\n');
            }
        }
        if (canVec8Entry) {
            sb.append("#if !defined(GL_HAS_VEC8)\n");
        }
        emitFunction(sb, entry, options, lutAliasBySymbol, false, dyn);
        sb.append('\n');
        if (canVec8Entry) {
            sb.append("#endif\n\n");
        }

        if (!vec8Helpers.isEmpty() || canVec8Entry) {
            sb.append("#if defined(GL_HAS_VEC8)\n");
            for (ConceptFunction helper : module.helperFunctions()) {
                if (vec8Helpers.contains(helper.name()) && !outlinedCoarseNames.contains(helper.name())) {
                    emitVec8FunctionPrototype(sb, helper, options, dyn);
                }
            }
            if (canVec8Entry) {
                emitVec8FunctionPrototype(sb, entry, options, dyn);
            }
            sb.append('\n');
            for (ConceptFunction helper : module.helperFunctions()) {
                if (vec8Helpers.contains(helper.name()) && !outlinedCoarseNames.contains(helper.name())) {
                    emitVec8Function(sb, helper, options, lutAliasBySymbol, lutTypeBySymbol, dyn);
                    sb.append('\n');
                }
            }
            if (canVec8Entry) {
                emitVec8Function(sb, entry, options, lutAliasBySymbol, lutTypeBySymbol, dyn);
                sb.append('\n');
            }
            sb.append("#endif\n\n");
        }

        if (coarseSpec != null) {
            int cellY = coarseSpec.cellSizeY();
            for (int k = 0; k < coarseSpec.coarseFunctionNames().size(); k++) {
                if (!hasOutlinedCol[k]) {
                    continue;
                }
                String cFnName = validateIdentifier(coarseSpec.coarseFunctionNames().get(k), "coarseSpec.fn" + k);
                ConceptFunction cFn = helperByName.get(cFnName);
                {
                    String cp0 = validateIdentifier(cFn.parameters().get(0).name(), "coarse.p0");
                    String cp1 = validateIdentifier(cFn.parameters().get(1).name(), "coarse.p1");
                    String cp2 = validateIdentifier(cFn.parameters().get(2).name(), "coarse.p2");
                    List<ConceptStmt> cBody = cFn.body();
                    ConceptStmt.Return retStmt = (ConceptStmt.Return) cBody.get(cBody.size() - 1);
                    YHoistSplit cSplit = splitYInvariant(cBody.subList(0, cBody.size() - 1), cp1);
                    Set<String> cDecl = new HashSet<>();
                    cDecl.add(cp0);
                    cDecl.add(cp1);
                    cDecl.add(cp2);
                    boolean canVec8Col = vec8Helpers.contains(cFnName);
                    sb.append("static void gl_cpu_coarse_col_").append(k).append("(\n")
                            .append("    int32_t ").append(cp0).append(",\n")
                            .append("    int32_t ").append(cp2).append(",\n")
                            .append("    int32_t origin_by,\n")
                            .append("    int32_t total_cy,\n")
                            .append("    float* GL_RESTRICT out_col");
                    if (dyn) {
                        sb.append(",\n    ").append(DYN_SEED_PARAMS);
                    }
                    sb.append("\n) {\n")
                            .append("    (void)").append(cp0).append("; (void)").append(cp2).append(";\n");
                    if (dyn) {
                        sb.append("    (void)gl_perlin_padj_all; (void)gl_perlin_origins;\n");
                    }
                    emitLocalDeclarationsIndented(sb, cFn.localTypes(), options, cDecl, 1);
                    emitStatements(sb, cSplit.yInvariant(), options, lutAliasBySymbol, cDecl, 1, dyn);
                    if (canVec8Col) {
                        Set<String> yInvWrites = new HashSet<>();
                        for (ConceptStmt st : cSplit.yInvariant()) {
                            collectStmtVars(st, new HashSet<>(), yInvWrites);
                        }
                        Set<String> yVarUsed = new HashSet<>();
                        for (ConceptStmt st : cSplit.yVariant()) {
                            collectStmtVars(st, yVarUsed, yVarUsed);
                        }
                        Set<String> retReads = new HashSet<>();
                        collectExprVars(retStmt.value(), retReads);
                        yVarUsed.addAll(retReads);
                        Map<String, ConceptType> colVarTypes = new LinkedHashMap<>();
                        colVarTypes.put(cp0, ConceptType.I32);
                        colVarTypes.put(cp1, ConceptType.I32);
                        colVarTypes.put(cp2, ConceptType.I32);
                        if (cFn.localTypes() != null) {
                            colVarTypes.putAll(cFn.localTypes());
                        }

                        sb.append("#if defined(GL_HAS_VEC8)\n")
                                .append("    const __m256i ").append(cp0).append("_v8 = _mm256_set1_epi32(").append(cp0).append(");\n")
                                .append("    const __m256i ").append(cp2).append("_v8 = _mm256_set1_epi32(").append(cp2).append(");\n")
                                .append("    (void)").append(cp0).append("_v8; (void)").append(cp2).append("_v8;\n");
                        Set<String> v8ColDecl = new HashSet<>();
                        v8ColDecl.add(cp0);
                        v8ColDecl.add(cp1);
                        v8ColDecl.add(cp2);
                        if (cFn.localTypes() != null) {
                            for (Map.Entry<String, ConceptType> e : cFn.localTypes().entrySet()) {
                                String vName = validateIdentifier(e.getKey(), "local.name");
                                if (!yVarUsed.contains(vName) || !v8ColDecl.add(vName)) {
                                    continue;
                                }
                                ConceptType t = e.getValue();
                                String initExpr = yInvWrites.contains(vName)
                                        ? broadcastScalarToVec8(vName, t, options)
                                        : vec8ZeroLiteral(t, options);
                                sb.append("    ").append(mapVec8Type(t, options)).append(' ')
                                        .append(vName).append("_v8 = ").append(initExpr).append(";\n");
                            }
                        }
                        int[] colMaskSeq = new int[1];
                        sb.append("    const __m256i gl_y_lanes = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);\n")
                                .append("    const __m256i gl_y_step = _mm256_set1_epi32(").append(cellY).append(");\n")
                                .append("    const __m256i gl_orig_y = _mm256_set1_epi32(origin_by);\n")
                                .append("    for (int32_t gy_idx = 0; gy_idx < total_cy; gy_idx += 8) {\n")
                                .append("        const __m256i ").append(cp1)
                                .append("_v8 = _mm256_add_epi32(gl_orig_y, _mm256_mullo_epi32(_mm256_add_epi32(_mm256_set1_epi32(gy_idx), gl_y_lanes), gl_y_step));\n")
                                .append("        (void)").append(cp1).append("_v8;\n");
                        emitVec8Statements(sb, cSplit.yVariant(), options, lutAliasBySymbol, lutTypeBySymbol, colVarTypes, "_v8", retReads, colMaskSeq, 2, dyn);
                        String retVec = emitVec8Expr(retStmt.value(), options, lutAliasBySymbol, lutTypeBySymbol, "_v8", dyn);
                        if (retStmt.value().type() == ConceptType.F64 && !useFp32(options)) {
                            retVec = "gl_f64x8_to_f32x8(" + retVec + ")";
                        }
                        sb.append("        _mm256_storeu_ps(out_col + gy_idx, ").append(retVec).append(");\n")
                                .append("    }\n")
                                .append("#else\n");
                    }
                    sb.append("    for (int32_t gy_idx = 0; gy_idx < total_cy; ++gy_idx) {\n")
                            .append("        const int32_t ").append(cp1).append(" = gl_i32_add(origin_by, gy_idx * ").append(cellY).append(");\n")
                            .append("        (void)").append(cp1).append(";\n");
                    emitStatements(sb, cSplit.yVariant(), options, lutAliasBySymbol, cDecl, 2, dyn);
                    sb.append("        out_col[gy_idx] = (float)(")
                            .append(emitExpr(retStmt.value(), options, lutAliasBySymbol, dyn))
                            .append(");\n")
                            .append("    }\n");
                    if (canVec8Col) {
                        sb.append("#endif\n");
                    }
                    sb.append("}\n\n");
                }
            }
        }

        String baseKernelName = u8Output ? TERRAIN_U8_KERNEL_NAME : SECTION_PALETTE_FILL_KERNEL_NAME;
        String kernelName = dynamicSeed.symbolPrefix() + baseKernelName;
        String beardKernelName = dynamicSeed.symbolPrefix() + TERRAIN_U8_BEARD_KERNEL_NAME;
        if (u8Output) {
            sb.append("static inline float gl_cpu_bury_contrib(const float dx, const float dy, const float dz) {\n")
                    .append("    const float d2 = dx * dx + dy * dy + dz * dz;\n")
                    .append("    return d2 >= 36.0f ? 0.0f : (1.0f - sqrtf(d2) / 6.0f);\n")
                    .append("}\n\n")
                    .append("static inline double gl_cpu_fast_inv_sqrt(double x) {\n")
                    .append("    const double xhalf = 0.5 * x;\n")
                    .append("    uint64_t u = 0u;\n")
                    .append("    memcpy(&u, &x, sizeof(u));\n")
                    .append("    u = UINT64_C(6910469410427058090) - (u >> 1);\n")
                    .append("    memcpy(&x, &u, sizeof(x));\n")
                    .append("    return x * (1.5 - xhalf * x * x);\n")
                    .append("}\n\n")
                    .append("static inline float gl_cpu_beard_contrib(const int32_t dx, const int32_t dy, const int32_t dz, const int32_t y_to_ground) {\n")
                    .append("    const int32_t xi = dx + 12;\n")
                    .append("    const int32_t yi = dy + 12;\n")
                    .append("    const int32_t zi = dz + 12;\n")
                    .append("    if ((uint32_t)xi >= 24u || (uint32_t)yi >= 24u || (uint32_t)zi >= 24u) {\n")
                    .append("        return 0.0f;\n")
                    .append("    }\n")
                    .append("    const float dy_off = (float)y_to_ground + 0.5f;\n")
                    .append("    const float d2 = ((float)(dx * dx) + dy_off * dy_off) + (float)(dz * dz);\n")
                    .append("    const float val = -dy_off * (float)gl_cpu_fast_inv_sqrt((double)(d2 / 2.0f)) / 2.0f;\n")
                    .append("    const double kdy = (double)dy + 0.5;\n")
                    .append("    const double kd2 = (double)(dx * dx) + kdy * kdy + (double)(dz * dz);\n")
                    .append("    const float k = (float)exp(-kd2 / 16.0);\n")
                    .append("    return val * k;\n")
                    .append("}\n\n")
                    .append("static inline float gl_cpu_eval_beardifier(\n")
                    .append("    const int32_t bx,\n")
                    .append("    const int32_t by,\n")
                    .append("    const int32_t bz,\n")
                    .append("    const int32_t* GL_RESTRICT beard_items8,\n")
                    .append("    const int32_t beard_count\n")
                    .append(") {\n")
                    .append("    float total = 0.0f;\n")
                    .append("    for (int32_t bi = 0; bi < beard_count; ++bi) {\n")
                    .append("        const int32_t* it = beard_items8 + ((size_t)bi << 3);\n")
                    .append("        const int32_t mode = it[7];\n")
                    .append("        if (mode == 5) {\n")
                    .append("            const int32_t jdx = bx - it[0];\n")
                    .append("            const int32_t jdy = by - it[1];\n")
                    .append("            const int32_t jdz = bz - it[2];\n")
                    .append("            total += gl_cpu_beard_contrib(jdx, jdy, jdz, jdy) * 0.4f;\n")
                    .append("        } else {\n")
                    .append("            int32_t bdx = it[0] - bx;\n")
                    .append("            const int32_t bdx2 = bx - it[3];\n")
                    .append("            if (bdx2 > bdx) bdx = bdx2;\n")
                    .append("            if (bdx < 0) bdx = 0;\n")
                    .append("            int32_t bdz = it[2] - bz;\n")
                    .append("            const int32_t bdz2 = bz - it[5];\n")
                    .append("            if (bdz2 > bdz) bdz = bdz2;\n")
                    .append("            if (bdz < 0) bdz = 0;\n")
                    .append("            const int32_t ground_y = it[6];\n")
                    .append("            const int32_t dy_g = by - ground_y;\n")
                    .append("            if (mode == 1) {\n")
                    .append("                total += gl_cpu_bury_contrib((float)bdx, (float)dy_g / 2.0f, (float)bdz);\n")
                    .append("            } else if (mode == 2) {\n")
                    .append("                total += gl_cpu_beard_contrib(bdx, dy_g, bdz, dy_g) * 0.8f;\n")
                    .append("            } else if (mode == 3) {\n")
                    .append("                int32_t bdy = ground_y - by;\n")
                    .append("                const int32_t bdy2 = by - it[4];\n")
                    .append("                if (bdy2 > bdy) bdy = bdy2;\n")
                    .append("                if (bdy < 0) bdy = 0;\n")
                    .append("                total += gl_cpu_beard_contrib(bdx, bdy, bdz, dy_g) * 0.8f;\n")
                    .append("            } else if (mode == 4) {\n")
                    .append("                int32_t bdy = it[1] - by;\n")
                    .append("                const int32_t bdy2 = by - it[4];\n")
                    .append("                if (bdy2 > bdy) bdy = bdy2;\n")
                    .append("                if (bdy < 0) bdy = 0;\n")
                    .append("                total += gl_cpu_bury_contrib((float)bdx / 2.0f, (float)bdy / 2.0f, (float)bdz / 2.0f) * 0.8f;\n")
                    .append("            }\n")
                    .append("        }\n")
                    .append("    }\n")
                    .append("    return total;\n")
                    .append("}\n\n")
                    .append("static inline uint8_t gl_cpu_encode_aquifer_density(const float d) {\n")
                    .append("    const float nd = (d < 0.0f) ? -d : 0.0f;\n")
                    .append("    int32_t qd = (nd < 1.0f) ? (int32_t)(nd * 64.0f + 0.5f) : (64 + (int32_t)((nd - 1.0f) * 8.0f + 0.5f));\n")
                    .append("    if (qd < 0) qd = 0;\n")
                    .append("    if (qd > 127) qd = 127;\n")
                    .append("    return (uint8_t)(128 + qd);\n")
                    .append("}\n\n");
            sb.append("static int32_t gl_cpu_terrain_u8_chunk_impl(\n");
        } else {
            sb.append("GL_EXPORT int32_t ").append(kernelName).append("(\n");
        }
        sb.append("    int32_t origin_bx,\n")
                .append("    int32_t origin_by,\n")
                .append("    int32_t origin_bz,\n")
                .append("    int32_t section_count,\n")
                .append("    int32_t sea_level,\n")
                .append("    int32_t deep_fluid_y,\n");
        if (u8Output) {
            sb.append("    int32_t default_fluid_is_air,\n")
                    .append("    uint8_t* GL_RESTRICT out_voxels,\n")
                    .append("    const int32_t* GL_RESTRICT beard_items8,\n")
                    .append("    int32_t beard_count");
            if (dyn) {
                sb.append(",\n    ").append(DYN_SEED_PARAMS);
            }
            sb.append("\n) {\n");
            if (dyn) {
                sb.append("    (void)gl_perlin_padj_all; (void)gl_perlin_origins;\n");
            }
            sb.append("    if (out_voxels == NULL || section_count <= 0 || section_count > 64 || beard_count < 0 || (beard_count > 0 && beard_items8 == NULL)) {\n")
                    .append("        return -1;\n")
                    .append("    }\n")
                    .append("    const int32_t fluid_is_air = (default_fluid_is_air & 1) != 0 ? 1 : 0;\n")
                    .append("    const int32_t use_aquifer = (default_fluid_is_air & 2) != 0 ? 1 : 0;\n");
        } else {
            sb.append("    uint32_t* GL_RESTRICT out_words,\n")
                    .append("    uint16_t* GL_RESTRICT out_meta");
            if (dyn) {
                sb.append(",\n    ").append(DYN_SEED_PARAMS);
            }
            sb.append("\n) {\n");
            if (dyn) {
                sb.append("    (void)gl_perlin_padj_all; (void)gl_perlin_origins;\n");
            }
            sb.append("    if (out_words == NULL || out_meta == NULL || section_count <= 0 || section_count > 64) {\n")
                    .append("        return -1;\n")
                    .append("    }\n");
        }

        if (coarseSpec != null) {
            int cellXz = coarseSpec.cellSizeXz();
            int cellY = coarseSpec.cellSizeY();
            int nx = coarseSpec.gridSizeXz();
            int chCount = coarseSpec.coarseFunctionNames().size();
            int cellsY = 16 / cellY;
            int maxColStride = ((64 * cellsY + 1) + 7) & ~7;
            int maxCoarseElems = chCount * nx * nx * maxColStride;
            float invCellXz = 1.0f / (float) cellXz;
            float invCellY = 1.0f / (float) cellY;

            // Fixed-size stack buffer (no C99 VLA so MSVC cl.exe compiles cleanly) indexed as [ch][cz][cx][gy_idx].
            sb.append("    const int32_t total_cy = section_count * ").append(cellsY).append(" + 1;\n")
                    .append("    const size_t col_stride = ((size_t)total_cy + 7u) & ~(size_t)7u;\n")
                    .append("    const size_t ch_stride = (size_t)").append(nx * nx).append("u * col_stride;\n")
                    .append("    float coarse_vals[").append(maxCoarseElems).append("];\n")
                    .append("    for (int32_t cz = 0; cz < ").append(nx).append("; ++cz) {\n")
                    .append("        const int32_t gz = gl_i32_add(origin_bz, cz * ").append(cellXz).append(");\n")
                    .append("        for (int32_t cx = 0; cx < ").append(nx).append("; ++cx) {\n")
                    .append("            const int32_t gx = gl_i32_add(origin_bx, cx * ").append(cellXz).append(");\n")
                    .append("            const size_t col_off = (size_t)(cz * ").append(nx).append(" + cx) * col_stride;\n");
            for (int k = 0; k < chCount; k++) {
                String cFnName = validateIdentifier(coarseSpec.coarseFunctionNames().get(k), "coarseSpec.fn" + k);
                if (hasOutlinedCol[k]) {
                    sb.append("            gl_cpu_coarse_col_").append(k)
                            .append("(gx, gz, origin_by, total_cy, coarse_vals + (size_t)").append(k)
                            .append("u * ch_stride + col_off").append(dyn ? ", " + DYN_SEED_ARGS : "").append(");\n");
                } else {
                    sb.append("            for (int32_t gy_idx = 0; gy_idx < total_cy; ++gy_idx) {\n")
                            .append("                const int32_t gy = gl_i32_add(origin_by, gy_idx * ").append(cellY).append(");\n")
                            .append("                coarse_vals[(size_t)").append(k)
                            .append("u * ch_stride + col_off + (size_t)gy_idx] = (float)").append(cFnName)
                            .append("(gx, gy, gz").append(dyn ? ", " + DYN_SEED_ARGS : "").append(");\n")
                            .append("            }\n");
                }
            }
            sb.append("        }\n")
                    .append("    }\n")
                    .append("    for (int32_t s = 0; s < section_count; ++s) {\n")
                    .append("        const int32_t base_y = gl_i32_add(origin_by, s << 4);\n")
                    .append("        const int32_t base_cy = s * ").append(cellsY).append(";\n");
            if (u8Output) {
                sb.append("        uint8_t* GL_RESTRICT sec_voxels = out_voxels + ((size_t)s << 12);\n")
                        .append("        int32_t sec_has_beard = 0;\n")
                        .append("        if (beard_count > 0) {\n")
                        .append("            for (int32_t bi = 0; bi < beard_count; ++bi) {\n")
                        .append("                const int32_t* it = beard_items8 + ((size_t)bi << 3);\n")
                        .append("                const int32_t imin_y = (it[7] == 5) ? (it[1] - 12) : (((it[1] < it[6]) ? it[1] : it[6]) - 12);\n")
                        .append("                const int32_t imax_y = (it[7] == 5) ? (it[1] + 12) : (((it[4] > it[6]) ? it[4] : it[6]) + 12);\n")
                        .append("                if (base_y + 15 >= imin_y && base_y <= imax_y) { sec_has_beard = 1; break; }\n")
                        .append("            }\n")
                        .append("        }\n");
            } else {
                sb.append("        const size_t sec_word_base = (size_t)s << 8;\n")
                        .append("        uint32_t sec_words[256];\n")
                        .append("        for (int32_t i = 0; i < 256; ++i) { sec_words[i] = 0u; }\n")
                        .append("        uint16_t non_empty = 0u;\n")
                        .append("        uint16_t fluid = 0u;\n")
                        .append("        uint8_t code_mask = 0u;\n");
            }
            if (canVec8Entry) {
                sb.append("#if defined(GL_HAS_VEC8)\n");
                if (!u8Output) {
                    sb.append("        static const uint16_t gl_pdep_2bit[16] = {\n")
                            .append("            0x0000u, 0x0001u, 0x0004u, 0x0005u, 0x0010u, 0x0011u, 0x0014u, 0x0015u,\n")
                            .append("            0x0040u, 0x0041u, 0x0044u, 0x0045u, 0x0050u, 0x0051u, 0x0054u, 0x0055u\n")
                            .append("        };\n");
                }
                sb.append("        const __m256i gl_x_lanes = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);\n")
                        .append("        for (int32_t lz = 0; lz < 16; ++lz) {\n")
                        .append("            const int32_t bz = gl_i32_add(origin_bz, lz);\n")
                        .append("            const __m256i v_bz = _mm256_set1_epi32(bz);\n")
                        .append("            const int32_t col_cz = lz / ").append(cellXz).append(";\n")
                        .append("            const float col_fz = (float)(lz - col_cz * ").append(cellXz).append(") * ")
                        .append(formatFloat(invCellXz)).append(";\n")
                        .append("            for (int32_t lx_base = 0; lx_base < 16; lx_base += 8) {\n")
                        .append("                const __m256i v_bx = _mm256_add_epi32(_mm256_set1_epi32(gl_i32_add(origin_bx, lx_base)), gl_x_lanes);\n");
                if (!u8Output) {
                    sb.append("                const uint32_t x_shift = (uint32_t)(lx_base << 1);\n");
                }
                sb.append("                for (int32_t cy = 0; cy < ").append(cellsY).append("; ++cy) {\n")
                        .append("                    const size_t gy0 = (size_t)(base_cy + cy);\n");
                List<String> vecCallArgs = new ArrayList<>(3 + chCount);
                vecCallArgs.add("v_bx");
                vecCallArgs.add("v_by");
                vecCallArgs.add("v_bz");
                for (int k = 0; k < chCount; k++) {
                    sb.append("                    GL_ALIGNAS(32) float cx0_arr_").append(k).append("[8];\n")
                            .append("                    GL_ALIGNAS(32) float step_arr_").append(k).append("[8];\n")
                            .append("                    const size_t chb_").append(k).append(" = (size_t)").append(k).append("u * ch_stride;\n")
                            .append("                    for (int32_t lane = 0; lane < 8; ++lane) {\n")
                            .append("                        const int32_t lx = lx_base + lane;\n")
                            .append("                        const int32_t col_cx = lx / ").append(cellXz).append(";\n")
                            .append("                        const float col_fx = (float)(lx - col_cx * ").append(cellXz).append(") * ")
                            .append(formatFloat(invCellXz)).append(";\n")
                            .append("                        const size_t col00 = (size_t)(col_cz * ").append(nx).append(" + col_cx) * col_stride;\n")
                            .append("                        const size_t col10 = (size_t)(col_cz * ").append(nx).append(" + col_cx + 1) * col_stride;\n")
                            .append("                        const size_t col01 = (size_t)((col_cz + 1) * ").append(nx).append(" + col_cx) * col_stride;\n")
                            .append("                        const size_t col11 = (size_t)((col_cz + 1) * ").append(nx).append(" + col_cx + 1) * col_stride;\n")
                            .append("                        const float c000 = coarse_vals[chb_").append(k).append(" + col00 + gy0];\n")
                            .append("                        const float c010 = coarse_vals[chb_").append(k).append(" + col00 + gy0 + 1u];\n")
                            .append("                        const float c100 = coarse_vals[chb_").append(k).append(" + col10 + gy0];\n")
                            .append("                        const float c110 = coarse_vals[chb_").append(k).append(" + col10 + gy0 + 1u];\n")
                            .append("                        const float c001 = coarse_vals[chb_").append(k).append(" + col01 + gy0];\n")
                            .append("                        const float c011 = coarse_vals[chb_").append(k).append(" + col01 + gy0 + 1u];\n")
                            .append("                        const float c101 = coarse_vals[chb_").append(k).append(" + col11 + gy0];\n")
                            .append("                        const float c111 = coarse_vals[chb_").append(k).append(" + col11 + gy0 + 1u];\n")
                            .append("                        const float cz00 = c000 + col_fz * (c001 - c000);\n")
                            .append("                        const float cz01 = c010 + col_fz * (c011 - c010);\n")
                            .append("                        const float cz10 = c100 + col_fz * (c101 - c100);\n")
                            .append("                        const float cz11 = c110 + col_fz * (c111 - c110);\n")
                            .append("                        const float cx0 = cz00 + col_fx * (cz10 - cz00);\n")
                            .append("                        const float cx1 = cz01 + col_fx * (cz11 - cz01);\n")
                            .append("                        cx0_arr_").append(k).append("[lane] = cx0;\n")
                            .append("                        step_arr_").append(k).append("[lane] = (cx1 - cx0) * ")
                            .append(formatFloat(invCellY)).append(";\n")
                            .append("                    }\n")
                            .append("                    const __m256 v_cx0_").append(k).append(" = _mm256_load_ps(cx0_arr_").append(k).append(");\n")
                            .append("                    const __m256 v_step_").append(k).append(" = _mm256_load_ps(step_arr_").append(k).append(");\n");
                    vecCallArgs.add("v_ci_" + k);
                }
                sb.append("                    for (int32_t sub_y = 0; sub_y < ").append(cellY).append("; ++sub_y) {\n")
                        .append("                        const int32_t ly = cy * ").append(cellY).append(" + sub_y;\n")
                        .append("                        const int32_t by = gl_i32_add(base_y, ly);\n")
                        .append("                        const __m256i v_by = _mm256_set1_epi32(by);\n")
                        .append("                        const __m256 v_sy = _mm256_set1_ps((float)sub_y);\n");
                for (int k = 0; k < chCount; k++) {
                    sb.append("                        const __m256 v_ci_").append(k)
                            .append(" = GL_FMADD_PS(v_step_").append(k).append(", v_sy, v_cx0_").append(k).append(");\n");
                }
                if (dyn) {
                    vecCallArgs.add(DYN_SEED_ARGS);
                }
                String entryCallV8 = entryName + "_v8(" + String.join(", ", vecCallArgs) + ")";
                if (entry.returnType() == ConceptType.F64 && !useFp32(options)) {
                    entryCallV8 = "gl_f64x8_to_f32x8(" + entryCallV8 + ")";
                }
                sb.append("                        __m256 v_d = ").append(entryCallV8).append(";\n");
                if (u8Output) {
                    sb.append("                        if (sec_has_beard != 0) {\n")
                            .append("                            GL_ALIGNAS(32) float beard8[8];\n")
                            .append("                            for (int32_t bl = 0; bl < 8; ++bl) {\n")
                            .append("                                beard8[bl] = gl_cpu_eval_beardifier(gl_i32_add(origin_bx, lx_base + bl), by, bz, beard_items8, beard_count);\n")
                            .append("                            }\n")
                            .append("                            v_d = _mm256_add_ps(v_d, _mm256_load_ps(beard8));\n")
                            .append("                        }\n");
                }
                sb.append("                        const int solid_mask = _mm256_movemask_ps(_mm256_cmp_ps(v_d, _mm256_setzero_ps(), _CMP_GT_OQ));\n");
                if (u8Output) {
                    sb.append("                        uint8_t* GL_RESTRICT dst8 = sec_voxels + ((size_t)ly << 8) + ((size_t)lz << 4) + (size_t)lx_base;\n")
                            .append("                        if (solid_mask == 0xFF) {\n")
                            .append("                            for (int32_t bi = 0; bi < 8; ++bi) { dst8[bi] = 1u; }\n")
                            .append("                        } else if (use_aquifer != 0 && by >= deep_fluid_y) {\n")
                            .append("                            GL_ALIGNAS(32) float d8[8];\n")
                            .append("                            _mm256_store_ps(d8, v_d);\n")
                            .append("                            for (int32_t bi = 0; bi < 8; ++bi) {\n")
                            .append("                                dst8[bi] = ((solid_mask >> bi) & 1) ? 1u : gl_cpu_encode_aquifer_density(d8[bi]);\n")
                            .append("                            }\n")
                            .append("                        } else {\n")
                            .append("                            const uint8_t bg_code = (by < deep_fluid_y) ? 3u : ((by < sea_level && fluid_is_air == 0) ? 2u : 0u);\n")
                            .append("                            if (solid_mask == 0) {\n")
                            .append("                                for (int32_t bi = 0; bi < 8; ++bi) { dst8[bi] = bg_code; }\n")
                            .append("                            } else {\n")
                            .append("                                for (int32_t bi = 0; bi < 8; ++bi) { dst8[bi] = ((solid_mask >> bi) & 1) ? 1u : bg_code; }\n")
                            .append("                            }\n")
                            .append("                        }\n");
                } else {
                    sb.append("                        const int solid_cnt = gl_popcount32((uint32_t)solid_mask);\n")
                            .append("                        const uint8_t bg_code = (by < deep_fluid_y) ? 3u : ((by < sea_level) ? 2u : 0u);\n")
                            .append("                        const int bg_cnt = 8 - solid_cnt;\n")
                            .append("                        if (solid_cnt > 0) {\n")
                            .append("                            non_empty = (uint16_t)(non_empty + (uint16_t)solid_cnt);\n")
                            .append("                            code_mask |= 2u;\n")
                            .append("                        }\n")
                            .append("                        if (bg_cnt > 0) {\n")
                            .append("                            code_mask |= (uint8_t)(1u << bg_code);\n")
                            .append("                            if (bg_code != 0u) {\n")
                            .append("                                non_empty = (uint16_t)(non_empty + (uint16_t)bg_cnt);\n")
                            .append("                                fluid = (uint16_t)(fluid + (uint16_t)bg_cnt);\n")
                            .append("                            }\n")
                            .append("                        }\n")
                            .append("                        const uint32_t s16 = (uint32_t)gl_pdep_2bit[solid_mask & 15] | ((uint32_t)gl_pdep_2bit[(solid_mask >> 4) & 15] << 8u);\n")
                            .append("                        const uint32_t bg16 = (bg_code == 0u) ? 0u : ((0x5555u ^ s16) * (uint32_t)bg_code);\n")
                            .append("                        sec_words[((size_t)ly << 4) + (size_t)lz] |= (s16 | bg16) << x_shift;\n");
                }
                sb.append("                    }\n")
                        .append("                }\n")
                        .append("            }\n")
                        .append("        }\n")
                        .append("#else\n");
            }
            sb.append("        for (int32_t lz = 0; lz < 16; ++lz) {\n")
                    .append("            const int32_t bz = gl_i32_add(origin_bz, lz);\n")
                    .append("            const int32_t col_cz = lz / ").append(cellXz).append(";\n")
                    .append("            const float col_fz = (float)(lz - col_cz * ").append(cellXz).append(") * ")
                    .append(formatFloat(invCellXz)).append(";\n")
                    .append("            for (int32_t lx = 0; lx < 16; ++lx) {\n")
                    .append("                const int32_t bx = gl_i32_add(origin_bx, lx);\n")
                    .append("                const int32_t col_cx = lx / ").append(cellXz).append(";\n")
                    .append("                const float col_fx = (float)(lx - col_cx * ").append(cellXz).append(") * ")
                    .append(formatFloat(invCellXz)).append(";\n")
                    .append("                const uint32_t x_shift = (uint32_t)(lx << 1);\n")
                    .append("                const size_t col00 = (size_t)(col_cz * ").append(nx).append(" + col_cx) * col_stride;\n")
                    .append("                const size_t col10 = (size_t)(col_cz * ").append(nx).append(" + col_cx + 1) * col_stride;\n")
                    .append("                const size_t col01 = (size_t)((col_cz + 1) * ").append(nx).append(" + col_cx) * col_stride;\n")
                    .append("                const size_t col11 = (size_t)((col_cz + 1) * ").append(nx).append(" + col_cx + 1) * col_stride;\n")
                    .append("                for (int32_t cy = 0; cy < ").append(cellsY).append("; ++cy) {\n")
                    .append("                    const size_t gy0 = (size_t)(base_cy + cy);\n");

            List<String> callArgs = new ArrayList<>(3 + chCount);
            callArgs.add("bx");
            callArgs.add("by");
            callArgs.add("bz");
            for (int k = 0; k < chCount; k++) {
                sb.append("                    const size_t chb_").append(k).append(" = (size_t)").append(k).append("u * ch_stride;\n")
                        .append("                    const float c000_").append(k).append(" = coarse_vals[chb_").append(k).append(" + col00 + gy0];\n")
                        .append("                    const float c010_").append(k).append(" = coarse_vals[chb_").append(k).append(" + col00 + gy0 + 1u];\n")
                        .append("                    const float c100_").append(k).append(" = coarse_vals[chb_").append(k).append(" + col10 + gy0];\n")
                        .append("                    const float c110_").append(k).append(" = coarse_vals[chb_").append(k).append(" + col10 + gy0 + 1u];\n")
                        .append("                    const float c001_").append(k).append(" = coarse_vals[chb_").append(k).append(" + col01 + gy0];\n")
                        .append("                    const float c011_").append(k).append(" = coarse_vals[chb_").append(k).append(" + col01 + gy0 + 1u];\n")
                        .append("                    const float c101_").append(k).append(" = coarse_vals[chb_").append(k).append(" + col11 + gy0];\n")
                        .append("                    const float c111_").append(k).append(" = coarse_vals[chb_").append(k).append(" + col11 + gy0 + 1u];\n")
                        .append("                    const float cz00_").append(k).append(" = c000_").append(k).append(" + col_fz * (c001_").append(k).append(" - c000_").append(k).append(");\n")
                        .append("                    const float cz01_").append(k).append(" = c010_").append(k).append(" + col_fz * (c011_").append(k).append(" - c010_").append(k).append(");\n")
                        .append("                    const float cz10_").append(k).append(" = c100_").append(k).append(" + col_fz * (c101_").append(k).append(" - c100_").append(k).append(");\n")
                        .append("                    const float cz11_").append(k).append(" = c110_").append(k).append(" + col_fz * (c111_").append(k).append(" - c110_").append(k).append(");\n")
                        .append("                    const float cx0_").append(k).append(" = cz00_").append(k).append(" + col_fx * (cz10_").append(k).append(" - cz00_").append(k).append(");\n")
                        .append("                    const float cx1_").append(k).append(" = cz01_").append(k).append(" + col_fx * (cz11_").append(k).append(" - cz01_").append(k).append(");\n")
                        .append("                    const float step_").append(k).append(" = (cx1_").append(k).append(" - cx0_").append(k).append(") * ")
                        .append(formatFloat(invCellY)).append(";\n");
                callArgs.add("ci_" + k);
            }
            sb.append("                    for (int32_t sub_y = 0; sub_y < ").append(cellY).append("; ++sub_y) {\n")
                    .append("                        const int32_t ly = cy * ").append(cellY).append(" + sub_y;\n")
                    .append("                        const int32_t by = gl_i32_add(base_y, ly);\n");
            for (int k = 0; k < chCount; k++) {
                sb.append("                        const float ci_").append(k).append(" = cx0_").append(k)
                        .append(" + step_").append(k).append(" * (float)sub_y;\n");
            }
            if (dyn) {
                callArgs.add(DYN_SEED_ARGS);
            }
            sb.append("                        float d = (float)").append(entryName)
                    .append('(').append(String.join(", ", callArgs)).append(");\n");
            if (u8Output) {
                sb.append("                        if (sec_has_beard != 0) {\n")
                        .append("                            d += gl_cpu_eval_beardifier(bx, by, bz, beard_items8, beard_count);\n")
                        .append("                        }\n");
            }
            sb.append("                        uint8_t code;\n");
            if (u8Output) {
                sb.append("                        if (d > 0.0f) {\n")
                        .append("                            code = 1u;\n")
                        .append("                        } else if (by < deep_fluid_y) {\n")
                        .append("                            code = 3u;\n")
                        .append("                        } else if (use_aquifer != 0) {\n")
                        .append("                            code = gl_cpu_encode_aquifer_density(d);\n")
                        .append("                        } else if (by < sea_level && fluid_is_air == 0) {\n")
                        .append("                            code = 2u;\n")
                        .append("                        } else {\n")
                        .append("                            code = 0u;\n")
                        .append("                        }\n")
                        .append("                        sec_voxels[((size_t)ly << 8) + ((size_t)lz << 4) + (size_t)lx] = code;\n");
            } else {
                sb.append("                        if (d > 0.0f) {\n")
                        .append("                            code = 1u;\n")
                        .append("                            non_empty++;\n")
                        .append("                        } else if (by < deep_fluid_y) {\n")
                        .append("                            code = 3u;\n")
                        .append("                            non_empty++;\n")
                        .append("                            fluid++;\n")
                        .append("                        } else if (by < sea_level) {\n")
                        .append("                            code = 2u;\n")
                        .append("                            non_empty++;\n")
                        .append("                            fluid++;\n")
                        .append("                        } else {\n")
                        .append("                            code = 0u;\n")
                        .append("                        }\n")
                        .append("                        code_mask |= (uint8_t)(1u << code);\n")
                        .append("                        sec_words[((size_t)ly << 4) + (size_t)lz] |= ((uint32_t)code) << x_shift;\n");
            }
            sb.append("                    }\n")
                    .append("                }\n")
                    .append("            }\n")
                    .append("        }\n");
            if (canVec8Entry) {
                sb.append("#endif\n");
            }
            if (!u8Output) {
                sb.append("        for (int32_t i = 0; i < 256; ++i) {\n")
                        .append("            out_words[sec_word_base + (size_t)i] = sec_words[i];\n")
                        .append("        }\n")
                        .append("        const size_t meta_base = (size_t)s << 2;\n")
                        .append("        out_meta[meta_base] = non_empty;\n")
                        .append("        out_meta[meta_base + 1u] = fluid;\n")
                        .append("        out_meta[meta_base + 2u] = (uint16_t)code_mask;\n")
                        .append("        out_meta[meta_base + 3u] = 0u;\n");
            }
            sb.append("    }\n");
        } else {
            sb.append("    for (int32_t s = 0; s < section_count; ++s) {\n")
                    .append("        const int32_t base_y = gl_i32_add(origin_by, s << 4);\n");
            if (u8Output) {
                sb.append("        uint8_t* GL_RESTRICT sec_voxels = out_voxels + ((size_t)s << 12);\n")
                        .append("        int32_t sec_has_beard = 0;\n")
                        .append("        if (beard_count > 0) {\n")
                        .append("            for (int32_t bi = 0; bi < beard_count; ++bi) {\n")
                        .append("                const int32_t* it = beard_items8 + ((size_t)bi << 3);\n")
                        .append("                const int32_t imin_y = (it[7] == 5) ? (it[1] - 12) : (((it[1] < it[6]) ? it[1] : it[6]) - 12);\n")
                        .append("                const int32_t imax_y = (it[7] == 5) ? (it[1] + 12) : (((it[4] > it[6]) ? it[4] : it[6]) + 12);\n")
                        .append("                if (base_y + 15 >= imin_y && base_y <= imax_y) { sec_has_beard = 1; break; }\n")
                        .append("            }\n")
                        .append("        }\n")
                        .append("        for (int32_t ly = 0; ly < 16; ++ly) {\n")
                        .append("            const int32_t by = gl_i32_add(base_y, ly);\n")
                        .append("            for (int32_t lz = 0; lz < 16; ++lz) {\n")
                        .append("                const int32_t bz = gl_i32_add(origin_bz, lz);\n")
                        .append("                for (int32_t lx = 0; lx < 16; ++lx) {\n")
                        .append("                    const int32_t bx = gl_i32_add(origin_bx, lx);\n")
                        .append("                    float d = (float)").append(entryName)
                        .append("(bx, by, bz").append(dyn ? ", " + DYN_SEED_ARGS : "").append(");\n")
                        .append("                    if (sec_has_beard != 0) {\n")
                        .append("                        d += gl_cpu_eval_beardifier(bx, by, bz, beard_items8, beard_count);\n")
                        .append("                    }\n")
                        .append("                    uint8_t code;\n")
                        .append("                    if (d > 0.0f) {\n")
                        .append("                        code = 1u;\n")
                        .append("                    } else if (by < deep_fluid_y) {\n")
                        .append("                        code = 3u;\n")
                        .append("                    } else if (use_aquifer != 0) {\n")
                        .append("                        code = gl_cpu_encode_aquifer_density(d);\n")
                        .append("                    } else if (by < sea_level && fluid_is_air == 0) {\n")
                        .append("                        code = 2u;\n")
                        .append("                    } else {\n")
                        .append("                        code = 0u;\n")
                        .append("                    }\n")
                        .append("                    sec_voxels[((size_t)ly << 8) + ((size_t)lz << 4) + (size_t)lx] = code;\n")
                        .append("                }\n")
                        .append("            }\n")
                        .append("        }\n")
                        .append("    }\n");
            } else {
                sb.append("        const size_t sec_word_base = (size_t)s << 8;\n")
                        .append("        uint16_t non_empty = 0u;\n")
                        .append("        uint16_t fluid = 0u;\n")
                        .append("        uint8_t code_mask = 0u;\n")
                        .append("        for (int32_t ly = 0; ly < 16; ++ly) {\n")
                        .append("            const int32_t by = gl_i32_add(base_y, ly);\n")
                        .append("            for (int32_t lz = 0; lz < 16; ++lz) {\n")
                        .append("                const int32_t bz = gl_i32_add(origin_bz, lz);\n")
                        .append("                uint32_t packed = 0u;\n")
                        .append("                for (int32_t lx = 0; lx < 16; ++lx) {\n")
                        .append("                    const int32_t bx = gl_i32_add(origin_bx, lx);\n")
                        .append("                    const float d = (float)").append(entryName).append("(bx, by, bz);\n")
                        .append("                    uint8_t code;\n")
                        .append("                    if (d > 0.0f) {\n")
                        .append("                        code = 1u;\n")
                        .append("                        non_empty++;\n")
                        .append("                    } else if (by < deep_fluid_y) {\n")
                        .append("                        code = 3u;\n")
                        .append("                        non_empty++;\n")
                        .append("                        fluid++;\n")
                        .append("                    } else if (by < sea_level) {\n")
                        .append("                        code = 2u;\n")
                        .append("                        non_empty++;\n")
                        .append("                        fluid++;\n")
                        .append("                    } else {\n")
                        .append("                        code = 0u;\n")
                        .append("                    }\n")
                        .append("                    code_mask |= (uint8_t)(1u << code);\n")
                        .append("                    packed |= ((uint32_t)code) << (lx << 1);\n")
                        .append("                }\n")
                        .append("                out_words[sec_word_base + ((size_t)ly << 4) + (size_t)lz] = packed;\n")
                        .append("            }\n")
                        .append("        }\n")
                        .append("        const size_t meta_base = (size_t)s << 2;\n")
                        .append("        out_meta[meta_base] = non_empty;\n")
                        .append("        out_meta[meta_base + 1u] = fluid;\n")
                        .append("        out_meta[meta_base + 2u] = (uint16_t)code_mask;\n")
                        .append("        out_meta[meta_base + 3u] = 0u;\n")
                        .append("    }\n");
            }
        }

        sb.append("    return 0;\n")
                .append("}\n");

        if (u8Output) {
            sb.append("\nGL_EXPORT int32_t ").append(beardKernelName).append("(\n")
                    .append("    int32_t origin_bx,\n")
                    .append("    int32_t origin_by,\n")
                    .append("    int32_t origin_bz,\n")
                    .append("    int32_t section_count,\n")
                    .append("    int32_t sea_level,\n")
                    .append("    int32_t deep_fluid_y,\n")
                    .append("    int32_t default_fluid_is_air,\n")
                    .append("    uint8_t* GL_RESTRICT out_voxels,\n")
                    .append("    const int32_t* GL_RESTRICT beard_items8,\n")
                    .append("    int32_t beard_count");
            if (dyn) {
                sb.append(",\n    ").append(DYN_SEED_PARAMS);
            }
            sb.append("\n) {\n")
                    .append("    return gl_cpu_terrain_u8_chunk_impl(\n")
                    .append("        origin_bx, origin_by, origin_bz, section_count, sea_level, deep_fluid_y,\n")
                    .append("        default_fluid_is_air, out_voxels, beard_items8, beard_count");
            if (dyn) {
                sb.append(", ").append(DYN_SEED_ARGS);
            }
            sb.append(");\n}\n\n");

            sb.append("GL_EXPORT int32_t ").append(kernelName).append("(\n")
                    .append("    int32_t origin_bx,\n")
                    .append("    int32_t origin_by,\n")
                    .append("    int32_t origin_bz,\n")
                    .append("    int32_t section_count,\n")
                    .append("    int32_t sea_level,\n")
                    .append("    int32_t deep_fluid_y,\n")
                    .append("    int32_t default_fluid_is_air,\n")
                    .append("    uint8_t* GL_RESTRICT out_voxels");
            if (dyn) {
                sb.append(",\n    ").append(DYN_SEED_PARAMS);
            }
            sb.append("\n) {\n")
                    .append("    return gl_cpu_terrain_u8_chunk_impl(\n")
                    .append("        origin_bx, origin_by, origin_bz, section_count, sea_level, deep_fluid_y,\n")
                    .append("        default_fluid_is_air, out_voxels, NULL, 0");
            if (dyn) {
                sb.append(", ").append(DYN_SEED_ARGS);
            }
            sb.append(");\n}\n");
        }

        return new TranspiledArtifact(
                BACKEND_ID,
                fileExtension(),
                module.moduleName(),
                kernelName,
                kernelName,
                options.fpPrecision(),
                sb.toString(),
                module);
    }

    private static Map<String, String> emitDeduplicatedLuts(
            StringBuilder sb,
            ConceptModule module,
            EmitOptions options,
            boolean dynamicSeed) {
        Map<String, String> lutAliasBySymbol = new HashMap<>();
        Map<String, String> lutSymbolByContentKey = new HashMap<>();
        for (ConceptLut lut : module.lookupTables()) {
            String sym = validateIdentifier(lut.symbolName(), "lut.symbolName");
            if (dynamicSeed && (LUT_PERLIN_PADJ.equals(sym) || LUT_PERLIN_ORIGINS.equals(sym))) {
                lutAliasBySymbol.put(sym, sym);
                continue;
            }
            String contentKey = lut.contentKey();
            String existing = lutSymbolByContentKey.get(contentKey);
            if (existing != null) {
                lutAliasBySymbol.put(sym, existing);
                continue;
            }
            lutSymbolByContentKey.put(contentKey, sym);
            lutAliasBySymbol.put(sym, sym);
            emitLut(sb, lut, sym, options);
            sb.append('\n');
        }
        return lutAliasBySymbol;
    }

    private static void emitFunctionPrototype(
            StringBuilder sb,
            ConceptFunction fn,
            EmitOptions options,
            boolean isPublic) {
        emitFunctionPrototype(sb, fn, options, isPublic, false);
    }

    private static void emitFunctionPrototype(
            StringBuilder sb,
            ConceptFunction fn,
            EmitOptions options,
            boolean isPublic,
            boolean dynamicSeed) {
        String fnName = validateIdentifier(fn.name(), "function.name");
        String pureAttr = (!isPublic && fn.returnType() != ConceptType.VOID) ? "GL_PURE " : "";
        String qual = isPublic ? "GL_EXPORT " : (fn.body().size() >= 15 ? "GL_NOINLINE " : "GL_INLINE ");
        sb.append(qual)
                .append(pureAttr)
                .append(mapType(fn.returnType(), options))
                .append(' ')
                .append(fnName)
                .append('(');
        if (fn.parameters().isEmpty() && !dynamicSeed) {
            sb.append("void");
        } else {
            for (int i = 0; i < fn.parameters().size(); i++) {
                ConceptParam p = fn.parameters().get(i);
                if (i > 0) {
                    sb.append(", ");
                }
                sb.append(mapType(p.type(), options))
                        .append(' ')
                        .append(validateIdentifier(p.name(), "param.name"));
            }
            if (dynamicSeed) {
                if (!fn.parameters().isEmpty()) {
                    sb.append(", ");
                }
                sb.append(DYN_SEED_PARAMS);
            }
        }
        sb.append(");\n");
    }

    private static void emitLocalDeclarations(
            StringBuilder sb,
            Map<String, ConceptType> locals,
            EmitOptions options,
            Set<String> declared) {
        emitLocalDeclarationsIndented(sb, locals, options, declared, 1);
    }

    private static void emitLocalDeclarationsIndented(
            StringBuilder sb,
            Map<String, ConceptType> locals,
            EmitOptions options,
            Set<String> declared,
            int indentLevel) {
        if (locals == null || locals.isEmpty()) {
            return;
        }
        String indent = "    ".repeat(indentLevel);
        for (Map.Entry<String, ConceptType> e : locals.entrySet()) {
            String name = validateIdentifier(e.getKey(), "local.name");
            if (!declared.add(name)) {
                continue;
            }
            ConceptType t = e.getValue();
            sb.append(indent).append(mapType(t, options)).append(' ').append(name)
                    .append(" = ").append(zeroLiteral(t, options)).append(";\n");
        }
    }

    private record YHoistSplit(List<ConceptStmt> yInvariant, List<ConceptStmt> yVariant) {
    }

    private static boolean endsWithSingleReturn(List<ConceptStmt> body) {
        if (body.isEmpty() || !(body.get(body.size() - 1) instanceof ConceptStmt.Return ret) || ret.value() == null) {
            return false;
        }
        for (int i = 0; i < body.size() - 1; i++) {
            if (containsReturn(body.get(i))) {
                return false;
            }
        }
        return true;
    }

    private static boolean containsReturn(ConceptStmt stmt) {
        if (stmt instanceof ConceptStmt.Return) {
            return true;
        }
        if (stmt instanceof ConceptStmt.If ifStmt) {
            for (ConceptStmt s : ifStmt.thenBody()) {
                if (containsReturn(s)) {
                    return true;
                }
            }
            for (ConceptStmt s : ifStmt.elseBody()) {
                if (containsReturn(s)) {
                    return true;
                }
            }
        } else if (stmt instanceof ConceptStmt.While whileStmt) {
            for (ConceptStmt s : whileStmt.body()) {
                if (containsReturn(s)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Soundly partitions a flat/structured statement list into Y-invariant statements (hoisted
     * outside the vertical Y loop to execute once per 2D {@code (x, z)} column) and Y-variant
     * statements (executed per Y step).
     */
    private static YHoistSplit splitYInvariant(List<ConceptStmt> stmts, String yParamName) {
        Set<String> yDependent = new HashSet<>();
        yDependent.add(yParamName);
        Set<String> readByVariant = new HashSet<>();
        List<ConceptStmt> invariant = new ArrayList<>();
        List<ConceptStmt> variant = new ArrayList<>();
        for (ConceptStmt stmt : stmts) {
            Set<String> reads = new HashSet<>();
            Set<String> writes = new HashSet<>();
            collectStmtVars(stmt, reads, writes);
            boolean dependsOnY = false;
            for (String r : reads) {
                if (yDependent.contains(r)) {
                    dependsOnY = true;
                    break;
                }
            }
            if (!dependsOnY) {
                for (String w : writes) {
                    if (yDependent.contains(w) || readByVariant.contains(w)) {
                        dependsOnY = true;
                        break;
                    }
                }
            }
            if (dependsOnY) {
                variant.add(stmt);
                yDependent.addAll(writes);
                readByVariant.addAll(reads);
            } else {
                invariant.add(stmt);
            }
        }
        return new YHoistSplit(invariant, variant);
    }

    private static void collectStmtVars(ConceptStmt stmt, Set<String> reads, Set<String> writes) {
        if (stmt instanceof ConceptStmt.VarDecl decl) {
            writes.add(decl.name());
            if (decl.initializer() != null) {
                collectExprVars(decl.initializer(), reads);
            }
        } else if (stmt instanceof ConceptStmt.Assign assign) {
            writes.add(assign.name());
            collectExprVars(assign.value(), reads);
        } else if (stmt instanceof ConceptStmt.If ifStmt) {
            collectExprVars(ifStmt.condition(), reads);
            for (ConceptStmt s : ifStmt.thenBody()) {
                collectStmtVars(s, reads, writes);
            }
            for (ConceptStmt s : ifStmt.elseBody()) {
                collectStmtVars(s, reads, writes);
            }
        } else if (stmt instanceof ConceptStmt.While whileStmt) {
            collectExprVars(whileStmt.condition(), reads);
            for (ConceptStmt s : whileStmt.body()) {
                collectStmtVars(s, reads, writes);
            }
        } else if (stmt instanceof ConceptStmt.Return ret) {
            if (ret.value() != null) {
                collectExprVars(ret.value(), reads);
            }
        } else if (stmt instanceof ConceptStmt.StoreBuffer3D store) {
            collectExprVars(store.linearIndex(), reads);
            collectExprVars(store.value(), reads);
        }
    }

    private static void collectExprVars(ConceptExpr expr, Set<String> reads) {
        if (expr instanceof ConceptExpr.Var v) {
            reads.add(v.name());
        } else if (expr instanceof ConceptExpr.UnaryOp u) {
            collectExprVars(u.operand(), reads);
        } else if (expr instanceof ConceptExpr.Cast c) {
            collectExprVars(c.operand(), reads);
        } else if (expr instanceof ConceptExpr.Ternary t) {
            collectExprVars(t.condition(), reads);
            collectExprVars(t.thenExpr(), reads);
            collectExprVars(t.elseExpr(), reads);
        } else if (expr instanceof ConceptExpr.LutLoad l) {
            collectExprVars(l.index(), reads);
        } else if (expr instanceof ConceptExpr.MathIntrinsic m) {
            for (ConceptExpr a : m.arguments()) {
                collectExprVars(a, reads);
            }
        } else if (expr instanceof ConceptExpr.Call c) {
            for (ConceptExpr a : c.arguments()) {
                collectExprVars(a, reads);
            }
        } else if (expr instanceof ConceptExpr.BinaryOp b) {
            collectExprVars(b.left(), reads);
            collectExprVars(b.right(), reads);
        }
    }

    private static String zeroLiteral(ConceptType type, EmitOptions options) {
        return switch (type) {
            case BOOL -> "false";
            case I32 -> "0";
            case I64 -> "0LL";
            case F32 -> "0.0f";
            case F64 -> useFp32(options) ? "0.0f" : "0.0";
            default -> "NULL";
        };
    }

    /**
     * Validates that {@code name} is a safe, strictly alphanumeric C11 identifier and not a C11
     * reserved keyword ({@code goldleaf-ADR-029} §1.2 strict IR-only emission).
     */
    public static String validateIdentifier(String name, String context) {
        if (name == null || !VALID_C_IDENT.matcher(name).matches() || C_RESERVED_KEYWORDS.contains(name)) {
            throw new IllegalArgumentException(
                    "Invalid C11 identifier for " + context + ": rejected by strict IR-only sanitizer");
        }
        return name;
    }

    private static void emitPreamble(StringBuilder sb, boolean emitAbiVersion, boolean emitFp64) {
        sb.append("/* Auto-generated C11/SIMD module by CpuSimdCBackendEmitter (goldleaf-ADR-029) */\n");
        sb.append("#include <math.h>\n");
        sb.append("#include <stdbool.h>\n");
        sb.append("#include <stddef.h>\n");
        sb.append("#include <stdint.h>\n");
        sb.append("#include <string.h>\n");
        sb.append("#if defined(_MSC_VER)\n");
        sb.append("#include <intrin.h>\n");
        sb.append("#endif\n\n");
        sb.append("#if defined(_WIN32)\n");
        sb.append("#define GL_EXPORT __declspec(dllexport)\n");
        sb.append("#define GL_PURE\n");
        sb.append("#define GL_NOINLINE static\n");
        sb.append("#else\n");
        sb.append("#define GL_EXPORT __attribute__((visibility(\"default\")))\n");
        sb.append("#define GL_PURE __attribute__((pure))\n");
        sb.append("#define GL_NOINLINE static __attribute__((noinline))\n");
        sb.append("#endif\n");
        sb.append("#if defined(_MSC_VER)\n");
        sb.append("#define GL_RESTRICT __restrict\n");
        sb.append("#define GL_ALIGNAS(n) __declspec(align(n))\n");
        sb.append("#else\n");
        sb.append("#define GL_RESTRICT __restrict__\n");
        sb.append("#define GL_ALIGNAS(n) _Alignas(n)\n");
        sb.append("#endif\n");
        sb.append("#define GL_INLINE static inline\n\n");
        if (emitAbiVersion) {
            sb.append("GL_EXPORT int32_t goldleaf_worldgen_abi_version(void) {\n");
            sb.append("    return ").append(ABI_VERSION).append(";\n");
            sb.append("}\n\n");
        }
        // UBSan-clean wrapping two's-complement integer helpers matching JVM arithmetic exactly.
        sb.append("GL_INLINE int32_t gl_i32_add(int32_t a, int32_t b) { return (int32_t)((uint32_t)a + (uint32_t)b); }\n");
        sb.append("GL_INLINE int32_t gl_i32_sub(int32_t a, int32_t b) { return (int32_t)((uint32_t)a - (uint32_t)b); }\n");
        sb.append("GL_INLINE int32_t gl_i32_mul(int32_t a, int32_t b) { return (int32_t)((uint32_t)a * (uint32_t)b); }\n");
        sb.append("GL_INLINE int32_t gl_i32_neg(int32_t a) { return (int32_t)(0u - (uint32_t)a); }\n");
        sb.append("GL_INLINE int32_t gl_i32_shl(int32_t a, int32_t b) { return (int32_t)((uint32_t)a << ((uint32_t)b & 31u)); }\n");
        sb.append("GL_INLINE int32_t gl_i32_shr(int32_t a, int32_t b) { return a >> ((uint32_t)b & 31u); }\n");
        sb.append("GL_INLINE int32_t gl_i32_ushr(int32_t a, int32_t b) { return (int32_t)((uint32_t)a >> ((uint32_t)b & 31u)); }\n");
        sb.append("GL_INLINE int64_t gl_i64_add(int64_t a, int64_t b) { return (int64_t)((uint64_t)a + (uint64_t)b); }\n");
        sb.append("GL_INLINE int64_t gl_i64_sub(int64_t a, int64_t b) { return (int64_t)((uint64_t)a - (uint64_t)b); }\n");
        sb.append("GL_INLINE int64_t gl_i64_mul(int64_t a, int64_t b) { return (int64_t)((uint64_t)a * (uint64_t)b); }\n");
        sb.append("GL_INLINE int64_t gl_i64_neg(int64_t a) { return (int64_t)(0ULL - (uint64_t)a); }\n");
        sb.append("GL_INLINE int64_t gl_i64_shl(int64_t a, int64_t b) { return (int64_t)((uint64_t)a << ((uint32_t)b & 63u)); }\n");
        sb.append("GL_INLINE int64_t gl_i64_shr(int64_t a, int64_t b) { return a >> ((uint32_t)b & 63u); }\n");
        sb.append("GL_INLINE int64_t gl_i64_ushr(int64_t a, int64_t b) { return (int64_t)((uint64_t)a >> ((uint32_t)b & 63u)); }\n");
        sb.append("GL_INLINE int32_t gl_i32_abs(int32_t a) { return a < 0 ? gl_i32_neg(a) : a; }\n");
        sb.append("GL_INLINE int64_t gl_i64_abs(int64_t a) { return a < 0 ? gl_i64_neg(a) : a; }\n");
        // Libm-free IEEE-754 exact fmodf/fmod helpers avoid GLIBC_2.38 fmodf/fmod symbol coupling on Linux.
        sb.append("GL_INLINE float gl_fmodf(float x, float y) {\n");
        sb.append("    uint32_t ux = 0u, uy = 0u;\n");
        sb.append("    memcpy(&ux, &x, sizeof(ux));\n");
        sb.append("    memcpy(&uy, &y, sizeof(uy));\n");
        sb.append("    int32_t ex = (int32_t)((ux >> 23) & 0xFFu);\n");
        sb.append("    int32_t ey = (int32_t)((uy >> 23) & 0xFFu);\n");
        sb.append("    uint32_t sx = ux & 0x80000000u;\n");
        sb.append("    uint32_t uxi = ux & 0x7FFFFFFFu;\n");
        sb.append("    uint32_t uyi = uy & 0x7FFFFFFFu;\n");
        sb.append("    if (uyi == 0u || uyi > 0x7F800000u || uxi >= 0x7F800000u) { return (float)NAN; }\n");
        sb.append("    if (uxi <= uyi) {\n");
        sb.append("        if (uxi == uyi) { float r = 0.0f; memcpy(&r, &sx, sizeof(r)); return r; }\n");
        sb.append("        return x;\n");
        sb.append("    }\n");
        sb.append("    uint32_t mx = uxi & 0x007FFFFFu;\n");
        sb.append("    uint32_t my = uyi & 0x007FFFFFu;\n");
        sb.append("    if (ex == 0) { while ((mx & 0x00800000u) == 0u) { mx <<= 1; ex--; } ex++; } else { mx |= 0x00800000u; }\n");
        sb.append("    if (ey == 0) { while ((my & 0x00800000u) == 0u) { my <<= 1; ey--; } ey++; } else { my |= 0x00800000u; }\n");
        sb.append("    for (; ex > ey; ex--) {\n");
        sb.append("        if (mx >= my) { mx -= my; if (mx == 0u) { float r = 0.0f; memcpy(&r, &sx, sizeof(r)); return r; } }\n");
        sb.append("        mx <<= 1;\n");
        sb.append("    }\n");
        sb.append("    if (mx >= my) { mx -= my; if (mx == 0u) { float r = 0.0f; memcpy(&r, &sx, sizeof(r)); return r; } }\n");
        sb.append("    while ((mx & 0x00800000u) == 0u) { mx <<= 1; ex--; }\n");
        sb.append("    uint32_t out_bits;\n");
        sb.append("    if (ex > 0) {\n");
        sb.append("        out_bits = sx | ((uint32_t)ex << 23) | (mx & 0x007FFFFFu);\n");
        sb.append("    } else {\n");
        sb.append("        int32_t shift = 1 - ex;\n");
        sb.append("        out_bits = sx | (shift >= 32 ? 0u : (mx >> (uint32_t)shift));\n");
        sb.append("    }\n");
        sb.append("    float res = 0.0f;\n");
        sb.append("    memcpy(&res, &out_bits, sizeof(res));\n");
        sb.append("    return res;\n");
        sb.append("}\n");
        if (emitFp64) {
            sb.append("GL_INLINE double gl_fmod(double x, double y) {\n");
            sb.append("    uint64_t ux = 0ULL, uy = 0ULL;\n");
            sb.append("    memcpy(&ux, &x, sizeof(ux));\n");
            sb.append("    memcpy(&uy, &y, sizeof(uy));\n");
            sb.append("    int32_t ex = (int32_t)((ux >> 52) & 0x7FFu);\n");
            sb.append("    int32_t ey = (int32_t)((uy >> 52) & 0x7FFu);\n");
            sb.append("    uint64_t sx = ux & 0x8000000000000000ULL;\n");
            sb.append("    uint64_t uxi = ux & 0x7FFFFFFFFFFFFFFFULL;\n");
            sb.append("    uint64_t uyi = uy & 0x7FFFFFFFFFFFFFFFULL;\n");
            sb.append("    if (uyi == 0ULL || uyi > 0x7FF0000000000000ULL || uxi >= 0x7FF0000000000000ULL) { return (double)NAN; }\n");
            sb.append("    if (uxi <= uyi) {\n");
            sb.append("        if (uxi == uyi) { double r = 0.0; memcpy(&r, &sx, sizeof(r)); return r; }\n");
            sb.append("        return x;\n");
            sb.append("    }\n");
            sb.append("    uint64_t mx = uxi & 0x000FFFFFFFFFFFFFULL;\n");
            sb.append("    uint64_t my = uyi & 0x000FFFFFFFFFFFFFULL;\n");
            sb.append("    if (ex == 0) { while ((mx & 0x0010000000000000ULL) == 0ULL) { mx <<= 1; ex--; } ex++; } else { mx |= 0x0010000000000000ULL; }\n");
            sb.append("    if (ey == 0) { while ((my & 0x0010000000000000ULL) == 0ULL) { my <<= 1; ey--; } ey++; } else { my |= 0x0010000000000000ULL; }\n");
            sb.append("    for (; ex > ey; ex--) {\n");
            sb.append("        if (mx >= my) { mx -= my; if (mx == 0ULL) { double r = 0.0; memcpy(&r, &sx, sizeof(r)); return r; } }\n");
            sb.append("        mx <<= 1;\n");
            sb.append("    }\n");
            sb.append("    if (mx >= my) { mx -= my; if (mx == 0ULL) { double r = 0.0; memcpy(&r, &sx, sizeof(r)); return r; } }\n");
            sb.append("    while ((mx & 0x0010000000000000ULL) == 0ULL) { mx <<= 1; ex--; }\n");
            sb.append("    uint64_t out_bits;\n");
            sb.append("    if (ex > 0) {\n");
            sb.append("        out_bits = sx | ((uint64_t)(uint32_t)ex << 52) | (mx & 0x000FFFFFFFFFFFFFULL);\n");
            sb.append("    } else {\n");
            sb.append("        int32_t shift = 1 - ex;\n");
            sb.append("        out_bits = sx | (shift >= 64 ? 0ULL : (mx >> (uint32_t)shift));\n");
            sb.append("    }\n");
            sb.append("    double res = 0.0;\n");
            sb.append("    memcpy(&res, &out_bits, sizeof(res));\n");
            sb.append("    return res;\n");
            sb.append("}\n");
        }
        sb.append("#if defined(_MSC_VER)\n");
        sb.append("GL_INLINE int32_t gl_popcount32(uint32_t v) { return (int32_t)__popcnt(v); }\n");
        sb.append("GL_INLINE int32_t gl_popcount64(int64_t v) { return (int32_t)__popcnt64((uint64_t)v); }\n");
        sb.append("GL_INLINE int32_t gl_clz64(int64_t v) { unsigned long idx = 0; return _BitScanReverse64(&idx, (uint64_t)v) ? (int32_t)(63u - idx) : 64; }\n");
        sb.append("GL_INLINE int32_t gl_ctz64(int64_t v) { unsigned long idx = 0; return _BitScanForward64(&idx, (uint64_t)v) ? (int32_t)idx : 64; }\n");
        sb.append("#else\n");
        sb.append("GL_INLINE int32_t gl_popcount32(uint32_t v) { return (int32_t)__builtin_popcount(v); }\n");
        sb.append("GL_INLINE int32_t gl_popcount64(int64_t v) { return (int32_t)__builtin_popcountll((unsigned long long)(uint64_t)v); }\n");
        sb.append("GL_INLINE int32_t gl_clz64(int64_t v) { uint64_t u = (uint64_t)v; return u == 0ULL ? 64 : (int32_t)__builtin_clzll((unsigned long long)u); }\n");
        sb.append("GL_INLINE int32_t gl_ctz64(int64_t v) { uint64_t u = (uint64_t)v; return u == 0ULL ? 64 : (int32_t)__builtin_ctzll((unsigned long long)u); }\n");
        sb.append("#endif\n\n");
    }

    private static void emitLut(StringBuilder sb, ConceptLut lut, String sym, EmitOptions options) {
        sb.append("GL_ALIGNAS(64) static const ")
                .append(mapType(lut.elementType(), options))
                .append(' ')
                .append(sym)
                .append('[')
                .append(Math.max(1, lut.values().size()))
                .append("] = {\n    ");
        List<Number> vals = lut.values();
        if (vals.isEmpty()) {
            sb.append('0');
        } else {
            for (int i = 0; i < vals.size(); i++) {
                Number val = vals.get(i);
                if (lut.elementType() == ConceptType.F32
                        || (lut.elementType() == ConceptType.F64 && useFp32(options))) {
                    sb.append(formatFloat(val.floatValue()));
                } else if (lut.elementType() == ConceptType.F64) {
                    sb.append(formatDouble(val.doubleValue()));
                } else if (lut.elementType() == ConceptType.I64) {
                    sb.append(formatLong(val.longValue()));
                } else {
                    sb.append(formatInt(val.intValue()));
                }
                if (i + 1 < vals.size()) {
                    sb.append(", ");
                    if ((i + 1) % 16 == 0) {
                        sb.append("\n    ");
                    }
                }
            }
        }
        sb.append("\n};\n");
    }

    private static void emitFunction(
            StringBuilder sb,
            ConceptFunction fn,
            EmitOptions options,
            Map<String, String> lutAliasBySymbol,
            boolean isPublic) {
        emitFunction(sb, fn, options, lutAliasBySymbol, isPublic, false);
    }

    private static void emitFunction(
            StringBuilder sb,
            ConceptFunction fn,
            EmitOptions options,
            Map<String, String> lutAliasBySymbol,
            boolean isPublic,
            boolean dynamicSeed) {
        String fnName = validateIdentifier(fn.name(), "function.name");
        String pureAttr = (!isPublic && fn.returnType() != ConceptType.VOID) ? "GL_PURE " : "";
        String qual = isPublic ? "GL_EXPORT " : (fn.body().size() >= 15 ? "GL_NOINLINE " : "GL_INLINE ");
        sb.append(qual)
                .append(pureAttr)
                .append(mapType(fn.returnType(), options))
                .append(' ')
                .append(fnName)
                .append('(');
        Set<String> declared = new HashSet<>();
        if (fn.parameters().isEmpty() && !dynamicSeed) {
            sb.append("void");
        } else {
            for (int i = 0; i < fn.parameters().size(); i++) {
                ConceptParam p = fn.parameters().get(i);
                if (i > 0) {
                    sb.append(", ");
                }
                String pName = validateIdentifier(p.name(), "param.name");
                declared.add(pName);
                sb.append(mapType(p.type(), options))
                        .append(' ')
                        .append(pName);
            }
            if (dynamicSeed) {
                if (!fn.parameters().isEmpty()) {
                    sb.append(", ");
                }
                sb.append(DYN_SEED_PARAMS);
            }
        }
        sb.append(") {\n");
        for (ConceptParam p : fn.parameters()) {
            sb.append("    (void)").append(validateIdentifier(p.name(), "param.name")).append(";\n");
        }
        if (dynamicSeed) {
            sb.append("    (void)gl_perlin_padj_all; (void)gl_perlin_origins;\n");
        }
        emitLocalDeclarations(sb, fn.localTypes(), options, declared);
        emitStatements(sb, fn.body(), options, lutAliasBySymbol, declared, 1, dynamicSeed);
        sb.append("}\n");
    }

    private static void emitGrid3DFunction(
            StringBuilder sb,
            ConceptKernel3D kernel,
            String kernelName,
            EmitOptions options) {
        ConceptFunction target = kernel.targetFunction();
        String targetName = validateIdentifier(target.name(), "kernel3D.targetFunction.name");
        String outParam = validateIdentifier(kernel.outputBufferParam(), "kernel3D.outputBufferParam");
        String originX = validateIdentifier(kernel.originXParam(), "kernel3D.originXParam");
        String originY = validateIdentifier(kernel.originYParam(), "kernel3D.originYParam");
        String originZ = validateIdentifier(kernel.originZParam(), "kernel3D.originZParam");
        String scaleParam = validateIdentifier(kernel.scaleParam(), "kernel3D.scaleParam");

        String fpType = mapType(ConceptType.F64, options);
        String outElemType = mapType(target.returnType(), options);

        sb.append("GL_EXPORT int32_t ")
                .append(kernelName)
                .append("(\n")
                .append("    ").append(outElemType).append("* GL_RESTRICT ").append(outParam).append(",\n")
                .append("    int32_t dim_x,\n")
                .append("    int32_t dim_y,\n")
                .append("    int32_t dim_z,\n")
                .append("    ").append(fpType).append(' ').append(originX).append(",\n")
                .append("    ").append(fpType).append(' ').append(originY).append(",\n")
                .append("    ").append(fpType).append(' ').append(originZ).append(",\n")
                .append("    ").append(fpType).append(' ').append(scaleParam);

        for (ConceptParam extra : kernel.extraUniformParams()) {
            sb.append(",\n    ")
                    .append(mapType(extra.type(), options))
                    .append(' ')
                    .append(validateIdentifier(extra.name(), "kernel3D.extraParam"));
        }
        sb.append("\n) {\n");
        sb.append("    (void)").append(originX).append("; (void)").append(originY)
                .append("; (void)").append(originZ).append("; (void)").append(scaleParam).append(";\n");
        sb.append("    if (").append(outParam).append(" == NULL || dim_x <= 0 || dim_y <= 0 || dim_z <= 0) {\n");
        sb.append("        return -1;\n");
        sb.append("    }\n");
        sb.append("    for (int32_t gy = 0; gy < dim_y; ++gy) {\n");
        sb.append("        for (int32_t gz = 0; gz < dim_z; ++gz) {\n");
        sb.append("            const size_t row_base = ((size_t)gy * (size_t)dim_z + (size_t)gz) * (size_t)dim_x;\n");
        sb.append("#if defined(__clang__)\n");
        sb.append("#pragma clang loop vectorize(enable)\n");
        sb.append("#elif defined(__GNUC__)\n");
        sb.append("#pragma GCC ivdep\n");
        sb.append("#endif\n");
        sb.append("            for (int32_t gx = 0; gx < dim_x; ++gx) {\n");

        List<String> callArgs = new ArrayList<>();
        List<ConceptParam> targetParams = target.parameters();
        String[] coordExprs = {
            "(" + originX + " + (" + fpType + ")gx * " + scaleParam + ")",
            "(" + originY + " + (" + fpType + ")gy * " + scaleParam + ")",
            "(" + originZ + " + (" + fpType + ")gz * " + scaleParam + ")"
        };

        if (targetParams.size() == 2 && targetParams.get(1).type() == ConceptType.I64) {
            String p0Cast = targetParams.get(0).type().isInteger()
                    ? "(int64_t)" + coordExprs[0]
                    : coordExprs[0];
            callArgs.add(p0Cast);
            callArgs.add(validateIdentifier(targetParams.get(1).name(), "targetParam"));
        } else {
            for (int i = 0; i < targetParams.size(); i++) {
                ConceptParam tp = targetParams.get(i);
                if (i < 3) {
                    String gridVar = i == 0 ? "gx" : i == 1 ? "gy" : "gz";
                    String originVar = i == 0 ? originX : i == 1 ? originY : originZ;
                    if (tp.type() == ConceptType.I64) {
                        callArgs.add("((int64_t)" + gridVar + " + (int64_t)" + originVar + ")");
                    } else if (tp.type() == ConceptType.I32) {
                        callArgs.add("gl_i32_add(" + gridVar + ", (int32_t)" + originVar + ")");
                    } else {
                        callArgs.add(coordExprs[i]);
                    }
                } else {
                    callArgs.add(validateIdentifier(tp.name(), "targetParam"));
                }
            }
        }

        sb.append("                ")
                .append(outParam)
                .append("[row_base + (size_t)gx] = ")
                .append(targetName)
                .append('(')
                .append(String.join(", ", callArgs))
                .append(");\n");
        sb.append("            }\n");
        sb.append("        }\n");
        sb.append("    }\n");
        sb.append("    return 0;\n");
        sb.append("}\n");
    }

    private static void emitStatements(
            StringBuilder sb,
            List<ConceptStmt> stmts,
            EmitOptions options,
            Map<String, String> lutAliasBySymbol,
            Set<String> declared,
            int indentLevel,
            boolean dynamicSeed) {
        String indent = "    ".repeat(indentLevel);
        for (ConceptStmt stmt : stmts) {
            if (stmt instanceof ConceptStmt.VarDecl decl) {
                String varName = validateIdentifier(decl.name(), "varDecl.name");
                if (declared.add(varName)) {
                    sb.append(indent)
                            .append(mapType(decl.type(), options))
                            .append(' ')
                            .append(varName);
                    if (decl.initializer() != null) {
                        sb.append(" = ").append(emitExpr(decl.initializer(), options, lutAliasBySymbol, dynamicSeed));
                    }
                    sb.append(";\n");
                } else if (decl.initializer() != null) {
                    sb.append(indent)
                            .append(varName)
                            .append(" = ")
                            .append(emitExpr(decl.initializer(), options, lutAliasBySymbol, dynamicSeed))
                            .append(";\n");
                }
            } else if (stmt instanceof ConceptStmt.Assign assign) {
                String varName = validateIdentifier(assign.name(), "assign.name");
                sb.append(indent)
                        .append(varName)
                        .append(" = ")
                        .append(emitExpr(assign.value(), options, lutAliasBySymbol, dynamicSeed))
                        .append(";\n");
            } else if (stmt instanceof ConceptStmt.If ifStmt) {
                sb.append(indent)
                        .append("if (")
                        .append(emitExpr(ifStmt.condition(), options, lutAliasBySymbol, dynamicSeed))
                        .append(") {\n");
                emitStatements(sb, ifStmt.thenBody(), options, lutAliasBySymbol, declared, indentLevel + 1, dynamicSeed);
                if (!ifStmt.elseBody().isEmpty()) {
                    sb.append(indent).append("} else {\n");
                    emitStatements(sb, ifStmt.elseBody(), options, lutAliasBySymbol, declared, indentLevel + 1, dynamicSeed);
                }
                sb.append(indent).append("}\n");
            } else if (stmt instanceof ConceptStmt.While whileStmt) {
                sb.append(indent)
                        .append("while (")
                        .append(emitExpr(whileStmt.condition(), options, lutAliasBySymbol, dynamicSeed))
                        .append(") {\n");
                emitStatements(sb, whileStmt.body(), options, lutAliasBySymbol, declared, indentLevel + 1, dynamicSeed);
                sb.append(indent).append("}\n");
            } else if (stmt instanceof ConceptStmt.Return ret) {
                sb.append(indent).append("return");
                if (ret.value() != null) {
                    sb.append(' ').append(emitExpr(ret.value(), options, lutAliasBySymbol, dynamicSeed));
                }
                sb.append(";\n");
            } else if (stmt instanceof ConceptStmt.StoreBuffer3D store) {
                String buf = validateIdentifier(store.bufferName(), "store.bufferName");
                sb.append(indent)
                        .append(buf)
                        .append("[(size_t)(")
                        .append(emitExpr(store.linearIndex(), options, lutAliasBySymbol, dynamicSeed))
                        .append(")] = ")
                        .append(emitExpr(store.value(), options, lutAliasBySymbol, dynamicSeed))
                        .append(";\n");
            }
        }
    }

    private static String emitExpr(
            ConceptExpr expr,
            EmitOptions options,
            Map<String, String> lutAliasBySymbol,
            boolean dynamicSeed) {
        if (expr instanceof ConceptExpr.Var v) {
            return validateIdentifier(v.name(), "var.name");
        }
        if (expr instanceof ConceptExpr.IntConst c) {
            return formatInt(c.value());
        }
        if (expr instanceof ConceptExpr.LongConst c) {
            return formatLong(c.value());
        }
        if (expr instanceof ConceptExpr.FloatConst c) {
            return formatFloat(c.value());
        }
        if (expr instanceof ConceptExpr.DoubleConst c) {
            if (useFp32(options)) {
                return formatFloat((float) c.value());
            }
            return formatDouble(c.value());
        }
        if (expr instanceof ConceptExpr.BoolConst c) {
            return c.value() ? "true" : "false";
        }
        if (expr instanceof ConceptExpr.UnaryOp u) {
            String operand = emitExpr(u.operand(), options, lutAliasBySymbol, dynamicSeed);
            if (u.op() == UnaryOperator.NEG) {
                if (u.type() == ConceptType.I32) {
                    return "gl_i32_neg(" + operand + ")";
                }
                if (u.type() == ConceptType.I64) {
                    return "gl_i64_neg(" + operand + ")";
                }
            }
            return "(" + u.op().symbol() + operand + ")";
        }
        if (expr instanceof ConceptExpr.Cast cast) {
            return "((" + mapType(cast.targetType(), options) + ")("
                    + emitExpr(cast.operand(), options, lutAliasBySymbol, dynamicSeed) + "))";
        }
        if (expr instanceof ConceptExpr.Ternary tern) {
            return "((" + emitExpr(tern.condition(), options, lutAliasBySymbol, dynamicSeed) + ") ? ("
                    + emitExpr(tern.thenExpr(), options, lutAliasBySymbol, dynamicSeed) + ") : ("
                    + emitExpr(tern.elseExpr(), options, lutAliasBySymbol, dynamicSeed) + "))";
        }
        if (expr instanceof ConceptExpr.LutLoad load) {
            String sym = validateIdentifier(load.lutSymbol(), "lutLoad.lutSymbol");
            String resolved = lutAliasBySymbol.getOrDefault(sym, sym);
            return resolved + "[(size_t)(" + emitExpr(load.index(), options, lutAliasBySymbol, dynamicSeed) + ")]";
        }
        if (expr instanceof ConceptExpr.MathIntrinsic math) {
            List<String> args = new ArrayList<>(math.arguments().size());
            for (ConceptExpr a : math.arguments()) {
                args.add(emitExpr(a, options, lutAliasBySymbol, dynamicSeed));
            }
            boolean isF32 = math.type() == ConceptType.F32
                    || (math.type() == ConceptType.F64 && useFp32(options));
            return switch (math.kind()) {
                case FLOOR -> (isF32 ? "floorf(" : "floor(") + args.get(0) + ")";
                case CEIL -> (isF32 ? "ceilf(" : "ceil(") + args.get(0) + ")";
                case ROUND -> (isF32 ? "roundf(" : "round(") + args.get(0) + ")";
                case SQRT -> (isF32 ? "sqrtf(" : "sqrt(") + args.get(0) + ")";
                case ABS -> {
                    if (math.type().isFloatingPoint()) {
                        yield (isF32 ? "fabsf(" : "fabs(") + args.get(0) + ")";
                    }
                    yield math.type() == ConceptType.I64
                            ? "gl_i64_abs(" + args.get(0) + ")"
                            : "gl_i32_abs(" + args.get(0) + ")";
                }
                case SIN -> (isF32 ? "sinf(" : "sin(") + args.get(0) + ")";
                case COS -> (isF32 ? "cosf(" : "cos(") + args.get(0) + ")";
                case TAN -> (isF32 ? "tanf(" : "tan(") + args.get(0) + ")";
                case ATAN2 -> (isF32 ? "atan2f(" : "atan2(") + args.get(0) + ", " + args.get(1) + ")";
                case EXP -> (isF32 ? "expf(" : "exp(") + args.get(0) + ")";
                case LOG -> (isF32 ? "logf(" : "log(") + args.get(0) + ")";
                case POW -> (isF32 ? "powf(" : "pow(") + args.get(0) + ", " + args.get(1) + ")";
                case MIN -> {
                    if (math.type().isFloatingPoint()) {
                        yield (isF32 ? "fminf(" : "fmin(") + args.get(0) + ", " + args.get(1) + ")";
                    }
                    yield "((" + args.get(0) + ") < (" + args.get(1) + ") ? (" + args.get(0) + ") : (" + args.get(1) + "))";
                }
                case MAX -> {
                    if (math.type().isFloatingPoint()) {
                        yield (isF32 ? "fmaxf(" : "fmax(") + args.get(0) + ", " + args.get(1) + ")";
                    }
                    yield "((" + args.get(0) + ") > (" + args.get(1) + ") ? (" + args.get(0) + ") : (" + args.get(1) + "))";
                }
                case FMA -> (isF32 ? "fmaf(" : "fma(") + args.get(0) + ", " + args.get(1) + ", " + args.get(2) + ")";
                case IS_FINITE -> "(isfinite(" + args.get(0) + ") != 0)";
                case IS_NAN -> "(isnan(" + args.get(0) + ") != 0)";
                case POPCOUNT -> "gl_popcount64((int64_t)(" + args.get(0) + "))";
                case CLZ -> "gl_clz64((int64_t)(" + args.get(0) + "))";
                case CTZ -> "gl_ctz64((int64_t)(" + args.get(0) + "))";
            };
        }
        if (expr instanceof ConceptExpr.Call call) {
            String methodName = validateIdentifier(call.methodName(), "call.methodName");
            List<String> args = new ArrayList<>(call.arguments().size() + (dynamicSeed ? 2 : 0));
            for (ConceptExpr a : call.arguments()) {
                args.add(emitExpr(a, options, lutAliasBySymbol, dynamicSeed));
            }
            if (dynamicSeed) {
                args.add(DYN_SEED_ARGS);
            }
            return methodName + "(" + String.join(", ", args) + ")";
        }
        if (expr instanceof ConceptExpr.BinaryOp bin) {
            String l = emitExpr(bin.left(), options, lutAliasBySymbol, dynamicSeed);
            String r = emitExpr(bin.right(), options, lutAliasBySymbol, dynamicSeed);
            if (bin.op() == BinaryOperator.USHR) {
                return bin.type() == ConceptType.I64
                        ? "gl_i64_ushr((int64_t)(" + l + "), (int64_t)(" + r + "))"
                        : "gl_i32_ushr((int32_t)(" + l + "), (int32_t)(" + r + "))";
            }
            if (bin.op() == BinaryOperator.SHL) {
                return bin.type() == ConceptType.I64
                        ? "gl_i64_shl((int64_t)(" + l + "), (int64_t)(" + r + "))"
                        : "gl_i32_shl((int32_t)(" + l + "), (int32_t)(" + r + "))";
            }
            if (bin.op() == BinaryOperator.SHR) {
                return bin.type() == ConceptType.I64
                        ? "gl_i64_shr((int64_t)(" + l + "), (int64_t)(" + r + "))"
                        : "gl_i32_shr((int32_t)(" + l + "), (int32_t)(" + r + "))";
            }
            if (bin.type() == ConceptType.I32 || bin.type() == ConceptType.I64) {
                String pfx = bin.type() == ConceptType.I64 ? "gl_i64_" : "gl_i32_";
                String cType = mapType(bin.type(), options);
                String lhs = bin.left().type() == bin.type() ? l : "((" + cType + ")(" + l + "))";
                String rhs = bin.right().type() == bin.type() ? r : "((" + cType + ")(" + r + "))";
                return switch (bin.op()) {
                    case ADD -> pfx + "add(" + lhs + ", " + rhs + ")";
                    case SUB -> pfx + "sub(" + lhs + ", " + rhs + ")";
                    case MUL -> pfx + "mul(" + lhs + ", " + rhs + ")";
                    default -> "(" + lhs + " " + bin.op().symbol() + " " + rhs + ")";
                };
            }
            if (bin.op() == BinaryOperator.REM && bin.type().isFloatingPoint()) {
                boolean isF32 = bin.type() == ConceptType.F32 || useFp32(options);
                return (isF32 ? "gl_fmodf(" : "gl_fmod(") + l + ", " + r + ")";
            }
            return "(" + l + " " + bin.op().symbol() + " " + r + ")";
        }
        throw new IllegalStateException("Unsupported ConceptExpr in CpuSimdCBackendEmitter: " + expr.getClass().getSimpleName());
    }

    private static boolean useFp32(EmitOptions options) {
        return options.fpPrecision() == FloatingPointPrecision.DOWNCAST_FP32
                || options.gpuExactArithmeticMode() == GpuExactArithmeticMode.DOWNCAST_FP32
                || options.gpuExactArithmeticMode() == GpuExactArithmeticMode.INT64_Q32_FP32;
    }

    private static String mapType(ConceptType type, EmitOptions options) {
        return switch (type) {
            case VOID -> "void";
            case BOOL -> "bool";
            case I32 -> "int32_t";
            case I64 -> "int64_t";
            case F32 -> "float";
            case F64 -> useFp32(options) ? "float" : "double";
            case I32_ARRAY, GLOBAL_BUFFER_I32 -> "int32_t*";
            case I64_ARRAY -> "int64_t*";
            case F64_ARRAY, GLOBAL_BUFFER_F64 -> useFp32(options) ? "float*" : "double*";
            case GLOBAL_BUFFER_F32 -> "float*";
        };
    }

    private static String formatInt(int value) {
        if (value == Integer.MIN_VALUE) {
            return "INT32_MIN";
        }
        return value < 0 ? "(" + value + ")" : Integer.toString(value);
    }

    private static String formatLong(long value) {
        if (value == Long.MIN_VALUE) {
            return "INT64_MIN";
        }
        return value < 0L ? "(" + value + "LL)" : value + "LL";
    }

    private static String formatDouble(double value) {
        if (Double.isNaN(value)) {
            return "NAN";
        }
        if (Double.isInfinite(value)) {
            return value > 0 ? "INFINITY" : "(-INFINITY)";
        }
        String s = Double.toString(value);
        if (!s.contains(".") && !s.contains("E") && !s.contains("e")) {
            s += ".0";
        }
        return s;
    }

    private static String formatFloat(float value) {
        if (Float.isNaN(value)) {
            return "NAN";
        }
        if (Float.isInfinite(value)) {
            return value > 0 ? "INFINITY" : "(-INFINITY)";
        }
        String s = String.format(Locale.ROOT, "%.9g", value);
        if (!s.contains(".") && !s.contains("E") && !s.contains("e")) {
            s += ".0";
        }
        return s + "f";
    }

    // -------------------------------------------------------------------------
    // 8-Wide AVX2 SIMD Vectorization (goldleaf-ADR-029)
    // -------------------------------------------------------------------------

    private static Map<String, ConceptType> collectLutTypes(
            ConceptModule module,
            Map<String, String> lutAliasBySymbol,
            boolean dynamicSeed) {
        Map<String, ConceptType> types = new HashMap<>();
        for (ConceptLut lut : module.lookupTables()) {
            String sym = validateIdentifier(lut.symbolName(), "lut.symbolName");
            String resolved = lutAliasBySymbol.getOrDefault(sym, sym);
            types.put(sym, lut.elementType());
            types.put(resolved, lut.elementType());
        }
        if (dynamicSeed) {
            types.putIfAbsent(LUT_PERLIN_PADJ, ConceptType.I32);
            types.putIfAbsent(LUT_PERLIN_ORIGINS, ConceptType.F64);
        }
        return types;
    }

    private static Set<String> computeVectorizableHelpers(
            List<ConceptFunction> helpers,
            Map<String, ConceptType> lutTypeBySymbol,
            EmitOptions options) {
        Set<String> vec8 = new HashSet<>();
        boolean changed = true;
        while (changed) {
            changed = false;
            for (ConceptFunction fn : helpers) {
                if (!vec8.contains(fn.name()) && canVectorizeFunction8(fn, vec8, lutTypeBySymbol, options)) {
                    vec8.add(fn.name());
                    changed = true;
                }
            }
        }
        return vec8;
    }

    private static boolean canVectorizeFunction8(
            ConceptFunction fn,
            Set<String> vec8Helpers,
            Map<String, ConceptType> lutTypeBySymbol,
            EmitOptions options) {
        if (fn.returnType() != ConceptType.VOID && !isVec8ScalarType(fn.returnType())) {
            return false;
        }
        for (ConceptParam p : fn.parameters()) {
            if (!isVec8ScalarType(p.type())) {
                return false;
            }
        }
        return canVectorizeStmts8(fn.body(), fn.localTypes(), vec8Helpers, lutTypeBySymbol, options);
    }

    private static boolean canVectorizeStmts8(
            List<ConceptStmt> stmts,
            Map<String, ConceptType> localTypes,
            Set<String> vec8Helpers,
            Map<String, ConceptType> lutTypeBySymbol,
            EmitOptions options) {
        if (localTypes != null) {
            for (ConceptType t : localTypes.values()) {
                if (!isVec8ScalarType(t)) {
                    return false;
                }
            }
        }
        for (ConceptStmt stmt : stmts) {
            if (stmt instanceof ConceptStmt.VarDecl decl) {
                if (!isVec8ScalarType(decl.type())) {
                    return false;
                }
                if (decl.initializer() != null && !canVectorizeExpr8(decl.initializer(), vec8Helpers, lutTypeBySymbol, options)) {
                    return false;
                }
            } else if (stmt instanceof ConceptStmt.Assign assign) {
                if (!isVec8ScalarType(assign.type())
                        || !canVectorizeExpr8(assign.value(), vec8Helpers, lutTypeBySymbol, options)) {
                    return false;
                }
            } else if (stmt instanceof ConceptStmt.If ifStmt) {
                if (!canVectorizeExpr8(ifStmt.condition(), vec8Helpers, lutTypeBySymbol, options)
                        || !canVectorizeStmts8(ifStmt.thenBody(), null, vec8Helpers, lutTypeBySymbol, options)
                        || !canVectorizeStmts8(ifStmt.elseBody(), null, vec8Helpers, lutTypeBySymbol, options)) {
                    return false;
                }
                if (containsReturn(ifStmt)) {
                    return false;
                }
            } else if (stmt instanceof ConceptStmt.While || stmt instanceof ConceptStmt.StoreBuffer3D) {
                return false;
            } else if (stmt instanceof ConceptStmt.Return ret) {
                if (ret.value() != null && !canVectorizeExpr8(ret.value(), vec8Helpers, lutTypeBySymbol, options)) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean canVectorizeExpr8(
            ConceptExpr expr,
            Set<String> vec8Helpers,
            Map<String, ConceptType> lutTypeBySymbol,
            EmitOptions options) {
        if (!isVec8ScalarType(expr.type())) {
            return false;
        }
        if (expr instanceof ConceptExpr.Var
                || expr instanceof ConceptExpr.IntConst
                || expr instanceof ConceptExpr.FloatConst
                || expr instanceof ConceptExpr.DoubleConst
                || expr instanceof ConceptExpr.BoolConst) {
            return true;
        }
        if (expr instanceof ConceptExpr.LongConst) {
            return false;
        }
        if (expr instanceof ConceptExpr.UnaryOp u) {
            return canVectorizeExpr8(u.operand(), vec8Helpers, lutTypeBySymbol, options);
        }
        if (expr instanceof ConceptExpr.Cast c) {
            return isVec8ScalarType(c.targetType())
                    && canVectorizeExpr8(c.operand(), vec8Helpers, lutTypeBySymbol, options);
        }
        if (expr instanceof ConceptExpr.Ternary t) {
            return canVectorizeExpr8(t.condition(), vec8Helpers, lutTypeBySymbol, options)
                    && canVectorizeExpr8(t.thenExpr(), vec8Helpers, lutTypeBySymbol, options)
                    && canVectorizeExpr8(t.elseExpr(), vec8Helpers, lutTypeBySymbol, options);
        }
        if (expr instanceof ConceptExpr.LutLoad load) {
            ConceptType lutType = lutTypeBySymbol.get(load.lutSymbol());
            return lutType != null
                    && (lutType == ConceptType.I32 || lutType == ConceptType.F32 || lutType == ConceptType.F64)
                    && canVectorizeExpr8(load.index(), vec8Helpers, lutTypeBySymbol, options);
        }
        if (expr instanceof ConceptExpr.MathIntrinsic m) {
            for (ConceptExpr a : m.arguments()) {
                if (!canVectorizeExpr8(a, vec8Helpers, lutTypeBySymbol, options)) {
                    return false;
                }
            }
            return switch (m.kind()) {
                case FLOOR, CEIL, ROUND, SQRT, ABS, MIN, MAX, FMA, POW, IS_FINITE, IS_NAN -> true;
                default -> false;
            };
        }
        if (expr instanceof ConceptExpr.Call call) {
            if (!vec8Helpers.contains(call.methodName())) {
                return false;
            }
            for (ConceptExpr a : call.arguments()) {
                if (!canVectorizeExpr8(a, vec8Helpers, lutTypeBySymbol, options)) {
                    return false;
                }
            }
            return true;
        }
        if (expr instanceof ConceptExpr.BinaryOp b) {
            if (!canVectorizeExpr8(b.left(), vec8Helpers, lutTypeBySymbol, options)
                    || !canVectorizeExpr8(b.right(), vec8Helpers, lutTypeBySymbol, options)) {
                return false;
            }
            if (b.op() == BinaryOperator.REM) {
                return false;
            }
            if (b.op() == BinaryOperator.DIV && b.type() == ConceptType.I32) {
                return false;
            }
            return true;
        }
        return false;
    }

    private static boolean isVec8ScalarType(ConceptType type) {
        return type == ConceptType.BOOL
                || type == ConceptType.I32
                || type == ConceptType.F32
                || type == ConceptType.F64;
    }

    private static String mapVec8Type(ConceptType type, EmitOptions options) {
        return switch (type) {
            case VOID -> "void";
            case BOOL, I32 -> "__m256i";
            case F32 -> "__m256";
            case F64 -> useFp32(options) ? "__m256" : "gl_f64x8";
            default -> throw new IllegalStateException("Unsupported vec8 type: " + type);
        };
    }

    private static String vec8ZeroLiteral(ConceptType type, EmitOptions options) {
        return switch (type) {
            case BOOL, I32 -> "_mm256_setzero_si256()";
            case F32 -> "_mm256_setzero_ps()";
            case F64 -> useFp32(options) ? "_mm256_setzero_ps()" : "gl_f64x8_zero()";
            default -> throw new IllegalStateException("Unsupported vec8 zero type: " + type);
        };
    }

    private static String broadcastScalarToVec8(String scalarExpr, ConceptType type, EmitOptions options) {
        return switch (type) {
            case BOOL -> "_mm256_set1_epi32((" + scalarExpr + ") ? -1 : 0)";
            case I32 -> "_mm256_set1_epi32(" + scalarExpr + ")";
            case F32 -> "_mm256_set1_ps(" + scalarExpr + ")";
            case F64 -> useFp32(options)
                    ? "_mm256_set1_ps(" + scalarExpr + ")"
                    : "gl_f64x8_set1(" + scalarExpr + ")";
            default -> throw new IllegalStateException("Unsupported vec8 broadcast type: " + type);
        };
    }

    private static String vec8BlendExpr(
            String falseVal,
            String trueVal,
            String maskExpr,
            ConceptType type,
            EmitOptions options) {
        return switch (type) {
            case BOOL, I32 -> "_mm256_blendv_epi8(" + falseVal + ", " + trueVal + ", " + maskExpr + ")";
            case F32 -> "_mm256_blendv_ps(" + falseVal + ", " + trueVal + ", _mm256_castsi256_ps(" + maskExpr + "))";
            case F64 -> useFp32(options)
                    ? "_mm256_blendv_ps(" + falseVal + ", " + trueVal + ", _mm256_castsi256_ps(" + maskExpr + "))"
                    : "gl_f64x8_blendv(" + falseVal + ", " + trueVal + ", " + maskExpr + ")";
            default -> throw new IllegalStateException("Unsupported vec8 blend type: " + type);
        };
    }

    private static void emitAvx2Preamble(StringBuilder sb) {
        sb.append("#if defined(__AVX2__)\n")
                .append("#define GL_HAS_VEC8 1\n")
                .append("#include <immintrin.h>\n\n")
                .append("#if defined(__FMA__)\n")
                .append("#define GL_FMADD_PS(a, b, c) _mm256_fmadd_ps((a), (b), (c))\n")
                .append("#define GL_FMADD_PD(a, b, c) _mm256_fmadd_pd((a), (b), (c))\n")
                .append("#define GL_FMADD_PD512(a, b, c) _mm512_fmadd_pd((a), (b), (c))\n")
                .append("#else\n")
                .append("#define GL_FMADD_PS(a, b, c) _mm256_add_ps(_mm256_mul_ps((a), (b)), (c))\n")
                .append("#define GL_FMADD_PD(a, b, c) _mm256_add_pd(_mm256_mul_pd((a), (b)), (c))\n")
                .append("#define GL_FMADD_PD512(a, b, c) _mm512_add_pd(_mm512_mul_pd((a), (b)), (c))\n")
                .append("#endif\n\n")
                .append("#if defined(__AVX512F__) && defined(__AVX512VL__) && defined(__AVX512DQ__)\n")
                .append("typedef __m512d gl_f64x8;\n\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_zero(void) { return _mm512_setzero_pd(); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_set1(double v) { return _mm512_set1_pd(v); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_add(gl_f64x8 a, gl_f64x8 b) { return _mm512_add_pd(a, b); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_sub(gl_f64x8 a, gl_f64x8 b) { return _mm512_sub_pd(a, b); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_mul(gl_f64x8 a, gl_f64x8 b) { return _mm512_mul_pd(a, b); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_div(gl_f64x8 a, gl_f64x8 b) { return _mm512_div_pd(a, b); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_neg(gl_f64x8 a) { return _mm512_xor_pd(a, _mm512_set1_pd(-0.0)); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_abs(gl_f64x8 a) { return _mm512_andnot_pd(_mm512_set1_pd(-0.0), a); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_floor(gl_f64x8 a) { return _mm512_roundscale_pd(a, _MM_FROUND_TO_NEG_INF | _MM_FROUND_NO_EXC); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_ceil(gl_f64x8 a) { return _mm512_roundscale_pd(a, _MM_FROUND_TO_POS_INF | _MM_FROUND_NO_EXC); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_round(gl_f64x8 a) { return _mm512_roundscale_pd(a, _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_sqrt(gl_f64x8 a) { return _mm512_sqrt_pd(a); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_min(gl_f64x8 a, gl_f64x8 b) { return _mm512_min_pd(a, b); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_max(gl_f64x8 a, gl_f64x8 b) { return _mm512_max_pd(a, b); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_fmadd(gl_f64x8 a, gl_f64x8 b, gl_f64x8 c) { return GL_FMADD_PD512(a, b, c); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_from_i32x8(__m256i v) { return _mm512_cvtepi32_pd(v); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_from_f32x8(__m256 v) { return _mm512_cvtps_pd(v); }\n")
                .append("GL_INLINE __m256 gl_f64x8_to_f32x8(gl_f64x8 v) { return _mm512_cvtpd_ps(v); }\n")
                .append("GL_INLINE __m256i gl_f64x8_to_i32x8(gl_f64x8 v) { return _mm512_cvttpd_epi32(v); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_eq(gl_f64x8 a, gl_f64x8 b) { return _mm256_movm_epi32(_mm512_cmp_pd_mask(a, b, _CMP_EQ_OQ)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_ne(gl_f64x8 a, gl_f64x8 b) { return _mm256_movm_epi32(_mm512_cmp_pd_mask(a, b, _CMP_NEQ_UQ)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_lt(gl_f64x8 a, gl_f64x8 b) { return _mm256_movm_epi32(_mm512_cmp_pd_mask(a, b, _CMP_LT_OQ)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_le(gl_f64x8 a, gl_f64x8 b) { return _mm256_movm_epi32(_mm512_cmp_pd_mask(a, b, _CMP_LE_OQ)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_gt(gl_f64x8 a, gl_f64x8 b) { return _mm256_movm_epi32(_mm512_cmp_pd_mask(a, b, _CMP_GT_OQ)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_ge(gl_f64x8 a, gl_f64x8 b) { return _mm256_movm_epi32(_mm512_cmp_pd_mask(a, b, _CMP_GE_OQ)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_isnan(gl_f64x8 a) { return _mm256_movm_epi32(_mm512_cmp_pd_mask(a, a, _CMP_UNORD_Q)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_isfinite(gl_f64x8 a) { return _mm256_movm_epi32(_mm512_cmp_pd_mask(_mm512_sub_pd(a, a), _mm512_setzero_pd(), _CMP_EQ_OQ)); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_blendv(gl_f64x8 a, gl_f64x8 b, __m256i m) { return _mm512_mask_blend_pd(_mm256_movepi32_mask(m), a, b); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_gather(const double* base, __m256i idx) { return _mm512_i32gather_pd(idx, base, 8); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_pow(gl_f64x8 base, gl_f64x8 exp) {\n")
                .append("    _Alignas(64) double ba[8], ea[8], oa[8];\n")
                .append("    _mm512_store_pd(ba, base); _mm512_store_pd(ea, exp);\n")
                .append("    for (int i = 0; i < 8; ++i) { oa[i] = pow(ba[i], ea[i]); }\n")
                .append("    return _mm512_load_pd(oa);\n")
                .append("}\n")
                .append("#else\n")
                .append("typedef struct { __m256d lo; __m256d hi; } gl_f64x8;\n\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_zero(void) { gl_f64x8 r = { _mm256_setzero_pd(), _mm256_setzero_pd() }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_set1(double v) { __m256d s = _mm256_set1_pd(v); gl_f64x8 r = { s, s }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_add(gl_f64x8 a, gl_f64x8 b) { gl_f64x8 r = { _mm256_add_pd(a.lo, b.lo), _mm256_add_pd(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_sub(gl_f64x8 a, gl_f64x8 b) { gl_f64x8 r = { _mm256_sub_pd(a.lo, b.lo), _mm256_sub_pd(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_mul(gl_f64x8 a, gl_f64x8 b) { gl_f64x8 r = { _mm256_mul_pd(a.lo, b.lo), _mm256_mul_pd(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_div(gl_f64x8 a, gl_f64x8 b) { gl_f64x8 r = { _mm256_div_pd(a.lo, b.lo), _mm256_div_pd(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_neg(gl_f64x8 a) { __m256d s = _mm256_set1_pd(-0.0); gl_f64x8 r = { _mm256_xor_pd(a.lo, s), _mm256_xor_pd(a.hi, s) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_abs(gl_f64x8 a) { __m256d s = _mm256_set1_pd(-0.0); gl_f64x8 r = { _mm256_andnot_pd(s, a.lo), _mm256_andnot_pd(s, a.hi) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_floor(gl_f64x8 a) { gl_f64x8 r = { _mm256_floor_pd(a.lo), _mm256_floor_pd(a.hi) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_ceil(gl_f64x8 a) { gl_f64x8 r = { _mm256_ceil_pd(a.lo), _mm256_ceil_pd(a.hi) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_round(gl_f64x8 a) { gl_f64x8 r = { _mm256_round_pd(a.lo, _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC), _mm256_round_pd(a.hi, _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_sqrt(gl_f64x8 a) { gl_f64x8 r = { _mm256_sqrt_pd(a.lo), _mm256_sqrt_pd(a.hi) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_min(gl_f64x8 a, gl_f64x8 b) { gl_f64x8 r = { _mm256_min_pd(a.lo, b.lo), _mm256_min_pd(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_max(gl_f64x8 a, gl_f64x8 b) { gl_f64x8 r = { _mm256_max_pd(a.lo, b.lo), _mm256_max_pd(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_fmadd(gl_f64x8 a, gl_f64x8 b, gl_f64x8 c) { gl_f64x8 r = { GL_FMADD_PD(a.lo, b.lo, c.lo), GL_FMADD_PD(a.hi, b.hi, c.hi) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_from_i32x8(__m256i v) { gl_f64x8 r = { _mm256_cvtepi32_pd(_mm256_castsi256_si128(v)), _mm256_cvtepi32_pd(_mm256_extracti128_si256(v, 1)) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_from_f32x8(__m256 v) { gl_f64x8 r = { _mm256_cvtps_pd(_mm256_castps256_ps128(v)), _mm256_cvtps_pd(_mm256_extractf128_ps(v, 1)) }; return r; }\n")
                .append("GL_INLINE __m256 gl_f64x8_to_f32x8(gl_f64x8 v) { return _mm256_insertf128_ps(_mm256_castps128_ps256(_mm256_cvtpd_ps(v.lo)), _mm256_cvtpd_ps(v.hi), 1); }\n")
                .append("GL_INLINE __m256i gl_f64x8_to_i32x8(gl_f64x8 v) { return _mm256_inserti128_si256(_mm256_castsi128_si256(_mm256_cvttpd_epi32(v.lo)), _mm256_cvttpd_epi32(v.hi), 1); }\n")
                .append("GL_INLINE __m256i gl_pd_masks_to_i32x8(__m256d mlo, __m256d mhi) {\n")
                .append("    __m256 p = _mm256_shuffle_ps(_mm256_castpd_ps(mlo), _mm256_castpd_ps(mhi), _MM_SHUFFLE(2, 0, 2, 0));\n")
                .append("    return _mm256_permute4x64_epi64(_mm256_castps_si256(p), 0xD8);\n")
                .append("}\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_eq(gl_f64x8 a, gl_f64x8 b) { return gl_pd_masks_to_i32x8(_mm256_cmp_pd(a.lo, b.lo, _CMP_EQ_OQ), _mm256_cmp_pd(a.hi, b.hi, _CMP_EQ_OQ)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_ne(gl_f64x8 a, gl_f64x8 b) { return gl_pd_masks_to_i32x8(_mm256_cmp_pd(a.lo, b.lo, _CMP_NEQ_UQ), _mm256_cmp_pd(a.hi, b.hi, _CMP_NEQ_UQ)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_lt(gl_f64x8 a, gl_f64x8 b) { return gl_pd_masks_to_i32x8(_mm256_cmp_pd(a.lo, b.lo, _CMP_LT_OQ), _mm256_cmp_pd(a.hi, b.hi, _CMP_LT_OQ)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_le(gl_f64x8 a, gl_f64x8 b) { return gl_pd_masks_to_i32x8(_mm256_cmp_pd(a.lo, b.lo, _CMP_LE_OQ), _mm256_cmp_pd(a.hi, b.hi, _CMP_LE_OQ)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_gt(gl_f64x8 a, gl_f64x8 b) { return gl_pd_masks_to_i32x8(_mm256_cmp_pd(a.lo, b.lo, _CMP_GT_OQ), _mm256_cmp_pd(a.hi, b.hi, _CMP_GT_OQ)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_ge(gl_f64x8 a, gl_f64x8 b) { return gl_pd_masks_to_i32x8(_mm256_cmp_pd(a.lo, b.lo, _CMP_GE_OQ), _mm256_cmp_pd(a.hi, b.hi, _CMP_GE_OQ)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_isnan(gl_f64x8 a) { return gl_pd_masks_to_i32x8(_mm256_cmp_pd(a.lo, a.lo, _CMP_UNORD_Q), _mm256_cmp_pd(a.hi, a.hi, _CMP_UNORD_Q)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_isfinite(gl_f64x8 a) { __m256d z = _mm256_setzero_pd(); return gl_pd_masks_to_i32x8(_mm256_cmp_pd(_mm256_sub_pd(a.lo, a.lo), z, _CMP_EQ_OQ), _mm256_cmp_pd(_mm256_sub_pd(a.hi, a.hi), z, _CMP_EQ_OQ)); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_blendv(gl_f64x8 a, gl_f64x8 b, __m256i m) {\n")
                .append("    __m256d mlo = _mm256_castsi256_pd(_mm256_cvtepi32_epi64(_mm256_castsi256_si128(m)));\n")
                .append("    __m256d mhi = _mm256_castsi256_pd(_mm256_cvtepi32_epi64(_mm256_extracti128_si256(m, 1)));\n")
                .append("    gl_f64x8 r = { _mm256_blendv_pd(a.lo, b.lo, mlo), _mm256_blendv_pd(a.hi, b.hi, mhi) };\n")
                .append("    return r;\n")
                .append("}\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_gather(const double* base, __m256i idx) {\n")
                .append("    gl_f64x8 r = { _mm256_i32gather_pd(base, _mm256_castsi256_si128(idx), 8), _mm256_i32gather_pd(base, _mm256_extracti128_si256(idx, 1), 8) };\n")
                .append("    return r;\n")
                .append("}\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_pow(gl_f64x8 base, gl_f64x8 exp) {\n")
                .append("    _Alignas(32) double ba[8], ea[8], oa[8];\n")
                .append("    _mm256_store_pd(ba, base.lo); _mm256_store_pd(ba + 4, base.hi);\n")
                .append("    _mm256_store_pd(ea, exp.lo); _mm256_store_pd(ea + 4, exp.hi);\n")
                .append("    for (int i = 0; i < 8; ++i) { oa[i] = pow(ba[i], ea[i]); }\n")
                .append("    gl_f64x8 r = { _mm256_load_pd(oa), _mm256_load_pd(oa + 4) };\n")
                .append("    return r;\n")
                .append("}\n")
                .append("#endif\n")
                .append("GL_INLINE __m256 gl_f32x8_neg(__m256 a) { return _mm256_xor_ps(a, _mm256_set1_ps(-0.0f)); }\n")
                .append("GL_INLINE __m256 gl_f32x8_abs(__m256 a) { return _mm256_andnot_ps(_mm256_set1_ps(-0.0f), a); }\n")
                .append("GL_INLINE __m256 gl_f32x8_pow(__m256 base, __m256 exp) {\n")
                .append("    _Alignas(32) float ba[8], ea[8], oa[8];\n")
                .append("    _mm256_store_ps(ba, base); _mm256_store_ps(ea, exp);\n")
                .append("    for (int i = 0; i < 8; ++i) { oa[i] = powf(ba[i], ea[i]); }\n")
                .append("    return _mm256_load_ps(oa);\n")
                .append("}\n")
                .append("GL_INLINE __m256i gl_i32x8_neg(__m256i a) { return _mm256_sub_epi32(_mm256_setzero_si256(), a); }\n")
                .append("GL_INLINE __m256i gl_i32x8_shl(__m256i a, __m256i b) { return _mm256_sllv_epi32(a, _mm256_and_si256(b, _mm256_set1_epi32(31))); }\n")
                .append("GL_INLINE __m256i gl_i32x8_shr(__m256i a, __m256i b) { return _mm256_srav_epi32(a, _mm256_and_si256(b, _mm256_set1_epi32(31))); }\n")
                .append("GL_INLINE __m256i gl_i32x8_ushr(__m256i a, __m256i b) { return _mm256_srlv_epi32(a, _mm256_and_si256(b, _mm256_set1_epi32(31))); }\n")
                .append("GL_INLINE __m256i gl_i32x8_cmp_ne(__m256i a, __m256i b) { return _mm256_xor_si256(_mm256_cmpeq_epi32(a, b), _mm256_set1_epi32(-1)); }\n")
                .append("GL_INLINE __m256i gl_i32x8_cmp_ge(__m256i a, __m256i b) { return _mm256_xor_si256(_mm256_cmpgt_epi32(b, a), _mm256_set1_epi32(-1)); }\n")
                .append("GL_INLINE __m256i gl_i32x8_cmp_le(__m256i a, __m256i b) { return _mm256_xor_si256(_mm256_cmpgt_epi32(a, b), _mm256_set1_epi32(-1)); }\n")
                .append("#elif (defined(__aarch64__) || defined(_M_ARM64)) && (defined(__ARM_NEON) || defined(_M_ARM64)) && !defined(GL_FORCE_SCALAR)\n")
                .append("#define GL_HAS_VEC8 1\n")
                .append("#include <arm_neon.h>\n\n")
                .append("typedef struct { int32x4_t lo; int32x4_t hi; } gl_neon_i32x8;\n")
                .append("typedef struct { float32x4_t lo; float32x4_t hi; } gl_neon_f32x8;\n")
                .append("typedef struct { float64x2_t v0; float64x2_t v1; float64x2_t v2; float64x2_t v3; } gl_f64x8;\n")
                .append("#define __m256i gl_neon_i32x8\n")
                .append("#define __m256 gl_neon_f32x8\n")
                .append("#define _MM_FROUND_TO_NEAREST_INT 0\n")
                .append("#define _MM_FROUND_NO_EXC 0\n")
                .append("#define _CMP_EQ_OQ 0\n")
                .append("#define _CMP_NEQ_UQ 1\n")
                .append("#define _CMP_LT_OQ 2\n")
                .append("#define _CMP_LE_OQ 3\n")
                .append("#define _CMP_GT_OQ 4\n")
                .append("#define _CMP_GE_OQ 5\n")
                .append("#define _CMP_UNORD_Q 6\n\n")
                .append("GL_INLINE __m256i _mm256_setzero_si256(void) { int32x4_t z = vdupq_n_s32(0); __m256i r = { z, z }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_set1_epi32(int32_t v) { int32x4_t s = vdupq_n_s32(v); __m256i r = { s, s }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_setr_epi32(int32_t a0, int32_t a1, int32_t a2, int32_t a3, int32_t a4, int32_t a5, int32_t a6, int32_t a7) {\n")
                .append("    int32_t t0[4] = { a0, a1, a2, a3 }; int32_t t1[4] = { a4, a5, a6, a7 };\n")
                .append("    __m256i r = { vld1q_s32(t0), vld1q_s32(t1) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256i _mm256_loadu_si256(const __m256i* p) { const int32_t* q = (const int32_t*)p; __m256i r = { vld1q_s32(q), vld1q_s32(q + 4) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_add_epi32(__m256i a, __m256i b) { __m256i r = { vaddq_s32(a.lo, b.lo), vaddq_s32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_sub_epi32(__m256i a, __m256i b) { __m256i r = { vsubq_s32(a.lo, b.lo), vsubq_s32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_mullo_epi32(__m256i a, __m256i b) { __m256i r = { vmulq_s32(a.lo, b.lo), vmulq_s32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_abs_epi32(__m256i a) { __m256i r = { vabsq_s32(a.lo), vabsq_s32(a.hi) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_min_epi32(__m256i a, __m256i b) { __m256i r = { vminq_s32(a.lo, b.lo), vminq_s32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_max_epi32(__m256i a, __m256i b) { __m256i r = { vmaxq_s32(a.lo, b.lo), vmaxq_s32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_and_si256(__m256i a, __m256i b) { __m256i r = { vandq_s32(a.lo, b.lo), vandq_s32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_or_si256(__m256i a, __m256i b) { __m256i r = { vorrq_s32(a.lo, b.lo), vorrq_s32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_xor_si256(__m256i a, __m256i b) { __m256i r = { veorq_s32(a.lo, b.lo), veorq_s32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_cmpeq_epi32(__m256i a, __m256i b) { __m256i r = { vreinterpretq_s32_u32(vceqq_s32(a.lo, b.lo)), vreinterpretq_s32_u32(vceqq_s32(a.hi, b.hi)) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_cmpgt_epi32(__m256i a, __m256i b) { __m256i r = { vreinterpretq_s32_u32(vcgtq_s32(a.lo, b.lo)), vreinterpretq_s32_u32(vcgtq_s32(a.hi, b.hi)) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_blendv_epi8(__m256i a, __m256i b, __m256i m) {\n")
                .append("    uint32x4_t mlo = vreinterpretq_u32_s32(vshrq_n_s32(m.lo, 31));\n")
                .append("    uint32x4_t mhi = vreinterpretq_u32_s32(vshrq_n_s32(m.hi, 31));\n")
                .append("    __m256i r = { vbslq_s32(mlo, b.lo, a.lo), vbslq_s32(mhi, b.hi, a.hi) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256i _mm256_i32gather_epi32(const int32_t* base, __m256i idx, int scale) {\n")
                .append("    (void)scale; int32_t ia[8]; vst1q_s32(ia, idx.lo); vst1q_s32(ia + 4, idx.hi);\n")
                .append("    int32_t o0[4] = { base[ia[0]], base[ia[1]], base[ia[2]], base[ia[3]] };\n")
                .append("    int32_t o1[4] = { base[ia[4]], base[ia[5]], base[ia[6]], base[ia[7]] };\n")
                .append("    __m256i r = { vld1q_s32(o0), vld1q_s32(o1) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256 _mm256_setzero_ps(void) { float32x4_t z = vdupq_n_f32(0.0f); __m256 r = { z, z }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_set1_ps(float v) { float32x4_t s = vdupq_n_f32(v); __m256 r = { s, s }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_load_ps(const float* p) { __m256 r = { vld1q_f32(p), vld1q_f32(p + 4) }; return r; }\n")
                .append("GL_INLINE void _mm256_store_ps(float* p, __m256 v) { vst1q_f32(p, v.lo); vst1q_f32(p + 4, v.hi); }\n")
                .append("GL_INLINE void _mm256_storeu_ps(float* p, __m256 v) { vst1q_f32(p, v.lo); vst1q_f32(p + 4, v.hi); }\n")
                .append("GL_INLINE __m256 _mm256_add_ps(__m256 a, __m256 b) { __m256 r = { vaddq_f32(a.lo, b.lo), vaddq_f32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_sub_ps(__m256 a, __m256 b) { __m256 r = { vsubq_f32(a.lo, b.lo), vsubq_f32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_mul_ps(__m256 a, __m256 b) { __m256 r = { vmulq_f32(a.lo, b.lo), vmulq_f32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_div_ps(__m256 a, __m256 b) { __m256 r = { vdivq_f32(a.lo, b.lo), vdivq_f32(a.hi, b.hi) }; return r; }\n")
                .append("#define GL_FMADD_PS(a, b, c) _mm256_add_ps(_mm256_mul_ps((a), (b)), (c))\n")
                .append("GL_INLINE __m256 _mm256_floor_ps(__m256 a) { __m256 r = { vrndmq_f32(a.lo), vrndmq_f32(a.hi) }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_ceil_ps(__m256 a) { __m256 r = { vrndpq_f32(a.lo), vrndpq_f32(a.hi) }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_round_ps(__m256 a, int mode) { (void)mode; __m256 r = { vrndnq_f32(a.lo), vrndnq_f32(a.hi) }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_sqrt_ps(__m256 a) { __m256 r = { vsqrtq_f32(a.lo), vsqrtq_f32(a.hi) }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_min_ps(__m256 a, __m256 b) { __m256 r = { vminq_f32(a.lo, b.lo), vminq_f32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_max_ps(__m256 a, __m256 b) { __m256 r = { vmaxq_f32(a.lo, b.lo), vmaxq_f32(a.hi, b.hi) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_castps_si256(__m256 a) { __m256i r = { vreinterpretq_s32_f32(a.lo), vreinterpretq_s32_f32(a.hi) }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_castsi256_ps(__m256i a) { __m256 r = { vreinterpretq_f32_s32(a.lo), vreinterpretq_f32_s32(a.hi) }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_cvtepi32_ps(__m256i a) { __m256 r = { vcvtq_f32_s32(a.lo), vcvtq_f32_s32(a.hi) }; return r; }\n")
                .append("GL_INLINE __m256i _mm256_cvttps_epi32(__m256 a) { __m256i r = { vcvtq_s32_f32(a.lo), vcvtq_s32_f32(a.hi) }; return r; }\n")
                .append("GL_INLINE __m256 _mm256_blendv_ps(__m256 a, __m256 b, __m256 m) {\n")
                .append("    uint32x4_t mlo = vreinterpretq_u32_s32(vshrq_n_s32(vreinterpretq_s32_f32(m.lo), 31));\n")
                .append("    uint32x4_t mhi = vreinterpretq_u32_s32(vshrq_n_s32(vreinterpretq_s32_f32(m.hi), 31));\n")
                .append("    __m256 r = { vbslq_f32(mlo, b.lo, a.lo), vbslq_f32(mhi, b.hi, a.hi) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256 _mm256_cmp_ps(__m256 a, __m256 b, int pred) {\n")
                .append("    uint32x4_t mlo, mhi;\n")
                .append("    if (pred == _CMP_EQ_OQ) { mlo = vceqq_f32(a.lo, b.lo); mhi = vceqq_f32(a.hi, b.hi); }\n")
                .append("    else if (pred == _CMP_NEQ_UQ) { mlo = vmvnq_u32(vceqq_f32(a.lo, b.lo)); mhi = vmvnq_u32(vceqq_f32(a.hi, b.hi)); }\n")
                .append("    else if (pred == _CMP_LT_OQ) { mlo = vcltq_f32(a.lo, b.lo); mhi = vcltq_f32(a.hi, b.hi); }\n")
                .append("    else if (pred == _CMP_LE_OQ) { mlo = vcleq_f32(a.lo, b.lo); mhi = vcleq_f32(a.hi, b.hi); }\n")
                .append("    else if (pred == _CMP_GT_OQ) { mlo = vcgtq_f32(a.lo, b.lo); mhi = vcgtq_f32(a.hi, b.hi); }\n")
                .append("    else if (pred == _CMP_GE_OQ) { mlo = vcgeq_f32(a.lo, b.lo); mhi = vcgeq_f32(a.hi, b.hi); }\n")
                .append("    else { mlo = vmvnq_u32(vandq_u32(vceqq_f32(a.lo, a.lo), vceqq_f32(b.lo, b.lo))); mhi = vmvnq_u32(vandq_u32(vceqq_f32(a.hi, a.hi), vceqq_f32(b.hi, b.hi))); }\n")
                .append("    __m256 r = { vreinterpretq_f32_u32(mlo), vreinterpretq_f32_u32(mhi) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE int _mm256_movemask_ps(__m256 v) {\n")
                .append("    static const uint32_t w_arr[4] = { 1u, 2u, 4u, 8u };\n")
                .append("    const uint32x4_t w = vld1q_u32(w_arr);\n")
                .append("    const uint32x4_t mlo = vandq_u32(vreinterpretq_u32_s32(vshrq_n_s32(vreinterpretq_s32_f32(v.lo), 31)), w);\n")
                .append("    const uint32x4_t mhi = vandq_u32(vreinterpretq_u32_s32(vshrq_n_s32(vreinterpretq_s32_f32(v.hi), 31)), w);\n")
                .append("    return (int)(vaddvq_u32(mlo) | (vaddvq_u32(mhi) << 4));\n")
                .append("}\n")
                .append("GL_INLINE __m256 _mm256_i32gather_ps(const float* base, __m256i idx, int scale) {\n")
                .append("    (void)scale; int32_t ia[8]; vst1q_s32(ia, idx.lo); vst1q_s32(ia + 4, idx.hi);\n")
                .append("    float o0[4] = { base[ia[0]], base[ia[1]], base[ia[2]], base[ia[3]] };\n")
                .append("    float o1[4] = { base[ia[4]], base[ia[5]], base[ia[6]], base[ia[7]] };\n")
                .append("    __m256 r = { vld1q_f32(o0), vld1q_f32(o1) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_zero(void) { float64x2_t z = vdupq_n_f64(0.0); gl_f64x8 r = { z, z, z, z }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_set1(double v) { float64x2_t s = vdupq_n_f64(v); gl_f64x8 r = { s, s, s, s }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_add(gl_f64x8 a, gl_f64x8 b) { gl_f64x8 r = { vaddq_f64(a.v0, b.v0), vaddq_f64(a.v1, b.v1), vaddq_f64(a.v2, b.v2), vaddq_f64(a.v3, b.v3) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_sub(gl_f64x8 a, gl_f64x8 b) { gl_f64x8 r = { vsubq_f64(a.v0, b.v0), vsubq_f64(a.v1, b.v1), vsubq_f64(a.v2, b.v2), vsubq_f64(a.v3, b.v3) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_mul(gl_f64x8 a, gl_f64x8 b) { gl_f64x8 r = { vmulq_f64(a.v0, b.v0), vmulq_f64(a.v1, b.v1), vmulq_f64(a.v2, b.v2), vmulq_f64(a.v3, b.v3) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_div(gl_f64x8 a, gl_f64x8 b) { gl_f64x8 r = { vdivq_f64(a.v0, b.v0), vdivq_f64(a.v1, b.v1), vdivq_f64(a.v2, b.v2), vdivq_f64(a.v3, b.v3) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_neg(gl_f64x8 a) { gl_f64x8 r = { vnegq_f64(a.v0), vnegq_f64(a.v1), vnegq_f64(a.v2), vnegq_f64(a.v3) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_abs(gl_f64x8 a) { gl_f64x8 r = { vabsq_f64(a.v0), vabsq_f64(a.v1), vabsq_f64(a.v2), vabsq_f64(a.v3) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_floor(gl_f64x8 a) { gl_f64x8 r = { vrndmq_f64(a.v0), vrndmq_f64(a.v1), vrndmq_f64(a.v2), vrndmq_f64(a.v3) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_ceil(gl_f64x8 a) { gl_f64x8 r = { vrndpq_f64(a.v0), vrndpq_f64(a.v1), vrndpq_f64(a.v2), vrndpq_f64(a.v3) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_round(gl_f64x8 a) { gl_f64x8 r = { vrndnq_f64(a.v0), vrndnq_f64(a.v1), vrndnq_f64(a.v2), vrndnq_f64(a.v3) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_sqrt(gl_f64x8 a) { gl_f64x8 r = { vsqrtq_f64(a.v0), vsqrtq_f64(a.v1), vsqrtq_f64(a.v2), vsqrtq_f64(a.v3) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_min(gl_f64x8 a, gl_f64x8 b) { gl_f64x8 r = { vminq_f64(a.v0, b.v0), vminq_f64(a.v1, b.v1), vminq_f64(a.v2, b.v2), vminq_f64(a.v3, b.v3) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_max(gl_f64x8 a, gl_f64x8 b) { gl_f64x8 r = { vmaxq_f64(a.v0, b.v0), vmaxq_f64(a.v1, b.v1), vmaxq_f64(a.v2, b.v2), vmaxq_f64(a.v3, b.v3) }; return r; }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_fmadd(gl_f64x8 a, gl_f64x8 b, gl_f64x8 c) { return gl_f64x8_add(gl_f64x8_mul(a, b), c); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_from_i32x8(__m256i v) {\n")
                .append("    gl_f64x8 r = { vcvtq_f64_s64(vmovl_s32(vget_low_s32(v.lo))), vcvtq_f64_s64(vmovl_s32(vget_high_s32(v.lo))),\n")
                .append("                   vcvtq_f64_s64(vmovl_s32(vget_low_s32(v.hi))), vcvtq_f64_s64(vmovl_s32(vget_high_s32(v.hi))) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_from_f32x8(__m256 v) {\n")
                .append("    gl_f64x8 r = { vcvt_f64_f32(vget_low_f32(v.lo)), vcvt_f64_f32(vget_high_f32(v.lo)),\n")
                .append("                   vcvt_f64_f32(vget_low_f32(v.hi)), vcvt_f64_f32(vget_high_f32(v.hi)) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256 gl_f64x8_to_f32x8(gl_f64x8 v) {\n")
                .append("    __m256 r = { vcombine_f32(vcvt_f32_f64(v.v0), vcvt_f32_f64(v.v1)), vcombine_f32(vcvt_f32_f64(v.v2), vcvt_f32_f64(v.v3)) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256i gl_f64x8_to_i32x8(gl_f64x8 v) {\n")
                .append("    __m256i r = { vcombine_s32(vqmovn_s64(vcvtq_s64_f64(v.v0)), vqmovn_s64(vcvtq_s64_f64(v.v1))),\n")
                .append("                  vcombine_s32(vqmovn_s64(vcvtq_s64_f64(v.v2)), vqmovn_s64(vcvtq_s64_f64(v.v3))) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256i gl_pd_masks_to_i32x8(uint64x2_t m0, uint64x2_t m1, uint64x2_t m2, uint64x2_t m3) {\n")
                .append("    __m256i r = { vcombine_s32(vreinterpret_s32_u32(vmovn_u64(m0)), vreinterpret_s32_u32(vmovn_u64(m1))),\n")
                .append("                  vcombine_s32(vreinterpret_s32_u32(vmovn_u64(m2)), vreinterpret_s32_u32(vmovn_u64(m3))) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_eq(gl_f64x8 a, gl_f64x8 b) { return gl_pd_masks_to_i32x8(vceqq_f64(a.v0, b.v0), vceqq_f64(a.v1, b.v1), vceqq_f64(a.v2, b.v2), vceqq_f64(a.v3, b.v3)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_ne(gl_f64x8 a, gl_f64x8 b) { return gl_pd_masks_to_i32x8(vreinterpretq_u64_u32(vmvnq_u32(vreinterpretq_u32_u64(vceqq_f64(a.v0, b.v0)))), vreinterpretq_u64_u32(vmvnq_u32(vreinterpretq_u32_u64(vceqq_f64(a.v1, b.v1)))), vreinterpretq_u64_u32(vmvnq_u32(vreinterpretq_u32_u64(vceqq_f64(a.v2, b.v2)))), vreinterpretq_u64_u32(vmvnq_u32(vreinterpretq_u32_u64(vceqq_f64(a.v3, b.v3))))); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_lt(gl_f64x8 a, gl_f64x8 b) { return gl_pd_masks_to_i32x8(vcltq_f64(a.v0, b.v0), vcltq_f64(a.v1, b.v1), vcltq_f64(a.v2, b.v2), vcltq_f64(a.v3, b.v3)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_le(gl_f64x8 a, gl_f64x8 b) { return gl_pd_masks_to_i32x8(vcleq_f64(a.v0, b.v0), vcleq_f64(a.v1, b.v1), vcleq_f64(a.v2, b.v2), vcleq_f64(a.v3, b.v3)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_gt(gl_f64x8 a, gl_f64x8 b) { return gl_pd_masks_to_i32x8(vcgtq_f64(a.v0, b.v0), vcgtq_f64(a.v1, b.v1), vcgtq_f64(a.v2, b.v2), vcgtq_f64(a.v3, b.v3)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_cmp_ge(gl_f64x8 a, gl_f64x8 b) { return gl_pd_masks_to_i32x8(vcgeq_f64(a.v0, b.v0), vcgeq_f64(a.v1, b.v1), vcgeq_f64(a.v2, b.v2), vcgeq_f64(a.v3, b.v3)); }\n")
                .append("GL_INLINE __m256i gl_f64x8_isnan(gl_f64x8 a) { return gl_f64x8_cmp_ne(a, a); }\n")
                .append("GL_INLINE __m256i gl_f64x8_isfinite(gl_f64x8 a) { gl_f64x8 z = gl_f64x8_zero(); return gl_f64x8_cmp_eq(gl_f64x8_sub(a, a), z); }\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_blendv(gl_f64x8 a, gl_f64x8 b, __m256i m) {\n")
                .append("    int32x4_t slo = vshrq_n_s32(m.lo, 31); int32x4_t shi = vshrq_n_s32(m.hi, 31);\n")
                .append("    uint64x2_t m0 = vreinterpretq_u64_s64(vmovl_s32(vget_low_s32(slo)));\n")
                .append("    uint64x2_t m1 = vreinterpretq_u64_s64(vmovl_s32(vget_high_s32(slo)));\n")
                .append("    uint64x2_t m2 = vreinterpretq_u64_s64(vmovl_s32(vget_low_s32(shi)));\n")
                .append("    uint64x2_t m3 = vreinterpretq_u64_s64(vmovl_s32(vget_high_s32(shi)));\n")
                .append("    gl_f64x8 r = { vbslq_f64(m0, b.v0, a.v0), vbslq_f64(m1, b.v1, a.v1), vbslq_f64(m2, b.v2, a.v2), vbslq_f64(m3, b.v3, a.v3) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_gather(const double* base, __m256i idx) {\n")
                .append("    int32_t ia[8]; vst1q_s32(ia, idx.lo); vst1q_s32(ia + 4, idx.hi);\n")
                .append("    double d0[2] = { base[ia[0]], base[ia[1]] }; double d1[2] = { base[ia[2]], base[ia[3]] };\n")
                .append("    double d2[2] = { base[ia[4]], base[ia[5]] }; double d3[2] = { base[ia[6]], base[ia[7]] };\n")
                .append("    gl_f64x8 r = { vld1q_f64(d0), vld1q_f64(d1), vld1q_f64(d2), vld1q_f64(d3) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE gl_f64x8 gl_f64x8_pow(gl_f64x8 base, gl_f64x8 exp) {\n")
                .append("    double ba[8], ea[8], oa[8];\n")
                .append("    vst1q_f64(ba, base.v0); vst1q_f64(ba + 2, base.v1); vst1q_f64(ba + 4, base.v2); vst1q_f64(ba + 6, base.v3);\n")
                .append("    vst1q_f64(ea, exp.v0); vst1q_f64(ea + 2, exp.v1); vst1q_f64(ea + 4, exp.v2); vst1q_f64(ea + 6, exp.v3);\n")
                .append("    for (int i = 0; i < 8; ++i) { oa[i] = pow(ba[i], ea[i]); }\n")
                .append("    gl_f64x8 r = { vld1q_f64(oa), vld1q_f64(oa + 2), vld1q_f64(oa + 4), vld1q_f64(oa + 6) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256 gl_f32x8_neg(__m256 a) { __m256 r = { vnegq_f32(a.lo), vnegq_f32(a.hi) }; return r; }\n")
                .append("GL_INLINE __m256 gl_f32x8_abs(__m256 a) { __m256 r = { vabsq_f32(a.lo), vabsq_f32(a.hi) }; return r; }\n")
                .append("GL_INLINE __m256 gl_f32x8_pow(__m256 base, __m256 exp) {\n")
                .append("    float ba[8], ea[8], oa[8];\n")
                .append("    vst1q_f32(ba, base.lo); vst1q_f32(ba + 4, base.hi);\n")
                .append("    vst1q_f32(ea, exp.lo); vst1q_f32(ea + 4, exp.hi);\n")
                .append("    for (int i = 0; i < 8; ++i) { oa[i] = powf(ba[i], ea[i]); }\n")
                .append("    __m256 r = { vld1q_f32(oa), vld1q_f32(oa + 4) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256i gl_i32x8_neg(__m256i a) { __m256i r = { vnegq_s32(a.lo), vnegq_s32(a.hi) }; return r; }\n")
                .append("GL_INLINE __m256i gl_i32x8_shl(__m256i a, __m256i b) {\n")
                .append("    int32x4_t m = vdupq_n_s32(31);\n")
                .append("    __m256i r = { vshlq_s32(a.lo, vandq_s32(b.lo, m)), vshlq_s32(a.hi, vandq_s32(b.hi, m)) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256i gl_i32x8_shr(__m256i a, __m256i b) {\n")
                .append("    int32x4_t m = vdupq_n_s32(31);\n")
                .append("    __m256i r = { vshlq_s32(a.lo, vnegq_s32(vandq_s32(b.lo, m))), vshlq_s32(a.hi, vnegq_s32(vandq_s32(b.hi, m))) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256i gl_i32x8_ushr(__m256i a, __m256i b) {\n")
                .append("    int32x4_t m = vdupq_n_s32(31);\n")
                .append("    __m256i r = { vreinterpretq_s32_u32(vshlq_u32(vreinterpretq_u32_s32(a.lo), vnegq_s32(vandq_s32(b.lo, m)))),\n")
                .append("                  vreinterpretq_s32_u32(vshlq_u32(vreinterpretq_u32_s32(a.hi), vnegq_s32(vandq_s32(b.hi, m)))) }; return r;\n")
                .append("}\n")
                .append("GL_INLINE __m256i gl_i32x8_cmp_ne(__m256i a, __m256i b) { __m256i r = { vreinterpretq_s32_u32(vmvnq_u32(vceqq_s32(a.lo, b.lo))), vreinterpretq_s32_u32(vmvnq_u32(vceqq_s32(a.hi, b.hi))) }; return r; }\n")
                .append("GL_INLINE __m256i gl_i32x8_cmp_ge(__m256i a, __m256i b) { __m256i r = { vreinterpretq_s32_u32(vcgeq_s32(a.lo, b.lo)), vreinterpretq_s32_u32(vcgeq_s32(a.hi, b.hi)) }; return r; }\n")
                .append("GL_INLINE __m256i gl_i32x8_cmp_le(__m256i a, __m256i b) { __m256i r = { vreinterpretq_s32_u32(vcleq_s32(a.lo, b.lo)), vreinterpretq_s32_u32(vcleq_s32(a.hi, b.hi)) }; return r; }\n")
                .append("#endif\n\n");
    }

    private static void emitVec8FunctionPrototype(
            StringBuilder sb,
            ConceptFunction fn,
            EmitOptions options,
            boolean dynamicSeed) {
        String fnName = validateIdentifier(fn.name(), "function.name") + "_v8";
        String qual = fn.body().size() >= 15 ? "GL_NOINLINE " : "GL_INLINE ";
        sb.append(qual)
                .append(mapVec8Type(fn.returnType(), options))
                .append(' ')
                .append(fnName)
                .append('(');
        if (fn.parameters().isEmpty() && !dynamicSeed) {
            sb.append("void");
        } else {
            for (int i = 0; i < fn.parameters().size(); i++) {
                ConceptParam p = fn.parameters().get(i);
                if (i > 0) {
                    sb.append(", ");
                }
                sb.append(mapVec8Type(p.type(), options))
                        .append(' ')
                        .append(validateIdentifier(p.name(), "param.name"));
            }
            if (dynamicSeed) {
                if (!fn.parameters().isEmpty()) {
                    sb.append(", ");
                }
                sb.append(DYN_SEED_PARAMS);
            }
        }
        sb.append(");\n");
    }

    private static void emitVec8Function(
            StringBuilder sb,
            ConceptFunction fn,
            EmitOptions options,
            Map<String, String> lutAliasBySymbol,
            Map<String, ConceptType> lutTypeBySymbol,
            boolean dynamicSeed) {
        String fnName = validateIdentifier(fn.name(), "function.name") + "_v8";
        String qual = fn.body().size() >= 15 ? "GL_NOINLINE " : "GL_INLINE ";
        sb.append(qual)
                .append(mapVec8Type(fn.returnType(), options))
                .append(' ')
                .append(fnName)
                .append('(');
        Map<String, ConceptType> varTypes = new LinkedHashMap<>();
        Set<String> declared = new HashSet<>();
        if (fn.parameters().isEmpty() && !dynamicSeed) {
            sb.append("void");
        } else {
            for (int i = 0; i < fn.parameters().size(); i++) {
                ConceptParam p = fn.parameters().get(i);
                String pName = validateIdentifier(p.name(), "param.name");
                declared.add(pName);
                varTypes.put(pName, p.type());
                if (i > 0) {
                    sb.append(", ");
                }
                sb.append(mapVec8Type(p.type(), options)).append(' ').append(pName);
            }
            if (dynamicSeed) {
                if (!fn.parameters().isEmpty()) {
                    sb.append(", ");
                }
                sb.append(DYN_SEED_PARAMS);
            }
        }
        sb.append(") {\n");
        for (ConceptParam p : fn.parameters()) {
            sb.append("    (void)").append(validateIdentifier(p.name(), "param.name")).append(";\n");
        }
        if (dynamicSeed) {
            sb.append("    (void)gl_perlin_padj_all; (void)gl_perlin_origins;\n");
        }
        if (fn.localTypes() != null) {
            varTypes.putAll(fn.localTypes());
        }
        emitVec8LocalDeclarations(sb, fn.localTypes(), options, declared, "", 1);
        int[] maskSeq = new int[1];
        emitVec8Statements(sb, fn.body(), options, lutAliasBySymbol, lutTypeBySymbol, varTypes, "", Set.of(), maskSeq, 1, dynamicSeed);
        sb.append("}\n");
    }

    private static void emitVec8LocalDeclarations(
            StringBuilder sb,
            Map<String, ConceptType> locals,
            EmitOptions options,
            Set<String> declared,
            String varSuffix,
            int indentLevel) {
        if (locals == null || locals.isEmpty()) {
            return;
        }
        String indent = "    ".repeat(indentLevel);
        for (Map.Entry<String, ConceptType> e : locals.entrySet()) {
            String name = validateIdentifier(e.getKey(), "local.name");
            if (!declared.add(name)) {
                continue;
            }
            ConceptType t = e.getValue();
            sb.append(indent).append(mapVec8Type(t, options)).append(' ').append(name).append(varSuffix)
                    .append(" = ").append(vec8ZeroLiteral(t, options)).append(";\n");
        }
    }

    private static void emitVec8Statements(
            StringBuilder sb,
            List<ConceptStmt> stmts,
            EmitOptions options,
            Map<String, String> lutAliasBySymbol,
            Map<String, ConceptType> lutTypeBySymbol,
            Map<String, ConceptType> varTypes,
            String varSuffix,
            Set<String> outerLiveAfter,
            int[] maskSeq,
            int indentLevel,
            boolean dynamicSeed) {
        String indent = "    ".repeat(indentLevel);
        for (int idx = 0; idx < stmts.size(); idx++) {
            ConceptStmt stmt = stmts.get(idx);
            if (stmt instanceof ConceptStmt.VarDecl decl) {
                String varName = validateIdentifier(decl.name(), "varDecl.name");
                if (decl.initializer() != null) {
                    sb.append(indent).append(varName).append(varSuffix).append(" = ")
                            .append(emitVec8Expr(decl.initializer(), options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed))
                            .append(";\n");
                }
            } else if (stmt instanceof ConceptStmt.Assign assign) {
                String varName = validateIdentifier(assign.name(), "assign.name");
                sb.append(indent).append(varName).append(varSuffix).append(" = ")
                        .append(emitVec8Expr(assign.value(), options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed))
                        .append(";\n");
            } else if (stmt instanceof ConceptStmt.If ifStmt) {
                int id = maskSeq[0]++;
                Set<String> written = new LinkedHashSet<>();
                for (ConceptStmt s : ifStmt.thenBody()) {
                    collectStmtVars(s, new HashSet<>(), written);
                }
                for (ConceptStmt s : ifStmt.elseBody()) {
                    collectStmtVars(s, new HashSet<>(), written);
                }
                Set<String> liveAfter = new HashSet<>(outerLiveAfter);
                for (int j = idx + 1; j < stmts.size(); j++) {
                    collectStmtVars(stmts.get(j), liveAfter, new HashSet<>());
                }
                List<String> sharedVars = new ArrayList<>();
                for (String w : written) {
                    if (liveAfter.contains(w) && varTypes.containsKey(w)) {
                        sharedVars.add(validateIdentifier(w, "if.shared"));
                    }
                }
                String mName = "gl_m_" + id;
                String mbName = "gl_mb_" + id;
                sb.append(indent).append("{\n");
                String inner = "    ".repeat(indentLevel + 1);
                sb.append(inner).append("const __m256i ").append(mName).append(" = ")
                        .append(emitVec8Expr(ifStmt.condition(), options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed))
                        .append(";\n")
                        .append(inner).append("const int ").append(mbName)
                        .append(" = _mm256_movemask_ps(_mm256_castsi256_ps(").append(mName).append("));\n");
                for (String v : sharedVars) {
                    ConceptType vt = varTypes.get(v);
                    String cType = mapVec8Type(vt, options);
                    sb.append(inner).append(cType).append(" gl_pre_").append(id).append('_').append(v)
                            .append(" = ").append(v).append(varSuffix).append(";\n")
                            .append(inner).append(cType).append(" gl_th_").append(id).append('_').append(v)
                            .append(" = ").append(v).append(varSuffix).append(";\n");
                }
                if (!ifStmt.thenBody().isEmpty()) {
                    sb.append(inner).append("if (").append(mbName).append(" != 0) {\n");
                    emitVec8Statements(sb, ifStmt.thenBody(), options, lutAliasBySymbol, lutTypeBySymbol, varTypes, varSuffix, liveAfter, maskSeq, indentLevel + 2, dynamicSeed);
                    for (String v : sharedVars) {
                        sb.append(inner).append("    gl_th_").append(id).append('_').append(v)
                                .append(" = ").append(v).append(varSuffix).append(";\n");
                    }
                    sb.append(inner).append("}\n");
                }
                sb.append(inner).append("if (").append(mbName).append(" != 0xFF) {\n");
                if (!sharedVars.isEmpty()) {
                    sb.append(inner).append("    if (").append(mbName).append(" != 0) {\n");
                    for (String v : sharedVars) {
                        sb.append(inner).append("        ").append(v).append(varSuffix)
                                .append(" = gl_pre_").append(id).append('_').append(v).append(";\n");
                    }
                    sb.append(inner).append("    }\n");
                }
                if (!ifStmt.elseBody().isEmpty()) {
                    emitVec8Statements(sb, ifStmt.elseBody(), options, lutAliasBySymbol, lutTypeBySymbol, varTypes, varSuffix, liveAfter, maskSeq, indentLevel + 2, dynamicSeed);
                }
                if (!sharedVars.isEmpty()) {
                    sb.append(inner).append("    if (").append(mbName).append(" != 0) {\n");
                    for (String v : sharedVars) {
                        ConceptType vt = varTypes.get(v);
                        sb.append(inner).append("        ").append(v).append(varSuffix).append(" = ")
                                .append(vec8BlendExpr(v + varSuffix, "gl_th_" + id + "_" + v, mName, vt, options))
                                .append(";\n");
                    }
                    sb.append(inner).append("    }\n");
                }
                sb.append(inner).append("}\n")
                        .append(indent).append("}\n");
            } else if (stmt instanceof ConceptStmt.Return ret) {
                sb.append(indent).append("return");
                if (ret.value() != null) {
                    sb.append(' ').append(emitVec8Expr(ret.value(), options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed));
                }
                sb.append(";\n");
            }
        }
    }

    private static String emitVec8Expr(
            ConceptExpr expr,
            EmitOptions options,
            Map<String, String> lutAliasBySymbol,
            Map<String, ConceptType> lutTypeBySymbol,
            String varSuffix,
            boolean dynamicSeed) {
        if (expr instanceof ConceptExpr.Var v) {
            return validateIdentifier(v.name(), "var.name") + varSuffix;
        }
        if (expr instanceof ConceptExpr.IntConst c) {
            return "_mm256_set1_epi32(" + formatInt(c.value()) + ")";
        }
        if (expr instanceof ConceptExpr.FloatConst c) {
            return "_mm256_set1_ps(" + formatFloat(c.value()) + ")";
        }
        if (expr instanceof ConceptExpr.DoubleConst c) {
            if (useFp32(options)) {
                return "_mm256_set1_ps(" + formatFloat((float) c.value()) + ")";
            }
            return "gl_f64x8_set1(" + formatDouble(c.value()) + ")";
        }
        if (expr instanceof ConceptExpr.BoolConst c) {
            return "_mm256_set1_epi32(" + (c.value() ? "-1" : "0") + ")";
        }
        if (expr instanceof ConceptExpr.UnaryOp u) {
            String op = emitVec8Expr(u.operand(), options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed);
            return switch (u.op()) {
                case NEG -> switch (u.type()) {
                    case I32 -> "gl_i32x8_neg(" + op + ")";
                    case F32 -> "gl_f32x8_neg(" + op + ")";
                    case F64 -> useFp32(options) ? "gl_f32x8_neg(" + op + ")" : "gl_f64x8_neg(" + op + ")";
                    default -> throw new IllegalStateException("Unsupported vec8 NEG type: " + u.type());
                };
                case LOGICAL_NOT, BIT_NOT -> "_mm256_xor_si256(" + op + ", _mm256_set1_epi32(-1))";
            };
        }
        if (expr instanceof ConceptExpr.Cast cast) {
            String op = emitVec8Expr(cast.operand(), options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed);
            ConceptType src = cast.operand().type();
            ConceptType dst = cast.targetType();
            boolean fp32 = useFp32(options);
            if (src == dst || (fp32 && src.isFloatingPoint() && dst.isFloatingPoint())) {
                return op;
            }
            if (src == ConceptType.I32 && dst == ConceptType.F32) {
                return "_mm256_cvtepi32_ps(" + op + ")";
            }
            if (src == ConceptType.I32 && dst == ConceptType.F64) {
                return fp32 ? "_mm256_cvtepi32_ps(" + op + ")" : "gl_f64x8_from_i32x8(" + op + ")";
            }
            if (src == ConceptType.F32 && dst == ConceptType.I32) {
                return "_mm256_cvttps_epi32(" + op + ")";
            }
            if (src == ConceptType.F32 && dst == ConceptType.F64) {
                return "gl_f64x8_from_f32x8(" + op + ")";
            }
            if (src == ConceptType.F64 && dst == ConceptType.F32) {
                return "gl_f64x8_to_f32x8(" + op + ")";
            }
            if (src == ConceptType.F64 && dst == ConceptType.I32) {
                return fp32 ? "_mm256_cvttps_epi32(" + op + ")" : "gl_f64x8_to_i32x8(" + op + ")";
            }
            return op;
        }
        if (expr instanceof ConceptExpr.Ternary tern) {
            String cond = emitVec8Expr(tern.condition(), options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed);
            String tVal = emitVec8Expr(tern.thenExpr(), options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed);
            String eVal = emitVec8Expr(tern.elseExpr(), options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed);
            return vec8BlendExpr(eVal, tVal, cond, tern.type(), options);
        }
        if (expr instanceof ConceptExpr.LutLoad load) {
            String sym = validateIdentifier(load.lutSymbol(), "lutLoad.lutSymbol");
            String resolved = lutAliasBySymbol.getOrDefault(sym, sym);
            ConceptType lutType = lutTypeBySymbol.get(resolved);
            if (load.index() instanceof ConceptExpr.IntConst ic) {
                String elem = resolved + "[" + ic.value() + "]";
                if (lutType == ConceptType.I32) {
                    return "_mm256_set1_epi32(" + elem + ")";
                }
                if (lutType == ConceptType.F32 || useFp32(options)) {
                    return "_mm256_set1_ps((float)(" + elem + "))";
                }
                return "gl_f64x8_set1(" + elem + ")";
            }
            String idx = emitVec8Expr(load.index(), options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed);
            if (lutType == ConceptType.I32) {
                return "_mm256_i32gather_epi32(" + resolved + ", " + idx + ", 4)";
            }
            if (lutType == ConceptType.F32 || useFp32(options)) {
                return "_mm256_i32gather_ps(" + resolved + ", " + idx + ", 4)";
            }
            return "gl_f64x8_gather(" + resolved + ", " + idx + ")";
        }
        if (expr instanceof ConceptExpr.MathIntrinsic math) {
            List<String> args = new ArrayList<>(math.arguments().size());
            for (ConceptExpr a : math.arguments()) {
                args.add(emitVec8Expr(a, options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed));
            }
            boolean isF32 = math.type() == ConceptType.F32
                    || (math.type() == ConceptType.F64 && useFp32(options));
            return switch (math.kind()) {
                case FLOOR -> (isF32 ? "_mm256_floor_ps(" : "gl_f64x8_floor(") + args.get(0) + ")";
                case CEIL -> (isF32 ? "_mm256_ceil_ps(" : "gl_f64x8_ceil(") + args.get(0) + ")";
                case ROUND -> isF32
                        ? "_mm256_round_ps(" + args.get(0) + ", _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC)"
                        : "gl_f64x8_round(" + args.get(0) + ")";
                case SQRT -> (isF32 ? "_mm256_sqrt_ps(" : "gl_f64x8_sqrt(") + args.get(0) + ")";
                case ABS -> {
                    if (math.type().isFloatingPoint()) {
                        yield (isF32 ? "gl_f32x8_abs(" : "gl_f64x8_abs(") + args.get(0) + ")";
                    }
                    yield "_mm256_abs_epi32(" + args.get(0) + ")";
                }
                case MIN -> {
                    if (math.type().isFloatingPoint()) {
                        yield (isF32 ? "_mm256_min_ps(" : "gl_f64x8_min(") + args.get(0) + ", " + args.get(1) + ")";
                    }
                    yield "_mm256_min_epi32(" + args.get(0) + ", " + args.get(1) + ")";
                }
                case MAX -> {
                    if (math.type().isFloatingPoint()) {
                        yield (isF32 ? "_mm256_max_ps(" : "gl_f64x8_max(") + args.get(0) + ", " + args.get(1) + ")";
                    }
                    yield "_mm256_max_epi32(" + args.get(0) + ", " + args.get(1) + ")";
                }
                case FMA -> (isF32 ? "GL_FMADD_PS(" : "gl_f64x8_fmadd(")
                        + args.get(0) + ", " + args.get(1) + ", " + args.get(2) + ")";
                case POW -> (isF32 ? "gl_f32x8_pow(" : "gl_f64x8_pow(") + args.get(0) + ", " + args.get(1) + ")";
                case IS_NAN -> {
                    boolean argF32 = math.arguments().get(0).type() == ConceptType.F32 || useFp32(options);
                    yield argF32
                            ? "_mm256_castps_si256(_mm256_cmp_ps(" + args.get(0) + ", " + args.get(0) + ", _CMP_UNORD_Q))"
                            : "gl_f64x8_isnan(" + args.get(0) + ")";
                }
                case IS_FINITE -> {
                    boolean argF32 = math.arguments().get(0).type() == ConceptType.F32 || useFp32(options);
                    yield argF32
                            ? "_mm256_castps_si256(_mm256_cmp_ps(_mm256_sub_ps(" + args.get(0) + ", " + args.get(0) + "), _mm256_setzero_ps(), _CMP_EQ_OQ))"
                            : "gl_f64x8_isfinite(" + args.get(0) + ")";
                }
                default -> throw new IllegalStateException("Unsupported vec8 MathIntrinsic: " + math.kind());
            };
        }
        if (expr instanceof ConceptExpr.Call call) {
            String methodName = validateIdentifier(call.methodName(), "call.methodName") + "_v8";
            List<String> args = new ArrayList<>(call.arguments().size() + (dynamicSeed ? 2 : 0));
            for (ConceptExpr a : call.arguments()) {
                args.add(emitVec8Expr(a, options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed));
            }
            if (dynamicSeed) {
                args.add(DYN_SEED_ARGS);
            }
            return methodName + "(" + String.join(", ", args) + ")";
        }
        if (expr instanceof ConceptExpr.BinaryOp bin) {
            String l = emitVec8Expr(bin.left(), options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed);
            String r = emitVec8Expr(bin.right(), options, lutAliasBySymbol, lutTypeBySymbol, varSuffix, dynamicSeed);
            BinaryOperator op = bin.op();
            if (op == BinaryOperator.LOGICAL_AND || op == BinaryOperator.BIT_AND) {
                return "_mm256_and_si256(" + l + ", " + r + ")";
            }
            if (op == BinaryOperator.LOGICAL_OR || op == BinaryOperator.BIT_OR) {
                return "_mm256_or_si256(" + l + ", " + r + ")";
            }
            if (op == BinaryOperator.BIT_XOR) {
                return "_mm256_xor_si256(" + l + ", " + r + ")";
            }
            if (op == BinaryOperator.SHL) {
                return "gl_i32x8_shl(" + l + ", " + r + ")";
            }
            if (op == BinaryOperator.SHR) {
                return "gl_i32x8_shr(" + l + ", " + r + ")";
            }
            if (op == BinaryOperator.USHR) {
                return "gl_i32x8_ushr(" + l + ", " + r + ")";
            }
            if (bin.type() == ConceptType.BOOL) {
                ConceptType cmpType = bin.left().type();
                if (cmpType == ConceptType.I32 || cmpType == ConceptType.BOOL) {
                    return switch (op) {
                        case EQ -> "_mm256_cmpeq_epi32(" + l + ", " + r + ")";
                        case NE -> "gl_i32x8_cmp_ne(" + l + ", " + r + ")";
                        case GT -> "_mm256_cmpgt_epi32(" + l + ", " + r + ")";
                        case LT -> "_mm256_cmpgt_epi32(" + r + ", " + l + ")";
                        case GE -> "gl_i32x8_cmp_ge(" + l + ", " + r + ")";
                        case LE -> "gl_i32x8_cmp_le(" + l + ", " + r + ")";
                        default -> throw new IllegalStateException("Unsupported vec8 I32 cmp: " + op);
                    };
                }
                boolean isF32 = cmpType == ConceptType.F32 || useFp32(options);
                if (isF32) {
                    String cmpCode = switch (op) {
                        case EQ -> "_CMP_EQ_OQ";
                        case NE -> "_CMP_NEQ_UQ";
                        case LT -> "_CMP_LT_OQ";
                        case LE -> "_CMP_LE_OQ";
                        case GT -> "_CMP_GT_OQ";
                        case GE -> "_CMP_GE_OQ";
                        default -> throw new IllegalStateException("Unsupported vec8 F32 cmp: " + op);
                    };
                    return "_mm256_castps_si256(_mm256_cmp_ps(" + l + ", " + r + ", " + cmpCode + "))";
                }
                return switch (op) {
                    case EQ -> "gl_f64x8_cmp_eq(" + l + ", " + r + ")";
                    case NE -> "gl_f64x8_cmp_ne(" + l + ", " + r + ")";
                    case LT -> "gl_f64x8_cmp_lt(" + l + ", " + r + ")";
                    case LE -> "gl_f64x8_cmp_le(" + l + ", " + r + ")";
                    case GT -> "gl_f64x8_cmp_gt(" + l + ", " + r + ")";
                    case GE -> "gl_f64x8_cmp_ge(" + l + ", " + r + ")";
                    default -> throw new IllegalStateException("Unsupported vec8 F64 cmp: " + op);
                };
            }
            if (bin.type() == ConceptType.I32) {
                return switch (op) {
                    case ADD -> "_mm256_add_epi32(" + l + ", " + r + ")";
                    case SUB -> "_mm256_sub_epi32(" + l + ", " + r + ")";
                    case MUL -> "_mm256_mullo_epi32(" + l + ", " + r + ")";
                    default -> throw new IllegalStateException("Unsupported vec8 I32 op: " + op);
                };
            }
            boolean isF32 = bin.type() == ConceptType.F32 || useFp32(options);
            if (isF32) {
                return switch (op) {
                    case ADD -> "_mm256_add_ps(" + l + ", " + r + ")";
                    case SUB -> "_mm256_sub_ps(" + l + ", " + r + ")";
                    case MUL -> "_mm256_mul_ps(" + l + ", " + r + ")";
                    case DIV -> "_mm256_div_ps(" + l + ", " + r + ")";
                    default -> throw new IllegalStateException("Unsupported vec8 F32 op: " + op);
                };
            }
            return switch (op) {
                case ADD -> "gl_f64x8_add(" + l + ", " + r + ")";
                case SUB -> "gl_f64x8_sub(" + l + ", " + r + ")";
                case MUL -> "gl_f64x8_mul(" + l + ", " + r + ")";
                case DIV -> "gl_f64x8_div(" + l + ", " + r + ")";
                default -> throw new IllegalStateException("Unsupported vec8 F64 op: " + op);
            };
        }
        throw new IllegalStateException("Unsupported ConceptExpr in vec8 emitter: " + expr.getClass().getSimpleName());
    }
}
