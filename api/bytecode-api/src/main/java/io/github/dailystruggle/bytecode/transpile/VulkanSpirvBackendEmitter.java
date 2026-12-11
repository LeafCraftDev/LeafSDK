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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Portable Vulkan Compute ({@code GLSL 450 -> SPIR-V}) backend emitter implementing
 * {@link ConceptBackendEmitter} ({@code goldleaf-ADR-029} §3).
 *
 * <p>Lowers optimized {@link ConceptModule} IR into standard Vulkan 1.1+ GLSL 450 compute shaders
 * using a uniform 3-SSBO ({@code set = 0, binding = 0..2}) + 64-byte {@code push_constant} ABI
 * portable across Linux, Windows, and macOS (MoltenVK), and provides bounded subprocess SPIR-V
 * compilation via {@code glslc} or {@code glslangValidator} ({@code S-002}, {@code S-004}).
 *
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @governedBy goldleaf-ADR-029
 * @trace REQ-CFG-ATLAS-001
 */
public final class VulkanSpirvBackendEmitter implements ConceptBackendEmitter {

    public static final String BACKEND_ID = "vulkan-spirv";
    public static final int SPIRV_MAGIC_LE = 0x07230203;
    private static final long COMPILER_TIMEOUT_SECONDS = 30L;
    private static final Logger LOGGER = Logger.getLogger(VulkanSpirvBackendEmitter.class.getName());

    @Override
    public String backendId() {
        return BACKEND_ID;
    }

    @Override
    public String fileExtension() {
        return ".comp";
    }

    @Override
    public TranspiledArtifact emit(ConceptModule module, EmitOptions options) {
        return emit(module, options, null);
    }

    /**
     * Emits a GLSL 450 Vulkan compute shader from {@code module}, optionally emitting the
     * shared-memory coarse-grid trilinear interpolation path for {@link BatchLayout#SECTION_PALETTE_FILL_U2}
     * when {@code coarseSpec != null} ({@code goldleaf-ADR-029} §3).
     */
    public TranspiledArtifact emit(
            ConceptModule module,
            EmitOptions options,
            OpenClBackendEmitter.CoarseInterpSpec coarseSpec) {
        Objects.requireNonNull(module, "module");
        Objects.requireNonNull(options, "options");

        boolean needsInt64 = options.gpuExactArithmeticMode().usesInt64Q32() || moduleUsesInt64(module);
        boolean needsFp64 = options.fpPrecision() == FloatingPointPrecision.NATIVE_FP64;

        StringBuilder sb = new StringBuilder(4096);
        sb.append("#version 450\n");
        sb.append("// Auto-generated Vulkan Compute GLSL 450 shader from JVM bytecode module: ")
                .append(sanitizeComment(module.moduleName()))
                .append('\n');
        if (needsInt64) {
            sb.append("#extension GL_EXT_shader_explicit_arithmetic_types_int64 : require\n");
        }
        if (needsFp64) {
            sb.append("#extension GL_ARB_gpu_shader_fp64 : require\n");
        }
        sb.append('\n');

        // Emit uniform 64-byte push-constant block and SSBO bindings when emitting a compute entry point.
        ConceptKernel3D effectiveKernel = module.kernel3D();
        if (effectiveKernel == null && options.emit3DKernel()) {
            effectiveKernel = new ConceptKernel3D(
                    "eval_" + module.entryFunction().name(),
                    module.entryFunction(),
                    "out_values",
                    "origin_x",
                    "origin_y",
                    "origin_z",
                    "step_scale",
                    List.of());
        }
        String kernelName = null;
        if (options.emit3DKernel() && effectiveKernel != null) {
            kernelName = effectiveKernel.kernelName();
            emitWorkgroupAndBindings(sb, effectiveKernel, options, coarseSpec);
        }

        // Deduplicate constant lookup tables by exact contentKey().
        Map<String, String> lutKeyToSymbol = new LinkedHashMap<>();
        Map<String, String> lutAliasMap = new LinkedHashMap<>();
        for (ConceptLut lut : module.lookupTables()) {
            String key = lut.contentKey();
            String existing = lutKeyToSymbol.get(key);
            if (existing != null) {
                lutAliasMap.put(lut.symbolName(), existing);
            } else {
                lutKeyToSymbol.put(key, lut.symbolName());
                lutAliasMap.put(lut.symbolName(), lut.symbolName());
                emitLut(sb, lut, options);
                sb.append('\n');
            }
        }

        if (needsInt64) {
            emitInt64Helpers(sb);
        }

        if (!module.helperFunctions().isEmpty()) {
            for (ConceptFunction helper : module.helperFunctions()) {
                emitFunctionPrototype(sb, helper, options);
            }
            sb.append('\n');
        }

        for (ConceptFunction helper : module.helperFunctions()) {
            emitFunction(sb, helper, options, lutAliasMap);
            sb.append('\n');
        }

        emitFunction(sb, module.entryFunction(), options, lutAliasMap);

        if (options.emit3DKernel() && effectiveKernel != null) {
            sb.append('\n');
            emitComputeMain(sb, effectiveKernel, options, coarseSpec);
        }

        return new TranspiledArtifact(
                BACKEND_ID,
                fileExtension(),
                module.moduleName(),
                module.entryFunction().name(),
                kernelName,
                options.fpPrecision(),
                sb.toString(),
                module);
    }

    /**
     * Checks whether a SPIR-V compiler ({@code glslc} or {@code glslangValidator}) is reachable on {@code PATH}.
     */
    public static boolean isSpirvCompilerAvailable() {
        return resolveSpirvCompiler() != null;
    }

    /**
     * Returns {@code true} if {@code bytes} starts with the standard little-endian SPIR-V magic
     * word ({@code 0x07230203}) and has a valid 32-bit word-aligned header length ({@code >= 20}).
     */
    public static boolean isValidSpirv(byte[] bytes) {
        if (bytes == null || bytes.length < 20 || (bytes.length & 3) != 0) {
            return false;
        }
        int magic = (bytes[0] & 0xFF)
                | ((bytes[1] & 0xFF) << 8)
                | ((bytes[2] & 0xFF) << 16)
                | ((bytes[3] & 0xFF) << 24);
        return magic == SPIRV_MAGIC_LE;
    }

    /**
     * Compiles a GLSL 450 compute shader into Vulkan 1.1+ SPIR-V binary bytes using {@code glslc}
     * (preferred) or {@code glslangValidator} inside a bounded subprocess with deterministic
     * temporary file cleanup ({@code S-002}, {@code S-004}).
     */
    public static byte[] compileGlslToSpirv(String glslSource) throws IOException {
        Objects.requireNonNull(glslSource, "glslSource");
        String compiler = resolveSpirvCompiler();
        if (compiler == null) {
            throw new IOException("No SPIR-V compiler (glslc or glslangValidator) found on PATH");
        }
        Path tempDir = Files.createTempDirectory("goldleaf-vk-spv-");
        Path srcFile = tempDir.resolve("shader.comp");
        Path spvFile = tempDir.resolve("shader.spv");
        Path logFile = tempDir.resolve("compiler.log");
        try {
            Files.writeString(srcFile, glslSource, StandardCharsets.UTF_8);
            List<String> cmd;
            if (compiler.endsWith("glslc")) {
                // Avoid spirv-opt O(N^2) stalls on large lowered worldgen shaders (>32 KiB); Vulkan
                // drivers optimize SPIR-V natively during vkCreateComputePipelines.
                String optFlag = glslSource.length() > 32_768 ? "-O0" : "-O";
                cmd = List.of(
                        compiler,
                        "-fshader-stage=comp",
                        "--target-env=vulkan1.1",
                        optFlag,
                        srcFile.toString(),
                        "-o",
                        spvFile.toString());
            } else {
                cmd = List.of(
                        compiler,
                        "-V",
                        "-S",
                        "comp",
                        "--target-env",
                        "vulkan1.1",
                        srcFile.toString(),
                        "-o",
                        spvFile.toString());
            }
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            pb.redirectOutput(logFile.toFile());
            Process proc = pb.start();
            boolean finished;
            try {
                finished = proc.waitFor(COMPILER_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            } catch (InterruptedException ie) {
                proc.destroyForcibly();
                Thread.currentThread().interrupt();
                throw new IOException("Interrupted waiting for SPIR-V compiler: " + compiler, ie);
            }
            String output = Files.isRegularFile(logFile)
                    ? Files.readString(logFile, StandardCharsets.UTF_8)
                    : "";
            if (!finished) {
                proc.destroyForcibly();
                throw new IOException("SPIR-V compiler timed out after " + COMPILER_TIMEOUT_SECONDS + "s: " + output);
            }
            if (proc.exitValue() != 0) {
                throw new IOException(
                        "SPIR-V compiler (" + compiler + ") failed (exit=" + proc.exitValue() + "):\n" + output);
            }
            if (!Files.isRegularFile(spvFile)) {
                throw new IOException("SPIR-V compiler succeeded but did not produce output: " + spvFile);
            }
            byte[] spirv = Files.readAllBytes(spvFile);
            if (!isValidSpirv(spirv)) {
                throw new IOException("SPIR-V compiler produced invalid SPIR-V header (len=" + spirv.length + ")");
            }
            return spirv;
        } finally {
            deleteQuietly(logFile);
            deleteQuietly(spvFile);
            deleteQuietly(srcFile);
            deleteQuietly(tempDir);
        }
    }

    private static void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException ex) {
            LOGGER.log(Level.WARNING, "Failed to remove temporary SPIR-V scratch path: " + path, ex);
        }
    }

    private static String resolveSpirvCompiler() {
        for (String candidate : new String[] { "glslc", "glslangValidator" }) {
            String found = findExecutableOnPath(candidate);
            if (found != null) {
                return found;
            }
        }
        return null;
    }

    private static String findExecutableOnPath(String binary) {
        String pathEnv = System.getenv("PATH");
        if (pathEnv == null || pathEnv.isBlank()) {
            return null;
        }
        String sep = System.getProperty("path.separator", ":");
        for (String dir : pathEnv.split(java.util.regex.Pattern.quote(sep))) {
            if (dir.isBlank()) {
                continue;
            }
            Path p = Path.of(dir, binary);
            if (Files.isRegularFile(p) && Files.isExecutable(p)) {
                return p.toAbsolutePath().toString();
            }
        }
        return null;
    }

    private static void emitWorkgroupAndBindings(
            StringBuilder sb,
            ConceptKernel3D kernel,
            EmitOptions options,
            OpenClBackendEmitter.CoarseInterpSpec coarseSpec) {
        BatchLayout layout = options.batchLayout();
        if (layout == BatchLayout.SECTION_4096_LCA_NIBBLE_PACKED || layout == BatchLayout.SECTION_PALETTE_FILL_U2) {
            sb.append("layout(local_size_x = 256, local_size_y = 1, local_size_z = 1) in;\n\n");
        } else {
            sb.append("layout(local_size_x = 64, local_size_y = 1, local_size_z = 1) in;\n\n");
        }

        String outElemType = switch (layout) {
            case SECTION_4096_LCA_NIBBLE_PACKED, SECTION_PALETTE_FILL_U2 -> "uint";
            case DENSITY_VOLUME_BATCH_F32 -> "float";
            default -> mapType(kernel.targetFunction().returnType(), options);
        };

        sb.append("layout(std430, set = 0, binding = 0) writeonly buffer OutBuf {\n");
        sb.append("    ").append(outElemType).append(" out_values[];\n");
        sb.append("};\n");
        sb.append("layout(std430, set = 0, binding = 1) readonly buffer InBuf {\n");
        sb.append("    int in_data[];\n");
        sb.append("};\n");
        sb.append("layout(std430, set = 0, binding = 2) buffer AuxBuf {\n");
        sb.append("    uint aux_data[];\n");
        sb.append("};\n");
        sb.append("layout(push_constant) uniform PushConstants {\n");
        sb.append("    int pc[16];\n");
        sb.append("};\n\n");
        if (layout == BatchLayout.SECTION_PALETTE_FILL_U2) {
            sb.append("shared uint lf_sec_mask[256];\n");
            sb.append("shared uint lf_sec_non_air[256];\n");
            sb.append("shared uint lf_sec_fluid[256];\n");
            if (coarseSpec != null) {
                int totalCoarse = coarseSpec.coarseFunctionNames().size() * coarseSpec.pointsPerChannel();
                sb.append("shared float lf_coarse[").append(totalCoarse).append("];\n");
                sb.append("shared uint lf_slice_codes[256];\n");
            }
            sb.append('\n');
        }
    }

    private static void emitInt64Helpers(StringBuilder sb) {
        sb.append("int lf_popcount64(int64_t v) {\n");
        sb.append("    uint64_t u = uint64_t(v);\n");
        sb.append("    return bitCount(uint(u & 0xFFFFFFFFUL)) + bitCount(uint(u >> 32UL));\n");
        sb.append("}\n\n");
        sb.append("int lf_clz64(int64_t v) {\n");
        sb.append("    uint64_t u = uint64_t(v);\n");
        sb.append("    uint hi = uint(u >> 32UL);\n");
        sb.append("    if (hi != 0u) return 31 - findMSB(hi);\n");
        sb.append("    uint lo = uint(u & 0xFFFFFFFFUL);\n");
        sb.append("    return lo != 0u ? (63 - findMSB(lo)) : 64;\n");
        sb.append("}\n\n");
        sb.append("int lf_ctz64(int64_t v) {\n");
        sb.append("    uint64_t u = uint64_t(v);\n");
        sb.append("    uint lo = uint(u & 0xFFFFFFFFUL);\n");
        sb.append("    if (lo != 0u) return findLSB(lo);\n");
        sb.append("    uint hi = uint(u >> 32UL);\n");
        sb.append("    return hi != 0u ? (32 + findLSB(hi)) : 64;\n");
        sb.append("}\n\n");
    }

    private static String sanitizeGlslIdent(String name) {
        if (name == null || name.isEmpty()) {
            return "lf_id";
        }
        String s = name;
        if (s.startsWith("gl_")) {
            s = "lf_" + s.substring(3);
        }
        if (s.contains("__")) {
            s = s.replace("__", "_u_");
        }
        return s;
    }

    private static void emitLut(StringBuilder sb, ConceptLut lut, EmitOptions options) {
        String elemType = mapType(lut.elementType(), options);
        List<Number> vals = lut.values();
        sb.append("const ")
                .append(elemType)
                .append(' ')
                .append(sanitizeGlslIdent(lut.symbolName()))
                .append('[')
                .append(vals.size())
                .append("] = ")
                .append(elemType)
                .append('[')
                .append(vals.size())
                .append("](\n    ");
        for (int i = 0; i < vals.size(); i++) {
            Number val = vals.get(i);
            if (lut.elementType() == ConceptType.F32
                    || (lut.elementType() == ConceptType.F64
                            && options.fpPrecision() == FloatingPointPrecision.DOWNCAST_FP32)) {
                sb.append(formatFloat(val.floatValue()));
            } else if (lut.elementType() == ConceptType.F64) {
                sb.append(formatDouble(val.doubleValue()));
            } else if (lut.elementType() == ConceptType.I64) {
                sb.append(formatLong(val.longValue()));
            } else {
                sb.append(val.intValue());
            }
            if (i + 1 < vals.size()) {
                sb.append(", ");
                if ((i + 1) % 16 == 0) {
                    sb.append("\n    ");
                }
            }
        }
        sb.append("\n);\n");
    }

    private static void emitFunctionPrototype(
            StringBuilder sb,
            ConceptFunction fn,
            EmitOptions options) {
        sb.append(mapType(fn.returnType(), options))
                .append(' ')
                .append(sanitizeGlslIdent(fn.name()))
                .append('(');
        List<ConceptParam> params = fn.parameters();
        for (int i = 0; i < params.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            ConceptParam p = params.get(i);
            sb.append(mapType(p.type(), options)).append(' ').append(sanitizeGlslIdent(p.name()));
        }
        sb.append(");\n");
    }

    private static void emitFunction(
            StringBuilder sb,
            ConceptFunction fn,
            EmitOptions options,
            Map<String, String> lutAliasMap) {
        sb.append(mapType(fn.returnType(), options))
                .append(' ')
                .append(sanitizeGlslIdent(fn.name()))
                .append('(');
        List<ConceptParam> params = fn.parameters();
        Set<String> declared = new HashSet<>();
        for (int i = 0; i < params.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            ConceptParam p = params.get(i);
            String pname = sanitizeGlslIdent(p.name());
            declared.add(pname);
            sb.append(mapType(p.type(), options)).append(' ').append(pname);
        }
        sb.append(") {\n");
        Set<String> explicitVarDecls = new HashSet<>();
        collectVarDeclNames(fn.body(), explicitVarDecls);
        for (Map.Entry<String, ConceptType> entry : fn.localTypes().entrySet()) {
            String localName = sanitizeGlslIdent(entry.getKey());
            if (!declared.contains(localName) && !explicitVarDecls.contains(localName)) {
                sb.append("    ")
                        .append(mapType(entry.getValue(), options))
                        .append(' ')
                        .append(localName)
                        .append(";\n");
                declared.add(localName);
            }
        }
        emitStatements(sb, fn.body(), options, lutAliasMap, declared, 1);
        sb.append("}\n");
    }

    private static void collectVarDeclNames(List<ConceptStmt> stmts, Set<String> out) {
        for (ConceptStmt stmt : stmts) {
            if (stmt instanceof ConceptStmt.VarDecl decl) {
                out.add(sanitizeGlslIdent(decl.name()));
            } else if (stmt instanceof ConceptStmt.If ifStmt) {
                collectVarDeclNames(ifStmt.thenBody(), out);
                collectVarDeclNames(ifStmt.elseBody(), out);
            } else if (stmt instanceof ConceptStmt.While whileStmt) {
                collectVarDeclNames(whileStmt.body(), out);
            }
        }
    }

    private static void emitComputeMain(
            StringBuilder sb,
            ConceptKernel3D kernel,
            EmitOptions options,
            OpenClBackendEmitter.CoarseInterpSpec coarseSpec) {
        ConceptFunction target = kernel.targetFunction();
        String fpType = mapType(ConceptType.F64, options);
        BatchLayout layout = options.batchLayout();

        sb.append("// Entry point for concept kernel: ").append(sanitizeComment(kernel.kernelName())).append('\n');
        sb.append("void main() {\n");
        sb.append("    uint gid = gl_GlobalInvocationID.x;\n");

        // Extra uniform parameters unpacked from push_constants pc[8..15]
        // (When coarseSpec != null on SECTION_PALETTE_FILL_U2, the leading K extra params are coarse channels.)
        List<ConceptParam> extras = kernel.extraUniformParams();
        int skipCoarse = (coarseSpec != null && layout == BatchLayout.SECTION_PALETTE_FILL_U2)
                ? coarseSpec.coarseFunctionNames().size()
                : 0;
        int pcSlot = 8;
        for (int ei = skipCoarse; ei < extras.size(); ei++) {
            ConceptParam extra = extras.get(ei);
            String ename = sanitizeGlslIdent(extra.name());
            if (extra.type() == ConceptType.I64) {
                sb.append("    int64_t ")
                        .append(ename)
                        .append(" = (int64_t(uint(pc[")
                        .append(pcSlot)
                        .append("]))) | (int64_t(uint(pc[")
                        .append(pcSlot + 1)
                        .append("])) << 32L);\n");
                pcSlot += 2;
            } else if (extra.type() == ConceptType.F32
                    || (extra.type() == ConceptType.F64
                            && options.fpPrecision() == FloatingPointPrecision.DOWNCAST_FP32)) {
                sb.append("    float ")
                        .append(ename)
                        .append(" = intBitsToFloat(pc[")
                        .append(pcSlot)
                        .append("]);\n");
                pcSlot++;
            } else if (extra.type() == ConceptType.F64) {
                sb.append("    double ")
                        .append(ename)
                        .append(" = packDouble2x32(uvec2(uint(pc[")
                        .append(pcSlot)
                        .append("]), uint(pc[")
                        .append(pcSlot + 1)
                        .append("])));\n");
                pcSlot += 2;
            } else if (extra.type() == ConceptType.BOOL) {
                sb.append("    bool ")
                        .append(ename)
                        .append(" = (pc[")
                        .append(pcSlot)
                        .append("] != 0);\n");
                pcSlot++;
            } else {
                sb.append("    int ")
                        .append(ename)
                        .append(" = pc[")
                        .append(pcSlot)
                        .append("];\n");
                pcSlot++;
            }
        }

        switch (layout) {
            case SINGLE_POINT -> {
                sb.append("    uint dim_x = uint(pc[0]);\n");
                sb.append("    uint dim_y = uint(pc[1]);\n");
                sb.append("    uint dim_z = uint(pc[2]);\n");
                sb.append("    uint total = dim_x * dim_y * dim_z;\n");
                sb.append("    if (gid >= total) return;\n");
                sb.append("    uint gx = gid % dim_x;\n");
                sb.append("    uint rem = gid / dim_x;\n");
                sb.append("    uint gz = rem % dim_z;\n");
                sb.append("    uint gy = rem / dim_z;\n");
                sb.append("    ").append(fpType).append(" ox = ").append(fpType).append("(intBitsToFloat(pc[4]));\n");
                sb.append("    ").append(fpType).append(" oy = ").append(fpType).append("(intBitsToFloat(pc[5]));\n");
                sb.append("    ").append(fpType).append(" oz = ").append(fpType).append("(intBitsToFloat(pc[6]));\n");
                sb.append("    ").append(fpType).append(" sc = ").append(fpType).append("(intBitsToFloat(pc[7]));\n");
                String call = buildTargetCall(
                        target,
                        new String[] {
                            "(ox + " + fpType + "(gx) * sc)",
                            "(oy + " + fpType + "(gy) * sc)",
                            "(oz + " + fpType + "(gz) * sc)"
                        },
                        new String[] { "(int(gx) + int(ox))", "(int(gy) + int(oy))", "(int(gz) + int(oz))" },
                        options);
                sb.append("    out_values[gid] = ").append(call).append(";\n");
            }
            case CORNER_GRID_4X8X4 -> {
                // 5 * 3 * 5 = 75 corners per 16x16x16 section (4x8x4 cells)
                sb.append("    uint batch_count = uint(pc[3]);\n");
                sb.append("    uint total = batch_count * 75u;\n");
                sb.append("    if (gid >= total) return;\n");
                sb.append("    uint tile = gid / 75u;\n");
                sb.append("    uint local_idx = gid - tile * 75u;\n");
                sb.append("    uint cx = local_idx % 5u;\n");
                sb.append("    uint cz = (local_idx / 5u) % 5u;\n");
                sb.append("    uint cy = local_idx / 25u;\n");
                sb.append("    int bx = in_data[tile * 4u + 0u] + int(cx << 2u);\n");
                sb.append("    int by = in_data[tile * 4u + 1u] + int(cy << 3u);\n");
                sb.append("    int bz = in_data[tile * 4u + 2u] + int(cz << 2u);\n");
                String call = buildTargetCall(
                        target,
                        new String[] { fpType + "(bx)", fpType + "(by)", fpType + "(bz)" },
                        new String[] { "bx", "by", "bz" },
                        options);
                sb.append("    out_values[gid] = ").append(call).append(";\n");
            }
            case SECTION_4096_VOXEL -> {
                sb.append("    uint batch_count = uint(pc[3]);\n");
                sb.append("    uint total = batch_count * 4096u;\n");
                sb.append("    if (gid >= total) return;\n");
                sb.append("    uint tile = gid >> 12u;\n");
                sb.append("    uint vox = gid & 4095u;\n");
                sb.append("    uint lx = vox & 15u;\n");
                sb.append("    uint lz = (vox >> 4u) & 15u;\n");
                sb.append("    uint ly = (vox >> 8u) & 15u;\n");
                sb.append("    int bx = in_data[tile * 4u + 0u] + int(lx);\n");
                sb.append("    int by = in_data[tile * 4u + 1u] + int(ly);\n");
                sb.append("    int bz = in_data[tile * 4u + 2u] + int(lz);\n");
                String call = buildTargetCall(
                        target,
                        new String[] { fpType + "(bx)", fpType + "(by)", fpType + "(bz)" },
                        new String[] { "bx", "by", "bz" },
                        options);
                sb.append("    out_values[gid] = ").append(call).append(";\n");
            }
            case DENSITY_VOLUME_BATCH_F32 -> {
                sb.append("    uint sx = uint(pc[0]);\n");
                sb.append("    uint sy = uint(pc[1]);\n");
                sb.append("    uint sz = uint(pc[2]);\n");
                sb.append("    uint batch_count = uint(pc[3]);\n");
                sb.append("    int step_x = pc[4] > 0 ? pc[4] : 1;\n");
                sb.append("    int step_y = pc[5] > 0 ? pc[5] : 1;\n");
                sb.append("    int step_z = pc[6] > 0 ? pc[6] : 1;\n");
                sb.append("    uint vol_size = sx * sy * sz;\n");
                sb.append("    if (gid >= batch_count * vol_size) return;\n");
                sb.append("    uint tile = gid / vol_size;\n");
                sb.append("    uint rem = gid - tile * vol_size;\n");
                sb.append("    uint ly = rem % sy;\n");
                sb.append("    uint col = rem / sy;\n");
                sb.append("    uint lx = col % sx;\n");
                sb.append("    uint lz = col / sx;\n");
                sb.append("    int bx = in_data[tile * 4u + 0u] + int(lx) * step_x;\n");
                sb.append("    int by = in_data[tile * 4u + 1u] + int(ly) * step_y;\n");
                sb.append("    int bz = in_data[tile * 4u + 2u] + int(lz) * step_z;\n");
                String call = buildTargetCall(
                        target,
                        new String[] { fpType + "(bx)", fpType + "(by)", fpType + "(bz)" },
                        new String[] { "bx", "by", "bz" },
                        options);
                sb.append("    out_values[gid] = float(").append(call).append(");\n");
            }
            case SECTION_4096_LCA_NIBBLE_PACKED, SECTION_PALETTE_FILL_U2 -> {
                // 256 invocations per section, each packs 16 voxels (x = 0..15) into 1 uint32 (2-bit) or 2 uint32s (4-bit)
                boolean isU2 = layout == BatchLayout.SECTION_PALETTE_FILL_U2;
                sb.append("    uint batch_count = uint(pc[3]);\n");
                sb.append("    uint tile = gid >> 8u;\n");
                sb.append("    if (tile >= batch_count) return;\n");
                sb.append("    uint row = gid & 255u;\n");
                sb.append("    uint lz = row & 15u;\n");
                sb.append("    uint ly = (row >> 4u) & 15u;\n");
                sb.append("    int ox = in_data[tile * 4u + 0u];\n");
                sb.append("    int oy = in_data[tile * 4u + 1u];\n");
                sb.append("    int oz = in_data[tile * 4u + 2u];\n");
                sb.append("    int sea_level = pc[4];\n");
                sb.append("    int deep_fluid_y = pc[5];\n");
                if (isU2 && coarseSpec != null) {
                    emitCoarseSectionPaletteFillU2Body(sb, target, options, coarseSpec);
                } else if (isU2) {
                    sb.append("    uint packed = 0u;\n");
                    sb.append("    uint row_mask = 0u;\n");
                    sb.append("    uint row_non_air = 0u;\n");
                    sb.append("    uint row_fluid = 0u;\n");
                    sb.append("    for (uint lx = 0u; lx < 16u; lx++) {\n");
                    sb.append("        int bx = ox + int(lx);\n");
                    sb.append("        int by = oy + int(ly);\n");
                    sb.append("        int bz = oz + int(lz);\n");
                    String call = buildTargetCall(
                            target,
                            new String[] { fpType + "(bx)", fpType + "(by)", fpType + "(bz)" },
                            new String[] { "bx", "by", "bz" },
                            options);
                    sb.append("        float d = float(").append(call).append(");\n");
                    sb.append("        uint code = (d > 0.0) ? 1u : ((by < deep_fluid_y) ? 3u : ((by < sea_level) ? 2u : 0u));\n");
                    sb.append("        packed |= (code << (lx * 2u));\n");
                    sb.append("        row_mask |= (1u << code);\n");
                    sb.append("        if (code != 0u) row_non_air++;\n");
                    sb.append("        if (code >= 2u) row_fluid++;\n");
                    sb.append("    }\n");
                    sb.append("    out_values[gid] = packed;\n");
                    sb.append("    if (pc[6] != 0) {\n");
                    sb.append("        uint lid = gl_LocalInvocationID.x;\n");
                    sb.append("        lf_sec_mask[lid] = row_mask;\n");
                    sb.append("        lf_sec_non_air[lid] = row_non_air;\n");
                    sb.append("        lf_sec_fluid[lid] = row_fluid;\n");
                    sb.append("        for (uint stride = 128u; stride > 0u; stride >>= 1u) {\n");
                    sb.append("            barrier();\n");
                    sb.append("            if (lid < stride) {\n");
                    sb.append("                lf_sec_mask[lid] |= lf_sec_mask[lid + stride];\n");
                    sb.append("                lf_sec_non_air[lid] += lf_sec_non_air[lid + stride];\n");
                    sb.append("                lf_sec_fluid[lid] += lf_sec_fluid[lid + stride];\n");
                    sb.append("            }\n");
                    sb.append("        }\n");
                    sb.append("        if (lid == 0u) {\n");
                    sb.append("            aux_data[tile * 2u + 0u] = (lf_sec_non_air[0] & 0xFFFFu) | ((lf_sec_fluid[0] & 0xFFFFu) << 16u);\n");
                    sb.append("            aux_data[tile * 2u + 1u] = (lf_sec_mask[0] & 0xFFFFu);\n");
                    sb.append("        }\n");
                    sb.append("    }\n");
                } else {
                    sb.append("    uint lo = 0u;\n");
                    sb.append("    uint hi = 0u;\n");
                    sb.append("    for (uint lx = 0u; lx < 16u; lx++) {\n");
                    sb.append("        int bx = ox + int(lx);\n");
                    sb.append("        int by = oy + int(ly);\n");
                    sb.append("        int bz = oz + int(lz);\n");
                    String call = buildTargetCall(
                            target,
                            new String[] { fpType + "(bx)", fpType + "(by)", fpType + "(bz)" },
                            new String[] { "bx", "by", "bz" },
                            options);
                    sb.append("        float d = float(").append(call).append(");\n");
                    sb.append("        uint nib = (d > 0.0) ? 1u : ((by < sea_level) ? 2u : 0u);\n");
                    sb.append("        if (lx < 8u) lo |= (nib << (lx * 4u)); else hi |= (nib << ((lx - 8u) * 4u));\n");
                    sb.append("    }\n");
                    sb.append("    out_values[gid * 2u + 0u] = lo;\n");
                    sb.append("    out_values[gid * 2u + 1u] = hi;\n");
                }
            }
            default -> {
                // CORNER_SLICE_5X49_PACKED: 5 x 49 = 245 corners per slice
                sb.append("    uint batch_count = uint(pc[3]);\n");
                sb.append("    uint total = batch_count * 245u;\n");
                sb.append("    if (gid >= total) return;\n");
                sb.append("    uint tile = gid / 245u;\n");
                sb.append("    uint local_idx = gid - tile * 245u;\n");
                sb.append("    uint cx = local_idx % 5u;\n");
                sb.append("    uint cy = local_idx / 5u;\n");
                sb.append("    int bx = in_data[tile * 4u + 0u] + int(cx << 2u);\n");
                sb.append("    int by = in_data[tile * 4u + 1u] + int(cy << 3u);\n");
                sb.append("    int bz = in_data[tile * 4u + 2u];\n");
                String call = buildTargetCall(
                        target,
                        new String[] { fpType + "(bx)", fpType + "(by)", fpType + "(bz)" },
                        new String[] { "bx", "by", "bz" },
                        options);
                sb.append("    out_values[gid] = ").append(call).append(";\n");
            }
        }
        sb.append("}\n");
    }

    private static void emitCoarseSectionPaletteFillU2Body(
            StringBuilder sb,
            ConceptFunction target,
            EmitOptions options,
            OpenClBackendEmitter.CoarseInterpSpec coarseSpec) {
        int cellXz = coarseSpec.cellSizeXz();
        int cellY = coarseSpec.cellSizeY();
        int nx = coarseSpec.gridSizeXz();
        int nCoarse = coarseSpec.pointsPerChannel();
        int chCount = coarseSpec.coarseFunctionNames().size();
        int totalCoarse = chCount * nCoarse;
        int cellsY = 16 / cellY;
        float invCellXz = 1.0f / (float) cellXz;
        float invCellY = 1.0f / (float) cellY;
        int strideZ = nx;
        int strideY = nx * nx;

        sb.append("    uint lid = gl_LocalInvocationID.x;\n");
        sb.append("    for (uint task = lid; task < ").append(totalCoarse).append("u; task += 256u) {\n");
        sb.append("        int ch = int(task) / ").append(nCoarse).append(";\n");
        sb.append("        int cidx = int(task) - ch * ").append(nCoarse).append(";\n");
        sb.append("        int cx = cidx % ").append(nx).append(";\n");
        sb.append("        int ctmp = cidx / ").append(nx).append(";\n");
        sb.append("        int cz = ctmp % ").append(nx).append(";\n");
        sb.append("        int cy = ctmp / ").append(nx).append(";\n");
        sb.append("        int gx = ox + cx * ").append(cellXz).append(";\n");
        sb.append("        int gy = oy + cy * ").append(cellY).append(";\n");
        sb.append("        int gz = oz + cz * ").append(cellXz).append(";\n");
        sb.append("        float cval = 0.0;\n");
        sb.append("        switch (ch) {\n");
        for (int k = 0; k < chCount; k++) {
            String fnName = sanitizeGlslIdent(coarseSpec.coarseFunctionNames().get(k));
            sb.append("            case ").append(k).append(": cval = float(").append(fnName).append("(gx, gy, gz)); break;\n");
        }
        sb.append("            default: break;\n");
        sb.append("        }\n");
        sb.append("        lf_coarse[task] = cval;\n");
        sb.append("    }\n");
        sb.append("    barrier();\n");
        sb.append("    int lx = int(lid & 15u);\n");
        sb.append("    int lz_col = int((lid >> 4u) & 15u);\n");
        sb.append("    int bx = ox + lx;\n");
        sb.append("    int bz = oz + lz_col;\n");
        sb.append("    int col_cx = lx / ").append(cellXz).append(";\n");
        sb.append("    int col_cz = lz_col / ").append(cellXz).append(";\n");
        sb.append("    float col_fx = float(lx - col_cx * ").append(cellXz).append(") * ").append(formatFloat(invCellXz)).append(";\n");
        sb.append("    float col_fz = float(lz_col - col_cz * ").append(cellXz).append(") * ").append(formatFloat(invCellXz)).append(";\n");
        sb.append("    uint col_mask = 0u;\n");
        sb.append("    uint col_non_air = 0u;\n");
        sb.append("    uint col_fluid = 0u;\n");
        sb.append("    for (int cy = 0; cy < ").append(cellsY).append("; cy++) {\n");
        sb.append("        int cell_base = (cy * ").append(nx).append(" + col_cz) * ").append(nx).append(" + col_cx;\n");
        for (int k = 0; k < chCount; k++) {
            int chOff = k * nCoarse;
            sb.append("        int cb_").append(k).append(" = ").append(chOff).append(" + cell_base;\n");
            sb.append("        float c000_").append(k).append(" = lf_coarse[cb_").append(k).append("];\n");
            sb.append("        float c100_").append(k).append(" = lf_coarse[cb_").append(k).append(" + 1];\n");
            sb.append("        float c001_").append(k).append(" = lf_coarse[cb_").append(k).append(" + ").append(strideZ).append("];\n");
            sb.append("        float c101_").append(k).append(" = lf_coarse[cb_").append(k).append(" + ").append(strideZ + 1).append("];\n");
            sb.append("        float c010_").append(k).append(" = lf_coarse[cb_").append(k).append(" + ").append(strideY).append("];\n");
            sb.append("        float c110_").append(k).append(" = lf_coarse[cb_").append(k).append(" + ").append(strideY + 1).append("];\n");
            sb.append("        float c011_").append(k).append(" = lf_coarse[cb_").append(k).append(" + ").append(strideY + strideZ).append("];\n");
            sb.append("        float c111_").append(k).append(" = lf_coarse[cb_").append(k).append(" + ").append(strideY + strideZ + 1).append("];\n");
            sb.append("        float cz00_").append(k).append(" = c000_").append(k).append(" + col_fz * (c001_").append(k).append(" - c000_").append(k).append(");\n");
            sb.append("        float cz01_").append(k).append(" = c010_").append(k).append(" + col_fz * (c011_").append(k).append(" - c010_").append(k).append(");\n");
            sb.append("        float cz10_").append(k).append(" = c100_").append(k).append(" + col_fz * (c101_").append(k).append(" - c100_").append(k).append(");\n");
            sb.append("        float cz11_").append(k).append(" = c110_").append(k).append(" + col_fz * (c111_").append(k).append(" - c110_").append(k).append(");\n");
            sb.append("        float cx0_").append(k).append(" = cz00_").append(k).append(" + col_fx * (cz10_").append(k).append(" - cz00_").append(k).append(");\n");
            sb.append("        float cx1_").append(k).append(" = cz01_").append(k).append(" + col_fx * (cz11_").append(k).append(" - cz01_").append(k).append(");\n");
            sb.append("        float step_").append(k).append(" = (cx1_").append(k).append(" - cx0_").append(k).append(") * ").append(formatFloat(invCellY)).append(";\n");
        }
        sb.append("        for (int sub_y = 0; sub_y < ").append(cellY).append("; sub_y++) {\n");
        sb.append("            int ly_s = cy * ").append(cellY).append(" + sub_y;\n");
        sb.append("            int by = oy + ly_s;\n");
        List<ConceptParam> params = target.parameters();
        List<String> callArgs = new ArrayList<>(params.size());
        String fpType = mapType(ConceptType.F64, options);
        String[] intCoords = { "bx", "by", "bz" };
        String[] fpCoords = { fpType + "(bx)", fpType + "(by)", fpType + "(bz)" };
        for (int i = 0; i < Math.min(3, params.size()); i++) {
            ConceptParam p = params.get(i);
            if (p.type() == ConceptType.I64) {
                callArgs.add("int64_t(" + intCoords[i] + ")");
            } else if (p.type() == ConceptType.I32) {
                callArgs.add(intCoords[i]);
            } else {
                callArgs.add(fpCoords[i]);
            }
        }
        for (int k = 0; k < chCount; k++) {
            String chVar = "lf_ival_" + k;
            sb.append("            float ").append(chVar).append(" = cx0_").append(k).append(" + step_").append(k).append(" * float(sub_y);\n");
            if (3 + k < params.size() && params.get(3 + k).type() == ConceptType.F64 && options.fpPrecision() == FloatingPointPrecision.NATIVE_FP64) {
                callArgs.add("double(" + chVar + ")");
            } else {
                callArgs.add(chVar);
            }
        }
        String call = sanitizeGlslIdent(target.name()) + "(" + String.join(", ", callArgs) + ")";
        sb.append("            float d = float(").append(call).append(");\n");
        sb.append("            uint code = (d > 0.0) ? 1u : ((by < deep_fluid_y) ? 3u : ((by < sea_level) ? 2u : 0u));\n");
        sb.append("            col_mask |= (1u << code);\n");
        sb.append("            if (code != 0u) col_non_air++;\n");
        sb.append("            if (code >= 2u) col_fluid++;\n");
        sb.append("            lf_slice_codes[lid] = code;\n");
        sb.append("            barrier();\n");
        sb.append("            if (lid < 16u) {\n");
        sb.append("                uint row_base = lid << 4u;\n");
        sb.append("                uint packed = 0u;\n");
        sb.append("                for (uint rx = 0u; rx < 16u; rx++) {\n");
        sb.append("                    packed |= (lf_slice_codes[row_base + rx] << (rx << 1u));\n");
        sb.append("                }\n");
        sb.append("                out_values[(tile << 8u) + (uint(ly_s) << 4u) + lid] = packed;\n");
        sb.append("            }\n");
        sb.append("            barrier();\n");
        sb.append("        }\n");
        sb.append("    }\n");
        sb.append("    if (pc[6] != 0) {\n");
        sb.append("        lf_sec_mask[lid] = col_mask;\n");
        sb.append("        lf_sec_non_air[lid] = col_non_air;\n");
        sb.append("        lf_sec_fluid[lid] = col_fluid;\n");
        sb.append("        for (uint stride = 128u; stride > 0u; stride >>= 1u) {\n");
        sb.append("            barrier();\n");
        sb.append("            if (lid < stride) {\n");
        sb.append("                lf_sec_mask[lid] |= lf_sec_mask[lid + stride];\n");
        sb.append("                lf_sec_non_air[lid] += lf_sec_non_air[lid + stride];\n");
        sb.append("                lf_sec_fluid[lid] += lf_sec_fluid[lid + stride];\n");
        sb.append("            }\n");
        sb.append("        }\n");
        sb.append("        if (lid == 0u) {\n");
        sb.append("            aux_data[tile * 2u + 0u] = (lf_sec_non_air[0] & 0xFFFFu) | ((lf_sec_fluid[0] & 0xFFFFu) << 16u);\n");
        sb.append("            aux_data[tile * 2u + 1u] = (lf_sec_mask[0] & 0xFFFFu);\n");
        sb.append("        }\n");
        sb.append("    }\n");
    }

    private static String buildTargetCall(
            ConceptFunction target,
            String[] fpCoords,
            String[] intCoords,
            EmitOptions options) {
        List<ConceptParam> params = target.parameters();
        List<String> args = new ArrayList<>(params.size());
        if (params.size() == 2 && params.get(1).type() == ConceptType.I64) {
            ConceptType p0 = params.get(0).type();
            if (p0 == ConceptType.I64) {
                args.add("int64_t(" + intCoords[0] + ")");
            } else if (p0 == ConceptType.I32) {
                args.add(intCoords[0]);
            } else {
                args.add(fpCoords[0]);
            }
            args.add(params.get(1).name());
        } else {
            for (int i = 0; i < params.size(); i++) {
                ConceptParam p = params.get(i);
                if (i < 3) {
                    if (p.type() == ConceptType.I64) {
                        args.add("int64_t(" + intCoords[i] + ")");
                    } else if (p.type() == ConceptType.I32) {
                        args.add(intCoords[i]);
                    } else {
                        args.add(fpCoords[i]);
                    }
                } else {
                    args.add(sanitizeGlslIdent(p.name()));
                }
            }
        }
        return sanitizeGlslIdent(target.name()) + "(" + String.join(", ", args) + ")";
    }

    private static void emitStatements(
            StringBuilder sb,
            List<ConceptStmt> stmts,
            EmitOptions options,
            Map<String, String> lutAliasMap,
            Set<String> declared,
            int indent) {
        String pad = "    ".repeat(indent);
        for (ConceptStmt stmt : stmts) {
            if (stmt instanceof ConceptStmt.VarDecl decl) {
                String dname = sanitizeGlslIdent(decl.name());
                declared.add(dname);
                sb.append(pad)
                        .append(mapType(decl.type(), options))
                        .append(' ')
                        .append(dname);
                if (decl.initializer() != null) {
                    sb.append(" = ").append(emitExpr(decl.initializer(), options, lutAliasMap));
                }
                sb.append(";\n");
            } else if (stmt instanceof ConceptStmt.Assign assign) {
                String aname = sanitizeGlslIdent(assign.name());
                if (declared.add(aname)) {
                    sb.append(pad)
                            .append(mapType(assign.type(), options))
                            .append(' ')
                            .append(aname)
                            .append(" = ")
                            .append(emitExpr(assign.value(), options, lutAliasMap))
                            .append(";\n");
                } else {
                    sb.append(pad)
                            .append(aname)
                            .append(" = ")
                            .append(emitExpr(assign.value(), options, lutAliasMap))
                            .append(";\n");
                }
            } else if (stmt instanceof ConceptStmt.If ifStmt) {
                sb.append(pad)
                        .append("if (")
                        .append(emitExpr(ifStmt.condition(), options, lutAliasMap))
                        .append(") {\n");
                emitStatements(sb, ifStmt.thenBody(), options, lutAliasMap, new HashSet<>(declared), indent + 1);
                if (!ifStmt.elseBody().isEmpty()) {
                    sb.append(pad).append("} else {\n");
                    emitStatements(sb, ifStmt.elseBody(), options, lutAliasMap, new HashSet<>(declared), indent + 1);
                }
                sb.append(pad).append("}\n");
            } else if (stmt instanceof ConceptStmt.While whileStmt) {
                sb.append(pad)
                        .append("while (")
                        .append(emitExpr(whileStmt.condition(), options, lutAliasMap))
                        .append(") {\n");
                emitStatements(sb, whileStmt.body(), options, lutAliasMap, new HashSet<>(declared), indent + 1);
                sb.append(pad).append("}\n");
            } else if (stmt instanceof ConceptStmt.Return ret) {
                if (ret.value() == null) {
                    sb.append(pad).append("return;\n");
                } else {
                    sb.append(pad)
                            .append("return ")
                            .append(emitExpr(ret.value(), options, lutAliasMap))
                            .append(";\n");
                }
            } else if (stmt instanceof ConceptStmt.StoreBuffer3D store) {
                sb.append(pad)
                        .append(store.bufferName())
                        .append("[")
                        .append(emitExpr(store.linearIndex(), options, lutAliasMap))
                        .append("] = ")
                        .append(emitExpr(store.value(), options, lutAliasMap))
                        .append(";\n");
            } else {
                throw new UnsupportedOperationException(
                        "VulkanSpirvBackendEmitter does not yet lower stateful statement: " + stmt.getClass().getSimpleName());
            }
        }
    }

    private static String emitExpr(
            ConceptExpr expr,
            EmitOptions options,
            Map<String, String> lutAliasMap) {
        if (expr instanceof ConceptExpr.Var v) {
            return sanitizeGlslIdent(v.name());
        }
        if (expr instanceof ConceptExpr.IntConst c) {
            int val = c.value();
            if (val == Integer.MIN_VALUE) {
                return "(-2147483647 - 1)";
            }
            return val < 0 ? "(" + val + ")" : Integer.toString(val);
        }
        if (expr instanceof ConceptExpr.LongConst c) {
            return formatLong(c.value());
        }
        if (expr instanceof ConceptExpr.FloatConst c) {
            return formatFloat(c.value());
        }
        if (expr instanceof ConceptExpr.DoubleConst c) {
            if (options.fpPrecision() == FloatingPointPrecision.DOWNCAST_FP32) {
                return formatFloat((float) c.value());
            }
            return formatDouble(c.value());
        }
        if (expr instanceof ConceptExpr.BoolConst c) {
            return Boolean.toString(c.value());
        }
        if (expr instanceof ConceptExpr.UnaryOp u) {
            String operand = emitExpr(u.operand(), options, lutAliasMap);
            if (u.op() == UnaryOperator.BIT_NOT) {
                return "(~" + operand + ")";
            }
            return "(" + u.op().symbol() + operand + ")";
        }
        if (expr instanceof ConceptExpr.Cast cast) {
            return mapType(cast.targetType(), options) + "(" + emitExpr(cast.operand(), options, lutAliasMap) + ")";
        }
        if (expr instanceof ConceptExpr.Ternary tern) {
            return "((" + emitExpr(tern.condition(), options, lutAliasMap) + ") ? ("
                    + emitExpr(tern.thenExpr(), options, lutAliasMap) + ") : ("
                    + emitExpr(tern.elseExpr(), options, lutAliasMap) + "))";
        }
        if (expr instanceof ConceptExpr.LutLoad load) {
            String sym = sanitizeGlslIdent(lutAliasMap.getOrDefault(load.lutSymbol(), load.lutSymbol()));
            return sym + "[int(" + emitExpr(load.index(), options, lutAliasMap) + ")]";
        }
        if (expr instanceof ConceptExpr.MathIntrinsic math) {
            List<String> args = new ArrayList<>(math.arguments().size());
            for (ConceptExpr a : math.arguments()) {
                args.add(emitExpr(a, options, lutAliasMap));
            }
            boolean arg0I64 = !math.arguments().isEmpty() && math.arguments().get(0).type() == ConceptType.I64;
            return switch (math.kind()) {
                case FLOOR -> "floor(" + args.get(0) + ")";
                case CEIL -> "ceil(" + args.get(0) + ")";
                case ROUND -> "round(" + args.get(0) + ")";
                case SQRT -> "sqrt(" + args.get(0) + ")";
                case ABS -> "abs(" + args.get(0) + ")";
                case SIN -> "sin(" + args.get(0) + ")";
                case COS -> "cos(" + args.get(0) + ")";
                case TAN -> "tan(" + args.get(0) + ")";
                case ATAN2 -> "atan(" + args.get(0) + ", " + args.get(1) + ")";
                case EXP -> "exp(" + args.get(0) + ")";
                case LOG -> "log(" + args.get(0) + ")";
                case POW -> "pow(" + args.get(0) + ", " + args.get(1) + ")";
                case MIN -> "min(" + args.get(0) + ", " + args.get(1) + ")";
                case MAX -> "max(" + args.get(0) + ", " + args.get(1) + ")";
                case FMA -> "fma(" + args.get(0) + ", " + args.get(1) + ", " + args.get(2) + ")";
                case IS_FINITE -> "(!isnan(" + args.get(0) + ") && !isinf(" + args.get(0) + "))";
                case IS_NAN -> "isnan(" + args.get(0) + ")";
                case POPCOUNT -> arg0I64
                        ? "lf_popcount64(" + args.get(0) + ")"
                        : "bitCount(uint(" + args.get(0) + "))";
                case CLZ -> arg0I64
                        ? "lf_clz64(" + args.get(0) + ")"
                        : "((uint(" + args.get(0) + ") == 0u) ? 32 : (31 - findMSB(uint(" + args.get(0) + "))))";
                case CTZ -> arg0I64
                        ? "lf_ctz64(" + args.get(0) + ")"
                        : "((uint(" + args.get(0) + ") == 0u) ? 32 : findLSB(uint(" + args.get(0) + ")))";
            };
        }
        if (expr instanceof ConceptExpr.Call call) {
            List<String> args = new ArrayList<>(call.arguments().size());
            for (ConceptExpr a : call.arguments()) {
                args.add(emitExpr(a, options, lutAliasMap));
            }
            return sanitizeGlslIdent(call.methodName()) + "(" + String.join(", ", args) + ")";
        }
        if (expr instanceof ConceptExpr.BinaryOp bin) {
            String l = emitExpr(bin.left(), options, lutAliasMap);
            String r = emitExpr(bin.right(), options, lutAliasMap);
            if (bin.op() == BinaryOperator.USHR) {
                if (bin.type() == ConceptType.I64) {
                    return "int64_t(uint64_t(" + l + ") >> (uint(" + r + ") & 63u))";
                }
                return "int(uint(" + l + ") >> (uint(" + r + ") & 31u))";
            }
            if (bin.op() == BinaryOperator.SHL || bin.op() == BinaryOperator.SHR) {
                String mask = bin.type() == ConceptType.I64 ? "63u" : "31u";
                return "((" + l + ") " + bin.op().symbol() + " (uint(" + r + ") & " + mask + "))";
            }
            if (bin.op() == BinaryOperator.REM && bin.type().isFloatingPoint()) {
                return "((" + l + ") - (" + r + ") * trunc((" + l + ") / (" + r + ")))";
            }
            if (bin.type() == ConceptType.BOOL) {
                if (bin.op() == BinaryOperator.BIT_AND) {
                    return "((" + l + ") && (" + r + "))";
                }
                if (bin.op() == BinaryOperator.BIT_OR) {
                    return "((" + l + ") || (" + r + "))";
                }
                if (bin.op() == BinaryOperator.BIT_XOR) {
                    return "((" + l + ") != (" + r + "))";
                }
            }
            return "((" + l + ") " + bin.op().symbol() + " (" + r + "))";
        }
        throw new UnsupportedOperationException(
                "VulkanSpirvBackendEmitter does not yet lower expression: " + expr.getClass().getSimpleName());
    }

    private static boolean moduleUsesInt64(ConceptModule module) {
        for (ConceptLut lut : module.lookupTables()) {
            if (lut.elementType() == ConceptType.I64) {
                return true;
            }
        }
        for (ConceptFunction fn : module.helperFunctions()) {
            if (functionUsesInt64(fn)) {
                return true;
            }
        }
        if (functionUsesInt64(module.entryFunction())) {
            return true;
        }
        if (module.kernel3D() != null) {
            for (ConceptParam p : module.kernel3D().extraUniformParams()) {
                if (p.type() == ConceptType.I64) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean functionUsesInt64(ConceptFunction fn) {
        if (fn.returnType() == ConceptType.I64) {
            return true;
        }
        for (ConceptParam p : fn.parameters()) {
            if (p.type() == ConceptType.I64) {
                return true;
            }
        }
        return stmtsUseInt64(fn.body());
    }

    private static boolean stmtsUseInt64(List<ConceptStmt> stmts) {
        for (ConceptStmt s : stmts) {
            if (s instanceof ConceptStmt.VarDecl v) {
                if (v.type() == ConceptType.I64 || (v.initializer() != null && exprUsesInt64(v.initializer()))) {
                    return true;
                }
            } else if (s instanceof ConceptStmt.Assign a) {
                if (a.type() == ConceptType.I64 || exprUsesInt64(a.value())) {
                    return true;
                }
            } else if (s instanceof ConceptStmt.If i) {
                if (exprUsesInt64(i.condition()) || stmtsUseInt64(i.thenBody()) || stmtsUseInt64(i.elseBody())) {
                    return true;
                }
            } else if (s instanceof ConceptStmt.While w) {
                if (exprUsesInt64(w.condition()) || stmtsUseInt64(w.body())) {
                    return true;
                }
            } else if (s instanceof ConceptStmt.Return r) {
                if (r.value() != null && exprUsesInt64(r.value())) {
                    return true;
                }
            } else if (s instanceof ConceptStmt.StoreBuffer3D st) {
                if (exprUsesInt64(st.linearIndex()) || exprUsesInt64(st.value())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean exprUsesInt64(ConceptExpr e) {
        if (e.type() == ConceptType.I64) {
            return true;
        }
        if (e instanceof ConceptExpr.BinaryOp b) {
            return exprUsesInt64(b.left()) || exprUsesInt64(b.right());
        }
        if (e instanceof ConceptExpr.UnaryOp u) {
            return exprUsesInt64(u.operand());
        }
        if (e instanceof ConceptExpr.Cast c) {
            return c.targetType() == ConceptType.I64 || exprUsesInt64(c.operand());
        }
        if (e instanceof ConceptExpr.Ternary t) {
            return exprUsesInt64(t.condition()) || exprUsesInt64(t.thenExpr()) || exprUsesInt64(t.elseExpr());
        }
        if (e instanceof ConceptExpr.MathIntrinsic m) {
            for (ConceptExpr a : m.arguments()) {
                if (exprUsesInt64(a)) {
                    return true;
                }
            }
        }
        if (e instanceof ConceptExpr.Call c) {
            for (ConceptExpr a : c.arguments()) {
                if (exprUsesInt64(a)) {
                    return true;
                }
            }
        }
        if (e instanceof ConceptExpr.LutLoad l) {
            return exprUsesInt64(l.index());
        }
        return false;
    }

    private static String mapType(ConceptType type, EmitOptions options) {
        return switch (type) {
            case VOID -> "void";
            case BOOL -> "bool";
            case I32 -> "int";
            case I64 -> "int64_t";
            case F32 -> "float";
            case F64 -> options.fpPrecision() == FloatingPointPrecision.DOWNCAST_FP32 ? "float" : "double";
            case I32_ARRAY, GLOBAL_BUFFER_I32 -> "int";
            case I64_ARRAY -> "int64_t";
            case F64_ARRAY, GLOBAL_BUFFER_F64 ->
                options.fpPrecision() == FloatingPointPrecision.DOWNCAST_FP32 ? "float" : "double";
            case GLOBAL_BUFFER_F32 -> "float";
        };
    }

    private static String formatFloat(float v) {
        if (Float.isNaN(v)) {
            return "(0.0 / 0.0)";
        }
        if (Float.isInfinite(v)) {
            return v > 0 ? "(1.0 / 0.0)" : "(-1.0 / 0.0)";
        }
        String s = Float.toString(v);
        if (!s.contains(".") && !s.contains("e") && !s.contains("E")) {
            s = s + ".0";
        }
        return v < 0.0f ? "(" + s + ")" : s;
    }

    private static String formatDouble(double v) {
        if (Double.isNaN(v)) {
            return "(0.0LF / 0.0LF)";
        }
        if (Double.isInfinite(v)) {
            return v > 0 ? "(1.0LF / 0.0LF)" : "(-1.0LF / 0.0LF)";
        }
        String s = Double.toString(v);
        if (!s.contains(".") && !s.contains("e") && !s.contains("E")) {
            s = s + ".0";
        }
        s = s.toUpperCase(Locale.ROOT) + "LF";
        return v < 0.0 ? "(" + s + ")" : s;
    }

    private static String formatLong(long val) {
        if (val == Long.MIN_VALUE) {
            return "(-9223372036854775807L - 1L)";
        }
        return val < 0L ? "(" + val + "L)" : val + "L";
    }

    private static String sanitizeComment(String raw) {
        return raw == null ? "" : raw.replace('\r', ' ').replace('\n', ' ');
    }
}
