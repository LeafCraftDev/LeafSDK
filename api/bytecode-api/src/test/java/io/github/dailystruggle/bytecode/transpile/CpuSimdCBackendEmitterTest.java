package io.github.dailystruggle.bytecode.transpile;

import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.BinaryOperator;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptExpr;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptFunction;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptLut;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptModule;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptParam;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptStmt;
import io.github.dailystruggle.bytecode.transpile.BytecodeConceptIr.ConceptType;
import io.github.dailystruggle.bytecode.transpile.ConceptBackendEmitter.EmitOptions;
import io.github.dailystruggle.bytecode.transpile.ConceptBackendEmitter.TranspiledArtifact;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verification suite for {@link CpuSimdCBackendEmitter} ({@code goldleaf-ADR-029}).
 *
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @governedBy corpus-atlas-ADR-002
 * @trace REQ-CFG-ATLAS-001
 */
@DisplayName("CpuSimdCBackendEmitter (goldleaf-ADR-029)")
class CpuSimdCBackendEmitterTest {

    @Test
    @DisplayName("Registers c-simd backend and emits deterministic C11 with ABI handshake")
    void registersBackendAndEmitsDeterministicC11() throws IOException {
        ConceptBackendEmitter emitter = ConceptBackendEmitter.resolveBackend(CpuSimdCBackendEmitter.BACKEND_ID);
        assertEquals(CpuSimdCBackendEmitter.BACKEND_ID, emitter.backendId());
        assertEquals(".c", emitter.fileExtension());
        assertTrue(ConceptBackendEmitter.registeredBackends().contains("c-simd"));

        byte[] classBytes = loadClassBytes(BytecodeConceptTranspilerTest.SampleProceduralNoise.class);
        String owner = BytecodeConceptTranspilerTest.SampleProceduralNoise.class.getName().replace('.', '/');

        TranspiledArtifact a1 = ConceptBackendEmitter.transpile(
                List.of(classBytes),
                owner,
                "hashNoise",
                "c-simd",
                EmitOptions.gpuFp64());
        TranspiledArtifact a2 = ConceptBackendEmitter.transpile(
                List.of(classBytes),
                owner,
                "hashNoise",
                "c-simd",
                EmitOptions.gpuFp64());

        assertEquals(a1.sourceCode(), a2.sourceCode(), "Emission must be deterministic");
        assertTrue(a1.sourceCode().contains("goldleaf_worldgen_abi_version(void)"));
        assertTrue(a1.sourceCode().contains("gl_i64_ushr("), "Must lower JVM >>> via unsigned shift helper");
        assertTrue(a1.sourceCode().contains("__restrict__"), "3D grid kernel must use __restrict__");
        assertNotNull(a1.kernel3DName());

        TranspiledArtifact fp32 = ConceptBackendEmitter.transpile(
                List.of(classBytes),
                owner,
                "valueNoise1D",
                "c-simd",
                EmitOptions.gpuInt64Q32Fp32());
        assertTrue(fp32.sourceCode().contains("float "), "INT64_Q32_FP32 mode must emit float math");
        assertFalse(fp32.sourceCode().contains("double "), "INT64_Q32_FP32 mode must avoid FP64");
    }

    @Test
    @DisplayName("Strict IR-only emission rejects invalid identifiers and never interpolates raw module names")
    void enforcesStrictIrOnlySanitization() {
        CpuSimdCBackendEmitter emitter = new CpuSimdCBackendEmitter();

        assertThrows(IllegalArgumentException.class,
                () -> CpuSimdCBackendEmitter.validateIdentifier("foo; system(\"id\")", "test"));
        assertThrows(IllegalArgumentException.class,
                () -> CpuSimdCBackendEmitter.validateIdentifier("int", "test"));
        assertThrows(IllegalArgumentException.class,
                () -> CpuSimdCBackendEmitter.validateIdentifier("123bad", "test"));
        assertThrows(IllegalArgumentException.class,
                () -> CpuSimdCBackendEmitter.validateIdentifier("", "test"));

        ConceptLut lutA = new ConceptLut("evil/Owner", "A", "lut_a", ConceptType.I32, List.of(1, 2, 3, 4));
        ConceptLut lutB = new ConceptLut("evil/Owner", "B", "lut_b", ConceptType.I32, List.of(1, 2, 3, 4));
        ConceptFunction fn = new ConceptFunction(
                "evil/Owner",
                "eval_safe",
                "(I)I",
                List.of(new ConceptParam("idx", ConceptType.I32, 0)),
                ConceptType.I32,
                Map.of(),
                List.of(new ConceptStmt.Return(
                        new ConceptExpr.BinaryOp(
                                BinaryOperator.ADD,
                                new ConceptExpr.LutLoad("lut_a", new ConceptExpr.Var("idx", ConceptType.I32), ConceptType.I32),
                                new ConceptExpr.LutLoad("lut_b", new ConceptExpr.Var("idx", ConceptType.I32), ConceptType.I32),
                                ConceptType.I32))),
                false);

        String untrustedModuleName = "datapack:evil/* */ #include </etc/passwd>";
        ConceptModule module = new ConceptModule(untrustedModuleName, List.of(lutA, lutB), List.of(), fn, null);

        TranspiledArtifact artifact = emitter.emit(module, EmitOptions.gpuFp64());
        assertFalse(artifact.sourceCode().contains("/etc/passwd"), "Raw moduleName must never appear in C source");
        assertFalse(artifact.sourceCode().contains("datapack:evil"), "Raw moduleName must never appear in C source");
        assertTrue(artifact.sourceCode().contains("static const int32_t lut_a[4]"));
        assertFalse(artifact.sourceCode().contains("static const int32_t lut_b[4]"), "Identical LUTs must deduplicate");
    }

    @Test
    @DisplayName("Emitted C11 compiles with -Wall -Wextra -Werror and matches Java reference output")
    void compilesAndMatchesJavaReference(@TempDir Path tempDir) throws Exception {
        String compiler = findCompiler();
        if (compiler == null) {
            return;
        }

        byte[] classBytes = loadClassBytes(BytecodeConceptTranspilerTest.SampleProceduralNoise.class);
        String owner = BytecodeConceptTranspilerTest.SampleProceduralNoise.class.getName().replace('.', '/');

        TranspiledArtifact artifact = ConceptBackendEmitter.transpile(
                List.of(classBytes),
                owner,
                "hashNoise",
                "c-simd",
                EmitOptions.gpuFp64());

        Path generatedC = tempDir.resolve("hash_noise.c");
        Files.writeString(generatedC, artifact.sourceCode(), StandardCharsets.UTF_8);

        String driver = """
                #include <math.h>
                #include <stdint.h>
                #include <stdio.h>
                #include "hash_noise.c"

                int main(void) {
                    if (goldleaf_worldgen_abi_version() != 1) {
                        return 2;
                    }
                    double out[8];
                    int32_t rc = %s(out, 2, 2, 2, 10.0, 20.0, 30.0, 1.0, 123456789LL);
                    if (rc != 0) {
                        return 3;
                    }
                    for (int i = 0; i < 8; ++i) {
                        printf("%%.17g\\n", out[i]);
                    }
                    return 0;
                }
                """.formatted(artifact.kernel3DName());
        Path driverC = tempDir.resolve("driver.c");
        Path driverBin = tempDir.resolve("driver_bin");
        Files.writeString(driverC, driver, StandardCharsets.UTF_8);

        Process compile = new ProcessBuilder(
                compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function",
                driverC.toString(), "-o", driverBin.toString(), "-lm")
                .redirectErrorStream(true)
                .start();
        String compileOut = new String(compile.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(compile.waitFor(30, TimeUnit.SECONDS), "C compilation timed out");
        assertEquals(0, compile.exitValue(), "C11 compilation failed:\n" + compileOut);

        Process run = new ProcessBuilder(driverBin.toString())
                .redirectErrorStream(true)
                .start();
        String runOut = new String(run.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(run.waitFor(10, TimeUnit.SECONDS), "C driver timed out");
        assertEquals(0, run.exitValue(), "C driver failed:\n" + runOut);

        String[] lines = runOut.trim().split("\\R");
        assertEquals(8, lines.length);
        int idx = 0;
        for (int gy = 0; gy < 2; gy++) {
            for (int gz = 0; gz < 2; gz++) {
                for (int gx = 0; gx < 2; gx++) {
                    double expected = BytecodeConceptTranspilerTest.SampleProceduralNoise.hashNoise(
                            10L + gx, 20L + gy, 30L + gz, 123456789L);
                    double actual = Double.parseDouble(lines[idx++].trim());
                    assertEquals(expected, actual, 1e-12, "Mismatch at (" + gx + "," + gy + "," + gz + ")");
                }
            }
        }
    }

    @Test
    @DisplayName("emitFusedBiomeClimate6Module and emitSectionPaletteFillModule compile cleanly and match reference")
    void emitsAndExecutesBiomeClimate6AndSectionPaletteFill(@TempDir Path tempDir) throws Exception {
        String compiler = findCompiler();
        if (compiler == null) {
            return;
        }
        CpuSimdCBackendEmitter emitter = new CpuSimdCBackendEmitter();

        // 1. Shared 6-channel biome climate module
        List<ConceptParam> biomeParams = List.of(
                new ConceptParam("bx", ConceptType.I32, 0),
                new ConceptParam("by", ConceptType.I32, 1),
                new ConceptParam("bz", ConceptType.I32, 2),
                new ConceptParam("out_ch0", ConceptType.F32, 3),
                new ConceptParam("out_ch1", ConceptType.F32, 4),
                new ConceptParam("out_ch2", ConceptType.F32, 5),
                new ConceptParam("out_ch3", ConceptType.F32, 6),
                new ConceptParam("out_ch4", ConceptType.F32, 7),
                new ConceptParam("out_ch5", ConceptType.F32, 8));
        List<ConceptStmt> biomeStmts = List.of(
                new ConceptStmt.Assign("t0", ConceptType.F32,
                        new ConceptExpr.Cast(ConceptType.F32, new ConceptExpr.Var("bx", ConceptType.I32))),
                new ConceptStmt.Assign("out_ch0", ConceptType.F32, new ConceptExpr.Var("t0", ConceptType.F32)),
                new ConceptStmt.Assign("out_ch1", ConceptType.F32,
                        new ConceptExpr.Cast(ConceptType.F32, new ConceptExpr.Var("by", ConceptType.I32))),
                new ConceptStmt.Assign("out_ch2", ConceptType.F32,
                        new ConceptExpr.Cast(ConceptType.F32, new ConceptExpr.Var("bz", ConceptType.I32))),
                new ConceptStmt.Assign("out_ch3", ConceptType.F32, new ConceptExpr.FloatConst(0.25f)),
                new ConceptStmt.Assign("out_ch4", ConceptType.F32, new ConceptExpr.FloatConst(-0.5f)),
                new ConceptStmt.Assign("out_ch5", ConceptType.F32, new ConceptExpr.FloatConst(0.75f)));
        ConceptFunction biomeEntry = new ConceptFunction(
                "test/Biome", "evalBiomeClimate6", "(IIIFFFFFF)V",
                biomeParams, ConceptType.VOID, Map.of("t0", ConceptType.F32), biomeStmts, true);
        ConceptModule biomeMod = new ConceptModule("biome_test", List.of(), List.of(), biomeEntry, null);
        TranspiledArtifact biomeArt = emitter.emitFusedBiomeClimate6Module(biomeMod, EmitOptions.gpuFp64());
        assertEquals(CpuSimdCBackendEmitter.BIOME_CLIMATE6_KERNEL_NAME, biomeArt.kernel3DName());

        // 2. Interpolated section palette fill module (1 coarse channel: 64 - gy, combiner: c0)
        ConceptFunction coarseFn = new ConceptFunction(
                "test/Terrain", "gl_coarse_0", "(III)F",
                List.of(
                        new ConceptParam("bx", ConceptType.I32, 0),
                        new ConceptParam("by", ConceptType.I32, 1),
                        new ConceptParam("bz", ConceptType.I32, 2)),
                ConceptType.F32,
                Map.of(),
                List.of(new ConceptStmt.Return(
                        new ConceptExpr.BinaryOp(
                                BinaryOperator.SUB,
                                new ConceptExpr.FloatConst(8.5f),
                                new ConceptExpr.Cast(ConceptType.F32, new ConceptExpr.Var("by", ConceptType.I32)),
                                ConceptType.F32))),
                false);
        ConceptFunction terrainEntry = new ConceptFunction(
                "test/Terrain", "evalDensity", "(IIIF)F",
                List.of(
                        new ConceptParam("bx", ConceptType.I32, 0),
                        new ConceptParam("by", ConceptType.I32, 1),
                        new ConceptParam("bz", ConceptType.I32, 2),
                        new ConceptParam("c0", ConceptType.F32, 3)),
                ConceptType.F32,
                Map.of(),
                List.of(new ConceptStmt.Return(new ConceptExpr.Var("c0", ConceptType.F32))),
                true);
        ConceptModule terrainMod = new ConceptModule("terrain_test", List.of(), List.of(coarseFn), terrainEntry, null);
        OpenClBackendEmitter.CoarseInterpSpec spec = new OpenClBackendEmitter.CoarseInterpSpec(4, 8, List.of("gl_coarse_0"));
        TranspiledArtifact terrainArt = emitter.emitSectionPaletteFillModule(terrainMod, spec, EmitOptions.gpuFp64());
        assertEquals(CpuSimdCBackendEmitter.SECTION_PALETTE_FILL_KERNEL_NAME, terrainArt.kernel3DName());

        Path biomeC = tempDir.resolve("biome.c");
        Path terrainC = tempDir.resolve("terrain.c");
        Files.writeString(biomeC, biomeArt.sourceCode(), StandardCharsets.UTF_8);
        Files.writeString(terrainC, terrainArt.sourceCode(), StandardCharsets.UTF_8);

        String driver = """
                #include <math.h>
                #include <stdint.h>
                #include <stdio.h>
                #include "biome.c"
                extern int32_t gl_cpu_section_palette_fill_chunk(
                    int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t*, uint16_t*);

                int main(void) {
                    float clim[4 * 2 * 4 * 6];
                    if (gl_cpu_biome_climate6_chunk(16, -64, 32, 2, clim) != 0) return 2;
                    /* Check lx=1, lz=2, ly=1 => bx=20, by=-60, bz=40 */
                    size_t off = (((size_t)1 + (size_t)2 * 4u) * 2u + 1u) * 6u;
                    if (clim[off] != 20.0f || clim[off + 1] != -60.0f || clim[off + 2] != 40.0f) return 3;
                    uint32_t words[256];
                    uint16_t meta[4];
                    /* y=0..8 => d>0 => solid (9*256=2304), y=9..11 => water (<12, 3*256=768), y=12..15 => air */
                    if (gl_cpu_section_palette_fill_chunk(0, 0, 0, 1, 12, -54, words, meta) != 0) return 4;
                    if (meta[0] != 3072u || meta[1] != 768u || meta[2] != 7u) return 5;
                    printf("OK\\n");
                    return 0;
                }
                """;
        Path driverC = tempDir.resolve("driver2.c");
        Path driverBin = tempDir.resolve("driver2_bin");
        Files.writeString(driverC, driver, StandardCharsets.UTF_8);

        // Compile terrain.c separately (avoid duplicate ABI symbol) and link with driver+biome
        Path terrainObj = tempDir.resolve("terrain.o");
        Process c1 = new ProcessBuilder(
                compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-c", terrainC.toString(), "-o", terrainObj.toString())
                .redirectErrorStream(true).start();
        String c1Out = new String(c1.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(c1.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, c1.exitValue(), "terrain.c compile failed:\n" + c1Out);

        Process c2 = new ProcessBuilder(
                compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-Wl,--allow-multiple-definition",
                driverC.toString(), terrainObj.toString(), "-o", driverBin.toString(), "-lm")
                .redirectErrorStream(true).start();
        String c2Out = new String(c2.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(c2.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, c2.exitValue(), "driver2 link failed:\n" + c2Out);

        Process run = new ProcessBuilder(driverBin.toString()).redirectErrorStream(true).start();
        String runOut = new String(run.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(run.waitFor(10, TimeUnit.SECONDS));
        assertEquals(0, run.exitValue(), "driver2 failed:\n" + runOut);
        assertEquals("OK", runOut.trim());
    }

    @Test
    @DisplayName("AVX2 8-wide SIMD matches scalar path bit-for-bit across LUT gather and divergent If branches")
    void avx2MatchesScalarBitExactWithLutGatherAndDivergentIf(@TempDir Path tempDir) throws Exception {
        String compiler = findCompiler();
        if (compiler == null) {
            return;
        }
        CpuSimdCBackendEmitter emitter = new CpuSimdCBackendEmitter();

        List<Number> lutVals = new java.util.ArrayList<>(16);
        for (int i = 0; i < 16; i++) {
            lutVals.add((i * 7 + 3) & 15);
        }
        BytecodeConceptIr.ConceptLut lut = new BytecodeConceptIr.ConceptLut(
                "test/Avx2Terrain", "TEST_LUT", "gl_test_lut", ConceptType.I32, lutVals);

        // Coarse channel: F64 floor + I32 LUT gather + F32 return
        ConceptExpr bxD = new ConceptExpr.Cast(ConceptType.F64, new ConceptExpr.Var("bx", ConceptType.I32));
        ConceptExpr byD = new ConceptExpr.Cast(ConceptType.F64, new ConceptExpr.Var("by", ConceptType.I32));
        ConceptExpr bzD = new ConceptExpr.Cast(ConceptType.F64, new ConceptExpr.Var("bz", ConceptType.I32));
        ConceptExpr idxExpr = new ConceptExpr.BinaryOp(
                BinaryOperator.BIT_AND,
                new ConceptExpr.BinaryOp(
                        BinaryOperator.ADD,
                        new ConceptExpr.Var("bx", ConceptType.I32),
                        new ConceptExpr.Var("bz", ConceptType.I32),
                        ConceptType.I32),
                new ConceptExpr.IntConst(15),
                ConceptType.I32);
        ConceptExpr lutValF = new ConceptExpr.Cast(
                ConceptType.F32,
                new ConceptExpr.LutLoad("gl_test_lut", idxExpr, ConceptType.I32));
        ConceptExpr coarseRet = new ConceptExpr.BinaryOp(
                BinaryOperator.SUB,
                new ConceptExpr.BinaryOp(
                        BinaryOperator.ADD,
                        new ConceptExpr.FloatConst(18.5f),
                        new ConceptExpr.BinaryOp(BinaryOperator.MUL, lutValF, new ConceptExpr.FloatConst(0.5f), ConceptType.F32),
                        ConceptType.F32),
                new ConceptExpr.Cast(
                        ConceptType.F32,
                        new ConceptExpr.MathIntrinsic(
                                BytecodeConceptIr.MathIntrinsicKind.FLOOR,
                                List.of(new ConceptExpr.BinaryOp(
                                        BinaryOperator.ADD,
                                        byD,
                                        new ConceptExpr.BinaryOp(
                                                BinaryOperator.MUL,
                                                new ConceptExpr.BinaryOp(BinaryOperator.SUB, bxD, bzD, ConceptType.F64),
                                                new ConceptExpr.DoubleConst(0.0625),
                                                ConceptType.F64),
                                        ConceptType.F64)),
                                ConceptType.F64)),
                ConceptType.F32);
        ConceptFunction coarseFn = new ConceptFunction(
                "test/Avx2Terrain", "gl_coarse_0", "(III)F",
                List.of(
                        new ConceptParam("bx", ConceptType.I32, 0),
                        new ConceptParam("by", ConceptType.I32, 1),
                        new ConceptParam("bz", ConceptType.I32, 2)),
                ConceptType.F32,
                Map.of(),
                List.of(new ConceptStmt.Return(coarseRet)),
                false);

        // Dense combiner with divergent ConceptStmt.If:
        // if (c0 >= -4.0f && c0 < 4.0f) { res = c0 + ((bx & 7) < 3 ? 2.0f : -2.0f); } else { res = c0; }
        ConceptExpr c0Var = new ConceptExpr.Var("c0", ConceptType.F32);
        ConceptExpr inBand = new ConceptExpr.BinaryOp(
                BinaryOperator.LOGICAL_AND,
                new ConceptExpr.BinaryOp(BinaryOperator.GE, c0Var, new ConceptExpr.FloatConst(-4.0f), ConceptType.BOOL),
                new ConceptExpr.BinaryOp(BinaryOperator.LT, c0Var, new ConceptExpr.FloatConst(4.0f), ConceptType.BOOL),
                ConceptType.BOOL);
        ConceptExpr laneMod = new ConceptExpr.BinaryOp(
                BinaryOperator.BIT_AND,
                new ConceptExpr.Var("bx", ConceptType.I32),
                new ConceptExpr.IntConst(7),
                ConceptType.I32);
        ConceptExpr laneBias = new ConceptExpr.Ternary(
                new ConceptExpr.BinaryOp(BinaryOperator.LT, laneMod, new ConceptExpr.IntConst(3), ConceptType.BOOL),
                new ConceptExpr.FloatConst(2.0f),
                new ConceptExpr.FloatConst(-2.0f),
                ConceptType.F32);
        ConceptStmt ifStmt = new ConceptStmt.If(
                inBand,
                List.of(new ConceptStmt.Assign("res", ConceptType.F32,
                        new ConceptExpr.BinaryOp(BinaryOperator.ADD, c0Var, laneBias, ConceptType.F32))),
                List.of(new ConceptStmt.Assign("res", ConceptType.F32, c0Var)));
        ConceptFunction terrainEntry = new ConceptFunction(
                "test/Avx2Terrain", "evalDensity", "(IIIF)F",
                List.of(
                        new ConceptParam("bx", ConceptType.I32, 0),
                        new ConceptParam("by", ConceptType.I32, 1),
                        new ConceptParam("bz", ConceptType.I32, 2),
                        new ConceptParam("c0", ConceptType.F32, 3)),
                ConceptType.F32,
                Map.of("res", ConceptType.F32),
                List.of(ifStmt, new ConceptStmt.Return(new ConceptExpr.Var("res", ConceptType.F32))),
                true);

        ConceptModule mod = new ConceptModule("avx2_parity", List.of(lut), List.of(coarseFn), terrainEntry, null);
        OpenClBackendEmitter.CoarseInterpSpec spec = new OpenClBackendEmitter.CoarseInterpSpec(4, 8, List.of("gl_coarse_0"));
        TranspiledArtifact art = emitter.emitSectionPaletteFillModule(mod, spec, EmitOptions.gpuFp64());
        assertTrue(art.sourceCode().contains("#if defined(__AVX2__)"));
        assertTrue(art.sourceCode().contains("#include <arm_neon.h>"));
        assertTrue(art.sourceCode().contains("#define GL_HAS_VEC8 1"));
        assertTrue(art.sourceCode().contains("!defined(GL_FORCE_SCALAR)"));
        assertTrue(art.sourceCode().contains("_mm256_i32gather_epi32"));
        assertTrue(art.sourceCode().contains("_mm256_movemask_ps"));

        Path srcC = tempDir.resolve("avx2_terrain.c");
        Files.writeString(srcC, art.sourceCode(), StandardCharsets.UTF_8);

        String driver = """
                #include <stdint.h>
                #include <stdio.h>
                #include "avx2_terrain.c"
                int main(void) {
                    uint32_t words[4 * 256];
                    uint16_t meta[4 * 4];
                    if (gl_cpu_section_palette_fill_chunk(-32, -16, 48, 4, 24, -8, words, meta) != 0) return 2;
                    uint64_t h = 1469598103934665603ULL;
                    for (int i = 0; i < 4 * 256; ++i) {
                        h ^= (uint64_t)words[i];
                        h *= 1099511628211ULL;
                    }
                    for (int i = 0; i < 4 * 4; ++i) {
                        h ^= (uint64_t)meta[i];
                        h *= 1099511628211ULL;
                    }
                    printf("%016llx\\n", (unsigned long long)h);
                    return 0;
                }
                """;
        Path driverC = tempDir.resolve("avx2_driver.c");
        Files.writeString(driverC, driver, StandardCharsets.UTF_8);

        Path scalarBin = tempDir.resolve("scalar_bin");
        Process cScalar = new ProcessBuilder(
                compiler, "-std=c11", "-O2", "-mno-avx2", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-variable",
                driverC.toString(), "-o", scalarBin.toString(), "-lm")
                .redirectErrorStream(true).start();
        String cScalarOut = new String(cScalar.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(cScalar.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, cScalar.exitValue(), "scalar compile failed:\n" + cScalarOut);

        Process rScalar = new ProcessBuilder(scalarBin.toString()).redirectErrorStream(true).start();
        String scalarHash = new String(rScalar.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        assertTrue(rScalar.waitFor(10, TimeUnit.SECONDS));
        assertEquals(0, rScalar.exitValue(), "scalar run failed: " + scalarHash);

        Path avx2Bin = tempDir.resolve("avx2_bin");
        Process cAvx2 = new ProcessBuilder(
                compiler, "-std=c11", "-O2", "-mavx2", "-mfma", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-variable",
                driverC.toString(), "-o", avx2Bin.toString(), "-lm")
                .redirectErrorStream(true).start();
        String cAvx2Out = new String(cAvx2.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(cAvx2.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, cAvx2.exitValue(), "avx2 compile failed:\n" + cAvx2Out);

        Process rAvx2 = new ProcessBuilder(avx2Bin.toString()).redirectErrorStream(true).start();
        String avx2Hash = new String(rAvx2.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        assertTrue(rAvx2.waitFor(10, TimeUnit.SECONDS));
        assertEquals(0, rAvx2.exitValue(), "avx2 run failed: " + avx2Hash);

        assertEquals(scalarHash, avx2Hash, "AVX2 8-wide SIMD output must match scalar path bit-for-bit");

        // Also verify emitTerrainU8Module matches 2-bit palette words bit-for-bit across AVX2 and scalar
        TranspiledArtifact u8Art = emitter.emitTerrainU8Module(mod, spec, EmitOptions.gpuFp64());
        assertEquals(CpuSimdCBackendEmitter.TERRAIN_U8_KERNEL_NAME, u8Art.entryFunctionName());
        Path u8C = tempDir.resolve("avx2_terrain_u8.c");
        Files.writeString(u8C, u8Art.sourceCode(), StandardCharsets.UTF_8);
        String u8Driver = """
                #include <stdint.h>
                #include <stdio.h>
                #include "avx2_terrain_u8.c"
                int main(void) {
                    uint8_t vox[4 * 4096];
                    if (gl_cpu_terrain_u8_chunk(-32, -16, 48, 4, 24, -8, 0, vox) != 0) return 2;
                    uint64_t h = 1469598103934665603ULL;
                    for (int i = 0; i < 4 * 4096; ++i) {
                        h ^= (uint64_t)vox[i];
                        h *= 1099511628211ULL;
                    }
                    printf("%016llx\\n", (unsigned long long)h);
                    return 0;
                }
                """;
        Path u8DriverC = tempDir.resolve("u8_driver.c");
        Files.writeString(u8DriverC, u8Driver, StandardCharsets.UTF_8);

        Path u8ScalarBin = tempDir.resolve("u8_scalar_bin");
        Process cU8S = new ProcessBuilder(
                compiler, "-std=c11", "-O2", "-mno-avx2", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-variable",
                u8DriverC.toString(), "-o", u8ScalarBin.toString(), "-lm")
                .redirectErrorStream(true).start();
        String cU8SOut = new String(cU8S.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(cU8S.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, cU8S.exitValue(), "u8 scalar compile failed:\n" + cU8SOut);
        Process rU8S = new ProcessBuilder(u8ScalarBin.toString()).redirectErrorStream(true).start();
        String u8ScalarHash = new String(rU8S.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        assertTrue(rU8S.waitFor(10, TimeUnit.SECONDS));
        assertEquals(0, rU8S.exitValue(), "u8 scalar run failed: " + u8ScalarHash);

        Path u8Avx2Bin = tempDir.resolve("u8_avx2_bin");
        Process cU8A = new ProcessBuilder(
                compiler, "-std=c11", "-O2", "-mavx2", "-mfma", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-variable",
                u8DriverC.toString(), "-o", u8Avx2Bin.toString(), "-lm")
                .redirectErrorStream(true).start();
        String cU8AOut = new String(cU8A.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(cU8A.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, cU8A.exitValue(), "u8 avx2 compile failed:\n" + cU8AOut);
        Process rU8A = new ProcessBuilder(u8Avx2Bin.toString()).redirectErrorStream(true).start();
        String u8Avx2Hash = new String(rU8A.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        assertTrue(rU8A.waitFor(10, TimeUnit.SECONDS));
        assertEquals(0, rU8A.exitValue(), "u8 avx2 run failed: " + u8Avx2Hash);

        assertEquals(u8ScalarHash, u8Avx2Hash, "AVX2 u8 terrain output must match scalar path bit-for-bit");

        // Verify emitMultiEntryHelpers emits pure standard C + 8-wide AVX2 _v8 counterparts and matches scalar
        CpuSimdCBackendEmitter.MultiEntryHelpersC multiC = emitter.emitMultiEntryHelpers(
                new ConceptModule("multi_c", List.of(lut), List.of(coarseFn), coarseFn, null),
                List.of("gl_coarse_0"),
                EmitOptions.gpuFp64(),
                true);
        assertFalse(multiC.helpersSource().contains("__global"));
        assertFalse(multiC.helpersSource().contains("__constant"));
        assertEquals(1, multiC.entryCallExprs().size());
        assertEquals("(float)(gl_coarse_0(bx, by, bz))", multiC.entryCallExprs().get(0));
        assertEquals(1, multiC.entryVec8CallExprs().size());
        assertEquals("gl_coarse_0_v8(bx_v8, by_v8, bz_v8)", multiC.entryVec8CallExprs().get(0));

        Path multiHeader = tempDir.resolve("multi_v8.c");
        Files.writeString(multiHeader, multiC.helpersSource(), StandardCharsets.UTF_8);
        String multiDriver = """
                #include <math.h>
                #include <stdint.h>
                #include <stdio.h>
                #include "multi_v8.c"
                int main(void) {
                    float scalar_out[8], vec_out[8];
                    int32_t bx_arr[8] = {-12, -8, -4, 0, 4, 8, 12, 16};
                    int32_t by_arr[8] = {-16, -8, 0, 8, 16, 24, 32, 40};
                    int32_t bz_arr[8] = {10, 14, 18, 22, 26, 30, 34, 38};
                    for (int i = 0; i < 8; ++i) {
                        int32_t bx = bx_arr[i], by = by_arr[i], bz = bz_arr[i];
                        scalar_out[i] = """ + multiC.entryCallExprs().get(0) + """
                ;
                    }
                #if defined(__AVX2__)
                    __m256i bx_v8 = _mm256_loadu_si256((const __m256i*)bx_arr);
                    __m256i by_v8 = _mm256_loadu_si256((const __m256i*)by_arr);
                    __m256i bz_v8 = _mm256_loadu_si256((const __m256i*)bz_arr);
                    __m256 v = """ + multiC.entryVec8CallExprs().get(0) + """
                ;
                    _mm256_storeu_ps(vec_out, v);
                    for (int i = 0; i < 8; ++i) {
                        if (fabsf(scalar_out[i] - vec_out[i]) > 1e-6f) {
                            fprintf(stderr, "mismatch at %d: %f vs %f\\n", i, scalar_out[i], vec_out[i]);
                            return 3;
                        }
                    }
                #endif
                    return 0;
                }
                """;
        Path multiDriverC = tempDir.resolve("multi_v8_driver.c");
        Files.writeString(multiDriverC, multiDriver, StandardCharsets.UTF_8);
        Path multiBin = tempDir.resolve("multi_v8_bin");
        Process cMulti = new ProcessBuilder(
                compiler, "-std=c11", "-O2", "-mavx2", "-mfma", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-variable",
                multiDriverC.toString(), "-o", multiBin.toString(), "-lm")
                .redirectErrorStream(true).start();
        String cMultiOut = new String(cMulti.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(cMulti.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, cMulti.exitValue(), "multi v8 compile failed:\n" + cMultiOut);
        Process rMulti = new ProcessBuilder(multiBin.toString()).redirectErrorStream(true).start();
        String rMultiOut = new String(rMulti.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        assertTrue(rMulti.waitFor(10, TimeUnit.SECONDS));
        assertEquals(0, rMulti.exitValue(), "multi v8 parity failed: " + rMultiOut);

        // Verify DynamicSeedConfig emits seed-independent C with explicit gl_perlin_padj_all / gl_perlin_origins
        // parameters and produces bit-exact AVX2 vs scalar output across distinct runtime seeds.
        ConceptLut dynPadj = new ConceptLut("test/Dyn", "padj", CpuSimdCBackendEmitter.LUT_PERLIN_PADJ, ConceptType.I32, List.of(0, 1, 2, 3));
        ConceptLut dynOrig = new ConceptLut("test/Dyn", "orig", CpuSimdCBackendEmitter.LUT_PERLIN_ORIGINS, ConceptType.F64, List.of(0.0, 0.0, 0.0));
        ConceptExpr.Var dynBx = new ConceptExpr.Var("bx", ConceptType.I32);
        ConceptExpr.Var dynBy = new ConceptExpr.Var("by", ConceptType.I32);
        ConceptExpr dynLookup = new ConceptExpr.BinaryOp(
                BinaryOperator.ADD,
                new ConceptExpr.Cast(
                        ConceptType.F64,
                        new ConceptExpr.LutLoad(
                                CpuSimdCBackendEmitter.LUT_PERLIN_PADJ,
                                new ConceptExpr.BinaryOp(BinaryOperator.BIT_AND, dynBx, new ConceptExpr.IntConst(3), ConceptType.I32),
                                ConceptType.I32)),
                new ConceptExpr.LutLoad(
                        CpuSimdCBackendEmitter.LUT_PERLIN_ORIGINS,
                        new ConceptExpr.IntConst(0),
                        ConceptType.F64),
                ConceptType.F64);
        ConceptFunction dynCoarse = new ConceptFunction(
                "test/DynCoarse", "gl_coarse_0", "(III)F",
                List.of(
                        new ConceptParam("bx", ConceptType.I32, 0),
                        new ConceptParam("by", ConceptType.I32, 1),
                        new ConceptParam("bz", ConceptType.I32, 2)),
                ConceptType.F32,
                Map.of(),
                List.of(new ConceptStmt.Return(new ConceptExpr.Cast(
                        ConceptType.F32,
                        new ConceptExpr.BinaryOp(
                                BinaryOperator.SUB,
                                dynLookup,
                                new ConceptExpr.Cast(ConceptType.F64, dynBy),
                                ConceptType.F64)))),
                false);
        ConceptModule dynMod = new ConceptModule("dyn_seed_mod", List.of(dynPadj, dynOrig), List.of(dynCoarse), terrainEntry, null);
        CpuSimdCBackendEmitter.DynamicSeedConfig dynCfg = new CpuSimdCBackendEmitter.DynamicSeedConfig(true, "gl_ovw_");
        TranspiledArtifact dynArt = emitter.emitTerrainU8Module(dynMod, spec, EmitOptions.gpuFp64(), dynCfg);
        assertEquals("gl_ovw_" + CpuSimdCBackendEmitter.TERRAIN_U8_KERNEL_NAME, dynArt.entryFunctionName());
        assertFalse(dynArt.sourceCode().contains("goldleaf_worldgen_abi_version"),
                "Prefixed multi-TU emission must omit duplicate abi_version export");
        assertFalse(dynArt.sourceCode().contains("static const int32_t gl_perlin_padj_all"),
                "DynamicSeedConfig must pass gl_perlin_padj_all as a parameter rather than static const");
        assertTrue(dynArt.sourceCode().contains("gl_f64x8_set1(gl_perlin_origins[0])"),
                "Constant-index LutLoad should broadcast directly in AVX2");

        Path dynC = tempDir.resolve("dyn_seed_u8.c");
        Files.writeString(dynC, dynArt.sourceCode(), StandardCharsets.UTF_8);
        String dynDriver = """
                #include <stdint.h>
                #include <stdio.h>
                #include "dyn_seed_u8.c"
                int main(void) {
                    int32_t padj1[4] = {10, 20, 30, 40};
                    double orig1[3] = {1.5, 2.5, 3.5};
                    int32_t padj2[4] = {-5, 7, 19, 31};
                    double orig2[3] = {-4.25, 0.75, 9.125};
                    uint8_t vox1[2 * 4096], vox2[2 * 4096], voxBeard0[2 * 4096], voxBeard5[2 * 4096];
                    if (gl_ovw_gl_cpu_terrain_u8_chunk(-16, 0, 16, 2, 12, -8, 0, vox1, padj1, orig1) != 0) return 2;
                    if (gl_ovw_gl_cpu_terrain_u8_chunk(-16, 0, 16, 2, 12, -8, 0, vox2, padj2, orig2) != 0) return 3;
                    if (gl_ovw_gl_cpu_terrain_u8_chunk_beard(-16, 0, 16, 2, 12, -8, 0, voxBeard0, NULL, 0, padj1, orig1) != 0) return 5;
                    if (gl_ovw_gl_cpu_terrain_u8_chunk_beard(-16, 0, 16, 2, 12, -8, 0, voxBeard0, NULL, 1, padj1, orig1) != -1) return 6;
                    for (int i = 0; i < 2 * 4096; ++i) {
                        if (vox1[i] != voxBeard0[i]) return 7;
                    }
                    int32_t beardItems[5 * 8] = {
                        -12, 8, 20,  -8, 14, 24,  10, 1,
                        -10, 10, 18, -6, 16, 22,  12, 2,
                        -14, 12, 22, -10, 18, 26, 14, 3,
                        -8, 6, 16,   -4, 12, 20,  6,  4,
                        -9, 14, 21,   0,  0,  0,  0,  5
                    };
                    if (gl_ovw_gl_cpu_terrain_u8_chunk_beard(-16, 0, 16, 2, 12, -8, 0, voxBeard5, beardItems, 5, padj1, orig1) != 0) return 8;
                    uint64_t h1 = 1469598103934665603ULL, h2 = 1469598103934665603ULL, hb = 1469598103934665603ULL;
                    for (int i = 0; i < 2 * 4096; ++i) {
                        h1 = (h1 ^ vox1[i]) * 1099511628211ULL;
                        h2 = (h2 ^ vox2[i]) * 1099511628211ULL;
                        hb = (hb ^ voxBeard5[i]) * 1099511628211ULL;
                    }
                    if (h1 == h2) return 4;
                    if (h1 == hb) return 9;
                    printf("%016llx:%016llx:%016llx\\n", (unsigned long long)h1, (unsigned long long)h2, (unsigned long long)hb);
                    return 0;
                }
                """;
        Path dynDriverC = tempDir.resolve("dyn_seed_driver.c");
        Files.writeString(dynDriverC, dynDriver, StandardCharsets.UTF_8);
        Path dynScalarBin = tempDir.resolve("dyn_scalar_bin");
        Path dynAvx2Bin = tempDir.resolve("dyn_avx2_bin");
        for (int pass = 0; pass < 2; pass++) {
            Path outBin = pass == 0 ? dynScalarBin : dynAvx2Bin;
            List<String> cmd = pass == 0
                    ? List.of(compiler, "-std=c11", "-O2", "-mno-avx2", "-Wall", "-Wextra", "-Werror",
                            "-Wno-unused-function", "-Wno-unused-variable", dynDriverC.toString(), "-o", outBin.toString(), "-lm")
                    : List.of(compiler, "-std=c11", "-O2", "-mavx2", "-mfma", "-Wall", "-Wextra", "-Werror",
                            "-Wno-unused-function", "-Wno-unused-variable", dynDriverC.toString(), "-o", outBin.toString(), "-lm");
            Process cp = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            String cOut = new String(cp.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(cp.waitFor(30, TimeUnit.SECONDS));
            assertEquals(0, cp.exitValue(), "dyn seed compile pass " + pass + " failed:\n" + cOut);
        }
        Process rdS = new ProcessBuilder(dynScalarBin.toString()).redirectErrorStream(true).start();
        String dynScalarOut = new String(rdS.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        assertTrue(rdS.waitFor(10, TimeUnit.SECONDS));
        assertEquals(0, rdS.exitValue(), "dyn scalar run failed: " + dynScalarOut);
        Process rdA = new ProcessBuilder(dynAvx2Bin.toString()).redirectErrorStream(true).start();
        String dynAvx2Out = new String(rdA.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        assertTrue(rdA.waitFor(10, TimeUnit.SECONDS));
        assertEquals(0, rdA.exitValue(), "dyn avx2 run failed: " + dynAvx2Out);
        assertEquals(dynScalarOut, dynAvx2Out, "DynamicSeedConfig AVX2 output must match scalar across multiple seeds");

        // Verify emitted AVX-512 native __m512d gl_f64x8 preamble compiles cleanly under -mavx512f/bw/dq/vl/cd.
        assertTrue(dynArt.sourceCode().contains("defined(__AVX512F__) && defined(__AVX512VL__) && defined(__AVX512DQ__)"),
                "Emitted C must expose native AVX-512 gl_f64x8 preamble");
        assertTrue(dynArt.sourceCode().contains("typedef __m512d gl_f64x8;"),
                "AVX-512 preamble must back gl_f64x8 with a single __m512d register");
        Path dynAvx512Obj = tempDir.resolve("dyn_avx512.o");
        List<String> avx512Cmd = List.of(
                compiler, "-std=c11", "-O2", "-ffp-contract=off",
                "-mavx512f", "-mavx512bw", "-mavx512dq", "-mavx512vl", "-mavx512cd", "-mbmi2", "-mfma",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-Wno-unused-variable",
                "-c", dynDriverC.toString(), "-o", dynAvx512Obj.toString());
        Process cp512 = new ProcessBuilder(avx512Cmd).redirectErrorStream(true).start();
        String cOut512 = new String(cp512.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(cp512.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, cp512.exitValue(), "dyn seed AVX-512 compile failed:\n" + cOut512);
    }

    @Test
    @DisplayName("Floating-point REM lowers to libm-free bit-exact gl_fmodf/gl_fmod matching Java %")
    void floatingPointRemLowersToBitExactInlineFmodWithoutLibm(@TempDir Path tempDir) throws Exception {
        CpuSimdCBackendEmitter emitter = new CpuSimdCBackendEmitter();
        ConceptFunction f32Fn = new ConceptFunction(
                "test/RemKernel", "rem_f32", "(FF)F",
                List.of(
                        new ConceptParam("x", ConceptType.F32, 0),
                        new ConceptParam("y", ConceptType.F32, 1)),
                ConceptType.F32,
                Map.of(),
                List.of(new ConceptStmt.Return(new ConceptExpr.BinaryOp(
                        BinaryOperator.REM,
                        new ConceptExpr.Var("x", ConceptType.F32),
                        new ConceptExpr.Var("y", ConceptType.F32),
                        ConceptType.F32))),
                false);
        ConceptFunction f64Fn = new ConceptFunction(
                "test/RemKernel", "rem_f64", "(DD)D",
                List.of(
                        new ConceptParam("x", ConceptType.F64, 0),
                        new ConceptParam("y", ConceptType.F64, 1)),
                ConceptType.F64,
                Map.of(),
                List.of(new ConceptStmt.Return(new ConceptExpr.BinaryOp(
                        BinaryOperator.REM,
                        new ConceptExpr.Var("x", ConceptType.F64),
                        new ConceptExpr.Var("y", ConceptType.F64),
                        ConceptType.F64))),
                false);
        ConceptModule mod = new ConceptModule("rem_mod", List.of(), List.of(f32Fn), f64Fn, null);
        TranspiledArtifact art = emitter.emit(mod, EmitOptions.gpuFp64());
        String src = art.sourceCode();
        assertTrue(src.contains("gl_fmodf(x, y)"), "F32 REM must lower to gl_fmodf");
        assertTrue(src.contains("gl_fmod(x, y)"), "F64 REM must lower to gl_fmod");
        assertFalse(src.contains(" fmodf(") || src.contains("(fmodf("), "Must not emit libc fmodf (GLIBC_2.38)");
        assertFalse(src.contains(" fmod(") || src.contains("(fmod("), "Must not emit libc fmod (GLIBC_2.38)");

        String compiler = findCompiler();
        if (compiler == null) {
            return;
        }
        Path remC = tempDir.resolve("rem_mod.c");
        Files.writeString(remC, src, StandardCharsets.UTF_8);

        float[][] f32Cases = {
                {0.0f, 13.0f}, {-0.0f, 13.0f}, {13.0f, 13.0f}, {-13.0f, 13.0f}, {26.0f, -13.0f},
                {7.5f, 13.0f}, {-7.5f, 13.0f}, {12345.625f, 13.0f}, {-12345.625f, 13.0f},
                {3750000.0f * 3439.0f + 3749999.0f * 147.0f, 13.0f},
                {Float.MAX_VALUE, 13.0f}, {-Float.MAX_VALUE, 0.3f},
                {Float.MIN_VALUE, Float.MIN_VALUE}, {Float.MIN_NORMAL, Float.MIN_VALUE},
                {Float.MIN_NORMAL * 1.5f, Float.MIN_NORMAL}, {Float.MIN_VALUE * 7.0f, Float.MIN_VALUE * 3.0f},
                {1.0f, Float.MIN_VALUE}, {1.0f, Float.POSITIVE_INFINITY}, {1.0f, Float.NEGATIVE_INFINITY},
                {1.0f, 0.0f}, {1.0f, -0.0f}, {Float.POSITIVE_INFINITY, 13.0f}, {Float.NEGATIVE_INFINITY, 13.0f},
                {Float.NaN, 13.0f}, {13.0f, Float.NaN}, {0.0f, 0.0f}
        };
        double[][] f64Cases = {
                {0.0, 13.0}, {-0.0, 13.0}, {13.0, 13.0}, {-13.0, 13.0}, {26.0, -13.0},
                {7.5, 13.0}, {-7.5, 13.0}, {1.0e18 + 5.25, 13.0}, {-1.0e18 - 5.25, 13.0},
                {Double.MAX_VALUE, 13.0}, {-Double.MAX_VALUE, 0.3},
                {Double.MIN_VALUE, Double.MIN_VALUE}, {Double.MIN_NORMAL, Double.MIN_VALUE},
                {Double.MIN_NORMAL * 1.5, Double.MIN_NORMAL}, {Double.MIN_VALUE * 7.0, Double.MIN_VALUE * 3.0},
                {1.0, Double.MIN_VALUE}, {1.0, Double.POSITIVE_INFINITY}, {1.0, Double.NEGATIVE_INFINITY},
                {1.0, 0.0}, {1.0, -0.0}, {Double.POSITIVE_INFINITY, 13.0}, {Double.NEGATIVE_INFINITY, 13.0},
                {Double.NaN, 13.0}, {13.0, Double.NaN}, {0.0, 0.0}
        };

        StringBuilder driver = new StringBuilder();
        driver.append("#include <stdint.h>\n#include <stdio.h>\n#include <string.h>\n#include \"rem_mod.c\"\n");
        driver.append("static uint32_t f32_bits(float v) { uint32_t b = 0u; memcpy(&b, &v, 4); return b; }\n");
        driver.append("static uint64_t f64_bits(double v) { uint64_t b = 0ULL; memcpy(&b, &v, 8); return b; }\n");
        driver.append("static float bits_f32(uint32_t b) { float v = 0.0f; memcpy(&v, &b, 4); return v; }\n");
        driver.append("static double bits_f64(uint64_t b) { double v = 0.0; memcpy(&v, &b, 8); return v; }\n");
        driver.append("int main(void) {\n");
        for (int i = 0; i < f32Cases.length; i++) {
            int xb = Float.floatToRawIntBits(f32Cases[i][0]);
            int yb = Float.floatToRawIntBits(f32Cases[i][1]);
            float expected = f32Cases[i][0] % f32Cases[i][1];
            int eb = Float.floatToRawIntBits(expected);
            driver.append("    { float r = rem_f32(bits_f32(").append(Integer.toUnsignedString(xb))
                    .append("u), bits_f32(").append(Integer.toUnsignedString(yb)).append("u)); ");
            if (Float.isNaN(expected)) {
                driver.append("if (!isnan(r)) { fprintf(stderr, \"f32 NaN mismatch at ").append(i).append("\\n\"); return 10; } }\n");
            } else {
                driver.append("if (f32_bits(r) != ").append(Integer.toUnsignedString(eb))
                        .append("u) { fprintf(stderr, \"f32 mismatch at ").append(i)
                        .append(": got=%08x exp=%08x\\n\", f32_bits(r), ")
                        .append(Integer.toUnsignedString(eb)).append("u); return 11; } }\n");
            }
        }
        for (int i = 0; i < f64Cases.length; i++) {
            long xb = Double.doubleToRawLongBits(f64Cases[i][0]);
            long yb = Double.doubleToRawLongBits(f64Cases[i][1]);
            double expected = f64Cases[i][0] % f64Cases[i][1];
            long eb = Double.doubleToRawLongBits(expected);
            driver.append("    { double r = rem_f64(bits_f64(").append(Long.toUnsignedString(xb))
                    .append("ULL), bits_f64(").append(Long.toUnsignedString(yb)).append("ULL)); ");
            if (Double.isNaN(expected)) {
                driver.append("if (!isnan(r)) { fprintf(stderr, \"f64 NaN mismatch at ").append(i).append("\\n\"); return 20; } }\n");
            } else {
                driver.append("if (f64_bits(r) != ").append(Long.toUnsignedString(eb))
                        .append("ULL) { fprintf(stderr, \"f64 mismatch at ").append(i)
                        .append(": got=%016llx exp=%016llx\\n\", (unsigned long long)f64_bits(r), (unsigned long long)")
                        .append(Long.toUnsignedString(eb)).append("ULL); return 21; } }\n");
            }
        }
        driver.append("    printf(\"OK\\n\"); return 0;\n}\n");

        Path driverC = tempDir.resolve("rem_driver.c");
        Path driverBin = tempDir.resolve("rem_driver_bin");
        Files.writeString(driverC, driver.toString(), StandardCharsets.UTF_8);
        // Deliberately compile WITHOUT -lm to prove gl_fmodf/gl_fmod have zero libm symbol dependencies.
        Process cp = new ProcessBuilder(
                compiler, "-std=c11", "-O2", "-ffp-contract=off",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                driverC.toString(), "-o", driverBin.toString())
                .redirectErrorStream(true).start();
        String cOut = new String(cp.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(cp.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, cp.exitValue(), "rem_driver compile failed (without -lm):\n" + cOut);

        Process run = new ProcessBuilder(driverBin.toString()).redirectErrorStream(true).start();
        String runOut = new String(run.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(run.waitFor(10, TimeUnit.SECONDS));
        assertEquals(0, run.exitValue(), "rem_driver failed:\n" + runOut);
        assertEquals("OK", runOut.trim());
    }

    private static String findCompiler() {
        for (String candidate : List.of("/usr/bin/gcc", "/usr/bin/clang", "gcc", "clang")) {
            try {
                Process p = new ProcessBuilder(candidate, "--version").start();
                if (p.waitFor(5, TimeUnit.SECONDS) && p.exitValue() == 0) {
                    return candidate;
                }
            } catch (Exception ignored) {
                // Probe next compiler candidate
            }
        }
        return null;
    }

    private static byte[] loadClassBytes(Class<?> clazz) throws IOException {
        String resource = clazz.getName().replace('.', '/') + ".class";
        try (InputStream in = Objects.requireNonNull(
                clazz.getClassLoader().getResourceAsStream(resource), "Missing class resource: " + resource)) {
            return in.readAllBytes();
        }
    }
}
