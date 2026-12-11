package io.github.dailystruggle.bytecode.transpile;

import io.github.dailystruggle.bytecode.transpile.ConceptBackendEmitter.BatchLayout;
import io.github.dailystruggle.bytecode.transpile.ConceptBackendEmitter.EmitOptions;
import io.github.dailystruggle.bytecode.transpile.ConceptBackendEmitter.GpuExactArithmeticMode;
import io.github.dailystruggle.bytecode.transpile.ConceptBackendEmitter.TranspiledArtifact;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies {@link VulkanSpirvBackendEmitter} registration, GLSL 450 emission across arithmetic
 * modes and batch layouts, and SPIR-V compilation via {@code glslc} / {@code glslangValidator}
 * ({@code goldleaf-ADR-029} §3).
 *
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @governedBy goldleaf-ADR-029
 * @trace REQ-CFG-ATLAS-001
 */
class VulkanSpirvBackendEmitterTest {

    private static byte[] loadClassBytes(Class<?> cls) throws IOException {
        String resource = cls.getName().replace('.', '/') + ".class";
        try (InputStream in = cls.getClassLoader().getResourceAsStream(resource)) {
            assertNotNull(in, "Missing class resource: " + resource);
            return in.readAllBytes();
        }
    }

    @Test
    void registeredInConceptBackendEmitterRegistry() {
        assertTrue(ConceptBackendEmitter.registeredBackends().contains(VulkanSpirvBackendEmitter.BACKEND_ID));
        ConceptBackendEmitter emitter = ConceptBackendEmitter.resolveBackend(VulkanSpirvBackendEmitter.BACKEND_ID);
        assertEquals(VulkanSpirvBackendEmitter.BACKEND_ID, emitter.backendId());
        assertEquals(".comp", emitter.fileExtension());
    }

    @Test
    void emitsValidGlsl450AndCompilesToSpirvAcrossModesAndLayouts() throws IOException {
        byte[] sampleBytes = loadClassBytes(BytecodeConceptTranspilerTest.SampleProceduralNoise.class);
        String entryClass = BytecodeConceptTranspilerTest.SampleProceduralNoise.class.getName().replace('.', '/');

        BatchLayout[] layouts = {
            BatchLayout.SINGLE_POINT,
            BatchLayout.CORNER_GRID_4X8X4,
            BatchLayout.SECTION_4096_VOXEL,
            BatchLayout.DENSITY_VOLUME_BATCH_F32,
            BatchLayout.SECTION_4096_LCA_NIBBLE_PACKED,
            BatchLayout.SECTION_PALETTE_FILL_U2
        };

        GpuExactArithmeticMode[] modes = {
            GpuExactArithmeticMode.DOWNCAST_FP32,
            GpuExactArithmeticMode.INT64_Q32_FP32,
            GpuExactArithmeticMode.NATIVE_FP64
        };

        boolean canCompileSpirv = VulkanSpirvBackendEmitter.isSpirvCompilerAvailable();

        for (GpuExactArithmeticMode mode : modes) {
            for (BatchLayout layout : layouts) {
                EmitOptions opts = EmitOptions.of(mode, layout);
                TranspiledArtifact artifact = ConceptBackendEmitter.transpile(
                        List.of(sampleBytes),
                        entryClass,
                        "hashNoise",
                        VulkanSpirvBackendEmitter.BACKEND_ID,
                        opts);
                assertNotNull(artifact);
                assertEquals(VulkanSpirvBackendEmitter.BACKEND_ID, artifact.backendId());
                assertTrue(artifact.sourceCode().startsWith("#version 450\n"));
                assertTrue(artifact.sourceCode().contains("void main()"));
                assertTrue(artifact.sourceCode().contains("GL_EXT_shader_explicit_arithmetic_types_int64"));
                if (mode == GpuExactArithmeticMode.NATIVE_FP64) {
                    assertTrue(artifact.sourceCode().contains("GL_ARB_gpu_shader_fp64"));
                }

                if (canCompileSpirv) {
                    byte[] spirv = VulkanSpirvBackendEmitter.compileGlslToSpirv(artifact.sourceCode());
                    assertTrue(
                            VulkanSpirvBackendEmitter.isValidSpirv(spirv),
                            "Compiled SPIR-V must carry 0x07230203 magic for mode=" + mode + " layout=" + layout);
                    assertTrue(spirv.length >= 256, "Expected non-trivial SPIR-V module for " + layout);
                }
            }
        }
    }

    @Test
    void emitsLocalsHelperPrototypesAndSectionMetaForKernelLessDensityModule() throws IOException {
        BytecodeConceptIr.ConceptFunction helper = new BytecodeConceptIr.ConceptFunction(
                "net/minecraft/world/level/levelgen/DensityFunctions",
                "helper_bias",
                "(III)F",
                List.of(
                        new BytecodeConceptIr.ConceptParam("bx", BytecodeConceptIr.ConceptType.I32, 0),
                        new BytecodeConceptIr.ConceptParam("by", BytecodeConceptIr.ConceptType.I32, 1),
                        new BytecodeConceptIr.ConceptParam("bz", BytecodeConceptIr.ConceptType.I32, 2)),
                BytecodeConceptIr.ConceptType.F32,
                java.util.Map.of("tmp_y", BytecodeConceptIr.ConceptType.F32),
                List.of(
                        new BytecodeConceptIr.ConceptStmt.Assign(
                                "tmp_y",
                                BytecodeConceptIr.ConceptType.F32,
                                new BytecodeConceptIr.ConceptExpr.BinaryOp(
                                        BytecodeConceptIr.BinaryOperator.SUB,
                                        new BytecodeConceptIr.ConceptExpr.FloatConst(64.0f),
                                        new BytecodeConceptIr.ConceptExpr.Cast(
                                                BytecodeConceptIr.ConceptType.F32,
                                                new BytecodeConceptIr.ConceptExpr.Var("by", BytecodeConceptIr.ConceptType.I32)),
                                        BytecodeConceptIr.ConceptType.F32)),
                        new BytecodeConceptIr.ConceptStmt.Return(
                                new BytecodeConceptIr.ConceptExpr.Var("tmp_y", BytecodeConceptIr.ConceptType.F32))),
                true);
        BytecodeConceptIr.ConceptFunction entry = new BytecodeConceptIr.ConceptFunction(
                "net/minecraft/world/level/levelgen/DensityFunctions",
                "evalDensity",
                "(III)F",
                List.of(
                        new BytecodeConceptIr.ConceptParam("bx", BytecodeConceptIr.ConceptType.I32, 0),
                        new BytecodeConceptIr.ConceptParam("by", BytecodeConceptIr.ConceptType.I32, 1),
                        new BytecodeConceptIr.ConceptParam("bz", BytecodeConceptIr.ConceptType.I32, 2)),
                BytecodeConceptIr.ConceptType.F32,
                java.util.Map.of("h0", BytecodeConceptIr.ConceptType.F32),
                List.of(
                        new BytecodeConceptIr.ConceptStmt.Assign(
                                "h0",
                                BytecodeConceptIr.ConceptType.F32,
                                new BytecodeConceptIr.ConceptExpr.Call(
                                        helper.ownerClass(),
                                        helper.name(),
                                        helper.descriptor(),
                                        List.of(
                                                new BytecodeConceptIr.ConceptExpr.Var("bx", BytecodeConceptIr.ConceptType.I32),
                                                new BytecodeConceptIr.ConceptExpr.Var("by", BytecodeConceptIr.ConceptType.I32),
                                                new BytecodeConceptIr.ConceptExpr.Var("bz", BytecodeConceptIr.ConceptType.I32)),
                                        BytecodeConceptIr.ConceptType.F32)),
                        new BytecodeConceptIr.ConceptStmt.Return(
                                new BytecodeConceptIr.ConceptExpr.Var("h0", BytecodeConceptIr.ConceptType.F32))),
                true);
        BytecodeConceptIr.ConceptModule module = new BytecodeConceptIr.ConceptModule(
                "test_density_router",
                List.of(),
                List.of(helper),
                entry,
                null,
                null,
                List.of());
        VulkanSpirvBackendEmitter emitter = new VulkanSpirvBackendEmitter();
        EmitOptions opts = EmitOptions.of(GpuExactArithmeticMode.INT64_Q32_FP32, BatchLayout.SECTION_PALETTE_FILL_U2);
        TranspiledArtifact artifact = emitter.emit(module, opts);
        assertTrue(artifact.sourceCode().contains("float helper_bias(int bx, int by, int bz);"));
        assertTrue(artifact.sourceCode().contains("float tmp_y;"));
        assertTrue(artifact.sourceCode().contains("float h0;"));
        assertTrue(artifact.sourceCode().contains("shared uint lf_sec_mask[256];"));
        assertTrue(artifact.sourceCode().contains("aux_data[tile * 2u + 0u]"));
        if (VulkanSpirvBackendEmitter.isSpirvCompilerAvailable()) {
            byte[] spirv = VulkanSpirvBackendEmitter.compileGlslToSpirv(artifact.sourceCode());
            assertTrue(VulkanSpirvBackendEmitter.isValidSpirv(spirv));
        }
    }

    @Test
    void rejectsInvalidGlslAndInvalidSpirvFailClosed() {
        assertFalse(VulkanSpirvBackendEmitter.isValidSpirv(null));
        assertFalse(VulkanSpirvBackendEmitter.isValidSpirv(new byte[8]));
        assertFalse(VulkanSpirvBackendEmitter.isValidSpirv(new byte[24]));
        if (VulkanSpirvBackendEmitter.isSpirvCompilerAvailable()) {
            assertThrows(
                    IOException.class,
                    () -> VulkanSpirvBackendEmitter.compileGlslToSpirv("#version 450\nvoid main() { syntax error !!! }"));
        }
    }
}
