package io.github.dailystruggle.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.bytecode.CompatStaticAnalysisReport.CompatTier;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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
    void guardedPaperOrFoliaUnsafeFallbackDowngradesToWarningWhileUnguardedStillRejects(
            @TempDir Path tempDir
    ) throws Exception {
        // 1. GrimAC-style guarded fallback: Unsafe only called in injectWithReflection(),
        //    whose sole caller start() checks Platform.FOLIA and registerTickEndEvent().
        Map<String, byte[]> guarded = compileClasses(tempDir, "guarded", Map.of(
                "sample.Platform",
                "package sample;\n"
                        + "public enum Platform { FOLIA, BUKKIT }\n",
                "sample.PaperUtils",
                "package sample;\n"
                        + "public final class PaperUtils {\n"
                        + "  public static boolean HAS_TICK_END_EVENT = true;\n"
                        + "  public static boolean registerTickEndEvent(Runnable r) { return HAS_TICK_END_EVENT; }\n"
                        + "}\n",
                "sample.GuardedTickEndEvent",
                "package sample;\n"
                        + "public final class GuardedTickEndEvent {\n"
                        + "  public void start(Platform p) {\n"
                        + "    if (p == Platform.FOLIA) { PaperUtils.registerTickEndEvent(() -> {}); return; }\n"
                        + "    if (!PaperUtils.registerTickEndEvent(() -> {})) { injectWithReflection(); }\n"
                        + "  }\n"
                        + "  private boolean injectWithReflection() {\n"
                        + "    try {\n"
                        + "      java.lang.reflect.Field f = sun.misc.Unsafe.class.getDeclaredField(\"theUnsafe\");\n"
                        + "      f.setAccessible(true);\n"
                        + "      sun.misc.Unsafe u = (sun.misc.Unsafe) f.get(null);\n"
                        + "      return u.addressSize() > 0;\n"
                        + "    } catch (Throwable t) { return false; }\n"
                        + "  }\n"
                        + "}\n"
        ));

        CompatStaticAnalysisReport guardedReport =
                CompatStaticAnalyzer.analyzeClassBytes("guarded.jar", true, guarded);
        assertNotEquals(CompatTier.COMPAT_REJECTED_UNSAFE, guardedReport.compatTier(),
                "Paper/Folia-guarded Unsafe fallback must not hard-reject");
        assertFalse(guardedReport.usesUnsafeOrJni());
        assertTrue(guardedReport.diagnostics().stream()
                .anyMatch(d -> "COMPAT_GUARDED_FALLBACK_UNSAFE".equals(d.code())));

        // 2. Unguarded caller -> MUST still fail-closed as COMPAT_REJECTED_UNSAFE with CRITICAL diagnostic
        Map<String, byte[]> unguarded = compileClasses(tempDir, "unguarded", Map.of(
                "sample.UnguardedUnsafePlugin",
                "package sample;\n"
                        + "public final class UnguardedUnsafePlugin {\n"
                        + "  public void onEnable() { poke(); }\n"
                        + "  private int poke() {\n"
                        + "    try {\n"
                        + "      java.lang.reflect.Field f = sun.misc.Unsafe.class.getDeclaredField(\"theUnsafe\");\n"
                        + "      f.setAccessible(true);\n"
                        + "      sun.misc.Unsafe u = (sun.misc.Unsafe) f.get(null);\n"
                        + "      return u.addressSize();\n"
                        + "    } catch (Throwable t) { return 0; }\n"
                        + "  }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport unguardedReport =
                CompatStaticAnalyzer.analyzeClassBytes("unguarded.jar", true, unguarded);
        assertEquals(CompatTier.COMPAT_REJECTED_UNSAFE, unguardedReport.compatTier());
        assertTrue(unguardedReport.usesUnsafeOrJni());
        assertTrue(unguardedReport.diagnostics().stream()
                .anyMatch(d -> "CRITICAL".equals(d.severity()) && "COMPAT_UNSAFE_MEMORY".equals(d.code())));
    }

    @Test
    void capabilityWrappedTeleportAsyncSuppressesCompat05WhileBareSyncTeleportStillFlags(
            @TempDir Path tempDir
    ) throws Exception {
        Map<String, byte[]> wrapped = compileClasses(tempDir, "tpwrap", Map.of(
                "sample.FakeEntity",
                "package sample;\n"
                        + "import java.util.concurrent.CompletableFuture;\n"
                        + "public interface FakeEntity {\n"
                        + "  boolean teleport(Object loc);\n"
                        + "  CompletableFuture<Boolean> teleportAsync(Object loc);\n"
                        + "}\n",
                "sample.PaperTeleportWrapper",
                "package sample;\n"
                        + "import java.util.concurrent.CompletableFuture;\n"
                        + "public final class PaperTeleportWrapper {\n"
                        + "  public static boolean HAS_TELEPORT_ASYNC = true;\n"
                        + "  public static CompletableFuture<Boolean> teleportAsync(FakeEntity e, Object loc) {\n"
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
                "sample.FakeEntity",
                "package sample;\n"
                        + "public interface FakeEntity { boolean teleport(Object loc); }\n",
                "sample.BareSyncTeleport",
                "package sample;\n"
                        + "public final class BareSyncTeleport {\n"
                        + "  public static boolean moveNow(FakeEntity e, Object loc) { return e.teleport(loc); }\n"
                        + "}\n"
        ));
        CompatStaticAnalysisReport bareReport =
                CompatStaticAnalyzer.analyzeClassBytes("tpbare.jar", false, bare);
        assertTrue(bareReport.diagnostics().stream()
                .anyMatch(d -> "COMPAT_UNLIFTABLE_SYNC_CONTINUATION".equals(d.code())),
                "Bare non-void sync teleport must still emit COMPAT-05 warning");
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
        assertTrue(report.diagnostics().stream()
                .anyMatch(d -> "COMPAT_SHADED_UTILITY_UNSAFE".equals(d.code())));
    }
}
