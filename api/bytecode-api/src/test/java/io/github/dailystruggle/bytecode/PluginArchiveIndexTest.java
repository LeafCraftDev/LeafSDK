package io.github.dailystruggle.bytecode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.bytecode.PluginArchiveIndex.HostEnvironmentFacts;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Unit tests for {@link PluginArchiveIndex} covering strict immutability, nested-archive library
 * boundaries, foreign-platform pruning, and bounded SCCP dead-branch reachability pruning with
 * zero JVM classloading.
 *
 * @governedBy goldleaf-ADR-007
 * @governedBy goldleaf-ADR-044
 * @governedBy ADR-115
 * @trace REQ-OWN-001
 * @trace REQ-OWN-005
 */
@DisplayName("bytecode-api: Immutable PluginArchiveIndex & SCCP Reachability")
class PluginArchiveIndexTest {

    @TempDir
    Path tempDir;

    @Test
    @DisplayName("Ignores bundled non-code .zip/.zst/.xz data assets while inspecting library nested .jar archives")
    void enforcesNestedArchiveBoundary() throws Exception {
        Map<String, byte[]> compiled = compileFixtures(Map.of(
                "com/example/CleanPlugin.java", """
                        package com.example;
                        public class CleanPlugin {
                            public void onEnable() {
                                new com.example.nested.NestedHelper().run();
                            }
                        }
                        """,
                "com/example/nested/NestedHelper.java", """
                        package com.example.nested;
                        public class NestedHelper {
                            public void run() {}
                        }
                        """
        ));

        byte[] validNestedLibJar = buildJarBytes(Map.of(
                "com/example/nested/NestedHelper.class", compiled.get("com/example/nested/NestedHelper")
        ));

        Map<String, byte[]> mainJarEntries = new LinkedHashMap<>();
        mainJarEntries.put("plugin.yml",
                "name: DataAssetPlugin\nmain: com.example.CleanPlugin\nfolia-supported: true\n"
                        .getBytes(StandardCharsets.UTF_8));
        mainJarEntries.put("com/example/CleanPlugin.class", compiled.get("com/example/CleanPlugin"));
        mainJarEntries.put("META-INF/jars/helper.jar", validNestedLibJar);
        // Malformed .zip schematic/resource bundle and .zst GeoIP database must NOT fail closed.
        mainJarEntries.put("schematics/spawn-castle.zip", "NOT_A_VALID_ZIP_HEADER_BYTES".getBytes(StandardCharsets.UTF_8));
        mainJarEntries.put("data/GeoLite2-Country.mmdb.zst", new byte[] {0x28, (byte) 0xB5, 0x2F, (byte) 0xFD, 0x01});
        mainJarEntries.put("assets/pack.xz", new byte[] {0x00, 0x01, 0x02});

        Path jarPath = this.tempDir.resolve("data-assets-plugin.jar");
        Files.write(jarPath, buildJarBytes(mainJarEntries));

        PluginArchiveIndex index = PluginArchiveIndex.indexJar(jarPath);
        assertFalse(index.corruptArchive(), "Non-code .zip/.zst/.xz assets must not mark archive corrupt");
        assertTrue(index.declaredFoliaSupported());
        assertTrue(index.archiveDiagnostics().isEmpty(),
                "Non-code .zip/.zst/.xz assets must not emit PACKED_RUNTIME_PAYLOAD warnings: "
                        + index.archiveDiagnostics());
        assertTrue(index.reachableParsedClasses().containsKey("com.example.CleanPlugin"));
        assertTrue(index.reachableParsedClasses().containsKey("com.example.nested.NestedHelper"),
                "Library nested JAR under META-INF/jars/ must be inspected");

        // Strict immutability verification
        assertThrows(UnsupportedOperationException.class, () -> index.reachableParsedClasses().clear());
        assertThrows(UnsupportedOperationException.class, () -> index.declaredEntrypoints().add("x"));
        assertThrows(UnsupportedOperationException.class, () -> index.archiveDiagnostics().clear());

        // Corrupt nested library JAR under libs/ MUST still fail closed (S-004).
        Map<String, byte[]> badLibEntries = new LinkedHashMap<>();
        badLibEntries.put("plugin.yml", "name: BadLib\nmain: com.example.CleanPlugin\n".getBytes(StandardCharsets.UTF_8));
        badLibEntries.put("com/example/CleanPlugin.class", compiled.get("com/example/CleanPlugin"));
        badLibEntries.put("libs/corrupt-lib.jar", buildJarBytes(Map.of(
                "com/example/Broken.class", new byte[] {0x01, 0x02, 0x03, 0x04}
        )));
        Path badJarPath = this.tempDir.resolve("corrupt-lib-plugin.jar");
        Files.write(badJarPath, buildJarBytes(badLibEntries));

        PluginArchiveIndex badIndex = PluginArchiveIndex.indexJar(badJarPath);
        assertTrue(badIndex.corruptArchive(), "Corrupt .class inside libs/*.jar must fail closed");
    }

    @Test
    @DisplayName("Prunes dead multi-version adapters via SCCP over custom string parsers, switch, Class.forName probes, and <clinit> flags")
    void prunesDeadAdaptersViaStandardSccpPass() throws Exception {
        Map<String, byte[]> compiled = compileFixtures(Map.of(
                "org/bukkit/Bukkit.java", """
                        package org.bukkit;
                        public final class Bukkit {
                            public static String getBukkitVersion() { return ""; }
                            public static String getMinecraftVersion() { return ""; }
                        }
                        """,
                "com/example/Adapter.java", """
                        package com.example;
                        public interface Adapter { void run(); }
                        """,
                "com/example/Legacy19Adapter.java", """
                        package com.example;
                        public class Legacy19Adapter implements Adapter { public void run() {} }
                        """,
                "com/example/LegacyProbeAdapter.java", """
                        package com.example;
                        public class LegacyProbeAdapter implements Adapter { public void run() {} }
                        """,
                "com/example/NonFoliaFallback.java", """
                        package com.example;
                        public class NonFoliaFallback implements Adapter { public void run() {} }
                        """,
                "com/example/ModernAdapter.java", """
                        package com.example;
                        public class ModernAdapter implements Adapter { public void run() {} }
                        """,
                "com/example/MultiVersionPlugin.java", """
                        package com.example;
                        import org.bukkit.Bukkit;

                        public class MultiVersionPlugin {
                            private static final boolean IS_FOLIA;
                            static {
                                boolean folia;
                                try {
                                    Class.forName("io.papermc.paper.threadedregions.RegionizedServer");
                                    folia = true;
                                } catch (ClassNotFoundException e) {
                                    folia = false;
                                }
                                IS_FOLIA = folia;
                            }

                            public Adapter selectByCustomParser() {
                                String[] parts = Bukkit.getBukkitVersion().split("-")[0].split("\\\\.");
                                int major = Integer.parseInt(parts[0]);
                                if (major <= 1) {
                                    return new Legacy19Adapter();
                                }
                                return new ModernAdapter();
                            }

                            public Adapter selectByClassProbe() {
                                try {
                                    Class.forName("org.bukkit.craftbukkit.v1_19_R1.CraftWorld");
                                    return new LegacyProbeAdapter();
                                } catch (ClassNotFoundException e) {
                                    return new ModernAdapter();
                                }
                            }

                            public Adapter selectByFoliaFlag() {
                                if (!IS_FOLIA) {
                                    return new NonFoliaFallback();
                                }
                                return new ModernAdapter();
                            }
                        }
                        """
        ));

        Map<String, byte[]> pluginClasses = new LinkedHashMap<>();
        for (Map.Entry<String, byte[]> e : compiled.entrySet()) {
            if (!e.getKey().startsWith("org/bukkit/")) {
                pluginClasses.put(e.getKey().replace('/', '.'), e.getValue());
            }
        }

        HostEnvironmentFacts goldleafFacts = new HostEnvironmentFacts(
                "26.3",
                "26.3-R0.1-SNAPSHOT",
                "git-GoldLeaf-26.3",
                "org.bukkit.craftbukkit",
                Set.of(
                        "org/bukkit/craftbukkit/CraftServer",
                        "org/bukkit/craftbukkit/CraftWorld",
                        "io/papermc/paper/threadedregions/RegionizedServer"
                ));

        PluginArchiveIndex index = PluginArchiveIndex.fromClassBytes(
                "multi-version.jar",
                true,
                pluginClasses,
                Set.of("com.example.MultiVersionPlugin"),
                goldleafFacts);

        assertFalse(index.corruptArchive());
        assertTrue(index.reachableParsedClasses().containsKey("com.example.MultiVersionPlugin"));
        assertTrue(index.reachableParsedClasses().containsKey("com.example.ModernAdapter"),
                "Live modern adapter must remain reachable");
        assertFalse(index.reachableParsedClasses().containsKey("com.example.Legacy19Adapter"),
                "Custom string-parser branch for major <= 1 must be pruned on 26.3");
        assertFalse(index.reachableParsedClasses().containsKey("com.example.LegacyProbeAdapter"),
                "Dead try/catch Class.forName(v1_19_R1) branch must be pruned statically");
        assertFalse(index.reachableParsedClasses().containsKey("com.example.NonFoliaFallback"),
                "Dead !IS_FOLIA fallback gated by <clinit> Class.forName probe must be pruned");
        assertTrue(index.prunedDeadAdapterClasses().contains("com.example.Legacy19Adapter"));
        assertTrue(index.prunedDeadAdapterClasses().contains("com.example.LegacyProbeAdapter"));
        assertTrue(index.prunedDeadAdapterClasses().contains("com.example.NonFoliaFallback"));
    }

    @Test
    @DisplayName("Preserves single-version legacy adapter when no modern sibling exists")
    void preservesSoleLegacyAdapterWithoutModernSibling() throws Exception {
        Map<String, byte[]> compiled = compileFixtures(Map.of(
                "org/bukkit/Bukkit.java", """
                        package org.bukkit;
                        public final class Bukkit {
                            public static String getMinecraftVersion() { return ""; }
                        }
                        """,
                "com/example/SoleLegacyAdapter.java", """
                        package com.example;
                        public class SoleLegacyAdapter { public void bind() {} }
                        """,
                "com/example/LegacyOnlyPlugin.java", """
                        package com.example;
                        import org.bukkit.Bukkit;
                        public class LegacyOnlyPlugin {
                            public SoleLegacyAdapter init() {
                                if (Bukkit.getMinecraftVersion().equals("1.20.4")) {
                                    return new SoleLegacyAdapter();
                                }
                                throw new UnsupportedOperationException("unsupported");
                            }
                        }
                        """
        ));

        Map<String, byte[]> pluginClasses = new LinkedHashMap<>();
        pluginClasses.put("com.example.LegacyOnlyPlugin", compiled.get("com/example/LegacyOnlyPlugin"));
        pluginClasses.put("com.example.SoleLegacyAdapter", compiled.get("com/example/SoleLegacyAdapter"));

        HostEnvironmentFacts goldleafFacts = new HostEnvironmentFacts(
                "26.3", "26.3-R0.1-SNAPSHOT", "git-GoldLeaf-26.3", "org.bukkit.craftbukkit",
                Set.of("org/bukkit/craftbukkit/CraftServer"));

        PluginArchiveIndex index = PluginArchiveIndex.fromClassBytes(
                "legacy-only.jar",
                false,
                pluginClasses,
                Set.of("com.example.LegacyOnlyPlugin"),
                goldleafFacts);

        assertTrue(index.reachableParsedClasses().containsKey("com.example.SoleLegacyAdapter"),
                "Sole legacy adapter with no live sibling must be preserved for remapping/compat inspection");
    }

    @Test
    @DisplayName("Discovers JarFile-scanned adapter packages and links only host-compatible implementations")
    void discoversJarScannedPackagePrefixAdaptersWithStaticHostLinkability() throws Exception {
        Map<String, byte[]> compiled = compileFixtures(Map.of(
                "org/bukkit/craftbukkit/v1_21_R1/CraftWorld.java", """
                        package org.bukkit.craftbukkit.v1_21_R1;
                        public final class CraftWorld {}
                        """,
                "net/minecraft/world/level/chunk/PalettedContainer.java", """
                        package net.minecraft.world.level.chunk;
                        public final class PalettedContainer {}
                        """,
                "com/example/impl/v1_21_R1/LegacyAdapter.java", """
                        package com.example.impl.v1_21_R1;
                        import org.bukkit.craftbukkit.v1_21_R1.CraftWorld;
                        public final class LegacyAdapter { public CraftWorld world; }
                        """,
                "com/example/impl/v26_3/ModernAdapter.java", """
                        package com.example.impl.v26_3;
                        import net.minecraft.world.level.chunk.PalettedContainer;
                        public final class ModernAdapter { public PalettedContainer palette; }
                        """,
                "com/example/AdapterLoader.java", """
                        package com.example;
                        import java.io.File;
                        import java.util.Enumeration;
                        import java.util.jar.JarEntry;
                        import java.util.jar.JarFile;
                        public final class AdapterLoader {
                            public void scan(File file) throws Exception {
                                try (JarFile jf = new JarFile(file)) {
                                    Enumeration<JarEntry> en = jf.entries();
                                    while (en.hasMoreElements()) {
                                        String n = en.nextElement().getName().replace('/', '.');
                                        if (n.startsWith("com.example.impl.")) {
                                            Class.forName(n);
                                        }
                                    }
                                }
                            }
                        }
                        """
        ));

        Map<String, byte[]> pluginClasses = new LinkedHashMap<>();
        pluginClasses.put("com.example.AdapterLoader", compiled.get("com/example/AdapterLoader"));
        pluginClasses.put("com.example.impl.v1_21_R1.LegacyAdapter", compiled.get("com/example/impl/v1_21_R1/LegacyAdapter"));
        pluginClasses.put("com.example.impl.v26_3.ModernAdapter", compiled.get("com/example/impl/v26_3/ModernAdapter"));

        HostEnvironmentFacts host26_3 = new HostEnvironmentFacts(
                "26.3", "26.3-R0.1-SNAPSHOT", "git-GoldLeaf-26.3", "org.bukkit.craftbukkit",
                Set.of("org/bukkit/craftbukkit/CraftServer", "net/minecraft/world/level/chunk/PalettedContainer"));

        PluginArchiveIndex index = PluginArchiveIndex.fromClassBytes(
                "adapter-scan.jar",
                true,
                pluginClasses,
                Set.of("com.example.AdapterLoader"),
                host26_3);

        assertTrue(index.reachableParsedClasses().containsKey("com.example.impl.v26_3.ModernAdapter"),
                "Host-linkable JarFile-scanned adapter must become reachable");
        assertFalse(index.reachableParsedClasses().containsKey("com.example.impl.v1_21_R1.LegacyAdapter"),
                "Unlinkable legacy adapter referencing absent CraftBukkit package must stay pruned");
        assertTrue(index.prunedDeadAdapterClasses().contains("com.example.impl.v1_21_R1.LegacyAdapter"));
    }

    private Map<String, byte[]> compileFixtures(Map<String, String> sources) throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        Path srcRoot = this.tempDir.resolve("src_" + System.nanoTime());
        Path outRoot = this.tempDir.resolve("out_" + System.nanoTime());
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

    private static byte[] buildJarBytes(Map<String, byte[]> entries) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                zos.putNextEntry(new ZipEntry(entry.getKey()));
                zos.write(entry.getValue());
                zos.closeEntry();
            }
        }
        return baos.toByteArray();
    }
}
