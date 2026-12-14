package io.github.dailystruggle.anvil;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.DataInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Concurrency and crash-consistency verification suite for {@link LcaRegionFileStorage}
 * striped {@code StampedLock} extent latching and {@link LcaRegionWriter} atomic CoW compaction
 * ({@code goldleaf-ADR-050} {@code NETVFS-03..06}).
 *
 * @governedBy goldleaf-ADR-050
 * @governedBy anvil-api-ADR-007
 * @governedBy anvil-api-ADR-008
 * @governedBy ADR-115
 * @trace REQ-RTP-S-002
 * @trace REQ-RTP-S-004
 * @trace REQ-RTP-S-005
 */
class LcaConcurrentPregenReadbackTest {

    private static final String[] BLOCK_ROTATION = {
            "minecraft:stone",
            "minecraft:granite",
            "minecraft:diorite",
            "minecraft:andesite",
            "minecraft:deepslate",
            "minecraft:oak_planks",
            "minecraft:bricks",
            "minecraft:obsidian"
    };

    private static final Function<String, Integer> RUNTIME_STATE_LOOKUP = name -> {
        if (name == null) {
            return 0;
        }
        return (name.hashCode() & 0x7FFF) + 1;
    };

    private static LinkedHashMap<String, Object> buildChunkNbt(int chunkX, int chunkZ, int revision) {
        LinkedHashMap<String, Object> root = new LinkedHashMap<>();
        root.put("DataVersion", 4671);
        root.put("xPos", chunkX);
        root.put("yPos", -4);
        root.put("zPos", chunkZ);
        root.put("Status", "minecraft:full");
        root.put("LastUpdate", (long) revision + 1L);
        root.put("InhabitedTime", (long) revision);

        List<Object> sections = new ArrayList<>(4);
        for (int s = 0; s < 4; s++) {
            LinkedHashMap<String, Object> sec = new LinkedHashMap<>();
            sec.put("Y", (byte) s);
            LinkedHashMap<String, Object> blockStates = new LinkedHashMap<>();
            List<Object> palette = new ArrayList<>(2);
            LinkedHashMap<String, Object> p0 = new LinkedHashMap<>();
            p0.put("Name", BLOCK_ROTATION[(revision + s) % BLOCK_ROTATION.length]);
            LinkedHashMap<String, Object> p1 = new LinkedHashMap<>();
            p1.put("Name", BLOCK_ROTATION[(revision + s + 3) % BLOCK_ROTATION.length]);
            palette.add(p0);
            palette.add(p1);
            blockStates.put("palette", palette);
            long[] data = new long[256];
            long pattern = 0x5555_5555_5555_5555L ^ ((long) (revision + 1) * 0x1111_1111_1111_1111L);
            for (int i = 0; i < data.length; i++) {
                data[i] = pattern ^ (i * 0x0101_0101_0101_0101L);
            }
            blockStates.put("data", data);
            sec.put("block_states", blockStates);

            LinkedHashMap<String, Object> biomes = new LinkedHashMap<>();
            biomes.put("palette", List.of("minecraft:plains"));
            sec.put("biomes", biomes);
            sections.add(sec);
        }
        root.put("sections", sections);
        return root;
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("Concurrent pregen writes, evictions, and compactions produce zero read failures, deadlocks, or lost chunks")
    void concurrentPregenEvictionAndCompactionNeverFailsReadsOrDropsChunks(@TempDir Path tempDir) throws Exception {
        Path regionDir = tempDir.resolve("region");
        Files.createDirectories(regionDir);

        int[][] regions = {{0, 0}, {1, 0}, {0, 1}, {1, 1}};
        int chunksPerAxis = 4;

        try (LcaRegionFileStorage storage = new LcaRegionFileStorage(
                regionDir,
                LcaRegionReader.STORAGE_KIND_REGION_VOXEL,
                -4,
                24,
                4671,
                true,
                true,
                2,
                0.05)) {
            storage.configureBufferedIo(true, 1, 16 * 1024, true, 1);

            for (int[] reg : regions) {
                for (int lx = 0; lx < chunksPerAxis; lx++) {
                    for (int lz = 0; lz < chunksPerAxis; lz++) {
                        int cx = (reg[0] << 5) + lx;
                        int cz = (reg[1] << 5) + lz;
                        storage.writeChunkCompound(cx, cz, buildChunkNbt(cx, cz, 0));
                    }
                }
            }
            storage.flush();

            int writerThreads = 8;
            int readerThreads = 8;
            int writerOpsPerThread = 200;
            int readerOpsPerThread = 6_250;

            ExecutorService pool = Executors.newFixedThreadPool(writerThreads + readerThreads);
            CountDownLatch startGate = new CountDownLatch(1);
            AtomicLong totalReads = new AtomicLong();
            AtomicLong totalWrites = new AtomicLong();
            ConcurrentLinkedQueue<Throwable> failures = new ConcurrentLinkedQueue<>();

            List<Future<?>> writerFutures = new ArrayList<>(writerThreads);
            List<Future<?>> readerFutures = new ArrayList<>(readerThreads);

            try {
                for (int w = 0; w < writerThreads; w++) {
                    final int workerId = w;
                    writerFutures.add(pool.submit(() -> {
                        try {
                            startGate.await();
                            ThreadLocalRandom rng = ThreadLocalRandom.current();
                            for (int i = 0; i < writerOpsPerThread; i++) {
                                int[] reg = regions[rng.nextInt(regions.length)];
                                int lx = rng.nextInt(chunksPerAxis);
                                int lz = rng.nextInt(chunksPerAxis);
                                int cx = (reg[0] << 5) + lx;
                                int cz = (reg[1] << 5) + lz;
                                storage.writeChunkCompound(cx, cz, buildChunkNbt(cx, cz, (workerId << 12) + i + 1));
                                totalWrites.incrementAndGet();

                                int action = i & 15;
                                if (action == 3) {
                                    storage.compactOpenRegions(0.05);
                                } else if (action == 7) {
                                    storage.flushRegion(reg[0], reg[1]);
                                } else if (action == 11) {
                                    storage.closeRegion(reg[0], reg[1]);
                                } else if (action == 15) {
                                    storage.invalidateRegionCacheState(reg[0], reg[1]);
                                }
                            }
                        } catch (Throwable t) {
                            failures.add(new AssertionError("Writer-" + workerId + " failed", t));
                        }
                    }));
                }

                for (int r = 0; r < readerThreads; r++) {
                    final int readerId = r;
                    readerFutures.add(pool.submit(() -> {
                        try {
                            startGate.await();
                            ThreadLocalRandom rng = ThreadLocalRandom.current();
                            for (int i = 0; i < readerOpsPerThread; i++) {
                                int[] reg = regions[rng.nextInt(regions.length)];
                                int lx = rng.nextInt(chunksPerAxis);
                                int lz = rng.nextInt(chunksPerAxis);
                                int cx = (reg[0] << 5) + lx;
                                int cz = (reg[1] << 5) + lz;

                                switch (i % 9) {
                                    case 0 -> {
                                        Map<String, Object> nbt = storage.readChunkCompound(cx, cz);
                                        if (nbt == null) {
                                            failures.add(new AssertionError(
                                                    "readChunkCompound returned null for seeded chunk (" + cx + "," + cz + ")"));
                                        }
                                    }
                                    case 1 -> {
                                        RawChunkFrameSnapshot frame = storage.readRawChunkFrame(
                                                cx, cz, RUNTIME_STATE_LOOKUP);
                                        if (frame == null) {
                                            failures.add(new AssertionError(
                                                    "readRawChunkFrame returned null for seeded chunk (" + cx + "," + cz + ")"));
                                        }
                                    }
                                    case 2 -> {
                                        LcaRegionReader.RawChunkFrameWithMetadata meta =
                                                storage.readRawChunkFrameWithMetadata(cx, cz, RUNTIME_STATE_LOOKUP);
                                        if (meta == null) {
                                            failures.add(new AssertionError(
                                                    "readRawChunkFrameWithMetadata returned null for (" + cx + "," + cz + ")"));
                                        }
                                    }
                                    case 3 -> {
                                        LcaRegionReader.RawChunkFrameWithDirectMeta directMeta =
                                                storage.readRawChunkFrameWithDirectMeta(cx, cz, RUNTIME_STATE_LOOKUP);
                                        if (directMeta == null) {
                                            failures.add(new AssertionError(
                                                    "readRawChunkFrameWithDirectMeta returned null for (" + cx + "," + cz + ")"));
                                        }
                                    }
                                    case 4 -> {
                                        LcaRegionReader.DeferredChunkSlab slab =
                                                storage.readDeferredChunkSlab(cx, cz, RUNTIME_STATE_LOOKUP);
                                        if (slab == null) {
                                            failures.add(new AssertionError(
                                                    "readDeferredChunkSlab returned null for (" + cx + "," + cz + ")"));
                                        }
                                    }
                                    case 5 -> {
                                        LcaRegionReader.DirectOffHeapChunkView view =
                                                storage.readDirectOffHeapChunkView(cx, cz, RUNTIME_STATE_LOOKUP);
                                        if (view == null) {
                                            failures.add(new AssertionError(
                                                    "readDirectOffHeapChunkView returned null for (" + cx + "," + cz + ")"));
                                        }
                                    }
                                    case 6 -> {
                                        byte[] rawNbt = storage.readChunkNbtBytes(cx, cz);
                                        if (rawNbt == null || rawNbt.length == 0) {
                                            failures.add(new AssertionError(
                                                    "readChunkNbtBytes returned empty for (" + cx + "," + cz + ")"));
                                        }
                                    }
                                    case 7 -> {
                                        try (DataInputStream in = storage.getChunkDataInputStream(cx, cz)) {
                                            if (in == null || in.readAllBytes().length == 0) {
                                                failures.add(new AssertionError(
                                                        "getChunkDataInputStream returned empty for (" + cx + "," + cz + ")"));
                                            }
                                        }
                                    }
                                    default -> {
                                        LcaRegionFileStorage.PresenceState state =
                                                storage.tryCheckPresenceNonBlocking(cx, cz);
                                        if (state == LcaRegionFileStorage.PresenceState.ABSENT) {
                                            failures.add(new AssertionError(
                                                    "tryCheckPresenceNonBlocking falsely returned ABSENT for ("
                                                            + cx + "," + cz + ")"));
                                        }
                                    }
                                }
                                totalReads.incrementAndGet();
                            }
                        } catch (Throwable t) {
                            failures.add(new AssertionError("Reader-" + readerId + " failed", t));
                        }
                    }));
                }

                startGate.countDown();
                for (Future<?> wf : writerFutures) {
                    wf.get(25, TimeUnit.SECONDS);
                }
                for (Future<?> rf : readerFutures) {
                    rf.get(25, TimeUnit.SECONDS);
                }
            } finally {
                pool.shutdownNow();
            }

            if (!failures.isEmpty()) {
                Throwable first = failures.peek();
                throw new AssertionError(
                        "Concurrent pregen/readback observed " + failures.size()
                                + " failure(s) across " + totalWrites.get() + " writes and "
                                + totalReads.get() + " reads; first failure: " + first,
                        first);
            }
            assertEquals((long) writerThreads * writerOpsPerThread, totalWrites.get());
            assertTrue(totalWrites.get() + totalReads.get() >= 50_000L,
                    "Expected >= 50,000 concurrent ops, observed " + (totalWrites.get() + totalReads.get()));

            storage.flush();
        }

        // Reopen cleanly and verify every single seeded chunk survived compaction and eviction intact.
        try (LcaRegionFileStorage verifyStorage = new LcaRegionFileStorage(regionDir)) {
            for (int[] reg : regions) {
                for (int lx = 0; lx < chunksPerAxis; lx++) {
                    for (int lz = 0; lz < chunksPerAxis; lz++) {
                        int cx = (reg[0] << 5) + lx;
                        int cz = (reg[1] << 5) + lz;
                        Map<String, Object> nbt = verifyStorage.readChunkCompound(cx, cz);
                        assertNotNull(nbt, "Chunk (" + cx + "," + cz + ") lost after concurrent compaction/eviction");
                        assertEquals(cx, ((Number) nbt.get("xPos")).intValue());
                        assertEquals(cz, ((Number) nbt.get("zPos")).intValue());
                    }
                }
            }
        }

        try (Stream<Path> files = Files.list(regionDir)) {
            List<Path> leftovers = files
                    .filter(p -> p.getFileName().toString().contains(".compact.tmp"))
                    .toList();
            assertTrue(leftovers.isEmpty(), "Unexpected leftover .compact.tmp files: " + leftovers);
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("Same-stripe read-channel LRU eviction under heavy parallel reads never deadlocks or throws ClosedChannelException")
    void sameStripeReadChannelEvictionNeverDeadlocks(@TempDir Path tempDir) throws Exception {
        Path regionDir = tempDir.resolve("region");
        Files.createDirectories(regionDir);

        // 270 distinct regions guarantee pigeonhole collisions across the 256 lock stripes.
        int regionCount = 270;
        try (LcaRegionFileStorage seed = new LcaRegionFileStorage(
                regionDir,
                LcaRegionReader.STORAGE_KIND_REGION_VOXEL,
                -4,
                24,
                4671,
                false,
                false,
                4,
                0.5)) {
            for (int r = 0; r < regionCount; r++) {
                int cx = r << 5;
                seed.writeChunkCompound(cx, 0, buildChunkNbt(cx, 0, r));
            }
            seed.flush();
        }

        try (LcaRegionFileStorage readerStorage = new LcaRegionFileStorage(
                regionDir,
                LcaRegionReader.STORAGE_KIND_REGION_VOXEL,
                -4,
                24,
                4671,
                false,
                false,
                1,
                0.5)) {
            int threads = 8;
            ExecutorService pool = Executors.newFixedThreadPool(threads);
            CountDownLatch startGate = new CountDownLatch(1);
            ConcurrentLinkedQueue<Throwable> failures = new ConcurrentLinkedQueue<>();
            List<Future<?>> futures = new ArrayList<>(threads);
            try {
                for (int t = 0; t < threads; t++) {
                    final int tid = t;
                    futures.add(pool.submit(() -> {
                        try {
                            startGate.await();
                            for (int pass = 0; pass < 3; pass++) {
                                for (int i = 0; i < regionCount; i++) {
                                    int r = (i + tid * 37 + pass * 13) % regionCount;
                                    int cx = r << 5;
                                    Map<String, Object> nbt = readerStorage.readChunkCompound(cx, 0);
                                    if (nbt == null) {
                                        failures.add(new AssertionError("Null read for region " + r));
                                    }
                                }
                            }
                        } catch (Throwable ex) {
                            failures.add(ex);
                        }
                    }));
                }
                startGate.countDown();
                for (Future<?> f : futures) {
                    f.get(15, TimeUnit.SECONDS);
                }
            } finally {
                pool.shutdownNow();
            }

            if (!failures.isEmpty()) {
                Throwable first = failures.peek();
                throw new AssertionError(
                        "Same-stripe read-channel eviction failed with " + failures.size() + " error(s): " + first,
                        first);
            }
        }
    }

    @Test
    @DisplayName("Atomic CoW compaction writes via sibling temp file and preserves archive readability after repeated fragmentation")
    void atomicCompactionPreservesAllChunksAndCleansTempFiles(@TempDir Path tempDir) throws Exception {
        Path regionDir = tempDir.resolve("region");
        Files.createDirectories(regionDir);

        try (LcaRegionFileStorage storage = new LcaRegionFileStorage(
                regionDir,
                LcaRegionReader.STORAGE_KIND_REGION_VOXEL,
                -4,
                24,
                4671,
                false,
                false,
                4,
                0.05)) {
            for (int rev = 0; rev < 6; rev++) {
                for (int lx = 0; lx < 4; lx++) {
                    for (int lz = 0; lz < 4; lz++) {
                        storage.writeChunkCompound(lx, lz, buildChunkNbt(lx, lz, rev));
                    }
                }
                storage.flush();
            }
            int compacted = storage.compactOpenRegions(0.05);
            assertEquals(1, compacted, "Expected fragmented open region to compact");

            for (int lx = 0; lx < 4; lx++) {
                for (int lz = 0; lz < 4; lz++) {
                    Map<String, Object> nbt = storage.readChunkCompound(lx, lz);
                    assertNotNull(nbt, "Chunk (" + lx + "," + lz + ") missing after live compaction");
                    assertEquals(6L, ((Number) nbt.get("LastUpdate")).longValue());
                }
            }
            storage.closeRegion(0, 0);
        }

        try (LcaRegionFileStorage reopened = new LcaRegionFileStorage(regionDir)) {
            for (int lx = 0; lx < 4; lx++) {
                for (int lz = 0; lz < 4; lz++) {
                    Map<String, Object> nbt = reopened.readChunkCompound(lx, lz);
                    assertNotNull(nbt, "Chunk (" + lx + "," + lz + ") missing after reopen");
                    assertEquals(6L, ((Number) nbt.get("LastUpdate")).longValue());
                }
            }
        }

        try (Stream<Path> files = Files.list(regionDir)) {
            List<Path> leftovers = files
                    .filter(p -> p.getFileName().toString().contains(".compact.tmp"))
                    .toList();
            assertTrue(leftovers.isEmpty(), "Leftover .compact.tmp files found: " + leftovers);
        }
    }

    @Test
    @DisplayName("Failed CoW compaction fails closed and preserves original .lca file and live archive readability")
    void compactionFailurePreservesOriginalArchiveAndReadability(@TempDir Path tempDir) throws Exception {
        Path regionDir = tempDir.resolve("region");
        Files.createDirectories(regionDir);

        Path blockingTempDir = regionDir.resolve("r.0.0.lca.compact.tmp");
        try (LcaRegionFileStorage storage = new LcaRegionFileStorage(
                regionDir,
                LcaRegionReader.STORAGE_KIND_REGION_VOXEL,
                -4,
                24,
                4671,
                false,
                false,
                4,
                0.05)) {
            for (int rev = 0; rev < 5; rev++) {
                storage.writeChunkCompound(0, 0, buildChunkNbt(0, 0, rev));
                storage.writeChunkCompound(1, 0, buildChunkNbt(1, 0, rev));
                storage.flush();
            }

            // Inject a non-empty directory at the sibling .compact.tmp path so temp creation fails.
            Files.createDirectories(blockingTempDir);
            Files.writeString(blockingTempDir.resolve("sentinel"), "block");

            assertThrows(IOException.class, () -> storage.compactOpenRegions(0.05));

            // Original archive and live storage must remain intact and readable.
            Map<String, Object> c0 = storage.readChunkCompound(0, 0);
            Map<String, Object> c1 = storage.readChunkCompound(1, 0);
            assertNotNull(c0);
            assertNotNull(c1);
            assertEquals(5L, ((Number) c0.get("LastUpdate")).longValue());
            assertEquals(5L, ((Number) c1.get("LastUpdate")).longValue());

            // Remove the injected fault before close so teardown compaction succeeds cleanly.
            Files.deleteIfExists(blockingTempDir.resolve("sentinel"));
            Files.deleteIfExists(blockingTempDir);
        }

        try (LcaRegionFileStorage reopened = new LcaRegionFileStorage(regionDir)) {
            assertNotNull(reopened.readChunkCompound(0, 0));
            assertNotNull(reopened.readChunkCompound(1, 0));
        }
    }

    @Test
    @Timeout(value = 15, unit = TimeUnit.SECONDS)
    @DisplayName("autoMigrateLegacy read fallback releases readLock before opening under writeLock without self-deadlock")
    void autoMigrateLegacyOnReadNeverDeadlocksStampedLock(@TempDir Path tempDir) throws Exception {
        Path sourceDir = tempDir.resolve("src");
        Path migrateDir = tempDir.resolve("migrate");
        Files.createDirectories(sourceDir);
        Files.createDirectories(migrateDir);

        try (LcaRegionFileStorage seed = new LcaRegionFileStorage(sourceDir)) {
            seed.writeChunkCompound(0, 0, buildChunkNbt(0, 0, 11));
            seed.writeChunkCompound(1, 1, buildChunkNbt(1, 1, 22));
            seed.flush();
        }
        byte[] lcaBytes = Files.readAllBytes(sourceDir.resolve("r.0.0.lca"));
        byte[] mcaBytes = LcaRegionWriter.transcodeToMca(lcaBytes);
        Files.write(migrateDir.resolve("r.0.0.mca"), mcaBytes);

        try (LcaRegionFileStorage storage = new LcaRegionFileStorage(
                migrateDir,
                LcaRegionReader.STORAGE_KIND_REGION_VOXEL,
                -4,
                24,
                4671,
                true,
                true,
                4,
                0.5)) {
            assertTrue(storage.doesChunkExist(0, 0));
            Map<String, Object> c0 = storage.readChunkCompound(0, 0);
            assertNotNull(c0);
            assertEquals(12L, ((Number) c0.get("LastUpdate")).longValue());
            assertNotNull(storage.readRawChunkFrame(1, 1, RUNTIME_STATE_LOOKUP));
            try (DataInputStream in = storage.getChunkDataInputStream(1, 1)) {
                assertNotNull(in);
                assertTrue(in.readAllBytes().length > 0);
            }
            assertEquals(1L, storage.migratedRegionCount());
        }
    }
}
