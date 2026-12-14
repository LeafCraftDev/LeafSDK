package io.github.dailystruggle.anvil;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.WritableByteChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Deterministic fault-injection, crash-consistency, `ENOSPC` transactional rollback, inline
 * hot-read `SEC-DED` self-healing, and LRU eviction compaction verification suite for `.lca`
 * archives (`anvil-api-ADR-003`, `leafanvil-ADR-001`).
 *
 * @governedBy anvil-api-ADR-002
 * @governedBy anvil-api-ADR-003
 * @governedBy leafanvil-ADR-001
 * @governedBy ADR-115
 * @trace REQ-RTP-S-004
 * @trace REQ-RTP-S-005
 */
class LcaFaultInjectionAndEdgeCaseTest {

    private static LinkedHashMap<String, Object> buildTestChunk(int chunkX, int chunkZ, String blockName, int variantCount) {
        LinkedHashMap<String, Object> root = new LinkedHashMap<>();
        root.put("DataVersion", 4671);
        root.put("xPos", chunkX);
        root.put("zPos", chunkZ);
        root.put("Status", "minecraft:full");
        root.put("LastUpdate", 100L + variantCount);
        root.put("InhabitedTime", 50L + variantCount);

        LinkedHashMap<String, Object> sec = new LinkedHashMap<>();
        sec.put("Y", (byte) 0);
        LinkedHashMap<String, Object> bs = new LinkedHashMap<>();
        List<Object> palette = new java.util.ArrayList<>();
        LinkedHashMap<String, Object> baseEntry = new LinkedHashMap<>();
        baseEntry.put("Name", blockName);
        palette.add(baseEntry);
        for (int i = 1; i < Math.max(2, variantCount); i++) {
            LinkedHashMap<String, Object> p = new LinkedHashMap<>();
            p.put("Name", "minecraft:oak_stairs[facing=north,half=bottom,shape=straight,waterlogged=false,variant=" + i + "]");
            palette.add(p);
        }
        bs.put("palette", new Nbt.NbtList(Nbt.TAG_COMPOUND, palette));
        int[] yzx = new int[4096];
        for (int i = 0; i < 4096; i++) {
            yzx[i] = i % palette.size();
        }
        bs.put("data", LcaSectionCodec.packBlockLongs(yzx, palette.size()));
        sec.put("block_states", bs);

        LinkedHashMap<String, Object> biomes = new LinkedHashMap<>();
        biomes.put("palette", new Nbt.NbtList(Nbt.TAG_STRING, List.of("minecraft:plains")));
        sec.put("biomes", biomes);

        root.put("sections", new Nbt.NbtList(Nbt.TAG_COMPOUND, List.of(sec)));
        return root;
    }

    /**
     * Delegating {@link FileChannel} that enforces a configurable byte quota and simulates
     * mid-write `ENOSPC` (partial write followed by `IOException("No space left on device")`).
     */
    private static final class QuotaFaultInjectingFileChannel extends FileChannel {
        private final FileChannel delegate;
        private final AtomicLong maxQuotaBytes;
        private final AtomicLong positionalReadCalls = new AtomicLong();
        private final AtomicLong sizeCalls = new AtomicLong();

        QuotaFaultInjectingFileChannel(FileChannel delegate, long initialQuotaBytes) {
            this.delegate = delegate;
            this.maxQuotaBytes = new AtomicLong(initialQuotaBytes);
        }

        void setMaxQuotaBytes(long quotaBytes) {
            this.maxQuotaBytes.set(quotaBytes);
        }

        long positionalReadCalls() {
            return positionalReadCalls.get();
        }

        long sizeCalls() {
            return sizeCalls.get();
        }

        @Override
        public int read(ByteBuffer dst) throws IOException {
            return delegate.read(dst);
        }

        @Override
        public long read(ByteBuffer[] dsts, int offset, int length) throws IOException {
            return delegate.read(dsts, offset, length);
        }

        @Override
        public int write(ByteBuffer src) throws IOException {
            long pos = delegate.position();
            return write(src, pos);
        }

        @Override
        public long write(ByteBuffer[] srcs, int offset, int length) throws IOException {
            throw new UnsupportedOperationException();
        }

        @Override
        public long position() throws IOException {
            return delegate.position();
        }

        @Override
        public FileChannel position(long newPosition) throws IOException {
            delegate.position(newPosition);
            return this;
        }

        @Override
        public long size() throws IOException {
            sizeCalls.incrementAndGet();
            return delegate.size();
        }

        @Override
        public FileChannel truncate(long size) throws IOException {
            delegate.truncate(size);
            return this;
        }

        @Override
        public void force(boolean metaData) throws IOException {
            delegate.force(metaData);
        }

        @Override
        public long transferTo(long position, long count, WritableByteChannel target) throws IOException {
            return delegate.transferTo(position, count, target);
        }

        @Override
        public long transferFrom(ReadableByteChannel src, long position, long count) throws IOException {
            return delegate.transferFrom(src, position, count);
        }

        @Override
        public int read(ByteBuffer dst, long position) throws IOException {
            positionalReadCalls.incrementAndGet();
            return delegate.read(dst, position);
        }

        @Override
        public int write(ByteBuffer src, long position) throws IOException {
            long quota = maxQuotaBytes.get();
            int rem = src.remaining();
            if (position + rem > quota) {
                // Simulate a partial write of up to 64 bytes before ENOSPC if space allows
                long allowed = quota - position;
                if (allowed > 0 && allowed < rem) {
                    ByteBuffer slice = src.slice();
                    slice.limit((int) allowed);
                    int n = delegate.write(slice, position);
                    src.position(src.position() + n);
                }
                throw new IOException("No space left on device (simulated ENOSPC at offset " + (position + rem) + " > quota " + quota + ")");
            }
            return delegate.write(src, position);
        }

        @Override
        public MappedByteBuffer map(MapMode mode, long position, long size) throws IOException {
            return delegate.map(mode, position, size);
        }

        @Override
        public FileLock lock(long position, long size, boolean shared) throws IOException {
            return delegate.lock(position, size, shared);
        }

        @Override
        public FileLock tryLock(long position, long size, boolean shared) throws IOException {
            return delegate.tryLock(position, size, shared);
        }

        @Override
        protected void implCloseChannel() throws IOException {
            delegate.close();
        }
    }

    @Test
    @DisplayName("Pillar 1 (ENOSPC Rollback): Mid-write disk full during chunk slab & dictionary continuation rolls back cleanly")
    void enospcMidWriteRollsBackCleanlyAndRecoversWhenSpaceFreed(@TempDir Path tempDir) throws IOException {
        Path lcaFile = tempDir.resolve("r.0.0.lca");

        try (LcaRegionWriter.LcaLiveArchive init = LcaRegionWriter.createEmptyLiveArchive(
                lcaFile, 0, 0, -4, 24, 4671, LcaRegionReader.STORAGE_KIND_REGION_VOXEL, 1024)) {
            init.saveChunkCoW(0, 0, buildTestChunk(0, 0, "minecraft:stone", 2));
            assertTrue(init.toByteArray().length > 0);
            assertTrue(init.liveBuffer().length > 0);
            init.flush();
        }

        long baselineFileSize = Files.size(lcaFile);
        FileChannel rawCh = FileChannel.open(lcaFile, StandardOpenOption.READ, StandardOpenOption.WRITE);
        QuotaFaultInjectingFileChannel quotaCh = new QuotaFaultInjectingFileChannel(rawCh, Long.MAX_VALUE);

        try (LcaRegionWriter.LcaLiveArchive archive = new LcaRegionWriter.LcaLiveArchive(
                lcaFile, quotaCh, (int) baselineFileSize)) {
            int endSlabBefore = archive.activeByteLength();
            long savesBefore = archive.totalSaves();
            int dictSegsBefore = archive.dictionarySegmentCount();
            int dictStatesBefore = archive.totalDictionaryStates();

            // Cap quota just 128 bytes above baselineFileSize so any EOF slab append or dict continuation triggers partial-write ENOSPC
            quotaCh.setMaxQuotaBytes(baselineFileSize + 128);

            // 1. Attempt a chunk save via DataOutputStream#close -> must throw checked IOException (not UncheckedIOException)
            byte[] nbt = Nbt.writeNamedRoot("", buildTestChunk(1, 0, "minecraft:deepslate", 4));
            DataOutputStream out = archive.getChunkDataOutputStream(1, 0);
            out.write(nbt);
            IOException ex1 = assertThrows(IOException.class, out::close);
            assertTrue(ex1.getMessage().contains("ENOSPC"), ex1.getMessage());

            // Verify rollback of activeByteLength, telemetry, and on-disk file size + footer canary
            assertEquals(endSlabBefore, archive.activeByteLength(), "activeByteLength must roll back after ENOSPC");
            assertEquals(savesBefore, archive.totalSaves(), "totalSaves must roll back after ENOSPC");
            assertEquals(baselineFileSize, quotaCh.size(), "On-disk file must be truncated back to pre-ENOSPC size");
            assertFalse(archive.hasChunk(1, 0), "Aborted chunk (1,0) must not be marked present");

            // 2. Attempt a save with many new block states that forces a dictionary continuation segment allocation -> ENOSPC
            IOException ex2 = assertThrows(IOException.class, () ->
                    archive.saveChunkCoW(2, 0, buildTestChunk(2, 0, "minecraft:granite", 40)));
            assertTrue(ex2.getMessage().contains("ENOSPC"), ex2.getMessage());
            assertEquals(dictSegsBefore, archive.dictionarySegmentCount(),
                    "Dictionary continuation segment list must roll back on ENOSPC");
            assertEquals(dictStatesBefore, archive.totalDictionaryStates(),
                    "Dictionary state count must roll back on ENOSPC");

            // Existing chunk (0,0) must remain 100% readable
            AnvilReader.ChunkEntry c00 = archive.readChunkEntry(0, 0);
            assertNotNull(c00);
            assertEquals(0, ((Number) c00.root.get("xPos")).intValue());

            // 3. Free disk space and verify subsequent saves + dictionary continuation succeed cleanly
            quotaCh.setMaxQuotaBytes(Long.MAX_VALUE);
            archive.saveChunkCoW(1, 0, buildTestChunk(1, 0, "minecraft:deepslate", 4));
            archive.saveChunkCoW(2, 0, buildTestChunk(2, 0, "minecraft:granite", 40));
            assertTrue(archive.hasChunk(1, 0));
            assertTrue(archive.hasChunk(2, 0));
            assertTrue(archive.dictionarySegmentCount() >= 2);
        }

        // Verify on-disk archive passes full bit-rot audit with 0 corruptions
        byte[] finalBytes = Files.readAllBytes(lcaFile);
        LcaRegionReader.RecoveryReport report = LcaRegionReader.healRegionBitRot(finalBytes);
        assertEquals(0, report.secDedHealedPointers() + report.slabScanReconstructedPointers());
        LcaRegionReader.clearThreadLocalScratch();
    }

    @Test
    @DisplayName("Pillar 2 (Crash Consistency): Unclean shutdown missing LCA1_END footer, torn syndrome byte, and Slab Reverse-Scan")
    void uncleanShutdownMissingFooterAndTornSyndromeRecoversOnOpen(@TempDir Path tempDir) throws IOException {
        Path lcaFile = tempDir.resolve("r.0.0.lca");

        try (LcaRegionWriter.LcaLiveArchive archive = LcaRegionWriter.createEmptyLiveArchive(
                lcaFile, 0, 0, -4, 24, 4671, LcaRegionReader.STORAGE_KIND_REGION_VOXEL, 4096)) {
            archive.saveChunkCoW(0, 0, buildTestChunk(0, 0, "minecraft:stone", 3));
            archive.saveChunkCoW(1, 0, buildTestChunk(1, 0, "minecraft:dirt", 5));
            archive.flush();
        }

        // Simulate crash scenario:
        // 1. Corrupt chunk (0,0)'s SEC-DED syndrome byte on disk (simulating kill -9 between secDed write and pointer write)
        // 2. Wipe chunk (1,0)'s pointer in the pointer directory (simulating lost pointer directory update while slab is on disk)
        // 3. Append 500 bytes of uncommitted garbage at EOF (overwriting and destroying the trailing "LCA1_END" footer canary)
        byte[] raw = Files.readAllBytes(lcaFile);
        int secDedOff = (int) (ByteBuffer.wrap(raw).getLong(0x28) & 0xFFFF_FFFFL);
        raw[secDedOff] ^= (byte) 0x55; // Torn syndrome byte for chunkIdx=0
        ByteBuffer.wrap(raw).putLong(LcaRegionReader.POINTER_DIRECTORY_OFFSET + 8, 0xDEAD_BEEF_CAFE_BABEL); // Corrupt chunkIdx=1 pointer

        byte[] crashedWithTail = Arrays.copyOf(raw, raw.length + 500);
        Arrays.fill(crashedWithTail, raw.length - 8, crashedWithTail.length, (byte) 0x33);
        Files.write(lcaFile, crashedWithTail);

        // Reopen via openLiveArchive(Path) -> must self-heal the missing footer canary, reconcile chunk (0,0)'s syndrome,
        // and reconstruct chunk (1,0)'s Mode B/A pointer via Tier-2 Slab Reverse-Scan!
        try (LcaRegionWriter.LcaLiveArchive reopened = LcaRegionWriter.openLiveArchive(lcaFile)) {
            assertEquals(1, reopened.crashFooterRepairs(), "Must detect and repair missing LCA1_END footer canary");
            assertEquals(1, reopened.liveSlabScanReconstructions(), "Must reconstruct chunk (1,0) pointer via Slab Reverse-Scan");
            assertFalse(reopened.selfHealingDiagnostics().isEmpty());

            AnvilReader.ChunkEntry c00 = reopened.readChunkEntry(0, 0);
            AnvilReader.ChunkEntry c10 = reopened.readChunkEntry(1, 0);
            assertNotNull(c00, "Chunk (0,0) must be readable after torn syndrome reconciliation");
            assertNotNull(c10, "Chunk (1,0) must be readable after Tier-2 Mode B/A slab reverse-scan");
            assertEquals(103L, ((Number) c00.root.get("LastUpdate")).longValue());
            assertEquals(105L, ((Number) c10.root.get("LastUpdate")).longValue());
        }

        // Verify the repaired file on disk now has a valid LCA1_END footer canary
        byte[] healedDisk = Files.readAllBytes(lcaFile);
        assertEquals(LcaRegionReader.LCA_FOOTER_CANARY_MAGIC,
                (long) LcaRegionReader.LONG_BE_VIEW.get(healedDisk, healedDisk.length - 8));
    }

    @Test
    @DisplayName("Pillar 3 (Hot-Read SEC-DED & Tier-4 CoW Fallback): Live bit-flip self-healing with durable FileChannel write-back")
    void hotReadSecDedSelfHealingAndCoWRollback(@TempDir Path tempDir) throws IOException {
        Path lcaFile = tempDir.resolve("r.0.0.lca");

        try (LcaRegionWriter.LcaLiveArchive archive = LcaRegionWriter.createEmptyLiveArchive(
                lcaFile, 0, 0, -4, 24, 4671, LcaRegionReader.STORAGE_KIND_REGION_VOXEL, 4096)) {
            // Save two CoW generations of chunk (0,0) and one of chunk (1,0)
            archive.saveChunkCoW(0, 0, buildTestChunk(0, 0, "minecraft:stone", 2));
            archive.saveChunkCoW(0, 0, buildTestChunk(0, 0, "minecraft:diamond_block", 3));
            archive.saveChunkCoW(1, 0, buildTestChunk(1, 0, "minecraft:gold_block", 4));

            // 1. Inject a 1-bit flip into chunk (1,0)'s pointer in the on-disk pointer directory while the region is hot
            int ptr10Off = LcaRegionReader.POINTER_DIRECTORY_OFFSET + 8;
            try (FileChannel extCh = FileChannel.open(lcaFile, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
                ByteBuffer bb = ByteBuffer.allocate(8);
                extCh.read(bb, ptr10Off);
                bb.flip();
                long origPtr10 = bb.getLong(0);
                // Flip bit 30 (shifts slabOffset35 by +2 slabs, triggering out-of-bounds or wrong slab on hot read)
                ByteBuffer corruptBb = ByteBuffer.allocate(8).putLong(0, origPtr10 ^ (1L << 30));
                extCh.write(corruptBb, ptr10Off);
            }

            // Hot read exercises inline Tier-1 SEC-DED
            byte[] nbt10 = archive.readChunkNbtBytes(1, 0);
            assertNotNull(nbt10);
            LinkedHashMap<String, Object> decoded10 = Nbt.readRootCompound(nbt10);
            assertEquals(104L, ((Number) decoded10.get("LastUpdate")).longValue());

            // 2. Corrupt the latest CoW slab of chunk (0,0) on disk beyond SEC-DED repair (wipe its header + body)
            try (FileChannel extCh = FileChannel.open(lcaFile, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
                ByteBuffer bb = ByteBuffer.allocate(8);
                extCh.read(bb, LcaRegionReader.POINTER_DIRECTORY_OFFSET);
                long latestPtr00 = bb.getLong(0);
                long latestSlabOff = (latestPtr00 >>> 29) << LcaRegionReader.SLAB_SHIFT;
                byte[] zeroes = new byte[128];
                extCh.write(ByteBuffer.wrap(zeroes), latestSlabOff);
            }

            // Reading chunk (0,0) must automatically trigger Tier-4 CoW rollback to generation 1!
            AnvilReader.ChunkEntry recovered00 = archive.readChunkEntry(0, 0);
            assertNotNull(recovered00, "Tier-4 CoW rollback must recover chunk (0,0) from previous generation slab");
            assertEquals(102L, ((Number) recovered00.root.get("LastUpdate")).longValue(),
                    "Recovered chunk must match generation 1 LastUpdate");
            assertEquals(1, archive.liveCoWRollbacks());
        }
    }

    @Test
    @DisplayName("Pillar 4 (LRU Eviction Compaction): Fragmented .lca archive is automatically compacted on LRU cache eviction")
    void fragmentedArchiveCompactsAutomaticallyOnLruEviction(@TempDir Path tempDir) throws IOException {
        // Configure storage with maxOpenRegions=1 and compactFragmentationThreshold=0.20
        try (LcaRegionFileStorage storage = new LcaRegionFileStorage(
                tempDir,
                LcaRegionReader.STORAGE_KIND_REGION_VOXEL,
                -4,
                24,
                4671,
                false,
                false,
                1,
                0.20)) {
            LcaRegionWriter.LcaLiveArchive r00 = storage.getOrOpenRegion(0, 0, true);
            r00.reserveCoWHeadroomSlabs(200); // Inject 200 free 256B slabs (51.2 KiB headroom)
            r00.saveChunkCoW(0, 0, buildTestChunk(0, 0, "minecraft:stone", 2));
            int uncompactedSize = r00.activeByteLength();
            assertTrue(r00.fragmentationRatio() > 0.50);

            // Opening region (1, 0) evicts region (0, 0) from the 1-slot LRU cache -> triggers auto-compaction
            LcaRegionWriter.LcaLiveArchive r10 = storage.getOrOpenRegion(1, 0, true);
            r10.saveChunkCoW(0, 0, buildTestChunk(32, 0, "minecraft:dirt", 2));

            long compactedDiskSize = Files.size(tempDir.resolve("r.0.0.lca"));
            assertTrue(compactedDiskSize < uncompactedSize - (150 * LcaRegionReader.SLAB_BYTES),
                    "Evicted fragmented region r.0.0.lca must be compacted on disk ("
                            + compactedDiskSize + " < " + uncompactedSize + ")");
        }
    }

    @Test
    @DisplayName("Additional Edge Branches: In-memory hot-read SEC-DED, FileSession pointer healing, healRegionBitRot footer, and biome/saveChunkInitial rollback")
    void inMemoryAndFileSessionHealingAndBiomeRollback(@TempDir Path tempDir) throws IOException {
        // 1. In-memory LcaLiveArchive hot-read pointer SEC-DED healing & healRegionBitRot footer canary repair
        LcaRegionWriter.LcaLiveArchive memArchive =
                LcaRegionWriter.createEmptyLiveArchive(0, 0, -4, 24, 4671, 1024);
        memArchive.saveChunkInitial(0, 0, buildTestChunk(0, 0, "minecraft:stone", 2));
        memArchive.saveChunkCoW(0, 0, buildTestChunk(0, 0, "minecraft:emerald_block", 3));
        byte[] rawMem = memArchive.liveBuffer();

        // Flip 1 bit in chunk (0,0) pointer in-memory and verify hasChunk/readChunkNbtBytes heal it inline
        long origPtr = (long) LcaRegionReader.LONG_BE_VIEW.get(rawMem, LcaRegionReader.POINTER_DIRECTORY_OFFSET);
        LcaRegionReader.LONG_BE_VIEW.set(rawMem, LcaRegionReader.POINTER_DIRECTORY_OFFSET, origPtr ^ (1L << 31));
        assertTrue(memArchive.hasChunk(0, 0));
        assertNotNull(memArchive.readChunkNbtBytes(0, 0));
        assertEquals(1, memArchive.liveSecDedHealedPointers());

        // Double-bit flip in in-memory pointer -> recovered via in-memory Tier-4/Tier-2 fallback
        LcaRegionReader.LONG_BE_VIEW.set(rawMem, LcaRegionReader.POINTER_DIRECTORY_OFFSET, origPtr ^ 0b11L);
        assertNotNull(memArchive.readChunkEntry(0, 0));

        // Corrupt trailing LCA1_END footer canary in byte array and verify healRegionBitRot repairs it
        byte[] serialized = memArchive.toByteArray();
        serialized[serialized.length - 1] ^= (byte) 0xFF;
        LcaRegionReader.RecoveryReport footerRep = LcaRegionReader.healRegionBitRot(serialized);
        assertTrue(footerRep.secDedHealedPointers() >= 1);
        assertEquals(LcaRegionReader.LCA_FOOTER_CANARY_MAGIC,
                (long) LcaRegionReader.LONG_BE_VIEW.get(serialized, serialized.length - 8));

        // 2. FileSession / CachedFileHeader inline 1-bit pointer SEC-DED healing on disk
        Path lcaFile = tempDir.resolve("r.0.0.lca");
        Files.write(lcaFile, serialized);
        LcaRegionReader.invalidateFileCache(lcaFile);
        try (FileChannel ch = FileChannel.open(lcaFile, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            ByteBuffer bb = ByteBuffer.allocate(8);
            ch.read(bb, LcaRegionReader.POINTER_DIRECTORY_OFFSET);
            long diskPtr = bb.getLong(0);
            ch.write(ByteBuffer.allocate(8).putLong(0, diskPtr ^ (1L << 30)).flip(), LcaRegionReader.POINTER_DIRECTORY_OFFSET);
        }
        assertTrue(LcaRegionReader.isChunkGeneratedInFile(lcaFile, 0, 0));
        assertNotNull(LcaRegionReader.readChunkFromFile(lcaFile, 0, 0));

        // 3. saveChunkInitial & biome dictionary ENOSPC rollback
        long fileSize = Files.size(lcaFile);
        FileChannel rawCh = FileChannel.open(lcaFile, StandardOpenOption.READ, StandardOpenOption.WRITE);
        QuotaFaultInjectingFileChannel quotaCh = new QuotaFaultInjectingFileChannel(rawCh, Long.MAX_VALUE);
        try (LcaRegionWriter.LcaLiveArchive diskArc =
                new LcaRegionWriter.LcaLiveArchive(lcaFile, quotaCh, (int) fileSize)) {
            quotaCh.setMaxQuotaBytes(0L);
            LinkedHashMap<String, Object> biomeChunk = buildTestChunk(3, 0, "minecraft:stone", 2);
            assertThrows(IOException.class, () -> diskArc.saveChunkInitial(3, 0, biomeChunk));
            assertFalse(diskArc.hasChunk(3, 0));
            assertThrows(RuntimeException.class, () -> diskArc.registerOrGetBiomeId("minecraft:cherry_grove"));
            quotaCh.setMaxQuotaBytes(Long.MAX_VALUE);
        }

        // 4. Streaming Zstd frame without content-size header (expectedSize == 0) + maxDecompressedBytes guard
        if (DynamicZstdBinding.isAvailable()) {
            java.io.ByteArrayOutputStream zosBytes = new java.io.ByteArrayOutputStream();
            byte[] sample = new byte[2048];
            Arrays.fill(sample, (byte) 'A');
            try (com.github.luben.zstd.ZstdOutputStream zos = new com.github.luben.zstd.ZstdOutputStream(zosBytes)) {
                zos.write(sample);
            }
            byte[] streamFrame = zosBytes.toByteArray();
            assertArrayEquals(sample, DynamicZstdBinding.decompress(streamFrame, 0, streamFrame.length, 4096));
            assertThrows(CorruptRegionEntryException.class,
                    () -> DynamicZstdBinding.decompress(streamFrame, 0, streamFrame.length, 512));

            byte[] validFrame = com.github.luben.zstd.Zstd.compress(sample);
            validFrame[validFrame.length - 1] ^= (byte) 0xFF;
            assertThrows(CorruptRegionEntryException.class,
                    () -> DynamicZstdBinding.decompress(validFrame, 0, validFrame.length, 4096));
        }
        assertFalse(AnvilRegionOccupancyCache.isOccupied(null, 0, 0));
        assertFalse(AnvilRegionOccupancyCache.isCached(null));
        assertNull(AnvilSectorReader.readChunkEntry(null, 0, 0));
        assertThrows(IllegalArgumentException.class,
                () -> AnvilSectorReader.readColumnProbe(null, 0, 0, 10, 5));
    }

    @Test
    @DisplayName("On-Disk Superblock Reserved Bit 3 Preservation & Crash Slab-Scan Recovery")
    void lcaFileOpenPreservesReservedSuperblockBitAndRecoversCrashOnOpen(@TempDir Path tempDir) throws IOException {
        Path regionFile = tempDir.resolve("r.0.0.lca");
        try (LcaRegionWriter.LcaLiveArchive archive = LcaRegionWriter.createEmptyLiveArchive(
                regionFile, 0, 0, -4, 24, 4671, LcaRegionReader.STORAGE_KIND_REGION_VOXEL, 4096)) {
            archive.saveChunkCoW(0, 0, buildTestChunk(0, 0, "minecraft:stone", 8));
            archive.saveChunkCoW(1, 0, buildTestChunk(1, 0, "minecraft:oak_planks", 10));
            archive.flush();
        }

        try (LcaRegionWriter.LcaLiveArchive reopenedDefault = LcaRegionWriter.openLiveArchive(regionFile)) {
            reopenedDefault.saveChunkCoW(3, 0, buildTestChunk(3, 0, "minecraft:dirt", 4));
            AnvilReader.ChunkEntry c30 = reopenedDefault.readChunkEntry(3, 0);
            assertNotNull(c30);
            assertEquals(3, c30.compressionType);
            reopenedDefault.removeChunk(3, 0);
            reopenedDefault.flush();
        }

        byte[] raw = Files.readAllBytes(regionFile);
        assertEquals(0, raw[0x0B] & 8, "Superblock reserved flags bit 3 must remain 0");
        ByteBuffer.wrap(raw).putLong(LcaRegionReader.POINTER_DIRECTORY_OFFSET + 8, 0xCAFE_BABE_DEAD_BEEFL);
        byte[] crashed = Arrays.copyOf(raw, raw.length + 256);
        Arrays.fill(crashed, raw.length - 8, crashed.length, (byte) 0x5A);
        Files.write(regionFile, crashed);

        try (LcaRegionFileStorage defaultStorage = new LcaRegionFileStorage(tempDir)) {
            LcaRegionWriter.LcaLiveArchive reopened = defaultStorage.getOrOpenRegion(0, 0, false);
            assertNotNull(reopened);
            assertEquals(1, reopened.liveSlabScanReconstructions(),
                    "Chunk (1,0) pointer must be reconstructed via Slab Reverse-Scan");

            AnvilReader.ChunkEntry c00 = reopened.readChunkEntry(0, 0);
            AnvilReader.ChunkEntry c10 = reopened.readChunkEntry(1, 0);
            assertNotNull(c00);
            assertNotNull(c10);
            assertEquals(3, c00.compressionType);
            assertEquals(3, c10.compressionType);
            assertEquals(108L, ((Number) c00.root.get("LastUpdate")).longValue());
            assertEquals(110L, ((Number) c10.root.get("LastUpdate")).longValue());
        }

        byte[] afterRecovery = Files.readAllBytes(regionFile);
        assertEquals(0, afterRecovery[0x0B] & 8,
                "Superblock reserved flags bit 3 must remain 0 after recovery and close");
    }

    @Test
    @DisplayName("Benchmark & Verify: Out-of-cache 16k-border open syscalls, LRU promotion, and header cache eviction")
    void benchmarkOutOfCacheRegionOpenAndLruPromotion(@TempDir Path tempDir) throws IOException {
        Path fullRegion = tempDir.resolve("r.0.0.lca");
        LinkedHashMap<String, Object> baseChunk = buildTestChunk(0, 0, "minecraft:stone", 3);
        try (LcaRegionWriter.LcaLiveArchive init = LcaRegionWriter.createEmptyLiveArchive(
                fullRegion, 0, 0, -4, 24, 4671, LcaRegionReader.STORAGE_KIND_REGION_VOXEL, 4096)) {
            for (int cz = 0; cz < 32; cz++) {
                for (int cx = 0; cx < 32; cx++) {
                    baseChunk.put("xPos", cx);
                    baseChunk.put("zPos", cz);
                    init.saveChunkInitial(cx, cz, baseChunk);
                }
            }
            init.flush();
        }

        long fsize = Files.size(fullRegion);
        try (FileChannel raw = FileChannel.open(fullRegion, StandardOpenOption.READ, StandardOpenOption.WRITE);
             QuotaFaultInjectingFileChannel counted = new QuotaFaultInjectingFileChannel(raw, Long.MAX_VALUE)) {
            long t0 = System.nanoTime();
            try (LcaRegionWriter.LcaLiveArchive reopened = new LcaRegionWriter.LcaLiveArchive(
                    fullRegion, counted, (int) fsize)) {
                long openNs = System.nanoTime() - t0;
                System.out.printf("[BENCH-OPEN] 1024-chunk clean open: %.2f us | pread calls=%d | size calls=%d%n",
                        openNs / 1000.0, counted.positionalReadCalls(), counted.sizeCalls());
                assertEquals(2L, counted.positionalReadCalls(),
                        "Clean SEC-DED-verified 1024-chunk open must only read header prefix + 8B footer canary (2 pread calls)");
                assertEquals(0L, counted.sizeCalls(),
                        "Clean SEC-DED-verified 1024-chunk open must not call ch.size() per chunk");
                assertTrue(reopened.hasChunk(31, 31));
            }
        }

        // Measure 200 sequential re-opens of the 1024-chunk region
        long tLoop0 = System.nanoTime();
        for (int iter = 0; iter < 200; iter++) {
            try (LcaRegionWriter.LcaLiveArchive reopened = LcaRegionWriter.openLiveArchive(fullRegion)) {
                assertTrue(reopened.hasChunk(iter & 31, (iter >>> 5) & 31));
            }
        }
        long loopNs = System.nanoTime() - tLoop0;
        System.out.printf("[BENCH-OPEN-LOOP] 200 x 1024-chunk openLiveArchive: %.2f us/open (total %.2f ms)%n",
                (loopNs / 1000.0) / 200.0, loopNs / 1_000_000.0);

        // Verify Second-Chance Clock LRU promotion keeps hot region (0,0) resident when cold regions overflow cache
        Path lruDir = tempDir.resolve("lru-test");
        Files.createDirectories(lruDir);
        try (LcaRegionFileStorage lruStorage = new LcaRegionFileStorage(
                lruDir, LcaRegionReader.STORAGE_KIND_REGION_VOXEL, -4, 24, 4671, false, false, 2, 0.35)) {
            LcaRegionWriter.LcaLiveArchive r0 = lruStorage.getOrOpenRegion(0, 0, true);
            r0.saveChunkCoW(0, 0, buildTestChunk(0, 0, "minecraft:stone", 2));
            LcaRegionWriter.LcaLiveArchive r1 = lruStorage.getOrOpenRegion(1, 0, true);
            r1.saveChunkCoW(0, 0, buildTestChunk(32, 0, "minecraft:dirt", 2));

            // Touch r1 via getOrOpenRegion(1,0) after r0 gets demoted by r2, or promote r0 before opening r2:
            // Clear r1's initial recency bit by sweeping with r2, after re-promoting r0
            LcaRegionWriter.LcaLiveArchive r2 = lruStorage.getOrOpenRegion(2, 0, true);
            r2.saveChunkCoW(0, 0, buildTestChunk(64, 0, "minecraft:oak_planks", 2));
            // Touch r1 so r1 gets promoted, then open r3 -> r2 (unpromoted) must be evicted while r1 stays open
            assertTrue(lruStorage.doesChunkExist(32, 0));
            LcaRegionWriter.LcaLiveArchive r3 = lruStorage.getOrOpenRegion(3, 0, true);
            assertNotNull(r3);
            assertTrue(r1.isChannelOpen(), "Recently accessed region (1,0) must be promoted and remain open");
            assertFalse(r2.isChannelOpen(), "Unpromoted region (2,0) must be evicted before promoted region (1,0)");
        }
    }

    @Test
    @DisplayName("Concurrent Chunky-style multi-worker reads and dictionary growth never publish stale cachedParsedDict (CBIT T7)")
    void concurrentChunkyStyleWriteAndReadDoesNotPublishStaleSlabLocalGlobalStateIdDict(@TempDir Path tempDir) throws Exception {
        Path regionFile = tempDir.resolve("r.0.5.lca");
        try (LcaRegionWriter.LcaLiveArchive archive = LcaRegionWriter.openOrCreateLiveArchive(
                regionFile, 0, 5, -4, 24, 5023, LcaRegionReader.STORAGE_KIND_REGION_VOXEL)) {
            archive.saveChunkCoW(0, 0, buildTestChunk(0, 160, "minecraft:stone", 4));

            java.util.concurrent.atomic.AtomicBoolean running = new java.util.concurrent.atomic.AtomicBoolean(true);
            java.util.concurrent.atomic.AtomicReference<Throwable> readerError =
                    new java.util.concurrent.atomic.AtomicReference<>();
            Thread[] readers = new Thread[4];
            for (int t = 0; t < readers.length; t++) {
                readers[t] = new Thread(() -> {
                    while (running.get() && readerError.get() == null) {
                        try {
                            byte[] nbt = archive.readChunkNbtBytes(0, 0);
                            if (nbt == null || nbt.length == 0) {
                                readerError.compareAndSet(null, new AssertionError("Null NBT on (0,0)"));
                            }
                        } catch (Throwable ex) {
                            readerError.compareAndSet(null, ex);
                        }
                    }
                }, "lca-reader-" + t);
                readers[t].setDaemon(true);
                readers[t].start();
            }

            try {
                int stateCounter = 0;
                for (int round = 0; round < 60 && readerError.get() == null; round++) {
                    int rx = 1 + (round % 30);
                    int rz = 1 + ((round / 30) % 30);
                    LinkedHashMap<String, Object> chunk = buildTestChunk(rx, 160 + rz, "minecraft:stone", 2);
                    @SuppressWarnings("unchecked")
                    Nbt.NbtList sections = (Nbt.NbtList) chunk.get("sections");
                    @SuppressWarnings("unchecked")
                    LinkedHashMap<String, Object> sec0 = (LinkedHashMap<String, Object>) sections.items.get(0);
                    @SuppressWarnings("unchecked")
                    LinkedHashMap<String, Object> bs = (LinkedHashMap<String, Object>) sec0.get("block_states");
                    @SuppressWarnings("unchecked")
                    Nbt.NbtList pal = (Nbt.NbtList) bs.get("palette");
                    for (int k = 0; k < 4; k++) {
                        int id = ++stateCounter;
                        LinkedHashMap<String, Object> entry = new LinkedHashMap<>();
                        entry.put("Name", "minecraft:stone_brick_slab[type=bottom,waterlogged=true,ruin_id=" + id + "]");
                        pal.items.add(entry);
                    }
                    int[] yzx = new int[4096];
                    for (int i = 0; i < 4096; i++) {
                        yzx[i] = i % pal.items.size();
                    }
                    bs.put("data", LcaSectionCodec.packBlockLongs(yzx, pal.items.size()));

                    byte[] preEncoded = archive.encodeChunkPayloadForSlab(rx, rz, chunk);
                    archive.commitPreEncodedChunkCoW(rx, rz, preEncoded);
                    // Give concurrent readers a micro-window to finish publishing any stale snapshot before reading (rx, rz)
                    Thread.yield();
                    byte[] decoded = archive.readChunkNbtBytes(rx, rz);
                    assertNotNull(decoded);
                    assertTrue(decoded.length > 64);
                }
            } finally {
                running.set(false);
                for (Thread r : readers) {
                    r.join(5000);
                }
            }
            if (readerError.get() != null) {
                fail("Concurrent reader failed", readerError.get());
            }
            byte[] finalRead = archive.readChunkNbtBytes(22, 2);
            assertNotNull(finalRead);
        }
    }

    @Test
    @DisplayName("Failed dict segment flush keeps segment dirty so subsequent flush persists entries to disk")
    void failedDictSegmentFlushKeepsSegmentDirtyForSubsequentFlush(@TempDir Path tempDir) throws Exception {
        Path lcaFile = tempDir.resolve("r.0.0.lca");
        try (LcaRegionWriter.LcaLiveArchive seed = LcaRegionWriter.openOrCreateLiveArchive(
                lcaFile, 0, 0, -4, 24, 4671, LcaRegionReader.STORAGE_KIND_REGION_VOXEL)) {
            seed.saveChunkCoW(0, 0, buildTestChunk(0, 0, "minecraft:stone", 2));
            seed.flush();
        }

        long fileSize = Files.size(lcaFile);
        try (FileChannel rawCh = FileChannel.open(lcaFile, StandardOpenOption.READ, StandardOpenOption.WRITE);
             QuotaFaultInjectingFileChannel faultCh = new QuotaFaultInjectingFileChannel(rawCh, Long.MAX_VALUE);
             LcaRegionWriter.LcaLiveArchive archive = new LcaRegionWriter.LcaLiveArchive(lcaFile, faultCh, (int) fileSize)) {
            java.lang.reflect.Field dictSegmentsField =
                    LcaRegionWriter.LcaLiveArchive.class.getDeclaredField("dictSegments");
            dictSegmentsField.setAccessible(true);
            @SuppressWarnings("unchecked")
            List<?> dictSegments = (List<?>) dictSegmentsField.get(archive);
            assertFalse(dictSegments.isEmpty(), "Seeded archive must have at least one dict segment");
            Object seg = dictSegments.get(0);

            java.lang.reflect.Field segDirtyField = seg.getClass().getDeclaredField("channelDirty");
            segDirtyField.setAccessible(true);
            java.lang.reflect.Field dictModField =
                    LcaRegionWriter.LcaLiveArchive.class.getDeclaredField("dictModifiedSinceSync");
            dictModField.setAccessible(true);

            // Segment starts clean after open.
            assertFalse(segDirtyField.getBoolean(seg));
            assertFalse(dictModField.getBoolean(archive));

            java.lang.reflect.Method flushDictSegment =
                    LcaRegionWriter.LcaLiveArchive.class.getDeclaredMethod("flushDictSegment", seg.getClass());
            flushDictSegment.setAccessible(true);

            // Inject ENOSPC so flushDictSegment stages the segment and then throws during channel write.
            faultCh.setMaxQuotaBytes(0L);
            java.lang.reflect.InvocationTargetException ite = assertThrows(
                    java.lang.reflect.InvocationTargetException.class,
                    () -> flushDictSegment.invoke(archive, seg),
                    "Injected ENOSPC must cause flushDictSegment to throw");
            assertInstanceOf(RuntimeException.class, ite.getCause());

            // Segment and archive must remain marked dirty so subsequent flush/close retries the write.
            assertTrue(segDirtyField.getBoolean(seg),
                    "seg.channelDirty must remain true after failed flushDictSegment");
            assertTrue(dictModField.getBoolean(archive),
                    "dictModifiedSinceSync must remain true after failed flushDictSegment");

            // Restore disk quota and verify flush() retries and clears both dirty flags.
            faultCh.setMaxQuotaBytes(Long.MAX_VALUE);
            archive.flush();
            assertFalse(segDirtyField.getBoolean(seg),
                    "seg.channelDirty must be cleared once subsequent flush() succeeds");
            assertFalse(dictModField.getBoolean(archive),
                    "dictModifiedSinceSync must be cleared once subsequent flush() succeeds");
        }
    }

    @Test
    @DisplayName("Failed block-state registration clears stagedScratch and rolls back for both V3 and V2 dicts")
    void failedBlockStateRegistrationClearsStagedScratchForV3AndV2(@TempDir Path tempDir) throws Exception {
        // 1. V3 (factored dictionary) ENOSPC rollback
        Path v3File = tempDir.resolve("r.0.0.v3.lca");
        try (LcaRegionWriter.LcaLiveArchive seed = LcaRegionWriter.openOrCreateLiveArchive(
                v3File, 0, 0, -4, 24, 4671, LcaRegionReader.STORAGE_KIND_REGION_VOXEL)) {
            seed.saveChunkCoW(0, 0, buildTestChunk(0, 0, "minecraft:stone", 2));
            seed.flush();
        }
        long v3Size = Files.size(v3File);
        try (FileChannel rawCh = FileChannel.open(v3File, StandardOpenOption.READ, StandardOpenOption.WRITE);
             QuotaFaultInjectingFileChannel faultCh = new QuotaFaultInjectingFileChannel(rawCh, Long.MAX_VALUE);
             LcaRegionWriter.LcaLiveArchive v3Archive =
                     new LcaRegionWriter.LcaLiveArchive(v3File, faultCh, (int) v3Size)) {
            java.lang.reflect.Field dictSegmentsField =
                    LcaRegionWriter.LcaLiveArchive.class.getDeclaredField("dictSegments");
            dictSegmentsField.setAccessible(true);
            @SuppressWarnings("unchecked")
            List<?> segs = (List<?>) dictSegmentsField.get(v3Archive);
            Object seg = segs.get(segs.size() - 1);
            java.lang.reflect.Field stagedScratchField = seg.getClass().getDeclaredField("stagedScratch");
            stagedScratchField.setAccessible(true);

            faultCh.setMaxQuotaBytes(0L);
            assertThrows(RuntimeException.class,
                    () -> v3Archive.registerOrGetBlockStateId("minecraft:copper_bulb[lit=true]"));
            assertNull(stagedScratchField.get(seg),
                    "V3 rollback must clear activeSeg.stagedScratch after failed flushDictSegment");

            faultCh.setMaxQuotaBytes(Long.MAX_VALUE);
            int id = v3Archive.registerOrGetBlockStateId("minecraft:copper_bulb[lit=true]");
            assertTrue(id > 0);
            assertEquals(id, v3Archive.registerOrGetBlockStateId("minecraft:copper_bulb[lit=true]"));
        }

        // 2. V2 (non-factored dictionary) ENOSPC rollback
        Path v2File = tempDir.resolve("r.0.0.v2.lca");
        LcaRegionWriter.LcaLiveArchive v2Seed = LcaRegionWriter.createEmptyLiveArchiveWithVersion(
                0, 0, -4, 24, 4671, LcaRegionReader.STORAGE_KIND_REGION_VOXEL,
                LcaRegionWriter.DEFAULT_ROOT_DICT_CAPACITY_BYTES, LcaRegionReader.LCA_FORMAT_VERSION_V2);
        v2Seed.saveChunkCoW(0, 0, buildTestChunk(0, 0, "minecraft:stone", 2));
        byte[] v2Bytes = v2Seed.toByteArray();
        Files.write(v2File, v2Bytes);

        try (FileChannel rawCh = FileChannel.open(v2File, StandardOpenOption.READ, StandardOpenOption.WRITE);
             QuotaFaultInjectingFileChannel faultCh = new QuotaFaultInjectingFileChannel(rawCh, Long.MAX_VALUE);
             LcaRegionWriter.LcaLiveArchive v2Archive =
                     new LcaRegionWriter.LcaLiveArchive(v2File, faultCh, v2Bytes.length)) {
            java.lang.reflect.Field dictSegmentsField =
                    LcaRegionWriter.LcaLiveArchive.class.getDeclaredField("dictSegments");
            dictSegmentsField.setAccessible(true);
            @SuppressWarnings("unchecked")
            List<?> segs = (List<?>) dictSegmentsField.get(v2Archive);
            Object seg = segs.get(segs.size() - 1);
            java.lang.reflect.Field stagedScratchField = seg.getClass().getDeclaredField("stagedScratch");
            stagedScratchField.setAccessible(true);

            faultCh.setMaxQuotaBytes(0L);
            assertThrows(RuntimeException.class,
                    () -> v2Archive.registerOrGetBlockStateId("minecraft:waxed_copper_bulb"));
            assertNull(stagedScratchField.get(seg),
                    "V2 rollback must clear activeSeg.stagedScratch after failed flushDictSegment");

            faultCh.setMaxQuotaBytes(Long.MAX_VALUE);
            int id = v2Archive.registerOrGetBlockStateId("minecraft:waxed_copper_bulb");
            assertTrue(id > 0);
            assertEquals(id, v2Archive.registerOrGetBlockStateId("minecraft:waxed_copper_bulb"));
        }
    }

    @Test
    @DisplayName("Reserved superblock bit 3 and chunk pointer bit 28 fail closed across all read paths")
    void reservedModeBBitsFailClosedAcrossReadPaths(@TempDir Path tempDir) throws IOException {
        Path baseFile = tempDir.resolve("r.0.0.lca");
        try (LcaRegionWriter.LcaLiveArchive archive = LcaRegionWriter.createEmptyLiveArchive(
                baseFile, 0, 0, -4, 24, 4671, LcaRegionReader.STORAGE_KIND_REGION_VOXEL, 4096)) {
            archive.saveChunkCoW(0, 0, buildTestChunk(0, 0, "minecraft:stone", 4));
            archive.flush();
        }
        byte[] validBytes = Files.readAllBytes(baseFile);

        // 1. Reserved superblock flags bit 3 (0x08) with valid CBIT T2 checksum must fail closed.
        byte[] badSuperblock = Arrays.copyOf(validBytes, validBytes.length);
        badSuperblock[0x0B] = (byte) ((badSuperblock[0x0B] & 0xFF) | 0x08);
        long recomputedChecksum = LcaSectionCodec.computeSuperblockChecksum64(badSuperblock, 0);
        ByteBuffer.wrap(badSuperblock).putLong(0x38, recomputedChecksum);
        Path badSbFile = tempDir.resolve("r.1.0.lca");
        Files.write(badSbFile, badSuperblock);

        assertThrows(CorruptRegionEntryException.class,
                () -> LcaRegionReader.INSTANCE.readChunk(badSuperblock, 0, 0),
                "byte[] readChunk must fail closed on reserved superblock flag bit 3");
        assertThrows(CorruptRegionEntryException.class,
                () -> LcaRegionReader.readChunkFromFile(badSbFile, 0, 0),
                "FileChannel readChunkFromFile must fail closed on reserved superblock flag bit 3");
        try (FileChannel ch = FileChannel.open(badSbFile, StandardOpenOption.READ)) {
            assertThrows(CorruptRegionEntryException.class,
                    () -> LcaRegionReader.readDirectOffHeapChunkViewFromChannel(badSbFile, ch, 0, 0, null),
                    "Direct off-heap channel read must fail closed on reserved superblock flag bit 3");
        }
        assertThrows(CorruptRegionEntryException.class,
                () -> LcaRegionWriter.openLiveArchive(badSuperblock),
                "openLiveArchive(byte[]) must fail closed on reserved superblock flag bit 3");

        // 2. Reserved chunk pointer bit 28 (1L << 28) with matching SEC-DED syndrome must fail closed.
        byte[] badPtr = Arrays.copyOf(validBytes, validBytes.length);
        long origPtr = ByteBuffer.wrap(badPtr).getLong(LcaRegionReader.POINTER_DIRECTORY_OFFSET);
        long reservedBitPtr = origPtr | (1L << 28);
        ByteBuffer.wrap(badPtr).putLong(LcaRegionReader.POINTER_DIRECTORY_OFFSET, reservedBitPtr);
        int secDedOff = (int) (ByteBuffer.wrap(badPtr).getLong(0x28) & 0xFFFF_FFFFL);
        if ((badPtr[0x0B] & 16) != 0 && secDedOff >= LcaRegionReader.DICT_ROOT_OFFSET) {
            badPtr[secDedOff] = (byte) LcaSectionCodec.computeHammingSecDed8(reservedBitPtr);
        }
        Path badPtrFile = tempDir.resolve("r.2.0.lca");
        Files.write(badPtrFile, badPtr);

        assertThrows(CorruptRegionEntryException.class,
                () -> LcaRegionReader.INSTANCE.readChunk(badPtr, 0, 0),
                "byte[] readChunk must fail closed on reserved pointer bit 28");
        assertThrows(CorruptRegionEntryException.class,
                () -> LcaRegionReader.readChunkFromFile(badPtrFile, 0, 0),
                "FileChannel readChunkFromFile must fail closed on reserved pointer bit 28");
        assertThrows(CorruptRegionEntryException.class,
                () -> LcaRegionReader.readDeferredChunkSlabFromFile(badPtrFile, 0, 0, null),
                "readDeferredChunkSlabFromFile must fail closed on reserved pointer bit 28");
        try (FileChannel ch = FileChannel.open(badPtrFile, StandardOpenOption.READ)) {
            assertThrows(CorruptRegionEntryException.class,
                    () -> LcaRegionReader.readDirectOffHeapChunkViewFromChannel(badPtrFile, ch, 0, 0, null),
                    "Direct off-heap channel read must fail closed on reserved pointer bit 28");
        }
    }
}
