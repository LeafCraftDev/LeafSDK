package io.github.dailystruggle.anvil.kinematics.lctk;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.substrate.LeafSubstrateFormat;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 tests for {@link LctkArchiveEngine} ({@code goldleaf-ADR-057} {@code LCTK-03..06},
 * {@code REQ-GL-STOR-012}).
 */
final class LctkArchiveEngineTest {

  @TempDir Path tempDir;

  @Test
  void writesPinsBakesVerifiesAndSweepsRetentionFailClosed() throws Exception {
    List<LctkOffHeapGopView.ActorTickInput> ticks = new ArrayList<>();
    for (int i = 0; i < 32; i++) {
      ticks.add(
          new LctkOffHeapGopView.ActorTickInput(
              i * 50_000_000L, 0, 0, i * 0.25, 64.0, 0.0, 0f, 0f, i, 0, 0, 0L, (byte) 0, 0L));
    }
    ByteBuffer gop0 =
        LctkOffHeapGopView.encodeGopDirect(
            0,
            0L,
            32,
            LctkFormat.FidelityMode.LOSSLESS_FORENSIC,
            0.0,
            64.0,
            0.0,
            List.of(new LctkOffHeapGopView.ActorGopInput(1, 0.15f, ticks)),
            List.of(),
            List.of(),
            List.of(),
            List.of());
    List<LctkClipWriter.ActorManifestEntry> actors =
        List.of(
            new LctkClipWriter.ActorManifestEntry(
                1, UUID.randomUUID(), 0, "Alice", 770, 0, 0.15f));
    LctkClipWriter.WorldLinkDescriptor link =
        new LctkClipWriter.WorldLinkDescriptor(
            "minecraft:overworld", 0, 0, 0, 0, 1L, 0L, 31L, 0L, 0L);

    try (LctkArchiveEngine engine = new LctkArchiveEngine(tempDir.resolve("clips"))) {
      UUID autoId = UUID.randomUUID();
      UUID pinnedId = UUID.randomUUID();
      long dayMs = 86_400_000L;
      long nowMs = 1_700_000_000_000L;

      engine.writeClip(
          autoId,
          1,
          1L,
          nowMs - 10 * dayMs,
          nowMs - 10 * dayMs + 1600L,
          LctkFormat.FidelityMode.LOSSLESS_FORENSIC,
          32,
          LctkFormat.trackBit(LctkFormat.TRACK_POSE_3D),
          actors,
          link,
          List.of(gop0),
          List.of(),
          false);
      engine.writeClip(
          pinnedId,
          1,
          1L,
          nowMs - 10 * dayMs,
          nowMs - 10 * dayMs + 1600L,
          LctkFormat.FidelityMode.LOSSLESS_FORENSIC,
          32,
          LctkFormat.trackBit(LctkFormat.TRACK_POSE_3D),
          actors,
          link,
          List.of(gop0),
          List.of(),
          false);

      byte[] lcpSlab = new byte[16];
      LctkFormat.wrapLe(lcpSlab).putInt(0, LeafSubstrateFormat.MAGIC_LCP_SLAB);
      lcpSlab[9] = 0x5A;
      engine.pinAndBake(pinnedId, lcpSlab, null, false);
      assertTrue(engine.isPinned(pinnedId));
      assertFalse(engine.isPinned(autoId));

      LctkArchiveEngine.VerifySummary vs = engine.verifyAll();
      assertEquals(2, vs.totalFiles());
      assertEquals(2, vs.validFiles());
      assertEquals(0, vs.corruptFiles());

      LctkArchiveEngine.RetentionReport rep =
          engine.enforceRetentionAndCap(nowMs, 7, 90, 16L * 1024 * 1024);
      assertEquals(1, rep.expiredDeleted());
      assertEquals(0, rep.capEvicted());

      List<LctkArchiveEngine.ClipMetadata> remaining = engine.listClips();
      assertEquals(1, remaining.size());
      assertEquals(pinnedId, remaining.get(0).clipId());
      assertEquals(LctkFormat.WorldMode.BAKED_SELF_CONTAINED, remaining.get(0).worldMode());

      try (LctkClipReader reader = engine.openClip(pinnedId)) {
        assertTrue(reader.verifyAll().valid());
        assertArrayEquals(lcpSlab, reader.bakedLcpSlabBytes());
      }

      // Corrupt file is isolated in verifyAll() fail-closed (S-004).
      Files.write(tempDir.resolve("clips").resolve("corrupt.lctk"), new byte[64]);
      LctkArchiveEngine.VerifySummary vsAfter = engine.verifyAll();
      assertEquals(2, vsAfter.totalFiles());
      assertEquals(1, vsAfter.validFiles());
      assertEquals(1, vsAfter.corruptFiles());
      assertEquals(List.of("corrupt.lctk"), vsAfter.corruptFileNames());
    }
  }
}
