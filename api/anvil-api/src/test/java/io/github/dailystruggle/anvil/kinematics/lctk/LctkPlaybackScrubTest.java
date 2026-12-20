package io.github.dailystruggle.anvil.kinematics.lctk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.kinematics.KinematicFrameCursor;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 forward, reverse, and random {@code O(1)} scrubbing tests for {@link LctkPlaybackCursor}
 * ({@code goldleaf-ADR-057} {@code LCTK-02}, {@code REQ-GL-STOR-012}).
 */
final class LctkPlaybackScrubTest {

  @TempDir Path tempDir;

  @Test
  void playbackCursorScrubsForwardBackwardAndRandomAcrossMultipleGops() throws Exception {
    Path clipPath = tempDir.resolve("scrub.lctk");
    try (LctkClipWriter writer =
        LctkClipWriter.create(
            clipPath,
            UUID.randomUUID(),
            1,
            1L,
            1000L,
            LctkFormat.FidelityMode.LOSSLESS_FORENSIC,
            32,
            LctkFormat.trackBit(LctkFormat.TRACK_POSE_3D),
            List.of(
                new LctkClipWriter.ActorManifestEntry(
                    1, UUID.randomUUID(), 0, "Runner", 770, 0, 0.15f)),
            new LctkClipWriter.WorldLinkDescriptor(
                "minecraft:overworld", 0, 0, 1, 1, 1L, 0L, 95L, 0L, 0L),
            null)) {
      for (int g = 0; g < 3; g++) {
        long startTick = g * 32L;
        List<LctkOffHeapGopView.ActorTickInput> ticks = new ArrayList<>();
        for (int t = 0; t < 32; t++) {
          long globalTick = startTick + t;
          ticks.add(
              new LctkOffHeapGopView.ActorTickInput(
                  globalTick * 50_000_000L,
                  0,
                  0,
                  globalTick * 1.5,
                  64.0,
                  -globalTick * 0.5,
                  0f,
                  0f,
                  (int) globalTick,
                  0,
                  0,
                  0L,
                  (byte) 0,
                  0L));
        }
        ByteBuffer gop =
            LctkOffHeapGopView.encodeGopDirect(
                g,
                startTick,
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
        writer.appendGop(gop);
      }
      writer.finish(5800L, false);
    }

    try (LctkClipReader reader = LctkClipReader.open(clipPath)) {
      LctkPlaybackCursor cursor = new LctkPlaybackCursor(reader);
      KinematicFrameCursor frame = new KinematicFrameCursor();

      // Random jump to GOP 2 (tick 75).
      assertTrue(cursor.seekTick(75L));
      assertEquals(2, cursor.currentGopIndex());
      cursor.readActorFrame(0, frame);
      assertEquals(75L, frame.serverTick);
      assertEquals(75 * 1.5, frame.x);

      // Step backward across GOP boundary (64 -> 63).
      assertTrue(cursor.seekTick(64L));
      assertEquals(2, cursor.currentGopIndex());
      assertTrue(cursor.stepBackward());
      assertEquals(63L, cursor.currentTick());
      assertEquals(1, cursor.currentGopIndex());
      cursor.readActorFrame(0, frame);
      assertEquals(63 * 1.5, frame.x);

      // Step forward back into GOP 2 (63 -> 64).
      assertTrue(cursor.stepForward());
      assertEquals(64L, cursor.currentTick());
      assertEquals(2, cursor.currentGopIndex());

      // Out-of-bounds seeks return false cleanly.
      assertFalse(cursor.seekTick(-1L));
      assertFalse(cursor.seekTick(96L));
    }
  }
}
