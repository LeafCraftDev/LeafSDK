package io.github.dailystruggle.anvil.pitr;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.ContainerPolicy;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Random;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 verification suite for {@code goldleaf-ADR-054} ({@code REQ-GL-STOR-010}):
 * Hot -&gt; Warm -&gt; Cold retention rollover, pinned boundary-epoch preservation, and
 * mark-and-sweep atomic sibling segment compaction reclaiming dead pool bytes while preserving
 * {@code L_inf = 0} checkout parity.
 */
@DisplayName("goldleaf-ADR-054 - Tiered rolling compaction & mark-and-sweep segment reclamation")
class LcpTieredCompactionTest {

  @Test
  void tieredRetentionRolloverAndMarkAndSweepReclaimDeadSlabs(@TempDir Path dir) throws IOException {
    PitrConfig cfg =
        new PitrConfig(
            300, // hot interval 5m
            1, // hot retention 1h
            60, // warm interval 60m
            2, // warm retention 2d
            7, // cold retention 7d
            1, // max archive 1 GB
            64, // max write 64 MB/s
            256, // flush batch 256 KiB
            16, // segment max 16 MiB
            0.25, // compact dead ratio 25%
            ContainerPolicy.QUARANTINE_DIFF);

    long dayMs = 86_400_000L;
    long hourMs = 3_600_000L;
    long nowMs = 30L * dayMs;
    Random rng = new Random(77L);

    int[][] pinnedSnapshot = null;
    int[][] latestSnapshot = null;

    try (LcpArchiveEngine engine = LcpArchiveEngine.openWritable(dir, cfg)) {
      // 1. Expired epoch (10 days old, beyond 7d cold) - epoch 1
      engine
          .beginEpoch(nowMs - 10L * dayMs, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, randomChunk(rng))
          .commit();

      // 2. Cold-window epochs (4 days old, 2 in same day bucket -> 1 kept as COLD, 1 pruned) - epochs 2, 3
      engine
          .beginEpoch(nowMs - 4L * dayMs, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, randomChunk(rng))
          .commit();
      engine
          .beginEpoch(nowMs - 4L * dayMs + 2L * hourMs, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, randomChunk(rng))
          .commit();

      // 3. Pinned old epoch (12 days old, normally expired, MUST survive because pinned) - epoch 4
      pinnedSnapshot = randomChunk(rng);
      engine
          .beginEpoch(nowMs - 12L * dayMs, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, pinnedSnapshot)
          .commit();

      // 4. Warm-window epochs (10 hours old, 4 in same 60m bucket -> 1 promoted WARM, 3 pruned) - epochs 5..8
      long warmBase = nowMs - 10L * hourMs;
      for (int i = 0; i < 4; i++) {
        engine
            .beginEpoch(warmBase + i * 600_000L, EpochTier.HOT)
            .putChunkVoxels("minecraft:overworld", 0, 0, randomChunk(rng))
            .commit();
      }

      // 5. Hot-window epoch (5 minutes old, newest) - epoch 9
      latestSnapshot = randomChunk(rng);
      engine
          .beginEpoch(nowMs - 300_000L, EpochTier.HOT)
          .putChunkVoxels("minecraft:overworld", 0, 0, latestSnapshot)
          .commit();

      LcpCompactor.CompactionReport report = engine.compact(nowMs, Set.of(4L));
      assertTrue(report.epochsPruned() >= 4, "Expected expired + intermediate epochs pruned");
      assertEquals(1, report.epochsPromotedWarm());
      assertEquals(1, report.epochsPromotedCold());
      assertTrue(report.segmentsRewritten() >= 1, "Expected segment mark-and-sweep rewrite");
      assertTrue(
          report.bytesAfter() < report.bytesBefore(),
          "Compacted pool should shrink: before=" + report.bytesBefore() + " after=" + report.bytesAfter());

      // Verify pinned epoch 4 and newest epoch 9 survived with L_inf = 0 parity.
      assertTrue(engine.listEpochIds().contains(4L));
      assertTrue(engine.listEpochIds().contains(9L));
      int[][] outPinned = engine.checkoutChunkVoxels("minecraft:overworld", 0, 0, 4L);
      int[][] outLatest = engine.checkoutChunkVoxels("minecraft:overworld", 0, 0, 9L);
      for (int s = 0; s < latestSnapshot.length; s++) {
        assertArrayEquals(pinnedSnapshot[s], outPinned[s]);
        assertArrayEquals(latestSnapshot[s], outLatest[s]);
      }
      assertTrue(engine.verify().healthy());
    }
  }

  private static int[][] randomChunk(Random rng) {
    int[][] sections = new int[4][4096];
    for (int s = 0; s < 4; s++) {
      if (s == 1) {
        for (int i = 0; i < 4096; i++) {
          sections[s][i] = rng.nextInt(15) + 1;
        }
      } else {
        Arrays.fill(sections[s], s == 0 ? 8 : 0);
      }
    }
    return sections;
  }
}
