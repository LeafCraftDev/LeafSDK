package io.github.dailystruggle.anvil.audit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.CaptureMode;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.ConflictPolicy;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauCorruptionException;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.SidecarMode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 unit tests for {@link LcauNativeCodecSpi} dispatch, {@link CausalAstCodec#encodeChunkBlockSoa},
 * {@link LcauArchiveEngine#appendRegionEpochSoa}, fail-closed invalid-input handling, and automatic
 * pure-Java fallback ({@code goldleaf-ADR-028}, {@code goldleaf-ADR-055}, {@code S-004}).
 */
@DisplayName("goldleaf-ADR-028/055 - LcauNativeCodecSpi & zero-boxing SoA parity and fallback")
class LcauNativeCodecSpiTest {

  @AfterEach
  void tearDown() {
    LcauNativeCodecSpi.setTestOverride(null);
  }

  @Test
  void fallbackWhenProviderDeclinesMatchesPureJavaAndSoaAppendMatchesBoxed(@TempDir Path dir)
      throws Exception {
    List<AuditEvent> events = buildSampleEvents(32);

    // Baseline pure Java via boxed appendRegionEpoch.
    AuditConfig cfg =
        new AuditConfig(
            CaptureMode.STRICT,
            false,
            4096,
            1024,
            30,
            SidecarMode.BLOOM_4B,
            ConflictPolicy.PRESERVE_NEWER,
            false);

    byte[] boxedSegBytes;
    byte[] boxedSidecarBytes;
    try (LcauArchiveEngine boxedEng =
        LcauArchiveEngine.openWritable(dir.resolve("boxed"), cfg, null)) {
      LcauArchiveEngine.AppendReport rep =
          boxedEng.appendRegionEpoch("minecraft:overworld", 0, 0, events, 0L, 0L);
      assertEquals(32, rep.eventsInput());
      boxedSegBytes = java.nio.file.Files.readAllBytes(boxedEng.dataSegmentPath(1L));
      boxedSidecarBytes = java.nio.file.Files.readAllBytes(boxedEng.sidecarPath(1L));
    }

    AtomicInteger calls = new AtomicInteger();
    LcauNativeCodecSpi.setTestOverride(
        new LcauNativeCodecSpi() {
          @Override
          public boolean isAvailable() {
            return true;
          }

          @Override
          public int encodeChunkBlockSoa(
              int chunkX,
              int chunkZ,
              int eventCount,
              long[] ticks,
              int[] xs,
              int[] ys,
              int[] zs,
              int[] actors,
              byte[] actions,
              int[] oldStates,
              int[] newStates,
              int[] amounts,
              int[] metaIds,
              long[] causeIds,
              byte[] elideOldFlags,
              byte[] elideNewFlags,
              boolean stateLinked,
              long startRootId,
              long endRootId,
              int minSectionY,
              byte[] outBuf,
              int[] outMeta2) {
            calls.incrementAndGet();
            outBuf[0] = (byte) 0xFF;
            return STATUS_FALLBACK;
          }
        });

    try (LcauArchiveEngine soaEng =
        LcauArchiveEngine.openWritable(dir.resolve("soa"), cfg, null)) {
      int n = events.size();
      long[] ticks = new long[n];
      int[] xs = new int[n];
      int[] ys = new int[n];
      int[] zs = new int[n];
      int[] actors = new int[n];
      byte[] actions = new byte[n];
      int[] oldStates = new int[n];
      int[] newStates = new int[n];
      int[] amounts = new int[n];
      int[] metaIds = new int[n];
      long[] causeIds = new long[n];
      for (int i = 0; i < n; i++) {
        AuditEvent e = events.get(i);
        ticks[i] = e.tick();
        xs[i] = e.x();
        ys[i] = e.y();
        zs[i] = e.z();
        actors[i] = e.actorId();
        actions[i] = (byte) e.action();
        oldStates[i] = e.oldState();
        newStates[i] = e.newState();
        amounts[i] = e.amount();
        metaIds[i] = soaEng.metaPool().intern(e.metaBytes());
        causeIds[i] = e.rootCauseId();
      }
      LcauArchiveEngine.AppendReport rep =
          soaEng.appendRegionEpochSoa(
              "minecraft:overworld",
              0,
              0,
              n,
              ticks,
              xs,
              ys,
              zs,
              actors,
              actions,
              oldStates,
              newStates,
              amounts,
              metaIds,
              causeIds,
              0L,
              0L);
      assertEquals(32, rep.eventsInput());
      assertTrue(calls.get() >= 1, "Provider should have been invoked for chunk > 8 events");
      byte[] soaSegBytes = java.nio.file.Files.readAllBytes(soaEng.dataSegmentPath(1L));
      byte[] soaSidecarBytes = java.nio.file.Files.readAllBytes(soaEng.sidecarPath(1L));
      assertArrayEquals(boxedSegBytes, soaSegBytes, "SoA .lcau segment must be byte-identical");
      assertArrayEquals(
          boxedSidecarBytes, soaSidecarBytes, "SoA .lcax sidecar must be byte-identical");
      assertEquals(events, soaEng.readAllEvents());
    }
  }

  @Test
  void invalidInputFromProviderFailsClosedAndSuccessShortCircuitsJava(@TempDir Path dir)
      throws Exception {
    LcauMetaPool pool = new LcauMetaPool(dir);
    List<AuditEvent> events = buildSampleEvents(16);
    CausalAstCodec.EncodedChunkBlock baseline =
        CausalAstCodec.encodeChunkBlock(
            "minecraft:overworld", 0, 0, events, CaptureMode.STRICT, pool, null);

    // 1. STATUS_INVALID_INPUT must fail closed with LcauCorruptionException (S-004).
    LcauNativeCodecSpi.setTestOverride(
        new LcauNativeCodecSpi() {
          @Override
          public boolean isAvailable() {
            return true;
          }

          @Override
          public int encodeChunkBlockSoa(
              int chunkX,
              int chunkZ,
              int eventCount,
              long[] ticks,
              int[] xs,
              int[] ys,
              int[] zs,
              int[] actors,
              byte[] actions,
              int[] oldStates,
              int[] newStates,
              int[] amounts,
              int[] metaIds,
              long[] causeIds,
              byte[] elideOldFlags,
              byte[] elideNewFlags,
              boolean stateLinked,
              long startRootId,
              long endRootId,
              int minSectionY,
              byte[] outBuf,
              int[] outMeta2) {
            return STATUS_INVALID_INPUT;
          }
        });
    assertThrows(
        LcauCorruptionException.class,
        () ->
            CausalAstCodec.encodeChunkBlock(
                "minecraft:overworld", 0, 0, events, CaptureMode.STRICT, pool, null));

    // 2. STATUS_OK returns provider bytes directly.
    AtomicInteger okCalls = new AtomicInteger();
    LcauNativeCodecSpi.setTestOverride(
        new LcauNativeCodecSpi() {
          @Override
          public boolean isAvailable() {
            return true;
          }

          @Override
          public int encodeChunkBlockSoa(
              int chunkX,
              int chunkZ,
              int eventCount,
              long[] ticks,
              int[] xs,
              int[] ys,
              int[] zs,
              int[] actors,
              byte[] actions,
              int[] oldStates,
              int[] newStates,
              int[] amounts,
              int[] metaIds,
              long[] causeIds,
              byte[] elideOldFlags,
              byte[] elideNewFlags,
              boolean stateLinked,
              long startRootId,
              long endRootId,
              int minSectionY,
              byte[] outBuf,
              int[] outMeta2) {
            okCalls.incrementAndGet();
            System.arraycopy(baseline.bytes(), 0, outBuf, 0, baseline.bytes().length);
            outMeta2[0] = baseline.bytes().length;
            outMeta2[1] = baseline.stats().eventsLifted();
            return STATUS_OK;
          }
        });

    CausalAstCodec.EncodedChunkBlock viaSpi =
        CausalAstCodec.encodeChunkBlock(
            "minecraft:overworld", 0, 0, events, CaptureMode.STRICT, pool, null);
    assertEquals(1, okCalls.get());
    assertArrayEquals(baseline.bytes(), viaSpi.bytes());
    assertEquals(baseline.stats().eventsLifted(), viaSpi.stats().eventsLifted());

    // 3. Unavailable provider returns null from active() and runs pure Java.
    LcauNativeCodecSpi.setTestOverride(
        new LcauNativeCodecSpi() {
          @Override
          public boolean isAvailable() {
            return false;
          }

          @Override
          public int encodeChunkBlockSoa(
              int chunkX,
              int chunkZ,
              int eventCount,
              long[] ticks,
              int[] xs,
              int[] ys,
              int[] zs,
              int[] actors,
              byte[] actions,
              int[] oldStates,
              int[] newStates,
              int[] amounts,
              int[] metaIds,
              long[] causeIds,
              byte[] elideOldFlags,
              byte[] elideNewFlags,
              boolean stateLinked,
              long startRootId,
              long endRootId,
              int minSectionY,
              byte[] outBuf,
              int[] outMeta2) {
            throw new AssertionError("Unavailable provider must not be invoked");
          }
        });
    CausalAstCodec.EncodedChunkBlock fallback =
        CausalAstCodec.encodeChunkBlock(
            "minecraft:overworld", 0, 0, events, CaptureMode.STRICT, pool, null);
    assertArrayEquals(baseline.bytes(), fallback.bytes());
  }

  private static List<AuditEvent> buildSampleEvents(int count) {
    List<AuditEvent> list = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      byte[] meta =
          (i % 7 == 0)
              ? ("{\"sign\":" + (i % 3) + "}").getBytes(StandardCharsets.UTF_8)
              : new byte[0];
      list.add(
          new AuditEvent(
              10_000L + i,
              "minecraft:overworld",
              i & 15,
              64 + (i >>> 4),
              (i * 3) & 15,
              1 + (i % 4),
              LcauArchiveFormat.ACTION_BLOCK_PLACE,
              0,
              1 + (i % 5),
              0,
              meta,
              0L));
    }
    return list;
  }
}
