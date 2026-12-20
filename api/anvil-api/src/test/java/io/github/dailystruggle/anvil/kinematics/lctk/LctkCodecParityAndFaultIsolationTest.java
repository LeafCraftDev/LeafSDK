package io.github.dailystruggle.anvil.kinematics.lctk;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.kinematics.CombatExchange80B;
import io.github.dailystruggle.anvil.kinematics.CombatExchangeCursor;
import io.github.dailystruggle.anvil.kinematics.KinematicFrame80B;
import io.github.dailystruggle.anvil.kinematics.KinematicFrameCursor;
import io.github.dailystruggle.anvil.substrate.LeafSubstrateFormat;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 codec parity, zero-Zstd, {@code SEC-DED} repair, and single-GOP fault-isolation tests
 * for {@code LCTK-ICD-1.0} ({@code goldleaf-ADR-057} {@code LCTK-01}, {@code LCTK-02},
 * {@code REQ-GL-STOR-012}).
 */
final class LctkCodecParityAndFaultIsolationTest {

  @TempDir Path tempDir;

  @Test
  void losslessForensicRoundTripBitExactZeroSolidMagicAndAllSparseTracks() throws Exception {
    assertNotEquals(LeafSubstrateFormat.MAGIC_LCAM, LctkFormat.MAGIC_LCAC);
    assertThrows(IllegalArgumentException.class, () -> LctkFormat.validateGopTicks(16));

    Path clipPath = tempDir.resolve("forensic.lctk");
    UUID clipId = UUID.randomUUID();
    UUID actorUuid = UUID.randomUUID();

    // Build 64 ticks with exact IEEE-754 non-Q12 coordinates on odd ticks and exact Q12 on even.
    List<LctkOffHeapGopView.ActorTickInput> ticks = new ArrayList<>();
    for (int i = 0; i < 64; i++) {
      double x = 1000.0 + i * 0.25 + ((i & 1) == 1 ? 1e-7 : 0.0);
      double y = 64.0 + (i % 4) * 0.125;
      double z = -500.0 - i * 0.5;
      ticks.add(
          new LctkOffHeapGopView.ActorTickInput(
              1_000_000_000L + i * 50_000_000L,
              KinematicFrame80B.ACTOR_KIND_PLAYER,
              i == 0 ? KinematicFrame80B.FLAG_TELEPORT_ACK : 0,
              x,
              y,
              z,
              45.0f + i * 0.15f,
              -10.0f + i * 0.15f,
              100 + i,
              25_000,
              512,
              0x100L + (i / 8),
              (byte) (i - 32),
              0x200L));
    }

    // Build a verbatim CombatExchange80B struct.
    byte[] combatBytes = new byte[CombatExchange80B.BYTES];
    CombatExchange80B.writeTo(
        ByteBuffer.wrap(combatBytes).order(ByteOrder.LITTLE_ENDIAN),
        0,
        1_250_000_000L,
        1005L,
        1,
        2,
        4096,
        65 * 4096,
        -4096,
        999L,
        90.0f,
        0.0f,
        8192,
        0,
        0,
        1228,
        7372,
        255,
        10_000,
        500,
        40_000,
        CombatExchange80B.FLAG_CRIT,
        105,
        (short) 100,
        (short) 200,
        (short) -100,
        CombatExchange80B.PROJECTILE_MELEE_NONE);

    byte[] extPayload = new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 9};
    ByteBuffer gop0 =
        LctkOffHeapGopView.encodeGopDirect(
            0,
            1000L,
            64,
            LctkFormat.FidelityMode.LOSSLESS_FORENSIC,
            1000.0,
            64.0,
            -500.0,
            List.of(new LctkOffHeapGopView.ActorGopInput(1, 0.15f, ticks)),
            List.of(new LctkOffHeapGopView.CombatEventInput(5, combatBytes)),
            List.of(new LctkOffHeapGopView.WorldDeltaRecord(7, 1005, 65, -502, 0, 1, 3)),
            List.of(new LctkOffHeapGopView.AnnotationMarkerRecord(10, 2, 1, 42)),
            List.of(new LctkOffHeapGopView.ExtensionTrackRecord(0x15, extPayload)));

    LctkClipWriter.WorldLinkDescriptor worldLink =
        new LctkClipWriter.WorldLinkDescriptor(
            "minecraft:overworld", -2, -2, 2, 2, 77L, 1000L, 1063L, 10L, 20L);
    try (LctkClipWriter writer =
        LctkClipWriter.create(
            clipPath,
            clipId,
            1,
            99L,
            1_700_000_000_000L,
            LctkFormat.FidelityMode.LOSSLESS_FORENSIC,
            64,
            LctkFormat.trackBit(LctkFormat.TRACK_POSE_3D)
                | LctkFormat.trackBit(LctkFormat.TRACK_POSE_EXACT_RESIDUAL),
            List.of(
                new LctkClipWriter.ActorManifestEntry(
                    1, actorUuid, KinematicFrame80B.ACTOR_KIND_PLAYER, "Alice", 770, 0, 0.15f)),
            worldLink,
            null)) {
      writer.appendGop(gop0);
      writer.addChapterMarker(new LctkClipWriter.ChapterMarker(1010L, 0, 2, 1, 42));
      writer.finish(1_700_000_003_200L, false);
    }

    // Verify zero Zstd/Zlib/LZ4 solid compression magic bytes in container header/file.
    byte[] fileBytes = Files.readAllBytes(clipPath);
    assertFalse(LeafSubstrateFormat.containsForbiddenSolidStreamMagic(fileBytes, 0, fileBytes.length));

    try (LctkClipReader reader = LctkClipReader.open(clipPath)) {
      LctkClipReader.VerifyReport report = reader.verifyAll();
      assertTrue(report.valid());
      assertEquals(1, report.healthyGops());
      assertEquals(clipId, reader.header().clipId());
      assertEquals(LctkFormat.FidelityMode.LOSSLESS_FORENSIC, reader.header().fidelityMode());
      assertEquals(LctkFormat.WorldMode.LINKED, reader.header().worldMode());

      LctkOffHeapGopView view = reader.openGop(0);
      assertEquals(1, view.actorSlotId(0));
      KinematicFrameCursor c = new KinematicFrameCursor();
      for (int i = 0; i < 64; i++) {
        view.readActorFrameAt(0, i, c);
        LctkOffHeapGopView.ActorTickInput exp = ticks.get(i);
        assertEquals(1000L + i, c.serverTick);
        assertEquals(exp.arrivalNanoTime(), c.arrivalNanoTime);
        assertEquals(Double.doubleToRawLongBits(exp.x()), Double.doubleToRawLongBits(c.x));
        assertEquals(Double.doubleToRawLongBits(exp.y()), Double.doubleToRawLongBits(c.y));
        assertEquals(Double.doubleToRawLongBits(exp.z()), Double.doubleToRawLongBits(c.z));
        assertEquals(Float.floatToRawIntBits(exp.yaw()), Float.floatToRawIntBits(c.yaw));
        assertEquals(Float.floatToRawIntBits(exp.pitch()), Float.floatToRawIntBits(c.pitch));
        assertEquals(exp.ackedTransactionSeq(), c.ackedTransactionSeq);
        assertEquals(exp.inputAndPoseMask56(), c.inputAndPoseMask56);
        assertEquals(exp.headYawDelta8(), c.headYawDelta8);
      }

      // Verify verbatim CombatExchange80B, inline world deltas, annotations, and extension track.
      assertEquals(1, view.combatEventCount());
      CombatExchangeCursor cc = new CombatExchangeCursor();
      assertEquals(5, view.readCombatEvent(0, cc));
      assertEquals(1005L, cc.serverTick);
      assertEquals(CombatExchange80B.FLAG_CRIT, cc.combatFlags);

      AtomicInteger deltaCount = new AtomicInteger();
      assertEquals(
          1,
          view.forEachWorldDelta(
              (t, x, y, z, o, n, fl) -> {
                assertEquals(7, t);
                assertEquals(1005, x);
                assertEquals(1, n);
                deltaCount.incrementAndGet();
              }));
      assertEquals(1, deltaCount.get());

      AtomicInteger annotCount = new AtomicInteger();
      assertEquals(
          1,
          view.forEachAnnotation(
              (t, kind, slot, tag) -> {
                assertEquals(10, t);
                assertEquals(42, tag);
                annotCount.incrementAndGet();
              }));
      assertEquals(1, annotCount.get());

      ByteBuffer extBuf = view.readExtensionTrack(0x15);
      assertNotNull(extBuf);
      byte[] gotExt = new byte[extBuf.remaining()];
      extBuf.get(gotExt);
      assertArrayEquals(extPayload, gotExt);
      assertNull(view.readExtensionTrack(0x70));
    }
  }

  @Test
  void secDedRepairsSingleBitHeaderAndDirFlipsMirrorFailoverAndSingleGopQuarantine()
      throws Exception {
    Path clipPath = tempDir.resolve("fault.lctk");
    List<LctkOffHeapGopView.ActorTickInput> ticks = new ArrayList<>();
    for (int i = 0; i < 32; i++) {
      ticks.add(
          new LctkOffHeapGopView.ActorTickInput(
              i * 50_000_000L, 0, 0, i * 0.5, 64.0, 0.0, 0f, 0f, i, 0, 0, 0L, (byte) 0, 0L));
    }
    ByteBuffer gop0 =
        LctkOffHeapGopView.encodeGopDirect(
            0,
            0L,
            32,
            LctkFormat.FidelityMode.QUANTIZED_REPLAY,
            0.0,
            64.0,
            0.0,
            List.of(new LctkOffHeapGopView.ActorGopInput(1, 0.15f, ticks)),
            List.of(),
            List.of(),
            List.of(),
            List.of());
    ByteBuffer gop1 =
        LctkOffHeapGopView.encodeGopDirect(
            1,
            32L,
            32,
            LctkFormat.FidelityMode.QUANTIZED_REPLAY,
            0.0,
            64.0,
            0.0,
            List.of(new LctkOffHeapGopView.ActorGopInput(1, 0.15f, ticks)),
            List.of(),
            List.of(),
            List.of(),
            List.of());

    try (LctkClipWriter writer =
        LctkClipWriter.create(
            clipPath,
            UUID.randomUUID(),
            1,
            1L,
            1000L,
            LctkFormat.FidelityMode.QUANTIZED_REPLAY,
            32,
            LctkFormat.trackBit(LctkFormat.TRACK_POSE_3D),
            List.of(
                new LctkClipWriter.ActorManifestEntry(
                    1, UUID.randomUUID(), 0, "Bob", 770, 0, 0.15f)),
            new LctkClipWriter.WorldLinkDescriptor(
                "minecraft:overworld", 0, 0, 0, 0, 1L, 0L, 63L, 0L, 0L),
            null)) {
      writer.appendGop(gop0);
      writer.appendGop(gop1);
      writer.finish(2000L, false);
    }

    long gop0Offset;
    long dirPrimaryOffset;
    try (LctkClipReader clean = LctkClipReader.open(clipPath)) {
      gop0Offset = clean.gopDirectory().get(0).byteOffset();
      dirPrimaryOffset = clean.header().dirPrimaryOffset();
    }

    // 1. Inject 1-bit flip in header (offset 40) + multi-bit flip in primary directory + multi-bit
    // corruption inside GOP 0 payload. Header heals via SEC-DED, directory fails over to mirror,
    // GOP 0 quarantines while GOP 1 remains healthy!
    byte[] bytes = Files.readAllBytes(clipPath);
    bytes[40] ^= 0x04; // 1-bit flip in header startWallMs word -> SEC-DED repairs!
    bytes[(int) dirPrimaryOffset + 16] ^= (byte) 0xFF; // multi-bit fault in primary LCDI -> mirror!
    bytes[(int) gop0Offset + 48] ^= (byte) 0xAA; // payload fault in GOP 0 -> quarantined!
    Files.write(clipPath, bytes);

    try (LctkClipReader damaged = LctkClipReader.open(clipPath)) {
      assertEquals(1, damaged.headerSecDedRepairs());
      assertTrue(damaged.usedMirrorDirectory());
      assertNull(damaged.tryOpenGop(0));
      assertNotNull(damaged.tryOpenGop(1));

      LctkClipReader.VerifyReport report = damaged.verifyAll();
      assertFalse(report.valid());
      assertEquals(1, report.healthyGops());
      assertEquals(List.of(0), report.corruptGopIndices());
    }
  }
}
