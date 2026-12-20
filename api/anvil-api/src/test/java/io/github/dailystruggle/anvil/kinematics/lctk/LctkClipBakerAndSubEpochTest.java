package io.github.dailystruggle.anvil.kinematics.lctk;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.dailystruggle.anvil.kinematics.KinematicFrameCursor;
import io.github.dailystruggle.anvil.substrate.LeafSubstrateFormat;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Gate 1 tests for verbatim zero-copy {@code bake-on-pin} ({@link LctkClipBaker},
 * {@code goldleaf-ADR-057} {@code LCTK-04}, {@code REQ-GL-STOR-012}).
 */
final class LctkClipBakerAndSubEpochTest {

  @TempDir Path tempDir;

  @Test
  void bakeOnPinTransfersGopsAndLcpLcauVerbatimAndRejectsForbiddenSolidMagic() throws Exception {
    assertThrows(IllegalArgumentException.class, () -> LctkClipBaker.validateBakeChunkRadius(0));
    assertThrows(IllegalArgumentException.class, () -> LctkClipBaker.validateBakeChunkRadius(9));
    LctkClipBaker.validateBakeChunkRadius(3);

    Path linkedPath = tempDir.resolve("linked.lctk");
    Path bakedPath = tempDir.resolve("baked.lctk");

    List<LctkOffHeapGopView.ActorTickInput> ticks = new ArrayList<>();
    for (int i = 0; i < 32; i++) {
      ticks.add(
          new LctkOffHeapGopView.ActorTickInput(
              i * 50_000_000L, 0, 0, i, 64.0, -i, 90.0f, 0.0f, i, 0, 0, 0L, (byte) 0, 0L));
    }
    ByteBuffer gop0 =
        LctkOffHeapGopView.encodeGopDirect(
            0,
            500L,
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

    try (LctkClipWriter writer =
        LctkClipWriter.create(
            linkedPath,
            UUID.randomUUID(),
            2,
            5L,
            10_000L,
            LctkFormat.FidelityMode.LOSSLESS_FORENSIC,
            32,
            LctkFormat.trackBit(LctkFormat.TRACK_POSE_3D),
            List.of(
                new LctkClipWriter.ActorManifestEntry(
                    1, UUID.randomUUID(), 0, "Steve", 770, 0, 0.15f)),
            new LctkClipWriter.WorldLinkDescriptor(
                "minecraft:overworld", -1, -1, 1, 1, 42L, 500L, 531L, 0L, 10L),
            null)) {
      writer.appendGop(gop0);
      writer.finish(11_600L, false);
    }

    // Reject Zstd-prefixed payloads fail-closed (LCTK-01, S-004).
    byte[] forbiddenZstd = new byte[] {0x28, (byte) 0xB5, 0x2F, (byte) 0xFD, 0, 0, 0, 0};
    assertThrows(
        IllegalArgumentException.class,
        () -> LctkClipBaker.bakeToFile(linkedPath, bakedPath, forbiddenZstd, new byte[0], false));

    // Verbatim LCPB + LCAU payloads round-trip byte-for-byte.
    byte[] lcpSlab = new byte[16];
    LctkFormat.wrapLe(lcpSlab).putInt(0, LeafSubstrateFormat.MAGIC_LCP_SLAB);
    lcpSlab[8] = 0x5A;
    byte[] lcauBlock = new byte[16];
    LctkFormat.wrapLe(lcauBlock).putInt(0, LeafSubstrateFormat.MAGIC_LCAU);
    lcauBlock[12] = 0x3C;

    int copied = LctkClipBaker.bakeToFile(linkedPath, bakedPath, lcpSlab, lcauBlock, false);
    assertEquals(1, copied);

    try (LctkClipReader reader = LctkClipReader.open(bakedPath)) {
      assertTrue(reader.verifyAll().valid());
      assertEquals(LctkFormat.WorldMode.BAKED_SELF_CONTAINED, reader.header().worldMode());
      assertArrayEquals(lcpSlab, reader.bakedLcpSlabBytes());
      assertArrayEquals(lcauBlock, reader.bakedLcauBlockBytes());
      LctkOffHeapGopView gop = reader.openGop(0);
      KinematicFrameCursor c = new KinematicFrameCursor();
      gop.readActorFrameAt(0, 17, c);
      assertEquals(17.0, c.x);
      assertEquals(-17.0, c.z);
    }
  }
}
