package io.github.dailystruggle.anvil.kinematics.lctk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import io.github.dailystruggle.anvil.kinematics.KinematicFrameCursor;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Gate 1 tests for {@code TRACK_ROTATION_GCD} and {@code TRACK_POSE_EXACT_RESIDUAL}
 * {@code POPCNT} rank bitmaps ({@code goldleaf-ADR-057} {@code LCTK-01}, {@code REQ-GL-STOR-012}).
 */
final class LctkGcdRotationForensicTest {

  @Test
  void legitimateGcdMouseInputYieldsZeroNonGcdTableWhileInjectedNonGcdPreservesExactFloats() {
    float gcd = 0.125f; // exact binary fraction simulating mouse sensitivity GCD step
    List<LctkOffHeapGopView.ActorTickInput> legit = new ArrayList<>();
    List<LctkOffHeapGopView.ActorTickInput> tampered = new ArrayList<>();
    for (int i = 0; i < 64; i++) {
      float yaw = 10.0f + (i * 3) * gcd;
      float pitch = -20.0f + (i % 5) * gcd;
      legit.add(
          new LctkOffHeapGopView.ActorTickInput(
              i * 50_000_000L, 0, 0, i * 0.25, 64.0, 0.0, yaw, pitch, i, 0, 0, 0L, (byte) 0, 0L));

      // Inject non-GCD fractional rotation at ticks 7 and 42.
      float tYaw = (i == 7 || i == 42) ? (yaw + 0.0137f) : yaw;
      float tPitch = (i == 7 || i == 42) ? (pitch - 0.0073f) : pitch;
      tampered.add(
          new LctkOffHeapGopView.ActorTickInput(
              i * 50_000_000L, 0, 0, i * 0.25, 64.0, 0.0, tYaw, tPitch, i, 0, 0, 0L, (byte) 0, 0L));
    }

    ByteBuffer legitGop =
        LctkOffHeapGopView.encodeGopDirect(
            0,
            0L,
            64,
            LctkFormat.FidelityMode.LOSSLESS_FORENSIC,
            0.0,
            64.0,
            0.0,
            List.of(new LctkOffHeapGopView.ActorGopInput(1, gcd, legit)),
            List.of(),
            List.of(),
            List.of(),
            List.of());
    LctkOffHeapGopView legitView = LctkOffHeapGopView.wrapAndVerify(legitGop);
    assertEquals(0L, legitView.nonGcdRotationMask64(0));
    assertEquals(0L, legitView.posResidualMask64(0));

    ByteBuffer tamperedGop =
        LctkOffHeapGopView.encodeGopDirect(
            0,
            0L,
            64,
            LctkFormat.FidelityMode.LOSSLESS_FORENSIC,
            0.0,
            64.0,
            0.0,
            List.of(new LctkOffHeapGopView.ActorGopInput(1, gcd, tampered)),
            List.of(),
            List.of(),
            List.of(),
            List.of());
    LctkOffHeapGopView tamperedView = LctkOffHeapGopView.wrapAndVerify(tamperedGop);
    long expectedMask = (1L << 7) | (1L << 42);
    assertEquals(expectedMask, tamperedView.nonGcdRotationMask64(0));
    assertNotEquals(0L, tamperedView.nonGcdRotationMask64(0));

    KinematicFrameCursor c = new KinematicFrameCursor();
    for (int i : new int[] {0, 7, 15, 42, 63}) {
      tamperedView.readActorFrameAt(0, i, c);
      LctkOffHeapGopView.ActorTickInput exp = tampered.get(i);
      assertEquals(Float.floatToRawIntBits(exp.yaw()), Float.floatToRawIntBits(c.yaw));
      assertEquals(Float.floatToRawIntBits(exp.pitch()), Float.floatToRawIntBits(c.pitch));
    }
  }
}
