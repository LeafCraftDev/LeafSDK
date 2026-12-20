package io.github.dailystruggle.anvil.kinematics;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Gate 1 tests for {@link ActorHitboxRing}, {@link CombatExchange80B}, and
 * {@link CombatExchangeRing} ({@code goldleaf-ADR-056} {@code KTELEM-03}, {@code REQ-GL-OPS-010}).
 */
final class ActorHitboxAndCombatRingTest {

  @Test
  void hitboxRingInterpolatesClampsTo200MsExpiresBeyond350MsAndPurgesOnSetback() {
    assertThrows(IllegalArgumentException.class, () -> new ActorHitboxRing(-1));
    assertThrows(IllegalArgumentException.class, () -> new ActorHitboxRing(201));

    ActorHitboxRing ring = new ActorHitboxRing(200);
    long t0 = 1_000_000_000L;
    ring.record(t0, 0.0, 64.0, 0.0, 0.6, 65.8, 0.6);
    ring.record(t0 + 100_000_000L, 1.0, 64.0, 0.0, 1.6, 65.8, 0.6);
    ring.record(t0 + 200_000_000L, 2.0, 64.0, 0.0, 2.6, 65.8, 0.6);

    RewoundAabbCursor out = new RewoundAabbCursor();
    // Query midpoint at +150ms (50ms rewind from +200ms).
    assertTrue(ring.queryRewound(t0 + 200_000_000L, t0 + 150_000_000L, 200, out));
    assertTrue(out.interpolated);
    assertEquals(1.5, out.minX, 1e-9);
    assertEquals(2.1, out.maxX, 1e-9);
    assertEquals(50_000L, out.appliedRewindMicros);

    // Requesting 300ms rewind clamps to 200ms.
    assertTrue(ring.queryRewound(t0 + 200_000_000L, t0 - 100_000_000L, 300, out));
    assertEquals(0.0, out.minX, 1e-9);
    assertEquals(200_000L, out.appliedRewindMicros);

    // Samples older than 350ms are rejected.
    assertFalse(ring.queryRewound(t0 + 600_000_000L, t0 + 500_000_000L, 200, out));

    // Setback/teleport purge immediately invalidates all prior samples (S-001).
    long genBefore = ring.purgeGeneration();
    ring.purge();
    assertEquals(genBefore + 1L, ring.purgeGeneration());
    assertEquals(0, ring.sampleCount());
    assertFalse(ring.queryRewound(t0 + 200_000_000L, t0 + 150_000_000L, 200, out));

    // Single-sample non-interpolated fallback and wraparound past 16 samples.
    ring.record(t0, 1.0, 64.0, 2.0, 1.6, 65.8, 2.6);
    assertTrue(ring.queryRewound(t0 + 50_000_000L, t0 + 25_000_000L, 200, out));
    assertFalse(out.interpolated);
    assertEquals(1.3, out.centerX(), 1e-9);
    assertEquals(64.9, out.centerY(), 1e-9);
    assertEquals(2.3, out.centerZ(), 1e-9);
    assertEquals(0.3, out.halfWidth(), 1e-9);
    assertEquals(1.8, out.height(), 1e-9);
    out.reset();
    for (int i = 0; i < 20; i++) {
      ring.record(t0 + (i + 1) * 10_000_000L, i, 64.0, 0.0, i + 0.6, 65.8, 0.6);
    }
    assertEquals(ActorHitboxRing.CAPACITY, ring.sampleCount());
    assertEquals(200, ring.configuredMaxRewindMs());
  }

  @Test
  void combatExchangeRaySlabAndRingEdgeCases() {
    // Eye inside box -> 0 distance; zero-distance angular miss -> 0.
    assertEquals(
        0,
        CombatExchange80B.computeRayToAabbEntryDistQ12(
            0.0, 65.0, 0.0, 0.0f, 0.0f, -1.0, 64.0, -1.0, 1.0, 66.0, 1.0));
    assertEquals(
        0,
        CombatExchange80B.computeAngularMissMilliDeg(
            0.0, 65.0, 0.0, 0.0f, 0.0f, 0.0, 65.0, 0.0));

    // Axis-aligned rays outside X/Y/Z slabs -> RAY_MISS_SENTINEL.
    assertEquals(
        CombatExchange80B.RAY_MISS_SENTINEL,
        CombatExchange80B.computeRayToAabbEntryDistQ12(
            5.0, 65.0, 0.0, 0.0f, 0.0f, -1.0, 64.0, 2.0, 1.0, 66.0, 4.0));
    assertEquals(
        CombatExchange80B.RAY_MISS_SENTINEL,
        CombatExchange80B.computeRayToAabbEntryDistQ12(
            0.0, 70.0, 0.0, 0.0f, 0.0f, -1.0, 64.0, 2.0, 1.0, 66.0, 4.0));
    // Straight down (pitch=90 -> dirX=0, dirZ=0) hitting vs missing Z slab.
    assertEquals(
        2 * 4096,
        CombatExchange80B.computeRayToAabbEntryDistQ12(
            0.0, 68.0, 0.0, 0.0f, 90.0f, -1.0, 64.0, -1.0, 1.0, 66.0, 1.0));
    assertEquals(
        CombatExchange80B.RAY_MISS_SENTINEL,
        CombatExchange80B.computeRayToAabbEntryDistQ12(
            0.0, 68.0, 5.0, 0.0f, 90.0f, -1.0, 64.0, -1.0, 1.0, 66.0, 1.0));
    // Diagonal ray in negative X/Y/Z hitting box (exercises t1 > t2 swaps on all 3 axes).
    int diagHit =
        CombatExchange80B.computeRayToAabbEntryDistQ12(
            5.0, 69.0, 5.0, 135.0f, 35.0f, -1.0, 63.0, -1.0, 1.0, 66.0, 1.0);
    assertTrue(diagHit > 0 && diagHit < CombatExchange80B.RAY_MISS_SENTINEL);

    try (KinematicSlabPool pool = KinematicSlabPool.ofMaxMegabytes(4);
        CombatExchangeRing ring = new CombatExchangeRing(pool, 64)) {
      CombatExchangeCursor c = new CombatExchangeCursor();
      c.reset();
      assertTrue(c.isRayMiss());
      assertFalse(ring.readLatest(c));
      assertEquals(0, ring.tryReadSequence(-1L, c));
      assertEquals(0, ring.tryReadSequence(0L, c));
      ring.close();
      assertTrue(ring.isClosed());
      assertFalse(ring.readLatest(c));
      assertEquals(0, ring.tryReadSequence(0L, c));
      assertThrows(
          IllegalStateException.class,
          () ->
              ring.append(
                  0L, 0L, 0, 0, 0, 0, 0, 0L, 0f, 0f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (short) 0,
                  (short) 0, (short) 0, 0));
      assertThrows(IllegalArgumentException.class, () -> new CombatExchangeRing(pool, 32));
      assertThrows(IllegalArgumentException.class, () -> new CombatExchangeRing(pool, 100));
    }
    try (KinematicSlabPool tiny = KinematicSlabPool.ofMaxBytes(1024L)) {
      assertThrows(IllegalStateException.class, () -> new CombatExchangeRing(tiny, 64));
    }
  }

  @Test
  void combatExchange80BRoundTripsLongRangeRangedHitBossAabbAnd180DegMiss() {
    try (KinematicSlabPool pool = KinematicSlabPool.ofMaxMegabytes(4);
        CombatExchangeRing ring = new CombatExchangeRing(pool, 64)) {
      long tick = (1L << 38) + 777L; // > 32-bit u40 tick
      int eyeQx = 200_000 * 4096; // large region-seam offset
      int eyeQy = -1024 * 4096;
      int eyeQz = -200_000 * 4096;
      int rangedDx = 150 * 4096; // > 100-block ranged hit
      int bossHalfWidth = (int) Math.round(7.5 * 4096); // oversized boss AABB
      int bossHeight = (int) Math.round(15.0 * 4096);

      // Direct hit ray along +Z (yaw=0, pitch=0) at distance 150 blocks into box [149..151].
      int rayHitQ12 =
          CombatExchange80B.computeRayToAabbEntryDistQ12(
              0.0, 65.0, 0.0, 0.0f, 0.0f, -1.0, 64.0, 149.0, 1.0, 66.0, 151.0);
      assertEquals(149 * 4096, rayHitQ12);

      // Opposite-direction look (yaw=180) -> ray miss sentinel + 180,000 millidegrees miss.
      int rayMiss =
          CombatExchange80B.computeRayToAabbEntryDistQ12(
              0.0, 65.0, 0.0, 180.0f, 0.0f, -1.0, 64.0, 149.0, 1.0, 66.0, 151.0);
      assertEquals(CombatExchange80B.RAY_MISS_SENTINEL, rayMiss);
      int ang180 =
          CombatExchange80B.computeAngularMissMilliDeg(
              0.0, 65.0, 0.0, 180.0f, 0.0f, 0.0, 65.0, 150.0);
      assertEquals(180_000, ang180);

      ring.append(
          555_555_555L,
          tick,
          10,
          20,
          eyeQx,
          eyeQy,
          eyeQz,
          0x12_3456_789AL,
          180.0f,
          0.0f,
          rangedDx,
          -4096,
          0,
          bossHalfWidth,
          bossHeight,
          255,
          rayHitQ12,
          ang180,
          195_000,
          CombatExchange80B.FLAG_RANGED | CombatExchange80B.FLAG_CRIT,
          7777,
          (short) -4000,
          (short) 3200,
          (short) 1600,
          CombatExchange80B.PROJECTILE_ARROW);

      CombatExchangeCursor c = new CombatExchangeCursor();
      assertTrue(ring.readLatest(c));
      assertEquals(tick, c.serverTick);
      assertEquals(10, c.attackerSlotId);
      assertEquals(20, c.victimSlotId);
      assertEquals(eyeQx, c.attackerEyeQx);
      assertEquals(eyeQy, c.attackerEyeQy);
      assertEquals(eyeQz, c.attackerEyeQz);
      assertEquals(0x12_3456_789AL, c.regionMutationSeqLow40);
      assertEquals(rangedDx, c.rewoundCenterDxQ12);
      assertEquals(-4096, c.rewoundCenterDyQ12);
      assertEquals(bossHalfWidth, c.rewoundHalfWidthQ12);
      assertEquals(bossHeight, c.rewoundHeightQ12);
      assertEquals(255, c.attackCooldownScaled);
      assertEquals(rayHitQ12, c.rayEntryDistQ12);
      assertEquals(180_000, c.angularMissMilliDeg);
      assertEquals(195_000, c.rewindAppliedMicros);
      assertEquals(CombatExchange80B.FLAG_RANGED | CombatExchange80B.FLAG_CRIT, c.combatFlags);
      assertEquals(7777, c.kbTransactionSeq);
      assertEquals((short) -4000, c.kbVx);
      assertEquals((short) 3200, c.kbVy);
      assertEquals((short) 1600, c.kbVz);
      assertEquals(CombatExchange80B.PROJECTILE_ARROW, c.rangedProjectileKind);
    }
  }
}
