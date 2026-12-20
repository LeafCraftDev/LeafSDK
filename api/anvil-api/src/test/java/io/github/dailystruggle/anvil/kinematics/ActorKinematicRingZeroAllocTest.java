package io.github.dailystruggle.anvil.kinematics;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

/**
 * Gate 1 tests for {@link KinematicSlabPool}, {@link KinematicFrame80B},
 * {@link KinematicFrame64B}, {@link ActorKinematicRing}, and {@link KinematicStreamCursor}
 * ({@code goldleaf-ADR-056} {@code KTELEM-02}, {@code KTELEM-05}, {@code REQ-GL-OPS-010}).
 */
final class ActorKinematicRingZeroAllocTest {

  @Test
  void losslessFrame80BRoundTripsExtremeCoordinatesAndGcdFloatsBitExact() {
    try (KinematicSlabPool pool = KinematicSlabPool.ofMaxMegabytes(4);
        ActorKinematicRing ring = new ActorKinematicRing(pool, 128, true)) {
      long tick = (1L << 35) + 987_654L; // > 32-bit u40 tick
      double x = 29_999_984.123456789;
      double y = -63.9999999991234;
      double z = -29_999_999.876543211;
      float yaw = 179.123456f;
      float pitch = -42.654321f;
      long phys =
          KinematicFrame80B.withImpulseCorrelation(
              0x0000_1234_5678_9ABCL, ImpulseTeleport40B.IMPULSE_KIND_WIND_CHARGE, 0xABC);

      long seq =
          ring.append(
              9_876_543_210L,
              tick,
              42,
              KinematicFrame80B.ACTOR_KIND_PLAYER,
              KinematicFrame80B.FLAG_SETBACK_PURGE | KinematicFrame80B.FLAG_TELEPORT_ACK,
              x,
              y,
              z,
              yaw,
              pitch,
              0x1234_5678,
              45_000,
              1_500,
              0x00AA_BBCC_DDEE_FF11L,
              (byte) -19,
              phys,
              -5000, // saturates to -2048
              2047,
              5000, // saturates to +2047
              0x0ABC_DEF1);

      assertEquals(0L, seq);
      KinematicFrameCursor c = new KinematicFrameCursor();
      assertTrue(ring.readLatest(c));
      assertEquals(0L, c.sequence);
      assertEquals(9_876_543_210L, c.arrivalNanoTime);
      assertEquals(tick, c.serverTick);
      assertEquals(42, c.actorSlotId);
      assertEquals(KinematicFrame80B.ACTOR_KIND_PLAYER, c.actorKind);
      assertTrue(c.isLosslessNative());
      assertTrue(c.isSetbackPurge());
      assertEquals(Double.doubleToRawLongBits(x), Double.doubleToRawLongBits(c.x));
      assertEquals(Double.doubleToRawLongBits(y), Double.doubleToRawLongBits(c.y));
      assertEquals(Double.doubleToRawLongBits(z), Double.doubleToRawLongBits(c.z));
      assertEquals(Float.floatToRawIntBits(yaw), Float.floatToRawIntBits(c.yaw));
      assertEquals(Float.floatToRawIntBits(pitch), Float.floatToRawIntBits(c.pitch));
      assertEquals(0x1234_5678, c.ackedTransactionSeq);
      assertEquals(45_000, c.rttMicros);
      assertEquals(1_500, c.rttJitterMicros);
      assertEquals(0x00AA_BBCC_DDEE_FF11L, c.inputAndPoseMask56);
      assertEquals((byte) -19, c.headYawDelta8);
      assertEquals(phys, c.physicsContextMask64);
      assertEquals(ImpulseTeleport40B.IMPULSE_KIND_WIND_CHARGE, c.impulseKind());
      assertEquals(0xABC, c.impulseSeq12());
      assertEquals(KinematicFrame80B.RESIDUAL_MIN, c.residualDx);
      assertEquals(2047, c.residualDy);
      assertEquals(KinematicFrame80B.RESIDUAL_MAX, c.residualDz);
      assertEquals(0x0ABC_DEF1, c.regionMutationSeqLow28);

      // Verify readAtTick and 64-tick aligned off-heap slab view.
      c.reset();
      assertTrue(ring.readAtTick(tick, c));
      assertEquals(tick, c.serverTick);
      ByteBuffer slab0 = ring.readOnlySlabView(0);
      assertTrue(slab0.isDirect());
      assertTrue(slab0.isReadOnly());
      assertEquals(64 * KinematicFrame80B.BYTES, slab0.capacity());
    }
  }

  @Test
  void compactFrame64BPreservesQ12PrecisionAndReleasesLeasesDeterministically() {
    try (KinematicSlabPool pool = KinematicSlabPool.ofMaxMegabytes(4)) {
      assertEquals(0, pool.activeLeaseCount());
      try (ActorKinematicRing ring = new ActorKinematicRing(pool, 256, false)) {
        assertEquals(4, ring.slabCount());
        assertEquals(4, pool.activeLeaseCount());
        assertEquals(256L * KinematicFrame64B.BYTES, pool.leasedBytes());

        ring.setAnchor(10_000.0, 64.0, -20_000.0);
        ring.append(
            1_000L,
            500L,
            7,
            KinematicFrame80B.ACTOR_KIND_VEHICLE,
            0,
            10_123.375,
            128.125,
            -19_876.625,
            270.0f,
            -45.0f,
            11,
            2500,
            120,
            0x55L,
            (byte) 12,
            0x99L,
            -12,
            0,
            34,
            77);

        KinematicFrameCursor c = new KinematicFrameCursor();
        assertTrue(ring.readLatest(c));
        assertFalse(c.isLosslessNative());
        assertEquals(10_123.375, c.x, 1.0 / 4096.0);
        assertEquals(128.125, c.y, 1.0 / 4096.0);
        assertEquals(-19_876.625, c.z, 1.0 / 4096.0);
        assertEquals(270.0f, c.yaw, 0.02f);
        assertEquals(-45.0f, c.pitch, 0.02f);
        assertEquals((byte) 12, c.headYawDelta8);
      }
      // S-002: zero leaked leases after ring close.
      assertEquals(0, pool.activeLeaseCount());
      assertEquals(0L, pool.leasedBytes());
    }
  }

  @Test
  void slabPoolFailClosedOnInvalidBoundsAndPartialAllocationRollback() {
    assertThrows(IllegalArgumentException.class, () -> KinematicSlabPool.ofMaxMegabytes(3));
    assertThrows(IllegalArgumentException.class, () -> KinematicSlabPool.ofMaxMegabytes(513));

    // 128 slots * 80 B = 10,240 B (2 slabs of 5,120 B). Cap at 6,000 B so slab 0 succeeds and
    // slab 1 fails -> slab 0 must be rolled back with 0 active leases (S-002, S-004).
    try (KinematicSlabPool smallPool = KinematicSlabPool.ofMaxBytes(6_000L)) {
      assertThrows(
          IllegalStateException.class, () -> new ActorKinematicRing(smallPool, 128, true));
      assertEquals(0, smallPool.activeLeaseCount());
      assertEquals(0L, smallPool.leasedBytes());
      assertTrue(smallPool.capRejectionCount() >= 1L);

      // Direct acquire beyond cap returns null fail-closed.
      assertNull(smallPool.acquire(8_192));

      // Reuse same size (with non-8-byte-aligned tail) and reclaim idle slab of different size.
      KinematicSlabPool.SlabLease lease1 = smallPool.acquire(4_003);
      assertEquals(4_003, lease1.byteLength());
      assertFalse(lease1.isReleased());
      lease1.buffer().put(0, (byte) 0x7F);
      lease1.close();
      lease1.close(); // idempotent S-002
      assertTrue(lease1.isReleased());
      assertThrows(IllegalStateException.class, lease1::buffer);

      // Re-acquiring same size zeroes recycled buffer.
      KinematicSlabPool.SlabLease lease2 = smallPool.acquire(4_003);
      assertEquals(0, lease2.buffer().get(0));
      lease2.close();

      // Acquiring a different size (4_096) triggers idle slab reclamation of 4_003 buffer.
      KinematicSlabPool.SlabLease lease3 = smallPool.acquire(4_096);
      assertEquals(4_096L, smallPool.allocatedBytes());
      lease3.close();

      assertThrows(IllegalArgumentException.class, () -> smallPool.acquire(0));
      smallPool.close();
      assertTrue(smallPool.isClosed());
      assertNull(smallPool.acquire(1024));
    }

    assertThrows(IllegalArgumentException.class, () -> KinematicSlabPool.ofMaxBytes(512L));

    try (KinematicSlabPool pool = KinematicSlabPool.ofMaxMegabytes(4)) {
      assertThrows(IllegalArgumentException.class, () -> new ActorKinematicRing(pool, 64, true));
      assertThrows(IllegalArgumentException.class, () -> new ActorKinematicRing(pool, 300, true));
      assertThrows(IllegalArgumentException.class, () -> new ActorKinematicRing(pool, 8192, true));

      // Edge-case coverage for empty/closed ring, auto-anchor 64B, tick lookup, and cursor guards.
      ActorKinematicRing ring64 = new ActorKinematicRing(pool, 128, false);
      KinematicFrameCursor c = new KinematicFrameCursor();
      assertFalse(ring64.readLatest(c));
      assertFalse(ring64.readAtTick(10L, c));
      assertEquals(0, ring64.tryReadSequence(-1L, c));
      assertEquals(0, ring64.tryReadSequence(0L, c));

      ring64.append(
          100L, 10L, 1, 0, 0, 100.0, 64.0, -50.0, -45.0f, 120.0f, 1, 0, 0, 0L, (byte) 0, 0L, 0, 0,
          0, 0);
      assertEquals(100.0, ring64.anchorX());
      assertEquals(64.0, ring64.anchorY());
      assertEquals(-50.0, ring64.anchorZ());
      assertTrue(ring64.readAtTick(10L, c));
      assertFalse(ring64.readAtTick(11L, c));
      assertFalse(ring64.readAtTick(5L, c));
      assertThrows(IndexOutOfBoundsException.class, () -> ring64.readOnlySlabView(-1));
      assertThrows(IndexOutOfBoundsException.class, () -> ring64.readOnlySlabView(99));

      KinematicStreamCursor tailCursor = new KinematicStreamCursor(ring64);
      assertEquals(1L, tailCursor.readSequence());
      assertThrows(IllegalArgumentException.class, () -> new KinematicStreamCursor(ring64, -1L));
      assertThrows(IllegalArgumentException.class, () -> tailCursor.drain(c, f -> {}, 0));

      ring64.close();
      assertTrue(ring64.isClosed());
      assertFalse(ring64.readLatest(c));
      assertFalse(ring64.readAtTick(10L, c));
      assertEquals(0, ring64.tryReadSequence(0L, c));
      assertEquals(0, tailCursor.drain(c, f -> {}, 10));
      assertThrows(IllegalStateException.class, () -> ring64.readOnlySlabView(0));
      assertThrows(
          IllegalStateException.class,
          () ->
              ring64.append(
                  0L, 0L, 0, 0, 0, 0, 0, 0, 0f, 0f, 0, 0, 0, 0L, (byte) 0, 0L, 0, 0, 0, 0));

      // Saturation bounds for Q12 helpers.
      assertEquals(Integer.MIN_VALUE, KinematicFrame64B.quantizeQ12(-1e12, 0.0));
      assertEquals(Integer.MAX_VALUE, KinematicFrame64B.quantizeQ12(1e12, 0.0));
      assertEquals(KinematicFrame64B.QY_MIN, KinematicFrame64B.quantizeQ12Signed24(-1e9, 0.0));
      assertEquals(KinematicFrame64B.QY_MAX, KinematicFrame64B.quantizeQ12Signed24(1e9, 0.0));
    }
  }

  @Test
  void streamCursorReportsExactDroppedFramesWhenLapped() {
    try (KinematicSlabPool pool = KinematicSlabPool.ofMaxMegabytes(4);
        ActorKinematicRing ring = new ActorKinematicRing(pool, 128, true)) {
      KinematicStreamCursor cursor = new KinematicStreamCursor(ring, 0L);

      // Write 200 frames into a 128-slot ring -> sequences 0..71 overwritten (72 dropped).
      for (int i = 0; i < 200; i++) {
        ring.append(
            i * 50_000_000L, i, 1, 0, 0, i, 64.0, -i, 0f, 0f, i, 0, 0, 0L, (byte) 0, 0L, 0, 0, 0, i);
      }

      KinematicFrameCursor scratch = new KinematicFrameCursor();
      AtomicLong firstSeen = new AtomicLong(-1L);
      AtomicLong lastSeen = new AtomicLong(-1L);
      int drained =
          cursor.drain(
              scratch,
              f -> {
                if (firstSeen.get() == -1L) {
                  firstSeen.set(f.sequence);
                }
                lastSeen.set(f.sequence);
              },
              256);

      assertEquals(72L, cursor.lastDroppedFrames());
      assertEquals(72L, cursor.totalDroppedFrames());
      assertEquals(128, drained);
      assertEquals(72L, firstSeen.get());
      assertEquals(199L, lastSeen.get());
      assertEquals(200L, cursor.readSequence());
    }
  }

  @Test
  void spmcConcurrentWriterAndReaderNeverObserveTornFrames() throws Exception {
    try (KinematicSlabPool pool = KinematicSlabPool.ofMaxMegabytes(4);
        ActorKinematicRing ring = new ActorKinematicRing(pool, 128, true)) {
      final int totalWrites = 50_000;
      CountDownLatch start = new CountDownLatch(1);
      AtomicBoolean writerDone = new AtomicBoolean(false);
      AtomicBoolean tornObserved = new AtomicBoolean(false);
      AtomicLong framesRead = new AtomicLong(0L);

      Thread writer =
          new Thread(
              () -> {
                try {
                  start.await();
                } catch (InterruptedException e) {
                  Thread.currentThread().interrupt();
                  return;
                }
                for (int i = 0; i < totalWrites; i++) {
                  ring.append(
                      i * 1000L,
                      i,
                      i & 0xFFFF,
                      KinematicFrame80B.ACTOR_KIND_PLAYER,
                      0,
                      i * 0.25,
                      64.0 + i,
                      -i * 0.5,
                      (float) (i % 360),
                      0.0f,
                      i,
                      i & 0xFFFF,
                      0,
                      i,
                      (byte) (i & 0x7F),
                      i,
                      0,
                      0,
                      0,
                      i & 0x0FFF_FFFF);
                }
                writerDone.set(true);
              },
              "kinematic-writer");

      Thread reader =
          new Thread(
              () -> {
                try {
                  start.await();
                } catch (InterruptedException e) {
                  Thread.currentThread().interrupt();
                  return;
                }
                KinematicStreamCursor cursor = new KinematicStreamCursor(ring, 0L);
                KinematicFrameCursor scratch = new KinematicFrameCursor();
                while (!writerDone.get() || cursor.readSequence() < ring.writeSequence()) {
                  cursor.drain(
                      scratch,
                      f -> {
                        long s = f.sequence;
                        if (f.serverTick != s
                            || f.arrivalNanoTime != s * 1000L
                            || f.x != s * 0.25
                            || f.y != 64.0 + s
                            || f.z != -s * 0.5
                            || f.ackedTransactionSeq != (int) s) {
                          tornObserved.set(true);
                        }
                        framesRead.incrementAndGet();
                      },
                      64);
                }
              },
              "kinematic-reader");

      writer.start();
      reader.start();
      start.countDown();
      writer.join(10_000L);
      reader.join(10_000L);

      assertFalse(tornObserved.get(), "Concurrent SPMC reader observed a torn frame");
      assertTrue(framesRead.get() > 0L);
    }
  }
}
