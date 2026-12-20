package io.github.dailystruggle.anvil.kinematics;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Gate 1 tests for {@link TransactionWatermark16B}, {@link OutboundTransactionWatermarkRing},
 * {@link ImpulseTeleport40B}, and {@link ActorImpulseTeleportRing}
 * ({@code goldleaf-ADR-056} {@code KTELEM-03}, {@code KTELEM-04}, {@code REQ-GL-OPS-010}).
 */
final class OutboundTransactionWatermarkAndImpulseTest {

  @Test
  void transactionWatermarkPartitionsAckedVsInFlightMutationsAndRejectsReservedFlags() {
    try (KinematicSlabPool pool = KinematicSlabPool.ofMaxMegabytes(4);
        OutboundTransactionWatermarkRing ring = new OutboundTransactionWatermarkRing(pool, 64)) {
      long mut10 = (1L << 40) + 10L;
      long mut20 = (1L << 40) + 20L;
      long mut30 = (1L << 40) + 30L;

      ring.append(100, 5, mut10, TransactionWatermark16B.FLAG_HAS_PENDING_INTERACTION);
      ring.append(101, 6, mut20, TransactionWatermark16B.FLAG_CHUNK_BATCH_FLUSH);
      ring.append(102, 7, mut30, TransactionWatermark16B.FLAG_VELOCITY_SENT);

      TransactionWatermarkCursor cursor = new TransactionWatermarkCursor();
      assertTrue(ring.readByTransactionSeq(101, cursor));
      assertEquals(101, cursor.outboundTransactionSeq);
      assertEquals(6, cursor.pendingBlockInteractionSeq);
      assertEquals(mut20, cursor.regionMutationSeqAtSend);
      assertEquals(TransactionWatermark16B.FLAG_CHUNK_BATCH_FLUSH, cursor.watermarkFlags);
      assertFalse(cursor.hasPendingInteraction());

      // Client acked tx 101 -> mutations <= mut20 are acknowledged; mut30 is still in flight.
      cursor.reset();
      assertTrue(ring.readLatestAcked(101, cursor));
      assertEquals(101, cursor.outboundTransactionSeq);
      assertEquals(mut20, cursor.regionMutationSeqAtSend);

      // Reserved flag bits fail closed (S-004).
      assertThrows(
          IllegalArgumentException.class,
          () -> ring.append(103, 8, mut30, 1 << 4));

      // Lookup miss and closed-ring guards.
      assertFalse(ring.readByTransactionSeq(999, cursor));
      assertFalse(ring.readLatestAcked(50, cursor));
      assertEquals(0, ring.tryReadSequence(-1L, cursor));
      assertEquals(0, ring.tryReadSequence(999L, cursor));
      ring.close();
      assertTrue(ring.isClosed());
      assertFalse(ring.readByTransactionSeq(101, cursor));
      assertFalse(ring.readLatestAcked(101, cursor));
      assertEquals(0, ring.tryReadSequence(0L, cursor));
      assertThrows(IllegalStateException.class, () -> ring.append(104, 9, mut30, 0));

      assertThrows(
          IllegalArgumentException.class, () -> new OutboundTransactionWatermarkRing(pool, 32));
      assertThrows(
          IllegalArgumentException.class, () -> new OutboundTransactionWatermarkRing(pool, 100));
    }

    try (KinematicSlabPool tiny = KinematicSlabPool.ofMaxBytes(1024L)) {
      assertThrows(
          IllegalStateException.class, () -> new OutboundTransactionWatermarkRing(tiny, 128));
      assertThrows(IllegalStateException.class, () -> new ActorImpulseTeleportRing(tiny, 32));
    }
  }

  @Test
  void impulseAndTeleport40BRoundTripBitExactWithU40TickAndSeqCorrelation() {
    try (KinematicSlabPool pool = KinematicSlabPool.ofMaxMegabytes(4);
        ActorImpulseTeleportRing ring = new ActorImpulseTeleportRing(pool, 32)) {
      long tick = (1L << 36) + 42L;
      ring.appendImpulse(
          111_000L,
          tick,
          ImpulseTeleport40B.IMPULSE_KIND_EXPLOSION,
          0x123,
          ImpulseTeleport40B.FLAG_ADDITIVE_IMPULSE,
          500,
          0.75f,
          1.125f,
          -0.375f,
          ImpulseTeleport40B.SOURCE_ENVIRONMENTAL);

      ring.appendImpulse(
          222_000L,
          tick + 1,
          ImpulseTeleport40B.IMPULSE_KIND_RIPTIDE,
          0x124,
          0,
          501,
          -2.5f,
          0.5f,
          3.25f,
          12);

      ring.appendTeleport(
          333_000L,
          tick + 2,
          0x125,
          502,
          99_001,
          12_345,
          -678,
          -98_765,
          ImpulseTeleport40B.SOURCE_ENVIRONMENTAL,
          0b0001_1111);

      ImpulseTeleportCursor scratch = new ImpulseTeleportCursor();
      List<Integer> visitedTx = new ArrayList<>();
      int count =
          ring.forEachSinceTransactionSeq(
              500,
              scratch,
              c -> {
                visitedTx.add(c.outboundTransactionSeq);
                if (c.outboundTransactionSeq == 501) {
                  assertTrue(c.isImpulse());
                  assertFalse(c.isAdditiveImpulse());
                  assertEquals(tick + 1, c.serverTick);
                  assertEquals(ImpulseTeleport40B.IMPULSE_KIND_RIPTIDE, c.impulseKind);
                  assertEquals(0x124, c.impulseSeq12);
                  assertEquals(-2.5f, c.vx());
                  assertEquals(0.5f, c.vy());
                  assertEquals(3.25f, c.vz());
                  assertEquals(12, c.sourceActorSlotId);
                } else if (c.outboundTransactionSeq == 502) {
                  assertTrue(c.isTeleport());
                  assertEquals(tick + 2, c.serverTick);
                  assertEquals(0x125, c.impulseSeq12);
                  assertEquals(99_001, c.teleportId);
                  assertEquals(12_345, c.teleportTargetQx());
                  assertEquals(-678, c.teleportTargetQy());
                  assertEquals(-98_765, c.teleportTargetQz());
                  assertEquals(0b0001_1111, c.relativeAxisMask);
                }
              });

      assertEquals(2, count);
      assertEquals(List.of(501, 502), visitedTx);

      // Reserved flags4 bits fail closed (S-004).
      assertThrows(
          IllegalArgumentException.class,
          () ->
              ring.appendImpulse(
                  444_000L,
                  tick + 3,
                  ImpulseTeleport40B.IMPULSE_KIND_PISTON,
                  1,
                  1 << 2,
                  503,
                  0f,
                  1f,
                  0f,
                  ImpulseTeleport40B.SOURCE_ENVIRONMENTAL));
    }
  }
}
