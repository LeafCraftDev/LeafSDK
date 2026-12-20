package net.leaf.predict;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("REQ-PRED-F-005: AimdLimiter Lag-Aware AIMD Stability Control and Deadband Discipline")
class AimdLimiterTest {

    @Test
    @DisplayName("Validation: Constructor rejects invalid bounds and control fractions")
    void constructor_validatesArguments() {
        assertThrows(IllegalArgumentException.class, () -> new AimdLimiter(10.0, 5.0));
        assertThrows(IllegalArgumentException.class, () -> new AimdLimiter(Double.NaN, 10.0));
        assertThrows(IllegalArgumentException.class,
                () -> new AimdLimiter(1.0, 10.0, 10.0, 0.0, 0.1, 0.1, 1000L, 1000L, 1000L));
        assertThrows(IllegalArgumentException.class,
                () -> new AimdLimiter(1.0, 10.0, 10.0, 1.0, 0.1, 0.1, 1000L, 1000L, 1000L));
        assertThrows(IllegalArgumentException.class,
                () -> new AimdLimiter(1.0, 10.0, 10.0, 0.5, 0.0, 0.1, 1000L, 1000L, 1000L));
        assertThrows(IllegalArgumentException.class,
                () -> new AimdLimiter(1.0, 10.0, 10.0, 0.5, 0.1, -0.1, 1000L, 1000L, 1000L));
    }

    @Test
    @DisplayName("Signal State (ADR-087 I6): NEVER_SAMPLED leaves limit and published value at ceiling")
    void neverSampled_holdsCeiling() {
        AimdLimiter limiter = new AimdLimiter(2.0, 16.0);
        double published = limiter.evaluate(16.0, false, 0L, false, true, 1_000_000L);
        assertEquals(16.0, published, 1e-9);
        assertEquals(16.0, limiter.rawLimit(), 1e-9);
        assertFalse(limiter.hasCut());
        assertEquals(0L, limiter.cutCount());
    }

    @Test
    @DisplayName("Breach Cut & Cooldown: Halves limit immediately and enforces max(minCooldown, signalLag) before next cut")
    void breachCut_andLagAwareCooldown() {
        long minCooldown = TimeUnit.SECONDS.toNanos(1);
        long waitNanos = TimeUnit.SECONDS.toNanos(5);
        long windowNanos = TimeUnit.SECONDS.toNanos(5);
        AimdLimiter limiter = new AimdLimiter(2.0, 16.0, 16.0, 0.5, 0.10, 0.10, minCooldown, waitNanos, windowNanos);

        long t0 = TimeUnit.SECONDS.toNanos(10);
        long signalLag = TimeUnit.SECONDS.toNanos(3);

        // First breach cuts immediately: 16.0 * 0.5 = 8.0
        double pub1 = limiter.evaluate(16.0, true, signalLag, false, false, t0);
        assertEquals(8.0, pub1, 1e-9);
        assertEquals(8.0, limiter.rawLimit(), 1e-9);
        assertTrue(limiter.hasCut());
        assertTrue(limiter.isLimiterBinding(16.0));
        assertEquals(1L, limiter.cutCount());

        // Still breaching after 2s (< 3s lag cooldown) -> no second cut yet
        double pub2 = limiter.evaluate(16.0, true, signalLag, false, false, t0 + TimeUnit.SECONDS.toNanos(2));
        assertEquals(8.0, pub2, 1e-9);
        assertEquals(1L, limiter.cutCount());

        // Still breaching at 3s (>= 3s lag cooldown) -> second cut: 8.0 * 0.5 = 4.0
        double pub3 = limiter.evaluate(16.0, true, signalLag, false, false, t0 + TimeUnit.SECONDS.toNanos(3));
        assertEquals(4.0, pub3, 1e-9);
        assertEquals(2L, limiter.cutCount());
    }

    @Test
    @DisplayName("Additive Recovery & Asymmetric Deadband: Recovers after wait and publishes past deadband or at ceiling")
    void additiveRecovery_andAsymmetricDeadband() {
        long minCooldown = TimeUnit.SECONDS.toNanos(1);
        long waitNanos = TimeUnit.SECONDS.toNanos(5);
        long windowNanos = TimeUnit.SECONDS.toNanos(5);
        // floor = 0.0, ceiling = 100.0, cut = 0.5, recovery = 10% per 5s (+10.0 per 5s), deadband = 10%
        AimdLimiter limiter = new AimdLimiter(0.0, 100.0, 100.0, 0.5, 0.10, 0.10, minCooldown, waitNanos, windowNanos);

        long t = TimeUnit.SECONDS.toNanos(1);
        // Breach cuts to 50.0
        assertEquals(50.0, limiter.evaluate(100.0, true, 0L, false, false, t), 1e-9);

        // 5s of clean fresh samples -> wait satisfied, still at 50.0
        t += TimeUnit.SECONDS.toNanos(5);
        assertEquals(50.0, limiter.evaluate(100.0, false, 0L, false, false, t), 1e-9);
        assertEquals(50.0, limiter.rawLimit(), 1e-9);

        // +2.5s clean -> rawLimit increases by +5.0 to 55.0 (exactly +10% of 50.0, not > threshold 55.0) -> held by deadband
        t += TimeUnit.MILLISECONDS.toNanos(2500);
        assertEquals(50.0, limiter.evaluate(100.0, false, 0L, false, false, t), 1e-9);
        assertEquals(55.0, limiter.rawLimit(), 1e-9);

        // +1s clean -> rawLimit = 57.0 (> 55.0 deadband threshold) -> publishes 57.0
        t += TimeUnit.SECONDS.toNanos(1);
        assertEquals(57.0, limiter.evaluate(100.0, false, 0L, false, false, t), 1e-9);

        // +25s clean -> rawLimit reaches 100.0 (ceiling) -> publishes 100.0 and clears hasCut
        t += TimeUnit.SECONDS.toNanos(25);
        assertEquals(100.0, limiter.evaluate(100.0, false, 0L, false, false, t), 1e-9);
        assertFalse(limiter.hasCut());
    }

    @Test
    @DisplayName("Signal State (ADR-087 I6): STALE holds limit and recovery timer without raising published value")
    void staleSignal_holdsLimitAndRecoveryTimer() {
        AimdLimiter limiter = new AimdLimiter(10.0, 100.0);
        long t = TimeUnit.SECONDS.toNanos(1);

        // Cut to 50.0
        assertEquals(50.0, limiter.evaluate(100.0, true, 0L, false, false, t), 1e-9);

        // Advance 20 seconds while signal is STALE -> must not recover or raise published value
        t += TimeUnit.SECONDS.toNanos(20);
        assertEquals(50.0, limiter.evaluate(100.0, false, 0L, true, false, t), 1e-9);
        assertEquals(50.0, limiter.rawLimit(), 1e-9);
        assertTrue(limiter.hasCut());
    }

    @Test
    @DisplayName("Floor Duration, Bounds Update, and Reset: Tracks floor residency and clamps state")
    void forceToFloor_durationBoundsAndReset() {
        AimdLimiter limiter = new AimdLimiter(4.0, 32.0);
        long t0 = TimeUnit.SECONDS.toNanos(10);

        assertEquals(0L, limiter.durationAtFloorNanos(t0));
        limiter.forceToFloor(0L, t0);
        assertEquals(4.0, limiter.publishedValue(), 1e-9);
        assertTrue(limiter.hasCut());
        assertEquals(TimeUnit.SECONDS.toNanos(3), limiter.durationAtFloorNanos(t0 + TimeUnit.SECONDS.toNanos(3)));

        // Raise floor to 8.0 while cut -> clamps limit and published to 8.0
        limiter.updateBounds(8.0, 64.0);
        assertEquals(8.0, limiter.floor(), 1e-9);
        assertEquals(64.0, limiter.ceiling(), 1e-9);
        assertEquals(8.0, limiter.publishedValue(), 1e-9);

        // Reset restores ceiling
        limiter.reset();
        assertEquals(64.0, limiter.publishedValue(), 1e-9);
        assertEquals(64.0, limiter.rawLimit(), 1e-9);
        assertFalse(limiter.hasCut());
        assertEquals(0L, limiter.cutCount());
    }

    @Test
    @DisplayName("Sub-second 250ms evaluations on nanosecond-scaled bounds converge cleanly to ceiling and reset lag per episode")
    void nanosecondScaleConvergence_andEpisodeLagReset() {
        long ms = TimeUnit.MILLISECONDS.toNanos(1);
        long sec = TimeUnit.SECONDS.toNanos(1);
        AimdLimiter limiter = new AimdLimiter(ms, 25.0 * ms);

        // High-lag breach episode (L = 30s) followed by partial recovery, then a new low-lag breach (L = 2s)
        limiter.evaluate(25.0 * ms, true, 30 * sec, false, false, 0L);
        limiter.evaluate(25.0 * ms, false, 30 * sec, false, false, sec);
        // New breach episode with 2s lag resets activeLagNanos to 2s
        limiter.forceToFloor(2 * sec, 2 * sec);
        limiter.evaluate(25.0 * ms, true, 2 * sec, false, false, 2 * sec);

        long step = 250 * ms;
        long total = 2 * sec + Math.max(5 * sec, 2 * sec) + 50 * sec;
        double pub = 0.0;
        for (long t = 2 * sec + step; t <= total; t += step) {
            pub = limiter.evaluate(25.0 * ms, false, 2 * sec, false, false, t);
        }
        assertEquals(25.0 * ms, pub, 1.0);
        assertEquals(25.0 * ms, limiter.rawLimit(), 1.0);
        assertFalse(limiter.hasCut(), "200 x 250ms steps must clear hasCut at ceiling without float drift");
    }

    @Test
    @DisplayName("Graded Severity: Soft overshoots cut proportionally, 1.0 matches cutFactor, severe spikes cut deeper clamped at 2.0")
    void gradedSeverity_scalesCutProportionallyAndClampsExtremeSpikes() {
        long t0 = TimeUnit.SECONDS.toNanos(10);

        // Slight overshoot (severity = 0.1) with cutFactor = 0.75 -> 1.0 - 0.25 * 0.1 = 0.975
        AimdLimiter mild = new AimdLimiter(0.15, 1.0, 1.0, 0.75, 0.20, 0.05, 250_000_000L, 1_000_000_000L, 2_000_000_000L);
        double mildPub = mild.evaluateGraded(1.0, 0.1, 0L, false, false, t0);
        assertEquals(0.975, mildPub, 1e-9);
        assertEquals(1L, mild.cutCount());

        // Unit overshoot (severity = 1.0) matches binary evaluate(..., true, ...) exactly
        AimdLimiter unitGraded = new AimdLimiter(0.15, 1.0, 1.0, 0.75, 0.20, 0.05, 250_000_000L, 1_000_000_000L, 2_000_000_000L);
        AimdLimiter unitBinary = new AimdLimiter(0.15, 1.0, 1.0, 0.75, 0.20, 0.05, 250_000_000L, 1_000_000_000L, 2_000_000_000L);
        assertEquals(
                unitBinary.evaluate(1.0, true, 0L, false, false, t0),
                unitGraded.evaluateGraded(1.0, 1.0, 0L, false, false, t0),
                1e-12
        );

        // Severe GC spike (severity = 10.0, clamped to 2.0) -> 0.75^2 = 0.5625
        AimdLimiter severe = new AimdLimiter(0.15, 1.0, 1.0, 0.75, 0.20, 0.05, 250_000_000L, 1_000_000_000L, 2_000_000_000L);
        double severePub = severe.evaluateGraded(1.0, 10.0, 0L, false, false, t0);
        assertEquals(0.75 * 0.75, severePub, 1e-9);
        assertTrue(severePub < unitGraded.publishedValue() && unitGraded.publishedValue() < mildPub);

        // Non-positive or non-finite severity is treated as non-breached
        AimdLimiter nonBreach = new AimdLimiter(0.15, 1.0);
        assertEquals(1.0, nonBreach.evaluateGraded(1.0, 0.0, 0L, false, false, t0), 1e-9);
        assertEquals(1.0, nonBreach.evaluateGraded(1.0, -0.5, 0L, false, false, t0 + 1_000_000L), 1e-9);
        assertEquals(1.0, nonBreach.evaluateGraded(1.0, Double.NaN, 0L, false, false, t0 + 2_000_000L), 1e-9);
        assertEquals(0L, nonBreach.cutCount());
    }

    @Test
    @DisplayName("Floor timestamp tracking, eps scaling, stale/NaN guards, lag growth, and binding boundaries")
    void floorTimestampEpsStaleAndBindingBoundaries() {
        long sec = TimeUnit.SECONDS.toNanos(1);

        // Equal bounds floor == ceiling and zero deadband are valid; never reports positive floor residency
        AimdLimiter degenerate = new AimdLimiter(5.0, 5.0, 5.0, 0.5, 0.10, 0.0, 0L, 0L, sec);
        assertEquals(5.0, degenerate.evaluate(5.0, true, 0L, false, false, sec), 1e-9);
        assertEquals(0L, degenerate.durationAtFloorNanos(2 * sec));
        degenerate.forceToFloor(0L, sec);
        assertEquals(0L, degenerate.durationAtFloorNanos(2 * sec));

        // NEVER_SAMPLED with NaN target publishes ceiling; with breached=true still cuts; with target==floor tracks floor
        AimdLimiter ns = new AimdLimiter(10.0, 100.0);
        assertEquals(100.0, ns.evaluate(Double.NaN, false, 0L, false, true, sec), 1e-9);
        assertEquals(10.0, ns.evaluate(10.0, false, 0L, false, true, 2 * sec), 1e-9);
        assertEquals(3 * sec, ns.durationAtFloorNanos(5 * sec));
        assertEquals(50.0, ns.evaluate(100.0, true, 0L, false, true, 6 * sec), 1e-9);
        assertEquals(0L, ns.durationAtFloorNanos(7 * sec));

        // Non-zero floor recovery math (ceiling - floor = 80.0, not ceiling + floor = 120.0) & exact wait boundary
        AimdLimiter nonZeroFloor = new AimdLimiter(20.0, 100.0, 100.0, 0.5, 0.10, 0.0, sec, 5 * sec, 5 * sec);
        // Breach with 1s lag -> cut to 50.0; second breach in same episode raises activeLag to 6s
        assertEquals(50.0, nonZeroFloor.evaluate(100.0, true, sec, false, false, 10 * sec), 1e-9);
        assertEquals(50.0, nonZeroFloor.evaluate(100.0, true, 6 * sec, false, false, 10 * sec + 500_000_000L), 1e-9);
        // Non-breach sample at +8.0s raises activeLag to 8s -> exact cleanFreshNanos == waitRequired (8s), no recovery yet
        assertEquals(50.0, nonZeroFloor.evaluate(100.0, false, 8 * sec, false, false, 18 * sec + 500_000_000L), 1e-9);
        assertEquals(50.0, nonZeroFloor.rawLimit(), 1e-9);
        // +5s clean recovers exactly (100 - 20) * 0.10 * (5 / 5) = +8.0 -> 58.0
        assertEquals(58.0, nonZeroFloor.evaluate(100.0, false, 8 * sec, false, false, 23 * sec + 500_000_000L), 1e-9);
        assertEquals(58.0, nonZeroFloor.rawLimit(), 1e-9);

        // NaN and Infinite modelTarget sanitize to ceiling; stale blocks increases but allows decreases
        assertEquals(58.0, nonZeroFloor.evaluate(Double.NaN, false, 0L, false, false, 23 * sec + 500_000_000L), 1e-9);
        assertEquals(58.0, nonZeroFloor.evaluate(Double.POSITIVE_INFINITY, false, 0L, false, false, 23 * sec + 500_000_000L), 1e-9);
        assertEquals(30.0, nonZeroFloor.evaluate(30.0, false, 0L, false, false, 23 * sec + 500_000_000L), 1e-9);
        // While stale, raising modelTarget from 30 -> 50 must hold published at 30.0
        assertEquals(30.0, nonZeroFloor.evaluate(50.0, false, 0L, true, false, 24 * sec + 500_000_000L), 1e-9);
        // While stale, lowering modelTarget from 30 -> 25 is allowed
        assertEquals(25.0, nonZeroFloor.evaluate(25.0, false, 0L, true, false, 25 * sec + 500_000_000L), 1e-9);

        // Normal evaluate() reaching floor sets atFloorSinceNanos once, does not reset on stay, clears on lift
        AimdLimiter floorTracker = new AimdLimiter(10.0, 20.0, 20.0, 0.5, 0.50, 0.0, sec, sec, sec);
        assertEquals(10.0, floorTracker.evaluate(20.0, true, 0L, false, false, 10 * sec), 1e-9);
        assertEquals(0L, floorTracker.durationAtFloorNanos(9 * sec));
        assertEquals(0L, floorTracker.durationAtFloorNanos(10 * sec));
        assertEquals(10.0, floorTracker.evaluate(20.0, true, 0L, false, false, 12 * sec), 1e-9);
        assertEquals(5 * sec, floorTracker.durationAtFloorNanos(15 * sec));
        // Recover off floor -> clears atFloorSinceNanos
        assertEquals(15.0, floorTracker.evaluate(20.0, false, 0L, false, false, 14 * sec), 1e-9);
        assertEquals(0L, floorTracker.durationAtFloorNanos(15 * sec));

        // Large-range eps() = (ceiling - floor) * 1e-9 = 1000.0 snaps near-ceiling limit cleanly
        double bigFloor = 1.0e12;
        double bigCeiling = 2.0e12;
        AimdLimiter big = new AimdLimiter(bigFloor, bigCeiling, bigCeiling - 500.0, 0.5, 0.10, 0.0, sec, 100 * sec, sec);
        assertTrue(big.hasCut());
        assertEquals(bigCeiling, big.evaluate(bigCeiling, false, 0L, false, false, sec), 1.0);
        assertFalse(big.hasCut());

        // isLimiterBinding exact boundaries and updateBounds when !hasCut vs equal bounds
        AimdLimiter bind = new AimdLimiter(10.0, 100.0);
        assertFalse(bind.isLimiterBinding(100.0));
        bind.updateBounds(20.0, 80.0);
        assertEquals(80.0, bind.rawLimit(), 1e-9);
        assertEquals(80.0, bind.publishedValue(), 1e-9);
        bind.evaluate(80.0, true, 0L, false, false, sec); // limit = 40.0
        assertFalse(bind.isLimiterBinding(40.0));
        assertFalse(bind.isLimiterBinding(39.0));
        assertTrue(bind.isLimiterBinding(41.0));
        bind.updateBounds(40.0, 40.0);
        assertEquals(40.0, bind.floor(), 1e-9);
        assertEquals(40.0, bind.ceiling(), 1e-9);
    }
}
