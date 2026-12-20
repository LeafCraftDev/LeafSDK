package net.leaf.predict;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit verification for {@link WorkAttributionLedger}.
 *
 * @governedBy ADR-087
 * @governedBy ADR-115
 * @governedBy ADR-124
 */
@DisplayName("ADR-124: WorkAttributionLedger Scope Consumers, Dual-EWMA Cost Attribution, and Bounded Eviction")
class WorkAttributionLedgerTest {

    private static final long MS = TimeUnit.MILLISECONDS.toNanos(1);
    private static final long SEC = TimeUnit.SECONDS.toNanos(1);
    private static final long MIN = TimeUnit.MINUTES.toNanos(1);

    private WorkAttributionLedger<UUID> ledger;

    @BeforeEach
    void setUp() {
        ledger = new WorkAttributionLedger<>();
    }

    @Test
    @DisplayName("Constructor validates positive capacities, windows, and half-lives")
    void constructorValidation() {
        assertThrows(IllegalArgumentException.class,
                () -> new WorkAttributionLedger<>(0, 10, SEC, SEC, SEC, SEC, null));
        assertThrows(IllegalArgumentException.class,
                () -> new WorkAttributionLedger<>(10, 0, SEC, SEC, SEC, SEC, null));
        assertThrows(IllegalArgumentException.class,
                () -> new WorkAttributionLedger<>(10, 10, 0L, SEC, SEC, SEC, null));
        assertThrows(IllegalArgumentException.class,
                () -> new WorkAttributionLedger<>(10, 10, SEC, 0L, SEC, SEC, null));
        assertThrows(IllegalArgumentException.class,
                () -> new WorkAttributionLedger<>(10, 10, SEC, SEC, 0L, SEC, null));
        assertThrows(IllegalArgumentException.class,
                () -> new WorkAttributionLedger<>(10, 10, SEC, SEC, SEC, 0L, null));
    }

    @Test
    @DisplayName("distinctConsumers floors at 1, ignores null actors, caps at maxScopeConsumers, and expires after window")
    void distinctConsumersWindowAndCap() {
        WorkAttributionLedger<String> custom = new WorkAttributionLedger<>(
                16, 3, 10 * MIN, 30 * MIN, 30 * SEC, 10 * MIN, String::compareTo);

        assertEquals(1, custom.distinctConsumers("overworld", 0L));
        assertEquals(1, custom.distinctConsumers(null, 0L));

        custom.recordConsumption("overworld", null, 5 * MS, SEC);
        assertEquals(1, custom.distinctConsumers("overworld", SEC));
        assertEquals(0, custom.size());

        custom.recordConsumption("overworld", "p1", 2 * MS, 10 * SEC);
        custom.recordConsumption("overworld", "p2", 2 * MS, 20 * SEC);
        custom.recordConsumption("overworld", "p3", 2 * MS, 30 * SEC);
        assertEquals(3, custom.distinctConsumers("overworld", 30 * SEC));

        // 4th distinct consumer evicts oldest (p1) to stay capped at maxScopeConsumers = 3
        custom.recordConsumption("overworld", "p4", 2 * MS, 40 * SEC);
        assertEquals(3, custom.distinctConsumers("overworld", 40 * SEC));

        // Refresh p2 at 5 min; at 10m + 35s only p2 and p4 remain within the 10-minute window
        custom.recordConsumption("overworld", "p2", 2 * MS, 5 * MIN);
        assertEquals(2, custom.distinctConsumers("overworld", 10 * MIN + 35 * SEC));

        // After 16 minutes all consumers expire -> floored at 1
        assertEquals(1, custom.distinctConsumers("overworld", 16 * MIN));
    }

    @Test
    @DisplayName("Dual-EWMA attributed cost scales linearly and decays at short and long half-lives")
    void dualEwmaHalfLifeDecayAndLinearity() {
        UUID light = UUID.randomUUID();
        UUID heavy = UUID.randomUUID();

        ledger.recordCharge(light, 10 * MS, 0L);
        ledger.recordCharge(heavy, 20 * MS, 0L);

        WorkAttributionLedger.AttributionEntry<UUID> light0 = ledger.entry(light, 0L);
        WorkAttributionLedger.AttributionEntry<UUID> heavy0 = ledger.entry(heavy, 0L);
        assertNotNull(light0);
        assertNotNull(heavy0);

        assertEquals(2.0 * light0.shortEwmaMsPerMin(), heavy0.shortEwmaMsPerMin(), 1e-6);
        assertEquals(2.0 * light0.longEwmaMsPerMin(), heavy0.longEwmaMsPerMin(), 1e-6);
        assertEquals(2.0 * light0.costMsPerMin(), heavy0.costMsPerMin(), 1e-6);
        assertEquals(0.5 * (light0.shortEwmaMsPerMin() + light0.longEwmaMsPerMin()), light0.costMsPerMin(), 1e-9);

        WorkAttributionLedger.AttributionEntry<UUID> light30s = ledger.entry(light, 30 * SEC);
        assertNotNull(light30s);
        assertEquals(0.5 * light0.shortEwmaMsPerMin(), light30s.shortEwmaMsPerMin(), 1e-6);

        WorkAttributionLedger.AttributionEntry<UUID> light10m = ledger.entry(light, 10 * MIN);
        assertNotNull(light10m);
        assertEquals(0.5 * light0.longEwmaMsPerMin(), light10m.longEwmaMsPerMin(), 1e-6);
    }

    @Test
    @DisplayName("LRU eviction enforces maxActorEntries and idle entries expire after idleExpiryNanos")
    void lruEvictionAndIdleExpiry() {
        WorkAttributionLedger<Integer> small = new WorkAttributionLedger<>(
                4, 4, 10 * MIN, 30 * MIN, 30 * SEC, 10 * MIN, Integer::compareTo);

        small.recordCharge(1, 5 * MS, 1_000L);
        small.recordCharge(2, 5 * MS, 2_000L);
        small.recordCharge(3, 5 * MS, 3_000L);
        small.recordCharge(4, 5 * MS, 4_000L);
        assertEquals(4, small.size());

        // Refresh actor 1 so actor 2 becomes the least-recently-active
        small.recordCharge(1, 5 * MS, 5_000L);
        small.recordCharge(5, 5 * MS, 6_000L);
        assertEquals(4, small.size());
        assertNull(small.entry(2, 6_000L));
        assertNotNull(small.entry(1, 6_000L));

        // Idle expiry after 30 minutes
        long expiredAt = 6_000L + 30 * MIN + SEC;
        assertNull(small.entry(1, expiredAt));
        assertEquals(0, small.activeActorCount(expiredAt));
        assertEquals(0.0, small.costP99MsPerMin(expiredAt), 1e-9);
    }

    @Test
    @DisplayName("topActors, costP99MsPerMin, and reset order and clear state accurately")
    void topActorsP99AndReset() {
        UUID u1 = new UUID(0L, 1L);
        UUID u2 = new UUID(0L, 2L);
        UUID u3 = new UUID(0L, 3L);

        ledger.recordCharge(u1, 10 * MS, SEC);
        ledger.recordCharge(u2, 50 * MS, SEC);
        ledger.recordCharge(u3, 25 * MS, SEC);

        List<WorkAttributionLedger.AttributionEntry<UUID>> top2 = ledger.topActors(2, SEC);
        assertEquals(2, top2.size());
        assertEquals(u2, top2.get(0).actorId());
        assertEquals(u3, top2.get(1).actorId());
        assertEquals(top2.get(0).costMsPerMin(), ledger.costP99MsPerMin(SEC), 1e-6);
        assertTrue(ledger.attributedCostMsPerMin(u2, SEC) > ledger.attributedCostMsPerMin(u1, SEC));

        ledger.reset();
        assertEquals(0, ledger.size());
        assertTrue(ledger.topActors(5, SEC).isEmpty());
        assertTrue(ledger.topActors(0, SEC).isEmpty());
        assertTrue(ledger.topActors(5, SEC, null).isEmpty());
        assertNull(ledger.entry(null, SEC));
        assertEquals(0.0, ledger.attributedCostMsPerMin(null, SEC), 1e-9);
        assertEquals(WorkAttributionLedger.DEFAULT_MAX_ACTOR_ENTRIES, ledger.maxActorEntries());
        assertEquals(WorkAttributionLedger.DEFAULT_MAX_SCOPE_CONSUMERS, ledger.maxScopeConsumers());
        assertEquals(WorkAttributionLedger.DEFAULT_SCOPE_WINDOW_NANOS, ledger.scopeWindowNanos());
        assertEquals(WorkAttributionLedger.DEFAULT_IDLE_EXPIRY_NANOS, ledger.idleExpiryNanos());
        assertEquals(WorkAttributionLedger.DEFAULT_SHORT_HALF_LIFE_NANOS, ledger.shortHalfLifeNanos());
        assertEquals(WorkAttributionLedger.DEFAULT_LONG_HALF_LIFE_NANOS, ledger.longHalfLifeNanos());

        // evictActor removes actor from both actorCosts and scopeConsumers
        UUID quitting = UUID.randomUUID();
        UUID staying = UUID.randomUUID();
        ledger.recordConsumption("overworld", quitting, 10 * MS, SEC);
        ledger.recordConsumption("overworld", staying, 10 * MS, SEC);
        assertEquals(2, ledger.distinctConsumers("overworld", SEC));
        assertNotNull(ledger.entry(quitting, SEC));
        assertTrue(ledger.evictActor(quitting));
        assertNull(ledger.entry(quitting, SEC));
        assertEquals(1, ledger.distinctConsumers("overworld", SEC));
        assertFalse(ledger.evictActor(quitting));
        assertFalse(ledger.evictActor(null));

        // reset() must clear scopeConsumers as well as actorCosts
        ledger.recordConsumption("nether", UUID.randomUUID(), 5 * MS, SEC);
        ledger.recordConsumption("nether", UUID.randomUUID(), 5 * MS, SEC);
        assertEquals(2, ledger.distinctConsumers("nether", SEC));
        ledger.reset();
        assertEquals(1, ledger.distinctConsumers("nether", SEC));
        assertEquals(0, ledger.size());
    }

    @Test
    @DisplayName("Exact boundaries for constructor minimums, dual-EWMA gain/decay, expiry, scope eviction, and P99 rank")
    void exactBoundariesAndDualEwmaMath() {
        // Minimum valid constructor boundaries (= 1) and null tie-breaker fallback
        WorkAttributionLedger<String> minLedger = new WorkAttributionLedger<>(1, 1, 1L, 1L, 1L, 1L, null);
        assertEquals(1, minLedger.maxActorEntries());
        assertEquals(1, minLedger.maxScopeConsumers());
        assertEquals(1L, minLedger.scopeWindowNanos());
        assertEquals(1L, minLedger.idleExpiryNanos());
        assertEquals(1L, minLedger.shortHalfLifeNanos());
        assertEquals(1L, minLedger.longHalfLifeNanos());

        // Single-arg comparator constructor and deterministic tie-breaking on equal costs
        WorkAttributionLedger<String> tieLedger = new WorkAttributionLedger<>(String::compareTo);
        tieLedger.recordCharge("b", 10 * MS, SEC);
        tieLedger.recordCharge("a", 10 * MS, SEC);
        List<WorkAttributionLedger.AttributionEntry<String>> tied = tieLedger.topActors(1, SEC);
        assertEquals(1, tied.size());
        assertEquals("a", tied.get(0).actorId());
        assertEquals(2, tieLedger.activeActorCount(SEC));

        // Exact gain math: shortHalfLife = 30s (0.5 min), longHalfLife = 10m (10 min), cost = 10 ms
        double expectedShortGain = Math.log(2.0) / 0.5;
        double expectedLongGain = Math.log(2.0) / 10.0;
        WorkAttributionLedger.AttributionEntry<String> aAt1s = tieLedger.entry("a", SEC);
        assertNotNull(aAt1s);
        assertEquals(10.0 * expectedShortGain, aAt1s.shortEwmaMsPerMin(), 1e-6);
        assertEquals(10.0 * expectedLongGain, aAt1s.longEwmaMsPerMin(), 1e-6);

        // Subsequent charge on same actor after 1 short half-life (30s): decays existing by 0.5 and adds new charge
        tieLedger.recordCharge("a", 20 * MS, 31 * SEC);
        WorkAttributionLedger.AttributionEntry<String> aAfterDecay = tieLedger.entry("a", 31 * SEC);
        assertNotNull(aAfterDecay);
        assertEquals(10.0 * expectedShortGain * 0.5 + 20.0 * expectedShortGain,
                aAfterDecay.shortEwmaMsPerMin(), 1e-6);
        double expectedLongDecay30s = Math.pow(0.5, 30.0 / 600.0);
        assertEquals(10.0 * expectedLongGain * expectedLongDecay30s + 20.0 * expectedLongGain,
                aAfterDecay.longEwmaMsPerMin(), 1e-6);

        // Exact idleExpiryNanos boundary on entry(), collectActiveEntries(), activeActorCount(), and re-charge
        long exactExpiry = 31 * SEC + WorkAttributionLedger.DEFAULT_IDLE_EXPIRY_NANOS;
        assertNotNull(tieLedger.entry("a", exactExpiry));
        assertEquals(1, tieLedger.activeActorCount(exactExpiry));
        assertEquals(1, tieLedger.topActors(5, exactExpiry).size());

        // Past idleExpiryNanos: recordCharge resets existing actor state instead of decaying previous value
        tieLedger.recordCharge("a", 5 * MS, exactExpiry + 1L);
        WorkAttributionLedger.AttributionEntry<String> aReset = tieLedger.entry("a", exactExpiry + 1L);
        assertNotNull(aReset);
        assertEquals(5.0 * expectedShortGain, aReset.shortEwmaMsPerMin(), 1e-6);
        assertEquals(5.0 * expectedLongGain, aReset.longEwmaMsPerMin(), 1e-6);

        // Scope consumer exact window boundary, NaN/Inf/zero/negative unitCost handling, and oldest-consumer eviction
        WorkAttributionLedger<String> scopeLedger = new WorkAttributionLedger<>(
                3, 2, 100L, 100L, 30 * SEC, 10 * MIN, String::compareTo);
        scopeLedger.recordConsumption("w", "c1", Double.NaN, 10L);
        scopeLedger.recordConsumption("w", "c2", Double.POSITIVE_INFINITY, 20L);
        assertEquals(0.0, scopeLedger.attributedCostMsPerMin("c1", 20L), 1e-9);
        assertEquals(0.0, scopeLedger.attributedCostMsPerMin("c2", 20L), 1e-9);
        scopeLedger.recordConsumption("w", "c1", -5.0, 20L);
        assertEquals(0.0, scopeLedger.attributedCostMsPerMin("c1", 20L), 1e-9);
        // At now = 120 (dt = 100 == scopeWindowNanos), both c1 and c2 are still active
        assertEquals(2, scopeLedger.distinctConsumers("w", 120L));
        // Insert c3 at t=30 while c1(20) and c2(20) fill cap=2 -> evicts one oldest; refresh c2 at t=25 first so c1 is strictly oldest
        scopeLedger.recordConsumption("w", "c2", 0.0, 25L);
        scopeLedger.recordConsumption("w", "c3", 5 * MS, 30L);
        assertEquals(2, scopeLedger.distinctConsumers("w", 30L));
        // Verify c1 was the one evicted: at t=126 (c2 expired at >125, c3 still active until 130), adding c4 leaves 2 (c3 + c4)
        scopeLedger.recordConsumption("w", "c4", 5 * MS, 126L);
        assertEquals(2, scopeLedger.distinctConsumers("w", 126L));
        // At t=131 only c4 remains active
        assertEquals(1, scopeLedger.distinctConsumers("w", 131L));

        // Expired actors are evicted on new insert before LRU eviction of live actors
        WorkAttributionLedger<String> capLedger = new WorkAttributionLedger<>(
                2, 2, 100L, 100L, 30 * SEC, 10 * MIN, String::compareTo);
        capLedger.recordCharge("old", 10 * MS, 10L);
        capLedger.recordCharge("live", 10 * MS, 90L);
        // At t=150, "old" is expired (150 - 10 > 100) while "live" is active (150 - 90 = 60 <= 100)
        capLedger.recordCharge("fresh", 10 * MS, 150L);
        assertNull(capLedger.entry("old", 150L));
        assertNotNull(capLedger.entry("live", 150L));
        assertNotNull(capLedger.entry("fresh", 150L));
        assertEquals(2, capLedger.size());

        // P99 rank check across 100 actors (costs 1..100 ms -> ceil(0.99*100)-1 = index 98 -> 99th value, strictly < 100th)
        WorkAttributionLedger<Integer> p99Ledger = new WorkAttributionLedger<>(
                128, 128, 10 * MIN, 30 * MIN, 30 * SEC, 10 * MIN, Integer::compareTo);
        for (int i = 1; i <= 100; i++) {
            p99Ledger.recordCharge(i, i * MS, SEC);
        }
        double p99 = p99Ledger.costP99MsPerMin(SEC);
        double expected99 = p99Ledger.attributedCostMsPerMin(99, SEC);
        double expected100 = p99Ledger.attributedCostMsPerMin(100, SEC);
        assertEquals(expected99, p99, 1e-6);
        assertTrue(p99 < expected100);
    }
}
