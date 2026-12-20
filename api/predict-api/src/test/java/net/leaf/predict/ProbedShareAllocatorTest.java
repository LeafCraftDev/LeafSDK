package net.leaf.predict;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit and property verification for {@link ProbedShareAllocator}.
 *
 * @governedBy ADR-087
 * @governedBy ADR-115
 * @governedBy ADR-123
 */
@DisplayName("ADR-123: ProbedShareAllocator Probed Shares, Pool Lending, Steering Weights, and Aging")
class ProbedShareAllocatorTest {

    private static final long MS = TimeUnit.MILLISECONDS.toNanos(1);
    private static final long SEC = TimeUnit.SECONDS.toNanos(1);

    private ProbedShareAllocator allocator;

    @BeforeEach
    void setUp() {
        allocator = new ProbedShareAllocator();
    }

    @Test
    @DisplayName("Pool bound Pi <= S_cfg * Theta and per-thread/loan caps hold across random topologies")
    void poolAndLoanBoundsHoldAcrossRandomTopologies() {
        Random rnd = new Random(12301L);

        for (int trial = 0; trial < 100; trial++) {
            allocator.reset();
            long sCfg = (4L + rnd.nextInt(15)) * MS;
            long sMin = 500_000L;
            int kCount = 1 + rnd.nextInt(12);
            int theta = 1 + rnd.nextInt(8);
            long now = (trial + 1L) * 20L * SEC;

            List<ProbedShareAllocator.GroupSignal> warmup = new ArrayList<>();
            for (int k = 0; k < kCount; k++) {
                warmup.add(new ProbedShareAllocator.GroupSignal(
                        "g" + k, 0.0, sCfg * 0.5, sCfg * 0.5, sCfg * 2.0, true, 0, false, true));
            }
            allocator.evaluate(sCfg, sMin, theta, false, false, warmup, now);
            allocator.evaluate(sCfg, sMin, theta, false, false, warmup, now + 60 * SEC);

            List<ProbedShareAllocator.GroupSignal> signals = new ArrayList<>();
            for (int k = 0; k < kCount; k++) {
                double cI = rnd.nextDouble() * (sCfg * 0.5);
                double cB = rnd.nextDouble() * sCfg;
                double qB = rnd.nextBoolean() ? rnd.nextDouble() * (2.5 * sCfg) : 0.0;
                int pop = rnd.nextInt(20);
                boolean breached = rnd.nextInt(8) == 0;
                boolean exclusive = rnd.nextBoolean();
                signals.add(new ProbedShareAllocator.GroupSignal(
                        "g" + k, cI, cB, cI + cB, qB, false, pop, breached, exclusive));
            }

            boolean externalOverload = rnd.nextInt(10) == 0;
            boolean permitsSat = rnd.nextInt(10) == 0;
            ProbedShareAllocator.AllocationSnapshot snap = allocator.evaluate(
                    sCfg, sMin, theta, externalOverload, permitsSat, signals, now + 120 * SEC);

            long expectedPi = sCfg * (long) Math.min(kCount, theta);
            assertEquals(expectedPi, snap.poolBudgetNanos());

            long sumSharesAndLoans = 0L;
            long sumBgSharesAndLoans = 0L;
            for (ProbedShareAllocator.GroupAllocation ga : snap.groups().values()) {
                sumSharesAndLoans += ga.shareNanos() + ga.loanNanos();
                sumBgSharesAndLoans += ga.backgroundShareNanos() + ga.loanNanos();
                assertTrue(ga.loanNanos() <= sCfg);
                assertTrue(ga.shareNanos() + ga.loanNanos() <= ProbedShareAllocator.MAX_BORROWED_TOTAL_NANOS
                        || ga.loanNanos() == 0L);
                if (ga.loanNanos() > 0L && ga.exclusiveThread()) {
                    long maxAllowedOuter = Math.min(2L * sCfg, ProbedShareAllocator.MAX_BORROWED_TOTAL_NANOS);
                    assertTrue(ga.outerThreadCeilingNanos() <= maxAllowedOuter);
                } else {
                    assertEquals(sCfg, ga.outerThreadCeilingNanos());
                }
            }
            assertTrue(sumSharesAndLoans <= expectedPi);
            assertTrue(sumBgSharesAndLoans <= expectedPi);
            assertTrue(snap.fairnessIndexJ() >= 0.0 && snap.fairnessIndexJ() <= 1.0);
        }
    }

    @Test
    @DisplayName("Contribution-gated breach cuts, populated 60 s cooldown, and 1/4 growth rate")
    void contributionGatedBreachCutsAndPopulationAwareGrowth() {
        long sCfg = 10 * MS;
        long sMin = MS;

        ProbedShareAllocator.AllocationSnapshot s0 = allocator.evaluate(
                sCfg, sMin, 4, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("pop", 0, 0, 0.2 * MS, 0, false, 8, false, true),
                        new ProbedShareAllocator.GroupSignal("empty", 0, 0, 0.2 * MS, 0, false, 0, false, true)
                ),
                10 * SEC);
        assertEquals(5 * MS, s0.groups().get("pop").shareNanos());
        assertEquals(5 * MS, s0.groups().get("empty").shareNanos());

        // Non-attributed breach (< S_cfg / 10) does not cut limit_k and increments breachesNotAttributedTotal
        ProbedShareAllocator.AllocationSnapshot sNonAttr = allocator.evaluate(
                sCfg, sMin, 4, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("pop", 0, 0, 0.2 * MS, 0, false, 8, true, true),
                        new ProbedShareAllocator.GroupSignal("empty", 0, 0, 0.2 * MS, 0, false, 0, false, true)
                ),
                12 * SEC);
        assertEquals(5 * MS, sNonAttr.groups().get("pop").shareNanos());
        assertEquals(1L, sNonAttr.breachesNotAttributedTotal());
        assertEquals(1L, allocator.breachesNotAttributedTotal());

        // Attributed breach halves both to 2.5 ms
        ProbedShareAllocator.AllocationSnapshot sBreach = allocator.evaluate(
                sCfg, sMin, 4, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("pop", 0, 2 * MS, 2 * MS, 0, false, 8, true, true),
                        new ProbedShareAllocator.GroupSignal("empty", 0, 2 * MS, 2 * MS, 0, false, 0, true, true)
                ),
                20 * SEC);
        assertEquals(2_500_000L, sBreach.groups().get("pop").shareNanos());

        // 30 s after breach (< 60 s cooldown): populated group holds while empty group grows
        ProbedShareAllocator.AllocationSnapshot sAfter30s = allocator.evaluate(
                sCfg, sMin, 4, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("pop", 0, 0, 0, 0, false, 8, false, true),
                        new ProbedShareAllocator.GroupSignal("empty", 0, 0, 0, 0, false, 0, false, true)
                ),
                50 * SEC);
        assertEquals(2_500_000L, sAfter30s.groups().get("pop").shareNanos());
        assertTrue(sAfter30s.groups().get("empty").shareNanos() > 2_500_000L);
    }

    @Test
    @DisplayName("Split/merge state transfer, steering weights, candidate aging, and counters")
    void splitMergeSteeringAndCandidateAging() {
        long sCfg = 10 * MS;
        long sMin = MS;

        allocator.evaluate(sCfg, sMin, 2, false, false,
                List.of(new ProbedShareAllocator.GroupSignal("A", 0, 0, 0, 10 * MS, true, 0, false, true)),
                10 * SEC);
        allocator.evaluate(sCfg, sMin, 2, false, false,
                List.of(new ProbedShareAllocator.GroupSignal("A", 0, 0, 0, 10 * MS, true, 0, false, true)),
                70 * SEC);
        assertEquals((double) sCfg, allocator.currentGroupLimitNanos("A"), 1.0);

        allocator.recordSplit("A", "C", sCfg, 70 * SEC);
        assertEquals(5.0 * MS, allocator.currentGroupLimitNanos("C"), 1.0);

        allocator.recordMerge("A", "C", 70 * SEC);
        assertEquals(5.0 * MS, allocator.currentGroupLimitNanos("A"), 1.0);

        ProbedShareAllocator.AllocationSnapshot snap = allocator.latestSnapshot();
        assertTrue(snap.steeringWeightForGroup("A", false).shouldProcessNow());
        assertFalse(snap.steeringWeightForGroup("unowned", true).shouldProcessNow());
        assertTrue(snap.steeringWeightForGroup("unowned", false).shouldProcessNow());

        assertFalse(ProbedShareAllocator.isCandidateAged(7, 59 * SEC));
        assertTrue(ProbedShareAllocator.isCandidateAged(8, 10 * SEC));
        assertTrue(ProbedShareAllocator.isCandidateAged(1, 60 * SEC));

        allocator.recordCandidateDeferred();
        allocator.recordCandidateAged();
        assertEquals(1L, allocator.deferredTotal());
        assertEquals(1L, allocator.agedTotal());

        assertEquals(0, allocator.trackedGroupCount(200 * SEC));
        allocator.reset();
        assertEquals(0L, allocator.deferredTotal());
        assertEquals(0L, allocator.agedTotal());
    }

    @Test
    @DisplayName("Pool loans, caps, overload vetoes, exact fairness/exposure math, scaling, and split/merge edge cases")
    void poolLoansOverloadVetoesFairnessExposureAndEdgeCases() {
        long sCfg = 10 * MS;
        long sMin = MS;

        // Custom default sync constructor & empty signal snapshot
        ProbedShareAllocator custom = new ProbedShareAllocator(12 * MS);
        assertEquals(12 * MS, custom.latestSnapshot().configuredSyncNanos());
        ProbedShareAllocator.AllocationSnapshot emptySnap = custom.evaluate(
                12 * MS, sMin, 2, false, false, List.of(), SEC);
        assertEquals(0, emptySnap.activeGroups());
        assertEquals(0L, emptySnap.poolBudgetNanos());
        assertEquals(1.0, emptySnap.fairnessIndexJ(), 1e-9);
        assertEquals(0.0, emptySnap.bystanderExposureMs(), 1e-9);

        // Two groups with theta = 2 (Pi = 20 ms): grow "borrower" to ceiling (10 ms) while "donor" starts at 5 ms -> L = 5 ms
        allocator.evaluate(sCfg, sMin, 2, false, false,
                List.of(new ProbedShareAllocator.GroupSignal("borrower", 0, 0, 0, 18 * MS, true, 0, false, true)),
                10 * SEC);
        allocator.evaluate(sCfg, sMin, 2, false, false,
                List.of(new ProbedShareAllocator.GroupSignal("borrower", 0, 0, 0, 18 * MS, true, 0, false, true)),
                70 * SEC);
        assertEquals((double) sCfg, allocator.currentGroupLimitNanos("borrower"), 1.0);
        assertEquals(1, allocator.trackedGroupCount(130 * SEC)); // exact 60s idle boundary -> still tracked
        assertEquals(0, allocator.trackedGroupCount(130 * SEC + 1L)); // past 60s -> evicted

        // Re-grow borrower to ceiling and introduce idle donor (5 ms share -> lendablePoolL = 5 ms)
        allocator.evaluate(sCfg, sMin, 2, false, false,
                List.of(new ProbedShareAllocator.GroupSignal("borrower", 0, 0, 0, 18 * MS, true, 0, false, true)),
                10 * SEC);
        allocator.evaluate(sCfg, sMin, 2, false, false,
                List.of(new ProbedShareAllocator.GroupSignal("borrower", 0, 0, 0, 18 * MS, true, 0, false, true)),
                70 * SEC);
        ProbedShareAllocator.AllocationSnapshot loanSnap = allocator.evaluate(
                sCfg, sMin, 2, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("borrower", 2 * MS, 4 * MS, 4 * MS, 16 * MS, true, 4, false, true),
                        new ProbedShareAllocator.GroupSignal("donor", 1 * MS, 2 * MS, 2 * MS, 0, false, 12, false, true)
                ),
                80 * SEC);
        assertEquals(20 * MS, loanSnap.poolBudgetNanos());
        assertEquals(5 * MS, loanSnap.lendablePoolNanos());
        ProbedShareAllocator.GroupAllocation bAlloc = loanSnap.groups().get("borrower");
        ProbedShareAllocator.GroupAllocation dAlloc = loanSnap.groups().get("donor");
        // nextLoanLimit = 0 + max(sMin=1ms, stdRate=0.18ms/s) = 1ms; qExcess = 16ms - 8ms = 8ms -> loan = 1ms
        assertEquals(1 * MS, bAlloc.loanNanos());
        assertEquals(1 * MS, loanSnap.totalLentNanos());
        assertEquals(11 * MS, bAlloc.effectiveGroupBudgetNanos());
        assertEquals(11 * MS, bAlloc.outerThreadCeilingNanos());
        assertEquals(0L, dAlloc.loanNanos());
        assertEquals(sCfg, dAlloc.outerThreadCeilingNanos());

        // Exact weight, adjustedWeight, maxAdjustedWeightWithQueuedWork, Jain's J, and bystander exposure E
        double expectedWb = (double) (8 * MS + 1 * MS) / (double) sCfg; // 0.9
        double expectedWPrimeB = expectedWb / (1.0 + 4.0 / 4.0); // 0.45
        double expectedWd = (double) (4 * MS) / (double) sCfg; // 0.4
        double expectedWPrimeD = expectedWd / (1.0 + 12.0 / 4.0); // 0.1
        assertEquals(expectedWb, bAlloc.weight(), 1e-9);
        assertEquals(expectedWPrimeB, bAlloc.adjustedWeight(), 1e-9);
        assertEquals(expectedWd, dAlloc.weight(), 1e-9);
        assertEquals(expectedWPrimeD, dAlloc.adjustedWeight(), 1e-9);
        assertEquals(expectedWPrimeB, loanSnap.maxAdjustedWeightWithQueuedWork(), 1e-9);
        // Jain's J: x_b = 6/10 = 0.6, x_d = 3/5 = 0.6 -> equal ratios => J = 1.0
        assertEquals(1.0, loanSnap.fairnessIndexJ(), 1e-9);
        // Bystander exposure E: (4 * 4ms + 12 * 2ms) / (4 + 12) = 40 / 16 = 2.5 ms
        assertEquals(2.5, loanSnap.bystanderExposureMs(), 1e-9);

        // SteeringWeight boundary checks (null groupId, permitsSaturated, exact 0.5 threshold)
        assertTrue(loanSnap.steeringWeightForGroup(null, false).shouldProcessNow());
        assertFalse(loanSnap.steeringWeightForGroup(null, true).shouldProcessNow());
        assertTrue(new ProbedShareAllocator.SteeringWeight(0.5, 0.25, 0.5).shouldProcessNow());
        assertFalse(new ProbedShareAllocator.SteeringWeight(0.49, 0.5, 0.5).shouldProcessNow());
        assertFalse(new ProbedShareAllocator.SteeringWeight(0.8, 0.24, 0.5).shouldProcessNow());

        // External overload vetoes loans immediately and for OVERLOAD_VETO_WINDOW_NANOS (5 s)
        ProbedShareAllocator.AllocationSnapshot vetoNow = allocator.evaluate(
                sCfg, sMin, 2, true, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("borrower", 0, 4 * MS, 4 * MS, 18 * MS, true, 0, false, true),
                        new ProbedShareAllocator.GroupSignal("donor", 0, 1 * MS, 1 * MS, 0, false, 0, false, true)
                ),
                81 * SEC);
        assertEquals(0L, vetoNow.totalLentNanos());
        // 4s later (< 5s veto window) still vetoed
        ProbedShareAllocator.AllocationSnapshot veto4s = allocator.evaluate(
                sCfg, sMin, 2, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("borrower", 0, 4 * MS, 4 * MS, 18 * MS, true, 0, false, true),
                        new ProbedShareAllocator.GroupSignal("donor", 0, 1 * MS, 1 * MS, 0, false, 0, false, true)
                ),
                85 * SEC);
        assertEquals(0L, veto4s.totalLentNanos());
        // permitsSaturated and !exclusiveThread also veto loans
        ProbedShareAllocator.AllocationSnapshot satVeto = allocator.evaluate(
                sCfg, sMin, 2, false, true,
                List.of(
                        new ProbedShareAllocator.GroupSignal("borrower", 0, 4 * MS, 4 * MS, 18 * MS, true, 0, false, true),
                        new ProbedShareAllocator.GroupSignal("donor", 0, 1 * MS, 1 * MS, 0, false, 0, false, true)
                ),
                90 * SEC);
        assertEquals(0L, satVeto.totalLentNanos());
        ProbedShareAllocator.AllocationSnapshot nonExclVeto = allocator.evaluate(
                sCfg, sMin, 2, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("borrower", 0, 4 * MS, 4 * MS, 18 * MS, true, 0, false, false),
                        new ProbedShareAllocator.GroupSignal("donor", 0, 1 * MS, 1 * MS, 0, false, 0, false, true)
                ),
                91 * SEC);
        assertEquals(0L, nonExclVeto.totalLentNanos());

        // Pool scaling when sumRawShares > poolPi (theta = 1 < kCount = 2) and non-equal Jain's J (< 1.0)
        ProbedShareAllocator.AllocationSnapshot scaledSnap = allocator.evaluate(
                sCfg, sMin, 1, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("borrower", 1 * MS, 7 * MS, 7 * MS, 0, false, 0, false, true),
                        new ProbedShareAllocator.GroupSignal("donor", 0, 1 * MS, 1 * MS, 0, false, 0, false, true)
                ),
                92 * SEC);
        assertEquals(sCfg, scaledSnap.poolBudgetNanos());
        assertTrue(scaledSnap.groups().get("borrower").shareNanos() + scaledSnap.groups().get("donor").shareNanos() <= sCfg);
        assertTrue(scaledSnap.fairnessIndexJ() < 0.99 && scaledSnap.fairnessIndexJ() > 0.5);
        assertTrue(scaledSnap.maxAdjustedWeightWithQueuedWork() > 0.0); // falls back to maxAdjWeightAny

        // Exact attribution boundary (== S_cfg / 10 = 1 ms attributes breach), populated cooldown growth, and loan halving
        allocator.reset();
        assertEquals(0, allocator.trackedGroupCount(100 * SEC));
        allocator.evaluate(sCfg, sMin, 4, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("gPop", 0, 0, 0, 0, false, 2, false, true),
                        new ProbedShareAllocator.GroupSignal("gOne", 0, 0, 0, 0, false, 1, false, true)
                ),
                10 * SEC);
        // Exactly S_cfg / 10 (1 ms) attributes breach -> halves limit from 5ms to 2.5ms
        ProbedShareAllocator.AllocationSnapshot exactAttr = allocator.evaluate(
                sCfg, sMin, 4, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("gPop", 0, 0, 1 * MS, 0, false, 2, true, true),
                        new ProbedShareAllocator.GroupSignal("gOne", 0, 0, 1 * MS, 0, false, 1, true, true)
                ),
                20 * SEC);
        assertEquals(2_500_000L, exactAttr.groups().get("gPop").shareNanos());
        assertEquals(0L, exactAttr.breachesNotAttributedTotal());
        // Keep groups alive at 50s (within 60s idle expiry and still within 60s populated cooldown -> gPop holds at 2.5 ms)
        ProbedShareAllocator.AllocationSnapshot midCooldown = allocator.evaluate(
                sCfg, sMin, 4, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("gPop", 0, 0, 0, 0, false, 2, false, true),
                        new ProbedShareAllocator.GroupSignal("gOne", 0, 0, 0, 0, false, 1, false, true)
                ),
                50 * SEC);
        assertEquals(2_500_000L, midCooldown.groups().get("gPop").shareNanos());
        // At 90s (> 80s cooldown end by 10s), gPop grows at 0.25 * stdRate * 10s = 0.25 * 0.18ms * 10 = +450_000 ns
        // while gOne (population == 1) grows at full stdRate -> capped at sCfg (10 ms)
        ProbedShareAllocator.AllocationSnapshot afterCooldown = allocator.evaluate(
                sCfg, sMin, 4, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("gPop", 0, 0, 0, 0, false, 2, false, true),
                        new ProbedShareAllocator.GroupSignal("gOne", 0, 0, 0, 0, false, 1, false, true)
                ),
                90 * SEC);
        assertEquals(2_950_000L, afterCooldown.groups().get("gPop").shareNanos());
        assertEquals(sCfg, afterCooldown.groups().get("gOne").shareNanos());

        // Pro-rata loan scaling when sumLoanRequests > lendablePoolL and 25 ms MAX_BORROWED_TOTAL_NANOS cap
        allocator.reset();
        long sCfg20 = 20 * MS;
        allocator.evaluate(sCfg20, sMin, 3, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("b1", 0, 0, 0, 30 * MS, true, 0, false, true),
                        new ProbedShareAllocator.GroupSignal("b2", 0, 0, 0, 30 * MS, true, 0, false, true)
                ),
                10 * SEC);
        allocator.evaluate(sCfg20, sMin, 3, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("b1", 0, 0, 0, 30 * MS, true, 0, false, true),
                        new ProbedShareAllocator.GroupSignal("b2", 0, 0, 0, 30 * MS, true, 0, false, true)
                ),
                70 * SEC);
        // Step loans up across evaluations until b1 + b2 compete for lendablePoolL = 10ms (from donor at 10ms) and cap25 = 5ms each
        ProbedShareAllocator.AllocationSnapshot cap25Snap = null;
        for (int step = 1; step <= 6; step++) {
            cap25Snap = allocator.evaluate(
                    sCfg20, sMin, 3, false, false,
                    List.of(
                            new ProbedShareAllocator.GroupSignal("b1", 0, 0, 0, 30 * MS, true, 0, false, true),
                            new ProbedShareAllocator.GroupSignal("b2", 0, 0, 0, 30 * MS, true, 0, false, true),
                            new ProbedShareAllocator.GroupSignal("d", 0, 0, 0, 0, false, 0, false, true)
                    ),
                    (70 + step) * SEC);
        }
        assertNotNull(cap25Snap);
        // Donor grew from 10ms over 5s by 5 * 0.38ms = 1.9ms -> lendablePoolL = 8.1ms split equally across b1 & b2 (4.05ms each)
        assertEquals(4_050_000L, cap25Snap.groups().get("b1").loanNanos());
        assertEquals(4_050_000L, cap25Snap.groups().get("b2").loanNanos());
        assertEquals(8_100_000L, cap25Snap.totalLentNanos());
        assertTrue(cap25Snap.totalLentNanos() <= cap25Snap.lendablePoolNanos());

        // Single borrower with ample lendablePoolL hits exact 25 ms MAX_BORROWED_TOTAL_NANOS outer ceiling (20ms + 5ms)
        ProbedShareAllocator.AllocationSnapshot singleCap25 = allocator.evaluate(
                sCfg20, sMin, 3, false, false,
                List.of(
                        new ProbedShareAllocator.GroupSignal("b1", 0, 0, 0, 30 * MS, true, 0, false, true),
                        new ProbedShareAllocator.GroupSignal("b2", 0, 0, 0, 0, false, 0, false, true),
                        new ProbedShareAllocator.GroupSignal("d", 0, 0, 0, 0, false, 0, false, true)
                ),
                77 * SEC);
        assertEquals(5 * MS, singleCap25.groups().get("b1").loanNanos());
        assertEquals(25 * MS, singleCap25.groups().get("b1").outerThreadCeilingNanos());

        // recordSplit with unknown parent and recordMerge into unknown survivor + reset clears overload/breach counters
        allocator.recordSplit("missing-parent", "orphan-child", sCfg, 100 * SEC);
        assertEquals(5.0 * MS, allocator.currentGroupLimitNanos("orphan-child"), 1.0);
        allocator.recordMerge("new-survivor", "orphan-child", 100 * SEC);
        assertNull(allocator.currentGroupLimitNanos("orphan-child"));
        assertEquals(5.0 * MS, allocator.currentGroupLimitNanos("new-survivor"), 1.0);

        // Verify reset clears lastAnyOverloadNanos and breachesNotAttributedTotal
        allocator.evaluate(sCfg, sMin, 2, true, false,
                List.of(new ProbedShareAllocator.GroupSignal("x", 0, 0, 0, 0, false, 0, true, true)),
                100 * SEC);
        assertEquals(1L, allocator.breachesNotAttributedTotal());
        allocator.reset();
        assertEquals(0L, allocator.breachesNotAttributedTotal());
        assertEquals(0, allocator.trackedGroupCount(100 * SEC));
    }
}
