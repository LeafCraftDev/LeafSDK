package io.github.dailystruggle.anvil.audit;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Conditional in-memory hopper and container transfer condenser executed on RAM-staged audit
 * buffers before disk persistence ({@code goldleaf-ADR-055}, {@code REQ-GL-STOR-011}, {@code
 * S-004}).
 *
 * <p>Per container coordinate {@code (x, y, z)}, every non-{@code #hopper} mutation (such as a
 * player withdrawal or filter break) and every custom-NBT item ({@code metaId > 0}) acts as a
 * causal fence and passes through verbatim. Plain {@code #hopper} transfers within each fenced
 * window are classified into four testably reducible regimes:
 *
 * <ol>
 *   <li><b>Static filter / zero-net pass-through</b> ({@code net == 0}): collapses to {@code 0}
 *       disk events while leaving the static filter stack intact.
 *   <li><b>Monotonic farm accumulation or drain</b> ({@code remTotal == 0}, {@code addTotal == 0},
 *       or {@code |net| * 2 >= addTotal + remTotal}): condenses into a single net scaling event
 *       (chunked at {@link #MAX_EVENT_AMOUNT}), preserving exact {@code n} accumulated items minus
 *       any fenced player/system removals.
 *   <li><b>Periodic hopper/comparator clock</b> ({@code net != 0}, {@code addCount >= 2}, {@code
 *       remCount >= 2}, {@code >= 50%} of inter-event tick deltas within {@code +-1} tick of the
 *       modal cadence): condenses into a single net phase-delta event restoring exact clock phase.
 *   <li><b>Non-reducible transient RNG chatter</b> (mixed non-monotonic, non-periodic pass-through
 *       in a high-diversity container with {@code >= 6} distinct plain item types and residual
 *       {@code |net| <= 2}): suppressed in memory and accounted in {@link CondenseStats}.
 * </ol>
 *
 * @governedBy goldleaf-ADR-055
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-011
 * @trace S-004
 */
public final class LcauHopperCondenser {

  /** Maximum per-event item quantity fitting signed 16-bit wire/ring encoding. */
  public static final int MAX_EVENT_AMOUNT = Short.MAX_VALUE;

  /** Minimum distinct plain item types within one fenced window to classify erratic RNG pipes. */
  public static final int RNG_DISTINCT_ITEMS_THRESHOLD = 6;

  /** Maximum residual net count suppressed when a flow is classified as transient RNG chatter. */
  public static final int RNG_MAX_RESIDUAL_ABS = 2;

  private static final int PERIODIC_MIN_OPS_PER_SIGN = 2;
  private static final long PERIODIC_INTERVAL_TOLERANCE_TICKS = 1L;
  private static final int INTERVAL_HIST_SLOTS = 8;

  private LcauHopperCondenser() {}

  /** Observable condensation telemetry returned for every RAM-staging pass ({@code S-004}). */
  public record CondenseStats(
      int inputEvents,
      int outputEvents,
      int staticZeroNetDropped,
      int monotonicEventsCondensed,
      int periodicClockEventsCondensed,
      int rngChatterDropped,
      int residualNetCondensed) {

    public static final CondenseStats EMPTY = new CondenseStats(0, 0, 0, 0, 0, 0, 0);

    public int totalEventsRemoved() {
      return inputEvents - outputEvents;
    }
  }

  /** Result of condensing a materialized {@link List} of {@link AuditEvent}s. */
  public record CondenseResult(List<AuditEvent> events, CondenseStats stats) {}

  /** Result of in-place Structure-of-Arrays (SoA) condensation on a RAM staging buffer. */
  public record SoaCondenseResult(int newSize, CondenseStats stats) {}

  private record PosKey(int x, int y, int z) {}

  private record WorldPosKey(String worldId, int x, int y, int z) {}

  private static final class ItemFlow {
    final int itemStateId;
    long addTotal;
    long remTotal;
    int addCount;
    int remCount;
    int eventCount;
    long lastTick;
    long lastCauseId;
    String worldId;

    // Tiny bounded modal tick-interval histogram for O(1) periodicity detection.
    final long[] intervalCenters = new long[INTERVAL_HIST_SLOTS];
    final int[] intervalCounts = new int[INTERVAL_HIST_SLOTS];
    int intervalBuckets;
    int totalIntervals;

    ItemFlow(int itemStateId, String worldId) {
      this.itemStateId = itemStateId;
      this.worldId = worldId;
    }

    void record(long tick, int action, int amount, long causeId) {
      if (eventCount > 0 && tick >= lastTick) {
        long dt = tick - lastTick;
        totalIntervals++;
        boolean matched = false;
        for (int b = 0; b < intervalBuckets; b++) {
          if (Math.abs(dt - intervalCenters[b]) <= PERIODIC_INTERVAL_TOLERANCE_TICKS) {
            intervalCounts[b]++;
            matched = true;
            break;
          }
        }
        if (!matched && intervalBuckets < INTERVAL_HIST_SLOTS) {
          intervalCenters[intervalBuckets] = dt;
          intervalCounts[intervalBuckets] = 1;
          intervalBuckets++;
        }
      }
      int clamped = Math.max(0, amount);
      if (action == LcauArchiveFormat.ACTION_CONTAINER_ADD) {
        addCount++;
        addTotal += clamped;
      } else {
        remCount++;
        remTotal += clamped;
      }
      eventCount++;
      lastTick = tick;
      lastCauseId = causeId;
    }

    boolean isPeriodicCadence() {
      if (addCount < PERIODIC_MIN_OPS_PER_SIGN
          || remCount < PERIODIC_MIN_OPS_PER_SIGN
          || totalIntervals < 3) {
        return false;
      }
      int best = 0;
      for (int b = 0; b < intervalBuckets; b++) {
        if (intervalCounts[b] > best) {
          best = intervalCounts[b];
        }
      }
      return best * 2 >= totalIntervals;
    }
  }

  private static final class ContainerWindow {
    final PosKey pos;
    final Map<Integer, ItemFlow> items = new LinkedHashMap<>();

    ContainerWindow(PosKey pos) {
      this.pos = pos;
    }
  }

  private static final class MutableStats {
    int staticZeroNetDropped;
    int monotonicEventsCondensed;
    int periodicClockEventsCondensed;
    int rngChatterDropped;
    int residualNetCondensed;
  }

  @FunctionalInterface
  private interface EventSink {
    void emit(
        long tick,
        String worldId,
        int x,
        int y,
        int z,
        int actorId,
        int action,
        int oldState,
        int newState,
        int amount,
        long causeId);
  }

  /**
   * Conditionally condenses plain {@code #hopper} container transfers in {@code events} before disk
   * encoding while preserving causal fences, static filters, monotonic farm accumulation minus
   * removals, periodic clocks, and custom-NBT items verbatim.
   */
  public static CondenseResult condenseEvents(List<AuditEvent> events, int hopperActorId) {
    Objects.requireNonNull(events, "events");
    if (events.isEmpty() || hopperActorId <= 0) {
      return new CondenseResult(
          events, new CondenseStats(events.size(), events.size(), 0, 0, 0, 0, 0));
    }

    List<AuditEvent> out = new ArrayList<>(events.size());
    Map<WorldPosKey, ContainerWindow> pending = new LinkedHashMap<>();
    MutableStats stats = new MutableStats();
    EventSink sink =
        (tick, worldId, x, y, z, actorId, action, oldState, newState, amount, causeId) ->
            out.add(
                new AuditEvent(
                    tick,
                    worldId,
                    x,
                    y,
                    z,
                    actorId,
                    action,
                    oldState,
                    newState,
                    amount,
                    null,
                    causeId));

    for (AuditEvent e : events) {
      WorldPosKey wpos = new WorldPosKey(e.worldId(), e.x(), e.y(), e.z());
      boolean plainHopperTransfer =
          e.actorId() == hopperActorId
              && e.isContainerMutation()
              && (e.metaBytes() == null || e.metaBytes().length == 0);
      if (plainHopperTransfer) {
        ContainerWindow win =
            pending.computeIfAbsent(wpos, k -> new ContainerWindow(new PosKey(k.x(), k.y(), k.z())));
        ItemFlow flow =
            win.items.computeIfAbsent(e.oldState(), id -> new ItemFlow(id, e.worldId()));
        flow.record(e.tick(), e.action(), e.amount(), e.rootCauseId());
      } else {
        ContainerWindow fenced = pending.remove(wpos);
        if (fenced != null) {
          flushWindow(fenced, hopperActorId, stats, sink);
        }
        out.add(e);
      }
    }
    for (ContainerWindow rem : pending.values()) {
      flushWindow(rem, hopperActorId, stats, sink);
    }
    pending.clear();

    CondenseStats summary =
        new CondenseStats(
            events.size(),
            out.size(),
            stats.staticZeroNetDropped,
            stats.monotonicEventsCondensed,
            stats.periodicClockEventsCondensed,
            stats.rngChatterDropped,
            stats.residualNetCondensed);
    return new CondenseResult(out, summary);
  }

  /**
   * Conditionally condenses plain {@code #hopper} container transfers strictly in-place on a
   * Structure-of-Arrays (SoA) RAM staging buffer before {@link LcauArchiveEngine#appendRegionEpochSoa}
   * writes it to disk.
   *
   * <p>Because every condensed flow emits at most as many events as it consumed, the write cursor
   * never overtakes the read cursor ({@code outIdx <= i}).
   */
  public static SoaCondenseResult condenseSoa(
      int count,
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
      int hopperActorId) {
    if (count < 0) {
      throw new IllegalArgumentException("count must be >= 0: " + count);
    }
    if (count == 0 || hopperActorId <= 0) {
      return new SoaCondenseResult(count, new CondenseStats(count, count, 0, 0, 0, 0, 0));
    }
    if (ticks.length < count
        || xs.length < count
        || ys.length < count
        || zs.length < count
        || actors.length < count
        || actions.length < count
        || oldStates.length < count
        || newStates.length < count
        || amounts.length < count
        || metaIds.length < count
        || causeIds.length < count) {
      throw new IllegalArgumentException("SoA array length < count (" + count + ")");
    }

    // Fast pre-check: if no plain #hopper container transfer exists in the batch, 0 allocations!
    boolean hasPlainHopper = false;
    for (int i = 0; i < count; i++) {
      int act = actions[i] & 0xFF;
      if (actors[i] == hopperActorId
          && (act == LcauArchiveFormat.ACTION_CONTAINER_ADD
              || act == LcauArchiveFormat.ACTION_CONTAINER_REMOVE)
          && metaIds[i] <= 0) {
        hasPlainHopper = true;
        break;
      }
    }
    if (!hasPlainHopper) {
      return new SoaCondenseResult(count, new CondenseStats(count, count, 0, 0, 0, 0, 0));
    }

    Map<PosKey, ContainerWindow> pending = new LinkedHashMap<>();
    MutableStats stats = new MutableStats();
    int[] outIdx = {0};
    EventSink sink =
        (tick, worldId, x, y, z, actorId, action, oldState, newState, amount, causeId) -> {
          int dst = outIdx[0]++;
          ticks[dst] = tick;
          xs[dst] = x;
          ys[dst] = y;
          zs[dst] = z;
          actors[dst] = actorId;
          actions[dst] = (byte) action;
          oldStates[dst] = oldState;
          newStates[dst] = newState;
          amounts[dst] = amount;
          metaIds[dst] = 0;
          causeIds[dst] = causeId;
        };

    for (int i = 0; i < count; i++) {
      long tick = ticks[i];
      int x = xs[i];
      int y = ys[i];
      int z = zs[i];
      int actor = actors[i];
      int action = actions[i] & 0xFF;
      int oldState = oldStates[i];
      int newState = newStates[i];
      int amount = amounts[i];
      int metaId = metaIds[i];
      long causeId = causeIds[i];

      PosKey pos = new PosKey(x, y, z);
      boolean plainHopperTransfer =
          actor == hopperActorId
              && (action == LcauArchiveFormat.ACTION_CONTAINER_ADD
                  || action == LcauArchiveFormat.ACTION_CONTAINER_REMOVE)
              && metaId <= 0;
      if (plainHopperTransfer) {
        ContainerWindow win = pending.computeIfAbsent(pos, ContainerWindow::new);
        ItemFlow flow = win.items.computeIfAbsent(oldState, id -> new ItemFlow(id, null));
        flow.record(tick, action, amount, causeId);
      } else {
        ContainerWindow fenced = pending.remove(pos);
        if (fenced != null) {
          flushWindow(fenced, hopperActorId, stats, sink);
        }
        int dst = outIdx[0]++;
        ticks[dst] = tick;
        xs[dst] = x;
        ys[dst] = y;
        zs[dst] = z;
        actors[dst] = actor;
        actions[dst] = (byte) action;
        oldStates[dst] = oldState;
        newStates[dst] = newState;
        amounts[dst] = amount;
        metaIds[dst] = metaId;
        causeIds[dst] = causeId;
      }
    }
    for (ContainerWindow rem : pending.values()) {
      flushWindow(rem, hopperActorId, stats, sink);
    }
    pending.clear();

    CondenseStats summary =
        new CondenseStats(
            count,
            outIdx[0],
            stats.staticZeroNetDropped,
            stats.monotonicEventsCondensed,
            stats.periodicClockEventsCondensed,
            stats.rngChatterDropped,
            stats.residualNetCondensed);
    return new SoaCondenseResult(outIdx[0], summary);
  }

  private static void flushWindow(
      ContainerWindow win, int hopperActorId, MutableStats stats, EventSink sink) {
    int distinctItems = win.items.size();
    for (ItemFlow flow : win.items.values()) {
      long net = flow.addTotal - flow.remTotal;
      long absFlow = flow.addTotal + flow.remTotal;
      long absNet = Math.abs(net);

      // Regime 1: Static filter / zero-net pass-through -> 0 disk events.
      if (net == 0L) {
        stats.staticZeroNetDropped += flow.eventCount;
        continue;
      }

      // Regime 2: Monotonic scaling (farm accumulation or fuel drain) -> 1 net event (chunked).
      if (flow.remTotal == 0L || flow.addTotal == 0L || absNet * 2L >= absFlow) {
        int emitted = emitNetChunks(win.pos, flow, hopperActorId, net, sink);
        stats.monotonicEventsCondensed += Math.max(0, flow.eventCount - emitted);
        continue;
      }

      // Regime 3: Periodic hopper/comparator clock -> 1 net phase-delta event.
      if (flow.isPeriodicCadence()) {
        int emitted = emitNetChunks(win.pos, flow, hopperActorId, net, sink);
        stats.periodicClockEventsCondensed += Math.max(0, flow.eventCount - emitted);
        continue;
      }

      // Regime 4: High-diversity erratic non-periodic transient RNG chatter -> drop in RAM.
      if (distinctItems >= RNG_DISTINCT_ITEMS_THRESHOLD && absNet <= RNG_MAX_RESIDUAL_ABS) {
        stats.rngChatterDropped += flow.eventCount;
        continue;
      }

      // Fallback: preserve exact net delta for non-trivial or low-diversity container shifts.
      int emitted = emitNetChunks(win.pos, flow, hopperActorId, net, sink);
      stats.residualNetCondensed += Math.max(0, flow.eventCount - emitted);
    }
  }

  private static int emitNetChunks(
      PosKey pos, ItemFlow flow, int hopperActorId, long net, EventSink sink) {
    int action =
        net > 0L
            ? LcauArchiveFormat.ACTION_CONTAINER_ADD
            : LcauArchiveFormat.ACTION_CONTAINER_REMOVE;
    long remaining = Math.abs(net);
    int emitted = 0;
    while (remaining > 0L) {
      int chunk = (int) Math.min(MAX_EVENT_AMOUNT, remaining);
      sink.emit(
          flow.lastTick,
          flow.worldId,
          pos.x(),
          pos.y(),
          pos.z(),
          hopperActorId,
          action,
          flow.itemStateId,
          0,
          chunk,
          flow.lastCauseId);
      remaining -= chunk;
      emitted++;
    }
    return emitted;
  }
}
