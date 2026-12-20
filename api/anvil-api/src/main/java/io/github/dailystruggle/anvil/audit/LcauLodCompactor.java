package io.github.dailystruggle.anvil.audit;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Pure Java 17 actor-safe net-delta Level-of-Detail (LOD) folder and adaptive Hot-window
 * anti-flood burst coalescer for {@code LCAU-1.0} ({@code goldleaf-ADR-055} {@code AUDIT-10}).
 *
 * <p>Within each time bucket, consecutive same-actor voxel mutations on {@code (x, y, z)} fold to
 * {@code (firstOldState -> finalNewState)} and cancel to {@code 0 B} when {@code firstOldState ==
 * finalNewState}; consecutive same-actor container mutations net per {@code itemStateId} and cancel
 * on zero net delta. Intervening mutations by a different actor flush the prior actor's run first
 * so cross-actor ordering and {@code preserve-newer} conflict outcomes stay exact ({@code L_inf =
 * 0}). Irreversible forensic events (signs, chat, commands, entity kills, hanging entities) pass
 * through verbatim.</p>
 *
 * @governedBy goldleaf-ADR-055
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-011
 * @trace S-004
 */
public final class LcauLodCompactor {

  public static final long TICKS_PER_MINUTE = 1_200L;
  public static final long TICKS_PER_HOUR = 72_000L;
  public static final long TICKS_PER_DAY = 1_728_000L;

  /** Outcome of adaptive Hot-window per-{@code (actorId, chunk)} anti-flood coalescing. */
  public record BurstCoalesceResult(
      List<AuditEvent> events, int flaggedActorChunks, int eventsCollapsed) {}

  private record ActorChunkKey(int actorId, int chunkX, int chunkZ) {}

  private record PosKey(String worldId, int x, int y, int z) {}

  private static final class VoxelRun {
    final int actorId;
    final AuditEvent first;
    AuditEvent latest;

    VoxelRun(AuditEvent first) {
      this.actorId = first.actorId();
      this.first = first;
      this.latest = first;
    }
  }

  private static final class ContainerRun {
    final int actorId;
    final String worldId;
    final int x;
    final int y;
    final int z;
    long latestTick;
    final long rootCauseId;
    final Map<Integer, Long> netByItem = new LinkedHashMap<>();

    ContainerRun(AuditEvent first) {
      this.actorId = first.actorId();
      this.worldId = first.worldId();
      this.x = first.x();
      this.y = first.y();
      this.z = first.z();
      this.latestTick = first.tick();
      this.rootCauseId = first.rootCauseId();
      add(first);
    }

    void add(AuditEvent e) {
      this.latestTick = e.tick();
      long signed =
          e.action() == LcauArchiveFormat.ACTION_CONTAINER_ADD
              ? (long) e.amount()
              : -(long) e.amount();
      this.netByItem.merge(e.oldState(), signed, Long::sum);
    }
  }

  private LcauLodCompactor() {}

  /**
   * Folds {@code events} into actor-safe net deltas within fixed {@code bucketWidthTicks} windows,
   * preserving exact end-of-bucket voxel/container state ({@code L_inf = 0}), cross-actor conflict
   * boundaries, and irreversible forensic events ({@code AUDIT-10}).
   */
  public static List<AuditEvent> collapseActorSafe(List<AuditEvent> events, long bucketWidthTicks) {
    Objects.requireNonNull(events, "events");
    if (bucketWidthTicks < 1L) {
      throw new IllegalArgumentException(
          "bucketWidthTicks must be >= 1, got: " + bucketWidthTicks);
    }
    if (events.isEmpty()) {
      return List.of();
    }
    List<AuditEvent> sorted = new ArrayList<>(events);
    sorted.sort(Comparator.comparingLong(AuditEvent::tick));

    List<AuditEvent> out = new ArrayList<>(sorted.size());
    int start = 0;
    long curBucket = Math.floorDiv(sorted.get(0).tick(), bucketWidthTicks);
    for (int i = 1; i < sorted.size(); i++) {
      long b = Math.floorDiv(sorted.get(i).tick(), bucketWidthTicks);
      if (b != curBucket) {
        collapseSliceActorSafe(sorted, start, i, null, out);
        start = i;
        curBucket = b;
      }
    }
    collapseSliceActorSafe(sorted, start, sorted.size(), null, out);
    out.sort(Comparator.comparingLong(AuditEvent::tick));
    return out;
  }

  /**
   * Selectively folds only {@code (actorId, chunk)} streams whose event count exceeds {@code
   * actorChunkThreshold} while keeping all non-burst actors and chunks strictly untouched
   * ({@code AUDIT-10}).
   */
  public static BurstCoalesceResult coalesceBurstActors(
      List<AuditEvent> events, int actorChunkThreshold) {
    Objects.requireNonNull(events, "events");
    if (actorChunkThreshold < 1) {
      throw new IllegalArgumentException(
          "actorChunkThreshold must be >= 1, got: " + actorChunkThreshold);
    }
    if (events.size() <= actorChunkThreshold) {
      return new BurstCoalesceResult(events, 0, 0);
    }
    Map<ActorChunkKey, Integer> counts = new HashMap<>();
    for (AuditEvent e : events) {
      if (!e.isVoxelMutation() && !e.isContainerMutation()) {
        continue;
      }
      ActorChunkKey key =
          new ActorChunkKey(e.actorId(), Math.floorDiv(e.x(), 16), Math.floorDiv(e.z(), 16));
      counts.merge(key, 1, Integer::sum);
    }
    Set<ActorChunkKey> burstKeys = new HashSet<>();
    for (Map.Entry<ActorChunkKey, Integer> entry : counts.entrySet()) {
      if (entry.getValue() > actorChunkThreshold) {
        burstKeys.add(entry.getKey());
      }
    }
    if (burstKeys.isEmpty()) {
      return new BurstCoalesceResult(events, 0, 0);
    }

    List<AuditEvent> sorted = new ArrayList<>(events);
    sorted.sort(Comparator.comparingLong(AuditEvent::tick));
    List<AuditEvent> out = new ArrayList<>(sorted.size());
    collapseSliceActorSafe(sorted, 0, sorted.size(), burstKeys, out);
    out.sort(Comparator.comparingLong(AuditEvent::tick));
    int collapsed = Math.max(0, events.size() - out.size());
    return new BurstCoalesceResult(out, burstKeys.size(), collapsed);
  }

  private static void collapseSliceActorSafe(
      List<AuditEvent> sorted,
      int start,
      int end,
      Set<ActorChunkKey> onlyCollapseKeys,
      List<AuditEvent> out) {
    Map<PosKey, VoxelRun> activeVoxels = new LinkedHashMap<>();
    Map<PosKey, ContainerRun> activeContainers = new LinkedHashMap<>();

    for (int i = start; i < end; i++) {
      AuditEvent e = sorted.get(i);
      if (e.isVoxelMutation()) {
        PosKey pk = new PosKey(e.worldId(), e.x(), e.y(), e.z());
        boolean collapsible = isCollapsible(e, onlyCollapseKeys);
        VoxelRun cur = activeVoxels.get(pk);
        if (!collapsible) {
          if (cur != null) {
            flushVoxelRun(cur, out);
            activeVoxels.remove(pk);
          }
          out.add(e);
        } else if (cur == null) {
          activeVoxels.put(pk, new VoxelRun(e));
        } else if (cur.actorId == e.actorId()) {
          cur.latest = e;
        } else {
          flushVoxelRun(cur, out);
          activeVoxels.put(pk, new VoxelRun(e));
        }
      } else if (e.isContainerMutation()) {
        PosKey pk = new PosKey(e.worldId(), e.x(), e.y(), e.z());
        boolean collapsible = isCollapsible(e, onlyCollapseKeys);
        ContainerRun cur = activeContainers.get(pk);
        if (!collapsible) {
          if (cur != null) {
            flushContainerRun(cur, out);
            activeContainers.remove(pk);
          }
          out.add(e);
        } else if (cur == null) {
          activeContainers.put(pk, new ContainerRun(e));
        } else if (cur.actorId == e.actorId()) {
          cur.add(e);
        } else {
          flushContainerRun(cur, out);
          activeContainers.put(pk, new ContainerRun(e));
        }
      } else {
        out.add(e);
      }
    }
    for (VoxelRun run : activeVoxels.values()) {
      flushVoxelRun(run, out);
    }
    for (ContainerRun run : activeContainers.values()) {
      flushContainerRun(run, out);
    }
  }

  private static boolean isCollapsible(AuditEvent e, Set<ActorChunkKey> onlyCollapseKeys) {
    if (onlyCollapseKeys == null) {
      return true;
    }
    return onlyCollapseKeys.contains(
        new ActorChunkKey(e.actorId(), Math.floorDiv(e.x(), 16), Math.floorDiv(e.z(), 16)));
  }

  private static void flushVoxelRun(VoxelRun run, List<AuditEvent> out) {
    int oldState = run.first.oldState();
    int newState = run.latest.newState();
    if (oldState == newState) {
      return;
    }
    if (run.first == run.latest) {
      out.add(run.first);
      return;
    }
    int action =
        oldState == 0 && newState != 0
            ? LcauArchiveFormat.ACTION_BLOCK_PLACE
            : (oldState != 0 && newState == 0
                ? LcauArchiveFormat.ACTION_BLOCK_BREAK
                : LcauArchiveFormat.ACTION_BLOCK_CHANGE);
    out.add(
        new AuditEvent(
            run.latest.tick(),
            run.latest.worldId(),
            run.latest.x(),
            run.latest.y(),
            run.latest.z(),
            run.actorId,
            action,
            oldState,
            newState,
            0,
            run.latest.metaBytes(),
            run.first.rootCauseId()));
  }

  private static void flushContainerRun(ContainerRun run, List<AuditEvent> out) {
    for (Map.Entry<Integer, Long> entry : run.netByItem.entrySet()) {
      long net = entry.getValue();
      if (net == 0L) {
        continue;
      }
      int action =
          net > 0L
              ? LcauArchiveFormat.ACTION_CONTAINER_ADD
              : LcauArchiveFormat.ACTION_CONTAINER_REMOVE;
      int amount = (int) Math.min(Integer.MAX_VALUE, Math.abs(net));
      out.add(
          new AuditEvent(
              run.latestTick,
              run.worldId,
              run.x,
              run.y,
              run.z,
              run.actorId,
              action,
              entry.getKey(),
              0,
              amount,
              null,
              run.rootCauseId));
    }
  }
}
