package io.github.dailystruggle.anvil.kinematics;

import java.util.Objects;

/**
 * Unified setback-fenced primitive AABB hitbox history ring ({@code 16} slots,
 * {@code <= 350 ms} retention window, clamped rewind {@code <= 200 ms}) shared between
 * {@code CrowdOffloadCoordinator} and {@code KinematicTelemetryService}
 * ({@code goldleaf-ADR-056} {@code KTELEM-03}, {@code goldleaf-ADR-036}).
 *
 * <p>Calling {@link #purge()} on authoritative teleport, movement setback, dimension change, or
 * cross-shard handoff immediately invalidates all prior samples so stale pre-teleport geometry
 * cannot be rewound ({@code S-001}, {@code S-004}).</p>
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy goldleaf-ADR-036
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-001
 * @trace S-004
 */
public final class ActorHitboxRing {

  /** Fixed power-of-two sample capacity ({@code 16} ticks = {@code 800 ms} capacity, gated to {@code 350 ms}). */
  public static final int CAPACITY = 16;

  private static final int MASK = CAPACITY - 1;

  /** Hard retention ceiling in nanoseconds ({@code 350 ms}, {@code KTELEM-03}). */
  public static final long MAX_RETENTION_NANOS = 350_000_000L;

  /** Hard rewind ceiling in milliseconds ({@code 200 ms}, {@code KTELEM-03}). */
  public static final int HARD_MAX_REWIND_MS = 200;

  private final int configuredMaxRewindMs;
  private final long[] nanoTimes = new long[CAPACITY];
  private final double[] minXs = new double[CAPACITY];
  private final double[] minYs = new double[CAPACITY];
  private final double[] minZs = new double[CAPACITY];
  private final double[] maxXs = new double[CAPACITY];
  private final double[] maxYs = new double[CAPACITY];
  private final double[] maxZs = new double[CAPACITY];

  private int head; // index of next write
  private int count; // number of valid samples in [0, CAPACITY]
  private long purgeGeneration;

  public ActorHitboxRing() {
    this(HARD_MAX_REWIND_MS);
  }

  public ActorHitboxRing(int configuredMaxRewindMs) {
    if (configuredMaxRewindMs < 0 || configuredMaxRewindMs > HARD_MAX_REWIND_MS) {
      throw new IllegalArgumentException(
          "combat-rewind-max-ms must be in [0, "
              + HARD_MAX_REWIND_MS
              + "], got "
              + configuredMaxRewindMs);
    }
    this.configuredMaxRewindMs = configuredMaxRewindMs;
  }

  public int configuredMaxRewindMs() {
    return configuredMaxRewindMs;
  }

  public int sampleCount() {
    return count;
  }

  public long purgeGeneration() {
    return purgeGeneration;
  }

  /**
   * Appends a primitive AABB sample with {@code 0} heap allocations.
   */
  public void record(
      long nanoTime,
      double minX,
      double minY,
      double minZ,
      double maxX,
      double maxY,
      double maxZ) {
    int idx = head & MASK;
    nanoTimes[idx] = nanoTime;
    minXs[idx] = minX;
    minYs[idx] = minY;
    minZs[idx] = minZ;
    maxXs[idx] = maxX;
    maxYs[idx] = maxY;
    maxZs[idx] = maxZ;
    head = (head + 1) & MASK;
    if (count < CAPACITY) {
      count++;
    }
  }

  /**
   * Immediately purges all hitbox history on teleport, setback, dimension change, or handoff
   * ({@code S-001}, {@code KTELEM-03}).
   */
  public void purge() {
    count = 0;
    head = 0;
    purgeGeneration++;
  }

  /**
   * Queries the interpolated AABB at {@code targetNanoTime} relative to {@code nowNanoTime},
   * clamping rewind to {@code [0, min(requestedMaxRewindMs, configuredMaxRewindMs, 200)]} ms and
   * rejecting samples older than {@code 350 ms}.
   *
   * @return {@code true} if a valid sample was populated into {@code out}, {@code false} if empty,
   *     purged, or expired beyond {@code 350 ms}
   */
  public boolean queryRewound(
      long nowNanoTime, long targetNanoTime, int requestedMaxRewindMs, RewoundAabbCursor out) {
    Objects.requireNonNull(out, "out");
    if (count == 0) {
      return false;
    }

    int effectiveMaxMs =
        Math.max(0, Math.min(requestedMaxRewindMs, Math.min(configuredMaxRewindMs, HARD_MAX_REWIND_MS)));
    long maxRewindNanos = effectiveMaxMs * 1_000_000L;
    long minAllowedTarget = nowNanoTime - maxRewindNanos;
    long clampedTarget = Math.max(minAllowedTarget, Math.min(nowNanoTime, targetNanoTime));
    long retentionCutoff = nowNanoTime - MAX_RETENTION_NANOS;

    // Walk newest-to-oldest to find bracketing samples [older, newer] around clampedTarget.
    int newerIdx = -1;
    int olderIdx = -1;
    for (int i = 0; i < count; i++) {
      int idx = (head - 1 - i) & MASK;
      long t = nanoTimes[idx];
      if (t < retentionCutoff) {
        break;
      }
      if (t >= clampedTarget) {
        newerIdx = idx;
      } else {
        olderIdx = idx;
        break;
      }
    }

    if (newerIdx == -1 && olderIdx == -1) {
      return false;
    }

    long appliedRewindMicros = Math.max(0L, (nowNanoTime - clampedTarget) / 1_000L);
    if (newerIdx != -1 && olderIdx != -1) {
      long t0 = nanoTimes[olderIdx];
      long t1 = nanoTimes[newerIdx];
      long span = t1 - t0;
      double alpha = span > 0L ? (double) (clampedTarget - t0) / (double) span : 1.0;
      alpha = Math.max(0.0, Math.min(1.0, alpha));
      out.minX = lerp(minXs[olderIdx], minXs[newerIdx], alpha);
      out.minY = lerp(minYs[olderIdx], minYs[newerIdx], alpha);
      out.minZ = lerp(minZs[olderIdx], minZs[newerIdx], alpha);
      out.maxX = lerp(maxXs[olderIdx], maxXs[newerIdx], alpha);
      out.maxY = lerp(maxYs[olderIdx], maxYs[newerIdx], alpha);
      out.maxZ = lerp(maxZs[olderIdx], maxZs[newerIdx], alpha);
      out.sampleNanoTime = clampedTarget;
      out.appliedRewindMicros = appliedRewindMicros;
      out.interpolated = true;
      return true;
    }

    int chosen = newerIdx != -1 ? newerIdx : olderIdx;
    out.minX = minXs[chosen];
    out.minY = minYs[chosen];
    out.minZ = minZs[chosen];
    out.maxX = maxXs[chosen];
    out.maxY = maxYs[chosen];
    out.maxZ = maxZs[chosen];
    out.sampleNanoTime = nanoTimes[chosen];
    out.appliedRewindMicros = Math.max(0L, (nowNanoTime - nanoTimes[chosen]) / 1_000L);
    out.interpolated = false;
    return true;
  }

  private static double lerp(double a, double b, double alpha) {
    return a + (b - a) * alpha;
  }
}
