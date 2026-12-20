package io.github.dailystruggle.anvil.kinematics;

/**
 * Reusable caller-allocated flyweight cursor populated by {@link ActorHitboxRing} rewind
 * queries with zero per-query heap allocation ({@code goldleaf-ADR-056} {@code KTELEM-03}).
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 */
public final class RewoundAabbCursor {

  public double minX;
  public double minY;
  public double minZ;
  public double maxX;
  public double maxY;
  public double maxZ;
  public long sampleNanoTime;
  public long appliedRewindMicros;
  public boolean interpolated;

  public void reset() {
    minX = 0.0;
    minY = 0.0;
    minZ = 0.0;
    maxX = 0.0;
    maxY = 0.0;
    maxZ = 0.0;
    sampleNanoTime = 0L;
    appliedRewindMicros = 0L;
    interpolated = false;
  }

  public double centerX() {
    return 0.5 * (minX + maxX);
  }

  public double centerY() {
    return 0.5 * (minY + maxY);
  }

  public double centerZ() {
    return 0.5 * (minZ + maxZ);
  }

  public double halfWidth() {
    return 0.5 * Math.max(maxX - minX, maxZ - minZ);
  }

  public double height() {
    return maxY - minY;
  }
}
