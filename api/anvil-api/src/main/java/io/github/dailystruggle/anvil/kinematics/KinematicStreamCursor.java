package io.github.dailystruggle.anvil.kinematics;

import java.util.Objects;

/**
 * Lock-free off-tick SPMC monotonic read cursor over an {@link ActorKinematicRing}
 * ({@code goldleaf-ADR-056} {@code KTELEM-05}).
 *
 * <p>Drains frames into a caller-supplied reusable {@link KinematicFrameCursor} with {@code 0}
 * per-frame heap allocations, never blocks the writer, and tracks exact skipped frame counts
 * ({@link #lastDroppedFrames()} / {@link #totalDroppedFrames()}) whenever the writer laps a slow
 * consumer ({@code S-004}).</p>
 *
 * @governedBy goldleaf-ADR-056
 * @governedBy ADR-115
 * @trace REQ-GL-OPS-010
 * @trace S-004
 * @trace S-005
 */
public final class KinematicStreamCursor {

  /** Zero-allocation callback receiving each drained frame via the caller's scratch cursor. */
  @FunctionalInterface
  public interface KinematicFrameVisitor {
    void accept(KinematicFrameCursor frame);
  }

  private final ActorKinematicRing ring;
  private long readSeq;
  private long lastDroppedFrames;
  private long totalDroppedFrames;

  /** Creates a cursor positioned at the ring's current {@link ActorKinematicRing#writeSequence()}. */
  public KinematicStreamCursor(ActorKinematicRing ring) {
    this(ring, Objects.requireNonNull(ring, "ring").writeSequence());
  }

  /** Creates a cursor positioned at explicit {@code initialReadSeq} ({@code >= 0}). */
  public KinematicStreamCursor(ActorKinematicRing ring, long initialReadSeq) {
    this.ring = Objects.requireNonNull(ring, "ring");
    if (initialReadSeq < 0L) {
      throw new IllegalArgumentException("initialReadSeq must be >= 0, got " + initialReadSeq);
    }
    this.readSeq = initialReadSeq;
  }

  public long readSequence() {
    return readSeq;
  }

  /** Exact number of overwritten frames skipped during the most recent {@link #drain} call. */
  public long lastDroppedFrames() {
    return lastDroppedFrames;
  }

  /** Cumulative number of overwritten frames skipped across all {@link #drain} calls. */
  public long totalDroppedFrames() {
    return totalDroppedFrames;
  }

  /**
   * Drains up to {@code maxFrames} published frames into {@code scratch} and invokes
   * {@code visitor} for each tear-free frame.
   *
   * @return number of frames delivered to {@code visitor}
   */
  public int drain(KinematicFrameCursor scratch, KinematicFrameVisitor visitor, int maxFrames) {
    Objects.requireNonNull(scratch, "scratch");
    Objects.requireNonNull(visitor, "visitor");
    if (maxFrames <= 0) {
      throw new IllegalArgumentException("maxFrames must be > 0, got " + maxFrames);
    }

    lastDroppedFrames = 0L;
    if (ring.isClosed()) {
      return 0;
    }

    long w = ring.writeSequence();
    long minAvail = Math.max(0L, w - ring.capacity());
    if (readSeq < minAvail) {
      long skipped = minAvail - readSeq;
      lastDroppedFrames += skipped;
      totalDroppedFrames += skipped;
      readSeq = minAvail;
    }

    int delivered = 0;
    while (delivered < maxFrames && readSeq < w) {
      int status = ring.tryReadSequence(readSeq, scratch);
      if (status == 1) {
        readSeq++;
        delivered++;
        visitor.accept(scratch);
      } else if (status == -1) {
        // Writer lapped this slot mid-read; jump to current minAvailableSequence.
        long freshW = ring.writeSequence();
        long freshMin = Math.max(readSeq + 1L, freshW - ring.capacity());
        long skipped = freshMin - readSeq;
        lastDroppedFrames += skipped;
        totalDroppedFrames += skipped;
        readSeq = freshMin;
        w = freshW;
      } else {
        // Slot not yet published despite writeSeq advance; stop cleanly for this drain pass.
        break;
      }
    }
    return delivered;
  }
}
