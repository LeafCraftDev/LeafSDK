package io.github.dailystruggle.anvil.kinematics.lctk;

import io.github.dailystruggle.anvil.kinematics.KinematicFrameCursor;
import java.io.IOException;
import java.util.Objects;

/**
 * Zero-decode forward, reverse, and random-access tick scrubber over an {@link LctkClipReader}
 * ({@code goldleaf-ADR-057} {@code LCTK-02}, {@code LCTK-05}).
 *
 * <p>Holds at most one active {@link LctkOffHeapGopView} at a time (zero frame decode scratch
 * arrays and zero LRU caches per {@code Rule D-011}), reading any actor frame at the current
 * scrubbed tick in {@code O(1)} directly from off-heap GOP bytes.</p>
 *
 * @governedBy goldleaf-ADR-057
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-012
 * @trace S-004
 */
public final class LctkPlaybackCursor {

  private final LctkClipReader reader;
  private int currentGopIndex = -1;
  private LctkOffHeapGopView currentGop;
  private long currentTick;

  public LctkPlaybackCursor(LctkClipReader reader) {
    this.reader = Objects.requireNonNull(reader, "reader");
    this.currentTick = reader.firstTick();
  }

  public long currentTick() {
    return currentTick;
  }

  public int currentGopIndex() {
    return currentGopIndex;
  }

  public LctkOffHeapGopView currentGop() {
    return currentGop;
  }

  /**
   * Seeks directly to {@code tick} in {@code O(log(gopCount))}, loading the containing GOP only
   * when crossing a GOP boundary.
   *
   * @return {@code true} if {@code tick} lies within a healthy GOP, {@code false} if out of range
   *     or if the containing GOP is quarantined/corrupt
   */
  public boolean seekTick(long tick) throws IOException {
    int targetGop = reader.findGopIndexForTick(tick);
    if (targetGop < 0) {
      return false;
    }
    if (targetGop != currentGopIndex || currentGop == null) {
      LctkOffHeapGopView loaded = reader.tryOpenGop(targetGop);
      if (loaded == null) {
        return false;
      }
      currentGopIndex = targetGop;
      currentGop = loaded;
    }
    currentTick = tick;
    return true;
  }

  /** Steps forward by one tick, crossing into the next GOP automatically. */
  public boolean stepForward() throws IOException {
    if (currentGop == null) {
      return seekTick(reader.firstTick());
    }
    return seekTick(currentTick + 1L);
  }

  /** Steps backward by one tick, crossing into the previous GOP automatically. */
  public boolean stepBackward() throws IOException {
    if (currentGop == null) {
      return seekTick(reader.lastTick());
    }
    return seekTick(currentTick - 1L);
  }

  /**
   * Reads {@code actorIndex}'s frame at {@link #currentTick()} in {@code O(1)} into caller-owned
   * {@code out} with {@code 0} allocations.
   */
  public void readActorFrame(int actorIndex, KinematicFrameCursor out) {
    if (currentGop == null) {
      throw new IllegalStateException("Cursor has not seeked to a valid tick");
    }
    int localOffset = (int) (currentTick - currentGop.startTick());
    currentGop.readActorFrameAt(actorIndex, localOffset, out);
  }
}
