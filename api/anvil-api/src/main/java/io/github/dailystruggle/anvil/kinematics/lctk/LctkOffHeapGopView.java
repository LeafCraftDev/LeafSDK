package io.github.dailystruggle.anvil.kinematics.lctk;

import io.github.dailystruggle.anvil.kinematics.CombatExchange80B;
import io.github.dailystruggle.anvil.kinematics.CombatExchangeCursor;
import io.github.dailystruggle.anvil.kinematics.KinematicFrame64B;
import io.github.dailystruggle.anvil.kinematics.KinematicFrame80B;
import io.github.dailystruggle.anvil.kinematics.KinematicFrameCursor;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import java.util.Objects;

/**
 * Direct-readable off-heap view and encoder for a {@code 256 B}-aligned {@code "LCGP"}
 * {@code LCTK-ICD-1.0} Group-of-Pictures slab ({@code goldleaf-ADR-057} {@code LCTK-01},
 * {@code LCTK-02}).
 *
 * <p>Wraps an off-heap or heap Little-Endian {@link ByteBuffer} verified by hardware
 * {@code CRC-32C} and serves {@code O(1)} direct random-tick reads with {@code 0} decode scratch
 * buffers across {@code TRACK_POSE_3D} (closed-form FoR + fixed bitpacking),
 * {@code TRACK_POSE_EXACT_RESIDUAL} (64-bit {@code POPCNT} rank bitmap),
 * {@code TRACK_ROTATION_GCD} (GCD bitpacked steps + {@code POPCNT} non-GCD exact floats),
 * {@code TRACK_INPUT_STATE} ({@code changeMask64} + linear FoR {@code arrivalNanoTime}),
 * {@code TRACK_COMBAT_EXCHANGE} (verbatim {@link CombatExchange80B}),
 * {@code TRACK_WORLD_DELTA_INLINE}, {@code TRACK_ANNOTATION_MARKER}, and length-prefixed
 * {@code TRACK_EXT_*} extension tracks.</p>
 *
 * @governedBy goldleaf-ADR-057
 * @governedBy goldleaf-ADR-056
 * @governedBy anvil-api-ADR-003
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-012
 * @trace S-004
 */
public final class LctkOffHeapGopView {

  private static final int HEADER_FIXED_BYTES = 72;
  private static final int ACTOR_HEADER_BYTES = 32;
  private static final int WORLD_DELTA_RECORD_BYTES = 24;
  private static final int ANNOTATION_RECORD_BYTES = 8;

  /** Input pose/frame sample for one actor at one tick when building a GOP. */
  public record ActorTickInput(
      long arrivalNanoTime,
      int actorKind,
      int frameFlags,
      double x,
      double y,
      double z,
      float yaw,
      float pitch,
      int ackedTransactionSeq,
      int rttMicros,
      int rttJitterMicros,
      long inputAndPoseMask56,
      byte headYawDelta8,
      long physicsContextMask64) {}

  /** Per-actor track bundle for a single GOP. */
  public record ActorGopInput(
      int actorSlotId, float sensitivityGcdFloat, List<ActorTickInput> frames) {}

  /** Inline world block delta record for {@code TRACK_WORLD_DELTA_INLINE}. */
  public record WorldDeltaRecord(
      int tickOffset, int x, int y, int z, int oldStateId, int newStateId, int flags) {}

  /** Sparse annotation marker for {@code TRACK_ANNOTATION_MARKER}. */
  public record AnnotationMarkerRecord(
      int tickOffset, int markerKind, int actorSlotId, int tagId) {}

  /** Length-prefixed consumer extension track ({@code 0x10..0x7F}). */
  public record ExtensionTrackRecord(int trackId, byte[] payload) {}

  /** Verbatim combat exchange input for {@code TRACK_COMBAT_EXCHANGE}. */
  public record CombatEventInput(int tickOffset, byte[] combatExchange80BBytes) {}

  /** Zero-allocation visitor for inline world deltas. */
  @FunctionalInterface
  public interface InlineWorldDeltaVisitor {
    void accept(
        int tickOffset, int x, int y, int z, int oldStateId, int newStateId, int flags);
  }

  /** Zero-allocation visitor for annotation markers. */
  @FunctionalInterface
  public interface AnnotationVisitor {
    void accept(int tickOffset, int markerKind, int actorSlotId, int tagId);
  }

  private final ByteBuffer buf;
  private final int gopIndex;
  private final long startTick;
  private final int tickCount;
  private final int actorCount;
  private final LctkFormat.FidelityMode fidelityMode;
  private final int extTrackCount;
  private final int payloadBytes;
  private final int crc32c;
  private final double anchorX;
  private final double anchorY;
  private final double anchorZ;
  private final int combatTrackOffset;
  private final int worldDeltaTrackOffset;
  private final int annotationTrackOffset;
  private final int extTrackDirOffset;

  private LctkOffHeapGopView(
      ByteBuffer buf,
      int gopIndex,
      long startTick,
      int tickCount,
      int actorCount,
      LctkFormat.FidelityMode fidelityMode,
      int extTrackCount,
      int payloadBytes,
      int crc32c,
      double anchorX,
      double anchorY,
      double anchorZ,
      int combatTrackOffset,
      int worldDeltaTrackOffset,
      int annotationTrackOffset,
      int extTrackDirOffset) {
    this.buf = buf;
    this.gopIndex = gopIndex;
    this.startTick = startTick;
    this.tickCount = tickCount;
    this.actorCount = actorCount;
    this.fidelityMode = fidelityMode;
    this.extTrackCount = extTrackCount;
    this.payloadBytes = payloadBytes;
    this.crc32c = crc32c;
    this.anchorX = anchorX;
    this.anchorY = anchorY;
    this.anchorZ = anchorZ;
    this.combatTrackOffset = combatTrackOffset;
    this.worldDeltaTrackOffset = worldDeltaTrackOffset;
    this.annotationTrackOffset = annotationTrackOffset;
    this.extTrackDirOffset = extTrackDirOffset;
  }

  /**
   * Wraps and validates a {@code 256 B}-aligned Little-Endian {@link ByteBuffer} containing an
   * {@code "LCGP"} GOP slab. Verifies magic and hardware {@code CRC-32C} fail-closed
   * ({@code LCTK-02}, {@code S-004}).
   */
  public static LctkOffHeapGopView wrapAndVerify(ByteBuffer slab) {
    Objects.requireNonNull(slab, "slab");
    ByteBuffer view = slab.slice().order(ByteOrder.LITTLE_ENDIAN);
    if (view.capacity() < HEADER_FIXED_BYTES) {
      throw new IllegalStateException("Truncated LCGP GOP slab: " + view.capacity());
    }
    int magic = view.getInt(0);
    if (magic != LctkFormat.MAGIC_LCGP) {
      throw new IllegalStateException(
          "Invalid LCGP magic: 0x" + Integer.toHexString(magic));
    }
    int gopIndex = view.getInt(4);
    long startTick = view.getLong(8);
    int tickCount = view.getShort(16) & 0xFFFF;
    int actorCount = view.getShort(18) & 0xFFFF;
    LctkFormat.FidelityMode mode = LctkFormat.FidelityMode.fromCode(view.get(20) & 0xFF);
    int extTrackCount = view.getShort(22) & 0xFFFF;
    int payloadBytes = view.getInt(24);
    int expectedCrc = view.getInt(28);
    if (tickCount <= 0 || tickCount > 64) {
      throw new IllegalStateException("Invalid LCGP tickCount: " + tickCount);
    }
    if (payloadBytes < HEADER_FIXED_BYTES || payloadBytes > view.capacity()) {
      throw new IllegalStateException(
          "Invalid LCGP payloadBytes=" + payloadBytes + " capacity=" + view.capacity());
    }

    // Verify hardware CRC-32C over bytes [32..payloadBytes) plus header fields [0..28).
    int actualCrc = computeGopCrc32c(view, payloadBytes);
    if (actualCrc != expectedCrc) {
      throw new IllegalStateException(
          "LCGP CRC-32C mismatch for gopIndex="
              + gopIndex
              + ": expected=0x"
              + Integer.toHexString(expectedCrc)
              + " actual=0x"
              + Integer.toHexString(actualCrc));
    }

    double anchorX = view.getDouble(32);
    double anchorY = view.getDouble(40);
    double anchorZ = view.getDouble(48);
    int combatOff = view.getInt(56);
    int worldOff = view.getInt(60);
    int annotOff = view.getInt(64);
    int extOff = view.getInt(68);

    return new LctkOffHeapGopView(
        view.asReadOnlyBuffer().order(ByteOrder.LITTLE_ENDIAN),
        gopIndex,
        startTick,
        tickCount,
        actorCount,
        mode,
        extTrackCount,
        payloadBytes,
        expectedCrc,
        anchorX,
        anchorY,
        anchorZ,
        combatOff,
        worldOff,
        annotOff,
        extOff);
  }

  /**
   * Encodes a self-contained {@code 256 B}-aligned {@code "LCGP"} GOP slab into a direct off-heap
   * Little-Endian {@link ByteBuffer} (zero Zstd/Zlib/LZ4, {@code LCTK-01}, {@code LCTK-02}).
   */
  public static ByteBuffer encodeGopDirect(
      int gopIndex,
      long startTick,
      int tickCount,
      LctkFormat.FidelityMode fidelityMode,
      double anchorX,
      double anchorY,
      double anchorZ,
      List<ActorGopInput> actors,
      List<CombatEventInput> combatEvents,
      List<WorldDeltaRecord> worldDeltas,
      List<AnnotationMarkerRecord> annotations,
      List<ExtensionTrackRecord> extensions) {
    Objects.requireNonNull(fidelityMode, "fidelityMode");
    Objects.requireNonNull(actors, "actors");
    if (tickCount <= 0 || tickCount > 64) {
      throw new IllegalArgumentException("tickCount must be in [1, 64], got " + tickCount);
    }

    int actorCount = actors.size();
    int extCount = extensions == null ? 0 : extensions.size();
    ByteArrayOutputStream body = new ByteArrayOutputStream(1024);

    // Reserve header + actor offset table.
    int actorDirOffset = HEADER_FIXED_BYTES;
    int dataStart = align8(actorDirOffset + actorCount * 4);
    writeZeroes(body, dataStart);

    int[] actorOffsets = new int[actorCount];
    for (int a = 0; a < actorCount; a++) {
      alignStream8(body);
      actorOffsets[a] = body.size();
      encodeActorBlock(body, actors.get(a), tickCount, fidelityMode, anchorX, anchorY, anchorZ);
    }

    int combatOff = 0;
    if (combatEvents != null && !combatEvents.isEmpty()) {
      alignStream8(body);
      combatOff = body.size();
      encodeCombatTrack(body, combatEvents);
    }

    int worldOff = 0;
    if (worldDeltas != null && !worldDeltas.isEmpty()) {
      alignStream8(body);
      worldOff = body.size();
      encodeWorldDeltaTrack(body, worldDeltas);
    }

    int annotOff = 0;
    if (annotations != null && !annotations.isEmpty()) {
      alignStream8(body);
      annotOff = body.size();
      encodeAnnotationTrack(body, annotations);
    }

    int extOff = 0;
    if (extensions != null && !extensions.isEmpty()) {
      alignStream8(body);
      extOff = body.size();
      encodeExtensionTracks(body, extensions);
    }

    int payloadBytes = body.size();
    int alignedTotal = LctkFormat.align256(payloadBytes);
    ByteBuffer direct = ByteBuffer.allocateDirect(alignedTotal).order(ByteOrder.LITTLE_ENDIAN);
    byte[] raw = body.toByteArray();
    direct.put(0, raw);

    // Patch header fields.
    direct.putInt(0, LctkFormat.MAGIC_LCGP);
    direct.putInt(4, gopIndex);
    direct.putLong(8, startTick);
    direct.putShort(16, (short) tickCount);
    direct.putShort(18, (short) actorCount);
    direct.put(20, (byte) fidelityMode.code());
    direct.put(21, (byte) 0);
    direct.putShort(22, (short) extCount);
    direct.putInt(24, payloadBytes);
    direct.putInt(28, 0); // placeholder before CRC
    direct.putDouble(32, anchorX);
    direct.putDouble(40, anchorY);
    direct.putDouble(48, anchorZ);
    direct.putInt(56, combatOff);
    direct.putInt(60, worldOff);
    direct.putInt(64, annotOff);
    direct.putInt(68, extOff);
    for (int a = 0; a < actorCount; a++) {
      direct.putInt(actorDirOffset + a * 4, actorOffsets[a]);
    }

    int crc = computeGopCrc32c(direct, payloadBytes);
    direct.putInt(28, crc);
    direct.position(0).limit(alignedTotal);
    return direct;
  }

  public int gopIndex() {
    return gopIndex;
  }

  public long startTick() {
    return startTick;
  }

  public int tickCount() {
    return tickCount;
  }

  public int actorCount() {
    return actorCount;
  }

  public LctkFormat.FidelityMode fidelityMode() {
    return fidelityMode;
  }

  public int payloadBytes() {
    return payloadBytes;
  }

  public int crc32c() {
    return crc32c;
  }

  public int alignedBytes() {
    return buf.capacity();
  }

  public int actorSlotId(int actorIndex) {
    int base = actorBlockOffset(actorIndex);
    return buf.getShort(base) & 0xFFFF;
  }

  /**
   * Reads the frame for {@code actorIndex} at local tick {@code tickOffset in [0, tickCount)}
   * in {@code O(1)} directly from the off-heap GOP slab with {@code 0} allocations
   * ({@code LCTK-01}, {@code LCTK-02}).
   */
  public void readActorFrameAt(int actorIndex, int tickOffset, KinematicFrameCursor out) {
    if (tickOffset < 0 || tickOffset >= tickCount) {
      throw new IndexOutOfBoundsException("tickOffset=" + tickOffset + " tickCount=" + tickCount);
    }
    int base = actorBlockOffset(actorIndex);
    int actorSlotId = buf.getShort(base) & 0xFFFF;
    float gcdStep = buf.getFloat(base + 4);
    int offX = base + buf.getInt(base + 8);
    int offY = base + buf.getInt(base + 12);
    int offZ = base + buf.getInt(base + 16);
    int relExact = buf.getInt(base + 20);
    int offRot = base + buf.getInt(base + 24);
    int offInput = base + buf.getInt(base + 28);

    // TRACK_POSE_3D: O(1) quadratic FoR Q12 decode.
    int qx = LctkForBitPacker.readIntForAt(buf, offX, tickOffset);
    int qy = LctkForBitPacker.readIntForAt(buf, offY, tickOffset);
    int qz = LctkForBitPacker.readIntForAt(buf, offZ, tickOffset);
    double x = KinematicFrame64B.dequantizeQ12(qx, anchorX);
    double y = KinematicFrame64B.dequantizeQ12(qy, anchorY);
    double z = KinematicFrame64B.dequantizeQ12(qz, anchorZ);

    // TRACK_POSE_EXACT_RESIDUAL: O(1) POPCNT rank lookup for L_inf = 0 IEEE-754 parity.
    if (relExact != 0) {
      int offExact = base + relExact;
      long mask = buf.getLong(offExact);
      if ((mask & (1L << tickOffset)) != 0L) {
        int rank = popcntRankBefore(mask, tickOffset);
        int tableOff = offExact + 8 + rank * 24;
        x = buf.getDouble(tableOff);
        y = buf.getDouble(tableOff + 8);
        z = buf.getDouble(tableOff + 16);
      }
    }

    // TRACK_ROTATION_GCD: O(1) FoR integer step + POPCNT non-GCD exact float lookup.
    float yaw0 = buf.getFloat(offRot);
    float pitch0 = buf.getFloat(offRot + 4);
    long nonGcdMask = buf.getLong(offRot + 8);
    int kYawOff = offRot + buf.getInt(offRot + 16);
    int kPitchOff = offRot + buf.getInt(offRot + 20);
    int nonGcdTableOff = offRot + buf.getInt(offRot + 24);
    float yaw;
    float pitch;
    if ((nonGcdMask & (1L << tickOffset)) != 0L) {
      int rank = popcntRankBefore(nonGcdMask, tickOffset);
      int pos = nonGcdTableOff + rank * 8;
      yaw = buf.getFloat(pos);
      pitch = buf.getFloat(pos + 4);
    } else if (gcdStep > 0.0f) {
      int kYaw = LctkForBitPacker.readIntForAt(buf, kYawOff, tickOffset);
      int kPitch = LctkForBitPacker.readIntForAt(buf, kPitchOff, tickOffset);
      yaw = yaw0 + kYaw * gcdStep;
      pitch = pitch0 + kPitch * gcdStep;
    } else {
      yaw = yaw0;
      pitch = pitch0;
    }

    // TRACK_INPUT_STATE: linear FoR arrivalNanoTime + POPCNT changeMask64 dense lookup.
    long changeMask = buf.getLong(offInput);
    int nsOff = offInput + buf.getInt(offInput + 8);
    int stateTableOff = offInput + buf.getInt(offInput + 12);
    long arrivalNs = LctkForBitPacker.readLongLinearForAt(buf, nsOff, tickOffset);
    int stateIdx = popcntInclusive(changeMask, tickOffset) - 1;
    int recOff = stateTableOff + stateIdx * 24;
    long wInputAndHead = buf.getLong(recOff);
    long phys = buf.getLong(recOff + 8);
    long packedMeta = buf.getLong(recOff + 16);

    out.sequence = startTick + tickOffset;
    out.arrivalNanoTime = arrivalNs;
    out.serverTick = startTick + tickOffset;
    out.actorSlotId = actorSlotId;
    out.actorKind = (int) ((packedMeta >>> 56) & 0x7L);
    out.frameFlags = (int) ((packedMeta >>> 59) & 0x1FL);
    out.x = x;
    out.y = y;
    out.z = z;
    out.yaw = yaw;
    out.pitch = pitch;
    out.ackedTransactionSeq = (int) packedMeta;
    out.rttMicros = (int) ((packedMeta >>> 32) & 0xF_FFFFL);
    out.rttJitterMicros = (int) ((packedMeta >>> 52) & 0xFL) << 8; // compact summary
    out.inputAndPoseMask56 = wInputAndHead & 0x00FF_FFFF_FFFF_FFFFL;
    out.headYawDelta8 = (byte) (wInputAndHead >>> 56);
    out.physicsContextMask64 = phys;
    out.residualDx = 0;
    out.residualDy = 0;
    out.residualDz = 0;
    out.regionMutationSeqLow28 = 0;
  }

  /** Returns the {@code nonGcdMask64} forensic bitmap for {@code actorIndex} ({@code 0L} = 100% GCD-compliant). */
  public long nonGcdRotationMask64(int actorIndex) {
    int base = actorBlockOffset(actorIndex);
    int offRot = base + buf.getInt(base + 24);
    return buf.getLong(offRot + 8);
  }

  /** Returns the {@code posResidualMask64} bitmap for {@code actorIndex} ({@code 0L} = zero exact-residual table). */
  public long posResidualMask64(int actorIndex) {
    int base = actorBlockOffset(actorIndex);
    int relExact = buf.getInt(base + 20);
    return relExact == 0 ? 0L : buf.getLong(base + relExact);
  }

  /** Returns the number of verbatim {@link CombatExchange80B} records in this GOP. */
  public int combatEventCount() {
    if (combatTrackOffset == 0) {
      return 0;
    }
    return buf.getInt(combatTrackOffset + 8);
  }

  /** Reads verbatim {@link CombatExchange80B} record {@code eventIndex} into {@code out} with {@code 0} allocations. */
  public int readCombatEvent(int eventIndex, CombatExchangeCursor out) {
    int count = combatEventCount();
    if (eventIndex < 0 || eventIndex >= count) {
      throw new IndexOutOfBoundsException("eventIndex=" + eventIndex + " count=" + count);
    }
    int tickTableOff = combatTrackOffset + 12;
    int tickOffset = buf.getShort(tickTableOff + eventIndex * 2) & 0xFFFF;
    int structsOff = align8(tickTableOff + count * 2);
    CombatExchange80B.readInto(buf, structsOff + eventIndex * CombatExchange80B.BYTES, eventIndex, out);
    return tickOffset;
  }

  /** Visits all inline world block deltas in this GOP with {@code 0} allocations. */
  public int forEachWorldDelta(InlineWorldDeltaVisitor visitor) {
    Objects.requireNonNull(visitor, "visitor");
    if (worldDeltaTrackOffset == 0) {
      return 0;
    }
    int count = buf.getInt(worldDeltaTrackOffset + 8);
    int recOff = worldDeltaTrackOffset + 16;
    for (int i = 0; i < count; i++) {
      int off = recOff + i * WORLD_DELTA_RECORD_BYTES;
      int x = buf.getInt(off);
      int y = buf.getInt(off + 4);
      int z = buf.getInt(off + 8);
      int oldId = buf.getInt(off + 12);
      int newId = buf.getInt(off + 16);
      int tickAndFlags = buf.getInt(off + 20);
      int tickOff = tickAndFlags & 0xFFFF;
      int flags = (tickAndFlags >>> 16) & 0xFFFF;
      visitor.accept(tickOff, x, y, z, oldId, newId, flags);
    }
    return count;
  }

  /** Visits all sparse annotation markers in this GOP with {@code 0} allocations. */
  public int forEachAnnotation(AnnotationVisitor visitor) {
    Objects.requireNonNull(visitor, "visitor");
    if (annotationTrackOffset == 0) {
      return 0;
    }
    int count = buf.getInt(annotationTrackOffset + 8);
    int recOff = annotationTrackOffset + 16;
    for (int i = 0; i < count; i++) {
      int off = recOff + i * ANNOTATION_RECORD_BYTES;
      int tickOff = buf.getShort(off) & 0xFFFF;
      int kind = buf.getShort(off + 2) & 0xFFFF;
      int actorSlot = buf.getShort(off + 4) & 0xFFFF;
      int tagId = buf.getShort(off + 6) & 0xFFFF;
      visitor.accept(tickOff, kind, actorSlot, tagId);
    }
    return count;
  }

  public int extensionTrackCount() {
    return extTrackCount;
  }

  /**
   * Returns a read-only slice for extension track {@code trackId in [0x10, 0x7F]}, or {@code null}
   * if absent. Unknown extension tracks are skipped cleanly via their explicit byte-length prefix
   * ({@code LCTK-01}, {@code S-004}).
   */
  public ByteBuffer readExtensionTrack(int trackId) {
    if (extTrackDirOffset == 0 || extTrackCount == 0) {
      return null;
    }
    int pos = extTrackDirOffset;
    for (int i = 0; i < extTrackCount; i++) {
      int id = buf.get(pos) & 0xFF;
      int len = buf.getInt(pos + 4);
      int payloadPos = pos + 8;
      if (id == trackId) {
        ByteBuffer dup = buf.duplicate().order(ByteOrder.LITTLE_ENDIAN);
        dup.position(payloadPos).limit(payloadPos + len);
        return dup.slice().asReadOnlyBuffer().order(ByteOrder.LITTLE_ENDIAN);
      }
      pos = align8(payloadPos + len);
    }
    return null;
  }

  private int actorBlockOffset(int actorIndex) {
    if (actorIndex < 0 || actorIndex >= actorCount) {
      throw new IndexOutOfBoundsException("actorIndex=" + actorIndex + " actorCount=" + actorCount);
    }
    return buf.getInt(HEADER_FIXED_BYTES + actorIndex * 4);
  }

  private static void encodeActorBlock(
      ByteArrayOutputStream out,
      ActorGopInput actor,
      int tickCount,
      LctkFormat.FidelityMode mode,
      double anchorX,
      double anchorY,
      double anchorZ) {
    if (actor.frames().size() != tickCount) {
      throw new IllegalArgumentException(
          "Actor frame count " + actor.frames().size() + " != gop tickCount " + tickCount);
    }
    int[] qx = new int[tickCount];
    int[] qy = new int[tickCount];
    int[] qz = new int[tickCount];
    long posResMask = 0L;
    int posResCount = 0;

    float gcdStep = actor.sensitivityGcdFloat();
    float yaw0 = actor.frames().get(0).yaw();
    float pitch0 = actor.frames().get(0).pitch();
    int[] kYaw = new int[tickCount];
    int[] kPitch = new int[tickCount];
    long nonGcdMask = 0L;
    int nonGcdCount = 0;

    long[] arrivalNs = new long[tickCount];
    long changeMask = 1L; // tick 0 always recorded
    int stateCount = 1;

    for (int i = 0; i < tickCount; i++) {
      ActorTickInput f = actor.frames().get(i);
      qx[i] = KinematicFrame64B.quantizeQ12(f.x(), anchorX);
      qy[i] = KinematicFrame64B.quantizeQ12(f.y(), anchorY);
      qz[i] = KinematicFrame64B.quantizeQ12(f.z(), anchorZ);

      if (mode == LctkFormat.FidelityMode.LOSSLESS_FORENSIC) {
        double dx = KinematicFrame64B.dequantizeQ12(qx[i], anchorX);
        double dy = KinematicFrame64B.dequantizeQ12(qy[i], anchorY);
        double dz = KinematicFrame64B.dequantizeQ12(qz[i], anchorZ);
        if (Double.doubleToRawLongBits(dx) != Double.doubleToRawLongBits(f.x())
            || Double.doubleToRawLongBits(dy) != Double.doubleToRawLongBits(f.y())
            || Double.doubleToRawLongBits(dz) != Double.doubleToRawLongBits(f.z())) {
          posResMask |= (1L << i);
          posResCount++;
        }
      }

      if (gcdStep > 0.0f) {
        int ky = Math.round((f.yaw() - yaw0) / gcdStep);
        int kp = Math.round((f.pitch() - pitch0) / gcdStep);
        float reconYaw = yaw0 + ky * gcdStep;
        float reconPitch = pitch0 + kp * gcdStep;
        boolean matches =
            mode == LctkFormat.FidelityMode.LOSSLESS_FORENSIC
                ? (Float.floatToRawIntBits(reconYaw) == Float.floatToRawIntBits(f.yaw())
                    && Float.floatToRawIntBits(reconPitch) == Float.floatToRawIntBits(f.pitch()))
                : (Math.abs(reconYaw - f.yaw()) <= 1e-4f && Math.abs(reconPitch - f.pitch()) <= 1e-4f);
        if (matches) {
          kYaw[i] = ky;
          kPitch[i] = kp;
        } else {
          nonGcdMask |= (1L << i);
          nonGcdCount++;
        }
      } else {
        boolean matches =
            Float.floatToRawIntBits(yaw0) == Float.floatToRawIntBits(f.yaw())
                && Float.floatToRawIntBits(pitch0) == Float.floatToRawIntBits(f.pitch());
        if (!matches) {
          nonGcdMask |= (1L << i);
          nonGcdCount++;
        }
      }

      arrivalNs[i] = f.arrivalNanoTime();
      if (i > 0) {
        ActorTickInput prev = actor.frames().get(i - 1);
        if (f.inputAndPoseMask56() != prev.inputAndPoseMask56()
            || f.headYawDelta8() != prev.headYawDelta8()
            || f.physicsContextMask64() != prev.physicsContextMask64()
            || f.ackedTransactionSeq() != prev.ackedTransactionSeq()
            || f.rttMicros() != prev.rttMicros()
            || f.frameFlags() != prev.frameFlags()
            || f.actorKind() != prev.actorKind()) {
          changeMask |= (1L << i);
          stateCount++;
        }
      }
    }

    byte[] colX = LctkForBitPacker.encodeIntForColumn(qx, tickCount);
    byte[] colY = LctkForBitPacker.encodeIntForColumn(qy, tickCount);
    byte[] colZ = LctkForBitPacker.encodeIntForColumn(qz, tickCount);

    // Exact residual table (only present when LOSSLESS_FORENSIC and posResCount > 0).
    byte[] exactBlock = null;
    if (posResCount > 0) {
      exactBlock = new byte[8 + posResCount * 24];
      ByteBuffer eb = LctkFormat.wrapLe(exactBlock);
      eb.putLong(0, posResMask);
      int pos = 8;
      for (int i = 0; i < tickCount; i++) {
        if ((posResMask & (1L << i)) != 0L) {
          ActorTickInput f = actor.frames().get(i);
          eb.putDouble(pos, f.x());
          eb.putDouble(pos + 8, f.y());
          eb.putDouble(pos + 16, f.z());
          pos += 24;
        }
      }
    }

    // Rotation GCD block.
    byte[] colKYaw = LctkForBitPacker.encodeIntForColumn(kYaw, tickCount);
    byte[] colKPitch = LctkForBitPacker.encodeIntForColumn(kPitch, tickCount);
    int rotHeaderLen = 28;
    int rotKYawOff = align8(rotHeaderLen);
    int rotKPitchOff = align8(rotKYawOff + colKYaw.length);
    int rotNonGcdOff = align8(rotKPitchOff + colKPitch.length);
    byte[] rotBlock = new byte[rotNonGcdOff + nonGcdCount * 8];
    ByteBuffer rb = LctkFormat.wrapLe(rotBlock);
    rb.putFloat(0, yaw0);
    rb.putFloat(4, pitch0);
    rb.putLong(8, nonGcdMask);
    rb.putInt(16, rotKYawOff);
    rb.putInt(20, rotKPitchOff);
    rb.putInt(24, rotNonGcdOff);
    rb.put(rotKYawOff, colKYaw);
    rb.put(rotKPitchOff, colKPitch);
    int ngPos = rotNonGcdOff;
    for (int i = 0; i < tickCount; i++) {
      if ((nonGcdMask & (1L << i)) != 0L) {
        ActorTickInput f = actor.frames().get(i);
        rb.putFloat(ngPos, f.yaw());
        rb.putFloat(ngPos + 4, f.pitch());
        ngPos += 8;
      }
    }

    // Input/state block.
    byte[] colNs = LctkForBitPacker.encodeLongLinearForColumn(arrivalNs, tickCount);
    int inNsOff = 16;
    int inTableOff = align8(inNsOff + colNs.length);
    byte[] inBlock = new byte[inTableOff + stateCount * 24];
    ByteBuffer ib = LctkFormat.wrapLe(inBlock);
    ib.putLong(0, changeMask);
    ib.putInt(8, inNsOff);
    ib.putInt(12, inTableOff);
    ib.put(inNsOff, colNs);
    int stPos = inTableOff;
    for (int i = 0; i < tickCount; i++) {
      if ((changeMask & (1L << i)) != 0L) {
        ActorTickInput f = actor.frames().get(i);
        long wInputHead = KinematicFrame80B.packW7(f.inputAndPoseMask56(), f.headYawDelta8());
        long packedMeta =
            Integer.toUnsignedLong(f.ackedTransactionSeq())
                | (((long) Math.max(0, Math.min(KinematicFrame80B.RTT_MICROS_MAX, f.rttMicros))) << 32)
                | (((long) ((f.rttJitterMicros() >>> 8) & 0xF)) << 52)
                | ((f.actorKind() & 0x7L) << 56)
                | ((f.frameFlags() & 0x1FL) << 59);
        ib.putLong(stPos, wInputHead);
        ib.putLong(stPos + 8, f.physicsContextMask64());
        ib.putLong(stPos + 16, packedMeta);
        stPos += 24;
      }
    }

    // Compute relative offsets within actor block.
    int relX = align8(ACTOR_HEADER_BYTES);
    int relY = align8(relX + colX.length);
    int relZ = align8(relY + colY.length);
    int relExact = exactBlock != null ? align8(relZ + colZ.length) : 0;
    int afterExact = exactBlock != null ? relExact + exactBlock.length : relZ + colZ.length;
    int relRot = align8(afterExact);
    int relIn = align8(relRot + rotBlock.length);
    int totalActorBytes = relIn + inBlock.length;

    byte[] actorBytes = new byte[totalActorBytes];
    ByteBuffer ab = LctkFormat.wrapLe(actorBytes);
    ab.putShort(0, (short) actor.actorSlotId());
    ab.putShort(2, (short) (exactBlock != null ? 1 : 0));
    ab.putFloat(4, gcdStep);
    ab.putInt(8, relX);
    ab.putInt(12, relY);
    ab.putInt(16, relZ);
    ab.putInt(20, relExact);
    ab.putInt(24, relRot);
    ab.putInt(28, relIn);
    ab.put(relX, colX);
    ab.put(relY, colY);
    ab.put(relZ, colZ);
    if (exactBlock != null) {
      ab.put(relExact, exactBlock);
    }
    ab.put(relRot, rotBlock);
    ab.put(relIn, inBlock);
    out.write(actorBytes, 0, actorBytes.length);
  }

  private static void encodeCombatTrack(ByteArrayOutputStream out, List<CombatEventInput> events) {
    int count = events.size();
    long tickMask = 0L;
    for (CombatEventInput e : events) {
      if (e.combatExchange80BBytes().length != CombatExchange80B.BYTES) {
        throw new IllegalArgumentException("CombatExchange80B record must be exactly 80 B");
      }
      tickMask |= (1L << (e.tickOffset() & 63));
    }
    int structsOff = align8(12 + count * 2);
    byte[] block = new byte[structsOff + count * CombatExchange80B.BYTES];
    ByteBuffer b = LctkFormat.wrapLe(block);
    b.putLong(0, tickMask);
    b.putInt(8, count);
    for (int i = 0; i < count; i++) {
      b.putShort(12 + i * 2, (short) events.get(i).tickOffset());
      b.put(structsOff + i * CombatExchange80B.BYTES, events.get(i).combatExchange80BBytes());
    }
    out.write(block, 0, block.length);
  }

  private static void encodeWorldDeltaTrack(
      ByteArrayOutputStream out, List<WorldDeltaRecord> deltas) {
    int count = deltas.size();
    long tickMask = 0L;
    for (WorldDeltaRecord d : deltas) {
      tickMask |= (1L << (d.tickOffset() & 63));
    }
    byte[] block = new byte[16 + count * WORLD_DELTA_RECORD_BYTES];
    ByteBuffer b = LctkFormat.wrapLe(block);
    b.putLong(0, tickMask);
    b.putInt(8, count);
    for (int i = 0; i < count; i++) {
      WorldDeltaRecord d = deltas.get(i);
      int off = 16 + i * WORLD_DELTA_RECORD_BYTES;
      b.putInt(off, d.x());
      b.putInt(off + 4, d.y());
      b.putInt(off + 8, d.z());
      b.putInt(off + 12, d.oldStateId());
      b.putInt(off + 16, d.newStateId());
      b.putInt(off + 20, (d.tickOffset() & 0xFFFF) | ((d.flags() & 0xFFFF) << 16));
    }
    out.write(block, 0, block.length);
  }

  private static void encodeAnnotationTrack(
      ByteArrayOutputStream out, List<AnnotationMarkerRecord> annotations) {
    int count = annotations.size();
    long tickMask = 0L;
    for (AnnotationMarkerRecord a : annotations) {
      tickMask |= (1L << (a.tickOffset() & 63));
    }
    byte[] block = new byte[16 + count * ANNOTATION_RECORD_BYTES];
    ByteBuffer b = LctkFormat.wrapLe(block);
    b.putLong(0, tickMask);
    b.putInt(8, count);
    for (int i = 0; i < count; i++) {
      AnnotationMarkerRecord a = annotations.get(i);
      int off = 16 + i * ANNOTATION_RECORD_BYTES;
      b.putShort(off, (short) a.tickOffset());
      b.putShort(off + 2, (short) a.markerKind());
      b.putShort(off + 4, (short) a.actorSlotId());
      b.putShort(off + 6, (short) a.tagId());
    }
    out.write(block, 0, block.length);
  }

  private static void encodeExtensionTracks(
      ByteArrayOutputStream out, List<ExtensionTrackRecord> extensions) {
    for (ExtensionTrackRecord ext : extensions) {
      if (ext.trackId() < LctkFormat.TRACK_EXT_MIN || ext.trackId() > LctkFormat.TRACK_EXT_MAX) {
        throw new IllegalArgumentException(
            "Extension trackId must be in [0x10, 0x7F], got 0x" + Integer.toHexString(ext.trackId()));
      }
      LctkFormat.assertNoForbiddenSolidMagic(ext.payload());
      int padded = align8(8 + ext.payload().length);
      byte[] rec = new byte[padded];
      ByteBuffer b = LctkFormat.wrapLe(rec);
      b.put(0, (byte) ext.trackId());
      b.putInt(4, ext.payload().length);
      b.put(8, ext.payload());
      out.write(rec, 0, rec.length);
    }
  }

  private static int computeGopCrc32c(ByteBuffer view, int payloadBytes) {
    java.util.zip.CRC32C crc = new java.util.zip.CRC32C();
    ByteBuffer head = view.duplicate();
    head.position(0).limit(28);
    crc.update(head);
    ByteBuffer tail = view.duplicate();
    tail.position(32).limit(payloadBytes);
    crc.update(tail);
    return (int) crc.getValue();
  }

  private static int popcntRankBefore(long mask, int bitIndex) {
    if (bitIndex == 0) {
      return 0;
    }
    long beforeMask = mask & ((1L << bitIndex) - 1L);
    return Long.bitCount(beforeMask);
  }

  private static int popcntInclusive(long mask, int bitIndex) {
    long inclMask = bitIndex >= 63 ? mask : (mask & ((1L << (bitIndex + 1)) - 1L));
    return Long.bitCount(inclMask);
  }

  private static int align8(int size) {
    return (size + 7) & ~7;
  }

  private static void alignStream8(ByteArrayOutputStream out) {
    int pad = align8(out.size()) - out.size();
    writeZeroes(out, pad);
  }

  private static void writeZeroes(ByteArrayOutputStream out, int count) {
    for (int i = 0; i < count; i++) {
      out.write(0);
    }
  }
}
