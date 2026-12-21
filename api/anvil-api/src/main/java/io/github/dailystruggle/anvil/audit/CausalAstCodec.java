package io.github.dailystruggle.anvil.audit;

import io.github.dailystruggle.anvil.audit.BitEntropyCodec.BitReader;
import io.github.dailystruggle.anvil.audit.BitEntropyCodec.BitWriter;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.CaptureMode;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpCorruptionException;
import io.github.dailystruggle.anvil.pitr.LcpMerkleOctantPool;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/**
 * Minimax zero-Zstd Causal Action DAG encoder and decoder ({@code LCAU-1.0}) with chunk-granular
 * {@code CRC-32C} framing, zero embedded query filter bytes, single-authoritative zero-LZ
 * direct-access chunk bodies, uncompressed micro-headers, parametric causal AST generators,
 * frequency-ranked tiered bit-packing, and optional {@code goldleaf-ADR-054} Merkle boundary
 * state-linked elision ({@code goldleaf-ADR-055}, {@code AUDIT-01}, {@code AUDIT-02},
 * {@code AUDIT-05}).
 *
 * <p>Every chunk sub-block selects the minimum-byte representation among {@code MICRO_INLINE},
 * bit-packed parametric {@code CAUSAL_BITPACK} ({@code BOX_FILL}, {@code RAY_STROKE},
 * {@code PISTON_OSC}, {@code WATER_MIRROR}, {@code FIXED_POS_BURST}, {@code BOX_BITMASK}, and
 * hoisted causal runs), and {@code COLUMNAR_BITPACK}. Non-micro modes carry a compact uncompressed
 * direct-access micro-header (spatial bounds, relative section mask, and shared actor dictionary)
 * enabling {@code O(1)} predicate-pushdown pruning directly on disk bytes.</p>
 *
 * @governedBy goldleaf-ADR-055
 * @governedBy goldleaf-ADR-054
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-011
 * @trace S-004
 */
public final class CausalAstCodec {

  private static final int MODE_MASK = 0x03;
  private static final int MODE_MICRO_INLINE = 0;
  private static final int MODE_CAUSAL_BITPACK = 1;
  private static final int MODE_COLUMNAR_BITPACK = 2;

  private static final int FLAG_STATE_LINKED = 0x04;
  private static final int FLAG_RESERVED_BIT3 = 0x08;
  private static final int VERSION_SHIFT = 4;
  private static final int DEFAULT_MIN_SECTION_Y = -4;

  // 3-bit Causal AST node opcodes inside MODE_CAUSAL_BITPACK.
  private static final int OP_ATOMIC = 0;
  private static final int OP_BOX_FILL = 1;
  private static final int OP_RAY_STROKE = 2;
  private static final int OP_PISTON_OSC = 3;
  private static final int OP_WATER_MIRROR = 4;
  private static final int OP_FIXED_POS_BURST = 5;
  private static final int OP_BOX_BITMASK = 6;
  private static final int OP_LIFTED_RUN = 7;

  // 6 canonical 3D scanline axis orders for OP_BOX_FILL and OP_BOX_BITMASK:
  // order = (outerAxis, midAxis, innerAxis) where 0=X, 1=Y, 2=Z.
  private static final int[][] AXIS_ORDERS = {
    {1, 2, 0}, // 0: YZX (Minecraft standard)
    {0, 1, 2}, // 1: XYZ
    {0, 2, 1}, // 2: XZY
    {1, 0, 2}, // 3: YXZ
    {2, 0, 1}, // 4: ZXY
    {2, 1, 0}  // 5: ZYX
  };

  /** Optional Merkle boundary roots for {@code goldleaf-ADR-054} state-linked elision. */
  public record MerkleBoundaryLink(
      LcpMerkleOctantPool merklePool,
      long startEpochChunkRootId,
      long endEpochChunkRootId,
      int minSectionY) {}

  /** Telemetry returned alongside encoded chunk sub-block bytes. */
  public record EncodeStats(
      int eventsInput,
      int eventsLifted,
      int oldStatesElided,
      int newStatesElided,
      int encodedBytes) {}

  /** Encoded chunk sub-block payload plus its lifting and elision telemetry. */
  public record EncodedChunkBlock(byte[] bytes, EncodeStats stats) {}

  private CausalAstCodec() {}

  /**
   * Encodes all events belonging to a single chunk {@code (chunkX, chunkZ)} within one epoch into
   * a self-contained, zero-injection, {@code CRC-32C}-framed {@code LCAU-1.0} chunk sub-block
   * using minimax mode selection ({@code AUDIT-01}, {@code AUDIT-02}, {@code AUDIT-05}).
   */
  public static EncodedChunkBlock encodeChunkBlock(
      String worldId,
      int chunkX,
      int chunkZ,
      List<AuditEvent> rawEvents,
      CaptureMode mode,
      LcauMetaPool metaPool,
      MerkleBoundaryLink stateLink)
      throws IOException {
    LcpMerkleOctantPool.BoundaryLookupContext lookupCtx =
        stateLink != null ? stateLink.merklePool().newBoundaryLookupContext() : null;
    return encodeChunkBlockWithContext(
        worldId, chunkX, chunkZ, rawEvents, mode, metaPool, stateLink, lookupCtx);
  }

  /**
   * Encodes a chunk sub-block reusing an operation-scoped {@link
   * LcpMerkleOctantPool.BoundaryLookupContext} and applying minimax {@code Solo}-vs-{@code
   * StateLinked} selection so {@code FLAG_STATE_LINKED} is emitted strictly when boundary elision
   * reduces total framed bytes on disk.
   */
  public static EncodedChunkBlock encodeChunkBlockWithContext(
      String worldId,
      int chunkX,
      int chunkZ,
      List<AuditEvent> rawEvents,
      CaptureMode mode,
      LcauMetaPool metaPool,
      MerkleBoundaryLink stateLink,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx)
      throws IOException {
    Objects.requireNonNull(worldId, "worldId");
    Objects.requireNonNull(rawEvents, "rawEvents");
    Objects.requireNonNull(mode, "mode");
    Objects.requireNonNull(metaPool, "metaPool");

    List<AuditEvent> events = mode == CaptureMode.COALESCED ? coalesceEvents(rawEvents) : rawEvents;
    int n = events.size();

    // Fast native SoA delegation for non-micro chunks (> 8 events) when LcauNativeCodecSpi is active.
    LcauNativeCodecSpi spi = n > 8 ? LcauNativeCodecSpi.active() : null;
    if (spi != null) {
      long[] ticks = new long[n];
      int[] xs = new int[n];
      int[] ys = new int[n];
      int[] zs = new int[n];
      int[] actors = new int[n];
      byte[] actions = new byte[n];
      int[] oldStates = new int[n];
      int[] newStates = new int[n];
      int[] amounts = new int[n];
      int[] metaIds = new int[n];
      long[] causeIds = new long[n];
      for (int i = 0; i < n; i++) {
        AuditEvent e = events.get(i);
        ticks[i] = e.tick();
        xs[i] = e.x();
        ys[i] = e.y();
        zs[i] = e.z();
        actors[i] = e.actorId();
        actions[i] = (byte) e.action();
        oldStates[i] = e.oldState();
        newStates[i] = e.newState();
        amounts[i] = e.amount();
        metaIds[i] = metaPool.intern(e.metaBytes());
        causeIds[i] = e.rootCauseId();
      }
      EncodedChunkBlock nativeBlk =
          tryEncodeChunkBlockSoaNative(
              spi,
              chunkX,
              chunkZ,
              n,
              ticks,
              xs,
              ys,
              zs,
              actors,
              actions,
              oldStates,
              newStates,
              amounts,
              metaIds,
              causeIds,
              stateLink,
              lookupCtx);
      if (nativeBlk != null) {
        return nativeBlk;
      }
    }
    return encodeChunkBlockPureJava(
        worldId, chunkX, chunkZ, events, CaptureMode.STRICT, metaPool, stateLink, lookupCtx);
  }

  /**
   * Zero-boxing SoA entry point encoding a single chunk's sorted primitive event arrays into a
   * {@code CRC-32C}-framed zero-LZ {@code LCAU-1.0} chunk sub-block, delegating non-micro chunks
   * ({@code eventCount > 8}) to {@link LcauNativeCodecSpi} when active with automatic bit-exact
   * pure-Java fallback ({@code goldleaf-ADR-028}, {@code goldleaf-ADR-055}).
   */
  public static EncodedChunkBlock encodeChunkBlockSoa(
      String worldId,
      int chunkX,
      int chunkZ,
      int eventCount,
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
      CaptureMode mode,
      LcauMetaPool metaPool,
      MerkleBoundaryLink stateLink,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx)
      throws IOException {
    Objects.requireNonNull(worldId, "worldId");
    Objects.requireNonNull(mode, "mode");
    Objects.requireNonNull(metaPool, "metaPool");
    if (eventCount < 0) {
      throw new IllegalArgumentException("eventCount must be >= 0: " + eventCount);
    }
    if (eventCount == 0) {
      return encodeChunkBlockWithContext(
          worldId, chunkX, chunkZ, List.of(), mode, metaPool, stateLink, lookupCtx);
    }
    if (ticks.length < eventCount
        || xs.length < eventCount
        || ys.length < eventCount
        || zs.length < eventCount
        || actors.length < eventCount
        || actions.length < eventCount
        || oldStates.length < eventCount
        || newStates.length < eventCount
        || amounts.length < eventCount
        || metaIds.length < eventCount
        || causeIds.length < eventCount) {
      throw new IllegalArgumentException("SoA array length shorter than eventCount=" + eventCount);
    }

    if (mode == CaptureMode.STRICT && eventCount > 8) {
      LcauNativeCodecSpi spi = LcauNativeCodecSpi.active();
      if (spi != null) {
        EncodedChunkBlock nativeBlk =
            tryEncodeChunkBlockSoaNative(
                spi,
                chunkX,
                chunkZ,
                eventCount,
                ticks,
                xs,
                ys,
                zs,
                actors,
                actions,
                oldStates,
                newStates,
                amounts,
                metaIds,
                causeIds,
                stateLink,
                lookupCtx);
        if (nativeBlk != null) {
          return nativeBlk;
        }
      }
    }

    // Pure-Java reference fallback (and MODE_MICRO_INLINE <= 8 events / COALESCED mode).
    List<AuditEvent> boxed = new ArrayList<>(eventCount);
    byte[] emptyMeta = new byte[0];
    for (int i = 0; i < eventCount; i++) {
      byte[] meta = metaIds[i] == 0 ? emptyMeta : metaPool.resolve(metaIds[i]);
      boxed.add(
          new AuditEvent(
              ticks[i],
              worldId,
              xs[i],
              ys[i],
              zs[i],
              actors[i],
              actions[i] & 0xFF,
              oldStates[i],
              newStates[i],
              amounts[i],
              meta,
              causeIds[i]));
    }
    return encodeChunkBlockPureJava(
        worldId, chunkX, chunkZ, boxed, mode, metaPool, stateLink, lookupCtx);
  }

  private static EncodedChunkBlock tryEncodeChunkBlockSoaNative(
      LcauNativeCodecSpi spi,
      int chunkX,
      int chunkZ,
      int n,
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
      MerkleBoundaryLink stateLink,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx)
      throws IOException {
    byte[] noElide = new byte[n];
    int outCap = Math.max(512, n * 64 + 512);
    byte[] soloBuf = new byte[outCap];
    int[] soloMeta = new int[2];
    int soloStatus =
        spi.encodeChunkBlockSoa(
            chunkX,
            chunkZ,
            n,
            ticks,
            xs,
            ys,
            zs,
            actors,
            actions,
            oldStates,
            newStates,
            amounts,
            metaIds,
            causeIds,
            noElide,
            noElide,
            false,
            0L,
            0L,
            DEFAULT_MIN_SECTION_Y,
            soloBuf,
            soloMeta);
    if (soloStatus == LcauNativeCodecSpi.STATUS_INVALID_INPUT) {
      throw new LcauCorruptionException("LcauNativeCodecSpi rejected invalid SoA chunk input");
    }
    if (soloStatus != LcauNativeCodecSpi.STATUS_OK) {
      return null;
    }
    int soloLen = soloMeta[0];
    if (soloLen < 12 || soloLen > soloBuf.length) {
      throw new LcauCorruptionException(
          "LcauNativeCodecSpi returned invalid frame length: " + soloLen);
    }
    EncodedChunkBlock soloBlock =
        new EncodedChunkBlock(
            Arrays.copyOf(soloBuf, soloLen),
            new EncodeStats(n, soloMeta[1], 0, 0, soloLen));

    if (stateLink == null) {
      return soloBlock;
    }

    // Compute Merkle boundary elision flags directly over primitive SoA arrays.
    Map<Long, Integer> firstIdxByPos = new HashMap<>();
    Map<Long, Integer> lastIdxByPos = new HashMap<>();
    for (int i = 0; i < n; i++) {
      if (isVoxelAction(actions[i] & 0xFF)) {
        long pk = packPosKey(xs[i], ys[i], zs[i]);
        firstIdxByPos.putIfAbsent(pk, i);
        lastIdxByPos.put(pk, i);
      }
    }
    if (firstIdxByPos.isEmpty()) {
      return soloBlock;
    }

    byte[] elideOld = new byte[n];
    byte[] elideNew = new byte[n];
    int oldElidedCount = 0;
    int newElidedCount = 0;
    LcpMerkleOctantPool.BoundaryLookupContext ctx =
        lookupCtx != null ? lookupCtx : stateLink.merklePool().newBoundaryLookupContext();
    Map<Long, Integer> startVoxelCache = new HashMap<>();
    Map<Long, Integer> endVoxelCache = new HashMap<>();
    Map<Long, Integer> runningExpectedState = new HashMap<>();

    for (int i = 0; i < n; i++) {
      if (!isVoxelAction(actions[i] & 0xFF)) {
        continue;
      }
      long pk = packPosKey(xs[i], ys[i], zs[i]);
      boolean isFirst = firstIdxByPos.get(pk) == i;
      boolean isLast = lastIdxByPos.get(pk) == i;
      if (isFirst && stateLink.startEpochChunkRootId() > 0L) {
        int startSt =
            lookupBoundaryVoxel(
                startVoxelCache,
                pk,
                ctx,
                stateLink.startEpochChunkRootId(),
                xs[i] & 15,
                ys[i],
                zs[i] & 15,
                stateLink.minSectionY());
        if (startSt == oldStates[i]) {
          elideOld[i] = 1;
          oldElidedCount++;
        }
      } else if (!isFirst) {
        Integer prevNew = runningExpectedState.get(pk);
        if (prevNew != null && prevNew == oldStates[i]) {
          elideOld[i] = 1;
          oldElidedCount++;
        }
      }
      if (isLast && stateLink.endEpochChunkRootId() > 0L) {
        int endSt =
            lookupBoundaryVoxel(
                endVoxelCache,
                pk,
                ctx,
                stateLink.endEpochChunkRootId(),
                xs[i] & 15,
                ys[i],
                zs[i] & 15,
                stateLink.minSectionY());
        if (endSt == newStates[i]) {
          elideNew[i] = 1;
          newElidedCount++;
        }
      }
      runningExpectedState.put(pk, newStates[i]);
    }

    if (oldElidedCount + newElidedCount == 0) {
      return soloBlock;
    }

    byte[] linkedBuf = new byte[outCap];
    int[] linkedMeta = new int[2];
    int linkedStatus =
        spi.encodeChunkBlockSoa(
            chunkX,
            chunkZ,
            n,
            ticks,
            xs,
            ys,
            zs,
            actors,
            actions,
            oldStates,
            newStates,
            amounts,
            metaIds,
            causeIds,
            elideOld,
            elideNew,
            true,
            stateLink.startEpochChunkRootId(),
            stateLink.endEpochChunkRootId(),
            stateLink.minSectionY(),
            linkedBuf,
            linkedMeta);
    if (linkedStatus == LcauNativeCodecSpi.STATUS_INVALID_INPUT) {
      throw new LcauCorruptionException("LcauNativeCodecSpi rejected invalid state-linked SoA input");
    }
    if (linkedStatus != LcauNativeCodecSpi.STATUS_OK) {
      return null;
    }
    int linkedLen = linkedMeta[0];
    if (linkedLen < 12 || linkedLen > linkedBuf.length) {
      throw new LcauCorruptionException(
          "LcauNativeCodecSpi returned invalid state-linked frame length: " + linkedLen);
    }
    if (linkedLen < soloLen) {
      return new EncodedChunkBlock(
          Arrays.copyOf(linkedBuf, linkedLen),
          new EncodeStats(n, linkedMeta[1], oldElidedCount, newElidedCount, linkedLen));
    }
    return soloBlock;
  }

  private static EncodedChunkBlock encodeChunkBlockPureJava(
      String worldId,
      int chunkX,
      int chunkZ,
      List<AuditEvent> rawEvents,
      CaptureMode mode,
      LcauMetaPool metaPool,
      MerkleBoundaryLink stateLink,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx)
      throws IOException {
    List<AuditEvent> events = mode == CaptureMode.COALESCED ? coalesceEvents(rawEvents) : rawEvents;
    int n = events.size();

    // Track per-coordinate voxel touch counts to identify first/last touch for Merkle state elision.
    Map<Long, Integer> firstIdxByPos = null;
    Map<Long, Integer> lastIdxByPos = null;
    if (stateLink != null && n > 0) {
      firstIdxByPos = new HashMap<>();
      lastIdxByPos = new HashMap<>();
      for (int i = 0; i < n; i++) {
        AuditEvent e = events.get(i);
        if (e.isVoxelMutation()) {
          long pk = packPosKey(e.x(), e.y(), e.z());
          firstIdxByPos.putIfAbsent(pk, i);
          lastIdxByPos.put(pk, i);
        }
      }
      if (firstIdxByPos.isEmpty()) {
        firstIdxByPos = null;
        lastIdxByPos = null;
      }
    }

    int[] metaIds = new int[n];
    boolean[] elideOld = new boolean[n];
    boolean[] elideNew = new boolean[n];
    int oldElidedCount = 0;
    int newElidedCount = 0;

    Map<Integer, Integer> actorFreq = new HashMap<>();
    Map<Integer, Integer> soloStateFreq = new HashMap<>();
    Map<Integer, Integer> linkedStateFreq = firstIdxByPos != null ? new HashMap<>() : null;
    Map<Integer, Integer> metaFreq = new HashMap<>();

    LcpMerkleOctantPool.BoundaryLookupContext ctx =
        firstIdxByPos != null
            ? (lookupCtx != null ? lookupCtx : stateLink.merklePool().newBoundaryLookupContext())
            : null;
    Map<Long, Integer> startVoxelCache = firstIdxByPos != null ? new HashMap<>() : null;
    Map<Long, Integer> endVoxelCache = firstIdxByPos != null ? new HashMap<>() : null;
    Map<Long, Integer> runningExpectedState = firstIdxByPos != null ? new HashMap<>() : null;

    for (int i = 0; i < n; i++) {
      AuditEvent e = events.get(i);
      actorFreq.merge(e.actorId(), 1, Integer::sum);
      int mId = metaPool.intern(e.metaBytes());
      metaIds[i] = mId;
      if (mId != 0) {
        metaFreq.merge(mId, 1, Integer::sum);
      }

      soloStateFreq.merge(e.oldState(), 1, Integer::sum);
      soloStateFreq.merge(e.newState(), 1, Integer::sum);

      if (firstIdxByPos != null && e.isVoxelMutation()) {
        long pk = packPosKey(e.x(), e.y(), e.z());
        boolean isFirst = firstIdxByPos.get(pk) == i;
        boolean isLast = lastIdxByPos.get(pk) == i;
        if (isFirst && stateLink.startEpochChunkRootId() > 0L) {
          int startSt =
              lookupBoundaryVoxel(
                  startVoxelCache,
                  pk,
                  ctx,
                  stateLink.startEpochChunkRootId(),
                  e.x() & 15,
                  e.y(),
                  e.z() & 15,
                  stateLink.minSectionY());
          if (startSt == e.oldState()) {
            elideOld[i] = true;
            oldElidedCount++;
          }
        } else if (!isFirst) {
          Integer prevNew = runningExpectedState.get(pk);
          if (prevNew != null && prevNew == e.oldState()) {
            elideOld[i] = true;
            oldElidedCount++;
          }
        }
        if (isLast && stateLink.endEpochChunkRootId() > 0L) {
          int endSt =
              lookupBoundaryVoxel(
                  endVoxelCache,
                  pk,
                  ctx,
                  stateLink.endEpochChunkRootId(),
                  e.x() & 15,
                  e.y(),
                  e.z() & 15,
                  stateLink.minSectionY());
          if (endSt == e.newState()) {
            elideNew[i] = true;
            newElidedCount++;
          }
        }
        runningExpectedState.put(pk, e.newState());
      }

      if (linkedStateFreq != null) {
        if (!elideOld[i]) {
          linkedStateFreq.merge(e.oldState(), 1, Integer::sum);
        }
        if (!elideNew[i]) {
          linkedStateFreq.merge(e.newState(), 1, Integer::sum);
        }
      }
    }

    // Build frequency-ranked local dictionaries (rank 0 = most frequent -> 1-bit tiered code).
    int[] actorDict = buildRankedDict(actorFreq);
    Map<Integer, Integer> actorMap = indexDict(actorDict);
    int[] metaDict = buildRankedDict(metaFreq);
    Map<Integer, Integer> metaMap = indexDict(metaDict);
    long baseTick = n == 0 ? 0L : events.get(0).tick();

    // Always evaluate the self-contained Solo candidate (0 PITR header bytes, 0 decode lookups).
    int[] soloStateDict = buildRankedDict(soloStateFreq);
    Map<Integer, Integer> soloStateMap = indexDict(soloStateDict);
    boolean[] noElide = new boolean[n];
    EncodedChunkBlock soloBlock =
        buildBestFramedBlock(
            chunkX,
            chunkZ,
            events,
            baseTick,
            actorDict,
            actorMap,
            soloStateDict,
            soloStateMap,
            metaDict,
            metaMap,
            metaIds,
            noElide,
            noElide,
            null,
            0,
            0);

    if (firstIdxByPos != null && (oldElidedCount + newElidedCount) > 0) {
      int[] linkedStateDict = buildRankedDict(linkedStateFreq);
      Map<Integer, Integer> linkedStateMap = indexDict(linkedStateDict);
      EncodedChunkBlock linkedBlock =
          buildBestFramedBlock(
              chunkX,
              chunkZ,
              events,
              baseTick,
              actorDict,
              actorMap,
              linkedStateDict,
              linkedStateMap,
              metaDict,
              metaMap,
              metaIds,
              elideOld,
              elideNew,
              stateLink,
              oldElidedCount,
              newElidedCount);
      if (linkedBlock.bytes().length < soloBlock.bytes().length) {
        return linkedBlock;
      }
    }
    return soloBlock;
  }

  private static EncodedChunkBlock buildBestFramedBlock(
      int chunkX,
      int chunkZ,
      List<AuditEvent> events,
      long baseTick,
      int[] actorDict,
      Map<Integer, Integer> actorMap,
      int[] stateDict,
      Map<Integer, Integer> stateMap,
      int[] metaDict,
      Map<Integer, Integer> metaMap,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew,
      MerkleBoundaryLink stateLink,
      int oldElidedCount,
      int newElidedCount) {
    int n = events.size();
    boolean stateLinked = stateLink != null;

    // Precompute uncompressed direct-access micro-header shared by CAUSAL_BITPACK & COLUMNAR_BITPACK.
    int minLx = 0;
    int maxLx = 0;
    int minLz = 0;
    int maxLz = 0;
    int minY = 0;
    int maxY = 0;
    int relSectionYMask = 0;
    if (n > 0) {
      AuditEvent first = events.get(0);
      minLx = maxLx = first.x() & 15;
      minLz = maxLz = first.z() & 15;
      minY = maxY = first.y();
      for (int i = 1; i < n; i++) {
        AuditEvent e = events.get(i);
        int lx = e.x() & 15;
        int lz = e.z() & 15;
        int y = e.y();
        if (lx < minLx) minLx = lx;
        if (lx > maxLx) maxLx = lx;
        if (lz < minLz) minLz = lz;
        if (lz > maxLz) maxLz = lz;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
      }
      int minSecY = Math.floorDiv(minY, 16);
      for (int i = 0; i < n; i++) {
        int sd = Math.floorDiv(events.get(i).y(), 16) - minSecY;
        relSectionYMask |= (sd >= 31 ? (1 << 31) : (1 << sd));
      }
    }
    int deltaY = maxY - minY;
    byte[] microHeaderBytes =
        encodeMicroHeader(minLx, maxLx, minLz, maxLz, minY, deltaY, relSectionYMask, actorDict);

    // Candidate 1: MODE_CAUSAL_BITPACK (parametric AST generators + tiered bit-packing).
    int[] liftedOut = new int[1];
    byte[] causalBody =
        encodeCausalBitpackBody(
            events,
            baseTick,
            actorDict,
            actorMap,
            stateDict,
            stateMap,
            metaDict,
            metaMap,
            metaIds,
            elideOld,
            elideNew,
            stateLinked,
            liftedOut);

    // Candidate 2: MODE_COLUMNAR_BITPACK (zero AST framing; wins on pure uncorrelated noise).
    byte[] columnarBody =
        encodeColumnarBitpackBody(
            events,
            baseTick,
            minY,
            deltaY,
            actorDict,
            actorMap,
            stateDict,
            stateMap,
            metaDict,
            metaMap,
            metaIds,
            elideOld,
            elideNew,
            stateLinked);

    int bestMode = MODE_CAUSAL_BITPACK;
    byte[] bestBody = causalBody;
    int bestTotal = microHeaderBytes.length + causalBody.length;
    if (microHeaderBytes.length + columnarBody.length < bestTotal) {
      bestMode = MODE_COLUMNAR_BITPACK;
      bestBody = columnarBody;
      bestTotal = microHeaderBytes.length + columnarBody.length;
    }

    // Candidate 3: MODE_MICRO_INLINE (zero dict tables/micro-header; wins on 0..8 event chunks).
    if (n <= 8) {
      byte[] microBody =
          encodeMicroInlineBody(events, baseTick, metaIds, elideOld, elideNew, stateLinked);
      if (microBody.length < bestTotal) {
        bestMode = MODE_MICRO_INLINE;
        bestBody = microBody;
        bestTotal = microBody.length;
      }
    }

    // Single authoritative zero-LZ direct-access frame (reserved flag bit 3 strictly 0).
    int flagsByte =
        ((LcauArchiveFormat.FORMAT_VERSION & 0x0F) << VERSION_SHIFT)
            | (bestMode & MODE_MASK)
            | (stateLinked ? FLAG_STATE_LINKED : 0);

    ByteArrayOutputStream frame = new ByteArrayOutputStream(24 + bestTotal);
    LcpArchiveFormat.writeLeInt(frame, LcauArchiveFormat.LCAU_MAGIC);
    frame.write(flagsByte & 0xFF);
    LcpArchiveFormat.writeZigZagVarInt(frame, chunkX);
    LcpArchiveFormat.writeZigZagVarInt(frame, chunkZ);
    LcpArchiveFormat.writeZigZagVarLong(frame, baseTick);
    if (stateLinked) {
      boolean customMinY = stateLink.minSectionY() != DEFAULT_MIN_SECTION_Y;
      long packedStart = (stateLink.startEpochChunkRootId() << 1) | (customMinY ? 1L : 0L);
      long endDelta = stateLink.endEpochChunkRootId() - stateLink.startEpochChunkRootId();
      LcpArchiveFormat.writeVarLong(frame, packedStart);
      LcpArchiveFormat.writeZigZagVarLong(frame, endDelta);
      if (customMinY) {
        LcpArchiveFormat.writeZigZagVarInt(frame, stateLink.minSectionY());
      }
    }
    if (bestMode != MODE_MICRO_INLINE) {
      frame.write(microHeaderBytes, 0, microHeaderBytes.length);
    }
    frame.write(bestBody, 0, bestBody.length);

    byte[] payload = frame.toByteArray();
    int crc = LcpArchiveFormat.crc32c(payload, 0, payload.length);
    byte[] resultBytes = Arrays.copyOf(payload, payload.length + 4);
    resultBytes[payload.length] = (byte) (crc & 0xFF);
    resultBytes[payload.length + 1] = (byte) ((crc >>> 8) & 0xFF);
    resultBytes[payload.length + 2] = (byte) ((crc >>> 16) & 0xFF);
    resultBytes[payload.length + 3] = (byte) ((crc >>> 24) & 0xFF);

    return new EncodedChunkBlock(
        resultBytes,
        new EncodeStats(n, liftedOut[0], oldElidedCount, newElidedCount, resultBytes.length));
  }

  private static byte[] encodeMicroHeader(
      int minLx,
      int maxLx,
      int minLz,
      int maxLz,
      int minY,
      int deltaY,
      int relSectionYMask,
      int[] actorDict) {
    ByteArrayOutputStream out = new ByteArrayOutputStream(12 + actorDict.length * 2);
    out.write(((minLx & 0x0F) << 4) | (maxLx & 0x0F));
    out.write(((minLz & 0x0F) << 4) | (maxLz & 0x0F));
    LcpArchiveFormat.writeZigZagVarInt(out, minY);
    LcpArchiveFormat.writeVarInt(out, deltaY);
    LcpArchiveFormat.writeVarInt(out, relSectionYMask);
    LcpArchiveFormat.writeVarInt(out, actorDict.length);
    for (int actorId : actorDict) {
      LcpArchiveFormat.writeZigZagVarInt(out, actorId);
    }
    return out.toByteArray();
  }

  /**
   * Decodes a {@code CRC-32C}-framed {@code LCAU-1.0} chunk sub-block back into exact canonical
   * {@link AuditEvent} records ({@code AUDIT-01}, {@code AUDIT-02}, {@code S-004}).
   */
  public static List<AuditEvent> decodeChunkBlock(
      String worldId, byte[] framedBytes, LcauMetaPool metaPool, LcpMerkleOctantPool merklePool)
      throws IOException {
    return decodeChunkBlockWithContext(worldId, framedBytes, metaPool, merklePool, null);
  }

  /**
   * Decodes a {@code CRC-32C}-framed {@code LCAU-1.0} chunk sub-block reusing an optional
   * operation-scoped {@link LcpMerkleOctantPool.BoundaryLookupContext}.
   */
  public static List<AuditEvent> decodeChunkBlockWithContext(
      String worldId,
      byte[] framedBytes,
      LcauMetaPool metaPool,
      LcpMerkleOctantPool merklePool,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx)
      throws IOException {
    return decodeChunkBlockFiltered(
        worldId, framedBytes, QueryFilter.ALL, metaPool, merklePool, lookupCtx);
  }

  /**
   * Decodes only events matching exact world coordinate {@code (targetX, targetY, targetZ)} and
   * tick window {@code [minTick, maxTick]} using {@code O(1)} uncompressed micro-header pruning,
   * causal AST predicate pushdown, and lazy PITR/metadata resolution strictly for matched events.
   */
  public static List<AuditEvent> decodeChunkBlockForCoord(
      String worldId,
      byte[] framedBytes,
      int targetX,
      int targetY,
      int targetZ,
      long minTick,
      long maxTick,
      LcauMetaPool metaPool,
      LcpMerkleOctantPool merklePool,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx)
      throws IOException {
    return decodeChunkBlockFiltered(
        worldId,
        framedBytes,
        QueryFilter.coord(targetX, targetY, targetZ, minTick, maxTick),
        metaPool,
        merklePool,
        lookupCtx);
  }

  /**
   * Decodes only events attributed to {@code targetActorId} within {@code [minTick, maxTick]}
   * using {@code O(1)} micro-header {@code actorDict} pruning, causal AST actor pushdown, and lazy
   * PITR/metadata resolution strictly for matched events.
   */
  public static List<AuditEvent> decodeChunkBlockForActor(
      String worldId,
      byte[] framedBytes,
      int targetActorId,
      long minTick,
      long maxTick,
      LcauMetaPool metaPool,
      LcpMerkleOctantPool merklePool,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx)
      throws IOException {
    return decodeChunkBlockFiltered(
        worldId,
        framedBytes,
        QueryFilter.actor(targetActorId, minTick, maxTick),
        metaPool,
        merklePool,
        lookupCtx);
  }

  /**
   * Decodes only events inside the inclusive 3D bounding box
   * {@code [minX..maxX] x [minY..maxY] x [minZ..maxZ]} and tick window {@code [minTick, maxTick]}
   * using {@code O(1)} micro-header spatial pruning and AST bounding-box pushdown.
   */
  public static List<AuditEvent> decodeChunkBlockForBox(
      String worldId,
      byte[] framedBytes,
      int minX,
      int maxX,
      int minY,
      int maxY,
      int minZ,
      int maxZ,
      long minTick,
      long maxTick,
      LcauMetaPool metaPool,
      LcpMerkleOctantPool merklePool,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx)
      throws IOException {
    return decodeChunkBlockFiltered(
        worldId,
        framedBytes,
        QueryFilter.box(minX, maxX, minY, maxY, minZ, maxZ, minTick, maxTick, 0),
        metaPool,
        merklePool,
        lookupCtx);
  }

  /**
   * Decodes only events inside the inclusive 3D bounding box, tick window, and optional
   * {@code actionMask} ({@code 0} = all actions), pushing action filtering before metadata
   * resolution and PITR state-linked elision lookups.
   */
  public static List<AuditEvent> decodeChunkBlockForBox(
      String worldId,
      byte[] framedBytes,
      int minX,
      int maxX,
      int minY,
      int maxY,
      int minZ,
      int maxZ,
      long minTick,
      long maxTick,
      int actionMask,
      LcauMetaPool metaPool,
      LcpMerkleOctantPool merklePool,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx)
      throws IOException {
    return decodeChunkBlockFiltered(
        worldId,
        framedBytes,
        QueryFilter.box(minX, maxX, minY, maxY, minZ, maxZ, minTick, maxTick, actionMask),
        metaPool,
        merklePool,
        lookupCtx);
  }

  private static List<AuditEvent> decodeChunkBlockFiltered(
      String worldId,
      byte[] framedBytes,
      QueryFilter filter,
      LcauMetaPool metaPool,
      LcpMerkleOctantPool merklePool,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx)
      throws IOException {
    if (framedBytes == null || framedBytes.length < 12) {
      throw new LcauCorruptionException(
          "Truncated LCAU chunk sub-block: len=" + (framedBytes == null ? 0 : framedBytes.length));
    }
    int payloadLen = framedBytes.length - 4;
    int storedCrc =
        ByteBuffer.wrap(framedBytes, payloadLen, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    int computedCrc = LcpArchiveFormat.crc32c(framedBytes, 0, payloadLen);
    if (computedCrc != storedCrc) {
      throw new LcauCorruptionException(
          "CRC-32C mismatch on LCAU chunk sub-block: expected=0x"
              + Integer.toHexString(storedCrc)
              + " actual=0x"
              + Integer.toHexString(computedCrc));
    }

    ByteBuffer buf = ByteBuffer.wrap(framedBytes, 0, payloadLen).order(ByteOrder.LITTLE_ENDIAN);
    int magic = buf.getInt();
    if (magic != LcauArchiveFormat.LCAU_MAGIC) {
      throw new LcauCorruptionException("Invalid LCAU chunk magic: 0x" + Integer.toHexString(magic));
    }
    int flagsByte = buf.get() & 0xFF;
    int version = (flagsByte >>> VERSION_SHIFT) & 0x0F;
    if (version != LcauArchiveFormat.FORMAT_VERSION) {
      throw new LcauCorruptionException("Unsupported LCAU format version: " + version);
    }
    if ((flagsByte & FLAG_RESERVED_BIT3) != 0) {
      throw new LcauCorruptionException(
          "Reserved LCAU flag bit 3 must be 0: flags=0x" + Integer.toHexString(flagsByte));
    }
    int blockMode = flagsByte & MODE_MASK;
    boolean stateLinked = (flagsByte & FLAG_STATE_LINKED) != 0;

    try {
      int chunkX = LcpArchiveFormat.readZigZagVarInt(buf);
      int chunkZ = LcpArchiveFormat.readZigZagVarInt(buf);
      long baseTick = LcpArchiveFormat.readZigZagVarLong(buf);
      long startRootId = 0L;
      long endRootId = 0L;
      int minSectionY = 0;
      if (stateLinked) {
        long packedStart = LcpArchiveFormat.readVarLong(buf);
        startRootId = packedStart >>> 1;
        endRootId = startRootId + LcpArchiveFormat.readZigZagVarLong(buf);
        minSectionY =
            (packedStart & 1L) != 0L
                ? LcpArchiveFormat.readZigZagVarInt(buf)
                : DEFAULT_MIN_SECTION_Y;
      }

      int microMinY = 0;
      int microDeltaY = 0;
      int[] actorDict = null;
      if (blockMode != MODE_MICRO_INLINE) {
        if (buf.remaining() < 2) {
          throw new LcauCorruptionException("Truncated LCAU micro-header");
        }
        int lxBounds = buf.get() & 0xFF;
        int lzBounds = buf.get() & 0xFF;
        int minLx = (lxBounds >>> 4) & 0x0F;
        int maxLx = lxBounds & 0x0F;
        int minLz = (lzBounds >>> 4) & 0x0F;
        int maxLz = lzBounds & 0x0F;
        if (minLx > maxLx || minLz > maxLz) {
          throw new LcauCorruptionException("Invalid LCAU micro-header horizontal bounds");
        }
        microMinY = LcpArchiveFormat.readZigZagVarInt(buf);
        microDeltaY = LcpArchiveFormat.readVarInt(buf);
        if (microDeltaY < 0 || microDeltaY > 16_777_216) {
          throw new LcauCorruptionException("Invalid LCAU micro-header deltaY: " + microDeltaY);
        }
        int relSectionYMask = LcpArchiveFormat.readVarInt(buf);
        int actorDictLen = LcpArchiveFormat.readVarInt(buf);
        if (actorDictLen < 0 || actorDictLen > 1_000_000) {
          throw new LcauCorruptionException("Invalid LCAU micro-header actorDictLen: " + actorDictLen);
        }
        actorDict = new int[actorDictLen];
        for (int i = 0; i < actorDictLen; i++) {
          actorDict[i] = LcpArchiveFormat.readZigZagVarInt(buf);
        }
        if (!filter.matchesMicroHeader(
            chunkX,
            chunkZ,
            minLx,
            maxLx,
            minLz,
            maxLz,
            microMinY,
            microMinY + microDeltaY,
            relSectionYMask,
            actorDict)) {
          return List.of();
        }
      } else if (!filter.matchesChunkBounds(chunkX, chunkZ)) {
        return List.of();
      }

      int bodyOffset = buf.position();
      int bodyLen = payloadLen - bodyOffset;
      List<DecodedProtoEvent> proto =
          decodeBodyWithFilter(
              blockMode,
              framedBytes,
              bodyOffset,
              bodyLen,
              chunkX,
              chunkZ,
              baseTick,
              microMinY,
              microDeltaY,
              actorDict,
              stateLinked,
              filter);

      if (proto.isEmpty()) {
        return List.of();
      }

      if (stateLinked && filter.includesVoxelActions()) {
        // Multi-actor StateLinked chunks can forward-chain elidedOld across different actors at the
        // same voxel coordinate. If a matched actor event has elidedOld in a multi-actor chunk,
        // collect strictly the voxel events at those matched coordinates so forward-chaining stays
        // exact while resolving zero unrelated PITR coordinates.
        if (filter.kind == FilterKind.ACTOR
            && (blockMode == MODE_MICRO_INLINE || actorDict.length > 1)) {
          Set<Long> neededCoords = null;
          for (DecodedProtoEvent p : proto) {
            if (p.elidedOld && isVoxelAction(p.action)) {
              if (neededCoords == null) {
                neededCoords = new HashSet<>();
              }
              neededCoords.add(packPosKey(p.x, p.y, p.z));
            }
          }
          if (neededCoords != null) {
            QueryFilter chainFilter =
                QueryFilter.actorOrVoxelCoords(
                    filter.targetActorId, filter.minTick, filter.maxTick, neededCoords);
            proto =
                decodeBodyWithFilter(
                    blockMode,
                    framedBytes,
                    bodyOffset,
                    bodyLen,
                    chunkX,
                    chunkZ,
                    baseTick,
                    microMinY,
                    microDeltaY,
                    actorDict,
                    true,
                    chainFilter);
          }
        }
        resolveStateLinkedElisions(
            proto, merklePool, lookupCtx, startRootId, endRootId, minSectionY);
      }

      List<AuditEvent> out = new ArrayList<>(proto.size());
      for (DecodedProtoEvent p : proto) {
        if (!filter.matchesFinalEvent(p)) {
          continue;
        }
        byte[] meta = p.metaId == 0 ? new byte[0] : metaPool.resolveShared(p.metaId);
        out.add(
            new AuditEvent(
                p.tick,
                worldId,
                p.x,
                p.y,
                p.z,
                p.actorId,
                p.action,
                p.oldState,
                p.newState,
                p.amount,
                meta,
                p.rootCauseId));
      }
      return out;
    } catch (LcpCorruptionException ex) {
      throw new LcauCorruptionException("Corrupt LCAU stream: " + ex.getMessage(), ex);
    }
  }

  private static List<DecodedProtoEvent> decodeBodyWithFilter(
      int blockMode,
      byte[] framedBytes,
      int bodyOffset,
      int bodyLen,
      int chunkX,
      int chunkZ,
      long baseTick,
      int microMinY,
      int microDeltaY,
      int[] actorDict,
      boolean stateLinked,
      QueryFilter filter)
      throws LcauCorruptionException {
    BitReader br = new BitReader(framedBytes, bodyOffset, bodyLen);
    return switch (blockMode) {
      case MODE_MICRO_INLINE ->
          decodeMicroInlineBody(br, chunkX, chunkZ, baseTick, stateLinked, filter);
      case MODE_CAUSAL_BITPACK ->
          decodeCausalBitpackBody(br, chunkX, chunkZ, baseTick, actorDict, stateLinked, filter);
      case MODE_COLUMNAR_BITPACK ->
          decodeColumnarBitpackBody(
              br, chunkX, chunkZ, baseTick, microMinY, microDeltaY, actorDict, stateLinked, filter);
      default -> throw new LcauCorruptionException("Unknown LCAU block mode: " + blockMode);
    };
  }

  /**
   * Materializes inline state bridges for a state-linked chunk sub-block so its linked PITR epoch
   * can safely be pruned without losing canonical {@code SHA-256} replay ({@code AUDIT-02}).
   */
  public static EncodedChunkBlock materializeInlineStateBridges(
      String worldId,
      int chunkX,
      int chunkZ,
      byte[] stateLinkedBlock,
      LcauMetaPool metaPool,
      LcpMerkleOctantPool merklePool)
      throws IOException {
    return materializeInlineStateBridgesWithContext(
        worldId, chunkX, chunkZ, stateLinkedBlock, metaPool, merklePool, null);
  }

  /**
   * Materializes inline state bridges using an optional operation-scoped {@link
   * LcpMerkleOctantPool.BoundaryLookupContext}. Already self-contained ({@code Solo}) sub-blocks
   * pass through after fail-closed {@code CRC-32C} and magic validation without re-encoding.
   */
  public static EncodedChunkBlock materializeInlineStateBridgesWithContext(
      String worldId,
      int chunkX,
      int chunkZ,
      byte[] stateLinkedBlock,
      LcauMetaPool metaPool,
      LcpMerkleOctantPool merklePool,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx)
      throws IOException {
    if (stateLinkedBlock == null || stateLinkedBlock.length < 12) {
      throw new LcauCorruptionException(
          "Truncated LCAU chunk sub-block: len="
              + (stateLinkedBlock == null ? 0 : stateLinkedBlock.length));
    }
    int payloadLen = stateLinkedBlock.length - 4;
    int storedCrc =
        ByteBuffer.wrap(stateLinkedBlock, payloadLen, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    int computedCrc = LcpArchiveFormat.crc32c(stateLinkedBlock, 0, payloadLen);
    if (computedCrc != storedCrc) {
      throw new LcauCorruptionException(
          "CRC-32C mismatch on LCAU chunk sub-block: expected=0x"
              + Integer.toHexString(storedCrc)
              + " actual=0x"
              + Integer.toHexString(computedCrc));
    }
    int magic = ByteBuffer.wrap(stateLinkedBlock, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    if (magic != LcauArchiveFormat.LCAU_MAGIC) {
      throw new LcauCorruptionException("Invalid LCAU chunk magic: 0x" + Integer.toHexString(magic));
    }
    int flagsByte = stateLinkedBlock[4] & 0xFF;
    int version = (flagsByte >>> VERSION_SHIFT) & 0x0F;
    if (version != LcauArchiveFormat.FORMAT_VERSION) {
      throw new LcauCorruptionException("Unsupported LCAU format version: " + version);
    }
    if ((flagsByte & FLAG_RESERVED_BIT3) != 0) {
      throw new LcauCorruptionException(
          "Reserved LCAU flag bit 3 must be 0: flags=0x" + Integer.toHexString(flagsByte));
    }
    if ((flagsByte & FLAG_STATE_LINKED) == 0) {
      byte[] copy = Arrays.copyOf(stateLinkedBlock, stateLinkedBlock.length);
      return new EncodedChunkBlock(copy, new EncodeStats(0, 0, 0, 0, copy.length));
    }
    List<AuditEvent> decoded =
        decodeChunkBlockWithContext(worldId, stateLinkedBlock, metaPool, merklePool, lookupCtx);
    return encodeChunkBlockWithContext(
        worldId, chunkX, chunkZ, decoded, CaptureMode.STRICT, metaPool, null, null);
  }

  // ==================== MODE 0: MICRO_INLINE (ultra-sparse 0..8 events) ====================

  private static byte[] encodeMicroInlineBody(
      List<AuditEvent> events,
      long baseTick,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew,
      boolean stateLinked) {
    BitWriter bw = new BitWriter(Math.max(16, events.size() * 8));
    bw.writeVarInt(events.size());
    long prevTick = baseTick;
    for (int i = 0; i < events.size(); i++) {
      AuditEvent e = events.get(i);
      bw.writeBits(e.action() & 0x0F, 4);
      if (stateLinked) {
        bw.writeBit(elideOld[i] ? 1 : 0);
        bw.writeBit(elideNew[i] ? 1 : 0);
      }
      bw.writeBit(metaIds[i] != 0 ? 1 : 0);
      bw.writeBit(e.amount() != 0 ? 1 : 0);
      bw.writeBit(e.rootCauseId() != 0L ? 1 : 0);
      bw.writeSignedRice(e.tick() - prevTick, 2);
      prevTick = e.tick();
      bw.writeZigZagVarInt(e.actorId());
      bw.writeBits(e.x() & 15, 4);
      bw.writeBits(e.z() & 15, 4);
      bw.writeZigZagVarInt(e.y());
      if (!elideOld[i]) {
        bw.writeZigZagVarInt(e.oldState());
      }
      if (!elideNew[i]) {
        bw.writeZigZagVarInt(e.newState());
      }
      if (metaIds[i] != 0) {
        bw.writeVarInt(metaIds[i]);
      }
      if (e.amount() != 0) {
        bw.writeZigZagVarInt(e.amount());
      }
      if (e.rootCauseId() != 0L) {
        bw.writeZigZagVarLong(e.rootCauseId());
      }
    }
    return bw.toByteArray();
  }

  private static List<DecodedProtoEvent> decodeMicroInlineBody(
      BitReader br, int chunkX, int chunkZ, long baseTick, boolean stateLinked, QueryFilter filter)
      throws LcauCorruptionException {
    int count = br.readVarInt();
    if (count < 0 || count > 64) {
      throw new LcauCorruptionException("Invalid MICRO_INLINE event count: " + count);
    }
    List<DecodedProtoEvent> out = new ArrayList<>(filter.kind == FilterKind.NONE ? count : 4);
    long tick = baseTick;
    for (int i = 0; i < count; i++) {
      int action = (int) br.readBits(4);
      boolean elOld = stateLinked && br.readBit() == 1;
      boolean elNew = stateLinked && br.readBit() == 1;
      boolean hasMeta = br.readBit() == 1;
      boolean hasAmt = br.readBit() == 1;
      boolean hasCause = br.readBit() == 1;
      tick += br.readSignedRice(2);
      int actorId = br.readZigZagVarInt();
      int lx = (int) br.readBits(4);
      int lz = (int) br.readBits(4);
      int y = br.readZigZagVarInt();
      int oldSt = elOld ? 0 : br.readZigZagVarInt();
      int newSt = elNew ? 0 : br.readZigZagVarInt();
      int metaId = hasMeta ? br.readVarInt() : 0;
      int amount = hasAmt ? br.readZigZagVarInt() : 0;
      long causeId = hasCause ? br.readZigZagVarLong() : 0L;
      int wx = (chunkX << 4) | lx;
      int wz = (chunkZ << 4) | lz;
      if (filter.matchesEvent(wx, y, wz, actorId, action, tick, stateLinked)) {
        out.add(
            new DecodedProtoEvent(
                tick, wx, y, wz, actorId, action, oldSt, newSt, amount, metaId, causeId, elOld, elNew));
      }
    }
    return out;
  }

  // ==================== MODE 1: CAUSAL_BITPACK (Parametric Causal AST) ====================

  private static byte[] encodeCausalBitpackBody(
      List<AuditEvent> events,
      long baseTick,
      int[] actorDict,
      Map<Integer, Integer> actorMap,
      int[] stateDict,
      Map<Integer, Integer> stateMap,
      int[] metaDict,
      Map<Integer, Integer> metaMap,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew,
      boolean stateLinked,
      int[] liftedOut) {
    int n = events.size();
    BitWriter bw = new BitWriter(Math.max(32, n * 3));
    writeBitDict(bw, stateDict);
    writeBitDict(bw, metaDict);
    bw.writeVarInt(n);

    int actorSize = actorDict.length;
    int stateSize = stateDict.length;
    int metaSize = metaDict.length;
    int lifted = 0;
    long prevTick = baseTick;
    int i = 0;

    while (i < n) {
      // 1. Try parametric PISTON_OSC (alternating state oscillation at a fixed position, O(log m)).
      int oscEnd = detectPistonOscEnd(events, i, metaIds, elideOld, elideNew);
      if (oscEnd - i >= 4) {
        bw.writeBits(OP_PISTON_OSC, 3);
        prevTick =
            writePistonOsc(
                bw, events, i, oscEnd, prevTick, actorMap, actorSize, stateMap, stateSize,
                metaMap, metaSize, metaIds, elideOld, elideNew, stateLinked);
        lifted += (oscEnd - i);
        i = oscEnd;
        continue;
      }

      // 1b. Try frequency-coded PERIODIC_CYCLE (multi-block redstone clock / repeater/observer loop).
      PeriodicCycleMatch cycle = detectPeriodicCycle(events, i, metaIds, elideOld, elideNew);
      if (cycle != null) {
        bw.writeBits(OP_PISTON_OSC, 3);
        prevTick =
            writePeriodicCycle(
                bw, cycle, events, i, prevTick, actorMap, actorSize, stateMap, stateSize,
                metaMap, metaSize, metaIds, elideOld, elideNew, stateLinked);
        int totalCycleEvents = cycle.cycleLen() * cycle.repeatCount();
        lifted += totalCycleEvents;
        i += totalCycleEvents;
        continue;
      }

      // 2. Try parametric WATER_MIRROR (paired symmetric multi-coord spread + recede).
      int mirrorHalf = detectWaterMirrorHalf(events, i, metaIds, elideOld, elideNew);
      if (mirrorHalf >= 3) {
        bw.writeBits(OP_WATER_MIRROR, 3);
        prevTick =
            writeWaterMirror(
                bw, events, i, mirrorHalf, prevTick, actorMap, actorSize, stateMap, stateSize,
                metaMap, metaSize, metaIds, elideOld, elideNew, stateLinked);
        lifted += mirrorHalf * 2;
        i += mirrorHalf * 2;
        continue;
      }

      int runEnd = findCausalRunEnd(events, i, metaIds, elideOld, elideNew);
      int runLen = runEnd - i;

      if (runLen >= 3) {
        // 3. Try parametric BOX_FILL (O(log m) cuboid fill).
        BoxMatch box = detectBoxFill(events, i, runEnd, metaIds);
        if (box != null) {
          bw.writeBits(OP_BOX_FILL, 3);
          prevTick =
              writeBoxFill(
                  bw, box, events, i, runEnd, prevTick, actorMap, actorSize, stateMap, stateSize,
                  metaMap, metaSize, metaIds, elideOld, elideNew, stateLinked);
          lifted += runLen;
          i = runEnd;
          continue;
        }

        // 4. Try parametric RAY_STROKE (O(log m) linear 3D ray/bridge/tunnel).
        RayMatch ray = detectRayStroke(events, i, runEnd, metaIds);
        if (ray != null) {
          bw.writeBits(OP_RAY_STROKE, 3);
          prevTick =
              writeRayStroke(
                  bw, ray, events, i, runEnd, prevTick, actorMap, actorSize, stateMap, stateSize,
                  metaMap, metaSize, metaIds, elideOld, elideNew, stateLinked);
          lifted += runLen;
          i = runEnd;
          continue;
        }

        // 5. Try parametric FIXED_POS_BURST (CAUSE_HOPPER_BURST / fixed-coord burst).
        if (isFixedPositionRun(events, i, runEnd)) {
          bw.writeBits(OP_FIXED_POS_BURST, 3);
          prevTick =
              writeFixedPosBurst(
                  bw, events, i, runEnd, prevTick, actorMap, actorSize, stateMap, stateSize,
                  metaMap, metaSize, metaIds, elideOld, elideNew, stateLinked);
          lifted += runLen;
          i = runEnd;
          continue;
        }

        // 6. Try parametric BOX_BITMASK (CAUSE_EXPLOSION dense 3D bounding-box bitmask).
        BitmaskBoxMatch bbm = detectBoxBitmask(events, i, runEnd);
        if (bbm != null) {
          bw.writeBits(OP_BOX_BITMASK, 3);
          prevTick =
              writeBoxBitmask(
                  bw, bbm, events, i, runEnd, prevTick, actorMap, actorSize, stateMap, stateSize,
                  metaMap, metaSize, metaIds, elideOld, elideNew, stateLinked);
          lifted += runLen;
          i = runEnd;
          continue;
        }

        // 7. General bit-packed hoisted causal run.
        bw.writeBits(OP_LIFTED_RUN, 3);
        prevTick =
            writeLiftedRunBitpack(
                bw, events, i, runEnd, prevTick, actorMap, actorSize, stateMap, stateSize,
                metaMap, metaSize, metaIds, elideOld, elideNew, stateLinked);
        lifted += runLen;
        i = runEnd;
      } else {
        bw.writeBits(OP_ATOMIC, 3);
        prevTick =
            writeAtomicBitpack(
                bw, events.get(i), prevTick, actorMap, actorSize, stateMap, stateSize,
                metaMap, metaSize, metaIds[i], elideOld[i], elideNew[i], stateLinked);
        i++;
      }
    }

    liftedOut[0] = lifted;
    return bw.toByteArray();
  }

  private static List<DecodedProtoEvent> decodeCausalBitpackBody(
      BitReader br,
      int chunkX,
      int chunkZ,
      long baseTick,
      int[] actorDict,
      boolean stateLinked,
      QueryFilter filter)
      throws LcauCorruptionException {
    int[] stateDict = readBitDict(br);
    int[] metaDict = readBitDict(br);
    int expectedEvents = br.readVarInt();
    if (expectedEvents < 0 || expectedEvents > 4_000_000) {
      throw new LcauCorruptionException("Invalid CAUSAL_BITPACK event count: " + expectedEvents);
    }
    List<DecodedProtoEvent> out =
        new ArrayList<>(filter.kind == FilterKind.NONE ? expectedEvents : 8);
    long tick = baseTick;
    int[] seen = new int[1];

    while (seen[0] < expectedEvents) {
      int op = (int) br.readBits(3);
      tick =
          switch (op) {
            case OP_ATOMIC ->
                readAtomicBitpack(
                    br, chunkX, chunkZ, tick, actorDict, stateDict, metaDict, stateLinked, filter, seen, out);
            case OP_BOX_FILL ->
                readBoxFill(
                    br, chunkX, chunkZ, tick, actorDict, stateDict, metaDict, stateLinked, filter, seen, out);
            case OP_RAY_STROKE ->
                readRayStroke(
                    br, chunkX, chunkZ, tick, actorDict, stateDict, metaDict, stateLinked, filter, seen, out);
            case OP_PISTON_OSC ->
                readPistonOsc(
                    br, chunkX, chunkZ, tick, actorDict, stateDict, metaDict, stateLinked, filter, seen, out);
            case OP_WATER_MIRROR ->
                readWaterMirror(
                    br, chunkX, chunkZ, tick, actorDict, stateDict, metaDict, stateLinked, filter, seen, out);
            case OP_FIXED_POS_BURST ->
                readFixedPosBurst(
                    br, chunkX, chunkZ, tick, actorDict, stateDict, metaDict, stateLinked, filter, seen, out);
            case OP_BOX_BITMASK ->
                readBoxBitmask(
                    br, chunkX, chunkZ, tick, actorDict, stateDict, metaDict, stateLinked, filter, seen, out);
            case OP_LIFTED_RUN ->
                readLiftedRunBitpack(
                    br, chunkX, chunkZ, tick, actorDict, stateDict, metaDict, stateLinked, filter, seen, out);
            default -> throw new LcauCorruptionException("Unknown Causal AST opcode: " + op);
          };
    }
    if (seen[0] != expectedEvents) {
      throw new LcauCorruptionException(
          "CAUSAL_BITPACK decoded count mismatch: expected=" + expectedEvents + " got=" + seen[0]);
    }
    return out;
  }

  // ---- OP_ATOMIC ----

  private static long writeAtomicBitpack(
      BitWriter bw,
      AuditEvent e,
      long prevTick,
      Map<Integer, Integer> actorMap,
      int actorSize,
      Map<Integer, Integer> stateMap,
      int stateSize,
      Map<Integer, Integer> metaMap,
      int metaSize,
      int metaId,
      boolean elOld,
      boolean elNew,
      boolean stateLinked) {
    bw.writeBits(e.action() & 0x0F, 4);
    if (stateLinked) {
      bw.writeBit(elOld ? 1 : 0);
      bw.writeBit(elNew ? 1 : 0);
    }
    bw.writeBit(metaId != 0 ? 1 : 0);
    bw.writeBit(e.amount() != 0 ? 1 : 0);
    bw.writeBit(e.rootCauseId() != 0L ? 1 : 0);
    bw.writeSignedRice(e.tick() - prevTick, 2);
    bw.writeTieredIdx(actorMap.get(e.actorId()), actorSize);
    bw.writeBits(e.x() & 15, 4);
    bw.writeBits(e.z() & 15, 4);
    bw.writeSignedRice(e.y() - 64L, 5);
    if (!elOld) {
      bw.writeTieredIdx(stateMap.get(e.oldState()), stateSize);
    }
    if (!elNew) {
      bw.writeTieredIdx(stateMap.get(e.newState()), stateSize);
    }
    if (metaId != 0) {
      bw.writeTieredIdx(metaMap.get(metaId), metaSize);
    }
    if (e.amount() != 0) {
      bw.writeSignedRice(e.amount(), 2);
    }
    if (e.rootCauseId() != 0L) {
      bw.writeZigZagVarLong(e.rootCauseId());
    }
    return e.tick();
  }

  private static long readAtomicBitpack(
      BitReader br,
      int chunkX,
      int chunkZ,
      long prevTick,
      int[] actorDict,
      int[] stateDict,
      int[] metaDict,
      boolean stateLinked,
      QueryFilter filter,
      int[] seen,
      List<DecodedProtoEvent> out)
      throws LcauCorruptionException {
    int action = (int) br.readBits(4);
    boolean elOld = stateLinked && br.readBit() == 1;
    boolean elNew = stateLinked && br.readBit() == 1;
    boolean hasMeta = br.readBit() == 1;
    boolean hasAmt = br.readBit() == 1;
    boolean hasCause = br.readBit() == 1;
    long tick = prevTick + br.readSignedRice(2);
    int actorId = lookupDict(actorDict, br.readTieredIdx(actorDict.length), "actor");
    int lx = (int) br.readBits(4);
    int lz = (int) br.readBits(4);
    int y = (int) (64L + br.readSignedRice(5));
    int oldSt = elOld ? 0 : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
    int newSt = elNew ? 0 : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
    int metaId = hasMeta ? lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta") : 0;
    int amount = hasAmt ? (int) br.readSignedRice(2) : 0;
    long causeId = hasCause ? br.readZigZagVarLong() : 0L;
    seen[0]++;
    int wx = (chunkX << 4) | lx;
    int wz = (chunkZ << 4) | lz;
    if (filter.matchesEvent(wx, y, wz, actorId, action, tick, stateLinked)) {
      out.add(
          new DecodedProtoEvent(
              tick, wx, y, wz, actorId, action, oldSt, newSt, amount, metaId, causeId, elOld, elNew));
    }
    return tick;
  }

  // ---- OP_BOX_FILL (Parametric 3D Cuboid, O(log m) bits) ----

  private record BoxMatch(int x0, int y0, int z0, int dx, int dy, int dz, int orderCode, long stepTick) {}

  private static BoxMatch detectBoxFill(List<AuditEvent> events, int start, int end, int[] metaIds) {
    int m = end - start;
    if (m < 4) {
      return null;
    }
    AuditEvent first = events.get(start);
    long stepTick = events.get(start + 1).tick() - first.tick();
    int minX = first.x() & 15;
    int maxX = minX;
    int minY = first.y();
    int maxY = minY;
    int minZ = first.z() & 15;
    int maxZ = minZ;
    for (int i = start + 1; i < end; i++) {
      AuditEvent cur = events.get(i);
      if (cur.tick() - events.get(i - 1).tick() != stepTick
          || cur.oldState() != first.oldState()
          || cur.newState() != first.newState()
          || cur.amount() != first.amount()
          || metaIds[i] != metaIds[start]) {
        return null;
      }
      int lx = cur.x() & 15;
      int lz = cur.z() & 15;
      if (lx < minX) minX = lx;
      if (lx > maxX) maxX = lx;
      if (cur.y() < minY) minY = cur.y();
      if (cur.y() > maxY) maxY = cur.y();
      if (lz < minZ) minZ = lz;
      if (lz > maxZ) maxZ = lz;
    }
    int dx = maxX - minX + 1;
    int dy = maxY - minY + 1;
    int dz = maxZ - minZ + 1;
    if (dx * dy * dz != m || dy > 512) {
      return null;
    }
    int[] dims = {dx, dy, dz};
    for (int order = 0; order < AXIS_ORDERS.length; order++) {
      int a0 = AXIS_ORDERS[order][0];
      int a1 = AXIS_ORDERS[order][1];
      int a2 = AXIS_ORDERS[order][2];
      boolean ok = true;
      int idx = start;
      int[] c = new int[3];
      outer:
      for (c[a0] = 0; c[a0] < dims[a0]; c[a0]++) {
        for (c[a1] = 0; c[a1] < dims[a1]; c[a1]++) {
          for (c[a2] = 0; c[a2] < dims[a2]; c[a2]++) {
            AuditEvent cur = events.get(idx++);
            if ((cur.x() & 15) != minX + c[0]
                || cur.y() != minY + c[1]
                || (cur.z() & 15) != minZ + c[2]) {
              ok = false;
              break outer;
            }
          }
        }
      }
      if (ok) {
        return new BoxMatch(minX, minY, minZ, dx, dy, dz, order, stepTick);
      }
    }
    return null;
  }

  private static long writeBoxFill(
      BitWriter bw,
      BoxMatch box,
      List<AuditEvent> events,
      int start,
      int end,
      long prevTick,
      Map<Integer, Integer> actorMap,
      int actorSize,
      Map<Integer, Integer> stateMap,
      int stateSize,
      Map<Integer, Integer> metaMap,
      int metaSize,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew,
      boolean stateLinked) {
    AuditEvent first = events.get(start);
    bw.writeBits(first.action() & 0x0F, 4);
    if (stateLinked) {
      bw.writeBit(elideOld[start] ? 1 : 0);
      bw.writeBit(elideNew[start] ? 1 : 0);
    }
    bw.writeBit(metaIds[start] != 0 ? 1 : 0);
    bw.writeBit(first.amount() != 0 ? 1 : 0);
    bw.writeBit(first.rootCauseId() != 0L ? 1 : 0);
    bw.writeTieredIdx(actorMap.get(first.actorId()), actorSize);
    if (first.rootCauseId() != 0L) {
      bw.writeZigZagVarLong(first.rootCauseId());
    }
    bw.writeSignedRice(first.tick() - prevTick, 2);
    bw.writeSignedRice(box.stepTick(), 1);
    bw.writeBits(box.x0(), 4);
    bw.writeSignedRice(box.y0() - 64L, 5);
    bw.writeBits(box.z0(), 4);
    bw.writeBits(box.dx() - 1, 4);
    bw.writeUnsignedRice(box.dy() - 1L, 3);
    bw.writeBits(box.dz() - 1, 4);
    bw.writeBits(box.orderCode(), 3);
    if (!elideOld[start]) {
      bw.writeTieredIdx(stateMap.get(first.oldState()), stateSize);
    }
    if (!elideNew[start]) {
      bw.writeTieredIdx(stateMap.get(first.newState()), stateSize);
    }
    if (metaIds[start] != 0) {
      bw.writeTieredIdx(metaMap.get(metaIds[start]), metaSize);
    }
    if (first.amount() != 0) {
      bw.writeSignedRice(first.amount(), 2);
    }
    return events.get(end - 1).tick();
  }

  private static long readBoxFill(
      BitReader br,
      int chunkX,
      int chunkZ,
      long prevTick,
      int[] actorDict,
      int[] stateDict,
      int[] metaDict,
      boolean stateLinked,
      QueryFilter filter,
      int[] seen,
      List<DecodedProtoEvent> out)
      throws LcauCorruptionException {
    int action = (int) br.readBits(4);
    boolean elOld = stateLinked && br.readBit() == 1;
    boolean elNew = stateLinked && br.readBit() == 1;
    boolean hasMeta = br.readBit() == 1;
    boolean hasAmt = br.readBit() == 1;
    boolean hasCause = br.readBit() == 1;
    int actorId = lookupDict(actorDict, br.readTieredIdx(actorDict.length), "actor");
    long causeId = hasCause ? br.readZigZagVarLong() : 0L;
    long tick = prevTick + br.readSignedRice(2);
    long stepTick = br.readSignedRice(1);
    int x0 = (int) br.readBits(4);
    int y0 = (int) (64L + br.readSignedRice(5));
    int z0 = (int) br.readBits(4);
    int dx = 1 + (int) br.readBits(4);
    int dy = 1 + (int) br.readUnsignedRice(3);
    int dz = 1 + (int) br.readBits(4);
    int order = (int) br.readBits(3);
    if (order >= AXIS_ORDERS.length || dy > 512) {
      throw new LcauCorruptionException("Corrupt OP_BOX_FILL parameters");
    }
    int oldSt = elOld ? 0 : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
    int newSt = elNew ? 0 : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
    int metaId = hasMeta ? lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta") : 0;
    int amount = hasAmt ? (int) br.readSignedRice(2) : 0;

    int vol = dx * dy * dz;
    seen[0] += vol;
    long endTick = tick + stepTick * (vol - 1L);
    int worldX0 = (chunkX << 4) + x0;
    int worldZ0 = (chunkZ << 4) + z0;

    // O(1) AST root pruning on actor mismatch or disjoint 3D bounding box.
    if (!filter.matchesActorHeader(actorId, action)
        || !filter.intersectsBox(worldX0, y0, worldZ0, dx, dy, dz)) {
      return endTick;
    }

    int[] dims = {dx, dy, dz};
    int a0 = AXIS_ORDERS[order][0];
    int a1 = AXIS_ORDERS[order][1];
    int a2 = AXIS_ORDERS[order][2];

    // O(1) direct solve for single-coordinate and sub-box queries (preserving canonical scan order).
    if (filter.kind == FilterKind.COORD || filter.kind == FilterKind.BOX) {
      int[] lo = {
        Math.max(0, filter.minX - worldX0),
        Math.max(0, filter.minY - y0),
        Math.max(0, filter.minZ - worldZ0)
      };
      int[] hi = {
        Math.min(dx - 1, filter.maxX - worldX0),
        Math.min(dy - 1, filter.maxY - y0),
        Math.min(dz - 1, filter.maxZ - worldZ0)
      };
      int[] c = new int[3];
      for (c[a0] = lo[a0]; c[a0] <= hi[a0]; c[a0]++) {
        for (c[a1] = lo[a1]; c[a1] <= hi[a1]; c[a1]++) {
          for (c[a2] = lo[a2]; c[a2] <= hi[a2]; c[a2]++) {
            long linear = ((long) c[a0] * dims[a1] + c[a1]) * dims[a2] + c[a2];
            long evTick = tick + stepTick * linear;
            if (stateLinked || (evTick >= filter.minTick && evTick <= filter.maxTick)) {
              out.add(
                  new DecodedProtoEvent(
                      evTick,
                      worldX0 + c[0],
                      y0 + c[1],
                      worldZ0 + c[2],
                      actorId,
                      action,
                      oldSt,
                      newSt,
                      amount,
                      metaId,
                      causeId,
                      elOld,
                      elNew));
            }
          }
        }
      }
      return endTick;
    }

    int[] c = new int[3];
    boolean firstEmit = true;
    long curTick = tick;
    for (c[a0] = 0; c[a0] < dims[a0]; c[a0]++) {
      for (c[a1] = 0; c[a1] < dims[a1]; c[a1]++) {
        for (c[a2] = 0; c[a2] < dims[a2]; c[a2]++) {
          if (!firstEmit) {
            curTick += stepTick;
          }
          firstEmit = false;
          int wx = worldX0 + c[0];
          int wy = y0 + c[1];
          int wz = worldZ0 + c[2];
          if (filter.matchesEvent(wx, wy, wz, actorId, action, curTick, stateLinked)) {
            out.add(
                new DecodedProtoEvent(
                    curTick, wx, wy, wz, actorId, action, oldSt, newSt, amount, metaId, causeId, elOld, elNew));
          }
        }
      }
    }
    return endTick;
  }

  // ---- OP_RAY_STROKE (Parametric 3D Linear Ray / Bridge / Tunnel, O(log m) bits) ----

  private record RayMatch(int stepX, int stepY, int stepZ, boolean constDt, long stepTick) {}

  private static RayMatch detectRayStroke(List<AuditEvent> events, int start, int end, int[] metaIds) {
    int m = end - start;
    if (m < 4) {
      return null;
    }
    AuditEvent first = events.get(start);
    AuditEvent second = events.get(start + 1);
    int sx = second.x() - first.x();
    int sy = second.y() - first.y();
    int sz = second.z() - first.z();
    if ((sx == 0 && sy == 0 && sz == 0)
        || Math.abs(sx) > 4
        || Math.abs(sy) > 4
        || Math.abs(sz) > 4) {
      return null;
    }
    long stepTick = second.tick() - first.tick();
    boolean constDt = true;
    for (int i = start + 1; i < end; i++) {
      AuditEvent prev = events.get(i - 1);
      AuditEvent cur = events.get(i);
      if (cur.x() - prev.x() != sx
          || cur.y() - prev.y() != sy
          || cur.z() - prev.z() != sz
          || cur.oldState() != first.oldState()
          || cur.newState() != first.newState()
          || cur.amount() != first.amount()
          || metaIds[i] != metaIds[start]) {
        return null;
      }
      if (cur.tick() - prev.tick() != stepTick) {
        constDt = false;
      }
    }
    return new RayMatch(sx, sy, sz, constDt, stepTick);
  }

  private static long writeRayStroke(
      BitWriter bw,
      RayMatch ray,
      List<AuditEvent> events,
      int start,
      int end,
      long prevTick,
      Map<Integer, Integer> actorMap,
      int actorSize,
      Map<Integer, Integer> stateMap,
      int stateSize,
      Map<Integer, Integer> metaMap,
      int metaSize,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew,
      boolean stateLinked) {
    AuditEvent first = events.get(start);
    int m = end - start;
    bw.writeBits(first.action() & 0x0F, 4);
    if (stateLinked) {
      bw.writeBit(elideOld[start] ? 1 : 0);
      bw.writeBit(elideNew[start] ? 1 : 0);
    }
    bw.writeBit(metaIds[start] != 0 ? 1 : 0);
    bw.writeBit(first.amount() != 0 ? 1 : 0);
    bw.writeBit(first.rootCauseId() != 0L ? 1 : 0);
    bw.writeBit(ray.constDt() ? 1 : 0);
    bw.writeVarInt(m);
    bw.writeTieredIdx(actorMap.get(first.actorId()), actorSize);
    if (first.rootCauseId() != 0L) {
      bw.writeZigZagVarLong(first.rootCauseId());
    }
    bw.writeBits(first.x() & 15, 4);
    bw.writeSignedRice(first.y() - 64L, 5);
    bw.writeBits(first.z() & 15, 4);
    bw.writeSignedRice(ray.stepX(), 1);
    bw.writeSignedRice(ray.stepY(), 1);
    bw.writeSignedRice(ray.stepZ(), 1);
    if (!elideOld[start]) {
      bw.writeTieredIdx(stateMap.get(first.oldState()), stateSize);
    }
    if (!elideNew[start]) {
      bw.writeTieredIdx(stateMap.get(first.newState()), stateSize);
    }
    if (metaIds[start] != 0) {
      bw.writeTieredIdx(metaMap.get(metaIds[start]), metaSize);
    }
    if (first.amount() != 0) {
      bw.writeSignedRice(first.amount(), 2);
    }
    bw.writeSignedRice(first.tick() - prevTick, 2);
    if (ray.constDt()) {
      bw.writeSignedRice(ray.stepTick(), 1);
    } else {
      long pt = first.tick();
      for (int i = start + 1; i < end; i++) {
        long t = events.get(i).tick();
        bw.writeSignedRice(t - pt, 1);
        pt = t;
      }
    }
    return events.get(end - 1).tick();
  }

  private static long readRayStroke(
      BitReader br,
      int chunkX,
      int chunkZ,
      long prevTick,
      int[] actorDict,
      int[] stateDict,
      int[] metaDict,
      boolean stateLinked,
      QueryFilter filter,
      int[] seen,
      List<DecodedProtoEvent> out)
      throws LcauCorruptionException {
    int action = (int) br.readBits(4);
    boolean elOld = stateLinked && br.readBit() == 1;
    boolean elNew = stateLinked && br.readBit() == 1;
    boolean hasMeta = br.readBit() == 1;
    boolean hasAmt = br.readBit() == 1;
    boolean hasCause = br.readBit() == 1;
    boolean constDt = br.readBit() == 1;
    int m = br.readVarInt();
    if (m < 4 || m > 65536) {
      throw new LcauCorruptionException("Invalid OP_RAY_STROKE runLen: " + m);
    }
    int actorId = lookupDict(actorDict, br.readTieredIdx(actorDict.length), "actor");
    long causeId = hasCause ? br.readZigZagVarLong() : 0L;
    int x = (chunkX << 4) | (int) br.readBits(4);
    int y = (int) (64L + br.readSignedRice(5));
    int z = (chunkZ << 4) | (int) br.readBits(4);
    int sx = (int) br.readSignedRice(1);
    int sy = (int) br.readSignedRice(1);
    int sz = (int) br.readSignedRice(1);
    int oldSt = elOld ? 0 : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
    int newSt = elNew ? 0 : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
    int metaId = hasMeta ? lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta") : 0;
    int amount = hasAmt ? (int) br.readSignedRice(2) : 0;
    long tick = prevTick + br.readSignedRice(2);
    long stepTick = constDt ? br.readSignedRice(1) : 0L;
    seen[0] += m;

    if (constDt) {
      long endTick = tick + stepTick * (m - 1L);
      if (!filter.matchesActorHeader(actorId, action)) {
        return endTick;
      }
      int endX = x + (m - 1) * sx;
      int endY = y + (m - 1) * sy;
      int endZ = z + (m - 1) * sz;
      int rMinX = Math.min(x, endX);
      int rMinY = Math.min(y, endY);
      int rMinZ = Math.min(z, endZ);
      if (!filter.intersectsBox(
          rMinX,
          rMinY,
          rMinZ,
          Math.max(x, endX) - rMinX + 1,
          Math.max(y, endY) - rMinY + 1,
          Math.max(z, endZ) - rMinZ + 1)) {
        return endTick;
      }
      if (filter.kind == FilterKind.COORD && (sx != 0 || sy != 0 || sz != 0)) {
        int dxT = filter.minX - x;
        int dyT = filter.minY - y;
        int dzT = filter.minZ - z;
        int t = sx != 0 ? dxT / sx : (sy != 0 ? dyT / sy : dzT / sz);
        if (t >= 0
            && t < m
            && (long) t * sx == dxT
            && (long) t * sy == dyT
            && (long) t * sz == dzT) {
          long evTick = tick + stepTick * t;
          if (stateLinked || (evTick >= filter.minTick && evTick <= filter.maxTick)) {
            out.add(
                new DecodedProtoEvent(
                    evTick,
                    filter.minX,
                    filter.minY,
                    filter.minZ,
                    actorId,
                    action,
                    oldSt,
                    newSt,
                    amount,
                    metaId,
                    causeId,
                    elOld,
                    elNew));
          }
        }
        return endTick;
      }
    }

    boolean actorOk = filter.matchesActorHeader(actorId, action);
    for (int i = 0; i < m; i++) {
      if (i > 0) {
        tick += constDt ? stepTick : br.readSignedRice(1);
        x += sx;
        y += sy;
        z += sz;
      }
      if (actorOk && filter.matchesEvent(x, y, z, actorId, action, tick, stateLinked)) {
        out.add(
            new DecodedProtoEvent(
                tick, x, y, z, actorId, action, oldSt, newSt, amount, metaId, causeId, elOld, elNew));
      }
    }
    return tick;
  }

  // ---- OP_PISTON_OSC (Periodic Alternating Oscillation at Fixed Position, O(log m) bits) ----

  private static int detectPistonOscEnd(
      List<AuditEvent> events, int start, int[] metaIds, boolean[] elideOld, boolean[] elideNew) {
    int n = events.size();
    if (start + 4 > n) {
      return start;
    }
    AuditEvent e0 = events.get(start);
    AuditEvent e1 = events.get(start + 1);
    if (e0.x() != e1.x()
        || e0.y() != e1.y()
        || e0.z() != e1.z()
        || e0.actorId() != e1.actorId()
        || e0.action() != e1.action()
        || e0.rootCauseId() != e1.rootCauseId()
        || e0.amount() != e1.amount()
        || metaIds[start] != metaIds[start + 1]
        || (e0.oldState() == e1.oldState() && e0.newState() == e1.newState())) {
      return start;
    }
    int end = start + 2;
    while (end < n && (end - start) < 2048) {
      AuditEvent cur = events.get(end);
      AuditEvent ref = ((end - start) & 1) == 0 ? e0 : e1;
      int refIdx = ((end - start) & 1) == 0 ? start : start + 1;
      if (cur.x() != e0.x()
          || cur.y() != e0.y()
          || cur.z() != e0.z()
          || cur.actorId() != e0.actorId()
          || cur.action() != e0.action()
          || cur.rootCauseId() != e0.rootCauseId()
          || cur.amount() != e0.amount()
          || metaIds[end] != metaIds[start]
          || cur.oldState() != ref.oldState()
          || cur.newState() != ref.newState()
          || elideOld[end] != elideOld[refIdx]
          || elideNew[end] != elideNew[refIdx]) {
        break;
      }
      end++;
    }
    return end;
  }

  private static long writePistonOsc(
      BitWriter bw,
      List<AuditEvent> events,
      int start,
      int end,
      long prevTick,
      Map<Integer, Integer> actorMap,
      int actorSize,
      Map<Integer, Integer> stateMap,
      int stateSize,
      Map<Integer, Integer> metaMap,
      int metaSize,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew,
      boolean stateLinked) {
    AuditEvent e0 = events.get(start);
    AuditEvent e1 = events.get(start + 1);
    int m = end - start;
    long stepTick = e1.tick() - e0.tick();
    boolean constDt = true;
    for (int i = start + 2; i < end; i++) {
      if (events.get(i).tick() - events.get(i - 1).tick() != stepTick) {
        constDt = false;
        break;
      }
    }
    bw.writeBits(e0.action() & 0x0F, 4);
    if (stateLinked) {
      bw.writeBit(elideOld[start] ? 1 : 0);
      bw.writeBit(elideNew[start] ? 1 : 0);
      bw.writeBit(elideOld[start + 1] ? 1 : 0);
      bw.writeBit(elideNew[start + 1] ? 1 : 0);
    }
    bw.writeBit(metaIds[start] != 0 ? 1 : 0);
    bw.writeBit(e0.amount() != 0 ? 1 : 0);
    bw.writeBit(e0.rootCauseId() != 0L ? 1 : 0);
    bw.writeBit(constDt ? 1 : 0);
    bw.writeVarInt(m);
    bw.writeTieredIdx(actorMap.get(e0.actorId()), actorSize);
    if (e0.rootCauseId() != 0L) {
      bw.writeZigZagVarLong(e0.rootCauseId());
    }
    bw.writeBits(e0.x() & 15, 4);
    bw.writeSignedRice(e0.y() - 64L, 5);
    bw.writeBits(e0.z() & 15, 4);
    if (!elideOld[start]) bw.writeTieredIdx(stateMap.get(e0.oldState()), stateSize);
    if (!elideNew[start]) bw.writeTieredIdx(stateMap.get(e0.newState()), stateSize);
    if (!elideOld[start + 1]) bw.writeTieredIdx(stateMap.get(e1.oldState()), stateSize);
    if (!elideNew[start + 1]) bw.writeTieredIdx(stateMap.get(e1.newState()), stateSize);
    if (metaIds[start] != 0) bw.writeTieredIdx(metaMap.get(metaIds[start]), metaSize);
    if (e0.amount() != 0) bw.writeSignedRice(e0.amount(), 2);

    bw.writeSignedRice(e0.tick() - prevTick, 2);
    if (constDt) {
      bw.writeSignedRice(stepTick, 1);
    } else {
      long pt = e0.tick();
      for (int i = start + 1; i < end; i++) {
        long t = events.get(i).tick();
        bw.writeSignedRice(t - pt, 1);
        pt = t;
      }
    }
    return events.get(end - 1).tick();
  }

  private static long readPistonOsc(
      BitReader br,
      int chunkX,
      int chunkZ,
      long prevTick,
      int[] actorDict,
      int[] stateDict,
      int[] metaDict,
      boolean stateLinked,
      QueryFilter filter,
      int[] seen,
      List<DecodedProtoEvent> out)
      throws LcauCorruptionException {
    int action = (int) br.readBits(4);
    boolean elOld0 = stateLinked && br.readBit() == 1;
    boolean elNew0 = stateLinked && br.readBit() == 1;
    boolean elOld1 = stateLinked && br.readBit() == 1;
    boolean elNew1 = stateLinked && br.readBit() == 1;
    boolean hasMeta = br.readBit() == 1;
    boolean hasAmt = br.readBit() == 1;
    boolean hasCause = br.readBit() == 1;
    boolean constDt = br.readBit() == 1;
    int m = br.readVarInt();
    if (m == 0) {
      return readPeriodicCycle(
          br, chunkX, chunkZ, prevTick, actorDict, stateDict, metaDict, stateLinked, filter, seen, out);
    }
    if (m < 4 || m > 65536) {
      throw new LcauCorruptionException("Invalid OP_PISTON_OSC runLen: " + m);
    }
    int actorId = lookupDict(actorDict, br.readTieredIdx(actorDict.length), "actor");
    long causeId = hasCause ? br.readZigZagVarLong() : 0L;
    int x = (chunkX << 4) | (int) br.readBits(4);
    int y = (int) (64L + br.readSignedRice(5));
    int z = (chunkZ << 4) | (int) br.readBits(4);
    int old0 = elOld0 ? 0 : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
    int new0 = elNew0 ? 0 : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
    int old1 = elOld1 ? 0 : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
    int new1 = elNew1 ? 0 : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
    int metaId = hasMeta ? lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta") : 0;
    int amount = hasAmt ? (int) br.readSignedRice(2) : 0;
    long tick = prevTick + br.readSignedRice(2);
    long stepTick = constDt ? br.readSignedRice(1) : 0L;
    seen[0] += m;

    boolean matchPosAndActor = filter.matchesPosAndActor(x, y, z, actorId, action);
    if (!matchPosAndActor) {
      if (constDt) {
        return tick + stepTick * (m - 1L);
      }
      for (int i = 1; i < m; i++) {
        tick += br.readSignedRice(1);
      }
      return tick;
    }

    for (int i = 0; i < m; i++) {
      if (i > 0) {
        tick += constDt ? stepTick : br.readSignedRice(1);
      }
      if (stateLinked || (tick >= filter.minTick && tick <= filter.maxTick)) {
        boolean odd = (i & 1) == 1;
        out.add(
            new DecodedProtoEvent(
                tick,
                x,
                y,
                z,
                actorId,
                action,
                odd ? old1 : old0,
                odd ? new1 : new0,
                amount,
                metaId,
                causeId,
                odd ? elOld1 : elOld0,
                odd ? elNew1 : elNew0));
      }
    }
    return tick;
  }

  // ---- PERIODIC_CYCLE (Frequency-Coded Multi-Block Redstone Clock, OP_PISTON_OSC sentinel m=0) ----

  private record PeriodicCycleMatch(int cycleLen, int repeatCount, long periodTicks) {}

  private static PeriodicCycleMatch detectPeriodicCycle(
      List<AuditEvent> events, int start, int[] metaIds, boolean[] elideOld, boolean[] elideNew) {
    int n = events.size();
    int avail = n - start;
    if (avail < 6) {
      return null;
    }
    AuditEvent head = events.get(start);
    int maxK = Math.min(32, avail / 2);
    for (int k = 2; k <= maxK; k++) {
      int minRepeats = (k == 2) ? 3 : 2;
      if (k * minRepeats > avail) {
        break;
      }
      if (!sameCycleEvent(events, start, start + k, metaIds, elideOld, elideNew)) {
        continue;
      }
      long period = events.get(start + k).tick() - head.tick();
      if (period < 0L) {
        continue;
      }
      int maxR = Math.min(4096 / k, avail / k);
      int repeats = 1;
      repeatLoop:
      for (int r = 1; r < maxR; r++) {
        int base = start + r * k;
        if (events.get(base).tick() - events.get(base - k).tick() != period) {
          break;
        }
        for (int j = 0; j < k; j++) {
          if (!sameCycleEvent(events, start + j, base + j, metaIds, elideOld, elideNew)) {
            break repeatLoop;
          }
          if (j > 0) {
            long expectedDt = events.get(start + j).tick() - events.get(start + j - 1).tick();
            long actualDt = events.get(base + j).tick() - events.get(base + j - 1).tick();
            if (actualDt != expectedDt) {
              break repeatLoop;
            }
          }
        }
        repeats = r + 1;
      }
      if (repeats >= minRepeats && k * repeats >= 6) {
        return new PeriodicCycleMatch(k, repeats, period);
      }
    }
    return null;
  }

  private static boolean sameCycleEvent(
      List<AuditEvent> events,
      int a,
      int b,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew) {
    AuditEvent ea = events.get(a);
    AuditEvent eb = events.get(b);
    return ea.x() == eb.x()
        && ea.y() == eb.y()
        && ea.z() == eb.z()
        && ea.actorId() == eb.actorId()
        && ea.action() == eb.action()
        && ea.oldState() == eb.oldState()
        && ea.newState() == eb.newState()
        && ea.amount() == eb.amount()
        && ea.rootCauseId() == eb.rootCauseId()
        && metaIds[a] == metaIds[b]
        && elideOld[a] == elideOld[b]
        && elideNew[a] == elideNew[b];
  }

  private static long writePeriodicCycle(
      BitWriter bw,
      PeriodicCycleMatch cycle,
      List<AuditEvent> events,
      int start,
      long prevTick,
      Map<Integer, Integer> actorMap,
      int actorSize,
      Map<Integer, Integer> stateMap,
      int stateSize,
      Map<Integer, Integer> metaMap,
      int metaSize,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew,
      boolean stateLinked) {
    int k = cycle.cycleLen();
    int repeats = cycle.repeatCount();
    // Emit OP_PISTON_OSC zero-sentinel header (m == 0)
    bw.writeBits(0, 4);
    if (stateLinked) {
      bw.writeBits(0, 4);
    }
    bw.writeBits(0, 4); // hasMeta=0, hasAmt=0, hasCause=0, constDt=0
    bw.writeVarInt(0);  // m == 0 sentinel -> PERIODIC_CYCLE

    AuditEvent first = events.get(start);
    boolean sharedActor = true;
    boolean sharedAction = true;
    for (int j = 1; j < k; j++) {
      AuditEvent ej = events.get(start + j);
      if (ej.actorId() != first.actorId()) sharedActor = false;
      if (ej.action() != first.action()) sharedAction = false;
    }
    bw.writeVarInt(k);
    bw.writeVarInt(repeats);
    bw.writeSignedRice(first.tick() - prevTick, 2);
    bw.writeSignedRice(cycle.periodTicks(), 2);
    bw.writeBit(sharedActor ? 1 : 0);
    if (sharedActor) {
      bw.writeTieredIdx(actorMap.get(first.actorId()), actorSize);
    }
    bw.writeBit(sharedAction ? 1 : 0);
    if (sharedAction) {
      bw.writeBits(first.action() & 0x0F, 4);
    }
    for (int j = 0; j < k; j++) {
      int idx = start + j;
      AuditEvent ej = events.get(idx);
      if (j > 0) {
        bw.writeSignedRice(ej.tick() - events.get(idx - 1).tick(), 1);
      }
      bw.writeBits(ej.x() & 15, 4);
      bw.writeSignedRice(ej.y() - 64L, 5);
      bw.writeBits(ej.z() & 15, 4);
      if (!sharedActor) {
        bw.writeTieredIdx(actorMap.get(ej.actorId()), actorSize);
      }
      if (!sharedAction) {
        bw.writeBits(ej.action() & 0x0F, 4);
      }
      if (stateLinked) {
        bw.writeBit(elideOld[idx] ? 1 : 0);
        bw.writeBit(elideNew[idx] ? 1 : 0);
      }
      if (!elideOld[idx]) {
        bw.writeTieredIdx(stateMap.get(ej.oldState()), stateSize);
      }
      if (!elideNew[idx]) {
        bw.writeTieredIdx(stateMap.get(ej.newState()), stateSize);
      }
      bw.writeBit(metaIds[idx] != 0 ? 1 : 0);
      if (metaIds[idx] != 0) {
        bw.writeTieredIdx(metaMap.get(metaIds[idx]), metaSize);
      }
      bw.writeBit(ej.amount() != 0 ? 1 : 0);
      if (ej.amount() != 0) {
        bw.writeSignedRice(ej.amount(), 2);
      }
      bw.writeBit(ej.rootCauseId() != 0L ? 1 : 0);
      if (ej.rootCauseId() != 0L) {
        bw.writeZigZagVarLong(ej.rootCauseId());
      }
    }
    return events.get(start + k * repeats - 1).tick();
  }

  private static long readPeriodicCycle(
      BitReader br,
      int chunkX,
      int chunkZ,
      long prevTick,
      int[] actorDict,
      int[] stateDict,
      int[] metaDict,
      boolean stateLinked,
      QueryFilter filter,
      int[] seen,
      List<DecodedProtoEvent> out)
      throws LcauCorruptionException {
    int k = br.readVarInt();
    int repeats = br.readVarInt();
    if (k < 2 || k > 32 || repeats < 2 || repeats > 4096 || k * repeats > 65536) {
      throw new LcauCorruptionException("Invalid PERIODIC_CYCLE header: k=" + k + " r=" + repeats);
    }
    long baseTick = prevTick + br.readSignedRice(2);
    long period = br.readSignedRice(2);
    if (period < 0L) {
      throw new LcauCorruptionException("Invalid PERIODIC_CYCLE period: " + period);
    }
    boolean sharedActor = br.readBit() == 1;
    int sharedActorId = sharedActor ? lookupDict(actorDict, br.readTieredIdx(actorDict.length), "actor") : 0;
    boolean sharedAction = br.readBit() == 1;
    int sharedActionCode = sharedAction ? (int) br.readBits(4) : 0;

    long[] offTick = new long[k];
    int[] xs = new int[k];
    int[] ys = new int[k];
    int[] zs = new int[k];
    int[] actors = new int[k];
    int[] actions = new int[k];
    int[] oldStates = new int[k];
    int[] newStates = new int[k];
    int[] metaIds = new int[k];
    int[] amounts = new int[k];
    long[] causeIds = new long[k];
    boolean[] elOld = new boolean[k];
    boolean[] elNew = new boolean[k];
    boolean[] matchesSlot = new boolean[k];
    boolean anyMatch = false;

    long rel = 0L;
    for (int j = 0; j < k; j++) {
      if (j > 0) {
        rel += br.readSignedRice(1);
      }
      offTick[j] = rel;
      xs[j] = (chunkX << 4) | (int) br.readBits(4);
      ys[j] = (int) (64L + br.readSignedRice(5));
      zs[j] = (chunkZ << 4) | (int) br.readBits(4);
      actors[j] = sharedActor ? sharedActorId : lookupDict(actorDict, br.readTieredIdx(actorDict.length), "actor");
      actions[j] = sharedAction ? sharedActionCode : (int) br.readBits(4);
      elOld[j] = stateLinked && br.readBit() == 1;
      elNew[j] = stateLinked && br.readBit() == 1;
      oldStates[j] = elOld[j] ? 0 : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
      newStates[j] = elNew[j] ? 0 : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
      metaIds[j] = br.readBit() == 1 ? lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta") : 0;
      amounts[j] = br.readBit() == 1 ? (int) br.readSignedRice(2) : 0;
      causeIds[j] = br.readBit() == 1 ? br.readZigZagVarLong() : 0L;
      if (filter.matchesPosAndActor(xs[j], ys[j], zs[j], actors[j], actions[j])) {
        matchesSlot[j] = true;
        anyMatch = true;
      }
    }
    seen[0] += k * repeats;
    long finalTick = baseTick + period * (repeats - 1L) + offTick[k - 1];
    if (!anyMatch) {
      return finalTick;
    }
    for (int r = 0; r < repeats; r++) {
      long cycleBase = baseTick + period * r;
      for (int j = 0; j < k; j++) {
        if (!matchesSlot[j]) {
          continue;
        }
        long tick = cycleBase + offTick[j];
        if (stateLinked || (tick >= filter.minTick && tick <= filter.maxTick)) {
          out.add(
              new DecodedProtoEvent(
                  tick,
                  xs[j],
                  ys[j],
                  zs[j],
                  actors[j],
                  actions[j],
                  oldStates[j],
                  newStates[j],
                  amounts[j],
                  metaIds[j],
                  causeIds[j],
                  elOld[j],
                  elNew[j]));
        }
      }
    }
    return finalTick;
  }

  // ---- OP_WATER_MIRROR (Symmetric Spread + Recede Mirror Pair) ----

  private static int detectWaterMirrorHalf(
      List<AuditEvent> events, int start, int[] metaIds, boolean[] elideOld, boolean[] elideNew) {
    int n = events.size();
    if (start + 6 > n) {
      return 0;
    }
    AuditEvent first = events.get(start);
    // Find first event where states reverse relative to `first` at the same coord or mirror end.
    int maxHalf = Math.min(256, (n - start) / 2);
    for (int k = 3; k <= maxHalf; k++) {
      AuditEvent mid = events.get(start + k);
      if (mid.actorId() != first.actorId()
          || mid.action() != first.action()
          || mid.rootCauseId() != first.rootCauseId()) {
        break;
      }
      // Check forward mirror (j -> j) or reverse mirror (j -> k - 1 - j).
      if (matchesMirror(events, start, k, false, metaIds, elideOld, elideNew)
          || matchesMirror(events, start, k, true, metaIds, elideOld, elideNew)) {
        return k;
      }
    }
    return 0;
  }

  private static boolean matchesMirror(
      List<AuditEvent> events,
      int start,
      int k,
      boolean reverse,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew) {
    AuditEvent base = events.get(start);
    boolean multiCoord = false;
    for (int j = 0; j < k; j++) {
      AuditEvent a = events.get(start + j);
      if (a.x() != base.x() || a.y() != base.y() || a.z() != base.z()) {
        multiCoord = true;
      }
      int bIdx = start + k + (reverse ? (k - 1 - j) : j);
      AuditEvent b = events.get(bIdx);
      if (a.actorId() != base.actorId()
          || a.action() != base.action()
          || a.rootCauseId() != base.rootCauseId()
          || b.actorId() != base.actorId()
          || b.action() != base.action()
          || b.rootCauseId() != base.rootCauseId()
          || a.x() != b.x()
          || a.y() != b.y()
          || a.z() != b.z()
          || a.oldState() != b.newState()
          || a.newState() != b.oldState()
          || a.amount() != base.amount()
          || b.amount() != base.amount()
          || metaIds[start + j] != metaIds[start]
          || metaIds[bIdx] != metaIds[start]
          || elideOld[start + j]
          || elideNew[start + j]
          || elideOld[bIdx]
          || elideNew[bIdx]) {
        return false;
      }
    }
    return multiCoord;
  }

  private static long writeWaterMirror(
      BitWriter bw,
      List<AuditEvent> events,
      int start,
      int k,
      long prevTick,
      Map<Integer, Integer> actorMap,
      int actorSize,
      Map<Integer, Integer> stateMap,
      int stateSize,
      Map<Integer, Integer> metaMap,
      int metaSize,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew,
      boolean stateLinked) {
    boolean reverse = !matchesMirror(events, start, k, false, metaIds, elideOld, elideNew);
    AuditEvent first = events.get(start);
    boolean constOld = true;
    boolean constNew = true;
    for (int j = 1; j < k; j++) {
      if (events.get(start + j).oldState() != first.oldState()) constOld = false;
      if (events.get(start + j).newState() != first.newState()) constNew = false;
    }
    int firstMirrorSrc = start + (reverse ? (k - 1) : 0);
    long mirrorGap = events.get(start + k).tick() - events.get(firstMirrorSrc).tick();
    boolean constSecondDt = true;
    for (int j = 1; j < k; j++) {
      int aIdx = start + (reverse ? (k - 1 - j) : j);
      long expected = events.get(aIdx).tick() + mirrorGap;
      if (events.get(start + k + j).tick() != expected) {
        constSecondDt = false;
        break;
      }
    }

    bw.writeBits(first.action() & 0x0F, 4);
    bw.writeBit(reverse ? 1 : 0);
    bw.writeBit(constOld ? 1 : 0);
    bw.writeBit(constNew ? 1 : 0);
    bw.writeBit(constSecondDt ? 1 : 0);
    bw.writeBit(metaIds[start] != 0 ? 1 : 0);
    bw.writeBit(first.amount() != 0 ? 1 : 0);
    bw.writeBit(first.rootCauseId() != 0L ? 1 : 0);
    bw.writeVarInt(k);
    bw.writeTieredIdx(actorMap.get(first.actorId()), actorSize);
    if (first.rootCauseId() != 0L) bw.writeZigZagVarLong(first.rootCauseId());
    if (constOld) bw.writeTieredIdx(stateMap.get(first.oldState()), stateSize);
    if (constNew) bw.writeTieredIdx(stateMap.get(first.newState()), stateSize);
    if (metaIds[start] != 0) bw.writeTieredIdx(metaMap.get(metaIds[start]), metaSize);
    if (first.amount() != 0) bw.writeSignedRice(first.amount(), 2);

    int prevX = first.x() & 15;
    int prevY = first.y();
    int prevZ = first.z() & 15;
    bw.writeBits(prevX, 4);
    bw.writeSignedRice(prevY - 64L, 5);
    bw.writeBits(prevZ, 4);
    long pt = prevTick;
    for (int j = 0; j < k; j++) {
      AuditEvent cur = events.get(start + j);
      bw.writeSignedRice(cur.tick() - pt, 1);
      pt = cur.tick();
      if (j > 0) {
        int lx = cur.x() & 15;
        int lz = cur.z() & 15;
        bw.writeSignedRice(lx - prevX, 1);
        bw.writeSignedRice(cur.y() - prevY, 1);
        bw.writeSignedRice(lz - prevZ, 1);
        prevX = lx;
        prevY = cur.y();
        prevZ = lz;
      }
      if (!constOld) bw.writeTieredIdx(stateMap.get(cur.oldState()), stateSize);
      if (!constNew) bw.writeTieredIdx(stateMap.get(cur.newState()), stateSize);
    }
    if (constSecondDt) {
      bw.writeSignedRice(mirrorGap, 2);
    } else {
      for (int j = 0; j < k; j++) {
        long t = events.get(start + k + j).tick();
        bw.writeSignedRice(t - pt, 1);
        pt = t;
      }
    }
    return events.get(start + 2 * k - 1).tick();
  }

  private static long readWaterMirror(
      BitReader br,
      int chunkX,
      int chunkZ,
      long prevTick,
      int[] actorDict,
      int[] stateDict,
      int[] metaDict,
      boolean stateLinked,
      QueryFilter filter,
      int[] seen,
      List<DecodedProtoEvent> out)
      throws LcauCorruptionException {
    int action = (int) br.readBits(4);
    boolean reverse = br.readBit() == 1;
    boolean constOld = br.readBit() == 1;
    boolean constNew = br.readBit() == 1;
    boolean constSecondDt = br.readBit() == 1;
    boolean hasMeta = br.readBit() == 1;
    boolean hasAmt = br.readBit() == 1;
    boolean hasCause = br.readBit() == 1;
    int k = br.readVarInt();
    if (k < 3 || k > 65536) {
      throw new LcauCorruptionException("Invalid OP_WATER_MIRROR halfLen: " + k);
    }
    int actorId = lookupDict(actorDict, br.readTieredIdx(actorDict.length), "actor");
    long causeId = hasCause ? br.readZigZagVarLong() : 0L;
    int fixedOld = constOld ? lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state") : 0;
    int fixedNew = constNew ? lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state") : 0;
    int metaId = hasMeta ? lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta") : 0;
    int amount = hasAmt ? (int) br.readSignedRice(2) : 0;
    seen[0] += k * 2;

    int cx = (int) br.readBits(4);
    int cy = (int) (64L + br.readSignedRice(5));
    int cz = (int) br.readBits(4);
    long tick = prevTick;

    if (!filter.matchesActorHeader(actorId, action)) {
      long firstTick = 0L;
      for (int j = 0; j < k; j++) {
        tick += br.readSignedRice(1);
        if (j == 0) {
          firstTick = tick;
        } else {
          br.readSignedRice(1);
          br.readSignedRice(1);
          br.readSignedRice(1);
        }
        if (!constOld) lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
        if (!constNew) lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
      }
      if (constSecondDt) {
        long gap = br.readSignedRice(2);
        return (reverse ? firstTick : tick) + gap;
      }
      for (int j = 0; j < k; j++) {
        tick += br.readSignedRice(1);
      }
      return tick;
    }

    int[] xs = new int[k];
    int[] ys = new int[k];
    int[] zs = new int[k];
    int[] olds = new int[k];
    int[] news = new int[k];
    long[] ticks = new long[k];
    boolean[] matchedPos = new boolean[k];
    boolean anyPosMatch = false;
    for (int j = 0; j < k; j++) {
      tick += br.readSignedRice(1);
      if (j > 0) {
        cx += (int) br.readSignedRice(1);
        cy += (int) br.readSignedRice(1);
        cz += (int) br.readSignedRice(1);
      }
      int oldSt = constOld ? fixedOld : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
      int newSt = constNew ? fixedNew : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
      int wx = (chunkX << 4) | (cx & 15);
      int wz = (chunkZ << 4) | (cz & 15);
      xs[j] = wx;
      ys[j] = cy;
      zs[j] = wz;
      olds[j] = oldSt;
      news[j] = newSt;
      ticks[j] = tick;
      boolean posMatch = filter.matchesPosAndActor(wx, cy, wz, actorId, action);
      matchedPos[j] = posMatch;
      if (posMatch) {
        anyPosMatch = true;
        if (stateLinked || (tick >= filter.minTick && tick <= filter.maxTick)) {
          out.add(
              new DecodedProtoEvent(
                  tick, wx, cy, wz, actorId, action, oldSt, newSt, amount, metaId, causeId, false, false));
        }
      }
    }
    if (constSecondDt) {
      long gap = br.readSignedRice(2);
      if (!anyPosMatch) {
        return ticks[reverse ? 0 : (k - 1)] + gap;
      }
      for (int j = 0; j < k; j++) {
        int src = reverse ? (k - 1 - j) : j;
        tick = ticks[src] + gap;
        if (matchedPos[src] && (stateLinked || (tick >= filter.minTick && tick <= filter.maxTick))) {
          out.add(
              new DecodedProtoEvent(
                  tick, xs[src], ys[src], zs[src], actorId, action, news[src], olds[src], amount, metaId, causeId, false, false));
        }
      }
    } else {
      for (int j = 0; j < k; j++) {
        int src = reverse ? (k - 1 - j) : j;
        tick += br.readSignedRice(1);
        if (matchedPos[src] && (stateLinked || (tick >= filter.minTick && tick <= filter.maxTick))) {
          out.add(
              new DecodedProtoEvent(
                  tick, xs[src], ys[src], zs[src], actorId, action, news[src], olds[src], amount, metaId, causeId, false, false));
        }
      }
    }
    return tick;
  }

  // ---- OP_FIXED_POS_BURST (CAUSE_HOPPER_BURST / Same-Coord Run) ----

  private static boolean isFixedPositionRun(List<AuditEvent> events, int start, int end) {
    AuditEvent first = events.get(start);
    for (int i = start + 1; i < end; i++) {
      AuditEvent cur = events.get(i);
      if (cur.x() != first.x() || cur.y() != first.y() || cur.z() != first.z()) {
        return false;
      }
    }
    return true;
  }

  private static long writeFixedPosBurst(
      BitWriter bw,
      List<AuditEvent> events,
      int start,
      int end,
      long prevTick,
      Map<Integer, Integer> actorMap,
      int actorSize,
      Map<Integer, Integer> stateMap,
      int stateSize,
      Map<Integer, Integer> metaMap,
      int metaSize,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew,
      boolean stateLinked) {
    AuditEvent first = events.get(start);
    int m = end - start;
    boolean constOld = true;
    boolean constNew = true;
    boolean constMeta = true;
    boolean constAmt = true;
    long stepTick = events.get(start + 1).tick() - first.tick();
    boolean constDt = true;
    for (int i = start + 1; i < end; i++) {
      AuditEvent cur = events.get(i);
      if (cur.oldState() != first.oldState()) constOld = false;
      if (cur.newState() != first.newState()) constNew = false;
      if (metaIds[i] != metaIds[start]) constMeta = false;
      if (cur.amount() != first.amount()) constAmt = false;
      if (cur.tick() - events.get(i - 1).tick() != stepTick) constDt = false;
    }

    bw.writeBits(first.action() & 0x0F, 4);
    if (stateLinked) {
      bw.writeBit(elideOld[start] ? 1 : 0);
      bw.writeBit(elideNew[start] ? 1 : 0);
    }
    bw.writeBit(constOld ? 1 : 0);
    bw.writeBit(constNew ? 1 : 0);
    bw.writeBit(constMeta ? 1 : 0);
    bw.writeBit(constAmt ? 1 : 0);
    bw.writeBit(constDt ? 1 : 0);
    bw.writeBit(first.rootCauseId() != 0L ? 1 : 0);
    bw.writeVarInt(m);
    bw.writeTieredIdx(actorMap.get(first.actorId()), actorSize);
    if (first.rootCauseId() != 0L) bw.writeZigZagVarLong(first.rootCauseId());
    bw.writeBits(first.x() & 15, 4);
    bw.writeSignedRice(first.y() - 64L, 5);
    bw.writeBits(first.z() & 15, 4);
    if (!elideOld[start] && constOld) bw.writeTieredIdx(stateMap.get(first.oldState()), stateSize);
    if (!elideNew[start] && constNew) bw.writeTieredIdx(stateMap.get(first.newState()), stateSize);
    if (constMeta) {
      bw.writeBit(metaIds[start] != 0 ? 1 : 0);
      if (metaIds[start] != 0) bw.writeTieredIdx(metaMap.get(metaIds[start]), metaSize);
    }
    if (constAmt) bw.writeSignedRice(first.amount(), 2);
    bw.writeSignedRice(first.tick() - prevTick, 2);
    if (constDt) bw.writeSignedRice(stepTick, 1);

    long pt = first.tick();
    for (int i = start; i < end; i++) {
      AuditEvent cur = events.get(i);
      if (!constDt && i > start) {
        bw.writeSignedRice(cur.tick() - pt, 1);
        pt = cur.tick();
      }
      if (!elideOld[start] && !constOld) bw.writeTieredIdx(stateMap.get(cur.oldState()), stateSize);
      if (!elideNew[start] && !constNew) bw.writeTieredIdx(stateMap.get(cur.newState()), stateSize);
      if (!constMeta) {
        bw.writeBit(metaIds[i] != 0 ? 1 : 0);
        if (metaIds[i] != 0) bw.writeTieredIdx(metaMap.get(metaIds[i]), metaSize);
      }
      if (!constAmt) bw.writeSignedRice(cur.amount(), 2);
    }
    return events.get(end - 1).tick();
  }

  private static long readFixedPosBurst(
      BitReader br,
      int chunkX,
      int chunkZ,
      long prevTick,
      int[] actorDict,
      int[] stateDict,
      int[] metaDict,
      boolean stateLinked,
      QueryFilter filter,
      int[] seen,
      List<DecodedProtoEvent> out)
      throws LcauCorruptionException {
    int action = (int) br.readBits(4);
    boolean elOld = stateLinked && br.readBit() == 1;
    boolean elNew = stateLinked && br.readBit() == 1;
    boolean constOld = br.readBit() == 1;
    boolean constNew = br.readBit() == 1;
    boolean constMeta = br.readBit() == 1;
    boolean constAmt = br.readBit() == 1;
    boolean constDt = br.readBit() == 1;
    boolean hasCause = br.readBit() == 1;
    int m = br.readVarInt();
    if (m < 3 || m > 65536) {
      throw new LcauCorruptionException("Invalid OP_FIXED_POS_BURST runLen: " + m);
    }
    int actorId = lookupDict(actorDict, br.readTieredIdx(actorDict.length), "actor");
    long causeId = hasCause ? br.readZigZagVarLong() : 0L;
    int x = (chunkX << 4) | (int) br.readBits(4);
    int y = (int) (64L + br.readSignedRice(5));
    int z = (chunkZ << 4) | (int) br.readBits(4);
    int fixedOld = (!elOld && constOld) ? lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state") : 0;
    int fixedNew = (!elNew && constNew) ? lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state") : 0;
    int fixedMeta = 0;
    if (constMeta && br.readBit() == 1) {
      fixedMeta = lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta");
    }
    int fixedAmt = constAmt ? (int) br.readSignedRice(2) : 0;
    long tick = prevTick + br.readSignedRice(2);
    long stepTick = constDt ? br.readSignedRice(1) : 0L;
    seen[0] += m;

    boolean matchPosAndActor = filter.matchesPosAndActor(x, y, z, actorId, action);
    if (!matchPosAndActor
        && constDt
        && (elOld || constOld)
        && (elNew || constNew)
        && constMeta
        && constAmt) {
      return tick + stepTick * (m - 1L);
    }

    for (int i = 0; i < m; i++) {
      if (i > 0) {
        tick += constDt ? stepTick : br.readSignedRice(1);
      }
      int oldSt = elOld ? 0 : (constOld ? fixedOld : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state"));
      int newSt = elNew ? 0 : (constNew ? fixedNew : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state"));
      int metaId = fixedMeta;
      if (!constMeta) {
        metaId = br.readBit() == 1 ? lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta") : 0;
      }
      int amt = constAmt ? fixedAmt : (int) br.readSignedRice(2);
      if (matchPosAndActor && (stateLinked || (tick >= filter.minTick && tick <= filter.maxTick))) {
        out.add(
            new DecodedProtoEvent(
                tick, x, y, z, actorId, action, oldSt, newSt, amt, metaId, causeId, elOld, elNew));
      }
    }
    return tick;
  }

  // ---- OP_BOX_BITMASK (CAUSE_EXPLOSION dense 3D cluster bitmask) ----

  private record BitmaskBoxMatch(
      int x0, int y0, int z0, int dx, int dy, int dz, int orderCode, byte[] bitmask, int vol) {}

  private static BitmaskBoxMatch detectBoxBitmask(List<AuditEvent> events, int start, int end) {
    int m = end - start;
    if (m < 4) {
      return null;
    }
    AuditEvent first = events.get(start);
    int minX = first.x() & 15;
    int maxX = minX;
    int minY = first.y();
    int maxY = minY;
    int minZ = first.z() & 15;
    int maxZ = minZ;
    for (int i = start + 1; i < end; i++) {
      AuditEvent cur = events.get(i);
      int lx = cur.x() & 15;
      int lz = cur.z() & 15;
      if (lx < minX) minX = lx;
      if (lx > maxX) maxX = lx;
      if (cur.y() < minY) minY = cur.y();
      if (cur.y() > maxY) maxY = cur.y();
      if (lz < minZ) minZ = lz;
      if (lz > maxZ) maxZ = lz;
    }
    int dx = maxX - minX + 1;
    int dy = maxY - minY + 1;
    int dz = maxZ - minZ + 1;
    int vol = dx * dy * dz;
    if (dy > 64 || vol > 1024 || vol > m * 5) {
      return null;
    }

    int[] dims = {dx, dy, dz};
    for (int order = 0; order < AXIS_ORDERS.length; order++) {
      int a0 = AXIS_ORDERS[order][0];
      int a1 = AXIS_ORDERS[order][1];
      int a2 = AXIS_ORDERS[order][2];
      int prevLinear = -1;
      boolean strictlyIncreasing = true;
      byte[] mask = new byte[(vol + 7) >>> 3];
      for (int i = start; i < end; i++) {
        AuditEvent cur = events.get(i);
        int[] c = {(cur.x() & 15) - minX, cur.y() - minY, (cur.z() & 15) - minZ};
        int linear = (c[a0] * dims[a1] + c[a1]) * dims[a2] + c[a2];
        if (linear <= prevLinear) {
          strictlyIncreasing = false;
          break;
        }
        prevLinear = linear;
        mask[linear >>> 3] |= (byte) (1 << (linear & 7));
      }
      if (strictlyIncreasing) {
        return new BitmaskBoxMatch(minX, minY, minZ, dx, dy, dz, order, mask, vol);
      }
    }
    return null;
  }

  private static long writeBoxBitmask(
      BitWriter bw,
      BitmaskBoxMatch bbm,
      List<AuditEvent> events,
      int start,
      int end,
      long prevTick,
      Map<Integer, Integer> actorMap,
      int actorSize,
      Map<Integer, Integer> stateMap,
      int stateSize,
      Map<Integer, Integer> metaMap,
      int metaSize,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew,
      boolean stateLinked) {
    AuditEvent first = events.get(start);
    boolean constOld = true;
    boolean constNew = true;
    boolean constMeta = true;
    boolean constAmt = true;
    boolean sameTick = true;
    for (int i = start + 1; i < end; i++) {
      AuditEvent cur = events.get(i);
      if (cur.oldState() != first.oldState()) constOld = false;
      if (cur.newState() != first.newState()) constNew = false;
      if (metaIds[i] != metaIds[start]) constMeta = false;
      if (cur.amount() != first.amount()) constAmt = false;
      if (cur.tick() != first.tick()) sameTick = false;
    }

    bw.writeBits(first.action() & 0x0F, 4);
    if (stateLinked) {
      bw.writeBit(elideOld[start] ? 1 : 0);
      bw.writeBit(elideNew[start] ? 1 : 0);
    }
    bw.writeBit(constOld ? 1 : 0);
    bw.writeBit(constNew ? 1 : 0);
    bw.writeBit(constMeta ? 1 : 0);
    bw.writeBit(constAmt ? 1 : 0);
    bw.writeBit(sameTick ? 1 : 0);
    bw.writeBit(first.rootCauseId() != 0L ? 1 : 0);
    bw.writeTieredIdx(actorMap.get(first.actorId()), actorSize);
    if (first.rootCauseId() != 0L) bw.writeZigZagVarLong(first.rootCauseId());
    bw.writeBits(bbm.x0(), 4);
    bw.writeSignedRice(bbm.y0() - 64L, 5);
    bw.writeBits(bbm.z0(), 4);
    bw.writeBits(bbm.dx() - 1, 4);
    bw.writeUnsignedRice(bbm.dy() - 1L, 3);
    bw.writeBits(bbm.dz() - 1, 4);
    bw.writeBits(bbm.orderCode(), 3);
    for (int bit = 0; bit < bbm.vol(); bit++) {
      bw.writeBit((bbm.bitmask()[bit >>> 3] >>> (bit & 7)) & 1);
    }
    if (!elideOld[start] && constOld) bw.writeTieredIdx(stateMap.get(first.oldState()), stateSize);
    if (!elideNew[start] && constNew) bw.writeTieredIdx(stateMap.get(first.newState()), stateSize);
    if (constMeta) {
      bw.writeBit(metaIds[start] != 0 ? 1 : 0);
      if (metaIds[start] != 0) bw.writeTieredIdx(metaMap.get(metaIds[start]), metaSize);
    }
    if (constAmt) bw.writeSignedRice(first.amount(), 2);
    bw.writeSignedRice(first.tick() - prevTick, 2);

    long pt = first.tick();
    for (int i = start; i < end; i++) {
      AuditEvent cur = events.get(i);
      if (!sameTick && i > start) {
        bw.writeSignedRice(cur.tick() - pt, 1);
        pt = cur.tick();
      }
      if (!elideOld[start] && !constOld) bw.writeTieredIdx(stateMap.get(cur.oldState()), stateSize);
      if (!elideNew[start] && !constNew) bw.writeTieredIdx(stateMap.get(cur.newState()), stateSize);
      if (!constMeta) {
        bw.writeBit(metaIds[i] != 0 ? 1 : 0);
        if (metaIds[i] != 0) bw.writeTieredIdx(metaMap.get(metaIds[i]), metaSize);
      }
      if (!constAmt) bw.writeSignedRice(cur.amount(), 2);
    }
    return events.get(end - 1).tick();
  }

  private static long readBoxBitmask(
      BitReader br,
      int chunkX,
      int chunkZ,
      long prevTick,
      int[] actorDict,
      int[] stateDict,
      int[] metaDict,
      boolean stateLinked,
      QueryFilter filter,
      int[] seen,
      List<DecodedProtoEvent> out)
      throws LcauCorruptionException {
    int action = (int) br.readBits(4);
    boolean elOld = stateLinked && br.readBit() == 1;
    boolean elNew = stateLinked && br.readBit() == 1;
    boolean constOld = br.readBit() == 1;
    boolean constNew = br.readBit() == 1;
    boolean constMeta = br.readBit() == 1;
    boolean constAmt = br.readBit() == 1;
    boolean sameTick = br.readBit() == 1;
    boolean hasCause = br.readBit() == 1;
    int actorId = lookupDict(actorDict, br.readTieredIdx(actorDict.length), "actor");
    long causeId = hasCause ? br.readZigZagVarLong() : 0L;
    int x0 = (int) br.readBits(4);
    int y0 = (int) (64L + br.readSignedRice(5));
    int z0 = (int) br.readBits(4);
    int dx = 1 + (int) br.readBits(4);
    int dy = 1 + (int) br.readUnsignedRice(3);
    int dz = 1 + (int) br.readBits(4);
    int order = (int) br.readBits(3);
    int vol = dx * dy * dz;
    if (order >= AXIS_ORDERS.length || vol > 1024) {
      throw new LcauCorruptionException("Corrupt OP_BOX_BITMASK parameters");
    }
    boolean[] occupied = new boolean[vol];
    int occupiedCount = 0;
    for (int bit = 0; bit < vol; bit++) {
      boolean occ = br.readBit() == 1;
      occupied[bit] = occ;
      if (occ) {
        occupiedCount++;
      }
    }
    int fixedOld = (!elOld && constOld) ? lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state") : 0;
    int fixedNew = (!elNew && constNew) ? lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state") : 0;
    int fixedMeta = 0;
    if (constMeta && br.readBit() == 1) {
      fixedMeta = lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta");
    }
    int fixedAmt = constAmt ? (int) br.readSignedRice(2) : 0;
    long tick = prevTick + br.readSignedRice(2);
    seen[0] += occupiedCount;

    int worldX0 = (chunkX << 4) + x0;
    int worldZ0 = (chunkZ << 4) + z0;
    boolean allConst =
        sameTick && (elOld || constOld) && (elNew || constNew) && constMeta && constAmt;
    boolean canMatch =
        filter.matchesActorHeader(actorId, action)
            && filter.intersectsBox(worldX0, y0, worldZ0, dx, dy, dz);

    if (!canMatch) {
      if (allConst) {
        return tick;
      }
      for (int i = 0; i < occupiedCount; i++) {
        if (i > 0 && !sameTick) {
          tick += br.readSignedRice(1);
        }
        if (!elOld && !constOld) lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
        if (!elNew && !constNew) lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state");
        if (!constMeta && br.readBit() == 1) {
          lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta");
        }
        if (!constAmt) br.readSignedRice(2);
      }
      return tick;
    }

    int[] dims = {dx, dy, dz};
    int a0 = AXIS_ORDERS[order][0];
    int a1 = AXIS_ORDERS[order][1];
    int a2 = AXIS_ORDERS[order][2];

    if (allConst && filter.kind == FilterKind.COORD) {
      int[] c = {filter.minX - worldX0, filter.minY - y0, filter.minZ - worldZ0};
      int linear = (c[a0] * dims[a1] + c[a1]) * dims[a2] + c[a2];
      if (occupied[linear]
          && (stateLinked || (tick >= filter.minTick && tick <= filter.maxTick))) {
        out.add(
            new DecodedProtoEvent(
                tick,
                filter.minX,
                filter.minY,
                filter.minZ,
                actorId,
                action,
                fixedOld,
                fixedNew,
                fixedAmt,
                fixedMeta,
                causeId,
                elOld,
                elNew));
      }
      return tick;
    }

    int[] c = new int[3];
    int linear = 0;
    boolean firstEmit = true;
    for (c[a0] = 0; c[a0] < dims[a0]; c[a0]++) {
      for (c[a1] = 0; c[a1] < dims[a1]; c[a1]++) {
        for (c[a2] = 0; c[a2] < dims[a2]; c[a2]++) {
          if (occupied[linear++]) {
            if (!firstEmit && !sameTick) {
              tick += br.readSignedRice(1);
            }
            firstEmit = false;
            int oldSt = elOld ? 0 : (constOld ? fixedOld : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state"));
            int newSt = elNew ? 0 : (constNew ? fixedNew : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state"));
            int metaId = fixedMeta;
            if (!constMeta) {
              metaId = br.readBit() == 1 ? lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta") : 0;
            }
            int amt = constAmt ? fixedAmt : (int) br.readSignedRice(2);
            int wx = worldX0 + c[0];
            int wy = y0 + c[1];
            int wz = worldZ0 + c[2];
            if (filter.matchesEvent(wx, wy, wz, actorId, action, tick, stateLinked)) {
              out.add(
                  new DecodedProtoEvent(
                      tick, wx, wy, wz, actorId, action, oldSt, newSt, amt, metaId, causeId, elOld, elNew));
            }
          }
        }
      }
    }
    return tick;
  }

  // ---- OP_LIFTED_RUN (General Bit-Packed Hoisted Causal Run) ----

  private static long writeLiftedRunBitpack(
      BitWriter bw,
      List<AuditEvent> events,
      int start,
      int end,
      long prevTick,
      Map<Integer, Integer> actorMap,
      int actorSize,
      Map<Integer, Integer> stateMap,
      int stateSize,
      Map<Integer, Integer> metaMap,
      int metaSize,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew,
      boolean stateLinked) {
    AuditEvent first = events.get(start);
    int m = end - start;
    boolean constOld = true;
    boolean constNew = true;
    boolean constMeta = true;
    boolean constAmt = true;
    boolean sameTick = true;
    for (int i = start + 1; i < end; i++) {
      AuditEvent cur = events.get(i);
      if (cur.oldState() != first.oldState()) constOld = false;
      if (cur.newState() != first.newState()) constNew = false;
      if (metaIds[i] != metaIds[start]) constMeta = false;
      if (cur.amount() != first.amount()) constAmt = false;
      if (cur.tick() != first.tick()) sameTick = false;
    }

    bw.writeBits(first.action() & 0x0F, 4);
    if (stateLinked) {
      bw.writeBit(elideOld[start] ? 1 : 0);
      bw.writeBit(elideNew[start] ? 1 : 0);
    }
    bw.writeBit(constOld ? 1 : 0);
    bw.writeBit(constNew ? 1 : 0);
    bw.writeBit(constMeta ? 1 : 0);
    bw.writeBit(constAmt ? 1 : 0);
    bw.writeBit(sameTick ? 1 : 0);
    bw.writeBit(first.rootCauseId() != 0L ? 1 : 0);
    bw.writeVarInt(m);
    bw.writeTieredIdx(actorMap.get(first.actorId()), actorSize);
    if (first.rootCauseId() != 0L) bw.writeZigZagVarLong(first.rootCauseId());
    if (!elideOld[start] && constOld) bw.writeTieredIdx(stateMap.get(first.oldState()), stateSize);
    if (!elideNew[start] && constNew) bw.writeTieredIdx(stateMap.get(first.newState()), stateSize);
    if (constMeta) {
      bw.writeBit(metaIds[start] != 0 ? 1 : 0);
      if (metaIds[start] != 0) bw.writeTieredIdx(metaMap.get(metaIds[start]), metaSize);
    }
    if (constAmt) bw.writeSignedRice(first.amount(), 2);
    bw.writeSignedRice(first.tick() - prevTick, 2);

    int prevX = first.x() & 15;
    int prevY = first.y();
    int prevZ = first.z() & 15;
    bw.writeBits(prevX, 4);
    bw.writeSignedRice(prevY - 64L, 5);
    bw.writeBits(prevZ, 4);

    long pt = first.tick();
    for (int i = start; i < end; i++) {
      AuditEvent cur = events.get(i);
      if (i > start) {
        if (!sameTick) {
          bw.writeSignedRice(cur.tick() - pt, 1);
          pt = cur.tick();
        }
        int lx = cur.x() & 15;
        int lz = cur.z() & 15;
        bw.writeSignedRice(lx - prevX, 1);
        bw.writeSignedRice(cur.y() - prevY, 1);
        bw.writeSignedRice(lz - prevZ, 1);
        prevX = lx;
        prevY = cur.y();
        prevZ = lz;
      }
      if (!elideOld[start] && !constOld) bw.writeTieredIdx(stateMap.get(cur.oldState()), stateSize);
      if (!elideNew[start] && !constNew) bw.writeTieredIdx(stateMap.get(cur.newState()), stateSize);
      if (!constMeta) {
        bw.writeBit(metaIds[i] != 0 ? 1 : 0);
        if (metaIds[i] != 0) bw.writeTieredIdx(metaMap.get(metaIds[i]), metaSize);
      }
      if (!constAmt) bw.writeSignedRice(cur.amount(), 2);
    }
    return events.get(end - 1).tick();
  }

  private static long readLiftedRunBitpack(
      BitReader br,
      int chunkX,
      int chunkZ,
      long prevTick,
      int[] actorDict,
      int[] stateDict,
      int[] metaDict,
      boolean stateLinked,
      QueryFilter filter,
      int[] seen,
      List<DecodedProtoEvent> out)
      throws LcauCorruptionException {
    int action = (int) br.readBits(4);
    boolean elOld = stateLinked && br.readBit() == 1;
    boolean elNew = stateLinked && br.readBit() == 1;
    boolean constOld = br.readBit() == 1;
    boolean constNew = br.readBit() == 1;
    boolean constMeta = br.readBit() == 1;
    boolean constAmt = br.readBit() == 1;
    boolean sameTick = br.readBit() == 1;
    boolean hasCause = br.readBit() == 1;
    int m = br.readVarInt();
    if (m < 3 || m > 65536) {
      throw new LcauCorruptionException("Invalid OP_LIFTED_RUN runLen: " + m);
    }
    int actorId = lookupDict(actorDict, br.readTieredIdx(actorDict.length), "actor");
    long causeId = hasCause ? br.readZigZagVarLong() : 0L;
    int fixedOld = (!elOld && constOld) ? lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state") : 0;
    int fixedNew = (!elNew && constNew) ? lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state") : 0;
    int fixedMeta = 0;
    if (constMeta && br.readBit() == 1) {
      fixedMeta = lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta");
    }
    int fixedAmt = constAmt ? (int) br.readSignedRice(2) : 0;
    long tick = prevTick + br.readSignedRice(2);
    int cx = (int) br.readBits(4);
    int cy = (int) (64L + br.readSignedRice(5));
    int cz = (int) br.readBits(4);
    seen[0] += m;

    boolean actorOk = filter.matchesActorHeader(actorId, action);
    for (int i = 0; i < m; i++) {
      if (i > 0) {
        if (!sameTick) {
          tick += br.readSignedRice(1);
        }
        cx += (int) br.readSignedRice(1);
        cy += (int) br.readSignedRice(1);
        cz += (int) br.readSignedRice(1);
      }
      int oldSt = elOld ? 0 : (constOld ? fixedOld : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state"));
      int newSt = elNew ? 0 : (constNew ? fixedNew : lookupDict(stateDict, br.readTieredIdx(stateDict.length), "state"));
      int metaId = fixedMeta;
      if (!constMeta) {
        metaId = br.readBit() == 1 ? lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta") : 0;
      }
      int amt = constAmt ? fixedAmt : (int) br.readSignedRice(2);
      if (actorOk) {
        int wx = (chunkX << 4) | (cx & 15);
        int wz = (chunkZ << 4) | (cz & 15);
        if (filter.matchesEvent(wx, cy, wz, actorId, action, tick, stateLinked)) {
          out.add(
              new DecodedProtoEvent(
                  tick, wx, cy, wz, actorId, action, oldSt, newSt, amt, metaId, causeId, elOld, elNew));
        }
      }
    }
    return tick;
  }

  // ==================== MODE 2: COLUMNAR_BITPACK (Zero AST Framing) ====================

  private static byte[] encodeColumnarBitpackBody(
      List<AuditEvent> events,
      long baseTick,
      int minY,
      int deltaY,
      int[] actorDict,
      Map<Integer, Integer> actorMap,
      int[] stateDict,
      Map<Integer, Integer> stateMap,
      int[] metaDict,
      Map<Integer, Integer> metaMap,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew,
      boolean stateLinked) {
    int n = events.size();
    BitWriter bw = new BitWriter(Math.max(32, n * 4));
    writeBitDict(bw, stateDict);
    writeBitDict(bw, metaDict);
    bw.writeVarInt(n);
    if (n == 0) {
      return bw.toByteArray();
    }

    boolean anyMeta = false;
    boolean anyAmount = false;
    boolean anyCause = false;
    int firstAction = events.get(0).action();
    boolean singleAction = true;
    for (int i = 0; i < n; i++) {
      AuditEvent e = events.get(i);
      if (metaIds[i] != 0) anyMeta = true;
      if (e.amount() != 0) anyAmount = true;
      if (e.rootCauseId() != 0L) anyCause = true;
      if (e.action() != firstAction) singleAction = false;
    }

    bw.writeBit(singleAction ? 1 : 0);
    bw.writeBit(anyMeta ? 1 : 0);
    bw.writeBit(anyAmount ? 1 : 0);
    bw.writeBit(anyCause ? 1 : 0);
    int yBits = BitEntropyCodec.bitsRequired(deltaY + 1);

    // Col 0: actions.
    if (singleAction) {
      bw.writeBits(firstAction & 0x0F, 4);
    } else {
      for (int i = 0; i < n; i++) {
        bw.writeBits(events.get(i).action() & 0x0F, 4);
      }
    }

    // Col 1: ticks (adaptive Golomb-Rice parameter k in 0..7).
    long[] tickDeltas = new long[n];
    long pt = baseTick;
    long tickSum = 0L;
    for (int i = 0; i < n; i++) {
      long t = events.get(i).tick();
      long d = t - pt;
      tickDeltas[i] = d;
      tickSum += Math.abs(d);
      pt = t;
    }
    int tickK = chooseRiceK(tickSum, n);
    bw.writeBits(tickK, 3);
    for (int i = 0; i < n; i++) {
      bw.writeSignedRice(tickDeltas[i], tickK);
    }

    // Col 2: coordinates (4b lx, 4b lz, yBits y-minY).
    for (int i = 0; i < n; i++) {
      AuditEvent e = events.get(i);
      bw.writeBits(e.x() & 15, 4);
      bw.writeBits(e.z() & 15, 4);
      if (yBits > 0) {
        bw.writeBits(e.y() - minY, yBits);
      }
    }

    // Col 3: actors (minimax tiered vs fixed bit-width).
    int actorSize = actorDict.length;
    int actorFixedBits = BitEntropyCodec.bitsRequired(actorSize);
    int[] actorIndices = new int[n];
    long actorTieredBits = 0L;
    for (int i = 0; i < n; i++) {
      int idx = actorMap.get(events.get(i).actorId());
      actorIndices[i] = idx;
      actorTieredBits += tieredBitCost(idx, actorSize, actorFixedBits);
    }
    boolean actorUseTiered = actorTieredBits < (long) n * actorFixedBits;
    bw.writeBit(actorUseTiered ? 1 : 0);
    for (int i = 0; i < n; i++) {
      if (actorUseTiered) {
        bw.writeTieredIdx(actorIndices[i], actorSize);
      } else if (actorFixedBits > 0) {
        bw.writeBits(actorIndices[i], actorFixedBits);
      }
    }

    // Col 4: compact 2-bit elision mode for voxel mutations (if stateLinked).
    if (stateLinked) {
      int voxelCount = 0;
      int missOld = 0;
      int missNew = 0;
      for (int i = 0; i < n; i++) {
        if (isVoxelAction(events.get(i).action())) {
          voxelCount++;
          if (!elideOld[i]) {
            missOld++;
          }
          if (!elideNew[i]) {
            missNew++;
          }
        }
      }
      int totalMiss = missOld + missNew;
      int idxBits = BitEntropyCodec.bitsRequired(n);
      int sparseBits = 8 + totalMiss * (idxBits + 1);
      int rawBits = voxelCount * 2;
      if (totalMiss == 0) {
        bw.writeBits(0, 2); // ALL_VOXEL_ELIDED (0 bits)
      } else if (missOld == 0 && voxelCount <= sparseBits) {
        bw.writeBits(1, 2); // ALL_VOXEL_OLD_ELIDED (1 bit/voxel for new)
        for (int i = 0; i < n; i++) {
          if (isVoxelAction(events.get(i).action())) {
            bw.writeBit(elideNew[i] ? 1 : 0);
          }
        }
      } else if (sparseBits < rawBits) {
        bw.writeBits(2, 2); // SPARSE_NON_ELIDED exceptions
        bw.writeVarInt(totalMiss);
        for (int i = 0; i < n; i++) {
          if (isVoxelAction(events.get(i).action())) {
            if (!elideOld[i]) {
              if (idxBits > 0) {
                bw.writeBits(i, idxBits);
              }
              bw.writeBit(0);
            }
            if (!elideNew[i]) {
              if (idxBits > 0) {
                bw.writeBits(i, idxBits);
              }
              bw.writeBit(1);
            }
          }
        }
      } else {
        bw.writeBits(3, 2); // RAW_VOXEL_BITMAP
        for (int i = 0; i < n; i++) {
          if (isVoxelAction(events.get(i).action())) {
            bw.writeBit(elideOld[i] ? 1 : 0);
            bw.writeBit(elideNew[i] ? 1 : 0);
          }
        }
      }
    }

    // Col 5: states (minimax tiered vs fixed bit-width).
    int stateSize = stateDict.length;
    int stateFixedBits = BitEntropyCodec.bitsRequired(stateSize);
    int[] stateIndices = new int[n * 2];
    int stateCount = 0;
    long stateTieredBits = 0L;
    for (int i = 0; i < n; i++) {
      if (!elideOld[i]) {
        int idx = stateMap.get(events.get(i).oldState());
        stateIndices[stateCount++] = idx;
        stateTieredBits += tieredBitCost(idx, stateSize, stateFixedBits);
      }
      if (!elideNew[i]) {
        int idx = stateMap.get(events.get(i).newState());
        stateIndices[stateCount++] = idx;
        stateTieredBits += tieredBitCost(idx, stateSize, stateFixedBits);
      }
    }
    boolean stateUseTiered = stateTieredBits < (long) stateCount * stateFixedBits;
    bw.writeBit(stateUseTiered ? 1 : 0);
    for (int i = 0; i < stateCount; i++) {
      if (stateUseTiered) {
        bw.writeTieredIdx(stateIndices[i], stateSize);
      } else if (stateFixedBits > 0) {
        bw.writeBits(stateIndices[i], stateFixedBits);
      }
    }

    // Col 6: metaIds (if anyMeta).
    if (anyMeta) {
      int metaSize = metaDict.length;
      for (int i = 0; i < n; i++) {
        bw.writeBit(metaIds[i] != 0 ? 1 : 0);
        if (metaIds[i] != 0) {
          bw.writeTieredIdx(metaMap.get(metaIds[i]), metaSize);
        }
      }
    }

    // Col 7: amount (if anyAmount, adaptive Golomb-Rice parameter k in 0..7).
    if (anyAmount) {
      long amtSum = 0L;
      for (int i = 0; i < n; i++) {
        amtSum += Math.abs((long) events.get(i).amount());
      }
      int amtK = chooseRiceK(amtSum, n);
      bw.writeBits(amtK, 3);
      for (int i = 0; i < n; i++) {
        bw.writeSignedRice(events.get(i).amount(), amtK);
      }
    }

    // Col 8: rootCauseId RLE (if anyCause).
    if (anyCause) {
      int pos = 0;
      while (pos < n) {
        long cid = events.get(pos).rootCauseId();
        int run = 1;
        while (pos + run < n && events.get(pos + run).rootCauseId() == cid) {
          run++;
        }
        bw.writeVarInt(run);
        bw.writeZigZagVarLong(cid);
        pos += run;
      }
    }

    return bw.toByteArray();
  }

  private static List<DecodedProtoEvent> decodeColumnarBitpackBody(
      BitReader br,
      int chunkX,
      int chunkZ,
      long baseTick,
      int minY,
      int deltaY,
      int[] actorDict,
      boolean stateLinked,
      QueryFilter filter)
      throws LcauCorruptionException {
    int[] stateDict = readBitDict(br);
    int[] metaDict = readBitDict(br);
    int n = br.readVarInt();
    if (n < 0 || n > 4_000_000) {
      throw new LcauCorruptionException("Invalid COLUMNAR_BITPACK event count: " + n);
    }
    if (n == 0) {
      return List.of();
    }

    boolean singleAction = br.readBit() == 1;
    boolean anyMeta = br.readBit() == 1;
    boolean anyAmount = br.readBit() == 1;
    boolean anyCause = br.readBit() == 1;
    int yBits = BitEntropyCodec.bitsRequired(deltaY + 1);

    int[] actions = new int[n];
    if (singleAction) {
      int a = (int) br.readBits(4);
      Arrays.fill(actions, a);
    } else {
      for (int i = 0; i < n; i++) {
        actions[i] = (int) br.readBits(4);
      }
    }

    int tickK = (int) br.readBits(3);
    long[] ticks = new long[n];
    long tick = baseTick;
    for (int i = 0; i < n; i++) {
      tick += br.readSignedRice(tickK);
      ticks[i] = tick;
    }

    int[] xs = new int[n];
    int[] ys = new int[n];
    int[] zs = new int[n];
    for (int i = 0; i < n; i++) {
      xs[i] = (chunkX << 4) | (int) br.readBits(4);
      zs[i] = (chunkZ << 4) | (int) br.readBits(4);
      ys[i] = minY + (yBits > 0 ? (int) br.readBits(yBits) : 0);
    }

    boolean actorUseTiered = br.readBit() == 1;
    int actorFixedBits = BitEntropyCodec.bitsRequired(actorDict.length);
    int[] actors = new int[n];
    boolean[] keep = filter.kind == FilterKind.NONE ? null : new boolean[n];
    int keepCount = filter.kind == FilterKind.NONE ? n : 0;
    for (int i = 0; i < n; i++) {
      int idx =
          actorUseTiered
              ? br.readTieredIdx(actorDict.length)
              : (actorFixedBits > 0 ? (int) br.readBits(actorFixedBits) : 0);
      int actorId = lookupDict(actorDict, idx, "actor");
      actors[i] = actorId;
      if (keep != null
          && filter.matchesEvent(xs[i], ys[i], zs[i], actorId, actions[i], ticks[i], stateLinked)) {
        keep[i] = true;
        keepCount++;
      }
    }
    if (keepCount == 0) {
      return List.of();
    }

    boolean[] elOld = new boolean[n];
    boolean[] elNew = new boolean[n];
    if (stateLinked) {
      int elMode = (int) br.readBits(2);
      if (elMode == 0) {
        for (int i = 0; i < n; i++) {
          if (isVoxelAction(actions[i])) {
            elOld[i] = true;
            elNew[i] = true;
          }
        }
      } else if (elMode == 1) {
        for (int i = 0; i < n; i++) {
          if (isVoxelAction(actions[i])) {
            elOld[i] = true;
            elNew[i] = br.readBit() == 1;
          }
        }
      } else if (elMode == 2) {
        for (int i = 0; i < n; i++) {
          if (isVoxelAction(actions[i])) {
            elOld[i] = true;
            elNew[i] = true;
          }
        }
        int totalMiss = br.readVarInt();
        if (totalMiss < 0 || totalMiss > n * 2) {
          throw new LcauCorruptionException("Invalid elision exception count: " + totalMiss);
        }
        int idxBits = BitEntropyCodec.bitsRequired(n);
        for (int k = 0; k < totalMiss; k++) {
          int idx = idxBits > 0 ? (int) br.readBits(idxBits) : 0;
          int isNew = br.readBit();
          if (idx < 0 || idx >= n) {
            throw new LcauCorruptionException("Elision exception index out of bounds: " + idx);
          }
          if (isNew == 0) {
            elOld[idx] = false;
          } else {
            elNew[idx] = false;
          }
        }
      } else {
        for (int i = 0; i < n; i++) {
          if (isVoxelAction(actions[i])) {
            elOld[i] = br.readBit() == 1;
            elNew[i] = br.readBit() == 1;
          }
        }
      }
    }

    boolean stateUseTiered = br.readBit() == 1;
    int stateFixedBits = BitEntropyCodec.bitsRequired(stateDict.length);
    int[] oldStates = new int[n];
    int[] newStates = new int[n];
    for (int i = 0; i < n; i++) {
      if (!elOld[i]) {
        int idx =
            stateUseTiered
                ? br.readTieredIdx(stateDict.length)
                : (stateFixedBits > 0 ? (int) br.readBits(stateFixedBits) : 0);
        oldStates[i] = lookupDict(stateDict, idx, "state");
      }
      if (!elNew[i]) {
        int idx =
            stateUseTiered
                ? br.readTieredIdx(stateDict.length)
                : (stateFixedBits > 0 ? (int) br.readBits(stateFixedBits) : 0);
        newStates[i] = lookupDict(stateDict, idx, "state");
      }
    }

    int[] metaIds = new int[n];
    if (anyMeta) {
      for (int i = 0; i < n; i++) {
        if (br.readBit() == 1) {
          metaIds[i] = lookupDict(metaDict, br.readTieredIdx(metaDict.length), "meta");
        }
      }
    }

    int[] amounts = new int[n];
    if (anyAmount) {
      int amtK = (int) br.readBits(3);
      for (int i = 0; i < n; i++) {
        amounts[i] = (int) br.readSignedRice(amtK);
      }
    }

    long[] causes = new long[n];
    if (anyCause) {
      int pos = 0;
      while (pos < n) {
        int run = br.readVarInt();
        long cid = br.readZigZagVarLong();
        if (run < 1 || pos + run > n) {
          throw new LcauCorruptionException("Invalid COLUMNAR_BITPACK cause RLE run: " + run);
        }
        Arrays.fill(causes, pos, pos + run, cid);
        pos += run;
      }
    }

    List<DecodedProtoEvent> out = new ArrayList<>(keepCount);
    for (int i = 0; i < n; i++) {
      if (keep != null && !keep[i]) {
        continue;
      }
      out.add(
          new DecodedProtoEvent(
              ticks[i],
              xs[i],
              ys[i],
              zs[i],
              actors[i],
              actions[i],
              oldStates[i],
              newStates[i],
              amounts[i],
              metaIds[i],
              causes[i],
              elOld[i],
              elNew[i]));
    }
    return out;
  }

  // ==================== Shared Helpers ====================

  private static void resolveStateLinkedElisions(
      List<DecodedProtoEvent> proto,
      LcpMerkleOctantPool merklePool,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx,
      long startRootId,
      long endRootId,
      int minSectionY)
      throws IOException {
    LcpMerkleOctantPool.BoundaryLookupContext ctx =
        lookupCtx != null
            ? lookupCtx
            : (merklePool != null ? merklePool.newBoundaryLookupContext() : null);
    Map<Long, Integer> startCache = new HashMap<>();
    Map<Long, Integer> endCache = new HashMap<>();
    Map<Long, Integer> lastSeenNew = new HashMap<>();

    for (DecodedProtoEvent p : proto) {
      if (!isVoxelAction(p.action)) {
        continue;
      }
      long pk = packPosKey(p.x, p.y, p.z);
      if (p.elidedOld) {
        Integer prev = lastSeenNew.get(pk);
        if (prev != null) {
          p.oldState = prev;
        } else {
          if (ctx == null || startRootId <= 0L) {
            throw new LcauCorruptionException(
                "Missing linked PITR startRootId=" + startRootId + " for elided oldState");
          }
          p.oldState =
              lookupBoundaryVoxel(
                  startCache, pk, ctx, startRootId, p.x & 15, p.y, p.z & 15, minSectionY);
        }
      }
      if (!p.elidedNew) {
        lastSeenNew.put(pk, p.newState);
      } else {
        if (ctx == null || endRootId <= 0L) {
          throw new LcauCorruptionException(
              "Missing linked PITR endRootId=" + endRootId + " for elided newState");
        }
        p.newState =
            lookupBoundaryVoxel(endCache, pk, ctx, endRootId, p.x & 15, p.y, p.z & 15, minSectionY);
        lastSeenNew.put(pk, p.newState);
      }
    }
  }

  private static boolean isVoxelAction(int action) {
    return action == LcauArchiveFormat.ACTION_BLOCK_BREAK
        || action == LcauArchiveFormat.ACTION_BLOCK_PLACE
        || action == LcauArchiveFormat.ACTION_BLOCK_CHANGE;
  }

  private static int findCausalRunEnd(
      List<AuditEvent> events,
      int start,
      int[] metaIds,
      boolean[] elideOld,
      boolean[] elideNew) {
    AuditEvent first = events.get(start);
    int end = start + 1;
    while (end < events.size() && (end - start) < 4096) {
      AuditEvent cur = events.get(end);
      boolean sameRoot =
          first.rootCauseId() != 0L
              && cur.rootCauseId() == first.rootCauseId()
              && cur.actorId() == first.actorId()
              && cur.action() == first.action();
      boolean sameUnrootedBurst =
          first.rootCauseId() == 0L
              && cur.rootCauseId() == 0L
              && cur.actorId() == first.actorId()
              && cur.action() == first.action()
              && Math.abs(cur.tick() - events.get(end - 1).tick()) <= 4L
              && metaIds[end] == metaIds[start];
      if (!sameRoot && !sameUnrootedBurst) {
        break;
      }
      if (elideOld[end] != elideOld[start] || elideNew[end] != elideNew[start]) {
        break;
      }
      end++;
    }
    return end;
  }

  /** Coalesces intra-epoch transient block churn and nets hopper/container flows ({@code COALESCED}). */
  private static List<AuditEvent> coalesceEvents(List<AuditEvent> raw) {
    Map<String, AuditEvent> voxelNet = new TreeMap<>();
    Map<String, AuditEvent> containerNet = new TreeMap<>();
    List<AuditEvent> passthrough = new ArrayList<>();

    for (AuditEvent e : raw) {
      if (e.isVoxelMutation()) {
        String key = e.x() + "," + e.y() + "," + e.z() + "," + e.actorId();
        AuditEvent prev = voxelNet.get(key);
        if (prev == null) {
          voxelNet.put(key, e);
        } else if (prev.oldState() == e.newState()) {
          voxelNet.remove(key);
        } else {
          voxelNet.put(
              key,
              new AuditEvent(
                  e.tick(),
                  e.worldId(),
                  e.x(),
                  e.y(),
                  e.z(),
                  e.actorId(),
                  e.action(),
                  prev.oldState(),
                  e.newState(),
                  0,
                  e.metaBytes(),
                  e.rootCauseId()));
        }
      } else if (e.isContainerMutation()) {
        int signed = e.action() == LcauArchiveFormat.ACTION_CONTAINER_ADD ? e.amount() : -e.amount();
        String key = e.x() + "," + e.y() + "," + e.z() + "," + e.actorId() + "," + e.newState();
        AuditEvent prev = containerNet.get(key);
        int total =
            signed
                + (prev == null
                    ? 0
                    : (prev.action() == LcauArchiveFormat.ACTION_CONTAINER_ADD
                        ? prev.amount()
                        : -prev.amount()));
        if (total == 0) {
          containerNet.remove(key);
        } else {
          int act =
              total > 0
                  ? LcauArchiveFormat.ACTION_CONTAINER_ADD
                  : LcauArchiveFormat.ACTION_CONTAINER_REMOVE;
          containerNet.put(
              key,
              new AuditEvent(
                  e.tick(),
                  e.worldId(),
                  e.x(),
                  e.y(),
                  e.z(),
                  e.actorId(),
                  act,
                  e.oldState(),
                  e.newState(),
                  Math.abs(total),
                  e.metaBytes(),
                  e.rootCauseId()));
        }
      } else {
        passthrough.add(e);
      }
    }
    List<AuditEvent> merged =
        new ArrayList<>(voxelNet.size() + containerNet.size() + passthrough.size());
    merged.addAll(voxelNet.values());
    merged.addAll(containerNet.values());
    merged.addAll(passthrough);
    merged.sort(java.util.Comparator.comparingLong(AuditEvent::tick));
    return merged;
  }

  private static int lookupBoundaryVoxel(
      Map<Long, Integer> cache,
      long pk,
      LcpMerkleOctantPool.BoundaryLookupContext lookupCtx,
      long chunkRootId,
      int lx,
      int y,
      int lz,
      int minSectionY)
      throws IOException {
    Integer cached = cache.get(pk);
    if (cached != null) {
      return cached;
    }
    int val = lookupCtx.decodeVoxel(chunkRootId, lx, y, lz, minSectionY);
    cache.put(pk, val);
    return val;
  }

  private static long packPosKey(int x, int y, int z) {
    return (((long) (x & 0x3FFFFFF)) << 38)
        | (((long) (z & 0x3FFFFFF)) << 12)
        | ((long) (y + 2048) & 0xFFFL);
  }

  private static int[] buildRankedDict(Map<Integer, Integer> freq) {
    List<Map.Entry<Integer, Integer>> entries = new ArrayList<>(freq.entrySet());
    entries.sort(
        (a, b) -> {
          int c = Integer.compare(b.getValue(), a.getValue());
          return c != 0 ? c : Integer.compare(a.getKey(), b.getKey());
        });
    int[] dict = new int[entries.size()];
    for (int i = 0; i < entries.size(); i++) {
      dict[i] = entries.get(i).getKey();
    }
    return dict;
  }

  private static Map<Integer, Integer> indexDict(int[] dict) {
    Map<Integer, Integer> map = new HashMap<>(dict.length * 2 + 1);
    for (int i = 0; i < dict.length; i++) {
      map.put(dict[i], i);
    }
    return map;
  }

  private static void writeBitDict(BitWriter bw, int[] dict) {
    bw.writeVarInt(dict.length);
    for (int v : dict) {
      bw.writeZigZagVarInt(v);
    }
  }

  private static int[] readBitDict(BitReader br) throws LcauCorruptionException {
    int size = br.readVarInt();
    if (size < 0 || size > 1_000_000) {
      throw new LcauCorruptionException("Invalid local dictionary size: " + size);
    }
    int[] dict = new int[size];
    for (int i = 0; i < size; i++) {
      dict[i] = br.readZigZagVarInt();
    }
    return dict;
  }

  private static int chooseRiceK(long absSum, int n) {
    if (n <= 0 || absSum <= 0L) {
      return 0;
    }
    long avgZz = Math.max(1L, (absSum * 2L) / n);
    int k = 63 - Long.numberOfLeadingZeros(avgZz);
    return Math.max(0, Math.min(7, k));
  }

  private static int tieredBitCost(int idx, int dictSize, int fixedBits) {
    if (dictSize <= 1) return 0;
    if (dictSize == 2) return 1;
    if (idx == 0) return 1;
    if (idx <= 2) return 3;
    if (idx <= 6) return 5;
    return 3 + fixedBits;
  }

  private static int lookupDict(int[] dict, int idx, String name) throws LcauCorruptionException {
    if (idx < 0 || idx >= dict.length) {
      throw new LcauCorruptionException("Out-of-bounds LCAU " + name + " dict idx=" + idx);
    }
    return dict[idx];
  }

  private enum FilterKind {
    NONE,
    COORD,
    BOX,
    ACTOR,
    ACTOR_OR_VOXEL_COORDS
  }

  private static final class QueryFilter {
    static final QueryFilter ALL =
        new QueryFilter(FilterKind.NONE, 0, 0, 0, 0, 0, 0, 0, Long.MIN_VALUE, Long.MAX_VALUE, null, 0);

    final FilterKind kind;
    final int minX;
    final int maxX;
    final int minY;
    final int maxY;
    final int minZ;
    final int maxZ;
    final int targetActorId;
    final long minTick;
    final long maxTick;
    final Set<Long> neededVoxelCoords;
    final int actionMask;

    private QueryFilter(
        FilterKind kind,
        int minX,
        int maxX,
        int minY,
        int maxY,
        int minZ,
        int maxZ,
        int targetActorId,
        long minTick,
        long maxTick,
        Set<Long> neededVoxelCoords,
        int actionMask) {
      this.kind = kind;
      this.minX = minX;
      this.maxX = maxX;
      this.minY = minY;
      this.maxY = maxY;
      this.minZ = minZ;
      this.maxZ = maxZ;
      this.targetActorId = targetActorId;
      this.minTick = minTick;
      this.maxTick = maxTick;
      this.neededVoxelCoords = neededVoxelCoords;
      this.actionMask = actionMask;
    }

    static QueryFilter coord(int x, int y, int z, long minTick, long maxTick) {
      return new QueryFilter(FilterKind.COORD, x, x, y, y, z, z, 0, minTick, maxTick, null, 0);
    }

    static QueryFilter box(
        int minX,
        int maxX,
        int minY,
        int maxY,
        int minZ,
        int maxZ,
        long minTick,
        long maxTick,
        int actionMask) {
      return new QueryFilter(
          FilterKind.BOX, minX, maxX, minY, maxY, minZ, maxZ, 0, minTick, maxTick, null, actionMask);
    }

    static QueryFilter actor(int actorId, long minTick, long maxTick) {
      return new QueryFilter(
          FilterKind.ACTOR, 0, 0, 0, 0, 0, 0, actorId, minTick, maxTick, null, 0);
    }

    static QueryFilter actorOrVoxelCoords(
        int actorId, long minTick, long maxTick, Set<Long> neededVoxelCoords) {
      return new QueryFilter(
          FilterKind.ACTOR_OR_VOXEL_COORDS,
          0,
          0,
          0,
          0,
          0,
          0,
          actorId,
          minTick,
          maxTick,
          neededVoxelCoords,
          0);
    }

    boolean matchesAction(int action) {
      return actionMask == 0 || (LcauArchiveFormat.actionBit(action) & actionMask) != 0;
    }

    boolean includesVoxelActions() {
      return actionMask == 0 || (actionMask & LcauArchiveFormat.ACTION_MASK_BLOCK) != 0;
    }

    boolean matchesChunkBounds(int chunkX, int chunkZ) {
      return switch (kind) {
        case COORD -> (minX >> 4) == chunkX && (minZ >> 4) == chunkZ;
        case BOX -> {
          int cMinX = chunkX << 4;
          int cMinZ = chunkZ << 4;
          yield (cMinX + 15) >= minX && cMinX <= maxX && (cMinZ + 15) >= minZ && cMinZ <= maxZ;
        }
        default -> true;
      };
    }

    boolean matchesMicroHeader(
        int chunkX,
        int chunkZ,
        int mMinLx,
        int mMaxLx,
        int mMinLz,
        int mMaxLz,
        int mMinY,
        int mMaxY,
        int relSectionYMask,
        int[] actorDict) {
      return switch (kind) {
        case NONE -> true;
        case COORD -> {
          if ((minX >> 4) != chunkX || (minZ >> 4) != chunkZ) {
            yield false;
          }
          int tlx = minX & 15;
          int tlz = minZ & 15;
          if (tlx < mMinLx
              || tlx > mMaxLx
              || tlz < mMinLz
              || tlz > mMaxLz
              || minY < mMinY
              || minY > mMaxY) {
            yield false;
          }
          int sd = Math.floorDiv(minY, 16) - Math.floorDiv(mMinY, 16);
          if (sd < 0) {
            yield false;
          }
          int bit = sd >= 31 ? (1 << 31) : (1 << sd);
          yield (relSectionYMask & bit) != 0;
        }
        case BOX -> {
          int cMinX = (chunkX << 4) + mMinLx;
          int cMaxX = (chunkX << 4) + mMaxLx;
          int cMinZ = (chunkZ << 4) + mMinLz;
          int cMaxZ = (chunkZ << 4) + mMaxLz;
          if (cMaxX < minX
              || cMinX > maxX
              || cMaxZ < minZ
              || cMinZ > maxZ
              || mMaxY < minY
              || mMinY > maxY) {
            yield false;
          }
          int mMinSecY = Math.floorDiv(mMinY, 16);
          int loSd = Math.max(0, Math.floorDiv(minY, 16) - mMinSecY);
          int hiSd = Math.floorDiv(maxY, 16) - mMinSecY;
          if (hiSd < 0) {
            yield false;
          }
          int queryMask = 0;
          int clampedHi = Math.min(31, hiSd);
          for (int s = Math.min(31, loSd); s <= clampedHi; s++) {
            queryMask |= (1 << s);
          }
          yield (relSectionYMask & queryMask) != 0;
        }
        case ACTOR, ACTOR_OR_VOXEL_COORDS -> {
          for (int a : actorDict) {
            if (a == targetActorId) {
              yield true;
            }
          }
          yield false;
        }
      };
    }

    boolean matchesDecodeAction(int action) {
      if (actionMask == 0) {
        return true;
      }
      if (isVoxelAction(action) && includesVoxelActions()) {
        return true;
      }
      return matchesAction(action);
    }

    boolean matchesActorHeader(int actorId, int action) {
      if (!matchesDecodeAction(action)) {
        return false;
      }
      return switch (kind) {
        case NONE, COORD, BOX -> true;
        case ACTOR -> actorId == targetActorId;
        case ACTOR_OR_VOXEL_COORDS -> actorId == targetActorId || isVoxelAction(action);
      };
    }

    boolean intersectsBox(int worldX0, int y0, int worldZ0, int dx, int dy, int dz) {
      return switch (kind) {
        case COORD ->
            minX >= worldX0
                && minX < worldX0 + dx
                && minY >= y0
                && minY < y0 + dy
                && minZ >= worldZ0
                && minZ < worldZ0 + dz;
        case BOX ->
            (worldX0 + dx - 1) >= minX
                && worldX0 <= maxX
                && (y0 + dy - 1) >= minY
                && y0 <= maxY
                && (worldZ0 + dz - 1) >= minZ
                && worldZ0 <= maxZ;
        default -> true;
      };
    }

    boolean matchesPosAndActor(int x, int y, int z, int actorId, int action) {
      if (!matchesDecodeAction(action)) {
        return false;
      }
      return switch (kind) {
        case NONE -> true;
        case COORD -> x == minX && y == minY && z == minZ;
        case BOX -> x >= minX && x <= maxX && y >= minY && y <= maxY && z >= minZ && z <= maxZ;
        case ACTOR -> actorId == targetActorId;
        case ACTOR_OR_VOXEL_COORDS ->
            actorId == targetActorId
                || (isVoxelAction(action) && neededVoxelCoords.contains(packPosKey(x, y, z)));
      };
    }

    boolean matchesEvent(
        int x, int y, int z, int actorId, int action, long tick, boolean stateLinked) {
      if (!stateLinked && (tick < minTick || tick > maxTick)) {
        return false;
      }
      return matchesPosAndActor(x, y, z, actorId, action);
    }

    boolean matchesFinalEvent(DecodedProtoEvent p) {
      if (!matchesAction(p.action)) {
        return false;
      }
      return switch (kind) {
        case NONE -> true;
        case COORD ->
            p.x == minX && p.y == minY && p.z == minZ && p.tick >= minTick && p.tick <= maxTick;
        case BOX ->
            p.x >= minX
                && p.x <= maxX
                && p.y >= minY
                && p.y <= maxY
                && p.z >= minZ
                && p.z <= maxZ
                && p.tick >= minTick
                && p.tick <= maxTick;
        case ACTOR, ACTOR_OR_VOXEL_COORDS ->
            p.actorId == targetActorId && p.tick >= minTick && p.tick <= maxTick;
      };
    }
  }

  private static final class DecodedProtoEvent {
    final long tick;
    final int x;
    final int y;
    final int z;
    final int actorId;
    final int action;
    int oldState;
    int newState;
    final int amount;
    final int metaId;
    final long rootCauseId;
    final boolean elidedOld;
    final boolean elidedNew;

    DecodedProtoEvent(
        long tick,
        int x,
        int y,
        int z,
        int actorId,
        int action,
        int oldState,
        int newState,
        int amount,
        int metaId,
        long rootCauseId,
        boolean elidedOld,
        boolean elidedNew) {
      this.tick = tick;
      this.x = x;
      this.y = y;
      this.z = z;
      this.actorId = actorId;
      this.action = action;
      this.oldState = oldState;
      this.newState = newState;
      this.amount = amount;
      this.metaId = metaId;
      this.rootCauseId = rootCauseId;
      this.elidedOld = elidedOld;
      this.elidedNew = elidedNew;
    }
  }
}
