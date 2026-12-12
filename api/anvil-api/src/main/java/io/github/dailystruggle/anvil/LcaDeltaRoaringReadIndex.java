package io.github.dailystruggle.anvil;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Objects;

/**
 * Deeply immutable, zero-format-change per-word skip read index ({@code R5b}) over an off-heap
 * {@code LCA v3} Mode A Delta-Roaring section payload (`anvil-api-ADR-007`).
 *
 * <p>Built lazily on the first occupied-octant random query so unread sections incur zero extra
 * heap and zero load CPU. Executes pure direct {@link ByteBuffer} point queries without copying
 * the off-heap section payload into heap {@code byte[]} scratch buffers.</p>
 *
 * @governedBy anvil-api-ADR-003
 * @governedBy anvil-api-ADR-006
 * @governedBy anvil-api-ADR-007
 * @governedBy ADR-115
 * @trace REQ-RTP-S-002
 * @trace REQ-RTP-S-004
 * @trace REQ-RTP-S-005
 */
public final class LcaDeltaRoaringReadIndex {

    /**
     * Default minimum run/element count in a {@code TAG_DELTA_RUN} or {@code TAG_DELTA_ARRAY}
     * container before a compacted per-word skip table is built (used on {@code R5b} fallback
     * sections exceeding {@link #MAX_MIXED_BITMAP_PAIRS}).
     */
    public static final int DEFAULT_MIN_RUNS_FOR_SKIP = 4;

    /**
     * Hard cap on total {@code (mixed 64-voxel word, minority container)} bitset pairs stored in
     * {@code R6} in-memory subsection hints ({@code 192 * 9 B = 1,728 B}, keeping total worst-case
     * index heap strictly below Vanilla {@code SimpleBitStorage}'s {@code 2,111 B}). Sections
     * exceeding this cap fall back cleanly to {@code R5b} per-word skip pointers.
     */
    public static final int MAX_MIXED_BITMAP_PAIRS = 192;

    private static final int MAX_RAW_PAIR_BUF = MAX_MIXED_BITMAP_PAIRS + 64;

    private static final int[] EMPTY_INTS = new int[0];
    private static final long[] EMPTY_LONGS = new long[0];
    private static final short[] EMPTY_SHORTS = new short[0];

    /**
     * Ephemeral single-call scratch workspace used strictly during {@link #build} to avoid
     * allocating temporary arrays on every lazily indexed section. Holds primitive arrays only
     * with zero cross-call state and zero retained references (not a cache).
     */
    private static final class BuildScratch {
        final long[] containerBits = new long[64];
        final int[] wordMinorityContainers = new int[64];
        final int[] wordLastMinority = new int[64];
        final long[] wordLastBits = new long[64];
        final int[] wordWriteCursor = new int[64];
        final byte[] pairWord = new byte[MAX_RAW_PAIR_BUF];
        final short[] pairOrd = new short[MAX_RAW_PAIR_BUF];
        final long[] pairBits = new long[MAX_RAW_PAIR_BUF];
        final int[] wordMinorityTotal = new int[64];
        final int[] perWordCounts = new int[64];
        final int[] perWordEntry = new int[64];
        final long[] outMask = new long[1];
    }

    private static final ThreadLocal<BuildScratch> BUILD_SCRATCH = ThreadLocal.withInitial(BuildScratch::new);

    // Per active 64-voxel word w:
    //   < 0 : uniform word -> ordinal = -(h + 1) (-1 = pure majority 0, -2..-32768 = uniform minority 1..32767)
    //   >= 0: mixed word -> in R6 mode: start = h & 0xFF, count = (h >>> 8) + 1; in R5b fallback: 0
    private final short[] wordHeader;

    // R6 lazily stapled word-major 64-bit subsection bitset hints (non-null iff R6 mode && mixedPairs > 0)
    private final long[] mixedBitmaps;       // length mixedPairs, sorted per-word by descending popcount
    private final byte[] mixedOrdinals8;     // non-null iff mCount <= 255
    private final short[] mixedOrdinals16;   // non-null iff mCount > 255

    // R5b fallback arrays (all null when R6 mode is active)
    private final short[] wordMask16;      // non-null iff R5b fallback && mCount <= 16 (2 B/word)
    private final int[] wordMask32;        // non-null iff R5b fallback && mCount > 16  (4 B/word)
    private final long[] overflowWordMask; // non-null iff R5b fallback && mCount > 32  (8 B/overflow container)
    private final long[] skipWordMask;     // bit w set iff container m has skip entry for word w
    private final short[] skipBase;        // base index in wordSkips, or -1 if no skip table
    private final int[] wordSkips;         // (isFirst << 31) | (prevCursor15 << 16) | relByteOff16
    private final int activeWords;
    private final int minorityCount;
    private final boolean inMemoryBitsets;

    private LcaDeltaRoaringReadIndex(
            short[] wordHeader,
            long[] mixedBitmaps,
            byte[] mixedOrdinals8,
            short[] mixedOrdinals16,
            short[] wordMask16,
            int[] wordMask32,
            long[] overflowWordMask,
            long[] skipWordMask,
            short[] skipBase,
            int[] wordSkips,
            int activeWords,
            int minorityCount,
            boolean inMemoryBitsets) {
        this.wordHeader = wordHeader;
        this.mixedBitmaps = mixedBitmaps;
        this.mixedOrdinals8 = mixedOrdinals8;
        this.mixedOrdinals16 = mixedOrdinals16;
        this.wordMask16 = wordMask16;
        this.wordMask32 = wordMask32;
        this.overflowWordMask = overflowWordMask;
        this.skipWordMask = skipWordMask;
        this.skipBase = skipBase;
        this.wordSkips = wordSkips;
        this.activeWords = activeWords;
        this.minorityCount = minorityCount;
        this.inMemoryBitsets = inMemoryBitsets;
    }

    /**
     * Builds an immutable {@code R5b} read index using {@link #DEFAULT_MIN_RUNS_FOR_SKIP}.
     *
     * @param slabBuf          off-heap or heap {@link ByteBuffer} backing the section payload
     * @param payloadOffset    start byte offset of the Mode A block payload within {@code slabBuf}
     * @param payloadLength    byte length of the Mode A block payload
     * @param containerOffsets unsigned 16-bit container start offsets relative to {@code payloadOffset}
     * @param activeWords      number of active 64-voxel words ({@code 0..64})
     * @return immutable read index safe for racy {@code volatile} publication
     */
    public static LcaDeltaRoaringReadIndex build(
            ByteBuffer slabBuf,
            int payloadOffset,
            int payloadLength,
            short[] containerOffsets,
            int activeWords) {
        return build(slabBuf, payloadOffset, payloadLength, containerOffsets, activeWords, DEFAULT_MIN_RUNS_FOR_SKIP);
    }

    /**
     * Builds an immutable {@code R5b} read index with a caller-specified skip-table threshold.
     *
     * @param slabBuf          off-heap or heap {@link ByteBuffer} backing the section payload
     * @param payloadOffset    start byte offset of the Mode A block payload within {@code slabBuf}
     * @param payloadLength    byte length of the Mode A block payload
     * @param containerOffsets unsigned 16-bit container start offsets relative to {@code payloadOffset}
     * @param activeWords      number of active 64-voxel words ({@code 0..64})
     * @param minRunsForSkip   minimum run/element count required to emit per-word skip entries
     * @return immutable read index safe for racy {@code volatile} publication
     */
    public static LcaDeltaRoaringReadIndex build(
            ByteBuffer slabBuf,
            int payloadOffset,
            int payloadLength,
            short[] containerOffsets,
            int activeWords,
            int minRunsForSkip) {
        return buildInternal(
                slabBuf, payloadOffset, payloadLength, containerOffsets, activeWords,
                minRunsForSkip, MAX_MIXED_BITMAP_PAIRS);
    }

    /**
     * Package-private builder allowing tests and benchmarks to compare {@code R6} subsection
     * bitset hints against {@code R5b} skip-table fallback ({@code maxMixedBitmapPairs = 0})
     * on identical sections.
     */
    static LcaDeltaRoaringReadIndex buildWithMaxBitmapPairs(
            ByteBuffer slabBuf,
            int payloadOffset,
            int payloadLength,
            short[] containerOffsets,
            int activeWords,
            int minRunsForSkip,
            int maxMixedBitmapPairs) {
        return buildInternal(
                slabBuf, payloadOffset, payloadLength, containerOffsets, activeWords,
                minRunsForSkip, Math.max(0, Math.min(MAX_MIXED_BITMAP_PAIRS, maxMixedBitmapPairs)));
    }

    private static LcaDeltaRoaringReadIndex buildInternal(
            ByteBuffer slabBuf,
            int payloadOffset,
            int payloadLength,
            short[] containerOffsets,
            int activeWords,
            int minRunsForSkip,
            int maxMixedBitmapPairs) {
        Objects.requireNonNull(slabBuf, "slabBuf");
        int words = Math.max(0, Math.min(64, activeWords));
        int mCount = containerOffsets == null ? 0 : containerOffsets.length;
        int skipThreshold = Math.max(1, minRunsForSkip);

        short[] wordHeader = new short[words];
        if (mCount == 0 || words == 0 || payloadLength <= 0) {
            Arrays.fill(wordHeader, (short) -1);
            return new LcaDeltaRoaringReadIndex(
                    wordHeader,
                    null, null, null,
                    null, null, null, null, null, null,
                    words,
                    mCount,
                    true);
        }

        boolean littleEndian = slabBuf.order() == ByteOrder.LITTLE_ENDIAN;
        int endLimit = payloadOffset + payloadLength;
        BuildScratch scratch = BUILD_SCRATCH.get();

        // Single-pass R6 subsection bitset build (falls back to R5b only if mixed pairs exceed cap)
        if (maxMixedBitmapPairs > 0) {
            LcaDeltaRoaringReadIndex r6 = tryBuildR6Bitsets(
                    slabBuf, littleEndian, payloadOffset, endLimit, containerOffsets,
                    words, mCount, maxMixedBitmapPairs, wordHeader, scratch);
            if (r6 != null) {
                return r6;
            }
            Arrays.fill(wordHeader, (short) 0);
        }

        return buildR5bFallback(
                slabBuf, littleEndian, payloadOffset, endLimit, containerOffsets,
                words, mCount, skipThreshold, wordHeader, scratch);
    }

    private static LcaDeltaRoaringReadIndex tryBuildR6Bitsets(
            ByteBuffer slabBuf,
            boolean littleEndian,
            int payloadOffset,
            int endLimit,
            short[] containerOffsets,
            int words,
            int mCount,
            int maxMixedBitmapPairs,
            short[] wordHeader,
            BuildScratch scratch) {
        int[] wordContainers = scratch.wordMinorityContainers;
        int[] wordLastMin = scratch.wordLastMinority;
        long[] wordLastBits = scratch.wordLastBits;
        Arrays.fill(wordContainers, 0, words, 0);
        Arrays.fill(wordLastMin, 0, words, 0);
        Arrays.fill(wordLastBits, 0, words, 0L);

        long[] containerBits = scratch.containerBits;
        byte[] pairWord = scratch.pairWord;
        short[] pairOrd = scratch.pairOrd;
        long[] pairBits = scratch.pairBits;
        int rawPairs = 0;

        for (int m = 0; m < mCount; m++) {
            int cStart = payloadOffset + (containerOffsets[m] & 0xFFFF);
            int cEnd = (m + 1 < mCount)
                    ? (payloadOffset + (containerOffsets[m + 1] & 0xFFFF))
                    : endLimit;
            if (cEnd > endLimit) {
                cEnd = endLimit;
            }
            Arrays.fill(containerBits, 0, words, 0L);
            long touched = decodeContainerToWordBits(slabBuf, littleEndian, cStart, cEnd, words, containerBits);
            int ord = m + 1;
            while (touched != 0L) {
                int w = Long.numberOfTrailingZeros(touched);
                touched &= (touched - 1L);
                if (w >= words) {
                    break;
                }
                long bits = containerBits[w];
                if (bits == 0L) {
                    continue;
                }
                wordContainers[w]++;
                wordLastMin[w] = ord;
                wordLastBits[w] = bits;
                if (rawPairs >= MAX_RAW_PAIR_BUF) {
                    return null;
                }
                pairWord[rawPairs] = (byte) w;
                pairOrd[rawPairs] = (short) ord;
                pairBits[rawPairs] = bits;
                rawPairs++;
            }
        }

        int mixedPairs = 0;
        for (int w = 0; w < words; w++) {
            int cnt = wordContainers[w];
            if (cnt == 0) {
                wordHeader[w] = -1;
            } else if (cnt == 1 && wordLastBits[w] == -1L && wordLastMin[w] > 0 && wordLastMin[w] <= Short.MAX_VALUE) {
                wordHeader[w] = (short) -(wordLastMin[w] + 1);
            } else {
                if (cnt > 128) {
                    return null;
                }
                mixedPairs += cnt;
            }
        }

        if (mixedPairs == 0) {
            return new LcaDeltaRoaringReadIndex(
                    wordHeader,
                    null, null, null,
                    null, null, null, null, null, null,
                    words,
                    mCount,
                    true);
        }
        if (mixedPairs > maxMixedBitmapPairs) {
            return null;
        }

        int[] writeCursor = scratch.wordWriteCursor;
        int running = 0;
        for (int w = 0; w < words; w++) {
            if (wordHeader[w] == 0) {
                int cnt = wordContainers[w];
                wordHeader[w] = (short) (((cnt - 1) << 8) | running);
                writeCursor[w] = running;
                running += cnt;
            }
        }

        long[] mixedBitmaps = new long[mixedPairs];
        boolean useByteOrd = mCount <= 255;
        byte[] mixedOrdinals8 = useByteOrd ? new byte[mixedPairs] : null;
        short[] mixedOrdinals16 = useByteOrd ? null : new short[mixedPairs];

        for (int i = 0; i < rawPairs; i++) {
            int w = pairWord[i] & 0xFF;
            if (wordHeader[w] < 0) {
                continue;
            }
            int dst = writeCursor[w]++;
            mixedBitmaps[dst] = pairBits[i];
            if (useByteOrd) {
                mixedOrdinals8[dst] = (byte) pairOrd[i];
            } else {
                mixedOrdinals16[dst] = pairOrd[i];
            }
        }

        // Order each mixed subsection's bitmaps by descending popcount so dominant minority state matches first
        for (int w = 0; w < words; w++) {
            int h = wordHeader[w];
            if (h < 0) {
                continue;
            }
            int start = h & 0xFF;
            int end = start + (h >>> 8) + 1;
            if (end - start <= 1) {
                continue;
            }
            for (int i = start + 1; i < end; i++) {
                long kb = mixedBitmaps[i];
                int kPop = Long.bitCount(kb);
                int j = i - 1;
                if (useByteOrd) {
                    byte ko = mixedOrdinals8[i];
                    while (j >= start && Long.bitCount(mixedBitmaps[j]) < kPop) {
                        mixedBitmaps[j + 1] = mixedBitmaps[j];
                        mixedOrdinals8[j + 1] = mixedOrdinals8[j];
                        j--;
                    }
                    mixedBitmaps[j + 1] = kb;
                    mixedOrdinals8[j + 1] = ko;
                } else {
                    short ko = mixedOrdinals16[i];
                    while (j >= start && Long.bitCount(mixedBitmaps[j]) < kPop) {
                        mixedBitmaps[j + 1] = mixedBitmaps[j];
                        mixedOrdinals16[j + 1] = mixedOrdinals16[j];
                        j--;
                    }
                    mixedBitmaps[j + 1] = kb;
                    mixedOrdinals16[j + 1] = ko;
                }
            }
        }

        return new LcaDeltaRoaringReadIndex(
                wordHeader,
                mixedBitmaps,
                mixedOrdinals8,
                mixedOrdinals16,
                null, null, null, null, null, null,
                words,
                mCount,
                true);
    }

    private static LcaDeltaRoaringReadIndex buildR5bFallback(
            ByteBuffer slabBuf,
            boolean littleEndian,
            int payloadOffset,
            int endLimit,
            short[] containerOffsets,
            int words,
            int mCount,
            int skipThreshold,
            short[] wordHeader,
            BuildScratch scratch) {
        short[] wordMask16 = mCount <= 16 ? new short[words] : null;
        int[] wordMask32 = mCount > 16 ? new int[words] : null;
        long[] overflowWordMask = mCount > 32 ? new long[mCount - 32] : null;
        long[] skipWordMask = new long[mCount];
        short[] skipBase = new short[mCount];
        Arrays.fill(skipBase, (short) -1);

        int[] wordMinorityTotal = scratch.wordMinorityTotal;
        int[] wordMinorityContainers = scratch.wordMinorityContainers;
        int[] wordLastMinority = scratch.wordLastMinority;
        int[] perWordCounts = scratch.perWordCounts;
        int[] perWordEntry = scratch.perWordEntry;
        long[] outMask = scratch.outMask;
        Arrays.fill(wordMinorityTotal, 0, words, 0);
        Arrays.fill(wordMinorityContainers, 0, words, 0);
        Arrays.fill(wordLastMinority, 0, words, 0);
        int[] tmpSkips = EMPTY_INTS;
        int totalSkips = 0;

        for (int m = 0; m < mCount; m++) {
            int cStart = payloadOffset + (containerOffsets[m] & 0xFFFF);
            int cEnd = (m + 1 < mCount)
                    ? (payloadOffset + (containerOffsets[m + 1] & 0xFFFF))
                    : endLimit;
            if (cEnd > endLimit) {
                cEnd = endLimit;
            }
            Arrays.fill(perWordCounts, 0, words, 0);
            outMask[0] = 0L;

            boolean hasTable = scanContainerPerWordSkips(
                    slabBuf, littleEndian, cStart, cEnd, skipThreshold,
                    words, outMask, perWordCounts, perWordEntry);
            long wMask = outMask[0];

            if (hasTable && wMask != 0L) {
                int k = Long.bitCount(wMask);
                if (totalSkips + k <= Short.MAX_VALUE) {
                    if (totalSkips + k > tmpSkips.length) {
                        int newLen = Math.max(64, Math.max(tmpSkips.length << 1, totalSkips + k));
                        tmpSkips = Arrays.copyOf(tmpSkips, newLen);
                    }
                    skipWordMask[m] = wMask;
                    skipBase[m] = (short) totalSkips;
                    long wm = wMask;
                    while (wm != 0L) {
                        int w = Long.numberOfTrailingZeros(wm);
                        wm &= (wm - 1L);
                        tmpSkips[totalSkips++] = perWordEntry[w];
                    }
                }
            }

            if (m < 16 && wordMask16 != null) {
                short bit = (short) (1 << m);
                long wm = wMask;
                while (wm != 0L) {
                    int w = Long.numberOfTrailingZeros(wm);
                    wm &= (wm - 1L);
                    if (w < words) {
                        wordMask16[w] |= bit;
                        wordMinorityTotal[w] += perWordCounts[w];
                        wordMinorityContainers[w]++;
                        wordLastMinority[w] = m + 1;
                    }
                }
            } else if (m < 32 && wordMask32 != null) {
                int bit = 1 << m;
                long wm = wMask;
                while (wm != 0L) {
                    int w = Long.numberOfTrailingZeros(wm);
                    wm &= (wm - 1L);
                    if (w < words) {
                        wordMask32[w] |= bit;
                        wordMinorityTotal[w] += perWordCounts[w];
                        wordMinorityContainers[w]++;
                        wordLastMinority[w] = m + 1;
                    }
                }
            } else if (overflowWordMask != null) {
                overflowWordMask[m - 32] = wMask;
                long wm = wMask;
                while (wm != 0L) {
                    int w = Long.numberOfTrailingZeros(wm);
                    wm &= (wm - 1L);
                    if (w < words) {
                        wordMinorityTotal[w] += perWordCounts[w];
                        wordMinorityContainers[w]++;
                        wordLastMinority[w] = m + 1;
                    }
                }
            }
        }

        int[] finalWordSkips = totalSkips == 0 ? EMPTY_INTS : Arrays.copyOf(tmpSkips, totalSkips);
        for (int w = 0; w < words; w++) {
            if (wordMinorityTotal[w] == 0) {
                wordHeader[w] = -1;
            } else if (wordMinorityTotal[w] == 64 && wordMinorityContainers[w] == 1) {
                int ord = wordLastMinority[w];
                if (ord > 0 && ord <= Short.MAX_VALUE) {
                    wordHeader[w] = (short) -(ord + 1);
                }
            }
        }

        return new LcaDeltaRoaringReadIndex(
                wordHeader,
                null, null, null,
                wordMask16,
                wordMask32,
                overflowWordMask,
                skipWordMask,
                skipBase,
                finalWordSkips,
                words,
                mCount,
                false);
    }

    /**
     * Returns {@code true} if this read index resolves 100% of point queries via in-memory
     * {@code R6} per-subsection bitsets without touching the off-heap {@link ByteBuffer}.
     */
    public boolean isInMemoryBitsets() {
        return this.inMemoryBitsets;
    }

    /**
     * O(1) in-memory point query over stapled {@code R6} per-subsection bitset hints with zero
     * {@link ByteBuffer} reads, zero varint decoding, and zero cache state.
     *
     * @param activeIdx active curve voxel index ({@code 0 <= activeIdx < activeWords * 64})
     * @return section-local palette ordinal ({@code 0} = majority or out of range, {@code >= 1} = minority),
     *         or {@code -1} if this high-entropy section fell back to {@code R5b} skip hints and requires
     *         {@link #queryOrdinal(ByteBuffer, int, int, short[], int)}
     */
    public int queryOrdinalInMemory(int activeIdx) {
        if (activeIdx < 0) {
            return 0;
        }
        int w = activeIdx >>> 6;
        if (w >= this.activeWords) {
            return 0;
        }
        int h = this.wordHeader[w];
        if (h < 0) {
            return -(h + 1);
        }
        long[] bitmaps = this.mixedBitmaps;
        if (bitmaps == null) {
            return -1;
        }
        long bitMask = 1L << (activeIdx & 63);
        int start = h & 0xFF;
        int end = start + (h >>> 8) + 1;
        for (int i = start; i < end; i++) {
            if ((bitmaps[i] & bitMask) != 0L) {
                byte[] ords8 = this.mixedOrdinals8;
                return ords8 != null ? (ords8[i] & 0xFF) : (this.mixedOrdinals16[i] & 0xFFFF);
            }
        }
        return 0;
    }

    /**
     * Queries the section-local palette ordinal ({@code 0} = majority, {@code 1..mCount} = minority)
     * for an active curve index directly against {@code slabBuf} with zero heap copies.
     *
     * @param slabBuf          off-heap or heap {@link ByteBuffer} backing the section payload
     * @param payloadOffset    start byte offset of the Mode A block payload within {@code slabBuf}
     * @param payloadLength    byte length of the Mode A block payload
     * @param containerOffsets unsigned 16-bit container start offsets relative to {@code payloadOffset}
     * @param activeIdx        active curve voxel index ({@code 0 <= activeIdx < activeWords * 64})
     * @return section-local palette ordinal ({@code 0} if majority or out of range)
     */
    public int queryOrdinal(
            ByteBuffer slabBuf,
            int payloadOffset,
            int payloadLength,
            short[] containerOffsets,
            int activeIdx) {
        int fast = queryOrdinalInMemory(activeIdx);
        if (fast >= 0) {
            return fast;
        }
        int w = activeIdx >>> 6;

        boolean littleEndian = slabBuf.order() == ByteOrder.LITTLE_ENDIAN;
        int endLimit = payloadOffset + payloadLength;
        int mCount = this.minorityCount;
        int mask = (this.wordMask16 != null) ? (this.wordMask16[w] & 0xFFFF) : this.wordMask32[w];
        long belowW = (1L << w) - 1L;

        while (mask != 0) {
            int m = Integer.numberOfTrailingZeros(mask);
            mask &= (mask - 1);
            int cStart = payloadOffset + (containerOffsets[m] & 0xFFFF);
            int cEnd = (m + 1 < mCount)
                    ? (payloadOffset + (containerOffsets[m + 1] & 0xFFFF))
                    : endLimit;
            if (cEnd > endLimit) {
                cEnd = endLimit;
            }
            int base = this.skipBase[m];
            if (base >= 0) {
                int idx = base + Long.bitCount(this.skipWordMask[m] & belowW);
                if (containerContainsFromEntry(slabBuf, cStart, cEnd, activeIdx, this.wordSkips[idx])) {
                    return m + 1;
                }
            } else if (containerContainsPlain(slabBuf, littleEndian, cStart, cEnd, activeIdx)) {
                return m + 1;
            }
        }

        if (this.overflowWordMask != null) {
            long wBit = 1L << w;
            for (int m = 32; m < mCount; m++) {
                if ((this.overflowWordMask[m - 32] & wBit) == 0L) {
                    continue;
                }
                int cStart = payloadOffset + (containerOffsets[m] & 0xFFFF);
                int cEnd = (m + 1 < mCount)
                        ? (payloadOffset + (containerOffsets[m + 1] & 0xFFFF))
                        : endLimit;
                if (cEnd > endLimit) {
                    cEnd = endLimit;
                }
                int base = this.skipBase[m];
                if (base >= 0) {
                    int idx = base + Long.bitCount(this.skipWordMask[m] & belowW);
                    if (containerContainsFromEntry(slabBuf, cStart, cEnd, activeIdx, this.wordSkips[idx])) {
                        return m + 1;
                    }
                } else if (containerContainsPlain(slabBuf, littleEndian, cStart, cEnd, activeIdx)) {
                    return m + 1;
                }
            }
        }
        return 0;
    }

    /**
     * Single-pass decode of a 64-voxel active word into {@code out64[0..63]} using runtime state IDs
     * from {@code paletteRuntimeIds}, reading directly from {@code slabBuf}.
     *
     * @param slabBuf           off-heap or heap {@link ByteBuffer} backing the section payload
     * @param payloadOffset     start byte offset of the Mode A block payload within {@code slabBuf}
     * @param payloadLength     byte length of the Mode A block payload
     * @param containerOffsets  unsigned 16-bit container start offsets relative to {@code payloadOffset}
     * @param wordIdx           active 64-voxel word index ({@code 0 <= wordIdx < activeWords})
     * @param paletteRuntimeIds section palette runtime state IDs ({@code paletteRuntimeIds[0]} = majority)
     * @param out64             destination array of length {@code >= 64}
     */
    public void decodeActiveWord64(
            ByteBuffer slabBuf,
            int payloadOffset,
            int payloadLength,
            short[] containerOffsets,
            int wordIdx,
            int[] paletteRuntimeIds,
            int[] out64) {
        if (wordIdx < 0 || wordIdx >= this.activeWords) {
            Arrays.fill(out64, 0, 64, paletteRuntimeIds[0]);
            return;
        }
        int h = this.wordHeader[wordIdx];
        if (h < 0) {
            Arrays.fill(out64, 0, 64, paletteRuntimeIds[-(h + 1)]);
            return;
        }

        Arrays.fill(out64, 0, 64, paletteRuntimeIds[0]);
        long[] bitmaps = this.mixedBitmaps;
        if (bitmaps != null) {
            int start = h & 0xFF;
            int end = start + (h >>> 8) + 1;
            byte[] ords8 = this.mixedOrdinals8;
            short[] ords16 = this.mixedOrdinals16;
            for (int i = start; i < end; i++) {
                long bits = bitmaps[i];
                int ord = ords8 != null ? (ords8[i] & 0xFF) : (ords16[i] & 0xFFFF);
                int stateId = paletteRuntimeIds[ord];
                while (bits != 0L) {
                    int bit = Long.numberOfTrailingZeros(bits);
                    bits &= (bits - 1L);
                    out64[bit] = stateId;
                }
            }
            return;
        }
        boolean littleEndian = slabBuf.order() == ByteOrder.LITTLE_ENDIAN;
        int wordLo = wordIdx << 6;
        int wordHi = wordLo + 64;
        int endLimit = payloadOffset + payloadLength;
        int mCount = this.minorityCount;
        int mask = (this.wordMask16 != null) ? (this.wordMask16[wordIdx] & 0xFFFF) : this.wordMask32[wordIdx];
        long belowW = (1L << wordIdx) - 1L;

        while (mask != 0) {
            int m = Integer.numberOfTrailingZeros(mask);
            mask &= (mask - 1);
            int stateId = paletteRuntimeIds[m + 1];
            int cStart = payloadOffset + (containerOffsets[m] & 0xFFFF);
            int cEnd = (m + 1 < mCount)
                    ? (payloadOffset + (containerOffsets[m + 1] & 0xFFFF))
                    : endLimit;
            if (cEnd > endLimit) {
                cEnd = endLimit;
            }
            int base = this.skipBase[m];
            int entry = (base >= 0)
                    ? this.wordSkips[base + Long.bitCount(this.skipWordMask[m] & belowW)]
                    : Integer.MIN_VALUE;
            decodeContainerIntoWord64(slabBuf, littleEndian, cStart, cEnd, wordLo, wordHi, entry, out64, stateId);
        }

        if (this.overflowWordMask != null) {
            long wBit = 1L << wordIdx;
            for (int m = 32; m < mCount; m++) {
                if ((this.overflowWordMask[m - 32] & wBit) == 0L) {
                    continue;
                }
                int stateId = paletteRuntimeIds[m + 1];
                int cStart = payloadOffset + (containerOffsets[m] & 0xFFFF);
                int cEnd = (m + 1 < mCount)
                        ? (payloadOffset + (containerOffsets[m + 1] & 0xFFFF))
                        : endLimit;
                if (cEnd > endLimit) {
                    cEnd = endLimit;
                }
                int base = this.skipBase[m];
                int entry = (base >= 0)
                        ? this.wordSkips[base + Long.bitCount(this.skipWordMask[m] & belowW)]
                        : Integer.MIN_VALUE;
                decodeContainerIntoWord64(slabBuf, littleEndian, cStart, cEnd, wordLo, wordHi, entry, out64, stateId);
            }
        }
    }

    /**
     * Single-pass decode of a 64-voxel active word into {@code out64[outOffset .. outOffset + 63]}
     * storing raw palette ordinals ({@code 0..255}) directly from {@code slabBuf} with zero heap
     * allocation. Intended for compact per-thread {@code 4x4x4} word caches on sections whose
     * palette fits in an unsigned byte ({@code paletteSize <= 255}).
     */
    public void decodeActiveWord64Ordinals(
            ByteBuffer slabBuf,
            int payloadOffset,
            int payloadLength,
            short[] containerOffsets,
            int wordIdx,
            byte[] out64,
            int outOffset) {
        if (wordIdx < 0 || wordIdx >= this.activeWords) {
            Arrays.fill(out64, outOffset, outOffset + 64, (byte) 0);
            return;
        }
        int h = this.wordHeader[wordIdx];
        if (h < 0) {
            Arrays.fill(out64, outOffset, outOffset + 64, (byte) -(h + 1));
            return;
        }

        Arrays.fill(out64, outOffset, outOffset + 64, (byte) 0);
        long[] bitmaps = this.mixedBitmaps;
        if (bitmaps != null) {
            int start = h & 0xFF;
            int end = start + (h >>> 8) + 1;
            byte[] ords8 = this.mixedOrdinals8;
            short[] ords16 = this.mixedOrdinals16;
            for (int i = start; i < end; i++) {
                long bits = bitmaps[i];
                byte ord = ords8 != null ? ords8[i] : (byte) (ords16[i] & 0xFF);
                while (bits != 0L) {
                    int bit = Long.numberOfTrailingZeros(bits);
                    bits &= (bits - 1L);
                    out64[outOffset + bit] = ord;
                }
            }
            return;
        }
        boolean littleEndian = slabBuf.order() == ByteOrder.LITTLE_ENDIAN;
        int wordLo = wordIdx << 6;
        int wordHi = wordLo + 64;
        int endLimit = payloadOffset + payloadLength;
        int mCount = this.minorityCount;
        int mask = (this.wordMask16 != null) ? (this.wordMask16[wordIdx] & 0xFFFF) : this.wordMask32[wordIdx];
        long belowW = (1L << wordIdx) - 1L;

        while (mask != 0) {
            int m = Integer.numberOfTrailingZeros(mask);
            mask &= (mask - 1);
            byte ord = (byte) (m + 1);
            int cStart = payloadOffset + (containerOffsets[m] & 0xFFFF);
            int cEnd = (m + 1 < mCount)
                    ? (payloadOffset + (containerOffsets[m + 1] & 0xFFFF))
                    : endLimit;
            if (cEnd > endLimit) {
                cEnd = endLimit;
            }
            int base = this.skipBase[m];
            int entry = (base >= 0)
                    ? this.wordSkips[base + Long.bitCount(this.skipWordMask[m] & belowW)]
                    : Integer.MIN_VALUE;
            decodeContainerIntoWord64Bytes(slabBuf, littleEndian, cStart, cEnd, wordLo, wordHi, entry, out64, outOffset, ord);
        }

        if (this.overflowWordMask != null) {
            long wBit = 1L << wordIdx;
            int maxM = Math.min(mCount, 255);
            for (int m = 32; m < maxM; m++) {
                if ((this.overflowWordMask[m - 32] & wBit) == 0L) {
                    continue;
                }
                byte ord = (byte) (m + 1);
                int cStart = payloadOffset + (containerOffsets[m] & 0xFFFF);
                int cEnd = (m + 1 < mCount)
                        ? (payloadOffset + (containerOffsets[m + 1] & 0xFFFF))
                        : endLimit;
                if (cEnd > endLimit) {
                    cEnd = endLimit;
                }
                int base = this.skipBase[m];
                int entry = (base >= 0)
                        ? this.wordSkips[base + Long.bitCount(this.skipWordMask[m] & belowW)]
                        : Integer.MIN_VALUE;
                decodeContainerIntoWord64Bytes(slabBuf, littleEndian, cStart, cEnd, wordLo, wordHi, entry, out64, outOffset, ord);
            }
        }
    }

    /**
     * Returns an estimated heap footprint in bytes for this read index instance and its backing arrays.
     */
    public int estimatedHeapBytes() {
        int bytes = 56 + 16 + (this.wordHeader.length << 1);
        if (this.inMemoryBitsets) {
            if (this.mixedBitmaps != null) {
                bytes += 16 + (this.mixedBitmaps.length << 3);
            }
            if (this.mixedOrdinals8 != null) {
                bytes += 16 + this.mixedOrdinals8.length;
            }
            if (this.mixedOrdinals16 != null) {
                bytes += 16 + (this.mixedOrdinals16.length << 1);
            }
            return bytes;
        }
        bytes += (this.wordMask16 != null ? 16 + (this.wordMask16.length << 1) : 16 + (this.wordMask32.length << 2))
                + (this.overflowWordMask == null ? 0 : 16 + (this.overflowWordMask.length << 3))
                + (this.skipWordMask.length == 0 ? 0 : 16 + (this.skipWordMask.length << 3))
                + (this.skipBase.length == 0 ? 0 : 16 + (this.skipBase.length << 1))
                + (this.wordSkips.length == 0 ? 0 : 16 + (this.wordSkips.length << 2));
        return bytes;
    }

    /**
     * Returns the number of active 64-voxel words covered by this index.
     */
    public int activeWords() {
        return this.activeWords;
    }

    private static long readLongBE(ByteBuffer buf, boolean littleEndian, int pos) {
        long v = buf.getLong(pos);
        return littleEndian ? Long.reverseBytes(v) : v;
    }

    private static long fillBitRange(long[] wordBits, int start, int end, int words) {
        int maxVoxels = words << 6;
        int s = Math.max(0, start);
        int e = Math.min(maxVoxels, end);
        if (s >= e) {
            return 0L;
        }
        int w0 = s >>> 6;
        int w1 = (e - 1) >>> 6;
        int b0 = s & 63;
        int b1 = (e - 1) & 63;
        if (w0 == w1) {
            int len = b1 - b0 + 1;
            long m = (len == 64) ? -1L : (((1L << len) - 1L) << b0);
            wordBits[w0] |= m;
            return 1L << w0;
        }
        long touched = 0L;
        wordBits[w0] |= (-1L << b0);
        touched |= (1L << w0);
        for (int w = w0 + 1; w < w1; w++) {
            wordBits[w] = -1L;
            touched |= (1L << w);
        }
        long endMask = (b1 == 63) ? -1L : ((1L << (b1 + 1)) - 1L);
        wordBits[w1] |= endMask;
        touched |= (1L << w1);
        return touched;
    }

    private static long decodeContainerToWordBits(
            ByteBuffer buf,
            boolean littleEndian,
            int pos,
            int limit,
            int words,
            long[] wordBits) {
        if (pos + 2 > limit) {
            return 0L;
        }
        int hdr = ((buf.get(pos) & 0xFF) << 8) | (buf.get(pos + 1) & 0xFF);
        pos += 2;
        int tag = (hdr >>> 14) & 3;
        int countOrIdx = hdr & 0x3FFF;

        if (tag == LcaSectionCodec.TAG_SINGLETON) {
            int subTag = (countOrIdx >>> 12) & 3;
            int idx12 = countOrIdx & 0x0FFF;
            if (subTag == 0) {
                if (idx12 < (words << 6)) {
                    int w = idx12 >>> 6;
                    wordBits[w] |= (1L << (idx12 & 63));
                    return 1L << w;
                }
                return 0L;
            }
            if (subTag == 1) {
                if (pos >= limit) {
                    return 0L;
                }
                int runLen = (buf.get(pos) & 0xFF) + 2;
                return fillBitRange(wordBits, idx12, idx12 + runLen, words);
            }
            if (subTag == 2) {
                if (pos + 2 > limit) {
                    return 0L;
                }
                int runLen = (((buf.get(pos) & 0xFF) << 8) | (buf.get(pos + 1) & 0xFF)) + 2;
                return fillBitRange(wordBits, idx12, idx12 + runLen, words);
            }
            if (pos + 2 > limit) {
                return 0L;
            }
            int lens = buf.get(pos++) & 0xFF;
            int runLen0 = (lens >>> 4) + 1;
            int runLen1 = (lens & 0x0F) + 1;
            long mask = fillBitRange(wordBits, idx12, idx12 + runLen0, words);
            int adjGap = buf.get(pos++) & 0xFF;
            if (adjGap >= 240) {
                if (pos >= limit) {
                    return mask;
                }
                adjGap = ((adjGap & 0x0F) << 8) | (buf.get(pos) & 0xFF);
            }
            int start1 = idx12 + runLen0 + 1 + adjGap;
            return mask | fillBitRange(wordBits, start1, start1 + runLen1, words);
        }

        if (tag == LcaSectionCodec.TAG_BITMAP) {
            long mask = 0L;
            if (countOrIdx == 512 || (countOrIdx & 0x1000) != 0) {
                int byteLen = (countOrIdx == 512) ? 512 : (countOrIdx & 0x0FFF);
                int bmpWords = Math.min(words, byteLen >>> 3);
                for (int w = 0; w < bmpWords && pos + (w << 3) + 8 <= limit; w++) {
                    long bits = readLongBE(buf, littleEndian, pos + (w << 3));
                    if (bits != 0L) {
                        wordBits[w] |= bits;
                        mask |= (1L << w);
                    }
                }
                return mask;
            }
            if (pos + 8 > limit) {
                return 0L;
            }
            long wm = readLongBE(buf, littleEndian, pos);
            int wOff = pos + 8;
            long m2 = wm;
            while (m2 != 0L && wOff + 8 <= limit) {
                int w = Long.numberOfTrailingZeros(m2);
                m2 &= (m2 - 1L);
                long bits = readLongBE(buf, littleEndian, wOff);
                wOff += 8;
                if (w < words && bits != 0L) {
                    wordBits[w] |= bits;
                    mask |= (1L << w);
                }
            }
            return mask;
        }

        long mask = 0L;
        if (tag == LcaSectionCodec.TAG_DELTA_ARRAY) {
            int count = countOrIdx;
            int cursor = 0;
            int maxVoxels = words << 6;
            for (int r = 0; r < count && pos < limit; r++) {
                int adjGap = buf.get(pos++) & 0xFF;
                if (adjGap >= 240) {
                    if (pos >= limit) {
                        break;
                    }
                    adjGap = ((adjGap & 0x0F) << 8) | (buf.get(pos++) & 0xFF);
                }
                cursor += (r == 0) ? adjGap : (adjGap + 1);
                if (cursor >= 0 && cursor < maxVoxels) {
                    int w = cursor >>> 6;
                    wordBits[w] |= (1L << (cursor & 63));
                    mask |= (1L << w);
                }
                cursor++;
            }
            return mask;
        }

        // TAG_DELTA_RUN
        int runCount = countOrIdx & 0x0FFF;
        int subMode = (countOrIdx >>> 12) & 3;
        int lBits = 4 - subMode;
        int gMax = (1 << (4 + subMode)) - 1;
        int lMax = (1 << lBits) - 1;
        int cursor = 0;
        for (int r = 0; r < runCount && pos < limit; r++) {
            int tok = buf.get(pos++) & 0xFF;
            int adjGap = (tok >>> lBits) & gMax;
            int lenM1 = tok & lMax;
            if (adjGap == gMax) {
                if (pos >= limit) {
                    break;
                }
                int b0 = buf.get(pos++) & 0xFF;
                if (b0 < 240) {
                    adjGap += b0;
                } else {
                    if (pos >= limit) {
                        break;
                    }
                    adjGap += ((b0 & 0x0F) << 8) | (buf.get(pos++) & 0xFF);
                }
            }
            if (lenM1 == lMax) {
                if (pos < limit && buf.get(pos) >= 0) {
                    lenM1 += buf.get(pos++);
                } else {
                    int val = 0;
                    int shift = 0;
                    while (pos < limit) {
                        int b = buf.get(pos++) & 0xFF;
                        val |= (b & 0x7F) << shift;
                        if ((b & 0x80) == 0) {
                            break;
                        }
                        shift += 7;
                    }
                    lenM1 += val;
                }
            }
            cursor += (r == 0) ? adjGap : (adjGap + 1);
            int runEnd = cursor + lenM1 + 1;
            mask |= fillBitRange(wordBits, cursor, runEnd, words);
            cursor = runEnd;
        }
        return mask;
    }

    private static long markRunRange(int start, int end, int words, int[] perWordCounts) {
        int maxVoxels = words << 6;
        int clampedStart = Math.max(0, start);
        int clampedEnd = Math.min(maxVoxels, end);
        if (clampedStart >= clampedEnd) {
            return 0L;
        }
        long mask = 0L;
        int w0 = clampedStart >>> 6;
        int w1 = (clampedEnd - 1) >>> 6;
        for (int w = w0; w <= w1; w++) {
            mask |= (1L << w);
            int lo = Math.max(clampedStart, w << 6);
            int hi = Math.min(clampedEnd, (w + 1) << 6);
            perWordCounts[w] += (hi - lo);
        }
        return mask;
    }

    private static boolean scanContainerPerWordSkips(
            ByteBuffer buf,
            boolean littleEndian,
            int pos,
            int limit,
            int minRunsForSkip,
            int words,
            long[] outMask,
            int[] perWordCounts,
            int[] perWordEntry) {
        if (pos + 2 > limit) {
            outMask[0] = 0L;
            return false;
        }
        int hdr = ((buf.get(pos) & 0xFF) << 8) | (buf.get(pos + 1) & 0xFF);
        int bodyStart = pos + 2;
        pos = bodyStart;
        int tag = (hdr >>> 14) & 3;
        int countOrIdx = hdr & 0x3FFF;

        if (tag == LcaSectionCodec.TAG_SINGLETON) {
            outMask[0] = scanSingletonMaskAndCounts(buf, pos, limit, countOrIdx, words, perWordCounts);
            return false;
        }
        if (tag == LcaSectionCodec.TAG_BITMAP) {
            outMask[0] = scanBitmapMaskAndCounts(buf, littleEndian, pos, limit, countOrIdx, words, perWordCounts);
            return false;
        }

        int runCount = (tag == LcaSectionCodec.TAG_DELTA_ARRAY) ? countOrIdx : (countOrIdx & 0x0FFF);
        boolean buildSkips = runCount >= minRunsForSkip;
        if (buildSkips) {
            Arrays.fill(perWordEntry, 0, words, -1);
        }

        long mask = 0L;
        boolean skipOverflow = false;
        if (tag == LcaSectionCodec.TAG_DELTA_ARRAY) {
            int cursor = 0;
            for (int r = 0; r < runCount && pos < limit; r++) {
                int runStartPos = pos;
                int prevCursor = cursor;
                int adjGap = buf.get(pos++) & 0xFF;
                if (adjGap >= 240) {
                    if (pos >= limit) {
                        break;
                    }
                    adjGap = ((adjGap & 0x0F) << 8) | (buf.get(pos++) & 0xFF);
                }
                cursor += (r == 0) ? adjGap : (adjGap + 1);
                int w = cursor >>> 6;
                if (w >= 0 && w < words) {
                    if (buildSkips && !skipOverflow && ((mask >>> w) & 1L) == 0L) {
                        int relOff = runStartPos - bodyStart;
                        if (relOff > 0xFFFF || prevCursor > 0x7FFF) {
                            skipOverflow = true;
                        } else {
                            perWordEntry[w] = ((r == 0 ? 1 : 0) << 31) | (prevCursor << 16) | relOff;
                        }
                    }
                    mask |= (1L << w);
                    perWordCounts[w]++;
                }
                cursor++;
            }
        } else {
            int subMode = (countOrIdx >>> 12) & 3;
            int lBits = 4 - subMode;
            int gMax = (1 << (4 + subMode)) - 1;
            int lMax = (1 << lBits) - 1;
            int cursor = 0;
            for (int r = 0; r < runCount && pos < limit; r++) {
                int runStartPos = pos;
                int prevCursor = cursor;
                int tok = buf.get(pos++) & 0xFF;
                int adjGap = (tok >>> lBits) & gMax;
                int lenM1 = tok & lMax;
                if (adjGap == gMax) {
                    if (pos >= limit) {
                        break;
                    }
                    int b0 = buf.get(pos++) & 0xFF;
                    if (b0 < 240) {
                        adjGap += b0;
                    } else {
                        if (pos >= limit) {
                            break;
                        }
                        adjGap += ((b0 & 0x0F) << 8) | (buf.get(pos++) & 0xFF);
                    }
                }
                if (lenM1 == lMax) {
                    if (pos < limit && buf.get(pos) >= 0) {
                        lenM1 += buf.get(pos++);
                    } else {
                        int val = 0;
                        int shift = 0;
                        while (pos < limit) {
                            int b = buf.get(pos++) & 0xFF;
                            val |= (b & 0x7F) << shift;
                            if ((b & 0x80) == 0) {
                                break;
                            }
                            shift += 7;
                        }
                        lenM1 += val;
                    }
                }
                cursor += (r == 0) ? adjGap : (adjGap + 1);
                int runEnd = cursor + lenM1 + 1;
                int relOff = runStartPos - bodyStart;
                int entry = 0;
                if (buildSkips && !skipOverflow) {
                    if (relOff > 0xFFFF || prevCursor > 0x7FFF) {
                        skipOverflow = true;
                    } else {
                        entry = ((r == 0 ? 1 : 0) << 31) | (prevCursor << 16) | relOff;
                    }
                }
                int w0 = Math.max(0, cursor >>> 6);
                int w1 = Math.min(words - 1, (runEnd - 1) >>> 6);
                for (int w = w0; w <= w1; w++) {
                    if (buildSkips && !skipOverflow && ((mask >>> w) & 1L) == 0L) {
                        perWordEntry[w] = entry;
                    }
                    mask |= (1L << w);
                    int lo = Math.max(cursor, w << 6);
                    int hi = Math.min(runEnd, (w + 1) << 6);
                    perWordCounts[w] += (hi - lo);
                }
                cursor = runEnd;
            }
        }
        outMask[0] = mask;
        return buildSkips && !skipOverflow;
    }

    private static long scanSingletonMaskAndCounts(
            ByteBuffer buf, int pos, int limit, int countOrIdx, int words, int[] perWordCounts) {
        int subTag = (countOrIdx >>> 12) & 3;
        int idx12 = countOrIdx & 0x0FFF;
        if (subTag == 0) {
            return markRunRange(idx12, idx12 + 1, words, perWordCounts);
        }
        if (subTag == 1) {
            if (pos >= limit) {
                return 0L;
            }
            int runLen = (buf.get(pos) & 0xFF) + 2;
            return markRunRange(idx12, idx12 + runLen, words, perWordCounts);
        }
        if (subTag == 2) {
            if (pos + 2 > limit) {
                return 0L;
            }
            int runLen = (((buf.get(pos) & 0xFF) << 8) | (buf.get(pos + 1) & 0xFF)) + 2;
            return markRunRange(idx12, idx12 + runLen, words, perWordCounts);
        }
        if (pos + 2 > limit) {
            return 0L;
        }
        int lens = buf.get(pos++) & 0xFF;
        int runLen0 = (lens >>> 4) + 1;
        int runLen1 = (lens & 0x0F) + 1;
        long mask = markRunRange(idx12, idx12 + runLen0, words, perWordCounts);
        int adjGap = buf.get(pos++) & 0xFF;
        if (adjGap >= 240) {
            if (pos >= limit) {
                return mask;
            }
            adjGap = ((adjGap & 0x0F) << 8) | (buf.get(pos) & 0xFF);
        }
        int start1 = idx12 + runLen0 + 1 + adjGap;
        return mask | markRunRange(start1, start1 + runLen1, words, perWordCounts);
    }

    private static long scanBitmapMaskAndCounts(
            ByteBuffer buf, boolean littleEndian, int pos, int limit, int countOrIdx, int words, int[] perWordCounts) {
        long mask = 0L;
        if (countOrIdx == 512 || (countOrIdx & 0x1000) != 0) {
            int byteLen = (countOrIdx == 512) ? 512 : (countOrIdx & 0x0FFF);
            int bmpWords = Math.min(words, byteLen >>> 3);
            for (int w = 0; w < bmpWords && pos + (w << 3) + 8 <= limit; w++) {
                long bits = readLongBE(buf, littleEndian, pos + (w << 3));
                if (bits != 0L) {
                    mask |= (1L << w);
                    perWordCounts[w] += Long.bitCount(bits);
                }
            }
            return mask;
        }
        if (pos + 8 > limit) {
            return 0L;
        }
        long wm = readLongBE(buf, littleEndian, pos);
        int wOff = pos + 8;
        long m2 = wm;
        while (m2 != 0L && wOff + 8 <= limit) {
            int w = Long.numberOfTrailingZeros(m2);
            m2 &= (m2 - 1L);
            long bits = readLongBE(buf, littleEndian, wOff);
            wOff += 8;
            if (w < words && bits != 0L) {
                mask |= (1L << w);
                perWordCounts[w] += Long.bitCount(bits);
            }
        }
        return mask;
    }

    private static boolean containerContainsFromEntry(
            ByteBuffer buf, int pos, int limit, int target, int entry) {
        if (pos + 2 > limit) {
            return false;
        }
        int hdr = ((buf.get(pos) & 0xFF) << 8) | (buf.get(pos + 1) & 0xFF);
        int bodyStart = pos + 2;
        int tag = (hdr >>> 14) & 3;
        int countOrIdx = hdr & 0x3FFF;
        boolean isFirst = entry < 0;
        int startCursor = (entry >>> 16) & 0x7FFF;
        int startPos = bodyStart + (entry & 0xFFFF);
        if (tag == LcaSectionCodec.TAG_DELTA_ARRAY) {
            return deltaArrayContainsFrom(buf, startPos, limit, countOrIdx, startCursor, isFirst, target);
        }
        return deltaRunContainsFrom(
                buf, startPos, limit, (countOrIdx >>> 12) & 3, countOrIdx & 0x0FFF, startCursor, isFirst, target);
    }

    private static boolean containerContainsPlain(
            ByteBuffer buf, boolean littleEndian, int pos, int limit, int target) {
        if (pos + 2 > limit) {
            return false;
        }
        int hdr = ((buf.get(pos) & 0xFF) << 8) | (buf.get(pos + 1) & 0xFF);
        pos += 2;
        int tag = (hdr >>> 14) & 3;
        int countOrIdx = hdr & 0x3FFF;
        return switch (tag) {
            case LcaSectionCodec.TAG_SINGLETON -> singletonContains(buf, pos, limit, countOrIdx, target);
            case LcaSectionCodec.TAG_BITMAP -> bitmapContains(buf, littleEndian, pos, limit, countOrIdx, target);
            case LcaSectionCodec.TAG_DELTA_ARRAY ->
                    deltaArrayContainsFrom(buf, pos, limit, countOrIdx, 0, true, target);
            default -> deltaRunContainsFrom(
                    buf, pos, limit, (countOrIdx >>> 12) & 3, countOrIdx & 0x0FFF, 0, true, target);
        };
    }

    private static boolean singletonContains(ByteBuffer buf, int pos, int limit, int countOrIdx, int target) {
        int subTag = (countOrIdx >>> 12) & 3;
        int idx12 = countOrIdx & 0x0FFF;
        if (subTag == 0) {
            return idx12 == target;
        }
        if (subTag == 1) {
            if (pos >= limit) {
                return false;
            }
            int runLen = (buf.get(pos) & 0xFF) + 2;
            return target >= idx12 && target < idx12 + runLen;
        }
        if (subTag == 2) {
            if (pos + 2 > limit) {
                return false;
            }
            int runLen = (((buf.get(pos) & 0xFF) << 8) | (buf.get(pos + 1) & 0xFF)) + 2;
            return target >= idx12 && target < idx12 + runLen;
        }
        if (pos + 2 > limit) {
            return false;
        }
        int lens = buf.get(pos++) & 0xFF;
        int runLen0 = (lens >>> 4) + 1;
        int runLen1 = (lens & 0x0F) + 1;
        if (target >= idx12 && target < idx12 + runLen0) {
            return true;
        }
        int adjGap = buf.get(pos++) & 0xFF;
        if (adjGap >= 240) {
            if (pos >= limit) {
                return false;
            }
            adjGap = ((adjGap & 0x0F) << 8) | (buf.get(pos) & 0xFF);
        }
        int start1 = idx12 + runLen0 + 1 + adjGap;
        return target >= start1 && target < start1 + runLen1;
    }

    private static boolean bitmapContains(
            ByteBuffer buf, boolean littleEndian, int pos, int limit, int countOrIdx, int target) {
        int w = target >>> 6;
        int bit = target & 63;
        if (countOrIdx == 512 || (countOrIdx & 0x1000) != 0) {
            int byteLen = (countOrIdx == 512) ? 512 : (countOrIdx & 0x0FFF);
            int wordOff = w << 3;
            if (wordOff + 8 > byteLen || pos + wordOff + 8 > limit) {
                return false;
            }
            return ((readLongBE(buf, littleEndian, pos + wordOff) >>> bit) & 1L) != 0L;
        }
        if (pos + 8 > limit) {
            return false;
        }
        long wordMask64 = readLongBE(buf, littleEndian, pos);
        if (((wordMask64 >>> w) & 1L) == 0L) {
            return false;
        }
        int wordIdx = Long.bitCount(wordMask64 & ((1L << w) - 1L));
        int wordOff = pos + 8 + (wordIdx << 3);
        if (wordOff + 8 > limit) {
            return false;
        }
        return ((readLongBE(buf, littleEndian, wordOff) >>> bit) & 1L) != 0L;
    }

    private static boolean deltaArrayContainsFrom(
            ByteBuffer buf, int pos, int limit, int remaining, int startCursor, boolean isFirst, int target) {
        int cursor = startCursor;
        for (int r = 0; r < remaining && pos < limit; r++) {
            int adjGap = buf.get(pos++) & 0xFF;
            if (adjGap >= 240) {
                if (pos >= limit) {
                    return false;
                }
                adjGap = ((adjGap & 0x0F) << 8) | (buf.get(pos++) & 0xFF);
            }
            cursor += (isFirst && r == 0) ? adjGap : (adjGap + 1);
            if (cursor == target) {
                return true;
            }
            if (cursor > target) {
                return false;
            }
            cursor++;
        }
        return false;
    }

    private static boolean deltaRunContainsFrom(
            ByteBuffer buf,
            int pos,
            int limit,
            int subMode,
            int remaining,
            int startCursor,
            boolean isFirst,
            int target) {
        int lBits = 4 - subMode;
        int gMax = (1 << (4 + subMode)) - 1;
        int lMax = (1 << lBits) - 1;
        int cursor = startCursor;
        for (int r = 0; r < remaining && pos < limit; r++) {
            int tok = buf.get(pos++) & 0xFF;
            int adjGap = (tok >>> lBits) & gMax;
            int lenM1 = tok & lMax;
            if (adjGap == gMax) {
                if (pos >= limit) {
                    return false;
                }
                int b0 = buf.get(pos++) & 0xFF;
                if (b0 < 240) {
                    adjGap += b0;
                } else {
                    if (pos >= limit) {
                        return false;
                    }
                    adjGap += ((b0 & 0x0F) << 8) | (buf.get(pos++) & 0xFF);
                }
            }
            if (lenM1 == lMax) {
                if (pos < limit && buf.get(pos) >= 0) {
                    lenM1 += buf.get(pos++);
                } else {
                    int val = 0;
                    int shift = 0;
                    while (pos < limit) {
                        int b = buf.get(pos++) & 0xFF;
                        val |= (b & 0x7F) << shift;
                        if ((b & 0x80) == 0) {
                            break;
                        }
                        shift += 7;
                    }
                    lenM1 += val;
                }
            }
            cursor += (isFirst && r == 0) ? adjGap : (adjGap + 1);
            int runEnd = cursor + lenM1 + 1;
            if (target < cursor) {
                return false;
            }
            if (target < runEnd) {
                return true;
            }
            cursor = runEnd;
        }
        return false;
    }

    private static void decodeContainerIntoWord64(
            ByteBuffer buf,
            boolean littleEndian,
            int pos,
            int limit,
            int wordLo,
            int wordHi,
            int entry,
            int[] out64,
            int stateId) {
        if (pos + 2 > limit) {
            return;
        }
        int hdr = ((buf.get(pos) & 0xFF) << 8) | (buf.get(pos + 1) & 0xFF);
        int bodyStart = pos + 2;
        int tag = (hdr >>> 14) & 3;
        int countOrIdx = hdr & 0x3FFF;
        if (tag == LcaSectionCodec.TAG_BITMAP) {
            int w = wordLo >>> 6;
            long bits = 0L;
            if (countOrIdx == 512 || (countOrIdx & 0x1000) != 0) {
                int byteLen = (countOrIdx == 512) ? 512 : (countOrIdx & 0x0FFF);
                int wordOff = w << 3;
                if (wordOff + 8 <= byteLen && bodyStart + wordOff + 8 <= limit) {
                    bits = readLongBE(buf, littleEndian, bodyStart + wordOff);
                }
            } else if (bodyStart + 8 <= limit) {
                long wm = readLongBE(buf, littleEndian, bodyStart);
                if (((wm >>> w) & 1L) != 0L) {
                    int idx = Long.bitCount(wm & ((1L << w) - 1L));
                    int off = bodyStart + 8 + (idx << 3);
                    if (off + 8 <= limit) {
                        bits = readLongBE(buf, littleEndian, off);
                    }
                }
            }
            while (bits != 0L) {
                int b = Long.numberOfTrailingZeros(bits);
                bits &= (bits - 1L);
                out64[b] = stateId;
            }
            return;
        }
        if (tag == LcaSectionCodec.TAG_SINGLETON) {
            for (int i = 0; i < 64; i++) {
                if (singletonContains(buf, bodyStart, limit, countOrIdx, wordLo + i)) {
                    out64[i] = stateId;
                }
            }
            return;
        }
        boolean isFirst = (entry == Integer.MIN_VALUE) || (entry < 0);
        int cursor = (entry == Integer.MIN_VALUE) ? 0 : ((entry >>> 16) & 0x7FFF);
        int p = (entry == Integer.MIN_VALUE) ? bodyStart : (bodyStart + (entry & 0xFFFF));
        if (tag == LcaSectionCodec.TAG_DELTA_ARRAY) {
            for (int r = 0; r < countOrIdx && p < limit; r++) {
                int g = buf.get(p++) & 0xFF;
                if (g >= 240) {
                    if (p >= limit) {
                        return;
                    }
                    g = ((g & 0x0F) << 8) | (buf.get(p++) & 0xFF);
                }
                cursor += (isFirst && r == 0) ? g : (g + 1);
                if (cursor >= wordHi) {
                    return;
                }
                if (cursor >= wordLo) {
                    out64[cursor - wordLo] = stateId;
                }
                cursor++;
            }
            return;
        }
        int subMode = (countOrIdx >>> 12) & 3;
        int runs = countOrIdx & 0x0FFF;
        int lBits = 4 - subMode;
        int gMax = (1 << (4 + subMode)) - 1;
        int lMax = (1 << lBits) - 1;
        for (int r = 0; r < runs && p < limit; r++) {
            int tok = buf.get(p++) & 0xFF;
            int g = (tok >>> lBits) & gMax;
            int lm1 = tok & lMax;
            if (g == gMax) {
                if (p >= limit) {
                    return;
                }
                int b0 = buf.get(p++) & 0xFF;
                if (b0 < 240) {
                    g += b0;
                } else {
                    if (p >= limit) {
                        return;
                    }
                    g += ((b0 & 0x0F) << 8) | (buf.get(p++) & 0xFF);
                }
            }
            if (lm1 == lMax) {
                if (p < limit && buf.get(p) >= 0) {
                    lm1 += buf.get(p++);
                } else {
                    int val = 0;
                    int shift = 0;
                    while (p < limit) {
                        int b = buf.get(p++) & 0xFF;
                        val |= (b & 0x7F) << shift;
                        if ((b & 0x80) == 0) {
                            break;
                        }
                        shift += 7;
                    }
                    lm1 += val;
                }
            }
            cursor += (isFirst && r == 0) ? g : (g + 1);
            int runEnd = cursor + lm1 + 1;
            if (cursor >= wordHi) {
                return;
            }
            if (runEnd > wordLo) {
                int lo = Math.max(cursor, wordLo) - wordLo;
                int hi = Math.min(runEnd, wordHi) - wordLo;
                for (int i = lo; i < hi; i++) {
                    out64[i] = stateId;
                }
            }
            cursor = runEnd;
        }
    }

    private static void decodeContainerIntoWord64Bytes(
            ByteBuffer buf,
            boolean littleEndian,
            int pos,
            int limit,
            int wordLo,
            int wordHi,
            int entry,
            byte[] out64,
            int outOffset,
            byte ord) {
        if (pos + 2 > limit) {
            return;
        }
        int hdr = ((buf.get(pos) & 0xFF) << 8) | (buf.get(pos + 1) & 0xFF);
        int bodyStart = pos + 2;
        int tag = (hdr >>> 14) & 3;
        int countOrIdx = hdr & 0x3FFF;
        if (tag == LcaSectionCodec.TAG_BITMAP) {
            int w = wordLo >>> 6;
            long bits = 0L;
            if (countOrIdx == 512 || (countOrIdx & 0x1000) != 0) {
                int byteLen = (countOrIdx == 512) ? 512 : (countOrIdx & 0x0FFF);
                int wordOff = w << 3;
                if (wordOff + 8 <= byteLen && bodyStart + wordOff + 8 <= limit) {
                    bits = readLongBE(buf, littleEndian, bodyStart + wordOff);
                }
            } else if (bodyStart + 8 <= limit) {
                long wm = readLongBE(buf, littleEndian, bodyStart);
                if (((wm >>> w) & 1L) != 0L) {
                    int idx = Long.bitCount(wm & ((1L << w) - 1L));
                    int off = bodyStart + 8 + (idx << 3);
                    if (off + 8 <= limit) {
                        bits = readLongBE(buf, littleEndian, off);
                    }
                }
            }
            while (bits != 0L) {
                int b = Long.numberOfTrailingZeros(bits);
                bits &= (bits - 1L);
                out64[outOffset + b] = ord;
            }
            return;
        }
        if (tag == LcaSectionCodec.TAG_SINGLETON) {
            for (int i = 0; i < 64; i++) {
                if (singletonContains(buf, bodyStart, limit, countOrIdx, wordLo + i)) {
                    out64[outOffset + i] = ord;
                }
            }
            return;
        }
        boolean isFirst = (entry == Integer.MIN_VALUE) || (entry < 0);
        int cursor = (entry == Integer.MIN_VALUE) ? 0 : ((entry >>> 16) & 0x7FFF);
        int p = (entry == Integer.MIN_VALUE) ? bodyStart : (bodyStart + (entry & 0xFFFF));
        if (tag == LcaSectionCodec.TAG_DELTA_ARRAY) {
            for (int r = 0; r < countOrIdx && p < limit; r++) {
                int g = buf.get(p++) & 0xFF;
                if (g >= 240) {
                    if (p >= limit) {
                        return;
                    }
                    g = ((g & 0x0F) << 8) | (buf.get(p++) & 0xFF);
                }
                cursor += (isFirst && r == 0) ? g : (g + 1);
                if (cursor >= wordHi) {
                    return;
                }
                if (cursor >= wordLo) {
                    out64[outOffset + (cursor - wordLo)] = ord;
                }
                cursor++;
            }
            return;
        }
        int subMode = (countOrIdx >>> 12) & 3;
        int runs = countOrIdx & 0x0FFF;
        int lBits = 4 - subMode;
        int gMax = (1 << (4 + subMode)) - 1;
        int lMax = (1 << lBits) - 1;
        for (int r = 0; r < runs && p < limit; r++) {
            int tok = buf.get(p++) & 0xFF;
            int g = (tok >>> lBits) & gMax;
            int lm1 = tok & lMax;
            if (g == gMax) {
                if (p >= limit) {
                    return;
                }
                int b0 = buf.get(p++) & 0xFF;
                if (b0 < 240) {
                    g += b0;
                } else {
                    if (p >= limit) {
                        return;
                    }
                    g += ((b0 & 0x0F) << 8) | (buf.get(p++) & 0xFF);
                }
            }
            if (lm1 == lMax) {
                if (p < limit && buf.get(p) >= 0) {
                    lm1 += buf.get(p++);
                } else {
                    int val = 0;
                    int shift = 0;
                    while (p < limit) {
                        int b = buf.get(p++) & 0xFF;
                        val |= (b & 0x7F) << shift;
                        if ((b & 0x80) == 0) {
                            break;
                        }
                        shift += 7;
                    }
                    lm1 += val;
                }
            }
            cursor += (isFirst && r == 0) ? g : (g + 1);
            int runEnd = cursor + lm1 + 1;
            if (cursor >= wordHi) {
                return;
            }
            if (runEnd > wordLo) {
                int lo = Math.max(cursor, wordLo) - wordLo;
                int hi = Math.min(runEnd, wordHi) - wordLo;
                for (int i = lo; i < hi; i++) {
                    out64[outOffset + i] = ord;
                }
            }
            cursor = runEnd;
        }
    }
}
