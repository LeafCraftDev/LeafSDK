package io.github.dailystruggle.anvil.kinematics.lctk;

import java.nio.ByteBuffer;

/**
 * Closed-form quadratic/linear Frame-of-Reference (FoR) + fixed-width bitpacking codec for
 * {@code LCTK-ICD-1.0} SoA columns ({@code goldleaf-ADR-057} {@code LCTK-01}, {@code LCTK-02}).
 *
 * <p>Provides {@code O(1)} direct random-tick reads directly from an off-heap {@link ByteBuffer}
 * with {@code 0} sequential bit-scanning and {@code 0} decode scratch buffers. Any signed 32-bit
 * {@code Q12} coordinate sequence or 64-bit timestamp sequence round-trips bit-exact
 * ({@code L_inf = 0}).</p>
 *
 * @governedBy goldleaf-ADR-057
 * @governedBy anvil-api-ADR-003
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-012
 * @trace S-004
 */
public final class LctkForBitPacker {

  /** Mode byte: closed-form quadratic/linear FoR + ZigZag fixed-width residuals. */
  public static final byte MODE_FOR_QUADRATIC = 0;

  /** Mode byte: raw 32-bit signed integers (fallback when residuals exceed 31-bit signed span). */
  public static final byte MODE_RAW_I32 = 1;

  /** Encoded header bytes for a 32-bit FoR column ({@code mode:1, bitWidth:1, p0:4, v0:4, a0:2}). */
  public static final int INT_FOR_HEADER_BYTES = 12;

  /** Encoded header bytes for a 64-bit linear FoR column ({@code bitWidth:1, pad:7, t0:8, dt0:8}). */
  public static final int LONG_FOR_HEADER_BYTES = 24;

  private static final int V0_MIN = -(1 << 23);
  private static final int V0_MAX = (1 << 23) - 1;

  private LctkForBitPacker() {}

  public static long zigZagEncode(long v) {
    return (v << 1) ^ (v >> 63);
  }

  public static long zigZagDecode(long zz) {
    return (zz >>> 1) ^ -(zz & 1L);
  }

  /** Returns the byte length required for {@code count} fixed-width values of {@code bitWidth} bits, padded to 8-byte alignment for safe 64-bit loads. */
  public static int packedByteLength(int count, int bitWidth) {
    if (count <= 0 || bitWidth <= 0) {
      return 0;
    }
    int bits = count * bitWidth;
    int bytes = (bits + 7) >>> 3;
    // Pad by 8 bytes so O(1) getLong(baseOffset + (bitPos >>> 3)) never reads past buffer end.
    return (bytes + 7) & ~7;
  }

  /**
   * Encodes {@code values[0..count-1]} ({@code 1 <= count <= 64}) using closed-form quadratic FoR
   * {@code pred(i) = p0 + v0*i + a0*i*(i-1)/2} + ZigZag fixed-width bitpacking.
   */
  public static byte[] encodeIntForColumn(int[] values, int count) {
    if (count <= 0 || count > 64 || values.length < count) {
      throw new IllegalArgumentException("count must be in [1, 64], got " + count);
    }
    int p0 = values[0];
    int v0 = 0;
    int a0 = 0;
    if (count > 1) {
      long dv = (long) values[1] - (long) values[0];
      v0 = (int) Math.max(V0_MIN, Math.min(V0_MAX, dv));
    }
    if (count > 2) {
      long da = (long) values[2] - 2L * values[1] + values[0];
      a0 = (int) Math.max(Short.MIN_VALUE, Math.min(Short.MAX_VALUE, da));
    }

    long[] zigZags = new long[count];
    long maxZz = 0L;
    boolean fallbackRaw = false;
    for (int i = 0; i < count; i++) {
      long pred = predictQuadratic(p0, v0, a0, i);
      long residual = (long) values[i] - pred;
      long zz = zigZagEncode(residual);
      if ((zz >>> 32) != 0L) {
        fallbackRaw = true;
        break;
      }
      zigZags[i] = zz;
      if (zz > maxZz) {
        maxZz = zz;
      }
    }

    if (fallbackRaw) {
      byte[] out = new byte[INT_FOR_HEADER_BYTES + count * 4];
      ByteBuffer buf = LctkFormat.wrapLe(out);
      buf.put(0, MODE_RAW_I32);
      buf.put(1, (byte) 32);
      buf.putInt(2, 0);
      buf.putInt(6, 0);
      buf.putShort(10, (short) 0);
      for (int i = 0; i < count; i++) {
        buf.putInt(INT_FOR_HEADER_BYTES + i * 4, values[i]);
      }
      return out;
    }

    int bitWidth = maxZz == 0L ? 0 : 64 - Long.numberOfLeadingZeros(maxZz);
    int payloadBytes = packedByteLength(count, bitWidth);
    byte[] out = new byte[INT_FOR_HEADER_BYTES + payloadBytes];
    ByteBuffer buf = LctkFormat.wrapLe(out);
    buf.put(0, MODE_FOR_QUADRATIC);
    buf.put(1, (byte) bitWidth);
    buf.putInt(2, p0);
    buf.putInt(6, v0);
    buf.putShort(10, (short) a0);
    if (bitWidth > 0) {
      packUnsignedBits(buf, INT_FOR_HEADER_BYTES, zigZags, count, bitWidth);
    }
    return out;
  }

  /**
   * Reads tick {@code index} in {@code O(1)} directly from an off-heap or heap Little-Endian
   * {@link ByteBuffer} at {@code columnOffset} with {@code 0} allocations.
   */
  public static int readIntForAt(ByteBuffer buf, int columnOffset, int index) {
    byte mode = buf.get(columnOffset);
    int bitWidth = buf.get(columnOffset + 1) & 0xFF;
    if (mode == MODE_RAW_I32) {
      return buf.getInt(columnOffset + INT_FOR_HEADER_BYTES + index * 4);
    }
    int p0 = buf.getInt(columnOffset + 2);
    int v0 = buf.getInt(columnOffset + 6);
    short a0 = buf.getShort(columnOffset + 10);
    long pred = predictQuadratic(p0, v0, a0, index);
    if (bitWidth == 0) {
      return (int) pred;
    }
    long zz = readUnsignedBits(buf, columnOffset + INT_FOR_HEADER_BYTES, index, bitWidth);
    return (int) (pred + zigZagDecode(zz));
  }

  /**
   * Encodes {@code timestamps[0..count-1]} ({@code 1 <= count <= 64}) using linear FoR
   * {@code pred(i) = t0 + dt0 * i} + ZigZag fixed-width bitpacking (`O(1)` random read).
   */
  public static byte[] encodeLongLinearForColumn(long[] values, int count) {
    if (count <= 0 || count > 64 || values.length < count) {
      throw new IllegalArgumentException("count must be in [1, 64], got " + count);
    }
    long t0 = values[0];
    long dt0 = count > 1 ? values[1] - values[0] : 0L;
    long[] zigZags = new long[count];
    long maxZz = 0L;
    boolean needsFull64 = false;
    for (int i = 0; i < count; i++) {
      long pred = t0 + dt0 * i;
      long residual = values[i] - pred;
      long zz = zigZagEncode(residual);
      if (zz < 0L) {
        needsFull64 = true;
        break;
      }
      zigZags[i] = zz;
      if (zz > maxZz) {
        maxZz = zz;
      }
    }

    int bitWidth = needsFull64 ? 64 : (maxZz == 0L ? 0 : 64 - Long.numberOfLeadingZeros(maxZz));
    int payloadBytes = bitWidth == 64 ? count * 8 : packedByteLength(count, bitWidth);
    byte[] out = new byte[LONG_FOR_HEADER_BYTES + payloadBytes];
    ByteBuffer buf = LctkFormat.wrapLe(out);
    buf.put(0, (byte) bitWidth);
    buf.putLong(8, t0);
    buf.putLong(16, dt0);
    if (bitWidth == 64) {
      for (int i = 0; i < count; i++) {
        buf.putLong(LONG_FOR_HEADER_BYTES + i * 8, values[i]);
      }
    } else if (bitWidth > 0) {
      packUnsignedBits(buf, LONG_FOR_HEADER_BYTES, zigZags, count, bitWidth);
    }
    return out;
  }

  /**
   * Reads timestamp at {@code index} in {@code O(1)} directly from {@code buf} with {@code 0}
   * allocations.
   */
  public static long readLongLinearForAt(ByteBuffer buf, int columnOffset, int index) {
    int bitWidth = buf.get(columnOffset) & 0xFF;
    if (bitWidth == 64) {
      return buf.getLong(columnOffset + LONG_FOR_HEADER_BYTES + index * 8);
    }
    long t0 = buf.getLong(columnOffset + 8);
    long dt0 = buf.getLong(columnOffset + 16);
    long pred = t0 + dt0 * index;
    if (bitWidth == 0) {
      return pred;
    }
    long zz = readUnsignedBits(buf, columnOffset + LONG_FOR_HEADER_BYTES, index, bitWidth);
    return pred + zigZagDecode(zz);
  }

  /** Packs {@code count} unsigned integers of {@code bitWidth in [1, 63]} into Little-Endian bytes. */
  public static void packUnsignedBits(
      ByteBuffer buf, int baseOffset, long[] values, int count, int bitWidth) {
    long mask = (bitWidth == 64) ? -1L : ((1L << bitWidth) - 1L);
    for (int i = 0; i < count; i++) {
      int bitPos = i * bitWidth;
      int byteOffset = baseOffset + (bitPos >>> 3);
      int bitOffset = bitPos & 7;
      long v = values[i] & mask;
      writeUnalignedBits(buf, byteOffset, bitOffset, v, bitWidth);
    }
  }

  /** Reads the {@code index}-th unsigned {@code bitWidth}-bit integer in {@code O(1)}. */
  public static long readUnsignedBits(ByteBuffer buf, int baseOffset, int index, int bitWidth) {
    if (bitWidth == 0) {
      return 0L;
    }
    int bitPos = index * bitWidth;
    int byteOffset = baseOffset + (bitPos >>> 3);
    int bitOffset = bitPos & 7;
    long mask = (bitWidth == 64) ? -1L : ((1L << bitWidth) - 1L);

    if (bitOffset + bitWidth <= 64) {
      long word = readSafeLeLong(buf, byteOffset);
      return (word >>> bitOffset) & mask;
    }
    // Spans two 64-bit words (only possible when bitWidth > 57).
    long lo = readSafeLeLong(buf, byteOffset) >>> bitOffset;
    int hiShift = 64 - bitOffset;
    long hi = readSafeLeLong(buf, byteOffset + 8) << hiShift;
    return (lo | hi) & mask;
  }

  private static void writeUnalignedBits(
      ByteBuffer buf, int byteOffset, int bitOffset, long value, int bitWidth) {
    int remaining = bitWidth;
    int curByte = byteOffset;
    int curBit = bitOffset;
    long v = value;
    while (remaining > 0) {
      int take = Math.min(remaining, 8 - curBit);
      int byteMask = ((1 << take) - 1) << curBit;
      int existing = buf.get(curByte) & 0xFF;
      int updated = (existing & ~byteMask) | (((int) (v & ((1L << take) - 1L))) << curBit);
      buf.put(curByte, (byte) updated);
      v >>>= take;
      remaining -= take;
      curByte++;
      curBit = 0;
    }
  }

  private static long readSafeLeLong(ByteBuffer buf, int byteOffset) {
    if (byteOffset + 8 <= buf.limit()) {
      return buf.getLong(byteOffset);
    }
    long res = 0L;
    int avail = Math.min(8, buf.limit() - byteOffset);
    for (int i = 0; i < avail; i++) {
      res |= (buf.get(byteOffset + i) & 0xFFL) << (i * 8);
    }
    return res;
  }

  private static long predictQuadratic(int p0, int v0, int a0, int i) {
    return (long) p0 + (long) v0 * i + ((long) a0 * i * (i - 1L)) / 2L;
  }
}
