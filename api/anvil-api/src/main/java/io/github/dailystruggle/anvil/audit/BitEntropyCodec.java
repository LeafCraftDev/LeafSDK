package io.github.dailystruggle.anvil.audit;

import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauCorruptionException;
import java.util.Arrays;

/**
 * Pure-Java bit-level I/O, frequency-ranked tiered prefix coding, and bounded Golomb-Rice coding
 * for zero-LZ direct-access {@code LCAU-1.0} chunk sub-blocks ({@code goldleaf-ADR-055},
 * {@code AUDIT-01}, {@code AUDIT-05}, {@code S-004}).
 *
 * <p>Uses zero external dictionaries, zero cross-block state, and zero LZ77, Huffman, Zstd, LZ4,
 * or Zlib streams so single-bit media faults remain strictly bounded to one chunk.</p>
 *
 * @governedBy goldleaf-ADR-055
 * @governedBy ADR-016
 * @governedBy ADR-115
 * @trace REQ-GL-STOR-011
 * @trace S-004
 */
final class BitEntropyCodec {

  private static final int RICE_UNARY_CAP = 24;

  private BitEntropyCodec() {}

  /** Fast MSB-first dynamic bit writer. */
  static final class BitWriter {
    private byte[] buf;
    private int bytePos;
    private int currentByte;
    private int bitsFilled;

    BitWriter(int initialBytes) {
      this.buf = new byte[Math.max(32, initialBytes)];
    }

    void writeBit(int bit) {
      currentByte = (currentByte << 1) | (bit & 1);
      bitsFilled++;
      if (bitsFilled == 8) {
        emitByte(currentByte);
        currentByte = 0;
        bitsFilled = 0;
      }
    }

    void writeBits(long value, int count) {
      for (int i = count - 1; i >= 0; i--) {
        writeBit((int) ((value >>> i) & 1L));
      }
    }

    void writeVarInt(int value) {
      int v = value;
      while ((v & ~0x7F) != 0) {
        writeBits((v & 0x7F) | 0x80, 8);
        v >>>= 7;
      }
      writeBits(v & 0x7F, 8);
    }

    void writeZigZagVarInt(int value) {
      writeVarInt((value << 1) ^ (value >> 31));
    }

    void writeVarLong(long value) {
      long v = value;
      while ((v & ~0x7FL) != 0L) {
        writeBits((v & 0x7FL) | 0x80L, 8);
        v >>>= 7;
      }
      writeBits(v & 0x7FL, 8);
    }

    void writeZigZagVarLong(long value) {
      writeVarLong((value << 1) ^ (value >> 63));
    }

    /** Frequency-ranked tiered prefix coding for dictionary indices {@code [0, dictSize)}. */
    void writeTieredIdx(int idx, int dictSize) {
      if (dictSize <= 1) {
        return;
      }
      if (dictSize == 2) {
        writeBit(idx & 1);
        return;
      }
      if (idx == 0) {
        writeBit(0);
      } else if (idx <= 2) {
        writeBits(0b10, 2);
        writeBit(idx - 1);
      } else if (idx <= 6) {
        writeBits(0b110, 3);
        writeBits(idx - 3, 2);
      } else {
        writeBits(0b111, 3);
        int fixedBits = bitsRequired(dictSize);
        writeBits(idx, fixedBits);
      }
    }

    /** Encodes a non-negative integer with a 1-bit zero fast path + bounded Golomb-Rice(k). */
    void writeUnsignedRice(long value, int k) {
      if (value == 0L) {
        writeBit(0);
        return;
      }
      writeBit(1);
      long shifted = value - 1L;
      long q = shifted >>> k;
      if (q < RICE_UNARY_CAP) {
        for (int i = 0; i < q; i++) {
          writeBit(1);
        }
        writeBit(0);
        if (k > 0) {
          writeBits(shifted & ((1L << k) - 1L), k);
        }
      } else {
        // Escape sentinel: RICE_UNARY_CAP ones followed by VarLong of shifted.
        for (int i = 0; i < RICE_UNARY_CAP; i++) {
          writeBit(1);
        }
        writeVarLong(shifted);
      }
    }

    /** Encodes a signed integer with 1-bit zero fast path + ZigZag + bounded Golomb-Rice(k). */
    void writeSignedRice(long value, int k) {
      if (value == 0L) {
        writeBit(0);
        return;
      }
      long zz = (value << 1) ^ (value >> 63);
      writeUnsignedRice(zz, k);
    }

    byte[] toByteArray() {
      int totalBytes = bytePos + (bitsFilled > 0 ? 1 : 0);
      byte[] out = Arrays.copyOf(buf, totalBytes);
      if (bitsFilled > 0) {
        out[bytePos] = (byte) (currentByte << (8 - bitsFilled));
      }
      return out;
    }

    private void emitByte(int b) {
      if (bytePos == buf.length) {
        buf = Arrays.copyOf(buf, buf.length * 2);
      }
      buf[bytePos++] = (byte) b;
    }
  }

  /** Fail-closed MSB-first bit reader matching {@link BitWriter}. */
  static final class BitReader {
    private final byte[] buf;
    private final int endByte;
    private int bytePos;
    private int bitOffset; // 0..7 next bit to read from MSB

    BitReader(byte[] buf, int offset, int length) {
      this.buf = buf;
      this.bytePos = offset;
      this.endByte = offset + length;
      this.bitOffset = 0;
    }

    int readBit() throws LcauCorruptionException {
      if (bytePos >= endByte) {
        throw new LcauCorruptionException("Unexpected end of LCAU bitstream");
      }
      int bit = (buf[bytePos] >>> (7 - bitOffset)) & 1;
      bitOffset++;
      if (bitOffset == 8) {
        bitOffset = 0;
        bytePos++;
      }
      return bit;
    }

    long readBits(int count) throws LcauCorruptionException {
      long acc = 0L;
      for (int i = 0; i < count; i++) {
        acc = (acc << 1) | readBit();
      }
      return acc;
    }

    int readVarInt() throws LcauCorruptionException {
      int result = 0;
      int shift = 0;
      while (shift < 35) {
        int b = (int) readBits(8);
        result |= (b & 0x7F) << shift;
        if ((b & 0x80) == 0) {
          return result;
        }
        shift += 7;
      }
      throw new LcauCorruptionException("Corrupt bitstream VarInt");
    }

    int readZigZagVarInt() throws LcauCorruptionException {
      int v = readVarInt();
      return (v >>> 1) ^ -(v & 1);
    }

    long readVarLong() throws LcauCorruptionException {
      long result = 0L;
      int shift = 0;
      while (shift < 70) {
        long b = readBits(8);
        result |= (b & 0x7FL) << shift;
        if ((b & 0x80L) == 0L) {
          return result;
        }
        shift += 7;
      }
      throw new LcauCorruptionException("Corrupt bitstream VarLong");
    }

    long readZigZagVarLong() throws LcauCorruptionException {
      long v = readVarLong();
      return (v >>> 1) ^ -(v & 1L);
    }

    int readTieredIdx(int dictSize) throws LcauCorruptionException {
      if (dictSize <= 1) {
        return 0;
      }
      if (dictSize == 2) {
        return readBit();
      }
      if (readBit() == 0) {
        return 0;
      }
      if (readBit() == 0) {
        return 1 + readBit();
      }
      if (readBit() == 0) {
        return 3 + (int) readBits(2);
      }
      int fixedBits = bitsRequired(dictSize);
      int idx = (int) readBits(fixedBits);
      if (idx >= dictSize) {
        throw new LcauCorruptionException("Out-of-bounds tiered dict idx=" + idx + " / " + dictSize);
      }
      return idx;
    }

    long readUnsignedRice(int k) throws LcauCorruptionException {
      if (readBit() == 0) {
        return 0L;
      }
      int q = 0;
      while (q < RICE_UNARY_CAP && readBit() == 1) {
        q++;
      }
      if (q == RICE_UNARY_CAP) {
        return 1L + readVarLong();
      }
      long rem = k > 0 ? readBits(k) : 0L;
      return 1L + (((long) q << k) | rem);
    }

    long readSignedRice(int k) throws LcauCorruptionException {
      long zz = readUnsignedRice(k);
      return (zz >>> 1) ^ -(zz & 1L);
    }
  }

  static int bitsRequired(int cardinality) {
    if (cardinality <= 1) {
      return 0;
    }
    return 32 - Integer.numberOfLeadingZeros(cardinality - 1);
  }
}
