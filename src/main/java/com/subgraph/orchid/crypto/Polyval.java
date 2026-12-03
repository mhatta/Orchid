package com.subgraph.orchid.crypto;

import java.util.Arrays;

/**
 * POLYVAL, the universal hash of AES-GCM-SIV (RFC 8452, section 3), as
 * Counter Galois Onion uses it.
 * <p>
 * Computed through GHASH, as RFC 8452 appendix A describes:
 * POLYVAL(H, X_1, ..., X_n) = ByteReverse(GHASH(mulX_GHASH(ByteReverse(H)),
 * ByteReverse(X_1), ..., ByteReverse(X_n))).  The multiplication in
 * GF(2^128) is the bitwise one of NIST SP 800-38D, written without
 * branches or table lookups on secret data, so that its timing does not
 * depend on the key or the input.  It is not fast, but CGO hashes about
 * 33 blocks per cell and hop.
 * <p>
 * Input that is not a whole number of blocks is padded with zeros, as
 * CGO specifies; this is safe only because each key is used with inputs of
 * a single length.
 *
 * @since 3.1.0
 */
public final class Polyval {
	public final static int BLOCK_LEN = 16;

	/* mulX_GHASH(ByteReverse(H)), in GHASH's bit order: hi holds bytes 0-7 */
	private final long hHi;
	private final long hLo;
	/* The accumulator Y, in GHASH's bit order */
	private long yHi;
	private long yLo;

	public Polyval(byte[] key) {
		this(key, 0);
	}

	public Polyval(byte[] key, int offset) {
		final byte[] reversed = reverse(key, offset);
		long hi = bigEndianLong(reversed, 0);
		long lo = bigEndianLong(reversed, 8);
		Arrays.fill(reversed, (byte) 0);
		// mulX_GHASH: one step of the multiplication by x
		final long carry = -(lo & 1);
		lo = (lo >>> 1) | (hi << 63);
		hi = (hi >>> 1) ^ (carry & 0xE100000000000000L);
		hHi = hi;
		hLo = lo;
	}

	private Polyval(long hHi, long hLo, long yHi, long yLo) {
		this.hHi = hHi;
		this.hLo = hLo;
		this.yHi = yHi;
		this.yLo = yLo;
	}

	/** A copy, with the input so far: to hash several inputs with a common start. */
	public Polyval copy() {
		return new Polyval(hHi, hLo, yHi, yLo);
	}

	/** Hash <code>length</code> bytes, padding the last block with zeros. */
	public Polyval update(byte[] data, int offset, int length) {
		int i = 0;
		while(length - i >= BLOCK_LEN) {
			block(data, offset + i);
			i += BLOCK_LEN;
		}
		if(i < length) {
			final byte[] last = new byte[BLOCK_LEN];
			System.arraycopy(data, offset + i, last, 0, length - i);
			block(last, 0);
			Arrays.fill(last, (byte) 0);
		}
		return this;
	}

	public Polyval update(byte[] data) {
		return update(data, 0, data.length);
	}

	/** The hash of the input so far (16 bytes). */
	public byte[] digest() {
		final byte[] out = new byte[BLOCK_LEN];
		digest(out, 0);
		return out;
	}

	public void digest(byte[] out, int offset) {
		// ByteReverse of Y, written big-endian: Y's bytes in reverse order
		for(int i = 0; i < 8; i++) {
			out[offset + i] = (byte) (yLo >>> (8 * i));
			out[offset + 8 + i] = (byte) (yHi >>> (8 * i));
		}
	}

	private void block(byte[] data, int offset) {
		// X = ByteReverse(block), read as big-endian: the block's bytes as a little-endian number
		final long xHi = littleEndianLong(data, offset + 8);
		final long xLo = littleEndianLong(data, offset);
		multiply(yHi ^ xHi, yLo ^ xLo);
	}

	/* Y = X * H in GF(2^128), GHASH's bit order (SP 800-38D, algorithm 1) */
	private void multiply(long xHi, long xLo) {
		long zHi = 0, zLo = 0;
		long vHi = hHi, vLo = hLo;
		for(int i = 0; i < 128; i++) {
			final long bit = (i < 64) ? (xHi >>> (63 - i)) : (xLo >>> (127 - i));
			final long mask = -(bit & 1);
			zHi ^= vHi & mask;
			zLo ^= vLo & mask;
			final long carry = -(vLo & 1);
			vLo = (vLo >>> 1) | (vHi << 63);
			vHi = (vHi >>> 1) ^ (carry & 0xE100000000000000L);
		}
		yHi = zHi;
		yLo = zLo;
	}

	private static byte[] reverse(byte[] b, int offset) {
		final byte[] r = new byte[BLOCK_LEN];
		for(int i = 0; i < BLOCK_LEN; i++) {
			r[i] = b[offset + BLOCK_LEN - 1 - i];
		}
		return r;
	}

	private static long bigEndianLong(byte[] b, int offset) {
		long v = 0;
		for(int i = 0; i < 8; i++) {
			v = (v << 8) | (b[offset + i] & 0xFF);
		}
		return v;
	}

	private static long littleEndianLong(byte[] b, int offset) {
		long v = 0;
		for(int i = 7; i >= 0; i--) {
			v = (v << 8) | (b[offset + i] & 0xFF);
		}
		return v;
	}
}
