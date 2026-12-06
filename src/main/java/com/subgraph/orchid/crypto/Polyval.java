package com.subgraph.orchid.crypto;

/**
 * POLYVAL, the universal hash of AES-GCM-SIV (RFC 8452, section 3), as
 * Counter Galois Onion uses it.
 * <p>
 * Field elements are kept as RFC 8452 reads them: little-endian, bit i of
 * the 128-bit number the coefficient of x^i.  A block is multiplied with
 * 64-bit carry-less multiplications built from integer multiplications on
 * bits spread four apart (the "ctmul64" method of BearSSL), so that no
 * branch or table lookup depends on the key or the input; the product is
 * reduced with the Montgomery step of POLYVAL, dot(a, b) = a * b * x^-128.
 * <p>
 * Input that is not a whole number of blocks is padded with zeros, as
 * CGO specifies; this is safe only because each key is used with inputs of
 * a single length.
 *
 * @since 3.1.0
 */
public final class Polyval {
	public final static int BLOCK_LEN = 16;

	private final static long M0 = 0x1111111111111111L;
	private final static long M1 = 0x2222222222222222L;
	private final static long M2 = 0x4444444444444444L;
	private final static long M3 = 0x8888888888888888L;

	/* H: lo holds bytes 0-7 */
	private final long hLo;
	private final long hHi;
	/* H's halves bit-reversed, and their XOR, for the high halves of the products */
	private final long hLoR;
	private final long hHiR;
	/* The accumulator S */
	private long sLo;
	private long sHi;

	public Polyval(byte[] key) {
		this(key, 0);
	}

	public Polyval(byte[] key, int offset) {
		this(littleEndianLong(key, offset), littleEndianLong(key, offset + 8), 0, 0);
	}

	private Polyval(long hLo, long hHi, long sLo, long sHi) {
		this.hLo = hLo;
		this.hHi = hHi;
		this.hLoR = Long.reverse(hLo);
		this.hHiR = Long.reverse(hHi);
		this.sLo = sLo;
		this.sHi = sHi;
	}

	/** A copy, with the input so far: to hash several inputs with a common start. */
	public Polyval copy() {
		return new Polyval(hLo, hHi, sLo, sHi);
	}

	/**
	 * Forget the input so far: the same key, nothing hashed.
	 *
	 * @since 3.1.1
	 */
	public Polyval reset() {
		sLo = 0;
		sHi = 0;
		return this;
	}

	/** Hash <code>length</code> bytes, padding the last block with zeros. */
	public Polyval update(byte[] data, int offset, int length) {
		int i = 0;
		while(length - i >= BLOCK_LEN) {
			multiply(sLo ^ littleEndianLong(data, offset + i), sHi ^ littleEndianLong(data, offset + i + 8));
			i += BLOCK_LEN;
		}
		if(i < length) {
			// The last bytes, read into a zero-padded block
			long lo = 0, hi = 0;
			for(int j = length - i - 1; j >= 0; j--) {
				final long b = data[offset + i + j] & 0xFF;
				if(j >= 8) {
					hi = (hi << 8) | b;
				} else {
					lo = (lo << 8) | b;
				}
			}
			multiply(sLo ^ lo, sHi ^ hi);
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
		for(int i = 0; i < 8; i++) {
			out[offset + i] = (byte) (sLo >>> (8 * i));
			out[offset + 8 + i] = (byte) (sHi >>> (8 * i));
		}
	}

	/* S = dot(X, H) = X * H * x^-128 mod x^128 + x^127 + x^126 + x^121 + 1 */
	private void multiply(long xLo, long xHi) {
		// Karatsuba: three 64 x 64 products, each as its low and its high half
		final long xMid = xLo ^ xHi;
		final long hMid = hLo ^ hHi;
		final long xLoR = Long.reverse(xLo);
		final long xHiR = Long.reverse(xHi);
		final long xMidR = xLoR ^ xHiR;
		final long hMidR = hLoR ^ hHiR;

		final long z0 = bmul64(xLo, hLo);
		final long z1 = Long.reverse(bmul64(xLoR, hLoR)) >>> 1;
		final long z2 = bmul64(xHi, hHi);
		final long z3 = Long.reverse(bmul64(xHiR, hHiR)) >>> 1;
		final long m0 = bmul64(xMid, hMid) ^ z0 ^ z2;
		final long m1 = (Long.reverse(bmul64(xMidR, hMidR)) >>> 1) ^ z1 ^ z3;

		// The 256-bit product, lowest word first
		long v0 = z0;
		long v1 = z1 ^ m0;
		long v2 = z2 ^ m1;
		long v3 = z3;

		// Montgomery reduction: two steps of 64 bits
		v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
		v2 ^= v0 ^ (v0 >>> 1) ^ (v0 >>> 2) ^ (v0 >>> 7);
		v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
		v3 ^= v1 ^ (v1 >>> 1) ^ (v1 >>> 2) ^ (v1 >>> 7);
		sLo = v2;
		sHi = v3;
	}

	/*
	 * The low 64 bits of the carry-less product of x and y.  Each operand is
	 * split into four sets of bits four apart; in an integer product of two
	 * such sets a sum reaches 16, and carries into the next bit of the set,
	 * only at bit 60 (the carry is lost above bit 63), so the bits of the set
	 * hold the carry-less sums.
	 */
	private static long bmul64(long x, long y) {
		final long x0 = x & M0, x1 = x & M1, x2 = x & M2, x3 = x & M3;
		final long y0 = y & M0, y1 = y & M1, y2 = y & M2, y3 = y & M3;
		final long z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
		final long z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
		final long z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
		final long z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);
		return (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3);
	}

	private static long littleEndianLong(byte[] b, int offset) {
		long v = 0;
		for(int i = 7; i >= 0; i--) {
			v = (v << 8) | (b[offset + i] & 0xFF);
		}
		return v;
	}
}
