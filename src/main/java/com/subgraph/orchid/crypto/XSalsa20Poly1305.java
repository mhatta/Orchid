package com.subgraph.orchid.crypto;

/**
 * NaCl's secretbox: XSalsa20 and Poly1305 (crypto_secretbox_xsalsa20poly1305),
 * as obfs4 frames its data.  A sealed box is the 16-byte Poly1305 tag and
 * then the ciphertext, as Go's golang.org/x/crypto/nacl/secretbox writes it.
 *
 * <p>Pure Java, in 32-bit words, without branches or table lookups on
 * secret data.</p>
 *
 * @since 3.3.0
 */
public final class XSalsa20Poly1305 {
	public static final int KEY_LENGTH = 32;
	public static final int NONCE_LENGTH = 24;
	public static final int TAG_LENGTH = 16;

	private XSalsa20Poly1305() {}

	/** The box of <code>message</code>: the tag, then the ciphertext. */
	public static byte[] seal(byte[] key, byte[] nonce, byte[] message, int offset, int length) {
		checkKeyAndNonce(key, nonce);
		final byte[] subkey = hsalsa20(key, nonce);
		final byte[] box = new byte[TAG_LENGTH + length];
		final byte[] polyKey = new byte[32];
		xorStream(subkey, nonce, message, offset, length, box, TAG_LENGTH, polyKey);
		poly1305(polyKey, box, TAG_LENGTH, length, box, 0);
		return box;
	}

	/** The message of a box, or null if its tag does not verify. */
	public static byte[] open(byte[] key, byte[] nonce, byte[] box, int offset, int length) {
		checkKeyAndNonce(key, nonce);
		if(length < TAG_LENGTH) {
			return null;
		}
		final byte[] subkey = hsalsa20(key, nonce);
		final byte[] firstBlock = new byte[64];
		salsa20Block(subkey, nonce, 16, 0, firstBlock);
		final byte[] polyKey = java.util.Arrays.copyOf(firstBlock, 32);
		final byte[] tag = new byte[TAG_LENGTH];
		poly1305(polyKey, box, offset + TAG_LENGTH, length - TAG_LENGTH, tag, 0);
		int diff = 0;
		for(int i = 0; i < TAG_LENGTH; i++) {
			diff |= (tag[i] ^ box[offset + i]);
		}
		if(diff != 0) {
			return null;
		}
		final byte[] message = new byte[length - TAG_LENGTH];
		xorStream(subkey, nonce, box, offset + TAG_LENGTH, message.length, message, 0, null);
		return message;
	}

	private static void checkKeyAndNonce(byte[] key, byte[] nonce) {
		if(key.length != KEY_LENGTH || nonce.length != NONCE_LENGTH) {
			throw new IllegalArgumentException("secretbox: a key of 32 bytes and a nonce of 24");
		}
	}

	/*
	 * Salsa20 with (subkey, nonce[16..24]) XORed into out: the first 32
	 * bytes of the stream are the Poly1305 key (into polyKey, if not null),
	 * the message starts at byte 32 of the stream.
	 */
	private static void xorStream(byte[] subkey, byte[] nonce, byte[] in, int inOff, int length,
			byte[] out, int outOff, byte[] polyKey) {
		final byte[] block = new byte[64];
		long counter = 0;
		int done = 0;
		int skip = 32;
		while(done < length || (counter == 0 && polyKey != null)) {
			salsa20Block(subkey, nonce, 16, counter, block);
			if(counter == 0 && polyKey != null) {
				System.arraycopy(block, 0, polyKey, 0, 32);
			}
			for(int i = skip; i < 64 && done < length; i++, done++) {
				out[outOff + done] = (byte) (in[inOff + done] ^ block[i]);
			}
			skip = 0;
			counter++;
		}
	}

	private static int le32(byte[] b, int off) {
		return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8) | ((b[off + 2] & 0xFF) << 16) | ((b[off + 3] & 0xFF) << 24);
	}

	private static void put32(int v, byte[] b, int off) {
		b[off] = (byte) v;
		b[off + 1] = (byte) (v >>> 8);
		b[off + 2] = (byte) (v >>> 16);
		b[off + 3] = (byte) (v >>> 24);
	}

	/* "expand 32-byte k" */
	private static final int C0 = 0x61707865, C1 = 0x3320646e, C2 = 0x79622d32, C3 = 0x6b206574;

	private static void doubleRounds(int[] x) {
		for(int i = 0; i < 10; i++) {
			x[4] ^= Integer.rotateLeft(x[0] + x[12], 7);
			x[8] ^= Integer.rotateLeft(x[4] + x[0], 9);
			x[12] ^= Integer.rotateLeft(x[8] + x[4], 13);
			x[0] ^= Integer.rotateLeft(x[12] + x[8], 18);
			x[9] ^= Integer.rotateLeft(x[5] + x[1], 7);
			x[13] ^= Integer.rotateLeft(x[9] + x[5], 9);
			x[1] ^= Integer.rotateLeft(x[13] + x[9], 13);
			x[5] ^= Integer.rotateLeft(x[1] + x[13], 18);
			x[14] ^= Integer.rotateLeft(x[10] + x[6], 7);
			x[2] ^= Integer.rotateLeft(x[14] + x[10], 9);
			x[6] ^= Integer.rotateLeft(x[2] + x[14], 13);
			x[10] ^= Integer.rotateLeft(x[6] + x[2], 18);
			x[3] ^= Integer.rotateLeft(x[15] + x[11], 7);
			x[7] ^= Integer.rotateLeft(x[3] + x[15], 9);
			x[11] ^= Integer.rotateLeft(x[7] + x[3], 13);
			x[15] ^= Integer.rotateLeft(x[11] + x[7], 18);

			x[1] ^= Integer.rotateLeft(x[0] + x[3], 7);
			x[2] ^= Integer.rotateLeft(x[1] + x[0], 9);
			x[3] ^= Integer.rotateLeft(x[2] + x[1], 13);
			x[0] ^= Integer.rotateLeft(x[3] + x[2], 18);
			x[6] ^= Integer.rotateLeft(x[5] + x[4], 7);
			x[7] ^= Integer.rotateLeft(x[6] + x[5], 9);
			x[4] ^= Integer.rotateLeft(x[7] + x[6], 13);
			x[5] ^= Integer.rotateLeft(x[4] + x[7], 18);
			x[11] ^= Integer.rotateLeft(x[10] + x[9], 7);
			x[8] ^= Integer.rotateLeft(x[11] + x[10], 9);
			x[9] ^= Integer.rotateLeft(x[8] + x[11], 13);
			x[10] ^= Integer.rotateLeft(x[9] + x[8], 18);
			x[12] ^= Integer.rotateLeft(x[15] + x[14], 7);
			x[13] ^= Integer.rotateLeft(x[12] + x[15], 9);
			x[14] ^= Integer.rotateLeft(x[13] + x[12], 13);
			x[15] ^= Integer.rotateLeft(x[14] + x[13], 18);
		}
	}

	private static int[] initialState(byte[] key, byte[] in16, int inOff) {
		final int[] s = new int[16];
		s[0] = C0;
		s[1] = le32(key, 0); s[2] = le32(key, 4); s[3] = le32(key, 8); s[4] = le32(key, 12);
		s[5] = C1;
		s[6] = le32(in16, inOff); s[7] = le32(in16, inOff + 4);
		s[8] = le32(in16, inOff + 8); s[9] = le32(in16, inOff + 12);
		s[10] = C2;
		s[11] = le32(key, 16); s[12] = le32(key, 20); s[13] = le32(key, 24); s[14] = le32(key, 28);
		s[15] = C3;
		return s;
	}

	/** HSalsa20 of the key and the first 16 bytes of the nonce: the XSalsa20 subkey. */
	static byte[] hsalsa20(byte[] key, byte[] nonce) {
		final int[] x = initialState(key, nonce, 0);
		doubleRounds(x);
		final byte[] out = new byte[32];
		put32(x[0], out, 0);
		put32(x[5], out, 4);
		put32(x[10], out, 8);
		put32(x[15], out, 12);
		put32(x[6], out, 16);
		put32(x[7], out, 20);
		put32(x[8], out, 24);
		put32(x[9], out, 28);
		return out;
	}

	/** One 64-byte Salsa20 block: the 8-byte nonce at nonceOff, the block counter. */
	static void salsa20Block(byte[] key, byte[] nonce, int nonceOff, long counter, byte[] out) {
		final byte[] in = new byte[16];
		System.arraycopy(nonce, nonceOff, in, 0, 8);
		for(int i = 0; i < 8; i++) {
			in[8 + i] = (byte) (counter >>> (8 * i));
		}
		final int[] s = initialState(key, in, 0);
		final int[] x = s.clone();
		doubleRounds(x);
		for(int i = 0; i < 16; i++) {
			put32(x[i] + s[i], out, 4 * i);
		}
	}

	/** Poly1305 (poly1305-donna, 26-bit limbs) of in[off..off+length) with a one-time key of 32 bytes. */
	static void poly1305(byte[] key, byte[] in, int off, int length, byte[] out, int outOff) {
		final long r0 = le32(key, 0) & 0x3ffffffL;
		final long r1 = (le32(key, 3) >>> 2) & 0x3ffff03L;
		final long r2 = (le32(key, 6) >>> 4) & 0x3ffc0ffL;
		final long r3 = (le32(key, 9) >>> 6) & 0x3f03fffL;
		final long r4 = (le32(key, 12) >>> 8) & 0x00fffffL;
		final long s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
		long h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
		final byte[] last = new byte[16];
		int pos = 0;
		while(pos < length) {
			final byte[] m;
			final int mo;
			final long hibit;
			if(length - pos >= 16) {
				m = in;
				mo = off + pos;
				hibit = 1L << 24;
				pos += 16;
			} else {
				final int n = length - pos;
				java.util.Arrays.fill(last, (byte) 0);
				System.arraycopy(in, off + pos, last, 0, n);
				last[n] = 1;
				m = last;
				mo = 0;
				hibit = 0;
				pos = length;
			}
			h0 += le32(m, mo) & 0x3ffffffL;
			h1 += (le32(m, mo + 3) >>> 2) & 0x3ffffffL;
			h2 += (le32(m, mo + 6) >>> 4) & 0x3ffffffL;
			h3 += (le32(m, mo + 9) >>> 6) & 0x3ffffffL;
			h4 += ((le32(m, mo + 12) >>> 8) & 0xffffffL) | hibit;

			final long d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
			long d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
			long d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
			long d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
			long d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
			long c = d0 >>> 26; h0 = d0 & 0x3ffffffL;
			d1 += c; c = d1 >>> 26; h1 = d1 & 0x3ffffffL;
			d2 += c; c = d2 >>> 26; h2 = d2 & 0x3ffffffL;
			d3 += c; c = d3 >>> 26; h3 = d3 & 0x3ffffffL;
			d4 += c; c = d4 >>> 26; h4 = d4 & 0x3ffffffL;
			h0 += c * 5; c = h0 >>> 26; h0 &= 0x3ffffffL;
			h1 += c;
		}
		long c = h1 >>> 26; h1 &= 0x3ffffffL;
		h2 += c; c = h2 >>> 26; h2 &= 0x3ffffffL;
		h3 += c; c = h3 >>> 26; h3 &= 0x3ffffffL;
		h4 += c; c = h4 >>> 26; h4 &= 0x3ffffffL;
		h0 += c * 5; c = h0 >>> 26; h0 &= 0x3ffffffL;
		h1 += c;

		// h - p, and keep it if it did not go below zero
		long g0 = h0 + 5; c = g0 >>> 26; g0 &= 0x3ffffffL;
		long g1 = h1 + c; c = g1 >>> 26; g1 &= 0x3ffffffL;
		long g2 = h2 + c; c = g2 >>> 26; g2 &= 0x3ffffffL;
		long g3 = h3 + c; c = g3 >>> 26; g3 &= 0x3ffffffL;
		final long g4 = h4 + c - (1L << 26);
		final long useG = ~(g4 >> 63);		// all ones if g4 >= 0
		h0 = (h0 & ~useG) | (g0 & useG);
		h1 = (h1 & ~useG) | (g1 & useG);
		h2 = (h2 & ~useG) | (g2 & useG);
		h3 = (h3 & ~useG) | (g3 & useG);
		h4 = (h4 & ~useG) | (g4 & useG & 0x3ffffffL);

		// h % 2^128, then + s
		final long w0 = (h0 | (h1 << 26)) & 0xffffffffL;
		final long w1 = ((h1 >>> 6) | (h2 << 20)) & 0xffffffffL;
		final long w2 = ((h2 >>> 12) | (h3 << 14)) & 0xffffffffL;
		final long w3 = ((h3 >>> 18) | (h4 << 8)) & 0xffffffffL;
		long f = w0 + (le32(key, 16) & 0xffffffffL);
		put32((int) f, out, outOff);
		f = w1 + (le32(key, 20) & 0xffffffffL) + (f >>> 32);
		put32((int) f, out, outOff + 4);
		f = w2 + (le32(key, 24) & 0xffffffffL) + (f >>> 32);
		put32((int) f, out, outOff + 8);
		f = w3 + (le32(key, 28) & 0xffffffffL) + (f >>> 32);
		put32((int) f, out, outOff + 12);
	}
}
