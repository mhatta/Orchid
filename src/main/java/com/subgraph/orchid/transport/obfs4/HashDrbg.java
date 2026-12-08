package com.subgraph.orchid.transport.obfs4;

/**
 * obfs4's deterministic random bit generator (common/drbg): SipHash-2-4 in
 * output feedback mode.  The seed is 24 bytes, a SipHash key of 16 and a
 * first block of 8.  Each block is the SipHash of every block before it:
 * obfs4proxy writes each block into the same SipHash state without
 * resetting it, and so does this class.
 *
 * <p>Its blocks mask the lengths of frames and seed obfs4's padding
 * distributions; both ends must draw exactly the same blocks.</p>
 */
final class HashDrbg {
	static final int SEED_LENGTH = 24;
	static final int BLOCK_LENGTH = 8;

	private long v0, v1, v2, v3;
	private long absorbed;		// bytes written into the SipHash state
	private final byte[] ofb = new byte[BLOCK_LENGTH];

	HashDrbg(byte[] seed) {
		if(seed.length < SEED_LENGTH) {
			throw new IllegalArgumentException("A DRBG seed of 24 bytes");
		}
		final long k0 = le64(seed, 0), k1 = le64(seed, 8);
		v0 = k0 ^ 0x736f6d6570736575L;
		v1 = k1 ^ 0x646f72616e646f6dL;
		v2 = k0 ^ 0x6c7967656e657261L;
		v3 = k1 ^ 0x7465646279746573L;
		System.arraycopy(seed, 16, ofb, 0, BLOCK_LENGTH);
	}

	/** The next 8 bytes. */
	synchronized byte[] nextBlock() {
		// Write the previous block into the running SipHash state ...
		final long m = le64(ofb, 0);
		v3 ^= m;
		rounds(2);
		v0 ^= m;
		absorbed += BLOCK_LENGTH;
		// ... and take the digest of all written so far (Sum() leaves the state as it is)
		final long[] saved = { v0, v1, v2, v3 };
		final long b = (absorbed & 0xFF) << 56;
		v3 ^= b;
		rounds(2);
		v0 ^= b;
		v2 ^= 0xFF;
		rounds(4);
		final long digest = v0 ^ v1 ^ v2 ^ v3;
		v0 = saved[0]; v1 = saved[1]; v2 = saved[2]; v3 = saved[3];
		for(int i = 0; i < BLOCK_LENGTH; i++) {
			ofb[i] = (byte) (digest >>> (8 * i));
		}
		return ofb.clone();
	}

	/** The next block, big-endian, without its top bit: Go's rand.Source Int63(). */
	long int63() {
		final byte[] b = nextBlock();
		long v = 0;
		for(int i = 0; i < BLOCK_LENGTH; i++) {
			v = (v << 8) | (b[i] & 0xFF);
		}
		return v & Long.MAX_VALUE;
	}

	private void rounds(int n) {
		for(int i = 0; i < n; i++) {
			v0 += v1; v1 = Long.rotateLeft(v1, 13); v1 ^= v0; v0 = Long.rotateLeft(v0, 32);
			v2 += v3; v3 = Long.rotateLeft(v3, 16); v3 ^= v2;
			v0 += v3; v3 = Long.rotateLeft(v3, 21); v3 ^= v0;
			v2 += v1; v1 = Long.rotateLeft(v1, 17); v1 ^= v2; v2 = Long.rotateLeft(v2, 32);
		}
	}

	private static long le64(byte[] b, int off) {
		long v = 0;
		for(int i = 7; i >= 0; i--) {
			v = (v << 8) | (b[off + i] & 0xFF);
		}
		return v;
	}
}
