package com.subgraph.orchid.crypto;

import java.math.BigInteger;

/**
 * Curve25519 public keys that look like random bytes (Elligator 2), as
 * obfs4 sends them: a key pair whose public key has a "representative",
 * 32 bytes uniform at random, from which the other end recovers the key.
 *
 * <p>This follows obfs4proxy's internal/x25519ell2 (0.0.14 and lyrebird),
 * which corrected the historical implementation: the public key is made
 * from the private key without clearing the cofactor (a low-order point
 * chosen by the low three bits of the private key is added), so that the
 * representatives are uniform; X25519 at the other end multiplies by the
 * cofactor, so the shared secret is the usual one.  The private key is 32
 * bytes of entropy, not clamped by the caller.</p>
 *
 * <p>The arithmetic is BigInteger, as in {@link Ed25519}, and does not run
 * in constant time.  It handles only the ephemeral key of one handshake,
 * on the client.</p>
 *
 * @since 3.3.0
 */
public final class Elligator2 {
	private static final BigInteger P = Ed25519.P;
	private static final BigInteger A = BigInteger.valueOf(486662);
	private static final BigInteger SQRT_M1 = Ed25519.I;
	private static final BigInteger TWO = BigInteger.valueOf(2);

	/* The Edwards coordinates of a point of order 8, as in x25519ell2.go */
	private static final BigInteger LOP_X = Ed25519.decodeLittleEndian(hex(
			"4ad145c54646a1de38e2e513703c195cbb4ade38329933e9284a3906a0b9d51f"));
	private static final BigInteger LOP_Y = Ed25519.decodeLittleEndian(hex(
			"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"));

	private static final BigInteger P_MINUS_1_HALF = P.subtract(BigInteger.ONE).shiftRight(1);
	private static final BigInteger P_PLUS_3_EIGHTHS = P.add(BigInteger.valueOf(3)).shiftRight(3);

	private Elligator2() {}

	/**
	 * The public key of <code>privateKey</code> and its representative, as
	 * {publicKey, representative}, or null if the public key has none (for
	 * about half of all private keys: the caller tries another).
	 *
	 * @param privateKey 32 bytes of entropy
	 * @param tweak a random byte: its lowest bit picks one of the two
	 *        representatives, its two highest fill the representative's two
	 *        unused bits
	 */
	public static byte[][] scalarBaseMult(byte[] privateKey, int tweak) {
		if(privateKey.length != 32) {
			throw new IllegalArgumentException("A private key of 32 bytes");
		}
		final BigInteger u = dirtyPublicKey(privateKey);
		final byte[] representative = representativeOf(u, tweak);
		if(representative == null) {
			return null;
		}
		return new byte[][] { Ed25519.encodeLittleEndian(u), representative };
	}

	/** The Curve25519 public key (the Montgomery u coordinate) that a representative stands for. */
	public static byte[] representativeToPublicKey(byte[] representative) {
		if(representative.length != 32) {
			throw new IllegalArgumentException("A representative of 32 bytes");
		}
		final byte[] r = representative.clone();
		r[31] &= 63;
		final BigInteger rr = Ed25519.decodeLittleEndian(r).mod(P);
		// w = -A / (1 + 2 r^2): 1 + 2 r^2 is never 0, since -1/2 is not a square
		final BigInteger denominator = BigInteger.ONE.add(TWO.multiply(rr).multiply(rr)).mod(P);
		final BigInteger w = A.negate().multiply(denominator.modInverse(P)).mod(P);
		final BigInteger gw = w.multiply(w).multiply(w).add(A.multiply(w).multiply(w)).add(w).mod(P);
		final BigInteger u = isSquare(gw) ? w : w.negate().subtract(A).mod(P);
		return Ed25519.encodeLittleEndian(u);
	}

	/**
	 * X25519 of a private key (clamped here, as X25519 clamps) and a public
	 * key, into out (32 bytes): false if the shared secret is zero.  For the
	 * key pairs of {@link #scalarBaseMult}, whose public keys the other end
	 * multiplies by the cofactor, and for ordinary Curve25519 keys.
	 */
	public static boolean sharedSecret(byte[] privateKey, byte[] publicKey, byte[] out) {
		return X25519.calculateAgreement(privateKey, 0, publicKey, 0, out, 0);
	}

	/*
	 * clamp(k) * B + (a point of order 8 chosen by k[0] & 7), as u: the
	 * cofactor is deliberately not cleared.
	 */
	static BigInteger dirtyPublicKey(byte[] privateKey) {
		final byte[] clamped = Ed25519.clampScalar(privateKey);
		final Ed25519.Point pk = Ed25519.BASE.multiply(Ed25519.decodeLittleEndian(clamped).mod(Ed25519.L));
		final int c = privateKey[0] & 0xFF;
		final BigInteger x = selectLowOrder(LOP_X, SQRT_M1, c);
		final BigInteger y = selectLowOrder(LOP_Y, BigInteger.ONE, c + 2);
		final Ed25519.Point lop = new Ed25519.Point(x, y, BigInteger.ONE, x.multiply(y).mod(P));
		final Ed25519.Point sum = pk.add(lop);
		// u = (Z + Y) / (Z - Y)
		return sum.z.add(sum.y).multiply(sum.z.subtract(sum.y).mod(P).modInverse(P)).mod(P);
	}

	/* bit 1: k, bit 0: x (over k), bit 2: negated; 0 otherwise */
	private static BigInteger selectLowOrder(BigInteger x, BigInteger k, int cofactor) {
		BigInteger out = BigInteger.ZERO;
		if(((cofactor >> 1) & 1) != 0) {
			out = k;
		}
		if((cofactor & 1) != 0) {
			out = x;
		}
		if(((cofactor >> 2) & 1) != 0) {
			out = out.negate().mod(P);
		}
		return out;
	}

	/*
	 * The representative r of u, with r^2 = -u / (2 (u + A)) or, by the
	 * tweak's lowest bit, -(u + A) / (2 u): the root at most (p - 1) / 2.
	 * None if -2 u (u + A) is not a non-zero square.
	 */
	static byte[] representativeOf(BigInteger u, int tweak) {
		final BigInteger uPlusA = u.add(A).mod(P);
		final BigInteger t = u.multiply(uPlusA).multiply(TWO).negate().mod(P);
		if(t.signum() == 0 || !isSquare(t)) {
			return null;
		}
		final BigInteger invSqrt = sqrt(t.modInverse(P));
		final BigInteger numerator = ((tweak & 1) != 0) ? uPlusA : u;
		BigInteger r = numerator.multiply(invSqrt).mod(P);
		if(r.compareTo(P_MINUS_1_HALF) > 0) {
			r = P.subtract(r);
		}
		final byte[] out = Ed25519.encodeLittleEndian(r);
		out[31] |= (byte) (tweak & 0xC0);
		return out;
	}

	/* Euler's criterion; 0 counts as a square */
	static boolean isSquare(BigInteger a) {
		final BigInteger m = a.mod(P);
		return m.signum() == 0 || m.modPow(P_MINUS_1_HALF, P).equals(BigInteger.ONE);
	}

	/* A square root of a square, p = 5 mod 8 */
	private static BigInteger sqrt(BigInteger a) {
		final BigInteger candidate = a.modPow(P_PLUS_3_EIGHTHS, P);
		if(candidate.multiply(candidate).mod(P).equals(a.mod(P))) {
			return candidate;
		}
		return candidate.multiply(SQRT_M1).mod(P);
	}

	private static byte[] hex(String s) {
		final byte[] b = new byte[s.length() / 2];
		for(int i = 0; i < b.length; i++) {
			b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
		}
		return b;
	}
}
