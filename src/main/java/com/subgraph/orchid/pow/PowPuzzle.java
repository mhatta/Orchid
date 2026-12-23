package com.subgraph.orchid.pow;

/**
 * A v1 puzzle of an onion service (hspow-spec v1): the service's blinded
 * public key of the descriptor's time period, the seed of its
 * <code>pow-params</code>, the effort to reach, and where to start.
 *
 * @since 3.5.0
 */
public final class PowPuzzle {
	public static final String TYPE_V1 = "v1";

	private final byte[] blindedId;
	private final byte[] seed;
	private final int effort;
	private final byte[] firstNonce;
	private final long deadlineNanos;

	/**
	 * @param blindedId 32 bytes
	 * @param seed 32 bytes
	 * @param effort the effort, unsigned 32 bits
	 * @param firstNonce 16 bytes, random
	 * @param deadlineNanos a System.nanoTime() after which to give up, or 0 for none
	 */
	public PowPuzzle(byte[] blindedId, byte[] seed, int effort, byte[] firstNonce, long deadlineNanos) {
		if(blindedId.length != 32 || seed.length != 32 || firstNonce.length != 16) {
			throw new IllegalArgumentException("wrong lengths");
		}
		this.blindedId = blindedId.clone();
		this.seed = seed.clone();
		this.effort = effort;
		this.firstNonce = firstNonce.clone();
		this.deadlineNanos = deadlineNanos;
	}

	public String getType() {
		return TYPE_V1;
	}

	public byte[] getBlindedId() {
		return blindedId.clone();
	}

	public byte[] getSeed() {
		return seed.clone();
	}

	/** The effort, unsigned 32 bits. */
	public int getEffort() {
		return effort;
	}

	public byte[] getFirstNonce() {
		return firstNonce.clone();
	}

	public long getDeadlineNanos() {
		return deadlineNanos;
	}

	/** Whether the deadline has passed. */
	public boolean isExpired() {
		return deadlineNanos != 0 && System.nanoTime() - deadlineNanos > 0;
	}

	/**
	 * The Equi-X challenge for a nonce: "Tor hs intro v1\0", the blinded
	 * id, the seed, the nonce and the effort (big-endian), 100 bytes.
	 */
	public byte[] challenge(byte[] nonce) {
		final byte[] c = new byte[100];
		final byte[] p = { 'T', 'o', 'r', ' ', 'h', 's', ' ', 'i', 'n', 't', 'r', 'o', ' ', 'v', '1', 0 };
		System.arraycopy(p, 0, c, 0, 16);
		System.arraycopy(blindedId, 0, c, 16, 32);
		System.arraycopy(seed, 0, c, 48, 32);
		System.arraycopy(nonce, 0, c, 80, 16);
		c[96] = (byte) (effort >>> 24);
		c[97] = (byte) (effort >>> 16);
		c[98] = (byte) (effort >>> 8);
		c[99] = (byte) effort;
		return c;
	}

	/** The next nonce, as Tor's increment_and_set_nonce(): plus one, little-endian. */
	public static void increment(byte[] nonce) {
		for(int i = 0; i < nonce.length; i++) {
			if(++nonce[i] != 0) {
				break;
			}
		}
	}
}
