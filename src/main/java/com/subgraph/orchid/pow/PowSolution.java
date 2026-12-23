package com.subgraph.orchid.pow;

/**
 * A solution of a {@link PowPuzzle}, as it goes in the PoW extension of
 * INTRODUCE1 (type 2): version 1, the nonce, the effort, the first 4 bytes
 * of the seed and the 16 bytes of the Equi-X solution.
 *
 * @since 3.5.0
 */
public final class PowSolution {
	public static final int EXTENSION_TYPE = 2;
	public static final int VERSION_V1 = 1;

	private final byte[] nonce;
	private final int effort;
	private final byte[] seedHead;
	private final byte[] solution;

	/**
	 * @param nonce 16 bytes
	 * @param seedHead the first 4 bytes of the seed
	 * @param solution the 8 Equi-X indexes, 16 bits each, little-endian
	 */
	public PowSolution(byte[] nonce, int effort, byte[] seedHead, byte[] solution) {
		if(nonce.length != 16 || seedHead.length != 4 || solution.length != 16) {
			throw new IllegalArgumentException("wrong lengths");
		}
		this.nonce = nonce.clone();
		this.effort = effort;
		this.seedHead = seedHead.clone();
		this.solution = solution.clone();
	}

	public byte[] getNonce() {
		return nonce.clone();
	}

	public int getEffort() {
		return effort;
	}

	public byte[] getSeedHead() {
		return seedHead.clone();
	}

	public byte[] getSolution() {
		return solution.clone();
	}

	/** The body of the INTRODUCE1 extension, 41 bytes (trn_cell_extension_pow). */
	public byte[] encodeExtensionBody() {
		final byte[] b = new byte[41];
		b[0] = VERSION_V1;
		System.arraycopy(nonce, 0, b, 1, 16);
		b[17] = (byte) (effort >>> 24);
		b[18] = (byte) (effort >>> 16);
		b[19] = (byte) (effort >>> 8);
		b[20] = (byte) effort;
		System.arraycopy(seedHead, 0, b, 21, 4);
		System.arraycopy(solution, 0, b, 25, 16);
		return b;
	}
}
