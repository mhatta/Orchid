/*
 * Orchid PoW: a Java port of tevador's HashX and Equi-X, as in Tor
 * (src/ext/equix).  Copyright (c) 2020 tevador <tevador@gmail.com>;
 * port Copyright (c) 2026 Masayuki Hatta.
 *
 * This library is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License, version 3, as
 * published by the Free Software Foundation.  It is distributed WITHOUT ANY
 * WARRANTY; see the GNU Lesser General Public License for more details
 * (pow/LICENSE).
 */
package com.subgraph.orchid.equix;

import com.subgraph.orchid.pow.PowPuzzle;
import com.subgraph.orchid.pow.PowSolution;
import com.subgraph.orchid.pow.PowSolver;

/**
 * The v1 client puzzle of onion services in pure Java: Equi-X over the
 * challenge, and a BLAKE2b check of each solution against the effort, as
 * Tor's hs_pow_solve().  Found by Orchid through
 * {@link java.util.ServiceLoader} when this jar is on the class path.
 *
 * <p>A nonce takes some 16 ms on a 2.3 GHz x86 core with a JIT (JDK 21),
 * against some 6 ms for Tor with its HashX compiler; a puzzle of effort E
 * takes about E / 2 nonces.  One thread; each instance keeps 2.3 MB of
 * working memory, so a solver solves one puzzle at a time.
 */
public final class EquiXPowSolver implements PowSolver {
	private final EquiX equix = new EquiX();

	@Override
	public String getName() {
		return "Equi-X (Java)";
	}

	@Override
	public boolean supports(String type) {
		return PowPuzzle.TYPE_V1.equals(type);
	}

	@Override
	public synchronized PowSolution solve(PowPuzzle puzzle) throws InterruptedException {
		final byte[] nonce = puzzle.getFirstNonce();
		final byte[] seedHead = new byte[4];
		System.arraycopy(puzzle.getSeed(), 0, seedHead, 0, 4);
		final long effort = puzzle.getEffort() & 0xFFFFFFFFL;
		final int[][] sols = new int[EquiX.MAX_SOLS][];
		while(true) {
			if(Thread.interrupted()) {
				throw new InterruptedException();
			}
			if(puzzle.isExpired()) {
				return null;
			}
			final byte[] challenge = puzzle.challenge(nonce);
			final HashX h = HashX.make(challenge);
			if(h != null) {
				final int n = equix.solve(h, sols);
				for(int i = 0; i < n; i++) {
					final byte[] bytes = pack(sols[i]);
					if(meetsEffort(challenge, bytes, effort)) {
						return new PowSolution(nonce, puzzle.getEffort(), seedHead, bytes);
					}
				}
			}
			PowPuzzle.increment(nonce);
		}
	}

	/* R * E <= UINT32_MAX, R the first 4 bytes of BLAKE2b-32(challenge || solution), big-endian */
	static boolean meetsEffort(byte[] challenge, byte[] solution, long effort) {
		final byte[] r = new Blake2b(4, null).update(challenge).update(solution).digest();
		final long value = ((r[0] & 0xFFL) << 24) | ((r[1] & 0xFFL) << 16) | ((r[2] & 0xFFL) << 8) | (r[3] & 0xFFL);
		return Long.compareUnsigned(value * effort, 0xFFFFFFFFL) <= 0;
	}

	/* The 8 indexes, 16 bits each, little-endian */
	static byte[] pack(int[] s) {
		final byte[] b = new byte[16];
		for(int i = 0; i < 8; i++) {
			b[2 * i] = (byte) s[i];
			b[2 * i + 1] = (byte) (s[i] >>> 8);
		}
		return b;
	}

	/** Whether a solution is right for its puzzle, as a service checks it (for tests). */
	public static boolean verify(PowPuzzle puzzle, PowSolution solution) {
		final byte[] challenge = puzzle.challenge(solution.getNonce());
		final byte[] b = solution.getSolution();
		final int[] s = new int[8];
		for(int i = 0; i < 8; i++) {
			s[i] = (b[2 * i] & 0xFF) | ((b[2 * i + 1] & 0xFF) << 8);
		}
		return EquiX.verify(challenge, s) && meetsEffort(challenge, b, puzzle.getEffort() & 0xFFFFFFFFL);
	}
}
