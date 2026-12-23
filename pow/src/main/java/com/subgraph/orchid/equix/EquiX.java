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

import java.util.Arrays;

/*
 * Equi-X: an asymmetric client puzzle, Equihash over a HashX function
 * (tevador's equix, as in Tor).  A solution is 8 indexes of 16 bits whose
 * HashX values sum to 0 modulo 2^60, in a fixed tree order.  The solver
 * is solver.c's: three stages of bucket sorting, in the same order, so that
 * it finds the same solutions in the same order as Tor's.
 */
final class EquiX {
	static final int NUM_IDX = 8;
	static final int MAX_SOLS = 8;
	private static final long STAGE1_MASK = (1L << 15) - 1;
	private static final long STAGE2_MASK = (1L << 30) - 1;
	private static final long FULL_MASK = (1L << 60) - 1;

	private static final int NCB = 256, NFB = 128, CBI = 336, FBI = 12;

	/* solver_heap: about 2.3 MB, reused from one solve to the next */
	private final int[] s1Count = new int[NCB];
	private final short[] s1Idx = new short[NCB * CBI];
	private final long[] s1Data = new long[NCB * CBI];
	private final int[] s2Count = new int[NCB];
	private final int[] s2Idx = new int[NCB * CBI];
	private final long[] s2Data = new long[NCB * CBI];
	private final int[] s3Count = new int[NCB];
	private final int[] s3Idx = new int[NCB * CBI];
	private final int[] s3Data = new int[NCB * CBI];
	private final int[] scCount = new int[NFB];
	private final short[] sc = new short[NFB * FBI];
	private final HashX.Lanes lanes = new HashX.Lanes();
	private final long[] hashes = new long[HashX.K];

	/*
	 * The solutions for a challenge, at most MAX_SOLS of 8 indexes each, or
	 * null if the challenge makes no HashX program (EQUIX_FAIL_CHALLENGE).
	 */
	int[][] solve(byte[] challenge) {
		final HashX h = HashX.make(challenge);
		if(h == null) {
			return null;
		}
		final int[][] out = new int[MAX_SOLS][];
		final int n = solve(h, out);
		return Arrays.copyOf(out, n);
	}

	int solve(HashX h, int[][] out) {
		stage0(h);
		stage1();
		stage2();
		return stage3(out);
	}

	private void stage0(HashX h) {
		Arrays.fill(s1Count, 0);
		for(int base = 0; base < 65536; base += HashX.K) {
			h.hashBatch(base, lanes, hashes);
			for(int j = 0; j < HashX.K; j++) {
				final long v = hashes[j];
				final int b = (int) (v & 255);
				final int it = s1Count[b];
				if(it >= CBI) {
					continue;
				}
				s1Count[b] = it + 1;
				s1Idx[b * CBI + it] = (short) (base + j);
				s1Data[b * CBI + it] = v >>> 8;
			}
		}
	}

	private void stage1() {
		Arrays.fill(s2Count, 0);
		for(int b = 0; b <= NCB / 2; b++) {
			final int cb = (-b) & 255;
			Arrays.fill(scCount, 0);
			final int cs = s1Count[cb];
			for(int it = 0; it < cs; it++) {
				final long v = s1Data[cb * CBI + it];
				final int fb = (int) (v & 127);
				final int fi = scCount[fb];
				if(fi < FBI) {
					scCount[fb] = fi + 1;
					sc[fb * FBI + fi] = (short) it;
				}
				if(cb == b) {
					pairs1(b, cb, it);
				}
			}
			if(cb != b) {
				final int bs = s1Count[b];
				for(int it = 0; it < bs; it++) {
					pairs1(b, cb, it);
				}
			}
		}
	}

	private void pairs1(int b, int cb, int it) {
		final long v = s1Data[b * CBI + it] + (b != 0 ? 1 : 0);
		final int fcb = (-(int) (v & 127)) & 127;
		final int fcs = scCount[fcb];
		for(int f = 0; f < fcs; f++) {
			final int ci = sc[fcb * FBI + f] & 0xFFFF;
			final long s = (v + s1Data[cb * CBI + ci]) >>> 7;
			final int b2 = (int) (s & 255);
			final int i2 = s2Count[b2];
			if(i2 >= CBI) {
				continue;
			}
			s2Count[b2] = i2 + 1;
			s2Idx[b2 * CBI + i2] = (it << 17) | (ci << 8) | b;
			s2Data[b2 * CBI + i2] = s >>> 8;
		}
	}

	private void stage2() {
		Arrays.fill(s3Count, 0);
		for(int b = 0; b <= NCB / 2; b++) {
			final int cb = (-b) & 255;
			Arrays.fill(scCount, 0);
			final int cs = s2Count[cb];
			for(int it = 0; it < cs; it++) {
				final long v = s2Data[cb * CBI + it];
				final int fb = (int) (v & 127);
				final int fi = scCount[fb];
				if(fi < FBI) {
					scCount[fb] = fi + 1;
					sc[fb * FBI + fi] = (short) it;
				}
				if(cb == b) {
					pairs2(b, cb, it);
				}
			}
			if(cb != b) {
				final int bs = s2Count[b];
				for(int it = 0; it < bs; it++) {
					pairs2(b, cb, it);
				}
			}
		}
	}

	private void pairs2(int b, int cb, int it) {
		final long v = s2Data[b * CBI + it] + (b != 0 ? 1 : 0);
		final int fcb = (-(int) (v & 127)) & 127;
		final int fcs = scCount[fcb];
		for(int f = 0; f < fcs; f++) {
			final int ci = sc[fcb * FBI + f] & 0xFFFF;
			final long s = (v + s2Data[cb * CBI + ci]) >>> 7;
			final int b3 = (int) (s & 255);
			final int i3 = s3Count[b3];
			if(i3 >= CBI) {
				continue;
			}
			s3Count[b3] = i3 + 1;
			s3Idx[b3 * CBI + i3] = (it << 17) | (ci << 8) | b;
			s3Data[b3 * CBI + i3] = (int) (s >>> 8);
		}
	}

	private int stage3(int[][] out) {
		int found = 0;
		for(int b = 0; b <= NCB / 2; b++) {
			final int cb = (-b) & 255;
			Arrays.fill(scCount, 0);
			final int cs = s3Count[cb];
			for(int it = 0; it < cs; it++) {
				final int v = s3Data[cb * CBI + it];
				final int fb = v & 127;
				final int fi = scCount[fb];
				if(fi < FBI) {
					scCount[fb] = fi + 1;
					sc[fb * FBI + fi] = (short) it;
				}
				if(cb == b) {
					found = pairs3(b, cb, it, out, found);
					if(found >= MAX_SOLS) {
						return found;
					}
				}
			}
			if(cb != b) {
				final int bs = s3Count[b];
				for(int it = 0; it < bs; it++) {
					found = pairs3(b, cb, it, out, found);
					if(found >= MAX_SOLS) {
						return found;
					}
				}
			}
		}
		return found;
	}

	private int pairs3(int b, int cb, int it, int[][] out, int found) {
		final int v = s3Data[b * CBI + it] + (b != 0 ? 1 : 0);
		final int fcb = (-(v & 127)) & 127;
		final int fcs = scCount[fcb];
		for(int f = 0; f < fcs; f++) {
			final int ci = sc[fcb * FBI + f] & 0xFFFF;
			final int s = (v + s3Data[cb * CBI + ci]) >>> 7;
			if((s & 0x7fff) == 0) {
				final int[] sol = new int[NUM_IDX];
				build(sol, s3Idx[b * CBI + it], s3Idx[cb * CBI + ci]);
				out[found++] = sol;
				if(found >= MAX_SOLS) {
					return found;
				}
			}
		}
		return found;
	}

	private void build1(int[] o, int off, int root) {
		final int b = root & 255, bi = (-b) & 255, l = root >>> 17, r = (root >>> 8) & 511;
		o[off] = s1Idx[b * CBI + l] & 0xFFFF;
		o[off + 1] = s1Idx[bi * CBI + r] & 0xFFFF;
		if(!(o[off] <= o[off + 1])) {
			swap(o, off, off + 1);
		}
	}

	private void build2(int[] o, int off, int root) {
		final int b = root & 255, bi = (-b) & 255, l = root >>> 17, r = (root >>> 8) & 511;
		build1(o, off, s2Idx[b * CBI + l]);
		build1(o, off + 2, s2Idx[bi * CBI + r]);
		if(!(pack2(o, off) <= pack2(o, off + 2))) {
			swap(o, off, off + 2);
			swap(o, off + 1, off + 3);
		}
	}

	private void build(int[] o, int left, int right) {
		build2(o, 0, left);
		build2(o, 4, right);
		if(Long.compareUnsigned(pack4(o, 0), pack4(o, 4)) > 0) {
			for(int k = 0; k < 4; k++) {
				swap(o, k, k + 4);
			}
		}
	}

	/* tree_cmp: indexes as little-endian integers (solver.h) */
	private static long pack2(int[] o, int off) {
		return ((long) o[off + 1] << 16) | o[off];
	}

	private static long pack4(int[] o, int off) {
		return ((long) o[off + 3] << 48) | ((long) o[off + 2] << 32) | ((long) o[off + 1] << 16) | o[off];
	}

	private static void swap(int[] o, int a, int b) {
		final int t = o[a];
		o[a] = o[b];
		o[b] = t;
	}

	/* equix_verify: true if the 8 indexes are a solution of the challenge */
	static boolean verify(byte[] challenge, int[] s) {
		if(s.length != NUM_IDX || !verifyOrder(s)) {
			return false;
		}
		final HashX h = HashX.make(challenge);
		if(h == null) {
			return false;
		}
		final long p0 = h.hash(s[0]) + h.hash(s[1]);
		if((p0 & STAGE1_MASK) != 0) {
			return false;
		}
		final long p1 = h.hash(s[2]) + h.hash(s[3]);
		if((p1 & STAGE1_MASK) != 0) {
			return false;
		}
		final long p4 = p0 + p1;
		if((p4 & STAGE2_MASK) != 0) {
			return false;
		}
		final long p2 = h.hash(s[4]) + h.hash(s[5]);
		if((p2 & STAGE1_MASK) != 0) {
			return false;
		}
		final long p3 = h.hash(s[6]) + h.hash(s[7]);
		if((p3 & STAGE1_MASK) != 0) {
			return false;
		}
		final long p5 = p2 + p3;
		if((p5 & STAGE2_MASK) != 0) {
			return false;
		}
		return ((p4 + p5) & FULL_MASK) == 0;
	}

	private static boolean verifyOrder(int[] s) {
		return Long.compareUnsigned(pack4(s, 0), pack4(s, 4)) <= 0
				&& pack2(s, 0) <= pack2(s, 2) && pack2(s, 4) <= pack2(s, 6)
				&& s[0] <= s[1] && s[2] <= s[3] && s[4] <= s[5] && s[6] <= s[7];
	}
}
