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

/*
 * HashX: a family of hash functions, one per seed, each a random program of
 * 512 instructions (tevador's hashx, as configured in Tor: 8-byte output,
 * salt "HashX v1").  The program is generated as hashx_program_generate()
 * does, decision for decision, so that the same seed gives the same
 * program; it is run by an interpreter, over many inputs at once
 * (hashBatch), since one instruction at a time spends more time choosing
 * the operation than doing it.
 */
final class HashX {
	static final int UMULH_R = 0, SMULH_R = 1, MUL_R = 2, SUB_R = 3, XOR_R = 4, ADD_RS = 5,
			ROR_C = 6, ADD_C = 7, XOR_C = 8, TARGET = 9, BRANCH = 10;

	static final byte[] SALT = { 'H', 'a', 's', 'h', 'X', ' ', 'v', '1', 0, 0, 0, 0, 0, 0, 0, 0 };

	/* The program, and the keys of the SipHash that makes the registers */
	final int size;
	final int[] op = new int[512], src = new int[512], dst = new int[512];
	final long[] imm = new long[512];		// sign-extended imm32
	final int[] immBits = new int[512];		// imm32 as is
	final long k0, k1, k2, k3;

	private HashX(int size, long k0, long k1, long k2, long k3) {
		this.size = size;
		this.k0 = k0; this.k1 = k1; this.k2 = k2; this.k3 = k3;
	}

	/* The function for this seed, or null if the seed makes no acceptable program (hashx_make: HASHX_FAIL_SEED) */
	static HashX make(byte[] seed, int off, int len) {
		final byte[] keys = new Blake2b(64, SALT).update(seed, off, len).digest();
		final long[] genKey = { Blake2b.load64(keys, 0), Blake2b.load64(keys, 8), Blake2b.load64(keys, 16), Blake2b.load64(keys, 24) };
		final Generator g = new Generator(genKey);
		final HashX h = new HashX(0, Blake2b.load64(keys, 32), Blake2b.load64(keys, 40), Blake2b.load64(keys, 48), Blake2b.load64(keys, 56));
		final int n = g.generate(h);
		if(n < 0) {
			return null;
		}
		final HashX done = new HashX(n, h.k0, h.k1, h.k2, h.k3);
		System.arraycopy(h.op, 0, done.op, 0, n);
		System.arraycopy(h.src, 0, done.src, 0, n);
		System.arraycopy(h.dst, 0, done.dst, 0, n);
		System.arraycopy(h.imm, 0, done.imm, 0, n);
		System.arraycopy(h.immBits, 0, done.immBits, 0, n);
		return done;
	}

	static HashX make(byte[] seed) {
		return make(seed, 0, seed.length);
	}

	// ---- SipHash ----

	static long siphash13Ctr(long input, long v0, long v1, long v2, long v3) {
		v3 ^= input;
		v0 += v1; v1 = Long.rotateLeft(v1, 13); v1 ^= v0; v0 = Long.rotateLeft(v0, 32); v2 += v3; v3 = Long.rotateLeft(v3, 16); v3 ^= v2; v0 += v3; v3 = Long.rotateLeft(v3, 21); v3 ^= v0; v2 += v1; v1 = Long.rotateLeft(v1, 17); v1 ^= v2; v2 = Long.rotateLeft(v2, 32);
		v0 ^= input;
		v2 ^= 0xff;
		for(int i = 0; i < 3; i++) {
			v0 += v1; v1 = Long.rotateLeft(v1, 13); v1 ^= v0; v0 = Long.rotateLeft(v0, 32); v2 += v3; v3 = Long.rotateLeft(v3, 16); v3 ^= v2; v0 += v3; v3 = Long.rotateLeft(v3, 21); v3 ^= v0; v2 += v1; v1 = Long.rotateLeft(v1, 17); v1 ^= v2; v2 = Long.rotateLeft(v2, 32);
		}
		return (v0 ^ v1) ^ (v2 ^ v3);
	}

	/* hashx_siphash24_ctr_state512: the 8 registers for an input, into r[base + k * stride] */
	void initRegisters(long input, long[] r, int base, int stride) {
		long v0 = k0, v1 = k1, v2 = k2, v3 = k3;
		v1 ^= 0xee;
		v3 ^= input;
		for(int i = 0; i < 2; i++) {
			v0 += v1; v1 = Long.rotateLeft(v1, 13); v1 ^= v0; v0 = Long.rotateLeft(v0, 32); v2 += v3; v3 = Long.rotateLeft(v3, 16); v3 ^= v2; v0 += v3; v3 = Long.rotateLeft(v3, 21); v3 ^= v0; v2 += v1; v1 = Long.rotateLeft(v1, 17); v1 ^= v2; v2 = Long.rotateLeft(v2, 32);
		}
		v0 ^= input;
		v2 ^= 0xee;
		for(int i = 0; i < 4; i++) {
			v0 += v1; v1 = Long.rotateLeft(v1, 13); v1 ^= v0; v0 = Long.rotateLeft(v0, 32); v2 += v3; v3 = Long.rotateLeft(v3, 16); v3 ^= v2; v0 += v3; v3 = Long.rotateLeft(v3, 21); v3 ^= v0; v2 += v1; v1 = Long.rotateLeft(v1, 17); v1 ^= v2; v2 = Long.rotateLeft(v2, 32);
		}
		r[base] = v0; r[base + stride] = v1; r[base + 2 * stride] = v2; r[base + 3 * stride] = v3;
		v1 ^= 0xdd;
		for(int i = 0; i < 4; i++) {
			v0 += v1; v1 = Long.rotateLeft(v1, 13); v1 ^= v0; v0 = Long.rotateLeft(v0, 32); v2 += v3; v3 = Long.rotateLeft(v3, 16); v3 ^= v2; v0 += v3; v3 = Long.rotateLeft(v3, 21); v3 ^= v0; v2 += v1; v1 = Long.rotateLeft(v1, 17); v1 ^= v2; v2 = Long.rotateLeft(v2, 32);
		}
		r[base + 4 * stride] = v0; r[base + 5 * stride] = v1; r[base + 6 * stride] = v2; r[base + 7 * stride] = v3;
	}

	/* The 8-byte output from the registers after the program (HASHX_SIZE 8): r0 ^ r4 after a SipRound on each half */
	long finish(long r0, long r1, long r2, long r3, long r4, long r5, long r6, long r7) {
		r0 += k0; r1 += k1; r6 += k2; r7 += k3;
		r0 += r1; r1 = Long.rotateLeft(r1, 13); r1 ^= r0; r0 = Long.rotateLeft(r0, 32); r2 += r3; r3 = Long.rotateLeft(r3, 16); r3 ^= r2; r0 += r3; r3 = Long.rotateLeft(r3, 21); r3 ^= r0; r2 += r1; r1 = Long.rotateLeft(r1, 17); r1 ^= r2; r2 = Long.rotateLeft(r2, 32);
		r4 += r5; r5 = Long.rotateLeft(r5, 13); r5 ^= r4; r4 = Long.rotateLeft(r4, 32); r6 += r7; r7 = Long.rotateLeft(r7, 16); r7 ^= r6; r4 += r7; r7 = Long.rotateLeft(r7, 21); r7 ^= r4; r6 += r5; r5 = Long.rotateLeft(r5, 17); r5 ^= r6; r6 = Long.rotateLeft(r6, 32);
		return r0 ^ r4;
	}

	// ---- 128-bit products, without Math.multiplyHigh (Java 9) ----

	static long umulh(long a, long b) {
		final long al = a & 0xFFFFFFFFL, ah = a >>> 32, bl = b & 0xFFFFFFFFL, bh = b >>> 32;
		final long x00 = al * bl, x01 = al * bh, x10 = ah * bl, x11 = ah * bh;
		final long m1 = (x10 & 0xFFFFFFFFL) + (x01 & 0xFFFFFFFFL) + (x00 >>> 32);
		final long m2 = (x10 >>> 32) + (x01 >>> 32) + (x11 & 0xFFFFFFFFL) + (m1 >>> 32);
		final long m3 = (x11 >>> 32) + (m2 >>> 32);
		return (m3 << 32) + (m2 & 0xFFFFFFFFL);
	}

	static long smulh(long a, long b) {
		long hi = umulh(a, b);
		if(a < 0) {
			hi -= b;
		}
		if(b < 0) {
			hi -= a;
		}
		return hi;
	}

	// ---- one input ----

	long hash(long input) {
		final long[] r = new long[8];
		initRegisters(input, r, 0, 1);
		int target = 0, result = 0;
		boolean branchEnable = true;
		for(int i = 0; i < size; i++) {
			final int d = dst[i], s = src[i];
			switch(op[i]) {
			case UMULH_R: r[d] = umulh(r[d], r[s]); result = (int) r[d]; break;
			case SMULH_R: r[d] = smulh(r[d], r[s]); result = (int) r[d]; break;
			case MUL_R: r[d] *= r[s]; break;
			case SUB_R: r[d] -= r[s]; break;
			case XOR_R: r[d] ^= r[s]; break;
			case ADD_RS: r[d] += r[s] << immBits[i]; break;
			case ROR_C: r[d] = Long.rotateRight(r[d], immBits[i]); break;
			case ADD_C: r[d] += imm[i]; break;
			case XOR_C: r[d] ^= imm[i]; break;
			case TARGET: target = i; break;
			case BRANCH:
				if(branchEnable && (result & immBits[i]) == 0) {
					branchEnable = false;
					i = target;
				}
				break;
			default: throw new IllegalStateException();
			}
		}
		return finish(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]);
	}

	// ---- many inputs: each instruction over K lanes ----

	static final int K = 256;

	static final class Lanes {
		final long[] r = new long[8 * K];
		final int[] result = new int[K];
		final boolean[] enabled = new boolean[K];
		final int[] subset = new int[K];
	}

	/* out[j] = hash(first + j) for j < K */
	void hashBatch(long first, Lanes l, long[] out) {
		final long[] r = l.r;
		for(int j = 0; j < K; j++) {
			initRegisters(first + j, r, j, K);
		}
		final int[] res = l.result;
		final boolean[] en = l.enabled;
		java.util.Arrays.fill(res, 0);
		java.util.Arrays.fill(en, true);
		int target = 0;
		for(int i = 0; i < size; i++) {
			final int d = dst[i] * K, s = src[i] * K;
			switch(op[i]) {
			case UMULH_R: for(int j = 0; j < K; j++) { final long x = umulh(r[d + j], r[s + j]); r[d + j] = x; res[j] = (int) x; } break;
			case SMULH_R: for(int j = 0; j < K; j++) { final long x = smulh(r[d + j], r[s + j]); r[d + j] = x; res[j] = (int) x; } break;
			case MUL_R: for(int j = 0; j < K; j++) { r[d + j] *= r[s + j]; } break;
			case SUB_R: for(int j = 0; j < K; j++) { r[d + j] -= r[s + j]; } break;
			case XOR_R: for(int j = 0; j < K; j++) { r[d + j] ^= r[s + j]; } break;
			case ADD_RS: { final int sh = immBits[i]; for(int j = 0; j < K; j++) { r[d + j] += r[s + j] << sh; } break; }
			case ROR_C: { final int sh = immBits[i]; for(int j = 0; j < K; j++) { r[d + j] = Long.rotateRight(r[d + j], sh); } break; }
			case ADD_C: { final long c = imm[i]; for(int j = 0; j < K; j++) { r[d + j] += c; } break; }
			case XOR_C: { final long c = imm[i]; for(int j = 0; j < K; j++) { r[d + j] ^= c; } break; }
			case TARGET: target = i; break;
			case BRANCH: {
				// The lanes that take the branch run the instructions after the target again, once
				final int mask = immBits[i];
				int n = 0;
				for(int j = 0; j < K; j++) {
					if(en[j] && (res[j] & mask) == 0) {
						en[j] = false;
						l.subset[n++] = j;
					}
				}
				if(n > 0) {
					runLanes(target + 1, i, l, n);
				}
				break;
			}
			default: throw new IllegalStateException();
			}
		}
		for(int j = 0; j < K; j++) {
			out[j] = finish(r[j], r[K + j], r[2 * K + j], r[3 * K + j], r[4 * K + j], r[5 * K + j], r[6 * K + j], r[7 * K + j]);
		}
	}

	/* Instructions [from, to) for the lanes in l.subset[0..n) */
	private void runLanes(int from, int to, Lanes l, int n) {
		final long[] r = l.r;
		final int[] res = l.result, lanes = l.subset;
		for(int i = from; i < to; i++) {
			final int d = dst[i] * K, s = src[i] * K;
			switch(op[i]) {
			case UMULH_R: for(int q = 0; q < n; q++) { final int j = lanes[q]; final long x = umulh(r[d + j], r[s + j]); r[d + j] = x; res[j] = (int) x; } break;
			case SMULH_R: for(int q = 0; q < n; q++) { final int j = lanes[q]; final long x = smulh(r[d + j], r[s + j]); r[d + j] = x; res[j] = (int) x; } break;
			case MUL_R: for(int q = 0; q < n; q++) { final int j = lanes[q]; r[d + j] *= r[s + j]; } break;
			case SUB_R: for(int q = 0; q < n; q++) { final int j = lanes[q]; r[d + j] -= r[s + j]; } break;
			case XOR_R: for(int q = 0; q < n; q++) { final int j = lanes[q]; r[d + j] ^= r[s + j]; } break;
			case ADD_RS: { final int sh = immBits[i]; for(int q = 0; q < n; q++) { final int j = lanes[q]; r[d + j] += r[s + j] << sh; } break; }
			case ROR_C: { final int sh = immBits[i]; for(int q = 0; q < n; q++) { final int j = lanes[q]; r[d + j] = Long.rotateRight(r[d + j], sh); } break; }
			case ADD_C: { final long c = imm[i]; for(int q = 0; q < n; q++) { r[d + lanes[q]] += c; } break; }
			case XOR_C: { final long c = imm[i]; for(int q = 0; q < n; q++) { r[d + lanes[q]] ^= c; } break; }
			default: break;	// TARGET; no BRANCH between a target and its branch
			}
		}
	}

	// ---- the program generator (program.c) ----

	private static final int TARGET_CYCLE = 192;
	private static final int REQUIREMENT_SIZE = 512;
	private static final int REQUIREMENT_MUL_COUNT = 192;
	private static final int REQUIREMENT_LATENCY = 195;
	private static final int REGISTER_NEEDS_DISPLACEMENT = 5;
	private static final int PORT_MAP_SIZE = TARGET_CYCLE + 4;
	private static final int MAX_RETRIES = 1;
	private static final int LOG2_BRANCH_PROB = 4;
	private static final long BRANCH_MASK = 0x80000000L;
	private static final long U32_MAX = 0xFFFFFFFFL;

	private static final int PORT_NONE = 0, PORT_P0 = 1, PORT_P1 = 2, PORT_P5 = 4,
			PORT_P01 = PORT_P0 | PORT_P1, PORT_P05 = PORT_P0 | PORT_P5, PORT_P015 = PORT_P0 | PORT_P1 | PORT_P5;

	private static final class Template {
		final int type, latency, uop1, uop2, group;
		final long immediateMask;
		final boolean immCanBe0, distinctDst, opParSrc, hasSrc, hasDst;

		Template(int type, int latency, int uop1, int uop2, long immediateMask, int group,
				boolean immCanBe0, boolean distinctDst, boolean opParSrc, boolean hasSrc, boolean hasDst) {
			this.type = type; this.latency = latency; this.uop1 = uop1; this.uop2 = uop2;
			this.immediateMask = immediateMask; this.group = group; this.immCanBe0 = immCanBe0;
			this.distinctDst = distinctDst; this.opParSrc = opParSrc; this.hasSrc = hasSrc; this.hasDst = hasDst;
		}
	}

	private static final Template TPL_UMULH_R = new Template(UMULH_R, 4, PORT_P1, PORT_P5, 0, UMULH_R, false, false, false, true, true);
	private static final Template TPL_SMULH_R = new Template(SMULH_R, 4, PORT_P1, PORT_P5, 0, SMULH_R, false, false, false, true, true);
	private static final Template TPL_MUL_R = new Template(MUL_R, 3, PORT_P1, PORT_NONE, 0, MUL_R, false, true, true, true, true);
	private static final Template TPL_SUB_R = new Template(SUB_R, 1, PORT_P015, PORT_NONE, 0, ADD_RS, false, true, true, true, true);
	private static final Template TPL_XOR_R = new Template(XOR_R, 1, PORT_P015, PORT_NONE, 0, XOR_R, false, true, true, true, true);
	private static final Template TPL_ADD_RS = new Template(ADD_RS, 1, PORT_P01, PORT_NONE, 3, ADD_RS, true, true, true, true, true);
	private static final Template TPL_ROR_C = new Template(ROR_C, 1, PORT_P05, PORT_NONE, 63, ROR_C, false, true, false, false, true);
	private static final Template TPL_ADD_C = new Template(ADD_C, 1, PORT_P015, PORT_NONE, U32_MAX, ADD_C, false, true, false, false, true);
	private static final Template TPL_XOR_C = new Template(XOR_C, 1, PORT_P015, PORT_NONE, U32_MAX, XOR_C, false, true, false, false, true);
	private static final Template TPL_TARGET = new Template(TARGET, 1, PORT_P015, PORT_P015, 0, TARGET, false, true, false, false, false);
	private static final Template TPL_BRANCH = new Template(BRANCH, 1, PORT_P015, PORT_P015, BRANCH_MASK, BRANCH, false, true, false, false, false);

	private static final Template[] INSTR_LOOKUP = { TPL_ROR_C, TPL_XOR_C, TPL_ADD_C, TPL_ADD_C, TPL_SUB_R, TPL_XOR_R, TPL_XOR_C, TPL_ADD_RS };
	private static final Template[] WIDE_MUL_LOOKUP = { TPL_SMULH_R, TPL_UMULH_R };

	private static final class Item {
		final Template[] templates;
		final int mask0, mask1;
		final boolean duplicates;

		Item(Template[] templates, int mask0, int mask1, boolean duplicates) {
			this.templates = templates; this.mask0 = mask0; this.mask1 = mask1; this.duplicates = duplicates;
		}
	}

	private static final Item ITEM_MUL = new Item(new Template[] { TPL_MUL_R }, 0, 0, true);
	private static final Item ITEM_TARGET = new Item(new Template[] { TPL_TARGET }, 0, 0, true);
	private static final Item ITEM_BRANCH = new Item(new Template[] { TPL_BRANCH }, 0, 0, true);
	private static final Item ITEM_WIDE_MUL = new Item(WIDE_MUL_LOOKUP, 1, 1, true);
	private static final Item ITEM_ANY = new Item(INSTR_LOOKUP, 7, 3, false);

	private static final Item[] PROGRAM_LAYOUT = {
		ITEM_MUL, ITEM_TARGET, ITEM_ANY, ITEM_MUL, ITEM_ANY, ITEM_ANY, ITEM_MUL, ITEM_ANY, ITEM_ANY,
		ITEM_MUL, ITEM_ANY, ITEM_ANY, ITEM_WIDE_MUL, ITEM_ANY, ITEM_ANY, ITEM_MUL, ITEM_ANY, ITEM_ANY,
		ITEM_MUL, ITEM_BRANCH, ITEM_ANY, ITEM_MUL, ITEM_ANY, ITEM_ANY, ITEM_WIDE_MUL, ITEM_ANY, ITEM_ANY,
		ITEM_MUL, ITEM_ANY, ITEM_ANY, ITEM_MUL, ITEM_ANY, ITEM_ANY, ITEM_MUL, ITEM_ANY, ITEM_ANY,
	};

	/* siphash_rng */
	private static final class Rng {
		final long v0, v1, v2, v3;
		long counter;
		long buffer8, buffer32;
		int count8, count32;

		Rng(long[] k) {
			v0 = k[0]; v1 = k[1]; v2 = k[2]; v3 = k[3];
		}

		int u8() {
			if(count8 == 0) {
				buffer8 = siphash13Ctr(counter, v0, v1, v2, v3);
				counter++;
				count8 = 8;
			}
			count8--;
			return (int) ((buffer8 >>> (count8 * 8)) & 0xFF);
		}

		long u32() {
			if(count32 == 0) {
				buffer32 = siphash13Ctr(counter, v0, v1, v2, v3);
				counter++;
				count32 = 2;
			}
			count32--;
			return (buffer32 >>> (count32 * 32)) & U32_MAX;
		}
	}

	private static final class Generator {
		int cycle, subCycle, mulCount, latency;
		boolean chainMul;
		final Rng gen;
		final int[] regLatency = new int[8], regLastOp = new int[8];
		final long[] regLastOpPar = new long[8];
		final int[][] ports = new int[PORT_MAP_SIZE][3];

		/* The instruction being made: the C code keeps it between attempts, and so does this */
		int iOpcode, iSrc, iDst;
		long iImm32, iOpPar;

		Generator(long[] key) {
			gen = new Rng(key);
			for(int i = 0; i < 8; i++) {
				regLastOp[i] = -1;
				regLatency[i] = 0;
				regLastOpPar[i] = U32_MAX;
			}
		}

		private Template selectTemplate(int lastInstr, int attempt) {
			final Item item = PROGRAM_LAYOUT[subCycle % 36];
			Template tpl;
			do {
				final int index = (item.mask0 != 0) ? gen.u8() & (attempt > 0 ? item.mask1 : item.mask0) : 0;
				tpl = item.templates[index];
			} while(!item.duplicates && tpl.group == lastInstr);
			return tpl;
		}

		private long branchMask() {
			long mask = 0;
			int popcnt = 0;
			while(popcnt < LOG2_BRANCH_PROB) {
				final int bit = gen.u8() % 32;
				final long bitmask = 1L << bit;
				if((mask & bitmask) == 0) {
					mask |= bitmask;
					popcnt++;
				}
			}
			return mask;
		}

		private void instrFromTemplate(Template tpl) {
			iOpcode = tpl.type;
			if(tpl.immediateMask != 0) {
				if(tpl.immediateMask == BRANCH_MASK) {
					iImm32 = branchMask();
				} else {
					do {
						iImm32 = gen.u32() & tpl.immediateMask;
					} while(iImm32 == 0 && !tpl.immCanBe0);
				}
			}
			if(!tpl.opParSrc) {
				if(tpl.distinctDst) {
					iOpPar = U32_MAX;
				} else {
					iOpPar = gen.u32();
				}
			}
			if(!tpl.hasSrc) {
				iSrc = -1;
			}
			if(!tpl.hasDst) {
				iDst = -1;
			}
		}

		/* select_register: the chosen register, or -1 */
		private int selectRegister(int[] available, int count) {
			if(count == 0) {
				return -1;
			}
			final int index = (count > 1) ? (int) (gen.u32() % count) : 0;
			return available[index];
		}

		private boolean selectDestination(Template tpl, int atCycle) {
			final int[] available = new int[8];
			int count = 0;
			for(int i = 0; i < 8; i++) {
				boolean ok = regLatency[i] <= atCycle;
				ok &= (!tpl.distinctDst) | (i != iSrc);
				ok &= chainMul | (tpl.group != MUL_R) | (regLastOp[i] != MUL_R);
				ok &= (regLastOp[i] != tpl.group) | (regLastOpPar[i] != iOpPar);
				ok &= (iOpcode != ADD_RS) | (i != REGISTER_NEEDS_DISPLACEMENT);
				available[count] = ok ? i : 0;
				count += ok ? 1 : 0;
			}
			final int reg = selectRegister(available, count);
			if(reg < 0) {
				return false;
			}
			iDst = reg;
			return true;
		}

		private boolean selectSource(Template tpl, int atCycle) {
			final int[] available = new int[8];
			int count = 0;
			for(int i = 0; i < 8; i++) {
				if(regLatency[i] <= atCycle) {
					available[count++] = i;
				}
			}
			if(count == 2 && iOpcode == ADD_RS) {
				if(available[0] == REGISTER_NEEDS_DISPLACEMENT || available[1] == REGISTER_NEEDS_DISPLACEMENT) {
					iOpPar = iSrc = REGISTER_NEEDS_DISPLACEMENT;
					return true;
				}
			}
			final int reg = selectRegister(available, count);
			if(reg < 0) {
				return false;
			}
			iSrc = reg;
			if(tpl.opParSrc) {
				iOpPar = iSrc;
			}
			return true;
		}

		private int scheduleUop(int uop, int fromCycle, boolean commit) {
			for(int c = fromCycle; c < PORT_MAP_SIZE; ++c) {
				if((uop & PORT_P5) != 0 && ports[c][2] == 0) {
					if(commit) {
						ports[c][2] = uop;
					}
					return c;
				}
				if((uop & PORT_P0) != 0 && ports[c][0] == 0) {
					if(commit) {
						ports[c][0] = uop;
					}
					return c;
				}
				if((uop & PORT_P1) != 0 && ports[c][1] == 0) {
					if(commit) {
						ports[c][1] = uop;
					}
					return c;
				}
			}
			return -1;
		}

		private int scheduleInstr(Template tpl, boolean commit) {
			if(tpl.uop2 == PORT_NONE) {
				return scheduleUop(tpl.uop1, cycle, commit);
			}
			for(int c = cycle; c < PORT_MAP_SIZE; ++c) {
				final int c1 = scheduleUop(tpl.uop1, c, false);
				final int c2 = scheduleUop(tpl.uop2, c, false);
				if(c1 >= 0 && c1 == c2) {
					if(commit) {
						scheduleUop(tpl.uop1, c, true);
						scheduleUop(tpl.uop2, c, true);
					}
					return c1;
				}
			}
			return -1;
		}

		/* Fills h's arrays; the program's size, or -1 if it misses the requirements */
		int generate(HashX h) {
			int codeSize = 0;
			int attempt = 0;
			int lastInstr = -1;
			while(codeSize < 512) {
				final Template tpl = selectTemplate(lastInstr, attempt);
				lastInstr = tpl.group;
				instrFromTemplate(tpl);
				int scheduleCycle = scheduleInstr(tpl, false);
				if(scheduleCycle < 0) {
					break;
				}
				chainMul = attempt > 0;
				if(tpl.hasSrc) {
					if(!selectSource(tpl, scheduleCycle)) {
						if(attempt++ < MAX_RETRIES) {
							continue;
						}
						subCycle += 3;
						cycle = subCycle / 3;
						attempt = 0;
						continue;
					}
				}
				if(tpl.hasDst) {
					if(!selectDestination(tpl, scheduleCycle)) {
						if(attempt++ < MAX_RETRIES) {
							continue;
						}
						subCycle += 3;
						cycle = subCycle / 3;
						attempt = 0;
						continue;
					}
				}
				attempt = 0;
				scheduleCycle = scheduleInstr(tpl, true);
				if(scheduleCycle < 0) {
					break;
				}
				if(scheduleCycle >= TARGET_CYCLE) {
					break;
				}
				if(tpl.hasDst) {
					final int retireCycle = scheduleCycle + tpl.latency;
					regLatency[iDst] = retireCycle;
					regLastOp[iDst] = tpl.group;
					regLastOpPar[iDst] = iOpPar;
					latency = Math.max(retireCycle, latency);
				}
				h.op[codeSize] = iOpcode;
				h.src[codeSize] = iSrc;
				h.dst[codeSize] = iDst;
				h.immBits[codeSize] = (int) iImm32;
				h.imm[codeSize] = (long) (int) iImm32;	// sign_extend_2s_compl
				codeSize++;
				mulCount += (iOpcode <= MUL_R) ? 1 : 0;
				++subCycle;
				subCycle += (tpl.uop2 != PORT_NONE) ? 1 : 0;
				cycle = subCycle / 3;
			}
			final boolean ok = codeSize == REQUIREMENT_SIZE && mulCount == REQUIREMENT_MUL_COUNT && latency == REQUIREMENT_LATENCY - 1;
			return ok ? codeSize : -1;
		}
	}
}
