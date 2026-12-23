package com.subgraph.orchid.equix;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.Test;

import com.subgraph.orchid.pow.PowPuzzle;
import com.subgraph.orchid.pow.PowSolution;

/* Tor's own vectors: test_crypto.c (hashx), test_crypto_slow.c (equix), test_hs_pow_slow.c (the puzzle) */
public class EquiXTest {
	static byte[] hex(String s) {
		final byte[] b = new byte[s.length() / 2];
		for(int i = 0; i < b.length; i++) {
			b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
		}
		return b;
	}

	static String hex(byte[] b) {
		final StringBuilder sb = new StringBuilder();
		for(byte x: b) {
			sb.append(String.format("%02x", x & 0xFF));
		}
		return sb.toString();
	}

	@Test
	public void testBlake2b() {
		// RFC 7693 appendix A: BLAKE2b-512("abc")
		assertEquals("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
				+ "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
				hex(new Blake2b(64, null).update("abc".getBytes(StandardCharsets.US_ASCII)).digest()));
		// Across a block boundary
		final byte[] m = new byte[300];
		final Blake2b a = new Blake2b(64, null).update(m);
		final Blake2b b = new Blake2b(64, null).update(m, 0, 128).update(m, 128, 1).update(m, 129, 171);
		assertArrayEquals(a.digest(), b.digest());
	}

	private static long load64(byte[] b) {
		return Blake2b.load64(b, 0);
	}

	@Test
	public void testHashXVectors() {
		final Object[][] v = {
			{ "", 0L, "466cc2021c268560" }, { "a", 0L, "b2a110ee695c475c" }, { "ab", 0L, "57c77f7e0d2c1727" },
			{ "abc", 0L, "ef560991338086d1" }, { "", 999L, "304068b62bc4874e" }, { "a", 999L, "c8b66a8eb4bba304" },
			{ "ab", 999L, "26c1f7031f0b3645" }, { "abc", 999L, "de84f9d286b39ab5" }, { "abc", -1L, "f756c266a3cb3b5a" },
		};
		for(Object[] t: v) {
			final HashX h = HashX.make(((String) t[0]).getBytes(StandardCharsets.US_ASCII));
			assertNotNull((String) t[0], h);
			assertEquals(t[0] +"/"+ t[1], load64(hex((String) t[2])), h.hash((Long) t[1]));
		}
	}

	@Test
	public void testTheBatchHashesAsOneAtATime() {
		final HashX h = HashX.make("abc".getBytes(StandardCharsets.US_ASCII));
		final HashX.Lanes lanes = new HashX.Lanes();
		final long[] out = new long[HashX.K];
		for(long base = 0; base < 65536; base += 4096) {
			h.hashBatch(base, lanes, out);
			for(int j = 0; j < HashX.K; j++) {
				assertEquals(h.hash(base + j), out[j]);
			}
		}
	}

	@Test
	public void testEquiXVectors() {
		final Object[][] v = {
			{ "zzz", new int[][] { { 0xae21, 0xd392, 0x3215, 0xdd9c, 0x2f08, 0x93df, 0x232c, 0xe5dc } } },
			{ "rrr", new int[][] { { 0x0873, 0x57a8, 0x73e0, 0x912e, 0x1ca8, 0xad96, 0x9abd, 0xd7de } } },
			{ "qqq", new int[0][] },
			{ "0123456789", new int[0][] },
			{ "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", new int[0][] },
			{ "", new int[][] { { 0x0098, 0x3a4d, 0xc489, 0xcfba, 0x7ef3, 0xa498, 0xa00f, 0xec20 },
					{ 0x78d8, 0x8611, 0xa4df, 0xec19, 0x0927, 0xa729, 0x842f, 0xf771 },
					{ 0x54b5, 0xcc11, 0x1593, 0xe624, 0x9357, 0xb339, 0xb138, 0xed99 } } },
			{ "a", new int[][] { { 0x4b38, 0x8c81, 0x9255, 0xad99, 0x5ce7, 0xeb3e, 0xc635, 0xee38 },
					{ 0x3f9e, 0x659b, 0x9ae6, 0xb891, 0x63ae, 0x777c, 0x06ca, 0xc593 },
					{ 0x2227, 0xa173, 0x365a, 0xb47d, 0x1bb2, 0xa077, 0x0d5e, 0xf25f } } },
			{ "abc", new int[][] { { 0x371f, 0x8865, 0x8189, 0xfbc3, 0x26df, 0xe4c0, 0xab39, 0xfe5a },
					{ 0x2101, 0xb88f, 0xc525, 0xccb3, 0x5785, 0xa41e, 0x4fba, 0xed18 } } },
			{ "abce", new int[][] { { 0x4fca, 0x72eb, 0x101f, 0xafab, 0x1add, 0x2d71, 0x75a3, 0xc978 },
					{ 0x17f1, 0x7aa6, 0x23e3, 0xab00, 0x7e2f, 0x917e, 0x16da, 0xda9e },
					{ 0x70ee, 0x7757, 0x8a54, 0xbd2b, 0x90e4, 0xe31e, 0x2085, 0xe47e },
					{ 0x62c5, 0x86d1, 0x5752, 0xe1f0, 0x12da, 0x8f33, 0x7336, 0xf161 } } },
			{ "01234567890123456789", new int[][] { { 0x4803, 0x6775, 0xc5c9, 0xd1b0, 0x1bc3, 0xe4f6, 0x4027, 0xf5ad },
					{ 0x5a8a, 0x9542, 0xef99, 0xf0b9, 0x4905, 0x4e29, 0x2da5, 0xfbd5 },
					{ 0x4c79, 0xc935, 0x2bcb, 0xcd0f, 0x0362, 0x9fa9, 0xa62e, 0xf83a },
					{ 0x5878, 0x6edf, 0x1e00, 0xf5e3, 0x43de, 0x9212, 0xd01e, 0xfd11 },
					{ 0x0b69, 0x2d17, 0x01be, 0x6cb4, 0x0fba, 0x4a9e, 0x8d75, 0xa50f } } },
		};
		final EquiX e = new EquiX();
		for(Object[] t: v) {
			final byte[] challenge = ((String) t[0]).getBytes(StandardCharsets.US_ASCII);
			final int[][] expected = (int[][]) t[1];
			int[][] got = e.solve(challenge);
			if(got == null) {
				got = new int[0][];		// a challenge with no program has no solution
			}
			assertEquals(t[0].toString(), expected.length, got.length);
			for(int i = 0; i < expected.length; i++) {
				assertArrayEquals(t[0] +" #"+ i, expected[i], got[i]);
				assertTrue(EquiX.verify(challenge, got[i]));
			}
		}
		// A solution of another challenge, or a wrong order, fails
		assertFalse(EquiX.verify("zzy".getBytes(StandardCharsets.US_ASCII), new int[] { 0xae21, 0xd392, 0x3215, 0xdd9c, 0x2f08, 0x93df, 0x232c, 0xe5dc }));
		assertFalse(EquiX.verify("zzz".getBytes(StandardCharsets.US_ASCII), new int[] { 0xd392, 0xae21, 0x3215, 0xdd9c, 0x2f08, 0x93df, 0x232c, 0xe5dc }));
	}

	/* test_hs_pow_slow.c: effort, the first nonce, seed, blinded id, the nonce found, the solution */
	static final String[][] POW = {
		{ "0", "55555555555555555555555555555555", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111111111111111111111111111111111111111111111111111", "55555555555555555555555555555555", "4312f87ceab844c78e1c793a913812d7" },
		{ "1", "55555555555555555555555555555555", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111111111111111111111111111111111111111111111111111", "55555555555555555555555555555555", "84355542ab2b3f79532ef055144ac5ab" },
		{ "1", "55555555555555555555555555555555", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111111111111111111111111111111111111111111111111110", "55555555555555555555555555555555", "115e4b70da858792fc205030b8c83af9" },
		{ "2", "55555555555555555555555555555555", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111111111111111111111111111111111111111111111111111", "55555555555555555555555555555555", "4600a93a535ed76dc746c99942ab7de2" },
		{ "10", "55555555555555555555555555555555", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111111111111111111111111111111111111111111111111111", "56555555555555555555555555555555", "128bbda5df2929c3be086de2aad34aed" },
		{ "10", "ffffffffffffffffffffffffffffffff", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111111111111111111111111111111111111111111111111111", "01000000000000000000000000000000", "203af985537fadb23f3ed5873b4c81ce" },
		{ "1337", "7fffffffffffffffffffffffffffffff", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "4111111111111111111111111111111111111111111111111111111111111111", "01000000000000000000000000000000", "31c377cb72796ed80ae77df6ac1d6bfd" },
		{ "31337", "34a20000000000000000000000000000", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111111111111111111111111111111111111111111111111111", "36a20000000000000000000000000000", "ca6899b91113aaf7536f28db42526bff" },
		{ "100", "55555555555555555555555555555555", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111111111111111111111111111111111111111111111111111", "56555555555555555555555555555555", "3a4122a240bd7abfc922ab3cbb9479ed" },
		{ "1000", "d3555555555555555555555555555555", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111111111111111111111111111111111111111111111111111", "d4555555555555555555555555555555", "338cc08f57697ce8ac2e4b453057d6e9" },
		{ "10000", "c5715555555555555555555555555555", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111111111111111111111111111111111111111111111111111", "c8715555555555555555555555555555", "9f2d3d4ed831ac96ad34c25fb59ff3e2" },
		{ "100000", "418d5655555555555555555555555555", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111111111111111111111111111111111111111111111111111", "428d5655555555555555555555555555", "9863f3acd2d15adfd244a7ca61d4c6ff" },
		{ "1000000", "58217255555555555555555555555555", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "1111111111111111111111111111111111111111111111111111111111111111", "59217255555555555555555555555555", "0f3db97b9cac20c1771680a1a34848d3" },
		{ "1", "d0aec1669384bfe5ed39cd724d6c7954", "c52be1f8a5e6cc3b8fb71cfdbe272cbc91d4d035400f2f94fb0d0074794e0a07", "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed", "d1aec1669384bfe5ed39cd724d6c7954", "462606e5f8c2f3f844127b8bfdd6b4ff" },
		{ "1", "b4d0e611e6935750fcf9406aae131f62", "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f", "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed", "b4d0e611e6935750fcf9406aae131f62", "9f3fbd50b1a83fb63284bde44318c0fd" },
		{ "1", "b4d0e611e6935750fcf9406aae131f62", "9dfbd06d86fed8e12de3ab214e1a63ea61f46253fe08346a20378da70c4a327d", "bec632eb76123956f99a06d394fcbee8f135b8ed01f2e90aabe404cb0346744a", "b4d0e611e6935750fcf9406aae131f62", "161baa7490356292d020065fdbe55ffc" },
		{ "1", "40559fdbc34326d9d2f18ed277469c63", "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f", "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed", "40559fdbc34326d9d2f18ed277469c63", "fa649c6a2c5c0bb6a3511b9ea4b448d1" },
		{ "10000", "34569fdbc34326d9d2f18ed277469c63", "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f", "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed", "36569fdbc34326d9d2f18ed277469c63", "2802951e623c74adc443ab93e99633ee" },
		{ "100000", "2cff9fdbc34326d9d2f18ed277469c63", "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f", "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed", "2eff9fdbc34326d9d2f18ed277469c63", "400cb091139f86b352119f6e131802d6" },
		{ "1000000", "5243b3dbc34326d9d2f18ed277469c63", "86fb0acf4932cda44dbb451282f415479462dd10cb97ff5e7e8e2a53c3767a7f", "bfd298428562e530c52bdb36d81a0e293ef4a0e94d787f0f8c0c611f4f9e78ed", "5543b3dbc34326d9d2f18ed277469c63", "b47c718b56315e9697173a6bac1feaa4" },
	};

	@Test
	public void testTorsPuzzleVectors() throws Exception {
		final EquiXPowSolver solver = new EquiXPowSolver();
		for(String[] t: POW) {
			final PowPuzzle p = new PowPuzzle(hex(t[3]), hex(t[2]), (int) Long.parseLong(t[0]), hex(t[1]), 0);
			final long t0 = System.nanoTime();
			final PowSolution s = solver.solve(p);
			System.out.printf("effort %s: %d ms%n", t[0], (System.nanoTime() - t0) / 1000000);
			assertEquals("nonce, effort "+ t[0], t[4], hex(s.getNonce()));
			assertEquals("solution, effort "+ t[0], t[5], hex(s.getSolution()));
			assertTrue(EquiXPowSolver.verify(p, s));
		}
	}

	@Test
	public void testAPassedDeadlineGivesNull() throws Exception {
		final PowPuzzle p = new PowPuzzle(new byte[32], new byte[32], 1000000, new byte[16], System.nanoTime() - 1);
		assertNull(new EquiXPowSolver().solve(p));
	}

	@Test
	public void testTheExtensionMatchesTors() {
		// test_hs_pow.c: "01" nonce effort seed-head solution
		final PowSolution s = new PowSolution(hex("2eff9fdbc34326d9d2f18ed277469c63"), 100000, hex("86fb0acf"), hex("400cb091139f86b352119f6e131802d6"));
		assertEquals("01" +"2eff9fdbc34326d9d2f18ed277469c63" +"000186a0" +"86fb0acf" +"400cb091139f86b352119f6e131802d6", hex(s.encodeExtensionBody()));
	}

	/* A puzzle that takes for ever, of a hostile service, does not hold up one that takes a moment */
	@Test(timeout = 60000)
	public void testSolversTakeTurns() throws Exception {
		final EquiXPowSolver solver = new EquiXPowSolver();
		final boolean[] interrupted = new boolean[1];
		final Thread hostile = new Thread(() -> {
			try {
				solver.solve(new PowPuzzle(new byte[32], new byte[32], -1, new byte[16], 0));
			} catch(InterruptedException e) {
				interrupted[0] = true;
			}
		});
		hostile.start();
		Thread.sleep(200);
		final PowPuzzle p = new PowPuzzle(new byte[32], new byte[32], 10, new byte[16], 0);
		assertTrue(EquiXPowSolver.verify(p, solver.solve(p)));
		assertTrue(hostile.isAlive());
		hostile.interrupt();
		hostile.join();
		assertTrue(interrupted[0]);
	}
}
