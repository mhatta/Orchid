package com.subgraph.orchid.crypto;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import org.junit.Test;

/**
 * POLYVAL against RFC 8452, and CGO against the test vectors of the
 * proposal 359 reference implementation (test/data/cgo).
 */
public class CounterGaloisOnionTest {
	private final static int CELL = CounterGaloisOnion.CELL_BODY_LEN;

	static byte[] hex(String s) {
		if(s.equals("-")) {
			return new byte[0];
		}
		final byte[] b = new byte[s.length() / 2];
		for(int i = 0; i < b.length; i++) {
			b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
		}
		return b;
	}

	private static byte[] concat(byte[]... parts) {
		int n = 0;
		for(byte[] p: parts) {
			n += p.length;
		}
		final byte[] r = new byte[n];
		int o = 0;
		for(byte[] p: parts) {
			System.arraycopy(p, 0, r, o, p.length);
			o += p.length;
		}
		return r;
	}

	private static List<String[]> vectors(String name) throws IOException {
		final List<String[]> result = new ArrayList<String[]>();
		for(String line: Files.readAllLines(Paths.get("test/data/cgo", name), Charset.forName("US-ASCII"))) {
			if(!line.startsWith("#") && !line.trim().isEmpty()) {
				result.add(line.trim().split(" "));
			}
		}
		assertTrue(name, result.size() > 0);
		return result;
	}

	/* A state with these keys and nonce, and T' */
	private static CounterGaloisOnion state(String k, String n, String tPrime) {
		final CounterGaloisOnion s = new CounterGaloisOnion(concat(hex(k), hex(n)), 0);
		s.setLastTag(hex(tPrime));
		return s;
	}

	private static void assertState(CounterGaloisOnion s, String k, String n, String tPrime) {
		assertArrayEquals("K", hex(k), s.getKeys());
		assertArrayEquals("N", hex(n), s.getNonce());
		assertArrayEquals("T'", hex(tPrime), s.getLastTag());
	}

	@Test
	public void testPolyvalRfc8452() {
		// RFC 8452, appendix A
		final Polyval p = new Polyval(hex("25629347589242761d31f826ba4b757b"));
		p.update(hex("4f4f95668c83dfb6401762bb2d01a262"));
		p.update(hex("d1a24ddd2721d006bbe45f20d3c9f362"));
		assertArrayEquals(hex("f7a3b47b846119fae5b7866cf5e5b77e"), p.digest());
	}

	@Test
	public void testPolyvalPadsTheLastBlock() {
		final byte[] key = hex("25629347589242761d31f826ba4b757b");
		final byte[] padded = new byte[32];
		padded[16] = 7;
		assertArrayEquals(new Polyval(key).update(padded).digest(),
				new Polyval(key).update(Arrays.copyOf(padded, 17)).digest());
	}

	@Test
	public void testEt() throws IOException {
		for(String[] v: vectors("et.txt")) {
			final boolean encrypt = v[0].equals("1");
			final byte[] keys = hex(v[1]);
			final byte[] tweak = hex(v[2]);
			assertEquals(510, tweak.length);
			final CounterGaloisOnion s = new CounterGaloisOnion(concat(keys, new byte[32], new byte[16]), 0);
			final byte[] cell = concat(hex(v[3]), Arrays.copyOfRange(tweak, 17, 510));
			s.et(encrypt, Arrays.copyOf(tweak, 16), tweak[16] & 0xFF, cell, 0);
			assertArrayEquals(hex(v[4]), Arrays.copyOf(cell, 16));
		}
	}

	@Test
	public void testPrf() throws IOException {
		for(String[] v: vectors("prf.txt")) {
			final CounterGaloisOnion s = new CounterGaloisOnion(concat(new byte[32], hex(v[0]), new byte[16]), 0);
			final boolean t = v[1].equals("1");
			final byte[] expected = hex(v[3]);
			final byte[] stream = s.prf(hex(v[2]), 0, t, null, 0, expected.length);
			assertArrayEquals(expected, stream);
		}
	}

	@Test
	public void testUiv() throws IOException {
		for(String[] v: vectors("uiv.txt")) {
			final CounterGaloisOnion s = new CounterGaloisOnion(concat(hex(v[1]), new byte[16]), 0);
			final byte[] h = hex(v[2]);
			final byte[] cell = concat(hex(v[3]), hex(v[4]));
			assertEquals(CELL, cell.length);
			if(v[0].equals("1")) {
				s.uivEncrypt(Arrays.copyOf(h, 16), h[16] & 0xFF, cell, 0);
			} else {
				s.uivDecrypt(Arrays.copyOf(h, 16), h[16] & 0xFF, cell, 0);
			}
			assertArrayEquals(concat(hex(v[5]), hex(v[6])), cell);
		}
	}

	@Test
	public void testUivUpdate() throws IOException {
		for(String[] v: vectors("uiv_update.txt")) {
			final CounterGaloisOnion s = new CounterGaloisOnion(concat(hex(v[0]), hex(v[1])), 0);
			s.update(hex(v[1]));
			assertArrayEquals(hex(v[2]), s.getKeys());
			assertArrayEquals(hex(v[3]), s.getNonce());
		}
	}

	@Test
	public void testRelay() throws IOException {
		for(String[] v: vectors("cgo_relay.txt")) {
			final boolean inbound = v[0].equals("1");
			final CounterGaloisOnion s = state(v[1], v[2], v[3]);
			final int ad = hex(v[4])[0] & 0xFF;
			final byte[] cell = concat(hex(v[5]), hex(v[6]));
			if(inbound) {
				s.relayEncryptInbound(ad, cell, 0);
			} else {
				s.relayDecryptOutbound(ad, cell, 0);
			}
			assertArrayEquals(concat(hex(v[10]), hex(v[11])), cell);
			assertState(s, v[7], v[8], v[9]);
		}
	}

	@Test
	public void testRelayOriginate() throws IOException {
		for(String[] v: vectors("cgo_relay_originate.txt")) {
			final CounterGaloisOnion s = state(v[0], v[1], v[2]);
			final int ad = hex(v[3])[0] & 0xFF;
			final byte[] cell = concat(new byte[16], hex(v[4]));
			s.relayOriginate(ad, cell, 0);
			assertArrayEquals(concat(hex(v[8]), hex(v[9])), cell);
			assertState(s, v[5], v[6], v[7]);
		}
	}

	@Test
	public void testClientOriginate() throws IOException {
		for(String[] v: vectors("cgo_client_originate.txt")) {
			final CounterGaloisOnion[] hops = new CounterGaloisOnion[3];
			for(int i = 0; i < 3; i++) {
				hops[i] = state(v[3 * i], v[3 * i + 1], v[3 * i + 2]);
			}
			final int hop = Integer.parseInt(v[9]) - 1;
			final int ad = hex(v[10])[0] & 0xFF;
			final byte[] cell = concat(new byte[16], hex(v[11]));
			hops[hop].originate(ad, cell, 0);
			for(int i = hop - 1; i >= 0; i--) {
				hops[i].encryptOutbound(ad, cell, 0);
			}
			assertArrayEquals(concat(hex(v[21]), hex(v[22])), cell);
			for(int i = 0; i < 3; i++) {
				assertState(hops[i], v[12 + 3 * i], v[13 + 3 * i], v[14 + 3 * i]);
			}
		}
	}

	/*
	 * No vectors for the client's inbound side: a cell that relays build and
	 * encrypt, as the vectors above check them, must come out whole, at the
	 * right hop, with the tag that hop's SENDME will carry.
	 */
	@Test
	public void testTheClientRecognizesTheCellsOfEachHop() {
		final Random random = new Random(359);
		final byte[][] seeds = new byte[3][];
		for(int i = 0; i < 3; i++) {
			seeds[i] = new byte[CounterGaloisOnion.STATE_SEED_LEN];
			random.nextBytes(seeds[i]);
		}
		final CounterGaloisOnion[] client = new CounterGaloisOnion[3];
		final CounterGaloisOnion[] relays = new CounterGaloisOnion[3];
		for(int i = 0; i < 3; i++) {
			client[i] = new CounterGaloisOnion(seeds[i], 0);
			relays[i] = new CounterGaloisOnion(seeds[i], 0);
		}
		for(int round = 0; round < 20; round++) {
			final int from = round % 3;
			final byte[] message = new byte[CELL - 16];
			random.nextBytes(message);
			final byte[] cell = concat(new byte[16], message);
			final byte[] relayTag = relays[from].relayOriginate(3, cell, 0);
			for(int i = from - 1; i >= 0; i--) {
				relays[i].relayEncryptInbound(3, cell, 0);
			}
			byte[] tag = null;
			int at = -1;
			for(int i = 0; i < 3 && tag == null; i++) {
				tag = client[i].decryptInbound(3, cell, 0);
				at = i;
			}
			assertNotNull(tag);
			assertEquals(from, at);
			assertArrayEquals(relayTag, tag);
			assertArrayEquals(message, Arrays.copyOfRange(cell, 16, CELL));
		}
	}

	@Test
	public void testTheRelayRecognizesTheClientsCellsAndTheirTags() {
		final Random random = new Random(324);
		final byte[][] seeds = new byte[3][];
		final CounterGaloisOnion[] client = new CounterGaloisOnion[3];
		final CounterGaloisOnion[] relays = new CounterGaloisOnion[3];
		for(int i = 0; i < 3; i++) {
			seeds[i] = new byte[CounterGaloisOnion.STATE_SEED_LEN];
			random.nextBytes(seeds[i]);
			client[i] = new CounterGaloisOnion(seeds[i], 0);
			relays[i] = new CounterGaloisOnion(seeds[i], 0);
		}
		for(int round = 0; round < 20; round++) {
			final int to = (round * 2) % 3;
			final int ad = (round % 2 == 0) ? 3 : 9;
			final byte[] message = new byte[CELL - 16];
			random.nextBytes(message);
			final byte[] cell = concat(new byte[16], message);
			final byte[] clientTag = client[to].originate(ad, cell, 0);
			for(int i = to - 1; i >= 0; i--) {
				client[i].encryptOutbound(ad, cell, 0);
			}
			for(int i = 0; i < to; i++) {
				assertNull(relays[i].relayDecryptOutbound(ad, cell, 0));
			}
			assertArrayEquals(clientTag, relays[to].relayDecryptOutbound(ad, cell, 0));
			assertArrayEquals(message, Arrays.copyOfRange(cell, 16, CELL));
		}
	}

	@Test
	public void testAChangedCellIsNotRecognized() {
		final byte[] seed = new byte[CounterGaloisOnion.STATE_SEED_LEN];
		new Random(1).nextBytes(seed);
		final CounterGaloisOnion relay = new CounterGaloisOnion(seed, 0);
		final CounterGaloisOnion client = new CounterGaloisOnion(seed, 0);
		final byte[] cell = new byte[CELL];
		relay.relayOriginate(3, cell, 0);
		cell[300] ^= 1;
		assertNull(client.decryptInbound(3, cell, 0));
	}
}
