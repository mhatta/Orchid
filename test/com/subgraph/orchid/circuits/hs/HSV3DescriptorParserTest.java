package com.subgraph.orchid.circuits.hs;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.Arrays;

import org.junit.Test;

import com.subgraph.orchid.TorParsingException;
import com.subgraph.orchid.crypto.Ed25519Certificate;
import com.subgraph.orchid.data.IPv4Address;

public class HSV3DescriptorParserTest {
	private static final long NOW = System.currentTimeMillis() / 1000;
	private static final long TP = 27000;
	private static final long TP_LEN = 1440;

	private static HSV3DescriptorParser parserFor(HSV3TestServiceEncoder svc, byte[] clientKey) {
		return new HSV3DescriptorParser(svc.blinded.publicKey, svc.subcredential, clientKey, NOW, TP);
	}

	@Test
	public void testParseDescriptorWithoutClientAuth() {
		final HSV3TestServiceEncoder svc = new HSV3TestServiceEncoder(TP, TP_LEN, NOW, 12345);
		final HSV3TestServiceEncoder.IntroPoint ip1 = svc.addIntroPoint(9001);
		final HSV3TestServiceEncoder.IntroPoint ip2 = svc.addIntroPoint(443);
		svc.addIntroPoint(9030);
		final byte[] doc = svc.encodeDescriptor();

		final HSV3Descriptor desc = parserFor(svc, null).parse(doc);
		assertEquals(180, desc.getLifetimeMinutes());
		assertFalse(desc.isClientAuthUsed());
		// A key for a service without client authorization is simply not used
		final byte[] someKey = new byte[32];
		java.util.Arrays.fill(someKey, (byte) 0x42);
		assertFalse(parserFor(svc, someKey).parse(doc).isClientAuthUsed());
		assertEquals(12345, desc.getRevisionCounter());
		assertFalse(desc.isIntroAuthRequired());
		assertFalse(desc.isSingleOnionService());
		assertTrue(desc.getCreate2Formats().contains(2));
		assertArrayEquals(svc.descriptorSigning.publicKey, desc.getDescriptorSigningKey());
		assertEquals(Ed25519Certificate.CERT_TYPE_HS_DESC_SIGNING, desc.getSigningKeyCert().getCertType());
		assertEquals(3, desc.getIntroductionPoints().size());

		final HSV3IntroductionPoint p1 = desc.getIntroductionPoints().get(0);
		assertArrayEquals(ip1.legacyId, p1.getLegacyIdentity().getRawBytes());
		assertArrayEquals(ip1.ed25519Id, p1.getEd25519Identity());
		assertArrayEquals(ip1.onionKey, p1.getOnionKey());
		assertArrayEquals(ip1.authKey.publicKey, p1.getAuthKey());
		assertArrayEquals(ip1.encKeyPublic, p1.getEncKey());
		assertEquals(9001, p1.getPort());
		int addr = 0;
		for(int i = 0; i < 4; i++) {
			addr = (addr << 8) | (ip1.ipv4[i] & 0xFF);
		}
		assertEquals(new IPv4Address(addr), p1.getIPv4Address());
		assertEquals(443, desc.getIntroductionPoints().get(1).getPort());
		assertArrayEquals(ip2.encKeyPublic, desc.getIntroductionPoints().get(1).getEncKey());
		assertEquals(3, desc.getShuffledIntroductionPoints().size());
		assertFalse(desc.isExpired());
		// "flow-control 1-2 31"
		assertTrue(desc.supportsCongestionControl());
		assertEquals(31, desc.getFlowControlSendmeIncrement());
	}

	@Test
	public void testParseDescriptorWithClientAuth() {
		final HSV3TestServiceEncoder svc = new HSV3TestServiceEncoder(TP, TP_LEN, NOW, 7);
		svc.addIntroPoint(80);
		final byte[] clientKey = svc.enableClientAuth();
		final byte[] doc = svc.encodeDescriptor();

		/* With the right key the inner layer decrypts... */
		final HSV3Descriptor desc = parserFor(svc, clientKey).parse(doc);
		assertEquals(1, desc.getIntroductionPoints().size());
		assertTrue(desc.isClientAuthUsed());

		/* ... without a key, or with the wrong key, it does not, and says which (3.5.0). */
		try {
			parserFor(svc, null).parse(doc);
			fail("Expected failure without client authorization key");
		} catch (HSV3ClientAuthException e) {
			assertFalse(e.isKeyConfigured());
		}
		final byte[] wrongKey = clientKey.clone();
		wrongKey[5] ^= 0x10;
		try {
			parserFor(svc, wrongKey).parse(doc);
			fail("Expected failure with wrong client authorization key");
		} catch (HSV3ClientAuthException e) {
			assertTrue(e.isKeyConfigured());
		}
	}

	@Test
	public void testRejectsWrongBlindedKey() {
		final HSV3TestServiceEncoder svc = new HSV3TestServiceEncoder(TP, TP_LEN, NOW, 1);
		svc.addIntroPoint(80);
		final byte[] doc = svc.encodeDescriptor();
		/* A client that computed the blinded key for another time period must reject the descriptor. */
		final HSV3TestServiceEncoder other = new HSV3TestServiceEncoder(TP + 1, TP_LEN, NOW, 1);
		try {
			new HSV3DescriptorParser(other.blinded.publicKey, svc.subcredential, null, NOW, TP).parse(doc);
			fail("Expected certificate validation failure");
		} catch (TorParsingException e) {
			assertTrue(e.getMessage(), e.getMessage().contains("certificate"));
		}
	}

	@Test
	public void testRejectsTamperedDocument() {
		final HSV3TestServiceEncoder svc = new HSV3TestServiceEncoder(TP, TP_LEN, NOW, 1);
		svc.addIntroPoint(80);
		final byte[] doc = svc.encodeDescriptor();
		final String text = new String(doc, HSV3TestServiceEncoder.ASCII);
		final byte[] tampered = text.replace("revision-counter 1\n", "revision-counter 2\n").getBytes(HSV3TestServiceEncoder.ASCII);
		assertFalse(Arrays.equals(doc, tampered));
		try {
			parserFor(svc, null).parse(tampered);
			fail("Expected signature failure");
		} catch (TorParsingException e) {
			assertTrue(e.getMessage(), e.getMessage().contains("signature"));
		}
	}

	@Test
	public void testRejectsExpiredCertificates() {
		final HSV3TestServiceEncoder svc = new HSV3TestServiceEncoder(TP, TP_LEN, NOW, 1);
		svc.addIntroPoint(80);
		final byte[] doc = svc.encodeDescriptor();
		/* 55 hours later the 54 hour certificates have expired */
		try {
			new HSV3DescriptorParser(svc.blinded.publicKey, svc.subcredential, null, NOW + 55 * 3600, TP).parse(doc);
			fail("Expected expired certificate failure");
		} catch (TorParsingException e) {
			// expected
		}
	}

	@Test
	public void testDescriptorPathEncoding() {
		final byte[] key = new byte[32];
		Arrays.fill(key, (byte) 0xFF);
		final String path = HSV3DescriptorDownloader.descriptorPath(key);
		assertEquals("/tor/hs/3/", path.substring(0, 10));
		assertEquals(43, path.length() - 10);
		assertFalse(path.endsWith("="));
	}

	@Test
	public void testTokenizer() {
		final String text = "hs-descriptor 3\nfoo bar  baz\nobj\n-----BEGIN MESSAGE-----\nAAAA\nBBBB\n-----END MESSAGE-----\nlast 1\n";
		final java.util.List<HSV3DescriptorParser.Item> items = HSV3DescriptorParser.tokenize(text.getBytes(HSV3TestServiceEncoder.ASCII), 0, text.length());
		assertEquals(4, items.size());
		assertEquals("foo", items.get(1).keyword);
		assertEquals(2, items.get(1).args.size());
		assertEquals("MESSAGE", items.get(2).objectType);
		assertNotNull(items.get(2).objectBytes("MESSAGE"));
		assertEquals(6, items.get(2).objectBytes("MESSAGE").length);
		assertEquals("last", items.get(3).keyword);
	}

	@Test
	public void testFlowControlLine() {
		final HSV3DescriptorParser parser = new HSV3DescriptorParser(new byte[32], new byte[32], null, NOW, TP);
		assertFalse(parser.parseInnerLayer(inner(""), 180, null, 1, new byte[32]).supportsCongestionControl());
		assertFalse(parser.parseInnerLayer(inner("flow-control 1 31\n"), 180, null, 1, new byte[32]).supportsCongestionControl());
		final HSV3Descriptor d = parser.parseInnerLayer(inner("flow-control 1-3 40 extra\n"), 180, null, 1, new byte[32]);
		assertTrue(d.supportsCongestionControl());
		assertEquals(40, d.getFlowControlSendmeIncrement());
		for(String bad: new String[] { "flow-control 1-2\n", "flow-control 1-2 0\n", "flow-control 1-2 256\n", "flow-control 1-2 x\n" }) {
			try {
				parser.parseInnerLayer(inner(bad), 180, null, 1, new byte[32]);
				fail("accepted: "+ bad);
			} catch(TorParsingException expected) {
			}
		}
	}

	/* 3.5.0: hspow-spec, the "pow-params v1" line */
	@Test
	public void testPowParams() {
		final HSV3DescriptorParser parser = new HSV3DescriptorParser(new byte[32], new byte[32], null, NOW, TP);
		assertEquals(null, parser.parseInnerLayer(inner(""), 180, null, 1, new byte[32]).getPowParams());
		final String seed = "hvsKz0kyzaRNu0USgvQVR5Ri3RDLl/9efo4qU8N2en8=";	// 86fb0acf...
		final HSV3Descriptor d = parser.parseInnerLayer(inner("pow-params v1 "+ seed +" 250 2026-12-31T23:59:59\n"), 180, null, 1, new byte[32]);
		final HSV3PowParams p = d.getPowParams();
		assertEquals(250, p.getSuggestedEffort());
		assertEquals(1798761599L, p.getExpirationSeconds());
		assertEquals((byte) 0x86, p.getSeed()[0]);
		assertEquals(32, d.getBlindedPublicKey().length);
		// Without padding, an effort of 2^32-1, other types skipped
		assertEquals(4294967295L, parser.parseInnerLayer(inner("pow-params v2 x\npow-params v1 "+ seed.replace("=", "") +" 4294967295 2030-01-01T00:00:00\n"),
				180, null, 1, new byte[32]).getPowParams().getSuggestedEffort());
		for(String bad: new String[] { "pow-params v1 "+ seed +" 250\n", "pow-params v1 AAAA 250 2026-12-31T23:59:59\n",
				"pow-params v1 "+ seed +" -1 2026-12-31T23:59:59\n", "pow-params v1 "+ seed +" 4294967296 2026-12-31T23:59:59\n",
				"pow-params v1 "+ seed +" 250 2026-12-31 23:59:59\n", "pow-params v1 "+ seed +" 250 2026-13-01T00:00:00\n",
				"pow-params v1 "+ seed +" 1 2026-12-31T23:59:59\npow-params v1 "+ seed +" 2 2026-12-31T23:59:59\n" }) {
			try {
				parser.parseInnerLayer(inner(bad), 180, null, 1, new byte[32]);
				fail("accepted: "+ bad);
			} catch(TorParsingException expected) {
			}
		}
	}

	private static byte[] inner(String lines) {
		return ("create2-formats 2\n"+ lines).getBytes(HSV3TestServiceEncoder.ASCII);
	}
}
