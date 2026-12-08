package com.subgraph.orchid.directory.router;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashSet;
import java.security.interfaces.RSAPublicKey;

import javax.crypto.Cipher;

import org.junit.Test;

import com.subgraph.orchid.RouterDescriptor;
import com.subgraph.orchid.crypto.Ed25519Certificate;
import com.subgraph.orchid.crypto.Ed25519TestSigner;
import com.subgraph.orchid.crypto.RSAKeyEncoder;
import com.subgraph.orchid.directory.DocumentParserFactoryImpl;
import com.subgraph.orchid.directory.parsing.BasicDocumentParsingResult;
import com.subgraph.orchid.encoders.Base64;

/**
 * Router descriptors as relays publish them today (Desc=3-4): no TAP
 * onion key (proposal 350, "publish-dummy-tap-key 0") and a Happy Families
 * certificate ("family-cert", proposal 321), checked since 3.2.0.  Bridges are used through
 * such descriptors.  Orchid 3.1.0 claims Desc=3-4 on the strength of this.
 */
public class RouterDescriptorNoTapTest {
	private final static Charset ASCII = Charset.forName("US-ASCII");

	private static String pem(String type, byte[] der) {
		final String b64 = new String(Base64.encode(der), ASCII);
		final StringBuilder sb = new StringBuilder("-----BEGIN "+ type +"-----\n");
		for(int i = 0; i < b64.length(); i += 64) {
			sb.append(b64, i, Math.min(b64.length(), i + 64)).append('\n');
		}
		return sb.append("-----END "+ type +"-----\n").toString();
	}

	/* A descriptor signed with a fresh identity key; the TAP key and the family lines as given */
	private static String descriptor(boolean withTap, String extra) throws Exception {
		return descriptor(withTap, extra, "3+qNS2/qyxdhUA+mLYq+Rz0Qrd/V1M4ZA4PcL6dzGeg");
	}

	private static String descriptor(boolean withTap, String extra, String masterKey) throws Exception {
		final KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
		g.initialize(1024);
		final KeyPair identity = g.generateKeyPair();
		final String key = pem("RSA PUBLIC KEY", new RSAKeyEncoder().getPKCS1Encoded((RSAPublicKey) identity.getPublic()));
		final byte[] id = MessageDigest.getInstance("SHA-1").digest(new RSAKeyEncoder().getPKCS1Encoded((RSAPublicKey) identity.getPublic()));
		final StringBuilder fp = new StringBuilder();
		for(int i = 0; i < id.length; i += 2) {
			fp.append(i == 0 ? "" : " ").append(String.format("%02X%02X", id[i], id[i + 1]));
		}
		final StringBuilder sb = new StringBuilder();
		sb.append("router notap 192.0.2.10 9001 0 0\n");
		sb.append("master-key-ed25519 "+ masterKey +"\n");
		sb.append("platform Tor 0.4.9.12 on Linux\n");
		sb.append("proto Cons=1-2 Desc=1-4 DirCache=2 FlowCtrl=1-2 HSDir=2 HSIntro=4-5 HSRend=1-2 Link=1-5 LinkAuth=1,3 Microdesc=1-3 Padding=2 Relay=1-6\n");
		sb.append("published 2026-11-18 12:00:00\n");
		sb.append("fingerprint ").append(fp).append('\n');
		sb.append("uptime 86400\n");
		sb.append("bandwidth 1073741824 1073741824 5000000\n");
		if(withTap) {
			sb.append("onion-key\n").append(key);
		}
		sb.append("signing-key\n").append(key);
		sb.append(extra);
		sb.append("ntor-onion-key Nk/EKrpXA+bcbmIePGPKOJuBdvMg3G6IcQKOJUvqvlk\n");
		sb.append("reject *:*\n");
		sb.append("router-signature\n");
		final byte[] digest = MessageDigest.getInstance("SHA-1").digest(sb.toString().getBytes(ASCII));
		final Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
		rsa.init(Cipher.ENCRYPT_MODE, identity.getPrivate());
		sb.append(pem("SIGNATURE", rsa.doFinal(digest)));
		return sb.toString();
	}

	private static RouterDescriptor parse(String text) {
		final BasicDocumentParsingResult<RouterDescriptor> result = new BasicDocumentParsingResult<RouterDescriptor>();
		new DocumentParserFactoryImpl().createRouterDescriptorParser(ByteBuffer.wrap(text.getBytes(ASCII)), true).parse(result);
		assertTrue(result.getMessage(), result.isOkay());
		return result.getDocument();
	}

	@Test
	public void testTheSignatureCheckWorksAsWritten() throws Exception {
		final RouterDescriptor d = parse(descriptor(true, ""));
		assertNotNull(d.getOnionKey());
	}

	@Test
	public void testADescriptorWithoutTapKey() throws Exception {
		final RouterDescriptor d = parse(descriptor(false, ""));
		assertNull(d.getOnionKey());
		assertNotNull(d.getNTorOnionKey());
		assertEquals("notap", d.getNickname());
		assertTrue(d.getProtocols().supports("Relay", 6));
	}

	private static String noPad(byte[] data) {
		String s = new String(Base64.encode(data), ASCII);
		while(s.endsWith("=")) {
			s = s.substring(0, s.length() - 1);
		}
		return s;
	}

	/* A family-cert: type 0x0C, certifying <code>identity</code>, signed by <code>family</code> */
	private static String familyCert(Ed25519TestSigner family, byte[] identity, long expirationHours, int certType) {
		final ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(1);
		out.write(certType);
		out.write((int) (expirationHours >> 24) & 0xFF);
		out.write((int) (expirationHours >> 16) & 0xFF);
		out.write((int) (expirationHours >> 8) & 0xFF);
		out.write((int) expirationHours & 0xFF);
		out.write(Ed25519Certificate.KEY_TYPE_ED25519);
		out.write(identity, 0, 32);
		out.write(1);
		out.write(0); out.write(32);
		out.write(Ed25519Certificate.EXT_TYPE_SIGNED_WITH_ED25519_KEY);
		out.write(0);
		out.write(family.publicKey, 0, 32);
		final byte[] sig = family.sign(out.toByteArray());
		out.write(sig, 0, sig.length);
		return "family-cert\n"+ pem("FAMILY CERT", out.toByteArray());
	}

	private static final long FUTURE_HOURS = System.currentTimeMillis() / 3600000 + 24 * 30;

	/* Since 3.2.0 family certificates are checked, and give the family IDs of the descriptor. */
	@Test
	public void testFamilyCertificatesAreChecked() throws Exception {
		final SecureRandom rng = new SecureRandom();
		final Ed25519TestSigner relay = Ed25519TestSigner.random(rng);
		final Ed25519TestSigner family1 = Ed25519TestSigner.random(rng);
		final Ed25519TestSigner family2 = Ed25519TestSigner.random(rng);
		final String master = noPad(relay.publicKey);

		final RouterDescriptor d = parse(descriptor(false, familyCert(family1, relay.publicKey, FUTURE_HOURS, 0x0C)
				+ familyCert(family2, relay.publicKey, FUTURE_HOURS, 0x0C), master));
		assertEquals(new HashSet<String>(Arrays.asList("ed25519:"+ noPad(family1.publicKey), "ed25519:"+ noPad(family2.publicKey))),
				d.getFamilyIds());
		assertTrue(parse(descriptor(false, "", master)).getFamilyIds().isEmpty());

		// B4 (3.3.0): an expired certificate is accepted and its family counts, as in Tor
		final RouterDescriptor expired = parse(descriptor(false, familyCert(family1, relay.publicKey, 1000, 0x0C), master));
		assertEquals(new HashSet<String>(Arrays.asList("ed25519:"+ noPad(family1.publicKey))), expired.getFamilyIds());

		final Ed25519TestSigner other = Ed25519TestSigner.random(rng);
		for(String bad: new String[] {
				familyCert(family1, other.publicKey, FUTURE_HOURS, 0x0C),     // another relay's identity
				familyCert(family1, relay.publicKey, FUTURE_HOURS, 0x04),     // wrong type
				"family-cert\n-----BEGIN FAMILY CERT-----\nAQwABvz+AY3cyRAYVfDI2pS7wrmc3ZJyBHSFRQ6xmBtMs5GtxOwkAQAgBADf6o1L\n-----END FAMILY CERT-----\n" }) {
			assertFalse(isAccepted(descriptor(false, familyCert(family2, relay.publicKey, FUTURE_HOURS, 0x0C) + bad, master)));
		}
	}

	private static boolean isAccepted(String text) {
		final BasicDocumentParsingResult<RouterDescriptor> result = new BasicDocumentParsingResult<RouterDescriptor>();
		new DocumentParserFactoryImpl().createRouterDescriptorParser(ByteBuffer.wrap(text.getBytes(ASCII)), true).parse(result);
		return result.isOkay() && result.getDocument() != null;
	}
}
