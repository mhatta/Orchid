package com.subgraph.orchid.transport.obfs4;

import java.io.ByteArrayOutputStream;
import java.nio.charset.Charset;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.subgraph.orchid.crypto.Elligator2;

/**
 * The client's side of the obfs4 handshake (obfs4-spec section 4,
 * transports/obfs4/handshake_ntor.go and common/ntor of obfs4proxy).
 *
 * <pre>
 * client: X' (Elligator representative of X) | random padding | M_C | MAC_C
 * server: Y' | AUTH | random padding | M_S | MAC_S, then frames
 *
 * M_C = HMAC-SHA256-128(B | NODEID, X'), MAC_C = HMAC-SHA256-128(B | NODEID, all before | E)
 * E: the hours since the epoch, in decimal
 * </pre>
 *
 * The keys come from an ntor handshake with the bridge's identity key B
 * and node ID, as obfs4proxy computes it (B appears twice in the transcript).
 */
final class Obfs4Handshake {
	static final int NODE_ID_LENGTH = 20;
	static final int KEY_LENGTH = 32;
	static final int MARK_LENGTH = 16;
	static final int MAC_LENGTH = 16;
	static final int AUTH_LENGTH = 32;
	static final int MAX_HANDSHAKE_LENGTH = 8192;

	static final int CLIENT_MIN_HANDSHAKE_LENGTH = KEY_LENGTH + MARK_LENGTH + MAC_LENGTH;
	static final int SERVER_MIN_HANDSHAKE_LENGTH = KEY_LENGTH + AUTH_LENGTH + MARK_LENGTH + MAC_LENGTH;
	/* The client pads so that its handshake is at least as long as the server's with the seed frame */
	static final int CLIENT_MIN_PAD_LENGTH = (SERVER_MIN_HANDSHAKE_LENGTH + Obfs4Framing.INLINE_SEED_FRAME_LENGTH)
			- CLIENT_MIN_HANDSHAKE_LENGTH;
	static final int CLIENT_MAX_PAD_LENGTH = MAX_HANDSHAKE_LENGTH - CLIENT_MIN_HANDSHAKE_LENGTH;

	private static final Charset ASCII = Charset.forName("US-ASCII");
	private static final byte[] PROTO_ID = "ntor-curve25519-sha256-1".getBytes(ASCII);
	private static final byte[] T_MAC = concat(PROTO_ID, ":mac".getBytes(ASCII));
	private static final byte[] T_KEY = concat(PROTO_ID, ":key_extract".getBytes(ASCII));
	private static final byte[] T_VERIFY = concat(PROTO_ID, ":key_verify".getBytes(ASCII));
	private static final byte[] M_EXPAND = concat(PROTO_ID, ":key_expand".getBytes(ASCII));

	/** An ephemeral key pair whose public key has a representative. */
	static final class KeyPair {
		final byte[] privateKey;
		final byte[] publicKey;
		final byte[] representative;

		KeyPair(byte[] privateKey, byte[] publicKey, byte[] representative) {
			this.privateKey = privateKey;
			this.publicKey = publicKey;
			this.representative = representative;
		}

		/* As ntor.NewKeypair(true): SHA-512 of fresh entropy, its last byte the tweak, until a key has a representative */
		static KeyPair generate(SecureRandom random) {
			while(true) {
				final byte[] entropy = new byte[32];
				random.nextBytes(entropy);
				final byte[] digest = sha512(entropy);
				final byte[] privateKey = Arrays.copyOf(digest, 32);
				final byte[][] pr = Elligator2.scalarBaseMult(privateKey, digest[63] & 0xFF);
				if(pr != null) {
					return new KeyPair(privateKey, pr[0], pr[1]);
				}
			}
		}
	}

	private final byte[] nodeId;
	private final byte[] identityKey;
	private final KeyPair keyPair;
	private final byte[] macKey;
	private final int padLength;
	private byte[] epochHour;
	private byte[] serverMark;

	Obfs4Handshake(byte[] nodeId, byte[] identityKey, KeyPair keyPair, SecureRandom random) {
		this.nodeId = nodeId.clone();
		this.identityKey = identityKey.clone();
		this.keyPair = keyPair;
		this.macKey = concat(identityKey, nodeId);
		this.padLength = CLIENT_MIN_PAD_LENGTH + random.nextInt(CLIENT_MAX_PAD_LENGTH - CLIENT_MIN_PAD_LENGTH + 1);
	}

	/** What the client sends first; padding from <code>random</code>. */
	byte[] clientHandshake(SecureRandom random, long nowMillis) {
		final ByteArrayOutputStream out = new ByteArrayOutputStream();
		final byte[] mark = truncatedHmac(macKey, MARK_LENGTH, keyPair.representative);
		final byte[] pad = new byte[padLength];
		random.nextBytes(pad);
		out.write(keyPair.representative, 0, KEY_LENGTH);
		out.write(pad, 0, pad.length);
		out.write(mark, 0, MARK_LENGTH);
		epochHour = Long.toString(nowMillis / 1000 / 3600).getBytes(ASCII);
		final byte[] mac = truncatedHmac(macKey, MAC_LENGTH, out.toByteArray(), epochHour);
		out.write(mac, 0, MAC_LENGTH);
		return out.toByteArray();
	}

	/** The server's handshake was not found yet: more bytes are needed. */
	static final int NEED_MORE = -1;

	/**
	 * Look for the server's handshake at the start of <code>received</code>
	 * (length bytes).  Returns {@link #NEED_MORE}, or the length of the
	 * handshake: the frames start after it.  The session keys are then in
	 * {@link #getKeySeed()}.
	 *
	 * @throws Obfs4Exception if the handshake is invalid: too long without
	 *         its mark, a wrong MAC, a failed ntor or a wrong AUTH
	 */
	int parseServerHandshake(byte[] received, int length) throws Obfs4Exception {
		if(length < SERVER_MIN_HANDSHAKE_LENGTH) {
			return NEED_MORE;
		}
		if(serverMark == null) {
			serverMark = truncatedHmac(macKey, MARK_LENGTH, Arrays.copyOf(received, KEY_LENGTH));
		}
		final int pos = findMark(received, length, KEY_LENGTH + AUTH_LENGTH);
		if(pos < 0) {
			if(length >= MAX_HANDSHAKE_LENGTH) {
				throw new Obfs4Exception("obfs4: no handshake from the bridge (wrong cert= or not obfs4)");
			}
			return NEED_MORE;
		}
		final byte[] macExpected = truncatedHmac(macKey, MAC_LENGTH, Arrays.copyOf(received, pos + MARK_LENGTH), epochHour);
		final byte[] macReceived = Arrays.copyOfRange(received, pos + MARK_LENGTH, pos + MARK_LENGTH + MAC_LENGTH);
		if(!MessageDigest.isEqual(macExpected, macReceived)) {
			throw new Obfs4Exception("obfs4: the bridge's handshake has a wrong MAC");
		}
		final byte[] serverRepresentative = Arrays.copyOf(received, KEY_LENGTH);
		final byte[] serverAuth = Arrays.copyOfRange(received, KEY_LENGTH, KEY_LENGTH + AUTH_LENGTH);
		final byte[] serverPublic = Elligator2.representativeToPublicKey(serverRepresentative);
		final byte[][] seedAndAuth = ntorClient(keyPair, serverPublic, identityKey, nodeId);
		if(seedAndAuth == null) {
			throw new Obfs4Exception("obfs4: the ntor handshake with the bridge failed");
		}
		if(!MessageDigest.isEqual(seedAndAuth[1], serverAuth)) {
			throw new Obfs4Exception("obfs4: the bridge did not prove its identity (wrong cert=?)");
		}
		keySeed = seedAndAuth[0];
		return pos + MARK_LENGTH + MAC_LENGTH;
	}

	private byte[] keySeed;

	byte[] getKeySeed() {
		return keySeed;
	}

	/*
	 * findMarkMac() of obfs4proxy, from the head: the first mark at or
	 * after startPos, with room for the MAC, within the first 8192 bytes.
	 */
	private int findMark(byte[] buf, int length, int startPos) {
		final int endPos = Math.min(length, MAX_HANDSHAKE_LENGTH);
		if(startPos > length || endPos - startPos < MARK_LENGTH + MAC_LENGTH) {
			return -1;
		}
		for(int i = startPos; i + MARK_LENGTH <= endPos; i++) {
			if(regionEquals(buf, i, serverMark)) {
				return (i + MARK_LENGTH + MAC_LENGTH > endPos) ? -1 : i;
			}
		}
		return -1;
	}

	private static boolean regionEquals(byte[] buf, int off, byte[] mark) {
		for(int i = 0; i < mark.length; i++) {
			if(buf[off + i] != mark[i]) {
				return false;
			}
		}
		return true;
	}

	/*
	 * ntor.ClientHandshake(): {KEY_SEED, AUTH}, or null if a shared secret
	 * is zero.
	 *
	 * secret_input = EXP(Y, x) | EXP(B, x) | B | B | X | Y | PROTOID | ID
	 * KEY_SEED = HMAC-SHA256(t_key, secret_input)
	 * verify = HMAC-SHA256(t_verify, secret_input)
	 * AUTH = HMAC-SHA256(t_mac, verify | B | B | X | Y | PROTOID | ID | "Server")
	 */
	static byte[][] ntorClient(KeyPair client, byte[] serverPublic, byte[] identityKey, byte[] nodeId) {
		final byte[] exp1 = new byte[32];
		final byte[] exp2 = new byte[32];
		final boolean ok1 = Elligator2.sharedSecret(client.privateKey, serverPublic, exp1);
		final boolean ok2 = Elligator2.sharedSecret(client.privateKey, identityKey, exp2);
		final byte[] suffix = concat(identityKey, identityKey, client.publicKey, serverPublic, PROTO_ID, nodeId);
		final byte[] secretInput = concat(exp1, exp2, suffix);
		final byte[] keySeed = hmac(T_KEY, secretInput);
		final byte[] verify = hmac(T_VERIFY, secretInput);
		final byte[] auth = hmac(T_MAC, concat(verify, suffix, "Server".getBytes(ASCII)));
		if(!ok1 || !ok2) {
			return null;
		}
		return new byte[][] { keySeed, auth };
	}

	/* ntor.Kdf(): HKDF-SHA256 with salt t_key and info m_expand */
	static byte[] kdf(byte[] keySeed, int length) {
		final byte[] prk = hmac(T_KEY, keySeed);
		final byte[] out = new byte[length];
		byte[] t = new byte[0];
		int done = 0;
		for(int i = 1; done < length; i++) {
			t = hmac(prk, concat(t, M_EXPAND, new byte[] { (byte) i }));
			final int n = Math.min(t.length, length - done);
			System.arraycopy(t, 0, out, done, n);
			done += n;
		}
		return out;
	}

	static byte[] hmac(byte[] key, byte[]... parts) {
		try {
			final Mac mac = Mac.getInstance("HmacSHA256");
			mac.init(new SecretKeySpec(key, "HmacSHA256"));
			for(byte[] p: parts) {
				mac.update(p);
			}
			return mac.doFinal();
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

	private static byte[] truncatedHmac(byte[] key, int length, byte[]... parts) {
		return Arrays.copyOf(hmac(key, parts), length);
	}

	static byte[] sha512(byte[] in) {
		try {
			return MessageDigest.getInstance("SHA-512").digest(in);
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

	static byte[] concat(byte[]... parts) {
		int n = 0;
		for(byte[] p: parts) {
			n += p.length;
		}
		final byte[] out = new byte[n];
		int i = 0;
		for(byte[] p: parts) {
			System.arraycopy(p, 0, out, i, p.length);
			i += p.length;
		}
		return out;
	}
}
