package com.subgraph.orchid.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.security.GeneralSecurityException;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import com.subgraph.orchid.TorException;
import com.subgraph.orchid.misc.Utils;

/**
 * The client side of the ntor-v3 handshake (proposal 332; tor-spec, "The
 * ntor-v3 handshake"), CREATE2 / EXTEND2 handshake type 3.
 *
 * Unlike ntor, it carries a message from the client (encrypted and
 * authenticated, without forward secrecy) and a message from the relay
 * (with forward secrecy) in the handshake: circuit extensions, such as the
 * request for congestion control.  The relay is named by its Ed25519
 * identity.
 *
 * H, MAC and KDF are SHA3-256 and SHAKE-256 with tweaks, ENC is AES-256-CTR
 * with a zero IV, and EXP is X25519.  The key stream yields the relay
 * crypto keys (Df | Db | Kf | Kb, 72 bytes) and then KH (20 bytes), as for
 * the other handshakes.
 */
public class TorNTorV3KeyAgreement implements TorKeyAgreement {
	private final static Charset CS = Charset.forName("ISO-8859-1");

	public final static String PROTOID = "ntor3-curve25519-sha3_256-1";
	/** The verification string for circuit extension (tor's NTOR3_CIRC_VERIFICATION). */
	public final static byte[] CIRCUIT_EXTEND_VERIFICATION = "circuit extend".getBytes(CS);

	final static int ID_LEN = 32;
	final static int PUB_KEY_LEN = 32;
	final static int DIGEST_LEN = 32;
	final static int ENC_KEY_LEN = 32;
	final static int MAC_KEY_LEN = 32;

	private final static byte[] T_MSGKDF = tweak("kdf_phase1");
	private final static byte[] T_MSGMAC = tweak("msg_mac");
	private final static byte[] T_KEY_SEED = tweak("key_seed");
	private final static byte[] T_VERIFY = tweak("verify");
	private final static byte[] T_FINAL = tweak("kdf_final");
	private final static byte[] T_AUTH = tweak("auth_final");
	private final static byte[] PROTOID_BYTES = PROTOID.getBytes(CS);
	private final static byte[] SERVER = "Server".getBytes(CS);

	private final byte[] relayId;      /* ID: Ed25519 identity */
	private final byte[] relayKey;     /* B: ntor onion key */
	private final byte[] verification; /* VER */
	private final byte[] clientMessage;/* CM */
	private final byte[] secretKey_x;
	private final byte[] publicKey_X;
	private final byte[] bx;
	private final byte[] msgMac;
	private final byte[] encryptedClientMessage;

	private byte[] serverMessage;
	private boolean used;

	public TorNTorV3KeyAgreement(byte[] ed25519Identity, byte[] ntorOnionKey, byte[] verification, byte[] clientMessage) {
		this(ed25519Identity, ntorOnionKey, verification, clientMessage, generateSecretKey());
	}

	/* With a given ephemeral secret key, for the test vectors */
	TorNTorV3KeyAgreement(byte[] ed25519Identity, byte[] ntorOnionKey, byte[] verification, byte[] clientMessage, byte[] secretKey) {
		if(ed25519Identity == null || ed25519Identity.length != ID_LEN) {
			throw new TorException("ntor-v3 needs the relay's Ed25519 identity");
		}
		if(ntorOnionKey == null || ntorOnionKey.length != PUB_KEY_LEN) {
			throw new TorException("ntor-v3 needs the relay's ntor onion key");
		}
		this.relayId = ed25519Identity.clone();
		this.relayKey = ntorOnionKey.clone();
		this.verification = verification.clone();
		this.clientMessage = clientMessage.clone();
		this.secretKey_x = secretKey;
		this.publicKey_X = new byte[PUB_KEY_LEN];
		Curve25519.crypto_scalarmult_base(publicKey_X, secretKey_x);

		// Phase 1: keys for the client's message, from Bx
		this.bx = exp(relayKey);
		if(isAllZero(bx)) {
			throw new TorException("ntor-v3: degenerate onion key");
		}
		final byte[] phase1 = Keccak.shake256(ENC_KEY_LEN + MAC_KEY_LEN,
				encap(T_MSGKDF), bx, relayId, publicKey_X, relayKey, PROTOID_BYTES, encap(verification));
		final byte[] encKey = Arrays.copyOfRange(phase1, 0, ENC_KEY_LEN);
		final byte[] macKey = Arrays.copyOfRange(phase1, ENC_KEY_LEN, ENC_KEY_LEN + MAC_KEY_LEN);
		this.encryptedClientMessage = aes256ctr(encKey, clientMessage);
		this.msgMac = Keccak.digestSha3_256(encap(T_MSGMAC), encap(macKey), relayId, relayKey, publicKey_X, encryptedClientMessage);
		Arrays.fill(phase1, (byte) 0);
		Arrays.fill(encKey, (byte) 0);
		Arrays.fill(macKey, (byte) 0);
	}

	private static byte[] generateSecretKey() {
		final byte[] key = new TorRandom().getBytes(32);
		key[0] &= 248;
		key[31] &= 127;
		key[31] |= 64;
		return key;
	}

	/** NODEID | KEYID | CLIENT_PK | MSG | MAC */
	public byte[] createOnionSkin() {
		final ByteBuffer bb = ByteBuffer.allocate(ID_LEN + 2 * PUB_KEY_LEN + encryptedClientMessage.length + DIGEST_LEN);
		bb.put(relayId);
		bb.put(relayKey);
		bb.put(publicKey_X);
		bb.put(encryptedClientMessage);
		bb.put(msgMac);
		return bb.array();
	}

	/**
	 * Check the relay's reply in CREATED2 or EXTENDED2 (Y | AUTH | MSG) and
	 * derive the circuit keys and KH.  Returns false if AUTH does not check
	 * out; then the keys are not to be used.  The relay's message is
	 * available from {@link #getServerMessage()} afterwards.
	 */
	public boolean deriveKeysFromHandshakeResponse(byte[] reply, byte[] keyMaterialOut, byte[] verifyHashOut) {
		if(used) {
			throw new IllegalStateException("ntor-v3 handshake already completed");
		}
		serverMessage = null;
		if(reply == null || reply.length < PUB_KEY_LEN + DIGEST_LEN) {
			throw new TorException("ntor-v3 handshake reply is too short: "+ ((reply == null) ? 0 : reply.length) +" bytes");
		}
		final byte[] y = Arrays.copyOfRange(reply, 0, PUB_KEY_LEN);
		final byte[] auth = Arrays.copyOfRange(reply, PUB_KEY_LEN, PUB_KEY_LEN + DIGEST_LEN);
		final byte[] encryptedServerMessage = Arrays.copyOfRange(reply, PUB_KEY_LEN + DIGEST_LEN, reply.length);

		final byte[] yx = exp(y);
		boolean bad = isAllZero(yx);

		final byte[][] secretInput = { yx, bx, relayId, relayKey, publicKey_X, y, PROTOID_BYTES, encap(verification) };
		final byte[] keySeed = Keccak.digestSha3_256(prepend(encap(T_KEY_SEED), secretInput));
		final byte[] verify = Keccak.digestSha3_256(prepend(encap(T_VERIFY), secretInput));
		final byte[] expectedAuth = Keccak.digestSha3_256(encap(T_AUTH), verify, relayId, relayKey, y, publicKey_X,
				msgMac, encap(encryptedServerMessage), PROTOID_BYTES, SERVER);
		bad |= !Utils.constantTimeArrayEquals(expectedAuth, auth);

		final Keccak kdf = Keccak.shake256().update(encap(T_FINAL)).update(keySeed);
		final byte[] encKey = kdf.squeeze(ENC_KEY_LEN);
		kdf.squeeze(keyMaterialOut, 0, keyMaterialOut.length);
		kdf.squeeze(verifyHashOut, 0, verifyHashOut.length);
		if(!bad) {
			serverMessage = aes256ctr(encKey, encryptedServerMessage);
		}
		Arrays.fill(encKey, (byte) 0);
		Arrays.fill(keySeed, (byte) 0);
		Arrays.fill(verify, (byte) 0);
		Arrays.fill(yx, (byte) 0);
		if(bad) {
			Arrays.fill(keyMaterialOut, (byte) 0);
			Arrays.fill(verifyHashOut, (byte) 0);
		}
		// One handshake per key: forget the ephemeral secret and B^x now
		used = true;
		Arrays.fill(secretKey_x, (byte) 0);
		Arrays.fill(bx, (byte) 0);
		return !bad;
	}

	/** The relay's (decrypted) message, after a successful handshake; otherwise null. */
	public byte[] getServerMessage() {
		return (serverMessage == null) ? null : serverMessage.clone();
	}

	/* For the test vectors */
	byte[] getPublicKey() {
		return publicKey_X.clone();
	}

	private byte[] exp(byte[] point) {
		final byte[] out = new byte[32];
		Curve25519.crypto_scalarmult(out, secretKey_x, point);
		return out;
	}

	private static boolean isAllZero(byte[] bs) {
		int acc = 0;
		for(byte b: bs) {
			acc |= b;
		}
		return acc == 0;
	}

	static byte[] tweak(String suffix) {
		return (PROTOID + ":" + suffix).getBytes(CS);
	}

	/** ENCAP(s) = htonll(len(s)) | s */
	static byte[] encap(byte[] s) {
		final ByteBuffer bb = ByteBuffer.allocate(8 + s.length);
		bb.putLong(s.length);
		bb.put(s);
		return bb.array();
	}

	private static byte[][] prepend(byte[] first, byte[][] rest) {
		final byte[][] all = new byte[rest.length + 1][];
		all[0] = first;
		System.arraycopy(rest, 0, all, 1, rest.length);
		return all;
	}

	static byte[] aes256ctr(byte[] key, byte[] data) {
		try {
			final Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
			cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(new byte[16]));
			return cipher.doFinal(data);
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException("AES-256-CTR is not available: "+ e);
		}
	}
}
