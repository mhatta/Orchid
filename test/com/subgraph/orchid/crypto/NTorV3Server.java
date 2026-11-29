package com.subgraph.orchid.crypto;

import java.nio.ByteBuffer;
import java.util.Arrays;

/**
 * The relay side of the ntor-v3 handshake, for tests (proposal 332,
 * "Server operation"), written from the specification apart from the
 * client so that each checks the other.
 */
public class NTorV3Server {
	public byte[] clientMessage;
	public byte[] reply;
	public byte[] keyMaterial;
	public byte[] kh;

	/**
	 * @return null if the client's handshake does not check out.
	 */
	public static NTorV3Server respond(byte[] b, byte[] relayKey, byte[] relayId, byte[] verification,
			byte[] onionskin, byte[] y, byte[] serverMessage, int keyMaterialLength) {
		final ByteBuffer bb = ByteBuffer.wrap(onionskin);
		final byte[] id = new byte[32], keyId = new byte[32], x = new byte[32];
		bb.get(id);
		bb.get(keyId);
		bb.get(x);
		final byte[] msg = new byte[bb.remaining() - 32];
		bb.get(msg);
		final byte[] mac = new byte[32];
		bb.get(mac);
		if(!Arrays.equals(id, relayId) || !Arrays.equals(keyId, relayKey)) {
			return null;
		}
		final byte[] proto = TorNTorV3KeyAgreement.PROTOID.getBytes();
		final byte[] xb = exp(x, b);
		final byte[] phase1 = Keccak.shake256(64, enc("kdf_phase1"), xb, id, x, relayKey, proto, TorNTorV3KeyAgreement.encap(verification));
		final byte[] encK1 = Arrays.copyOfRange(phase1, 0, 32);
		final byte[] macK1 = Arrays.copyOfRange(phase1, 32, 64);
		final byte[] expectedMac = Keccak.digestSha3_256(enc("msg_mac"), TorNTorV3KeyAgreement.encap(macK1), id, relayKey, x, msg);
		if(!Arrays.equals(expectedMac, mac)) {
			return null;
		}
		final NTorV3Server s = new NTorV3Server();
		s.clientMessage = TorNTorV3KeyAgreement.aes256ctr(encK1, msg);

		final byte[] yPub = new byte[32];
		Curve25519.crypto_scalarmult_base(yPub, y);
		final byte[] xy = exp(x, y);
		final byte[] ver = TorNTorV3KeyAgreement.encap(verification);
		final byte[] keySeed = Keccak.digestSha3_256(enc("key_seed"), xy, xb, id, relayKey, x, yPub, proto, ver);
		final byte[] verify = Keccak.digestSha3_256(enc("verify"), xy, xb, id, relayKey, x, yPub, proto, ver);
		final Keccak kdf = Keccak.shake256().update(enc("kdf_final")).update(keySeed);
		final byte[] encKey = kdf.squeeze(32);
		s.keyMaterial = kdf.squeeze(keyMaterialLength);
		s.kh = kdf.squeeze(20);
		final byte[] encryptedMsg = TorNTorV3KeyAgreement.aes256ctr(encKey, serverMessage);
		final byte[] auth = Keccak.digestSha3_256(enc("auth_final"), verify, id, relayKey, yPub, x, mac,
				TorNTorV3KeyAgreement.encap(encryptedMsg), proto, "Server".getBytes());
		final ByteBuffer r = ByteBuffer.allocate(64 + encryptedMsg.length);
		r.put(yPub);
		r.put(auth);
		r.put(encryptedMsg);
		s.reply = r.array();
		return s;
	}

	/** The first n bytes of the key stream after ENC_KEY, as in the test vectors. */
	static byte[] keystream(byte[] keySeed, int n) {
		final Keccak kdf = Keccak.shake256().update(enc("kdf_final")).update(keySeed);
		kdf.squeeze(32);
		return kdf.squeeze(n);
	}

	private static byte[] enc(String t) {
		return TorNTorV3KeyAgreement.encap(TorNTorV3KeyAgreement.tweak(t));
	}

	private static byte[] exp(byte[] point, byte[] scalar) {
		final byte[] out = new byte[32];
		Curve25519.crypto_scalarmult(out, scalar, point);
		return out;
	}
}
