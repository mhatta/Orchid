package com.subgraph.orchid.crypto;

import java.security.GeneralSecurityException;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import com.subgraph.orchid.TorException;
import com.subgraph.orchid.misc.Utils;

/**
 * Counter Galois Onion (CGO), the relay cell encryption of proposal 359,
 * instantiated with AES-128 as Tor and Arti use it.
 * <p>
 * The layers, in the terms of the proposal:
 * <ul>
 * <li>ET, a tweakable block cipher (LRW2): ENC_ET((KB,KU), T, M) =
 *     UH(KU,T) ^ AES(KB, M ^ UH(KU,T)), with POLYVAL as UH;</li>
 * <li>PRF((K,B), T, t) = CTR(K, MASK(UH(B,T)) + t*31), 493 bytes for t=0
 *     and 80 bytes for t=1;</li>
 * <li>UIV+, a wide-block cipher over the 509 bytes of a relay cell body,
 *     split into X_L (16 bytes, the tag) and X_R (493 bytes): Y_L =
 *     ENC_ET(J, H|X_R, X_L), Y_R = X_R ^ PRF(S, Y_L, 0); the tweak H is the
 *     previous tag T' and one byte AD, the cell command (RELAY or
 *     RELAY_EARLY); UPDATE_UIV replaces the keys and the nonce with
 *     PRF(S, N, 1);</li>
 * <li>the onion layer of one hop and one direction: the keys K (64 bytes),
 *     the nonce N (16 bytes) and the last tag T' (16 bytes, zero at
 *     first).</li>
 * </ul>
 * Encryption with UIV+ resists tagging; decryption is malleable.  So, as
 * the proposal requires, the client always decrypts and relays always
 * encrypt: {@link #originate} and {@link #encryptOutbound} decrypt, and
 * {@link #decryptInbound} decrypts too.  The relay side
 * ({@link #relayDecryptOutbound}, {@link #relayOriginate},
 * {@link #relayEncryptInbound}) is here for the tests, which check both
 * sides against the reference implementation's vectors.
 * <p>
 * A state is used by one thread at a time (the circuit's send lock, or its
 * reading thread).
 *
 * @since 3.1.0
 */
public final class CounterGaloisOnion {
	/** The relay cell body: tag and payload. */
	public final static int CELL_BODY_LEN = 509;
	public final static int TAG_LEN = 16;
	final static int PAYLOAD_LEN = CELL_BODY_LEN - TAG_LEN;
	/** K: J = (KB, KU) and S = (K, B), 16 bytes each. */
	public final static int KEY_LEN = 64;
	public final static int NONCE_LEN = 16;
	/** The key material of one direction: K | N. */
	public final static int STATE_SEED_LEN = KEY_LEN + NONCE_LEN;

	private final static int PRF_N1_OFFSET_BLOCKS = 31;
	private final static int PRF_N1_LEN = KEY_LEN + NONCE_LEN;

	private final byte[] keys = new byte[KEY_LEN];
	private final byte[] nonce = new byte[NONCE_LEN];
	private final byte[] lastTag = new byte[TAG_LEN];

	/* AES with KB (ET) and with K (the PRF's counter mode); POLYVAL keyed with KU and with B */
	private final Cipher etEncrypt;
	private final Cipher etDecrypt;
	private final Cipher ctr;
	private Polyval ku;
	private Polyval b;
	private SecretKeySpec k;

	/*
	 * Scratch space for one cell (3.1.1: fewer allocations per cell).  A
	 * direction handles one cell at a time, as lastTag already requires.
	 */
	private final byte[] block = new byte[16];
	private final byte[] tweak = new byte[16];
	private final byte[] iv = new byte[16];
	private final byte[] tag = new byte[TAG_LEN];

	/** One direction of a hop, from K | N (80 bytes) at <code>offset</code>. */
	public CounterGaloisOnion(byte[] seed, int offset) {
		try {
			etEncrypt = Cipher.getInstance("AES/ECB/NoPadding");
			etDecrypt = Cipher.getInstance("AES/ECB/NoPadding");
			ctr = Cipher.getInstance("AES/CTR/NoPadding");
		} catch (GeneralSecurityException e) {
			throw new TorException("AES is not available: "+ e);
		}
		System.arraycopy(seed, offset, keys, 0, KEY_LEN);
		System.arraycopy(seed, offset + KEY_LEN, nonce, 0, NONCE_LEN);
		rekey();
	}

	/* For the tests */
	public void setLastTag(byte[] tag) {
		System.arraycopy(tag, 0, lastTag, 0, TAG_LEN);
	}

	public byte[] getKeys() {
		return keys.clone();
	}

	public byte[] getNonce() {
		return nonce.clone();
	}

	public byte[] getLastTag() {
		return lastTag.clone();
	}

	private void rekey() {
		try {
			final SecretKeySpec kb = new SecretKeySpec(keys, 0, 16, "AES");
			etEncrypt.init(Cipher.ENCRYPT_MODE, kb);
			etDecrypt.init(Cipher.DECRYPT_MODE, kb);
		} catch (GeneralSecurityException e) {
			throw new TorException(e);
		}
		ku = new Polyval(keys, 16);
		b = new Polyval(keys, 48);
		k = new SecretKeySpec(keys, 32, 16, "AES");
	}

	/* UH(KU, T' | AD | X_R) into tweak: 510 bytes, the last block padded with zeros */
	private void tweakHash(byte[] tweakTag, int ad, byte[] cell, int offset) {
		final Polyval h = ku.reset();
		h.update(tweakTag, 0, TAG_LEN);
		block[0] = (byte) ad;
		System.arraycopy(cell, offset + TAG_LEN, block, 1, 15);
		h.update(block, 0, 16);
		h.update(cell, offset + TAG_LEN + 15, PAYLOAD_LEN - 15);
		h.digest(tweak, 0);
	}

	/* ENC_ET or DEC_ET of the tag in place, with the tweak T' | AD | X_R */
	void et(boolean encrypt, byte[] tweakTag, int ad, byte[] cell, int offset) {
		tweakHash(tweakTag, ad, cell, offset);
		for(int i = 0; i < 16; i++) {
			block[i] = (byte) (cell[offset + i] ^ tweak[i]);
		}
		try {
			(encrypt ? etEncrypt : etDecrypt).doFinal(block, 0, 16, block, 0);
			for(int i = 0; i < 16; i++) {
				cell[offset + i] = (byte) (block[i] ^ tweak[i]);
			}
		} catch (GeneralSecurityException e) {
			throw new TorException(e);
		}
	}

	/* The PRF's stream for the tweak at tweakOffset: XORed into out, or returned when out is null */
	byte[] prf(byte[] tweak, int tweakOffset, boolean t, byte[] out, int outOffset, int length) {
		b.reset().update(tweak, tweakOffset, 16).digest(iv, 0);
		iv[15] &= (byte) 0xC0;
		if(t) {
			// The low six bits are clear, so adding 31 is setting them
			iv[15] |= PRF_N1_OFFSET_BLOCKS;
		}
		try {
			ctr.init(Cipher.ENCRYPT_MODE, k, new IvParameterSpec(iv));
			if(out == null) {
				return ctr.doFinal(new byte[length]);
			}
			// Counter mode XORs its stream into the bytes, here in place
			ctr.doFinal(out, outOffset, length, out, outOffset);
			return null;
		} catch (GeneralSecurityException e) {
			throw new TorException(e);
		}
	}

	/** ENC_UIV with the tweak (T', AD), in place on the 509 bytes at offset. */
	void uivEncrypt(byte[] tweakTag, int ad, byte[] cell, int offset) {
		et(true, tweakTag, ad, cell, offset);
		prf(cell, offset, false, cell, offset + TAG_LEN, PAYLOAD_LEN);
	}

	/** DEC_UIV with the tweak (T', AD), in place on the 509 bytes at offset. */
	void uivDecrypt(byte[] tweakTag, int ad, byte[] cell, int offset) {
		prf(cell, offset, false, cell, offset + TAG_LEN, PAYLOAD_LEN);
		et(false, tweakTag, ad, cell, offset);
	}

	/** UPDATE_UIV: new keys from PRF(S, n, 1), and the new nonce into <code>nonce</code>. */
	void update(byte[] n) {
		final byte[] seed = prf(n, 0, true, null, 0, PRF_N1_LEN);
		System.arraycopy(seed, 0, keys, 0, KEY_LEN);
		System.arraycopy(seed, KEY_LEN, nonce, 0, NONCE_LEN);
		Arrays.fill(seed, (byte) 0);
		rekey();
	}

	/* Client side */

	/**
	 * Originate a cell for this hop: the nonce goes into the tag, then this
	 * hop's layer, then the keys move on.  The cell body (509 bytes at
	 * <code>offset</code>) holds the message after its first 16 bytes.
	 *
	 * @return The cell's tag at this hop: what the hop's SENDME will carry.
	 */
	public byte[] originate(int ad, byte[] cell, int offset) {
		System.arraycopy(nonce, 0, cell, offset, TAG_LEN);
		encryptOutbound(ad, cell, offset);
		update(nonce);
		return Arrays.copyOfRange(cell, offset, offset + TAG_LEN);
	}

	/** The layer of a hop the cell passes through on its way out. */
	public void encryptOutbound(int ad, byte[] cell, int offset) {
		System.arraycopy(cell, offset, tag, 0, TAG_LEN);
		uivDecrypt(lastTag, ad, cell, offset);
		System.arraycopy(tag, 0, lastTag, 0, TAG_LEN);
	}

	/**
	 * Remove this hop's layer from a cell coming in.
	 *
	 * @return The tag the hop sent, if the cell is this hop's (its tag
	 *         decrypts to the nonce); null if it comes from further on.
	 */
	public byte[] decryptInbound(int ad, byte[] cell, int offset) {
		System.arraycopy(cell, offset, tag, 0, TAG_LEN);
		uivDecrypt(lastTag, ad, cell, offset);
		System.arraycopy(tag, 0, lastTag, 0, TAG_LEN);
		if(!startsWithNonce(cell, offset)) {
			return null;
		}
		final byte[] received = tag.clone();
		update(received);
		return received;
	}

	/* Whether the 16 bytes at offset are the nonce, in constant time */
	private boolean startsWithNonce(byte[] cell, int offset) {
		int d = 0;
		for(int i = 0; i < TAG_LEN; i++) {
			d |= cell[offset + i] ^ nonce[i];
		}
		return d == 0;
	}

	/* Relay side, for the tests */

	/** A relay's layer on a cell going away from the client; the tag if the cell is the relay's. */
	public byte[] relayDecryptOutbound(int ad, byte[] cell, int offset) {
		final byte[] tag = Arrays.copyOfRange(cell, offset, offset + TAG_LEN);
		uivEncrypt(lastTag, ad, cell, offset);
		System.arraycopy(cell, offset, lastTag, 0, TAG_LEN);
		if(Utils.constantTimeArrayEquals(lastTag, nonce)) {
			update(nonce);
			return tag;
		}
		return null;
	}

	/** A relay's layer on a cell towards the client that it passes on. */
	public void relayEncryptInbound(int ad, byte[] cell, int offset) {
		uivEncrypt(lastTag, ad, cell, offset);
		System.arraycopy(cell, offset, lastTag, 0, TAG_LEN);
	}

	/** A relay's own cell towards the client. */
	public byte[] relayOriginate(int ad, byte[] cell, int offset) {
		System.arraycopy(nonce, 0, cell, offset, TAG_LEN);
		relayEncryptInbound(ad, cell, offset);
		System.arraycopy(cell, offset, nonce, 0, TAG_LEN);
		update(nonce);
		return lastTag.clone();
	}

	/** Overwrite the keys: this direction is no longer used. */
	public void destroy() {
		Arrays.fill(keys, (byte) 0);
		Arrays.fill(nonce, (byte) 0);
		Arrays.fill(lastTag, (byte) 0);
		Arrays.fill(block, (byte) 0);
		Arrays.fill(tweak, (byte) 0);
		Arrays.fill(iv, (byte) 0);
		Arrays.fill(tag, (byte) 0);
	}
}
