package com.subgraph.orchid.transport.obfs4;

import java.security.SecureRandom;
import java.util.Arrays;

import com.subgraph.orchid.crypto.XSalsa20Poly1305;

/**
 * obfs4's frames (transports/obfs4/framing): each is a 2-byte length,
 * masked with the next block of a {@link HashDrbg}, and a NaCl secretbox
 * whose nonce is a 16-byte prefix and a 64-bit counter from 1.
 *
 * <pre>
 * frame:  uint16 length ^ mask | secretbox(packet)
 * packet: uint8 type | uint16 payload length | payload | zero padding
 * </pre>
 *
 * Each direction has 72 bytes of key: the secretbox key (32), the nonce
 * prefix (16) and the DRBG seed (24).
 */
final class Obfs4Framing {
	/* 1500 - (40 + 12): a TCP segment of IPv6 with timestamps */
	static final int MAXIMUM_SEGMENT_LENGTH = 1448;
	static final int LENGTH_LENGTH = 2;
	static final int FRAME_OVERHEAD = LENGTH_LENGTH + XSalsa20Poly1305.TAG_LENGTH;
	static final int MAXIMUM_FRAME_PAYLOAD_LENGTH = MAXIMUM_SEGMENT_LENGTH - FRAME_OVERHEAD;
	static final int MAX_FRAME_LENGTH = MAXIMUM_SEGMENT_LENGTH - LENGTH_LENGTH;
	static final int MIN_FRAME_LENGTH = FRAME_OVERHEAD - LENGTH_LENGTH;

	static final int KEY_LENGTH = XSalsa20Poly1305.KEY_LENGTH + 16 + HashDrbg.SEED_LENGTH;

	static final int PACKET_OVERHEAD = 3;
	static final int MAX_PACKET_PAYLOAD_LENGTH = MAXIMUM_FRAME_PAYLOAD_LENGTH - PACKET_OVERHEAD;
	static final int HEADER_LENGTH = FRAME_OVERHEAD + PACKET_OVERHEAD;
	static final int PACKET_TYPE_PAYLOAD = 0;
	static final int PACKET_TYPE_PRNG_SEED = 1;
	static final int SEED_PACKET_PAYLOAD_LENGTH = HashDrbg.SEED_LENGTH;
	static final int INLINE_SEED_FRAME_LENGTH = FRAME_OVERHEAD + PACKET_OVERHEAD + SEED_PACKET_PAYLOAD_LENGTH;

	private Obfs4Framing() {}

	/* The nonce counter and the key of one direction */
	private static class Direction {
		final byte[] key;
		final byte[] noncePrefix;
		final HashDrbg drbg;
		long counter = 1;

		Direction(byte[] keyMaterial) {
			if(keyMaterial.length != KEY_LENGTH) {
				throw new IllegalArgumentException("obfs4 framing keys of 72 bytes");
			}
			key = Arrays.copyOfRange(keyMaterial, 0, 32);
			noncePrefix = Arrays.copyOfRange(keyMaterial, 32, 48);
			drbg = new HashDrbg(Arrays.copyOfRange(keyMaterial, 48, 72));
		}

		byte[] nonce() throws Obfs4Exception {
			if(counter == 0) {
				throw new Obfs4Exception("obfs4: the nonce counter wrapped");
			}
			final byte[] n = Arrays.copyOf(noncePrefix, 24);
			for(int i = 0; i < 8; i++) {
				n[16 + i] = (byte) (counter >>> (56 - 8 * i));
			}
			return n;
		}

		int lengthMask() {
			final byte[] b = drbg.nextBlock();
			return ((b[0] & 0xFF) << 8) | (b[1] & 0xFF);
		}
	}

	static final class Encoder extends Direction {
		Encoder(byte[] keyMaterial) {
			super(keyMaterial);
		}

		/** The frame of a packet (at most {@link #MAXIMUM_FRAME_PAYLOAD_LENGTH} bytes). */
		byte[] encode(byte[] packet, int offset, int length) throws Obfs4Exception {
			if(length > MAXIMUM_FRAME_PAYLOAD_LENGTH) {
				throw new IllegalArgumentException("obfs4: a packet too long for a frame");
			}
			final byte[] box = XSalsa20Poly1305.seal(key, nonce(), packet, offset, length);
			counter++;
			final int masked = box.length ^ lengthMask();
			final byte[] frame = new byte[LENGTH_LENGTH + box.length];
			frame[0] = (byte) (masked >>> 8);
			frame[1] = (byte) masked;
			System.arraycopy(box, 0, frame, LENGTH_LENGTH, box.length);
			return frame;
		}
	}

	static final class Decoder extends Direction {
		private final SecureRandom random;
		private int nextLength;
		private boolean nextLengthInvalid;
		private byte[] nextNonce;

		Decoder(byte[] keyMaterial, SecureRandom random) {
			super(keyMaterial);
			this.random = random;
		}

		/** The packets decoded from a buffer: what was used of it, and what it held. */
		static final class Result {
			final int consumed;
			final byte[] packet;

			Result(int consumed, byte[] packet) {
				this.consumed = consumed;
				this.packet = packet;
			}
		}

		/**
		 * Decode the next frame from buf[off..off+length): null if more
		 * bytes are needed (what was read of a length is kept).
		 *
		 * @throws Obfs4Exception if a frame does not verify, or its length
		 *         is impossible (only after reading as many bytes as an
		 *         invalid length would cover, as obfs4proxy does, so that
		 *         the failure does not tell where the frame ended)
		 */
		Result decode(byte[] buf, int off, int length) throws Obfs4Exception {
			int used = 0;
			if(nextLength == 0) {
				if(length < LENGTH_LENGTH) {
					return null;
				}
				nextNonce = nonce();
				int frameLength = (((buf[off] & 0xFF) << 8) | (buf[off + 1] & 0xFF)) ^ lengthMask();
				if(frameLength > MAX_FRAME_LENGTH || frameLength < MIN_FRAME_LENGTH) {
					nextLengthInvalid = true;
					frameLength = MIN_FRAME_LENGTH + random.nextInt(MAX_FRAME_LENGTH - MIN_FRAME_LENGTH + 1);
				}
				nextLength = frameLength;
				used = LENGTH_LENGTH;
			}
			if(length - used < nextLength) {
				return (used == 0) ? null : new Result(used, null);
			}
			final byte[] packet = XSalsa20Poly1305.open(key, nextNonce, buf, off + used, nextLength);
			if(packet == null || nextLengthInvalid) {
				throw new Obfs4Exception("obfs4: a frame from the bridge does not verify");
			}
			used += nextLength;
			nextLength = 0;
			counter++;
			return new Result(used, packet);
		}
	}
}
