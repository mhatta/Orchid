package com.subgraph.orchid.circuits;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

import com.subgraph.orchid.TorException;

/**
 * The extensions carried in the messages of the ntor-v3 handshake
 * (tor-spec, "Sending extensions in the circuit extension handshake"):
 *
 * <pre>
 *   N_EXTENSIONS     [1 byte]
 *   N_EXTENSIONS times:
 *     EXT_FIELD_TYPE [1 byte]
 *     EXT_FIELD_LEN  [1 byte]
 *     EXT_FIELD      [EXT_FIELD_LEN bytes]
 * </pre>
 */
final class CircuitExtensions {
	/** Client to relay: please use congestion control (empty body). */
	final static int CC_FIELD_REQUEST = 1;
	/** Relay to client: congestion control is on; the body is SENDME_INC (1 byte). */
	final static int CC_FIELD_RESPONSE = 2;
	/**
	 * Client to relay: turn these subprotocol versions on, or refuse the
	 * circuit (proposal 346).  The body is a list of (protocol number,
	 * version) byte pairs, sorted, without repeats.  The only version a
	 * client may ask for this way is Relay=6, CGO.
	 */
	final static int SUBPROTOCOL_REQUEST = 3;

	private CircuitExtensions() {}

	/** The client message that asks for congestion control. */
	static byte[] congestionControlRequest() {
		return encode(new int[] { CC_FIELD_REQUEST }, new byte[][] { new byte[0] });
	}

	/**
	 * The client message that asks for congestion control and, if
	 * <code>cgo</code>, for Counter Galois Onion (Relay=6), as Tor and Arti
	 * send them: CGO needs congestion control.
	 */
	static byte[] clientRequest(boolean cgo) {
		if(!cgo) {
			return congestionControlRequest();
		}
		final byte[] relayCgo = { (byte) com.subgraph.orchid.data.ProtocolVersions.RELAY_NUMBER,
				(byte) com.subgraph.orchid.data.ProtocolVersions.RELAY_CRYPT_CGO };
		return encode(new int[] { CC_FIELD_REQUEST, SUBPROTOCOL_REQUEST }, new byte[][] { new byte[0], relayCgo });
	}

	static byte[] encode(int[] types, byte[][] bodies) {
		final ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(types.length);
		for(int i = 0; i < types.length; i++) {
			if(bodies[i].length > 255) {
				throw new IllegalArgumentException("Extension body too long");
			}
			out.write(types[i]);
			out.write(bodies[i].length);
			out.write(bodies[i], 0, bodies[i].length);
		}
		return out.toByteArray();
	}

	/**
	 * Parse a message: the first extension of each type, in order.  Bytes
	 * after the last extension are ignored, as Tor does.
	 *
	 * @throws TorException if an extension runs past the end of the message.
	 */
	static Map<Integer, byte[]> parse(byte[] message) {
		final Map<Integer, byte[]> result = new LinkedHashMap<Integer, byte[]>();
		if(message == null || message.length == 0) {
			throw new TorException("Empty extension message");
		}
		final int n = message[0] & 0xFF;
		int offset = 1;
		for(int i = 0; i < n; i++) {
			if(offset + 2 > message.length) {
				throw new TorException("Truncated extension message");
			}
			final int type = message[offset] & 0xFF;
			final int length = message[offset + 1] & 0xFF;
			offset += 2;
			if(offset + length > message.length) {
				throw new TorException("Truncated extension in message");
			}
			if(!result.containsKey(type)) {
				result.put(type, Arrays.copyOfRange(message, offset, offset + length));
			}
			offset += length;
		}
		return result;
	}

	/**
	 * The SENDME_INC of a congestion control response in the relay's
	 * message, or 0 if the relay did not turn congestion control on.
	 *
	 * @throws TorException if the message is malformed.
	 */
	static int congestionControlSendmeInc(byte[] serverMessage) {
		final byte[] field = parse(serverMessage).get(CC_FIELD_RESPONSE);
		if(field == null) {
			return 0;
		}
		if(field.length < 1) {
			throw new TorException("Congestion control response without SENDME_INC");
		}
		return field[0] & 0xFF;
	}
}
