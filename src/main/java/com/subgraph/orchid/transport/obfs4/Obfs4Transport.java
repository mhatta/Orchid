package com.subgraph.orchid.transport.obfs4;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.SecureRandom;
import java.util.Map;

import com.subgraph.orchid.BridgeConnectionFailure;
import com.subgraph.orchid.misc.SocketDeadline;
import com.subgraph.orchid.encoders.Base64;
import com.subgraph.orchid.transport.Transport;
import com.subgraph.orchid.transport.TransportException;

/**
 * The obfs4 pluggable transport, client side, in pure Java: bridge lines
 * such as
 *
 * <pre>obfs4 192.0.2.1:443 FINGERPRINT cert=... iat-mode=0</pre>
 *
 * as bridges.torproject.org hands them out.  The connection to the bridge
 * looks like random bytes from the first byte on: the handshake hides its
 * keys with Elligator 2, and the frames that follow are encrypted and
 * padded, their lengths masked.  It follows obfs4proxy (0.0.14, and
 * lyrebird, which carries the same obfs4): the handshake, the framing, the
 * padding distributions the bridge seeds, and the inter-arrival timing of
 * iat-mode 1 and 2.
 *
 * <p>Built in since 3.3.0; {@link com.subgraph.orchid.TorConfig#registerTransport}
 * replaces it.</p>
 *
 * <p>What it does not hide: obfs4 makes a connection look like nothing in
 * particular, which a censor that allows only protocols it recognizes can
 * still block, and its handshake ends after a few round trips in a way an
 * observer with much traffic can learn to spot.  Bridges handed out
 * publicly are enumerated and blocked in some countries; WebTunnel and
 * bridges from friends complement it.</p>
 *
 * @since 3.3.0
 */
public final class Obfs4Transport implements Transport {
	/** The transport's name in bridge lines. */
	public static final String NAME = "obfs4";

	/* The node ID (20 bytes) and the identity public key (32), in base64 without its "==" */
	static final int CERT_LENGTH = Obfs4Handshake.NODE_ID_LENGTH + Obfs4Handshake.KEY_LENGTH;

	private final SecureRandom random;

	public Obfs4Transport() {
		this(new SecureRandom());
	}

	/* For tests: a given random generator */
	Obfs4Transport(SecureRandom random) {
		this.random = random;
	}

	@Override
	public String getName() {
		return NAME;
	}

	/** The keys of a bridge line: from cert=, or from node-id= and public-key= (hex). */
	static final class BridgeKeys {
		final byte[] nodeId;
		final byte[] identityKey;
		final int iatMode;

		BridgeKeys(byte[] nodeId, byte[] identityKey, int iatMode) {
			this.nodeId = nodeId;
			this.identityKey = identityKey;
			this.iatMode = iatMode;
		}

		/* The messages name the argument, never its value: the cert is the bridge's secret */
		static BridgeKeys parse(Map<String, String> arguments) {
			final byte[] nodeId;
			final byte[] identityKey;
			final String cert = arguments.get("cert");
			if(cert != null) {
				final byte[] raw = decodeCert(cert);
				nodeId = java.util.Arrays.copyOfRange(raw, 0, Obfs4Handshake.NODE_ID_LENGTH);
				identityKey = java.util.Arrays.copyOfRange(raw, Obfs4Handshake.NODE_ID_LENGTH, CERT_LENGTH);
			} else {
				final String id = arguments.get("node-id");
				final String key = arguments.get("public-key");
				if(id == null || key == null) {
					throw new IllegalArgumentException("obfs4 bridge line without cert=");
				}
				nodeId = decodeHex(id, Obfs4Handshake.NODE_ID_LENGTH, "node-id=");
				identityKey = decodeHex(key, Obfs4Handshake.KEY_LENGTH, "public-key=");
			}
			final String iat = arguments.get("iat-mode");
			if(iat == null) {
				throw new IllegalArgumentException("obfs4 bridge line without iat-mode=");
			}
			final int iatMode;
			try {
				iatMode = Integer.parseInt(iat);
			} catch(NumberFormatException e) {
				throw new IllegalArgumentException("obfs4 bridge line with an invalid iat-mode=");
			}
			if(iatMode < Obfs4Socket.IAT_NONE || iatMode > Obfs4Socket.IAT_PARANOID) {
				throw new IllegalArgumentException("obfs4 bridge line with an invalid iat-mode=");
			}
			return new BridgeKeys(nodeId, identityKey, iatMode);
		}

		private static byte[] decodeCert(String cert) {
			final byte[] raw;
			try {
				// Standard base64, sent without its padding "=="
				raw = Base64.decode(cert.endsWith("=") ? cert : cert + "==");
			} catch(RuntimeException e) {
				throw new IllegalArgumentException("obfs4 bridge line with an invalid cert=");
			}
			if(raw == null || raw.length != CERT_LENGTH) {
				throw new IllegalArgumentException("obfs4 bridge line with an invalid cert=");
			}
			return raw;
		}

		private static byte[] decodeHex(String s, int length, String what) {
			if(s.length() != 2 * length) {
				throw new IllegalArgumentException("obfs4 bridge line with an invalid "+ what);
			}
			final byte[] out = new byte[length];
			for(int i = 0; i < length; i++) {
				final int hi = Character.digit(s.charAt(2 * i), 16);
				final int lo = Character.digit(s.charAt(2 * i + 1), 16);
				if(hi < 0 || lo < 0) {
					throw new IllegalArgumentException("obfs4 bridge line with an invalid "+ what);
				}
				out[i] = (byte) ((hi << 4) | lo);
			}
			return out;
		}
	}

	@Override
	public void checkArguments(Map<String, String> arguments) {
		BridgeKeys.parse(arguments);
	}

	/*
	 * TCP to the bridge, then the handshake, both within timeoutMillis (the
	 * handshake takes a round trip, and the bridge's answer can be up to 8 KB).
	 * Failures are counted as CONNECT (TCP), TIMEOUT or TRANSPORT (the
	 * handshake); messages never name the bridge.
	 */
	@Override
	public Socket connect(InetSocketAddress bridge, Map<String, String> arguments, int timeoutMillis) throws IOException {
		final BridgeKeys keys;
		try {
			keys = BridgeKeys.parse(arguments);
		} catch(IllegalArgumentException e) {
			throw new TransportException(BridgeConnectionFailure.TRANSPORT, e.getMessage());
		}
		final long deadline = System.currentTimeMillis() + Math.max(1, timeoutMillis);
		final Socket tcp = new Socket();
		boolean done = false;
		try {
			try {
				tcp.connect(bridge, Math.max(1, timeoutMillis));
			} catch(SocketTimeoutException e) {
				throw new SocketTimeoutException("obfs4: timed out connecting to the bridge");
			} catch(InterruptedIOException e) {
				throw e;
			} catch(IOException e) {
				throw new TransportException(BridgeConnectionFailure.CONNECT,
						"obfs4: could not connect to the bridge ("+ e.getClass().getSimpleName() +")");
			}
			tcp.setTcpNoDelay(true);
			tcp.setSoTimeout((int) Math.max(1, deadline - System.currentTimeMillis()));
			final Obfs4Socket socket;
			// The read timeout alone starts again with each byte (3.6.0)
			final SocketDeadline limit = SocketDeadline.start(deadline, tcp);
			try {
				socket = Obfs4Socket.handshake(tcp, keys.nodeId, keys.identityKey, keys.iatMode, random);
			} catch(SocketTimeoutException e) {
				throw new SocketTimeoutException("obfs4: timed out waiting for the bridge's handshake");
			} catch(TransportException e) {
				throw e;
			} catch(InterruptedIOException e) {
				throw e;
			} catch(IOException e) {
				if(limit.end()) {
					throw new SocketTimeoutException("obfs4: timed out waiting for the bridge's handshake");
				}
				throw new TransportException(BridgeConnectionFailure.TRANSPORT,
						"obfs4: the handshake with the bridge failed ("+ e.getClass().getSimpleName() +")");
			} finally {
				limit.end();
			}
			tcp.setSoTimeout(0);
			done = true;
			return socket;
		} finally {
			if(!done) {
				try {
					tcp.close();
				} catch(IOException e) {
					// closing anyway
				}
			}
		}
	}
}
