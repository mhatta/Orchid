package com.subgraph.orchid.circuits;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.subgraph.orchid.TorParsingException;

/*
 * The body of a RELAY_RESOLVED cell (tor-spec section 6.4): answers of
 *
 *     type [1 byte] length [1 byte] value [length bytes] TTL [4 bytes]
 *
 * type 0x04 an IPv4 address (4 bytes), 0x06 an IPv6 address (16 bytes),
 * 0x00 a host name (answer to a reverse lookup, ignored here), 0xF0 a
 * transient error, 0xF1 a nontransient error (the name does not exist).
 */
final class ResolveAnswer {
	static final int TYPE_HOSTNAME = 0x00;
	static final int TYPE_IPV4 = 0x04;
	static final int TYPE_IPV6 = 0x06;
	static final int TYPE_ERROR_TRANSIENT = 0xF0;
	static final int TYPE_ERROR_NONTRANSIENT = 0xF1;

	private final List<byte[]> addresses;
	private final int ttl;
	private final boolean transientError;
	private final boolean nontransientError;

	/* The exit that answered (3.5.0), or null */
	private final com.subgraph.orchid.Router exitRouter;

	private ResolveAnswer(List<byte[]> addresses, int ttl, boolean transientError, boolean nontransientError) {
		this(addresses, ttl, transientError, nontransientError, null);
	}

	private ResolveAnswer(List<byte[]> addresses, int ttl, boolean transientError, boolean nontransientError, com.subgraph.orchid.Router exitRouter) {
		this.addresses = Collections.unmodifiableList(addresses);
		this.ttl = ttl;
		this.transientError = transientError;
		this.nontransientError = nontransientError;
		this.exitRouter = exitRouter;
	}

	/* This answer, as given by this exit */
	ResolveAnswer fromExit(com.subgraph.orchid.Router exit) {
		return new ResolveAnswer(addresses, ttl, transientError, nontransientError, exit);
	}

	com.subgraph.orchid.Router getExitRouter() {
		return exitRouter;
	}

	static ResolveAnswer parse(byte[] payload) {
		final List<byte[]> addresses = new ArrayList<byte[]>();
		long ttl = Long.MAX_VALUE;
		boolean transientError = false, nontransientError = false;
		int i = 0;
		while(i < payload.length) {
			if(payload.length - i < 2) {
				throw new TorParsingException("Truncated RELAY_RESOLVED answer");
			}
			final int type = payload[i] & 0xFF;
			final int length = payload[i + 1] & 0xFF;
			if(payload.length - i < 2 + length + 4) {
				throw new TorParsingException("Truncated RELAY_RESOLVED answer");
			}
			final int start = i + 2;
			final long answerTtl = ((payload[start + length] & 0xFFL) << 24) | ((payload[start + length + 1] & 0xFFL) << 16)
					| ((payload[start + length + 2] & 0xFFL) << 8) | (payload[start + length + 3] & 0xFFL);
			switch(type) {
			case TYPE_IPV4:
			case TYPE_IPV6:
				if(length != ((type == TYPE_IPV4) ? 4 : 16)) {
					throw new TorParsingException("RELAY_RESOLVED address of a wrong length");
				}
				final byte[] address = new byte[length];
				System.arraycopy(payload, start, address, 0, length);
				addresses.add(address);
				ttl = Math.min(ttl, answerTtl);
				break;
			case TYPE_ERROR_TRANSIENT:
				transientError = true;
				break;
			case TYPE_ERROR_NONTRANSIENT:
				nontransientError = true;
				break;
			default:
				// A host name (reverse lookups), or a type of the future
				break;
			}
			i = start + length + 4;
		}
		final int ttlSeconds = (ttl == Long.MAX_VALUE) ? 0 : (int) Math.min(ttl, Integer.MAX_VALUE);
		return new ResolveAnswer(addresses, ttlSeconds, transientError, nontransientError);
	}

	/* IPv4 (4 bytes) and IPv6 (16 bytes) addresses */
	List<byte[]> getAddresses() {
		return addresses;
	}

	int getTtl() {
		return ttl;
	}

	/* The exit's resolver failed for now; another exit may do better */
	boolean isTransientError() {
		return addresses.isEmpty() && transientError;
	}

	/* The name does not exist (or has no address) */
	boolean isNotFound() {
		return addresses.isEmpty() && !transientError;
	}

	boolean hadNontransientError() {
		return nontransientError;
	}
}
