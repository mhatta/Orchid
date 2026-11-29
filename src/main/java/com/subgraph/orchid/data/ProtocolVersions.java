package com.subgraph.orchid.data;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * The subprotocol versions that a relay supports (tor-spec, "Subprotocol
 * versioning"), from the "pr" line of its consensus entry or the "proto"
 * line of its descriptor: for example
 * <code>Cons=1-2 Desc=1-2 FlowCtrl=1-2 Link=4-5 Padding=2 Relay=1-4</code>.
 *
 * Each entry is a protocol name, "=", and a comma separated list of
 * versions or ranges of versions.  Entries that cannot be parsed are
 * ignored, as Tor does for protocols it does not know, so that a relay is
 * not thought to support anything because of them.
 */
public final class ProtocolVersions {
	/* Protocols and versions that Orchid checks for */
	public final static String RELAY = "Relay";
	public final static String FLOW_CTRL = "FlowCtrl";
	public final static String PADDING = "Padding";

	/** Relay=4: the ntor-v3 handshake (proposal 332). */
	public final static int RELAY_NTOR_V3 = 4;
	/** FlowCtrl=2: congestion control (proposal 324). */
	public final static int FLOW_CTRL_CC = 2;
	/** Padding=2: the circuit padding machines for onion service circuits (proposal 302). */
	public final static int PADDING_HS_SETUP = 2;

	/* Versions above this are not parsed (Tor allows 63) */
	private final static int MAX_VERSION = 63;

	public final static ProtocolVersions NONE = new ProtocolVersions(Collections.<String, Long>emptyMap());

	/* For each protocol, the versions as bits */
	private final Map<String, Long> versions;

	private ProtocolVersions(Map<String, Long> versions) {
		this.versions = versions;
	}

	public static ProtocolVersions parse(String line) {
		final Map<String, Long> map = new HashMap<String, Long>();
		if(line != null) {
			for(String entry: line.trim().split("\\s+")) {
				parseEntry(entry, map);
			}
		}
		return new ProtocolVersions(map);
	}

	private static void parseEntry(String entry, Map<String, Long> map) {
		final int eq = entry.indexOf('=');
		if(eq <= 0) {
			return;
		}
		final String name = entry.substring(0, eq);
		long bits = 0;
		final String list = entry.substring(eq + 1);
		if(!list.isEmpty()) {
			for(String item: list.split(",")) {
				final Long b = parseRange(item);
				if(b == null) {
					return;
				}
				bits |= b;
			}
		}
		final Long old = map.get(name);
		map.put(name, (old == null) ? bits : (old | bits));
	}

	/* The bits of "n" or "lo-hi", or null if it cannot be parsed */
	private static Long parseRange(String item) {
		final int dash = item.indexOf('-');
		final int lo, hi;
		try {
			if(dash < 0) {
				lo = hi = Integer.parseInt(item);
			} else {
				lo = Integer.parseInt(item.substring(0, dash));
				hi = Integer.parseInt(item.substring(dash + 1));
			}
		} catch (NumberFormatException e) {
			return null;
		}
		if(lo < 0 || hi > MAX_VERSION || lo > hi) {
			return null;
		}
		long bits = 0;
		for(int v = lo; v <= hi; v++) {
			bits |= (1L << v);
		}
		return bits;
	}

	public boolean supports(String protocol, int version) {
		if(version < 0 || version > MAX_VERSION) {
			return false;
		}
		final Long bits = versions.get(protocol);
		return bits != null && (bits & (1L << version)) != 0;
	}

	public boolean isEmpty() {
		return versions.isEmpty();
	}

	public String toString() {
		return "ProtocolVersions"+ versions.keySet();
	}
}
