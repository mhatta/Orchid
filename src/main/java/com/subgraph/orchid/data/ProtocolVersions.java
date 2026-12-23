package com.subgraph.orchid.data;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;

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
	/** @since 3.5.0 */
	public final static String CONFLUX = "Conflux";

	/** Relay=4: the ntor-v3 handshake (proposal 332). */
	public final static int RELAY_NTOR_V3 = 4;
	/** Relay=5: the subprotocol request extension of ntor-v3 (proposal 346). @since 3.1.0 */
	public final static int RELAY_NEGOTIATE_SUBPROTO = 5;
	/** Relay=6: Counter Galois Onion relay cell encryption (proposal 359). @since 3.1.0 */
	public final static int RELAY_CRYPT_CGO = 6;
	/** The number of the Relay subprotocol in a subprotocol request (tor-spec, "Subprotocol versioning"). */
	public final static int RELAY_NUMBER = 2;
	/** FlowCtrl=2: congestion control (proposal 324). */
	public final static int FLOW_CTRL_CC = 2;
	/** Conflux=1: linked circuits (proposal 329). @since 3.5.0 */
	public final static int CONFLUX_BASE = 1;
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

	/**
	 * The subprotocol versions that Orchid supports as a client, in the
	 * terms of the consensus' required-client-protocols and
	 * recommended-client-protocols lines (tor-spec, "Subprotocol
	 * versioning").  Since 3.1.0: DirCache=2 (consensus diffs), Desc=3
	 * and Microdesc=3 (descriptors without TAP keys), Desc=4 (Happy
	 * Families: paths are built with the family-ids of microdescriptors),
	 * Relay=5 (the subprotocol request) and Relay=6 (CGO); since 3.5.0
	 * Conflux=1.  Not Relay=1 (TAP) or HSIntro=5 (a service's DoS
	 * parameters).
	 *
	 * @since 2.11.0
	 */
	public final static ProtocolVersions ORCHID_CLIENT = parse(
			"Conflux=1 Cons=1-2 Desc=1-4 DirCache=1-2 FlowCtrl=1-2 HSDir=2 HSIntro=4 HSRend=1-2 Link=4-5 Microdesc=1-3 Padding=2 Relay=2-6");

	/**
	 * The versions listed here that <code>supported</code> lacks, or an
	 * empty set.  For "required-client-protocols", a non-empty result means
	 * that Tor would refuse to run.
	 *
	 * @since 2.11.0
	 */
	public ProtocolVersions missingFrom(ProtocolVersions supported) {
		final Map<String, Long> missing = new TreeMap<String, Long>();
		for(Map.Entry<String, Long> e: versions.entrySet()) {
			final Long have = supported.versions.get(e.getKey());
			final long lacking = e.getValue() & ~((have == null) ? 0L : have);
			if(lacking != 0) {
				missing.put(e.getKey(), lacking);
			}
		}
		return new ProtocolVersions(missing);
	}

	/** In the form of a "proto" line, protocols sorted by name: "Link=4-5 Relay=2,4". */
	public String toProtocolString() {
		final StringBuilder sb = new StringBuilder();
		for(Map.Entry<String, Long> e: new TreeMap<String, Long>(versions).entrySet()) {
			if(sb.length() > 0) {
				sb.append(' ');
			}
			sb.append(e.getKey()).append('=').append(rangesOf(e.getValue()));
		}
		return sb.toString();
	}

	private static String rangesOf(long bits) {
		final StringBuilder sb = new StringBuilder();
		int v = 0;
		while(v <= MAX_VERSION) {
			if((bits & (1L << v)) == 0) {
				v++;
				continue;
			}
			int end = v;
			while(end + 1 <= MAX_VERSION && (bits & (1L << (end + 1))) != 0) {
				end++;
			}
			if(sb.length() > 0) {
				sb.append(',');
			}
			sb.append(v);
			if(end > v) {
				sb.append('-').append(end);
			}
			v = end + 1;
		}
		return sb.toString();
	}

	public String toString() {
		return "ProtocolVersions["+ toProtocolString() +"]";
	}
}
