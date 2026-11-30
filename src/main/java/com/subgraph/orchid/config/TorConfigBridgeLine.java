package com.subgraph.orchid.config;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.data.IPv4Address;

/**
 * A bridge, as given by a bridge line: optionally a pluggable transport,
 * the address and port, optionally the fingerprint, and the transport's
 * key=value arguments.
 */
public class TorConfigBridgeLine {
	
	private final String transport;
	private final IPv4Address address;
	private final int port;
	private final HexDigest fingerprint;
	private final Map<String, String> arguments;

	TorConfigBridgeLine(IPv4Address address, int port, HexDigest fingerprint) {
		this(null, address, port, fingerprint, Collections.<String, String>emptyMap());
	}

	TorConfigBridgeLine(String transport, IPv4Address address, int port, HexDigest fingerprint, Map<String, String> arguments) {
		this.transport = transport;
		this.address = address;
		this.port = port;
		this.fingerprint = fingerprint;
		this.arguments = Collections.unmodifiableMap(new LinkedHashMap<String, String>(arguments));
	}

	/**
	 * Parse a bridge line as Tor reads its Bridge option, with or without
	 * the word "Bridge": <code>[transport] IPv4:port [fingerprint]
	 * [key=value ...]</code>.  The fingerprint may be written with spaces
	 * in groups of four, as Tor prints it, and the arguments are kept for
	 * the transport.
	 *
	 * @throws IllegalArgumentException If the line cannot be used: no
	 *         address, an IPv6 address (not supported yet), a bad port or
	 *         fingerprint, or arguments without a transport.
	 * @since 2.11.0
	 */
	public static TorConfigBridgeLine parse(String line) {
		if(line == null) {
			throw new IllegalArgumentException("No bridge line");
		}
		final String[] words = line.trim().split("\\s+");
		int i = 0;
		if(i < words.length && words[i].equalsIgnoreCase("bridge")) {
			i++;
		}
		if(i >= words.length || words[i].isEmpty()) {
			throw new IllegalArgumentException("Empty bridge line");
		}
		String transport = null;
		if(words[i].indexOf(':') < 0) {
			transport = words[i].toLowerCase(Locale.ROOT);
			if(!transport.matches("[a-z0-9_]+")) {
				throw new IllegalArgumentException("Bad transport name in bridge line");
			}
			i++;
		}
		if(i >= words.length) {
			throw new IllegalArgumentException("No address in bridge line");
		}
		final String hostPort = words[i++];
		if(hostPort.startsWith("[")) {
			throw new IllegalArgumentException("IPv6 bridges are not supported yet");
		}
		final int colon = hostPort.lastIndexOf(':');
		if(colon <= 0 || !IPv4Address.isValidIPv4AddressString(hostPort.substring(0, colon))) {
			throw new IllegalArgumentException("Bridge line needs an IPv4 address and port");
		}
		final int port;
		try {
			port = Integer.parseInt(hostPort.substring(colon + 1));
		} catch (NumberFormatException e) {
			throw new IllegalArgumentException("Bad port in bridge line");
		}
		if(port < 1 || port > 65535) {
			throw new IllegalArgumentException("Bad port in bridge line");
		}
		final IPv4Address address = IPv4Address.createFromString(hostPort.substring(0, colon));

		/* The fingerprint: 40 hex digits, possibly in groups */
		final StringBuilder hex = new StringBuilder();
		while(i < words.length && words[i].indexOf('=') < 0 && hex.length() < 40) {
			hex.append(words[i++]);
		}
		HexDigest fingerprint = null;
		if(hex.length() > 0) {
			final String h = hex.toString().replace("$", "");
			if(!h.matches("[0-9A-Fa-f]{40}")) {
				throw new IllegalArgumentException("Bad fingerprint in bridge line");
			}
			fingerprint = HexDigest.createFromString(h);
		}
		final Map<String, String> arguments = new LinkedHashMap<String, String>();
		for(; i < words.length; i++) {
			final int eq = words[i].indexOf('=');
			if(eq <= 0) {
				throw new IllegalArgumentException("Bad argument in bridge line");
			}
			arguments.put(words[i].substring(0, eq), words[i].substring(eq + 1));
		}
		if(transport == null && !arguments.isEmpty()) {
			throw new IllegalArgumentException("Bridge line has arguments but no transport");
		}
		return new TorConfigBridgeLine(transport, address, port, fingerprint, arguments);
	}

	/** The pluggable transport, in lower case, or null for a plain bridge. @since 2.11.0 */
	public String getTransport() {
		return transport;
	}

	public IPv4Address getAddress() {
		return address;
	}
	
	public int getPort() {
		return port;
	}
	
	public HexDigest getFingerprint() {
		return fingerprint;
	}

	/** The transport's key=value arguments, in order; empty for a plain bridge. @since 2.11.0 */
	public Map<String, String> getArguments() {
		return arguments;
	}
}
