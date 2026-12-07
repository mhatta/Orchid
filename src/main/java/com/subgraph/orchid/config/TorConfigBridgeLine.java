package com.subgraph.orchid.config;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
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
	/* The address as the line gives it, for the transport: IPv4, or IPv6 with a transport */
	private final InetAddress lineAddress;

	TorConfigBridgeLine(IPv4Address address, int port, HexDigest fingerprint) {
		this(null, address, port, fingerprint, Collections.<String, String>emptyMap());
	}

	TorConfigBridgeLine(String transport, IPv4Address address, int port, HexDigest fingerprint, Map<String, String> arguments) {
		this(transport, address, address.toInetAddress(), port, fingerprint, arguments);
	}

	private TorConfigBridgeLine(String transport, IPv4Address address, InetAddress lineAddress, int port, HexDigest fingerprint, Map<String, String> arguments) {
		this.transport = transport;
		this.lineAddress = lineAddress;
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
	 * <p>
	 * A line with a transport may give an IPv6 address in brackets.  The
	 * transports that reach a bridge by other means (WebTunnel, meek) put
	 * a placeholder there, often IPv6 ("webtunnel [2001:db8::1]:443 ...").
	 * Since Orchid connects over IPv4 only, such a bridge gets a made-up
	 * address in 0.0.0.0/8 ({@link #getAddress()}), which no relay has,
	 * and the transport is given the line's address
	 * ({@link #getTransportAddress()}).  Since 3.0.0.
	 *
	 * @throws IllegalArgumentException If the line cannot be used: no
	 *         address, an IPv6 address without a transport (not supported
	 *         yet), a bad port or fingerprint, or arguments without a
	 *         transport.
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
			if(transport == null) {
				throw new IllegalArgumentException("IPv6 bridges are not supported yet");
			}
			return parseIPv6(transport, hostPort, words, i);
		}
		final int colon = hostPort.lastIndexOf(':');
		if(colon <= 0 || !IPv4Address.isValidIPv4AddressString(hostPort.substring(0, colon))) {
			throw new IllegalArgumentException("Bridge line needs an IPv4 address and port");
		}
		final int port = parsePort(hostPort.substring(colon + 1));
		final IPv4Address address = IPv4Address.createFromString(hostPort.substring(0, colon));
		return finish(transport, address, address.toInetAddress(), port, words, i);
	}

	/* "[IPv6]:port" of a line with a transport: a placeholder address */
	private static TorConfigBridgeLine parseIPv6(String transport, String hostPort, String[] words, int i) {
		final int close = hostPort.indexOf("]:");
		if(close < 0) {
			throw new IllegalArgumentException("Bridge line needs an address and port");
		}
		final String literal = hostPort.substring(1, close);
		if(literal.indexOf(':') < 0 || !literal.matches("[0-9A-Fa-f:.]+")) {
			throw new IllegalArgumentException("Bad IPv6 address in bridge line");
		}
		final InetAddress v6;
		try {
			v6 = InetAddress.getByName(literal);	// a literal: no lookup
		} catch (UnknownHostException e) {
			throw new IllegalArgumentException("Bad IPv6 address in bridge line");
		}
		if(!(v6 instanceof Inet6Address)) {
			throw new IllegalArgumentException("Bad IPv6 address in bridge line");
		}
		final int port = parsePort(hostPort.substring(close + 2));
		return finish(transport, placeholderFor(v6), v6, port, words, i);
	}

	/*
	 * A made-up IPv4 address for a bridge whose line gives IPv6: in
	 * 0.0.0.0/8, which no relay has, and different for different
	 * addresses, so that two such bridges are not taken for one.
	 */
	static IPv4Address placeholderFor(InetAddress v6) {
		return new IPv4Address(Arrays.hashCode(v6.getAddress()) & 0x00FFFFFF);
	}

	private static int parsePort(String s) {
		final int port;
		try {
			port = Integer.parseInt(s);
		} catch (NumberFormatException e) {
			throw new IllegalArgumentException("Bad port in bridge line");
		}
		if(port < 1 || port > 65535) {
			throw new IllegalArgumentException("Bad port in bridge line");
		}
		return port;
	}

	/* The fingerprint and the arguments, after the address */
	private static TorConfigBridgeLine finish(String transport, IPv4Address address, InetAddress lineAddress, int port, String[] words, int i) {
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
		return new TorConfigBridgeLine(transport, address, lineAddress, port, fingerprint, arguments);
	}

	/** The pluggable transport, in lower case, or null for a plain bridge. @since 2.11.0 */
	/**
	 * The bridge as a line that {@link #parse(String)} reads back:
	 * <code>[transport] address:port [FINGERPRINT] [key=value ...]</code>,
	 * without the word "Bridge".  For writing a configuration; the line
	 * holds the bridge's secrets (its address, an obfs4 cert), so it is not
	 * for logs.
	 *
	 * @since 3.2.0
	 */
	public String toLine() {
		final StringBuilder sb = new StringBuilder();
		if(transport != null) {
			sb.append(transport).append(' ');
		}
		if(lineAddress instanceof Inet6Address) {
			String host = lineAddress.getHostAddress();
			final int zone = host.indexOf('%');
			if(zone >= 0) {
				host = host.substring(0, zone);
			}
			sb.append('[').append(host).append(']');
		} else {
			sb.append(address);
		}
		sb.append(':').append(port);
		if(fingerprint != null) {
			sb.append(' ').append(fingerprint.toString().toUpperCase(Locale.ROOT));
		}
		for(Map.Entry<String, String> e: arguments.entrySet()) {
			sb.append(' ').append(e.getKey()).append('=').append(e.getValue());
		}
		return sb.toString();
	}

	public String getTransport() {
		return transport;
	}

	public IPv4Address getAddress() {
		return address;
	}

	/**
	 * The address of the line, for the transport: the same as
	 * {@link #getAddress()}, or the IPv6 address of a line with a
	 * transport.
	 *
	 * @since 3.0.0
	 */
	public InetAddress getTransportAddress() {
		return lineAddress;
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
