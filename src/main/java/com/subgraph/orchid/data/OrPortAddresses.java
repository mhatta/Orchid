package com.subgraph.orchid.data;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;

/**
 * IPv6 ORPorts as directory documents write them: "[2001:db8::1]:9001"
 * (the "a" line of a router status entry, "ipv6=" of a directory authority,
 * fallback directories).
 *
 * @since 3.4.0
 */
public final class OrPortAddresses {
	private OrPortAddresses() {}

	/**
	 * The IPv6 address and port of "[address]:port", or null when the text
	 * is not that (an IPv4 address and port, as an "a" line may also give,
	 * or something malformed).  The address is a literal, so nothing is
	 * looked up.
	 */
	public static InetSocketAddress parseIPv6(String s) {
		if(s == null || !s.startsWith("[")) {
			return null;
		}
		final int close = s.indexOf("]:");
		if(close < 0) {
			return null;
		}
		final String literal = s.substring(1, close);
		/*
		 * A literal only: InetAddress.getByName() hands anything that does
		 * not start with a hex digit or ':' (".:", say) to the system's
		 * resolver.
		 */
		if(literal.indexOf(':') < 0 || !literal.matches("[0-9A-Fa-f:][0-9A-Fa-f:.]*")) {
			return null;
		}
		final int port;
		try {
			port = Integer.parseInt(s.substring(close + 2));
		} catch (NumberFormatException e) {
			return null;
		}
		if(port < 1 || port > 65535) {
			return null;
		}
		final InetAddress address;
		try {
			address = InetAddress.getByName(literal);
		} catch (UnknownHostException e) {
			return null;
		}
		if(!(address instanceof Inet6Address)) {
			return null;
		}
		return new InetSocketAddress(address, port);
	}

	/**
	 * Whether a relay may have this IPv6 address on the public Internet:
	 * not unspecified, loopback, link or site local, unique local
	 * (fc00::/7), multicast or IPv4-compatible (::a.b.c.d), as Tor's
	 * tor_addr_is_internal() (and multicast).  The directory authorities
	 * refuse such addresses; Orchid checks again, so that a directory
	 * document cannot point it at the device or its LAN.
	 */
	public static boolean isPublic(InetAddress address) {
		if(!(address instanceof Inet6Address)) {
			return false;
		}
		if(address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress()
				|| address.isSiteLocalAddress() || address.isMulticastAddress()) {
			return false;
		}
		final byte[] b = address.getAddress();
		if((b[0] & 0xFE) == 0xFC) {
			return false;		// fc00::/7
		}
		boolean high = true;	// the first 96 bits are zero: ::a.b.c.d
		for(int i = 0; i < 12; i++) {
			high &= b[i] == 0;
		}
		return !high;
	}

	/** "[address]:port", as the directory writes it. */
	public static String format(InetSocketAddress a) {
		return "["+ a.getAddress().getHostAddress() +"]:"+ a.getPort();
	}
}
