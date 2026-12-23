package com.subgraph.orchid.data;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;

/**
 * Which addresses are internal: those that a public relay, a site or a
 * destination on the Internet cannot have, as Tor's
 * ClientRejectInternalAddresses (tor_addr_is_internal()), and multicast.
 * One rule, since 3.5.0, for the destinations of streams, the answers of
 * exits to RELAY_RESOLVE and the addresses of relays; before, relays'
 * IPv6 addresses had a rule of their own that differed for ::a.b.c.d.
 *
 * <ul>
 * <li>IPv4: 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10 (shared address space),
 *     127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, and
 *     224.0.0.0 and up (multicast, reserved, broadcast);
 * <li>IPv6: fc00::/7, fe80::/10, fec0::/10, ff00::/8, and an address
 *     carrying an IPv4 address (::ffff:a.b.c.d, ::a.b.c.d, :: and ::1
 *     among them) as that IPv4 address.
 * </ul>
 *
 * @since 3.5.0
 */
public final class InternalAddresses {
	private InternalAddresses() {}

	public static boolean isInternal(IPv4Address address) {
		final int a = address.getAddressData();
		final int first = (a >>> 24) & 0xFF;
		return first == 0							// "this network"
				|| first == 10						// RFC 1918
				|| first == 127						// loopback
				|| (a & 0xFFC00000) == 0x64400000	// 100.64.0.0/10, shared address space
				|| (a & 0xFFFF0000) == 0xA9FE0000	// 169.254.0.0/16, link local
				|| (a & 0xFFF00000) == 0xAC100000	// 172.16.0.0/12, RFC 1918
				|| (a & 0xFFFF0000) == 0xC0A80000	// 192.168.0.0/16, RFC 1918
				|| first >= 224;					// multicast, reserved, broadcast
	}

	public static boolean isInternal(IPv6Address address) {
		final IPv4Address embedded = address.getEmbeddedIPv4Address();
		if(embedded != null) {
			return isInternal(embedded);	// :: is 0.0.0.0, ::1 is 0.0.0.1
		}
		final byte[] a = address.getAddressBytes();
		final int first = a[0] & 0xFF, second = a[1] & 0xFF;
		return (first & 0xFE) == 0xFC						// fc00::/7, unique local
				|| (first == 0xFE && (second & 0xC0) == 0x80)	// fe80::/10, link local
				|| (first == 0xFE && (second & 0xC0) == 0xC0)	// fec0::/10, site local
				|| first == 0xFF;								// multicast
	}

	/** An InetAddress of either family; false for null. */
	public static boolean isInternal(InetAddress address) {
		if(address instanceof Inet4Address) {
			final byte[] b = address.getAddress();
			return isInternal(new IPv4Address(((b[0] & 0xFF) << 24) | ((b[1] & 0xFF) << 16) | ((b[2] & 0xFF) << 8) | (b[3] & 0xFF)));
		} else if(address instanceof Inet6Address) {
			return isInternal(IPv6Address.fromBytes(address.getAddress()));
		}
		return false;
	}
}
