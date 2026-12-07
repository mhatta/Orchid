package com.subgraph.orchid.data;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

import com.subgraph.orchid.TorException;
import com.subgraph.orchid.TorParsingException;

/**
 * An IPv6 address, parsed from text without any name lookup (unlike
 * {@link InetAddress#getByName(String)}, which looks up anything that is not
 * a literal).
 *
 * @since 3.2.0
 */
public final class IPv6Address {
	private final byte[] address;

	private IPv6Address(byte[] address) {
		this.address = address;
	}

	/** The address of 16 bytes, network order. */
	public static IPv6Address fromBytes(byte[] bytes) {
		if(bytes == null || bytes.length != 16) {
			throw new IllegalArgumentException("An IPv6 address has 16 bytes");
		}
		return new IPv6Address(bytes.clone());
	}

	/**
	 * Parse an IPv6 address in text form (RFC 4291 section 2.2), with or
	 * without brackets: "2001:db8::1", "[::1]", "::ffff:192.0.2.1".  A zone
	 * ("%eth0") is refused.
	 *
	 * @throws TorParsingException if it is not one.
	 */
	public static IPv6Address createFromString(String text) {
		final byte[] bytes = parse(text);
		if(bytes == null) {
			throw new TorParsingException("Not an IPv6 address");
		}
		return new IPv6Address(bytes);
	}

	/** Whether {@link #createFromString(String)} would accept the text. */
	public static boolean isValidIPv6AddressString(String text) {
		return parse(text) != null;
	}

	private static byte[] parse(String text) {
		if(text == null) {
			return null;
		}
		String s = text;
		if(s.startsWith("[") && s.endsWith("]")) {
			s = s.substring(1, s.length() - 1);
		}
		if(s.length() < 2 || s.length() > 45 || s.indexOf(':') < 0) {
			return null;
		}
		final byte[] out = new byte[16];
		final int doubleColon = s.indexOf("::");
		if(doubleColon >= 0 && s.indexOf("::", doubleColon + 1) >= 0) {
			return null;
		}
		final String head = (doubleColon >= 0) ? s.substring(0, doubleColon) : s;
		final String tail = (doubleColon >= 0) ? s.substring(doubleColon + 2) : "";
		final int[] headGroups = groups(head, doubleColon < 0);
		final int[] tailGroups = (doubleColon >= 0) ? groups(tail, true) : new int[0];
		if(headGroups == null || tailGroups == null) {
			return null;
		}
		final int total = headGroups.length + tailGroups.length;
		if((doubleColon < 0 && total != 8) || (doubleColon >= 0 && total > 7)) {
			return null;
		}
		for(int i = 0; i < headGroups.length; i++) {
			out[2 * i] = (byte) (headGroups[i] >> 8);
			out[2 * i + 1] = (byte) headGroups[i];
		}
		final int start = 8 - tailGroups.length;
		for(int i = 0; i < tailGroups.length; i++) {
			out[2 * (start + i)] = (byte) (tailGroups[i] >> 8);
			out[2 * (start + i) + 1] = (byte) tailGroups[i];
		}
		return out;
	}

	/*
	 * Groups of 1 to 4 hex digits separated by ':'.  Where an IPv4 address
	 * may end the address (lastPart), it gives two groups.  Empty text gives
	 * no group.
	 */
	private static int[] groups(String part, boolean lastPart) {
		if(part.isEmpty()) {
			return new int[0];
		}
		final String[] fields = part.split(":", -1);
		final int[] result = new int[fields.length + 1];
		int n = 0;
		for(int i = 0; i < fields.length; i++) {
			final String f = fields[i];
			if(i == fields.length - 1 && lastPart && f.indexOf('.') >= 0) {
				final int v4 = strictIPv4(f);
				if(v4 == -1) {
					return null;
				}
				result[n++] = (v4 >>> 16) & 0xFFFF;
				result[n++] = v4 & 0xFFFF;
				continue;
			}
			if(f.isEmpty() || f.length() > 4) {
				return null;
			}
			int v = 0;
			for(int j = 0; j < f.length(); j++) {
				final int d = Character.digit(f.charAt(j), 16);
				if(d < 0 || f.charAt(j) > 'f') {
					return null;
				}
				v = (v << 4) | d;
			}
			result[n++] = v;
		}
		return Arrays.copyOf(result, n);
	}

	/* Four decimal octets, nothing else; -1 if not (as an unsigned int, 255.255.255.255 is -1 too: refused) */
	private static int strictIPv4(String s) {
		final String[] octets = s.split("\\.", -1);
		if(octets.length != 4) {
			return -1;
		}
		long v = 0;
		for(String o: octets) {
			if(o.isEmpty() || o.length() > 3) {
				return -1;
			}
			for(int i = 0; i < o.length(); i++) {
				if(o.charAt(i) < '0' || o.charAt(i) > '9') {
					return -1;
				}
			}
			final int x = Integer.parseInt(o);
			if(x > 255) {
				return -1;
			}
			v = (v << 8) | x;
		}
		return (v == 0xFFFFFFFFL) ? -1 : (int) v;
	}

	public byte[] getAddressBytes() {
		return address.clone();
	}

	/** The IPv4 address an IPv4-mapped (::ffff:a.b.c.d) or IPv4-compatible (::a.b.c.d) address carries, or null. */
	public IPv4Address getEmbeddedIPv4Address() {
		for(int i = 0; i < 10; i++) {
			if(address[i] != 0) {
				return null;
			}
		}
		final boolean mapped = address[10] == (byte) 0xFF && address[11] == (byte) 0xFF;
		final boolean compatible = address[10] == 0 && address[11] == 0;
		if(!mapped && !compatible) {
			return null;
		}
		return new IPv4Address(((address[12] & 0xFF) << 24) | ((address[13] & 0xFF) << 16)
				| ((address[14] & 0xFF) << 8) | (address[15] & 0xFF));
	}

	public InetAddress toInetAddress() {
		try {
			return Inet6Address.getByAddress(null, address, null);
		} catch (UnknownHostException e) {
			throw new TorException(e);
		}
	}

	/** RFC 5952 text: lower case, the longest run of two or more zero groups as "::". */
	@Override
	public String toString() {
		final int[] g = new int[8];
		for(int i = 0; i < 8; i++) {
			g[i] = ((address[2 * i] & 0xFF) << 8) | (address[2 * i + 1] & 0xFF);
		}
		int bestStart = -1, bestLen = 0;
		for(int i = 0; i < 8; ) {
			if(g[i] != 0) {
				i++;
				continue;
			}
			int j = i;
			while(j < 8 && g[j] == 0) {
				j++;
			}
			if(j - i > bestLen && j - i >= 2) {
				bestStart = i;
				bestLen = j - i;
			}
			i = j;
		}
		final StringBuilder sb = new StringBuilder();
		for(int i = 0; i < 8; i++) {
			if(i == bestStart) {
				sb.append("::");
				i += bestLen - 1;
				continue;
			}
			if(sb.length() > 0 && sb.charAt(sb.length() - 1) != ':') {
				sb.append(':');
			}
			sb.append(Integer.toHexString(g[i]));
		}
		return sb.toString();
	}

	@Override
	public boolean equals(Object o) {
		return (o instanceof IPv6Address) && Arrays.equals(address, ((IPv6Address) o).address);
	}

	@Override
	public int hashCode() {
		return Arrays.hashCode(address);
	}
}
