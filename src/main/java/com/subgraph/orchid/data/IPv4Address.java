package com.subgraph.orchid.data;

import java.net.InetAddress;
import java.net.UnknownHostException;

import com.subgraph.orchid.TorException;
import com.subgraph.orchid.TorParsingException;

public class IPv4Address {
	
	public static IPv4Address createFromString(String addressString) {
		return new IPv4Address(parseStringToAddressData(addressString));		
	}
	
	private static int parseStringToAddressData(String ipString) {
		final String[] octets = ipString.split("\\.", -1);
		if(octets.length != 4) {
			/* Five octets ended in ArrayIndexOutOfBoundsException (found by fuzzing). */
			throw new TorParsingException("Not an IPv4 address: " + ipString);
		}
		final int[] shifts = {24, 16, 8, 0};
		int addressData = 0;
		int i = 0;
		for(String o: octets)
			addressData |= (octetStringToInt(o) << shifts[i++]);
		
		return addressData;
	}
	
	private static int octetStringToInt(String octet) {
		try {
			int result = Integer.parseInt(octet);
			if(result < 0 || result > 255)
				throw new TorParsingException("Octet out of range: " + octet);
			return result;
		} catch(NumberFormatException e) {
			throw new TorParsingException("Failed to parse octet: " + octet);
		}	
	}
	
	/**
	 * Read an IPv4 address in any of the forms that inet_aton(3) accepts,
	 * which many resolvers do: 1 to 4 parts, each decimal, octal (leading 0)
	 * or hexadecimal (0x), the last filling the remaining bytes ("127.1",
	 * "2130706433", "0x7f.0.0.1").  For the check of internal addresses: a
	 * name in such a form must not slip through as a host name.
	 *
	 * @return the address, or null if the text is not one in any form.
	 * @since 3.2.0
	 */
	public static IPv4Address parseLoosely(String text) {
		if(text == null || text.isEmpty() || text.length() > 64 || text.endsWith(".")) {
			return null;
		}
		final String[] parts = text.split("\\.", -1);
		if(parts.length > 4) {
			return null;
		}
		final long[] values = new long[parts.length];
		for(int i = 0; i < parts.length; i++) {
			values[i] = parseAtonPart(parts[i]);
			if(values[i] < 0) {
				return null;
			}
		}
		long result = 0;
		for(int i = 0; i < parts.length - 1; i++) {
			if(values[i] > 0xFF) {
				return null;
			}
			result |= values[i] << (24 - 8 * i);
		}
		final long last = values[parts.length - 1];
		final int lastBits = 32 - 8 * (parts.length - 1);
		if(last >= (1L << lastBits)) {
			return null;
		}
		return new IPv4Address((int) (result | last));
	}

	/* A part of an inet_aton address, or -1 */
	private static long parseAtonPart(String p) {
		if(p.isEmpty()) {
			return -1;
		}
		int radix = 10;
		String digits = p;
		if(p.length() > 1 && (p.startsWith("0x") || p.startsWith("0X"))) {
			radix = 16;
			digits = p.substring(2);
			if(digits.isEmpty()) {
				return 0;	// "0x" is 0 for inet_aton
			}
		} else if(p.length() > 1 && p.charAt(0) == '0') {
			radix = 8;
			digits = p.substring(1);
		}
		if(digits.length() > 11) {
			return -1;
		}
		long v = 0;
		for(int i = 0; i < digits.length(); i++) {
			final int d = Character.digit(digits.charAt(i), radix);
			if(d < 0 || digits.charAt(i) > 'f') {
				return -1;
			}
			v = v * radix + d;
		}
		return v;
	}

	public static boolean isValidIPv4AddressString(String addressString) {
		try {
			createFromString(addressString);
			return true;
		} catch (Exception e) {
			return false;
		}
	}

	private final int addressData;
	
	public IPv4Address(int addressData) {
		this.addressData = addressData;
	
	}
	public int getAddressData() {
		return addressData;
	}
	
	public byte[] getAddressDataBytes() {
		final byte[] result = new byte[4];
		result[0] = (byte)((addressData >> 24) & 0xFF);
		result[1] = (byte)((addressData >> 16) & 0xFF);
		result[2] = (byte)((addressData >> 8) & 0xFF);
		result[3] = (byte)(addressData & 0xFF);
		return result;
	}
	
	public InetAddress toInetAddress() {
		try {
			return InetAddress.getByAddress(getAddressDataBytes());
		} catch (UnknownHostException e) {
			throw new TorException(e);
		}
	}
	
	public static String stringFormat(int addressData) {
		return ((addressData >> 24) & 0xFF) +"."+
			((addressData >> 16) & 0xFF) +"."+
			((addressData >> 8) & 0xFF) +"."+
			(addressData & 0xFF);
	}
	
	public String toString() {
		return stringFormat(addressData);
	}
	
	public boolean equals(Object ob) {
		if(this == ob)
			return true;
		if(!(ob instanceof IPv4Address))
			return false;
		IPv4Address other = (IPv4Address)ob;
		return (other.addressData == addressData);
	}
	
	public int hashCode() {
		int n = 0;
		for(int i = 0; i < 4; i++) {
			n <<= 4;
			n ^= ((addressData >> (i * 8)) & 0xFF);
		}
		return n;
	}

}
