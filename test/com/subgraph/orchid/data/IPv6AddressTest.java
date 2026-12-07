package com.subgraph.orchid.data;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.net.InetAddress;

import org.junit.Test;

public class IPv6AddressTest {

	@Test
	public void parsesTheTextForms() throws Exception {
		for(String s: new String[] { "2001:db8::1", "::1", "::", "fe80::1:2:3:4", "2001:db8:0:0:1:0:0:1",
				"1:2:3:4:5:6:7:8", "::ffff:192.0.2.1", "64:ff9b::192.0.2.33", "1::", "1:2:3:4:5:6:7::",
				"::2:3:4:5:6:7:8", "2001:DB8::A" }) {
			final IPv6Address a = IPv6Address.createFromString(s);
			// The same bytes as the JDK reads from a literal (no lookup for a literal);
			// the JDK turns an IPv4-mapped address into an IPv4 one.
			final byte[] jdk = InetAddress.getByName(s).getAddress();
			final byte[] ours = a.getAddressBytes();
			assertTrue(s, java.util.Arrays.equals(jdk, jdk.length == 16 ? ours : java.util.Arrays.copyOfRange(ours, 12, 16)));
		}
	}

	@Test
	public void refusesWhatIsNotOne() {
		for(String s: new String[] { "", ":", ":::", "1::2::3", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "12345::",
				"g::1", "::1%eth0", "[::1", "::1]", "1.2.3.4", "example.com", "::256.0.0.1", "::1.2.3",
				"1:2:3:4:5:6:7:8::", "::1.2.3.4:5", "-1::", "+1::", " ::1" }) {
			assertFalse(s, IPv6Address.isValidIPv6AddressString(s));
		}
	}

	@Test
	public void writesRfc5952Text() {
		assertEquals("2001:db8::1", IPv6Address.createFromString("2001:0DB8:0:0:0:0:0:1").toString());
		assertEquals("::", IPv6Address.createFromString("0:0:0:0:0:0:0:0").toString());
		assertEquals("::1", IPv6Address.createFromString("[::1]").toString());
		assertEquals("2001:db8:0:1:1:1:1:1", IPv6Address.createFromString("2001:db8:0:1:1:1:1:1").toString());
		assertEquals("2001:db8::1:0:0:1", IPv6Address.createFromString("2001:db8:0:0:1:0:0:1").toString());
		assertEquals("1::", IPv6Address.createFromString("1:0:0:0:0:0:0:0").toString());
	}

	@Test
	public void embeddedIPv4() {
		assertEquals("192.0.2.1", IPv6Address.createFromString("::ffff:192.0.2.1").getEmbeddedIPv4Address().toString());
		assertEquals("127.0.0.1", IPv6Address.createFromString("::127.0.0.1").getEmbeddedIPv4Address().toString());
		assertNull(IPv6Address.createFromString("2001:db8::1").getEmbeddedIPv4Address());
		assertNull(IPv6Address.createFromString("64:ff9b::192.0.2.33").getEmbeddedIPv4Address());
	}

	@Test
	public void ipv4InTheFormsOfInetAton() {
		assertEquals("127.0.0.1", IPv4Address.parseLoosely("127.1").toString());
		assertEquals("127.0.0.1", IPv4Address.parseLoosely("2130706433").toString());
		assertEquals("127.0.0.1", IPv4Address.parseLoosely("0x7f.0.0.1").toString());
		assertEquals("127.0.0.1", IPv4Address.parseLoosely("0177.0.0.01").toString());
		assertEquals("10.0.1.2", IPv4Address.parseLoosely("10.258").toString());
		assertNull(IPv4Address.parseLoosely("256.1.1.1"));
		assertNull(IPv4Address.parseLoosely("1.2.3.4.5"));
		assertNull(IPv4Address.parseLoosely("4294967296"));
		assertNull(IPv4Address.parseLoosely("1.2.3."));
		assertNull(IPv4Address.parseLoosely("08.1.1.1"));
		assertNull(IPv4Address.parseLoosely("example.com"));
		assertNull(IPv4Address.parseLoosely("1..2"));
		assertTrue(IPv4Address.parseLoosely("4294967295") != null);
	}
}
