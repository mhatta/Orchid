package com.subgraph.orchid.data;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;

import org.junit.Test;

public class OrPortAddressesTest {

	@Test
	public void testParse() throws Exception {
		assertEquals(new InetSocketAddress(InetAddress.getByName("2a02:16a8:662:2203::1"), 443),
				OrPortAddresses.parseIPv6("[2a02:16a8:662:2203::1]:443"));
		assertEquals("[2a02:16a8:662:2203:0:0:0:1]:443",
				OrPortAddresses.format(OrPortAddresses.parseIPv6("[2a02:16a8:662:2203::1]:443")));
	}

	@Test
	public void testRefused() {
		for(String bad: new String[] { null, "", "192.0.2.1:443", "[192.0.2.1]:443", "[::ffff:192.0.2.1]:443",
				"[2001:db8::1]", "[2001:db8::1]:0", "[2001:db8::1]:65536", "[2001:db8::1]:x",
				"[fe80::1%eth0]:443", "[1:2]:443", "[example.com:]:443" }) {
			assertNull(bad, OrPortAddresses.parseIPv6(bad));
		}
	}

	@Test
	public void testNothingThatIsNotALiteralReachesTheResolver() {
		// InetAddress.getByName() would hand these to the system's resolver
		for(String bad: new String[] { "[.:]:443", "[.::1]:443", "[.local:]:443" }) {
			assertNull(bad, OrPortAddresses.parseIPv6(bad));
		}
	}

	@Test
	public void testPublic() throws Exception {
		assertTrue(OrPortAddresses.isPublic(InetAddress.getByName("2a02:16a8:662:2203::1")));
		assertTrue(OrPortAddresses.isPublic(InetAddress.getByName("2620:13:4000:6000::1000:118")));
		assertTrue(OrPortAddresses.isPublic(InetAddress.getByName("2001:db8::1")));	// as Tor
		for(String s: new String[] { "::", "::1", "fe80::1", "fec0::1", "fc00::1", "fd12:3456::1", "ff02::1",
				"::a00:1", "::ffff:10.0.0.1" }) {
			assertFalse(s, OrPortAddresses.isPublic(InetAddress.getByName(s)));
		}
		assertFalse(OrPortAddresses.isPublic(InetAddress.getByName("192.0.2.1")));
		// Since 3.5.0 one rule: ::a.b.c.d is judged by the IPv4 address it carries
		assertTrue(OrPortAddresses.isPublic(InetAddress.getByName("::102:304")));
	}
}
