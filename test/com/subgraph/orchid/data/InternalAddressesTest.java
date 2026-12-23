package com.subgraph.orchid.data;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.net.InetAddress;

import org.junit.Test;

/* 3.5.0: one rule for destinations, RESOLVED answers and relays (F7) */
public class InternalAddressesTest {
	@Test
	public void testIPv4() throws Exception {
		for(String s: new String[] { "0.0.0.1", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1",
				"172.31.255.255", "192.168.1.1", "224.0.0.1", "255.255.255.255" }) {
			assertTrue(s, InternalAddresses.isInternal(IPv4Address.createFromString(s)));
			assertTrue(s, InternalAddresses.isInternal(InetAddress.getByName(s)));
		}
		for(String s: new String[] { "1.1.1.1", "100.128.0.1", "172.32.0.1", "192.0.2.1", "223.255.255.255" }) {
			assertFalse(s, InternalAddresses.isInternal(IPv4Address.createFromString(s)));
		}
	}

	@Test
	public void testIPv6() throws Exception {
		for(String s: new String[] { "::", "::1", "fe80::1", "fec0::1", "fc00::1", "fdff::1", "ff02::1",
				"::ffff:127.0.0.1", "::a00:1" }) {
			assertTrue(s, InternalAddresses.isInternal(InetAddress.getByName(s)));
		}
		for(String s: new String[] { "2001:db8::1", "2a02:16a8:662:2203::1", "::102:304" }) {
			assertFalse(s, InternalAddresses.isInternal(InetAddress.getByName(s)));
		}
		assertFalse(InternalAddresses.isInternal((InetAddress) null));
	}

	@Test
	public void testTheOldEntryPointsAgree() {
		for(String s: new String[] { "127.0.0.1", "10.0.0.1", "8.8.8.8" }) {
			final IPv4Address a = IPv4Address.createFromString(s);
			org.junit.Assert.assertEquals(InternalAddresses.isInternal(a), com.subgraph.orchid.circuits.CircuitManagerImpl.isInternalAddress(a));
		}
	}
}
