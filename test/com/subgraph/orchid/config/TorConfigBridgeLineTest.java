package com.subgraph.orchid.config;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

public class TorConfigBridgeLineTest {
	private static final String FP = "4A2F8C1E9B7D3A5F6E0C2B4D8A1F3E5C7B9D0A2E";

	@Test
	public void testPlainBridge() {
		final TorConfigBridgeLine b = TorConfigBridgeLine.parse("192.0.2.1:9001 "+ FP);
		assertNull(b.getTransport());
		assertEquals("192.0.2.1", b.getAddress().toString());
		assertEquals(9001, b.getPort());
		assertEquals(FP, b.getFingerprint().toString().toUpperCase());
		assertTrue(b.getArguments().isEmpty());
	}

	@Test
	public void testBridgeWordAndGroupedFingerprintAndNoFingerprint() {
		assertEquals(FP, TorConfigBridgeLine.parse("Bridge 192.0.2.1:443 4A2F 8C1E 9B7D 3A5F 6E0C 2B4D 8A1F 3E5C 7B9D 0A2E").getFingerprint().toString().toUpperCase());
		assertNull(TorConfigBridgeLine.parse("bridge 192.0.2.1:443").getFingerprint());
	}

	@Test
	public void testTransportWithArguments() {
		final TorConfigBridgeLine b = TorConfigBridgeLine.parse(
				"webtunnel 192.0.2.3:1 "+ FP +" url=https://example.com/abc ver=0.0.1");
		assertEquals("webtunnel", b.getTransport());
		assertEquals("https://example.com/abc", b.getArguments().get("url"));
		assertEquals("0.0.1", b.getArguments().get("ver"));
		final TorConfigBridgeLine o = TorConfigBridgeLine.parse("obfs4 192.0.2.4:443 "+ FP +" cert=abc+/= iat-mode=0");
		assertEquals("abc+/=", o.getArguments().get("cert"));
	}

	@Test
	public void testRefused() {
		for(String bad: new String[] { "", "Bridge", "192.0.2.1", "192.0.2.1:0", "192.0.2.1:70000", "[2001:db8::1]:0",
				"192.0.2.1:443 XYZ", "192.0.2.1:443 "+ FP +" cert=x", "web-tunnel 192.0.2.1:443", "obfs4 example.com:443" }) {
			try {
				TorConfigBridgeLine.parse(bad);
				fail("accepted: "+ bad);
			} catch(IllegalArgumentException expected) {
			}
		}
	}

	@Test
	public void testAddBridgeAndTransports() {
		final TorConfigImpl config = new TorConfigImpl();
		config.addBridge("snowflake 192.0.2.3:80 "+ FP);
		assertEquals("snowflake", config.getBridges().get(0).getTransport());
		assertNull(config.getTransport("snowflake"));
	}

	@Test
	public void testTransportWithAnIPv6Placeholder() throws Exception {
		// As bridges.torproject.org hands out WebTunnel lines
		final TorConfigBridgeLine b = TorConfigBridgeLine.parse(
				"webtunnel [2001:db8:9f1c:1::5]:443 "+ FP +" url=https://example.com/abc ver=0.0.1");
		assertEquals("webtunnel", b.getTransport());
		assertEquals(443, b.getPort());
		assertEquals(java.net.InetAddress.getByName("2001:db8:9f1c:1::5"), b.getTransportAddress());
		// A made-up IPv4 address that no relay has, different for another bridge
		assertEquals(0, b.getAddress().getAddressData() >>> 24);
		final TorConfigBridgeLine other = TorConfigBridgeLine.parse(
				"webtunnel [2001:db8:9f1c:1::6]:443 "+ FP +" url=https://example.org/def");
		assertTrue(!b.getAddress().equals(other.getAddress()));
		// An IPv4 line gives the transport its own address
		final TorConfigBridgeLine v4 = TorConfigBridgeLine.parse("webtunnel 192.0.2.3:1 "+ FP +" url=https://example.com/abc");
		assertEquals(v4.getAddress().toInetAddress(), v4.getTransportAddress());
	}

	@Test
	public void testIPv6WithoutATransport() throws Exception {
		// Since 3.4.0: a bridge reached over IPv6
		final TorConfigBridgeLine b = TorConfigBridgeLine.parse("[2001:db8::1]:443 "+ FP);
		assertEquals(null, b.getTransport());
		assertEquals(java.net.InetAddress.getByName("2001:db8::1"), b.getTransportAddress());
		assertEquals(0, b.getAddress().getAddressData() >>> 24);   // the made-up key is in 0.0.0.0/8
		assertEquals(443, b.getPort());
		assertEquals("[2001:db8:0:0:0:0:0:1]:443 "+ FP, b.toLine());
	}

	@Test
	public void testIPv6PlaceholdersDiffer() throws Exception {
		// Audit E2: handed out in turn, so two addresses never share one
		final java.util.Set<com.subgraph.orchid.data.IPv4Address> seen = new java.util.HashSet<com.subgraph.orchid.data.IPv4Address>();
		for(int i = 0; i < 2000; i++) {
			seen.add(TorConfigBridgeLine.placeholderFor(java.net.InetAddress.getByName("2001:db8:77::"+ Integer.toHexString(i))));
		}
		assertEquals(2000, seen.size());
		assertEquals(TorConfigBridgeLine.placeholderFor(java.net.InetAddress.getByName("2001:db8:77::5")),
				TorConfigBridgeLine.placeholderFor(java.net.InetAddress.getByName("2001:db8:77::5")));
	}

	@Test
	public void testIPv6IsRefusedWhenMalformed() {
		for(String bad: new String[] { "[2001:db8::1] "+ FP, "webtunnel [2001:db8::1] "+ FP, "webtunnel [example.com]:443",
				"webtunnel [2001:db8::1]:0", "webtunnel [1.2.3.4]:443" }) {
			try {
				TorConfigBridgeLine.parse(bad);
				fail("accepted: "+ bad);
			} catch(IllegalArgumentException expected) {
			}
		}
	}
}
