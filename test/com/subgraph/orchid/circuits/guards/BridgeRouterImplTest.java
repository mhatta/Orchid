package com.subgraph.orchid.circuits.guards;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.junit.Test;

import com.subgraph.orchid.config.TorConfigBridgeLine;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.data.IPv4Address;

public class BridgeRouterImplTest {

	private static BridgeRouterImpl fromLine(String line) {
		final TorConfigBridgeLine b = TorConfigBridgeLine.parse(line);
		return new BridgeRouterImpl(b.getAddress(), b.getPort(), b.getTransport(), b.getArguments(), b.getTransportAddress());
	}

	private static Map<String, String> url(String u) {
		final Map<String, String> m = new HashMap<String, String>();
		m.put("url", u);
		return m;
	}

	@Test
	public void testWebTunnelBridgesWithTheSamePlaceholderAreTwoBridges() {
		final IPv4Address placeholder = IPv4Address.createFromString("192.0.2.1");
		final BridgeRouterImpl a = new BridgeRouterImpl(placeholder, 443, "webtunnel", url("https://a.example/x"));
		final BridgeRouterImpl b = new BridgeRouterImpl(placeholder, 443, "webtunnel", url("https://b.example/y"));
		assertNotEquals(a, b);
		final Set<BridgeRouterImpl> set = new HashSet<BridgeRouterImpl>();
		set.add(a);
		set.add(b);
		assertEquals(2, set.size());
	}

	@Test
	public void testTheSameLineTwiceIsOneBridge() {
		final String line = "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://a.example/x ver=0.0.1";
		final BridgeRouterImpl a = fromLine(line);
		final BridgeRouterImpl b = fromLine(line);
		assertEquals(a, b);
		assertEquals(a.hashCode(), b.hashCode());
	}

	@Test
	public void testAPlainBridgeAndATransportAtTheSameAddressDiffer() {
		final IPv4Address address = IPv4Address.createFromString("192.0.2.7");
		final BridgeRouterImpl plain = new BridgeRouterImpl(address, 443);
		final BridgeRouterImpl tunnel = new BridgeRouterImpl(address, 443, "webtunnel", url("https://a.example/x"));
		assertNotEquals(plain, tunnel);
	}

	@Test
	public void testLearningTheIdentityKeepsTheBridgeInItsSet() {
		final BridgeRouterImpl a = new BridgeRouterImpl(IPv4Address.createFromString("192.0.2.9"), 9001);
		final Set<BridgeRouterImpl> set = new HashSet<BridgeRouterImpl>();
		set.add(a);
		a.setIdentity(HexDigest.createFromString("0123456789ABCDEF0123456789ABCDEF01234567"));
		assertEquals(true, set.contains(a));
	}

	private static final String FP = "4A2F8C1E9B7D3A5F6E0C2B4D8A1F3E5C7B9D0A2E";

	@Test
	public void testAPlainIPv6BridgeHasItsIPv6ORPort() throws Exception {
		final BridgeRouterImpl b = fromLine("[2001:db8::5]:443 "+ FP);
		assertEquals(new java.net.InetSocketAddress(java.net.InetAddress.getByName("2001:db8::5"), 443), b.getIPv6OrAddress());
	}

	@Test
	public void testTransportsAndIPv4BridgesHaveNone() {
		// The address of a WebTunnel line is a placeholder
		org.junit.Assert.assertNull(fromLine("webtunnel [2001:db8::1]:443 "+ FP +" url=https://example.com/x").getIPv6OrAddress());
		org.junit.Assert.assertNull(fromLine("192.0.2.1:443 "+ FP).getIPv6OrAddress());
	}
}
