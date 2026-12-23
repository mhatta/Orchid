package com.subgraph.orchid.connections;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;

import org.junit.Test;

import com.subgraph.orchid.BridgeRouter;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.TorConfig.AutoBoolValue;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.data.IPv4Address;

/**
 * The first hop's address, as Tor chooses it (policies.c,
 * reachable_addr_choose_from_node) from ClientUseIPv4, ClientUseIPv6 and
 * ClientPreferIPv6ORPort.
 */
public class OrAddressChooserTest {
	private static final IPv4Address V4 = IPv4Address.createFromString("192.0.2.10");

	private static InetSocketAddress v4() {
		return new InetSocketAddress(V4.toInetAddress(), 9001);
	}

	private static InetSocketAddress v6() throws Exception {
		return new InetSocketAddress(InetAddress.getByName("2001:db8::10"), 9002);
	}

	private static Router relay(boolean withIPv6) throws Exception {
		final Router r = createNiceMock(Router.class);
		expect(r.getAddress()).andStubReturn(V4);
		expect(r.getOnionPort()).andStubReturn(9001);
		expect(r.getIPv6OrAddress()).andStubReturn(withIPv6 ? v6() : null);
		replay(r);
		return r;
	}

	private static TorConfigImpl config(boolean useV4, boolean useV6, AutoBoolValue prefer) {
		final TorConfigImpl c = new TorConfigImpl();
		c.setClientUseIPv4(useV4);
		c.setClientUseIPv6(useV6);
		c.setClientPreferIPv6ORPort(prefer);
		return c;
	}

	@Test
	public void testDefaultsAreTors() {
		final TorConfigImpl c = new TorConfigImpl();
		assertTrue(c.getClientUseIPv4());
		assertTrue(c.getClientUseIPv6());
		assertEquals(AutoBoolValue.AUTO, c.getClientPreferIPv6ORPort());
	}

	@Test
	public void testDefaultsChooseIPv4() throws Exception {
		// Both families allowed, no preference: IPv4, as before 3.4.0
		assertEquals(v4(), OrAddressChooser.choose(relay(true), new TorConfigImpl()));
		assertEquals(v4(), OrAddressChooser.choose(relay(false), new TorConfigImpl()));
	}

	@Test
	public void testPreferIPv6() throws Exception {
		final TorConfigImpl c = config(true, true, AutoBoolValue.TRUE);
		assertEquals(v6(), OrAddressChooser.choose(relay(true), c));
		// No IPv6 ORPort: IPv4 is still allowed
		assertEquals(v4(), OrAddressChooser.choose(relay(false), c));
		// ClientPreferIPv6ORPort 1 uses IPv6 even with ClientUseIPv6 0, as Tor
		assertEquals(v6(), OrAddressChooser.choose(relay(true), config(true, false, AutoBoolValue.TRUE)));
	}

	@Test
	public void testIPv6Only() throws Exception {
		final TorConfigImpl c = config(false, true, AutoBoolValue.AUTO);
		assertEquals(v6(), OrAddressChooser.choose(relay(true), c));
		assertNull(OrAddressChooser.choose(relay(false), c));
		assertFalse(OrAddressChooser.isReachable(relay(false), c));
		// ClientUseIPv4 0 implies IPv6, even with ClientUseIPv6 0 (Tor's reachable_addr_use_ipv6)
		assertEquals(v6(), OrAddressChooser.choose(relay(true), config(false, false, AutoBoolValue.FALSE)));
	}

	@Test
	public void testIPv4Only() throws Exception {
		final TorConfigImpl c = config(true, false, AutoBoolValue.AUTO);
		assertEquals(v4(), OrAddressChooser.choose(relay(true), c));
		assertEquals(v4(), OrAddressChooser.choose(relay(false), c));
	}

	@Test
	public void testBridgesUseTheirLine() throws Exception {
		final InetAddress line = InetAddress.getByName("2001:db8::99");
		final BridgeRouter b = createNiceMock(BridgeRouter.class);
		expect(b.getAddress()).andStubReturn(IPv4Address.createFromString("0.0.0.1"));
		expect(b.getOnionPort()).andStubReturn(443);
		expect(b.getTransportAddress()).andStubReturn(line);
		replay(b);
		// Whatever ClientUseIPv4 and ClientUseIPv6 say, as Tor
		assertEquals(new InetSocketAddress(line, 443), OrAddressChooser.choose(b, config(true, false, AutoBoolValue.FALSE)));
		assertTrue(OrAddressChooser.isReachable(b, config(true, false, AutoBoolValue.FALSE)));
	}

	private static Router relayAt(String v6) throws Exception {
		final Router r = createNiceMock(Router.class);
		expect(r.getAddress()).andStubReturn(V4);
		expect(r.getOnionPort()).andStubReturn(9001);
		expect(r.getIPv6OrAddress()).andStubReturn(new InetSocketAddress(InetAddress.getByName(v6), 9002));
		replay(r);
		return r;
	}

	@Test
	public void testAddressesNoRelayHasAreNotUsed() throws Exception {
		final TorConfigImpl c = config(false, true, AutoBoolValue.AUTO);
		for(String s: new String[] { "::1", "::", "fe80::1", "fd00::1", "ff02::1" }) {
			assertNull(s, OrAddressChooser.choose(relayAt(s), c));
		}
		// Preferred IPv6 that is internal: IPv4 instead
		assertEquals(v4(), OrAddressChooser.choose(relayAt("::1"), config(true, true, AutoBoolValue.TRUE)));
		// A test network (chutney) has them
		c.setTestingTorNetwork(true);
		assertEquals(new InetSocketAddress(InetAddress.getByName("::1"), 9002), OrAddressChooser.choose(relayAt("::1"), c));
	}

	private static Router relayAtIPv4(String v4, String v6) throws Exception {
		final Router r = createNiceMock(Router.class);
		expect(r.getAddress()).andStubReturn(IPv4Address.createFromString(v4));
		expect(r.getOnionPort()).andStubReturn(9001);
		expect(r.getIPv6OrAddress()).andStubReturn(v6 == null ? null : new InetSocketAddress(InetAddress.getByName(v6), 9002));
		replay(r);
		return r;
	}

	@Test
	public void testInternalIPv4AddressesAreNotUsed() throws Exception {
		final TorConfigImpl c = new TorConfigImpl();
		for(String s: new String[] { "127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "169.254.1.1", "0.0.0.7", "100.64.0.1", "224.0.0.1" }) {
			assertNull(s, OrAddressChooser.choose(relayAtIPv4(s, null), c));
		}
		// The IPv6 ORPort, if allowed, is used instead
		assertEquals(v6(), OrAddressChooser.choose(relayAtIPv4("127.0.0.1", "2001:db8::10"), c));
		// A test network (chutney) has them
		c.setTestingTorNetwork(true);
		assertEquals(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 9001),
				OrAddressChooser.choose(relayAtIPv4("127.0.0.1", null), c));
	}

	@Test
	public void testABridgeIsReachedAtItsLineWhateverItIs() throws Exception {
		final BridgeRouter b = createNiceMock(BridgeRouter.class);
		expect(b.getAddress()).andStubReturn(IPv4Address.createFromString("127.0.0.1"));
		expect(b.getOnionPort()).andStubReturn(4430);
		expect(b.getTransportAddress()).andStubReturn(InetAddress.getByName("127.0.0.1"));
		replay(b);
		assertEquals(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 4430), OrAddressChooser.choose(b, new TorConfigImpl()));
	}

	/* 3.5.0: when the first address cannot be reached, the other family's, if allowed */
	@Test
	public void testTheOtherFamily() throws Exception {
		final TorConfigImpl both = new TorConfigImpl();
		assertEquals(v6(), OrAddressChooser.otherFamily(relay(true), both, v4()));
		assertEquals(v4(), OrAddressChooser.otherFamily(relay(true), both, v6()));
		assertNull(OrAddressChooser.otherFamily(relay(false), both, v4()));
		// Only what the configuration allows
		assertNull(OrAddressChooser.otherFamily(relay(true), config(false, true, AutoBoolValue.AUTO), v6()));
		assertNull(OrAddressChooser.otherFamily(relay(true), config(true, false, AutoBoolValue.AUTO), v4()));
		// Never an internal address
		assertNull(OrAddressChooser.otherFamily(relayAt("::1"), both, v4()));
		assertNull(OrAddressChooser.otherFamily(relayAtIPv4("127.0.0.1", "2001:db8::10"), both, v6()));
	}

	@Test
	public void testABridgeHasNoOtherFamily() throws Exception {
		final BridgeRouter b = createNiceMock(BridgeRouter.class);
		expect(b.getAddress()).andStubReturn(V4);
		expect(b.getOnionPort()).andStubReturn(443);
		expect(b.getIPv6OrAddress()).andStubReturn(v6());
		replay(b);
		assertNull(OrAddressChooser.otherFamily(b, new TorConfigImpl(), v4()));
	}
}
