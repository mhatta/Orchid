package com.subgraph.orchid.circuits.path;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.fail;

import java.util.Collections;

import org.junit.Test;

import com.subgraph.orchid.Directory;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.Tor;
import com.subgraph.orchid.TorConfig;

/**
 * When no relay can be chosen (for example because no descriptors have
 * been downloaded yet), path selection must fail with
 * PathSelectionFailedException rather than a NullPointerException.
 */
public class CircuitPathChooserTest {

	private static CircuitPathChooser chooserWithNoRouters() {
		final Directory directory = createNiceMock(Directory.class);
		expect(directory.getAllRouters()).andStubReturn(Collections.<Router>emptyList());
		replay(directory);
		final TorConfig config = Tor.createConfig();
		return CircuitPathChooser.create(config, directory);
	}

	@Test
	public void testInternalPathWithNoRoutersFailsCleanly() throws Exception {
		try {
			chooserWithNoRouters().chooseInternalPath();
			fail("expected PathSelectionFailedException");
		} catch (PathSelectionFailedException e) {
			// expected
		}
	}

	@Test
	public void testPathWithNullFinalNodeFailsCleanly() throws Exception {
		try {
			chooserWithNoRouters().choosePathWithFinal(null);
			fail("expected PathSelectionFailedException");
		} catch (PathSelectionFailedException e) {
			// expected
		}
	}

	/* 3.2.0: a path for a circuit to be extended to an HSDir or an introduction point avoids it. */
	@Test
	public void testInternalPathAvoidsTheTarget() throws Exception {
		final java.util.List<Router> routers = new java.util.ArrayList<Router>();
		for(int i = 0; i < 6; i++) {
			routers.add(relay("r"+ i, "20."+ i +".0.1"));
		}
		final Directory directory = createNiceMock(Directory.class);
		expect(directory.getAllRouters()).andStubReturn(routers);
		replay(directory);
		final com.subgraph.orchid.config.TorConfigImpl config = new com.subgraph.orchid.config.TorConfigImpl();
		final CircuitPathChooser chooser = CircuitPathChooser.create(config, directory);
		for(Router target: routers) {
			for(int i = 0; i < 30; i++) {
				final java.util.List<Router> path = chooser.chooseInternalPathAvoiding(target);
				org.junit.Assert.assertEquals(3, path.size());
				org.junit.Assert.assertFalse(path.contains(target));
			}
		}
	}

	private static Router relay(String name, String address) {
		final Router r = createNiceMock(Router.class);
		expect(r.getNickname()).andStubReturn(name);
		expect(r.getAddress()).andStubReturn(com.subgraph.orchid.data.IPv4Address.createFromString(address));
		expect(r.isRunning()).andStubReturn(true);
		expect(r.isValid()).andStubReturn(true);
		expect(r.isFast()).andStubReturn(true);
		expect(r.isStable()).andStubReturn(true);
		expect(r.isPossibleGuard()).andStubReturn(true);
		expect(r.hasBandwidth()).andStubReturn(true);
		expect(r.getEstimatedBandwidth()).andStubReturn(1000);
		final com.subgraph.orchid.Descriptor d = createNiceMock(com.subgraph.orchid.RouterMicrodescriptor.class);
		replay(d);
		expect(r.getCurrentDescriptor()).andStubReturn(d);
		expect(r.getFamilyMembers()).andStubReturn(Collections.<String>emptySet());
		expect(r.getFamilyIds()).andStubReturn(Collections.<String>emptySet());
		replay(r);
		return r;
	}

	private static java.net.InetSocketAddress v6(String s) throws Exception {
		return new java.net.InetSocketAddress(java.net.InetAddress.getByName(s), 443);
	}

	@Test
	public void testSameIPv6Slash32() throws Exception {
		org.junit.Assert.assertTrue(CircuitPathChooser.inSameIPv6Slash32(v6("2a02:16a8:1::1"), v6("2a02:16a8:ffff::2")));
		org.junit.Assert.assertFalse(CircuitPathChooser.inSameIPv6Slash32(v6("2a02:16a8:1::1"), v6("2a02:16a9:1::1")));
		org.junit.Assert.assertFalse(CircuitPathChooser.inSameIPv6Slash32(null, v6("2a02:16a8:1::1")));
		org.junit.Assert.assertFalse(CircuitPathChooser.inSameIPv6Slash32(null, null));
	}

	@Test
	public void testSameIPv4Slash16() {
		org.junit.Assert.assertTrue(CircuitPathChooser.inSameIPv4Slash16(
				com.subgraph.orchid.data.IPv4Address.createFromString("198.51.1.1"),
				com.subgraph.orchid.data.IPv4Address.createFromString("198.51.200.9")));
		org.junit.Assert.assertFalse(CircuitPathChooser.inSameIPv4Slash16(
				com.subgraph.orchid.data.IPv4Address.createFromString("198.51.1.1"),
				com.subgraph.orchid.data.IPv4Address.createFromString("198.52.1.1")));
	}
}
