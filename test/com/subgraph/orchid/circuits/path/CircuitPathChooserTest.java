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

	/* A relay flagged MiddleOnly is not where an internal circuit ends (a rendezvous point), but may be on the way */
	@Test
	public void testInternalPathsDoNotEndAtAMiddleOnlyRelay() throws Exception {
		final java.util.List<Router> routers = new java.util.ArrayList<Router>();
		for(int i = 0; i < 5; i++) {
			routers.add(relay("r"+ i, "20."+ i +".0.1"));
		}
		final Router middle = relay("m", "20.9.0.1", true);
		routers.add(middle);
		final Directory directory = createNiceMock(Directory.class);
		expect(directory.getAllRouters()).andStubReturn(routers);
		replay(directory);
		final CircuitPathChooser chooser = CircuitPathChooser.create(new com.subgraph.orchid.config.TorConfigImpl(), directory);
		boolean onTheWay = false;
		for(int i = 0; i < 200; i++) {
			final java.util.List<Router> path = chooser.chooseInternalPath();
			org.junit.Assert.assertNotSame(middle, path.get(2));
			onTheWay |= path.get(1) == middle;
		}
		org.junit.Assert.assertTrue(onTheWay);
	}

	/*
	 * Two bridge lines of which one works: the second leg of a conflux set
	 * goes through the same bridge.  It failed, and the whole set with it,
	 * and another was begun a second later, for ever.
	 */
	@Test
	public void testConfluxLegsShareTheOnlyBridgeThatWorks() throws Exception {
		final java.util.List<Router> routers = new java.util.ArrayList<Router>();
		for(int i = 0; i < 6; i++) {
			routers.add(relay("r"+ i, "20."+ i +".0.1"));
		}
		final Router bridge = relay("b", "30.0.0.1");
		final Directory directory = createNiceMock(Directory.class);
		expect(directory.getAllRouters()).andStubReturn(routers);
		replay(directory);
		final com.subgraph.orchid.config.TorConfigImpl config = new com.subgraph.orchid.config.TorConfigImpl();
		final CircuitPathChooser chooser = new CircuitPathChooser(config, directory, new CircuitNodeChooser(config, directory)) {
			@Override
			public Router chooseEntryNode(java.util.Set<Router> excluded) {
				return excluded.contains(bridge) ? null : bridge;
			}
		};
		final java.util.Set<Router> used = Collections.singleton(bridge);
		try {
			chooser.choosePathForConfluxLeg(routers.get(0), used, Collections.<Router>emptySet());
			fail("without bridges, each leg has a guard of its own");
		} catch (PathSelectionFailedException e) {
			// expected
		}
		config.setUseBridges(true);
		org.junit.Assert.assertSame(bridge, chooser.choosePathForConfluxLeg(routers.get(0), used, Collections.<Router>emptySet()).get(0));
	}

	private static Router relay(String name, String address) {
		return relay(name, address, false);
	}

	private static Router relay(String name, String address, boolean middleOnly) {
		final Router r = createNiceMock(Router.class);
		expect(r.isMiddleOnly()).andStubReturn(middleOnly);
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

	private static Router exit(String name, String address, String country, boolean exitFlag) {
		final Router r = createNiceMock(Router.class);
		expect(r.getNickname()).andStubReturn(name);
		expect(r.getAddress()).andStubReturn(com.subgraph.orchid.data.IPv4Address.createFromString(address));
		expect(r.getCountryCode()).andStubReturn(country);
		expect(r.isRunning()).andStubReturn(true);
		expect(r.isValid()).andStubReturn(true);
		expect(r.isFast()).andStubReturn(true);
		expect(r.isExit()).andStubReturn(exitFlag);
		expect(r.hasBandwidth()).andStubReturn(true);
		expect(r.getEstimatedBandwidth()).andStubReturn(1000);
		expect(r.exitPolicyAccepts(org.easymock.EasyMock.anyInt())).andStubReturn(true);
		final com.subgraph.orchid.Descriptor d = createNiceMock(com.subgraph.orchid.RouterMicrodescriptor.class);
		replay(d);
		expect(r.getCurrentDescriptor()).andStubReturn(d);
		expect(r.getFamilyMembers()).andStubReturn(Collections.<String>emptySet());
		expect(r.getFamilyIds()).andStubReturn(Collections.<String>emptySet());
		replay(r);
		return r;
	}

	private static com.subgraph.orchid.circuits.path.CircuitPathChooser chooser(java.util.List<Router> routers) {
		final Directory directory = createNiceMock(Directory.class);
		expect(directory.getAllRouters()).andStubReturn(routers);
		replay(directory);
		return CircuitPathChooser.create(new com.subgraph.orchid.config.TorConfigImpl(), directory);
	}

	private static com.subgraph.orchid.data.exitpolicy.ExitTarget target(final int port) {
		return new com.subgraph.orchid.data.exitpolicy.ExitTarget() {
			public boolean isAddressTarget() { return false; }
			public com.subgraph.orchid.data.IPv4Address getAddress() { return null; }
			public String getHostname() { return "example.com"; }
			public int getPort() { return port; }
		};
	}

	/* 3.5.0: StreamOptions#exitCountries() */
	@Test
	public void testAConstrainedExitIsOneTheConstraintAccepts() {
		final Router de = exit("de", "20.1.0.1", "DE", true), us = exit("us", "20.2.0.1", "US", true),
				deNoFlag = exit("deNoFlag", "20.3.0.1", "DE", false);
		final CircuitPathChooser chooser = chooser(java.util.Arrays.asList(de, us, deNoFlag));
		final java.util.List<com.subgraph.orchid.data.exitpolicy.ExitTarget> targets = Collections.singletonList(target(443));
		for(int i = 0; i < 30; i++) {
			org.junit.Assert.assertSame(de, chooser.chooseExitNodeForConstraint(targets, r -> "DE".equals(r.getCountryCode()), false));
		}
		// Pinned: the Exit flag is not needed, as with Tor's ExitNodes
		org.junit.Assert.assertSame(deNoFlag, chooser.chooseExitNodeForConstraint(targets, r -> r == deNoFlag, true));
		// None fits: null, never another exit
		org.junit.Assert.assertNull(chooser.chooseExitNodeForConstraint(targets, r -> "JP".equals(r.getCountryCode()), false));
	}

	private static Router exitFor(final String nickname, String ip, final int... ports) {
		final Router r = createNiceMock(Router.class);
		expect(r.getNickname()).andStubReturn(nickname);
		expect(r.getAddress()).andStubReturn(com.subgraph.orchid.data.IPv4Address.createFromString(ip));
		expect(r.getCountryCode()).andStubReturn("DE");
		expect(r.isExit()).andStubReturn(true);
		expect(r.isRunning()).andStubReturn(true);
		expect(r.isValid()).andStubReturn(true);
		expect(r.hasBandwidth()).andStubReturn(true);
		expect(r.getEstimatedBandwidth()).andStubReturn(1000);
		expect(r.exitPolicyAccepts(org.easymock.EasyMock.anyInt())).andStubAnswer(new org.easymock.IAnswer<Boolean>() {
			public Boolean answer() {
				for(int p: ports) {
					if(p == ((Integer) org.easymock.EasyMock.getCurrentArguments()[0]).intValue()) {
						return true;
					}
				}
				return false;
			}
		});
		final com.subgraph.orchid.Descriptor d = createNiceMock(com.subgraph.orchid.RouterMicrodescriptor.class);
		replay(d);
		expect(r.getCurrentDescriptor()).andStubReturn(d);
		expect(r.getFamilyMembers()).andStubReturn(Collections.<String>emptySet());
		expect(r.getFamilyIds()).andStubReturn(Collections.<String>emptySet());
		replay(r);
		return r;
	}

	/* 3.6.1: two streams that no single exit serves failed both, and with them any other */
	@Test
	public void testConstrainedTargetsThatNoSingleExitServes() {
		final Router web = exitFor("web", "20.1.0.1", 80, 443), mail = exitFor("mail", "20.2.0.1", 25);
		final CircuitPathChooser chooser = chooser(java.util.Arrays.asList(web, mail));
		final java.util.function.Predicate<Router> any = r -> true;
		final java.util.List<com.subgraph.orchid.data.exitpolicy.ExitTarget> targets
				= java.util.Arrays.asList(target(25), target(443), target(80), target(6667));
		org.junit.Assert.assertSame(web, chooser.chooseExitNodeForConstraint(targets, any, false));
		org.junit.Assert.assertEquals(Collections.singletonList(targets.get(3)), chooser.withoutPossibleExit(targets, any, false));
		org.junit.Assert.assertSame(mail, chooser.chooseExitNodeForConstraint(targets.subList(0, 1), any, false));
		org.junit.Assert.assertNull(chooser.chooseExitNodeForConstraint(targets.subList(3, 4), any, false));
	}

	/* A consensus without bandwidth-weights: the relays' bandwidths alone.  It was a NullPointerException. */
	@Test
	public void testAConsensusWithoutBandwidthWeights() {
		final com.subgraph.orchid.ConsensusDocument consensus = createNiceMock(com.subgraph.orchid.ConsensusDocument.class);
		expect(consensus.getWeightScaleParameter()).andStubReturn(10000);
		expect(consensus.getBandwidthWeight(org.easymock.EasyMock.<String>anyObject())).andStubReturn(-1);
		replay(consensus);
		final Router web = exitFor("web", "20.1.0.1", 80, 443);
		final Directory directory = createNiceMock(Directory.class);
		expect(directory.getAllRouters()).andStubReturn(Collections.singletonList(web));
		expect(directory.getCurrentConsensusDocument()).andStubReturn(consensus);
		replay(directory);
		final CircuitPathChooser chooser = CircuitPathChooser.create(new com.subgraph.orchid.config.TorConfigImpl(), directory);
		org.junit.Assert.assertSame(web, chooser.chooseExitNodeForTargets(Collections.singletonList(target(443))));
	}
}
