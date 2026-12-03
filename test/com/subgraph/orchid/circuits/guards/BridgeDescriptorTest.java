package com.subgraph.orchid.circuits.guards;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;

import org.junit.BeforeClass;
import org.junit.Test;

import com.subgraph.orchid.RouterDescriptor;
import com.subgraph.orchid.crypto.TorPublicKey;
import com.subgraph.orchid.data.IPv4Address;

/* L3: a bridge's descriptor must carry the identity key the bridge proved. */
public class BridgeDescriptorTest {
	private static TorPublicKey bridgeKey;
	private static TorPublicKey otherKey;

	@BeforeClass
	public static void keys() throws Exception {
		final KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
		g.initialize(1024);
		bridgeKey = new TorPublicKey((RSAPublicKey) g.generateKeyPair().getPublic());
		otherKey = new TorPublicKey((RSAPublicKey) g.generateKeyPair().getPublic());
	}

	private static RouterDescriptor descriptorWith(final TorPublicKey key) {
		return (RouterDescriptor) Proxy.newProxyInstance(RouterDescriptor.class.getClassLoader(),
				new Class<?>[] { RouterDescriptor.class }, new InvocationHandler() {
					public Object invoke(Object proxy, Method m, Object[] args) {
						return m.getName().equals("getIdentityKey") ? key : null;
					}
				});
	}

	private static BridgeRouterImpl bridge() {
		return new BridgeRouterImpl(IPv4Address.createFromString("192.0.2.1"), 443);
	}

	@Test
	public void ownDescriptorIsAccepted() {
		final BridgeRouterImpl b = bridge();
		b.setIdentity(bridgeKey.getFingerprint());
		assertTrue(Bridges.isDescriptorOf(b, descriptorWith(bridgeKey)));
	}

	@Test
	public void descriptorOfAnotherRouterIsRefused() {
		final BridgeRouterImpl b = bridge();
		b.setIdentity(bridgeKey.getFingerprint());
		assertFalse(Bridges.isDescriptorOf(b, descriptorWith(otherKey)));
	}

	@Test
	public void unknownIdentityOrKeyIsRefused() {
		assertFalse(Bridges.isDescriptorOf(bridge(), descriptorWith(bridgeKey)));
		final BridgeRouterImpl b = bridge();
		b.setIdentity(bridgeKey.getFingerprint());
		assertFalse(Bridges.isDescriptorOf(b, descriptorWith(null)));
	}

	@Test
	public void testBridgeLinesWithoutFingerprintAreCounted() {
		final java.util.List<com.subgraph.orchid.config.TorConfigBridgeLine> lines = java.util.Arrays.asList(
				com.subgraph.orchid.config.TorConfigBridgeLine.parse("192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567"),
				com.subgraph.orchid.config.TorConfigBridgeLine.parse("198.51.100.7:9001"),
				com.subgraph.orchid.config.TorConfigBridgeLine.parse("Bridge 203.0.113.5:443"));
		org.junit.Assert.assertEquals(2, Bridges.countWithoutFingerprint(lines));
	}

	private static final String FP = "0123456789ABCDEF0123456789ABCDEF01234567";

	@Test
	public void testBridgeLinesThatCannotBeUsedAreToldApart() {
		// bridges.torproject.org sometimes hands out WebTunnel lines with an empty url=
		final com.subgraph.orchid.config.TorConfigImpl config = new com.subgraph.orchid.config.TorConfigImpl();
		final com.subgraph.orchid.config.TorConfigBridgeLine empty = com.subgraph.orchid.config.TorConfigBridgeLine.parse(
				"webtunnel [2001:db8::5]:443 "+ FP +" url= ver=0.0.3");
		final com.subgraph.orchid.config.TorConfigBridgeLine good = com.subgraph.orchid.config.TorConfigBridgeLine.parse(
				"webtunnel [2001:db8::6]:443 "+ FP +" url=https://example.com/secret ver=0.0.3");
		final com.subgraph.orchid.config.TorConfigBridgeLine obfs4 = com.subgraph.orchid.config.TorConfigBridgeLine.parse(
				"obfs4 192.0.2.9:443 "+ FP +" cert=abc iat-mode=0");
		final com.subgraph.orchid.config.TorConfigBridgeLine plain = com.subgraph.orchid.config.TorConfigBridgeLine.parse("192.0.2.1:443 "+ FP);
		final String reason = Bridges.unusableReason(config, empty);
		org.junit.Assert.assertNotNull(reason);
		org.junit.Assert.assertTrue(reason, reason.contains("url="));
		org.junit.Assert.assertNull(Bridges.unusableReason(config, good));
		org.junit.Assert.assertNotNull(Bridges.unusableReason(config, obfs4));
		org.junit.Assert.assertNull(Bridges.unusableReason(config, plain));
		config.addBridge("webtunnel [2001:db8::5]:443 "+ FP +" url= ver=0.0.3");
		config.addBridge("webtunnel [2001:db8::6]:443 "+ FP +" url=https://example.com/secret ver=0.0.3");
		org.junit.Assert.assertEquals(1, Bridges.countUnusable(config));
	}

	@Test(timeout = 10000)
	public void testNoUsableBridgeLineMeansNoBridgeRatherThanWaitingForEver() throws Exception {
		final com.subgraph.orchid.config.TorConfigImpl config = new com.subgraph.orchid.config.TorConfigImpl();
		config.setUseBridges(true);
		config.addBridge("webtunnel [2001:db8::5]:443 "+ FP +" url= ver=0.0.3");
		final Bridges bridges = new Bridges(config, org.easymock.EasyMock.createNiceMock(com.subgraph.orchid.DirectoryDownloader.class));
		org.junit.Assert.assertNull(bridges.chooseRandomBridge(java.util.Collections.<com.subgraph.orchid.Router>emptySet()));
	}
}
