package com.subgraph.orchid.circuits.hs;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;

import org.junit.Test;

import com.subgraph.orchid.HiddenServiceCircuit;
import com.subgraph.orchid.config.TorConfigImpl;

/** Streams to one onion service with different isolation keys get rendezvous circuits of their own. */
public class HiddenServiceIsolationTest {
	private static final byte[] BASE_POINT = HiddenServiceCircuitReuseTest.BASE_POINT;
	private static final String ONION = HSV3Address.encode(BASE_POINT) + ".onion";

	private static HiddenServiceCircuit liveCircuit() {
		final HiddenServiceCircuit c = createNiceMock(HiddenServiceCircuit.class);
		expect(c.isConnected()).andStubReturn(true);
		expect(c.isMarkedForClose()).andStubReturn(false);
		replay(c);
		return c;
	}

	@Test
	public void testCircuitsAreKeptPerIsolationKey() {
		final HiddenService hs = new HiddenService(new TorConfigImpl(), HSV3Address.parse(ONION));
		final HiddenServiceCircuit shared = liveCircuit();
		final HiddenServiceCircuit alice = liveCircuit();
		hs.setCircuit(shared);
		hs.setCircuit("socks5:61:78", alice);
		assertSame(shared, hs.getCircuit());
		assertSame(shared, hs.getCircuit(null));
		assertSame(alice, hs.getCircuit("socks5:61:78"));
		assertNull("another key must not get alice's circuit", hs.getCircuit("socks5:62:78"));
	}

	@Test
	public void testDiscardRemovesOnlyThatCircuit() {
		final HiddenService hs = new HiddenService(new TorConfigImpl(), HSV3Address.parse(ONION));
		final HiddenServiceCircuit shared = liveCircuit();
		final HiddenServiceCircuit alice = liveCircuit();
		hs.setCircuit(shared);
		hs.setCircuit("socks5:61:78", alice);
		hs.discardCircuit(alice);
		assertNull(hs.getCircuit("socks5:61:78"));
		assertSame(shared, hs.getCircuit());
	}

	@Test
	public void testClosedCircuitsArePruned() {
		final HiddenService hs = new HiddenService(new TorConfigImpl(), HSV3Address.parse(ONION));
		final HiddenServiceCircuit dead = createNiceMock(HiddenServiceCircuit.class);
		expect(dead.isConnected()).andStubReturn(false);
		replay(dead);
		hs.setCircuit(liveCircuit());
		hs.setCircuit("a", liveCircuit());
		hs.setCircuit("b", liveCircuit());
		hs.setCircuit("c", dead);
		// the null key is not counted, the dead circuit is forgotten
		assertEquals(2, hs.pruneAndCountIsolationKeys());
		assertNull(hs.getCircuit("c"));
	}

	private static HiddenServiceCircuit circuit(int secondsDirty, boolean hasStream) {
		final HiddenServiceCircuit c = createNiceMock(HiddenServiceCircuit.class);
		expect(c.isConnected()).andStubReturn(true);
		expect(c.getSecondsDirty()).andStubReturn(secondsDirty);
		expect(c.getActiveStreams()).andStubReturn(hasStream
				? java.util.Collections.singletonList(createNiceMock(com.subgraph.orchid.Stream.class))
				: java.util.Collections.<com.subgraph.orchid.Stream>emptyList());
		c.markForClose();
		org.easymock.EasyMock.expectLastCall().asStub();
		replay(c);
		return c;
	}

	/* The circuits of keys no longer in use do not keep others out (3.6.0) */
	@Test
	public void testTheOldestIdleCircuitMakesRoom() {
		final HiddenService hs = new HiddenService(new TorConfigImpl(), HSV3Address.parse(ONION));
		hs.setCircuit(circuit(900, false));
		hs.setCircuit("busy", circuit(800, true));
		hs.setCircuit("old", circuit(300, false));
		hs.setCircuit("new", circuit(20, false));
		org.junit.Assert.assertTrue(hs.closeIdleCircuit());
		assertNull(hs.getCircuit("old"));
		org.junit.Assert.assertTrue(hs.closeIdleCircuit());
		assertNull(hs.getCircuit("new"));
		org.junit.Assert.assertFalse("only one in use and the shared one are left", hs.closeIdleCircuit());
		assertEquals(1, hs.pruneAndCountIsolationKeys());
		org.junit.Assert.assertNotNull(hs.getCircuit());
	}

	private static HiddenServiceCircuit usedUp() {
		final com.subgraph.orchid.circuits.InternalCircuitImpl c = createNiceMock(com.subgraph.orchid.circuits.InternalCircuitImpl.class);
		expect(c.isConnected()).andStubReturn(true);
		expect(c.isUsedUp()).andStubReturn(true);
		expect(c.getSecondsDirty()).andStubReturn(5000);
		expect(c.getActiveStreams()).andStubReturn(java.util.Collections.<com.subgraph.orchid.Stream>emptyList());
		replay(c);
		return c;
	}

	/* A used-up circuit does not count, so closing it makes no room: the limit could be passed with it */
	@Test
	public void testAUsedUpCircuitMakesNoRoom() {
		final HiddenService hs = new HiddenService(new TorConfigImpl(), HSV3Address.parse(ONION));
		hs.setCircuit("busy", circuit(800, true));
		hs.setCircuit("used up", usedUp());
		assertEquals(1, hs.pruneAndCountIsolationKeys());
		org.junit.Assert.assertFalse(hs.closeIdleCircuit());
		hs.setCircuit("idle", circuit(20, false));
		org.junit.Assert.assertTrue(hs.closeIdleCircuit());
		assertNull(hs.getCircuit("idle"));
	}

	/* Circuits being opened count too, as for exit streams */
	@Test
	public void testAttemptsCount() {
		final HiddenService hs = new HiddenService(new TorConfigImpl(), HSV3Address.parse(ONION));
		final java.util.concurrent.FutureTask<HiddenServiceCircuit> attempt = new java.util.concurrent.FutureTask<HiddenServiceCircuit>(
				new java.util.concurrent.Callable<HiddenServiceCircuit>() {
					public HiddenServiceCircuit call() {
						return null;
					}
				});
		hs.setCircuit("a", liveCircuit());
		hs.setPendingAttempt("a", attempt);
		hs.setPendingAttempt("b", attempt);
		hs.setPendingAttempt(null, attempt);
		assertEquals(2, hs.pruneAndCountIsolationKeys());
	}
}
