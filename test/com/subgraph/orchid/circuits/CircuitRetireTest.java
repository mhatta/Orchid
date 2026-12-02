package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;

import org.junit.Test;

import com.subgraph.orchid.Router;

/**
 * Circuits retired by a new identity (CircuitManagerImpl#newIdentity()) take
 * no new streams, including circuits that were still being built.
 */
public class CircuitRetireTest {
	private final Object lock = new Object();

	private static ExitCircuitImpl circuit() {
		final Router exit = (Router) Proxy.newProxyInstance(Router.class.getClassLoader(),
				new Class<?>[] { Router.class }, new InvocationHandler() {
					public Object invoke(Object proxy, Method m, Object[] args) {
						if(m.getName().equals("exitPolicyAccepts")) {
							return true;
						}
						if(m.getReturnType() == boolean.class) {
							return false;
						}
						if(m.getReturnType() == int.class) {
							return 0;
						}
						return null;
					}
				});
		return new ExitCircuitImpl(null, exit);
	}

	private StreamExitRequest request() {
		return new StreamExitRequest(lock, "example.com", 443, null);
	}

	/* InternalCircuitImpl implements DirectoryCircuit too; it must be retired all the same. */
	@Test
	public void testNewIdentityRetiresOnionCircuitsButNotDirectoryCircuits() {
		assertTrue(CircuitManagerImpl.isRetiredByNewIdentity(circuit()));
		assertTrue(CircuitManagerImpl.isRetiredByNewIdentity(new InternalCircuitImpl(null, null)));
		assertFalse(CircuitManagerImpl.isRetiredByNewIdentity(new DirectoryCircuitImpl(null, null)));
	}

	@Test
	public void testCircuitTakesStreamsUntilRetired() {
		final ExitCircuitImpl c = circuit();
		assertFalse(c.isMarkedForClose());
		assertTrue(c.canHandleExitTo(request()));
	}

	@Test
	public void testCircuitRetiredWhileBuildingTakesNoStreams() {
		final ExitCircuitImpl c = circuit();
		c.retire();
		assertTrue(c.isMarkedForClose());
		assertFalse(c.canHandleExitTo(request()));
		// The build completing later does not make it usable again.
		c.notifyCircuitBuildCompleted();
		assertTrue(c.isMarkedForClose());
		assertFalse(c.canHandleExitTo(request()));
	}

	@Test
	public void testANewIdentityForKeysRetiresTheirCircuits() {
		final java.util.Set<String> keys = java.util.Collections.singleton("socks5:75:73");
		final ExitCircuitImpl mine = circuit();
		mine.claimIsolation("socks5:75:73");
		final ExitCircuitImpl other = circuit();
		other.claimIsolation("socks5:6f:74");
		assertTrue(CircuitManagerImpl.isRetiredForKeys(mine, keys));
		assertFalse(CircuitManagerImpl.isRetiredForKeys(other, keys));
	}

	@Test
	public void testANewIdentityForAllKeysRetiresEveryClaimedCircuit() {
		// A profile whose keys were too many to remember: retire too many, not too few
		final java.util.Set<String> all = java.util.Collections.singleton(com.subgraph.orchid.CircuitManager.ALL_ISOLATION_KEYS);
		final ExitCircuitImpl claimed = circuit();
		claimed.claimIsolation("socks5:6f:74");
		assertTrue(CircuitManagerImpl.isRetiredForKeys(claimed, all));
	}
}
