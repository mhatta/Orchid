package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;

import org.junit.After;
import org.junit.Test;

import com.subgraph.orchid.Circuit;
import com.subgraph.orchid.ConnectionCache;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.RouterDescriptor;
import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.circuits.path.CircuitPathChooser;
import com.subgraph.orchid.data.IPv4Address;

/**
 * A stream to a port that no allowed exit serves does not keep circuits
 * from being built for other ports, and gets no circuits that could not
 * carry it.  The port is predicted for an hour after the stream, so in
 * 3.6.0 one such stream, with ExitNodes set, left all sites out of reach
 * for that long.
 */
public class PortWithoutExitTest {
	private static final int ODD_PORT = 25;

	private final TorClient client = new TorClient();
	private final CountDownLatch never = new CountDownLatch(1);
	private CircuitCreationTask task;

	@After
	public void tearDown() {
		if(task != null) {
			task.stop();
		}
		client.close();
	}

	@Test
	public void testOnlyOtherExitsServeThePort() throws Exception {
		client.getConfig().setExitNodes(Arrays.asList("{de}"));
		assertExitCircuitsForPort80(relay("DE", 1, false), relay("DE", 2, false), relay("US", 3, true), relay("FR", 4, false), relay("NL", 5, false));
	}

	@Test
	public void testNoExitServesThePort() throws Exception {
		assertExitCircuitsForPort80(relay("DE", 1, false), relay("DE", 2, false), relay("US", 3, false), relay("FR", 4, false), relay("NL", 5, false));
	}

	/* Port 80 is predicted from the start and wants two circuits; the odd port none */
	private void assertExitCircuitsForPort80(Router... relays) throws Exception {
		final CircuitManagerImpl manager = (CircuitManagerImpl) field(client, "circuitManager");
		// As after start(), without its tasks: circuits are destroyed at once otherwise
		final Field building = CircuitManagerImpl.class.getDeclaredField("isBuilding");
		building.setAccessible(true);
		building.set(manager, true);
		// No internal circuits, which count as pending too
		manager.incrementPendingInternalCircuitCount();
		manager.incrementPendingInternalCircuitCount();
		final Directory directory = directory(Arrays.asList(relays));
		task = new CircuitCreationTask(client.getConfig(), directory, connections(), CircuitPathChooser.create(client.getConfig(), directory), manager, null);
		task.predictPort(ODD_PORT);
		for(int second = 0; second < 8; second++) {
			task.run();
			Thread.sleep(100);
		}
		int n = 0;
		for(Circuit c: manager.getPendingCircuits()) {
			if(c instanceof ExitCircuitImpl) {
				n++;
				assertTrue(((ExitCircuitImpl) c).canHandleExitTo(new PredictedPortTarget(80)));
			}
		}
		assertEquals(2, n);
	}

	/* Connections that are never made: the circuits stay pending */
	private ConnectionCache connections() {
		return proxy(ConnectionCache.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) throws InterruptedException {
				if(m.getName().equals("getConnectionTo")) {
					never.await();
				}
				return none(m);
			}
		});
	}

	private static Object field(Object o, String name) throws Exception {
		final Field f = o.getClass().getDeclaredField(name);
		f.setAccessible(true);
		return f.get(o);
	}

	private static Directory directory(final List<Router> relays) {
		return proxy(Directory.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) {
				if(m.getName().equals("getAllRouters")) {
					return relays;
				} else if(m.getName().equals("haveMinimumRouterInfo")) {
					return true;
				}
				return none(m);
			}
		});
	}

	/* A usable exit for port 80, and for the odd port if servesOddPort */
	private static Router relay(final String country, final int network, final boolean servesOddPort) {
		final RouterDescriptor descriptor = proxy(RouterDescriptor.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) {
				return none(m);
			}
		});
		return proxy(Router.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) {
				final String n = m.getName();
				if(n.equals("equals")) {
					return proxy == args[0];
				} else if(n.equals("hashCode")) {
					return network;
				} else if(n.equals("toString") || n.equals("getNickname")) {
					return country + network;
				} else if(n.equals("getCountryCode")) {
					return country;
				} else if(n.equals("getAddress")) {
					return IPv4Address.createFromString("20."+ network +".0.1");
				} else if(n.equals("getEstimatedBandwidth")) {
					return 1000;
				} else if(n.equals("getCurrentDescriptor")) {
					return descriptor;
				} else if(n.equals("getFamilyMembers")) {
					return Collections.emptySet();
				} else if(n.equals("exitPolicyAccepts")) {
					return servesOddPort || !args[args.length - 1].equals(ODD_PORT);
				} else if(m.getReturnType() == boolean.class) {
					return !Arrays.asList("isBadExit", "isHibernating", "isMiddleOnly", "isDirectoryAuthority").contains(n);
				}
				return none(m);
			}
		});
	}

	private static Object none(Method m) {
		final Class<?> t = m.getReturnType();
		if(t == boolean.class) {
			return false;
		} else if(t == int.class) {
			return 0;
		} else if(t == long.class) {
			return 0L;
		} else if(t == Set.class) {
			return Collections.emptySet();
		}
		return null;
	}

	private static <T> T proxy(Class<T> type, InvocationHandler handler) {
		return type.cast(Proxy.newProxyInstance(PortWithoutExitTest.class.getClassLoader(), new Class<?>[] { type }, handler));
	}

	/* A build that fails without any wait was repeated as fast as it could be, and an exception ended the periodic task (3.6.1) */
	@Test(timeout = 30000)
	public void testBuildsThatFailAtOnceDoNotSpin() throws Exception {
		final CircuitManagerImpl manager = (CircuitManagerImpl) field(client, "circuitManager");
		final Field building = CircuitManagerImpl.class.getDeclaredField("isBuilding");
		building.setAccessible(true);
		building.set(manager, true);
		final java.util.concurrent.atomic.AtomicInteger builds = new java.util.concurrent.atomic.AtomicInteger();
		final ConnectionCache cache = proxy(ConnectionCache.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) throws Exception {
				if(m.getName().equals("getConnectionTo")) {
					builds.incrementAndGet();
					throw new com.subgraph.orchid.ConnectionAbandonedException("test");
				}
				return none(m);
			}
		});
		final Directory directory = directory(Arrays.asList(relay("DE", 1, false), relay("DE", 2, false), relay("US", 3, false), relay("FR", 4, false), relay("NL", 5, false)));
		task = new CircuitCreationTask(client.getConfig(), directory, cache, CircuitPathChooser.create(client.getConfig(), directory), manager, null);
		task.run();
		Thread.sleep(1000);
		assertTrue(builds.get() +" builds", builds.get() > 0 && builds.get() <= 10);
	}

	@Test(timeout = 30000)
	public void testAnExceptionDoesNotEndThePeriodicTask() throws Exception {
		final CircuitManagerImpl manager = (CircuitManagerImpl) field(client, "circuitManager");
		final Directory broken = proxy(Directory.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) {
				throw new IllegalStateException("test");
			}
		});
		task = new CircuitCreationTask(client.getConfig(), broken, connections(), CircuitPathChooser.create(client.getConfig(), directory(Collections.<Router>emptyList())), manager, null);
		task.run();
	}
}
