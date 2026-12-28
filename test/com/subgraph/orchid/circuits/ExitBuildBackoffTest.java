package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Test;

import com.subgraph.orchid.ConnectionCache;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.RouterDescriptor;
import com.subgraph.orchid.StreamOptions;
import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.circuits.path.CircuitPathChooser;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.data.IPv4Address;

/**
 * Circuits to an exit that is gone are not built one after the other without
 * a pause (3.6.1).  In 3.6.0 a stream to it had some 50 built each second in
 * a test network, up to its deadline.
 */
public class ExitBuildBackoffTest {
	private static final ExitConstraint DE = constraint("de");
	private static final ExitConstraint US = constraint("us");

	private static class Clock extends ExitBuildBackoff {
		private long time = 5;

		@Override
		long now() {
			return time;
		}
	}

	private static ExitConstraint constraint(String country) {
		return ExitConstraint.of(StreamOptions.builder().exitCountries(country).build());
	}

	/* How long after a failure the next build may start */
	private static long wait(Clock c, ExitConstraint e) {
		final long start = c.time;
		while(!c.mayBuild(e)) {
			c.time++;
		}
		return c.time - start;
	}

	@Test
	public void testTheWaitGrows() {
		final Clock c = new Clock();
		final long[] expected = { 0, 0, 1000, 2000, 4000, 8000, 10000, 10000 };
		for(long e: expected) {
			assertTrue(c.mayBuild(DE));
			c.noteFailure(DE);
			assertEquals(e, wait(c, DE));
		}
	}

	@Test
	public void testExitsWaitForThemselves() {
		final Clock c = new Clock();
		for(int i = 0; i < 5; i++) {
			c.noteFailure(DE);
		}
		assertFalse(c.mayBuild(constraint("DE")));
		assertTrue(c.mayBuild(US));
		c.noteSuccess(DE);
		assertTrue(c.mayBuild(DE));
	}

	@Test
	public void testOldFailuresAreForgotten() {
		final Clock c = new Clock();
		for(int i = 0; i < 5; i++) {
			c.noteFailure(DE);
		}
		c.time += ExitBuildBackoff.FORGET_MILLIS;
		c.noteFailure(DE);
		assertEquals("as after a first failure", 0, wait(c, DE));
	}

	/* The whole way: every circuit fails at once, as when the exit is gone */
	@Test(timeout = 20000)
	public void testFewCircuitsForAnExitThatIsGone() throws Exception {
		final TorClient client = new TorClient();
		final AtomicInteger builds = new AtomicInteger();
		final Directory directory = proxy(Directory.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) {
				return m.getName().equals("getAllRouters") ? relays()
						: m.getName().equals("haveMinimumRouterInfo") ? Boolean.TRUE : none(m);
			}
		});
		final ConnectionCache connections = proxy(ConnectionCache.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) {
				if(m.getName().equals("getConnectionTo")) {
					builds.incrementAndGet();
					throw new com.subgraph.orchid.TorException("Circuit destroyed by relay");
				}
				return none(m);
			}
		});
		final CircuitManagerImpl manager = (CircuitManagerImpl) field(client, "circuitManager").get(client);
		final Field building = field(manager, "isBuilding");
		building.set(manager, true);
		final CircuitCreationTask task = new CircuitCreationTask(client.getConfig(), directory, connections,
				CircuitPathChooser.create(client.getConfig(), directory), manager, null);
		final PendingExitStreams pending = (PendingExitStreams) field(manager, "pendingExitStreams").get(manager);
		// Internal circuits and predicted ports are not what is counted here
		field(task, "predictor").set(task, new CircuitPredictor() {
			@Override
			List<PredictedPortTarget> getPredictedPortTargets() {
				return Collections.emptyList();
			}
		});
		manager.incrementPendingInternalCircuitCount();
		manager.incrementPendingInternalCircuitCount();

		final ExitConstraint gone = ExitConstraint.of(StreamOptions.builder().exitFingerprint(fingerprint(3)).build());
		final Thread caller = new Thread(new Runnable() {
			public void run() {
				try {
					pending.openExitStream("example.com", 80, null, gone, 2500);
				} catch (TimeoutException e) {
					// as it should
				} catch (Exception e) {
					throw new IllegalStateException(e);
				}
			}
		});
		caller.start();
		try {
			while(caller.isAlive()) {
				task.run();
				Thread.sleep(50);
			}
		} finally {
			task.stop();
			client.close();
		}
		// At 0, 0, 0 and 1 second; the next would be at 3
		assertTrue(builds.get() +" circuits", builds.get() >= 3 && builds.get() <= 5);
	}

	private static Field field(Object o, String name) throws Exception {
		final Field f = o.getClass().getDeclaredField(name);
		f.setAccessible(true);
		return f;
	}

	private static String fingerprint(int n) {
		return String.format(Locale.ROOT, "%040X", n);
	}

	private static final List<Router> RELAYS = java.util.Arrays.asList(relay(1), relay(2), relay(3), relay(4), relay(5));

	private static List<Router> relays() {
		return RELAYS;
	}

	private static Router relay(final int n) {
		final RouterDescriptor descriptor = proxy(RouterDescriptor.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) {
				return none(m);
			}
		});
		return proxy(Router.class, new InvocationHandler() {
			public Object invoke(Object proxy, Method m, Object[] args) {
				final String name = m.getName();
				if(name.equals("equals")) {
					return proxy == args[0];
				} else if(name.equals("hashCode")) {
					return n;
				} else if(name.equals("toString") || name.equals("getNickname")) {
					return "relay"+ n;
				} else if(name.equals("getIdentityHash")) {
					return HexDigest.createFromString(fingerprint(n));
				} else if(name.equals("getAddress")) {
					return IPv4Address.createFromString("20."+ n +".0.1");
				} else if(name.equals("getEstimatedBandwidth")) {
					return 1000;
				} else if(name.equals("getCurrentDescriptor")) {
					return descriptor;
				} else if(m.getReturnType() == boolean.class) {
					return !java.util.Arrays.asList("isBadExit", "isHibernating", "isMiddleOnly", "isDirectoryAuthority").contains(name);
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
		return type.cast(Proxy.newProxyInstance(ExitBuildBackoffTest.class.getClassLoader(), new Class<?>[] { type }, handler));
	}
}
