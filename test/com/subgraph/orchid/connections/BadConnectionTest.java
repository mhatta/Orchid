package com.subgraph.orchid.connections;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.easymock.EasyMock.verify;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Field;
import java.util.Map;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.Callable;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import com.subgraph.orchid.Router;
import com.subgraph.orchid.config.TorConfigImpl;

/*
 * ConnectionCache#replaceIfSilent() (3.5.0): a connection on which nothing
 * comes is not used for new circuits.  Those it has stay on it, and it is
 * closed when it has none, or with the cache.
 */
public class BadConnectionTest {
	private ConnectionCacheImpl cache;
	private Map<Router, Future<ConnectionImpl>> active;
	private final Router router = createNiceMock(Router.class);

	@Before
	@SuppressWarnings("unchecked")
	public void before() throws Exception {
		cache = new ConnectionCacheImpl(new TorConfigImpl(), null);
		final Field f = ConnectionCacheImpl.class.getDeclaredField("activeConnections");
		f.setAccessible(true);
		active = (Map<Router, Future<ConnectionImpl>>) f.get(cache);
	}

	@After
	public void after() {
		cache.close();
	}

	private ConnectionImpl connection(int closes) {
		final ConnectionImpl c = createNiceMock(ConnectionImpl.class);
		expect(c.isClosed()).andStubReturn(false);
		expect(c.getRouter()).andStubReturn(router);
		c.closeOnOurOwn();
		org.easymock.EasyMock.expectLastCall().times(closes);
		replay(c);
		return c;
	}

	private void put(final ConnectionImpl c) {
		final FutureTask<ConnectionImpl> f = new FutureTask<ConnectionImpl>(new Callable<ConnectionImpl>() {
			public ConnectionImpl call() {
				return c;
			}
		});
		f.run();
		active.put(router, f);
	}

	@Test
	public void testABadConnectionIsNotUsedAgainAndIsClosedWithTheCache() throws Exception {
		final ConnectionImpl bad = connection(1);
		put(bad);
		assertSame(bad, cache.getConnectionTo(router, false));
		assertTrue(cache.replaceIfSilent(bad, 0));
		assertEquals(0, active.size());

		// Circuits that time out on the old connection later do not touch the new one
		final ConnectionImpl next = connection(1);
		put(next);
		assertTrue(cache.replaceIfSilent(bad, 0));
		assertSame(next, cache.getConnectionTo(router, false));
		cache.close();
		verify(bad, next);
	}

	/* Another circuit's request may go unanswered on a connection that works */
	@Test
	public void testAConnectionThatReceivesIsKept() throws Exception {
		final ConnectionImpl c = createNiceMock(ConnectionImpl.class);
		expect(c.getRouter()).andStubReturn(router);
		expect(c.hasReceivedSince(5)).andStubReturn(true);
		replay(c);
		put(c);
		assertFalse(cache.replaceIfSilent(c, 5));
		assertSame(c, cache.getConnectionTo(router, false));
	}

	/*
	 * The idle check closes it as soon as it has no circuits.  Padding, ours
	 * or the relay's, keeps a connection from being idle: a relay that
	 * never answers could have made connections pile up without end.
	 */
	@Test(timeout = 20000)
	public void testAReplacedConnectionIsClosedWhenItHasNoCircuits() throws Exception {
		final java.util.concurrent.CountDownLatch closed = new java.util.concurrent.CountDownLatch(1);
		final ConnectionImpl c = createNiceMock(ConnectionImpl.class);
		expect(c.getRouter()).andStubReturn(router);
		c.closeIfUnused();
		org.easymock.EasyMock.expectLastCall().andStubAnswer(() -> {
			closed.countDown();
			return null;
		});
		replay(c);
		put(c);
		assertTrue(cache.replaceIfSilent(c, 0));
		assertTrue(closed.await(12, java.util.concurrent.TimeUnit.SECONDS));
	}
}
