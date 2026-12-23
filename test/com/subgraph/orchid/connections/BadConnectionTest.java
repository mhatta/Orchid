package com.subgraph.orchid.connections;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.easymock.EasyMock.verify;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;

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
 * ConnectionCache#markBadForNewCircuits() (3.5.0): a connection whose relay
 * does not answer is not used for new circuits, but those it has stay on it
 * and it is still closed with the cache.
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
		c.closeSocket();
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
		cache.markBadForNewCircuits(bad);
		assertEquals(0, active.size());

		// Circuits that time out on the old connection later do not touch the new one
		final ConnectionImpl next = connection(1);
		put(next);
		cache.markBadForNewCircuits(bad);
		assertSame(next, cache.getConnectionTo(router, false));
		cache.close();
		verify(bad, next);
	}
}
