package com.subgraph.orchid.circuits.guards;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Test;

import com.subgraph.orchid.DirectoryDownloader;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.directory.downloader.DirectoryRequestFailedException;

/*
 * No bridge can be reached (3.3.0): chooseRandomBridge() waits for the
 * next attempt, with a delay that doubles, rather than returning null at
 * once.  3.2.0 returned null at once and never asked the bridges again, so
 * the circuit builders spun, writing a warning each time.
 */
public class BridgesRetryTest {

	@Test(timeout = 30000)
	public void testUnreachableBridgesAreRetriedWithoutSpinning() throws Exception {
		final AtomicInteger downloads = new AtomicInteger();
		final DirectoryDownloader downloader = (DirectoryDownloader) Proxy.newProxyInstance(
				DirectoryDownloader.class.getClassLoader(), new Class<?>[] { DirectoryDownloader.class },
				new InvocationHandler() {
					public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
						if(method.getName().equals("downloadBridgeDescriptor")) {
							downloads.incrementAndGet();
							throw new DirectoryRequestFailedException("unreachable");
						}
						return null;
					}
				});
		final TorConfigImpl config = new TorConfigImpl();
		config.setUseBridges(true);
		config.addBridge("192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567");
		final Bridges bridges = new Bridges(config, downloader);
		bridges.setFirstRetryDelay(200);

		final long start = System.currentTimeMillis();
		int nulls = 0;
		for(int i = 0; i < 3; i++) {
			assertNull(bridges.chooseRandomBridge(Collections.<Router>emptySet()));
			nulls++;
		}
		final long elapsed = System.currentTimeMillis() - start;
		// The first round, then one more per call: 200 + 400 + 800 ms of waiting
		assertEquals(4, downloads.get());
		assertEquals(3, nulls);
		assertTrue("returned too soon: "+ elapsed +" ms", elapsed >= 1400);
	}

	/* A line that cannot be used (a transport nobody registered) does not spin either */
	@Test(timeout = 30000)
	public void testUnusableLinesDoNotSpin() throws Exception {
		final TorConfigImpl config = new TorConfigImpl();
		config.setUseBridges(true);
		config.addBridge("nosuchtransport 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567");
		final Bridges bridges = new Bridges(config, (DirectoryDownloader) Proxy.newProxyInstance(
				DirectoryDownloader.class.getClassLoader(), new Class<?>[] { DirectoryDownloader.class },
				new InvocationHandler() {
					public Object invoke(Object proxy, Method method, Object[] args) {
						return null;
					}
				}));
		bridges.setFirstRetryDelay(100);
		final long start = System.currentTimeMillis();
		assertNull(bridges.chooseRandomBridge(Collections.<Router>emptySet()));
		assertNull(bridges.chooseRandomBridge(Collections.<Router>emptySet()));
		assertTrue(System.currentTimeMillis() - start >= 300);
	}
}
