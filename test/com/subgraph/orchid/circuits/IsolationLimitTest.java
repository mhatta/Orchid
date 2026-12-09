package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.After;
import org.junit.Test;

import com.subgraph.orchid.ConnectionCache;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.IsolationLimitException;
import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.data.IPv4Address;
import com.subgraph.orchid.directory.downloader.DirectoryDownloaderImpl;

/**
 * The limit of isolation groups is reported with its own exception type, so
 * that applications need not match the text of the message.
 */
public class IsolationLimitTest {
	private CircuitManagerImpl manager;
	private final List<Thread> waiting = new ArrayList<Thread>();

	@SuppressWarnings("unchecked")
	private static <T> T nothing(Class<T> type) {
		return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type },
				(Object proxy, Method method, Object[] args) -> {
					final Class<?> r = method.getReturnType();
					if(r == boolean.class) return false;
					if(r == int.class) return 0;
					if(r == long.class) return 0L;
					if(r == List.class) return Collections.emptyList();
					return null;
				});
	}

	@After
	public void after() throws InterruptedException {
		for(Thread t: waiting) {
			t.interrupt();
		}
		for(Thread t: waiting) {
			t.join(5000);
		}
		if(manager != null) {
			manager.stopBuildingCircuits(true);
		}
	}

	@Test(timeout = 30000)
	public void testLimitIsReportedWithItsOwnType() throws Exception {
		final TorConfigImpl config = new TorConfigImpl();
		config.setUseEntryGuards(false);
		manager = new CircuitManagerImpl(config, new DirectoryDownloaderImpl(config, null),
				nothing(Directory.class), nothing(ConnectionCache.class), null);
		final IPv4Address address = IPv4Address.createFromString("198.51.100.7");

		// The circuit manager is not started, so these streams wait for a
		// circuit, and each holds its isolation group.
		for(int i = 0; i < CircuitManagerImpl.MAX_ISOLATION_GROUPS; i++) {
			final String key = "key-" + i;
			final Thread t = new Thread(() -> {
				try {
					manager.openExitStreamTo(address, 443, key);
				} catch (Exception e) {
					// interrupted at the end of the test
				}
			}, "waiting stream " + i);
			t.setDaemon(true);
			t.start();
			waiting.add(t);
		}
		final long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
		while(manager.getPendingExitStreams().size() < CircuitManagerImpl.MAX_ISOLATION_GROUPS) {
			assertTrue("the waiting streams did not register", System.nanoTime() < until);
			Thread.sleep(20);
		}

		try {
			manager.openExitStreamTo(address, 443, "one-too-many");
			fail("a stream past the limit was accepted");
		} catch (IsolationLimitException e) {
			assertEquals(CircuitManagerImpl.MAX_ISOLATION_GROUPS, e.getLimit());
			assertTrue(e.getMessage(), e.getMessage().startsWith("Too many isolated streams"));
			assertTrue("still an OpenFailedException for older callers", e instanceof OpenFailedException);
		}

		final AtomicReference<IsolationLimitException> refused = new AtomicReference<IsolationLimitException>();
		// A key already in use is not refused by the limit: it waits like the others.
		final Thread same = new Thread(() -> {
			try {
				manager.openExitStreamTo(address, 443, "key-0");
			} catch (IsolationLimitException e) {
				refused.set(e);
			} catch (Exception e) {
				// interrupted at the end of the test
			}
		});
		same.setDaemon(true);
		same.start();
		waiting.add(same);
		while(manager.getPendingExitStreams().size() < CircuitManagerImpl.MAX_ISOLATION_GROUPS + 1) {
			assertTrue("the stream with a key in use did not wait", System.nanoTime() < until);
			assertTrue("a key in use was refused", refused.get() == null);
			Thread.sleep(20);
		}
		assertTrue("a key in use was refused", refused.get() == null);
	}
}
