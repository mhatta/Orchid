package com.subgraph.orchid;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.net.ServerSocket;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import com.subgraph.orchid.data.IPv4Address;

/*
 * close() (3.2.0): every thread of the client ends, those that build
 * circuits, download the directory and serve SOCKS included.  The client
 * uses a bridge on a closed local port, so that it touches no network.
 */
public class TorClientCloseTest {
	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	@Test(timeout = 60000)
	public void testCloseEndsTheThreads() throws Exception {
		final Set<Thread> before = new HashSet<Thread>(Thread.getAllStackTraces().keySet());
		final TorClient client = new TorClient();
		final TorConfig config = client.getConfig();
		config.setDataDirectory(new File(tmp.getRoot(), "orchid"));
		config.setUseBridges(true);
		config.addBridge(IPv4Address.createFromString("127.0.0.1"), closedPort());
		final int socksPort = freePort();
		try {
			client.start();
			client.enableSocksListener(socksPort);
			Thread.sleep(1500);
			assertFalse("threads running", newThreads(before).isEmpty());
		} finally {
			client.close();
		}
		assertTrue(client.awaitTermination(0, TimeUnit.SECONDS));
		// The bridge's download thread and connection readers end on their own, soon.
		List<String> left = newThreads(before);
		for(int i = 0; i < 50 && !left.isEmpty(); i++) {
			Thread.sleep(100);
			left = newThreads(before);
		}
		assertEquals("threads left after close()", new ArrayList<String>(), left);
		try {
			client.start();
			fail("a closed client started");
		} catch(IllegalStateException expected) {
		}
	}

	@Test(timeout = 30000)
	public void testClosingAClientThatNeverStarted() throws Exception {
		final Set<Thread> before = new HashSet<Thread>(Thread.getAllStackTraces().keySet());
		final TorClient client = new TorClient();
		final int socksPort = freePort();
		client.enableSocksListener(socksPort);
		// 3.2.0 returned at once here, and the connection cache's thread
		// (not a daemon) kept the JVM from exiting
		client.close();
		assertTrue(client.awaitTermination(0, TimeUnit.SECONDS));
		List<String> left = newThreads(before);
		for(int i = 0; i < 50 && !left.isEmpty(); i++) {
			Thread.sleep(100);
			left = newThreads(before);
		}
		assertEquals("threads left after close()", new ArrayList<String>(), left);
		// The port is free again
		new ServerSocket(socksPort).close();
		try {
			client.start();
			fail("a closed client started");
		} catch(IllegalStateException expected) {
		}
	}

	/* A client that is made and dropped does not keep the JVM from exiting */
	@Test
	public void testAClientThatIsNeverStartedHasNoUserThreads() throws Exception {
		final Set<Thread> before = new HashSet<Thread>(Thread.getAllStackTraces().keySet());
		final TorClient client = new TorClient();
		try {
			for(Thread t: Thread.getAllStackTraces().keySet()) {
				if(t.isAlive() && !before.contains(t)) {
					assertTrue("not a daemon: "+ t.getName(), t.isDaemon());
				}
			}
		} finally {
			client.close();
		}
	}

	@Test
	public void testStopBeforeStartIsFinal() throws Exception {
		final TorClient client = new TorClient();
		client.stop();
		assertTrue(client.awaitTermination(5, TimeUnit.SECONDS));
		try {
			client.start();
			fail("a stopped client started");
		} catch(IllegalStateException expected) {
		}
	}

	private static List<String> newThreads(Set<Thread> before) {
		final List<String> names = new ArrayList<String>();
		for(Thread t: Thread.getAllStackTraces().keySet()) {
			// Shared by every client, and ending 30 seconds after their last lookup
			if(t.isAlive() && !before.contains(t) && !t.getName().startsWith("Orchid name lookup")) {
				names.add(t.getName());
			}
		}
		return names;
	}

	private static int freePort() throws Exception {
		final ServerSocket s = new ServerSocket(0);
		try {
			return s.getLocalPort();
		} finally {
			s.close();
		}
	}

	private static int closedPort() throws Exception {
		return freePort();
	}
}
