package com.subgraph.orchid.socks;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.net.Socket;
import java.util.Set;

import org.junit.Test;

import com.subgraph.orchid.CircuitManager;
import com.subgraph.orchid.ProxyStatistics;

public class ProxySessionsTest {

	@Test
	public void testProfilesOfConnectionsAndTheirKeys() {
		final ProxySessions sessions = new ProxySessions();
		final Socket a = new Socket();
		final Socket b = new Socket();
		final Socket c = new Socket();
		sessions.opened(a);
		sessions.opened(b);
		sessions.opened(c);
		sessions.request(a, "browser", "key-a");
		sessions.request(b, "mail", "key-b");
		sessions.request(b, "mail", "key-b2");
		assertEquals(1, sessions.close("browser"));
		assertTrue(a.isClosed());
		assertEquals(3, sessions.openCount());		// until the task ends
		sessions.closed(a);
		assertEquals(1, sessions.close(ProxyStatistics.NO_PROFILE));	// c sent no request
		assertTrue(c.isClosed());
		final Set<String> keys = sessions.takeKeys("mail");
		assertEquals(2, keys.size());
		assertTrue(keys.contains("key-b2"));
		assertTrue(sessions.takeKeys("mail").isEmpty());
		assertEquals(2, sessions.close(null));
	}

	@Test
	public void testKeysAreBounded() {
		final ProxySessions sessions = new ProxySessions();
		final Socket s = new Socket();
		for(int i = 0; i < ProxySessions.MAX_KEYS_PER_PROFILE + 10; i++) {
			sessions.request(s, "p", "k"+ i);
		}
		final Set<String> keys = sessions.takeKeys("p");
		// The older keys are gone, so a new identity must retire every circuit in use
		assertEquals(ProxySessions.MAX_KEYS_PER_PROFILE + 1, keys.size());
		assertTrue(keys.contains("k"+ (ProxySessions.MAX_KEYS_PER_PROFILE + 9)));
		assertTrue(keys.contains(CircuitManager.ALL_ISOLATION_KEYS));
		sessions.request(s, "p", "again");
		assertFalse("until the keys overflow again", sessions.takeKeys("p").contains(CircuitManager.ALL_ISOLATION_KEYS));
		sessions.request(s, null, null);
		assertTrue(sessions.takeKeys(ProxyStatistics.NO_PROFILE).contains(""));
	}

	@Test
	public void testAProfileWhoseKeysCouldNotBeKeptGetsEverythingRetired() {
		final ProxySessions sessions = new ProxySessions();
		final Socket s = new Socket();
		for(int i = 0; i < ProxySessions.MAX_PROFILES; i++) {
			sessions.request(s, "p"+ i, "k");
		}
		sessions.request(s, "one too many", "k");
		assertEquals(java.util.Collections.singleton(CircuitManager.ALL_ISOLATION_KEYS), sessions.takeKeys("one too many"));
	}

	@Test
	public void testAConnectionBelongsToItsProfileOnceItAuthenticated() {
		// The password changed after the client authenticated but before it
		// sent its request: closing the profile must close it.
		final ProxySessions sessions = new ProxySessions();
		final Socket s = new Socket();
		sessions.opened(s);
		sessions.authenticated(s, "browser");
		assertEquals(1, sessions.close("browser"));
		assertTrue(s.isClosed());
	}
}
