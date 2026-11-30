package com.subgraph.orchid.socks;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.net.Socket;
import java.util.Set;

import org.junit.Test;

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
		assertEquals(ProxySessions.MAX_KEYS_PER_PROFILE, keys.size());
		assertTrue(keys.contains("k"+ (ProxySessions.MAX_KEYS_PER_PROFILE + 9)));
		sessions.request(s, null, null);
		assertTrue(sessions.takeKeys(ProxyStatistics.NO_PROFILE).contains(""));
	}
}
