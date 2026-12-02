package com.subgraph.orchid.connections;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.Collections;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import org.junit.After;
import org.junit.Test;

import com.subgraph.orchid.BridgeRouter;
import com.subgraph.orchid.ConnectionFailedException;
import com.subgraph.orchid.ConnectionHandshakeException;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.data.IPv4Address;
import com.subgraph.orchid.transport.Transport;

/** A bridge with a pluggable transport is reached through the registered Transport, with TLS over its socket. */
public class TransportTest {
	private SSLServerSocket server;
	private final AtomicReference<SSLSocket> accepted = new AtomicReference<SSLSocket>();

	@After
	public void after() throws IOException {
		if(server != null) {
			server.close();
		}
		if(accepted.get() != null) {
			accepted.get().close();
		}
	}

	private BridgeRouter bridge(String transport, Map<String, String> args) {
		return bridge(transport, args, null);
	}

	private BridgeRouter bridge(String transport, Map<String, String> args, InetAddress lineAddress) {
		final BridgeRouter router = createNiceMock(BridgeRouter.class);
		expect(router.getTransportAddress()).andStubReturn(lineAddress);
		expect(router.getAddress()).andStubReturn(IPv4Address.createFromString("192.0.2.7"));
		expect(router.getOnionPort()).andStubReturn(443);
		expect(router.getNickname()).andStubReturn("bridge");
		expect(router.getTransportName()).andStubReturn(transport);
		expect(router.getTransportArguments()).andStubReturn(args);
		replay(router);
		return router;
	}

	private void serveTls() throws Exception {
		server = ConnectionTimeoutTest.relayLikeTlsServer();
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					final SSLSocket s = (SSLSocket) server.accept();
					accepted.set(s);
					s.startHandshake();
				} catch(IOException e) {
					// closed
				}
			}
		});
		t.setDaemon(true);
		t.start();
	}

	@Test(timeout = 20000)
	public void testTlsRunsOverTheTransportsSocket() throws Exception {
		serveTls();
		final AtomicReference<InetSocketAddress> asked = new AtomicReference<InetSocketAddress>();
		final AtomicReference<Map<String, String>> givenArgs = new AtomicReference<Map<String, String>>();
		final TorConfigImpl config = new TorConfigImpl();
		config.registerTransport(new Transport() {
			public String getName() {
				return "Test";
			}
			public Socket connect(InetSocketAddress bridge, Map<String, String> arguments, int timeoutMillis) throws IOException {
				asked.set(bridge);
				givenArgs.set(arguments);
				// The "transport" reaches the bridge at another address: our TLS server
				final Socket s = new Socket();
				s.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), server.getLocalPort()), timeoutMillis);
				return s;
			}
		});
		final ConnectionSocketFactory factory = new ConnectionSocketFactory();
		final SSLSocket unused = factory.createSocket();
		final ConnectionImpl c = new ConnectionImpl(config, unused, bridge("test", Collections.singletonMap("url", "https://example.com/x")),
				null, false, new com.subgraph.orchid.misc.TrafficCounter(), factory);
		c.setHandshakeTimeout(1000);
		try {
			c.connect();
			fail("the fake relay does not do the link handshake");
		} catch(ConnectionHandshakeException expected) {
			// TLS worked over the transport; then the link handshake timed out
			assertTrue(expected.getMessage(), expected.getMessage().contains("Timed out"));
		}
		assertEquals(new InetSocketAddress(IPv4Address.createFromString("192.0.2.7").toInetAddress(), 443), asked.get());
		assertEquals("https://example.com/x", givenArgs.get().get("url"));
		assertNotNull(accepted.get());
		assertTrue(unused.isClosed());
	}

	@Test(timeout = 20000)
	public void testUnregisteredTransportFails() throws Exception {
		final ConnectionSocketFactory factory = new ConnectionSocketFactory();
		final ConnectionImpl c = new ConnectionImpl(new TorConfigImpl(), factory.createSocket(),
				bridge("webtunnel", Collections.<String, String>emptyMap()), null, false, new com.subgraph.orchid.misc.TrafficCounter(), factory);
		try {
			c.connect();
			fail();
		} catch(ConnectionFailedException expected) {
			assertTrue(expected.getMessage(), expected.getMessage().contains("webtunnel"));
		}
	}

	@Test(timeout = 20000)
	public void testTheTransportIsGivenTheLinesIPv6Address() throws Exception {
		final AtomicReference<InetSocketAddress> asked = new AtomicReference<InetSocketAddress>();
		final TorConfigImpl config = new TorConfigImpl();
		config.registerTransport(new Transport() {
			public String getName() {
				return "test";
			}
			public Socket connect(InetSocketAddress bridge, Map<String, String> arguments, int timeoutMillis) throws IOException {
				asked.set(bridge);
				throw new IOException("not reachable in this test");
			}
		});
		final ConnectionSocketFactory factory = new ConnectionSocketFactory();
		final InetAddress v6 = InetAddress.getByName("2001:db8::7");
		final ConnectionImpl c = new ConnectionImpl(config, factory.createSocket(),
				bridge("test", Collections.<String, String>emptyMap(), v6), null, false, new com.subgraph.orchid.misc.TrafficCounter(), factory);
		try {
			c.connect();
			fail();
		} catch(ConnectionFailedException expected) {
		}
		assertEquals(new InetSocketAddress(v6, 443), asked.get());
	}
}
