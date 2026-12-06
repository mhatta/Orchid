package com.subgraph.orchid.connections;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import org.junit.Test;

import com.subgraph.orchid.BridgeConnectionFailure;
import com.subgraph.orchid.BridgeRouter;
import com.subgraph.orchid.ConnectionFailedException;
import com.subgraph.orchid.ConnectionHandshakeException;
import com.subgraph.orchid.ConnectionTimeoutException;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.data.IPv4Address;
import com.subgraph.orchid.misc.TrafficCounter;
import com.subgraph.orchid.transport.HostResolver;
import com.subgraph.orchid.transport.Transport;
import com.subgraph.orchid.transport.TransportException;
import com.subgraph.orchid.transport.WebTunnelTransport;

/* 3.1.1: why a connection to a bridge failed, counted without addresses. */
public class BridgeFailureTest {

	private static BridgeRouter bridge(String transport, Map<String, String> args, int port) {
		final BridgeRouter router = createNiceMock(BridgeRouter.class);
		expect(router.getAddress()).andStubReturn(IPv4Address.createFromString("127.0.0.1"));
		expect(router.getOnionPort()).andStubReturn(port);
		expect(router.getNickname()).andStubReturn("bridge");
		expect(router.getTransportName()).andStubReturn(transport);
		expect(router.getTransportArguments()).andStubReturn(args);
		replay(router);
		return router;
	}

	private static BridgeConnectionFailure failureOf(TorConfigImpl config, BridgeRouter router) throws Exception {
		final ConnectionSocketFactory factory = new ConnectionSocketFactory();
		final ConnectionImpl c = new ConnectionImpl(config, factory.createSocket(), router, null, false, new TrafficCounter(), factory);
		c.setHandshakeTimeout(1000);
		try {
			c.connect();
			fail("connected");
		} catch(ConnectionFailedException expected) {
		} catch(ConnectionTimeoutException expected) {
		} catch(ConnectionHandshakeException expected) {
		}
		return c.getBridgeFailure();
	}

	private static TorConfigImpl withTransport(final IOException failure) {
		final TorConfigImpl config = new TorConfigImpl();
		config.registerTransport(new Transport() {
			public String getName() {
				return "test";
			}
			public Socket connect(InetSocketAddress bridge, Map<String, String> arguments, int timeoutMillis) throws IOException {
				throw failure;
			}
		});
		return config;
	}

	private static int closedPort() throws IOException {
		final ServerSocket s = new ServerSocket(0);
		final int port = s.getLocalPort();
		s.close();
		return port;
	}

	@Test(timeout = 20000)
	public void theTransportSaysWhy() throws Exception {
		final Map<String, String> none = Collections.emptyMap();
		assertEquals(BridgeConnectionFailure.NAME_LOOKUP, failureOf(withTransport(
				new TransportException(BridgeConnectionFailure.NAME_LOOKUP, "no name")), bridge("test", none, 443)));
		assertEquals(BridgeConnectionFailure.CONNECT, failureOf(withTransport(
				new TransportException(BridgeConnectionFailure.CONNECT, "refused")), bridge("test", none, 443)));
		assertEquals(BridgeConnectionFailure.TRANSPORT, failureOf(withTransport(
				new IOException("something else")), bridge("test", none, 443)));
		assertEquals(BridgeConnectionFailure.TIMEOUT, failureOf(withTransport(
				new SocketTimeoutException()), bridge("test", none, 443)));
		assertEquals(BridgeConnectionFailure.TRANSPORT, failureOf(new TorConfigImpl(), bridge("obfs4", none, 443)));
	}

	@Test(timeout = 20000)
	public void aRefusedConnectionToABridge() throws Exception {
		assertEquals(BridgeConnectionFailure.CONNECT,
				failureOf(new TorConfigImpl(), bridge(null, Collections.<String, String>emptyMap(), closedPort())));
	}

	@Test(timeout = 20000)
	public void theLinkHandshakeFails() throws Exception {
		// A TLS server that does not speak the link protocol
		final javax.net.ssl.SSLServerSocket server = ConnectionTimeoutTest.relayLikeTlsServer();
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					final javax.net.ssl.SSLSocket s = (javax.net.ssl.SSLSocket) server.accept();
					s.startHandshake();
					Thread.sleep(5000);
					s.close();
				} catch(Exception e) {
					// closed
				}
			}
		});
		t.setDaemon(true);
		t.start();
		try {
			assertEquals(BridgeConnectionFailure.LINK, failureOf(new TorConfigImpl(),
					bridge(null, Collections.<String, String>emptyMap(), server.getLocalPort())));
		} finally {
			server.close();
		}
	}

	@Test
	public void aRelayThatIsNotABridgeIsNotCounted() {
		assertEquals(BridgeConnectionFailure.CONNECT, ConnectionImpl.classifyFailure(new IOException(), false, false));
		assertEquals(BridgeConnectionFailure.LINK, ConnectionImpl.classifyFailure(new IOException(), true, true));
		assertEquals(BridgeConnectionFailure.TIMEOUT, ConnectionImpl.classifyFailure(new SocketTimeoutException(), true, false));
	}

	@Test
	public void countsUntilASuccess() {
		final BridgeFailureCounter counter = new BridgeFailureCounter();
		counter.failed(BridgeConnectionFailure.NAME_LOOKUP);
		counter.failed(BridgeConnectionFailure.NAME_LOOKUP);
		counter.failed(BridgeConnectionFailure.TIMEOUT);
		final Map<BridgeConnectionFailure, Integer> counts = counter.snapshot();
		assertEquals(Integer.valueOf(2), counts.get(BridgeConnectionFailure.NAME_LOOKUP));
		assertEquals(Integer.valueOf(1), counts.get(BridgeConnectionFailure.TIMEOUT));
		assertNull(counts.get(BridgeConnectionFailure.CONNECT));
		counter.succeeded();
		assertTrue(counter.snapshot().isEmpty());
		assertEquals("a snapshot does not change", 2, counts.size());
	}

	/* WebTunnel: each step fails with its own reason, and no message names the server */

	private static IOException webTunnelFailure(HostResolver resolver, String url) {
		final Map<String, String> args = new HashMap<String, String>();
		args.put("url", url);
		try {
			new WebTunnelTransport(null, resolver).connect(new InetSocketAddress("192.0.2.1", 443), args, 5000).close();
		} catch(IOException e) {
			assertTrue(e.getMessage(), !e.getMessage().contains("secret"));
			return e;
		}
		throw new AssertionError("connected");
	}

	@Test(timeout = 30000)
	public void webTunnelReasons() throws Exception {
		final HostResolver failing = new HostResolver() {
			public java.net.InetAddress[] resolve(String host) throws IOException {
				throw new java.net.UnknownHostException(host);
			}
		};
		final IOException lookup = webTunnelFailure(failing, "https://secret.example/secret-path");
		assertEquals(BridgeConnectionFailure.NAME_LOOKUP, ((TransportException) lookup).getFailure());

		final HostResolver loopback = new HostResolver() {
			public java.net.InetAddress[] resolve(String host) {
				return new java.net.InetAddress[] { java.net.InetAddress.getLoopbackAddress() };
			}
		};
		final IOException refused = webTunnelFailure(loopback, "https://secret.example:"+ closedPort() +"/secret-path");
		assertEquals(BridgeConnectionFailure.CONNECT, ((TransportException) refused).getFailure());

		final IOException line = webTunnelFailure(loopback, "http://secret.example/secret-path");
		assertEquals(BridgeConnectionFailure.TRANSPORT, ((TransportException) line).getFailure());
	}
}
