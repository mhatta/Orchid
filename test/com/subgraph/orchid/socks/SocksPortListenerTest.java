package com.subgraph.orchid.socks;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Collections;
import java.util.concurrent.TimeUnit;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import com.subgraph.orchid.CircuitManager;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.config.TorConfigImpl;

public class SocksPortListenerTest {
	private TorConfig config;
	private SocksPortListenerImpl listener;
	private int port;

	@Before
	public void before() throws IOException {
		config = new TorConfigImpl();
		final CircuitManager circuitManager = createNiceMock(CircuitManager.class);
		replay(circuitManager);
		listener = new SocksPortListenerImpl(config, circuitManager);
		port = freePort();
	}

	@After
	public void after() {
		listener.stop();
	}

	private static int freePort() throws IOException {
		final ServerSocket s = new ServerSocket(0);
		try {
			return s.getLocalPort();
		} finally {
			s.close();
		}
	}

	private Socket connectLoopback() throws IOException {
		final Socket s = new Socket();
		s.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 2000);
		s.setSoTimeout(5000);
		return s;
	}

	private static byte[] readToEof(InputStream in) throws IOException {
		final ByteArrayOutputStream out = new ByteArrayOutputStream();
		final byte[] buffer = new byte[512];
		int n;
		while((n = in.read(buffer)) != -1) {
			out.write(buffer, 0, n);
		}
		return out.toByteArray();
	}

	private static InetAddress nonLoopbackAddress() throws IOException {
		for(NetworkInterface ni: Collections.list(NetworkInterface.getNetworkInterfaces())) {
			if(!ni.isUp() || ni.isLoopback()) {
				continue;
			}
			for(InetAddress a: Collections.list(ni.getInetAddresses())) {
				if(a instanceof Inet4Address && !a.isLoopbackAddress()) {
					return a;
				}
			}
		}
		return null;
	}

	@Test
	public void testDefaultListenAddressIsLoopback() {
		assertEquals("127.0.0.1", config.getSocksListenAddress());
	}

	@Test
	public void testNotReachableOnOtherInterfaces() throws IOException {
		final InetAddress other = nonLoopbackAddress();
		Assume.assumeTrue("no non-loopback IPv4 address on this machine", other != null);
		listener.addListeningPort(port);
		connectLoopback().close();
		final Socket s = new Socket();
		try {
			s.connect(new InetSocketAddress(other, port), 2000);
			fail("SOCKS port is reachable on "+ other.getHostAddress());
		} catch(IOException expected) {
			// connection refused
		} finally {
			s.close();
		}
	}

	@Test(timeout = 20000)
	public void testHttpRequestGetsAnErrorPage() throws IOException {
		listener.addListeningPort(port);
		final Socket s = connectLoopback();
		try {
			final OutputStream out = s.getOutputStream();
			out.write("GET / HTTP/1.0\r\n\r\n".getBytes("US-ASCII"));
			out.flush();
			final String response = new String(readToEof(s.getInputStream()), "US-ASCII");
			assertTrue(response, response.startsWith("HTTP/1.0 501 "));
		} finally {
			s.close();
		}
	}

	@Test(timeout = 20000)
	public void testOverlongSocks4StringIsRejected() throws IOException {
		listener.addListeningPort(port);
		final Socket s = connectLoopback();
		try {
			final OutputStream out = s.getOutputStream();
			// SOCKS 4, CONNECT, port 80, 0.0.0.1 (SOCKS 4a), then a user id that never ends
			out.write(new byte[] { 4, 1, 0, 80, 0, 0, 0, 1 });
			final byte[] junk = new byte[SocksRequest.MAX_STRING_LENGTH + 100];
			java.util.Arrays.fill(junk, (byte) 'a');
			out.write(junk);
			out.flush();
			final byte[] response = readToEof(s.getInputStream());
			assertEquals(8, response.length);
			assertEquals(0x5b, response[1] & 0xFF);
		} finally {
			s.close();
		}
	}

	@Test(timeout = 20000)
	public void testSilentClientIsDisconnected() throws IOException {
		config.setSocksTimeout(300);
		listener.addListeningPort(port);
		final Socket s = connectLoopback();
		try {
			final long start = System.nanoTime();
			try {
				assertEquals(-1, s.getInputStream().read());
			} catch(SocketTimeoutException e) {
				fail("Orchid did not close a SOCKS connection that sent nothing");
			}
			assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 4000);
		} finally {
			s.close();
		}
	}

	/*
	 * The client's view of a connection refused while paused: reset, or
	 * closed, with nothing read.  The reset may come so soon that the
	 * connect itself fails.
	 */
	private void assertRefused() throws IOException {
		final Socket s = new Socket();
		try {
			s.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 2000);
			s.setSoTimeout(5000);
			final OutputStream out = s.getOutputStream();
			out.write(new byte[] { 5, 1, 0 });
			out.flush();
			assertEquals(-1, s.getInputStream().read());
		} catch(java.net.SocketException expected) {
			assertFalse(expected instanceof java.net.ConnectException);
		} finally {
			s.close();
		}
	}

	@Test(timeout = 20000)
	public void testPausedPortRefusesAndResumes() throws IOException {
		listener.addListeningPort(port);
		assertFalse(listener.isPaused());
		listener.setPaused(true);
		assertTrue(listener.isPaused());
		// The port is still bound: the connection is accepted, then reset
		assertRefused();
		try {
			new ServerSocket(port, 50, InetAddress.getLoopbackAddress()).close();
			fail("another program could take the paused port");
		} catch(IOException expected) {
		}

		listener.setPaused(false);
		final Socket s = connectLoopback();
		try {
			// SOCKS 5 greeting, no authentication: the listener answers again
			s.getOutputStream().write(new byte[] { 5, 1, 0 });
			s.getOutputStream().flush();
			assertEquals(5, s.getInputStream().read());
		} finally {
			s.close();
		}
	}

	@Test(timeout = 20000)
	public void testPausedCallerSocketRefuses() throws IOException {
		final ServerSocket own = new ServerSocket(port, 50, InetAddress.getLoopbackAddress());
		try {
			listener.addListeningSocket(own);
			listener.setPaused(true);
			assertRefused();
			listener.setPaused(false);
			final Socket s = connectLoopback();
			try {
				s.getOutputStream().write(new byte[] { 5, 1, 0 });
				s.getOutputStream().flush();
				assertEquals(5, s.getInputStream().read());
			} finally {
				s.close();
			}
		} finally {
			listener.stop();
			own.close();
		}
	}

	@Test(timeout = 20000)
	public void testCloseConnectionsClosesOpenClients() throws Exception {
		listener.addListeningPort(port);
		final Socket client = connectLoopback();
		client.getOutputStream().write(5);	// SOCKS 5, and nothing more yet
		client.getOutputStream().flush();
		for(int i = 0; i < 200 && listener.openConnectionCount() == 0; i++) {
			Thread.sleep(10);
		}
		assertEquals(1, listener.openConnectionCount());
		assertEquals(0, listener.closeConnections("some profile"));
		assertEquals(1, listener.closeConnections(null));
		try {
			assertEquals(-1, client.getInputStream().read());
		} catch(IOException reset) {
			// closed either way
		}
		for(int i = 0; i < 200 && listener.openConnectionCount() > 0; i++) {
			Thread.sleep(10);
		}
		assertEquals(0, listener.openConnectionCount());
		client.close();
	}

	@Test(timeout = 20000)
	public void testAClientThatAuthenticatedIsClosedWithItsProfile() throws Exception {
		final java.util.Map<String, String> passwords = new java.util.HashMap<String, String>();
		passwords.put("browser", "secret");
		config.setSocksPasswords(passwords);
		listener.addListeningPort(port);
		final Socket client = connectLoopback();
		final java.io.OutputStream out = client.getOutputStream();
		out.write(new byte[] { 5, 1, 2 });		// username/password
		out.flush();
		assertEquals(5, client.getInputStream().read());
		assertEquals(2, client.getInputStream().read());
		final byte[] user = "u".getBytes("US-ASCII");
		final byte[] pass = "secret".getBytes("US-ASCII");
		out.write(1);
		out.write(user.length);
		out.write(user);
		out.write(pass.length);
		out.write(pass);
		out.flush();
		assertEquals(1, client.getInputStream().read());
		assertEquals(0, client.getInputStream().read());	// success; no request sent yet
		assertEquals("the client is the profile's before its request", 1, listener.closeConnections("browser"));
		try {
			assertEquals(-1, client.getInputStream().read());
		} catch(IOException reset) {
			// closed either way
		}
		client.close();
	}
}
