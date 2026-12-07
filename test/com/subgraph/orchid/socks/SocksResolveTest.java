package com.subgraph.orchid.socks;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Arrays;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import com.subgraph.orchid.CircuitManager;
import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.ResolveResult;
import com.subgraph.orchid.config.TorConfigImpl;

/* 3.2.0: Tor's SOCKS RESOLVE command (0xF0), answered through RELAY_RESOLVE. */
public class SocksResolveTest {
	private static final byte[] V4 = { (byte) 192, 0, 2, 7 };
	private static final byte[] V6 = { 0x20, 0x01, 0x0d, (byte) 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 };

	private SocksPortListenerImpl listener;
	private int port;
	private volatile InetAddress[] answer;

	@Before
	public void before() throws IOException {
		final CircuitManager circuitManager = (CircuitManager) Proxy.newProxyInstance(
				CircuitManager.class.getClassLoader(), new Class<?>[] { CircuitManager.class },
				new InvocationHandler() {
					public Object invoke(Object proxy, Method m, Object[] args) throws Throwable {
						if(m.getName().equals("resolve")) {
							if(answer == null) {
								throw new OpenFailedException("The host name does not exist");
							}
							return new ResolveResult((String) args[0], Arrays.asList(answer), 60);
						}
						return null;
					}
				});
		listener = new SocksPortListenerImpl(new TorConfigImpl(), circuitManager);
		final ServerSocket s = new ServerSocket(0);
		port = s.getLocalPort();
		s.close();
		listener.addListeningPort(port);
	}

	@After
	public void after() {
		listener.stop();
	}

	private byte[] exchange(byte[] request, int replyLength) throws IOException {
		final Socket s = new Socket();
		try {
			s.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 2000);
			s.setSoTimeout(5000);
			final OutputStream out = s.getOutputStream();
			out.write(request);
			out.flush();
			final InputStream in = s.getInputStream();
			final byte[] b = new byte[replyLength];
			int off = 0;
			while(off < replyLength) {
				final int r = in.read(b, off, replyLength - off);
				if(r < 0) {
					break;
				}
				off += r;
			}
			return Arrays.copyOf(b, off);
		} finally {
			s.close();
		}
	}

	private static byte[] socks5Resolve(String host) {
		final ByteArrayOutputStream b = new ByteArrayOutputStream();
		b.write(5); b.write(1); b.write(0);			// greeting: no authentication
		b.write(5); b.write(0xF0); b.write(0); b.write(3);
		b.write(host.length());
		for(char c: host.toCharArray()) {
			b.write(c);
		}
		b.write(0); b.write(0);
		return b.toByteArray();
	}

	private static byte[] socks4aResolve(String host) {
		final ByteArrayOutputStream b = new ByteArrayOutputStream();
		b.write(4); b.write(0xF0); b.write(0); b.write(0);
		b.write(0); b.write(0); b.write(0); b.write(1);
		b.write(0);									// empty user id
		for(char c: host.toCharArray()) {
			b.write(c);
		}
		b.write(0);
		return b.toByteArray();
	}

	@Test(timeout = 20000)
	public void socks5AnswersTheIPv4AddressFirst() throws Exception {
		answer = new InetAddress[] { InetAddress.getByAddress("x", V6), InetAddress.getByAddress("x", V4) };
		final byte[] reply = exchange(socks5Resolve("www.example.com"), 2 + 10);
		assertEquals(0, reply[2 + 1]);		// succeeded
		assertEquals(1, reply[2 + 3]);		// IPv4
		assertArrayEquals(V4, Arrays.copyOfRange(reply, 2 + 4, 2 + 8));
	}

	@Test(timeout = 20000)
	public void socks5AnswersIPv6WhenThereIsNoIPv4() throws Exception {
		answer = new InetAddress[] { InetAddress.getByAddress("x", V6) };
		final byte[] reply = exchange(socks5Resolve("v6only.example"), 2 + 22);
		assertEquals(0, reply[2 + 1]);
		assertEquals(4, reply[2 + 3]);		// IPv6
		assertArrayEquals(V6, Arrays.copyOfRange(reply, 2 + 4, 2 + 20));
	}

	@Test(timeout = 20000)
	public void socks5NameNotFoundIsHostUnreachable() throws Exception {
		answer = null;
		final byte[] reply = exchange(socks5Resolve("nx.example"), 2 + 10);
		assertEquals(4, reply[2 + 1]);
	}

	@Test(timeout = 20000)
	public void socks4aCarriesIPv4Only() throws Exception {
		answer = new InetAddress[] { InetAddress.getByAddress("x", V4) };
		byte[] reply = exchange(socks4aResolve("www.example.com"), 8);
		assertEquals(0x5a, reply[1] & 0xFF);
		assertArrayEquals(V4, Arrays.copyOfRange(reply, 4, 8));

		answer = new InetAddress[] { InetAddress.getByAddress("x", V6) };
		reply = exchange(socks4aResolve("v6only.example"), 8);
		assertEquals(0x5b, reply[1] & 0xFF);
	}
}
