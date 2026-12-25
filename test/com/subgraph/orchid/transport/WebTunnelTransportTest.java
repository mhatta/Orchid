package com.subgraph.orchid.transport;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.Charset;
import java.security.KeyStore;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import org.junit.After;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;

import com.subgraph.orchid.config.TorConfigImpl;

/**
 * WebTunnel against a local HTTPS server with a certificate for
 * "localhost", made with the JDK's keytool.
 */
public class WebTunnelTransportTest {
	private final static Charset ASCII = Charset.forName("US-ASCII");
	private final static char[] PASSWORD = "changeit".toCharArray();
	private static KeyStore keyStore;

	private SSLServerSocket server;
	private final AtomicReference<String> request = new AtomicReference<String>();
	private final AtomicReference<String> serverName = new AtomicReference<String>();
	private final AtomicReference<String> fromClient = new AtomicReference<String>();

	@BeforeClass
	public static void makeCertificate() throws Exception {
		final File dir = File.createTempFile("webtunnel", "");
		assertTrue(dir.delete() && dir.mkdir());
		final File store = new File(dir, "server.p12");
		final File keytool = new File(new File(System.getProperty("java.home"), "bin"), "keytool");
		Assume.assumeTrue("keytool is needed for the certificate", keytool.canExecute());
		final Process p = new ProcessBuilder(keytool.getPath(), "-genkeypair", "-alias", "server", "-keyalg", "EC",
				"-dname", "CN=localhost", "-ext", "san=dns:localhost", "-validity", "2",
				"-keystore", store.getPath(), "-storetype", "PKCS12", "-storepass", "changeit", "-keypass", "changeit")
				.redirectErrorStream(true).start();
		while(p.getInputStream().read() >= 0) {
			// what it says; closed instead, keytool can end with SIGPIPE
		}
		assertTrue(p.waitFor(60, TimeUnit.SECONDS));
		assertEquals(0, p.exitValue());
		keyStore = KeyStore.getInstance("PKCS12");
		final InputStream in = new FileInputStream(store);
		try {
			keyStore.load(in, PASSWORD);
		} finally {
			in.close();
		}
		store.delete();
		dir.delete();
	}

	@After
	public void after() throws IOException {
		if(server != null) {
			server.close();
		}
	}

	private static X509TrustManager trustingTheTestCertificate() throws Exception {
		final KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
		trust.load(null, null);
		trust.setCertificateEntry("server", keyStore.getCertificate("server"));
		final TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
		tmf.init(trust);
		for(TrustManager tm: tmf.getTrustManagers()) {
			if(tm instanceof X509TrustManager) {
				return (X509TrustManager) tm;
			}
		}
		throw new IllegalStateException();
	}

	/* An HTTPS server that reads one request and answers with <code>response</code>, then "HELLO", then reads 4 bytes */
	private int serve(final String response) throws Exception {
		final KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
		kmf.init(keyStore, PASSWORD);
		final SSLContext context = SSLContext.getInstance("TLS");
		context.init(kmf.getKeyManagers(), null, null);
		server = (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0, 5, InetAddress.getLoopbackAddress());
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					final SSLSocket s = (SSLSocket) server.accept();
					try {
						s.startHandshake();
						final List<SNIServerName> names = ((ExtendedSSLSession) s.getSession()).getRequestedServerNames();
						serverName.set(names.isEmpty() ? null : ((SNIHostName) names.get(0)).getAsciiName());
						request.set(WebTunnelTransport.readResponseHeader(s.getInputStream()));
						final OutputStream out = s.getOutputStream();
						out.write(response.getBytes(ASCII));
						out.write("HELLO".getBytes(ASCII));
						out.flush();
						final byte[] four = new byte[4];
						int n = 0;
						while(n < 4) {
							final int r = s.getInputStream().read(four, n, 4 - n);
							if(r < 0) {
								break;
							}
							n += r;
						}
						fromClient.set(new String(four, 0, n, ASCII));
					} finally {
						s.close();
					}
				} catch(IOException e) {
					// the client gave up, or the test ended
				}
			}
		});
		t.setDaemon(true);
		t.start();
		return server.getLocalPort();
	}

	private static Map<String, String> line(String url, int port) {
		final Map<String, String> args = new HashMap<String, String>();
		args.put("url", url);
		args.put("addr", "127.0.0.1:"+ port);
		args.put("ver", "0.0.1");
		return args;
	}

	private final static String UPGRADED = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
	private final static InetSocketAddress PLACEHOLDER = new InetSocketAddress(InetAddress.getLoopbackAddress(), 1);

	private static String readFully(InputStream in, int n) throws IOException {
		final ByteArrayOutputStream out = new ByteArrayOutputStream();
		while(out.size() < n) {
			final int b = in.read();
			if(b < 0) {
				break;
			}
			out.write(b);
		}
		return new String(out.toByteArray(), ASCII);
	}

	@Test(timeout = 30000)
	public void testTheUpgradeIsTheReferenceClientsAndTheBridgeFollows() throws Exception {
		final int port = serve(UPGRADED);
		final Socket s = new WebTunnelTransport(trustingTheTestCertificate())
				.connect(PLACEHOLDER, line("https://localhost/secret-path/x", port), 10000);
		try {
			// Nothing after the response header is lost: it is the bridge's
			assertEquals("HELLO", readFully(s.getInputStream(), 5));
			s.getOutputStream().write("ping".getBytes(ASCII));
			s.getOutputStream().flush();
			for(int i = 0; i < 500 && fromClient.get() == null; i++) {
				Thread.sleep(10);
			}
			assertEquals("ping", fromClient.get());
			assertEquals("GET /secret-path/x HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Go-http-client/1.1\r\n"
					+ "Connection: upgrade\r\nUpgrade: websocket\r\n\r\n", request.get());
			assertEquals("localhost", serverName.get());
			assertEquals(0, s.getSoTimeout());
		} finally {
			s.close();
		}
	}

	@Test(timeout = 30000)
	public void testAServerThatDoesNotUpgradeIsRefusedWithoutNamingTheUrl() throws Exception {
		final int port = serve("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
		try {
			new WebTunnelTransport(trustingTheTestCertificate()).connect(PLACEHOLDER, line("https://localhost/secret-path", port), 10000);
			fail();
		} catch(IOException expected) {
			assertTrue(expected.getMessage(), expected.getMessage().contains("404"));
			assertFalse(expected.getMessage().contains("secret"));
			assertFalse(expected.getMessage().contains("localhost"));
		}
	}

	@Test(timeout = 30000)
	public void testAnUpgradeToSomethingElseIsRefused() throws Exception {
		final int port = serve("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n");
		try {
			new WebTunnelTransport(trustingTheTestCertificate()).connect(PLACEHOLDER, line("https://localhost/p", port), 10000);
			fail();
		} catch(IOException expected) {
			assertTrue(expected.getMessage(), expected.getMessage().contains("not a WebTunnel"));
		}
	}

	@Test(timeout = 30000)
	public void testTheCertificateMustBeForTheServerName() throws Exception {
		final int port = serve(UPGRADED);
		final Map<String, String> args = line("https://localhost/p", port);
		args.put("servername", "example.com");
		try {
			new WebTunnelTransport(trustingTheTestCertificate()).connect(PLACEHOLDER, args, 10000);
			fail();
		} catch(IOException expected) {
			// the handshake or the host name check fails
		}
		assertEquals(null, request.get());
	}

	@Test(timeout = 30000)
	public void testAnUntrustedCertificateIsRefused() throws Exception {
		final int port = serve(UPGRADED);
		try {
			new WebTunnelTransport().connect(PLACEHOLDER, line("https://localhost/p", port), 10000);
			fail();
		} catch(IOException expected) {
			// not signed by the platform's authorities
		}
		assertEquals(null, request.get());
	}

	@Test
	public void testBridgeLinesThatCannotBeUsed() {
		final String[][] bad = {
			{ null },
			{ "http://example.com/p" },		// the path would be in the clear
			{ "ftp://example.com/p" },
			{ "https:///p" },
			{ "https://example.com/p", "addr", "nope" },
			{ "https://example.com/p", "addr", "example.com:0" },
			{ "https://example.com/p", "servername", "bad name" },
			{ "https://example.com/p", "cert", "not base64!" },
			{ "https://example.com/p", "cert", "AAAA" },		// not 32 bytes
		};
		for(String[] b: bad) {
			final Map<String, String> args = new HashMap<String, String>();
			if(b[0] != null) {
				args.put("url", b[0]);
			}
			if(b.length > 1) {
				args.put(b[1], b[2]);
			}
			try {
				WebTunnelTransport.Target.parse(args);
				fail("accepted: "+ args);
			} catch(IOException expected) {
				assertFalse(expected.getMessage().contains("example.com"));
			}
		}
	}

	@Test
	public void testTheRequestFollowsTheUrl() throws IOException {
		final Map<String, String> args = new HashMap<String, String>();
		args.put("url", "https://Example.COM:8443/a%20b/c?q=1");
		final WebTunnelTransport.Target t = WebTunnelTransport.Target.parse(args);
		assertEquals("Example.COM", t.connectHost);
		assertEquals(8443, t.connectPort);
		assertEquals("Example.COM", t.serverName);	// as the reference client sends it
		assertEquals("/a%20b/c", t.requestTarget);
		args.put("url", "https://example.com//double/slash");
		assertEquals("only the first slash goes, as in the reference client", "//double/slash", WebTunnelTransport.Target.parse(args).requestTarget);
		args.put("url", "https://example.com");
		assertEquals("/", WebTunnelTransport.Target.parse(args).requestTarget);
		args.put("addr", "[2001:db8::1]:443");
		final WebTunnelTransport.Target v6 = WebTunnelTransport.Target.parse(args);
		assertEquals("2001:db8::1", v6.connectHost);
		assertEquals(443, v6.connectPort);
	}

	@Test(timeout = 10000)
	public void testAnEndlessResponseHeaderIsCutOff() {
		final InputStream endless = new InputStream() {
			public int read() {
				return 'x';
			}
		};
		try {
			WebTunnelTransport.readResponseHeader(endless);
			fail();
		} catch(IOException expected) {
			assertTrue(expected.getMessage().contains("too long"));
		}
	}

	@Test
	public void testBuiltIn() {
		assertTrue(new TorConfigImpl().getTransport("WebTunnel") instanceof WebTunnelTransport);
	}

	@Test
	public void testOnlyTheReferenceUpgradeResponseIsAccepted() throws IOException {
		WebTunnelTransport.checkUpgradeResponse("HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\n\r\n");
		for(String bad: new String[] {
				"HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n",
				"HTTP/1.1 101\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n",
				"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, upgrade\r\n\r\n",
				"HTTP/1.1 200 OK\r\n\r\n" }) {
			try {
				WebTunnelTransport.checkUpgradeResponse(bad);
				fail("accepted: "+ bad);
			} catch(IOException expected) {
			}
		}
	}

	private static String pinOf(java.security.cert.Certificate certificate) throws Exception {
		final byte[] hash = WebTunnelTransport.PinnedChainTrustManager.chainHash(
				new java.security.cert.X509Certificate[] { (java.security.cert.X509Certificate) certificate });
		return new String(com.subgraph.orchid.encoders.Base64.encode(hash), ASCII);
	}

	@Test(timeout = 30000)
	public void testAPinnedCertificateIsTheOnlyCheck() throws Exception {
		// cert=: no authority signed the server's certificate, and the name may differ, as in the reference client
		final int port = serve(UPGRADED);
		final Map<String, String> args = line("https://localhost/p", port);
		args.put("servername", "example.com");
		args.put("cert", pinOf(keyStore.getCertificate("server")));
		final Socket s = new WebTunnelTransport().connect(PLACEHOLDER, args, 10000);
		try {
			assertEquals("HELLO", readFully(s.getInputStream(), 5));
			assertEquals("example.com", serverName.get());
		} finally {
			s.close();
		}
	}

	@Test(timeout = 30000)
	public void testAnotherCertificateThanThePinnedOneIsRefused() throws Exception {
		final int port = serve(UPGRADED);
		final Map<String, String> args = line("https://localhost/p", port);
		args.put("cert", "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=");
		try {
			new WebTunnelTransport(trustingTheTestCertificate()).connect(PLACEHOLDER, args, 10000);
			fail("the pin decides, even when an authority would accept the certificate");
		} catch(IOException expected) {
		}
		assertEquals(null, request.get());
	}

	@Test(timeout = 30000)
	public void testTheResolverGivenIsAskedForTheServersName() throws Exception {
		final int port = serve(UPGRADED);
		final List<String> asked = new java.util.ArrayList<String>();
		final HostResolver resolver = new HostResolver() {
			public InetAddress[] resolve(String host) {
				synchronized(asked) {
					asked.add(host);
				}
				return new InetAddress[] { InetAddress.getLoopbackAddress() };
			}
		};
		final Map<String, String> args = new HashMap<String, String>();
		args.put("url", "https://localhost:"+ port +"/secret-path");
		final Socket s = new WebTunnelTransport(trustingTheTestCertificate(), resolver).connect(PLACEHOLDER, args, 10000);
		try {
			assertEquals("HELLO", readFully(s.getInputStream(), 5));
		} finally {
			s.close();
		}
		synchronized(asked) {
			assertEquals(java.util.Collections.singletonList("localhost"), asked);
		}
	}

	@Test(timeout = 30000)
	public void testASlowLookupCountsAgainstTheTimeout() throws Exception {
		final HostResolver stuck = new HostResolver() {
			public InetAddress[] resolve(String host) throws IOException {
				try {
					Thread.sleep(20000);
				} catch(InterruptedException e) {
					throw new java.io.InterruptedIOException();
				}
				return new InetAddress[] { InetAddress.getLoopbackAddress() };
			}
		};
		final Map<String, String> args = new HashMap<String, String>();
		args.put("url", "https://secret.example/secret-path");
		final long start = System.currentTimeMillis();
		try {
			new WebTunnelTransport(null, stuck).connect(PLACEHOLDER, args, 500);
			fail();
		} catch(java.net.SocketTimeoutException expected) {
			assertFalse(expected.getMessage().contains("secret"));
		}
		assertTrue(System.currentTimeMillis() - start < 5000);
	}

	@Test(timeout = 30000)
	public void testAFailedLookupDoesNotNameTheServer() {
		final HostResolver failing = new HostResolver() {
			public InetAddress[] resolve(String host) throws IOException {
				throw new java.net.UnknownHostException(host);
			}
		};
		final Map<String, String> args = new HashMap<String, String>();
		args.put("url", "https://secret.example/secret-path");
		try {
			new WebTunnelTransport(null, failing).connect(PLACEHOLDER, args, 5000);
			fail();
		} catch(IOException expected) {
			assertTrue(expected.getMessage(), expected.getMessage().contains("UnknownHostException"));
			assertFalse(expected.getMessage().contains("secret"));
		}
	}

	/*
	 * A server that sends its answer a byte at a time: up to 3.5.0 each byte
	 * gave it the whole time again, and the next bridge had to wait (3.6.0).
	 */
	@Test(timeout = 30000)
	public void testAServerThatTrickles() throws Exception {
		final java.net.ServerSocket server = new java.net.ServerSocket(0, 5, InetAddress.getLoopbackAddress());
		try {
			com.subgraph.orchid.connections.TrickleServer.start(server);
			final Map<String, String> args = new HashMap<String, String>();
			args.put("url", "https://127.0.0.1:"+ server.getLocalPort() +"/secret-path");
			final long start = System.nanoTime();
			try {
				new WebTunnelTransport().connect(PLACEHOLDER, args, 1000);
				fail();
			} catch(java.net.SocketTimeoutException expected) {
				assertTrue(expected.getMessage(), expected.getMessage().startsWith("WebTunnel"));
			}
			assertTrue((System.nanoTime() - start) / 1000000 < 5000);
		} finally {
			server.close();
		}
	}
}
