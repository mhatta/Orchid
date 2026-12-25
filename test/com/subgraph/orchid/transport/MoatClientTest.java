package com.subgraph.orchid.transport;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.Charset;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Moat behind a content delivery network of our own: a TLS server with the
 * certificate of "front.example" that passes requests for the host
 * "reflector.example" to a meek server, which joins them to connections to
 * a TLS server that is bridges.torproject.org.
 */
public class MoatClientTest {
	private final static Charset UTF8 = Charset.forName("UTF-8");
	private final static String FP = "0123456789ABCDEF0123456789ABCDEF01234567";
	private final static String LINE = "webtunnel [2001:db8::1]:443 "+ FP +" url=https://example.com/path ver=0.0.1";
	private final static String SETTINGS = "{\"settings\":[{\"bridges\":{\"type\":\"webtunnel\",\"source\":\"bridgedb\",\"bridge_strings\":[\""
			+ LINE +"\"]}}],\"country\":\"cn\"}";
	private final static String TARGET = "https://reflector.example|front.example";

	private static KeyStore frontKey, moatKey, otherKey;

	private SSLServerSocket front, moat;
	private final Map<String, Socket> sessions = new HashMap<String, Socket>();
	private final List<Socket> accepted = Collections.synchronizedList(new ArrayList<Socket>());
	private final List<String> frontNames = Collections.synchronizedList(new ArrayList<String>());
	private final List<String> outerHeads = Collections.synchronizedList(new ArrayList<String>());
	private final AtomicInteger connections = new AtomicInteger();
	private volatile String innerRequest;
	private volatile boolean chunked, closeEach, silent;
	private volatile int frontStatus = 200;
	private volatile String answer = "HTTP/1.1 200 OK\r\nContent-Length: "+ SETTINGS.length() +"\r\n\r\n"+ SETTINGS;

	private static KeyStore makeKey(String name) throws Exception {
		final File dir = File.createTempFile("moat", "");
		assertTrue(dir.delete() && dir.mkdir());
		final File store = new File(dir, "server.p12");
		final File keytool = new File(new File(System.getProperty("java.home"), "bin"), "keytool");
		Assume.assumeTrue("keytool is needed for the certificates", keytool.canExecute());
		final Process p = new ProcessBuilder(keytool.getPath(), "-genkeypair", "-alias", "server", "-keyalg", "EC",
				"-dname", "CN="+ name, "-ext", "san=dns:"+ name, "-validity", "2",
				"-keystore", store.getPath(), "-storetype", "PKCS12", "-storepass", "changeit", "-keypass", "changeit")
				.redirectErrorStream(true).start();
		while(p.getInputStream().read() >= 0) {
			// what it says; closed instead, keytool can end with SIGPIPE
		}
		assertTrue(p.waitFor(60, TimeUnit.SECONDS));
		assertEquals(0, p.exitValue());
		final KeyStore ks = KeyStore.getInstance("PKCS12");
		final InputStream in = new FileInputStream(store);
		try {
			ks.load(in, "changeit".toCharArray());
		} finally {
			in.close();
		}
		store.delete();
		dir.delete();
		return ks;
	}

	@BeforeClass
	public static void makeKeys() throws Exception {
		frontKey = makeKey("front.example");
		moatKey = makeKey("bridges.torproject.org");
		otherKey = makeKey("other.example");
	}

	private static SSLServerSocket listen(KeyStore key) throws Exception {
		final KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
		kmf.init(key, "changeit".toCharArray());
		final SSLContext context = SSLContext.getInstance("TLS");
		context.init(kmf.getKeyManagers(), null, null);
		return (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0, 10, InetAddress.getLoopbackAddress());
	}

	private interface Handler {
		void serve(SSLSocket s) throws Exception;
	}

	private void serve(final SSLServerSocket server, final Handler handler) {
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					while(true) {
						final SSLSocket s = (SSLSocket) server.accept();
						accepted.add(s);
						final Thread c = new Thread(new Runnable() {
							public void run() {
								try {
									handler.serve(s);
								} catch(Exception e) {
									// the client went away
								}
							}
						});
						c.setDaemon(true);
						c.start();
					}
				} catch(IOException e) {
					// closed
				}
			}
		});
		t.setDaemon(true);
		t.start();
	}

	private static String readHead(InputStream in) throws IOException {
		final StringBuilder sb = new StringBuilder();
		while(sb.indexOf("\r\n\r\n") < 0) {
			final int c = in.read();
			if(c < 0) {
				throw new IOException("closed");
			}
			sb.append((char) c);
		}
		return sb.toString();
	}

	private static String header(String head, String name) {
		for(String l: head.split("\r\n")) {
			if(l.toLowerCase().startsWith(name +": ")) {
				return l.substring(name.length() + 2);
			}
		}
		return null;
	}

	private static byte[] readBody(InputStream in, String head) throws IOException {
		final byte[] body = new byte[Integer.parseInt(header(head, "content-length"))];
		new DataInputStream(in).readFully(body);
		return body;
	}

	@Before
	public void before() throws Exception {
		startMoat(moatKey);
		front = listen(frontKey);
		serve(front, new Handler() {
			public void serve(SSLSocket s) throws Exception {
				connections.incrementAndGet();
				s.startHandshake();
				frontNames.add(((SNIHostName) ((ExtendedSSLSession) s.getSession()).getRequestedServerNames().get(0)).getAsciiName());
				final InputStream in = new BufferedInputStream(s.getInputStream());
				while(true) {
					final String head = readHead(in);
					outerHeads.add(head);
					final byte[] body = readBody(in, head);
					if(silent) {
						Thread.sleep(60000);
					}
					final byte[] back = (frontStatus == 200 && "reflector.example".equals(header(head, "host")))
							? meek(header(head, "x-session-id"), body) : new byte[0];
					final ByteArrayOutputStream reply = new ByteArrayOutputStream();
					reply.write(("HTTP/1.1 "+ frontStatus +" X\r\n"+ (closeEach ? "Connection: close\r\n" : "")
							+ (chunked ? "Transfer-Encoding: chunked\r\n\r\n" : "Content-Length: "+ back.length +"\r\n\r\n")).getBytes(UTF8));
					if(chunked) {
						if(back.length > 0) {
							reply.write((Integer.toHexString(back.length) +";x=y\r\n").getBytes(UTF8));
							reply.write(back);
							reply.write("\r\n".getBytes(UTF8));
						}
						reply.write("0\r\n\r\n".getBytes(UTF8));
					} else {
						reply.write(back);
					}
					s.getOutputStream().write(reply.toByteArray());
					s.getOutputStream().flush();
					if(closeEach) {
						s.close();
						return;
					}
				}
			}
		});
	}

	private void startMoat(KeyStore key) throws Exception {
		if(moat != null) {
			moat.close();
		}
		moat = listen(key);
		serve(moat, new Handler() {
			public void serve(SSLSocket s) throws Exception {
				final InputStream in = new BufferedInputStream(s.getInputStream());
				final String head = readHead(in);
				innerRequest = head + new String(readBody(in, head), UTF8);
				s.getOutputStream().write(answer.getBytes(UTF8));
				s.getOutputStream().flush();
			}
		});
	}

	/* The bytes of a request to the session's connection, and those that have come from it */
	private byte[] meek(String session, byte[] body) throws IOException {
		Socket s;
		synchronized(sessions) {
			s = sessions.get(session);
			if(s == null) {
				s = new Socket(moat.getInetAddress(), moat.getLocalPort());
				s.setSoTimeout(30);
				sessions.put(session, s);
			}
		}
		final OutputStream out = s.getOutputStream();
		out.write(body);
		out.flush();
		final byte[] buffer = new byte[MeekSocket.MAX_PAYLOAD];
		try {
			final int n = s.getInputStream().read(buffer);
			return (n < 0) ? new byte[0] : Arrays.copyOf(buffer, n);
		} catch(SocketTimeoutException e) {
			return new byte[0];
		}
	}

	@After
	public void after() throws IOException {
		front.close();
		moat.close();
		for(Socket s: new ArrayList<Socket>(accepted)) {
			s.close();
		}
		for(Socket s: sessions.values()) {
			s.close();
		}
	}

	private static X509TrustManager trust() throws Exception {
		final KeyStore ks = KeyStore.getInstance("PKCS12");
		ks.load(null, null);
		int i = 0;
		for(KeyStore k: new KeyStore[] { frontKey, moatKey, otherKey }) {
			ks.setCertificateEntry("ca"+ i++, k.getCertificate("server"));
		}
		final TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
		tmf.init(ks);
		return (X509TrustManager) tmf.getTrustManagers()[0];
	}

	private MoatClient client(String target) throws Exception {
		final MoatClient c = new MoatClient(Collections.singletonList(MoatFront.parse(target)), trust(), new HostResolver() {
			public InetAddress[] resolve(String host) throws IOException {
				if(host.equals("missing.example")) {
					throw new java.net.UnknownHostException(host);
				}
				return new InetAddress[] { InetAddress.getLoopbackAddress() };
			}
		});
		c.setFrontPortForTests(front.getLocalPort());
		return c;
	}

	private static void failsWith(MoatException.Reason reason, MoatClient client) {
		try {
			client.requestSettings("cn");
			fail("no exception");
		} catch(MoatException e) {
			assertEquals(e.toString(), reason, e.getReason());
			assertFalse(e.getMessage(), e.getMessage().contains("example"));
		}
	}

	private void settingsArrive() throws Exception {
		final MoatSettings s = client(TARGET).requestSettings("CN");
		assertEquals("cn", s.getCountry());
		assertEquals(Collections.singletonList(LINE), s.getBridgeLines());
		assertEquals("webtunnel", s.getSettings().get(0).getTransport());
		assertEquals("bridgedb", s.getSettings().get(0).getSource());
		assertFalse(s.toString(), s.toString().contains("example"));
	}

	@Test(timeout = 60000)
	public void testSettings() throws Exception {
		settingsArrive();
		assertTrue(innerRequest, innerRequest.startsWith("POST /moat/circumvention/settings HTTP/1.1\r\nHost: bridges.torproject.org\r\n"));
		assertTrue(innerRequest, innerRequest.contains("\r\nContent-Type: application/vnd.api+json\r\n"));
		assertTrue(innerRequest, innerRequest.endsWith("\r\n\r\n{\"country\":\"cn\",\"transports\":[\"obfs4\",\"webtunnel\"]}"));
		// Who watches the network sees the front's name, and the reflector's is in the requests
		assertEquals(Collections.singletonList("front.example"), frontNames);
		for(String head: outerHeads) {
			assertTrue(head, head.startsWith("POST / HTTP/1.1\r\nHost: reflector.example\r\nX-Session-Id: "));
		}
		assertEquals("one connection for all requests", 1, connections.get());
	}

	@Test(timeout = 60000)
	public void testChunkedReplies() throws Exception {
		chunked = true;
		settingsArrive();
	}

	@Test(timeout = 60000)
	public void testAFrontThatClosesAfterEachReply() throws Exception {
		closeEach = true;
		settingsArrive();
		assertTrue(connections.get() > 1);
	}

	@Test(timeout = 60000)
	public void testALongAnswer() throws Exception {
		final StringBuilder lines = new StringBuilder();
		for(int i = 0; i < 900; i++) {
			lines.append((i == 0) ? "" : ",").append("\"obfs4 192.0.2.1:"+ (1000 + i) +" "+ FP +" cert=")
					.append(new String(new char[93]).replace('\0', 'A')).append("A iat-mode=0\"");
		}
		final String json = "{\"country\":\"ru\",\"settings\":[{\"bridges\":{\"type\":\"obfs4\",\"source\":\"bridgedb\",\"bridge_strings\":["+ lines +"]}}]}";
		assertTrue(json.length() > 2 * MeekSocket.MAX_PAYLOAD);
		answer = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"+ Integer.toHexString(json.length()) +"\r\n"+ json +"\r\n0\r\n\r\n";
		final MoatSettings s = client(TARGET).requestSettings(null);
		assertTrue(innerRequest, innerRequest.endsWith("{\"transports\":[\"obfs4\",\"webtunnel\"]}"));
		assertEquals("ru", s.getCountry());
		assertEquals(1, s.getSettings().size());
	}

	@Test(timeout = 60000)
	public void testTheNextFrontIsTried() throws Exception {
		// The first has no address, the second another certificate
		final MoatSettings s = client("https://reflector.example|missing.example+wrong.example+front.example").requestSettings("cn");
		assertEquals(1, s.getBridgeLines().size());
		assertEquals("front.example", frontNames.get(frontNames.size() - 1));
	}

	@Test(timeout = 60000)
	public void testNoFrontWorks() throws Exception {
		failsWith(MoatException.Reason.UNREACHABLE, client("https://reflector.example|missing.example+wrong.example"));
		// The delivery network refuses fronting
		frontStatus = 421;
		failsWith(MoatException.Reason.UNREACHABLE, client(TARGET));
	}

	/* The delivery network answers in Moat's place */
	@Test(timeout = 60000)
	public void testMoatMustProveItsName() throws Exception {
		startMoat(otherKey);
		failsWith(MoatException.Reason.UNREACHABLE, client(TARGET));
		assertNull(innerRequest);
	}

	@Test(timeout = 60000)
	public void testErrorsOfMoat() throws Exception {
		answer = "HTTP/1.1 200 OK\r\n\r\n{\"errors\":[{\"code\":404,\"detail\":\"No provided transport is available for this country\"}]}";
		answer = answer.replace("\r\n\r\n", "\r\nContent-Length: "+ (answer.length() - answer.indexOf("{")) +"\r\n\r\n");
		failsWith(MoatException.Reason.NO_TRANSPORT, client(TARGET));
		answer = answer.replace("404", "406");
		failsWith(MoatException.Reason.UNKNOWN_COUNTRY, client(TARGET));
		answer = "HTTP/1.1 500 X\r\nContent-Length: 4\r\n\r\nOops";
		failsWith(MoatException.Reason.SERVER, client(TARGET));
	}

	@Test(timeout = 60000)
	public void testTimeout() throws Exception {
		silent = true;
		final MoatClient c = client(TARGET);
		c.setTimeout(1500);
		final long start = System.currentTimeMillis();
		failsWith(MoatException.Reason.TIMEOUT, c);
		assertTrue(System.currentTimeMillis() - start < 10000);
	}

	@Test(timeout = 60000)
	public void testCancel() throws Exception {
		silent = true;
		final MoatClient c = client(TARGET);
		final Thread t = new Thread(new Runnable() {
			public void run() {
				while(outerHeads.isEmpty()) {
					Thread.yield();
				}
				c.cancel();
			}
		});
		t.start();
		failsWith(MoatException.Reason.CANCELLED, c);
		// The next request is not concerned
		silent = false;
		assertEquals(1, c.requestSettings("cn").getBridgeLines().size());
	}

	/* ---- the answers ---- */

	private static MoatSettings settings(String json, String... transports) throws Exception {
		return MoatClient.parseSettings(Json.parse(json), (transports.length == 0) ? MoatClient.DEFAULT_TRANSPORTS : Arrays.asList(transports));
	}

	private static String setting(String type, String... lines) {
		final StringBuilder sb = new StringBuilder("{\"bridges\":{\"type\":\""+ type +"\",\"source\":\"bridgedb\",\"bridge_strings\":[");
		for(int i = 0; i < lines.length; i++) {
			sb.append((i == 0) ? "\"" : ",\"").append(lines[i]).append('"');
		}
		return sb.append("]}}").toString();
	}

	@Test
	public void testLinesThatCannotBeUsedAreLeftOut() throws Exception {
		final MoatSettings s = settings("{\"settings\":["+ setting("webtunnel",
				LINE,
				LINE,
				"webtunnel [2001:db8::1]:443 "+ FP +" url=",
				"webtunnel [2001:db8::1]:443 "+ FP +" url=http://example.com/",
				"webtunnel [2001:db8::1]:443 url=https://example.com/no-fingerprint",
				LINE +"\\nUseBridges 0",
				LINE +"\\u0000",
				LINE +"\\u00e9",
				"obfs4 192.0.2.1:443 "+ FP,
				"192.0.2.1:443 "+ FP,
				"",
				"nonsense") +"]}");
		assertEquals(Collections.singletonList(LINE), s.getBridgeLines());
	}

	@Test
	public void testOnlyTransportsAskedFor() throws Exception {
		final String snowflake = "snowflake 192.0.2.3:80 "+ FP +" url=https://example.net/";
		final String json = "{\"country\":\"ir\",\"settings\":["+ setting("snowflake", snowflake) +","+ setting("webtunnel", LINE) +"]}";
		assertEquals(Collections.singletonList(LINE), settings(json).getBridgeLines());
		assertEquals(Arrays.asList(snowflake, LINE), settings(json, "webtunnel", "snowflake").getBridgeLines());
	}

	@Test
	public void testNoBridgesNeeded() throws Exception {
		for(String json: new String[] { "{\"settings\":null,\"country\":\"de\"}", "{\"country\":\"de\"}", "{\"settings\":[],\"country\":\"de\"}" }) {
			final MoatSettings s = settings(json);
			assertEquals("de", s.getCountry());
			assertTrue(s.getSettings().isEmpty());
			assertTrue(s.getBridgeLines().isEmpty());
		}
	}

	@Test
	public void testBuiltinWithoutLines() throws Exception {
		final MoatSettings s = settings("{\"settings\":[{\"bridges\":{\"type\":\"obfs4\",\"source\":\"builtin\"}}]}");
		assertEquals("builtin", s.getSettings().get(0).getSource());
		assertTrue(s.getBridgeLines().isEmpty());
		final MoatSettings b = MoatClient.parseBuiltin(Json.parse("{\"webtunnel\":[\""+ LINE +"\"],\"snowflake\":[\"x\"],\"obfs4\":null}"), MoatClient.DEFAULT_TRANSPORTS);
		assertEquals(Collections.singletonList(LINE), b.getBridgeLines());
	}

	@Test
	public void testAnswersOfAnotherForm() throws Exception {
		for(String json: new String[] { "[]", "null", "{}", "\"x\"", "{\"settings\":1}", "{\"settings\":[1]}", "{\"settings\":[{}]}",
				"{\"settings\":[{\"bridges\":{}}]}", "{\"settings\":[{\"bridges\":{\"type\":1}}]}" }) {
			try {
				settings(json);
				fail(json);
			} catch(MoatException e) {
				assertEquals(MoatException.Reason.SERVER, e.getReason());
			}
		}
	}

	@Test
	public void testRequestsThatMakeNoSense() throws Exception {
		for(String country: new String[] { "", "c", "chn", "c\"", "\u4e2d\u56fd" }) {
			try {
				MoatClient.requestBody(country, MoatClient.DEFAULT_TRANSPORTS);
				fail(country);
			} catch(IllegalArgumentException e) {
				// refused
			}
		}
		for(List<String> t: Arrays.asList(Collections.<String>emptyList(), Arrays.asList("ob\"fs4"))) {
			try {
				MoatClient.requestBody("cn", t);
				fail(t.toString());
			} catch(IllegalArgumentException e) {
				// refused
			}
		}
	}

	@Test
	public void testFronts() {
		final MoatFront f = MoatFront.parse("https://1.rsc.example.org|a.example+www.b.example");
		assertEquals("1.rsc.example.org", f.getReflectorHost());
		assertEquals("/", f.getReflectorPath());
		assertEquals(Arrays.asList("a.example", "www.b.example"), f.getFronts());
		assertFalse(MoatClient.DEFAULT_FRONTS.isEmpty());
		for(String bad: new String[] { "", "https://a.example", "https://a.example|", "http://a.example|b.example", "https://a.example|b.example+",
				"https://a.example|b\r\nX: y", "https://a.example/\u00e9|b.example", "https://a.example:8443|b.example", "|b.example", "https://a.example/?q|b.example" }) {
			try {
				MoatFront.parse(bad);
				fail(bad);
			} catch(IllegalArgumentException e) {
				// refused
			}
		}
	}

	/* The seeds of the fuzz target are what they are meant to be */
	@Test
	public void testFuzzSeeds() throws Exception {
		final File dir = new File("test/fuzz/corpus/moat-answer");
		final Object json = MoatClient.parseAnswer(HttpReply.read(new FileInputStream(new File(dir, "seed-settings")), 4096));
		assertEquals(1, MoatClient.parseSettings(json, MoatClient.DEFAULT_TRANSPORTS).getBridgeLines().size());
		try {
			MoatClient.parseAnswer(HttpReply.read(new FileInputStream(new File(dir, "seed-error")), 4096));
			fail();
		} catch(MoatException e) {
			assertEquals(MoatException.Reason.NO_TRANSPORT, e.getReason());
		}
	}

	/* A front whose answers never end, a byte at a time, does not outlast the timeout */
	@Test(timeout = 60000)
	public void testAFrontThatTrickles() throws Exception {
		final java.net.ServerSocket trickle = new java.net.ServerSocket(0, 5, InetAddress.getLoopbackAddress());
		try {
			com.subgraph.orchid.connections.TrickleServer.start(trickle);
			final MoatClient client = client(TARGET);
			client.setFrontPortForTests(trickle.getLocalPort());
			client.setTimeout(1000);
			final long start = System.nanoTime();
			failsWith(MoatException.Reason.TIMEOUT, client);
			assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 5000);
		} finally {
			trickle.close();
		}
	}

	@Test
	public void testFrontsThatNoServerCanBe() {
		for(String host: new String[] { "a..b", "a.-b", "a-.b", "a."+ new String(new char[64]).replace('\0', 'x') }) {
			try {
				MoatFront.parse("https://reflector.example|"+ host);
				fail(host);
			} catch(IllegalArgumentException expected) {
			}
		}
	}
}
