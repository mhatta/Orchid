package com.subgraph.orchid.transport.obfs4;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.Charset;
import java.util.HashMap;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import com.subgraph.orchid.transport.TransportException;

/*
 * Orchid's obfs4 against obfs4proxy as the server, in each iat-mode: what
 * goes through comes back from an echo server behind it.  Skipped where
 * obfs4proxy is not installed (Debian and Ubuntu: apt install obfs4proxy;
 * lyrebird, linked as obfs4proxy, works as well).
 */
public class Obfs4ProxyInteropTest {
	private static final Charset ASCII = Charset.forName("US-ASCII");

	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	private ServerSocket echo;
	private Process proxy;
	/* What obfs4proxy printed after it started, and the thread that reads it */
	private StringBuffer proxyOutput;
	private Thread proxyReader;

	private static String obfs4proxy() {
		for(String dir: System.getenv("PATH").split(File.pathSeparator)) {
			final File f = new File(dir, "obfs4proxy");
			if(f.canExecute()) {
				return f.getPath();
			}
		}
		return null;
	}

	@Before
	public void startEcho() throws IOException {
		echo = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
		final Thread t = new Thread(new Runnable() {
			public void run() {
				while(!echo.isClosed()) {
					try {
						final Socket s = echo.accept();
						final Thread c = new Thread(new Runnable() {
							public void run() {
								try {
									final byte[] b = new byte[8192];
									int n;
									while((n = s.getInputStream().read(b)) > 0) {
										s.getOutputStream().write(b, 0, n);
									}
								} catch(IOException e) {
									// done
								} finally {
									try { s.close(); } catch(IOException e) { }
								}
							}
						});
						c.setDaemon(true);
						c.start();
					} catch(IOException e) {
						return;
					}
				}
			}
		});
		t.setDaemon(true);
		t.start();
	}

	@After
	public void stop() throws IOException {
		if(proxy != null) {
			proxy.destroy();
		}
		echo.close();
	}

	/* obfs4proxy as a managed server: its port and the cert of its bridge line */
	private String[] startServer(int iatMode) throws Exception {
		final String binary = obfs4proxy();
		Assume.assumeTrue("obfs4proxy is not installed", binary != null);
		final int port = freePort();
		final File state = tmp.newFolder();
		final ProcessBuilder pb = new ProcessBuilder(binary);
		final Map<String, String> env = pb.environment();
		env.put("TOR_PT_MANAGED_TRANSPORT_VER", "1");
		env.put("TOR_PT_STATE_LOCATION", state.getPath());
		env.put("TOR_PT_SERVER_TRANSPORTS", "obfs4");
		env.put("TOR_PT_SERVER_BINDADDR", "obfs4-127.0.0.1:"+ port);
		env.put("TOR_PT_ORPORT", "127.0.0.1:"+ echo.getLocalPort());
		env.put("TOR_PT_SERVER_TRANSPORT_OPTIONS", "obfs4:iat-mode="+ iatMode);
		pb.redirectErrorStream(true);
		proxy = pb.start();
		final BufferedReader out = new BufferedReader(new InputStreamReader(proxy.getInputStream(), ASCII));
		final Pattern smethod = Pattern.compile("SMETHOD obfs4 \\S+ ARGS:cert=([^,]+),iat-mode=(\\d)");
		String line;
		while((line = out.readLine()) != null) {
			final Matcher m = smethod.matcher(line);
			if(m.find()) {
				readOutput(out);
				return new String[] { Integer.toString(port), m.group(1) };
			}
			if(line.startsWith("SMETHODS DONE") || line.contains("ERROR")) {
				break;
			}
		}
		fail("obfs4proxy did not start: "+ line);
		return null;
	}

	private void readOutput(final BufferedReader out) {
		final StringBuffer sb = new StringBuffer();
		proxyOutput = sb;
		proxyReader = new Thread(new Runnable() {
			public void run() {
				try {
					String line;
					while((line = out.readLine()) != null) {
						sb.append(line).append('\n');
					}
				} catch(IOException e) {
					// stopped
				}
			}
		});
		proxyReader.setDaemon(true);
		proxyReader.start();
	}

	/*
	 * Whether obfs4proxy crashed on a bug of its own: in iat-mode 2 its
	 * Write() panics when the length it draws for a segment is 0.  Which
	 * lengths it can draw depends on a seed that each new state directory
	 * gets, so that the test failed about once in 70 runs.
	 */
	private boolean proxyDrewLengthZero() throws InterruptedException {
		if(!proxy.waitFor(5, TimeUnit.SECONDS)) {
			return false;
		}
		proxyReader.join(5000);
		return proxyOutput.toString().contains("BUG: Write(), iat length was 0");
	}

	private void roundTrip(int iatMode) throws Exception {
		for(int attempt = 1; ; attempt++) {
			try {
				roundTripOnce(iatMode);
				return;
			} catch(IOException e) {
				if(attempt == 5 || !proxyDrewLengthZero()) {
					throw e;
				}
				// Again, with a server of another seed
			}
		}
	}

	private void roundTripOnce(int iatMode) throws Exception {
		final String[] server = startServer(iatMode);
		final Map<String, String> args = new HashMap<String, String>();
		args.put("cert", server[1]);
		args.put("iat-mode", Integer.toString(iatMode));
		final Socket s = new Obfs4Transport().connect(new InetSocketAddress("127.0.0.1", Integer.parseInt(server[0])), args, 20000);
		try {
			s.setSoTimeout(20000);
			final Random r = new Random(iatMode);
			for(int n: new int[] { 1, 543, 1427, 1428, 20000 }) {
				final byte[] message = new byte[n];
				r.nextBytes(message);
				s.getOutputStream().write(message);
				final byte[] back = new byte[n];
				new DataInputStream(s.getInputStream()).readFully(back);
				assertArrayEquals(message, back);
			}
		} finally {
			s.close();
		}
	}

	@Test(timeout = 60000)
	public void testIatModeNone() throws Exception {
		roundTrip(0);
	}

	@Test(timeout = 60000)
	public void testIatModeEnabled() throws Exception {
		roundTrip(1);
	}

	@Test(timeout = 60000)
	public void testIatModeParanoid() throws Exception {
		roundTrip(2);
	}

	/* Another bridge's cert: the bridge does not answer, and the handshake times out or fails */
	@Test(timeout = 60000)
	public void testWrongCert() throws Exception {
		final String[] server = startServer(0);
		final Map<String, String> args = new HashMap<String, String>();
		final byte[] other = new byte[52];
		new Random(1).nextBytes(other);
		final String cert = new String(com.subgraph.orchid.encoders.Base64.encode(other), ASCII);
		args.put("cert", cert.substring(0, cert.length() - 2));
		args.put("iat-mode", "0");
		final long start = System.nanoTime();
		try {
			new Obfs4Transport().connect(new InetSocketAddress("127.0.0.1", Integer.parseInt(server[0])), args, 3000);
			fail("connected with a wrong cert");
		} catch(java.net.SocketTimeoutException expected) {
		} catch(TransportException expected) {
			assertTrue(!expected.getMessage().contains(cert.substring(0, 10)));
		}
		assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 15000);
	}

	private static int freePort() throws IOException {
		final ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
		try {
			return s.getLocalPort();
		} finally {
			s.close();
		}
	}
}
