package com.subgraph.orchid.integration;

import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;

import com.subgraph.orchid.ApplicationProperties;
import com.subgraph.orchid.CircuitInfo;
import com.subgraph.orchid.ResolveResult;
import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.TorConfig;

/**
 * Runs Orchid against a Tor test network made by chutney (CI: the
 * "chutney" job of .github/workflows/ci.yml; by hand: see
 * doc/CHUTNEY.md).  Not a unit test: it needs the network running.
 *
 * <pre>
 *   gradle chutneyCheck -Pchutney.nodes=/path/to/chutney/net/nodes
 * </pre>
 *
 * It takes the directory authorities from the torrc of a chutney node,
 * bootstraps, and then, through an exit of the test network, reaches an
 * echo server on 127.0.0.1: with TorClient#openExitStreamTo(), through
 * the SOCKS port, and through the HTTP CONNECT port, and asks an exit to
 * resolve a name.  If the network has an onion service (a node with
 * hidden_service/hostname, as in tools/chutney/orchid), it reaches the
 * same echo server through it: chutney's onion services forward port
 * 5858 to 127.0.0.1:4747.  Then close() must leave no thread behind.
 * Last, if the network has an obfs4 bridge (a node with
 * pt_state/obfs4_bridgeline.txt, as in tools/chutney/orchid), a second
 * client bootstraps through that bridge alone, with Orchid's own obfs4
 * (3.3.0), and reaches the echo server.  Exit status 0 if all passed.
 */
public final class ChutneyCheck {
	private static final Charset ASCII = Charset.forName("US-ASCII");
	private static final long BOOTSTRAP_TIMEOUT_MS = 5 * 60 * 1000;
	private static final int STREAM_TIMEOUT_MS = 60 * 1000;
	/* HiddenServicePort of chutney's hs-common.i */
	private static final int ONION_SERVICE_PORT = 5858;
	private static final int ONION_SERVICE_TARGET_PORT = 4747;
	private static final long ONION_SERVICE_WAIT_MS = 5 * 60 * 1000;

	private ChutneyCheck() {}

	public static void main(String[] args) throws Exception {
		if(args.length != 1) {
			System.err.println("usage: ChutneyCheck <chutney net/nodes directory>");
			System.exit(2);
		}
		final List<String> authorities = readAuthorities(new File(args[0]));
		log("directory authorities: "+ authorities.size());
		ApplicationProperties.setTrustedDirectoryAuthorities(authorities.toArray(new String[0]));

		final File data = File.createTempFile("orchid-chutney", "");
		data.delete();
		final EchoServer echo = new EchoServer(0);
		final String onion = readOnionAddress(new File(args[0]));
		final EchoServer onionEcho = (onion == null) ? null : new EchoServer(ONION_SERVICE_TARGET_PORT);
		final int socksPort = freePort();
		final int httpPort = freePort();
		final TorClient client = new TorClient();
		boolean ok = false;
		try {
			final TorConfig config = client.getConfig();
			config.setDataDirectory(data);
			config.setEnforceDistinctSubnets(false);      // every relay is on 127.0.0.1
			config.setClientRejectInternalAddress(false); // the echo server is on 127.0.0.1
			config.setSafeLogging(false);
			config.setTestingTorNetwork(true);            // onion service time periods
			client.start();
			client.enableSocksListener(socksPort);
			client.enableHttpTunnelListener(httpPort);
			client.waitUntilReady(BOOTSTRAP_TIMEOUT_MS);
			log("bootstrapped");

			check("stream", echoThrough(client.getSocketFactory().createSocket("127.0.0.1", echo.port())));
			check("SOCKS 5 CONNECT", echoThrough(socks5Connect(socksPort, "127.0.0.1", echo.port())));
			check("HTTP CONNECT", echoThrough(httpConnect(httpPort, "127.0.0.1", echo.port())));
			/*
			 * The exits of chutney may have no resolver (CHUTNEY_DNS_CONF):
			 * an answer either way, addresses or "no such name", shows that
			 * RELAY_RESOLVE went to the exit and RESOLVED came back.
			 */
			boolean answered;
			try {
				final ResolveResult r = client.resolve("localhost", null, STREAM_TIMEOUT_MS);
				log("localhost: "+ r.getAddresses());
				answered = !r.getAddresses().isEmpty();
			} catch(com.subgraph.orchid.OpenFailedException e) {
				log("localhost: "+ e.getMessage());
				answered = e.getMessage().contains("does not exist");
			}
			check("RELAY_RESOLVE answered", answered);
			if(onion != null) {
				check("onion service", echoThroughOnionService(client, onion));
			} else {
				log("no onion service in the network");
			}
			int circuits = 0;
			for(CircuitInfo c: client.getCircuits()) {
				if(c.getState() == CircuitInfo.State.OPEN) {
					circuits++;
				}
			}
			check("open circuits", circuits > 0);
			ok = true;
		} finally {
			client.close();
			echo.close();
			if(onionEcho != null) {
				onionEcho.close();
			}
		}
		check("threads ended", client.awaitTermination(0, TimeUnit.SECONDS));

		final String bridgeLine = readObfs4BridgeLine(new File(args[0]));
		if(bridgeLine != null) {
			ok &= checkObfs4Bridge(bridgeLine);
		} else {
			log("no obfs4 bridge in the network");
		}
		log(ok ? "all passed" : "failed");
		System.exit(ok ? 0 : 1);
	}

	/*
	 * A client that may use only the obfs4 bridge: its first hop is the
	 * bridge, reached through obfs4proxy on the bridge's side and Orchid's
	 * Obfs4Transport on this side.
	 */
	private static boolean checkObfs4Bridge(String bridgeLine) throws Exception {
		final File data = File.createTempFile("orchid-chutney-obfs4", "");
		data.delete();
		final EchoServer echo = new EchoServer(0);
		final TorClient client = new TorClient();
		try {
			final TorConfig config = client.getConfig();
			config.setDataDirectory(data);
			config.setEnforceDistinctSubnets(false);
			config.setClientRejectInternalAddress(false);
			config.setSafeLogging(false);
			config.setTestingTorNetwork(true);
			config.setUseBridges(true);
			config.addBridge(bridgeLine);
			client.start();
			client.waitUntilReady(BOOTSTRAP_TIMEOUT_MS);
			log("bootstrapped through the obfs4 bridge");
			check("stream through the obfs4 bridge",
					echoThrough(client.getSocketFactory().createSocket("127.0.0.1", echo.port())));
		} finally {
			client.close();
			echo.close();
		}
		check("threads ended (obfs4 client)", client.awaitTermination(0, TimeUnit.SECONDS));
		return true;
	}

	/*
	 * "obfs4 127.0.0.1:PORT FINGERPRINT cert=... iat-mode=0" of the first
	 * node with obfs4: the cert from obfs4proxy's state directory, the
	 * address from the ServerTransportListenAddr of its torrc, the
	 * fingerprint from its fingerprint file.  Null if there is none.
	 */
	static String readObfs4BridgeLine(File nodes) throws IOException {
		final File[] dirs = nodes.listFiles();
		if(dirs == null) {
			return null;
		}
		Arrays.sort(dirs);
		for(File d: dirs) {
			final File line = new File(d, "pt_state/obfs4_bridgeline.txt");
			if(!line.isFile()) {
				continue;
			}
			String cert = null;
			for(String l: readLines(line)) {
				final java.util.regex.Matcher m = java.util.regex.Pattern.compile(".*<FINGERPRINT> (cert=\\S+ iat-mode=\\d)").matcher(l);
				if(!l.startsWith("#") && m.matches()) {
					cert = m.group(1);
				}
			}
			String address = null;
			for(String l: readLines(new File(d, "torrc"))) {
				if(l.startsWith("ServerTransportListenAddr obfs4 ")) {
					address = l.substring("ServerTransportListenAddr obfs4 ".length()).trim();
				}
			}
			String fingerprint = null;
			for(String l: readLines(new File(d, "fingerprint"))) {
				final String[] f = l.trim().split(" ");
				if(f.length == 2) {
					fingerprint = f[1];
				}
			}
			if(cert != null && address != null && fingerprint != null) {
				return "obfs4 "+ address +" "+ fingerprint +" "+ cert;
			}
		}
		return null;
	}

	private static List<String> readLines(File f) throws IOException {
		final List<String> lines = new ArrayList<String>();
		if(!f.isFile()) {
			return lines;
		}
		final BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(f), ASCII));
		try {
			String line;
			while((line = r.readLine()) != null) {
				lines.add(line);
			}
		} finally {
			r.close();
		}
		return lines;
	}

	/* "DirAuthority nick ..." (or AlternateDirAuthority) of a node's torrc, as "authority nick ..." */
	static List<String> readAuthorities(File nodes) throws IOException {
		final File[] dirs = nodes.listFiles();
		if(dirs == null) {
			throw new IOException("not a directory: "+ nodes);
		}
		Arrays.sort(dirs);
		for(File d: dirs) {
			final File torrc = new File(d, "torrc");
			if(!torrc.isFile()) {
				continue;
			}
			final List<String> list = new ArrayList<String>();
			final BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(torrc), ASCII));
			try {
				String line;
				while((line = r.readLine()) != null) {
					// AlternateDirAuthority when the network has a bridge authority
					if(line.startsWith("DirAuthority ") || line.startsWith("AlternateDirAuthority ")) {
						list.add("authority "+ line.substring(line.indexOf(' ') + 1).trim());
					}
				}
			} finally {
				r.close();
			}
			if(!list.isEmpty()) {
				return list;
			}
		}
		throw new IOException("no DirAuthority lines under "+ nodes);
	}

	/*
	 * The service publishes its descriptor once the network has
	 * bootstrapped, which may be after Orchid has: try for a few minutes.
	 */
	private static boolean echoThroughOnionService(TorClient client, String onion) throws Exception {
		final long deadline = System.currentTimeMillis() + ONION_SERVICE_WAIT_MS;
		while(true) {
			try {
				return echoThrough(client.getSocketFactory().createSocket(onion, ONION_SERVICE_PORT));
			} catch(IOException e) {
				if(System.currentTimeMillis() > deadline) {
					throw e;
				}
				log("onion service not reached yet ("+ e.getMessage() +"), trying again");
				Thread.sleep(10 * 1000);
			}
		}
	}

	/* The address of the first onion service of the network, or null */
	static String readOnionAddress(File nodes) throws IOException {
		final File[] dirs = nodes.listFiles();
		if(dirs == null) {
			return null;
		}
		Arrays.sort(dirs);
		for(File d: dirs) {
			final File hostname = new File(d, "hidden_service/hostname");
			if(hostname.isFile()) {
				final BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(hostname), ASCII));
				try {
					final String line = r.readLine();
					if(line != null && line.trim().endsWith(".onion")) {
						return line.trim();
					}
				} finally {
					r.close();
				}
			}
		}
		return null;
	}

	private static boolean echoThrough(Socket s) throws IOException {
		try {
			s.setSoTimeout(STREAM_TIMEOUT_MS);
			final byte[] message = "Orchid through chutney\n".getBytes(ASCII);
			s.getOutputStream().write(message);
			s.getOutputStream().flush();
			final byte[] back = new byte[message.length];
			new DataInputStream(s.getInputStream()).readFully(back);
			return Arrays.equals(message, back);
		} finally {
			s.close();
		}
	}

	private static Socket socks5Connect(int socksPort, String host, int port) throws IOException {
		final Socket s = new Socket();
		s.connect(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), socksPort), STREAM_TIMEOUT_MS);
		s.setSoTimeout(STREAM_TIMEOUT_MS);
		final OutputStream out = s.getOutputStream();
		final DataInputStream in = new DataInputStream(s.getInputStream());
		out.write(new byte[] { 5, 1, 0 });
		expect(in.readUnsignedByte() == 5 && in.readUnsignedByte() == 0, "SOCKS 5 greeting");
		final byte[] name = host.getBytes(ASCII);
		final byte[] request = new byte[7 + name.length];
		request[0] = 5; request[1] = 1; request[2] = 0; request[3] = 3;
		request[4] = (byte) name.length;
		System.arraycopy(name, 0, request, 5, name.length);
		request[5 + name.length] = (byte) (port >> 8);
		request[6 + name.length] = (byte) port;
		out.write(request);
		final byte[] reply = new byte[4];
		in.readFully(reply);
		expect(reply[1] == 0, "SOCKS 5 CONNECT status "+ reply[1]);
		final int addressLength = (reply[3] == 1) ? 4 : (reply[3] == 4) ? 16 : in.readUnsignedByte();
		in.readFully(new byte[addressLength + 2]);
		return s;
	}

	private static Socket httpConnect(int httpPort, String host, int port) throws IOException {
		final Socket s = new Socket();
		s.connect(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), httpPort), STREAM_TIMEOUT_MS);
		s.setSoTimeout(STREAM_TIMEOUT_MS);
		s.getOutputStream().write(("CONNECT "+ host +":"+ port +" HTTP/1.1\r\nHost: "+ host +":"+ port +"\r\n\r\n").getBytes(ASCII));
		final InputStream in = s.getInputStream();
		final StringBuilder header = new StringBuilder();
		while(!header.toString().endsWith("\r\n\r\n")) {
			final int c = in.read();
			expect(c >= 0, "HTTP CONNECT reply");
			header.append((char) c);
		}
		expect(header.toString().matches("(?s)HTTP/1\\.[01] 200.*"), "HTTP CONNECT: "+ header.toString().trim());
		return s;
	}

	private static void expect(boolean condition, String what) throws IOException {
		if(!condition) {
			throw new IOException("unexpected: "+ what);
		}
	}

	private static void check(String what, boolean passed) {
		log((passed ? "ok: " : "FAILED: ") + what);
		if(!passed) {
			throw new AssertionError(what);
		}
	}

	private static void log(String s) {
		System.out.println("chutney-check: "+ s);
	}

	private static int freePort() throws IOException {
		final ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
		try {
			return s.getLocalPort();
		} finally {
			s.close();
		}
	}

	/* Echoes what it reads, on 127.0.0.1 */
	private static final class EchoServer implements Runnable {
		private final ServerSocket server;

		EchoServer(int port) throws IOException {
			server = new ServerSocket(port, 50, InetAddress.getByName("127.0.0.1"));
			final Thread t = new Thread(this, "echo server");
			t.setDaemon(true);
			t.start();
		}

		int port() {
			return server.getLocalPort();
		}

		public void run() {
			while(!server.isClosed()) {
				try {
					final Socket s = server.accept();
					final Thread t = new Thread(new Runnable() {
						public void run() {
							try {
								final byte[] buffer = new byte[4096];
								int n;
								while((n = s.getInputStream().read(buffer)) > 0) {
									s.getOutputStream().write(buffer, 0, n);
								}
							} catch (IOException e) {
								// done
							} finally {
								try { s.close(); } catch (IOException e) { }
							}
						}
					}, "echo");
					t.setDaemon(true);
					t.start();
				} catch (IOException e) {
					return;
				}
			}
		}

		void close() throws IOException {
			server.close();
		}
	}
}
