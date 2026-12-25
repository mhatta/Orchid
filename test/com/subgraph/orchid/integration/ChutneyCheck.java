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
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamOptions;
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
			checkStreamOptions(client, echo.port(), readExitFingerprints(new File(args[0])));
			checkConflux(client, echo.port());
			if(onion != null) {
				check("onion service", echoThroughOnionService(client, onion));
				checkProofOfWork(onion);
				checkOnionServiceAnswers(client, onion);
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
	 * Proof of work (3.5.0): the service has HiddenServicePoWDefensesEnabled
	 * (run.sh), so its descriptor has pow-params, at effort 0 without an
	 * attack.  A client made to solve at effort 200 (a testing property,
	 * honoured on a test network only) with the Java solver of orchid-pow
	 * must reach the service: Tor's service checks a proof it is sent, and
	 * drops the introduction if it is wrong.
	 */
	private static boolean checkProofOfWork(String onion) throws Exception {
		final com.subgraph.orchid.pow.PowSolver equix;
		try {
			equix = (com.subgraph.orchid.pow.PowSolver) Class.forName("com.subgraph.orchid.equix.EquiXPowSolver").newInstance();
		} catch(ClassNotFoundException e) {
			log("no orchid-pow on the class path: proof of work not checked");
			return true;
		}
		final int[] solved = new int[1];
		final long[] millis = new long[1];
		System.setProperty("com.subgraph.orchid.testing.powEffort", "200");
		final File data = File.createTempFile("orchid-chutney-pow", "");
		data.delete();
		final TorClient client = new TorClient();
		boolean ok = false;
		try {
			final TorConfig config = client.getConfig();
			config.setDataDirectory(data);
			config.setEnforceDistinctSubnets(false);
			config.setClientRejectInternalAddress(false);
			config.setSafeLogging(false);
			config.setTestingTorNetwork(true);
			config.setOnionServicePowSolver(new com.subgraph.orchid.pow.PowSolver() {
				public String getName() { return equix.getName(); }
				public boolean supports(String type) { return equix.supports(type); }
				public com.subgraph.orchid.pow.PowSolution solve(com.subgraph.orchid.pow.PowPuzzle p) throws InterruptedException {
					final long t0 = System.nanoTime();
					final com.subgraph.orchid.pow.PowSolution s = equix.solve(p);
					millis[0] = (System.nanoTime() - t0) / 1000000;
					solved[0]++;
					return s;
				}
			});
			client.start();
			client.waitUntilReady(BOOTSTRAP_TIMEOUT_MS);
			ok = echoThroughOnionService(client, onion);
			log("proof of work: "+ solved[0] +" puzzle(s) solved at effort 200, the last in "+ millis[0] +" ms");
			check("onion service with proof of work", ok && solved[0] > 0);
		} finally {
			System.clearProperty("com.subgraph.orchid.testing.powEffort");
			client.close();
		}
		return ok && solved[0] > 0;
	}

	/*
	 * StreamOptions (3.5.0): a stream pinned to each exit leaves from it,
	 * and TorClient#getCircuitInfo(Socket) says so; a fresh circuit per
	 * socket; an exit nobody can be fails at once.  Every relay of chutney
	 * is on 127.0.0.1, which GeoIP knows no country for, so a country
	 * constraint must fail at once too.
	 */
	private static void checkStreamOptions(TorClient client, int echoPort, List<String> exits) throws Exception {
		check("exit relays found", !exits.isEmpty());
		for(String fp: exits) {
			final StreamOptions o = StreamOptions.builder().exitFingerprint(fp).freshCircuit().timeoutMillis(STREAM_TIMEOUT_MS).build();
			final Socket s = client.getSocketFactory(o).createSocket("127.0.0.1", echoPort);
			final CircuitInfo ci = client.getCircuitInfo(s);
			final String last = (ci == null || ci.getPath().isEmpty()) ? null : ci.getPath().get(ci.getPath().size() - 1).getFingerprint();
			log("pinned "+ fp.substring(0, 8) +": circuit "+ (ci == null ? null : ci.getPath().size() +" relays, exit "+ last));
			check("stream leaves from the pinned exit "+ fp.substring(0, 8), fp.equals(last) && echoThrough(s));
		}
		final StreamOptions fresh = StreamOptions.builder().freshCircuit().timeoutMillis(STREAM_TIMEOUT_MS).build();
		final Socket a = client.getSocketFactory(fresh).createSocket("127.0.0.1", echoPort);
		final Socket b = client.getSocketFactory(fresh).createSocket("127.0.0.1", echoPort);
		final Stream sa = com.subgraph.orchid.sockets.OrchidSocketFactory.getStream(a);
		final Stream sb = com.subgraph.orchid.sockets.OrchidSocketFactory.getStream(b);
		check("fresh circuits differ", sa != null && sb != null && sa.getCircuit() != sb.getCircuit());
		a.close();
		b.close();
		check("an exit nobody can be fails at once",
				failsQuickly(client, StreamOptions.builder().exitFingerprint("0000000000000000000000000000000000000001").build(), echoPort));
		check("a country no relay is in fails at once",
				failsQuickly(client, StreamOptions.builder().exitCountries("DE").build(), echoPort));
		try {
			final ResolveResult r = client.resolve("localhost", StreamOptions.builder().exitFingerprint(exits.get(0))
					.reportInternalAnswers().timeoutMillis(STREAM_TIMEOUT_MS).build());
			log("localhost through "+ exits.get(0).substring(0, 8) +": "+ r.getAddresses() +" internal "+ r.getInternalAddresses());
			check("RELAY_RESOLVE names its exit", r.getExit() != null && exits.get(0).equals(r.getExit().getFingerprint()));
		} catch(com.subgraph.orchid.OpenFailedException e) {
			log("localhost through a pinned exit: "+ e.getMessage() +" (no resolver at the exit)");
		}
	}

	/*
	 * Hokorobi's needs (3.5.0): where an onion service stream fails, and
	 * what the descriptor says.  The service has 5858 (the echo server),
	 * 5859 with no server behind it, and no 5860.
	 */
	private static void checkOnionServiceAnswers(TorClient client, String onion) throws Exception {
		final com.subgraph.orchid.OnionServiceInfo info = client.getOnionServiceInfo(onion, STREAM_TIMEOUT_MS);
		log("descriptor: "+ info);
		check("descriptor: introduction points, congestion control, proof of work",
				info.getIntroductionPointCount() > 0 && info.supportsCongestionControl() && info.hasProofOfWork()
				&& !info.isSingleOnionService() && !info.isClientAuthUsed());
		// Hokorobi's needs of 3.6.0
		check("descriptor: fetched again", client.getOnionServiceInfo(onion, true, STREAM_TIMEOUT_MS).getIntroductionPointCount() > 0);
		check("onion service by a subdomain", echoThrough(client.getSocketFactory().createSocket("www."+ onion, ONION_SERVICE_PORT)));
		check("a fresh circuit closes after its stream", freshCircuitCloses(client, onion, ONION_SERVICE_PORT));
		check("a port the service lacks: STREAM, DONE",
				onionFailure(client, onion, 5860, com.subgraph.orchid.OnionServiceConnectException.Stage.STREAM, com.subgraph.orchid.RelayCell.REASON_DONE));
		// Tor's services send MISC rather than CONNECTREFUSED (connection_edge_end)
		check("a port with no server: STREAM, MISC",
				onionFailure(client, onion, 5859, com.subgraph.orchid.OnionServiceConnectException.Stage.STREAM, com.subgraph.orchid.RelayCell.REASON_MISC));
		// A valid key no service has: the service's own key times a scalar (a point of prime order)
		final byte[] scalar = new byte[32];
		new java.util.Random(3).nextBytes(scalar);
		final byte[] key = com.subgraph.orchid.crypto.Ed25519.blindPublicKey(
				com.subgraph.orchid.circuits.hs.HSV3Address.parse(onion).getPublicKey(),
				com.subgraph.orchid.crypto.Ed25519.clampScalar(scalar));
		final String absent = com.subgraph.orchid.circuits.hs.HSV3Address.encode(key) +".onion";
		check("a service that does not exist: DESCRIPTOR_NOT_FOUND",
				onionFailure(client, absent, 80, com.subgraph.orchid.OnionServiceConnectException.Stage.DESCRIPTOR_NOT_FOUND, -1));
		check("a bad address: ADDRESS",
				onionFailure(client, "abcdef.onion", 80, com.subgraph.orchid.OnionServiceConnectException.Stage.ADDRESS, -1));
	}

	private static boolean freshCircuitCloses(TorClient client, String onion, int port) throws Exception {
		final Socket s = client.getSocketFactory(com.subgraph.orchid.StreamOptions.builder().freshCircuit().build()).createSocket(onion, port);
		final int before = openOnionCircuits(client);
		if(!echoThrough(s)) {
			return false;
		}
		for(int i = 0; i < 30; i++) {
			if(openOnionCircuits(client) < before) {
				log("  closed after about "+ i +" s");
				return before > 0;
			}
			Thread.sleep(1000);
		}
		return false;
	}

	private static int openOnionCircuits(TorClient client) {
		int n = 0;
		for(CircuitInfo c: client.getCircuits()) {
			n += (c.getPurpose() == CircuitInfo.Purpose.ONION_SERVICE && c.getState() == CircuitInfo.State.OPEN) ? 1 : 0;
		}
		return n;
	}

	private static boolean onionFailure(TorClient client, String onion, int port, com.subgraph.orchid.OnionServiceConnectException.Stage stage, int reason) throws Exception {
		final long t0 = System.currentTimeMillis();
		try {
			client.openExitStreamTo(onion, port, (String) null, STREAM_TIMEOUT_MS).close();
			log("  port "+ port +": opened");
			return false;
		} catch(com.subgraph.orchid.OnionServiceConnectException e) {
			log("  port "+ port +": "+ e.getStage() +" reason "+ e.getEndReason() +" after "+ (System.currentTimeMillis() - t0) +" ms ("+ e.getMessage() +")");
			return e.getStage() == stage && e.getEndReason() == reason;
		}
	}

	/*
	 * Conflux (3.5.0): a set is built in advance once exit streams have
	 * been used; a new stream takes its circuit, and a megabyte goes there
	 * and back over both legs.
	 */
	private static void checkConflux(TorClient client, int echoPort) throws Exception {
		CircuitInfo linked = null;
		for(int i = 0; i < 120 && linked == null; i++) {
			for(CircuitInfo c: client.getCircuits()) {
				if(c.isConflux() && c.getState() == CircuitInfo.State.OPEN && c.getStreamCount() == 0) {
					linked = c;
				}
			}
			if(linked == null) {
				Thread.sleep(500);
			}
		}
		check("a conflux set is linked", linked != null);
		if(linked == null) {
			return;
		}
		log("conflux set: "+ linked);
		final Socket s = client.getSocketFactory().createSocket("127.0.0.1", echoPort);
		final CircuitInfo ci = client.getCircuitInfo(s);
		log("stream circuit: "+ ci);
		check("a stream takes the conflux set", ci != null && ci.isConflux());
		check("a megabyte over conflux", bulkEcho(s, 1 << 20));
	}

	private static boolean bulkEcho(final Socket s, final int n) throws Exception {
		final byte[] data = new byte[n];
		new java.util.Random(1).nextBytes(data);
		s.setSoTimeout(STREAM_TIMEOUT_MS);
		final Thread writer = new Thread(new Runnable() {
			public void run() {
				try {
					final java.io.OutputStream out = s.getOutputStream();
					for(int off = 0; off < n; off += 16384) {
						out.write(data, off, Math.min(16384, n - off));
					}
					out.flush();
				} catch(IOException e) {
					log("bulk write: "+ e);
				}
			}
		});
		writer.setDaemon(true);
		final long t0 = System.currentTimeMillis();
		writer.start();
		final byte[] got = new byte[n];
		final java.io.InputStream in = s.getInputStream();
		int off = 0;
		while(off < n) {
			final int r = in.read(got, off, n - off);
			if(r < 0) {
				break;
			}
			off += r;
		}
		log("  "+ off +" bytes back in "+ (System.currentTimeMillis() - t0) +" ms");
		s.close();
		return off == n && Arrays.equals(data, got);
	}

	private static boolean failsQuickly(TorClient client, StreamOptions o, int port) throws Exception {
		final long t0 = System.currentTimeMillis();
		try {
			client.openExitStreamTo("127.0.0.1", port, o).close();
			return false;
		} catch(com.subgraph.orchid.OpenFailedException e) {
			final long ms = System.currentTimeMillis() - t0;
			log("  "+ o +": "+ e.getMessage() +" after "+ ms +" ms");
			return ms < 15000;
		}
	}

	/* The fingerprints of the exit relays (nodes tagged "r"), 40 upper-case hex digits */
	static List<String> readExitFingerprints(File nodes) throws IOException {
		final List<String> result = new ArrayList<String>();
		final File[] dirs = nodes.listFiles();
		if(dirs == null) {
			return result;
		}
		Arrays.sort(dirs);
		for(File d: dirs) {
			if(!d.getName().matches("\\d+r")) {
				continue;
			}
			for(String l: readLines(new File(d, "fingerprint"))) {
				final String[] f = l.trim().split(" ");
				if(f.length == 2) {
					result.add(f[1].toUpperCase(java.util.Locale.ROOT));
				}
			}
		}
		return result;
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
