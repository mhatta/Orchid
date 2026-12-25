package com.subgraph.orchid.transport;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509TrustManager;

import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.circuits.guards.Bridges;
import com.subgraph.orchid.config.TorConfigBridgeLine;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.logging.Logger;
import com.subgraph.orchid.misc.SocketDeadline;

/**
 * Asks the Tor Project for bridges where Tor is blocked, as "Request
 * bridges" and Connection Assist do in Tor Browser: the circumvention
 * settings of Moat, reached through a web site on the same content delivery
 * network (domain fronting, by meek; see {@link MoatFront}), so that it
 * works where bridges.torproject.org is blocked too.
 * <pre>
 * MoatClient moat = new MoatClient();
 * MoatSettings settings = moat.requestSettings(null);     // or "cn"
 * for(String line: settings.getBridgeLines()) {
 *     client.getConfig().addBridge(line);
 * }
 * client.getConfig().setUseBridges(true);
 * </pre>
 * <b>This does not go through Tor.</b>  Orchid never asks by itself, only
 * when the application calls this class, which should be when the user
 * wants it: the network sees a connection to the front, the delivery
 * network sees the client's address and that it talks to the reflector,
 * and Moat learns the address too, from which it tells the country.  What
 * is asked and answered only Moat sees: TLS to bridges.torproject.org runs
 * inside.  The TLS handshake with the front is Java's, which a careful
 * censor can tell from a browser's.
 * <p>
 * The fronts change every year or so.  Those that this class knows are Tor
 * Browser's at the time of the release; an application that can update them
 * should give its own.
 * <p>
 * The requests block; make them in a thread of their own (Android allows
 * none in the main thread), and end one with {@link #cancel()}.  Each uses
 * its own connection.
 *
 * @since 3.6.0
 */
public final class MoatClient {
	private static final Logger logger = Logger.getInstance(MoatClient.class);

	/*
	 * extensions.torlauncher.bridgedb_targets of Tor Browser, since May
	 * 2026 (tor-browser#42436).  Check it before each release.
	 */
	private static final String DEFAULT_TARGET = "https://1723079976.rsc.cdn77.org|cdn.zk.mk+www.cdn77.com";

	/** The fronts of Tor Browser when this version of Orchid was released. */
	public static final List<MoatFront> DEFAULT_FRONTS = Collections.singletonList(MoatFront.parse(DEFAULT_TARGET));

	/** The transports built into Orchid, which are asked for unless the application names others. */
	public static final List<String> DEFAULT_TRANSPORTS = Collections.unmodifiableList(java.util.Arrays.asList("obfs4", "webtunnel"));

	/** How long a request may take, in milliseconds, unless {@link #setTimeout} says otherwise. */
	public static final long DEFAULT_TIMEOUT_MILLIS = 2 * 60 * 1000;
	/* For one front, so that one that swallows packets leaves time for the next */
	private static final long FRONT_TIMEOUT_MILLIS = 40 * 1000;

	private static final String HOST = "bridges.torproject.org";
	private static final String PATH = "/moat/circumvention/";
	private static final int MAX_ANSWER = 512 * 1024;
	private static final int MAX_LINE = 4096;
	private static final int MAX_LINES = 1000;
	private static final Charset ASCII = Charset.forName("US-ASCII");
	private static final Charset UTF8 = Charset.forName("UTF-8");

	private final List<MoatFront> fronts;
	private final X509TrustManager trustManager;
	private final HostResolver resolver;
	private volatile long timeoutMillis = DEFAULT_TIMEOUT_MILLIS;

	private int frontPort = 443;

	void setFrontPortForTests(int port) {
		frontPort = port;
	}

	private final Object lock = new Object();
	/* The connections in use, and how often cancel() was called: guarded by lock */
	private final List<Socket> open = new ArrayList<Socket>();
	private int cancelled;

	/** With {@link #DEFAULT_FRONTS}, and the platform's certificate authorities and resolver. */
	public MoatClient() {
		this(DEFAULT_FRONTS, null, null);
	}

	/**
	 * @param fronts The ways to Moat, tried in this order.
	 * @param trustManager Checks the certificates of the fronts and of
	 *        Moat, or null for the platform's authorities.  Android before
	 *        7.1.1 lacks the root that signs them (ISRG Root X1).
	 * @param resolver Looks up the fronts, or null for the system's.
	 */
	public MoatClient(List<MoatFront> fronts, X509TrustManager trustManager, HostResolver resolver) {
		if(fronts.isEmpty()) {
			throw new IllegalArgumentException("No front to reach Moat by");
		}
		this.fronts = Collections.unmodifiableList(new ArrayList<MoatFront>(fronts));
		this.trustManager = trustManager;
		this.resolver = resolver;
	}

	/** How long each request may take, over all fronts, in milliseconds. */
	public void setTimeout(long millis) {
		if(millis <= 0) {
			throw new IllegalArgumentException("The timeout must be positive");
		}
		timeoutMillis = millis;
	}

	/** The settings for a country, or for the one of the client's address if null, with {@link #DEFAULT_TRANSPORTS}. */
	public MoatSettings requestSettings(String country) throws MoatException {
		return requestSettings(country, DEFAULT_TRANSPORTS);
	}

	/**
	 * What works in a country.
	 *
	 * @param country Its two-letter code ("cn"), or null to let Moat tell
	 *        it from the client's address.
	 * @param transports The transports that the application can use: those
	 *        of Orchid, and any it registered.
	 * @return the settings, empty if no bridges are needed there
	 * @throws MoatException if there is no answer, or Moat has none
	 *         ({@link MoatException.Reason#UNKNOWN_COUNTRY},
	 *         {@link MoatException.Reason#NO_TRANSPORT})
	 */
	public MoatSettings requestSettings(String country, List<String> transports) throws MoatException {
		return parseSettings(request("settings", requestBody(country, transports)), transports);
	}

	/** Bridges to try where Moat knows nothing about the country, or what it recommends fails. */
	public MoatSettings requestDefaults(List<String> transports) throws MoatException {
		return parseSettings(request("defaults", requestBody(null, transports)), transports);
	}

	/** The public bridges that Tor Browser comes with. */
	public MoatSettings requestBuiltin(List<String> transports) throws MoatException {
		checkTransports(transports);
		return parseBuiltin(request("builtin", "{}"), transports);
	}

	/** End the requests in progress, which then throw {@link MoatException.Reason#CANCELLED}. */
	public void cancel() {
		final List<Socket> sockets;
		synchronized(lock) {
			cancelled++;
			sockets = new ArrayList<Socket>(open);
		}
		for(Socket s: sockets) {
			HttpsConnector.closeQuietly(s);
		}
	}

	/* ---- the request ---- */

	static String requestBody(String country, List<String> transports) {
		checkTransports(transports);
		final StringBuilder sb = new StringBuilder("{");
		if(country != null) {
			if(!country.matches("[A-Za-z]{2}")) {
				throw new IllegalArgumentException("A country is given by its two-letter code");
			}
			sb.append("\"country\":\"").append(country.toLowerCase(Locale.ROOT)).append("\",");
		}
		sb.append("\"transports\":[");
		for(int i = 0; i < transports.size(); i++) {
			sb.append((i == 0) ? "\"" : ",\"").append(transports.get(i)).append('"');
		}
		return sb.append("]}").toString();
	}

	private static void checkTransports(List<String> transports) {
		if(transports.isEmpty()) {
			throw new IllegalArgumentException("No transport to ask for");
		}
		for(String t: transports) {
			if(!t.matches("[A-Za-z0-9_]{1,32}")) {
				throw new IllegalArgumentException("Malformed name of a transport");
			}
		}
	}

	private Object request(String method, String body) throws MoatException {
		final long end = System.currentTimeMillis() + timeoutMillis;
		final int cancelledBefore;
		synchronized(lock) {
			cancelledBefore = cancelled;
		}
		IOException last = null;
		for(MoatFront f: fronts) {
			for(String host: f.getFronts()) {
				final long now = System.currentTimeMillis();
				if(now >= end) {
					throw new MoatException(MoatException.Reason.TIMEOUT, "Moat did not answer in time", last);
				}
				try {
					return requestThrough(f, host, method, body, Math.min(end, now + FRONT_TIMEOUT_MILLIS), cancelledBefore);
				} catch(MoatException e) {
					throw e;
				} catch(IOException e) {
					if(isCancelled(cancelledBefore)) {
						throw new MoatException(MoatException.Reason.CANCELLED, "The request to Moat was cancelled");
					}
					logger.info("Moat could not be reached through a front: "+ describe(e));
					last = e;
				}
				if(Thread.currentThread().isInterrupted()) {
					throw new MoatException(MoatException.Reason.CANCELLED, "The request to Moat was interrupted");
				}
			}
		}
		throw new MoatException((last instanceof SocketTimeoutException) ? MoatException.Reason.TIMEOUT : MoatException.Reason.UNREACHABLE,
				"Moat could not be reached through any front: "+ describe(last), last);
	}

	/* The messages of the TLS library can name the server */
	private static String describe(IOException e) {
		return (e instanceof TransportException || e instanceof SocketTimeoutException) ? String.valueOf(e.getMessage()) : e.getClass().getSimpleName();
	}

	private boolean isCancelled(int before) {
		synchronized(lock) {
			return cancelled != before;
		}
	}

	private void opened(Socket s, int cancelledBefore) throws IOException {
		synchronized(lock) {
			if(cancelled == cancelledBefore) {
				open.add(s);
				return;
			}
		}
		s.close();
		throw new IOException("cancelled");
	}

	private Object requestThrough(MoatFront front, final String host, String method, String body, final long deadline,
			final int cancelledBefore) throws IOException {
		final HttpsConnector connector = new HttpsConnector("Moat", trustManager, resolver);
		final List<Socket> used = Collections.synchronizedList(new ArrayList<Socket>());
		// The read timeouts alone start again with each byte
		final SocketDeadline limit = SocketDeadline.start(deadline, new java.io.Closeable() {
			public void close() {
				for(Socket s: used.toArray(new Socket[0])) {
					HttpsConnector.closeQuietly(s);
				}
			}
		});
		try {
			final MeekSocket meek = new MeekSocket(new MeekSocket.Front() {
				public SSLSocket connect() throws IOException {
					final Socket tcp = connector.connectTcp(host, frontPort, deadline);
					// Before the handshake, so that cancel() ends that too
					used.add(tcp);
					opened(tcp, cancelledBefore);
					return connector.startTls(tcp, host, frontPort, null, deadline);
				}
			}, front.getReflectorHost(), front.getReflectorPath());
			used.add(meek);
			opened(meek, cancelledBefore);
			final SSLSocket tls = connector.startTls(meek, HOST, 443, null, deadline);
			final byte[] payload = body.getBytes(ASCII);
			final ByteArrayOutputStream request = new ByteArrayOutputStream();
			request.write(("POST "+ PATH + method +" HTTP/1.1\r\nHost: "+ HOST +"\r\nContent-Type: application/vnd.api+json\r\nContent-Length: "
					+ payload.length +"\r\nConnection: close\r\n\r\n").getBytes(ASCII));
			request.write(payload);
			tls.setSoTimeout((int) Math.max(1, deadline - System.currentTimeMillis()));
			tls.getOutputStream().write(request.toByteArray());
			tls.getOutputStream().flush();
			return parseAnswer(HttpReply.read(new BufferedInputStream(tls.getInputStream()), MAX_ANSWER));
		} catch(MoatException e) {
			throw e;
		} catch(IOException e) {
			throw limit.end() ? new SocketTimeoutException("Moat: the front did not answer in time") : e;
		} finally {
			limit.end();
			synchronized(lock) {
				open.removeAll(used);
			}
			for(Socket s: used) {
				HttpsConnector.closeQuietly(s);
			}
		}
	}

	/* ---- the answer ---- */

	/* The JSON of an answer without errors.  From here on failures are Moat's: no other front would do better. */
	static Object parseAnswer(HttpReply reply) throws MoatException {
		final Object json;
		try {
			json = Json.parse(new String(reply.body, UTF8));
		} catch(IOException e) {
			throw new MoatException(MoatException.Reason.SERVER, (reply.status == 200)
					? "Moat's answer cannot be read: "+ e.getMessage() : "Moat answered with HTTP "+ reply.status);
		}
		if(json instanceof Map) {
			final Object errors = ((Map<?, ?>) json).get("errors");
			if(errors != null) {
				throw error((errors instanceof List && !((List<?>) errors).isEmpty()) ? ((List<?>) errors).get(0) : errors);
			}
		}
		if(reply.status != 200) {
			throw new MoatException(MoatException.Reason.SERVER, "Moat answered with HTTP "+ reply.status);
		}
		return json;
	}

	private static MoatException error(Object error) {
		final Object code = (error instanceof Map) ? ((Map<?, ?>) error).get("code") : null;
		final int n;
		try {
			n = (code instanceof Double) ? ((Double) code).intValue() : (code instanceof String) ? Integer.parseInt((String) code) : 0;
		} catch(NumberFormatException e) {
			return new MoatException(MoatException.Reason.SERVER, "Moat refused the request");
		}
		switch(n) {
		case 404:
			return new MoatException(MoatException.Reason.NO_TRANSPORT, "Moat knows none of these transports to work in the country");
		case 406:
			return new MoatException(MoatException.Reason.UNKNOWN_COUNTRY, "Moat cannot tell the country");
		default:
			return new MoatException(MoatException.Reason.SERVER, "Moat refused the request ("+ n +")");
		}
	}

	/* {"country":"cn","settings":[{"bridges":{"type":"obfs4","source":"bridgedb","bridge_strings":["obfs4 ..."]}}]} */
	static MoatSettings parseSettings(Object json, List<String> transports) throws MoatException {
		if(!(json instanceof Map)) {
			throw unexpected();
		}
		final Object c = ((Map<?, ?>) json).get("country");
		final String country = (c instanceof String && ((String) c).matches("[A-Za-z]{2}")) ? ((String) c).toLowerCase(Locale.ROOT) : null;
		final Object list = ((Map<?, ?>) json).get("settings");
		final List<MoatSettings.Setting> settings = new ArrayList<MoatSettings.Setting>();
		if(list == null) {
			// No bridges needed there.  But an object without either is no answer
			if(!((Map<?, ?>) json).containsKey("settings") && country == null) {
				throw unexpected();
			}
			return new MoatSettings(country, settings);
		}
		if(!(list instanceof List)) {
			throw unexpected();
		}
		for(Object o: (List<?>) list) {
			final Object bridges = (o instanceof Map) ? ((Map<?, ?>) o).get("bridges") : null;
			if(!(bridges instanceof Map)) {
				throw unexpected();
			}
			final Object type = ((Map<?, ?>) bridges).get("type");
			final Object source = ((Map<?, ?>) bridges).get("source");
			final Object strings = ((Map<?, ?>) bridges).get("bridge_strings");
			if(!(type instanceof String)) {
				throw unexpected();
			}
			final String transport = asked((String) type, transports);
			if(transport != null) {
				settings.add(new MoatSettings.Setting(transport, (source instanceof String) ? (String) source : "",
						usableLines(strings, transport)));
			}
		}
		return new MoatSettings(country, settings);
	}

	/* {"obfs4":["obfs4 ..."],"snowflake":["snowflake ..."]} */
	static MoatSettings parseBuiltin(Object json, List<String> transports) throws MoatException {
		if(!(json instanceof Map)) {
			throw unexpected();
		}
		final List<MoatSettings.Setting> settings = new ArrayList<MoatSettings.Setting>();
		for(String t: transports) {
			final List<String> lines = usableLines(((Map<?, ?>) json).get(t), t);
			if(!lines.isEmpty()) {
				settings.add(new MoatSettings.Setting(t, "builtin", lines));
			}
		}
		return new MoatSettings(null, settings);
	}

	private static MoatException unexpected() {
		return new MoatException(MoatException.Reason.SERVER, "Moat's answer is not of the expected form");
	}

	/* The transport as the application wrote it, or null if it did not ask for it */
	private static String asked(String type, List<String> transports) {
		for(String t: transports) {
			if(t.equalsIgnoreCase(type)) {
				return t;
			}
		}
		return null;
	}

	/*
	 * The lines that can be bridge lines of the transport.  They end up in
	 * the application's configuration, and perhaps in a file: nothing but a
	 * single line of printable characters gets through, with a fingerprint,
	 * without which any relay at the address would do.
	 */
	private static List<String> usableLines(Object strings, String transport) {
		final LinkedHashSet<String> lines = new LinkedHashSet<String>();
		if(!(strings instanceof List)) {
			return new ArrayList<String>();
		}
		final TorConfig config = new TorConfigImpl();
		int refused = 0;
		for(Object o: (List<?>) strings) {
			if(lines.size() == MAX_LINES) {
				break;
			}
			if(o instanceof String && isUsable(((String) o).trim(), transport, config)) {
				lines.add(((String) o).trim());
			} else {
				refused++;
			}
		}
		if(refused > 0) {
			logger.info(refused +" of the bridge lines from Moat cannot be used and are left out");
		}
		return new ArrayList<String>(lines);
	}

	private static boolean isUsable(String line, String transport, TorConfig config) {
		if(line.isEmpty() || line.length() > MAX_LINE) {
			return false;
		}
		for(int i = 0; i < line.length(); i++) {
			if(line.charAt(i) < ' ' || line.charAt(i) > '~') {
				return false;
			}
		}
		final TorConfigBridgeLine parsed;
		try {
			parsed = TorConfigBridgeLine.parse(line);
		} catch(IllegalArgumentException e) {
			return false;
		}
		if(!transport.equalsIgnoreCase(parsed.getTransport()) || parsed.getFingerprint() == null) {
			return false;
		}
		// A transport that the application brings checks its lines itself
		return config.getTransport(transport) == null || Bridges.unusableReason(config, parsed) == null;
	}
}
