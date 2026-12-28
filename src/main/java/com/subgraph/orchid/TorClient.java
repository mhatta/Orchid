package com.subgraph.orchid;

import java.net.ServerSocket;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import javax.crypto.Cipher;
import javax.net.SocketFactory;

import com.subgraph.orchid.data.ProtocolVersions;
import com.subgraph.orchid.circuits.guards.Bridges;
import com.subgraph.orchid.circuits.TorInitializationTracker;
import com.subgraph.orchid.circuits.path.TorConfigNodeFilter;
import com.subgraph.orchid.dashboard.Dashboard;
import com.subgraph.orchid.directory.DataDirectory;
import com.subgraph.orchid.directory.downloader.DirectoryDownloaderImpl;
import com.subgraph.orchid.logging.Logger;
import com.subgraph.orchid.logging.SafeLogging;
import com.subgraph.orchid.misc.TrafficCounter;
import com.subgraph.orchid.sockets.OrchidSocketFactory;

/**
 * This class is the main entry-point for running a Tor proxy
 * or client.
 */
public class TorClient implements AutoCloseable {
    private static final Logger logger = Logger.getInstance(TorClient.class);

    private final TorConfig config;
    private final Directory directory;
    private final TorInitializationTracker initializationTracker;
    private final ConnectionCache connectionCache;
    private final CircuitManager circuitManager;
    private final SocksPortListener socksListener;
    private final DirectoryDownloaderImpl directoryDownloader;
    private final Dashboard dashboard;
    private final TrafficCounter trafficCounter = new TrafficCounter();

    private final boolean usesDataDirectory;
    private boolean isStarted = false;
    private boolean isStopped = false;

    private final CountDownLatch readyLatch;

    public TorClient() {
            this(null);
    }

    public TorClient(DirectoryStore customDirectoryStore) {
            // A custom DirectoryStore keeps the state itself.
            usesDataDirectory = (customDirectoryStore == null);
            config = Tor.createConfig();
            SafeLogging.setEnabled(config.getSafeLogging());
            directory = Tor.createDirectory(config, customDirectoryStore);
            initializationTracker = Tor.createInitalizationTracker();
            initializationTracker.addListener(createReadyFlagInitializationListener());
            connectionCache = Tor.createConnectionCache(config, initializationTracker, trafficCounter);
            directoryDownloader = Tor.createDirectoryDownloader(config, initializationTracker);
            circuitManager = Tor.createCircuitManager(config, directoryDownloader, directory, connectionCache, initializationTracker, trafficCounter);
            socksListener = Tor.createSocksPortListener(config, circuitManager);
            readyLatch = new CountDownLatch(1);
            dashboard = new Dashboard();
            dashboard.addRenderables(circuitManager, directoryDownloader, socksListener);
    }

    public TorConfig getConfig() {
            return config;
    }

    public SocketFactory getSocketFactory() {
            return new OrchidSocketFactory(this);
    }

    /**
     * Start running the Tor client service.
     */
    public synchronized void start() {
            if(isStopped) {
                    throw new IllegalStateException("Cannot restart a TorClient instance.  Create a new instance instead.");
            }
            if(isStarted) {
                    return;
            }
            logger.info("Starting Orchid (version: "+ Tor.getFullVersion() +")");
            verifyUnlimitedStrengthPolicyInstalled();
            TorConfigNodeFilter.checkEntries(config);
            TorConfigNodeFilter.checkCountryCodes(config);
            if(usesDataDirectory) {
                    DataDirectory.prepare(config.getDataDirectory());
            }
            directoryDownloader.start(directory);
            circuitManager.startBuildingCircuits();
            if(dashboard.isEnabledByProperty()) {
                    dashboard.startListening();
            }
            isStarted = true;
    }

    /** How long {@link #close()} waits for the threads to end. */
    static final long CLOSE_WAIT_MS = 10 * 1000;

    /**
     * Stop the client: close the SOCKS and HTTP ports, the circuits and the
     * connections to relays, and stop every thread of the client (since
     * 3.2.0 the threads that build circuits, open onion service circuits
     * and serve the dashboard as well).  Streams in use fail.  It returns
     * without waiting for the threads: see {@link #awaitTermination(long,
     * TimeUnit)} and {@link #close()}.  A stopped client cannot be started
     * again.  A client that was never started is stopped too (since 3.3.0):
     * what it holds from its construction, such as the thread that closes
     * idle connections and ports added with {@link #enableSocksListener(int)},
     * is released, and it cannot be started.  Nothing happens if the client
     * is stopped.
     */
    public synchronized void stop() {
        if(isStopped) {
            return;
        }
        try {
            socksListener.stop();
            dashboard.stop();
            directoryDownloader.stop();
            circuitManager.stopBuildingCircuits(true);
            directory.close();
            connectionCache.close();
        } catch (Exception e) {
            logger.warn("Unexpected exception while shutting down TorClient instance.", e);
        } finally {
            isStopped = true;
        }
    }

    /**
     * Wait for the threads of a stopped client to end.
     *
     * <p>Two kinds of thread may outlive it: those reading from connections
     * to relays, which end as their sockets close, and the threads that
     * look up the names of WebTunnel bridges, which are shared by every
     * client and end 30 seconds after their last lookup.  Neither keeps the
     * JVM from exiting.</p>
     *
     * @return true if the threads ended, false at the timeout or if the
     *     client was not stopped
     * @since 3.2.0
     */
    public boolean awaitTermination(long timeout, TimeUnit unit) throws InterruptedException {
        synchronized (this) {
            if(!isStopped) {
                return false;
            }
        }
        final long deadline = System.currentTimeMillis() + unit.toMillis(timeout);
        boolean ended = socksListener.awaitTermination(remaining(deadline));
        ended &= dashboard.awaitTermination(remaining(deadline));
        ended &= directoryDownloader.awaitTermination(remaining(deadline));
        ended &= circuitManager.awaitTermination(remaining(deadline));
        ended &= directory.awaitTermination(remaining(deadline));
        ended &= connectionCache.awaitTermination(remaining(deadline));
        return ended;
    }

    private static long remaining(long deadline) {
        return Math.max(0, deadline - System.currentTimeMillis());
    }

    /**
     * {@link #stop()} the client and wait up to 10 seconds for its threads
     * to end, for try-with-resources.  A client that was never started is
     * closed as well (since 3.3.0; 3.2.0 returned at once and left the
     * thread that closes idle connections running) and cannot be started
     * after this.  If the thread is interrupted while waiting, close()
     * returns with the interrupt status set.
     *
     * @since 3.2.0
     */
    @Override
    public void close() {
        stop();
        try {
            if(!awaitTermination(CLOSE_WAIT_MS, TimeUnit.MILLISECONDS)) {
                logger.debug("Some threads of the client were still running when close() returned");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Tell Orchid that the network changed, for example from Wi-Fi to
     * mobile data, or back online after a time without connectivity.  On
     * Android, call it from a <code>ConnectivityManager.NetworkCallback</code>
     * (<code>onAvailable()</code>, or <code>onLost()</code> of the network in
     * use).
     *
     * All connections to relays are closed, since connections made over
     * the old network would only fail when their TCP connections time out,
     * and the circuits on them are destroyed.  Entry guards that were found
     * unreachable are tried again.  New circuits are then built as usual;
     * streams open on the old circuits are closed.
     */
    public void notifyNetworkChanged() {
        ensureStarted();
        logger.info("Network changed: closing the connections to relays");
        circuitManager.networkChanged();
        directoryDownloader.networkChanged();
        connectionCache.closeAllConnections();
    }

    /**
     * Use new circuits for all streams opened from now on, so that new
     * activity cannot be linked through a shared exit relay with what was
     * done before: the "New identity" of a proxy app, or Tor's NEWNYM
     * signal.  Streams already open keep their circuits until they end.
     * Entry guards are kept, as in Tor.
     *
     * <p>As in Tor, a new identity takes effect at most once every 10
     * seconds: each one makes Orchid build new circuits, and a button
     * pressed again and again would otherwise keep building them.  A new
     * identity asked for sooner is not dropped but delayed until the 10
     * seconds have passed; those asked for while one is waiting are merged
     * into it.  An app can show the returned delay ("New identity in 7
     * seconds") or disable its button meanwhile.  Streams opened before the
     * delayed new identity takes effect may still use the old circuits.
     *
     * @return 0 if the new identity took effect now, or the milliseconds
     *         until it does
     * @since 2.8.0
     */
    public long newIdentity() {
        ensureStarted();
        return circuitManager.newIdentity();
    }

    /**
     * How far Orchid is in starting up, from 0 to 100, as reported to
     * {@link TorInitializationListener#initializationProgress}.  100 means
     * that Orchid is ready to open streams.
     *
     * @since 2.8.0
     */
    public int getBootstrapPercent() {
        return initializationTracker.getBootstrapState();
    }

    /**
     * The message for the current bootstrap step ("Loading relay
     * descriptors"), as reported to
     * {@link TorInitializationListener#initializationProgress}.
     *
     * @since 2.8.0
     */
    public String getBootstrapMessage() {
        return initializationTracker.getBootstrapMessage();
    }

    /**
     * A snapshot of the circuits Orchid has open or is building, for showing
     * to users.  The list does not change afterwards; call again for a new
     * one.  It holds no stream isolation keys (see {@link CircuitInfo}).
     * Do not call it on the main thread of an Android app: the first call
     * may load the GeoIP database for the country codes.  The relays are
     * sensitive: see {@link RelayInfo}.
     *
     * @since 2.8.0
     */
    public List<CircuitInfo> getCircuits() {
        return circuitManager.getCircuitInfo();
    }

    /**
     * A snapshot of the entry guards Orchid has sampled (guard-spec),
     * primary guards first in the order they are used.  Empty before the
     * guard state is loaded, when entry guards are not used, and with
     * bridges.  The guards identify the client for months: show them to the
     * user, but see {@link RelayInfo} for what not to do with them.  Not on
     * the main thread of an Android app, as {@link #getCircuits()}.
     *
     * @since 2.8.0
     */
    public List<GuardInfo> getEntryGuards() {
        return circuitManager.getEntryGuardInfo();
    }

    /**
     * Whether Orchid is dormant (Tor's dormant mode): it builds no circuits
     * in advance, downloads no directory information and has asked its
     * guards to stop padding, so that the device can rest.  It becomes
     * dormant after {@link TorConfig#getDormantClientTimeout()} without
     * client activity, or when {@link #setDormant(boolean)} says so, and
     * wakes up at the next stream request.
     *
     * @since 2.8.0
     */
    public boolean isDormant() {
        return circuitManager.isDormant();
    }

    /**
     * Become dormant now (<code>true</code>, Tor's SIGNAL DORMANT) or wake
     * up (<code>false</code>, SIGNAL ACTIVE).  Circuits that carry no
     * stream are closed; open streams keep working.  The next stream
     * request wakes Orchid up by itself, so an app need not call
     * <code>setDormant(false)</code> before using it: the request waits for
     * a circuit to be built, a few seconds, and longer if the consensus
     * expired while Orchid was dormant.
     *
     * <p>On Android, an app can make Orchid dormant when the user pauses it
     * or the device has no network, and wake it up when the user opens the
     * app, so that the first page loads quickly.
     *
     * @since 2.8.0
     */
    public void setDormant(boolean dormant) {
        ensureStarted();
        circuitManager.setDormant(dormant);
    }

    /**
     * Be told when Orchid becomes dormant or wakes up.
     *
     * @since 2.8.0
     */
    public void addDormantListener(DormantListener listener) {
        circuitManager.addDormantListener(listener);
    }

    /** @since 2.8.0 */
    public void removeDormantListener(DormantListener listener) {
        circuitManager.removeDormantListener(listener);
    }

    /**
     * How many bytes this client has sent and received since it was
     * created: the cells exchanged with relays, and the data of the
     * applications' streams.  See {@link TrafficInfo} for what each counter
     * includes.  Cheap: it reads four counters and may be called from any
     * thread, the main thread of an Android app included, for example once
     * a second to show the bandwidth.
     *
     * @since 2.8.0
     */
    /**
     * The protocols of the current consensus' required-client-protocols
     * line that this version of Orchid does not support: empty normally,
     * and when there is no consensus yet.  Tor refuses to run when this is
     * not empty; Orchid logs a warning and, since 3.0.0, refuses new
     * streams unless {@link TorConfig#setRequireClientProtocols(boolean)}
     * turned that off, so that the application can tell the user to
     * update.
     *
     * @since 2.11.0
     */
    public ProtocolVersions getMissingRequiredProtocols() {
        final ConsensusDocument c = directory.getCurrentConsensusDocument();
        return (c == null) ? ProtocolVersions.NONE : c.getRequiredClientProtocols().missingFrom(ProtocolVersions.ORCHID_CLIENT);
    }

    /**
     * The same for recommended-client-protocols: what the network would
     * like clients to support and Orchid does not.  Not empty is not an
     * error, but a client without them is easier to tell apart.
     *
     * @since 2.11.0
     */
    public ProtocolVersions getMissingRecommendedProtocols() {
        final ConsensusDocument c = directory.getCurrentConsensusDocument();
        return (c == null) ? ProtocolVersions.NONE : c.getRecommendedClientProtocols().missingFrom(ProtocolVersions.ORCHID_CLIENT);
    }

    /**
     * How many of the configured bridge lines have no fingerprint.  Orchid
     * trusts whatever relay answers at such a bridge's address on the
     * first connection, which anyone on the path to it, a censor included,
     * can impersonate; it says so in the log, but an application that does
     * not show Orchid's log should tell the user itself.  Bridge lines
     * handed out by the Tor Project all have one.
     *
     * @since 3.0.0
     */
    public int getBridgesWithoutFingerprint() {
        return Bridges.countWithoutFingerprint(config.getBridges());
    }

    /**
     * How many of the configured bridge lines cannot be used and are left
     * out: their pluggable transport is not registered, or it refuses
     * their arguments (a WebTunnel line with an empty url=, as
     * bridges.torproject.org sometimes hands out).  The log says why,
     * without the line; an application that does not show the log should
     * tell the user to get other bridges.
     *
     * @since 3.0.0
     */
    public int getUnusableBridges() {
        return Bridges.countUnusable(config);
    }

    /**
     * Failed connections to bridges, by reason, since the last connection
     * to a bridge that succeeded (empty then, and without bridges).  Each
     * attempt to reach a bridge, for its descriptor or for a circuit,
     * counts once.  No addresses or names: an application can tell the user
     * what blocks the bridges ("the bridge's name cannot be looked up: try
     * another DNS server or other bridges") without publishing them.
     *
     * @since 3.1.1
     */
    public java.util.Map<BridgeConnectionFailure, Integer> getBridgeConnectionFailures() {
        return connectionCache.getBridgeConnectionFailures();
    }

    /**
     * How far the local clock seems to be from the relays', in seconds:
     * positive if it is ahead, negative if it is behind.  It is the median
     * of what the last five different relays connected to directly said in
     * NETINFO, one value for each relay, and is empty until three of them
     * have, so that one relay (a bridge, say) cannot set it alone.
     * <p>
     * Tor needs a clock right to within about an hour: further out, the
     * consensus seems expired or not yet valid, and obfs4 bridges refuse
     * the handshake.  Through obfs4 bridges nothing is learned then, since
     * no connection completes; an application may show this when it is
     * known, and otherwise suggest checking the clock when obfs4 bridges
     * keep failing.  Orchid also warns in its log, at most once an hour,
     * when the skew is more than an hour.
     *
     * @since 3.4.0
     */
    public java.util.OptionalLong getClockSkew() {
        return connectionCache.getClockSkew();
    }

    public TrafficInfo getTrafficInfo() {
        return trafficCounter.getTrafficInfo();
    }

    public Directory getDirectory() {
        return directory;
    }

    public ConnectionCache getConnectionCache() {
        return connectionCache;
    }

    public CircuitManager getCircuitManager() {
        return circuitManager;
    }

    public void waitUntilReady() throws InterruptedException {
        readyLatch.await();
    }

    public void waitUntilReady(long timeout) throws InterruptedException, TimeoutException {
        if(!readyLatch.await(timeout, TimeUnit.MILLISECONDS)) {
            throw new TimeoutException();
        }
    }

    public Stream openExitStreamTo(String hostname, int port) throws InterruptedException, TimeoutException, OpenFailedException {
        ensureStarted();
        return circuitManager.openExitStreamTo(hostname, port);
    }

    /**
     * Open a stream on circuits used only by streams with the same
     * isolation key.  See {@link CircuitManager#openExitStreamTo(String, int, String)}.
     */
    public Stream openExitStreamTo(String hostname, int port, String isolationKey) throws InterruptedException, TimeoutException, OpenFailedException {
        ensureStarted();
        return circuitManager.openExitStreamTo(hostname, port, isolationKey);
    }

    /**
     * Look up the addresses of a host name through an exit relay, as Tor's
     * SOCKS RESOLVE does (RELAY_RESOLVE, tor-spec section 6.4): the name
     * never reaches the local resolver.  The circuit is chosen as for a
     * stream with this isolation key, so the lookup and the streams that
     * follow can share an exit.  Exits answer IPv4 and IPv6 addresses.
     *
     * <p>The lookup is retried on another exit after a timeout or a
     * transient failure of the exit's resolver, at most 3 of those, and
     * given up after <code>timeoutMillis</code> (0: 2 minutes).  An address
     * literal is answered at once.  Internal addresses and names (localhost)
     * are refused, as for streams (ClientRejectInternalAddress).
     *
     * <p>Since 3.3.0, internal addresses in the exit's answer (loopback,
     * private, link-local, unique local and the like, IPv4-mapped ones
     * included) are dropped, as C tor does: a site could otherwise make
     * its name point into this device or its LAN.  Except on a test network
     * ({@link TorConfig#getTestingTorNetwork()}).
     *
     * @throws OpenFailedException if the name does not exist, no exit could
     *         look it up, the exit answered with internal addresses only, or
     *         it is an onion address (which has none).
     * @throws TimeoutException after <code>timeoutMillis</code>.
     * @since 3.2.0
     */
    public ResolveResult resolve(String hostname, String isolationKey, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
        ensureStarted();
        return circuitManager.resolve(hostname, isolationKey, timeoutMillis);
    }

    /**
     * {@link #resolve(String, String, long)} without an isolation key and
     * with the default timeout.
     *
     * @since 3.2.0
     */
    public ResolveResult resolve(String hostname) throws InterruptedException, TimeoutException, OpenFailedException {
        return resolve(hostname, null, 0);
    }

    /**
     * Open a stream as {@link #openExitStreamTo(String, int, String)} does,
     * giving up after <code>timeoutMillis</code> (0: after 2 minutes, as
     * Tor's SocksTimeout).  A name that 3 exit relays cannot resolve fails
     * at once; since 3.6.1 so does a destination that 3 cannot connect to
     * (see {@link OpenFailedException#getEndReason()}).  Since 3.2.0 streams to onion services keep to the timeout
     * too.
     * See {@link CircuitManager#openExitStreamTo(String, int, String, long)}.
     *
     * @since 3.1.1
     */
    public Stream openExitStreamTo(String hostname, int port, String isolationKey, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
        ensureStarted();
        return circuitManager.openExitStreamTo(hostname, port, isolationKey, timeoutMillis);
    }

    /**
     * A SocketFactory whose sockets use circuits of their own, shared only
     * with sockets of factories with the same isolation key.
     */
    public SocketFactory getSocketFactory(String isolationKey) {
        return new OrchidSocketFactory(this, true, isolationKey);
    }

    /**
     * Open a stream with these options: an isolation key or circuits of
     * its own, an exit in some countries or one exit relay, a timeout.  See
     * {@link StreamOptions}.  Exit constraints do not apply to onion
     * services, which have no exit.
     *
     * @throws OpenFailedException as {@link #openExitStreamTo(String, int, String, long)},
     *         and at once if no relay in the consensus can be the exit asked for
     * @since 3.5.0
     */
    public Stream openExitStreamTo(String hostname, int port, StreamOptions options) throws InterruptedException, TimeoutException, OpenFailedException {
        ensureStarted();
        return circuitManager.openExitStreamTo(hostname, port, options);
    }

    /**
     * Fetch the descriptor of an onion service, or take the one held, and
     * say what it tells: single onion service, client authorization,
     * introduction points, congestion control, proof of work.  No circuit
     * to the service is made and nothing is sent to it, only to the
     * directories that hold its descriptor.  For tools that check onion
     * services; see {@link OnionServiceInfo}.
     *
     * @param timeoutMillis how long to wait (0: 2 minutes)
     * @throws OnionServiceConnectException with the stage at which it
     *         failed: a bad address, no descriptor, a descriptor for other
     *         clients (client authorization)
     * @throws TimeoutException after <code>timeoutMillis</code>
     * @since 3.5.0
     */
    public OnionServiceInfo getOnionServiceInfo(String onion, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
        ensureStarted();
        return circuitManager.getOnionServiceInfo(onion, timeoutMillis);
    }

    /**
     * As {@link #getOnionServiceInfo(String, long)}, but if
     * <code>refresh</code> is true the descriptor is fetched even if one is
     * held, which can be up to a few hours old: for a program that runs for
     * long and wants to see what has changed.  The new descriptor replaces
     * the one held; if none comes, that one stays for later streams.
     *
     * <p>Each call then asks the service's directories over new circuits:
     * once every few minutes is plenty, since services publish a new
     * descriptor about once an hour, or when their introduction points
     * change.
     *
     * @throws OnionServiceTimeoutException after <code>timeoutMillis</code>
     * @since 3.6.0
     */
    public OnionServiceInfo getOnionServiceInfo(String onion, boolean refresh, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
        ensureStarted();
        return circuitManager.getOnionServiceInfo(onion, refresh, timeoutMillis);
    }

    /**
     * Look up a name through an exit, as {@link #resolve(String, String, long)},
     * with these options.  The result names the exit that answered
     * ({@link ResolveResult#getExit()}).
     *
     * @since 3.5.0
     */
    public ResolveResult resolve(String hostname, StreamOptions options) throws InterruptedException, TimeoutException, OpenFailedException {
        ensureStarted();
        return circuitManager.resolve(hostname, options);
    }

    /**
     * A SocketFactory whose sockets make their streams with these options.
     * With {@link StreamOptions.Builder#freshCircuit()} every socket gets
     * circuits of its own.
     *
     * @since 3.5.0
     */
    public SocketFactory getSocketFactory(StreamOptions options) {
        return new OrchidSocketFactory(this, true, options);
    }

    /**
     * The circuit a stream goes over, as {@link #getCircuits()} describes
     * circuits: its relays, first hop first (for an exit stream the last is
     * the exit), with their fingerprints, addresses and countries.  Null if
     * the stream is not Orchid's.  Taken when called: a closed circuit is
     * described as closed.
     *
     * @since 3.5.0
     */
    public CircuitInfo getCircuitInfo(Stream stream) {
        if(stream == null || !(stream.getCircuit() instanceof com.subgraph.orchid.circuits.CircuitImpl)) {
            return null;
        }
        return ((com.subgraph.orchid.circuits.CircuitImpl) stream.getCircuit()).getInfo();
    }

    /**
     * The circuit a socket of {@link #getSocketFactory(StreamOptions)} (or
     * of another of Orchid's socket factories) goes over, or null if it is
     * not connected or not Orchid's.  See {@link #getCircuitInfo(Stream)}.
     *
     * @since 3.5.0
     */
    public CircuitInfo getCircuitInfo(java.net.Socket socket) {
        return getCircuitInfo(OrchidSocketFactory.getStream(socket));
    }

    private synchronized void ensureStarted() {
        if(!isStarted) {
            throw new IllegalStateException("Must call start() first");
        }
    }

    public void enableSocksListener(int port) {
        socksListener.addListeningPort(port);
    }

    /**
     * Accept HTTP CONNECT requests on <code>port</code> (Tor's
     * HTTPTunnelPort), for applications and settings that can use only an
     * HTTP proxy, such as the Wi-Fi proxy setting of Android.  Only CONNECT
     * is served, which is what clients use for https:// URLs; plain HTTP
     * requests are refused.  The port is bound like the SOCKS port (see
     * {@link TorConfig#getSocksListenAddress()}), is protected by the same
     * password if one is set ({@link TorConfig#setSocksPassword(String)}),
     * and isolates streams by the user name and password of the
     * <code>Proxy-Authorization</code> header as the SOCKS port does by the
     * SOCKS credentials.
     *
     * @since 2.8.0
     */
    public void enableHttpTunnelListener(int port) {
        socksListener.addHttpTunnelPort(port);
    }

    public void enableSocksListener() {
        enableSocksListener(9150);
    }

    /**
     * Accept SOCKS clients on a server socket that the caller has bound
     * and keeps, instead of a port that Orchid binds.  {@link #stop()}
     * stops accepting on it (it returns once this client no longer accepts
     * there, or after two seconds) but does not close it: the caller can
     * hand it to the next TorClient, and closes it when done.
     *
     * <p>This is for applications that restart the client, for instance to
     * apply new settings.  A port that Orchid binds is closed by stop() and
     * bound again by the next client, and in between any other program can
     * bind it (on Android, any app); the applications set to use the port
     * would then send their connections, host names and credentials to
     * that program, not to Tor.  Connections that arrive while no client
     * accepts wait in the socket's backlog.
     *
     * <p>Bind the socket to the loopback address, as Orchid does
     * ({@link TorConfig#getSocksListenAddress()} is not used here):
     * <pre>
     * ServerSocket s = new ServerSocket(9150, 50, InetAddress.getLoopbackAddress());
     * </pre>
     * While the client accepts on it, the socket's timeout
     * ({@link ServerSocket#setSoTimeout(int)}) is set to a fraction of a
     * second, so that the client can stop without closing it; the old
     * timeout is restored afterwards.
     *
     * @throws TorException if the socket is not bound, is closed, or its
     *         port is already in use by this client
     * @since 2.9.0
     */
    public void enableSocksListener(ServerSocket socket) {
        socksListener.addListeningSocket(socket);
    }

    /**
     * Pause or resume the SOCKS and HTTP tunnel ports, without stopping
     * the client: while paused they stay bound and refuse every new
     * connection with a TCP reset, so that the applications set up to use
     * the proxy fail at once, and no other program can take the ports and
     * receive what they send.  Connections accepted before go on.
     *
     * @since 2.10.0
     */
    public void setProxyPaused(boolean paused) {
        socksListener.setPaused(paused);
    }

    /**
     * Whether the ports are paused: see {@link #setProxyPaused(boolean)}.
     *
     * @since 2.10.0
     */
    /**
     * Pause the proxy ports as {@link #setProxyPaused(boolean)} does and,
     * if <code>closeOpen</code>, also close the connections they are
     * serving, so that nothing passes through the proxy any more.
     *
     * @since 2.11.0
     */
    public void setProxyPaused(boolean paused, boolean closeOpen) {
        setProxyPaused(paused);
        if(paused && closeOpen) {
            socksListener.closeConnections(null);
        }
    }

    /**
     * Close the connections that the proxy ports are serving for a
     * password profile of {@link TorConfig#setSocksPasswords(java.util.Map)}
     * ({@link ProxyStatistics#NO_PROFILE} for those without a profile's
     * password), or all of them if <code>profile</code> is null: for
     * example when the profile was removed or its password changed, since
     * a change of password only applies to new connections.  Returns how
     * many connections were closed.
     *
     * @since 2.11.0
     */
    public int closeProxyConnections(String profile) {
        return socksListener.closeConnections(profile);
    }

    /**
     * A new identity for one password profile only: the circuits its
     * streams used take no new streams, and its onion service circuits
     * are forgotten.  The streams of other profiles keep their circuits.
     * Unlike {@link #newIdentity()}, this is not limited in rate and does
     * not forget onion service descriptors.  Returns how many circuits
     * were retired.
     * <p>
     * The ports remember up to 1024 isolation keys per profile (with
     * IsolateDestAddr, one per destination host).  If a profile used more
     * since its last new identity, every circuit in use is retired, not
     * only the profile's (since 3.0.0; 2.11.0 left the older ones to
     * expire).  {@link ProxyStatistics#NO_PROFILE} also covers the
     * streams that the application opened itself without an isolation
     * key ({@link #getSocketFactory()}), which share those circuits.
     *
     * @since 2.11.0
     */
    public int newIdentity(String profile) {
        ensureStarted();
        return circuitManager.newIdentityForIsolationKeys(socksListener.takeIsolationKeys(profile));
    }

    public boolean isProxyPaused() {
        return socksListener.isPaused();
    }

    /**
     * As {@link #enableSocksListener(ServerSocket)}, for HTTP CONNECT
     * clients: see {@link #enableHttpTunnelListener(int)}.
     *
     * @since 2.9.0
     */
    public void enableHttpTunnelListener(ServerSocket socket) {
        socksListener.addHttpTunnelSocket(socket);
    }

    /**
     * What the SOCKS and HTTP tunnel ports have been asked since this client
     * started, in total and by password profile
     * ({@link TorConfig#setSocksPasswords(java.util.Map)}): above all, how
     * many requests gave an IP address instead of a host name, which means
     * that the application most likely looked the name up outside Tor.
     *
     * @since 2.9.0
     */
    public ProxyStatistics getProxyStatistics() {
        return socksListener.getStatistics();
    }

    public void enableDashboard() {
        if(!dashboard.isListening()) {
            dashboard.startListening();
        }
    }

    public void enableDashboard(int port) {
        dashboard.setListeningPort(port);
        enableDashboard();
    }

    public void disableDashboard() {
        if(dashboard.isListening()) {
            dashboard.stopListening();
        }
    }

    public void addInitializationListener(TorInitializationListener listener) {
        initializationTracker.addListener(listener);
    }

    public void removeInitializationListener(TorInitializationListener listener) {
        initializationTracker.removeListener(listener);
    }

    private TorInitializationListener createReadyFlagInitializationListener() {
        return new TorInitializationListener() {
            public void initializationProgress(String message, int percent) {}
            public void initializationCompleted() {
                readyLatch.countDown();
            }
        };
    }

    public static void main(String[] args) {
        final TorClient client = new TorClient();
        client.addInitializationListener(createInitalizationListner());
        client.start();
        client.enableSocksListener();
    }

    private static TorInitializationListener createInitalizationListner() {
        return new TorInitializationListener() {
            public void initializationProgress(String message, int percent) {
                logger.info(">>> [ "+ percent + "% ]: "+ message);
            }

            public void initializationCompleted() {
                logger.info("Tor is ready to go!");
            }
        };
    }

    private void verifyUnlimitedStrengthPolicyInstalled() {
        try {
            if(Cipher.getMaxAllowedKeyLength("AES") < 256) {
                final String message = "Unlimited Strength Jurisdiction Policy Files are required but not installed.";
                logger.fatal(message);
                throw new TorException(message);
            }
        } catch (NoSuchAlgorithmException e) {
            logger.fatal("No AES provider found");
            throw new TorException(e);
        }  catch (NoSuchMethodError e) {
            logger.info("Skipped check for Unlimited Strength Jurisdiction Policy Files");
        }
    }
}
