package com.subgraph.orchid.connections;

import java.net.Socket;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

import javax.net.ssl.SSLSocket;

import com.subgraph.orchid.transport.Transport;
import com.subgraph.orchid.transport.TransportException;
import com.subgraph.orchid.BridgeConnectionFailure;
import com.subgraph.orchid.BridgeRouter;
import com.subgraph.orchid.Cell;
import com.subgraph.orchid.Circuit;
import com.subgraph.orchid.Connection;
import com.subgraph.orchid.ConnectionFailedException;
import com.subgraph.orchid.ConnectionHandshakeException;
import com.subgraph.orchid.ConnectionIOException;
import com.subgraph.orchid.ConnectionTimeoutException;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.Threading;
import com.subgraph.orchid.Tor;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.TorInitializationTracker;
import com.subgraph.orchid.circuits.cells.CellImpl;
import com.subgraph.orchid.crypto.TorRandom;
import com.subgraph.orchid.dashboard.DashboardRenderable;
import com.subgraph.orchid.dashboard.DashboardRenderer;
import com.subgraph.orchid.logging.Logger;
import com.subgraph.orchid.misc.SocketDeadline;
import com.subgraph.orchid.logging.SafeLogging;
import com.subgraph.orchid.misc.TrafficCounter;

/**
 * This class represents a transport link between two onion routers or
 * between an onion proxy and an entry router.
 *
 */
public class ConnectionImpl implements Connection, DashboardRenderable {
    private static final Logger logger = Logger.getInstance(ConnectionImpl.class);
    private final static int CONNECTION_IDLE_TIMEOUT = 5 * 60 * 1000; // 5 minutes
    private final static int DEFAULT_CONNECT_TIMEOUT = 5000;
    /*
     * A pluggable transport does more in its time than a TCP connection:
     * WebTunnel looks up a name, connects, and does TLS and an HTTP request,
     * and obfs4 its handshake.  With the 5 seconds above (up to 3.5.0) a
     * bridge on a slow network was given up while it was still answering.
     */
    private final static int TRANSPORT_CONNECT_TIMEOUT = 15000;
    /*
     * How long the TLS handshake and the Tor link handshake (VERSIONS,
     * CERTS, AUTH_CHALLENGE, NETINFO) may take together.  Before there was
     * no limit: a relay that accepted the TCP connection and then said
     * nothing held the connecting thread, and every thread waiting for a
     * connection to that relay, for ever.
     */
    final static long DEFAULT_HANDSHAKE_TIMEOUT = 30 * 1000;
    private final static Cell connectionClosedSentinel = CellImpl.createCell(0, 0);

    private final TorConfig config;
    /* Replaced by a TLS socket over the transport's socket when the router is a bridge with a pluggable transport */
    private volatile SSLSocket socket;
    /* For bridges with a pluggable transport; null in tests */
    private final ConnectionSocketFactory layeredSocketFactory;
    private InputStream input;
    private OutputStream output;
    private final Router router;
    private final Map<Integer, Circuit> circuitMap;
    private final BlockingQueue<Cell> connectionControlCells;
    private final TorInitializationTracker initializationTracker;
    private final boolean isDirectoryConnection;
    /* Counts the bytes of the cells read from and written to the relay. */
    private final TrafficCounter trafficCounter;

    /*
     * Circuit ids are 4 bytes wide (link protocol 4 and later), and the side
     * that opened the connection sets the most significant bit (tor-spec
     * section 5.1.1).  Only the lower 31 bits are counted here.
     */
    private final static int CIRCID_INITIATOR_BIT = 0x80000000;
    private final static int CIRCID_COUNTER_MAX = 0x7FFFFFFF;

    /*
     * The link protocol version agreed on in the VERSIONS exchange, or 0
     * before it has been agreed on.  It is set by the cell reading thread
     * as soon as the VERSIONS cell arrives, because the width of the
     * circuit id of the cells that follow depends on it.
     */
    private volatile int linkProtocolVersion;

    private int currentId = 1;
    private boolean isConnected;
    private volatile boolean isClosed;
    private final Thread readCellsThread;
    private final ReentrantLock connectLock = Threading.lock("connect");
    private final ReentrantLock circuitsLock = Threading.lock("circuits");
    private final ReentrantLock outputLock = Threading.lock("output");
    private final AtomicLong lastActivity = new AtomicLong();
    private volatile long handshakeTimeout = DEFAULT_HANDSHAKE_TIMEOUT;
    private volatile long handshakeDeadline;

    /*
     * The link handshake cells (VERSIONS, CERTS, AUTH_CHALLENGE, NETINFO)
     * are queued for the handshake.  A relay sends each of them once, so a
     * few places are enough; a relay that sends more, or sends any of them
     * after the handshake, breaks the protocol, and the connection is
     * closed.  The queue used to have no limit and to keep accepting them
     * after the handshake, when nobody takes them out any more, so that a
     * relay could fill the heap with 64 KiB CERTS cells.
     */
    final static int MAX_QUEUED_CONTROL_CELLS = 8;
    private volatile boolean handshakeComplete;

    /*
     * Cells for a circuit that is not on this connection are dropped.  Some
     * arrive normally, for a circuit we have just destroyed; they are
     * counted and reported at most once a minute, so that a relay cannot
     * fill the log with them.
     */
    private final static long UNKNOWN_CIRCUIT_LOG_INTERVAL = 60 * 1000;
    private int unknownCircuitCells;
    private long unknownCircuitLogTime;

    /*
     * Link padding (padding-spec, section 2): a guard sends a PADDING cell
     * on a quiet connection every 1.5 to 9.5 seconds unless the client asks
     * it not to with PADDING_NEGOTIATE STOP, and START (with zero timeouts:
     * the guard's own consensus values) asks it to pad again.  Each cell
     * can wake a mobile device's radio.  The cell exists from link protocol
     * 5 on.  paddingWanted is what the cache wants for the connection;
     * paddingStopped is what the relay has last been told.
     */
    final static int PADDING_NEGOTIATE_VERSION = 0;
    final static int PADDING_COMMAND_STOP = 1;
    final static int PADDING_COMMAND_START = 2;
    private final Object paddingLock = new Object();
    private boolean paddingWanted = true;
    private boolean paddingStopped;


    public ConnectionImpl(TorConfig config, SSLSocket socket, Router router, TorInitializationTracker tracker, boolean isDirectoryConnection) {
        this(config, socket, router, tracker, isDirectoryConnection, new TrafficCounter());
    }

    public ConnectionImpl(TorConfig config, SSLSocket socket, Router router, TorInitializationTracker tracker, boolean isDirectoryConnection, TrafficCounter trafficCounter) {
        this(config, socket, router, tracker, isDirectoryConnection, trafficCounter, null);
    }

    ConnectionImpl(TorConfig config, SSLSocket socket, Router router, TorInitializationTracker tracker, boolean isDirectoryConnection, TrafficCounter trafficCounter, ConnectionSocketFactory layeredSocketFactory) {
        this.layeredSocketFactory = layeredSocketFactory;
        this.config = config;
        this.trafficCounter = trafficCounter;
        this.socket = socket;
        this.router = router;
        this.circuitMap = new HashMap<Integer, Circuit>();
        this.readCellsThread = new Thread(createReadCellsRunnable());
        this.readCellsThread.setDaemon(true);
        this.connectionControlCells = new LinkedBlockingQueue<Cell>(MAX_QUEUED_CONTROL_CELLS);
        this.initializationTracker = tracker;
        this.isDirectoryConnection = isDirectoryConnection;
        initializeCurrentCircuitId();
    }

    private void initializeCurrentCircuitId() {
        final TorRandom random = new TorRandom();
        currentId = random.nextInt(CIRCID_COUNTER_MAX) + 1;
    }

    @Override
    public Router getRouter() {
        return router;
    }

    @Override
    public boolean isClosed() {
        return isClosed;
    }

    @Override
    public int bindCircuit(Circuit circuit) {
        circuitsLock.lock();
        try {
            while(circuitMap.containsKey(currentId | CIRCID_INITIATOR_BIT)) {
                incrementNextId();
            }
            final int id = currentId | CIRCID_INITIATOR_BIT;
            incrementNextId();
            circuitMap.put(id, circuit);
            return id;
        } finally {
            circuitsLock.unlock();
        }
    }

    private void incrementNextId() {
        currentId++;
        if(currentId > CIRCID_COUNTER_MAX || currentId <= 0){
                currentId = 1;
        }
    }

    /*
     * Why the last attempt to connect to a bridge failed, for
     * TorClient#getBridgeConnectionFailures(); null if it did not fail, was
     * interrupted, or the router is not a bridge.
     */
    private volatile BridgeConnectionFailure bridgeFailure;
    /* The socket (or the transport's) is connected: what fails now is TLS or the link handshake */
    private volatile boolean socketConnected;
    private volatile InetAddress connectedAddress;

    /* The relay's time from NETINFO, in seconds (0: none), and ours then. */
    private volatile long remoteTimestamp;
    private volatile long netinfoMillis;

    long getRemoteTimestamp() {
        return remoteTimestamp;
    }

    long getNetinfoMillis() {
        return netinfoMillis;
    }

    BridgeConnectionFailure getBridgeFailure() {
        return bridgeFailure;
    }

    private void noteFailure(Exception e) {
        if(router instanceof BridgeRouter) {
            bridgeFailure = classifyFailure(e, socketConnected, ((BridgeRouter) router).getTransportName() != null);
        }
    }

    static BridgeConnectionFailure classifyFailure(Exception e, boolean socketConnected, boolean throughTransport) {
        if(e instanceof SocketTimeoutException) {
            return BridgeConnectionFailure.TIMEOUT;
        }
        if(socketConnected) {
            return BridgeConnectionFailure.LINK;
        }
        if(e instanceof TransportException) {
            return ((TransportException) e).getFailure();
        }
        return throughTransport ? BridgeConnectionFailure.TRANSPORT : BridgeConnectionFailure.CONNECT;
    }

    void connect() throws ConnectionFailedException, ConnectionTimeoutException, ConnectionHandshakeException {
        connectLock.lock();
        try {
            if(isConnected) {
                return;
            }
            /*
             * Whatever goes wrong, the socket is closed: a failed attempt
             * used to leave it open, together with its cell reading thread.
             */
            boolean connected = false;
            try {
                doConnect();
                connected = true;
            } catch (SocketTimeoutException e) {
                noteFailure(e);
                throw new ConnectionTimeoutException();
            } catch (java.io.InterruptedIOException e) {
                Thread.currentThread().interrupt();
                throw new ConnectionFailedException("Connection interrupted");
            } catch (IOException e) {
                noteFailure(e);
                throw new ConnectionFailedException(e.getClass().getName() + " : "+ SafeLogging.addresses(e.getMessage()));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new ConnectionHandshakeException("Handshake interrupted");
            } catch (ConnectionHandshakeException e) {
                noteFailure(e);
                throw e;
            } catch (ConnectionIOException e) {
                noteFailure(e);
                throw new ConnectionFailedException(SafeLogging.addresses(e.getMessage()));
            } catch (RuntimeException e) {
                noteFailure(e);
                throw new ConnectionHandshakeException("Handshake failed: "+ e);
            } finally {
                if(!connected) {
                    closeSocket();
                }
            }
            isConnected = true;
        } finally {
            connectLock.unlock();
        }
    }

    private void doConnect() throws IOException, InterruptedException, ConnectionIOException {
        handshakeDeadline = System.currentTimeMillis() + handshakeTimeout;
        bridgeFailure = null;
        socketConnected = false;
        connectSocket();
        socketConnected = true;
        /*
         * The TLS handshake is completed here, under a read timeout, rather
         * than on the first write of a cell, which could block for ever.
         * The timeout is lifted before the cell reading thread starts, which
         * may then wait as long as the relay is quiet.
         */
        socket.setSoTimeout((int) Math.max(1, remainingHandshakeTime()));
        // The read timeout alone starts again with each byte (3.6.0)
        final SocketDeadline limit = SocketDeadline.start(handshakeDeadline, new java.io.Closeable() {
            public void close() {
                closeSocket();
            }
        });
        try {
            socket.startHandshake();
        } catch (IOException e) {
            if(limit.end()) {
                throw new SocketTimeoutException("TLS handshake timed out");
            }
            throw e;
        } finally {
            limit.end();
        }
        socket.setSoTimeout(0);
        socket.setKeepAlive(true);
        final ConnectionHandshake handshake = ConnectionHandshake.createHandshake(config, this, socket);
        input = new CountingStreams.In(socket.getInputStream(), trafficCounter);
        output = new CountingStreams.Out(socket.getOutputStream(), trafficCounter);
        readCellsThread.start();
        handshake.runHandshake();
        netinfoMillis = System.currentTimeMillis();
        remoteTimestamp = handshake.getRemoteTimestamp() & 0xFFFFFFFFL;
        handshakeComplete = true;
        updateLastActivity();
        // Right after NETINFO, as padding-spec says.
        negotiatePadding();
    }

    /**
     * Ask the relay to stop padding this connection, or to pad it again.
     * Only a change is sent, and only on link protocol 5 and later; before
     * the handshake completes the wish is recorded and sent after it.
     */
    void setPaddingWanted(boolean wanted) {
        synchronized(paddingLock) {
            paddingWanted = wanted;
        }
        if(handshakeComplete) {
            negotiatePadding();
        }
    }

    boolean isPaddingStopped() {
        synchronized(paddingLock) {
            return paddingStopped;
        }
    }

    /**
     * The PADDING_NEGOTIATE command to send, or 0 for none: STOP when
     * padding is not wanted and the relay has not been told, START when it
     * is wanted again after a STOP, and nothing before link protocol 5.
     */
    static int paddingCommandToSend(boolean wanted, boolean stopped, int linkProtocolVersion) {
        if(linkProtocolVersion < 5 || wanted != stopped) {
            return 0;
        }
        return wanted ? PADDING_COMMAND_START : PADDING_COMMAND_STOP;
    }

    private void negotiatePadding() {
        synchronized(paddingLock) {
            final int command = paddingCommandToSend(paddingWanted, paddingStopped, linkProtocolVersion);
            if(isClosed || command == 0) {
                return;
            }
            final boolean stop = (command == PADDING_COMMAND_STOP);
            try {
                sendCell(createPaddingNegotiateCell(command));
                paddingStopped = stop;
                logger.debug((stop ? "Asked "+ router +" to stop padding" : "Asked "+ router +" to pad again") +" on "+ this);
            } catch (ConnectionIOException e) {
                logger.debug("Could not send PADDING_NEGOTIATE to "+ router +": "+ e.getMessage());
            }
        }
    }

    /* tor-spec 7.2: version, command, ito_low_ms, ito_high_ms (0: the relay's defaults). */
    static Cell createPaddingNegotiateCell(int command) {
        final Cell cell = CellImpl.createCell(0, Cell.PADDING_NEGOTIATE);
        cell.putByte(PADDING_NEGOTIATE_VERSION);
        cell.putByte(command);
        cell.putShort(0);
        cell.putShort(0);
        return cell;
    }

    /** Milliseconds left before the handshake deadline (0 when it has passed). */
    long remainingHandshakeTime() {
        return Math.max(0, handshakeDeadline - System.currentTimeMillis());
    }

    /* For tests. */
    void setHandshakeTimeout(long millis) {
        handshakeTimeout = millis;
    }

    private void connectSocket() throws IOException {
        if(initializationTracker != null) {
            if(isDirectoryConnection) {
                initializationTracker.notifyEvent(Tor.BOOTSTRAP_STATUS_CONN_DIR);
            } else {
                initializationTracker.notifyEvent(Tor.BOOTSTRAP_STATUS_CONN_OR);
            }
        }

        final String transportName = (router instanceof BridgeRouter) ? ((BridgeRouter) router).getTransportName() : null;
        if(transportName == null) {
            final InetSocketAddress first = routerToSocketAddress(router);
            try {
                socket.connect(first, DEFAULT_CONNECT_TIMEOUT);
            } catch (java.io.InterruptedIOException e) {
                if(!(e instanceof SocketTimeoutException)) {
                    throw e;
                }
                connectOtherFamily(first, e);
            } catch (IOException e) {
                connectOtherFamily(first, e);
            }
        } else {
            connectThroughTransport(transportName);
        }

        if(initializationTracker != null) {
            if(isDirectoryConnection) {
                initializationTracker.notifyEvent(Tor.BOOTSTRAP_STATUS_HANDSHAKE_DIR);
            } else {
                initializationTracker.notifyEvent(Tor.BOOTSTRAP_STATUS_HANDSHAKE_OR);
            }
        }
    }

    /*
     * The relay's address of the other family, when the first could not be
     * reached and the configuration allows both (3.5.0): a network with
     * broken IPv6 and ClientPreferIPv6ORPort 1, or the reverse, used to fail
     * the relay outright.  The TLS of the link then runs over a plain socket,
     * as over a transport's.  Bridges have one address, their line's.
     */
    private void connectOtherFamily(InetSocketAddress first, IOException failure) throws IOException {
        final InetSocketAddress other = OrAddressChooser.otherFamily(router, config, first);
        if(other == null || layeredSocketFactory == null || isClosed) {
            throw failure;
        }
        logger.debug("Could not reach "+ SafeLogging.relay(router) +" over IPv"+ (first.getAddress() instanceof java.net.Inet6Address ? 6 : 4)
                +", trying its other address");
        final Socket raw = new Socket();
        try {
            raw.connect(other, DEFAULT_CONNECT_TIMEOUT);
        } catch (IOException e) {
            raw.close();
            throw failure;
        }
        connectedAddress = other.getAddress();
        final SSLSocket unused = socket;
        socket = layeredSocketFactory.createLayeredSocket(raw, other.getAddress().getHostAddress(), other.getPort());
        unused.close();
        if(isClosed) {
            socket.close();
            throw new IOException("connection closed");
        }
    }

    /*
     * A bridge with a pluggable transport: the transport connects, and the
     * TLS of the link runs over its socket.
     */
    private void connectThroughTransport(String transportName) throws IOException {
        final Transport transport = config.getTransport(transportName);
        if(transport == null) {
            throw new TransportException(BridgeConnectionFailure.TRANSPORT, "the pluggable transport \""+ transportName +"\" of this bridge is not registered");
        }
        if(layeredSocketFactory == null) {
            throw new IOException("no TLS socket factory for pluggable transports");
        }
        final InetSocketAddress address = routerToSocketAddress(router);
        final Socket raw = transport.connect(address, ((BridgeRouter) router).getTransportArguments(), TRANSPORT_CONNECT_TIMEOUT);
        if(raw == null || !raw.isConnected()) {
            throw new TransportException(BridgeConnectionFailure.TRANSPORT, "the pluggable transport \""+ transportName +"\" did not connect");
        }
        final SSLSocket unused = socket;
        socket = layeredSocketFactory.createLayeredSocket(raw, address.getAddress().getHostAddress(), address.getPort());
        unused.close();
        if(isClosed) {
            socket.close();
            throw new IOException("connection closed");
        }
    }

    /*
     * The relay's IPv4 or IPv6 ORPort, as ClientUseIPv4, ClientUseIPv6 and
     * ClientPreferIPv6ORPort choose; a bridge's line address.
     */
    private InetSocketAddress routerToSocketAddress(Router router) throws IOException {
        final InetSocketAddress address = OrAddressChooser.choose(router, config);
        if(address == null) {
            throw new java.net.NoRouteToHostException("No address of this relay may be used (ClientUseIPv4, ClientUseIPv6)");
        }
        connectedAddress = address.getAddress();
        return address;
    }

    /** The address the connection went to (for NETINFO), or null before it did. */
    InetAddress getConnectedAddress() {
        return connectedAddress;
    }

    public void sendCell(Cell cell) throws ConnectionIOException  {
        if(!socket.isConnected()) {
            throw new ConnectionIOException("Cannot send cell because connection is not connected");
        }
        updateLastActivity();
        outputLock.lock();
        try {
            try {
                output.write(CellImpl.toWireBytes(cell, wireCircIdLengthFor(cell)));
            } catch (IOException e) {
                logger.debug("IOException writing cell to connection "+ e.getMessage());
                closeSocket();
                throw new ConnectionIOException(e.getClass().getName() + " : "+ e.getMessage());
            }
        } finally {
            outputLock.unlock();
        }
    }

    private Cell recvCell() throws ConnectionIOException {
        try {
            return CellImpl.readFromInputStream(input, wireCircIdLength());
        } catch(EOFException e) {
            closeSocket();
            throw new ConnectionIOException();
        } catch (IOException e) {
            if(!isClosed) {
                logger.debug("IOException reading cell from connection "+ this + " : "+ e.getMessage());
                closeSocket();
            }
            throw new ConnectionIOException(e.getClass().getName() + " " + e.getMessage());
        }
    }

    /**
     * The link protocol version agreed on with the relay, or 0 if the
     * VERSIONS exchange has not completed or found no common version.
     */
    int getLinkProtocolVersion() {
        return linkProtocolVersion;
    }

    /* The width of the circuit id field of cells on this connection. */
    private int wireCircIdLength() {
        return (linkProtocolVersion >= 4) ? Cell.CIRCID_LEN : Cell.WIRE_CIRCID_LEN_V3;
    }

    /* VERSIONS cells always have a 2 byte circuit id (tor-spec section 4.1). */
    private int wireCircIdLengthFor(Cell cell) {
        return (cell.getCommand() == Cell.VERSIONS) ? Cell.WIRE_CIRCID_LEN_V3 : wireCircIdLength();
    }

    /*
     * Runs in the cell reading thread, before the next cell is read: record
     * the link protocol version so that the following cells are read with
     * the right circuit id width.  The handshake checks the result.
     */
    private void processVersionsCell(Cell cell) {
        if(linkProtocolVersion == 0) {
            linkProtocolVersion = ConnectionHandshake.chooseLinkProtocolVersion(ConnectionHandshake.readVersions(cell));
        }
    }

    /* See Connection#isClosedByOrchid() */
    private volatile boolean closedByOrchid;

    @Override
    public boolean isClosedByOrchid() {
        return closedByOrchid;
    }

    /* Close it though the relay did nothing wrong, and remember that, unless it was closed already */
    void closeOnOurOwn() {
        if(!isClosed) {
            closedByOrchid = true;
        }
        closeSocket();
    }

    void closeSocket() {
        try {
            logger.debug("Closing connection to "+ this);
            isClosed = true;
            socket.close();
            isConnected = false;
        } catch (IOException e) {
            logger.warn("Error closing socket: "+ e.getMessage());
        }
    }

    private Runnable createReadCellsRunnable() {
        return new Runnable() {
            public void run() {
                try {
                    readCellsLoop();
                } catch(Exception e) {
                    logger.warn("Unhandled exception processing incoming cells on connection "+ e, e);
                }
            }
        };
    }

    private void readCellsLoop() {
        while(!Thread.interrupted()) {
            try {
                processCell( recvCell() );
            } catch(ConnectionIOException e) {
                signalClosedToHandshake();
                notifyCircuitsLinkClosed();
                return;
            } catch(TorException e) {
                logger.warn("Unhandled Tor exception reading and processing cells: "+ e.getMessage(), e);
            } catch(RuntimeException e) {
                /*
                 * A malformed cell (a BufferUnderflowException, say) used to
                 * end this thread silently, leaving the connection and its
                 * circuits open with nobody reading them.  Close it instead.
                 */
                logger.warn("Closing connection to "+ router +" after an unexpected error processing a cell: "+ e, e);
                closeSocket();
                signalClosedToHandshake();
                notifyCircuitsLinkClosed();
                return;
            }
        }
    }

    /* Wake up a handshake waiting for a link handshake cell. */
    private void signalClosedToHandshake() {
        if(!connectionControlCells.offer(connectionClosedSentinel)) {
            connectionControlCells.clear();
            connectionControlCells.offer(connectionClosedSentinel);
        }
    }

    /*
     * Every circuit on a closed connection is gone.  Destroy them so that
     * threads waiting on them (a circuit build, a stream read) notice now
     * instead of when their timeout expires.
     */
    private void notifyCircuitsLinkClosed() {
        final List<Circuit> circuits;
        circuitsLock.lock();
        try {
            circuits = new ArrayList<Circuit>(circuitMap.values());
        } finally {
            circuitsLock.unlock();
        }
        for(Circuit c: circuits) {
            try {
                c.destroyCircuit();
            } catch(RuntimeException e) {
                logger.debug("Exception destroying circuit after connection to "+ router + " closed: "+ e);
            }
        }
    }

    /**
     * The next connection control cell (VERSIONS, CERTS, AUTH_CHALLENGE,
     * NETINFO), or null if none arrives before the handshake deadline.
     */
    Cell readConnectionControlCell() throws ConnectionIOException {
        try {
            return connectionControlCells.poll(remainingHandshakeTime(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            closeSocket();
            throw new ConnectionIOException();
        }
    }

    /* For tests. */
    void setHandshakeComplete() {
        handshakeComplete = true;
    }

    /* System.nanoTime() of the last cell received; valid once hasReceived */
    private volatile long lastReceivedNanos;
    private volatile boolean hasReceived;

    /* Whether any cell, padding too, came on the connection since then (3.5.0) */
    boolean hasReceivedSince(long nanos) {
        return hasReceived && lastReceivedNanos - nanos > 0;
    }

    void processCell(Cell cell) throws ConnectionIOException {
        updateLastActivity();
        lastReceivedNanos = System.nanoTime();
        hasReceived = true;
        final int command = cell.getCommand();

        /* Inbound RELAY_EARLY goes to its circuit too, which closes itself. */
        if(command == Cell.RELAY || command == Cell.RELAY_EARLY) {
            processRelayCell(cell);
            return;
        }

        switch(command) {
        case Cell.VERSIONS:
            // The version first: the handshake thread checks it as soon as it takes the cell (3.3.0)
            processVersionsCell(cell);
            queueHandshakeCell(cell);
            break;
        case Cell.NETINFO:
        case Cell.CERTS:
        case Cell.AUTH_CHALLENGE:
            queueHandshakeCell(cell);
            break;

        case Cell.CREATED2:
        case Cell.CREATED_FAST:
        case Cell.DESTROY:
            processControlCell(cell);
            break;
        default:
            // Ignore everything else, including the PADDING and VPADDING
            // cells relays send on link protocol 5 connections.
            break;
        }
    }

    private void queueHandshakeCell(Cell cell) throws ConnectionIOException {
        final String name = handshakeCellName(cell.getCommand());
        if(handshakeComplete) {
            closeForProtocolViolation(name +" cell after the link handshake");
        }
        if(!connectionControlCells.offer(cell)) {
            closeForProtocolViolation("too many link handshake cells ("+ name +")");
        }
    }

    private static String handshakeCellName(int command) {
        switch(command) {
        case Cell.VERSIONS: return "VERSIONS";
        case Cell.CERTS: return "CERTS";
        case Cell.AUTH_CHALLENGE: return "AUTH_CHALLENGE";
        case Cell.NETINFO: return "NETINFO";
        default: return "command "+ command;
        }
    }

    private void closeForProtocolViolation(String reason) throws ConnectionIOException {
        logger.warn("Closing connection to "+ router +": protocol error, "+ reason);
        closeSocket();
        throw new ConnectionIOException("Protocol error: "+ reason);
    }

    private void processRelayCell(Cell cell) {
        Circuit circuit;
        circuitsLock.lock();
        try {
            circuit = circuitMap.get(cell.getCircuitId());
            if(circuit == null) {
                logUnknownCircuitCell(cell);
                return;
            }
        } finally {
            circuitsLock.unlock();
        }

        circuit.deliverRelayCell(cell);
    }

    /* Called with circuitsLock held. */
    private void logUnknownCircuitCell(Cell cell) {
        unknownCircuitCells++;
        final long now = System.currentTimeMillis();
        if(unknownCircuitLogTime != 0 && now - unknownCircuitLogTime < UNKNOWN_CIRCUIT_LOG_INTERVAL) {
            return;
        }
        logger.info("Dropped "+ unknownCircuitCells +" relay cell(s) for circuits that are not open on connection "+ this
                + " (the last for circuit id "+ Integer.toHexString(cell.getCircuitId()) +")");
        unknownCircuitCells = 0;
        unknownCircuitLogTime = now;
    }

    private void processControlCell(Cell cell) {
        Circuit circuit;
        circuitsLock.lock();
        try {
            circuit = circuitMap.get(cell.getCircuitId());
        } finally {
            circuitsLock.unlock();
        }

        if(circuit != null) {
            circuit.deliverControlCell(cell);
        }
    }

    void idleCloseCheck() {
        circuitsLock.lock();
        try {
            final boolean needClose =  (!isClosed && circuitMap.isEmpty() && getIdleMilliseconds() > CONNECTION_IDLE_TIMEOUT);
            if(needClose) {
                logger.debug("Closing connection to "+ this +" on idle timeout");
                closeOnOurOwn();
            }
        } finally {
            circuitsLock.unlock();
        }
    }

    /* For a connection that gets no new circuits (ConnectionCacheImpl#replaceIfSilent) */
    void closeIfUnused() {
        circuitsLock.lock();
        try {
            if(!isClosed && circuitMap.isEmpty()) {
                logger.debug("Closing connection to "+ this +", which was replaced");
                closeOnOurOwn();
            }
        } finally {
            circuitsLock.unlock();
        }
    }

    private void updateLastActivity() {
        lastActivity.set(System.currentTimeMillis());
    }

    private long getIdleMilliseconds() {
        if(lastActivity.get() == 0) {
            return 0;
        }
        return System.currentTimeMillis() - lastActivity.get();
    }

    @Override
    public void removeCircuit(Circuit circuit) {
        circuitsLock.lock();
        try {
            circuitMap.remove(circuit.getCircuitId());
        } finally {
            circuitsLock.unlock();
        }
    }

    @Override
    public String toString() {
        return "!" + SafeLogging.relay(router) + "!";
    }

    @Override
    public void dashboardRender(DashboardRenderer renderer, PrintWriter writer, int flags) throws IOException {
        final int circuitCount;
        circuitsLock.lock();
        try {
            circuitCount = circuitMap.size();
        } finally {
            circuitsLock.unlock();
        }
        if(circuitCount == 0 && (flags & DASHBOARD_CONNECTIONS_VERBOSE) == 0) {
            return;
        }
        writer.print("  [Connection router="+ router.getNickname());
        writer.print(" circuits="+ circuitCount);
        writer.print(" idle="+ (getIdleMilliseconds()/1000) + "s");
        writer.println("]");
    }
}
