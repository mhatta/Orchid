package com.subgraph.orchid.connections;

import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLSocket;

import com.subgraph.orchid.BridgeConnectionFailure;
import com.subgraph.orchid.BridgeRouter;
import com.subgraph.orchid.Threading;
import com.subgraph.orchid.Connection;
import com.subgraph.orchid.ConnectionAbandonedException;
import com.subgraph.orchid.ConnectionCache;
import com.subgraph.orchid.ConnectionFailedException;
import com.subgraph.orchid.ConnectionHandshakeException;
import com.subgraph.orchid.ConnectionTimeoutException;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.circuits.TorInitializationTracker;
import com.subgraph.orchid.dashboard.DashboardRenderable;
import com.subgraph.orchid.dashboard.DashboardRenderer;
import com.subgraph.orchid.logging.Logger;
import com.subgraph.orchid.misc.TrafficCounter;

public class ConnectionCacheImpl implements ConnectionCache, DashboardRenderable {
    private static final Logger logger = Logger.getInstance(ConnectionCacheImpl.class);

    private class ConnectionTask implements Callable<ConnectionImpl> {

        private final Router router;
        private final boolean isDirectoryConnection;

        ConnectionTask(Router router, boolean isDirectoryConnection) {
            this.router = router;
            this.isDirectoryConnection = isDirectoryConnection;
        }

        public ConnectionImpl call() throws Exception {
            final SSLSocket socket = factory.createSocket();
            final ConnectionImpl conn = new ConnectionImpl(config, socket, router, initializationTracker, isDirectoryConnection, trafficCounter, factory);
            pendingConnections.add(conn);
            try {
                if(isClosed) {
                    conn.closeOnOurOwn();
                }
                try {
                    conn.connect();
                } catch (Exception e) {
                    if(conn.isClosedByOrchid()) {
                        // Neither the relay's nor the bridge's failure (3.6.0)
                        throw new ConnectionAbandonedException("Orchid closed the connection while it was being made");
                    }
                    final BridgeConnectionFailure failure = conn.getBridgeFailure();
                    if(failure != null) {
                        bridgeFailures.failed(failure);
                    }
                    throw e;
                }
                if(router instanceof BridgeRouter) {
                    bridgeFailures.succeeded();
                }
                clockSkew.record((router.getIdentityHash() != null) ? router.getIdentityHash() : router,
                        conn.getRemoteTimestamp(), conn.getNetinfoMillis());
                conn.setPaddingWanted(isPaddingWanted());
                return conn;
            } finally {
                pendingConnections.remove(conn);
            }
        }
    }

    private final BridgeFailureCounter bridgeFailures = new BridgeFailureCounter();
    private final ClockSkewTracker clockSkew = new ClockSkewTracker();

    @Override
    public java.util.OptionalLong getClockSkew() {
        return clockSkew.getSkew();
    }

    @Override
    public Map<BridgeConnectionFailure, Integer> getBridgeConnectionFailures() {
        return bridgeFailures.snapshot();
    }

    private class CloseIdleConnectionCheckTask implements Runnable {
        public void run() {
            for(Future<ConnectionImpl> f: activeConnections.values()) {
                if(f.isDone()) {
                    try {
                        final ConnectionImpl c = f.get();
                        c.idleCloseCheck();
                    } catch (Exception e) { 
                        //swallow
                    }
                }
            }
            for(ConnectionImpl c: retiredConnections) {
                try {
                    // At once: padding would keep it from ever being idle
                    c.closeIfUnused();
                    if(c.isClosed()) {
                        retiredConnections.remove(c);
                    }
                } catch (RuntimeException e) {
                    // It would end this periodic task
                    logger.warn("Error closing a connection: "+ e, e);
                }
            }
        }
    }

    private final ConcurrentMap<Router, Future<ConnectionImpl>> activeConnections = new ConcurrentHashMap<Router, Future<ConnectionImpl>>();
    /* Connections still in the TCP, TLS or link handshake, so that they can be closed too. */
    private final Set<ConnectionImpl> pendingConnections = Collections.newSetFromMap(new ConcurrentHashMap<ConnectionImpl, Boolean>());
    /* Connections taken out of activeConnections with circuits on them (replaceIfSilent) */
    private final Set<ConnectionImpl> retiredConnections = Collections.newSetFromMap(new ConcurrentHashMap<ConnectionImpl, Boolean>());
    private final ConnectionSocketFactory factory = new ConnectionSocketFactory();
    /*
     * Daemon threads (3.3.0): the idle check is scheduled when the cache is
     * made, so a client that is made and never started or stopped must not
     * keep the JVM from exiting.
     */
    private final ScheduledExecutorService scheduledExecutor = Threading.newSingleThreadScheduledPool("Orchid connection cache");

    private final TorConfig config;
    private final TorInitializationTracker initializationTracker;
    private final TrafficCounter trafficCounter;
    private volatile boolean isClosed;
    private volatile boolean isDormant;


    public ConnectionCacheImpl(TorConfig config, TorInitializationTracker tracker) {
        this(config, tracker, new TrafficCounter());
    }

    public ConnectionCacheImpl(TorConfig config, TorInitializationTracker tracker, TrafficCounter trafficCounter) {
        this.config = config;
        this.trafficCounter = trafficCounter;
        this.initializationTracker = tracker;
        scheduledExecutor.scheduleAtFixedRate(new CloseIdleConnectionCheckTask(), 5000, 5000, TimeUnit.MILLISECONDS);
    }

    /* Padding is asked for unless it is turned off or Orchid is dormant. */
    boolean isPaddingWanted() {
        return config.getConnectionPadding() && !isDormant;
    }

    @Override
    public void setDormant(boolean dormant) {
        isDormant = dormant;
        final boolean wanted = isPaddingWanted();
        for(Future<ConnectionImpl> f: activeConnections.values()) {
            if(f.isDone()) {
                try {
                    f.get().setPaddingWanted(wanted);
                } catch (Exception e) {
                    // A failed connection: nothing to tell.
                }
            }
        }
        for(ConnectionImpl c: retiredConnections) {
            c.setPaddingWanted(wanted);
        }
    }

    @Override
    public void close() {
        if(isClosed) {
            return;
        }
        isClosed = true;
        closeConnections();
        scheduledExecutor.shutdownNow();
    }

    @Override
    public boolean awaitTermination(long timeoutMillis) throws InterruptedException {
        return scheduledExecutor.awaitTermination(timeoutMillis, TimeUnit.MILLISECONDS);
    }

    /**
     * Close every connection to a relay, including those still being
     * opened, and keep the cache open.  Circuits on the closed connections
     * are destroyed, so new ones are built on new connections.  Used when
     * the network changes: connections made over the old network would
     * otherwise only fail when their TCP connections time out.
     */
    @Override
    public void closeAllConnections() {
        if(isClosed) {
            return;
        }
        closeConnections();
    }

    private void closeConnections() {
        for(Map.Entry<Router, Future<ConnectionImpl>> entry: activeConnections.entrySet()) {
            final Future<ConnectionImpl> f = entry.getValue();
            activeConnections.remove(entry.getKey(), f);
            if(f.isDone()) {
                try {
                    f.get().closeOnOurOwn();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    logger.warn("Unexpected interruption while closing connection");
                } catch (CancellationException e) {
                    // nothing to close
                } catch (ExecutionException e) {
                    // the connection failed and has no socket open
                }
            }
        }
        for(ConnectionImpl conn: retiredConnections) {
            retiredConnections.remove(conn);
            conn.closeOnOurOwn();
        }
        // Closing the socket makes a connection in progress fail at once.
        for(ConnectionImpl conn: pendingConnections) {
            conn.closeOnOurOwn();
        }
    }

    @Override
    public boolean isClosed() {
        return isClosed;
    }

    @Override
    public boolean replaceIfSilent(Connection connection, long sinceNanos) {
        for(Map.Entry<Router, Future<ConnectionImpl>> entry: activeConnections.entrySet()) {
            final Future<ConnectionImpl> f = entry.getValue();
            if(!f.isDone()) {
                continue;
            }
            final ConnectionImpl c;
            try {
                c = f.get();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            } catch (CancellationException e) {
                continue;
            } catch (ExecutionException e) {
                continue;
            }
            if(c == connection) {
                if(c.hasReceivedSince(sinceNanos)) {
                    return false;
                }
                // First in the set, so that close() finds it in one or the other
                retiredConnections.add(c);
                if(activeConnections.remove(entry.getKey(), f)) {
                    logger.info("No answer on the connection to "+ c.getRouter() +"; the next circuit makes another");
                }
                return true;
            }
        }
        // Another circuit found it silent before, or it is closed
        return retiredConnections.contains(connection) || connection.isClosed();
    }

    public Connection getConnectionTo(Router router, boolean isDirectoryConnection) throws InterruptedException, ConnectionTimeoutException, ConnectionFailedException, ConnectionHandshakeException {
        if(isClosed) {
            throw new IllegalStateException("ConnectionCache has been closed");
        }
        logger.debug("Get connection to "+ router);
        while(true) {
            Future<ConnectionImpl> f = getFutureFor(router, isDirectoryConnection);
            try {
                Connection c = f.get();
                if(c.isClosed()) {
                    activeConnections.remove(router, f);
                } else {
                    return c;
                }
            } catch (CancellationException e) {
                activeConnections.remove(router, f);
            } catch (ExecutionException e) {
                activeConnections.remove(router, f);
                final Throwable t = e.getCause();
                if(t instanceof ConnectionTimeoutException) {
                    throw (ConnectionTimeoutException) t;
                } else if(t instanceof ConnectionFailedException) {
                    throw (ConnectionFailedException) t;
                } else if(t instanceof ConnectionHandshakeException) {
                    throw (ConnectionHandshakeException) t;
                }
                throw new RuntimeException("Unexpected exception: "+ e, e);
            }
        }
    }

    private Future<ConnectionImpl> getFutureFor(Router router, boolean isDirectoryConnection) {
        Future<ConnectionImpl> f = activeConnections.get(router);
        if(f != null) {
            return f;
        }
        return createFutureForIfAbsent(router, isDirectoryConnection);
    }

    private Future<ConnectionImpl> createFutureForIfAbsent(Router router, boolean isDirectoryConnection) {
        final Callable<ConnectionImpl> task = new ConnectionTask(router, isDirectoryConnection);
        final FutureTask<ConnectionImpl> futureTask = new FutureTask<ConnectionImpl>(task);

        final Future<ConnectionImpl> f = activeConnections.putIfAbsent(router, futureTask);
        if(f != null) {
            return f;
        }

        futureTask.run();
        return futureTask;
    }

    @Override
    public void dashboardRender(DashboardRenderer renderer, PrintWriter writer, int flags) throws IOException {
        if((flags & DASHBOARD_CONNECTIONS) == 0) {
            return;
        }
        printDashboardBanner(writer, flags);
        for(Connection c: getActiveConnections()) {
            if(!c.isClosed()) {
                renderer.renderComponent(writer, flags, c);
            }
        }
        writer.println();
    }

    private void printDashboardBanner(PrintWriter writer, int flags) {
        final boolean verbose = (flags & DASHBOARD_CONNECTIONS_VERBOSE) != 0;
        if(verbose) {
            writer.println("[Connection Cache (verbose)]");
        } else {
            writer.println("[Connection Cache]");
        }
        writer.println();
    }

    List<Connection> getActiveConnections() {
        final List<Connection> cs = new ArrayList<Connection>();
        for(Future<ConnectionImpl> future: activeConnections.values()) {
            addConnectionFromFuture(future, cs);
        }
        return cs;
    }

    private void addConnectionFromFuture(Future<ConnectionImpl> future, List<Connection> connectionList) {
        try {
            if(future.isDone() && !future.isCancelled()) {
                connectionList.add(future.get());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException e) {
            //swallow
        }
    }
}
