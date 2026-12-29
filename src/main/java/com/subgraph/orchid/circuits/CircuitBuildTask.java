package com.subgraph.orchid.circuits;

import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.Connection;
import com.subgraph.orchid.ConnectionAbandonedException;
import com.subgraph.orchid.ConnectionCache;
import com.subgraph.orchid.ConnectionFailedException;
import com.subgraph.orchid.ConnectionHandshakeException;
import com.subgraph.orchid.ConnectionTimeoutException;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.Tor;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.path.PathSelectionFailedException;
import com.subgraph.orchid.logging.Logger;
import com.subgraph.orchid.logging.SafeLogging;

public class CircuitBuildTask implements Runnable {
    private static final Logger logger = Logger.getInstance(CircuitBuildTask.class);
    private final CircuitCreationRequest creationRequest;
    private final ConnectionCache connectionCache;
    private final TorInitializationTracker initializationTracker;
    private final CircuitImpl circuit;
    private final CircuitExtender extender;

    private Connection connection = null;
    private Router firstRouter = null;

    public CircuitBuildTask(CircuitCreationRequest request, ConnectionCache connectionCache) {
        this(request, connectionCache, null);
    }

    public CircuitBuildTask(CircuitCreationRequest request, ConnectionCache connectionCache, TorInitializationTracker initializationTracker) {
        this.creationRequest = request;
        this.connectionCache = connectionCache;
        this.initializationTracker = initializationTracker;
        this.circuit = request.getCircuit();
        this.extender = new CircuitExtender(request.getCircuit());
    }

    public void run() {
        try {
            circuit.notifyCircuitBuildStart();
            creationRequest.choosePath();
            logger.debug("Opening a new circuit to "+ pathToString(creationRequest));
            firstRouter = creationRequest.getPathElement(0);
            openEntryNodeConnection(firstRouter);
            buildCircuit(firstRouter);
            circuit.notifyCircuitBuildCompleted();
        } catch (ConnectionTimeoutException e) {
            creationRequest.firstHopConnectionFailed(firstRouter);
            connectionFailed("Timeout connecting to "+ firstRouter);
        } catch (ConnectionAbandonedException e) {
            // Not the guard's failure (3.6.0): it is tried again at once
            connectionFailed("Gave up connecting to "+ firstRouter +" : "+ e.getMessage());
        } catch (ConnectionFailedException e) {
            creationRequest.firstHopConnectionFailed(firstRouter);
            connectionFailed("Connection failed to "+ firstRouter + " : " + e.getMessage());
        } catch (ConnectionHandshakeException e) {
            creationRequest.firstHopConnectionFailed(firstRouter);
            connectionFailed("Handshake error connecting to "+ firstRouter + " : " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            circuitBuildFailed("Circuit building thread interrupted");
        } catch(PathSelectionFailedException e) { 
            circuitBuildFailed(e.getMessage());
        } catch (TorException e) {
            circuitBuildFailed(e.getMessage());
        } catch(Exception e) {
            if(connectionCache.isClosed()) {
                // The client stopped while the circuit was being built:
                // the connection cache refuses new connections (3.3.0)
                circuitBuildFailed("Orchid is stopping");
                logger.debug("Circuit build ended by the client stopping: "+ e);
            } else {
                circuitBuildFailed("Unexpected exception: "+ e);
                logger.warn("Unexpected exception while building circuit: "+ e, e);
            }
        }
    }

    private String pathToString(CircuitCreationRequest ccr) {
        final StringBuilder sb = new StringBuilder();
        sb.append("[");
        for(Router r: ccr.getPath()) {
            if(sb.length() > 1){
                sb.append(",");
            }
            sb.append(SafeLogging.relay(r));
        }
        sb.append("]");
        return sb.toString();
    }

    /*
     * First of all, since whoever hears of the failure may choose a guard for
     * another circuit at once (3.6.0).  Changes nothing if the guard was
     * blamed, or answered.
     */
    private void giveUpFirstHop() {
        creationRequest.firstHopGivenUp(firstRouter);
    }

    private void connectionFailed(String message) {
        giveUpFirstHop();
        creationRequest.connectionFailed(message);
        circuit.notifyCircuitBuildFailed();
    }

    private void circuitBuildFailed(String message) {
        giveUpFirstHop();
        creationRequest.circuitBuildFailed(message);
        circuit.notifyCircuitBuildFailed();
        if(connection != null) {
            circuit.sendDestroyIfOpen();
            connection.removeCircuit(circuit);
        }
    }

    private void openEntryNodeConnection(Router firstRouter) throws ConnectionTimeoutException, ConnectionFailedException, ConnectionHandshakeException, InterruptedException {
        connection = connectionCache.getConnectionTo(firstRouter, creationRequest.isDirectoryCircuit());
        circuit.bindToConnection(connection);
        creationRequest.connectionCompleted(connection);
    }

    private void buildCircuit(Router firstRouter) throws TorException {
        notifyInitialization();
        final CircuitNode firstNode;
        final long sentAt = System.nanoTime();
        try {
            firstNode = extender.createFirstHop(firstRouter);
        } catch (TorException e) {
            if(!isFailingOfGuard(e, sentAt)) {
                throw e;
            }
            /*
             * The guard accepted the connection but did not create the
             * hop: it is no more usable than one that cannot be reached
             * (as in Tor, a circuit that fails at the first hop counts
             * against the guard).
             */
            creationRequest.firstHopConnectionFailed(firstRouter);
            throw e;
        }
        creationRequest.firstHopCreated(firstRouter);
        creationRequest.nodeAdded(firstNode);

        final int length = creationRequest.getPathLength();
        final boolean exitCircuit = circuit instanceof ExitCircuitImpl;
        for(int i = 1; i < length; i++) {
            final boolean exitHop = exitCircuit && i == length - 1;
            final CircuitNode extendedNode = extender.extendTo(creationRequest.getPathElement(i), exitHop);
            creationRequest.nodeAdded(extendedNode);
        }
        if(!creationRequest.circuitBuiltForUse(firstRouter)) {
            circuit.markForClose();
            throw new TorException("Not using circuit through guard "+ SafeLogging.relay(firstRouter)
                    +": a primary guard may be reachable again");
        }
        creationRequest.circuitBuildCompleted(circuit);
        notifyDone();
    }

    /* An answer to CREATE2 is not late before this */
    final static long MIN_WAIT_MILLIS = 10 * 1000;
    private long minWaitMillis = MIN_WAIT_MILLIS;

    void setMinWaitForTests(long millis) {
        minWaitMillis = millis;
    }

    /*
     * Whether the first hop failed for something the guard did, so that it
     * counts against it (3.5.0): not because we closed the circuit, as a
     * conflux set does with its other legs when an exit makes it fail.
     * Else an exit could make the client give up its guards one by one for
     * others (as Tor, since 0.4.9.13, TROVE-2026-030, -038 and -041).
     *
     * No answer on a connection on which nothing at all came since is no
     * failing of the guard's either, but a sign that the connection is
     * dead, which after the network was away TCP may take many minutes to
     * notice.  The next circuit makes another, and if that fails it counts.
     * As Tor since 0.4.9.14 (bug 41412), not for a circuit that had little
     * time left to wait, nor on a connection that works: each new one shows
     * to whoever watches the guard.
     */
    private boolean isFailingOfGuard(TorException e, long sentAt) {
        if(Thread.currentThread().isInterrupted()) {
            return false;
        }
        if(connection.isClosedByOrchid()) {
            /*
             * The network changed, or the connection was idle (3.6.0).  Up to
             * 3.5.0 the guard was blamed for it, so that a phone changing
             * networks while it built circuits left its guard for another.
             */
            return false;
        }
        if(circuit.isClosedOnOurSide()) {
            // Closed with the connection: the guard, or the network, ended that
            return connection.isClosed() && !connectionCache.isClosed();
        }
        if(!(e instanceof CircuitExtender.NoResponseException) || circuit.getDestroyReason() != null) {
            return true;
        }
        if(System.nanoTime() - sentAt < minWaitMillis * 1000000) {
            return false;
        }
        return !connectionCache.replaceIfSilent(connection, sentAt);
    }

    private void notifyInitialization() {
        if(initializationTracker != null) {
            final int event = creationRequest.isDirectoryCircuit()?Tor.BOOTSTRAP_STATUS_ONEHOP_CREATE:Tor.BOOTSTRAP_STATUS_CIRCUIT_CREATE;
            initializationTracker.notifyEvent(event);
        }
    }

    private void notifyDone() {
        if(initializationTracker != null && !creationRequest.isDirectoryCircuit()) {
            initializationTracker.notifyEvent(Tor.BOOTSTRAP_STATUS_DONE);
        }
    }
}
