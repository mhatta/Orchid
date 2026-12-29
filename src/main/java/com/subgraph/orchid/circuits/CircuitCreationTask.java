package com.subgraph.orchid.circuits;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import com.subgraph.orchid.Circuit;
import com.subgraph.orchid.CircuitBuildHandler;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.Connection;
import com.subgraph.orchid.ConnectionCache;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.ExitCircuit;
import com.subgraph.orchid.InternalCircuit;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.Threading;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.circuits.CircuitManagerImpl.CircuitFilter;
import com.subgraph.orchid.circuits.path.CircuitPathChooser;
import com.subgraph.orchid.data.exitpolicy.ExitTarget;
import com.subgraph.orchid.logging.Logger;

public class CircuitCreationTask implements Runnable {
    private static final Logger logger = Logger.getInstance(CircuitCreationTask.class);
    private final static int MAX_CIRCUIT_DIRTINESS = 300; // seconds
    private final static int MAX_PENDING_CIRCUITS = 4;

    private final TorConfig config;
    private final Directory directory;
    private final ConnectionCache connectionCache;
    private final CircuitManagerImpl circuitManager;
    private final TorInitializationTracker initializationTracker;
    private final CircuitPathChooser pathChooser;
    private final ExecutorService executor;
    private final CircuitBuildHandler buildHandler;
    private final CircuitBuildHandler internalBuildHandler;
    // To avoid obnoxiously printing a warning every second
    private int notEnoughDirectoryInformationWarningCounter = 0;

    private final CircuitPredictor predictor;
    private final ExitBuildBackoff exitBuildBackoff = new ExitBuildBackoff();

    private final AtomicLong lastNewCircuit;

    /* Conflux sets built in advance (3.5.0) */
    private final ConfluxPool confluxPool;

    CircuitCreationTask(TorConfig config, Directory directory, ConnectionCache connectionCache, CircuitPathChooser pathChooser, CircuitManagerImpl circuitManager, TorInitializationTracker initializationTracker) {
        this.config = config;
        this.directory = directory;
        this.connectionCache = connectionCache;
        this.circuitManager = circuitManager;
        this.initializationTracker = initializationTracker;
        this.pathChooser = pathChooser;
        this.executor = Threading.newPool("CircuitCreationTask worker");
        this.buildHandler = createCircuitBuildHandler();
        this.internalBuildHandler = createInternalCircuitBuildHandler();
        this.predictor = new CircuitPredictor();
        this.lastNewCircuit = new AtomicLong();
        this.confluxPool = new ConfluxPool(config, directory, circuitManager, pathChooser, new ConfluxPool.Launcher() {
            public void build(ExitCircuitImpl circuit, CircuitBuildHandler handler) {
                final CircuitCreationRequest request = new CircuitCreationRequest(CircuitCreationTask.this.pathChooser, circuit, handler, false);
                launch(new CircuitBuildTask(request, CircuitCreationTask.this.connectionCache));
            }
            public void linked(ExitCircuitImpl streamCircuit) {
                circuitOpenedHandler(streamCircuit);
            }
        });
    }

    ConfluxPool getConfluxPool() {
        return confluxPool;
    }

    /*
     * A build that fails while the client stops asks for another one; the
     * executor, shut down, refuses it, and there is nothing to build.
     */
    private void launch(Runnable task) {
        try {
            executor.execute(task);
        } catch (java.util.concurrent.RejectedExecutionException e) {
            if(!executor.isShutdown()) {
                throw e;
            }
        }
    }

    /* TorClient#stop(): builds in progress are interrupted */
    void stop() {
        executor.shutdownNow();
    }

    boolean awaitTermination(long timeoutMillis) throws InterruptedException {
        return executor.awaitTermination(timeoutMillis, TimeUnit.MILLISECONDS);
    }

    CircuitPredictor getCircuitPredictor() {
        return predictor;
    }

    @Override
    public void run() {
        try {
            if(circuitManager.checkDormant()) {
                // Dormant: the task has been cancelled and does nothing more.
                return;
            }
            rebuildsThisRound.set(0);
            expireOldCircuits();
            expireUnusedCircuits();
            maintainConfluxSets();
            assignPendingStreamsToActiveCircuits();
            checkExpiredPendingCircuits();
            checkCircuitsForCreation();
        } catch (RuntimeException e) {
            /*
             * An exception ends a periodic task for good (see
             * ScheduledExecutorService): no circuit was built from then on,
             * and nothing said why.
             */
            logger.warn("Error maintaining the circuits: "+ e, e);
        }
    }

    /*
     * A build that fails is followed by another at once, a few times; then
     * run() starts the next one, within a second.  A build can fail without
     * any wait (no relay for a position of the path), and was then repeated
     * at once each time.
     */
    private final static int MAX_REBUILDS_PER_ROUND = 4;
    private final java.util.concurrent.atomic.AtomicInteger rebuildsThisRound = new java.util.concurrent.atomic.AtomicInteger();

    private void rebuildAfterFailure() {
        if(rebuildsThisRound.incrementAndGet() <= MAX_REBUILDS_PER_ROUND) {
            buildCircuitIfNeeded();
        }
    }

    private void maintainConfluxSets() {
        if(connectionCache.isClosed()) {
            return;
        }
        try {
            confluxPool.maintain(predictor.getPredictedPortTargets());
        } catch (RuntimeException e) {
            logger.warn("Error building conflux sets: "+ e, e);
        }
    }

    void predictPort(int port) {
        predictor.addExitPortRequest(port);
    }

    private void assignPendingStreamsToActiveCircuits() {
        final List<StreamExitRequest> pendingExitStreams = circuitManager.getPendingExitStreams();
        if(pendingExitStreams.isEmpty()){
            return;
        }

        for(ExitCircuit c: circuitManager.getRandomlyOrderedListOfExitCircuits()) {
            final Iterator<StreamExitRequest> it = pendingExitStreams.iterator();
            while(it.hasNext()) {
                if(attemptHandleStreamRequest(c, it.next())){
                    it.remove();
                }
            }
        }
    }

    private boolean attemptHandleStreamRequest(ExitCircuit c, StreamExitRequest request) {
        if(c.canHandleExitTo(request) && claimIsolation(c, request)) {
            if(request.reserveRequest()) {
                launchExitStreamTask(c, request);
            }
            // else request is reserved meaning another circuit is already trying to handle it
            return true;
        }
        return false;
    }

    /*
     * Claim the circuit for the request's isolation key.  Done before the
     * request is reserved: two requests with different keys may both find
     * a fresh circuit usable, and only the first may have it.
     */
    private static boolean claimIsolation(ExitCircuit c, StreamExitRequest request) {
        return !(c instanceof ExitCircuitImpl) || ((ExitCircuitImpl) c).claimIsolation(request.getIsolationKey());
    }

    private void launchExitStreamTask(ExitCircuit circuit, StreamExitRequest exitRequest) {
        final OpenExitStreamTask task = new OpenExitStreamTask(circuit, exitRequest);
        launch(task);
    }

    private void expireOldCircuits() {
        final Set<Circuit> circuits = circuitManager.getCircuitsByFilter(new CircuitFilter() {
            @Override
            public boolean filter(Circuit circuit) {
                    // A leg of a conflux set ends with the leg its streams are on
                    return !circuit.isMarkedForClose() && (circuit.getSecondsDirty() > MAX_CIRCUIT_DIRTINESS
                            || ((CircuitImpl) circuit).isUsedUpAndMayClose())
                            && !((CircuitImpl) circuit).isConfluxSecondaryLeg();
            }
        });
        for(Circuit c: circuits) {
            logger.debug("Closing dirty or used-up circuit: "+ c);
            ((CircuitImpl)c).markForClose();
        }
    }
    /* See CircuitImpl#isUnusedTooLong(). */
    private void expireUnusedCircuits() {
        final Set<Circuit> circuits = circuitManager.getCircuitsByFilter(new CircuitFilter() {
            @Override
            public boolean filter(Circuit circuit) {
                return (circuit instanceof ExitCircuitImpl) && ((CircuitImpl) circuit).isUnusedTooLong();
            }
        });
        for(Circuit c: circuits) {
            logger.debug("Closing circuit unused since it was built: "+ c);
            ((CircuitImpl) c).markForClose();
        }
        final int internal = circuitManager.expireUnusedInternalCircuits();
        if(internal > 0) {
            logger.debug("Closed "+ internal +" unused internal circuits");
        }
    }

    private void checkExpiredPendingCircuits() {
            // TODO Auto-generated method stub
    }

    private void checkCircuitsForCreation() {

            if(!directory.haveMinimumRouterInfo()) {
                    if(notEnoughDirectoryInformationWarningCounter % 50 == 0)
                            logger.info("Cannot build circuits because we don't have enough directory information");
                    notEnoughDirectoryInformationWarningCounter++;
                    return;
            }


            if(lastNewCircuit.get() != 0) {
                    final long now = System.currentTimeMillis();
                    if((now - lastNewCircuit.get()) < config.getNewCircuitPeriod()) {
                            // return;
                    }
            }

            buildCircuitIfNeeded();
            maybeBuildInternalCircuit();
    }

    private void buildCircuitIfNeeded() {
        if (connectionCache.isClosed()) {
            logger.warn("Not building circuits, because connection cache is closed");
            return;
        }

        final List<StreamExitRequest> pendingExitStreams = circuitManager.getPendingExitStreams();
        final List<PredictedPortTarget> predictedPorts = predictor.getPredictedPortTargets();
        final List<ExitTarget> exitTargets = new ArrayList<ExitTarget>();
        final java.util.Map<ExitConstraint, List<ExitTarget>> constrained = new java.util.LinkedHashMap<ExitConstraint, List<ExitTarget>>();
        for(StreamExitRequest streamRequest: pendingExitStreams) {
            if(!streamRequest.isReserved() && countCircuitsSupportingTarget(streamRequest, false) == 0) {
                final ExitConstraint c = streamRequest.getExitConstraint();
                if(c == null) {
                    exitTargets.add(streamRequest);
                } else {
                    if(!constrained.containsKey(c)) {
                        constrained.put(c, new ArrayList<ExitTarget>());
                    }
                    constrained.get(c).add(streamRequest);
                }
            }
        }
        for(java.util.Map.Entry<ExitConstraint, List<ExitTarget>> e: constrained.entrySet()) {
            buildCircuitForConstrainedTargets(e.getKey(), e.getValue());
        }
        for(PredictedPortTarget ppt: predictedPorts) {
            if(countCircuitsSupportingTarget(ppt, true) < 2) {
                exitTargets.add(ppt);
            }
        }
        buildCircuitToHandleExitTargets(exitTargets);
    }

    private void maybeBuildInternalCircuit() {
        final int needed = circuitManager.getNeededCleanCircuitCount(predictor.isInternalPredicted());

        if(needed > 0) {
            launchBuildTaskForInternalCircuit();
        }
    }

    private void launchBuildTaskForInternalCircuit() {
        logger.debug("Launching new internal circuit");
        final InternalCircuitImpl circuit = new InternalCircuitImpl(circuitManager);
        final CircuitCreationRequest request = new CircuitCreationRequest(pathChooser, circuit, internalBuildHandler, false);
        final CircuitBuildTask task = new CircuitBuildTask(request, connectionCache);
        launch(task);
        circuitManager.incrementPendingInternalCircuitCount();
    }

    private int countCircuitsSupportingTarget(final ExitTarget target, final boolean needClean) {
        final CircuitFilter filter = new CircuitFilter() {
            public boolean filter(Circuit circuit) {
                if(!(circuit instanceof ExitCircuit)) {
                    return false;
                }
                final ExitCircuit ec = (ExitCircuit) circuit;
                final boolean pendingOrConnected = circuit.isPending() || circuit.isConnected();
                final boolean isCleanIfNeeded = !(needClean && !circuit.isClean());
                return pendingOrConnected && isCleanIfNeeded && ec.canHandleExitTo(target);
            }
        };
        return circuitManager.getCircuitsByFilter(filter).size();
    }

    private void buildCircuitToHandleExitTargets(List<ExitTarget> exitTargets) {
        if(exitTargets.isEmpty()){
            return;
        }
        if(!directory.haveMinimumRouterInfo()){
            return;
        }
        if(circuitManager.getPendingCircuitCount() >= MAX_PENDING_CIRCUITS){
            return;
        }

        /*
         * A port is predicted for an hour after a stream to it, though no
         * exit may serve it: up to 3.6.0 a circuit that could not carry it
         * was then built every second.
         */
        final List<ExitTarget> possible = pathChooser.withPossibleExit(exitTargets);
        if(possible.isEmpty()) {
            logger.debug("No exit can be used for the "+ exitTargets.size() +" pending streams and predicted ports");
            return;
        }

        logger.debug("Building new circuit to handle "+ possible.size() +" pending streams and predicted ports");
        launchBuildTaskForTargets(possible);
    }

    /*
     * Requests whose exit is constrained (StreamOptions, 3.5.0) get circuits
     * of their own, one per constraint, to an exit the constraint accepts.
     * When no relay can be such an exit, they fail at once: retrying could
     * not help, and leaving from another exit would defeat the purpose.
     *
     * A build that fails is followed by another, at once at first and then
     * after a pause (3.6.1, see ExitBuildBackoff).  Whoever ends the pause
     * is run(), every second.
     */
    private void buildCircuitForConstrainedTargets(final ExitConstraint constraint, List<ExitTarget> targets) {
        if(!directory.haveMinimumRouterInfo() || circuitManager.getPendingCircuitCount() >= MAX_PENDING_CIRCUITS) {
            return;
        }
        if(!exitBuildBackoff.mayBuild(constraint)) {
            return;
        }
        final java.util.function.Predicate<Router> accepts = new java.util.function.Predicate<Router>() {
            public boolean test(Router r) {
                return constraint.accepts(r);
            }
        };
        final List<ExitTarget> impossible = pathChooser.withoutPossibleExit(targets, accepts, constraint.isPinned());
        if(!impossible.isEmpty()) {
            final String message = "No usable relay can be "+ constraint.describe() +" for this destination";
            logger.info(message);
            for(ExitTarget t: impossible) {
                ((StreamExitRequest) t).setNoMatchingExit(message);
            }
            targets.removeAll(impossible);
        }
        // Those that this exit does not serve get another circuit in the next round
        final Router exitRouter = targets.isEmpty() ? null
                : pathChooser.chooseExitNodeForConstraint(targets, accepts, constraint.isPinned());
        if(exitRouter == null) {
            return;
        }
        logger.debug("Building new circuit to a constrained exit for "+ targets.size() +" pending streams");
        final Circuit circuit = circuitManager.createNewExitCircuit(exitRouter);
        final CircuitCreationRequest request = new CircuitCreationRequest(pathChooser, circuit, createConstrainedBuildHandler(constraint), false);
        launch(new CircuitBuildTask(request, connectionCache, initializationTracker));
    }

    /*
     * As buildHandler, which it calls last: that one may build the next
     * circuit at once.  A connection to the guard that fails is not counted;
     * the guard is, by the path chooser.
     */
    private CircuitBuildHandler createConstrainedBuildHandler(final ExitConstraint constraint) {
        return new CircuitBuildHandler() {
            @Override
            public void circuitBuildCompleted(Circuit circuit) {
                exitBuildBackoff.noteSuccess(constraint);
                buildHandler.circuitBuildCompleted(circuit);
            }

            @Override
            public void circuitBuildFailed(String reason) {
                exitBuildBackoff.noteFailure(constraint);
                buildHandler.circuitBuildFailed(reason);
            }

            @Override
            public void connectionCompleted(Connection connection) {
                buildHandler.connectionCompleted(connection);
            }

            @Override
            public void connectionFailed(String reason) {
                buildHandler.connectionFailed(reason);
            }

            @Override
            public void nodeAdded(CircuitNode node) {
                buildHandler.nodeAdded(node);
            }
        };
    }

    private void launchBuildTaskForTargets(List<ExitTarget> exitTargets) {
        final Router exitRouter = pathChooser.chooseExitNodeForTargets(exitTargets);
        if(exitRouter == null) {
            logger.warn("Failed to select suitable exit node for targets");
            return;
        }

        final Circuit circuit = circuitManager.createNewExitCircuit(exitRouter);
        final CircuitCreationRequest request = new CircuitCreationRequest(pathChooser, circuit, buildHandler, false);
        final CircuitBuildTask task = new CircuitBuildTask(request, connectionCache, initializationTracker);
        launch(task);
    }

    private CircuitBuildHandler createCircuitBuildHandler() {
        return new CircuitBuildHandler() {
            @Override
            public void circuitBuildCompleted(Circuit circuit) {
                logger.debug("Circuit completed to: "+ circuit);
                circuitOpenedHandler(circuit);
                lastNewCircuit.set(System.currentTimeMillis());
            }

            @Override
            public void circuitBuildFailed(String reason) {
                logger.info("Circuit build failed: "+ reason);
                rebuildAfterFailure();
            }

            @Override
            public void connectionCompleted(Connection connection) {
                logger.debug("Circuit connection completed to "+ connection);
            }

            @Override
            public void connectionFailed(String reason) {
                logger.info("Circuit connection failed: "+ reason);
                rebuildAfterFailure();
            }

            @Override
            public void nodeAdded(CircuitNode node) {
                logger.debug("Node added to circuit: "+ node);
            }	
        };
    }

    private void circuitOpenedHandler(Circuit circuit) {
        if(!(circuit instanceof ExitCircuit)) {
            return;
        }
        final ExitCircuit ec = (ExitCircuit) circuit;
        final List<StreamExitRequest> pendingExitStreams = circuitManager.getPendingExitStreams();
        for(StreamExitRequest req: pendingExitStreams) {
            if(ec.canHandleExitTo(req) && claimIsolation(ec, req) && req.reserveRequest()) {
                launchExitStreamTask(ec, req);
            }
        }
    }

    private CircuitBuildHandler createInternalCircuitBuildHandler() {
        return new CircuitBuildHandler() {
            @Override
            public void nodeAdded(CircuitNode node) {
                logger.debug("Node added to internal circuit: "+ node);
            }

            @Override
            public void connectionFailed(String reason) {
                logger.info("Circuit connection failed: "+ reason);
                circuitManager.decrementPendingInternalCircuitCount();
            }

            @Override
            public void connectionCompleted(Connection connection) {
                logger.debug("Circuit connection completed to "+ connection);
            }

            @Override
            public void circuitBuildFailed(String reason) {
                logger.info("Circuit build failed: "+ reason);
                circuitManager.decrementPendingInternalCircuitCount();
            }

            @Override
            public void circuitBuildCompleted(Circuit circuit) {
                logger.debug("Internal circuit build completed: "+ circuit);
                lastNewCircuit.set(System.currentTimeMillis());
                circuitManager.addCleanInternalCircuit((InternalCircuit) circuit);
            }
        };
    }
}
