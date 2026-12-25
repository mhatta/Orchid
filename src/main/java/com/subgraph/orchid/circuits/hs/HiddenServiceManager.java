package com.subgraph.orchid.circuits.hs;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.ConsensusDocument;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.HiddenServiceCircuit;
import com.subgraph.orchid.IsolationLimitException;
import com.subgraph.orchid.OnionServiceConnectException;
import com.subgraph.orchid.OnionServiceInfo;
import com.subgraph.orchid.OnionServiceTimeoutException;
import com.subgraph.orchid.OnionServiceTimeoutException.Step;
import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamConnectFailedException;
import com.subgraph.orchid.StreamOptions;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.CircuitImpl;
import com.subgraph.orchid.circuits.CircuitManagerImpl;
import com.subgraph.orchid.logging.Logger;

/**
 * Entry point for connecting to version 3 onion services ("hidden services").
 * Version 2 onion services were removed from the Tor network in 2021 and are
 * no longer supported.
 */
public class HiddenServiceManager {
    private static final Logger logger = Logger.getInstance(HiddenServiceManager.class);
    private final static int RENDEZVOUS_RETRY_COUNT = 5;
    private final static int HS_STREAM_TIMEOUT = 20000;
    /* As for exit streams (PendingExitStreams.DEFAULT_OPEN_TIMEOUT), Tor's SocksTimeout */
    final static long DEFAULT_OPEN_TIMEOUT = 2 * 60 * 1000;
    /*
     * How long onion service code waits for a clean internal circuit before
     * giving up (it used to wait for ever).  Twice the default circuit build
     * timeout.
     */
    final static long INTERNAL_CIRCUIT_WAIT_MS = 2 * 60 * 1000;

    private final Map<String, HiddenService> hiddenServices;
    private final TorConfig config;
    private final Directory directory;
    private final HSV3Directories hsDirectories;
    private final CircuitManagerImpl circuitManager;
    /*
     * Opens the rendezvous circuits, so that a caller waits no longer than
     * its deadline and can be interrupted (3.2.0).  An attempt that outlives
     * its caller goes on, and its circuit serves the next stream.
     */
    private final ExecutorService connector = Executors.newCachedThreadPool(new ThreadFactory() {
        public Thread newThread(Runnable r) {
            final Thread t = new Thread(r, "Orchid onion service connect");
            t.setDaemon(true);
            return t;
        }
    });

    public HiddenServiceManager(TorConfig config, Directory directory, CircuitManagerImpl circuitManager) {
        this.config = config;
        this.directory = directory;
        this.hiddenServices = new HashMap<String, HiddenService>();
        this.hsDirectories = new HSV3Directories(directory);
        this.circuitManager = circuitManager;
    }

    public Stream getStreamTo(String onion, int port) throws OpenFailedException, InterruptedException, TimeoutException {
        return getStreamTo(onion, port, null);
    }

    /**
     * As {@link #getStreamTo(String, int)}, on a rendezvous circuit used only
     * by streams with the same isolation key: streams to one service with
     * different keys get circuits of their own.
     */
    public Stream getStreamTo(String onion, int port, String isolationKey) throws OpenFailedException, InterruptedException, TimeoutException {
        return getStreamTo(onion, port, isolationKey, 0);
    }

    /**
     * As {@link #getStreamTo(String, int, String)}, giving up after
     * <code>timeoutMillis</code> (0: after 2 minutes, as for exit streams)
     * with a TimeoutException.  The wait can be interrupted.
     *
     * @since 3.2.0
     */
    public Stream getStreamTo(String onion, int port, String isolationKey, long timeoutMillis) throws OpenFailedException, InterruptedException, TimeoutException {
        final HiddenService hs = getHiddenServiceForOnion(onion);
        final long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(
                (timeoutMillis > 0) ? timeoutMillis : DEFAULT_OPEN_TIMEOUT);
        /*
         * A cached circuit can die between the check in getCircuitTo() and
         * the stream request.  When the stream fails because the circuit is
         * gone, forget the circuit and try once more on a new one; any other
         * failure (the service refused the port, say) is reported as is.
         */
        for(int attempt = 0; ; attempt++) {
            final HiddenServiceCircuit circuit = getCircuitTo(hs, isolationKey, deadline);
            try {
                return circuit.openStream(port, Math.min(HS_STREAM_TIMEOUT, remainingMillis(deadline, Step.STREAM)));
            } catch (StreamConnectFailedException e) {
                // Only when no answer came: a RELAY_END is the service's answer, retried or not
                if(e.isCircuitClosed() && attempt == 0) {
                    discard(hs, circuit);
                    continue;
                }
                throw new OnionServiceConnectException("Failed to open stream to hidden service "+ hs.getOnionAddressForLogging()
                        + " reason "+ e.getReason() +" ("+ com.subgraph.orchid.circuits.cells.RelayCellImpl.reasonToDescription(e.getReason()) +")",
                        OnionServiceConnectException.Stage.STREAM, e.getReason());
            } catch (TimeoutException e) {
                // A circuit on which a stream got no answer is not reused.
                discard(hs, circuit);
                if(!circuit.isConnected() && attempt == 0) {
                    continue;
                }
                throw new OnionServiceTimeoutException(Step.STREAM);
            }
        }
    }

    /**
     * The descriptor of the service, as {@link com.subgraph.orchid.TorClient#getOnionServiceInfo(String, long)}
     * gives it: the one held, or one fetched, waiting up to
     * <code>timeoutMillis</code> (0: 2 minutes).  No circuit to the
     * service is made.
     *
     * @since 3.5.0
     */
    public OnionServiceInfo getServiceInfo(String onion, long timeoutMillis) throws OpenFailedException, InterruptedException, TimeoutException {
        return getServiceInfo(onion, false, timeoutMillis);
    }

    /**
     * As {@link #getServiceInfo(String, long)}; with <code>refresh</code>
     * the descriptor is always fetched, and replaces the one held.  If that
     * fails, the one held stays.
     *
     * @since 3.6.0
     */
    public OnionServiceInfo getServiceInfo(String onion, final boolean refresh, long timeoutMillis) throws OpenFailedException, InterruptedException, TimeoutException {
        final HiddenService hs = getHiddenServiceForOnion(onion);
        final FutureTask<HSV3Descriptor> task = new FutureTask<HSV3Descriptor>(new Callable<HSV3Descriptor>() {
            public HSV3Descriptor call() throws OpenFailedException {
                synchronized(hs.getConnectLock()) {
                    return getDescriptorFor(hs, refresh);
                }
            }
        });
        try {
            connector.execute(task);
        } catch (java.util.concurrent.RejectedExecutionException e) {
            throw new OpenFailedException("Orchid is stopping");
        }
        final HSV3Descriptor d;
        try {
            d = task.get((timeoutMillis > 0) ? timeoutMillis : DEFAULT_OPEN_TIMEOUT, TimeUnit.MILLISECONDS);
        } catch (ExecutionException e) {
            if(e.getCause() instanceof OpenFailedException) {
                throw (OpenFailedException) e.getCause();
            }
            throw new OnionServiceConnectException("Failed to fetch the descriptor of "+ hs.getOnionAddressForLogging()
                    +": "+ e.getCause().getClass().getSimpleName(), OnionServiceConnectException.Stage.DESCRIPTOR_UNREACHABLE);
        } catch (TimeoutException e) {
            task.cancel(true);
            throw new OnionServiceTimeoutException(Step.DESCRIPTOR);
        }
        final HSV3PowParams pow = d.getPowParams();
        return new OnionServiceInfo(d.isSingleOnionService(), d.isClientAuthUsed(), d.isIntroAuthRequired(),
                d.getIntroductionPoints().size(), d.supportsCongestionControl(), d.getFlowControlSendmeIncrement(),
                pow != null, (pow == null) ? 0 : pow.getSuggestedEffort(), d.getRevisionCounter(), d.getLifetimeMinutes());
    }

    private static void discard(HiddenService hs, HiddenServiceCircuit circuit) {
        hs.discardCircuit(circuit);
        circuit.markForClose();
    }

    private static long remainingMillis(long deadline, Step step) throws TimeoutException {
        final long left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
        if(left <= 0) {
            throw new OnionServiceTimeoutException(step);
        }
        return left;
    }

    /*
     * The circuit for this isolation key: the one open, or the one an
     * attempt in progress will open, waiting for it until the deadline.
     *
     * The attempt runs on the connector, locking only this service: opening
     * a rendezvous circuit takes up to several minutes (descriptor download
     * and up to RENDEZVOUS_RETRY_COUNT attempts), and with one lock for the
     * whole manager a single onion that did not answer held up the streams
     * to every other onion service.  Before 3.2.0 the caller ran the
     * attempt itself, and other callers for the same service waited on that
     * lock, uninterruptibly, for as long as it took.
     */
    private HiddenServiceCircuit getCircuitTo(final HiddenService hs, final String isolationKey, long deadline)
            throws OpenFailedException, InterruptedException, TimeoutException {
        final Future<HiddenServiceCircuit> attempt;
        synchronized(hs) {
            final HiddenServiceCircuit existing = hs.getCircuit(isolationKey);
            if(existing != null) {
                return existing;
            }
            final Future<HiddenServiceCircuit> pending = hs.getPendingAttempt(isolationKey);
            if(pending != null) {
                attempt = pending;
            } else {
                // One rendezvous circuit per isolation key, as many as for exit streams.
                // The circuit of a key that is no longer in use makes room, as for them (3.6.0).
                if(isolationKey != null && hs.pruneAndCountIsolationKeys() >= CircuitManagerImpl.MAX_ISOLATION_GROUPS
                        && !hs.closeIdleCircuit()) {
                    throw new IsolationLimitException("Too many isolated streams open to "+ hs.getOnionAddressForLogging() +" at once",
                            CircuitManagerImpl.MAX_ISOLATION_GROUPS);
                }
                final FutureTask<HiddenServiceCircuit> task = new FutureTask<HiddenServiceCircuit>(new Callable<HiddenServiceCircuit>() {
                    public HiddenServiceCircuit call() throws OpenFailedException {
                        return openAndKeepCircuit(hs, isolationKey);
                    }
                });
                hs.setPendingAttempt(isolationKey, task);
                attempt = task;
                try {
                    connector.execute(task);
                } catch (java.util.concurrent.RejectedExecutionException e) {
                    hs.setPendingAttempt(isolationKey, null);
                    throw new OpenFailedException("Orchid is stopping");
                }
            }
        }
        try {
            return attempt.get(remainingMillis(deadline, hs.getStep()), TimeUnit.MILLISECONDS);
        } catch (ExecutionException e) {
            final Throwable cause = e.getCause();
            if(cause instanceof OpenFailedException) {
                throw (OpenFailedException) cause;
            }
            throw new OnionServiceConnectException("Failed to open circuit to "+ hs.getOnionAddressForLogging() +": "+ cause.getClass().getSimpleName(),
                    OnionServiceConnectException.Stage.RENDEZVOUS_FAILED);
        } catch (OnionServiceTimeoutException e) {
            throw e;
        } catch (TimeoutException e) {
            throw new OnionServiceTimeoutException(hs.getStep());
        }
    }

    /* On the connector: one attempt at a time for each service */
    private HiddenServiceCircuit openAndKeepCircuit(HiddenService hs, String isolationKey) throws OpenFailedException {
        try {
            synchronized(hs.getConnectLock()) {
                final HiddenServiceCircuit existing = hs.getCircuit(isolationKey);
                if(existing != null) {
                    return existing;
                }
                final HiddenServiceCircuit c = openCircuitTo(hs);
                if(c == null) {
                    throw new OpenFailedException("Failed to open circuit to "+ hs.getOnionAddressForLogging());
                }
                if(StreamOptions.isFreshKey(isolationKey) && c instanceof CircuitImpl) {
                    // No other stream will come with this key
                    ((CircuitImpl) c).setSingleUse();
                }
                hs.setCircuit(isolationKey, c);
                return c;
            }
        } finally {
            synchronized(hs) {
                hs.setPendingAttempt(isolationKey, null);
            }
        }
    }

    /**
     * Stop the threads that open rendezvous circuits; attempts in progress
     * are interrupted.
     *
     * @since 3.2.0
     */
    public void stop() {
        connector.shutdownNow();
    }

    /* For TorClient#stop(): wait for those threads to end */
    public boolean awaitStop(long timeoutMillis) throws InterruptedException {
        return connector.awaitTermination(timeoutMillis, TimeUnit.MILLISECONDS);
    }

    private HiddenServiceCircuit openCircuitTo(HiddenService hs) throws OpenFailedException {
        final HSV3Descriptor descriptor = getDescriptorFor(hs);
        if(descriptor.isIntroAuthRequired()) {
            throw new OnionServiceConnectException("Hidden service "+ hs.getOnionAddressForLogging() + " requires introduction-point authentication, which is not supported",
                    OnionServiceConnectException.Stage.NO_INTRODUCTION_POINTS);
        }
        if(descriptor.getIntroductionPoints().isEmpty()) {
            throw new OnionServiceConnectException("Descriptor for "+ hs.getOnionAddressForLogging() + " lists no usable introduction points",
                    OnionServiceConnectException.Stage.NO_INTRODUCTION_POINTS);
        }

        OnionServiceConnectException.Stage failure = OnionServiceConnectException.Stage.RENDEZVOUS_FAILED;
        final long powDeadline = HSV3ProofOfWork.newDeadline();
        for(int i = 0; i < RENDEZVOUS_RETRY_COUNT; i++) {
            final RendezvousCircuitBuilder builder = new RendezvousCircuitBuilder(directory, circuitManager, hs, descriptor, powDeadline);
            final HiddenServiceCircuit c = openRendezvousCircuit(hs, builder);
            if(c != null) {
                return c;
            }
            failure = builder.getFailureStage();
        }
        throw new OnionServiceConnectException("Failed to open circuit to "+ hs.getOnionAddressForLogging()
                + (failure == OnionServiceConnectException.Stage.INTRODUCTION_FAILED ? " (introduction failed)" : " (rendezvous failed)"), failure);
    }

    HSV3Descriptor getDescriptorFor(HiddenService hs) throws OpenFailedException {
        return getDescriptorFor(hs, false);
    }

    private HSV3Descriptor getDescriptorFor(HiddenService hs, boolean refresh) throws OpenFailedException {
        hs.setStep(Step.DESCRIPTOR);
        final ConsensusDocument consensus = directory.getCurrentConsensusDocument();
        if(consensus == null) {
            throw new OnionServiceConnectException("No consensus document available; cannot locate hidden service directories",
                    OnionServiceConnectException.Stage.NO_CONSENSUS);
        }
        /* The time period (and hence the blinded key) follows the consensus valid-after time. */
        final HSV3TimePeriod tp = HSV3TimePeriod.fromConsensus(consensus, config.getTestingTorNetwork());
        hs.updateTimePeriod(tp);

        if(!refresh && hs.hasCurrentDescriptor()) {
            return hs.getDescriptor();
        }
        final OnionServiceConnectException.Stage[] failure = { OnionServiceConnectException.Stage.DESCRIPTOR_UNREACHABLE };
        final HSV3Descriptor descriptor = downloadDescriptorFor(hs, failure);
        if(descriptor == null) {
            final String msg = describeDescriptorFailure(failure[0]) +" for "+ hs.getOnionAddressForLogging();
            logger.info(msg);
            throw new OnionServiceConnectException(msg, failure[0]);
        }
        hs.setDescriptor(descriptor);
        return descriptor;
    }

    private static String describeDescriptorFailure(OnionServiceConnectException.Stage stage) {
        switch(stage) {
        case DESCRIPTOR_NOT_FOUND:
            return "Failed to download HS descriptor (not found)";
        case DESCRIPTOR_INVALID:
            return "Failed to download HS descriptor (invalid)";
        case CLIENT_AUTHORIZATION_REQUIRED:
            return "HS descriptor needs a client authorization key";
        case CLIENT_AUTHORIZATION_FAILED:
            return "HS descriptor not for the configured client authorization key";
        default:
            return "Failed to download HS descriptor (no HSDir answered)";
        }
    }

    private HSV3Descriptor downloadDescriptorFor(HiddenService hs, OnionServiceConnectException.Stage[] failure) {
        logger.debug("Downloading HS descriptor for "+ hs.getOnionAddressForLogging() + " in "+ hs.getTimePeriod());
        final List<Router> dirs = hsDirectories.getResponsibleDirectories(hs.getBlindedPublicKey(), hs.getTimePeriod());
        if(dirs.isEmpty()) {
            logger.info("No responsible HSDirs found for "+ hs.getOnionAddressForLogging());
            return null;
        }
        final HSV3DescriptorDownloader downloader = new HSV3DescriptorDownloader(hs, circuitManager, dirs);
        final HSV3Descriptor d = downloader.downloadDescriptor();
        failure[0] = downloader.getFailureStage();
        return d;
    }

    /*
     * CircuitManagerImpl#newIdentity(): the rendezvous circuits are retired
     * there; here the descriptors are forgotten so that they are fetched
     * again on new circuits.  The highest revision counters are kept: they
     * protect against old descriptors (M3) and are never sent anywhere.
     */
    public void newIdentity() {
        final List<HiddenService> services;
        synchronized(hiddenServices) {
            services = new ArrayList<HiddenService>(hiddenServices.values());
        }
        for(HiddenService hs: services) {
            hs.forgetDescriptorAndCircuits();
        }
    }

    /**
     * Forget the rendezvous circuits kept for these isolation keys ("" for
     * the null key), for a new identity of some streams only, and return
     * them.  The descriptors stay.
     */
    public List<HiddenServiceCircuit> forgetCircuits(java.util.Set<String> keys) {
        final List<HiddenService> services;
        synchronized(hiddenServices) {
            services = new ArrayList<HiddenService>(hiddenServices.values());
        }
        final List<HiddenServiceCircuit> forgotten = new ArrayList<HiddenServiceCircuit>();
        for(HiddenService hs: services) {
            forgotten.addAll(hs.forgetCircuits(keys));
        }
        return forgotten;
    }

    HiddenService getHiddenServiceForOnion(String onion) throws OpenFailedException {
        final HSV3Address address = parseAddress(onion);
        synchronized(hiddenServices) {
            HiddenService hs = hiddenServices.get(address.getAddress());
            if(hs == null) {
                hs = new HiddenService(config, address);
                hiddenServices.put(address.getAddress(), hs);
            }
            return hs;
        }
    }

    private HSV3Address parseAddress(String hostname) throws OpenFailedException {
        final String onion = HSV3Address.withoutSubdomains(hostname);
        final String target = config.getSafeLogging() ? "[scrubbed]" : onion;
        try {
            return HSV3Address.parse(onion);
        } catch (TorException e) {
            if(!HSV3Address.isV3AddressLength(onion)) {
                throw new OnionServiceConnectException("Unsupported onion address "+ target + ": only version 3 (56 character) onion addresses are supported; v2 services no longer exist on the Tor network",
                        OnionServiceConnectException.Stage.ADDRESS);
            }
            throw new OnionServiceConnectException("Failed to decode onion address "+ target + " : "+ e.getMessage(), OnionServiceConnectException.Stage.ADDRESS);
        }
    }

    private HiddenServiceCircuit openRendezvousCircuit(HiddenService hs, RendezvousCircuitBuilder builder) {
        try {
            return builder.call();
        } catch (Exception e) {
            logger.debug("Rendezvous attempt failed for "+ hs.getOnionAddressForLogging() + ": "+ e);
            return null;
        }
    }
}
