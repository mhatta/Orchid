package com.subgraph.orchid.directory.downloader;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import com.subgraph.orchid.logging.Logger;

import com.subgraph.orchid.CircuitManager;
import com.subgraph.orchid.ConsensusDocument;
import com.subgraph.orchid.ConsensusDocument.RequiredCertificate;
import com.subgraph.orchid.Descriptor;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.DirectoryCircuit;
import com.subgraph.orchid.DirectoryDownloader;
import com.subgraph.orchid.KeyCertificate;
import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.RouterDescriptor;
import com.subgraph.orchid.RouterMicrodescriptor;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.circuits.TorInitializationTracker;
import com.subgraph.orchid.data.HexDigest;

public class DirectoryDownloaderImpl implements DirectoryDownloader {
    private static final Logger logger = Logger.getInstance(DirectoryDownloaderImpl.class);
	
    private final TorConfig config;
    private final TorInitializationTracker initializationTracker;
    private CircuitManager circuitManager;
    private boolean isStarted;
    private boolean isStopped;
    private DirectoryDownloadTask downloadTask;
    private Thread downloadTaskThread;
    private boolean isDormant;


    public DirectoryDownloaderImpl(TorConfig config, TorInitializationTracker initializationTracker) {
        this.config = config;
        this.initializationTracker = initializationTracker;
    }

    public void setCircuitManager(CircuitManager circuitManager) {
        this.circuitManager = circuitManager;
    }

    @Override
    public synchronized void start(Directory directory) {
        if(isStarted) {
            logger.warn("Directory downloader already running");
            return;
        }
        if(circuitManager == null) {
            throw new IllegalStateException("Must set CircuitManager instance with setCircuitManager() before starting.");
        }

        downloadTask = new DirectoryDownloadTask(config, directory, this);
        downloadTask.setDormant(isDormant);
        downloadTaskThread = new Thread(downloadTask, "Orchid directory downloader");
        downloadTaskThread.start();
        isStarted = true;
    }

    /**
     * The network changed: descriptors that could not be fetched are asked
     * for again at once, not after the wait that their failures earned.
     */
    public synchronized void networkChanged() {
        if(downloadTask != null) {
            downloadTask.networkChanged();
        }
    }

    /**
     * Orchid became dormant: download nothing until it wakes up.  On waking
     * up, the directory is checked at once.
     */
    public synchronized void setDormant(boolean dormant) {
        isDormant = dormant;
        if(downloadTask != null) {
            downloadTask.setDormant(dormant);
        }
    }

    public synchronized boolean isDormant() {
        return isDormant;
    }

    @Override
    public synchronized void stop() {
        if(!isStarted || isStopped) {
            return;
        }
        downloadTask.stop();
        downloadTaskThread.interrupt();
        isStopped = true;
    }

    @Override
    public boolean awaitTermination(long timeoutMillis) throws InterruptedException {
        final DirectoryDownloadTask task;
        final Thread thread;
        synchronized (this) {
            task = downloadTask;
            thread = downloadTaskThread;
        }
        if(task == null) {
            return true;
        }
        final long deadline = System.currentTimeMillis() + timeoutMillis;
        thread.join(Math.max(1, timeoutMillis));
        return !thread.isAlive() & task.awaitTermination(Math.max(0, deadline - System.currentTimeMillis()));
    }

    @Override
    public RouterDescriptor downloadBridgeDescriptor(Router bridge) throws DirectoryRequestFailedException {
        final DirectoryDocumentRequestor requestor = new DirectoryDocumentRequestor(openBridgeCircuit(bridge));
        return requestor.downloadBridgeDescriptor(bridge);
    }


    @Override
    public ConsensusDocument downloadCurrentConsensus(boolean useMicrodescriptors) throws DirectoryRequestFailedException  {
            return downloadCurrentConsensus(useMicrodescriptors, openCircuit());
    }

    @Override
    public ConsensusDocument downloadCurrentConsensus(boolean useMicrodescriptors, DirectoryCircuit circuit) throws DirectoryRequestFailedException {
        final DirectoryDocumentRequestor requestor = new DirectoryDocumentRequestor(circuit, initializationTracker);
        return requestor.downloadCurrentConsensus(useMicrodescriptors);
    }

    /*
     * With a diff when the cache has one.  A diff that cannot be applied
     * (malformed, for another consensus, or giving another document than
     * it names) is not an attack on anything: the full consensus is
     * fetched instead, as Tor does.
     */
    @Override
    public ConsensusDocument downloadCurrentConsensus(boolean useMicrodescriptors, ConsensusDocument base) throws DirectoryRequestFailedException {
        /* The text of base is read (from the cache file) once, by ConsensusFetcher; without it, no diff is asked for. */
        if(base == null) {
            return downloadCurrentConsensus(useMicrodescriptors);
        }
        try {
            final DirectoryDocumentRequestor requestor = new DirectoryDocumentRequestor(openCircuit(), initializationTracker);
            return requestor.downloadCurrentConsensus(useMicrodescriptors, base);
        } catch (ConsensusFetcher.DiffFailedException e) {
            logger.info("Fetching the full consensus: "+ e.getMessage());
            return downloadCurrentConsensus(useMicrodescriptors);
        }
    }

    @Override
    public List<KeyCertificate> downloadKeyCertificates(Set<RequiredCertificate> required) throws DirectoryRequestFailedException {
        return downloadKeyCertificates(required, openCircuit());
    }

    @Override
    public List<KeyCertificate> downloadKeyCertificates(Set<RequiredCertificate> required, DirectoryCircuit circuit) throws DirectoryRequestFailedException {
        final DirectoryDocumentRequestor requestor = new DirectoryDocumentRequestor(circuit, initializationTracker);
        return requestor.downloadKeyCertificates(required);
    }

    @Override
    public List<RouterDescriptor> downloadRouterDescriptors(Set<HexDigest> fingerprints) throws DirectoryRequestFailedException {
        return downloadRouterDescriptors(fingerprints, openCircuit());
    }

    @Override
    public List<RouterDescriptor> downloadRouterDescriptors(Set<HexDigest> fingerprints, DirectoryCircuit circuit) throws DirectoryRequestFailedException {
        final DirectoryDocumentRequestor requestor = new DirectoryDocumentRequestor(circuit, initializationTracker);
        final List<RouterDescriptor> ds =  requestor.downloadRouterDescriptors(fingerprints);
        return removeUnrequestedDescriptors(fingerprints, ds);
    }

    @Override
    public List<RouterMicrodescriptor> downloadRouterMicrodescriptors(Set<HexDigest> fingerprints) throws DirectoryRequestFailedException {
        return downloadRouterMicrodescriptors(fingerprints, openCircuit());
    }

    @Override
    public List<RouterMicrodescriptor> downloadRouterMicrodescriptors(Set<HexDigest> fingerprints, DirectoryCircuit circuit) throws DirectoryRequestFailedException {
        final DirectoryDocumentRequestor requestor = new DirectoryDocumentRequestor(circuit, initializationTracker);
        final List<RouterMicrodescriptor> ds =  requestor.downloadRouterMicrodescriptors(fingerprints);
        return removeUnrequestedDescriptors(fingerprints, ds);
    }

    private <T extends Descriptor> List<T> removeUnrequestedDescriptors(Set<HexDigest> requested, List<T> received) {
        final List<T> result = new ArrayList<T>();
        int unrequestedCount = 0;
        for(T d: received) {
            if(requested.contains(d.getDescriptorDigest())) {
                result.add(d);
            } else {
                unrequestedCount += 1;
            }
        }
        if(unrequestedCount > 0) {
            logger.warn("Discarding "+ unrequestedCount + " received descriptor(s) with fingerprints that did not match requested descriptors");
        }
        return result;
    }

    private DirectoryCircuit openCircuit() throws DirectoryRequestFailedException {
        try {
            return circuitManager.openDirectoryCircuit();
        } catch (OpenFailedException e) {
            throw new DirectoryRequestFailedException("Failed to open directory circuit", e);
        }
    }

    private DirectoryCircuit openBridgeCircuit(Router bridge) throws DirectoryRequestFailedException {
        try {
            return circuitManager.openDirectoryCircuitTo(Arrays.asList(bridge));
        } catch (OpenFailedException e) {
            throw new DirectoryRequestFailedException("Failed to open directory circuit to bridge "+ bridge, e);
        }
    }
}
