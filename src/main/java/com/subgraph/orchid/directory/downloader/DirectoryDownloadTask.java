package com.subgraph.orchid.directory.downloader;

import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicInteger;

import com.subgraph.orchid.ConsensusDocument;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.DirectoryDownloader;
import com.subgraph.orchid.KeyCertificate;
import com.subgraph.orchid.Threading;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.TorConfig.AutoBoolValue;
import com.subgraph.orchid.crypto.TorRandom;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.data.Timestamp;
import com.subgraph.orchid.logging.Logger;

public class DirectoryDownloadTask implements Runnable {
    private static final Logger logger = Logger.getInstance(DirectoryDownloadTask.class);

    private final TorConfig config;
    private final Directory directory;

    private final DirectoryDownloader downloader;

    private final TorRandom random;
    private final DescriptorProcessor descriptorProcessor;

    /* See DescriptorProcessor#networkChanged(). */
    void networkChanged() {
        descriptorProcessor.networkChanged();
        consensusBackoff.reset();
        certificateBackoff.reset();
    }

    /*
     * Pauses that double, for downloads that bring nothing new.  The caches
     * may have no newer consensus (the authorities did not agree on one), or
     * the clock may be hours ahead, so that no consensus is live; what
     * arrived was then asked for again at once, some 3 MB each time, for as
     * long as that lasted.  Tor backs off too (download_status_t).
     */
    static final class Backoff {
        private final long firstMs;
        private final long maxMs;
        private int count;
        private long notBefore;

        Backoff(long firstMs, long maxMs) {
            this.firstMs = firstMs;
            this.maxMs = maxMs;
        }

        synchronized void failed() {
            notBefore = System.nanoTime() + nextDelay() * 1000000L;
            count++;
        }

        synchronized long nextDelay() {
            return Math.min(firstMs << Math.min(count, 20), maxMs);
        }

        synchronized void reset() {
            count = 0;
        }

        synchronized boolean isWaiting() {
            return count > 0 && System.nanoTime() - notBefore < 0;
        }
    }

    final Backoff consensusBackoff = new Backoff(10 * 1000, 30 * 60 * 1000);
    final Backoff certificateBackoff = new Backoff(5 * 1000, 60 * 60 * 1000);
    /* The certificates last asked for */
    private volatile Set<ConsensusDocument.RequiredCertificate> lastRequired;

    private final ExecutorService executor = Threading.newPool("DirectoryDownloadTask worker");

    private volatile boolean isDownloadingCertificates;
    private volatile boolean isDownloadingConsensus;
    private final AtomicInteger outstandingDescriptorTasks;

    private ConsensusDocument currentConsensus;
    private Date consensusDownloadTime;

    private volatile boolean isStopped;

    /*
     * While Orchid is dormant nothing is downloaded and the loop does not
     * wake up every five seconds: it waits until Orchid wakes up, and then
     * checks at once, so that a consensus that expired meanwhile is
     * replaced before circuits are built with it.
     */
    private final Object sleepLock = new Object();
    private boolean isDormant;
    /*
     * A download succeeded: check again at once rather than after five
     * seconds.  At the first start the certificates, the consensus and the
     * descriptors come one after the other, and each used to wait out the
     * rest of the five seconds before the next was asked for.  A download
     * that failed does not ask: the next attempt waits the five seconds, or
     * a directory that cannot be reached would be asked again at once, in a
     * loop, thousands of times a second.
     */
    private boolean checkRequested;

    void setDormant(boolean dormant) {
            if(!dormant && isDormant()) {
                    // The pauses are over: System.nanoTime() may stand still while a phone sleeps
                    consensusBackoff.reset();
                    certificateBackoff.reset();
            }
            synchronized(sleepLock) {
                    isDormant = dormant;
                    sleepLock.notifyAll();
            }
    }

    boolean isDormant() {
            synchronized(sleepLock) {
                    return isDormant;
            }
    }

    /* Wait five seconds or until a download finishes, or while dormant until woken up. */
    void waitForNextCheck() throws InterruptedException {
            synchronized(sleepLock) {
                    if(isDormant) {
                            while(isDormant && !isStopped) {
                                    sleepLock.wait();
                            }
                    } else if(!checkRequested) {
                            sleepLock.wait(5000);
                    }
                    checkRequested = false;
            }
    }

    /* See checkRequested.  While dormant it changes nothing. */
    void requestCheck() {
            synchronized(sleepLock) {
                    checkRequested = true;
                    sleepLock.notifyAll();
            }
    }

    DirectoryDownloadTask(TorConfig config, Directory directory, DirectoryDownloader downloader) {
            this.config = config;
            this.directory = directory;
            this.downloader = downloader;
            this.random = new TorRandom();
            this.outstandingDescriptorTasks = new AtomicInteger();
            this.descriptorProcessor = new DescriptorProcessor(config, directory);
    }

    public synchronized void stop() {
            if(isStopped) {
                    return;
            }
            // First: whoever finds the executor shut down then knows why
            isStopped = true;
            executor.shutdownNow();
    }

    boolean awaitTermination(long timeoutMillis) throws InterruptedException {
            return executor.awaitTermination(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS);
    }

    public void run() {
            try {
                    directory.loadFromStore();
            } catch (RuntimeException e) {
                    failed("Failed to load the cached directory information: "+ e, e);
            }
            directory.waitUntilLoaded();
            while (!isStopped) {
                    if(!isDormant()) {
                            check();
                    }
                    try {
                            waitForNextCheck();
                    } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            return;
                    }
            }
    }

    /*
     * One round.  An exception must not end the loop: nothing would be
     * downloaded any more, and the client would stop working when the
     * consensus expires.  A client stopped just after its start gets here
     * with the executor shut down.
     */
    void check() {
            try {
                    updateCurrentConsensus();
                    checkCertificates();
                    checkConsensus();
                    checkDescriptors();
            } catch (RejectedExecutionException e) {
                    if(!isStopped) {
                            throw e;
                    }
            } catch (RuntimeException e) {
                    failed("Failed to check the directory information: "+ e, e);
            }
    }

    private void checkCertificates() {
            if (isDownloadingCertificates) {
                    return;
            }
            final Set<ConsensusDocument.RequiredCertificate> required = directory.getRequiredCertificates();
            if(required.isEmpty()) {
                    return;
            }
            if(!required.equals(lastRequired)) {
                    certificateBackoff.reset();
            }
            if(certificateBackoff.isWaiting()) {
                    return;
            }
            lastRequired = required;

            isDownloadingCertificates = true;
            executor.execute(new DownloadCertificatesTask());
    }

    /*
     * The consensus that the directory uses, which has checked its
     * signatures.  The one just downloaded used to be taken before that:
     * whoever served it could write one that is valid for years, and no
     * other was asked for until then.
     */
    private void updateCurrentConsensus() {
            final ConsensusDocument consensus = directory.getCurrentConsensusDocument();
            if(consensus != currentConsensus) {
                    setCurrentConsensus(consensus);
                    consensusBackoff.reset();
            }
    }

    void setCurrentConsensus(ConsensusDocument consensus) {
            if (consensus != null) {
                    currentConsensus = consensus;
                    consensusDownloadTime = chooseDownloadTimeForConsensus(consensus);
            } else {
                    currentConsensus = null;
                    consensusDownloadTime = null;
            }
    }

    /*
     * dir-spec 5.1: Downloading network-status documents
     * 
     *   To avoid swarming the caches whenever a consensus expires, the clients
     *   download new consensuses at a randomly chosen time after the caches are
     *   expected to have a fresh consensus, but before their consensus will
     *   expire. (This time is chosen uniformly at random from the interval
     *   between the time 3/4 into the first interval after the consensus is no
     *   longer fresh, and 7/8 of the time remaining after that before the
     *   consensus is invalid.)
     * 
     *   [For example, if a cache has a consensus that became valid at 1:00, and
     *   is fresh until 2:00, and expires at 4:00, that cache will fetch a new
     *   consensus at a random time between 2:45 and 3:50, since 3/4 of the
     *   one-hour interval is 45 minutes, and 7/8 of the remaining 75 minutes is
     *   65 minutes.]
     */
    private Date chooseDownloadTimeForConsensus(ConsensusDocument consensus) {
            final long va = getMilliseconds(consensus.getValidAfterTime());
            final long fu = getMilliseconds(consensus.getFreshUntilTime());
            final long vu = getMilliseconds(consensus.getValidUntilTime());
            final long i1 = fu - va;
            final long start = fu + ((i1 * 3) / 4);
            final long i2 = ((vu - start) * 7) / 8;
            // fresh-until may be the same as valid-until
            final long r = (i2 > 0) ? random.nextLong(i2) : 0;
            final long download = start + r;
            return new Date(download);
    }

    private boolean needConsensusDownload() {
            if(directory.hasPendingConsensus() || consensusBackoff.isWaiting()) {
                    return false;
            }
            if (currentConsensus == null || !currentConsensus.isLive()) {
                    if(currentConsensus == null) {
                            logger.info("Downloading consensus because we have no consensus document");
                    } else {
                            logger.info("Downloading consensus because the document we have is not live");
                    }
                    return true;
            }
            return consensusDownloadTime == null || consensusDownloadTime.before(new Date());
    }

    private long getMilliseconds(Timestamp ts) {
            return ts.getDate().getTime();
    }

    private void checkConsensus() {
            if (isDownloadingConsensus || !needConsensusDownload()) {
                    return;
            }

            isDownloadingConsensus = true;
            executor.execute(new DownloadConsensusTask());
    }

    private void checkDescriptors() {
            if (outstandingDescriptorTasks.get() > 0) {
                    return;
            }
            List<List<HexDigest>> ds = descriptorProcessor
                            .getDescriptorDigestsToDownload();
            if (ds.isEmpty()) {
                    return;
            }
            for (List<HexDigest> dlist : ds) {
                    outstandingDescriptorTasks.incrementAndGet();
                    executor.execute(new DownloadRouterDescriptorsTask(dlist, useMicrodescriptors()));
            }
    }

    private boolean useMicrodescriptors() {
            return config.getUseMicrodescriptors() != AutoBoolValue.FALSE;
    }

    /*
     * A download that failed: a warning, unless the client is stopping, when
     * downloads fail because their circuits and connections are closed
     * under them (debug only).
     */
    private void failed(String message, Exception e) {
        if(isStopped) {
            logger.debug(message);
        } else if(e != null) {
            logger.warn(message, e);
        } else {
            logger.warn(message);
        }
    }

    class DownloadConsensusTask implements Runnable {
        public void run() {
            boolean succeeded = false;
            try {
                // A diff from the consensus we have, if the cache has one (DirCache=2)
                final ConsensusDocument previous = directory.getCurrentConsensusDocument();
                final ConsensusDocument consensus = downloader.downloadCurrentConsensus(useMicrodescriptors(), previous);
                directory.addConsensusDocument(consensus, false);
                if(directory.getCurrentConsensusDocument() == previous) {
                    // The same one, or refused, or waiting for certificates
                    consensusBackoff.failed();
                }
                succeeded = true;
            } catch (DirectoryRequestFailedException e) {
                failed("Failed to download current consensus document: "+ e.getMessage(), null);
            } catch (RuntimeException e) {
                failed("Failed to download current consensus document: "+ e, e);
            } finally {
                isDownloadingConsensus = false;
                if(succeeded) {
                    requestCheck();
                }
            }
        }
    }

    class DownloadRouterDescriptorsTask implements Runnable {
        private final Set<HexDigest> fingerprints;
        private final boolean useMicrodescriptors;

        public DownloadRouterDescriptorsTask(Collection<HexDigest> fingerprints, boolean useMicrodescriptors) {
                this.fingerprints = new HashSet<HexDigest>(fingerprints);
                this.useMicrodescriptors = useMicrodescriptors;
        }

        public void run() {
            boolean succeeded = false;
            try {
                if(useMicrodescriptors) {
                    directory.addRouterMicrodescriptors(downloader.downloadRouterMicrodescriptors(fingerprints));
                } else {
                    directory.addRouterDescriptors(downloader.downloadRouterDescriptors(fingerprints));
                }
                succeeded = true;
            } catch (DirectoryRequestFailedException e) {
                failed("Failed to download router descriptors: "+ e.getMessage(), null);
            } catch (RuntimeException e) {
                failed("Failed to download router descriptors: "+ e, e);
            } finally {
                outstandingDescriptorTasks.decrementAndGet();
                if(succeeded) {
                    requestCheck();
                }
            }
        }
    }

    class DownloadCertificatesTask implements Runnable {
        public void run() {
            boolean succeeded = false;
            try {
                final Set<ConsensusDocument.RequiredCertificate> required = directory.getRequiredCertificates();
                for(KeyCertificate c: downloader.downloadKeyCertificates(required)) {
                    directory.addCertificate(c);
                }
                directory.storeCertificates();
                // Ask for more at once only if some came
                succeeded = required.isEmpty() || !directory.getRequiredCertificates().containsAll(required);
            } catch (DirectoryRequestFailedException e) {
                failed("Failed to download key certificates: "+ e.getMessage(), e);
            } catch (RuntimeException e) {
                failed("Failed to download key certificates: "+ e, e);
            } finally {
                if(!succeeded) {
                    certificateBackoff.failed();
                }
                isDownloadingCertificates = false;
                if(succeeded) {
                    requestCheck();
                }
            }
        }
    }
}
