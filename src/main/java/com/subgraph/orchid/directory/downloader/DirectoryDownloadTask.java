package com.subgraph.orchid.directory.downloader;

import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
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
    }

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
            executor.shutdownNow();
            isStopped = true;
    }

    boolean awaitTermination(long timeoutMillis) throws InterruptedException {
            return executor.awaitTermination(timeoutMillis, java.util.concurrent.TimeUnit.MILLISECONDS);
    }

    public void run() {
            directory.loadFromStore();
            directory.waitUntilLoaded();
            setCurrentConsensus(directory.getCurrentConsensusDocument());
            while (!isStopped) {
                    if(!isDormant()) {
                            checkCertificates();
                            checkConsensus();
                            checkDescriptors();
                    }
                    try {
                            waitForNextCheck();
                    } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            return;
                    }
            }
    }

    private void checkCertificates() {
            if (isDownloadingCertificates
                            || directory.getRequiredCertificates().isEmpty()) {
                    return;
            }

            isDownloadingCertificates = true;
            executor.execute(new DownloadCertificatesTask());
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
            final long r = random.nextLong(i2);
            final long download = start + r;
            return new Date(download);
    }

    private boolean needConsensusDownload() {
            if(directory.hasPendingConsensus()) {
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
            return consensusDownloadTime.before(new Date());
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
                final ConsensusDocument consensus = downloader.downloadCurrentConsensus(useMicrodescriptors(),
                        directory.getCurrentConsensusDocument());
                setCurrentConsensus(consensus);
                directory.addConsensusDocument(consensus, false);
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
                for(KeyCertificate c: downloader.downloadKeyCertificates(directory.getRequiredCertificates())) {
                    directory.addCertificate(c);
                }
                directory.storeCertificates();
                succeeded = true;
            } catch (DirectoryRequestFailedException e) {
                failed("Failed to download key certificates: "+ e.getMessage(), e);
            } catch (RuntimeException e) {
                failed("Failed to download key certificates: "+ e, e);
            } finally {
                isDownloadingCertificates = false;
                if(succeeded) {
                    requestCheck();
                }
            }
        }
    }
}
