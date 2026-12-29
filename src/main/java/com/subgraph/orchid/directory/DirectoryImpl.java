package com.subgraph.orchid.directory;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import com.subgraph.orchid.ApplicationProperties;
import com.subgraph.orchid.ConsensusDocument;
import com.subgraph.orchid.ConsensusDocument.ConsensusFlavor;
import com.subgraph.orchid.ConsensusDocument.RequiredCertificate;
import com.subgraph.orchid.Descriptor;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.DirectoryServer;
import com.subgraph.orchid.DirectoryStore;
import com.subgraph.orchid.DirectoryStore.CacheFile;
import com.subgraph.orchid.KeyCertificate;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.RouterDescriptor;
import com.subgraph.orchid.RouterMicrodescriptor;
import com.subgraph.orchid.RouterStatus;
import com.subgraph.orchid.Tor;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.TorConfig.AutoBoolValue;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.crypto.TorRandom;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.data.ProtocolVersions;
import com.subgraph.orchid.data.Timestamp;
import com.subgraph.orchid.directory.consensus.ConsensusDocumentImpl;
import com.subgraph.orchid.directory.parsing.DocumentParser;
import com.subgraph.orchid.directory.parsing.DocumentParserFactory;
import com.subgraph.orchid.directory.parsing.DocumentParsingResult;
import com.subgraph.orchid.events.Event;
import com.subgraph.orchid.events.EventHandler;
import com.subgraph.orchid.events.EventManager;
import com.subgraph.orchid.logging.Logger;

public class DirectoryImpl implements Directory {
    private static final Logger logger = Logger.getInstance(DirectoryImpl.class);

    private final Object loadLock = new Object();
    private boolean isLoaded = false;

    private final DirectoryStore store;
    private final TorConfig config;
    private final StateFile stateFile;
    private final DescriptorCache<RouterMicrodescriptor> microdescriptorCache;
    private final DescriptorCache<RouterDescriptor> basicDescriptorCache;

    /*
     * The relays of the current consensus.  A new consensus brings a new
     * table, which replaces the old one at once: whoever reads sees all the
     * relays of the one or of the other.  The maps used to be emptied and
     * filled again in place, under a lock that the readers did not take;
     * the guard selection could find its guards missing, take new ones in
     * their place and write that to the state file.
     */
    private static final class RouterTable {
        final Map<HexDigest, RouterImpl> byIdentity = new HashMap<HexDigest, RouterImpl>();
        final Map<String, RouterImpl> byNickname = new HashMap<String, RouterImpl>();

        /* Only before the table is published */
        void add(RouterImpl router) {
            byIdentity.put(router.getIdentityHash(), router);
            final String name = router.getNickname();
            if(name != null && !name.equals("Unnamed") && !byNickname.containsKey(name)) {
                byNickname.put(name, router);
            }
        }
    }

    private volatile RouterTable routers = new RouterTable();
    /* Guarded by TrustedAuthorities.getInstance(), as is consensusWaitingForCertificates */
    private final Set<ConsensusDocument.RequiredCertificate> requiredCertificates;
    private boolean haveMinimumRouterInfo;
    private volatile boolean needRecalculateMinimumRouterInfo;
    private final EventManager consensusChangedManager;
    private final TorRandom random;
    private final static DocumentParserFactory parserFactory = new DocumentParserFactoryImpl();

    private volatile ConsensusDocument currentConsensus;
    private ConsensusDocument consensusWaitingForCertificates;
    /* System.nanoTime() when it began to wait */
    private long waitingForCertificatesSince;

    /*
     * How long a consensus may wait for the certificates that its
     * signatures need.  No other consensus is fetched meanwhile, and what
     * signed it is not known yet: anyone can write one whose certificates
     * do not exist.  It used to wait for ever.
     */
    static final long CERTIFICATE_WAIT_MS = 2 * 60 * 1000;
    private long certificateWaitMs = CERTIFICATE_WAIT_MS;

    /* For tests */
    void setCertificateWait(long ms) {
        certificateWaitMs = ms;
    }

    public DirectoryImpl(TorConfig config, DirectoryStore customDirectoryStore) {
        store = (customDirectoryStore == null) ? (new DirectoryStoreImpl(config)) : (customDirectoryStore);
        this.config = config;
        stateFile = new StateFile(store);
        microdescriptorCache = createMicrodescriptorCache(store);
        basicDescriptorCache = createBasicDescriptorCache(store);	
        requiredCertificates = new HashSet<ConsensusDocument.RequiredCertificate>();
        consensusChangedManager = new EventManager();
        random = new TorRandom();
    }

    private static DescriptorCache<RouterMicrodescriptor> createMicrodescriptorCache(DirectoryStore store) {
        return new DescriptorCache<RouterMicrodescriptor>(store, CacheFile.MICRODESCRIPTOR_CACHE, CacheFile.MICRODESCRIPTOR_JOURNAL) {
            @Override
            protected DocumentParser<RouterMicrodescriptor> createDocumentParser(ByteBuffer buffer) {
                return parserFactory.createRouterMicrodescriptorParser(buffer);
            }
        };
    }

    private static DescriptorCache<RouterDescriptor> createBasicDescriptorCache(DirectoryStore store) {
        return new DescriptorCache<RouterDescriptor>(store, CacheFile.DESCRIPTOR_CACHE, CacheFile.DESCRIPTOR_JOURNAL) {
            @Override
            protected DocumentParser<RouterDescriptor> createDocumentParser(ByteBuffer buffer) {
                return parserFactory.createRouterDescriptorParser(buffer, false);
            }
        };
    }

    public synchronized boolean haveMinimumRouterInfo() {
        if(needRecalculateMinimumRouterInfo) {
            checkMinimumRouterInfo();
        }
        return haveMinimumRouterInfo;
    }

    private synchronized void checkMinimumRouterInfo() {
        if(currentConsensus == null || !isReasonablyLive(currentConsensus, System.currentTimeMillis())) {
            needRecalculateMinimumRouterInfo = true;
            haveMinimumRouterInfo = false;
            return;
        }

        int routerCount = 0;
        int descriptorCount = 0;
        for(Router r: routers.byIdentity.values()) {
            routerCount++;
            if(!r.isDescriptorDownloadable()){
                descriptorCount++;
            }
        }
        needRecalculateMinimumRouterInfo = false;
        haveMinimumRouterInfo = (descriptorCount * 4 > routerCount);
    }

    @Override
    public void loadFromStore() {
        logger.info("Loading cached network information from disk");

        synchronized(loadLock) {
            if(isLoaded) {
                return;
            }
            boolean useMicrodescriptors = config.getUseMicrodescriptors() != AutoBoolValue.FALSE;
            last = System.currentTimeMillis();
            try {
                loadFiles(useMicrodescriptors);
            } finally {
                // Even if a file could not be read: others wait for this
                isLoaded = true;
                loadLock.notifyAll();
            }
        }
    }

    private void loadFiles(boolean useMicrodescriptors) {
            logger.info("Loading certificates");
            loadCertificates(store.loadCacheFile(CacheFile.CERTIFICATES));
            logElapsed();

            logger.info("Loading consensus");
            loadConsensus(store.loadCacheFile(useMicrodescriptors ? CacheFile.CONSENSUS_MICRODESC : CacheFile.CONSENSUS));
            logElapsed();

            if(!useMicrodescriptors) {
                logger.info("Loading descriptors");
                basicDescriptorCache.initialLoad();
            } else {
                logger.info("Loading microdescriptor cache");
                microdescriptorCache.initialLoad();
            }
            if(currentConsensus != null) {
                // It was read before the descriptors
                markListedDescriptors(currentConsensus);
            }
            needRecalculateMinimumRouterInfo = true;
            logElapsed();

            logger.info("loading state file");
            stateFile.parseBuffer(store.loadCacheFile(CacheFile.STATE));
            logElapsed();
    }

    @Override
    public void close() {
        basicDescriptorCache.shutdown();
        microdescriptorCache.shutdown();
    }

    @Override
    public boolean awaitTermination(long timeoutMillis) throws InterruptedException {
        final long deadline = System.currentTimeMillis() + timeoutMillis;
        return basicDescriptorCache.awaitTermination(timeoutMillis)
                & microdescriptorCache.awaitTermination(Math.max(0, deadline - System.currentTimeMillis()));
    }

    private long last = 0;
    private void logElapsed() {
        final long now = System.currentTimeMillis();
        final long elapsed =  now - last;
        last = now;
        logger.debug("Loaded in "+ elapsed + " ms.");
    }

    private void loadCertificates(ByteBuffer buffer) {
        if(!buffer.hasRemaining()) {
            logger.debug("No cached certificates");
            return;
        }
        final DocumentParser<KeyCertificate> parser = parserFactory.createKeyCertificateParser(buffer);
        final DocumentParsingResult<KeyCertificate> result = parser.parse();
        if(testResult(result, "certificates")) {
            for(KeyCertificate cert: result.getParsedDocuments()) {
                addCertificate(cert);
            }
        }
    }

    private void loadConsensus(ByteBuffer buffer) {
        /*
         * With no cache file (first start, or a removed data directory) the
         * parser returns an empty document, whose signature check fails and
         * used to produce a misleading "Unable to verify signatures on
         * consensus document" warning on every fresh start.
         */
        if(!buffer.hasRemaining()) {
            logger.debug("No cached consensus");
            return;
        }
        final DocumentParser<ConsensusDocument> parser = parserFactory.createConsensusDocumentParser(buffer);
        final DocumentParsingResult<ConsensusDocument> result = parser.parse();
        if(testResult(result, "consensus")) {
            addConsensusDocument(result.getDocument(), true);
        }
    }

    private boolean testResult(DocumentParsingResult<?> result, String type) {
        if(result.isOkay()) {
            return true;
        } else if(result.isError()) {
            logger.warn("Parsing error loading "+ type + " : "+ result.getMessage());
        } else if(result.isInvalid()) {
            logger.warn("Problem loading "+ type + " : "+ result.getMessage());
        } else {
            logger.warn("Unknown problem loading "+ type);
        }
        return false;
    }

    @Override
    public void waitUntilLoaded() {
        synchronized (loadLock) {
            while(!isLoaded) {
                try {
                    loadLock.wait();
                } catch (InterruptedException e) {
                    logger.warn("Thread interrupted while waiting for directory to load from disk");
                }
            }
        }
    }

    @Override
    public Collection<DirectoryServer> getDirectoryAuthorities() {
        return TrustedAuthorities.getInstance().getAuthorityServers();
    }

    /*
     * Only v3 directory authorities serve the consensus and the key
     * certificates; the bridge authority (Serge) does not and is never used
     * by clients for directory requests.
     */
    @Override
    public DirectoryServer getRandomDirectoryAuthority() {
        final List<DirectoryServer> servers = getV3Authorities();
        final int idx = random.nextInt(servers.size());
        return servers.get(idx);
    }

    private List<DirectoryServer> getV3Authorities() {
        final List<DirectoryServer> servers = new ArrayList<DirectoryServer>();
        for(DirectoryServer ds: TrustedAuthorities.getInstance().getAuthorityServers()) {
            if(ds.getV3Identity() != null) {
                servers.add(ds);
            }
        }
        return servers;
    }

    /*
     * Weights used to choose a bootstrap directory, scaled by 10.  As in Tor
     * (router_pick_fallback_dirserver(), DirAuthorityFallbackRate), each
     * authority is a tenth as likely to be picked as each fallback directory,
     * so with the built-in list the authorities get well under 1% of the
     * bootstrap requests.
     */
    private final static int FALLBACK_DIRECTORY_WEIGHT = 10;
    private final static int AUTHORITY_DIRECTORY_WEIGHT = 1;

    @Override
    public Router getRandomBootstrapDirectory() {
        final List<Router> fallbacks = reachable(bootstrapFallbacks(ApplicationProperties.usesDefaultDirectoryAuthorities(),
                FallbackDirectories.getInstance().getFallbackDirectories()));
        final List<DirectoryServer> authorities = reachable(getV3Authorities());
        if(fallbacks.isEmpty() && authorities.isEmpty()) {
            // Nothing reachable as configured: try anyway rather than fail outright
            final List<DirectoryServer> all = getV3Authorities();
            return all.get(random.nextInt(all.size()));
        }
        final int fallbackTotal = fallbacks.size() * FALLBACK_DIRECTORY_WEIGHT;
        final int total = fallbackTotal + authorities.size() * AUTHORITY_DIRECTORY_WEIGHT;
        final int r = random.nextInt(total);
        if(r < fallbackTotal) {
            return fallbacks.get(r / FALLBACK_DIRECTORY_WEIGHT);
        } else {
            return authorities.get((r - fallbackTotal) / AUTHORITY_DIRECTORY_WEIGHT);
        }
    }

    /*
     * The built-in fallback directories are caches of the public Tor
     * network.  With directory authorities of one's own (a private network,
     * such as chutney's), Tor does not use them (DirAuthority), and neither
     * does Orchid: they would serve a consensus that the authorities did not
     * sign, and on a network without Internet access they cannot be reached.
     */
    /* The bootstrap directories whose ORPort ClientUseIPv4 and ClientUseIPv6 allow. */
    private <T extends Router> List<T> reachable(List<T> routers) {
        if(config == null) {
            return routers;
        }
        final List<T> result = new ArrayList<T>();
        for(T r: routers) {
            if(com.subgraph.orchid.connections.OrAddressChooser.isReachable(r, config)) {
                result.add(r);
            }
        }
        return result;
    }

    static List<Router> bootstrapFallbacks(boolean defaultAuthorities, List<Router> builtIn) {
        return defaultAuthorities ? builtIn : Collections.<Router>emptyList();
    }

    @Override
    public Set<ConsensusDocument.RequiredCertificate> getRequiredCertificates() {
        synchronized(TrustedAuthorities.getInstance()) {
            return new HashSet<ConsensusDocument.RequiredCertificate>(requiredCertificates);
        }
    }

    @Override
    public synchronized void addCertificate(KeyCertificate certificate) {
        // The lock of this object before that of TrustedAuthorities, as in addConsensusDocument()
        synchronized(TrustedAuthorities.getInstance()) {
            final boolean wasRequired = removeRequiredCertificate(certificate);
            final DirectoryServer as = TrustedAuthorities.getInstance().getAuthorityServerByIdentity(certificate.getAuthorityFingerprint());
            if(as == null) {
                logger.warn("Certificate read for unknown directory authority with identity: "+ certificate.getAuthorityFingerprint());
                return;
            }
            as.addCertificate(certificate);

            if(consensusWaitingForCertificates != null && wasRequired) {

                switch(consensusWaitingForCertificates.verifySignatures()) {
                case STATUS_FAILED:
                    dropPendingConsensus();
                    return;

                case STATUS_VERIFIED:
                    final ConsensusDocument verified = consensusWaitingForCertificates;
                    consensusWaitingForCertificates = null;
                    addConsensusDocument(verified, false);
                    return;

                case STATUS_NEED_CERTS:
                    requiredCertificates.addAll(consensusWaitingForCertificates.getRequiredCertificates());
                    return;
                }
            }
        }
    }

    /* With the lock of TrustedAuthorities: only what the current consensus lacks is still wanted */
    private void dropPendingConsensus() {
        consensusWaitingForCertificates = null;
        requiredCertificates.clear();
        final ConsensusDocument current = currentConsensus;
        if(current != null) {
            requiredCertificates.addAll(current.getRequiredCertificates());
        }
    }

    private boolean removeRequiredCertificate(KeyCertificate certificate) {
        final Iterator<RequiredCertificate> it = requiredCertificates.iterator();
        while(it.hasNext()) {
            RequiredCertificate r = it.next();
            if(r.getSigningKey().equals(certificate.getAuthoritySigningKey().getFingerprint())) {
                it.remove();
                return true;
            }
        }
        return false;
    }

    @Override
    public void storeCertificates() {
        synchronized(TrustedAuthorities.getInstance()) {
            final List<KeyCertificate> certs = new ArrayList<KeyCertificate>();
            for(DirectoryServer ds: TrustedAuthorities.getInstance().getAuthorityServers()) {
                certs.addAll(ds.getCertificates());
            }
            store.writeDocumentList(CacheFile.CERTIFICATES, certs);
        }
    }

    @Override
    public void addRouterDescriptors(List<RouterDescriptor> descriptors) {
        basicDescriptorCache.addDescriptors(descriptors);
        needRecalculateMinimumRouterInfo = true;
    }

    /*
     * How far outside its validity period a consensus may still be used, as
     * in Tor (REASONABLY_LIVE_TIME): a client whose consensus has just
     * expired, or whose clock is a little off, keeps working while it
     * fetches a new one.  Since 3.6.1 it also starts to work: up to 3.6.0
     * no circuit was built, and no descriptor fetched, after a start with a
     * consensus that is not live, so that Orchid was of no use while the
     * authorities made no new one, or with a clock three hours ahead.
     */
    final static long REASONABLY_LIVE_TIME = 24 * 60 * 60 * 1000L;

    /**
     * Whether a consensus is recent enough to use at time <code>now</code>:
     * no more than {@link #REASONABLY_LIVE_TIME} after its valid-until time
     * and no more than that before its valid-after time.
     */
    public static boolean isReasonablyLive(ConsensusDocument consensus, long now) {
        final Timestamp validAfter = consensus.getValidAfterTime();
        final Timestamp validUntil = consensus.getValidUntilTime();
        if(validAfter == null || validUntil == null) {
            return false;
        }
        return now >= validAfter.getTime() - REASONABLY_LIVE_TIME && now <= validUntil.getTime() + REASONABLY_LIVE_TIME;
    }

    @Override
    public synchronized void addConsensusDocument(ConsensusDocument consensus, boolean fromCache) {
        if(consensus.equals(currentConsensus)){
            return;
        }

        /*
         * A consensus that expired long ago, or that is not valid for another
         * day, used to be accepted as long as its signatures were good.  An
         * old consensus lists relays that may be gone, and keys and flags
         * that have changed, and it can be replayed by anyone who kept a
         * copy: whoever serves directory documents could pin a client to the
         * network of an earlier day.
         */
        if(!isReasonablyLive(consensus, System.currentTimeMillis())) {
            final String which = fromCache ? "Cached consensus" : "Consensus document";
            logger.warn(which +" valid from "+ consensus.getValidAfterTime() +" until "+ consensus.getValidUntilTime()
                    +" is too old or too new to use, discarding (is the system clock right?)");
            return;
        }

        if(currentConsensus != null && consensus.getValidAfterTime().isBefore(currentConsensus.getValidAfterTime())) {
            logger.warn("New consensus document is older than current consensus document");
            return;
        }

        synchronized(TrustedAuthorities.getInstance()) {
            switch(consensus.verifySignatures()) {
            case STATUS_FAILED:
                logger.warn("Unable to verify signatures on consensus document, discarding...");
                return;

            case STATUS_NEED_CERTS:
                dropPendingConsensus();
                consensusWaitingForCertificates = consensus;
                waitingForCertificatesSince = System.nanoTime();
                requiredCertificates.addAll(consensus.getRequiredCertificates());
                return;

            case STATUS_VERIFIED:
                break;
            }
            consensusWaitingForCertificates = null;
            requiredCertificates.clear();
            requiredCertificates.addAll(consensus.getRequiredCertificates());

        }
        final Map<HexDigest, RouterImpl> oldRouterByIdentity = routers.byIdentity;
        final RouterTable table = new RouterTable();

        for(RouterStatus status: consensus.getRouterStatusEntries()) {
            if(status.hasFlag("Running") && status.hasFlag("Valid")) {
                table.add(updateOrCreateRouter(status, oldRouterByIdentity));
            }
        }
        markListedDescriptors(consensus);

        logger.debug("Loaded "+ table.byIdentity.size() +" routers from consensus document");
        routers = table;
        currentConsensus = consensus;
        needRecalculateMinimumRouterInfo = true;
        logMissingProtocols(consensus);

        if(!fromCache) {
            storeCurrentConsensus();
        }
        releaseConsensusText(consensus);
        consensusChangedManager.fireEvent(new Event() {});
    }

    /* What was last logged by logMissingProtocols(), so that each change is logged once */
    private String lastMissingProtocols = "";

    /*
     * Tor exits when it lacks a protocol of required-client-protocols and
     * warns of recommended-client-protocols.  Orchid only warns, since an
     * application should decide, and the network then sees it as an
     * outdated client.
     */
    private void logMissingProtocols(ConsensusDocument consensus) {
        final ProtocolVersions required = consensus.getRequiredClientProtocols().missingFrom(ProtocolVersions.ORCHID_CLIENT);
        final ProtocolVersions recommended = consensus.getRecommendedClientProtocols().missingFrom(ProtocolVersions.ORCHID_CLIENT);
        final String key = required.toProtocolString() +"|"+ recommended.toProtocolString();
        if(key.equals(lastMissingProtocols)) {
            return;
        }
        lastMissingProtocols = key;
        if(!required.isEmpty()) {
            logger.warn("The Tor network requires protocols that this version of Orchid does not support: "
                    + required.toProtocolString() +".  Tor would refuse to run; update Orchid."
                    + (config.getRequireClientProtocols() ? "  New streams are refused until then (RequireClientProtocols)." : ""));
        } else if(!recommended.isEmpty()) {
            logger.info("The Tor network recommends protocols that this version of Orchid does not support: "
                    + recommended.toProtocolString());
        }
    }

    /*
     * The text of the consensus stays in the cache file rather than in
     * memory (some 3 MB), and is read from there for the next diff.  If the
     * file does not hold it (no data directory, a failed write), it is kept.
     */
    private void releaseConsensusText(ConsensusDocument consensus) {
        if(!(consensus instanceof ConsensusDocumentImpl)) {
            return;
        }
        final CacheFile file = (consensus.getFlavor() == ConsensusFlavor.MICRODESC)
                ? CacheFile.CONSENSUS_MICRODESC : CacheFile.CONSENSUS;
        final boolean released = ((ConsensusDocumentImpl) consensus).releaseRawDocumentData(new Supplier<String>() {
            public String get() {
                final ByteBuffer buffer = store.loadCacheFile(file);
                if(buffer == null || !buffer.hasRemaining()) {
                    return null;
                }
                final byte[] bytes = new byte[buffer.remaining()];
                buffer.duplicate().get(bytes);
                return new String(bytes, Tor.getDefaultCharset());
            }
        });
        if(!released) {
            logger.debug("Keeping the text of the consensus in memory: the cache file does not hold it");
        }
    }

    private void storeCurrentConsensus() {
        if(currentConsensus != null) {
            if(currentConsensus.getFlavor() == ConsensusFlavor.MICRODESC) {
                store.writeDocument(CacheFile.CONSENSUS_MICRODESC, currentConsensus);
            } else {
                store.writeDocument(CacheFile.CONSENSUS, currentConsensus);
            }
        }
    }

    /* So that the cache knows which descriptors are of use no more */
    private void markListedDescriptors(ConsensusDocument consensus) {
        final boolean isMicrodescriptor = consensus.getFlavor() == ConsensusFlavor.MICRODESC;
        final List<HexDigest> digests = new ArrayList<HexDigest>();
        for(RouterStatus rs: consensus.getRouterStatusEntries()) {
            final HexDigest digest = isMicrodescriptor ? rs.getMicrodescriptorDigest() : rs.getDescriptorDigest();
            if(digest != null) {
                digests.add(digest);
            }
        }
        (isMicrodescriptor ? microdescriptorCache : basicDescriptorCache).markListed(digests, consensus.getValidAfterTime().getTime());
    }

    private RouterImpl updateOrCreateRouter(RouterStatus status, Map<HexDigest, RouterImpl> knownRouters) {
        final RouterImpl router = knownRouters.get(status.getIdentity());
        if(router == null){
            return RouterImpl.createFromRouterStatus(this, status);
        }
        router.updateStatus(status);
        return router;
    }

    @Override
    public synchronized void addRouterMicrodescriptors(List<RouterMicrodescriptor> microdescriptors) {
        microdescriptorCache.addDescriptors(microdescriptors);
        needRecalculateMinimumRouterInfo = true;
    }

    @Override
    public List<Router> getRoutersWithDownloadableDescriptors() {
        waitUntilLoaded();
        final List<Router> downloadable = new ArrayList<Router>();
        for(RouterImpl router: routers.byIdentity.values()) {
            if(router.isDescriptorDownloadable()){
                downloadable.add(router);
            }
        }

        for(int i = 0; i < downloadable.size(); i++) {
            final Router a = downloadable.get(i);
            final int swapIdx = random.nextInt(downloadable.size());
            final Router b = downloadable.get(swapIdx);
            downloadable.set(i, b);
            downloadable.set(swapIdx, a);
        }

        return downloadable;
    }

    @Override
    public ConsensusDocument getCurrentConsensusDocument() {
        return currentConsensus;
    }

    @Override
    public boolean hasPendingConsensus() {
        synchronized (TrustedAuthorities.getInstance()) {
            if(consensusWaitingForCertificates != null
                    && System.nanoTime() - waitingForCertificatesSince >= certificateWaitMs * 1000000L) {
                logger.warn("The certificates that a new consensus needs could not be fetched; discarding it");
                dropPendingConsensus();
            }
            return consensusWaitingForCertificates != null;
        }
    }

    @Override
    public void registerConsensusChangedHandler(EventHandler handler) {
        consensusChangedManager.addListener(handler);
    }

    @Override
    public void unregisterConsensusChangedHandler(EventHandler handler) {
        consensusChangedManager.removeListener(handler);
    }

    @Override
    public Router getRouterByName(String name) {
        if(name.equals("Unnamed")) {
            return null;
        }
        if(name.length() == 41 && name.charAt(0) == '$') {
            try {
                final HexDigest identity = HexDigest.createFromString(name.substring(1));
                return getRouterByIdentity(identity);
            } catch (Exception e) {
                return null;
            }
        }
        waitUntilLoaded();
        return routers.byNickname.get(name);
    }

    @Override
    public Router getRouterByIdentity(HexDigest identity) {
        waitUntilLoaded();
        return routers.byIdentity.get(identity);
    }

    @Override
    public List<Router> getRouterListByNames(List<String> names) {
        waitUntilLoaded();
        final List<Router> result = new ArrayList<Router>();
        for(String n: names) {
            final Router r = getRouterByName(n);
            if(r == null){
                throw new TorException("Could not find router named: "+ n);
            }
            result.add(r);
        }
        return result;
    }

    @Override
    public List<Router> getAllRouters() {
        waitUntilLoaded();
        return new ArrayList<Router>(routers.byIdentity.values());
    }

    @Override
    public List<Map<String, String>> getGuardState() {
        waitUntilLoaded();
        return stateFile.getGuards();
    }

    @Override
    public void setGuardState(List<Map<String, String>> guards) {
        waitUntilLoaded();
        stateFile.setGuards(guards);
    }

    /* Identity of a router whose descriptor is wanted now -> when it was last asked for. */
    private final Map<HexDigest, Long> descriptorsRequestedNow = new HashMap<HexDigest, Long>();
    private static final long DESCRIPTOR_REQUEST_LIFETIME = 10 * 60 * 1000;

    @Override
    public synchronized void requestDescriptorsNow(Collection<HexDigest> identities) {
        final long now = System.currentTimeMillis();
        for(HexDigest id: identities) {
            descriptorsRequestedNow.put(id, now);
        }
    }

    @Override
    public synchronized Set<HexDigest> getDescriptorsRequestedNow() {
        final long now = System.currentTimeMillis();
        final Set<HexDigest> wanted = new HashSet<HexDigest>();
        final Iterator<Map.Entry<HexDigest, Long>> it = descriptorsRequestedNow.entrySet().iterator();
        while(it.hasNext()) {
            final Map.Entry<HexDigest, Long> e = it.next();
            final RouterImpl router = routers.byIdentity.get(e.getKey());
            if(router == null || !router.isDescriptorDownloadable() || now - e.getValue() > DESCRIPTOR_REQUEST_LIFETIME) {
                it.remove();
            } else {
                wanted.add(e.getKey());
            }
        }
        return wanted;
    }

    @Override
    public RouterMicrodescriptor getMicrodescriptorFromCache(HexDigest descriptorDigest) {
        return microdescriptorCache.getDescriptor(descriptorDigest);
    }


    @Override
    public RouterDescriptor getBasicDescriptorFromCache(HexDigest descriptorDigest) {
        return basicDescriptorCache.getDescriptor(descriptorDigest);
    }

    @Override
    public com.subgraph.orchid.geoip.CountryCodeService getCountryCodeService() {
        return com.subgraph.orchid.geoip.CountryCodeService.forConfig(config);
    }
}
