package com.subgraph.orchid.circuits;

import java.io.IOException;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.ReentrantLock;

import com.subgraph.orchid.HiddenServiceCircuit;
import com.subgraph.orchid.IsolationLimitException;
import com.subgraph.orchid.Circuit;
import com.subgraph.orchid.CircuitBuildHandler;
import com.subgraph.orchid.CircuitInfo;
import com.subgraph.orchid.CircuitManager;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.Connection;
import com.subgraph.orchid.ConnectionCache;
import com.subgraph.orchid.ConsensusDocument;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.DirectoryCircuit;
import com.subgraph.orchid.DormantListener;
import com.subgraph.orchid.ExitCircuit;
import com.subgraph.orchid.GuardInfo;
import com.subgraph.orchid.InternalCircuit;
import com.subgraph.orchid.logging.SafeLogging;
import com.subgraph.orchid.circuits.path.PathSelectionFailedException;
import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.ResolveResult;
import com.subgraph.orchid.RelayInfo;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamConnectFailedException;
import com.subgraph.orchid.Threading;
import com.subgraph.orchid.Tor;
import com.subgraph.orchid.data.ProtocolVersions;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.circuits.guards.EntryGuards;
import com.subgraph.orchid.circuits.guards.VanguardsLite;
import com.subgraph.orchid.circuits.hs.HiddenServiceManager;
import com.subgraph.orchid.circuits.path.CircuitPathChooser;
import com.subgraph.orchid.crypto.TorRandom;
import com.subgraph.orchid.dashboard.DashboardRenderable;
import com.subgraph.orchid.dashboard.DashboardRenderer;
import com.subgraph.orchid.data.IPv4Address;
import com.subgraph.orchid.data.IPv6Address;
import com.subgraph.orchid.logging.Logger;
import com.subgraph.orchid.misc.TrafficCounter;
import com.subgraph.orchid.directory.downloader.DirectoryDownloaderImpl;

public class CircuitManagerImpl implements CircuitManager, DashboardRenderable {
	private static final Logger logger = Logger.getInstance(CircuitManagerImpl.class);
	private final static int OPEN_DIRECTORY_STREAM_RETRY_COUNT = 5;
	private final static int OPEN_DIRECTORY_STREAM_TIMEOUT = 10 * 1000;
	
	interface CircuitFilter {
		boolean filter(Circuit circuit);
	}

	private final TorConfig config;
	private final Directory directory;
	private final ConnectionCache connectionCache;
	private final Set<CircuitImpl> activeCircuits;
	private final Queue<InternalCircuit> cleanInternalCircuits;
	private int requestedInternalCircuitCount = 0;
	private int pendingInternalCircuitCount = 0;
	private final TorRandom random;
	private final PendingExitStreams pendingExitStreams;
	private final ScheduledExecutorService scheduledExecutor = Threading.newSingleThreadScheduledPool("CircuitManager worker");
	private final CircuitCreationTask circuitCreationTask;
	private final TorInitializationTracker initializationTracker;
	private final CircuitPathChooser pathChooser;
	private final TrafficCounter trafficCounter;
	private final NewIdentityLimiter newIdentityLimiter;
	private final DirectoryDownloaderImpl directoryDownloader;
	private final DormantController dormantController;
	/* The once a second circuit creation task; cancelled while dormant.  Guarded by lock. */
	private ScheduledFuture<?> circuitCreationFuture;

	CircuitPathChooser getPathChooser() {
		return pathChooser;
	}

	/* The consensus parameter circpad_padding_disabled */
	boolean isCircuitPaddingDisabledByConsensus() {
		final ConsensusDocument consensus = directory.getCurrentConsensusDocument();
		return consensus != null && consensus.getIntegerParameter("circpad_padding_disabled", 0, 0, 1) != 0;
	}

	/**
	 * The congestion control parameters for a rendezvous circuit, or null
	 * if congestion control is turned off or there is no consensus yet.
	 */
	public CongestionControlParameters getOnionServiceCongestionControl(boolean singleOnionService) {
		if(!config.getCongestionControl()) {
			return null;
		}
		final CongestionControlParameters p = getCongestionControlParameters();
		return p.isVegasEnabled() ? p.forOnionService(singleOnionService) : null;
	}

	/* The congestion control parameters of the current consensus (defaults without one) */
	CongestionControlParameters getCongestionControlParameters() {
		return CongestionControlParameters.fromConsensus(directory.getCurrentConsensusDocument());
	}

	TorConfig getConfig() {
		return config;
	}

	/** Counts the data of the streams on this manager's circuits. */
	TrafficCounter getTrafficCounter() {
		return trafficCounter;
	}

	/** The unread data of the streams on this manager's circuits with congestion control. */
	ReceiveBudget getReceiveBudget() {
		return receiveBudget;
	}
	private final ReceiveBudget receiveBudget;
	private final HiddenServiceManager hiddenServiceManager;
	private final ReentrantLock lock = Threading.lock("circuitManager");

	private boolean isBuilding = false;

	public CircuitManagerImpl(TorConfig config, DirectoryDownloaderImpl directoryDownloader, Directory directory, ConnectionCache connectionCache, TorInitializationTracker initializationTracker) {
		this(config, directoryDownloader, directory, connectionCache, initializationTracker, new TrafficCounter());
	}

	public CircuitManagerImpl(TorConfig config, DirectoryDownloaderImpl directoryDownloader, Directory directory, ConnectionCache connectionCache, TorInitializationTracker initializationTracker, TrafficCounter trafficCounter) {
		this.config = config;
		this.trafficCounter = trafficCounter;
		this.receiveBudget = new ReceiveBudget(config);
		this.directory = directory;
		this.connectionCache = connectionCache;
		this.pathChooser = CircuitPathChooser.create(config, directory);
		if(config.getUseEntryGuards() || config.getUseBridges()) {
			this.pathChooser.enableEntryGuards(new EntryGuards(config, directoryDownloader, directory));
			this.pathChooser.enableVanguardsLite(new VanguardsLite(config, directory));
		}
		this.pendingExitStreams = new PendingExitStreams(config);
		this.circuitCreationTask = new CircuitCreationTask(config, directory, connectionCache, pathChooser, this, initializationTracker);
		this.activeCircuits = new HashSet<CircuitImpl>();
		this.cleanInternalCircuits = new LinkedList<InternalCircuit>();
		this.random = new TorRandom();
		
		this.initializationTracker = initializationTracker;
		this.hiddenServiceManager = new HiddenServiceManager(config, directory, this);
		
		this.newIdentityLimiter = new NewIdentityLimiter(scheduledExecutor, new Runnable() {
			public void run() {
				applyNewIdentity();
			}
		});
		this.directoryDownloader = directoryDownloader;
		this.dormantController = new DormantController(config, new DormantController.Hooks() {
			public void enterDormant() {
				enterDormantMode();
			}
			public void leaveDormant() {
				leaveDormantMode();
			}
		});

		directoryDownloader.setCircuitManager(this);
	}

	public void startBuildingCircuits() {
		lock.lock();
		try {
			isBuilding = true;
			dormantController.noteStartup();
			if(!dormantController.isDormant()) {
				scheduleCircuitCreationTask();
			}
		} finally {
			lock.unlock();
		}
	}

	/* Called with lock held. */
	private void scheduleCircuitCreationTask() {
		if(circuitCreationFuture == null || circuitCreationFuture.isDone()) {
			circuitCreationFuture = scheduledExecutor.scheduleAtFixedRate(circuitCreationTask, 0, 1000, TimeUnit.MILLISECONDS);
		}
	}

	/*
	 * Dormant mode (Tor's DormantClientTimeout, SIGNAL DORMANT and ACTIVE):
	 * see DormantController.  Becoming dormant stops the once a second
	 * task, so that no circuits are built in advance and the CPU is not
	 * woken up; retires the circuits that no stream uses, so that the
	 * connections to the guards close once idle; stops the directory
	 * downloads; and asks the guards to stop padding.  A stream request
	 * undoes all of it before it waits for a circuit.
	 */
	private void enterDormantMode() {
		lock.lock();
		try {
			if(circuitCreationFuture != null) {
				circuitCreationFuture.cancel(false);
				circuitCreationFuture = null;
			}
		} finally {
			lock.unlock();
		}
		final int retired = retireCircuitsWithoutStreams();
		logger.debug("Dormant: retired "+ retired +" circuits without streams");
		directoryDownloader.setDormant(true);
		connectionCache.setDormant(true);
	}

	private void leaveDormantMode() {
		connectionCache.setDormant(false);
		directoryDownloader.setDormant(false);
		lock.lock();
		try {
			if(isBuilding) {
				scheduleCircuitCreationTask();
			}
		} finally {
			lock.unlock();
		}
	}

	/*
	 * Retire every circuit, being built or open, that carries no stream:
	 * those built in advance, and those whose streams have ended.  Circuits
	 * with streams are left alone; the streams keep working.
	 */
	private int retireCircuitsWithoutStreams() {
		int retired = 0;
		for(Circuit c: getCircuitsByFilter(null)) {
			if(c instanceof CircuitImpl && !c.isMarkedForClose() && c.getActiveStreams().isEmpty()) {
				((CircuitImpl) c).retire();
				retired++;
			}
		}
		synchronized(cleanInternalCircuits) {
			cleanInternalCircuits.clear();
		}
		return retired;
	}

	/*
	 * Whether an application has a stream open: a stream on any circuit but
	 * a directory circuit (Orchid's own requests).
	 */
	boolean hasOpenClientStreams() {
		return !getCircuitsByFilter(new CircuitFilter() {
			public boolean filter(Circuit circuit) {
				return !(circuit instanceof DirectoryCircuitImpl) && !circuit.getActiveStreams().isEmpty();
			}
		}).isEmpty();
	}

	/*
	 * Called by the circuit creation task about once a second.
	 *
	 * @return true if Orchid has just become dormant: the task stops.
	 */
	boolean checkDormant() {
		return dormantController.checkIdle(hasOpenClientStreams());
	}

	@Override
	public boolean isDormant() {
		return dormantController.isDormant();
	}

	@Override
	public void setDormant(boolean dormant) {
		dormantController.setDormant(dormant);
	}

	@Override
	public void addDormantListener(DormantListener listener) {
		dormantController.addListener(listener);
	}

	@Override
	public void removeDormantListener(DormantListener listener) {
		dormantController.removeListener(listener);
	}

	public void stopBuildingCircuits(boolean killCircuits) {
		lock.lock();
		try {
			isBuilding = false;
			scheduledExecutor.shutdownNow();
		} finally {
			lock.unlock();
		}
		circuitCreationTask.stop();
		hiddenServiceManager.stop();

		if (killCircuits) {
			ArrayList<CircuitImpl> circuits;
			synchronized (activeCircuits) {
				circuits = new ArrayList<CircuitImpl>(activeCircuits);
			}
			for (CircuitImpl c : circuits) {
				c.destroyCircuit();
			}
		}
	}

	@Override
	public boolean awaitTermination(long timeoutMillis) throws InterruptedException {
		final long deadline = System.currentTimeMillis() + timeoutMillis;
		return scheduledExecutor.awaitTermination(timeoutMillis, TimeUnit.MILLISECONDS)
				& circuitCreationTask.awaitTermination(Math.max(0, deadline - System.currentTimeMillis()))
				& hiddenServiceManager.awaitStop(Math.max(0, deadline - System.currentTimeMillis()));
	}

	public ExitCircuit createNewExitCircuit(Router exitRouter) {
		return CircuitImpl.createExitCircuit(this, exitRouter);
	}

	void addActiveCircuit(CircuitImpl circuit) {
		synchronized (activeCircuits) {
			activeCircuits.add(circuit);
			activeCircuits.notifyAll();
		}

		boolean doDestroy;
		lock.lock();
		try {
			doDestroy = !isBuilding;
		} finally {
			lock.unlock();
		}

		if (doDestroy) {
			// we were asked to stop since this circuit was started
			circuit.destroyCircuit();
		}
	}

	void removeActiveCircuit(CircuitImpl circuit) {
		synchronized (activeCircuits) {
			activeCircuits.remove(circuit);
		}
	}

	int getActiveCircuitCount() {
		synchronized (activeCircuits) {
			return activeCircuits.size();
		}
	}

	/* Not counting the legs of conflux sets, which are built apart (3.5.0) */
	Set<Circuit> getPendingCircuits() {
		return getCircuitsByFilter(new CircuitFilter() {
			public boolean filter(Circuit circuit) {
				return circuit.isPending() && ((CircuitImpl) circuit).getConflux() == null;
			}
		});
	}

	int getPendingCircuitCount() {
		lock.lock();
		try {
			return getPendingCircuits().size();
		} finally {
			lock.unlock();
		}
	}

	Set<Circuit> getCircuitsByFilter(CircuitFilter filter) {
		final Set<Circuit> result = new HashSet<Circuit>();
		final Set<CircuitImpl> circuits = new HashSet<CircuitImpl>();

		synchronized (activeCircuits) {
			// the filter might lock additional objects, causing a deadlock, so don't
			// call it inside the monitor
			circuits.addAll(activeCircuits);
		}

		for(CircuitImpl c: circuits) {
			if(filter == null || filter.filter(c)) {
				result.add(c);
			}
		}
		return result;
	}

	List<ExitCircuit> getRandomlyOrderedListOfExitCircuits() {
		final Set<Circuit> notDirectory = getCircuitsByFilter(new CircuitFilter() {
			
			public boolean filter(Circuit circuit) {
				final boolean exitType = circuit instanceof ExitCircuit;
				return exitType && !circuit.isMarkedForClose() && circuit.isConnected();
			}
		});
		final ArrayList<ExitCircuit> ac = new ArrayList<ExitCircuit>();
		for(Circuit c: notDirectory) {
			if(c instanceof ExitCircuit) {
				ac.add((ExitCircuit) c);
			}
		}
		final int sz = ac.size();
		for(int i = 0; i < sz; i++) {
			final ExitCircuit tmp = ac.get(i);
			final int swapIdx = random.nextInt(sz);
			ac.set(i, ac.get(swapIdx));
			ac.set(swapIdx, tmp);
		}
		// As Tor (circuit_get_best), streams take the circuit of a linked conflux set first (3.5.0)
		final ArrayList<ExitCircuit> ordered = new ArrayList<ExitCircuit>(sz);
		for(ExitCircuit c: ac) {
			if(isConfluxStreamCircuit(c)) {
				ordered.add(c);
			}
		}
		for(ExitCircuit c: ac) {
			if(!isConfluxStreamCircuit(c)) {
				ordered.add(c);
			}
		}
		return ordered;
	}

	private static boolean isConfluxStreamCircuit(ExitCircuit c) {
		final ConfluxSet set = ((CircuitImpl) c).getConflux();
		return set != null && set.acceptsStreamsOn((CircuitImpl) c);
	}

	@Override
	public void networkChanged() {
		pathChooser.networkChanged();
	}

	/**
	 * Use new circuits for every stream from now on (Tor's NEWNYM).  Every
	 * circuit but the directory circuits takes no more streams and is
	 * closed once the streams on it have ended; circuits still being built
	 * are closed when they are done.  Onion service descriptors are
	 * fetched again, since the HSDirs that served them could otherwise tie
	 * the old and the new activity together.
	 */
	/*
	 * Every circuit but the directory circuits.  Not "instanceof
	 * DirectoryCircuit": InternalCircuitImpl implements that interface too
	 * (an internal circuit can fetch an onion service descriptor), so the
	 * test left the onion service circuits, rendezvous circuits included,
	 * out of a new identity.
	 */
	static boolean isRetiredByNewIdentity(Circuit c) {
		return (c instanceof CircuitImpl) && !(c instanceof DirectoryCircuitImpl);
	}

	@Override
	public List<CircuitInfo> getCircuitInfo() {
		final List<CircuitInfo> result = new ArrayList<CircuitInfo>();
		for(Circuit c: getCircuitsByFilter(null)) {
			if(c instanceof CircuitImpl) {
				result.add(((CircuitImpl) c).getInfo());
			}
		}
		return result;
	}

	@Override
	public List<GuardInfo> getEntryGuardInfo() {
		return pathChooser.getEntryGuardInfo();
	}

	@Override
	public long newIdentity() {
		return newIdentityLimiter.request();
	}

	/**
	 * A new identity for the streams with these isolation keys only: the
	 * exit circuits claimed for one of them take no new streams, and the
	 * onion service circuits kept for them are forgotten.  Not limited in
	 * rate, unlike {@link #newIdentity()}.  Returns how many circuits were
	 * retired.
	 */
	@Override
	public int newIdentityForIsolationKeys(Set<String> keys) {
		if(keys.isEmpty()) {
			return 0;
		}
		int retired = 0;
		for(Circuit c: getCircuitsByFilter(null)) {
			if(c instanceof ExitCircuitImpl) {
				if(isRetiredForKeys((ExitCircuitImpl) c, keys)) {
					((CircuitImpl) c).retire();
					retired++;
				}
			}
		}
		for(HiddenServiceCircuit c: hiddenServiceManager.forgetCircuits(keys)) {
			if(c instanceof CircuitImpl) {
				((CircuitImpl) c).retire();
				retired++;
			}
		}
		logger.info("New identity for a profile: "+ retired +" circuits will take no new streams");
		return retired;
	}

	/*
	 * Whether a new identity for these keys retires this exit circuit: its
	 * key is one of them ("" for none), or ALL_ISOLATION_KEYS is, and
	 * streams claimed or used it.
	 */
	static boolean isRetiredForKeys(ExitCircuitImpl c, Set<String> keys) {
		final String k = c.getClaimedIsolationKey();
		if(keys.contains(ALL_ISOLATION_KEYS)) {
			return k != null || !c.isClean();
		}
		return keys.contains((k == null) ? "" : k);
	}

	private void applyNewIdentity() {
		int retired = 0;
		for(Circuit c: getCircuitsByFilter(null)) {
			if(isRetiredByNewIdentity(c)) {
				((CircuitImpl) c).retire();
				retired++;
			}
		}
		hiddenServiceManager.newIdentity();
		logger.info("New identity: "+ retired +" circuits will take no new streams");
	}

	public Stream openExitStreamTo(String hostname, int port)
			throws InterruptedException, TimeoutException, OpenFailedException {
		return openExitStreamTo(hostname, port, (String) null);
	}

	@Override
	public Stream openExitStreamTo(String hostname, int port, String isolationKey)
			throws InterruptedException, TimeoutException, OpenFailedException {
		return openExitStreamTo(hostname, port, isolationKey, 0);
	}

	@Override
	public Stream openExitStreamTo(String hostname, int port, String isolationKey, long timeoutMillis)
			throws InterruptedException, TimeoutException, OpenFailedException {
		return openExitStreamTo(hostname, port, isolationKey, null, timeoutMillis);
	}

	@Override
	public com.subgraph.orchid.OnionServiceInfo getOnionServiceInfo(String onion, long timeoutMillis)
			throws InterruptedException, TimeoutException, OpenFailedException {
		return getOnionServiceInfo(onion, false, timeoutMillis);
	}

	@Override
	public com.subgraph.orchid.OnionServiceInfo getOnionServiceInfo(String onion, boolean refresh, long timeoutMillis)
			throws InterruptedException, TimeoutException, OpenFailedException {
		final String name = normalizeHostname(onion);
		if(!name.endsWith(".onion")) {
			throw new com.subgraph.orchid.OnionServiceConnectException("Not an onion address", com.subgraph.orchid.OnionServiceConnectException.Stage.ADDRESS);
		}
		dormantController.noteClientActivity();
		checkClientProtocols();
		return hiddenServiceManager.getServiceInfo(name, refresh, timeoutMillis);
	}

	@Override
	public Stream openExitStreamTo(String hostname, int port, com.subgraph.orchid.StreamOptions options)
			throws InterruptedException, TimeoutException, OpenFailedException {
		final com.subgraph.orchid.StreamOptions o = (options == null) ? com.subgraph.orchid.StreamOptions.defaults() : options;
		return openExitStreamTo(hostname, port, o.effectiveIsolationKey(), ExitConstraint.of(o), o.getTimeoutMillis());
	}

	private Stream openExitStreamTo(String hostname, int port, String isolationKey, ExitConstraint constraint, long timeoutMillis)
			throws InterruptedException, TimeoutException, OpenFailedException {
		final String name = normalizeHostname(hostname);
		dormantController.noteClientActivity();
		checkClientProtocols();
		if(name.endsWith(".onion")) {
			return hiddenServiceManager.getStreamTo(name, port, isolationKey, timeoutMillis);
		}
		validateHostname(name);
		if(name.startsWith("[") && !config.getIPv6Traffic()) {
			throw new OpenFailedException("IPv6 destinations are turned off (IPv6Traffic)");
		}
		checkIsolationGroupLimit(isolationKey);
		if(constraint == null) {
			circuitCreationTask.predictPort(port);
		}
		return pendingExitStreams.openExitStream(name, port, isolationKey, constraint, timeoutMillis);
	}

	/**
	 * How many isolation keys may have exit circuits or waiting streams at
	 * the same time.  Each key needs circuits of its own, so without a
	 * limit a program that changes its SOCKS user name on every connection
	 * made Orchid build circuits without end: a load on the guards, and a
	 * pattern of traffic unlike other clients'.
	 */
	public final static int MAX_ISOLATION_GROUPS = 64;

	private void checkIsolationGroupLimit(String isolationKey) throws IsolationLimitException {
		if(isolationKey == null) {
			return;
		}
		Set<String> keys = isolationKeysInUse(getCircuitsByFilter(null), getPendingExitStreams());
		if(keys.contains(isolationKey) || keys.size() < MAX_ISOLATION_GROUPS) {
			return;
		}
		if(reclaimIdleIsolationGroup(isolationKey)) {
			keys = isolationKeysInUse(getCircuitsByFilter(null), getPendingExitStreams());
			if(keys.size() < MAX_ISOLATION_GROUPS) {
				return;
			}
		}
		throw new IsolationLimitException("Too many isolated streams open at once ("+ keys.size() +" isolation keys)", MAX_ISOLATION_GROUPS);
	}

	/*
	 * Make room for a new isolation group by closing the circuits of an idle
	 * one: a group none of whose circuits carries a stream and for which no
	 * stream is waiting, the one whose circuits were first used longest ago.
	 * With IsolateDestAddr every host is a group, and a browser reaches the
	 * limit in a few pages; without this, every new host failed until a
	 * group's circuits reached MaxCircuitDirtiness.  Returns false if no
	 * group is idle.
	 */
	private boolean reclaimIdleIsolationGroup(String wanted) {
		final List<ExitCircuitImpl> victims = chooseIdleIsolationGroup(getCircuitsByFilter(null), getPendingExitStreams(), wanted);
		if(victims.isEmpty()) {
			return false;
		}
		for(ExitCircuitImpl e: victims) {
			e.markForClose();
		}
		logger.debug("Closed the idle circuits of an isolation group to make room for a new one");
		return true;
	}

	/* The circuits of the group reclaimIdleIsolationGroup() closes, or an empty list. */
	static List<ExitCircuitImpl> chooseIdleIsolationGroup(Iterable<? extends Circuit> circuits, Iterable<StreamExitRequest> pending, String wanted) {
		final Set<String> busy = new HashSet<String>();
		for(StreamExitRequest r: pending) {
			if(r.getIsolationKey() != null) {
				busy.add(r.getIsolationKey());
			}
		}
		final Map<String, List<ExitCircuitImpl>> groups = new HashMap<String, List<ExitCircuitImpl>>();
		for(Circuit c: circuits) {
			if(!(c instanceof ExitCircuitImpl) || c.isMarkedForClose()) {
				continue;
			}
			final ExitCircuitImpl e = (ExitCircuitImpl) c;
			final String k = e.getClaimedIsolationKey();
			if(k == null || k.equals(wanted)) {
				continue;
			}
			if(!e.getActiveStreams().isEmpty()) {
				busy.add(k);
			}
			List<ExitCircuitImpl> list = groups.get(k);
			if(list == null) {
				list = new ArrayList<ExitCircuitImpl>();
				groups.put(k, list);
			}
			list.add(e);
		}
		List<ExitCircuitImpl> oldest = Collections.emptyList();
		int oldestAge = -1;
		for(Map.Entry<String, List<ExitCircuitImpl>> g: groups.entrySet()) {
			if(busy.contains(g.getKey())) {
				continue;
			}
			int age = 0;
			for(ExitCircuitImpl e: g.getValue()) {
				age = Math.max(age, e.getSecondsDirty());
			}
			if(age > oldestAge) {
				oldest = g.getValue();
				oldestAge = age;
			}
		}
		return oldest;
	}

	/* The isolation keys (other than null) of open exit circuits and waiting streams. */
	static Set<String> isolationKeysInUse(Iterable<? extends Circuit> circuits, Iterable<StreamExitRequest> pending) {
		final Set<String> keys = new HashSet<String>();
		for(Circuit c: circuits) {
			if(c instanceof ExitCircuitImpl && !c.isMarkedForClose() && !((ExitCircuitImpl) c).isUsedUp()) {
				final String k = ((ExitCircuitImpl) c).getClaimedIsolationKey();
				if(k != null) {
					keys.add(k);
				}
			}
		}
		for(StreamExitRequest r: pending) {
			if(r.getIsolationKey() != null) {
				keys.add(r.getIsolationKey());
			}
		}
		return keys;
	}

	/*
	 * The longest name DNS allows.  A BEGIN cell has room for about this much
	 * after the port.
	 */
	private final static int MAX_HOSTNAME_LENGTH = 255;

	/**
	 * Check a host name given by an application or a SOCKS client, and put
	 * it in the form used to choose between an onion service and an exit
	 * relay: one trailing dot removed and, for onion addresses, lower case.
	 *
	 * The name used to be passed on unchecked.  ".onion" was matched case
	 * sensitively, so that "x.ONION" and "x.onion." were sent to an exit
	 * relay, which then learned the onion address.  A NUL, a colon or a
	 * control character in the name changes the "host:port" string of the
	 * BEGIN cell.
	 */
	static String normalizeHostname(String hostname) throws OpenFailedException {
		if(hostname == null || hostname.isEmpty()) {
			throw new OpenFailedException("Empty host name");
		}
		if(hostname.length() > MAX_HOSTNAME_LENGTH) {
			throw new OpenFailedException("Host name too long");
		}
		// An IPv6 address (3.2.0): "[2001:db8::1]" in BEGIN, in canonical form
		if(IPv6Address.isValidIPv6AddressString(hostname)) {
			return "["+ IPv6Address.createFromString(hostname) +"]";
		}
		for(int i = 0; i < hostname.length(); i++) {
			final char c = hostname.charAt(i);
			if(c <= ' ' || c == ':' || c == 0x7F || c > 0x7E) {
				throw new OpenFailedException("Host name contains a character that is not allowed");
			}
		}
		String name = hostname.endsWith(".") ? hostname.substring(0, hostname.length() - 1) : hostname;
		if(name.isEmpty() || name.endsWith(".") || name.startsWith(".")) {
			throw new OpenFailedException("Malformed host name");
		}
		final String lower = name.toLowerCase(java.util.Locale.ROOT);
		if(lower.endsWith(".onion") || lower.equals("onion")) {
			return lower;
		}
		return name;
	}

	private void validateHostname(String hostname) throws OpenFailedException {
		maybeRejectInternalAddress(hostname);
		if(hostname.equals("onion")) {
			throw new OpenFailedException("Malformed onion address");
		} else if(hostname.toLowerCase(java.util.Locale.ROOT).endsWith(".exit")) {
			throw new OpenFailedException(".exit addresses are not supported");
		}
	}
	
	private void maybeRejectInternalAddress(String hostname) throws OpenFailedException {
		if(!config.getClientRejectInternalAddress()) {
			return;
		}
		final String lower = hostname.toLowerCase(java.util.Locale.ROOT);
		if(lower.equals("localhost") || lower.endsWith(".localhost")) {
			throw new OpenFailedException("Rejecting stream target with internal address: "+ forLogging(hostname));
		}
		if(isInternalAddressLiteral(hostname)) {
			throw new OpenFailedException("Rejecting stream target with internal address: "+ forLogging(hostname));
		}
	}

	/*
	 * Whether the name is an internal address in any literal form.  Before
	 * 3.2.0 only four decimal octets were read as an address; "127.1",
	 * "2130706433" or "0x7f.0.0.1" went to the exit as names, and a
	 * resolver that reads them as inet_aton(3) does would connect to its
	 * own loopback.  Exits refuse those (ExitPolicyRejectPrivate), as they
	 * do for C tor, which sends them too; Orchid now refuses them first.
	 * IPv6 literals ("::1", "[fe80::1]", "::ffff:127.0.0.1") are checked as
	 * well.
	 */
	static boolean isInternalAddressLiteral(String hostname) {
		final IPv4Address v4 = IPv4Address.parseLoosely(hostname);
		if(v4 != null) {
			return isInternalAddress(v4);
		}
		if(IPv6Address.isValidIPv6AddressString(hostname)) {
			return isInternalAddress(IPv6Address.createFromString(hostname));
		}
		return false;
	}
	
	/*
	 * ClientRejectInternalAddresses: Tor refuses all addresses that are not
	 * public.  Orchid used to refuse only the RFC 1918 ranges, and let
	 * loopback, link-local and other local addresses through.
	 */
	private void maybeRejectInternalAddress(IPv4Address address) throws OpenFailedException {
		if(config.getClientRejectInternalAddress() && isInternalAddress(address)) {
			throw new OpenFailedException("Rejecting stream target with internal address: "+ forLogging(address.toString()));
		}
	}

	/*
	 * The SOCKS listener and applications log these messages: with
	 * SafeLogging on, they must not name the destination.
	 */
	private String forLogging(String target) {
		return config.getSafeLogging() ? com.subgraph.orchid.logging.SafeLogging.SCRUBBED : target;
	}

	/*
	 * Public since 3.4.0: the first hop's address was checked with it too.
	 * Since 3.5.0 see InternalAddresses, the one rule for every address.
	 */
	public static boolean isInternalAddress(IPv4Address address) {
		return com.subgraph.orchid.data.InternalAddresses.isInternal(address);
	}

	static boolean isInternalAddress(IPv6Address address) {
		return com.subgraph.orchid.data.InternalAddresses.isInternal(address);
	}

	public Stream openExitStreamTo(IPv4Address address, int port)
			throws InterruptedException, TimeoutException, OpenFailedException {
		return openExitStreamTo(address, port, null);
	}

	@Override
	public Stream openExitStreamTo(IPv4Address address, int port, String isolationKey)
			throws InterruptedException, TimeoutException, OpenFailedException {
		maybeRejectInternalAddress(address);
		checkClientProtocols();
		checkIsolationGroupLimit(isolationKey);
		circuitCreationTask.predictPort(port);
		return pendingExitStreams.openExitStream(address, port, isolationKey);
	}

	/*
	 * RELAY_RESOLVE through an exit (3.2.0).  An address literal is answered
	 * at once, as Tor does; .onion names have no address.  Internal
	 * addresses and names (localhost) are refused as for streams.
	 */
	@Override
	public ResolveResult resolve(String hostname, String isolationKey, long timeoutMillis)
			throws InterruptedException, TimeoutException, OpenFailedException {
		return resolve(hostname, isolationKey, null, false, timeoutMillis);
	}

	@Override
	public ResolveResult resolve(String hostname, com.subgraph.orchid.StreamOptions options)
			throws InterruptedException, TimeoutException, OpenFailedException {
		final com.subgraph.orchid.StreamOptions o = (options == null) ? com.subgraph.orchid.StreamOptions.defaults() : options;
		return resolve(hostname, o.effectiveIsolationKey(), ExitConstraint.of(o), o.isReportInternalAnswers(), o.getTimeoutMillis());
	}

	private ResolveResult resolve(String hostname, String isolationKey, ExitConstraint constraint, boolean reportInternal, long timeoutMillis)
			throws InterruptedException, TimeoutException, OpenFailedException {
		final String name = normalizeHostname(hostname);
		if(name.endsWith(".onion")) {
			throw new OpenFailedException("An onion service has no address to look up");
		}
		validateHostname(name);
		if(IPv4Address.isValidIPv4AddressString(name)) {
			return new ResolveResult(name, Collections.singletonList(addressOf(name, IPv4Address.createFromString(name).getAddressDataBytes())), 0);
		} else if(name.startsWith("[")) {
			return new ResolveResult(name, Collections.singletonList(addressOf(name, IPv6Address.createFromString(name).getAddressBytes())), 0);
		}
		dormantController.noteClientActivity();
		checkClientProtocols();
		checkIsolationGroupLimit(isolationKey);
		final ResolveAnswer answer = pendingExitStreams.resolve(name, isolationKey, constraint, timeoutMillis);
		final List<byte[]> kept = keepPublicAnswers(answer.getAddresses(), config.getTestingTorNetwork());
		if(kept.isEmpty() && !answer.getAddresses().isEmpty() && !reportInternal) {
			throw new OpenFailedException("The exit answered "+ forLogging(name) +" with internal addresses only");
		}
		final List<InetAddress> addresses = new ArrayList<InetAddress>();
		final List<InetAddress> internal = new ArrayList<InetAddress>();
		for(byte[] a: answer.getAddresses()) {
			if(kept.contains(a)) {	// the same arrays: keepPublicAnswers() copies none
				addresses.add(addressOf(name, a));
			} else if(reportInternal) {
				internal.add(addressOf(name, a));
			}
		}
		final Router exit = answer.getExitRouter();
		return new ResolveResult(name, addresses, answer.getTtl(), internal, exit == null ? null : RelayInfo.of(exit));
	}

	/*
	 * The addresses of an exit's answer that are not internal (3.3.0).  A
	 * site can make its name resolve to 127.0.0.1 or 192.168.1.1 (DNS
	 * rebinding), and an application that connects to the answer outside
	 * Tor would reach this device or its LAN.  C tor drops such answers
	 * (TestingClientDNSRejectInternalAddresses, on except on test networks;
	 * for IPv6 since tor bug 8475), and so does Orchid now, with the test
	 * of ClientRejectInternalAddresses (isInternalAddress), IPv4-mapped
	 * addresses as the IPv4 address they carry.  When the answer had only
	 * internal addresses, the lookup fails, as in C tor.  On a test network
	 * every relay is on 127.0.0.1 and the answers are kept.
	 */
	static List<byte[]> keepPublicAnswers(List<byte[]> answers, boolean testingTorNetwork) {
		final List<byte[]> kept = new ArrayList<byte[]>();
		for(byte[] a: answers) {
			final boolean internal = (a.length == 4)
					? isInternalAddress(new IPv4Address(((a[0] & 0xFF) << 24) | ((a[1] & 0xFF) << 16) | ((a[2] & 0xFF) << 8) | (a[3] & 0xFF)))
					: isInternalAddress(IPv6Address.fromBytes(a));
			if(testingTorNetwork || !internal) {
				kept.add(a);
			}
		}
		return kept;
	}

	/* An InetAddress made from bytes, carrying the name: no lookup, ever */
	private static InetAddress addressOf(String name, byte[] bytes) {
		try {
			return InetAddress.getByAddress(name, bytes);
		} catch (java.net.UnknownHostException e) {
			throw new IllegalArgumentException(e);	// only for a wrong length
		}
	}

	/* Refuse the stream if the network requires protocols Orchid lacks (TorConfig#getRequireClientProtocols) */
	private void checkClientProtocols() throws OpenFailedException {
		final ConsensusDocument consensus = (directory == null) ? null : directory.getCurrentConsensusDocument();
		final String refusal = clientProtocolsRefusal(config.getRequireClientProtocols(),
				(consensus == null) ? null : consensus.getRequiredClientProtocols());
		if(refusal != null) {
			throw new OpenFailedException(refusal);
		}
	}

	/* Why a stream is refused for want of required protocols, or null */
	static String clientProtocolsRefusal(boolean require, ProtocolVersions required) {
		if(!require || required == null) {
			return null;
		}
		final ProtocolVersions missing = required.missingFrom(ProtocolVersions.ORCHID_CLIENT);
		if(missing.isEmpty()) {
			return null;
		}
		return "The Tor network requires protocols that this version of Orchid does not support ("
				+ missing.toProtocolString() +"): update Orchid";
	}

	public List<StreamExitRequest> getPendingExitStreams() {
		return pendingExitStreams.getUnreservedPendingRequests();
	}

	public Stream openDirectoryStream() throws OpenFailedException, InterruptedException, TimeoutException {
		return openDirectoryStream(0);
	}

	public Stream openDirectoryStream(int purpose) throws OpenFailedException, InterruptedException {
		final int requestEventCode = purposeToEventCode(purpose, false);
		final int loadingEventCode = purposeToEventCode(purpose, true);
		
		int failCount = 0;
		while(failCount < OPEN_DIRECTORY_STREAM_RETRY_COUNT) {
			final DirectoryCircuit circuit = openDirectoryCircuit();
			if(requestEventCode > 0) {
				initializationTracker.notifyEvent(requestEventCode);
			}
			try {
				final Stream stream = circuit.openDirectoryStream(OPEN_DIRECTORY_STREAM_TIMEOUT, true);
				if(loadingEventCode > 0) {
					initializationTracker.notifyEvent(loadingEventCode);
				}
				return stream;
			} catch (StreamConnectFailedException e) {
				circuit.markForClose();
				failCount += 1;
			} catch (TimeoutException e) {
				circuit.markForClose();
				failCount += 1;
			}
		}
		throw new OpenFailedException("Retry count exceeded opening directory stream");
	}

	public DirectoryCircuit openDirectoryCircuit() throws OpenFailedException {
		int failCount = 0;
		while(failCount < OPEN_DIRECTORY_STREAM_RETRY_COUNT) {
			final DirectoryCircuit circuit = CircuitImpl.createDirectoryCircuit(this);
			if(tryOpenCircuit(circuit, true, true)) {
				return circuit;
			}
			failCount += 1;
		}
		throw new OpenFailedException("Could not create circuit for directory stream");
	}
	
	private int purposeToEventCode(int purpose, boolean getLoadingEvent) {
		switch(purpose) {
		case DIRECTORY_PURPOSE_CONSENSUS:
			return getLoadingEvent ? Tor.BOOTSTRAP_STATUS_LOADING_STATUS : Tor.BOOTSTRAP_STATUS_REQUESTING_STATUS;
		case DIRECTORY_PURPOSE_CERTIFICATES:
			 return getLoadingEvent ? Tor.BOOTSTRAP_STATUS_LOADING_KEYS : Tor.BOOTSTRAP_STATUS_REQUESTING_KEYS;
		case DIRECTORY_PURPOSE_DESCRIPTORS:
			return getLoadingEvent ? Tor.BOOTSTRAP_STATUS_LOADING_DESCRIPTORS : Tor.BOOTSTRAP_STATUS_REQUESTING_DESCRIPTORS;
		default:
			return 0;
		}
	}

	private static class DirectoryCircuitResult implements CircuitBuildHandler {
		private static final Logger logger = Logger.getInstance(DirectoryCircuitResult.class);

		private boolean isFailed;
		
		public void connectionCompleted(Connection connection) {}
		public void nodeAdded(CircuitNode node) {}
		public void circuitBuildCompleted(Circuit circuit) {}
		
		public void connectionFailed(String reason) {
			logger.info("Directory circuit connection failed: "+ reason);
			isFailed = true;
		}

		public void circuitBuildFailed(String reason) {
			logger.info("Directory circuit build failed: "+ reason);
			isFailed = true;
		}
		
		boolean isSuccessful() {
			return !isFailed;
		}
	}

	public void dashboardRender(DashboardRenderer renderer, PrintWriter writer, int flags) throws IOException {
		if((flags & DASHBOARD_CIRCUITS) == 0) {
			return;
		}
		renderer.renderComponent(writer, flags, connectionCache);
		renderer.renderComponent(writer, flags, circuitCreationTask.getCircuitPredictor());
		writer.println("[Circuit Manager]");
		writer.println();
		for(Circuit c: getCircuitsByFilter(null)) {
			renderer.renderComponent(writer, flags, c);
		}
	}

	public InternalCircuit getCleanInternalCircuit() throws InterruptedException {
		synchronized(cleanInternalCircuits) {
			try {
				requestedInternalCircuitCount += 1;
				InternalCircuit c;
				while((c = pollUsableCleanInternalCircuit()) == null) {
					cleanInternalCircuits.wait();
				}
				return c;
			} finally {
				requestedInternalCircuitCount -= 1;
			}
		}
	}

	/**
	 * Like {@link #getCleanInternalCircuit()}, but gives up after
	 * <code>timeoutMillis</code>: when no internal circuit can be built (no
	 * network, no usable relays), a caller would otherwise wait for ever.
	 *
	 * @throws TimeoutException if no clean internal circuit became available in time.
	 */
	public InternalCircuit getCleanInternalCircuit(long timeoutMillis) throws InterruptedException, TimeoutException {
		final long deadline = System.currentTimeMillis() + timeoutMillis;
		synchronized(cleanInternalCircuits) {
			try {
				requestedInternalCircuitCount += 1;
				InternalCircuit c;
				while((c = pollUsableCleanInternalCircuit()) == null) {
					final long remaining = deadline - System.currentTimeMillis();
					if(remaining <= 0) {
						throw new TimeoutException("No internal circuit available after "+ timeoutMillis +" ms");
					}
					cleanInternalCircuits.wait(remaining);
				}
				return c;
			} finally {
				requestedInternalCircuitCount -= 1;
			}
		}
	}

	/**
	 * A clean internal circuit that can be extended to <code>target</code>
	 * (an HSDir or an introduction point): none of its relays is
	 * <code>target</code> or related to it (CircuitPathChooser#areRelated).
	 * As in Tor (circuit_find_to_cannibalize()), a clean circuit holding
	 * such a relay is not used; if no other is ready, a circuit is built
	 * for the target, on a path that avoids it, the entry guard included.
	 *
	 * Before 3.2.0 the next clean circuit was taken whatever it held, and
	 * extending it failed when it held the target.  That was rare on the
	 * public network, but when an HSDir or an introduction point was the
	 * client's own guard, every attempt through it failed; on a small
	 * network (chutney's) most fetches of onion service descriptors did.
	 *
	 * @throws TimeoutException if no clean circuit became available in time
	 * @throws OpenFailedException if the circuit for the target could not be built
	 * @since 3.2.0
	 */
	public InternalCircuit getCleanInternalCircuitFor(Router target, long timeoutMillis)
			throws InterruptedException, TimeoutException, OpenFailedException {
		synchronized(cleanInternalCircuits) {
			final java.util.Iterator<InternalCircuit> it = cleanInternalCircuits.iterator();
			while(it.hasNext()) {
				final InternalCircuit c = it.next();
				if(!c.isMarkedForClose() && !isRelatedToCircuit(c, target)) {
					it.remove();
					return c;
				}
			}
			if(cleanInternalCircuits.isEmpty()) {
				final InternalCircuit c = getCleanInternalCircuit(timeoutMillis);
				if(!isRelatedToCircuit(c, target)) {
					return c;
				}
				// Still clean: for another target
				cleanInternalCircuits.add(c);
			}
		}
		logger.debug("No clean internal circuit avoids "+ SafeLogging.relay(target) +": building one for it");
		final List<Router> path;
		try {
			path = pathChooser.chooseInternalPathAvoiding(target);
		} catch (PathSelectionFailedException e) {
			throw new OpenFailedException("No path avoiding "+ SafeLogging.relay(target) +": "+ e.getMessage());
		}
		return openInternalCircuitTo(path);
	}

	private boolean isRelatedToCircuit(InternalCircuit circuit, Router target) {
		if(target == null || !(circuit instanceof CircuitImpl)) {
			return false;
		}
		for(CircuitNode node: ((CircuitImpl) circuit).getNodeList()) {
			if(node.getRouter() != null && pathChooser.areRelated(node.getRouter(), target)) {
				return true;
			}
		}
		return false;
	}

	/*
	 * The next clean internal circuit that is not closing, or null.  A
	 * circuit can be retired (new identity, dormancy, idle expiry) while it
	 * waits in the queue or after it was built for it, and must not be
	 * handed out.  Called with the cleanInternalCircuits monitor held.
	 */
	private InternalCircuit pollUsableCleanInternalCircuit() {
		while(!cleanInternalCircuits.isEmpty()) {
			final InternalCircuit c = cleanInternalCircuits.remove();
			if(!c.isMarkedForClose()) {
				return c;
			}
		}
		return null;
	}

	/*
	 * Close the clean internal circuits that have waited longer than their
	 * idle lifetime (see CircuitImpl#isUnusedTooLong()).
	 */
	int expireUnusedInternalCircuits() {
		final List<InternalCircuitImpl> expired = new ArrayList<InternalCircuitImpl>();
		synchronized(cleanInternalCircuits) {
			final java.util.Iterator<InternalCircuit> it = cleanInternalCircuits.iterator();
			while(it.hasNext()) {
				final InternalCircuit c = it.next();
				if(c instanceof InternalCircuitImpl && ((InternalCircuitImpl) c).isUnusedTooLong()) {
					it.remove();
					expired.add((InternalCircuitImpl) c);
				}
			}
		}
		for(InternalCircuitImpl c: expired) {
			c.markForClose();
		}
		return expired.size();
	}

	int getNeededCleanCircuitCount(boolean isPredicted) {
		synchronized (cleanInternalCircuits) {
			final int predictedCount = (isPredicted) ? 2 : 0;
			final int needed = Math.max(requestedInternalCircuitCount, predictedCount) - (pendingInternalCircuitCount + cleanInternalCircuits.size());
			if(needed < 0) {
				return 0;
			} else {
				return needed;
			}
		}
	}
	
	void incrementPendingInternalCircuitCount() {
		synchronized (cleanInternalCircuits) {
			pendingInternalCircuitCount += 1;
		}
	}
	
	void decrementPendingInternalCircuitCount() {
		synchronized (cleanInternalCircuits) {
			pendingInternalCircuitCount -= 1;
		}
	}

	void addCleanInternalCircuit(InternalCircuit circuit) {
		synchronized(cleanInternalCircuits) {
			pendingInternalCircuitCount -= 1;
			cleanInternalCircuits.add(circuit);
			cleanInternalCircuits.notifyAll();
		}
	}

	public DirectoryCircuit openDirectoryCircuitTo(List<Router> path) throws OpenFailedException {
		final DirectoryCircuit circuit = CircuitImpl.createDirectoryCircuitTo(this, path);
		if(!tryOpenCircuit(circuit, true, false)) {
			throw new OpenFailedException("Could not create directory circuit for path");
		}
		return circuit;
	}

	public ExitCircuit openExitCircuitTo(List<Router> path)	throws OpenFailedException {
		final ExitCircuit circuit = CircuitImpl.createExitCircuitTo(this, path);
		if(!tryOpenCircuit(circuit, false, false)) {
			throw new OpenFailedException("Could not create exit circuit for path");
		}
		return circuit;
	}

	public InternalCircuit openInternalCircuitTo(List<Router> path) throws OpenFailedException {
		final InternalCircuit circuit = CircuitImpl.createInternalCircuitTo(this, path);
		if(!tryOpenCircuit(circuit, false, false)) {
			throw new OpenFailedException("Could not create internal circuit for path");
		}
		return circuit;
	}
	
	private boolean tryOpenCircuit(Circuit circuit, boolean isDirectory, boolean trackInitialization) {
		final DirectoryCircuitResult result = new DirectoryCircuitResult();
		final CircuitCreationRequest req = new CircuitCreationRequest(pathChooser, circuit, result, isDirectory);
		final CircuitBuildTask task = new CircuitBuildTask(req, connectionCache, (trackInitialization) ? (initializationTracker) : (null));
		task.run();
		return result.isSuccessful();
	}
}
