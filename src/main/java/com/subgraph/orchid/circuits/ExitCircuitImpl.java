package com.subgraph.orchid.circuits;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.CircuitInfo;
import com.subgraph.orchid.ExitCircuit;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamConnectFailedException;
import com.subgraph.orchid.circuits.path.CircuitPathChooser;
import com.subgraph.orchid.circuits.path.PathSelectionFailedException;
import com.subgraph.orchid.data.IPv4Address;
import com.subgraph.orchid.data.exitpolicy.ExitTarget;

public class ExitCircuitImpl extends CircuitImpl implements ExitCircuit {
	
	private final Router exitRouter;
	private final Set<ExitTarget> failedExitRequests;

	/*
	 * Stream isolation: the first exit stream request handed to this
	 * circuit claims it for its isolation key, and from then on only
	 * requests with the same key (null included) may use it.
	 */
	private final Object isolationLock = new Object();
	private boolean isolationClaimed;
	private String isolationKey;

	ExitCircuitImpl(CircuitManagerImpl circuitManager, List<Router> prechosenPath) {
		super(circuitManager, prechosenPath);
		this.exitRouter = prechosenPath.get(prechosenPath.size() - 1);
		this.failedExitRequests = new HashSet<ExitTarget>();
	}

	ExitCircuitImpl(CircuitManagerImpl circuitManager, Router exitRouter) {
		super(circuitManager);
		this.exitRouter = exitRouter;
		this.failedExitRequests = new HashSet<ExitTarget>();
	}
	
	public Stream openExitStream(IPv4Address address, int port, long timeout) throws InterruptedException, TimeoutException, StreamConnectFailedException {
		return openExitStream(address.toString(), port, timeout);
	}

	public Stream openExitStream(String target, int port, long timeout) throws InterruptedException, TimeoutException, StreamConnectFailedException {
		final StreamImpl stream = createStreamToOpen(false);
		try {
			stream.openExit(target, port, beginFlags(port), timeout);
			return stream;
		} catch (Exception e) {
			removeStream(stream);
			return processStreamOpenException(e);
		}
	}
	
	/* RELAY_RESOLVE on this circuit (see StreamImpl#resolve) */
	ResolveAnswer resolve(String hostname, long timeout) throws InterruptedException, TimeoutException, StreamConnectFailedException {
		return createStreamToOpen(false).resolve(hostname, timeout);
	}

	/*
	 * As C tor (connection_ap_get_begincell_flags): "IPv6 OK" when IPv6
	 * traffic is allowed (IPv6Traffic, on by default since Tor 0.3.0) and
	 * the exit may connect to IPv6 on this port; never "IPv6 preferred"
	 * (Tor's default since 0.4.4).  Before 3.2.0 Orchid sent no flags, which
	 * set it apart from C tor at every exit with an IPv6 policy.
	 */
	int beginFlags(int port) {
		final CircuitManagerImpl manager = getCircuitManager();
		final boolean ipv6Traffic = (manager == null) || manager.getConfig().getIPv6Traffic();
		if(ipv6Traffic && exitRouter != null && exitRouter.exitPolicyAcceptsIPv6(port)) {
			return StreamImpl.BEGIN_FLAG_IPV6_OK;
		}
		return 0;
	}

	public void recordFailedExitTarget(ExitTarget target) {
		synchronized(failedExitRequests) {
			failedExitRequests.add(target);
		}
	}

	/**
	 * Claim this circuit for streams with the given isolation key, if it
	 * has not been claimed for another key yet.
	 *
	 * @return true if streams with this key may use the circuit
	 */
	boolean claimIsolation(String key) {
		synchronized(isolationLock) {
			if(!isolationClaimed) {
				isolationClaimed = true;
				isolationKey = key;
				if(com.subgraph.orchid.StreamOptions.isFreshKey(key)) {
					setSingleUse();
				}
				return true;
			}
			return sameKey(isolationKey, key);
		}
	}

	/** The isolation key this circuit was claimed for, or null if none (or the null key). */
	String getClaimedIsolationKey() {
		synchronized(isolationLock) {
			return isolationClaimed ? isolationKey : null;
		}
	}

	/* Whether a stream request has claimed the circuit, whatever its key */
	boolean isIsolationClaimed() {
		synchronized(isolationLock) {
			return isolationClaimed;
		}
	}

	boolean isIsolationCompatible(String key) {
		synchronized(isolationLock) {
			return !isolationClaimed || sameKey(isolationKey, key);
		}
	}

	private static boolean sameKey(String a, String b) {
		return (a == null) ? (b == null) : a.equals(b);
	}

	/* The exit chosen for this circuit (3.5.0) */
	Router getExitRouter() {
		return exitRouter;
	}

	public boolean canHandleExitTo(ExitTarget target) {
		final ConfluxSet conflux = getConflux();
		if(conflux != null && !conflux.acceptsStreamsOn(this)) {
			// A leg of a conflux set: streams only on the leg they live on, once linked
			return false;
		}
		if(target instanceof StreamExitRequest) {
			final StreamExitRequest r = (StreamExitRequest) target;
			if(!isIsolationCompatible(r.getIsolationKey())) {
				return false;
			}
			if(r.getExitConstraint() != null && !r.getExitConstraint().accepts(exitRouter)) {
				return false;
			}
		}
		synchronized(failedExitRequests) {
			if(failedExitRequests.contains(target)) {
				return false;
			}
		}
		
		if(isMarkedForClose()) {
			return false;
		}

		if(target.isIPv6Target()) {
			return exitRouter.exitPolicyAcceptsIPv6(target.getPort());
		} else if(target.isAddressTarget()) {
			return exitRouter.exitPolicyAccepts(target.getAddress(), target.getPort());
		} else {
			return exitRouter.exitPolicyAccepts(target.getPort());
		}
	}
	
	public boolean canHandleExitToPort(int port) {
		return exitRouter.exitPolicyAccepts(port);
	}

	
	@Override
	protected List<Router> choosePathForCircuit(CircuitPathChooser pathChooser) throws InterruptedException, PathSelectionFailedException {
		final ConfluxSet conflux = getConflux();
		if(conflux != null) {
			return conflux.choosePath(pathChooser, this);
		}
		return pathChooser.choosePathWithExit(exitRouter);
	}

	/* A leg of a conflux set links once it is open (3.5.0) */
	@Override
	void notifyCircuitBuildCompleted() {
		super.notifyCircuitBuildCompleted();
		final ConfluxSet conflux = getConflux();
		if(conflux != null) {
			conflux.legBuilt(this);
		}
	}
	
	@Override
	protected CircuitInfo.Purpose getInfoPurpose() {
		return CircuitInfo.Purpose.EXIT;
	}

	@Override
	protected boolean isIsolatedForInfo() {
		return getClaimedIsolationKey() != null;
	}

	@Override
	protected String getCircuitTypeLabel() {
		return "Exit";
	}
}
