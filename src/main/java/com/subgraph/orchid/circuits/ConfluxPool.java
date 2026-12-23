package com.subgraph.orchid.circuits;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import com.subgraph.orchid.CircuitBuildHandler;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.ConnectionCache;
import com.subgraph.orchid.ConsensusDocument;
import com.subgraph.orchid.Circuit;
import com.subgraph.orchid.Connection;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.TorConfig.AutoBoolValue;
import com.subgraph.orchid.circuits.path.CircuitPathChooser;
import com.subgraph.orchid.crypto.TorRandom;
import com.subgraph.orchid.data.ProtocolVersions;
import com.subgraph.orchid.data.exitpolicy.ExitTarget;
import com.subgraph.orchid.logging.Logger;

/**
 * Conflux sets built in advance for exit streams, as Tor's client keeps
 * them (conflux_predict_new): up to cfx_max_prebuilt_set sets not yet
 * used, fewer when few exits support conflux, each of cfx_num_legs_set
 * legs to an exit with Conflux=1, Stable and Fast (Tor's NEED_UPTIME and
 * NEED_CAPACITY).  Sets are built only while exit ports are predicted,
 * that is, once applications have used exit streams.  Streams prefer the
 * circuit of a linked set (CircuitManagerImpl); without one they use
 * ordinary circuits.
 *
 * @since 3.5.0
 */
final class ConfluxPool implements ConfluxSet.Owner {
	private static final Logger logger = Logger.getInstance(ConfluxPool.class);

	/* How long a leg may wait for CONFLUX_LINKED, and a set for all its legs */
	final static long LINK_TIMEOUT_MILLIS = 60 * 1000;
	final static long SET_BUILD_TIMEOUT_MILLIS = 5 * 60 * 1000;

	interface Launcher {
		/* Build this circuit (a leg); its handler is the pool's */
		void build(ExitCircuitImpl circuit, CircuitBuildHandler handler);
		/* A set is linked: pending streams may take its circuit */
		void linked(ExitCircuitImpl streamCircuit);
	}

	private final TorConfig config;
	private final Directory directory;
	private final CircuitManagerImpl circuitManager;
	private final CircuitPathChooser pathChooser;
	private final Launcher launcher;
	private final List<ConfluxSet> sets = new CopyOnWriteArrayList<ConfluxSet>();
	private final TorRandom random = new TorRandom();
	private final CircuitBuildHandler handler = new CircuitBuildHandler() {
		public void connectionCompleted(Connection connection) {}
		public void connectionFailed(String reason) {
			logger.debug("Conflux leg connection failed: "+ reason);
		}
		public void nodeAdded(CircuitNode node) {}
		public void circuitBuildCompleted(Circuit circuit) {}
		public void circuitBuildFailed(String reason) {
			logger.debug("Conflux leg build failed: "+ reason);
		}
	};

	ConfluxPool(TorConfig config, Directory directory, CircuitManagerImpl circuitManager, CircuitPathChooser pathChooser, Launcher launcher) {
		this.config = config;
		this.directory = directory;
		this.circuitManager = circuitManager;
		this.pathChooser = pathChooser;
		this.launcher = launcher;
	}

	private ConsensusDocument consensus() {
		return directory.getCurrentConsensusDocument();
	}

	private static int param(ConsensusDocument c, String name, int dflt, int min, int max) {
		return (c == null) ? dflt : c.getIntegerParameter(name, dflt, min, max);
	}

	/*
	 * Conflux needs congestion control, so a consensus; ConfluxEnabled
	 * decides, or with auto the consensus (cfx_enabled).
	 */
	boolean isEnabled() {
		final ConsensusDocument c = consensus();
		if(c == null || !config.getCongestionControl()) {
			return false;
		}
		final AutoBoolValue v = config.getConfluxEnabled();
		if(v == AutoBoolValue.FALSE) {
			return false;
		}
		if(v == AutoBoolValue.TRUE) {
			return true;
		}
		return param(c, "cfx_enabled", 1, 0, 1) != 0;
	}

	/* How many unused sets to keep: fewer when few exits have conflux (conflux_params_get_max_prebuilt) */
	int maxPrebuilt() {
		final ConsensusDocument c = consensus();
		int exits = 0, conflux = 0;
		for(Router r: directory.getAllRouters()) {
			if(r.isExit() && !r.isBadExit()) {
				exits++;
				if(r.supportsProtocol(ProtocolVersions.CONFLUX, ProtocolVersions.CONFLUX_BASE)) {
					conflux++;
				}
			}
		}
		if(exits == 0 || conflux == 0) {
			return 0;
		}
		final double threshold = param(c, "cfx_low_exit_threshold", 6000, 0, 10000) / 10000.0;
		if((double) conflux / exits < threshold) {
			return 1;
		}
		return param(c, "cfx_max_prebuilt_set", 3, 0, 255);
	}

	/* Every second, from the circuit creation task */
	void maintain(List<? extends ExitTarget> predictedPorts) {
		checkTimeouts();
		if(isBackingOff()) {
			return;
		}
		if(predictedPorts.isEmpty() || !isEnabled() || !directory.haveMinimumRouterInfo()) {
			return;
		}
		final ConsensusDocument c = consensus();
		if(sets.size() >= param(c, "cfx_max_linked_set", 10, 0, 255)) {
			return;
		}
		final int wanted = maxPrebuilt() - countUnusedSets();
		for(int i = 0; i < wanted; i++) {
			if(!launchSet(predictedPorts)) {
				break;
			}
		}
	}

	/* Sets being built, and linked sets whose circuit no stream has used (count_client_usable_sets) */
	int countUnusedSets() {
		int n = 0;
		for(ConfluxSet s: sets) {
			if(s.getState() == ConfluxSet.State.BUILDING) {
				n++;
			} else if(s.isLinked()) {
				final ExitCircuitImpl c = s.getStreamCircuit();
				if(c != null && c.isClean() && !c.isMarkedForClose() && !c.isIsolationClaimed()) {
					n++;
				}
			}
		}
		return n;
	}

	private boolean launchSet(List<? extends ExitTarget> predictedPorts) {
		final Router exit = chooseExit(predictedPorts);
		if(exit == null) {
			logger.debug("No exit with conflux for a conflux set");
			return false;
		}
		final ConsensusDocument c = consensus();
		final int maxLegs = param(c, "cfx_max_legs_set", 8, 3, 255);
		final int numLegs = Math.max(2, Math.min(param(c, "cfx_num_legs_set", 2, 0, 255), maxLegs));
		final int retries = param(c, "cfx_max_leg_retry", 3, 0, 255);
		final byte[] nonce = random.getBytes(ConfluxCells.NONCE_LEN);
		final ConfluxSet set = new ConfluxSet(nonce, exit, numLegs, retries,
				ConfluxCells.uxFromName(config.getConfluxClientUX()), avoidSameGuard(), this);
		sets.add(set);
		logger.debug("Building a conflux set of "+ numLegs +" legs");
		for(int i = 0; i < numLegs; i++) {
			if(set.takeLaunch()) {
				launchLeg(set);
			}
		}
		return true;
	}

	/*
	 * An exit that supports conflux and, if possible, the predicted ports.
	 * On a test network relays are too new to be Stable.
	 */
	private Router chooseExit(List<? extends ExitTarget> predictedPorts) {
		final boolean testing = config.getTestingTorNetwork();
		final java.util.function.Predicate<Router> conflux = new java.util.function.Predicate<Router>() {
			public boolean test(Router r) {
				return r.supportsProtocol(ProtocolVersions.CONFLUX, ProtocolVersions.CONFLUX_BASE)
						&& r.isFast() && (testing || r.isStable());
			}
		};
		final Router r = pathChooser.chooseExitNodeForConstraint(new ArrayList<ExitTarget>(predictedPorts), conflux, false);
		if(r != null) {
			return r;
		}
		return pathChooser.chooseExitNodeForConstraint(new ArrayList<ExitTarget>(), conflux, false);
	}

	/* Each leg through its own guard, unless there is only one bridge (conflux_can_exclude_used_bridges) */
	private boolean avoidSameGuard() {
		return !config.getUseBridges() || config.getBridges().size() > 1;
	}

	@Override
	public void launchLeg(ConfluxSet set) {
		if(set.isClosed()) {
			return;
		}
		final ExitCircuitImpl leg = new ExitCircuitImpl(circuitManager, set.getExitRouter());
		set.addLeg(leg);
		launcher.build(leg, handler);
	}

	/*
	 * After a set could not be linked, no other is begun for 2 seconds,
	 * then 4, up to about a minute, until one links.  Otherwise a client
	 * that cannot have sets (one guard or bridge that works, say, or no
	 * network) would build circuits for them every second for as long as
	 * ports are predicted.  Streams go over ordinary circuits meanwhile.
	 */
	final static int MAX_BACKOFF_SHIFT = 6;
	private final Object backoffLock = new Object();
	private int failures;
	private long retryAtNanos;

	boolean isBackingOff() {
		synchronized(backoffLock) {
			return failures > 0 && System.nanoTime() - retryAtNanos < 0;
		}
	}

	private void noteFailure() {
		synchronized(backoffLock) {
			if(failures > 0 && System.nanoTime() - retryAtNanos < 0) {
				return;		// one of the same round
			}
			failures = Math.min(failures + 1, MAX_BACKOFF_SHIFT);
			retryAtNanos = System.nanoTime() + (1000000000L << failures);
		}
	}

	@Override
	public void setLinked(ConfluxSet set) {
		synchronized(backoffLock) {
			failures = 0;
		}
		final ExitCircuitImpl c = set.getStreamCircuit();
		if(c != null) {
			launcher.linked(c);
		}
	}

	@Override
	public void setClosed(ConfluxSet set) {
		sets.remove(set);
		if(!set.wasLinked() && !set.isAbandoned()) {
			noteFailure();
		}
	}

	private void checkTimeouts() {
		final long now = System.currentTimeMillis();
		for(ConfluxSet s: sets) {
			if(s.getState() != ConfluxSet.State.BUILDING) {
				continue;
			}
			if(now - s.getCreatedAt() > SET_BUILD_TIMEOUT_MILLIS) {
				s.close("not linked in time");
			} else {
				s.closeIfLinkLate(LINK_TIMEOUT_MILLIS);
			}
		}
	}

	/* For tests and the dashboard */
	List<ConfluxSet> getSets() {
		return new ArrayList<ConfluxSet>(sets);
	}
}
