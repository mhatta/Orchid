package com.subgraph.orchid.circuits.hs;

import java.util.List;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;

import com.subgraph.orchid.HiddenServiceCircuit;
import com.subgraph.orchid.OnionServiceTimeoutException;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.circuits.CircuitImpl;

/**
 * Client side state for one version 3 onion service: the identity key taken
 * from the onion address, the blinded key / subcredential derived for the
 * current time period, the last descriptor fetched and the rendezvous
 * circuits currently open to the service (one per stream isolation key).
 */
public class HiddenService {

	private final TorConfig config;
	private final HSV3Address address;

	private HSV3TimePeriod timePeriod;
	private byte[] blindedPublicKey;
	private byte[] subcredential;
	private HSV3Descriptor descriptor;
	/* The rendezvous circuit for each stream isolation key; null is a valid key. */
	private final Map<String, HiddenServiceCircuit> circuits = new HashMap<String, HiddenServiceCircuit>();
	private final Object connectLock = new Object();
	/* Attempts in progress to open a circuit, by isolation key (guarded by this) */
	private final Map<String, java.util.concurrent.Future<HiddenServiceCircuit>> pendingAttempts =
			new HashMap<String, java.util.concurrent.Future<HiddenServiceCircuit>>();

	/*
	 * Introductions that failed in a row (no INTRODUCE_ACK, or no
	 * RENDEZVOUS2), which raise the effort of the next proof of work, as
	 * Tor's unreachable_count (3.5.0).  For the service as a whole: Tor
	 * counts per introduction point, which a few retries make much the same.
	 */
	private int introductionFailures;

	synchronized int getIntroductionFailures() {
		return introductionFailures;
	}

	synchronized void noteIntroductionFailed() {
		if(introductionFailures < 64) {
			introductionFailures++;
		}
	}

	synchronized void noteIntroductionSucceeded() {
		introductionFailures = 0;
	}

	TorConfig getConfig() {
		return config;
	}

	HiddenService(TorConfig config, HSV3Address address) {
		this.config = config;
		this.address = address;
	}

	HSV3Address getAddress() {
		return address;
	}

	String getOnionAddressForLogging() {
		if(config.getSafeLogging()) {
			return "[scrubbed]";
		} else {
			return address.getOnionAddress();
		}
	}

	String getOnionAddress() {
		return address.getOnionAddress();
	}

	/** The 32 byte ed25519 identity public key (KP_hs_id). */
	byte[] getIdentityPublicKey() {
		return address.getPublicKey();
	}

	/**
	 * (Re)compute the blinded key and subcredential for the given time period.
	 * Returns true if the time period changed since the last call.
	 */
	synchronized boolean updateTimePeriod(HSV3TimePeriod tp) {
		if(timePeriod != null && timePeriod.getPeriodNumber() == tp.getPeriodNumber() && timePeriod.getPeriodLengthMinutes() == tp.getPeriodLengthMinutes()) {
			timePeriod = tp;
			return false;
		}
		timePeriod = tp;
		blindedPublicKey = HSV3Crypto.blindedPublicKey(getIdentityPublicKey(), tp.getPeriodNumber(), tp.getPeriodLengthMinutes());
		subcredential = HSV3Crypto.subcredential(getIdentityPublicKey(), blindedPublicKey);
		descriptor = null;
		return true;
	}

	synchronized HSV3TimePeriod getTimePeriod() {
		return timePeriod;
	}

	/** KP_hs_blind_id for the current time period. */
	synchronized byte[] getBlindedPublicKey() {
		return blindedPublicKey;
	}

	/** N_hs_subcred for the current time period. */
	synchronized byte[] getSubcredential() {
		return subcredential;
	}

	/** The client's x25519 private key for restricted discovery (client authorization), or null. */
	byte[] getClientAuthPrivateKey() {
		return config.getOnionClientAuthKey(address.getOnionAddress());
	}

	/* Time period number -> highest revision counter accepted for it. */
	private final TreeMap<Long, Long> highestRevisions = new TreeMap<Long, Long>();

	synchronized boolean hasCurrentDescriptor() {
		return (descriptor != null && !descriptor.isExpired());
	}

	synchronized HSV3Descriptor getDescriptor() {
		return descriptor;
	}

	/**
	 * Keep descriptor as the current one, unless it is older than one
	 * already accepted for its time period: see {@link #isRevisionAcceptable}.
	 */
	synchronized void setDescriptor(HSV3Descriptor descriptor) {
		if(descriptor != null && !isRevisionAcceptable(descriptor)) {
			return;
		}
		this.descriptor = descriptor;
		if(descriptor != null) {
			final Long highest = highestRevisions.get(descriptor.getTimePeriodNumber());
			if(highest == null || descriptor.getRevisionCounter() > highest) {
				highestRevisions.put(descriptor.getTimePeriodNumber(), descriptor.getRevisionCounter());
			}
			/* Revisions of two time periods are enough: the current and the one before. */
			highestRevisions.headMap(descriptor.getTimePeriodNumber() - 1).clear();
		}
	}

	/**
	 * False if descriptor has a lower revision counter than a descriptor
	 * already accepted for the same time period (rend-spec-v3,
	 * "revision-counter").  An HSDir could otherwise answer with an older
	 * descriptor of the service that has not yet expired, with
	 * introduction points that the service no longer uses.  The same
	 * revision is accepted: it is the same descriptor fetched again.
	 * Revisions are remembered for as long as Orchid runs.
	 */
	synchronized boolean isRevisionAcceptable(HSV3Descriptor descriptor) {
		final Long highest = highestRevisions.get(descriptor.getTimePeriodNumber());
		return highest == null || descriptor.getRevisionCounter() >= highest;
	}

	/**
	 * The rendezvous circuit to the service, or null if there is none that
	 * can still carry streams.
	 *
	 * A circuit that has been torn down (a DESTROY from a relay, the link
	 * closing, or Orchid closing it after a protocol violation) is not
	 * "marked for close"; checking only isMarkedForClose() kept handing out
	 * such a dead circuit, and every later stream to the service timed out
	 * until Orchid was restarted.
	 */
	synchronized HiddenServiceCircuit getCircuit() {
		return getCircuit(null);
	}

	/** The usable circuit for streams with this isolation key, or null. */
	synchronized HiddenServiceCircuit getCircuit(String isolationKey) {
		final HiddenServiceCircuit circuit = circuits.get(isolationKey);
		if(circuit != null && (circuit.isMarkedForClose() || !circuit.isConnected())) {
			circuits.remove(isolationKey);
			return null;
		}
		return circuit;
	}

	/**
	 * Forget <code>dead</code> if it is still a current circuit, so that the
	 * next stream opens a new one.
	 */
	synchronized void discardCircuit(HiddenServiceCircuit dead) {
		circuits.values().remove(dead);
	}

	/* For a new identity of some streams: forget their circuits, and return them */
	List<HiddenServiceCircuit> forgetCircuits(java.util.Set<String> keys) {
		final List<HiddenServiceCircuit> forgotten = new ArrayList<HiddenServiceCircuit>();
		synchronized(this) {
			final java.util.Iterator<Map.Entry<String, HiddenServiceCircuit>> it = circuits.entrySet().iterator();
			while(it.hasNext()) {
				final Map.Entry<String, HiddenServiceCircuit> e = it.next();
				if(keys.contains(com.subgraph.orchid.CircuitManager.ALL_ISOLATION_KEYS)
						|| keys.contains((e.getKey() == null) ? "" : e.getKey())) {
					forgotten.add(e.getValue());
					it.remove();
				}
			}
		}
		return forgotten;
	}

	/* For a new identity: the next stream fetches the descriptor again on a new circuit. */
	synchronized void forgetDescriptorAndCircuits() {
		descriptor = null;
		circuits.clear();
	}

	/**
	 * Held while a rendezvous circuit to this service is being opened, so that
	 * concurrent streams to the same service share one attempt.  Streams to
	 * other services are not held up (each service has its own lock).
	 */
	Object getConnectLock() {
		return connectLock;
	}

	synchronized java.util.concurrent.Future<HiddenServiceCircuit> getPendingAttempt(String isolationKey) {
		return pendingAttempts.get(isolationKey);
	}

	/* null forgets it */
	synchronized void setPendingAttempt(String isolationKey, java.util.concurrent.Future<HiddenServiceCircuit> attempt) {
		if(attempt == null) {
			pendingAttempts.remove(isolationKey);
		} else {
			pendingAttempts.put(isolationKey, attempt);
		}
	}

	synchronized void setCircuit(HiddenServiceCircuit circuit) {
		setCircuit(null, circuit);
	}

	synchronized void setCircuit(String isolationKey, HiddenServiceCircuit circuit) {
		circuits.put(isolationKey, circuit);
	}

	/*
	 * What the attempt under way for this service is doing, for the report
	 * of a timeout.  One for the service: its attempts take turns (see
	 * getConnectLock()), so one that waits for its turn is held up by this.
	 */
	private volatile OnionServiceTimeoutException.Step step = OnionServiceTimeoutException.Step.DESCRIPTOR;

	void setStep(OnionServiceTimeoutException.Step step) {
		this.step = step;
	}

	OnionServiceTimeoutException.Step getStep() {
		return step;
	}

	/**
	 * Close the circuit of an isolation key that carries no stream, the one
	 * first used longest ago, to make room for another key.  Up to 3.5.0 the
	 * circuits of 64 keys, though none was in use, kept any other key from
	 * the service until they grew too old.  False if all are in use.  Not a
	 * used-up circuit: it does not count, so closing it makes no room, and
	 * closes by itself.
	 */
	synchronized boolean closeIdleCircuit() {
		String oldest = null;
		int oldestAge = -1;
		for(Map.Entry<String, HiddenServiceCircuit> e: circuits.entrySet()) {
			final HiddenServiceCircuit c = e.getValue();
			if(e.getKey() != null && !isUsedUp(c) && c.getActiveStreams().isEmpty() && c.getSecondsDirty() > oldestAge) {
				oldest = e.getKey();
				oldestAge = c.getSecondsDirty();
			}
		}
		if(oldest == null) {
			return false;
		}
		circuits.remove(oldest).markForClose();
		return true;
	}

	private static boolean isUsedUp(HiddenServiceCircuit c) {
		return c instanceof CircuitImpl && ((CircuitImpl) c).isUsedUp();
	}

	/**
	 * Forget the circuits that are closed, and return the number of
	 * isolation keys (other than null) that still have one, or for which one
	 * is being opened, as for exit streams.  The circuits
	 * of keys that were no longer used used to stay in the table for as long
	 * as Orchid ran.
	 */
	synchronized int pruneAndCountIsolationKeys() {
		int n = 0;
		final java.util.Iterator<Map.Entry<String, HiddenServiceCircuit>> it = circuits.entrySet().iterator();
		while(it.hasNext()) {
			final Map.Entry<String, HiddenServiceCircuit> e = it.next();
			final HiddenServiceCircuit c = e.getValue();
			if(c == null || c.isMarkedForClose() || !c.isConnected()) {
				it.remove();
			} else if(e.getKey() != null && !isUsedUp(c)) {
				n++;
			}
		}
		for(String key: pendingAttempts.keySet()) {
			if(key != null && !circuits.containsKey(key)) {
				n++;
			}
		}
		return n;
	}

	@Override
	public int hashCode() {
		return address.hashCode();
	}

	@Override
	public boolean equals(Object obj) {
		return (obj instanceof HiddenService) && ((HiddenService) obj).address.equals(address);
	}
}
