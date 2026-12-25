package com.subgraph.orchid;

import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.data.IPv4Address;


public interface CircuitManager {

	static int DIRECTORY_PURPOSE_CONSENSUS = 1;
	static int DIRECTORY_PURPOSE_CERTIFICATES = 2;
	static int DIRECTORY_PURPOSE_DESCRIPTORS = 3;
	
	/**
	 * Begin automatically building new circuits in the background.
	 */
	void startBuildingCircuits();
	void stopBuildingCircuits(boolean killCircuits);

	/**
	 * The network changed: entry guards marked unreachable are tried again
	 * before new ones are chosen.  The default implementation does nothing.
	 */
	default void networkChanged() {
	}

	/**
	 * Use new circuits for all streams opened from now on, as Tor's NEWNYM
	 * signal does.  Streams already open are not interrupted: the circuits
	 * they use take no new streams and are closed when the streams end.
	 * At most one new identity takes effect every 10 seconds, as in Tor; one
	 * asked for sooner is delayed, and merged with any other asked for in
	 * the meantime.  The default implementation does nothing.
	 *
	 * @return 0 if the new identity took effect now, or the milliseconds
	 *         until it does
	 * @since 2.8.0
	 */
	default long newIdentity() {
		return 0;
	}

	/**
	 * In the keys given to {@link #newIdentityForIsolationKeys}: every
	 * circuit that streams have used, whatever its key.  The proxy ports
	 * use it for a profile whose keys were too many to remember, since
	 * retiring too many circuits is safe and too few is not.
	 *
	 * @since 3.0.0
	 */
	String ALL_ISOLATION_KEYS = "\u0000all";

	/**
	 * A new identity for the streams with these stream isolation keys
	 * only: see {@link TorClient#newIdentity(String)}.  The empty string
	 * stands for streams without a key, and {@link #ALL_ISOLATION_KEYS}
	 * for every key.  Returns how many circuits were retired.  The
	 * default implementation retires none.
	 *
	 * @since 2.11.0
	 */
	default int newIdentityForIsolationKeys(java.util.Set<String> keys) {
		return 0;
	}

	/**
	 * Whether Orchid is dormant: see {@link TorClient#isDormant()}.  The
	 * default implementation returns false.
	 *
	 * @since 2.8.0
	 */
	default boolean isDormant() {
		return false;
	}

	/**
	 * Become dormant, or wake up: see {@link TorClient#setDormant(boolean)}.
	 * The default implementation does nothing.
	 *
	 * @since 2.8.0
	 */
	default void setDormant(boolean dormant) {
	}

	/** See {@link TorClient#addDormantListener(DormantListener)}.  The default implementation does nothing. */
	default void addDormantListener(DormantListener listener) {
	}

	/** See {@link TorClient#removeDormantListener(DormantListener)}.  The default implementation does nothing. */
	default void removeDormantListener(DormantListener listener) {
	}

	/**
	 * A snapshot of the circuits: see {@link TorClient#getCircuits()}.  The
	 * default implementation returns an empty list.
	 *
	 * @since 2.8.0
	 */
	default List<CircuitInfo> getCircuitInfo() {
		return Collections.emptyList();
	}

	/**
	 * A snapshot of the sampled entry guards: see
	 * {@link TorClient#getEntryGuards()}.  The default implementation
	 * returns an empty list.
	 *
	 * @since 2.8.0
	 */
	default List<GuardInfo> getEntryGuardInfo() {
		return Collections.emptyList();
	}
	/**
	 * Attempt to open an exit stream to the specified destination <code>hostname</code> and
	 * <code>port</code>.
	 * 
	 * @param hostname The name of the host to open an exit connection to.
	 * @param port The port to open an exit connection to.
	 * @return The status response result of attempting to open the exit connection.
	 */
	Stream openExitStreamTo(String hostname, int port) throws InterruptedException, TimeoutException, OpenFailedException;

	/**
	 * Attempt to open an exit stream to the destination specified by <code>address</code> and
	 * <code>port</code>.
	 * 
	 * @param address The address to open an exit connection to.
	 * @param port The port to open an exit connection to.
	 * @return The status response result of attempting the open the exit connection.
	 */
	Stream openExitStreamTo(IPv4Address address, int port) throws InterruptedException, TimeoutException, OpenFailedException;

	/**
	 * Open a stream as {@link #openExitStreamTo(String, int)} does, on a
	 * circuit that carries only streams with the same isolation key.
	 * Streams with different keys (including null, the key of streams
	 * opened without one) never share a circuit, to an exit or to an onion
	 * service.  The SOCKS port uses the client's SOCKS credentials as the
	 * key, as Tor's IsolateSOCKSAuth does.
	 *
	 * The default implementation supports only a null key.
	 *
	 * @param isolationKey any string; null for the shared, unisolated circuits
	 */
	default Stream openExitStreamTo(String hostname, int port, String isolationKey) throws InterruptedException, TimeoutException, OpenFailedException {
		if(isolationKey != null) {
			throw new OpenFailedException("Stream isolation is not supported by "+ getClass().getName());
		}
		return openExitStreamTo(hostname, port);
	}

	/**
	 * Open a stream as {@link #openExitStreamTo(String, int, String)} does,
	 * giving up after <code>timeoutMillis</code> with a TimeoutException.
	 * Without a timeout (0), a stream to an exit is given up after 2
	 * minutes, as in Tor (SocksTimeout).  A name that 3 exit relays cannot
	 * resolve fails at once with an OpenFailedException.
	 *
	 * The default implementation ignores the timeout.
	 *
	 * @since 3.1.1
	 */
	default Stream openExitStreamTo(String hostname, int port, String isolationKey, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
		return openExitStreamTo(hostname, port, isolationKey);
	}

	/**
	 * Look up the addresses of a host name through an exit relay
	 * (RELAY_RESOLVE), on a circuit chosen as for a stream with this
	 * isolation key.  See {@link TorClient#resolve(String, String, long)}.
	 * The default implementation refuses.
	 *
	 * @since 3.2.0
	 */
	default ResolveResult resolve(String hostname, String isolationKey, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
		throw new OpenFailedException("Name lookups through exits are not supported by "+ getClass().getName());
	}

	/**
	 * What the descriptor of an onion service says: see
	 * {@link TorClient#getOnionServiceInfo(String, long)}.  The default
	 * implementation refuses.
	 *
	 * @since 3.5.0
	 */
	default OnionServiceInfo getOnionServiceInfo(String onion, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
		throw new OpenFailedException("Onion service descriptors are not supported by "+ getClass().getName());
	}

	/**
	 * As {@link #getOnionServiceInfo(String, long)}, always fetching the
	 * descriptor if <code>refresh</code> is true: see
	 * {@link TorClient#getOnionServiceInfo(String, boolean, long)}.  The
	 * default implementation refuses that.
	 *
	 * @since 3.6.0
	 */
	default OnionServiceInfo getOnionServiceInfo(String onion, boolean refresh, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
		if(refresh) {
			throw new OpenFailedException("Fetching a descriptor again is not supported by "+ getClass().getName());
		}
		return getOnionServiceInfo(onion, timeoutMillis);
	}

	/**
	 * Open a stream with these options: see {@link TorClient#openExitStreamTo(String, int, StreamOptions)}.
	 * The default implementation knows only the isolation key and the
	 * timeout, and refuses an exit constraint.
	 *
	 * @since 3.5.0
	 */
	default Stream openExitStreamTo(String hostname, int port, StreamOptions options) throws InterruptedException, TimeoutException, OpenFailedException {
		if(options != null && options.hasExitConstraint()) {
			throw new UnsupportedOperationException("exit constraints");
		}
		return (options == null) ? openExitStreamTo(hostname, port)
				: openExitStreamTo(hostname, port, options.effectiveIsolationKey(), options.getTimeoutMillis());
	}

	/**
	 * Look up a name with these options: see {@link TorClient#resolve(String, StreamOptions)}.
	 * The default implementation knows only the isolation key and the
	 * timeout, and refuses an exit constraint.
	 *
	 * @since 3.5.0
	 */
	default ResolveResult resolve(String hostname, StreamOptions options) throws InterruptedException, TimeoutException, OpenFailedException {
		if(options != null && (options.hasExitConstraint() || options.isReportInternalAnswers())) {
			throw new UnsupportedOperationException("exit constraints");
		}
		return (options == null) ? resolve(hostname, null, 0)
				: resolve(hostname, options.effectiveIsolationKey(), options.getTimeoutMillis());
	}

	/** See {@link #openExitStreamTo(String, int, String)}. */
	default Stream openExitStreamTo(IPv4Address address, int port, String isolationKey) throws InterruptedException, TimeoutException, OpenFailedException {
		if(isolationKey != null) {
			throw new OpenFailedException("Stream isolation is not supported by "+ getClass().getName());
		}
		return openExitStreamTo(address, port);
	}
	
	
	Stream openDirectoryStream(int purpose) throws InterruptedException, TimeoutException, OpenFailedException;
	
	Stream openDirectoryStream() throws InterruptedException, TimeoutException, OpenFailedException;
	
	DirectoryCircuit openDirectoryCircuit() throws OpenFailedException;
	Circuit getCleanInternalCircuit() throws InterruptedException;
	
	ExitCircuit openExitCircuitTo(List<Router> path) throws OpenFailedException;
	InternalCircuit openInternalCircuitTo(List<Router> path) throws OpenFailedException;
	DirectoryCircuit openDirectoryCircuitTo(List<Router> path) throws OpenFailedException;

	/**
	 * Wait for the threads of this component to end after it was stopped
	 * or closed.  The default implementation returns true at once.
	 *
	 * @return false if some were still running at the timeout
	 * @since 3.2.0
	 */
	default boolean awaitTermination(long timeoutMillis) throws InterruptedException {
		return true;
	}
}
