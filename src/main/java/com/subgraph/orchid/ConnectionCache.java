package com.subgraph.orchid;


public interface ConnectionCache {
	/**
	 * Returns a completed connection to the specified router.  If an open connection 
	 * to the requested router already exists it is returned, otherwise a new connection
	 * is opened. 
	 * 
	 * @param router The router to which a connection is requested.
	 * @param isDirectoryConnection Is this going to be used as a directory connection.
	 * @return a completed connection to the specified router.
	 * @throws InterruptedException if thread is interrupted while waiting for connection to complete.
	 * @throws ConnectionTimeoutException if timeout expires before connection completes. 
	 * @throws ConnectionFailedException if connection fails due to I/O error
	 * @throws ConnectionHandshakeException if connection fails because an error occurred during handshake phase
	 */
	Connection getConnectionTo(Router router, boolean isDirectoryConnection) throws InterruptedException, ConnectionTimeoutException, ConnectionFailedException, ConnectionHandshakeException;
	
	void close();

	/**
	 * Close every connection to a relay, including those still being
	 * opened, but keep the cache open for new connections.  The circuits on
	 * these connections are destroyed.
	 *
	 * The default implementation does nothing.
	 */
	default void closeAllConnections() {
	}

	boolean isClosed();

	/**
	 * If nothing was received on this connection since
	 * <code>sinceNanos</code> (System.nanoTime()), put no new circuits on
	 * it: the next one to its relay makes another connection.  The circuits
	 * it has stay on it, and it is closed when it has none.  For a
	 * connection on which a request for a circuit got no answer, which may
	 * be dead without TCP knowing.  The default implementation does nothing.
	 *
	 * @return whether the connection was silent and is replaced
	 * @since 3.5.0
	 */
	default boolean replaceIfSilent(Connection connection, long sinceNanos) {
		return false;
	}

	/**
	 * Failed connections to bridges, by reason, since the last connection
	 * to a bridge that succeeded.  See
	 * {@link TorClient#getBridgeConnectionFailures()}.  The default
	 * implementation counts nothing.
	 *
	 * @since 3.1.1
	 */
	default java.util.Map<BridgeConnectionFailure, Integer> getBridgeConnectionFailures() {
		return java.util.Collections.emptyMap();
	}

	/**
	 * How far the local clock seems to be from the relays'.  See
	 * {@link TorClient#getClockSkew()}.  The default implementation knows
	 * nothing.
	 *
	 * @since 3.4.0
	 */
	default java.util.OptionalLong getClockSkew() {
		return java.util.OptionalLong.empty();
	}

	/**
	 * Orchid became dormant, or woke up: ask the relays on every
	 * connection, and on those opened from now on, to stop padding while it
	 * is dormant, and to pad again (if {@link TorConfig#getConnectionPadding()}
	 * allows it) when it wakes up.  The default implementation does nothing.
	 *
	 * @since 2.8.0
	 */
	default void setDormant(boolean dormant) {
	}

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
