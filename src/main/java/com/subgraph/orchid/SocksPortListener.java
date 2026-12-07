package com.subgraph.orchid;

import java.net.ServerSocket;

public interface SocksPortListener {
	void addListeningPort(int port);

	/**
	 * Listen on <code>port</code> for HTTP CONNECT requests, for clients
	 * that can use only an HTTP proxy.  The default implementation throws
	 * UnsupportedOperationException.
	 *
	 * @since 2.8.0
	 */
	default void addHttpTunnelPort(int port) {
		throw new UnsupportedOperationException("addHttpTunnelPort");
	}

	/**
	 * Accept SOCKS clients on a server socket that the caller has bound and
	 * keeps: {@link #stop()} stops accepting on it but does not close it.
	 * See {@link TorClient#enableSocksListener(ServerSocket)}.  The default
	 * implementation throws UnsupportedOperationException.
	 *
	 * @since 2.9.0
	 */
	default void addListeningSocket(ServerSocket socket) {
		throw new UnsupportedOperationException("addListeningSocket");
	}

	/**
	 * As {@link #addListeningSocket(ServerSocket)}, for HTTP CONNECT
	 * clients.  The default implementation throws
	 * UnsupportedOperationException.
	 *
	 * @since 2.9.0
	 */
	default void addHttpTunnelSocket(ServerSocket socket) {
		throw new UnsupportedOperationException("addHttpTunnelSocket");
	}

	/**
	 * What the ports have been asked so far.  The default implementation
	 * returns no requests.
	 *
	 * @since 2.9.0
	 */
	default ProxyStatistics getStatistics() {
		return ProxyStatistics.empty();
	}

	/**
	 * Pause or resume the ports.  While paused they stay bound but refuse
	 * every new connection at once (with a TCP reset, without reading
	 * anything): an application set up to use the proxy fails instead of
	 * waiting, and no other program can take the port and receive what it
	 * sends to the proxy.  Connections accepted before go on.  The default
	 * implementation throws UnsupportedOperationException.
	 *
	 * @since 2.10.0
	 */
	default void setPaused(boolean paused) {
		throw new UnsupportedOperationException("setPaused");
	}

	/**
	 * Whether the ports are paused: see {@link #setPaused(boolean)}.
	 *
	 * @since 2.10.0
	 */
	default boolean isPaused() {
		return false;
	}

	/**
	 * Close the connections that the proxy ports serve for a password
	 * profile (ProxyStatistics.NO_PROFILE for those without a profile's
	 * password), or all of them if <code>profile</code> is null.  Returns
	 * how many were closed.  The default implementation closes none.
	 *
	 * @since 2.11.0
	 */
	default int closeConnections(String profile) {
		return 0;
	}

	/**
	 * The stream isolation keys that a profile's streams have used since
	 * the last call, which forgets them.  The default implementation
	 * returns an empty set.
	 *
	 * @since 2.11.0
	 */
	default java.util.Set<String> takeIsolationKeys(String profile) {
		return java.util.Collections.emptySet();
	}

	void stop();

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
