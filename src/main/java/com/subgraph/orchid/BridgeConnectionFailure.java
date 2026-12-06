package com.subgraph.orchid;

/**
 * Why a connection to a bridge failed, as
 * {@link TorClient#getBridgeConnectionFailures()} counts it: what an
 * application can tell the user about a censored network without the
 * bridge's address or name, which are meant to stay unpublished.
 *
 * @since 3.1.1
 */
public enum BridgeConnectionFailure {
	/**
	 * The pluggable transport could not look up the name of its server
	 * (WebTunnel's url=): the name does not exist, or the lookup was
	 * refused or blocked.
	 */
	NAME_LOOKUP,
	/**
	 * The bridge, or the server of its transport, could not be reached:
	 * the connection was refused or reset, or the network unreachable.
	 */
	CONNECT,
	/**
	 * The pluggable transport failed after connecting (WebTunnel: TLS
	 * with the server, or the HTTP upgrade), or is not registered, or
	 * refused the bridge line.
	 */
	TRANSPORT,
	/** The connection, a lookup or a TLS handshake took too long. */
	TIMEOUT,
	/**
	 * The Tor link protocol failed once the bridge was reached: the
	 * handshake (VERSIONS, CERTS ...) failed or timed out, or the bridge
	 * proved another identity than its fingerprint.
	 */
	LINK
}
