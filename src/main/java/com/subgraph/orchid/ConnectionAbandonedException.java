package com.subgraph.orchid;

/**
 * Orchid itself gave up a connection while it was being made: the network
 * changed ({@link TorClient#notifyNetworkChanged()}) or the client stopped.
 * It says nothing about the relay.
 *
 * @since 3.6.0
 */
public class ConnectionAbandonedException extends ConnectionFailedException {

	private static final long serialVersionUID = 1L;

	public ConnectionAbandonedException(String message) {
		super(message);
	}
}
