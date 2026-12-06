package com.subgraph.orchid.transport;

import java.io.IOException;

import com.subgraph.orchid.BridgeConnectionFailure;

/**
 * A pluggable transport could not connect, and says why, so that Orchid
 * can count the failure (see
 * {@link com.subgraph.orchid.TorClient#getBridgeConnectionFailures()}).
 * A transport may also throw a plain IOException, which counts as
 * {@link BridgeConnectionFailure#TRANSPORT}, or a SocketTimeoutException
 * ({@link BridgeConnectionFailure#TIMEOUT}).  The message must not name
 * the bridge or its server.
 *
 * @since 3.1.1
 */
public class TransportException extends IOException {
	private static final long serialVersionUID = 1L;

	private final BridgeConnectionFailure failure;

	public TransportException(BridgeConnectionFailure failure, String message) {
		super(message);
		if(failure == null) {
			throw new IllegalArgumentException("no failure");
		}
		this.failure = failure;
	}

	public BridgeConnectionFailure getFailure() {
		return failure;
	}
}
