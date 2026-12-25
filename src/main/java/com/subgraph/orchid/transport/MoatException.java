package com.subgraph.orchid.transport;

import java.io.IOException;

/**
 * Why {@link MoatClient} got no bridges.  The message names neither a
 * front nor a bridge.
 *
 * @since 3.6.0
 */
public class MoatException extends IOException {
	private static final long serialVersionUID = 1L;

	/** What went wrong, and so what may help. */
	public enum Reason {
		/**
		 * No front could be reached, or none passed the request on: the
		 * network is down, or the fronts are blocked or no longer in use.
		 */
		UNREACHABLE,
		/** It took longer than {@link MoatClient#setTimeout(long)} allows. */
		TIMEOUT,
		/**
		 * Moat could not tell the country from the client's address: ask
		 * again with one, or for {@link MoatClient#requestDefaults the defaults}.
		 */
		UNKNOWN_COUNTRY,
		/**
		 * None of the transports asked for is known to work in the
		 * country: {@link MoatClient#requestDefaults the defaults} may.
		 */
		NO_TRANSPORT,
		/** Moat refused the request for another reason, or its answer could not be read. */
		SERVER,
		/** {@link MoatClient#cancel()} was called. */
		CANCELLED
	}

	private final Reason reason;

	MoatException(Reason reason, String message) {
		super(message);
		this.reason = reason;
	}

	MoatException(Reason reason, String message, Throwable cause) {
		super(message, cause);
		this.reason = reason;
	}

	public Reason getReason() {
		return reason;
	}
}
