package com.subgraph.orchid;

/**
 * A stream or name lookup was refused because too many isolation groups
 * (SOCKS user names, or isolation keys given to {@link TorClient}) have
 * circuits or waiting streams at once, and none of them was idle enough
 * to be closed to make room.  The limit is {@link #getLimit()} groups for
 * exit circuits, and as many again for each onion service.
 *
 * <p>An application that gives every connection a key of its own can
 * catch this to fall back to a shared key, or to wait and try again,
 * instead of matching the text of the message.  Through
 * {@link TorClient#getSocketFactory()} it is the cause of the
 * {@link java.net.ConnectException}.
 *
 * @since 3.4.0
 */
public class IsolationLimitException extends OpenFailedException {

	private static final long serialVersionUID = -6083551735915296634L;

	private final int limit;

	public IsolationLimitException(String message, int limit) {
		super(message);
		this.limit = limit;
	}

	/** How many isolation groups may be in use at once. */
	public int getLimit() {
		return limit;
	}
}
