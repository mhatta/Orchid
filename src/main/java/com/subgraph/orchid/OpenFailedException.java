package com.subgraph.orchid;

public class OpenFailedException extends Exception {

	private static final long serialVersionUID = 1989001056577214666L;

	private final int endReason;

	public OpenFailedException() {
		this(null, -1);
	}

	public OpenFailedException(String message) {
		this(message, -1);
	}

	/**
	 * @param endReason see {@link #getEndReason()}
	 * @since 3.6.1
	 */
	public OpenFailedException(String message, int endReason) {
		super(message);
		this.endReason = endReason;
	}

	/**
	 * The reason that the exit relay gave in its RELAY_END, the last one if
	 * several were asked (RelayCell.REASON_*), or -1 if the stream failed
	 * for something else.  If it is not -1, an exit was reached and did not
	 * connect to the destination.
	 *
	 * <p>The value itself says little.  For a connection that the
	 * destination refused, tor's exits send {@link RelayCell#REASON_MISC}
	 * more often than {@link RelayCell#REASON_CONNECTREFUSED}: they take it
	 * from an error number that is often gone by then.
	 *
	 * @since 3.6.1
	 */
	public int getEndReason() {
		return endReason;
	}
}
