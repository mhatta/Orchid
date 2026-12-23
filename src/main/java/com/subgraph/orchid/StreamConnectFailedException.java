package com.subgraph.orchid;


public class StreamConnectFailedException extends Exception {

	private static final long serialVersionUID = 8103571310659595097L;
	private final int reason;
	
	private final boolean circuitClosed;

	public StreamConnectFailedException(int reason) {
		this(reason, false);
	}

	private StreamConnectFailedException(int reason, boolean circuitClosed) {
		this.reason = reason;
		this.circuitClosed = circuitClosed;
	}

	/**
	 * The circuit closed before the other end answered: no RELAY_END came.
	 * The reason is {@link RelayCell#REASON_DESTROY}, as Tor gives such
	 * streams, and the attempt may be retried on another circuit.
	 *
	 * @since 3.5.0
	 */
	public static StreamConnectFailedException circuitClosed() {
		return new StreamConnectFailedException(RelayCell.REASON_DESTROY, true);
	}

	/**
	 * Whether the circuit closed before an answer came (no RELAY_END), as
	 * opposed to the exit or the onion service refusing the stream.
	 *
	 * @since 3.5.0
	 */
	public boolean isCircuitClosed() {
		return circuitClosed;
	}
	
	public int getReason() {
		return reason;
	}
	
	public boolean isReasonRetryable() {
		return circuitClosed || isRetryableReason(reason);
	}

	/* Copied from edge_reason_is_retriable() since this is not specified */
	private static boolean isRetryableReason(int reasonCode) {
		switch(reasonCode) {
		case RelayCell.REASON_HIBERNATING:
		case RelayCell.REASON_RESOURCELIMIT:
		case RelayCell.REASON_RESOLVEFAILED:
		case RelayCell.REASON_EXITPOLICY:
		case RelayCell.REASON_MISC:
		case RelayCell.REASON_NOROUTE:
			return true;
		default:
			return false;
		}
	}
}
