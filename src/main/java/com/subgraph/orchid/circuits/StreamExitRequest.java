package com.subgraph.orchid.circuits;
 
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamConnectFailedException;
import com.subgraph.orchid.data.IPv4Address;
import com.subgraph.orchid.data.exitpolicy.ExitTarget;
import com.subgraph.orchid.logging.SafeLogging;
import com.subgraph.orchid.misc.GuardedBy;

public class StreamExitRequest implements ExitTarget {
	
	private enum CompletionStatus {NOT_COMPLETED, SUCCESS, TIMEOUT, STREAM_OPEN_FAILURE, EXIT_FAILURE, INTERRUPTED};
	
	static final String EXIT_FAILURE_MESSAGE = "Failure at exit node";

	private final boolean isAddress;
	private final IPv4Address address;
	private final String hostname;
	private final int port;
	private final Object requestCompletionLock;
	private final String isolationKey;
	/* A RELAY_RESOLVE of hostname rather than a stream (3.2.0) */
	private final boolean resolve;
	/* Which relays may be the exit, or null for any (StreamOptions, 3.5.0) */
	private volatile ExitConstraint exitConstraint;
	@GuardedBy("requestCompletionLock") private String exitFailureMessage;
	
	@GuardedBy("requestCompletionLock") private CompletionStatus completionStatus;	
	@GuardedBy("requestCompletionLock") private Stream stream;
	@GuardedBy("requestCompletionLock") private ResolveAnswer resolved;
	@GuardedBy("requestCompletionLock") private int streamOpenFailReason;
	/* For OpenFailedException#getEndReason() */
	@GuardedBy("requestCompletionLock") private int exitEndReason = -1;
	@GuardedBy("requestCompletionLock") private boolean abandoned;
	
	@GuardedBy("this") private boolean isReserved;
	@GuardedBy("this") private int retryCount;
	@GuardedBy("this") private long specificTimeout;
	@GuardedBy("this") private int exitFailures;
	/* System.nanoTime() by which the stream must be open, or 0 for none */
	private volatile long deadline;

	StreamExitRequest(Object requestCompletionLock, IPv4Address address, int port) {
		this(requestCompletionLock, address, port, null);
	}

	StreamExitRequest(Object requestCompletionLock, String hostname, int port) {
		this(requestCompletionLock, hostname, port, null);
	}

	StreamExitRequest(Object requestCompletionLock, IPv4Address address, int port, String isolationKey) {
		this(requestCompletionLock, true, "", address, port, isolationKey);
	}

	StreamExitRequest(Object requestCompletionLock, String hostname, int port, String isolationKey) {
		this(requestCompletionLock, false, hostname, null, port, isolationKey, false);
	}

	/*
	 * Any exit may answer a RELAY_RESOLVE; the request is matched with exits
	 * as a stream to port 443 would be, the port nearly every exit allows.
	 */
	static final int RESOLVE_PORT = 443;

	static StreamExitRequest forResolve(Object requestCompletionLock, String hostname, String isolationKey) {
		return new StreamExitRequest(requestCompletionLock, false, hostname, null, RESOLVE_PORT, isolationKey, true);
	}
	
	private StreamExitRequest(Object requestCompletionLock, boolean isAddress, String hostname, IPv4Address address, int port, String isolationKey) {
		this(requestCompletionLock, isAddress, hostname, address, port, isolationKey, false);
	}

	private StreamExitRequest(Object requestCompletionLock, boolean isAddress, String hostname, IPv4Address address, int port, String isolationKey, boolean resolve) {
		this.resolve = resolve;
		this.requestCompletionLock = requestCompletionLock;
		this.isolationKey = isolationKey;
		this.isAddress = isAddress;
		this.hostname = hostname;
		this.address = address;
		this.port = port;
		this.completionStatus = CompletionStatus.NOT_COMPLETED;
	}

	boolean isResolveRequest() {
		return resolve;
	}

	public boolean isAddressTarget() {
		return isAddress;
	}

	public IPv4Address getAddress() {
		return address;
	}

	public String getHostname() {
		return hostname;
	}

	/* "[2001:db8::1]": see CircuitManagerImpl#normalizeHostname() */
	@Override
	public boolean isIPv6Target() {
		return !isAddress && hostname.startsWith("[");
	}

	public int getPort() {
		return port;
	}

	/** The stream isolation key, or null.  See ExitCircuitImpl#claimIsolation(). */
	String getIsolationKey() {
		return isolationKey;
	}

	/* Set before the request is pending */
	void setExitConstraint(ExitConstraint constraint) {
		this.exitConstraint = constraint;
	}

	ExitConstraint getExitConstraint() {
		return exitConstraint;
	}

	/*
	 * No relay can be the exit the request asks for: fail it at once, with
	 * this message, rather than retry until the deadline.
	 */
	void setNoMatchingExit(String message) {
		synchronized (requestCompletionLock) {
			if(completionStatus == CompletionStatus.NOT_COMPLETED && !abandoned) {
				exitFailureMessage = message;
				newStatus(CompletionStatus.EXIT_FAILURE);
			}
		}
	}

	public synchronized void setStreamTimeout(long timeout) {
		specificTimeout = timeout;
	}
	
	/* The time left until the deadline, in milliseconds, or Long.MAX_VALUE without one */
	long getRemainingTime() {
		final long d = deadline;
		if(d == 0) {
			return Long.MAX_VALUE;
		}
		return Math.max(0, (d - System.nanoTime()) / 1000000);
	}

	void setDeadline(long timeoutMillis) {
		deadline = System.nanoTime() + timeoutMillis * 1000000;
	}

	/*
	 * How long one attempt may wait for RELAY_CONNECTED: 10 seconds, 15 from
	 * the third attempt (Tor's CircuitStreamTimeout schedule), but never
	 * past the deadline of the whole request.
	 */
	public synchronized long getStreamTimeout() {
		final long attempt;
		if(specificTimeout > 0) {
			attempt = specificTimeout;
		} else if(retryCount < 2) {
			attempt = 10 * 1000;
		} else {
			attempt = 15 * 1000;
		}
		return Math.max(1, Math.min(attempt, getRemainingTime()));
	}

	/* One more exit relay did not reach the destination; returns how often that was so. */
	synchronized int noteExitFailure() {
		return ++exitFailures;
	}

	/*
	 * Whether a failure with this reason counts towards MAX_EXIT_FAILURES.
	 * As in Tor (connection_ap_process_end_not_open()), those that may be
	 * the destination's; the others are the exit's, and the next one can do
	 * better.  With the exit pinned there is no next one: all that it says
	 * itself count.
	 */
	boolean countsAsExitFailure(int reason) {
		switch(reason) {
		case RelayCell.REASON_RESOLVEFAILED:
		case RelayCell.REASON_MISC:
		case RelayCell.REASON_NOROUTE:
			return true;
		case RelayCell.REASON_EXITPOLICY:
		case RelayCell.REASON_HIBERNATING:
		case RelayCell.REASON_RESOURCELIMIT:
			return exitConstraint != null && exitConstraint.isPinned();
		default:
			return false;
		}
	}

	void setCompletedTimeout() {
		synchronized (requestCompletionLock) {
			newStatus(CompletionStatus.TIMEOUT);
		}
	}
	
	void setExitFailed() {
		setExitFailed(-1);
	}

	/* With the reason of the exit's RELAY_END */
	void setExitFailed(int endReason) {
		synchronized (requestCompletionLock) {
			exitEndReason = endReason;
			newStatus(CompletionStatus.EXIT_FAILURE);
		}
	}
	
	void setStreamOpenFailure(int reason) {
		synchronized (requestCompletionLock) {
			streamOpenFailReason = reason;
			newStatus(CompletionStatus.STREAM_OPEN_FAILURE);
		}
	}
	
	void setCompletedSuccessfully(Stream stream) {
		synchronized (requestCompletionLock) {
			if(!abandoned) {
				this.stream = stream;
				newStatus(CompletionStatus.SUCCESS);
				return;
			}
		}
		// The caller gave up (deadline) while the exit was connecting.  The
		// stream is closed outside the lock that every pending request shares:
		// closing sends RELAY_END, which can wait on a congested connection.
		stream.close();
	}
	
	void setCompletedResolved(ResolveAnswer answer) {
		synchronized (requestCompletionLock) {
			if(!abandoned) {
				resolved = answer;
				newStatus(CompletionStatus.SUCCESS);
			}
		}
	}

	void setInterrupted() {
		synchronized (requestCompletionLock) {
			newStatus(CompletionStatus.INTERRUPTED);	
		}
	}

	private void newStatus(CompletionStatus newStatus) {
		if(completionStatus != CompletionStatus.NOT_COMPLETED) {
			throw new IllegalStateException("Attempt to set completion state to " + newStatus +" while status is "+ completionStatus);
		}
		completionStatus = newStatus;
		requestCompletionLock.notifyAll();
	}

	
	Stream getStream() throws OpenFailedException, TimeoutException, StreamConnectFailedException, InterruptedException {
		synchronized(requestCompletionLock) {
			switch(completionStatus) {
			case NOT_COMPLETED:
				throw new IllegalStateException("Request not completed");
			case EXIT_FAILURE:
				throw new OpenFailedException(exitFailureMessage != null ? exitFailureMessage : EXIT_FAILURE_MESSAGE, exitEndReason);
			case TIMEOUT:
				throw new TimeoutException();
			case STREAM_OPEN_FAILURE:
				throw new StreamConnectFailedException(streamOpenFailReason);
			case INTERRUPTED:
				throw new InterruptedException();
			case SUCCESS:
				return stream;
			default:
				throw new IllegalStateException("Unknown completion status");
			}
		}
	}

	/* The answer to a resolve request, once completed successfully (else as getStream() throws) */
	ResolveAnswer getResolved() throws OpenFailedException, TimeoutException, StreamConnectFailedException, InterruptedException {
		getStream();
		synchronized(requestCompletionLock) {
			return resolved;
		}
	}

	synchronized void resetForRetry() {
		synchronized (requestCompletionLock) {
			streamOpenFailReason = 0;
			completionStatus = CompletionStatus.NOT_COMPLETED;
		}
		retryCount += 1;
		isReserved = false;
	}

	/*
	 * The caller has given up on this request.  A stream that opens for it
	 * later is closed at once instead of being left open on the circuit; any
	 * other result is ignored.
	 */
	void abandon() {
		final Stream opened;
		synchronized (requestCompletionLock) {
			abandoned = true;
			opened = (completionStatus == CompletionStatus.SUCCESS) ? stream : null;
		}
		// Outside the shared lock, as in setCompletedSuccessfully()
		if(opened != null) {
			opened.close();
		}
	}

	boolean isCompleted() {
		synchronized (requestCompletionLock) {
			return completionStatus != CompletionStatus.NOT_COMPLETED;
		}
	}
	
	synchronized boolean reserveRequest() {
		if(isReserved) return false;
		isReserved = true;
		return true;
	}
	
	synchronized boolean isReserved() {
		return isReserved;
	}
	
	public String toString() {
		if(resolve) {
			return "RESOLVE "+ SafeLogging.target(hostname, 0);
		}
		return SafeLogging.target(isAddress ? address.toString() : hostname, port);
	}
}
