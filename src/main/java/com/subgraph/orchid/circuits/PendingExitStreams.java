package com.subgraph.orchid.circuits;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamConnectFailedException;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.data.IPv4Address;
import com.subgraph.orchid.logging.Logger;

public class PendingExitStreams {
	private static final Logger logger = Logger.getInstance(PendingExitStreams.class);

	/*
	 * How many times exit relays may fail to reach the destination before
	 * the stream is given up (Tor: MAX_RESOLVE_FAILURES, which despite its
	 * name is for connections too).  Before 3.1.1 a name that does not exist
	 * was tried on exit after exit, without end.  Until 3.6.0 so was, up to
	 * the deadline, a server that refuses connections, since tor's exits as
	 * a rule say no more than MISC then: see countsAsExitFailure().
	 */
	static final int MAX_EXIT_FAILURES = 3;

	/*
	 * How long a stream may take to open when the caller gives no timeout,
	 * as Tor's SocksTimeout (2 minutes).  Before 3.1.1 a request was retried
	 * without end.
	 */
	static final long DEFAULT_OPEN_TIMEOUT = 2 * 60 * 1000;
	
	private final Set<StreamExitRequest> pendingRequests;
	private final Object lock = new Object();
	private final TorConfig config;

	PendingExitStreams(TorConfig config) {
		this.config = config;
		pendingRequests = new HashSet<StreamExitRequest>();
	}
	
	Stream openExitStream(IPv4Address address, int port) throws InterruptedException, TimeoutException, OpenFailedException {
		return openExitStream(address, port, null);
	}

	Stream openExitStream(String hostname, int port) throws InterruptedException, TimeoutException, OpenFailedException {
		return openExitStream(hostname, port, null);
	}

	Stream openExitStream(IPv4Address address, int port, String isolationKey) throws InterruptedException, TimeoutException, OpenFailedException {
		final StreamExitRequest request = new StreamExitRequest(lock, address, port, isolationKey);
		return openExitStreamByRequest(request, 0);
	}
	
	Stream openExitStream(String hostname, int port, String isolationKey) throws InterruptedException, TimeoutException, OpenFailedException {
		return openExitStream(hostname, port, isolationKey, 0);
	}

	/** @param timeoutMillis how long the stream may take to open; 0 for {@link #DEFAULT_OPEN_TIMEOUT} */
	Stream openExitStream(String hostname, int port, String isolationKey, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
		return openExitStream(hostname, port, isolationKey, null, timeoutMillis);
	}

	/* With an exit constraint (3.5.0), or null for none */
	Stream openExitStream(String hostname, int port, String isolationKey, ExitConstraint constraint, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
		final StreamExitRequest request =  new StreamExitRequest(lock, hostname, port, isolationKey);
		request.setExitConstraint(constraint);
		return openExitStreamByRequest(request, timeoutMillis);
	}
	
	/**
	 * Ask an exit for the addresses of <code>hostname</code> (RELAY_RESOLVE),
	 * with the same retries and deadline as a stream: another exit after a
	 * timeout or a transient failure of the exit's resolver, at most
	 * MAX_EXIT_FAILURES of those.
	 *
	 * @throws OpenFailedException if the name does not exist, or no exit
	 *         could resolve it.
	 */
	ResolveAnswer resolve(String hostname, String isolationKey, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
		return resolve(hostname, isolationKey, null, timeoutMillis);
	}

	/* With an exit constraint (3.5.0), or null for none */
	ResolveAnswer resolve(String hostname, String isolationKey, ExitConstraint constraint, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
		final StreamExitRequest request = StreamExitRequest.forResolve(lock, hostname, isolationKey);
		request.setExitConstraint(constraint);
		request.setDeadline(timeoutMillis > 0 ? timeoutMillis : DEFAULT_OPEN_TIMEOUT);
		final ResolveAnswer answer;
		synchronized(lock) {
			pendingRequests.add(request);
			try {
				handleRequest(request);
				answer = request.getResolved();
			} catch (StreamConnectFailedException e) {
				throw new IllegalStateException(e);	// handleRequest() retries these
			} finally {
				pendingRequests.remove(request);
			}
		}
		if(answer.isNotFound()) {
			throw new OpenFailedException("The host name does not exist");
		}
		return answer;
	}

	private Stream openExitStreamByRequest(StreamExitRequest request, long timeoutMillis) throws InterruptedException, TimeoutException, OpenFailedException {
		if(config.getCircuitStreamTimeout() != 0) {
			request.setStreamTimeout(config.getCircuitStreamTimeout());
		}
		request.setDeadline(timeoutMillis > 0 ? timeoutMillis : DEFAULT_OPEN_TIMEOUT);
		
		boolean opened = false;
		try {
			synchronized(lock) {
				pendingRequests.add(request);
				try {
					handleRequest(request);
					final Stream stream = request.getStream();
					opened = true;
					return stream;
				} catch (StreamConnectFailedException e) {
					throw new IllegalStateException(e);	// handleRequest() retries these
				} finally {
					pendingRequests.remove(request);
				}
			}
		} finally {
			// Outside the lock that every pending request shares (abandon() may close a stream)
			if(!opened) {
				request.abandon();
			}
		}
	}
	
	/*
	 * Wait for the request, and retry it (on another circuit) after a
	 * timeout or a failure that another exit might not have, until the
	 * deadline.  A destination that the exit relays cannot reach, or whose
	 * name they cannot resolve, is given up after MAX_EXIT_FAILURES of them.
	 */
	private void handleRequest(StreamExitRequest request) throws InterruptedException, TimeoutException, OpenFailedException {
		while(true) {
			while(!request.isCompleted()) {
				final long remaining = request.getRemainingTime();
				if(remaining <= 0) {
					logger.info("Giving up opening a stream to "+ request +": no exit connected in time");
					throw new TimeoutException("No exit relay connected to the destination in time");
				}
				lock.wait(remaining);
			}
			try {
				request.getStream();
				return;
			} catch (TimeoutException e) {
				request.resetForRetry();
			} catch (StreamConnectFailedException e) {
				if(request.countsAsExitFailure(e.getReason())
						&& request.noteExitFailure() >= MAX_EXIT_FAILURES) {
					logger.info("Giving up opening a stream to "+ request +": exit relays failed "+ MAX_EXIT_FAILURES
							+" times, the last with "+ StreamImpl.reasonName(e.getReason()));
					if(e.getReason() == RelayCell.REASON_RESOLVEFAILED) {
						throw new OpenFailedException("The host name could not be resolved ("
								+ MAX_EXIT_FAILURES +" exit relays tried)", e.getReason());
					}
					throw new OpenFailedException(StreamExitRequest.EXIT_FAILURE_MESSAGE, e.getReason());
				}
				request.resetForRetry();
			}
		}
	}
	
	List<StreamExitRequest> getUnreservedPendingRequests() {
		final List<StreamExitRequest> result = new ArrayList<StreamExitRequest>();
		synchronized (lock) {
			for(StreamExitRequest request: pendingRequests) {
				if(!request.isReserved()) {
					result.add(request);
				}
			}
		}
		return result;
	}
}
