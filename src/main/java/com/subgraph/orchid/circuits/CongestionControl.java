package com.subgraph.orchid.circuits;

import java.util.ArrayDeque;

import com.subgraph.orchid.logging.Logger;

/**
 * Congestion control for the cells a client sends to the exit of a
 * circuit: TOR_VEGAS of proposal 324, as Tor implements it
 * (congestion_control_common.c and congestion_control_vegas.c).
 *
 * The exit acknowledges every <code>sendmeInc</code> cells with a SENDME.
 * The time between sending the cell that a SENDME acknowledges and
 * receiving it gives the circuit RTT; from the RTTs and the rate of SENDMEs
 * the bandwidth-delay product (BDP) is estimated.  The congestion window
 * (cwnd) grows while the queue it implies (cwnd - BDP) is short, and
 * shrinks when it is long.  The client may have cwnd cells in flight.
 *
 * A client has no view of the queue of its connection to the guard, which
 * Tor counts in, so the channel is never considered blocked here.  Not
 * thread safe: CircuitNodeImpl calls it with its window lock held.
 */
final class CongestionControl {
	private static final Logger logger = Logger.getInstance(CongestionControl.class);

	/* A delta between two RTTs this many times larger or smaller is a clock jump */
	private final static long DELTA_DISCREPANCY_RATIO_MAX = 5000;

	private final CongestionControlParameters params;
	final int sendmeInc;

	long cwnd;
	long inflight;
	boolean inSlowStart = true;
	private boolean cwndFull;
	private long nextCcEvent;
	private long nextCwndEvent;

	long minRttUsec;
	long ewmaRttUsec;
	long maxRttUsec;
	private boolean clockBroken;

	/* BDP estimates */
	private long bdpCwndRtt;
	private long bdpInflightRtt;
	private long bdpSendmeRate;
	private long bdpPiecewise;

	/* When the cells that SENDMEs will acknowledge were sent */
	private final ArrayDeque<Long> sendmePendingTimestamps = new ArrayDeque<Long>();
	/* When the last SENDMEs arrived, for the SENDME rate estimate */
	private final ArrayDeque<Long> sendmeArrivalTimestamps = new ArrayDeque<Long>();

	CongestionControl(CongestionControlParameters params, int sendmeInc) {
		this.params = params;
		this.sendmeInc = sendmeInc;
		this.cwnd = params.cwndInit;
		this.nextCcEvent = cwndUpdateRate();
	}

	/** How many more cells may be sent now. */
	long packageWindow() {
		return (inflight > cwnd) ? 0 : cwnd - inflight;
	}

	/**
	 * Whether the exit will acknowledge the cell about to be sent with a
	 * SENDME (circuit_sent_cell_for_sendme): to be called before
	 * {@link #noteCellSent(long)}.
	 */
	boolean nextCellIsAcknowledged() {
		return inflight != 0 && (inflight + 1) % sendmeInc == 0;
	}

	/** A DATA cell was sent to the exit. */
	void noteCellSent(long nowUsec) {
		if(nextCellIsAcknowledged()) {
			sendmePendingTimestamps.add(nowUsec);
		}
		inflight++;
	}

	/** Whether a SENDME is expected: one of the cells sent awaits it. */
	boolean isSendmeExpected() {
		return !sendmePendingTimestamps.isEmpty();
	}

	/**
	 * A circuit level SENDME arrived (its tag has been checked).  Runs the
	 * Vegas update and takes the acknowledged cells out of the inflight
	 * count.
	 *
	 * @param hasActiveStreams Whether the circuit has streams; without them
	 *        the SENDME rate says nothing about the bandwidth.
	 */
	void processSendme(long nowUsec, boolean hasActiveStreams) {
		if(nextCcEvent > 0) {
			nextCcEvent--;
		}
		if(nextCwndEvent > 0) {
			nextCwndEvent--;
		}
		if(!updateEstimates(nowUsec, hasActiveStreams)) {
			inflight -= sendmeInc;
			clampInflight();
			return;
		}

		final long bdp = bdpCwndRtt;
		final long queueUse = (bdp > cwnd) ? 0 : cwnd - bdp;

		if(cwndBecameFull()) {
			cwndFull = true;
		} else if(cwndBecameNonfull()) {
			cwndFull = false;
		}

		if(inSlowStart) {
			if(queueUse < params.vegasGamma) {
				if(cwndFull) {
					final long inc = slowStartIncrement();
					cwnd += inc;
					if(inc * sendmesPerCwnd() <= (long) params.cwndInc * params.cwndIncRate) {
						exitSlowStart();
					}
				}
			} else {
				// Congestion signal: cwnd to the gamma threshold
				cwnd = bdp + params.vegasGamma;
				exitSlowStart();
			}
			if(cwnd >= params.ssCwndMax) {
				cwnd = params.ssCwndMax;
				exitSlowStart();
			}
		} else if(nextCcEvent == 0) {
			// After slow start, once per cwnd
			if(queueUse > params.vegasDelta) {
				cwnd = bdp + params.vegasDelta - params.cwndInc;
			} else if(queueUse > params.vegasBeta) {
				cwnd -= params.cwndInc;
			} else if(cwndFull && queueUse < params.vegasAlpha) {
				cwnd += params.cwndInc;
			}
			cwnd = Math.max(cwnd, params.cwndMin);
		}

		if(nextCwndEvent == 0) {
			nextCwndEvent = sendmesPerCwnd();
		}
		if(nextCcEvent == 0) {
			nextCcEvent = cwndUpdateRate();
		}
		if(cwndFullReset()) {
			cwndFull = false;
		}
		if(cwnd > params.cwndMax) {
			cwnd = params.cwndMax;
		}
		inflight -= sendmeInc;
		clampInflight();
	}

	/* A SENDME that acknowledges more cells than are in flight cannot pass the tag check; just in case. */
	private void clampInflight() {
		if(inflight < 0) {
			inflight = 0;
		}
	}

	private void exitSlowStart() {
		if(inSlowStart) {
			logger.debug("Congestion control: slow start ends with cwnd "+ cwnd +", RTT "+ (ewmaRttUsec / 1000) +" ms");
		}
		inSlowStart = false;
	}

	/* RFC 3742, Limited Slow Start */
	private long slowStartIncrement() {
		if(cwnd <= params.ssCwndCap) {
			return ((long) params.cwndIncPctSs * sendmeInc + 50) / 100;
		}
		return Math.max(((long) sendmeInc * params.ssCwndCap + cwnd) / (2 * cwnd), 1);
	}

	private boolean cwndBecameFull() {
		return inflight + (long) params.cwndFullGap * sendmeInc >= cwnd;
	}

	private boolean cwndBecameNonfull() {
		return 100 * inflight < (long) params.cwndFullMinPct * cwnd;
	}

	private boolean cwndFullReset() {
		if(params.cwndFullPerCwnd) {
			return nextCwndEvent == sendmesPerCwnd();
		}
		return nextCcEvent == cwndUpdateRate();
	}

	long sendmesPerCwnd() {
		return (cwnd + sendmeInc / 2) / sendmeInc;
	}

	long cwndUpdateRate() {
		if(inSlowStart) {
			return 1;
		}
		final long rate = (long) params.cwndIncRate * sendmeInc;
		return (cwnd + rate / 2) / rate;
	}

	private long ewmaCount() {
		long n;
		if(inSlowStart) {
			n = params.ewmaSs;
		} else {
			n = Math.min(cwndUpdateRate() * params.ewmaCwndPct / 100, params.ewmaMax);
		}
		return Math.max(n, 2);
	}

	static long nCountEwma(long curr, long prev, long n) {
		if(prev == 0) {
			return curr;
		}
		return (2 * curr + (n - 1) * prev) / (n + 1);
	}

	static long percentMaxMix(long a, long b, int pctMax) {
		final long max = Math.max(a, b);
		final long min = Math.min(a, b);
		return pctMax * max / 100 + (100 - pctMax) * min / 100;
	}

	/* congestion_control_update_circuit_estimates: RTT, then BDP */
	private boolean updateEstimates(long nowUsec, boolean hasActiveStreams) {
		final long rtt = updateRtt(nowUsec);
		return updateBdp(nowUsec, rtt, hasActiveStreams);
	}

	/* Returns the RTT, or 0 if it could not be measured */
	private long updateRtt(long nowUsec) {
		final Long sentAt = sendmePendingTimestamps.poll();
		if(sentAt == null) {
			return 0;
		}
		final long rtt = nowUsec - sentAt;
		if(timeDeltaStalledOrJumped(ewmaRttUsec, rtt)) {
			return 0;
		}
		ewmaRttUsec = nCountEwma(rtt, ewmaRttUsec, ewmaCount());
		if(rtt > maxRttUsec) {
			maxRttUsec = rtt;
		}
		if(minRttUsec == 0) {
			minRttUsec = ewmaRttUsec;
		} else if(cwnd == params.cwndMin && !inSlowStart) {
			// Out of a wedge state, if cwnd_min was hit because of an abnormally low RTT
			minRttUsec = percentMaxMix(ewmaRttUsec, minRttUsec, params.rttResetPct);
		} else if(ewmaRttUsec < minRttUsec) {
			minRttUsec = ewmaRttUsec;
		}
		return rtt;
	}

	private boolean shouldUseHeuristics() {
		return (!inSlowStart && ewmaRttUsec != 0) || bdpSendmeRate != 0;
	}

	private boolean timeDeltaStalledOrJumped(long oldDelta, long newDelta) {
		if(newDelta <= 0) {
			clockBroken = true;
			return true;
		}
		if(!shouldUseHeuristics()) {
			return false;
		}
		if(oldDelta > newDelta * DELTA_DISCREPANCY_RATIO_MAX) {
			return clockBroken;
		}
		if(newDelta > oldDelta * DELTA_DISCREPANCY_RATIO_MAX) {
			// A clock jump, or the device was asleep
			return true;
		}
		clockBroken = false;
		return false;
	}

	private boolean updateBdp(long nowUsec, long currRttUsec, boolean hasActiveStreams) {
		if(ewmaRttUsec == 0) {
			// No RTT measured at all yet
			bdpCwndRtt = bdpInflightRtt = bdpSendmeRate = bdpPiecewise = cwnd;
			return false;
		}
		bdpCwndRtt = cwnd * minRttUsec / ewmaRttUsec;

		if(!hasActiveStreams) {
			// Intermittent data: the SENDME rate would underestimate the BDP
			sendmeArrivalTimestamps.clear();
		} else if(currRttUsec != 0 && !clockBroken) {
			sendmeArrivalTimestamps.add(nowUsec);
			if(sendmeArrivalTimestamps.size() >= params.bweSendmeMin) {
				while(sendmeArrivalTimestamps.size() > params.bweSendmeMin && sendmeArrivalTimestamps.size() > ewmaCount()) {
					sendmeArrivalTimestamps.poll();
				}
				final int count = sendmeArrivalTimestamps.size();
				final long delta = nowUsec - sendmeArrivalTimestamps.peek();
				if(delta > 0) {
					final long cells = (long) (count - 1) * sendmeInc;
					final long rateBdp = cells * minRttUsec / delta;
					bdpSendmeRate = nCountEwma(rateBdp, bdpSendmeRate, ewmaCount());
				}
			}
			bdpInflightRtt = inflight * minRttUsec / Math.max(ewmaRttUsec, currRttUsec);
		} else {
			bdpInflightRtt = inflight * minRttUsec / ewmaRttUsec;
		}

		bdpPiecewise = Math.max(bdpSendmeRate, bdpCwndRtt);
		if(bdpPiecewise == 0) {
			bdpPiecewise = bdpCwndRtt;
		}
		return currRttUsec != 0;
	}

	public String toString() {
		return "cwnd="+ cwnd +" inflight="+ inflight +" rtt="+ (minRttUsec / 1000) +"/"+ (ewmaRttUsec / 1000) +"/"+ (maxRttUsec / 1000) +"ms"
				+ (inSlowStart ? " slow-start" : "");
	}
}
