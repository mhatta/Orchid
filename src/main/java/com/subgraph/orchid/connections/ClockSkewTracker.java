package com.subgraph.orchid.connections;

import java.util.Arrays;
import java.util.OptionalLong;

import com.subgraph.orchid.logging.Logger;

/*
 * How far the local clock seems to be from the relays', from the time
 * relays put in NETINFO (tor's apparent_skew, channeltls.c).  One relay may
 * have a wrong clock, or lie, so the median of the last few is reported.
 * No relay names or addresses are kept or logged.
 */
final class ClockSkewTracker {
	private static final Logger logger = Logger.getInstance(ClockSkewTracker.class);

	/* tor's NETINFO_NOTICE_SKEW: an hour, which also breaks obfs4. */
	static final long WARN_SECONDS = 3600;
	static final int SAMPLES = 5;
	static final long WARN_INTERVAL_MILLIS = 60L * 60 * 1000;

	private final long[] samples = new long[SAMPLES];
	private int count;
	private int next;
	private long lastWarning = Long.MIN_VALUE;

	/*
	 * remoteTimestamp is the relay's time in seconds; 0 means it sent none
	 * (as clients do).  localMillis is our time when the cell came.
	 */
	void record(long remoteTimestamp, long localMillis) {
		if(remoteTimestamp == 0) {
			return;
		}
		final long skew = Math.floorDiv(localMillis, 1000L) - remoteTimestamp;
		final OptionalLong median;
		synchronized(this) {
			samples[next] = skew;
			next = (next + 1) % SAMPLES;
			if(count < SAMPLES) {
				count++;
			}
			median = median();
			if(!median.isPresent() || Math.abs(median.getAsLong()) <= WARN_SECONDS) {
				return;
			}
			if(lastWarning != Long.MIN_VALUE && localMillis - lastWarning < WARN_INTERVAL_MILLIS) {
				return;
			}
			lastWarning = localMillis;
		}
		final long s = median.getAsLong();
		logger.warn("Our clock seems to be "+ describe(Math.abs(s)) + (s > 0 ? " ahead of" : " behind")
				+" the relays'. Tor may not work, and obfs4 bridges will not: please set the clock right.");
	}

	/* Needs two relays that agree before anything is reported. */
	synchronized OptionalLong getSkew() {
		return median();
	}

	private OptionalLong median() {
		if(count < 2) {
			return OptionalLong.empty();
		}
		final long[] sorted = Arrays.copyOf(samples, count);
		Arrays.sort(sorted);
		// With an even count, the one nearer to zero of the two in the middle
		final long a = sorted[(count - 1) / 2];
		final long b = sorted[count / 2];
		return OptionalLong.of(Math.abs(a) <= Math.abs(b) ? a : b);
	}

	static String describe(long seconds) {
		if(seconds >= 2 * 86400) {
			return (seconds / 86400) +" days";
		} else if(seconds >= 2 * 3600) {
			return (seconds / 3600) +" hours";
		} else {
			return (seconds / 60) +" minutes";
		}
	}
}
