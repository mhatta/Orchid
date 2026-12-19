package com.subgraph.orchid.connections;

import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.OptionalLong;

import com.subgraph.orchid.logging.Logger;

/*
 * How far the local clock seems to be from the relays', from the time
 * relays put in NETINFO (tor's apparent_skew, channeltls.c).  A relay may
 * have a wrong clock, or lie, so only the last value of each relay is kept,
 * for the last few different relays, and their median is reported once
 * there are enough of them: a single relay, such as the only bridge, cannot
 * set it by being connected to again and again.  No relay names or
 * addresses are logged.
 */
final class ClockSkewTracker {
	private static final Logger logger = Logger.getInstance(ClockSkewTracker.class);

	/* tor's NETINFO_NOTICE_SKEW: an hour, which also breaks obfs4. */
	static final long WARN_SECONDS = 3600;
	/* The last relays kept, and how many must have said it. */
	static final int SAMPLES = 5;
	static final int MINIMUM_RELAYS = 3;
	static final long WARN_INTERVAL_MILLIS = 60L * 60 * 1000;

	/* Relay (its identity) to its last skew, oldest first. */
	private final LinkedHashMap<Object, Long> samples = new LinkedHashMap<Object, Long>();
	private long lastWarning = Long.MIN_VALUE;

	/*
	 * relay identifies the relay; remoteTimestamp is its time in seconds,
	 * 0 meaning it sent none (as clients do); localMillis is our time when
	 * the cell came.
	 */
	void record(Object relay, long remoteTimestamp, long localMillis) {
		if(relay == null || remoteTimestamp == 0) {
			return;
		}
		final long skew = Math.floorDiv(localMillis, 1000L) - remoteTimestamp;
		final OptionalLong median;
		synchronized(this) {
			samples.remove(relay);
			samples.put(relay, skew);
			final Iterator<Map.Entry<Object, Long>> it = samples.entrySet().iterator();
			while(samples.size() > SAMPLES) {
				it.next();
				it.remove();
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
		logger.warn("Relays report a time "+ describe(Math.abs(s)) + (s > 0 ? " behind" : " ahead of")
				+" our clock. If the clock is wrong, Tor and obfs4 bridges will not work: check it against a trusted source.");
	}

	synchronized OptionalLong getSkew() {
		return median();
	}

	private OptionalLong median() {
		final int count = samples.size();
		if(count < MINIMUM_RELAYS) {
			return OptionalLong.empty();
		}
		final long[] sorted = new long[count];
		int i = 0;
		for(Long v: samples.values()) {
			sorted[i++] = v;
		}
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
