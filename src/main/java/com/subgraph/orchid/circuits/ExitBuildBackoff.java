package com.subgraph.orchid.circuits;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

/*
 * When to build the next circuit to an exit that a stream asks for
 * (StreamOptions), after builds that failed.  Another exit is no choice
 * there, so that an exit that is gone would have circuit after circuit built
 * towards it, each as soon as the last had failed, until the deadline of the
 * stream: that is load for the guard and the middle relays, and tor's relays
 * defend themselves against a client that does it.
 *
 * The first two failures cost no time, as they are often a middle relay's.
 * Then the wait is 1 second, and twice as long each time, up to 10 seconds.
 */
class ExitBuildBackoff {
	private static final int FREE_FAILURES = 2;
	private static final long FIRST_WAIT_MILLIS = 1000;
	static final long MAX_WAIT_MILLIS = 10 * 1000;
	/* Failures older than this say nothing about now */
	static final long FORGET_MILLIS = 60 * 1000;

	private static class Failures {
		private int count;
		private long last;
	}

	private final Map<ExitConstraint, Failures> failures = new HashMap<ExitConstraint, Failures>();

	/* In milliseconds, from any start */
	long now() {
		return System.nanoTime() / 1000000;
	}

	synchronized boolean mayBuild(ExitConstraint constraint) {
		forgetOld();
		final Failures f = failures.get(constraint);
		return f == null || now() - f.last >= waitAfter(f.count);
	}

	synchronized void noteFailure(ExitConstraint constraint) {
		forgetOld();
		Failures f = failures.get(constraint);
		if(f == null) {
			f = new Failures();
			failures.put(constraint, f);
		}
		f.count++;
		f.last = now();
	}

	synchronized void noteSuccess(ExitConstraint constraint) {
		failures.remove(constraint);
	}

	private static long waitAfter(int count) {
		if(count <= FREE_FAILURES) {
			return 0;
		}
		final int doublings = Math.min(count - FREE_FAILURES - 1, 10);
		return Math.min(FIRST_WAIT_MILLIS << doublings, MAX_WAIT_MILLIS);
	}

	private void forgetOld() {
		final Iterator<Failures> it = failures.values().iterator();
		while(it.hasNext()) {
			if(now() - it.next().last >= FORGET_MILLIS) {
				it.remove();
			}
		}
	}
}
