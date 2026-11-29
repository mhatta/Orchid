package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.ArrayDeque;

import org.junit.Test;

/**
 * TOR_VEGAS (proposal 324) on a simulated path: the client keeps its
 * window full and each SENDME comes back one RTT after the cell it
 * acknowledges.  A constant RTT means no queue, so cwnd grows; an RTT that
 * grows means a queue, so slow start ends and cwnd comes down.
 */
public class VegasTest {
	private final static int INC = 31;
	private final CongestionControlParameters params = CongestionControlParameters.vegasDefaults();

	/* A path with a given RTT, and the client's clock */
	private static class Path {
		final CongestionControl cc;
		final ArrayDeque<Long> acknowledgedAt = new ArrayDeque<Long>();
		long now = 1000000;
		long rttUsec;

		Path(CongestionControl cc, long rttUsec) {
			this.cc = cc;
			this.rttUsec = rttUsec;
		}

		/* Send until the window is full; then take the next SENDME */
		void step() {
			while(cc.packageWindow() > 0) {
				final boolean acknowledged = cc.nextCellIsAcknowledged();
				cc.noteCellSent(now);
				if(acknowledged) {
					acknowledgedAt.add(now + rttUsec);
				}
			}
			final long at = acknowledgedAt.poll();
			now = Math.max(now, at);
			cc.processSendme(now, true);
		}
	}

	@Test
	public void testInitialWindow() {
		final CongestionControl cc = new CongestionControl(params, INC);
		assertEquals(4 * INC, cc.cwnd);
		assertEquals(4 * INC, cc.packageWindow());
		assertTrue(cc.inSlowStart);
		// The 31st, 62nd... cells are acknowledged, counted from the first
		int acknowledged = 0;
		for(int i = 1; i <= 4 * INC; i++) {
			if(cc.nextCellIsAcknowledged()) {
				assertEquals("cell "+ i, 0, i % INC);
				acknowledged++;
			}
			cc.noteCellSent(i);
		}
		assertEquals(4, acknowledged);
		assertEquals(0, cc.packageWindow());
		assertTrue(cc.isSendmeExpected());
	}

	@Test
	public void testSlowStartGrowsWithoutQueue() {
		final Path path = new Path(new CongestionControl(params, INC), 100000);
		long previous = path.cc.cwnd;
		for(int i = 0; i < 6; i++) {
			path.step();
			assertTrue("cwnd grows: "+ path.cc, path.cc.cwnd >= previous);
			previous = path.cc.cwnd;
		}
		assertTrue(path.cc.toString(), path.cc.cwnd > 4 * INC);
		assertTrue(path.cc.inSlowStart);
		assertEquals(100000, path.cc.minRttUsec);
	}

	@Test
	public void testQueueEndsSlowStart() {
		final Path path = new Path(new CongestionControl(params, INC), 100000);
		for(int i = 0; i < 30 && path.cc.inSlowStart; i++) {
			path.step();
		}
		assertTrue(path.cc.inSlowStart);
		final long before = path.cc.cwnd;
		// The RTT triples: the window is mostly queue
		path.rttUsec = 300000;
		for(int i = 0; i < 200 && path.cc.inSlowStart; i++) {
			path.step();
		}
		assertFalse("slow start ended: "+ path.cc, path.cc.inSlowStart);
		assertTrue(path.cc.toString(), path.cc.cwnd < before + 6 * 62);
		assertTrue(path.cc.cwnd >= params.cwndMin);
	}

	@Test
	public void testSteadyStateShrinksWithQueueAndNeverBelowMinimum() {
		final Path path = new Path(new CongestionControl(params, INC), 100000);
		for(int i = 0; i < 30; i++) {
			path.step();
		}
		path.rttUsec = 1000000;
		for(int i = 0; i < 500; i++) {
			path.step();
		}
		assertFalse(path.cc.inSlowStart);
		assertTrue(path.cc.toString(), path.cc.cwnd >= params.cwndMin);
		assertTrue(path.cc.toString(), path.cc.cwnd <= params.ssCwndMax);
		assertTrue(path.cc.inflight >= 0);
	}

	@Test
	public void testSlowStartStopsAtSsMax() {
		final Path path = new Path(new CongestionControl(params, INC), 100000);
		for(int i = 0; i < 2000 && path.cc.inSlowStart; i++) {
			path.step();
		}
		assertFalse(path.cc.inSlowStart);
		assertTrue(path.cc.toString(), path.cc.cwnd <= params.ssCwndMax);
	}

	@Test
	public void testSendmeTakesCellsOutOfFlight() {
		final CongestionControl cc = new CongestionControl(params, INC);
		for(int i = 0; i < 4 * INC; i++) {
			cc.noteCellSent(1000);
		}
		assertEquals(4 * INC, cc.inflight);
		cc.processSendme(101000, true);
		assertEquals(3 * INC, cc.inflight);
		assertTrue(cc.packageWindow() >= INC);
	}

	@Test
	public void testStalledClockIsNotAnRtt() {
		final CongestionControl cc = new CongestionControl(params, INC);
		for(int i = 0; i < 4 * INC; i++) {
			cc.noteCellSent(5000);
		}
		cc.processSendme(5000, true);
		assertEquals(0, cc.ewmaRttUsec);
		assertEquals(3 * INC, cc.inflight);
	}

	@Test
	public void testEwma() {
		assertEquals(10, CongestionControl.nCountEwma(10, 0, 5));
		assertEquals((2 * 30 + 4 * 10) / 6, CongestionControl.nCountEwma(30, 10, 5));
		assertEquals(150, CongestionControl.percentMaxMix(100, 200, 50));
		assertEquals(200, CongestionControl.percentMaxMix(100, 200, 100));
	}
}
