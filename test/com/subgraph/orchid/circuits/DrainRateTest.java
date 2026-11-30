package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** The XON advice, as Tor's flow_control_decide_xon() gives it. */
public class DrainRateTest {
	private final CongestionControlParameters params = CongestionControlParameters.vegasDefaults();
	private long now = 1000000;
	private final DrainRate.Clock clock = new DrainRate.Clock() {
		public long nowMicros() {
			return now;
		}
	};

	@Test
	public void testRateComputedOverXonRateBytes() {
		final DrainRate d = new DrainRate(params, clock);
		final int chunk = 100 * 498;
		// Data is waiting: buffering starts
		assertEquals(-1, d.decideXon(0, 2 * chunk, false));
		// 6 chunks (598 cells, more than cc_xon_rate) read over 300 ms
		for(int i = 0; i < 6; i++) {
			now += 50000;
			assertEquals(-1, d.decideXon(chunk, chunk, false));
		}
		// 298800 bytes in 300 ms: 996 KB/s
		assertEquals(996, d.getEwmaDrainRate());
	}

	@Test
	public void testXonAfterXoffCarriesTheRate() {
		final DrainRate d = new DrainRate(params, clock);
		final int chunk = 100 * 498;
		d.decideXon(0, 6 * chunk, true);
		d.xoffSent();
		for(int i = 0; i < 5; i++) {
			now += 100000;
			assertEquals(-1, d.decideXon(chunk, (5 - i) * chunk, true));
		}
		now += 100000;
		final long rate = d.decideXon(chunk, 0, true);
		assertTrue("rate "+ rate, rate > 0);
	}

	@Test
	public void testAdvisoryXonWhenTheRateChanges() {
		final DrainRate d = new DrainRate(params, clock);
		final int chunk = 100 * 498;
		d.decideXon(0, chunk, true);
		for(int i = 0; i < 6; i++) {
			now += 50000;
			d.decideXon(chunk, chunk, true);
		}
		now += 50000;
		assertTrue(d.decideXon(chunk, 0, true) > 0);	// XON after XOFF
		// Reading 4 times slower: an advisory XON without XOFF
		long sent = -1;
		d.decideXon(0, chunk, false);
		for(int i = 0; i < 12 && sent < 0; i++) {
			now += 200000;
			sent = d.decideXon(chunk, chunk, false);
		}
		assertTrue("no advisory XON", sent > 0);
		assertTrue(sent < 996);
	}

	@Test
	public void testEwma() {
		assertEquals(100, DrainRate.nCountEwma(100, 0, 2));
		assertEquals((2 * 100 + 300) / 3, DrainRate.nCountEwma(100, 300, 2));
	}
}
