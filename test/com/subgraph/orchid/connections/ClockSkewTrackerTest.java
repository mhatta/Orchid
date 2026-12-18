package com.subgraph.orchid.connections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;


import org.junit.Test;

public class ClockSkewTrackerTest {
	private static final long NOW = 1_800_000_000_000L;
	private static final long NOW_S = NOW / 1000;

	@Test
	public void testNothingUntilTwoRelaysSaid() {
		final ClockSkewTracker t = new ClockSkewTracker();
		assertFalse(t.getSkew().isPresent());
		t.record(NOW_S - 10, NOW);
		assertFalse(t.getSkew().isPresent());
		t.record(NOW_S - 12, NOW);
		assertEquals(10, t.getSkew().getAsLong());
	}

	@Test
	public void testZeroIsNoTime() {
		final ClockSkewTracker t = new ClockSkewTracker();
		t.record(0, NOW);
		t.record(0, NOW);
		assertFalse(t.getSkew().isPresent());
	}

	@Test
	public void testSignAndMedian() {
		final ClockSkewTracker t = new ClockSkewTracker();
		// Our clock two hours behind; one relay far off
		t.record(NOW_S + 7200, NOW);
		t.record(NOW_S + 7300, NOW);
		t.record(NOW_S - 999_999, NOW);
		assertEquals(-7200, t.getSkew().getAsLong());
	}

	@Test
	public void testOnlyTheLastFewCount() {
		final ClockSkewTracker t = new ClockSkewTracker();
		for(int i = 0; i < 10; i++) {
			t.record(NOW_S - 86400, NOW);
		}
		for(int i = 0; i < ClockSkewTracker.SAMPLES; i++) {
			t.record(NOW_S - 3, NOW);
		}
		assertEquals(3, t.getSkew().getAsLong());
	}

	@Test
	public void testDescribe() {
		assertEquals("70 minutes", ClockSkewTracker.describe(4200));
		assertEquals("3 hours", ClockSkewTracker.describe(3 * 3600 + 5));
		assertEquals("2 days", ClockSkewTracker.describe(2 * 86400 + 5));
	}
}
