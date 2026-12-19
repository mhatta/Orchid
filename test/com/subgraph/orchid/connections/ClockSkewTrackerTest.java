package com.subgraph.orchid.connections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

import org.junit.Test;

public class ClockSkewTrackerTest {
	private static final long NOW = 1_800_000_000_000L;
	private static final long NOW_S = NOW / 1000;

	@Test
	public void testNothingUntilThreeRelaysSaid() {
		final ClockSkewTracker t = new ClockSkewTracker();
		assertFalse(t.getSkew().isPresent());
		t.record("a", NOW_S - 10, NOW);
		t.record("b", NOW_S - 12, NOW);
		assertFalse(t.getSkew().isPresent());
		t.record("c", NOW_S - 11, NOW);
		assertEquals(11, t.getSkew().getAsLong());
	}

	@Test
	public void testOneRelayCannotSetItAlone() {
		final ClockSkewTracker t = new ClockSkewTracker();
		// The only bridge, connected to again and again
		for(int i = 0; i < 20; i++) {
			t.record("bridge", NOW_S + 86400, NOW);
		}
		assertFalse(t.getSkew().isPresent());
		t.record("x", NOW_S - 2, NOW);
		t.record("y", NOW_S - 3, NOW);
		assertEquals(2, t.getSkew().getAsLong());
	}

	@Test
	public void testZeroAndNullAreNothing() {
		final ClockSkewTracker t = new ClockSkewTracker();
		t.record("a", 0, NOW);
		t.record("b", 0, NOW);
		t.record(null, NOW_S, NOW);
		t.record("c", 0, NOW);
		assertFalse(t.getSkew().isPresent());
	}

	@Test
	public void testSignAndMedian() {
		final ClockSkewTracker t = new ClockSkewTracker();
		// Our clock two hours behind; one relay far off
		t.record("a", NOW_S + 7200, NOW);
		t.record("b", NOW_S + 7300, NOW);
		t.record("c", NOW_S - 999_999, NOW);
		assertEquals(-7200, t.getSkew().getAsLong());
	}

	@Test
	public void testOnlyTheLastFewRelaysCount() {
		final ClockSkewTracker t = new ClockSkewTracker();
		for(int i = 0; i < 10; i++) {
			t.record("old"+ i, NOW_S - 86400, NOW);
		}
		for(int i = 0; i < ClockSkewTracker.SAMPLES; i++) {
			t.record("new"+ i, NOW_S - 3, NOW);
		}
		assertEquals(3, t.getSkew().getAsLong());
	}

	@Test
	public void testARelayCountsWithItsLastValue() {
		final ClockSkewTracker t = new ClockSkewTracker();
		t.record("a", NOW_S - 9000, NOW);
		t.record("b", NOW_S - 1, NOW);
		t.record("c", NOW_S - 1, NOW);
		t.record("a", NOW_S - 1, NOW);
		assertEquals(1, t.getSkew().getAsLong());
	}

	@Test
	public void testDescribe() {
		assertEquals("70 minutes", ClockSkewTracker.describe(4200));
		assertEquals("3 hours", ClockSkewTracker.describe(3 * 3600 + 5));
		assertEquals("2 days", ClockSkewTracker.describe(2 * 86400 + 5));
	}
}
