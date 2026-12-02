package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;

import org.junit.Test;

import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.config.TorConfigImpl;

public class ReceiveBudgetTest {

	private static StreamImpl stream(FakeRelay relay) {
		return CongestionControlTest.buildExitCircuit(relay).createNewStream();
	}

	@Test
	public void testTotalsFollowTheStreams() {
		final FakeRelay relay = new FakeRelay(3);
		final ReceiveBudget budget = new ReceiveBudget(new TorConfigImpl());
		final StreamImpl a = stream(relay);
		final StreamImpl b = stream(relay);
		budget.update(a, 1000);
		budget.update(b, 500);
		assertEquals(1500, budget.getTotal());
		budget.update(a, 200);
		assertEquals(700, budget.getTotal());
		budget.update(b, 0);
		assertEquals(200, budget.getTotal());
		budget.update(b, 0);
		assertEquals(200, budget.getTotal());
		assertNull(budget.takeLargestIfOver());
	}

	@Test
	public void testTheLargestGoesWhenOverTheLimit() {
		final FakeRelay relay = new FakeRelay(3);
		final TorConfig config = new TorConfigImpl();
		config.setMaxUnreadBytes(10000);
		final ReceiveBudget budget = new ReceiveBudget(config);
		final StreamImpl a = stream(relay);
		final StreamImpl b = stream(relay);
		budget.update(a, 4000);
		budget.update(b, 6000);
		assertNull(budget.takeLargestIfOver());
		budget.update(a, 4001);
		assertSame(b, budget.takeLargestIfOver());
		assertEquals(4001, budget.getTotal());
		assertNull(budget.takeLargestIfOver());
	}

	@Test
	public void testAClosedStreamIsNeverTheOneToGo() {
		// A count written back after the stream closed (a cell that arrived
		// as it closed) must not make its circuit, which may carry other
		// streams, the one closed for memory.
		final FakeRelay relay = new FakeRelay(3);
		final TorConfig config = new TorConfigImpl();
		config.setMaxUnreadBytes(10000);
		final ReceiveBudget budget = new ReceiveBudget(config);
		final StreamImpl a = stream(relay);
		final StreamImpl b = stream(relay);
		budget.update(b, 3000);
		a.close();
		budget.update(a, 9000);
		assertNull(budget.takeLargestIfOver());
		assertEquals(3000, budget.getTotal());
	}

	@Test(timeout = 60000)
	public void testStreamsClosedWhileDataArrivesLeaveNothingBehind() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CongestionControlTest.buildExitCircuit(relay);
		final ReceiveBudget budget = new ReceiveBudget(new TorConfigImpl());
		circuit.setReceiveBudgetForTests(budget);
		final int payload = com.subgraph.orchid.Cell.CELL_LEN - com.subgraph.orchid.RelayCell.HEADER_SIZE;
		for(int round = 0; round < 200; round++) {
			final StreamImpl s = circuit.createNewStream();
			for(int i = 0; i < 4; i++) {
				relay.sendBackward(2, com.subgraph.orchid.RelayCell.RELAY_DATA, s.getStreamId(), new byte[payload]);
			}
			if((round & 1) == 0) {
				Thread.yield();
			}
			s.close();
		}
		relay.drain();
		assertNull(circuit.getDestroyReason());
		assertEquals(0, budget.getTotal());
	}

	@Test(expected = IllegalArgumentException.class)
	public void testTheLimitIsPositive() {
		new TorConfigImpl().setMaxUnreadBytes(0);
	}
}
