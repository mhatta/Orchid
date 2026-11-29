package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

import com.subgraph.orchid.Cell;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.cells.CellImpl;
import com.subgraph.orchid.circuits.cells.RelayCellImpl;

/**
 * RELAY_EARLY (tor-spec, "Handling RELAY_EARLY cells"): relays accept
 * EXTEND2 only in RELAY_EARLY cells and close a circuit on which more than
 * eight arrive.  Orchid sends them as Tor does: EXTEND2, and the first
 * cells for any hop beyond the first, while some of the eight are left.
 */
public class RelayEarlyTest {
	private final static int STREAM_ID = 1;

	private static List<Integer> linkCommands(FakeRelay relay, int hop) {
		synchronized(relay.hops.get(hop).receivedLinkCommands) {
			return new ArrayList<Integer>(relay.hops.get(hop).receivedLinkCommands);
		}
	}

	private static List<Integer> relayCommands(FakeRelay relay, int hop) {
		final List<Integer> result = new ArrayList<Integer>();
		synchronized(relay.hops.get(hop).received) {
			for(RelayCell c: relay.hops.get(hop).received) {
				result.add(c.getRelayCommand());
			}
		}
		return result;
	}

	private static void sendDrop(CircuitImpl circuit, CircuitNode node, int count) {
		for(int i = 0; i < count; i++) {
			circuit.sendRelayCell(circuit.createRelayCell(RelayCell.RELAY_DROP, 0, node));
		}
	}

	@Test(timeout = 20000)
	public void testExtend2IsSentAsRelayEarly() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(4);
		CircuitExtenderTest.buildCircuit(relay);
		relay.drain();
		assertNull(relay.getFailure());
		for(int hop = 0; hop < 3; hop++) {
			assertEquals("hop "+ hop, RelayCell.RELAY_EXTEND2, (int) relayCommands(relay, hop).get(0));
			assertEquals("hop "+ hop, Cell.RELAY_EARLY, (int) linkCommands(relay, hop).get(0));
		}
	}

	@Test(timeout = 20000)
	public void testFirstCellsBeyondTheFirstHopAreRelayEarly() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		// Two EXTEND2 used two of the eight
		assertEquals(6, circuit.getCircuitIO().getRemainingRelayEarlyCells());
		sendDrop(circuit, circuit.getFinalCircuitNode(), 10);
		relay.drain();
		assertNull(relay.getFailure());
		final List<Integer> commands = linkCommands(relay, 2);
		assertEquals(10, commands.size());
		for(int i = 0; i < 10; i++) {
			assertEquals("cell "+ i, (i < 6) ? Cell.RELAY_EARLY : Cell.RELAY, (int) commands.get(i));
		}
		assertEquals(0, circuit.getCircuitIO().getRemainingRelayEarlyCells());
	}

	@Test(timeout = 20000)
	public void testCellsToTheFirstHopAreRelay() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		sendDrop(circuit, circuit.getNodeList().get(0), 3);
		relay.drain();
		assertNull(relay.getFailure());
		final List<Integer> commands = linkCommands(relay, 0);
		// EXTEND2, then the three DROP cells
		assertEquals(4, commands.size());
		for(int i = 1; i < 4; i++) {
			assertEquals(Cell.RELAY, (int) commands.get(i));
		}
		// They do not use up any RELAY_EARLY cell
		assertEquals(6, circuit.getCircuitIO().getRemainingRelayEarlyCells());
	}

	@Test(timeout = 20000)
	public void testOneHopCircuitSendsNoRelayEarly() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(1);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		final RelayCell begin = new RelayCellImpl(circuit.getFinalCircuitNode(), circuit.getCircuitId(), stream.getStreamId(), RelayCell.RELAY_BEGIN_DIR);
		circuit.sendRelayCellToFinalNode(begin);
		relay.drain();
		assertNull(relay.getFailure());
		assertEquals(1, linkCommands(relay, 0).size());
		assertEquals(Cell.RELAY, (int) linkCommands(relay, 0).get(0));
		assertEquals(CircuitIO.MAX_RELAY_EARLY_CELLS, circuit.getCircuitIO().getRemainingRelayEarlyCells());
	}

	@Test(timeout = 20000)
	public void testNoExtendWithoutRelayEarly() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildingCircuit(relay);
		final CircuitExtender extender = new CircuitExtender(circuit);
		extender.createFirstHop(relay.router(0));
		// EXTEND2 to the second hop, then seven cells to it: none left
		extender.extendTo(relay.router(1));
		sendDrop(circuit, circuit.getFinalCircuitNode(), 7);
		assertEquals(0, circuit.getCircuitIO().getRemainingRelayEarlyCells());
		try {
			extender.extendTo(relay.router(2));
			fail("EXTEND2 without RELAY_EARLY");
		} catch(TorException expected) {
			assertTrue(expected.getMessage(), expected.getMessage().contains("RELAY_EARLY"));
		}
		relay.drain();
		// Nothing was sent for it: the second hop got only the DROP cells
		assertEquals(7, relay.hops.get(1).received.size());
	}

	@Test(timeout = 20000)
	public void testInboundRelayEarlyClosesCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final Cell cell = CellImpl.createCell(circuit.getCircuitId(), Cell.RELAY_EARLY);
		circuit.deliverRelayCell(cell);
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
		assertTrue(circuit.getDestroyReason(), circuit.getDestroyReason().contains("RELAY_EARLY"));
		assertTrue(relay.controlCommands.contains(Cell.DESTROY));
	}

	@Test
	public void testSetRelayEarlyChangesTheWireCommand() {
		final RelayCellImpl cell = new RelayCellImpl(null, 0x80000001, STREAM_ID, RelayCell.RELAY_DATA);
		assertEquals(Cell.RELAY, cell.getCommand());
		cell.setRelayEarly(true);
		assertEquals(Cell.RELAY_EARLY, cell.getCommand());
		assertEquals(Cell.RELAY_EARLY, cell.getCellBytes()[Cell.CIRCID_LEN] & 0xFF);
		cell.setRelayEarly(false);
		assertEquals(Cell.RELAY, cell.getCellBytes()[Cell.CIRCID_LEN] & 0xFF);
	}
}
