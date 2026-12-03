package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;

import org.junit.Test;

import com.subgraph.orchid.Cell;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.cells.RelayCellFormatV1;

/**
 * Counter Galois Onion on circuits (proposal 359): asked for, with
 * congestion control, of every hop that supports it; relay cells in the V1
 * format; SENDMEs with CGO tags.  Against {@link FakeRelay}, whose relays
 * do the relay side of CGO.
 */
public class CounterGaloisOnionCircuitTest {
	private final static String CGO_RELAY = "Cons=1-2 Desc=1-4 FlowCtrl=1-2 Link=4-5 Padding=2 Relay=1-6";
	private final static int EXIT = 2;

	private static FakeRelay relays(String... protocols) {
		final FakeRelay relay = new FakeRelay(protocols.length);
		for(int i = 0; i < protocols.length; i++) {
			relay.hops.get(i).protocols = protocols[i];
		}
		return relay;
	}

	private static CircuitImpl build(FakeRelay relay, boolean cgo) {
		final CircuitImpl circuit = CircuitExtenderTest.buildingCircuit(relay);
		final CircuitExtender extender = new CircuitExtender(circuit);
		extender.setCongestionControlParameters(CongestionControlParameters.vegasDefaults());
		extender.setCounterGaloisOnion(cgo);
		extender.createFirstHop(relay.router(0));
		for(int i = 1; i < relay.hops.size(); i++) {
			extender.extendTo(relay.router(i));
		}
		circuit.notifyCircuitBuildCompleted();
		return circuit;
	}

	private static CircuitNode node(CircuitImpl circuit, int i) {
		return circuit.getNodeList().get(i);
	}

	@Test(timeout = 20000)
	public void testEveryHopThatSupportsItUsesCgo() throws InterruptedException {
		final FakeRelay relay = relays(CGO_RELAY, CGO_RELAY, CGO_RELAY);
		final CircuitImpl circuit = build(relay, true);
		relay.drain();
		assertNull(relay.getFailure());
		for(int i = 0; i < 3; i++) {
			assertTrue("hop "+ i, relay.hops.get(i).cgo);
			assertTrue("hop "+ i, node(circuit, i).usesCounterGaloisOnion());
			assertTrue(node(circuit, i).usesCongestionControl());
			assertEquals(16, node(circuit, i).sendmeTagLength());
		}
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testAMixedCircuit() throws Exception {
		// A guard without CGO, a middle with it, an exit without
		final String old = "Cons=1-2 Desc=1-2 FlowCtrl=1-2 Link=4-5 Padding=2 Relay=1-4";
		final FakeRelay relay = relays(old, CGO_RELAY, old);
		final CircuitImpl circuit = build(relay, true);
		relay.drain();
		assertNull(relay.getFailure());
		assertFalse(relay.hops.get(0).cgoRequested);
		assertTrue(relay.hops.get(1).cgo);
		assertFalse(relay.hops.get(2).cgoRequested);
		assertFalse(node(circuit, 0).usesCounterGaloisOnion());
		assertTrue(node(circuit, 1).usesCounterGaloisOnion());
		// Cells to the exit pass the middle's CGO layer, and come back through it
		final StreamImpl stream = circuit.createNewStream();
		relay.sendBackward(EXIT, RelayCell.RELAY_DATA, stream.getStreamId(), new byte[] { 7 });
		relay.drain();
		assertEquals(7, stream.getInputStream().read());
		circuit.sendRelayCell(circuit.createRelayCell(RelayCell.RELAY_DROP, 0, node(circuit, 1)));
		relay.drain();
		assertNull(relay.getFailure());
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testOnlyWithRelay5And6() throws InterruptedException {
		// Relay=6 without the subprotocol request (Relay=5): not asked
		final String noRequest = "Cons=1-2 Desc=1-4 FlowCtrl=1-2 Link=4-5 Padding=2 Relay=1-4,6";
		final FakeRelay relay = relays(noRequest, CGO_RELAY, CGO_RELAY);
		build(relay, true);
		relay.drain();
		assertNull(relay.getFailure());
		assertFalse(relay.hops.get(0).cgoRequested);
		assertTrue(relay.hops.get(1).cgo);
	}

	@Test(timeout = 20000)
	public void testTurnedOff() throws InterruptedException {
		final FakeRelay relay = relays(CGO_RELAY, CGO_RELAY, CGO_RELAY);
		final CircuitImpl circuit = build(relay, false);
		relay.drain();
		assertNull(relay.getFailure());
		for(int i = 0; i < 3; i++) {
			assertFalse(relay.hops.get(i).cgoRequested);
			assertFalse(node(circuit, i).usesCounterGaloisOnion());
		}
	}

	@Test(timeout = 20000)
	public void testNotWithoutCongestionControl() throws InterruptedException {
		// CGO, but no congestion control (FlowCtrl=2): neither is asked for
		final String noCc = "Cons=1-2 Desc=1-4 FlowCtrl=1 Link=4-5 Padding=2 Relay=1-6";
		final FakeRelay relay = relays(noCc, noCc, noCc);
		final CircuitImpl circuit = build(relay, true);
		relay.drain();
		assertNull(relay.getFailure());
		assertEquals(CircuitExtender.HANDSHAKE_TYPE_NTOR, relay.hops.get(0).handshakeType);
		assertFalse(node(circuit, 0).usesCounterGaloisOnion());
	}

	@Test(timeout = 20000)
	public void testARelayThatAcceptsCgoButNotCongestionControlFailsTheHop() {
		final FakeRelay relay = relays(CGO_RELAY, CGO_RELAY, CGO_RELAY);
		relay.hops.get(0).ccSendmeInc = 0;
		final CircuitImpl circuit = CircuitExtenderTest.buildingCircuit(relay);
		final CircuitExtender extender = new CircuitExtender(circuit);
		extender.setCongestionControlParameters(CongestionControlParameters.vegasDefaults());
		extender.setCounterGaloisOnion(true);
		try {
			extender.createFirstHop(relay.router(0));
			fail();
		} catch(TorException expected) {
			assertTrue(expected.getMessage(), expected.getMessage().contains("CGO"));
		}
	}

	@Test(timeout = 20000)
	public void testCellsGoOutInTheV1Format() throws Exception {
		final FakeRelay relay = relays(CGO_RELAY, CGO_RELAY, CGO_RELAY);
		final CircuitImpl circuit = build(relay, true);
		final StreamImpl stream = circuit.createNewStream();
		final OutputStream out = stream.getOutputStream();
		final byte[] data = new byte[1000];
		for(int i = 0; i < data.length; i++) {
			data[i] = (byte) i;
		}
		out.write(data);
		out.flush();
		relay.drain();
		assertNull(relay.getFailure());
		// 1000 bytes: two full V1 DATA cells of 488 bytes, and 24
		final FakeRelay.Hop exit = relay.hops.get(EXIT);
		int dataCells = 0;
		final java.io.ByteArrayOutputStream got = new java.io.ByteArrayOutputStream();
		synchronized(exit.received) {
			for(int i = 0; i < exit.received.size(); i++) {
				final RelayCell c = exit.received.get(i);
				if(c.getRelayCommand() != RelayCell.RELAY_DATA) {
					continue;
				}
				final byte[] v1 = exit.receivedV1Bodies.get(i);
				assertEquals(RelayCell.RELAY_DATA, v1[16]);
				final int length = ((v1[17] & 0xFF) << 8) | (v1[18] & 0xFF);
				assertEquals(stream.getStreamId(), ((v1[19] & 0xFF) << 8) | (v1[20] & 0xFF));
				assertTrue(length <= RelayCellFormatV1.maxData(RelayCell.RELAY_DATA));
				got.write(v1, 21, length);
				// Four zero bytes after the data
				for(int k = 0; k < 4 && 21 + length + k < v1.length; k++) {
					assertEquals(0, v1[21 + length + k]);
				}
				dataCells++;
			}
		}
		assertEquals(3, dataCells);
		assertArrayEquals(data, got.toByteArray());
	}

	@Test(timeout = 20000)
	public void testDataBothWaysWithSendmes() throws Exception {
		final FakeRelay relay = relays(CGO_RELAY, CGO_RELAY, CGO_RELAY);
		final CircuitImpl circuit = build(relay, true);
		final StreamImpl stream = circuit.createNewStream();
		// From the exit: more than a SENDME's worth, so that the client acknowledges with CGO tags
		for(int i = 0; i < 100; i++) {
			relay.sendBackward(EXIT, RelayCell.RELAY_DATA, stream.getStreamId(), new byte[] { (byte) i });
		}
		final InputStream in = stream.getInputStream();
		for(int i = 0; i < 100; i++) {
			assertEquals(i, in.read());
		}
		relay.drain();
		assertNull(relay.getFailure());
		final FakeRelay.Hop exit = relay.hops.get(EXIT);
		int sendmes = 0;
		synchronized(exit.received) {
			for(RelayCell c: exit.received) {
				if(c.getRelayCommand() == RelayCell.RELAY_SENDME) {
					c.resetToPayload();
					assertEquals(1, c.getByte());
					final int length = c.getShort();
					assertEquals(16, length);
					final byte[] tag = new byte[length];
					c.getByteArray(tag);
					assertArrayEquals(exit.sentDataTags.get(sendmes), tag);
					sendmes++;
				}
			}
		}
		assertEquals(100 / 31, sendmes);

		// To the exit: the exit's SENDMEs carry the tags the client remembered
		final OutputStream out = stream.getOutputStream();
		for(int i = 0; i < 70; i++) {
			out.write(new byte[RelayCellFormatV1.maxData(RelayCell.RELAY_DATA)]);
			out.flush();
		}
		relay.drain();
		assertNull(relay.getFailure());
		assertEquals(70 / 31, exit.receivedDataTags.size());
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testAWrongSendmeTagClosesTheCircuit() throws InterruptedException {
		final FakeRelay relay = relays(CGO_RELAY, CGO_RELAY, CGO_RELAY);
		relay.hops.get(EXIT).corruptSendmeTag = true;
		final CircuitImpl circuit = build(relay, true);
		for(int i = 0; i < 31; i++) {
			circuit.sendRelayCell(circuit.createRelayCell(RelayCell.RELAY_DATA, 1, circuit.getFinalCircuitNode()));
		}
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testASendmeWithoutTagClosesTheCircuit() throws InterruptedException {
		final FakeRelay relay = relays(CGO_RELAY, CGO_RELAY, CGO_RELAY);
		relay.hops.get(EXIT).answerSendmeVersion = 0;
		final CircuitImpl circuit = build(relay, true);
		for(int i = 0; i < 31; i++) {
			circuit.sendRelayCell(circuit.createRelayCell(RelayCell.RELAY_DATA, 1, circuit.getFinalCircuitNode()));
		}
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testAnUnknownCommandFromACgoHopClosesTheCircuit() throws InterruptedException {
		final FakeRelay relay = relays(CGO_RELAY, CGO_RELAY, CGO_RELAY);
		final CircuitImpl circuit = build(relay, true);
		// Command 99 has no V1 layout: the relay cannot even encode it, so do it by hand
		final FakeRelay.Hop exit = relay.hops.get(EXIT);
		final Cell raw = com.subgraph.orchid.circuits.cells.CellImpl.createCell(circuit.getCircuitId(), Cell.RELAY);
		final byte[] cell = raw.getCellBytes();
		cell[Cell.CELL_HEADER_LEN + 16] = 99;
		exit.cgoIn.relayOriginate(Cell.RELAY, cell, Cell.CELL_HEADER_LEN);
		for(int i = EXIT - 1; i >= 0; i--) {
			relay.hops.get(i).cgoIn.relayEncryptInbound(Cell.RELAY, cell, Cell.CELL_HEADER_LEN);
		}
		raw.resetToPayload();
		circuit.deliverRelayCell(raw);
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test
	public void testTheV1Conversions() {
		for(int command: new int[] { RelayCell.RELAY_DATA, RelayCell.RELAY_EXTEND2, RelayCell.RELAY_SENDME,
				RelayCell.RELAY_COMMAND_PADDING_NEGOTIATE, RelayCell.RELAY_COMMAND_XON }) {
			final boolean stream = command == RelayCell.RELAY_DATA || command == RelayCell.RELAY_COMMAND_XON;
			final com.subgraph.orchid.circuits.cells.RelayCellImpl cell =
					new com.subgraph.orchid.circuits.cells.RelayCellImpl(null, 5, stream ? 77 : 0, command);
			final byte[] data = new byte[RelayCellFormatV1.maxData(command)];
			Arrays.fill(data, (byte) 0x5A);
			cell.putByteArray(data);
			cell.setLength();
			final byte[] before = Arrays.copyOf(cell.getCellBytes(), Cell.CELL_LEN);
			RelayCellFormatV1.fromV0(cell.getCellBytes());
			RelayCellFormatV1.toV0(cell.getCellBytes());
			assertArrayEquals(before, cell.getCellBytes());
		}
	}

	@Test
	public void testTooMuchDataForV1IsRefused() {
		final com.subgraph.orchid.circuits.cells.RelayCellImpl cell =
				new com.subgraph.orchid.circuits.cells.RelayCellImpl(null, 5, 1, RelayCell.RELAY_DATA);
		cell.putByteArray(new byte[RelayCellFormatV1.maxData(RelayCell.RELAY_DATA) + 1]);
		cell.setLength();
		try {
			RelayCellFormatV1.fromV0(cell.getCellBytes());
			fail();
		} catch(TorException expected) {
		}
	}
}
