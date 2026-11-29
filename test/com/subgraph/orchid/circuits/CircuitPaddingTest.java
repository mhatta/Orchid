package com.subgraph.orchid.circuits;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

import com.subgraph.orchid.ConnectionCache;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.directory.downloader.DirectoryDownloaderImpl;

/**
 * The client side of Tor's onion service circuit padding machines
 * (proposal 302), against {@link FakeRelay}: PADDING_NEGOTIATE to the
 * second hop, and DROP and PADDING_NEGOTIATED accepted from it only as
 * the machines allow.
 */
public class CircuitPaddingTest {
	private final static int MIDDLE = 1;
	private final static int EXIT = 2;

	private static CircuitImpl buildCircuit(FakeRelay relay, boolean paddingEnabled) {
		final TorConfig config = new TorConfigImpl();
		config.setCircuitPadding(paddingEnabled);
		final Directory directory = createNiceMock(Directory.class);
		final ConnectionCache connectionCache = createNiceMock(ConnectionCache.class);
		replay(directory, connectionCache);
		final CircuitManagerImpl circuitManager = new CircuitManagerImpl(config,
				new DirectoryDownloaderImpl(config, null), directory, connectionCache, null);
		final CircuitImpl circuit = (CircuitImpl) CircuitImpl.createDirectoryCircuit(circuitManager);
		circuit.notifyCircuitBuildStart();
		circuit.bindToConnection(relay);
		final CircuitExtender extender = new CircuitExtender(circuit);
		extender.createFirstHop(relay.router(0));
		for(int i = 1; i < relay.hops.size(); i++) {
			extender.extendTo(relay.router(i));
		}
		circuit.notifyCircuitBuildCompleted();
		return circuit;
	}

	private static List<RelayCell> received(FakeRelay relay, int hop, int command) {
		final List<RelayCell> result = new ArrayList<RelayCell>();
		synchronized(relay.hops.get(hop).received) {
			for(RelayCell c: relay.hops.get(hop).received) {
				if(c.getRelayCommand() == command) {
					result.add(c);
				}
			}
		}
		return result;
	}

	private static byte[] negotiated(int command, int response, int machine, int ctr) {
		final ByteBuffer bb = ByteBuffer.allocate(8);
		bb.put((byte) 0);
		bb.put((byte) command);
		bb.put((byte) response);
		bb.put((byte) machine);
		bb.putInt(ctr);
		return bb.array();
	}

	private static byte[] payload(RelayCell cell) {
		final byte[] b = new byte[cell.cellBytesRemaining()];
		cell.getByteArray(b);
		return b;
	}

	/* Introduction circuits */

	@Test(timeout = 20000)
	public void testIntroductionMachine() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildCircuit(relay, true);
		assertTrue(CircuitPadding.startIntroductionPadding(circuit));
		relay.drain();
		final List<RelayCell> negotiate = received(relay, MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATE);
		assertEquals(1, negotiate.size());
		// version 0, START, machine 0 (client_ip_circ), no echo, counter 1
		assertArrayEquals(new byte[] { 0, 2, 0, 0, 0, 0, 0, 1 }, payload(negotiate.get(0)));
		// The client sends no padding on introduction circuits
		assertEquals(0, received(relay, MIDDLE, RelayCell.RELAY_DROP).size());

		relay.sendBackward(MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED, 0, negotiated(2, 1, 0, 1));
		for(int i = 0; i < 9; i++) {
			relay.sendBackward(MIDDLE, RelayCell.RELAY_DROP, 0, new byte[0]);
		}
		relay.sendBackward(MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED, 0, negotiated(1, 1, 0, 1));
		relay.drain();
		assertNull(circuit.getDestroyReason());
		assertTrue(circuit.getPadding().isNegotiated());
		assertFalse(circuit.getPadding().isActive());
	}

	@Test(timeout = 20000)
	public void testMoreDropCellsThanTheMachineSendsCloseTheCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildCircuit(relay, true);
		CircuitPadding.startIntroductionPadding(circuit);
		relay.sendBackward(MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED, 0, negotiated(2, 1, 0, 1));
		for(int i = 0; i < CircuitPadding.INTRO_MACHINE_MAXIMUM_PADDING; i++) {
			relay.sendBackward(MIDDLE, RelayCell.RELAY_DROP, 0, new byte[0]);
		}
		assertNull(circuit.getDestroyReason());
		relay.sendBackward(MIDDLE, RelayCell.RELAY_DROP, 0, new byte[0]);
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testDropCellsAfterStopCloseTheCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildCircuit(relay, true);
		CircuitPadding.startIntroductionPadding(circuit);
		relay.sendBackward(MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED, 0, negotiated(2, 1, 0, 1));
		relay.sendBackward(MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED, 0, negotiated(1, 1, 0, 1));
		relay.sendBackward(MIDDLE, RelayCell.RELAY_DROP, 0, new byte[0]);
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testDropFromAnotherHopClosesTheCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildCircuit(relay, true);
		CircuitPadding.startIntroductionPadding(circuit);
		relay.sendBackward(EXIT, RelayCell.RELAY_DROP, 0, new byte[0]);
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testRefusedMachineStops() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildCircuit(relay, true);
		CircuitPadding.startIntroductionPadding(circuit);
		relay.sendBackward(MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED, 0, negotiated(2, 2, 0, 1));
		relay.drain();
		assertNull(circuit.getDestroyReason());
		assertFalse(circuit.getPadding().isActive());
		relay.sendBackward(MIDDLE, RelayCell.RELAY_DROP, 0, new byte[0]);
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testNegotiatedForAnotherMachineClosesTheCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildCircuit(relay, true);
		CircuitPadding.startIntroductionPadding(circuit);
		relay.sendBackward(MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED, 0, negotiated(2, 1, 1, 1));
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testNegotiatedTwiceClosesTheCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildCircuit(relay, true);
		CircuitPadding.startIntroductionPadding(circuit);
		relay.sendBackward(MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED, 0, negotiated(2, 1, 0, 1));
		relay.sendBackward(MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED, 0, negotiated(2, 1, 0, 1));
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testUnsolicitedNegotiatedClosesTheCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildCircuit(relay, true);
		relay.sendBackward(MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED, 0, negotiated(2, 1, 0, 1));
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testMalformedNegotiatedClosesTheCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildCircuit(relay, true);
		CircuitPadding.startIntroductionPadding(circuit);
		relay.sendBackward(MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED, 0, new byte[] { 0, 2, 1 });
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	/* Rendezvous circuits */

	@Test(timeout = 20000)
	public void testRendezvousMachine() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildCircuit(relay, true);
		assertTrue(CircuitPadding.startRendezvousPadding(circuit));
		relay.drain();
		final List<RelayCell> negotiate = received(relay, MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATE);
		assertEquals(1, negotiate.size());
		// machine 1 (client_rp_circ)
		assertArrayEquals(new byte[] { 0, 2, 1, 0, 0, 0, 0, 1 }, payload(negotiate.get(0)));
		// One DROP cell from the client, after the negotiation
		assertEquals(1, received(relay, MIDDLE, RelayCell.RELAY_DROP).size());
		final List<RelayCell> all = relay.hops.get(MIDDLE).received;
		assertEquals(RelayCell.RELAY_DROP, all.get(all.size() - 1).getRelayCommand());

		relay.sendBackward(MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED, 0, negotiated(2, 1, 1, 1));
		relay.sendBackward(MIDDLE, RelayCell.RELAY_DROP, 0, new byte[0]);
		relay.drain();
		assertNull(circuit.getDestroyReason());
		// Its relay side sends one DROP cell only
		relay.sendBackward(MIDDLE, RelayCell.RELAY_DROP, 0, new byte[0]);
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	/* Conditions */

	@Test(timeout = 20000)
	public void testMiddleWithoutPadding2IsNotAsked() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		relay.hops.get(MIDDLE).protocols = "Cons=1-2 Desc=1-2 Link=4-5 Padding=1 Relay=1-4";
		final CircuitImpl circuit = buildCircuit(relay, true);
		assertFalse(CircuitPadding.startIntroductionPadding(circuit));
		assertFalse(CircuitPadding.startRendezvousPadding(circuit));
		relay.drain();
		assertEquals(0, received(relay, MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATE).size());
		assertEquals(0, received(relay, MIDDLE, RelayCell.RELAY_DROP).size());
	}

	@Test(timeout = 20000)
	public void testTurnedOffInTheConfiguration() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildCircuit(relay, false);
		assertFalse(CircuitPadding.startIntroductionPadding(circuit));
		relay.drain();
		assertEquals(0, received(relay, MIDDLE, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATE).size());
	}

	@Test(timeout = 20000)
	public void testOneHopCircuitIsNotPadded() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(1);
		final CircuitImpl circuit = buildCircuit(relay, true);
		assertFalse(CircuitPadding.startRendezvousPadding(circuit));
	}
}
