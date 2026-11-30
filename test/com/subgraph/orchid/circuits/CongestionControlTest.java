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
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Test;

import com.subgraph.orchid.Cell;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.TorException;

/**
 * Congestion control (proposal 324), with every hop since 2.11.0:
 * negotiated with ntor-v3, a SENDME every sendme_inc (31) cells, a congestion window, and
 * XON/XOFF instead of stream SENDMEs.  Against {@link FakeRelay}.
 */
public class CongestionControlTest {
	private final static int EXIT = 2;
	private final static int PAYLOAD = Cell.CELL_LEN - RelayCell.HEADER_SIZE;

	/* Build a three hop circuit whose last hop is an exit hop, with Vegas on */
	static CircuitImpl buildExitCircuit(FakeRelay relay) {
		return buildExitCircuit(relay, CongestionControlParameters.vegasDefaults());
	}

	private static CircuitImpl buildExitCircuit(FakeRelay relay, CongestionControlParameters params) {
		final CircuitImpl circuit = CircuitExtenderTest.buildingCircuit(relay);
		final CircuitExtender extender = new CircuitExtender(circuit);
		extender.setCongestionControlParameters(params);
		extender.createFirstHop(relay.router(0));
		for(int i = 1; i < relay.hops.size(); i++) {
			extender.extendTo(relay.router(i), i == relay.hops.size() - 1);
		}
		circuit.notifyCircuitBuildCompleted();
		return circuit;
	}

	private static CircuitNodeImpl exitNode(CircuitImpl circuit) {
		return (CircuitNodeImpl) circuit.getFinalCircuitNode();
	}

	private static List<RelayCell> received(FakeRelay relay, int hop, int command, int streamId) {
		final List<RelayCell> result = new ArrayList<RelayCell>();
		synchronized(relay.hops.get(hop).received) {
			for(RelayCell c: relay.hops.get(hop).received) {
				if(c.getRelayCommand() == command && c.getStreamId() == streamId) {
					result.add(c);
				}
			}
		}
		return result;
	}

	private static void waitFor(AtomicInteger value, int expected) throws InterruptedException {
		for(int i = 0; i < 500 && value.get() < expected; i++) {
			Thread.sleep(10);
		}
	}

	private static Thread writeInBackground(final OutputStream out, final int cells, final AtomicInteger written) {
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					for(int i = 0; i < cells; i++) {
						out.write(new byte[PAYLOAD]);
						out.flush();
						written.incrementAndGet();
					}
				} catch(Exception e) {
					throw new RuntimeException(e);
				}
			}
		});
		t.setDaemon(true);
		t.start();
		return t;
	}

	private static void readFully(InputStream in, int n) throws java.io.IOException {
		final byte[] buffer = new byte[n];
		int off = 0;
		while(off < n) {
			final int r = in.read(buffer, off, n - off);
			if(r < 0) {
				throw new java.io.EOFException();
			}
			off += r;
		}
	}

	/* Negotiation */

	@Test(timeout = 20000)
	public void testExitHopNegotiatesCongestionControlWithNtorV3() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		relay.drain();
		assertNull(relay.getFailure());
		assertEquals(CircuitExtender.HANDSHAKE_TYPE_NTOR_V3, relay.hops.get(EXIT).handshakeType);
		assertTrue(exitNode(circuit).usesCongestionControl());
		assertEquals(31, exitNode(circuit).sendmeIncrement());
	}

	/* As Tor 0.4.9.12 (TROVE-2026-033): with every hop that supports it */
	@Test(timeout = 20000)
	public void testEveryHopNegotiatesCongestionControl() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		relay.drain();
		assertNull(relay.getFailure());
		for(int i = 0; i < 3; i++) {
			assertEquals("hop "+ i, CircuitExtender.HANDSHAKE_TYPE_NTOR_V3, relay.hops.get(i).handshakeType);
			assertTrue("hop "+ i, circuit.getNodeList().get(i).usesCongestionControl());
		}
	}

	@Test(timeout = 20000)
	public void testHopWithoutNtorV3InTheMiddleUsesNtor() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		relay.hops.get(1).protocols = "FlowCtrl=1-2 Link=4-5 Relay=1-3";
		final CircuitImpl circuit = buildExitCircuit(relay);
		assertEquals(CircuitExtender.HANDSHAKE_TYPE_NTOR_V3, relay.hops.get(0).handshakeType);
		assertEquals(CircuitExtender.HANDSHAKE_TYPE_NTOR, relay.hops.get(1).handshakeType);
		assertEquals(CircuitExtender.HANDSHAKE_TYPE_NTOR_V3, relay.hops.get(EXIT).handshakeType);
		assertFalse(circuit.getNodeList().get(1).usesCongestionControl());
		assertTrue(exitNode(circuit).usesCongestionControl());
	}

	@Test(timeout = 20000)
	public void testOtherSendmeIncrementWithinAFactorOfTwo() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		relay.hops.get(EXIT).ccSendmeInc = 50;
		final CircuitImpl circuit = buildExitCircuit(relay);
		assertEquals(50, exitNode(circuit).sendmeIncrement());
	}

	@Test(timeout = 20000)
	public void testSendmeIncrementTooFarFromTheConsensusFailsTheCircuit() {
		final FakeRelay relay = new FakeRelay(3);
		relay.hops.get(EXIT).ccSendmeInc = 100;
		try {
			buildExitCircuit(relay);
			fail("sendme_inc 100 accepted");
		} catch(TorException expected) {
			assertTrue(expected.getMessage(), expected.getMessage().contains("100"));
		}
	}

	@Test(timeout = 20000)
	public void testExitThatDoesNotTurnItOnKeepsTheFixedWindow() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		relay.hops.get(EXIT).ccSendmeInc = 0;
		final CircuitImpl circuit = buildExitCircuit(relay);
		assertEquals(CircuitExtender.HANDSHAKE_TYPE_NTOR_V3, relay.hops.get(EXIT).handshakeType);
		assertFalse(exitNode(circuit).usesCongestionControl());
		assertEquals(CircuitNodeImpl.CIRCWINDOW_INCREMENT, exitNode(circuit).sendmeIncrement());
	}

	@Test(timeout = 20000)
	public void testExitWithoutFlowCtrl2UsesNtor() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		relay.hops.get(EXIT).protocols = "Cons=1-2 Desc=1-2 FlowCtrl=1 Link=4-5 Relay=1-4";
		final CircuitImpl circuit = buildExitCircuit(relay);
		assertEquals(CircuitExtender.HANDSHAKE_TYPE_NTOR, relay.hops.get(EXIT).handshakeType);
		assertFalse(exitNode(circuit).usesCongestionControl());
	}

	@Test(timeout = 20000)
	public void testExitWithoutNtorV3UsesNtor() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		relay.hops.get(EXIT).protocols = "FlowCtrl=1-2 Link=4-5 Relay=1-3";
		buildExitCircuit(relay);
		assertEquals(CircuitExtender.HANDSHAKE_TYPE_NTOR, relay.hops.get(EXIT).handshakeType);
	}

	@Test(timeout = 20000)
	public void testConsensusWithoutVegasUsesNtor() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay, CongestionControlParameters.DEFAULTS);
		assertEquals(CircuitExtender.HANDSHAKE_TYPE_NTOR, relay.hops.get(EXIT).handshakeType);
		assertFalse(exitNode(circuit).usesCongestionControl());
	}

	@Test(timeout = 20000)
	public void testCircuitsOtherThanExitCircuitsNegotiateToo() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildingCircuit(relay);
		final CircuitExtender extender = new CircuitExtender(circuit);
		extender.setCongestionControlParameters(CongestionControlParameters.vegasDefaults());
		extender.createFirstHop(relay.router(0));
		extender.extendTo(relay.router(1));
		extender.extendTo(relay.router(2));
		assertEquals(CircuitExtender.HANDSHAKE_TYPE_NTOR_V3, relay.hops.get(EXIT).handshakeType);
	}

	/* Circuit windows */

	@Test(timeout = 20000)
	public void testDownloadSendsASendmeEvery31Cells() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		for(int i = 0; i < 1000; i++) {
			relay.sendBackward(EXIT, RelayCell.RELAY_DATA, 1, new byte[] { 1 });
		}
		relay.drain();
		assertNull(relay.getFailure());
		final List<RelayCell> sendmes = received(relay, EXIT, RelayCell.RELAY_SENDME, 0);
		assertEquals(1000 / 31, sendmes.size());
		for(int i = 0; i < sendmes.size(); i++) {
			final RelayCell sendme = sendmes.get(i);
			assertEquals(CircuitNodeImpl.SENDME_VERSION_AUTHENTICATED, sendme.getByte());
			assertEquals(CircuitNodeImpl.SENDME_TAG_LEN, sendme.getShort());
			final byte[] tag = new byte[CircuitNodeImpl.SENDME_TAG_LEN];
			sendme.getByteArray(tag);
			assertArrayEquals("SENDME "+ i, relay.hops.get(EXIT).sentDataTags.get(i), tag);
		}
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testSendingStopsAtTheCongestionWindow() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final FakeRelay.Hop exit = relay.hops.get(EXIT);
		exit.answerSendmes = false;
		final CircuitImpl circuit = buildExitCircuit(relay);
		final AtomicInteger sent = new AtomicInteger();
		final Thread sender = new Thread(new Runnable() {
			public void run() {
				for(int i = 0; i < 200; i++) {
					final RelayCell cell = circuit.createRelayCell(RelayCell.RELAY_DATA, 1, circuit.getFinalCircuitNode());
					cell.putByte(i);
					circuit.sendRelayCell(cell);
					sent.incrementAndGet();
				}
			}
		});
		sender.setDaemon(true);
		sender.start();
		final int cwndInit = CongestionControlParameters.vegasDefaults().cwndInit;
		waitFor(sent, cwndInit);
		Thread.sleep(200);
		assertEquals(cwndInit, sent.get());
		relay.drain();
		// The exit acknowledges the 31st cell; cells 62, 93, 124 too
		assertEquals(cwndInit / 31, exit.receivedDataTags.size());
		relay.sendBackward(EXIT, RelayCell.RELAY_SENDME, 0, FakeRelay.sendmeV1Payload(exit.receivedDataTags.get(0)));
		waitFor(sent, cwndInit + 31);
		Thread.sleep(100);
		assertTrue(sent.get() >= cwndInit + 31);
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 30000)
	public void testLongUpload() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		final CircuitNode exit = circuit.getFinalCircuitNode();
		for(int i = 0; i < 3000; i++) {
			final RelayCell cell = circuit.createRelayCell(RelayCell.RELAY_DATA, 1, exit);
			cell.putByte(i);
			circuit.sendRelayCell(cell);
		}
		relay.drain();
		assertNull(relay.getFailure());
		assertEquals(3000, relay.hops.get(EXIT).dataReceived);
		assertNull(circuit.getDestroyReason());
		final CongestionControl cc = exitNode(circuit).getCongestionControl();
		assertTrue(cc.toString(), cc.cwnd >= CongestionControlParameters.vegasDefaults().cwndMin);
	}

	@Test(timeout = 20000)
	public void testWrongSendmeTagClosesCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		relay.hops.get(EXIT).corruptSendmeTag = true;
		final CircuitImpl circuit = buildExitCircuit(relay);
		for(int i = 0; i < 31; i++) {
			final RelayCell cell = circuit.createRelayCell(RelayCell.RELAY_DATA, 1, circuit.getFinalCircuitNode());
			circuit.sendRelayCell(cell);
		}
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	/* Streams: XON/XOFF instead of stream SENDMEs */

	@Test(timeout = 20000)
	public void testNoStreamSendmes() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		assertTrue(stream.usesFlowControl());
		for(int i = 0; i < 600; i++) {
			relay.sendBackward(EXIT, RelayCell.RELAY_DATA, stream.getStreamId(), new byte[] { 1 });
		}
		readFully(stream.getInputStream(), 600);
		relay.drain();
		assertNull(relay.getFailure());
		// More than the 500 cell stream window, without stream SENDMEs
		assertEquals(0, received(relay, EXIT, RelayCell.RELAY_SENDME, stream.getStreamId()).size());
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testStreamSendmeClosesCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		relay.sendBackward(EXIT, RelayCell.RELAY_SENDME, stream.getStreamId(), new byte[0]);
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testXoffWhenTheApplicationDoesNotReadAndXonWhenItHas() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		final int id = stream.getStreamId();
		final int limitCells = CongestionControlParameters.vegasDefaults().xoffClient / PAYLOAD;
		for(int i = 0; i < limitCells; i++) {
			relay.sendBackward(EXIT, RelayCell.RELAY_DATA, id, new byte[PAYLOAD]);
		}
		relay.drain();
		assertEquals(0, relay.hops.get(EXIT).flowControlCells.size());
		relay.sendBackward(EXIT, RelayCell.RELAY_DATA, id, new byte[PAYLOAD]);
		relay.drain();
		assertEquals(1, relay.hops.get(EXIT).flowControlCells.size());
		assertEquals(RelayCell.RELAY_COMMAND_XOFF, (int) relay.hops.get(EXIT).flowControlCells.get(0));
		assertTrue(stream.isXoffSent());

		// Only once
		relay.sendBackward(EXIT, RelayCell.RELAY_DATA, id, new byte[PAYLOAD]);
		relay.drain();
		assertEquals(1, relay.hops.get(EXIT).flowControlCells.size());

		readFully(stream.getInputStream(), (limitCells + 2) * PAYLOAD);
		relay.drain();
		assertEquals(2, relay.hops.get(EXIT).flowControlCells.size());
		assertEquals(RelayCell.RELAY_COMMAND_XON, (int) relay.hops.get(EXIT).flowControlCells.get(1));
		assertFalse(stream.isXoffSent());
		final RelayCell xon = received(relay, EXIT, RelayCell.RELAY_COMMAND_XON, id).get(0);
		assertEquals(0, xon.getByte());		// version
		assertTrue(xon.getInt() != 0);		// the read rate, as Tor sends it
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 60000)
	public void testAnExitThatIgnoresXoffIsCutOff() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		final int id = stream.getStreamId();
		final int xoffCells = CongestionControlParameters.vegasDefaults().xoffClient / PAYLOAD + 1;
		final int allowedAfter = (int) (StreamImpl.MAX_UNREAD_AFTER_XOFF / PAYLOAD);
		for(int i = 0; i < xoffCells + allowedAfter - 1; i++) {
			relay.sendBackward(EXIT, RelayCell.RELAY_DATA, id, new byte[PAYLOAD]);
		}
		relay.drain();
		assertTrue(stream.isXoffSent());
		assertNull(circuit.getDestroyReason());
		for(int i = 0; i < 3; i++) {
			relay.sendBackward(EXIT, RelayCell.RELAY_DATA, id, new byte[PAYLOAD]);
		}
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
		assertTrue(circuit.getDestroyReason(), circuit.getDestroyReason().contains("after XOFF"));
	}

	@Test(timeout = 30000)
	public void testXoffStopsTheWriterUntilXon() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		final int id = stream.getStreamId();
		final OutputStream out = stream.getOutputStream();
		// Enough data for the exit to have a reason to send XOFF
		final int first = CongestionControlParameters.vegasDefaults().xoffExit / PAYLOAD + 1;
		for(int i = 0; i < first; i++) {
			out.write(new byte[PAYLOAD]);
			out.flush();
		}
		relay.drain();
		relay.sendBackward(EXIT, RelayCell.RELAY_COMMAND_XOFF, id, new byte[] { 0 });
		relay.drain();
		assertNull(circuit.getDestroyReason());

		final AtomicInteger written = new AtomicInteger();
		final Thread writer = writeInBackground(out, 100, written);
		Thread.sleep(300);
		assertTrue(writer.isAlive());
		assertEquals("the writer waits for XON", 0, written.get());
		relay.sendBackward(EXIT, RelayCell.RELAY_COMMAND_XON, id, new byte[] { 0, 0, 0, 0, 100 });
		writer.join(10000);
		assertEquals(100, written.get());
		relay.drain();
		assertNull(relay.getFailure());
		assertEquals(first + 100, relay.hops.get(EXIT).dataReceived);
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testXoffBeforeEnoughDataWasSentIsOnlyLogged() throws InterruptedException {
		// An early XOFF may be a signal (dropmark), but Tor only logs it, and so does Orchid
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		relay.sendBackward(EXIT, RelayCell.RELAY_COMMAND_XOFF, stream.getStreamId(), new byte[] { 0 });
		relay.drain();
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testSecondXoffWithoutXonClosesCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		relay.sendBackward(EXIT, RelayCell.RELAY_COMMAND_XOFF, stream.getStreamId(), new byte[] { 0 });
		relay.sendBackward(EXIT, RelayCell.RELAY_COMMAND_XOFF, stream.getStreamId(), new byte[] { 0 });
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testXonWithoutCongestionControlClosesCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		assertFalse(stream.usesFlowControl());
		relay.sendBackward(EXIT, RelayCell.RELAY_COMMAND_XON, stream.getStreamId(), new byte[] { 0, 0, 0, 0, 0 });
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testXoffWithoutStreamClosesCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		relay.sendBackward(EXIT, RelayCell.RELAY_COMMAND_XOFF, 0, new byte[] { 0 });
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	/* Rules */

	@Test
	public void testSendmeDueOnReceive() {
		// With the fixed window as before: at 901, 801, ...
		assertTrue(CircuitNodeImpl.isSendmeDueOnReceive(901, 100));
		assertFalse(CircuitNodeImpl.isSendmeDueOnReceive(900, 100));
		assertFalse(CircuitNodeImpl.isSendmeDueOnReceive(1000, 100));
		// With sendme_inc 31: the 31st cell from the start of the window
		assertTrue(CircuitNodeImpl.isSendmeDueOnReceive(970, 31));
		assertFalse(CircuitNodeImpl.isSendmeDueOnReceive(971, 31));
		assertFalse(CircuitNodeImpl.isSendmeDueOnReceive(1000, 31));
	}

	@Test
	public void testSendmeIncrementBounds() {
		final CongestionControlParameters p = CongestionControlParameters.vegasDefaults();
		assertTrue(p.isVegasEnabled());
		assertFalse(CongestionControlParameters.DEFAULTS.isVegasEnabled());
		assertTrue(p.isAcceptableSendmeIncrement(31));
		assertTrue(p.isAcceptableSendmeIncrement(16));
		assertTrue(p.isAcceptableSendmeIncrement(62));
		assertFalse(p.isAcceptableSendmeIncrement(14));
		assertFalse(p.isAcceptableSendmeIncrement(63));
		assertFalse(p.isAcceptableSendmeIncrement(0));
	}

	@Test
	public void testExtensionEncoding() {
		assertArrayEquals(new byte[] { 1, 1, 0 }, CircuitExtensions.congestionControlRequest());
		assertEquals(31, CircuitExtensions.congestionControlSendmeInc(new byte[] { 1, 2, 1, 31 }));
		assertEquals(0, CircuitExtensions.congestionControlSendmeInc(new byte[] { 0 }));
		// An unknown extension first, then the response
		assertEquals(20, CircuitExtensions.congestionControlSendmeInc(new byte[] { 2, 9, 2, 7, 7, 2, 1, 20 }));
		try {
			CircuitExtensions.congestionControlSendmeInc(new byte[] { 1, 2, 5, 31 });
			fail("truncated extension accepted");
		} catch(TorException expected) {
		}
		try {
			CircuitExtensions.congestionControlSendmeInc(new byte[0]);
			fail("empty message accepted");
		} catch(TorException expected) {
		}
	}

	@Test
	public void testOnionServiceParameters() {
		final CongestionControlParameters exit = CongestionControlParameters.vegasDefaults();
		final CongestionControlParameters onion = exit.forOnionService(false);
		assertTrue(onion.isOnionPath());
		assertTrue(onion.isVegasEnabled());
		assertEquals(186, onion.vegasAlpha);
		assertEquals(434, onion.vegasBeta);
		assertEquals(600, onion.ssCwndCap);
		// A single onion service: Tor's CC_PATH_ONION_SOS uses the exit values
		final CongestionControlParameters sos = exit.forOnionService(true);
		assertFalse(sos.isOnionPath());
		assertEquals(exit.vegasAlpha, sos.vegasAlpha);
	}

	@Test(timeout = 20000)
	public void testReadTimeout() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = buildExitCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		stream.setReadTimeout(200);
		assertEquals(200, stream.getReadTimeout());
		final long start = System.nanoTime();
		try {
			stream.getInputStream().read();
			fail("no data, yet read returned");
		} catch(java.net.SocketTimeoutException expected) {
		}
		assertTrue(System.nanoTime() - start >= 150 * 1000000L);
		// Still usable
		relay.sendBackward(EXIT, RelayCell.RELAY_DATA, stream.getStreamId(), new byte[] { 42 });
		relay.drain();
		assertEquals(42, stream.getInputStream().read());
	}
}
