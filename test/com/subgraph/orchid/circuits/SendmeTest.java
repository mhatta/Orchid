package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Test;

import com.subgraph.orchid.Cell;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.RelayCell;

/**
 * Circuit level flow control with authenticated (version 1) SENDMEs,
 * proposal 289.  Relays close circuits on which they receive version 0
 * SENDMEs, so a client that downloads more than about 500 KB over one
 * circuit must send version 1 SENDMEs carrying the right digest.
 */
public class SendmeTest {
	private final static int EXIT = 2;
	private final static int STREAM_ID = 1;

	private static List<RelayCell> circuitSendmes(FakeRelay relay, int hop) {
		final List<RelayCell> result = new ArrayList<RelayCell>();
		synchronized(relay.hops.get(hop).received) {
			for(RelayCell c: relay.hops.get(hop).received) {
				if(c.getRelayCommand() == RelayCell.RELAY_SENDME && c.getStreamId() == 0) {
					result.add(c);
				}
			}
		}
		return result;
	}

	private static void receiveData(FakeRelay relay, int hop, int count) {
		for(int i = 0; i < count; i++) {
			relay.sendBackward(hop, RelayCell.RELAY_DATA, STREAM_ID, new byte[] { (byte) i, 1, 2, 3 });
		}
	}

	private static void sendData(CircuitImpl circuit, int count) {
		final CircuitNode exit = circuit.getFinalCircuitNode();
		for(int i = 0; i < count; i++) {
			final RelayCell cell = circuit.createRelayCell(RelayCell.RELAY_DATA, STREAM_ID, exit);
			cell.putByteArray(new byte[] { (byte) i, 4, 5, 6 });
			circuit.sendRelayCell(cell);
		}
	}

	private static int streamSendmes(FakeRelay relay, int hop, int streamId) {
		int n = 0;
		synchronized(relay.hops.get(hop).received) {
			for(RelayCell c: relay.hops.get(hop).received) {
				if(c.getRelayCommand() == RelayCell.RELAY_SENDME && c.getStreamId() == streamId) {
					n++;
				}
			}
		}
		return n;
	}

	private static void waitFor(AtomicInteger value, int expected) throws InterruptedException {
		for(int i = 0; i < 500 && value.get() < expected; i++) {
			Thread.sleep(10);
		}
	}

	/* Start a thread that sends count DATA cells; the counter says how many were sent. */
	private static Thread sendDataInBackground(final CircuitImpl circuit, final int count, final AtomicInteger sent) {
		final Thread t = new Thread(new Runnable() {
			public void run() {
				final CircuitNode exit = circuit.getFinalCircuitNode();
				for(int i = 0; i < count; i++) {
					final RelayCell cell = circuit.createRelayCell(RelayCell.RELAY_DATA, STREAM_ID, exit);
					cell.putByteArray(new byte[] { (byte) i });
					circuit.sendRelayCell(cell);
					sent.incrementAndGet();
				}
			}
		});
		t.setDaemon(true);
		t.start();
		return t;
	}

	@Test
	public void testSendmeTagRules() {
		assertTrue(CircuitNodeImpl.isSendmeAcknowledgedCell(901));
		assertTrue(CircuitNodeImpl.isSendmeAcknowledgedCell(1));
		assertFalse(CircuitNodeImpl.isSendmeAcknowledgedCell(1000));
		assertFalse(CircuitNodeImpl.isSendmeAcknowledgedCell(900));
		assertFalse(CircuitNodeImpl.isSendmeAcknowledgedCell(0));
		assertEquals(20, CircuitNodeImpl.sendmeTag(new byte[32]).length);
	}

	@Test(timeout = 20000)
	public void testReceivingSendsAuthenticatedSendmes() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);

		receiveData(relay, EXIT, 99);
		relay.drain();
		assertEquals(0, circuitSendmes(relay, EXIT).size());

		receiveData(relay, EXIT, 151);
		relay.drain();
		assertNull(relay.getFailure());
		final List<RelayCell> sendmes = circuitSendmes(relay, EXIT);
		assertEquals(2, sendmes.size());
		for(int i = 0; i < 2; i++) {
			final RelayCell sendme = sendmes.get(i);
			assertEquals(CircuitNodeImpl.SENDME_VERSION_AUTHENTICATED, sendme.getByte());
			assertEquals(CircuitNodeImpl.SENDME_TAG_LEN, sendme.getShort());
			final byte[] tag = new byte[CircuitNodeImpl.SENDME_TAG_LEN];
			sendme.getByteArray(tag);
			assertArrayEquals("SENDME "+ i, relay.hops.get(EXIT).sentDataTags.get(i), tag);
			assertEquals(0, sendme.cellBytesRemaining());
		}
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testLongDownload() throws InterruptedException {
		// More than the 1000 cell window: works only if the relay accepts our SENDMEs
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		receiveData(relay, EXIT, 2500);
		relay.drain();
		assertNull(relay.getFailure());
		assertEquals(25, circuitSendmes(relay, EXIT).size());
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testSendingBeyondWindowWithAuthenticatedSendmes() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		sendData(circuit, 2500);
		relay.drain();
		assertNull(relay.getFailure());
		assertEquals(2500, relay.hops.get(EXIT).dataReceived);
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testVersion0SendmeAccepted() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		relay.hops.get(EXIT).answerSendmeVersion = 0;
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		sendData(circuit, 1200);
		relay.drain();
		assertNull(relay.getFailure());
		assertEquals(1200, relay.hops.get(EXIT).dataReceived);
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testWrongSendmeTagClosesCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		relay.hops.get(EXIT).corruptSendmeTag = true;
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		sendData(circuit, 100);
		relay.drain();
		assertNull(relay.getFailure());
		assertNotNull(circuit.getDestroyReason());
		assertTrue(circuit.getDestroyReason(), circuit.getDestroyReason().contains("protocol error"));
		assertTrue(relay.controlCommands.contains(Cell.DESTROY));
	}

	@Test(timeout = 20000)
	public void testUnsolicitedSendmeClosesCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		relay.sendBackward(EXIT, RelayCell.RELAY_SENDME, 0, FakeRelay.sendmeV1Payload(new byte[20]));
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testSendingStopsAtTheWindowUntilASendme() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final FakeRelay.Hop exitHop = relay.hops.get(EXIT);
		exitHop.answerSendmes = false;
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final AtomicInteger sent = new AtomicInteger();
		final Thread sender = sendDataInBackground(circuit, 1050, sent);
		waitFor(sent, 1000);
		Thread.sleep(200);
		relay.drain();
		// The window is 1000 cells: the sender waits for a SENDME
		assertEquals(1000, sent.get());
		assertEquals(1000, exitHop.dataReceived);
		assertTrue(sender.isAlive());

		// A SENDME for the first 100 cells opens it by 100
		final byte[] tag = exitHop.receivedDataTags.get(0);
		relay.sendBackward(EXIT, RelayCell.RELAY_SENDME, 0, FakeRelay.sendmeV1Payload(tag));
		sender.join(5000);
		relay.drain();
		assertEquals(1050, sent.get());
		assertEquals(1050, exitHop.dataReceived);
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testSendmeFromAnotherHopClosesCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		relay.hops.get(EXIT).answerSendmes = false;
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		sendData(circuit, 100);
		relay.drain();
		// The middle relay acknowledges cells that went to the exit
		final byte[] tag = relay.hops.get(EXIT).receivedDataTags.get(0);
		relay.sendBackward(1, RelayCell.RELAY_SENDME, 0, FakeRelay.sendmeV1Payload(tag));
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testStreamSendmeAfterFiftyCellsRead() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		final int id = stream.getStreamId();
		final InputStream in = stream.getInputStream();
		for(int i = 0; i < 49; i++) {
			relay.sendBackward(EXIT, RelayCell.RELAY_DATA, id, new byte[] { 1, 2 });
		}
		relay.drain();
		assertEquals(0, streamSendmes(relay, EXIT, id));
		final byte[] buffer = new byte[2 * 49];
		readFully(in, buffer);
		relay.sendBackward(EXIT, RelayCell.RELAY_DATA, id, new byte[] { 1, 2 });
		relay.drain();
		assertEquals(1, streamSendmes(relay, EXIT, id));
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testNoStreamSendmeWhileTheApplicationDoesNotRead() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		final int id = stream.getStreamId();
		for(int i = 0; i < 120; i++) {
			relay.sendBackward(EXIT, RelayCell.RELAY_DATA, id, new byte[] { 1 });
		}
		relay.drain();
		// Ten cells or more wait to be read: the exit must wait too
		assertEquals(0, streamSendmes(relay, EXIT, id));
		readFully(stream.getInputStream(), new byte[120]);
		relay.sendBackward(EXIT, RelayCell.RELAY_DATA, id, new byte[] { 1 });
		relay.drain();
		assertEquals(1, streamSendmes(relay, EXIT, id));
	}

	@Test(timeout = 20000)
	public void testStreamWindowStopsTheWriterUntilAStreamSendme() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		final int id = stream.getStreamId();
		final OutputStream out = stream.getOutputStream();
		final AtomicInteger written = new AtomicInteger();
		final Thread writer = new Thread(new Runnable() {
			public void run() {
				try {
					for(int i = 0; i < 520; i++) {
						out.write(new byte[Cell.CELL_LEN - RelayCell.HEADER_SIZE]);
						out.flush();
						written.incrementAndGet();
					}
				} catch(Exception e) {
					throw new RuntimeException(e);
				}
			}
		});
		writer.setDaemon(true);
		writer.start();
		waitFor(written, 500);
		Thread.sleep(200);
		relay.drain();
		assertTrue(written.get() <= 500);
		assertEquals(500, relay.hops.get(EXIT).dataReceived);
		relay.sendBackward(EXIT, RelayCell.RELAY_SENDME, id, new byte[0]);
		writer.join(5000);
		relay.drain();
		assertEquals(520, written.get());
		assertEquals(520, relay.hops.get(EXIT).dataReceived);
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testStreamSendmeBeyondTheWindowClosesCircuit() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		relay.sendBackward(EXIT, RelayCell.RELAY_SENDME, stream.getStreamId(), new byte[0]);
		relay.drain();
		assertNotNull(circuit.getDestroyReason());
		assertTrue(circuit.getDestroyReason(), circuit.getDestroyReason().contains("window"));
	}

	private static void readFully(InputStream in, byte[] buffer) throws java.io.IOException {
		int off = 0;
		while(off < buffer.length) {
			final int n = in.read(buffer, off, buffer.length - off);
			if(n < 0) {
				throw new java.io.EOFException();
			}
			off += n;
		}
	}
}
