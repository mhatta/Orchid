package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.InputStream;

import org.junit.Test;

import com.subgraph.orchid.Cell;
import com.subgraph.orchid.RelayCell;

/**
 * Cells that lack what they should have.  Any relay of a circuit can send
 * them, the exit and an onion service too.  The exception used to reach the
 * thread that reads the connection to the guard, which closed it with every
 * circuit on it; here it would end the thread of {@link FakeRelay} (its
 * getFailure()).
 */
public class MalformedRelayCellTest {
	private final static int EXIT = 2;

	/* As Tor: MISC, and the stream ends */
	@Test(timeout = 20000)
	public void testEndWithoutAReason() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		relay.sendBackward(EXIT, RelayCell.RELAY_DATA, stream.getStreamId(), new byte[] { 7 });
		relay.sendBackward(EXIT, RelayCell.RELAY_END, stream.getStreamId(), new byte[0]);
		relay.drain();
		assertNull(relay.getFailure());
		assertNull(circuit.getDestroyReason());
		assertEquals(7, stream.getInputStream().read());
		assertEquals(-1, stream.getInputStream().read());
	}

	@Test(timeout = 20000)
	public void testTruncatedWithoutAReason() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		relay.sendBackward(1, RelayCell.RELAY_TRUNCATED, 0, new byte[0]);
		relay.drain();
		assertNull(relay.getFailure());
		assertTrue(circuit.getDestroyReason(), circuit.getDestroyReason().contains("truncated"));
	}

	/* The circuit is closed, and nothing else */
	@Test(timeout = 20000)
	public void testLengthBeyondTheCell() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		relay.claimedLength = 600;
		relay.sendBackward(EXIT, RelayCell.RELAY_DATA, stream.getStreamId(), new byte[] { 7 });
		relay.drain();
		assertNull(relay.getFailure());
		assertNotNull("circuit was not closed", circuit.getDestroyReason());
		assertTrue(relay.controlCommands.contains(Cell.DESTROY));
	}

	private static int streamSendmes(FakeRelay relay, int streamId) {
		int n = 0;
		synchronized(relay.hops.get(EXIT).received) {
			for(RelayCell c: relay.hops.get(EXIT).received) {
				if(c.getRelayCommand() == RelayCell.RELAY_SENDME && c.getStreamId() == streamId) {
					n++;
				}
			}
		}
		return n;
	}

	/*
	 * An application that pauses until the whole stream window has arrived:
	 * no SENDME was sent for the cells it read afterwards, and the exit,
	 * which waited for one, sent nothing more (3.6.1).
	 */
	@Test(timeout = 20000)
	public void testAReaderThatPausesGetsTheRest() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		final byte[] data = new byte[400];
		for(int i = 0; i < 500; i++) {
			relay.sendBackward(EXIT, RelayCell.RELAY_DATA, stream.getStreamId(), data);
		}
		relay.drain();
		assertEquals("nothing was read yet", 0, streamSendmes(relay, stream.getStreamId()));
		final InputStream in = stream.getInputStream();
		int left = 500 * 400;
		while(left > 0) {
			left -= in.read(new byte[4096]);
		}
		relay.drain();
		assertEquals(10, streamSendmes(relay, stream.getStreamId()));
		assertNull(circuit.getDestroyReason());
	}
}
