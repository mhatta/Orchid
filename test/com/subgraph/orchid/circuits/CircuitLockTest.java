package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Field;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.locks.ReentrantLock;

import org.junit.Test;

import com.subgraph.orchid.RelayCell;

/*
 * Threads that meet on the locks of a circuit, or of the legs of a conflux
 * set, while it closes (3.5.0).  Each test puts the threads where they used
 * to wait for each other for ever: a connection's reading thread among
 * them, and with it every circuit through that guard.
 */
public class CircuitLockTest {
	private final static int EXIT = 2;

	private static ReentrantLock streamLock(CircuitImpl circuit) throws Exception {
		final Field f = CircuitIO.class.getDeclaredField("streamLock");
		f.setAccessible(true);
		return (ReentrantLock) f.get(circuit.getCircuitIO());
	}

	private static Thread start(Runnable r) {
		final Thread t = new Thread(r);
		t.setDaemon(true);
		t.start();
		return t;
	}

	private static void assertEnds(String what, Thread t) throws InterruptedException {
		t.join(5000);
		if(t.isAlive()) {
			final StringBuilder sb = new StringBuilder(what +" hangs:");
			for(StackTraceElement e: t.getStackTrace()) {
				sb.append("\n\t").append(e);
			}
			throw new AssertionError(sb.toString());
		}
	}

	private static void awaitWaiting(ReentrantLock lock, Thread t) throws InterruptedException {
		while(!lock.hasQueuedThread(t) && t.isAlive()) {
			Thread.sleep(5);
		}
	}

	/*
	 * The exit sends a cell on one leg while the other, with the streams,
	 * is destroyed: the thread that delivers the cell has the set's
	 * receiving lock and wants the stream lock of the leg that closes, which
	 * wanted the receiving lock to close the set.
	 */
	@Test(timeout = 30000)
	public void testALegClosesWhileTheOtherDelivers() throws Exception {
		final ConfluxTest.Linked l = new ConfluxTest.Linked();
		final ExitCircuitImpl streams = l.streamLeg();
		final ExitCircuitImpl other = (streams == l.legA) ? l.legB : l.legA;
		final int id = streams.createNewStream().getStreamId();
		final ReentrantLock lock = streamLock(streams);
		final CountDownLatch locked = new CountDownLatch(1), delivering = new CountDownLatch(1);
		final Thread closer = start(() -> {
			lock.lock();
			try {
				locked.countDown();
				delivering.await();
				streams.destroyCircuit();
			} catch(InterruptedException e) {
				// ends
			} finally {
				lock.unlock();
			}
		});
		locked.await();
		final Thread reader = start(() -> l.relayOf(other).sendBackward(EXIT, RelayCell.RELAY_DATA, id, new byte[10]));
		awaitWaiting(lock, reader);
		delivering.countDown();
		assertEnds("the closing thread", closer);
		assertEnds("the reading thread", reader);
		assertTrue(l.set.isClosed());
	}

	/*
	 * An application writes on the set and the connection fails under the
	 * leg in use, while the reading thread of the other leg, with the stream
	 * lock, sends XON.
	 */
	@Test(timeout = 30000)
	public void testAFailedSendWhileTheOtherLegDelivers() throws Exception {
		// The leg in use is the one of the lower RTT: make sets until it is the one with the streams
		ConfluxTest.Linked made;
		StreamImpl opened;
		int sent;
		do {
			made = new ConfluxTest.Linked();
			opened = made.streamLeg().createNewStream();
			opened.getOutputStream().write(new byte[10]);
			opened.getOutputStream().flush();
			made.relayA.drain();
			made.relayB.drain();
			sent = 0;
			for(RelayCell c: made.relayOf(made.streamLeg()).hops.get(EXIT).received) {
				sent += (c.getRelayCommand() == RelayCell.RELAY_DATA) ? 1 : 0;
			}
		} while(sent == 0);
		final ConfluxTest.Linked l = made;
		final StreamImpl stream = opened;
		final ExitCircuitImpl streams = l.streamLeg();
		final ReentrantLock lock = streamLock(streams);
		l.relayA.broken = true;
		l.relayB.broken = true;
		final CountDownLatch locked = new CountDownLatch(1), writing = new CountDownLatch(1);
		final Thread reader = start(() -> {
			lock.lock();
			try {
				locked.countDown();
				writing.await();
				final RelayCell xon = streams.createRelayCell(RelayCell.RELAY_COMMAND_XON, stream.getStreamId(), streams.getFinalCircuitNode());
				xon.putByte(0);
				xon.putInt(1);
				streams.sendRelayCell(xon);
			} catch(InterruptedException e) {
				// ends
			} finally {
				lock.unlock();
			}
		});
		locked.await();
		final RelayCell data = streams.createRelayCell(RelayCell.RELAY_DATA, stream.getStreamId(), streams.getFinalCircuitNode());
		data.putByteArray(new byte[10]);
		final Thread writer = start(() -> {
			try {
				streams.sendRelayCell(data);
			} catch(com.subgraph.orchid.TorException e) {
				// the set closed
			}
		});
		// It either waits for the stream lock (as it did) or is done
		awaitWaiting(lock, writer);
		writing.countDown();
		assertEnds("the reading thread", reader);
		assertEnds("the writing thread", writer);
	}

	/*
	 * An upload fills the congestion window of an ordinary circuit and the
	 * circuit is destroyed: the writer waited for a window that could not
	 * open any more, with the lock of the output stream, which the reading
	 * thread wanted to close the stream.
	 */
	@Test(timeout = 30000)
	public void testACircuitClosesUnderAWriterThatWaits() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CongestionControlTest.buildExitCircuit(relay);
		relay.hops.get(EXIT).answerSendmes = false;
		final StreamImpl stream = circuit.createNewStream();
		final java.io.IOException[] thrown = new java.io.IOException[1];
		final Thread writer = start(() -> {
			try {
				stream.getOutputStream().write(new byte[2000 * 498]);
			} catch(java.io.IOException e) {
				thrown[0] = e;
			}
		});
		while(writer.getState() != Thread.State.WAITING) {
			Thread.sleep(5);
		}
		final Thread reader = start(() -> circuit.destroyCircuit());
		assertEnds("the reading thread", reader);
		assertEnds("the writing thread", writer);
		assertTrue("write() throws IOException", thrown[0] != null);
		assertFalse(circuit.isConnected());
	}
}
