package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;

import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.StreamConnectFailedException;

/**
 * A stream waiting for RELAY_CONNECTED or RELAY_RESOLVED gives up as soon
 * as its circuit is destroyed (3.5.0), instead of waiting for its timeout.
 */
public class StreamWaitClosedTest {
	private final static long TIMEOUT = 20000;

	private interface Wait {
		void run(StreamImpl stream) throws Exception;
	}

	private static Throwable waitThenDestroy(final Wait wait, long[] elapsed) throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CongestionControlTest.buildExitCircuit(relay);
		final StreamImpl stream = circuit.createNewStream();
		final AtomicReference<Throwable> thrown = new AtomicReference<Throwable>();
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					wait.run(stream);
				} catch(Throwable e) {
					thrown.set(e);
				}
			}
		});
		t.start();
		relay.drain();
		Thread.sleep(200);
		final long start = System.currentTimeMillis();
		circuit.destroyCircuit();
		t.join(5000);
		elapsed[0] = System.currentTimeMillis() - start;
		assertFalse(t.isAlive());
		return thrown.get();
	}

	private static void assertCircuitClosed(Throwable e, long elapsed) {
		if(!(e instanceof StreamConnectFailedException)) {
			fail("expected StreamConnectFailedException, got "+ e);
		}
		final StreamConnectFailedException s = (StreamConnectFailedException) e;
		assertTrue(s.isCircuitClosed());
		assertTrue(s.isReasonRetryable());
		assertEquals(RelayCell.REASON_DESTROY, s.getReason());
		assertTrue("gave up after "+ elapsed +" ms", elapsed < 2000);
	}

	@Test(timeout = 15000)
	public void testOpenExitEndsWhenTheCircuitIsDestroyed() throws Exception {
		final long[] elapsed = new long[1];
		final Throwable e = waitThenDestroy(new Wait() {
			public void run(StreamImpl stream) throws Exception {
				stream.openExit("example.com", 80, TIMEOUT);
			}
		}, elapsed);
		assertCircuitClosed(e, elapsed[0]);
	}

	@Test(timeout = 15000)
	public void testResolveEndsWhenTheCircuitIsDestroyed() throws Exception {
		final long[] elapsed = new long[1];
		final Throwable e = waitThenDestroy(new Wait() {
			public void run(StreamImpl stream) throws Exception {
				stream.resolve("example.com", TIMEOUT);
			}
		}, elapsed);
		assertCircuitClosed(e, elapsed[0]);
	}

	@Test
	public void testAnEndIsNotACircuitClosed() {
		final StreamConnectFailedException e = new StreamConnectFailedException(RelayCell.REASON_DONE);
		assertFalse(e.isCircuitClosed());
		assertFalse(e.isReasonRetryable());
	}

	/* A stream asked for just after the circuit closed (3.6.0): no wait at all */
	@Test(timeout = 15000)
	public void testNoStreamOnAClosedCircuit() throws Exception {
		final CircuitImpl circuit = CongestionControlTest.buildExitCircuit(new FakeRelay(3));
		circuit.destroyCircuit();
		final long start = System.currentTimeMillis();
		try {
			circuit.createStreamToOpen(false).openExit("example.com", 80, 3000);
			fail("a stream on a closed circuit");
		} catch(StreamConnectFailedException e) {
			assertCircuitClosed(e, System.currentTimeMillis() - start);
		}
		assertTrue(circuit.getActiveStreams().isEmpty());
	}
}
