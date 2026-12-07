package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.After;
import org.junit.Test;

import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.StreamInfo;
import com.subgraph.orchid.logging.SafeLogging;

/* The streams of a circuit in CircuitInfo (3.2.0), and their toString(). */
public class StreamInfoTest {
	private final static int EXIT = 2;
	private final ExecutorService caller = Executors.newSingleThreadExecutor();

	@After
	public void after() {
		caller.shutdownNow();
	}

	@Test(timeout = 20000)
	public void testOpenStreamsAreShown() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final Future<StreamImpl> f = caller.submit(new Callable<StreamImpl>() {
			public StreamImpl call() throws Exception {
				final StreamImpl s = circuit.createNewStream();
				s.openExit("www.example.com", 443, 5000);
				return s;
			}
		});
		final RelayCell begin = awaitBegin(relay);
		relay.sendBackward(EXIT, RelayCell.RELAY_CONNECTED, begin.getStreamId(), new byte[] { (byte) 192, 0, 2, 1, 0, 0, 0, 60 });
		f.get(5, TimeUnit.SECONDS);

		final List<StreamInfo> streams = circuit.getInfo().getStreams();
		assertEquals(1, streams.size());
		final StreamInfo s = streams.get(0);
		assertEquals(StreamInfo.Kind.EXIT, s.getKind());
		assertEquals("www.example.com", s.getHost());
		assertEquals(443, s.getPort());
		assertTrue(s.getAgeMillis() >= 0);
		assertEquals(0, s.getBytesReceived());
		assertEquals(1, circuit.getInfo().getStreamCount());
	}

	@Test
	public void testToStringLeavesOutTheHost() {
		final StreamInfo s = new StreamInfo(StreamInfo.Kind.EXIT, "secret.example", 8443, 12000, 1, 2);
		final boolean was = SafeLogging.isEnabled();
		try {
			SafeLogging.setEnabled(true);
			assertFalse(s.toString().contains("secret"));
			assertFalse(s.toString().contains("8443"));
			SafeLogging.setEnabled(false);
			assertFalse(s.toString().contains("secret"));
			assertTrue(s.toString().contains("8443"));
		} finally {
			SafeLogging.setEnabled(was);
		}
		assertNull(new StreamInfo(StreamInfo.Kind.DIRECTORY, "", 0, 0, 0, 0).getHost());
	}

	private static RelayCell awaitBegin(FakeRelay relay) throws InterruptedException {
		for(int i = 0; i < 500; i++) {
			relay.drain();
			synchronized(relay.hops.get(EXIT).received) {
				for(RelayCell c: relay.hops.get(EXIT).received) {
					if(c.getRelayCommand() == RelayCell.RELAY_BEGIN) {
						return c;
					}
				}
			}
			Thread.sleep(10);
		}
		throw new AssertionError("no BEGIN");
	}
}
