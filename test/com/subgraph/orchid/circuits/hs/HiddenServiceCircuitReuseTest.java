package com.subgraph.orchid.circuits.hs;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.easymock.EasyMock.verify;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.easymock.IAnswer;
import org.junit.Test;

import com.subgraph.orchid.ConnectionCache;
import com.subgraph.orchid.ConsensusDocument;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.HiddenServiceCircuit;
import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamConnectFailedException;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.circuits.CircuitManagerImpl;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.directory.downloader.DirectoryDownloaderImpl;

/**
 * How HiddenServiceManager keeps and replaces the rendezvous circuit of a
 * service, and that services do not wait for each other.
 */
public class HiddenServiceCircuitReuseTest {
	/* Two valid v3 addresses: the ed25519 base point and a multiple of it. */
	static final byte[] BASE_POINT = basePoint();
	private static final String ONION_A = HSV3Address.encode(BASE_POINT) + ".onion";
	private static final String ONION_B = HSV3Address.encode(
			com.subgraph.orchid.crypto.Ed25519.blindPublicKey(BASE_POINT, com.subgraph.orchid.crypto.Ed25519.clampScalar(new byte[32]))) + ".onion";

	private static byte[] basePoint() {
		final byte[] b = new byte[32];
		Arrays.fill(b, (byte) 0x66);
		b[0] = 0x58;
		return b;
	}

	private static HiddenServiceManager manager(Directory directory) {
		final TorConfig config = new TorConfigImpl();
		final ConnectionCache cc = createNiceMock(ConnectionCache.class);
		replay(cc);
		final CircuitManagerImpl cm = new CircuitManagerImpl(config, new DirectoryDownloaderImpl(config, null), directory, cc, null);
		return new HiddenServiceManager(config, directory, cm);
	}

	private static Directory directoryWithoutConsensus() {
		final Directory d = createNiceMock(Directory.class);
		replay(d);
		return d;
	}

	private static HiddenServiceCircuit circuit(boolean connected, boolean markedForClose) {
		final HiddenServiceCircuit c = createNiceMock(HiddenServiceCircuit.class);
		expect(c.isConnected()).andStubReturn(connected);
		expect(c.isMarkedForClose()).andStubReturn(markedForClose);
		replay(c);
		return c;
	}

	@Test
	public void testLiveCircuitIsKept() {
		final HiddenService hs = new HiddenService(new TorConfigImpl(), HSV3Address.parse(ONION_A));
		final HiddenServiceCircuit c = circuit(true, false);
		hs.setCircuit(c);
		assertSame(c, hs.getCircuit());
	}

	@Test
	public void testDestroyedCircuitIsDropped() {
		// A circuit torn down by a DESTROY is not connected, but not marked for close either.
		final HiddenService hs = new HiddenService(new TorConfigImpl(), HSV3Address.parse(ONION_A));
		hs.setCircuit(circuit(false, false));
		assertNull(hs.getCircuit());
	}

	@Test
	public void testCircuitMarkedForCloseIsDropped() {
		final HiddenService hs = new HiddenService(new TorConfigImpl(), HSV3Address.parse(ONION_A));
		hs.setCircuit(circuit(true, true));
		assertNull(hs.getCircuit());
	}

	@Test
	public void testDiscardOnlyForgetsThatCircuit() {
		final HiddenService hs = new HiddenService(new TorConfigImpl(), HSV3Address.parse(ONION_A));
		final HiddenServiceCircuit current = circuit(true, false);
		hs.setCircuit(current);
		hs.discardCircuit(circuit(true, false));
		assertSame(current, hs.getCircuit());
		hs.discardCircuit(current);
		assertNull(hs.getCircuit());
	}

	@Test(timeout = 20000)
	public void testStreamOnCircuitThatDiedIsRetriedOnANewCircuit() throws Exception {
		final HiddenServiceManager m = manager(directoryWithoutConsensus());
		final HiddenService hs = m.getHiddenServiceForOnion(ONION_A);
		final HiddenServiceCircuit dying = createNiceMock(HiddenServiceCircuit.class);
		expect(dying.isMarkedForClose()).andStubReturn(false);
		expect(dying.isConnected()).andReturn(true);      // still alive when picked from the cache
		expect(dying.isConnected()).andStubReturn(false); // gone when the stream fails
		// No RELAY_END: the circuit closed under the stream
		expect(dying.openStream(80, 20000)).andThrow(StreamConnectFailedException.circuitClosed());
		dying.markForClose();
		replay(dying);
		hs.setCircuit(dying);
		try {
			m.getStreamTo(ONION_A, 80);
			fail("expected OpenFailedException");
		} catch(OpenFailedException e) {
			// The retry tried to open a new circuit, which needs a consensus.
			assertTrue(e.getMessage(), e.getMessage().contains("consensus"));
			assertEquals(com.subgraph.orchid.OnionServiceConnectException.Stage.NO_CONSENSUS,
					((com.subgraph.orchid.OnionServiceConnectException) e).getStage());
		}
		verify(dying);
		assertNull(hs.getCircuit());
	}

	/*
	 * A service with HiddenServiceAllowUnknownPorts answers RELAY_END and
	 * closes the circuit: that is its answer, not retried (3.5.0).
	 */
	@Test(timeout = 20000)
	public void testStreamEndedThenCircuitClosedIsNotRetried() throws Exception {
		final HiddenServiceManager m = manager(directoryWithoutConsensus());
		final HiddenService hs = m.getHiddenServiceForOnion(ONION_A);
		final HiddenServiceCircuit closing = createNiceMock(HiddenServiceCircuit.class);
		expect(closing.isMarkedForClose()).andStubReturn(false);
		expect(closing.isConnected()).andReturn(true);
		expect(closing.isConnected()).andStubReturn(false);
		expect(closing.openStream(80, 20000)).andThrow(new StreamConnectFailedException(com.subgraph.orchid.RelayCell.REASON_DONE));
		replay(closing);
		hs.setCircuit(closing);
		try {
			m.getStreamTo(ONION_A, 80);
			fail("expected OnionServiceConnectException");
		} catch(com.subgraph.orchid.OnionServiceConnectException e) {
			assertEquals(com.subgraph.orchid.OnionServiceConnectException.Stage.STREAM, e.getStage());
			assertEquals(com.subgraph.orchid.RelayCell.REASON_DONE, e.getEndReason());
			assertEquals(-1, e.getSocksExtendedError());
		}
	}

	@Test(timeout = 20000)
	public void testStreamRefusedOnLiveCircuitIsNotRetried() throws Exception {
		final HiddenServiceManager m = manager(directoryWithoutConsensus());
		final HiddenService hs = m.getHiddenServiceForOnion(ONION_A);
		// The service refuses the port; the circuit itself is fine.
		final HiddenServiceCircuit live = createNiceMock(HiddenServiceCircuit.class);
		expect(live.isConnected()).andStubReturn(true);
		expect(live.isMarkedForClose()).andStubReturn(false);
		expect(live.openStream(80, 20000)).andThrow(new StreamConnectFailedException(0));
		replay(live);
		hs.setCircuit(live);
		try {
			m.getStreamTo(ONION_A, 80);
			fail("expected OpenFailedException");
		} catch(OpenFailedException e) {
			assertTrue(e.getMessage(), e.getMessage().startsWith("Failed to open stream"));
			assertEquals(com.subgraph.orchid.OnionServiceConnectException.Stage.STREAM,
					((com.subgraph.orchid.OnionServiceConnectException) e).getStage());
		}
		assertSame(live, hs.getCircuit());
	}

	@Test(timeout = 20000)
	public void testSlowServiceDoesNotHoldUpOthers() throws Exception {
		// Opening a circuit to A blocks (here: inside the consensus lookup) for 4 seconds.
		final CountDownLatch insideA = new CountDownLatch(1);
		final Directory directory = createNiceMock(Directory.class);
		expect(directory.getCurrentConsensusDocument()).andStubAnswer(new IAnswer<ConsensusDocument>() {
			public ConsensusDocument answer() throws Throwable {
				insideA.countDown();
				Thread.sleep(4000);
				return null;
			}
		});
		replay(directory);
		final HiddenServiceManager m = manager(directory);

		// B already has a circuit.
		final Stream streamToB = createNiceMock(Stream.class);
		replay(streamToB);
		final HiddenServiceCircuit circuitToB = createNiceMock(HiddenServiceCircuit.class);
		expect(circuitToB.isConnected()).andStubReturn(true);
		expect(circuitToB.openStream(443, 20000)).andStubReturn(streamToB);
		replay(circuitToB);
		m.getHiddenServiceForOnion(ONION_B).setCircuit(circuitToB);

		final Thread a = new Thread(new Runnable() {
			public void run() {
				try {
					m.getStreamTo(ONION_A, 80);
				} catch(Exception expected) {
					// no consensus
				}
			}
		});
		a.setDaemon(true);
		a.start();
		assertTrue(insideA.await(5, TimeUnit.SECONDS));

		final long start = System.nanoTime();
		assertSame(streamToB, m.getStreamTo(ONION_B, 443));
		final long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
		assertTrue("stream to B waited "+ waited +" ms for A", waited < 1000);
	}

	@Test(timeout = 20000)
	public void testWaitForInternalCircuitIsBounded() throws Exception {
		final TorConfig config = new TorConfigImpl();
		final Directory d = directoryWithoutConsensus();
		final ConnectionCache cc = createNiceMock(ConnectionCache.class);
		replay(cc);
		final CircuitManagerImpl cm = new CircuitManagerImpl(config, new DirectoryDownloaderImpl(config, null), d, cc, null);
		final long start = System.nanoTime();
		try {
			cm.getCleanInternalCircuit(300);
			fail("expected TimeoutException");
		} catch(TimeoutException expected) {
			final long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
			assertTrue("waited "+ waited +" ms", waited >= 250 && waited < 5000);
		}
	}

	/* A directory whose consensus lookup blocks until released (the attempt to open a circuit hangs) */
	private static Directory blockingDirectory(final CountDownLatch entered, final CountDownLatch release) {
		final Directory directory = createNiceMock(Directory.class);
		expect(directory.getCurrentConsensusDocument()).andStubAnswer(new IAnswer<ConsensusDocument>() {
			public ConsensusDocument answer() throws Throwable {
				entered.countDown();
				release.await(30, TimeUnit.SECONDS);
				return null;
			}
		});
		replay(directory);
		return directory;
	}

	/* 3.2.0 (Z2): a stream to an onion service keeps to its deadline */
	@Test(timeout = 20000)
	public void testOnionStreamKeepsToItsDeadline() throws Exception {
		final CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
		final HiddenServiceManager m = manager(blockingDirectory(entered, release));
		try {
			final long start = System.nanoTime();
			try {
				m.getStreamTo(ONION_A, 80, null, 500);
				fail("expected TimeoutException");
			} catch(TimeoutException expected) {
				final long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
				assertTrue("waited "+ waited +" ms", waited >= 450 && waited < 3000);
				assertTrue(!expected.getMessage().contains(".onion"));
			}
		} finally {
			release.countDown();
			m.stop();
		}
	}

	/* Two streams to one service share the attempt; a second caller waiting on it can be interrupted */
	@Test(timeout = 20000)
	public void testWaitingForAnAttemptCanBeInterrupted() throws Exception {
		final CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
		final java.util.concurrent.atomic.AtomicInteger lookups = new java.util.concurrent.atomic.AtomicInteger();
		final Directory directory = createNiceMock(Directory.class);
		expect(directory.getCurrentConsensusDocument()).andStubAnswer(new IAnswer<ConsensusDocument>() {
			public ConsensusDocument answer() throws Throwable {
				lookups.incrementAndGet();
				entered.countDown();
				release.await(30, TimeUnit.SECONDS);
				return null;
			}
		});
		replay(directory);
		final HiddenServiceManager m = manager(directory);
		try {
			final java.util.concurrent.atomic.AtomicReference<Throwable> second = new java.util.concurrent.atomic.AtomicReference<Throwable>();
			final Thread first = new Thread(new Runnable() {
				public void run() {
					try {
						m.getStreamTo(ONION_A, 80, null, 15000);
					} catch(Exception e) {
						// no consensus, after the release
					}
				}
			});
			first.setDaemon(true);
			first.start();
			assertTrue(entered.await(5, TimeUnit.SECONDS));
			final Thread waiter = new Thread(new Runnable() {
				public void run() {
					try {
						m.getStreamTo(ONION_A, 80, null, 15000);
					} catch(Throwable t) {
						second.set(t);
					}
				}
			});
			waiter.start();
			Thread.sleep(300);
			waiter.interrupt();
			waiter.join(3000);
			assertTrue("still waiting", !waiter.isAlive());
			assertTrue(String.valueOf(second.get()), second.get() instanceof InterruptedException);
			assertTrue("one attempt for both", lookups.get() == 1);
		} finally {
			release.countDown();
			m.stop();
		}
	}

	/* An attempt that outlives its caller goes on: its circuit serves the next stream */
	@Test(timeout = 20000)
	public void testACircuitOpenedAfterTheDeadlineIsKept() throws Exception {
		final HiddenServiceManager m = manager(directoryWithoutConsensus());
		final HiddenService hs = m.getHiddenServiceForOnion(ONION_A);
		final java.util.concurrent.FutureTask<HiddenServiceCircuit> slow = new java.util.concurrent.FutureTask<HiddenServiceCircuit>(
				new java.util.concurrent.Callable<HiddenServiceCircuit>() {
					public HiddenServiceCircuit call() { return null; }
				});
		hs.setPendingAttempt(null, slow);
		try {
			m.getStreamTo(ONION_A, 80, null, 200);
			fail("expected TimeoutException");
		} catch(TimeoutException expected) {
		}
		// The attempt finishes later and keeps its circuit.
		final Stream stream = createNiceMock(Stream.class);
		replay(stream);
		final HiddenServiceCircuit c = createNiceMock(HiddenServiceCircuit.class);
		expect(c.isConnected()).andStubReturn(true);
		expect(c.openStream(80, 20000)).andReturn(stream);
		replay(c);
		hs.setCircuit(c);
		hs.setPendingAttempt(null, null);
		assertSame(stream, m.getStreamTo(ONION_A, 80, null, 60000));
		m.stop();
	}

	/* 3.5.0: the stage of a failure, and Tor's extended SOCKS error for it */
	@Test(timeout = 20000)
	public void testFailureStages() throws Exception {
		final HiddenServiceManager m = manager(directoryWithoutConsensus());
		try {
			m.getHiddenServiceForOnion("abcdef.onion");
			fail("expected OnionServiceConnectException");
		} catch(com.subgraph.orchid.OnionServiceConnectException e) {
			assertEquals(com.subgraph.orchid.OnionServiceConnectException.Stage.ADDRESS, e.getStage());
			assertEquals(0xF6, e.getSocksExtendedError());
		}
		try {
			m.getServiceInfo(ONION_A, 5000);
			fail("expected OnionServiceConnectException");
		} catch(com.subgraph.orchid.OnionServiceConnectException e) {
			assertEquals(com.subgraph.orchid.OnionServiceConnectException.Stage.NO_CONSENSUS, e.getStage());
		}
		final com.subgraph.orchid.OnionServiceConnectException.Stage[] stages = com.subgraph.orchid.OnionServiceConnectException.Stage.values();
		final int[] codes = { 0xF6, -1, 0xF0, 0xF0, 0xF1, 0xF4, 0xF5, 0xF2, 0xF2, 0xF3, -1 };
		assertEquals(codes.length, stages.length);
		for(int i = 0; i < codes.length; i++) {
			assertEquals(stages[i].toString(), codes[i], new com.subgraph.orchid.OnionServiceConnectException("x", stages[i]).getSocksExtendedError());
		}
	}

	/* www.example.onion is the service of example.onion (3.6.0) */
	@Test
	public void testSubdomainsReachTheSameService() throws Exception {
		final HiddenServiceManager m = manager(directoryWithoutConsensus());
		final HiddenService hs = m.getHiddenServiceForOnion(ONION_A);
		assertSame(hs, m.getHiddenServiceForOnion("www."+ ONION_A));
		assertSame(hs, m.getHiddenServiceForOnion("a.b-c.www."+ ONION_A));
		for(String bad: new String[] { "www.example.onion", ONION_A.replace(".onion", ".www.onion"), "www..onion" }) {
			try {
				m.getHiddenServiceForOnion(bad);
				fail(bad);
			} catch(com.subgraph.orchid.OnionServiceConnectException e) {
				assertEquals(com.subgraph.orchid.OnionServiceConnectException.Stage.ADDRESS, e.getStage());
			}
		}
	}

	/* A timeout says what was waited for (3.6.0) */
	@Test(timeout = 20000)
	public void testATimeoutSaysAtWhichStep() throws Exception {
		final HiddenServiceManager m = manager(directoryWithoutConsensus());
		final HiddenService hs = m.getHiddenServiceForOnion(ONION_A);
		final HiddenServiceCircuit silent = createNiceMock(HiddenServiceCircuit.class);
		expect(silent.isConnected()).andStubReturn(true);
		expect(silent.openStream(org.easymock.EasyMock.eq(80), org.easymock.EasyMock.anyLong())).andThrow(new java.util.concurrent.TimeoutException());
		replay(silent);
		hs.setCircuit(silent);
		assertTimeout(m, com.subgraph.orchid.OnionServiceTimeoutException.Step.STREAM);

		// Another stream's attempt holds the service up
		hs.setStep(com.subgraph.orchid.OnionServiceTimeoutException.Step.RENDEZVOUS);
		synchronized(hs.getConnectLock()) {
			assertTimeout(m, com.subgraph.orchid.OnionServiceTimeoutException.Step.RENDEZVOUS);
			try {
				m.getServiceInfo(ONION_A, true, 200);
				fail("no timeout");
			} catch(com.subgraph.orchid.OnionServiceTimeoutException e) {
				assertEquals(com.subgraph.orchid.OnionServiceTimeoutException.Step.DESCRIPTOR, e.getStep());
			}
		}
	}

	private static void assertTimeout(HiddenServiceManager m, com.subgraph.orchid.OnionServiceTimeoutException.Step step) throws Exception {
		try {
			m.getStreamTo(ONION_A, 80, null, 200);
			fail("no timeout");
		} catch(com.subgraph.orchid.OnionServiceTimeoutException e) {
			assertEquals(step, e.getStep());
			assertTrue(e.getMessage(), !e.getMessage().contains(ONION_A));
		}
	}
}
