package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.junit.After;
import org.junit.Test;

import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.StreamConnectFailedException;
import com.subgraph.orchid.TorParsingException;
import com.subgraph.orchid.config.TorConfigImpl;

/* 3.2.0: RELAY_RESOLVE and RELAY_RESOLVED (tor-spec section 6.4). */
public class ResolveTest {
	private final static int EXIT = 2;
	private final ExecutorService caller = Executors.newSingleThreadExecutor();

	@After
	public void tearDown() {
		caller.shutdownNow();
	}

	static byte[] answer(int type, byte[] value, int ttl) {
		final byte[] a = new byte[2 + value.length + 4];
		a[0] = (byte) type;
		a[1] = (byte) value.length;
		System.arraycopy(value, 0, a, 2, value.length);
		a[2 + value.length] = (byte) (ttl >>> 24);
		a[3 + value.length] = (byte) (ttl >>> 16);
		a[4 + value.length] = (byte) (ttl >>> 8);
		a[5 + value.length] = (byte) ttl;
		return a;
	}

	static byte[] concat(byte[]... parts) {
		int n = 0;
		for(byte[] p: parts) {
			n += p.length;
		}
		final byte[] out = new byte[n];
		int i = 0;
		for(byte[] p: parts) {
			System.arraycopy(p, 0, out, i, p.length);
			i += p.length;
		}
		return out;
	}

	private static final byte[] V4 = { (byte) 192, 0, 2, 7 };
	private static final byte[] V6 = { 0x20, 0x01, 0x0d, (byte) 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 };

	@Test
	public void parsesAnswers() {
		final ResolveAnswer a = ResolveAnswer.parse(concat(answer(4, V4, 300), answer(6, V6, 60), answer(0, "x.example".getBytes(), 10)));
		assertEquals(2, a.getAddresses().size());
		assertArrayEquals(V4, a.getAddresses().get(0));
		assertArrayEquals(V6, a.getAddresses().get(1));
		assertEquals(60, a.getTtl());
		assertFalse(a.isTransientError());
		assertFalse(a.isNotFound());
	}

	@Test
	public void errors() {
		assertTrue(ResolveAnswer.parse(answer(0xF0, new byte[0], 0)).isTransientError());
		assertTrue(ResolveAnswer.parse(answer(0xF1, new byte[0], 0)).isNotFound());
		assertTrue(ResolveAnswer.parse(new byte[0]).isNotFound());
		for(byte[] bad: new byte[][] { { 4 }, { 4, 4, 1, 2, 3, 4, 0 }, answer(4, new byte[5], 0), answer(6, V4, 0) }) {
			try {
				ResolveAnswer.parse(bad);
				fail("parsed a bad answer");
			} catch(TorParsingException expected) {
			}
		}
	}

	private Future<ResolveAnswer> resolveOn(final CircuitImpl circuit, final String name, final long timeout) {
		return caller.submit(new Callable<ResolveAnswer>() {
			public ResolveAnswer call() throws Exception {
				return circuit.createNewStream().resolve(name, timeout);
			}
		});
	}

	private static RelayCell awaitCell(FakeRelay relay, int command) throws InterruptedException {
		for(int i = 0; i < 500; i++) {
			relay.drain();
			synchronized(relay.hops.get(EXIT).received) {
				for(RelayCell c: relay.hops.get(EXIT).received) {
					if(c.getRelayCommand() == command) {
						return c;
					}
				}
			}
			Thread.sleep(10);
		}
		throw new AssertionError("no cell "+ command);
	}

	private static boolean sent(FakeRelay relay, int command) throws InterruptedException {
		relay.drain();
		synchronized(relay.hops.get(EXIT).received) {
			for(RelayCell c: relay.hops.get(EXIT).received) {
				if(c.getRelayCommand() == command) {
					return true;
				}
			}
		}
		return false;
	}

	@Test(timeout = 20000)
	public void resolveOnACircuit() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final Future<ResolveAnswer> f = resolveOn(circuit, "www.example.com", 10000);
		final RelayCell resolve = awaitCell(relay, RelayCell.RELAY_RESOLVE);
		final byte[] body = new byte[resolve.cellBytesRemaining()];
		resolve.getByteArray(body);
		assertEquals("www.example.com\0", new String(body, "ISO-8859-1"));
		assertTrue(resolve.getStreamId() != 0);

		relay.sendBackward(EXIT, RelayCell.RELAY_RESOLVED, resolve.getStreamId(), concat(answer(4, V4, 300), answer(6, V6, 300)));
		final ResolveAnswer a = f.get(5, TimeUnit.SECONDS);
		assertEquals(2, a.getAddresses().size());
		assertEquals(300, a.getTtl());
		// No stream was opened at the exit, so none is ended.
		assertFalse(sent(relay, RelayCell.RELAY_END));
		assertTrue(circuit.getActiveStreams().isEmpty());
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void anEndAnswersALookup() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final Future<ResolveAnswer> f = resolveOn(circuit, "www.example.com", 10000);
		final RelayCell resolve = awaitCell(relay, RelayCell.RELAY_RESOLVE);
		relay.sendBackward(EXIT, RelayCell.RELAY_END, resolve.getStreamId(), new byte[] { RelayCell.REASON_EXITPOLICY });
		try {
			f.get(5, TimeUnit.SECONDS);
			fail();
		} catch(ExecutionException e) {
			assertTrue(e.getCause() instanceof StreamConnectFailedException);
		}
		assertTrue(circuit.getActiveStreams().isEmpty());
	}

	@Test(timeout = 20000)
	public void aLateAnswerIsDropped() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = CircuitExtenderTest.buildCircuit(relay);
		final Future<ResolveAnswer> f = resolveOn(circuit, "slow.example", 300);
		final RelayCell resolve = awaitCell(relay, RelayCell.RELAY_RESOLVE);
		try {
			f.get(5, TimeUnit.SECONDS);
			fail();
		} catch(ExecutionException e) {
			assertTrue(e.getCause() instanceof TimeoutException);
		}
		relay.sendBackward(EXIT, RelayCell.RELAY_RESOLVED, resolve.getStreamId(), answer(4, V4, 60));
		relay.drain();
		assertNull(circuit.getDestroyReason());
		assertTrue(circuit.getActiveStreams().isEmpty());
	}

	/* PendingExitStreams: retries, the limit on transient failures, names that do not exist */

	private final PendingExitStreams pending = new PendingExitStreams(new TorConfigImpl());

	private Future<ResolveAnswer> resolveByRequest(final String name) {
		return caller.submit(new Callable<ResolveAnswer>() {
			public ResolveAnswer call() throws Exception {
				return pending.resolve(name, null, 0);
			}
		});
	}

	private StreamExitRequest nextRequest() throws InterruptedException {
		for(int i = 0; i < 500; i++) {
			final List<StreamExitRequest> requests = pending.getUnreservedPendingRequests();
			if(!requests.isEmpty() && requests.get(0).reserveRequest()) {
				return requests.get(0);
			}
			Thread.sleep(5);
		}
		throw new AssertionError("no request is waiting");
	}

	@Test(timeout = 20000)
	public void aResolveRequestLooksForAnExitLikeAStreamTo443() throws Exception {
		final Future<ResolveAnswer> f = resolveByRequest("www.example.com");
		final StreamExitRequest r = nextRequest();
		assertTrue(r.isResolveRequest());
		assertEquals(443, r.getPort());
		assertFalse(r.toString().contains("443"));
		r.setStreamOpenFailure(RelayCell.REASON_RESOLVEFAILED);
		final ResolveAnswer answer = ResolveAnswer.parse(answer(4, V4, 60));
		nextRequest().setCompletedResolved(answer);
		assertEquals(answer, f.get(5, TimeUnit.SECONDS));
	}

	@Test(timeout = 20000)
	public void aNameThatDoesNotExist() throws Exception {
		final Future<ResolveAnswer> f = resolveByRequest("nx.example");
		nextRequest().setCompletedResolved(ResolveAnswer.parse(answer(0xF1, new byte[0], 0)));
		try {
			f.get(5, TimeUnit.SECONDS);
			fail();
		} catch(ExecutionException e) {
			assertTrue(e.getCause() instanceof OpenFailedException);
			assertFalse(e.getCause().getMessage().contains("nx.example"));
		}
	}

	@Test(timeout = 20000)
	public void threeTransientFailuresAndItIsGivenUp() throws Exception {
		final Future<ResolveAnswer> f = resolveByRequest("flaky.example");
		for(int i = 0; i < PendingExitStreams.MAX_RESOLVE_FAILURES; i++) {
			nextRequest().setStreamOpenFailure(RelayCell.REASON_RESOLVEFAILED);
		}
		try {
			f.get(5, TimeUnit.SECONDS);
			fail();
		} catch(ExecutionException e) {
			assertTrue(e.getCause() instanceof OpenFailedException);
		}
	}

	private static byte[] v6(String text) {
		return com.subgraph.orchid.data.IPv6Address.createFromString(text).getAddressBytes();
	}

	/* B1 (3.3.0): internal addresses in an exit's answer are dropped, as C tor does */
	@Test
	public void testInternalAnswersAreDropped() {
		final byte[] loopback = { 127, 0, 0, 1 };
		final byte[] lan = { (byte) 192, (byte) 168, 1, 1 };
		final byte[] cgnat = { 100, 64, 0, 1 };
		final byte[] publicV4 = { 93, (byte) 184, (byte) 216, 34 };
		final java.util.List<byte[]> answers = java.util.Arrays.asList(loopback, lan, cgnat, publicV4,
				v6("::1"), v6("fd00::1"), v6("fe80::1"), v6("::ffff:10.0.0.1"), v6("2606:4700:4700::1111"));
		final List<byte[]> kept = CircuitManagerImpl.keepPublicAnswers(answers, false);
		assertEquals(2, kept.size());
		assertArrayEquals(publicV4, kept.get(0));
		assertArrayEquals(v6("2606:4700:4700::1111"), kept.get(1));
		// A test network (chutney) answers with 127.0.0.1: kept there
		assertEquals(answers.size(), CircuitManagerImpl.keepPublicAnswers(answers, true).size());
	}
}
