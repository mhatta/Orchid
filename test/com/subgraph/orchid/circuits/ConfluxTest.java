package com.subgraph.orchid.circuits;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Test;

import com.subgraph.orchid.Cell;
import com.subgraph.orchid.ConnectionCache;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.circuits.cells.RelayCellImpl;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.directory.downloader.DirectoryDownloaderImpl;

/**
 * Conflux (proposal 329, 3.5.0): two legs, each against a {@link FakeRelay}
 * whose last hop plays the exit's part of conflux.
 */
public class ConfluxTest {
	private final static int EXIT = 2;
	private final static int PAYLOAD = Cell.CELL_LEN - RelayCell.HEADER_SIZE;

	/* The pool's part, for tests: counts what the set asks of it */
	static class TestOwner implements ConfluxSet.Owner {
		final AtomicInteger launches = new AtomicInteger();
		final AtomicInteger linked = new AtomicInteger();
		final AtomicInteger closed = new AtomicInteger();
		public void launchLeg(ConfluxSet set) {
			launches.incrementAndGet();
		}
		public void setLinked(ConfluxSet set) {
			linked.incrementAndGet();
		}
		public void setClosed(ConfluxSet set) {
			closed.incrementAndGet();
		}
	}

	private static CircuitManagerImpl manager() {
		final TorConfig config = new TorConfigImpl();
		final Directory directory = createNiceMock(Directory.class);
		final ConnectionCache connectionCache = createNiceMock(ConnectionCache.class);
		replay(directory, connectionCache);
		return new CircuitManagerImpl(config, new DirectoryDownloaderImpl(config, null), directory, connectionCache, null);
	}

	private static ConfluxSet newSet(FakeRelay relay, TestOwner owner) {
		return new ConfluxSet(new byte[ConfluxCells.NONCE_LEN], relay.router(EXIT), 2, 3, ConfluxCells.UX_HIGH_THROUGHPUT, true, owner);
	}

	/* A leg of the set through relay, built: it sends CONFLUX_LINK */
	private static ExitCircuitImpl buildLeg(CircuitManagerImpl manager, ConfluxSet set, FakeRelay relay) {
		final ExitCircuitImpl leg = new ExitCircuitImpl(manager, relay.router(EXIT));
		set.addLeg(leg);
		leg.notifyCircuitBuildStart();
		leg.bindToConnection(relay);
		final CircuitExtender extender = new CircuitExtender(leg);
		extender.setCongestionControlParameters(CongestionControlParameters.vegasDefaults());
		extender.createFirstHop(relay.router(0));
		for(int i = 1; i < relay.hops.size(); i++) {
			extender.extendTo(relay.router(i), i == relay.hops.size() - 1);
		}
		leg.notifyCircuitBuildCompleted();
		return leg;
	}

	private static List<RelayCell> received(FakeRelay relay, int command) {
		final List<RelayCell> result = new ArrayList<RelayCell>();
		synchronized(relay.hops.get(EXIT).received) {
			for(RelayCell c: relay.hops.get(EXIT).received) {
				if(command < 0 || c.getRelayCommand() == command) {
					result.add(c);
				}
			}
		}
		return result;
	}

	/* The payload of a received cell, from the start of its data */
	private static ByteBuffer body(RelayCell c) {
		return c.getPayloadBuffer();
	}

	static byte[] linkPayload(byte[] nonce, long sent, long recv, int ux) {
		final ByteBuffer bb = ByteBuffer.allocate(ConfluxCells.LINK_LEN);
		bb.put((byte) 1);
		bb.put(nonce);
		bb.putLong(sent);
		bb.putLong(recv);
		bb.put((byte) ux);
		return bb.array();
	}

	static byte[] switchPayload(long relative) {
		return ByteBuffer.allocate(4).putInt((int) relative).array();
	}

	/* Answer the leg's CONFLUX_LINK as an exit does */
	private static void answerLink(FakeRelay relay) throws InterruptedException {
		answerLink(relay, ConfluxCells.UX_MIN_LATENCY);
	}

	/* As Tor's exits, which ask for low latency, unless ux says otherwise */
	private static void answerLink(FakeRelay relay, int ux) throws InterruptedException {
		relay.drain();
		final List<RelayCell> links = received(relay, RelayCell.RELAY_COMMAND_CONFLUX_LINK);
		assertEquals(1, links.size());
		final ByteBuffer b = body(links.get(0));
		b.get();
		final byte[] nonce = new byte[ConfluxCells.NONCE_LEN];
		b.get(nonce);
		relay.sendBackward(EXIT, RelayCell.RELAY_COMMAND_CONFLUX_LINKED, 0, linkPayload(nonce, 0, 0, ux));
		relay.drain();
	}

	static class Linked {
		final FakeRelay relayA = new FakeRelay(3);
		final FakeRelay relayB = new FakeRelay(3);
		final TestOwner owner = new TestOwner();
		final ConfluxSet set = newSet(relayA, owner);
		final CircuitManagerImpl manager = manager();
		ExitCircuitImpl legA;
		ExitCircuitImpl legB;

		Linked() throws InterruptedException {
			this(ConfluxCells.UX_MIN_LATENCY);
		}

		Linked(int exitUx) throws InterruptedException {
			legA = buildLeg(manager, set, relayA);
			legB = buildLeg(manager, set, relayB);
			answerLink(relayA, exitUx);
			answerLink(relayB, exitUx);
		}

		ExitCircuitImpl streamLeg() {
			return set.getStreamCircuit();
		}

		FakeRelay relayOf(ExitCircuitImpl leg) {
			return (leg == legA) ? relayA : relayB;
		}
	}

	@Test
	public void testCellsRoundTrip() {
		final byte[] nonce = new byte[ConfluxCells.NONCE_LEN];
		nonce[0] = 7;
		nonce[31] = 9;
		final RelayCellImpl cell = new RelayCellImpl(null, 1, 0, RelayCell.RELAY_COMMAND_CONFLUX_LINK);
		ConfluxCells.putLink(cell, new ConfluxCells.Link(nonce, 0x0102030405060708L, 5, ConfluxCells.UX_HIGH_THROUGHPUT));
		assertEquals(ConfluxCells.LINK_LEN, cell.cellBytesConsumed() - RelayCell.HEADER_SIZE);
		assertArrayEquals(linkPayload(nonce, 0x0102030405060708L, 5, 3),
				java.util.Arrays.copyOfRange(cell.getCellBytes(), RelayCell.HEADER_SIZE, RelayCell.HEADER_SIZE + ConfluxCells.LINK_LEN));
		cell.setLength();
		final RelayCell in = RelayCellImpl.createFromCell(null, cell);
		final ConfluxCells.Link link = ConfluxCells.parseLink(in);
		assertNotNull(link);
		assertTrue(link.hasNonce(nonce));
		assertEquals(0x0102030405060708L, link.lastSeqnoSent);
		assertEquals(5, link.lastSeqnoRecv);
		assertEquals(3, link.desiredUx);

		final RelayCellImpl sw = new RelayCellImpl(null, 1, 0, RelayCell.RELAY_COMMAND_CONFLUX_SWITCH);
		ConfluxCells.putSwitch(sw, 0xFFFFFFFEL);
		sw.setLength();
		assertEquals(0xFFFFFFFEL, ConfluxCells.parseSwitch(RelayCellImpl.createFromCell(null, sw)));
	}

	@Test
	public void testBadLinksAreRefused() {
		final byte[] nonce = new byte[ConfluxCells.NONCE_LEN];
		final byte[] p = linkPayload(nonce, 0, 0, 1);
		p[0] = 2; // version
		assertNull(ConfluxCells.parseLink(incoming(RelayCell.RELAY_COMMAND_CONFLUX_LINKED, p)));
		final byte[] q = linkPayload(nonce, 0, 0, 5); // no such desired_ux
		assertNull(ConfluxCells.parseLink(incoming(RelayCell.RELAY_COMMAND_CONFLUX_LINKED, q)));
		assertNull(ConfluxCells.parseLink(incoming(RelayCell.RELAY_COMMAND_CONFLUX_LINKED, new byte[10])));
	}

	private static RelayCell incoming(int command, byte[] payload) {
		final RelayCellImpl c = new RelayCellImpl(null, 1, 0, command);
		c.putByteArray(payload);
		c.setLength();
		return RelayCellImpl.createFromCell(null, c);
	}

	@Test
	public void testMultiplexedCommands() {
		for(int c: new int[] { RelayCell.RELAY_BEGIN, RelayCell.RELAY_DATA, RelayCell.RELAY_END, RelayCell.RELAY_CONNECTED,
				RelayCell.RELAY_RESOLVE, RelayCell.RELAY_RESOLVED, RelayCell.RELAY_COMMAND_XOFF, RelayCell.RELAY_COMMAND_XON }) {
			assertTrue(ConfluxCells.isMultiplexed(c));
		}
		for(int c: new int[] { RelayCell.RELAY_SENDME, RelayCell.RELAY_BEGIN_DIR, RelayCell.RELAY_DROP, RelayCell.RELAY_EXTEND2,
				RelayCell.RELAY_COMMAND_CONFLUX_LINK, RelayCell.RELAY_COMMAND_CONFLUX_SWITCH, RelayCell.RELAY_COMMAND_PADDING_NEGOTIATE }) {
			assertFalse(ConfluxCells.isMultiplexed(c));
		}
		assertEquals(ConfluxCells.ALG_MINRTT, ConfluxCells.algorithmFor(ConfluxCells.UX_MIN_LATENCY));
		assertEquals(ConfluxCells.ALG_LOWRTT, ConfluxCells.algorithmFor(ConfluxCells.UX_HIGH_THROUGHPUT));
		assertEquals(ConfluxCells.UX_HIGH_THROUGHPUT, ConfluxCells.uxFromName("throughput"));
		assertEquals(-1, ConfluxCells.uxFromName("fast"));
	}

	@Test(timeout = 20000)
	public void testLinking() throws InterruptedException {
		final FakeRelay relayA = new FakeRelay(3);
		final FakeRelay relayB = new FakeRelay(3);
		final TestOwner owner = new TestOwner();
		final ConfluxSet set = newSet(relayA, owner);
		final CircuitManagerImpl manager = manager();
		final ExitCircuitImpl legA = buildLeg(manager, set, relayA);
		final ExitCircuitImpl legB = buildLeg(manager, set, relayB);
		relayA.drain();
		relayB.drain();
		final ByteBuffer a = body(received(relayA, RelayCell.RELAY_COMMAND_CONFLUX_LINK).get(0));
		final ByteBuffer b = body(received(relayB, RelayCell.RELAY_COMMAND_CONFLUX_LINK).get(0));
		final byte[] la = new byte[ConfluxCells.LINK_LEN];
		final byte[] lb = new byte[ConfluxCells.LINK_LEN];
		a.get(la);
		b.get(lb);
		// Version 1, the same nonce, sequence numbers 0, "throughput"
		assertArrayEquals(la, lb);
		assertArrayEquals(linkPayload(new byte[ConfluxCells.NONCE_LEN], 0, 0, ConfluxCells.UX_HIGH_THROUGHPUT), la);

		assertFalse(legA.canHandleExitTo(new PredictedPortTarget(80)));
		answerLink(relayA);
		assertFalse(set.isLinked());
		assertEquals(1, received(relayA, RelayCell.RELAY_COMMAND_CONFLUX_LINKED_ACK).size());
		answerLink(relayB);
		assertTrue(set.isLinked());
		assertEquals(1, received(relayB, RelayCell.RELAY_COMMAND_CONFLUX_LINKED_ACK).size());
		assertEquals(1, owner.linked.get());
		assertNull(relayA.getFailure());
		assertNull(relayB.getFailure());

		final ExitCircuitImpl streams = set.getStreamCircuit();
		final ExitCircuitImpl other = (streams == legA) ? legB : legA;
		assertTrue(streams.isConnected() && other.isConnected());
		assertFalse(other.canHandleExitTo(new PredictedPortTarget(80)));
		assertFalse(streams.isConfluxSecondaryLeg());
		assertTrue(other.isConfluxSecondaryLeg());
		assertEquals(1, streams.getInfo().getConfluxLegs().size());
		assertTrue(streams.getInfo().isConflux());
		assertFalse(other.getInfo().isConflux());
	}

	@Test(timeout = 20000)
	public void testLinkedWithAnotherNonceClosesTheLeg() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final TestOwner owner = new TestOwner();
		final ConfluxSet set = newSet(relay, owner);
		final ExitCircuitImpl leg = buildLeg(manager(), set, relay);
		relay.drain();
		final byte[] other = new byte[ConfluxCells.NONCE_LEN];
		other[0] = 1;
		relay.sendBackward(EXIT, RelayCell.RELAY_COMMAND_CONFLUX_LINKED, 0, linkPayload(other, 0, 0, 1));
		relay.drain();
		assertFalse(leg.isConnected());
		// The leg is replaced
		assertEquals(1, owner.launches.get());
	}

	@Test(timeout = 20000)
	public void testLinkedFromAMiddleHopClosesTheLeg() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final ConfluxSet set = newSet(relay, new TestOwner());
		final ExitCircuitImpl leg = buildLeg(manager(), set, relay);
		relay.drain();
		relay.sendBackward(1, RelayCell.RELAY_COMMAND_CONFLUX_LINKED, 0, linkPayload(new byte[ConfluxCells.NONCE_LEN], 0, 0, 1));
		relay.drain();
		assertFalse(leg.isConnected());
	}

	@Test(timeout = 20000)
	public void testUnsolicitedConfluxCellsCloseTheCircuit() throws InterruptedException {
		// SWITCH before the set is linked, and on a circuit with no set
		final FakeRelay relay = new FakeRelay(3);
		final ConfluxSet set = newSet(relay, new TestOwner());
		final ExitCircuitImpl leg = buildLeg(manager(), set, relay);
		relay.sendBackward(EXIT, RelayCell.RELAY_COMMAND_CONFLUX_SWITCH, 0, switchPayload(1));
		relay.drain();
		assertFalse(leg.isConnected());

		final FakeRelay plain = new FakeRelay(3);
		final CircuitImpl c = CongestionControlTest.buildExitCircuit(plain);
		plain.sendBackward(EXIT, RelayCell.RELAY_COMMAND_CONFLUX_LINKED, 0, linkPayload(new byte[ConfluxCells.NONCE_LEN], 0, 0, 1));
		plain.drain();
		assertFalse(c.isConnected());
	}

	@Test(timeout = 20000)
	public void testFailedLegsAreReplacedThenTheSetGivesUp() throws InterruptedException {
		final FakeRelay relay = new FakeRelay(3);
		final TestOwner owner = new TestOwner();
		final ConfluxSet set = newSet(relay, owner);
		// Two legs launched by the pool
		assertTrue(set.takeLaunch());
		assertTrue(set.takeLaunch());
		for(int i = 0; i < 4; i++) {
			final ExitCircuitImpl leg = new ExitCircuitImpl(manager(), relay.router(EXIT));
			set.addLeg(leg);
			leg.notifyCircuitBuildStart();
			leg.notifyCircuitBuildFailed();
		}
		// 2 + 3 retries: three replacements, then the set closes
		assertEquals(3, owner.launches.get());
		assertTrue(set.isClosed());
		assertEquals(1, owner.closed.get());
	}

	@Test(timeout = 20000)
	public void testCellsAreDeliveredInSequence() throws Exception {
		final Linked l = new Linked();
		final ExitCircuitImpl streams = l.streamLeg();
		final ExitCircuitImpl other = (streams == l.legA) ? l.legB : l.legA;
		final StreamImpl stream = streams.createNewStream();
		final int id = stream.getStreamId();
		final FakeRelay rs = l.relayOf(streams);
		final FakeRelay ro = l.relayOf(other);

		// Sequence 2 comes first, on the other leg, after a SWITCH
		ro.sendBackward(EXIT, RelayCell.RELAY_COMMAND_CONFLUX_SWITCH, 0, switchPayload(1));
		ro.sendBackward(EXIT, RelayCell.RELAY_DATA, id, "two".getBytes("US-ASCII"));
		ro.drain();
		assertEquals(1, l.set.getOutOfOrderCount());
		assertEquals(0, stream.getInputStream().available());
		// Then 1, on the streams' leg: both are delivered, in order
		rs.sendBackward(EXIT, RelayCell.RELAY_DATA, id, "one".getBytes("US-ASCII"));
		rs.drain();
		assertEquals(0, l.set.getOutOfOrderCount());
		assertEquals(2, l.set.getLastSeqDelivered());
		final byte[] got = new byte[6];
		final InputStream in = stream.getInputStream();
		int off = 0;
		while(off < 6) {
			off += in.read(got, off, 6 - off);
		}
		assertEquals("onetwo", new String(got, "US-ASCII"));
		assertTrue(streams.isConnected() && other.isConnected());
	}

	@Test(timeout = 20000)
	public void testASequenceNumberDeliveredTwiceClosesTheLeg() throws Exception {
		final Linked l = new Linked();
		final ExitCircuitImpl streams = l.streamLeg();
		final ExitCircuitImpl other = (streams == l.legA) ? l.legB : l.legA;
		final int id = streams.createNewStream().getStreamId();
		l.relayOf(streams).sendBackward(EXIT, RelayCell.RELAY_DATA, id, new byte[10]);
		l.relayOf(streams).drain();
		// The other leg's next cell would be sequence 1 again
		l.relayOf(other).sendBackward(EXIT, RelayCell.RELAY_DATA, id, new byte[10]);
		l.relayOf(other).drain();
		// As Tor, the leg it came on is closed; nothing was lost with it, so the set goes on
		assertFalse(other.isConnected());
		assertTrue(l.set.isLinked());
		assertTrue(streams.isConnected());
	}

	@Test(timeout = 20000)
	public void testStreamCellsFromAMiddleHopCloseTheLeg() throws Exception {
		final Linked l = new Linked();
		final ExitCircuitImpl streams = l.streamLeg();
		final int id = streams.createNewStream().getStreamId();
		l.relayOf(streams).sendBackward(1, RelayCell.RELAY_DATA, id, new byte[10]);
		l.relayOf(streams).drain();
		assertFalse(streams.isConnected());
		assertTrue(l.set.isClosed());
	}

	/*
	 * Data sent over both legs: the exits, reading SWITCH and counting cells
	 * as Tor does, see every sequence number once.  The exits ask for
	 * throughput (the client then sends by "lowest RTT of the legs that can
	 * send") and hold back their SENDMEs, so that the window of the first
	 * leg fills (124 cells) and the set moves to the other.
	 */
	@Test(timeout = 30000)
	public void testSendingOverBothLegs() throws Exception {
		final Linked l = new Linked(ConfluxCells.UX_HIGH_THROUGHPUT);
		final ExitCircuitImpl streams = l.streamLeg();
		final ExitCircuitImpl other = (streams == l.legA) ? l.legB : l.legA;
		l.relayA.hops.get(EXIT).answerSendmes = false;
		l.relayB.hops.get(EXIT).answerSendmes = false;
		final StreamImpl stream = streams.createNewStream();
		final OutputStream out = stream.getOutputStream();
		final int cells = 200;
		for(int i = 0; i < cells; i++) {
			out.write(new byte[PAYLOAD]);
			out.flush();
		}
		l.relayA.drain();
		l.relayB.drain();
		assertNull(l.relayA.getFailure());
		assertNull(l.relayB.getFailure());

		final List<Long> seqs = new ArrayList<Long>();
		int switches = 0;
		for(FakeRelay r: new FakeRelay[] { l.relayA, l.relayB }) {
			long seq = 0;
			for(RelayCell c: received(r, -1)) {
				if(c.getRelayCommand() == RelayCell.RELAY_COMMAND_CONFLUX_SWITCH) {
					seq += body(c).getInt() & 0xFFFFFFFFL;
					switches++;
				} else if(ConfluxCells.isMultiplexed(c.getRelayCommand())) {
					seq++;
					seqs.add(seq);
				}
			}
		}
		assertEquals(cells, seqs.size());
		java.util.Collections.sort(seqs);
		for(int i = 0; i < cells; i++) {
			assertEquals(Long.valueOf(i + 1), seqs.get(i));
		}
		assertTrue("switches "+ switches, switches >= 1);
		assertTrue(received(l.relayOf(other), RelayCell.RELAY_DATA).size() > 0);
		assertTrue(received(l.relayOf(streams), RelayCell.RELAY_DATA).size() > 0);
	}

	/* The exits ask for low latency: the client keeps to the leg of the lowest RTT, and waits for its window */
	@Test(timeout = 20000)
	public void testLowLatencyKeepsToOneLeg() throws Exception {
		final Linked l = new Linked(ConfluxCells.UX_MIN_LATENCY);
		final StreamImpl stream = l.streamLeg().createNewStream();
		for(int i = 0; i < 50; i++) {
			stream.getOutputStream().write(new byte[PAYLOAD]);
			stream.getOutputStream().flush();
		}
		l.relayA.drain();
		l.relayB.drain();
		final int a = received(l.relayA, RelayCell.RELAY_DATA).size();
		final int b = received(l.relayB, RelayCell.RELAY_DATA).size();
		assertEquals(50, a + b);
		assertTrue(a == 0 || b == 0);
		assertEquals(0, received(l.relayA, RelayCell.RELAY_COMMAND_CONFLUX_SWITCH).size()
				+ received(l.relayB, RelayCell.RELAY_COMMAND_CONFLUX_SWITCH).size(), 1);
	}

	@Test(timeout = 20000)
	public void testLosingTheOtherLegKeepsTheSet() throws Exception {
		final Linked l = new Linked();
		final ExitCircuitImpl streams = l.streamLeg();
		final ExitCircuitImpl other = (streams == l.legA) ? l.legB : l.legA;
		final StreamImpl stream = streams.createNewStream();
		other.destroyCircuit();
		assertTrue(l.set.isLinked());
		assertEquals(1, l.set.getLegCount());
		assertTrue(streams.isConnected());
		// The streams go on over the remaining leg
		stream.getOutputStream().write(new byte[10]);
		stream.getOutputStream().flush();
		l.relayOf(streams).drain();
		assertEquals(1, received(l.relayOf(streams), RelayCell.RELAY_DATA).size());
	}

	@Test(timeout = 20000)
	public void testLosingTheStreamsLegClosesTheSet() throws Exception {
		final Linked l = new Linked();
		final ExitCircuitImpl streams = l.streamLeg();
		final ExitCircuitImpl other = (streams == l.legA) ? l.legB : l.legA;
		streams.destroyCircuit();
		assertTrue(l.set.isClosed());
		assertFalse(other.isConnected());
		assertEquals(1, l.owner.closed.get());
	}

	/*
	 * On the public network a leg often fails before its first hop is made
	 * (a guard that cannot be reached) and is replaced.  The leg that
	 * failed has no hops: choosing the leg to send on asked it for its exit
	 * hop, and every stream on the set failed with an exception that
	 * nothing caught, which on Android ended the application.
	 */
	@Test(timeout = 20000)
	public void testASetWithAReplacedLegCarriesStreams() throws Exception {
		final FakeRelay relayA = new FakeRelay(3);
		final FakeRelay relayB = new FakeRelay(3);
		final TestOwner owner = new TestOwner();
		final ConfluxSet set = newSet(relayA, owner);
		final CircuitManagerImpl manager = manager();
		final ExitCircuitImpl failed = new ExitCircuitImpl(manager, relayA.router(EXIT));
		assertTrue(set.takeLaunch());
		set.addLeg(failed);
		failed.notifyCircuitBuildStart();
		failed.notifyCircuitBuildFailed();
		assertEquals(1, owner.launches.get());

		buildLeg(manager, set, relayA);
		buildLeg(manager, set, relayB);
		answerLink(relayA);
		answerLink(relayB);
		assertTrue(set.isLinked());
		final StreamImpl stream = set.getStreamCircuit().createNewStream();
		stream.getOutputStream().write(new byte[10]);
		stream.getOutputStream().flush();
		relayA.drain();
		relayB.drain();
		assertEquals(1, received(relayA, RelayCell.RELAY_DATA).size() + received(relayB, RelayCell.RELAY_DATA).size());
	}

	/* A TorException while a stream is opened is a failure of the circuit, to be retried on another */
	@Test(timeout = 20000)
	public void testAnErrorWhileOpeningIsAFailureOfTheCircuit() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final ExitCircuitImpl leg = buildLeg(manager(), newSet(relay, new TestOwner()), relay);
		try {
			leg.processStreamOpenException(new com.subgraph.orchid.TorException("Conflux set closed"));
			org.junit.Assert.fail("expected StreamConnectFailedException");
		} catch(com.subgraph.orchid.StreamConnectFailedException e) {
			assertTrue(e.isCircuitClosed());
			assertTrue(e.isReasonRetryable());
		}
		final RuntimeException bug = new IllegalArgumentException("a bug");
		try {
			leg.processStreamOpenException(bug);
			org.junit.Assert.fail("expected IllegalStateException");
		} catch(IllegalStateException e) {
			assertEquals(bug, e.getCause());
		}
	}

	/* Whatever goes wrong, the task ends the request instead of its thread (on Android, the application) */
	@Test(timeout = 20000)
	public void testAnUnexpectedExceptionCompletesTheRequest() throws Exception {
		final com.subgraph.orchid.ExitCircuit circuit = createNiceMock(com.subgraph.orchid.ExitCircuit.class);
		org.easymock.EasyMock.expect(circuit.openExitStream(org.easymock.EasyMock.anyString(), org.easymock.EasyMock.anyInt(),
				org.easymock.EasyMock.anyLong())).andThrow(new IllegalStateException("a bug"));
		circuit.markForClose();
		replay(circuit);
		final StreamExitRequest request = new StreamExitRequest(new Object(), "example.com", 80);
		new OpenExitStreamTask(circuit, request).run();
		assertTrue(request.isCompleted());
		org.easymock.EasyMock.verify(circuit);
	}

	/* The exit cannot have received anything yet */
	@Test(timeout = 20000)
	public void testLinkedThatCountsWhatWeDidNotSendClosesTheLeg() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final TestOwner owner = new TestOwner();
		final ExitCircuitImpl leg = buildLeg(manager(), newSet(relay, owner), relay);
		relay.sendBackward(EXIT, RelayCell.RELAY_COMMAND_CONFLUX_LINKED, 0, linkPayload(new byte[ConfluxCells.NONCE_LEN], 0, 1, 1));
		relay.drain();
		assertFalse(leg.isConnected());
	}

	/*
	 * With bridges, choosing the path of a leg may wait for minutes.  The
	 * threads that read connections must be able to close the set meanwhile.
	 */
	@Test(timeout = 20000)
	public void testTheSetClosesWhileALegWaitsForItsPath() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final TestOwner owner = new TestOwner();
		final ConfluxSet set = newSet(relay, owner);
		final ExitCircuitImpl leg = new ExitCircuitImpl(manager(), relay.router(EXIT));
		set.addLeg(leg);
		final java.util.concurrent.CountDownLatch waiting = new java.util.concurrent.CountDownLatch(1);
		final com.subgraph.orchid.circuits.path.CircuitPathChooser chooser =
				createNiceMock(com.subgraph.orchid.circuits.path.CircuitPathChooser.class);
		org.easymock.EasyMock.expect(chooser.choosePathForConfluxLeg(org.easymock.EasyMock.<com.subgraph.orchid.Router>anyObject(),
				org.easymock.EasyMock.<java.util.Set<com.subgraph.orchid.Router>>anyObject(),
				org.easymock.EasyMock.<java.util.Set<com.subgraph.orchid.Router>>anyObject())).andStubAnswer(() -> {
			waiting.countDown();
			new java.util.concurrent.CountDownLatch(1).await();
			return null;
		});
		replay(chooser);
		final Thread builder = new Thread(() -> {
			try {
				set.choosePath(chooser, leg);
			} catch(Exception e) {
				// interrupted
			}
		});
		builder.start();
		waiting.await();
		final Thread reader = new Thread(() -> set.close("test"));
		reader.setDaemon(true);
		reader.start();
		reader.join(5000);
		assertFalse("close() waits for the path", reader.isAlive());
		builder.interrupt();
		builder.join();
	}

	/* Cells that arrive on a leg of a closed set are out of sequence: no stream gets them */
	@Test(timeout = 20000)
	public void testAClosedSetDeliversNothing() throws Exception {
		final Linked l = new Linked();
		final ExitCircuitImpl streams = l.streamLeg();
		final StreamImpl stream = streams.createNewStream();
		final java.lang.reflect.Field f = ConfluxSet.class.getDeclaredField("state");
		f.setAccessible(true);
		// Closed, its circuits not yet: between the two steps of close()
		f.set(l.set, ConfluxSet.State.CLOSED);
		l.relayOf(streams).sendBackward(EXIT, RelayCell.RELAY_DATA, stream.getStreamId(), new byte[10]);
		l.relayOf(streams).drain();
		assertEquals(0, stream.getInputStream().available());
		// Nor is anything sent
		streams.sendRelayCell(streams.createRelayCell(RelayCell.RELAY_COMMAND_XOFF, stream.getStreamId(), streams.getFinalCircuitNode()));
		l.relayOf(streams).drain();
		assertEquals(0, received(l.relayOf(streams), RelayCell.RELAY_COMMAND_XOFF).size());
	}

	@Test
	public void testThePoolWaitsAfterAFailedSet() {
		final ConfluxPool pool = new ConfluxPool(new TorConfigImpl(), createNiceMock(Directory.class), null, null, null);
		final FakeRelay relay = new FakeRelay(3);
		assertFalse(pool.isBackingOff());
		final ConfluxSet unwanted = new ConfluxSet(new byte[ConfluxCells.NONCE_LEN], relay.router(EXIT), 2, 3, 0, true, pool);
		unwanted.abandon("retired");
		assertFalse(pool.isBackingOff());
		new ConfluxSet(new byte[ConfluxCells.NONCE_LEN], relay.router(EXIT), 2, 3, 0, true, pool).close("no leg could be linked");
		assertTrue(pool.isBackingOff());
		pool.setLinked(unwanted);
		assertFalse(pool.isBackingOff());
	}
}
