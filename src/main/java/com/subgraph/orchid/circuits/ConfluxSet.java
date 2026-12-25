package com.subgraph.orchid.circuits;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.PriorityQueue;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.locks.ReentrantLock;

import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.cells.RelayCellImpl;
import com.subgraph.orchid.circuits.path.CircuitPathChooser;
import com.subgraph.orchid.circuits.path.PathSelectionFailedException;
import com.subgraph.orchid.logging.Logger;

/**
 * A conflux set (proposal 329): exit circuits, its legs, all to the same
 * exit, linked into one by a nonce.  The cells of streams go over the leg
 * that suits at the time and are put back in order by the other end.
 *
 * As Tor's client: a set of two legs (cfx_num_legs_set) through other
 * guards and middle relays, linked with CONFLUX_LINK, CONFLUX_LINKED and
 * CONFLUX_LINKED_ACK, and used only once every leg is linked.  The streams
 * live on one leg, the owner, which is the circuit applications see; the
 * other legs carry its cells only.  A leg that fails before the set is
 * linked is replaced, up to cfx_max_leg_retry times.  A leg lost later
 * takes the set with it if data may have been lost with it (cfx_del_leg):
 * Orchid, as Tor, does not resend.  The owner leg always does, since the
 * streams are on it.
 *
 * Locks: <code>lock</code> for the legs and the state; <code>sendLock</code>
 * for the sending side (the leg in use and the sequence numbers sent);
 * <code>recvLock</code> for the receiving side, held while cells are
 * delivered to the streams, so that they are in order whatever thread
 * reads them; <code>pathLock</code> while a leg's path is chosen, which can
 * wait for a bridge.  No thread that holds <code>lock</code> takes another
 * of them or sends, none that holds sendLock takes recvLock, and none waits
 * for recvLock that may have a lock of a circuit: under it cells go to
 * streams, which takes the locks of their circuit and of sending.
 *
 * @since 3.5.0
 */
final class ConfluxSet {
	private static final Logger logger = Logger.getInstance(ConfluxSet.class);

	/* More than this out of order and the set is closed (Tor: cfx_max_oooq, without limit by default) */
	final static long MAX_OUT_OF_ORDER_BYTES = 16L * 1024 * 1024;
	/* What a queued cell is reckoned to cost */
	final static int QUEUED_CELL_COST = 640;
	/* A LINKED slower than this: the leg is replaced (Tor: the circuit build timeout) */
	final static long MAX_LINK_RTT_MILLIS = 60 * 1000;

	enum State { BUILDING, LINKED, CLOSED }

	/** The pool that builds sets and their legs. */
	interface Owner {
		/* Build another leg for the set (a first leg too) */
		void launchLeg(ConfluxSet set);
		/* The set is linked: streams may use its owner leg */
		void setLinked(ConfluxSet set);
		/* The set is closed */
		void setClosed(ConfluxSet set);
	}

	static final class Leg {
		final ExitCircuitImpl circuit;
		volatile List<Router> path;
		volatile boolean alive = true;
		volatile long linkSentNanos;
		volatile long linkRttUsec;
		volatile ConfluxCells.Link linked;
		volatile boolean ackSent;
		// sendLock
		volatile long lastSeqSent;
		// recvLock
		volatile long lastSeqRecv;

		Leg(ExitCircuitImpl circuit) {
			this.circuit = circuit;
		}

		CircuitNodeImpl exitNode() {
			return (CircuitNodeImpl) circuit.getFinalCircuitNode();
		}

		boolean isLinkSent() {
			return linkSentNanos != 0;
		}
	}

	private static final class Queued implements Comparable<Queued> {
		final long seq;
		final RelayCell cell;
		Queued(long seq, RelayCell cell) {
			this.seq = seq;
			this.cell = cell;
		}
		public int compareTo(Queued o) {
			return Long.compare(seq, o.seq);
		}
	}

	private final byte[] nonce;
	private final Router exitRouter;
	private final int numLegs;
	private final int maxLaunches;
	private final int desiredUx;
	private final boolean avoidSameGuard;
	private final Owner owner;
	private final long createdAt = System.currentTimeMillis();

	private final Object lock = new Object();
	private final Object pathLock = new Object();
	private final List<Leg> legs = new CopyOnWriteArrayList<Leg>();
	private volatile State state = State.BUILDING;
	private volatile ExitCircuitImpl streamLeg;
	private int launches;
	private volatile String closeReason;
	private volatile boolean wasLinked;
	private volatile boolean abandoned;

	private final ReentrantLock sendLock = new ReentrantLock();
	private volatile Leg currentLeg;
	private volatile Leg previousLeg;
	private volatile int algorithm = ConfluxCells.ALG_LOWRTT;
	private final Object windowSignal = new Object();
	private long windowEpoch;

	private final ReentrantLock recvLock = new ReentrantLock();
	private long lastSeqDelivered;
	private final PriorityQueue<Queued> outOfOrder = new PriorityQueue<Queued>();
	private long outOfOrderBytes;

	ConfluxSet(byte[] nonce, Router exitRouter, int numLegs, int maxRetries, int desiredUx, boolean avoidSameGuard, Owner owner) {
		if(nonce.length != ConfluxCells.NONCE_LEN) {
			throw new IllegalArgumentException("nonce length");
		}
		this.nonce = nonce.clone();
		this.exitRouter = exitRouter;
		this.numLegs = numLegs;
		this.maxLaunches = numLegs + maxRetries;
		this.desiredUx = desiredUx;
		this.avoidSameGuard = avoidSameGuard;
		this.owner = owner;
	}

	Router getExitRouter() {
		return exitRouter;
	}

	State getState() {
		return state;
	}

	boolean isLinked() {
		return state == State.LINKED;
	}

	/* Whether the set is linked or was before it closed: its circuits carry no cells of streams but the set's */
	boolean wasLinked() {
		return wasLinked;
	}

	/* Whether it was closed because it was not wanted any more, rather than for a failure */
	boolean isAbandoned() {
		return abandoned;
	}

	boolean isClosed() {
		return state == State.CLOSED;
	}

	long getCreatedAt() {
		return createdAt;
	}

	String getCloseReason() {
		return closeReason;
	}

	/* The leg the streams are on, once linked */
	ExitCircuitImpl getStreamCircuit() {
		return streamLeg;
	}

	/* Whether streams may be opened on this circuit: the owner of a linked set */
	boolean acceptsStreamsOn(CircuitImpl circuit) {
		return state == State.LINKED && streamLeg == circuit;
	}

	/* A leg that is not the owner of a linked set: it follows the owner's life */
	boolean isSecondary(CircuitImpl circuit) {
		return !acceptsStreamsOn(circuit);
	}

	int getLegCount() {
		int n = 0;
		for(Leg l: legs) {
			if(l.alive) {
				n++;
			}
		}
		return n;
	}

	/* The paths of the legs other than the owner, for CircuitInfo */
	List<List<Router>> getOtherLegPaths(CircuitImpl circuit) {
		final List<List<Router>> result = new ArrayList<List<Router>>();
		for(Leg l: legs) {
			if(!l.alive || l.circuit == circuit) {
				continue;
			}
			if(l.path != null) {
				result.add(l.path);
			} else {
				final List<Router> p = new ArrayList<Router>();
				for(CircuitNode n: l.circuit.getNodeList()) {
					if(n.getRouter() != null) {
						p.add(n.getRouter());
					}
				}
				result.add(p);
			}
		}
		return result;
	}

	/* Whether to build another leg, and count it: false once the launches are used up */
	boolean takeLaunch() {
		synchronized(lock) {
			if(state != State.BUILDING || launches >= maxLaunches) {
				return false;
			}
			launches++;
			return true;
		}
	}

	/* A new leg, not yet built */
	void addLeg(ExitCircuitImpl circuit) {
		synchronized(lock) {
			legs.add(new Leg(circuit));
			circuit.setConflux(this);
		}
	}

	private Leg findLeg(CircuitImpl circuit) {
		for(Leg l: legs) {
			if(l.circuit == circuit) {
				return l;
			}
		}
		return null;
	}

	/*
	 * The path of a leg: to the exit of the set, through a middle relay
	 * that no other leg uses and, unless there is only one bridge, another
	 * guard (conflux_add_guards_to_exclude_list,
	 * conflux_add_middles_to_exclude_list).
	 */
	List<Router> choosePath(CircuitPathChooser chooser, ExitCircuitImpl circuit) throws InterruptedException, PathSelectionFailedException {
		/*
		 * One leg at a time, so that each sees the relays of the others,
		 * but without lock: with bridges the choice can wait for minutes,
		 * and threads that read connections need lock to go on.
		 */
		synchronized(pathLock) {
			final Set<Router> guards = new HashSet<Router>();
			final Set<Router> middles = new HashSet<Router>();
			for(Leg l: legs) {
				final List<Router> p = l.path;
				if(l.circuit != circuit && p != null && p.size() == 3) {
					if(avoidSameGuard) {
						guards.add(p.get(0));
					}
					middles.add(p.get(1));
				}
			}
			final List<Router> path = chooser.choosePathForConfluxLeg(exitRouter, guards, middles);
			final Leg leg = findLeg(circuit);
			if(leg != null) {
				leg.path = Collections.unmodifiableList(new ArrayList<Router>(path));
			}
			return path;
		}
	}

	/*
	 * A leg was built: send CONFLUX_LINK, unless the exit did not take
	 * congestion control, without which it refuses conflux.
	 */
	void legBuilt(ExitCircuitImpl circuit) {
		final Leg leg = findLeg(circuit);
		if(leg == null || !leg.alive || state != State.BUILDING) {
			// The set closed while the leg was being built
			circuit.destroyCircuit();
			return;
		}
		if(!leg.exitNode().usesCongestionControl()) {
			logger.info("Conflux leg "+ circuit +" has no congestion control with the exit; closing the set");
			close("no congestion control with the exit");
			return;
		}
		final RelayCell link = circuit.createRelayCell(RelayCell.RELAY_COMMAND_CONFLUX_LINK, 0, leg.exitNode());
		ConfluxCells.putLink(link, new ConfluxCells.Link(nonce, 0, 0, desiredUx));
		leg.linkSentNanos = System.nanoTime();
		circuit.sendRelayCellToFinalNode(link);
	}

	/*
	 * CONFLUX_LINKED from the exit of a leg (the caller checked the hop).
	 * False if it breaks the protocol: no LINK was sent, the leg is linked
	 * already, the nonce is another (conflux_process_linked).
	 */
	boolean processLinked(CircuitImpl circuit, RelayCell cell) {
		final Leg leg = findLeg(circuit);
		if(leg == null) {
			return true;	// closed meanwhile
		}
		if(!leg.isLinkSent() || leg.linked != null) {
			return false;
		}
		final ConfluxCells.Link link = ConfluxCells.parseLink(cell);
		if(link == null || !link.hasNonce(nonce)) {
			return false;
		}
		if(link.lastSeqnoRecv != 0) {
			// More than we sent, which is nothing yet (as Tor 0.4.9.14, bug 41328)
			return false;
		}
		final long rttUsec = Math.max(1, (System.nanoTime() - leg.linkSentNanos) / 1000);
		if(rttUsec > MAX_LINK_RTT_MILLIS * 1000) {
			logger.info("Conflux leg "+ circuit +" linked too slowly; replacing it");
			circuit.markForClose();
			return true;
		}
		synchronized(lock) {
			if(!leg.alive || state != State.BUILDING) {
				return true;
			}
			leg.linkRttUsec = rttUsec;
			leg.linked = link;
		}
		// Not with lock held: a send that fails closes the circuit
		sendLinkedAck(leg);
		synchronized(lock) {
			leg.ackSent = true;
			if(state != State.BUILDING || !allLinked()) {
				return true;
			}
			finishLinking(link);
		}
		owner.setLinked(this);
		return true;
	}

	private void sendLinkedAck(Leg leg) {
		final RelayCell ack = leg.circuit.createRelayCell(RelayCell.RELAY_COMMAND_CONFLUX_LINKED_ACK, 0, leg.exitNode());
		leg.circuit.sendRelayCellToFinalNode(ack);
	}

	/* Called with lock held */
	private boolean allLinked() {
		int n = 0;
		for(Leg l: legs) {
			if(l.alive) {
				if(!l.ackSent) {
					return false;
				}
				n++;
			}
		}
		return n >= numLegs;
	}

	/*
	 * Called with lock held.  The sequence numbers start where the exit
	 * says (cfx_add_leg); the client sends as the exit's last LINKED asks.
	 */
	private void finishLinking(ConfluxCells.Link last) {
		// Nothing is sent or received over the set before it is linked
		for(Leg l: legs) {
			if(l.alive) {
				l.lastSeqRecv = l.linked.lastSeqnoSent;
				l.lastSeqSent = l.linked.lastSeqnoRecv;
			}
		}
		algorithm = ConfluxCells.algorithmFor(last.desiredUx);
		for(Leg l: legs) {
			if(l.alive) {
				streamLeg = l.circuit;
				break;
			}
		}
		wasLinked = true;
		state = State.LINKED;
		logger.debug("Conflux set to "+ exitRouter.getNickname() +" linked with "+ getLegCount() +" legs");
	}

	/*
	 * A leg failed to build or was closed.  Before the set is linked
	 * another leg is built in its place; after, the set goes on without it
	 * unless data may have been lost with it (cfx_del_leg): data in flight
	 * on it, the highest sequence number sent or received, the leg in use,
	 * or the streams' leg.
	 */
	void legClosed(CircuitImpl circuit) {
		boolean relaunch = false;
		String teardown = null;
		synchronized(lock) {
			final Leg leg = findLeg(circuit);
			if(leg == null || !leg.alive) {
				return;
			}
			leg.alive = false;
			// Out of the set: a leg that failed to build may not even have an exit hop
			legs.remove(leg);
			if(state == State.CLOSED) {
				return;
			}
			if(state == State.BUILDING) {
				relaunch = true;
			} else {
				teardown = teardownReason(leg);
			}
		}
		if(teardown != null) {
			close(teardown);
		} else if(relaunch) {
			if(takeLaunch()) {
				owner.launchLeg(this);
			} else {
				close("no leg could be linked");
			}
		} else {
			wakeSenders();
		}
	}

	/* Called with lock held; null to go on without the leg */
	private String teardownReason(Leg leg) {
		if(leg.circuit == streamLeg) {
			return "the leg of the streams closed";
		}
		if(getLegCount() == 0) {
			return "no leg left";
		}
		final CongestionControl cc = leg.exitNode().getCongestionControl();
		if(cc != null && leg.exitNode().inflightCells() >= cc.sendmeInc) {
			return "a leg closed with data in flight";
		}
		long maxSent = 0, maxRecv = 0;
		for(Leg l: legs) {
			if(l.alive) {
				maxSent = Math.max(maxSent, l.lastSeqSent);
				maxRecv = Math.max(maxRecv, l.lastSeqRecv);
			}
		}
		if(maxSent < leg.lastSeqSent || maxRecv < leg.lastSeqRecv) {
			return "a leg with the last data closed";
		}
		// Not under sendLock: a sender that holds it may be closing this very leg
		if(currentLeg == leg) {
			return "the leg in use closed";
		}
		return null;
	}

	/*
	 * Close every leg.  Streams on the owner leg end with it.  Not called
	 * with any lock held.
	 */
	void close(String reason) {
		final List<Leg> toClose;
		synchronized(lock) {
			if(state == State.CLOSED) {
				return;
			}
			state = State.CLOSED;
			closeReason = reason;
			toClose = new ArrayList<Leg>(legs);
		}
		logger.debug("Closing conflux set to "+ exitRouter.getNickname() +": "+ reason);
		clearQueueIfClosed();
		wakeSenders();
		for(Leg l: toClose) {
			l.alive = false;
			l.circuit.destroyCircuit();
		}
		owner.setClosed(this);
	}

	/* Close a set that is not needed any more */
	void abandon(String reason) {
		abandoned = true;
		close(reason);
	}

	/*
	 * Drop the cells of a closed set that wait for others.  Without waiting
	 * for recvLock: whoever has it does this after letting it go.
	 */
	private void clearQueueIfClosed() {
		if(state == State.CLOSED && recvLock.tryLock()) {
			try {
				outOfOrder.clear();
				outOfOrderBytes = 0;
			} finally {
				recvLock.unlock();
			}
		}
	}

	/* Close the set if a leg's LINKED is late; true if it was */
	boolean closeIfLinkLate(long maxWaitMillis) {
		if(state != State.BUILDING) {
			return false;
		}
		final long now = System.nanoTime();
		for(Leg l: legs) {
			if(l.alive && l.isLinkSent() && l.linked == null && (now - l.linkSentNanos) / 1000000 > maxWaitMillis) {
				l.circuit.markForClose();
				return true;
			}
		}
		return false;
	}

	/* ---- sending ---- */

	/*
	 * Send a cell of a stream (ConfluxCells#isMultiplexed) over the leg
	 * chosen for it, with CONFLUX_SWITCH before it if the leg is not the
	 * last one used.  DATA waits until a leg's congestion window has room;
	 * other cells go on the current leg if none has.
	 */
	void send(RelayCell cell) {
		send(cell, null);
	}

	/* With the stream that sends the cell, or null: false if it ended before a leg had room (3.6.0) */
	boolean send(RelayCell cell, SendWait stream) {
		final boolean isData = cell.getRelayCommand() == RelayCell.RELAY_DATA;
		while(true) {
			if(state == State.CLOSED) {
				if(!isData) {
					return true;		// its stream is closing too
				}
				throw new TorException("Conflux set closed: "+ closeReason);
			}
			final long epoch;
			sendLock.lock();
			try {
				Leg leg = chooseLeg();
				if(leg == null && !isData) {
					leg = currentLeg;
				}
				if(leg != null) {
					sendOn(leg, cell);
					return true;
				}
				synchronized(windowSignal) {
					epoch = windowEpoch;
				}
			} finally {
				sendLock.unlock();
			}
			if(stream != null && stream.millisLeft() < 0) {
				return false;
			}
			synchronized(windowSignal) {
				try {
					while(epoch == windowEpoch && state != State.CLOSED && (stream == null || stream.millisLeft() >= 0)) {
						windowSignal.wait(1000);
					}
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					throw new TorException("Thread interrupted while waiting for a conflux leg");
				}
			}
		}
	}

	/* A leg's window opened, or the legs changed */
	void wakeSenders() {
		synchronized(windowSignal) {
			windowEpoch++;
			windowSignal.notifyAll();
		}
	}

	/* Called with sendLock held */
	private Leg chooseLeg() {
		if(currentLeg == null || !currentLeg.alive) {
			currentLeg = firstLeg();
			if(currentLeg == null) {
				return null;
			}
		}
		Leg best = null;
		long bestRtt = Long.MAX_VALUE;
		if(algorithm == ConfluxCells.ALG_MINRTT) {
			// The leg of the lowest RTT, if it can send (conflux_decide_circ_minrtt)
			for(Leg l: legs) {
				if(!l.alive) {
					continue;
				}
				final long rtt = rttUsec(l);
				if(rtt > 0 && rtt < bestRtt) {
					best = l;
					bestRtt = rtt;
				}
			}
			return (best != null && readyToSend(best)) ? best : null;
		}
		// Of the legs that can send, the one of the lowest RTT (conflux_decide_circ_lowrtt)
		for(Leg l: legs) {
			if(!l.alive || !readyToSend(l)) {
				continue;
			}
			final long rtt = rttUsec(l);
			if(rtt > 0 && rtt < bestRtt) {
				best = l;
				bestRtt = rtt;
			}
		}
		return best;
	}

	/* The first leg to use: of the lowest RTT (conflux_pick_first_leg) */
	private Leg firstLeg() {
		Leg best = null;
		for(Leg l: legs) {
			if(l.alive && (best == null || rttUsec(l) < rttUsec(best))) {
				best = l;
			}
		}
		return best;
	}

	private static long rttUsec(Leg l) {
		final long ewma = l.exitNode().ewmaRttUsec();
		return (ewma > 0) ? ewma : l.linkRttUsec;
	}

	private static boolean readyToSend(Leg l) {
		return l.exitNode().hasSendWindow();
	}

	/* Called with sendLock held */
	private void sendOn(Leg leg, RelayCell cell) {
		if(leg != currentLeg) {
			previousLeg = currentLeg;
			currentLeg = leg;
			if(leg.lastSeqSent > previousLeg.lastSeqSent) {
				failSending("a leg is ahead of the one before it");
			}
			final long relative = previousLeg.lastSeqSent - leg.lastSeqSent;
			if(relative > 0xFFFFFFFFL) {
				failSending("sequence numbers too far apart");
			}
			final RelayCell sw = leg.circuit.createRelayCell(RelayCell.RELAY_COMMAND_CONFLUX_SWITCH, 0, leg.exitNode());
			ConfluxCells.putSwitch(sw, relative);
			leg.circuit.getCircuitIO().sendRelayCellDirect(sw, leg.exitNode());
			leg.lastSeqSent = previousLeg.lastSeqSent;
		}
		final CircuitNode node = leg.exitNode();
		final RelayCell out = (cell.getCircuitNode() == node)
				? cell : ((RelayCellImpl) cell).copyFor(node, leg.circuit.getCircuitId());
		leg.circuit.getCircuitIO().sendRelayCellDirect(out, node);
		leg.lastSeqSent++;
	}

	private void failSending(final String reason) {
		// Not with sendLock held
		final Thread t = new Thread(new Runnable() {
			public void run() {
				close(reason);
			}
		}, "Conflux close");
		t.setDaemon(true);
		t.start();
		throw new TorException("Conflux set closed: "+ reason);
	}

	/* ---- receiving ---- */

	/*
	 * CONFLUX_SWITCH from the exit of a leg: the next cell on it comes after
	 * that many more (conflux_process_switch_command).
	 */
	boolean processSwitch(CircuitImpl circuit, RelayCell cell) {
		final long relative = ConfluxCells.parseSwitch(cell);
		if(relative < 0) {
			return false;
		}
		recvLock.lock();
		try {
			final Leg leg = findLeg(circuit);
			if(leg != null) {	// else closed meanwhile
				leg.lastSeqRecv += relative;
			}
		} finally {
			recvLock.unlock();
		}
		return true;
	}

	/*
	 * A cell of a stream from the exit of a leg (the caller checked the hop
	 * and counted the cell for the leg's SENDMEs).  Delivered to the
	 * streams in sequence; a cell that comes early waits for those before
	 * it.  False if it breaks the protocol: a sequence number already
	 * delivered (conflux_process_relay_msg).
	 */
	boolean receive(CircuitImpl circuit, RelayCell cell) {
		String fail = null;
		recvLock.lock();
		try {
			final Leg leg = findLeg(circuit);
			if(leg == null || state == State.CLOSED) {
				return true;
			}
			leg.lastSeqRecv++;
			if(leg.lastSeqRecv == lastSeqDelivered + 1) {
				lastSeqDelivered++;
				deliver(cell);
				drain();
			} else if(leg.lastSeqRecv <= lastSeqDelivered) {
				return false;
			} else if(outOfOrderBytes + QUEUED_CELL_COST > MAX_OUT_OF_ORDER_BYTES) {
				fail = "too many cells out of order";
			} else {
				outOfOrder.add(new Queued(leg.lastSeqRecv, cell));
				outOfOrderBytes += QUEUED_CELL_COST;
			}
		} finally {
			recvLock.unlock();
			clearQueueIfClosed();
		}
		if(fail != null) {
			logger.warn("Closing conflux set to "+ exitRouter.getNickname() +": "+ fail);
			close(fail);
		}
		return true;
	}

	/* Called with recvLock held */
	private void drain() {
		while(!outOfOrder.isEmpty() && outOfOrder.peek().seq == lastSeqDelivered + 1) {
			final Queued q = outOfOrder.poll();
			outOfOrderBytes -= QUEUED_CELL_COST;
			lastSeqDelivered++;
			deliver(q.cell);
		}
	}

	/* Called with recvLock held */
	private void deliver(RelayCell cell) {
		final ExitCircuitImpl streams = streamLeg;
		if(streams != null && state != State.CLOSED) {
			streams.getCircuitIO().deliverOrderedStreamCell(cell);
		}
	}

	/* Whether the streams' leg has streams that send, for the congestion control of every leg */
	boolean hasSendingStreams() {
		final ExitCircuitImpl streams = streamLeg;
		return streams != null && streams.getCircuitIO() != null && streams.getCircuitIO().hasSendingStreamsForConflux();
	}

	/* For tests */
	long getLastSeqDelivered() {
		recvLock.lock();
		try {
			return lastSeqDelivered;
		} finally {
			recvLock.unlock();
		}
	}

	int getOutOfOrderCount() {
		recvLock.lock();
		try {
			return outOfOrder.size();
		} finally {
			recvLock.unlock();
		}
	}

	List<Leg> getLegsForTests() {
		return legs;
	}

	public String toString() {
		return "[Conflux set exit="+ exitRouter.getNickname() +" legs="+ getLegCount() +" state="+ state +"]";
	}
}
