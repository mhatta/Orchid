package com.subgraph.orchid.circuits;

import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Queue;

import com.subgraph.orchid.Cell;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.cells.RelayCellFormatV1;
import com.subgraph.orchid.crypto.CounterGaloisOnion;
import com.subgraph.orchid.logging.SafeLogging;
import com.subgraph.orchid.misc.Utils;

public class CircuitNodeImpl implements CircuitNode {
	
	public static CircuitNode createAnonymous(CircuitNode previous, byte[] keyMaterial, byte[] verifyDigest) {
		return createNode(null, previous, keyMaterial, verifyDigest);
	}

	/**
	 * Create the anonymous (router-less) virtual hop representing a v3 onion
	 * service at the far end of a rendezvous circuit.  The key material is the
	 * output of the hs-ntor key expansion (Df | Db | Kf | Kb, SHA3-256/AES-256).
	 */
	public static CircuitNode createAnonymousHSV3(CircuitNode previous, byte[] keyMaterial) {
		return createAnonymousHSV3(previous, keyMaterial, null, 0);
	}

	/**
	 * The same, with congestion control when <code>params</code> is not
	 * null: the client asked for it in INTRODUCE1, and the service's
	 * descriptor gave the SENDME increment.
	 */
	public static CircuitNode createAnonymousHSV3(CircuitNode previous, byte[] keyMaterial, CongestionControlParameters params, int sendmeInc) {
		final CircuitNodeCryptoState cs = CircuitNodeCryptoState.createFromHSV3KeyMaterial(keyMaterial);
		final CircuitNodeImpl node = new CircuitNodeImpl(null, previous, cs);
		if(params != null && sendmeInc > 0) {
			node.enableCongestionControl(params, sendmeInc);
		}
		return node;
	}
	
	public static CircuitNode createFirstHop(Router r, byte[] keyMaterial, byte[] verifyDigest) {
		return createNode(r, null, keyMaterial, verifyDigest);
	}
	
	public static CircuitNode createNode(Router r, CircuitNode previous, byte[] keyMaterial, byte[] verifyDigest) {
		final CircuitNodeCryptoState cs = CircuitNodeCryptoState.createFromKeyMaterial(keyMaterial, verifyDigest);
		return new CircuitNodeImpl(r, previous, cs);
	}

	/** The key material of a hop with Counter Galois Onion: the forward state (K | N), then the backward one. */
	public final static int CGO_KEY_MATERIAL_SIZE = 2 * CounterGaloisOnion.STATE_SEED_LEN;

	/**
	 * A hop whose relay cells are encrypted with Counter Galois Onion
	 * (proposal 359), from the first CGO_KEY_MATERIAL_SIZE bytes the
	 * handshake's KDF gave.
	 */
	static CircuitNodeImpl createCgoNode(Router r, CircuitNode previous, byte[] keyMaterial) {
		return new CircuitNodeImpl(r, previous, new CounterGaloisOnion(keyMaterial, 0),
				new CounterGaloisOnion(keyMaterial, CounterGaloisOnion.STATE_SEED_LEN));
	}

	final static int CIRCWINDOW_START = 1000;
	final static int CIRCWINDOW_INCREMENT = 100;

	/*
	 * Authenticated SENDMEs (proposal 289; tor-spec, "Flow control").  The
	 * receiver of a group of CIRCWINDOW_INCREMENT RELAY_DATA cells answers
	 * with a version 1 SENDME whose tag is the running digest, at that
	 * point, of the cells it received.  Relays close a circuit on which a
	 * SENDME of a version below the consensus parameter
	 * sendme_accept_min_version (1 on the current network) arrives, except
	 * on a circuit created with CREATE_FAST.
	 */
	final static int SENDME_VERSION_AUTHENTICATED = 1;
	final static int SENDME_TAG_LEN = 20;

	private final Router router;
	/* The original relay cryptography (tor1), or null with CGO */
	private final CircuitNodeCryptoState cryptoState;
	/* Counter Galois Onion, or null */
	private final CounterGaloisOnion cgoForward;
	private final CounterGaloisOnion cgoBackward;
	/* CGO: the tag of the last cell originated for this hop, under the circuit's send lock */
	private byte[] lastSentTag;
	/* CGO: the tag of the last cell recognized from this hop, in the circuit's reading thread */
	private byte[] lastReceivedTag;
	private final CircuitNode previousNode;

	private final Object windowLock;
	private int packageWindow;
	private int deliverWindow;
	/* Null with the fixed window; set before the hop carries any cell */
	private volatile CongestionControl congestionControl;
	private volatile CongestionControlParameters congestionControlParameters;
	/* The tags of the SENDMEs the relay owes us, oldest first */
	private final Queue<byte[]> expectedSendmeTags = new ArrayDeque<byte[]>();
	
	private CircuitNodeImpl(Router router, CircuitNode previous, CircuitNodeCryptoState cryptoState) {
		this(router, previous, cryptoState, null, null);
	}

	private CircuitNodeImpl(Router router, CircuitNode previous, CounterGaloisOnion forward, CounterGaloisOnion backward) {
		this(router, previous, null, forward, backward);
	}

	private CircuitNodeImpl(Router router, CircuitNode previous, CircuitNodeCryptoState cryptoState,
			CounterGaloisOnion cgoForward, CounterGaloisOnion cgoBackward) {
		previousNode = previous;
		this.router = router;
		this.cryptoState = cryptoState;
		this.cgoForward = cgoForward;
		this.cgoBackward = cgoBackward;
		windowLock = new Object();
		packageWindow = CIRCWINDOW_START;
		deliverWindow = CIRCWINDOW_START;
	}

	public Router getRouter() {
		return router;
	}

	public CircuitNode getPreviousNode() {
		return previousNode;
	}

	@Override
	public boolean usesCounterGaloisOnion() {
		return cgoForward != null;
	}

	@Override
	public int sendmeTagLength() {
		return usesCounterGaloisOnion() ? CounterGaloisOnion.TAG_LEN : SENDME_TAG_LEN;
	}

	@Override
	public void prepareForwardCell(RelayCell cell) {
		if(usesCounterGaloisOnion()) {
			RelayCellFormatV1.fromV0(cell.getCellBytes());
		} else {
			cryptoState.updateForwardDigest(cell);
			cell.setDigest(cryptoState.getForwardDigestBytes());
		}
	}

	@Override
	public void encryptOriginatedCell(RelayCell cell) {
		if(usesCounterGaloisOnion()) {
			lastSentTag = cgoForward.originate(cell.getCommand(), cell.getCellBytes(), Cell.CELL_HEADER_LEN);
		} else {
			cryptoState.encryptForwardCell(cell);
		}
	}

	public void encryptForwardCell(RelayCell cell) {
		if(usesCounterGaloisOnion()) {
			cgoForward.encryptOutbound(cell.getCommand(), cell.getCellBytes(), Cell.CELL_HEADER_LEN);
		} else {
			cryptoState.encryptForwardCell(cell);
		}
	}

	/**
	 * Remove this hop's layer; true if the cell is this hop's.  With CGO, a
	 * cell of this hop is converted to the V0 format.
	 *
	 * @throws TorException if a CGO cell of this hop cannot be read.
	 */
	public boolean decryptBackwardCell(Cell cell) {
		if(!usesCounterGaloisOnion()) {
			return cryptoState.decryptBackwardCell(cell);
		}
		final byte[] tag = cgoBackward.decryptInbound(cell.getCommand(), cell.getCellBytes(), Cell.CELL_HEADER_LEN);
		if(tag == null) {
			return false;
		}
		lastReceivedTag = tag;
		RelayCellFormatV1.toV0(cell.getCellBytes());
		return true;
	}

	public void updateForwardDigest(RelayCell cell) {
		if(!usesCounterGaloisOnion()) {
			cryptoState.updateForwardDigest(cell);
		}
	}

	public byte[] getForwardDigestBytes() {
		return usesCounterGaloisOnion() ? forwardSendmeTag() : cryptoState.getForwardDigestBytes();
	}

	/* The tag that the SENDME acknowledging the last cell sent to this hop will carry */
	private byte[] forwardSendmeTag() {
		if(usesCounterGaloisOnion()) {
			return (lastSentTag == null) ? new byte[CounterGaloisOnion.TAG_LEN] : lastSentTag.clone();
		}
		return sendmeTag(cryptoState.getForwardDigestBytes());
	}

	/* The tag of the SENDME acknowledging the last cell received from this hop */
	private byte[] backwardSendmeTag() {
		if(usesCounterGaloisOnion()) {
			return lastReceivedTag.clone();
		}
		return sendmeTag(cryptoState.getBackwardDigestBytes());
	}

	/**
	 * Use congestion control with this hop (its ntor-v3 reply turned it on),
	 * acknowledging every <code>sendmeInc</code> cells.  Called once, right
	 * after the hop was created.
	 */
	void enableCongestionControl(CongestionControlParameters params, int sendmeInc) {
		synchronized(windowLock) {
			congestionControlParameters = params;
			congestionControl = new CongestionControl(params, sendmeInc);
		}
	}

	@Override
	public boolean usesCongestionControl() {
		return congestionControl != null;
	}

	/* Null with the fixed window */
	CongestionControlParameters getCongestionControlParameters() {
		return congestionControlParameters;
	}

	/* For tests and logs */
	CongestionControl getCongestionControl() {
		return congestionControl;
	}

	/* The number of DATA cells that each circuit level SENDME acknowledges */
	int sendmeIncrement() {
		final CongestionControl cc = congestionControl;
		return (cc == null) ? CIRCWINDOW_INCREMENT : cc.sendmeInc;
	}

	static long nowUsec() {
		return System.nanoTime() / 1000;
	}

	public String toString() {
		if(router != null) {
			return "|"+ SafeLogging.relay(router) + "|";
		} else {
			return "|()|";
		}
	}

	/**
	 * Whether a DATA cell sent or received when the window had the value
	 * <code>windowBefore</code> is the one a SENDME acknowledges: the last
	 * of each group of CIRCWINDOW_INCREMENT cells.
	 */
	static boolean isSendmeAcknowledgedCell(int windowBefore) {
		return windowBefore > 0 && (windowBefore - 1) % CIRCWINDOW_INCREMENT == 0;
	}

	/** The SENDME tag: the first SENDME_TAG_LEN bytes of a running digest. */
	static byte[] sendmeTag(byte[] digest) {
		return Arrays.copyOf(digest, SENDME_TAG_LEN);
	}

	/*
	 * Whether the DATA cell received when the deliver window had the value
	 * windowBefore is the last of a group that a SENDME acknowledges
	 * (Tor's circuit_sendme_cell_is_next): every increment cells counted
	 * from the start of the window.
	 */
	static boolean isSendmeDueOnReceive(int windowBefore, int increment) {
		return windowBefore > 0 && (CIRCWINDOW_START - (windowBefore - 1)) % increment == 0;
	}

	public byte[] dataCellReceived() {
		synchronized(windowLock) {
			if(deliverWindow <= 0) {
				throw new TorException("Circuit deliver window exceeded on "+ this);
			}
			final int increment = sendmeIncrement();
			final boolean due = isSendmeDueOnReceive(deliverWindow, increment);
			deliverWindow--;
			if(!due) {
				return null;
			}
			deliverWindow += increment;
		}
		return backwardSendmeTag();
	}

	/* For conflux: whether a DATA cell may be sent to this hop now */
	boolean hasSendWindow() {
		synchronized(windowLock) {
			return availableSendWindow() > 0;
		}
	}

	/* For conflux: the smoothed RTT of congestion control, 0 if none yet */
	long ewmaRttUsec() {
		synchronized(windowLock) {
			final CongestionControl cc = congestionControl;
			return (cc == null) ? 0 : cc.ewmaRttUsec;
		}
	}

	/* For conflux: the DATA cells sent and not yet acknowledged */
	long inflightCells() {
		synchronized(windowLock) {
			final CongestionControl cc = congestionControl;
			return (cc == null) ? 0 : cc.inflight;
		}
	}

	/* The cells that may be sent now */
	private long availableSendWindow() {
		final CongestionControl cc = congestionControl;
		return (cc == null) ? packageWindow : cc.packageWindow();
	}

	public void waitForSendWindow() {
		waitForSendWindow(null);
	}

	/*
	 * As above, but no longer than the stream that sends has use for it
	 * (3.6.0; stream may be null): false if it ended.
	 */
	boolean waitForSendWindow(SendWait stream) {
		synchronized(windowLock) {
			while(availableSendWindow() <= 0 && !circuitClosed) {
				final long left = (stream == null) ? 0 : stream.millisLeft();
				if(left < 0) {
					return false;
				}
				try {
					windowLock.wait(left);
				} catch (InterruptedException e) {
					throw new TorException("Thread interrupted while waiting for circuit send window");
				}
			}
			return true;
		}
	}

	/* A stream ended: whoever waits to send on it looks again */
	void wakeSenders() {
		synchronized(windowLock) {
			windowLock.notifyAll();
		}
	}

	/* The circuit closed: no SENDME will open the window (3.5.0) */
	private boolean circuitClosed;

	void stopWaitingForSendWindow() {
		synchronized(windowLock) {
			circuitClosed = true;
			windowLock.notifyAll();
		}
	}

	/* takeSendWindow() with congestion control: whether the exit will acknowledge the cell */
	private final static int CC_CELL = 1;
	private final static int CC_ACKNOWLEDGED_CELL = 2;

	public int takeSendWindow() {
		synchronized(windowLock) {
			final CongestionControl cc = congestionControl;
			if(cc != null) {
				if(cc.packageWindow() <= 0) {
					return 0;
				}
				final boolean acknowledged = cc.nextCellIsAcknowledged();
				cc.noteCellSent(nowUsec());
				return acknowledged ? CC_ACKNOWLEDGED_CELL : CC_CELL;
			}
			if(packageWindow <= 0) {
				return 0;
			}
			return packageWindow--;
		}
	}

	public void dataCellSent(int sendWindowBefore) {
		final boolean acknowledged = (congestionControl != null)
				? sendWindowBefore == CC_ACKNOWLEDGED_CELL
				: isSendmeAcknowledgedCell(sendWindowBefore);
		if(!acknowledged) {
			return;
		}
		final byte[] tag = forwardSendmeTag();
		synchronized(windowLock) {
			expectedSendmeTags.add(tag);
		}
	}

	public boolean processSendme(byte[] tag, boolean hasActiveStreams) {
		synchronized(windowLock) {
			final byte[] expected = expectedSendmeTags.poll();
			if(expected == null) {
				// A SENDME for cells that were never sent
				return false;
			}
			if(tag != null && !Utils.constantTimeArrayEquals(expected, tag)) {
				return false;
			}
			final CongestionControl cc = congestionControl;
			if(cc != null) {
				cc.processSendme(nowUsec(), hasActiveStreams);
			} else {
				packageWindow += CIRCWINDOW_INCREMENT;
			}
			windowLock.notifyAll();
			return true;
		}
	}
}
