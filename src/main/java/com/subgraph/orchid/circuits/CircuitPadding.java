package com.subgraph.orchid.circuits;

import java.util.List;

import com.subgraph.orchid.Circuit;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.crypto.TorRandom;
import com.subgraph.orchid.data.ProtocolVersions;
import com.subgraph.orchid.logging.Logger;

/**
 * The client side of the two circuit padding machines that Tor runs on
 * onion service circuits (proposal 302, "Hiding onion service clients
 * using padding"; Tor's circuitpadding_machines.c).  They make the start
 * of a client's introduction and rendezvous circuits look like a general
 * circuit to the middle relay's neighbours (the guard, and anyone who sees
 * the guard's traffic): the same cells, then the inbound cells of a
 * download.
 *
 * <ul>
 * <li>Introduction (machine 0): after INTRODUCE1, the client sends
 * PADDING_NEGOTIATE to the second hop, which answers PADDING_NEGOTIATED
 * and then sends 7 to 9 DROP cells, a few milliseconds apart, and a
 * PADDING_NEGOTIATED that stops the machine.  The client sends no padding.
 * The circuit is kept open afterwards, as Tor does, so that it does not
 * close as quickly as introduction circuits do: it is closed with the
 * other dirty circuits.</li>
 * <li>Rendezvous (machine 1): after RENDEZVOUS_ESTABLISHED, the client
 * sends PADDING_NEGOTIATE and, within a millisecond, one DROP cell to the
 * second hop, which answers PADDING_NEGOTIATED and one DROP cell.</li>
 * </ul>
 *
 * Only a second hop that supports Padding=2 takes part.  A DROP cell from
 * another hop, more DROP cells than the machine allows, or a
 * PADDING_NEGOTIATED for no machine of ours still close the circuit, as
 * any cell that could carry a signal does.
 */
public final class CircuitPadding {
	private static final Logger logger = Logger.getInstance(CircuitPadding.class);

	/* Machine numbers, in the order Tor registers them */
	final static int MACHINE_CLIENT_INTRO = 0;
	final static int MACHINE_CLIENT_REND = 1;

	/* circpad_negotiation.trunnel */
	final static int COMMAND_STOP = 1;
	final static int COMMAND_START = 2;
	final static int RESPONSE_OK = 1;
	final static int RESPONSE_ERR = 2;
	final static int NEGOTIATE_LENGTH = 8;

	/* The padding the relay's machines may send (allowed_padding_count) */
	final static int INTRO_MACHINE_MAXIMUM_PADDING = 10;
	final static int REND_MACHINE_MAXIMUM_PADDING = 1;

	/* The hop that runs the relay side of both machines: the second */
	final static int TARGET_HOP = 2;

	private final CircuitImpl circuit;
	private final TorRandom random = new TorRandom();

	/* Guarded by this */
	private int machineCounter;
	private int machine = -1;
	private int machineCtr;
	private CircuitNode target;
	private int dropsAllowed;
	private boolean negotiated;
	private boolean stopped;
	private boolean everStarted;

	CircuitPadding(CircuitImpl circuit) {
		this.circuit = circuit;
	}

	/**
	 * Start the introduction circuit machine, right after INTRODUCE1 was
	 * sent on <code>introductionCircuit</code>.
	 *
	 * @return true if padding was negotiated: then the circuit is left
	 *         open, for the dirty circuit expiry to close.
	 */
	public static boolean startIntroductionPadding(Circuit introductionCircuit) {
		final CircuitPadding p = of(introductionCircuit);
		return p != null && p.start(MACHINE_CLIENT_INTRO);
	}

	/**
	 * Start the rendezvous circuit machine, right after
	 * RENDEZVOUS_ESTABLISHED arrived on <code>rendezvousCircuit</code>.
	 */
	public static boolean startRendezvousPadding(Circuit rendezvousCircuit) {
		final CircuitPadding p = of(rendezvousCircuit);
		return p != null && p.start(MACHINE_CLIENT_REND);
	}

	private static CircuitPadding of(Circuit circuit) {
		return (circuit instanceof CircuitImpl) ? ((CircuitImpl) circuit).getPadding() : null;
	}

	/* Whether padding may be negotiated on the circuit with its second hop */
	private CircuitNode paddingTarget() {
		if(!circuit.isCircuitPaddingEnabled()) {
			return null;
		}
		final List<CircuitNode> nodes = circuit.getNodeList();
		if(nodes.size() < TARGET_HOP) {
			return null;
		}
		final CircuitNode node = nodes.get(TARGET_HOP - 1);
		final Router router = node.getRouter();
		if(router == null) {
			return null;
		}
		final ProtocolVersions protocols = router.getProtocols();
		if(protocols == null || !protocols.supports(ProtocolVersions.PADDING, ProtocolVersions.PADDING_HS_SETUP)) {
			return null;
		}
		return node;
	}

	boolean start(int machineNumber) {
		final CircuitNode node = paddingTarget();
		if(node == null) {
			return false;
		}
		final int ctr;
		synchronized(this) {
			if(machine >= 0 && !stopped) {
				return false;
			}
			// The counter starts at 1: 0 means "any machine"
			machineCounter++;
			if(machineCounter == 0) {
				machineCounter = 1;
			}
			ctr = machineCounter;
			machine = machineNumber;
			machineCtr = ctr;
			target = node;
			dropsAllowed = (machineNumber == MACHINE_CLIENT_INTRO) ? INTRO_MACHINE_MAXIMUM_PADDING : REND_MACHINE_MAXIMUM_PADDING;
			negotiated = false;
			stopped = false;
			everStarted = true;
		}
		logger.debug("Negotiating padding machine "+ machineNumber +" on "+ circuit);
		circuit.sendRelayCell(createNegotiate(COMMAND_START, machineNumber, ctr, node));
		if(machineNumber == MACHINE_CLIENT_REND) {
			sendClientPadding(node);
		}
		return true;
	}

	/*
	 * The rendezvous machine's one padding cell, after a delay drawn from
	 * [0, 1 ms), so that it goes before PADDING_NEGOTIATED comes back.
	 */
	private void sendClientPadding(CircuitNode node) {
		final long delayNanos = random.nextLong(1000000);
		try {
			Thread.sleep(delayNanos / 1000000, (int) (delayNanos % 1000000));
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			return;
		}
		circuit.sendRelayCell(circuit.createRelayCell(RelayCell.RELAY_DROP, 0, node));
	}

	RelayCell createNegotiate(int command, int machineNumber, int ctr, CircuitNode node) {
		final RelayCell cell = circuit.createRelayCell(RelayCell.RELAY_COMMAND_PADDING_NEGOTIATE, 0, node);
		cell.putByte(0);			// version
		cell.putByte(command);
		cell.putByte(machineNumber);
		cell.putByte(0);			// echo_request
		cell.putInt(ctr);
		return cell;
	}

	/**
	 * A DROP cell arrived from <code>source</code>: padding from the relay
	 * side of our machine, within what it may send.
	 *
	 * @return false if no machine of ours explains it.
	 */
	synchronized boolean acceptDrop(CircuitNode source) {
		if(machine < 0 || stopped || source != target || dropsAllowed <= 0) {
			return false;
		}
		dropsAllowed--;
		return true;
	}

	/**
	 * A PADDING_NEGOTIATED cell arrived; its payload is next in the cell.
	 *
	 * @return false if it is malformed, not from the second hop, or for no
	 *         machine we negotiated.
	 */
	boolean processNegotiated(RelayCell cell) {
		if(cell.cellBytesRemaining() < NEGOTIATE_LENGTH) {
			return false;
		}
		final int version = cell.getByte();
		final int command = cell.getByte();
		final int response = cell.getByte();
		final int machineType = cell.getByte();
		final int ctr = cell.getInt();
		if(version != 0 || (command != COMMAND_START && command != COMMAND_STOP)
				|| (response != RESPONSE_OK && response != RESPONSE_ERR)) {
			return false;
		}
		synchronized(this) {
			if(!everStarted || cell.getCircuitNode() != target) {
				return false;
			}
			final boolean ours = machineType == machine && (ctr == 0 || ctr == machineCtr);
			if(command == COMMAND_STOP) {
				// The relay's machine is done (or never ran)
				if(ours) {
					stopped = true;
				}
				return ours || ctr < machineCtr;
			}
			if(!ours || negotiated || stopped) {
				return false;
			}
			if(response == RESPONSE_ERR) {
				logger.info("Middle relay did not accept padding machine "+ machine +" on "+ circuit);
				stopped = true;
			} else {
				negotiated = true;
			}
			return true;
		}
	}

	/* For tests and logs */
	synchronized boolean isActive() {
		return machine >= 0 && !stopped;
	}

	synchronized boolean isNegotiated() {
		return negotiated;
	}
}
