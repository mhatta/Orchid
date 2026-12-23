package com.subgraph.orchid.circuits;

import java.util.Arrays;

import com.subgraph.orchid.RelayCell;

/**
 * The cells of conflux (proposal 329, tor-spec "Conflux"), as Tor 0.4.8
 * and later send them.
 *
 * <pre>
 * CONFLUX_LINK and CONFLUX_LINKED:
 *     version         [1 byte]   1
 *     nonce           [32 bytes] the same on every leg of a set
 *     last_seqno_sent [8 bytes]
 *     last_seqno_recv [8 bytes]
 *     desired_ux      [1 byte]
 * CONFLUX_LINKED_ACK: empty
 * CONFLUX_SWITCH:
 *     relative_seq    [4 bytes]
 * </pre>
 *
 * @since 3.5.0
 */
public final class ConfluxCells {
	public final static int VERSION = 1;
	public final static int NONCE_LEN = 32;
	/* version, nonce, two sequence numbers, desired_ux */
	public final static int LINK_LEN = 1 + NONCE_LEN + 8 + 8 + 1;

	/* desired_ux values */
	public final static int UX_NO_OPINION = 0;
	public final static int UX_MIN_LATENCY = 1;
	public final static int UX_LOW_MEM_LATENCY = 2;
	public final static int UX_HIGH_THROUGHPUT = 3;
	public final static int UX_LOW_MEM_THROUGHPUT = 4;

	/* How the sender picks the leg of each cell (Tor's conflux_alg_t) */
	final static int ALG_MINRTT = 0;
	final static int ALG_LOWRTT = 1;

	private ConfluxCells() {}

	/** The desired_ux of a ConfluxClientUX value, or -1 for an unknown one. */
	public static int uxFromName(String name) {
		if(name == null) {
			return -1;
		}
		switch(name) {
		case "throughput":
			return UX_HIGH_THROUGHPUT;
		case "latency":
			return UX_MIN_LATENCY;
		case "throughput_lowmem":
			return UX_LOW_MEM_THROUGHPUT;
		case "latency_lowmem":
			return UX_LOW_MEM_LATENCY;
		default:
			return -1;
		}
	}

	/*
	 * The algorithm for a desired_ux (conflux_choose_algorithm): the client
	 * sends as the exit's LINKED asks, which is for low latency.
	 */
	static int algorithmFor(int desiredUx) {
		switch(desiredUx) {
		case UX_MIN_LATENCY:
		case UX_LOW_MEM_LATENCY:
		case UX_LOW_MEM_THROUGHPUT:
			return ALG_MINRTT;
		default:
			return ALG_LOWRTT;
		}
	}

	/**
	 * Whether cells of this command are sequenced across the legs of a set
	 * (conflux_should_multiplex): those of streams.  The others (SENDME,
	 * the conflux cells themselves, padding) belong to their circuit.
	 */
	public static boolean isMultiplexed(int relayCommand) {
		switch(relayCommand) {
		case RelayCell.RELAY_BEGIN:
		case RelayCell.RELAY_DATA:
		case RelayCell.RELAY_END:
		case RelayCell.RELAY_CONNECTED:
		case RelayCell.RELAY_RESOLVE:
		case RelayCell.RELAY_RESOLVED:
		case RelayCell.RELAY_COMMAND_XOFF:
		case RelayCell.RELAY_COMMAND_XON:
			return true;
		default:
			return false;
		}
	}

	/** A parsed CONFLUX_LINK or CONFLUX_LINKED. */
	static final class Link {
		final byte[] nonce;
		final long lastSeqnoSent;
		final long lastSeqnoRecv;
		final int desiredUx;

		Link(byte[] nonce, long lastSeqnoSent, long lastSeqnoRecv, int desiredUx) {
			this.nonce = nonce.clone();
			this.lastSeqnoSent = lastSeqnoSent;
			this.lastSeqnoRecv = lastSeqnoRecv;
			this.desiredUx = desiredUx;
		}

		boolean hasNonce(byte[] other) {
			return other != null && Arrays.equals(nonce, other);
		}
	}

	static void putLink(RelayCell cell, Link link) {
		cell.putByte(VERSION);
		cell.putByteArray(link.nonce);
		putLong(cell, link.lastSeqnoSent);
		putLong(cell, link.lastSeqnoRecv);
		cell.putByte(link.desiredUx);
	}

	/*
	 * Null if the cell is not a link of version 1.  A desired_ux that Tor's
	 * trunnel would refuse (above 4) is refused too.  Bytes after the
	 * fields are allowed, as by trunnel.
	 */
	static Link parseLink(RelayCell cell) {
		if(cell.cellBytesRemaining() < LINK_LEN) {
			return null;
		}
		if(cell.getByte() != VERSION) {
			return null;
		}
		final byte[] nonce = new byte[NONCE_LEN];
		cell.getByteArray(nonce);
		final long sent = getLong(cell);
		final long recv = getLong(cell);
		final int ux = cell.getByte() & 0xFF;
		if(ux > UX_LOW_MEM_THROUGHPUT) {
			return null;
		}
		return new Link(nonce, sent, recv, ux);
	}

	static void putSwitch(RelayCell cell, long relativeSeq) {
		cell.putInt((int) relativeSeq);
	}

	/* The relative sequence number, or -1 if the cell is too short */
	static long parseSwitch(RelayCell cell) {
		if(cell.cellBytesRemaining() < 4) {
			return -1;
		}
		return cell.getInt() & 0xFFFFFFFFL;
	}

	private static void putLong(RelayCell cell, long v) {
		cell.putInt((int) (v >>> 32));
		cell.putInt((int) v);
	}

	private static long getLong(RelayCell cell) {
		final long hi = cell.getInt() & 0xFFFFFFFFL;
		final long lo = cell.getInt() & 0xFFFFFFFFL;
		return (hi << 32) | lo;
	}
}
