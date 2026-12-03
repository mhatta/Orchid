package com.subgraph.orchid.circuits.cells;

import java.security.SecureRandom;
import java.util.Arrays;

import com.subgraph.orchid.Cell;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.TorException;

/**
 * The relay message format that hops with Counter Galois Onion use
 * (proposal 359, "Relay cell format"; Tor's and Arti's "V1"):
 *
 * <pre>
 *   Tag        [16 bytes]   (CGO's, filled in by the encryption)
 *   Command    [1 byte]
 *   Length     [2 bytes]
 *   StreamID   [2 bytes]    only for the commands that have a stream
 *   Data       [Length bytes]
 *   Padding    4 zero bytes, then random bytes
 * </pre>
 *
 * Orchid builds and reads relay cells in the older layout (V0: command,
 * 'recognized', stream ID, digest, length, data), which the rest of the
 * code knows.  A cell for a CGO hop is converted to V1 just before it is
 * encrypted, and a cell from a CGO hop back to V0 just after it was
 * recognized, so that nothing else has to change.
 * <p>
 * Which commands carry a stream ID: those that tor-spec does not mark as
 * control commands (BEGIN, DATA, END, CONNECTED, RESOLVE, RESOLVED,
 * BEGIN_DIR, XOFF, XON, and the UDP commands 16-18).  SENDME carries none:
 * CGO requires congestion control, which has no stream SENDMEs.  A cell
 * with a command that is neither is refused, since where its data starts
 * cannot be known.
 *
 * @since 3.1.0
 */
public final class RelayCellFormatV1 {
	public final static int TAG_LEN = 16;
	private final static int V0_HEADER = RelayCell.HEADER_SIZE - Cell.CELL_HEADER_LEN;
	private final static int V0_MAX_DATA = Cell.CELL_PAYLOAD_LEN - V0_HEADER;
	private final static int V1_HEADER_WITHOUT_STREAM = TAG_LEN + 1 + 2;
	private final static int V1_HEADER_WITH_STREAM = V1_HEADER_WITHOUT_STREAM + 2;

	/** The most data a V1 cell holds: 488 bytes with a stream ID, 490 without. */
	public static int maxData(int relayCommand) {
		return Cell.CELL_PAYLOAD_LEN - (hasStreamId(relayCommand) ? V1_HEADER_WITH_STREAM : V1_HEADER_WITHOUT_STREAM);
	}

	/** How much less data a V1 cell with this command holds than a V0 cell (8 or 10 bytes). */
	public static int shortfall(int relayCommand) {
		return V0_MAX_DATA - maxData(relayCommand);
	}

	private final static SecureRandom random = new SecureRandom();

	private RelayCellFormatV1() {}

	static boolean hasStreamId(int command) {
		switch(command) {
		case RelayCell.RELAY_BEGIN:
		case RelayCell.RELAY_DATA:
		case RelayCell.RELAY_END:
		case RelayCell.RELAY_CONNECTED:
		case RelayCell.RELAY_RESOLVE:
		case RelayCell.RELAY_RESOLVED:
		case RelayCell.RELAY_BEGIN_DIR:
		case 16: // CONNECT_UDP
		case 17: // CONNECTED_UDP
		case 18: // DATAGRAM
		case RelayCell.RELAY_COMMAND_XOFF:
		case RelayCell.RELAY_COMMAND_XON:
			return true;
		default:
			return false;
		}
	}

	/* The control commands of tor-spec, which carry no stream ID */
	static boolean isKnownControl(int command) {
		return (command >= RelayCell.RELAY_SENDME && command <= RelayCell.RELAY_DROP)
				|| command == RelayCell.RELAY_EXTEND2 || command == RelayCell.RELAY_EXTENDED2
				|| (command >= 19 && command <= 22) // conflux
				|| (command >= RelayCell.RELAY_COMMAND_ESTABLISH_INTRO && command <= RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED);
	}

	/**
	 * Rewrite the V0 relay cell in <code>cell</code> (a whole cell, header
	 * included, its length field set) as a V1 one, with a zero tag.
	 *
	 * @throws TorException if the message does not fit, or its stream ID
	 *         does not go with its command.
	 */
	public static void fromV0(byte[] cell) {
		final int p = Cell.CELL_HEADER_LEN;
		final int command = cell[p] & 0xFF;
		final int streamId = ((cell[p + 3] & 0xFF) << 8) | (cell[p + 4] & 0xFF);
		final int length = ((cell[p + 9] & 0xFF) << 8) | (cell[p + 10] & 0xFF);
		final boolean withStream = hasStreamId(command);
		if(!withStream && !isKnownControl(command)) {
			throw new TorException("Relay command "+ command +" has no V1 encoding");
		}
		if(withStream == (streamId == 0)) {
			throw new TorException("Relay command "+ command + (withStream ? " needs a stream" : " takes no stream"));
		}
		if(length > maxData(command)) {
			throw new TorException("Relay message of "+ length +" bytes too long for a V1 cell");
		}
		final byte[] data = Arrays.copyOfRange(cell, p + V0_HEADER, p + V0_HEADER + length);
		Arrays.fill(cell, p, p + TAG_LEN, (byte) 0);
		int o = p + TAG_LEN;
		cell[o++] = (byte) command;
		cell[o++] = (byte) (length >> 8);
		cell[o++] = (byte) length;
		if(withStream) {
			cell[o++] = (byte) (streamId >> 8);
			cell[o++] = (byte) streamId;
		}
		System.arraycopy(data, 0, cell, o, length);
		o += length;
		pad(cell, o);
		Arrays.fill(data, (byte) 0);
	}

	/**
	 * Rewrite the decrypted V1 relay cell in <code>cell</code> as a V0 one
	 * (zero 'recognized' and digest), for RelayCellImpl to read.
	 *
	 * @throws TorException for a command whose layout is unknown, a stream
	 *         ID of zero on a stream command, or a length past the cell.
	 */
	public static void toV0(byte[] cell) {
		final int p = Cell.CELL_HEADER_LEN;
		final int command = cell[p + TAG_LEN] & 0xFF;
		final int length = ((cell[p + TAG_LEN + 1] & 0xFF) << 8) | (cell[p + TAG_LEN + 2] & 0xFF);
		final boolean withStream = hasStreamId(command);
		if(!withStream && !isKnownControl(command)) {
			throw new TorException("Unrecognized relay command "+ command +" in a V1 cell");
		}
		int o = p + V1_HEADER_WITHOUT_STREAM;
		int streamId = 0;
		if(withStream) {
			streamId = ((cell[o] & 0xFF) << 8) | (cell[o + 1] & 0xFF);
			o += 2;
			if(streamId == 0) {
				throw new TorException("Zero stream ID with relay command "+ command +" in a V1 cell");
			}
		}
		if(length > p + Cell.CELL_PAYLOAD_LEN - o) {
			throw new TorException("Length of a V1 relay cell past its end");
		}
		final byte[] data = Arrays.copyOfRange(cell, o, o + length);
		Arrays.fill(cell, p, p + Cell.CELL_PAYLOAD_LEN, (byte) 0);
		cell[p] = (byte) command;
		cell[p + 3] = (byte) (streamId >> 8);
		cell[p + 4] = (byte) streamId;
		cell[p + 9] = (byte) (length >> 8);
		cell[p + 10] = (byte) length;
		System.arraycopy(data, 0, cell, p + V0_HEADER, length);
		Arrays.fill(data, (byte) 0);
	}

	/* tor-spec: four zero bytes, then random ones */
	private static void pad(byte[] cell, int from) {
		final int end = Cell.CELL_HEADER_LEN + Cell.CELL_PAYLOAD_LEN;
		final int zeros = Math.min(4, end - from);
		Arrays.fill(cell, from, from + zeros, (byte) 0);
		if(from + zeros < end) {
			final byte[] r = new byte[end - from - zeros];
			synchronized(random) {
				random.nextBytes(r);
			}
			System.arraycopy(r, 0, cell, from + zeros, r.length);
		}
	}
}
