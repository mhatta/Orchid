package com.subgraph.orchid.circuits;

import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

import com.subgraph.orchid.Cell;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.Connection;
import com.subgraph.orchid.ConnectionIOException;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.Threading;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.cells.CellImpl;
import com.subgraph.orchid.circuits.cells.RelayCellImpl;
import com.subgraph.orchid.dashboard.DashboardRenderable;
import com.subgraph.orchid.dashboard.DashboardRenderer;
import com.subgraph.orchid.logging.Logger;

/**
 * What goes in and out on a circuit.
 * <p>
 * Locks of the circuits, in the order in which a thread may take them (it
 * may leave some out, but not go back):
 * <ol>
 * <li>{@code ConfluxSet.recvLock}: the order of the cells received on a set</li>
 * <li>{@code CircuitIO.streamLock}: the streams of a circuit</li>
 * <li>{@code StreamImpl.windowLock}: a stream's window, XOFF and XON</li>
 * <li>{@code ConfluxSet.sendLock}: the leg to send on, and its sequence numbers</li>
 * <li>{@code CircuitIO.relaySendLock}: the order of digests, windows and cells sent</li>
 * <li>{@code CircuitNodeImpl.windowLock} and {@code ConfluxSet.windowSignal}:
 *     the windows of a hop, and news of them.  Nothing is taken inside</li>
 * <li>the output lock of the connection, in which a write may block</li>
 * </ol>
 * So a circuit must not be closed with any of them held, since that takes
 * the locks of its streams: a thread that has one uses destroyCircuitLater().
 * And no wait for a window happens with any of 1 to 5 held, since the thread
 * that reads cells needs them to receive the SENDME that opens it.
 */
public class CircuitIO implements DashboardRenderable {
    private static final Logger logger = Logger.getInstance(CircuitIO.class);
    final static long CIRCUIT_BUILD_TIMEOUT_MS = 30 * 1000;
    private final static long CIRCUIT_RELAY_RESPONSE_TIMEOUT = 20 * 1000;

    /*
     * Added to the response queues when the circuit is destroyed, so that a
     * thread waiting for CREATED_FAST, EXTENDED2 or another reply returns at
     * once instead of waiting until the build or response timeout expires.
     */
    private final static Cell DESTROYED_CONTROL_CELL = CellImpl.createCell(0, 0);
    private final static RelayCell DESTROYED_RELAY_CELL = new RelayCellImpl(null, 0, 0, 0);

    private volatile String destroyReason;

    private final CircuitImpl circuit;
    private final Connection connection;
    private final int circuitId;

    private final BlockingQueue<RelayCell> relayCellResponseQueue;
    private final BlockingQueue<Cell> controlCellResponseQueue;
    private final Map<Integer, StreamImpl> streamMap;
    private final ReentrantLock streamLock = Threading.lock("stream");
    private final ReentrantLock relaySendLock = Threading.lock("relaySend");

    private boolean isMarkedForClose;
    /* Set once, with streamLock held; read without it by threads that wait to send */
    private volatile boolean isClosed;
    /* Closed by Orchid itself or with its connection, not by what a relay sent (3.5.0) */
    private volatile boolean closedOnOurSide;
    private final java.util.concurrent.atomic.AtomicBoolean closingLater = new java.util.concurrent.atomic.AtomicBoolean();

    /*
     * The replies the circuit is waiting for.  A relay may answer only a
     * request we have sent: a reply nobody asked for used to be queued, and
     * as nobody takes it out of the queue, a relay on the circuit could
     * fill the heap with them.  Tor treats such cells as protocol
     * violations and closes the circuit; so does Orchid.  The queues are
     * bounded as well, as a second line of defence.
     */
    private final static int MAX_QUEUED_REPLIES = 8;

    /*
     * RELAY_EARLY (tor-spec, "Handling RELAY_EARLY cells").  A relay accepts
     * EXTEND2 only in a RELAY_EARLY cell, and at most this many RELAY_EARLY
     * cells on a circuit.  Like Tor, Orchid sends as RELAY_EARLY the first
     * cells of a circuit that go beyond the first hop, whatever they are, and
     * not only EXTEND2: a middle relay then sees the same pattern as for a
     * Tor client.  Guarded by relaySendLock.
     */
    final static int MAX_RELAY_EARLY_CELLS = 8;
    private int remainingRelayEarlyCells = MAX_RELAY_EARLY_CELLS;
    private final Object expectedRepliesLock = new Object();
    private final Map<Integer, Integer> expectedRelayReplies = new HashMap<Integer, Integer>();
    private boolean expectingCreated;

    CircuitIO(CircuitImpl circuit, Connection connection, int circuitId) {
        this.circuit = circuit;
        this.connection = connection;
        this.circuitId = circuitId;

        this.relayCellResponseQueue = new LinkedBlockingQueue<RelayCell>(MAX_QUEUED_REPLIES);
        this.controlCellResponseQueue = new LinkedBlockingQueue<Cell>(MAX_QUEUED_REPLIES);
        this.streamMap = new HashMap<Integer, StreamImpl>();
    }

    Connection getConnection() {
        return connection;
    }

    int getCircuitId() {
        return circuitId;
    }

    // Return null on timeout or when the circuit has been destroyed
    RelayCell dequeueRelayResponseCell() {
        try {
            final long timeout = getReceiveTimeout();
            final RelayCell cell = relayCellResponseQueue.poll(timeout, TimeUnit.MILLISECONDS);
            if(cell == DESTROYED_RELAY_CELL) {
                // leave it for any other waiting thread
                offerSentinel(relayCellResponseQueue, DESTROYED_RELAY_CELL);
                return null;
            }
            return cell;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    /**
     * If the circuit has been destroyed, the reason, otherwise null.
     */
    String getDestroyReason() {
        return destroyReason;
    }

    /* Whether the circuit is closed, by whichever side */
    boolean isClosed() {
        return isClosed;
    }

    /*
     * Whether it was closed by us, or with its connection, rather than for
     * something a relay sent on it: no failing of the guard's (3.5.0).
     */
    boolean isClosedOnOurSide() {
        return isClosed && closedOnOurSide;
    }

    /*
     * The relay cell for the hop that recognizes it, or null if none does:
     * then the circuit is closed, with a DESTROY to the first hop, since
     * cells can no longer be decrypted in step with the relays.
     */
    private RelayCell decryptRelayCell(Cell cell) {
        for(CircuitNode node: circuit.getNodeList()) {
            final boolean recognized;
            try {
                recognized = node.decryptBackwardCell(cell);
            } catch (TorException e) {
                // A CGO cell of this hop that cannot be read (an unknown command, say)
                logger.warn("Closing circuit "+ circuit +": protocol error, "+ e.getMessage());
                sendDestroyCell(Cell.ERROR_PROTOCOL);
                destroyCircuit("protocol error: "+ e.getMessage());
                return null;
            }
            if(recognized) {
                return RelayCellImpl.createFromCell(node, cell);
            }
        }
        logger.warn("Closing circuit "+ circuit +": protocol error, a relay cell was not recognized by any hop");
        sendDestroyCell(Cell.ERROR_PROTOCOL);
        destroyCircuit("protocol error: relay cell not recognized by any hop");
        return null;
    }

    // Return null on timeout or when the circuit has been destroyed
    Cell receiveControlCellResponse() {
        try {
            final long timeout = getReceiveTimeout();
            final Cell cell = controlCellResponseQueue.poll(timeout, TimeUnit.MILLISECONDS);
            if(cell == DESTROYED_CONTROL_CELL) {
                offerSentinel(controlCellResponseQueue, DESTROYED_CONTROL_CELL);
                return null;
            }
            return cell;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }


    private long getReceiveTimeout() {
        if(circuit.getStatus().isBuilding()){
            return remainingBuildTime();
        } else{
            return CIRCUIT_RELAY_RESPONSE_TIMEOUT;
        }
    }

    private long remainingBuildTime() {
        return remainingBuildTime(circuit.getStatus().getMillisecondsElapsedSinceCreated());
    }

    /*
     * Time left to wait for a reply while the circuit is being built.
     *
     * An elapsed time of 0 means the build started less than a millisecond
     * ago, which is the normal case when the first hop is reached over an
     * already open (cached) connection: CREATE_FAST is sent immediately.
     * Treating 0 as "no time left" made the wait for CREATED_FAST return at
     * once, so every circuit over a reused connection failed with a timeout.
     */
    static long remainingBuildTime(long elapsed) {
        if(elapsed <= 0) {
            return CIRCUIT_BUILD_TIMEOUT_MS;
        }
        if(elapsed >= CIRCUIT_BUILD_TIMEOUT_MS) {
            return 0;
        }
        return CIRCUIT_BUILD_TIMEOUT_MS - elapsed;
    }

    /*
     * This is called by the cell reading thread in ConnectionImpl to deliver control cells 
     * associated with this circuit (CREATED, CREATED_FAST, or DESTROY).
     */
    void deliverControlCell(Cell cell) {
        if(cell.getCommand() == Cell.DESTROY) {
            processDestroyCell(cell.getByte());
            return;
        }
        final boolean expected;
        synchronized(expectedRepliesLock) {
            expected = expectingCreated;
            expectingCreated = false;
        }
        if(!expected || !controlCellResponseQueue.offer(cell)) {
            logger.warn("Closing circuit "+ circuit +": protocol error, unexpected cell command "+ cell.getCommand());
            sendDestroyCell(Cell.ERROR_PROTOCOL);
            destroyCircuit("protocol error: unexpected cell command "+ cell.getCommand());
        }
    }

    /*
     * Requests whose replies arrive on the circuit's response queue.  A
     * rendezvous point answers ESTABLISH_RENDEZVOUS at once and sends
     * RENDEZVOUS2 when the onion service has reached it.
     */
    private void expectRepliesTo(int relayCommand) {
        switch(relayCommand) {
        case RelayCell.RELAY_EXTEND2:
            expectReply(RelayCell.RELAY_EXTENDED2);
            break;
        case RelayCell.RELAY_COMMAND_ESTABLISH_RENDEZVOUS:
            expectReply(RelayCell.RELAY_COMMAND_RENDEZVOUS_ESTABLISHED);
            expectReply(RelayCell.RELAY_COMMAND_RENDEZVOUS2);
            break;
        case RelayCell.RELAY_COMMAND_INTRODUCE1:
            expectReply(RelayCell.RELAY_COMMAND_INTRODUCE_ACK);
            break;
        default:
            break;
        }
    }

    private void expectReply(int relayCommand) {
        synchronized(expectedRepliesLock) {
            final Integer n = expectedRelayReplies.get(relayCommand);
            expectedRelayReplies.put(relayCommand, (n == null) ? 1 : n + 1);
        }
    }

    /* Whether a reply of this kind was expected; if so it is no longer. */
    private boolean takeExpectedReply(int relayCommand) {
        synchronized(expectedRepliesLock) {
            final Integer n = expectedRelayReplies.get(relayCommand);
            if(n == null) {
                return false;
            }
            if(n == 1) {
                expectedRelayReplies.remove(relayCommand);
            } else {
                expectedRelayReplies.put(relayCommand, n - 1);
            }
            return true;
        }
    }

    /* A TRUNCATED cell ends every request still waiting for a reply. */
    private boolean takeAllExpectedReplies() {
        synchronized(expectedRepliesLock) {
            final boolean any = !expectedRelayReplies.isEmpty();
            expectedRelayReplies.clear();
            return any;
        }
    }

    private void queueReply(RelayCell relayCell) {
        if(!relayCellResponseQueue.offer(relayCell)) {
            rejectCell(relayCell, "too many replies queued");
        }
    }

    private static <T> void offerSentinel(BlockingQueue<T> queue, T sentinel) {
        if(!queue.offer(sentinel)) {
            queue.clear();
            queue.offer(sentinel);
        }
    }

    private void processDestroyCell(int reason) {
        logger.debug("DESTROY cell received ("+ CellImpl.errorToDescription(reason) +") on "+ circuit);
        destroyCircuit("destroyed by relay: "+ CellImpl.errorToDescription(reason));
    }

    /* This is called by the cell reading thread in ConnectionImpl to deliver RELAY cells. */
    void deliverRelayCell(Cell cell) {
        if(cell.getCommand() == Cell.RELAY_EARLY) {
            /*
             * Relays never send RELAY_EARLY towards the client.  One that
             * does may be marking the circuit for a colluding relay (the
             * 2014 RELAY_EARLY tagging attack); Tor closes the circuit too.
             */
            logger.warn("Closing circuit "+ circuit +": protocol error, inbound RELAY_EARLY cell");
            sendDestroyCell(Cell.ERROR_PROTOCOL);
            destroyCircuit("protocol error: inbound RELAY_EARLY cell");
            return;
        }
        circuit.getStatus().updateDirtyTimestamp();
        try {
            final RelayCell relayCell = decryptRelayCell(cell);
            if(relayCell != null) {
                dispatchRelayCell(relayCell);
            }
        } catch (RuntimeException e) {
            /*
             * A cell that cannot be read (its length beyond its end, a field
             * missing).  Any relay of the circuit can send one, the exit and
             * an onion service too, so it ends this circuit only: the
             * exception used to reach the connection to the guard, which
             * was closed with all the circuits on it (3.6.1).
             */
            logger.warn("Closing circuit "+ circuit +": error processing a relay cell: "+ e, e);
            sendDestroyCell(Cell.ERROR_PROTOCOL);
            destroyCircuit("protocol error: "+ e);
        }
    }

    private void dispatchRelayCell(RelayCell relayCell) {
        logRelayCell("Dispatching: ", relayCell);
        switch(relayCell.getRelayCommand()) {
        case RelayCell.RELAY_TRUNCATED:
            processTruncated(relayCell);
            break;
        case RelayCell.RELAY_EXTENDED:
        case RelayCell.RELAY_EXTENDED2:
        case RelayCell.RELAY_COMMAND_RENDEZVOUS_ESTABLISHED:
        case RelayCell.RELAY_COMMAND_INTRODUCE_ACK:
        case RelayCell.RELAY_COMMAND_RENDEZVOUS2:
            // Replies to a request sent to the last hop of the circuit.
            final String name = RelayCellImpl.commandToDescription(relayCell.getRelayCommand());
            if(!isFromFinalNode(relayCell)) {
                rejectCell(relayCell, "reply cell "+ name +" from a hop that is not the last one");
                return;
            }
            // Orchid sends no EXTEND, so EXTENDED is never expected.
            if(!takeExpectedReply(relayCell.getRelayCommand())) {
                rejectCell(relayCell, "reply cell "+ name +" to no request");
                return;
            }
            queueReply(relayCell);
            break;
        case RelayCell.RELAY_DATA:
        case RelayCell.RELAY_END:
        case RelayCell.RELAY_CONNECTED:
            processRelayDataCell(relayCell);
            break;
        case RelayCell.RELAY_RESOLVED:
            // The answer to a RELAY_RESOLVE (3.2.0), on the stream id it was sent with
            if(relayCell.getStreamId() == 0) {
                rejectCell(relayCell, "RELAY_RESOLVED without a stream");
                return;
            }
            processRelayDataCell(relayCell);
            break;
        case RelayCell.RELAY_COMMAND_XOFF:
        case RelayCell.RELAY_COMMAND_XON:
            // Stream flow control; only with congestion control (checked by the stream)
            if(relayCell.getStreamId() == 0) {
                rejectCell(relayCell, RelayCellImpl.commandToDescription(relayCell.getRelayCommand())
                        +" ("+ relayCell.getRelayCommand() +") without a stream");
                return;
            }
            processRelayDataCell(relayCell);
            break;

        case RelayCell.RELAY_SENDME:
            if(relayCell.getStreamId() != 0)
                processRelayDataCell(relayCell);
            else
                processCircuitSendme(relayCell);
            break;
        case RelayCell.RELAY_BEGIN:
        case RelayCell.RELAY_BEGIN_DIR:
        case RelayCell.RELAY_EXTEND:
        case RelayCell.RELAY_EXTEND2:
        case RelayCell.RELAY_RESOLVE:
        case RelayCell.RELAY_TRUNCATE:
            rejectCell(relayCell, "relay cell "+ RelayCellImpl.commandToDescription(relayCell.getRelayCommand())
                    +" in the wrong direction (towards the client)");
            break;
        case RelayCell.RELAY_COMMAND_CONFLUX_LINKED:
        case RelayCell.RELAY_COMMAND_CONFLUX_SWITCH:
            processConfluxControlCell(relayCell);
            break;
        case RelayCell.RELAY_DROP:
            /*
             * Long-range padding.  Only the relay side of a padding machine
             * we negotiated may send it (CircuitPadding), and only so many:
             * any other DROP cell is a signal that the client would
             * otherwise swallow without trace (a DropMark attack).
             */
            if(!circuit.getPadding().acceptDrop(relayCell.getCircuitNode())) {
                rejectCell(relayCell, "RELAY_DROP cell, but no padding was negotiated with that hop");
            }
            break;
        case RelayCell.RELAY_COMMAND_PADDING_NEGOTIATED:
            if(!circuit.getPadding().processNegotiated(relayCell)) {
                rejectCell(relayCell, "PADDING_NEGOTIATED for no padding machine of ours");
            }
            break;
        default:
            /*
             * Every other command, known or not, is not for a client
             * (CONFLUX_LINK and CONFLUX_LINKED_ACK go from the client to
             * the exit), needs something Orchid does not do or is
             * unassigned.  Dropping it silently would give the relay a
             * channel to the other end of the circuit that leaves no trace.
             */
            rejectCell(relayCell, "unexpected relay command "+ RelayCellImpl.commandToDescription(relayCell.getRelayCommand())
                    +" ("+ relayCell.getRelayCommand() +")");
            break;
        }
    }

    /*
     * CONFLUX_LINKED answers our CONFLUX_LINK, CONFLUX_SWITCH says where the
     * next cell of the set comes (3.5.0).  From the exit of a leg of a set
     * only, as Tor checks (conflux_validate_source_hop).  The exit never
     * sends LINK or LINKED_ACK to a client: those are refused as unexpected.
     */
    private void processConfluxControlCell(RelayCell relayCell) {
        final String name = RelayCellImpl.commandToDescription(relayCell.getRelayCommand());
        final ConfluxSet conflux = circuit.getConflux();
        if(conflux == null) {
            rejectCell(relayCell, name +" on a circuit without conflux");
            return;
        }
        if(!isFromFinalNode(relayCell)) {
            rejectCell(relayCell, name +" from a hop that is not the exit");
            return;
        }
        if(relayCell.getStreamId() != 0) {
            rejectCell(relayCell, name +" with a stream");
            return;
        }
        final boolean ok;
        if(relayCell.getRelayCommand() == RelayCell.RELAY_COMMAND_CONFLUX_LINKED) {
            ok = !conflux.isLinked() && conflux.processLinked(circuit, relayCell);
        } else {
            ok = conflux.isLinked() && conflux.processSwitch(circuit, relayCell);
        }
        if(!ok) {
            rejectCell(relayCell, "unexpected or malformed "+ name);
        }
    }

    /*
     * Any hop may report that the circuit was cut beyond it.  While a
     * request is waiting (an EXTEND2 that failed, say), TRUNCATED is its
     * answer.  Otherwise the circuit is no longer usable for what it was
     * built for, and Orchid closes it, as Tor does, rather than queue the
     * cell where nobody would take it out.
     */
    private void processTruncated(RelayCell relayCell) {
        if(takeAllExpectedReplies()) {
            queueReply(relayCell);
            return;
        }
        final int reason = (relayCell.cellBytesRemaining() > 0) ? relayCell.getByte() & 0xFF : Cell.ERROR_NONE;
        logger.debug("TRUNCATED cell ("+ CellImpl.errorToDescription(reason) +") from "+ relayCell.getCircuitNode() +" on "+ circuit);
        sendDestroyCell(Cell.ERROR_NONE);
        destroyCircuit("truncated by relay: "+ CellImpl.errorToDescription(reason));
    }

    /*
     * Runs in the context of the connection cell reading thread.
     *
     * Stream cells (DATA, END, CONNECTED, stream level SENDME) are accepted
     * only from the hop the stream was opened to, the last hop of the
     * circuit.  The crypto layers do not stop the guard or a middle relay
     * from producing a cell that is "recognized" at its own layer, so
     * without this check those relays could inject data into an exit stream
     * or close it (compare TROVE-2021-003 in Tor).  Tor treats such a cell
     * as a protocol violation and closes the circuit; so does Orchid.
     */
    private void processRelayDataCell(RelayCell cell) {
        final ConfluxSet conflux = circuit.getConflux();
        if(conflux != null && conflux.wasLinked() && ConfluxCells.isMultiplexed(cell.getRelayCommand())) {
            // Also once the set is closed, which then drops it: out of sequence, it is no use to a stream
            processConfluxStreamCell(conflux, cell);
            return;
        }
        final StreamImpl stream = getStream(cell.getStreamId());
        // A stream that is no longer tracked was opened to the last hop as well.
        final CircuitNode expectedSource = (stream != null) ? stream.getTargetNode() : finalNodeOrNull();
        if(cell.getCircuitNode() != expectedSource) {
            rejectCell(cell, "stream cell "+ RelayCellImpl.commandToDescription(cell.getRelayCommand()) +" from a hop that is not the stream's");
            return;
        }

        if(cell.getRelayCommand() == RelayCell.RELAY_DATA) {
            final byte[] sendmeTag = dataCellReceived(cell.getCircuitNode());
            if(sendmeTag != null) {
                sendRelayCellTo(createSendme(cell.getCircuitNode(), sendmeTag), cell.getCircuitNode());
            }
        }

        deliverToStream(stream, cell);
    }

    /*
     * A cell of a stream on a leg of a conflux set (3.5.0): from the exit of
     * this leg only, counted for this leg's SENDMEs, then put in sequence by
     * the set, which delivers it to the streams' leg.
     */
    private void processConfluxStreamCell(ConfluxSet conflux, RelayCell cell) {
        if(!isFromFinalNode(cell)) {
            rejectCell(cell, "stream cell "+ RelayCellImpl.commandToDescription(cell.getRelayCommand()) +" from a hop that is not the exit");
            return;
        }
        if(cell.getRelayCommand() == RelayCell.RELAY_DATA) {
            final byte[] sendmeTag = dataCellReceived(cell.getCircuitNode());
            if(sendmeTag != null) {
                sendRelayCellDirect(createSendme(cell.getCircuitNode(), sendmeTag), cell.getCircuitNode());
            }
        }
        if(!conflux.receive(circuit, cell)) {
            rejectCell(cell, "conflux cell out of sequence");
        }
    }

    /* A cell of the set, in sequence, for a stream of this circuit (ConfluxSet) */
    void deliverOrderedStreamCell(RelayCell cell) {
        deliverToStream(getStream(cell.getStreamId()), cell);
    }

    private void deliverToStream(StreamImpl stream, RelayCell cell) {
        // It's not unusual for the stream to not be found.  For example, if a RELAY_CONNECTED arrives after
        // the client has stopped waiting for it, the stream will never be tracked and eventually the edge node
        // will send a RELAY_END for this stream.
        if(stream != null) {
            final boolean accepted;
            streamLock.lock();
            try {
                accepted = stream.addInputCell(cell);
            } finally {
                streamLock.unlock();
            }
            if(!accepted) {
                final String why = stream.getRejection();
                rejectCell(cell, "stream cell "+ RelayCellImpl.commandToDescription(cell.getRelayCommand())
                        + ((why != null) ? ": "+ why : " outside the stream window"
                        + (stream.usesFlowControl() ? " or against flow control" : "")));
                return;
            }
            enforceReceiveBudget();
        }
    }

    /*
     * Without the stream lock held, since the stream to cut off may be on
     * another circuit, whose lock its reading thread may hold.
     */
    private void enforceReceiveBudget() {
        final ReceiveBudget budget = circuit.getReceiveBudget();
        if(budget == null) {
            return;
        }
        final long total = budget.getTotal();
        final StreamImpl largest = budget.takeLargestIfOver();
        if(largest != null) {
            largest.closeCircuitForMemory(total);
        }
    }

    /* For the other legs of a conflux set of which this circuit has the streams */
    boolean hasSendingStreamsForConflux() {
        return hasSendingStreams();
    }

    /* Whether a stream of the circuit may still send data (for congestion control) */
    private boolean hasSendingStreams() {
        streamLock.lock();
        try {
            for(StreamImpl s: streamMap.values()) {
                if(s.isSending()) {
                    return true;
                }
            }
            return false;
        } finally {
            streamLock.unlock();
        }
    }

    private StreamImpl getStream(int streamId) {
        streamLock.lock();
        try {
            return streamMap.get(streamId);
        } finally {
            streamLock.unlock();
        }
    }

    private CircuitNode finalNodeOrNull() {
        final List<CircuitNode> nodes = circuit.getNodeList();
        return nodes.isEmpty() ? null : nodes.get(nodes.size() - 1);
    }

    private boolean isFromFinalNode(RelayCell cell) {
        final CircuitNode source = cell.getCircuitNode();
        return source != null && source == finalNodeOrNull();
    }

    private byte[] dataCellReceived(CircuitNode node) {
        try {
            return node.dataCellReceived();
        } catch (TorException e) {
            destroyCircuit("protocol error: "+ e.getMessage());
            throw e;
        }
    }

    /*
     * A circuit level SENDME of version 1 (authenticated): VERSION (1 byte),
     * DATA_LEN (2 bytes), DATA (the tag).  See tor-spec, "Flow control".
     */
    private RelayCell createSendme(CircuitNode node, byte[] tag) {
        final RelayCell sendme = createRelayCell(RelayCell.RELAY_SENDME, 0, node);
        sendme.putByte(CircuitNodeImpl.SENDME_VERSION_AUTHENTICATED);
        sendme.putShort(tag.length);
        sendme.putByteArray(tag);
        return sendme;
    }

    RelayCell createRelayCell(int relayCommand, int streamId, CircuitNode targetNode) {
        return new RelayCellImpl(targetNode, circuitId, streamId, relayCommand);
    }

    /*
     * The circuit's packaging window is taken while relaySendLock is held,
     * so that DATA cells reach the relay in the order in which they took
     * the window, as the digests remembered for authenticated SENDMEs
     * require.  The wait for the window to open happens without the lock:
     * the cell reading thread needs the lock to send our own SENDMEs, and
     * it must keep reading to receive the SENDMEs that open the window.
     */
    void sendRelayCellTo(RelayCell cell, CircuitNode targetNode) {
        sendRelayCellTo(cell, targetNode, null);
    }

    /* With the stream that sends the cell, or null: false if it ended before there was room */
    boolean sendRelayCellTo(RelayCell cell, CircuitNode targetNode, SendWait stream) {
        final ConfluxSet conflux = circuit.getConflux();
        if(conflux != null && conflux.wasLinked() && ConfluxCells.isMultiplexed(cell.getRelayCommand())) {
            // A cell of a stream on a conflux set goes by the leg the set chooses (3.5.0)
            return conflux.send(cell, stream);
        }
        return sendRelayCellDirect(cell, targetNode, stream);
    }

    /* Send on this circuit, whatever conflux set it belongs to */
    void sendRelayCellDirect(RelayCell cell, CircuitNode targetNode) {
        sendRelayCellDirect(cell, targetNode, null);
    }

    private boolean sendRelayCellDirect(RelayCell cell, CircuitNode targetNode, SendWait stream) {
        final boolean isData = cell.getRelayCommand() == RelayCell.RELAY_DATA;
        while(true) {
            if(isData) {
                if(stream != null && targetNode instanceof CircuitNodeImpl) {
                    if(!((CircuitNodeImpl) targetNode).waitForSendWindow(stream)) {
                        return false;
                    }
                } else {
                    targetNode.waitForSendWindow();
                }
                if(isClosed) {
                    // The window was opened to let us go: see destroyCircuit()
                    return true;
                }
            }
            relaySendLock.lock();
            try {
                final int sendWindow = isData ? targetNode.takeSendWindow() : 0;
                if(isData && sendWindow == 0) {
                    // another thread took the window first
                    continue;
                }
                chooseRelayEarly(cell, targetNode);
                logRelayCell("Sending:     ", cell);
                cell.setLength();
                /*
                 * The target hop's digest (or, with CGO, its V1 format and its
                 * layer), then the SENDME tag to expect, then the layers of
                 * the hops before it.
                 */
                targetNode.prepareForwardCell(cell);
                targetNode.encryptOriginatedCell(cell);
                if(isData) {
                    targetNode.dataCellSent(sendWindow);
                }

                for(CircuitNode node = targetNode.getPreviousNode(); node != null; node = node.getPreviousNode()){
                    node.encryptForwardCell(cell);
                }

                expectRepliesTo(cell.getRelayCommand());
                sendCell(cell);
                return true;
            } finally {
                relaySendLock.unlock();
            }
        }
    }

    /*
     * Called with relaySendLock held, for each relay cell sent: RELAY_EARLY
     * for EXTEND2, and for any cell beyond the first hop, while some are
     * left.  An EXTEND2 when none are left would be refused by the relay.
     */
    private void chooseRelayEarly(RelayCell cell, CircuitNode targetNode) {
        final boolean isExtend = cell.getRelayCommand() == RelayCell.RELAY_EXTEND2;
        final boolean beyondFirstHop = targetNode.getPreviousNode() != null;
        if(remainingRelayEarlyCells > 0 && (isExtend || beyondFirstHop)) {
            cell.setRelayEarly(true);
            remainingRelayEarlyCells--;
        } else if(isExtend) {
            throw new TorException("Cannot extend circuit "+ circuit +": no RELAY_EARLY cell left");
        } else {
            cell.setRelayEarly(false);
        }
    }

    /* For tests */
    int getRemainingRelayEarlyCells() {
        relaySendLock.lock();
        try {
            return remainingRelayEarlyCells;
        } finally {
            relaySendLock.unlock();
        }
    }

    private void logRelayCell(String message, RelayCell cell) {
        if(logger.isDebugEnabled()) {
            logger.debug(message + cell);
        }
    }

    void sendCell(Cell cell) {
        final CircuitStatus status = circuit.getStatus();
        if(!(status.isConnected() || status.isBuilding())){
            return;
        }
        if(cell.getCommand() == Cell.CREATE_FAST || cell.getCommand() == Cell.CREATE2) {
            synchronized(expectedRepliesLock) {
                expectingCreated = true;
            }
        }
        try {
            status.updateDirtyTimestamp();
            connection.sendCell(cell);
        } catch (ConnectionIOException e) {
            if(relaySendLock.isHeldByCurrentThread()) {
                destroyCircuitLater();
            } else {
                destroyCircuit();
            }
        }
    }

    /*
     * On a thread of its own: the one that failed to send a relay cell has
     * relaySendLock, and may have a conflux set's sending lock and a
     * stream's lock too, which closing the streams of the circuit needs
     * while their threads wait to send (3.5.0).
     */
    private void destroyCircuitLater() {
        if(isClosed || !closingLater.compareAndSet(false, true)) {
            return;
        }
        final Thread t = new Thread(new Runnable() {
            public void run() {
                destroyCircuit();
            }
        }, "Orchid circuit close");
        t.setDaemon(true);
        t.start();
    }

    void markForClose() {
        boolean shouldClose;
        streamLock.lock();
        try {
            if(isMarkedForClose) {
                return;
            }
            isMarkedForClose = true;
            shouldClose = streamMap.isEmpty();
        } finally {
            streamLock.unlock();
        }
        if(shouldClose){
            closeCircuit();
        }
    }

    boolean isMarkedForClose() {
        streamLock.lock();
        try {
            return isMarkedForClose;
        } finally {
            streamLock.unlock();
        }
    }

    private void closeCircuit() {
        logger.debug("Closing circuit "+ circuit);
        sendDestroyCell(Cell.ERROR_NONE);
        connection.removeCircuit(circuit);
        closedOnOurSide = true;
        circuit.setStateDestroyed();
        isClosed = true;
    }

    void sendDestroyCell(int reason) {
        if(connection.isClosed()) {
            // The link is gone, and with it every circuit on it.
            return;
        }
        Cell destroy = CellImpl.createCell(circuitId, Cell.DESTROY);
        destroy.putByte(reason);
        try {
            connection.sendCell(destroy);
        } catch (ConnectionIOException e) {
            logger.warn("Connection IO error sending DESTROY cell: "+ e.getMessage());
        }
    }

    /*
     * A circuit level SENDME from a relay.  Version 1 SENDMEs carry the tag
     * of the DATA cell they acknowledge, which must match the one we
     * remembered when we sent it; version 0 SENDMEs (an empty payload)
     * carry none.
     */
    private void processCircuitSendme(RelayCell cell) {
        byte[] tag = null;
        if(cell.cellBytesRemaining() > 0) {
            final int version = cell.getByte();
            if(version == CircuitNodeImpl.SENDME_VERSION_AUTHENTICATED) {
                if(cell.cellBytesRemaining() < 2) {
                    rejectSendme(cell, "truncated SENDME");
                    return;
                }
                final int length = cell.getShort();
                if(length != cell.getCircuitNode().sendmeTagLength() || length > cell.cellBytesRemaining()) {
                    rejectSendme(cell, "bad SENDME tag length "+ length);
                    return;
                }
                tag = new byte[length];
                cell.getByteArray(tag);
            } else if(version != 0) {
                rejectSendme(cell, "unknown SENDME version "+ version);
                return;
            }
        }
        if(tag == null && cell.getCircuitNode().usesCounterGaloisOnion()) {
            // CGO came after authenticated SENDMEs: a hop that has it sends no others
            rejectSendme(cell, "SENDME without a tag from a hop with CGO");
            return;
        }
        final ConfluxSet conflux = circuit.getConflux();
        final boolean sending = (conflux != null && conflux.isLinked()) ? conflux.hasSendingStreams() : hasSendingStreams();
        if(!cell.getCircuitNode().processSendme(tag, sending)) {
            rejectSendme(cell, "SENDME does not match a DATA cell we sent");
            return;
        }
        if(conflux != null) {
            conflux.wakeSenders();
        }
    }

    private void rejectSendme(RelayCell cell, String reason) {
        rejectCell(cell, reason);
    }

    /* A protocol violation by a relay on the circuit: tear the circuit down. */
    private void rejectCell(RelayCell cell, String reason) {
        logger.warn("Closing circuit "+ circuit +": "+ reason +" from "+ cell.getCircuitNode());
        sendDestroyCell(Cell.ERROR_PROTOCOL);
        destroyCircuit("protocol error: "+ reason);
    }

    void destroyCircuit() {
        destroyCircuit("closed", true);
    }

    void destroyCircuit(String reason) {
        destroyCircuit(reason, false);
    }

    /*
     * The streams are closed without streamLock held, and after the threads
     * that wait to send on the circuit have been woken (3.5.0).  A thread
     * that writes to a stream has the lock of its output stream, which
     * closing the stream needs: while it waited for a window that would
     * never open again, the thread that closed the circuit, often the one
     * that reads the connection to the guard, waited for it for ever.
     */
    void destroyCircuit(String reason, boolean onOurSide) {
        final List<StreamImpl> streams;
        streamLock.lock();
        try {
            if(isClosed) {
                return;
            }
            destroyReason = reason;
            closedOnOurSide = onOurSide;
            isClosed = true;
            streams = new ArrayList<StreamImpl>(streamMap.values());
        } finally {
            streamLock.unlock();
        }
        circuit.setStateDestroyed();
        connection.removeCircuit(circuit);
        for(CircuitNode node: circuit.getNodeList()) {
            if(node instanceof CircuitNodeImpl) {
                ((CircuitNodeImpl) node).stopWaitingForSendWindow();
            }
        }
        for(StreamImpl s: streams) {
            s.circuitClosed();
        }
        for(StreamImpl s: streams) {
            s.close();
        }
        offerSentinel(controlCellResponseQueue, DESTROYED_CONTROL_CELL);
        offerSentinel(relayCellResponseQueue, DESTROYED_RELAY_CELL);
    }

    /*
     * Null on a circuit that is closed (3.6.0): destroyCircuit() has closed
     * the streams it found, and one added after that would wait for an
     * answer until its timeout.
     */
    StreamImpl createNewStream(boolean autoclose) {
        streamLock.lock();
        try {
            if(isClosed) {
                return null;
            }
            final int streamId = nextFreeStreamId();
            final StreamImpl stream = new StreamImpl(circuit, circuit.getFinalCircuitNode(), streamId, autoclose);
            streamMap.put(streamId, stream);
            return stream;
        } finally {
            streamLock.unlock();
        }
    }

    /*
     * Stream ids are 16 bits and wrap around.  After wrapping, the next id
     * could belong to a stream that is still open, which was then replaced
     * in the stream table and could no longer be closed or read.  Skip ids
     * in use, as Tor does.  Called with streamLock held.
     */
    private int nextFreeStreamId() {
        for(int i = 0; i < 0xFFFF; i++) {
            final int id = circuit.getStatus().nextStreamId();
            if(!streamMap.containsKey(id)) {
                return id;
            }
        }
        throw new TorException("No free stream id on circuit "+ circuit);
    }

    void removeStream(StreamImpl stream) {
        boolean shouldClose;
        streamLock.lock();
        try {
            final boolean removed = streamMap.remove(stream.getStreamId()) != null;
            if(removed && streamMap.isEmpty()) {
                circuit.noteLastStreamEnded();
            }
            shouldClose = streamMap.isEmpty() && isMarkedForClose;
        } finally {
            streamLock.unlock();
        }
        if(shouldClose){
            closeCircuit();
        }
    }

    List<Stream> getActiveStreams() {
        streamLock.lock();
        try {
            return new ArrayList<Stream>(streamMap.values());
        } finally {
            streamLock.unlock();
        }
    }

    public void dashboardRender(DashboardRenderer renderer, PrintWriter writer, int flags) throws IOException {
        if((flags & DASHBOARD_STREAMS) == 0) {
            return;
        }
        for(Stream s: getActiveStreams()) {
            renderer.renderComponent(writer, flags, s);
        }
    }
}
