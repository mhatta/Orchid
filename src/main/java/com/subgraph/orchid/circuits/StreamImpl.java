package com.subgraph.orchid.circuits;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.Circuit;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamInfo;
import com.subgraph.orchid.StreamConnectFailedException;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.cells.RelayCellImpl;
import com.subgraph.orchid.dashboard.DashboardRenderable;
import com.subgraph.orchid.dashboard.DashboardRenderer;
import com.subgraph.orchid.logging.Logger;
import com.subgraph.orchid.logging.SafeLogging;
import com.subgraph.orchid.misc.TrafficCounter;

public class StreamImpl implements Stream, DashboardRenderable {
    private static final Logger logger = Logger.getInstance(StreamImpl.class);

    private final static int STREAMWINDOW_START = 500;
    private final static int STREAMWINDOW_INCREMENT = 50;
    private final static int STREAMWINDOW_MAX_UNFLUSHED = 10;

    private final CircuitImpl circuit;

    private final int streamId;
    private final boolean autoclose;

    private final CircuitNode targetNode;
    private final TorInputStream inputStream;
    private final TorOutputStream outputStream;

    /* Written under windowLock; volatile for the reads outside it */
    private volatile boolean isClosed;
    private volatile boolean relayEndReceived;
    private int relayEndReason;
    private boolean relayConnectedReceived;
    /* The RELAY_RESOLVED cell answering resolve(), copied (guarded by waitConnectLock) */
    private byte[] resolvedPayload;
    private final Object waitConnectLock = new Object();
    private final Object windowLock = new Object();
    private int packageWindow;
    private int deliverWindow;

    /*
     * Flow control with XON and XOFF instead of stream SENDMEs, on a
     * circuit whose exit uses congestion control (proposal 324, section 4;
     * Tor's congestion_control_flow.c).  The exit sends XOFF when it has
     * too much of our data queued for the server, and XON when it may take
     * more; we do the same when the application does not read.  Guarded by
     * windowLock.
     */
    private final boolean flowControl;
    private final CongestionControlParameters flowParameters;
    /* The application's read rate, advised in XON; guarded by windowLock */
    private DrainRate drainRate;
    private boolean xoffSent;
    private boolean xoffReceived;
    /* For the checks against XON/XOFF that the bytes we sent cannot explain (dropmark attacks) */
    private long totalBytesSent;
    private int xoffsReceived;
    private int xonsReceived;
    private final static int XON_XOFF_COUNT_SCALE_AT = 200;
    private final static long TOTAL_SENT_SCALE_AT = 10L << 20;
    /*
     * After XOFF the exit may still send what it had in flight: at most its
     * congestion window, which slow start caps at cc_ss_max (5000 cells,
     * 2.4 MiB).  An exit that sends 8 MiB more than made us send XOFF does
     * not obey it.
     */
    final static long MAX_UNREAD_AFTER_XOFF = 8L << 20;
    /* Warn of unexplained XON/XOFF once per stream: an exit could send them by the thousand */
    private boolean flowWarned;
    /* Why addInputCell() last returned false, for the log */
    private String rejection;

    /* For log messages: "[Directory]", or the exit target as SafeLogging allows. */
    private volatile String streamTarget = "";
    /* For StreamInfo: the target as given, and when the stream was opened */
    private volatile String infoHost;
    private volatile int infoPort;
    private final long createdAt = System.currentTimeMillis();

    /*
     * Counts the data of the stream, unless it is a directory stream: those
     * are Orchid's own requests, not the applications' traffic.  Null in
     * tests without a circuit manager.
     */
    private final TrafficCounter trafficCounter;
    private volatile boolean isDirectoryStream;

    StreamImpl(CircuitImpl circuit, CircuitNode targetNode, int streamId, boolean autoclose) {
        this(circuit, targetNode, streamId, autoclose, circuit.getTrafficCounter());
    }

    /* The counter is given explicitly in tests. */
    StreamImpl(CircuitImpl circuit, CircuitNode targetNode, int streamId, boolean autoclose, TrafficCounter trafficCounter) {
        this.trafficCounter = trafficCounter;
        this.circuit = circuit;
        this.targetNode = targetNode;
        this.streamId = streamId;
        this.autoclose = autoclose;
        this.inputStream = new TorInputStream(this);
        this.outputStream = new TorOutputStream(this);
        packageWindow = STREAMWINDOW_START;
        deliverWindow = STREAMWINDOW_START;
        final CongestionControlParameters p = (targetNode instanceof CircuitNodeImpl)
                ? ((CircuitNodeImpl) targetNode).getCongestionControlParameters() : null;
        this.flowControl = (p != null);
        this.flowParameters = p;
        this.drainRate = (p != null) ? new DrainRate(p, DrainRate.SYSTEM_CLOCK) : null;
    }

    /* For tests: another clock for the drain rate */
    void setDrainClock(DrainRate.Clock clock) {
        synchronized(windowLock) {
            drainRate = (flowParameters != null) ? new DrainRate(flowParameters, clock) : null;
        }
    }

    @Override
    public void setReadTimeout(int millis) {
        inputStream.setReadTimeout(millis);
    }

    @Override
    public int getReadTimeout() {
        return inputStream.getReadTimeout();
    }

    /** Whether this stream uses XON/XOFF (its circuit uses congestion control). */
    boolean usesFlowControl() {
        return flowControl;
    }

    /** Whether the application may still send data on this stream. */
    boolean isSending() {
        return !isClosed && !outputStream.isClosed();
    }

    /**
     * Add a cell received for this stream.
     *
     * @return false if the cell breaks the stream's flow control: a DATA
     *         cell beyond the delivery window, or a SENDME that would open
     *         the package window beyond its initial size.  The caller
     *         closes the circuit, as Tor does.  A DATA cell beyond the
     *         window used to be buffered before it was counted, so that an
     *         exit relay could keep sending DATA cells to an application
     *         that does not read them until the heap was full.
     */
    boolean addInputCell(RelayCell cell) {
        if(isClosed){
            return true;
        }
        if(cell.getRelayCommand() == RelayCell.RELAY_END) {
            synchronized(waitConnectLock) {
                // No reason given: MISC, as in Tor
                relayEndReason = (cell.cellBytesRemaining() > 0) ? cell.getByte() : RelayCell.REASON_MISC;
                logEnd(relayEndReason, relayConnectedReceived);
                relayEndReceived = true;
                inputStream.addEndCell();
                waitConnectLock.notifyAll();
            }
            synchronized(windowLock) {
                // A thread that waits to send: see waitForStreamWindow()
                windowLock.notifyAll();
            }
            wakeCircuitWindowWaiters();
        } else if(cell.getRelayCommand() == RelayCell.RELAY_CONNECTED) {
            synchronized(waitConnectLock) {
                relayConnectedReceived = true;
                waitConnectLock.notifyAll();
            }
        } else if(cell.getRelayCommand() == RelayCell.RELAY_RESOLVED) {
            synchronized(waitConnectLock) {
                if(!isResolveStream || resolvedPayload != null) {
                    rejection = "RELAY_RESOLVED that answers no RELAY_RESOLVE";
                    return false;
                }
                final byte[] payload = new byte[cell.cellBytesRemaining()];
                cell.getByteArray(payload);
                resolvedPayload = payload;
                waitConnectLock.notifyAll();
            }
        } else if(cell.getRelayCommand() == RelayCell.RELAY_SENDME) {
            synchronized(windowLock) {
                if(flowControl) {
                    // No stream SENDMEs with congestion control
                    return false;
                }
                if(packageWindow + STREAMWINDOW_INCREMENT > STREAMWINDOW_START) {
                    return false;
                }
                packageWindow += STREAMWINDOW_INCREMENT;
                windowLock.notifyAll();
            }
        } else if(cell.getRelayCommand() == RelayCell.RELAY_COMMAND_XOFF) {
            return processXoff(cell);
        } else if(cell.getRelayCommand() == RelayCell.RELAY_COMMAND_XON) {
            return processXon(cell);
        } else {
            if(!flowControl) {
                synchronized(windowLock) {
                    if(deliverWindow <= 0) {
                        return false;
                    }
                    deliverWindow--;
                }
            }
            if(cell.getRelayCommand() == RelayCell.RELAY_DATA) {
                countStreamBytesRead(cell.cellBytesRemaining());
            }
            inputStream.addInputCell(cell);
            if(flowControl) {
                final int unread = inputStream.available();
                noteUnread(unread);
                if(isXoffSent() && unread > flowParameters.xoffClient + MAX_UNREAD_AFTER_XOFF) {
                    rejection = "more than "+ (MAX_UNREAD_AFTER_XOFF >> 20) +" MiB of data after XOFF";
                    return false;
                }
                considerSendingXoff();
            } else {
                considerSendingSendme();
            }
        }
        return true;
    }

    /*
     * XOFF: stop sending until XON.  Version 0, no other field.  Refused
     * without flow control or twice in a row.  More XOFFs than the data we
     * sent could have caused (a dropmark attack) are only logged, as Tor
     * does: closing the circuit there would set Orchid apart.
     */
    private boolean processXoff(RelayCell cell) {
        if(cell.cellBytesRemaining() < 1 || cell.getByte() != 0) {
            return false;
        }
        synchronized(windowLock) {
            if(!flowControl || xoffReceived) {
                return false;
            }
            scaleFlowControlCounts(xoffsReceived);
            xoffsReceived++;
            if(totalBytesSent < (long) flowParameters.xoffExit * xoffsReceived) {
                warnFlowOnce("XOFF");
            }
            xoffReceived = true;
            logger.debug("XOFF received on "+ this);
        }
        return true;
    }

    /*
     * XON: send again.  Version 0, then the rate (KB/s) at which the exit
     * drains the stream, which Orchid does not use to pace itself.  As for
     * XOFF, too many are logged.
     */
    private boolean processXon(RelayCell cell) {
        if(cell.cellBytesRemaining() < 5 || cell.getByte() != 0) {
            return false;
        }
        synchronized(windowLock) {
            if(!flowControl) {
                return false;
            }
            scaleFlowControlCounts(xonsReceived);
            xonsReceived++;
            final long limit = Math.min(flowParameters.xoffExit, flowParameters.xonRateBytes);
            if(totalBytesSent < limit * xonsReceived) {
                warnFlowOnce("XON");
            }
            if(xoffReceived) {
                xoffReceived = false;
                logger.debug("XON received on "+ this);
                windowLock.notifyAll();
            }
        }
        return true;
    }

    /* Called with windowLock held */
    private void warnFlowOnce(String what) {
        if(flowWarned) {
            logger.debug("Got more "+ what +" than the data sent explains on "+ this);
            return;
        }
        flowWarned = true;
        logger.warn("Got more "+ what +" than the data sent explains on "+ this +" (further ones are logged at debug level)");
    }

    /** Why {@link #addInputCell} last returned false, or null. */
    String getRejection() {
        return rejection;
    }

    /*
     * Tell the receive budget what this stream holds unread (flow control
     * only).  Under windowLock, as close() sets isClosed, so that a cell
     * that arrives while the stream closes cannot write its count back after
     * close() cleared it: the budget would keep the stream, and the data it
     * no longer holds, for ever.
     */
    private void noteUnread(int unread) {
        final ReceiveBudget budget = circuit.getReceiveBudget();
        if(budget == null || !flowControl) {
            return;
        }
        synchronized(windowLock) {
            budget.update(this, isClosed ? 0 : unread);
        }
    }

    boolean isCircuitClosed() {
        return circuit.isClosedForSending();
    }

    /** Whether the stream was closed; for the receive budget. */
    boolean isClosedStream() {
        return isClosed;
    }

    /*
     * The streams of the client hold more data unread than the budget
     * allows and this one holds the most: close its circuit.  Called
     * without the locks of any circuit held.
     */
    void closeCircuitForMemory(long total) {
        if(isClosed || !circuit.isConnected()) {
            return;
        }
        logger.warn("Closing circuit "+ circuit +": the streams hold "+ (total >> 20)
                + " MiB unread, more than the limit, and "+ this +" holds the most");
        circuit.destroyForResourceLimit("out of memory for unread data");
    }

    /* Called with windowLock held: halve the counts, as Tor does, so that old data does not excuse new signals */
    private void scaleFlowControlCounts(int count) {
        if(count == XON_XOFF_COUNT_SCALE_AT) {
            totalBytesSent /= 2;
            xoffsReceived /= 2;
            xonsReceived /= 2;
        }
    }

    /* Called for each DATA cell sent, with its length */
    void noteDataSent(int length) {
        synchronized(windowLock) {
            if(totalBytesSent >= TOTAL_SENT_SCALE_AT - length) {
                totalBytesSent /= 2;
                xoffsReceived /= 2;
                xonsReceived /= 2;
            }
            totalBytesSent += length;
        }
    }

    /*
     * Runs on the cell reading thread: the application has more than
     * cc_xoff_client cells of data unread, so tell the exit to stop.
     */
    private void considerSendingXoff() {
        synchronized(windowLock) {
            if(isClosed) {
                return;
            }
            final int buffered = inputStream.available();
            if(!xoffSent && buffered > flowParameters.xoffClient) {
                xoffSent = true;
                drainRate.xoffSent();
                final RelayCell xoff = circuit.createRelayCell(RelayCell.RELAY_COMMAND_XOFF, streamId, targetNode);
                xoff.putByte(0);
                circuit.sendRelayCell(xoff);
                logger.debug("XOFF sent on "+ this);
            }
            // Data piles up: the application is not reading, which the drain rate should see (as Tor does)
            if(buffered > DrainRate.MAX_EXPECTED_CELL_BURST * CongestionControlParameters.RELAY_PAYLOAD_SIZE) {
                decideXon(0, buffered);
            }
        }
    }

    /* Called with windowLock held */
    private void decideXon(int nRead, int buffered) {
        final long rate = drainRate.decideXon(nRead, buffered, xoffSent);
        if(rate < 0) {
            return;
        }
        final boolean afterXoff = xoffSent;
        xoffSent = false;
        final RelayCell xon = circuit.createRelayCell(RelayCell.RELAY_COMMAND_XON, streamId, targetNode);
        xon.putByte(0);
        xon.putInt((int) Math.min(rate, 0xFFFFFFFFL));
        circuit.sendRelayCell(xon);
        logger.debug((afterXoff ? "XON" : "Advisory XON") +" sent on "+ this +", "+ rate +" KB/s");
    }

    /*
     * Called by the input stream after the application read nRead bytes,
     * with what is left unread.  Once it has read everything after XOFF,
     * XON lets the exit send again; it carries the application's read
     * rate, and is also sent without XOFF when that rate changes, as Tor
     * does.
     */
    void inputDrained(int nRead, int unread) {
        if(!flowControl) {
            /*
             * The SENDMEs that considerSendingSendme() held back while too
             * much was unread.  They were only thought of when a cell came:
             * a reader that paused until the whole window had arrived then
             * waited for ever, as the exit did for a SENDME (3.6.1).
             */
            if(nRead > 0) {
                considerSendingSendme();
            }
            return;
        }
        noteUnread(unread);
        synchronized(windowLock) {
            if(isClosed || nRead <= 0) {
                return;
            }
            decideXon(nRead, unread);
        }
    }

    /* For tests */
    boolean isXoffSent() {
        synchronized(windowLock) {
            return xoffSent;
        }
    }

    /*
     * An open stream that the exit relay ends for a reason other than DONE
     * (the server closed the connection) was cut short: a reset, a timeout,
     * a failure of the exit.  Say so, because the application only sees
     * the end of the stream: a TLS handshake that "did not complete", or a
     * download that stops.  A stream refused before it opened is reported
     * by StreamConnectFailedException instead.
     */
    private void logEnd(int reason, boolean wasOpen) {
        if(!wasOpen) {
            return;
        }
        final String text = "Stream "+ streamTarget +" ended by the exit relay: "+ reasonName(reason) +" ("+ reason +")";
        if(reason == RelayCell.REASON_DONE) {
            logger.debug(text);
        } else {
            logger.info(text);
        }
    }

    static String reasonName(int reason) {
        switch(reason) {
        case RelayCell.REASON_MISC: return "MISC";
        case RelayCell.REASON_RESOLVEFAILED: return "RESOLVEFAILED";
        case RelayCell.REASON_CONNECTREFUSED: return "CONNECTREFUSED";
        case RelayCell.REASON_EXITPOLICY: return "EXITPOLICY";
        case RelayCell.REASON_DESTROY: return "DESTROY";
        case RelayCell.REASON_DONE: return "DONE";
        case RelayCell.REASON_TIMEOUT: return "TIMEOUT";
        case RelayCell.REASON_NOROUTE: return "NOROUTE";
        case RelayCell.REASON_HIBERNATING: return "HIBERNATING";
        case RelayCell.REASON_INTERNAL: return "INTERNAL";
        case RelayCell.REASON_RESOURCELIMIT: return "RESOURCELIMIT";
        case RelayCell.REASON_CONNRESET: return "CONNRESET";
        case RelayCell.REASON_TORPROTOCOL: return "TORPROTOCOL";
        case RelayCell.REASON_NOTDIRECTORY: return "NOTDIRECTORY";
        default: return "unknown reason";
        }
    }

    private void considerSendingSendme() {
        synchronized(windowLock) {
            while(!isClosed && !inputStream.isEndReceived() && deliverWindow <= (STREAMWINDOW_START - STREAMWINDOW_INCREMENT)
                    && inputStream.unflushedCellCount() < STREAMWINDOW_MAX_UNFLUSHED) {
                final RelayCell sendme = circuit.createRelayCell(RelayCell.RELAY_SENDME, streamId, targetNode);
                circuit.sendRelayCell(sendme);
                deliverWindow += STREAMWINDOW_INCREMENT;
            }
        }
    }

    @Override
    public int getStreamId() {
        return streamId;
    }

    @Override
    public Circuit getCircuit() {
        return circuit;
    }

    @Override
    public CircuitNode getTargetNode() {
        return targetNode;
    }

    @Override
    public void close() {
        if(isClosed){
            return;
        }

        logger.debug("Closing stream "+ this);

        synchronized(windowLock) {
            if(isClosed) {
                // Another thread was first; it does the rest
                return;
            }
            isClosed = true;
            closedNanos = System.nanoTime();
            windowLock.notifyAll();
        }
        wakeCircuitWindowWaiters();
        synchronized(waitConnectLock) {
            // A thread waiting for CONNECTED or RESOLVED gives up at once (3.5.0)
            waitConnectLock.notifyAll();
        }
        inputStream.close();
        outputStream.close();
        noteUnread(0);
        circuit.removeStream(this);
        if(autoclose) {
            circuit.markForClose();
        }

        if(!relayEndReceived) {
            final RelayCell cell = new RelayCellImpl(circuit.getFinalCircuitNode(), circuit.getCircuitId(), streamId, RelayCell.RELAY_END);
            cell.putByte(RelayCell.REASON_DONE);
            circuit.sendRelayCellToFinalNode(cell);
        }
    }

    /*
     * The circuit closed: wake a thread that waits to send on the stream,
     * even if the application has closed the stream and waits to send the
     * last of its data.
     */
    void circuitClosed() {
        synchronized(windowLock) {
            windowLock.notifyAll();
        }
    }

    /* Called before BEGIN_DIR is sent, so no data of the stream is counted. */
    void markDirectoryStream() {
        isDirectoryStream = true;
    }

    private void countStreamBytesRead(int n) {
        if(trafficCounter != null && !isDirectoryStream) {
            trafficCounter.addStreamBytesRead(n);
        }
    }

    /* Called by the output stream for each DATA cell sent. */
    void countStreamBytesWritten(int n) {
        if(trafficCounter != null && !isDirectoryStream) {
            trafficCounter.addStreamBytesWritten(n);
        }
    }

    /* A snapshot for CircuitInfo#getStreams() */
    StreamInfo getInfo(boolean onionService) {
        final StreamInfo.Kind kind = isDirectoryStream ? StreamInfo.Kind.DIRECTORY
                : isResolveStream ? StreamInfo.Kind.RESOLVE
                : onionService ? StreamInfo.Kind.ONION_SERVICE : StreamInfo.Kind.EXIT;
        final boolean hasHost = (kind == StreamInfo.Kind.EXIT || kind == StreamInfo.Kind.RESOLVE);
        return new StreamInfo(kind, hasHost ? infoHost : null, isDirectoryStream ? 0 : infoPort,
                Math.max(0, System.currentTimeMillis() - createdAt), outputStream.getBytesSent(), inputStream.getBytesReceived());
    }

    public void openDirectory(long timeout) throws InterruptedException, TimeoutException, StreamConnectFailedException {
        markDirectoryStream();
        streamTarget = "[Directory]";
        final RelayCell cell = new RelayCellImpl(circuit.getFinalCircuitNode(), circuit.getCircuitId(), streamId, RelayCell.RELAY_BEGIN_DIR);
        circuit.sendRelayCellToFinalNode(cell);
        waitForRelayConnected(timeout);
    }

    /* Set by resolve(): the stream id serves only RELAY_RESOLVE, no stream is opened */
    private volatile boolean isResolveStream;

    /**
     * Ask the exit for the addresses of <code>hostname</code> (RELAY_RESOLVE)
     * and return its RELAY_RESOLVED answer.  No stream is opened at the exit,
     * so none is closed: the id is released without RELAY_END.
     *
     * @throws StreamConnectFailedException with REASON_RESOLVEFAILED for a
     *         transient error of the exit's resolver, or the reason of a
     *         RELAY_END.
     */
    ResolveAnswer resolve(String hostname, long timeout) throws InterruptedException, TimeoutException, StreamConnectFailedException {
        isResolveStream = true;
        streamTarget = SafeLogging.target(hostname, 0);
        infoHost = hostname;
        try {
            final RelayCell cell = new RelayCellImpl(circuit.getFinalCircuitNode(), circuit.getCircuitId(), streamId, RelayCell.RELAY_RESOLVE);
            cell.putString(hostname);
            circuit.sendRelayCellToFinalNode(cell);
            final long start = System.currentTimeMillis();
            long elapsed = 0;
            final byte[] payload;
            synchronized(waitConnectLock) {
                while(resolvedPayload == null) {
                    if(relayEndReceived) {
                        throw new StreamConnectFailedException(relayEndReason);
                    }
                    if(isClosed) {
                        throw StreamConnectFailedException.circuitClosed();
                    }
                    if(elapsed >= timeout) {
                        throw new TimeoutException();
                    }
                    waitConnectLock.wait(timeout - elapsed);
                    elapsed = System.currentTimeMillis() - start;
                }
                payload = resolvedPayload;
            }
            return ResolveAnswer.parse(payload);
        } finally {
            relayEndReceived = true;	// nothing to end at the exit
            isClosed = true;
            circuit.removeStream(this);
        }
    }

    /* BEGIN flags (tor-spec section 6.2) */
    static final int BEGIN_FLAG_IPV6_OK = 1;
    static final int BEGIN_FLAG_IPV4_NOT_OK = 2;
    static final int BEGIN_FLAG_IPV6_PREFERRED = 4;

    void openExit(String target, int port, long timeout) throws InterruptedException, TimeoutException, StreamConnectFailedException {
        openExit(target, port, 0, timeout);
    }

    /*
     * BEGIN: "ADDRPORT" NUL, then FLAGS (4 bytes), which C tor sends only
     * when it is not 0.  An IPv6 address comes in brackets.
     */
    void openExit(String target, int port, int flags, long timeout) throws InterruptedException, TimeoutException, StreamConnectFailedException {
        streamTarget = SafeLogging.target(target, port);
        infoHost = target;
        infoPort = port;
        final RelayCell cell = new RelayCellImpl(circuit.getFinalCircuitNode(), circuit.getCircuitId(), streamId, RelayCell.RELAY_BEGIN);
        cell.putString(target + ":"+ port);
        if(flags != 0) {
            cell.putInt(flags);
        }
        circuit.sendRelayCellToFinalNode(cell);
        waitForRelayConnected(timeout);
    }

    private void waitForRelayConnected(long timeout) throws InterruptedException, TimeoutException, StreamConnectFailedException {
        final long start = System.currentTimeMillis();
        long elapsed = 0;
        synchronized(waitConnectLock) {
            while(!relayConnectedReceived) {
                if(relayEndReceived) {
                    throw new StreamConnectFailedException(relayEndReason);
                }
                /*
                 * Closed without RELAY_END: the circuit was destroyed (or the
                 * stream closed).  Before 3.5.0 the wait went on until the
                 * timeout, 10 to 20 seconds, for an answer that could not come.
                 */
                if(isClosed) {
                    throw StreamConnectFailedException.circuitClosed();
                }
                if(elapsed >= timeout) {
                    throw new TimeoutException();
                }
                waitConnectLock.wait(timeout - elapsed);
                elapsed = System.currentTimeMillis() - start;
            }
        }
    }

    @Override
    public InputStream getInputStream() {
        return inputStream;
    }

    @Override
    public OutputStream getOutputStream() {
        return outputStream;
    }

    /*
     * Wait until a DATA cell may be sent, and take its place in the stream's
     * window.  False if none may be sent any more, see waitForStreamWindow().
     */
    boolean waitForSendWindowAndDecrement(boolean closing) {
        return waitForStreamWindow(true, closing) && waitForCircuitWindow(sendWait(closing));
    }

    /*
     * Send a DATA cell for which waitForSendWindowAndDecrement() returned
     * true.  Another stream may have taken the room meanwhile; false if this
     * one ended while waiting for more.
     */
    boolean sendData(RelayCell cell, boolean closing) {
        return circuit.sendStreamData(cell, sendWait(closing));
    }

    /*
     * How long the last of the data waits for room once the application has
     * closed the stream (3.6.0).  Without a limit an exit that acknowledges
     * nothing kept the closing thread for as long as the circuit lived.
     */
    private final static long CLOSE_WAIT_MILLIS = 60 * 1000;
    private static volatile long closeWaitMillis = CLOSE_WAIT_MILLIS;
    private volatile long closedNanos;

    static void setCloseWaitForTests(long millis) {
        closeWaitMillis = (millis > 0) ? millis : CLOSE_WAIT_MILLIS;
    }

    /* 0 if the stream is open; else what is left of the time above, or -1 */
    private long closeWaitLeft() {
        if(!isClosed) {
            return 0;
        }
        final long left = closeWaitMillis - (System.nanoTime() - closedNanos) / 1000000;
        return (left > 0) ? left : -1;
    }

    private SendWait sendWait(final boolean closing) {
        return new SendWait() {
            public long millisLeft() {
                if(relayEndReceived || circuit.isClosedForSending() || (isClosed && !closing)) {
                    return -1;
                }
                return closeWaitLeft();
            }
        };
    }

    private void wakeCircuitWindowWaiters() {
        if(targetNode instanceof CircuitNodeImpl) {
            ((CircuitNodeImpl) targetNode).wakeSenders();
        }
        final ConfluxSet conflux = circuit.getConflux();
        if(conflux != null) {
            conflux.wakeSenders();
        }
    }

    @Override
    public void waitForSendWindow() {
        if(waitForStreamWindow(false, false)) {
            waitForCircuitWindow(sendWait(false));
        }
    }

    /*
     * Wait for the stream's window, or with flow control for XON.  Not once
     * that cannot come any more (3.5.0), and then return false:
     *
     * - the exit ended the stream.  It acknowledges nothing on it after
     *   RELAY_END, so a server that closed a connection without reading
     *   what it was sent left the sending thread waiting until the circuit
     *   closed, which a circuit with an open stream does not do by itself;
     *
     * - the application closed the stream from another thread.  The thread
     *   that closes it may still wait to send the last of the data
     *   ("closing");
     *
     * - the circuit closed.
     */
    private boolean waitForStreamWindow(boolean decrement, boolean closing) {
        synchronized(windowLock) {
            while(flowControl ? xoffReceived : packageWindow <= 0) {
                if(relayEndReceived || circuit.isClosedForSending() || (isClosed && !closing)) {
                    return false;
                }
                if(flowControl && isClosed) {
                    // The last cell, which the exit has room for
                    return true;
                }
                final long left = closeWaitLeft();
                if(left < 0) {
                    return false;
                }
                try {
                    windowLock.wait(left);
                } catch (InterruptedException e) {
                    throw new TorException("Thread interrupted while waiting for "+ (flowControl ? "XON" : "stream package window"));
                }
            }
            if(decrement && !flowControl) {
                packageWindow--;
            }
            return true;
        }
    }

    /* False if the stream ended before there was room */
    private boolean waitForCircuitWindow(SendWait wait) {
        final ConfluxSet conflux = circuit.getConflux();
        if(conflux == null || !conflux.isLinked()) {
            // On a conflux set the window of whatever leg the set chooses (ConfluxSet#send)
            if(targetNode instanceof CircuitNodeImpl) {
                return ((CircuitNodeImpl) targetNode).waitForSendWindow(wait);
            }
            targetNode.waitForSendWindow();
        }
        return true;
    }

    public String toString() {
        return "[Stream stream_id="+ streamId + " circuit="+ circuit +" target="+ streamTarget +"]";
    }

    public void dashboardRender(DashboardRenderer renderer, PrintWriter writer, int flags) throws IOException {
        writer.print("     ");
        writer.print("[Stream stream_id="+ streamId + " cid="+ Integer.toHexString(circuit.getCircuitId()));
        if(relayConnectedReceived) {
            writer.print(" sent="+outputStream.getBytesSent() + " recv="+ inputStream.getBytesReceived());
        } else {
            writer.print(" (waiting connect)");
        }
        writer.print(" target="+ streamTarget);
        writer.println("]");
    }
}
