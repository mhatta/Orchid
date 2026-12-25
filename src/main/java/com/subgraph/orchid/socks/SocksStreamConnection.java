package com.subgraph.orchid.socks;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;

import com.subgraph.orchid.Stream;
import com.subgraph.orchid.logging.Logger;

public class SocksStreamConnection {
    private static final Logger logger = Logger.getInstance(SocksStreamConnection.class);
	
    public static void runConnection(Socket socket, Stream stream) {
        runConnection(socket, stream, null);
    }

    /* With the listener's sessions, or null, which can then close the stream too */
    static void runConnection(Socket socket, Stream stream, ProxySessions sessions) {
        final SocksStreamConnection ssc = new SocksStreamConnection(socket, stream);
        if(sessions != null && !sessions.connected(socket, ssc)) {
            // Closed while the stream was being opened
            stream.close();
            return;
        }
        ssc.run();
    }
    private final static int TRANSFER_BUFFER_SIZE = 4096;
    /* How long to read what the client still sends once the stream takes no more */
    private final static int DISCARD_MILLIS = 5000;
    private final Stream stream;
    private final InputStream torInputStream;
    private final OutputStream torOutputStream;
    private final Socket socket;
    private final Thread incomingThread;
    private final Thread outgoingThread;
    private final Object lock = new Object();
    private volatile boolean outgoingClosed;
    private volatile boolean incomingClosed;
    /* System.nanoTime() since which data of the client waits to be sent, if any does */
    private volatile long sendingSince;
    private volatile boolean isSending;
    /* System.nanoTime() of the last data that went to the client */
    private volatile long lastReceived = System.nanoTime();

    private SocksStreamConnection(Socket socket, Stream stream) {
        this.socket = socket;
        this.stream = stream;
        torInputStream = stream.getInputStream();
        torOutputStream = stream.getOutputStream();

        incomingThread = createIncomingThread();
        outgoingThread = createOutgoingThread();
    }

    /*
     * For how many milliseconds nothing has moved although the client's
     * data waits to be sent: the server does not read, or the exit
     * acknowledges nothing (3.6.0).  0 if the connection is not in that
     * state; one that is merely idle is not.
     */
    long getStalledMillis() {
        if(!isSending) {
            return 0;
        }
        final long now = System.nanoTime();
        return Math.max(0, Math.min(now - sendingSince, now - lastReceived) / 1000000);
    }

    /*
     * End the connection, from any thread, without waiting: closing the
     * socket is not enough for a thread that waits to send on the stream,
     * or for one that waits for the server.
     */
    void abort() {
        try {
            socket.close();
        } catch (IOException e) {
            // closed anyway
        }
        // RELAY_END can wait on a congested connection
        final Thread t = new Thread(new Runnable() {
            public void run() {
                stream.close();
            }
        }, "Orchid proxy stream close");
        t.setDaemon(true);
        t.start();
    }

    private void run() {
        incomingThread.start();
        outgoingThread.start();
        synchronized(lock) {
            while(!(outgoingClosed && incomingClosed)) {
                try {
                    lock.wait();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }

            try {
                socket.close();
            } catch (IOException e) {
                logger.warn("IOException on SOCKS socket close(): "+ e.getMessage());
            }
            closeStream(torInputStream);
            closeStream(torOutputStream);
        }
    }

    private Thread createIncomingThread() {
        return new Thread(new Runnable() { 
            public void run() {
                try {
                    incomingTransferLoop();
                } catch (IOException e) {
                    logger.debug("System error on incoming stream IO  "+ stream +" : "+ e.getMessage());
                } finally {
                    synchronized(lock) {
                        incomingClosed = true;
                        lock.notifyAll();
                    }
                }
            }
        });
    }

    private Thread createOutgoingThread() {
        return new Thread(new Runnable() { 
            public void run() {
                try {
                    outgoingTransferLoop();
                } catch (IOException e) {
                    logger.debug("System error on outgoing stream IO "+ stream +" : "+ e.getMessage());
                } finally {
                    synchronized(lock) {
                        outgoingClosed = true;
                        lock.notifyAll();
                    }
                }
            }
        });
    }

    private void incomingTransferLoop() throws IOException {
        final byte[] incomingBuffer = new byte[TRANSFER_BUFFER_SIZE];
        while(true) {
            final int n = torInputStream.read(incomingBuffer);
            if(n == -1) {
                logger.debug("EOF on TOR input stream "+ stream);
                socket.shutdownOutput();
                return;
            } else if(n > 0) {
                logger.debug("Transferring "+ n +" bytes from "+ stream +" to SOCKS socket");
                if(!socket.isOutputShutdown()) {
                    try {
                        socket.getOutputStream().write(incomingBuffer, 0, n);
                        socket.getOutputStream().flush();
                    } catch (IOException e) {
                        // The client is gone
                        stream.close();
                        throw e;
                    }
                    lastReceived = System.nanoTime();
                } else {
                    closeStream(torInputStream);
                    return;
                }
            }
        }
    }

    private void startSending() {
        sendingSince = System.nanoTime();
        isSending = true;
    }

    private void outgoingTransferLoop() throws IOException {
        final byte[] outgoingBuffer = new byte[TRANSFER_BUFFER_SIZE];
        while(true) {
            /*
             * The data that the client may have sent waits while the window
             * is closed, and so does the news that the client closed.
             */
            startSending();
            stream.waitForSendWindow();
            isSending = false;
            final int n;
            try {
                n = socket.getInputStream().read(outgoingBuffer);
            } catch (IOException e) {
                /*
                 * The client reset the connection, or it was closed on our
                 * side.  Up to 3.5.0 the stream stayed open, and with it
                 * the client's place, until the server sent something.
                 */
                stream.close();
                throw e;
            }
            if(n == -1) {
                torOutputStream.close();
                logger.debug("EOF on SOCKS socket connected to "+ stream);
                return;
            } else if(n > 0) {
                logger.debug("Transferring "+ n +" bytes from SOCKS socket to "+ stream);
                startSending();
                try {
                    torOutputStream.write(outgoingBuffer, 0, n);
                    torOutputStream.flush();
                } catch (IOException e) {
                    isSending = false;
                    discardFromSocket(outgoingBuffer);
                    throw e;
                }
                isSending = false;
            }
        }
    }

    /*
     * The stream takes no more data (3.5.0): the server closed the
     * connection, perhaps with an answer that the client is to read, say
     * that the upload is too large.  Closing the socket with data of the
     * client unread would reset it, and the client could lose the answer.
     * So read what it sends, until it closes its side or for a few seconds.
     */
    private void discardFromSocket(byte[] buffer) {
        final long deadline = System.nanoTime() + DISCARD_MILLIS * 1000000L;
        try {
            while(true) {
                final long left = (deadline - System.nanoTime()) / 1000000L;
                if(left <= 0) {
                    return;
                }
                socket.setSoTimeout((int) left);
                if(socket.getInputStream().read(buffer) == -1) {
                    return;
                }
            }
        } catch (IOException e) {
            // timed out or closed
        }
    }

    private void closeStream(Closeable c) {
        try {
            c.close();
        } catch (IOException e) {
            logger.warn("Close failed on "+ c + " : "+ e.getMessage());
        }	
    }
}
