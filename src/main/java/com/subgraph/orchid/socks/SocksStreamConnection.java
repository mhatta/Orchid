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
        SocksStreamConnection ssc = new SocksStreamConnection(socket, stream);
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

    private SocksStreamConnection(Socket socket, Stream stream) {
        this.socket = socket;
        this.stream = stream;
        torInputStream = stream.getInputStream();
        torOutputStream = stream.getOutputStream();

        incomingThread = createIncomingThread();
        outgoingThread = createOutgoingThread();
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
                    socket.getOutputStream().write(incomingBuffer, 0, n);
                    socket.getOutputStream().flush();
                } else {
                    closeStream(torInputStream);
                    return;
                }
            }
        }
    }

    private void outgoingTransferLoop() throws IOException {
        final byte[] outgoingBuffer = new byte[TRANSFER_BUFFER_SIZE];
        while(true) {
            stream.waitForSendWindow();
            final int n = socket.getInputStream().read(outgoingBuffer);
            if(n == -1) {
                torOutputStream.close();
                logger.debug("EOF on SOCKS socket connected to "+ stream);
                return;
            } else if(n > 0) {
                logger.debug("Transferring "+ n +" bytes from SOCKS socket to "+ stream);
                try {
                    torOutputStream.write(outgoingBuffer, 0, n);
                    torOutputStream.flush();
                } catch (IOException e) {
                    discardFromSocket(outgoingBuffer);
                    throw e;
                }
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
