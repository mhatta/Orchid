package com.subgraph.orchid.misc;

import java.io.Closeable;
import java.io.IOException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/**
 * Closes a socket when the time for a whole handshake is up.
 * <p>
 * The read timeout of a socket is for one read: each byte that arrives
 * starts it again.  A peer, or whoever holds the network between, that
 * sends a byte now and then could so keep a handshake going for hours, and
 * the next guard, bridge or front was not tried.
 * <pre>
 * final SocketDeadline limit = SocketDeadline.start(deadline, socket);
 * try {
 *     // the handshake
 * } catch(IOException e) {
 *     throw limit.end() ? new SocketTimeoutException("...") : e;
 * } finally {
 *     limit.end();
 * }
 * </pre>
 */
public final class SocketDeadline {
    private static final ScheduledThreadPoolExecutor timer = createTimer();

    private static Thread daemon(Runnable r, String name) {
        final Thread t = new Thread(r, name);
        t.setDaemon(true);
        return t;
    }

    private static ScheduledThreadPoolExecutor createTimer() {
        final ScheduledThreadPoolExecutor e = new ScheduledThreadPoolExecutor(1, new ThreadFactory() {
            public Thread newThread(Runnable r) {
                return daemon(r, "Orchid handshake deadlines");
            }
        });
        // Nothing stays behind when no handshake is under way
        e.setRemoveOnCancelPolicy(true);
        e.setKeepAliveTime(10, TimeUnit.SECONDS);
        e.allowCoreThreadTimeOut(true);
        return e;
    }

    private final Closeable socket;
    private ScheduledFuture<?> alarm;
    private boolean passed;
    private boolean ended;

    private SocketDeadline(Closeable socket) {
        this.socket = socket;
    }

    /** Close <code>socket</code> at <code>deadline</code> (System.currentTimeMillis()), unless {@link #end()} comes first. */
    public static SocketDeadline start(long deadline, Closeable socket) {
        final SocketDeadline d = new SocketDeadline(socket);
        synchronized(d) {
            d.alarm = timer.schedule(new Runnable() {
                public void run() {
                    d.pass();
                }
            }, Math.max(0, deadline - System.currentTimeMillis()), TimeUnit.MILLISECONDS);
        }
        return d;
    }

    private void pass() {
        synchronized(this) {
            if(ended) {
                return;
            }
            passed = true;
        }
        // In a thread of its own: TLS says goodbye when it is closed, which can wait
        daemon(new Runnable() {
            public void run() {
                try {
                    socket.close();
                } catch(IOException e) {
                    // closed anyway
                }
            }
        }, "Orchid handshake timeout").start();
    }

    /** The handshake is over, well or not.  True if the time was up before: the socket is closed then, or about to be. */
    public synchronized boolean end() {
        ended = true;
        alarm.cancel(false);
        return passed;
    }
}
