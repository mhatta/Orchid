package com.subgraph.orchid.transport;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.BridgeConnectionFailure;

/*
 * Name lookups for pluggable transports, on a few shared threads.
 *
 * A lookup must not take longer than the connection may, and the system's
 * resolver may wait for its own timeouts, many seconds on a network that
 * drops DNS queries; so the lookup runs in another thread and the caller
 * waits no longer than its deadline.  Before 3.1.1 each lookup had a
 * thread of its own, and a lookup that ran out of time was left running:
 * on such a network, trying the bridges again and again piled up threads.
 *
 * Now at most MAX_THREADS lookups run at once; more wait their turn.  A
 * lookup of a name that is already being looked up (by the same resolver)
 * joins it rather than starting another.  When every caller waiting for a
 * lookup has given up, the lookup is cancelled (its thread interrupted).
 *
 * No name in the messages: it is the bridge's.
 */
final class HostLookups {
    static final int MAX_THREADS = 4;

    private static final ThreadPoolExecutor executor = createExecutor();
    private static final Map<Key, Lookup> inFlight = new HashMap<Key, Lookup>();

    private HostLookups() {}

    private static ThreadPoolExecutor createExecutor() {
        final ThreadPoolExecutor e = new ThreadPoolExecutor(MAX_THREADS, MAX_THREADS,
                30, TimeUnit.SECONDS, new LinkedBlockingQueue<Runnable>(), new ThreadFactory() {
                    public Thread newThread(Runnable r) {
                        final Thread t = new Thread(r, "Orchid name lookup");
                        t.setDaemon(true);
                        return t;
                    }
                });
        e.allowCoreThreadTimeOut(true);
        return e;
    }

    /* The addresses of host (who: the start of the messages), waiting until deadline (System.currentTimeMillis()) at most. */
    static InetAddress[] resolve(String who, HostResolver resolver, String host, long deadline) throws IOException {
        final Lookup lookup = join(resolver, host);
        try {
            final long left = deadline - System.currentTimeMillis();
            if(left <= 0) {
                throw new TimeoutException();
            }
            final InetAddress[] addresses = lookup.get(left, TimeUnit.MILLISECONDS);
            if(addresses == null || addresses.length == 0) {
                throw new TransportException(BridgeConnectionFailure.NAME_LOOKUP, who +": the server's name has no address");
            }
            return addresses;
        } catch(TimeoutException e) {
            throw new SocketTimeoutException(who +": the server's name could not be looked up in time");
        } catch(ExecutionException e) {
            throw new TransportException(BridgeConnectionFailure.NAME_LOOKUP, who +": the server's name could not be looked up ("
                    + e.getCause().getClass().getSimpleName() +")");
        } catch(InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException(who +": interrupted while looking up the server's name");
        } finally {
            leave(lookup);
        }
    }

    private static Lookup join(HostResolver resolver, String host) {
        final Key key = new Key(resolver, host);
        synchronized(inFlight) {
            Lookup lookup = inFlight.get(key);
            // A lookup that has just finished may not have left the map yet: its answer is not reused
            if(lookup == null || lookup.isDone()) {
                lookup = new Lookup(key);
                inFlight.put(key, lookup);
                executor.execute(lookup);
            }
            lookup.waiters++;
            return lookup;
        }
    }

    private static void leave(Lookup lookup) {
        synchronized(inFlight) {
            lookup.waiters--;
            if(lookup.waiters == 0 && !lookup.isDone()) {
                inFlight.remove(lookup.key);
                lookup.cancel(true);
            }
        }
    }

    /* For tests: lookups running or waiting for a thread. */
    static int inFlightCount() {
        synchronized(inFlight) {
            return inFlight.size();
        }
    }

    private static final class Lookup extends FutureTask<InetAddress[]> {
        private final Key key;
        private int waiters; // guarded by inFlight

        Lookup(final Key key) {
            super(new Callable<InetAddress[]>() {
                public InetAddress[] call() throws IOException {
                    return key.resolver.resolve(key.host);
                }
            });
            this.key = key;
        }

        @Override
        protected void done() {
            synchronized(inFlight) {
                if(inFlight.get(key) == this) {
                    inFlight.remove(key);
                }
            }
        }
    }

    private static final class Key {
        private final HostResolver resolver;
        private final String host;

        Key(HostResolver resolver, String host) {
            this.resolver = resolver;
            this.host = host;
        }

        @Override
        public boolean equals(Object o) {
            if(!(o instanceof Key)) {
                return false;
            }
            final Key other = (Key) o;
            return resolver == other.resolver && host.equals(other.host);
        }

        @Override
        public int hashCode() {
            return System.identityHashCode(resolver) * 31 + host.hashCode();
        }
    }
}
