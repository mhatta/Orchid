package com.subgraph.orchid.transport;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Test;

/* 3.1.1: name lookups for transports share a few threads and are coalesced. */
public class HostLookupsTest {

    /* A resolver that holds every lookup until released, and counts them. */
    private static final class HeldResolver implements HostResolver {
        final CountDownLatch release = new CountDownLatch(1);
        final AtomicInteger calls = new AtomicInteger();
        final AtomicInteger running = new AtomicInteger();
        final AtomicInteger mostAtOnce = new AtomicInteger();

        public InetAddress[] resolve(String host) throws IOException {
            calls.incrementAndGet();
            final int now = running.incrementAndGet();
            mostAtOnce.accumulateAndGet(now, Math::max);
            try {
                if(!release.await(20, TimeUnit.SECONDS)) {
                    throw new IOException("not released");
                }
            } catch (InterruptedException e) {
                throw new java.io.InterruptedIOException();
            } finally {
                running.decrementAndGet();
            }
            return new InetAddress[] { InetAddress.getLoopbackAddress() };
        }
    }

    private static List<Future<InetAddress[]>> lookUp(ExecutorService callers, final HostResolver r, List<String> hosts) {
        final List<Future<InetAddress[]>> results = new ArrayList<Future<InetAddress[]>>();
        for(final String h: hosts) {
            results.add(callers.submit(new Callable<InetAddress[]>() {
                public InetAddress[] call() throws IOException {
                    return HostLookups.resolve("WebTunnel", r, h, System.currentTimeMillis() + 15000);
                }
            }));
        }
        return results;
    }

    @Test(timeout = 30000)
    public void lookupsOfTheSameNameAreCoalesced() throws Exception {
        final HeldResolver r = new HeldResolver();
        final ExecutorService callers = Executors.newFixedThreadPool(8);
        try {
            final List<String> hosts = new ArrayList<String>();
            for(int i = 0; i < 8; i++) {
                hosts.add("bridge.example");
            }
            final List<Future<InetAddress[]>> results = lookUp(callers, r, hosts);
            Thread.sleep(500);
            r.release.countDown();
            for(Future<InetAddress[]> f: results) {
                assertEquals(1, f.get(10, TimeUnit.SECONDS).length);
            }
            assertEquals(1, r.calls.get());
        } finally {
            callers.shutdownNow();
        }
    }

    @Test(timeout = 30000)
    public void noMoreThanAFewLookupsRunAtOnce() throws Exception {
        final HeldResolver r = new HeldResolver();
        final ExecutorService callers = Executors.newFixedThreadPool(12);
        try {
            final List<String> hosts = new ArrayList<String>();
            for(int i = 0; i < 12; i++) {
                hosts.add("bridge"+ i +".example");
            }
            final List<Future<InetAddress[]>> results = lookUp(callers, r, hosts);
            Thread.sleep(800);
            assertTrue("running at once: "+ r.mostAtOnce.get(), r.mostAtOnce.get() <= HostLookups.MAX_THREADS);
            r.release.countDown();
            for(Future<InetAddress[]> f: results) {
                f.get(10, TimeUnit.SECONDS);
            }
            assertEquals(12, r.calls.get());
            assertTrue(r.mostAtOnce.get() <= HostLookups.MAX_THREADS);
        } finally {
            callers.shutdownNow();
        }
    }

    @Test(timeout = 30000)
    public void aLookupNobodyWaitsForIsCancelled() throws Exception {
        final HeldResolver r = new HeldResolver();
        try {
            HostLookups.resolve("WebTunnel", r, "secret.example", System.currentTimeMillis() + 300);
            fail();
        } catch (SocketTimeoutException expected) {
            assertFalse(expected.getMessage().contains("secret"));
        }
        // The thread was interrupted and is free again.
        for(int i = 0; i < 100 && r.running.get() > 0; i++) {
            Thread.sleep(20);
        }
        assertEquals(0, r.running.get());
        assertEquals(0, HostLookups.inFlightCount());
    }

    @Test(timeout = 30000)
    public void aFinishedLookupIsNotKept() throws Exception {
        final AtomicInteger calls = new AtomicInteger();
        final HostResolver r = new HostResolver() {
            public InetAddress[] resolve(String host) {
                calls.incrementAndGet();
                return new InetAddress[] { InetAddress.getLoopbackAddress() };
            }
        };
        HostLookups.resolve("WebTunnel", r, "bridge.example", System.currentTimeMillis() + 5000);
        HostLookups.resolve("WebTunnel", r, "bridge.example", System.currentTimeMillis() + 5000);
        assertEquals("addresses are not cached here", 2, calls.get());
    }
}
