package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.easymock.EasyMock;
import org.junit.After;
import org.junit.Test;

import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamOptions;
import com.subgraph.orchid.config.TorConfigImpl;

/*
 * Opening a stream to an exit: retries on other circuits, the limit on
 * exits that cannot resolve the name, and the deadline (3.1.1).
 */
public class PendingExitStreamsTest {
    private final PendingExitStreams pending = new PendingExitStreams(new TorConfigImpl());
    private final ExecutorService caller = Executors.newSingleThreadExecutor();

    @After
    public void tearDown() {
        caller.shutdownNow();
    }

    private Future<Stream> open(final String host, final long timeoutMillis) {
        return caller.submit(new Callable<Stream>() {
            public Stream call() throws Exception {
                return pending.openExitStream(host, 443, null, timeoutMillis);
            }
        });
    }

    /* The next request waiting for an exit, as the circuit creation task would take it. */
    private StreamExitRequest nextRequest() throws InterruptedException {
        for(int i = 0; i < 500; i++) {
            final List<StreamExitRequest> requests = pending.getUnreservedPendingRequests();
            if(!requests.isEmpty() && requests.get(0).reserveRequest()) {
                return requests.get(0);
            }
            Thread.sleep(5);
        }
        throw new AssertionError("no request is waiting");
    }

    private static Throwable cause(Future<Stream> f) throws InterruptedException, TimeoutException {
        try {
            f.get(5, TimeUnit.SECONDS);
        } catch (ExecutionException e) {
            return e.getCause();
        }
        throw new AssertionError("the stream was opened");
    }

    @Test
    public void aNameThatThreeExitsCannotResolveIsGivenUp() throws Exception {
        final Future<Stream> f = open("does-not-exist.invalid", 0);
        for(int i = 0; i < PendingExitStreams.MAX_EXIT_FAILURES; i++) {
            nextRequest().setStreamOpenFailure(RelayCell.REASON_RESOLVEFAILED);
        }
        final Throwable t = cause(f);
        assertTrue(t.toString(), t instanceof OpenFailedException);
        assertFalse("the name is not in the message", t.getMessage().contains("does-not-exist"));
        assertTrue(pending.getUnreservedPendingRequests().isEmpty());
    }

    /* 3.6.1: tor's exits say MISC for a connection that was refused */
    @Test
    public void aServerThatThreeExitsCannotReachIsGivenUp() throws Exception {
        final Future<Stream> f = open("example.com", 0);
        nextRequest().setStreamOpenFailure(RelayCell.REASON_MISC);
        nextRequest().setCompletedTimeout();
        nextRequest().setStreamOpenFailure(RelayCell.REASON_NOROUTE);
        nextRequest().setStreamOpenFailure(RelayCell.REASON_MISC);
        final Throwable t = cause(f);
        assertTrue(t.toString(), t instanceof OpenFailedException);
        assertEquals("Failure at exit node", t.getMessage());
        assertEquals(RelayCell.REASON_MISC, ((OpenFailedException) t).getEndReason());
        assertTrue(pending.getUnreservedPendingRequests().isEmpty());
    }

    @Test
    public void theExceptionHasTheReasonOfTheExit() throws Exception {
        final Future<Stream> refused = open("example.com", 0);
        nextRequest().setExitFailed(RelayCell.REASON_CONNECTREFUSED);
        assertEquals(RelayCell.REASON_CONNECTREFUSED, ((OpenFailedException) cause(refused)).getEndReason());

        final Future<Stream> noExit = open("example.com", 0);
        nextRequest().setNoMatchingExit("none");
        assertEquals(-1, ((OpenFailedException) cause(noExit)).getEndReason());
    }

    /* There is no other exit that could do better */
    @Test
    public void aPinnedExitIsNotAskedForEver() throws Exception {
        final ExitConstraint pinned = ExitConstraint.of(StreamOptions.builder()
                .exitFingerprint("0123456789ABCDEF0123456789ABCDEF01234567").build());
        final Future<Stream> f = caller.submit(new Callable<Stream>() {
            public Stream call() throws Exception {
                return pending.openExitStream("example.com", 443, null, pinned, 0);
            }
        });
        for(int i = 0; i < PendingExitStreams.MAX_EXIT_FAILURES; i++) {
            nextRequest().setStreamOpenFailure(RelayCell.REASON_EXITPOLICY);
        }
        assertEquals(RelayCell.REASON_EXITPOLICY, ((OpenFailedException) cause(f)).getEndReason());
    }

    @Test
    public void otherRetryableFailuresAreRetried() throws Exception {
        final Stream stream = EasyMock.createMock(Stream.class);
        EasyMock.replay(stream);
        final Future<Stream> f = open("example.com", 0);
        // More than MAX_EXIT_FAILURES failures of another kind, then a resolve failure
        for(int i = 0; i < 5; i++) {
            nextRequest().setStreamOpenFailure(RelayCell.REASON_EXITPOLICY);
        }
        nextRequest().setCompletedTimeout();
        nextRequest().setStreamOpenFailure(RelayCell.REASON_RESOLVEFAILED);
        nextRequest().setCompletedSuccessfully(stream);
        assertSame(stream, f.get(5, TimeUnit.SECONDS));
        EasyMock.verify(stream);
    }

    @Test
    public void theDeadlineEndsTheWait() throws Exception {
        final long start = System.nanoTime();
        final Future<Stream> f = open("slow.example", 300);
        final StreamExitRequest request = nextRequest();
        final Throwable t = cause(f);
        final long elapsed = (System.nanoTime() - start) / 1000000;
        assertTrue(t.toString(), t instanceof TimeoutException);
        assertTrue("gave up after "+ elapsed +" ms", elapsed >= 250 && elapsed < 3000);
        assertTrue(pending.getUnreservedPendingRequests().isEmpty());

        // A stream that opens after the caller gave up is closed, not left on the circuit.
        final Stream late = EasyMock.createMock(Stream.class);
        late.close();
        EasyMock.expectLastCall();
        EasyMock.replay(late);
        request.setCompletedSuccessfully(late);
        EasyMock.verify(late);
    }

    @Test
    public void anAttemptWaitsNoLongerThanTheDeadline() throws Exception {
        final Future<Stream> f = open("example.com", 2000);
        final StreamExitRequest request = nextRequest();
        final long attempt = request.getStreamTimeout();
        assertTrue("one attempt may wait "+ attempt +" ms", attempt > 0 && attempt <= 2000);
        f.cancel(true);
    }

    @Test
    public void withoutATimeoutTheDefaultApplies() throws Exception {
        final Future<Stream> f = open("example.com", 0);
        final StreamExitRequest request = nextRequest();
        final long remaining = request.getRemainingTime();
        assertTrue(remaining > PendingExitStreams.DEFAULT_OPEN_TIMEOUT - 5000
                && remaining <= PendingExitStreams.DEFAULT_OPEN_TIMEOUT);
        assertEquals(10 * 1000, request.getStreamTimeout());
        f.cancel(true);
    }

    @Test
    public void resolveFailuresAreCountedPerRequest() {
        final StreamExitRequest r = new StreamExitRequest(new Object(), "example.com", 443);
        assertEquals(1, r.noteExitFailure());
        assertEquals(2, r.noteExitFailure());
        assertNull(r.getIsolationKey());
    }

    /* 3.2.0: a late stream is closed outside the lock that all requests share (Z3) */
    @Test(timeout = 20000)
    public void closingALateStreamHoldsUpNoOtherRequest() throws Exception {
        final Future<Stream> first = open("slow.example", 200);
        final StreamExitRequest late = nextRequest();
        cause(first);

        // Closing the late stream blocks, as a write on a congested connection would.
        final java.util.concurrent.CountDownLatch closing = new java.util.concurrent.CountDownLatch(1);
        final java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        final Stream stuck = EasyMock.createMock(Stream.class);
        stuck.close();
        EasyMock.expectLastCall().andAnswer(new org.easymock.IAnswer<Object>() {
            public Object answer() throws Throwable {
                closing.countDown();
                release.await();
                return null;
            }
        });
        EasyMock.replay(stuck);
        final Thread closer = new Thread(new Runnable() {
            public void run() {
                late.setCompletedSuccessfully(stuck);
            }
        });
        closer.start();
        assertTrue(closing.await(5, TimeUnit.SECONDS));

        // Meanwhile another request opens.
        final Stream stream = EasyMock.createMock(Stream.class);
        EasyMock.replay(stream);
        final Future<Stream> second = open("example.com", 0);
        nextRequest().setCompletedSuccessfully(stream);
        assertSame(stream, second.get(5, TimeUnit.SECONDS));

        release.countDown();
        closer.join(5000);
        EasyMock.verify(stuck);
    }
}
