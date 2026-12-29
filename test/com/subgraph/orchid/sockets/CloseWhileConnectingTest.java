package com.subgraph.orchid.sockets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.net.SocketException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.easymock.EasyMock;
import org.junit.Test;

import com.subgraph.orchid.Stream;
import com.subgraph.orchid.StreamOptions;
import com.subgraph.orchid.TorClient;

/**
 * A socket closed while it connects, as when an HTTP client cancels a
 * request.  The connecting thread went on, for up to two minutes, and the
 * stream it got then belonged to a socket that was closed already.
 */
public class CloseWhileConnectingTest {
	private final CountDownLatch opening = new CountDownLatch(1);
	private final CountDownLatch proceed = new CountDownLatch(1);
	private final AtomicReference<Throwable> thrown = new AtomicReference<Throwable>();
	private volatile boolean interruptedAfter;

	private Thread connect(final OrchidSocketImpl socket) {
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					socket.connect("example.com", 80);
				} catch (Throwable e) {
					thrown.set(e);
				}
				interruptedAfter = Thread.currentThread().isInterrupted();
			}
		});
		t.start();
		return t;
	}

	@Test(timeout = 20000)
	public void testCloseEndsTheWait() throws Exception {
		final OrchidSocketImpl socket = new OrchidSocketImpl(new TorClient() {
			@Override
			public Stream openExitStreamTo(String host, int port, StreamOptions options) throws InterruptedException {
				opening.countDown();
				proceed.await();
				return null;
			}
		});
		final Thread t = connect(socket);
		opening.await();
		socket.close();
		t.join(5000);
		assertFalse("still connecting", t.isAlive());
		assertEquals(SocketException.class, thrown.get().getClass());
		assertEquals("Socket closed", thrown.get().getMessage());
		assertFalse("the interrupt is Orchid's own", interruptedAfter);
	}

	/* The stream opened just as the socket was closed */
	@Test(timeout = 20000)
	public void testAStreamThatComesTooLateIsClosed() throws Exception {
		final CountDownLatch closed = new CountDownLatch(1);
		final Stream stream = EasyMock.createNiceMock(Stream.class);
		stream.close();
		EasyMock.expectLastCall().andAnswer(new org.easymock.IAnswer<Object>() {
			public Object answer() {
				closed.countDown();
				return null;
			}
		}).once();
		EasyMock.replay(stream);
		final OrchidSocketImpl socket = new OrchidSocketImpl(new TorClient() {
			@Override
			public Stream openExitStreamTo(String host, int port, StreamOptions options) {
				opening.countDown();
				while(proceed.getCount() > 0) {
					Thread.yield();
				}
				return stream;
			}
		});
		final Thread t = connect(socket);
		opening.await();
		socket.close();
		proceed.countDown();
		assertTrue("the stream was kept", closed.await(5, TimeUnit.SECONDS));
		t.join();
		assertEquals("Socket closed", thrown.get().getMessage());
		assertNull(socket.getConnectedStream());
	}
}
