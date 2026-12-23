package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;

import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.socks.SocksStreamConnection;

/**
 * The exit ends a stream (RELAY_END) while the application is sending on
 * it and has to wait: the server closed the connection without reading what
 * it was sent.  No SENDME or XON will come for the stream any more.
 */
public class StreamEndWhileSendingTest {
	private final static int EXIT = 2;
	private final static int STREAM_WINDOW = 500;

	/* A stream on which nothing more can be sent for now */
	private static StreamImpl blockedStream(FakeRelay relay, CircuitImpl circuit, boolean flowControl) throws Exception {
		final StreamImpl stream = circuit.createNewStream();
		assertEquals(flowControl, stream.usesFlowControl());
		if(flowControl) {
			relay.sendBackward(EXIT, RelayCell.RELAY_COMMAND_XOFF, stream.getStreamId(), new byte[] { 0 });
			relay.drain();
		}
		return stream;
	}

	private static CircuitImpl circuit(FakeRelay relay, boolean flowControl) {
		return flowControl ? CongestionControlTest.buildExitCircuit(relay) : CircuitExtenderTest.buildCircuit(relay);
	}

	private static Thread writer(final StreamImpl stream, final AtomicReference<Throwable> thrown) {
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					while(true) {
						stream.getOutputStream().write(new byte[10000]);
						stream.getOutputStream().flush();
					}
				} catch(Throwable e) {
					thrown.set(e);
				}
			}
		}, "writer");
		t.setDaemon(true);
		t.start();
		return t;
	}

	private static void waitUntilWaiting(Thread t) throws InterruptedException {
		int n = 0;
		while(n < 10) {
			Thread.sleep(20);
			n = (t.getState() == Thread.State.WAITING) ? n + 1 : 0;
		}
	}

	private void writeEnds(boolean flowControl) throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = circuit(relay, flowControl);
		final StreamImpl stream = blockedStream(relay, circuit, flowControl);
		final AtomicReference<Throwable> thrown = new AtomicReference<Throwable>();
		final Thread t = writer(stream, thrown);
		waitUntilWaiting(t);

		relay.sendBackward(EXIT, RelayCell.RELAY_END, stream.getStreamId(), new byte[] { RelayCell.REASON_DONE });
		t.join(3000);
		assertFalse("the writer still waits", t.isAlive());
		assertTrue(String.valueOf(thrown.get()), thrown.get() instanceof IOException);

		// What came before the end can still be read, then the end
		assertEquals(-1, stream.getInputStream().read());
		stream.close();
		assertTrue(circuit.getActiveStreams().isEmpty());
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testWriteEndsWithFlowControl() throws Exception {
		writeEnds(true);
	}

	@Test(timeout = 20000)
	public void testWriteEndsWithStreamWindow() throws Exception {
		writeEnds(false);
	}

	/* Another thread closes the stream while one waits to send on it */
	private void closeEnds(boolean flowControl) throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = circuit(relay, flowControl);
		final StreamImpl stream = blockedStream(relay, circuit, flowControl);
		final AtomicReference<Throwable> thrown = new AtomicReference<Throwable>();
		final Thread t = writer(stream, thrown);
		waitUntilWaiting(t);
		final Thread closer = new Thread(new Runnable() {
			public void run() {
				stream.close();
			}
		}, "closer");
		closer.setDaemon(true);
		closer.start();
		closer.join(3000);
		assertFalse("close() still waits", closer.isAlive());
		t.join(3000);
		assertFalse("the writer still waits", t.isAlive());
		assertTrue(circuit.getActiveStreams().isEmpty());
		assertNull(circuit.getDestroyReason());
	}

	@Test(timeout = 20000)
	public void testCloseEndsWithFlowControl() throws Exception {
		closeEnds(true);
	}

	@Test(timeout = 20000)
	public void testCloseEndsWithStreamWindow() throws Exception {
		closeEnds(false);
	}

	/* The proxy port: the connection ends, and gives back its slot */
	private void proxyConnectionEnds(boolean flowControl) throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = circuit(relay, flowControl);
		final StreamImpl stream = blockedStream(relay, circuit, flowControl);
		final ServerSocket ss = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
		final Socket client = new Socket(ss.getInetAddress(), ss.getLocalPort());
		final Socket proxySide = ss.accept();
		ss.close();
		final Thread proxy = new Thread(new Runnable() {
			public void run() {
				SocksStreamConnection.runConnection(proxySide, stream);
			}
		}, "proxy connection");
		proxy.setDaemon(true);
		proxy.start();
		// The application uploads, until it cannot
		final Thread upload = new Thread(new Runnable() {
			public void run() {
				try {
					while(true) {
						client.getOutputStream().write(new byte[10000]);
					}
				} catch(IOException e) {
					// the proxy closed the connection
				}
			}
		}, "upload");
		upload.setDaemon(true);
		upload.start();
		Thread.sleep(1000);
		assertTrue(proxy.isAlive());

		relay.sendBackward(EXIT, RelayCell.RELAY_END, stream.getStreamId(), new byte[] { RelayCell.REASON_DONE });
		// An upload that goes on is read for 5 seconds more, so that the client can read the answer
		proxy.join(8000);
		assertFalse("the proxy connection still waits", proxy.isAlive());
		upload.join(5000);
		assertFalse(upload.isAlive());
		assertTrue(circuit.getActiveStreams().isEmpty());
		client.close();
	}

	@Test(timeout = 20000)
	public void testProxyConnectionEndsWithFlowControl() throws Exception {
		proxyConnectionEnds(true);
	}

	@Test(timeout = 20000)
	public void testProxyConnectionEndsWithStreamWindow() throws Exception {
		proxyConnectionEnds(false);
	}

	/* What the server answered before it closed reaches a client that is still sending */
	@Test(timeout = 20000)
	public void testAnswerBeforeTheEndReachesTheClient() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = circuit(relay, true);
		final StreamImpl stream = blockedStream(relay, circuit, true);
		final ServerSocket ss = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
		final Socket client = new Socket(ss.getInetAddress(), ss.getLocalPort());
		final Socket proxySide = ss.accept();
		ss.close();
		final Thread proxy = new Thread(new Runnable() {
			public void run() {
				SocksStreamConnection.runConnection(proxySide, stream);
			}
		}, "proxy connection");
		proxy.setDaemon(true);
		proxy.start();
		client.getOutputStream().write(new byte[20000]);
		Thread.sleep(300);
		relay.sendBackward(EXIT, RelayCell.RELAY_DATA, stream.getStreamId(), "413".getBytes("US-ASCII"));
		relay.sendBackward(EXIT, RelayCell.RELAY_END, stream.getStreamId(), new byte[] { RelayCell.REASON_DONE });
		Thread.sleep(500);
		final byte[] answer = new byte[3];
		new java.io.DataInputStream(client.getInputStream()).readFully(answer);
		assertEquals("413", new String(answer, "US-ASCII"));
		assertEquals(-1, client.getInputStream().read());
		client.close();
		proxy.join(2000);
		assertFalse(proxy.isAlive());
	}

	/* The application closes a stream with data not sent yet: sent once the window opens */
	@Test(timeout = 20000)
	public void testCloseSendsTheLastData() throws Exception {
		final FakeRelay relay = new FakeRelay(3);
		final CircuitImpl circuit = circuit(relay, false);
		final StreamImpl stream = circuit.createNewStream();
		relay.hops.get(EXIT).answerSendmes = false;
		stream.getOutputStream().write(new byte[STREAM_WINDOW * 498]);
		stream.getOutputStream().write(new byte[10]);
		final Thread closer = new Thread(new Runnable() {
			public void run() {
				try {
					stream.getOutputStream().close();
				} catch(IOException e) {
					// not here
				}
			}
		}, "closer");
		closer.setDaemon(true);
		closer.start();
		waitUntilWaiting(closer);
		relay.drain();
		assertEquals(STREAM_WINDOW, relay.hops.get(EXIT).dataReceived);
		relay.sendBackward(EXIT, RelayCell.RELAY_SENDME, stream.getStreamId(), new byte[0]);
		closer.join(3000);
		assertFalse(closer.isAlive());
		relay.drain();
		assertEquals(STREAM_WINDOW + 1, relay.hops.get(EXIT).dataReceived);
		assertNull(circuit.getDestroyReason());
	}
}
