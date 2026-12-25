package com.subgraph.orchid.socks;

import static org.easymock.EasyMock.anyInt;
import static org.easymock.EasyMock.anyObject;
import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;

import org.easymock.IAnswer;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import com.subgraph.orchid.Circuit;
import com.subgraph.orchid.CircuitManager;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.config.TorConfigImpl;

/**
 * Every place for a proxy client taken by clients whose uploads do not
 * move: the server does not read, or the exit acknowledges nothing (3.6.0).
 */
public class StalledClientsTest {
	private final static int LIMIT = SocksPortListenerImpl.MAX_CONCURRENT_CLIENTS;
	private SocksPortListenerImpl listener;
	private ServerSocket serverSocket;
	private final List<Socket> clients = new ArrayList<Socket>();
	private final List<FakeStream> streams = new ArrayList<FakeStream>();
	private volatile boolean stall = true;

	/* The server says nothing; if it stalls, nothing can be sent either */
	private static class FakeStream implements Stream {
		private final boolean stalls;
		private boolean closed;

		FakeStream(boolean stalls) {
			this.stalls = stalls;
		}

		public Circuit getCircuit() {
			return null;
		}

		public int getStreamId() {
			return 1;
		}

		public CircuitNode getTargetNode() {
			return null;
		}

		public synchronized void close() {
			closed = true;
			notifyAll();
		}

		synchronized boolean isClosed() {
			return closed;
		}

		private synchronized void waitUntilClosed() {
			while(!closed) {
				try {
					wait();
				} catch(InterruptedException e) {
					return;
				}
			}
		}

		public InputStream getInputStream() {
			return new InputStream() {
				public int read() {
					waitUntilClosed();
					return -1;
				}
				public int read(byte[] b, int off, int len) {
					return read();
				}
			};
		}

		public OutputStream getOutputStream() {
			return new OutputStream() {
				public void write(int b) {
				}
				public void close() {
					FakeStream.this.close();
				}
			};
		}

		public void waitForSendWindow() {
			if(stalls) {
				waitUntilClosed();
			}
		}
	}

	@Before
	public void before() throws Exception {
		final CircuitManager manager = createNiceMock(CircuitManager.class);
		expect(manager.openExitStreamTo(anyObject(String.class), anyInt(), anyObject(String.class))).andStubAnswer(new IAnswer<Stream>() {
			public Stream answer() {
				final FakeStream s = new FakeStream(stall);
				synchronized(streams) {
					streams.add(s);
				}
				return s;
			}
		});
		replay(manager);
		listener = new SocksPortListenerImpl(new TorConfigImpl(), manager);
		serverSocket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
		listener.addListeningSocket(serverSocket);
	}

	@After
	public void after() throws IOException {
		for(Socket s: clients) {
			s.close();
		}
		synchronized(streams) {
			for(FakeStream s: streams) {
				s.close();
			}
		}
		listener.stop();
		serverSocket.close();
	}

	private boolean connect() throws IOException {
		final Socket s = new Socket(serverSocket.getInetAddress(), serverSocket.getLocalPort());
		s.setSoTimeout(5000);
		clients.add(s);
		final byte[] name = "example.com".getBytes("US-ASCII");
		final java.io.ByteArrayOutputStream request = new java.io.ByteArrayOutputStream();
		request.write(new byte[] { 4, 1, 0, 80, 0, 0, 0, 1, 0 });
		request.write(name);
		request.write(0);
		try {
			s.getOutputStream().write(request.toByteArray());
			return s.getInputStream().read() == 0 && s.getInputStream().read() == 0x5a;
		} catch(IOException e) {
			return false;
		}
	}

	private int closedStreams() {
		int n = 0;
		synchronized(streams) {
			for(FakeStream s: streams) {
				n += s.isClosed() ? 1 : 0;
			}
		}
		return n;
	}

	private void fill() throws IOException {
		fill(0);
	}

	private void fill(int already) throws IOException {
		for(int i = already; i < LIMIT; i++) {
			assertTrue("client "+ i, connect());
		}
	}

	@Test(timeout = 60000)
	public void testAStalledClientMakesRoom() throws Exception {
		assertTrue(connect());
		Thread.sleep(500);	// so that it has waited longest, however slow the machine
		fill(1);
		listener.setStalledMillisForTests(200);
		Thread.sleep(300);
		assertTrue("refused", connect());
		assertEquals("only one makes room", 1, closedStreams());
		assertTrue("the one that waited longest", streams.get(0).isClosed());
	}

	@Test(timeout = 60000)
	public void testNotBeforeItsTime() throws Exception {
		fill();
		assertTrue(!connect());
		assertEquals(0, closedStreams());
	}

	/* A client that has nothing to send, and waits for the server, keeps its place */
	@Test(timeout = 60000)
	public void testAnIdleClientKeepsItsPlace() throws Exception {
		stall = false;
		fill();
		listener.setStalledMillisForTests(200);
		Thread.sleep(300);
		assertTrue(!connect());
		assertEquals(0, closedStreams());
	}

	/* closeConnections() ends connections that wait to send, too */
	@Test(timeout = 60000)
	public void testCloseConnectionsEndsStalledOnes() throws Exception {
		assertTrue(connect());
		assertTrue(connect());
		Thread.sleep(200);
		assertEquals(2, listener.closeConnections(null));
		final long deadline = System.currentTimeMillis() + 3000;
		while(listener.openConnectionCount() > 0 && System.currentTimeMillis() < deadline) {
			Thread.sleep(20);
		}
		assertEquals(0, listener.openConnectionCount());
		assertEquals(2, closedStreams());
	}
}
