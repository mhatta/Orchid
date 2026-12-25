package com.subgraph.orchid.transport;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.Charset;
import java.security.SecureRandom;

import javax.net.ssl.SSLSocket;

import com.subgraph.orchid.BridgeConnectionFailure;

/**
 * The client side of meek: a connection whose bytes travel in the bodies
 * of HTTP requests and their replies.  The requests go to a web site (the
 * front) on a content delivery network, with the name of another customer
 * of that network (the reflector) in the Host header, which TLS hides from
 * whoever watches: domain fronting.  The meek server behind the reflector
 * puts the bodies of one session, marked by the X-Session-Id header,
 * together again.
 * <p>
 * There is no thread, and nothing is sent before something is read: what
 * is written waits, and a read sends it and asks again, at growing
 * intervals, until something comes back.  That suits a TLS handshake and
 * an HTTP request, for which Moat uses it; a Tor link, which needs data
 * sent while another thread waits to read, would need more.
 */
final class MeekSocket extends Socket {
	/* As the reference client */
	static final int MAX_PAYLOAD = 0x10000;
	private static final int INITIAL_POLL_MILLIS = 100;
	private static final int MAX_POLL_MILLIS = 5000;
	private static final Charset ASCII = Charset.forName("US-ASCII");

	/* Opens another connection to the front when it has closed the one before */
	interface Front {
		SSLSocket connect() throws IOException;
	}

	private final Front front;
	private final String requestHead;
	private SSLSocket tls;
	private InputStream tlsIn;
	private final ByteArrayOutputStream toSend = new ByteArrayOutputStream();
	private byte[] received = new byte[0];
	private int receivedPos;
	private int pollMillis;
	private volatile int soTimeout;
	private volatile boolean closed;
	private volatile Socket current;

	/* reflector: the Host of the requests; path: of the reflector's URL, "/" as a rule */
	MeekSocket(Front front, String reflector, String path) throws IOException {
		this.front = front;
		final byte[] id = new byte[16];
		new SecureRandom().nextBytes(id);
		final StringBuilder session = new StringBuilder();
		for(byte b: id) {
			session.append(String.format("%02x", b & 0xFF));
		}
		requestHead = "POST "+ path +" HTTP/1.1\r\nHost: "+ reflector +"\r\nX-Session-Id: "+ session +"\r\nContent-Length: ";
		connectFront();
	}

	private void connectFront() throws IOException {
		tls = front.connect();
		current = tls;
		if(closed) {
			tls.close();
			throw new SocketException("Socket is closed");
		}
		tlsIn = new BufferedInputStream(tls.getInputStream());
	}

	/* Send what waits to be sent, or as much of it as one request takes, and take what comes back */
	private void roundTrip(long deadline) throws IOException {
		if(tls == null) {
			connectFront();
		}
		final byte[] all = toSend.toByteArray();
		final int length = Math.min(all.length, MAX_PAYLOAD);
		toSend.reset();
		toSend.write(all, length, all.length - length);

		final ByteArrayOutputStream request = new ByteArrayOutputStream();
		request.write((requestHead + length +"\r\n\r\n").getBytes(ASCII));
		request.write(all, 0, length);
		tls.setSoTimeout(left(deadline));
		tls.getOutputStream().write(request.toByteArray());
		tls.getOutputStream().flush();
		final HttpReply reply;
		try {
			reply = HttpReply.read(tlsIn, MAX_PAYLOAD);
		} catch(SocketTimeoutException e) {
			throw new SocketTimeoutException("meek: the front did not answer in time");
		}
		if(reply.status != 200) {
			// Never sent again: the server may have taken it, and TLS inside takes no byte twice
			throw new TransportException(BridgeConnectionFailure.TRANSPORT, "meek: the front answered with HTTP "+ reply.status);
		}
		if(!reply.keepAlive) {
			tls.close();
			tls = null;
		}
		received = reply.body;
		receivedPos = 0;
		if(length > 0 || received.length > 0) {
			pollMillis = 0;
		} else {
			pollMillis = (pollMillis == 0) ? INITIAL_POLL_MILLIS : Math.min(MAX_POLL_MILLIS, pollMillis * 3 / 2);
		}
	}

	private static int left(long deadline) throws SocketTimeoutException {
		if(deadline == 0) {
			return 0;
		}
		final long left = deadline - System.currentTimeMillis();
		if(left <= 0) {
			throw new SocketTimeoutException("meek: timed out");
		}
		return (int) Math.min(left, Integer.MAX_VALUE);
	}

	private final InputStream input = new InputStream() {
		@Override
		public int read() throws IOException {
			final byte[] one = new byte[1];
			return (read(one, 0, 1) < 0) ? -1 : (one[0] & 0xFF);
		}

		@Override
		public int read(byte[] b, int off, int len) throws IOException {
			if(len == 0) {
				return 0;
			}
			final int timeout = soTimeout;
			final long deadline = (timeout == 0) ? 0 : System.currentTimeMillis() + timeout;
			while(receivedPos == received.length) {
				if(closed) {
					throw new SocketException("Socket is closed");
				}
				if(toSend.size() == 0 && pollMillis > 0) {
					try {
						final int left = left(deadline);
						Thread.sleep((left == 0) ? pollMillis : Math.min(left, pollMillis));
					} catch(InterruptedException e) {
						Thread.currentThread().interrupt();
						throw new InterruptedIOException("meek: interrupted");
					}
				}
				roundTrip(deadline);
			}
			final int n = Math.min(len, received.length - receivedPos);
			System.arraycopy(received, receivedPos, b, off, n);
			receivedPos += n;
			return n;
		}

		@Override
		public int available() {
			return received.length - receivedPos;
		}

		@Override
		public void close() throws IOException {
			MeekSocket.this.close();
		}
	};

	private final OutputStream output = new OutputStream() {
		@Override
		public void write(int b) throws IOException {
			write(new byte[] { (byte) b }, 0, 1);
		}

		@Override
		public void write(byte[] b, int off, int len) throws IOException {
			if(closed) {
				throw new SocketException("Socket is closed");
			}
			toSend.write(b, off, len);
		}

		@Override
		public void close() throws IOException {
			MeekSocket.this.close();
		}
	};

	@Override
	public InputStream getInputStream() {
		return input;
	}

	@Override
	public OutputStream getOutputStream() {
		return output;
	}

	/* From any thread: a read that waits for the front ends with an exception */
	@Override
	public void close() throws IOException {
		closed = true;
		final Socket s = current;
		if(s != null) {
			s.close();
		}
	}

	@Override
	public boolean isConnected() {
		return true;
	}

	@Override
	public boolean isBound() {
		return true;
	}

	@Override
	public boolean isClosed() {
		return closed;
	}

	@Override
	public boolean isInputShutdown() {
		return closed;
	}

	@Override
	public boolean isOutputShutdown() {
		return closed;
	}

	@Override
	public void shutdownInput() {
		// what still comes is not read
	}

	@Override
	public void shutdownOutput() {
		// meek has no way to say it
	}

	@Override
	public void setSoTimeout(int timeout) {
		soTimeout = timeout;
	}

	@Override
	public int getSoTimeout() {
		return soTimeout;
	}

	@Override
	public void setTcpNoDelay(boolean on) {
		// each request is written at once
	}

	@Override
	public boolean getTcpNoDelay() {
		return true;
	}

	@Override
	public void setKeepAlive(boolean on) {
		// not worth it for so short a connection
	}

	@Override
	public void setSoLinger(boolean on, int linger) {
		// closing the connection to the front waits for nothing
	}

	@Override
	public InetAddress getInetAddress() {
		final Socket s = current;
		return (s == null) ? null : s.getInetAddress();
	}

	@Override
	public int getPort() {
		final Socket s = current;
		return (s == null) ? 0 : s.getPort();
	}

	@Override
	public SocketAddress getRemoteSocketAddress() {
		final Socket s = current;
		return (s == null) ? null : s.getRemoteSocketAddress();
	}

	@Override
	public void connect(SocketAddress endpoint, int timeout) throws IOException {
		throw new SocketException("A meek socket is connected when it is made");
	}

	@Override
	public void bind(SocketAddress bindpoint) throws IOException {
		throw new SocketException("A meek socket is connected when it is made");
	}
}
