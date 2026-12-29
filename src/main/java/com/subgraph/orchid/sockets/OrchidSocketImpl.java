package com.subgraph.orchid.sockets;

import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.Threading;
import com.subgraph.orchid.TorClient;

import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.SocketException;
import java.net.SocketImpl;
import java.net.SocketOptions;
import java.net.SocketTimeoutException;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.Lock;

public class OrchidSocketImpl extends SocketImpl {
	private final TorClient torClient;
	private final com.subgraph.orchid.StreamOptions options;

	private Lock streamLock = Threading.lock("stream");
	private Stream stream;
	/* Both under streamLock: a thread in openExitStreamTo(), which close() interrupts */
	private Thread connecting;
	private boolean closed;
	
	OrchidSocketImpl(TorClient torClient) {
		this(torClient, (String) null);
	}

	OrchidSocketImpl(TorClient torClient, String isolationKey) {
		this(torClient, com.subgraph.orchid.StreamOptions.builder().isolationKey(isolationKey).build());
	}

	OrchidSocketImpl(TorClient torClient, com.subgraph.orchid.StreamOptions options) {
		this.torClient = torClient;
		this.options = (options == null) ? com.subgraph.orchid.StreamOptions.defaults() : options;
		this.fd = new FileDescriptor();
	}

	/* The stream once connected, or null (TorClient#getCircuitInfo(Socket)) */
	Stream getConnectedStream() {
		streamLock.lock();
		try {
			return stream;
		} finally {
			streamLock.unlock();
		}
	}

	/* SO_TIMEOUT, applied to the stream's input */
	private volatile int readTimeout;

	public void setOption(int optID, Object value) throws SocketException {
		// SO_TIMEOUT is honoured (since 2.11.0); the others are ignored.
		if(optID == SocketOptions.SO_TIMEOUT && value instanceof Integer) {
			readTimeout = Math.max(0, (Integer) value);
			streamLock.lock();
			final Stream s = stream;
			streamLock.unlock();
			if(s != null) {
				s.setReadTimeout(readTimeout);
			}
		}
	}

	public Object getOption(int optID) throws SocketException {
		if(optID == SocketOptions.SO_LINGER) {
			return 0;
		} else if(optID == SocketOptions.TCP_NODELAY) {
			return Boolean.TRUE;
		} else if(optID == SocketOptions.SO_TIMEOUT) {
			return readTimeout;
		} else {
			return 0;
		}
	}

	@Override
	protected void create(boolean stream) throws IOException {
		
	}

	@Override
	protected void connect(String host, int port) throws IOException {
		SocketAddress endpoint =
				InetSocketAddress.createUnresolved(host, port);
		connect(endpoint, 0);
	}

	@Override
	protected void connect(InetAddress address, int port) throws IOException {
		doConnect(addressToName(address), port, 0);
	}

	@Override
	protected void connect(SocketAddress address, int timeout)
			throws IOException {
		if(!(address instanceof InetSocketAddress)) {
			throw new IllegalArgumentException("Unsupported address type");
		}
		final InetSocketAddress inetAddress = (InetSocketAddress) address;
		
		doConnect(addressToName(inetAddress), inetAddress.getPort(), timeout);
	}
	
	/*
	 * The name the exit relay is asked to connect to.  An unresolved address
	 * keeps its host name, so that the name is resolved by the exit relay
	 * and not by the local DNS.  A placeholder from
	 * OrchidSocketFactory#unresolvedAddress() (240.0.0.1 carrying a host
	 * name) stands for that host name too: HTTP clients such as OkHttp
	 * resolve names before they connect, and with a Dns that returns
	 * placeholders the name still reaches the exit relay.  The placeholder
	 * of earlier versions, 0.0.0.0 carrying a host name, is still accepted.
	 */
	static String addressToName(InetSocketAddress address) {
		if(address.getAddress() != null) {
			return addressToName(address.getAddress());
		} else {
			return address.getHostString();
		}
	}

	static String addressToName(InetAddress address) {
		if(OrchidSocketFactory.isPlaceholder(address) || address.isAnyLocalAddress()) {
			// "host/240.0.0.1": the host name given, with no reverse lookup
			final String s = address.toString();
			final int slash = s.indexOf('/');
			if(slash > 0) {
				return s.substring(0, slash);
			}
		}
		return address.getHostAddress();
	}

	/*
	 * The timeout of Socket#connect(SocketAddress, int) bounds the whole
	 * opening of the stream, retries on other circuits included (since
	 * 3.1.1; before, it was ignored).  0 means Orchid's own limit, 2
	 * minutes.
	 */
	private void doConnect(String host, int port, int timeout) throws IOException {
		Stream stream;

		// Try to avoid holding the stream lock here whilst calling into torclient to avoid accidental inversions.

		streamLock.lock();
		try {
			if (closed)
				throw new SocketException("Socket closed");
			if (this.stream != null || connecting != null)
				throw new SocketException("Already connected");
			connecting = Thread.currentThread();
		} finally {
			streamLock.unlock();
		}

		try {
			stream = openStream(host, port, timeout);
		} catch (IOException e) {
			if (doneConnecting(null))
				throw new SocketException("Socket closed");
			throw e;
		} catch (RuntimeException e) {
			doneConnecting(null);
			throw e;
		}

		if (doneConnecting(stream)) {
			stream.close();
			throw new SocketException("Socket closed");
		}
		stream.setReadTimeout(readTimeout);
	}

	/*
	 * True if the socket was closed while it was connecting, which is how
	 * HTTP clients cancel a request.  The stream was kept then, by a socket
	 * that nobody would close again, until the server ended it (3.6.1).
	 */
	private boolean doneConnecting(Stream opened) {
		streamLock.lock();
		try {
			connecting = null;
			if (closed) {
				// close() interrupted this thread: nobody else is to see that
				Thread.interrupted();
				return true;
			}
			this.stream = opened;
			return false;
		} finally {
			streamLock.unlock();
		}
	}

	private Stream openStream(String host, int port, int timeout) throws IOException {
		try {
			// The connect() timeout, if given, replaces the options' own
			return torClient.openExitStreamTo(host, port,
					(timeout > 0) ? options.toBuilder().timeoutMillis(timeout).build() : options);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new SocketException("connect() interrupted");
		} catch (TimeoutException e) {
			// The cause can say where: OnionServiceTimeoutException (3.6.0)
			final SocketTimeoutException ste = new SocketTimeoutException("connect timed out");
			ste.initCause(e);
			throw ste;
		} catch (OpenFailedException e) {
			// The cause lets the caller tell an IsolationLimitException apart.
			final ConnectException ce = new ConnectException(e.getMessage());
			ce.initCause(e);
			throw ce;
		}
	}

	@Override
	protected void bind(InetAddress host, int port) throws IOException {
		throw new UnsupportedOperationException();
	}

	@Override
	protected void listen(int backlog) throws IOException {
		throw new UnsupportedOperationException();
	}

	@Override
	protected void accept(SocketImpl s) throws IOException {
		throw new UnsupportedOperationException();
	}

	private Stream getStream() throws IOException {
		streamLock.lock();
		try {
			if (stream == null)
				throw new IOException("Not connected");
			return stream;
		} finally {
			streamLock.unlock();
		}
	}

	@Override
	protected InputStream getInputStream() throws IOException {
		return getStream().getInputStream();
	}

	@Override
	protected OutputStream getOutputStream() throws IOException {
		return getStream().getOutputStream();
	}

	@Override
	protected int available() throws IOException {
		return getStream().getInputStream().available();
	}

	@Override
	protected void close() throws IOException {
		Stream toClose;
		streamLock.lock();
		toClose = this.stream;
		this.stream = null;
		closed = true;
		if (connecting != null)
			connecting.interrupt();
		streamLock.unlock();
		if (toClose != null)
			toClose.close();
	}

	@Override
	protected void sendUrgentData(int data) throws IOException {
		throw new UnsupportedOperationException();
	}
	
	 protected void shutdownInput() throws IOException {
	  //throw new IOException("Method not implemented!");
	}
	 
	 protected void shutdownOutput() throws IOException {
	  //throw new IOException("Method not implemented!");
	}
}
