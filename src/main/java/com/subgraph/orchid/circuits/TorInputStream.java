package com.subgraph.orchid.circuits;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.Deque;

import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.misc.GuardedBy;
import com.subgraph.orchid.misc.ThreadSafe;

@ThreadSafe
public class TorInputStream extends InputStream {

	private final static ByteBuffer EMPTY_BUFFER  = ByteBuffer.allocate(0);

	/*
	 * The data of cells with at most half a cell of it is copied together
	 * into buffers of this size.  The limits on what may lie unread count
	 * the bytes of data, but a cell takes more than 500 bytes of memory
	 * however few it carries: an exit that sent one byte in each could fill
	 * the memory hundreds of times faster than the limits say (3.6.1).
	 */
	private final static int SMALL_BUFFER_SIZE = 512;
	private final static int SMALL_DATA = SMALL_BUFFER_SIZE / 2;

	/* Data on the queue; a small one has room for more after its end */
	private static final class Chunk {
		final ByteBuffer data;
		final boolean isSmall;
		int cells = 1;

		Chunk(ByteBuffer data, boolean isSmall) {
			this.data = data;
			this.isSmall = isSmall;
		}

		boolean append(ByteBuffer more) {
			final int end = data.limit();
			if(!isSmall || data.capacity() - end < more.remaining()) {
				return false;
			}
			final int length = more.remaining();
			more.get(data.array(), end, length);
			data.limit(end + length);
			cells++;
			return true;
		}
	}
	
	private final Stream stream;
	
	private final Object lock = new Object();
	
	/** Data received on this stream, in order */
	@GuardedBy("lock") private final Deque<Chunk> incomingData;

	/** Number of cells whose data is in incomingData */
	@GuardedBy("lock") private int queuedCells;

	/** A RELAY_END cell was received: the stream ends after incomingData */
	@GuardedBy("lock") private boolean endReceived;
	
	/** Number of unread data bytes in current buffer and on the queue */
	@GuardedBy("lock") private int availableBytes;
	
	/** Total number of data bytes received in RELAY_DATA cells on this stream */
	@GuardedBy("lock") private long bytesReceived;
	
	/** Bytes of data from the RELAY_DATA cell currently being consumed */
	@GuardedBy("lock") private ByteBuffer currentBuffer;
	
	/** Set when everything before the RELAY_END cell has been read */
	@GuardedBy("lock") private boolean isEOF;
	
	/** Set when close() is called on this stream */
	@GuardedBy("lock") private boolean isClosed;

	/* SO_TIMEOUT: milliseconds a read may wait for data, 0 for ever */
	private volatile int readTimeoutMillis;

	/** How long a read may wait for data, in milliseconds; 0 waits for ever. */
	void setReadTimeout(int millis) {
		if(millis < 0) {
			throw new IllegalArgumentException("negative timeout");
		}
		readTimeoutMillis = millis;
	}

	int getReadTimeout() {
		return readTimeoutMillis;
	}
	
	TorInputStream(Stream stream) {
		this.stream = stream;
		this.incomingData = new ArrayDeque<Chunk>();
		this.currentBuffer = EMPTY_BUFFER;
	}

	long getBytesReceived() {
		synchronized (lock) {
			return bytesReceived;
		}
	}

	@Override
	public int read() throws IOException {
		final int b = readByte();
		afterRead(b < 0 ? 0 : 1);
		return b;
	}

	private int readByte() throws IOException {
		synchronized (lock) {
			if(isClosed) {
				throw new IOException("Stream closed");
			}
			refillBufferIfNeeded();
			if(isEOF) {
				return -1;
			}
			availableBytes -= 1;
			return currentBuffer.get() & 0xFF;
		}
	}

	
	public int read(byte[] b) throws IOException {
		return read(b, 0, b.length);
	}

	public synchronized int read(byte[] b, int off, int len) throws IOException {
		final int n = readBytes(b, off, len);
		afterRead(n);
		return n;
	}

	/*
	 * Tell the stream how much is left unread, without the lock held: with
	 * flow control it may send XON, which takes the circuit's send lock.
	 */
	private void afterRead(int n) {
		if(stream instanceof StreamImpl) {
			((StreamImpl) stream).inputDrained(n, available());
		}
	}

	private int readBytes(byte[] b, int off, int len) throws IOException {
		synchronized (lock) {
			if(isClosed) {
				throw new IOException("Stream closed");
			}

			checkReadArguments(b, off, len);

			if(len == 0) {
				return 0;
			}
			
			refillBufferIfNeeded();
			if(isEOF) {
				return -1;
			}
			
			int bytesRead = 0;
			int bytesRemaining = len;
			
			while(bytesRemaining > 0 && !isEOF) {
				refillBufferIfNeeded();
				bytesRead += readFromCurrentBuffer(b, off + bytesRead, len - bytesRead);
				bytesRemaining = len - bytesRead;
				if(availableBytes == 0) {
					return bytesRead;
				}
			}
			return bytesRead;
		}
	}
	
	@GuardedBy("lock")
	private int readFromCurrentBuffer(byte[] b, int off, int len) {
		final int readLength = (currentBuffer.remaining() >= len) ? (len) : (currentBuffer.remaining());
		currentBuffer.get(b, off, readLength);
		availableBytes -= readLength;
		return readLength;
	}

	/*
	 * off == b.length is allowed, with len == 0: InputStream#read(byte[],
	 * int, int) then returns 0, and InputStream#readNBytes(int) asks for that
	 * when the array is full.
	 */
	private void checkReadArguments(byte[] b, int off, int len) {
		if(b == null) {
			throw new NullPointerException();
		}
		if( (off < 0) || (off > b.length) || (len < 0) ||
				((off + len) > b.length) || ((off + len) < 0)) {
			throw new IndexOutOfBoundsException();
		}
	}

	public int available() {
		synchronized(lock) {
			return availableBytes;
		}
	}

	public void close() {
		synchronized (lock) {
			if(isClosed) {
				return;
			}
			isClosed = true;
			/*
			 * Nobody can read what is left any more: let it go now rather
			 * than when the stream object goes, and say so to whoever asks
			 * how much is unread (the receive budget).
			 */
			incomingData.clear();
			queuedCells = 0;
			currentBuffer = EMPTY_BUFFER;
			availableBytes = 0;
			lock.notifyAll();
		}
		stream.close();
	}

	void addEndCell() {
		synchronized (lock) {
			if(isClosed) {
				return;
			}
			endReceived = true;
			lock.notifyAll();
		}
	}

	/* The data of a RELAY_DATA cell */
	void addInputCell(RelayCell cell) {
		synchronized (lock) {
			if(isClosed || endReceived) {
				return;
			}
			final ByteBuffer data = cell.getPayloadBuffer();
			final int length = data.remaining();
			if(length == 0) {
				return;
			}
			if(length > SMALL_DATA) {
				incomingData.add(new Chunk(data, false));
			} else {
				final Chunk last = incomingData.peekLast();
				if(last == null || !last.append(data)) {
					final ByteBuffer buffer = ByteBuffer.allocate(SMALL_BUFFER_SIZE);
					buffer.put(data);
					buffer.flip();
					incomingData.add(new Chunk(buffer, true));
				}
			}
			queuedCells++;
			bytesReceived += length;
			availableBytes += length;
			lock.notifyAll();
		}
	}

	@GuardedBy("lock")
	// When this method (or fillBuffer()) returns either isEOF is set or currentBuffer has at least one byte to read
	private void refillBufferIfNeeded() throws IOException {
		if(!isEOF) {
			if(currentBuffer.hasRemaining()) {
				return;
			}
			fillBuffer();
		}
	}

	@GuardedBy("lock")
	private void fillBuffer() throws IOException {
		waitForData();
		if(isClosed) {
			throw new IOException("Input stream closed");
		}
		final Chunk next = incomingData.poll();
		if(next != null) {
			currentBuffer = next.data;
			queuedCells -= next.cells;
		} else {
			currentBuffer = EMPTY_BUFFER;
			isEOF = true;
		}
	}

	@GuardedBy("lock")
	private void waitForData() throws IOException {
		try {
			final int timeout = readTimeoutMillis;
			final long deadline = (timeout > 0) ? System.nanoTime() + timeout * 1000000L : 0;
			while(incomingData.isEmpty() && !endReceived && !isClosed) {
				if(timeout <= 0) {
					lock.wait();
				} else {
					final long left = deadline - System.nanoTime();
					if(left <= 0) {
						throw new java.net.SocketTimeoutException("Read timed out");
					}
					lock.wait(Math.max(1, left / 1000000L));
				}
			}
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IOException("Read interrupted");
		}
	}
	
	boolean isEndReceived() {
		synchronized (lock) {
			return endReceived;
		}
	}

	int unflushedCellCount() {
		synchronized (lock) {
			return queuedCells;
		}
	}

	/* For tests */
	int bufferCount() {
		synchronized (lock) {
			return incomingData.size();
		}
	}

	public String toString() {
			return "TorInputStream stream="+ stream.getStreamId() +" node="+ stream.getTargetNode();
	}
}
