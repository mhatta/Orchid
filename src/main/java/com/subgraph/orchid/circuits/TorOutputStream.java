package com.subgraph.orchid.circuits;

import java.io.IOException;
import java.io.OutputStream;

import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.circuits.cells.RelayCellImpl;

public class TorOutputStream extends OutputStream {

	private final StreamImpl stream;
	private RelayCell currentOutputCell;
	private volatile boolean isClosed;
	private long bytesSent;

	TorOutputStream(StreamImpl stream) {
		this.stream = stream;
		this.bytesSent = 0;
	}

	/*
	 * What goes wrong with the circuit is an IOException to the application
	 * (3.5.0): the TorException of a conflux set that closed, or of a wait
	 * that was interrupted, came out of write() as it was, and an
	 * application that catches IOException, as it should, ended with it.
	 */
	private void flushCell() throws IOException {
		try {
			flushCurrentOutputCell();
		} catch (TorException e) {
			throw new IOException("Could not send on the stream: "+ e.getMessage(), e);
		}
	}

	private void flushCurrentOutputCell() {
		if(currentOutputCell != null && currentOutputCell.cellBytesConsumed() > RelayCell.HEADER_SIZE) {
			// The length before the cell is sent: once sent, the connection may read it
			final int length = currentOutputCell.cellBytesConsumed() - RelayCell.HEADER_SIZE;
			stream.waitForSendWindowAndDecrement();
			if(stream.isCircuitClosed()) {
				throw new TorException("The circuit closed");
			}
			stream.getCircuit().sendRelayCell(currentOutputCell);
			bytesSent += length;
			stream.countStreamBytesWritten(length);
			stream.noteDataSent(length);
		}

		currentOutputCell = new RelayCellImpl(stream.getTargetNode(), stream.getCircuit().getCircuitId(),
				stream.getStreamId(), RelayCell.RELAY_DATA);
	}

	boolean isClosed() {
		return isClosed;
	}

	long getBytesSent() {
		return bytesSent;
	}

	@Override
	public synchronized void write(int b) throws IOException {
		checkOpen();
		if(currentOutputCell == null || currentOutputCell.cellBytesRemaining() == 0)
			flushCell();
		currentOutputCell.putByte(b);		
	}

	public synchronized void write(byte[] data, int offset, int length) throws IOException {
		checkOpen();
		if(currentOutputCell == null || currentOutputCell.cellBytesRemaining() == 0)
			flushCell();

		while(length > 0) {
			if(length < currentOutputCell.cellBytesRemaining()) {
				currentOutputCell.putByteArray(data, offset, length);
				return;
			}
			final int writeCount = currentOutputCell.cellBytesRemaining();
			currentOutputCell.putByteArray(data, offset, writeCount);
			flushCell();
			offset += writeCount;
			length -= writeCount;
		}
	}

	private void checkOpen() throws IOException {
		if(isClosed)
			throw new IOException("Output stream is closed");
	}

	public synchronized void flush() throws IOException {
		if(isClosed)
			return;
		flushCell();
	}

	public synchronized void close() {
		if(isClosed)
			return;
		try {
			flush();
		} catch (IOException e) {
			// The circuit is gone, and the rest of the data with it
		}
		isClosed = true;
		currentOutputCell = null;
		stream.close();
	}

	public String toString() {
		return "TorOutputStream stream="+ stream.getStreamId() +" node="+ stream.getTargetNode();
	}
}
