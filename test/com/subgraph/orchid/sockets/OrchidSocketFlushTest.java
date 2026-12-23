package com.subgraph.orchid.sockets;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;

import org.easymock.EasyMock;
import org.junit.Test;

import com.subgraph.orchid.Circuit;
import com.subgraph.orchid.CircuitNode;
import com.subgraph.orchid.Stream;
import com.subgraph.orchid.TorClient;

/*
 * Since JDK 13 java.net.Socket wraps the stream of a custom SocketImpl in a
 * stream that does not pass flush() on.  Orchid's stream sends a partly
 * filled cell only on flush(), so a request shorter than a cell stayed in
 * its buffer: the socket returned on the JVM passes flush() on itself.
 */
public class OrchidSocketFlushTest {

    /* The output of a stream: what was written, and how often it was flushed. */
    /* As TorOutputStream, it refuses writes and flushes once its stream is closed. */
    static final class RecordingOutput extends OutputStream {
        final ByteArrayOutputStream written = new ByteArrayOutputStream();
        int flushes;
        boolean closed;

        @Override
        public void write(int b) throws IOException {
            checkOpen();
            written.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            checkOpen();
            written.write(b, off, len);
        }

        @Override
        public void flush() throws IOException {
            checkOpen();
            flushes++;
        }

        private void checkOpen() throws IOException {
            if(closed) {
                throw new IOException("Output stream is closed");
            }
        }
    }

    static final class FakeStream implements Stream {
        final RecordingOutput output = new RecordingOutput();
        boolean closed;

        public Circuit getCircuit() {
            return null;
        }

        public int getStreamId() {
            return 1;
        }

        public CircuitNode getTargetNode() {
            return null;
        }

        public void close() {
            closed = true;
            output.closed = true;
        }

        public InputStream getInputStream() {
            return new ByteArrayInputStream(new byte[0]);
        }

        public OutputStream getOutputStream() {
            return output;
        }

        public void waitForSendWindow() {
        }

        @Override
        public void setReadTimeout(int millis) {
        }
    }

    private static Socket connectedSocket(FakeStream stream) throws Exception {
        final TorClient tor = EasyMock.createNiceMock(TorClient.class);
        // Since 3.5.0 sockets open their streams with StreamOptions
        EasyMock.expect(tor.openExitStreamTo(EasyMock.eq("example.com"), EasyMock.eq(80),
                EasyMock.<com.subgraph.orchid.StreamOptions>anyObject())).andReturn(stream).anyTimes();
        EasyMock.replay(tor);
        return new OrchidSocketFactory(tor).createSocket("example.com", 80);
    }

    @Test
    public void flushReachesTheStream() throws Exception {
        final FakeStream stream = new FakeStream();
        final Socket socket = connectedSocket(stream);
        final OutputStream out = socket.getOutputStream();
        final byte[] request = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes("US-ASCII");
        out.write(request);
        assertEquals(0, stream.output.flushes);
        out.flush();
        assertEquals(1, stream.output.flushes);
        assertArrayEquals(request, stream.output.written.toByteArray());
        socket.close();
        assertTrue(stream.closed);
    }

    @Test
    public void singleBytesAndSlicesGetThrough() throws Exception {
        final FakeStream stream = new FakeStream();
        final Socket socket = connectedSocket(stream);
        final OutputStream out = socket.getOutputStream();
        out.write('a');
        out.write("xbcx".getBytes("US-ASCII"), 1, 2);
        out.flush();
        assertArrayEquals("abc".getBytes("US-ASCII"), stream.output.written.toByteArray());
        socket.close();
    }

    /* Closing the socket closes the stream, whose output then refuses writes and flushes. */
    @Test
    public void aClosedSocketRefusesWritesAndFlushes() throws Exception {
        final FakeStream stream = new FakeStream();
        final Socket socket = connectedSocket(stream);
        final OutputStream out = socket.getOutputStream();
        socket.close();
        assertTrue(stream.closed);
        try {
            out.write(new byte[] { 1, 2, 3 }, 0, 3);
            fail("a write on a closed socket");
        } catch (IOException e) {
            // expected
        }
        try {
            out.flush();
            fail("a flush on a closed socket");
        } catch (IOException e) {
            // expected
        }
        assertEquals(0, stream.output.written.size());
    }
}
