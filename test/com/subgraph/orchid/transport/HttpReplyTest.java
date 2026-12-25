package com.subgraph.orchid.transport;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.IOException;

import org.junit.Test;

public class HttpReplyTest {
	private static HttpReply read(String s) throws IOException {
		return HttpReply.read(new ByteArrayInputStream(s.getBytes("ISO-8859-1")), 20);
	}

	private static String body(String s) throws IOException {
		return new String(read(s).body, "ISO-8859-1");
	}

	@Test
	public void testReplies() throws IOException {
		assertEquals("abc", body("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef"));
		assertEquals("abc", body("HTTP/1.1 200\r\ncontent-length:3\n\nabc"));
		assertEquals("abcde", body("HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n3;x=1\r\nabc\r\n02\r\nde\r\n0\r\nTrailer: x\r\n\r\nmore"));
		assertEquals("to the end", body("HTTP/1.1 200 OK\r\n\r\nto the end"));
		assertEquals("a", body("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na"));
		assertEquals(204, read("HTTP/1.1 204 No Content\r\n\r\n").status);
	}

	@Test
	public void testKeepAlive() throws IOException {
		assertTrue(read("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").keepAlive);
		assertFalse(read("HTTP/1.1 200 OK\r\nConnection: Close\r\nContent-Length: 0\r\n\r\n").keepAlive);
		assertFalse(read("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n").keepAlive);
		assertFalse(read("HTTP/1.1 200 OK\r\n\r\n").keepAlive);
	}

	@Test
	public void testRefused() {
		final StringBuilder many = new StringBuilder("HTTP/1.1 200 OK\r\n");
		for(int i = 0; i < 200; i++) {
			many.append("A: b\r\n");
		}
		final StringBuilder interim = new StringBuilder();
		for(int i = 0; i < 10; i++) {
			interim.append("HTTP/1.1 100 Continue\r\n\r\n");
		}
		final String ok = "HTTP/1.1 200 OK\r\n";
		for(String s: new String[] { "", "SSH-2.0-x\r\n\r\n", "HTTP/2 200\r\n\r\n", ok, ok +"no colon\r\n\r\n",
				ok +"Content-Length: 4\r\n\r\nabc", ok +"Content-Length: 21\r\n\r\n123456789012345678901", ok +"Content-Length: -1\r\n\r\n",
				ok +"Content-Length: 1\r\nContent-Length: 2\r\n\r\nab", ok +"Content-Length: 99999999999999999999\r\n\r\n",
				ok +"\r\n123456789012345678901", ok +"Transfer-Encoding: gzip, chunked\r\n\r\n", ok +"Transfer-Encoding: chunked\r\n\r\n3\r\nabcd\r\n0\r\n\r\n",
				ok +"Transfer-Encoding: chunked\r\n\r\n15\r\n", ok +"Transfer-Encoding: chunked\r\n\r\n-1\r\n", ok +"Transfer-Encoding: chunked\r\n\r\nfffffffffffffff\r\n",
				ok +"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n", "HTTP/1.1 101 X\r\n\r\n",
				many +"\r\n", interim.toString(), new String(new char[10000]).replace('\0', 'x') }) {
			try {
				read(s);
				fail(s);
			} catch(IOException e) {
				// refused
			}
		}
	}
}
