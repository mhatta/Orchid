package com.subgraph.orchid.transport;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.util.Locale;

/**
 * An HTTP/1.1 reply with its body, for the few requests that Orchid makes
 * to web servers (Moat).  HttpsURLConnection is no use for them: it sends
 * no Host other than the URL's, and domain fronting is just that.
 */
final class HttpReply {
	private final static Charset LATIN1 = Charset.forName("ISO-8859-1");
	private final static int MAX_LINE = 8 * 1024;
	private final static int MAX_HEADERS = 100;
	/* Interim replies (100 Continue) before the one that counts */
	private final static int MAX_INTERIM = 5;

	final int status;
	final byte[] body;
	/* Whether another request may follow on the connection */
	final boolean keepAlive;

	private HttpReply(int status, byte[] body, boolean keepAlive) {
		this.status = status;
		this.body = body;
		this.keepAlive = keepAlive;
	}

	/**
	 * Read one reply, and not a byte after it if its length is given.
	 *
	 * @throws IOException if it is no HTTP reply, or its body is longer than maxBody
	 */
	static HttpReply read(InputStream in, int maxBody) throws IOException {
		for(int i = 0; i <= MAX_INTERIM; i++) {
			final HttpReply r = readOne(in, maxBody);
			if(r != null) {
				return r;
			}
		}
		throw new IOException("too many interim replies");
	}

	/* null for an interim reply */
	private static HttpReply readOne(InputStream in, int maxBody) throws IOException {
		final String first = readLine(in);
		if(!first.matches("HTTP/1\\.[01] [1-5][0-9][0-9]( .*)?")) {
			throw new IOException("not an HTTP reply");
		}
		final int status = Integer.parseInt(first.substring(9, 12));
		boolean keepAlive = first.startsWith("HTTP/1.1");
		boolean chunked = false;
		long length = -1;
		for(int i = 0; ; i++) {
			final String line = readLine(in);
			if(line.isEmpty()) {
				break;
			}
			if(i == MAX_HEADERS) {
				throw new IOException("too many header lines");
			}
			final int colon = line.indexOf(':');
			if(colon <= 0) {
				throw new IOException("malformed header line");
			}
			final String name = line.substring(0, colon).toLowerCase(Locale.ROOT);
			final String value = line.substring(colon + 1).trim().toLowerCase(Locale.ROOT);
			if(name.equals("content-length")) {
				final long n = parseLength(value, 10);
				if(length >= 0 && length != n) {
					throw new IOException("two lengths");
				}
				length = n;
			} else if(name.equals("transfer-encoding")) {
				if(!value.equals("chunked")) {
					throw new IOException("unknown transfer encoding");
				}
				chunked = true;
			} else if(name.equals("connection") && value.contains("close")) {
				keepAlive = false;
			}
		}
		if(status < 200) {
			if(status == 101) {
				throw new IOException("unexpected upgrade");
			}
			return null;
		}
		if(status == 204 || status == 304) {
			return new HttpReply(status, new byte[0], keepAlive);
		}
		if(chunked) {
			return new HttpReply(status, readChunks(in, maxBody), keepAlive);
		}
		if(length < 0) {
			return new HttpReply(status, readToEnd(in, maxBody), false);
		}
		if(length > maxBody) {
			throw new IOException("the reply is too long");
		}
		final ByteArrayOutputStream body = new ByteArrayOutputStream();
		copy(in, body, (int) length);
		return new HttpReply(status, body.toByteArray(), keepAlive);
	}

	private static byte[] readChunks(InputStream in, int maxBody) throws IOException {
		final ByteArrayOutputStream body = new ByteArrayOutputStream();
		/* Chunks of one byte could make the reply many times longer than its body */
		for(int overhead = 0; ; ) {
			final String line = readLine(in);
			overhead += line.length();
			final int semicolon = line.indexOf(';');
			final long n = parseLength(((semicolon < 0) ? line : line.substring(0, semicolon)).trim(), 16);
			if(n == 0) {
				break;
			}
			if(n > maxBody - body.size() || overhead > maxBody + MAX_LINE) {
				throw new IOException("the reply is too long");
			}
			copy(in, body, (int) n);
			if(!readLine(in).isEmpty()) {
				throw new IOException("malformed chunk");
			}
		}
		for(int i = 0; !readLine(in).isEmpty(); i++) {
			if(i == MAX_HEADERS) {
				throw new IOException("too many trailer lines");
			}
		}
		return body.toByteArray();
	}

	private static byte[] readToEnd(InputStream in, int maxBody) throws IOException {
		final ByteArrayOutputStream body = new ByteArrayOutputStream();
		final byte[] buffer = new byte[4096];
		int n;
		while((n = in.read(buffer)) >= 0) {
			body.write(buffer, 0, n);
			if(body.size() > maxBody) {
				throw new IOException("the reply is too long");
			}
		}
		return body.toByteArray();
	}

	private static void copy(InputStream in, ByteArrayOutputStream out, int length) throws IOException {
		final byte[] buffer = new byte[4096];
		for(int left = length; left > 0; ) {
			final int n = in.read(buffer, 0, Math.min(left, buffer.length));
			if(n < 0) {
				throw new EOFException("the reply was cut short");
			}
			out.write(buffer, 0, n);
			left -= n;
		}
	}

	/* Digits only: Long.parseLong would take a sign */
	private static long parseLength(String s, int radix) throws IOException {
		if(!s.matches("[0-9A-Fa-f]{1,15}")) {
			throw new IOException("malformed length");
		}
		try {
			return Long.parseLong(s, radix);
		} catch(NumberFormatException e) {
			throw new IOException("malformed length");
		}
	}

	private static String readLine(InputStream in) throws IOException {
		final ByteArrayOutputStream line = new ByteArrayOutputStream();
		while(true) {
			final int c = in.read();
			if(c < 0) {
				throw new EOFException("the server closed the connection");
			}
			if(c == '\n') {
				final String s = new String(line.toByteArray(), LATIN1);
				return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
			}
			if(line.size() == MAX_LINE) {
				throw new IOException("a line of the reply is too long");
			}
			line.write(c);
		}
	}
}
