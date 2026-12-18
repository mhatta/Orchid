package com.subgraph.orchid.transport.obfs4;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;

/**
 * available() answers at once while another thread is blocked reading
 * (audit D1): it used to wait for the reader's lock until data came.
 */
public class Obfs4SocketAvailableTest {

	@Test(timeout = 20000)
	public void testAvailableDoesNotWaitForABlockedReader() throws Exception {
		final SecureRandom random = new SecureRandom();
		final byte[] k1 = new byte[Obfs4Framing.KEY_LENGTH];
		final byte[] k2 = new byte[Obfs4Framing.KEY_LENGTH];
		random.nextBytes(k1);
		random.nextBytes(k2);
		try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
				Socket tcpA = new Socket(InetAddress.getLoopbackAddress(), server.getLocalPort());
				Socket tcpB = server.accept()) {
			final Obfs4Socket a = Obfs4Socket.withKeys(tcpA, k1, k2, random);
			final Obfs4Socket b = Obfs4Socket.withKeys(tcpB, k2, k1, random);
			final InputStream in = b.getInputStream();

			final CountDownLatch reading = new CountDownLatch(1);
			final AtomicReference<byte[]> got = new AtomicReference<byte[]>();
			final Thread reader = new Thread(() -> {
				try {
					final byte[] buf = new byte[64];
					reading.countDown();
					final int n = in.read(buf);
					final byte[] copy = new byte[n];
					System.arraycopy(buf, 0, copy, 0, n);
					got.set(copy);
				} catch (Exception e) {
					got.set(new byte[0]);
				}
			});
			reader.start();
			reading.await();
			Thread.sleep(200);   // the reader is now blocked in read()

			final long t0 = System.nanoTime();
			assertEquals(0, in.available());
			assertTrue("available() waited for the reader", System.nanoTime() - t0 < TimeUnit.SECONDS.toNanos(1));

			final byte[] hello = "hello, obfs4".getBytes(StandardCharsets.US_ASCII);
			a.getOutputStream().write(hello);
			a.getOutputStream().flush();
			reader.join(10000);
			assertArrayEquals(hello, got.get());
			assertEquals(0, in.available());
		}
	}
}
