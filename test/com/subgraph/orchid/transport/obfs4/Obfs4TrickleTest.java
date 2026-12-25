package com.subgraph.orchid.transport.obfs4;

import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.Charset;
import java.util.HashMap;
import java.util.Map;
import java.util.Random;

import org.junit.Test;

import com.subgraph.orchid.connections.TrickleServer;

/** A bridge that sends its handshake a byte at a time does not outlast the timeout (3.6.0). */
public class Obfs4TrickleTest {
	@Test(timeout = 30000)
	public void testABridgeThatTrickles() throws Exception {
		final ServerSocket server = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
		try {
			TrickleServer.start(server);
			final byte[] key = new byte[52];
			new Random(1).nextBytes(key);
			final String cert = new String(com.subgraph.orchid.encoders.Base64.encode(key), Charset.forName("US-ASCII"));
			final Map<String, String> args = new HashMap<String, String>();
			args.put("cert", cert.substring(0, cert.length() - 2));
			args.put("iat-mode", "0");
			final long start = System.nanoTime();
			try {
				new Obfs4Transport().connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), server.getLocalPort()), args, 1000);
				fail();
			} catch(java.net.SocketTimeoutException expected) {
			}
			assertTrue((System.nanoTime() - start) / 1000000 < 5000);
		} finally {
			server.close();
		}
	}
}
