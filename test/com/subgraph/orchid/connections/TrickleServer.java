package com.subgraph.orchid.connections;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;

/**
 * A server that never stops answering, and never gets anywhere: the head of
 * a TLS record of 16 KB, and then a byte of it every 100 ms.
 */
public final class TrickleServer {
	private TrickleServer() {}

	public static void start(final ServerSocket server) {
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					while(true) {
						trickle(server.accept());
					}
				} catch(IOException e) {
					// server closed
				}
			}
		});
		t.setDaemon(true);
		t.start();
	}

	private static void trickle(final Socket s) {
		final Thread t = new Thread(new Runnable() {
			public void run() {
				try {
					s.getOutputStream().write(new byte[] { 22, 3, 3, 0x40, 0, 2, 0, 0x3F, (byte) 0xFC });
					while(true) {
						Thread.sleep(100);
						s.getOutputStream().write(0);
					}
				} catch(Exception e) {
					// the client closed
				}
			}
		});
		t.setDaemon(true);
		t.start();
	}
}
