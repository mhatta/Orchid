package com.subgraph.orchid.sockets;

import static org.junit.Assert.assertNull;

import java.net.Socket;

import org.junit.Test;

import com.subgraph.orchid.StreamOptions;
import com.subgraph.orchid.TorClient;

public class SocketStreamTest {
	@Test
	public void testAnUnconnectedOrNotOrchidSocketHasNoStream() throws Exception {
		assertNull(OrchidSocketFactory.getStream(new Socket()));
		assertNull(OrchidSocketFactory.getStream(null));
		final TorClient client = new TorClient();
		try {
			final Socket s = client.getSocketFactory(StreamOptions.builder().freshCircuit().build()).createSocket();
			assertNull(OrchidSocketFactory.getStream(s));
			assertNull(client.getCircuitInfo(s));
			s.close();
		} finally {
			client.close();
		}
	}
}
