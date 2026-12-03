package com.subgraph.orchid.circuits;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.data.ProtocolVersions;

/**
 * Streams are refused while the network requires protocols that Orchid
 * lacks (TorConfig#getRequireClientProtocols), as Tor refuses to run.
 */
public class ClientProtocolsTest {

	@Test
	public void testOnByDefault() {
		assertTrue(new TorConfigImpl().getRequireClientProtocols());
	}

	@Test
	public void testWhatOrchidSupportsIsNoReasonToRefuse() {
		assertNull(CircuitManagerImpl.clientProtocolsRefusal(true, ProtocolVersions.parse("Link=4-5 Relay=2")));
		assertNull(CircuitManagerImpl.clientProtocolsRefusal(true, null));	// no consensus yet
	}

	@Test
	public void testAMissingRequiredProtocolRefusesStreams() {
		final String refusal = CircuitManagerImpl.clientProtocolsRefusal(true, ProtocolVersions.parse("Link=4-5 Relay=2,7"));
		assertNotNull(refusal);
		assertTrue(refusal, refusal.contains("Relay=7"));
		assertFalse(refusal.contains("Link"));
	}

	@Test
	public void testAnApplicationCanTurnItOff() {
		assertNull(CircuitManagerImpl.clientProtocolsRefusal(false, ProtocolVersions.parse("Relay=7")));
	}
}
