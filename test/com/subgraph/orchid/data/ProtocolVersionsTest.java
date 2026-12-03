package com.subgraph.orchid.data;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class ProtocolVersionsTest {

	@Test
	public void testRangesAndLists() {
		final ProtocolVersions p = ProtocolVersions.parse("Cons=1-2 Desc=1-2 FlowCtrl=1-2 Link=1-5 LinkAuth=1,3 Padding=2 Relay=1-4");
		assertTrue(p.supports("Relay", 1));
		assertTrue(p.supports("Relay", 4));
		assertFalse(p.supports("Relay", 5));
		assertFalse(p.supports("Relay", 0));
		assertTrue(p.supports("LinkAuth", 1));
		assertFalse(p.supports("LinkAuth", 2));
		assertTrue(p.supports("LinkAuth", 3));
		assertTrue(p.supports("Padding", 2));
		assertFalse(p.supports("Padding", 1));
		assertFalse(p.supports("Conflux", 1));
	}

	@Test
	public void testMalformedEntriesAreIgnored() {
		final ProtocolVersions p = ProtocolVersions.parse("Relay=1-x FlowCtrl=2 Link=5-3 Desc=1-99 =3 Cons");
		assertFalse(p.supports("Relay", 1));
		assertTrue(p.supports("FlowCtrl", 2));
		assertFalse(p.supports("Link", 4));
		assertFalse(p.supports("Desc", 1));
	}

	@Test
	public void testEmptyAndNull() {
		assertTrue(ProtocolVersions.parse(null).isEmpty());
		assertTrue(ProtocolVersions.parse("").isEmpty());
		assertFalse(ProtocolVersions.NONE.supports("Relay", 4));
		assertTrue(ProtocolVersions.parse("Relay=").supports("Relay", 0) == false);
	}

	@Test
	public void testHighVersions() {
		final ProtocolVersions p = ProtocolVersions.parse("Relay=62-63");
		assertTrue(p.supports("Relay", 63));
		assertFalse(p.supports("Relay", 64));
		assertFalse(p.supports("Relay", -1));
	}

	@Test
	public void testMissingFrom() {
		final ProtocolVersions wanted = ProtocolVersions.parse("Relay=2-5 Link=4-5 Conflux=1 Cons=2");
		final ProtocolVersions have = ProtocolVersions.parse("Relay=2-4 Link=4-5 Cons=1-2");
		assertEquals("Conflux=1 Relay=5", wanted.missingFrom(have).toProtocolString());
		assertTrue(have.missingFrom(have).isEmpty());
		assertTrue(ProtocolVersions.NONE.missingFrom(have).isEmpty());
	}

	@Test
	public void testToProtocolString() {
		assertEquals("Link=1,3-5,7 Relay=2", ProtocolVersions.parse("Relay=2 Link=1,3-5,7").toProtocolString());
		assertEquals("", ProtocolVersions.NONE.toProtocolString());
	}

	@Test
	public void testOrchidSupportsWhatItUses() {
		assertTrue(ProtocolVersions.ORCHID_CLIENT.supports(ProtocolVersions.RELAY, ProtocolVersions.RELAY_NTOR_V3));
		assertTrue(ProtocolVersions.ORCHID_CLIENT.supports(ProtocolVersions.FLOW_CTRL, ProtocolVersions.FLOW_CTRL_CC));
		assertTrue(ProtocolVersions.ORCHID_CLIENT.supports(ProtocolVersions.PADDING, ProtocolVersions.PADDING_HS_SETUP));
		assertFalse(ProtocolVersions.ORCHID_CLIENT.supports(ProtocolVersions.RELAY, 1));
		// The recommended-client-protocols of the network in December 2026, which 3.0.0 fell short of
		assertTrue(ProtocolVersions.parse("Cons=2 Desc=2-4 DirCache=2 FlowCtrl=1-2 HSDir=2 HSIntro=4 HSRend=2 Link=4-5 Microdesc=2-3 Padding=2 Relay=3-6")
				.missingFrom(ProtocolVersions.ORCHID_CLIENT).isEmpty());
	}
}
