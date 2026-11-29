package com.subgraph.orchid.data;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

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
}
