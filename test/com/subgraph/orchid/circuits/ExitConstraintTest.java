package com.subgraph.orchid.circuits;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.StreamOptions;
import com.subgraph.orchid.data.HexDigest;

public class ExitConstraintTest {
	private static final String FP = "4A2F8C1E9B7D3A5F6E0C2B4D8A1F3E5C7B9D0A2E";
	private static final String OTHER = "0000000000000000000000000000000000000001";

	static Router relay(String fingerprint, String country, boolean badExit) {
		final Router r = createNiceMock(Router.class);
		expect(r.getIdentityHash()).andStubReturn(HexDigest.createFromString(fingerprint));
		expect(r.getCountryCode()).andStubReturn(country);
		expect(r.isBadExit()).andStubReturn(badExit);
		replay(r);
		return r;
	}

	@Test
	public void testNoConstraint() {
		assertNull(ExitConstraint.of(StreamOptions.defaults()));
		assertNull(ExitConstraint.of(StreamOptions.builder().isolationKey("k").build()));
	}

	@Test
	public void testCountries() {
		final ExitConstraint c = ExitConstraint.of(StreamOptions.builder().exitCountries("DE", "NL").build());
		assertTrue(c.accepts(relay(FP, "de", false)));
		assertTrue(c.accepts(relay(FP, "NL", false)));
		assertFalse(c.accepts(relay(FP, "US", false)));
		assertFalse(c.accepts(relay(FP, "??", false)));	// GeoIP does not know
		assertFalse(c.accepts(relay(FP, null, false)));
		assertFalse(c.accepts(relay(FP, "DE", true)));	// never a BadExit
		assertFalse(c.isPinned());
	}

	@Test
	public void testFingerprint() {
		final ExitConstraint c = ExitConstraint.of(StreamOptions.builder().exitFingerprint(FP).build());
		assertTrue(c.accepts(relay(FP, "US", false)));
		assertFalse(c.accepts(relay(OTHER, "US", false)));
		assertTrue(c.isPinned());
		final ExitConstraint both = ExitConstraint.of(StreamOptions.builder().exitFingerprint(FP).exitCountries("DE").build());
		assertFalse(both.accepts(relay(FP, "US", false)));
		assertTrue(both.accepts(relay(FP, "DE", false)));
	}

	@Test
	public void testEqualConstraintsShareCircuits() {
		final ExitConstraint a = ExitConstraint.of(StreamOptions.builder().exitCountries("de", "nl").build());
		final ExitConstraint b = ExitConstraint.of(StreamOptions.builder().exitCountries("NL").exitCountries("DE").build());
		assertEquals(a, b);
		assertEquals(a.hashCode(), b.hashCode());
		assertFalse(a.equals(ExitConstraint.of(StreamOptions.builder().exitCountries("DE").build())));
	}

	@Test
	public void testTheMessageNamesNoRelay() {
		final ExitConstraint c = ExitConstraint.of(StreamOptions.builder().exitFingerprint(FP).build());
		assertFalse(c.describe().contains(FP));
	}

	@Test
	public void testARequestWithNoMatchingExitFailsAtOnce() throws Exception {
		final Object lock = new Object();
		final StreamExitRequest r = new StreamExitRequest(lock, "example.com", 443, null);
		r.setNoMatchingExit("No usable relay can be an exit relay in [DE] for this destination");
		assertTrue(r.isCompleted());
		try {
			r.getStream();
			fail("no failure");
		} catch(OpenFailedException e) {
			assertTrue(e.getMessage().contains("[DE]"));
		}
		// Once is enough: a second call does not throw
		r.setNoMatchingExit("again");
	}
}
