package com.subgraph.orchid;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.Arrays;
import java.util.TreeSet;

import org.junit.Test;

public class StreamOptionsTest {
	private static final String FP = "4A2F8C1E9B7D3A5F6E0C2B4D8A1F3E5C7B9D0A2E";

	@Test
	public void testDefaultsConstrainNothing() {
		final StreamOptions o = StreamOptions.defaults();
		assertNull(o.getIsolationKey());
		assertNull(o.effectiveIsolationKey());
		assertFalse(o.hasExitConstraint());
		assertEquals(0, o.getTimeoutMillis());
	}

	@Test
	public void testCountriesAreNormalized() {
		final StreamOptions o = StreamOptions.builder().exitCountries("de", "{nl}", " JP ").build();
		assertEquals(new TreeSet<String>(Arrays.asList("DE", "JP", "NL")), o.getExitCountries());
		assertTrue(o.hasExitConstraint());
		for(String bad: new String[] { "DEU", "d", "1A", "{de", "" }) {
			try {
				StreamOptions.builder().exitCountries(bad);
				fail("accepted "+ bad);
			} catch(IllegalArgumentException expected) {
			}
		}
	}

	@Test
	public void testFingerprints() {
		assertEquals(FP, StreamOptions.builder().exitFingerprint("$"+ FP.toLowerCase()).build().getExitFingerprint());
		assertEquals(FP, StreamOptions.builder().exitFingerprint("4A2F 8C1E 9B7D 3A5F 6E0C 2B4D 8A1F 3E5C 7B9D 0A2E").build().getExitFingerprint());
		for(String bad: new String[] { "", "4A2F", FP +"00", FP.replace('A', 'Z') }) {
			try {
				StreamOptions.builder().exitFingerprint(bad);
				fail("accepted "+ bad);
			} catch(IllegalArgumentException expected) {
			}
		}
	}

	@Test
	public void testFreshCircuitsGetKeysOfTheirOwn() {
		final StreamOptions o = StreamOptions.builder().isolationKey("app").freshCircuit().build();
		final String a = o.effectiveIsolationKey(), b = o.effectiveIsolationKey();
		assertNotEquals(a, b);
		assertNotEquals("app", a);
		assertEquals("app", StreamOptions.builder().isolationKey("app").build().effectiveIsolationKey());
		try {
			StreamOptions.builder().isolationKey("a\u0000b");
			fail("accepted U+0000");
		} catch(IllegalArgumentException expected) {
		}
	}

	@Test
	public void testToBuilderKeepsEverything() {
		final StreamOptions o = StreamOptions.builder().isolationKey("k").exitCountries("DE").exitFingerprint(FP)
				.timeoutMillis(5000).reportInternalAnswers().freshCircuit().build();
		final StreamOptions p = o.toBuilder().build();
		assertEquals(o.toString(), p.toString());
		assertEquals(1000, o.toBuilder().timeoutMillis(1000).build().getTimeoutMillis());
		assertFalse(o.toString().contains(FP.substring(0, 8)) && o.toString().contains("k]"));
	}
}
