package com.subgraph.orchid;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.InputStream;

import org.junit.Test;

public class ApplicationPropertiesTest {

	private static InputStream text(String s) {
		return new ByteArrayInputStream(s.getBytes());
	}

	@Test
	public void testReleaseVersion() {
		assertEquals("2.0.0", ApplicationProperties.parseVersion(text("# comment\nversion=2.0.0\n")));
	}

	@Test
	public void testDevelopmentVersion() {
		assertEquals("2.0.0-3-g1234abcd-dirty",
				ApplicationProperties.parseVersion(text("version=2.0.0-3-g1234abcd-dirty\n")));
	}

	/* The unfiltered resource, e.g. when the classes were not built with Gradle. */
	@Test
	public void testUnfilteredResourceIsUnknown() {
		assertEquals(ApplicationProperties.UNKNOWN_VERSION, ApplicationProperties.parseVersion(text("version=\n")));
		assertEquals(ApplicationProperties.UNKNOWN_VERSION, ApplicationProperties.parseVersion(text("")));
	}

	/* The version is stored as a single token in the state file. */
	@Test
	public void testVersionWithSpaceIsRejected() {
		assertEquals(ApplicationProperties.UNKNOWN_VERSION, ApplicationProperties.parseVersion(text("version=2.0 beta\n")));
	}

	/* A private network's authorities turn the built-in fallback directories off (DirectoryImpl). */
	@Test
	public void testAuthoritiesOfOnesOwnAreNotTheDefault() {
		final String[] saved = ApplicationProperties.getTrustedDirectoryAuthorities();
		try {
			assertTrue(ApplicationProperties.usesDefaultDirectoryAuthorities());
			ApplicationProperties.setTrustedDirectoryAuthorities(new String[] {
				"authority test000a orport=5000 v3ident=0123456789ABCDEF0123456789ABCDEF01234567 127.0.0.1:7000 1111 2222 3333 4444 5555 6666 7777 8888 9999 0000"
			});
			assertFalse(ApplicationProperties.usesDefaultDirectoryAuthorities());
			// The same lines given again count as the default.
			ApplicationProperties.setTrustedDirectoryAuthorities(saved.clone());
			assertTrue(ApplicationProperties.usesDefaultDirectoryAuthorities());
		} finally {
			ApplicationProperties.setTrustedDirectoryAuthorities(saved);
		}
	}
}
