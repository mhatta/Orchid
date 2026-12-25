package com.subgraph.orchid.misc;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class ResourcesTest {
	private static final String NAME = "com/example/version.properties";

	@Rule
	public TemporaryFolder folder = new TemporaryFolder();

	/**
	 * A jar replaced in place while a class loader over the old one is still
	 * open, as an I2P router does when it updates a plugin: a new class
	 * loader over the same path must read the new resource.
	 */
	@Test
	public void testReadsJarReplacedInPlace() throws IOException {
		final File jar = folder.newFile("lib.jar");
		writeJar(jar, "version=1.0\n", 0);
		try (URLClassLoader old = loader(jar)) {
			// as Class#getResourceAsStream does, through the jar file cache
			assertEquals("version=1.0\n", read(old.getResource(NAME).openStream()));

			// bigger, so that the entry moves within the file
			writeJar(jar, "version=2.0\n", 4096);
			try (URLClassLoader fresh = loader(jar)) {
				final URL url = fresh.getResource(NAME);
				// url.openStream() here gives the old content, or fails
				assertEquals("version=2.0\n", read(Resources.open(url)));
			}
		}
	}

	@Test
	public void testMissingResource() {
		assertNull(Resources.open(ResourcesTest.class, "/no/such/resource"));
	}

	@Test
	public void testFindsLikeGetResourceAsStream() throws IOException {
		final String name = "/" + ResourcesTest.class.getName().replace('.', '/') + ".class";
		try (InputStream expected = ResourcesTest.class.getResourceAsStream(name);
				InputStream actual = Resources.open(ResourcesTest.class, name)) {
			assertEquals(read(expected), read(actual));
		}
	}

	private static URLClassLoader loader(File jar) throws IOException {
		return new URLClassLoader(new URL[] { jar.toURI().toURL() }, null);
	}

	/** Writes the jar in place, as I2P's FileUtil.extractZip does: same file, truncated. */
	private static void writeJar(File jar, String content, int padding) throws IOException {
		try (JarOutputStream out = new JarOutputStream(new FileOutputStream(jar))) {
			if(padding > 0) {
				out.putNextEntry(new JarEntry("padding"));
				out.write(new byte[padding]);
				out.closeEntry();
			}
			out.putNextEntry(new JarEntry(NAME));
			out.write(content.getBytes(StandardCharsets.UTF_8));
			out.closeEntry();
		}
	}

	private static String read(InputStream in) throws IOException {
		try {
			final ByteArrayOutputStream out = new ByteArrayOutputStream();
			final byte[] buf = new byte[1024];
			int n;
			while((n = in.read(buf)) != -1) {
				out.write(buf, 0, n);
			}
			return new String(out.toByteArray(), StandardCharsets.UTF_8);
		} finally {
			in.close();
		}
	}
}
