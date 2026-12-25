package com.subgraph.orchid.directory;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertNull;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.PrintStream;
import java.util.List;

import org.junit.Test;

import com.subgraph.orchid.Router;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.config.TorConfigImpl;

public class DirectoryImplTest {

	private static DirectoryImpl createDirectory(File dataDirectory) {
		final TorConfig config = new TorConfigImpl();
		config.setDataDirectory(dataDirectory);
		return new DirectoryImpl(config, null);
	}

	private static File emptyDataDirectory() throws Exception {
		final File f = File.createTempFile("orchid-test", "");
		f.delete();
		f.mkdirs();
		f.deleteOnExit();
		return f;
	}

	/*
	 * Starting with no cached consensus is normal (first start) and must not
	 * log a signature verification warning.
	 */
	@Test
	public void testEmptyCacheLoadsQuietly() throws Exception {
		final DirectoryImpl directory = createDirectory(emptyDataDirectory());
		final PrintStream saved = System.out;
		final ByteArrayOutputStream out = new ByteArrayOutputStream();
		System.setOut(new PrintStream(out, true));
		try {
			directory.loadFromStore();
		} finally {
			System.setOut(saved);
		}
		assertNull(directory.getCurrentConsensusDocument());
		assertFalse(directory.hasPendingConsensus());
		assertFalse("unexpected warning: "+ out, out.toString().contains("WARN"));
	}

	/* The built-in fallback directories, only with the built-in authorities (chutney: none). */
	@Test
	public void testFallbacksOnlyWithTheDefaultAuthorities() {
		final List<Router> builtIn = FallbackDirectories.getInstance().getFallbackDirectories();
		assertFalse(builtIn.isEmpty());
		assertEquals(builtIn, DirectoryImpl.bootstrapFallbacks(true, builtIn));
		assertTrue(DirectoryImpl.bootstrapFallbacks(false, builtIn).isEmpty());
	}

	/* A cached consensus cut short is passed over: it must not end the thread that then downloads one */
	@Test
	public void testACachedConsensusCutShort() throws Exception {
		final File dir = emptyDataDirectory();
		final String whole = com.subgraph.orchid.directory.consensus.ConsensusDocumentParserTest.consensus("params bwauthpid=1");
		final int cut = whole.indexOf("r ExampleRelay ") + "r ExampleRelay ".length() + 20;
		final java.io.FileOutputStream out = new java.io.FileOutputStream(new File(dir, com.subgraph.orchid.DirectoryStore.CacheFile.CONSENSUS_MICRODESC.getFilename()));
		out.write(whole.substring(0, cut).getBytes("ISO-8859-1"));
		out.close();
		final DirectoryImpl directory = createDirectory(dir);
		directory.loadFromStore();
		directory.waitUntilLoaded();
		assertNull(directory.getCurrentConsensusDocument());
	}
}
