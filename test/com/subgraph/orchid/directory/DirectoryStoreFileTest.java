package com.subgraph.orchid.directory;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

import java.io.File;
import java.nio.ByteBuffer;
import java.util.Arrays;

import org.junit.Test;

import com.subgraph.orchid.config.TorConfigImpl;

public class DirectoryStoreFileTest {
	/* The files that a killed process left are cleared away, others are not */
	@Test
	public void testWritingReplacesTheFileAndLeavesNoOther() throws Exception {
		final File dir = File.createTempFile("orchid-test", "");
		dir.delete();
		dir.mkdirs();
		final File old = new File(dir, "state8123456789012345678"), young = new File(dir, "state7123456789012345678"),
				other = new File(dir, "state1");
		for(File f: new File[] { old, young, other }) {
			f.createNewFile();
		}
		old.setLastModified(System.currentTimeMillis() - 2 * 24 * 60 * 60 * 1000L);
		other.setLastModified(old.lastModified());
		final TorConfigImpl config = new TorConfigImpl();
		config.setDataDirectory(dir);
		final DirectoryStoreFile file = new DirectoryStoreFile(config, "state");
		file.writeData(ByteBuffer.wrap(new byte[] { 1, 2, 3 }));
		file.writeData(ByteBuffer.wrap(new byte[] { 4, 5 }));
		assertEquals(ByteBuffer.wrap(new byte[] { 4, 5 }), file.loadContents());
		file.close();
		final String[] names = dir.list();
		Arrays.sort(names);
		assertArrayEquals(new String[] { "state", "state1", "state7123456789012345678" }, names);
	}
}
