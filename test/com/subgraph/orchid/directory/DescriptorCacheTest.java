package com.subgraph.orchid.directory;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import java.io.File;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.junit.Test;

import com.subgraph.orchid.DirectoryStore;
import com.subgraph.orchid.DirectoryStore.CacheFile;
import com.subgraph.orchid.RouterMicrodescriptor;
import com.subgraph.orchid.Tor;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.directory.parsing.DocumentParser;
import com.subgraph.orchid.encoders.Base64;

/** Which descriptors the periodic cleaning of the cache drops. */
public class DescriptorCacheTest {
	private static final long DAY = 24 * 60 * 60 * 1000L;

	private static List<RouterMicrodescriptor> descriptors(int from, int count) {
		final StringBuilder sb = new StringBuilder();
		for(int i = from; i < from + count; i++) {
			final byte[] key = new byte[32];
			key[0] = (byte) i;
			key[1] = (byte) (i >> 8);
			sb.append("onion-key\nntor-onion-key ").append(new String(Base64.encode(key), Tor.getDefaultCharset())).append("\np accept 80,443\n");
		}
		return new DocumentParserFactoryImpl().createRouterMicrodescriptorParser(
				ByteBuffer.wrap(sb.toString().getBytes(Tor.getDefaultCharset()))).parse().getParsedDocuments();
	}

	private static List<HexDigest> digests(List<RouterMicrodescriptor> ds) {
		final List<HexDigest> l = new ArrayList<HexDigest>();
		for(RouterMicrodescriptor d: ds) {
			l.add(d.getDescriptorDigest());
		}
		return l;
	}

	private static DescriptorCache<RouterMicrodescriptor> cache(DirectoryStore store) {
		final DescriptorCache<RouterMicrodescriptor> c = new DescriptorCache<RouterMicrodescriptor>(store,
				CacheFile.MICRODESCRIPTOR_CACHE, CacheFile.MICRODESCRIPTOR_JOURNAL) {
			@Override
			protected DocumentParser<RouterMicrodescriptor> createDocumentParser(ByteBuffer buffer) {
				return new DocumentParserFactoryImpl().createRouterMicrodescriptorParser(buffer);
			}
		};
		c.initialLoad();
		return c;
	}

	private static DirectoryStore store() throws Exception {
		final File f = File.createTempFile("orchid-test", "");
		f.delete();
		f.mkdirs();
		final TorConfigImpl config = new TorConfigImpl();
		config.setDataDirectory(f);
		return new DirectoryStoreImpl(config);
	}

	/* One descriptor out of date, and all of them were dropped, from the disk too */
	@Test
	public void testOnlyTheExpiredDescriptorsAreDropped() throws Exception {
		final DirectoryStore store = store();
		final DescriptorCache<RouterMicrodescriptor> cache = cache(store);
		final List<RouterMicrodescriptor> ds = descriptors(0, 400);
		cache.addDescriptors(ds);
		final HexDigest old = ds.get(0).getDescriptorDigest();
		final HexDigest young = ds.get(1).getDescriptorDigest();
		final long now = System.currentTimeMillis();
		cache.markListed(digests(ds), now);
		cache.markListed(Collections.singletonList(old), now - 8 * DAY);
		cache.markListed(Collections.singletonList(young), now - 6 * DAY);

		cache.maybeRebuildCache();
		assertNull(cache.getDescriptor(old));
		for(RouterMicrodescriptor d: ds.subList(1, 400)) {
			assertNotNull(cache.getDescriptor(d.getDescriptorDigest()));
		}
		// The files were written anew, and what was known of the times is kept
		assertEquals(0, store.loadCacheFile(CacheFile.MICRODESCRIPTOR_JOURNAL).remaining());
		assertEquals(now - 6 * DAY, cache.getDescriptor(young).getLastListed());
		cache.shutdown();

		final DescriptorCache<RouterMicrodescriptor> again = cache(store);
		assertNull(again.getDescriptor(old));
		assertNotNull(again.getDescriptor(young));
		again.shutdown();
	}

	/* What the files hold and no consensus lists any more stayed for ever */
	@Test
	public void testUnlistedDescriptorsFromTheDiskAreDropped() throws Exception {
		final DirectoryStore store = store();
		final DescriptorCache<RouterMicrodescriptor> first = cache(store);
		final List<RouterMicrodescriptor> ds = descriptors(0, 20);
		first.addDescriptors(ds);
		first.shutdown();

		final DescriptorCache<RouterMicrodescriptor> cache = cache(store);
		cache.maybeRebuildCache();
		assertNotNull("no consensus yet: keep all", cache.getDescriptor(ds.get(5).getDescriptorDigest()));
		cache.markListed(digests(ds.subList(0, 5)), System.currentTimeMillis());
		final List<RouterMicrodescriptor> fresh = descriptors(100, 1);
		cache.addDescriptors(fresh);
		cache.maybeRebuildCache();
		assertNotNull(cache.getDescriptor(ds.get(4).getDescriptorDigest()));
		assertNull(cache.getDescriptor(ds.get(5).getDescriptorDigest()));
		assertNotNull("just downloaded", cache.getDescriptor(fresh.get(0).getDescriptorDigest()));
		cache.shutdown();
	}
}
