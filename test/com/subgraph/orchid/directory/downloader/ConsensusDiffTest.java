package com.subgraph.orchid.directory.downloader;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

import org.junit.Test;

import com.subgraph.orchid.ConsensusDocument;
import com.subgraph.orchid.encoders.Hex;

/**
 * Consensus diffs (DirCache=2), with the vectors of Arti's tor-consdiff
 * and a diff made with Python's difflib (test/data/consdiff).
 */
public class ConsensusDiffTest {

	private static String read(String name) throws IOException {
		return new String(Files.readAllBytes(Paths.get("test/data/consdiff", name)), ConsensusDiff.UTF8);
	}

	private static String apply(String base, String diff) throws ConsensusDiff.DiffException {
		return ConsensusDiff.apply(base, ConsensusDiff.signedDigest(base), diff);
	}

	private static String header(String base, String result) {
		return "network-status-diff-version 1\nhash "
				+ new String(Hex.encode(ConsensusDiff.signedDigest(base)), ConsensusDiff.UTF8).toUpperCase() +" "
				+ new String(Hex.encode(com.subgraph.orchid.crypto.Keccak.sha3_256()
						.update(result.getBytes(ConsensusDiff.UTF8)).digest()), ConsensusDiff.UTF8).toUpperCase() +"\n";
	}

	private static void assertRefused(String base, String diff) {
		try {
			apply(base, diff);
			fail("applied: "+ diff);
		} catch(ConsensusDiff.DiffException expected) {
		}
	}

	@Test
	public void testArtisVector() throws Exception {
		assertEquals(read("consensus2.txt"), apply(read("consensus1.txt"), read("diff1.txt")));
	}

	@Test
	public void testADifflibDiff() throws Exception {
		assertEquals(read("words-right.txt"), apply(read("words-left.txt"), read("words-diff.txt")));
	}

	@Test
	public void testTheSignedDigest() {
		// Arti's dot_line test: the signed part is empty, so the digest is of "directory-signature "
		assertArrayEquals(Hex.decode("D8138DC27D9A66F5760058A6BCB71B755462B9D26B811828F124D036DE329A58"),
				ConsensusDiff.signedDigest("directory-signature foo baz\n"));
		assertNull(ConsensusDiff.signedDigest("no signature here\n"));
	}

	@Test
	public void testInsertsAtTheStartAndLinesWithDots() throws Exception {
		final String base = "directory-signature foo baz\n";
		final String result = ".foo bar\n. bar\ndirectory-signature foo baz\n";
		final String diff = header(base, result) + "1,$d\n0a\n.foo bar\n. bar\ndirectory-signature foo baz\n.\n";
		assertEquals(result, apply(base, diff));
	}

	@Test
	public void testAWrongResultIsRefused() throws Exception {
		final String base = "a\nb\ndirectory-signature x\n";
		final String result = "a\nc\ndirectory-signature x\n";
		final String good = header(base, result) + "2c\nc\n.\n";
		assertEquals(result, apply(base, good));
		// Says it makes "result", makes something else
		assertRefused(base, header(base, result) + "2c\nd\n.\n");
	}

	@Test
	public void testADiffFromAnotherConsensusIsRefused() throws Exception {
		final String base = "a\nb\ndirectory-signature x\n";
		final String other = "a\nB\ndirectory-signature x\n";
		final String result = "a\nc\ndirectory-signature x\n";
		assertRefused(base, header(other, result) + "2c\nc\n.\n");
	}

	@Test
	public void testMalformedDiffsAreRefused() {
		final String base = "1\n2\n3\n4\n5\n6\n7\n8\n9\ndirectory-signature x\n";
		final String h = header(base, "whatever\n");
		assertRefused(base, "network-status-diff-version 2\n");
		assertRefused(base, "network-status-diff-version 1\n");
		assertRefused(base, "network-status-diff-version 1\nhash AA BB\n");
		// Commands out of order (Arti's sort_order test)
		assertRefused(base, h + "5,5d\n6,9d\n");
		assertRefused(base, h + "5,5d\n6,6d\n");
		assertRefused(base, h + "5,5d\n5,6d\n");
		// Ranges and line numbers
		assertRefused(base, h + "6,5d\n");
		assertRefused(base, h + "50d\n");
		assertRefused(base, h + "0d\n");
		assertRefused(base, h + "3,$c\nx\n.\n");
		assertRefused(base, h + "3x\n");
		assertRefused(base, h + "-3d\n");
		assertRefused(base, h + "3,4a\nx\n.\n");
		// A block without its end
		assertRefused(base, h + "3c\nx\n");
		// "N,$d" only first
		assertRefused(base, h + "9d\n3,$d\n");
	}

	@Test
	public void testAnImplausiblyLargeDiffIsRefused() {
		final String base = "a\ndirectory-signature x\n";
		final StringBuilder big = new StringBuilder(header(base, "x\n") + "1a\n");
		for(int i = 0; i < 2000; i++) {
			big.append("line\n");
		}
		big.append(".\n");
		assertRefused(base, big.toString());
	}

	/* The fetcher */

	private static ConsensusDocument consensus(String text, ConsensusDocument.ConsensusFlavor flavor) {
		final ConsensusDocument c = createNiceMock(ConsensusDocument.class);
		expect(c.getRawDocumentData()).andStubReturn(text);
		expect(c.getFlavor()).andStubReturn(flavor);
		replay(c);
		return c;
	}

	@Test
	public void testTheFetcherNamesTheConsensusItHas() throws Exception {
		final String base = read("consensus1.txt");
		final Map<String, String> headers = new ConsensusFetcher(true,
				consensus(base, ConsensusDocument.ConsensusFlavor.MICRODESC)).getRequestHeaders();
		assertEquals(1, headers.size());
		assertEquals("b03da3aca1d3c1d083e3ff97873002416ebd81a058b406d5c5946eab53a79663",
				headers.get(ConsensusFetcher.DIFF_HEADER).toLowerCase());
		// Not from a consensus of the other flavor, nor without one
		assertTrue(new ConsensusFetcher(false, consensus(base, ConsensusDocument.ConsensusFlavor.MICRODESC)).getRequestHeaders().isEmpty());
		assertTrue(new ConsensusFetcher(true).getRequestHeaders().isEmpty());
	}

	@Test
	public void testABadDiffMakesTheFetcherAskForTheFullConsensus() throws Exception {
		final String base = read("consensus1.txt");
		final ConsensusFetcher fetcher = new ConsensusFetcher(true, consensus(base, ConsensusDocument.ConsensusFlavor.MICRODESC));
		final String bad = read("diff1.txt").replace("76,$d", "77,$d");
		try {
			fetcher.createParser(ByteBuffer.wrap(bad.getBytes(ConsensusDiff.UTF8)));
			fail();
		} catch(ConsensusFetcher.DiffFailedException expected) {
			assertTrue(expected.getMessage(), expected.getMessage().contains("diff"));
		}
	}
}
