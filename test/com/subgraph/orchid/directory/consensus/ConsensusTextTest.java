package com.subgraph.orchid.directory.consensus;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import org.junit.Test;

/*
 * 3.1.1: the text of the consensus is dropped from memory once the cache
 * file holds it, and read back from there when a diff needs it.
 */
public class ConsensusTextTest {
    private static final String TEXT = "network-status-version 3 microdesc\nvalid-after 2026-12-06 03:00:00\n"
            + "directory-signature sha256 AAAA BBBB\n-----BEGIN SIGNATURE-----\nxxxx\n-----END SIGNATURE-----\n";
    private static final String OTHER = TEXT.replace("03:00:00", "04:00:00");

    private static ConsensusDocumentImpl consensus(String text) {
        final ConsensusDocumentImpl c = new ConsensusDocumentImpl();
        c.setRawDocumentData(text);
        return c;
    }

    private static Supplier<String> file(final AtomicReference<String> contents, final AtomicInteger reads) {
        return new Supplier<String>() {
            public String get() {
                reads.incrementAndGet();
                return contents.get();
            }
        };
    }

    @Test
    public void theTextIsDroppedAndReadBack() {
        final ConsensusDocumentImpl c = consensus(TEXT);
        final AtomicReference<String> contents = new AtomicReference<String>(TEXT);
        final AtomicInteger reads = new AtomicInteger();
        assertTrue(c.releaseRawDocumentData(file(contents, reads)));
        assertFalse(c.holdsRawDocumentData());
        assertEquals(TEXT, c.getRawDocumentData());
        assertEquals(TEXT.length(), c.getRawDocumentBytes().remaining());
        assertFalse("not kept after reading it back", c.holdsRawDocumentData());
    }

    @Test
    public void anotherConsensusInTheFileIsNotTaken() {
        final ConsensusDocumentImpl c = consensus(TEXT);
        final AtomicReference<String> contents = new AtomicReference<String>(TEXT);
        assertTrue(c.releaseRawDocumentData(file(contents, new AtomicInteger())));
        contents.set(OTHER);
        assertNull(c.getRawDocumentData());
        assertEquals(0, c.getRawDocumentBytes().remaining());
        contents.set(null);
        assertNull(c.getRawDocumentData());
    }

    @Test
    public void theTextIsKeptWhenTheFileDoesNotHoldIt() {
        final ConsensusDocumentImpl c = consensus(TEXT);
        final AtomicReference<String> contents = new AtomicReference<String>(null);
        assertFalse(c.releaseRawDocumentData(file(contents, new AtomicInteger())));
        contents.set(OTHER);
        assertFalse(c.releaseRawDocumentData(file(contents, new AtomicInteger())));
        assertTrue(c.holdsRawDocumentData());
        assertEquals(TEXT, c.getRawDocumentData());
    }

    @Test
    public void anUnsignedDocumentIsKept() {
        final String unsigned = "network-status-version 3\n";
        final ConsensusDocumentImpl c = consensus(unsigned);
        final AtomicReference<String> contents = new AtomicReference<String>(unsigned);
        assertFalse(c.releaseRawDocumentData(file(contents, new AtomicInteger())));
        assertEquals(unsigned, c.getRawDocumentData());
    }
}
