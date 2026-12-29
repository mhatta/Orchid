package com.subgraph.orchid.directory;

import static org.easymock.EasyMock.anyObject;
import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;

import com.subgraph.orchid.ConsensusDocument;
import com.subgraph.orchid.ConsensusDocument.RequiredCertificate;
import com.subgraph.orchid.ConsensusDocument.SignatureStatus;
import com.subgraph.orchid.RouterStatus;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.data.ProtocolVersions;
import com.subgraph.orchid.data.Timestamp;
import com.subgraph.orchid.directory.consensus.RequiredCertificateImpl;

/** What the other threads see while a new consensus replaces the old one, and a consensus that waits for certificates. */
public class ConsensusUpdateTest {
	private static final long HOUR = 60 * 60 * 1000L;
	private static final int RELAYS = 3000;

	private static HexDigest digest(int n) {
		return HexDigest.createDigestForData(new byte[] { (byte) (n >> 8), (byte) n });
	}

	private static List<RouterStatus> statuses() {
		final List<RouterStatus> l = new ArrayList<RouterStatus>();
		for(int i = 0; i < RELAYS; i++) {
			final RouterStatus s = createNiceMock(RouterStatus.class);
			expect(s.hasFlag(EasyMockStrings.any())).andStubReturn(true);
			expect(s.getIdentity()).andStubReturn(digest(i));
			expect(s.getNickname()).andStubReturn("relay"+ i);
			expect(s.getMicrodescriptorDigest()).andStubReturn(digest(i));
			replay(s);
			l.add(s);
		}
		return l;
	}

	private static final class EasyMockStrings {
		static String any() {
			return anyObject();
		}
	}

	private static ConsensusDocument consensus(List<RouterStatus> statuses, long validAfter, SignatureStatus signatures, Set<RequiredCertificate> required) {
		final ConsensusDocument c = createNiceMock(ConsensusDocument.class);
		expect(c.getValidAfterTime()).andStubReturn(new Timestamp(new Date(validAfter)));
		expect(c.getValidUntilTime()).andStubReturn(new Timestamp(new Date(validAfter + 3 * HOUR)));
		expect(c.verifySignatures()).andStubReturn(signatures);
		expect(c.getRequiredCertificates()).andStubReturn(required);
		expect(c.getRouterStatusEntries()).andStubReturn(statuses);
		expect(c.getFlavor()).andStubReturn(ConsensusDocument.ConsensusFlavor.MICRODESC);
		expect(c.getRequiredClientProtocols()).andStubReturn(ProtocolVersions.parse(""));
		expect(c.getRecommendedClientProtocols()).andStubReturn(ProtocolVersions.parse(""));
		replay(c);
		return c;
	}

	private static ConsensusDocument verified(List<RouterStatus> statuses, long validAfter) {
		return consensus(statuses, validAfter, SignatureStatus.STATUS_VERIFIED, new HashSet<RequiredCertificate>());
	}

	private static DirectoryImpl directory() throws Exception {
		final File f = File.createTempFile("orchid-test", "");
		f.delete();
		f.mkdirs();
		final TorConfigImpl config = new TorConfigImpl();
		config.setDataDirectory(f);
		final DirectoryImpl d = new DirectoryImpl(config, null);
		d.loadFromStore();
		return d;
	}

	/* The guard selection saw its guards missing, took others, and wrote that to the state file */
	@Test(timeout = 60000)
	public void testReadersSeeAWholeConsensus() throws Exception {
		final List<RouterStatus> statuses = statuses();
		final DirectoryImpl directory = directory();
		final long now = System.currentTimeMillis();
		directory.addConsensusDocument(verified(statuses, now - HOUR), true);
		assertEquals(RELAYS, directory.getAllRouters().size());

		final AtomicBoolean done = new AtomicBoolean();
		final AtomicReference<String> wrong = new AtomicReference<String>();
		final Thread reader = new Thread(new Runnable() {
			public void run() {
				try {
					while(!done.get() && wrong.get() == null) {
						final int n = directory.getAllRouters().size();
						if(n != RELAYS) {
							wrong.set(n +" relays");
						} else if(directory.getRouterByIdentity(digest(RELAYS - 1)) == null || directory.getRouterByName("relay0") == null) {
							wrong.set("a relay is missing");
						}
					}
				} catch(RuntimeException e) {
					wrong.set(e.toString());
				}
			}
		});
		reader.start();
		for(int i = 1; i <= 100; i++) {
			directory.addConsensusDocument(verified(statuses, now - HOUR + i * 1000), true);
		}
		done.set(true);
		reader.join();
		assertNull(wrong.get());
		directory.close();
	}

	/* A consensus whose certificates do not exist kept every other one out */
	@Test
	public void testAConsensusDoesNotWaitForCertificatesForEver() throws Exception {
		final DirectoryImpl directory = directory();
		final long now = System.currentTimeMillis();
		final ConsensusDocument good = verified(Collections.<RouterStatus>emptyList(), now - 2 * HOUR);
		directory.addConsensusDocument(good, true);

		final Set<RequiredCertificate> required = new HashSet<RequiredCertificate>();
		required.add(new RequiredCertificateImpl(digest(1), digest(2)));
		directory.addConsensusDocument(consensus(Collections.<RouterStatus>emptyList(), now - HOUR, SignatureStatus.STATUS_NEED_CERTS, required), false);
		assertTrue(directory.hasPendingConsensus());
		assertEquals(required, directory.getRequiredCertificates());
		assertSame(good, directory.getCurrentConsensusDocument());

		directory.setCertificateWait(0);
		assertFalse(directory.hasPendingConsensus());
		assertTrue(directory.getRequiredCertificates().isEmpty());
		assertSame(good, directory.getCurrentConsensusDocument());
		directory.close();
	}

	/* Started while the authorities make no new consensus: Tor works with one that expired within a day */
	@Test
	public void testAConsensusThatHasJustExpiredWillDo() throws Exception {
		final DirectoryImpl directory = directory();
		final RouterStatus s = createNiceMock(RouterStatus.class);
		expect(s.hasFlag(EasyMockStrings.any())).andStubReturn(true);
		expect(s.getIdentity()).andStubReturn(digest(1));
		expect(s.getNickname()).andStubReturn("relay");
		// Too new to be asked for, which counts as known
		expect(s.getPublicationTime()).andStubReturn(new Timestamp(new Date()));
		replay(s);
		assertFalse(directory.haveMinimumRouterInfo());
		directory.addConsensusDocument(verified(Collections.singletonList(s), System.currentTimeMillis() - 10 * HOUR), true);
		assertTrue(directory.haveMinimumRouterInfo());
		directory.close();
	}
}
