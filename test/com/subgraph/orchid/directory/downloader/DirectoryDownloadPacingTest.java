package com.subgraph.orchid.directory.downloader;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;

import com.subgraph.orchid.ConsensusDocument;
import com.subgraph.orchid.ConsensusDocument.RequiredCertificate;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.DirectoryDownloader;
import com.subgraph.orchid.KeyCertificate;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.data.Timestamp;
import com.subgraph.orchid.directory.consensus.RequiredCertificateImpl;

/** How often the directory documents are asked for when what arrives is of no use, and what cannot end the loop. */
public class DirectoryDownloadPacingTest {
	private static final long HOUR = 60 * 60 * 1000L;

	/* A directory that takes the consensus documents that accept says, and a downloader that counts */
	private static class Fake implements InvocationHandler {
		final AtomicReference<ConsensusDocument> current = new AtomicReference<ConsensusDocument>();
		volatile ConsensusDocument served;
		volatile boolean accept;
		volatile Set<RequiredCertificate> required = Collections.emptySet();
		volatile RuntimeException thrown;
		final AtomicInteger consensusDownloads = new AtomicInteger();
		final AtomicInteger certificateDownloads = new AtomicInteger();

		public Object invoke(Object proxy, Method m, Object[] args) {
			final String n = m.getName();
			if(n.equals("getCurrentConsensusDocument")) {
				return current.get();
			} else if(n.equals("addConsensusDocument")) {
				if(accept) {
					current.set((ConsensusDocument) args[0]);
				}
			} else if(n.equals("getRequiredCertificates")) {
				if(thrown != null) {
					throw thrown;
				}
				return required;
			} else if(n.equals("downloadCurrentConsensus")) {
				consensusDownloads.incrementAndGet();
				return served;
			} else if(n.equals("downloadKeyCertificates")) {
				certificateDownloads.incrementAndGet();
				return Collections.<KeyCertificate>emptyList();
			} else if(n.equals("getRoutersWithDownloadableDescriptors")) {
				return Collections.<Router>emptyList();
			}
			return (m.getReturnType() == boolean.class) ? (Object) false : null;
		}

		DirectoryDownloadTask task() {
			final ClassLoader l = getClass().getClassLoader();
			return new DirectoryDownloadTask(new TorConfigImpl(),
					(Directory) Proxy.newProxyInstance(l, new Class<?>[] { Directory.class }, this),
					(DirectoryDownloader) Proxy.newProxyInstance(l, new Class<?>[] { DirectoryDownloader.class }, this));
		}
	}

	private static ConsensusDocument consensus(long validAfter, long freshUntil, long validUntil, boolean live) {
		final ConsensusDocument c = createNiceMock(ConsensusDocument.class);
		expect(c.getValidAfterTime()).andStubReturn(new Timestamp(new Date(validAfter)));
		expect(c.getFreshUntilTime()).andStubReturn(new Timestamp(new Date(freshUntil)));
		expect(c.getValidUntilTime()).andStubReturn(new Timestamp(new Date(validUntil)));
		expect(c.isLive()).andStubReturn(live);
		replay(c);
		return c;
	}

	private static void runFor(DirectoryDownloadTask task, long ms) throws Exception {
		final Thread t = new Thread(task);
		t.start();
		Thread.sleep(ms);
		assertTrue("the loop has ended", t.isAlive());
		task.stop();
		t.interrupt();
		t.join();
	}

	/* The authorities did not make a newer consensus, or our clock is ahead: it was downloaded over and over */
	@Test(timeout = 20000)
	public void testAConsensusThatIsNotLiveIsNotAskedForInALoop() throws Exception {
		final Fake f = new Fake();
		final long now = System.currentTimeMillis();
		f.served = consensus(now - 5 * HOUR, now - 4 * HOUR, now - 2 * HOUR, false);
		f.accept = true;
		runFor(f.task(), 700);
		assertTrue(f.consensusDownloads.get() +" downloads", f.consensusDownloads.get() <= 2);
	}

	/* One that the directory refuses (bad signatures) says nothing about when to ask again */
	@Test(timeout = 20000)
	public void testARefusedConsensusDoesNotStopTheDownloads() throws Exception {
		final Fake f = new Fake();
		final long now = System.currentTimeMillis();
		f.served = consensus(now - HOUR, now + 10000 * HOUR, now + 20000 * HOUR, true);
		final DirectoryDownloadTask task = f.task();
		runFor(task, 300);
		assertEquals(1, f.consensusDownloads.get());

		final DirectoryDownloadTask next = f.task();
		next.new DownloadConsensusTask().run();
		assertTrue(next.consensusBackoff.isWaiting());
		next.networkChanged();
		next.check();
		Thread.sleep(200);
		assertEquals(3, f.consensusDownloads.get());
		next.stop();
	}

	@Test(timeout = 20000)
	public void testACertificateThatDoesNotComeIsNotAskedForInALoop() throws Exception {
		final Fake f = new Fake();
		final long now = System.currentTimeMillis();
		f.current.set(consensus(now - HOUR, now + HOUR, now + 2 * HOUR, true));
		final Set<RequiredCertificate> required = new HashSet<RequiredCertificate>();
		required.add(new RequiredCertificateImpl(HexDigest.createDigestForData(new byte[1]), HexDigest.createDigestForData(new byte[2])));
		f.required = required;
		runFor(f.task(), 700);
		assertEquals(1, f.certificateDownloads.get());
	}

	@Test(timeout = 20000)
	public void testAnExceptionDoesNotEndTheLoop() throws Exception {
		final Fake f = new Fake();
		f.thrown = new IllegalStateException("test");
		runFor(f.task(), 300);
	}

	/* fresh-until the same as valid-until: there is no interval to choose from */
	@Test(timeout = 20000)
	public void testNoIntervalToChooseFrom() throws Exception {
		final Fake f = new Fake();
		final long then = System.currentTimeMillis() - 1000;
		f.current.set(consensus(then, then, then, true));
		runFor(f.task(), 300);
		assertTrue(f.consensusDownloads.get() > 0);
	}

	/* Stopped just after the start, the thread died with a RejectedExecutionException (i2p.plugins.orchid S-24) */
	@Test(timeout = 20000)
	public void testAStoppedTaskIsQuiet() throws Exception {
		final Fake f = new Fake();
		final DirectoryDownloadTask task = f.task();
		task.stop();
		task.check();
		assertEquals(0, f.consensusDownloads.get());
	}

	@Test
	public void testThePausesDouble() {
		final DirectoryDownloadTask.Backoff b = new DirectoryDownloadTask.Backoff(1000, 5000);
		assertFalse(b.isWaiting());
		final long[] expected = { 1000, 2000, 4000, 5000, 5000 };
		for(long ms: expected) {
			assertEquals(ms, b.nextDelay());
			b.failed();
			assertTrue(b.isWaiting());
		}
		b.reset();
		assertFalse(b.isWaiting());
		assertEquals(1000, b.nextDelay());
	}

	/* "fp" gives the newest certificate of the authority, which need not be the one that signed */
	@Test
	public void testCertificatesAreAskedForBySigningKey() {
		final HexDigest id = HexDigest.createDigestForData(new byte[1]);
		final HexDigest sk = HexDigest.createDigestForData(new byte[2]);
		final Set<RequiredCertificate> required = Collections.<RequiredCertificate>singleton(new RequiredCertificateImpl(id, sk));
		assertEquals("/tor/keys/fp-sk/"+ id +"-"+ sk, new CertificateFetcher(required).getRequestPath());
	}
}
