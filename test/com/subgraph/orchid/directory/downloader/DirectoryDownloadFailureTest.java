package com.subgraph.orchid.directory.downloader;

import static org.junit.Assert.assertEquals;

import java.util.Collections;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.easymock.EasyMock;
import org.junit.Test;

import com.subgraph.orchid.ConsensusDocument;
import com.subgraph.orchid.Directory;
import com.subgraph.orchid.DirectoryDownloader;
import com.subgraph.orchid.KeyCertificate;
import com.subgraph.orchid.config.TorConfigImpl;
import com.subgraph.orchid.data.HexDigest;

/**
 * A download that succeeds asks for the next check at once; one that fails
 * does not, so that a directory that cannot be reached is not asked again
 * in a tight loop (3.1.1 did: tens of thousands of attempts a second with
 * the authorities down).
 */
public class DirectoryDownloadFailureTest {

	private static final class CountingTask extends DirectoryDownloadTask {
		final AtomicInteger checks = new AtomicInteger();

		CountingTask(Directory directory, DirectoryDownloader downloader) {
			super(new TorConfigImpl(), directory, downloader);
		}

		@Override
		void requestCheck() {
			checks.incrementAndGet();
			super.requestCheck();
		}
	}

	@Test
	public void testAFailedConsensusDownloadDoesNotAskForACheck() throws Exception {
		final Directory directory = EasyMock.createNiceMock(Directory.class);
		final DirectoryDownloader downloader = EasyMock.createNiceMock(DirectoryDownloader.class);
		EasyMock.expect(downloader.downloadCurrentConsensus(EasyMock.anyBoolean(), EasyMock.<ConsensusDocument>anyObject()))
				.andThrow(new DirectoryRequestFailedException("unreachable")).anyTimes();
		EasyMock.replay(directory, downloader);

		final CountingTask task = new CountingTask(directory, downloader);
		task.new DownloadConsensusTask().run();
		assertEquals(0, task.checks.get());
	}

	@Test
	public void testAFailedCertificateDownloadDoesNotAskForACheck() throws Exception {
		final Directory directory = EasyMock.createNiceMock(Directory.class);
		final DirectoryDownloader downloader = EasyMock.createNiceMock(DirectoryDownloader.class);
		EasyMock.expect(directory.getRequiredCertificates())
				.andReturn(Collections.<ConsensusDocument.RequiredCertificate>emptySet()).anyTimes();
		EasyMock.expect(downloader.downloadKeyCertificates(EasyMock.<Set<ConsensusDocument.RequiredCertificate>>anyObject()))
				.andThrow(new DirectoryRequestFailedException("unreachable")).anyTimes();
		EasyMock.replay(directory, downloader);

		final CountingTask task = new CountingTask(directory, downloader);
		task.new DownloadCertificatesTask().run();
		assertEquals(0, task.checks.get());
	}

	@Test
	public void testAFailedDescriptorDownloadDoesNotAskForACheck() throws Exception {
		final Directory directory = EasyMock.createNiceMock(Directory.class);
		final DirectoryDownloader downloader = EasyMock.createNiceMock(DirectoryDownloader.class);
		EasyMock.expect(downloader.downloadRouterMicrodescriptors(EasyMock.<Set<HexDigest>>anyObject()))
				.andThrow(new DirectoryRequestFailedException("unreachable")).anyTimes();
		EasyMock.replay(directory, downloader);

		final CountingTask task = new CountingTask(directory, downloader);
		task.new DownloadRouterDescriptorsTask(Collections.<HexDigest>emptySet(), true).run();
		assertEquals(0, task.checks.get());
	}

	@Test
	public void testASuccessfulDownloadAsksForACheck() throws Exception {
		final Directory directory = EasyMock.createNiceMock(Directory.class);
		final DirectoryDownloader downloader = EasyMock.createNiceMock(DirectoryDownloader.class);
		EasyMock.expect(directory.getRequiredCertificates())
				.andReturn(Collections.<ConsensusDocument.RequiredCertificate>emptySet()).anyTimes();
		EasyMock.expect(downloader.downloadKeyCertificates(EasyMock.<Set<ConsensusDocument.RequiredCertificate>>anyObject()))
				.andReturn(Collections.<KeyCertificate>emptyList()).anyTimes();
		EasyMock.replay(directory, downloader);

		final CountingTask task = new CountingTask(directory, downloader);
		task.new DownloadCertificatesTask().run();
		assertEquals(1, task.checks.get());
	}
}
