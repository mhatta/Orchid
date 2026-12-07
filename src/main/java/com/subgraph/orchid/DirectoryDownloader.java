package com.subgraph.orchid;

import java.util.List;
import java.util.Set;

import com.subgraph.orchid.ConsensusDocument.RequiredCertificate;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.directory.downloader.DirectoryRequestFailedException;

public interface DirectoryDownloader {
	void start(Directory directory);
	void stop();
	
	RouterDescriptor downloadBridgeDescriptor(Router bridge) throws DirectoryRequestFailedException;
	
	ConsensusDocument downloadCurrentConsensus(boolean useMicrodescriptors) throws DirectoryRequestFailedException;
	ConsensusDocument downloadCurrentConsensus(boolean useMicrodescriptors, DirectoryCircuit circuit) throws DirectoryRequestFailedException;

	/**
	 * Download the current consensus, as a diff from <code>base</code>
	 * where the directory cache has one (DirCache=2), and in full
	 * otherwise.  The default implementation ignores <code>base</code>.
	 *
	 * @param base The consensus the client has, of the same flavor, or null.
	 * @since 3.1.0
	 */
	default ConsensusDocument downloadCurrentConsensus(boolean useMicrodescriptors, ConsensusDocument base) throws DirectoryRequestFailedException {
		return downloadCurrentConsensus(useMicrodescriptors);
	}
	
	List<KeyCertificate> downloadKeyCertificates(Set<RequiredCertificate> required) throws DirectoryRequestFailedException;
	List<KeyCertificate> downloadKeyCertificates(Set<RequiredCertificate> required, DirectoryCircuit circuit) throws DirectoryRequestFailedException;
	
	List<RouterDescriptor> downloadRouterDescriptors(Set<HexDigest> fingerprints) throws DirectoryRequestFailedException;
	List<RouterDescriptor> downloadRouterDescriptors(Set<HexDigest> fingerprints, DirectoryCircuit circuit) throws DirectoryRequestFailedException;
	
	List<RouterMicrodescriptor> downloadRouterMicrodescriptors(Set<HexDigest> fingerprints) throws DirectoryRequestFailedException;
	List<RouterMicrodescriptor> downloadRouterMicrodescriptors(Set<HexDigest> fingerprints, DirectoryCircuit circuit) throws DirectoryRequestFailedException;

	/**
	 * Wait for the threads of this component to end after it was stopped
	 * or closed.  The default implementation returns true at once.
	 *
	 * @return false if some were still running at the timeout
	 * @since 3.2.0
	 */
	default boolean awaitTermination(long timeoutMillis) throws InterruptedException {
		return true;
	}
}
