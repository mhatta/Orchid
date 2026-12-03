package com.subgraph.orchid.directory.downloader;

import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.Map;

import com.subgraph.orchid.ConsensusDocument;
import com.subgraph.orchid.directory.parsing.DocumentParser;
import com.subgraph.orchid.encoders.Hex;
import com.subgraph.orchid.logging.Logger;

public class ConsensusFetcher extends DocumentFetcher<ConsensusDocument>{
	private static final Logger logger = Logger.getInstance(ConsensusFetcher.class);

	private final static String CONSENSUS_BASE_PATH = "/tor/status-vote/current/";
	/** dir-spec, "Consensus diffs": the digests of the consensuses the client has */
	final static String DIFF_HEADER = "X-Or-Diff-From-Consensus";

	/** A diff came back that could not be applied: fetch the full consensus instead. */
	public static class DiffFailedException extends DirectoryRequestFailedException {
		private static final long serialVersionUID = 1L;

		DiffFailedException(String message) {
			super(message);
		}
	}

	private final boolean useMicrodescriptors;
	/* The consensus to ask for a diff from, its text and the digest of its signed part, or null */
	private final String base;
	private final byte[] baseDigest;

	public ConsensusFetcher(boolean useMicrodescriptors) {
		this(useMicrodescriptors, null);
	}

	/**
	 * Ask for a diff from <code>base</code> (DirCache=2) when it is a
	 * consensus of the same flavor whose text is known.
	 *
	 * @since 3.1.0
	 */
	public ConsensusFetcher(boolean useMicrodescriptors, ConsensusDocument base) {
		this.useMicrodescriptors = useMicrodescriptors;
		final ConsensusDocument.ConsensusFlavor flavor = useMicrodescriptors
				? ConsensusDocument.ConsensusFlavor.MICRODESC : ConsensusDocument.ConsensusFlavor.NS;
		final String text = (base == null || base.getFlavor() != flavor) ? null : base.getRawDocumentData();
		final byte[] digest = (text == null) ? null : ConsensusDiff.signedDigest(text);
		this.base = (digest == null) ? null : text;
		this.baseDigest = digest;
	}

	@Override
	String getRequestPath() {
		return CONSENSUS_BASE_PATH + ((useMicrodescriptors) ?
				("consensus-microdesc") : ("consensus"));
	}

	@Override
	Map<String, String> getRequestHeaders() {
		if(baseDigest == null) {
			return Collections.emptyMap();
		}
		return Collections.singletonMap(DIFF_HEADER, new String(Hex.encode(baseDigest), ConsensusDiff.UTF8));
	}

	@Override
	DocumentParser<ConsensusDocument> createParser(ByteBuffer response) throws DirectoryRequestFailedException {
		if(base != null && startsWithDiffHeader(response)) {
			final byte[] bytes = new byte[response.remaining()];
			response.duplicate().get(bytes);
			final String diff = new String(bytes, ConsensusDiff.UTF8);
			try {
				final String consensus = ConsensusDiff.apply(base, baseDigest, diff);
				logger.debug("Consensus diff of "+ bytes.length +" bytes applied, instead of "+ consensus.length() +" bytes");
				return PARSER_FACTORY.createConsensusDocumentParser(ByteBuffer.wrap(consensus.getBytes(ConsensusDiff.UTF8)));
			} catch (ConsensusDiff.DiffException e) {
				throw new DiffFailedException("bad consensus diff: "+ e.getMessage());
			}
		}
		return PARSER_FACTORY.createConsensusDocumentParser(response);
	}

	private static boolean startsWithDiffHeader(ByteBuffer response) {
		final byte[] prefix = "network-status-diff-version".getBytes(ConsensusDiff.UTF8);
		if(response.remaining() < prefix.length) {
			return false;
		}
		for(int i = 0; i < prefix.length; i++) {
			if(response.get(response.position() + i) != prefix[i]) {
				return false;
			}
		}
		return true;
	}
}
