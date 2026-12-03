package com.subgraph.orchid.directory.downloader;

import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.subgraph.orchid.crypto.Keccak;
import com.subgraph.orchid.encoders.Hex;

/**
 * Consensus diffs (dir-spec, "Consensus diffs"; DirCache=2): a directory
 * cache may answer a request for the consensus with the changes since
 * the consensus the client has, which is a few kilobytes instead of a few
 * megabytes.  The client names its consensus in the
 * <code>X-Or-Diff-From-Consensus</code> header by the SHA3-256 digest of
 * its signed part.
 * <p>
 * A diff is
 * <pre>
 *   network-status-diff-version 1
 *   hash &lt;SHA3-256 of the old consensus' signed part&gt; &lt;SHA3-256 of the new consensus&gt;
 *   &lt;commands in the format of ed, on line numbers in decreasing order&gt;
 * </pre>
 * The commands are "N,Md" and "Nd" (delete), "N,$d" (delete to the end),
 * "N,Mc" and "Nc" (replace), and "Na" (append after line N); the lines of
 * "c" and "a" follow, up to a line with a single dot.  They are applied in
 * one pass from the end of the document, as Tor and Arti do, which is why
 * they must come in decreasing order.  The result must have the digest the
 * diff names, and is then parsed and checked like any consensus.
 *
 * @since 3.1.0
 */
public final class ConsensusDiff {
	final static Charset UTF8 = Charset.forName("UTF-8");
	private final static String HEADER = "network-status-diff-version 1";
	private final static String SIGNATURE = "directory-signature ";

	/** Why a diff could not be applied; the full consensus should be fetched instead. */
	public static class DiffException extends Exception {
		private static final long serialVersionUID = 1L;

		DiffException(String message) {
			super(message);
		}
	}

	private ConsensusDiff() {}

	/** Whether a response is a diff rather than a consensus. */
	public static boolean looksLikeDiff(String document) {
		return document.startsWith("network-status-diff-version");
	}

	/**
	 * The SHA3-256 digest of the signed part of a consensus: up to the
	 * first <code>directory-signature</code> line and its keyword and
	 * space, as the X-Or-Diff-From-Consensus header and the diff's "hash"
	 * line name it.  Null if the document has no signature.
	 */
	public static byte[] signedDigest(String consensus) {
		final int i;
		if(consensus.startsWith(SIGNATURE)) {
			i = 0;
		} else {
			final int nl = consensus.indexOf("\n"+ SIGNATURE);
			if(nl < 0) {
				return null;
			}
			i = nl + 1;
		}
		return Keccak.sha3_256().update((consensus.substring(0, i) + SIGNATURE).getBytes(UTF8)).digest();
	}

	/**
	 * Apply <code>diff</code> to <code>base</code>.
	 *
	 * @param base The consensus the client has, as it was received (lines ending with NL).
	 * @param baseDigest Its {@link #signedDigest(String)}, which the diff must name.
	 * @return The new consensus, whose digest is the one the diff names.
	 * @throws DiffException if the diff is malformed, implausibly large, for
	 *         another consensus, or does not give the document it names.
	 */
	public static String apply(String base, byte[] baseDigest, String diff) throws DiffException {
		final List<String> input = lines(base);
		final List<String> diffLines = lines(diff);
		checkSize(base.length(), input.size(), diff.length(), diffLines.size());
		if(diffLines.size() < 2 || !diffLines.get(0).equals(HEADER)) {
			throw new DiffException("unrecognized or missing diff header");
		}
		final String[] hash = diffLines.get(1).split(" ");
		if(hash.length != 3 || !hash[0].equals("hash")) {
			throw new DiffException("invalid 'hash' line");
		}
		final byte[] from = decodeDigest(hash[1]);
		final byte[] to = decodeDigest(hash[2]);
		if(!java.util.Arrays.equals(from, baseDigest)) {
			throw new DiffException("the diff is not from our consensus");
		}

		/* The output is built backwards, from the end of the document */
		final List<String> output = new ArrayList<String>(input.size() + 64);
		int lastFirstRemoved = -1;
		int i = 2;
		while(i < diffLines.size()) {
			final String command = diffLines.get(i++);
			final Command c = Command.parse(command);
			if(c.isInsertOrReplace()) {
				while(true) {
					if(i >= diffLines.size()) {
						throw new DiffException("unterminated block to insert");
					}
					final String line = diffLines.get(i++);
					if(line.equals(".")) {
						break;
					}
					c.lines.add(line);
				}
			}
			final int following = c.followingLine();
			if(lastFirstRemoved >= 0 && (following < 0 || lastFirstRemoved < following)) {
				throw new DiffException("misordered commands");
			}
			lastFirstRemoved = c.firstRemovedLine();
			// Lines from 'following' on are untouched: move them over
			if(following >= 0) {
				if(following - 1 > input.size()) {
					throw new DiffException("ending line number past the document");
				}
				for(int k = input.size() - 1; k >= following - 1; k--) {
					output.add(input.get(k));
				}
			}
			for(int k = c.lines.size() - 1; k >= 0; k--) {
				output.add(c.lines.get(k));
			}
			final int remove = c.firstRemovedLine();
			if(remove == 0 || (c.type != 'a' && remove > input.size())) {
				throw new DiffException("starting line number past the document");
			}
			truncate(input, remove - 1);
		}
		for(int k = input.size() - 1; k >= 0; k--) {
			output.add(input.get(k));
		}
		Collections.reverse(output);

		final StringBuilder sb = new StringBuilder(base.length() + diff.length());
		for(String line: output) {
			sb.append(line).append('\n');
		}
		final String result = sb.toString();
		if(!java.util.Arrays.equals(Keccak.sha3_256().update(result.getBytes(UTF8)).digest(), to)) {
			throw new DiffException("wrong digest after applying the diff");
		}
		return result;
	}

	/*
	 * As Arti, the size checks of a client (DiffSizeStrictness::Apply): a
	 * diff much larger than the consensus it applies to is refused.
	 */
	private static void checkSize(int inputBytes, int inputLines, int diffBytes, int diffLines) throws DiffException {
		if(diffBytes >= 64 * 1024 && diffBytes >= 2L * inputBytes) {
			throw new DiffException("diff too large");
		}
		if(diffLines >= 1024 && diffLines >= 3L * inputLines) {
			throw new DiffException("diff too large");
		}
	}

	private static byte[] decodeDigest(String hex) throws DiffException {
		if(hex.length() != 64 || !hex.matches("[0-9A-Fa-f]+")) {
			throw new DiffException("wrong digest length on 'hash' line");
		}
		return Hex.decode(hex);
	}

	/* The lines, without their NL; a final NL does not start another line */
	static List<String> lines(String s) {
		final List<String> result = new ArrayList<String>();
		int start = 0;
		while(start < s.length()) {
			int nl = s.indexOf('\n', start);
			if(nl < 0) {
				nl = s.length();
			}
			result.add(s.substring(start, nl));
			start = nl + 1;
		}
		return result;
	}

	private static void truncate(List<String> list, int size) {
		while(list.size() > size) {
			list.remove(list.size() - 1);
		}
	}

	/* One command; line numbers count from 1 */
	private final static class Command {
		final char type;
		final int low;
		/* -1: to the end ("$") */
		final int high;
		final List<String> lines = new ArrayList<String>();

		private Command(char type, int low, int high) {
			this.type = type;
			this.low = low;
			this.high = high;
		}

		static Command parse(String s) throws DiffException {
			if(s.length() < 2 || !s.matches("[0-9,$acd]+")) {
				throw new DiffException("can't parse command line");
			}
			final char type = s.charAt(s.length() - 1);
			final String range = s.substring(0, s.length() - 1);
			final int comma = range.indexOf(',');
			final int low = number(comma < 0 ? range : range.substring(0, comma));
			int high;
			if(comma < 0) {
				high = low;
			} else {
				final String h = range.substring(comma + 1);
				if(h.equals("$")) {
					if(type != 'd') {
						throw new DiffException("can't parse command line");
					}
					high = -1;
				} else {
					high = number(h);
					if(low > high) {
						throw new DiffException("mis-ordered lines in range");
					}
				}
			}
			if(type == 'a' && comma >= 0) {
				throw new DiffException("can't parse command line");
			}
			if(type != 'a' && type != 'c' && type != 'd') {
				throw new DiffException("can't parse command line");
			}
			return new Command(type, low, high);
		}

		private static int number(String s) throws DiffException {
			if(s.isEmpty() || s.length() > 9 || !s.matches("[0-9]+")) {
				throw new DiffException("bad line number in diff");
			}
			return Integer.parseInt(s);
		}

		boolean isInsertOrReplace() {
			return type == 'a' || type == 'c';
		}

		/* The first line after the command that it leaves alone, or -1 for "N,$d" */
		int followingLine() {
			if(type == 'a') {
				return low + 1;
			}
			return (high < 0) ? -1 : high + 1;
		}

		/* The first line the command removes (for "a": the line after the insertion point) */
		int firstRemovedLine() {
			return (type == 'a') ? low + 1 : low;
		}
	}
}
