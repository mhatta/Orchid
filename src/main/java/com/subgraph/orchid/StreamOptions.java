package com.subgraph.orchid;

import java.util.Collections;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicLong;

/**
 * How a stream or a name lookup through an exit is to be made: which
 * circuits it may share, which exit relays it may leave from, how long it
 * may take.  Immutable; made with {@link #builder()}.
 *
 * <pre>
 * StreamOptions o = StreamOptions.builder()
 *         .exitCountries("DE", "NL")    // an exit in Germany or the Netherlands
 *         .freshCircuit()               // a circuit no other stream has used
 *         .timeoutMillis(60000)
 *         .build();
 * Stream s = torClient.openExitStreamTo("example.com", 443, o);
 * </pre>
 *
 * <p>An exit chosen for these options must also pass ExcludeExitNodes,
 * ExitNodes and StrictNodes: the options narrow the configuration, never
 * widen it.  BadExit relays are never chosen.  When no relay in the
 * consensus can be the exit, the stream fails at once with an
 * {@link OpenFailedException} rather than leaving from another exit.
 *
 * <p>Countries are those of the relay's address in Orchid's GeoIP
 * database.  That is the address the relay publishes; the address it
 * connects from can differ, and only a check from outside (an exit list
 * such as TorDNSEL's) tells which one a site saw.
 *
 * @since 3.5.0
 */
public final class StreamOptions {
	private static final String FRESH_PREFIX = "\u0000fresh:";
	private static final AtomicLong freshCounter = new AtomicLong();

	/* What the stream would get from the old API: no constraint at all */
	private static final StreamOptions DEFAULT = new Builder().build();

	private final String isolationKey;
	private final boolean freshCircuit;
	private final Set<String> exitCountries;
	private final String exitFingerprint;
	private final long timeoutMillis;
	private final boolean reportInternalAnswers;

	private StreamOptions(Builder b) {
		this.isolationKey = b.isolationKey;
		this.freshCircuit = b.freshCircuit;
		this.exitCountries = Collections.unmodifiableSet(new TreeSet<String>(b.exitCountries));
		this.exitFingerprint = b.exitFingerprint;
		this.timeoutMillis = b.timeoutMillis;
		this.reportInternalAnswers = b.reportInternalAnswers;
	}

	/** No isolation key, any exit, the default timeout. */
	public static StreamOptions defaults() {
		return DEFAULT;
	}

	public static Builder builder() {
		return new Builder();
	}

	/** A builder with these options, to change some of them. */
	public Builder toBuilder() {
		final Builder b = new Builder();
		b.isolationKey = isolationKey;
		b.freshCircuit = freshCircuit;
		b.exitCountries.addAll(exitCountries);
		b.exitFingerprint = exitFingerprint;
		b.timeoutMillis = timeoutMillis;
		b.reportInternalAnswers = reportInternalAnswers;
		return b;
	}

	/** The isolation key, or null.  See {@link TorClient#openExitStreamTo(String, int, String)}. */
	public String getIsolationKey() {
		return isolationKey;
	}

	/** Whether each use of these options gets circuits of its own. */
	public boolean isFreshCircuit() {
		return freshCircuit;
	}

	/** The countries the exit may be in (ISO 3166 codes, upper case), or an empty set for any. */
	public Set<String> getExitCountries() {
		return exitCountries;
	}

	/** The fingerprint of the one relay that may be the exit (40 upper-case hex digits), or null. */
	public String getExitFingerprint() {
		return exitFingerprint;
	}

	/** How long the stream or lookup may take, in milliseconds; 0 for the default (2 minutes). */
	public long getTimeoutMillis() {
		return timeoutMillis;
	}

	/** See {@link Builder#reportInternalAnswers()}. */
	public boolean isReportInternalAnswers() {
		return reportInternalAnswers;
	}

	/** Whether the exit is constrained, by country or by fingerprint. */
	public boolean hasExitConstraint() {
		return !exitCountries.isEmpty() || exitFingerprint != null;
	}

	/**
	 * The isolation key a stream with these options is to use: the key
	 * given, or, with {@link Builder#freshCircuit()}, a new key that no other
	 * stream has, made at each call.  For Orchid's own use.
	 */
	public String effectiveIsolationKey() {
		if(!freshCircuit) {
			return isolationKey;
		}
		// U+0000 cannot appear in a SOCKS user name or a key an application gives
		return FRESH_PREFIX + freshCounter.incrementAndGet() +":"+ (isolationKey == null ? "" : isolationKey);
	}

	/**
	 * Whether this isolation key was made for a single stream, by
	 * {@link #effectiveIsolationKey()}.  For Orchid's own use.
	 *
	 * @since 3.6.0
	 */
	public static boolean isFreshKey(String isolationKey) {
		return isolationKey != null && isolationKey.startsWith(FRESH_PREFIX);
	}

	@Override
	public String toString() {
		final StringBuilder sb = new StringBuilder("StreamOptions[");
		if(isolationKey != null) {
			sb.append("isolated ");
		}
		if(freshCircuit) {
			sb.append("fresh ");
		}
		if(!exitCountries.isEmpty()) {
			sb.append("exit in ").append(exitCountries).append(' ');
		}
		if(exitFingerprint != null) {
			sb.append("exit $").append(exitFingerprint).append(' ');
		}
		if(timeoutMillis > 0) {
			sb.append("timeout ").append(timeoutMillis).append("ms ");
		}
		if(reportInternalAnswers) {
			sb.append("internal answers ");
		}
		return sb.toString().trim() +"]";
	}

	public static final class Builder {
		private String isolationKey;
		private boolean freshCircuit;
		private final Set<String> exitCountries = new TreeSet<String>();
		private String exitFingerprint;
		private long timeoutMillis;
		private boolean reportInternalAnswers;

		private Builder() {
		}

		/** Share circuits only with streams of the same key, as {@link TorClient#getSocketFactory(String)}. */
		public Builder isolationKey(String key) {
			if(key != null && key.indexOf('\u0000') >= 0) {
				throw new IllegalArgumentException("An isolation key cannot contain U+0000");
			}
			this.isolationKey = key;
			return this;
		}

		/**
		 * Give each stream (each socket of a factory) circuits of its own,
		 * so that a site cannot tie two requests together by the exit and
		 * circuit they came over.  Each such stream counts against the limit
		 * of isolation groups ({@link IsolationLimitException}) while it is
		 * open; its circuit closes soon after it (since 3.6.0).
		 */
		public Builder freshCircuit() {
			this.freshCircuit = true;
			return this;
		}

		/**
		 * Leave from an exit in one of these countries, two-letter codes
		 * (ExitNodes {cc}).  "{de}" and "de" are taken as "DE".
		 */
		public Builder exitCountries(String... codes) {
			for(String c: codes) {
				exitCountries.add(normalizeCountry(c));
			}
			return this;
		}

		/** As {@link #exitCountries(String...)}. */
		public Builder exitCountries(java.util.Collection<String> codes) {
			for(String c: codes) {
				exitCountries.add(normalizeCountry(c));
			}
			return this;
		}

		/**
		 * Leave from this relay only: its RSA identity fingerprint, 40 hex
		 * digits, with or without a leading '$' and spaces.  With countries
		 * too, the relay must be in one of them.
		 */
		public Builder exitFingerprint(String fingerprint) {
			if(fingerprint == null) {
				this.exitFingerprint = null;
				return this;
			}
			String f = fingerprint.trim();
			if(f.startsWith("$")) {
				f = f.substring(1);
			}
			f = f.replace(" ", "").toUpperCase(Locale.ROOT);
			if(!f.matches("[0-9A-F]{40}")) {
				throw new IllegalArgumentException("Not a relay fingerprint (40 hex digits): "+ fingerprint);
			}
			this.exitFingerprint = f;
			return this;
		}

		/** How long the stream or lookup may take; 0 (the default) for 2 minutes. */
		public Builder timeoutMillis(long millis) {
			if(millis < 0) {
				throw new IllegalArgumentException("Negative timeout");
			}
			this.timeoutMillis = millis;
			return this;
		}

		/**
		 * For {@link TorClient#resolve(String, StreamOptions)}: when the exit
		 * answers with internal addresses only (127.0.0.1, 10.0.0.0/8 and
		 * the like), return them in {@link ResolveResult#getInternalAddresses()}
		 * instead of failing.  They are still never in
		 * {@link ResolveResult#getAddresses()}.  For measurements of DNS
		 * answers; an application that connects should not need it.
		 */
		public Builder reportInternalAnswers() {
			this.reportInternalAnswers = true;
			return this;
		}

		public StreamOptions build() {
			return new StreamOptions(this);
		}

		private static String normalizeCountry(String c) {
			if(c == null) {
				throw new IllegalArgumentException("Null country code");
			}
			String s = c.trim();
			if(s.startsWith("{") && s.endsWith("}")) {
				s = s.substring(1, s.length() - 1);
			}
			s = s.toUpperCase(Locale.ROOT);
			if(!s.matches("[A-Z]{2}")) {
				throw new IllegalArgumentException("Not a two-letter country code: "+ c);
			}
			return s;
		}
	}
}
