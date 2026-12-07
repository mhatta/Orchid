package com.subgraph.orchid;

/**
 * A stream on a circuit, as shown to applications
 * ({@link CircuitInfo#getStreams()}).  A snapshot: it does not change when
 * the stream does.
 *
 * <p>The destinations of streams are what the user visits.  Show them to
 * the user, but do not log them or send them anywhere.
 * {@link #toString()} leaves the host out, and gives the port only when
 * SafeLogging is off.</p>
 *
 * @since 3.2.0
 */
public final class StreamInfo {
	/** What the stream is for. */
	public enum Kind {
		/** To a destination through an exit relay */
		EXIT,
		/** To an onion service */
		ONION_SERVICE,
		/** Orchid's own request to a directory cache */
		DIRECTORY,
		/** A name lookup through an exit (RELAY_RESOLVE) */
		RESOLVE
	}

	private final Kind kind;
	private final String host;
	private final int port;
	private final long ageMillis;
	private final long bytesSent;
	private final long bytesReceived;

	/** For Orchid's own use; applications get these from {@link CircuitInfo}. */
	public StreamInfo(Kind kind, String host, int port, long ageMillis, long bytesSent, long bytesReceived) {
		this.kind = kind;
		this.host = (host == null || host.isEmpty()) ? null : host;
		this.port = port;
		this.ageMillis = ageMillis;
		this.bytesSent = bytesSent;
		this.bytesReceived = bytesReceived;
	}

	public Kind getKind() {
		return kind;
	}

	/**
	 * The host the stream goes to, as the application gave it (a name, an
	 * IPv4 address, or an IPv6 address in brackets), or null for directory
	 * and onion service streams.
	 */
	public String getHost() {
		return host;
	}

	/** The port the stream goes to, or 0 for directory streams and name lookups. */
	public int getPort() {
		return port;
	}

	/** How long ago the stream was opened, in milliseconds. */
	public long getAgeMillis() {
		return ageMillis;
	}

	/** The bytes the application sent on the stream. */
	public long getBytesSent() {
		return bytesSent;
	}

	/** The bytes the stream delivered to the application. */
	public long getBytesReceived() {
		return bytesReceived;
	}

	/**
	 * The kind, the age and, with SafeLogging off, the port: never the host,
	 * so that logging the object does not record what the user visits.
	 */
	@Override
	public String toString() {
		final String p = com.subgraph.orchid.logging.SafeLogging.isEnabled() ? "" : " port "+ port;
		return "stream {"+ kind + p +", "+ (ageMillis / 1000) +" s}";
	}
}
