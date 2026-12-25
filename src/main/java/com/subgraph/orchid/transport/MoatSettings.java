package com.subgraph.orchid.transport;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;

/**
 * What Moat recommends: kinds of bridges, the one most likely to work
 * first, with bridge lines for them.  See {@link MoatClient}.
 *
 * @since 3.6.0
 */
public final class MoatSettings {
	/** One kind of bridge. */
	public static final class Setting {
		private final String transport;
		private final String source;
		private final List<String> bridgeLines;

		Setting(String transport, String source, List<String> bridgeLines) {
			this.transport = transport;
			this.source = source;
			this.bridgeLines = Collections.unmodifiableList(bridgeLines);
		}

		/** The pluggable transport, such as "obfs4" or "webtunnel". */
		public String getTransport() {
			return transport;
		}

		/**
		 * Where the bridges come from: "bridgedb" for bridges given out to
		 * a few users each, "builtin" for the public ones that Tor Browser
		 * comes with.
		 */
		public String getSource() {
			return source;
		}

		/**
		 * Bridge lines for {@link com.subgraph.orchid.TorConfig#addBridge(String)}.
		 * Lines that could not be used are left out.  May be empty, for
		 * built-in bridges above all: {@link MoatClient#requestBuiltin}
		 * gives those.
		 */
		public List<String> getBridgeLines() {
			return bridgeLines;
		}
	}

	private final String country;
	private final List<Setting> settings;

	MoatSettings(String country, List<Setting> settings) {
		this.country = country;
		this.settings = Collections.unmodifiableList(settings);
	}

	/** The country that the answer is for, in lower case ("cn"), or null if Moat did not say. */
	public String getCountry() {
		return country;
	}

	/**
	 * The recommended kinds of bridges, best first.  Empty if Moat knows of
	 * no need for bridges in the country: Tor should work without.
	 */
	public List<Setting> getSettings() {
		return settings;
	}

	/** The bridge lines of every setting, in order, each once. */
	public List<String> getBridgeLines() {
		final LinkedHashSet<String> lines = new LinkedHashSet<String>();
		for(Setting s: settings) {
			lines.addAll(s.getBridgeLines());
		}
		return Collections.unmodifiableList(new ArrayList<String>(lines));
	}

	/* Bridge lines are not for logs */
	@Override
	public String toString() {
		final StringBuilder sb = new StringBuilder("[Moat settings");
		if(country != null) {
			sb.append(" country=").append(country);
		}
		for(Setting s: settings) {
			sb.append(' ').append(s.transport).append('/').append(s.source).append(": ").append(s.bridgeLines.size());
		}
		return sb.append(']').toString();
	}
}
