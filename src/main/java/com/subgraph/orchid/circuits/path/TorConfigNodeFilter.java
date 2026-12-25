package com.subgraph.orchid.circuits.path;

import java.util.ArrayList;
import java.util.List;

import com.subgraph.orchid.Router;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.TorException;
import com.subgraph.orchid.geoip.CountryCodeService;
import com.subgraph.orchid.logging.Logger;

/**
 * The relays that ExcludeNodes, ExcludeExitNodes, EntryNodes and ExitNodes
 * allow.  The lists are read from the configuration each time: an
 * application gets the configuration from a TorClient whose path selection
 * already exists, and sets them after this object was made.
 */
public class TorConfigNodeFilter {
	
	/* The configuration file variable names, as used in messages */
	private static final Logger logger = Logger.getInstance(TorConfigNodeFilter.class);

	private final static String EXCLUDE_NODES_FILTER = "ExcludeNodes";
	private final static String EXCLUDE_EXIT_NODES_FILTER = "ExcludeExitNodes";
	private final static String ENTRY_NODES_FILTER = "EntryNodes";
	private final static String EXIT_NODES_FILTER = "ExitNodes";
	
	/* The filter of one list, made again when the list has changed */
	private static final class CachedFilter {
		private final String name;

		CachedFilter(String name) {
			this.name = name;
		}

		/* TorClient#start() refuses such entries, but the list can change later */
		private void warnOfUnreadable(List<String> strings) {
			for(String s: strings) {
				if(!ConfigNodeFilter.isReadable(s)) {
					logger.warn("An entry of "+ name +" cannot be read and matches no relay: "+ s);
				}
			}
		}

		private static final class Entry {
			final List<String> strings;
			final ConfigNodeFilter filter;

			Entry(List<String> strings) {
				this.strings = strings;
				this.filter = ConfigNodeFilter.createFromStrings(strings);
			}
		}

		private volatile Entry entry = new Entry(new ArrayList<String>());

		ConfigNodeFilter get(List<String> current) {
			Entry e = entry;
			if(current == null ? !e.strings.isEmpty() : !e.strings.equals(current)) {
				// A copy: the caller may change its list
				e = new Entry(current == null ? new ArrayList<String>() : new ArrayList<String>(current));
				entry = e;
				warnOfUnreadable(e.strings);
			}
			return e.filter;
		}
	}

	private final TorConfig config;
	private final CachedFilter excludeNodes = new CachedFilter(EXCLUDE_NODES_FILTER);
	private final CachedFilter excludeExitNodes = new CachedFilter(EXCLUDE_EXIT_NODES_FILTER);
	private final CachedFilter entryNodes = new CachedFilter(ENTRY_NODES_FILTER);
	private final CachedFilter exitNodes = new CachedFilter(EXIT_NODES_FILTER);
	
	public TorConfigNodeFilter(TorConfig config) {
		this.config = config;
	}
	
	/**
	 * Refuse a configuration with an entry in a node filter that cannot be
	 * read, such as a country code of three letters: the relays it was meant
	 * to exclude would be used.
	 *
	 * @throws TorException naming the options and entries
	 * @since 3.6.0
	 */
	public static void checkEntries(TorConfig config) {
		final List<String> bad = new ArrayList<String>();
		addUnreadable(bad, EXCLUDE_NODES_FILTER, config.getExcludeNodes());
		addUnreadable(bad, EXCLUDE_EXIT_NODES_FILTER, config.getExcludeExitNodes());
		addUnreadable(bad, ENTRY_NODES_FILTER, config.getEntryNodes());
		addUnreadable(bad, EXIT_NODES_FILTER, config.getExitNodes());
		if(!bad.isEmpty()) {
			throw new TorException("Entries of node filters that are no fingerprint, nickname, IPv4 address or network, or {country code}: "+ bad);
		}
	}

	private static void addUnreadable(List<String> bad, String name, List<String> filterStrings) {
		if(filterStrings == null) {
			return;
		}
		for(String s: filterStrings) {
			if(!ConfigNodeFilter.isReadable(s)) {
				bad.add(name +" "+ s);
			}
		}
	}

	/**
	 * Refuse a configuration whose node filters name countries when there
	 * is no geoip database.  Without one every relay's country is
	 * {@value CountryCodeService#UNKNOWN}, so <code>ExcludeNodes {ru}</code>
	 * would exclude nothing and the relays the user meant to avoid would
	 * be used, and <code>ExitNodes {de}</code> would leave no exit at all.
	 * The country code {@value CountryCodeService#UNKNOWN} itself works
	 * without a database and is allowed.
	 *
	 * @throws TorException naming the options and entries that need the database
	 */
	public static void checkCountryCodes(TorConfig config) {
		checkCountryCodes(config, CountryCodeService.forConfig(config).isAvailable());
	}

	static void checkCountryCodes(TorConfig config, boolean geoipAvailable) {
		if(geoipAvailable) {
			return;
		}
		final List<String> entries = new ArrayList<String>();
		addCountryCodeEntries(entries, EXCLUDE_NODES_FILTER, config.getExcludeNodes());
		addCountryCodeEntries(entries, EXCLUDE_EXIT_NODES_FILTER, config.getExcludeExitNodes());
		addCountryCodeEntries(entries, ENTRY_NODES_FILTER, config.getEntryNodes());
		addCountryCodeEntries(entries, EXIT_NODES_FILTER, config.getExitNodes());
		if(entries.isEmpty()) {
			return;
		}
		final StringBuilder sb = new StringBuilder();
		for(String e: entries) {
			if(sb.length() > 0) {
				sb.append(", ");
			}
			sb.append(e);
		}
		throw new TorException("Country codes in node filters need a geoip database, and none was found: "+ sb
				+ ".  Install one (see "+ CountryCodeService.class.getName() +") or remove these entries.");
	}

	private static void addCountryCodeEntries(List<String> entries, String name, List<String> filterStrings) {
		if(filterStrings == null) {
			return;
		}
		for(String s: filterStrings) {
			if(ConfigNodeFilter.isCountryCodeString(s) && !s.equals("{"+ CountryCodeService.UNKNOWN +"}")) {
				entries.add(name +" "+ s);
			}
		}
	}

	List<Router> filterExitCandidates(List<Router> candidates) {
		final List<Router> filtered = new ArrayList<Router>();
		for(Router r: candidates) {
			if(isExitNodeIncluded(r)) {
				filtered.add(r);
			}
		}
		return filtered;
	}

	/**
	 * Whether router may be an entry guard under EntryNodes and
	 * ExcludeNodes (guard-spec FILTERED_GUARDS).
	 */
	public boolean isAllowedAsGuard(Router router) {
		return isIncluded(router, entryNodes.get(config.getEntryNodes())) && isAllowedOnCircuit(router);
	}

	/** Whether router may be used on a circuit at all under ExcludeNodes. */
	public boolean isAllowedOnCircuit(Router router) {
		return !excludeNodes.get(config.getExcludeNodes()).filter(router);
	}

	boolean isExitNodeIncluded(Router exitRouter) {
		return isIncluded(exitRouter, exitNodes.get(config.getExitNodes()))
				&& !excludeExitNodes.get(config.getExcludeExitNodes()).filter(exitRouter)
				&& isAllowedOnCircuit(exitRouter);
	}
	
	/* An empty list includes every relay */
	private static boolean isIncluded(Router r, ConfigNodeFilter f) {
		return f.isEmpty() || f.filter(r);
	}
}
