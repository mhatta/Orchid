package com.subgraph.orchid.transport;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * A way to Moat that a censor cannot tell from a visit to a web site: a
 * site (the front) on the same content delivery network as Moat's
 * reflector.  Whoever watches the network sees a TLS connection to the
 * front; the request inside names the reflector.
 *
 * @since 3.6.0
 */
public final class MoatFront {
	private static final String LABEL = "[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?";

	private final String reflectorHost;
	private final String reflectorPath;
	private final List<String> fronts;

	private MoatFront(String reflectorHost, String reflectorPath, List<String> fronts) {
		this.reflectorHost = reflectorHost;
		this.reflectorPath = reflectorPath;
		this.fronts = Collections.unmodifiableList(fronts);
	}

	/**
	 * Read a target as Tor Browser writes them in its setting
	 * <code>extensions.torlauncher.bridgedb_targets</code>: the HTTPS URL
	 * of the reflector, "|", and the host names of the fronts with "+"
	 * between them.
	 *
	 * @throws IllegalArgumentException if it is none
	 */
	public static MoatFront parse(String target) {
		final int bar = target.indexOf('|');
		if(bar < 0) {
			throw new IllegalArgumentException("A Moat target is https://reflector|front+front");
		}
		final URI uri;
		try {
			uri = new URI(target.substring(0, bar).trim());
		} catch(URISyntaxException e) {
			throw new IllegalArgumentException("The reflector of a Moat target is no URL");
		}
		if(!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getPort() != -1
				|| uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
			throw new IllegalArgumentException("The reflector of a Moat target is no https URL of a host");
		}
		final List<String> fronts = new ArrayList<String>();
		for(String f: target.substring(bar + 1).split("\\+", -1)) {
			fronts.add(checkHost(f.trim()));
		}
		final String path = uri.getRawPath();
		for(int i = 0; path != null && i < path.length(); i++) {
			// URI lets letters of other scripts through
			if(path.charAt(i) <= ' ' || path.charAt(i) >= 0x7F) {
				throw new IllegalArgumentException("The reflector of a Moat target is no https URL of a host");
			}
		}
		return new MoatFront(checkHost(uri.getHost()), (path == null || path.isEmpty()) ? "/" : path, fronts);
	}

	private static String checkHost(String host) {
		if(host.length() > 253 || !host.matches(LABEL +"(\\."+ LABEL +")*")) {
			throw new IllegalArgumentException("A Moat target with a malformed host name");
		}
		return host;
	}

	/** The host name of the reflector, which goes in the HTTP Host header. */
	public String getReflectorHost() {
		return reflectorHost;
	}

	String getReflectorPath() {
		return reflectorPath;
	}

	/** The host names connected to, in the order in which they are tried. */
	public List<String> getFronts() {
		return fronts;
	}
}
