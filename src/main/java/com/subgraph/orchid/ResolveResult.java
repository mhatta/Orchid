package com.subgraph.orchid;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The addresses of a host name, as an exit relay looked them up
 * (RELAY_RESOLVE, tor-spec section 6.4): see
 * {@link TorClient#resolve(String, String, long)}.
 *
 * @since 3.2.0
 */
public final class ResolveResult {
	private final String hostname;
	private final List<InetAddress> addresses;
	private final int ttlSeconds;

	public ResolveResult(String hostname, List<InetAddress> addresses, int ttlSeconds) {
		this.hostname = hostname;
		this.addresses = Collections.unmodifiableList(new ArrayList<InetAddress>(addresses));
		this.ttlSeconds = ttlSeconds;
	}

	/** The name that was looked up. */
	public String getHostname() {
		return hostname;
	}

	/**
	 * The addresses, IPv4 and IPv6, in the order the exit gave them.  Each
	 * InetAddress carries the host name and was made without any lookup.
	 */
	public List<InetAddress> getAddresses() {
		return addresses;
	}

	/**
	 * How long the answer may be kept, in seconds: the smallest TTL the exit
	 * gave.  Exits round TTLs (Tor gives one of a few values), so that the
	 * TTL does not tell which name was looked up when.
	 */
	public int getTtlSeconds() {
		return ttlSeconds;
	}

	@Override
	public String toString() {
		return "ResolveResult["+ addresses.size() +" addresses, ttl "+ ttlSeconds +"]";
	}
}
