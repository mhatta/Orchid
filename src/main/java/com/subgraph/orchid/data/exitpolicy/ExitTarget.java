package com.subgraph.orchid.data.exitpolicy;

import com.subgraph.orchid.data.IPv4Address;

public interface ExitTarget {
	boolean isAddressTarget();
	IPv4Address getAddress();
	String getHostname();
	int getPort();

	/**
	 * Whether the target is an IPv6 address (getHostname() gives it in
	 * brackets), so that only exits to IPv6 can serve it.
	 *
	 * @since 3.2.0
	 */
	default boolean isIPv6Target() {
		return false;
	}
}
