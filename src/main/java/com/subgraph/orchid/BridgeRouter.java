package com.subgraph.orchid;

import com.subgraph.orchid.data.HexDigest;

public interface BridgeRouter extends Router {
	void setIdentity(HexDigest identity);
	void setDescriptor(RouterDescriptor descriptor);

	/** The pluggable transport of the bridge line, or null.  @since 2.11.0 */
	default String getTransportName() {
		return null;
	}

	/** The transport's arguments from the bridge line; empty without one.  @since 2.11.0 */
	default java.util.Map<String, String> getTransportArguments() {
		return java.util.Collections.emptyMap();
	}

	/**
	 * The address of the bridge line, to give the transport: the same as
	 * {@link #getAddress()}, or the IPv6 address of a line with a
	 * transport; null if not known.  @since 3.0.0
	 */
	default java.net.InetAddress getTransportAddress() {
		return null;
	}
}
