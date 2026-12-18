package com.subgraph.orchid;

import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.data.IPv4Address;
import com.subgraph.orchid.data.Timestamp;
import com.subgraph.orchid.data.exitpolicy.ExitPorts;

public interface RouterStatus {
	String getNickname();
	HexDigest getIdentity();
	HexDigest getDescriptorDigest();
	HexDigest getMicrodescriptorDigest();
	Timestamp getPublicationTime();
	IPv4Address getAddress();
	int getRouterPort();

	/** The IPv6 ORPort of the "a" line, or null.  @since 3.4.0 */
	default java.net.InetSocketAddress getIPv6OrAddress() {
		return null;
	}
	boolean isDirectory();
	int getDirectoryPort();
	boolean hasFlag(String flag);
	String getVersion();

	/** The subprotocol versions from the "pr" line, or ProtocolVersions.NONE. */
	default com.subgraph.orchid.data.ProtocolVersions getProtocols() {
		return com.subgraph.orchid.data.ProtocolVersions.NONE;
	}
	boolean hasBandwidth();
	int getEstimatedBandwidth();
	int getMeasuredBandwidth();
	ExitPorts getExitPorts();
}
