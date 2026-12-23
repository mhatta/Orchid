package com.subgraph.orchid;

import java.util.Set;

import com.subgraph.orchid.crypto.TorPublicKey;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.data.IPv4Address;

public interface Router {

	String getNickname();
	String getCountryCode();
	IPv4Address getAddress();
	int getOnionPort();

	/**
	 * The relay's IPv6 ORPort, from the "a" line of its consensus entry,
	 * or null when it has none.  A client connects to it only as the first
	 * hop (a guard or a directory), as Tor does: the relays of a circuit
	 * extend to each other themselves.
	 *
	 * @since 3.4.0
	 */
	default java.net.InetSocketAddress getIPv6OrAddress() {
		return null;
	}
	int getDirectoryPort();
	TorPublicKey getIdentityKey();
	HexDigest getIdentityHash();
	boolean isDescriptorDownloadable();

	String getVersion();

	/**
	 * The subprotocol versions this router supports: the "pr" line of its
	 * consensus entry or, for a bridge, the "proto" line of its descriptor.
	 * ProtocolVersions.NONE if they are not known.
	 *
	 * @since 2.10.0
	 */
	default com.subgraph.orchid.data.ProtocolVersions getProtocols() {
		return com.subgraph.orchid.data.ProtocolVersions.NONE;
	}

	default boolean supportsProtocol(String protocol, int version) {
		return getProtocols().supports(protocol, version);
	}
	Descriptor getCurrentDescriptor();
	HexDigest getDescriptorDigest();
	HexDigest getMicrodescriptorDigest();

	TorPublicKey getOnionKey();
	byte[] getNTorOnionKey();
	/**
	 * Return the Ed25519 master identity key of this router, or null if it is not known.
	 */
	byte[] getEd25519Identity();
	
	boolean hasBandwidth();
	int getEstimatedBandwidth();
	int getMeasuredBandwidth();

	Set<String> getFamilyMembers();

	/**
	 * The family IDs of this router (Happy Families, proposal 321): the
	 * strings of the <code>family-ids</code> line of its microdescriptor,
	 * such as <code>ed25519:</code> followed by the family's public key.
	 * Routers that share a family ID are in the same family.
	 *
	 * @return The family IDs, or an empty set if none are known.
	 * @since 2.5.0
	 */
	default Set<String> getFamilyIds() {
		return java.util.Collections.emptySet();
	}

	int getAverageBandwidth();
	int getBurstBandwidth();
	int getObservedBandwidth();
	boolean isHibernating();
	boolean isRunning();
	boolean isValid();
	boolean isBadExit();

	/**
	 * Whether the authorities want the relay used as a middle relay only
	 * (the MiddleOnly flag).  The default implementation says no.
	 *
	 * @since 3.5.0
	 */
	default boolean isMiddleOnly() {
		return false;
	}

	boolean isPossibleGuard();
	boolean isExit();
	boolean isFast();
	boolean isStable();
	boolean isHSDirectory();
	/**
	 * Return true if this router serves directory documents to clients over
	 * BEGIN_DIR on its ORPort (the "V2Dir" flag).  Since Tor 0.4.6 relays
	 * publish a DirPort of 0, so the DirPort tells nothing about this.
	 */
	boolean isDirectoryCache();
	/**
	 * Return true if this router is a directory authority (the "Authority" flag).
	 */
	boolean isDirectoryAuthority();
	boolean exitPolicyAccepts(IPv4Address address, int port);
	boolean exitPolicyAccepts(int port);

	/**
	 * Whether the router exits to IPv6 destinations on this port (the "p6"
	 * line of its microdescriptor).  The default implementation returns
	 * false.
	 *
	 * @since 3.2.0
	 */
	default boolean exitPolicyAcceptsIPv6(int port) {
		return false;
	}
}
