package com.subgraph.orchid.circuits.guards;

import java.util.Map;
import java.util.Collections;
import java.util.Set;

import com.subgraph.orchid.BridgeRouter;
import com.subgraph.orchid.Descriptor;
import com.subgraph.orchid.RouterDescriptor;
import com.subgraph.orchid.crypto.TorPublicKey;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.data.IPv4Address;
import com.subgraph.orchid.data.ProtocolVersions;
import com.subgraph.orchid.geoip.CountryCodeService;
import com.subgraph.orchid.logging.SafeLogging;

public class BridgeRouterImpl implements BridgeRouter {
	private final IPv4Address address;
	private final int port;
	
	private HexDigest identity;
	private Descriptor descriptor;
	
	private volatile String cachedCountryCode;
	/* The geoip database of the client, or null for the shared one */
	private volatile CountryCodeService countryCodeService;
	
	private final String transport;
	private final Map<String, String> transportArguments;

	private final java.net.InetAddress transportAddress;

	BridgeRouterImpl(IPv4Address address, int port) {
		this(address, port, null, Collections.<String, String>emptyMap(), null);
	}

	BridgeRouterImpl(IPv4Address address, int port, String transport, Map<String, String> transportArguments) {
		this(address, port, transport, transportArguments, null);
	}

	BridgeRouterImpl(IPv4Address address, int port, String transport, Map<String, String> transportArguments, java.net.InetAddress transportAddress) {
		this.transportAddress = transportAddress;
		this.address = address;
		this.port = port;
		this.transport = transport;
		this.transportArguments = transportArguments;
	}

	@Override
	public String getTransportName() {
		return transport;
	}

	@Override
	public Map<String, String> getTransportArguments() {
		return transportArguments;
	}

	/*
	 * A bridge reached directly at an IPv6 address has that IPv6 ORPort, so
	 * that no relay of its /32 joins it in a circuit (audit F6).  A
	 * transport's line address is a placeholder, so it is not given.
	 */
	@Override
	public java.net.InetSocketAddress getIPv6OrAddress() {
		if(transport == null && transportAddress instanceof java.net.Inet6Address) {
			return new java.net.InetSocketAddress(transportAddress, port);
		}
		return null;
	}

	@Override
	public java.net.InetAddress getTransportAddress() {
		return (transportAddress != null) ? transportAddress : address.toInetAddress();
	}
	
	public IPv4Address getAddress() {
		return address;
	}

	public HexDigest getIdentity() {
		return identity;
	}
	
	public void setIdentity(HexDigest identity) {
		this.identity = identity;
	}

	public void setDescriptor(RouterDescriptor descriptor) {
		this.descriptor = descriptor;
	}

	/*
	 * Two bridges are the same when their lines are: the address and port,
	 * and for a pluggable transport its name, arguments and real address
	 * too.  The address of a transport's line is often a placeholder
	 * (WebTunnel's IPv6 ones are mapped into 0.0.0.0/8), so two different
	 * WebTunnel bridges can share it; compared by address alone, the second
	 * was silently dropped.  The identity is left out: it may be learned
	 * only on the first connection.
	 */
	@Override
	public int hashCode() {
		return java.util.Objects.hash(address, port, transport, transportArguments, transportAddress);
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj) {
			return true;
		}
		if (obj == null || getClass() != obj.getClass()) {
			return false;
		}
		final BridgeRouterImpl other = (BridgeRouterImpl) obj;
		return port == other.port
				&& java.util.Objects.equals(address, other.address)
				&& java.util.Objects.equals(transport, other.transport)
				&& java.util.Objects.equals(transportArguments, other.transportArguments)
				&& java.util.Objects.equals(transportAddress, other.transportAddress);
	}

	/*
	 * The bridge line's address: shown to the user (who entered it), but
	 * not written to logs while SafeLogging is on (see toString()).
	 */
	public String getNickname() {
		if(transportAddress instanceof java.net.Inet6Address) {
			// The line's IPv6 address, not the made-up IPv4 one used as a key
			return "[Bridge ["+ transportAddress.getHostAddress() +"]:"+ port + "]";
		}
		return "[Bridge "+ address + ":"+ port + "]";
	}

	public String getCountryCode() {
		String cc = cachedCountryCode;
		if(cc == null) {
			final CountryCodeService geoip = countryCodeService;
			cc = ((geoip == null) ? CountryCodeService.getInstance() : geoip).getCountryCodeForAddress(getAddress());
			cachedCountryCode = cc;
		}
		return cc;
	}

	void setCountryCodeService(CountryCodeService service) {
		countryCodeService = service;
	}

	public int getOnionPort() {
		return port;
	}

	public int getDirectoryPort() {
		return 0;
	}

	public TorPublicKey getIdentityKey() {
		return null;
	}

	public HexDigest getIdentityHash() {
		return identity;
	}

	public boolean isDescriptorDownloadable() {
		return false;
	}

	public ProtocolVersions getProtocols() {
		if(descriptor instanceof RouterDescriptor) {
			return ((RouterDescriptor) descriptor).getProtocols();
		}
		return ProtocolVersions.NONE;
	}

	public String getVersion() {
		return "";
	}

	public Descriptor getCurrentDescriptor() {
		return descriptor;
	}

	public HexDigest getDescriptorDigest() {
		return null;
	}

	public HexDigest getMicrodescriptorDigest() {
		return null;
	}

	public TorPublicKey getOnionKey() {
		if(descriptor != null) {
			return descriptor.getOnionKey();
		} else {
			return null;
		}
	}

	public byte[] getNTorOnionKey() {
		if(descriptor != null) {
			return descriptor.getNTorOnionKey();
		} else {
			return null;
		}
	}

	public byte[] getEd25519Identity() {
		if(descriptor != null) {
			return descriptor.getEd25519Identity();
		} else {
			return null;
		}
	}

	public boolean hasBandwidth() {
		return false;
	}

	public int getEstimatedBandwidth() {
		return 0;
	}

	public int getMeasuredBandwidth() {
		return 0;
	}

	public Set<String> getFamilyMembers() {
		if(descriptor != null) {
			return descriptor.getFamilyMembers();
		} else {
			return Collections.emptySet();
		}
	}

	@Override
	public Set<String> getFamilyIds() {
		if(descriptor != null) {
			return descriptor.getFamilyIds();
		} else {
			return Collections.emptySet();
		}
	}

	public int getAverageBandwidth() {
		return 0;
	}

	public int getBurstBandwidth() {
		return 0;
	}

	public int getObservedBandwidth() {
		return 0;
	}

	public boolean isHibernating() {
		if(descriptor instanceof RouterDescriptor) {
			return ((RouterDescriptor)descriptor).isHibernating();
		} else {
			return false;
		}
	}

	public boolean isRunning() {
		return true;
	}

	public boolean isValid() {
		return true;
	}

	public boolean isBadExit() {
		return false;
	}

	public boolean isPossibleGuard() {
		return true;
	}

	public boolean isExit() {
		return false;
	}

	public boolean isFast() {
		return true;
	}

	public boolean isStable() {
		return true;
	}

	public boolean isHSDirectory() {
		return false;
	}

	public boolean isDirectoryCache() {
		// A bridge serves directory documents to the clients that use it.
		return true;
	}

	public boolean isDirectoryAuthority() {
		return false;
	}

	public boolean exitPolicyAccepts(IPv4Address address, int port) {
		return false;
	}

	public boolean exitPolicyAccepts(int port) {
		return false;
	}

	public String toString() {
		return SafeLogging.isEnabled() ? "[Bridge]" : getNickname();
	}
}
