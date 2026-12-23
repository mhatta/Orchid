package com.subgraph.orchid;

import java.util.Collections;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.data.IPv4Address;

/**
 * A relay as shown to applications: in the path of a circuit
 * ({@link CircuitInfo#getPath()}) or as an entry guard ({@link GuardInfo}).
 * A snapshot: it does not change when the relay does.
 *
 * <p>The relays a client uses, and above all its entry guards, which it
 * keeps for months, are close to an identifier of the client: whoever
 * learns them can recognize it on another network.  Show them to the user,
 * but do not log them, send them anywhere (crash reports, analytics), put
 * them on the lock screen, or make them available to other apps through
 * an exported component.  {@link #toString()} leaves them out.  The same
 * holds for the address and, with fewer users, the version and the
 * bandwidth (since 3.2.0), which also tell relays apart.
 *
 * @since 2.8.0
 */
public final class RelayInfo {
	/** The flags of {@link #getFlags()}, as the consensus names them. @since 3.2.0 */
	public static final String FLAG_AUTHORITY = "Authority";
	/** @since 3.2.0 */
	public static final String FLAG_BAD_EXIT = "BadExit";
	/** @since 3.2.0 */
	public static final String FLAG_EXIT = "Exit";
	/** @since 3.2.0 */
	public static final String FLAG_FAST = "Fast";
	/** @since 3.2.0 */
	public static final String FLAG_GUARD = "Guard";
	/** @since 3.2.0 */
	public static final String FLAG_HSDIR = "HSDir";
	/** @since 3.2.0 */
	public static final String FLAG_RUNNING = "Running";
	/** @since 3.2.0 */
	public static final String FLAG_STABLE = "Stable";
	/** @since 3.2.0 */
	public static final String FLAG_V2DIR = "V2Dir";
	/** @since 3.2.0 */
	public static final String FLAG_VALID = "Valid";

	private final String fingerprint;
	private final String nickname;
	private final String countryCode;
	private final String address;
	private final int orPort;
	private final String ipv6OrAddress;
	private final String version;
	private final int bandwidth;
	private final Set<String> flags;

	/**
	 * For Orchid's own use; applications get these from {@link TorClient}.
	 * Only the identity: the other properties are not known.
	 */
	public RelayInfo(String fingerprint, String nickname, String countryCode) {
		this(fingerprint, nickname, countryCode, null, 0, null, -1, Collections.<String>emptySet(), null);
	}

	private RelayInfo(String fingerprint, String nickname, String countryCode, String address, int orPort,
			String version, int bandwidth, Set<String> flags, String ipv6OrAddress) {
		this.ipv6OrAddress = ipv6OrAddress;
		this.fingerprint = fingerprint;
		this.nickname = nickname;
		// "??" is how the GeoIP service says it does not know.
		this.countryCode = (countryCode == null || countryCode.equals("??")) ? null : countryCode;
		this.address = address;
		this.orPort = orPort;
		this.version = (version == null || version.isEmpty()) ? null : version;
		this.bandwidth = bandwidth;
		this.flags = flags;
	}

	/**
	 * For Orchid's own use: a snapshot of a router.
	 *
	 * @since 3.2.0
	 */
	public static RelayInfo of(Router r) {
		final HexDigest id = r.getIdentityHash();
		final IPv4Address a = r.getAddress();
		final Set<String> flags = new TreeSet<String>();
		addFlag(flags, FLAG_AUTHORITY, r.isDirectoryAuthority());
		addFlag(flags, FLAG_BAD_EXIT, r.isBadExit());
		addFlag(flags, FLAG_EXIT, r.isExit());
		addFlag(flags, FLAG_FAST, r.isFast());
		addFlag(flags, FLAG_GUARD, r.isPossibleGuard());
		addFlag(flags, FLAG_HSDIR, r.isHSDirectory());
		addFlag(flags, FLAG_RUNNING, r.isRunning());
		addFlag(flags, FLAG_STABLE, r.isStable());
		addFlag(flags, FLAG_V2DIR, r.isDirectoryCache());
		addFlag(flags, FLAG_VALID, r.isValid());
		return new RelayInfo(id == null ? null : id.toString().toUpperCase(Locale.ROOT), r.getNickname(), r.getCountryCode(),
				a == null ? null : a.toString(), r.getOnionPort(), r.getVersion(),
				r.hasBandwidth() ? r.getEstimatedBandwidth() : -1, Collections.unmodifiableSet(flags),
				r.getIPv6OrAddress() == null ? null : com.subgraph.orchid.data.OrPortAddresses.format(r.getIPv6OrAddress()));
	}

	private static void addFlag(Set<String> flags, String flag, boolean has) {
		if(has) {
			flags.add(flag);
		}
	}

	/** The relay's RSA identity fingerprint, 40 upper-case hex digits. */
	public String getFingerprint() {
		return fingerprint;
	}

	/** The relay's nickname, or null if it is not known. */
	public String getNickname() {
		return nickname;
	}

	/**
	 * The two-letter country code of the relay's address in upper case
	 * ("DE"), or null if it is not known (the address is not in the GeoIP
	 * database, or the relay is not in the current consensus).
	 */
	public String getCountryCode() {
		return countryCode;
	}

	/**
	 * The relay's IPv4 address ("192.0.2.1"), or null if it is not known.
	 * For a bridge, the address of its bridge line.
	 *
	 * @since 3.2.0
	 */
	public String getAddress() {
		return address;
	}

	/**
	 * The relay's OR port, or 0 if it is not known.
	 *
	 * @since 3.2.0
	 */
	public int getOrPort() {
		return orPort;
	}

	/**
	 * The relay's IPv6 ORPort as the directory writes it
	 * ("[2001:db8::1]:443"), or null if it has none or it is not known.
	 * For a bridge reached at an IPv6 address without a transport, the
	 * address of its bridge line.
	 *
	 * @since 3.5.0
	 */
	public String getIPv6OrAddress() {
		return ipv6OrAddress;
	}

	/**
	 * The relay's software version from the consensus ("Tor 0.4.8.13"), or
	 * null if it is not known (bridges, or a relay that is not in the
	 * consensus).
	 *
	 * @since 3.2.0
	 */
	public String getVersion() {
		return version;
	}

	/**
	 * The relay's bandwidth as the consensus weights it (the "Bandwidth=" of
	 * its "w" line, in kilobytes per second; measured by the bandwidth
	 * authorities when there are enough of them, else the relay's own
	 * estimate), or -1 if it is not known.  This is what path selection
	 * goes by.
	 *
	 * @since 3.2.0
	 */
	public int getBandwidth() {
		return bandwidth;
	}

	/**
	 * The relay's flags in the consensus, by the names of the consensus
	 * ({@link #FLAG_GUARD}, {@link #FLAG_EXIT}, ...), sorted; empty if they
	 * are not known.
	 *
	 * @since 3.2.0
	 */
	public Set<String> getFlags() {
		return flags;
	}

	/**
	 * Whether the relay has a flag of {@link #getFlags()}.
	 *
	 * @since 3.2.0
	 */
	public boolean hasFlag(String flag) {
		return flags.contains(flag);
	}

	/**
	 * Only the country code: neither the fingerprint, the nickname nor the
	 * address, so that logging the object does not record which relays
	 * were used.
	 */
	@Override
	public String toString() {
		return "relay {"+ (countryCode == null ? "??" : countryCode) +"}";
	}
}
