package com.subgraph.orchid.connections;

import java.net.InetAddress;
import java.net.InetSocketAddress;

import com.subgraph.orchid.BridgeRouter;
import com.subgraph.orchid.Router;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.TorConfig.AutoBoolValue;

/**
 * Which address to connect to for the first hop of a circuit, as Tor does
 * (policies.c, reachable_addr_choose_from_node): ClientUseIPv4,
 * ClientUseIPv6 and ClientPreferIPv6ORPort.
 *
 * <ul>
 * <li>A bridge is reached at the address of its line, IPv4 or IPv6.</li>
 * <li>IPv6 is used if ClientUseIPv6 is on, ClientUseIPv4 is off, or
 * ClientPreferIPv6ORPort is 1 (Tor's reachable_addr_use_ipv6).</li>
 * <li>IPv6 is preferred if ClientUseIPv4 is off, or ClientPreferIPv6ORPort
 * is 1; otherwise IPv4.  The preferred family is chosen when the relay has
 * an address in it; else the other one, if it may be used.</li>
 * </ul>
 *
 * Only the first hop is chosen here.  The relays of a circuit extend to
 * each other, and a client sends no IPv6 link specifier in EXTEND2, as Tor
 * does not (it would tell the client's version apart).
 */
public final class OrAddressChooser {
	private OrAddressChooser() {}

	static boolean usesIPv6(TorConfig config) {
		return config.getClientUseIPv6() || !config.getClientUseIPv4()
				|| config.getClientPreferIPv6ORPort() == AutoBoolValue.TRUE;
	}

	static boolean prefersIPv6(TorConfig config) {
		return usesIPv6(config)
				&& (!config.getClientUseIPv4() || config.getClientPreferIPv6ORPort() == AutoBoolValue.TRUE);
	}

	/**
	 * The address and ORPort to connect to, or null when the configuration
	 * allows none of the relay's addresses.
	 */
	public static InetSocketAddress choose(Router router, TorConfig config) {
		if(router instanceof BridgeRouter) {
			final InetAddress line = ((BridgeRouter) router).getTransportAddress();
			if(line == null) {
				return (router.getAddress() == null) ? null
						: new InetSocketAddress(router.getAddress().toInetAddress(), router.getOnionPort());
			}
			return new InetSocketAddress(line, router.getOnionPort());
		}
		final InetSocketAddress v4 = (router.getAddress() == null) ? null
				: new InetSocketAddress(router.getAddress().toInetAddress(), router.getOnionPort());
		final InetSocketAddress v6 = usesIPv6(config) ? router.getIPv6OrAddress() : null;
		final boolean v4Allowed = config.getClientUseIPv4() && v4 != null;
		if(prefersIPv6(config) && v6 != null) {
			return v6;
		}
		if(v4Allowed) {
			return v4;
		}
		return v6;
	}

	/** Whether the first hop can be this relay under the configuration. */
	public static boolean isReachable(Router router, TorConfig config) {
		return choose(router, config) != null;
	}
}
