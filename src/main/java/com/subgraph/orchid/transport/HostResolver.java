package com.subgraph.orchid.transport;

import java.io.IOException;
import java.net.InetAddress;

/**
 * How a pluggable transport looks up the name of the server it connects
 * to, before Tor is running.  WebTunnel asks it for the host of the bridge
 * line's <code>url=</code> (or <code>addr=</code>).
 * <p>
 * The default is the system's resolver ({@link #SYSTEM}), whose queries
 * usually go to the network's DNS server in the clear: a censor sees the
 * name (it is in the TLS server name as well) and can block the lookup,
 * which is cheaper than blocking the connection.  An application can give
 * its own resolver instead, one that uses DNS over HTTPS or TLS, say.
 * <p>
 * Implementations must be safe to call from several threads.  They should
 * not put the name into log messages or exceptions: a bridge's address is
 * meant to stay unpublished.
 *
 * @since 3.1.0
 */
public interface HostResolver {
	/**
	 * The addresses of <code>host</code>, in the order to try them.
	 *
	 * @throws IOException if the name cannot be resolved.
	 */
	InetAddress[] resolve(String host) throws IOException;

	/** The system's resolver: {@link InetAddress#getAllByName(String)}. */
	HostResolver SYSTEM = new HostResolver() {
		public InetAddress[] resolve(String host) throws IOException {
			return InetAddress.getAllByName(host);
		}
	};
}
