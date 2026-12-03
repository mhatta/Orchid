package com.subgraph.orchid.transport;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.Map;

/**
 * A pluggable transport on the client side: how to reach a bridge whose
 * bridge line names a transport ("webtunnel 192.0.2.1:443 FINGERPRINT
 * url=https://example.com/path ...").  Orchid opens the connection with
 * {@link #connect}, then runs the Tor link protocol (TLS, VERSIONS,
 * CERTS ...) over the socket it returns, exactly as over a TCP
 * connection to a bridge without a transport.
 *
 * Register an implementation with
 * {@link com.subgraph.orchid.TorConfig#registerTransport(Transport)}
 * before the client starts.  A bridge whose transport is not registered
 * cannot be reached, and Orchid says so in the log.
 *
 * Orchid has WebTunnel built in since 3.0.0 ({@link WebTunnelTransport});
 * obfs4 and the like can plug in here, in Orchid or outside it.
 *
 * @since 2.11.0
 */
public interface Transport {
    /**
     * The name of the transport in bridge lines, such as "webtunnel".
     * Compared without regard to case.
     */
    String getName();

    /**
     * Open a connection to a bridge.
     *
     * @param bridge The address and port of the bridge line.
     * @param arguments The key=value arguments of the bridge line, such
     *        as url=..., in the order of the line; never null.
     * @param timeoutMillis How long connecting may take, in milliseconds.
     * @return A connected socket.  Orchid sets its read timeout, wraps it
     *         in TLS and closes it when the connection ends.
     * @throws IOException If the bridge cannot be reached; the bridge is
     *         then treated as down.
     */
    /**
     * Check the arguments of a bridge line for this transport when the
     * line is loaded, so that a line that cannot work is reported and left
     * out at once, rather than at every connection.  The message must not
     * repeat the arguments: they may be the bridge's secret.  The default
     * implementation accepts everything.
     *
     * @throws IllegalArgumentException If the bridge cannot be reached with these arguments.
     * @since 3.0.0
     */
    default void checkArguments(Map<String, String> arguments) {
    }

    Socket connect(InetSocketAddress bridge, Map<String, String> arguments, int timeoutMillis) throws IOException;
}
