package com.subgraph.orchid.transport;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Collections;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import com.subgraph.orchid.BridgeConnectionFailure;
import com.subgraph.orchid.sockets.sslengine.HostnameChecker;

/**
 * Connects to an ordinary HTTPS server, for WebTunnel and for Moat: the
 * name lookup, the TCP connection and TLS, all by one deadline
 * (System.currentTimeMillis()).  No message names the server.
 */
final class HttpsConnector {
    private final String who;
    private final X509TrustManager trustManager;
    private final HostResolver resolver;

    /* who: the start of every message; trustManager: the platform's authorities if null */
    HttpsConnector(String who, X509TrustManager trustManager, HostResolver resolver) {
        this.who = who;
        this.trustManager = trustManager;
        this.resolver = (resolver == null) ? HostResolver.SYSTEM : resolver;
    }

    Socket connectTcp(String host, int port, long deadline) throws IOException {
        final InetAddress[] addresses = HostLookups.resolve(who, resolver, host, deadline);
        IOException last = null;
        for(InetAddress a: addresses) {
            final int left = (int) Math.min(Integer.MAX_VALUE, deadline - System.currentTimeMillis());
            if(left <= 0) {
                last = new SocketTimeoutException();
                break;
            }
            final Socket s = new Socket();
            try {
                s.connect(new InetSocketAddress(a, port), left);
                return s;
            } catch(IOException e) {
                closeQuietly(s);
                last = e;
            }
        }
        if(last instanceof SocketTimeoutException) {
            throw new SocketTimeoutException(who +": timed out connecting to the server");
        }
        throw new TransportException(BridgeConnectionFailure.CONNECT, who +": could not connect to the server"
                + ((last != null && last.getMessage() != null) ? " ("+ last.getClass().getSimpleName() +")" : ""));
    }

    /*
     * TLS over a connected socket, and the check of the server's certificate
     * for serverName, or by pin alone if there is one.
     */
    SSLSocket startTls(Socket tcp, String serverName, int port, TrustManager pin, long deadline) throws IOException {
        final boolean pinned = pin != null;
        final SSLContext context = newContext(pin);
        final SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(tcp, serverName, port, true);
        tls.setUseClientMode(true);
        final SSLParameters parameters = tls.getSSLParameters();
        if(!isIpLiteral(serverName)) {
            parameters.setServerNames(Collections.<SNIServerName>singletonList(new SNIHostName(serverName)));
        }
        if(!pinned) {
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
        }
        tls.setSSLParameters(parameters);
        tls.setSoTimeout(remaining(deadline));
        tls.startHandshake();
        if(!pinned) {
            /* Again, for platforms that do not honour the endpoint identification (older Android) */
            HostnameChecker.verify(serverName, tls.getSession());
        }
        return tls;
    }

    private SSLContext newContext(TrustManager pinned) throws IOException {
        try {
            final TrustManager[] managers;
            if(pinned != null) {
                managers = new TrustManager[] { pinned };
            } else if(trustManager != null) {
                managers = new TrustManager[] { trustManager };
            } else {
                final TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init((KeyStore) null);
                managers = tmf.getTrustManagers();
            }
            /* A context of its own: nothing to resume from an earlier connection */
            final SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, managers, null);
            return context;
        } catch (GeneralSecurityException e) {
            throw new IOException(who +": no TLS context: "+ e.getMessage());
        }
    }

    private static boolean isIpLiteral(String host) {
        return host.indexOf(':') >= 0 || host.matches("[0-9.]+");
    }

    private int remaining(long deadline) throws IOException {
        final long left = deadline - System.currentTimeMillis();
        if(left <= 0) {
            throw new SocketTimeoutException(who +": timed out");
        }
        return (int) Math.min(Integer.MAX_VALUE, left);
    }

    static void closeQuietly(Socket s) {
        if(s != null) {
            try {
                s.close();
            } catch (IOException e) {
                // closing anyway
            }
        }
    }
}
