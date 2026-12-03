package com.subgraph.orchid.transport;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.IDN;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.Charset;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Collections;
import java.util.Locale;
import java.util.Map;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import com.subgraph.orchid.sockets.sslengine.HostnameChecker;

/**
 * The client side of WebTunnel, the pluggable transport that makes a
 * bridge connection look like a visit to a web site: TLS to an ordinary
 * HTTPS server, an HTTP/1.1 request to upgrade the connection, and then
 * the Tor link (with its own TLS) inside.
 * <p>
 * A WebTunnel bridge line looks like
 * <pre>
 * webtunnel [2001:db8::1]:443 FINGERPRINT url=https://example.com/secret-path ver=0.0.1
 * </pre>
 * The address is a placeholder.  The arguments read are:
 * <ul>
 * <li><code>url</code> (required): the HTTPS URL of the bridge.  Its host
 *     is connected to (looked up with the {@link HostResolver}, the
 *     system's unless the application gives another), sent as the
 *     TLS server name and as the HTTP Host, and checked against the
 *     server's certificate; its path is the path of the request.  Plain
 *     <code>http</code> URLs are refused: the secret path would be sent in
 *     the clear.</li>
 * <li><code>servername</code>: another TLS server name (and Host) than
 *     the URL's host, for a server reached under another name.</li>
 * <li><code>cert</code>: the base64 SHA-256 hash of the server's
 *     certificate chain, for a bridge whose certificate no authority
 *     signed.  As in the reference client, the chain is then checked
 *     against this hash only, not against authorities or the name.</li>
 * <li><code>addr</code>: another <code>host:port</code> to connect to than
 *     the URL's (as lyrebird, the client in Tor Browser, reads it).</li>
 * </ul>
 * <code>ver</code>, <code>utls</code> and other arguments are ignored.
 * The request and the check of the response are those of the reference
 * client (webtunnel 0.0.7, in Go), so that the server sees no difference;
 * unlike it, Orchid refuses <code>http</code> URLs.
 * <p>
 * Without <code>cert</code>, the outer TLS is checked as a browser would
 * check it: against the platform's certificate authorities (or the trust
 * manager given to the constructor), with the host name.  Each connection has its own TLS
 * context, so that no session is resumed: a ticket presented again would
 * tie a new connection, from another network, to the earlier one.  The
 * Tor link inside is checked against the bridge's fingerprint as usual.
 * <p>
 * What WebTunnel does not hide: the server's name, which the resolver is
 * asked for (in the clear, with the system's resolver) and which goes in
 * the clear in the TLS server name; and the TLS ClientHello, which is the platform's (Conscrypt's on
 * Android, as other apps; the JDK's on the desktop, which few browsers
 * send).
 *
 * @since 3.0.0
 */
public final class WebTunnelTransport implements Transport {
    /** The transport's name in bridge lines. */
    public final static String NAME = "webtunnel";

    /* The response headers of the upgrade may not be longer than this */
    final static int MAX_RESPONSE_HEADER = 16 * 1024;

    private final static Charset ASCII = Charset.forName("US-ASCII");

    private final X509TrustManager trustManager;
    private final HostResolver resolver;

    /** With the platform's certificate authorities. */
    public WebTunnelTransport() {
        this(null);
    }

    /**
     * With this trust manager for the outer TLS, or the platform's if
     * null: for example to add a root that an old Android release lacks.
     */
    public WebTunnelTransport(X509TrustManager trustManager) {
        this(trustManager, null);
    }

    /**
     * With this trust manager (or the platform's if null), and this
     * resolver for the server's name (or the system's if null): one that
     * uses DNS over HTTPS, say, where the network's DNS is censored.
     * Whichever it is, the lookup counts against the connection's timeout.
     *
     * @since 3.1.0
     */
    public WebTunnelTransport(X509TrustManager trustManager, HostResolver resolver) {
        this.trustManager = trustManager;
        this.resolver = (resolver == null) ? HostResolver.SYSTEM : resolver;
    }

    @Override
    public String getName() {
        return NAME;
    }

    /** A line without a usable url= (an empty one, say) is refused, as the reference client refuses it. */
    @Override
    public void checkArguments(Map<String, String> arguments) {
        try {
            Target.parse(arguments);
        } catch(IOException e) {
            throw new IllegalArgumentException(e.getMessage());
        }
    }

    @Override
    public Socket connect(InetSocketAddress bridge, Map<String, String> arguments, int timeoutMillis) throws IOException {
        final Target target = Target.parse(arguments);
        final long deadline = System.currentTimeMillis() + Math.max(timeoutMillis, 1);
        final Socket tcp = connectTcp(target, deadline);
        SSLSocket tls = null;
        try {
            tls = startTls(tcp, target, deadline);
            upgrade(tls, target, deadline);
            tls.setSoTimeout(0);
            return tls;
        } catch(IOException e) {
            closeQuietly(tls);
            closeQuietly(tcp);
            throw e;
        } catch(RuntimeException e) {
            closeQuietly(tls);
            closeQuietly(tcp);
            throw e;
        }
    }

    /* What a bridge line asks for; no part of it goes into error messages, since the URL is the bridge's secret */
    static final class Target {
        final String connectHost;
        final int connectPort;
        final String serverName;
        final String requestTarget;
        /* cert=: the hash the server's certificate chain must have, or null */
        final byte[] pinnedChainHash;

        Target(String connectHost, int connectPort, String serverName, String requestTarget, byte[] pinnedChainHash) {
            this.connectHost = connectHost;
            this.connectPort = connectPort;
            this.serverName = serverName;
            this.requestTarget = requestTarget;
            this.pinnedChainHash = pinnedChainHash;
        }

        static Target parse(Map<String, String> arguments) throws IOException {
            final Map<String, String> args = (arguments == null) ? Collections.<String, String>emptyMap() : arguments;
            final String url = args.get("url");
            if(url == null || url.isEmpty()) {
                throw new IOException("WebTunnel bridge line without url=");
            }
            final URI uri;
            try {
                uri = new URI(url);
            } catch (URISyntaxException e) {
                throw new IOException("WebTunnel bridge line with a malformed url=");
            }
            if(uri.getScheme() == null || !uri.getScheme().equalsIgnoreCase("https")) {
                throw new IOException("WebTunnel bridge line whose url= is not https: refused");
            }
            final String host = uri.getHost();
            if(host == null || host.isEmpty()) {
                throw new IOException("WebTunnel bridge line whose url= has no host");
            }
            final String urlHost = stripBrackets(host);
            final int urlPort = (uri.getPort() > 0) ? uri.getPort() : 443;

            String serverName = args.get("servername");
            if(serverName == null || serverName.isEmpty()) {
                serverName = urlHost;
            }
            serverName = asciiName(serverName);

            String connectHost = urlHost;
            int connectPort = urlPort;
            final String addr = args.get("addr");
            if(addr != null && !addr.isEmpty()) {
                final int colon = addr.lastIndexOf(':');
                if(colon <= 0 || addr.endsWith(":") || (addr.indexOf(':') != colon && !addr.startsWith("["))) {
                    throw new IOException("WebTunnel bridge line with a malformed addr=");
                }
                connectHost = stripBrackets(addr.substring(0, colon));
                try {
                    connectPort = Integer.parseInt(addr.substring(colon + 1));
                } catch (NumberFormatException e) {
                    throw new IOException("WebTunnel bridge line with a malformed addr=");
                }
                if(connectPort < 1 || connectPort > 65535) {
                    throw new IOException("WebTunnel bridge line with a malformed addr=");
                }
            }

            /* As the reference client: "/" and the escaped path without its first "/" (no query) */
            String path = uri.getRawPath();
            if(path == null) {
                path = "";
            }
            if(path.startsWith("/")) {
                path = path.substring(1);
            }
            final String requestTarget = "/" + path;
            for(int i = 0; i < requestTarget.length(); i++) {
                final char c = requestTarget.charAt(i);
                if(c <= ' ' || c >= 0x7F) {
                    throw new IOException("WebTunnel bridge line with a malformed url=");
                }
            }
            byte[] pinned = null;
            final String cert = args.get("cert");
            if(cert != null && !cert.isEmpty()) {
                try {
                    pinned = com.subgraph.orchid.encoders.Base64.decode(cert);
                } catch(RuntimeException e) {
                    throw new IOException("WebTunnel bridge line with a malformed cert=");
                }
                if(pinned.length != 32) {
                    throw new IOException("WebTunnel bridge line with a malformed cert=");
                }
            }
            return new Target(connectHost, connectPort, serverName, requestTarget, pinned);
        }

        private static String stripBrackets(String host) {
            return (host.startsWith("[") && host.endsWith("]")) ? host.substring(1, host.length() - 1) : host;
        }

        private static String asciiName(String name) throws IOException {
            try {
                /* The case is kept: the reference client sends the name as the URL gives it */
                final String ascii = IDN.toASCII(name);
                for(int i = 0; i < ascii.length(); i++) {
                    final char c = Character.toLowerCase(ascii.charAt(i));
                    if(!(c == '.' || c == '-' || c == ':' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) {
                        throw new IOException("WebTunnel bridge line with a malformed server name");
                    }
                }
                return ascii;
            } catch (IllegalArgumentException e) {
                throw new IOException("WebTunnel bridge line with a malformed server name");
            }
        }
    }

    private Socket connectTcp(Target target, long deadline) throws IOException {
        final InetAddress[] addresses = resolve(resolver, target.connectHost, deadline);
        IOException last = null;
        for(InetAddress a: addresses) {
            final int left = (int) Math.min(Integer.MAX_VALUE, deadline - System.currentTimeMillis());
            if(left <= 0) {
                break;
            }
            final Socket s = new Socket();
            try {
                s.connect(new InetSocketAddress(a, target.connectPort), left);
                return s;
            } catch(IOException e) {
                closeQuietly(s);
                last = e;
            }
        }
        throw new IOException("WebTunnel: could not connect to the server"
                + ((last != null && last.getMessage() != null) ? " ("+ last.getClass().getSimpleName() +")" : ""));
    }

    /*
     * The lookup runs in a thread of its own, so that it cannot take longer
     * than the connection may: the system's resolver may wait for its own
     * timeouts, many seconds on a network that drops DNS queries.  A lookup
     * that runs out of time is left to finish on its own.  No name in the
     * messages: it is the bridge's.
     */
    static InetAddress[] resolve(final HostResolver resolver, final String host, long deadline) throws IOException {
        final java.util.concurrent.FutureTask<InetAddress[]> lookup = new java.util.concurrent.FutureTask<InetAddress[]>(
                new java.util.concurrent.Callable<InetAddress[]>() {
                    public InetAddress[] call() throws IOException {
                        return resolver.resolve(host);
                    }
                });
        final Thread t = new Thread(lookup, "WebTunnel name lookup");
        t.setDaemon(true);
        t.start();
        try {
            final InetAddress[] addresses = lookup.get(remaining(deadline), java.util.concurrent.TimeUnit.MILLISECONDS);
            if(addresses == null || addresses.length == 0) {
                throw new IOException("WebTunnel: the server's name has no address");
            }
            return addresses;
        } catch(java.util.concurrent.TimeoutException e) {
            lookup.cancel(true);
            throw new java.net.SocketTimeoutException("WebTunnel: the server's name could not be looked up in time");
        } catch(java.util.concurrent.ExecutionException e) {
            throw new IOException("WebTunnel: the server's name could not be looked up ("
                    + e.getCause().getClass().getSimpleName() +")");
        } catch(InterruptedException e) {
            lookup.cancel(true);
            Thread.currentThread().interrupt();
            throw new java.io.InterruptedIOException("WebTunnel: interrupted while looking up the server's name");
        }
    }

    private SSLSocket startTls(Socket tcp, Target target, long deadline) throws IOException {
        final boolean pinned = target.pinnedChainHash != null;
        final SSLContext context = newContext(pinned ? new PinnedChainTrustManager(target.pinnedChainHash) : null);
        final SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(tcp, target.serverName, target.connectPort, true);
        tls.setUseClientMode(true);
        final SSLParameters parameters = tls.getSSLParameters();
        if(!isIpLiteral(target.serverName)) {
            parameters.setServerNames(Collections.<SNIServerName>singletonList(new SNIHostName(target.serverName)));
        }
        if(!pinned) {
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
        }
        tls.setSSLParameters(parameters);
        tls.setSoTimeout(remaining(deadline));
        tls.startHandshake();
        if(!pinned) {
            /* Again, for platforms that do not honour the endpoint identification (older Android) */
            HostnameChecker.verify(target.serverName, tls.getSession());
        }
        return tls;
    }

    /*
     * cert=: the chain the server sends must hash to the pinned value, as
     * the reference client computes it (the SHA-256 of each certificate,
     * chained: h = SHA-256(h || SHA-256(next))).  Authorities and names are
     * not checked then, as in the reference client: the pin is the check.
     * An X509ExtendedTrustManager, so that the platform adds no checks of
     * its own around it.
     */
    static final class PinnedChainTrustManager extends javax.net.ssl.X509ExtendedTrustManager {
        private final byte[] pinned;

        PinnedChainTrustManager(byte[] pinned) {
            this.pinned = pinned.clone();
        }

        static byte[] chainHash(java.security.cert.X509Certificate[] chain) throws java.security.cert.CertificateException {
            try {
                byte[] hash = null;
                for(java.security.cert.X509Certificate c: chain) {
                    final byte[] h = java.security.MessageDigest.getInstance("SHA-256").digest(c.getEncoded());
                    if(hash == null) {
                        hash = h;
                    } else {
                        final java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
                        md.update(hash);
                        md.update(h);
                        hash = md.digest();
                    }
                }
                return hash;
            } catch(java.security.NoSuchAlgorithmException e) {
                throw new java.security.cert.CertificateException(e);
            }
        }

        private void check(java.security.cert.X509Certificate[] chain) throws java.security.cert.CertificateException {
            if(chain == null || chain.length == 0) {
                throw new java.security.cert.CertificateException("WebTunnel: no certificate from the server");
            }
            if(!java.security.MessageDigest.isEqual(pinned, chainHash(chain))) {
                throw new java.security.cert.CertificateException("WebTunnel: the server's certificates are not the pinned ones");
            }
        }

        public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType) throws java.security.cert.CertificateException {
            check(chain);
        }

        public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType, Socket socket) throws java.security.cert.CertificateException {
            check(chain);
        }

        public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType, javax.net.ssl.SSLEngine engine) throws java.security.cert.CertificateException {
            check(chain);
        }

        public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType) throws java.security.cert.CertificateException {
            throw new java.security.cert.CertificateException("not a server");
        }

        public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType, Socket socket) throws java.security.cert.CertificateException {
            throw new java.security.cert.CertificateException("not a server");
        }

        public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType, javax.net.ssl.SSLEngine engine) throws java.security.cert.CertificateException {
            throw new java.security.cert.CertificateException("not a server");
        }

        public java.security.cert.X509Certificate[] getAcceptedIssuers() {
            return new java.security.cert.X509Certificate[0];
        }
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
            throw new IOException("WebTunnel: no TLS context: "+ e.getMessage());
        }
    }

    /*
     * The request of the reference client (Go's net/http), byte for byte:
     * the server, and whatever fronts it, sees the same as from Tor
     * Browser.  The response is read one byte at a time, so that nothing
     * after it, the first bytes of the Tor link, is taken.
     */
    static void upgrade(Socket s, Target target, long deadline) throws IOException {
        s.setSoTimeout(remaining(deadline));
        final OutputStream out = s.getOutputStream();
        out.write(upgradeRequest(target).getBytes(ASCII));
        out.flush();
        final String response = readResponseHeader(s.getInputStream());
        checkUpgradeResponse(response);
    }

    static String upgradeRequest(Target target) {
        return "GET "+ target.requestTarget +" HTTP/1.1\r\n"
                + "Host: "+ target.serverName +"\r\n"
                + "User-Agent: Go-http-client/1.1\r\n"
                + "Connection: upgrade\r\n"
                + "Upgrade: websocket\r\n"
                + "\r\n";
    }

    static String readResponseHeader(InputStream in) throws IOException {
        final ByteArrayOutputStream header = new ByteArrayOutputStream();
        int state = 0;	// how much of "\r\n\r\n" was seen
        while(state < 4) {
            final int b = in.read();
            if(b < 0) {
                throw new IOException("WebTunnel: the server closed the connection during the upgrade");
            }
            if(header.size() >= MAX_RESPONSE_HEADER) {
                throw new IOException("WebTunnel: the server's response is too long");
            }
            header.write(b);
            if(b == ((state % 2 == 0) ? '\r' : '\n')) {
                state++;
            } else {
                state = (b == '\r') ? 1 : 0;
            }
        }
        return new String(header.toByteArray(), ASCII);
    }

    /*
     * As the reference client: the status exactly "101 Switching
     * Protocols", and the first Upgrade and Connection headers "websocket"
     * and "upgrade" in any case.
     */
    static void checkUpgradeResponse(String response) throws IOException {
        final String[] lines = response.split("\r\n");
        final String[] status = lines[0].split(" ", 2);
        if(status.length < 2 || !status[0].startsWith("HTTP/1.")) {
            throw new IOException("WebTunnel: the server did not answer in HTTP");
        }
        final String code = status[1].replaceFirst("^ +", "");
        if(!code.startsWith("101")) {
            throw new IOException("WebTunnel: the server did not upgrade the connection (HTTP "+ safeStatus(code.split(" ")[0]) +")");
        }
        if(!code.equals("101 Switching Protocols")) {
            throw new IOException("WebTunnel: the server's upgrade response is not a WebTunnel one");
        }
        String upgrade = null;
        String connection = null;
        for(int i = 1; i < lines.length; i++) {
            final int colon = lines[i].indexOf(':');
            if(colon <= 0) {
                continue;
            }
            final String name = lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT);
            final String value = lines[i].substring(colon + 1).trim();
            if(name.equals("upgrade") && upgrade == null) {
                upgrade = value;
            } else if(name.equals("connection") && connection == null) {
                connection = value;
            }
        }
        if(!"websocket".equalsIgnoreCase(upgrade) || !"upgrade".equalsIgnoreCase(connection)) {
            throw new IOException("WebTunnel: the server's upgrade response is not a WebTunnel one");
        }
    }

    private static String safeStatus(String code) {
        return code.matches("[0-9]{3}") ? code : "?";
    }

    private static boolean isIpLiteral(String host) {
        return host.indexOf(':') >= 0 || host.matches("[0-9.]+");
    }

    private static int remaining(long deadline) throws IOException {
        final long left = deadline - System.currentTimeMillis();
        if(left <= 0) {
            throw new java.net.SocketTimeoutException("WebTunnel: timed out");
        }
        return (int) Math.min(Integer.MAX_VALUE, left);
    }

    private static void closeQuietly(Socket s) {
        if(s != null) {
            try {
                s.close();
            } catch (IOException e) {
                // closing anyway
            }
        }
    }
}
