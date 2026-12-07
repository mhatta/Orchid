package com.subgraph.orchid.socks;

import java.io.IOException;
import java.net.Socket;
import java.security.MessageDigest;
import java.util.Locale;

import com.subgraph.orchid.ProxyStatistics;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.data.IPv4Address;
import com.subgraph.orchid.logging.Logger;

public abstract class SocksRequest {
    private static final Logger logger = Logger.getInstance(SocksRequest.class);

    /*
     * Upper bound on the NUL terminated strings of a SOCKS 4/4a request
     * (user id, hostname), so that a client cannot make Orchid buffer an
     * endless string.  A hostname is at most 255 bytes.
     */
    static final int MAX_STRING_LENGTH = 255;
	
    private final TorConfig config;
    private final Socket socket;

    private byte[] addressData;
    private IPv4Address address;
    private String hostname;
    private int port;

    /* The request gave an address, not a host name: see isAddressOnly(). */
    private boolean addressOnly;
    /* See getProfile(). */
    private String profile = ProxyStatistics.NO_PROFILE;

    /* See getIsolationKey(). */
    private String isolationKey;

    protected SocksRequest(TorConfig config, Socket socket) {
        this.config = config;
        this.socket = socket;
    }

    abstract public void readRequest() throws SocksRequestException;
    abstract public int getCommandCode();
    abstract public boolean isConnectRequest();
    abstract void sendError(boolean isUnsupportedCommand) throws SocksRequestException;
    abstract void sendSuccess() throws SocksRequestException;
    abstract void sendConnectionRefused() throws SocksRequestException;

    /* Tor's RESOLVE extension (command 0xF0), since 3.2.0 */
    abstract boolean isResolveRequest();

    /* Answer RESOLVE with this address (4 or 16 bytes); false if the version cannot carry it */
    abstract boolean sendResolved(byte[] address) throws SocksRequestException;

    /* Answer RESOLVE: the name does not exist */
    void sendNotFound() throws SocksRequestException {
        sendError(false);
    }

    /**
     * The stream isolation key of this request: streams with different
     * keys never share a circuit (Tor's IsolateSOCKSAuth, on by default).
     * It is made from the SOCKS 5 user name and password, or the SOCKS 4
     * user id, and is null when the client sent none.
     */
    public String getIsolationKey() {
        return isolationKey;
    }

    /*
     * The parts are hex encoded, and the encodings cannot contain ':', so
     * that user "a:b" with password "c" and user "a" with password "b:c"
     * give different keys.  (java.util.Base64 needs Android API level 26.)
     */
    protected void setIsolationKey(String kind, byte[]... parts) {
        isolationKey = makeIsolationKey(kind, parts);
    }

    /**
     * The isolation key for a stream to <code>destination</code>: with
     * IsolateDestAddr ({@link TorConfig#getIsolateDestAddr()}) the
     * destination host is added to <code>key</code> (the key of the
     * credentials, or null), otherwise <code>key</code> itself.
     */
    static String isolationKeyFor(TorConfig config, String key, String destination) {
        if(!config.getIsolateDestAddr() || destination == null) {
            return key;
        }
        String host = destination.toLowerCase(Locale.ROOT);
        if(host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        /* Credential keys are "socksN" and hex parts joined by ':'; they contain no '|'. */
        return (key == null ? "" : key + "|") + "dest=" + host;
    }

    /** The key for this request's destination: see {@link #isolationKeyFor}. */
    String getStreamIsolationKey() {
        return isolationKeyFor(config, isolationKey, hostname != null ? hostname : (address == null ? null : address.toString()));
    }

    /* Also used by HttpTunnelClientTask, so that both ports make the same key from the same credentials. */
    static String makeIsolationKey(String kind, byte[]... parts) {
        final StringBuilder sb = new StringBuilder(kind);
        for(byte[] part: parts) {
            sb.append(':');
            for(byte b: part) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
        }
        return sb.toString();
    }

    protected TorConfig getConfig() {
        return config;
    }

    /* Compares without leaking, through the time taken, how much of a matched. */
    protected static boolean constantTimeEquals(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    public int getPort() {
        return port;
    }

    public IPv4Address getAddress() {
        return address;
    }

    public boolean hasHostname() {
        return hostname != null;
    }

    public String getHostname() {
        return hostname;
    }

    public String getTarget() {
        if(config.getSafeLogging()) {
            return "[scrubbed]:"+ port;
        }
        if(hostname != null) {
            return hostname + ":" + port;
        } else {
            return address + ":" + port;
        }
    }

    protected void setPortData(byte[] data) throws SocksRequestException {
        if(data.length != 2){
            throw new SocksRequestException();
        }
        port = ((data[0] & 0xFF) << 8) | (data[1] & 0xFF);
    }

    protected void setIPv4AddressData(byte[] data) throws SocksRequestException {
        addressOnly = true;
        if(data.length != 4)
            throw new SocksRequestException();
        addressData = data;

        int addressValue = 0;
        for(byte b: addressData) {
            addressValue <<= 8;
            addressValue |= (b & 0xFF);
        }
        address = new IPv4Address(addressValue);
    }

    protected void setHostname(String name) {
        hostname = name;
        if(ProxyAuthentication.isAddressLiteral(name)) {
            addressOnly = true;
        }
    }

    /* An IPv6 address, which is refused before it is parsed. */
    protected void setAddressOnly() {
        addressOnly = true;
    }

    /**
     * Whether the request gave an IP address instead of a host name: SOCKS 4
     * (not 4a), SOCKS 5 with an IPv4 or IPv6 address, or a host name that is
     * an address literal.  The application has then most likely looked the
     * name up itself, outside Tor.
     */
    public boolean isAddressOnly() {
        return addressOnly;
    }

    /** The password profile of the client: see {@link ProxyAuthentication#authenticate}. */
    public String getProfile() {
        return profile;
    }

    protected void setProfile(String profile) {
        this.profile = profile;
        final ProfileListener l = profileListener;
        if(l != null) {
            l.authenticated(profile);
        }
    }

    /* Told the profile as soon as the client authenticates, before its request is read */
    interface ProfileListener {
        void authenticated(String profile);
    }

    private ProfileListener profileListener;

    void setProfileListener(ProfileListener listener) {
        this.profileListener = listener;
    }

    protected byte[] readPortData() throws SocksRequestException {
        final byte[] data = new byte[2];
        readAll(data, 0, 2);
        return data;
    }

    protected byte[] readIPv4AddressData() throws SocksRequestException {
        final byte[] data = new byte[4];
        readAll(data);
        return data;
    }

    protected byte[] readIPv6AddressData() throws SocksRequestException {
        final byte[] data = new byte[16];
        readAll(data);
        return data;
    }

    protected String readNullTerminatedString() throws SocksRequestException {
        try {
            final StringBuilder sb = new StringBuilder();
            while(true) {
                final int c = socket.getInputStream().read();
                if(c == -1){
                    throw new SocksRequestException();
                }
                if(c == 0){
                    return sb.toString();
                }
                if(sb.length() >= MAX_STRING_LENGTH) {
                    throw new SocksRequestException("SOCKS request string longer than "+ MAX_STRING_LENGTH +" bytes");
                }
                char ch = (char) c;
                sb.append(ch);
            }
        } catch (IOException e) {
            throw new SocksRequestException(e);
        }
    }

    protected int readByte() throws SocksRequestException {
        try {
            final int n = socket.getInputStream().read();
            if(n == -1){
                throw new SocksRequestException();
            }
            return n;
        } catch (IOException e) {
            throw new SocksRequestException(e);
        }
    }

    protected void readAll(byte[] buffer) throws SocksRequestException {
        readAll(buffer, 0, buffer.length);
    }

    protected void readAll(byte[] buffer, int offset, int length) throws SocksRequestException {
        try {
            while(length > 0) {
                int n = socket.getInputStream().read(buffer, offset, length);
                if(n == -1){
                    throw new SocksRequestException();
                }
                offset += n;
                length -= n;
            }
        } catch (IOException e) {
            throw new SocksRequestException(e);
        }
    }

    protected void socketWrite(byte[] buffer) throws SocksRequestException {
        try {
            socket.getOutputStream().write(buffer);
        } catch(IOException e) {
            throw new SocksRequestException(e);
        }
    }
}
