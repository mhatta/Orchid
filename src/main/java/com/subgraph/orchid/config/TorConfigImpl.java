package com.subgraph.orchid.config;

import com.subgraph.orchid.transport.Transport;
import com.subgraph.orchid.Tor;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.data.HexDigest;
import com.subgraph.orchid.data.IPv4Address;
import com.subgraph.orchid.logging.SafeLogging;

import java.util.concurrent.ConcurrentHashMap;
import java.util.Locale;
import java.io.File;
import java.util.ArrayList;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

public class TorConfigImpl implements TorConfig {

    private void resetDefaults() {
        // Android has no usable home directory; the application must set one.
        dataDirectory = Tor.isAndroidRuntime() ? null : toFile("~/.orchid");
        circuitBuildTimeout = toMS(60, TimeUnit.SECONDS);
        circuitStreamTimeout = 0;
        circuitIdleTimeout = toMS(1, TimeUnit.HOURS);
        newCircuitPeriod = toMS(30, TimeUnit.SECONDS);
        maxCircuitDirtiness = toMS(10, TimeUnit.MINUTES);
        maxClientCircuitsPending = 32;
        enforceDistinctSubnets = true;
        socksTimeout = toMS(2, TimeUnit.MINUTES);
        numEntryGuards = 3;
        useEntryGuards = true;
        longLivedPorts = toIntList("21,22,706,1863,5050,5190,5222,5223,6523,6667,6697,8300");
        excludedNodes = Collections.emptyList();
        excludedExitNodes = Collections.emptyList();
        exitNodes = Collections.emptyList();
        entryNodes = Collections.emptyList();
        strictNodes = false;
        fascistFirewall = false;
        firewallPorts = toIntList("80,443");
        safeSocks = false;
        socksListenAddress = "127.0.0.1";
        safeLogging = true;
        warnUnsafeSocks = true;
        congestionControl = true;
        counterGaloisOnion = true;
        ipv6Traffic = true;
        clientUseIPv4 = true;
        clientUseIPv6 = true;
        clientPreferIPv6ORPort = AutoBoolValue.AUTO;
        circuitPadding = true;
        clientRejectInternalAddress = true;
        handshakeV3Enabled = true;
        handshakeV2Enabled = true;
        onionClientAuth = new TorConfigOnionClientAuth();
        useNtorHandshake = AutoBoolValue.AUTO;
        useMicrodescriptors = AutoBoolValue.AUTO;
        useBridges = false;
        bridgeLines = new ArrayList<TorConfigBridgeLine>();
    }

    private File dataDirectory;
    private long circuitBuildTimeout;
    private long circuitStreamTimeout;
    private long circuitIdleTimeout;
    private long newCircuitPeriod;
    private long maxCircuitDirtiness;
    private int maxClientCircuitsPending;
    private boolean enforceDistinctSubnets;
    private long socksTimeout;
    private int numEntryGuards;
    private boolean useEntryGuards;
    private List<Integer> longLivedPorts;
    private List<String> excludedNodes;
    private List<String> excludedExitNodes;
    private List<String> exitNodes;
    private List<String> entryNodes;
    private boolean strictNodes;
    private boolean fascistFirewall;
    private List<Integer> firewallPorts;
    /* Read for each SOCKS request, possibly while another thread sets them. */
    private volatile boolean safeSocks;
    private String socksListenAddress;
    private volatile String socksPassword;
    private volatile Map<String, String> socksPasswords = Collections.emptyMap();
    private volatile boolean isolateDestAddr;
    private volatile long dormantClientTimeout = DEFAULT_DORMANT_CLIENT_TIMEOUT;
    private volatile boolean dormantTimeoutEnabled = true;
    private volatile boolean dormantTimeoutDisabledByIdleStreams = true;
    private volatile boolean connectionPadding = true;
    private boolean safeLogging;
    private volatile boolean warnUnsafeSocks;
    private volatile boolean congestionControl;
    private volatile boolean counterGaloisOnion;
    private volatile boolean ipv6Traffic;
    private volatile boolean clientUseIPv4;
    private volatile boolean clientUseIPv6;
    private volatile AutoBoolValue clientPreferIPv6ORPort;
    private volatile File geoipFile;
    private volatile boolean testingTorNetwork;
    private volatile long maxUnreadBytes = DEFAULT_MAX_UNREAD_BYTES;
    private volatile boolean requireClientProtocols = true;
    private volatile boolean circuitPadding;
    private boolean clientRejectInternalAddress;
    private boolean handshakeV3Enabled;
    private boolean handshakeV2Enabled;
    private TorConfigOnionClientAuth onionClientAuth;
    private AutoBoolValue useNtorHandshake;
    private AutoBoolValue useMicrodescriptors;
    private boolean useBridges;
    private List<TorConfigBridgeLine> bridgeLines;


    private static long toMS(long time, TimeUnit unit) {
        return TimeUnit.MILLISECONDS.convert(time, unit);
    }

    private static File toFile(String path) {
        if(path.startsWith("~/")) {
            final File home = new File(System.getProperty("user.home"));
            return new File(home, path.substring(2));
        }
        return new File(path);
    }

    private static List<Integer> toIntList(String val) {
        final List<Integer> list = new ArrayList<Integer>();
        for(String s: val.split(",")) {
            list.add(Integer.parseInt(s));
        }
        return list;
    }

    private static List<String> toStringList(String val) {
        final List<String> list = new ArrayList<String>();
        for(String s: val.split(",")) {
            list.add(s);
        }
        return list;
    }

    public TorConfigImpl() {
        resetDefaults();
        // Built in since 3.0.0; registerTransport() replaces it (for example with another trust manager)
        registerTransport(new com.subgraph.orchid.transport.WebTunnelTransport());
        // And obfs4 since 3.3.0
        registerTransport(new com.subgraph.orchid.transport.obfs4.Obfs4Transport());
    }

    @Override
    public File getDataDirectory() {
        return dataDirectory;
    }

    @Override
    public void setDataDirectory(File directory) {
        if(directory != null) {
            oneLine("DataDirectory", directory.getPath());
        }
        this.dataDirectory = directory;
    }

    @Override
    public long getCircuitBuildTimeout() {
        return circuitBuildTimeout;
    }

    @Override
    public void setCircuitBuildTimeout(long time, TimeUnit unit) {
        circuitBuildTimeout = toMS(time, unit);
    }

    @Override
    public long getCircuitStreamTimeout() {
        return circuitStreamTimeout;
    }

    @Override
    public void setCircuitStreamTimeout(long time, TimeUnit unit) {
        circuitStreamTimeout = toMS(time, unit);
    }

    @Override
    public long getCircuitIdleTimeout() {
        return circuitIdleTimeout;
    }

    @Override
    public void setCircuitIdleTimeout(long time, TimeUnit unit) {
        circuitIdleTimeout = toMS(time, unit);
    }

    @Override
    public long getNewCircuitPeriod() {
        return newCircuitPeriod;
    }

    @Override
    public void setNewCircuitPeriod(long time, TimeUnit unit) {
        newCircuitPeriod = toMS(time, unit);

    }

    @Override
    public long getMaxCircuitDirtiness() {
        return maxCircuitDirtiness;
    }

    @Override
    public void setMaxCircuitDirtiness(long time, TimeUnit unit) {
        maxCircuitDirtiness = toMS(time, unit);
    }

    @Override
    public int getMaxClientCircuitsPending() {
        return maxClientCircuitsPending;
    }

    @Override
    public void setMaxClientCircuitsPending(int value) {
        maxClientCircuitsPending = value;
    }

    @Override
    public boolean getEnforceDistinctSubnets() {
        return enforceDistinctSubnets;
    }

    @Override
    public void setEnforceDistinctSubnets(boolean value) {
        enforceDistinctSubnets = value;
    }

    @Override
    public long getSocksTimeout() {
        return socksTimeout;
    }

    @Override
    public void setSocksTimeout(long value) {
        socksTimeout = value;
    }

    @Override
    @Deprecated
    public int getNumEntryGuards() {
        return numEntryGuards;
    }

    @Override
    @Deprecated
    public void setNumEntryGuards(int value) {
        numEntryGuards = value;
    }

    @Override
    public boolean getUseEntryGuards() {
        return useEntryGuards;
    }

    @Override
    public void setUseEntryGuards(boolean value) {
        useEntryGuards = value;
    }

    @Override
    public List<Integer> getLongLivedPorts() {
        return longLivedPorts;
    }

    @Override
    public void setLongLivedPorts(List<Integer> ports) {
        longLivedPorts = ports;
    }

    @Override
    public List<String> getExcludeNodes() {
        return excludedNodes;
    }

    @Override
    public void setExcludeNodes(List<String> nodes) {
        excludedNodes = oneLine("ExcludeNodes", nodes);
    }

    @Override
    public List<String> getExcludeExitNodes() {
        return excludedExitNodes;
    }

    @Override
    public void setExcludeExitNodes(List<String> nodes) {
        excludedExitNodes = oneLine("ExcludeExitNodes", nodes);
    }

    @Override
    public List<String> getExitNodes() {
        return exitNodes;
    }

    @Override
    public void setExitNodes(List<String> nodes) {
        exitNodes = oneLine("ExitNodes", nodes);
    }

    @Override
    public List<String> getEntryNodes() {
        return entryNodes;
    }

    @Override
    public void setEntryNodes(List<String> nodes) {
        entryNodes = oneLine("EntryNodes", nodes);
    }

    @Override
    public boolean getStrictNodes() {
        return strictNodes;
    }

    @Override
    public void setStrictNodes(boolean value) {
        strictNodes = value;
    }

    @Override
    public boolean getFascistFirewall() {
        return fascistFirewall;
    }

    @Override
    public void setFascistFirewall(boolean value) {
        fascistFirewall = value;
    }

    @Override
    public List<Integer> getFirewallPorts() {
        return firewallPorts;
    }

    @Override
    public void setFirewallPorts(List<Integer> ports) {
        firewallPorts = ports;
    }

    @Override
    public boolean getSafeSocks() {
        return safeSocks;
    }

    @Override
    public void setSafeSocks(boolean value) {
        safeSocks = value;
    }

    @Override
    public String getSocksListenAddress() {
        return socksListenAddress;
    }

    @Override
    public void setSocksListenAddress(String address) {
        socksListenAddress = oneLine("SocksListenAddress", address);
    }

    @Override
    public String getSocksPassword() {
        return socksPassword;
    }

    @Override
    public void setSocksPassword(String password) {
        socksPassword = oneLine("SocksPassword", password);
    }

    @Override
    public Map<String, String> getSocksPasswords() {
        return socksPasswords;
    }

    @Override
    public void setSocksPasswords(Map<String, String> passwordsByProfile) {
        if(passwordsByProfile == null || passwordsByProfile.isEmpty()) {
            socksPasswords = Collections.emptyMap();
            return;
        }
        final Map<String, String> copy = new LinkedHashMap<String, String>();
        final Set<String> seen = new HashSet<String>();
        for(Map.Entry<String, String> e: passwordsByProfile.entrySet()) {
            final String name = e.getKey();
            final String password = e.getValue();
            if(name == null || name.isEmpty()) {
                throw new IllegalArgumentException("A password profile needs a name");
            }
            oneLine("A password profile's name", name);
            oneLine("The password of a profile", password);
            if(password == null || password.isEmpty()) {
                throw new IllegalArgumentException("The password of profile "+ name +" is empty");
            }
            if(password.getBytes(StandardCharsets.UTF_8).length > 255) {
                throw new IllegalArgumentException("The password of profile "+ name +" is longer than 255 bytes");
            }
            if(!seen.add(password)) {
                throw new IllegalArgumentException("Profile "+ name +" has the password of another profile");
            }
            copy.put(name, password);
        }
        socksPasswords = Collections.unmodifiableMap(copy);
    }

    @Override
    public boolean getIsolateDestAddr() {
        return isolateDestAddr;
    }

    @Override
    public void setIsolateDestAddr(boolean value) {
        isolateDestAddr = value;
    }

    @Override
    public long getDormantClientTimeout() {
        return dormantClientTimeout;
    }

    @Override
    public void setDormantClientTimeout(long time, TimeUnit unit) {
        final long millis = toMS(time, unit);
        if(millis < MIN_DORMANT_CLIENT_TIMEOUT) {
            throw new IllegalArgumentException("DormantClientTimeout must be at least 10 minutes: "+ millis +" ms");
        }
        dormantClientTimeout = millis;
    }

    @Override
    public boolean getDormantTimeoutEnabled() {
        return dormantTimeoutEnabled;
    }

    @Override
    public void setDormantTimeoutEnabled(boolean value) {
        dormantTimeoutEnabled = value;
    }

    @Override
    public boolean getDormantTimeoutDisabledByIdleStreams() {
        return dormantTimeoutDisabledByIdleStreams;
    }

    @Override
    public void setDormantTimeoutDisabledByIdleStreams(boolean value) {
        dormantTimeoutDisabledByIdleStreams = value;
    }

    @Override
    public boolean getConnectionPadding() {
        return connectionPadding;
    }

    @Override
    public void setConnectionPadding(boolean value) {
        connectionPadding = value;
    }

    @Override
    public boolean getSafeLogging() {
        return safeLogging;
    }

    @Override
    public void setSafeLogging(boolean value) {
        safeLogging = value;
        SafeLogging.setEnabled(value);
    }

    @Override
    public boolean getCircuitPadding() {
        return circuitPadding;
    }

    public void setCircuitPadding(boolean value) {
        circuitPadding = value;
    }

    public boolean getCongestionControl() {
        return congestionControl;
    }

    public void setCongestionControl(boolean value) {
        congestionControl = value;
    }

    @Override
    public boolean getCounterGaloisOnion() {
        return counterGaloisOnion;
    }

    @Override
    public void setCounterGaloisOnion(boolean value) {
        counterGaloisOnion = value;
    }

    @Override
    public boolean getTestingTorNetwork() {
        return testingTorNetwork;
    }

    @Override
    public void setTestingTorNetwork(boolean value) {
        testingTorNetwork = value;
    }

    @Override
    public File getGeoipFile() {
        return geoipFile;
    }

    @Override
    public void setGeoipFile(File file) {
        if(file != null) {
            oneLine("GeoipFile", file.getPath());
        }
        geoipFile = file;
    }

    @Override
    public boolean getIPv6Traffic() {
        return ipv6Traffic;
    }

    @Override
    public void setIPv6Traffic(boolean value) {
        ipv6Traffic = value;
    }

    @Override
    public boolean getClientUseIPv4() {
        return clientUseIPv4;
    }

    @Override
    public void setClientUseIPv4(boolean value) {
        clientUseIPv4 = value;
    }

    @Override
    public boolean getClientUseIPv6() {
        return clientUseIPv6;
    }

    @Override
    public void setClientUseIPv6(boolean value) {
        clientUseIPv6 = value;
    }

    private volatile int onionServicePowMaxEffort = 10000;
    private volatile com.subgraph.orchid.pow.PowSolver onionServicePowSolver;

    @Override
    public int getOnionServicePowMaxEffort() {
        return onionServicePowMaxEffort;
    }

    @Override
    public void setOnionServicePowMaxEffort(int effort) {
        if(effort < 0) {
            throw new IllegalArgumentException("OnionServicePowMaxEffort must be 0 or more");
        }
        onionServicePowMaxEffort = effort;
    }

    @Override
    public com.subgraph.orchid.pow.PowSolver getOnionServicePowSolver() {
        return onionServicePowSolver;
    }

    @Override
    public void setOnionServicePowSolver(com.subgraph.orchid.pow.PowSolver solver) {
        onionServicePowSolver = solver;
    }

    private volatile AutoBoolValue confluxEnabled = AutoBoolValue.AUTO;
    private volatile String confluxClientUX = "throughput";

    @Override
    public AutoBoolValue getConfluxEnabled() {
        return confluxEnabled;
    }

    @Override
    public void setConfluxEnabled(AutoBoolValue value) {
        if(value == null) {
            throw new IllegalArgumentException("ConfluxEnabled must be auto, 1 or 0");
        }
        confluxEnabled = value;
    }

    @Override
    public String getConfluxClientUX() {
        return confluxClientUX;
    }

    @Override
    public void setConfluxClientUX(String value) {
        if(com.subgraph.orchid.circuits.ConfluxCells.uxFromName(value) < 0) {
            throw new IllegalArgumentException("ConfluxClientUX must be 'latency', 'throughput', 'latency_lowmem' or 'throughput_lowmem'");
        }
        confluxClientUX = value;
    }

    @Override
    public AutoBoolValue getClientPreferIPv6ORPort() {
        return clientPreferIPv6ORPort;
    }

    @Override
    public void setClientPreferIPv6ORPort(AutoBoolValue value) {
        if(value == null) {
            throw new IllegalArgumentException("ClientPreferIPv6ORPort must be auto, 1 or 0");
        }
        clientPreferIPv6ORPort = value;
    }

    @Override
    public boolean getRequireClientProtocols() {
        return requireClientProtocols;
    }

    @Override
    public void setRequireClientProtocols(boolean value) {
        requireClientProtocols = value;
    }

    @Override
    public long getMaxUnreadBytes() {
        return maxUnreadBytes;
    }

    @Override
    public void setMaxUnreadBytes(long bytes) {
        if(bytes <= 0) {
            throw new IllegalArgumentException("maxUnreadBytes must be positive: "+ bytes);
        }
        maxUnreadBytes = bytes;
    }

    public boolean getWarnUnsafeSocks() {
        return warnUnsafeSocks;
    }

    @Override
    public void setWarnUnsafeSocks(boolean value) {
        warnUnsafeSocks = value;
    }

    @Override
    public boolean getClientRejectInternalAddress() {
        return clientRejectInternalAddress;
    }

    @Override
    public void setClientRejectInternalAddress(boolean value) {
        clientRejectInternalAddress = value;
    }

    @Override
    public boolean getHandshakeV3Enabled() {
        return handshakeV3Enabled;
    }

    @Override
    public void setHandshakeV3Enabled(boolean value) {
        handshakeV3Enabled = value;
    }

    @Override
    public boolean getHandshakeV2Enabled() {
        return handshakeV2Enabled;
    }

    @Override
    public void setHandshakeV2Enabled(boolean value) {
        handshakeV2Enabled = value;
    }

    @Override
    public byte[] getOnionClientAuthKey(String onionAddress) {
        return onionClientAuth.get(onionAddress);
    }

    @Override
    public void addOnionClientAuth(String onionAddress, String base32PrivateKey) {
        onionClientAuth.add(onionAddress, base32PrivateKey);
    }

    @Override
    public AutoBoolValue getUseNTorHandshake() {
        return useNtorHandshake;
    }

    @Override
    public void setUseNTorHandshake(AutoBoolValue value) {
        useNtorHandshake = value;
    }

    @Override
    public AutoBoolValue getUseMicrodescriptors() {
        return useMicrodescriptors;
    }

    @Override
    public void setUseMicrodescriptors(AutoBoolValue value) {
        useMicrodescriptors = value;
    }

    @Override
    public boolean getUseBridges() {
        return useBridges;
    }

    @Override
    public void setUseBridges(boolean value) {
        useBridges = value;
    }

    @Override
    public List<TorConfigBridgeLine> getBridges() {
        return bridgeLines;
    }

    @Override
    public void addBridge(IPv4Address address, int port) {
        bridgeLines.add(new TorConfigBridgeLine(address, port, null));
    }

    @Override
    public void addBridge(IPv4Address address, int port, HexDigest fingerprint) {
        bridgeLines.add(new TorConfigBridgeLine(address, port, fingerprint));
    }

    @Override
    public void addBridge(String bridgeLine) {
        bridgeLines.add(TorConfigBridgeLine.parse(oneLine("A bridge line", bridgeLine)));
    }

    @Override
    public void registerTransport(Transport transport) {
        transports.put(transport.getName().toLowerCase(Locale.ROOT), transport);
    }

    @Override
    public Transport getTransport(String name) {
        return (name == null) ? null : transports.get(name.toLowerCase(Locale.ROOT));
    }

    private final Map<String, Transport> transports = new ConcurrentHashMap<String, Transport>();

    /*
     * B3 (3.3.0): a value with a line break would become a line of its own,
     * another option, in the file TorConfigProperties.writeTorrc() writes
     * and applyTorrc() reads back ("x\nUseBridges 0").  Such a value comes
     * from a pasted setting, not from Tor's syntax, and is refused here, as
     * NUL, which no option can hold either.
     */
    static String oneLine(String what, String value) {
        if(value != null) {
            for(int i = 0; i < value.length(); i++) {
                final char c = value.charAt(i);
                if(c == '\n' || c == '\r' || c == 0) {
                    throw new IllegalArgumentException(what +" holds a line break or a NUL character");
                }
            }
        }
        return value;
    }

    static List<String> oneLine(String what, List<String> values) {
        if(values != null) {
            for(String v: values) {
                oneLine(what, v);
            }
        }
        return values;
    }
}
