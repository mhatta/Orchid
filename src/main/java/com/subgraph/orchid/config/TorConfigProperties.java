package com.subgraph.orchid.config;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.TorConfig.AutoBoolValue;

/**
 * Sets a {@link TorConfig} from text: a properties file, as the I2P
 * plugin keeps its options (<code>circuitBuildTimeout=60 seconds</code>),
 * or a torrc-like file (<code>CircuitBuildTimeout 60 seconds</code>).
 * Option names are those of Tor and of the TorConfig setters, compared
 * without regard to case, so that "UseBridges", "useBridges" and
 * "usebridges" are the same option.
 *
 * Values are written as in a torrc: booleans as 1/0 (or true/false),
 * intervals as a number and a unit ("10 minutes"; seconds without a
 * unit), lists separated by commas, and "auto" where Tor accepts it.
 * "Bridge" may be given many times in a torrc; in properties, as
 * "bridge", "bridge.1", "bridge.2", ..., or as "bridges" with the lines
 * separated by commas or new lines.
 *
 * An option that is unknown, obsolete or has a bad value is skipped, and
 * described in the returned list, so that the application can log it;
 * the other options are still applied.
 *
 * <p>Since 3.2.0 a configuration can be written back
 * ({@link #toProperties(TorConfig, boolean)},
 * {@link #writeTorrc(TorConfig, Writer, boolean)}) in the form these
 * methods read, and {@link #getOptions()} describes each option, with its
 * default, for a settings page.</p>
 *
 * @since 2.11.0
 */
public final class TorConfigProperties {

    private TorConfigProperties() {
    }

    /**
     * An option that {@link TorConfigProperties} reads and writes.
     *
     * @since 3.2.0
     */
    public static final class Option {
        private final String name;
        private final String description;
        private final Getter getter;
        private final boolean secret;

        private Option(String name, String description, Getter getter, boolean secret) {
            this.name = name;
            this.description = description;
            this.getter = getter;
            this.secret = secret;
        }

        /** The name as Tor writes it ("CircuitBuildTimeout"). */
        public String getName() {
            return name;
        }

        /** The name in a properties file ("circuitBuildTimeout"). */
        public String getPropertyName() {
            if(name.startsWith("IPv6")) {
                return "ipv6"+ name.substring(4);
            }
            return Character.toLowerCase(name.charAt(0)) + name.substring(1);
        }

        /** A one-sentence description, in English. */
        public String getDescription() {
            return description;
        }

        /**
         * Whether the value is a secret (bridge lines, the SOCKS password):
         * show it masked, and keep it out of logs.
         */
        public boolean isSecret() {
            return secret;
        }

        /**
         * The value in <code>config</code>, as {@link TorConfigProperties#apply}
         * reads it; "" for none.  "Bridge" gives its lines separated by new
         * lines.
         */
        public String getValue(TorConfig config) {
            final String v = getter.get(config);
            return (v == null) ? "" : v;
        }

        /** The value in a new configuration; "" for none. */
        public String getDefaultValue() {
            return getValue(DEFAULTS);
        }

        /** Whether <code>config</code> has the default value. */
        public boolean isDefault(TorConfig config) {
            return getValue(config).equals(getDefaultValue());
        }

        @Override
        public String toString() {
            return name;
        }
    }

    private interface Getter {
        String get(TorConfig c);
    }

    private static final TorConfig DEFAULTS = new TorConfigImpl();

    private static final List<Option> OPTIONS = Collections.unmodifiableList(java.util.Arrays.asList(
        option("UseBridges", "Connect to the Tor network through the bridges below instead of public entry guards.",
                c -> bool(c.getUseBridges())),
        secret("Bridge", "Bridge lines: [transport] address:port [fingerprint] [key=value ...], one per line.",
                c -> bridges(c)),
        option("DataDirectory", "Where Orchid keeps its entry guards and directory caches; it must be writable.",
                c -> (c.getDataDirectory() == null) ? null : c.getDataDirectory().getPath()),
        option("GeoipFile", "A geoip database (Tor's format) for this client, for {cc} in node filters; empty for the shared one.",
                c -> (c.getGeoipFile() == null) ? null : c.getGeoipFile().getPath()),
        option("SocksListenAddress", "The address the SOCKS and HTTP ports listen on.",
                c -> c.getSocksListenAddress()),
        secret("SocksPassword", "A password SOCKS 5 and HTTP clients must give; empty for none.",
                c -> c.getSocksPassword()),
        option("SocksTimeout", "How long a SOCKS or HTTP request may wait for its stream to open.",
                c -> interval(c.getSocksTimeout())),
        option("SafeSocks", "Refuse SOCKS requests that give an address instead of a host name.",
                c -> bool(c.getSafeSocks())),
        option("WarnUnsafeSocks", "Log a warning for SOCKS requests that give an address instead of a host name.",
                c -> bool(c.getWarnUnsafeSocks())),
        option("IsolateDestAddr", "Use separate circuits for different destination hosts.",
                c -> bool(c.getIsolateDestAddr())),
        option("SafeLogging", "Keep addresses, host names and relays out of the logs.",
                c -> bool(c.getSafeLogging())),
        option("CircuitBuildTimeout", "How long a circuit may take to build before it is given up.",
                c -> interval(c.getCircuitBuildTimeout())),
        option("CircuitStreamTimeout", "How long a stream may take to open on a circuit before another circuit is tried.",
                c -> interval(c.getCircuitStreamTimeout())),
        option("CircuitIdleTimeout", "How long a circuit built in advance may stay unused before it is closed.",
                c -> interval(c.getCircuitIdleTimeout())),
        option("MaxCircuitDirtiness", "How long a circuit is used for new streams after its first one.",
                c -> interval(c.getMaxCircuitDirtiness())),
        option("NewCircuitPeriod", "How often to consider building a new circuit.",
                c -> interval(c.getNewCircuitPeriod())),
        option("MaxClientCircuitsPending", "How many circuits may be building at once.",
                c -> Integer.toString(c.getMaxClientCircuitsPending())),
        option("LongLivedPorts", "Ports whose streams last long, and get circuits of stable relays.",
                c -> join(c.getLongLivedPorts())),
        option("UseEntryGuards", "Use a few long-term entry guards as the first hop (do not turn off).",
                c -> bool(c.getUseEntryGuards())),
        option("NumEntryGuards", "Unused: the number of primary guards comes from the consensus.",
                c -> Integer.toString(c.getNumEntryGuards())),
        option("EntryNodes", "Relays to use as the first hop: fingerprints, nicknames or {country codes}.",
                c -> join(c.getEntryNodes())),
        option("ExitNodes", "Relays to use as exits: fingerprints, nicknames or {country codes}.",
                c -> join(c.getExitNodes())),
        option("ExcludeNodes", "Relays never to use: fingerprints, nicknames or {country codes}.",
                c -> join(c.getExcludeNodes())),
        option("ExcludeExitNodes", "Relays never to use as exits: fingerprints, nicknames or {country codes}.",
                c -> join(c.getExcludeExitNodes())),
        option("StrictNodes", "Never use excluded relays, even when nothing else works.",
                c -> bool(c.getStrictNodes())),
        option("FascistFirewall", "Connect only to relays on the ports of FirewallPorts.",
                c -> bool(c.getFascistFirewall())),
        option("FirewallPorts", "The ports a firewall lets out, for FascistFirewall.",
                c -> join(c.getFirewallPorts())),
        option("ClientRejectInternalAddresses", "Refuse streams to local and private addresses.",
                c -> bool(c.getClientRejectInternalAddress())),
        option("EnforceDistinctSubnets", "Never put two relays of the same IPv4 /16 in a circuit (turn off only for a test network).",
                c -> bool(c.getEnforceDistinctSubnets())),
        option("IPv6Traffic", "Let exits connect to IPv6 addresses, and allow IPv6 destinations.",
                c -> bool(c.getIPv6Traffic())),
        option("ClientUseIPv4", "Reach the first hop (guard, directory) over IPv4. Turn off on a network with IPv6 only.",
                c -> bool(c.getClientUseIPv4())),
        option("ClientUseIPv6", "Reach the first hop over IPv6, at relays' IPv6 ORPorts.",
                c -> bool(c.getClientUseIPv6())),
        option("ClientPreferIPv6ORPort", "For relays with both families: 1 chooses IPv6, auto and 0 choose IPv4.",
                c -> autoBool(c.getClientPreferIPv6ORPort())),
        option("OnionServicePowMaxEffort", "The highest proof-of-work effort solved for an onion service (0: never).",
                c -> Integer.toString(c.getOnionServicePowMaxEffort())),
        option("DormantClientTimeout", "How long without use before Orchid becomes dormant.",
                c -> interval(c.getDormantClientTimeout())),
        option("DormantTimeoutEnabled", "Become dormant after DormantClientTimeout without use.",
                c -> bool(c.getDormantTimeoutEnabled())),
        option("DormantTimeoutDisabledByIdleStreams", "Open but idle streams keep Orchid from becoming dormant.",
                c -> bool(c.getDormantTimeoutDisabledByIdleStreams())),
        option("ConnectionPadding", "Pad connections to relays, as Tor does, against traffic analysis.",
                c -> bool(c.getConnectionPadding())),
        option("CircuitPadding", "Use the circuit padding the consensus asks for.",
                c -> bool(c.getCircuitPadding())),
        option("CongestionControl", "Use congestion control (proposal 324) with exits that support it.",
                c -> bool(c.getCongestionControl())),
        option("ConfluxEnabled", "Send exit streams over conflux sets of two circuits (auto: as the consensus says).",
                c -> autoBool(c.getConfluxEnabled())),
        option("ConfluxClientUX", "What exits favour on conflux sets: throughput, latency, throughput_lowmem or latency_lowmem.",
                c -> c.getConfluxClientUX()),
        option("CounterGaloisOnion", "Use Counter Galois Onion relay encryption with relays that support it.",
                c -> bool(c.getCounterGaloisOnion())),
        option("RequireClientProtocols", "Refuse to run when the consensus requires protocols Orchid lacks.",
                c -> bool(c.getRequireClientProtocols())),
        option("MaxUnreadBytes", "How many bytes of a stream may wait unread before the stream is closed.",
                c -> Long.toString(c.getMaxUnreadBytes())),
        option("TestingTorNetwork", "Only for a Tor test network (chutney) with its own directory authorities.",
                c -> bool(c.getTestingTorNetwork())),
        option("UseMicrodescriptors", "Download microdescriptors rather than full descriptors (auto, 1 or 0).",
                c -> autoBool(c.getUseMicrodescriptors())),
        option("UseNTorHandshake", "Use the ntor handshake (auto, 1 or 0).",
                c -> autoBool(c.getUseNTorHandshake()))
    ));

    private static Option option(String name, String description, Getter getter) {
        return new Option(name, description, getter, false);
    }

    private static Option secret(String name, String description, Getter getter) {
        return new Option(name, description, getter, true);
    }

    /**
     * The options that are read and written, in the order
     * {@link #writeTorrc(TorConfig, Writer, boolean)} writes them.
     *
     * @since 3.2.0
     */
    public static List<Option> getOptions() {
        return OPTIONS;
    }

    /**
     * The configuration as properties that {@link #apply(TorConfig, Properties)}
     * reads back: one property per option, named as in a properties file
     * ("circuitBuildTimeout"), and "bridge.1", "bridge.2", ... for the
     * bridges.  With <code>all</code> false, only the options that differ
     * from their defaults.  The properties hold the secrets of the
     * configuration (bridges, the SOCKS password).
     *
     * @since 3.2.0
     */
    public static Properties toProperties(TorConfig config, boolean all) {
        final Properties p = new Properties();
        for(Option o: OPTIONS) {
            if(!all && o.isDefault(config)) {
                continue;
            }
            if(o.getName().equals("Bridge")) {
                int n = 1;
                for(TorConfigBridgeLine b: config.getBridges()) {
                    p.setProperty("bridge."+ n++, b.toLine());
                }
            } else {
                p.setProperty(o.getPropertyName(), o.getValue(config));
            }
        }
        return p;
    }

    /**
     * Write the configuration as a torrc-like file that
     * {@link #applyTorrc(TorConfig, Reader)} reads back: each option after
     * its description as a comment, and one "Bridge" line per bridge.  With
     * <code>all</code> false, only the options that differ from their
     * defaults.  The file holds the secrets of the configuration (bridges,
     * SOCKS passwords): create it readable by its owner only (mode 600, or
     * PosixFilePermissions "rw-------").
     *
     * <p>A value with a line break or a NUL character is refused with an
     * IllegalArgumentException (since 3.3.0), since read back it would be
     * another option; TorConfigImpl refuses such values when they are set.
     * Nothing is written then.</p>
     *
     * @since 3.2.0
     */
    public static void writeTorrc(TorConfig config, Writer out, boolean all) throws IOException {
        // Checked first, so that a refused configuration writes nothing
        for(Option o: OPTIONS) {
            if(o.getName().equals("Bridge")) {
                for(TorConfigBridgeLine b: config.getBridges()) {
                    TorConfigImpl.oneLine("A bridge line", b.toLine());
                }
            } else {
                TorConfigImpl.oneLine(o.getName(), o.getValue(config));
            }
        }
        for(Option o: OPTIONS) {
            if(!all && o.isDefault(config)) {
                continue;
            }
            out.write("# "+ o.getDescription() +"\n");
            if(o.getName().equals("Bridge")) {
                for(TorConfigBridgeLine b: config.getBridges()) {
                    out.write("Bridge "+ b.toLine() +"\n");
                }
            } else {
                final String v = o.getValue(config);
                out.write(v.isEmpty() ? "#"+ o.getName() +"\n" : o.getName() +" "+ v +"\n");
            }
            out.write("\n");
        }
        out.flush();
    }

    private static String bool(boolean b) {
        return b ? "1" : "0";
    }

    private static String autoBool(AutoBoolValue v) {
        return (v == AutoBoolValue.AUTO) ? "auto" : (v == AutoBoolValue.TRUE) ? "1" : "0";
    }

    /* An interval as millis() reads it: in the largest unit that divides it */
    static String interval(long ms) {
        if(ms != 0 && ms % (3600 * 1000) == 0) {
            return (ms / (3600 * 1000)) +" hours";
        } else if(ms != 0 && ms % 60000 == 0) {
            return (ms / 60000) +" minutes";
        } else if(ms % 1000 == 0) {
            return (ms / 1000) +" seconds";
        }
        return ms +" msec";
    }

    private static String join(List<?> list) {
        if(list == null) {
            return null;
        }
        final StringBuilder sb = new StringBuilder();
        for(Object o: list) {
            if(sb.length() > 0) {
                sb.append(',');
            }
            sb.append(o);
        }
        return sb.toString();
    }

    private static String bridges(TorConfig c) {
        final StringBuilder sb = new StringBuilder();
        for(TorConfigBridgeLine b: c.getBridges()) {
            if(sb.length() > 0) {
                sb.append('\n');
            }
            sb.append(b.toLine());
        }
        return sb.toString();
    }

    /** Apply properties; returns the problems found, empty if none. */
    public static List<String> apply(TorConfig config, Properties properties) {
        final Map<String, String> map = new LinkedHashMap<String, String>();
        for(String name: new java.util.TreeSet<String>(properties.stringPropertyNames())) {
            map.put(name, properties.getProperty(name));
        }
        return apply(config, map);
    }

    /** Apply name=value pairs, in the order of the map; returns the problems found. */
    public static List<String> apply(TorConfig config, Map<String, String> options) {
        final List<String> problems = new ArrayList<String>();
        for(Map.Entry<String, String> e: options.entrySet()) {
            applyOne(config, e.getKey(), e.getValue(), problems);
        }
        return problems;
    }

    /**
     * Apply a torrc-like file: one option per line, "Name value", with
     * comments from '#'.  Returns the problems found.
     */
    public static List<String> applyTorrc(TorConfig config, Reader torrc) throws IOException {
        final List<String> problems = new ArrayList<String>();
        final BufferedReader r = new BufferedReader(torrc);
        String line;
        int n = 0;
        while((line = r.readLine()) != null) {
            n++;
            final int hash = line.indexOf('#');
            final String s = ((hash >= 0) ? line.substring(0, hash) : line).trim();
            if(s.isEmpty()) {
                continue;
            }
            final String[] nv = s.split("\\s+", 2);
            final List<String> lineProblems = new ArrayList<String>();
            applyOne(config, nv[0], (nv.length > 1) ? nv[1] : "", lineProblems);
            for(String p: lineProblems) {
                problems.add("line "+ n +": "+ p);
            }
        }
        return problems;
    }

    private static void applyOne(TorConfig config, String rawName, String rawValue, List<String> problems) {
        final String name = rawName.trim();
        final String key = canonical(name);
        final String value = (rawValue == null) ? "" : rawValue.trim();
        try {
            if(!set(config, key, value)) {
                problems.add("unknown option "+ name);
            }
        } catch(ObsoleteException e) {
            problems.add("obsolete option "+ name +", ignored");
        } catch(RuntimeException e) {
            // No value in the message: it may be a bridge line or a password
            problems.add("bad value for "+ name + ((e.getMessage() != null && !key.startsWith("bridge") && !key.contains("password"))
                    ? ": "+ e.getMessage() : ""));
        }
    }

    /* Lower case, without "." and what follows a digit run: "bridge.2" -> "bridge" */
    private static String canonical(String name) {
        String s = name.toLowerCase(Locale.ROOT);
        final int dot = s.indexOf('.');
        if(dot > 0 && s.substring(dot + 1).matches("[0-9]+")) {
            s = s.substring(0, dot);
        }
        return s;
    }

    private static final class ObsoleteException extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    @SuppressWarnings("deprecation")
    private static boolean set(TorConfig c, String key, String v) {
        switch(key) {
        case "bridge":
            if(!v.isEmpty()) {
                c.addBridge(v);
            }
            return true;
        case "bridges":
            for(String line: v.split("[,\\n]")) {
                if(!line.trim().isEmpty()) {
                    c.addBridge(line.trim());
                }
            }
            return true;
        case "usebridges":
            c.setUseBridges(bool(v));
            return true;
        case "circuitbuildtimeout":
            c.setCircuitBuildTimeout(millis(v), TimeUnit.MILLISECONDS);
            return true;
        case "circuitidletimeout":
            c.setCircuitIdleTimeout(millis(v), TimeUnit.MILLISECONDS);
            return true;
        case "circuitstreamtimeout":
            c.setCircuitStreamTimeout(millis(v), TimeUnit.MILLISECONDS);
            return true;
        case "maxcircuitdirtiness":
            c.setMaxCircuitDirtiness(millis(v), TimeUnit.MILLISECONDS);
            return true;
        case "newcircuitperiod":
            c.setNewCircuitPeriod(millis(v), TimeUnit.MILLISECONDS);
            return true;
        case "sockstimeout":
            c.setSocksTimeout(millis(v));
            return true;
        case "dormantclienttimeout":
            c.setDormantClientTimeout(millis(v), TimeUnit.MILLISECONDS);
            return true;
        case "dormanttimeoutenabled":
            c.setDormantTimeoutEnabled(bool(v));
            return true;
        case "dormanttimeoutdisabledbyidlestreams":
            c.setDormantTimeoutDisabledByIdleStreams(bool(v));
            return true;
        case "clientrejectinternaladdress":
        case "clientrejectinternaladdresses":
            c.setClientRejectInternalAddress(bool(v));
            return true;
        case "enforcedistinctsubnets":
            c.setEnforceDistinctSubnets(bool(v));
            return true;
        case "numentryguards":
            c.setNumEntryGuards(integer(v));
            return true;
        case "useentryguards":
            c.setUseEntryGuards(bool(v));
            return true;
        case "entrynodes":
            c.setEntryNodes(strings(v));
            return true;
        case "excludenodes":
            c.setExcludeNodes(strings(v));
            return true;
        case "excludeexitnodes":
            c.setExcludeExitNodes(strings(v));
            return true;
        case "exitnodes":
            c.setExitNodes(strings(v));
            return true;
        case "strictnodes":
            c.setStrictNodes(bool(v));
            return true;
        case "fascistfirewall":
            c.setFascistFirewall(bool(v));
            return true;
        case "firewallports":
            c.setFirewallPorts(ports(v));
            return true;
        case "longlivedports":
            c.setLongLivedPorts(ports(v));
            return true;
        case "maxclientcircuitspending":
            c.setMaxClientCircuitsPending(integer(v));
            return true;
        case "safelogging":
            c.setSafeLogging(bool(v));
            return true;
        case "safesocks":
            c.setSafeSocks(bool(v));
            return true;
        case "warnunsafesocks":
            c.setWarnUnsafeSocks(bool(v));
            return true;
        case "isolatedestaddr":
            c.setIsolateDestAddr(bool(v));
            return true;
        case "connectionpadding":
            c.setConnectionPadding(autoTrue(v));
            return true;
        case "congestioncontrol":
            c.setCongestionControl(bool(v));
            return true;
        case "countergaloisonion":
            c.setCounterGaloisOnion(bool(v));
            return true;
        case "ipv6traffic":
            c.setIPv6Traffic(bool(v));
            return true;
        case "clientuseipv4":
            c.setClientUseIPv4(bool(v));
            return true;
        case "clientuseipv6":
            c.setClientUseIPv6(bool(v));
            return true;
        case "clientpreferipv6orport":
            c.setClientPreferIPv6ORPort(autoBool(v));
            return true;
        case "testingtornetwork":
            c.setTestingTorNetwork(bool(v));
            return true;
        case "onionservicepowmaxeffort":
            c.setOnionServicePowMaxEffort(integer(v));
            return true;
        case "confluxenabled":
            c.setConfluxEnabled(autoBool(v));
            return true;
        case "confluxclientux":
            c.setConfluxClientUX(v);
            return true;
        case "geoipfile":
            c.setGeoipFile(v.isEmpty() ? null : new java.io.File(v));
            return true;
        case "circuitpadding":
            c.setCircuitPadding(bool(v));
            return true;
        case "requireclientprotocols":
            c.setRequireClientProtocols(bool(v));
            return true;
        case "maxunreadbytes":
            c.setMaxUnreadBytes(Long.parseLong(v));
            return true;
        case "usemicrodescriptors":
            c.setUseMicrodescriptors(autoBool(v));
            return true;
        case "usentorhandshake":
            c.setUseNTorHandshake(autoBool(v));
            return true;
        case "sockslistenaddress":
            c.setSocksListenAddress(v);
            return true;
        case "sockspassword":
            c.setSocksPassword(v.isEmpty() ? null : v);
            return true;
        case "datadirectory":
            c.setDataDirectory(v.isEmpty() ? null : new File(v));
            return true;
        case "handshakev2enabled":
        case "handshakev3enabled":
            throw new ObsoleteException();
        default:
            return false;
        }
    }

    static boolean bool(String v) {
        if(v.equals("1") || v.equalsIgnoreCase("true")) {
            return true;
        } else if(v.equals("0") || v.equalsIgnoreCase("false")) {
            return false;
        }
        throw new IllegalArgumentException("not 0 or 1: "+ v);
    }

    /* ConnectionPadding takes "auto" in Tor, which means on for a client */
    private static boolean autoTrue(String v) {
        return v.equalsIgnoreCase("auto") || bool(v);
    }

    static AutoBoolValue autoBool(String v) {
        if(v.equalsIgnoreCase("auto")) {
            return AutoBoolValue.AUTO;
        }
        return bool(v) ? AutoBoolValue.TRUE : AutoBoolValue.FALSE;
    }

    private static int integer(String v) {
        return Integer.parseInt(v);
    }

    static long millis(String v) {
        final String[] parts = v.trim().split("\\s+");
        if(parts.length > 2) {
            throw new IllegalArgumentException("not an interval: "+ v);
        }
        if(parts.length == 2 && (parts[1].equalsIgnoreCase("msec") || parts[1].equalsIgnoreCase("ms"))) {
            return Long.parseLong(parts[0]);
        }
        if(parts.length == 2 && (parts[1].equalsIgnoreCase("sec") || parts[1].equalsIgnoreCase("s"))) {
            return Long.parseLong(parts[0]) * 1000;
        }
        if(parts.length == 2 && parts[1].equalsIgnoreCase("min")) {
            return Long.parseLong(parts[0]) * 60000;
        }
        try {
            return TorConfigInterval.createFrom(parts.length == 1 ? parts[0] : parts[0] +" "+ parts[1]).getMilliseconds();
        } catch(IllegalArgumentException e) {
            throw new IllegalArgumentException("not an interval: "+ v);
        }
    }

    static List<String> strings(String v) {
        final List<String> list = new ArrayList<String>();
        for(String s: v.split(",")) {
            if(!s.trim().isEmpty()) {
                list.add(s.trim());
            }
        }
        return Collections.unmodifiableList(list);
    }

    static List<Integer> ports(String v) {
        final List<Integer> list = new ArrayList<Integer>();
        for(String s: strings(v)) {
            final int p = Integer.parseInt(s);
            if(p < 1 || p > 65535) {
                throw new IllegalArgumentException("not a port: "+ s);
            }
            list.add(p);
        }
        return list;
    }
}
