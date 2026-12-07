package com.subgraph.orchid.config;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.Reader;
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
 * @since 2.11.0
 */
public final class TorConfigProperties {

    private TorConfigProperties() {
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
            c.setDataDirectory(new File(v));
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
