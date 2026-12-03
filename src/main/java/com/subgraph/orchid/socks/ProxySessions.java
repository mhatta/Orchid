package com.subgraph.orchid.socks;

import java.io.IOException;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.subgraph.orchid.CircuitManager;
import com.subgraph.orchid.ProxyStatistics;

/**
 * The connections that the proxy ports are serving, with the password
 * profile of each, and the stream isolation keys each profile used: what
 * is needed to close the connections of a profile, or to give it a new
 * identity, when the application changes its passwords.
 */
final class ProxySessions {
    /* Keys remembered per profile; older ones are forgotten (their circuits expire anyway) */
    final static int MAX_KEYS_PER_PROFILE = 1024;
    final static int MAX_PROFILES = 256;
    /* Names of profiles whose keys were forgotten to make room, remembered so many */
    final static int MAX_EVICTED_PROFILES = 4096;

    /* The profile of each open connection; NO_PROFILE until it authenticated or its request was read */
    private final Map<Socket, String> open = new HashMap<Socket, String>();
    /* Least recently used first: the one forgotten when a new profile needs room */
    private final LinkedHashMap<String, LinkedHashSet<String>> keysByProfile =
            new LinkedHashMap<String, LinkedHashSet<String>>(16, 0.75f, true);
    /*
     * Profiles some of whose keys were forgotten: a new identity for them
     * retires every circuit in use (CircuitManager.ALL_ISOLATION_KEYS),
     * since one that missed some of the profile's circuits would not be a
     * new identity.  "overflowed": the profile used more keys than are
     * kept.  "evicted": the profile's keys were forgotten to make room for
     * another profile's.  Up to 3.0.0 a profile beyond MAX_PROFILES was not
     * recorded at all, and from then on every new identity, for any
     * profile not recorded, retired every circuit.
     */
    private final Set<String> overflowed = new HashSet<String>();
    private final LinkedHashMap<String, Boolean> evicted = new LinkedHashMap<String, Boolean>(16, 0.75f, true);
    /* Whether a name was dropped from "evicted" too: then no unknown profile can be trusted to have no circuits */
    private boolean evictedForgotten;

    synchronized void opened(Socket s) {
        open.put(s, ProxyStatistics.NO_PROFILE);
    }

    synchronized void closed(Socket s) {
        open.remove(s);
    }

    /**
     * The client on <code>s</code> authenticated with a profile's password,
     * before it sent its request: from now on, closing that profile closes
     * this connection too.
     */
    synchronized void authenticated(Socket s, String profile) {
        if(open.containsKey(s)) {
            open.put(s, (profile == null) ? ProxyStatistics.NO_PROFILE : profile);
        }
    }

    /** A request was read on <code>s</code>: its profile and the isolation key of its stream. */
    synchronized void request(Socket s, String profile, String isolationKey) {
        final String p = (profile == null) ? ProxyStatistics.NO_PROFILE : profile;
        if(open.containsKey(s)) {
            open.put(s, p);
        }
        LinkedHashSet<String> keys = keysByProfile.get(p);
        if(keys == null) {
            if(keysByProfile.size() >= MAX_PROFILES) {
                evict(keysByProfile.keySet().iterator().next());
            }
            keys = new LinkedHashSet<String>();
            keysByProfile.put(p, keys);
        }
        final String k = (isolationKey == null) ? "" : isolationKey;
        keys.remove(k);
        keys.add(k);
        if(keys.size() > MAX_KEYS_PER_PROFILE) {
            keys.remove(keys.iterator().next());
            overflowed.add(p);
        }
    }

    /* Forget the keys of the least recently used profile, and remember that they were forgotten */
    private void evict(String profile) {
        keysByProfile.remove(profile);
        overflowed.remove(profile);
        if(evicted.size() >= MAX_EVICTED_PROFILES) {
            evicted.remove(evicted.keySet().iterator().next());
            evictedForgotten = true;
        }
        evicted.put(profile, Boolean.TRUE);
    }

    /**
     * Close the connections of a profile, or all of them if
     * <code>profile</code> is null, and return how many.
     */
    int close(String profile) {
        final List<Socket> sockets = new ArrayList<Socket>();
        synchronized(this) {
            for(Map.Entry<Socket, String> e: open.entrySet()) {
                if(profile == null || profile.equals(e.getValue())) {
                    sockets.add(e.getKey());
                }
            }
        }
        for(Socket s: sockets) {
            try {
                s.close();
            } catch (IOException e) {
                // closed anyway
            }
        }
        return sockets.size();
    }

    /**
     * The isolation keys that the profile's streams used (the empty string
     * for streams without a key), and forget them.  If some of them were
     * not kept, the set holds {@link CircuitManager#ALL_ISOLATION_KEYS}.
     */
    synchronized Set<String> takeKeys(String profile) {
        final String p = (profile == null) ? ProxyStatistics.NO_PROFILE : profile;
        final LinkedHashSet<String> keys = keysByProfile.remove(p);
        final boolean wasOverflowed = overflowed.remove(p);
        final boolean wasEvicted = evicted.remove(p) != null;
        final boolean incomplete = wasOverflowed || wasEvicted || (keys == null && evictedForgotten);
        if(keys == null && !incomplete) {
            return Collections.<String>emptySet();
        }
        final Set<String> result = (keys == null) ? new HashSet<String>() : new HashSet<String>(keys);
        if(incomplete) {
            result.add(CircuitManager.ALL_ISOLATION_KEYS);
        }
        return result;
    }

    synchronized int openCount() {
        return open.size();
    }
}
