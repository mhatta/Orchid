package com.subgraph.orchid.socks;

import java.io.IOException;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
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

    /* The profile of each open connection; NO_PROFILE until it authenticated or its request was read */
    private final Map<Socket, String> open = new HashMap<Socket, String>();
    private final Map<String, LinkedHashSet<String>> keysByProfile = new HashMap<String, LinkedHashSet<String>>();
    /*
     * Profiles whose older keys were forgotten, and whether a profile's keys
     * could not be kept at all: a new identity for them retires every
     * circuit in use (CircuitManager.ALL_ISOLATION_KEYS), since one that
     * missed some of the profile's circuits would not be a new identity.
     */
    private final Set<String> overflowed = new HashSet<String>();
    private boolean unrecorded;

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
                unrecorded = true;
                return;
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
        final boolean incomplete = overflowed.remove(p) || (keys == null && unrecorded);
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
