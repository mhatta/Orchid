package com.subgraph.orchid.misc;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.net.URLConnection;

/**
 * Opens resources that ship in Orchid's jar without the JVM's cache of
 * jar files.
 * <p>
 * {@link Class#getResourceAsStream(String)} reads a resource in a jar
 * through a {@code jar:} URL, and the JVM keeps the jar files opened that
 * way, keyed by path.  When an application replaces Orchid's jar in place
 * and loads it again in a new class loader (an I2P router updating a
 * plugin, a servlet container redeploying a webapp) while the old class
 * loader is still open, the new classes come from the new jar, but such
 * resources are read through the cached jar file of the old one: the
 * version said is the old one, or the read fails.  Opened here, the
 * connection does not use that cache, and the jar file is closed with
 * the stream.
 */
public final class Resources {
    private Resources() {}

    /**
     * Opens a resource as {@link Class#getResourceAsStream(String)} finds
     * it, by the same name and class loader, but without the cache of jar
     * files.
     *
     * @return the stream, or {@code null} if there is no such resource
     */
    public static InputStream open(Class<?> c, String name) {
        final URL url = c.getResource(name);
        return (url == null) ? null : open(url);
    }

    /** The resource at this URL, without the cache of jar files; {@code null} if it cannot be read. */
    static InputStream open(URL url) {
        try {
            final URLConnection connection = url.openConnection();
            connection.setUseCaches(false);
            return connection.getInputStream();
        } catch (IOException e) {
            return null;
        }
    }
}
