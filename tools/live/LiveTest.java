import com.subgraph.orchid.ApplicationProperties;
import com.subgraph.orchid.BridgeConnectionFailure;
import com.subgraph.orchid.CircuitInfo;
import com.subgraph.orchid.IsolationLimitException;
import com.subgraph.orchid.OnionServiceConnectException;
import com.subgraph.orchid.OnionServiceConnectException.Stage;
import com.subgraph.orchid.OnionServiceInfo;
import com.subgraph.orchid.RelayInfo;
import com.subgraph.orchid.ResolveResult;
import com.subgraph.orchid.StreamOptions;
import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.TorConfig.AutoBoolValue;
import com.subgraph.orchid.transport.MoatClient;
import com.subgraph.orchid.transport.MoatException;
import com.subgraph.orchid.transport.MoatSettings;
import com.subgraph.orchid.transport.WebTunnelTransport;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.OptionalLong;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * The live checks of Orchid, one a run: see tools/live/README.md.
 * tools/live/run.sh runs them all, each in a JVM (and, where it needs one,
 * a network namespace) of its own.  Needs Java 11 and Orchid 3.5.0.
 *
 *   java -Dlive.work=DIR -Dlive.results=FILE -cp ... LiveTest CHECK [ARG]
 *
 * Each result is a line "PASS|FAIL|SKIP|INFO TAB check TAB what TAB detail"
 * of the results file, without addresses or names of bridges.  Orchid's log
 * goes to DIR/orchid.log, which may have them: do not publish it.
 */
public class LiveTest {
    static final long MINUTE = 60_000;
    static final long READY_MS = 10 * MINUTE;
    /* torproject.org's onion service */
    static final String ONION = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
    /* A valid address of no service */
    static final String NO_ONION = "wipeqtkon4srtp4rrj6qkhy6o2ye772mwb5eegowrctvmutrnz5ltmad.onion";
    static final String CHECK_URL = "https://check.torproject.org/api/ip";
    static final String[] SMALL = { "https://proof.ovh.net/files/10Mb.dat", "https://speed.cloudflare.com/__down?bytes=1250000" };
    static final String[] LARGE = { "https://proof.ovh.net/files/100Mb.dat", "https://ash-speed.hetzner.com/100MB.bin" };
    static final String UPLOAD_URL = "https://speed.cloudflare.com/__up";

    static String check;
    static Path work;
    static Path results;
    static PrintStream out = System.out;
    static boolean failed;
    static final List<TorClient> clients = Collections.synchronizedList(new ArrayList<>());
    static final AtomicInteger isolation = new AtomicInteger();
    static final Set<String> secrets = ConcurrentHashMap.newKeySet();

    /* A chutney network in place of the Tor network, to test this program */
    static final String TESTNET = System.getProperty("live.testnet");
    static String testBase;

    interface Body {
        void run() throws Exception;
    }

    public static void main(String[] args) throws Exception {
        if(args.length == 0) {
            System.err.println("usage: LiveTest CHECK [ARG]   (see tools/live/README.md)");
            System.exit(2);
        }
        check = args[0];
        if(check.equals("connects")) {
            check = args[1];
            results = Paths.get(System.getProperty("live.results"));
            connects(Paths.get(args[2]), args[3]);
            System.exit(failed ? 1 : 0);
        }
        work = Paths.get(System.getProperty("live.work", "."));
        results = Paths.get(System.getProperty("live.results", work.resolve("results.tsv").toString()));
        Files.createDirectories(work);
        // Before any class of Orchid, so that its log goes there
        System.setErr(new PrintStream(Files.newOutputStream(work.resolve("orchid.log")), true, "UTF-8"));
        if(TESTNET != null) {
            startTestnet();
        }
        final String arg = (args.length > 1) ? args[1] : null;
        watchdog(Long.getLong("live.limit", 40) * MINUTE);
        try {
            body(check, arg).run();
        } catch(Throwable e) {
            result("FAIL", "ran to its end", e.getClass().getSimpleName() +": "+ e.getMessage());
            e.printStackTrace();
        }
        for(TorClient c: new ArrayList<>(clients)) {
            c.close();
        }
        out.flush();
        Runtime.getRuntime().halt(failed ? 1 : 0);
    }

    static Body body(String name, String arg) {
        switch(name) {
        case "direct":          return LiveTest::direct;
        case "onion":           return LiveTest::onion;
        case "noconflux":       return LiveTest::noConflux;
        case "isolation":       return LiveTest::isolationLimit;
        case "family-default":
        case "family-prefer6":
        case "family-only6":
        case "family-fallback": return () -> family(name);
        case "skew":            return () -> skew(Long.parseLong(arg));
        case "diff":            return () -> consensusDiff(arg);
        case "obfs4":           return () -> bridges(arg, "obfs4");
        case "obfs4-iat":       return () -> iatModes(arg);
        case "obfs4-mixed":     return () -> mixed(arg);
        case "webtunnel":       return () -> bridges(arg, "webtunnel");
        case "webtunnel-bad":   return () -> badWebTunnel(arg);
        case "webtunnel-nodns": return () -> noDns(arg);
        case "webtunnel-doh":   return () -> doh(arg);
        case "webtunnel-long":  return () -> longRun(arg);
        case "moat":            return LiveTest::moat;
        case "outage":          return LiveTest::outage;
        case "offline":         return LiveTest::offline;
        case "backoff":         return LiveTest::backoff;
        case "rounds":          return LiveTest::rounds;
        case "close-unstarted": return LiveTest::closeUnstarted;
        case "cpu":             return LiveTest::cpuTime;
        case "serve":           return () -> serve(arg);
        default:
            throw new IllegalArgumentException("no such check: "+ name);
        }
    }

    /* ---- the checks ---- */

    /* Sections A, B and E of the release checks, and conflux and StreamOptions (3.5.0) */
    static void direct() throws Exception {
        final TorClient client = start(newClient());
        final int socks = freePort(), http = freePort();
        client.enableSocksListener(socks);
        client.enableHttpTunnelListener(http);

        check("no required protocol is missing", client.getMissingRequiredProtocols().isEmpty(), "");
        check("no recommended protocol is missing", client.getMissingRecommendedProtocols().isEmpty(), "");
        tryTo("IsTor through SOCKS", 3, () -> isTor(viaSocks(socks)));
        tryTo("IsTor through HTTP CONNECT", 3, () -> isTor(viaHttp(http)));
        tryTo("download, small", 4, () -> download(viaSocks(socks), SMALL));
        tryTo("download, large", 4, () -> download(viaSocks(socks), LARGE));
        tryTo("upload of 10 MB", 5, () -> upload(viaSocks(socks)));
        if(TESTNET == null) {
            for(int i = 1; i <= 4; i++) {
                tryTo("onion service, "+ i +" of 4", 2, () -> {
                    final Reply r = request(viaSocks(socks), "http://"+ ONION +"/", 0);
                    return ok(r.status == 200, "HTTP "+ r.status +", "+ r.millis +" ms");
                });
            }
            tryTo("getOnionServiceInfo()", 2, () -> {
                final OnionServiceInfo i = client.getOnionServiceInfo(ONION, 2 * MINUTE);
                return ok(i.getIntroductionPointCount() > 0, i.toString());
            });
        }
        conflux(client);
        streamOptions(client);
        if(TESTNET == null) {
            names(client, socks, http);
        }

        logHas("congestion control was negotiated", "Congestion control with", true);
        logHas("relay cells with CGO", "relay cells with CGO", true);
        logHas("no missing protocols in the log", "requires protocols|recommends protocols", false);
        logHas("no protocol errors in the log",
                "(?i)protocol error|bad authentication|RESOURCELIMIT|unrecognized|without a tag|Unexpected exception", false);
        client.stop();
        check("every thread ended", client.awaitTermination(20, TimeUnit.SECONDS), "");
    }

    static void conflux(TorClient client) throws Exception {
        final CircuitInfo set = poll(3 * MINUTE, () -> {
            for(CircuitInfo c: client.getCircuits()) {
                if(c.isConflux() && c.getState() == CircuitInfo.State.OPEN) {
                    return c;
                }
            }
            return null;
        });
        check("conflux: a set is linked", set != null, (set == null) ? "" : (set.getConfluxLegs().size() + 1) +" legs");
        if(set == null) {
            return;
        }
        tryTo("conflux: a new stream takes a set, and a large download goes over it", 4, () -> {
            final boolean[] on = new boolean[1];
            final String s = download((host, port) -> {
                final Socket k = client.getSocketFactory().createSocket(host, port);
                final CircuitInfo c = client.getCircuitInfo(k);
                on[0] = c != null && c.isConflux();
                return k;
            }, LARGE);
            return ok(on[0], on[0] ? s : "the stream was on an ordinary circuit");
        });
    }

    static void streamOptions(TorClient client) throws Exception {
        final String[] exit = new String[1];
        if(TESTNET == null) {
            tryTo("exitCountries(de)", 3, () -> {
                final RelayInfo r = exitOf(client, StreamOptions.builder().exitCountries("de").freshCircuit().timeoutMillis(MINUTE).build());
                exit[0] = r.getFingerprint();
                return ok("de".equalsIgnoreCase(r.getCountryCode()), "the last relay of getCircuitInfo() is in "+ r.getCountryCode());
            });
        } else {
            exit[0] = exitOf(client, StreamOptions.builder().freshCircuit().build()).getFingerprint();
        }
        if(exit[0] != null) {
            tryTo("exitFingerprint()", 3, () -> {
                final RelayInfo r = exitOf(client, StreamOptions.builder().exitFingerprint(exit[0]).freshCircuit().timeoutMillis(MINUTE).build());
                return ok(exit[0].equalsIgnoreCase(r.getFingerprint()), "getCircuitInfo() ends at the relay asked for");
            });
        }
        final long t0 = System.nanoTime();
        boolean refused = false;
        try {
            client.openExitStreamTo("www.torproject.org", 443, StreamOptions.builder()
                    .exitFingerprint("0000000000000000000000000000000000000001").timeoutMillis(MINUTE).build()).close();
        } catch(com.subgraph.orchid.OpenFailedException e) {
            refused = true;
        } catch(TimeoutException e) {
            // too late
        }
        check("an exit that does not exist fails within 15 s", refused && ms(t0) < 15_000, ms(t0) +" ms");
    }

    /* A request over a stream with these options, and the last relay of its circuit */
    static RelayInfo exitOf(TorClient client, StreamOptions o) throws Exception {
        final RelayInfo[] exit = new RelayInfo[1];
        final String s = isTor((host, port) -> {
            final Socket k = client.getSocketFactory(o).createSocket(host, port);
            final List<RelayInfo> path = client.getCircuitInfo(k).getPath();
            exit[0] = path.get(path.size() - 1);
            return k;
        });
        if(s == null) {
            throw new IOException("not through Tor");
        }
        return exit[0];
    }

    /* Section E */
    static void names(TorClient client, int socks, int http) throws Exception {
        tryTo("resolve() of a public name", 3, () -> {
            final ResolveResult r = client.resolve("www.torproject.org");
            int v4 = 0, v6 = 0;
            for(InetAddress a: r.getAddresses()) {
                if(a instanceof java.net.Inet6Address) { v6++; } else { v4++; }
            }
            return ok(v4 > 0 && v6 > 0 && r.getExit() != null, v4 +" A, "+ v6 +" AAAA, TTL "+ r.getTtlSeconds() +" s");
        });
        tryTo("resolve() refuses a name of internal addresses only", 3, () -> {
            try {
                client.resolve("localtest.me");
                return null;
            } catch(com.subgraph.orchid.OpenFailedException e) {
                return ok(String.valueOf(e.getMessage()).contains("internal"), e.getMessage());
            }
        });
        final String none = "no-such-name-"+ System.nanoTime() +".invalid";
        tryTo("resolve() of a name that does not exist fails", 2, () -> {
            try {
                client.resolve(none);
                return null;
            } catch(com.subgraph.orchid.OpenFailedException e) {
                return "OpenFailedException";
            }
        });
        tryTo("SOCKS RESOLVE of a public name", 3, () -> ok(socksReply(socks, "www.torproject.org", 0, 0xF0) == 0, "reply 0"));
        for(String name: new String[] { "localtest.me", none }) {
            final int r = socksReply(socks, name, 0, 0xF0);
            check("SOCKS RESOLVE refuses "+ (name == none ? "a name that does not exist" : name), r != 0, "reply "+ r);
        }
        final String trace = "https://[2606:4700:4700::1111]/cdn-cgi/trace";
        for(int i = 0; i < 2; i++) {
            final Opener o = (i == 0) ? viaSocks(socks) : viaHttp(http);
            tryTo("an IPv6 address through "+ (i == 0 ? "SOCKS" : "HTTP CONNECT"), 4, () -> {
                final Matcher m = Pattern.compile("(?m)^ip=(.*)$").matcher(request(o, trace, 0).text());
                return ok(m.find() && m.group(1).contains(":"), "left from an IPv6 address");
            });
        }
        tryTo("a name with AAAA only", 4, () -> {
            final int s = request(viaSocks(socks), "https://ipv6.google.com/", 0).status;
            return ok(s == 200 || s == 301 || s == 302 || s == 429, "HTTP "+ s);
        });
        final long t0 = System.nanoTime();
        Stage stage = null;
        try {
            client.openExitStreamTo(NO_ONION, 80, (String) null, 2 * MINUTE).close();
        } catch(OnionServiceConnectException e) {
            stage = e.getStage();
        } catch(TimeoutException e) {
            // too late
        }
        check("an onion service that does not exist: DESCRIPTOR_NOT_FOUND within 2 min", stage == Stage.DESCRIPTOR_NOT_FOUND,
                stage +", "+ ms(t0) +" ms");
        logHas("destinations are not in the log", "no-such-name|"+ NO_ONION.substring(0, 9), false);
    }

    /*
     * Onion services of our own, on a tor started here: proof of work,
     * client authorization, and its answers.
     */
    static void onion() throws Exception {
        final String tor = System.getProperty("live.tor", "tor");
        final String modules = command(tor, "--list-modules");
        if(modules == null) {
            skip("onion services of our own", "no tor here: apt install tor");
            return;
        }
        final boolean pow = modules.contains("pow: yes");
        final com.sun.net.httpserver.HttpServer web = httpServer();
        final int port = web.getAddress().getPort();
        final Path dir = Files.createTempDirectory("orchid-live-tor");
        final KeyPairX25519 right = new KeyPairX25519(), wrong = new KeyPairX25519();
        final Path open = dir.resolve("open"), closed = dir.resolve("closed");
        for(Path p: new Path[] { open, closed, closed.resolve("authorized_clients") }) {
            Files.createDirectory(p, java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                    java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")));
        }
        Files.write(closed.resolve("authorized_clients").resolve("live.auth"),
                ("descriptor:x25519:"+ right.publicBase32 +"\n").getBytes(StandardCharsets.US_ASCII));
        final StringBuilder rc = new StringBuilder();
        rc.append("DataDirectory ").append(dir.resolve("data")).append("\nSocksPort 0\n")
          .append("Log notice stdout\nLog info file ").append(dir.resolve("info.log")).append('\n')
          .append("HiddenServiceDir ").append(open).append('\n')
          .append("HiddenServicePort 80 127.0.0.1:").append(port).append('\n')
          .append("HiddenServicePort 81 127.0.0.1:").append(freePort()).append('\n');
        if(pow) {
            rc.append("HiddenServicePoWDefensesEnabled 1\n");
        }
        rc.append("HiddenServiceDir ").append(closed).append('\n')
          .append("HiddenServicePort 80 127.0.0.1:").append(port).append('\n');
        if(TESTNET != null) {
            rc.append("TestingTorNetwork 1\nAssumeReachable 1\nPathsNeededToBuildCircuits 0.25\n");
            for(String a: testAuthorities()) {
                rc.append("DirAuthority ").append(a).append('\n');
            }
        }
        final Path torrc = dir.resolve("torrc");
        Files.write(torrc, rc.toString().getBytes(StandardCharsets.UTF_8));
        final Process p = new ProcessBuilder(tor, "-f", torrc.toString(), "--defaults-torrc", "/dev/null")
                .redirectErrorStream(true).redirectOutput(work.resolve("tor.log").toFile()).start();
        Runtime.getRuntime().addShutdownHook(new Thread(p::destroy));
        try {
            final String openOnion = poll(MINUTE, () -> read(open.resolve("hostname")));
            final String closedOnion = poll(MINUTE, () -> read(closed.resolve("hostname")));
            if(openOnion == null || closedOnion == null) {
                check("tor started", false, "see tor.log");
                return;
            }
            secrets.add(openOnion);
            secrets.add(closedOnion);
            final TorClient client = start(newClient());
            final OnionServiceInfo info = poll(8 * MINUTE, () -> {
                try {
                    return client.getOnionServiceInfo(openOnion, MINUTE);
                } catch(OnionServiceConnectException | TimeoutException e) {
                    return null;
                }
            });
            check("our service is published", info != null, String.valueOf(info));
            if(info == null) {
                return;
            }
            check("getOnionServiceInfo(): introduction points and proof of work as configured",
                    info.getIntroductionPointCount() > 0 && info.hasProofOfWork() == pow, info.toString());
            tryTo("our service answers", 3, () -> ok(request(viaClient(client), "http://"+ openOnion +"/", 0).status == 200, "HTTP 200"));
            check("a port it does not have: STREAM, DONE", failure(client, openOnion, 82, Stage.STREAM, 6), "");
            check("a port with no server behind: STREAM, MISC", failure(client, openOnion, 81, Stage.STREAM, 1), "");

            // Client authorization: no key, a wrong key, the right key
            final Stage[] stage = new Stage[1];
            poll(5 * MINUTE, () -> (stage[0] = infoStage(client, closedOnion)) == Stage.DESCRIPTOR_NOT_FOUND ? null : stage[0]);
            check("client authorization without a key: CLIENT_AUTHORIZATION_REQUIRED", stage[0] == Stage.CLIENT_AUTHORIZATION_REQUIRED, ""+ stage[0]);
            client.getConfig().addOnionClientAuth(closedOnion, wrong.privateBase32);
            stage[0] = infoStage(client, closedOnion);
            check("client authorization with a wrong key: CLIENT_AUTHORIZATION_FAILED", stage[0] == Stage.CLIENT_AUTHORIZATION_FAILED, ""+ stage[0]);
            client.getConfig().addOnionClientAuth(closedOnion, right.privateBase32);
            tryTo("client authorization with the right key", 3, () ->
                    ok(request(viaClient(client), "http://"+ closedOnion +"/", 0).status == 200
                            && client.getOnionServiceInfo(closedOnion, MINUTE).isClientAuthUsed(), "HTTP 200"));

            if(!pow) {
                skip("proof of work", "this tor is built without its pow module");
            } else {
                proofOfWork(openOnion, dir.resolve("info.log"));
            }
        } finally {
            p.destroy();
            p.waitFor(40, TimeUnit.SECONDS);
            p.destroyForcibly();
            web.stop(0);
            deleteTree(dir);
        }
    }

    /*
     * Without an attack the service suggests effort 0, and a client solves
     * only after a failed introduction, at effort 8 (Tor's rule).  So tell
     * new clients that one failed, which no public API does.
     */
    static void proofOfWork(String onion, Path torLog) throws Exception {
        final String verified = "PoW INTRODUCE2 request successfully verified";
        final long before = count(torLog, verified);
        final TorClient client = start(newClient());
        noteIntroductionFailed(client, onion);
        tryTo("proof of work: the service answers", 2, () -> ok(request(viaClient(client), "http://"+ onion +"/", 0).status == 200, "HTTP 200"));
        logHas("proof of work: Orchid solved the puzzle", "Proof of work for .* found in", true);
        final boolean seen = poll(20_000, () -> count(torLog, verified) > before ? Boolean.TRUE : null) != null;
        check("proof of work: the service verified it", seen, "in the log of our tor");

        final TorClient without = newClient();
        without.getConfig().setOnionServicePowSolver(new com.subgraph.orchid.pow.PowSolver() {
            public String getName() { return "none"; }
            public boolean supports(String type) { return false; }
            public com.subgraph.orchid.pow.PowSolution solve(com.subgraph.orchid.pow.PowPuzzle p) { return null; }
        });
        start(without);
        noteIntroductionFailed(without, onion);
        tryTo("without a solver: the service answers", 2, () -> ok(request(viaClient(without), "http://"+ onion +"/", 0).status == 200, "HTTP 200"));
        final long warnings = count(work.resolve("orchid.log"), "no solver is installed");
        check("without a solver: one warning", warnings == 1, ""+ warnings);
    }

    static void noteIntroductionFailed(TorClient client, String onion) throws Exception {
        final Object manager = client.getCircuitManager();
        final java.lang.reflect.Field f = manager.getClass().getDeclaredField("hiddenServiceManager");
        f.setAccessible(true);
        final Object services = f.get(manager);
        final java.lang.reflect.Method get = services.getClass().getDeclaredMethod("getHiddenServiceForOnion", String.class);
        get.setAccessible(true);
        final Object service = get.invoke(services, onion);
        final java.lang.reflect.Method note = service.getClass().getDeclaredMethod("noteIntroductionFailed");
        note.setAccessible(true);
        note.invoke(service);
    }

    static Stage infoStage(TorClient client, String onion) throws Exception {
        try {
            client.getOnionServiceInfo(onion, MINUTE);
            return null;
        } catch(OnionServiceConnectException e) {
            return e.getStage();
        } catch(TimeoutException e) {
            return Stage.DESCRIPTOR_NOT_FOUND;
        }
    }

    static boolean failure(TorClient client, String onion, int port, Stage stage, int reason) throws Exception {
        for(int i = 0; i < 3; i++) {
            try {
                client.openExitStreamTo(onion, port, (String) null, MINUTE).close();
                return false;
            } catch(OnionServiceConnectException e) {
                if(e.getStage() == stage) {
                    return e.getEndReason() == reason;
                }
            } catch(TimeoutException e) {
                // again
            }
        }
        return false;
    }

    static void noConflux() throws Exception {
        final TorClient client = newClient();
        client.getConfig().setConfluxEnabled(AutoBoolValue.FALSE);
        start(client);
        tryTo("IsTor", 3, () -> isTor(viaClient(client)));
        final Object seen = poll(MINUTE, () -> {
            for(CircuitInfo c: client.getCircuits()) {
                if(c.isConflux()) {
                    return c;
                }
            }
            return null;
        });
        check("ConfluxEnabled 0: no conflux circuit in a minute", seen == null, "");
    }

    /* 64 isolation groups at once; one more is refused and the others go on */
    static void isolationLimit() throws Exception {
        final TorClient client = start(newClient());
        final int n = 70;
        final AtomicInteger limited = new AtomicInteger(), opened = new AtomicInteger();
        final CountDownLatch done = new CountDownLatch(n), release = new CountDownLatch(1);
        final URI u = URI.create(TESTNET != null ? testBase +"/api/ip" : CHECK_URL);
        for(int i = 0; i < n; i++) {
            final String key = "live-"+ i;
            daemon(() -> {
                Socket s = null;
                try {
                    s = client.getSocketFactory(key).createSocket(u.getHost(), port(u));
                    opened.incrementAndGet();
                } catch(Exception e) {
                    for(Throwable t = e; t != null; t = t.getCause()) {
                        if(t instanceof IsolationLimitException) {
                            limited.incrementAndGet();
                            break;
                        }
                    }
                }
                done.countDown();
                try {
                    release.await();
                    if(s != null) {
                        s.close();
                    }
                } catch(Exception e) {
                    // closing
                }
            });
        }
        done.await(3, TimeUnit.MINUTES);
        check("streams beyond 64 isolation groups are refused", limited.get() > 0, limited +" of "+ n +" refused");
        check("the others are opened", opened.get() >= 40, opened +" opened");
        release.countDown();
        tryTo("a stream without a key still goes", 3, () -> isTor((h, p) -> client.getSocketFactory().createSocket(h, p)));
    }

    /* The options of IPv6 relays; which family was used, the trace says (connects) */
    static void family(String name) throws Exception {
        if(!hasIPv6()) {
            skip(name, "no IPv6 on this network");
            return;
        }
        final TorClient client = newClient();
        switch(name) {
        case "family-prefer6": client.getConfig().setClientPreferIPv6ORPort(AutoBoolValue.TRUE); break;
        case "family-only6":   client.getConfig().setClientUseIPv4(false); break;
        default:
        }
        start(client);
        tryTo("IsTor", 3, () -> isTor(viaClient(client)));
    }

    static boolean hasIPv6() {
        for(String a: new String[] { "2606:4700:4700::1111", "2001:4860:4860::8888" }) {
            try(Socket s = new Socket()) {
                s.connect(new InetSocketAddress(InetAddress.getByName(a), 443), 8000);
                return true;
            } catch(IOException e) {
                // the next
            }
        }
        return false;
    }

    static void skew(long ahead) throws Exception {
        final TorClient client = newClient();
        client.start();
        final OptionalLong skew = poll(10 * MINUTE, () -> client.getClockSkew().isPresent() ? client.getClockSkew() : null);
        check("getClockSkew() finds the skew", skew != null && Math.abs(skew.getAsLong() - ahead) < 600,
                (skew == null) ? "nothing in 10 minutes" : skew.getAsLong() +" s, set to "+ ahead +" s");
        logHas("the log warns of it", "WARN.*(?i:clock)", true);
    }

    /* A data directory kept between runs: an old consensus in it is brought up to date by a diff */
    static void consensusDiff(String dir) throws Exception {
        final Path d = Paths.get(dir);
        boolean cached = false;
        if(Files.isDirectory(d)) {
            try(java.util.stream.Stream<Path> s = Files.walk(d)) {
                cached = s.anyMatch(f -> f.getFileName().toString().contains("consensus"));
            }
        }
        start(newClient(d));
        final long wait = Boolean.getBoolean("live.long") ? 225 * MINUTE : 2 * MINUTE;
        final String line = poll(cached || Boolean.getBoolean("live.long") ? wait : 1000,
                () -> logLine("Consensus diff of [0-9]+ bytes applied|Fetching the full consensus"));
        if(line == null) {
            skip("a consensus diff is applied", cached ? "the consensus kept from the last run is still fresh: run again in 3 hours, or with --long"
                    : "first run: the consensus is kept, run again in 3 hours to 2 days, or with --long");
        } else {
            check("a consensus diff is applied", line.contains("diff of"), line.replaceAll("^.*Consensus diff", "diff"));
        }
    }

    static void bridges(String file, String kind) throws Exception {
        final TorClient client = withBridges(newClient(), lines(file));
        check("every bridge line is usable", client.getUnusableBridges() == 0, client.getUnusableBridges() +" left out");
        start(client);
        tryTo("IsTor", 3, () -> isTor(viaClient(client)));
        tryTo("download, small", 3, () -> download(viaClient(client), SMALL));
        check("no failures counted", client.getBridgeConnectionFailures().isEmpty(), failures(client));
        if(kind.equals("obfs4")) {
            logHas("no handshake errors in the log", "Obfs4Exception|No common link protocol version|Bad family-cert", false);
        }
        client.stop();
        check("every thread ended", client.awaitTermination(20, TimeUnit.SECONDS), "");
    }

    static void iatModes(String file) throws Exception {
        for(int mode = 0; mode <= 2; mode++) {
            final String to = "iat-mode="+ mode;
            boolean ok = false;
            // Of the bridges, one that works will do
            for(String line: lines(file)) {
                final TorClient client = withBridges(newClient(), Collections.singletonList(line.replaceAll("iat-mode=[0-9]", to)));
                client.start();
                try {
                    client.waitUntilReady(3 * MINUTE);
                } catch(TimeoutException e) {
                    client.close();
                    continue;
                }
                ok = true;
                tryTo(to +": download, small", 3, () -> download(viaClient(client), SMALL));
                client.close();
                break;
            }
            check(to +": ready", ok, "");
        }
    }

    /* An unreachable bridge and usable ones */
    static void mixed(String file) throws Exception {
        final List<String> lines = new ArrayList<>(lines(file));
        lines.add(0, lines.get(0).replaceFirst("(?i)^(obfs4 +)\\S+( +)[0-9A-F]{40}", "$1192.0.2.1:443$20123456789ABCDEF0123456789ABCDEF01234567"));
        start(withBridges(newClient(), lines));
        check("ready in spite of a bridge that cannot be reached", true, "");
    }

    static void badWebTunnel(String file) throws Exception {
        final String line = workingLine(lines(file));
        if(line == null) {
            // The rest would "pass" with a bridge that is gone, or fail for it
            check("one of the bridges works by itself", false, "none of them; look for new lines");
            return;
        }
        final Matcher m = Pattern.compile("url=(https://)([^/\\s]+)(\\S*)").matcher(line);
        if(!m.find()) {
            throw new IOException("the WebTunnel line has no https url=");
        }
        final String path = m.group(3);
        final char last = path.isEmpty() ? '/' : path.charAt(path.length() - 1);
        final String badPath = (path.isEmpty() ? "/" : path.substring(0, path.length() - 1)) + (last == 'x' ? 'y' : 'x');
        failsWith("a wrong path", replaceUrl(line, m, m.group(1) + m.group(2) + badPath), BridgeConnectionFailure.TRANSPORT);
        failsWith("a host that does not exist", replaceUrl(line, m, "https://no-such-host-"+ System.nanoTime() +".invalid"+ path),
                BridgeConnectionFailure.NAME_LOOKUP);
        leftOut("an empty url=", replaceUrl(line, m, ""));
        leftOut("an http url=", replaceUrl(line, m, "http://"+ m.group(2) + path));

        final Matcher fp = Pattern.compile("\\b[0-9A-Fa-f]{40}\\b").matcher(line);
        if(fp.find()) {
            final char c = fp.group().charAt(0);
            final String other = (c == '0' ? '1' : '0') + fp.group().substring(1);
            final TorClient wrong = withBridges(newClient(), Collections.singletonList(line.replace(fp.group(), other)));
            wrong.start();
            boolean ready = true;
            try {
                wrong.waitUntilReady(MINUTE + 30_000);
            } catch(TimeoutException e) {
                ready = false;
            }
            check("a wrong fingerprint: the bridge is not used", !ready, failures(wrong));
            wrong.close();

            final TorClient without = withBridges(newClient(), Collections.singletonList(line.replaceFirst(" +"+ fp.group(), "")));
            check("no fingerprint: counted", without.getBridgesWithoutFingerprint() == 1, "");
            start(without);
            logHas("no fingerprint: the log warns", "WARN.*fingerprint", true);
            without.close();
        }
        logHas("the server's name is not in the log", Pattern.quote(m.group(2)), false);
    }

    /* The first line that reaches the Tor network by itself, or null: bridges go away */
    static String workingLine(List<String> lines) throws Exception {
        final StringBuilder why = new StringBuilder();
        for(String line: lines) {
            final TorClient client = withBridges(newClient(), Collections.singletonList(line));
            client.start();
            try {
                client.waitUntilReady(2 * MINUTE);
                return line;
            } catch(TimeoutException e) {
                why.append(failures(client)).append(' ');
            } finally {
                client.close();
            }
        }
        result("INFO", "no bridge works", why.toString());
        return null;
    }

    /* Bridges from Moat (3.6.0), over its fronts and not over Tor, and Orchid with them */
    static void moat() throws Exception {
        final MoatClient moat = new MoatClient();
        final MoatSettings[] got = new MoatSettings[1];
        tryTo("Moat: the settings for China", 2, () -> {
            got[0] = moat.requestSettings("cn");
            return ok(!got[0].getSettings().isEmpty(), got[0].toString());
        });
        tryTo("Moat: the settings for the country of this address", 2, () -> {
            try {
                return moat.requestSettings(null).toString();
            } catch(MoatException e) {
                // Answers, too
                if(e.getReason() == MoatException.Reason.NO_TRANSPORT || e.getReason() == MoatException.Reason.UNKNOWN_COUNTRY) {
                    return e.getReason().toString();
                }
                throw e;
            }
        });
        tryTo("Moat: the built-in bridges", 2, () -> {
            final MoatSettings s = moat.requestBuiltin(MoatClient.DEFAULT_TRANSPORTS);
            return ok(!s.getBridgeLines().isEmpty(), s.toString());
        });
        if(got[0] == null || got[0].getBridgeLines().isEmpty()) {
            skip("Moat: Orchid with these bridges", "no lines");
            return;
        }
        for(String l: got[0].getBridgeLines()) {
            final Matcher m = Pattern.compile("url=https?://([^/\\s]+)").matcher(l);
            if(m.find()) {
                secrets.add(m.group(1));
            }
        }
        final TorClient client = start(withBridges(newClient(), got[0].getBridgeLines()));
        tryTo("Moat: IsTor with these bridges", 3, () -> isTor(viaClient(client)));
    }

    static String replaceUrl(String line, Matcher m, String url) {
        return line.substring(0, m.start()) +"url="+ url + line.substring(m.end());
    }

    static void failsWith(String what, String line, BridgeConnectionFailure expected) throws Exception {
        final TorClient client = withBridges(newClient(), Collections.singletonList(line));
        client.start();
        poll(2 * MINUTE, () -> client.getBridgeConnectionFailures().containsKey(expected) ? expected : null);
        check(what +": "+ expected, client.getBridgeConnectionFailures().containsKey(expected), failures(client));
        client.close();
    }

    static void leftOut(String what, String line) throws Exception {
        final TorClient client = newClient();
        int n = 1;
        try {
            withBridges(client, Collections.singletonList(line));
            n = client.getUnusableBridges();
        } catch(IllegalArgumentException e) {
            // refused when it was added
        }
        check(what +": left out", n == 1, "");
    }

    /* In a network that drops DNS */
    static void noDns(String file) throws Exception {
        final TorClient client = withBridges(newClient(), lines(file));
        client.start();
        final Object f = poll(4 * MINUTE, () -> {
            final Map<BridgeConnectionFailure, Integer> m = client.getBridgeConnectionFailures();
            return m.containsKey(BridgeConnectionFailure.NAME_LOOKUP) || m.containsKey(BridgeConnectionFailure.TIMEOUT) ? m : null;
        });
        check("DNS dropped: NAME_LOOKUP or TIMEOUT is counted", f != null, failures(client));
        logHas("DNS dropped: the log says that the name could not be looked up", "could not be looked up", true);
        Thread.sleep(MINUTE);
        long n = Thread.getAllStackTraces().keySet().stream().filter(t -> t.getName().startsWith("Orchid name lookup")).count();
        check("DNS dropped: at most 4 lookup threads", n <= 4, n +" threads");
    }

    /* The same network, with the server's name looked up over HTTPS */
    static void doh(String file) throws Exception {
        final TorClient client = newClient();
        final java.util.concurrent.atomic.AtomicInteger answered = new java.util.concurrent.atomic.AtomicInteger();
        final java.util.concurrent.atomic.AtomicReference<String> why = new java.util.concurrent.atomic.AtomicReference<>("none failed");
        client.getConfig().registerTransport(new WebTunnelTransport(null, host -> {
            try {
                final Reply r = request((h, p) -> new Socket(InetAddress.getByName(h), p),
                        "https://1.1.1.1/dns-query?name="+ host +"&type=A", 0, "Accept: application/dns-json\r\n");
                final List<InetAddress> found = new ArrayList<>();
                final Matcher m = Pattern.compile("\"data\"\\s*:\\s*\"([0-9.]+)\"").matcher(r.text());
                while(m.find()) {
                    found.add(InetAddress.getByName(m.group(1)));
                }
                if(found.isEmpty()) {
                    why.set("HTTP "+ r.status +", no A record");
                    throw new java.net.UnknownHostException("no A record");
                }
                answered.incrementAndGet();
                return found.toArray(new InetAddress[0]);
            } catch(java.net.UnknownHostException e) {
                throw e;
            } catch(Exception e) {
                why.set(e.getClass().getSimpleName());
                throw new java.net.UnknownHostException(e.getClass().getSimpleName());
            }
        }));
        try {
            start(withBridges(client, lines(file)));
        } finally {
            result("INFO", "names over HTTPS", answered.get() +" lookups answered; the last failure: "+ why.get());
        }
        tryTo("DNS dropped, names over HTTPS: IsTor", 3, () -> isTor(viaClient(client)));
    }

    /* 35 minutes with a request every 5, and 3 minutes without the network */
    static void longRun(String file) throws Exception {
        final TorClient client = start(withBridges(newClient(), lines(file)));
        final int step = Integer.getInteger("live.step", 5);
        for(int i = 1; i <= 7; i++) {
            if(i == 4) {
                cutAndRecover(client);
            }
            final int n = i;
            tryTo("IsTor after "+ (n - 1) * step +" minutes", 3, () -> isTor(viaClient(client)));
            if(i < 7) {
                Thread.sleep(step * MINUTE);
            }
        }
    }

    static void outage() throws Exception {
        final TorClient client = start(newClient());
        tryTo("IsTor before", 3, () -> isTor(viaClient(client)));
        cutAndRecover(client);
    }

    /* Drops every packet of this network namespace for 3 minutes (root in it: see run.sh) */
    static void cutAndRecover(TorClient client) throws Exception {
        final String rules = "add table inet live\n"
                + "add chain inet live out { type filter hook output priority 0; policy drop; }\n"
                + "add chain inet live in { type filter hook input priority 0; policy drop; }\n"
                + (TESTNET != null ? "" : "add rule inet live out oifname \"lo\" accept\nadd rule inet live in iifname \"lo\" accept\n");
        final Path f = work.resolve("cut.nft");
        Files.write(f, rules.getBytes(StandardCharsets.US_ASCII));
        if(command("nft", "-f", f.toString()) == null) {
            throw new IOException("nft could not cut the network");
        }
        final long end = System.nanoTime() + TimeUnit.MINUTES.toNanos(Integer.getInteger("live.cut", 3));
        int through = 0;
        try {
            while(System.nanoTime() < end) {
                if(quietly(() -> isTor(viaClient(client, 20_000))) != null) {
                    through++;
                }
                Thread.sleep(5000);
            }
        } finally {
            command("nft", "delete", "table", "inet", "live");
        }
        check("nothing goes through while the network is cut", through == 0, "");
        final long t0 = System.nanoTime();
        final String back = poll(5 * MINUTE, () -> quietly(() -> isTor(viaClient(client, 20_000))));
        check("back within 3 minutes of the network", back != null && ms(t0) < 3 * MINUTE,
                (back == null) ? "not in 5 minutes" : ms(t0) / 1000 +" s");
    }

    /* In a network namespace with nothing in it */
    static void offline() throws Exception {
        newClient().start();
        Thread.sleep(90_000);
        final long tries = count(work.resolve("orchid.log"), "Failed to download current consensus");
        final long lines = count(work.resolve("orchid.log"), "\n");
        check("no network: it keeps trying, not too often", tries >= 3 && tries <= 60, tries +" failures in 90 s");
        check("no network: the log stays small", lines < 1000, lines +" lines");
    }

    static void backoff() throws Exception {
        final TorClient client = newClient();
        // TEST-NET-1: nothing answers there
        client.getConfig().setUseBridges(true);
        client.getConfig().addBridge("192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567");
        final long cpu0 = cpu();
        client.start();
        Thread.sleep(2 * MINUTE);
        final long used = (cpu() - cpu0) / 1_000_000;
        final long warnings = count(work.resolve("orchid.log"), "No bridge could be used");
        check("a bridge that cannot be reached: a few warnings in 2 minutes", warnings >= 1 && warnings <= 9, ""+ warnings);
        check("a bridge that cannot be reached: little CPU time", used < 10_000, used +" ms");
        final long t0 = System.nanoTime();
        client.stop();
        check("stop() returns at once", ms(t0) < 5000, ms(t0) +" ms");
    }

    static void rounds() throws Exception {
        final int[] threads = new int[3];
        TorClient last = null;
        for(int i = 0; i < 3; i++) {
            last = start(newClient());
            last.close();
            Thread.sleep(3000);
            threads[i] = Thread.activeCount();
        }
        check("start and close, three times: no threads left behind", threads[2] <= threads[0], Arrays.toString(threads));
        String message = "started again";
        try {
            last.start();
        } catch(Exception e) {
            message = e.getMessage();
        }
        check("a closed client does not start again", String.valueOf(message).contains("restart"), message);
    }

    static void closeUnstarted() throws Exception {
        final long t0 = System.nanoTime();
        new TorClient().close();
        final long n = Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.isAlive() && !t.isDaemon() && t != Thread.currentThread() && !t.getName().equals("DestroyJavaVM")
                        && !t.getName().startsWith("HTTP-Dispatcher"))   // of the test network's web server
                .count();
        check("close() without start()", ms(t0) < 5000 && n == 0, ms(t0) +" ms, "+ n +" threads that keep the JVM");
    }

    /* CPU time of a large download, for run.sh to compare with and without CGO */
    static void cpuTime() throws Exception {
        final TorClient client = newClient();
        final boolean cgo = !"false".equals(System.getProperty("live.cgo"));
        client.getConfig().setCounterGaloisOnion(cgo);
        start(client);
        final long c0 = cpu();
        final String d = tryTo("download, large, CGO "+ (cgo ? "on" : "off"), 4, () -> download(viaClient(client), LARGE));
        if(d != null) {
            result("INFO", "cpu-"+ (cgo ? "on" : "off"), ""+ (cpu() - c0) / 1_000_000);
        }
    }

    /* For a look by hand: SOCKS on 9150, HTTP CONNECT on 8118 */
    static void serve(String bridges) throws Exception {
        final TorClient client = newClient();
        if(bridges != null) {
            withBridges(client, lines(bridges));
        }
        start(client);
        client.enableSocksListener(9150);
        client.enableHttpTunnelListener(8118);
        out.println("SOCKS 127.0.0.1:9150, HTTP CONNECT 127.0.0.1:8118; Ctrl-C to stop");
        Thread.sleep(Long.MAX_VALUE);
    }

    /*
     * Reads "strace -xx -e trace=connect,sendto,sendmmsg" and says where the
     * check connected to.  rule: "v4", "v6", or a file of bridge lines,
     * which are then the only places it may have gone to.
     */
    static void connects(Path trace, String rule) throws Exception {
        final Set<String> to = new TreeSet<>(), names = new TreeSet<>();
        final Pattern v4 = Pattern.compile("sin_port=htons\\((\\d+)\\), sin_addr=inet_addr\\(\"([^\"]*)\"");
        final Pattern v6 = Pattern.compile("sin6_port=htons\\((\\d+)\\).*?inet_pton\\(AF_INET6, \"([^\"]*)\"");
        for(String line: Files.readAllLines(trace, StandardCharsets.ISO_8859_1)) {
            if(line.contains("connect(")) {
                for(Pattern p: new Pattern[] { v4, v6 }) {
                    final Matcher m = p.matcher(line);
                    if(m.find()) {
                        final int port = Integer.parseInt(m.group(1));
                        final InetAddress a = InetAddress.getByName(unhex(m.group(2)));  // IPv4 of ::ffff:
                        // Port 0: getaddrinfo() sorting its answers; 53: DNS
                        if(port != 0 && port != 53 && (TESTNET != null || !a.isLoopbackAddress())) {
                            to.add(a.getHostAddress());
                        }
                    }
                }
            } else if(line.contains("sendmmsg(") || line.contains("sendto(")) {
                final Matcher m = Pattern.compile("\"((?:\\\\x[0-9a-f]{2}){17,})\"").matcher(line);
                while(m.find()) {
                    final String n = dnsName(unhex(m.group(1)));
                    if(n != null) {
                        names.add(n);
                    }
                }
            }
        }
        if(rule.equals("v4") || rule.equals("v6")) {
            final boolean six = rule.equals("v6");
            // hasIPv6() itself connects there
            to.remove(InetAddress.getByName("2606:4700:4700::1111").getHostAddress());
            to.remove(InetAddress.getByName("2001:4860:4860::8888").getHostAddress());
            final long other = to.stream().filter(a -> a.contains(":") != six).count();
            check("connections only over "+ (six ? "IPv6" : "IPv4"), !to.isEmpty() && other == 0, to.size() +" addresses, "+ other +" of the other family");
            return;
        }
        final Set<String> allowed = new TreeSet<>(), hosts = new TreeSet<>();
        for(String l: lines(rule)) {
            final Matcher u = Pattern.compile("url=https?://([^/:\\s]+)").matcher(l);
            if(u.find()) {
                hosts.add(u.group(1).toLowerCase(Locale.ROOT));
                for(InetAddress a: InetAddress.getAllByName(u.group(1))) {
                    allowed.add(a.getHostAddress());
                }
            } else {
                final Matcher a = Pattern.compile("(?:^|\\s)\\[?([0-9A-Fa-f.:]+?)\\]?:\\d+(?:\\s|$)").matcher(l);
                if(a.find()) {
                    allowed.add(InetAddress.getByName(a.group(1)).getHostAddress());
                }
            }
        }
        final long elsewhere = to.stream().filter(a -> !allowed.contains(a)).count();
        check("connections only to the bridges", !to.isEmpty() && elsewhere == 0, to.size() +" addresses, "+ elsewhere +" elsewhere");
        // A resolver may add the search domain of the network
        final long others = names.stream().filter(n -> hosts.stream().noneMatch(h -> n.equals(h) || n.startsWith(h +"."))).count();
        if(names.isEmpty() && !hosts.isEmpty()) {
            // Asked through a daemon (nscd, systemd-resolved) that strace does not see
            skip("DNS asked only for the bridges' servers", "no DNS question was seen");
            return;
        }
        check("DNS asked only for the bridges' servers", others == 0, names.size() +" names seen, "+ others +" others");
    }

    static String unhex(String s) {
        final Matcher m = Pattern.compile("\\\\x([0-9a-f]{2})").matcher(s);
        final StringBuilder b = new StringBuilder();
        while(m.find()) {
            b.append((char) Integer.parseInt(m.group(1), 16));
        }
        return (b.length() == 0) ? s : b.toString();
    }

    /* The name of the first question, if this is a DNS query */
    static String dnsName(String q) {
        if((q.charAt(2) & 0x80) != 0 || q.charAt(4) != 0 || q.charAt(5) != 1) {
            return null;
        }
        final StringBuilder b = new StringBuilder();
        int i = 12;
        while(i < q.length() && q.charAt(i) != 0) {
            final int n = q.charAt(i);
            if(n > 63 || i + 1 + n > q.length()) {
                return null;
            }
            b.append(b.length() > 0 ? "." : "").append(q, i + 1, i + 1 + n);
            i += n + 1;
        }
        return (b.length() == 0) ? null : b.toString().toLowerCase(Locale.ROOT);
    }

    /* ---- clients ---- */

    static TorClient newClient() throws Exception {
        return newClient(Files.createTempDirectory(work, "data"));
    }

    static TorClient newClient(Path dir) throws Exception {
        Files.createDirectories(dir);
        final TorClient client = new TorClient();
        final TorConfig config = client.getConfig();
        config.setDataDirectory(dir.toFile());
        if(TESTNET != null) {
            config.setEnforceDistinctSubnets(false);
            config.setClientRejectInternalAddress(false);
            config.setTestingTorNetwork(true);
        }
        clients.add(client);
        return client;
    }

    static TorClient withBridges(TorClient client, List<String> lines) {
        client.getConfig().setUseBridges(true);
        for(String l: lines) {
            client.getConfig().addBridge(l);
        }
        return client;
    }

    static TorClient start(TorClient client) throws Exception {
        final long t0 = System.nanoTime();
        client.start();
        try {
            client.waitUntilReady(READY_MS);
        } catch(TimeoutException e) {
            throw new IOException("not ready in 10 minutes: "+ client.getBootstrapPercent() +"% "+ client.getBootstrapMessage()
                    +" "+ failures(client));
        }
        check("ready", true, ms(t0) / 1000 +" s");
        return client;
    }

    static String failures(TorClient client) {
        return client.getBridgeConnectionFailures().toString();
    }

    static List<String> lines(String file) throws IOException {
        final List<String> r = new ArrayList<>();
        for(String l: Files.readAllLines(Paths.get(file))) {
            l = l.trim();
            if(l.isEmpty() || l.startsWith("#")) {
                continue;
            }
            l = l.replaceFirst("(?i)^Bridge\\s+", "");
            r.add(l);
            final Matcher m = Pattern.compile("url=https?://([^/\\s]+)").matcher(l);
            if(m.find()) {
                secrets.add(m.group(1));
            }
        }
        if(r.isEmpty()) {
            throw new IOException("no bridge lines");
        }
        return r;
    }

    /* ---- requests ---- */

    interface Opener {
        Socket open(String host, int port) throws Exception;
    }

    static final class Reply {
        int status;
        long bytes;
        long millis;
        final ByteArrayOutputStream head = new ByteArrayOutputStream();
        String text() {
            return new String(head.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    static Opener viaClient(TorClient client) {
        return viaClient(client, 60_000);
    }

    static Opener viaClient(TorClient client, long timeout) {
        // Each request on circuits of its own, so that a retry has another exit
        return (h, p) -> client.getSocketFactory(StreamOptions.builder().isolationKey("t"+ isolation.incrementAndGet() % 40)
                .timeoutMillis(timeout).build()).createSocket(h, p);
    }

    static Opener viaSocks(int socksPort) {
        return (h, p) -> {
            final Socket s = new Socket("127.0.0.1", socksPort);
            final int r = socksRequest(s, h, p, 1);
            if(r != 0) {
                s.close();
                throw new IOException("SOCKS reply "+ r);
            }
            return s;
        };
    }

    static int socksReply(int socksPort, String host, int port, int command) throws IOException {
        try(Socket s = new Socket("127.0.0.1", socksPort)) {
            return socksRequest(s, host, port, command);
        }
    }

    static int socksRequest(Socket s, String host, int port, int command) throws IOException {
        s.setSoTimeout(150_000);
        final OutputStream o = s.getOutputStream();
        final DataInputStream in = new DataInputStream(s.getInputStream());
        final byte[] user = ("t"+ isolation.incrementAndGet() % 40).getBytes(StandardCharsets.US_ASCII);
        o.write(new byte[] { 5, 1, 2 });
        in.readFully(new byte[2]);
        final ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.write(1); b.write(user.length); b.write(user); b.write(1); b.write('x');
        o.write(b.toByteArray());
        in.readFully(new byte[2]);
        b.reset();
        b.write(5); b.write(command); b.write(0);
        if(host.startsWith("[")) {
            b.write(4);
            b.write(InetAddress.getByName(host).getAddress());
        } else {
            b.write(3); b.write(host.length()); b.write(host.getBytes(StandardCharsets.US_ASCII));
        }
        b.write(port >> 8); b.write(port);
        o.write(b.toByteArray());
        final byte[] r = new byte[4];
        in.readFully(r);
        if(r[1] == 0) {
            final int n = (r[3] == 1) ? 4 : (r[3] == 4) ? 16 : in.readUnsignedByte();
            in.readFully(new byte[n + 2]);
        }
        return r[1] & 0xFF;
    }

    static Opener viaHttp(int port) {
        return (h, p) -> {
            final Socket s = new Socket("127.0.0.1", port);
            s.setSoTimeout(150_000);
            final String auth = java.util.Base64.getEncoder().encodeToString(("t"+ isolation.incrementAndGet() % 40 +":x").getBytes(StandardCharsets.US_ASCII));
            s.getOutputStream().write(("CONNECT "+ h +":"+ p +" HTTP/1.1\r\nHost: "+ h +":"+ p +"\r\nProxy-Authorization: Basic "+ auth
                    +"\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            final String head = readHead(s.getInputStream());
            if(!head.matches("(?s)HTTP/1\\.[01] 200.*")) {
                s.close();
                throw new IOException("HTTP CONNECT: "+ head.split("\r\n")[0]);
            }
            return s;
        };
    }

    static int port(URI u) {
        return (u.getPort() > 0) ? u.getPort() : u.getScheme().equals("https") ? 443 : 80;
    }

    static Reply request(Opener opener, String url, int upload) throws Exception {
        return request(opener, url, upload, "");
    }

    static Reply request(Opener opener, String url, int upload, String headers) throws Exception {
        final URI u = URI.create(url);
        final long t0 = System.nanoTime();
        Socket s = opener.open(u.getHost(), port(u));
        try {
            s.setSoTimeout(120_000);
            if(u.getScheme().equals("https")) {
                final SSLSocket ssl = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault())
                        .createSocket(s, u.getHost().replaceAll("[\\[\\]]", ""), port(u), true);
                final SSLParameters p = ssl.getSSLParameters();
                p.setEndpointIdentificationAlgorithm("HTTPS");
                ssl.setSSLParameters(p);
                ssl.startHandshake();
                s = ssl;
            }
            final OutputStream o = s.getOutputStream();
            final String path = (u.getRawPath().isEmpty() ? "/" : u.getRawPath()) + (u.getRawQuery() == null ? "" : "?"+ u.getRawQuery());
            o.write(((upload > 0 ? "POST " : "GET ") + path +" HTTP/1.1\r\nHost: "+ u.getHost()
                    +"\r\nUser-Agent: curl/8.0\r\nConnection: close\r\n"
                    + (headers.contains("Accept: ") ? "" : "Accept: */*\r\n") + headers
                    + (upload > 0 ? "Content-Type: application/octet-stream\r\nContent-Length: "+ upload +"\r\n" : "")
                    +"\r\n").getBytes(StandardCharsets.US_ASCII));
            final byte[] buffer = new byte[16384];
            new java.util.Random(1).nextBytes(buffer);
            for(int left = upload; left > 0; left -= buffer.length) {
                o.write(buffer, 0, Math.min(left, buffer.length));
            }
            o.flush();
            final InputStream in = s.getInputStream();
            final String head = readHead(in);
            final Reply r = new Reply();
            r.status = Integer.parseInt(head.split(" ")[1]);
            final Matcher m = Pattern.compile("(?im)^content-length:\\s*(\\d+)").matcher(head);
            final long length = m.find() ? Long.parseLong(m.group(1)) : Long.MAX_VALUE;
            int n;
            while(r.bytes < length && (n = in.read(buffer)) >= 0) {
                if(r.head.size() < 65536) {
                    r.head.write(buffer, 0, n);
                }
                r.bytes += n;
            }
            if(length != Long.MAX_VALUE && r.bytes < length) {
                throw new IOException("only "+ r.bytes +" of "+ length +" bytes");
            }
            r.millis = ms(t0);
            return r;
        } finally {
            s.close();
        }
    }

    static String readHead(InputStream in) throws IOException {
        final StringBuilder b = new StringBuilder();
        int c;
        while(b.indexOf("\r\n\r\n") < 0) {
            if((c = in.read()) < 0 || b.length() > 65536) {
                throw new IOException("no HTTP reply");
            }
            b.append((char) c);
        }
        return b.toString();
    }

    static String isTor(Opener o) throws Exception {
        final Reply r = request(o, TESTNET != null ? testBase +"/api/ip" : CHECK_URL, 0);
        return ok(r.status == 200 && r.text().replace(" ", "").contains("\"IsTor\":true"), r.millis +" ms");
    }

    static String download(Opener o, String[] urls) throws Exception {
        Exception last = null;
        for(String url: (TESTNET != null) ? new String[] { testBase +"/data" } : urls) {
            try {
                final Reply r = request(o, url, 0);
                if(r.status == 200 && r.bytes >= 1_000_000) {
                    return String.format(Locale.ROOT, "%.1f MB at %d KB/s", r.bytes / 1e6, r.bytes / Math.max(1, r.millis));
                }
                last = new IOException("HTTP "+ r.status);
            } catch(Exception e) {
                last = e;
            }
        }
        throw last;
    }

    static String upload(Opener o) throws Exception {
        final int n = 10_000_000;
        final Reply r = request(o, TESTNET != null ? testBase +"/up" : UPLOAD_URL, n);
        return ok(r.status == 200, (r.status == 200) ? n / Math.max(1, r.millis) +" KB/s" : "HTTP "+ r.status);
    }

    static com.sun.net.httpserver.HttpServer httpServer() throws IOException {
        final com.sun.net.httpserver.HttpServer s = com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.setExecutor(java.util.concurrent.Executors.newCachedThreadPool(r -> {
            final Thread t = new Thread(r, "live web");
            t.setDaemon(true);
            return t;
        }));
        s.createContext("/", x -> {
            final InputStream in = x.getRequestBody();
            final byte[] b = new byte[65536];
            while(in.read(b) >= 0) { }
            final byte[] body = x.getRequestURI().getPath().equals("/data") ? new byte[4_000_000]
                    : "{\"IsTor\":true}".getBytes(StandardCharsets.US_ASCII);
            x.sendResponseHeaders(200, body.length);
            x.getResponseBody().write(body);
            x.close();
        });
        s.start();
        return s;
    }

    static void startTestnet() throws Exception {
        final List<String> a = new ArrayList<>();
        for(String l: testAuthorities()) {
            a.add("authority "+ l);
        }
        ApplicationProperties.setTrustedDirectoryAuthorities(a.toArray(new String[0]));
        // live.testbase: the web server of another run, for a check in a network namespace
        testBase = System.getProperty("live.testbase");
        if(testBase == null) {
            testBase = "http://127.0.0.1:"+ httpServer().getAddress().getPort();
        }
    }

    static Set<String> testAuthorities() throws IOException {
        final File[] nodes = new File(TESTNET).listFiles();
        Arrays.sort(nodes);
        for(File n: nodes) {
            final Path rc = n.toPath().resolve("torrc");
            final Set<String> found = new java.util.LinkedHashSet<>();
            if(Files.isRegularFile(rc)) {
                for(String l: Files.readAllLines(rc)) {
                    if(l.matches("(Alternate)?DirAuthority .*")) {
                        found.add(l.substring(l.indexOf(' ') + 1).trim());
                    }
                }
            }
            if(!found.isEmpty()) {
                return found;
            }
        }
        throw new IOException("no DirAuthority under live.testnet");
    }

    /* ---- results ---- */

    static String ok(boolean ok, String detail) {
        if(!ok) {
            throw new IllegalStateException(detail);
        }
        return detail;
    }

    /* Passes with what the action returns; null or an exception is a failure, tried again */
    static String tryTo(String what, int times, Callable<String> action) throws InterruptedException {
        String last = "";
        for(int i = 1; i <= times; i++) {
            try {
                final String r = action.call();
                if(r != null) {
                    check(what, true, r + (i > 1 ? " (attempt "+ i +")" : ""));
                    return r;
                }
                last = "no";
            } catch(InterruptedException e) {
                throw e;
            } catch(Exception e) {
                last = e.getClass().getSimpleName() +": "+ e.getMessage();
                e.printStackTrace();
            }
            Thread.sleep(2000);
        }
        check(what, false, last);
        return null;
    }

    static String quietly(Callable<String> action) {
        try {
            return action.call();
        } catch(Exception e) {
            return null;
        }
    }

    static <T> T poll(long millis, Callable<T> c) throws Exception {
        final long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis);
        while(true) {
            final T t = c.call();
            if(t != null || System.nanoTime() >= end) {
                return t;
            }
            Thread.sleep(1000);
        }
    }

    static void check(String what, boolean ok, String detail) {
        result(ok ? "PASS" : "FAIL", what, detail);
    }

    static void skip(String what, String why) {
        result("SKIP", what, why);
    }

    static synchronized void result(String status, String what, String detail) {
        failed |= status.equals("FAIL");
        final String line = status +"\t"+ check +"\t"+ what +"\t"+ scrub(detail);
        out.println("  "+ status +"  "+ what + (scrub(detail).isEmpty() ? "" : "  ("+ scrub(detail) +")"));
        out.flush();
        try {
            Files.write(results, (line +"\n").getBytes(StandardCharsets.UTF_8), StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch(IOException e) {
            out.println("cannot write the results: "+ e.getMessage());
            failed = true;
        }
    }

    /* No addresses, fingerprints or bridges' names in the results, whatever a message says */
    static String scrub(String s) {
        s = (s == null) ? "" : s.replaceAll("[\\t\\r\\n]+", " ");
        for(String x: secrets) {
            s = s.replace(x, "[name]");
        }
        return s.replaceAll("\\b\\d{1,3}(\\.\\d{1,3}){3}\\b", "[address]")
                .replaceAll("(?i)\\b[0-9a-f]{0,4}(:[0-9a-f]{0,4}){3,7}\\b", "[address]")
                .replaceAll("\\b[0-9A-Fa-f]{40}\\b", "[fingerprint]");
    }

    static void logHas(String what, String regex, boolean wanted) throws IOException {
        final String l = logLine(regex);
        // An unwanted line itself stays in the private log
        check(what, (l != null) == wanted, wanted || l == null ? "" : "see orchid.log: /"+ (secrets.isEmpty() ? regex : "...") +"/");
    }

    static String logLine(String regex) throws IOException {
        final Pattern p = Pattern.compile(regex);
        try(java.util.stream.Stream<String> s = Files.lines(work.resolve("orchid.log"), StandardCharsets.ISO_8859_1)) {
            return s.filter(l -> p.matcher(l).find()).findFirst().orElse(null);
        }
    }

    static long count(Path file, String text) throws IOException {
        if(!Files.exists(file)) {
            return 0;
        }
        try(java.util.stream.Stream<String> s = Files.lines(file, StandardCharsets.ISO_8859_1)) {
            return s.filter(l -> text.equals("\n") || l.contains(text)).count();
        }
    }

    /* ---- helpers ---- */

    static void watchdog(long millis) {
        daemon(() -> {
            try {
                Thread.sleep(millis);
            } catch(InterruptedException e) {
                return;
            }
            for(Map.Entry<Thread, StackTraceElement[]> t: Thread.getAllStackTraces().entrySet()) {
                System.err.println(t.getKey());
                for(StackTraceElement e: t.getValue()) {
                    System.err.println("\tat "+ e);
                }
            }
            result("FAIL", "ran to its end", "stopped after "+ millis / MINUTE +" minutes; threads in orchid.log");
            Runtime.getRuntime().halt(1);
        });
    }

    static void daemon(Runnable r) {
        final Thread t = new Thread(r, "live");
        t.setDaemon(true);
        t.start();
    }

    static String read(Path p) throws IOException {
        return Files.exists(p) ? new String(Files.readAllBytes(p), StandardCharsets.US_ASCII).trim() : null;
    }

    /* The output of a command, or null if it is not there or fails */
    static String command(String... c) throws InterruptedException {
        try {
            final Process p = new ProcessBuilder(c).redirectErrorStream(true).start();
            p.getOutputStream().close();
            final String s = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            return (p.waitFor() == 0) ? s : null;
        } catch(IOException e) {
            return null;
        }
    }

    static void deleteTree(Path dir) throws IOException {
        try(java.util.stream.Stream<Path> s = Files.walk(dir)) {
            s.sorted(Collections.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }

    static int freePort() throws IOException {
        try(java.net.ServerSocket s = new java.net.ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return s.getLocalPort();
        }
    }

    static long cpu() {
        return ((com.sun.management.OperatingSystemMXBean)
                java.lang.management.ManagementFactory.getOperatingSystemMXBean()).getProcessCpuTime();
    }

    static long ms(long t0) {
        return (System.nanoTime() - t0) / 1_000_000;
    }

    /* A key of client authorization, in the base32 of Tor's files */
    static final class KeyPairX25519 {
        final String publicBase32;
        final String privateBase32;

        KeyPairX25519() throws Exception {
            final java.security.KeyPair k = java.security.KeyPairGenerator.getInstance("X25519").generateKeyPair();
            final BigInteger u = ((java.security.interfaces.XECPublicKey) k.getPublic()).getU();
            final byte[] pub = new byte[32], big = u.toByteArray();
            for(int i = 0; i < Math.min(32, big.length); i++) {
                pub[i] = big[big.length - 1 - i];
            }
            publicBase32 = base32(pub);
            privateBase32 = base32(((java.security.interfaces.XECPrivateKey) k.getPrivate()).getScalar().get());
        }

        static String base32(byte[] data) {
            final StringBuilder b = new StringBuilder();
            int bits = 0, n = 0;
            for(byte x: data) {
                bits = (bits << 8) | (x & 0xFF);
                n += 8;
                while(n >= 5) {
                    b.append("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".charAt((bits >> (n - 5)) & 31));
                    n -= 5;
                }
            }
            if(n > 0) {
                b.append("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".charAt((bits << (5 - n)) & 31));
            }
            return b.toString();
        }
    }
}
