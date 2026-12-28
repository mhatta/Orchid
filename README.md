Orchid
======
[![CI](https://github.com/mhatta/Orchid/actions/workflows/ci.yml/badge.svg)](https://github.com/mhatta/Orchid/actions/workflows/ci.yml)
[![Android](https://github.com/mhatta/Orchid/actions/workflows/android.yml/badge.svg)](https://github.com/mhatta/Orchid/actions/workflows/android.yml)
[![Maven Central](https://img.shields.io/maven-central/v/org.mhatta/orchid)](https://central.sonatype.com/artifact/org.mhatta/orchid)
[![javadoc](https://javadoc.io/badge2/org.mhatta/orchid/javadoc.svg)](https://javadoc.io/doc/org.mhatta/orchid)
[![Debian](https://img.shields.io/debian/v/orchid/unstable)](https://tracker.debian.org/pkg/orchid)
[![Java 8+](https://img.shields.io/badge/Java-8%2B-blue)](#)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue)](LICENSE)

Orchid is a Tor client implementation and library written in pure Java.  Orchid's strength is that it can be used to Tor-ify Java and JVM applications with near transparency.

It was written from the Tor specification documents, which are available [here](https://spec.torproject.org/).

Orchid targets Java 8 bytecode and builds and runs on current JDKs (tested with JDK 21).

Orchid speaks the current Tor protocols: link protocols 4 and 5, ntor circuit
handshakes (CREATE2 and EXTEND2; the obsolete TAP handshake is not implemented),
authenticated SENDMEs for circuit flow control ([proposal 289](https://spec.torproject.org/proposals/289-authenticated-sendmes.html)),
microdescriptors without legacy TAP keys, and **version 3 onion services** (`.onion`
addresses of 56 characters), implemented from [rend-spec v3](https://spec.torproject.org/rend-spec/)
including client authorization (restricted discovery).  Version 2 onion services were
removed from the Tor network in 2021 and are no longer supported.

As Tor does, Orchid uses **congestion control** (TOR_VEGAS,
[proposal 324](https://spec.torproject.org/proposals/324-rtt-congestion-control.html)),
negotiated in the **ntor-v3** handshake
([proposal 332](https://spec.torproject.org/proposals/332-ntor-v3-with-extra-data.html))
with every hop that supports it (since 2.11.0; 2.10.0 used it with exits
only) and with onion services that offer it, with XON/XOFF stream flow
control that advises the application's read rate; runs the client side of
the **padding machines of onion service circuits**
([proposal 302](https://spec.torproject.org/proposals/302-padding-machines-for-onion-clients.html));
and sends RELAY_EARLY cells as Tor does.  Since 3.1.0 it encrypts relay
cells with **Counter Galois Onion** (CGO,
[proposal 359](https://spec.torproject.org/proposals/359-cgo-redux.html))
with every hop that supports it, as Tor (since 0.4.9.12) and Arti do, and
fetches the consensus as a **diff** from the one it has where the directory
cache offers one.  Like Tor, it refuses to carry
streams while the network requires protocols of clients that it lacks
(since 3.0.0; `TorConfig#setRequireClientProtocols(false)` turns that off,
and `TorClient#getMissingRequiredProtocols()` says what is missing).

Where plain bridges are blocked, Orchid reaches bridges through
**WebTunnel** (since 3.0.0), the pluggable transport that looks like a visit
to a web site, and **obfs4** (since 3.3.0), which looks like random bytes,
both in pure Java; see [Bridges](#bridges) below.  Since 3.6.0 an
application can ask the Tor Project for bridges from within
([Moat](#bridges-from-moat)), as Tor Browser does.

Since 3.5.0 Orchid sends the streams of exit circuits over **conflux** sets
([proposal 329](https://spec.torproject.org/proposals/329-traffic-splitting.html)),
two circuits to one exit linked into one, as Tor does by default, and
solves the **proof of work** puzzle of onion services under attack
([proposal 327](https://spec.torproject.org/proposals/327-pow-over-intro.html))
with the separate `orchid-pow` module (see
[Onion services that ask for proof of work](#onion-services-that-ask-for-proof-of-work)).

Of the pluggable transports Orchid has WebTunnel and obfs4, not Snowflake or
meek (others can be plugged in through
`com.subgraph.orchid.transport.Transport`).  Relays and network observers can
therefore tell an Orchid client from a Tor client, and there are far fewer
Orchid users to blend in with: the anonymity set is smaller than Tor's.  Use
Tor Browser where that matters.

| Difference from Tor | Who can see it |
|---|---|
| TLS ClientHello of the Java platform (JSSE, or Conscrypt on Android) | the network, censors, the guard |
| No proof of work for onion services without `orchid-pow` on the class path | onion services under attack |

## How can Orchid be used?

Orchid can be used as a standalone client where [the canonical Tor](https://www.torproject.org/) would otherwise be used.  Orchid acts as a SOCKS5 proxy.

Orchid can also be used as a library by any application running on the JVM. This is what Orchid was really designed for and this is the recommended way to use it. Orchid can be used as a library in any Java application, or any application written in a language that compiles bytecode that will run on the Java virtual machine, e.g. JRuby, Clojure, Scala...

## How to build

Orchid uses [Gradle](https://gradle.org/) (8.x) as its build system.

```
gradle build
```

will compile, run the unit tests and produce the JARs in the `build/libs` directory:

* `Orchid-<version>.jar`, the library and standalone client.  It has no dependencies.
* `Orchid-<version>-demo.jar`, the example programs in `src/demo` (`com.demo`), which
  need commons-io and jsoup.  `gradle runDemo` runs `OrchidDemo`.

`gradle fatJar` produces `Orchid-<version>-all.jar`, a JAR to run Orchid as a standalone
client with `java -jar`.  (Since the library has no dependencies, it is the same as the plain JAR.)

`gradle xmlrpcJar` produces `Orchid-<version>-xmlrpc.jar`, the transport for
[Apache XML-RPC](https://ws.apache.org/xmlrpc/) clients in `src/xmlrpc`
(`com.subgraph.orchid.xmlrpc`).  It is no longer part of the library: Apache XML-RPC is
unmaintained, and its client deserializes Java objects sent by the server
([CVE-2019-17570](https://nvd.nist.gov/vuln/detail/CVE-2019-17570)), so use it only with
servers you trust.

If you cannot reach Maven Central, drop the jars needed into `lib/` (see [`lib/README.md`](lib/README.md)).

The version comes from the git tag (`git describe`): a build of the commit tagged
`v2.0.0` is version `2.0.0`, and a later commit builds as, for example,
`2.0.0-3-g1234abcd`.  There is no version number to edit in the source; to make
a release, tag the commit (`git tag -a v2.0.1`) and build it.

You may find prebuilt JARs in [Releases](https://github.com/mhatta/Orchid/releases).

## How to run

To start the Orchid SOCKS5 proxy, perform the following:

```
java -jar Orchid-<version>-all.jar
```

To test Orchid, you can tell your web browser to use Orchid as a SOCKS5 proxy (the default listening port is `9150`, on the loopback address `127.0.0.1` only; `TorConfig#setSocksListenAddress()` changes the address, but do not expose the port to other hosts unless you mean to run an open proxy) - however it is important to note that Orchid + your browser is **NOT** a secure replacement for [Tor Browser](https://www.torproject.org/download/), which has many other enhancements beyond Tor.

For example, with Mozilla Firefox, by default, DNS lookups are not sent over a configured SOCKS5 proxy. You can change this potentially de-anonymizing default configuration by going to the URL `about:config` and setting the property `network.proxy.socks_remote_dns` to `true` (this is already done in the Tor Browser).

### Stream isolation and SOCKS authentication

As in Tor (IsolateSOCKSAuth), streams that come with different SOCKS
credentials never share a circuit, to an exit or to an onion service: the
SOCKS 5 user name and password (RFC 1929), or the SOCKS 4 user id, select
the circuits.  A browser can thus keep its tabs or sites apart by using a
different user name for each.  Streams without credentials share their own
circuits.

`TorConfig#setSocksPassword()` makes the SOCKS port require a password: SOCKS 5
clients must then authenticate with it (any user name), and SOCKS 4 clients
are refused.  Applications that use Orchid as a library can isolate streams
too, with `TorClient#openExitStreamTo(host, port, isolationKey)` or
`TorClient#getSocketFactory(isolationKey)`.  At most 64 isolation keys can
have circuits or waiting streams at once; past that, when no idle group can be
closed, the stream is refused with an `IsolationLimitException` (since 3.4.0; the cause of
the `ConnectException` from the socket factory).

`TorConfig#setSocksPasswords(Map)` (since 2.9.0) sets a password for each
named application, any of which the ports accept: each application then has
circuits of its own, so that it cannot ride on another's circuits or learn
from their timing which hosts it went to, and its requests are counted
separately (see below).  The passwords, the profiles and the isolation
options are read for each request, so they can be changed while the client
runs.

Applications that look host names up themselves and then give Orchid only an
address leak those names to the local network's DNS.  Orchid logs a warning
for such requests (`WarnUnsafeSocks`, on by default) and refuses them with
`TorConfig#setSafeSocks(true)`: SOCKS 4, SOCKS 5 with an address, and, unlike
Tor, host names or CONNECT authorities that are address literals.
`TorClient#getProxyStatistics()` (since 2.9.0) counts them, in total and by
profile, so that an application can tell which of its clients do it.

Clients that cannot send credentials, such as apps that follow the Wi-Fi
proxy setting of Android, would all share the same circuits.
`TorConfig#setIsolateDestAddr(true)` (Tor's IsolateDestAddr) gives every
destination host circuits of its own, on the SOCKS and HTTP tunnel ports, in
addition to any isolation by credentials.  It costs a circuit per host: the
first connection to a host waits for one, and when the limit of isolation
groups is reached, the idle group used longest ago is closed.

### HTTP CONNECT

For applications and settings that can use only an HTTP proxy, such as the
Wi-Fi proxy setting of Android, `TorClient#enableHttpTunnelListener(port)`
opens an HTTP tunnel port (Tor's HTTPTunnelPort).  It serves only
`CONNECT`, which clients use for `https://` URLs; plain HTTP requests are
refused with "405 Method Not Allowed".  The port listens on the same address
as the SOCKS port and requires the same password, if one is set.  The user
name and password of a `Proxy-Authorization: Basic` header isolate streams as
SOCKS 5 credentials do, and the same credentials select the same circuits on
both ports.

## Using the dashboard

Orchid also includes a "dashboard" feature to observe information about the internal state of Tor. To start the dashboard, set the following property when the JAR is run like:

```
java -Dcom.subgraph.orchid.dashboard.port=10000 -jar Orchid-<version>-all.jar
```

To access the dashboard, just connect to the port (for this example `10000`) with netcat.  The dashboard has no
authentication and listens on 127.0.0.1 only; on Android, where every app can reach that address, it does not start
unless `com.subgraph.orchid.dashboard.allowOnAndroid` is set to `true` (for a debug build).

## Connecting to onion services

Any v3 onion address can be used as a SOCKS5 destination.  For services that use
client authorization (restricted discovery), register the client's x25519 private
key with the configuration, using the key encoding of Tor's `ClientOnionAuthDir` files:

```java
TorConfig config = client.getConfig();
config.addOnionClientAuth("xxxx...xxxx.onion", "<52 character base32 private key>");
```

### Onion services that ask for proof of work

An onion service under attack may ask clients to solve a puzzle (Equi-X)
before it answers; Tor 0.4.8 and later do it, and the service serves those
who do first.  Since 3.5.0 Orchid solves it when a solver is on the class
path: the `orchid-pow` artifact, a pure Java port of Equi-X and HashX,
licensed under the LGPL 3.0 (as tevador's original), apart from the
BSD-licensed `orchid` jar so that applications that do not want it need not
take it.

```groovy
dependencies {
    implementation 'org.mhatta:orchid:3.6.1'
    implementation 'org.mhatta:orchid-pow:3.6.1'
}
```

The effort follows the service's suggestion and Tor's rules for retries,
up to `OnionServicePowMaxEffort` (10000 by default, as Tor's; 0 never
solves).  The time a puzzle takes grows with the effort, and is longer on
a phone than on a desktop.  Another solver can be given with
`TorConfig#setOnionServicePowSolver()` (`com.subgraph.orchid.pow.PowSolver`).

### Checking onion services

Since 3.5.0 a failed stream to an onion service is an
`OnionServiceConnectException` (a subclass of `OpenFailedException`, the
cause of the socket factory's `ConnectException`), whose `getStage()` says
where it failed: a bad address, no descriptor (`DESCRIPTOR_NOT_FOUND`, or
`DESCRIPTOR_UNREACHABLE` when no directory answered), a descriptor for
other clients (`CLIENT_AUTHORIZATION_REQUIRED`, `CLIENT_AUTHORIZATION_FAILED`),
the introduction, the rendezvous, or the stream, which the service ended
with `getEndReason()`: tor's services answer DONE (6) for a port they do not
have, and MISC (1) as a rule, but also INTERNAL (10), when the server behind
a port is down.  When the time runs out instead, the `TimeoutException` is an
`OnionServiceTimeoutException` (since 3.6.0), whose `getStep()` says what
Orchid was waiting for.  A subdomain (`www.example.onion`) reaches the same
service as its address (since 3.6.0; refused before).
`getSocksExtendedError()` gives the code Tor's ExtendedErrors would send.

`TorClient#getOnionServiceInfo(onion, timeoutMillis)` (or, to fetch it anew,
`getOnionServiceInfo(onion, true, timeoutMillis)`, since 3.6.0) reads a service's
descriptor without opening a circuit to it: single onion service, client
authorization, introduction points, congestion control, proof of work.

## How to use as a library

Releases from 2.4.0 on are on Maven Central:

```groovy
dependencies {
    implementation 'org.mhatta:orchid:3.6.1'
}
```

```xml
<dependency>
  <groupId>org.mhatta</groupId>
  <artifactId>orchid</artifactId>
  <version>3.6.1</version>
</dependency>
```

The jar has no dependencies and runs on Java 8 and later.  Older forks of
Orchid, such as `org.bitcoinj:orchid`, contain the same packages
(`com.subgraph.orchid`): do not put both on the classpath.  Exclude the old
one if another dependency brings it in.  Gradle detects the conflict by
itself; with Maven, add an `<exclusion>` for `org.bitcoinj:orchid`.

The Orchid Tor client exposes a SocketFactory that can be used within a JVM application. The Android sample in [samples/android](samples/android) shows one way to use it, and [this Stack Overflow discussion](https://stackoverflow.com/questions/29171643/java-tor-lib-how-to-setup-orchid-tor-lib-with-java) has more examples.

The `com.subgraph.orchid.http` package (`TorRequest`, `TorGetRequest`,
`TorPostRequest`) is deprecated since 3.2.0: use an HTTP client of your
choice with Orchid's socket factory.  Since 3.2.0 it no longer repeats a
POST, nor a request that the server answered with a client error.

### Options from a file, bridge lines, timeouts

Applications that keep Orchid's options in a file, such as the I2P plugin,
can apply them with `TorConfigProperties` (since 2.11.0): a properties file
(`circuitBuildTimeout=60 seconds`) or a torrc-like file (`UseBridges 1`,
`Bridge ...`), with Tor's option names in any case.  Unknown and bad options
are returned as a list to log.

```java
List<String> problems = TorConfigProperties.apply(client.getConfig(), properties);
```

Since 3.2.0 a configuration can be written back in the same form,
`TorConfigProperties.toProperties(config, false)` (only what differs from
the defaults) or `writeTorrc(config, writer, true)`, and
`TorConfigProperties.getOptions()` describes each option, with its name, a
one-sentence description, its default, and whether it is a secret to mask
(bridge lines, the SOCKS password), for a settings page.  The file holds
those secrets: make it readable by its owner only.  Since 3.3.0 a value
with a line break, which would come back as another option, is refused,
both when it is set and when it is written.

`TorConfig#addBridge(String)` takes a bridge line as BridgeDB gives it,
transport and arguments included (see [Bridges](#bridges)).  The sockets of
the socket factory honour `setSoTimeout()`, and so do streams
(`Stream#setReadTimeout()`).

Since 3.1.1 the timeout of `Socket#connect(SocketAddress, int)` bounds the
whole opening of a stream, retries on other circuits included, and so does
`TorClient#openExitStreamTo(host, port, isolationKey, timeoutMillis)`.
Without one, a stream is given up after 2 minutes, as Tor's `SocksTimeout`.
A name that 3 exit relays cannot resolve fails at once, as in Tor, rather
than being retried for as long as the application waits.  Since 3.2.0
streams to onion services keep to the timeout too, and a caller waiting for
an onion service can be interrupted; a rendezvous circuit that opens after
its caller gave up serves the next stream.

### Name lookups and IPv6

`TorClient#resolve(host, isolationKey, timeoutMillis)` (since 3.2.0) asks an
exit relay for the addresses of a name (RELAY_RESOLVE), so that the name
never reaches the local DNS, and the SOCKS port answers Tor's RESOLVE
command (0xF0) the same way.  Address literals are answered without asking.
Since 3.3.0, internal addresses in the exit's answer (127.0.0.1,
192.168.0.0/16, ::1, fc00::/7 and the like) are dropped, as Tor drops
them, so that a site cannot point its name into the device or its LAN; an
answer of internal addresses only is a failed lookup.

Since 3.2.0 streams can go to IPv6 addresses (`"[2001:db8::1]"`, SOCKS 5
addresses of type 4, `CONNECT [2001:db8::1]:443`) through exits whose IPv6
policy allows the port, and Orchid tells such exits in BEGIN that it
accepts IPv6, as Tor does with its default `IPv6Traffic`.
`TorConfig#setIPv6Traffic(false)` turns both off.

Since 3.4.0 Orchid can also reach its guards and directories over IPv6,
with Tor's options and defaults: `ClientUseIPv4 1`, `ClientUseIPv6 1`,
`ClientPreferIPv6ORPort auto` (`TorConfig#setClientUseIPv4()`,
`setClientUseIPv6()`, `setClientPreferIPv6ORPort()`).  With the defaults
it keeps using IPv4, as Tor does.  `ClientPreferIPv6ORPort 1` uses the
IPv6 ORPort of relays that have one, and `ClientUseIPv4 0` makes Orchid
IPv6-only, for IPv6-only networks without NAT64 (464XLAT); then only
relays with an IPv6 ORPort are chosen as guards.  Orchid does not find out
by itself which families the network has: an application that knows
(Android's `LinkProperties`, say) sets the options.  Before 3.4.0 Orchid
connected to relays over IPv4 only.

### Choosing the exit, and which circuit a stream went over

`StreamOptions` (since 3.5.0) says how one stream is to be opened:

```java
StreamOptions o = StreamOptions.builder()
        .exitCountries("de", "nl")   // or .exitFingerprint("$ABCD...")
        .freshCircuit()              // a circuit no other stream uses
        .timeoutMillis(30000)
        .build();
Socket s = client.getSocketFactory(o).createSocket("example.com", 443);
CircuitInfo info = client.getCircuitInfo(s);   // the path, exit first to last
```

`TorClient#openExitStreamTo(host, port, options)` and
`resolve(host, options)` take the same options; `ResolveResult#getExit()`
names the exit that answered, and with `reportInternalAnswers()`
`getInternalAddresses()` gives the internal addresses it would otherwise
drop.  A request whose exit no relay can be fails at once, rather than
leaving from another exit.  A relay pinned by fingerprint need not have
the Exit flag, as with Tor's ExitNodes.  When the exit asked for cannot be
reached, the pauses between attempts grow to 10 seconds (since 3.6.1).
`InternalAddresses` says which addresses Orchid treats as internal.

When exits fail three times to reach a destination, the stream fails, as
with Tor, and `OpenFailedException#getEndReason()` gives the reason of the
last one (`RelayCell.REASON_*`; -1 if no exit gave any).  With the socket
factory, the `OpenFailedException` is the cause of the `ConnectException`.
A server that refuses connections is mostly MISC (1), not CONNECTREFUSED
(3): tor's exits lose the error.  Before 3.6.1 Orchid tried again on MISC
until the time was up, and gave no reason.

Since 3.5.0 a literal `null` as third argument of
`openExitStreamTo(host, port, null, timeout)` or `resolve(host, null, ...)`
is ambiguous: write `(String) null`.

### Conflux

With congestion control (on by default), Orchid keeps conflux sets built in
advance once applications use exit streams, as Tor does, and new exit
streams take them first; without one they use ordinary circuits.  Each set
is two circuits to one exit that supports conflux, through other guards and
middle relays; the cells of the streams go over the faster circuit and are
put back in order.  `ConfluxEnabled` (auto: as the consensus says, on) and
`ConfluxClientUX` (`throughput`, `latency`, `throughput_lowmem`,
`latency_lowmem`) are Tor's options.  `CircuitInfo#getConfluxLegs()` gives
the paths of the other circuits of a stream's set.  Onion services do not
use conflux, in Tor either.

### Connecting to relays

When a relay cannot be reached over the address family chosen first,
Orchid tries its other ORPort, if it has one and the options allow that
family (since 3.5.0): with the defaults, an IPv4 address that cannot be
reached is followed by the relay's IPv6 address.  Bridges keep to their
bridge line.

### Stopping a client

`TorClient#stop()` closes the ports, the circuits and the connections and
stops every thread of the client; `awaitTermination(timeout, unit)` waits
for the threads to end.  `TorClient` is `AutoCloseable` since 3.2.0:
`close()` does both, waiting up to 10 seconds, for try-with-resources and
for applications that start and stop clients repeatedly.  A stopped client
cannot be started again; create a new one.  A client that was never started
can be closed as well (since 3.3.0; 3.2.0 left a thread of it running).

### Logging

Orchid logs to standard error by default since 3.2.0 (before, to standard
output), so that a program that writes its results to standard output, such
as an MCP server on stdio, is not disturbed.  `Logger.setHandler()` sends
the log elsewhere; `ConsoleLogHandler.STDOUT` restores the old behaviour.

### Circuits, relays and streams

`TorClient#getCircuits()` and `getGuardInfo()` return snapshots for a
circuit view: the path of each circuit as `RelayInfo` (fingerprint,
nickname, country, and since 3.2.0 address and port, version, consensus
bandwidth and flags), and since 3.2.0 its streams as `StreamInfo`
(destination, age, bytes).  Relays and destinations tell who the user is
and what the user visits: show them, but do not log them; the `toString()`
of these classes leaves them out.


### Bridges

Bridges are used with `TorConfig#setUseBridges(true)` and a bridge line
each, as [bridges.torproject.org](https://bridges.torproject.org/) gives
them:

```java
TorConfig config = client.getConfig();
config.setUseBridges(true);
config.addBridge("192.0.2.1:443 4A2F8C1E9B7D3A5F6E0C2B4D8A1F3E5C7B9D0A2E");
config.addBridge("webtunnel [2001:db8::1]:443 4A2F8C1E9B7D3A5F6E0C2B4D8A1F3E5C7B9D0A2E "
        + "url=https://example.com/secret-path ver=0.0.1");
config.addBridge("obfs4 192.0.2.2:443 4A2F8C1E9B7D3A5F6E0C2B4D8A1F3E5C7B9D0A2E "
        + "cert=... iat-mode=0");
```

* **Plain bridges** are reached directly, over IPv4 or (since 3.4.0) IPv6:
  a bridge is reached at the address of its line, whatever
  `ClientUseIPv4` and `ClientUseIPv6` say, as in Tor.
* **WebTunnel bridges** (since 3.0.0) are reached through
  `com.subgraph.orchid.transport.WebTunnelTransport`, which is built in: TLS
  to the HTTPS server of `url=`, checked against the platform's certificate
  authorities and the host name (or only against the pinned chain of
  `cert=`, as the reference client does), an HTTP upgrade to the path, and
  the Tor link inside.  `servername=` and `addr=` are read as well.  The address of the line is a placeholder.  The server's name
  is looked up with the system's resolver (within the connection's timeout,
  since 3.1.0) and sent as the TLS server name, so the network sees which
  site is visited, but not the path, the bridge's secret.  The system's
  lookup usually goes to the network's DNS server in the clear, where a
  censor can block it; on Android, Private DNS keeps it from the network.
  To use other certificate authorities (an old Android release without a
  current root, say), or another resolver (DNS over HTTPS, say; since
  3.1.0), register `new WebTunnelTransport(trustManager, resolver)` with
  `TorConfig#registerTransport()`.
* **obfs4 bridges** (since 3.3.0) are reached through
  `com.subgraph.orchid.transport.obfs4.Obfs4Transport`, built in and in pure
  Java: the handshake hides its keys with Elligator 2, the frames are
  encrypted (NaCl secretbox) and their lengths masked, and the padding
  follows the distribution the bridge seeds, as with obfs4proxy and
  lyrebird; `iat-mode=1` and `2` add their timing.  `cert=` and `iat-mode=`
  are required, as in the reference client.  It is tested against
  obfs4proxy (unit tests, and a bridge of the chutney network).  obfs4 hides
  what the connection is, not that it is there: a censor that allows only
  protocols it recognizes can still block it, and bridges handed out
  publicly are enumerated and blocked in some countries.
* **Other transports** (Snowflake, meek) are not built in: their bridges
  are skipped with a warning, unless the application registers a
  `Transport` for them.
* **Lines that cannot work are left out** when they are loaded, with a
  warning: a transport that is not registered, or a WebTunnel line without
  a usable `url=` (bridges.torproject.org sometimes hands out one with an
  empty `url=`).  `TorClient#getUnusableBridges()` counts them.
* **Keep the fingerprint**: without one, Orchid trusts whatever relay
  answers at the bridge's address, which a censor on the path can
  impersonate.  `TorClient#getBridgesWithoutFingerprint()` (since 3.0.0)
  counts such lines, for applications that do not show Orchid's log.
* **Why the bridges cannot be reached**: `TorClient#getBridgeConnectionFailures()`
  (since 3.1.1) counts the failed connections since the last one that
  succeeded, by reason (`BridgeConnectionFailure`: the name lookup of the
  transport, the connection, the transport, a timeout, the link
  handshake), without addresses, so that an application can tell the user
  what to try.
* **When no bridge can be reached**, Orchid asks the bridges for their
  descriptors again after 5 seconds, then after twice as long each time, up
  to 5 minutes (since 3.3.0; 3.2.0 gave up on them, and its circuit
  builders retried without a pause).  When no directory can be reached at
  all, the consensus and descriptors are asked for again every five
  seconds (since 3.3.0; 3.1.1 and 3.2.0 asked again at once, in a loop).

### Bridges from Moat

Where bridges.torproject.org is blocked too, `MoatClient` (since 3.6.0)
asks for bridges as Tor Browser's Connection Assist does: Moat, the Tor
Project's service, says which transports work in a country and gives lines
for them.  The connection goes to a web site on the same content delivery
network, the front (domain fronting, by meek), and TLS to
bridges.torproject.org runs inside.

```java
MoatClient moat = new MoatClient();
try {
    MoatSettings settings = moat.requestSettings(null);   // or a country, "cn"
    for(String line: settings.getBridgeLines()) {
        config.addBridge(line);
    }
    config.setUseBridges(!settings.getBridgeLines().isEmpty());
} catch(MoatException e) {
    // e.getReason(): UNREACHABLE, UNKNOWN_COUNTRY, NO_TRANSPORT ...
}
```

* **It does not go through Tor, and Orchid never does it by itself.**  The
  delivery network and Moat learn the user's address; whoever watches the
  network sees a visit to the front, with Java's TLS handshake rather than a
  browser's.  Ask the user first.
* No settings (`getSettings().isEmpty()`) means that Moat knows of no need
  for bridges there.  `UNKNOWN_COUNTRY` and `NO_TRANSPORT` are answers too:
  `requestDefaults()` gives bridges to try then, and `requestBuiltin()` the
  public ones of Tor Browser.
* The requests block, for two minutes at most (`setTimeout()`), and
  `cancel()` ends them from another thread.
* The fronts change every year or so.  Orchid has those of Tor Browser at
  the time of its release (`MoatClient.DEFAULT_FRONTS`); an application that
  can update them gives its own, in the form of Tor Browser's setting
  `bridgedb_targets`: `MoatFront.parse("https://reflector.example|front.example+other.example")`.
* Lines that Orchid could not use (another transport than asked for, no
  fingerprint, a WebTunnel line without a `url=`) are left out.

### The clock

Tor needs the clock right to within about an hour: further out, the
consensus seems expired or not yet valid, and obfs4 bridges refuse the
handshake.  Since 3.4.0 `TorClient#getClockSkew()` tells how far the local
clock seems to be from the relays', in seconds (positive if it is ahead),
from the time relays send when a connection opens, and Orchid warns in its
log, at most once an hour, when it is more than an hour off.  Each relay
counts once, and the value stays empty until three different relays have
been reached directly, so that a single relay, such as the only bridge,
cannot make Orchid tell the user to change the clock.  With one or two
bridges it therefore stays empty, and through obfs4 bridges nothing is
learned anyway when the clock is that far off, since no connection
completes.  An application may then suggest checking the clock when
obfs4 bridges keep failing.

### Traffic counters

`TorClient#getTrafficInfo()` returns how many bytes the client has sent and
received since it was created, for a data usage or bandwidth display:

```java
TrafficInfo t = client.getTrafficInfo();
t.getBytesRead();          // cells received from relays
t.getBytesWritten();       // cells sent to relays
t.getStreamBytesRead();    // data of the applications' streams
t.getStreamBytesWritten();
```

The first pair counts everything Orchid exchanges with relays, directory
downloads and circuit building included, but not the TLS and TCP/IP
overhead.  The second counts only the data of streams opened through the
SOCKS or HTTP CONNECT port, the socket factory or `openExitStreamTo()`.
The counters only grow; for a rate, take two snapshots and divide the
difference by the time between them.

## Using Orchid on Android

Orchid targets Android 7.0 (API level 24) and later as a library; Android
support is still being completed and tested.  [samples/android](samples/android)
is a small app that does all of the following.  An app that embeds it should:

* **Set the data directory** before `start()`: the default, `~/.orchid`, does
  not exist on Android, and `start()` fails without a usable data directory.
  Use a folder that is not backed up:

  ```java
  TorClient client = new TorClient();
  client.getConfig().setDataDirectory(new File(context.getNoBackupFilesDir(), "orchid"));
  client.start();
  ```

* **Bundle a geoip database** as the classpath resource
  `/com/subgraph/orchid/geoip/geoip` if node filters name countries; otherwise
  `start()` refuses them (see below).
* **Send the log to logcat** with `Logger.setHandler()`; the javadoc of
  `LogHandler` has an example.  `SafeLogging` (on by default) keeps stream
  destinations out of the log, and the addresses of the guards and bridges
  Orchid connects to (and of the device, which Android's socket errors
  name).  Logcat can still be read with adb and in bug reports, so a
  release build should forward warnings at most.
* **Report network changes** with `client.notifyNetworkChanged()`, from a
  `ConnectivityManager.NetworkCallback`.
* **Let Orchid rest when unused.**  After `DormantClientTimeout` without a
  stream request (24 hours by default, as in Tor; at least 10 minutes),
  Orchid becomes dormant: it builds no circuits in advance, downloads no
  directory information, closes the circuits no stream uses and asks its
  guards to stop padding.  The next request wakes it up.  On a phone a
  shorter timeout saves battery:

  ```java
  client.getConfig().setDormantClientTimeout(30, TimeUnit.MINUTES);
  ```

  `client.setDormant(true)` makes it dormant at once (when the user pauses
  the app, say), `setDormant(false)` wakes it up ahead of use, and a
  `DormantListener` is told of each change, for the foreground notification.
  Circuits built in advance and never used are closed after half to all of
  `CircuitIdleTimeout` (30 to 60 minutes by default) in any case, so that
  the connection to the guard can close.
  `TorConfig#setConnectionPadding(false)` asks the guards never to pad
  (Tor's `ConnectionPadding 0`), for metered networks; padding blurs the
  connection records ISPs keep, so leave it on otherwise.
* **Keep host names off the device's DNS** with HTTP clients that resolve
  names themselves, such as OkHttp: use `torClient.getSocketFactory(key)` and a
  DNS hook that returns `OrchidSocketFactory.unresolvedAddress(host)`.
* **Run TLS through an SSLEngine** for HTTPS over Orchid: give the HTTP client
  `new AndroidSSLSocketFactory(sslContext)` (for OkHttp, with
  `sslSocketFactory(factory, trustManager)`).  The platform's SSLSocket needs
  a socket with a file descriptor, which a Tor stream does not have; on older
  releases such as Android 7.0 the handshake fails with "Socket closed".
  It checks the server's certificate against the host name itself, after the
  handshake, since not every platform's SSLEngine does.
* **Trust the Let's Encrypt roots on Android 7.0** if the app talks to sites
  with Let's Encrypt certificates: 7.0 (API 24) does not ship ISRG Root X1,
  so the handshake fails there whether or not Tor is used.  The sample adds
  ISRG Root X1 and X2 with a network security config.
* **Protect the SOCKS port**, if the app opens one: every app on the device
  can connect to `127.0.0.1`.  Set a random password with
  `TorConfig#setSocksPassword()` and give it only to the app's own HTTP client
  (or one per client app, with `TorConfig#setSocksPasswords()`).
* **Keep the port while restarting the client**: if the app restarts the
  `TorClient` (to apply new settings, say), bind the port itself and pass the
  `ServerSocket` to `TorClient#enableSocksListener(ServerSocket)` (since
  2.9.0).  Orchid's own port is closed by `stop()`, and until the next client
  binds it again any other app can bind it and receive the connections meant
  for Tor.
* **Pause instead of closing the port**: `TorClient#setProxyPaused(true)`
  (since 2.10.0) keeps the ports bound but resets every new connection, so
  that the apps set up to use the proxy fail at once and no other app can
  take the port.  `setProxyPaused(true, true)` (since 2.11.0) also closes
  the connections already open.
* **Change passwords cleanly**: a new password only applies to new
  connections.  When the app removes a profile or makes a new password for
  it, `TorClient#closeProxyConnections(profile)` closes what the old one
  opened, and `TorClient#newIdentity(profile)` (both since 2.11.0) gives that
  profile new circuits without disturbing the others.
* **Tell the user to update**: since 3.0.0, Orchid refuses streams while
  the Tor network requires protocols that it lacks, as Tor does.  An app
  that shows `TorClient#getMissingRequiredProtocols()` to the user and
  prefers to go on may call `setRequireClientProtocols(false)`.
* **Warn about bridges without a fingerprint, and those that cannot be
  used**: `TorClient#getBridgesWithoutFingerprint()` and
  `TorClient#getUnusableBridges()` (since 3.0.0).
* **Test on a device or an emulator**: the sample's instrumented test
  (`gradlew connectedDebugAndroidTest` in `samples/android`) checks that a
  request through Orchid reaches check.torproject.org from Tor.

## Authors

Orchid was originally developed by [Bruce Leidl](https://github.com/brl) of [Subgraph](https://subgraph.com/).  The original web page can be found [here](https://subgraph.com/orchid/index.en.html).  This README borrows heavily from there.

This fork is currently maintained by [Masayuki Hatta](https://about.me/mhatta) ([@mhatta.org](https://bsky.app/profile/mhatta.org) on Bluesky).

## Acknowledgements

The current Orchid has been incorporated with various improvements from the following projects/people:

* [bitcoinj](https://github.com/bitcoinj)
* geo-gs
* [peergos](https://github.com/peergos)

## License

This project is licensed under the 3-clause BSD License - see the [LICENSE](LICENSE) for details.

## Demo

A typical Orchid run will output something like this:


```
2018-04-06 04:06:10,458 INFO - TorClient - Starting Orchid (version: 1.0.0)
2018-04-06 04:06:10,461 INFO - DirectoryImpl - Loading cached network information from disk
2018-04-06 04:06:10,461 INFO - DirectoryImpl - Loading certificates
2018-04-06 04:06:15,582 INFO - DirectoryImpl - Loading consensus
2018-04-06 04:06:15,615 INFO - DirectoryImpl - Loading microdescriptor cache
2018-04-06 04:06:15,616 INFO - DirectoryImpl - loading state file
2018-04-06 04:06:15,617 INFO - DirectoryDownloadTask - Downloading consensus because we have no consensus document
2018-04-06 04:06:15,713 INFO - TorClient - >>> [ 5% ]: Connecting to directory server
2018-04-06 04:06:15,947 INFO - TorClient - >>> [ 10% ]: Finishing handshake with directory server
2018-04-06 04:10:12,024 INFO - TorClient - >>> [ 15% ]: Establishing an encrypted directory connection
2018-04-06 04:10:12,718 INFO - TorClient - >>> [ 20% ]: Asking for networkstatus consensus
2018-04-06 04:10:13,014 INFO - TorClient - >>> [ 25% ]: Loading networkstatus consensus
2018-04-06 04:10:17,877 INFO - ConsensusDocumentImpl - Certificates need to be retrieved to verify consensus
2018-04-06 04:20:25,616 INFO - TorClient - >>> [ 35% ]: Asking for authority key certs
2018-04-06 04:20:25,900 INFO - TorClient - >>> [ 40% ]: Loading authority key certs
2018-04-06 04:20:31,612 INFO - TorClient - >>> [ 45% ]: Asking for relay descriptors
2018-04-06 04:20:31,662 INFO - TorClient - >>> [ 50% ]: Loading relay descriptors
2018-04-06 04:20:35,680 INFO - TorClient - >>> [ 80% ]: Connecting to the Tor network
2018-04-06 04:20:35,804 INFO - TorClient - >>> [ 85% ]: Finished Handshake with first hop
2018-04-06 04:28:14,594 INFO - TorClient - >>> [ 90% ]: Establishing a Tor circuit
2018-04-06 04:28:15,362 INFO - TorClient - >>> [ 100% ]: Done
2018-04-06 04:28:15,362 INFO - TorClient - Tor is ready to go!
```

There will be a lot of `INFO - CircuitCreationTask - Cannot build circuits because we don't have enough directory information` warnings and pauses during the session.  It is usually OK, be patient.  The first time run will take much longer time than the sessions hereafter.

## Country codes (GeoIP)

Node filters such as `ExcludeNodes` and `ExitNodes` can name countries (`{de}`, `{us}`,
or `{??}` for relays of unknown country).  Orchid looks up the country of a relay in Tor's
`geoip` database, which it does not ship.  It uses the first of:

* the file of the client's configuration, `TorConfig#setGeoipFile(File)`
  (since 3.2.0; a router of I2P keeps its own in its data directory),
* the file named by `-Dcom.subgraph.orchid.geoipFile=/path/to/geoip`,
* `data/geoip` in the working directory (`tools/update-geoip.sh` downloads Tor's current one there),
* the file installed with Tor: `/usr/share/tor/geoip` (on Debian and Ubuntu,
  `apt install tor-geoipdb`), `/usr/local/share/tor/geoip` or `/opt/homebrew/share/tor/geoip`,
* the classpath resource `/com/subgraph/orchid/geoip/geoip`, for applications (such as
  Android apps) that bundle it.

Without it the country of every relay is unknown, so `ExcludeNodes {cc}` would exclude
nothing.  `TorClient#start()` therefore refuses to start, with a `TorException`, when
`ExcludeNodes`, `ExcludeExitNodes`, `EntryNodes` or `ExitNodes` name a country and no
database was found (`{??}` is allowed), or have an entry that cannot be read
(since 3.6.0; before, such an entry was left out silently).  Tor makes the database from the [IPFire Location database](https://location.ipfire.org/)
(CC BY-SA 4.0).

## Testing against a Tor test network

[doc/CHUTNEY.md](doc/CHUTNEY.md) runs Orchid as the client of a whole Tor
network on one machine, made by chutney, as the CI does.  A test network
needs its directory authorities
(`ApplicationProperties.setTrustedDirectoryAuthorities()`) and, for its
onion services, `TorConfig#setTestingTorNetwork(true)`.

[tools/live](tools/live/README.md) has the checks on the Tor network itself
that a release goes through; `tools/live/run.sh` runs them without anyone
attending.

## Directory information

Like Tor, Orchid downloads the consensus and the relay descriptors from
directory caches (relays with the `V2Dir` flag) over the ORPort.  Until it has
a consensus it uses the fallback directories that Tor ships, and only rarely a
directory authority.  With directory authorities of one's own
(`ApplicationProperties.setTrustedDirectoryAuthorities()`, for a test
network such as chutney's), the fallback directories, which belong to the
public network, are not used (since 3.1.1).  The fallback list is compiled into
`FallbackDirectoryList.java`; refresh it from a current Tor release from time
to time:

```
tools/gen-fallback-dirs.py /path/to/tor/src/app/config/fallback_dirs.inc \
    > src/main/java/com/subgraph/orchid/directory/FallbackDirectoryList.java
```
