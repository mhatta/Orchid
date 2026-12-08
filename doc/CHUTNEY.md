# Testing Orchid against a chutney network

[chutney](https://gitlab.torproject.org/tpo/core/chutney) runs a whole Tor
network on one machine: directory authorities, relays, exits and onion
services, all on 127.0.0.1.  Orchid's unit tests talk to fake relays; this
check runs Orchid as the client of such a network, with real Tor relays.
The CI runs it on every push (the `chutney` job of
`.github/workflows/ci.yml`).

## What it checks

`com.subgraph.orchid.integration.ChutneyCheck` (in `test/`):

* bootstrapping from the network's own directory authorities,
* a stream through an exit with `TorClient`'s socket factory, through the
  SOCKS port and through the HTTP CONNECT port, to an echo server on
  127.0.0.1,
* a name lookup by an exit (`TorClient#resolve()`, RELAY_RESOLVE),
* a stream to the network's onion service, which chutney forwards to the
  echo server,
* that `close()` leaves no thread behind,
* a second client that may use only the network's obfs4 bridge: it
  bootstraps through the bridge with Orchid's own obfs4 (3.3.0) and reaches
  the echo server.

The network is `tools/chutney/orchid`: four authorities, a bridge
authority, two exits, an onion service and a bridge with obfs4.  With a
bridge authority, chutney names the directory authorities in
`AlternateDirAuthority` lines; `ChutneyCheck` reads those too.

## Running it

You need `tor` and `tor-gencert`, and `obfs4proxy` for the bridge (Debian
and Ubuntu: `apt install tor obfs4proxy`; lyrebird works too, installed or
linked as `obfs4proxy`), a copy of chutney, and Python 3.  chutney still
imports `asyncore`, `asynchat` and `cgi`, which current Pythons lack;
install them with pip, in a venv, from the pinned list:
`pip install --require-hashes -r tools/chutney/requirements.txt`.

```
git clone https://github.com/torproject/chutney.git ../chutney
tools/chutney/run.sh ../chutney
```

`run.sh` configures and starts the network, waits until its directory is
published, runs `gradle chutneyCheck` and stops the network.  It turns off
tor's sandbox (`CHUTNEY_TOR_SANDBOX=0`), which refuses the bridge's managed
obfs4proxy.  On a machine
without IPv6, where tor cannot listen on "OrPort 5000", set
`CHUTNEY_IPV4_ONLY=1`.  `GRADLE` names another gradle than `./gradlew`.

With a network that is already running:

```
gradle chutneyCheck -Pchutney.nodes=/path/to/chutney/net/nodes [-Pchutney.logLevel=DEBUG]
```

## Settings a test network needs

`ChutneyCheck` sets what any application needs to use a test network:

* `ApplicationProperties.setTrustedDirectoryAuthorities()` with the
  network's authorities: the `DirAuthority` lines of a node's torrc, with
  `authority` in place of `DirAuthority`;
* `TorConfig#setTestingTorNetwork(true)`, without which no onion service of
  the network can be reached (the time periods of onion services are
  shorter in test networks);
* `setEnforceDistinctSubnets(false)`, since all relays are in 127.0.0.0/16;
* `setClientRejectInternalAddress(false)`, to reach servers on 127.0.0.1.
