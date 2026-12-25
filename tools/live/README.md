# Live checks

The unit tests and `tools/chutney` talk to relays that we run ourselves.
These checks talk to the Tor network: whether real relays, bridges and
caches accept what Orchid sends.  Run them before a release.

    tools/live/run.sh                 all the checks
    tools/live/run.sh --long          and those that take longest
    tools/live/run.sh direct onion    only these
    tools/live/run.sh --list          their names

Nobody has to attend: no second terminal, no `sudo`, no packet capture to
read.  A check that fails is run once more, since the Tor network has bad
minutes; what is reported is the second run, marked as such.  The exit
status is 0 if nothing failed, 1 if something did, and 2 if the checks could
not be run at all.

## Once, before the first run

    sudo apt install tor strace passt nftables faketime

and a JDK, 11 or later.  Run the checks as an ordinary user, not as root.
A check that needs a tool that is not there is skipped, and says so.  The
`tor` service does not have to run; the checks start a `tor` of their own
for the onion services.

Bridge lines cannot be fetched by a script, on purpose: get some from
https://bridges.torproject.org/ and put them, one a line, in

    ~/orchid-live/secret/obfs4.txt
    ~/orchid-live/secret/webtunnel.txt

Without them the bridge checks are skipped.  Bridges go away; when
`obfs4` or `webtunnel` fails, look for new ones first.  (`moat` gets its own
bridges, and keeps them to itself.)

## Results

Each run has a directory `~/orchid-live/runs/TIME`:

* `summary.md`: a table of what passed, failed and was skipped.  It has no
  addresses, fingerprints or names of bridges, and is meant to be published.
* `results.tsv`: the same, for a script.
* `CHECK/orchid.log`, `strace.txt` and others: **these may have the
  addresses of your bridges and your network.  Do not publish them.**

## The checks

| Check | What it is about |
| --- | --- |
| `direct` | SOCKS, HTTP CONNECT, downloads and an upload, conflux, a chosen exit, congestion control, CGO, no protocol errors, no threads left |
| `onion` | torproject.org's onion service; failures and their stages; client authorization and proof of work, with a service of our own |
| `noconflux` | with conflux turned off |
| `isolation` | the limit on isolation groups |
| `family-default`, `-prefer6`, `-only6` | the address family of the connections to relays |
| `family-fallback` | IPv4 refused: another try over IPv6 |
| `skew` | a clock two hours ahead is noticed |
| `diff` | a consensus diff.  The first run only fills a cache, and is skipped; a run some hours later has a diff to ask for.  With `--long` it waits for one |
| `obfs4`, `webtunnel` | everything goes through the bridge, and nothing else is connected to or looked up |
| `obfs4-iat` | the same bridges with each `iat-mode` |
| `obfs4-mixed`, `webtunnel-bad` | a bridge that does not work among those that do; why it did not |
| `webtunnel-nodns`, `-doh` | DNS dropped: the reason is reported; an application's own lookup over HTTPS |
| `moat` | bridges from Moat, through its fronts and not through Tor, and Orchid with them.  Asks the Tor Project's servers a few times: not for a loop |
| `outage` | the network cut for 3 minutes, and back |
| `offline`, `backoff` | no network, or a bridge that does not answer: no busy loop, no flood of messages |
| `rounds`, `close-unstarted` | starting and stopping leaves no threads |
| `webtunnel-long` (`--long`) | half an hour through WebTunnel, with a cut of 3 minutes |
| `cgo-cpu` (`--long`) | CPU time of downloads with and without CGO |

The `family` checks need a network with IPv6, and are skipped elsewhere.  On
WSL2 that takes `networkingMode=mirrored` in `.wslconfig`.

## How it works

`run.sh` builds Orchid and runs `LiveTest CHECK` in a JVM for each check.
Around it, where needed:

* `strace` records the connections and DNS queries of the JVM, in place of
  `tcpdump`; `LiveTest connects` then compares them with what is allowed.
* `pasta` (package `passt`) gives a network namespace that has the network of
  the machine, but in which we may drop DNS or everything with `nft`.  The
  machine's own network is not touched.
* `faketime` sets the clock of one JVM.

## Not covered

* Android: the CI runs the unit tests there; try a device by hand.
* The TLS server name (SNI) that WebTunnel sends: a unit test looks at it.
* Changing from one real network to another (Wi-Fi to mobile), and
  `TorClient.notifyNetworkChanged()`.

## Checking the checks

With `LIVE_TESTNET=/path/to/chutney/net/nodes` they run on a chutney network
in place of the Tor network.  The checks of bridges and of outside web sites
then need servers of your own (`-Dlive.testbase=URL` in `JAVA_TOOL_OPTIONS`).
