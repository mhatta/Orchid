#!/bin/sh
# Run Orchid's integration check against a Tor test network made by
# chutney (see doc/CHUTNEY.md).
#
#   tools/chutney/run.sh /path/to/chutney
#
# Needs tor and tor-gencert (CHUTNEY_TOR and CHUTNEY_TOR_GENCERT name
# others), obfs4proxy for the network's obfs4 bridge (or lyrebird, linked
# as obfs4proxy), and Python 3 with what chutney imports (on Python 3.12
# and later: pip install --require-hashes -r tools/chutney/requirements.txt).
#
# CHUTNEY_IPV4_ONLY=1 makes the relays listen on 127.0.0.1 only, for
# machines without IPv6, where tor cannot bind "OrPort 5000" (both
# families) and stops.  GRADLE names another gradle than ./gradlew.
set -eu

chutney_dir=$(cd "${1:?usage: $0 /path/to/chutney}" && pwd)
orchid_dir=$(cd "$(dirname "$0")/../.." && pwd)
network="$orchid_dir/tools/chutney/orchid"

export CHUTNEY_TOR="${CHUTNEY_TOR:-$(command -v tor)}"
export CHUTNEY_TOR_GENCERT="${CHUTNEY_TOR_GENCERT:-$(command -v tor-gencert)}"
# tor's sandbox refuses managed pluggable transports (the bridge's obfs4proxy)
export CHUTNEY_TOR_SANDBOX="${CHUTNEY_TOR_SANDBOX:-0}"
# A fresh network takes more than the default minute to publish its directory
export CHUTNEY_START_TIME="${CHUTNEY_START_TIME:-300}"

cd "$chutney_dir"
stop() {
    (cd "$chutney_dir" && ./chutney stop "$network" >/dev/null 2>&1) || true
}
trap stop EXIT

./chutney configure "$network"
if [ "${CHUTNEY_IPV4_ONLY:-0}" = 1 ]; then
    # Not "DirPort 0" (a bridge has none)
    sed -i -E 's/^(OrPort|DirPort) ([1-9][0-9]*)$/\1 127.0.0.1:\2/' net/nodes/*/torrc
fi
# The onion service asks for proof of work (pow-params in its descriptor), so
# that the check can solve its puzzle (Orchid 3.5.0), and has a second port
# with no server behind it, for the check of the service's answers.  The
# lines follow the service's HiddenServiceDir and HiddenServicePort lines.
for torrc in net/nodes/*h/torrc; do
    if [ -f "$torrc" ]; then
        echo "HiddenServicePoWDefensesEnabled 1" >> "$torrc"
        echo "HiddenServicePort 5859 127.0.0.1:4749" >> "$torrc"
    fi
done
./chutney start "$network"
./chutney wait_for_bootstrap "$network"

cd "$orchid_dir"
${GRADLE:-./gradlew --no-daemon} chutneyCheck -Pchutney.nodes="$chutney_dir/net/nodes"
