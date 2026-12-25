#!/bin/bash
# Orchid's live checks, on the Tor network, without anyone attending: see
# tools/live/README.md.
#
#   tools/live/run.sh [--long] [--list] [CHECK ...]
#
# Without CHECK, all of them.  --long adds those that take hours.
# Exit status: 0 if nothing failed, 1 if something did, 2 for a usage or
# build error.  Run as an ordinary user: no sudo.
#
# Environment:
#   LIVE_DIR     where bridge lines, logs and results are (~/orchid-live)
#   JAR, POW_JAR Orchid's jars to check; built from this tree if not given
#   GRADLE       the gradle to build with (./gradlew)
#   LIVE_TESTNET a chutney net/nodes directory in place of the Tor network
set -u
umask 077

ALL="direct onion noconflux isolation family-default family-prefer6 family-only6 family-fallback
skew diff obfs4 obfs4-iat obfs4-mixed webtunnel webtunnel-bad webtunnel-nodns webtunnel-doh moat
outage offline backoff rounds close-unstarted"
LONG="webtunnel-long cgo-cpu"

long=false
checks=
while [ $# -gt 0 ]; do
    case $1 in
    --long) long=true ;;
    --list) echo $ALL; echo "with --long: $LONG"; exit 0 ;;
    -*) sed -n '2,/^set/s/^# \{0,1\}//p' "$0"; exit 2 ;;
    *) case " $(echo $ALL $LONG) " in
       *" $1 "*) checks="$checks $1" ;;
       *) echo "no such check: $1 (see --list)" >&2; exit 2 ;;
       esac ;;
    esac
    shift
done
if [ -z "$checks" ]; then
    checks=$ALL
    $long && checks="$checks $LONG"
fi

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
LIVE_DIR=${LIVE_DIR:-$HOME/orchid-live}
secret=$LIVE_DIR/secret
run=$LIVE_DIR/runs/$(date +%Y%m%d-%H%M%S)
mkdir -p "$secret" "$run/classes" || exit 2
results=$run/results.tsv
: > "$results"

# ---- the jars

if [ -z "${JAR:-}" ]; then
    echo "Building Orchid"
    (cd "$repo" && ${GRADLE:-./gradlew} -q jar :orchid-pow:jar) || exit 2
    version=$(cd "$repo" && ${GRADLE:-./gradlew} -q properties | sed -n 's/^version: //p')
    JAR=$repo/build/libs/Orchid-$version.jar
    POW_JAR=$repo/pow/build/libs/orchid-pow-$version.jar
fi
CP=$run/classes:$JAR${POW_JAR:+:$POW_JAR}
for j in "$JAR" ${POW_JAR:+"$POW_JAR"}; do
    [ -f "$j" ] || { echo "no jar: $j" >&2; exit 2; }
done
javac -nowarn -encoding UTF-8 -cp "$JAR" -d "$run/classes" "$here/LiveTest.java" || exit 2
version=$(basename "$JAR" .jar)

# ---- what this machine can do

have() { command -v "$1" >/dev/null 2>&1; }
skip() { printf 'SKIP\t%s\t%s\t%s\n' "$1" "$1" "$2" >> "$results"; echo "  SKIP  $2"; }
bridges() { grep -qvE '^[[:space:]]*(#|$)' "$secret/$1.txt" 2>/dev/null; }

# A network namespace of our own with the network of the machine in it
# (pasta, no privileges needed), in which we are root: it can drop DNS, or
# everything, without touching the machine.
own_net=
if have pasta && have nft && timeout 20 pasta --config-net -- nft list ruleset >/dev/null 2>&1; then
    own_net=yes
fi
NO_NET="needs pasta and nft, as an ordinary user: apt install passt nftables"

# in_net SETUP COMMAND...: SETUP is a function below, run in the namespace
in_net() {
    local setup=$1; shift
    # Names go to the machine's resolver through 169.254.1.1, since a
    # resolver on the machine's loopback is not there in the namespace
    pasta --quiet --config-net --dns-forward 169.254.1.1 -- unshare -m bash -c '
        conf=$1 setup=$2; shift 2
        echo "nameserver 169.254.1.1" > "$conf/resolv.conf"
        echo "hosts: files dns" > "$conf/nsswitch.conf"
        mount --bind "$conf/resolv.conf" /etc/resolv.conf
        mount --bind "$conf/nsswitch.conf" /etc/nsswitch.conf
        for d in /run/nscd /run/systemd/resolve/io.systemd.Resolve; do
            [ -e "$d" ] && { [ -d "$d" ] && mount -t tmpfs none "$d" || mount --bind /dev/null "$d"; }
        done
        case $setup in
        plain) ;;
        nodns) nft -f - <<R
add table inet setup
add chain inet setup out { type filter hook output priority 0; }
add rule inet setup out udp dport 53 drop
add rule inet setup out tcp dport 53 drop
R
        ;;
        nov4) nft -f - <<R
add table inet setup
add chain inet setup out { type filter hook output priority 0; }
add rule inet setup out oifname "lo" accept
add rule inet setup out ip daddr 169.254.1.1 accept
add rule inet setup out meta nfproto ipv4 reject with icmpx type no-route
R
        ;;
        esac || exit 3
        exec "$@"' live "$work" "$setup" "$@"
}

# java_check CHECK [ARG], with the command in $wrap before it
java_check() {
    local name=$1; shift
    "${wrap[@]}" java -Xmx512m -Dcom.subgraph.orchid.logLevel=${LOG:-DEBUG} \
        -Dlive.work="$work" -Dlive.results="$part" -Dlive.long=$long ${LIMIT:+-Dlive.limit=$LIMIT} \
        ${LIVE_TESTNET:+-Dlive.testnet="$LIVE_TESTNET"} ${CGO:+-Dlive.cgo=$CGO} ${CUT:+-Dlive.cut=$CUT} \
        -cp "$CP" LiveTest "$name" "$@" 2>> "$work/wrapper.log"
    local status=$?
    # Killed or crashed half-way: what it had passed until then is not a pass
    [ $status = 0 ] || grep -q '^FAIL' "$part" || {
        printf 'FAIL\t%s\tran to its end\texit status %d\n' "$name" $status >> "$part"; echo "  FAIL  ran to its end  (exit status $status)"; }
}

# The same, under strace; then where it connected to (RULE: v4, v6 or a file of bridge lines)
traced_check() {
    local rule=$1; shift
    if ! have strace; then
        java_check "$@"
        printf 'SKIP\t%s\twhere it connected to\tapt install strace\n' "$1" >> "$part"
        return
    fi
    wrap=("${wrap[@]}" strace -f --seccomp-bpf -qq -xx -s 512 -e trace=connect,sendto,sendmmsg -e signal=none -o "$work/strace.txt")
    java_check "$@"
    wrap=()
    grep -q '^SKIP' "$part" && return
    java -Dlive.results="$part" ${LIVE_TESTNET:+-Dlive.testnet="$LIVE_TESTNET"} -cp "$CP" LiveTest connects "$1" "$work/strace.txt" "$rule" 2>> "$work/wrapper.log"
}

one() {
    wrap=()
    case $1 in
    direct|onion|noconflux|isolation|rounds) java_check "$1" ;;
    backoff|close-unstarted) LOG=INFO java_check "$1" ;;
    family-default) traced_check v4 "$1" ;;
    family-prefer6|family-only6) traced_check v6 "$1" ;;
    family-fallback)
        [ $own_net ] || { skip "$1" "$NO_NET"; return; }
        wrap=(in_net nov4); java_check "$1" ;;
    skew)
        have faketime || { skip "$1" "apt install faketime"; return; }
        wrap=(faketime -f +2h); java_check "$1" 7200 ;;
    diff)
        $long && LIMIT=240
        java_check "$1" "$LIVE_DIR/cache"; LIMIT= ;;
    obfs4|obfs4-iat|obfs4-mixed)
        bridges obfs4 || { skip "$1" "no bridge lines in secret/obfs4.txt"; return; }
        if [ "$1" = obfs4 ]; then traced_check "$secret/obfs4.txt" "$1" "$secret/obfs4.txt"
        else java_check "$1" "$secret/obfs4.txt"; fi ;;
    webtunnel|webtunnel-bad)
        bridges webtunnel || { skip "$1" "no bridge lines in secret/webtunnel.txt"; return; }
        if [ "$1" = webtunnel ]; then traced_check "$secret/webtunnel.txt" "$1" "$secret/webtunnel.txt"
        else java_check "$1" "$secret/webtunnel.txt"; fi ;;
    webtunnel-nodns|webtunnel-doh|webtunnel-long)
        bridges webtunnel || { skip "$1" "no bridge lines in secret/webtunnel.txt"; return; }
        [ $own_net ] || { skip "$1" "$NO_NET"; return; }
        if [ "$1" = webtunnel-long ]; then wrap=(in_net plain); LIMIT=60; else wrap=(in_net nodns); fi
        java_check "$1" "$secret/webtunnel.txt"; LIMIT= ;;
    moat)
        [ -z "${LIVE_TESTNET:-}" ] || { skip "$1" "a test network has no Moat"; return; }
        java_check "$1" ;;
    outage)
        [ $own_net ] || { skip "$1" "$NO_NET"; return; }
        wrap=(in_net plain); java_check "$1" ;;
    offline)
        unshare -rn true 2>/dev/null || { skip "$1" "user namespaces are not allowed here"; return; }
        wrap=(unshare -rn); LOG=INFO java_check "$1" ;;
    cgo-cpu)
        for n in 1 2 3; do for CGO in true false; do java_check cpu; sleep 5; done; done; CGO=
        awk -F'\t' '
            function median(a, n,  i, j, t) {
                for(i = 1; i < n; i++) for(j = i + 1; j <= n; j++) if(a[j] < a[i]) { t = a[i]; a[i] = a[j]; a[j] = t }
                return a[int((n + 1) / 2)]
            }
            $3 == "cpu-on" { on[++n] = $4 + 0 } $3 == "cpu-off" { off[++m] = $4 + 0 }
            END {
                if(!n || !m) { print "FAIL\tcgo-cpu\tCPU time with and without CGO\tno downloads to compare"; exit }
                a = median(on, n); b = median(off, m)
                printf "%s\tcgo-cpu\tCPU time with CGO is less than 1.6 times that without\t%d ms and %d ms, medians of %d\n", (a < 1.6 * b) ? "PASS" : "FAIL", a, b, n
            }' "$part" > "$part.sum"
        cat "$part.sum" >> "$part"; rm -f "$part.sum" ;;
    esac
}

# ---- run them

trap 'echo; echo "Stopped: no summary"; exit 130' INT TERM

echo "Checking $version; logs in $run"
for c in $checks; do
    for attempt in 1 2; do
        echo; echo "== $c$([ $attempt = 2 ] && echo ', again')"
        work=$run/$c$([ $attempt = 2 ] && echo -2); mkdir -p "$work"
        part=$work/results.tsv; : > "$part"
        one "$c"
        # A check that ended without a word (killed, or its wrapper failed) has failed
        [ -s "$part" ] || grep -q "^SKIP	$c	" "$results" || {
            printf 'FAIL\t%s\tran\tno result: see %s\n' "$c" "$c/wrapper.log" >> "$part"; echo "  FAIL  no result: see $work/wrapper.log"; }
        rm -rf "$work"/data*          # the directories of the clients: tens of MB each
        grep -q '^FAIL' "$part" || break
        # The Tor network has bad minutes: a check that fails gets a second chance
        [ $attempt = 1 ] && sleep 30
    done
    if [ $attempt = 2 ]; then
        sed 's/$/ [second run]/' "$part" >> "$results"
    else
        cat "$part" >> "$results"
    fi
done

# ---- the summary, which may be published

count() { grep -c "^$1" "$results"; }
{
    echo "# Live checks of $version"
    echo
    echo "$(date '+%Y-%m-%d %H:%M %Z'), $(java -version 2>&1 | grep -v 'Picked up' | head -1): $(count PASS) passed, $(count FAIL) failed, $(count SKIP) skipped"
    for s in FAIL SKIP PASS INFO; do
        grep -q "^$s" "$results" || continue
        echo; echo "## $s"; echo
        echo '| Check | What | Detail |'; echo '| --- | --- | --- |'
        grep "^$s" "$results" | sed 's/|/\\|/g' | awk -F'\t' '{ print "| " $2 " | " $3 " | " $4 " |" }'
    done
} > "$run/summary.md"
echo
sed -n 3p "$run/summary.md"
grep -E '^(FAIL|SKIP)' "$results" | awk -F'\t' '{ print "  " $1 "  " $2 ": " $3 "  " $4 }'
echo "Summary: $run/summary.md (no addresses; the logs beside it may have them)"
[ "$(count FAIL)" = 0 ]
