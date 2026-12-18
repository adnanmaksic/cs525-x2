#!/usr/bin/env bash
#
# measure.sh - run every CS 425 X2 measurement from one vantage point
#
# usage: ./measure.sh laptop|onyx|codespace
#
# Builds tlscheck first, then runs each section below in order. Everything it
# prints, stdout and stderr, goes to the screen and to
# measurements-<vantage>.txt, replacing any earlier run. It keeps going when a
# target fails. No sudo, no installs, and it never edits what it measured.

# ===========================================================================
# Every target, in one list.          kind       label           host
# ===========================================================================
TARGETS=(
    "handshake  boise-state     www.boisestate.edu"         # a hosting company, somewhere
    "handshake  cdn             example.com"                # a content delivery network
    "handshake  utah            mirrors.xmission.com"       # Salt Lake City, UT
    "handshake  california      mirrors.ocf.berkeley.edu"   # Berkeley, CA
    "handshake  new-york        mirrors.rit.edu"            # Rochester, NY
    "handshake  germany         ftp.fau.de"                 # Erlangen, Germany
    "handshake  japan           ftp.jaist.ac.jp"            # Nomi, Japan
    "badcert    expired         expired.badssl.com"
    "badcert    wrong-host      wrong.host.badssl.com"
    "badcert    self-signed     self-signed.badssl.com"
    "badcert    untrusted-root  untrusted-root.badssl.com"
    "badcert    revoked         revoked.badssl.com"
    "download   utah            mirrors.xmission.com"       # $DOWNLOAD_PATH, twice
    "download   japan           ftp.jaist.ac.jp"
    "route      utah            mirrors.xmission.com"       # mtr, the command from A6
    "route      japan           ftp.jaist.ac.jp"
)
DOWNLOAD_PATH=/debian/dists/trixie/main/binary-amd64/Packages.gz
PUBLIC_IP_URL=https://checkip.amazonaws.com/
RIPESTAT=https://stat.ripe.net/data
HANDSHAKE_TRIALS=5
DOWNLOAD_TRIALS=2
# ===========================================================================

usage() {
    echo "usage: $0 laptop|onyx|codespace" >&2
    exit 1
}

# "label host" for every target of one kind
targets_of() {
    local entry kind label host
    for entry in "${TARGETS[@]}"; do
        read -r kind label host <<<"$entry"
        [ "$kind" = "$1" ] && echo "$label $host"
    done
}

marker()  { printf '\n=== %s  %s ===\n' "$*" "$(date -u +%H:%M:%S)"; }
section() { printf -- '--- %s\n' "$*"; }
is_wsl()  { grep -qi microsoft /proc/version 2>/dev/null; }

# Print a command, then run it. A missing command is a note, not an error.
run() {
    section "$*"
    if command -v "$1" >/dev/null 2>&1; then
        "$@" </dev/null
    else
        echo "note: $1 is not available here"
    fi
}

# Windows commands, for a laptop running this under WSL.
win()   { section "windows: $*"; "$@" </dev/null | tr -d '\r'; }
winps() { section "windows: $1"; powershell.exe -NoProfile -NonInteractive -Command "$1" </dev/null | tr -d '\r'; }

# --------------------------------------------------------------------------
# Header
# --------------------------------------------------------------------------

addresses() {
    if command -v ip >/dev/null 2>&1; then
        run ip -4 addr
        run ip route
        run ip neigh
    elif [ "$(uname -s)" = Darwin ]; then
        section "ifconfig (macOS has no ip; inet lines only)"
        ifconfig | grep -E '^[a-z]|inet '
        run netstat -rn -f inet
        run arp -an
    else
        section "ip is not installed; the same tables from /proc"
        run hostname -I
        cat /proc/net/route /proc/net/arp
    fi
    if is_wsl; then
        echo "(this is WSL: the Linux side above sits behind Windows' own NAT; the Windows side follows)"
        winps 'Get-NetIPAddress -AddressFamily IPv4 | Sort-Object InterfaceAlias | Format-Table -AutoSize InterfaceAlias,IPAddress,PrefixLength,PrefixOrigin'
        winps 'Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 | Format-Table -AutoSize InterfaceAlias,DestinationPrefix,NextHop,RouteMetric'
        win arp.exe -a
    fi
}

neighbors() {
    if command -v ip >/dev/null 2>&1; then
        run ip neigh
    elif [ "$(uname -s)" = Darwin ]; then
        run arp -an
    else
        section "/proc/net/arp"
        cat /proc/net/arp
    fi
    if is_wsl; then
        win arp.exe -a
    fi
}

# The laptop's own link: Wi-Fi standard, band, channel, width, signal, noise
# and transmit rate, or the Ethernet speed and duplex.
link_info() {
    local dev name
    if is_wsl; then
        # SSID and profile name left out: the network's name is not needed.
        section "windows: netsh wlan show interfaces"
        netsh.exe wlan show interfaces </dev/null | tr -d '\r' | grep -vE '^ *(SSID|Profile) *:'
        winps 'Get-NetAdapter -Physical | Where-Object Status -eq Up | Format-List Name,InterfaceDescription,MediaType,PhysicalMediaType,LinkSpeed,FullDuplex,MacAddress'
        echo "note: Windows reports the signal as a percentage and as Rssi (dBm), but not the noise floor or the channel width"
    elif [ "$(uname -s)" = Darwin ]; then
        section "system_profiler SPAirPortDataType (current network only)"
        system_profiler SPAirPortDataType | sed '/Other Local Wi-Fi Networks:/,$d'
        section "ifconfig en0 (media and status)"
        ifconfig en0 | grep -E 'ether|media|status'
    else
        for dev in /sys/class/net/*; do
            name=${dev##*/}
            [ -e "$dev/device" ] || continue                # physical interfaces only
            if [ -d "$dev/wireless" ] || [ -e "$dev/phy80211" ]; then
                run iw dev "$name" link
                run iw dev "$name" info
                section "/proc/net/wireless (link quality, signal and noise)"
                cat /proc/net/wireless
            else
                section "$name"
                echo "speed $(cat "$dev/speed" 2>/dev/null) Mb/s, duplex $(cat "$dev/duplex" 2>/dev/null), state $(cat "$dev/operstate" 2>/dev/null)"
            fi
        done
    fi
}

header() {
    local commit
    if git rev-parse --git-dir >/dev/null 2>&1; then
        commit=$(git rev-parse --short HEAD 2>/dev/null || echo "none (this checkout has no commits yet)")
    else
        commit="unknown (not a git checkout)"
    fi
    if [ -n "$(git status --porcelain --untracked-files=no -- tlscheck.c Makefile measure.sh 2>/dev/null)" ]; then
        commit="$commit (with uncommitted changes to the code)"
    fi
    echo "=== x2 measure.sh  vantage=$VANTAGE ==="
    printf '%-9s %s\n' date "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '%-9s %s\n' hostname "$(hostname)"
    printf '%-9s %s\n' uname "$(uname -a)"
    printf '%-9s %s\n' commit "$commit"
    printf '%-9s %s\n' openssl "$(openssl version 2>&1)"
    section "curl --version"
    curl --version
    addresses
    if [ "$VANTAGE" = laptop ]; then
        section "link"
        link_info
    fi
}

# --------------------------------------------------------------------------
# Who owns an address: RIPEstat network-info, remembering every AS it names.
# --------------------------------------------------------------------------
ASNS=()

who_owns() {   # title address [how we got the address]
    local url json n
    marker "who owns $1"
    [ -n "${3:-}" ] && echo "$3"
    url="$RIPESTAT/network-info/data.json?resource=$2"
    echo "curl $url"
    json=$(curl -4 -sS --max-time 30 "$url" 2>&1)
    echo "$json"
    for n in $(grep -o '"asns": *\[[^]]*\]' <<<"$json" | grep -o '[0-9][0-9]*'); do
        case " ${ASNS[*]} " in
            *" $n "*) ;;
            *) ASNS+=("$n") ;;
        esac
    done
}

# --------------------------------------------------------------------------
# The run
# --------------------------------------------------------------------------
main() {
    local failed=0 status entry label host public addr asn url out code speed trial bad

    header

    # Public address
    marker "public address"
    echo "curl -4 $PUBLIC_IP_URL"
    public=$(curl -4 -sS --max-time 20 "$PUBLIC_IP_URL" 2>&1 | tr -d '[:space:]')
    echo "public address  ${public:-(none: the request failed)}"

    # Who owns it, and who owns every target
    [ -n "$public" ] && who_owns "$public" "$public"
    while read -r label host; do
        addr=$(./tlscheck -4 "$host" </dev/null 2>&1 |
               awk '$1 == "dns" && $3 == "ms" { split($6, a, ":"); print a[1]; exit }')
        if [ -z "$addr" ]; then
            marker "who owns $label"
            echo "note: tlscheck -4 $host did not resolve it, so there is nothing to look up"
            continue
        fi
        who_owns "$label $addr" "$addr" "tlscheck -4 $host resolved it to $addr"
    done < <(targets_of handshake)
    for asn in "${ASNS[@]}"; do
        marker "who owns AS$asn"
        url="$RIPESTAT/as-overview/data.json?resource=AS$asn"
        echo "curl $url"
        curl -4 -sS --max-time 30 "$url" 2>&1
        echo
    done

    # Handshakes
    while read -r label host; do
        marker "handshake $label"
        echo "tlscheck -4 -n $HANDSHAKE_TRIALS $host"
        ./tlscheck -4 -n "$HANDSHAKE_TRIALS" "$host" </dev/null
        status=$?
        echo "exit status $status"
        [ "$status" -ne 0 ] && failed=$((failed + 1))
    done < <(targets_of handshake)

    # Bad certificates (these do not count as failures: most should fail)
    while read -r label host; do
        marker "bad certificate $label"
        echo "tlscheck -4 $host"
        ./tlscheck -4 "$host" </dev/null
        status=$?
        echo "exit status $status"
        if [ "$status" -eq 1 ]; then
            echo "exit status 1 means it was not reached; trying once more"
            ./tlscheck -4 "$host" </dev/null
            status=$?
            echo "exit status $status"
        fi
    done < <(targets_of badcert)

    # Downloads. curl's times are running totals from the start of the transfer.
    while read -r label host; do
        marker "download $label"
        url="https://$host$DOWNLOAD_PATH"
        bad=0
        for trial in $(seq 1 "$DOWNLOAD_TRIALS"); do
            echo "$label  trial $trial  curl -4 -o /dev/null $url"
            out=$(curl -4 -sS -o /dev/null --max-time 600 -w \
                '  time_namelookup     %{time_namelookup} s\n  time_connect        %{time_connect} s\n  time_appconnect     %{time_appconnect} s\n  time_starttransfer  %{time_starttransfer} s\n  time_total          %{time_total} s\n  4-tuple             %{local_ip}:%{local_port} -> %{remote_ip}:%{remote_port}\n  http_code           %{http_code}\n  size_download       %{size_download} bytes\n  speed_download      %{speed_download} bytes/s\n' \
                "$url" </dev/null 2>&1)
            status=$?
            echo "$out"
            speed=$(awk '$1 == "speed_download" { print $2 }' <<<"$out")
            [ -n "$speed" ] && awk -v s="$speed" 'BEGIN { printf "  throughput          %.2f Mbit/s (speed_download x 8 / 10^6)\n", s * 8 / 1e6 }'
            code=$(awk '$1 == "http_code" { print $2 }' <<<"$out")
            echo "  exit status         $status"
            if [ "$status" -ne 0 ] || [ "$code" != 200 ]; then
                bad=1
            fi
        done
        [ "$bad" -ne 0 ] && failed=$((failed + 1))
    done < <(targets_of download)

    # Route
    while read -r label host; do
        marker "route $host"
        if ! command -v mtr >/dev/null 2>&1; then
            echo "note: mtr is not installed here, so there is no route from this vantage point (this script installs nothing)"
            continue
        fi
        echo "mtr -n -z -T -P 443 -r -c 3 $host"
        mtr -n -z -T -P 443 -r -c 3 "$host" </dev/null
        status=$?
        if [ "$status" -ne 0 ]; then
            echo "note: mtr exited with status $status; TCP mode may need sudo here, and this script does not use sudo"
        fi
    done < <(targets_of route)

    # Neighbors again, now that the run has talked to the gateway plenty
    marker "neighbors"
    neighbors

    echo
    echo "=== done in $SECONDS s, $failed failed ==="
    [ "$failed" -eq 0 ]
}

[ $# -eq 1 ] || usage
case "$1" in
    laptop | onyx | codespace) VANTAGE=$1 ;;
    *) usage ;;
esac
cd "$(dirname "$0")" || exit 1

# Build first, so a run never measures with a stale binary.
echo "measure.sh: building tlscheck"
if ! make; then
    echo "measure.sh: the build failed, so nothing was measured" >&2
    exit 1
fi

OUT=measurements-$VANTAGE.txt
main 2>&1 | tee "$OUT"
exit "${PIPESTATUS[0]}"
