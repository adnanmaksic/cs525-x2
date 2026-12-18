#!/usr/bin/env bash
#
# tests/run-tests.sh - test tlscheck's four checks, its exit statuses and its
# error messages against local openssl s_server instances whose certificates
# this script makes. Nothing here talks to the X2 measurement targets.
#
#   make test
#
set -u
cd "$(dirname "$0")/.." || exit 1
make -s tlscheck tests/unit || exit 1

W=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$W"' EXIT
pass=0
fail=0

ok()  { pass=$((pass + 1)); printf 'ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL  %s\n' "$1"; printf '%s\n' "$OUT" | sed 's/^/      | /'; }

# expect NAME STATUS PATTERN... : the last tlscheck run exited with STATUS and
# its output has a line matching every PATTERN (grep -E)
expect() {
    local name=$1 want=$2 p
    shift 2
    if [ "$STATUS" -ne "$want" ]; then bad "$name (exit $STATUS, want $want)"; return; fi
    for p in "$@"; do
        if ! grep -Eq -- "$p" <<<"$OUT"; then bad "$name (no line matching: $p)"; return; fi
    done
    ok "$name"
}
check() { OUT=$("$@" 2>&1); STATUS=$?; }

# --- certificates -----------------------------------------------------------
cd "$W" || exit 1
ossl() { openssl "$@" 2>/dev/null || { echo "openssl $* failed" >&2; exit 1; }; }

cat > ca.ext <<'EOF'
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
leaf_ext() {   # SAN
    printf 'basicConstraints = CA:false\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = serverAuth\nsubjectAltName = %s\nauthorityKeyIdentifier = keyid\n' "$1"
}
key()  { ossl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key"; }
csr()  { ossl req -new -key "$1.key" -subj "$2" -out "$1.csr"; }
sign() { # name issuer extfile [days]
    ossl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -CAcreateserial \
        -days "${4:-30}" -extfile "$3" -out "$1.pem"
}

key root;  ossl req -x509 -new -key root.key -subj "/O=tlscheck test/CN=Test Root" -days 30 \
              -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign" -out root.pem
key inter; csr inter "/O=tlscheck test/CN=Test Intermediate"; sign inter root ca.ext
# Same name as the intermediate, its own key: a chain that names it is broken.
key fake;  csr fake  "/O=tlscheck test/CN=Test Intermediate"; sign fake root ca.ext

key leaf
leaf_ext "DNS:localhost, IP:127.0.0.1" > leaf.ext
csr leaf "/CN=localhost"; sign leaf inter leaf.ext
leaf_ext "DNS:other.example" > other.ext
cp leaf.key other.key; csr other "/CN=localhost"; sign other inter other.ext
cp leaf.key self.key
ossl req -x509 -new -key self.key -subj "/CN=localhost" -days 30 -addext "subjectAltName=DNS:localhost" -out self.pem

# Dates in the past and in the future need "openssl ca".
mkdir -p newcerts; : > index.txt; echo 01 > serial
cat > ca.cnf <<EOF
[ ca ]
default_ca = d
[ d ]
database = $W/index.txt
new_certs_dir = $W/newcerts
serial = $W/serial
default_md = sha256
policy = any
unique_subject = no
[ any ]
commonName = supplied
EOF
dated() { # name start end
    cp leaf.key "$1.key"; csr "$1" "/CN=localhost"
    ossl ca -batch -notext -config ca.cnf -cert inter.pem -keyfile inter.key -in "$1.csr" \
        -startdate "$2" -enddate "$3" -extfile leaf.ext -out "$1.pem"
}
dated expired 20200101000000Z 20200301000000Z
dated future  20400101000000Z 20400301000000Z

# --- servers ----------------------------------------------------------------
serve() { # port cert chainfile|-
    local chain=()
    [ "$3" != - ] && chain=(-cert_chain "$3")
    openssl s_server -accept "127.0.0.1:$1" -cert "$2" -key "${2%.pem}.key" "${chain[@]}" \
        -www -quiet >/dev/null 2>&1 &
}
serve 14431 leaf.pem    inter.pem
serve 14432 self.pem    -
serve 14433 expired.pem inter.pem
serve 14434 future.pem  inter.pem
serve 14435 other.pem   inter.pem
serve 14436 leaf.pem    fake.pem
serve 14437 leaf.pem    -
for port in 14431 14432 14433 14434 14435 14436 14437; do
    for _ in $(seq 50); do (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.1; done
done
cd - >/dev/null || exit 1
T=./tlscheck
TRUST="SSL_CERT_FILE=$W/root.pem SSL_CERT_DIR=$W/nonexistent"

# --- unit tests -------------------------------------------------------------
if ./tests/unit; then ok "unit tests"; else fail=$((fail + 1)); echo "FAIL  unit tests"; fi

# --- the four checks --------------------------------------------------------
check env $TRUST $T -4 -n 3 localhost:14431
expect "good chain, our root trusted" 0 \
    '^  dates +ok' '^  name +ok +localhost matches localhost' '^  links +ok +2 certificates' \
    '^  root +ok +chain 1 is signed by /O=tlscheck test/CN=Test Root' '^  openssl +ok$' '^  result +PASS' \
    'localhost:14431  connect min .* median .*; handshake min .* median ' \
    '^localhost:14431  trial 3$' '127\.0\.0\.1:[0-9]+ -> 127\.0\.0\.1:14431$'

check env $TRUST $T -4 127.0.0.1:14431
expect "IP address target matches an IP SAN" 0 '^  name +ok +127\.0\.0\.1 matches IP:127\.0\.0\.1'

check $T -4 localhost:14431
expect "good chain, root not in the system store" 2 \
    '^  links +ok' '^  root +FAIL +no root in the trust store .* /O=tlscheck test/CN=Test Root' \
    '^  openssl +unable to get (local )?issuer certificate' '^  result +FAIL'

check env $TRUST $T -4 localhost:14432
expect "self-signed" 2 '^  links +ok +1 certificate, no links' '^  root +FAIL' '^  name +ok' \
    '^  openssl +self.signed certificate'

check env $TRUST $T -4 localhost:14433
expect "expired leaf" 2 '^  dates +FAIL +chain 0 expired [0-9]+ days ago$' \
    '^  name +ok' '^  links +ok' '^  root +ok' '^  openssl +certificate has expired' \
    '^  valid +60 days, -[0-9]+ left'

check env $TRUST $T -4 localhost:14434
expect "leaf not valid yet" 2 '^  dates +FAIL +chain 0 is not valid for another [0-9]+ days' \
    '^  openssl +certificate is not yet valid'

check env $TRUST $T -4 localhost:14435
expect "wrong name" 2 '^  name +FAIL +localhost matches none of the leaf.s 1 DNS names' \
    '^  names +other\.example$' '^  dates +ok' '^  links +ok' '^  root +ok' \
    '^  openssl +hostname mismatch'

check env $TRUST $T -4 localhost:14436
expect "intermediate with the right name but the wrong key" 2 \
    "^  links +FAIL +chain 0's signature does not check with chain 1's key$" \
    '^  root +ok +chain 1 is signed by'

check env $TRUST $T -4 localhost:14437
expect "server leaves out the intermediate" 2 '^  links +ok +1 certificate' '^  root +FAIL'

# --- reachability and exit statuses -----------------------------------------
check $T -4 localhost:14439
expect "nothing listening" 1 '^  connect +FAIL +-> 127\.0\.0\.1:14439: Connection refused' \
    '^  result +could not be reached' 'no trial finished the handshake'

check $T -4 no-such-host.invalid
expect "name does not resolve" 1 '^  dns +FAIL +no-such-host\.invalid: '

check env $TRUST $T -4 localhost:14433 localhost:14431
expect "a failed check and a pass: exit 2, both targets run" 2 \
    '^localhost:14433  trial 1' '^localhost:14431  trial 1' '^  result +PASS'

check env $TRUST $T -4 localhost:14433 localhost:14439 localhost:14431
expect "unreachable wins over a failed check, and the run keeps going" 1 \
    '^localhost:14439  trial 1' '^localhost:14431  trial 1'

# --- usage errors -----------------------------------------------------------
check $T;                         expect "no targets"           1 'no targets given' '^usage:'
check $T -4 -6 localhost;         expect "-4 with -6"           1 '-4 and -6 cannot be used together'
check $T -n 0 localhost;          expect "-n 0"                 1 '-n needs a whole number'
check $T -n abc localhost;        expect "-n abc"               1 "-n needs a whole number from 1 to 1000, not 'abc'"
check $T -x localhost;            expect "unknown option"       1 '(invalid|illegal) option' '^usage:'
check $T localhost:99999;         expect "port out of range"    1 'the port must be a number from 1 to 65535'
check $T https://example.com;     expect "a URL, not a host"    1 'give a host name, not a URL'
check $T 2001:db8::1;             expect "bare IPv6 address"    1 'write an IPv6 address as \[address\]:port'
check $T -h;                      expect "-h"                   0 '^usage:'

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
