#!/bin/bash
# opcua-once against an OPC UA server from another code base: asyncua (Python). Not part of `cargo test`: it needs uv
# and, for the first run, the network. Python 3.12: asyncua 1.1.5 does not run on 3.14. Usage: interop/run.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/.."
cargo build -q
tool="$PWD/target/debug/opcua-once"
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
work=$(mktemp -d)
cleanup() { kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
mkdir "$work/plant"
uv run -q --no-project --python 3.12 --with 'asyncua==1.1.5' python "$here/plant.py" "$port" "$work/plant" >"$work/log" 2>&1 &
for _ in $(seq 1 120); do grep -q '^ready' "$work/log" && break; sleep 0.5; done
grep -q '^ready' "$work/log" || { echo "the plant did not start"; cat "$work/log"; exit 1; }
ns=$(sed -n 's/^ready ns=//p' "$work/log")
url="opc.tcp://127.0.0.1:$port"
export OPCUA_ONCE_PKI="$work/pki"
echo "asyncua on $url (ns=$ns)"

failed=0
# expect <exit code> <stdout, or - for any> <arguments...>
expect() {
  local code=$1 out=$2; shift 2
  local got rc=0
  got=$("$tool" "$@" 2>"$work/err") || rc=$?
  if [ "$rc" != "$code" ] || { [ "$out" != "-" ] && [ "$got" != "$out" ]; }; then
    echo "FAILED: opcua-once $*"; echo "  exit $rc (expected $code), stdout: $got (expected $out)"; sed 's/^/  /' "$work/err"; failed=1
  else
    echo "ok: $* -> $rc ${got}"
  fi
}
node() { echo "ns=$ns;s=Line1.$1"; }

# no security, by name
expect 0 12.5 read "$url" "$(node Speed)" --security none
expect 0 '[20.5,21.0,19.75]' read "$url" "$(node Temps)" --security none
expect 0 9 write "$url" "$(node Count)" 9 --security none
expect 0 9 read "$url" "$(node Count)" --security none
expect 0 70001 write "$url" "$(node Total)" 70001 --security none
expect 0 0.25 write "$url" "$(node Level)" 0.25 --security none
expect 0 '"manual"' write "$url" "$(node Mode)" manual --security none
expect 0 '[1.5,2]' write "$url" "$(node Temps)" '[1.5, 2]' --security none
expect 0 5 call "$url" "ns=$ns;s=Line1" "$(node Add)" 3 2 --security none
expect 0 '[true,"left 40"]' call "$url" "ns=$ns;s=Line1" "$(node Move)" 40 left --security none
expect 0 '"manual"' wait "$url" "$(node Mode)" --until manual --within 5 --security none
# not done
expect 1 "" write "$url" "$(node Count)" 70000 --security none
expect 1 "" write "$url" "$(node Locked)" 2 --security none
expect 1 "" read "$url" "ns=$ns;s=Line1.Nowhere" --security none
expect 1 "" call "$url" "ns=$ns;s=Line1" "$(node Add)" 3 --security none
expect 1 "" wait "$url" "$(node Ready)" --until true --every 50 --within 0.5 --security none
# secured: refused until the certificate is trusted by its thumbprint
expect 1 "" read "$url" "$(node Speed)"
thumbprint=$(sed -n 's/.*opcua-once trust \([0-9a-fA-F]\{40\}\).*/\1/p' "$work/err" | head -1)
[ -n "$thumbprint" ] || { echo "FAILED: the refusal names no thumbprint"; cat "$work/err"; failed=1; }
expect 0 - trust "$thumbprint"
expect 0 12.5 read "$url" "$(node Speed)"
for policy in aes256sha256rsapss basic256sha256 aes128sha256rsaoaep; do
  for mode in sign signandencrypt; do
    expect 0 21 write "$url" "$(node Speed)" 21 --security "$policy" --mode "$mode"
    expect 0 21.0 read "$url" "$(node Speed)" --security "$policy" --mode "$mode"
  done
done
expect 0 - endpoints "$url"
[ "$failed" = 0 ] && echo "interop with asyncua: all as expected" || { echo "interop with asyncua: FAILED"; echo "--- the plant's log"; cat "$work/log"; exit 1; }
