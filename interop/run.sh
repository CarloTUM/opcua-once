#!/bin/bash
# opcua-once, its command line and its MCP server, against an OPC UA server from another code base: asyncua (Python). Not part of `cargo test`: it needs uv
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
# what is below a node
has() { case "$2" in *"$3"*) echo "ok: $1 has $3";; *) echo "FAILED: $1 lacks $3"; echo "  $2"; failed=1;; esac; }
has "browse" "$("$tool" browse "$url" --security none 2>/dev/null)" "{\"class\":\"object\",\"name\":\"Line1\",\"node\":\"ns=$ns;s=Line1\"}"
below=$("$tool" browse "$url" "ns=$ns;s=Line1" --security none 2>/dev/null)
has "browse Line1" "$below" "{\"class\":\"variable\",\"name\":\"Speed\",\"node\":\"$(node Speed)\"}"
has "browse Line1" "$below" "{\"class\":\"method\",\"name\":\"Move\",\"node\":\"$(node Move)\"}"
expect 1 "" browse "$url" "ns=$ns;s=Line1.Nowhere" --security none
# an agent, over the Model Context Protocol on standard input and output, secured
call() { echo "{\"jsonrpc\":\"2.0\",\"id\":$1,\"method\":\"tools/call\",\"params\":{\"name\":\"$2\",\"arguments\":$3}}"; }
agent=$({
  echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"interop","version":"0"}}}'
  echo '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  call 2 read "{\"node\":\"$(node Mode)\"}"
  call 3 write "{\"node\":\"$(node Count)\",\"value\":12}"
  call 4 write "{\"node\":\"$(node Count)\",\"value\":70000}"
  call 5 write "{\"node\":\"$(node Level)\",\"value\":0.75}"
  call 6 call "{\"object\":\"ns=$ns;s=Line1\",\"method\":\"$(node Add)\",\"inputs\":[3,4]}"
  call 7 browse "{\"node\":\"ns=$ns;s=Line1\"}"
} | "$tool" mcp "$url" --allow-write "$(node Count)" --allow-call "$(node Add)" 2>"$work/err") || { echo "FAILED: opcua-once mcp"; sed 's/^/  /' "$work/err"; failed=1; }
answer() { echo "$agent" | grep "\"id\":$1[,}]" || true; }
has "mcp initialize" "$(answer 1)" '"protocolVersion":"2025-06-18"'
has "mcp read" "$(answer 2)" '"structuredContent":{"outcome":"done","value":"manual"}'
has "mcp write" "$(answer 3)" '"structuredContent":{"outcome":"done","value":12}'
has "mcp write, out of range" "$(answer 4)" '"outcome":"not_done"'
has "mcp write, not allowed" "$(answer 5)" 'may not be written'
has "mcp call" "$(answer 6)" '"structuredContent":{"outcome":"done","value":7}'
has "mcp browse" "$(answer 7)" "\"node\":\"$(node Speed)\""
expect 0 12 read "$url" "$(node Count)"
expect 0 0.25 read "$url" "$(node Level)"
[ "$failed" = 0 ] && echo "interop with asyncua: all as expected" || { echo "interop with asyncua: FAILED"; echo "--- the plant's log"; cat "$work/log"; exit 1; }
