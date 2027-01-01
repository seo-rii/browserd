#!/usr/bin/env bash
# Linux qualification of platform trust, peer pinning and SNI. The test
# destination exists only on loopback in a new, disconnected network namespace.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
fixture_dir=$(mktemp -d)
trap 'rm -rf -- "$fixture_dir"' EXIT
cargo test --locked -p browserd-egress --lib --no-run --message-format=json | python3 -c '
import json, sys
for line in sys.stdin:
    item = json.loads(line)
    if item.get("executable") and item.get("profile", {}).get("test"):
        print(item["executable"])
' > "$fixture_dir/test-binary"
test_binary=$(cat "$fixture_dir/test-binary")
test -x "$test_binary"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=fixture-ca \
    -addext basicConstraints=critical,CA:TRUE -keyout "$fixture_dir/ca.key" -out "$fixture_dir/ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj /CN=fixture.test \
    -keyout "$fixture_dir/host.key" -out "$fixture_dir/host.csr" 2>/dev/null
openssl x509 -req -days 1 -in "$fixture_dir/host.csr" -CA "$fixture_dir/ca.pem" \
    -CAkey "$fixture_dir/ca.key" -CAcreateserial -extfile <(echo 'subjectAltName=DNS:fixture.test') \
    -out "$fixture_dir/host.pem" 2>/dev/null
unshare --user --map-root-user --net --mount --propagation private bash -eu -o pipefail -s -- "$fixture_dir" "$test_binary" <<'ISOLATED'
fixture_dir=$1
ip link set lo up
ip addr add 93.184.216.34/32 dev lo
printf '%s\n' '93.184.216.34 fixture.test wrong-name.test' '127.0.0.1 private.test' > "$fixture_dir/hosts"
mount --bind "$fixture_dir/hosts" /etc/hosts
python3 - "$fixture_dir" <<'PY' &
import pathlib, socket, ssl, sys
root = pathlib.Path(sys.argv[1])
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(root / 'host.pem', root / 'host.key')
# TLS can invoke the callback more than once for the same handshake. Check
# every observed name per accepted connection, including the rejected one.
names = []
def inspect_sni(sock, name, context):
    names.append(name)
tls.set_servername_callback(inspect_sni)
with socket.socket() as server:
    server.settimeout(10)
    server.bind(('93.184.216.34', 443))
    server.listen()
    (root / 'ready').touch()
    for expected in ('fixture.test', 'wrong-name.test'):
        peer, _ = server.accept()
        names.clear()
        with peer:
            try:
                with tls.wrap_socket(peer, server_side=True) as conn:
                    conn.settimeout(5)
                    headers = conn.makefile('rb')
                    assert headers.readline() == b'GET / HTTP/1.1\r\n'
                    while headers.readline() not in (b'\r\n', b''):
                        pass
                    conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\npinned')
            except ssl.SSLError:
                pass
        if not names or any(name != expected for name in names):
            raise SystemExit(f"expected SNI {expected!r} on this connection, observed {names!r}")
PY
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true' EXIT
for ((i=0; i<100; i++)); do
    [[ ! -f "$fixture_dir/ready" ]] || break
    sleep .05
done
test -f "$fixture_dir/ready"
SSL_CERT_FILE="$fixture_dir/ca.pem" "$2" --ignored read_hop_certifies_original_hostname
wait "$server_pid"
trap - EXIT
ISOLATED
