#!/usr/bin/env sh
# Run as root in a disposable Linux environment (requires openssl, setpriv).
set -eu
hook=${1:-$(dirname "$0")/guardex-trusttunnel-deploy-hook.sh}
hook=$(realpath "$hook")
[ "$(id -u)" = 0 ] || { echo 'root required for runtime UID/GID regression'; exit 1; }
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT INT TERM
mkdir -p "$root/node/data/trusttunnel/certs" "$root/lineage" "$root/bin"
printf '#!/bin/sh\necho restart >> "$TEST_RESTART_LOG"\n' > "$root/bin/docker"
chmod 755 "$root/bin/docker"
export TEST_RESTART_LOG="$root/restarts"
export PATH="$root/bin:$PATH"
export GUARDEX_NODE_ROOT="$root/node"
export RENEWED_LINEAGE="$root/lineage"
export RENEWED_DOMAINS="node.example.invalid"
printf 'hostname = "node.example.invalid"\n' > "$root/node/data/trusttunnel/hosts.toml"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$root/lineage/privkey.pem" -out "$root/lineage/fullchain.pem" -days 1 -subj /CN=node.example.invalid >/dev/null 2>&1
# The destination directory is runtime-traversable; the staging directory stays private.
chmod 755 "$root" "$root/node" "$root/node/data" "$root/node/data/trusttunnel" "$root/node/data/trusttunnel/certs"
sh "$hook"
key="$root/node/data/trusttunnel/certs/privkey.pem"
[ "$(stat -c '%a:%u:%g' "$key")" = '640:0:65532' ]
setpriv --reuid=65532 --regid=65532 --clear-groups test -r "$key"
if setpriv --reuid=65534 --regid=65534 --clear-groups test -r "$key"; then echo 'unrelated UID can read key';exit 1;fi
before=$(sha256sum "$key")
RENEWED_DOMAINS=other.example.invalid sh "$hook"
[ "$(sha256sum "$key")" = "$before" ]
# A mismatching renewed key must fail before touching the published pair.
openssl genrsa -out "$root/lineage/privkey.pem" 2048 >/dev/null 2>&1
if sh "$hook"; then echo 'mismatched key accepted';exit 1;fi
[ "$(sha256sum "$key")" = "$before" ]
[ "$(wc -l < "$root/restarts")" -eq 1 ]
echo 'renewal runtime access / other-UID denial / mismatch / unrelated-domain passed'
