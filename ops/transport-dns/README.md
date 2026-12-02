# Repair inherited transport DNS

On 2026-12-02, an authenticated Naive HTTP/2 CONNECT on Poland returned 200,
then reset the inner TLS stream. Caddy logged DNS failures against a provider
IPv6 nameserver rejected by the transport UID egress fence. Both IPv4 provider
resolvers also failed from the shared exit. The issue reproduced for both
owned probe origins on direct ingress and both Moscow relays (6/6 failures).

The repository already declared IPv4 DNS, but Poland's long-running container
predated that change. The other four ingress transport containers also inherited
host resolvers; four production Compose files were missing the setting.
TrustTunnel runner DNS was already correct on all five nodes.

`repair.py` validates both IPv4 resolvers from UID 65532 through the existing
egress policy, validates the exact container, and reports a read-only preflight:

```sh
python3 repair.py
python3 repair.py --apply --expected-id EXACT_PREFLIGHT_CONTAINER_ID
```

The apply step backs up the resolver, Compose file and private Docker inspect
under a mode-0700 root directory, adds only the transport service's DNS setting
where missing, validates the complete resolved Compose model, and updates the
Docker-managed resolver in place. It verifies identical container/process,
image, mounts, security, resource limits and other configuration afterward.
Docker preserves a manually changed resolver; the Compose setting supplies the
same servers on recreation. No listener or tunnel process is restarted.
`HostConfig.Dns` remains its original value until recreation; this is explicitly
recorded rather than claimed changed. The live `/etc/resolv.conf` is verified.
An exception restores both files. Manual rollback uses `compose.before` and
`resolv.conf.before` from that node's backup, retaining the resolver inode.

Poland canary and final five-node verification each passed 30/30 authenticated
262144-byte transfers over strict TLS: two independent owned origins, direct
ingress and both relays. Container IDs/PIDs were unchanged on all five nodes.
This fixes the reproduced DNS defect; it does not establish the cause of all
historical Russian subscriber failures. Some recorded native Naive destinations
were already IP literals, and outer TLS timeouts require separate evidence.

Run guard tests with:

```sh
python3 -m unittest discover -s ops/transport-dns -p 'test_*.py'
```
