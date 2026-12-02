# Relay beside an existing exit

Set `TOPOLOGY_RELAY_COMPANION=true` in a **separate topology-agent process**,
with a separate controller server identity, node secret and `TOPOLOGY_ROOT`.
The companion binds TCP/443 directly; an occupied socket prevents activation.
It accepts only controller-allowlisted SNI targets on public TCP/443 and keeps
the original end-to-end TLS byte stream, certificate pins and authentication.

This mode never invokes nft, ip, wg, iptables or Docker and cannot generate a
WireGuard key. It rejects ingress/exit assignments, UDP forwarding, stale or
mutated revisions, and state directories containing another topology role.
Unassignment closes only its listener and writes its own tombstone. The host's
ordinary exit agent and its state directory remain independent.

Run as a dedicated system user with only CAP_NET_BIND_SERVICE, a read-only
system and its own StateDirectory. A separate metrics-only management agent can
use a free high TCP port and the host's existing valid management certificate.
Restrict that management port to the controller source before starting it. Do
not reuse the exit node's identity or expose its management secret to the
companion. The normal verified controller HTTPS channel remains mandatory.
If the host uses UFW, add only an owned TCP/443 listener allowance and the
controller-source-only management-port allowance. Keep UFW enabled and preserve
all existing exit/forwarding rules; an earlier nft accept does not override a
later UFW drop. Remove exactly those two allowances on permanent rollback.

Stage the new relay as a new managed server/role and lower-priority routes,
outside the two published candidates while qualifying it. Require full pinned
authenticated transfers before promotion, then physical mobile tests with the
fresh signed address list. Record the host's WireGuard public keys, interface
state, routes and existing firewall policy before and after. Keep a bounded
promotion rollback; never flush shared firewall tables or restart the exit.

Rollback: restore only the new routes' previous priorities or disable the new
relay role, wait for the signed candidate list to withdraw it, then stop the two
companion services. Remove only their management-port guard. Preserve the
original exit service and all exit/WireGuard data.
