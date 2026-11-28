# Bounded offline quota continuation

The feature is opt-in. `GUARDEX_OFFLINE_QUOTA_WINDOW_MS=86400000` must be present
in the shared node `.env` used by both node-agent and quota-broker. Existing
nodes/controllers retain their five-second contract when it is absent. Apply
this only through the existing coordinated mandatory-quota fleet workflow;
never disable the required native byte gate to make an offline test pass.

The agent advertises `offline_quota_version: 1` only alongside a confirmed
mandatory hard-quota runtime. The controller checks fresh capability evidence
before issuing a long reservation. Each reservation is at most 4 MiB, bound to
the node, broker boot, credential and request identity, and charged atomically
against the single account/month ledger before any byte is forwarded. Its
expiry is clipped by the profile, subscription/promo and UTC month boundaries.
A long lease creates no extra monthly allowance or unlimited Free access.

Preparing a Free local profile requires all account routes to enforce quota,
then a management-authenticated call to `/v1/offline/quota/prepare` on the
selected node. The node accepts only a credential already in its reconciled
inventory and warms its private broker through a versioned opcode. A prepared
pool must contain at least 1 MiB with more than thirty seconds remaining.
No payload byte is issued and no reusable traffic credit is returned to the caller. A failed preparation does not replace a prior signed local profile.

A controller outage preserves only unspent, unexpired prepaid credit. An
explicit authorization denial clears it. Active pools recheck authorization
at most every thirty seconds, separately from their remaining account balance:
a zero unreserved balance does not erase bytes already paid for. Loss of the
controller cannot extend either the byte count or deadline. Broker restart
changes its boot identity and burns the pool; it never recreates credit from
a disk counter or refunds an unknown delivery. Known-unused settlements keep
the existing irrevocable-detach and idempotent-refund contract.

A rollback must retain the existing whole-fleet quiescence/counter receipts:
stop every enforcing broker/engine before restoring legacy ingress. This also
burns outstanding offline pools. Keep issued grant and settlement records and
the native usage baseline; never refund a pool just because its process stopped.

Validation includes concurrent PostgreSQL reservations from two nodes, capped
aggregate allowance, profile/subscription clipping, zero-unreserved-balance
authorization, device revocation, Premium cancellation, broker expiry/restart,
controller outage versus explicit denial, and race-detector coverage.
