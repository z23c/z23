# 10 — Wire adversaries: partition and heal a P2P link

## What this demonstrates

`docs/examples/10_wire_adversaries.c` drives `simnet_wire` (the deterministic
in-memory P2P harness in `engine/modules/sim/src/simnet_wire.c`) with two peers against
one node-under-test: an honest peer that completes the handshake, and a
`FLOOD` adversary that pushes unbounded bytes at the same node. It then closes
(`simnet_wire_partition_peer`) the honest peer's link mid-run — modeling "the
node's only real connection drops while an attacker connection stays up" —
confirms no `PERMANENT` blocker fires during the outage (no silent halt, just
a visibly closed link), reopens the link, and proves recovery with a fresh
ping/pong round trip. Everything is tick-keyed off a fixed seed, so the run
(including the final FNV fingerprint) is byte-for-byte reproducible.

## Build and run

Use the [Clang 23 and platform setup](../examples/README.md#quickstart). On macOS, use `gmake` in the command below.

```bash
make -j8 -C docs/examples run-10_wire_adversaries
```

Source: [10_wire_adversaries.c](../examples/10_wire_adversaries.c).
See `tests/harness/src/test_simnet_wire.c` for related harness coverage.

## Expected output (sketch)

The example reports handshake and ping, partition, outage statistics, heal,
and a fresh ping/pong. It exits nonzero if an asserted invariant fails.

## Key APIs used

- `engine/modules/sim/include/sim/simnet_wire.h` / `engine/modules/sim/src/simnet_wire_peer.c` —
  `simnet_wire_create_scenario`, `simnet_wire_start_peer_kind` (via the
  scenario's `peers[]`), `simnet_wire_run`.
- `engine/modules/sim/src/simnet_wire.c` — `simnet_wire_partition_peer` (per-link
  `WIRE_EVENT_OPEN`/`WIRE_EVENT_CLOSE`, egress pinned to peer slot 0),
  `simnet_wire_peer_send_ping`, `simnet_wire_peer_pong_received`,
  `simnet_wire_get_stats` (`peers_open`, `no_unexpected_permanent_blocker`,
  `monitor_failed`, `fingerprint`).
- `platform/modules/util/include/util/blocker.h` / `platform/modules/util/src/blocker.c` —
  `blocker_reset_for_testing` (clean baseline before creating a wire; not
  `ZCL_TESTING`-gated).
- `core/modules/net/include/net/net.h` — `MAX_RECV_MESSAGES` (the receive-queue bound
  the flood peer is checked against).

## Production counterpart

- Real handshake/framing/backpressure over actual sockets:
  `core/modules/net/src/msgprocessor.c` (dispatch table) and `core/modules/net/src/net.c`
  (`p2p_node` receive/send, `MAX_RECV_MESSAGES` enforcement) — the exact code
  `simnet_wire` drives directly, minus the socket layer.
- Real no-silent-halt / partitioned-peer detection on a live node:
  `engine/services/src/sync_monitor.c` and the supervisor liveness tree
  (`platform/modules/util/src/supervisor.c`; see `CLAUDE.md` "Adding state introspection"
  and `z23 dumpstate supervisor`), surfaced via `z23 dumpstate
  subsystem=blocker` instead of this example's direct
  `simnet_wire_get_stats()` polling.

## Notes

The in-memory harness does not exercise live sockets or prove live-network recovery. The examples Makefile shares the root build flags and object tree.
