# zrelaymesh

A deterministic C23 coordinator for paired UDP probes, one-hop forwarding
and regional peer selection. One caller-owned `zrm_mesh` holds 256 peers
and 256 active pairs. The library uses fixed storage and performs no I/O.
The example in `app/main.c` simulates both endpoints.

## Integration

Include `<zrelaymesh/zrelaymesh.h>` and compile `src/zrelaymesh.c` with
`-std=c23 -Iinclude`. Serialize calls per mesh. Use one monotonic
millisecond clock. Initialize once with `zrm_init(&mesh, rate, cost)`.
Both settings must be positive. Reinitializing clears all balances and
handles. Isolate old messages across restarts with a fresh transport epoch.

Register authenticated peers with unique nonzero IDs, verified nonzero
ASNs, observed network-order addresses, region, RTT in milliseconds and
uptime from 0 to 100. Supply IPv4 in the first four bytes with family 4.
Normalize mapped addresses to IPv4 before registration. The roster is fixed
for the lifetime of a mesh. Closing a pair preserves both accounts.

1. Use `zrm_classify` with externally measured reachability and mapping
   observations from the same socket at two destinations. Public reachability
   takes precedence. Otherwise a changing mapping indicates symmetric NAT
   and a stable mapping is treated as cone. This is a scheduling heuristic.
2. Call `zrm_punch_begin` with two registered IDs. Zero means failure.
   Call `zrm_punch_step` immediately and at least every 250 ms. On
   `probe_both`, instruct both endpoints to send simultaneously to each
   other's observed endpoint. Two symmetric peers get two attempts over
   500 ms. Other pairs get four over 1000 ms. Late ticks skip missed sends.
3. In `ZRM_RELAY`, the host is the single relay. Authenticate the sender
   and forward only to the other endpoint after `zrm_relay_admit_bytes`
   succeeds. Continue stepping for paired probes every five seconds.
   Call `zrm_punch_ack` only after verifying a fresh bidirectional direct
   exchange bound to this pair and handle. This switches to `ZRM_DIRECT`
   and disables relay admission. A handle alone proves no identity.
   Release the slot with `zrm_close`.

## Accounting

Each sender shares one token bucket across its circuits. It starts full,
holds one second of traffic and refills at `rate` bytes per second with
millisecond precision. Each admitted byte also consumes `cost` contributed
bytes. For example, cost 2 requires 200 verified bytes for 100 forwarded.
Credit starts at zero. Call `zrm_contribute` once for each independently
verified contribution. Never credit self-reports. Rejected requests spend
nothing. Enforce aggregate capacity and identity admission at the host.

## Selection

`zrm_select_diverse_peers` fills up to k IDs in one region. It independently
caps each IPv4 /16, IPv6 /32 and ASN at `max_per_bucket`. Zero cap selects
nothing. Minimum-cost bipartite matching maximizes the count up to k, then
minimizes the sum of `rtt_ms + 10 * (100 - uptime_pct)`. Results are ordered
by penalty then ID, independent of registration order. A single subnet
can occupy at most the cap, even with many identities. Check the returned
count before accepting a quorum. The caps alone cannot ensure independent
ownership or protect against collusion across networks.
