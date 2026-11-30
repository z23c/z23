# Direct transports: UDP fast path, IP discovery, and disclosure control

**Design and partial implementation:** planned transport and privacy properties
below are targets, not guarantees. See the component status and current source.

> **Owner decision: build the UDP datagram fast path, PEX-lite
> clearnet discovery, and per-node disclosure posture as one parallel wave
> beside the mesh acceptance track.** Onion can provide a private
> fallback where configured and reachable ([`NAT_AND_ONION_TRANSPORT.md`](./NAT_AND_ONION_TRANSPORT.md)
> owns that landed layer); this document owns everything that makes nodes
> FAST without giving up censorship resistance or user control. Application
> plane only — no consensus surface anywhere below.

Private fleet invitation exchange follows the narrower
[`bootstrap joining contract`](./BOOTSTRAP_PLAN.md#private-fleet-joining):
onion only, with no direct candidate racing or clearnet fallback. The realtime
transport choices below do not authorize exposing a private fleet endpoint.

## The ladder this completes

1. TCP clearnet direct (`-addnode ip:port`) — shipped.
2. Coordinated hole-punch — deliberately deferred behind UPnP/mapping work;
   strict-NAT pairs fall back to TCP/onion until then, recorded honestly.
3. Onion circuit rendezvous/fallback — **implemented where configured and reachable**
   (raw dynhost streams, socketpair bridge, operator-directed peers).
4. **UDP direct sessions** — this document's subject: game/voice/video-grade
   latency between discovered peers.

Racing policy per realtime session: try transports in order UDP → TCP →
onion; every attempt measured; failures are named rows, never silent
fallbacks that hide a broken path.

## Component 1 — UDP session transport

New `core/modules/net/udp_transport.{h,c}`:

- One bound UDP port per node (`-udpport`, defaults adjacent to the P2P
  port). The port is application-plane only; block relay never rides it.
- Minimal framing (~32-byte header): session id, sequence, ack window,
  epoch. Two per-session profiles:
  - `DATAGRAM` — lossy-tolerant (game state, telemetry). No retransmit.
  - `ORDERED_RELIABLE` — bounded retransmit window (mini-KCP-style) for
    voice/video framing. Explicitly **not** QUIC; no congestion-policy
    ambition beyond pacing caps.
- Handshake authenticates via the existing Noise integration keyed to each
  node's secp256k1 identity; proof-of-possession precedes any reply larger
  than the handshake itself (amplification refusal), plus per-source-IP
  rate limits from byte one.
- Hard byte caps per session and global. The blockchain wins contention by
  construction: UDP egress yields before chain-critical traffic, and the
  cap is enforced numerically, not by convention.

**Status — only the DATAGRAM profile is implemented.**
`engine/modules/gamelink/` implements the unreliable-sequenced half of
this component: the fixed header, ChaCha20-Poly1305 per packet under an
HKDF-SHA3-256 subkey of the paired session, sequence-as-nonce with a
refusal instead of a wrap, a bounded replay window, byte caps, and
`z23 fleet link probe` ([`GAMELINK.md`](../node/GAMELINK.md)). It sits under
engine/ rather than the `core/modules/net/udp_transport.*` named above
because core/ is sealed; moving it changes no caller. NOT done: the
ORDERED_RELIABLE profile, the amplification-refusing handshake and
per-source-IP rate limits (both peers must already be paired and
mutually reachable), the `-udpport` node binding, and rung 2 hole
punching / rendezvous — a strict-NAT pair still has no path.

## Component 2 — discovery by IP: PEX-lite

Today onion peers are operator-directed and never gossiped — correct for
privacy, but it leaves "discover peers by IP" with no primitive at all.

- New `addr` wire message relaying **clearnet endpoints only**: addresses
  self-announced via `-externalip` plus the observed source address of
  inbound connections. Rate-capped per peer and per epoch.
- Onion endpoints are **never gossiped** — unchanged stance.
- Emission passes the node's disclosure-posture authority (component 4);
  a node whose posture forbids clearnet publication is never inserted into
  anyone's table by its own action.
- Acceptance: a fresh node connecting to ONE seed learns ≥2 dialable IPs
  without any operator file; hermit-mode capture test shows zero hits
  (below).

## Component 3 — session invites over ZMSG

`zses:v1` memo schema carried by the existing ZMSG p2p channel:
`{endpoints:{udp,tcp,onion}, app, psk}`, signed by the sender identity.

- Signaling is proposed to ride the same path as ordinary p2p chat; delivery is not guaranteed;
- Media dials the fastest endpoint the INVITE discloses, racing
  UDP → TCP → onion;
- A hermit can share exactly one direct endpoint with exactly one friend
  inside the point-to-point channel — precise sharing without public
  exposure. Broadcast posture governs directories; invite contents govern
  themselves.

## Component 4 — disclosure posture (user control)

One authority function consulted at EVERY advertisement emission point:
directory.json writer, ZDIR record builder, PEX relay hook, and invite
generator.

| Posture | Advertised | Meaning |
|---|---|---|
| `onion` (**default**) | onion endpoint only | reachable by anyone, privately |
| `clearnet` | onion + declared IP:port | fast path offered to all |
| `none` (hermit) | nothing, anywhere | dial-out only; syncs fine |

Rules:

- Default is `onion`. Clearnet publication requires an explicit operator
  act (`-externalip` present AND `-announce=clearnet`).
- Hermit nodes complete full sync, ZMSG, and UDP sessions while appearing
  in no discovery surface; a capture gate greps directory/PEX/census
  artifacts for their absence on every run.
- Honest limitation: unpublished does not mean unseen. A direct peer observes
  the connection source. Onion transport protects endpoint location; it does
  not guarantee invisibility or prevent every form of traffic correlation.
- Operator truth card in `z23 status`: one plain-language line ("the world
  can see: your .onion address") plus the single command to change posture.

## Measurement

RTT sampled per session and surfaced in census/status columns; the drill
publishes `{udp_rtt, loss%, tcp_rtt, onion_rtt}` triples per host pair to an
operator-local JSONL ledger (same XDG-state convention as the existing
join-clock ledger). UX and speed are managed numbers on main, not
adjectives.

## Lanes, risks, and gates

| Lane | Owner | Owns | Gate |
|---|---|---|---|
| A | dev-1 | `core/modules/net/udp_transport.*`, noise handshake, PEX msg + posture hook | M1 loopback handshake prints RTT |
| B | dev-2 | announce plumbing, directory/ZDIR fields, census RTT column | M2 PEX learning + hermit capture-test |
| C | dev-3 | `zses:v1` schema, invite/accept leaves, drill script, truth card | M3 real-internet session <100 ms recorded |

Merge order A→B→C. Named risks, documented not hidden: strict-NAT pairs
fall back until mapping/UPnP lands (rung 2); amplification blocked by
proof-of-possession + rate limits; scope discipline forbids QUIC ambitions;
the UDP layer can never touch consensus or block-relay paths because it
does not share code with them.

## Resilience layer: sticky connectivity

Goal: start the node anywhere and it finds peers — fast path first,
onion as a fallback where configured and reachable — without router configuration.

Mechanisms, in dependency order:

1. MESH-STUN — a connected peer echoes back the external `ip:port` it
   observes for us. Our own nodes are the reflectors; no third-party
   STUN dependency. Optional standards STUN (RFC 5389) client as a
   backup probe. Both trivially small C23.
2. Candidate exchange — over whichever channel connects first, peers
   trade direct candidates, then race: simultaneous TCP open where the
   NATs allow, else the onion channel keeps carrying traffic. Failure
   of the fast path is invisible to the operator.
3. Stickiness — per-peer last-good path (`direct|onion`) persisted in
   the peer store; restarts try the remembered path first.
4. Router assist — optional NAT-PMP/UPnP port-opening client, logged,
   disableable.

Security envelope unchanged: candidates confirmed by echo before use,
identity checks unchanged, unsolicited packets confer no authority.
Mesh acceptance extends the pair ledger: `path=direct|onion`,
punch attempts/successes per cycle.
