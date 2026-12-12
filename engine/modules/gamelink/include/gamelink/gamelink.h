/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * gamelink — the DATAGRAM profile of the UDP session transport designed in
 * docs/work/DIRECT_TRANSPORT.md "Component 1". One unreliable-sequenced,
 * authenticated-encrypted datagram channel between two fleet peers that have
 * ALREADY paired over Noise, for traffic where a late packet is worthless:
 * aircraft state at 30-60 Hz, telemetry, a latency probe.
 *
 * What it is not: it is not a handshake, not a rendezvous, and not a reliable
 * stream. The peers must already share session key material and must already
 * be able to reach each other. The reliable side channel a match setup uses is
 * the ZSTRM mux over the paired session (engine/composition/src/mesh_stream.c);
 * this module never retransmits and never reorders, because a game snapshot
 * that arrives late is worse than one that never arrives.
 *
 * The design is deliberately small enough to reason about:
 *   - packets use ChaCha20-Poly1305 by default or SHAKE256-Wrap with the
 *     opt-in v2 profile. HKDF-SHA3-256 derives the directional subkeys;
 *   - the AEAD nonce IS the 64-bit sequence number, so a nonce is never
 *     reused and the module REFUSES to send rather than wrap;
 *   - a bounded replay window drops old and duplicate sequence numbers
 *     before any decryption happens;
 *   - a packet that fails any bound or the AEAD tag is dropped silently and
 *     counted. The session stays up: on an open UDP port anyone may send
 *     bytes, so a bad packet is ordinary weather, not an incident.
 *
 * Payload ceiling is GAMELINK_MAX_PAYLOAD bytes, chosen to stay inside a
 * 1280-byte IPv6 minimum MTU with the header and tag. It holds roughly two
 * dozen aircraft states (apps/skycombat aircraft_t is 48 bytes), which is a
 * whole match in one datagram.
 *
 * The clock is injected. Nothing here reads a wall clock, so a test can
 * assert an exact RTT instead of a tolerance.
 *
 * See docs/node/GAMELINK.md.
 */

#ifndef ZCL_GAMELINK_H
#define ZCL_GAMELINK_H

#include "platform/clock.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ── Wire geometry ───────────────────────────────────────────────────── */

/* magic[3] "ZGL" | version | session_id:8 | seq:8 | ack:8 | ack_bits:4 |
 * flags:1 | reserved:1, all big-endian. The whole header is the AEAD's
 * additional data, so a single flipped bit anywhere in it fails the tag. */
#define GAMELINK_HEADER_BYTES 34u
#define GAMELINK_TAG_BYTES 16u
#define GAMELINK_MAX_PAYLOAD 1200u
#define GAMELINK_MAX_DATAGRAM \
    (GAMELINK_HEADER_BYTES + GAMELINK_MAX_PAYLOAD + GAMELINK_TAG_BYTES)
#define GAMELINK_VERSION 1u

/* Header flag bits. PING and PONG are control frames: they are answered and
 * measured inside the module and are never handed to the receive callback. */
#define GAMELINK_FLAG_PING 0x01u
#define GAMELINK_FLAG_PONG 0x02u

/* How far behind the highest accepted sequence number a datagram may be and
 * still be delivered. Anything older is `dropped_old`: on a link where 60
 * snapshots a second are in flight, a packet 64 behind is a second stale. */
#define GAMELINK_REPLAY_WINDOW 64u
#define GAMELINK_V2_REPLAY_WINDOW 256u
#define GAMELINK_V2_MAX_ACK_RANGES 4u
#define GAMELINK_V2_UDP_CEILING 1232u
/* Standalone v2 sessions can explicitly negotiate a larger UDP payload. */
#define GAMELINK_DPLPMTUD_MAX 1472u
#define GAMELINK_DPLPMTUD_LOSSES 3u

struct gamelink_ack_range {
    uint64_t first;
    uint64_t last;
};

struct gamelink_pmtu;
struct gamelink_discovery {
    struct gamelink_pmtu *path;
    uint64_t probe_seq, sent_us, srtt_us;
    struct gamelink_ack_range large_ranges[GAMELINK_V2_REPLAY_WINDOW];
    uint64_t loss_due_us, large_count;
    uint64_t confirm_seq, confirm_due_us;
    unsigned range_count;
    bool large_overflow;
};

enum gamelink_profile {
    GAMELINK_PROFILE_CHACHA20_POLY1305_V1 = 1,
    GAMELINK_PROFILE_SHAKE256_V2 = 2,
};

/* Inclusive packet intervals, newest first. A gap separates each pair. */
struct gamelink_packet_event {
    uint64_t packet_number;
    size_t wire_bytes;     /* UDP payload, including the header and tag */
    int64_t monotonic_ns;  /* local send attempt or authenticated receive */
    uint8_t flags;        /* GAMELINK_FLAG_* */
    uint8_t ack_count;
    struct gamelink_ack_range ack_ranges[GAMELINK_V2_MAX_ACK_RANGES];
};

/* Synchronous observers run after the send or receive commits, including
 * control packets. The event is borrowed for the call. Observers must not
 * reenter or mutate the session. A receive event contains the peer's
 * authenticated ACK ranges. A send event contains this packet's own ACKs. */
typedef void (*gamelink_packet_fn)(void *user,
                                   const struct gamelink_packet_event *event);

struct gamelink_config {
    enum gamelink_profile profile;
    /* v2 requires an explicit nonzero epoch shared by both peers. Each role
     * must strictly increase the epoch when reopening with the same material.
     * The process-local guard prevents nonce reuse even after close.
     * device_pairing owns durable monotonicity across processes and restarts.
     * v1 ignores this field. */
    uint64_t key_epoch;
    uint16_t replay_window; /* v2: 1..256, zero uses 256 */
    uint16_t udp_ceiling;   /* v2: 168..1232 bytes, zero uses 1232 */
    gamelink_packet_fn on_sent;
    gamelink_packet_fn on_received;
    void *user;
};

/* Byte caps, enforced numerically rather than by convention. The bucket is
 * the pacing cap of the design note: a session may burst BURST bytes and
 * then sustain RATE bytes per second. The blockchain wins contention by
 * construction because this transport shares no code and no socket with it. */
#define GAMELINK_DEFAULT_RATE_BYTES_PER_S (4u * 1024u * 1024u)
#define GAMELINK_DEFAULT_BURST_BYTES (1u * 1024u * 1024u)

/* Pongs answered per second to authenticated pings, paid outside the byte cap. */
#define GAMELINK_PONG_PER_S 64u

/* ── Key material ────────────────────────────────────────────────────── */

/* What a paired Noise session hands this module. The Noise implementation
 * exposes no dedicated exporter — noise_hs_split() zeroizes the chaining key
 * it would have to come from — so the caller passes the material it DOES
 * hold: the two directional record-layer keys and the transcript hash. The
 * security consequences are written down in docs/node/GAMELINK.md; they are not
 * hidden behind this struct. */
#define GAMELINK_MATERIAL_BYTES 96u

/* ── Statistics ──────────────────────────────────────────────────────── */

struct gamelink_stats {
    /* Latency, from ping/pong round trips. Zero until the first pong. */
    uint64_t rtt_us;
    uint64_t jitter_us;   /* EWMA of |rtt - previous rtt|, RFC 3550 shape */
    uint64_t loss_ppm;    /* parts per million, from receive-side seq gaps */
    /* Volume. */
    uint64_t sent;        /* datagrams handed to the socket */
    uint64_t recv;        /* datagrams that authenticated and were accepted */
    uint64_t sent_bytes;
    uint64_t recv_bytes;
    /* Every way a datagram did not become a delivery. Separate counters,
     * because "it did not arrive" and "somebody sent us garbage" are
     * different facts and one refusal must never be read as the other. */
    uint64_t dropped_old;       /* behind the replay window, or a duplicate */
    uint64_t dropped_auth;      /* header parsed, AEAD tag did not verify */
    uint64_t dropped_malformed; /* short, wrong magic/version, bad reserved */
    uint64_t pings_sent;
    uint64_t pongs_recv;
    uint64_t pongs_suppressed; /* pings left unanswered over the pong budget */
};

/* ── The datagram seam ───────────────────────────────────────────────── */

#define GAMELINK_IO_BATCH 16u
#define GAMELINK_NET_EMSGSIZE (-2)

struct gamelink_payload {
    const uint8_t *data;
    size_t len;
};

struct gamelink_rx_datagram {
    uint8_t data[GAMELINK_DPLPMTUD_MAX];
    size_t len;
    uint8_t addr[4];
    uint16_t port;
    bool malformed; /* truncated payload or invalid source endpoint */
};

struct gamelink_batch_result {
    size_t count; /* committed prefix, even when the next datagram fails */
    bool too_large; /* first uncommitted slot failed with EMSGSIZE */
};

struct gamelink_batch_ops {
    struct gamelink_batch_result (*send)(void *ctx, const uint8_t addr[4],
        uint16_t port, const struct gamelink_payload *datagrams, size_t count);
    size_t (*recv)(void *ctx, struct gamelink_rx_datagram *datagrams, size_t count);
};

/* Where a session sends and receives datagrams. A session opened with
 * gamelink_open uses its own non-blocking UDP socket; a session opened with
 * gamelink_open_ops uses this table, so it can run over a caller-owned socket
 * or a deterministic test network. Addresses are IPv4 in network byte order
 * and ports in host byte order.
 *   send  — returns the byte count handed to the network, or < 0.
 *   recv  — returns the byte count of one datagram (writing its source), or
 *           <= 0 when nothing is queued. */
struct gamelink_ops {
    int (*send)(void *ctx, const uint8_t addr[4], uint16_t port,
                const void *data, size_t len);
    int (*recv)(void *ctx, void *data, size_t cap, uint8_t addr[4],
                uint16_t *port);
    void *ctx;
    /* Optional synchronous I/O for up to GAMELINK_IO_BATCH datagrams. */
    const struct gamelink_batch_ops *batch;
};

/* A seam borrowing a nonblocking IPv4 UDP socket and its handle storage.
 * The caller retains ownership of both. */
struct gamelink_ops gamelink_udp_ops(intptr_t *socket);

/* ── A session ───────────────────────────────────────────────────────── */

/* The caller owns the storage: this module allocates nothing, so a game loop
 * can hold the session in its own arena and a test can hold it on the stack.
 * The fields are readable — an operator surface prints several of them — but
 * only gamelink_* functions may write them, with one documented exception:
 * a test may set send_seq to exercise the nonce-wrap refusal. */
struct gamelink {
    bool open;
    bool initiator;
    uint64_t session_id;
    uint8_t tx_key[32];
    uint8_t rx_key[32];

    /* Socket + peer. The address is stored in its wire form so the send path
     * does no resolution and no allocation. */
    intptr_t socket;          /* -1 when closed; a platform_socket_t widened
                               * so this header need not pull in winsock */
    uint8_t peer_addr[4];     /* IPv4, network byte order */
    uint16_t peer_port;       /* host byte order */
    uint16_t local_port;      /* the port the bind actually got */
    struct gamelink_ops ops;  /* ops.send is NULL for a socket session */

    /* Sequencing. send_seq is the next nonce; it never repeats. */
    uint64_t send_seq;
    uint64_t sent_frontier;  /* one past the highest successful v2 send */
    uint64_t recv_highest;    /* highest sequence accepted so far */
    uint64_t recv_window;     /* bitmap of the 64 sequences at or below it */
    bool recv_any;            /* false until the first accepted datagram */
    uint64_t recv_first;      /* the first sequence accepted, for loss */
    uint64_t recv_window_v2[GAMELINK_V2_REPLAY_WINDOW / 64u];
    uint64_t recovered_window_v2[GAMELINK_V2_REPLAY_WINDOW / 64u];
    struct gamelink_config config;
    struct gamelink_discovery discovery;

    /* Pacing. */
    uint64_t rate_bytes_per_s;
    uint64_t burst_bytes;
    int64_t bucket_bytes;
    int64_t bucket_last_ns;
    int64_t pong_window_ns;
    uint32_t pong_window_count;

    /* Latency. */
    uint64_t rtt_us;
    /* Jitter is held in SIXTEENTHS of a microsecond, which is what RTP's own
     * implementation of the RFC 3550 estimator does. The divide-by-16 is the
     * filter; applying it to the stored value instead would quantize every
     * jitter under 16 us to a flat zero, which on a loopback link is all of
     * them. gamelink_stats() reports the microseconds. */
    int64_t jitter_scaled_us16;
    bool have_rtt;

    const clock_iface_t *clock;
    struct gamelink_stats stats;
};

/* Every way this refuses. There is no generic failure. */
enum gamelink_status {
    GAMELINK_OK = 0,
    GAMELINK_ARGUMENT,      /* a NULL, or a field over its bound */
    GAMELINK_ADDRESS,       /* the bind or peer address is not parseable */
    GAMELINK_SOCKET,        /* the operating system refused the socket */
    GAMELINK_CLOSED,        /* the session is not open */
    GAMELINK_TOO_LARGE,     /* payload over GAMELINK_MAX_PAYLOAD */
    GAMELINK_RATE,          /* the byte cap says not yet */
    GAMELINK_NONCE_EXHAUSTED, /* sending would reuse a nonce; refuse instead */
    GAMELINK_SEND_FAILED,   /* the socket accepted nothing */
    GAMELINK_POLICY_REFUSED, /* blocked by active onion-only or direct policy */
    GAMELINK_EPOCH_REUSED,   /* v2 epoch is at or below the role's high water mark */
    GAMELINK_EPOCH_GUARD_UNAVAILABLE, /* v2 epoch could not be recorded safely */
};

const char *gamelink_status_label(enum gamelink_status status);

/* Derive the two directional datagram subkeys and the session id from a
 * paired session's material. Exposed on its own so a caller can derive
 * without opening a socket, and so the derivation has a test of its own.
 * `initiator` must differ between the two ends: it decides which subkey each
 * end seals with. Returns false only on a NULL or a short material. */
bool gamelink_derive_keys(const uint8_t *material, size_t material_len,
                          bool initiator, uint8_t tx_key[32],
                          uint8_t rx_key[32], uint64_t *session_id);

/* Open a datagram session.
 *   material     — the paired session's key material (>= 32 bytes).
 *   initiator    — true on exactly one of the two ends.
 *   local_bind   — "ip:port" to bind, e.g. "127.0.0.1:0" for an ephemeral
 *                  port; read the port back from link->local_port.
 *   peer_addr    — "ip:port" of the peer, or NULL to bind without a peer
 *                  (an echo endpoint learns its peer from the first
 *                  datagram that authenticates).
 *   clock        — injected clock, or NULL for the process default.
 * The socket is non-blocking: gamelink_poll never waits. */
enum gamelink_status gamelink_open(struct gamelink *link,
                                   const uint8_t *material,
                                   size_t material_len, bool initiator,
                                   const char *local_bind,
                                   const char *peer_addr,
                                   const clock_iface_t *clock);

/* Open a session over a caller-supplied datagram seam. Keys, sequencing,
 * replay window and byte cap are identical to gamelink_open; no socket is
 * created and gamelink_close does not close anything the caller owns.
 * `peer_addr` is the peer's IPv4 address, or NULL to learn it from the first
 * datagram that authenticates (with `peer_port` 0). */
enum gamelink_status gamelink_open_ops(struct gamelink *link,
                                       const uint8_t *material,
                                       size_t material_len, bool initiator,
                                       const uint8_t peer_addr[4],
                                       uint16_t peer_port,
                                       const struct gamelink_ops *ops,
                                       const clock_iface_t *clock);

/* Explicit profile selection. A NULL config selects the v1 defaults.
 * v2 accepts only v2 frames and learns a new peer endpoint from an
 * authenticated packet that advances the receive frontier. A zero v2 epoch
 * returns GAMELINK_ARGUMENT. The process keeps 256 material/role entries
 * without eviction and refuses new entries at capacity. */
enum gamelink_status gamelink_open_config(
    struct gamelink *link, const uint8_t *material, size_t material_len,
    bool initiator, const char *local_bind, const char *peer_addr,
    const clock_iface_t *clock, const struct gamelink_config *config);
enum gamelink_status gamelink_open_ops_config(
    struct gamelink *link, const uint8_t *material, size_t material_len,
    bool initiator, const uint8_t peer_addr[4], uint16_t peer_port,
    const struct gamelink_ops *ops, const clock_iface_t *clock,
    const struct gamelink_config *config);

/* Standalone v2 only. Both ends opt in with their agreed UDP ceiling
 * (1200..1472), replacing the fixed config ceiling. The caller provides
 * exclusive storage from gamelink_recovery.h until close. Drive tick after
 * poll, even when idle. OK includes no probe due. Report external EMSGSIZE
 * with the rejected UDP payload size. Use a nonfragmenting transport with bidirectional ACKs. */
bool gamelink_dplpmtud_enable(struct gamelink *link, struct gamelink_pmtu *path,
                              uint16_t ceiling);
enum gamelink_status gamelink_dplpmtud_tick(struct gamelink *link);
void gamelink_dplpmtud_emsgsize(struct gamelink *link, uint16_t size);

/* Current plaintext ceiling. For v2 it accounts for the ACK ranges that
 * would be emitted now, so poll can change it. Returns zero when closed. */
size_t gamelink_max_payload(const struct gamelink *link);

/* Send one datagram up to gamelink_max_payload(link). The sequence number used
 * is returned through `out_seq` when it is not NULL. Refuses rather than
 * wrapping the nonce, and refuses when the byte cap is exhausted. */
enum gamelink_status gamelink_send(struct gamelink *link,
                                   const uint8_t *payload, size_t len,
                                   uint64_t *out_seq);

/* Send a prefix of up to GAMELINK_IO_BATCH payloads. Retry from the returned
 * count. V2 spends a fresh nonce for each sealed attempt, and only committed
 * datagrams consume byte credit. V1 and single-datagram seams send serially. */
size_t gamelink_send_batch(struct gamelink *link,
                          const struct gamelink_payload *payloads, size_t count);

/* Drain a bounded burst, delivering each accepted
 * datagram to `cb`. Control frames (ping/pong) are answered and measured
 * here and are never delivered. Returns the number of datagrams delivered;
 * `cb` may be NULL to drain and count without delivering. A callback may
 * close the session but must not reenter poll. */
typedef void (*gamelink_recv_fn)(void *user, uint64_t seq,
                                 const uint8_t *payload, size_t len);
size_t gamelink_poll(struct gamelink *link, gamelink_recv_fn cb, void *user);

/* Send one ping. The peer's poll answers it with a pong carrying the same
 * send time, so the round trip is measured with one clock and no clock
 * comparison between machines. */
enum gamelink_status gamelink_ping(struct gamelink *link);

/* A consistent snapshot of the counters, with the derived rates filled in. */
void gamelink_stats(const struct gamelink *link, struct gamelink_stats *out);

/* Close the socket and zeroize both subkeys. Safe on an already-closed
 * session. */
void gamelink_close(struct gamelink *link);

/* ── The probe (gamelink_probe.c) ────────────────────────────────────── */

/* Run a ping/pong probe for `rounds` exchanges against `peer`, driving the
 * echo side through `echo` when it is not NULL (the in-process loopback
 * form the operator leaf and the tests both use). `interval_ns` is the gap
 * between pings on the injected clock. Returns the number of pongs seen. */
size_t gamelink_probe_run(struct gamelink *link, struct gamelink *echo,
                          size_t rounds, int64_t interval_ns);

/* Answer pings for one drain of the socket, replying to each. This is what
 * an echo endpoint calls in its loop; gamelink_poll already does it, so this
 * is only a name for that intent. Returns datagrams processed. */
size_t gamelink_probe_serve(struct gamelink *echo);

/* Append this link's latency vitals to the fleet ledger. The metric ids are
 * `link.rtt_us`, `link.jitter_us` and `link.loss_ppm` in
 * engine/composition/fleet_vitals.def; appending rows to that catalog is not
 * a schema change, because a vital's identity is its position and these were
 * added at the end. Writes one row per known statistic and returns how many
 * rows were appended, 0 when nothing is known yet or the ledger refused. */
struct zcl_fleet_ledger;

#endif /* ZCL_GAMELINK_H */
