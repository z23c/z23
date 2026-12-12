/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * directlink channel: one direct UDP path between two paired nodes whose
 * datagrams are sealed under keys derived from a hybrid post-quantum
 * handshake secret and, inside one owner's fleet, a pairing secret.
 *
 * Composition, in order:
 *   1. Key derivation (directlink_channel_derive). Inputs are the handshake
 *      secret, a 32-byte pairing secret (psk), both peer identities and the
 *      per-attempt session id, all bound through HKDF-SHA3-256 under
 *      domain-separated labels. The pairing secret enters only through a
 *      one-way per-attempt derivation, so a channel key reveals nothing about
 *      it. The result is secret if EITHER the handshake secret OR the pairing
 *      secret is secret. The punch-probe MAC key is derived the same way and
 *      is unique per attempt.
 *   2. Punch (directlink_punch) with that probe key.
 *   3. Address confirmation: the working address carries no application
 *      data until each side has received one sealed CONFIRM datagram from it
 *      that only a holder of the channel keys can produce.
 *   4. Data: gamelink datagrams (ChaCha20-Poly1305, per-direction key, 64-bit
 *      counter nonce, 64-entry replay window). One type byte precedes the
 *      payload, so a datagram costs DIRECTLINK_CHANNEL_OVERHEAD bytes above
 *      the payload (IP and UDP headers excluded).
 *
 * The scope decides whether the pairing secret is mandatory: an intra_fleet
 * channel without one is refused by name; an inter_fleet channel may carry an
 * all-zero secret, meaning none.
 *
 * Rekey: application data sends stop with DIRECTLINK_CHANNEL_REKEY once a
 * direction has sent DIRECTLINK_CHANNEL_REKEY_DATAGRAMS datagrams. Control
 * frames (keepalive pings and pongs) continue until the session itself
 * refuses at the 64-bit nonce limit. The owner replaces the channel with a
 * fresh handshake and attempt id; there is no in-place rekey.
 *
 * The channel reads no clock of its own and opens no socket: the datagram
 * seam and the clock are injected, and the datagram source address is checked
 * against the confirmed working address. A path change needs a new attempt.
 */

#ifndef ZCL_GAMELINK_DIRECTLINK_CHANNEL_H
#define ZCL_GAMELINK_DIRECTLINK_CHANNEL_H

#include "gamelink/directlink_policy.h"
#include "gamelink/directlink_punch.h"
#include "gamelink/gamelink.h"
#include "gamelink/gamelink_recovery.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Recovery seams can report a datagram rejected as too large explicitly. */
#define DIRECTLINK_CHANNEL_NET_EMSGSIZE GAMELINK_NET_EMSGSIZE
#define DIRECTLINK_CHANNEL_SECRET_BYTES 32u
#define DIRECTLINK_CHANNEL_HANDSHAKE_MIN 32u
#define DIRECTLINK_CHANNEL_HANDSHAKE_MAX 128u
#define DIRECTLINK_CHANNEL_MAX_PAYLOAD (GAMELINK_MAX_PAYLOAD - 1u)
#define DIRECTLINK_CHANNEL_OVERHEAD \
    (GAMELINK_HEADER_BYTES + 1u + GAMELINK_TAG_BYTES)
#define DIRECTLINK_CHANNEL_REKEY_DATAGRAMS (UINT64_C(1) << 32)
#define DIRECTLINK_CHANNEL_DEFAULT_CONFIRM_INTERVAL_MS 100
#define DIRECTLINK_CHANNEL_DEFAULT_CONFIRM_TIMEOUT_MS 3000

/* Both ends ping every keepalive interval (default 15 s, the punch default).
 * An OPEN channel that has received no authenticated datagram for this many
 * intervals is declared dead and moves to FALLBACK, so the caller returns to
 * the onion path. */
#define DIRECTLINK_CHANNEL_DEAD_INTERVALS 3

enum directlink_channel_status {
    DIRECTLINK_CHANNEL_OK = 0,
    DIRECTLINK_CHANNEL_ARGUMENT,    /* NULL, a length out of bounds, bad scope */
    DIRECTLINK_CHANNEL_NO_PSK,      /* intra_fleet without a pairing secret */
    DIRECTLINK_CHANNEL_DERIVE,      /* key derivation failed */
    DIRECTLINK_CHANNEL_SECRET_USED, /* the handshake secret is all zero: already consumed */
    DIRECTLINK_CHANNEL_ADDRESS,     /* the working address is not allowed */
    DIRECTLINK_CHANNEL_PUNCH,       /* the punch machine refused its config */
    DIRECTLINK_CHANNEL_LINK,        /* the datagram session refused to open */
    DIRECTLINK_CHANNEL_NOT_OPEN,    /* no confirmed path: punching, failed, closed */
    DIRECTLINK_CHANNEL_TOO_LARGE,   /* payload over DIRECTLINK_CHANNEL_MAX_PAYLOAD */
    DIRECTLINK_CHANNEL_REKEY,       /* the send limit is reached; replace the channel */
    DIRECTLINK_CHANNEL_SEND_FAILED, /* the datagram session refused the send */
    DIRECTLINK_CHANNEL_POLICY_REFUSED, /* blocked by onion-only or direct consent */
    DIRECTLINK_CHANNEL_QUEUE_FULL,
    DIRECTLINK_CHANNEL_EXPIRED,
    DIRECTLINK_CHANNEL_BUDGET
};

const char *directlink_channel_status_label(enum directlink_channel_status status);

struct directlink_channel_secrets {
    enum directlink_scope scope;
    uint8_t *handshake; /* wiped by open and open_at */
    size_t handshake_len;
    uint8_t psk[DIRECTLINK_CHANNEL_SECRET_BYTES];
    uint8_t initiator_id[32];
    uint8_t responder_id[32];
    uint8_t attempt[DIRECTLINK_OFFER_SESSION_BYTES];
};

struct directlink_channel_keys {
    uint8_t material[32];  /* gamelink session material */
    uint8_t probe_key[32]; /* punch probe MAC key */
};

/* Pure derivation. Refuses DIRECTLINK_CHANNEL_NO_PSK for intra_fleet with an
 * all-zero pairing secret and DIRECTLINK_CHANNEL_ARGUMENT for a NULL, a
 * handshake secret outside 32..128 bytes or an unknown scope. */
enum directlink_channel_status directlink_channel_derive(
    const struct directlink_channel_secrets *in,
    struct directlink_channel_keys *out);

enum directlink_channel_state {
    DIRECTLINK_CHANNEL_IDLE = 0,
    DIRECTLINK_CHANNEL_PUNCHING,
    DIRECTLINK_CHANNEL_CONFIRMING,
    DIRECTLINK_CHANNEL_OPEN,
    DIRECTLINK_CHANNEL_FALLBACK, /* no direct path: stay on the onion path */
    DIRECTLINK_CHANNEL_CLOSED
};

/* Both peers opt in and share the v2 key epoch. Zero-initialize to use v1. */
struct directlink_recovery_config {
    bool enabled;
    uint64_t key_epoch;
    enum gamelink_fec_mode max_fec;
    uint64_t pacing_cap_bytes_per_s; /* zero uses the gamelink default */
    const struct gamelink_buffer_ops *budget_ops;
    uint64_t budget_peer_id; /* trusted, stable peer identity supplied by owner */
};

struct directlink_recovery;

struct directlink_channel_config {
    struct directlink_recovery_config recovery;
    struct directlink_channel_secrets secrets;
    bool initiator;
    bool allow_loopback; /* only for a transport below the NAT layer */
    struct directlink_addr remote[DIRECTLINK_OFFER_CANDIDATES_MAX];
    size_t remote_count;
    int64_t punch_interval_ms;   /* 0 selects the punch default */
    uint32_t punch_rounds;       /* 0 selects the punch default */
    int64_t confirm_interval_ms; /* 0 selects the default */
    int64_t confirm_timeout_ms;  /* 0 selects the default */
    int64_t keepalive_ms;        /* 0 selects the punch default */
    struct gamelink_ops net;     /* the caller's datagram seam */
    const clock_iface_t *clock;  /* NULL selects the process clock */
    /* Optional policy and peer checked at open; if either is set, both must
     * authorize direct use or open fails closed. */
    const struct directlink_policy *policy;
    const struct directlink_peer *peer;
    /* Optional dynamic consent predicate enforced on open, poll and send. */
    bool (*direct_allowed)(void *ctx);
    void *direct_allowed_ctx;
};

/* Optional v1 storage, owned exclusively by one open channel until close.
 * A parity packet covers the preceding 4 or 8 consecutive data nonces. */
#define DIRECTLINK_XOR_MAX (DIRECTLINK_CHANNEL_MAX_PAYLOAD - 2u)
struct directlink_xor_shard {
    uint64_t seq;
    uint16_t len, length_xor;
    unsigned count;
    uint8_t bytes[DIRECTLINK_XOR_MAX];
};

struct directlink_xor_fec {
    struct directlink_xor_shard tx, data[16], parity[4];
    uint64_t recovered[GAMELINK_REPLAY_WINDOW]; /* nonce plus one */
    unsigned next, sources;
};

struct directlink_channel_stats {
    uint32_t dropped_source;  /* from an address other than the working one */
    uint32_t dropped_early;   /* a datagram before the path could accept it */
    uint32_t dropped_unconfirmed; /* sealed data before the confirmation */
    uint32_t confirms_sent;
    uint32_t path_lost;       /* declared dead by the liveness check */
    uint32_t delivered;
    uint64_t deadline_expired, parity_sent;
    uint64_t expired, original_losses, fec_recovered, fec_wire_bytes;
    uint64_t dropped_mtu; /* queued frames evicted after a path MTU reduction */
    uint64_t smoothed_rtt_us, congestion_window_bytes;
};

struct directlink_channel {
    struct directlink_recovery *recovery;
    enum directlink_channel_state state;
    bool initiator;
    int64_t last_rx_ms;
    uint64_t seen_recv;
    uint8_t attempt[DIRECTLINK_OFFER_SESSION_BYTES];
    uint8_t material[32];
    struct gamelink_ops net;
    const clock_iface_t *clock;
    struct directlink_punch punch;
    struct gamelink link;
    struct directlink_addr working;
    int64_t confirm_interval_ms;
    int64_t confirm_timeout_ms;
    int64_t keepalive_ms;
    int64_t confirm_deadline_ms;
    int64_t next_confirm_ms;
    int64_t next_keepalive_ms;
    uint8_t pending[GAMELINK_MAX_DATAGRAM];
    size_t pending_len;
    struct directlink_addr pending_from;
    void (*deliver)(void *user, const uint8_t *payload, size_t len);
    void *deliver_user;
    bool revoked;
    bool (*direct_allowed)(void *ctx);
    void *direct_allowed_ctx;
    struct directlink_channel_stats stats;
    struct directlink_xor_fec *xor_fec;
};

/* Derive the keys, arm the punch and start probing the remote candidates.
 *
 * Single use: a (handshake secret, attempt id) pair may key one channel only,
 * because a second channel under the same keys would restart the nonce
 * counters. open and open_at therefore CONSUME the secrets: on every return
 * path, success or failure, they wipe `cfg->secrets.psk` and the handshake
 * buffer. Opening again with the wiped, all-zero secret is refused with
 * DIRECTLINK_CHANNEL_SECRET_USED. On any failure `ch` is left CLOSED.
 * Close an active channel before opening another session in its storage.
 *
 * The channel stores its own address in the punch and datagram seams, so the
 * struct must not be moved or copied after open. */
enum directlink_channel_status directlink_channel_open(
    struct directlink_channel *ch, struct directlink_channel_config *cfg);

/* Skip the punch and confirm `working` directly: for a peer whose address is
 * already known, and for a transport below the NAT layer such as loopback. The
 * confirmation and every later check are the same as after a punch. */
enum directlink_channel_status directlink_channel_open_at(
    struct directlink_channel *ch, struct directlink_channel_config *cfg,
    const struct directlink_addr *working);

typedef void (*directlink_channel_recv_fn)(void *user, const uint8_t *payload,
                                           size_t len);

/* Advance timers, drain the seam and deliver application payloads. Returns
 * the number of payloads delivered. */
size_t directlink_channel_poll(struct directlink_channel *ch,
                               directlink_channel_recv_fn fn, void *user);

/* Send one v1 payload or enqueue one v2 one-shot payload on an OPEN channel. */
enum directlink_channel_status directlink_channel_send(
    struct directlink_channel *ch, const uint8_t *payload, size_t len);

/* Inclusive sender monotonic milliseconds, zero disables expiry. On v2 the
 * one-shot queue also checks the deadline before transmission. */
enum directlink_channel_status directlink_channel_send_deadline(
    struct directlink_channel *ch, const uint8_t *payload, size_t len, int64_t deadline_ms);

/* Enable once on an open v1 channel. Report outbound loss again with the
 * same storage to adapt. Below 1% receive only, 1-5% K=8, >=5% K=4.
 * Larger payloads and interrupted runs pass through without protection. */
static inline bool directlink_channel_set_fec(struct directlink_channel *ch,
    struct directlink_xor_fec *storage, unsigned loss_ppm)
{
    if (!ch || !storage || ch->state != DIRECTLINK_CHANNEL_OPEN || ch->recovery ||
        loss_ppm > 1000000u || (ch->xor_fec && ch->xor_fec != storage))
        return false;
    if (!ch->xor_fec) {
        memset(storage, 0, sizeof *storage);
        ch->xor_fec = storage;
    }
    unsigned k = loss_ppm < 10000u ? 0u : loss_ppm < 50000u ? 8u : 4u;
    if (storage->sources != k)
        storage->tx.count = 0;
    storage->sources = k;
    return true;
}

/* Queue a v2 application frame. Poll owns transmission and retries. Deadlines
 * use the sender clock in microseconds. Zero means no deadline and is forbidden
 * for DIRECTLINK_UNTIL_DEADLINE. High priority allows selective FEC. The
 * receiver maps timed frames conservatively using an authenticated packet
 * reference, so the peers can have different monotonic clock origins. */
enum directlink_channel_status directlink_channel_enqueue(
    struct directlink_channel *ch, const uint8_t *payload, size_t len,
    enum directlink_delivery delivery, int64_t deadline_us, bool high_priority);

enum directlink_channel_state directlink_channel_state(
    const struct directlink_channel *ch);

/* Immediately revoke direct-link consent on an existing channel: halts punch
 * probing, closes the gamelink session, wipes keys and transitions any active
 * channel to DIRECTLINK_CHANNEL_FALLBACK. */
void directlink_channel_revoke(struct directlink_channel *ch);

/* Re-evaluate policy/consent on an existing channel. If onion-only is active
 * or policy refuses `peer`, revokes the channel immediately and returns false. */
bool directlink_channel_enforce_policy(
    struct directlink_channel *ch, const struct directlink_policy *policy,
    const struct directlink_peer *peer);

/* Zeroize the keys and refuse everything afterwards. Safe to repeat. */
void directlink_channel_close(struct directlink_channel *ch);

/* Private v1 codec. Only the channel translation unit may dispatch
 * authenticated frames or send parity through its confirmed seam. */
#ifdef ZCL_DIRECTLINK_CHANNEL_IMPLEMENTATION

#define FRAME_DATA 0x02u
#define FRAME_XOR4 0x14u
#define FRAME_XOR8 0x16u

static bool all_zero(const uint8_t *bytes, size_t len)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++)
        acc |= bytes[i];
    return acc == 0;
}

static void xor_bytes(uint8_t *out, const uint8_t *in, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        out[i] ^= in[i];
}

static void emit_data(struct directlink_channel *ch, const uint8_t *data, size_t len)
{
    ch->stats.delivered++;
    if (ch->deliver)
        ch->deliver(ch->deliver_user, data, len);
}

/* A cache miss is recoverable only for a genuine gap in the authenticated
 * replay window. Never synthesize a control packet or an evicted delivery. */
static bool xor_missing(const struct directlink_channel *ch,
                        const struct directlink_xor_shard *p, uint64_t *missing)
{
    const struct directlink_xor_fec *fec = ch->xor_fec;
    unsigned gaps = 0;
    for (uint64_t n = p->seq - p->count; n < p->seq; ++n) {
        const struct directlink_xor_shard *d = &fec->data[n % 16u];
        if (d->count && d->seq == n) {
            if (d->len > p->len)
                return false;
            continue;
        }
        uint64_t behind = ch->link.recv_highest - n;
        if (behind >= GAMELINK_REPLAY_WINDOW ||
            (ch->link.recv_window & (UINT64_C(1) << behind)) ||
            fec->recovered[n % GAMELINK_REPLAY_WINDOW] == n + 1)
            return false;
        *missing = n;
        gaps++;
    }
    return gaps == 1;
}

static void xor_recover(struct directlink_channel *ch, struct directlink_xor_shard *p)
{
    uint64_t missing = 0;
    if (!p->count || !xor_missing(ch, p, &missing))
        return;
    struct directlink_xor_fec *fec = ch->xor_fec;
    uint16_t len = p->length_xor, widest = 0;
    for (uint64_t n = p->seq - p->count; n < p->seq; ++n) {
        if (n == missing)
            continue;
        const struct directlink_xor_shard *d = &fec->data[n % 16u];
        len ^= d->len;
        if (d->len > widest)
            widest = d->len;
        xor_bytes(p->bytes, d->bytes, d->len);
    }
    p->count = 0;
    if (len > p->len || (len < p->len && widest < p->len) ||
        !all_zero(p->bytes + len, p->len - len))
        return;
    fec->recovered[missing % GAMELINK_REPLAY_WINDOW] = missing + 1;
    ch->stats.fec_recovered++;
    emit_data(ch, p->bytes, len);
}

static void xor_receive_parity(struct directlink_channel *ch, uint64_t seq,
                               const uint8_t *frame, size_t len)
{
    unsigned k = frame[0] == FRAME_XOR4 ? 4u : frame[0] == FRAME_XOR8 ? 8u : 0u;
    if (!k || seq < k || len < 3 || len - 3 > DIRECTLINK_XOR_MAX)
        return;
    struct directlink_xor_fec *fec = ch->xor_fec;
    struct directlink_xor_shard *p = &fec->parity[fec->next++ % 4u];
    p->seq = seq;
    p->count = k;
    p->length_xor = (uint16_t)((uint16_t)frame[1] << 8 | frame[2]);
    p->len = (uint16_t)(len - 3);
    memcpy(p->bytes, frame + 3, p->len);
    xor_recover(ch, p);
}

static void xor_receive(struct directlink_channel *ch, uint64_t seq,
                        const uint8_t *frame, size_t len)
{
    struct directlink_xor_fec *fec = ch->xor_fec;
    if (seq >= DIRECTLINK_CHANNEL_REKEY_DATAGRAMS)
        return;
    if (frame[0] == FRAME_DATA) {
        if (fec->recovered[seq % GAMELINK_REPLAY_WINDOW] == seq + 1)
            return;
        struct directlink_xor_shard *d = &fec->data[seq % 16u];
        if (len - 1 <= sizeof d->bytes && (!d->count || seq > d->seq)) {
            d->seq = seq;
            d->count = 1;
            d->len = (uint16_t)(len - 1);
            memcpy(d->bytes, frame + 1, d->len);
        }
        emit_data(ch, frame + 1, len - 1);
        for (unsigned i = 0; i < 4 && ch->xor_fec; ++i)
            xor_recover(ch, &fec->parity[i]);
        return;
    }
    xor_receive_parity(ch, seq, frame, len);
}

/* Data keeps its legacy format. Any intervening nonce (including a ping)
 * starts a fresh run. Parity is best effort and never retries data. */
static void xor_source(struct directlink_channel *ch, uint64_t seq,
                       const uint8_t *data, size_t len)
{
    struct directlink_xor_fec *fec = ch->xor_fec;
    if (!fec || !fec->sources || len > DIRECTLINK_XOR_MAX)
        return;
    struct directlink_xor_shard *t = &fec->tx;
    if (!t->count || t->seq + 1 != seq)
        memset(t, 0, sizeof *t);
    t->seq = seq;
    t->length_xor ^= (uint16_t)len;
    if (len > t->len)
        t->len = (uint16_t)len;
    xor_bytes(t->bytes, data, len);
    if (++t->count < fec->sources)
        return;
    t->count = 0;
    if (ch->link.send_seq >= DIRECTLINK_CHANNEL_REKEY_DATAGRAMS ||
        ch->link.send_seq != seq + 1)
        return;
    uint8_t frame[GAMELINK_MAX_PAYLOAD];
    frame[0] = fec->sources == 4 ? FRAME_XOR4 : FRAME_XOR8;
    frame[1] = (uint8_t)(t->length_xor >> 8);
    frame[2] = (uint8_t)t->length_xor;
    memcpy(frame + 3, t->bytes, t->len);
    size_t bytes = 3u + t->len;
    if (gamelink_send(&ch->link, frame, bytes, NULL) == GAMELINK_OK) {
        ch->stats.parity_sent++;
        ch->stats.fec_wire_bytes += DIRECTLINK_CHANNEL_OVERHEAD - 1u + bytes;
    }
}

#endif /* ZCL_DIRECTLINK_CHANNEL_IMPLEMENTATION */

#endif /* ZCL_GAMELINK_DIRECTLINK_CHANNEL_H */
