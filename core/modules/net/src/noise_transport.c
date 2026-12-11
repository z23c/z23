/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * noise_transport — Noise_XXhfs handshake driver + record wrapper over the Phase-0
 * session library. See net/noise_transport.h for the contract and
 * docs/work/os/A4-noise-transport-p1.md for the design. All new transport logic
 * lives here; it is the taken side of a single `if (node->transport)` on the
 * hot send/recv paths. Plaintext peers (transport==NULL) never reach this TU. */

#include "net/noise_transport.h"

#include <stdatomic.h>
#include <string.h>

#include "base/serialize_le.h"
#include "noise/noise_handshake.h"
#include "noise/session_transport.h"
#include "support/cleanse.h"
#include "core/utiltime.h"
#include "json/json.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

static _Atomic uint64_t g_connection_serial = 1;

/* ── growable heap buffer ─────────────────────────────────────────── */

static bool buf_append(uint8_t **buf, size_t *len, size_t *cap,
                       const void *src, size_t n)
{
    if (n == 0)
        return true;
    if (*len + n > *cap) {
        size_t ncap = *cap ? *cap : 256;
        while (ncap < *len + n)
            ncap *= 2;
        uint8_t *nb = zcl_realloc(*buf, ncap, "noise_transport.buf");
        if (!nb)
            return false;
        *buf = nb;
        *cap = ncap;
    }
    memcpy(*buf + *len, src, n);
    *len += n;
    return true;
}

/* ── record sealing (ESTABLISHED) ─────────────────────────────────── */

static bool reserve_sealed_output(uint8_t **out, size_t used, size_t *cap,
                                  size_t plain_len, size_t max_payload)
{
    const size_t overhead = SESSION_RECORD_OVERHEAD;
    size_t records = plain_len / max_payload + (plain_len % max_payload != 0);
    if (plain_len > SIZE_MAX - used ||
        records > (SIZE_MAX - used - plain_len) / overhead)
        return false;
    size_t needed = used + plain_len + records * overhead;
    if (needed <= *cap)
        return true;
    uint8_t *reserved = zcl_realloc(*out, needed, "noise_transport.sealed");
    if (!reserved)
        return false;
    *out = reserved;
    *cap = needed;
    return true;
}

/* Split `buf` at the current transmit limit and append each sealed DATA
 * wire frame to (*out,*out_len,*out_cap). Caller holds t->lock. */
static bool seal_locked(struct noise_transport *t, const uint8_t *buf, size_t total,
                        uint8_t **out, size_t *out_len, size_t *out_cap)
{
    size_t max_payload = t->rec.tx_max_payload;
    if (!reserve_sealed_output(out, *out_len, out_cap, total, max_payload))
        return false;
    size_t off = 0;
    while (off < total) {
        size_t chunk = total - off;
        if (chunk > max_payload)
            chunk = max_payload;
        size_t flen = 0;
        if (!session_transport_encrypt(&t->rec, SESSION_CH_DATA,
                                       buf + off, chunk, *out + *out_len,
                                       &flen))
            return false;
        *out_len += flen;
        t->send_frames++;
        off += chunk;
    }
    return true;
}

/* Split() -> record layer; capture peer static; flush any pending outbound
 * bytes sealed into (*wire,*wlen,*wcap). Caller holds t->lock. */
static bool establish_and_flush_locked(struct noise_transport *t,
                                       uint8_t **wire, size_t *wlen, size_t *wcap)
{
    uint8_t sk[32], rk[32];
    bool ok = noise_hs_split(&t->hs, sk, rk);
    if (ok)
        session_transport_init(&t->rec, sk, rk);
    memory_cleanse(sk, sizeof(sk));
    memory_cleanse(rk, sizeof(rk));
    if (!ok)
        return false;

    uint8_t rs[32];
    if (noise_hs_remote_static(&t->hs, rs)) {
        memcpy(t->peer_static, rs, sizeof(t->peer_static));
        t->have_peer_static = true;
    }
    memory_cleanse(rs, sizeof(rs));
    if (noise_hs_transcript_hash(&t->hs, t->transcript_hash)) {
        t->have_transcript_hash = true;
        /* This is an exact shared transcript token for signed application
         * frames.  It is deliberately never used as an ordering relation. */
        t->connection_generation = zcl_read_u64_le(t->transcript_hash);
        if (t->connection_generation == 0)
            t->connection_generation = 1;
    }
    noise_hs_cleanse(&t->hs);
    t->state = NOISE_ESTABLISHED;

    if (t->pending_len &&
        !seal_locked(t, t->pending, t->pending_len, wire, wlen, wcap))
        return false;
    if (t->pending) {
        memory_cleanse(t->pending, t->pending_cap);
        free(t->pending);
        t->pending = NULL;
        t->pending_len = 0;
        t->pending_cap = 0;
    }
    return true;
}

/* ── handshake lengths ────────────────────────────────────────────── */

static_assert(32 + NOISE_MLKEM_EK_LEN <= SESSION_FRAME_MAX_WIRE,
              "the hybrid first message must fit the accumulator");

/* The driver's suite: Noise XXhfs (X25519 + ML-KEM-768). */
static const struct noise_pattern *driver_pattern(void)
{
    return noise_pattern_xxhfs();
}

/* Bytes one pattern token adds to a message; a field is 16 bytes longer once
 * a DH or KEM has keyed the transcript. A DH token adds no bytes and keys it. */
static size_t token_len(enum noise_token tok, bool *keyed)
{
    const size_t tag = *keyed ? 16 : 0;
    switch (tok) {
    case NOISE_TOK_E:     return 32;
    case NOISE_TOK_E1:    return NOISE_MLKEM_EK_LEN;
    case NOISE_TOK_EKEM1: *keyed = true; return NOISE_MLKEM_CT_LEN + tag;
    case NOISE_TOK_S:     return 32 + tag;
    default:              *keyed = true; return 0;
    }
}

/* Length of handshake message `idx` of the driver's pattern with an empty
 * payload: 1216, 1200 and 64 bytes for XXhfs. 0 when `idx` is outside the
 * pattern's messages. */
size_t noise_transport_handshake_msg_len(int idx)
{
    const struct noise_pattern *p = driver_pattern();
    if (idx < 0 || idx >= p->n_msgs)
        return 0;
    bool keyed = false;
    size_t len = 0;
    for (int m = 0; m <= idx; m++) {
        len = 0;
        for (int k = 0; k < p->msg[m].n; k++)
            len += token_len(p->msg[m].tok[k], &keyed);
        len += keyed ? 16 : 0;
    }
    return len;
}

/* ── begin ────────────────────────────────────────────────────────── */

struct noise_transport *noise_transport_begin(bool is_initiator,
                                        const uint8_t identity_priv[32],
                                        const unsigned char magic[4],
                                        uint8_t **initial_out, size_t *initial_len)
{
    if (initial_out)
        *initial_out = NULL;
    if (initial_len)
        *initial_len = 0;
    if (!identity_priv || !magic)
        LOG_NULL("net", "noise_transport_begin: NULL identity/magic");

    struct noise_transport *t = zcl_calloc(1, sizeof(*t), "noise_transport");
    if (!t)
        LOG_NULL("net", "noise_transport_begin: calloc failed");
    zcl_mutex_init(&t->lock);
    atomic_init(&t->state, NOISE_DETECT);
    atomic_init(&t->send_payload_limit, SESSION_MAX_PAYLOAD);
    t->acc = t->legacy_acc;
    t->acc_cap = sizeof(t->legacy_acc);
    t->is_initiator = is_initiator;
    t->connection_serial = atomic_fetch_add(&g_connection_serial, 1);
    if (!t->connection_serial)
        t->connection_serial = atomic_fetch_add(&g_connection_serial, 1);
    memcpy(t->magic, magic, 4);
    t->hs_started_us = GetTimeMicros();

    uint8_t prologue[NOISE_TRANSPORT_PROLOGUE_LEN];
    memcpy(prologue, magic, 4);
    prologue[4] = NOISE_TRANSPORT_VERSION_BYTE;
    prologue[5] = NOISE_TRANSPORT_SUITE_ID;

    if (!noise_hs_init(&t->hs, driver_pattern(), is_initiator,
                       prologue, sizeof(prologue), identity_priv, NULL)) {
        zcl_mutex_destroy(&t->lock);
        free(t);
        LOG_NULL("net", "noise_transport_begin: noise_hs_init failed");
    }

    if (is_initiator) {
        uint8_t out[NOISE_MAX_MESSAGE];
        size_t out_len = 0;
        if (!noise_hs_write_message(&t->hs, NULL, 0, out, &out_len)) {
            noise_hs_cleanse(&t->hs);
            zcl_mutex_destroy(&t->lock);
            free(t);
            LOG_NULL("net", "noise_transport_begin: noise msg1 write failed");
        }
        if (initial_out && initial_len) {
            uint8_t *m = zcl_malloc(out_len ? out_len : 1, "noise_transport.msg1");
            if (!m) {
                noise_hs_cleanse(&t->hs);
                zcl_mutex_destroy(&t->lock);
                free(t);
                LOG_NULL("net", "noise_transport_begin: msg1 buffer alloc failed");
            }
            memcpy(m, out, out_len);
            *initial_out = m;
            *initial_len = out_len;
        }
        t->state = NOISE_KEY_SENT;
    } else {
        t->state = NOISE_DETECT;
    }
    return t;
}

/* ── write seam ───────────────────────────────────────────────────── */

size_t noise_transport_send_size(const struct noise_transport *t, size_t plain_size)
{
    size_t limit = atomic_load_explicit(&t->send_payload_limit, memory_order_relaxed);
    size_t records = plain_size / limit + (plain_size % limit != 0);
    return plain_size + records * SESSION_RECORD_OVERHEAD;
}

size_t noise_transport_pending_bytes(struct noise_transport *t)
{
    zcl_mutex_lock(&t->lock);
    size_t pending = t->pending_len;
    zcl_mutex_unlock(&t->lock);
    return pending;
}

bool noise_transport_write(struct noise_transport *t, const uint8_t *buf, size_t total,
                        uint8_t **out, size_t *out_len)
{
    if (!t || !out || !out_len)
        LOG_FAIL("net", "noise_transport_write: NULL argument");
    *out = NULL;
    *out_len = 0;

    zcl_mutex_lock(&t->lock);

    if (t->state == NOISE_ESTABLISHED) {
        uint8_t *o = NULL;
        size_t olen = 0, ocap = 0;
        if (!seal_locked(t, buf, total, &o, &olen, &ocap)) {
            t->state = NOISE_FAILED;
            free(o);
            zcl_mutex_unlock(&t->lock);
            LOG_FAIL("net", "noise_transport_write: seal failed");
        }
        *out = o;
        *out_len = olen;
        zcl_mutex_unlock(&t->lock);
        return true;
    }

    if (t->state == NOISE_DETECT || t->state == NOISE_KEY_SENT ||
        t->state == NOISE_KEY_RECV) {
        /* Handshake in flight: buffer the assembled v1 message; it is sealed
         * and flushed on ESTABLISHED (see establish_and_flush_locked). */
        if (!buf_append(&t->pending, &t->pending_len, &t->pending_cap,
                        buf, total)) {
            t->state = NOISE_FAILED;
            zcl_mutex_unlock(&t->lock);
            LOG_FAIL("net", "noise_transport_write: pending buffer OOM");
        }
        zcl_mutex_unlock(&t->lock);
        return true;
    }

    /* NOISE_FAILED / NOISE_PLAINTEXT_FALLBACK — transport unusable. */
    zcl_mutex_unlock(&t->lock);
    LOG_FAIL("net", "noise_transport_write: terminal state %d", (int)t->state);
}

/* ── read seam ────────────────────────────────────────────────────── */

enum step_result { STEP_CONSUMED, STEP_NEEDMORE, STEP_STOP, STEP_FAIL };

/* Initiator: consume msg2, answer with msg3 and establish.  An initiator never
 * downgrades: a plaintext answer (network magic first) means the peer did not
 * accept Noise, and the link is dropped. */
static enum step_result
noise_transport_feed_key_sent_locked(struct noise_transport *t,
                                     uint8_t **wire, size_t *wlen,
                                     size_t *wcap)
{
    if (t->acc_len >= 4 && memcmp(t->acc, t->magic, 4) == 0) {
        LOG_INFO("net", "noise initiator received plaintext answer; "
                 "dropping link");
        return STEP_FAIL;
    }
    const size_t need = noise_transport_handshake_msg_len(1);
    if (t->acc_len < need)
        return STEP_NEEDMORE;
    uint8_t payload[NOISE_MAX_MESSAGE];
    size_t payload_len = 0;
    if (!noise_hs_read_message(&t->hs, t->acc, need, payload, &payload_len))
        return STEP_FAIL;
    uint8_t msg3[NOISE_MAX_MESSAGE];
    size_t msg3_len = 0;
    if (!noise_hs_write_message(&t->hs, NULL, 0, msg3, &msg3_len))
        return STEP_FAIL;
    if (!buf_append(wire, wlen, wcap, msg3, msg3_len))
        return STEP_FAIL;
    if (!establish_and_flush_locked(t, wire, wlen, wcap))
        return STEP_FAIL;
    memmove(t->acc, t->acc + need, t->acc_len - need);
    t->acc_len -= need;
    return STEP_CONSUMED;
}

/* Refill acc from `in`, bounded by the current accumulator capacity. */
static void refill_acc_from_input(struct noise_transport *t,
                                  const uint8_t *in, size_t n,
                                  size_t *in_off)
{
    size_t space = t->acc_cap - t->acc_len;
    if (space && *in_off < n) {
        size_t take = n - *in_off;
        if (take > space)
            take = space;
        memcpy(t->acc + t->acc_len, in + *in_off, take);
        t->acc_len += take;
        *in_off += take;
    }
}

/* NOISE_DETECT step: sniff plaintext magic vs. handshake msg1, answer with
 * msg2 and advance to NOISE_KEY_RECV. Caller holds t->lock. */
static enum step_result
feed_detect_step_locked(struct noise_transport *t,
                        uint8_t **wire, size_t *wlen, size_t *wcap,
                        uint8_t **pt, size_t *plen, size_t *pcap)
{
    if (t->acc_len < 4)
        return STEP_NEEDMORE;
    if (memcmp(t->acc, t->magic, 4) == 0) {
        /* v1 zclassicd peer: surface the buffered raw bytes as
         * plaintext and signal the caller to drop the transport. */
        if (!buf_append(pt, plen, pcap, t->acc, t->acc_len))
            return STEP_FAIL;
        t->acc_len = 0;
        t->state = NOISE_PLAINTEXT_FALLBACK;
        return STEP_STOP;
    }
    const size_t need = noise_transport_handshake_msg_len(0);
    if (t->acc_len < need)
        return STEP_NEEDMORE;
    uint8_t payload[NOISE_MAX_MESSAGE];
    size_t payload_len = 0;
    if (!noise_hs_read_message(&t->hs, t->acc, need, payload, &payload_len))
        return STEP_FAIL;
    uint8_t msg2[NOISE_MAX_MESSAGE];
    size_t msg2_len = 0;
    if (!noise_hs_write_message(&t->hs, NULL, 0, msg2, &msg2_len))
        return STEP_FAIL;
    if (!buf_append(wire, wlen, wcap, msg2, msg2_len))
        return STEP_FAIL;
    memmove(t->acc, t->acc + need, t->acc_len - need);
    t->acc_len -= need;
    t->state = NOISE_KEY_RECV;
    return STEP_CONSUMED;
}

/* NOISE_KEY_RECV step: consume the final handshake message and establish. */
static enum step_result
feed_key_recv_step_locked(struct noise_transport *t,
                          uint8_t **wire, size_t *wlen, size_t *wcap)
{
    const size_t need = noise_transport_handshake_msg_len(2);
    if (t->acc_len < need)
        return STEP_NEEDMORE;
    uint8_t payload[NOISE_MAX_MESSAGE];
    size_t payload_len = 0;
    if (!noise_hs_read_message(&t->hs, t->acc, need, payload, &payload_len))
        return STEP_FAIL;
    if (!establish_and_flush_locked(t, wire, wlen, wcap))
        return STEP_FAIL;
    memmove(t->acc, t->acc + need, t->acc_len - need);
    t->acc_len -= need;
    return STEP_CONSUMED;
}

/* NOISE_ESTABLISHED step: unseal one DATA record into the plaintext sink. */
static enum step_result
feed_established_step_locked(struct noise_transport *t,
                             uint8_t **pt, size_t *plen, size_t *pcap)
{
    if (t->acc_len < SESSION_FRAME_LEN_BYTES)
        return STEP_NEEDMORE;
    size_t L = (size_t)t->acc[0] |
               ((size_t)t->acc[1] << 8) |
               ((size_t)t->acc[2] << 16);
    size_t frame = SESSION_FRAME_LEN_BYTES + L;
    if (L <= SESSION_TAG_LEN || frame > t->acc_cap ||
        frame > t->rec.rx_max_payload + SESSION_RECORD_OVERHEAD)
        return STEP_FAIL;
    if (t->acc_len < frame)
        return STEP_NEEDMORE;
    size_t payload_len = 0;
    enum session_channel channel;
    if (!session_transport_decrypt_in_place(&t->rec, &channel, t->acc,
                                            frame, &payload_len))
        return STEP_FAIL;
    uint8_t *inner = t->acc + SESSION_FRAME_LEN_BYTES;
    bool accepted = channel == SESSION_CH_DATA &&
                    buf_append(pt, plen, pcap, inner + 1, payload_len);
    memory_cleanse(inner, payload_len + 1);
    if (!accepted)
        return STEP_FAIL;
    t->recv_frames++;
    memmove(t->acc, t->acc + frame, t->acc_len - frame);
    t->acc_len -= frame;
    return STEP_CONSUMED;
}

/* dispatch the per-state step handler for t->state. Caller holds t->lock. */
static enum step_result
dispatch_step_locked(struct noise_transport *t,
                     uint8_t **wire, size_t *wlen, size_t *wcap,
                     uint8_t **pt, size_t *plen, size_t *pcap)
{
    switch (t->state) {
    case NOISE_DETECT:
        return feed_detect_step_locked(t, wire, wlen, wcap, pt, plen, pcap);
    case NOISE_KEY_SENT:
        return noise_transport_feed_key_sent_locked(t, wire, wlen, wcap);
    case NOISE_KEY_RECV:
        return feed_key_recv_step_locked(t, wire, wlen, wcap);
    case NOISE_ESTABLISHED:
        return feed_established_step_locked(t, pt, plen, pcap);
    case NOISE_PLAINTEXT_FALLBACK:
        return STEP_STOP;
    default: /* NOISE_FAILED */
        return STEP_FAIL;
    }
}

bool noise_transport_feed(struct noise_transport *t,
                       const uint8_t *in, size_t n,
                       uint8_t **wire_out, size_t *wire_out_len,
                       uint8_t **plaintext, size_t *plaintext_len)
{
    if (!t || !wire_out || !wire_out_len || !plaintext || !plaintext_len)
        LOG_FAIL("net", "noise_transport_feed: NULL argument");
    *wire_out = NULL;
    *wire_out_len = 0;
    *plaintext = NULL;
    *plaintext_len = 0;

    zcl_mutex_lock(&t->lock);

    uint8_t *wire = NULL;
    size_t wlen = 0, wcap = 0;
    uint8_t *pt = NULL;
    size_t plen = 0, pcap = 0;
    size_t in_off = 0;
    bool ok = true;

    for (;;) {
        refill_acc_from_input(t, in, n, &in_off);

        enum step_result r = dispatch_step_locked(t, &wire, &wlen, &wcap,
                                                  &pt, &plen, &pcap);

        if (r == STEP_FAIL) { ok = false; break; }
        if (r == STEP_CONSUMED) continue;
        if (r == STEP_STOP) break;
        /* STEP_NEEDMORE */
        if (in_off >= n)
            break;                 /* remainder buffered; wait for next recv */
        /* input still available yet the pending unit needs more than acc can
         * hold (acc is full). */
        ok = false;
        break;
    }

    if (!ok) {
        t->state = NOISE_FAILED;
        free(wire);
        if (plen) memory_cleanse(pt, plen);
        free(pt);
        zcl_mutex_unlock(&t->lock);
        LOG_FAIL("net", "noise_transport_feed: hard failure state=%d", (int)t->state);
    }

    *wire_out = wire;
    *wire_out_len = wlen;
    *plaintext = pt;
    *plaintext_len = plen;
    zcl_mutex_unlock(&t->lock);
    return true;
}

/* ── helpers ──────────────────────────────────────────────────────── */

uint16_t noise_transport_offer_records(struct noise_transport *t)
{
    zcl_mutex_lock(&t->lock);
    uint16_t payload = 0;
    if (t->state == NOISE_ESTABLISHED && !t->record_offer &&
        t->rec.tx_max_payload == SESSION_MAX_PAYLOAD) {
        payload = SESSION_LARGE_MAX_PAYLOAD;
        t->record_offer = payload;
    }
    zcl_mutex_unlock(&t->lock);
    return payload;
}

void noise_transport_cancel_record_offer(struct noise_transport *t)
{
    zcl_mutex_lock(&t->lock);
    t->record_offer = 0;
    zcl_mutex_unlock(&t->lock);
}

static bool arm_record_receive_locked(struct noise_transport *t, uint16_t payload)
{
    if (t->rec.rx_max_payload != SESSION_MAX_PAYLOAD)
        return false;
    size_t cap = payload + SESSION_RECORD_OVERHEAD;
    uint8_t *acc = zcl_malloc(cap, "noise_transport.large_acc");
    if (!acc)
        return false;
    memcpy(acc, t->legacy_acc, t->acc_len);
    memory_cleanse(t->legacy_acc, sizeof(t->legacy_acc));
    t->acc = acc;
    t->acc_cap = cap;
    t->rec.rx_max_payload = payload;
    return true;
}

bool noise_transport_accept_record_control(struct noise_transport *t,
                                            bool ack, uint16_t payload)
{
    if (payload <= SESSION_MAX_PAYLOAD || payload > SESSION_LARGE_MAX_PAYLOAD)
        return false;
    zcl_mutex_lock(&t->lock);
    bool accepted = false;
    if (t->state == NOISE_ESTABLISHED) {
        if (!ack) {
            accepted = arm_record_receive_locked(t, payload);
        } else if (payload == t->record_offer) {
            t->rec.tx_max_payload = payload;
            atomic_store_explicit(&t->send_payload_limit, payload, memory_order_relaxed);
            t->record_offer = 0;
            accepted = true;
        }
    }
    zcl_mutex_unlock(&t->lock);
    return accepted;
}

bool noise_transport_is_plaintext_magic(const uint8_t *first, size_t n,
                                     const unsigned char magic[4])
{
    if (!first || !magic || n < 4)
        return false;
    return memcmp(first, magic, 4) == 0;
}

bool noise_transport_snapshot(const struct noise_transport *t,
                           struct noise_transport_snapshot *out)
{
    if (!t || !out)
        LOG_FAIL("net", "noise_transport_snapshot: NULL argument");
    memset(out, 0, sizeof(*out));
    zcl_mutex_lock((zcl_mutex_t *)&t->lock);
    out->established = t->state == NOISE_ESTABLISHED && t->have_peer_static &&
                       t->have_transcript_hash;
    if (out->established) {
        memcpy(out->remote_static, t->peer_static, 32);
        memcpy(out->transcript_hash, t->transcript_hash, 32);
        out->connection_generation = t->connection_generation;
        out->connection_serial = t->connection_serial;
    }
    zcl_mutex_unlock((zcl_mutex_t *)&t->lock);
    return out->established;
}

bool noise_transport_handshake_expired(const struct noise_transport *t,
                                       int64_t now_us)
{
    if (!t)
        return false;
    zcl_mutex_lock((zcl_mutex_t *)&t->lock);
    const bool pending = t->state < NOISE_ESTABLISHED && t->hs_started_us > 0;
    const int64_t started = t->hs_started_us;
    zcl_mutex_unlock((zcl_mutex_t *)&t->lock);
    return pending && now_us >= started &&
           now_us - started >= NOISE_HANDSHAKE_TIMEOUT_US;
}

void noise_transport_free(struct noise_transport *t)
{
    if (!t)
        return;
    session_transport_cleanse(&t->rec);
    noise_hs_cleanse(&t->hs);
    memory_cleanse(t->peer_static, sizeof(t->peer_static));
    memory_cleanse(t->transcript_hash, sizeof(t->transcript_hash));
    memory_cleanse(t->acc, t->acc_cap);
    if (t->acc != t->legacy_acc)
        free(t->acc);
    if (t->pending) {
        memory_cleanse(t->pending, t->pending_cap);
        free(t->pending);
    }
    zcl_mutex_destroy(&t->lock);
    free(t);
}

static const char *noise_state_str(enum noise_hs_state s)
{
    switch (s) {
    case NOISE_DETECT:             return "detect";
    case NOISE_KEY_SENT:           return "key_sent";
    case NOISE_KEY_RECV:           return "key_recv";
    case NOISE_ESTABLISHED:        return "established";
    case NOISE_PLAINTEXT_FALLBACK: return "plaintext_fallback";
    case NOISE_FAILED:             return "failed";
    }
    return "unknown";
}

bool noise_transport_dump_peer(struct json_value *out, const struct noise_transport *t)
{
    if (!out)
        LOG_FAIL("net", "noise_transport_dump_peer: NULL out");
    json_set_object(out);
    if (!t) {
        json_push_kv_str(out, "mode", "plaintext");
        return true;
    }
    zcl_mutex_t *lock = (zcl_mutex_t *)&t->lock;
    zcl_mutex_lock(lock);
    enum noise_hs_state state = t->state;
    int64_t send_frames = (int64_t)t->send_frames;
    int64_t recv_frames = (int64_t)t->recv_frames;
    zcl_mutex_unlock(lock);
    json_push_kv_str(out, "mode", state == NOISE_ESTABLISHED ? "noise_xx" : "handshaking");
    json_push_kv_str(out, "state", noise_state_str(state));
    json_push_kv_bool(out, "is_initiator", t->is_initiator);
    json_push_kv_int(out, "send_frames", send_frames);
    json_push_kv_int(out, "recv_frames", recv_frames);
    return true;
}
