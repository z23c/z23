/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * directlink channel: key derivation, address confirmation and sealed
 * datagrams over the punch machine and the gamelink session. See
 * directlink_channel.h for the composition and its guarantees. */

#define ZCL_DIRECTLINK_CHANNEL_IMPLEMENTATION
#include "directlink_channel_internal.h"

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "crypto/hkdf_sha3.h"
#include "net/netbase.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define LABEL_PSK "z23/directlink/v1/psk"
#define LABEL_CHANNEL "z23/directlink/v1/channel"
#define LABEL_PROBE "z23/directlink/v1/probe"

#define FRAME_CONFIRM_INITIATOR 0x01u
#define FRAME_CONFIRM_RESPONDER 0x03u
#define FRAME_ACK_INITIATOR 0x05u
#define FRAME_ACK_RESPONDER 0x07u
#define FRAME_TRACKED 0x08u
#define FRAME_FEC 0x0au
#define FRAME_PROBE 0x0cu
#define FRAME_PROBE_ACK 0x0eu
#define FRAME_RECOVERY_ACK 0x10u
#define FRAME_RECOVERY_PING 0x12u

#define CHANNEL_MAX_ACK_DELAY_US 1000u

static uint16_t read_u16_be(const uint8_t *bytes)
{
    return zcl_bswap16(zcl_read_u16_le(bytes));
}

static void write_u16_be(uint8_t *bytes, uint16_t value)
{
    zcl_write_u16_le(bytes, zcl_bswap16(value));
}

uint64_t directlink_now_us(const struct directlink_channel *ch)
{
    int64_t ns = gamelink_now_ns(&ch->link);
    return ns > 0 ? (uint64_t)ns / 1000u : 0;
}

const char *directlink_channel_status_label(enum directlink_channel_status status)
{
    static const char *const labels[] = {
        [DIRECTLINK_CHANNEL_OK] = "ok",
        [DIRECTLINK_CHANNEL_ARGUMENT] = "argument",
        [DIRECTLINK_CHANNEL_NO_PSK] = "pairing_secret_required",
        [DIRECTLINK_CHANNEL_DERIVE] = "derive_failed",
        [DIRECTLINK_CHANNEL_SECRET_USED] = "secret_consumed",
        [DIRECTLINK_CHANNEL_ADDRESS] = "address_refused",
        [DIRECTLINK_CHANNEL_PUNCH] = "punch_refused",
        [DIRECTLINK_CHANNEL_LINK] = "link_refused",
        [DIRECTLINK_CHANNEL_NOT_OPEN] = "not_open",
        [DIRECTLINK_CHANNEL_TOO_LARGE] = "payload_too_large",
        [DIRECTLINK_CHANNEL_REKEY] = "rekey_required",
        [DIRECTLINK_CHANNEL_SEND_FAILED] = "send_failed",
        [DIRECTLINK_CHANNEL_POLICY_REFUSED] = "policy_refused",
        [DIRECTLINK_CHANNEL_QUEUE_FULL] = "queue_full",
        [DIRECTLINK_CHANNEL_EXPIRED] = "expired",
        [DIRECTLINK_CHANNEL_BUDGET] = "budget",
    };
    size_t index = (size_t)status;
    return index < sizeof labels / sizeof labels[0] && labels[index] ? labels[index] : "unknown";
}

/* ── key derivation ──────────────────────────────────────────────────── */

static bool secrets_valid(const struct directlink_channel_secrets *in)
{
    return in && in->handshake &&
           in->handshake_len >= DIRECTLINK_CHANNEL_HANDSHAKE_MIN &&
           in->handshake_len <= DIRECTLINK_CHANNEL_HANDSHAKE_MAX &&
           (in->scope == DIRECTLINK_SCOPE_INTRA_FLEET ||
            in->scope == DIRECTLINK_SCOPE_INTER_FLEET);
}

#define INFO_BYTES (1u + DIRECTLINK_OFFER_SESSION_BYTES + 64u)

/* info = scope (1 byte) || attempt (16) || initiator id (32) || responder id (32) */
static void put_info(const struct directlink_channel_secrets *in,
                     uint8_t info[INFO_BYTES])
{
    info[0] = (uint8_t)in->scope;
    memcpy(info + 1, in->attempt, DIRECTLINK_OFFER_SESSION_BYTES);
    memcpy(info + 1 + DIRECTLINK_OFFER_SESSION_BYTES, in->initiator_id, 32);
    memcpy(info + 1 + DIRECTLINK_OFFER_SESSION_BYTES + 32, in->responder_id, 32);
}

static bool expand(const char *label, size_t label_len, const uint8_t *ikm,
                   size_t ikm_len, const uint8_t info[INFO_BYTES],
                   uint8_t out[32])
{
    return hkdf_sha3_256((const uint8_t *)label, label_len, ikm, ikm_len, info,
                         INFO_BYTES, out, 32);
}

enum directlink_channel_status directlink_channel_derive(
    const struct directlink_channel_secrets *in,
    struct directlink_channel_keys *out)
{
    if (!out || !secrets_valid(in))
        return DIRECTLINK_CHANNEL_ARGUMENT;
    if (all_zero(in->handshake, in->handshake_len))
        return DIRECTLINK_CHANNEL_SECRET_USED;
    if (in->scope == DIRECTLINK_SCOPE_INTRA_FLEET && all_zero(in->psk, sizeof in->psk))
        return DIRECTLINK_CHANNEL_NO_PSK;
    uint8_t info[INFO_BYTES];
    put_info(in, info);
    /* The pairing secret is hashed with the attempt id first, so a channel
     * key never exposes it and two attempts see unrelated contributions. */
    uint8_t ikm[DIRECTLINK_CHANNEL_HANDSHAKE_MAX + 32];
    memcpy(ikm, in->handshake, in->handshake_len);
    bool ok = hkdf_sha3_256((const uint8_t *)LABEL_PSK, sizeof LABEL_PSK - 1,
                            in->psk, sizeof in->psk, in->attempt,
                            sizeof in->attempt, ikm + in->handshake_len, 32);
    size_t ikm_len = in->handshake_len + 32;
    ok = ok && expand(LABEL_CHANNEL, sizeof LABEL_CHANNEL - 1, ikm, ikm_len,
                      info, out->material);
    ok = ok && expand(LABEL_PROBE, sizeof LABEL_PROBE - 1, ikm, ikm_len, info,
                      out->probe_key);
    memory_cleanse(ikm, sizeof ikm);
    if (!ok)
        memory_cleanse(out, sizeof *out);
    return ok ? DIRECTLINK_CHANNEL_OK : DIRECTLINK_CHANNEL_DERIVE;
}

/* ── clock and addresses ─────────────────────────────────────────────── */

static int64_t now_ms(const struct directlink_channel *ch)
{
    int64_t ns = ch->clock && ch->clock->now_monotonic_ns
                     ? ch->clock->now_monotonic_ns(ch->clock->self)
                     : clock_now_monotonic_ns();
    return ns / INT64_C(1000000);
}

static bool addr_v4(const struct directlink_addr *a, uint8_t ip[4])
{
    if (a->family != DIRECTLINK_V4)
        return false;
    memcpy(ip, a->ip, 4);
    return true;
}

bool directlink_channel_allows(const struct directlink_channel *ch)
{
    if (netbase_onlynet_onion())
        return false;
    if (ch && ch->revoked)
        return false;
    if (ch && ch->direct_allowed &&
        !ch->direct_allowed(ch->direct_allowed_ctx))
        return false;
    return true;
}

static bool config_policy_allows(const struct directlink_channel_config *cfg)
{
    if (netbase_onlynet_onion())
        return false;
    if (cfg->policy || cfg->peer) {
        if (directlink_policy_decide(cfg->policy, cfg->peer) !=
            DIRECTLINK_ALLOW)
            return false;
    }
    if (cfg->direct_allowed && !cfg->direct_allowed(cfg->direct_allowed_ctx))
        return false;
    return true;
}

static bool punch_send(void *ctx, const struct directlink_addr *to,
                       const uint8_t *bytes, size_t len)
{
    const struct directlink_channel *ch = ctx;
    if (!directlink_channel_allows(ch))
        return false;
    uint8_t ip[4];
    return addr_v4(to, ip) &&
           ch->net.send(ch->net.ctx, ip, to->port, bytes, len) ==
               (int)len;
}

static int64_t punch_now(void *ctx)
{
    return now_ms(ctx);
}

static size_t delivery_payload_limit(const struct directlink_recovery *r,
                                     enum directlink_delivery delivery)
{
    size_t overhead = gamelink_wire_v2_overhead(GAMELINK_V2_MAX_ACK_RANGES)
        + CHANNEL_DATA_HEADER;
    size_t limit = r->pmtu.limit;
    if (delivery == DIRECTLINK_RELIABLE_CONTROL && limit > r->pmtu.base)
        limit = r->pmtu.base;
    return limit > overhead ? limit - overhead : 0;
}

void directlink_sync_pmtu(struct directlink_channel *ch)
{
    struct directlink_recovery *r = ch->recovery;
    uint16_t previous = r->packet.mtu;
    r->packet.mtu = r->pmtu.limit;
    if (r->packet.mtu >= previous)
        return;
    for (size_t i = 0; i < GAMELINK_DELIVERY_SLOTS; i++) {
        struct gamelink_delivery_frame *f = &r->queue.frames[i];
        if (f->id && f->len > delivery_payload_limit(r, f->kind)) {
            gamelink_delivery_clear(&r->queue, f);
            ch->stats.dropped_mtu++;
        }
    }
}

/* The seam the session sees: sends go to the caller's network, receives
 * return the one datagram the channel has already vetted. */
static int link_send(void *ctx, const uint8_t addr[4], uint16_t port,
                     const void *data, size_t len)
{
    struct directlink_channel *ch = ctx;
    if (!directlink_channel_allows(ch))
        return -1;
    struct directlink_recovery *r = ch->recovery;
    if (!r) {
        int written = ch->net.send(ch->net.ctx, addr, port, data, len);
        /* V1 commits only successful sends. A failed seam may already
         * have exposed ciphertext, so retire its nonce on XOR channels. */
        if (ch->xor_fec && (written < 0 || (size_t)written != len))
            ch->link.send_seq++;
        return written;
    }
    if (!r->planned_send)
        return -1;
    errno = 0;
    int result = ch->net.send(ch->net.ctx, addr, port, data, len);
    if (result > 0 && (size_t)result == len && len <= sizeof r->sealed) {
        memcpy(r->sealed, data, len);
        r->sealed_len = len;
    }
    if (result == DIRECTLINK_CHANNEL_NET_EMSGSIZE || (result < 0 && errno == EMSGSIZE)) {
        gamelink_pmtu_emsgsize(&r->pmtu, (uint16_t)len, directlink_now_us(ch));
        directlink_sync_pmtu(ch);
    }
    return result;
}

static int link_recv(void *ctx, void *data, size_t cap, uint8_t addr[4],
                     uint16_t *port)
{
    struct directlink_channel *ch = ctx;
    if (ch->pending_len == 0 || ch->pending_len > cap)
        return 0;
    size_t len = ch->pending_len;
    memcpy(data, ch->pending, len);
    memcpy(addr, ch->pending_from.ip, 4);
    *port = ch->pending_from.port;
    ch->pending_len = 0;
    return (int)len;
}

/* ── frames ──────────────────────────────────────────────────────────── */

static void recovery_sent(void *user, const struct gamelink_packet_event *event)
{
    struct directlink_recovery *r = ((struct directlink_channel *)user)->recovery;
    uint64_t now = event->monotonic_ns > 0 ? (uint64_t)event->monotonic_ns / 1000u : 0;
    gamelink_recovery_sent(&r->packet, event->packet_number, now,
        (uint16_t)event->wire_bytes, r->sending_eliciting, r->sending_probe, r->sending_id);
    if (r->sending_eliciting)
        r->packet.sent[event->packet_number % GAMELINK_SENT_HISTORY].interactive =
            r->sending_interactive;
    if (event->ack_count)
        r->ack_pending = false;
    if (r->sending_pto)
        gamelink_recovery_pto_sent(&r->packet);
}

static void recovery_received(void *user, const struct gamelink_packet_event *event)
{
    struct directlink_recovery *r = ((struct directlink_channel *)user)->recovery;
    r->incoming = *event;
    r->received = true;
}

size_t directlink_recovery_overhead(const struct directlink_channel *ch)
{
    return GAMELINK_V2_UDP_CEILING - gamelink_max_payload(&ch->link);
}

static bool recovery_can_send(struct directlink_channel *ch, size_t wire,
    bool eliciting, bool pmtu, bool pto)
{
    struct directlink_recovery *r = ch->recovery;
    return wire <= (pmtu ? r->pmtu.ceiling : r->pmtu.limit) &&
        gamelink_recovery_can_send(&r->packet, ch->link.send_seq, directlink_now_us(ch),
                                   (uint16_t)wire, eliciting, pto);
}

static bool recovery_send_admitted(struct directlink_channel *ch, const uint8_t *frame,
    size_t len, size_t wire, bool eliciting, bool pmtu, bool pto, bool interactive,
    uint64_t id, uint64_t *pn)
{
    struct directlink_recovery *r = ch->recovery;
    r->sending_eliciting = eliciting;
    r->sending_probe = pmtu;
    r->sending_pto = pto;
    r->sending_interactive = interactive;
    r->sending_id = id;
    r->planned_send = true;
    enum gamelink_status status = gamelink_send(&ch->link, frame, len, pn);
    r->planned_send = false;
    if (eliciting && status != GAMELINK_OK)
        gamelink_buffer_release(&r->queue.budget, interactive, wire);
    return status == GAMELINK_OK;
}

static bool recovery_send(struct directlink_channel *ch, const uint8_t *frame,
    size_t len, bool eliciting, bool pmtu, bool pto)
{
    size_t wire = len + directlink_recovery_overhead(ch);
    bool interactive = !pmtu && frame[0] != FRAME_FEC;
    return recovery_can_send(ch, wire, eliciting, pmtu, pto) &&
        (!eliciting || gamelink_buffer_reserve(&ch->recovery->queue.budget, interactive, wire)) &&
        recovery_send_admitted(ch, frame, len, wire, eliciting, pmtu, pto, interactive, 0, NULL);
}

static void recovery_schedule_ack(struct directlink_channel *ch)
{
    struct directlink_recovery *r = ch->recovery;
    if (!r->ack_pending)
        r->ack_since_us = directlink_now_us(ch);
    r->ack_pending = true;
}



static void recovery_acked(void *user, const struct gamelink_sent_packet *packet)
{
    struct directlink_channel *ch = user;
    struct directlink_recovery *r = ch->recovery;
    if (packet->state == GAMELINK_SENT_PENDING)
        gamelink_buffer_release(&r->queue.budget, packet->interactive, packet->wire_bytes);
    if (packet->pmtu_probe)
        return;
    if (packet->wire_bytes <= r->pmtu.base && r->large_losses >= 3u) {
        gamelink_pmtu_blackhole(&r->pmtu, directlink_now_us(ch));
        directlink_sync_pmtu(ch);
        r->large_losses = 0;
    } else if (packet->wire_bytes > r->pmtu.base) {
        r->large_losses = 0;
    }
    if (packet->frame_id > 0) {
        if (packet->state == GAMELINK_SENT_PENDING)
            gamelink_fec_observe(&r->fec_policy, false);
        struct gamelink_delivery_frame *frame = gamelink_delivery_find(&r->queue, packet->frame_id);
        if (frame)
            gamelink_delivery_clear(&r->queue, frame);
    }
}

static void recovery_lost(void *user, const struct gamelink_sent_packet *packet)
{
    struct directlink_channel *ch = user;
    struct directlink_recovery *r = ch->recovery;
    gamelink_buffer_release(&r->queue.budget, packet->interactive, packet->wire_bytes);
    if (packet->pmtu_probe)
        return;
    if (packet->wire_bytes > r->pmtu.base && r->large_losses < 3u)
        r->large_losses++;
    if (packet->frame_id > 0) {
        ch->stats.original_losses++;
        gamelink_fec_observe(&r->fec_policy, true);
        struct gamelink_delivery_frame *frame = gamelink_delivery_find(&r->queue, packet->frame_id);
        if (frame && frame->last_packet == packet->number)
            frame->waiting = false;
    }
}

static void put_fec_header(uint8_t *frame, uint8_t type, uint64_t group,
    enum gamelink_fec_mode mode, unsigned index)
{
    frame[0] = type;
    frame[1] = (uint8_t)mode;
    frame[2] = (uint8_t)index;
    zcl_write_u64_be(frame + 3, group);
}

static uint8_t **fec_shards(struct channel_fec_group *g, uint8_t *shards[10])
{
    for (size_t i = 0; i < 10; i++)
        shards[i] = g->shard[i];
    return shards;
}

static struct channel_fec_group *fec_group_create(struct directlink_recovery *r,
    uint64_t id, enum gamelink_fec_mode mode)
{
    if (!gamelink_buffer_reserve(&r->queue.budget, false, sizeof(struct channel_fec_group)))
        return NULL;
    struct channel_fec_group *g = zcl_calloc(1, sizeof *g, "gamelink FEC group");
    if (!g) {
        gamelink_buffer_release(&r->queue.budget, false, sizeof *g);
        return NULL;
    }
    g->id = id;
    g->mode = mode;
    return g;
}

void directlink_fec_discard(struct directlink_recovery *r, struct channel_fec_group **group)
{
    if (*group) {
        memory_cleanse(*group, sizeof **group);
        free(*group);
        *group = NULL;
        gamelink_buffer_release(&r->queue.budget, false, sizeof **group);
    }
}

static struct channel_fec_slot *receive_group(struct directlink_recovery *r,
    uint64_t id, enum gamelink_fec_mode mode)
{
    if (id == 0 || mode == GAMELINK_FEC_NONE || gamelink_fec_sources(mode) == 0 ||
        (id <= r->newest_group && r->newest_group - id >= CHANNEL_FEC_GROUPS))
        return NULL;
    struct channel_fec_slot *slot = &r->rx[id % CHANNEL_FEC_GROUPS];
    if (slot->id == id)
        return slot->group && slot->group->mode == mode ? slot : NULL;

    /* Admit the new group before moving the window or discarding its shards. */
    struct channel_fec_group *group = fec_group_create(r, id, mode);
    if (!group)
        return NULL;
    if (id > r->newest_group) {
        r->newest_group = id;
        for (size_t i = 0; i < CHANNEL_FEC_GROUPS; i++)
            if (id - r->rx[i].id >= CHANNEL_FEC_GROUPS)
                directlink_fec_discard(r, &r->rx[i].group);
    }
    slot->id = id;
    slot->group = group;
    return slot;
}

static void deliver_tracked(struct directlink_channel *ch, const uint8_t *frame,
                             size_t len, bool recovered)
{
    struct directlink_recovery *r = ch->recovery;
    uint64_t now = directlink_now_us(ch);
    uint64_t id = zcl_read_u64_be(frame + 11);
    uint64_t anchor = zcl_read_u64_be(frame + 19);
    uint64_t slack = zcl_read_u64_be(frame + 27);
    uint64_t deadline = 0;
    if (slack) {
        const struct gamelink_sent_packet *p = gamelink_recovery_find(&r->packet, anchor);
        if (!p || slack > (uint64_t)INT64_MAX - p->sent_us || p->sent_us + slack <= now) {
            ch->stats.expired++;
            return;
        }
        deadline = p->sent_us + slack;
    }
    if (id == 0 || !gamelink_delivery_accept(&r->delivered, id, (int64_t)now, (int64_t)deadline))
        return;
    ch->stats.delivered++;
    if (recovered)
        ch->stats.fec_recovered++;
    if (ch->deliver)
        ch->deliver(ch->deliver_user, frame + CHANNEL_DATA_HEADER, len - CHANNEL_DATA_HEADER);
}

struct reconstructed_frame {
    uint64_t group;
    enum gamelink_fec_mode mode;
    unsigned index;
};

static bool matches_source(const void *context, const uint8_t *frame, size_t len)
{
    const struct reconstructed_frame *ctx = context;
    return len >= CHANNEL_DATA_HEADER && frame[0] == FRAME_TRACKED &&
           frame[1] == (uint8_t)ctx->mode && frame[2] == ctx->index &&
           zcl_read_u64_be(frame + 3) == ctx->group;
}

static void recover_group(struct directlink_channel *ch, struct channel_fec_group *g)
{
    unsigned count = gamelink_fec_sources(g->mode);
    unsigned mask = (1u << count) - 1u;
    if ((g->present & mask) == mask || (g->present & ~mask) == 0)
        return;
    uint8_t *shards[10];
    if (!gamelink_fec_recover(g->mode, fec_shards(g, shards), g->present, g->width))
        return;
    for (unsigned i = 0; i < count; i++) {
        if (g->present & (1u << i))
            continue;
        size_t len = read_u16_be(shards[i]);
        if (len < gamelink_wire_v2_overhead(0) || len + 2u > g->width)
            continue;
        struct reconstructed_frame ctx = {
            .group = g->id, .mode = g->mode, .index = i,
        };
        uint8_t payload[GAMELINK_MAX_PAYLOAD];
        size_t payload_len;
        if (gamelink_accept_reconstructed(&ch->link, shards[i] + 2, len,
                payload, &payload_len, matches_source, &ctx)) {
            g->present |= (uint16_t)(1u << i);
            deliver_tracked(ch, payload, payload_len, true);
            if (!ch->recovery)
                return;
        }
    }
}

static bool receive_shard(struct channel_fec_group *g, unsigned index, bool parity,
                          const uint8_t *bytes, size_t len)
{
    size_t width = len + (parity ? 0u : 2u);
    unsigned count = gamelink_fec_sources(g->mode);
    bool have_parity = (g->present >> count) != 0;
    if (width < 2u || width > sizeof g->shard[0] || (g->present & (1u << index)) ||
        (parity && g->width > width) || (have_parity && width > g->width))
        return false;
    if (width > g->width)
        g->width = (uint16_t)width;
    uint8_t *shard = g->shard[index];
    memset(shard, 0, sizeof g->shard[index]);
    if (!parity) {
        write_u16_be(shard, (uint16_t)len);
        shard += 2;
    }
    memcpy(shard, bytes, len);
    g->present |= (uint16_t)(1u << index);
    return true;
}

static void receive_fec(struct directlink_channel *ch, const uint8_t *frame, size_t len)
{
    if (len < CHANNEL_FEC_HEADER)
        return;
    struct directlink_recovery *r = ch->recovery;
    enum gamelink_fec_mode mode = (enum gamelink_fec_mode)frame[1];
    unsigned index = frame[2];
    unsigned count = gamelink_fec_sources(mode);
    bool parity = frame[0] == FRAME_FEC;
    if (parity ? index < count || index >= gamelink_fec_total(mode) : index >= count)
        return;
    const uint8_t *bytes = parity ? frame + CHANNEL_FEC_HEADER : ch->pending;
    size_t shard_len = parity ? len - CHANNEL_FEC_HEADER : r->incoming.wire_bytes;
    if (shard_len < (parity ? 2u : 1u) ||
        shard_len > GAMELINK_V2_UDP_CEILING + (parity ? 2u : 0u))
        return;
    struct channel_fec_slot *slot = receive_group(r, zcl_read_u64_be(frame + 3), mode);
    if (!slot || !receive_shard(slot->group, index, parity, bytes, shard_len))
        return;
    slot->last_seen_us = directlink_now_us(ch);
    recover_group(ch, slot->group);
    unsigned sources = (1u << count) - 1u;
    if (ch->recovery && (slot->group->present & sources) == sources)
        directlink_fec_discard(r, &slot->group);
}

static void on_recovery_frame(struct directlink_channel *ch, const uint8_t *frame, size_t len)
{
    struct directlink_recovery *r = ch->recovery;
    if (frame[0] == FRAME_RECOVERY_ACK && len == 3u) {
        r->ack_delay_us = read_u16_be(frame + 1);
        return;
    }
    recovery_schedule_ack(ch);
    if (frame[0] == FRAME_TRACKED && len >= CHANNEL_DATA_HEADER) {
        if (frame[1] != GAMELINK_FEC_NONE)
            receive_fec(ch, frame, len);
        if (ch->recovery)
            deliver_tracked(ch, frame, len, false);
    } else if (frame[0] == FRAME_FEC) {
        receive_fec(ch, frame, len);
    } else if (frame[0] == FRAME_PROBE && len >= CHANNEL_PROBE_HEADER &&
               read_u16_be(frame + 13) == r->incoming.wire_bytes) {
        memcpy(r->probe_ack, frame, sizeof r->probe_ack);
        r->probe_ack[0] = FRAME_PROBE_ACK;
        r->probe_reply = true;
    } else if (frame[0] == FRAME_PROBE_ACK && len == CHANNEL_PROBE_HEADER) {
        if (gamelink_pmtu_confirm(&r->pmtu, zcl_read_u32_be(frame + 9),
                zcl_read_u64_be(frame + 1), read_u16_be(frame + 13), directlink_now_us(ch)))
            directlink_sync_pmtu(ch);
    }
}

static void send_frame(struct directlink_channel *ch, uint8_t frame)
{
    bool sent = ch->recovery
        ? recovery_send(ch, &frame, 1, frame <= FRAME_CONFIRM_RESPONDER, false, false)
        : gamelink_send(&ch->link, &frame, 1, NULL) == GAMELINK_OK;
    if (sent)
        ch->stats.confirms_sent++;
}

static void send_confirm(struct directlink_channel *ch)
{
    send_frame(ch, ch->initiator ? FRAME_CONFIRM_INITIATOR
                                 : FRAME_CONFIRM_RESPONDER);
}

/* A confirm from the peer proves its datagrams reach us: open, and answer
 * with an ack, which is never answered, so the exchange cannot loop. An ack
 * proves the peer received our confirm. */
static void on_confirm(struct directlink_channel *ch, uint8_t frame)
{
    uint8_t confirm = ch->initiator ? FRAME_CONFIRM_RESPONDER
                                    : FRAME_CONFIRM_INITIATOR;
    uint8_t ack = ch->initiator ? FRAME_ACK_RESPONDER : FRAME_ACK_INITIATOR;
    if ((frame != confirm && frame != ack) ||
        (ch->state != DIRECTLINK_CHANNEL_CONFIRMING &&
         ch->state != DIRECTLINK_CHANNEL_OPEN))
        return;
    if (ch->state == DIRECTLINK_CHANNEL_CONFIRMING) {
        ch->last_rx_ms = now_ms(ch);
        ch->seen_recv = ch->link.stats.recv;
    }
    ch->state = DIRECTLINK_CHANNEL_OPEN;
    if (frame == confirm)
        send_frame(ch, ch->initiator ? FRAME_ACK_INITIATOR
                                     : FRAME_ACK_RESPONDER);
}

static void on_frame(void *user, uint64_t seq, const uint8_t *payload,
                     size_t len)
{
    struct directlink_channel *ch = user;
    if (len == 0)
        return;
    if (len == 1 && (payload[0] & 1u)) {
        on_confirm(ch, payload[0]);
    } else if (ch->recovery && ch->state == DIRECTLINK_CHANNEL_OPEN) {
        on_recovery_frame(ch, payload, len);
    } else if (ch->xor_fec && ch->state == DIRECTLINK_CHANNEL_OPEN) {
        xor_receive(ch, seq, payload, len);
    } else if (payload[0] == FRAME_DATA && ch->state == DIRECTLINK_CHANNEL_OPEN) {
        emit_data(ch, payload + 1, len - 1);
    } else if (payload[0] == FRAME_DATA) {
        ch->stats.dropped_unconfirmed++;
    }
}

/* ── retiring ────────────────────────────────────────────────────────── */

static void recovery_destroy(struct directlink_recovery *r)
{
    for (size_t i = 0; i < GAMELINK_DELIVERY_SLOTS; i++)
        gamelink_delivery_clear(&r->queue, &r->queue.frames[i]);
    directlink_fec_discard(r, &r->tx);
    for (size_t i = 0; i < CHANNEL_FEC_GROUPS; i++)
        directlink_fec_discard(r, &r->rx[i].group);
    for (size_t i = 0; i < GAMELINK_SENT_HISTORY; i++) {
        const struct gamelink_sent_packet *p = &r->packet.sent[i];
        if (p->state == GAMELINK_SENT_PENDING)
            gamelink_buffer_release(&r->queue.budget, p->interactive, p->wire_bytes);
    }
    struct gamelink_buffer_port budget = r->queue.budget;
    memory_cleanse(r, sizeof *r);
    free(r);
    gamelink_buffer_release(&budget, true, sizeof *r);
    if (budget.ops.close)
        budget.ops.close(budget.ctx);
}

/* End the channel in `state` and destroy every key it still holds. */
static void retire(struct directlink_channel *ch,
                   enum directlink_channel_state state)
{
    if (ch->xor_fec) {
        memory_cleanse(ch->xor_fec, sizeof *ch->xor_fec);
        ch->xor_fec = NULL;
    }
    directlink_punch_revoke(&ch->punch);
    if (ch->link.open)
        gamelink_close(&ch->link);
    memory_cleanse(ch->material, sizeof ch->material);
    memory_cleanse(ch->punch.cfg.key, sizeof ch->punch.cfg.key);
    if (ch->recovery) {
        recovery_destroy(ch->recovery);
        ch->recovery = NULL;
    }
    ch->state = state;
}

void directlink_channel_revoke(struct directlink_channel *ch)
{
    if (!ch)
        return;
    ch->revoked = true;
    enum directlink_channel_state next =
        (ch->state == DIRECTLINK_CHANNEL_PUNCHING ||
         ch->state == DIRECTLINK_CHANNEL_CONFIRMING ||
         ch->state == DIRECTLINK_CHANNEL_OPEN)
            ? DIRECTLINK_CHANNEL_FALLBACK
            : ch->state;
    retire(ch, next);
}

bool directlink_channel_enforce_policy(
    struct directlink_channel *ch, const struct directlink_policy *policy,
    const struct directlink_peer *peer)
{
    if (!ch)
        return false;
    if (!directlink_channel_allows(ch) ||
        directlink_policy_decide(policy, peer) != DIRECTLINK_ALLOW) {
        directlink_channel_revoke(ch);
        return false;
    }
    return true;
}

/* ── open ────────────────────────────────────────────────────────────── */

static void init_common(struct directlink_channel *ch,
                        const struct directlink_channel_config *cfg,
                        const struct directlink_channel_keys *keys)
{
    ch->initiator = cfg->initiator;
    memcpy(ch->attempt, cfg->secrets.attempt, sizeof ch->attempt);
    memcpy(ch->material, keys->material, sizeof ch->material);
    ch->net = cfg->net;
    ch->clock = cfg->clock;
    ch->confirm_interval_ms = cfg->confirm_interval_ms > 0
                                  ? cfg->confirm_interval_ms
                                  : DIRECTLINK_CHANNEL_DEFAULT_CONFIRM_INTERVAL_MS;
    ch->confirm_timeout_ms = cfg->confirm_timeout_ms > 0
                                 ? cfg->confirm_timeout_ms
                                 : DIRECTLINK_CHANNEL_DEFAULT_CONFIRM_TIMEOUT_MS;
    ch->keepalive_ms = cfg->keepalive_ms > 0
                           ? cfg->keepalive_ms
                           : DIRECTLINK_PUNCH_DEFAULT_KEEPALIVE_MS;
    ch->direct_allowed = cfg->direct_allowed;
    ch->direct_allowed_ctx = cfg->direct_allowed_ctx;
}

/* Open the sealed session toward `working` and begin confirming it. The
 * channel material is destroyed as soon as the session holds its own keys. */
static enum directlink_channel_status begin_confirm(
    struct directlink_channel *ch, const struct directlink_addr *working)
{
    uint8_t ip[4];
    if (!addr_v4(working, ip) || working->port == 0)
        return DIRECTLINK_CHANNEL_ARGUMENT;
    struct gamelink_ops seam = {.send = link_send, .recv = link_recv, .ctx = ch};
    struct gamelink_config config = {0};
    if (ch->recovery) {
        config.profile = GAMELINK_PROFILE_SHAKE256_V2;
        config.key_epoch = ch->recovery->config.key_epoch;
        config.on_sent = recovery_sent;
        config.on_received = recovery_received;
        config.user = ch;
    }
    enum gamelink_status opened = gamelink_open_ops_config(
        &ch->link, ch->material, sizeof ch->material, ch->initiator, ip,
        working->port, &seam, ch->clock, ch->recovery ? &config : NULL);
    memory_cleanse(ch->material, sizeof ch->material);
    if (opened != GAMELINK_OK)
        return DIRECTLINK_CHANNEL_LINK;
    int64_t now = now_ms(ch);
    ch->working = *working;
    ch->state = DIRECTLINK_CHANNEL_CONFIRMING;
    ch->confirm_deadline_ms = now + ch->confirm_timeout_ms;
    ch->next_confirm_ms = now + ch->confirm_interval_ms;
    ch->next_keepalive_ms = now + ch->keepalive_ms;
    send_confirm(ch);
    return DIRECTLINK_CHANNEL_OK;
}

/* The same classification the punch layer applies: invalid and reserved
 * addresses never; private only inside one owner's fleet; loopback only when
 * the caller says the transport sits below the NAT layer. */
static bool working_allowed(const struct directlink_channel_config *cfg,
                            const struct directlink_addr *addr)
{
    switch (directlink_addr_classify(addr)) {
    case DIRECTLINK_ADDR_PUBLIC: return true;
    case DIRECTLINK_ADDR_PRIVATE:
        return cfg->secrets.scope == DIRECTLINK_SCOPE_INTRA_FLEET;
    case DIRECTLINK_ADDR_LOOPBACK: return cfg->allow_loopback;
    default: return false;
    }
}

static enum directlink_channel_status recovery_create(struct directlink_channel *ch,
    const struct directlink_recovery_config *config)
{
    struct gamelink_buffer_port budget = {0};
    if (config->budget_ops) {
        budget.ops = *config->budget_ops;
        if (!budget.ops.open || !budget.ops.close || !budget.ops.reserve || !budget.ops.release)
            return DIRECTLINK_CHANNEL_ARGUMENT;
        if (!budget.ops.open(config->budget_peer_id, &budget.ctx))
            return DIRECTLINK_CHANNEL_BUDGET;
    }
    struct directlink_recovery *r = NULL;
    enum directlink_channel_status status = DIRECTLINK_CHANNEL_BUDGET;
    if (gamelink_buffer_reserve(&budget, true, sizeof *r)) {
        r = zcl_calloc(1, sizeof *r, "directlink recovery state");
        if (!r) {
            gamelink_buffer_release(&budget, true, sizeof *r);
            status = DIRECTLINK_CHANNEL_LINK;
        }
    }
    if (!r) {
        if (budget.ops.close)
            budget.ops.close(budget.ctx);
        return status;
    }
    r->queue.budget = budget;
    r->config = *config;
    gamelink_pmtu_init(&r->pmtu, 1, GAMELINK_V2_UDP_CEILING);
    gamelink_recovery_init(&r->packet, 1, r->pmtu.base, CHANNEL_MAX_ACK_DELAY_US,
        config->pacing_cap_bytes_per_s);
    ch->recovery = r;
    return DIRECTLINK_CHANNEL_OK;
}

/* Reset `ch` to CLOSED, derive, and copy the keys in. */
static enum directlink_channel_status prepare(
    struct directlink_channel *ch, const struct directlink_channel_config *cfg,
    struct directlink_channel_keys *keys)
{
    memset(keys, 0, sizeof *keys);
    memset(ch, 0, sizeof *ch);
    ch->link.socket = -1;
    ch->state = DIRECTLINK_CHANNEL_CLOSED;
    if (!cfg || !cfg->net.send || !cfg->net.recv)
        return DIRECTLINK_CHANNEL_ARGUMENT;
    if (!config_policy_allows(cfg))
        return DIRECTLINK_CHANNEL_POLICY_REFUSED;
    enum directlink_channel_status status =
        directlink_channel_derive(&cfg->secrets, keys);
    if (status != DIRECTLINK_CHANNEL_OK)
        return status;
    if (cfg->recovery.enabled) {
        if (!cfg->recovery.key_epoch || cfg->recovery.max_fec < GAMELINK_FEC_NONE ||
            cfg->recovery.max_fec > GAMELINK_FEC_RS_8_2)
            return DIRECTLINK_CHANNEL_ARGUMENT;
        status = recovery_create(ch, &cfg->recovery);
        if (status != DIRECTLINK_CHANNEL_OK)
            return status;
    }
    init_common(ch, cfg, keys);
    return status;
}

/* Destroy the caller's copy of the handshake and pairing secrets. */
static void consume(struct directlink_channel_config *cfg)
{
    if (!cfg)
        return;
    memory_cleanse(cfg->secrets.psk, sizeof cfg->secrets.psk);
    if (cfg->secrets.handshake &&
        cfg->secrets.handshake_len <= DIRECTLINK_CHANNEL_HANDSHAKE_MAX)
        memory_cleanse(cfg->secrets.handshake, cfg->secrets.handshake_len);
}

static enum directlink_channel_status open_at_impl(
    struct directlink_channel *ch, const struct directlink_channel_config *cfg,
    const struct directlink_addr *working)
{
    struct directlink_channel_keys keys;
    if (!working)
        return DIRECTLINK_CHANNEL_ARGUMENT;
    enum directlink_channel_status status = prepare(ch, cfg, &keys);
    memory_cleanse(&keys, sizeof keys);
    if (status != DIRECTLINK_CHANNEL_OK)
        return status;
    status = working_allowed(cfg, working) ? begin_confirm(ch, working)
                                           : DIRECTLINK_CHANNEL_ADDRESS;
    if (status != DIRECTLINK_CHANNEL_OK)
        retire(ch, DIRECTLINK_CHANNEL_CLOSED);
    return status;
}

enum directlink_channel_status directlink_channel_open_at(
    struct directlink_channel *ch, struct directlink_channel_config *cfg,
    const struct directlink_addr *working)
{
    enum directlink_channel_status status =
        ch ? open_at_impl(ch, cfg, working) : DIRECTLINK_CHANNEL_ARGUMENT;
    consume(cfg);
    return status;
}

static bool punch_arm(struct directlink_channel *ch,
                      const struct directlink_channel_config *cfg,
                      const struct directlink_channel_keys *keys)
{
    struct directlink_punch_config pc;
    memset(&pc, 0, sizeof pc);
    memcpy(pc.session_id, cfg->secrets.attempt, sizeof pc.session_id);
    memcpy(pc.key, keys->probe_key, sizeof pc.key);
    pc.initiator = cfg->initiator;
    if (cfg->remote_count > DIRECTLINK_OFFER_CANDIDATES_MAX)
        return false;
    pc.remote_count = cfg->remote_count;
    for (size_t i = 0; i < cfg->remote_count; i++)
        pc.remote[i] = cfg->remote[i];
    pc.interval_ms = cfg->punch_interval_ms;
    pc.max_rounds = cfg->punch_rounds;
    pc.keepalive_ms = cfg->keepalive_ms;
    pc.allow_internal = cfg->secrets.scope == DIRECTLINK_SCOPE_INTRA_FLEET;
    pc.direct_allowed = cfg->direct_allowed;
    pc.direct_allowed_ctx = cfg->direct_allowed_ctx;
    struct directlink_punch_ops ops = {
        .send = punch_send, .now_ms = punch_now, .ctx = ch};
    bool armed = directlink_punch_start(&ch->punch, &ops, &pc);
    memory_cleanse(pc.key, sizeof pc.key);
    return armed;
}

static enum directlink_channel_status open_impl(
    struct directlink_channel *ch, const struct directlink_channel_config *cfg)
{
    struct directlink_channel_keys keys;
    enum directlink_channel_status status = prepare(ch, cfg, &keys);
    if (status == DIRECTLINK_CHANNEL_OK) {
        ch->state = DIRECTLINK_CHANNEL_PUNCHING;
        if (!punch_arm(ch, cfg, &keys))
            status = DIRECTLINK_CHANNEL_PUNCH;
    }
    memory_cleanse(&keys, sizeof keys);
    if (status != DIRECTLINK_CHANNEL_OK)
        retire(ch, DIRECTLINK_CHANNEL_CLOSED);
    return status;
}

enum directlink_channel_status directlink_channel_open(
    struct directlink_channel *ch, struct directlink_channel_config *cfg)
{
    enum directlink_channel_status status =
        ch ? open_impl(ch, cfg) : DIRECTLINK_CHANNEL_ARGUMENT;
    consume(cfg);
    return status;
}

/* ── poll ────────────────────────────────────────────────────────────── */



size_t directlink_write_parity(const struct channel_fec_group *g, unsigned index,
                            uint8_t frame[GAMELINK_MAX_PAYLOAD])
{
    put_fec_header(frame, FRAME_FEC, g->id, g->mode, index);
    memcpy(frame + CHANNEL_FEC_HEADER, g->shard[index], g->width);
    return CHANNEL_FEC_HEADER + g->width;
}

static void parity_tick(struct directlink_channel *ch)
{
    struct directlink_recovery *r = ch->recovery;
    struct channel_fec_group *g = r->tx;
    if (!g)
        return;
    unsigned count = gamelink_fec_sources(g->mode);
    if (g->next < count)
        return;
    size_t len = CHANNEL_FEC_HEADER + g->width;
    if (len + directlink_recovery_overhead(ch) > r->pmtu.limit) {
        directlink_fec_discard(r, &r->tx);
        return;
    }
    uint8_t frame[GAMELINK_MAX_PAYLOAD];
    directlink_write_parity(g, g->next, frame);
    if (recovery_send(ch, frame, len, true, false, false)) {
        ch->stats.fec_wire_bytes += r->sealed_len;
        if (++g->next == gamelink_fec_total(g->mode))
            directlink_fec_discard(r, &r->tx);
    }
}

static enum gamelink_fec_mode source_fec_mode(const struct directlink_channel *ch,
    const struct gamelink_delivery_frame *f, uint64_t now, size_t wire, bool pto)
{
    const struct directlink_recovery *r = ch->recovery;
    /* Parity contains a length prefix and a complete source UDP payload.
     * Reserve the largest possible v2 ACK block on the parity packet. */
    size_t parity_overhead = CHANNEL_FEC_HEADER + 2u +
        gamelink_wire_v2_overhead(GAMELINK_V2_MAX_ACK_RANGES);
    if (pto || f->waiting || f->last_packet != UINT64_MAX ||
        wire + parity_overhead > r->pmtu.limit)
        return GAMELINK_FEC_NONE;
    enum gamelink_fec_mode mode = gamelink_fec_select(&r->fec_policy,
        f->high_priority, (int64_t)now, f->deadline_us, (int64_t)r->packet.rtt.smoothed_rtt);
    return mode > r->config.max_fec ? r->config.max_fec : mode;
}

struct channel_fec_group *directlink_prepare_source_fec(struct directlink_channel *ch,
    const struct gamelink_delivery_frame *f, uint64_t now, size_t wire, bool pto)
{
    struct directlink_recovery *r = ch->recovery;
    enum gamelink_fec_mode mode = source_fec_mode(ch, f, now, wire, pto);
    if (mode == GAMELINK_FEC_NONE)
        return NULL;
    if (r->tx)
        return r->tx->mode == mode && r->tx->next < gamelink_fec_sources(mode)
            ? r->tx : NULL;
    struct channel_fec_group *g = fec_group_create(r, r->next_group + 1u, mode);
    if (g) {
        r->tx = g;
        r->next_group = g->id;
        g->deadline_us = f->deadline_us;
    }
    return g;
}

bool directlink_fec_add_source(struct channel_fec_group *g, int64_t deadline_us,
                               const uint8_t *wire, size_t len)
{
    uint8_t *shard = g->shard[g->next++];
    memset(shard, 0, sizeof g->shard[0]);
    write_u16_be(shard, (uint16_t)len);
    memcpy(shard + 2, wire, len);
    if (len + 2u > g->width)
        g->width = (uint16_t)(len + 2u);
    if (deadline_us < g->deadline_us)
        g->deadline_us = deadline_us;
    if (g->next < gamelink_fec_sources(g->mode))
        return true;
    uint8_t *shards[10];
    return gamelink_fec_encode(g->mode, fec_shards(g, shards), g->width);
}

void directlink_fec_source_sent(struct directlink_recovery *r, int64_t deadline_us,
                               const uint8_t *wire, size_t len)
{
    if (!directlink_fec_add_source(r->tx, deadline_us, wire, len))
        directlink_fec_discard(r, &r->tx);
}

enum channel_send_result { CHANNEL_SEND_DEFER, CHANNEL_SEND_BUDGET, CHANNEL_SEND_OK };

void directlink_write_delivery(const struct directlink_recovery *r,
    const struct gamelink_delivery_frame *f, const struct channel_fec_group *g,
    unsigned index, uint8_t frame[GAMELINK_MAX_PAYLOAD])
{
    put_fec_header(frame, FRAME_TRACKED, g ? g->id : 0,
        g ? g->mode : GAMELINK_FEC_NONE, index);
    zcl_write_u64_be(frame + 11, f->id);
    zcl_write_u64_be(frame + 19, f->deadline_us ? r->anchor_pn : 0);
    zcl_write_u64_be(frame + 27, f->deadline_us ? (uint64_t)f->deadline_us - r->anchor_us : 0);
    if (f->len)
        memcpy(frame + CHANNEL_DATA_HEADER, f->payload, f->len);
}

void directlink_delivery_sent(struct directlink_recovery *r,
    struct gamelink_delivery_frame *f, uint64_t pn)
{
    if (f->kind == DIRECTLINK_ONE_SHOT)
        gamelink_delivery_clear(&r->queue, f);
    else {
        f->waiting = true;
        f->last_packet = pn;
    }
}

static enum channel_send_result send_delivery(struct directlink_channel *ch,
    struct gamelink_delivery_frame *f, uint64_t now, bool pto)
{
    struct directlink_recovery *r = ch->recovery;
    if (gamelink_delivery_expired(f, directlink_now_us(ch))) {
        gamelink_delivery_clear(&r->queue, f);
        ch->stats.expired++;
        return CHANNEL_SEND_DEFER;
    }
    size_t len = f->len + CHANNEL_DATA_HEADER;
    size_t wire = len + directlink_recovery_overhead(ch);
    bool interactive = f->kind == DIRECTLINK_RELIABLE_CONTROL;
    if (!recovery_can_send(ch, wire, true, false, pto))
        return CHANNEL_SEND_DEFER;
    if (!gamelink_buffer_reserve(&r->queue.budget, interactive, wire))
        return CHANNEL_SEND_BUDGET;
    struct channel_fec_group *g = directlink_prepare_source_fec(ch, f, now, wire, pto);
    uint8_t frame[GAMELINK_MAX_PAYLOAD];
    directlink_write_delivery(r, f, g, g ? g->next : 0, frame);
    uint64_t pn;
    if (!recovery_send_admitted(ch, frame, len, wire, true, false, pto, interactive, f->id, &pn)) {
        if (g && !g->next)
            directlink_fec_discard(r, &r->tx);
        return CHANNEL_SEND_DEFER;
    }
    if (g)
        directlink_fec_source_sent(r, f->deadline_us, r->sealed, r->sealed_len);
    directlink_delivery_sent(r, f, pn);
    return CHANNEL_SEND_OK;
}

static bool recovery_send_queued(struct directlink_channel *ch, uint64_t now, bool pto)
{
    struct directlink_recovery *r = ch->recovery;
    unsigned blocked_classes = 0;
    for (unsigned sent = 0; sent < GAMELINK_PACING_BURST;) {
        size_t overhead = CHANNEL_DATA_HEADER + directlink_recovery_overhead(ch);
        size_t capacity = overhead < r->pmtu.limit ? r->pmtu.limit - overhead : 0;
        struct gamelink_delivery_frame *f = gamelink_delivery_next(
            &r->queue, now, capacity, pto, r->have_anchor, blocked_classes, &ch->stats.expired);
        if (!f || ch->link.send_seq >= DIRECTLINK_CHANNEL_REKEY_DATAGRAMS)
            break;
        enum channel_send_result result = send_delivery(ch, f, now, pto);
        if (result == CHANNEL_SEND_BUDGET) {
            blocked_classes |= gamelink_delivery_class(f->kind);
            continue;
        }
        if (result == CHANNEL_SEND_DEFER)
            break;
        sent++;
        pto = false;
    }
    return pto;
}

static void recovery_probe_tick(struct directlink_channel *ch, uint64_t now)
{
    struct directlink_recovery *r = ch->recovery;
    uint16_t size = gamelink_pmtu_next(&r->pmtu, now);
    directlink_sync_pmtu(ch);
    size_t overhead = directlink_recovery_overhead(ch);
    if (size >= overhead + CHANNEL_PROBE_HEADER) {
        uint8_t probe[GAMELINK_MAX_PAYLOAD] = {FRAME_PROBE};
        zcl_write_u64_be(probe + 1, r->pmtu.probe_id);
        zcl_write_u32_be(probe + 9, r->pmtu.generation);
        write_u16_be(probe + 13, size);
        if (recovery_send(ch, probe, size - overhead, true, true, false))
            gamelink_pmtu_sent(&r->pmtu, now);
    }
}

static void recovery_control_tick(struct directlink_channel *ch, uint64_t now)
{
    struct directlink_recovery *r = ch->recovery;
    if (r->probe_reply && recovery_send(ch, r->probe_ack, sizeof r->probe_ack,
                                      false, false, false))
        r->probe_reply = false;
    if (r->ack_pending && now - r->ack_since_us >= CHANNEL_MAX_ACK_DELAY_US) {
        uint8_t ack[3] = {FRAME_RECOVERY_ACK};
        /* Delay refers to the largest packet in the encoded ACK ranges. */
        uint64_t delay = now - r->anchor_us;
        write_u16_be(ack + 1, (uint16_t)(delay < UINT16_MAX ? delay : UINT16_MAX));
        (void)recovery_send(ch, ack, sizeof ack, false, false, false);
    }
}

static void recovery_tick(struct directlink_channel *ch)
{
    struct directlink_recovery *r = ch->recovery;
    uint64_t now = directlink_now_us(ch);
    if (r->tx && !gamelink_delivery_eligible((int64_t)now, r->tx->deadline_us,
                                            (int64_t)r->packet.rtt.smoothed_rtt))
        directlink_fec_discard(r, &r->tx);
    for (size_t i = 0; i < CHANNEL_FEC_GROUPS; i++) {
        struct channel_fec_slot *slot = &r->rx[i];
        if (slot->group && now / 1000u - slot->last_seen_us / 1000u >= (uint64_t)ch->keepalive_ms)
            directlink_fec_discard(r, &slot->group);
    }
    gamelink_recovery_detect(&r->packet, now, recovery_lost, ch);
    bool pto = gamelink_recovery_pto_due(&r->packet, now);
    bool batch = ch->net.batch && ch->net.batch->send && !pto;
    recovery_control_tick(ch, now);
    if (!pto) {
        recovery_probe_tick(ch, now);
        if (batch)
            directlink_send_parity_batch(ch);
        else
            parity_tick(ch);
    }
    if (batch) {
        directlink_send_delivery_batch(ch);
    } else if (recovery_send_queued(ch, now, pto)) {
        const uint8_t ping = FRAME_RECOVERY_PING;
        (void)recovery_send(ch, &ping, 1, true, false, true);
    }
}

static void settle_punch(struct directlink_channel *ch)
{
    if (ch->state != DIRECTLINK_CHANNEL_PUNCHING)
        return;
    struct directlink_addr working;
    if (directlink_punch_result(&ch->punch, &working)) {
        if (begin_confirm(ch, &working) != DIRECTLINK_CHANNEL_OK)
            retire(ch, DIRECTLINK_CHANNEL_FALLBACK);
    } else if (ch->punch.state == DIRECTLINK_PUNCH_FAILED) {
        retire(ch, DIRECTLINK_CHANNEL_FALLBACK);
    }
}

static void settle_confirm(struct directlink_channel *ch, int64_t now)
{
    if (ch->state != DIRECTLINK_CHANNEL_CONFIRMING)
        return;
    if (now >= ch->confirm_deadline_ms) {
        retire(ch, DIRECTLINK_CHANNEL_FALLBACK);
    } else if (now >= ch->next_confirm_ms) {
        send_confirm(ch);
        ch->next_confirm_ms = now + ch->confirm_interval_ms;
    }
}

/* Keepalive and liveness. Both ends ping every keepalive interval, so any
 * authenticated datagram counts as proof of life. After
 * DIRECTLINK_CHANNEL_DEAD_INTERVALS intervals without one the path is
 * declared dead and the channel falls back. */
static void keepalive(struct directlink_channel *ch, int64_t now)
{
    if (ch->state != DIRECTLINK_CHANNEL_OPEN)
        return;
    if (ch->link.stats.recv != ch->seen_recv) {
        ch->seen_recv = ch->link.stats.recv;
        ch->last_rx_ms = now;
    } else if (now - ch->last_rx_ms >
               (int64_t)DIRECTLINK_CHANNEL_DEAD_INTERVALS * ch->keepalive_ms) {
        ch->stats.path_lost++;
        retire(ch, DIRECTLINK_CHANNEL_FALLBACK);
        return;
    }
    if (now >= ch->next_keepalive_ms) {
        if (!ch->recovery) {
            (void)gamelink_ping(&ch->link);
        } else {
            const uint8_t ping = FRAME_RECOVERY_PING;
            if (!recovery_send(ch, &ping, 1, true, false, false))
                return;
        }
        ch->next_keepalive_ms = now + ch->keepalive_ms;
    }
}

static bool is_probe(const uint8_t *bytes, size_t len)
{
    return len == DIRECTLINK_PROBE_BYTES && bytes[0] == 'Z' &&
           bytes[1] == 'D' && bytes[2] == 'P';
}

static void dispatch(struct directlink_channel *ch,
                     const struct directlink_addr *from, const uint8_t *bytes,
                     size_t len)
{
    if (is_probe(bytes, len)) {
        directlink_punch_on_datagram(&ch->punch, from, bytes, len);
        return;
    }
    if (ch->state != DIRECTLINK_CHANNEL_CONFIRMING &&
        ch->state != DIRECTLINK_CHANNEL_OPEN) {
        ch->stats.dropped_early++;
        return;
    }
    if (!directlink_addr_equal(from, &ch->working)) {
        ch->stats.dropped_source++;
        return;
    }
    if (len > sizeof ch->pending) {
        ch->stats.dropped_early++;
        return;
    }
    memcpy(ch->pending, bytes, len);
    ch->pending_len = len;
    ch->pending_from = *from;
    if (ch->recovery) {
        ch->recovery->received = false;
        /* Only the recovery ACK frame reports its receive-to-send delay. */
        ch->recovery->ack_delay_us = GAMELINK_ACK_DELAY_UNKNOWN;
    }
    (void)gamelink_poll(&ch->link, on_frame, ch);
    struct directlink_recovery *r = ch->recovery;
    if (r && r->received) {
        uint64_t now = (uint64_t)(r->incoming.monotonic_ns > 0 ? r->incoming.monotonic_ns : 0) / 1000u;
        if (!r->have_anchor || r->incoming.packet_number > r->anchor_pn) {
            r->have_anchor = true;
            r->anchor_pn = r->incoming.packet_number;
            r->anchor_us = now;
        }
        gamelink_recovery_ack(&r->packet, r->incoming.ack_ranges, r->incoming.ack_count,
            now, r->ack_delay_us, recovery_acked, recovery_lost, ch);
    }
    ch->pending_len = 0;
}

static void dispatch_ipv4(struct directlink_channel *ch, const uint8_t ip[4],
                           uint16_t port, const uint8_t *data, size_t len)
{
    struct directlink_addr from = {.family = DIRECTLINK_V4, .port = port};
    memcpy(from.ip, ip, 4);
    dispatch(ch, &from, data, len);
    settle_punch(ch);
}

static void drain_batch(struct directlink_channel *ch)
{
    struct gamelink_rx_datagram burst[GAMELINK_IO_BATCH];
    for (unsigned remaining = 256u; remaining;) {
        if (!directlink_channel_allows(ch)) {
            directlink_channel_revoke(ch);
            return;
        }
        size_t limit = remaining < GAMELINK_IO_BATCH ? remaining : GAMELINK_IO_BATCH;
        size_t count = ch->net.batch->recv(ch->net.ctx, burst, limit);
        if (count > limit)
            return;
        for (size_t i = 0; i < count; ++i) {
            if (!directlink_channel_allows(ch)) {
                directlink_channel_revoke(ch);
                return;
            }
            const struct gamelink_rx_datagram *d = &burst[i];
            if (d->malformed || d->len > sizeof d->data) {
                ch->stats.dropped_early++;
                continue;
            }
            dispatch_ipv4(ch, d->addr, d->port, d->data, d->len);
            if (ch->state == DIRECTLINK_CHANNEL_CLOSED ||
                ch->state == DIRECTLINK_CHANNEL_FALLBACK)
                return;
        }
        if (count < limit)
            return;
        remaining -= (unsigned)count;
    }
}

static void drain(struct directlink_channel *ch)
{
    if (ch->net.batch && ch->net.batch->recv) {
        drain_batch(ch);
        return;
    }
    for (unsigned i = 0; i < 256u; i++) {
        if (!directlink_channel_allows(ch)) {
            directlink_channel_revoke(ch);
            return;
        }
        uint8_t buffer[GAMELINK_MAX_DATAGRAM];
        uint8_t ip[4];
        uint16_t port = 0;
        int n = ch->net.recv(ch->net.ctx, buffer, sizeof buffer, ip, &port);
        if (n <= 0)
            return;
        if ((size_t)n > sizeof buffer) { /* the seam over-reported */
            ch->stats.dropped_early++;
            continue;
        }
        dispatch_ipv4(ch, ip, port, buffer, (size_t)n);
    }
}

size_t directlink_channel_poll(struct directlink_channel *ch,
                               directlink_channel_recv_fn fn, void *user)
{
    if (!ch || (ch->state != DIRECTLINK_CHANNEL_PUNCHING &&
                ch->state != DIRECTLINK_CHANNEL_CONFIRMING &&
                ch->state != DIRECTLINK_CHANNEL_OPEN))
        return 0;
    if (!directlink_channel_allows(ch)) {
        directlink_channel_revoke(ch);
        return 0;
    }
    ch->deliver = fn;
    ch->deliver_user = user;
    uint32_t before = ch->stats.delivered;
    if (ch->state == DIRECTLINK_CHANNEL_PUNCHING)
        directlink_punch_tick(&ch->punch);
    settle_punch(ch);
    drain(ch);
    if (!directlink_channel_allows(ch)) {
        directlink_channel_revoke(ch);
    } else {
        int64_t now = now_ms(ch);
        settle_confirm(ch, now);
        keepalive(ch, now);
        if (ch->recovery && ch->state == DIRECTLINK_CHANNEL_OPEN) {
            uint64_t expired_before = ch->stats.expired;
            recovery_tick(ch);
            ch->stats.deadline_expired += ch->stats.expired - expired_before;
            ch->stats.smoothed_rtt_us = ch->recovery->packet.rtt.smoothed_rtt;
            ch->stats.congestion_window_bytes = ch->recovery->packet.cwnd;
        }
    }
    ch->deliver = NULL;
    ch->deliver_user = NULL;
    return ch->stats.delivered - before;
}

/* ── send, state, close ──────────────────────────────────────────────── */

static bool delivery_options_valid(enum directlink_delivery delivery, int64_t deadline_us)
{
    return delivery >= DIRECTLINK_ONE_SHOT && delivery <= DIRECTLINK_RELIABLE_CONTROL &&
           deadline_us >= 0 && (delivery != DIRECTLINK_UNTIL_DEADLINE || deadline_us > 0);
}

enum directlink_channel_status directlink_channel_enqueue(
    struct directlink_channel *ch, const uint8_t *payload, size_t len,
    enum directlink_delivery delivery, int64_t deadline_us, bool high_priority)
{
    if (!ch || (!payload && len) || !delivery_options_valid(delivery, deadline_us))
        return DIRECTLINK_CHANNEL_ARGUMENT;
    if (!directlink_channel_allows(ch)) {
        directlink_channel_revoke(ch);
        return DIRECTLINK_CHANNEL_POLICY_REFUSED;
    }
    if (!ch->recovery || ch->state != DIRECTLINK_CHANNEL_OPEN)
        return DIRECTLINK_CHANNEL_NOT_OPEN;
    struct directlink_recovery *r = ch->recovery;
    if (ch->link.send_seq >= DIRECTLINK_CHANNEL_REKEY_DATAGRAMS || r->queue.next_id == UINT64_MAX)
        return DIRECTLINK_CHANNEL_REKEY;
    if (len > delivery_payload_limit(r, delivery))
        return DIRECTLINK_CHANNEL_TOO_LARGE;
    if (deadline_us && (uint64_t)deadline_us <= directlink_now_us(ch)) {
        ch->stats.expired++;
        ch->stats.deadline_expired++;
        return DIRECTLINK_CHANNEL_EXPIRED;
    }
    return gamelink_delivery_push(&r->queue, payload, len, delivery, deadline_us, high_priority)
        ? DIRECTLINK_CHANNEL_OK : DIRECTLINK_CHANNEL_QUEUE_FULL;
}

enum directlink_channel_status directlink_channel_send(
    struct directlink_channel *ch, const uint8_t *payload, size_t len)
{
    if (!ch || (!payload && len > 0))
        return DIRECTLINK_CHANNEL_ARGUMENT;
    if (!directlink_channel_allows(ch)) {
        directlink_channel_revoke(ch);
        return DIRECTLINK_CHANNEL_POLICY_REFUSED;
    }
    if (ch->state != DIRECTLINK_CHANNEL_OPEN)
        return DIRECTLINK_CHANNEL_NOT_OPEN;
    if (ch->recovery)
        return directlink_channel_enqueue(ch, payload, len, DIRECTLINK_ONE_SHOT, 0, false);
    if (len > DIRECTLINK_CHANNEL_MAX_PAYLOAD)
        return DIRECTLINK_CHANNEL_TOO_LARGE;
    if (ch->link.send_seq >= DIRECTLINK_CHANNEL_REKEY_DATAGRAMS)
        return DIRECTLINK_CHANNEL_REKEY;
    uint8_t frame[GAMELINK_MAX_PAYLOAD];
    frame[0] = FRAME_DATA;
    if (len > 0)
        memcpy(frame + 1, payload, len);
    uint64_t seq = 0;
    enum gamelink_status sent = gamelink_send(&ch->link, frame, len + 1, &seq);
    if (sent == GAMELINK_OK) {
        if (ch->xor_fec && directlink_channel_allows(ch))
            xor_source(ch, seq, frame + 1, len);
        return DIRECTLINK_CHANNEL_OK;
    }
    if (sent == GAMELINK_POLICY_REFUSED) {
        directlink_channel_revoke(ch);
        return DIRECTLINK_CHANNEL_POLICY_REFUSED;
    }
    return DIRECTLINK_CHANNEL_SEND_FAILED;
}

enum directlink_channel_status directlink_channel_send_deadline(
    struct directlink_channel *ch, const uint8_t *payload, size_t len, int64_t deadline_ms)
{
    if (!ch || (!payload && len) || deadline_ms < 0)
        return DIRECTLINK_CHANNEL_ARGUMENT;
    if (!deadline_ms || ch->state != DIRECTLINK_CHANNEL_OPEN)
        return directlink_channel_send(ch, payload, len);
    if (!directlink_channel_allows(ch)) {
        directlink_channel_revoke(ch);
        return DIRECTLINK_CHANNEL_POLICY_REFUSED;
    }
    if (now_ms(ch) > deadline_ms) {
        ch->stats.deadline_expired++;
        return DIRECTLINK_CHANNEL_EXPIRED;
    }
    if (!ch->recovery)
        return directlink_channel_send(ch, payload, len);
    /* The queue uses an exclusive microsecond cutoff. */
    int64_t cutoff = deadline_ms >= INT64_MAX / 1000 ? INT64_MAX : (deadline_ms + 1) * 1000;
    return directlink_channel_enqueue(ch, payload, len, DIRECTLINK_ONE_SHOT, cutoff, false);
}

enum directlink_channel_state directlink_channel_state(
    const struct directlink_channel *ch)
{
    return ch ? ch->state : DIRECTLINK_CHANNEL_CLOSED;
}

void directlink_channel_close(struct directlink_channel *ch)
{
    if (ch)
        retire(ch, DIRECTLINK_CHANNEL_CLOSED);
}
