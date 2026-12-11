/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: stage and commit congestion-controlled DirectLink UDP bursts. */

#include "directlink_channel_internal.h"

struct recovery_batch_slot {
    struct gamelink_delivery_frame *frame; /* NULL for parity */
    bool interactive, fec_source;
};

struct recovery_batch {
    struct directlink_recovery *recovery;
    struct gamelink_prepared packets[GAMELINK_PACING_BURST];
    struct recovery_batch_slot slots[GAMELINK_PACING_BURST];
    int64_t now_ns;
    uint64_t now_us;
    size_t count, bytes, limit;
};

static void recovery_batch_start(struct directlink_channel *ch, struct recovery_batch *b)
{
    struct gamelink_recovery *p = &ch->recovery->packet;
    b->recovery = ch->recovery;
    b->now_ns = gamelink_now_ns(&ch->link);
    b->now_us = b->now_ns > 0 ? (uint64_t)b->now_ns / 1000u : 0;
    /* Every packet in the syscall has the same send timestamp. The first
     * admitted packet advances departure past it by at least one usec. */
    b->limit = GAMELINK_PACING_BURST - (b->now_us < p->departure_us ? p->burst : 0);
    b->count = 0;
    b->bytes = 0;
}

static bool recovery_batch_fits(const struct directlink_channel *ch,
    const struct recovery_batch *b, size_t wire)
{
    const struct gamelink_recovery *p = &b->recovery->packet;
    return b->count < b->limit && wire <= b->recovery->pmtu.limit &&
        gamelink_recovery_can_send(p, ch->link.send_seq, b->now_us,
                                  (uint16_t)wire, true, false) &&
        b->bytes <= p->cwnd - p->in_flight - wire;
}

static bool recovery_batch_prepare(struct directlink_channel *ch, struct recovery_batch *b,
    const uint8_t *data, size_t len, struct recovery_batch_slot slot)
{
    struct gamelink_prepared *packet = &b->packets[b->count];
    if (!gamelink_prepare_v2(&ch->link, data, len, b->now_ns, packet))
        return false;
    b->slots[b->count++] = slot;
    b->bytes += packet->len;
    return true;
}

static void recovery_batch_metadata(void *ctx, size_t index)
{
    const struct recovery_batch *b = ctx;
    const struct recovery_batch_slot *slot = &b->slots[index];
    struct directlink_recovery *r = b->recovery;
    r->sending_eliciting = true;
    r->sending_probe = false;
    r->sending_pto = false;
    r->sending_interactive = slot->interactive;
    r->sending_id = slot->frame ? slot->frame->id : 0;
}

static void recovery_batch_flush(struct directlink_channel *ch, struct recovery_batch *b)
{
    struct directlink_recovery *r = b->recovery;
    const struct gamelink_ops *net = directlink_channel_allows(ch) ? &ch->net : NULL;
    struct gamelink_batch_result result = gamelink_flush_v2(
        &ch->link, net, b->packets, b->count, recovery_batch_metadata, b);
    for (size_t i = 0; i < b->count; ++i) {
        const struct recovery_batch_slot *slot = &b->slots[i];
        const struct gamelink_prepared *packet = &b->packets[i];
        if (i >= result.count) {
            gamelink_buffer_release(&r->queue.budget, slot->interactive, packet->len);
            if (slot->frame)
                slot->frame->waiting = false;
        } else if (slot->frame) {
            if (slot->fec_source)
                directlink_fec_source_sent(r, slot->frame->deadline_us, packet->data, packet->len);
            directlink_delivery_sent(r, slot->frame, packet->header.seq);
        } else {
            ch->stats.fec_wire_bytes += packet->len;
            if (++r->tx->next == gamelink_fec_total(r->tx->mode))
                directlink_fec_discard(r, &r->tx);
        }
    }
    if (r->tx && !r->tx->next)
        directlink_fec_discard(r, &r->tx);
    if (result.too_large && result.count < b->count) {
        gamelink_pmtu_emsgsize(&r->pmtu, (uint16_t)b->packets[result.count].len, directlink_now_us(ch));
        directlink_sync_pmtu(ch);
    }
}

static void recovery_batch_stage_parity(struct directlink_channel *ch,
    struct recovery_batch *b, const struct channel_fec_group *g, size_t wire)
{
    struct gamelink_buffer_port *budget = &b->recovery->queue.budget;
    for (unsigned i = g->next; i < gamelink_fec_total(g->mode); ++i) {
        if (!recovery_batch_fits(ch, b, wire) ||
            !gamelink_buffer_reserve(budget, false, wire))
            break;
        uint8_t data[GAMELINK_MAX_PAYLOAD];
        size_t len = directlink_write_parity(g, i, data);
        if (!recovery_batch_prepare(ch, b, data, len, (struct recovery_batch_slot){0})) {
            gamelink_buffer_release(budget, false, wire);
            break;
        }
    }
}

static size_t recovery_parity_wire(const struct directlink_channel *ch,
    const struct channel_fec_group *g)
{
    return CHANNEL_FEC_HEADER + g->width + directlink_recovery_overhead(ch);
}

void directlink_send_parity_batch(struct directlink_channel *ch)
{
    struct directlink_recovery *r = ch->recovery;
    const struct channel_fec_group *g = r->tx;
    if (!g || g->next < gamelink_fec_sources(g->mode))
        return;
    size_t wire = recovery_parity_wire(ch, g);
    if (wire > r->pmtu.limit) {
        directlink_fec_discard(r, &r->tx);
        return;
    }
    struct recovery_batch b;
    recovery_batch_start(ch, &b);
    recovery_batch_stage_parity(ch, &b, g, wire);
    recovery_batch_flush(ch, &b);
}

static void recovery_batch_complete_fec(struct directlink_channel *ch,
    struct recovery_batch *b, unsigned staged_sources)
{
    const struct channel_fec_group *g = b->recovery->tx;
    if (!staged_sources || b->count == b->limit ||
        g->next + staged_sources != gamelink_fec_sources(g->mode))
        return;
    /* Parity follows every source it depends on. Only the committed prefix
     * can update the live group, so build parity from a temporary copy. */
    struct channel_fec_group staged = *g;
    for (size_t i = 0; i < b->count; ++i) {
        const struct recovery_batch_slot *slot = &b->slots[i];
        const struct gamelink_prepared *packet = &b->packets[i];
        if (slot->fec_source && !directlink_fec_add_source(&staged,
            slot->frame->deadline_us, packet->data, packet->len))
            return;
    }
    recovery_batch_stage_parity(ch, b, &staged, recovery_parity_wire(ch, &staged));
}

void directlink_send_delivery_batch(struct directlink_channel *ch)
{
    struct directlink_recovery *r = ch->recovery;
    struct recovery_batch b;
    recovery_batch_start(ch, &b);
    size_t overhead = CHANNEL_DATA_HEADER + directlink_recovery_overhead(ch);
    size_t capacity = overhead < r->pmtu.limit ? r->pmtu.limit - overhead : 0;
    unsigned blocked_classes = 0, staged_sources = 0;
    while (b.count < b.limit && ch->link.send_seq < DIRECTLINK_CHANNEL_REKEY_DATAGRAMS) {
        struct gamelink_delivery_frame *f = gamelink_delivery_next(&r->queue,
            b.now_us, capacity, false, r->have_anchor, blocked_classes, &ch->stats.expired);
        if (!f)
            break;
        size_t wire = f->len + overhead;
        bool interactive = f->kind == DIRECTLINK_RELIABLE_CONTROL;
        if (!recovery_batch_fits(ch, &b, wire))
            break;
        if (!gamelink_buffer_reserve(&r->queue.budget, interactive, wire)) {
            blocked_classes |= gamelink_delivery_class(f->kind);
            continue;
        }
        struct channel_fec_group *g = directlink_prepare_source_fec(ch, f, b.now_us, wire, false);
        unsigned index = g ? g->next + staged_sources : 0;
        if (g && index >= gamelink_fec_sources(g->mode))
            g = NULL;
        uint8_t data[GAMELINK_MAX_PAYLOAD];
        directlink_write_delivery(r, f, g, g ? index : 0, data);
        struct recovery_batch_slot slot = {.frame = f, .interactive = interactive, .fec_source = g != NULL};
        if (!recovery_batch_prepare(ch, &b, data, f->len + CHANNEL_DATA_HEADER, slot)) {
            gamelink_buffer_release(&r->queue.budget, interactive, wire);
            break;
        }
        staged_sources += g != NULL;
        /* Exclude staged frames from selection without touching their queue
         * grants. Only committed sends change last_packet or retire a frame. */
        f->waiting = true;
    }
    recovery_batch_complete_fec(ch, &b, staged_sources);
    recovery_batch_flush(ch, &b);
}
