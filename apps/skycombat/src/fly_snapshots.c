/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/fly_snapshots.h"

#include "codec/cursor.h"

#include <math.h>
#include <string.h>

enum {
    FLY_SNAPSHOT_VERSION = 1,
    FLY_SNAPSHOT_DELTA = 1,
    FLY_SNAPSHOT_FULL = 2,
};

static_assert(FLY_SNAPSHOT_MERGE_ENTITIES <= ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT);
static_assert(FLY_SNAPSHOT_MAX_FRAGMENTS <= UINT16_MAX);

static enum znetplay_status fly_snapshot_mm(float value, int32_t *out)
{
    if (!isfinite(value)) return ZNETPLAY_ERR_NONFINITE;
    double rounded = round((double)value * 1000.0);
    if (rounded < INT32_MIN || rounded > INT32_MAX) return ZNETPLAY_ERR_CAPACITY;
    *out = (int32_t)rounded;
    return ZNETPLAY_OK;
}

static enum znetplay_status fly_snapshot_quantize(const struct fly_snapshot_pose *pose,
    struct znetplay_entity_state *out)
{
    *out = (struct znetplay_entity_state){
        .entity_id = pose->entity_id, .flags = pose->flags, .hp = pose->hp, .team = pose->team,
    };
    for (size_t axis = 0; axis < 3; ++axis) {
        enum znetplay_status rc = fly_snapshot_mm(pose->position[axis], &out->pos_mm[axis]);
        if (rc != ZNETPLAY_OK) return rc;
        rc = fly_snapshot_mm(pose->velocity[axis], &out->vel_mms[axis]);
        if (rc != ZNETPLAY_OK) return rc;
    }
    enum znetplay_status rc = znetplay_quantize_angle_u16(pose->yaw, &out->yaw_u16);
    if (rc != ZNETPLAY_OK) return rc;
    rc = znetplay_quantize_angle_u16(pose->pitch, &out->pitch_u16);
    if (rc != ZNETPLAY_OK) return rc;
    return znetplay_quantize_angle_u16(pose->roll, &out->roll_u16);
}

enum znetplay_status fly_snapshot_build(struct fly_snapshot *out, uint32_t tick,
    const struct fly_snapshot_pose *poses, size_t count)
{
    if (!out || (count && !poses) || tick == UINT32_MAX) return ZNETPLAY_ERR_ARG;
    if (count > FLY_SNAPSHOT_MAX_ENTITIES) return ZNETPLAY_ERR_CAPACITY;

    struct fly_snapshot built = {.count = count, .tick = tick};
    for (size_t i = 0; i < count; ++i) {
        struct znetplay_entity_state entity;
        enum znetplay_status rc = fly_snapshot_quantize(&poses[i], &entity);
        if (rc != ZNETPLAY_OK) return rc;
        size_t pos = i;
        while (pos && built.entities[pos - 1].entity_id > entity.entity_id) {
            built.entities[pos] = built.entities[pos - 1];
            --pos;
        }
        if (!entity.entity_id || (pos && built.entities[pos - 1].entity_id == entity.entity_id))
            return ZNETPLAY_ERR_ORDER;
        built.entities[pos] = entity;
    }
    *out = built;
    return ZNETPLAY_OK;
}

static bool fly_snapshot_sorted(const struct fly_snapshot *snapshot)
{
    uint32_t previous = 0;
    for (size_t i = 0; i < snapshot->count; ++i) {
        uint32_t id = snapshot->entities[i].entity_id;
        if (id <= previous) return false;
        previous = id;
    }
    return true;
}

static bool fly_snapshot_delta_ready(const struct fly_snapshot_tx *tx, uint32_t tick)
{
    return tx->has_baseline && !tx->sending && !tx->awaiting_ack && tick > tx->baseline.tick;
}

enum znetplay_status fly_snapshot_begin(struct fly_snapshot_tx *tx,
    const struct fly_snapshot *target, bool full)
{
    if (!tx || !tx->epoch || !target || target->tick == UINT32_MAX)
        return ZNETPLAY_ERR_ARG;
    if (target->count > FLY_SNAPSHOT_MAX_ENTITIES || tx->transfer_id == UINT32_MAX)
        return ZNETPLAY_ERR_CAPACITY;
    if (!fly_snapshot_sorted(target)) return ZNETPLAY_ERR_ORDER;
    if (!full && !fly_snapshot_delta_ready(tx, target->tick))
        return ZNETPLAY_ERR_ORDER;
    /* An unacknowledged target may already be visible on the receiver. */
    if (tx->transfer_id && target->tick < tx->target.tick) return ZNETPLAY_ERR_ORDER;

    tx->target = *target;
    ++tx->transfer_id;
    tx->next_index = 0;
    tx->ordinal = 0;
    tx->full = full;
    tx->sending = true;
    tx->awaiting_ack = false;
    return ZNETPLAY_OK;
}

/* Revision, kind, epoch (LE32), transfer ID (LE32), ordinal (LE16). The
 * following znetplay header carries baseline and target ticks and MORE. */
static bool fly_snapshot_write_envelope(const struct fly_snapshot_tx *tx, uint8_t *packet)
{
    struct zcl_codec_writer writer;
    zcl_codec_writer_init(&writer, packet, FLY_SNAPSHOT_ENVELOPE_BYTES);
    return zcl_codec_write_u8(&writer, FLY_SNAPSHOT_VERSION) &&
           zcl_codec_write_u8(&writer, tx->full ? FLY_SNAPSHOT_FULL : FLY_SNAPSHOT_DELTA) &&
           zcl_codec_write_u32le(&writer, tx->epoch) &&
           zcl_codec_write_u32le(&writer, tx->transfer_id) &&
           zcl_codec_write_u16le(&writer, tx->ordinal);
}

enum znetplay_status fly_snapshot_send(struct fly_snapshot_tx *tx,
    size_t usable_payload, bool (*send)(void *, const uint8_t *, size_t), void *user)
{
    if (!tx || !send) return ZNETPLAY_ERR_ARG;
    if (!tx->sending) return ZNETPLAY_ERR_NOT_FOUND;
    if (usable_payload < FLY_SNAPSHOT_ENVELOPE_BYTES + ZNETPLAY_HEADER_BYTES)
        return ZNETPLAY_ERR_MTU;

    uint8_t packet[FLY_SNAPSHOT_PACKET_BYTES];
    size_t cap = usable_payload < sizeof(packet) ? usable_payload : sizeof(packet);
    if (!fly_snapshot_write_envelope(tx, packet)) return ZNETPLAY_ERR_MTU;

    const struct fly_snapshot *base = &tx->baseline;
    struct znetplay_delta_encode_result encoded;
    enum znetplay_status rc = znetplay_delta_encode(
        base->entities, tx->full ? 0 : base->count, tx->target.entities, tx->target.count,
        tx->full ? 0 : base->tick, tx->target.tick, tx->next_index,
        packet + FLY_SNAPSHOT_ENVELOPE_BYTES, cap - FLY_SNAPSHOT_ENVELOPE_BYTES, &encoded);
    if (rc != ZNETPLAY_OK) return rc;
    if (!send(user, packet, FLY_SNAPSHOT_ENVELOPE_BYTES + encoded.bytes_written))
        return ZNETPLAY_ERR_NOT_FOUND;

    tx->next_index = encoded.next_index;
    ++tx->ordinal;
    tx->sending = encoded.more;
    tx->awaiting_ack = !encoded.more;
    return ZNETPLAY_OK;
}

bool fly_snapshot_acknowledge(struct fly_snapshot_tx *tx, struct fly_snapshot_ack ack)
{
    if (!tx || !tx->awaiting_ack || ack.epoch != tx->epoch ||
        ack.transfer_id != tx->transfer_id)
        return false;
    tx->baseline = tx->target;
    tx->has_baseline = true;
    tx->awaiting_ack = false;
    return true;
}

struct fly_snapshot_envelope {
    uint32_t transfer_id;
    uint16_t ordinal;
    bool full;
};

static bool fly_snapshot_read_envelope(const uint8_t *packet, uint32_t expected_epoch,
    struct fly_snapshot_envelope *env)
{
    struct zcl_codec_reader reader;
    uint8_t version, kind;
    uint32_t epoch;
    zcl_codec_reader_init(&reader, packet, FLY_SNAPSHOT_ENVELOPE_BYTES);
    if (!zcl_codec_read_u8(&reader, &version) || version != FLY_SNAPSHOT_VERSION ||
        !zcl_codec_read_u8(&reader, &kind) ||
        (kind != FLY_SNAPSHOT_DELTA && kind != FLY_SNAPSHOT_FULL) ||
        !zcl_codec_read_u32le(&reader, &epoch) || epoch != expected_epoch ||
        !zcl_codec_read_u32le(&reader, &env->transfer_id) || !env->transfer_id ||
        !zcl_codec_read_u16le(&reader, &env->ordinal))
        return false;
    env->full = kind == FLY_SNAPSHOT_FULL;
    return true;
}

enum fly_snapshot_receive fly_snapshot_require_baseline(struct fly_snapshot_rx *rx)
{
    if (rx) {
        rx->collecting = false;
        rx->needs_baseline = true;
    }
    return FLY_SNAPSHOT_NEED_BASELINE;
}

static bool fly_snapshot_header_matches(const struct fly_snapshot_rx *rx,
    const struct znetplay_delta_header *hdr)
{
    bool continuation = (hdr->pkt_flags & ZNETPLAY_PKT_CONTINUATION) != 0;
    bool empty_baseline = (hdr->pkt_flags & ZNETPLAY_PKT_FULL) != 0;
    if (continuation != (rx->ordinal != 0) ||
        empty_baseline != (rx->full || rx->visible.count == 0) ||
        hdr->baseline_tick != (rx->full ? 0 : rx->visible.tick) ||
        hdr->target_tick == UINT32_MAX)
        return false;
    if (continuation && hdr->target_tick != rx->target_tick) return false;
    if (hdr->target_tick < rx->visible.tick ||
        (!rx->full && hdr->target_tick == rx->visible.tick))
        return false;
    return true;
}

static bool fly_snapshot_progresses(const struct fly_snapshot_rx *rx,
    const struct znetplay_delta_header *hdr)
{
    /* Every nonterminal fragment and continuation must consume a record. */
    if ((hdr->more || rx->ordinal) && !hdr->update_count && !hdr->despawn_count)
        return false;
    return !hdr->more || (hdr->next_index > rx->next_index &&
        hdr->next_index < FLY_SNAPSHOT_MERGE_ENTITIES &&
        rx->ordinal + 1u < FLY_SNAPSHOT_MAX_FRAGMENTS);
}

static enum fly_snapshot_receive fly_snapshot_merge(struct fly_snapshot_rx *rx,
    const uint8_t *packet, size_t len)
{
    bool first = rx->ordinal == 0;
    size_t slot = rx->ordinal % 2u;
    const struct znetplay_entity_state *base = first ? rx->visible.entities : rx->scratch[1u - slot];
    size_t base_count = rx->scratch_count;
    if (first) base_count = rx->full ? 0 : rx->visible.count;

    size_t count;
    struct znetplay_delta_header hdr;
    enum znetplay_status rc = znetplay_delta_decode(base, base_count, packet, len,
        rx->scratch[slot], FLY_SNAPSHOT_MERGE_ENTITIES, &count, &hdr);
    if (rc != ZNETPLAY_OK || !fly_snapshot_header_matches(rx, &hdr) ||
        !fly_snapshot_progresses(rx, &hdr))
        return fly_snapshot_require_baseline(rx);

    rx->target_tick = hdr.target_tick;
    rx->next_index = hdr.next_index;
    rx->scratch_count = count;
    ++rx->ordinal;
    if (hdr.more) return FLY_SNAPSHOT_PENDING;
    if (count > FLY_SNAPSHOT_MAX_ENTITIES || (count && !rx->scratch[slot][0].entity_id))
        return fly_snapshot_require_baseline(rx);

    memcpy(rx->visible.entities, rx->scratch[slot], count * sizeof(rx->visible.entities[0]));
    rx->visible.count = count;
    rx->visible.tick = hdr.target_tick;
    rx->published_id = rx->transfer_id;
    rx->collecting = false;
    rx->needs_baseline = false;
    return FLY_SNAPSHOT_PUBLISHED;
}

static bool fly_snapshot_start_receive(struct fly_snapshot_rx *rx,
    const struct fly_snapshot_envelope *env)
{
    rx->transfer_id = env->transfer_id;
    rx->ordinal = 0;
    rx->next_index = 0;
    rx->full = env->full;
    if (env->ordinal || (!env->full &&
        (rx->collecting || rx->needs_baseline || !rx->published_id)))
        return false;
    rx->collecting = true;
    return true;
}

enum fly_snapshot_receive fly_snapshot_receive(struct fly_snapshot_rx *rx,
    const uint8_t *packet, size_t len)
{
    struct fly_snapshot_envelope env;
    if (!rx || !rx->epoch || !packet || len < FLY_SNAPSHOT_ENVELOPE_BYTES ||
        !fly_snapshot_read_envelope(packet, rx->epoch, &env))
        return FLY_SNAPSHOT_IGNORED;
    if (env.transfer_id < rx->transfer_id) return FLY_SNAPSHOT_IGNORED;
    if (env.transfer_id > rx->transfer_id && !fly_snapshot_start_receive(rx, &env))
        return fly_snapshot_require_baseline(rx);
    if (!rx->collecting || env.ordinal < rx->ordinal) return FLY_SNAPSHOT_IGNORED;
    if (env.ordinal != rx->ordinal || env.full != rx->full || len > FLY_SNAPSHOT_PACKET_BYTES)
        return fly_snapshot_require_baseline(rx);

    return fly_snapshot_merge(rx, packet + FLY_SNAPSHOT_ENVELOPE_BYTES,
        len - FLY_SNAPSHOT_ENVELOPE_BYTES);
}

const struct fly_snapshot *fly_snapshot_visible(const struct fly_snapshot_rx *rx,
    struct fly_snapshot_ack *ack)
{
    if (!rx || !rx->published_id) return NULL;
    if (ack) *ack = (struct fly_snapshot_ack){rx->epoch, rx->published_id};
    return &rx->visible;
}
