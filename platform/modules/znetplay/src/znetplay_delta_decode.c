/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Bounded snapshot delta decoding over caller-owned buffers. */

#include "znetplay_delta_internal.h"

#include "codec/cursor.h"

#include <limits.h>
#include <string.h>

static bool read_i16(struct zcl_codec_reader *r, int16_t *out)
{
    uint16_t raw = 0u;
    if (!zcl_codec_read_u16le(r, &raw)) return false;
    *out = (int16_t)raw;
    return true;
}

static bool read_header_raw(struct zcl_codec_reader *r, uint8_t magic[3],
                            uint8_t *reserved,
                            struct znetplay_delta_header *hdr)
{
    if (!zcl_codec_read_bytes(r, magic, 3u)) return false;
    if (!zcl_codec_read_u8(r, &hdr->version)) return false;
    if (!zcl_codec_read_u8(r, &hdr->pkt_flags)) return false;
    if (!zcl_codec_read_u8(r, reserved)) return false;
    if (!zcl_codec_read_u32le(r, &hdr->baseline_tick)) return false;
    if (!zcl_codec_read_u32le(r, &hdr->target_tick)) return false;
    if (!zcl_codec_read_u32le(r, &hdr->next_index)) return false;
    if (!zcl_codec_read_u16le(r, &hdr->update_count)) return false;
    return zcl_codec_read_u16le(r, &hdr->despawn_count);
}

static enum znetplay_status parse_header(struct zcl_codec_reader *r,
                                         struct znetplay_delta_header *hdr)
{
    uint8_t magic[3] = {0};
    uint8_t reserved = 0u;
    if (!read_header_raw(r, magic, &reserved, hdr)) return ZNETPLAY_ERR_WIRE;
    if (memcmp(magic, k_wire_magic, sizeof(k_wire_magic)) != 0)
        return ZNETPLAY_ERR_WIRE;
    if (hdr->version != ZNETPLAY_WIRE_VERSION || reserved != 0u)
        return ZNETPLAY_ERR_WIRE;
    if ((hdr->pkt_flags & (uint8_t)(~ZNETPLAY_PKT_VALID_MASK)) != 0u)
        return ZNETPLAY_ERR_WIRE;

    hdr->more = (hdr->pkt_flags & ZNETPLAY_PKT_MORE) != 0u;
    if (!hdr->more && hdr->next_index != 0u) return ZNETPLAY_ERR_WIRE;
    return ZNETPLAY_OK;
}

static enum znetplay_status read_pos_delta_checked(struct zcl_codec_reader *r,
                                                   int32_t pos_mm[3])
{
    for (size_t k = 0; k < 3u; ++k) {
        int16_t d = 0;
        if (!read_i16(r, &d)) return ZNETPLAY_ERR_WIRE;
        int64_t next = (int64_t)pos_mm[k] + (int64_t)d;
        if (next < INT32_MIN || next > INT32_MAX) return ZNETPLAY_ERR_WIRE;
        pos_mm[k] = (int32_t)next;
    }
    return ZNETPLAY_OK;
}

static enum znetplay_status read_i32_vector(struct zcl_codec_reader *r,
                                         int32_t pos_mm[3])
{
    for (size_t k = 0; k < 3u; ++k) {
        if (!zcl_codec_read_i32le(r, &pos_mm[k])) return ZNETPLAY_ERR_WIRE;
    }
    return ZNETPLAY_OK;
}

static enum znetplay_status read_rot_field(struct zcl_codec_reader *r,
                                           struct znetplay_entity_state *ent)
{
    if (!zcl_codec_read_u16le(r, &ent->yaw_u16)) return ZNETPLAY_ERR_WIRE;
    if (!zcl_codec_read_u16le(r, &ent->pitch_u16)) return ZNETPLAY_ERR_WIRE;
    if (!zcl_codec_read_u16le(r, &ent->roll_u16)) return ZNETPLAY_ERR_WIRE;
    return ZNETPLAY_OK;
}

static enum znetplay_status read_meta_fields(struct zcl_codec_reader *r,
                                             uint8_t mask,
                                             struct znetplay_entity_state *ent)
{
    if ((mask & ZNETPLAY_FIELD_HP) && !zcl_codec_read_u16le(r, &ent->hp))
        return ZNETPLAY_ERR_WIRE;
    if ((mask & ZNETPLAY_FIELD_TEAM) && !zcl_codec_read_u8(r, &ent->team))
        return ZNETPLAY_ERR_WIRE;
    if ((mask & ZNETPLAY_FIELD_FLAGS) && !zcl_codec_read_u32le(r, &ent->flags))
        return ZNETPLAY_ERR_WIRE;
    ent->pad = 0u;
    return ZNETPLAY_OK;
}

static enum znetplay_status apply_record_fields(
    struct zcl_codec_reader *r, uint8_t mask,
    struct znetplay_entity_state *ent)
{
    enum znetplay_status rc = ZNETPLAY_OK;
    if (mask & ZNETPLAY_FIELD_POS) rc = read_i32_vector(r, ent->pos_mm);
    else if (mask & ZNETPLAY_FIELD_POS_DELTA)
        rc = read_pos_delta_checked(r, ent->pos_mm);
    if (rc != ZNETPLAY_OK) return rc;

    if (mask & ZNETPLAY_FIELD_VEL) {
        rc = read_i32_vector(r, ent->vel_mms);
        if (rc != ZNETPLAY_OK) return rc;
    }
    if (mask & ZNETPLAY_FIELD_ROT) {
        rc = read_rot_field(r, ent);
        if (rc != ZNETPLAY_OK) return rc;
    }
    return read_meta_fields(r, mask, ent);
}

static enum znetplay_status validate_record_mask(uint8_t mask, bool is_spawn)
{
    if ((mask & ZNETPLAY_FIELD_POS) && (mask & ZNETPLAY_FIELD_POS_DELTA))
        return ZNETPLAY_ERR_WIRE;
    if (is_spawn && (mask & ZNETPLAY_FIELD_POS_DELTA))
        return ZNETPLAY_ERR_WIRE;
    if (!is_spawn && (mask & 0x7Fu) == 0u)
        return ZNETPLAY_ERR_WIRE;
    return ZNETPLAY_OK;
}

/* A 1200-byte datagram has room for (1200 - 22) / 5 = 235 updates
 * (4-byte ID plus a mask, with a spawn allowed to have no fields), or
 * (1200 - 22) / 4 = 294 records if all are despawns. The codec also accepts
 * larger caller buffers, so track membership by bounded snapshot slot. */
struct decode_merge_ctx {
    const struct znetplay_entity_state *baseline;
    size_t baseline_count;
    size_t base_i;
    struct znetplay_entity_state *out;
    size_t out_cap;
    size_t out_n;
    uint64_t updated_slots[(ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT + 63u) / 64u];
    size_t updated_words;
    bool track_updates;
};

static void mark_updated_slot(struct decode_merge_ctx *ctx)
{
    size_t slot = ctx->out_n - 1u;
    size_t word = slot / 64u;
    uint64_t bit = UINT64_C(1) << (slot % 64u);
    /* Updates arrive in slot order. Initialize only words we reach. */
    while (ctx->updated_words < word)
        ctx->updated_slots[ctx->updated_words++] = 0u;
    if (ctx->updated_words == word)
        ctx->updated_slots[ctx->updated_words++] = bit;
    else
        ctx->updated_slots[word] |= bit;
}

static enum znetplay_status emit_entity(struct decode_merge_ctx *ctx,
                                        const struct znetplay_entity_state *e)
{
    if (ctx->out_n >= ctx->out_cap ||
        ctx->out_n >= ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT)
        return ZNETPLAY_ERR_CAPACITY;
    ctx->out[ctx->out_n] = *e;
    ctx->out[ctx->out_n].pad = 0u;
    ctx->out_n++;
    return ZNETPLAY_OK;
}

static enum znetplay_status copy_baseline_before(struct decode_merge_ctx *ctx,
                                                 uint32_t id)
{
    while (ctx->base_i < ctx->baseline_count &&
           ctx->baseline[ctx->base_i].entity_id < id) {
        enum znetplay_status rc = emit_entity(ctx, &ctx->baseline[ctx->base_i++]);
        if (rc != ZNETPLAY_OK) return rc;
    }
    return ZNETPLAY_OK;
}

static enum znetplay_status decode_one_update(struct zcl_codec_reader *r,
                                              uint32_t id, uint8_t mask,
                                              struct decode_merge_ctx *ctx)
{
    bool is_spawn = (mask & ZNETPLAY_REC_SPAWN) != 0u;
    enum znetplay_status rc = validate_record_mask(mask, is_spawn);
    if (rc != ZNETPLAY_OK) return rc;

    rc = copy_baseline_before(ctx, id);
    if (rc != ZNETPLAY_OK) return rc;

    bool exists = (ctx->base_i < ctx->baseline_count &&
                   ctx->baseline[ctx->base_i].entity_id == id);
    if (is_spawn && exists) return ZNETPLAY_ERR_ORDER;
    if (!is_spawn && !exists) return ZNETPLAY_ERR_WIRE;

    struct znetplay_entity_state ent;
    if (exists) {
        ent = ctx->baseline[ctx->base_i++];
    } else {
        memset(&ent, 0, sizeof(ent));
        ent.entity_id = id;
    }
    rc = apply_record_fields(r, mask, &ent);
    if (rc != ZNETPLAY_OK) return rc;
    rc = emit_entity(ctx, &ent);
    if (rc != ZNETPLAY_OK) return rc;
    if (ctx->track_updates) mark_updated_slot(ctx);
    return ZNETPLAY_OK;
}

static enum znetplay_status decode_updates(struct zcl_codec_reader *r,
                                           uint16_t update_count,
                                           struct decode_merge_ctx *ctx)
{
    uint32_t prev_id = 0u;
    for (uint16_t u = 0u; u < update_count; ++u) {
        uint32_t id = 0u;
        uint8_t mask = 0u;
        if (!zcl_codec_read_u32le(r, &id) || !zcl_codec_read_u8(r, &mask))
            return ZNETPLAY_ERR_WIRE;
        if (u > 0u && id <= prev_id) return ZNETPLAY_ERR_ORDER;
        prev_id = id;

        enum znetplay_status rc = decode_one_update(r, id, mask, ctx);
        if (rc != ZNETPLAY_OK) return rc;
    }
    while (ctx->base_i < ctx->baseline_count) {
        enum znetplay_status rc = emit_entity(ctx, &ctx->baseline[ctx->base_i++]);
        if (rc != ZNETPLAY_OK) return rc;
    }
    return ZNETPLAY_OK;
}

static bool slot_was_updated(const struct decode_merge_ctx *ctx, size_t slot)
{
    size_t word = slot / 64u;
    return word < ctx->updated_words &&
           (ctx->updated_slots[word] & (UINT64_C(1) << (slot % 64u))) != 0u;
}

static enum znetplay_status remove_despawn(struct decode_merge_ctx *ctx,
                                          uint32_t id, size_t *read_pos,
                                          size_t *write_pos)
{
    struct znetplay_entity_state *out = ctx->out;
    size_t match = *read_pos;
    while (match < ctx->out_n && out[match].entity_id < id) match++;
    bool exists = match < ctx->out_n && out[match].entity_id == id;
    /* Compaction only writes below the unread slots, keeping their bit
     * positions valid. Reject an overlap before copying this range. */
    if (exists && slot_was_updated(ctx, match)) return ZNETPLAY_ERR_ORDER;
    size_t copied = match - *read_pos;
    if (*write_pos != *read_pos && copied > 0u)
        memmove(&out[*write_pos], &out[*read_pos], copied * sizeof(*out));
    *write_pos += copied;
    if (!exists) return ZNETPLAY_ERR_WIRE;
    *read_pos = match + 1u;
    return ZNETPLAY_OK;
}

static enum znetplay_status decode_despawns(struct zcl_codec_reader *r,
                                            uint16_t despawn_count,
                                            struct decode_merge_ctx *ctx)
{
    if (despawn_count == 0u) return ZNETPLAY_OK;
    uint32_t prev_id = 0u;
    size_t read_pos = 0u;
    size_t write_pos = 0u;

    for (uint16_t d = 0u; d < despawn_count; ++d) {
        uint32_t id = 0u;
        if (!zcl_codec_read_u32le(r, &id)) return ZNETPLAY_ERR_WIRE;
        if (d > 0u && id <= prev_id) return ZNETPLAY_ERR_ORDER;
        prev_id = id;
        enum znetplay_status rc = remove_despawn(ctx, id, &read_pos, &write_pos);
        if (rc != ZNETPLAY_OK) return rc;
    }
    while (read_pos < ctx->out_n) {
        if (write_pos != read_pos) ctx->out[write_pos] = ctx->out[read_pos];
        write_pos++;
        read_pos++;
    }
    ctx->out_n = write_pos;
    return ZNETPLAY_OK;
}

static enum znetplay_status validate_decode_args(
    const struct znetplay_entity_state *baseline, size_t baseline_count,
    const uint8_t *packet, size_t packet_len,
    struct znetplay_entity_state *out_entities, size_t out_cap,
    size_t *out_count)
{
    if (!packet || !out_count) return ZNETPLAY_ERR_ARG;
    if ((baseline_count > 0u && !baseline) || (out_cap > 0u && !out_entities))
        return ZNETPLAY_ERR_ARG;
    if (baseline && out_entities && baseline == out_entities)
        return ZNETPLAY_ERR_ARG;
    if (baseline_count > ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT)
        return ZNETPLAY_ERR_CAPACITY;
    if (packet_len < ZNETPLAY_HEADER_BYTES) return ZNETPLAY_ERR_WIRE;
    if (!entities_strictly_sorted(baseline, baseline_count))
        return ZNETPLAY_ERR_ORDER;
    return ZNETPLAY_OK;
}

enum znetplay_status znetplay_delta_decode(
    const struct znetplay_entity_state *baseline, size_t baseline_count,
    const uint8_t *packet, size_t packet_len,
    struct znetplay_entity_state *out_entities, size_t out_cap,
    size_t *out_count, struct znetplay_delta_header *out_hdr)
{
    enum znetplay_status rc =
        validate_decode_args(baseline, baseline_count, packet, packet_len,
                             out_entities, out_cap, out_count);
    if (rc != ZNETPLAY_OK) return rc;

    struct zcl_codec_reader r;
    zcl_codec_reader_init(&r, packet, packet_len);
    struct znetplay_delta_header hdr;
    memset(&hdr, 0, sizeof(hdr));
    rc = parse_header(&r, &hdr);
    if (rc != ZNETPLAY_OK) return rc;

    if (hdr.update_count > ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT ||
        hdr.despawn_count > ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT)
        return ZNETPLAY_ERR_WIRE;

    struct decode_merge_ctx ctx;
    ctx.baseline = baseline;
    ctx.baseline_count = baseline_count;
    ctx.base_i = 0u;
    ctx.out = out_entities;
    ctx.out_cap = out_cap;
    ctx.out_n = 0u;
    ctx.updated_words = 0u;
    ctx.track_updates = hdr.despawn_count > 0u;

    rc = decode_updates(&r, hdr.update_count, &ctx);
    if (rc != ZNETPLAY_OK) return rc;
    rc = decode_despawns(&r, hdr.despawn_count, &ctx);
    if (rc != ZNETPLAY_OK) return rc;
    if (!zcl_codec_reader_finish(&r)) return ZNETPLAY_ERR_WIRE;

    *out_count = ctx.out_n;
    if (out_hdr) *out_hdr = hdr;
    return ZNETPLAY_OK;
}
