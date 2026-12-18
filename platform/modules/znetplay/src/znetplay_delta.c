/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Bounded snapshot delta encoding over caller-owned buffers. */

#include "znetplay_delta_internal.h"

#include "codec/cursor.h"

#include <string.h>

static const struct znetplay_entity_state *find_entity_sorted(
    const struct znetplay_entity_state *arr, size_t count, uint32_t id)
{
    size_t lo = 0;
    size_t hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (arr[mid].entity_id < id) {
            lo = mid + 1u;
        } else if (arr[mid].entity_id > id) {
            hi = mid;
        } else {
            return &arr[mid];
        }
    }
    return NULL;
}

static size_t record_wire_size(uint8_t mask)
{
    size_t sz = 5u; /* entity_id (4) + record_flags (1) */
    if (mask & ZNETPLAY_FIELD_POS) sz += 12u;
    else if (mask & ZNETPLAY_FIELD_POS_DELTA) sz += 6u;
    if (mask & ZNETPLAY_FIELD_VEL) sz += 12u;
    if (mask & ZNETPLAY_FIELD_ROT) sz += 6u;
    if (mask & ZNETPLAY_FIELD_HP) sz += 2u;
    if (mask & ZNETPLAY_FIELD_TEAM) sz += 1u;
    if (mask & ZNETPLAY_FIELD_FLAGS) sz += 4u;
    return sz;
}

/* ── Codec Cursor Field Read / Write Helpers ─────────────────────────── */

static bool write_i16(struct zcl_codec_writer *w, int16_t v)
{
    return zcl_codec_write_u16le(w, (uint16_t)v);
}

static bool write_header(struct zcl_codec_writer *w, uint8_t pkt_flags,
                         uint32_t baseline_tick, uint32_t target_tick,
                         uint32_t next_index, uint16_t update_count,
                         uint16_t despawn_count)
{
    return zcl_codec_write_bytes(w, k_wire_magic, sizeof(k_wire_magic)) &&
           zcl_codec_write_u8(w, ZNETPLAY_WIRE_VERSION) &&
           zcl_codec_write_u8(w, pkt_flags) &&
           zcl_codec_write_u8(w, 0u) &&
           zcl_codec_write_u32le(w, baseline_tick) &&
           zcl_codec_write_u32le(w, target_tick) &&
           zcl_codec_write_u32le(w, next_index) &&
           zcl_codec_write_u16le(w, update_count) &&
           zcl_codec_write_u16le(w, despawn_count);
}

static bool write_pos_fields(struct zcl_codec_writer *w, uint8_t mask,
                             const struct znetplay_entity_state *base,
                             const struct znetplay_entity_state *cur)
{
    if (mask & ZNETPLAY_FIELD_POS) {
        return zcl_codec_write_i32le(w, cur->pos_mm[0]) &&
               zcl_codec_write_i32le(w, cur->pos_mm[1]) &&
               zcl_codec_write_i32le(w, cur->pos_mm[2]);
    }
    if (mask & ZNETPLAY_FIELD_POS_DELTA) {
        int16_t dx = (int16_t)((int64_t)cur->pos_mm[0] - (int64_t)base->pos_mm[0]);
        int16_t dy = (int16_t)((int64_t)cur->pos_mm[1] - (int64_t)base->pos_mm[1]);
        int16_t dz = (int16_t)((int64_t)cur->pos_mm[2] - (int64_t)base->pos_mm[2]);
        return write_i16(w, dx) && write_i16(w, dy) && write_i16(w, dz);
    }
    return true;
}

static bool write_vel_field(struct zcl_codec_writer *w, const int32_t vel[3])
{
    bool ok = zcl_codec_write_i32le(w, vel[0]);
    ok = ok && zcl_codec_write_i32le(w, vel[1]);
    return ok && zcl_codec_write_i32le(w, vel[2]);
}

static bool write_rot_field(struct zcl_codec_writer *w,
                            const struct znetplay_entity_state *cur)
{
    bool ok = zcl_codec_write_u16le(w, cur->yaw_u16);
    ok = ok && zcl_codec_write_u16le(w, cur->pitch_u16);
    return ok && zcl_codec_write_u16le(w, cur->roll_u16);
}

static bool write_meta_fields(struct zcl_codec_writer *w, uint8_t mask,
                              const struct znetplay_entity_state *cur)
{
    if ((mask & ZNETPLAY_FIELD_HP) && !zcl_codec_write_u16le(w, cur->hp))
        return false;
    if ((mask & ZNETPLAY_FIELD_TEAM) && !zcl_codec_write_u8(w, cur->team))
        return false;
    if ((mask & ZNETPLAY_FIELD_FLAGS) && !zcl_codec_write_u32le(w, cur->flags))
        return false;
    return true;
}

static bool write_entity_record(struct zcl_codec_writer *w, uint8_t mask,
                                const struct znetplay_entity_state *base,
                                const struct znetplay_entity_state *cur)
{
    if (!zcl_codec_write_u32le(w, cur->entity_id)) return false;
    if (!zcl_codec_write_u8(w, mask)) return false;
    if (!write_pos_fields(w, mask, base, cur)) return false;
    if ((mask & ZNETPLAY_FIELD_VEL) && !write_vel_field(w, cur->vel_mms))
        return false;
    if ((mask & ZNETPLAY_FIELD_ROT) && !write_rot_field(w, cur)) return false;
    return write_meta_fields(w, mask, cur);
}

/* ── Snapshot Delta Encoder ──────────────────────────────────────────── */

struct encode_cursor_state {
    size_t idx;
    uint16_t updates;
    uint16_t despawns;
    bool stopped_for_mtu;
};

static enum znetplay_status encode_updates_phase(
    struct zcl_codec_writer *w, const struct znetplay_entity_state *baseline,
    size_t baseline_count, const struct znetplay_entity_state *target,
    size_t target_count, struct encode_cursor_state *st)
{
    while (st->idx < target_count) {
        const struct znetplay_entity_state *cur = &target[st->idx];
        const struct znetplay_entity_state *base =
            find_entity_sorted(baseline, baseline_count, cur->entity_id);
        uint8_t mask = znetplay_entity_diff_mask(base, cur);
        if (mask != 0u) {
            size_t need = record_wire_size(mask);
            if (need > zcl_codec_writer_remaining(w)) {
                if (st->updates == 0u) return ZNETPLAY_ERR_MTU;
                st->stopped_for_mtu = true;
                return ZNETPLAY_OK;
            }
            if (st->updates == UINT16_MAX) {
                st->stopped_for_mtu = true;
                return ZNETPLAY_OK;
            }
            if (!write_entity_record(w, mask, base, cur))
                return ZNETPLAY_ERR_MTU;
            st->updates++;
        }
        st->idx++;
    }
    return ZNETPLAY_OK;
}

static enum znetplay_status encode_despawns_phase(
    struct zcl_codec_writer *w, const struct znetplay_entity_state *baseline,
    size_t baseline_count, const struct znetplay_entity_state *target,
    size_t target_count, struct encode_cursor_state *st)
{
    size_t total = target_count + baseline_count;
    while (st->idx < total) {
        const struct znetplay_entity_state *base =
            &baseline[st->idx - target_count];
        if (!find_entity_sorted(target, target_count, base->entity_id)) {
            if (zcl_codec_writer_remaining(w) < 4u) {
                if (st->updates == 0u && st->despawns == 0u)
                    return ZNETPLAY_ERR_MTU;
                st->stopped_for_mtu = true;
                return ZNETPLAY_OK;
            }
            if (st->despawns == UINT16_MAX) {
                st->stopped_for_mtu = true;
                return ZNETPLAY_OK;
            }
            if (!zcl_codec_write_u32le(w, base->entity_id))
                return ZNETPLAY_ERR_MTU;
            st->despawns++;
        }
        st->idx++;
    }
    return ZNETPLAY_OK;
}

static enum znetplay_status validate_encode_args(
    const struct znetplay_entity_state *baseline, size_t baseline_count,
    const struct znetplay_entity_state *target, size_t target_count,
    size_t start_index, uint8_t *out, size_t out_cap,
    struct znetplay_delta_encode_result *out_res)
{
    if (!out || !out_res) return ZNETPLAY_ERR_ARG;
    if ((baseline_count > 0u && !baseline) || (target_count > 0u && !target))
        return ZNETPLAY_ERR_ARG;
    if (baseline_count > ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT ||
        target_count > ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT)
        return ZNETPLAY_ERR_CAPACITY;
    if (start_index > target_count + baseline_count) return ZNETPLAY_ERR_ARG;
    if (out_cap < ZNETPLAY_HEADER_BYTES) return ZNETPLAY_ERR_MTU;
    if (!entities_strictly_sorted(baseline, baseline_count) ||
        !entities_strictly_sorted(target, target_count))
        return ZNETPLAY_ERR_ORDER;
    return ZNETPLAY_OK;
}

enum znetplay_status znetplay_delta_encode(
    const struct znetplay_entity_state *baseline, size_t baseline_count,
    const struct znetplay_entity_state *target, size_t target_count,
    uint32_t baseline_tick, uint32_t target_tick, size_t start_index,
    uint8_t *out, size_t out_cap,
    struct znetplay_delta_encode_result *out_res)
{
    enum znetplay_status rc =
        validate_encode_args(baseline, baseline_count, target, target_count,
                             start_index, out, out_cap, out_res);
    if (rc != ZNETPLAY_OK) return rc;

    memset(out_res, 0, sizeof(*out_res));
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out, out_cap);
    if (!write_header(&w, 0u, baseline_tick, target_tick, 0u, 0u, 0u))
        return ZNETPLAY_ERR_MTU;

    struct encode_cursor_state st = {
        .idx = start_index, .updates = 0u, .despawns = 0u, .stopped_for_mtu = false
    };
    rc = encode_updates_phase(&w, baseline, baseline_count, target, target_count, &st);
    if (rc != ZNETPLAY_OK) return rc;
    if (!st.stopped_for_mtu) {
        rc = encode_despawns_phase(&w, baseline, baseline_count, target,
                                   target_count, &st);
        if (rc != ZNETPLAY_OK) return rc;
    }

    uint8_t pkt_flags = 0u;
    if (baseline_count == 0u) pkt_flags |= ZNETPLAY_PKT_FULL;
    if (st.stopped_for_mtu) pkt_flags |= ZNETPLAY_PKT_MORE;
    if (start_index > 0u) pkt_flags |= ZNETPLAY_PKT_CONTINUATION;
    uint32_t next_idx = st.stopped_for_mtu ? (uint32_t)st.idx : 0u;

    size_t written = 0u;
    if (!zcl_codec_writer_finish(&w, &written)) return ZNETPLAY_ERR_MTU;

    struct zcl_codec_writer hw;
    zcl_codec_writer_init(&hw, out, ZNETPLAY_HEADER_BYTES);
    if (!write_header(&hw, pkt_flags, baseline_tick, target_tick, next_idx,
                      st.updates, st.despawns))
        return ZNETPLAY_ERR_MTU;

    out_res->bytes_written = written;
    out_res->next_index = next_idx;
    out_res->update_count = st.updates;
    out_res->despawn_count = st.despawns;
    out_res->more = st.stopped_for_mtu;
    return ZNETPLAY_OK;
}
