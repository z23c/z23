/* SPDX-License-Identifier: Apache-2.0 */
/* Purpose: allocation-free quantized replication and interest management. */

#include "zrep_internal.h"

#include <math.h>
#include <string.h>

static bool ring_ok(const struct zrep_ring *ring)
{
    if (!ring || !ring->frames || !ring->states)
        return false;
    if (ring->frame_cap == 0 || ring->states_per_frame == 0)
        return false;
    if (ring->head >= ring->frame_cap || ring->count > ring->frame_cap)
        return false;
    if (ring->count > 0 && !ring->has_tick)
        return false;
    return true;
}

bool zrep_ring_init(struct zrep_ring *ring, struct zrep_snapshot *frames,
                    uint32_t frame_cap, struct zrep_entity_state *states,
                    uint32_t states_per_frame)
{
    uint64_t total = (uint64_t)frame_cap * states_per_frame;
    if (!ring || !frames || !states || frame_cap == 0 || states_per_frame == 0)
        return false;
    if (total > (uint64_t)SIZE_MAX / sizeof *states)
        return false;
    memset(ring, 0, sizeof *ring);
    ring->frames = frames;
    ring->states = states;
    ring->frame_cap = frame_cap;
    ring->states_per_frame = states_per_frame;
    return true;
}

static bool ring_slot(const struct zrep_ring *ring, uint64_t tick, uint32_t *slot)
{
    uint32_t i;
    for (i = 0; i < ring->count; i++) {
        size_t logical = (size_t)ring->head + ring->frame_cap - ring->count + i;
        uint32_t index = (uint32_t)(logical % ring->frame_cap);
        if (ring->frames[index].tick == tick) {
            *slot = index;
            return true;
        }
    }
    return false;
}

static struct zrep_entity_state *ring_entity(const struct zrep_ring *ring,
                                             uint32_t slot, uint32_t id)
{
    uint32_t i;
    size_t base = (size_t)slot * ring->states_per_frame;
    if (ring->frames[slot].count > ring->states_per_frame)
        return NULL;
    for (i = 0; i < ring->frames[slot].count; i++) {
        if (ring->states[base + i].id == id)
            return &ring->states[base + i];
    }
    return NULL;
}

static bool states_valid(const struct zrep_entity_state *states, uint32_t count)
{
    uint32_t i;
    uint32_t j;
    for (i = 0; i < count; i++) {
        if (!zrep_record_state_ok(&states[i]))
            return false;
        for (j = 0; j < i; j++) {
            if (states[i].id == states[j].id)
                return false;
        }
    }
    return true;
}

bool zrep_ring_push(struct zrep_ring *ring, uint64_t tick,
                    const struct zrep_entity_state *states, uint32_t count)
{
    size_t offset;
    if (!ring_ok(ring) || count > ring->states_per_frame)
        return false;
    if (count > 0 && !states)
        return false;
    if (ring->has_tick && tick <= ring->last_tick)
        return false;
    if (!states_valid(states, count))
        return false;
    offset = (size_t)ring->head * ring->states_per_frame;
    if (count > 0)
        memmove(ring->states + offset, states, (size_t)count * sizeof *states);
    ring->frames[ring->head].tick = tick;
    ring->frames[ring->head].count = count;
    ring->head = (ring->head + 1) % ring->frame_cap;
    if (ring->count < ring->frame_cap)
        ring->count++;
    ring->last_tick = tick;
    ring->has_tick = true;
    return true;
}

bool zrep_ring_snapshot(const struct zrep_ring *ring, uint64_t tick,
                        const struct zrep_entity_state **states, size_t *count)
{
    uint32_t slot;
    if (!ring_ok(ring) || !states || !count)
        return false;
    if (!ring_slot(ring, tick, &slot))
        return false;
    if (ring->frames[slot].count > ring->states_per_frame)
        return false;
    *states = ring->states + (size_t)slot * ring->states_per_frame;
    *count = ring->frames[slot].count;
    return true;
}

bool zrep_ring_get(const struct zrep_ring *ring, uint64_t tick, uint32_t id,
                   struct zrep_entity_state *out)
{
    const struct zrep_entity_state *states;
    struct zrep_entity_state *found;
    size_t count;
    uint32_t slot;
    if (!out || !zrep_ring_snapshot(ring, tick, &states, &count))
        return false;
    (void)count;
    slot = 0;
    if (!ring_slot(ring, tick, &slot))
        return false;
    found = ring_entity(ring, slot, id);
    if (!found)
        return false;
    *out = *found;
    return true;
}

static bool vec_equal(struct zrep_vec3 a, struct zrep_vec3 b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static bool quat_equal(struct zrep_quat a, struct zrep_quat b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z && a.w == b.w;
}

static uint32_t dirty_fields(const struct zrep_entity_state *baseline,
                             const struct zrep_entity_state *current)
{
    uint32_t mask = 0;
    if (!baseline)
        return ZREP_FIELD_ALL;
    if (!vec_equal(baseline->transform.position, current->transform.position))
        mask |= ZREP_FIELD_POSITION;
    if (!quat_equal(baseline->transform.rotation, current->transform.rotation))
        mask |= ZREP_FIELD_ROTATION;
    if (!vec_equal(baseline->transform.scale, current->transform.scale))
        mask |= ZREP_FIELD_SCALE;
    if (!vec_equal(baseline->velocity, current->velocity))
        mask |= ZREP_FIELD_VELOCITY;
    if (baseline->flags != current->flags)
        mask |= ZREP_FIELD_FLAGS;
    if (baseline->animation != current->animation)
        mask |= ZREP_FIELD_ANIMATION;
    if (baseline->health != current->health)
        mask |= ZREP_FIELD_HEALTH;
    return mask;
}

static bool put_u64(struct zrep_bitbuf *stream, uint64_t value)
{
    if (!zrep_bitbuf_put(stream, (uint32_t)value, 32))
        return false;
    return zrep_bitbuf_put(stream, (uint32_t)(value >> 32), 32);
}

static bool get_u64(struct zrep_bitbuf *stream, uint64_t *value)
{
    uint32_t low;
    uint32_t high;
    if (!zrep_bitbuf_get(stream, 32, &low))
        return false;
    if (!zrep_bitbuf_get(stream, 32, &high))
        return false;
    *value = (uint64_t)low | ((uint64_t)high << 32);
    return true;
}

static const struct zrep_entity_state *delta_baseline(
    const struct zrep_ring *ring, uint64_t baseline_tick, uint32_t entity_id)
{
    uint32_t slot;
    if (baseline_tick == UINT64_MAX)
        return NULL;
    if (!ring_slot(ring, baseline_tick, &slot))
        return NULL;
    return ring_entity(ring, slot, entity_id);
}

bool zrep_encode_delta(const struct zrep_ring *ring, uint64_t tick,
                       uint64_t baseline_tick, uint32_t entity_id,
                       const struct zrep_codec *codec, uint8_t *out,
                       size_t out_cap, size_t *written, uint32_t *dirty_mask)
{
    const struct zrep_entity_state *baseline;
    struct zrep_entity_state *current;
    struct zrep_bitbuf stream;
    uint32_t current_slot;
    uint32_t mask;
    if (!ring_ok(ring) || !zrep_record_codec_ok(codec) || !out || !written)
        return false;
    if (baseline_tick != UINT64_MAX && baseline_tick > tick)
        return false;
    if (!ring_slot(ring, tick, &current_slot))
        return false;
    current = ring_entity(ring, current_slot, entity_id);
    if (!current)
        return false;
    baseline = delta_baseline(ring, baseline_tick, entity_id);
    mask = dirty_fields(baseline, current);
    if (!zrep_bitbuf_init_write(&stream, out, out_cap))
        return false;
    if (!put_u64(&stream, tick) || !put_u64(&stream, baseline_tick))
        return false;
    if (!zrep_put_record(&stream, current, codec, mask))
        return false;
    *written = zrep_bitbuf_bytes(&stream);
    if (dirty_mask)
        *dirty_mask = mask;
    return true;
}

static bool delta_baseline_in_range(uint64_t tick, uint64_t baseline_tick)
{
    if (baseline_tick == UINT64_MAX)
        return true;
    return baseline_tick <= tick;
}

/* No acknowledged baseline is a full-state replace. A partial mask would leave
 * untouched target fields as if they were the missing baseline. */
static bool delta_no_baseline_mask_ok(uint64_t baseline_tick, uint32_t dirty_mask)
{
    if (baseline_tick != UINT64_MAX)
        return true;
    return dirty_mask == (uint32_t)ZREP_FIELD_ALL;
}

bool zrep_decode_delta(const uint8_t *bytes, size_t size,
                       const struct zrep_codec *codec,
                       struct zrep_entity_state *target,
                       struct zrep_delta_header *header, size_t *consumed)
{
    struct zrep_bitbuf stream;
    struct zrep_delta_header decoded_header;
    struct zrep_entity_state decoded;
    size_t used;
    if (!target || !zrep_record_codec_ok(codec))
        return false;
    if (!zrep_bitbuf_init_read(&stream, bytes, size))
        return false;
    if (!get_u64(&stream, &decoded_header.tick) ||
        !get_u64(&stream, &decoded_header.baseline_tick))
        return false;
    if (!delta_baseline_in_range(decoded_header.tick,
                                 decoded_header.baseline_tick))
        return false;
    decoded = *target;
    if (!zrep_get_record(&stream, &decoded, codec, &decoded_header.dirty_mask))
        return false;
    if (!delta_no_baseline_mask_ok(decoded_header.baseline_tick,
                                   decoded_header.dirty_mask))
        return false;
    decoded_header.entity_id = decoded.id;
    if (decoded.id != target->id || !zrep_record_state_ok(&decoded))
        return false;
    if (!zrep_record_padding_ok(&stream))
        return false;
    used = zrep_bitbuf_bytes(&stream);
    *target = decoded;
    if (header)
        *header = decoded_header;
    if (consumed)
        *consumed = used;
    return true;
}
