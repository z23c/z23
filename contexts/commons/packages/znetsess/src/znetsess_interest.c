/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znetsess_internal.h"

#include <math.h>
#include <string.h>

enum {
    FIELD_POSITION_X = 1u << 0, FIELD_POSITION_Y = 1u << 1,
    FIELD_POSITION_Z = 1u << 2, FIELD_VELOCITY_X = 1u << 3,
    FIELD_VELOCITY_Y = 1u << 4, FIELD_VELOCITY_Z = 1u << 5,
    FIELD_FLAGS = 1u << 6, FIELD_ALL = (1u << 7) - 1u
};

static_assert(ZNETSESS_MAX_ENTITIES <= UINT16_MAX);
static_assert(ZNETSESS_MAX_PACKET_BYTES - ZNETSESS_PACKET_HEADER_BYTES <= UINT16_MAX);

struct candidates {
    uint16_t indices[ZNETSESS_MAX_ENTITIES];
    double distances[ZNETSESS_MAX_ENTITIES];
};

static uint32_t changed_mask(const struct znetsess_entity *current,
                             const struct znetsess_entity *baseline)
{
    uint32_t mask = 0;
    if (!baseline)
        return FIELD_ALL;
#define CHANGED(field, bit) if (current->field != baseline->field) mask |= bit
    CHANGED(position.x, FIELD_POSITION_X);
    CHANGED(position.y, FIELD_POSITION_Y);
    CHANGED(position.z, FIELD_POSITION_Z);
    CHANGED(velocity.x, FIELD_VELOCITY_X);
    CHANGED(velocity.y, FIELD_VELOCITY_Y);
    CHANGED(velocity.z, FIELD_VELOCITY_Z);
    CHANGED(flags, FIELD_FLAGS);
#undef CHANGED
    return mask;
}

static size_t delta_size(uint32_t mask)
{
    size_t size = 20;
    for (unsigned i = 0; i < 7; ++i) {
        if (mask & (1u << i))
            size += 4;
    }
    return size;
}

static void encode_fields(uint8_t *out, const struct znetsess_entity *state,
                          uint32_t mask)
{
    size_t offset = 20;
#define ENCODE(field, bit, write) \
    do { if (mask & bit) { write(out + offset, state->field); offset += 4; } } while (0)
    ENCODE(position.x, FIELD_POSITION_X, zns_put_float);
    ENCODE(position.y, FIELD_POSITION_Y, zns_put_float);
    ENCODE(position.z, FIELD_POSITION_Z, zns_put_float);
    ENCODE(velocity.x, FIELD_VELOCITY_X, zns_put_float);
    ENCODE(velocity.y, FIELD_VELOCITY_Y, zns_put_float);
    ENCODE(velocity.z, FIELD_VELOCITY_Z, zns_put_float);
    ENCODE(flags, FIELD_FLAGS, zns_put32);
#undef ENCODE
}

static void encode_record(uint8_t *out, const struct znetsess_entity *state,
                          uint32_t mask)
{
    zns_put64(out, state->id);
    zns_put64(out + 8, state->region_id);
    zns_put32(out + 16, mask);
    encode_fields(out, state, mask);
}

bool znetsess_delta_encode(const struct znetsess_entity *current,
                           const struct znetsess_entity *baseline,
                           uint8_t *out, size_t out_capacity,
                           size_t *written)
{
    uint8_t record[ZNETSESS_DELTA_MAX_BYTES];
    uint32_t mask;
    size_t size;
    if (!zns_entity_ok(current) || !out || !written ||
        (baseline && (!zns_entity_ok(baseline) || baseline->id != current->id ||
                      baseline->region_id != current->region_id)))
        return false;
    mask = changed_mask(current, baseline);
    size = delta_size(mask);
    if (out_capacity < size)
        return false;
    encode_record(record, current, mask);
    memcpy(out, record, size);
    *written = size;
    return true;
}

static void decode_fields(const uint8_t *bytes, struct znetsess_entity *state,
                          uint32_t mask)
{
    size_t offset = 20;
#define DECODE(field, bit, read) \
    do { if (mask & bit) { state->field = read(bytes + offset); offset += 4; } } while (0)
    DECODE(position.x, FIELD_POSITION_X, zns_get_float);
    DECODE(position.y, FIELD_POSITION_Y, zns_get_float);
    DECODE(position.z, FIELD_POSITION_Z, zns_get_float);
    DECODE(velocity.x, FIELD_VELOCITY_X, zns_get_float);
    DECODE(velocity.y, FIELD_VELOCITY_Y, zns_get_float);
    DECODE(velocity.z, FIELD_VELOCITY_Z, zns_get_float);
    DECODE(flags, FIELD_FLAGS, zns_get32);
#undef DECODE
}

bool znetsess_delta_decode(const uint8_t *bytes, size_t size,
                           const struct znetsess_entity *baseline,
                           struct znetsess_entity *entity,
                           size_t *consumed)
{
    struct znetsess_entity decoded;
    uint64_t id, region_id;
    uint32_t mask;
    size_t needed;
    if (!bytes || !entity || !consumed || size < 20)
        return false;
    id = zns_get64(bytes);
    region_id = zns_get64(bytes + 8);
    mask = zns_get32(bytes + 16);
    if (mask & ~(uint32_t)FIELD_ALL)
        return false;
    needed = delta_size(mask);
    if (size < needed || (mask != FIELD_ALL && !baseline))
        return false;
    decoded = baseline ? *baseline : (struct znetsess_entity){0};
    if (baseline && (!zns_entity_ok(baseline) || baseline->id != id ||
                     baseline->region_id != region_id))
        return false;
    decoded.id = id;
    decoded.region_id = region_id;
    decode_fields(bytes, &decoded, mask);
    if (!zns_entity_ok(&decoded))
        return false;
    *entity = decoded;
    *consumed = needed;
    return true;
}

static bool interest_item_ok(const struct znetsess_interest_item *item)
{
    if (!zns_entity_ok(&item->current))
        return false;
    if (item->baseline && (!zns_entity_ok(item->baseline) ||
        item->baseline->id != item->current.id ||
        item->baseline->region_id != item->current.region_id))
        return false;
    return true;
}

static double distance_squared(struct znetsess_vec3 a,
                               struct znetsess_vec3 b)
{
    double x = (double)a.x - b.x;
    double y = (double)a.y - b.y;
    double z = (double)a.z - b.z;
    return x * x + y * y + z * z;
}

static bool candidate_before(const struct znetsess_interest_item *items,
                             double distance, size_t index,
                             const struct candidates *candidates,
                             size_t previous)
{
    if (distance != candidates->distances[previous])
        return distance < candidates->distances[previous];
    return items[index].current.id < items[candidates->indices[previous]].current.id;
}

static size_t collect_candidates(const struct znetsess_interest_item *items,
                                 size_t count, struct znetsess_vec3 observer,
                                 double radius_squared,
                                 struct candidates *candidates)
{
    size_t used = 0;
    for (size_t i = 0; i < count; ++i) {
        double distance = distance_squared(items[i].current.position, observer);
        if (!isfinite(distance) || distance > radius_squared)
            continue;
        size_t j = used++;
        /* Stable insertion keeps source order for equal distances and IDs. */
        while (j && candidate_before(items, distance, i, candidates, j - 1)) {
            candidates->indices[j] = candidates->indices[j - 1];
            candidates->distances[j] = candidates->distances[j - 1];
            --j;
        }
        candidates->indices[j] = (uint16_t)i;
        candidates->distances[j] = distance;
    }
    return used;
}

static bool interest_args_ok(struct znetsess_vec3 observer, float radius,
                             const struct znetsess_interest_item *items,
                             size_t count, const uint8_t *out,
                             size_t out_capacity, size_t budget,
                             const size_t *written, const size_t *selected)
{
    if (!zns_vec_ok(observer) || !isfinite(radius) || radius < 0.0f ||
        count > ZNETSESS_MAX_ENTITIES || (count && !items) || !out ||
        !written || !selected || budget > ZNETSESS_MAX_PACKET_BYTES ||
        out_capacity < budget)
        return false;
    for (size_t i = 0; i < count; ++i) {
        if (!interest_item_ok(&items[i]))
            return false;
    }
    return true;
}

static size_t write_packet(uint64_t tick,
                           const struct znetsess_interest_item *items,
                           const uint16_t *indices, size_t count,
                           uint8_t *packet, size_t budget, size_t *selected)
{
    size_t used = ZNETSESS_PACKET_HEADER_BYTES, kept = 0;
    for (size_t i = 0; i < count; ++i) {
        const struct znetsess_interest_item *item = &items[indices[i]];
        uint32_t mask = changed_mask(&item->current, item->baseline);
        size_t size = delta_size(mask);
        if (!mask || size > budget - used)
            continue;
        encode_record(packet + used, &item->current, mask);
        used += size;
        ++kept;
    }
    zns_put64(packet, tick);
    zns_put16(packet + 8, (uint16_t)(used - ZNETSESS_PACKET_HEADER_BYTES));
    zns_put16(packet + 10, (uint16_t)kept);
    *selected = kept;
    return used;
}

static bool packet_overlaps_items(const uint8_t *out, size_t budget,
                                 const struct znetsess_interest_item *items,
                                 size_t count)
{
    if (zns_overlap(out, budget, items, count * sizeof *items))
        return true;
    for (size_t i = 0; i < count; ++i) {
        if (items[i].baseline &&
            zns_overlap(out, budget, items[i].baseline, sizeof *items[i].baseline))
            return true;
    }
    return false;
}

static size_t write_overlapping_packet(uint64_t tick,
                                       const struct znetsess_interest_item *items,
                                       const uint16_t *indices, size_t count,
                                       uint8_t *out, size_t budget, size_t *selected)
{
    static thread_local uint8_t packet[ZNETSESS_MAX_PACKET_BYTES];
    size_t used = write_packet(tick, items, indices, count, packet, budget, selected);
    memcpy(out, packet, used);
    return used;
}

bool znetsess_interest_write(uint64_t tick,
                             struct znetsess_vec3 observer, float radius,
                             const struct znetsess_interest_item *items,
                             size_t item_count, uint8_t *out,
                             size_t out_capacity, size_t byte_budget,
                             size_t *written, size_t *selected)
{
    struct candidates candidates;
    size_t count, used, kept;
    if (!interest_args_ok(observer, radius, items, item_count, out,
                          out_capacity, byte_budget, written, selected))
        return false;
    if (byte_budget < ZNETSESS_PACKET_HEADER_BYTES) {
        *written = 0;
        *selected = 0;
        return true;
    }
    count = collect_candidates(items, item_count, observer,
                               (double)radius * radius, &candidates);
    if (packet_overlaps_items(out, byte_budget, items, item_count))
        used = write_overlapping_packet(tick, items, candidates.indices, count,
                                        out, byte_budget, &kept);
    else
        used = write_packet(tick, items, candidates.indices, count,
                            out, byte_budget, &kept);
    *written = used;
    *selected = kept;
    return true;
}

bool znetsess_packet_begin(const uint8_t *packet, size_t size,
                           uint64_t *tick, size_t *count, size_t *offset)
{
    size_t payload;
    if (!packet || !tick || !count || !offset ||
        size < ZNETSESS_PACKET_HEADER_BYTES)
        return false;
    payload = zns_get16(packet + 8);
    if (payload != size - ZNETSESS_PACKET_HEADER_BYTES ||
        zns_get16(packet + 10) > ZNETSESS_MAX_ENTITIES)
        return false;
    *tick = zns_get64(packet);
    *count = zns_get16(packet + 10);
    *offset = ZNETSESS_PACKET_HEADER_BYTES;
    return true;
}

bool znetsess_packet_next(const uint8_t *packet, size_t size,
                          size_t *offset,
                          const struct znetsess_entity *baseline,
                          struct znetsess_entity *entity)
{
    struct znetsess_entity decoded;
    size_t consumed;
    if (!packet || !offset || *offset < ZNETSESS_PACKET_HEADER_BYTES ||
        *offset > size)
        return false;
    if (!znetsess_delta_decode(packet + *offset, size - *offset, baseline,
                               &decoded, &consumed))
        return false;
    *entity = decoded;
    *offset += consumed;
    return true;
}
