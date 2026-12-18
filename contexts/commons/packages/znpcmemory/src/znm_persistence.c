/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znm_internal.h"

#include <string.h>

#define FNV_BASIS UINT64_C(0xcbf29ce484222325)
#define FNV_PRIME UINT64_C(0x100000001b3)

static void put32(uint8_t *out, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) out[i] = (uint8_t)(value >> (8u * i));
}

static void put64(uint8_t *out, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) out[i] = (uint8_t)(value >> (8u * i));
}

static uint32_t get32(const uint8_t *in)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) value |= (uint32_t)in[i] << (8u * i);
    return value;
}

static uint64_t get64(const uint8_t *in)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= (uint64_t)in[i] << (8u * i);
    return value;
}

static void put_double(uint8_t *out, double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof(bits));
    put64(out, bits);
}

static double get_double(const uint8_t *in)
{
    uint64_t bits = get64(in);
    double value;
    memcpy(&value, &bits, sizeof(value));
    return value;
}

static uint64_t hash_bytes(uint64_t hash, const uint8_t *data, size_t size)
{
    for (size_t i = 0; i < size; ++i) hash = (hash ^ data[i]) * FNV_PRIME;
    return hash;
}

static uint64_t checksum(const uint8_t *data, size_t size)
{
    uint64_t hash = hash_bytes(FNV_BASIS, data, 24);
    return hash_bytes(hash, data + ZNM_WIRE_HEADER_SIZE,
                      size - ZNM_WIRE_HEADER_SIZE);
}

size_t znm_encoded_size(const znm_store *s)
{
    if (!znm_store_valid_(s)) return 0;
    size_t fixed = ZNM_WIRE_HEADER_SIZE + ZNM_WIRE_TELEMETRY_SIZE;
    if (s->count > (SIZE_MAX - fixed) / ZNM_WIRE_EPISODE_SIZE) return 0;
    return fixed + s->count * ZNM_WIRE_EPISODE_SIZE;
}

static void put_episode(uint8_t *out, const znm_episode *e)
{
    put64(out, e->episode_id);
    put64(out + 8, e->subject_id);
    put64(out + 16, e->location_id);
    put_double(out + 24, e->timestamp_s);
    put_double(out + 32, e->last_access_s);
    put_double(out + 40, e->valence);
    put_double(out + 48, e->salience);
    put_double(out + 56, e->half_life_s);
    put_double(out + 64, e->confidence);
    put32(out + 72, e->rehearsals);
    out[76] = (uint8_t)e->kind;
    out[77] = (uint8_t)e->pinned_core;
    out[78] = out[79] = 0;
}

static bool get_episode(znm_episode *e, const uint8_t *in)
{
    if (in[78] || in[79] || in[77] > 1u) return false;
    *e = (znm_episode){
        .episode_id = get64(in), .subject_id = get64(in + 8),
        .location_id = get64(in + 16), .timestamp_s = get_double(in + 24),
        .last_access_s = get_double(in + 32), .valence = get_double(in + 40),
        .salience = get_double(in + 48), .half_life_s = get_double(in + 56),
        .confidence = get_double(in + 64), .rehearsals = get32(in + 72),
        .kind = (znm_kind)in[76], .pinned_core = in[77] != 0
    };
    if (e->kind == ZNM_RUMOR && e->pinned_core) return false;
    return znm_episode_valid_(e);
}

static void put_telemetry(uint8_t *out, const znm_store *s)
{
    put64(out, s->recorded);
    put64(out + 8, s->evicted);
    put64(out + 16, s->dropped_low_salience);
    put64(out + 24, s->rumors_reinforced);
    put64(out + 32, s->consolidated);
}

static void get_telemetry(znm_store *s, const uint8_t *in)
{
    s->recorded = get64(in);
    s->evicted = get64(in + 8);
    s->dropped_low_salience = get64(in + 16);
    s->rumors_reinforced = get64(in + 24);
    s->consolidated = get64(in + 32);
}

static bool encode_alias(const znm_store *s, const uint8_t *out, size_t size,
                         const size_t *out_size)
{
    size_t bank = s->capacity * sizeof(*s->episodes);
    return znm_overlap_(out, size, s, sizeof(*s)) ||
           znm_overlap_(out, size, s->episodes, bank) ||
           znm_overlap_(out_size, sizeof(*out_size), out, size) ||
           znm_overlap_(out_size, sizeof(*out_size), s, sizeof(*s)) ||
           znm_overlap_(out_size, sizeof(*out_size), s->episodes, bank);
}

znm_status znm_encode(const znm_store *s, uint8_t *out, size_t capacity,
                      size_t *out_size)
{
    if (!s || !out || !out_size) return ZNM_INVALID_ARG;
    size_t needed = znm_encoded_size(s);
    if (!needed) return ZNM_OUT_OF_RANGE;
    if (capacity < needed) return ZNM_CAPACITY;
    if (encode_alias(s, out, needed, out_size)) return ZNM_ALIAS;
    memcpy(out, "ZNME", 4);
    put32(out + 4, ZNM_FORMAT_VERSION);
    put32(out + 8, (uint32_t)s->count);
    put32(out + 12, (uint32_t)s->capacity);
    put64(out + 16, (uint64_t)needed);
    put64(out + 24, 0);
    for (size_t i = 0; i < s->count; ++i)
        put_episode(out + ZNM_WIRE_HEADER_SIZE + i * ZNM_WIRE_EPISODE_SIZE,
                    &s->episodes[i]);
    uint8_t *telemetry = out + ZNM_WIRE_HEADER_SIZE + s->count * ZNM_WIRE_EPISODE_SIZE;
    put_telemetry(telemetry, s);
    put64(out + 24, checksum(out, needed));
    *out_size = needed;
    return ZNM_OK;
}

static bool wire_episodes_valid(const uint8_t *data, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        znm_episode current, previous;
        const uint8_t *at = data + ZNM_WIRE_HEADER_SIZE + i * ZNM_WIRE_EPISODE_SIZE;
        if (!get_episode(&current, at)) return false;
        for (size_t j = 0; j < i; ++j) {
            const uint8_t *before = data + ZNM_WIRE_HEADER_SIZE +
                                    j * ZNM_WIRE_EPISODE_SIZE;
            if (!get_episode(&previous, before) ||
                current.episode_id == previous.episode_id) return false;
        }
    }
    return true;
}

static bool decode_alias(const znm_store *s, const znm_episode *episodes,
                         size_t capacity, const uint8_t *data, size_t size)
{
    size_t bank = capacity * sizeof(*episodes);
    return znm_overlap_(s, sizeof(*s), episodes, bank) ||
           znm_overlap_(data, size, s, sizeof(*s)) ||
           znm_overlap_(data, size, episodes, bank);
}

static znm_status wire_layout(const uint8_t *data, size_t size,
                              size_t *out_count, size_t *out_capacity)
{
    size_t fixed = ZNM_WIRE_HEADER_SIZE + ZNM_WIRE_TELEMETRY_SIZE;
    if (size < fixed) return ZNM_CORRUPT;
    if (memcmp(data, "ZNME", 4) != 0) return ZNM_CORRUPT;
    if (get32(data + 4) != ZNM_FORMAT_VERSION) return ZNM_UNSUPPORTED_VERSION;
    size_t count = get32(data + 8), capacity = get32(data + 12);
    if (!capacity || count > capacity) return ZNM_CORRUPT;
    if (count > (SIZE_MAX - fixed) / ZNM_WIRE_EPISODE_SIZE) return ZNM_CORRUPT;
    size_t expected = fixed + count * ZNM_WIRE_EPISODE_SIZE;
    if (size != expected || get64(data + 16) != (uint64_t)expected) return ZNM_CORRUPT;
    if (get64(data + 24) != checksum(data, size)) return ZNM_CORRUPT;
    *out_count = count;
    *out_capacity = capacity;
    return ZNM_OK;
}

znm_status znm_decode(znm_store *s, znm_episode *episodes, size_t capacity,
                      const uint8_t *data, size_t size)
{
    if (!s || !episodes || !data) return ZNM_INVALID_ARG;
    if (!capacity || capacity > UINT32_MAX || capacity > SIZE_MAX / sizeof(*episodes))
        return ZNM_CAPACITY;
    if (decode_alias(s, episodes, capacity, data, size)) return ZNM_ALIAS;
    size_t count, encoded_capacity;
    znm_status status = wire_layout(data, size, &count, &encoded_capacity);
    if (status != ZNM_OK) return status;
    if (encoded_capacity > capacity) return ZNM_CAPACITY;
    if (!wire_episodes_valid(data, count)) return ZNM_CORRUPT;
    znm_store next = {.episodes = episodes, .capacity = encoded_capacity, .count = count};
    get_telemetry(&next, data + ZNM_WIRE_HEADER_SIZE + count * ZNM_WIRE_EPISODE_SIZE);
    memset(episodes, 0, encoded_capacity * sizeof(*episodes));
    for (size_t i = 0; i < count; ++i)
        (void)get_episode(&episodes[i], data + ZNM_WIRE_HEADER_SIZE +
                                        i * ZNM_WIRE_EPISODE_SIZE);
    *s = next;
    return ZNM_OK;
}
