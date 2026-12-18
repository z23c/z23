/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static bool valid_state(const zd12_pso_state *s)
{
    return s && s->rtv_count <= 8 && s->samples && !(s->samples & (s->samples - 1)) &&
           s->samples <= 32 && (s->samples != 1 || !s->quality);
}

static bool valid_key(const zd12_pso_key *key)
{
    if (!key || !valid_state(&key->state))
        return false;
    for (size_t i = 0; i < ZD12_SHADER_COUNT; ++i)
        if (!key->shader_size[i] && key->shader[i])
            return false;
    for (uint32_t i = key->state.rtv_count; i < 8; ++i)
        if (key->state.rtv[i])
            return false;
    return true;
}

zd12_result zd12_pso_key_build(const zd12_bytes shaders[ZD12_SHADER_COUNT],
                              const zd12_pso_state *state, uint64_t root, zd12_pso_key *out)
{
    if (!shaders || !out || !valid_state(state))
        return ZCONTRACT_INVALID_ARG;
    zd12_pso_key key = {.root = root, .state = *state};
    for (size_t i = 0; i < ZD12_SHADER_COUNT; ++i) {
        if (!shaders[i].size)
            continue;
        if (!shaders[i].data)
            return ZCONTRACT_INVALID_ARG;
        struct zcontract_digest d;
        zcontract_digest_init(&d);
        zcontract_digest_update(&d, shaders[i].data, shaders[i].size);
        key.shader[i] = zcontract_digest_finish(&d);
        key.shader_size[i] = shaders[i].size;
    }
    for (uint32_t i = state->rtv_count; i < 8; ++i)
        key.state.rtv[i] = 0;
    *out = key;
    return ZCONTRACT_OK;
}

static void encode_words(unsigned char **out, const uint32_t *values, size_t count)
{
    for (size_t i = 0; i < count; ++i, *out += 4)
        zd12_put(*out, values[i], 4);
}

static void decode_words(const unsigned char **in, uint32_t *values, size_t count)
{
    for (size_t i = 0; i < count; ++i, *in += 4)
        values[i] = (uint32_t)zd12_get(*in, 4);
}

static void encode_key(const zd12_pso_key *key, unsigned char *out)
{
    for (size_t i = 0; i < ZD12_SHADER_COUNT; ++i) {
        zd12_put(out, key->shader[i], 8);
        zd12_put(out + 8, key->shader_size[i], 8);
        out += 16;
    }
    zd12_put(out, key->root, 8);
    out += 8;
    const zd12_pso_state *s = &key->state;
    encode_words(&out, s->blend, ZD12_BLEND_WORDS);
    encode_words(&out, s->raster, ZD12_RASTER_WORDS);
    encode_words(&out, s->depth, ZD12_DEPTH_WORDS);
    encode_words(&out, s->rtv, 8);
    const uint32_t tail[] = {s->rtv_count, s->dsv, s->samples, s->quality, s->topology, s->sample_mask};
    encode_words(&out, tail, sizeof(tail) / sizeof(tail[0]));
}

static void decode_key(const unsigned char *in, zd12_pso_key *key)
{
    for (size_t i = 0; i < ZD12_SHADER_COUNT; ++i) {
        key->shader[i] = zd12_get(in, 8);
        key->shader_size[i] = zd12_get(in + 8, 8);
        in += 16;
    }
    key->root = zd12_get(in, 8);
    in += 8;
    zd12_pso_state *s = &key->state;
    decode_words(&in, s->blend, ZD12_BLEND_WORDS);
    decode_words(&in, s->raster, ZD12_RASTER_WORDS);
    decode_words(&in, s->depth, ZD12_DEPTH_WORDS);
    decode_words(&in, s->rtv, 8);
    uint32_t tail[6];
    decode_words(&in, tail, 6);
    s->rtv_count = tail[0];
    s->dsv = tail[1];
    s->samples = tail[2];
    s->quality = tail[3];
    s->topology = tail[4];
    s->sample_mask = tail[5];
}

enum { KEY_SIZE = (ZD12_SHADER_COUNT * 2 + 1) * 8 +
                  (ZD12_BLEND_WORDS + ZD12_RASTER_WORDS + ZD12_DEPTH_WORDS + 14) * 4 };
static_assert(ZD12_PSO_RECORD_SIZE == KEY_SIZE + 16);
static const unsigned char record_header[8] = {'Z', 'D', '1', '2', 'P', 'S', 'O', 1};

uint64_t zd12_pso_key_hash(const zd12_pso_key *key)
{
    if (!valid_key(key))
        return 0;
    unsigned char data[KEY_SIZE];
    encode_key(key, data);
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    zcontract_digest_update(&d, data, sizeof(data));
    return zcontract_digest_finish(&d);
}

zd12_result zd12_pso_encode(const zd12_pso_key *key, uint64_t token, unsigned char *out, size_t size)
{
    if (!out || !valid_key(key))
        return ZCONTRACT_INVALID_ARG;
    if (size < ZD12_PSO_RECORD_SIZE)
        return ZCONTRACT_CAPACITY;
    memcpy(out, record_header, sizeof(record_header));
    encode_key(key, out + sizeof(record_header));
    zd12_put(out + sizeof(record_header) + KEY_SIZE, token, 8);
    return ZCONTRACT_OK;
}

zd12_result zd12_pso_decode(const unsigned char *data, size_t size, zd12_pso_key *out, uint64_t *token)
{
    if (!data || !out || !token)
        return ZCONTRACT_INVALID_ARG;
    if (size != ZD12_PSO_RECORD_SIZE || memcmp(data, record_header, sizeof(record_header)))
        return ZCONTRACT_CORRUPT;
    zd12_pso_key key;
    decode_key(data + sizeof(record_header), &key);
    if (!valid_key(&key))
        return ZCONTRACT_CORRUPT;
    *out = key;
    *token = zd12_get(data + sizeof(record_header) + KEY_SIZE, 8);
    return ZCONTRACT_OK;
}

static bool equal_key(const zd12_pso_key *a, const zd12_pso_key *b)
{
    unsigned char left[KEY_SIZE], right[KEY_SIZE];
    encode_key(a, left);
    encode_key(b, right);
    return memcmp(left, right, sizeof(left)) == 0;
}

zd12_result zd12_pso_cache_init(zd12_pso_cache *c, zd12_pso_entry *entries, size_t capacity)
{
    if (!c || !entries || !capacity || capacity > SIZE_MAX / sizeof(*entries))
        return ZCONTRACT_INVALID_ARG;
    memset(entries, 0, capacity * sizeof(*entries));
    *c = (zd12_pso_cache){.entries = entries, .capacity = capacity};
    return ZCONTRACT_OK;
}

static zd12_pso_entry *probe(zd12_pso_cache *c, const zd12_pso_key *key, uint64_t hash)
{
    size_t index = hash % c->capacity;
    for (size_t i = 0; i < c->capacity; ++i) {
        zd12_pso_entry *e = &c->entries[index];
        if (!e->stamp || (e->hash == hash && equal_key(&e->key, key)))
            return e;
        index = index + 1 == c->capacity ? 0 : index + 1;
    }
    return NULL;
}

static zd12_pso_entry *oldest(zd12_pso_cache *c)
{
    zd12_pso_entry *victim = &c->entries[0];
    for (size_t i = 1; i < c->capacity; ++i)
        if (c->entries[i].stamp < victim->stamp)
            victim = &c->entries[i];
    return victim;
}

zd12_result zd12_pso_cache_insert(zd12_pso_cache *c, const zd12_pso_key *key, uint64_t token)
{
    if (!c || !c->entries || !valid_key(key))
        return ZCONTRACT_INVALID_ARG;
    if (c->clock == UINT64_MAX)
        return ZCONTRACT_OVERFLOW;
    uint64_t hash = zd12_pso_key_hash(key);
    zd12_pso_entry *e = probe(c, key, hash);
    if (!e) {
        e = oldest(c);
        ++c->stats.evictions;
    } else if (!e->stamp) {
        ++c->stats.used;
    }
    *e = (zd12_pso_entry){*key, token, ++c->clock, hash};
    return ZCONTRACT_OK;
}

zd12_result zd12_pso_cache_lookup(zd12_pso_cache *c, const zd12_pso_key *key, uint64_t *token)
{
    if (!c || !c->entries || !token || !valid_key(key))
        return ZCONTRACT_INVALID_ARG;
    zd12_pso_entry *e = probe(c, key, zd12_pso_key_hash(key));
    if (!e || !e->stamp) {
        if (c->stats.misses != UINT64_MAX)
            ++c->stats.misses;
        return ZCONTRACT_NOT_FOUND;
    }
    if (c->clock == UINT64_MAX)
        return ZCONTRACT_OVERFLOW;
    e->stamp = ++c->clock;
    ++c->stats.hits;
    *token = e->token;
    return ZCONTRACT_OK;
}
