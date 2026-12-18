/* SPDX-License-Identifier: Apache-2.0 */
#include "zrep_internal.h"
#include <string.h>

enum { POS = 1, ROT = 2, VEL = 4, FLAGS = 8, ALL = 15, HEADER = 16, CHECK = 4 };

/* Reflected CRC-32 for accidental wire corruption. */
uint32_t zrep_digest(const uint8_t *data, size_t bytes)
{
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < bytes; ++i) {
        crc ^= data[i];
        for (int j = 0; j < 8; ++j)
            crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0);
    }
    return ~crc;
}

static bool valid(zrep_context c, size_t bytes)
{
    return c.count <= UINT16_MAX && (c.base || !c.base_tick)
        && zrep_valid_range(c.config.position) && zrep_valid_range(c.config.velocity)
        && bytes >= HEADER + CHECK && bytes <= SIZE_MAX / 8;
}

static unsigned changes(const zrep_state *base, const zrep_state *s)
{
    if (!base) return ALL;
    unsigned m = s->flags != base->flags ? FLAGS : 0;
    for (int i = 0; i < 3; ++i) {
        if (s->position.v[i] != base->position.v[i]) m |= POS;
        if (s->velocity.v[i] != base->velocity.v[i]) m |= VEL;
    }
    for (int i = 0; i < 4; ++i)
        if (s->rotation.v[i] != base->rotation.v[i]) m |= ROT;
    return m;
}

static bool write_fields(zrep_config cfg, uint8_t *p, size_t n, size_t *bit,
                         const zrep_state *s, unsigned mask)
{
    uint32_t q;
    if ((mask & POS) && !zrep_pack_vec(p, n, bit, cfg.position, s->position)) return false;
    if (mask & ROT) {
        if (!zrep_pack_quat(s->rotation, &q) || !zrep_put(p, n, bit, 32, q)) return false;
    }
    if ((mask & VEL) && !zrep_pack_vec(p, n, bit, cfg.velocity, s->velocity)) return false;
    return !(mask & FLAGS) || zrep_put(p, n, bit, 32, s->flags);
}

static uint32_t format(zrep_context c)
{
    return 0x52700000u | (c.base != NULL) << 10 |
           c.config.position.bits << 5 | c.config.velocity.bits;
}

size_t zrep_delta_encode(zrep_context c, const zrep_state *now, uint32_t tick,
                         uint8_t *p, size_t capacity)
{
    if (!p || !now || !valid(c, capacity)) return 0;
    if (c.base && tick - c.base_tick > INT32_MAX) return 0;
    size_t bit = HEADER * 8, n = capacity - CHECK;
    unsigned records = 0;
    for (size_t i = 0; i < c.count; ++i) {
        unsigned m = changes(c.base ? c.base + i : NULL, now + i);
        if (!m) continue;
        if (!zrep_put(p, n, &bit, 16, (uint32_t)i) || !zrep_put(p, n, &bit, 4, m)
            || !write_fields(c.config, p, n, &bit, now + i, m)) return 0;
        ++records;
    }
    size_t start = 0;
    zrep_put(p, n, &start, 32, format(c));
    zrep_put(p, n, &start, 32, c.base_tick);
    zrep_put(p, n, &start, 32, tick);
    zrep_put(p, n, &start, 16, (uint32_t)c.count);
    zrep_put(p, n, &start, 16, records);
    zrep_put(p, n, &bit, (8 - bit % 8) % 8, 0);
    uint32_t crc = zrep_digest(p, bit / 8);
    return zrep_put(p, capacity, &bit, 32, crc) ? bit / 8 : 0;
}

static bool read_fields(zrep_config cfg, const uint8_t *p, size_t n, size_t *bit,
                        zrep_state *s, unsigned mask)
{
    uint32_t q;
    if ((mask & POS) && !zrep_unpack_vec(p, n, bit, cfg.position, &s->position)) return false;
    if (mask & ROT) {
        if (!zrep_get(p, n, bit, 32, &q) || !zrep_unpack_quat(q, &s->rotation)) return false;
    }
    if ((mask & VEL) && !zrep_unpack_vec(p, n, bit, cfg.velocity, &s->velocity)) return false;
    return !(mask & FLAGS) || zrep_get(p, n, bit, 32, &s->flags);
}

static bool parse(zrep_context c, const uint8_t *p, size_t n, uint32_t records,
                  zrep_state *out)
{
    size_t bit = HEADER * 8;
    uint32_t next = 0, pad;
    for (uint32_t i = 0; i < records; ++i) {
        uint32_t slot, mask;
        if (!zrep_get(p, n, &bit, 16, &slot) || slot < next || slot >= c.count) return false;
        if (!zrep_get(p, n, &bit, 4, &mask) || !mask || (!c.base && mask != ALL)) return false;
        zrep_state scratch = {0};
        if (!read_fields(c.config, p, n, &bit, out ? out + slot : &scratch, mask)) return false;
        next = slot + 1;
    }
    size_t left = n * 8 - bit;
    return left < 8 && zrep_get(p, n, &bit, (unsigned)left, &pad) && !pad;
}

static bool read_header(zrep_context c, const uint8_t *p, size_t n,
                        uint32_t *time, uint32_t *records)
{
    size_t bit = 0;
    uint32_t tag, ack, count;
    /* valid() guarantees all 128 header bits are present. */
    zrep_get(p, n, &bit, 32, &tag);
    zrep_get(p, n, &bit, 32, &ack);
    zrep_get(p, n, &bit, 32, time);
    zrep_get(p, n, &bit, 16, &count);
    zrep_get(p, n, &bit, 16, records);
    if (tag != format(c) || ack != c.base_tick || count != c.count) return false;
    if (c.base && *time - ack > INT32_MAX) return false;
    return *records <= count && (c.base || *records == count);
}

bool zrep_delta_decode(zrep_context c, const uint8_t *p, size_t bytes,
                       zrep_state *out, uint32_t *tick)
{
    if (!p || !out || !tick || !valid(c, bytes)) return false;
    size_t n = bytes - CHECK, bit = n * 8;
    uint32_t crc, time, records;
    if (!zrep_get(p, bytes, &bit, 32, &crc) || zrep_digest(p, n) != crc) return false;
    if (!read_header(c, p, n, &time, &records)) return false;
    if (!parse(c, p, n, records, NULL)) return false;
    if (c.base) memmove(out, c.base, c.count * sizeof *out);
    if (!parse(c, p, n, records, out)) return false;
    *tick = time;
    return true;
}
