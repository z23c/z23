/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDJOIN_INTERNAL_H
#define ZWORLDJOIN_INTERNAL_H

#include "zworldjoin/zworldjoin.h"

#include <math.h>
#include <string.h>

#define ZWJ_MAGIC UINT32_C(0x314a575a)
#define ZWJ_BASELINE_KIND 1u

static inline uint16_t zwj_read16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static inline uint32_t zwj_read32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static inline uint64_t zwj_read64(const uint8_t *p)
{
    return (uint64_t)zwj_read32(p) | (uint64_t)zwj_read32(p + 4) << 32;
}

static inline void zwj_write16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static inline void zwj_write32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(value >> (8 * i));
}

static inline void zwj_write64(uint8_t *p, uint64_t value)
{
    zwj_write32(p, (uint32_t)value);
    zwj_write32(p + 4, (uint32_t)(value >> 32));
}

static inline bool zwj_range_valid(zrep_range range)
{
    return isfinite(range.limit) && range.limit > 0 && range.bits >= 1 &&
           range.bits <= 30;
}

static inline bool zwj_replication_valid(zrep_config config)
{
    return zwj_range_valid(config.position) && zwj_range_valid(config.velocity);
}

static inline size_t zwj_find_slot(const struct zworldjoin_client *client,
                                   uint32_t id)
{
    for (size_t i = 0; i < client->entity_count; ++i)
        if (client->ids[i] == id) return i;
    return client->entity_count;
}

static inline uint32_t zwj_packet_tick(const uint8_t *packet, size_t size)
{
    return size >= 20 ? zwj_read32(packet + 8) : 0;
}

bool zwj_packet_valid(const uint8_t *packet, size_t size);
bool zwj_decode_delta(struct zworldjoin_client *client, const uint8_t *packet,
                      size_t size, zrep_state *out, uint32_t *tick);
void zwj_authoritative_pose(struct zworldjoin_client *client, uint32_t tick,
                            zrep_state authority);

#endif
