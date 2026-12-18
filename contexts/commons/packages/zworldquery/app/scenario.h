/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDQUERY_SCENARIO_H
#define ZWORLDQUERY_SCENARIO_H

#include "zworldquery/zworldquery.h"

enum { ENTITIES = 128, ENTITY_CAP = 160, LINK_CAP = 4096, BUCKETS = 257 };
enum {
    HOUSE = 1u << 0, DOOR = 1u << 1, VEHICLE = 1u << 2,
    INTERACTABLE = 1u << 3, DESTROYED = 1u << 4, NPC = 1u << 5,
    PROP = 1u << 6, SOLID = 1u << 7, RAYABLE = 1u << 8, TARGET = 1u << 9
};

static void entity(unsigned i, struct zcol_aabb *b, uint64_t *mask, uint32_t *layers)
{
    unsigned kind = i % 6, copy = i / 16;
    float x = (i % 4) * 10.0f + 1.0f + (copy % 4) * 1.5f;
    float z = ((i / 4) % 4) * 10.0f + 1.0f + (copy / 4) * 2.0f;
    *b = (struct zcol_aabb){{x, 0, z}, {x + 1.0f, 2.0f, z + 1.0f}};
    static const uint64_t masks[6] = {
        HOUSE | SOLID, DOOR | INTERACTABLE, VEHICLE | INTERACTABLE | SOLID,
        NPC | INTERACTABLE, PROP | INTERACTABLE, HOUSE | PROP | SOLID
    };
    *mask = masks[kind];
    if ((kind == 2 && i % 9 == 0) || (kind == 4 && i % 11 == 0))
        *mask |= DESTROYED;
    *layers = kind == 2 || kind == 3 ? 2u : kind == 1 || kind == 4 ? 4u : 1u;
    if (i % 16 == 0) {
        b->max = (struct zcol_vec3){x + 24.0f, 8.0f, z + 18.0f};
        *mask = HOUSE | SOLID;
        *layers = 1;
    }
    if (i == 120) {
        *b = (struct zcol_aabb){{10, 0, 4}, {11, 5, 6}};
        *mask = RAYABLE | SOLID;
    } else if (i == 121) {
        *b = (struct zcol_aabb){{20, 0, 4}, {21, 5, 6}};
        *mask = RAYABLE | TARGET;
    } else if (i == 122) {
        *b = (struct zcol_aabb){{0, 0, -10}, {2, 3, -8}};
        *mask = HOUSE | SOLID;
    }
}

static zcontract_handle handle(unsigned i)
{
    return zcontract_handle_pack(i + 1, 1, 1);
}

#endif
