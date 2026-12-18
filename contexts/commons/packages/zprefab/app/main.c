/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zprefab demo: a chair prefab, a painted variant of it, and a room that
 * depends on both. Prints the instantiation order, the resolved component
 * records and the registry digest.
 */
#include <stdio.h>
#include <string.h>

#include "zprefab/zprefab.h"

enum { CHAIR = 1, PAINTED_CHAIR = 2, ROOM = 3, T_TRANSFORM = 10, T_MESH = 11, T_MATERIAL = 12 };

/* The room cannot be instantiated before the chairs it places. */
static const zpfb_edge ROOM_DEPENDS[2] = {{CHAIR, ROOM}, {PAINTED_CHAIR, ROOM}};

static zpfb_component component(uint32_t type_id, const char *text)
{
    zpfb_component c = {type_id, (uint32_t)strlen(text), (const uint8_t *)text};
    return c;
}

/* Registers a prefab holding a transform, a mesh and a material. The asset
 * hash is a deterministic stand-in for caller content addressing. */
static int add(zpfb_registry *reg, uint32_t id, const uint32_t *parent,
               const char *mesh, const char *material)
{
    static const uint32_t seed = 0x5a17c0deu;
    uint8_t hash[ZPFB_ASSET_HASH_LEN] = {0};
    uint64_t tag = zpfb_fnv1a64_update(seed, material, strlen(material));
    zpfb_component comps[3];
    comps[0] = component(T_TRANSFORM, "0 0 0  0 0 0 1");
    comps[1] = component(T_MESH, mesh);
    comps[2] = component(T_MATERIAL, material);
    memcpy(hash, &tag, sizeof tag);
    return zpfb_reg_add(reg, id, parent, hash, comps, 3);
}

/* Serializes the flattened component set of one prefab, decodes it back
 * record by record, and prints each record. */
static void print_components(const zpfb_registry *reg, uint32_t prefab_id)
{
    uint8_t buf[256];
    zpfb_writer w;
    zpfb_decoder r;
    zpfb_record rec;
    zpfb_component comps[ZPFB_COMPONENTS_MAX];
    uint32_t n, i;
    int s = zpfb_reg_resolve(reg, prefab_id, comps, ZPFB_COMPONENTS_MAX, &n);
    if (s != ZPFB_OK) { printf("  resolve %u: error %d\n", (unsigned)prefab_id, s); return; }
    zpfb_writer_init(&w, buf, sizeof buf);
    for (i = 0; i < n; i++) zpfb_write_record(&w, comps[i].type_id, comps[i].data, comps[i].len);
    if (w.status != ZPFB_OK) { printf("  encode: error %d\n", w.status); return; }
    printf("  prefab %u: %u records, %zu bytes\n", (unsigned)prefab_id, (unsigned)n, w.len);
    zpfb_decoder_init(&r, buf, w.len);
    while (r.pos < w.len) {
        if (zpfb_read_record(&r, &rec) != ZPFB_OK) { printf("  decode: error %d\n", r.status); return; }
        printf("    type %2u  %.*s\n", (unsigned)rec.type_id, (int)rec.payload_len, (const char *)rec.payload);
    }
}

int main(void)
{
    static const uint32_t chair = CHAIR;
    zpfb_prefab slots[3];
    zpfb_registry reg;
    uint32_t work[3], order[3], n, i;
    int s;
    zpfb_reg_init(&reg, slots, 3);
    s = add(&reg, CHAIR, NULL, "chair", "wood");
    if (s == ZPFB_OK) s = add(&reg, PAINTED_CHAIR, &chair, "chair", "red");
    if (s == ZPFB_OK) s = add(&reg, ROOM, NULL, "room", "stone");
    if (s != ZPFB_OK) { printf("registry: error %d\n", s); return 1; }
    s = zpfb_graph_toposort(&reg, ROOM_DEPENDS, 2, work, 3, order, 3, &n);
    if (s != ZPFB_OK) { printf("toposort: error %d\n", s); return 1; }
    printf("instantiation order:");
    for (i = 0; i < n; i++) printf(" %u", (unsigned)order[i]);
    putchar('\n');
    for (i = 0; i < n; i++) print_components(&reg, order[i]);
    printf("registry digest: %016llx\n", (unsigned long long)zpfb_digest(&reg));
    return 0;
}
