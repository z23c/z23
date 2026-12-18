/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zprefabedit/zprefabedit.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

enum { COLOR = 1, MESH = 2, CUSHION = 3, HISTORY = 6, WORLD_CAP = 32, TX_CAP = 16 };

static void check(bool passed, const char *file, int line, const char *expression)
{
    if (!passed) {
        fprintf(stderr, "%s:%d: %s\n", file, line, expression);
        exit(EXIT_FAILURE);
    }
}

#define CHECK(expr) check((expr), __FILE__, __LINE__, #expr)

typedef struct {
    zwe_world world;
    zwe_entity entities[WORLD_CAP], staging[WORLD_CAP];
    zwe_change changes[TX_CAP], world_history[TX_CAP * HISTORY];
    zwe_journal_entry journal[HISTORY];
    zpe_editor editor;
    zpe_state draft, history[HISTORY];
} fixture;

typedef struct {
    zpe_handle base, blue, dining, table, first, second;
    zpe_handle chairs[2][4];
} dining_set;

static void reset_fixture(fixture *f, uint32_t transaction_cap)
{
    CHECK(zwe_world_init(&f->world, f->entities, WORLD_CAP, f->staging,
                         f->changes, transaction_cap, f->world_history,
                         TX_CAP * HISTORY, f->journal, HISTORY) == ZWE_OK);
    CHECK(zpe_init(&f->editor, &f->world, &f->draft, f->history, HISTORY) == ZCONTRACT_OK);
}

static void author_dining_set(fixture *f, dining_set *dining)
{
    zpe_editor *e = &f->editor;
    const double origin[3] = {0}, second[3] = {20, 0, 0};
    const double placements[4][3] = {{-2, 0, 0}, {2, 0, 0}, {0, 0, -2}, {0, 0, 2}};
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_create(e, "BaseChair", 0, &dining->base) == ZCONTRACT_OK);
    CHECK(zpe_set(e, dining->base, ZPE_POSITION_Y, 1) == ZCONTRACT_OK);
    CHECK(zpe_define(e, dining->base, COLOR, 1) == ZCONTRACT_OK);
    CHECK(zpe_define(e, dining->base, MESH, 50) == ZCONTRACT_OK);
    CHECK(zpe_create(e, "BlueChair", dining->base, &dining->blue) == ZCONTRACT_OK);
    CHECK(zpe_set(e, dining->blue, COLOR, 2) == ZCONTRACT_OK);
    CHECK(zpe_create(e, "Table", 0, &dining->table) == ZCONTRACT_OK);
    CHECK(zpe_define(e, dining->table, COLOR, 5) == ZCONTRACT_OK);
    CHECK(zpe_create(e, "DiningSet", 0, &dining->dining) == ZCONTRACT_OK);
    CHECK(zpe_add_child(e, dining->dining, dining->table, origin) == ZCONTRACT_OK);
    for (uint32_t i = 0; i < 4; ++i)
        CHECK(zpe_add_child(e, dining->dining, dining->blue, placements[i]) == ZCONTRACT_OK);
    CHECK(zpe_instantiate(e, dining->dining, origin, &dining->first) == ZCONTRACT_OK);
    CHECK(zpe_instantiate(e, dining->dining, second, &dining->second) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    CHECK(zwe_world_entity_count(&f->world) == 12);
    for (uint32_t i = 0; i < 4; ++i) {
        CHECK(zpe_child(e, dining->first, dining->dining, i + 1, &dining->chairs[0][i]) == ZCONTRACT_OK);
        CHECK(zpe_child(e, dining->second, dining->dining, i + 1, &dining->chairs[1][i]) == ZCONTRACT_OK);
    }
}

static bool matches(const zpe_editor *e, zpe_handle node, uint32_t key, double expected)
{
    double value;
    return zpe_get(e, node, key, &value) == ZCONTRACT_OK && value == expected;
}

static void check_propagation(fixture *f, const dining_set *d)
{
    zpe_editor *e = &f->editor;
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_override(e, d->chairs[1][0], COLOR, 7) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_set(e, d->base, ZPE_POSITION_Y, 3) == ZCONTRACT_OK);
    CHECK(zpe_set(e, d->base, COLOR, 9) == ZCONTRACT_OK);
    CHECK(zpe_define(e, d->base, CUSHION, 1) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    for (uint32_t set = 0; set < 2; ++set) {
        for (uint32_t chair = 0; chair < 4; ++chair) {
            zpe_handle node = d->chairs[set][chair];
            CHECK(matches(e, node, COLOR, set == 1 && chair == 0 ? 7 : 2));
            CHECK(matches(e, node, CUSHION, 1));
            CHECK(matches(e, node, MESH, 50));
            zwe_handle entity;
            CHECK(zpe_entity(e, node, &entity) == ZCONTRACT_OK);
            CHECK(zwe_world_get(&f->world, entity)->transform.position[1] == 3);
        }
    }
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_apply_override(e, d->chairs[1][0], COLOR) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    CHECK(matches(e, d->chairs[0][0], COLOR, 7));
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_override(e, d->chairs[0][0], COLOR, 11) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    CHECK(matches(e, d->chairs[0][0], COLOR, 11));
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_revert_override(e, d->chairs[0][0], COLOR) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    CHECK(matches(e, d->chairs[0][0], COLOR, 7));
    CHECK(matches(e, d->chairs[1][0], COLOR, 7));
}

static void check_cycles(zpe_editor *e, const dining_set *d)
{
    const double origin[3] = {0};
    zpe_handle a, b;
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_create(e, "A", 0, &a) == ZCONTRACT_OK);
    CHECK(zpe_create(e, "B", 0, &b) == ZCONTRACT_OK);
    CHECK(zpe_add_child(e, a, a, origin) == ZPE_CYCLE);
    CHECK(zpe_add_child(e, a, b, origin) == ZCONTRACT_OK);
    CHECK(zpe_add_child(e, b, a, origin) == ZPE_CYCLE);
    CHECK(zpe_set_parent(e, b, a) == ZPE_CYCLE);
    CHECK(zpe_set_parent(e, d->base, d->blue) == ZPE_CYCLE);
    CHECK(zpe_set_parent(e, d->base, d->base) == ZPE_CYCLE);
    CHECK(zpe_abort(e) == ZCONTRACT_OK);
}

static uint64_t dining_digest(fixture *f)
{
    dining_set d;
    uint8_t library[2048], world[8];
    size_t used;
    reset_fixture(f, TX_CAP);
    author_dining_set(f, &d);
    check_propagation(f, &d);
    check_cycles(&f->editor, &d);
    CHECK(zpe_library_write(&f->editor, library, sizeof library, &used) == ZCONTRACT_OK);
    zpfb_writer w;
    CHECK(zpfb_writer_init(&w, world, sizeof world) == ZPFB_OK);
    CHECK(zpfb_put_u64(&w, zwe_world_digest(&f->world)) == ZPFB_OK);
    return zpfb_fnv1a64_update(zpfb_fnv1a64(library, used), world, w.len);
}
