/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zforestsim/zforestsim.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void word(struct zcontract_digest *d, uint64_t n)
{
    unsigned char bytes[8];
    for (size_t i = 0; i < sizeof bytes; ++i) {
        bytes[i] = (unsigned char)(n & 255);
        n >>= 8;
    }
    assert(zcontract_digest_update(d, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void checkpoint(struct zcontract_digest *d, const zfs_stand *s)
{
    word(d, s->year);
    word(d, s->count);
    for (size_t i = 0; i < s->count; ++i) {
        const zfs_tree *t = &s->trees[i];
        const double values[] = {t->x, t->z, t->age_yr, t->height_m, t->crown_radius_m,
                                 t->dbh_m, t->vigor, t->light, t->deadwood_yr};
        word(d, (uint64_t)t->species_id);
        word(d, (uint64_t)t->wood);
        word(d, t->alive);
        for (size_t k = 0; k < sizeof values / sizeof *values; ++k)
            word(d, (uint64_t)llround(100000 * values[k]));
    }
}

static void plant(zfs_stand *s, zfs_species_id id, double x, double z,
                  double age, double height, double crown)
{
    zfs_tree t = {.x = x, .z = z, .age_yr = age, .height_m = height,
                  .crown_radius_m = crown, .dbh_m = 0.02, .vigor = 1,
                  .light = 1, .species_id = id, .alive = true};
    assert(zfs_plant(s, &t) == ZCONTRACT_OK);
}

static void years(zfs_stand *s, unsigned count)
{
    for (unsigned i = 0; i < count; ++i)
        assert(zfs_step_year(s, 0.85, 0.95, 1) == ZCONTRACT_OK);
}

static double light(const zfs_stand *s, double x, double z, double h, double radius)
{
    double value = -1;
    assert(zfs_light_at(s, x, z, h, radius, &value) == ZCONTRACT_OK);
    assert(value >= 0 && value <= 1);
    return value;
}

static void competition(struct zcontract_digest *d)
{
    zfs_tree storage[160] = {0};
    zfs_stand s;
    assert(zfs_init(&s, storage, 160, 45, 45, 91) == ZCONTRACT_OK);
    plant(&s, ZFS_CANOPY_OAK, 16, 16, 60, 24, 6);
    plant(&s, ZFS_SHADE_FIR, 16, 16, 6, 2, 0.45);
    plant(&s, ZFS_PIONEER_PINE, 35, 35, 3, 1.5, 0.35);
    plant(&s, ZFS_UNDERSTORY_SHRUB, 22, 16, 6, 1.0, 1.0);
    for (unsigned i = 0; i < 12; ++i)
        plant(&s, ZFS_PIONEER_PINE, 14 + (i % 4), 14 + (i / 4), 3, 1.5, 0.35);

    double deep = light(&s, 16, 16, 2, 0.45);
    assert(fabs(deep - exp(-2.8)) < 1e-12);
    assert(light(&s, 22, 16, 2, 0.45) > deep);
    assert(light(&s, 22, 16, 2, 0.45) < light(&s, 35, 35, 2, 0.45));
    assert(light(&s, 16, 22.125, 2, 0.0625) == 1);
    assert(light(&s, 35, 35, 2, 0.45) == 1);

    double old_oak = storage[0].height_m, old_pine = storage[2].height_m;
    for (unsigned y = 1; y <= 60; ++y) {
        years(&s, 1);
        assert(storage[0].alive && storage[0].height_m > old_oak);
        assert(storage[0].height_m < zfs_species_get(ZFS_CANOPY_OAK)->max_height_m);
        assert(storage[2].alive && storage[2].height_m >= old_pine);
        assert(storage[2].height_m < zfs_species_get(ZFS_PIONEER_PINE)->max_height_m);
        old_oak = storage[0].height_m;
        old_pine = storage[2].height_m;
        if (y == 1)
            assert(storage[4].light < storage[2].light);
        if (y == 10) {
            for (size_t i = 4; i < 16; ++i)
                assert(!storage[i].alive && storage[i].wood == ZFS_SNAG);
            assert(storage[1].alive && storage[3].alive);
            checkpoint(d, &s);
        }
        if (y == 16) {
            assert(storage[4].wood == ZFS_FALLEN_LOG);
            assert(storage[1].alive);
        }
    }
    assert(storage[1].alive && storage[1].height_m > 2);
    checkpoint(d, &s);
}

static size_t gap_trees(const zfs_stand *s, zfs_species_id id, double min_height)
{
    size_t total = 0;
    for (size_t i = 0; i < s->count; ++i) {
        const zfs_tree *t = &s->trees[i];
        if (t->alive && t->species_id == id && t->height_m > min_height &&
            hypot(t->x - 50, t->z - 50) < 25)
            ++total;
    }
    return total;
}

static double gap_light(const zfs_stand *s)
{
    double sum = 0;
    for (unsigned x = 35; x <= 65; x += 5)
        for (unsigned z = 35; z <= 65; z += 5)
            sum += light(s, x, z, 4, 0.5);
    return sum / 49;
}

static void succession(struct zcontract_digest *d)
{
    static zfs_tree storage[760];
    zfs_stand s;
    assert(zfs_init(&s, storage, 760, 100, 100, 1618) == ZCONTRACT_OK);
    for (unsigned x = 18; x <= 82; x += 8)
        for (unsigned z = 18; z <= 82; z += 8) {
            zfs_species_id id = (x + 2*z) % 3;
            plant(&s, id, x, z, 53, 22, id == ZFS_CANOPY_OAK ? 6 : 3.5);
        }

    double before = gap_light(&s);
    assert(zfs_clear_circle(&s, 50, 50, 25) == ZCONTRACT_OK);
    assert(gap_trees(&s, ZFS_PIONEER_PINE, 0) == 0);
    assert(storage[40].wood == ZFS_FALLEN_LOG);
    assert(storage[0].alive);
    assert(gap_light(&s) > before + 0.25);
    double open = gap_light(&s);
    years(&s, 5);
    size_t early_pines = gap_trees(&s, ZFS_PIONEER_PINE, 0);
    assert(early_pines >= 8);
    assert(early_pines > gap_trees(&s, ZFS_CANOPY_OAK, 0));
    assert(early_pines > gap_trees(&s, ZFS_SHADE_FIR, 0));
    checkpoint(d, &s);
    years(&s, 15);
    double mid = gap_light(&s);
    years(&s, 20);
    double closed = gap_light(&s);
    assert(mid < open - 0.10 && closed < mid - 0.06);
    assert(gap_trees(&s, ZFS_CANOPY_OAK, 5) > 0);
    assert(gap_trees(&s, ZFS_SHADE_FIR, 5) > 0);
    checkpoint(d, &s);
    size_t shade_canopy = gap_trees(&s, ZFS_CANOPY_OAK, 5) + gap_trees(&s, ZFS_SHADE_FIR, 5);
    years(&s, 90);
    size_t late_shade_canopy = gap_trees(&s, ZFS_CANOPY_OAK, 5) + gap_trees(&s, ZFS_SHADE_FIR, 5);
    assert(late_shade_canopy > shade_canopy);
    assert(late_shade_canopy > gap_trees(&s, ZFS_PIONEER_PINE, 5));
    checkpoint(d, &s);
}

static void fire_and_release(struct zcontract_digest *d)
{
    zfs_tree storage[96] = {0};
    zfs_stand s;
    assert(zfs_init(&s, storage, 96, 60, 60, 1621) == ZCONTRACT_OK);
    plant(&s, ZFS_CANOPY_OAK, 20, 20, 70, 26, 7);
    plant(&s, ZFS_SHADE_FIR, 24, 20, 7, 1.5, 0.4);
    plant(&s, ZFS_PIONEER_PINE, 40, 24, 20, 14, 3);
    plant(&s, ZFS_PIONEER_PINE, 12, 11, 25, 17, 3);
    plant(&s, ZFS_PIONEER_PINE, 16, 39, 28, 18, 3);
    plant(&s, ZFS_PIONEER_PINE, 27, 10, 23, 16, 3);
    years(&s, 1);
    double shade = storage[1].light;
    double first_growth = storage[1].height_m - 1.5;
    assert(zfs_fire_event(&s, 20, 20, 3, 0) == ZCONTRACT_OK && storage[0].alive);
    assert(zfs_fire_event(&s, 20, 20, 3, 1) == ZCONTRACT_OK);
    assert(!storage[0].alive && storage[0].wood == ZFS_SNAG);
    assert(storage[1].alive && storage[2].alive);
    double height = storage[1].height_m;
    years(&s, 1);
    assert(storage[1].light > shade);
    assert(storage[1].height_m - height > 3 * first_growth);
    years(&s, 5);
    size_t pines = 0;
    for (size_t i = 6; i < s.count; ++i)
        if (storage[i].alive && storage[i].species_id == ZFS_PIONEER_PINE &&
            hypot(storage[i].x - 20, storage[i].z - 20) < 10)
            ++pines;
    assert(pines > 0);
    checkpoint(d, &s);
}

static void partial_fire(void)
{
    zfs_tree storage[12] = {0};
    zfs_stand s;
    assert(zfs_init(&s, storage, 12, 30, 30, 91) == ZCONTRACT_OK);
    for (unsigned i = 0; i < 12; ++i)
        plant(&s, i % ZFS_SPECIES_COUNT, 2 + 2*i, 10, 1, 1, 0.5);
    assert(zfs_fire_event(&s, 12, 10, 20, 0.65) == ZCONTRACT_OK);
    unsigned snags = 0;
    for (size_t i = 0; i < s.count; ++i)
        snags += storage[i].wood == ZFS_SNAG;
    assert(snags > 0 && snags < s.count);
}

static void clock_and_capacity(void)
{
    zfs_tree a[1] = {0}, b[1] = {0};
    zfs_stand s, t;
    assert(zfs_init(&s, a, 1, 20, 20, 92) == ZCONTRACT_OK);
    assert(zfs_init(&t, b, 1, 20, 20, 92) == ZCONTRACT_OK);
    plant(&s, ZFS_PIONEER_PINE, 8, 8, 30, 14, 3);
    assert(zfs_plant(&t, a) == ZCONTRACT_OK);
    assert(zfs_step_year(&s, 0.8, 0.9, 0.5) == ZCONTRACT_OK);
    assert(s.year == 0 && s.year_fraction == 0.5);
    assert(zfs_step_year(&s, 0.8, 0.9, 2.75) == ZCONTRACT_OK);
    const double lengths[] = {0.5, 0.5, 1, 1, 0.25};
    for (size_t i = 0; i < sizeof lengths / sizeof *lengths; ++i)
        assert(zfs_step_year(&t, 0.8, 0.9, lengths[i]) == ZCONTRACT_OK);
    assert(s.year == 3 && s.year_fraction == 0.25 && s.count == 1);
    assert(s.year == t.year && s.year_fraction == t.year_fraction && s.count == t.count);
    assert(a[0].height_m == b[0].height_m && a[0].age_yr == b[0].age_yr);
    assert(zfs_fire_event(&s, 8, 8, 1, 1) == ZCONTRACT_OK);
    years(&s, 39);
    assert(s.count == 0);
    assert(zfs_plant(&s, b) == ZCONTRACT_OK);
    s.year = UINT64_MAX;
    s.year_fraction = nextafter(1, 0);
    assert(zfs_step_year(&s, 1, 1, 0x1.8p-54) == ZCONTRACT_OK);
    assert(s.year == UINT64_MAX && s.year_fraction < 1);
    s.year_fraction = 0x1.8p-54;
    assert(zfs_step_year(&s, 1, 1, nextafter(1, 0)) == ZCONTRACT_OK);
    assert(s.year == UINT64_MAX && s.year_fraction < 1);
}

enum action { INIT, STEP, CLEAR, FIRE, PLANT, LIGHT };
struct invalid {
    enum action action;
    double a, b, c, d;
    size_t capacity;
};

static enum zcontract_err invalid_call(const struct invalid *v, zfs_stand *s)
{
    double out = 12;
    switch (v->action) {
    case INIT: return zfs_init(s, s->trees, v->capacity, v->a, v->b, 0);
    case STEP: return zfs_step_year(s, v->a, v->b, v->c);
    case CLEAR: return zfs_clear_circle(s, v->a, v->b, v->c);
    case FIRE: return zfs_fire_event(s, v->a, v->b, v->c, v->d);
    case PLANT: return zfs_plant(s, s->trees);
    case LIGHT: {
        enum zcontract_err err = zfs_light_at(s, v->a, v->b, v->c, v->d, &out);
        assert(out == 12);
        return err;
    }
    }
    return ZCONTRACT_OK;
}

static void invalid_arguments(zfs_stand *s)
{
    static const struct invalid cases[] = {
        {INIT, 0, 10, 0, 0, 1}, {INIT, 10, -1, 0, 0, 1},
        {INIT, INFINITY, 10, 0, 0, 1}, {INIT, 10, NAN, 0, 0, 1},
        {INIT, 10, 10, 0, 0, 0}, {INIT, 10, 10, 0, 0, SIZE_MAX},
        {STEP, NAN, 1, 1, 0, 0}, {STEP, INFINITY, 1, 1, 0, 0},
        {STEP, 1, NAN, 1, 0, 0}, {STEP, 1, INFINITY, 1, 0, 0},
        {STEP, -0.1, 1, 1, 0, 0}, {STEP, 1, 1.1, 1, 0, 0},
        {STEP, 1, 1, NAN, 0, 0}, {STEP, 1, 1, INFINITY, 0, 0},
        {STEP, 1, 1, 0, 0, 0}, {STEP, 1, 1, -1, 0, 0}, {STEP, 1, 1, 1001, 0, 0},
        {CLEAR, NAN, 2, 3, 0, 0}, {CLEAR, 2, INFINITY, 3, 0, 0},
        {CLEAR, 1, 2, 0, 0, 0}, {CLEAR, 1, 2, INFINITY, 0, 0},
        {FIRE, 1, 2, NAN, 0.5, 0}, {FIRE, 1, 2, 3, NAN, 0},
        {FIRE, 1, 2, 3, -1, 0}, {FIRE, 1, 2, 3, INFINITY, 0},
        {LIGHT, 1, 2, INFINITY, 1, 0}, {LIGHT, 1, 2, 0, NAN, 0},
        {LIGHT, 10, 2, 0, 1, 0}, {PLANT, 0, 0, 0, 0, 0}
    };
    unsigned char stand_copy[sizeof *s], tree_copy[2 * sizeof(zfs_tree)];
    memcpy(stand_copy, s, sizeof stand_copy);
    memcpy(tree_copy, s->trees, sizeof tree_copy);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        assert(invalid_call(&cases[i], s) != ZCONTRACT_OK);
        assert(memcmp(stand_copy, s, sizeof stand_copy) == 0);
        assert(memcmp(tree_copy, s->trees, sizeof tree_copy) == 0);
    }
    assert(zfs_init(s, NULL, 1, 10, 10, 0) == ZCONTRACT_INVALID_ARG);
    assert(zfs_plant(s, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zfs_light_at(s, 1, 1, 0, 1, NULL) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(stand_copy, s, sizeof stand_copy) == 0);
    assert(memcmp(tree_copy, s->trees, sizeof tree_copy) == 0);
}

static void invalid_trees(zfs_stand *s)
{
    const zfs_tree valid = s->trees[0];
    const zfs_tree bad[] = {
        {.x = NAN}, {.z = INFINITY}, {.x = -1}, {.z = 10},
        {.age_yr = NAN}, {.height_m = INFINITY}, {.crown_radius_m = NAN},
        {.dbh_m = INFINITY}, {.vigor = NAN}, {.light = INFINITY},
        {.species_id = ZFS_SPECIES_COUNT}
    };
    /* Patch each invalid field independently into an otherwise valid record. */
    const size_t offsets[] = {
        offsetof(zfs_tree, x), offsetof(zfs_tree, z), offsetof(zfs_tree, x),
        offsetof(zfs_tree, z), offsetof(zfs_tree, age_yr), offsetof(zfs_tree, height_m),
        offsetof(zfs_tree, crown_radius_m), offsetof(zfs_tree, dbh_m),
        offsetof(zfs_tree, vigor), offsetof(zfs_tree, light), offsetof(zfs_tree, species_id)
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        s->trees[0] = valid;
        size_t offset = offsets[i];
        size_t size = offset == offsetof(zfs_tree, species_id) ?
                      sizeof(zfs_species_id) : sizeof(double);
        memcpy((unsigned char *)s->trees + offset, (const unsigned char *)&bad[i] + offset, size);
        unsigned char before[2 * sizeof(zfs_tree)], header[sizeof *s];
        memcpy(before, s->trees, sizeof before);
        memcpy(header, s, sizeof header);
        assert(zfs_step_year(s, 1, 1, 1) == ZCONTRACT_INVALID_ARG);
        assert(zfs_clear_circle(s, 2, 2, 4) == ZCONTRACT_INVALID_ARG);
        assert(memcmp(before, s->trees, sizeof before) == 0);
        assert(memcmp(header, s, sizeof header) == 0);
    }
    s->trees[0] = valid;
}

static void validation(void)
{
    zfs_tree storage[2] = {0};
    zfs_stand s;
    assert(zfs_init(&s, storage, 1, 10, 10, 0) == ZCONTRACT_OK);
    plant(&s, ZFS_CANOPY_OAK, 2, 2, 40, 10, 4);
    invalid_arguments(&s);
    invalid_trees(&s);
    assert(zfs_species_get((zfs_species_id)-1) == NULL);
    assert(zfs_init(NULL, storage, 1, 10, 10, 0) == ZCONTRACT_INVALID_ARG);
    assert(zfs_step_year(NULL, 1, 1, 1) == ZCONTRACT_INVALID_ARG);
    s.count = 2;
    assert(zfs_step_year(&s, 1, 1, 1) == ZCONTRACT_CAPACITY);
    assert(s.count == 2);
    s.count = 1;
    s.year = UINT64_MAX;
    unsigned char before[sizeof storage], header[sizeof s];
    memcpy(before, storage, sizeof before);
    memcpy(header, &s, sizeof header);
    assert(zfs_step_year(&s, 1, 1, 1) == ZCONTRACT_OVERFLOW);
    assert(memcmp(before, storage, sizeof before) == 0);
    assert(memcmp(header, &s, sizeof header) == 0);
}

int main(void)
{
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    competition(&d);
    succession(&d);
    fire_and_release(&d);
    partial_fire();
    clock_and_capacity();
    validation();
    uint64_t digest = zcontract_digest_finish(&d);
    assert(digest == UINT64_C(0x6dddc0818ec5c146));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
