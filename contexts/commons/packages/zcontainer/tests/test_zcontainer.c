/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontainer/zcontainer.h"

#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const zctr_item_type catalog[] = {{1, 0.5, 1.0, 0.01}, {2, 1.0, 0.5, 0.0}};
static const zctr_spec roomy = {0.0, 100.0, 100.0, ZCTR_SLOTS};
static constexpr uint32_t actor = 11;
static constexpr uint32_t key = 17;

static void init(zctr_registry *reg)
{
    assert(zctr_init(reg, catalog, sizeof catalog / sizeof *catalog, 20.0) == ZCONTRACT_OK);
}

static zcontract_handle add(zctr_registry *reg, uint32_t world, enum zctr_kind kind,
                            uint32_t lock_key, const zctr_spec *spec)
{
    zcontract_handle handle = 0;
    assert(zctr_register(reg, world, kind, lock_key, spec, &handle) == ZCONTRACT_OK);
    return handle;
}

static const zctr_container *view(const zctr_registry *reg, zcontract_handle handle)
{
    const zctr_container *c = NULL;
    assert(zctr_lookup(reg, handle, &c) == ZCONTRACT_OK);
    return c;
}

static void near(double actual, double expected)
{
    assert(fabs(actual - expected) < 1e-12);
}

static void test_motion(void)
{
    static const struct {
        enum zctr_kind kind;
        double rate, minimum;
        uint32_t lock_key;
    } cases[] = {
        {ZCTR_DRAWER, 4.0, 0.5, 0}, {ZCTR_CABINET, 3.0, 0.5, 0},
        {ZCTR_FRIDGE, 2.5, 0.4, 0}, {ZCTR_LOCKER, 3.0, 0.5, key},
        {ZCTR_TRUNK, 2.0, 0.5, 0}, {ZCTR_CRATE, 3.5, 0.6, 0}
    };
    zctr_registry reg;
    init(&reg);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        zcontract_handle h = add(&reg, (uint32_t)i + 1, cases[i].kind, cases[i].lock_key, &roomy);
        const zctr_container *c = view(&reg, h);
        struct zctr_kinematics profile;
        assert(zctr_kinematics(c->kind, &profile) == ZCONTRACT_OK);
        near(profile.open_rate, cases[i].rate);
        near(profile.min_access_u, cases[i].minimum);
        assert(zctr_open(&reg, h, actor, cases[i].lock_key) == ZCONTRACT_OK);
        assert(c->open_u == 0.0 && c->target_u == 1.0 && c->holder == actor);
        assert(zctr_step_one(&reg, h, 0.125) == ZCONTRACT_OK);
        near(c->open_u, cases[i].rate / 8.0);
        assert(zctr_step_one(&reg, h, 1.0) == ZCONTRACT_OK && c->open_u == 1.0);
        assert(zctr_close(&reg, h, actor + 1) == ZCONTRACT_DENIED);
        assert(zctr_close(&reg, h, actor) == ZCONTRACT_OK);
        assert(c->holder == 0 && c->target_u == 0.0);
        assert(zctr_step_one(&reg, h, 0.125) == ZCONTRACT_OK);
        near(c->open_u, 1.0 - cases[i].rate / 8.0);
        assert(zctr_step_one(&reg, h, 1.0) == ZCONTRACT_OK && c->open_u == 0.0);
    }
}

static void test_thermal(void)
{
    zctr_registry reg;
    init(&reg);
    zctr_spec cool = roomy;
    cool.setpoint_c = 5.0;
    zcontract_handle fridge = add(&reg, 1, ZCTR_FRIDGE, 0, &cool);
    zcontract_handle cabinet = add(&reg, 2, ZCTR_CABINET, 0, &roomy);
    zcontract_handle freezer = add(&reg, 3, ZCTR_FRIDGE, 0, &roomy);
    assert(zctr_stock(&reg, fridge, 1, 1, 1, 1.0) == ZCONTRACT_OK);
    assert(zctr_stock(&reg, cabinet, 1, 1, 1, 1.0) == ZCONTRACT_OK);
    assert(zctr_stock(&reg, cabinet, 2, 1, 1, 1.0) == ZCONTRACT_OK);
    assert(zctr_stock(&reg, freezer, 1, 1, 1, 1.0) == ZCONTRACT_OK);
    assert(zctr_step(&reg, 4.0) == ZCONTRACT_OK);
    const zctr_container *cold = view(&reg, fridge);
    const zctr_container *warm = view(&reg, cabinet);
    near(cold->fresh[0], 0.99);
    near(warm->fresh[0], 0.96);
    near(warm->fresh[1], 1.0);
    near(view(&reg, freezer)->fresh[0], 1.0);

    assert(zctr_open(&reg, fridge, actor, 0) == ZCONTRACT_OK);
    assert(zctr_step_one(&reg, fridge, 4.0) == ZCONTRACT_OK);
    near(cold->temp_c, 20.0);
    near(cold->fresh[0], 0.95);
    assert(zctr_force_close(&reg, fridge) == ZCONTRACT_OK);
    assert(zctr_step_one(&reg, fridge, 1.0) == ZCONTRACT_OK);
    near(cold->temp_c, 16.25);
    near(cold->fresh[0], 0.941875);
    assert(zctr_step_one(&reg, fridge, 4.0) == ZCONTRACT_OK);
    near(cold->temp_c, 5.0);
    near(cold->fresh[0], 0.931875);
    assert(zctr_step_one(&reg, fridge, 1000.0) == ZCONTRACT_OK && cold->fresh[0] == 0.0);
}

static void test_lock(void)
{
    zctr_registry reg;
    init(&reg);
    zcontract_handle safe = add(&reg, 1, ZCTR_LOCKER, key, &roomy);
    const zctr_container *c = view(&reg, safe);
    assert(c->lock == ZCTR_LOCKED);
    for (uint32_t i = 0; i < ZCTR_JAM_FAILURES; ++i) {
        assert(zctr_open(&reg, safe, actor, 0) == ZCONTRACT_INVALID_ARG);
        assert(zctr_unlock(&reg, safe, actor, 0) == ZCONTRACT_INVALID_ARG);
        assert(c->lock == ZCTR_LOCKED && c->fails == 0 && c->holder == 0);
        assert(c->open_u == 0.0 && c->target_u == 0.0);
    }
    assert(zctr_service(&reg, safe, actor, 0) == ZCONTRACT_INVALID_ARG);
    assert(zctr_unlock(&reg, safe, actor, key + 1) == ZCONTRACT_DENIED && c->fails == 1);
    assert(zctr_unlock(&reg, safe, actor, key) == ZCONTRACT_OK && c->fails == 0);
    assert(zctr_lock(&reg, safe, actor, key + 1) == ZCONTRACT_DENIED);
    assert(zctr_lock(&reg, safe, actor, key) == ZCONTRACT_OK);
    for (uint32_t i = 1; i <= ZCTR_JAM_FAILURES; ++i) {
        assert(zctr_open(&reg, safe, actor, key + 1) == ZCONTRACT_DENIED);
        assert(c->fails == i && c->open_u == 0.0 && c->target_u == 0.0 && c->holder == 0);
        assert(c->lock == (i == ZCTR_JAM_FAILURES ? ZCTR_JAMMED : ZCTR_LOCKED));
    }
    assert(zctr_open(&reg, safe, actor, 0) == ZCONTRACT_INVALID_ARG);
    assert(zctr_unlock(&reg, safe, actor, 0) == ZCONTRACT_INVALID_ARG);
    assert(zctr_service(&reg, safe, actor, 0) == ZCONTRACT_INVALID_ARG);
    assert(c->lock == ZCTR_JAMMED && c->fails == ZCTR_JAM_FAILURES);
    assert(zctr_open(&reg, safe, actor, key) == ZCONTRACT_DENIED);
    assert(zctr_service(&reg, safe, actor, key + 1) == ZCONTRACT_DENIED);
    assert(zctr_service(&reg, safe, actor, key) == ZCONTRACT_OK);
    assert(c->lock == ZCTR_LOCKED && c->fails == 0);
    assert(zctr_open(&reg, safe, actor, key) == ZCONTRACT_OK);
    assert(zctr_lock(&reg, safe, actor, key) == ZCONTRACT_DENIED);
    assert(zctr_open(&reg, safe, actor + 1, key) == ZCONTRACT_DENIED);
    assert(zctr_step(&reg, 1.0) == ZCONTRACT_OK);
    assert(zctr_close(&reg, safe, actor) == ZCONTRACT_OK);
    assert(zctr_lock(&reg, safe, actor, key) == ZCONTRACT_DENIED);
    assert(zctr_step(&reg, 1.0) == ZCONTRACT_OK);
    assert(zctr_lock(&reg, safe, actor, key) == ZCONTRACT_OK);
}

static void test_transfer(void)
{
    zctr_registry reg;
    init(&reg);
    const zctr_spec tight = {0, 2.0, 3.0, 2};
    zcontract_handle h = add(&reg, 1, ZCTR_DRAWER, 0, &tight);
    zinv_bag player = {.capacity = 4};
    assert(zinv_add(&player, 1, 6, 3));
    assert(zinv_add(&player, 2, 2, 2));
    assert(zctr_open(&reg, h, actor, 0) == ZCONTRACT_OK);
    assert(zctr_step_one(&reg, h, 0.0625) == ZCONTRACT_OK);
    assert(zctr_deposit(&reg, h, actor, &player, 1, 1, 0.5) == ZCONTRACT_DENIED);
    assert(zctr_step_one(&reg, h, 0.0625) == ZCONTRACT_OK);
    assert(zctr_deposit(&reg, h, actor + 1, &player, 1, 1, 0.5) == ZCONTRACT_DENIED);
    assert(zctr_deposit(&reg, h, actor, &player, 1, 2, 0.5) == ZCONTRACT_OK);
    assert(zctr_deposit(&reg, h, actor, &player, 1, 1, 1.0) == ZCONTRACT_OK);
    const zctr_container *c = view(&reg, h);
    near(c->fresh[0], 2.0 / 3.0);
    assert(c->bag.slots[0].qty == 3 && player.slots[1].qty == 3);

    zinv_bag before = player;
    uint64_t digest = zctr_digest(&reg);
    assert(zctr_deposit(&reg, h, actor, &player, 1, 1, 1.0) == ZCONTRACT_CAPACITY);
    assert(zctr_deposit(&reg, h, actor, &player, 2, 1, 1.0) == ZCONTRACT_CAPACITY);
    assert(memcmp(&before, &player, sizeof player) == 0 && zctr_digest(&reg) == digest);

    zinv_bag full = {.capacity = 1};
    assert(zinv_add(&full, 1, 2, 3));
    zinv_bag full_before = full;
    double fresh = -1.0;
    zinv_bag malformed = {.capacity = 1, .slots = {{1, 2, 1}}};
    assert(zctr_deposit(&reg, h, actor, &malformed, 1, 1, 1.0) == ZCONTRACT_INVALID_ARG);
    assert(zctr_withdraw(&reg, h, actor, &malformed, 1, 1, &fresh) == ZCONTRACT_INVALID_ARG);
    assert(malformed.slots[0].qty == 2 && fresh == -1.0 && zctr_digest(&reg) == digest);
    assert(zctr_withdraw(&reg, h, actor, &full, 1, 2, &fresh) == ZCONTRACT_CAPACITY);
    assert(memcmp(&full_before, &full, sizeof full) == 0);
    assert(zctr_digest(&reg) == digest && fresh == -1.0);
    assert(zctr_withdraw(&reg, h, actor, &player, 1, 3, &fresh) == ZCONTRACT_OK);
    near(fresh, 2.0 / 3.0);
    assert(c->bag.slots[0].qty == 0 && c->fresh[0] == 1.0 && player.slots[0].qty == 3);
    double mass = -1.0, volume = -1.0;
    assert(zctr_contents(&reg, h, &mass, &volume) == ZCONTRACT_OK);
    near(mass, 0.0);
    near(volume, 0.0);
}

static void test_slot_capacity(void)
{
    zctr_registry reg;
    init(&reg);
    zctr_spec spec = roomy;
    spec.max_slots = 1;
    zcontract_handle h = add(&reg, 1, ZCTR_DRAWER, 0, &spec);
    zinv_bag player = {.capacity = 2};
    assert(zinv_add(&player, 1, 4, 3));
    assert(zctr_open(&reg, h, actor, 0) == ZCONTRACT_OK);
    assert(zctr_step_one(&reg, h, 1.0) == ZCONTRACT_OK);
    zinv_bag before = player;
    uint64_t digest = zctr_digest(&reg);
    assert(zctr_deposit(&reg, h, actor, &player, 1, 4, 0.5) == ZCONTRACT_CAPACITY);
    assert(memcmp(&player, &before, sizeof player) == 0 && zctr_digest(&reg) == digest);
}

#include "test_corruption.h"

static uint64_t test_persistence(void)
{
    static zpers_slot image[ZCTR_SAVE_SLOTS];
    zctr_registry reg, loaded;
    init(&reg);
    init(&loaded);
    assert_rejected(&loaded, image, ZCONTRACT_NOT_FOUND);
    zcontract_handle old = add(&reg, 1, ZCTR_DRAWER, 0, &roomy);
    assert(zctr_release(&reg, old) == ZCONTRACT_OK);
    zcontract_handle fridge = add(&reg, 2, ZCTR_FRIDGE, 0, &roomy);
    zcontract_handle safe = add(&reg, 3, ZCTR_LOCKER, key, &roomy);
    zcontract_handle vacant = add(&reg, 4, ZCTR_CRATE, 0, &roomy);
    assert(zctr_release(&reg, vacant) == ZCONTRACT_OK);
    assert(zctr_open(&reg, safe, actor, key) == ZCONTRACT_OK);
    assert(zctr_save(&reg, image, ZCTR_SAVE_SLOTS, NULL, NULL) == ZCONTRACT_OK);
    assert(zctr_load(&loaded, image, ZCTR_SAVE_SLOTS) == ZCONTRACT_OK);
    assert(zctr_lock(&loaded, safe, actor, key) == ZCONTRACT_DENIED);
    assert(zctr_close(&reg, safe, actor) == ZCONTRACT_OK);
    assert(zctr_lock(&reg, safe, actor, key) == ZCONTRACT_OK);
    assert(zctr_stock(&reg, fridge, 1, 1, 1, 0.75) == ZCONTRACT_OK);
    assert(zctr_stock(&reg, fridge, 2, ZCTR_SLOTS - 1, 1, 0.5) == ZCONTRACT_OK);
    assert(zctr_open(&reg, fridge, actor, 0) == ZCONTRACT_OK);
    assert(zctr_step_one(&reg, fridge, 0.125) == ZCONTRACT_OK);
    for (uint32_t i = 0; i < ZCTR_JAM_FAILURES; ++i)
        assert(zctr_unlock(&reg, safe, actor, key + 1) == ZCONTRACT_DENIED);
    uint64_t digest = zctr_digest(&reg);
    assert(zctr_save(&reg, image, ZCTR_SAVE_SLOTS, NULL, NULL) == ZCONTRACT_OK);
    zpers_snapshot header;
    assert(zpers_load(&image[0], &header) && header.schema_version == ZCTR_SAVE_VERSION);
    const zpers_field *checksum = zpers_get(&header.record, 2);
    assert(checksum != NULL && checksum->type == ZPERS_U64 && checksum->u64 == digest);
    assert(zctr_set_ambient(&loaded, -5.0) == ZCONTRACT_OK);
    assert(zctr_load(&loaded, image, ZCTR_SAVE_SLOTS) == ZCONTRACT_OK);
    assert(zctr_digest(&loaded) == digest && loaded.ambient_c == 20.0 && zctr_count(&loaded) == 2);
    const zctr_container *c = view(&loaded, fridge);
    assert(c->holder == 0 && c->target_u == 1.0 && c->open_u == 0.3125);
    assert(c->bag.slots[ZCTR_SLOTS - 1].item_id == 2 && c->fresh[ZCTR_SLOTS - 1] == 0.5);
    assert(view(&loaded, safe)->lock == ZCTR_JAMMED);
    assert(zctr_lookup(&loaded, old, &c) == ZCONTRACT_STALE_HANDLE);
    assert(zctr_find(&loaded, 2) == fridge);
    assert(add(&loaded, 4, ZCTR_CRATE, 0, &roomy) != vacant);
    return digest;
}

static void test_validation(void)
{
    zctr_registry reg;
    init(&reg);
    zcontract_handle h = add(&reg, 1, ZCTR_DRAWER, 0, &roomy);
    uint64_t digest = zctr_digest(&reg);
    zcontract_handle untouched = h;
    zctr_spec invalid = roomy;
    invalid.max_mass_kg = INFINITY;
    assert(zctr_register(&reg, 2, ZCTR_DRAWER, 0, &invalid, &untouched) == ZCONTRACT_INVALID_ARG);
    assert(zctr_register(&reg, 2, 0, 0, &roomy, &untouched) == ZCONTRACT_OUT_OF_RANGE);
    assert(zctr_register(&reg, 1, ZCTR_DRAWER, 0, &roomy, &untouched) == ZCONTRACT_DENIED);
    assert(untouched == h && zctr_count(&reg) == 1);
    assert(zctr_open(&reg, h, 0, 0) == ZCONTRACT_INVALID_ARG);
    assert(zctr_stock(&reg, h, 1, 1, 1, NAN) == ZCONTRACT_INVALID_ARG);
    assert(zctr_stock(&reg, h, 1, 1, 1, -0.5) == ZCONTRACT_OUT_OF_RANGE);
    assert(zctr_stock(&reg, h, 99, 1, 1, 0.5) == ZCONTRACT_NOT_FOUND);
    assert(zctr_step(&reg, NAN) == ZCONTRACT_INVALID_ARG);
    assert(zctr_step_one(&reg, h, 0.0) == ZCONTRACT_INVALID_ARG);
    assert(zctr_set_ambient(&reg, INFINITY) == ZCONTRACT_INVALID_ARG);
    zinv_bag oversized = {.capacity = ZCTR_SLOTS + 1};
    assert(zctr_deposit(&reg, h, actor, &oversized, 1, 1, 0.5) == ZCONTRACT_INVALID_ARG);
    assert(zctr_load(&reg, NULL, ZCTR_SAVE_SLOTS) == ZCONTRACT_INVALID_ARG);
    assert(zctr_digest(&reg) == digest);
    assert(zctr_release(&reg, h) == ZCONTRACT_OK);
    assert(zctr_open(&reg, h, actor, 0) == ZCONTRACT_STALE_HANDLE);
    assert(add(&reg, 1, ZCTR_DRAWER, 0, &roomy) != h);
}

static void test_extreme_temperature(void)
{
    zctr_registry reg;
    const zctr_item_type food = {1, 0.5, 1.0, 1e-310};
    assert(zctr_init(&reg, &food, 1, 20.0) == ZCONTRACT_OK);
    zctr_spec spec = roomy;
    spec.setpoint_c = -DBL_MAX;
    zcontract_handle h = add(&reg, 1, ZCTR_FRIDGE, 0, &spec);
    assert(zctr_set_ambient(&reg, DBL_MAX) == ZCONTRACT_OK);
    assert(zctr_step_one(&reg, h, 1.0) == ZCONTRACT_OK);
    assert(view(&reg, h)->temp_c == -DBL_MAX);
    assert(zctr_open(&reg, h, actor, 0) == ZCONTRACT_OK);
    assert(zctr_step_one(&reg, h, 4.0) == ZCONTRACT_OK);
    assert(view(&reg, h)->temp_c == DBL_MAX);
    assert(zctr_stock(&reg, h, 1, 1, 1, 1.0) == ZCONTRACT_OK);
    assert(zctr_step_one(&reg, h, 100.0) == ZCONTRACT_OK);
    near(view(&reg, h)->fresh[0], 1.0 - (DBL_MAX / 20.0) * food.spoil_per_s * 100.0);
}

int main(void)
{
    test_motion();
    test_thermal();
    test_lock();
    test_transfer();
    test_slot_capacity();
    test_corruption();
    test_saved_state_validation();
    test_validation();
    test_extreme_temperature();
    uint64_t digest = test_persistence();
    assert(digest == UINT64_C(0xd16e65a8d8239ea6));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
