/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCTR_TEST_CORRUPTION_H
#define ZCTR_TEST_CORRUPTION_H

struct backing {
    zpers_slot *slots;
    size_t calls, max_writes;
};

static bool write_backing(void *context, unsigned bank, size_t offset,
                          const uint8_t *data, size_t length)
{
    struct backing *backing = context;
    assert(bank < 2 && offset < ZPERS_BANK && length <= ZPERS_BANK - offset && data != NULL);
    size_t call = backing->calls++;
    if (call >= backing->max_writes) return false;
    size_t slot = (call / 3 + 1) % ZCTR_SAVE_SLOTS;
    memcpy(backing->slots[slot].bank[bank] + offset, data, length);
    return true;
}

static void assert_rejected(zctr_registry *reg, const zpers_slot *image, enum zcontract_err error)
{
    unsigned char before[sizeof *reg];
    memcpy(before, reg, sizeof before);
    assert(zctr_load(reg, image, ZCTR_SAVE_SLOTS) == error);
    assert(memcmp(before, reg, sizeof before) == 0);
}

static void test_corruption(void)
{
    static zpers_slot image[ZCTR_SAVE_SLOTS], bad[ZCTR_SAVE_SLOTS];
    zctr_registry reg, loaded;
    init(&reg);
    init(&loaded);
    zcontract_handle h = add(&reg, 1, ZCTR_DRAWER, 0, &roomy);
    assert(zctr_stock(&reg, h, 1, 1, 1, 0.5) == ZCONTRACT_OK);
    zcontract_handle kept = add(&loaded, 9, ZCTR_CABINET, 0, &roomy);
    assert(zctr_open(&loaded, kept, actor, 0) == ZCONTRACT_OK);
    struct backing backing = {bad, 0, 3 * ZCTR_SAVE_SLOTS};
    assert(zctr_save(&reg, image, ZCTR_SAVE_SLOTS, write_backing, &backing) == ZCONTRACT_OK);
    assert(backing.calls == 3 * ZCTR_SAVE_SLOTS && memcmp(bad, image, sizeof bad) == 0);
    bad[2].bank[0][32] ^= 1u;
    assert_rejected(&loaded, bad, ZCONTRACT_CORRUPT);

    zpers_snapshot snapshot;
    assert(zpers_load(&image[0], &snapshot));
    memcpy(bad, image, sizeof bad);
    assert(zpers_commit(&bad[0], ZCTR_SAVE_VERSION + 1, &snapshot.record, NULL, NULL));
    assert_rejected(&loaded, bad, ZCONTRACT_CORRUPT);

    zctr_registry mismatched;
    assert(zctr_init(&mismatched, catalog + 1, 1, 20.0) == ZCONTRACT_OK);
    assert_rejected(&mismatched, image, ZCONTRACT_CORRUPT);

    memcpy(bad, image, sizeof bad);
    assert(zctr_set_ambient(&reg, 25.0) == ZCONTRACT_OK);
    assert(zctr_step(&reg, 4.0) == ZCONTRACT_OK);
    backing = (struct backing){.max_writes = 3 * (ZCTR_SAVE_SLOTS - 1), .slots = image};
    assert(zctr_save(&reg, bad, ZCTR_SAVE_SLOTS, write_backing, &backing) == ZCONTRACT_DEVICE_LOST);
    assert(backing.calls == 3 * (ZCTR_SAVE_SLOTS - 1) + 1);
    assert_rejected(&loaded, image, ZCONTRACT_CORRUPT);
    assert(zctr_save(&reg, bad, ZCTR_SAVE_SLOTS, NULL, NULL) == ZCONTRACT_OK);
    assert(zctr_load(&loaded, bad, ZCTR_SAVE_SLOTS) == ZCONTRACT_OK);
    assert(zctr_digest(&loaded) == zctr_digest(&reg));
}

static void assert_invalid_saved_state(const zctr_registry *reg, zctr_registry *loaded)
{
    static zpers_slot image[ZCTR_SAVE_SLOTS];
    assert(zctr_save(reg, image, ZCTR_SAVE_SLOTS, NULL, NULL) == ZCONTRACT_OK);
    assert_rejected(loaded, image, ZCONTRACT_CORRUPT);
}

static void test_saved_state_validation(void)
{
    zctr_registry reg, loaded;
    init(&reg);
    init(&loaded);
    zcontract_handle drawer = add(&reg, 1, ZCTR_DRAWER, 0, &roomy);
    zcontract_handle locker = add(&reg, 2, ZCTR_LOCKER, key, &roomy);
    assert(zctr_stock(&reg, drawer, 1, 1, 1, 0.5) == ZCONTRACT_OK);
    zcontract_handle kept = add(&loaded, 9, ZCTR_CABINET, 0, &roomy);
    assert(zctr_open(&loaded, kept, actor, 0) == ZCONTRACT_OK);

    zctr_container *c = &reg.containers[zcontract_handle_unpack(drawer).index];
    zctr_container *safe = &reg.containers[zcontract_handle_unpack(locker).index];
    c->open_u = 2.0;
    assert_invalid_saved_state(&reg, &loaded);
    c->open_u = 0.0;

    safe->lock = ZCTR_JAMMED;
    safe->fails = 1;
    assert_invalid_saved_state(&reg, &loaded);
    safe->lock = ZCTR_LOCKED;
    safe->fails = 0;

    safe->world_id = c->world_id;
    assert_invalid_saved_state(&reg, &loaded);
    safe->world_id = 2;

    c->bag.slots[0].qty = 2;
    assert_invalid_saved_state(&reg, &loaded);
    c->bag.slots[0].qty = 1;

    c->max_mass_kg = 0.25;
    assert_invalid_saved_state(&reg, &loaded);
    c->max_mass_kg = roomy.max_mass_kg;

    c->max_volume_l = 0.5;
    assert_invalid_saved_state(&reg, &loaded);
}

#endif
