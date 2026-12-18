/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zmatinstance/zmatinstance.h"

static const zmi_resolved sedan_paint = {
    .pbr = {
        .base_color = {0.25f, 0.25f, 0.25f, 1.0f},
        .metallic = 0.5f, .roughness = 0.375f, .reflectance = 0.5f,
        .normal_scale = 1.0f, .ao_strength = 1.0f
    },
    .albedo_tex = UINT64_C(0x0102030405060708), .orm_tex = 13
};

struct fixture {
    zmi_pool pool;
    zmi_template templates[1];
    zmi_instance instances[9];
    zmi_override_slot overrides[10];
};

static zcontract_handle setup(struct fixture *f)
{
    zcontract_handle root;
    assert(zmi_pool_init(&f->pool, f->templates, 1, f->instances, 9,
                         f->overrides, 10) == ZCONTRACT_OK);
    assert(zmi_template_create(&f->pool, &sedan_paint, &root) == ZCONTRACT_OK);
    return root;
}

static zcontract_handle child(zmi_pool *pool, zcontract_handle parent)
{
    zcontract_handle handle;
    assert(zmi_instance_create(pool, parent, &handle) == ZCONTRACT_OK);
    return handle;
}

static zmi_resolved resolve(const zmi_pool *pool, zcontract_handle handle)
{
    zmi_resolved result;
    assert(zmi_resolve(pool, handle, &result) == ZCONTRACT_OK);
    assert(zmat_pbr_validate(&result.pbr));
    return result;
}

static uint64_t fleet(void)
{
    struct fixture f;
    zcontract_handle root = setup(&f);
    zcontract_handle taxi_variant = child(&f.pool, root);
    zcontract_handle worn_taxi = child(&f.pool, taxi_variant);
    zmi_resolved taxi = {.pbr.base_color = {0.75f, 0.5f, 0.25f, 1.0f}};
    zmi_resolved wear = {.pbr.roughness = 0.75f};
    assert(zmi_set_overrides(&f.pool, taxi_variant, ZMI_BASE_COLOR, &taxi) == ZCONTRACT_OK);
    assert(zmi_set_overrides(&f.pool, worn_taxi, ZMI_ROUGHNESS, &wear) == ZCONTRACT_OK);
    assert(f.pool.overrides_available == 8);

    zmi_resolved updated = sedan_paint;
    updated.pbr.reflectance = 0.875f;
    assert(zmi_template_update(&f.pool, root, &updated) == ZCONTRACT_OK);
    assert(f.pool.template_epoch == 1);
    assert(resolve(&f.pool, taxi_variant).pbr.reflectance == 0.875f);

    zmi_resolved result = resolve(&f.pool, worn_taxi);
    assert(result.pbr.reflectance == 0.875f);
    assert(result.pbr.roughness == 0.75f);
    assert(memcmp(result.pbr.base_color, taxi.pbr.base_color, sizeof taxi.pbr.base_color) == 0);
    assert(zmi_clear_override(&f.pool, worn_taxi, ZMI_ROUGHNESS) == ZCONTRACT_OK);
    result = resolve(&f.pool, worn_taxi);
    assert(result.pbr.roughness == sedan_paint.pbr.roughness);
    assert(f.pool.overrides_available == 9);

    uint64_t hash, key;
    assert(zmi_content_hash(&result, &hash) == ZCONTRACT_OK);
    assert(zmi_sort_key(&f.pool, worn_taxi, &key) == ZCONTRACT_OK);
    assert(key == hash);
    assert(hash == UINT64_C(0x96024b7b26aa1e1d));
    return hash;
}

static void expect_dirty(zmi_pool *pool, zmi_dirty_list *list,
                         const zcontract_handle *expected, size_t count)
{
    assert(zmi_collect_dirty(pool, list) == ZCONTRACT_OK);
    assert(list->count == count);
    for (size_t i = 0; i < count; ++i)
        assert(list->handles[i] == expected[i]);
}

static void dirty_and_reuse(void)
{
    struct fixture f, before;
    zcontract_handle root = setup(&f);
    zcontract_handle a = child(&f.pool, root), b = child(&f.pool, a);
    zcontract_handle c = child(&f.pool, root);
    uint64_t a_key, b_key;
    assert(zmi_sort_key(&f.pool, a, &a_key) == ZCONTRACT_OK);
    assert(zmi_sort_key(&f.pool, b, &b_key) == ZCONTRACT_OK);
    assert(a_key == b_key);

    zcontract_handle items[3] = {0};
    zmi_dirty_list list = {.handles = items, .capacity = 2, .count = 1};
    memcpy(&before, &f, sizeof f);
    assert(zmi_collect_dirty(&f.pool, &list) == ZCONTRACT_CAPACITY);
    assert(list.count == 1 && !items[0] && !items[1] && !items[2]);
    assert(memcmp(&before, &f, sizeof f) == 0);
    list.capacity = 3;
    expect_dirty(&f.pool, &list, (zcontract_handle[]){a, b, c}, 3);

    /* A same-valued override shields this branch from a later update. */
    assert(zmi_set_overrides(&f.pool, a, ZMI_ROUGHNESS, &sedan_paint) == ZCONTRACT_OK);
    expect_dirty(&f.pool, &list, NULL, 0);
    zmi_resolved updated = sedan_paint;
    updated.pbr.roughness = 0.125f;
    assert(zmi_template_update(&f.pool, root, &updated) == ZCONTRACT_OK);
    expect_dirty(&f.pool, &list, &c, 1);
    assert(resolve(&f.pool, b).pbr.roughness == sedan_paint.pbr.roughness);
    assert(zmi_clear_override(&f.pool, a, ZMI_ROUGHNESS) == ZCONTRACT_OK);
    expect_dirty(&f.pool, &list, (zcontract_handle[]){a, b}, 2);
    assert(resolve(&f.pool, b).pbr.roughness == 0.125f);
    expect_dirty(&f.pool, &list, NULL, 0);

    memcpy(&before, &f, sizeof f);
    assert(zmi_template_destroy(&f.pool, root) == ZCONTRACT_DENIED);
    assert(zmi_instance_destroy(&f.pool, a) == ZCONTRACT_DENIED);
    assert(memcmp(&before, &f, sizeof f) == 0);
    assert(zmi_instance_destroy(&f.pool, b) == ZCONTRACT_OK);
    zcontract_handle replacement = child(&f.pool, a);
    assert(replacement != b);
    assert(zcontract_handle_unpack(replacement).index == zcontract_handle_unpack(b).index);
    memcpy(&before, &f, sizeof f);
    zmi_resolved out = updated;
    assert(zmi_resolve(&f.pool, b, &out) == ZCONTRACT_STALE_HANDLE);
    assert(zmi_instance_destroy(&f.pool, b) == ZCONTRACT_STALE_HANDLE);
    assert(memcmp(&before, &f, sizeof f) == 0);
    assert(zmi_instance_destroy(&f.pool, replacement) == ZCONTRACT_OK);
    assert(zmi_instance_destroy(&f.pool, a) == ZCONTRACT_OK);
    assert(zmi_instance_destroy(&f.pool, c) == ZCONTRACT_OK);
    assert(zmi_template_destroy(&f.pool, root) == ZCONTRACT_OK);
    zcontract_handle next_root;
    assert(zmi_template_create(&f.pool, &sedan_paint, &next_root) == ZCONTRACT_OK);
    assert(next_root != root);
    assert(zmi_template_update(&f.pool, root, &updated) == ZCONTRACT_STALE_HANDLE);
}

static void all_fields(void)
{
    struct fixture f, before;
    zcontract_handle root = setup(&f);
    zcontract_handle a = child(&f.pool, root), b = child(&f.pool, a);
    const zmi_resolved values = {
        .pbr = {
            .base_color = {0.5f, 0.5f, 0.75f, 0.25f}, .emissive = {0.25f, 0.5f, 0.75f},
            .metallic = 0.75f, .roughness = 0.25f, .reflectance = 0.25f,
            .normal_scale = 2.0f, .ao_strength = 0.5f
        },
        .albedo_tex = 0, .normal_tex = UINT64_MAX, .orm_tex = 7
    };
    assert(zmi_set_overrides(&f.pool, a, ZMI_ALL, &values) == ZCONTRACT_OK);
    uint64_t key, expected, root_key;
    assert(zmi_content_hash(&values, &expected) == ZCONTRACT_OK);
    assert(zmi_sort_key(&f.pool, b, &key) == ZCONTRACT_OK && key == expected);
    assert(zmi_content_hash(&sedan_paint, &root_key) == ZCONTRACT_OK && key != root_key);
    memcpy(&before, &f, sizeof f);
    assert(zmi_set_overrides(&f.pool, b, ZMI_ROUGHNESS, &values) == ZCONTRACT_CAPACITY);
    assert(memcmp(&before, &f, sizeof f) == 0);
    for (uint16_t bit = 1; bit <= ZMI_ORM_TEX; bit <<= 1)
        assert(zmi_clear_override(&f.pool, a, bit) == ZCONTRACT_OK);
    assert(f.pool.overrides_available == 10);
    assert(zmi_sort_key(&f.pool, b, &key) == ZCONTRACT_OK && key == root_key);
    zmi_resolved equivalent = sedan_paint;
    equivalent.pbr.emissive[0] = -0.0f;
    assert(zmi_content_hash(&equivalent, &key) == ZCONTRACT_OK && key == root_key);
}

static void invalid_values(struct fixture *f, zcontract_handle root, zcontract_handle instance)
{
    const struct {
        uint16_t field;
        zmi_resolved values;
    } cases[] = {
        {ZMI_BASE_COLOR, {.pbr.base_color = {NAN}}},
        {ZMI_ROUGHNESS, {.pbr.roughness = 1.5f}},
        {ZMI_ROUGHNESS, {.pbr.roughness = -0.25f}},
        {ZMI_NORMAL_SCALE, {.pbr.normal_scale = INFINITY}},
        {ZMI_EMISSIVE, {.pbr.emissive = {-0.5f}}}
    };
    struct fixture before;
    memcpy(&before, f, sizeof before);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        assert(zmi_template_update(&f->pool, root, &cases[i].values) == ZCONTRACT_OUT_OF_RANGE);
        assert(zmi_set_overrides(&f->pool, instance, cases[i].field,
                                 &cases[i].values) == ZCONTRACT_OUT_OF_RANGE);
        assert(memcmp(&before, f, sizeof before) == 0);
    }
}

static void invalid_links(struct fixture *f, zcontract_handle root, zcontract_handle deepest)
{
    struct fixture before;
    memcpy(&before, f, sizeof before);
    zcontract_handle out = root;
    struct zcontract_parts parts = zcontract_handle_unpack(deepest);
    zcontract_handle next_slot = zcontract_handle_pack(parts.index + 1, 1, parts.type_tag);
    const struct {
        zcontract_handle parent;
        enum zcontract_err error;
    } cases[] = {
        {deepest, ZCONTRACT_DENIED},
        {0, ZCONTRACT_STALE_HANDLE},
        {next_slot, ZCONTRACT_STALE_HANDLE}
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        assert(zmi_instance_create(&f->pool, cases[i].parent, &out) == cases[i].error);
        assert(out == root && memcmp(&before, f, sizeof before) == 0);
    }
    assert(zmi_instance_create(&f->pool, root, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zmi_clear_override(&f->pool, deepest, ZMI_ROUGHNESS | ZMI_EMISSIVE) ==
           ZCONTRACT_INVALID_ARG);
    assert(zmi_resolve(&f->pool, deepest, NULL) == ZCONTRACT_INVALID_ARG);
    zmi_resolved state;
    unsigned char saved[sizeof state];
    memset(&state, 0xa5, sizeof state);
    memcpy(saved, &state, sizeof state);
    assert(zmi_resolve(&f->pool, root, &state) == ZCONTRACT_STALE_HANDLE);
    assert(memcmp(saved, &state, sizeof state) == 0);
    assert(zmi_template_create(&f->pool, &sedan_paint, &out) == ZCONTRACT_CAPACITY);
    assert(out == root && memcmp(&before, f, sizeof before) == 0);
}

static void fail_closed(void)
{
    struct fixture f;
    zcontract_handle root = setup(&f);
    zcontract_handle instance = child(&f.pool, root);
    invalid_values(&f, root, instance);
    zcontract_handle deepest = instance;
    for (unsigned depth = 1; depth < ZMI_MAX_DEPTH; ++depth)
        deepest = child(&f.pool, deepest);
    assert(resolve(&f.pool, deepest).pbr.metallic == sedan_paint.pbr.metallic);
    invalid_links(&f, root, deepest);
    (void)child(&f.pool, root);
    struct fixture before;
    memcpy(&before, &f, sizeof before);
    assert(zmi_instance_create(&f.pool, root, &instance) == ZCONTRACT_CAPACITY);
    assert(memcmp(&before, &f, sizeof before) == 0);
}

int main(void)
{
    uint64_t digest = fleet();
    dirty_and_reuse();
    all_fields();
    fail_closed();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
