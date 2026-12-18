/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZED_TEST_PROP_EDGES_H
#define ZED_TEST_PROP_EDGES_H

static struct zed_property make_int_prop(const char *key, int64_t val)
{
    struct zed_property p = {0};
    size_t len = strlen(key);
    assert(len < ZED_PROP_KEY_CAPACITY);
    memcpy(p.key, key, len + 1);
    p.type = ZSCENE_PROP_I64;
    p.value.i64 = val;
    return p;
}

static void scenario_prop_capacity_and_nonprop_key(void)
{
    struct zed_entity src = before.entities[0];
    src.parent_id = ZED_ROOT_ID;
    src.prop_count = 0;
    memset(src.props, 0, sizeof src.props);
    for (uint32_t i = 0; i < ZED_PROPS_PER_ENTITY; ++i) {
        char key[8];
        (void)snprintf(key, sizeof key, "p%02u", i + 1u);
        src.props[src.prop_count++] = make_int_prop(key, (int64_t)i);
    }
    struct zed_entity dst = src;
    dst.props[ZED_PROPS_PER_ENTITY - 1u] = make_int_prop("a00", 99);
    struct zed_entity b_buf[1] = {src};
    struct zed_entity a_buf[1] = {dst};
    struct zed_entity out_buf[1] = {0};
    struct zed_world wb = {.entities = b_buf, .entity_count = 1, .entity_capacity = 1};
    struct zed_world wa = {.entities = a_buf, .entity_count = 1, .entity_capacity = 1};
    struct zed_world wo = {.entities = out_buf, .entity_count = 0, .entity_capacity = 1};
    struct zed_op prop_ops[4];
    struct zed_diff d = {.ops = prop_ops, .op_capacity = 4};
    assert(zed_compute_diff(&wb, &wa, &epsilon, &d) == ZCONTRACT_OK);
    assert(d.returned_ops == 2);
    assert(zed_apply_diff(&wb, &d, &wo) == ZCONTRACT_OK);
    assert(wo.entity_count == 1 && wo.entities[0].prop_count == ZED_PROPS_PER_ENTITY);
    assert(strcmp(wo.entities[0].props[0].key, "a00") == 0);

    /* 15-prop entity adding 2 new props must fail closed with CAPACITY. */
    struct zed_entity e14 = src;
    e14.prop_count = 14;
    memset(&e14.props[14], 0, 2 * sizeof e14.props[14]);
    struct zed_entity e16 = e14;
    e16.props[14] = make_int_prop("q01", 1);
    e16.props[15] = make_int_prop("q02", 2);
    e16.prop_count = 16;
    struct zed_entity e14_buf[1] = {e14};
    struct zed_entity e16_buf[1] = {e16};
    struct zed_world w14 = {.entities = e14_buf, .entity_count = 1, .entity_capacity = 1};
    struct zed_world w16 = {.entities = e16_buf, .entity_count = 1, .entity_capacity = 1};
    struct zed_op over_ops[4];
    struct zed_diff over = {.ops = over_ops, .op_capacity = 4};
    assert(zed_compute_diff(&w14, &w16, &epsilon, &over) == ZCONTRACT_OK);
    assert(over.returned_ops == 2);
    struct zed_entity e15 = src;
    e15.prop_count = 15;
    memset(&e15.props[15], 0, sizeof e15.props[15]);
    struct zed_entity e15_buf[1] = {e15};
    struct zed_world w15 = {.entities = e15_buf, .entity_count = 1, .entity_capacity = 1};
    memset(out_buf, 0x5a, sizeof out_buf);
    struct zed_entity guard_e = out_buf[0];
    wo.entity_count = 0;
    assert(zed_apply_diff(&w15, &over, &wo) == ZCONTRACT_CAPACITY);
    assert(memcmp(&out_buf[0], &guard_e, sizeof guard_e) == 0);

    /* Non-prop op carrying non-empty prop_key must fail closed with CORRUPT. */
    struct zed_entity e_mat = e15;
    e_mat.material_id += 1u;
    struct zed_entity em_buf[1] = {e_mat};
    struct zed_world wm = {.entities = em_buf, .entity_count = 1, .entity_capacity = 1};
    struct zed_op mat_ops[2];
    struct zed_diff bad_d = {.ops = mat_ops, .op_capacity = 2};
    assert(zed_compute_diff(&w15, &wm, &epsilon, &bad_d) == ZCONTRACT_OK);
    assert(bad_d.returned_ops == 1 && bad_d.ops[0].kind == ZED_OP_SET_MATERIAL);
    memcpy(bad_d.ops[0].prop_key, "stray", 6);
    assert(zed_apply_diff(&w15, &bad_d, &wo) == ZCONTRACT_CORRUPT);
    assert(memcmp(&out_buf[0], &guard_e, sizeof guard_e) == 0);
}

#endif
