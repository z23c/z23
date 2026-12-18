/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "scenario.h"
#include <ctype.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define ZED_GOLDEN_DIGEST UINT64_C(0xdd18677679ab51c6)

static struct zed_entity before_data[ZED_TEST_CAP], after_data[ZED_TEST_CAP];
static struct zed_entity perm_before_data[ZED_TEST_CAP], perm_after_data[ZED_TEST_CAP];
static struct zed_entity result_data[ZED_TEST_CAP], inverse_data[ZED_TEST_CAP];
static struct zed_entity exact_after_data[ZED_TEST_CAP], exact_before_data[ZED_TEST_CAP];
static struct zed_entity stale_data[ZED_TEST_CAP], conflict_data[ZED_TEST_CAP];
static struct zed_entity bad_before_data[ZED_TEST_CAP], bad_after_data[ZED_TEST_CAP];
static struct zed_op ops[ZED_TEST_OPS], perm_ops[ZED_TEST_OPS];
static struct zed_op inverse_ops[ZED_TEST_OPS], short_ops[2];
static struct zed_op invalid_ops[ZED_TEST_OPS], invalid_snapshot[ZED_TEST_OPS];
static struct zed_world before, after;
static const struct zed_epsilon epsilon = {1e-6, 1e-6, 1e-6};
static uint64_t scenario_digest;

static bool utf8_prefix_valid(const char *text)
{
    const unsigned char *p = (const unsigned char *)text;
    while (*p) {
        size_t width = *p < 0x80u ? 1 : *p < 0xe0u ? 2 : *p < 0xf0u ? 3 : 4;
        for (size_t i = 1; i < width; ++i)
            if ((p[i] & 0xc0u) != 0x80u)
                return false;
        p += width;
    }
    return true;
}

static void check_operation_order(const struct zed_diff *diff)
{
    static const uint64_t ids[] = {2, 3, 4, 5, 6, 8, 9, 17, 18};
    static const enum zed_op_kind kinds[] = {
        ZED_OP_SET_MATERIAL, ZED_OP_SET_PROP, ZED_OP_REPARENT,
        ZED_OP_REMOVE_PROP, ZED_OP_REMOVE_ENTITY, ZED_OP_TRANSFORM,
        ZED_OP_TRANSFORM, ZED_OP_ADD_ENTITY, ZED_OP_ADD_ENTITY
    };
    for (size_t i = 0; i < 9; ++i) {
        assert(diff->ops[i].entity_id == ids[i]);
        assert(diff->ops[i].kind == kinds[i]);
        if (i)
            assert(zed_op_order(&diff->ops[i - 1], &diff->ops[i]) < 0);
    }
    assert(strcmp(diff->ops[1].prop_key, "occupied") == 0);
    assert(strcmp(diff->ops[3].prop_key, "bulb") == 0);
}

static void scenario_round_trip(void)
{
    make_before(&before, before_data);
    make_after(&before, &after, after_data);
    struct zed_diff diff = {.ops = ops, .op_capacity = ZED_TEST_OPS};
    assert(zed_compute_diff(&before, &after, &epsilon, &diff) == ZCONTRACT_OK);
    scenario_digest = diff.digest;
    printf("zeditdiff golden %016" PRIx64 "\n", diff.digest);
    assert(diff.total_ops == 9 && diff.returned_ops == 9 && !diff.truncated);
    assert(diff.digest == ZED_GOLDEN_DIGEST);
    assert(diff.summary.added == 2 && diff.summary.removed == 1);
    assert(diff.summary.moved == 2 && diff.summary.reparented == 1);
    assert(diff.summary.material_changes == 1 && diff.summary.prop_changes == 2);
    check_operation_order(&diff);

    struct zed_world before_perm, after_perm;
    permute_worlds(&before, &after, &before_perm, &after_perm,
                   perm_before_data, perm_after_data);
    struct zed_diff permuted = {.ops = perm_ops, .op_capacity = ZED_TEST_OPS};
    assert(zed_compute_diff(&before_perm, &after_perm, &epsilon, &permuted) ==
           ZCONTRACT_OK);
    assert(permuted.digest == diff.digest);
    check_operation_order(&permuted);
    struct zed_diff shortened = {.ops = short_ops, .op_capacity = 2};
    assert(zed_compute_diff(&before, &after, &epsilon, &shortened) == ZCONTRACT_OK);
    assert(shortened.total_ops == 9 && shortened.returned_ops == 2);
    assert(shortened.truncated && shortened.digest == diff.digest);
    assert(shortened.summary.prop_changes == 2);

    struct zed_world result = {.entities = result_data,
                               .entity_capacity = ZED_TEST_CAP};
    assert(zed_apply_diff(&before, &diff, &result) == ZCONTRACT_OK);
    assert(result.entity_count == after.entity_count);
    bool equal = false;
    assert(zed_world_equal(&after, &result, &epsilon, &equal) == ZCONTRACT_OK);
    assert(equal);
    memcpy(exact_after_data, after.entities, 17 * sizeof *exact_after_data);
    struct zed_world exact_after = {.entities = exact_after_data,
        .entity_count = 17, .entity_capacity = ZED_TEST_CAP};
    clear_noise(&before, &exact_after);
    assert(memcmp(result.entities, exact_after.entities,
                  17 * sizeof *result.entities) == 0);

    struct zed_diff inverse = {.ops = inverse_ops, .op_capacity = ZED_TEST_OPS};
    assert(zed_invert_diff(&diff, &inverse) == ZCONTRACT_OK);
    assert(inverse.total_ops == 9 && !inverse.truncated);
    assert(inverse.summary.added == 1 && inverse.summary.removed == 2);
    struct zed_diff twice = {.ops = perm_ops, .op_capacity = ZED_TEST_OPS};
    assert(zed_invert_diff(&inverse, &twice) == ZCONTRACT_OK);
    assert(twice.digest == diff.digest);
    struct zed_world recovered = {.entities = inverse_data,
                                  .entity_capacity = ZED_TEST_CAP};
    assert(zed_apply_diff(&after, &inverse, &recovered) == ZCONTRACT_OK);
    assert(zed_world_equal(&before, &recovered, &epsilon, &equal) == ZCONTRACT_OK);
    assert(equal);
    struct zed_world canonical_after = {.entities = exact_after_data,
        .entity_count = 17, .entity_capacity = ZED_TEST_CAP};
    struct zed_world exact_before = {.entities = exact_before_data,
                                     .entity_capacity = ZED_TEST_CAP};
    assert(zed_apply_diff(&canonical_after, &inverse, &exact_before) == ZCONTRACT_OK);
    assert(memcmp(exact_before.entities, before.entities,
                  16 * sizeof *before.entities) == 0);

    memcpy(stale_data, before.entities, 16 * sizeof *stale_data);
    struct zed_world stale = {.entities = stale_data, .entity_count = 16,
                              .entity_capacity = ZED_TEST_CAP};
    test_at(&stale, 8)->trs.position[0] += 1.0;
    memset(conflict_data, 0x5a, sizeof conflict_data);
    struct zed_world conflict = {.entities = conflict_data, .entity_count = 7,
                                 .entity_capacity = ZED_TEST_CAP};
    static struct zed_entity guard[ZED_TEST_CAP];
    memcpy(guard, conflict_data, sizeof guard);
    assert(zed_apply_diff(&stale, &diff, &conflict) == ZCONTRACT_OUT_OF_RANGE);
    assert(conflict.entity_count == 7);
    assert(memcmp(guard, conflict_data, sizeof guard) == 0);
}

static void json_string_byte(const char *text, size_t *index,
                             unsigned char c, bool *string)
{
    assert(c >= 0x20u);
    if (c == '\\') {
        char escape = text[++*index];
        assert(strchr("\"\\/bfnrtu", escape) != NULL);
        if (escape == 'u') {
            for (unsigned j = 0; j < 4; ++j)
                assert(isxdigit((unsigned char)text[++*index]) != 0);
        }
    } else if (c == '"') {
        *string = false;
    }
}

static bool json_lexical(const char *text)
{
    char stack[256];
    size_t depth = 0;
    bool string = false;
    for (size_t i = 0; text[i]; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (string) {
            json_string_byte(text, &i, c, &string);
            continue;
        }
        if (c == '"')
            string = true;
        else if (c == '{' || c == '[')
            stack[depth++] = (char)c;
        else if (c == '}' || c == ']') {
            assert(depth > 0);
            char open = stack[--depth];
            assert((open == '{' && c == '}') || (open == '[' && c == ']'));
        }
    }
    assert(!string && depth == 0);
    return true;
}

static void check_tiny_buffers(const struct zed_diff *diff, const char *full,
                               size_t needed, bool json)
{
    static const size_t capacities[] = {0, 1, 2, 7, 31, 95};
    for (size_t i = 0; i < sizeof capacities / sizeof capacities[0]; ++i) {
        char tiny[96];
        memset(tiny, 0x5a, sizeof tiny);
        size_t cap = capacities[i];
        size_t out_needed = 12345;
        enum zcontract_err err = json ?
            zed_format_json(diff, tiny, cap, &out_needed) :
            zed_format_human(diff, tiny, cap, &out_needed);
        assert(err == ZCONTRACT_OK && out_needed == needed);
        for (size_t j = cap; j < sizeof tiny; ++j)
            assert((unsigned char)tiny[j] == 0x5a);
        if (cap) {
            assert(memchr(tiny, '\0', cap) != NULL);
            size_t len = strlen(tiny);
            assert(len < cap && memcmp(tiny, full, len) == 0);
            assert(utf8_prefix_valid(tiny));
            if (len && tiny[len - 1] == '\\')
                assert(len >= 2 && tiny[len - 2] == '\\');
        }
    }
}

static void scenario_formatting(void)
{
    struct zed_diff diff = {.ops = ops, .op_capacity = ZED_TEST_OPS};
    assert(zed_compute_diff(&before, &after, &epsilon, &diff) == ZCONTRACT_OK);
    static char human[65536], human_again[65536], json[131072];
    size_t human_len, again_len, json_len;
    assert(zed_format_human(&diff, human, sizeof human, &human_len) == ZCONTRACT_OK);
    assert(human_len == strlen(human) && human_len > 0);
    assert(zed_format_human(&diff, human_again, sizeof human_again, &again_len) ==
           ZCONTRACT_OK);
    assert(again_len == human_len && strcmp(human, human_again) == 0);
    assert(zed_format_json(&diff, json, sizeof json, &json_len) == ZCONTRACT_OK);
    assert(json_len == strlen(json) && json_lexical(json));
    assert(strstr(json, "\"total_ops\":9") != NULL);
    assert(strstr(json, "statue \\\"hope\\\"\\n") != NULL);
    assert(strstr(json, "say \\\"hi\\\"\\n\\t caf\xc3\xa9 \\u0001") != NULL);
    assert(strstr(json, "\"old_trs\"") != NULL);
    assert(strstr(json, "\"new_parent\":3") != NULL);
    assert(strstr(json, "\"new_material\":777") != NULL);
    check_tiny_buffers(&diff, human, human_len, false);
    check_tiny_buffers(&diff, json, json_len, true);
}

enum invalid_case {
    NULL_BEFORE, NULL_AFTER, NULL_EPSILON, NULL_OUTPUT, NAN_BEFORE, NAN_AFTER,
    NAN_EPSILON, DUPLICATE_BEFORE, DUPLICATE_AFTER, ALIASED_OPS, NULL_OPS
};

static void prepare_invalid(enum invalid_case kind, const struct zed_world **pb,
                            const struct zed_world **pa,
                            const struct zed_epsilon **pe,
                            struct zed_epsilon *epsilon_copy,
                            struct zed_diff *out)
{
    switch (kind) {
    case NULL_BEFORE: *pb = NULL; break;
    case NULL_AFTER: *pa = NULL; break;
    case NULL_EPSILON: *pe = NULL; break;
    case NAN_BEFORE: bad_before_data[0].trs.position[0] = NAN; break;
    case NAN_AFTER: bad_after_data[0].trs.rotation[0] = INFINITY; break;
    case NAN_EPSILON: epsilon_copy->pos_eps = NAN; break;
    case DUPLICATE_BEFORE: bad_before_data[1].id = bad_before_data[0].id; break;
    case DUPLICATE_AFTER: bad_after_data[1].id = bad_after_data[0].id; break;
    case ALIASED_OPS: out->ops = (struct zed_op *)bad_before_data; break;
    case NULL_OPS: out->ops = NULL; break;
    default: break;
    }
}

static void scenario_validation(void)
{
    static const struct { enum invalid_case kind; enum zcontract_err error; } cases[] = {
        {NULL_BEFORE, ZCONTRACT_INVALID_ARG}, {NULL_AFTER, ZCONTRACT_INVALID_ARG},
        {NULL_EPSILON, ZCONTRACT_INVALID_ARG}, {NULL_OUTPUT, ZCONTRACT_INVALID_ARG},
        {NAN_BEFORE, ZCONTRACT_INVALID_ARG}, {NAN_AFTER, ZCONTRACT_INVALID_ARG},
        {NAN_EPSILON, ZCONTRACT_INVALID_ARG},
        {DUPLICATE_BEFORE, ZCONTRACT_OUT_OF_RANGE},
        {DUPLICATE_AFTER, ZCONTRACT_OUT_OF_RANGE},
        {ALIASED_OPS, ZCONTRACT_INVALID_ARG}, {NULL_OPS, ZCONTRACT_INVALID_ARG}
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        memcpy(bad_before_data, before.entities, sizeof bad_before_data);
        memcpy(bad_after_data, after.entities, sizeof bad_after_data);
        struct zed_world b = {.entities = bad_before_data, .entity_count = 16,
                              .entity_capacity = ZED_TEST_CAP};
        struct zed_world a = {.entities = bad_after_data, .entity_count = 17,
                              .entity_capacity = ZED_TEST_CAP};
        const struct zed_world *pb = &b, *pa = &a;
        struct zed_epsilon e = epsilon;
        const struct zed_epsilon *pe = &e;
        struct zed_diff out = {.ops = invalid_ops, .op_capacity = ZED_TEST_OPS,
            .total_ops = 77, .returned_ops = 66, .truncated = true, .digest = 123};
        memset(invalid_ops, 0x5a, sizeof invalid_ops);
        memcpy(invalid_snapshot, invalid_ops, sizeof invalid_ops);
        prepare_invalid(cases[i].kind, &pb, &pa, &pe, &e, &out);
        struct zed_diff original = out;
        struct zed_diff *destination = cases[i].kind == NULL_OUTPUT ? NULL : &out;
        assert(zed_compute_diff(pb, pa, pe, destination) == cases[i].error);
        if (destination)
            assert(memcmp(&out, &original, sizeof out) == 0);
        if (out.ops == invalid_ops)
            assert(memcmp(invalid_ops, invalid_snapshot, sizeof invalid_ops) == 0);
        assert(memcmp(bad_before_data, before.entities, 16 * sizeof *before.entities) == 0 ||
               cases[i].kind == NAN_BEFORE || cases[i].kind == DUPLICATE_BEFORE);
        assert(memcmp(bad_after_data, after.entities, 17 * sizeof *after.entities) == 0 ||
               cases[i].kind == NAN_AFTER || cases[i].kind == DUPLICATE_AFTER);
    }
    size_t needed = 999;
    char output[32];
    memset(output, 0x5a, sizeof output);
    struct zed_diff diff = {.ops = ops, .op_capacity = ZED_TEST_OPS};
    assert(zed_format_json(NULL, output, sizeof output, &needed) == ZCONTRACT_INVALID_ARG);
    assert(zed_format_json(&diff, NULL, 0, &needed) == ZCONTRACT_INVALID_ARG);
    assert(zed_format_json(&diff, output, sizeof output, NULL) == ZCONTRACT_INVALID_ARG);
    assert(needed == 999 && (unsigned char)output[0] == 0x5a);
}

static void scenario_capacity_and_aliases(void)
{
    static struct zed_entity guard[ZED_TEST_CAP];
    struct zed_diff diff = {.ops = ops, .op_capacity = ZED_TEST_OPS};
    assert(zed_compute_diff(&before, &after, &epsilon, &diff) == ZCONTRACT_OK);
    memcpy(invalid_snapshot, ops, sizeof ops);
    size_t needed = 777;
    assert(zed_format_json(&diff, (char *)ops, 32, &needed) == ZCONTRACT_INVALID_ARG);
    assert(needed == 777 && memcmp(invalid_snapshot, ops, sizeof ops) == 0);

    memset(short_ops, 0x5a, sizeof short_ops);
    memcpy(invalid_snapshot, short_ops, sizeof short_ops);
    struct zed_diff short_inverse = {.ops = short_ops, .op_capacity = 1,
        .total_ops = 88, .returned_ops = 77, .digest = 99};
    struct zed_diff inverse_original = short_inverse;
    assert(zed_invert_diff(&diff, &short_inverse) == ZCONTRACT_CAPACITY);
    assert(memcmp(&short_inverse, &inverse_original, sizeof short_inverse) == 0);
    assert(memcmp(invalid_snapshot, short_ops, sizeof short_ops) == 0);
    struct zed_diff in_place = diff;
    struct zed_diff in_place_original = in_place;
    assert(zed_invert_diff(&in_place, &in_place) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(&in_place, &in_place_original, sizeof in_place) == 0);

    memset(conflict_data, 0x5a, sizeof conflict_data);
    memcpy(guard, conflict_data, sizeof guard);
    struct zed_world short_world = {.entities = conflict_data, .entity_count = 5,
                                    .entity_capacity = 1};
    assert(zed_apply_diff(&before, &diff, &short_world) == ZCONTRACT_CAPACITY);
    assert(short_world.entity_count == 5);
    assert(memcmp(guard, conflict_data, sizeof guard) == 0);
    struct zed_diff truncated = diff;
    truncated.op_capacity = 2;
    truncated.returned_ops = 2;
    truncated.truncated = true;
    short_world.entity_capacity = ZED_TEST_CAP;
    assert(zed_apply_diff(&before, &truncated, &short_world) == ZCONTRACT_CAPACITY);
    assert(memcmp(guard, conflict_data, sizeof guard) == 0);

    memcpy(bad_before_data, before.entities, sizeof bad_before_data);
    struct zed_world source = {.entities = bad_before_data, .entity_count = 16,
                               .entity_capacity = ZED_TEST_CAP};
    struct zed_world aliased = {.entities = bad_before_data,
                                .entity_capacity = ZED_TEST_CAP};
    assert(zed_apply_diff(&source, &diff, &aliased) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(bad_before_data, before.entities, sizeof bad_before_data) == 0);
}

#include "test_prop_edges.h"

int main(void)
{
    scenario_round_trip();
    scenario_formatting();
    scenario_validation();
    scenario_capacity_and_aliases();
    scenario_prop_capacity_and_nonprop_key();
    printf("ok zeditdiff ops=9 digest=%016" PRIx64 "\n", scenario_digest);
    return 0;
}
