/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zscene born-red suite and 10,000-node scale benchmark. */

#include "zscene/zscene.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int failures;

static void check(int line, bool condition)
{
    if (!condition) {
        fprintf(stderr, "FAIL %s:%d\n", __FILE__, line);
        failures++;
    }
}

static unsigned char storage[262144];

static bool init_scene(struct zscene *s, void *mem, size_t cap,
                       uint32_t nodes, uint32_t props, uint32_t undo)
{
    size_t needed = zscene_bytes_needed(nodes, props, undo);
    check(__LINE__, needed != 0 && needed <= cap);
    if (!needed || needed > cap)
        return false;
    bool initialized = zscene_init(s, mem, needed, nodes, props, undo);
    check(__LINE__, initialized);
    return initialized;
}

static bool set_local(struct zscene *s, zscene_node_t node,
                      const float pos[3], const float rot[4],
                      const float scale[3])
{
    static const float identity[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    static const float unit[3] = {1.0f, 1.0f, 1.0f};
    return zscene_node_set_local_trs(s, node, pos, rot ? rot : identity,
                                     scale ? scale : unit);
}

static void check_close(float actual, float expected)
{
    if (fabsf(actual - expected) > 0.0001f)
        fprintf(stderr, "value mismatch: actual=%.9g expected=%.9g\n",
                (double)actual, (double)expected);
    check(__LINE__, fabsf(actual - expected) <= 0.0001f);
}

static void check_world(struct zscene *s, zscene_node_t node,
                        const float expected[3])
{
    float pos[3], rot[4], scale[3];
    check(__LINE__, zscene_node_get_world_trs(s, node, pos, rot, scale));
    for (size_t i = 0; i < 3; i++)
        check_close(pos[i], expected[i]);
}

static void check_local_pos(struct zscene *s, zscene_node_t node,
                            const float expected[3])
{
    float pos[3], rot[4], scale[3];
    check(__LINE__, zscene_node_get_local_trs(s, node, pos, rot, scale));
    for (size_t i = 0; i < 3; i++)
        check(__LINE__, pos[i] == expected[i]);
}

static union zscene_prop_value bool_value(bool value)
{
    union zscene_prop_value v = {.boolean = value};
    return v;
}

static union zscene_prop_value i64_value(int64_t value)
{
    union zscene_prop_value v = {.i64 = value};
    return v;
}

static union zscene_prop_value f32_value(float value)
{
    union zscene_prop_value v = {.f32 = value};
    return v;
}

static union zscene_prop_value str_value(const char *value)
{
    union zscene_prop_value v = {0};
    memcpy(v.str, value, strlen(value) + 1u);
    return v;
}

static void test_init(void)
{
    struct zscene s;
    size_t needed = zscene_bytes_needed(4, 4, 4);
    check(__LINE__, needed > 0);
    check(__LINE__, zscene_bytes_needed(0, 4, 4) == 0);
    check(__LINE__, !zscene_init(NULL, storage, needed, 4, 4, 4));
    check(__LINE__, !zscene_init(&s, NULL, needed, 4, 4, 4));
    check(__LINE__, !zscene_init(&s, storage, needed / 2u, 4, 4, 4));
    check(__LINE__, zscene_init(&s, storage + 1u, needed, 4, 4, 4));
    check(__LINE__, zscene_node_count(&s) == 0);
    check(__LINE__, zscene_node_count(NULL) == 0);
    char json[32];
    size_t len = 99;
    check(__LINE__, zscene_inspect_json(&s, ZSCENE_NODE_NULL, json, sizeof(json), &len));
    check(__LINE__, len == strlen("{\"roots\":[]}"));
    check(__LINE__, strcmp(json, "{\"roots\":[]}") == 0);
}

static void test_generational_handles(void)
{
    struct zscene s;
    if (!init_scene(&s, storage, sizeof(storage), 4, 4, 8))
        return;
    check(__LINE__, zscene_node_create(&s, NULL, ZSCENE_NODE_NULL) == ZSCENE_NODE_NULL);
    check(__LINE__, zscene_node_create(&s, "", ZSCENE_NODE_NULL) == ZSCENE_NODE_NULL);
    check(__LINE__, zscene_node_create(&s, "bad\n", ZSCENE_NODE_NULL) == ZSCENE_NODE_NULL);
    zscene_node_t root = zscene_node_create(&s, "root", ZSCENE_NODE_NULL);
    zscene_node_t child = zscene_node_create(&s, "child", root);
    check(__LINE__, root != ZSCENE_NODE_NULL && child != ZSCENE_NODE_NULL);
    check(__LINE__, zscene_node_create(&s, "orphan", UINT64_MAX) == ZSCENE_NODE_NULL);
    check(__LINE__, zscene_node_count(&s) == 2);
    check(__LINE__, strcmp(zscene_node_name(&s, root), "root") == 0);
    check(__LINE__, zscene_node_name(&s, UINT64_MAX) == NULL);
    union zscene_prop_value v = i64_value(9);
    check(__LINE__, zscene_prop_set(&s, child, "value", ZSCENE_PROP_I64, &v));
    check(__LINE__, zscene_node_destroy(&s, child));
    check(__LINE__, !zscene_node_destroy(&s, child));
    check(__LINE__, !zscene_node_exists(&s, child));
    check(__LINE__, !zscene_node_reparent(&s, child, root));
    zscene_node_t replacement = zscene_node_create(&s, "replacement", root);
    check(__LINE__, replacement != ZSCENE_NODE_NULL);
    check(__LINE__, (uint32_t)replacement == (uint32_t)child);
    check(__LINE__, (uint32_t)(replacement >> 32) != (uint32_t)(child >> 32));
    check(__LINE__, !zscene_prop_set(&s, child, "stale", ZSCENE_PROP_I64, &v));
    v = i64_value(10);
    check(__LINE__, zscene_prop_set(&s, replacement, "value", ZSCENE_PROP_I64, &v));
    zscene_node_t grandchild = zscene_node_create(&s, "grandchild", replacement);
    check(__LINE__, grandchild != ZSCENE_NODE_NULL);
    check(__LINE__, zscene_node_destroy(&s, replacement));
    check(__LINE__, !zscene_node_exists(&s, grandchild));
    check(__LINE__, zscene_node_count(&s) == 1);
}

static void test_generation_retirement(void)
{
    struct zscene s;
    if (!init_scene(&s, storage, sizeof(storage), 2, 0, 0))
        return;
    uint32_t generation = UINT32_MAX - 1u;
    /* Generation is the first field in the private node slot; seed it by bytes. */
    memcpy(s.nodes, &generation, sizeof(generation));
    zscene_node_t retired = zscene_node_create(&s, "retired", ZSCENE_NODE_NULL);
    check(__LINE__, retired != ZSCENE_NODE_NULL);
    check(__LINE__, (uint32_t)(retired >> 32) == UINT32_MAX);
    check(__LINE__, zscene_node_destroy(&s, retired));
    check(__LINE__, !zscene_node_exists(&s, retired));
    generation = UINT32_MAX;
    memcpy(&generation, s.nodes, sizeof(generation));
    check(__LINE__, generation == 0);
    zscene_node_t survivor = zscene_node_create(&s, "survivor", ZSCENE_NODE_NULL);
    check(__LINE__, survivor != ZSCENE_NODE_NULL);
    check(__LINE__, (uint32_t)survivor == 1);
    check(__LINE__, zscene_node_create(&s, "full", ZSCENE_NODE_NULL) ==
                    ZSCENE_NODE_NULL);
    check(__LINE__, zscene_node_destroy(&s, survivor));
    zscene_node_t recycled = zscene_node_create(&s, "recycled", ZSCENE_NODE_NULL);
    check(__LINE__, recycled != ZSCENE_NODE_NULL);
    check(__LINE__, (uint32_t)recycled == 1);
    check(__LINE__, (uint32_t)(recycled >> 32) == 3);
}

static void test_hierarchy_and_cycles(void)
{
    struct zscene s;
    enum { depth = 64 };
    zscene_node_t nodes[depth];
    if (!init_scene(&s, storage, sizeof(storage), depth, 0, 32))
        return;
    nodes[0] = zscene_node_create(&s, "root", ZSCENE_NODE_NULL);
    check(__LINE__, nodes[0] != ZSCENE_NODE_NULL);
    for (uint32_t i = 1; i < depth; i++) {
        char name[32];
        check(__LINE__, snprintf(name, sizeof(name), "n%u", i) > 0);
        nodes[i] = zscene_node_create(&s, name, nodes[i - 1u]);
        check(__LINE__, nodes[i] != ZSCENE_NODE_NULL);
    }
    check(__LINE__, zscene_node_count(&s) == depth);
    check(__LINE__, zscene_update_world_transforms(&s));
    char before[32768];
    size_t before_len;
    check(__LINE__, zscene_inspect_json(&s, nodes[20], before, sizeof(before), &before_len));
    check(__LINE__, !zscene_node_reparent(&s, nodes[0], nodes[depth - 1]));
    check(__LINE__, !zscene_node_reparent(&s, nodes[20], nodes[60]));
    check(__LINE__, !zscene_node_reparent(&s, nodes[20], nodes[20]));
    check(__LINE__, !zscene_node_reparent(&s, UINT64_MAX, nodes[0]));
    check(__LINE__, !zscene_node_reparent(&s, nodes[20], UINT64_MAX));
    char after[32768];
    size_t after_len;
    check(__LINE__, zscene_inspect_json(&s, nodes[20], after, sizeof(after), &after_len));
    check(__LINE__, after_len == before_len && strcmp(after, before) == 0);
    check(__LINE__, zscene_node_parent(&s, nodes[20]) == nodes[19]);
    check(__LINE__, zscene_node_reparent(&s, nodes[depth - 1], nodes[0]));
    check(__LINE__, zscene_node_parent(&s, nodes[depth - 1]) == nodes[0]);
    check(__LINE__, zscene_node_reparent(&s, nodes[40], ZSCENE_NODE_NULL));
    check(__LINE__, zscene_node_parent(&s, nodes[40]) == ZSCENE_NODE_NULL);
    check(__LINE__, zscene_node_first_child(&s, nodes[40]) == nodes[41]);
    check(__LINE__, zscene_node_next_sibling(&s, nodes[0]) == nodes[40]);
    check(__LINE__, zscene_update_world_transforms(&s));
    check(__LINE__, zscene_node_destroy(&s, nodes[0]));
    check(__LINE__, zscene_node_count(&s) == 23);
    check(__LINE__, zscene_node_exists(&s, nodes[40]));
    check(__LINE__, zscene_node_exists(&s, nodes[41]));
    check(__LINE__, zscene_node_exists(&s, nodes[62]));
    check(__LINE__, !zscene_node_exists(&s, nodes[39]));
    check(__LINE__, !zscene_node_exists(&s, nodes[depth - 1]));
    check(__LINE__, zscene_inspect_json(&s, ZSCENE_NODE_NULL, after, sizeof(after), &after_len));
    check(__LINE__, strstr(after, "\"name\":\"n40\"") != NULL);
    check(__LINE__, zscene_update_world_transforms(&s));
}

static void test_transforms(void)
{
    struct zscene s;
    if (!init_scene(&s, storage, sizeof(storage), 4, 0, 16))
        return;
    zscene_node_t root = zscene_node_create(&s, "root", ZSCENE_NODE_NULL);
    zscene_node_t child = zscene_node_create(&s, "child", root);
    zscene_node_t grandchild = zscene_node_create(&s, "grandchild", child);
    const float root_pos[3] = {10.0f, 1.0f, -2.0f};
    const float root_rot[4] = {0.0f, 0.0f, 0.70710678f, 0.70710678f};
    const float root_scale[3] = {2.0f, 3.0f, 4.0f};
    const float child_pos[3] = {1.0f, 0.0f, 0.0f};
    const float grandchild_pos[3] = {0.0f, 1.0f, 0.0f};
    const float grandchild_scale[3] = {0.5f, 2.0f, 1.0f};
    check(__LINE__, set_local(&s, root, root_pos, root_rot, root_scale));
    check(__LINE__, set_local(&s, child, child_pos, NULL, NULL));
    check(__LINE__, set_local(&s, grandchild, grandchild_pos, NULL, grandchild_scale));
    check(__LINE__, zscene_update_world_transforms(&s));
    const float child_world[3] = {10.0f, 3.0f, -2.0f};
    const float grandchild_world[3] = {7.0f, 3.0f, -2.0f};
    check_world(&s, child, child_world);
    check_world(&s, grandchild, grandchild_world);
    float pos[3], rot[4], scale[3];
    check(__LINE__, zscene_node_get_world_trs(&s, child, pos, rot, scale));
    check_close(rot[2], root_rot[2]);
    check_close(rot[3], root_rot[3]);
    check(__LINE__, zscene_node_get_world_trs(&s, grandchild, pos, rot, scale));
    check_close(scale[0], 1.0f);
    check_close(scale[1], 6.0f);
    check_close(scale[2], 4.0f);
    const float moved[3] = {20.0f, 1.0f, -2.0f};
    check(__LINE__, set_local(&s, root, moved, root_rot, root_scale));
    check(__LINE__, zscene_update_world_transforms(&s));
    const float moved_child[3] = {20.0f, 3.0f, -2.0f};
    const float moved_grandchild[3] = {17.0f, 3.0f, -2.0f};
    check_world(&s, child, moved_child);
    check_world(&s, grandchild, moved_grandchild);
    const float zero[3] = {0.0f, 0.0f, 0.0f};
    const float zero_quat[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    check(__LINE__, !set_local(&s, root, zero, zero_quat, NULL));
    check_local_pos(&s, root, moved);
    float bad_pos[3] = {1.0f, NAN, 2.0f};
    check(__LINE__, !set_local(&s, root, bad_pos, NULL, NULL));
    bad_pos[1] = INFINITY;
    check(__LINE__, !set_local(&s, root, bad_pos, NULL, NULL));
    float bad_rot[4] = {0.0f, 0.0f, -INFINITY, 1.0f};
    check(__LINE__, !set_local(&s, root, zero, bad_rot, NULL));
    float bad_scale[3] = {1.0f, NAN, 1.0f};
    check(__LINE__, !set_local(&s, root, zero, NULL, bad_scale));
    check(__LINE__, !zscene_node_set_local_trs(&s, root, NULL, NULL, NULL));
    check_local_pos(&s, root, moved);
    const float huge_quat[4] = {FLT_MAX, 0.0f, 0.0f, 0.0f};
    check(__LINE__, set_local(&s, root, zero, huge_quat, NULL));
    check(__LINE__, zscene_node_get_local_trs(&s, root, pos, rot, scale));
    check(__LINE__, rot[0] == 1.0f && rot[1] == 0.0f &&
                    rot[2] == 0.0f && rot[3] == 0.0f);
    float tiny = nextafterf(0.0f, 1.0f);
    float tiny_quat[4] = {tiny, 0.0f, 0.0f, 0.0f};
    check(__LINE__, tiny > 0.0f && tiny < FLT_MIN);
    check(__LINE__, set_local(&s, root, zero, tiny_quat, NULL));
    check(__LINE__, zscene_node_get_local_trs(&s, root, pos, rot, scale));
    check(__LINE__, rot[0] == 1.0f && rot[1] == 0.0f &&
                    rot[2] == 0.0f && rot[3] == 0.0f);
    const float huge[3] = {FLT_MAX, 0.0f, 0.0f};
    check(__LINE__, set_local(&s, root, huge, NULL, NULL));
    check(__LINE__, set_local(&s, child, huge, NULL, NULL));
    check(__LINE__, !zscene_update_world_transforms(&s));
    char json[128];
    size_t len;
    check(__LINE__, !zscene_inspect_json(&s, root, json, sizeof(json), &len));
    check(__LINE__, len == 0 && json[0] == '\0');
    check(__LINE__, set_local(&s, root, moved, root_rot, root_scale));
    check(__LINE__, set_local(&s, child, child_pos, NULL, NULL));
    check(__LINE__, zscene_update_world_transforms(&s));
    check_world(&s, child, moved_child);
}

static void test_failed_update_retry(void)
{
    struct zscene s;
    if (!init_scene(&s, storage, sizeof(storage), 2, 0, 0))
        return;
    zscene_node_t root = zscene_node_create(&s, "root", ZSCENE_NODE_NULL);
    zscene_node_t child = zscene_node_create(&s, "child", root);
    const float zero[3] = {0.0f, 0.0f, 0.0f};
    const float huge[3] = {FLT_MAX, 0.0f, 0.0f};
    check(__LINE__, set_local(&s, child, huge, NULL, NULL));
    check(__LINE__, zscene_update_world_transforms(&s));
    check_world(&s, child, huge);
    check(__LINE__, set_local(&s, root, huge, NULL, NULL));
    check(__LINE__, !zscene_update_world_transforms(&s));
    check(__LINE__, !zscene_update_world_transforms(&s));
    check_world(&s, child, huge);
    check(__LINE__, set_local(&s, root, zero, NULL, NULL));
    check(__LINE__, zscene_update_world_transforms(&s));
    check_world(&s, child, huge);
}

static void test_properties(void)
{
    struct zscene s;
    if (!init_scene(&s, storage, sizeof(storage), 2, 5, 16))
        return;
    zscene_node_t node = zscene_node_create(&s, "node", ZSCENE_NODE_NULL);
    union zscene_prop_value out;
    union zscene_prop_value b = bool_value(true);
    union zscene_prop_value i = i64_value(-42);
    union zscene_prop_value f = f32_value(1.5f);
    union zscene_prop_value vec = {.vec3 = {1.0f, 2.0f, 3.0f}};
    union zscene_prop_value str = str_value("x\n\t\"\\\x01\xc3\xa9");
    check(__LINE__, zscene_prop_set(&s, node, "bool", ZSCENE_PROP_BOOL, &b));
    check(__LINE__, zscene_prop_set(&s, node, "i64", ZSCENE_PROP_I64, &i));
    check(__LINE__, zscene_prop_set(&s, node, "f32", ZSCENE_PROP_F32, &f));
    check(__LINE__, zscene_prop_set(&s, node, "vec", ZSCENE_PROP_VEC3, &vec));
    check(__LINE__, zscene_prop_set(&s, node, "str", ZSCENE_PROP_STR, &str));
    check(__LINE__, zscene_prop_get(&s, node, "bool", ZSCENE_PROP_BOOL, &out) && out.boolean);
    check(__LINE__, zscene_prop_get(&s, node, "i64", ZSCENE_PROP_I64, &out) && out.i64 == -42);
    check(__LINE__, zscene_prop_get(&s, node, "f32", ZSCENE_PROP_F32, &out) && out.f32 == 1.5f);
    check(__LINE__, zscene_prop_get(&s, node, "vec", ZSCENE_PROP_VEC3, &out) && out.vec3[2] == 3.0f);
    check(__LINE__, zscene_prop_get(&s, node, "str", ZSCENE_PROP_STR, &out));
    check(__LINE__, strcmp(out.str, "x\n\t\"\\\x01\xc3\xa9") == 0);
    check(__LINE__, !zscene_prop_get(&s, node, "i64", ZSCENE_PROP_F32, &out));
    check(__LINE__, !zscene_prop_get(&s, node, "i64", (enum zscene_prop_type)99, &out));
    check(__LINE__, !zscene_prop_get(&s, node, "missing", ZSCENE_PROP_I64, &out));
    check(__LINE__, !zscene_prop_set(&s, node, "i64", ZSCENE_PROP_F32, &f));
    check(__LINE__, !zscene_prop_set(&s, node, "extra", ZSCENE_PROP_BOOL, &b));
    check(__LINE__, !zscene_prop_set(&s, node, NULL, ZSCENE_PROP_BOOL, &b));
    check(__LINE__, !zscene_prop_set(&s, node, "", ZSCENE_PROP_BOOL, &b));
    check(__LINE__, !zscene_prop_set(&s, node, "bad\x7f", ZSCENE_PROP_BOOL, &b));
    check(__LINE__, !zscene_prop_set(&s, node, "bad\xc0\x80", ZSCENE_PROP_BOOL, &b));
    check(__LINE__, !zscene_prop_set(&s, node, "bad", (enum zscene_prop_type)99, &b));
    check(__LINE__, !zscene_prop_set(&s, node, "bad", ZSCENE_PROP_BOOL, NULL));
    char long_name[ZSCENE_PROP_NAME_MAX + 2];
    memset(long_name, 'a', sizeof(long_name));
    long_name[sizeof(long_name) - 1u] = '\0';
    check(__LINE__, !zscene_prop_set(&s, node, long_name, ZSCENE_PROP_BOOL, &b));
    char long_string[ZSCENE_PROP_STR_MAX + 2];
    memset(long_string, 's', sizeof(long_string));
    long_string[sizeof(long_string) - 1u] = '\0';
    union zscene_prop_value invalid = {0};
    memcpy(invalid.str, long_string, sizeof(invalid.str));
    check(__LINE__, !zscene_prop_set(&s, node, "bad", ZSCENE_PROP_STR, &invalid));
    invalid = str_value("\xed\xa0\x80");
    check(__LINE__, !zscene_prop_set(&s, node, "bad", ZSCENE_PROP_STR, &invalid));
    invalid = f32_value(NAN);
    check(__LINE__, !zscene_prop_set(&s, node, "bad", ZSCENE_PROP_F32, &invalid));
    invalid = f32_value(INFINITY);
    check(__LINE__, !zscene_prop_set(&s, node, "bad", ZSCENE_PROP_F32, &invalid));
    invalid.vec3[0] = 0.0f;
    invalid.vec3[1] = -INFINITY;
    invalid.vec3[2] = 0.0f;
    check(__LINE__, !zscene_prop_set(&s, node, "bad", ZSCENE_PROP_VEC3, &invalid));
    check(__LINE__, zscene_prop_remove(&s, node, "str"));
    check(__LINE__, !zscene_prop_remove(&s, node, "str"));
    check(__LINE__, !zscene_prop_get(&s, node, "str", ZSCENE_PROP_STR, &out));
    check(__LINE__, zscene_prop_set(&s, node, "extra", ZSCENE_PROP_BOOL, &b));
    check(__LINE__, zscene_prop_remove(&s, node, "i64"));
    check(__LINE__, zscene_prop_set(&s, node, "i64", ZSCENE_PROP_STR, &str));
    check(__LINE__, zscene_prop_get(&s, node, "i64", ZSCENE_PROP_STR, &out));
}

static void test_json_inspection(void)
{
    struct zscene s;
    if (!init_scene(&s, storage, sizeof(storage), 4, 8, 16))
        return;
    zscene_node_t root = zscene_node_create(&s, "r\"\\", ZSCENE_NODE_NULL);
    zscene_node_t child = zscene_node_create(&s, "child", root);
    zscene_node_t other = zscene_node_create(&s, "other", ZSCENE_NODE_NULL);
    check(__LINE__, other != ZSCENE_NODE_NULL);
    union zscene_prop_value v = str_value("x\n\t\"\\\x01\xc3\xa9");
    check(__LINE__, zscene_prop_set(&s, root, "z", ZSCENE_PROP_BOOL, &(union zscene_prop_value){.boolean = true}));
    check(__LINE__, zscene_prop_set(&s, root, "a\"\\", ZSCENE_PROP_STR, &v));
    check(__LINE__, zscene_prop_set(&s, child, "v", ZSCENE_PROP_VEC3,
                          &(union zscene_prop_value){.vec3 = {1.0f, 2.0f, 3.0f}}));
    check(__LINE__, zscene_prop_set(&s, child, "i", ZSCENE_PROP_I64,
                          &(union zscene_prop_value){.i64 = -7}));
    check(__LINE__, zscene_prop_set(&s, child, "f", ZSCENE_PROP_F32,
                          &(union zscene_prop_value){.f32 = 1.5f}));
    check(__LINE__, zscene_update_world_transforms(&s));
    static const char local[] =
        "{\"position\":[0,0,0],\"rotation\":[0,0,0,1],\"scale\":[1,1,1]}";
    char expected[4096];
    int n = snprintf(expected, sizeof(expected),
        "{\"root\":{\"handle\":\"0000000100000000\",\"name\":\"r\\\"\\\\\","
        "\"parent\":null,\"local\":%s,\"world\":%s,\"properties\":["
        "{\"name\":\"a\\\"\\\\\",\"type\":\"str\",\"value\":\"x\\n\\t\\\"\\\\\\u0001\xc3\xa9\"},"
        "{\"name\":\"z\",\"type\":\"bool\",\"value\":true}],\"children\":["
        "{\"handle\":\"0000000100000001\",\"name\":\"child\","
        "\"parent\":\"0000000100000000\",\"local\":%s,\"world\":%s,"
        "\"properties\":["
        "{\"name\":\"f\",\"type\":\"f32\",\"value\":1.5},"
        "{\"name\":\"i\",\"type\":\"i64\",\"value\":-7},"
        "{\"name\":\"v\",\"type\":\"vec3\",\"value\":[1,2,3]}],"
        "\"children\":[]}]}}",
        local, local, local, local);
    check(__LINE__, n > 0 && (size_t)n < sizeof(expected));
    char json[4096];
    size_t len = 0;
    check(__LINE__, zscene_inspect_json(&s, root, json, sizeof(json), &len));
    if (strcmp(json, expected) != 0)
        fprintf(stderr, "JSON expected:\n%s\nactual:\n%s\n", expected, json);
    check(__LINE__, strcmp(json, expected) == 0);
    check(__LINE__, len == strlen(expected) && json[len] == '\0');
    size_t exact_cap = strlen(expected) + 1u;
    char exact[exact_cap];
    check(__LINE__, zscene_inspect_json(&s, root, exact, exact_cap, &len));
    check(__LINE__, len == exact_cap - 1u && exact[len] == '\0' &&
                    strcmp(exact, expected) == 0);
    check(__LINE__, zscene_inspect_json(&s, ZSCENE_NODE_NULL, json, sizeof(json), &len));
    check(__LINE__, strncmp(json, "{\"roots\":[", 10) == 0);
    check(__LINE__, strstr(json, "\"name\":\"other\"") != NULL);
    check(__LINE__, zscene_inspect_json(&s, child, json, sizeof(json), &len));
    check(__LINE__, strstr(json, "\"name\":\"other\"") == NULL);
    check(__LINE__, strstr(json, "\"name\":\"r\\\"\\\\\"") == NULL);
    char small[8];
    memset(small, 'x', sizeof(small));
    len = 123;
    check(__LINE__, !zscene_inspect_json(&s, root, small, sizeof(small), &len));
    check(__LINE__, len == 0 && small[0] == '\0');
    memset(json, 'x', sizeof(json));
    check(__LINE__, !zscene_inspect_json(&s, root, json, strlen(expected), &len));
    check(__LINE__, len == 0 && json[0] == '\0');
    check(__LINE__, !zscene_inspect_json(&s, root, json, 0, &len));
    check(__LINE__, !zscene_inspect_json(&s, root, NULL, sizeof(json), &len));
    check(__LINE__, !zscene_inspect_json(&s, UINT64_MAX, json, sizeof(json), &len));
    check(__LINE__, len == 0 && json[0] == '\0');
    check(__LINE__, !zscene_inspect_json(&s, root, json, sizeof(json), NULL));
}

static void check_json_float(struct zscene *s, zscene_node_t node, float value,
                             const char *expected)
{
    zscene_prop_remove(s, node, "f");
    union zscene_prop_value v = f32_value(value);
    check(__LINE__, zscene_prop_set(s, node, "f", ZSCENE_PROP_F32, &v));
    char json[1024];
    size_t len;
    check(__LINE__, zscene_inspect_json(s, node, json, sizeof(json), &len));
    const char *number = strstr(json, "\"value\":");
    check(__LINE__, number != NULL);
    if (!number)
        return;
    number += strlen("\"value\":");
    size_t expected_len = strlen(expected);
    if (strncmp(number, expected, expected_len) != 0 ||
        number[expected_len] != '}')
        fprintf(stderr, "float input=%a expected=%s actual=%.*s\n",
                (double)value, expected, 24, number);
    check(__LINE__, strncmp(number, expected, expected_len) == 0 &&
                    number[expected_len] == '}');
}

static void test_json_float_formatting(void)
{
    struct zscene s;
    if (!init_scene(&s, storage, sizeof(storage), 1, 1, 0))
        return;
    zscene_node_t node = zscene_node_create(&s, "node", ZSCENE_NODE_NULL);
    check_json_float(&s, node, 0.0f, "0");
    check_json_float(&s, node, -0.0f, "-0");
    check_json_float(&s, node, 0.0001f, "9.99999975e-05");
    check_json_float(&s, node, nextafterf(0.0001f, 1.0f), "0.000100000005");
    check_json_float(&s, node, 0.00001f, "9.99999975e-06");
    check_json_float(&s, node, 1000000000.0f, "1e+09");
    check_json_float(&s, node, FLT_MAX, "3.40282347e+38");
    check_json_float(&s, node, FLT_MIN, "1.17549435e-38");
    check_json_float(&s, node, nextafterf(0.0f, 1.0f), "1.40129846e-45");
}

static void check_i64(struct zscene *s, zscene_node_t node, int64_t expected)
{
    union zscene_prop_value out;
    check(__LINE__, zscene_prop_get(s, node, "i", ZSCENE_PROP_I64, &out));
    check(__LINE__, out.i64 == expected);
}

static void test_transactions(void)
{
    struct zscene s;
    if (!init_scene(&s, storage, sizeof(storage), 5, 8, 12))
        return;
    zscene_node_t root = zscene_node_create(&s, "root", ZSCENE_NODE_NULL);
    zscene_node_t node = zscene_node_create(&s, "node", root);
    const float zero[3] = {0.0f, 0.0f, 0.0f};
    const float five[3] = {5.0f, 0.0f, 0.0f};
    union zscene_prop_value one = i64_value(1);
    union zscene_prop_value two = i64_value(2);
    check(__LINE__, set_local(&s, node, zero, NULL, NULL));
    check(__LINE__, zscene_prop_set(&s, node, "i", ZSCENE_PROP_I64, &one));
    zscene_node_t other = zscene_node_create(&s, "other", ZSCENE_NODE_NULL);
    check(__LINE__, other != ZSCENE_NODE_NULL);
    check(__LINE__, zscene_update_world_transforms(&s));
    char before[4096], changed[4096], actual[4096];
    size_t before_len, changed_len, actual_len;
    check(__LINE__, zscene_inspect_json(&s, root, before, sizeof(before), &before_len));
    check(__LINE__, zscene_tx_begin(&s));
    check(__LINE__, !zscene_tx_begin(&s));
    check(__LINE__, !zscene_undo(&s));
    check(__LINE__, !zscene_redo(&s));
    check(__LINE__, zscene_node_create(&s, "no", root) == ZSCENE_NODE_NULL);
    check(__LINE__, !zscene_node_destroy(&s, node));
    check(__LINE__, set_local(&s, node, five, NULL, NULL));
    check(__LINE__, zscene_prop_set(&s, node, "i", ZSCENE_PROP_I64, &two));
    check(__LINE__, zscene_node_reparent(&s, node, other));
    union zscene_prop_value preview = str_value("preview");
    check(__LINE__, zscene_prop_set(&s, node, "preview", ZSCENE_PROP_STR, &preview));
    check_i64(&s, node, 2);
    check(__LINE__, zscene_node_parent(&s, node) == other);
    check(__LINE__, zscene_tx_rollback(&s));
    check(__LINE__, !zscene_tx_rollback(&s));
    check_i64(&s, node, 1);
    check(__LINE__, zscene_node_parent(&s, node) == root);
    check(__LINE__, !zscene_prop_get(&s, node, "preview", ZSCENE_PROP_STR, &preview));
    check_local_pos(&s, node, zero);
    check(__LINE__, zscene_update_world_transforms(&s));
    check(__LINE__, zscene_inspect_json(&s, root, actual, sizeof(actual), &actual_len));
    check(__LINE__, actual_len == before_len && strcmp(actual, before) == 0);
    check(__LINE__, !zscene_undo(&s));
    check(__LINE__, zscene_tx_begin(&s));
    check(__LINE__, set_local(&s, node, five, NULL, NULL));
    check(__LINE__, zscene_prop_set(&s, node, "i", ZSCENE_PROP_I64, &two));
    check(__LINE__, zscene_node_reparent(&s, node, other));
    preview = str_value("preview");
    check(__LINE__, zscene_prop_set(&s, node, "preview", ZSCENE_PROP_STR, &preview));
    check(__LINE__, zscene_tx_commit(&s));
    check(__LINE__, !zscene_tx_commit(&s));
    check(__LINE__, zscene_update_world_transforms(&s));
    check(__LINE__, zscene_inspect_json(&s, other, changed, sizeof(changed), &changed_len));
    check(__LINE__, zscene_undo(&s));
    check(__LINE__, zscene_update_world_transforms(&s));
    check(__LINE__, zscene_inspect_json(&s, root, actual, sizeof(actual), &actual_len));
    check(__LINE__, actual_len == before_len && strcmp(actual, before) == 0);
    check(__LINE__, zscene_redo(&s));
    check(__LINE__, zscene_update_world_transforms(&s));
    check(__LINE__, zscene_inspect_json(&s, other, actual, sizeof(actual), &actual_len));
    check(__LINE__, actual_len == changed_len && strcmp(actual, changed) == 0);
    check(__LINE__, !zscene_redo(&s));
    check(__LINE__, zscene_undo(&s));
    check(__LINE__, zscene_tx_begin(&s));
    check(__LINE__, zscene_tx_rollback(&s));
    check(__LINE__, zscene_tx_begin(&s));
    check(__LINE__, zscene_tx_commit(&s));
    check(__LINE__, zscene_redo(&s));
    check(__LINE__, zscene_tx_begin(&s));
    check(__LINE__, zscene_prop_remove(&s, node, "i"));
    preview = str_value("replacement");
    check(__LINE__, zscene_prop_set(&s, node, "i", ZSCENE_PROP_STR, &preview));
    check(__LINE__, zscene_tx_commit(&s));
    check(__LINE__, zscene_prop_get(&s, node, "i", ZSCENE_PROP_STR, &preview));
    check(__LINE__, strcmp(preview.str, "replacement") == 0);
    check(__LINE__, zscene_undo(&s));
    check_i64(&s, node, 2);
    check(__LINE__, zscene_redo(&s));
    check(__LINE__, zscene_prop_get(&s, node, "i", ZSCENE_PROP_STR, &preview));
    check(__LINE__, strcmp(preview.str, "replacement") == 0);
    check(__LINE__, zscene_node_create(&s, "structural", root) != ZSCENE_NODE_NULL);
    check(__LINE__, !zscene_undo(&s));
}

static void test_history_capacity(void)
{
    struct zscene s;
    if (!init_scene(&s, storage, sizeof(storage), 2, 0, 1))
        return;
    zscene_node_t root = zscene_node_create(&s, "root", ZSCENE_NODE_NULL);
    const float zero[3] = {0.0f, 0.0f, 0.0f};
    const float one[3] = {1.0f, 0.0f, 0.0f};
    const float two[3] = {2.0f, 0.0f, 0.0f};
    check(__LINE__, zscene_tx_begin(&s));
    check(__LINE__, set_local(&s, root, one, NULL, NULL));
    check(__LINE__, !set_local(&s, root, two, NULL, NULL));
    check_local_pos(&s, root, one);
    check(__LINE__, zscene_tx_rollback(&s));
    check_local_pos(&s, root, zero);
    check(__LINE__, set_local(&s, root, one, NULL, NULL));
    check(__LINE__, !set_local(&s, root, two, NULL, NULL));
    check(__LINE__, zscene_undo(&s));
    check_local_pos(&s, root, zero);
    check(__LINE__, set_local(&s, root, two, NULL, NULL));
    check(__LINE__, !zscene_redo(&s));
    check_local_pos(&s, root, two);
    if (!init_scene(&s, storage, sizeof(storage), 1, 0, 0))
        return;
    check(__LINE__, !zscene_tx_begin(&s));
    root = zscene_node_create(&s, "root", ZSCENE_NODE_NULL);
    check(__LINE__, set_local(&s, root, one, NULL, NULL));
    check(__LINE__, !zscene_undo(&s));
}

static double now_milliseconds(void)
{
    clock_t now = clock();
    if (now == (clock_t)-1)
        return 0.0;
    return (double)now * 1000.0 / (double)CLOCKS_PER_SEC;
}

static void test_scale_benchmark(void)
{
    enum { count = 10000 };
    static unsigned char benchmark_storage[4 * 1024 * 1024];
    static struct zscene s;
    if (!init_scene(&s, benchmark_storage, sizeof(benchmark_storage), count, 0, 0))
        return;
    const float pos[3] = {1.0f, 0.0f, 0.0f};
    zscene_node_t parent = ZSCENE_NODE_NULL;
    zscene_node_t last = ZSCENE_NODE_NULL;
    double start = now_milliseconds();
    for (uint32_t i = 0; i < count; i++) {
        char name[24];
        if (snprintf(name, sizeof(name), "node-%u", i) < 0) {
            check(__LINE__, false);
            return;
        }
        last = zscene_node_create(&s, name, parent);
        if (last == ZSCENE_NODE_NULL || !set_local(&s, last, pos, NULL, NULL)) {
            check(__LINE__, false);
            return;
        }
        parent = last;
    }
    double created = now_milliseconds();
    check(__LINE__, zscene_update_world_transforms(&s));
    double propagated = now_milliseconds();
    check(__LINE__, zscene_node_count(&s) == count);
    float world_pos[3], rot[4], scale[3];
    check(__LINE__, zscene_node_get_world_trs(&s, last, world_pos, rot, scale));
    check_close(world_pos[0], (float)count);
    fprintf(stderr, "benchmark: %d nodes create=%.3f ms propagate=%.3f ms total=%.3f ms\n",
           count, created - start, propagated - created, propagated - start);
}

#include "ecs_checks.h"

int main(void)
{
    test_init();
    test_generational_handles();
    test_generation_retirement();
    test_hierarchy_and_cycles();
    test_transforms();
    test_failed_update_retry();
    test_properties();
    test_json_inspection();
    test_json_float_formatting();
    test_transactions();
    test_history_capacity();
    test_scale_benchmark();
    test_ecs();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    puts("zscene: all tests passed");
    return 0;
}
