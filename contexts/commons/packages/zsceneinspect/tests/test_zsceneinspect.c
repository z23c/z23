/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "../app/scenario.h"
#include "../src/zsi_internal.h"

#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define ZSI_GOLDEN_DIGEST UINT64_C(0xc67736920ed8436a)
#define ZSI_GOLDEN_JSON_DIGEST UINT64_C(0xba63db700a46346d)

static struct zsi_demo demo;

static void test_summary(void)
{
    assert(zsi_demo_summarize(&demo));
    const struct zsi_summary *s = &demo.summary;
    assert(s->total_nodes == 24 && s->root_count == 1);
    assert(s->max_depth == 3 && s->property_count == 72);
    assert(s->has_world_aabb);
    assert(s->world_aabb.min.x == -10.0f && s->world_aabb.min.y == 0.0f);
    assert(s->world_aabb.min.z == -2.0f && s->world_aabb.max.x == 23.0f);
    assert(s->world_aabb.max.y == 3.0f && s->world_aabb.max.z == 11.0f);
    assert(s->deepest_node == demo.nodes[3]);
    assert(s->largest_branch_node == demo.nodes[0]);
    assert(s->largest_branch_size == 24);
    assert(s->total_tags == 11 && s->tag_count == 11 && !s->tags_truncated);
    static const char *const names[] = {"bush", "car", "door", "house",
        "neighborhood", "prop", "room", "street", "tree", "wall", "wheel"};
    static const uint32_t counts[] = {1, 2, 2, 2, 1, 4, 3, 1, 3, 1, 4};
    for (size_t i = 0; i < 11; ++i) {
        assert(strcmp(demo.tags[i].value, names[i]) == 0);
        assert(demo.tags[i].count == counts[i]);
    }
    assert(demo.prefixes[0].count == 6 && demo.prefixes[1].count == 6);
    assert(demo.prefixes[2].count == 3);

    struct zsi_tag_count short_tags[2];
    struct zsi_summary bounded;
    static const char *const prefixes[] = {"house.1", "car.", "tree."};
    assert(zsi_summarize(&demo.before, prefixes, 3, demo.prefixes,
        short_tags, 2, &bounded) == ZCONTRACT_OK);
    assert(bounded.tag_count == 2 && bounded.total_tags == 11);
    assert(bounded.tags_truncated && bounded.total_nodes == 24);
    assert(strcmp(short_tags[0].value, "house") == 0 && short_tags[0].count == 2);
    assert(strcmp(short_tags[1].value, "neighborhood") == 0 && short_tags[1].count == 1);
}

static void visit_page(const struct zsi_page *page,
                       const struct zsi_node_record *rows, bool seen[24],
                       size_t *visited)
{
    for (size_t i = 0; i < page->count; ++i) {
        uint32_t index = (uint32_t)rows[i].handle;
        assert(index < 24 && !seen[index]);
        assert(rows[i].handle == demo.nodes[*visited]);
        seen[index] = true;
        ++*visited;
    }
}

static void test_pagination(void)
{
    struct zsi_query_filter filter = zsi_query_defaults();
    filter.limit = 5;
    bool seen[24] = {0};
    size_t visited = 0, pages = 0;
    struct zsi_page page;
    do {
        struct zsi_node_record rows[5];
        assert(zsi_query(&demo.before, &filter, rows, 5,
                         &page) == ZCONTRACT_OK);
        assert(page.count <= 5 && page.total_matches == 24);
        visit_page(&page, rows, seen, &visited);
        filter.cursor = page.next_cursor;
        ++pages;
        assert(pages <= 6);
    } while (page.more);
    assert(visited == 24 && pages == 5);
    for (size_t i = 0; i < 24; ++i)
        assert(seen[i]);
}

static void test_filters(void)
{
    struct zsi_query_filter filter = zsi_query_defaults();
    filter.limit = 16;
    filter.flags = ZSI_QUERY_NAME_PREFIX | ZSI_QUERY_AABB;
    filter.name_prefix = "house.1";
    filter.aabb = (struct zcol_aabb){{-1, -1, -3}, {5, 3, 3}};
    struct zsi_node_record rows[16];
    struct zsi_page page;
    assert(zsi_query(&demo.before, &filter, rows, 16,
                     &page) == ZCONTRACT_OK);
    assert(page.count == 6 && page.total_matches == 6 && !page.more);
    for (size_t i = 0; i < page.count; ++i)
        assert(strncmp(rows[i].name, "house.1", 7) == 0);

    filter = zsi_query_defaults();
    filter.limit = 8;
    filter.flags = ZSI_QUERY_NAME_PREFIX;
    filter.name_prefix = "car.";
    assert(zsi_query(&demo.before, &filter, rows, 8,
                     &page) == ZCONTRACT_OK);
    assert(page.count == 6 && page.total_matches == 6);

    filter = zsi_query_defaults();
    filter.limit = 2;
    filter.flags = ZSI_QUERY_SPHERE;
    filter.sphere = (struct zcol_sphere){{-5, 1, 10}, 0};
    assert(zsi_query(&demo.before, &filter, rows, 2,
                     &page) == ZCONTRACT_OK);
    assert(page.count == 1 && rows[0].handle == demo.nodes[14]);

    filter = zsi_query_defaults();
    filter.limit = 2;
    filter.max_depth = 0;
    assert(zsi_query(&demo.before, &filter, rows, 2,
                     &page) == ZCONTRACT_OK);
    assert(page.count == 1 && rows[0].handle == demo.nodes[0]);
}

static void test_inspect(void)
{
    struct zsi_node_record record;
    struct zsi_trs local;
    struct zsi_property properties[3];
    zscene_node_t children[3];
    assert(zsi_inspect_node(&demo.before, demo.nodes[3], &record, &local,
        properties, 3, children, 3) == ZCONTRACT_OK);
    assert(record.handle == demo.nodes[3] && record.parent == demo.nodes[2]);
    assert(record.depth == 3 && record.child_count == 0);
    assert(record.property_count == 3 && strcmp(record.name, "house.1.chair") == 0);
    assert(local.position[0] == 1.0f && local.position[2] == 1.0f);
    assert(strcmp(properties[0].name, "interactive") == 0);
    assert(strcmp(properties[1].name, "kind") == 0);
    assert(strcmp(properties[2].name, "material") == 0);

    assert(zsi_inspect_node(&demo.after, demo.nodes[2], &record, &local,
        properties, 3, children, 3) == ZCONTRACT_OK);
    assert(record.child_count == 3);
    assert(children[0] == demo.nodes[3] && children[1] == demo.nodes[4]);
    assert(children[2] == demo.lamp);
}

static void test_diff(void)
{
    assert(zsi_demo_diff(&demo));
    const struct zsi_diff_result *result = &demo.diff;
    assert(result->total == 4 && result->count == 4 && !result->truncated);
    assert(result->counts[ZSI_DIFF_ADDED] == 1);
    assert(result->counts[ZSI_DIFF_REMOVED] == 1);
    assert(result->counts[ZSI_DIFF_REPARENTED] == 0);
    assert(result->counts[ZSI_DIFF_TRANSFORM_CHANGED] == 1);
    assert(result->counts[ZSI_DIFF_PROP_CHANGED] == 1);
    assert(result->digest == ZSI_GOLDEN_DIGEST);
    unsigned observed = 0;
    for (size_t i = 0; i < result->count; ++i) {
        const struct zsi_diff_entry *entry = &demo.entries[i];
        observed |= 1u << (unsigned)entry->kind;
        if (entry->kind == ZSI_DIFF_ADDED) {
            assert(entry->node == demo.lamp && !entry->before.present);
            assert(entry->after.present && entry->after.parent == demo.nodes[2]);
        } else if (entry->kind == ZSI_DIFF_REMOVED) {
            assert(entry->node == demo.nodes[22] && entry->before.present);
            assert(!entry->after.present);
        } else if (entry->kind == ZSI_DIFF_TRANSFORM_CHANGED) {
            assert(entry->node == demo.nodes[3]);
            assert(entry->before.local.position[0] == 1.0f);
            assert(entry->after.local.position[0] == 2.0f);
        } else if (entry->kind == ZSI_DIFF_PROP_CHANGED) {
            assert(entry->node == demo.nodes[5]);
            assert(strcmp(entry->property_name, "material") == 0);
            assert(strcmp(entry->before_property.value.str, "brick") == 0);
            assert(strcmp(entry->after_property.value.str, "plaster") == 0);
        }
    }
    assert(observed == ((1u << ZSI_DIFF_KIND_COUNT) - 1u) -
                       (1u << ZSI_DIFF_REPARENTED));

    struct zsi_diff_entry one[1];
    struct zsi_diff_result bounded;
    assert(zsi_diff(&demo.before, &demo.after, one, 1,
                    &bounded) == ZCONTRACT_OK);
    assert(bounded.count == 1 && bounded.total == 4 && bounded.truncated);
    assert(bounded.digest == ZSI_GOLDEN_DIGEST);
}

static void test_formatting(void)
{
    char json[4096];
    size_t length, required;
    assert(zsi_format_summary(&demo.summary, demo.prefixes, 3, demo.tags,
        json, sizeof json, &length, &required) == ZCONTRACT_OK);
    assert(length == required && strlen(json) == length);
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    assert(zcontract_digest_update(&digest, json, length) == ZCONTRACT_OK);
    assert(zcontract_digest_finish(&digest) == ZSI_GOLDEN_JSON_DIGEST);
    assert(strstr(json, "\"deepest_node\":\"0000000100000003\"") != NULL);
    assert(strstr(json, "\"largest_branch_node\":\"0000000100000000\"") != NULL);

    char tiny[8];
    size_t tiny_length, tiny_required;
    assert(zsi_format_summary(&demo.summary, demo.prefixes, 3, demo.tags,
        tiny, sizeof tiny, &tiny_length, &tiny_required) == ZCONTRACT_CAPACITY);
    assert(tiny_length == 7 && tiny_required == required && tiny[7] == '\0');
    assert(memcmp(tiny, json, 7) == 0);

    char unchanged[4] = "abc";
    length = 77;
    required = 88;
    assert(zsi_format_summary(&demo.summary, demo.prefixes, 3, demo.tags,
        unchanged, 0, &length, &required) == ZCONTRACT_INVALID_ARG);
    assert(length == 77 && required == 88 && strcmp(unchanged, "abc") == 0);
    assert(zsi_format_summary(&demo.summary, demo.prefixes, 3, demo.tags,
        unchanged, sizeof unchanged, &length, &length) == ZCONTRACT_INVALID_ARG);
    assert(length == 77 && strcmp(unchanged, "abc") == 0);
}

static void test_tag_escaping(void)
{
    unsigned char storage[1024];
    struct zscene scene;
    assert(zscene_init(&scene, storage, sizeof storage, 1, 1, 0));
    zscene_node_t node = zscene_node_create(&scene, "node", ZSCENE_NODE_NULL);
    assert(node);
    union zscene_prop_value kind = {.str = "quote\"slash\\control\x01"};
    assert(zscene_prop_set(&scene, node, "kind", ZSCENE_PROP_STR, &kind));
    struct zsi_tag_count tag;
    struct zsi_summary summary;
    assert(zsi_summarize(&scene, NULL, 0, NULL, &tag, 1, &summary) == ZCONTRACT_OK);
    char json[512];
    size_t length, required;
    assert(zsi_format_summary(&summary, NULL, 0, &tag, json, sizeof json,
        &length, &required) == ZCONTRACT_OK);
    assert(strstr(json, "\"value\":\"quote\\\"slash\\\\control\\u0001\"") != NULL);
}

static void test_float_text(void)
{
    static const struct { float input; const char *expected; } cases[] = {
        {0.1f, "0.100000001"}, {-0.0f, "-0"}, {1e-5f, "9.99999975e-06"},
        {123456789.f, "123456792"}, {1e10f, "1e+10"},
        {FLT_TRUE_MIN, "1.40129846e-45"}, {INFINITY, ""}, {-INFINITY, ""}, {NAN, ""}
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        char text[64];
        memset(text, 'x', sizeof text);
        size_t length = zsi_float_text(text, cases[i].input);
        assert(length == strlen(cases[i].expected));
        assert(memcmp(text, cases[i].expected, length + 1u) == 0);
    }
}

static void test_ancestry_cycle(void)
{
    unsigned char storage[1024];
    struct zscene scene;
    assert(zscene_init(&scene, storage, sizeof storage, 3, 0, 0));
    zscene_node_t a = zscene_node_create(&scene, "a", ZSCENE_NODE_NULL);
    zscene_node_t b = zscene_node_create(&scene, "b", a);
    zscene_node_t root = zscene_node_create(&scene, "root", ZSCENE_NODE_NULL);
    assert(a && b && root);
    struct zsi_summary summary;
    assert(zsi_summarize(&scene, NULL, 0, NULL, NULL, 0, &summary) == ZCONTRACT_OK);
    assert(summary.total_nodes == 3 && summary.root_count == 2);
    assert(summary.largest_branch_size == 2);

    /* Keep each child list coherent while making a and b unreachable. */
    struct zsi_raw_node nodes[] = {
        zsi_raw_node(&scene, (uint32_t)a), zsi_raw_node(&scene, (uint32_t)b),
        zsi_raw_node(&scene, (uint32_t)root)
    };
    nodes[0].parent = (uint32_t)b;
    nodes[0].next_sibling = ZSI_NIL;
    nodes[1].first_child = nodes[1].last_child = (uint32_t)a;
    nodes[2].prev_sibling = ZSI_NIL;
    scene.root_first = scene.root_last = (uint32_t)root;
    const zscene_node_t handles[] = {a, b, root};
    for (size_t i = 0; i < sizeof nodes / sizeof nodes[0]; ++i)
        memcpy((unsigned char *)scene.nodes + (size_t)(uint32_t)handles[i] * sizeof nodes[i],
               &nodes[i], sizeof nodes[i]);

    assert(zsi_summarize(&scene, NULL, 0, NULL, NULL, 0, &summary) == ZCONTRACT_CORRUPT);
    assert(summary.total_nodes == 3 && summary.root_count == 2);
    assert(zsi_depth(&scene, (uint32_t)a) == scene.live_nodes);
    assert(zsi_branch_size(&scene, (uint32_t)a) == 0);
}

static void test_fail_closed(void)
{
    struct zsi_query_filter filter = zsi_query_defaults();
    filter.limit = 5;
    filter.flags = ZSI_QUERY_AABB;
    filter.aabb = (struct zcol_aabb){{0, 0, 0}, {1, 1, 1}};
    filter.aabb.min.x = NAN;
    struct zsi_node_record rows[5], saved_rows[5];
    struct zsi_page page, saved_page;
    memset(rows, 0x5a, sizeof rows);
    memset(&page, 0x5a, sizeof page);
    memcpy(saved_rows, rows, sizeof rows);
    memcpy(&saved_page, &page, sizeof page);
    assert(zsi_query(&demo.before, &filter, rows, 5,
                     &page) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(rows, saved_rows, sizeof rows) == 0);
    assert(memcmp(&page, &saved_page, sizeof page) == 0);
    filter.aabb.min.x = 2.0f;
    assert(zsi_query(&demo.before, &filter, rows, 5,
                     &page) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(&page, &saved_page, sizeof page) == 0);

    struct zsi_node_record record, saved_record;
    struct zsi_trs local;
    struct zsi_property properties[3];
    zscene_node_t children[1];
    memset(&record, 0x5a, sizeof record);
    memcpy(&saved_record, &record, sizeof record);
    assert(zsi_inspect_node(&demo.after, demo.nodes[22], &record, &local,
        properties, 3, children, 1) == ZCONTRACT_STALE_HANDLE);
    assert(memcmp(&record, &saved_record, sizeof record) == 0);
    assert(zsi_inspect_node(&demo.before, demo.nodes[3], &record, &local,
        properties, 2, children, 1) == ZCONTRACT_CAPACITY);
    assert(memcmp(&record, &saved_record, sizeof record) == 0);
    assert(zsi_summarize(&demo.before, NULL, 0, NULL, NULL, 0,
                         NULL) == ZCONTRACT_INVALID_ARG);
}

static void test_reparent(void)
{
    assert(zscene_node_reparent(&demo.after, demo.nodes[17], demo.nodes[7]));
    assert(zscene_update_world_transforms(&demo.after));
    struct zsi_diff_entry entries[8];
    struct zsi_diff_result result;
    assert(zsi_diff(&demo.before, &demo.after, entries, 8,
                    &result) == ZCONTRACT_OK);
    assert(result.total == 5 && result.counts[ZSI_DIFF_REPARENTED] == 1);
    assert(result.counts[ZSI_DIFF_TRANSFORM_CHANGED] == 1);
}

int main(void)
{
    assert(zsi_demo_build(&demo));
    test_summary();
    test_pagination();
    test_filters();
    test_inspect();
    test_diff();
    test_formatting();
    test_tag_escaping();
    test_float_text();
    test_ancestry_cycle();
    test_fail_closed();
    test_reparent();
    printf("%016" PRIx64 "\n", demo.diff.digest);
    return 0;
}
