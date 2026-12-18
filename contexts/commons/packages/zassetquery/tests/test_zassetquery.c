/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zassetquery/zassetquery.h"

#include <assert.h>
#include <stdio.h>

static void test_catalog(void)
{
    struct zaq_asset storage[2], a = {.id=9, .kind=2, .content_hash=11};
    struct zaq_catalog cat;
    assert(!zaq_catalog_init(NULL, storage, 2));
    assert(!zaq_catalog_init(&cat, NULL, 2));
    assert(!cat.entries && !cat.count && !cat.cap);
    assert(!zaq_catalog_init(&cat, storage, 0));
    assert(zaq_catalog_init(&cat, storage, 2));
    assert(zaq_catalog_upsert(&cat, &a));
    a.id = 1;
    assert(zaq_catalog_upsert(&cat, &a));
    a.id = 5;
    assert(!zaq_catalog_upsert(&cat, &a));
    a.id = 9;
    a.content_hash = UINT64_MAX;
    assert(zaq_catalog_upsert(&cat, &a));
    assert(cat.count == 2 && storage[1].content_hash == UINT64_MAX);
    a.ref_count = 9;
    assert(!zaq_catalog_upsert(&cat, &a));
    a.ref_count = 1;
    a.refs[0] = 9;
    assert(!zaq_catalog_upsert(&cat, &a));
    a.refs[0] = 0;
    assert(!zaq_catalog_upsert(&cat, &a));
    a.id = 0;
    a.ref_count = 0;
    assert(!zaq_catalog_upsert(&cat, &a));
    assert(storage[1].ref_count == 0);
}

static void test_filters(void)
{
    const struct zaq_asset assets[] = {
        {.id=7, .kind=1, .tag_mask=3, .byte_size=20},
        {.id=5, .kind=1, .tag_mask=7, .byte_size=15},
        {.id=2, .kind=1, .tag_mask=11, .byte_size=10},
        {.id=1, .kind=2, .tag_mask=3, .byte_size=15},
        {.id=6, .kind=1, .tag_mask=1, .byte_size=15},
        {.id=3, .kind=1, .tag_mask=3, .byte_size=9},
        {.id=4, .kind=1, .tag_mask=3, .byte_size=21}
    };
    struct zaq_catalog cat;
    struct zaq_asset storage[7];
    assert(zaq_catalog_init(&cat, storage, 7));
    for (unsigned i = 0; i < 7; ++i)
        assert(zaq_catalog_upsert(&cat, &assets[i]));
    struct zaq_filter f = {1, 3, 4, 10, 20};
    uint32_t ids[7], n;
    assert(zaq_query(&cat, &f, ids, 2, &n));
    assert(n == 2 && ids[0] == 2 && ids[1] == 7);
    f = (struct zaq_filter){0};
    assert(zaq_query(&cat, &f, ids, 7, &n));
    assert(n == 7);
    for (unsigned i = 0; i < 7; ++i) assert(ids[i] == i + 1);
    assert(!zaq_query(&cat, &f, ids, 2, &n));
    assert(!n && !ids[0] && !ids[1]);
    f.kind_match = 99;
    assert(zaq_query(&cat, &f, NULL, 0, &n));
    assert(!n);
}

static void test_graph(void)
{
    const struct zaq_asset assets[] = {
        {.id=8, .byte_size=80, .ref_count=2, .refs={6,2}},
        {.id=2, .byte_size=20, .ref_count=2, .refs={4,4}},
        {.id=6, .byte_size=60, .ref_count=1, .refs={4}},
        {.id=4, .byte_size=40, .ref_count=1, .refs={8}},
        {.id=1, .ref_count=1, .refs={3}},
        {.id=3, .ref_count=1, .refs={1}},
        {.id=UINT32_MAX}
    };
    struct zaq_catalog cat;
    struct zaq_asset storage[7];
    assert(zaq_catalog_init(&cat, storage, 7));
    for (unsigned i = 0; i < 7; ++i)
        assert(zaq_catalog_upsert(&cat, &assets[i]));
    uint32_t ids[7], n, roots[] = {8,8,6};
    uint64_t bytes;
    assert(zaq_reverse_refs(&cat, 4, ids, 7, &n));
    assert(n == 2 && ids[0] == 2 && ids[1] == 6);
    assert(!zaq_reverse_refs(&cat, 4, ids, 1, &n));
    assert(!n && !ids[0]);
    assert(zaq_closure_budget(&cat, roots, 3, ids, 4, &n, &bytes));
    assert(n == 4 && bytes == 200);
    for (unsigned i = 0; i < n; ++i) assert(ids[i] == 2 * (i + 1));
    assert(!zaq_closure_budget(&cat, roots, 3, ids, 3, &n, &bytes));
    assert(!n && !bytes);
    for (unsigned i = 0; i < 3; ++i) assert(!ids[i]);
    assert(zaq_find_orphans(&cat, roots, 3, ids, 7, &n));
    assert(n == 3 && ids[0] == 1 && ids[1] == 3 && ids[2] == UINT32_MAX);
    assert(zaq_find_orphans(&cat, NULL, 0, ids, 7, &n));
    assert(n == 7);
    assert(zaq_closure_budget(&cat, NULL, 0, NULL, 0, &n, &bytes));
    assert(!n && !bytes);
}

static void test_failures(void)
{
    struct zaq_catalog cat;
    struct zaq_asset storage[2];
    struct zaq_asset a = {.id=1, .byte_size=UINT64_MAX, .ref_count=1, .refs={2}};
    uint32_t root = 1, ids[2] = {9,9}, n = 99;
    uint64_t bytes = 99;
    assert(zaq_catalog_init(&cat, storage, 2));
    assert(zaq_catalog_upsert(&cat, &a));
    assert(!zaq_closure_budget(&cat, &root, 1, ids, 2, &n, &bytes));
    assert(!n && !bytes && !ids[0] && !ids[1]);
    assert(!zaq_find_orphans(&cat, &root, 1, ids, 2, &n));
    assert(!n && !ids[0] && !ids[1]);
    a = (struct zaq_asset){.id=2};
    assert(zaq_catalog_upsert(&cat, &a));
    assert(zaq_closure_budget(&cat, &root, 1, ids, 2, &n, &bytes));
    assert(bytes == UINT64_MAX);
    a.byte_size = 1;
    assert(zaq_catalog_upsert(&cat, &a));
    assert(!zaq_closure_budget(&cat, &root, 1, ids, 2, &n, &bytes));
    assert(!n && !bytes && !ids[0] && !ids[1]);
    assert(zaq_find_orphans(&cat, &root, 1, ids, 2, &n));
    assert(!n);
    root = 3;
    assert(!zaq_closure_budget(&cat, &root, 1, ids, 2, &n, &bytes));
    assert(!zaq_closure_budget(&cat, NULL, 1, ids, 2, &n, &bytes));
    storage[0].ref_count = 9;
    assert(!zaq_reverse_refs(&cat, 2, ids, 2, &n));
}

int main(void)
{
    test_catalog();
    test_filters();
    test_graph();
    test_failures();
    puts("zassetquery tests passed");
    return 0;
}
