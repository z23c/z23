/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zreload/zreload.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static const zreload_field original[] = {
    {"keep", 1, 2, 1, NULL}, {"drop", 3, 2, 2, NULL}
};
static const unsigned char initial[] = {9, 8};
static const zreload_field updated[] = {
    {"keep", 4, 2, 1, initial}, {"added", 0, 2, 2, initial}, {"empty", 2, 1, 3, NULL}
};
static const zreload_schema one = {1, 5, original, 2};
static const zreload_schema two = {2, 6, updated, 3};
static const unsigned char hello[] = {0x68, 0x65, 0x6c, 0x6c, 0x6f, 0};
static const unsigned char expected[] = {9, 8, 0, 0, 0x65, 0x6c};

static void layouts(void)
{
    zreload_field pair[] = {original[0], original[1]};
    zreload_schema schema = {1, 5, pair, 2};
    assert(zreload_validate(&schema));
    const zreload_field invalid[] = {
        {NULL, 3, 1, 1, NULL}, {"", 3, 1, 1, NULL}, {"keep", 3, 1, 1, NULL},
        {"x", 2, 2, 1, NULL}, {"x", 0, 5, 1, NULL}, {"x", 1, 1, 1, NULL},
        {"x", 3, 0, 1, NULL}, {"x", 5, 1, 1, NULL}, {"x", 4, 2, 1, NULL},
        {"x", SIZE_MAX, 2, 1, NULL}, {"x", 3, SIZE_MAX, 1, NULL}
    };
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
        pair[1] = invalid[i];
        assert(!zreload_validate(&schema));
    }
    schema.fields = NULL;
    assert(!zreload_validate(&schema));
    schema.count = 0;
    assert(zreload_validate(&schema));
    schema.size = 0;
    assert(!zreload_validate(&schema));
    assert(!zreload_validate(NULL));
}

static void snapshots(void)
{
    unsigned char live[6] = {0}, backup[6], out[6] = "unchg";
    memcpy(live, hello, sizeof hello);
    zreload_snapshot snap;
    assert(!zreload_checkpoint(&snap, &one, live, 4, backup, 6));
    assert(!zreload_checkpoint(&snap, &one, live, 6, backup, 4));
    assert(!zreload_checkpoint(&snap, &one, live, 6, live + 1, 5));
    assert(zreload_checkpoint(&snap, &one, live, 6, backup, 6));
    assert(snap.digest == 0xa430d84680aabd0bULL);
    assert(memcmp(backup, live, 5) == 0);
    memset(live, 0, sizeof live);
    backup[0] ^= 1;
    assert(!zreload_migrate(&snap, &two, out, 6));
    backup[0] ^= 1;
    assert(!zreload_migrate(&snap, &two, backup, 6));
    assert(!zreload_migrate(&snap, &two, out, 5));
    assert(!zreload_migrate(&snap, &one, out, 6));
    assert(memcmp(out, "unchg", 6) == 0);
    assert(zreload_migrate(&snap, &two, out, 6));
    assert(memcmp(out, expected, 6) == 0);
}

static bool verify(const void *live, const zreload_schema *schema, void *context)
{
    unsigned *calls = context;
    ++*calls;
    if (schema->revision == 2) {
        assert(memcmp(live, expected, 6) == 0);
        return true;
    }
    assert(schema->revision == 3);
    assert(memcmp(live, expected + 4, 2) == 0);
    assert(((const unsigned char *)live)[7] == 0);
    return false;
}

static void supervision(void)
{
    unsigned char live[8] = {0}, backup[8], before[8];
    memcpy(live, hello, sizeof hello);
    unsigned calls = 0;
    zreload_supervisor owner = {
        .active = one, .live = live, .capacity = 8, .backup = backup, .space = 7
    };
    assert(zreload_apply(&owner, &two, verify, &calls) == ZRELOAD_STAGE_FAILED);
    assert(memcmp(live, hello, sizeof hello) == 0);
    assert(owner.stats.rollbacks == 0 && calls == 0);
    owner.space = 8;
    assert(zreload_apply(&owner, &two, verify, &calls) == ZRELOAD_COMMITTED);
    assert(owner.stats.last_digest == 0xa430d84680aabd0bULL);
    assert(owner.active.revision == 2 && owner.stats.commits == 1 && calls == 1);
    live[7] = 42;
    memcpy(before, live, 8);
    zreload_field field = {"keep", 0, 2, 1, NULL};
    const zreload_schema three = {3, 8, &field, 1};
    assert(zreload_apply(&owner, &three, verify, &calls) == ZRELOAD_INVARIANT_FAILED);
    assert(memcmp(live, before, 8) == 0 && calls == 2);
    assert(owner.stats.rollbacks == 1 && owner.active.fields == updated);
    field.type = 2;
    assert(zreload_apply(&owner, &three, verify, &calls) == ZRELOAD_MIGRATION_FAILED);
    assert(owner.stats.rollbacks == 2 && memcmp(live, before, 8) == 0);
    field.type = 1;
    field.size = 1;
    assert(zreload_apply(&owner, &three, verify, &calls) == ZRELOAD_MIGRATION_FAILED);
    assert(owner.stats.rollbacks == 3 && owner.stats.commits == 1 && calls == 2);
    assert(owner.active.revision == 2 && memcmp(live, before, 8) == 0);
    owner.stats.rollbacks = UINT64_MAX;
    assert(zreload_apply(&owner, &three, verify, &calls) == ZRELOAD_MIGRATION_FAILED);
    assert(owner.stats.rollbacks == UINT64_MAX);
}

int main(void)
{
    layouts();
    snapshots();
    supervision();
    puts("zreload tests passed");
    return 0;
}
