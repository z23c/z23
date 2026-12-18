/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpersistence/zpersistence.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void codec(void)
{
    zpers_record r = {0}, out = {0};
    uint8_t buf[ZPERS_PAYLOAD];
    assert(zpers_put(&r, (zpers_field){ .key = 4, .type = ZPERS_BYTES,
                                       .bytes = {3, {0, 255, 1}} }));
    assert(zpers_put(&r, (zpers_field){ .key = 3, .type = ZPERS_F64, .f64 = -2.5 }));
    assert(zpers_put(&r, (zpers_field){ .key = 2, .type = ZPERS_U64, .u64 = UINT64_MAX }));
    assert(zpers_put(&r, (zpers_field){ .key = 1, .type = ZPERS_I64, .i64 = INT64_MIN }));
    size_t n = zpers_encode(&r, buf, sizeof buf);
    assert(n == 52 && buf[1] == 1 && buf[14] == 128);
    assert(zpers_decode(&out, buf, n));
    assert(zpers_get(&out, 1)->i64 == INT64_MIN);
    assert(zpers_get(&out, 2)->u64 == UINT64_MAX);
    assert(zpers_get(&out, 3)->f64 == -2.5);
    assert(!memcmp(zpers_get(&out, 4)->bytes.data, "\0\xff\1", 3));
    for (size_t i = 0; i < n; ++i)
        assert(!zpers_decode(&out, buf, i));
    assert(!zpers_decode(&out, buf, n + 1));
    buf[15] = 1;
    assert(!zpers_decode(&out, buf, n));
    buf[15] = 2;
    buf[5] = 255;
    assert(!zpers_decode(&out, buf, n));
    buf[5] = ZPERS_I64;
    buf[6] = 7;
    assert(!zpers_decode(&out, buf, n));
    assert(out.count == 4 && out.fields[0].i64 == INT64_MIN);
}

static void bounds(void)
{
    zpers_record r = {0};
    uint8_t buf[ZPERS_PAYLOAD] = {0};
    zpers_field f = { .type = ZPERS_BYTES, .bytes = { .len = ZPERS_BYTES_MAX } };
    for (unsigned i = 0; i < ZPERS_FIELDS; ++i) {
        f.key = i;
        assert(zpers_put(&r, f));
    }
    assert(!zpers_encode(&r, buf, sizeof buf - 1) && buf[0] == 0);
    assert(zpers_encode(&r, buf, sizeof buf) == sizeof buf);
    assert(zpers_decode(&r, buf, sizeof buf));
    buf[6]++;
    assert(!zpers_decode(&r, buf, sizeof buf));
    buf[0]++;
    assert(!zpers_decode(&r, buf, sizeof buf));
    f.bytes.len++;
    assert(!zpers_put(&r, f));
    f.bytes.len = 0;
    assert(zpers_put(&r, f));
    f.key = UINT32_MAX;
    assert(!zpers_put(&r, f));
    r.count = SIZE_MAX;
    assert(!zpers_encode(&r, buf, sizeof buf));
    assert(!zpers_decode(&r, buf, SIZE_MAX));
}

static bool increment(zpers_record *r)
{
    const zpers_field *old = zpers_get(r, 0);
    return zpers_put(r, (zpers_field){ .type = ZPERS_U64, .u64 = old ? old->u64 + 1 : 1 });
}

static bool fail(zpers_record *r)
{
    r->count = 0;
    return false;
}

static void migration(void)
{
    zpers_migrator m = {0};
    zpers_record r = {0};
    assert(!zpers_register(&m, (zpers_step){1, 1, increment}));
    assert(!zpers_register(&m, (zpers_step){UINT32_MAX, 0, increment}));
    assert(zpers_register(&m, (zpers_step){1, 2, increment}));
    assert(!zpers_register(&m, (zpers_step){2, 1, increment}));
    assert(!zpers_register(&m, (zpers_step){1, 3, increment}));
    assert(!zpers_migrate(&m, &r, 1, 3) && !r.count);
    assert(zpers_register(&m, (zpers_step){2, 3, increment}));
    assert(zpers_migrate(&m, &r, 1, 3) && r.fields[0].u64 == 2);
    assert(!zpers_migrate(&m, &r, 3, 1));
    assert(zpers_register(&m, (zpers_step){3, 4, fail}));
    assert(!zpers_migrate(&m, &r, 1, 4));
    assert(r.count == 1 && r.fields[0].u64 == 2);
    for (unsigned i = 4; i <= ZPERS_STEPS; ++i)
        assert(zpers_register(&m, (zpers_step){i, i + 1, increment}));
    assert(!zpers_register(&m, (zpers_step){100, 101, increment}));
}

typedef struct {
    zpers_slot disk;
    size_t remaining;
} medium;

static bool limited(void *ctx, unsigned bank, size_t offset, const uint8_t *data, size_t n)
{
    medium *m = ctx;
    size_t copied = n < m->remaining ? n : m->remaining;
    memcpy(m->disk.bank[bank] + offset, data, copied);
    m->remaining -= copied;
    return copied == n;
}

static void recovery(void)
{
    zpers_slot slot = {0};
    zpers_snapshot out = {0};
    zpers_record r = {0};
    assert(!zpers_load(&slot, &out));
    assert(zpers_commit(&slot, 1, &r, NULL, NULL));
    assert(increment(&r) && zpers_commit(&slot, 2, &r, NULL, NULL));
    assert(!zpers_commit(&slot, 1, &r, NULL, NULL));
    assert(increment(&r));
    /* 32 header + 15 payload + one invalidation byte. */
    for (size_t cut = 0; cut <= 48; ++cut) {
        medium m = {slot, cut};
        zpers_slot cache = slot;
        assert(zpers_commit(&cache, 3, &r, limited, &m) == (cut == 48));
        assert(zpers_load(&m.disk, &out));
        assert(out.generation == (cut == 48 ? 3u : 2u));
        assert(out.record.fields[0].u64 == out.generation - 1);
    }
    for (size_t i = 0; i < 47; ++i) {
        zpers_slot corrupt = slot;
        corrupt.bank[1][i] ^= 1;
        assert(zpers_load(&corrupt, &out) && out.generation == 1);
    }
    slot.bank[0][0] = slot.bank[1][0] = 0;
    assert(!zpers_load(&slot, &out) && out.generation == 1);
}

static void vectors(void)
{
    const uint8_t first[] = {130,69,9,152,194,207,81,143,154,161,242,236};
    const uint8_t last[] = {237,157,160,185,174,171,55,33,51,42,25,216};
    zpers_slot slot = {0};
    zpers_record r = {0};
    zpers_snapshot out;
    assert(zpers_commit(&slot, 1, &r, NULL, NULL));
    assert(!memcmp(slot.bank[0] + 20, first, sizeof first));
    memset(slot.bank[0] + 8, 255, 8);
    memcpy(slot.bank[0] + 20, last, sizeof last);
    assert(zpers_load(&slot, &out) && out.generation == UINT64_MAX);
    assert(!zpers_commit(&slot, 1, &r, NULL, NULL));
}

int main(void)
{
    codec();
    bounds();
    migration();
    recovery();
    vectors();
    puts("zpersistence tests passed");
    return 0;
}
