/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: deterministic integer token-bucket boundary and cadence tests. */
#include "test/test_core.h"
#include "util/token_bucket.h"
#include <stdio.h>

static int bucket_check(bool ok, const char *name)
{
    printf("token_bucket: %s... %s\n", name, ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}
#define CHECK(expr) failures += bucket_check((expr), #expr)

static int bucket_validation(void)
{
    int failures = 0;
    struct zcl_token_bucket tb = {0};
    CHECK(!zcl_token_bucket_init(NULL, 1, 1, 0));
    CHECK(!zcl_token_bucket_init(&tb, 0, 1, 0));
    CHECK(!zcl_token_bucket_init(&tb, 1, 0, 0));
    CHECK(!zcl_token_bucket_init(&tb, 1, 1, 2));
    CHECK(zcl_token_bucket_available(&tb, 0) == 0);
    CHECK(!zcl_token_bucket_consume(&tb, 0, 0));
    CHECK(zcl_token_bucket_wait_ms(&tb, 0, 0) == UINT64_MAX);
    CHECK(zcl_token_bucket_available(NULL, 0) == 0);
    CHECK(!zcl_token_bucket_consume(NULL, 0, 0));
    CHECK(zcl_token_bucket_wait_ms(NULL, 0, 0) == UINT64_MAX);
    zcl_token_bucket_reset(NULL, 5);
    CHECK(zcl_token_bucket_init(&tb, 5, 1, 3));
    CHECK(zcl_token_bucket_available(&tb, UINT64_MAX) == 3);
    zcl_token_bucket_reset(&tb, 9);
    CHECK(tb.tokens == 5 && tb.rem_token_ms == 0 && !tb.seeded);
    return failures;
}

static int bucket_burst(void)
{
    int failures = 0;
    struct zcl_token_bucket tb;
    CHECK(zcl_token_bucket_init(&tb, 5, 1, 5));
    CHECK(zcl_token_bucket_consume(&tb, 0, 3));
    CHECK(!zcl_token_bucket_consume(&tb, 0, 3));
    CHECK(tb.tokens == 2);
    CHECK(!zcl_token_bucket_consume(&tb, 0, 6));
    CHECK(tb.tokens == 2);
    CHECK(zcl_token_bucket_consume(&tb, 0, 0));
    CHECK(zcl_token_bucket_wait_ms(&tb, 0, 2) == 0);
    CHECK(zcl_token_bucket_wait_ms(&tb, 0, 6) == UINT64_MAX);
    CHECK(zcl_token_bucket_available(&tb, 250) == 2);
    CHECK(tb.rem_token_ms == 250);
    CHECK(zcl_token_bucket_wait_ms(&tb, 250, 3) == 750);
    CHECK(zcl_token_bucket_available(&tb, 100) == 2);
    CHECK(tb.last_ms == 250 && tb.rem_token_ms == 250);
    CHECK(zcl_token_bucket_wait_ms(&tb, 100, 3) == 900);
    CHECK(zcl_token_bucket_available(&tb, 1000) == 3);
    zcl_token_bucket_reset(&tb, 0);
    CHECK(!tb.seeded && tb.rem_token_ms == 0);
    CHECK(zcl_token_bucket_available(&tb, 9000) == 0);
    return failures;
}

static int bucket_fraction(void)
{
    int failures = 0;
    struct zcl_token_bucket tb;
    CHECK(zcl_token_bucket_init(&tb, 2, 1, 0));
    CHECK(zcl_token_bucket_available(&tb, 0) == 0);
    for (uint64_t i = 1; i <= 100; ++i)
        CHECK(zcl_token_bucket_available(&tb, i * 10) == i / 100);
    CHECK(tb.tokens == 1 && tb.rem_token_ms == 0);
    CHECK(zcl_token_bucket_init(&tb, 4, 3, 0));
    CHECK(zcl_token_bucket_wait_ms(&tb, 0, 1) == 334);
    CHECK(zcl_token_bucket_wait_ms(&tb, 111, 1) == 223);
    CHECK(tb.rem_token_ms == 333);
    CHECK(zcl_token_bucket_available(&tb, 333) == 0);
    CHECK(zcl_token_bucket_available(&tb, 334) == 1);
    CHECK(zcl_token_bucket_available(&tb, 2000) == 4);
    CHECK(tb.rem_token_ms == 0);
    CHECK(zcl_token_bucket_consume(&tb, 2000, 4));
    CHECK(zcl_token_bucket_available(&tb, 2001) == 0);
    return failures;
}

static int bucket_extreme(void)
{
    int failures = 0;
    struct zcl_token_bucket tb;
    CHECK(zcl_token_bucket_init(&tb, UINT64_MAX, UINT64_MAX, 0));
    CHECK(zcl_token_bucket_available(&tb, 0) == 0);
    CHECK(zcl_token_bucket_wait_ms(&tb, 0, UINT64_MAX) == 1000);
    CHECK(zcl_token_bucket_available(&tb, UINT64_MAX) == UINT64_MAX);
    CHECK(tb.rem_token_ms == 0);
    CHECK(zcl_token_bucket_init(&tb, UINT64_MAX, 1, 0));
    CHECK(zcl_token_bucket_wait_ms(&tb, 0, UINT64_MAX) == UINT64_MAX);
    CHECK(zcl_token_bucket_available(&tb, UINT64_MAX) == UINT64_MAX / 1000);
    CHECK(tb.rem_token_ms == UINT64_MAX % 1000);
    CHECK(zcl_token_bucket_init(&tb, UINT64_MAX, 1000, 0));
    CHECK(zcl_token_bucket_wait_ms(&tb, 0, UINT64_MAX - 1) == UINT64_MAX - 1);
    CHECK(zcl_token_bucket_available(&tb, UINT64_MAX) == UINT64_MAX);
    CHECK(zcl_token_bucket_init(&tb, 7, UINT64_MAX, 0));
    CHECK(zcl_token_bucket_wait_ms(&tb, 0, 7) == 1);
    CHECK(zcl_token_bucket_available(&tb, 1) == 7);
    return failures;
}

static int bucket_wait_overflow(void)
{
    int failures = 0;
    struct zcl_token_bucket tb;
    CHECK(zcl_token_bucket_init(&tb, UINT64_MAX, 1000, 0));
    CHECK(zcl_token_bucket_available(&tb, UINT64_MAX) == 0);
    CHECK(zcl_token_bucket_wait_ms(&tb, 0, 1) == UINT64_MAX);
    CHECK(zcl_token_bucket_wait_ms(&tb, UINT64_MAX - 1, 1) == 2);
    CHECK(tb.last_ms == UINT64_MAX && tb.tokens == 0);
    tb.rem_token_ms = 1000;
    CHECK(zcl_token_bucket_available(&tb, UINT64_MAX) == 0);
    CHECK(!zcl_token_bucket_consume(&tb, UINT64_MAX, 0));
    CHECK(zcl_token_bucket_wait_ms(&tb, UINT64_MAX, 0) == UINT64_MAX);
    return failures;
}

int test_token_bucket(void)
{
    return bucket_validation() + bucket_burst() + bucket_fraction() + bucket_extreme() + bucket_wait_overflow();
}
