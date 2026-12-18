/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcfg/zcfg.h"

#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void registration(void)
{
    struct zcg_entry e[2];
    struct zcg_store s;
    assert(!zcg_store_init(NULL, e, 2));
    assert(!zcg_store_init(&s, NULL, 2));
    assert(!zcg_store_init(&s, e, 0));
    assert(!s.entries && !s.cap && !s.count && !s.global_rev);
    assert(zcg_store_init(&s, e, 2));
    const char *bad[] = {NULL, "", "A", "a b", "a=b", "01234567890123456789012345678901"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i)
        assert(!zcg_reg_bool(&s, bad[i], true));
    assert(!zcg_reg_int64(&s, "n", -2, -1, 1));
    assert(!zcg_reg_double(&s, "d", 2, 0, 1));
    assert(!zcg_reg_double(&s, "d", NAN, 0, 1));
    assert(!zcg_reg_double(&s, "d", 0, -INFINITY, 1));
    assert(!zcg_reg_double(&s, "d", 0, 0, NAN));
    assert(!zcg_reg_str(&s, "s", NULL));
    assert(!zcg_reg_str(&s, "s", "x\n"));
    assert(!zcg_reg_str(&s, "s", "\177"));
    assert(s.count == 0);
    assert(zcg_reg_bool(&s, "a.b_9-", true));
    assert(!zcg_reg_str(&s, "a.b_9-", ""));
    char value[65];
    memset(value, 'v', 64);
    value[64] = 0;
    assert(!zcg_reg_str(&s, "s", value));
    value[63] = 0;
    assert(zcg_reg_str(&s, "0123456789012345678901234567890", value));
    assert(!zcg_reg_bool(&s, "extra", false));
    assert(s.count == 2 && !s.global_rev);
}

static void errors(struct zcg_store *s)
{
    int64_t i = 5;
    double d = 5;
    bool b = true;
    char out[8] = "oops";
    size_t len = 5;
    assert(!zcg_get_int64(s, "name", &i) && !i);
    assert(!zcg_get_double(NULL, "volume", &d) && !d);
    assert(!zcg_get_bool(s, NULL, &b) && !b);
    assert(!zcg_get_str(s, "missing", out, sizeof out) && !out[0]);
    assert(!zcg_get_int64(s, "limit", NULL));
    assert(!zcg_set_bool(s, "limit", true));
    assert(!zcg_set_int64(s, "limit", 33));
    assert(!zcg_set_double(s, "volume", -1));
    assert(!zcg_set_double(s, "volume", NAN));
    assert(!zcg_set_str(s, "name", "bad\t"));
    assert(!zcg_set_str(s, "name", NULL));
    assert(!zcg_reset_all(NULL));
    assert(!zcg_apply_text(s, NULL, 0));
    assert(!zcg_serialize(s, NULL, 0, &len) && !len);
    assert(!s->global_rev);
}

static void rollback(struct zcg_store *s)
{
    const char *bad[] = {
        "missing=x", "limit", "=x", "limit=0", "limit=1.2", "limit= 1", "limit=2x",
        "limit=9223372036854775808", "limit=-9223372036854775809", "muted=1", "muted=True",
        "volume=nan", "volume=inf", "volume=0x1p0", "volume=1e", "volume=1.",
        "volume=1e999", "volume=1e-999", "volume=2", "volume=", "volume=1 ",
        "name=x\177", "name=x\r", "name=\t"
    };
    unsigned char snapshot[4 * sizeof(struct zcg_entry)];
    memcpy(snapshot, s->entries, sizeof snapshot);
    uint32_t rev = s->global_rev;
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        char text[128];
        int n = snprintf(text, sizeof text, "limit=3\nmuted=true\n%s\nname=x", bad[i]);
        assert(n > 0 && (size_t)n < sizeof text);
        assert(!zcg_apply_text(s, text, (size_t)n));
        assert(!memcmp(snapshot, s->entries, sizeof snapshot));
        assert(s->global_rev == rev);
    }
    const char nul[] = "limit=1\nname=a\0b";
    assert(!zcg_apply_text(s, nul, sizeof nul - 1));
    assert(!memcmp(snapshot, s->entries, sizeof snapshot));
}

static void roundtrip(struct zcg_store *s)
{
    const char expected[] = "limit=16\nmuted=false\nname=Room #2\nvolume=0.75\n";
    char out[sizeof expected];
    size_t len;
    assert(!zcg_serialize(s, out, sizeof out - 1, &len));
    assert(!len && !out[0]);
    assert(zcg_serialize(s, out, sizeof out, &len));
    assert(len == sizeof expected - 1 && !strcmp(out, expected));
    assert(zcg_reset_all(s) && s->global_rev == 8);
    assert(s->entries[0].d_val == 1 && !*s->entries[1].s_val);
    assert(s->entries[2].b_val && s->entries[3].i_val == 8);
    assert(zcg_reset_all(s) && s->global_rev == 8);
    assert(zcg_apply_text(s, out, len) && s->global_rev == 12);
    assert(zcg_apply_text(s, out, len) && s->global_rev == 12);
    assert(zcg_serialize(s, out, sizeof out, &len) && !strcmp(out, expected));
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; ++i)
        hash = (hash ^ (unsigned char)out[i]) * UINT64_C(1099511628211);
    printf("FNV-1a-64 %016" PRIx64 "\n", hash);
}

static void extremes(void)
{
    struct zcg_store s;
    struct zcg_entry e[3];
    char out[256];
    size_t len;
    assert(zcg_store_init(&s, e, 3));
    assert(zcg_serialize(&s, out, sizeof out, &len) && !len && !*out);
    assert(zcg_reg_int64(&s, "i", 0, INT64_MIN, INT64_MAX));
    assert(zcg_reg_double(&s, "d", 0, -DBL_MAX, DBL_MAX));
    assert(zcg_reg_str(&s, "s", ""));
    const char config[] = "\n# comment\ni=-9223372036854775808\ns= a=b # ";
    assert(zcg_apply_text(&s, config, sizeof config - 1));
    assert(e[0].i_val == INT64_MIN && !strcmp(e[2].s_val, " a=b # "));
    const double values[] = {-0.0, DBL_TRUE_MIN, -DBL_MAX, 0.1, 1.0 + DBL_EPSILON};
    for (size_t j = 0; j < sizeof values / sizeof *values; ++j) {
        assert(zcg_set_double(&s, "d", values[j]));
        assert(zcg_serialize(&s, out, sizeof out, &len));
        assert(zcg_reset_all(&s));
        assert(!signbit(e[1].d_val));
        assert(zcg_apply_text(&s, out, len));
        assert(signbit(e[1].d_val) == signbit(values[j]));
        assert(e[1].d_val == values[j] && e[0].i_val == INT64_MIN);
    }
}

int main(void)
{
    struct zcg_store s;
    struct zcg_entry e[4];
    registration();
    extremes();
    assert(zcg_store_init(&s, e, 4));
    assert(zcg_reg_double(&s, "volume", 1, 0, 1));
    assert(zcg_reg_str(&s, "name", ""));
    assert(zcg_reg_bool(&s, "muted", true));
    assert(zcg_reg_int64(&s, "limit", 8, 1, 32));
    errors(&s);
    for (size_t j = 0; j < 4; ++j) assert(!e[j].dirty && !e[j].revision);
    assert(zcg_set_double(&s, "volume", 0.75));
    assert(zcg_set_str(&s, "name", "Room #2"));
    assert(zcg_set_bool(&s, "muted", false));
    assert(zcg_set_int64(&s, "limit", 16));
    assert(zcg_set_int64(&s, "limit", 16));
    assert(s.global_rev == 4);
    for (size_t j = 0; j < 4; ++j) assert(e[j].dirty && e[j].revision == 1);
    int64_t i;
    double d;
    char name[64];
    bool b;
    assert(zcg_get_int64(&s, "limit", &i) && i == 16);
    assert(zcg_get_double(&s, "volume", &d) && d == 0.75);
    assert(zcg_get_bool(&s, "muted", &b) && !b);
    assert(!zcg_get_str(&s, "name", name, 7) && !name[0]);
    assert(zcg_get_str(&s, "name", name, sizeof name) && !strcmp(name, "Room #2"));
    rollback(&s);
    roundtrip(&s);
    return 0;
}
