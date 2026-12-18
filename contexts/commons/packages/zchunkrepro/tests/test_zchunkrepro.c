// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zchunkrepro/zchunkrepro.h"

#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return 1; } } while (0)

static const uint8_t token = 42;

static bool test_auth(const zcr_claim *c, const void *context)
{
    return context == &token && c->signature_size == 1 && *c->signature == token;
}

typedef struct {
    zcr_policy p;
    zcr_claim c[ZCR_LIMIT];
} fixture;

static void setup(fixture *f)
{
    *f = (fixture){.p = {
        .pin_count = 3, .min_builders = 3, .min_host_classes = 2,
        .required_source_root = {4}, .required_recipe_hash = {5},
        .authenticate = test_auth, .context = &token
    }};
    for (size_t i = 0; i < ZCR_LIMIT; ++i) {
        zcr_pin *pin = &f->p.pins[i % 3];
        zcr_claim *c = &f->c[i];
        c->builder_id[31] = pin->builder_id[31] = i % 3 + 1;
        c->distinct_host_class = pin->distinct_host_class = i % 3 == 2 ? 255 : 1;
        c->source_root[0] = 4;
        c->recipe_hash[0] = 5;
        c->target_arch = i / 3 % ZCR_TARGETS;
        c->binary_chunk_root[31] = 10 + c->target_arch;
        c->signature = &token;
        c->signature_size = 1;
    }
}

static bool zero(const void *data, size_t n)
{
    const unsigned char *bytes = data;
    for (size_t i = 0; i < n; ++i)
        if (bytes[i])
            return false;
    return true;
}

static bool fails(const zcr_policy *p, const zcr_claim *c, size_t n, enum zcr_status expected)
{
    zcr_matrix m;
    zcr_dissent d;
    memset(&m, 0xff, sizeof m);
    memset(&d, 0xff, sizeof d);
    return zcr_check_matrix(p, c, n, &m, &d) == expected &&
           zero(&m, sizeof m) && zero(&d, sizeof d);
}

static int targets(void)
{
    fixture f;
    setup(&f);
    zcr_matrix m;
    CHECK(zcr_check_matrix(&f.p, f.c, 6, &m, NULL) == ZCR_OK);
    CHECK(m.certified_mask == 3);
    for (size_t i = 0; i < 2; ++i) {
        CHECK(m.target[i].builders == 3 && m.target[i].host_classes == 2);
        CHECK(memcmp(m.target[i].binary_chunk_root, f.c[i * 3].binary_chunk_root, 32) == 0);
    }
    CHECK(zero(&m.target[2], sizeof m.target[2]));
    CHECK(zcr_check_matrix(&f.p, f.c, 32, &m, NULL) == ZCR_OK);
    CHECK(m.certified_mask == 15 && m.target[3].builders == 3);
    CHECK(fails(&f.p, f.c + 3, 3, ZCR_ERR_MISSING_RV64));
    CHECK(fails(&f.p, f.c, 5, ZCR_ERR_QUORUM));
    return 0;
}

static int quorum(void)
{
    fixture f;
    setup(&f);
    zcr_quorum q;
    CHECK(zcr_verify_quorum(&f.p, f.c + 3, 3, &q, NULL) == ZCR_OK);
    CHECK(q.builders == 3 && q.host_classes == 2 && q.binary_chunk_root[31] == 11);
    CHECK(zcr_verify_quorum(&f.p, f.c, 4, &q, NULL) == ZCR_ERR_INVALID);
    CHECK(zero(&q, sizeof q));
    f.c[3] = f.c[0];
    CHECK(zcr_verify_quorum(&f.p, f.c, 4, &q, NULL) == ZCR_OK);
    CHECK(q.builders == 3 && q.host_classes == 2);
    f.c[2] = f.c[1];
    CHECK(zcr_verify_quorum(&f.p, f.c, 3, &q, NULL) == ZCR_ERR_QUORUM);
    CHECK(zero(&q, sizeof q));
    f.p.min_builders = 2;
    CHECK(fails(&f.p, f.c, 2, ZCR_ERR_QUORUM));
    f.p.min_host_classes = 1;
    CHECK(fails(&f.p, f.c, 1, ZCR_ERR_QUORUM));
    return 0;
}

static int conflicts(void)
{
    fixture f;
    setup(&f);
    zcr_dissent d;
    zcr_quorum q;
    memset(&q, 0xff, sizeof q);
    f.c[2] = f.c[1];
    f.c[2].binary_chunk_root[31]++;
    CHECK(zcr_verify_quorum(&f.p, f.c, 3, &q, &d) == ZCR_ERR_EQUIVOCATION);
    CHECK(zero(&q, sizeof q));
    CHECK(d.first[31] == 2 && d.second[31] == 2);
    CHECK(zcr_verify_quorum(&f.p, f.c + 1, 2, &q, NULL) == ZCR_ERR_EQUIVOCATION);
    setup(&f);
    f.c[4].binary_chunk_root[31]++;
    zcr_matrix m;
    memset(&m, 0xff, sizeof m);
    CHECK(zcr_check_matrix(&f.p, f.c, 6, &m, &d) == ZCR_ERR_NONDETERMINISM);
    CHECK(zero(&m, sizeof m));
    CHECK(d.target_arch == ZCR_LINUX_X64);
    CHECK(memcmp(d.first, f.c[3].builder_id, 32) == 0);
    CHECK(memcmp(d.second, f.c[4].builder_id, 32) == 0);
    f.c[4].signature_size = 2;
    CHECK(fails(&f.p, f.c, 6, ZCR_ERR_SIGNATURE));
    return 0;
}

static int invalid(void)
{
    fixture f;
    setup(&f);
    CHECK(fails(NULL, f.c, 3, ZCR_ERR_INVALID));
    CHECK(fails(&f.p, NULL, 3, ZCR_ERR_INVALID));
    CHECK(fails(&f.p, f.c, 0, ZCR_ERR_INVALID));
    CHECK(fails(&f.p, f.c, 33, ZCR_ERR_INVALID));
    CHECK(zcr_check_matrix(&f.p, f.c, 3, NULL, NULL) == ZCR_ERR_INVALID);
    CHECK(zcr_verify_quorum(&f.p, f.c, 3, NULL, NULL) == ZCR_ERR_INVALID);
    f.c[0].target_arch = ZCR_TARGETS;
    CHECK(fails(&f.p, f.c, 3, ZCR_ERR_INVALID));
    f.p.pin_count = 33;
    CHECK(fails(&f.p, f.c + 3, 3, ZCR_ERR_INVALID));
    return 0;
}

static int trust(void)
{
    fixture f;
    setup(&f);
    f.c[0].builder_id[0]++;
    CHECK(fails(&f.p, f.c, 3, ZCR_ERR_UNPINNED));
    setup(&f);
    f.c[0].source_root[31]++;
    CHECK(fails(&f.p, f.c, 3, ZCR_ERR_POLICY));
    setup(&f);
    f.c[0].recipe_hash[31]++;
    CHECK(fails(&f.p, f.c, 3, ZCR_ERR_POLICY));
    setup(&f);
    f.c[0].distinct_host_class++;
    CHECK(fails(&f.p, f.c, 3, ZCR_ERR_POLICY));
    setup(&f);
    f.c[0].signature = NULL;
    CHECK(fails(&f.p, f.c, 3, ZCR_ERR_INVALID));
    setup(&f);
    f.p.pins[1] = f.p.pins[0];
    CHECK(fails(&f.p, f.c, 3, ZCR_ERR_INVALID));
    setup(&f);
    f.p.authenticate = NULL;
    CHECK(fails(&f.p, f.c, 3, ZCR_ERR_INVALID));
    return 0;
}

int main(void)
{
    return targets() || quorum() || conflicts() || invalid() || trust();
}
