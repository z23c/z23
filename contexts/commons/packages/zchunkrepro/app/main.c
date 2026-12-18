// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zchunkrepro/zchunkrepro.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* Closed demonstration with six local fixtures. Never accepts external input. */
static bool fixture_only(const zcr_claim *c, const void *context)
{
    return c->signature_size == 1 && c->signature == context;
}

static uint64_t digest(const zcr_matrix *m)
{
    uint64_t h = UINT64_C(14695981039346656037);
    const uint64_t prime = UINT64_C(1099511628211);
    h = (h ^ m->certified_mask) * prime;
    for (size_t i = 0; i < ZCR_TARGETS; ++i) {
        const zcr_quorum *q = &m->target[i];
        h = (h ^ q->builders) * prime;
        h = (h ^ q->host_classes) * prime;
        for (size_t j = 0; j < ZCR_BYTES; ++j)
            h = (h ^ q->binary_chunk_root[j]) * prime;
    }
    return h;
}

int main(void)
{
    const uint8_t marker = 1;
    zcr_policy p = {
        .pin_count = 3, .min_builders = 3, .min_host_classes = 2,
        .required_source_root = {11}, .required_recipe_hash = {12},
        .authenticate = fixture_only, .context = &marker
    };
    zcr_claim claims[6] = {0};
    for (size_t i = 0; i < 6; ++i) {
        size_t b = i % 3;
        zcr_claim *c = &claims[i];
        c->builder_id[0] = p.pins[b].builder_id[0] = b + 1;
        c->distinct_host_class = p.pins[b].distinct_host_class = 1 + b % 2;
        c->target_arch = i < 3 ? ZCR_RV64 : ZCR_LINUX_X64;
        memcpy(c->source_root, p.required_source_root, ZCR_BYTES);
        memcpy(c->recipe_hash, p.required_recipe_hash, ZCR_BYTES);
        c->binary_chunk_root[0] = 20 + c->target_arch;
        c->signature = &marker;
        c->signature_size = 1;
    }
    zcr_matrix m;
    if (zcr_check_matrix(&p, claims, 6, &m, NULL) != ZCR_OK || m.certified_mask != 3) {
        fputs("Fixture matrix verification failed\n", stderr);
        return 1;
    }
    return printf("mask=%u FNV-1a-64=%016" PRIx64 "\n",
                  (unsigned)m.certified_mask, digest(&m)) < 0 || fflush(stdout) != 0;
}
