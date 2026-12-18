/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBK_INTERNAL_H
#define ZBK_INTERNAL_H

#include "zbake/zbake.h"

#include <stdbool.h>

struct zbk_sha3 {
    uint64_t a[25];
    size_t fill;
};

void zbk_sha3_init(struct zbk_sha3 *s);
void zbk_sha3_update(struct zbk_sha3 *s, const void *data, size_t n);
void zbk_sha3_u32(struct zbk_sha3 *s, uint32_t v); /* little-endian */
void zbk_sha3_final(struct zbk_sha3 *s, uint8_t out[ZBK_HASH_LEN]);

bool zbk_overlap(const void *a, size_t an, const void *b, size_t bn);
size_t zbk_target_count(const struct zbk_job *job);

/* True if units[0..n) is exactly the plan of a valid job. */
bool zbk_plan_verify(const struct zbk_job *job, const struct zbk_unit *units,
                     size_t n, size_t *elements);

#endif /* ZBK_INTERNAL_H */
