/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPB_INTERNAL_H
#define ZPB_INTERNAL_H

#include "zplaybench/zplaybench.h"

bool zpb_name_copy(char dst[ZPLAYBENCH_NAME_CAP], const char *src);
bool zpb_stored_name_ok(const char name[ZPLAYBENCH_NAME_CAP]);
bool zpb_overlap(const void *a, size_t a_size, const void *b, size_t b_size);
bool zpb_run_valid(const struct zpb_run *run);
uint64_t zpb_hash_bytes(uint64_t state, const void *bytes, size_t size);
uint64_t zpb_hash_u64(uint64_t state, uint64_t value);
uint64_t zpb_hash_name(uint64_t state, const char *name);

/* Fills every report field except digest. Scratch length is at least 2 * count. */
bool zpb_ow_measure(const struct zpb_ow_sample *samples, size_t count,
                    const struct zpb_ow_targets *targets, uint64_t *scratch,
                    struct zpb_ow_report *out);

#endif
