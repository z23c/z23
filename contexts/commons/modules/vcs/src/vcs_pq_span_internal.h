/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: Shared private span-disjointness helper for VCS PQ signing modules. */
#ifndef ZCL_VCS_PQ_SPAN_INTERNAL_H
#define ZCL_VCS_PQ_SPAN_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct vcs_pq_span {
    const void *ptr;
    size_t len;
};

static inline bool vcs_pq_spans_disjoint(const struct vcs_pq_span *s, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        uintptr_t a = (uintptr_t)s[i].ptr;
        if (!a || s[i].len > UINTPTR_MAX - a) return false;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t b = (uintptr_t)s[j].ptr;
            if (a < b + s[j].len && b < a + s[i].len) return false;
        }
    }
    return true;
}

#endif
