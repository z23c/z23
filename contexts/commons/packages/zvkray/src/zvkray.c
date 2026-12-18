/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvkr_internal.h"

static bool valid_range(const struct zvkr_range *r)
{
    return r->ptr && (uintptr_t)r->ptr % r->alignment == 0 &&
        r->count <= SIZE_MAX / r->width &&
        r->count * r->width <= UINTPTR_MAX - (uintptr_t)r->ptr;
}

bool zvkr_disjoint(const struct zvkr_range *a, const struct zvkr_range *b)
{
    uintptr_t pa = (uintptr_t)a->ptr, pb = (uintptr_t)b->ptr;
    return pa <= pb ? pb - pa >= a->count * a->width : pa - pb >= b->count * b->width;
}

enum zcontract_err zvkr_ranges(const struct zvkr_range *ranges, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!valid_range(&ranges[i]))
            return ZCONTRACT_INVALID_ARG;
        for (size_t j = 0; j < i; ++j)
            if (!zvkr_disjoint(&ranges[i], &ranges[j]))
                return ZCONTRACT_INVALID_ARG;
    }
    return ZCONTRACT_OK;
}

struct zvkr_aabb zvkr_empty_box(void)
{
    return (struct zvkr_aabb){{DBL_MAX, DBL_MAX, DBL_MAX}, {-DBL_MAX, -DBL_MAX, -DBL_MAX}};
}

void zvkr_include(struct zvkr_aabb *box, const struct zvkr_aabb *other)
{
    for (unsigned a = 0; a < 3; ++a) {
        if (other->lo[a] < box->lo[a])
            box->lo[a] = other->lo[a];
        if (other->hi[a] > box->hi[a])
            box->hi[a] = other->hi[a];
    }
}
