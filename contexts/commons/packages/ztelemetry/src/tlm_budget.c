/* SPDX-License-Identifier: Apache-2.0 */
#include "ztlm_internal.h"

static void update(ztlm_meter *m, uint64_t used)
{
    m->used_bytes = used;
    if (used > m->peak_bytes)
        m->peak_bytes = used;
    m->breached = used > m->budget_bytes;
}

static bool adjust(ztlm_ledger *l, ztlm_pool p, ztlm_category c, uint64_t n, bool add)
{
    if (!l || (unsigned)p >= ZTLM_POOLS || (unsigned)c >= ZTLM_CATEGORIES)
        return false;
    ztlm_meter *pool = &l->total[p], *category = &l->category[p][c];
    uint64_t a = pool->used_bytes, b = category->used_bytes;
    if (add) {
        if (!ztlm_fits(a, n) || !ztlm_fits(b, n))
            return false;
        update(pool, a + n);
        update(category, b + n);
    } else {
        if (a < n || b < n)
            return false;
        update(pool, a - n);
        update(category, b - n);
    }
    return true;
}

bool ztlm_add(ztlm_ledger *l, ztlm_pool p, ztlm_category c, uint64_t bytes)
{
    return adjust(l, p, c, bytes, true);
}

bool ztlm_sub(ztlm_ledger *l, ztlm_pool p, ztlm_category c, uint64_t bytes)
{
    return adjust(l, p, c, bytes, false);
}
