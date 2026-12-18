/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scenario.h"
#include <inttypes.h>

int main(void)
{
    struct scenario s = {0};
    if (!run_scenarios(&s)) return 1;
    printf("7 pages, %.3fx compression, max position error %.6g of AABB diagonal, "
        "max normal error %.3f degrees\n", s.ratio, s.position_error, s.normal_error);
    printf("%zu resident pages, %" PRIu64 " of %" PRIu64 " VRAM bytes, %" PRIu64
        " evictions, %" PRIu64 " hits, %" PRIu64 " misses\n", s.cache.stats.resident_pages,
        s.cache.stats.resident_bytes, s.cache.page_budget_bytes, s.cache.stats.evictions,
        s.cache.stats.cache_hits, s.cache.stats.cache_misses);
    printf("Page digest %016" PRIx64 "\n", zcontract_digest_finish(&s.digest));
    return 0;
}
