/* SPDX-License-Identifier: Apache-2.0 */
#include "ztlm_internal.h"
#include <inttypes.h>
#include <stdio.h>

static bool valid(const ztlm_summary *s)
{
    return s && s->count && s->hitches <= s->count &&
           s->p50 <= s->p95 && s->p95 <= s->p99 && s->p99 <= s->max &&
           s->latest.elapsed_us <= s->max && s->latest.pass_count &&
           s->latest.pass_count <= ZTLM_MAX_PASSES &&
           (unsigned)s->latest.bound <= ZTLM_GPU;
}

size_t ztlm_report(const ztlm_summary *s, char *buf, size_t size)
{
    static const char *const bounds[] = { "balanced", "cpu", "gpu" };
    if (buf && size)
        buf[0] = '\0';
    if (!valid(s) || (!buf && size))
        return 0;
    const ztlm_pass *t = &s->latest.total;
    int n = snprintf(buf, size,
        "{\"frames\":%zu,\"hitches\":%zu,\"p50_us\":%" PRIu64
        ",\"p95_us\":%" PRIu64 ",\"p99_us\":%" PRIu64 ",\"max_us\":%" PRIu64
        ",\"latest\":{\"passes\":%zu,\"elapsed_us\":%" PRIu64
        ",\"bound\":\"%s\",\"cpu_us\":%" PRIu64 ",\"gpu_us\":%" PRIu64
        ",\"draw_calls\":%" PRIu64 ",\"visible_instances\":%" PRIu64
        ",\"triangles\":%" PRIu64 ",\"streaming_wait_us\":%" PRIu64 "}}",
        s->count, s->hitches, s->p50, s->p95, s->p99, s->max,
        s->latest.pass_count, s->latest.elapsed_us, bounds[s->latest.bound],
        t->cpu_us, t->gpu_us, t->draw_calls, t->visible_instances,
        t->triangles, t->streaming_wait_us);
    if (n < 0 || (buf && (size_t)n >= size)) {
        if (buf && size)
            buf[0] = '\0';
        return 0;
    }
    return (size_t)n;
}

uint64_t ztlm_digest(const ztlm_summary *s)
{
    char report[640];
    size_t n = ztlm_report(s, report, sizeof report);
    if (!n)
        return 0;
    uint64_t result = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < n; ++i) {
        result ^= (unsigned char)report[i];
        result *= UINT64_C(1099511628211);
    }
    return result;
}
