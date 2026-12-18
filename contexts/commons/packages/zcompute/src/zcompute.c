/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcompute/zcompute.h"

uint64_t zcomp_digest(const void *data, size_t len)
{
    const unsigned char *bytes = data;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; ++i)
        hash = (hash ^ bytes[i]) * UINT64_C(1099511628211);
    return hash;
}

static bool usable(const zcomp_cache *cache)
{
    return cache && cache->slots && cache->capacity && cache->count <= cache->capacity;
}

static size_t lookup(const zcomp_cache *cache, uint64_t input, uint64_t toolchain)
{
    for (size_t i = 0; i < cache->count; ++i)
        if (cache->slots[i].input_digest == input && cache->slots[i].toolchain_digest == toolchain)
            return i;
    return cache->count;
}

/* Most recent first, so eviction needs no wrapping timestamp. */
static void promote(zcomp_cache *cache, size_t index, zcomp_result result)
{
    for (; index; --index)
        cache->slots[index] = cache->slots[index - 1];
    cache->slots[0] = result;
}

bool zcomp_cache_put(zcomp_cache *cache, zcomp_result result)
{
    if (!usable(cache))
        return false;
    size_t i = lookup(cache, result.input_digest, result.toolchain_digest);
    if (i == cache->capacity)
        --i;
    else if (i == cache->count)
        ++cache->count;
    promote(cache, i, result);
    return true;
}

bool zcomp_cache_get(zcomp_cache *cache, uint64_t input, uint64_t toolchain,
                     zcomp_result *out)
{
    if (!usable(cache) || !out)
        return false;
    size_t i = lookup(cache, input, toolchain);
    if (i == cache->count)
        return false;
    *out = cache->slots[i];
    promote(cache, i, *out);
    return true;
}

static uint64_t bit(size_t index)
{
    return UINT64_C(1) << index;
}

static size_t find_job(const zcomp_plan *plan, uint32_t id)
{
    for (size_t i = 0; i < plan->job_count; ++i)
        if (plan->jobs[i].job_id == id)
            return i;
    return plan->job_count;
}

static bool dependencies(const zcomp_plan *plan, uint64_t *needs)
{
    for (size_t i = 0; i < plan->job_count; ++i) {
        const zcomp_job *job = &plan->jobs[i];
        if (find_job(plan, job->job_id) != i || job->dep_count > ZCOMP_MAX_JOBS)
            return false;
        for (size_t j = 0; j < job->dep_count; ++j) {
            size_t dep = find_job(plan, job->dep_ids[j]);
            if (dep == plan->job_count || (needs[i] & bit(dep)))
                return false;
            needs[i] |= bit(dep);
        }
    }
    return true;
}

bool zcomp_topo_schedule(const zcomp_plan *plan, size_t order[ZCOMP_MAX_JOBS])
{
    uint64_t needs[ZCOMP_MAX_JOBS] = {0}, done = 0;
    if (!plan || !order || plan->job_count > ZCOMP_MAX_JOBS ||
        (plan->job_count && !plan->jobs) || !dependencies(plan, needs))
        return false;
    for (size_t n = 0; n < plan->job_count; ++n) {
        size_t i = 0;
        while (i < plan->job_count && ((done & bit(i)) || (needs[i] & ~done)))
            ++i;
        if (i == plan->job_count)
            return false;
        order[n] = i;
        done |= bit(i);
    }
    return true;
}

/* Divide before multiplying. Both residual products fit in 64 bits. */
static bool transfer(const zcomp_job *job, const zcomp_worker *worker, uint64_t *us)
{
    if (worker->is_local) {
        *us = 0;
        return true;
    }
    uint64_t rate = worker->link_mbps;
    if (!rate)
        return false;
    uint64_t a = job->input_bytes, b = job->output_bytes;
    uint64_t tail = worker->rtt_us + ((a % rate + b % rate) * 8 + rate - 1) / rate;
    uint64_t limit = (UINT64_MAX - tail) / 8;
    if (a / rate > limit || b / rate > limit - a / rate)
        return false;
    *us = tail + (a / rate + b / rate) * 8;
    return true;
}

static bool score(const zcomp_job *job, const zcomp_worker *worker, zcomp_placement *p)
{
    if ((worker->caps & job->required_caps) != job->required_caps ||
        worker->ram_mib < job->min_ram_mib || worker->vram_mib < job->min_vram_mib ||
        !worker->cores || worker->thermal_pct >= 100 || !transfer(job, worker, &p->transfer_us))
        return false;
    uint64_t speed = (uint64_t)worker->cores * (100 - worker->thermal_pct);
    uint64_t base = job->estimated_local_us;
    uint64_t tail = (base % speed * 100 + speed - 1) / speed;
    uint64_t left = UINT64_MAX - p->transfer_us;
    if (tail > left || base / speed > (left - tail) / 100)
        return false;
    p->exec_us = base / speed * 100 + tail;
    return true;
}

static bool place(const zcomp_plan *plan, const zcomp_job *job, zcomp_placement *out)
{
    zcomp_result hit;
    *out = (zcomp_placement){.job_id = job->job_id, .worker = SIZE_MAX};
    if (zcomp_cache_get(plan->cache, job->input_digest, plan->toolchain_digest, &hit)) {
        out->output_digest = hit.output_digest;
        out->saved_us = hit.saved_us;
        return true;
    }
    uint64_t best = UINT64_MAX;
    bool local = false;
    for (size_t i = 0; i < plan->worker_count; ++i) {
        const zcomp_worker *worker = &plan->workers[i];
        zcomp_placement p = {.job_id = job->job_id, .worker = i};
        if (!(job->allowed_workers & bit(i)) || !score(job, worker, &p))
            continue;
        uint64_t cost = p.transfer_us + p.exec_us;
        if (out->worker == SIZE_MAX || cost < best || (cost == best && !local && worker->is_local)) {
            *out = p;
            best = cost;
            local = worker->is_local;
        }
    }
    return out->worker != SIZE_MAX;
}

bool zcomp_assign(zcomp_plan *plan)
{
    size_t order[ZCOMP_MAX_JOBS];
    if (!plan)
        return false;
    plan->count = 0;
    if (plan->worker_count > ZCOMP_MAX_WORKERS || (plan->worker_count && !plan->workers) ||
        !zcomp_topo_schedule(plan, order))
        return false;
    for (size_t i = 0; i < plan->job_count; ++i)
        if (!place(plan, &plan->jobs[order[i]], &plan->placements[i]))
            return false;
    plan->count = plan->job_count;
    return true;
}

typedef struct {
    char *buf;
    size_t len, capacity;
} json_output;

static void append(json_output *dst, const char *s)
{
    while (*s && dst->len < dst->capacity)
        dst->buf[dst->len++] = *s++;
}

static void number(json_output *dst, uint64_t value)
{
    char digits[21] = {0};
    size_t pos = 20;
    do {
        digits[--pos] = (char)('0' + value % 10);
        value /= 10;
    } while (value);
    append(dst, digits + pos);
}

static void placement_json(json_output *dst, const zcomp_placement *p)
{
    append(dst, "{\"job_id\":");
    number(dst, p->job_id);
    if (p->worker == SIZE_MAX) {
        append(dst, ",\"worker\":null,\"output_digest\":");
        number(dst, p->output_digest);
        append(dst, ",\"saved_us\":");
        number(dst, p->saved_us);
    } else {
        append(dst, ",\"worker\":");
        number(dst, p->worker);
        append(dst, ",\"transfer_us\":");
        number(dst, p->transfer_us);
        append(dst, ",\"exec_us\":");
        number(dst, p->exec_us);
    }
    append(dst, "}");
}

size_t zcomp_plan_json(const zcomp_plan *plan, char *buf, size_t capacity)
{
    if (!buf || !capacity)
        return 0;
    buf[0] = '\0';
    if (!plan || plan->count > ZCOMP_MAX_JOBS || plan->count != plan->job_count)
        return 0;
    json_output dst = {.buf = buf, .capacity = capacity};
    append(&dst, "{\"placements\":[");
    for (size_t i = 0; i < plan->count; ++i) {
        if (i)
            append(&dst, ",");
        placement_json(&dst, &plan->placements[i]);
    }
    append(&dst, "]}");
    if (dst.len == capacity) {
        buf[0] = '\0';
        return 0;
    }
    buf[dst.len] = '\0';
    return dst.len;
}
