/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcompute/zcompute.h"

static bool add64(uint64_t a, uint64_t b, uint64_t *out)
{
    if (a > UINT64_MAX - b)
        return false;
    *out = a + b;
    return true;
}

static bool overlaps(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (!an || !bn)
        return false;
    return an > UINTPTR_MAX - x || bn > UINTPTR_MAX - y ||
           (x < y + bn && y < x + an);
}

static uint64_t bit(size_t index)
{
    return UINT64_C(1) << index;
}

static uint64_t count_mask(size_t count)
{
    return count == ZCOMP_MAX_JOBS ? UINT64_MAX : (UINT64_C(1) << count) - 1;
}

static bool counts_valid(const zcomp_plan *plan, const zcomp_replan_result *result)
{
    if (!plan || !result)
        return false;
    if (plan->job_count > ZCOMP_MAX_JOBS || plan->worker_count > ZCOMP_MAX_WORKERS ||
        plan->count != plan->job_count)
        return false;
    return (!plan->job_count || plan->jobs) && (!plan->worker_count || plan->workers);
}

static bool masks_valid(const zcomp_plan *plan, uint64_t completed, uint64_t offline)
{
    return !(completed & ~count_mask(plan->job_count)) &&
           !(offline & ~count_mask(plan->worker_count));
}

static bool cache_layout(const zcomp_plan *plan, size_t *bytes)
{
    *bytes = 0;
    if (!plan->cache)
        return true;
    const zcomp_cache *cache = plan->cache;
    if (cache->count > cache->capacity || (cache->capacity && !cache->slots) ||
        cache->capacity > SIZE_MAX / sizeof(*cache->slots))
        return false;
    *bytes = cache->capacity * sizeof(*cache->slots);
    return true;
}

static bool output_alias(const zcomp_plan *plan, const zcomp_replan_result *result,
                         size_t cache_bytes)
{
    size_t jobs = plan->job_count * sizeof(*plan->jobs);
    size_t workers = plan->worker_count * sizeof(*plan->workers);
    if (overlaps(result, sizeof *result, plan, sizeof *plan) ||
        overlaps(result, sizeof *result, plan->jobs, jobs) ||
        overlaps(result, sizeof *result, plan->workers, workers))
        return true;
    if (!plan->cache)
        return false;
    return overlaps(result, sizeof *result, plan->cache, sizeof *plan->cache) ||
           overlaps(result, sizeof *result, plan->cache->slots, cache_bytes);
}

static bool plan_alias(const zcomp_plan *plan, size_t cache_bytes)
{
    size_t jobs = plan->job_count * sizeof(*plan->jobs);
    size_t workers = plan->worker_count * sizeof(*plan->workers);
    if (overlaps(plan, sizeof *plan, plan->jobs, jobs) ||
        overlaps(plan, sizeof *plan, plan->workers, workers))
        return true;
    if (!plan->cache)
        return false;
    return overlaps(plan, sizeof *plan, plan->cache, sizeof *plan->cache) ||
           overlaps(plan, sizeof *plan, plan->cache->slots, cache_bytes);
}

static bool placements_valid(const zcomp_plan *plan, const size_t *order)
{
    for (size_t n = 0; n < plan->job_count; ++n) {
        const zcomp_placement *p = &plan->placements[n];
        if (p->job_id != plan->jobs[order[n]].job_id)
            return false;
        if (p->worker != SIZE_MAX && p->worker >= plan->worker_count)
            return false;
    }
    return true;
}

static bool valid(const zcomp_plan *plan, const zcomp_replan_result *result,
                  uint64_t completed, uint64_t offline, size_t *order)
{
    size_t cache_bytes;
    if (!counts_valid(plan, result) || !masks_valid(plan, completed, offline) ||
        !cache_layout(plan, &cache_bytes))
        return false;
    if (output_alias(plan, result, cache_bytes) || plan_alias(plan, cache_bytes))
        return false;
    return zcomp_topo_schedule(plan, order) && placements_valid(plan, order);
}

static size_t find_job(const zcomp_plan *plan, uint32_t id)
{
    for (size_t i = 0; i < plan->job_count; ++i)
        if (plan->jobs[i].job_id == id)
            return i;
    return plan->job_count;
}

static bool cache_hit(const zcomp_plan *plan, const zcomp_job *job, zcomp_result *hit)
{
    if (!plan->cache)
        return false;
    for (size_t i = 0; i < plan->cache->count; ++i) {
        const zcomp_result *slot = &plan->cache->slots[i];
        if (slot->input_digest == job->input_digest &&
            slot->toolchain_digest == plan->toolchain_digest) {
            *hit = *slot;
            return true;
        }
    }
    return false;
}

static bool dependency_start(const zcomp_plan *plan, size_t index, uint64_t unschedulable,
                             const uint64_t *finish, uint64_t *start)
{
    const zcomp_job *job = &plan->jobs[index];
    *start = 0;
    for (size_t i = 0; i < job->dep_count; ++i) {
        size_t dep = find_job(plan, job->dep_ids[i]);
        if (unschedulable & bit(dep))
            return false;
        if (finish[dep] > *start)
            *start = finish[dep];
    }
    return true;
}

static bool place_online(const zcomp_plan *plan, size_t index, uint64_t offline,
                         zcomp_placement *placement)
{
    zcomp_job job = plan->jobs[index];
    job.dep_count = 0;
    job.allowed_workers &= count_mask(plan->worker_count) & ~offline;
    zcomp_plan one = {.workers = plan->workers, .worker_count = plan->worker_count,
                      .jobs = &job, .job_count = 1,
                      .toolchain_digest = plan->toolchain_digest};
    if (!zcomp_assign(&one))
        return false;
    *placement = one.placements[0];
    return true;
}

static bool finish_job(uint64_t start, const zcomp_placement *placement,
                       uint64_t *available, uint64_t *finish)
{
    size_t worker = placement->worker;
    uint64_t cost;
    if (start < available[worker])
        start = available[worker];
    if (!add64(placement->transfer_us, placement->exec_us, &cost) ||
        !add64(start, cost, finish))
        return false;
    available[worker] = *finish;
    return true;
}

static void emit64(unsigned char *bytes, size_t *at, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        bytes[(*at)++] = (unsigned char)(value >> (i * 8));
}

static uint64_t recovery_digest(const zcomp_plan *plan, const size_t *order,
                                uint64_t completed, uint64_t offline, uint64_t unschedulable,
                                const uint64_t *finish, uint64_t makespan)
{
    unsigned char bytes[8 * (5 + ZCOMP_MAX_JOBS * 8)];
    size_t at = 0;
    emit64(bytes, &at, completed);
    emit64(bytes, &at, offline);
    emit64(bytes, &at, plan->job_count);
    emit64(bytes, &at, plan->worker_count);
    emit64(bytes, &at, makespan);
    for (size_t n = 0; n < plan->job_count; ++n) {
        size_t index = order[n];
        const zcomp_placement *p = &plan->placements[n];
        uint64_t state = 1;
        if (completed & bit(index))
            state = 0;
        else if (unschedulable & bit(index))
            state = 3;
        else if (p->worker == SIZE_MAX)
            state = 2;
        emit64(bytes, &at, p->job_id);
        emit64(bytes, &at, state);
        emit64(bytes, &at, p->worker);
        emit64(bytes, &at, p->transfer_us);
        emit64(bytes, &at, p->exec_us);
        emit64(bytes, &at, p->output_digest);
        emit64(bytes, &at, p->saved_us);
        emit64(bytes, &at, finish[index]);
    }
    return zcomp_digest(bytes, at);
}

bool zcomp_replan_after_disconnect(zcomp_plan *plan, uint64_t completed_mask,
                                   uint64_t offline_worker_mask, zcomp_replan_result *result)
{
    size_t order[ZCOMP_MAX_JOBS];
    uint64_t finish[ZCOMP_MAX_JOBS] = {0}, available[ZCOMP_MAX_WORKERS] = {0};
    uint64_t unschedulable = 0;
    zcomp_replan_result report = {0};
    if (!valid(plan, result, completed_mask, offline_worker_mask, order))
        return false;
    zcomp_plan next = *plan;
    for (size_t n = 0; n < plan->job_count; ++n) {
        size_t index = order[n];
        const zcomp_job *job = &plan->jobs[index];
        zcomp_placement *p = &next.placements[n];
        if (completed_mask & bit(index)) {
            ++report.preserved_completed;
            continue;
        }
        zcomp_result hit;
        if (cache_hit(plan, job, &hit)) {
            *p = (zcomp_placement){.job_id = job->job_id, .worker = SIZE_MAX,
                                   .output_digest = hit.output_digest, .saved_us = hit.saved_us};
            ++report.cache_hits;
            continue;
        }
        uint64_t start;
        if (!dependency_start(plan, index, unschedulable, finish, &start) ||
            !place_online(plan, index, offline_worker_mask, p)) {
            unschedulable |= bit(index);
            ++report.unschedulable_jobs;
            *p = (zcomp_placement){.job_id = job->job_id, .worker = SIZE_MAX};
            continue;
        }
        if (!finish_job(start, p, available, &finish[index]))
            return false;
        ++report.reassigned_jobs;
        if (finish[index] > report.new_makespan_us)
            report.new_makespan_us = finish[index];
    }
    report.digest = recovery_digest(&next, order, completed_mask, offline_worker_mask,
                                    unschedulable, finish, report.new_makespan_us);
    *result = report;
    if (report.unschedulable_jobs)
        return false;
    *plan = next;
    return true;
}

static bool serialization(uint64_t input, uint64_t output, uint64_t rate, uint64_t *us)
{
    uint64_t a = input / rate, b = output / rate;
    if (a > UINT64_MAX - b)
        return false;
    uint64_t tail = ((input % rate + output % rate) * 8 + rate - 1) / rate;
    if (a + b > (UINT64_MAX - tail) / 8)
        return false;
    *us = (a + b) * 8 + tail;
    return true;
}

static bool throttled(uint64_t exec, uint32_t thermal, uint64_t *adjusted)
{
    uint64_t denominator = 100 - thermal;
    uint64_t whole = exec / denominator;
    uint64_t part = ((exec % denominator) * 100 + denominator - 1) / denominator;
    if (whole > UINT64_MAX / 100 || whole * 100 > UINT64_MAX - part)
        return false;
    *adjusted = whole * 100 + part;
    return true;
}

static bool realtime_alias(const zcomp_worker *local, const zcomp_worker *remote,
                           const uint64_t *out)
{
    return overlaps(local, sizeof *local, remote, sizeof *remote) ||
           overlaps(local, sizeof *local, out, sizeof *out) ||
           overlaps(remote, sizeof *remote, out, sizeof *out);
}

bool zcomp_should_offload_realtime(const zcomp_worker *local, const zcomp_worker *remote,
                                   uint64_t input_bytes, uint64_t output_bytes,
                                   uint64_t local_exec_us, uint64_t remote_exec_us,
                                   uint64_t frame_budget_us, uint64_t *out_remote_total_us)
{
    uint64_t transfer_us, exec_us, total;
    if (!local || !remote || !out_remote_total_us)
        return false;
    if (realtime_alias(local, remote, out_remote_total_us))
        return false;
    if (local->thermal_pct >= 100 || remote->thermal_pct >= 100 || !remote->link_mbps)
        return false;
    if (!serialization(input_bytes, output_bytes, remote->link_mbps, &transfer_us) ||
        !throttled(remote_exec_us, remote->thermal_pct, &exec_us))
        return false;
    if (!add64(2 * (uint64_t)remote->rtt_us, transfer_us, &total) ||
        !add64(total, exec_us, &total))
        return false;
    *out_remote_total_us = total;
    return total < local_exec_us && total <= frame_budget_us;
}
