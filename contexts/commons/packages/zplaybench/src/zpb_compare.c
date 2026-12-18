/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpb_internal.h"

#include <string.h>

static uint64_t saturated_add(uint64_t a, uint64_t b)
{
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

static bool increased(uint64_t candidate, uint64_t baseline, uint64_t tolerance)
{
    return candidate > baseline && candidate - baseline > tolerance;
}

static void reason(struct zpb_verdict *out, enum zpb_reason_code code,
                   enum zpb_verdict_level level, uint64_t observed,
                   uint64_t limit)
{
    if (out->reason_count >= ZPLAYBENCH_REASON_CAP)
        return;
    out->reasons[out->reason_count++] =
        (struct zpb_reason){code, level, observed, limit};
}

static void identity_gates(const struct zpb_run *baseline,
                           const struct zpb_run *candidate,
                           struct zpb_verdict *out)
{
    if (strcmp(baseline->profile, candidate->profile) ||
        baseline->budget_us != candidate->budget_us)
        reason(out, ZPB_REASON_PROFILE_MISMATCH, ZPB_FAIL, 0, 0);
    if (strcmp(baseline->scenario, candidate->scenario))
        reason(out, ZPB_REASON_SCENARIO_MISMATCH, ZPB_FAIL, 0, 0);
}

static void p95_gates(const struct zpb_run *baseline,
                      const struct zpb_run *candidate,
                      const struct zpb_gates *gates, struct zpb_verdict *out)
{
    uint64_t before = baseline->frame.p95_us;
    uint64_t after = candidate->frame.p95_us;
    if (after > gates->p95_budget_us)
        reason(out, ZPB_REASON_P95_BUDGET, ZPB_FAIL, after,
               gates->p95_budget_us);
    if (increased(after, before, gates->p95_tolerance_us))
        reason(out, ZPB_REASON_P95_REGRESSION, ZPB_FAIL, after,
               saturated_add(before, gates->p95_tolerance_us));
}

static void memory_gates(const struct zpb_run *baseline,
                         const struct zpb_run *candidate,
                         const struct zpb_gates *gates,
                         struct zpb_verdict *out)
{
    uint64_t before = baseline->max_vram_bytes;
    uint64_t after = candidate->max_vram_bytes;
    if (after > gates->max_vram_bytes)
        reason(out, ZPB_REASON_VRAM_CEILING, ZPB_FAIL, after,
               gates->max_vram_bytes);
    if (increased(after, before, gates->vram_tolerance_bytes))
        reason(out, ZPB_REASON_VRAM_REGRESSION, ZPB_FAIL, after,
               saturated_add(before, gates->vram_tolerance_bytes));
    before = baseline->max_ram_bytes;
    after = candidate->max_ram_bytes;
    if (increased(after, before, gates->ram_tolerance_bytes))
        reason(out, ZPB_REASON_RAM_REGRESSION, ZPB_WARN, after,
               saturated_add(before, gates->ram_tolerance_bytes));
}

static void determinism_gates(const struct zpb_run *baseline,
                              const struct zpb_run *candidate,
                              const struct zpb_gates *gates,
                              struct zpb_verdict *out)
{
    if (candidate->streaming_stalls)
        reason(out, ZPB_REASON_STREAMING_STALLS, ZPB_FAIL,
               candidate->streaming_stalls, 0);
    uint64_t before = baseline->frame.hitches;
    uint64_t after = candidate->frame.hitches;
    if (increased(after, before, gates->hitch_tolerance))
        reason(out, ZPB_REASON_HITCH_REGRESSION, ZPB_FAIL, after,
               saturated_add(before, gates->hitch_tolerance));
    if (candidate->state_digest != baseline->state_digest)
        reason(out, ZPB_REASON_STATE_DIGEST, ZPB_FAIL,
               candidate->state_digest, baseline->state_digest);
}

static uint64_t verdict_digest(const struct zpb_verdict *verdict)
{
    static const char domain[] = "zplaybench-verdict-v1";
    uint64_t hash = zpb_hash_bytes(UINT64_C(14695981039346656037), domain,
                                   sizeof domain - 1);
    hash = zpb_hash_u64(hash, verdict->baseline_digest);
    hash = zpb_hash_u64(hash, verdict->candidate_digest);
    hash = zpb_hash_u64(hash, verdict->reason_count);
    for (size_t i = 0; i < verdict->reason_count; ++i) {
        const struct zpb_reason *reason = &verdict->reasons[i];
        hash = zpb_hash_u64(hash, (unsigned)reason->code);
        hash = zpb_hash_u64(hash, (unsigned)reason->level);
        hash = zpb_hash_u64(hash, reason->observed);
        hash = zpb_hash_u64(hash, reason->limit);
    }
    return hash;
}

static void finish(struct zpb_verdict *out)
{
    out->level = ZPB_PASS;
    for (size_t i = 0; i < out->reason_count; ++i) {
        if (out->reasons[i].level > out->level)
            out->level = out->reasons[i].level;
    }
    out->digest = verdict_digest(out);
}

bool zplaybench_compare(const struct zpb_run *baseline,
                        const struct zpb_run *candidate,
                        const struct zpb_gates *gates,
                        struct zpb_verdict *out)
{
    if (!zpb_run_valid(baseline) || !zpb_run_valid(candidate) || !gates || !out)
        return false;
    if (zpb_overlap(out, sizeof *out, baseline, sizeof *baseline) ||
        zpb_overlap(out, sizeof *out, candidate, sizeof *candidate) ||
        zpb_overlap(out, sizeof *out, gates, sizeof *gates))
        return false;
    struct zpb_verdict result = {
        .baseline_digest = baseline->report_digest,
        .candidate_digest = candidate->report_digest
    };
    identity_gates(baseline, candidate, &result);
    p95_gates(baseline, candidate, gates, &result);
    memory_gates(baseline, candidate, gates, &result);
    determinism_gates(baseline, candidate, gates, &result);
    finish(&result);
    *out = result;
    return true;
}
