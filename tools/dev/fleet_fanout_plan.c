/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Pure CAP_NONE deterministic LPT multi-host workload planner and
 *          TSV weight-buffer parser for dev.fleet.fanout. */

#include "fleet_fanout_plan.h"

#include <stdio.h>
#include <string.h>

#define FANOUT_MAX_CORES 10240u
#define FANOUT_MAX_TASK_MS 86400000ULL

static uint64_t fanout_task_weight_ms(const struct fleet_fanout_task *t)
{
    if (t->weight_ms == 0) return FLEET_FANOUT_DEFAULT_TASK_WEIGHT_MS;
    return t->weight_ms > FANOUT_MAX_TASK_MS ? FANOUT_MAX_TASK_MS : t->weight_ms;
}

static uint64_t fanout_machine_cap(const struct fleet_fanout_machine *m)
{
    uint32_t cores = m->cpu_cores > FANOUT_MAX_CORES ? FANOUT_MAX_CORES : m->cpu_cores;
    uint32_t spare = m->spare_pct > 100u ? 100u : m->spare_pct;
    uint64_t cap = (uint64_t)cores * (uint64_t)spare;
    return cap > 0 ? cap : 1ULL;
}

static uint64_t fanout_effective_ms(uint64_t weight_ms, uint64_t ref_cap,
                                    uint64_t machine_cap)
{
    uint64_t eff = (weight_ms * ref_cap + (machine_cap / 2ULL)) / machine_cap;
    return eff > 0 ? eff : 1ULL;
}

static const char *fanout_machine_base_reason(
    const struct fleet_fanout_machine *m, uint32_t min_spare_pct)
{
    if (m->paused) return "paused";
    if (!m->healthy) return "unhealthy";
    if (m->max_concurrent_jobs == 0 || m->cpu_cores == 0 ||
        m->spare_pct < min_spare_pct)
        return "no_spare_capacity";
    return NULL;
}

static const char *fanout_task_compat_reason(
    const struct fleet_fanout_machine *m, const struct fleet_fanout_task *t)
{
    if (t->required_arch[0] != '\0' && strcmp(m->arch, t->required_arch) != 0)
        return "arch_mismatch";
    if (t->min_ram_mb > 0 && m->ram_free_mb < t->min_ram_mb)
        return "insufficient_ram";
    if (t->requires_c23 && !m->has_c23) return "missing_c23";
    if (t->requires_ai && !m->has_ai) return "missing_ai";
    return NULL;
}

static const char *fanout_machine_skip_reason(
    const struct fleet_fanout_machine *m, const struct fleet_fanout_task *tasks,
    size_t task_count, uint32_t min_spare_pct)
{
    const char *base = fanout_machine_base_reason(m, min_spare_pct);
    if (base || task_count == 0) return base;
    for (size_t i = 0; i < task_count; i++) {
        if (!fanout_task_compat_reason(m, &tasks[i])) return NULL;
    }
    return fanout_task_compat_reason(m, &tasks[0]);
}

static void fanout_record_skip(struct fleet_fanout_plan *plan, size_t idx,
                               const char *id, const char *reason)
{
    if (plan->skipped_machines >= FLEET_FANOUT_MAX_MACHINES) return;
    struct fleet_fanout_skipped *s = &plan->skipped[plan->skipped_machines++];
    s->machine_index = idx;
    (void)snprintf(s->id, sizeof(s->id), "%s", id ? id : "");
    (void)snprintf(s->reason, sizeof(s->reason), "%s", reason ? reason : "");
}

static bool fanout_task_before(const struct fleet_fanout_task *tasks,
                               size_t a, size_t b)
{
    uint64_t wa = fanout_task_weight_ms(&tasks[a]);
    uint64_t wb = fanout_task_weight_ms(&tasks[b]);
    if (wa != wb) return wa > wb;
    int cmp = strcmp(tasks[a].name, tasks[b].name);
    return cmp != 0 ? cmp < 0 : a < b;
}

static void fanout_sort_tasks(const struct fleet_fanout_task *tasks,
                              size_t task_count, size_t *order)
{
    for (size_t i = 0; i < task_count; i++) order[i] = i;
    for (size_t i = 1; i < task_count; i++) {
        size_t key = order[i];
        size_t j = i;
        while (j > 0 && fanout_task_before(tasks, key, order[j - 1])) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = key;
    }
}

static bool fanout_machine_better(uint64_t proj_a, uint64_t cap_a,
                                  const struct fleet_fanout_machine *ma,
                                  uint64_t proj_b, uint64_t cap_b,
                                  const struct fleet_fanout_machine *mb)
{
    if (proj_a != proj_b) return proj_a < proj_b;
    if (cap_a != cap_b) return cap_a > cap_b;
    if (ma->is_local != mb->is_local) return ma->is_local;
    return strcmp(ma->id, mb->id) < 0;
}

static size_t fanout_pick_machine(const struct fleet_fanout_machine *machines,
                                  size_t machine_count, const bool *eligible,
                                  const uint64_t *loads,
                                  const struct fleet_fanout_task *task,
                                  uint64_t ref_cap, uint64_t *best_eff_out)
{
    size_t best = SIZE_MAX;
    uint64_t best_proj = 0, best_cap = 0;
    uint64_t w = fanout_task_weight_ms(task);
    for (size_t m = 0; m < machine_count; m++) {
        if (!eligible[m] || fanout_task_compat_reason(&machines[m], task))
            continue;
        uint64_t cap = fanout_machine_cap(&machines[m]);
        uint64_t eff = fanout_effective_ms(w, ref_cap, cap);
        uint64_t proj = loads[m] + eff;
        if (best == SIZE_MAX ||
            fanout_machine_better(proj, cap, &machines[m],
                                  best_proj, best_cap, &machines[best])) {
            best = m;
            best_proj = proj;
            best_cap = cap;
            *best_eff_out = eff;
        }
    }
    return best;
}

static void fanout_assign_local_all(struct fleet_fanout_plan *out,
                                    const struct fleet_fanout_task *tasks,
                                    const size_t *order, size_t task_count,
                                    size_t local_idx)
{
    memset(out->machine_load_ms, 0, sizeof(out->machine_load_ms));
    memset(out->machine_task_count, 0, sizeof(out->machine_task_count));
    out->assignment_count = 0;
    uint64_t acc = 0;
    for (size_t i = 0; i < task_count; i++) {
        size_t tidx = order[i];
        acc += fanout_task_weight_ms(&tasks[tidx]);
        struct fleet_fanout_assignment *a = &out->assignments[out->assignment_count++];
        a->task_index = tidx;
        a->machine_index = local_idx;
        a->predicted_finish_ms = acc;
        out->machine_task_count[local_idx]++;
    }
    out->machine_load_ms[local_idx] = acc;
    out->predicted_makespan_ms = acc;
    out->predicted_speedup_pct = 100u;
    out->fell_back_to_local = true;
}

static uint64_t fanout_ref_capacity(const struct fleet_fanout_machine *machines,
                                    size_t machine_count, const bool *eligible,
                                    size_t local_idx)
{
    if (local_idx != SIZE_MAX && machines[local_idx].cpu_cores > 0)
        return fanout_machine_cap(&machines[local_idx]);
    uint64_t max_cap = 100ULL;
    for (size_t i = 0; i < machine_count; i++) {
        if (!eligible[i]) continue;
        uint64_t cap = fanout_machine_cap(&machines[i]);
        if (cap > max_cap) max_cap = cap;
    }
    return max_cap;
}

static uint32_t fanout_speedup_pct(uint64_t local_ms, uint64_t makespan_ms)
{
    if (makespan_ms == 0) return 100u;
    uint64_t pct = (local_ms * 100ULL + (makespan_ms / 2ULL)) / makespan_ms;
    return pct > UINT32_MAX ? UINT32_MAX : (uint32_t)pct;
}

static void fanout_filter_pool(const struct fleet_fanout_machine *machines,
                               size_t machine_count,
                               const struct fleet_fanout_task *tasks,
                               size_t task_count, uint32_t min_spare_pct,
                               struct fleet_fanout_plan *out,
                               size_t *local_idx_out, size_t *remote_out)
{
    size_t local_idx = SIZE_MAX, remote_eligible = 0;
    for (size_t i = 0; i < machine_count; i++) {
        if (machines[i].is_local && local_idx == SIZE_MAX) local_idx = i;
        const char *skip = fanout_machine_skip_reason(
            &machines[i], tasks, task_count, min_spare_pct);
        if (skip) {
            fanout_record_skip(out, i, machines[i].id, skip);
        } else {
            out->machine_eligible[i] = true;
            out->eligible_machines++;
            if (!machines[i].is_local) remote_eligible++;
        }
    }
    *local_idx_out = local_idx;
    *remote_out = remote_eligible;
}

static bool fanout_plan_args_valid(const struct fleet_fanout_machine *machines,
                                   size_t machine_count,
                                   const struct fleet_fanout_task *tasks,
                                   size_t task_count, uint32_t min_spare_pct,
                                   const struct fleet_fanout_plan *out)
{
    if (!out || machine_count > FLEET_FANOUT_MAX_MACHINES ||
        task_count > FLEET_FANOUT_MAX_TASKS ||
        min_spare_pct > FLEET_FANOUT_MAX_MIN_SPARE_PCT)
        return false;
    return (machine_count == 0 || machines != NULL) &&
           (task_count == 0 || tasks != NULL);
}

static uint64_t fanout_assign_lpt(const struct fleet_fanout_machine *machines,
                                  size_t machine_count,
                                  const struct fleet_fanout_task *tasks,
                                  const size_t *order, size_t task_count,
                                  uint64_t ref_cap,
                                  struct fleet_fanout_plan *out)
{
    uint64_t makespan = 0;
    for (size_t i = 0; i < task_count; i++) {
        size_t tidx = order[i];
        uint64_t eff = 0;
        size_t m = fanout_pick_machine(machines, machine_count,
                                       out->machine_eligible,
                                       out->machine_load_ms,
                                       &tasks[tidx], ref_cap, &eff);
        if (m == SIZE_MAX)
            continue;
        out->machine_load_ms[m] += eff;
        out->machine_task_count[m]++;
        if (out->machine_load_ms[m] > makespan) makespan = out->machine_load_ms[m];
        struct fleet_fanout_assignment *a = &out->assignments[out->assignment_count++];
        a->task_index = tidx;
        a->machine_index = m;
        a->predicted_finish_ms = out->machine_load_ms[m];
    }
    return makespan;
}

bool fleet_fanout_plan_build(const struct fleet_fanout_machine *machines,
                             size_t machine_count,
                             const struct fleet_fanout_task *tasks,
                             size_t task_count, uint32_t min_spare_pct,
                             struct fleet_fanout_plan *out)
{
    if (!fanout_plan_args_valid(machines, machine_count, tasks, task_count,
                                min_spare_pct, out))
        return false;
    memset(out, 0, sizeof(*out));
    out->machine_count = machine_count;
    for (size_t i = 0; i < task_count; i++)
        out->local_only_ms += fanout_task_weight_ms(&tasks[i]);

    size_t local_idx = SIZE_MAX, remote_eligible = 0;
    fanout_filter_pool(machines, machine_count, tasks, task_count,
                       min_spare_pct, out, &local_idx, &remote_eligible);
    if (task_count == 0) {
        out->predicted_speedup_pct = 100u;
        return true;
    }
    size_t order[FLEET_FANOUT_MAX_TASKS];
    fanout_sort_tasks(tasks, task_count, order);
    if (remote_eligible == 0) {
        if (local_idx != SIZE_MAX && out->machine_eligible[local_idx])
            fanout_assign_local_all(out, tasks, order, task_count, local_idx);
        return true;
    }
    uint64_t ref_cap = fanout_ref_capacity(machines, machine_count,
                                           out->machine_eligible, local_idx);
    uint64_t makespan = fanout_assign_lpt(machines, machine_count, tasks, order,
                                          task_count, ref_cap, out);
    if (local_idx != SIZE_MAX && out->machine_eligible[local_idx] &&
        makespan >= out->local_only_ms) {
        fanout_assign_local_all(out, tasks, order, task_count, local_idx);
        return true;
    }
    out->predicted_makespan_ms = makespan;
    out->predicted_speedup_pct = fanout_speedup_pct(out->local_only_ms, makespan);
    out->fell_back_to_local = false;
    return true;
}

static bool fanout_parse_u64_digits(const char *s, size_t len, uint64_t *out)
{
    if (len == 0) return false;
    uint64_t val = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9' || val > (UINT64_MAX - 9ULL) / 10ULL) return false;
        val = val * 10ULL + (uint64_t)(c - '0');
    }
    *out = val;
    return true;
}

static bool fanout_valid_weight_name(const char *s, size_t len)
{
    if (len == 0 || len >= 128u || s[0] == '#') return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return false;
    }
    return true;
}

static void fanout_upsert_weight(struct fleet_fanout_weight_entry *out,
                                 size_t *count, size_t max_entries,
                                 const char *name, size_t name_len,
                                 uint64_t weight_ms)
{
    for (size_t i = 0; i < *count; i++) {
        if (strlen(out[i].name) == name_len &&
            memcmp(out[i].name, name, name_len) == 0) {
            out[i].weight_ms = weight_ms;
            return;
        }
    }
    if (*count >= max_entries) return;
    memcpy(out[*count].name, name, name_len);
    out[*count].name[name_len] = '\0';
    out[*count].weight_ms = weight_ms;
    (*count)++;
}

size_t fleet_fanout_parse_weights_buf(const char *buf, size_t buf_len,
                                      struct fleet_fanout_weight_entry *out,
                                      size_t max_entries)
{
    if (!buf || !out || max_entries == 0) return 0;
    size_t count = 0, pos = 0;
    while (pos < buf_len) {
        size_t end = pos;
        while (end < buf_len && buf[end] != '\n') end++;
        size_t line_len = end - pos;
        if (line_len > 0 && buf[pos + line_len - 1] == '\r') line_len--;
        const char *line = buf + pos;
        pos = (end < buf_len) ? end + 1 : end;
        const char *tab = memchr(line, '\t', line_len);
        if (!tab) continue;
        size_t name_len = (size_t)(tab - line);
        uint64_t secs = 0;
        if (!fanout_valid_weight_name(line, name_len) ||
            !fanout_parse_u64_digits(tab + 1, line_len - name_len - 1u, &secs) ||
            secs > FLEET_FANOUT_MAX_WEIGHT_SECONDS)
            continue;
        fanout_upsert_weight(out, &count, max_entries, line, name_len, secs * 1000ULL);
    }
    return count;
}

size_t fleet_fanout_apply_weights(struct fleet_fanout_task *tasks,
                                  size_t task_count,
                                  const struct fleet_fanout_weight_entry *weights,
                                  size_t weight_count, bool overwrite)
{
    if (!tasks || !weights) return 0;
    size_t applied = 0;
    for (size_t i = 0; i < task_count; i++) {
        if (!overwrite && tasks[i].weight_ms > 0) continue;
        for (size_t j = 0; j < weight_count; j++) {
            const char *wn = weights[j].name;
            bool match = strcmp(tasks[i].name, wn) == 0 ||
                         (strncmp(wn, "test_", 5) == 0 &&
                          strcmp(tasks[i].name, wn + 5) == 0);
            if (match) {
                tasks[i].weight_ms = weights[j].weight_ms;
                applied++;
                break;
            }
        }
    }
    return applied;
}
