/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Pure CAP_NONE deterministic multi-host workload planner and
 *          TSV weight-buffer parser for dev.fleet.fanout. */

#include "fleet_fanout_plan.h"

#include <string.h>

#define FANOUT_MAX_CORES 10240u
#define FANOUT_MAX_TASK_MS 86400000ULL

static uint64_t fanout_task_weight_ms(const struct fleet_fanout_task *t)
{
    if (t->weight_ms == 0) return FLEET_FANOUT_DEFAULT_TASK_WEIGHT_MS;
    return t->weight_ms > FANOUT_MAX_TASK_MS ? FANOUT_MAX_TASK_MS : t->weight_ms;
}

static uint64_t fanout_transfer_ms(const struct fleet_fanout_machine *machine)
{
    return (uint64_t)machine->missing_input_transfer_ms +
           machine->result_transfer_ms;
}

static bool fanout_paths_valid(const struct fleet_fanout_paths *paths)
{
    if (paths->count > FLEET_FANOUT_MAX_PATHS) return false;
    for (size_t i = 0; i < paths->count; i++)
        if (!paths->items[i] || !paths->items[i][0]) return false;
    return true;
}

static bool fanout_paths_overlap(const struct fleet_fanout_paths *a,
                                 const struct fleet_fanout_paths *b)
{
    for (size_t i = 0; i < a->count; i++) {
        for (size_t j = 0; j < b->count; j++) {
            const char *x = a->items[i], *y = b->items[j];
            while (*x && *x == *y) {
                x++;
                y++;
            }
            if ((!*x && (!*y || *y == '/')) || (!*y && *x == '/'))
                return true;
        }
    }
    return false;
}

bool fleet_fanout_tasks_conflict(const struct fleet_fanout_task *tasks, size_t count)
{
    uint64_t reads = 0, writes = 0;
    for (size_t i = 0; i < count; i++) {
        if ((tasks[i].write_mask & (reads | writes)) || (tasks[i].read_mask & writes))
            return true;
        if (!fanout_paths_valid(&tasks[i].write_paths) ||
            !fanout_paths_valid(&tasks[i].read_paths))
            return true;
        for (size_t j = 0; j < i; j++)
            if (strcmp(tasks[i].name, tasks[j].name) == 0 ||
                fanout_paths_overlap(&tasks[i].write_paths, &tasks[j].write_paths) ||
                fanout_paths_overlap(&tasks[i].write_paths, &tasks[j].read_paths) ||
                fanout_paths_overlap(&tasks[i].read_paths, &tasks[j].write_paths))
                return true;
        reads |= tasks[i].read_mask;
        writes |= tasks[i].write_mask;
    }
    return false;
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
    if (m->max_concurrent_jobs == 0 || m->cpu_cores == 0 || m->spare_pct == 0 ||
        m->spare_pct < min_spare_pct)
        return "no_spare_capacity";
    return NULL;
}

static const char *fanout_placement_reason(
    const struct fleet_fanout_machine *m, const struct fleet_fanout_task *t)
{
    if (t->required_os[0] != '\0') {
        if (m->os[0] == '\0') return "os_unknown";
        if (strcmp(m->os, t->required_os) != 0) return "os_mismatch";
    }
    if (t->required_toolchain_fp[0] != '\0') {
        if (m->toolchain_fp[0] == '\0') return "toolchain_unknown";
        if (strcmp(m->toolchain_fp, t->required_toolchain_fp) != 0)
            return "toolchain_mismatch";
    }
    if (t->min_disk_free_mb > 0 && m->disk_free_mb < t->min_disk_free_mb)
        return "insufficient_disk";
    return NULL;
}

static const char *fanout_task_compat_reason(
    const struct fleet_fanout_machine *m, const struct fleet_fanout_task *t,
    uint64_t ram_left)
{
    if (t->required_arch[0] != '\0' && strcmp(m->arch, t->required_arch) != 0)
        return "arch_mismatch";
    if (ram_left < t->min_ram_mb)
        return "insufficient_ram";
    if (t->requires_c23 && !m->has_c23) return "missing_c23";
    if (t->requires_ai && !m->has_ai) return "missing_ai";
    return fanout_placement_reason(m, t);
}

static const char *fanout_machine_skip_reason(
    const struct fleet_fanout_machine *m, const struct fleet_fanout_task *tasks,
    size_t task_count, uint32_t min_spare_pct)
{
    const char *base = fanout_machine_base_reason(m, min_spare_pct);
    if (base || task_count == 0) return base;
    for (size_t i = 0; i < task_count; i++) {
        if (!fanout_task_compat_reason(m, &tasks[i], m->ram_free_mb)) return NULL;
    }
    return fanout_task_compat_reason(m, &tasks[0], m->ram_free_mb);
}

static void fanout_record_skip(struct fleet_fanout_plan *plan, size_t idx,
                               const char *id, const char *reason)
{
    if (plan->skipped_machines >= FLEET_FANOUT_MAX_MACHINES) return;
    struct fleet_fanout_skipped *s = &plan->skipped[plan->skipped_machines++];
    s->machine_index = idx;
    size_t id_len = strlen(id);
    if (id_len < sizeof(s->id))
        memcpy(s->id, id, id_len + 1u);
    size_t len = strlen(reason);
    if (len < sizeof(s->reason))
        memcpy(s->reason, reason, len + 1u);
}

static size_t fanout_count_task_machines(const struct fleet_fanout_machine *machines,
                                         size_t machine_count, const bool *eligible,
                                         const struct fleet_fanout_task *task)
{
    size_t count = 0;
    for (size_t m = 0; m < machine_count; m++) {
        if (eligible[m] &&
            !fanout_task_compat_reason(&machines[m], task, machines[m].ram_free_mb))
            count++;
    }
    return count;
}

static bool fanout_task_before(const struct fleet_fanout_task *tasks,
                               const size_t *eligible_counts, size_t a, size_t b)
{
    if (eligible_counts[a] != eligible_counts[b])
        return eligible_counts[a] < eligible_counts[b];
    if (tasks[a].critical_path_ms != tasks[b].critical_path_ms)
        return tasks[a].critical_path_ms > tasks[b].critical_path_ms;
    uint64_t wa = fanout_task_weight_ms(&tasks[a]);
    uint64_t wb = fanout_task_weight_ms(&tasks[b]);
    if (wa != wb) return wa > wb;
    return a < b;
}

static void fanout_sort_tasks(const struct fleet_fanout_machine *machines,
                              size_t machine_count, const bool *eligible,
                              const struct fleet_fanout_task *tasks,
                              size_t task_count, size_t *order)
{
    /* Reserve scarce machine options before applying longest-first ordering. */
    size_t eligible_counts[FLEET_FANOUT_MAX_TASKS];
    for (size_t i = 0; i < task_count; i++) {
        order[i] = i;
        eligible_counts[i] = fanout_count_task_machines(machines, machine_count,
                                                        eligible, &tasks[i]);
    }
    for (size_t i = 1; i < task_count; i++) {
        size_t key = order[i];
        size_t j = i;
        while (j > 0 && fanout_task_before(tasks, eligible_counts, key, order[j - 1])) {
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
                                  size_t machine_count,
                                  const struct fleet_fanout_plan *plan,
                                  const struct fleet_fanout_task *task,
                                  const uint64_t *ram_left, uint64_t ref_cap,
                                  uint64_t *best_eff_out)
{
    size_t best = SIZE_MAX;
    uint64_t best_proj = 0, best_cap = 0;
    uint64_t w = fanout_task_weight_ms(task);
    for (size_t m = 0; m < machine_count; m++) {
        if (!plan->machine_eligible[m] ||
            plan->machine_task_count[m] >= machines[m].max_concurrent_jobs ||
            fanout_task_compat_reason(&machines[m], task, ram_left[m]))
            continue;
        uint64_t cap = fanout_machine_cap(&machines[m]);
        uint64_t eff = fanout_effective_ms(w, ref_cap, cap);
        if (!plan->machine_task_count[m])
            eff += machines[m].queue_delay_ms;
        eff += fanout_transfer_ms(&machines[m]);
        uint64_t proj = plan->machine_load_ms[m] + eff;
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

static void fanout_assign_local(struct fleet_fanout_plan *out,
                               const struct fleet_fanout_machine *local,
                               const struct fleet_fanout_task *tasks,
                               const size_t *order, size_t task_count,
                               size_t local_idx)
{
    /* A distributed plan can fall back only with its assigned tasks intact. */
    size_t assigned = out->assignment_count;
    size_t count = assigned > 0 ? assigned : task_count;
    memset(out->machine_load_ms, 0, sizeof(out->machine_load_ms));
    memset(out->machine_task_count, 0, sizeof(out->machine_task_count));
    out->assignment_count = 0;
    uint64_t acc = local->queue_delay_ms;
    uint64_t ram_left = local->ram_free_mb;
    for (size_t i = 0; i < count &&
         out->machine_task_count[local_idx] < local->max_concurrent_jobs; i++) {
        size_t tidx = assigned > 0 ? out->assignments[i].task_index : order[i];
        if (fanout_task_compat_reason(local, &tasks[tidx], ram_left))
            continue;
        ram_left -= tasks[tidx].min_ram_mb;
        acc += fanout_transfer_ms(local) + fanout_task_weight_ms(&tasks[tidx]);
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
    if (local_idx != SIZE_MAX && machines[local_idx].cpu_cores > 0 &&
        machines[local_idx].spare_pct > 0)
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
                               struct fleet_fanout_plan *out, size_t *local_idx_out)
{
    size_t local_idx = SIZE_MAX;
    for (size_t i = 0; i < machine_count; i++) {
        if (machines[i].is_local && local_idx == SIZE_MAX) local_idx = i;
        const char *skip = fanout_machine_skip_reason(
            &machines[i], tasks, task_count, min_spare_pct);
        if (skip) {
            fanout_record_skip(out, i, machines[i].id, skip);
        } else {
            out->machine_eligible[i] = true;
            out->eligible_machines++;
        }
    }
    *local_idx_out = local_idx;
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

/* Visit each machine at most once per search. Move tasks and transfer their
 * RAM reservations on the return path after finding room for the last task. */
static size_t fanout_augment(const struct fleet_fanout_machine *machines,
                             const struct fleet_fanout_task *tasks, size_t tidx,
                             struct fleet_fanout_plan *plan, bool *visited,
                             uint64_t *ram_left)
{
    uint64_t need = tasks[tidx].min_ram_mb;
    for (size_t m = 0; m < plan->machine_count; m++) {
        if (visited[m] || !plan->machine_eligible[m] ||
            fanout_task_compat_reason(&machines[m], &tasks[tidx], machines[m].ram_free_mb))
            continue;
        visited[m] = true;
        if (plan->machine_task_count[m] < machines[m].max_concurrent_jobs &&
            need <= ram_left[m]) {
            ram_left[m] -= need;
            return m;
        }
        for (size_t i = 0; i < plan->assignment_count; i++) {
            struct fleet_fanout_assignment *a = &plan->assignments[i];
            if (a->machine_index != m)
                continue;
            uint64_t released = tasks[a->task_index].min_ram_mb;
            if (need > ram_left[m] + released)
                continue;
            size_t next = fanout_augment(machines, tasks, a->task_index, plan, visited,
                                         ram_left);
            if (next != SIZE_MAX) {
                ram_left[m] += released;
                ram_left[m] -= need;
                a->machine_index = next;
                return m;
            }
        }
    }
    return SIZE_MAX;
}

static void fanout_rebuild_loads(const struct fleet_fanout_machine *machines,
                                 const struct fleet_fanout_task *tasks,
                                 uint64_t ref_cap, struct fleet_fanout_plan *plan)
{
    memset(plan->machine_load_ms, 0, sizeof(plan->machine_load_ms));
    memset(plan->machine_task_count, 0, sizeof(plan->machine_task_count));
    for (size_t i = 0; i < plan->assignment_count; i++) {
        struct fleet_fanout_assignment *a = &plan->assignments[i];
        size_t m = a->machine_index;
        uint64_t weight = fanout_task_weight_ms(&tasks[a->task_index]);
        if (!plan->machine_task_count[m])
            plan->machine_load_ms[m] = machines[m].queue_delay_ms;
        plan->machine_load_ms[m] += fanout_transfer_ms(&machines[m]);
        plan->machine_load_ms[m] += fanout_effective_ms(
            weight, ref_cap, fanout_machine_cap(&machines[m]));
        plan->machine_task_count[m]++;
        a->predicted_finish_ms = plan->machine_load_ms[m];
    }
}

/* One task leaves and one arrives. Slot count, queue delay and transfer
 * count stay fixed. Only the outgoing task's RAM becomes available. */
static uint64_t fanout_replacement_load(const struct fleet_fanout_machine *m,
                                        uint64_t load, uint64_t ram_left,
                                        uint64_t ref_cap,
                                        const struct fleet_fanout_task *leaving,
                                        const struct fleet_fanout_task *arriving)
{
    if (fanout_task_compat_reason(m, arriving, ram_left + leaving->min_ram_mb))
        return UINT64_MAX;
    uint64_t cap = fanout_machine_cap(m);
    return load - fanout_effective_ms(fanout_task_weight_ms(leaving), ref_cap, cap)
                + fanout_effective_ms(fanout_task_weight_ms(arriving), ref_cap, cap);
}

/* Augmentation can move an expensive job onto a slow host. Try one exchange
 * after placement, retaining every assigned task and its position in the
 * dispatch order. Reducing the peak requires sending a lighter job there,
 * so the other host's load cannot decrease. The second load is a lower
 * bound, including when two hosts tie. First best pair wins ties. */
static uint64_t fanout_balance_once(const struct fleet_fanout_machine *machines,
                                    const struct fleet_fanout_task *tasks,
                                    const uint64_t *ram_left, uint64_t ref_cap,
                                    size_t peak, uint64_t second,
                                    struct fleet_fanout_plan *plan)
{
    struct fleet_fanout_assignment *a = plan->assignments;
    const uint64_t *loads = plan->machine_load_ms;
    uint64_t best = loads[peak];
    size_t from = SIZE_MAX, to = SIZE_MAX;
    for (size_t i = 0; i < plan->assignment_count && best > second; i++) {
        if (a[i].machine_index != peak) continue;
        const struct fleet_fanout_task *leaving = &tasks[a[i].task_index];
        for (size_t j = 0; j < plan->assignment_count; j++) {
            size_t m = a[j].machine_index;
            if (m == peak) continue;
            const struct fleet_fanout_task *arriving = &tasks[a[j].task_index];
            uint64_t x = fanout_replacement_load(&machines[peak], loads[peak],
                ram_left[peak], ref_cap, leaving, arriving);
            if (x >= best) continue;
            uint64_t y = fanout_replacement_load(&machines[m], loads[m],
                ram_left[m], ref_cap, arriving, leaving);
            if (y >= best) continue;
            best = x > y ? x : y;
            if (best < second) best = second;
            from = i;
            to = j;
            if (best == second) break;
        }
    }
    if (from != SIZE_MAX) {
        a[from].machine_index = a[to].machine_index;
        a[to].machine_index = peak;
        fanout_rebuild_loads(machines, tasks, ref_cap, plan);
    }
    return best;
}

static uint64_t fanout_assign_lpt(const struct fleet_fanout_machine *machines,
                                  size_t machine_count,
                                  const struct fleet_fanout_task *tasks,
                                  const size_t *order, size_t task_count,
                                  uint64_t ref_cap,
                                  struct fleet_fanout_plan *out)
{
    uint64_t ram_left[FLEET_FANOUT_MAX_MACHINES];
    for (size_t m = 0; m < machine_count; m++)
        ram_left[m] = machines[m].ram_free_mb;
    for (size_t i = 0; i < task_count; i++) {
        size_t tidx = order[i];
        uint64_t eff = 0;
        size_t m = fanout_pick_machine(machines, machine_count, out,
                                       &tasks[tidx], ram_left, ref_cap, &eff);
        if (m == SIZE_MAX) {
            bool visited[FLEET_FANOUT_MAX_MACHINES] = {0};
            m = fanout_augment(machines, tasks, tidx, out, visited, ram_left);
            if (m != SIZE_MAX) {
                out->assignments[out->assignment_count++] =
                    (struct fleet_fanout_assignment){.task_index = tidx, .machine_index = m};
                fanout_rebuild_loads(machines, tasks, ref_cap, out);
            }
            continue;
        }
        ram_left[m] -= tasks[tidx].min_ram_mb;
        out->machine_load_ms[m] += eff;
        out->machine_task_count[m]++;
        struct fleet_fanout_assignment *a = &out->assignments[out->assignment_count++];
        a->task_index = tidx;
        a->machine_index = m;
        a->predicted_finish_ms = out->machine_load_ms[m];
    }
    size_t peak = 0;
    uint64_t second = 0;
    for (size_t m = 1; m < machine_count; m++) {
        if (out->machine_load_ms[m] > out->machine_load_ms[peak]) {
            second = out->machine_load_ms[peak];
            peak = m;
        } else if (out->machine_load_ms[m] > second) {
            second = out->machine_load_ms[m];
        }
    }
    return fanout_balance_once(machines, tasks, ram_left, ref_cap, peak, second, out);
}

static bool fanout_local_is_as_fast(const struct fleet_fanout_machine *local,
                                    const struct fleet_fanout_task *tasks,
                                    const struct fleet_fanout_plan *plan,
                                    uint64_t makespan)
{
    if (plan->assignment_count > local->max_concurrent_jobs)
        return false;
    uint64_t local_ms = local->queue_delay_ms;
    uint64_t ram_left = local->ram_free_mb;
    for (size_t i = 0; i < plan->assignment_count; i++) {
        const struct fleet_fanout_task *task = &tasks[plan->assignments[i].task_index];
        if (fanout_task_compat_reason(local, task, ram_left))
            return false;
        ram_left -= task->min_ram_mb;
        local_ms += fanout_transfer_ms(local) + fanout_task_weight_ms(task);
    }
    return makespan >= local_ms;
}

/* A large job may need several earlier jobs to move off one host. Retry
 * only an incomplete mixed-RAM batch. Equal RAM keeps the dispatch order. */
static_assert(FLEET_FANOUT_MAX_TASKS - 1u <= UINT8_MAX);
static_assert(FLEET_FANOUT_MAX_MACHINES - 1u <= UINT8_MAX);

static void fanout_ram_order(const struct fleet_fanout_task *tasks,
                             const size_t *order, size_t count, uint8_t *rank)
{
    for (size_t i = 0; i < count; i++) {
        size_t t = order[i], j = i;
        while (j && tasks[rank[j - 1]].min_ram_mb < tasks[t].min_ram_mb) {
            rank[j] = rank[j - 1];
            j--;
        }
        rank[j] = (uint8_t)t;
    }
}

static size_t fanout_ram_host(const struct fleet_fanout_machine *machines,
                              const struct fleet_fanout_plan *plan,
                              const struct fleet_fanout_task *task,
                              const uint64_t *ram, const uint32_t *slots)
{
    size_t best = SIZE_MAX;
    uint64_t best_share = 0;
    for (size_t m = 0; m < plan->machine_count; m++) {
        if (!plan->machine_eligible[m] || !slots[m] ||
            fanout_task_compat_reason(&machines[m], task, ram[m]))
            continue;
        /* Spend RAM where there is most left per remaining job slot. */
        uint64_t share = ram[m] / slots[m];
        if (best == SIZE_MAX || share > best_share ||
            (share == best_share &&
             fanout_machine_better(0, fanout_machine_cap(&machines[m]), &machines[m],
                                   0, fanout_machine_cap(&machines[best]), &machines[best]))) {
            best = m;
            best_share = share;
        }
    }
    return best;
}

static uint64_t fanout_retry_ram(const struct fleet_fanout_machine *machines,
                                 const struct fleet_fanout_task *tasks,
                                 const size_t *order, size_t count,
                                 uint64_t ref_cap, uint64_t previous,
                                 struct fleet_fanout_plan *plan)
{
    uint8_t rank[FLEET_FANOUT_MAX_TASKS], host[FLEET_FANOUT_MAX_TASKS];
    uint64_t ram[FLEET_FANOUT_MAX_MACHINES];
    uint32_t slots[FLEET_FANOUT_MAX_MACHINES];
    uint64_t capacity = 0;
    for (size_t m = 0; m < plan->machine_count; m++) {
        ram[m] = machines[m].ram_free_mb;
        slots[m] = machines[m].max_concurrent_jobs;
        if (plan->machine_eligible[m]) capacity += slots[m];
    }
    if (capacity < count) return previous;
    fanout_ram_order(tasks, order, count, rank);
    if (tasks[rank[0]].min_ram_mb == tasks[rank[count - 1]].min_ram_mb)
        return previous;
    for (size_t i = 0; i < count; i++) {
        size_t t = rank[i];
        size_t m = fanout_ram_host(machines, plan, &tasks[t], ram, slots);
        if (m == SIZE_MAX) return previous;
        slots[m]--;
        ram[m] -= tasks[t].min_ram_mb;
        host[t] = (uint8_t)m;
    }
    /* Commit only a complete placement, replaying the original dispatch
     * order for queue, transfer and cumulative finish estimates. */
    for (size_t i = 0; i < count; i++) {
        plan->assignments[i].task_index = order[i];
        plan->assignments[i].machine_index = host[order[i]];
    }
    plan->assignment_count = count;
    fanout_rebuild_loads(machines, tasks, ref_cap, plan);
    uint64_t peak = 0;
    for (size_t m = 0; m < plan->machine_count; m++)
        if (plan->machine_load_ms[m] > peak) peak = plan->machine_load_ms[m];
    return peak;
}

bool fleet_fanout_plan_build(const struct fleet_fanout_machine *machines,
                             size_t machine_count,
                             const struct fleet_fanout_task *tasks,
                             size_t task_count, uint32_t min_spare_pct,
                             struct fleet_fanout_plan *out)
{
    if (!fanout_plan_args_valid(machines, machine_count, tasks, task_count,
                                min_spare_pct, out) || fleet_fanout_tasks_conflict(tasks, task_count))
        return false;
    memset(out, 0, sizeof(*out));
    out->machine_count = machine_count;
    for (size_t i = 0; i < task_count; i++)
        out->local_only_ms += fanout_task_weight_ms(&tasks[i]);

    size_t local_idx = SIZE_MAX;
    fanout_filter_pool(machines, machine_count, tasks, task_count,
                       min_spare_pct, out, &local_idx);
    if (task_count == 0) {
        out->predicted_speedup_pct = 100u;
        return true;
    }
    if (local_idx != SIZE_MAX)
        out->local_only_ms += machines[local_idx].queue_delay_ms +
                              task_count * fanout_transfer_ms(&machines[local_idx]);
    size_t order[FLEET_FANOUT_MAX_TASKS];
    fanout_sort_tasks(machines, machine_count, out->machine_eligible,
                      tasks, task_count, order);
    bool local_eligible = local_idx != SIZE_MAX && out->machine_eligible[local_idx];
    bool local_only = local_eligible && out->eligible_machines == 1;
    uint64_t makespan = 0;
    if (!local_only && out->eligible_machines > 0) {
        uint64_t ref_cap = fanout_ref_capacity(machines, machine_count,
                                              out->machine_eligible, local_idx);
        makespan = fanout_assign_lpt(machines, machine_count, tasks, order,
                                     task_count, ref_cap, out);
        if (out->assignment_count < task_count && out->eligible_machines > 1)
            makespan = fanout_retry_ram(machines, tasks, order, task_count,
                                        ref_cap, makespan, out);
    }
    if (local_eligible &&
        (local_only ||
         fanout_local_is_as_fast(&machines[local_idx], tasks, out, makespan))) {
        fanout_assign_local(out, &machines[local_idx], tasks, order, task_count,
                            local_idx);
    } else {
        out->predicted_makespan_ms = makespan;
        out->predicted_speedup_pct = fanout_speedup_pct(out->local_only_ms, makespan);
    }
    out->unassigned_count = task_count - out->assignment_count;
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
