/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Machine pool parsing (machines_json) and live pool discovery
 *          (local compute snapshot + paired mesh_machines RPC) for
 *          dev.fleet.fanout. */

#include "native_dev_fleet_fanout_internal.h"

#include "command/native_command.h"
#include "command/native_host_compute_policy.h"
#include "config/boot_mesh_status_compute.h"
#include "controllers/rpc_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FF_RPC_CONNECT_MS 1500
#define FF_RPC_TOTAL_MS 3000

bool zcl_fleet_fanout_clean_token(const char *s, size_t max_len)
{
    if (!s || !s[0])
        return false;
    size_t n = strlen(s);
    if (n > max_len)
        return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        bool other = (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!alpha && !other)
            return false;
    }
    return true;
}

const char *zcl_fleet_fanout_opt_str(const struct json_value *obj,
                                     const char *key, bool *ok)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type == JSON_NULL)
        return NULL;
    if (v->type != JSON_STR) {
        *ok = false;
        return NULL;
    }
    return json_get_str(v);
}

bool zcl_fleet_fanout_opt_bool(const struct json_value *obj, const char *key,
                               bool def, bool *ok)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type == JSON_NULL)
        return def;
    if (v->type != JSON_BOOL) {
        *ok = false;
        return def;
    }
    return json_get_bool(v);
}

int64_t zcl_fleet_fanout_opt_int(const struct json_value *obj, const char *key,
                                 int64_t def, bool *ok)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type == JSON_NULL)
        return def;
    if (v->type != JSON_INT) {
        *ok = false;
        return def;
    }
    return json_get_int(v);
}

static uint32_t ff_derive_spare_pct(const struct json_value *src,
                                    uint32_t cpu_cores, bool *ok)
{
    int64_t pct = zcl_fleet_fanout_opt_int(src, "spare_pct", -1, ok);
    if (pct >= 0)
        return pct > 100 ? 100u : (uint32_t)pct;
    int64_t centi = zcl_fleet_fanout_opt_int(src, "spare_cores_centi", -1, ok);
    if (centi < 0 || cpu_cores == 0)
        return 0u;
    int64_t derived = centi / (int64_t)cpu_cores;
    if (derived < 0)
        return 0u;
    return derived > 100 ? 100u : (uint32_t)derived;
}

static uint64_t ff_parse_ram_mb(const struct json_value *src,
                                const struct json_value *row, bool *ok)
{
    int64_t ram = zcl_fleet_fanout_opt_int(src, "ram_free_mb", -1, ok);
    if (ram < 0)
        ram = zcl_fleet_fanout_opt_int(src, "ram_avail_mib", -1, ok);
    if (ram < 0)
        ram = zcl_fleet_fanout_opt_int(row, "mem_avail_mib", 0, ok);
    return ram > 0 ? (uint64_t)ram : 0u;
}

static void ff_parse_machine_caps(const struct json_value *src,
                                  struct fleet_fanout_machine *m,
                                  bool synthetic, bool *ok)
{
    const char *c23_key = json_get(src, "has_c23") ? "has_c23" : "c23_ready";
    m->has_c23 = zcl_fleet_fanout_opt_bool(src, c23_key, synthetic, ok);
    const struct json_value *ai = json_get(src, "has_ai");
    if (ai) {
        if (ai->type != JSON_BOOL) {
            *ok = false;
            m->has_ai = false;
        } else {
            m->has_ai = json_get_bool(ai);
        }
        return;
    }
    const struct json_value *drv = json_get(src, "ai_drivers");
    m->has_ai = drv && drv->type == JSON_ARR && json_size(drv) > 0;
}

static uint32_t ff_machine_job_limit(const struct json_value *row,
                                     const struct json_value *compute,
                                     uint32_t cpu_cores, bool synthetic, bool *ok)
{
    if (!synthetic && (!compute || compute->type != JSON_OBJ))
        return 0u;
    if (synthetic || json_get(row, "max_concurrent_jobs")) {
        int64_t jobs = zcl_fleet_fanout_opt_int(row, "max_concurrent_jobs",
                                               synthetic ? 4 : 0, ok);
        return (jobs >= 0 && jobs <= 64) ? (uint32_t)jobs : 0u;
    }
    /* mesh_machines projects signed compute observations without a job
     * policy. Budget one job per whole observed spare core, bounded by CPU
     * count. */
    if (cpu_cores == 0)
        return 0u;
    int64_t centi = zcl_fleet_fanout_opt_int(compute, "spare_cores_centi", 0, ok);
    if (centi < 100)
        return 0u;
    int64_t spare_cores = centi / 100;
    if (spare_cores > cpu_cores)
        spare_cores = cpu_cores;
    return spare_cores > 64 ? 64u : (uint32_t)spare_cores;
}

static void ff_parse_machine_compute(const struct json_value *row,
                                     struct fleet_fanout_machine *m,
                                     bool synthetic, bool *ok)
{
    const struct json_value *comp = json_get(row, "compute");
    const struct json_value *src = (comp && comp->type == JSON_OBJ) ? comp : row;
    const char *arch = zcl_fleet_fanout_opt_str(src, "arch", ok);
    if (arch && arch[0])
        (void)snprintf(m->arch, sizeof(m->arch), "%s", arch);
    int64_t cores = zcl_fleet_fanout_opt_int(src, "cpu_cores", 0, ok);
    m->cpu_cores = (cores > 0 && cores <= 10240) ? (uint32_t)cores : 0u;
    m->spare_pct = ff_derive_spare_pct(src, m->cpu_cores, ok);
    m->max_concurrent_jobs = ff_machine_job_limit(row, comp, m->cpu_cores,
                                                  synthetic, ok);
    m->ram_free_mb = ff_parse_ram_mb(src, row, ok);
    ff_parse_machine_caps(src, m, synthetic, ok);
}

static const char *ff_first_id(const struct json_value *row, bool *ok)
{
    static const char *const keys[] = {"id", "peer", "label", "pairing_id"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        const char *v = zcl_fleet_fanout_opt_str(row, keys[i], ok);
        if (v && v[0])
            return v;
    }
    return NULL;
}

static void ff_parse_route_fields(const struct json_value *row,
                                  struct fleet_fanout_route *r, bool *ok)
{
    const char *alias = zcl_fleet_fanout_opt_str(row, "host_alias", ok);
    const char *slot = zcl_fleet_fanout_opt_str(row, "peer_binary", ok);
    if (!slot || !slot[0])
        slot = zcl_fleet_fanout_opt_str(row, "slot", ok);
    if (alias && alias[0])
        (void)snprintf(r->host_alias, sizeof(r->host_alias), "%s", alias);
    if (slot && slot[0])
        (void)snprintf(r->peer_binary, sizeof(r->peer_binary), "%s", slot);
}

static bool ff_rpc_machine_healthy(const struct json_value *row)
{
    const char *st = json_get_str(json_get(row, "pairing_state"));
    if (!st)
        st = json_get_str(json_get(row, "state"));
    const char *fresh = json_get_str(json_get(row, "observation_state"));
    if (!fresh)
        fresh = json_get_str(json_get(row, "freshness"));
    const char *live = json_get_str(json_get(row, "live_reachability"));
    return (live && strcmp(live, "online") == 0) &&
           (st && strcmp(st, "active") == 0) &&
           (fresh && strcmp(fresh, "fresh") == 0);
}

static bool ff_machine_healthy(const struct json_value *row,
                                bool synthetic, bool *ok)
{
    if (!synthetic)
        return ff_rpc_machine_healthy(row);
    if (json_get(row, "healthy"))
        return zcl_fleet_fanout_opt_bool(row, "healthy", false, ok);
    if (json_get(row, "reachable"))
        return zcl_fleet_fanout_opt_bool(row, "reachable", false, ok);
    if (json_get(row, "pairing_state") || json_get(row, "observation_state") ||
        json_get(row, "live_reachability"))
        return ff_rpc_machine_healthy(row);
    return true;
}

static bool ff_parse_machine_row(const struct json_value *row,
                                 struct fleet_fanout_machine *m,
                                 struct fleet_fanout_route *r, bool synthetic)
{
    if (!row || row->type != JSON_OBJ)
        return false;
    memset(m, 0, sizeof(*m));
    memset(r, 0, sizeof(*r));
    bool ok = true;
    const char *id = ff_first_id(row, &ok);
    if (!ok || !zcl_fleet_fanout_clean_token(id, sizeof(m->id) - 1u))
        return false;
    (void)snprintf(m->id, sizeof(m->id), "%s", id);
    m->paused = zcl_fleet_fanout_opt_bool(row, "paused", false, &ok);
    m->healthy = ff_machine_healthy(row, synthetic, &ok);
    const char *source = zcl_fleet_fanout_opt_str(row, "source", &ok);
    bool src_local = source && strcmp(source, "local") == 0;
    m->is_local = zcl_fleet_fanout_opt_bool(row, "is_local", src_local, &ok);
    ff_parse_machine_compute(row, m, synthetic, &ok);
    ff_parse_route_fields(row, r, &ok);
    return ok;
}

bool zcl_fleet_fanout_parse_machines_json(const struct json_value *val,
                                          struct fleet_fanout_machine *machines,
                                          struct fleet_fanout_route *routes,
                                          size_t *count_out)
{
    if (!val || !machines || !routes || !count_out)
        return false;
    struct json_value parsed;
    json_init(&parsed);
    const struct json_value *arr = val;
    if (val->type == JSON_STR) {
        const char *raw = json_get_str(val);
        if (!raw || !json_read(&parsed, raw, strlen(raw))) {
            json_free(&parsed);
            return false;
        }
        arr = &parsed;
    }
    if (!arr || arr->type != JSON_ARR || json_size(arr) == 0 ||
        json_size(arr) > FLEET_FANOUT_MAX_MACHINES) {
        json_free(&parsed);
        return false;
    }
    size_t n = json_size(arr);
    bool ok = true;
    for (size_t i = 0; ok && i < n; i++)
        ok = ff_parse_machine_row(json_at(arr, i), &machines[i], &routes[i], true);
    json_free(&parsed);
    if (ok)
        *count_out = n;
    return ok;
}

static void ff_build_local_machine(struct fleet_fanout_machine *m,
                                   const struct mesh_status_compute *c)
{
    struct zcl_host_compute_policy policy;
    bool loaded = zcl_host_compute_policy_load(&policy, NULL);

    memset(m, 0, sizeof(*m));
    (void)snprintf(m->id, sizeof(m->id), "%s", "local");
    (void)snprintf(m->arch, sizeof(m->arch), "%s", c->arch);
    m->cpu_cores = c->cpu_cores > 0 ? (uint32_t)c->cpu_cores : 0u;
    if (c->spare_cores_centi >= 0 && c->cpu_cores > 0) {
        int32_t pct = c->spare_cores_centi / c->cpu_cores;
        m->spare_pct = pct > 100 ? 100u : (uint32_t)pct;
    }
    m->ram_free_mb = c->ram_avail_mib > 0 ? (uint64_t)c->ram_avail_mib : 0u;
    m->has_c23 = c->c23_ready;
    m->has_ai = c->ai_count > 0;
    m->paused = loaded && policy.paused;
    m->healthy = true;
    m->is_local = true;
    m->max_concurrent_jobs = loaded ? (uint32_t)policy.max_concurrent_jobs : 0u;
}

#ifdef ZCL_TESTING
void zcl_fleet_fanout_test_local_machine(
    struct fleet_fanout_machine *m, const struct mesh_status_compute *c);
void zcl_fleet_fanout_test_local_machine(
    struct fleet_fanout_machine *m, const struct mesh_status_compute *c)
{
    ff_build_local_machine(m, c);
}
#endif

static void ff_append_rpc_machines(const struct json_value *body,
                                   struct fleet_fanout_machine *machines,
                                   struct fleet_fanout_route *routes,
                                   size_t *count)
{
    const struct json_value *arr = json_get(body, "machines");
    if (!arr || arr->type != JSON_ARR)
        return;
    size_t n = json_size(arr);
    for (size_t i = 0; i < n && *count < FLEET_FANOUT_MAX_MACHINES; i++) {
        const struct json_value *row = json_at(arr, i);
        if (!ff_parse_machine_row(row, &machines[*count], &routes[*count], false))
            continue;
        machines[*count].is_local = false;
        (*count)++;
    }
}

void zcl_fleet_fanout_discover_live_pool(struct fleet_fanout_machine *machines,
                                         struct fleet_fanout_route *routes,
                                         size_t *count_out)
{
    struct mesh_status_compute local_compute;
    mesh_status_compute_snapshot(&local_compute);
    memset(&routes[0], 0, sizeof(routes[0]));
    ff_build_local_machine(&machines[0], &local_compute);
    size_t count = 1;
    zcl_native_bridge_ensure_rpc();
    char *raw = node_rpc_call_deadline("mesh_machines", "[]",
                                       FF_RPC_CONNECT_MS, FF_RPC_TOTAL_MS);
    if (raw) {
        struct json_value body = {0};
        if (json_read(&body, raw, strlen(raw)) && body.type == JSON_OBJ)
            ff_append_rpc_machines(&body, machines, routes, &count);
        json_free(&body);
        free(raw); // hardening-ok: node_rpc_call_deadline returns a heap-owned RPC response
    }
    *count_out = count;
}

static size_t ff_append_skipped(const struct fleet_fanout_machine *machines,
                                const struct fleet_fanout_plan *plan,
                                char *out, size_t len, size_t cap)
{
    if (plan->skipped_machines == 0 || len + 12u >= cap) return len;
    int m = snprintf(out + len, cap - len, " | skipped %zu:", plan->skipped_machines);
    if (m <= 0 || len + (size_t)m >= cap) return len;
    len += (size_t)m;
    for (size_t i = 0; i < plan->skipped_machines && len + 8u < cap; i++) {
        const char *id = machines ? machines[plan->skipped[i].machine_index].id
                                  : plan->skipped[i].id;
        int k = snprintf(out + len, cap - len, "%s%s(%s)",
                         i == 0 ? " " : ",", id, plan->skipped[i].reason);
        if (k <= 0 || len + (size_t)k >= cap) break;
        len += (size_t)k;
    }
    return len;
}

size_t zcl_fleet_fanout_format_summary(const struct fleet_fanout_machine *machines,
                                       const struct fleet_fanout_plan *plan,
                                       const char *kind, bool dry_run,
                                       char *out, size_t cap)
{
    if (!plan || !out || cap == 0) return 0;
    size_t used = 0;
    for (size_t i = 0; i < plan->machine_count; i++) {
        if (plan->machine_task_count[i] > 0) used++;
    }
    int n = snprintf(
        out, cap,
        "fanout %s (%s): %zu tasks across %zu/%zu machines (%zu unassigned) | makespan %llums "
        "vs local %llums (%u.%02ux)%s",
        kind ? kind : "test", dry_run ? "dry-run" : "exec",
        plan->assignment_count, used, plan->machine_count, plan->unassigned_count,
        (unsigned long long)plan->predicted_makespan_ms,
        (unsigned long long)plan->local_only_ms,
        plan->predicted_speedup_pct / 100u, plan->predicted_speedup_pct % 100u,
        plan->fell_back_to_local ? " [local-fallback]" : "");
    if (n < 0) return 0;
    size_t len = (size_t)n < cap ? (size_t)n : cap - 1u;
    return ff_append_skipped(machines, plan, out, len, cap);
}
