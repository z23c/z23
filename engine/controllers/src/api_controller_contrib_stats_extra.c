/* Copyright 2026 Rhett Creiton. SPDX-License-Identifier: Apache-2.0
 * purpose: Public per-area and per-driver impact breakdowns for contrib stats. */
#include "controllers/api_contrib_breakdowns.h"

#include "command/native_contrib_stats.h"
#include "json/json.h"

#include <stdlib.h>
#include <string.h>

/* One row per distinct area (by_area for one key, areas_summary globally) or
 * per distinct non-empty driver name. Event metrics are ingest-capped at 1e9
 * and at most ZCL_CS_MAX_EVENTS events fold in, so plain adds cannot
 * overflow int64_t. */
struct acx_area {
    char area[24];
    int landed_slices;
    int first_try_lands;
    int64_t assertions_added;
    int64_t defects_resolved;
    int64_t commons_repros;
};

struct acx_driver {
    char driver[16];
    int landed;
    int count;
};

static void acx_area_add(struct acx_area *a, const struct zcl_contrib_stat_event *e)
{
    a->landed_slices++;
    if (e->attempt == 1) a->first_try_lands++;
    a->assertions_added += e->assertions_added;
    a->defects_resolved += e->defects_resolved;
    a->commons_repros += e->commons_repros;
}

/* rows is an array of *n records, each stride bytes, whose first member is a
 * fixed-size name field of name_cap bytes. Returns the row whose name
 * matches, or opens a zeroed new row (name copied, always NUL-terminated);
 * -1 only when the bound is full, which cannot happen by construction. */
static int acx_named_slot(void *rows, int *n, size_t stride, size_t name_cap,
                          const char *name)
{
    char *base = rows;
    int slot;
    int i;
    for (i = 0; i < *n; i++) {
        if (strcmp(base + (size_t)i * stride, name) == 0) return i;
    }
    if (*n >= ZCL_CS_MAX_EVENTS)
        return -1; // raw-return-ok:full sentinel, unreachable by construction
    slot = (*n)++;
    memset(base + (size_t)slot * stride, 0, stride);
    memcpy(base + (size_t)slot * stride, name, name_cap);
    base[(size_t)slot * stride + name_cap - 1] = '\0';
    return slot;
}

/* Deterministic: descending landed_slices, then lexicographical by area. */
static int acx_cmp_area(const void *a, const void *b)
{
    const struct acx_area *ra = a;
    const struct acx_area *rb = b;
    if (ra->landed_slices != rb->landed_slices)
        return rb->landed_slices - ra->landed_slices;
    return strcmp(ra->area, rb->area);
}

/* Deterministic: descending landed, then lexicographical by driver. */
static int acx_cmp_driver(const void *a, const void *b)
{
    const struct acx_driver *ra = a;
    const struct acx_driver *rb = b;
    if (ra->landed != rb->landed) return rb->landed - ra->landed;
    return strcmp(ra->driver, rb->driver);
}

static bool acx_emit_area_arr(struct json_value *out, const char *name,
                              const struct acx_area *rows, int n, bool with_pct)
{
    struct json_value arr;
    bool ok = true;
    int i;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; ok && i < n; i++) {
        struct json_value obj;
        bool row_ok;
        int pct = rows[i].landed_slices > 0
                      ? (rows[i].first_try_lands * 100) / rows[i].landed_slices
                      : 0;
        json_init(&obj);
        json_set_object(&obj);
        row_ok = json_push_kv_str(&obj, "area", rows[i].area) &&
                 json_push_kv_int(&obj, "landed_slices", rows[i].landed_slices) &&
                 (!with_pct || json_push_kv_int(&obj, "first_try_pct", pct)) &&
                 json_push_kv_int(&obj, "assertions_added",
                                  rows[i].assertions_added) &&
                 json_push_kv_int(&obj, "defects_resolved",
                                  rows[i].defects_resolved) &&
                 json_push_kv_int(&obj, "commons_repros", rows[i].commons_repros) &&
                 json_push_back(&arr, &obj);
        json_free(&obj);
        ok = row_ok;
    }
    ok = ok && json_push_kv(out, name, &arr);
    json_free(&arr);
    return ok;
}

static bool acx_emit_driver_arr(struct json_value *out,
                                const struct acx_driver *rows, int n)
{
    struct json_value arr;
    bool ok = true;
    int i;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; ok && i < n; i++) {
        struct json_value obj;
        bool row_ok;
        json_init(&obj);
        json_set_object(&obj);
        row_ok = json_push_kv_str(&obj, "driver", rows[i].driver) &&
                 json_push_kv_int(&obj, "landed", rows[i].landed) &&
                 json_push_kv_int(&obj, "count", rows[i].count) &&
                 json_push_back(&arr, &obj);
        json_free(&obj);
        ok = row_ok;
    }
    ok = ok && json_push_kv(out, "drivers", &arr);
    json_free(&arr);
    return ok;
}

bool api_contrib_emit_me_breakdowns(struct json_value *out,
                                    const struct zcl_contrib_stats_ledger *ledger,
                                    const char *key)
{
    struct acx_area areas[ZCL_CS_MAX_EVENTS];
    struct acx_driver drivers[ZCL_CS_MAX_EVENTS];
    int nareas = 0;
    int ndrivers = 0;
    int i;
    if (ledger && key) {
        for (i = 0; i < ledger->event_count; i++) {
            const struct zcl_contrib_stat_event *e = &ledger->events[i];
            int slot;
            if (strcmp(e->contributor_key, key) != 0) continue;
            slot = acx_named_slot(areas, &nareas, sizeof areas[0],
                                  sizeof areas[0].area, e->area);
            if (slot >= 0) acx_area_add(&areas[slot], e);
            if (!e->driver[0]) continue;
            slot = acx_named_slot(drivers, &ndrivers, sizeof drivers[0],
                                  sizeof drivers[0].driver, e->driver);
            if (slot >= 0) {
                drivers[slot].landed++;
                drivers[slot].count++;
            }
        }
    }
    qsort(areas, (size_t)nareas, sizeof areas[0], acx_cmp_area);
    qsort(drivers, (size_t)ndrivers, sizeof drivers[0], acx_cmp_driver);
    if (!acx_emit_area_arr(out, "by_area", areas, nareas, true)) return false;
    return acx_emit_driver_arr(out, drivers, ndrivers);
}

bool api_contrib_emit_areas_summary(struct json_value *out,
                                   const struct zcl_contrib_stats_ledger *ledger)
{
    struct acx_area areas[ZCL_CS_MAX_EVENTS];
    int nareas = 0;
    int i;
    if (ledger) {
        for (i = 0; i < ledger->event_count; i++) {
            const struct zcl_contrib_stat_event *e = &ledger->events[i];
            int slot = acx_named_slot(areas, &nareas, sizeof areas[0],
                                      sizeof areas[0].area, e->area);
            if (slot >= 0) acx_area_add(&areas[slot], e);
        }
    }
    qsort(areas, (size_t)nareas, sizeof areas[0], acx_cmp_area);
    return acx_emit_area_arr(out, "areas_summary", areas, nareas, false);
}
