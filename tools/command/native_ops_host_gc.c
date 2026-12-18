/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: ops.host.gc — one call, one JSON report of what the host's
 *          dev-proof worktree pools hold and what is reclaimable, and
 *          (only with apply) the removal itself.
 *
 * WHY `ops`, NOT `dev`. engine/composition/commands/README.md splits the
 * trees by who the leaf serves: `dev` leaves are bound only in a dev build
 * and fail closed as COMPAT stubs in the release binary. Host garbage
 * collection is an OPERATOR duty on every node the fleet runs — the hourly
 * timer calls it on machines that carry the release binary and no checkout
 * — so binding it under `dev` would make it uncallable exactly where it
 * matters. It reads and reclaims machine-local state rather than chain
 * state, which is what LAYER_OPS/SCOPE_NODE already describe.
 *
 * DRY RUN IS THE DEFAULT and is TRAIT_IDEMPOTENT: without `apply` the leaf
 * classifies, measures, and removes nothing. `apply` is the only way a byte
 * moves, and even then git's own worktree removal goes first and the engine
 * only finishes a directory git unregistered but could not delete (see
 * command/host_gc_sweep.h for the two re-checks that removal re-proves).
 */

#include "command/native_command.h"
#include "command/host_gc_sweep.h"

#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { OHG_MAX_FLOOR_HOURS = 24 * 365, OHG_MAX_AGE_DAYS = 3650 };

static void ohg_fail(struct zcl_command_reply *reply, const char *code,
                     const char *phase, const char *message,
                     const char *evidence)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, phase, false,
                           false, message, evidence);
}

static bool ohg_object_root(const struct json_value *el,
                             const char **path, const char **name,
                             bool *disposable)
{
    *path = NULL;
    *name = NULL;
    const struct json_value *value = json_get(el, "path");
    const struct json_value *label = json_get(el, "class");
    const struct json_value *flag = json_get(el, "disposable");
    if (!value || value->type != JSON_STR ||
        (label && label->type != JSON_STR) ||
        (flag && flag->type != JSON_BOOL))
        return false;
    *disposable = flag && json_get_bool_or(el, "disposable", false);
    *path = json_get_str(value);
    if (label) *name = json_get_str(label);
    return true;
}

/* One `roots` element. An object names its own class label; a bare string
 * takes the pool directory's own basename, so the common case stays one
 * short array of paths. */
static bool ohg_take_root(const struct json_value *el,
                          struct host_gc_pool *pool)
{
    const char *path;
    const char *name = NULL;
    const char *slash;
    pool->disposable = false;
    if (el && el->type == JSON_STR) {
        path = json_get_str(el);
    } else if (el && el->type == JSON_OBJ) {
        if (!ohg_object_root(el, &path, &name, &pool->disposable))
            return false;
    } else {
        return false;
    }
    if (!path || path[0] != '/')
        return false;
    if (!name || !name[0]) {
        slash = strrchr(path, '/');
        name = (slash && slash[1]) ? slash + 1 : path;
    }
    return snprintf(pool->name, sizeof(pool->name), "%s", name) > 0 &&
           (size_t)snprintf(pool->path, sizeof(pool->path), "%s", path) <
               sizeof(pool->path);
}

static bool ohg_take_roots(const struct json_value *roots,
                           struct host_gc_request *req)
{
    if (!roots || roots->type != JSON_ARR)
        return false;
    size_t n = json_size(roots);
    if (n == 0 || n > HOST_GC_MAX_POOLS)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!ohg_take_root(json_at(roots, i), &req->pools[i]))
            return false;
    req->npools = n;
    return true;
}

static void ohg_push_class(struct json_value *arr,
                           const struct host_gc_class *cls)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    (void)json_push_kv_str(&row, "class", cls->name);
    (void)json_push_kv_str(&row, "path", cls->path);
    (void)json_push_kv_str(&row, "repo", cls->repo);
    (void)json_push_kv_bool(&row, "present", cls->present);
    (void)json_push_kv_bool(&row, "disposable", cls->disposable);
    (void)json_push_kv_int(&row, "registered", cls->registered);
    (void)json_push_kv_int(&row, "reapable", cls->reapable);
    (void)json_push_kv_int(&row, "too_young", cls->too_young);
    (void)json_push_kv_int(&row, "in_use", cls->in_use);
    (void)json_push_kv_int(&row, "locked", cls->locked);
    (void)json_push_kv_int(&row, "need_review", cls->need_review);
    (void)json_push_kv_int(&row, "orphaned", cls->orphaned);
    (void)json_push_kv_int(&row, "unique_archived", cls->unique_archived);
    (void)json_push_kv_int(&row, "branch_kept", cls->branch_kept);
    (void)json_push_kv_int(&row, "kept_on_failure", cls->kept_on_failure);
    (void)json_push_kv_int(&row, "bytes_reclaimable",
                           (int64_t)cls->bytes_reclaimable);
    (void)json_push_kv_int(&row, "bytes_reclaimed",
                           (int64_t)cls->bytes_reclaimed);
    (void)json_push_back(arr, &row);
    json_free(&row);
}

static void ohg_push_refusal(struct json_value *arr,
                             const struct host_gc_refusal *ref)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    (void)json_push_kv_str(&row, "path", ref->path);
    (void)json_push_kv_str(&row, "reason", ref->reason);
    (void)json_push_back(arr, &row);
    json_free(&row);
}

static void ohg_push_review(struct json_value *arr,
                            const struct host_gc_review *rev)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    (void)json_push_kv_str(&row, "path", rev->path);
    (void)json_push_kv_int(&row, "idle_days", rev->idle_days);
    (void)json_push_kv_int(&row, "dirty_count", rev->dirty_count);
    (void)json_push_back(arr, &row);
    json_free(&row);
}

static void ohg_push_totals(struct json_value *out,
                            const struct host_gc_report *report)
{
    struct json_value totals;
    int registered = 0, reapable = 0;
    uint64_t reclaimable = 0, reclaimed = 0;
    for (size_t i = 0; i < report->nclasses; i++) {
        registered += report->classes[i].registered;
        reapable += report->classes[i].reapable;
        reclaimable += report->classes[i].bytes_reclaimable;
        reclaimed += report->classes[i].bytes_reclaimed;
    }
    json_init(&totals);
    json_set_object(&totals);
    (void)json_push_kv_int(&totals, "registered", registered);
    (void)json_push_kv_int(&totals, "reapable", reapable);
    (void)json_push_kv_int(&totals, "bytes_reclaimable", (int64_t)reclaimable);
    (void)json_push_kv_int(&totals, "bytes_reclaimed", (int64_t)reclaimed);
    (void)json_push_kv(out, "totals", &totals);
    json_free(&totals);
}

static void ohg_project(struct zcl_command_reply *reply,
                        const struct host_gc_request *req,
                        const struct host_gc_report *report)
{
    struct json_value classes, refusals, reviews;
    json_init(&classes);
    json_set_array(&classes);
    for (size_t i = 0; i < report->nclasses; i++)
        ohg_push_class(&classes, &report->classes[i]);
    json_init(&reviews);
    json_set_array(&reviews);
    for (size_t i = 0; i < report->nreviews; i++)
        ohg_push_review(&reviews, &report->reviews[i]);
    json_init(&refusals);
    json_set_array(&refusals);
    for (size_t i = 0; i < report->nrefusals; i++)
        ohg_push_refusal(&refusals, &report->refusals[i]);

    (void)json_push_kv_bool(&reply->data, "apply", req->apply);
    (void)json_push_kv_int(&reply->data, "floor_hours", req->floor_hours);
    (void)json_push_kv_int(&reply->data, "age_days", req->age_days);
    (void)json_push_kv(&reply->data, "classes", &classes);
    ohg_push_totals(&reply->data, report);
    (void)json_push_kv(&reply->data, "refusals", &refusals);
    (void)json_push_kv(&reply->data, "needs_review", &reviews);
    (void)json_push_kv_bool(&reply->data, "truncated", report->truncated);
    json_free(&classes);
    json_free(&refusals);
    json_free(&reviews);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}

static bool ohg_epoch_input_valid(const struct json_value *input, const char *checkout, int64_t keep)
{
    const struct json_value *keep_value = json_get(input, "epoch_keep");
    const struct json_value *apply_value = json_get(input, "apply");
    const struct json_value *epoch_value = json_get(input, "epoch");
    return checkout && (!keep_value || keep_value->type == JSON_INT) &&
        (!apply_value || apply_value->type == JSON_BOOL) && keep >= 1 && keep <= 32 &&
        (!epoch_value || (epoch_value->type == JSON_STR && host_gc_epoch_selector_valid(json_get_str(epoch_value)))) &&
        !json_get(input, "roots") && !json_get(input, "age_days") && !json_get(input, "floor_hours");
}
static bool ohg_epochs(const struct json_value *input, struct zcl_command_reply *reply)
{
    const struct json_value *checkout_value = json_get(input, "checkout");
    const struct json_value *keep_value = json_get(input, "epoch_keep");
    const struct json_value *epoch_value = json_get(input, "epoch");
    if (!checkout_value && !keep_value && !epoch_value) return false;
#if defined(__linux__)
    const char *refusal = "Epoch cleanup requires a safe explicit checkout and keep count from 1 to 32.";
#else
    const char *refusal = "Checkout epoch cleanup is supported only on Linux.";
#endif
    const char *checkout = json_get_str(checkout_value);
    int64_t keep = json_get_int_or(input, "epoch_keep", 3);
    bool valid = ohg_epoch_input_valid(input, checkout, keep);
    bool ok = valid && (epoch_value ?
        host_gc_epochs_selected(checkout, (int)keep, json_get_bool_or(input, "apply", false),
                                json_get_str(epoch_value), &reply->data) :
        host_gc_epochs(checkout, (int)keep, json_get_bool_or(input, "apply", false), &reply->data));
    if (!ok) {
        const struct json_value *compatible = json_get(&reply->data, "producer_compatible");
        if (compatible && !json_get_bool(compatible))
            ohg_fail(reply, "host_gc.producer_incompatible", "validate",
                "This checkout producer does not support safe epoch collection; apply was refused.", "checkout");
        else ohg_fail(reply, "host_gc.epochs_refused", "validate", refusal, "checkout");
    }
    return true;
}

static bool ohg_spare_valid(const struct json_value *input)
{
    const struct json_value *age = json_get(input, "spare_age_days");
    const struct json_value *checkout = json_get(input, "checkout");
    const struct json_value *apply = json_get(input, "apply");
    return age && age->type == JSON_INT && checkout && checkout->type == JSON_STR &&
        (!apply || apply->type == JSON_BOOL) && !json_get(input, "roots") &&
        !json_get(input, "age_days") && !json_get(input, "floor_hours") &&
        !json_get(input, "epoch") && !json_get(input, "epoch_keep");
}
static bool ohg_spare(const struct json_value *input, struct zcl_command_reply *reply)
{
    const struct json_value *age = json_get(input, "spare_age_days");
    if (!age) return false;
    const struct json_value *checkout = json_get(input, "checkout");
    int64_t days = json_get_int(age);
    if (!ohg_spare_valid(input) || days < 1 || days > 3650 ||
        !host_gc_spare(json_get_str(checkout), (int)days,
                       json_get_bool_or(input, "apply", false), &reply->data))
        ohg_fail(reply, "host_gc.spare_refused", "validate",
                 "Spare cleanup requires a safe explicit Linux checkout and age of 1 to 3650 days.", "checkout");
    else {
        const struct json_value *state = json_get(&reply->data, "state");
        const char *value = state ? json_get_str(state) : NULL;
        if (!value || !strcmp(value, "unlink_failed") || !strcmp(value, "removed_sync_failed") || !strcmp(value, "size_overflow"))
            ohg_fail(reply, "host_gc.spare_failed", "apply", "Spare cleanup did not complete; inspect state before retrying.", "state");
    }
    return true;
}

static void ohg_proc_fixture(struct host_gc_request *req)
{
    /* Fixture seam shared with tools/scripts/host_gc.sh: a procfs fixture
     * replaces the occupancy inventory root. Threat model: it is read from
     * the process ENVIRONMENT only, never from request input, so no caller of
     * the verb can swap in an empty /proc to hide a live lane; whoever
     * controls the environment of the hourly timer (or of this process)
     * already controls the user and can delete the lanes directly. Unset it
     * is inert and the inventory is the real /proc. A fixture that cannot
     * be opened leaves the inventory incomplete, which refuses every
     * removal, so a typo fails closed. */
    const char *proc_fixture = getenv("ZCL_HOST_GC_PROC");
    if (proc_fixture && proc_fixture[0] == '/' &&
        strlen(proc_fixture) < sizeof(req->proc_root))
        memcpy(req->proc_root, proc_fixture, strlen(proc_fixture) + 1);
}

void zcl_native_handle_ops_host_gc(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    const struct json_value *input = request ? request->input : NULL;
    const struct json_value *roots = json_get(input, "roots");
    struct host_gc_request req;
    struct host_gc_report report;
    int64_t floor_hours, age_days;

    if (!reply)
        return;
    if (ohg_spare(input, reply)) return;
    if (ohg_epochs(input, reply)) return;
    if (!host_gc_defaults(&req)) {
        ohg_fail(reply, "host_gc.home_unresolved", "anchor",
                 "HOME is unset or not an absolute path, so no pool root "
                 "can be anchored; refusing to sweep an unanchored tree",
                 "HOME");
        return;
    }
    req.apply = json_get_bool_or(input, "apply", false);
    ohg_proc_fixture(&req);
    floor_hours = json_get_int_or(input, "floor_hours",
                                  HOST_GC_DEFAULT_FLOOR_HOURS);
    if (floor_hours < 0 || floor_hours > OHG_MAX_FLOOR_HOURS) {
        ohg_fail(reply, "host_gc.floor_out_of_range", "validate",
                 "floor_hours must be between 0 and 8760", "floor_hours");
        return;
    }
    req.floor_hours = (int)floor_hours;
    age_days = json_get_int_or(input, "age_days", HOST_GC_DEFAULT_AGE_DAYS);
    if (age_days < 0 || age_days > OHG_MAX_AGE_DAYS) {
        ohg_fail(reply, "host_gc.age_out_of_range", "validate",
                 "age_days must be between 0 (keep) and 3650", "age_days");
        return;
    }
    req.age_days = (int)age_days;
    if (roots && !ohg_take_roots(roots, &req)) {
        ohg_fail(reply, "host_gc.roots_invalid", "validate",
                 "roots must be 1..8 entries, each an absolute pool "
                 "directory (a string, or {\"class\",\"path\",\"disposable\"})", "roots");
        return;
    }
    /* Roots replace the default pair, so the land receiver pool rides beside
     * them only when the caller asks (land_pool). The hourly script's lane
     * sweep always passes roots and sets it: without that the pool, which
     * no default call ever reached, was never swept. Taken after the roots
     * so the pool-slot count is the real one. */
    if (!roots || json_get_bool_or(input, "land_pool", false))
        (void)host_gc_add_land_pool(&req);
    if (!host_gc_run(&req, &report)) {
        ohg_fail(reply, "host_gc.sweep_unavailable", "sweep",
                 "the sweep could not allocate its candidate table", "");
        return;
    }
    ohg_project(reply, &req, &report);
}
