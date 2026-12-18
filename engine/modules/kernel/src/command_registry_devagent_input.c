/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Per-key transport type rules for the dev.agent leaves, split out of
 * command_registry.c's zcl_command_registry_input_validate() so that file
 * stays under its recorded file-size-ceiling baseline. Behaviour is
 * unchanged from the original else-if chain; each arm below is now its own
 * small predicate so that dispatcher — zcl_command_registry_devagent_input_ok
 * — is a flat sequence of "does this arm match" calls instead of one long
 * chain, keeping it under the shrink-only cyclomatic-complexity ceiling as
 * new leaf-specific rules (such as fleet.triggers.check's `dry-run`, added
 * as a data row rather than a new inline branch) arrive over time.
 *
 * `key` has already been confirmed present in the leaf's declared
 * `input_keys` CSV before either the caller or this function runs.
 *
 * The three public functions below (the extra bool-key set and the seq
 * predicate) are the overflow for dev land's --json/--seq/--force and dev
 * train: two lanes each added a rule to command_registry.c's
 * zcl_command_registry_input_validate() chain at the same time, and keeping
 * both pushed that file past its recorded ceiling in
 * tools/lint/file_size_policy_baseline.txt, so the two new rules live here
 * instead. The chain (now in command_registry_input_validate.c) owns
 * dispatch and the `why` message; these are pure predicates over one
 * already-typed JSON value or a bare key. */

#include "kernel/command_registry.h"

#include "command_registry_internal.h"

#include "json/json.h"

#include <string.h>

/* fleet.ledger.add's gauge/counter fields. Gauges can be signed; counters
 * include measured zero. `value` and `limit` are scoped to this exact leaf
 * because those names are common enough to mean something else elsewhere. */
static bool devagent_ledger_add_int(const char *path, const char *key,
                                    const struct json_value *value,
                                    bool *type_ok)
{
    static const char *const keys[] = {
        "tokens_in", "tokens_out", "tokens_cached", "tokens_reasoning",
        "wall_ms", "turns", "tool_uses", "cost_micro_usd", "value", "count",
        "bytes", "limit",
    };
    if (!path || strcmp(path, "fleet.ledger.add") != 0 ||
        !command_registry_key_in_set(key, keys, sizeof keys / sizeof keys[0]))
        return false;
    *type_ok = value->type == JSON_INT &&
              (strcmp(key, "value") == 0 || json_get_int(value) >= 0);
    return true;
}

/* Queue post and exact reprioritize priority: `--priority=1` types as an
 * integer. The handlers own the 0..3 range and refuse the rest by name; the
 * transport admits only a small non-negative integer, scoped to these leaves. */
static bool devagent_queue_priority(const char *path, const char *key,
                                    const struct json_value *value,
                                    bool *type_ok)
{
    if (!path || strcmp(key, "priority") != 0)
        return false;
    if (strcmp(path, "dev.loop.land_prioritize") == 0) {
        *type_ok = value->type == JSON_INT && json_get_int(value) >= 1 &&
                  json_get_int(value) <= 1000000000;
        return true;
    }
    if (strcmp(path, "dev.agent.queue") != 0 &&
        strcmp(path, "dev.fleet.queue-reprioritize") != 0)
        return false;
    *type_ok = value->type == JSON_INT && json_get_int(value) >= 0 &&
              json_get_int(value) <= 1000;
    return true;
}

/* dev.agent.queue's post attempt number: `--attempt=2` types as an integer,
 * so the default string branch would make the leaf uninvokable from a
 * shell while raw JSON worked. The handler owns the default (1) and the
 * requeue ceiling (3); the transport only admits the positive integer
 * shape, up to a generous round bound shared with the next arm. */
bool command_registry_devagent_integer_descriptor(
    const char *key, struct zcl_command_input_descriptor *out)
{
    static const char *const keys[] = {
        "attempt", "max_age_days", "ceiling_lines", "max_rows",
    };
    bool seq = strcmp(key, "seq") == 0;
    if (!seq && !command_registry_key_in_set(key, keys, sizeof keys / sizeof keys[0]))
        return false;
    out->type = JSON_INT;
    out->minimum = 1;
    out->maximum = seq ? 1000000000 : 1000000;
    return true;
}

bool command_registry_key_in_set(const char *key, const char *const *keys,
                                 size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (strcmp(key, keys[i]) == 0)
            return true;
    return false;
}

/* Local precheck floors and speculative train bounds. The coordinator
 * validates the independent verifier pins in the remote_pins object. */
static bool command_registry_land_decision_descriptor(
    const struct zcl_command_spec *spec, const char *key,
    struct zcl_command_input_descriptor *out)
{
    if (!strcmp(key, "precheck_budget_ms") &&
        (!strcmp(spec->path, "dev.land.submit") || !strcmp(spec->path, "dev.land.send"))) {
        out->type = JSON_INT; out->minimum = 180000; out->maximum = 720000; return true;
    }
    bool forecast = !strcmp(key, "forecast_seq") || !strcmp(key, "forecast_cursor");
    if (forecast && !strcmp(spec->path, "dev.land.speculate")) {
        out->type = JSON_INT;
        out->minimum = 1;
        out->maximum = 1000000000;
        return true;
    }
    if (strcmp(spec->path, "dev.land.speculate") != 0)
        return false;
    if (strcmp(key, "remote_pins") == 0) {
        out->type = JSON_OBJ;
        return true;
    }
    bool width = strcmp(key, "train_width") == 0;
    if (!width && strcmp(key, "budget_ms") != 0)
        return false;
    out->type = JSON_INT;
    out->minimum = width ? 1 : 1000;
    out->maximum = width ? ZCL_LAND_TRAIN_MAX : 600000;
    return true;
}

bool command_registry_dev_control_descriptor(const struct zcl_command_spec *spec, const char *key,
                                  struct zcl_command_input_descriptor *out)
{
    if ((!strcmp(spec->path, "dev.proof.failure-source") ||
         !strcmp(spec->path, "dev.proof.enqueue-source") ||
         !strcmp(spec->path, "dev.proof.repair-packet")) && !strcmp(key, "attempt")) {
        out->type = JSON_STR; out->max_bytes = 143; return true;
    }
    if (!strcmp(spec->path, "dev.proof.enqueue-source") && !strcmp(key, "retry")) {
        out->type = JSON_BOOL; return true;
    }
    if (!strcmp(spec->path, "dev.loop.land_prioritize") && !strcmp(key, "priority")) {
        out->type = JSON_INT; out->minimum = 1; out->maximum = 1000000000; return true;
    }
    if (!strcmp(spec->path, "dev.fleet.job") && !strcmp(key, "no_cache")) {
        out->type = JSON_BOOL; return true;
    }
    if (!strcmp(spec->path, "dev.land.submit") && !strcmp(key, "engine_attempts")) {
        out->type = JSON_ARR;
        out->object_items = true;
        out->allows_string = true;
        out->min_items = 1;
        out->max_items = 3;
        out->max_bytes = 1023;
        return true;
    }
    /* dev.hotswap.probe edits: 1..32 {find, replace} objects. The count is
     * the registry's here; each object's two strings and their bounds are
     * the handler's (tools/command/source_edits.h), which refuses naming
     * the edit. */
    if (!strcmp(spec->path, "dev.hotswap.probe") && !strcmp(key, "edits")) {
        out->type = JSON_ARR;
        out->object_items = true;
        out->min_items = 1;
        out->max_items = 32;
        return true;
    }
    return command_registry_land_decision_descriptor(spec, key, out);
}


static bool devagent_bounded_positive_int(const char *key,
                                          const struct json_value *value,
                                          bool *type_ok)
{
    struct zcl_command_input_descriptor d = {0};
    if (strcmp(key, "seq") == 0 ||
        !command_registry_devagent_integer_descriptor(key, &d))
        return false;
    *type_ok = value->type == JSON_INT && json_get_int(value) >= d.minimum &&
              json_get_int(value) <= d.maximum;
    return true;
}

/* dev.agent.ceiling's declared scope: the paths the change was allowed to
 * touch. Same bounded array-of-paths shape as `files`. */
static bool devagent_requested_paths(const char *key,
                                     const struct json_value *value,
                                     bool *type_ok)
{
    if (strcmp(key, "requested") != 0)
        return false;
    *type_ok = value->type == JSON_ARR &&
              value->num_children <= ZCL_COMMAND_INPUT_FILES_MAX_ITEMS;
    for (size_t j = 0; *type_ok && j < value->num_children; j++) {
        const struct json_value *item = &value->children[j];
        const char *text = json_get_str(item);
        *type_ok = item->type == JSON_STR && text && text[0] &&
                  strlen(text) <= ZCL_COMMAND_INPUT_FILES_PATH_MAX;
    }
    return true;
}

/* dev.agent.outcomes' ledger path and model filter are nonempty bounded
 * strings. The handler owns existence and content rules (BAD_INPUT /
 * LEDGER_NOT_FOUND / LEDGER_UNREADABLE); the transport only admits the
 * string shape so the documented `--ledger=<path>` CLI form reaches it. */
static bool devagent_ledger_or_model_str(const char *key,
                                        const struct json_value *value,
                                        bool *type_ok)
{
    if (strcmp(key, "ledger") != 0 && strcmp(key, "model") != 0)
        return false;
    const char *text = json_get_str(value);
    *type_ok = value->type == JSON_STR && text && text[0] &&
              strlen(text) <= zcl_command_registry_input_str_max(key);
    return true;
}

/* dev.fleet.start's packet size ceiling. `--budget_bytes=2048` types as an
 * integer, so the default string branch would make the leaf uninvokable
 * from a shell while raw JSON worked. The transport admits only the
 * integer SHAPE and deliberately a wider range than the leaf accepts: the
 * handler owns the 1024..65536 contract and refuses anything else by name
 * (budget_out_of_range), so an operator who asks for 64 reads which rule
 * fired instead of a generic type error. */
static bool devagent_budget_bytes(const char *key,
                                  const struct json_value *value,
                                  bool *type_ok)
{
    if (strcmp(key, "budget_bytes") != 0)
        return false;
    *type_ok = value->type == JSON_INT && json_get_int(value) >= 0 &&
              json_get_int(value) <= 1000000000;
    return true;
}

/* fleet.experiment.predict|result measured and predicted quantities.
 * `--tokens=1200` types as an integer, so the default string branch would
 * make the leaves uninvokable from a shell. The handler owns presence
 * versus absence; the transport only admits a non-negative integer shape.
 * Scoped to the leaves that declare these names as counts: `out` is
 * fleet.bundle.fetch's output path, so a global rule made that leaf
 * uninvokable. */
static bool devagent_experiment_quantity(const char *path, const char *key,
                                        const struct json_value *value,
                                        bool *type_ok)
{
    static const char *const keys[] = {
        "tokens", "wall_s", "in", "out", "cache", "reasoning", "tool_uses",
        "turns", "added", "removed", "defects",
    };
    static const char *const leaves[] = {
        "fleet.experiment.predict", "fleet.experiment.result",
        "fleet.receipt.append",
    };
    if (path && !command_registry_key_in_set(path, leaves,
                                     sizeof leaves / sizeof leaves[0]))
        return false;
    if (!command_registry_key_in_set(key, keys, sizeof keys / sizeof keys[0]))
        return false;
    *type_ok = value->type == JSON_INT && json_get_int(value) >= 0;
    return true;
}

/* Leaf-scoped boolean flags: a data row per (path, key), not a branch per
 * leaf. A bare flag (no `=value`) hands the CLI's value over as a JSON bool
 * with nothing after it, so the default string branch would make the leaf
 * uninvokable from a shell. Scoped by path rather than folded into
 * command_registry.c's shared bool disjunction, whose keys are NOT
 * leaf-scoped: the same key name on another leaf might mean something
 * else. Add a row here, not a new arm, for the next one of these. */
static bool devagent_scoped_bool(const char *path, const char *key,
                                 const struct json_value *value,
                                 bool *type_ok)
{
    static const struct {
        const char *path;
        const char *key;
    } rows[] = {
        { "code.packet", "compact" },
        { "fleet.board.list", "compact" },
        /* fleet.triggers.check's `--dry-run`: performs the same actions as
         * a real run but never advances a source's cursor. */
        { "fleet.triggers.check", "dry-run" },
        /* ops.host.gc's `--apply`: the one switch that turns the host
         * sweep from a classification report into a removal. */
        { "ops.host.gc", "apply" },
        /* ops.host.gc's `--land_pool`: add the land receiver pool beside
         * explicit roots; the hourly lane sweep, which always passes roots,
         * sets it. */
        { "ops.host.gc", "land_pool" },
        /* ops.host.legacy.status: the RPC-free identity gate the units run, and
         * the switch that skips the loopback RPC calls. */
        { "ops.host.legacy.status", "identity_only" },
        { "ops.host.legacy.status", "rpc" },
        { "app.invoke.package", "accept_execution" },
        { "app.open", "accept_execution" },
        { "app.keep", "accept_execution" },
        { "app.run.confined", "accept_execution" },
        { "app.run.copy", "accept_execution" },
        { "ops.mesh.device.host.package.run", "accept_execution" },
        { "zcode.package.add.plan", "local_only" },
        { "zcode.package.dev.use", "local_only" },
        /* dev.fleet.ship (alias dev.ship): reuse a banked gate stamp, and
         * accept a persistent-schema change. */
        { "dev.fleet.ship", "skip_gate" },
        { "dev.fleet.ship", "accept_one_way" },
        /* core.network.onion.vanity: report the estimate without searching;
         * consent to a search expected to exceed one hour. */
        { "core.network.onion.vanity", "estimate_only" },
        { "core.network.onion.vanity", "accept_long_search" },
        /* lab.promote's include-source: export the exact inputs a peer
         * rebuilds through plugin.reproduce, never an activation flag. */
        { "lab.promote", "include-source" },
        { "plugin.dev", "include-source" },
        { "ops.storage.assets.verify", "deep" },
        /* ops.storage.assets.health's `--probe_peers`: turns the receipt
         * audit into a live reachability check of every receipt endpoint. */
        { "ops.storage.assets.health", "probe_peers" },
    };
    if (!path)
        return false;
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        if (strcmp(path, rows[i].path) == 0 && strcmp(key, rows[i].key) == 0) {
            *type_ok = value->type == JSON_BOOL;
            return true;
        }
    }
    return false;
}

/* ops.host.gc's three non-boolean inputs. `floor_hours` is the age floor in
 * hours (0 disables it, a year is the ceiling) and `age_days` the idle days
 * before a unique HEAD is pinned and removed (0 keeps it); both would otherwise fall to
 * the shared string branch, making `--floor_hours=12` unpassable from a
 * shell; `roots` is the bounded array of pool directories that replaces the
 * default pair, and an array key with no rule is refused outright. */
static bool devagent_host_gc_input(const char *path, const char *key,
                                   const struct json_value *value,
                                   bool *type_ok)
{
    if (!path || strcmp(path, "ops.host.gc") != 0)
        return false;
    if (strcmp(key, "epoch_keep") == 0) {
        *type_ok = value->type == JSON_INT && json_get_int(value) >= 1 &&
                   json_get_int(value) <= 32;
        return true;
    }
    if (strcmp(key, "floor_hours") == 0) {
        *type_ok = value->type == JSON_INT && json_get_int(value) >= 0 &&
                   json_get_int(value) <= 8760;
        return true;
    }
    if (strcmp(key, "age_days") == 0) {
        *type_ok = value->type == JSON_INT && json_get_int(value) >= 0 &&
                   json_get_int(value) <= 3650;
        return true;
    }
    if (strcmp(key, "roots") == 0) {
        *type_ok = value->type == JSON_ARR && json_size(value) >= 1u &&
                   json_size(value) <= 8u;
        return true;
    }
    return false;
}

/* ops.host.legacy.status / .seed typed inputs. `--z23_rpcport=18232` and
 * `--max_gap=2` type as integers and `instances` is an array of objects, so
 * the default string branch would make both leaves uninvokable from a shell
 * while raw JSON through a handler worked. The handlers re-validate; this
 * only admits the shape inside the published bounds. The ops.storage.assets
 * leaves' bounded integers (replica floor, staleness and disk floors) ride
 * the same table for the same reason. */
static bool devagent_host_legacy_input(const char *path, const char *key,
                                       const struct json_value *value,
                                       bool *type_ok)
{
    static const struct {
        const char *path;
        const char *key;
        long long lo;
        long long hi;
    } ints[] = {
        { "ops.host.legacy.status", "z23_rpcport", 1, 65535 },
        { "ops.host.legacy.status", "z23_height", 0, 2000000000LL },
        { "ops.host.legacy.status", "now_unix", 0, 4000000000LL },
        { "ops.host.legacy.seed", "max_gap", 0, 1000000 },
        { "ops.host.legacy.seed", "source_height", 0, 2000000000LL },
        { "ops.host.legacy.seed", "z23_height", 0, 2000000000LL },
        { "ops.storage.assets.status", "min_replicas", 1, 32 },
        { "ops.storage.assets.serve", "port", 0, UINT16_MAX },
        { "ops.storage.assets.serve", "max_requests", 0, INT64_MAX },
        { "ops.storage.assets.serve", "idle_timeout_s", 0, INT32_MAX },
        { "ops.storage.assets.serve", "reload_interval_s", 1, 3600 },
        { "ops.storage.assets.pull", "workers", 1, 16 },
        { "ops.storage.assets.health", "min_replicas", 1, 32 },
        { "ops.storage.assets.health", "stale_hours", 1, 8760 },
        { "ops.storage.assets.health", "disk_warn_gib", 1, 100000 },
        { "ops.storage.assets.health", "disk_crit_gib", 1, 100000 },
        { "ops.host.legacy.seed", "workers", 1, 16 },
        { "ops.host.legacy.seed", "margin_mib", 0, 1048576 },
    };
    if (!path)
        return false;
    for (size_t i = 0; i < sizeof ints / sizeof ints[0]; i++) {
        if (strcmp(path, ints[i].path) != 0 || strcmp(key, ints[i].key) != 0)
            continue;
        *type_ok = value->type == JSON_INT &&
                   json_get_int(value) >= ints[i].lo &&
                   json_get_int(value) <= ints[i].hi;
        return true;
    }
    if (strcmp(path, "ops.host.legacy.status") == 0 &&
        strcmp(key, "instances") == 0) {
        *type_ok = value->type == JSON_ARR && json_size(value) >= 1u &&
                   json_size(value) <= 8u;
        return true;
    }
    return false;
}

static bool devagent_resident_generation(const char *path, const char *key,
    const struct json_value *value, bool *type_ok)
{
    if (!path || strcmp(path, "app.invoke.package") != 0 ||
        (strcmp(key, "configuration_generation") != 0 && strcmp(key, "expected_generation") != 0 &&
         strcmp(key, "generation") != 0 && strcmp(key, "start_token") != 0))
        return false;
    *type_ok = value->type == JSON_INT && json_get_int(value) >= 0 &&
        (strcmp(key, "expected_generation") == 0 || strcmp(key, "generation") == 0 ||
         json_get_int(value) > 0);
    return true;
}

/* dev.agent.worker's bounded drive and per-job caps. `--max_jobs=1` types
 * as an integer, so the default string branch would make the leaf
 * uninvokable from a shell while raw JSON worked. The handler owns the
 * defaults and the tighter running contract; the transport only admits
 * the integer shape inside the leaf's published bounds. */
static bool devagent_worker_ints(const char *path, const char *key,
                                 const struct json_value *value,
                                 bool *type_ok)
{
    static const struct {
        const char *key;
        long long lo;
        long long hi;
    } bounds[] = {
        { "deadline_s", 1, 3600 },
        { "idle_start_s", 1, 30 },
        { "idle_limit_s", 1, 600 },
        { "max_jobs", 0, 1000 },
        { "time_cap_s", 1, 3600 },
        { "cpu_s", 1, 3600 },
        { "mem_mb", 64, 8192 },
        { "token_cap", 1, 1000000 },
    };
    size_t i;
    if (!path || strcmp(path, "dev.agent.worker") != 0)
        return false;
    for (i = 0; i < sizeof(bounds) / sizeof(bounds[0]); i++) {
        if (strcmp(key, bounds[i].key) != 0)
            continue;
        *type_ok = value->type == JSON_INT &&
                   json_get_int(value) >= bounds[i].lo &&
                   json_get_int(value) <= bounds[i].hi;
        return true;
    }
    return false;
}

/* dev.agent.receive's bounded beat cadence and dev.agent.mail.probe's count
 * and pacing. Same reason as the worker arm above: `--max_beats=1`,
 * `--wait_ms=200` and `--probes=20` type as integers, so the default string
 * branch would make the leaf uninvokable from a shell while raw JSON worked.
 * Scoped to the exact leaf because these names mean nothing anywhere else
 * today. The handler owns the defaults and, for the probe, refuses an
 * out-of-range count or interval by name; the transport only admits the
 * integer shape in a wider range. */
static bool devagent_receive_ints(const char *path, const char *key,
                                  const struct json_value *value,
                                  bool *type_ok)
{
    static const struct {
        const char *path;
        const char *key;
        long long lo;
        long long hi;
    } bounds[] = {
        { "dev.agent.receive", "deadline_s", 1, 86400 },
        { "dev.agent.receive", "wait_ms", 50, 60000 },
        { "dev.agent.receive", "max_beats", 0, 1000000 },
        { "dev.agent.mail.probe", "probes", 0, 1000 },
        { "dev.agent.mail.probe", "interval_ms", 0, 86400000 },
    };
    size_t i;
    if (!path)
        return false;
    for (i = 0; i < sizeof(bounds) / sizeof(bounds[0]); i++) {
        if (strcmp(path, bounds[i].path) != 0 ||
            strcmp(key, bounds[i].key) != 0)
            continue;
        *type_ok = value->type == JSON_INT &&
                   json_get_int(value) >= bounds[i].lo &&
                   json_get_int(value) <= bounds[i].hi;
        return true;
    }
    return false;
}

/* ops.mesh.device.host.bench's bounded integers: mib per direction and repeats.
 * The service owns the same bounds; the transport admits only the typed range. */
static bool devagent_tunnel_bench_ints(const char *path, const char *key,
                                       const struct json_value *value,
                                       bool *type_ok)
{
    static const struct {
        const char *key;
        long long lo;
        long long hi;
    } bounds[] = {
        { "mib", 1, 512 },
        { "repeats", 1, 5 },
    };
    if (!path || strcmp(path, "ops.mesh.device.host.bench") != 0)
        return false;
    for (size_t i = 0; i < sizeof(bounds) / sizeof(bounds[0]); i++) {
        if (strcmp(key, bounds[i].key) != 0)
            continue;
        *type_ok = value->type == JSON_INT &&
                   json_get_int(value) >= bounds[i].lo &&
                   json_get_int(value) <= bounds[i].hi;
        return true;
    }
    return false;
}

static bool devagent_forecast_evidence_roots(const char *path, const char *key,
                                             const struct json_value *value,
                                             bool *type_ok)
{
    if (!path || strcmp(path, "zcode.focus.forecast") != 0 ||
        strcmp(key, "evidence_roots") != 0)
        return false;
    bool ok = value->type == JSON_ARR && value->num_children >= 1u &&
              value->num_children <= 64u;
    for (size_t i = 0; ok && i < value->num_children; i++) {
        const struct json_value *item = &value->children[i];
        const char *text = json_get_str(item);
        ok = item->type == JSON_STR && text && strlen(text) == 64u;
    }
    *type_ok = ok;
    return true;
}

static bool devagent_asset_endpoint_input(const char *path, const char *key,
                                           const struct json_value *value,
                                           bool *type_ok)
{
    static const struct {
        const char *path;
        const char *key;
        size_t max_bytes;
    } rows[] = {
        { "ops.storage.assets.record-peer", "endpoint", 255 },
        { "ops.storage.assets.pull", "peers", 4095 },
        { "ops.storage.assets.catalog", "peers", 4095 },
    };
    if (!path)
        return false;
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        if (strcmp(path, rows[i].path) != 0 || strcmp(key, rows[i].key) != 0)
            continue;
        bool optional_list = strcmp(key, "peers") == 0;
        *type_ok = (optional_list && value->type == JSON_NULL) ||
                   (value->type == JSON_STR && strlen(json_get_str(value)) <= rows[i].max_bytes);
        return true;
    }
    return false;
}

static bool devagent_host_or_forecast_input(const char *path, const char *key,
                                            const struct json_value *value,
                                            bool *type_ok)
{
    return devagent_forecast_evidence_roots(path, key, value, type_ok) ||
           devagent_host_gc_input(path, key, value, type_ok) ||
           devagent_host_legacy_input(path, key, value, type_ok) ||
           devagent_asset_endpoint_input(path, key, value, type_ok) ||
           devagent_resident_generation(path, key, value, type_ok);
}

bool zcl_command_registry_devagent_input_ok(const char *path, const char *key,
                                            const struct json_value *value,
                                            bool *type_ok)
{
    if (devagent_worker_ints(path, key, value, type_ok))
        return true;
    if (devagent_tunnel_bench_ints(path, key, value, type_ok))
        return true;
    if (devagent_receive_ints(path, key, value, type_ok))
        return true;
    if (devagent_ledger_add_int(path, key, value, type_ok))
        return true;
    if (devagent_queue_priority(path, key, value, type_ok))
        return true;
    if (devagent_bounded_positive_int(key, value, type_ok))
        return true;
    if (devagent_requested_paths(key, value, type_ok))
        return true;
    if (devagent_ledger_or_model_str(key, value, type_ok))
        return true;
    if (devagent_budget_bytes(key, value, type_ok))
        return true;
    if (devagent_experiment_quantity(path, key, value, type_ok))
        return true;
    if (devagent_scoped_bool(path, key, value, type_ok))
        return true;
    return devagent_host_or_forecast_input(path, key, value, type_ok);
}

/* dev.land submit/cancel's `--json` and `--force` are booleans in their own
 * declared schema, same as the other flags in command_registry.c's bool
 * disjunction. `include_evidence_wires` and `list` were already in that
 * disjunction and are folded in here too, purely to keep the disjunction's
 * own line count from growing past the ceiling — no behavior change.
 * `open` is `fleet board list --open`'s filter for posts nothing has
 * answered yet; it lands here rather than in command_registry.c for the
 * same reason. */
bool command_registry_devagent_input_extra_bool_key(const char *key)
{
    /* `include_units` is dev.fleet.start's "list the running executor units"
     * switch. It is deliberately NOT called `units`: the ZSLP branch of the
     * chain in command_registry.c already owns `units` as a positive token
     * amount, so a bool named `units` would be refused before any handler
     * ran — and renaming the ZSLP key would change a shipped money surface. */
    static const char *const keys[] = {
        "json", "force", "include_evidence_wires", "include_units",
        "list", "open", "publish", "fleet", "terminate", "qualify",
        "prove", "changes_only", "dispatch_cpu",
    };
    return command_registry_key_in_set(key, keys, sizeof(keys) / sizeof(keys[0]));
}

/* dev.land cancel names one request by its sequence number, and `--seq=3`
 * types as an integer: without this rule the default string branch makes
 * the verb uninvokable from a shell while raw JSON works. The handler owns
 * the semantics; the transport only admits the positive integer shape. */
bool command_registry_devagent_input_seq_ok(const struct json_value *value)
{
    struct zcl_command_input_descriptor d = {0};
    (void)command_registry_devagent_integer_descriptor("seq", &d);
    return value->type == JSON_INT && json_get_int(value) >= d.minimum &&
           json_get_int(value) <= d.maximum;
}

bool command_registry_board_list_text_key(const char *path, const char *key)
{
    static const char *const keys[] = {"before_id", "before", "ref", "agent",
                                       "exclude_agent"};
    return !strcmp(path, "fleet.board.list") &&
           command_registry_key_in_set(key, keys, sizeof(keys) / sizeof(keys[0]));
}
