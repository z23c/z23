/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * boot_status — pre-RPC boot-progress beacon. See util/boot_status.h for the
 * contract and rationale. This file owns the writer's small global state, the
 * canonical JSON serialization, and the node-free reader. */

#include "util/boot_status.h"
#include "util/boot_phase.h"   /* enum boot_stage (writer-side derivation only) */
#include "util/log_macros.h"
#include "platform/positioned_file.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"
#include "json/json.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ── Writer state ─────────────────────────────────────────────────────
 * Boot is single-threaded through app_init, but the stage machine and the
 * height setter are separate call sites, so a small mutex keeps every file
 * rewrite atomic and the shared fields consistent. */
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static char    g_datadir[512];      /* empty => writer disarmed */
static int     g_stage_ordinal = (int)BOOT_STAGE_INIT;
static int64_t g_height = -1;
static int64_t g_started_unix;
static int64_t g_started_mono_ms;
static int64_t g_last_heartbeat_unix;
static char    g_activity[64];
static int64_t g_progress_current = -1;
static int64_t g_progress_target = -1;
static int64_t g_progress_published_mono_ms;
/* blocker-ok:boot_status_beacon — this is not a blocker recorder, it is the
 * on-disk beacon a blocker gets COPIED into. The typed registry
 * (platform/modules/util/blocker.h) lives in RAM and dies with the process, so a boot
 * that names a blocker and then exits would leave the file reading
 * phase=loading with no reason in it — indistinguishable from a hang. The
 * raise site is still a real blocker_set(); these two strings only carry its
 * id and reason across the exit. Nothing here decides, rate-limits or
 * escapes anything. */
static char    g_blocker[64];
static char    g_blocker_reason[256];
static char    g_source_id_sha256[65];
static _Atomic uint64_t g_publish_sequence;

/* A rejected field is empty, never a plausible truncated identifier or path. */
static bool boot_status_copy(char *dst, size_t cap, const char *src)
{
    if (!dst || !cap) return false;
    dst[0] = '\0';
    if (!src) return false;
    size_t n = 0;
    while (n < cap && src[n]) n++;
    if (n == cap) return false;
    memcpy(dst, src, n + 1);
    return true;
}

static int64_t boot_status_duration(int64_t end, int64_t start)
{
    if (end < start) return 0;
    if (start < 0 && end > INT64_MAX + start) return INT64_MAX;
    return end - start;
}

static bool boot_status_strings_valid(const struct boot_status_snapshot *s)
{
    const struct { const char *s; size_t cap; } fields[] = {
        {s->phase, sizeof(s->phase)}, {s->stage, sizeof(s->stage)},
        {s->activity, sizeof(s->activity)}, {s->blocker, sizeof(s->blocker)},
        {s->blocker_reason, sizeof(s->blocker_reason)},
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        if (!memchr(fields[i].s, '\0', fields[i].cap)) return false;
    return true;
}

static bool boot_status_source_id_valid(const char *id)
{
    if (!id) return false;
    size_t len = 0;
    while (len < 65 && id[len]) len++;
    if (len != 64) return false;
    for (size_t i = 0; i < 64; i++)
        if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f')))
            return false;
    return true;
}
/* Per-stage transition marks: the ordinal each note_stage moved TO and its
 * monotonic offset from boot start. Only observed transitions are ever
 * appended — a stage nobody reached has no entry to serialize. */
static int32_t g_stage_mark_stage[ZCL_BOOT_STATUS_STAGES_MAX];
static int64_t g_stage_mark_mono_ms[ZCL_BOOT_STATUS_STAGES_MAX];
static int32_t g_stage_marks_len;

static bool boot_status_snapshot_same(
    const struct platform_positioned_file_snapshot *a,
    const struct platform_positioned_file_snapshot *b)
{
    return a->size == b->size && a->volume == b->volume &&
           a->file_low == b->file_low && a->file_high == b->file_high &&
           a->modified_seconds == b->modified_seconds &&
           a->modified_nanoseconds == b->modified_nanoseconds &&
           a->changed_seconds == b->changed_seconds &&
           a->changed_nanoseconds == b->changed_nanoseconds;
}

/* ── Phase derivation (pure) ─────────────────────────────────────────── */
const char *boot_status_phase_for_stage(int stage, bool *rpc_bound,
                                         bool *serving)
{
    static const char *const phases[BOOT_STAGE__MAX] = {
        [BOOT_STAGE_INIT] = "starting", [BOOT_STAGE_DATADIR_LOCKED] = "starting",
        [BOOT_STAGE_CRYPTO_READY] = "loading", [BOOT_STAGE_DB_OPEN] = "loading",
        [BOOT_STAGE_WALLET_LOADED] = "loading",
        [BOOT_STAGE_BLOCK_INDEX_LOADED] = "chain", [BOOT_STAGE_CHAIN_TIP_RESOLVED] = "chain",
        [BOOT_STAGE_NETWORK_READY] = "network", [BOOT_STAGE_SERVICES_RUNNING] = "network",
        [BOOT_STAGE_READY] = "serving",
        [BOOT_STAGE_SHUTDOWN_REQUESTED] = "shutdown", [BOOT_STAGE_SHUTDOWN_COMPLETE] = "shutdown",
    };
    if (rpc_bound)
        *rpc_bound = stage == BOOT_STAGE_READY;
    if (serving)
        *serving = stage == BOOT_STAGE_READY;
    if (stage < 0 || stage >= BOOT_STAGE__MAX) return "unknown";
    return phases[stage] ? phases[stage] : "unknown";
}

/* ── Serialization (pure) ────────────────────────────────────────────── */
static void boot_status_write_stages(const struct boot_status_snapshot *snap,
                                      struct json_value *root)
{
    if (snap->stages_len == 0) return;
    struct json_value stages;
    json_init(&stages);
    json_set_array(&stages);
    for (int32_t i = 0; i < snap->stages_len; i++) {
        struct json_value entry;
        json_init(&entry);
        json_set_object(&entry);
        (void)json_push_kv_int(&entry, "stage", snap->stages[i].stage);
        (void)json_push_kv_int(&entry, "ms", snap->stages[i].ms);
        (void)json_push_back(&stages, &entry);
        json_free(&entry);
    }
    (void)json_push_kv(root, "stages", &stages);
    json_free(&stages);
}

static bool boot_status_serializable(const struct boot_status_snapshot *snap)
{
    return snap->stages_len >= 0 && snap->stages_len <= ZCL_BOOT_STATUS_STAGES_MAX &&
           boot_status_strings_valid(snap);
}

size_t boot_status_write_json(const struct boot_status_snapshot *snap,
                              char *buf, size_t buflen)
{
    if (!snap || !buf || buflen == 0)
        return 0;
    buf[0] = '\0';
    if (!boot_status_serializable(snap))
        return 0;

    struct json_value root;
    json_init(&root);
    json_set_object(&root);
    if (boot_status_source_id_valid(snap->source_id_sha256) &&
        !json_push_kv_str(&root, "source_id_sha256", snap->source_id_sha256)) {
        json_free(&root);
        return 0;
    }
    (void)json_push_kv_str(&root, "schema", ZCL_BOOT_STATUS_SCHEMA);
    (void)json_push_kv_str(&root, "phase", snap->phase);
    (void)json_push_kv_str(&root, "stage", snap->stage);
    (void)json_push_kv_int(&root, "stage_ordinal", snap->stage_ordinal);
    (void)json_push_kv_int(&root, "height", snap->height);
    (void)json_push_kv_bool(&root, "rpc_bound", snap->rpc_bound);
    (void)json_push_kv_bool(&root, "serving", snap->serving);
    (void)json_push_kv_int(&root, "started_unix", snap->started_unix);
    (void)json_push_kv_int(&root, "updated_unix", snap->updated_unix);
    (void)json_push_kv_int(&root, "elapsed_s", snap->elapsed_s);
    if (snap->activity[0]) {
        (void)json_push_kv_str(&root, "activity", snap->activity);
        (void)json_push_kv_int(&root, "progress_current",
                               snap->progress_current);
        (void)json_push_kv_int(&root, "progress_target",
                               snap->progress_target);
    }
    /* Emitted only once a boot has named why it stopped, so an ordinary
     * beacon keeps exactly the v1 field set and a reader can tell "still
     * climbing" from "stopped, and here is the reason" by presence. */
    if (snap->blocker[0]) {
        (void)json_push_kv_str(&root, "blocker", snap->blocker);
        (void)json_push_kv_str(&root, "blocker_reason", snap->blocker_reason);
    }
    /* Emitted only once this boot has observed a stage transition, so a
     * beacon from a boot that never noted one keeps exactly the v1 field
     * set — the array can never fabricate a stage. */
    boot_status_write_stages(snap, &root);

    size_t n = json_write(&root, buf, buflen);
    json_free(&root);
    if (n == 0 || n >= buflen) {
        buf[0] = '\0';
        return 0;
    }
    return n;
}

/* Build a snapshot from the current (locked) writer state. */
static void boot_status_snapshot_locked(struct boot_status_snapshot *out)
{
    memset(out, 0, sizeof(*out));
    memcpy(out->source_id_sha256, g_source_id_sha256, sizeof(out->source_id_sha256));
    bool rb = false, sv = false;
    const char *phase = boot_status_phase_for_stage(g_stage_ordinal, &rb, &sv);
    (void)boot_status_copy(out->phase, sizeof(out->phase), phase);
    (void)boot_status_copy(out->stage, sizeof(out->stage), boot_stage_name((enum boot_stage)g_stage_ordinal));
    out->stage_ordinal = g_stage_ordinal;
    out->height = g_height;
    out->rpc_bound = rb;
    out->serving = sv;
    out->started_unix = g_started_unix;
    out->updated_unix = platform_time_wall_unix();
    out->elapsed_s = boot_status_duration(out->updated_unix, g_started_unix);
    (void)boot_status_copy(out->activity, sizeof(out->activity), g_activity);
    out->progress_current = g_progress_current;
    out->progress_target = g_progress_target;
    (void)boot_status_copy(out->blocker, sizeof(out->blocker), g_blocker);
    (void)boot_status_copy(out->blocker_reason, sizeof(out->blocker_reason), g_blocker_reason);
    /* Per-stage durations: each mark measures the time the PREVIOUS stage
     * (or boot start, before the first mark) held, and the current stage's
     * entry measures from its transition to now — so the entries always sum
     * to elapsed boot time at the moment of this snapshot. */
    int64_t now_mono = boot_status_duration(platform_time_monotonic_ms(),
                                            g_started_mono_ms);
    for (int32_t i = 0; i < g_stage_marks_len; i++) {
        int64_t prev = i > 0 ? g_stage_mark_mono_ms[i - 1] : 0;
        int64_t end = i == g_stage_marks_len - 1 ? now_mono
                                                 : g_stage_mark_mono_ms[i];
        int64_t ms = boot_status_duration(end, prev);
        out->stages[i].stage = g_stage_mark_stage[i];
        out->stages[i].ms = ms;
    }
    out->stages_len = g_stage_marks_len;
}

/* Atomically publish the beacon: write to a tmp sibling then rename over the
 * target. A reader thus always sees a complete document — the old one or the
 * new one, never a torn write. Best-effort: logs a warning and continues on
 * failure so boot never depends on observability succeeding. Caller holds
 * g_lock. */
static bool boot_status_create_staging(const char *resolved, char *path, size_t cap,
                                        struct platform_private_file *staging)
{
    for (unsigned attempt = 0; attempt < 64; attempt++) {
        uint64_t sequence = atomic_fetch_add_explicit(
            &g_publish_sequence, 1, memory_order_relaxed);
        int written = snprintf(path, cap, "%s.tmp.%llu", resolved,
                               (unsigned long long)sequence);
        if (written < 0 || (size_t)written >= cap) return false;
        if (platform_private_file_create(path, staging)) return true;
    }
    return false;
}

static void boot_status_publish_locked(void)
{
    if (g_datadir[0] == '\0')
        return;

    struct boot_status_snapshot snap;
    boot_status_snapshot_locked(&snap);

    /* Sized for the base document PLUS a named blocker's id and its
     * 256-byte reason: a beacon that could not serialize is dropped, and
     * dropping the one write that explains why the node stopped is the
     * exact failure this field was added to remove. */
    char json[2048];
    size_t n = boot_status_write_json(&snap, json, sizeof(json));
    if (n == 0) {
        LOG_WARN("boot_status", "serialize failed (stage=%s)", snap.stage);
        return;
    }

    char final_path[600];
    int written = snprintf(final_path, sizeof(final_path), "%s/%s", g_datadir,
             ZCL_BOOT_STATUS_FILENAME);
    if (written < 0 || (size_t)written >= sizeof(final_path)) {
        LOG_WARN("boot_status", "status destination path is too long");
        return;
    }
    char resolved[640], parent[600];
    if (!platform_private_destination_resolve(
            final_path, resolved, sizeof(resolved), parent, sizeof(parent))) {
        LOG_WARN("boot_status",
                 "cannot resolve private status destination %s; "
                 "create or repair the private directory %s and retry publication",
                 final_path, g_datadir);
        return;
    }

    char tmp_path[700] = "";
    struct platform_private_file staging;
    platform_private_file_init(&staging);
    if (!boot_status_create_staging(resolved, tmp_path, sizeof(tmp_path), &staging)) {
        LOG_WARN("boot_status", "cannot create private status staging file");
        return;
    }

    bool ok = platform_private_file_write_at(&staging, json, n, 0) &&
              platform_private_file_truncate(&staging, n) &&
              /* platform_private_file_replace flushes the staged file
               * before the rename on every platform; a second explicit
               * flush here only repeated that fsync (a full journal commit
               * per boot stage on a loaded host) with no added durability. */
              platform_private_file_replace(&staging, tmp_path, resolved);
    platform_private_file_close(&staging);
    if (ok)
        ok = platform_private_parent_flush(parent);
    if (!ok) {
        LOG_WARN("boot_status", "durable status publication failed");
        (void)platform_private_file_unlink_missing_ok(tmp_path);
    }
}

/* ── Public writer API ───────────────────────────────────────────────── */
void boot_status_init_source(const char *datadir, const char *source_id)
{
    pthread_mutex_lock(&g_lock);
    if (!datadir || !datadir[0]) {
        g_datadir[0] = '\0';       /* disarm */
        pthread_mutex_unlock(&g_lock);
        return;
    }
    if (!boot_status_copy(g_datadir, sizeof(g_datadir), datadir)) {
        LOG_WARN("boot_status", "datadir is too long; status writer disarmed");
        pthread_mutex_unlock(&g_lock);
        return;
    }
    g_source_id_sha256[0] = '\0';
    if (boot_status_source_id_valid(source_id))
        memcpy(g_source_id_sha256, source_id, sizeof(g_source_id_sha256));
    g_stage_ordinal = (int)boot_stage_current();
    g_height = -1;
    g_activity[0] = '\0';
    g_progress_current = -1;
    g_progress_target = -1;
    g_progress_published_mono_ms = 0;
    g_blocker[0] = '\0';
    g_blocker_reason[0] = '\0';
    g_stage_marks_len = 0;         /* a re-armed boot restarts its history */
    g_started_unix = platform_time_wall_unix();
    g_started_mono_ms = platform_time_monotonic_ms();
    g_last_heartbeat_unix = 0;
    boot_status_publish_locked();
    pthread_mutex_unlock(&g_lock);
}

void boot_status_init(const char *datadir)
{
    boot_status_init_source(datadir, NULL);
}

void boot_status_note_stage(int stage)
{
    pthread_mutex_lock(&g_lock);
    if (g_datadir[0] != '\0') {
        g_stage_ordinal = stage;
        if (g_stage_marks_len < ZCL_BOOT_STATUS_STAGES_MAX) {
            int64_t mark = boot_status_duration(platform_time_monotonic_ms(),
                                                 g_started_mono_ms);
            g_stage_mark_stage[g_stage_marks_len] = stage;
            g_stage_mark_mono_ms[g_stage_marks_len] = mark > 0 ? mark : 0;
            g_stage_marks_len++;
        }
        boot_status_publish_locked();
    }
    pthread_mutex_unlock(&g_lock);
}

void boot_status_set_height(int64_t height)
{
    pthread_mutex_lock(&g_lock);
    if (g_datadir[0] != '\0') {
        g_height = height;
        boot_status_publish_locked();
    }
    pthread_mutex_unlock(&g_lock);
}

void boot_status_heartbeat(void)
{
    pthread_mutex_lock(&g_lock);
    if (g_datadir[0] != '\0') {
        int64_t now = platform_time_wall_unix();
        if (now != g_last_heartbeat_unix) {
            g_last_heartbeat_unix = now;
            boot_status_publish_locked();
        }
    }
    pthread_mutex_unlock(&g_lock);
}

void boot_status_set_progress(const char *activity, int64_t current,
                              int64_t target)
{
    pthread_mutex_lock(&g_lock);
    if (g_datadir[0] == '\0') {
        pthread_mutex_unlock(&g_lock);
        return;
    }

    if (!activity || !activity[0]) {
        g_activity[0] = '\0';
        g_progress_current = -1;
        g_progress_target = -1;
        g_progress_published_mono_ms = 0;
        boot_status_publish_locked();
        pthread_mutex_unlock(&g_lock);
        return;
    }
    if (current < 0 || target < current) {
        LOG_WARN("boot_status",
                 "invalid progress activity=%s current=%lld target=%lld",
                 activity, (long long)current, (long long)target);
        pthread_mutex_unlock(&g_lock);
        return;
    }

    if (strlen(activity) >= sizeof(g_activity)) {
        LOG_WARN("boot_status", "progress activity is too long");
        pthread_mutex_unlock(&g_lock);
        return;
    }
    bool activity_changed = strcmp(g_activity, activity) != 0;
    (void)boot_status_copy(g_activity, sizeof(g_activity), activity);
    g_progress_current = current;
    g_progress_target = target;
    int64_t now = platform_time_monotonic_ms();
    if (activity_changed || current == target ||
        g_progress_published_mono_ms == 0 ||
        boot_status_duration(now, g_progress_published_mono_ms) >= 1000) {
        boot_status_publish_locked();
        g_progress_published_mono_ms = now;
    }
    pthread_mutex_unlock(&g_lock);
}

void boot_status_set_blocker(const char *id, const char *reason)
{
    pthread_mutex_lock(&g_lock);
    if (!id || !id[0]) {
        g_blocker[0] = '\0';
        g_blocker_reason[0] = '\0';
    } else {
        if (!boot_status_copy(g_blocker, sizeof(g_blocker), id))
            (void)boot_status_copy(g_blocker, sizeof(g_blocker), "boot_blocker_invalid");
        if (!boot_status_copy(g_blocker_reason, sizeof(g_blocker_reason), reason ? reason : ""))
            (void)boot_status_copy(g_blocker_reason, sizeof(g_blocker_reason),
                                    "Boot stopped; blocker reason exceeds beacon capacity");
    }
    if (g_datadir[0] != '\0')
        boot_status_publish_locked();
    pthread_mutex_unlock(&g_lock);
}

/* ── Reader (node-free) ──────────────────────────────────────────────── */
static void boot_status_set_err(char *err, size_t errlen, const char *message)
{
    if (err && errlen)
        (void)boot_status_copy(err, errlen, message);
}

/* Reads boot_status.json into raw as a stable, NUL-terminated snapshot and
 * returns its length, or -1 with err set. */
static int64_t boot_status_read_raw(const char *datadir, char raw[4096],
                                    char *err, size_t errlen)
{
    char path[600];
    int written = snprintf(path, sizeof(path), "%s/%s", datadir,
                            ZCL_BOOT_STATUS_FILENAME);
    if (written < 0 || (size_t)written >= sizeof(path)) {
        boot_status_set_err(err, errlen, "boot status path is too long");
        return -1;
    }

    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path) ||
        !platform_positioned_file_snapshot(&file, &before) ||
        before.size == 0 || before.size >= 4096) {
        boot_status_set_err(err, errlen, "no valid boot_status.json at requested path");
        platform_positioned_file_close(&file);
        return -1;
    }
    int64_t r = platform_positioned_file_read(&file, raw, (size_t)before.size,
                                               0);
    bool stable = r == (int64_t)before.size &&
                  platform_positioned_file_snapshot(&file, &after) &&
                  boot_status_snapshot_same(&before, &after);
    platform_positioned_file_close(&file);
    if (!stable) {
        boot_status_set_err(err, errlen, "boot_status.json empty or unreadable");
        return -1;
    }
    raw[(size_t)r] = '\0';
    return r;
}

static bool boot_status_field_is(const struct json_value *doc, const char *key,
                                 enum json_type type)
{
    const struct json_value *v = json_get(doc, key);
    return v && v->type == type;
}

static bool boot_status_fields_typed(const struct json_value *doc)
{
    static const struct { const char *key; enum json_type type; } required[] = {
        {"schema", JSON_STR}, {"phase", JSON_STR}, {"stage", JSON_STR},
        {"stage_ordinal", JSON_INT}, {"height", JSON_INT},
        {"rpc_bound", JSON_BOOL}, {"serving", JSON_BOOL},
        {"started_unix", JSON_INT}, {"updated_unix", JSON_INT},
        {"elapsed_s", JSON_INT},
    };
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); i++)
        if (!boot_status_field_is(doc, required[i].key, required[i].type))
            return false;
    return strcmp(json_get_str(json_get(doc, "schema")),
                  ZCL_BOOT_STATUS_SCHEMA) == 0;
}

static bool boot_status_numbers_valid(const struct json_value *doc)
{
    int64_t ord64 = json_get_int(json_get(doc, "stage_ordinal"));
    int64_t started64 = json_get_int(json_get(doc, "started_unix"));
    int64_t updated64 = json_get_int(json_get(doc, "updated_unix"));
    int64_t elapsed64 = json_get_int(json_get(doc, "elapsed_s"));
    return ord64 >= 0 && ord64 < BOOT_STAGE__MAX &&
        json_get_int(json_get(doc, "height")) >= -1 && started64 >= 0 &&
        updated64 >= 0 && elapsed64 >= 0 &&
        elapsed64 == (updated64 >= started64 ? updated64 - started64 : 0);
}

/* The document's phase, stage, and flags must be the ones the stage ordinal
 * implies. */
static bool boot_status_state_consistent(const struct json_value *doc,
                                         bool *expected_serving)
{
    int64_t ord64 = json_get_int(json_get(doc, "stage_ordinal"));
    bool expected_rpc = false;
    *expected_serving = false;
    const char *expected_phase = boot_status_phase_for_stage(
        (int)ord64, &expected_rpc, expected_serving);
    const char *expected_stage = boot_stage_name((enum boot_stage)ord64);
    return strcmp(json_get_str(json_get(doc, "phase")), expected_phase) == 0 &&
        strcmp(json_get_str(json_get(doc, "stage")), expected_stage) == 0 &&
        json_get_bool(json_get(doc, "rpc_bound")) == expected_rpc &&
        json_get_bool(json_get(doc, "serving")) == *expected_serving;
}

static void boot_status_copy_required(const struct json_value *doc,
                                      struct boot_status_snapshot *out)
{
    (void)boot_status_copy(out->phase, sizeof(out->phase), json_get_str(json_get(doc, "phase")));
    (void)boot_status_copy(out->stage, sizeof(out->stage), json_get_str(json_get(doc, "stage")));
    out->stage_ordinal = (int32_t)json_get_int(json_get(doc, "stage_ordinal"));
    out->height = json_get_int(json_get(doc, "height"));
    out->rpc_bound = json_get_bool(json_get(doc, "rpc_bound"));
    out->serving = json_get_bool(json_get(doc, "serving"));
    out->started_unix = json_get_int(json_get(doc, "started_unix"));
    out->updated_unix = json_get_int(json_get(doc, "updated_unix"));
    out->elapsed_s = json_get_int(json_get(doc, "elapsed_s"));
}

static bool boot_status_progress_valid(
    const struct json_value *activity, const struct json_value *current,
    const struct json_value *target, size_t activity_cap, bool serving)
{
    return activity && activity->type == JSON_STR && current &&
        current->type == JSON_INT && target && target->type == JSON_INT &&
        json_get_str(activity)[0] &&
        strlen(json_get_str(activity)) < activity_cap &&
        json_get_int(current) >= 0 &&
        json_get_int(target) >= json_get_int(current) && !serving;
}

/* Optional progress fields: all three are present or none. */
static bool boot_status_read_progress(const struct json_value *doc,
                                      struct boot_status_snapshot *out,
                                      bool expected_serving)
{
    const struct json_value *activity = json_get(doc, "activity");
    const struct json_value *current = json_get(doc, "progress_current");
    const struct json_value *target = json_get(doc, "progress_target");
    if (!activity && !current && !target)
        return true;
    if (!boot_status_progress_valid(activity, current, target,
                                    sizeof(out->activity), expected_serving))
        return false;
    (void)boot_status_copy(out->activity, sizeof(out->activity), json_get_str(activity));
    out->progress_current = json_get_int(current);
    out->progress_target = json_get_int(target);
    return true;
}

/* Optional: absent on every boot that has not stopped on purpose. Read
 * through a NULL-guard because json_get_str of a missing key is not a
 * string and printing it would be the reader's own silent lie. */
static void boot_status_read_source(const struct json_value *doc,
                                    struct boot_status_snapshot *out)
{
    const struct json_value *source = json_get(doc, "source_id_sha256");
    if (source && source->type == JSON_STR &&
        boot_status_source_id_valid(json_get_str(source)))
        memcpy(out->source_id_sha256, json_get_str(source), sizeof(out->source_id_sha256));
}

static bool boot_status_read_blocker(const struct json_value *doc,
                                     struct boot_status_snapshot *out)
{
    const struct json_value *bv = json_get(doc, "blocker");
    const struct json_value *brv = json_get(doc, "blocker_reason");
    if ((bv || brv) &&
        (!bv || bv->type != JSON_STR || !brv || brv->type != JSON_STR ||
         !json_get_str(bv)[0] ||
         strlen(json_get_str(bv)) >= sizeof(out->blocker) ||
         strlen(json_get_str(brv)) >= sizeof(out->blocker_reason)))
        return false;
    (void)boot_status_copy(out->blocker, sizeof(out->blocker), bv ? json_get_str(bv) : "");
    (void)boot_status_copy(out->blocker_reason, sizeof(out->blocker_reason), brv ? json_get_str(brv) : "");
    return true;
}

/* Optional per-stage timing array, present only once this boot recorded a
 * transition. Fail-closed like every other optional field: each entry is an
 * object of exactly stage+ms with the stage inside the enum and a
 * non-negative ms; entries strictly increase (the stage machine never moves
 * backward); and the last entry must be the stage the beacon itself names —
 * an array that ends anywhere else is a fabricated or stale history. */
static bool boot_status_stage_entry_valid(const struct json_value *entry,
                                          int64_t prev_stage,
                                          struct boot_status_stage_ms *dst)
{
    if (!entry || entry->type != JSON_OBJ || entry->num_children != 2)
        return false;
    const struct json_value *sv = json_get(entry, "stage");
    const struct json_value *mv = json_get(entry, "ms");
    if (!sv || sv->type != JSON_INT || !mv || mv->type != JSON_INT)
        return false;
    int64_t stage = json_get_int(sv);
    int64_t ms = json_get_int(mv);
    if (stage < 0 || stage >= BOOT_STAGE__MAX || ms < 0 || stage <= prev_stage)
        return false;
    dst->stage = (int32_t)stage;
    dst->ms = ms;
    return true;
}

static bool boot_status_read_stages(const struct json_value *doc,
                                    struct boot_status_snapshot *out)
{
    const struct json_value *stages = json_get(doc, "stages");
    if (!stages)
        return true;
    if (stages->type != JSON_ARR || stages->num_children == 0 ||
        stages->num_children > ZCL_BOOT_STATUS_STAGES_MAX)
        return false;
    int64_t prev_stage = -1;
    for (size_t i = 0; i < stages->num_children; i++) {
        if (!boot_status_stage_entry_valid(json_at(stages, i), prev_stage,
                                           &out->stages[i]))
            return false;
        prev_stage = out->stages[i].stage;
    }
    out->stages_len = (int32_t)stages->num_children;
    return out->stages[out->stages_len - 1].stage == out->stage_ordinal;
}

static bool boot_status_decode(struct json_value *doc,
                                 struct boot_status_snapshot *out,
                                 char *err, size_t errlen)
{
    if (!boot_status_fields_typed(doc)) {
        boot_status_set_err(
            err, errlen,
            "boot_status.json schema or required field type is invalid");
        return false;
    }
    if (!boot_status_numbers_valid(doc)) {
        boot_status_set_err(err, errlen,
                            "boot_status.json numeric invariant is invalid");
        return false;
    }
    bool expected_serving = false;
    if (!boot_status_state_consistent(doc, &expected_serving)) {
        boot_status_set_err(
            err, errlen, "boot_status.json stage/phase state is contradictory");
        return false;
    }
    boot_status_copy_required(doc, out);
    boot_status_read_source(doc, out);
    if (!boot_status_read_progress(doc, out, expected_serving)) {
        boot_status_set_err(err, errlen,
                            "boot_status.json progress fields are invalid");
        return false;
    }
    if (!boot_status_read_blocker(doc, out)) {
        boot_status_set_err(err, errlen,
                            "boot_status.json blocker fields are invalid");
        return false;
    }
    if (!boot_status_read_stages(doc, out)) {
        boot_status_set_err(err, errlen,
                            "boot_status.json stage timings are invalid");
        return false;
    }
    return true;
}

bool boot_status_read(const char *datadir, struct boot_status_snapshot *out,
                      char *err, size_t errlen)
{
    if (err && errlen)
        err[0] = '\0';
    if (!out)
        LOG_FAIL("boot_status", "read: out required; supply an output snapshot");
    if (!datadir || !datadir[0])
        LOG_FAIL("boot_status", "read: datadir required; supply a nonempty datadir");
    memset(out, 0, sizeof(*out));
    out->stage_ordinal = -1;
    out->height = -1;
    out->progress_current = -1;
    out->progress_target = -1;
    char raw[4096];
    int64_t r = boot_status_read_raw(datadir, raw, err, errlen);
    if (r < 0) return false;
    struct json_value doc;
    if (!json_read(&doc, raw, (size_t)r) || doc.type != JSON_OBJ) {
        json_free(&doc);
        boot_status_set_err(err, errlen,
                            "boot_status.json is not a JSON object");
        return false;
    }
    bool ok = boot_status_decode(&doc, out, err, errlen);
    json_free(&doc);
    return ok;
}
