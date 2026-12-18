/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 *
 * Asset vault health cases for the storage_housekeeping group, included after
 * that file's own asset-vault helpers (SHK_CHECK, asset_vault_exec,
 * asset_vault_write_file). Each case works on an isolated vault under a
 * stand-in HOME, so the audit sees a host-GC-protected vault exactly as a
 * real node would. ops.storage.assets.health is driven through the real
 * command registry; receipts no honest peer could write (a drifted root, a
 * stale timestamp) are placed on disk by hand.
 *
 * Every predicate is its own small function so a case reads as a list of
 * named checks and no function nears the tree's complexity cap.
 */

#ifndef ZCL_TEST_ASSET_HEALTH_CASES_H
#define ZCL_TEST_ASSET_HEALTH_CASES_H

#include "test/fixture_environment.h"
#include "views/wallet_view_node_view.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdlib.h>

#define AVH_COLLECTION "snowplow-kit"
#define AVH_HEALTH "ops.storage.assets.health"
#define AVH_END ((const char *)0)

struct avh_fixture {
    char root[256]; /* the fixture directory, also the stand-in HOME */
    char vault[320];
    char src[320];
    char root_hex[65]; /* the ingested collection's merkle root */
};

static bool avh_text(const char *path, const char *text)
{
    return asset_vault_write_file(path, text, strlen(text));
}

/* Like SHK_CHECK, and on failure prints the audit's status and issue list so
 * the transcript names what the command actually answered. */
#define AVH_CHECK(name, expr, doc) do { \
    printf("storage_housekeeping: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { avh_show(doc); failures++; } \
} while (0)

/* ── audit predicates ─────────────────────────────────────────── */

static const struct json_value *avh_data(const struct json_value *doc)
{
    return json_get(doc, "data");
}

static const char *avh_status(const struct json_value *doc)
{
    return json_get_str(json_get(avh_data(doc), "status"));
}

static int avh_count(const struct json_value *doc, const char *key)
{
    return (int)json_get_int(json_get(avh_data(doc), key));
}

/* Prints what the audit answered; AVH_CHECK calls it on a failure. */
static void avh_show(const struct json_value *doc)
{
    const struct json_value *issues;
    const char *status;
    issues = avh_data(doc) ? json_get(avh_data(doc), "issues") : NULL;
    status = avh_status(doc);
    printf("FAIL (ok=%d status=%s issues=%d critical=%d warning=%d error=%s) [",
           json_get_bool(json_get(doc, "ok")), status ? status : "",
           (int)json_size(issues), avh_count(doc, "critical_count"),
           avh_count(doc, "warning_count"),
           json_get_str(json_get(json_get(doc, "error"), "message")));
    for (size_t i = 0; i < json_size(issues); i++) {
        const struct json_value *row = json_at(issues, i);
        printf("%s%s:%s", i ? "; " : "",
               json_get_str(json_get(row, "code")),
               json_get_str(json_get(row, "message")));
    }
    printf("]\n");
}

/* The command answered `want` as its overall status. */
static bool avh_ran_status(bool ran, const struct json_value *doc,
                           const char *want)
{
    const char *status = avh_status(doc);
    return ran && json_get_bool(json_get(doc, "ok")) && status &&
           strcmp(status, want) == 0;
}

/* Every named integer field of data equals the int that follows it; the
 * pair list ends with AVH_END. */
static bool avh_counts_are(const struct json_value *doc, ...)
{
    va_list ap;
    const char *key;
    bool ok = true;
    va_start(ap, doc);
    while (ok && (key = va_arg(ap, const char *)) != NULL) {
        int want = va_arg(ap, int);
        ok = avh_count(doc, key) == want;
    }
    va_end(ap);
    return ok;
}

static const struct json_value *avh_issue(const struct json_value *doc,
                                          const char *code)
{
    const struct json_value *issues = json_get(avh_data(doc), "issues");
    for (size_t i = 0; i < json_size(issues); i++) {
        const struct json_value *row = json_at(issues, i);
        const char *found = json_get_str(json_get(row, "code"));
        if (found && strcmp(found, code) == 0)
            return row;
    }
    return NULL;
}

static const char *avh_issue_text(const struct json_value *doc,
                                  const char *code, const char *field)
{
    const struct json_value *row = avh_issue(doc, code);
    return row ? json_get_str(json_get(row, field)) : "";
}

/* True when `text` occurs in the string field `key` of `obj`. */
static bool avh_text_has(const struct json_value *obj, const char *key,
                         const char *text)
{
    return strstr(json_get_str(json_get(obj, key)), text) != NULL;
}

/* The issue is present and, for each non-NULL expectation, carries that
 * severity, names that collection and mentions that text in its message. */
static bool avh_issue_is(const struct json_value *doc, const char *code,
                         const char *severity, const char *collection,
                         const char *mentioned)
{
    const struct json_value *row = avh_issue(doc, code);
    bool ok = row != NULL;
    if (severity)
        ok = ok && strcmp(avh_issue_text(doc, code, "severity"), severity) == 0;
    if (collection)
        ok = ok && strcmp(avh_issue_text(doc, code, "collection"), collection) == 0;
    if (mentioned)
        ok = ok && avh_text_has(row, "message", mentioned);
    return ok;
}

/* An issue that is present, names this collection and mentions `first` in
 * its message and `second` in its remedy. */
static bool avh_issue_details(const struct json_value *doc, const char *code,
                              const char *first, const char *second)
{
    return avh_issue_is(doc, code, NULL, AVH_COLLECTION, first) &&
           avh_text_has(avh_issue(doc, code), "remedy", second);
}

/* No issue with this code is listed. */
static bool avh_no_issue(const struct json_value *doc, const char *code)
{
    return avh_issue(doc, code) == NULL;
}

/* _health.ok is `want` and its reason is non-empty and mentions `needle`. */
static bool avh_health_is(const struct json_value *doc, bool want,
                          const char *needle)
{
    const struct json_value *health = json_get(avh_data(doc), "_health");
    const char *reason = health ? json_get_str(json_get(health, "reason")) : "";
    return health && json_get_bool(json_get(health, "ok")) == want &&
           reason[0] && strstr(reason, needle);
}

/* The reply names its schema, the audited vault and host-GC protection. */
static bool avh_identity(const struct json_value *doc, const char *vault)
{
    const struct json_value *data = avh_data(doc);
    return strcmp(json_get_str(json_get(data, "schema")),
                  "z23.asset_vault.health.v1") == 0 &&
           json_get_bool(json_get(data, "protected_by_host_gc")) &&
           strcmp(json_get_str(json_get(data, "vault")), vault) == 0;
}

static int64_t avh_bytes(const struct json_value *doc, const char *key)
{
    return json_get_int(json_get(avh_data(doc), key));
}

static bool avh_disk_measured(const struct json_value *doc)
{
    return avh_bytes(doc, "disk_free_bytes") > 0 &&
           avh_bytes(doc, "updated_at") > 0;
}

static bool avh_telemetry_null(const struct json_value *doc)
{
    return json_is_null(json_get(avh_data(doc), "telemetry"));
}

/* telemetry is an object with this schema whose field `key` equals `value`. */
static bool avh_telemetry_int(const struct json_value *doc, const char *key,
                              int value)
{
    const struct json_value *telemetry = json_get(avh_data(doc), "telemetry");
    return telemetry && telemetry->type == JSON_OBJ &&
           strcmp(json_get_str(json_get(telemetry, "schema")),
                  "z23.asset_vault.telemetry.v1") == 0 &&
           (int)json_get_int(json_get(telemetry, key)) == value;
}

/* The command refused its input and the error message names `needle`. */
static bool avh_refused(const struct json_value *doc, const char *needle)
{
    const struct json_value *error = json_get(doc, "error");
    return !json_get_bool(json_get(doc, "ok")) &&
           avh_text_has(error, "message", needle);
}

/* ── fixture helpers ──────────────────────────────────────────── */

/* A source tree with one duplicated blob, ingested as AVH_COLLECTION. The
 * model bytes hold NULs, so their length is passed explicitly. */
static bool avh_fixture_build(struct avh_fixture *fx)
{
    char path[512];
    test_make_tmpdir(fx->root, sizeof(fx->root), "storage_housekeeping",
                     "asset_health");
    snprintf(fx->vault, sizeof(fx->vault), "%s/.z23/assets", fx->root);
    snprintf(fx->src, sizeof(fx->src), "%s/src", fx->root);
    snprintf(path, sizeof(path), "%s/models", fx->src);
    bool ok = platform_directory_create(fx->src, 0700) == 0 &&
              platform_directory_create(path, 0700) == 0;
    snprintf(path, sizeof(path), "%s/models/truck.glb", fx->src);
    ok = ok && asset_vault_write_file(path, "glTF\x02\x00\x00\x00SNOWPLOW", 16);
    snprintf(path, sizeof(path), "%s/models/truck copy.glb", fx->src);
    ok = ok && asset_vault_write_file(path, "glTF\x02\x00\x00\x00SNOWPLOW", 16);
    snprintf(path, sizeof(path), "%s/readme.txt", fx->src);
    return ok && avh_text(path, "z23-assets-v1\n");
}

/* Runs one asset-vault leaf over the fixture vault. `extra` (may be NULL) is
 * an object whose keys join the input; `doc` receives the wire document. */
static bool avh_exec(const struct avh_fixture *fx, const char *cmd,
                      const struct json_value *extra, struct json_value *doc)
{
    struct json_value in;
    bool ok;
    json_init(&in);
    json_set_object(&in);
    ok = json_push_kv_str(&in, "vault", fx->vault);
    for (size_t i = 0; ok && extra && i < extra->num_children; i++)
        ok = json_push_kv(&in, extra->keys[i], &extra->children[i]);
    ok = ok && asset_vault_exec(cmd, &in, doc);
    json_free(&in);
    return ok;
}

static void avh_int(struct json_value *obj, const char *key, int64_t value)
{
    (void)json_push_kv_int(obj, key, value);
}

/* The smallest disk floors, so a healthy case never depends on how much
 * space the host happens to have. */
static void avh_small_disk_floors(struct json_value *obj)
{
    avh_int(obj, "disk_warn_gib", 1);
    avh_int(obj, "disk_crit_gib", 1);
}

/* The audit over the fixture vault; `extra` (may be NULL) joins the input. */
static bool avh_health(const struct avh_fixture *fx,
                       const struct json_value *extra, struct json_value *doc)
{
    return avh_exec(fx, AVH_HEALTH, extra, doc);
}

static bool avh_record_peer(const struct avh_fixture *fx, const char *peer)
{
    struct json_value in, doc;
    bool ok;
    json_init(&in);
    json_set_object(&in);
    json_init(&doc);
    (void)json_push_kv_str(&in, "peer", peer);
    (void)json_push_kv_str(&in, "host", "node.example");
    ok = avh_exec(fx, "ops.storage.assets.record-peer", &in, &doc) &&
         json_get_bool(json_get(&doc, "ok"));
    json_free(&in);
    json_free(&doc);
    return ok;
}

/* Ingests the fixture source and learns the collection's merkle root from
 * ops.storage.assets.status. */
static bool avh_ingest(struct avh_fixture *fx)
{
    struct json_value in, doc;
    const struct json_value *cols;
    const char *root;
    bool ok;
    json_init(&in);
    json_set_object(&in);
    (void)json_push_kv_str(&in, "collection", AVH_COLLECTION);
    (void)json_push_kv_str(&in, "source", fx->src);
    json_init(&doc);
    ok = avh_exec(fx, "ops.storage.assets.ingest", &in, &doc) &&
         json_get_bool(json_get(&doc, "ok"));
    json_free(&in);
    json_free(&doc);

    json_init(&doc);
    ok = ok && avh_exec(fx, "ops.storage.assets.status", NULL, &doc);
    cols = json_get(avh_data(&doc), "collections");
    root = cols && json_size(cols) == 1
               ? json_get_str(json_get(json_at(cols, 0), "merkle_root"))
               : NULL;
    ok = ok && root && strlen(root) == 64;
    if (ok)
        memcpy(fx->root_hex, root, sizeof(fx->root_hex));
    json_free(&doc);
    return ok;
}

/* A hand-placed receipt: what a peer's record-peer would have written, with
 * the root and timestamp this test needs rather than the honest ones. */
static bool avh_place_peer(const struct avh_fixture *fx, const char *peer,
                           const char *root, int64_t updated_at)
{
    char path[512], text[1024];
    snprintf(path, sizeof(path), "%s/peers/%s.json", fx->vault, peer);
    snprintf(text, sizeof(text),
             "{\"schema\":\"z23.asset_vault.peer.v1\",\"peer\":\"%s\","
             "\"host\":\"%s.example\",\"updated_at\":%" PRId64
             ",\"collections\":[{\"collection\":\"" AVH_COLLECTION
             "\",\"merkle_root\":\"%s\",\"file_count\":3,"
             "\"total_bytes\":46}]}",
             peer, peer, updated_at, root);
    return avh_text(path, text);
}

/* The local root with another last hex digit: a drifted copy. */
static void avh_drifted_root(const struct avh_fixture *fx, char out[65])
{
    memcpy(out, fx->root_hex, 65);
    out[63] = out[63] == '0' ? '1' : '0';
}

static int64_t avh_now(void)
{
    return platform_time_wall_unix();
}

/* `body` completes a z23.asset_vault.telemetry.v1 document: zero or more
 * comma-prefixed members. */
static bool avh_place_telemetry(const struct avh_fixture *fx,
                                const char *body)
{
    char path[512], text[2048];
    snprintf(path, sizeof(path), "%s/telemetry.json", fx->vault);
    snprintf(text, sizeof(text),
             "{\"schema\":\"z23.asset_vault.telemetry.v1\"%s}", body);
    return avh_text(path, text);
}

/* Any bytes at all as telemetry.json, valid or not. */
static bool avh_place_telemetry_raw(const struct avh_fixture *fx,
                                    const char *text)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/telemetry.json", fx->vault);
    return avh_text(path, text);
}

/* Back to "the swarm has not recorded anything yet". */
static bool avh_clear_telemetry(const struct avh_fixture *fx)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/telemetry.json", fx->vault);
    return remove(path) == 0 ||
           platform_file_shape_read(path) != PLATFORM_FILE_SHAPE_REGULAR;
}

/* Every case starts from an empty receipt directory. */
static bool avh_clear_peers(const struct avh_fixture *fx)
{
    struct platform_directory_list files = {0};
    char dir[512], path[512];
    bool ok;
    snprintf(dir, sizeof(dir), "%s/peers", fx->vault);
    ok = platform_directory_list_regular_sorted(dir, &files);
    for (size_t i = 0; ok && i < files.count; i++) {
        snprintf(path, sizeof(path), "%s/%s", dir, files.entries[i].name);
        ok = remove(path) == 0;
    }
    platform_directory_list_free(&files);
    return ok;
}

static const char avh_k_telemetry[] =
    ",\"served_chunks\":9,\"served_bytes\":4096,\"served_manifests\":3,"
    "\"serve_errors\":0,\"pulls_total\":4,\"pulls_failed\":1,"
    "\"fetched_blobs\":2,\"fetched_bytes\":8192,\"dedup_skipped_blobs\":5,"
    "\"failovers\":0,\"corrupt_rejections\":2,\"last_pull_mbps_x100\":1250,"
    "\"last_pull_p95_chunk_ms\":41,\"last_pull_at\":1700000000,"
    "\"last_serve_at\":1700000001";

/* An input object carrying the small disk floors, ready for more keys. */
static void avh_plain_input(struct json_value *in)
{
    json_init(in);
    json_set_object(in);
}

static void avh_floors_input(struct json_value *in)
{
    json_init(in);
    json_set_object(in);
    avh_small_disk_floors(in);
}

/* ══ 1. a protected vault with two fresh holders ════════════════ */

static int avh_case_healthy(struct avh_fixture *fx)
{
    struct json_value in, doc;
    bool ran;
    int failures = 0;
    SHK_CHECK("health: peer-a records its receipt through record-peer",
              avh_record_peer(fx, "peer-a"));
    SHK_CHECK("health: peer-b records its receipt through record-peer",
              avh_record_peer(fx, "peer-b"));
    avh_floors_input(&in);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    json_free(&in);
    AVH_CHECK("health: a protected two-holder vault audits healthy",
              avh_ran_status(ran, &doc, "healthy"), &doc);
    AVH_CHECK("health: zero issues on the healthy vault",
              avh_counts_are(&doc, "issue_count", 0, "critical_count", 0,
                             "warning_count", 0, "issues_omitted", 0,
                             AVH_END),
              &doc);
    AVH_CHECK("health: the healthy audit lists no issue rows",
              json_size(json_get(avh_data(&doc), "issues")) == 0, &doc);
    AVH_CHECK("health: _health.ok is true with a reason",
              avh_health_is(&doc, true, ""), &doc);
    AVH_CHECK("health: schema, vault and host-GC protection are reported",
              avh_identity(&doc, fx->vault), &doc);
    AVH_CHECK("health: collections, blobs and peers are counted",
              avh_counts_are(&doc, "collection_count", 1, "unique_blobs", 2,
                             "dedup_blob_bytes", 30, "peer_count", 2,
                             "under_replicated_count", 0, "min_replicas", 2,
                             AVH_END),
              &doc);
    AVH_CHECK("health: the thresholds in force are echoed back",
              avh_counts_are(&doc, "stale_hours", 24, "disk_warn_gib", 1,
                             "disk_crit_gib", 1, AVH_END),
              &doc);
    AVH_CHECK("health: telemetry is null until the swarm records one",
              avh_telemetry_null(&doc), &doc);
    AVH_CHECK("health: disk headroom is measured on the vault volume",
              avh_disk_measured(&doc), &doc);
    json_free(&doc);
    return failures;
}

/* ══ 2. one copy is a critical single-copy risk ═════════════════ */

/* min_replicas=1 accepts one copy; out-of-range thresholds are refused
 * before the audit runs, each refusal naming its key. */
static int avh_case_thresholds(struct avh_fixture *fx)
{
    struct json_value in, doc;
    bool ran;
    int failures = 0;
    avh_floors_input(&in);
    avh_int(&in, "min_replicas", 1);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    AVH_CHECK("health: min_replicas=1 accepts a single copy",
              avh_ran_status(ran, &doc, "healthy") &&
              avh_counts_are(&doc, "issue_count", 0, AVH_END),
              &doc);
    json_free(&in);
    json_free(&doc);

    avh_floors_input(&in);
    avh_int(&in, "min_replicas", 33);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    AVH_CHECK("health: min_replicas over 32 is refused naming the key",
              ran && avh_refused(&doc, "min_replicas"), &doc);
    json_free(&in);
    json_free(&doc);
    avh_floors_input(&in);
    avh_int(&in, "stale_hours", 0);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    AVH_CHECK("health: stale_hours under 1 is refused",
              ran && avh_refused(&doc, ""), &doc);
    json_free(&in);
    json_free(&doc);
    avh_floors_input(&in);
    avh_int(&in, "disk_warn_gib", 100001);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    AVH_CHECK("health: disk_warn_gib over 100000 is refused",
              ran && avh_refused(&doc, ""), &doc);
    json_free(&in);
    json_free(&doc);
    return failures;
}

static int avh_case_single_copy(struct avh_fixture *fx)
{
    struct json_value in, doc;
    bool ran;
    int failures = 0;
    SHK_CHECK("single-copy: fixture clears the holders", avh_clear_peers(fx));
    avh_floors_input(&in);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    json_free(&in);
    AVH_CHECK("health: a single-copy vault is critical",
              avh_ran_status(ran, &doc, "critical"), &doc);
    AVH_CHECK("health: ASSET_SINGLE_COPY_RISK names the collection",
              avh_issue_is(&doc, "ASSET_SINGLE_COPY_RISK", "critical",
                           AVH_COLLECTION, "1 verified copy"),
              &doc);
    AVH_CHECK("health: the single-copy issue names its floor and a remedy",
              avh_issue_details(&doc, "ASSET_SINGLE_COPY_RISK",
                                "min_replicas 2", "record-peer"),
              &doc);
    AVH_CHECK("health: the single-copy audit counts exactly one issue",
              avh_counts_are(&doc, "issue_count", 1, "critical_count", 1,
                             "warning_count", 0, "under_replicated_count", 1,
                             AVH_END),
              &doc);
    AVH_CHECK("health: _health.ok is false with the tally as its reason",
              avh_health_is(&doc, false, "1 critical, 0 warning"), &doc);
    json_free(&doc);
    return failures + avh_case_thresholds(fx);
}

/* ══ 3. a peer holding another root is drift ════════════════════ */

static bool avh_place_drift(const struct avh_fixture *fx, char drifted[65])
{
    avh_drifted_root(fx, drifted);
    return avh_clear_peers(fx) &&
           avh_place_peer(fx, "peer-b", drifted, avh_now()) &&
           avh_place_peer(fx, "peer-a", fx->root_hex, avh_now());
}

/* The two roots differ only in their last hex digit, so the issue has to
 * quote both in full for an operator to tell them apart. */
static bool avh_drift_message(const struct json_value *doc,
                              const char *drifted, const char *local)
{
    const struct json_value *row = avh_issue(doc, "ASSET_PEER_ROOT_DRIFT");
    return avh_issue_is(doc, "ASSET_PEER_ROOT_DRIFT", "critical",
                        AVH_COLLECTION, "peer-b") &&
           avh_text_has(row, "message", drifted) &&
           avh_text_has(row, "message", local);
}

static bool avh_one_copy_left(const struct json_value *doc)
{
    return avh_counts_are(doc, "under_replicated_count", 1,
                          "critical_count", 2, "warning_count", 0, AVH_END) &&
           avh_no_issue(doc, "ASSET_PEER_STALE") &&
           avh_issue_is(doc, "ASSET_SINGLE_COPY_RISK", "critical", NULL, NULL);
}

static int avh_case_drift(struct avh_fixture *fx)
{
    struct json_value in, doc;
    char drifted[65];
    bool ran;
    int failures = 0;
    SHK_CHECK("health: fixture places a drifted peer-b receipt",
              avh_place_drift(fx, drifted));
    avh_floors_input(&in);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    json_free(&in);
    AVH_CHECK("health: a drifted peer makes the vault critical",
              avh_ran_status(ran, &doc, "critical"), &doc);
    AVH_CHECK("health: ASSET_PEER_ROOT_DRIFT is critical and names both roots",
              avh_drift_message(&doc, drifted, fx->root_hex), &doc);
    AVH_CHECK("health: only the honest peer still counts as a copy",
              avh_one_copy_left(&doc), &doc);
    json_free(&doc);
    return failures;
}

/* ══ 4. a receipt older than stale_hours is a warning ═══════════ */

static bool avh_place_stale_peer(const struct avh_fixture *fx,
                                 int64_t updated_at)
{
    return avh_clear_peers(fx) &&
           avh_place_peer(fx, "peer-a", fx->root_hex, avh_now()) &&
           avh_place_peer(fx, "peer-old", fx->root_hex, updated_at);
}

/* The stale warning is a warning that names `peer` and no other. */
static bool avh_stale_warning_names(const struct json_value *doc,
                                    const char *peer, const char *other)
{
    const struct json_value *row = avh_issue(doc, "ASSET_PEER_STALE");
    return avh_issue_is(doc, "ASSET_PEER_STALE", "warning", NULL, peer) &&
           !avh_text_has(row, "message", other);
}

/* stale_hours=72 accepts the 48h-old receipt; a receipt with no timestamp
 * is stale whatever the threshold. */
static int avh_case_stale_bounds(struct avh_fixture *fx)
{
    struct json_value in, doc;
    bool ran;
    int failures = 0;
    avh_floors_input(&in);
    avh_int(&in, "stale_hours", 72);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    AVH_CHECK("stale: stale_hours=72 accepts a 48h-old receipt",
              avh_ran_status(ran, &doc, "healthy") &&
              avh_no_issue(&doc, "ASSET_PEER_STALE"),
              &doc);
    json_free(&in);
    json_free(&doc);
    SHK_CHECK("stale: fixture replaces the old receipt with an undated one",
              avh_place_peer(fx, "peer-old", fx->root_hex, 0));
    avh_floors_input(&in);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    AVH_CHECK("stale: an undated receipt is stale by itself",
              ran && avh_issue_is(&doc, "ASSET_PEER_STALE", "warning", NULL,
                                  "no timestamp"),
              &doc);
    json_free(&in);
    json_free(&doc);
    return failures;
}

static int avh_case_stale(struct avh_fixture *fx)
{
    struct json_value in, doc;
    int64_t two_days_ago = avh_now() - 48 * 3600;
    bool ran;
    int failures = 0;
    SHK_CHECK("stale: fixture places one fresh and one 48h-old receipt",
              avh_place_stale_peer(fx, two_days_ago));
    avh_floors_input(&in);
    avh_int(&in, "stale_hours", 24);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    json_free(&in);
    AVH_CHECK("stale: a 48h-old receipt degrades the vault",
              avh_ran_status(ran, &doc, "degraded"), &doc);
    AVH_CHECK("stale: ASSET_PEER_STALE is a warning naming the old peer",
              avh_stale_warning_names(&doc, "peer-old", "peer-a"), &doc);
    AVH_CHECK("stale: the old receipt still counts as a copy",
              avh_counts_are(&doc, "under_replicated_count", 0,
                             "critical_count", 0, "warning_count", 1,
                             "stale_hours", 24, AVH_END) &&
              avh_no_issue(&doc, "ASSET_SINGLE_COPY_RISK"),
              &doc);
    json_free(&doc);
    return failures + avh_case_stale_bounds(fx);
}

/* ══ 5. disk floors ═════════════════════════════════════════════ */

/* Floors no volume can satisfy, so the verdict never depends on how much
 * space the host has: 100000 GiB for a warning, or for a critical. */
static int avh_case_disk(struct avh_fixture *fx)
{
    struct json_value in, doc;
    bool ran;
    int failures = 0;
    SHK_CHECK("disk: fixture clears telemetry and places two fresh receipts",
              avh_clear_telemetry(fx) && avh_clear_peers(fx) &&
              avh_place_peer(fx, "peer-a", fx->root_hex, avh_now()) &&
              avh_place_peer(fx, "peer-b", fx->root_hex, avh_now()));
    avh_plain_input(&in);
    avh_int(&in, "disk_warn_gib", 100000);
    avh_int(&in, "disk_crit_gib", 100000);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    AVH_CHECK("disk: free space under the critical floor is critical",
              avh_ran_status(ran, &doc, "critical") &&
              avh_issue_is(&doc, "ASSET_DISK_CRITICAL", "critical", NULL, NULL),
              &doc);
    AVH_CHECK("disk: the critical floor raises one issue and no low warning",
              avh_counts_are(&doc, "critical_count", 1, "warning_count", 0,
                             AVH_END) &&
              avh_no_issue(&doc, "ASSET_DISK_LOW"),
              &doc);
    json_free(&in);
    json_free(&doc);

    avh_plain_input(&in);
    avh_int(&in, "disk_warn_gib", 100000);
    avh_int(&in, "disk_crit_gib", 1);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    AVH_CHECK("disk: free space under the warning floor only degrades",
              avh_ran_status(ran, &doc, "degraded") &&
              avh_issue_is(&doc, "ASSET_DISK_LOW", "warning", NULL, NULL),
              &doc);
    AVH_CHECK("disk: the low warning is the only issue",
              avh_counts_are(&doc, "critical_count", 0, "warning_count", 1,
                             AVH_END),
              &doc);
    json_free(&in);
    json_free(&doc);
    return failures;
}

/* ══ 6. the swarm's own counters surface as warnings ════════════ */

static int avh_case_telemetry(struct avh_fixture *fx)
{
    struct json_value in, doc;
    bool ran;
    int failures = 0;
    SHK_CHECK("telemetry: fixture records corrupt rejections and a failed pull",
              avh_clear_peers(fx) &&
              avh_place_peer(fx, "peer-a", fx->root_hex, avh_now()) &&
              avh_place_peer(fx, "peer-b", fx->root_hex, avh_now()) &&
              avh_place_telemetry(fx, avh_k_telemetry));
    avh_floors_input(&in);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    json_free(&in);
    AVH_CHECK("telemetry: swarm counters degrade an otherwise healthy vault",
              avh_ran_status(ran, &doc, "degraded"), &doc);
    AVH_CHECK("telemetry: corrupt peers and failed pulls are warnings",
              avh_issue_is(&doc, "ASSET_SWARM_CORRUPT_PEER", "warning", NULL,
                           NULL) &&
              avh_issue_is(&doc, "ASSET_SWARM_PULL_FAILURES", "warning", NULL,
                           NULL),
              &doc);
    AVH_CHECK("telemetry: nothing else is raised",
              avh_counts_are(&doc, "critical_count", 0, "warning_count", 2,
                             AVH_END) &&
              avh_no_issue(&doc, "ASSET_SWARM_SERVE_ERRORS"),
              &doc);
    AVH_CHECK("telemetry: corrupt_rejections and pulls_failed are projected",
              avh_telemetry_int(&doc, "corrupt_rejections", 2) &&
              avh_telemetry_int(&doc, "pulls_failed", 1),
              &doc);
    AVH_CHECK("telemetry: pulls_total and throughput are projected",
              avh_telemetry_int(&doc, "pulls_total", 4) &&
              avh_telemetry_int(&doc, "last_pull_mbps_x100", 1250),
              &doc);
    json_free(&doc);
    return failures;
}

/* An empty document is valid and reads as zeros; a foreign schema or a
 * negative counter leaves the audit blind and says so instead. */
static int avh_case_telemetry_bad(struct avh_fixture *fx)
{
    struct json_value in, doc;
    bool ran;
    int failures = 0;
    SHK_CHECK("telemetry: fixture records an empty but valid document",
              avh_place_telemetry(fx, ""));
    avh_floors_input(&in);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    AVH_CHECK("telemetry: an empty document reads as recorded zeros",
              avh_ran_status(ran, &doc, "healthy") &&
              avh_telemetry_int(&doc, "pulls_failed", 0),
              &doc);
    json_free(&doc);
    SHK_CHECK("telemetry: fixture rewrites the file under another schema",
              avh_place_telemetry_raw(
                  fx, "{\"schema\":\"z23.asset_vault.telemetry.v0\","
                      "\"serve_errors\":7}"));
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    AVH_CHECK("telemetry: an unreadable file is reported, not read as zeros",
              avh_ran_status(ran, &doc, "degraded") &&
              avh_issue_is(&doc, "ASSET_TELEMETRY_UNREADABLE", "warning", NULL,
                           NULL),
              &doc);
    AVH_CHECK("telemetry: the unreadable file leaves telemetry null and raises no swarm issue",
              avh_telemetry_null(&doc) &&
              avh_no_issue(&doc, "ASSET_SWARM_SERVE_ERRORS"),
              &doc);
    json_free(&doc);
    SHK_CHECK("telemetry: fixture records a negative counter",
              avh_place_telemetry_raw(
                  fx, "{\"schema\":\"z23.asset_vault.telemetry.v1\","
                      "\"serve_errors\":-1}"));
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    AVH_CHECK("telemetry: a malformed counter makes the document unreadable",
              ran && avh_issue_is(&doc, "ASSET_TELEMETRY_UNREADABLE", "warning",
                                  NULL, NULL) &&
              avh_telemetry_null(&doc),
              &doc);
    json_free(&in);
    json_free(&doc);
    return failures;
}

/* ══ 7. an issue flood is counted in full and capped in the listing ══ */

/* 60 ancient holders of the right root, plus 2 fresh drifted ones. */
static bool avh_place_flood(const struct avh_fixture *fx, char drifted[65])
{
    char peer[32];
    bool placed = avh_clear_peers(fx) && avh_clear_telemetry(fx);
    avh_drifted_root(fx, drifted);
    for (int i = 0; placed && i < 60; i++) {
        snprintf(peer, sizeof(peer), "flood-%02d", i);
        placed = avh_place_peer(fx, peer, fx->root_hex, 1);
    }
    return placed && avh_place_peer(fx, "drift-1", drifted, avh_now()) &&
           avh_place_peer(fx, "drift-2", drifted, avh_now());
}

/* 48 rows are listed: the 2 critical ones first, then stale warnings. */
static bool avh_listing_shape(const struct json_value *doc)
{
    const struct json_value *issues = json_get(avh_data(doc), "issues");
    bool shape = issues && json_size(issues) == 48;
    for (size_t i = 0; shape && i < json_size(issues); i++) {
        const struct json_value *row = json_at(issues, i);
        shape = strcmp(json_get_str(json_get(row, "severity")),
                       i < 2 ? "critical" : "warning") == 0 &&
               strcmp(json_get_str(json_get(row, "code")),
                      i < 2 ? "ASSET_PEER_ROOT_DRIFT" : "ASSET_PEER_STALE") == 0;
    }
    return shape;
}

static int avh_case_issue_cap(struct avh_fixture *fx)
{
    struct json_value in, doc;
    char drifted[65];
    bool ran;
    int failures = 0;
    SHK_CHECK("cap: fixture places 60 stale holders and 2 drifted ones",
              avh_place_flood(fx, drifted));
    avh_floors_input(&in);
    json_init(&doc);
    ran = avh_health(fx, &in, &doc);
    json_free(&in);
    AVH_CHECK("cap: every issue is counted, also past the listing cap",
              avh_ran_status(ran, &doc, "critical") &&
              avh_counts_are(&doc, "critical_count", 2, "warning_count", 60,
                             "issue_count", 62, "issues_omitted", 14,
                             AVH_END),
              &doc);
    AVH_CHECK("cap: the listing holds 48 rows, the 2 critical ones first",
              avh_listing_shape(&doc), &doc);
    json_free(&doc);
    SHK_CHECK("cap: fixture clears the holders", avh_clear_peers(fx));
    return failures;
}

/* ══ 8. integrity: missing, resized and rewritten ═══════════════ */

/* Path of the `index`-th stored blob (shard order, then name order). */
static bool avh_blob_path(const struct avh_fixture *fx, size_t index,
                          char *out, size_t cap)
{
    struct platform_directory_list shards = {0}, files = {0}, blobs = {0};
    char root[512], dir[512];
    size_t seen = 0;
    bool ok = snprintf(root, sizeof(root), "%s/blobs", fx->vault) > 0 &&
              platform_directory_list_children_sorted(root, &shards, &files);
    for (size_t i = 0; ok && !out[0] && i < shards.count; i++) {
        snprintf(dir, sizeof(dir), "%s/%s", root, shards.entries[i].name);
        ok = platform_directory_list_regular_sorted(dir, &blobs);
        for (size_t j = 0; ok && j < blobs.count; j++, seen++)
            if (seen == index)
                snprintf(out, cap, "%s/%s", dir, blobs.entries[j].name);
        platform_directory_list_free(&blobs);
    }
    platform_directory_list_free(&shards);
    platform_directory_list_free(&files);
    return ok && out[0];
}

static bool avh_locate_blobs(const struct avh_fixture *fx, char *blob0,
                             size_t cap0, char *blob1, size_t cap1)
{
    return avh_clear_peers(fx) && avh_clear_telemetry(fx) &&
           avh_blob_path(fx, 0, blob0, cap0) &&
           avh_blob_path(fx, 1, blob1, cap1);
}

static bool avh_tamper_manifest_root(const struct avh_fixture *fx)
{
    char path[512], text[4096], *p;
    FILE *f;
    size_t n;
    snprintf(path, sizeof(path), "%s/manifests/" AVH_COLLECTION ".json",
             fx->vault);
    f = fopen(path, "rb");
    if (!f)
        return false;
    n = fread(text, 1, sizeof(text) - 1, f);
    fclose(f);
    text[n] = '\0';
    p = strstr(text, "\"merkle_root\":\"");
    if (!p)
        return false;
    p += strlen("\"merkle_root\":\"");
    p[0] = p[0] == '0' ? '1' : '0';
    return avh_text(path, text);
}

/* After one stored blob is removed: its references are reported missing and
 * the local copy no longer counts as a verified one. */
static bool avh_judge_missing(const struct json_value *doc)
{
    return avh_issue_details(doc, "ASSET_BLOB_MISSING",
                             "absent from the blob store",
                             "Pull the collection") &&
           avh_issue_is(doc, "ASSET_SINGLE_COPY_RISK", "critical", NULL,
                        "0 verified copies") &&
           avh_counts_are(doc, "critical_count", 2, AVH_END);
}

/* After a second blob is resized: its size mismatch joins the first finding
 * while the manifest itself still commits to its file list. */
static bool avh_judge_corrupt(const struct json_value *doc)
{
    return avh_issue_details(doc, "ASSET_BLOB_CORRUPT", "differ in size",
                             "Pull the collection") &&
           avh_issue_is(doc, "ASSET_BLOB_MISSING", "critical", NULL, NULL) &&
           avh_no_issue(doc, "ASSET_ROOT_MISMATCH");
}

/* After the manifest root is rewritten: the manifest itself is the defect,
 * and the audit's own health flag turns false with the full tally. */
static bool avh_judge_root(const struct json_value *doc)
{
    return avh_issue_details(doc, "ASSET_ROOT_MISMATCH", "merkle root",
                             "Ingest the collection again") &&
           avh_health_is(doc, false, "4 critical, 0 warning");
}

/* One tamper step: apply it, re-audit, and hand the reply to `judge`. */
static int avh_tamper_step(const char *apply_label, const char *check_label,
                           bool tampered,
                           const struct avh_fixture *fx,
                           const struct json_value *in,
                           bool (*judge)(const struct json_value *))
{
    struct json_value doc;
    bool ran;
    int failures = 0;
    SHK_CHECK(apply_label, tampered);
    json_init(&doc);
    ran = avh_health(fx, in, &doc);
    AVH_CHECK(check_label, ran && judge(&doc), &doc);
    json_free(&doc);
    return failures;
}

static int avh_case_integrity(struct avh_fixture *fx)
{
    struct json_value in;
    char blob0[512] = "", blob1[512] = "";
    int failures = 0;
    SHK_CHECK("integrity: fixture clears receipts and telemetry and locates both blobs",
              avh_locate_blobs(fx, blob0, sizeof(blob0), blob1, sizeof(blob1)));
    avh_floors_input(&in);
    failures += avh_tamper_step("integrity: remove one stored blob",
                                "integrity: ASSET_BLOB_MISSING is critical for the collection",
                                remove(blob0) == 0, fx, &in, avh_judge_missing);
    failures += avh_tamper_step("integrity: truncate the other stored blob",
                                "integrity: ASSET_BLOB_CORRUPT joins the missing-blob issue",
                                avh_text(blob1, "x"), fx, &in, avh_judge_corrupt);
    failures += avh_tamper_step("integrity: rewrite the manifest's merkle_root",
                                "integrity: ASSET_ROOT_MISMATCH is critical for the collection",
                                avh_tamper_manifest_root(fx), fx, &in,
                                avh_judge_root);
    json_free(&in);
    return failures;
}

/* ══ 9. an absent vault is a critical finding, not a failed command ══ */

/* The same fixture under a vault path that was never created. */
static struct avh_fixture avh_absent_vault(const struct avh_fixture *fx)
{
    struct avh_fixture absent = *fx;
    snprintf(absent.vault, sizeof(absent.vault), "%s/no-such-vault", fx->root);
    return absent;
}

static int avh_case_missing_vault(const struct avh_fixture *fx)
{
    struct avh_fixture absent = avh_absent_vault(fx);
    struct json_value doc;
    bool ran;
    int failures = 0;
    json_init(&doc);
    ran = avh_health(&absent, NULL, &doc);
    AVH_CHECK("missing: an absent vault audits critical with VAULT_MISSING",
              avh_ran_status(ran, &doc, "critical") &&
              avh_issue_is(&doc, "VAULT_MISSING", "critical", NULL, NULL),
              &doc);
    AVH_CHECK("missing: nothing could be measured and the path is unprotected",
              avh_counts_are(&doc, "disk_free_bytes", -1, "collection_count", 0,
                             "peer_count", 0, "critical_count", 1,
                             "warning_count", 1, AVH_END) &&
              avh_telemetry_null(&doc),
              &doc);
    json_free(&doc);
    return failures;
}

/* ══ 10. the Command Center card ════════════════════════════════ */

#define AVH_CARD_CAP WV_ASSET_VAULT_CARD

/* True when `html` holds every needle that follows (the list ends with
 * AVH_END). */
static bool avh_card_has(const char *html, const char *needle, ...)
{
    va_list ap;
    bool ok = true;
    va_start(ap, needle);
    for (const char *s = needle; ok && s; s = va_arg(ap, const char *))
        ok = strstr(html, s) != NULL;
    va_end(ap);
    return ok;
}

static bool avh_card_lacks(const char *html, const char *needle)
{
    return strstr(html, needle) == NULL;
}

/* A healthy vault with two holders and a telemetry file. */
static void avh_card_sample(struct wallet_view_asset_vault_status *st)
{
    memset(st, 0, sizeof(*st));
    st->state = WV_ASSET_VAULT_HEALTHY;
    snprintf(st->vault, sizeof(st->vault), "$HOME/.z23/assets");
    st->protected_by_host_gc = 1;
    st->collection_count = 3;
    st->unique_blobs = 4096;
    st->dedup_blob_bytes = INT64_C(1572864);
    st->disk_free_bytes = 419 * INT64_C(1073741824);
    st->peer_count = 2;
    st->min_replicas = 2;
    st->has_telemetry = 1;
    st->served_bytes = 4096;
    st->served_chunks = 9;
    st->fetched_bytes = INT64_C(1572864);
    st->last_pull_mbps_x100 = 1250;
}

static bool avh_card_rendered(size_t len, const char *html)
{
    return len > 0 && len == strlen(html) && avh_card_lacks(html, "{{");
}

static bool avh_card_healthy_ok(size_t len, const char *html)
{
    return avh_card_rendered(len, html) &&
           avh_card_has(html, "P2P Asset Vault &amp; Swarm Health", ">Healthy<",
                        "#34d399", AVH_END);
}

static bool avh_card_replicas_ok(const char *html)
{
    return avh_card_has(html, "Fleet Replicas", "floor 2", "2 peer receipt(s)",
                        "0 under-replicated", "Protected by ops.host.gc",
                        AVH_END);
}

static bool avh_card_storage_ok(const char *html)
{
    return avh_card_has(html, "Collections", ">4096<", "1.5 MiB", "419.0 GiB",
                        "Disk Free", AVH_END);
}

static bool avh_card_swarm_ok(const char *html)
{
    return avh_card_has(html, "12.50 Mbps last pull", "served 4.0 KiB in 9 chunk(s)",
                        "fetched 1.5 MiB", "0 failover(s)", "No active health issues.",
                        AVH_END);
}

/* The badge for one state carries that state's label and colour. */
static bool avh_card_badge(const struct wallet_view_asset_vault_status *st,
                           enum wallet_view_asset_vault_state state,
                           const char *label, const char *color, char *html)
{
    struct wallet_view_asset_vault_status copy = *st;
    copy.state = state;
    return wv_render_asset_vault_section(html, AVH_CARD_CAP, &copy) > 0 &&
           avh_card_has(html, label, color, AVH_END);
}

static bool avh_card_escapes(const char *html)
{
    return avh_card_has(html, "ACTIVE HEALTH ISSUES",
                        "&lt;script&gt;alert(1)&lt;/script&gt;", "a&amp;b&quot;c",
                        "peer &lt;x&gt; said &quot;y&quot; &amp; &#39;z&#39;",
                        "pill-bad", "Showing 1 of 3", AVH_END) &&
           avh_card_lacks(html, "<script>") && avh_card_lacks(html, "<x>") &&
           avh_card_lacks(html, "a&b");
}

static bool avh_card_absent_ok(const char *html)
{
    return avh_card_has(html, "P2P Asset Vault &amp; Swarm Health",
                        ">Not Configured<", "#888",
                        "z23 ops storage assets ingest", AVH_END) &&
           avh_card_lacks(html, "Fleet Replicas");
}

static bool avh_card_null_ok(size_t len, const char *html)
{
    return len > 0 && avh_card_has(html, ">Not Configured<", AVH_END) &&
           avh_card_lacks(html, "No asset vault at");
}

static int avh_case_card_healthy(struct wallet_view_asset_vault_status *st,
                                 char *html)
{
    size_t len = wv_render_asset_vault_section(html, AVH_CARD_CAP, st);
    int failures = 0;
    SHK_CHECK("card: a healthy vault renders with its green badge",
              avh_card_healthy_ok(len, html));
    SHK_CHECK("card: replica metrics name the floor and the receipts",
              avh_card_replicas_ok(html));
    SHK_CHECK("card: storage metrics are human-sized",
              avh_card_storage_ok(html));
    SHK_CHECK("card: swarm throughput and byte totals are shown",
              avh_card_swarm_ok(html));
    return failures;
}

static int avh_case_card_badges(struct wallet_view_asset_vault_status *st,
                                char *html)
{
    int failures = 0;
    SHK_CHECK("card: a degraded vault renders the amber badge",
              avh_card_badge(st, WV_ASSET_VAULT_DEGRADED, ">Degraded<",
                             "#fbbf24", html));
    SHK_CHECK("card: a critical vault renders the red badge",
              avh_card_badge(st, WV_ASSET_VAULT_CRITICAL, ">Critical<",
                             "#f87171", html));
    return failures;
}

static int avh_case_card_escapes(struct wallet_view_asset_vault_status *st,
                                 char *html)
{
    struct wallet_view_asset_vault_issue *issue = &st->issues[0];
    size_t len;
    int failures = 0;
    /* Untrusted text in an issue row must never reach the page raw. */
    st->state = WV_ASSET_VAULT_CRITICAL;
    st->issue_count = 3;
    st->issues_listed = 1;
    snprintf(issue->severity, sizeof(issue->severity), "critical");
    snprintf(issue->code, sizeof(issue->code), "<script>alert(1)</script>");
    snprintf(issue->collection, sizeof(issue->collection), "a&b\"c");
    snprintf(issue->message, sizeof(issue->message),
             "peer <x> said \"y\" & 'z'");
    len = wv_render_asset_vault_section(html, AVH_CARD_CAP, st);
    SHK_CHECK("card: issue text is HTML-escaped",
              avh_card_rendered(len, html) && avh_card_escapes(html));
    return failures;
}

static int avh_case_card_absent(struct wallet_view_asset_vault_status *st,
                                char *html)
{
    size_t len;
    int failures = 0;
    st->state = WV_ASSET_VAULT_ABSENT;
    len = wv_render_asset_vault_section(html, AVH_CARD_CAP, st);
    SHK_CHECK("card: an absent vault renders Not Configured",
              avh_card_rendered(len, html) && avh_card_absent_ok(html));
    len = wv_render_asset_vault_section(html, AVH_CARD_CAP, NULL);
    SHK_CHECK("card: a NULL status renders Not Configured",
              avh_card_null_ok(len, html));
    return failures;
}

/* The exact capacity fits; one byte less refuses the whole card and never
 * writes past the buffer. */
static int avh_case_card_capacity(const struct wallet_view_asset_vault_status *st,
                                  const char *reference)
{
    struct { unsigned char before; char out[2048]; } tight;
    size_t need = strlen(reference);
    int failures = 0;
    memset(&tight, 0x5a, sizeof(tight));
    SHK_CHECK("card: exact capacity renders and keeps its guards",
              need < sizeof(tight.out) &&
              wv_render_asset_vault_section(tight.out, need + 1, st) == need &&
              tight.before == 0x5a &&
              (unsigned char)tight.out[need + 1] == 0x5a &&
              memcmp(tight.out, reference, need + 1) == 0);
    SHK_CHECK("card: one byte short returns 0 and empties the buffer",
              wv_render_asset_vault_section(tight.out, need, st) == 0 &&
              tight.out[0] == '\0');
    SHK_CHECK("card: a zero capacity returns 0",
              wv_render_asset_vault_section(NULL, 0, st) == 0);
    return failures;
}

static int avh_case_card(void)
{
    struct wallet_view_asset_vault_status st;
    char reference[AVH_CARD_CAP];
    size_t len;
    int failures = 0;
    avh_card_sample(&st);
    len = wv_render_asset_vault_section(reference, sizeof(reference), &st);
    SHK_CHECK("card: the sample status renders", avh_card_rendered(len, reference));
    if (len == 0)
        return failures + 1;
    failures += avh_case_card_healthy(&st, reference);
    failures += avh_case_card_badges(&st, reference);
    failures += avh_case_card_escapes(&st, reference);
    failures += avh_case_card_absent(&st, reference);
    (void)wv_render_asset_vault_section(reference, sizeof(reference), NULL);
    failures += avh_case_card_capacity(NULL, reference);
    return failures;
}

/* ══ entry point ════════════════════════════════════════════════ */

/* The vault cases under a stand-in HOME, then the pure card. */
static int shk_case_asset_health(void)
{
    struct avh_fixture fx;
    struct fixture_env home;
    int failures = 0;
    memset(&fx, 0, sizeof(fx));
    SHK_CHECK("set up asset health fixture", avh_fixture_build(&fx));
    if (fixture_env_save(&home, "HOME") &&
        platform_environment_set("HOME", fx.root, 1) == 0) {
        if (avh_ingest(&fx)) {
            failures += avh_case_healthy(&fx);
            failures += avh_case_single_copy(&fx);
            failures += avh_case_drift(&fx);
            failures += avh_case_stale(&fx);
            failures += avh_case_disk(&fx);
            failures += avh_case_telemetry(&fx);
            failures += avh_case_telemetry_bad(&fx);
            failures += avh_case_issue_cap(&fx);
            failures += avh_case_integrity(&fx);
            failures += avh_case_missing_vault(&fx);
        } else {
            SHK_CHECK("asset health: ingest the fixture collection", false);
            failures++;
        }
        SHK_CHECK("asset health: stand-in HOME restored",
                  fixture_env_restore(&home));
    } else {
        SHK_CHECK("asset health: stand-in HOME installed", false);
        failures++;
    }
    failures += avh_case_card();
    SHK_CHECK("remove asset health fixture", test_rm_rf_recursive(fx.root) == 0);
    return failures;
}

#endif /* ZCL_TEST_ASSET_HEALTH_CASES_H */
