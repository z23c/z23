/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: ops.storage.assets.health, the read-only structured audit of the
 *          asset vault: vault and host-GC protection, disk headroom, local
 *          manifest and blob integrity, fleet redundancy, peer root drift and
 *          staleness, and the live swarm telemetry counters. A READ leaf: the
 *          audit reports what it finds and repairs nothing. With
 *          probe_peers=true it also sends one bounded Z23A ping to every peer
 *          receipt that names an endpoint, so an unreachable or slow holder
 *          shows up as an issue next to the receipts it was read from.
 */

#include "command/ops_storage_assets_priv.h"
#include "command/ops_storage_assets_swarm.h"

#include "base/format_attribute.h"
#include "platform/directory_compat.h"
#include "platform/disk_space.h"
#include "platform/file_metadata.h"
#include "platform/time_compat.h"
#include "util/path_util.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

enum {
    AVH_REPLICAS_MIN = 1,
    AVH_REPLICAS_MAX = 32,
    AVH_REPLICAS_DEFAULT = 2,
    AVH_STALE_HOURS_MIN = 1,
    AVH_STALE_HOURS_MAX = 8760,
    AVH_STALE_HOURS_DEFAULT = 24,
    AVH_DISK_GIB_MIN = 1,
    AVH_DISK_GIB_MAX = 100000,
    AVH_DISK_WARN_GIB_DEFAULT = 20,
    AVH_DISK_CRIT_GIB_DEFAULT = 5,
    AVH_LATENCY_WARN_MS = 500,
    AVH_REACHABLE_FLOOR = 2,
    AVH_ISSUE_CAP = 48,
    /* Wide enough for a drift message quoting two 64-hex roots and a peer
     * name without truncation. */
    AVH_MESSAGE_CAP = 256,
    AVH_REASON_CAP = 96
};

#define AVH_GIB UINT64_C(1073741824)
#define AVH_HEALTH_SCHEMA "z23.asset_vault.health.v1"
#define AVH_TELEMETRY_SCHEMA "z23.asset_vault.telemetry.v1"

/* One row per issue code so the name and the operator's next step travel
 * together. The ASSET_SWARM_* rows read the counters the package swarm
 * records in <vault>/telemetry.json. */
enum avh_code {
    AVH_VAULT_MISSING,
    AVH_VAULT_SCAN_INCOMPLETE,
    AVH_VAULT_UNPROTECTED_PATH,
    AVH_DISK_CRITICAL,
    AVH_DISK_LOW,
    AVH_BLOB_MISSING,
    AVH_BLOB_CORRUPT,
    AVH_ROOT_MISMATCH,
    AVH_SINGLE_COPY,
    AVH_UNDER_REPLICATED,
    AVH_PEER_ROOT_DRIFT,
    AVH_PEER_STALE,
    AVH_TELEMETRY_UNREADABLE,
    AVH_SWARM_CORRUPT_PEER,
    AVH_SWARM_PULL_FAILURES,
    AVH_SWARM_SERVE_ERRORS,
    AVH_PEER_UNREACHABLE,
    AVH_PEER_HIGH_LATENCY,
    AVH_CODE_COUNT
};

static const char *const k_avh_code[AVH_CODE_COUNT] = {
    "VAULT_MISSING",
    "VAULT_SCAN_INCOMPLETE",
    "VAULT_UNPROTECTED_PATH",
    "ASSET_DISK_CRITICAL",
    "ASSET_DISK_LOW",
    "ASSET_BLOB_MISSING",
    "ASSET_BLOB_CORRUPT",
    "ASSET_ROOT_MISMATCH",
    "ASSET_SINGLE_COPY_RISK",
    "ASSET_UNDER_REPLICATED",
    "ASSET_PEER_ROOT_DRIFT",
    "ASSET_PEER_STALE",
    "ASSET_TELEMETRY_UNREADABLE",
    "ASSET_SWARM_CORRUPT_PEER",
    "ASSET_SWARM_PULL_FAILURES",
    "ASSET_SWARM_SERVE_ERRORS",
    "ASSET_PEER_UNREACHABLE",
    "ASSET_PEER_HIGH_LATENCY"
};

static const char *const k_avh_remedy[AVH_CODE_COUNT] = {
    "Run ops.storage.assets.ingest to create the vault, or name an existing one with vault.",
    "Audit the remaining collections with ops.storage.assets.verify, one collection at a time.",
    "Keep the vault under $HOME/.z23/assets so ops.host.gc protects it.",
    "Free space on the vault volume; a pull cannot land below this floor.",
    "Free space on the vault volume before it reaches the critical floor.",
    "Pull the collection from a peer holding a verified copy, or ingest it again.",
    "Pull the collection from a peer holding a verified copy, or ingest it again.",
    "Ingest the collection again from a trusted source; the manifest no longer commits to its blobs.",
    "Record a second holder with ops.storage.assets.record-peer on another machine and exchange receipts.",
    "Record more holders with ops.storage.assets.record-peer until the collection reaches min_replicas.",
    "Compare the two receipts and ingest the stale holder again from the trusted source.",
    "Run ops.storage.assets.record-peer on that machine and exchange the fresh receipt.",
    "Check telemetry.json in the vault: it must be a z23.asset_vault.telemetry.v1 document.",
    "Run ops.storage.assets.verify on the peer that served the rejected bytes.",
    "Check peer reachability and vault disk space, then pull again.",
    "Check vault disk space and the peer receipts, then serve again.",
    "Check that this holder still runs ops.storage.assets.serve on that endpoint and that the path to it is open.",
    "Check the link to that holder; a pull stripes across the fastest holders first."
};

/* The z23.asset_vault.telemetry.v1 counters, in document order. */
enum avh_telemetry_key {
    AVH_T_SERVED_CHUNKS,
    AVH_T_SERVED_BYTES,
    AVH_T_SERVED_MANIFESTS,
    AVH_T_SERVE_ERRORS,
    AVH_T_PULLS_TOTAL,
    AVH_T_PULLS_FAILED,
    AVH_T_FETCHED_BLOBS,
    AVH_T_FETCHED_BYTES,
    AVH_T_DEDUP_SKIPPED,
    AVH_T_FAILOVERS,
    AVH_T_CORRUPT_REJECTIONS,
    AVH_T_PULL_MBPS_X100,
    AVH_T_PULL_P95_MS,
    AVH_T_PULL_AT,
    AVH_T_SERVE_AT,
    AVH_T_COUNT
};

static const char *const k_avh_telemetry[AVH_T_COUNT] = {
    "served_chunks",
    "served_bytes",
    "served_manifests",
    "serve_errors",
    "pulls_total",
    "pulls_failed",
    "fetched_blobs",
    "fetched_bytes",
    "dedup_skipped_blobs",
    "failovers",
    "corrupt_rejections",
    "last_pull_mbps_x100",
    "last_pull_p95_chunk_ms",
    "last_pull_at",
    "last_serve_at"
};

struct avh_config {
    char vault[AV_PATH_CAP];
    int64_t min_replicas;
    int64_t stale_hours;
    int64_t disk_warn_gib;
    int64_t disk_crit_gib;
    bool home_protected;
    bool probe_peers;
};

struct avh_issue {
    enum avh_code code;
    const char *collection;
    char message[AVH_MESSAGE_CAP];
};

/* One live probe of a peer receipt that named an endpoint. The three
 * measurements are meaningful only when the holder answered. */
struct avh_probe {
    char peer[AV_NAME_MAX + 1];
    char endpoint[256];
    uint32_t rtt_ms;
    uint32_t collections;
    uint32_t blobs;
    bool reachable;
};

/* Critical issues fill from the front and warnings from the back, so a full
 * table drops the newest warnings first and always lists criticals first. */
struct avh_issues {
    struct avh_issue items[AVH_ISSUE_CAP];
    size_t critical; /* occupies items[0 .. critical) */
    size_t warning;  /* occupies items[AVH_ISSUE_CAP - warning .. AVH_ISSUE_CAP) */
    uint64_t critical_total;
    uint64_t warning_total;
};

struct avh_telemetry {
    int64_t counters[AVH_T_COUNT];
    bool present;
};

struct avh_work {
    struct avh_issues issues;
    struct avh_telemetry telemetry;
    struct avh_probe probes[AV_MAX_PEERS];
    uint64_t unique_blobs;
    uint64_t dedup_bytes;
    uint64_t under_replicated;
    int64_t disk_free_bytes;
    int64_t updated_at;
    size_t peer_count;
    size_t col_count;
    size_t probe_count;
    size_t reachable_count;
    bool scan_ok;
};

static void avh_issue_add(struct avh_issues *is, bool critical,
                          enum avh_code code, const char *collection,
                          const char *fmt, ...) ZCL_PRINTF_LIKE(5, 6);

static bool avh_int_in_range(const struct json_value *input, const char *key,
                             int64_t lo, int64_t hi, int64_t dflt,
                             int64_t *out)
{
    const struct json_value *v = json_get(input, key);
    *out = dflt;
    if (!v)
        return true;
    if (v->type != JSON_INT || json_get_int(v) < lo || json_get_int(v) > hi)
        return false;
    *out = json_get_int(v);
    return true;
}

/* An optional flag: absent reads as `dflt`; any other JSON type is refused. */
static bool avh_bool_in(const struct json_value *input, const char *key,
                        bool dflt, bool *out)
{
    const struct json_value *v = json_get(input, key);
    *out = v ? json_get_bool(v) : dflt;
    return !v || v->type == JSON_BOOL;
}

/* The validate-phase refusal, naming the first bad input: a threshold when
 * `probe_ok` holds, else the probe flag itself. */
static void avh_refuse_input(struct zcl_command_reply *reply, bool probe_ok)
{
    av_reply_error(reply, ZCL_COMMAND_EXIT_INVALID, "ASSET_VAULT_BAD_INPUT",
                   "validate",
                   probe_ok ? "Invalid vault or threshold (min_replicas 1..32, "
                              "stale_hours 1..8760, disk_warn_gib and "
                              "disk_crit_gib 1..100000)"
                            : "probe_peers must be a boolean flag, as in "
                              "--probe_peers=true",
                   probe_ok ? "min_replicas" : "probe_peers");
}

static bool avh_config_parse(const struct json_value *input,
                             struct avh_config *cfg)
{
    bool ok = avh_int_in_range(input, "min_replicas", AVH_REPLICAS_MIN,
                               AVH_REPLICAS_MAX, AVH_REPLICAS_DEFAULT,
                               &cfg->min_replicas) &&
             avh_int_in_range(input, "stale_hours", AVH_STALE_HOURS_MIN,
                              AVH_STALE_HOURS_MAX, AVH_STALE_HOURS_DEFAULT,
                              &cfg->stale_hours) &&
             avh_int_in_range(input, "disk_warn_gib", AVH_DISK_GIB_MIN,
                              AVH_DISK_GIB_MAX, AVH_DISK_WARN_GIB_DEFAULT,
                              &cfg->disk_warn_gib) &&
             avh_int_in_range(input, "disk_crit_gib", AVH_DISK_GIB_MIN,
                              AVH_DISK_GIB_MAX, AVH_DISK_CRIT_GIB_DEFAULT,
                              &cfg->disk_crit_gib);
    return ok && av_resolve_vault(input, cfg->vault, sizeof(cfg->vault),
                                  &cfg->home_protected);
}

static struct avh_issue *avh_issue_slot(struct avh_issues *is, bool critical)
{
    if (critical) {
        is->critical_total++;
        if (is->critical >= AVH_ISSUE_CAP)
            return NULL;
        if (is->critical + is->warning >= AVH_ISSUE_CAP)
            is->warning--;
        return &is->items[is->critical++];
    }
    is->warning_total++;
    if (is->critical + is->warning >= AVH_ISSUE_CAP)
        return NULL;
    return &is->items[AVH_ISSUE_CAP - ++is->warning];
}

static void avh_issue_add(struct avh_issues *is, bool critical,
                          enum avh_code code, const char *collection,
                          const char *fmt, ...)
{
    struct avh_issue *slot = avh_issue_slot(is, critical);
    if (!slot)
        return;
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(slot->message, sizeof(slot->message), fmt, ap);
    va_end(ap);
    slot->code = code;
    slot->collection = collection;
}

static void avh_check_vault(const struct avh_config *cfg, bool scan_ok,
                            struct avh_issues *is)
{
    char mdir[AV_PATH_CAP];
    bool joined = zcl_path_join(mdir, sizeof(mdir), cfg->vault, "manifests");
    bool readable = joined &&
                    platform_directory_probe_real(mdir) ==
                        PLATFORM_DIRECTORY_PROBE_OK;
    if (!readable)
        avh_issue_add(is, true, AVH_VAULT_MISSING, "",
                      "asset vault manifests directory is missing or unreadable");
    else if (!scan_ok)
        avh_issue_add(is, true, AVH_VAULT_SCAN_INCOMPLETE, "",
                      "manifest scan stopped at the %d collection cap; later "
                      "collections were not audited",
                      AV_MAX_COLLECTIONS);
    if (!cfg->home_protected)
        avh_issue_add(is, false, AVH_VAULT_UNPROTECTED_PATH, "",
                      "vault is outside $HOME/.z23/assets, so ops.host.gc "
                      "does not protect it");
}

/* Free space on the vault volume against the two floors. */
static void avh_check_disk(const struct avh_config *cfg, int64_t *free_out,
                           struct avh_issues *is)
{
    uint64_t free_bytes = 0;
    *free_out = -1;
    if (!platform_disk_space_available(cfg->vault, &free_bytes))
        return;
    *free_out = free_bytes > (uint64_t)INT64_MAX ? INT64_MAX
                                                 : (int64_t)free_bytes;
    uint64_t gib = free_bytes / AVH_GIB;
    if (free_bytes < (uint64_t)cfg->disk_crit_gib * AVH_GIB)
        avh_issue_add(is, true, AVH_DISK_CRITICAL, "",
                      "only %" PRIu64 " GiB free on the vault volume "
                      "(critical floor %" PRId64 " GiB)",
                      gib, cfg->disk_crit_gib);
    else if (free_bytes < (uint64_t)cfg->disk_warn_gib * AVH_GIB)
        avh_issue_add(is, false, AVH_DISK_LOW, "",
                      "only %" PRIu64 " GiB free on the vault volume "
                      "(warning floor %" PRId64 " GiB)",
                      gib, cfg->disk_warn_gib);
}

/* The shared scan already judged every collection; each failing one is
 * verified once more on its own so the issue names its actual defect. */
static void avh_check_integrity(struct zcl_command_reply *reply,
                                const struct avh_config *cfg,
                                const struct av_col_summary *cols,
                                size_t col_count, uint8_t *buf,
                                struct avh_issues *is)
{
    for (size_t i = 0; i < col_count; i++) {
        if (cols[i].valid)
            continue;
        struct av_col_summary sum;
        struct av_verify_counts vc = {0};
        (void)av_verify_one_manifest(reply, cfg->vault, cols[i].name, false,
                                     buf, AV_CHUNK_BYTES, &sum, &vc);
        if (vc.root_mismatches)
            avh_issue_add(is, true, AVH_ROOT_MISMATCH, cols[i].name,
                          "manifest is unreadable or its merkle root does not "
                          "commit to the file list");
        if (vc.missing_blobs)
            avh_issue_add(is, true, AVH_BLOB_MISSING, cols[i].name,
                          "%" PRIu64 " blob(s) referenced by the manifest are "
                          "absent from the blob store",
                          vc.missing_blobs);
        if (vc.corrupt_blobs)
            avh_issue_add(is, true, AVH_BLOB_CORRUPT, cols[i].name,
                          "%" PRIu64 " blob(s) differ in size from the manifest",
                          vc.corrupt_blobs);
    }
}

static void avh_check_redundancy(const struct avh_config *cfg,
                                 const struct av_col_summary *cols,
                                 size_t col_count,
                                 const struct av_peer_summary *peers,
                                 size_t peer_count, struct avh_issues *is,
                                 uint64_t *under_out)
{
    for (size_t i = 0; i < col_count; i++) {
        size_t replicas = av_count_col_replicas(&cols[i], peers, peer_count,
                                                NULL);
        bool below = replicas < (size_t)cfg->min_replicas;
        /* under_replicated_count keeps the ops.storage.assets.status meaning:
         * too few copies, or a local copy that is not valid. */
        *under_out += below || !cols[i].valid;
        if (replicas <= 1 && cfg->min_replicas >= 2)
            avh_issue_add(is, true, AVH_SINGLE_COPY, cols[i].name,
                          "%zu verified cop%s of this collection in the fleet "
                          "(min_replicas %" PRId64 ")",
                          replicas, replicas == 1 ? "y" : "ies",
                          cfg->min_replicas);
        else if (below)
            avh_issue_add(is, false, AVH_UNDER_REPLICATED, cols[i].name,
                          "%zu verified copies, below min_replicas %" PRId64,
                          replicas, cfg->min_replicas);
    }
}

static const struct av_col_summary *avh_find_col(
    const struct av_col_summary *cols, size_t col_count, const char *name)
{
    for (size_t i = 0; i < col_count; i++)
        if (strcmp(cols[i].name, name) == 0)
            return &cols[i];
    return NULL;
}

/* A peer receipt naming a local collection under another merkle root means
 * the fleet holds different content under one name. */
static void avh_check_drift(const struct av_col_summary *cols, size_t col_count,
                            const struct av_peer_summary *peers,
                            size_t peer_count, struct avh_issues *is)
{
    for (size_t p = 0; p < peer_count; p++) {
        for (size_t k = 0; k < peers[p].col_count; k++) {
            const struct av_col_summary *peer_col = &peers[p].cols[k];
            const struct av_col_summary *local =
                avh_find_col(cols, col_count, peer_col->name);
            if (local && local->merkle_hex[0] != '\0' &&
                strcmp(local->merkle_hex, peer_col->merkle_hex) != 0)
                avh_issue_add(is, true, AVH_PEER_ROOT_DRIFT, local->name,
                              "peer %s holds merkle root %s for this "
                              "collection, not the local %s",
                              peers[p].peer, peer_col->merkle_hex,
                              local->merkle_hex);
        }
    }
}

static void avh_check_stale(const struct avh_config *cfg, int64_t now,
                            const struct av_peer_summary *peers,
                            size_t peer_count, struct avh_issues *is)
{
    for (size_t p = 0; p < peer_count; p++) {
        int64_t updated_at = peers[p].updated_at;
        if (updated_at > 0 && now - updated_at <= cfg->stale_hours * 3600)
            continue;
        if (updated_at <= 0)
            avh_issue_add(is, false, AVH_PEER_STALE, "",
                          "peer %s receipt carries no timestamp",
                          peers[p].peer);
        else
            avh_issue_add(is, false, AVH_PEER_STALE, "",
                          "peer %s receipt is %" PRId64 "h old (stale_hours %"
                          PRId64 ")",
                          peers[p].peer, (now - updated_at) / 3600,
                          cfg->stale_hours);
    }
}

/* A valid telemetry document carries the schema and, for every known key,
 * either nothing or a non-negative integer. */
static bool avh_telemetry_parse(const struct json_value *doc,
                                struct avh_telemetry *tel)
{
    const char *schema = av_opt_str(doc, "schema");
    if (!schema || strcmp(schema, AVH_TELEMETRY_SCHEMA) != 0)
        return false;
    for (size_t i = 0; i < AVH_T_COUNT; i++) {
        const struct json_value *v = json_get(doc, k_avh_telemetry[i]);
        tel->counters[i] = 0;
        if (v && (v->type != JSON_INT || json_get_int(v) < 0))
            return false;
        if (v)
            tel->counters[i] = json_get_int(v);
    }
    return true;
}

/* Reads <vault>/telemetry.json. An absent file is simply no telemetry yet; a
 * present file that is not a valid document leaves the audit blind to the
 * swarm and says so. */
static void avh_load_telemetry(struct zcl_command_reply *reply,
                               const struct avh_config *cfg,
                               struct avh_telemetry *tel,
                               struct avh_issues *is)
{
    char path[AV_PATH_CAP];
    struct platform_file_metadata meta;
    struct json_value doc;
    bool present = false;
    tel->present = false;
    json_init(&doc);
    if (zcl_path_join(path, sizeof(path), cfg->vault, "telemetry.json") &&
        platform_file_metadata_read(path, &meta) != PLATFORM_FILE_METADATA_MISSING) {
        present = true;
        if (av_read_json_file(reply, path, &doc) &&
            avh_telemetry_parse(&doc, tel))
            tel->present = true;
    }
    if (present && !tel->present)
        avh_issue_add(is, false, AVH_TELEMETRY_UNREADABLE, "",
                      "telemetry.json is not a readable %s document",
                      AVH_TELEMETRY_SCHEMA);
    json_free(&doc);
}

static void avh_check_telemetry(const struct avh_telemetry *tel,
                                struct avh_issues *is)
{
    if (!tel->present)
        return;
    if (tel->counters[AVH_T_CORRUPT_REJECTIONS] > 0)
        avh_issue_add(is, false, AVH_SWARM_CORRUPT_PEER, "",
                      "%" PRId64 " chunk(s) from peers failed SHA3-256 "
                      "verification and were rejected",
                      tel->counters[AVH_T_CORRUPT_REJECTIONS]);
    if (tel->counters[AVH_T_PULLS_FAILED] > 0)
        avh_issue_add(is, false, AVH_SWARM_PULL_FAILURES, "",
                      "%" PRId64 " of %" PRId64 " pull(s) failed",
                      tel->counters[AVH_T_PULLS_FAILED],
                      tel->counters[AVH_T_PULLS_TOTAL]);
    if (tel->counters[AVH_T_SERVE_ERRORS] > 0)
        avh_issue_add(is, false, AVH_SWARM_SERVE_ERRORS, "",
                      "%" PRId64 " serve request(s) failed",
                      tel->counters[AVH_T_SERVE_ERRORS]);
}

/* One live Z23A ping per receipt that names an endpoint, in receipt order.
 * Every ping is bounded by the swarm's own deadline, and a receipt without an
 * endpoint is never probed. `peers` holds at most AV_MAX_PEERS receipts, so
 * `probes` cannot overflow. */
static void avh_probe_peers(const struct av_peer_summary *peers,
                            size_t peer_count, struct avh_work *work)
{
    for (size_t p = 0; p < peer_count; p++) {
        if (peers[p].endpoint[0] == '\0')
            continue;
        struct avh_probe *probe = &work->probes[work->probe_count++];
        snprintf(probe->peer, sizeof(probe->peer), "%s", peers[p].peer);
        snprintf(probe->endpoint, sizeof(probe->endpoint), "%s",
                 peers[p].endpoint);
        probe->reachable = av_swarm_ping_peer(peers[p].endpoint, &probe->rtt_ms,
                                              &probe->collections, &probe->blobs);
        work->reachable_count += probe->reachable;
    }
}

/* An unreachable holder is critical when the probes leave fewer than two
 * reachable holders while at least two receipts named endpoints and the
 * replica floor wants two copies; any other unreachable holder is a warning. */
static bool avh_unreachable_critical(const struct avh_config *cfg,
                                     const struct avh_work *work)
{
    return cfg->min_replicas >= AVH_REACHABLE_FLOOR &&
           work->probe_count >= AVH_REACHABLE_FLOOR &&
           work->reachable_count < AVH_REACHABLE_FLOOR;
}

static void avh_check_probes(const struct avh_config *cfg,
                             const struct avh_work *work,
                             struct avh_issues *is)
{
    bool critical = avh_unreachable_critical(cfg, work);
    for (size_t i = 0; i < work->probe_count; i++) {
        const struct avh_probe *probe = &work->probes[i];
        if (!probe->reachable)
            avh_issue_add(is, critical, AVH_PEER_UNREACHABLE, "",
                          "peer %s is unreachable: %zu of %zu probed holder(s) "
                          "answered; endpoint %s",
                          probe->peer, work->reachable_count, work->probe_count,
                          probe->endpoint);
        else if (probe->rtt_ms > AVH_LATENCY_WARN_MS)
            avh_issue_add(is, false, AVH_PEER_HIGH_LATENCY, "",
                          "peer %s answered in %" PRIu32 " ms, above the %d ms "
                          "warning line; endpoint %s",
                          probe->peer, probe->rtt_ms, AVH_LATENCY_WARN_MS,
                          probe->endpoint);
    }
}

static void avh_run(struct zcl_command_reply *reply, const struct avh_config *cfg,
                    struct avh_work *work, struct av_peer_summary *peers,
                    struct av_col_summary *cols, uint8_t *buf)
{
    struct av_verify_counts vc = {0};
    work->updated_at = platform_time_wall_unix();
    work->disk_free_bytes = -1;
    work->scan_ok = true;
    work->dedup_bytes = av_measure_blob_store(cfg->vault, &work->unique_blobs, NULL);
    work->peer_count = av_load_peers(reply, cfg->vault, peers, AV_MAX_PEERS);
    work->col_count = av_scan_local_manifests(
        reply, cfg->vault, false, buf, AV_CHUNK_BYTES, cols, AV_MAX_COLLECTIONS,
        &vc, NULL, &work->scan_ok, NULL);
    avh_check_vault(cfg, work->scan_ok, &work->issues);
    avh_check_disk(cfg, &work->disk_free_bytes, &work->issues);
    avh_check_integrity(reply, cfg, cols, work->col_count, buf, &work->issues);
    avh_check_redundancy(cfg, cols, work->col_count, peers, work->peer_count,
                         &work->issues, &work->under_replicated);
    avh_check_drift(cols, work->col_count, peers, work->peer_count,
                    &work->issues);
    avh_check_stale(cfg, work->updated_at, peers, work->peer_count,
                    &work->issues);
    avh_load_telemetry(reply, cfg, &work->telemetry, &work->issues);
    avh_check_telemetry(&work->telemetry, &work->issues);
    if (cfg->probe_peers) {
        avh_probe_peers(peers, work->peer_count, work);
        avh_check_probes(cfg, work, &work->issues);
    }
}

static void avh_push_issue(struct json_value *arr, const struct avh_issue *issue,
                           const char *severity)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    (void)json_push_kv_str(&row, "severity", severity);
    (void)json_push_kv_str(&row, "code", k_avh_code[issue->code]);
    (void)json_push_kv_str(&row, "collection", issue->collection);
    (void)json_push_kv_str(&row, "message", issue->message);
    (void)json_push_kv_str(&row, "remedy", k_avh_remedy[issue->code]);
    (void)json_push_back(arr, &row);
    json_free(&row);
}

static void avh_push_issues(struct json_value *data, const struct avh_issues *is)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    for (size_t i = 0; i < is->critical; i++)
        avh_push_issue(&arr, &is->items[i], "critical");
    for (size_t i = AVH_ISSUE_CAP - is->warning; i < AVH_ISSUE_CAP; i++)
        avh_push_issue(&arr, &is->items[i], "warning");
    (void)json_push_kv(data, "issues", &arr);
    json_free(&arr);
}

/* The measurements are null for a holder that did not answer: unmeasured is
 * not zero. */
static void avh_push_probe(struct json_value *arr, const struct avh_probe *probe)
{
    struct json_value row;
    bool known = probe->reachable;
    json_init(&row);
    json_set_object(&row);
    (void)json_push_kv_str(&row, "peer", probe->peer);
    (void)json_push_kv_str(&row, "endpoint", probe->endpoint);
    (void)json_push_kv_bool(&row, "reachable", known);
    (void)json_push_kv_int_or_null(&row, "rtt_ms", known, probe->rtt_ms);
    (void)json_push_kv_int_or_null(&row, "collections", known, probe->collections);
    (void)json_push_kv_int_or_null(&row, "blobs", known, probe->blobs);
    (void)json_push_back(arr, &row);
    json_free(&row);
}

/* Every probe in receipt order; an empty array when the audit was not asked
 * to probe or no receipt named an endpoint. */
static void avh_push_probes(struct json_value *data, const struct avh_work *work)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    for (size_t i = 0; i < work->probe_count; i++)
        avh_push_probe(&arr, &work->probes[i]);
    (void)json_push_kv(data, "peer_probes", &arr);
    json_free(&arr);
}

/* Null when no valid telemetry exists: a counter that was never recorded is
 * unavailable, not zero. */
static void avh_push_telemetry(struct json_value *data,
                               const struct avh_telemetry *tel)
{
    struct json_value obj;
    json_init(&obj);
    if (tel->present) {
        json_set_object(&obj);
        (void)json_push_kv_str(&obj, "schema", AVH_TELEMETRY_SCHEMA);
        for (size_t i = 0; i < AVH_T_COUNT; i++)
            (void)json_push_kv_int(&obj, k_avh_telemetry[i], tel->counters[i]);
    }
    (void)json_push_kv(data, "telemetry", &obj);
    json_free(&obj);
}

static const char *avh_status(const struct avh_issues *is)
{
    if (is->critical_total > 0)
        return "critical";
    return is->warning_total > 0 ? "degraded" : "healthy";
}

static void avh_emit(struct zcl_command_reply *reply, const struct avh_config *cfg,
                     const struct avh_work *work)
{
    struct json_value *data = &reply->data;
    const struct avh_issues *is = &work->issues;
    const char *status = avh_status(is);
    char reason[AVH_REASON_CAP];
    uint64_t listed = (uint64_t)(is->critical + is->warning);
    uint64_t found = is->critical_total + is->warning_total;
    bool healthy = strcmp(status, "healthy") == 0;
    if (healthy)
        snprintf(reason, sizeof(reason), "no issues");
    else
        snprintf(reason, sizeof(reason),
                 "%" PRIu64 " critical, %" PRIu64 " warning",
                 is->critical_total, is->warning_total);
    (void)json_push_kv_str(data, "schema", AVH_HEALTH_SCHEMA);
    (void)json_push_kv_int(data, "updated_at", work->updated_at);
    (void)json_push_kv_str(data, "status", status);
    (void)json_push_kv_str(data, "vault", cfg->vault);
    (void)json_push_kv_bool(data, "protected_by_host_gc", cfg->home_protected);
    (void)json_push_kv_int(data, "collection_count", (int64_t)work->col_count);
    (void)json_push_kv_int(data, "unique_blobs", (int64_t)work->unique_blobs);
    (void)json_push_kv_int(data, "dedup_blob_bytes", (int64_t)work->dedup_bytes);
    (void)json_push_kv_int(data, "disk_free_bytes", work->disk_free_bytes);
    (void)json_push_kv_int(data, "peer_count", (int64_t)work->peer_count);
    (void)json_push_kv_int(data, "min_replicas", cfg->min_replicas);
    (void)json_push_kv_int(data, "stale_hours", cfg->stale_hours);
    (void)json_push_kv_int(data, "disk_warn_gib", cfg->disk_warn_gib);
    (void)json_push_kv_int(data, "disk_crit_gib", cfg->disk_crit_gib);
    (void)json_push_kv_int(data, "under_replicated_count",
                           (int64_t)work->under_replicated);
    (void)json_push_kv_int(data, "issue_count", (int64_t)found);
    (void)json_push_kv_int(data, "critical_count",
                           (int64_t)is->critical_total);
    (void)json_push_kv_int(data, "warning_count", (int64_t)is->warning_total);
    (void)json_push_kv_int(data, "issues_omitted", (int64_t)(found - listed));
    avh_push_issues(data, is);
    avh_push_probes(data, work);
    avh_push_telemetry(data, &work->telemetry);
    diag_push_health(data, healthy, reason);
}

void zcl_native_handle_ops_storage_assets_health(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const struct json_value *input = request ? request->input : NULL;
    struct avh_config cfg;
    bool probe_ok = avh_bool_in(input, "probe_peers", false, &cfg.probe_peers);
    if (!probe_ok || !avh_config_parse(input, &cfg)) {
        avh_refuse_input(reply, probe_ok);
        return;
    }
    struct avh_work *work = zcl_reply_alloc(reply, sizeof(*work), "av.health");
    struct av_peer_summary *peers =
        zcl_reply_alloc(reply, AV_MAX_PEERS * sizeof(*peers), "av.hpeers");
    struct av_col_summary *cols =
        zcl_reply_alloc(reply, AV_MAX_COLLECTIONS * sizeof(*cols), "av.hcols");
    uint8_t *buf = zcl_reply_alloc(reply, AV_CHUNK_BYTES, "av.hchunk");
    if (!work || !peers || !cols || !buf) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_VAULT_OOM",
                       "prepare", "Cannot allocate vault health tables",
                       "ops.storage.assets.health");
        return;
    }
    avh_run(reply, &cfg, work, peers, cols, buf);
    avh_emit(reply, &cfg, work);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}
