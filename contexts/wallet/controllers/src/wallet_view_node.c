/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Renders the /wallet/node command-center page: node stats, Tor address, the
 * peer table and the live P2P asset vault card.
 */

#include "controllers/wallet_view_internal.h"
#include "controllers/wallet_controller.h"
#include "views/wallet_view_node_view.h"
#include "base/format_attribute.h"
#include "base/safe_alloc.h"
#include "json/json.h"
#include "platform/directory_compat.h"
#include "platform/disk_space.h"
#include "platform/environment_compat.h"
#include "platform/file_metadata.h"
#include "platform/file_stream.h"
#include "platform/path_compat.h"
#include "platform/time_compat.h"
#include "net/version.h"
#include "sync/sync_state.h"
#include "util/log_macros.h"
#include "util/path_util.h"

#include <stdarg.h>

/* ── Node / Command Center (/wallet/node) ───────────────────── */

static void fetch_node_stats(sqlite3 *db, int *tip, int *peers,
    int *mempool, int *utxo_count, int64_t *supply) {
    if (db) {
        *tip = wv_effective_tip(db);
        *peers = wv_query_int(db, "SELECT count(*) FROM peers");
        *mempool = wv_query_int(db, "SELECT count(*) FROM mempool_entries");
        *utxo_count = wv_query_int(db, "SELECT count(*) FROM utxos");
        *supply = wv_query_int64(db,
            "SELECT COALESCE(SUM(value),0) FROM utxos");
    }
}

static const char *node_sync_label(const char *sync_raw, bool synced) {
    return synced ? "Synced" :
        (strstr(sync_raw, "idle") ? "Ready" : "Syncing...");
}

static const char *node_sync_class(const char *sync_raw, bool synced) {
    return synced ? "pill-synced" :
        (strstr(sync_raw, "idle") ? "pill-ready" : "pill-syncing");
}

static void format_node_height(char *height_s, size_t size, int tip) {
    if (tip < 0) { snprintf(height_s, size, "Unavailable"); return; }
    if (format_with_commas(height_s, size, tip) == 0)
        snprintf(height_s, size, "%d", tip);
}

/* Difficulty from latest block */
static void format_node_difficulty(sqlite3 *db, char *diff_s, size_t size) {
    if (db) {
        int64_t bits = wv_query_int64(db,
            "SELECT bits FROM blocks ORDER BY height DESC LIMIT 1");
        if (bits > 0) {
            double diff = explorer_difficulty_from_bits((uint32_t)bits);
            if (diff >= 1e9)
                snprintf(diff_s, size, "%.2fG", diff / 1e9);
            else if (diff >= 1e6)
                snprintf(diff_s, size, "%.2fM", diff / 1e6);
            else if (diff >= 1e3)
                snprintf(diff_s, size, "%.1fK", diff / 1e3);
            else
                snprintf(diff_s, size, "%.1f", diff);
        }
    }
}

/* Tor .onion address detection */
static void render_node_tor_section(char *tor_section, size_t size) {
    char onion_path[512];
    const char *datadir = g_wv_datadir ? g_wv_datadir : "";
    snprintf(onion_path, sizeof(onion_path), "%s/onion/hostname", datadir);
    FILE *f = platform_file_stream_open_read(onion_path);
    if (f) {
        char onion[128] = "";
        if (fgets(onion, sizeof(onion), f)) {
            char *nl = strchr(onion, '\n');
            if (nl) *nl = '\0';
        }
        fclose(f);
        if (onion[0]) {
            char esc_onion[256];
            html_escape(esc_onion, sizeof(esc_onion), onion);
            struct template_var tv[] = {
                { "tor_color",  "#34d399" },
                { "tor_status", "Active" },
                { "onion_addr", esc_onion },
            };
            template_render(TMPL_NODE_TOR, tv, 3,
                tor_section, size);
        }
    }
    if (!tor_section[0])
        template_render(TMPL_NODE_NO_TOR, NULL, 0,
            tor_section, size);
}

/* Peer table — fetch rows via the port, render via the view. */
static void render_node_peer_table(sqlite3 *db, char *peer_table,
    size_t size) {
    struct wallet_view_peer_row peers[25];
    int n_peers = db ? wv_list_peers(db, peers,
        sizeof(peers) / sizeof(peers[0])) : 0;
    wv_render_peer_table(peer_table, size, peers, n_peers);
}

/* ── Asset vault live snapshot (read-only) ───────────────────
 * The Command Center reads the node's asset vault directly so the card is
 * live without a snapshot step: manifests give the local collection roots,
 * peer receipts give replica counts, holder rows, drift and staleness, and
 * telemetry.json the swarm counters. Every read is bounded; nothing is
 * created or written, no blob is hashed here and no socket is opened: live
 * reachability belongs to ops.storage.assets.health with probe_peers=true.
 * That audit owns the full check; this card shows what the files say. */

#define WV_AV_DIR_MAX 512
#define WV_AV_PATH_MAX (WV_AV_DIR_MAX + WV_ASSET_VAULT_NAME_MAX + 8)
#define WV_AV_MAX_COL 64
#define WV_AV_MAX_PEER 32
#define WV_AV_FILE_CAP (4u * 1024u * 1024u)
#define WV_AV_READ_BUDGET (16u * 1024u * 1024u)
#define WV_AV_MIN_REPLICAS 2
#define WV_AV_STALE_SECONDS INT64_C(86400)
#define WV_AV_GIB UINT64_C(1073741824)
#define WV_AV_DISK_CRIT_GIB 5
#define WV_AV_DISK_WARN_GIB 20

/* Operator remedies, worded as ops.storage.assets.health words them, so the
 * card and the audit name the same next step for the same finding. */
#define WV_AV_FIX_INGEST \
    "Run ops.storage.assets.ingest to create the vault, or name an existing one with vault."
#define WV_AV_FIX_FULL_AUDIT "Run ops.storage.assets.health for the full audit."
#define WV_AV_FIX_PROTECT \
    "Keep the vault under $HOME/.z23/assets so ops.host.gc protects it."
#define WV_AV_FIX_DISK_CRIT \
    "Free space on the vault volume; a pull cannot land below this floor."
#define WV_AV_FIX_DISK_LOW \
    "Free space on the vault volume before it reaches the critical floor."
#define WV_AV_FIX_REINGEST \
    "Ingest the collection again from a trusted source; the manifest no longer commits to its blobs."
#define WV_AV_FIX_SECOND_HOLDER \
    "Record a second holder with ops.storage.assets.record-peer on another machine and exchange receipts."
#define WV_AV_FIX_MORE_HOLDERS \
    "Record more holders with ops.storage.assets.record-peer until the collection reaches min_replicas."
#define WV_AV_FIX_DRIFT \
    "Compare the two receipts and ingest the stale holder again from the trusted source."
#define WV_AV_FIX_FRESH_RECEIPT \
    "Run ops.storage.assets.record-peer on that machine and exchange the fresh receipt."
#define WV_AV_FIX_TELEMETRY \
    "Check telemetry.json in the vault: it must be a z23.asset_vault.telemetry.v1 document."
#define WV_AV_FIX_CORRUPT_PEER \
    "Run ops.storage.assets.verify on the peer that served the rejected bytes."
#define WV_AV_FIX_PULL_FAILURES \
    "Check peer reachability and vault disk space, then pull again."
#define WV_AV_FIX_SERVE_ERRORS \
    "Check vault disk space and the peer receipts, then serve again."

/* z23.asset_vault.telemetry.v1 counters, in document order. */
enum wv_av_telemetry_key {
    WV_AV_T_SERVED_CHUNKS,
    WV_AV_T_SERVED_BYTES,
    WV_AV_T_SERVED_MANIFESTS,
    WV_AV_T_SERVE_ERRORS,
    WV_AV_T_PULLS_TOTAL,
    WV_AV_T_PULLS_FAILED,
    WV_AV_T_FETCHED_BLOBS,
    WV_AV_T_FETCHED_BYTES,
    WV_AV_T_DEDUP_SKIPPED,
    WV_AV_T_FAILOVERS,
    WV_AV_T_CORRUPT_REJECTIONS,
    WV_AV_T_PULL_MBPS_X100,
    WV_AV_T_PULL_P95_MS,
    WV_AV_T_PULL_AT,
    WV_AV_T_SERVE_AT,
    WV_AV_T_COUNT
};

static const char *const k_wv_av_telemetry[WV_AV_T_COUNT] = {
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

/* One local collection as the receipts see it: its manifest root, the peers
 * holding that same root, and the first peer holding another root. */
struct wv_av_collection {
    char name[WV_ASSET_VAULT_NAME_MAX];
    char root[65];
    char drift_peer[WV_ASSET_VAULT_NAME_MAX];
    int valid;
    int replicas;
    int drift_count;
};

struct wv_av_scan {
    struct wallet_view_asset_vault_status *st;
    struct wv_av_collection cols[WV_AV_MAX_COL];
    size_t col_count;
    uint64_t budget;
    int64_t now;
    int critical;
    int warning;
    int critical_listed;
    int warning_listed;
};

static void wv_av_issue(struct wv_av_scan *scan, bool critical,
                        const char *code, const char *collection,
                        const char *remedy, const char *fmt, ...)
    ZCL_PRINTF_LIKE(6, 7);

static bool wv_av_home_vault(char *out, size_t cap)
{
    char home[WV_AV_DIR_MAX];
    bool present = false;
    if (platform_environment_get("HOME", home, sizeof(home), &present) != 0 ||
        !present || !platform_path_is_absolute(home))
        return false;
    return zcl_path_join(out, cap, home, ".z23/assets");
}

/* $ZCL_ASSET_VAULT_DIR when absolute, else $HOME/.z23/assets. False when
 * neither resolves. `protected_out` is true under the home vault, which
 * ops.host.gc refuses to touch. */
static bool wv_av_vault_path(char *out, size_t cap, bool *protected_out)
{
    char home_vault[WV_AV_DIR_MAX] = "";
    bool present = false;
    bool has_home = wv_av_home_vault(home_vault, sizeof(home_vault));
    bool from_env =
        platform_environment_get("ZCL_ASSET_VAULT_DIR", out, cap, &present) == 0 &&
        present && platform_path_is_absolute(out);
    size_t n = strlen(home_vault);
    *protected_out = false;
    if (!from_env) {
        if (!has_home || snprintf(out, cap, "%s", home_vault) >= (int)cap)
            return false;
    }
    *protected_out = has_home && strncmp(out, home_vault, n) == 0 &&
                     (out[n] == '\0' || out[n] == '/');
    return true;
}

/* Reads and parses one object document. False when the file is absent,
 * unreadable, empty, over the per-file cap or the render's read budget, or
 * not a JSON object. */
static bool wv_av_read_json(const char *path, uint64_t *budget,
                            struct json_value *doc)
{
    struct platform_file_metadata meta;
    FILE *f;
    char *buf;
    size_t len;
    bool ok;
    if (platform_file_metadata_read(path, &meta) != PLATFORM_FILE_METADATA_OK ||
        meta.size == 0 || meta.size > WV_AV_FILE_CAP || meta.size > *budget)
        return false;
    f = platform_file_stream_open_read(path);
    if (!f)
        return false;
    buf = zcl_malloc((size_t)meta.size + 1u, "wallet_view_asset_vault_json");
    ok = buf != NULL;
    if (ok) {
        len = fread(buf, 1, (size_t)meta.size + 1u, f);
        ok = len == (size_t)meta.size && !ferror(f);
    }
    fclose(f);
    if (ok) {
        buf[len] = '\0';
        ok = json_read(doc, buf, len) && doc->type == JSON_OBJ;
    }
    if (ok)
        *budget -= (uint64_t)len;
    free(buf);
    return ok;
}

static bool wv_av_ident_char(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || strchr("_-.", (int)c) != NULL;
}

/* "<name>.json" to `out`: the vault's own identifier rule, 1..cap-1 chars of
 * [A-Za-z0-9._-], not starting with '.' and holding no "..". */
static bool wv_av_stem(const char *filename, char *out, size_t cap)
{
    size_t n = strlen(filename);
    if (n < 6 || strcmp(filename + n - 5, ".json") != 0 || n - 5 >= cap)
        return false;
    memcpy(out, filename, n - 5);
    out[n - 5] = '\0';
    if (out[0] == '.')
        return false;
    for (const char *p = out; *p; p++)
        if (!wv_av_ident_char((unsigned char)*p) || (p[0] == '.' && p[1] == '.'))
            return false; // raw-return-ok:a bad character is the verdict, not an error
    return true;
}

/* Reserves a display row, keeping critical rows ahead of warnings and letting
 * a late critical evict the newest listed warning when the card is full. */
static struct wallet_view_asset_vault_issue *wv_av_issue_slot(
    struct wv_av_scan *scan, bool critical)
{
    struct wallet_view_asset_vault_status *st = scan->st;
    if (st->issues_listed >= WV_ASSET_VAULT_ISSUE_MAX) {
        if (!critical || scan->warning_listed <= 0)
            return NULL;
        scan->warning_listed--;
        st->issues_listed--;
    }
    struct wallet_view_asset_vault_issue *row = &st->issues[st->issues_listed];
    if (critical && scan->warning_listed > 0) {
        row = &st->issues[scan->critical_listed];
        memmove(row + 1, row, (size_t)scan->warning_listed * sizeof(*row));
    }
    st->issues_listed++;
    if (critical)
        scan->critical_listed++;
    else
        scan->warning_listed++;
    return row;
}

/* Counts every issue and lists up to WV_ASSET_VAULT_ISSUE_MAX, keeping
 * critical rows ahead of warning rows. `remedy` is the operator's next step
 * and travels with the row that raised it. */
static void wv_av_issue(struct wv_av_scan *scan, bool critical,
                        const char *code, const char *collection,
                        const char *remedy, const char *fmt, ...)
{
    va_list ap;
    if (critical)
        scan->critical++;
    else
        scan->warning++;
    struct wallet_view_asset_vault_issue *row = wv_av_issue_slot(scan, critical);
    if (!row)
        return;
    snprintf(row->severity, sizeof(row->severity), "%s",
             critical ? "critical" : "warning");
    snprintf(row->code, sizeof(row->code), "%s", code);
    snprintf(row->collection, sizeof(row->collection), "%s",
             collection ? collection : "");
    snprintf(row->remedy, sizeof(row->remedy), "%s", remedy ? remedy : "");
    va_start(ap, fmt);
    (void)vsnprintf(row->message, sizeof(row->message), fmt, ap);
    va_end(ap);
}

static struct wv_av_collection *wv_av_find(struct wv_av_scan *scan,
                                           const char *name)
{
    for (size_t i = 0; i < scan->col_count; i++)
        if (strcmp(scan->cols[i].name, name) == 0)
            return &scan->cols[i];
    return NULL;
}

/* A usable manifest header: the manifest schema and a 64-hex merkle root. */
static bool wv_av_manifest_root(const struct json_value *doc, char *root,
                                size_t cap)
{
    const char *schema = json_get_str(json_get(doc, "schema"));
    const char *merkle = json_get_str(json_get(doc, "merkle_root"));
    if (!schema || strcmp(schema, "z23.asset_vault.manifest.v1") != 0 ||
        !merkle || strlen(merkle) != 64 || !zcl_is_lower_hex(merkle, 64) ||
        cap < 65)
        return false;
    memcpy(root, merkle, 65);
    return true;
}

static void wv_av_add_manifest(struct wv_av_scan *scan, const char *dir,
                               const char *filename)
{
    struct wv_av_collection *col = &scan->cols[scan->col_count];
    struct json_value doc;
    char path[WV_AV_PATH_MAX];
    bool read = false;
    json_init(&doc);
    if (!wv_av_stem(filename, col->name, sizeof(col->name)))
        return; /* not a collection manifest */
    scan->col_count++;
    if (zcl_path_join(path, sizeof(path), dir, filename))
        read = wv_av_read_json(path, &scan->budget, &doc) &&
               wv_av_manifest_root(&doc, col->root, sizeof(col->root));
    json_free(&doc);
    if (read)
        col->valid = 1;
    else
        wv_av_issue(scan, true, "ASSET_ROOT_MISMATCH", col->name,
                    WV_AV_FIX_REINGEST,
                    "manifest is unreadable or carries no "
                    "z23.asset_vault.manifest.v1 merkle root");
}

/* True for a "<collection>.json" name the vault's identifier rule admits. */
static bool wv_av_is_collection_file(const char *filename)
{
    char name[WV_ASSET_VAULT_NAME_MAX];
    return wv_av_stem(filename, name, sizeof(name));
}

static void wv_av_load_manifests(struct wv_av_scan *scan)
{
    struct platform_directory_list files = {0};
    char dir[WV_AV_DIR_MAX];
    if (!zcl_path_join(dir, sizeof(dir), scan->st->vault, "manifests") ||
        !platform_directory_list_regular_sorted(dir, &files)) {
        wv_av_issue(scan, true, "VAULT_MISSING", "", WV_AV_FIX_INGEST,
                    "asset vault manifests directory is missing or unreadable");
        return;
    }
    scan->st->collection_count = 0;
    for (size_t i = 0; i < files.count; i++)
        scan->st->collection_count +=
            wv_av_is_collection_file(files.entries[i].name) ? 1 : 0;
    for (size_t i = 0; i < files.count && scan->col_count < WV_AV_MAX_COL; i++)
        wv_av_add_manifest(scan, dir, files.entries[i].name);
    if (files.count > WV_AV_MAX_COL)
        wv_av_issue(scan, false, "VAULT_SCAN_INCOMPLETE", "",
                    WV_AV_FIX_FULL_AUDIT,
                    "the card inspects the first %d of %d manifest files; run "
                    "z23 ops storage assets health for the full audit",
                    WV_AV_MAX_COL, (int)files.count);
    platform_directory_list_free(&files);
}

static bool wv_av_peer_doc_ok(const struct json_value *doc, const char *peer)
{
    const char *schema = json_get_str(json_get(doc, "schema"));
    const char *name = json_get_str(json_get(doc, "peer"));
    return schema && strcmp(schema, "z23.asset_vault.peer.v1") == 0 &&
           name && strcmp(name, peer) == 0;
}

static bool wv_av_valid_root(const char *root)
{
    return root && strlen(root) == 64 && zcl_is_lower_hex(root, 64);
}

/* Folds one peer receipt into the local picture: the same root under a local
 * name is a replica, another root is drift. Each peer counts at most once per
 * collection. Returns true when this holder drifted from a local root. */
static bool wv_av_fold_peer(struct wv_av_scan *scan, const char *peer,
                            const struct json_value *collections)
{
    uint8_t seen[WV_AV_MAX_COL] = {0};
    bool drifted = false;
    for (size_t k = 0; k < json_size(collections); k++) {
        const struct json_value *row = json_at(collections, k);
        const char *name = json_get_str(json_get(row, "collection"));
        const char *root = json_get_str(json_get(row, "merkle_root"));
        struct wv_av_collection *col = name ? wv_av_find(scan, name) : NULL;
        if (!col || !col->valid || !wv_av_valid_root(root))
            continue;
        size_t idx = (size_t)(col - scan->cols);
        if (seen[idx])
            continue;
        seen[idx] = 1;
        if (strcmp(col->root, root) == 0) {
            col->replicas++;
        } else {
            drifted = true;
            if (col->drift_count++ == 0)
                snprintf(col->drift_peer, sizeof(col->drift_peer), "%s", peer);
        }
    }
    return drifted;
}

/* Age of a receipt in seconds, or -1 when it carries no usable timestamp. A
 * timestamp ahead of this node's clock (skew between machines) reads as
 * fresh, the way the audit reads it. */
static int64_t wv_av_peer_age(const struct json_value *updated, int64_t now)
{
    int64_t age;
    if (!updated || updated->type != JSON_INT || json_get_int(updated) <= 0)
        return -1;
    age = now - json_get_int(updated);
    return age < 0 ? 0 : age;
}

/* A receipt with no usable timestamp or one older than the card's staleness
 * window raises the stale warning, saying which of the two it is. */
static void wv_av_peer_issue(struct wv_av_scan *scan, const char *peer,
                             int64_t age)
{
    if (age >= 0 && age <= WV_AV_STALE_SECONDS)
        return;
    if (age < 0)
        wv_av_issue(scan, false, "ASSET_PEER_STALE", "", WV_AV_FIX_FRESH_RECEIPT,
                    "peer %s receipt carries no timestamp", peer);
    else
        wv_av_issue(scan, false, "ASSET_PEER_STALE", "", WV_AV_FIX_FRESH_RECEIPT,
                    "peer %s receipt is more than %" PRId64 "h old", peer,
                    WV_AV_STALE_SECONDS / 3600);
}

/* One holder row for the card, the first WV_ASSET_VAULT_PEER_MAX of them.
 * host and endpoint are shown as the receipt wrote them; the page escapes
 * them. Nothing here opens a socket: reachability is ops.storage.assets.health
 * with probe_peers=true, never a page render. */
static void wv_av_record_holder(struct wallet_view_asset_vault_status *st,
                                const char *peer, const struct json_value *doc,
                                const struct json_value *collections,
                                int64_t age, bool drifted)
{
    if (st->peer_rows_count >= WV_ASSET_VAULT_PEER_MAX)
        return;
    struct wallet_view_asset_vault_peer *row =
        &st->peer_rows[st->peer_rows_count++];
    snprintf(row->name, sizeof(row->name), "%s", peer);
    snprintf(row->host, sizeof(row->host), "%s",
             json_get_str(json_get(doc, "host")));
    snprintf(row->endpoint, sizeof(row->endpoint), "%s",
             json_get_str(json_get(doc, "endpoint")));
    row->collection_count = (int)json_size(collections);
    row->age_seconds = age;
    row->stale = age < 0 || age > WV_AV_STALE_SECONDS;
    row->drifted = drifted;
}

static void wv_av_add_peer(struct wv_av_scan *scan, const char *dir,
                           const char *filename)
{
    struct json_value doc;
    const struct json_value *collections;
    char peer[WV_ASSET_VAULT_NAME_MAX], path[WV_AV_PATH_MAX];
    int64_t age;
    bool read = false, drifted = false;
    json_init(&doc);
    if (!wv_av_stem(filename, peer, sizeof(peer)))
        return;
    if (zcl_path_join(path, sizeof(path), dir, filename))
        read = wv_av_read_json(path, &scan->budget, &doc) &&
               wv_av_peer_doc_ok(&doc, peer);
    collections = read ? json_get(&doc, "collections") : NULL;
    if (read && collections && collections->type == JSON_ARR) {
        scan->st->peer_count++;
        drifted = wv_av_fold_peer(scan, peer, collections);
        age = wv_av_peer_age(json_get(&doc, "updated_at"), scan->now);
        wv_av_peer_issue(scan, peer, age);
        wv_av_record_holder(scan->st, peer, &doc, collections, age, drifted);
    }
    json_free(&doc);
}

static void wv_av_load_peers(struct wv_av_scan *scan)
{
    struct platform_directory_list files = {0};
    char dir[WV_AV_DIR_MAX];
    if (!zcl_path_join(dir, sizeof(dir), scan->st->vault, "peers") ||
        !platform_directory_list_regular_sorted(dir, &files))
        return; /* no receipts yet: nothing to count */
    for (size_t i = 0; i < files.count && scan->st->peer_count < WV_AV_MAX_PEER; i++)
        wv_av_add_peer(scan, dir, files.entries[i].name);
    if (files.count > WV_AV_MAX_PEER)
        wv_av_issue(scan, false, "VAULT_SCAN_INCOMPLETE", "",
                    WV_AV_FIX_FULL_AUDIT,
                    "the card reads the first %d of %d peer receipts, so its "
                    "replica count may be low; run z23 ops storage assets "
                    "health for the full audit",
                    WV_AV_MAX_PEER, (int)files.count);
    platform_directory_list_free(&files);
}

/* A valid telemetry document carries its schema and, for every known key,
 * either nothing or a non-negative integer. */
static bool wv_av_telemetry_parse(const struct json_value *doc,
                                  int64_t counters[WV_AV_T_COUNT])
{
    const char *schema = json_get_str(json_get(doc, "schema"));
    if (!schema || strcmp(schema, "z23.asset_vault.telemetry.v1") != 0)
        return false;
    for (size_t i = 0; i < WV_AV_T_COUNT; i++) {
        const struct json_value *v = json_get(doc, k_wv_av_telemetry[i]);
        counters[i] = 0;
        if (!v)
            continue;
        if (v->type != JSON_INT || json_get_int(v) < 0)
            return false;
        counters[i] = json_get_int(v);
    }
    return true;
}

static void wv_av_store_telemetry(struct wallet_view_asset_vault_status *st,
                                  const int64_t c[WV_AV_T_COUNT])
{
    st->has_telemetry = 1;
    st->served_chunks = c[WV_AV_T_SERVED_CHUNKS];
    st->served_bytes = c[WV_AV_T_SERVED_BYTES];
    st->served_manifests = c[WV_AV_T_SERVED_MANIFESTS];
    st->serve_errors = c[WV_AV_T_SERVE_ERRORS];
    st->pulls_total = c[WV_AV_T_PULLS_TOTAL];
    st->pulls_failed = c[WV_AV_T_PULLS_FAILED];
    st->fetched_blobs = c[WV_AV_T_FETCHED_BLOBS];
    st->fetched_bytes = c[WV_AV_T_FETCHED_BYTES];
    st->failovers = c[WV_AV_T_FAILOVERS];
    st->corrupt_rejections = c[WV_AV_T_CORRUPT_REJECTIONS];
    st->last_pull_mbps_x100 = c[WV_AV_T_PULL_MBPS_X100];
    st->last_pull_p95_chunk_ms = c[WV_AV_T_PULL_P95_MS];
    st->last_pull_at = c[WV_AV_T_PULL_AT];
    st->last_serve_at = c[WV_AV_T_SERVE_AT];
}

static void wv_av_load_telemetry(struct wv_av_scan *scan)
{
    struct wallet_view_asset_vault_status *st = scan->st;
    struct platform_file_metadata meta;
    int64_t counters[WV_AV_T_COUNT] = {0};
    struct json_value doc;
    char path[WV_AV_PATH_MAX];
    bool present, valid = false;
    json_init(&doc);
    present = zcl_path_join(path, sizeof(path), st->vault, "telemetry.json") &&
              platform_file_metadata_read(path, &meta) !=
                  PLATFORM_FILE_METADATA_MISSING;
    if (present)
        valid = wv_av_read_json(path, &scan->budget, &doc) &&
                wv_av_telemetry_parse(&doc, counters);
    json_free(&doc);
    if (!present)
        return; /* the swarm has not recorded anything yet */
    if (valid)
        wv_av_store_telemetry(st, counters);
    else
        wv_av_issue(scan, false, "ASSET_TELEMETRY_UNREADABLE", "",
                    WV_AV_FIX_TELEMETRY,
                    "telemetry.json is not a readable "
                    "z23.asset_vault.telemetry.v1 document");
}

static void wv_av_measure_shard(const char *root, const char *name,
                                uint64_t *total, uint64_t *count)
{
    struct platform_directory_list blobs = {0};
    char shard[WV_AV_DIR_MAX];
    if (strlen(name) != 2 || !zcl_is_lower_hex(name, 2) ||
        !zcl_path_join(shard, sizeof(shard), root, name) ||
        !platform_directory_list_regular_sorted(shard, &blobs))
        return;
    for (size_t j = 0; j < blobs.count; j++) {
        const char *leaf = blobs.entries[j].name;
        if (strlen(leaf) != 64 || !zcl_is_lower_hex(leaf, 64) ||
            !blobs.entries[j].snapshot_valid)
            continue;
        (*count)++;
        *total += blobs.entries[j].size;
    }
    platform_directory_list_free(&blobs);
}

/* Unique blobs and their bytes straight from the content-addressed store. */
static void wv_av_measure_blobs(struct wallet_view_asset_vault_status *st,
                                const char *vault)
{
    struct platform_directory_list shards = {0}, files = {0};
    char root[WV_AV_DIR_MAX];
    uint64_t total = 0, count = 0;
    if (!zcl_path_join(root, sizeof(root), vault, "blobs") ||
        !platform_directory_list_children_sorted(root, &shards, &files))
        return;
    for (size_t i = 0; i < shards.count; i++)
        wv_av_measure_shard(root, shards.entries[i].name, &total, &count);
    platform_directory_list_free(&shards);
    platform_directory_list_free(&files);
    st->unique_blobs = (int64_t)count;
    st->dedup_blob_bytes = (int64_t)total;
}

static void wv_av_judge_collection(struct wv_av_scan *scan,
                                   const struct wv_av_collection *col)
{
    struct wallet_view_asset_vault_status *st = scan->st;
    int replicas = col->replicas > 0 ? col->replicas : (col->valid ? 1 : 0);
    if (replicas < st->min_replicas)
        st->under_replicated_count++;
    if (replicas <= 1 && st->min_replicas >= 2)
        wv_av_issue(scan, true, "ASSET_SINGLE_COPY_RISK", col->name,
                    WV_AV_FIX_SECOND_HOLDER,
                    "%d cop%s of this collection across the fleet (floor %d)",
                    replicas, replicas == 1 ? "y" : "ies", st->min_replicas);
    else if (replicas < st->min_replicas)
        wv_av_issue(scan, false, "ASSET_UNDER_REPLICATED", col->name,
                    WV_AV_FIX_MORE_HOLDERS,
                    "%d copies, below the replica floor %d",
                    replicas, st->min_replicas);
    if (col->drift_count)
        wv_av_issue(scan, true, "ASSET_PEER_ROOT_DRIFT", col->name,
                    WV_AV_FIX_DRIFT,
                    "%d peer receipt(s), %s first, hold a different merkle "
                    "root for this collection",
                    col->drift_count, col->drift_peer);
}

static void wv_av_judge_disk(struct wv_av_scan *scan)
{
    int64_t free_bytes = scan->st->disk_free_bytes;
    int64_t gib = free_bytes / (int64_t)WV_AV_GIB;
    if (free_bytes < 0)
        return;
    if (free_bytes < WV_AV_DISK_CRIT_GIB * (int64_t)WV_AV_GIB)
        wv_av_issue(scan, true, "ASSET_DISK_CRITICAL", "", WV_AV_FIX_DISK_CRIT,
                    "only %" PRId64 " GiB free on the vault volume (critical "
                    "floor %d GiB)",
                    gib, WV_AV_DISK_CRIT_GIB);
    else if (free_bytes < WV_AV_DISK_WARN_GIB * (int64_t)WV_AV_GIB)
        wv_av_issue(scan, false, "ASSET_DISK_LOW", "", WV_AV_FIX_DISK_LOW,
                    "only %" PRId64 " GiB free on the vault volume (warning "
                    "floor %d GiB)",
                    gib, WV_AV_DISK_WARN_GIB);
}

static void wv_av_judge_swarm(struct wv_av_scan *scan)
{
    const struct wallet_view_asset_vault_status *st = scan->st;
    if (!st->has_telemetry)
        return;
    if (st->corrupt_rejections > 0)
        wv_av_issue(scan, false, "ASSET_SWARM_CORRUPT_PEER", "",
                    WV_AV_FIX_CORRUPT_PEER,
                    "%" PRId64 " chunk(s) from peers failed verification and "
                    "were rejected",
                    st->corrupt_rejections);
    if (st->pulls_failed > 0)
        wv_av_issue(scan, false, "ASSET_SWARM_PULL_FAILURES", "",
                    WV_AV_FIX_PULL_FAILURES,
                    "%" PRId64 " of %" PRId64 " pull(s) failed",
                    st->pulls_failed, st->pulls_total);
    if (st->serve_errors > 0)
        wv_av_issue(scan, false, "ASSET_SWARM_SERVE_ERRORS", "",
                    WV_AV_FIX_SERVE_ERRORS,
                    "%" PRId64 " serve request(s) failed", st->serve_errors);
}

/* Turns what the scan read into the issue list and the overall state. */
static void wv_av_judge(struct wv_av_scan *scan)
{
    struct wallet_view_asset_vault_status *st = scan->st;
    uint64_t free_bytes = 0;
    for (size_t i = 0; i < scan->col_count; i++)
        wv_av_judge_collection(scan, &scan->cols[i]);
    if (platform_disk_space_available(st->vault, &free_bytes))
        st->disk_free_bytes = (int64_t)free_bytes;
    if (!st->protected_by_host_gc)
        wv_av_issue(scan, false, "VAULT_UNPROTECTED_PATH", "", WV_AV_FIX_PROTECT,
                    "vault is outside $HOME/.z23/assets, so ops.host.gc does "
                    "not protect it");
    wv_av_judge_disk(scan);
    wv_av_judge_swarm(scan);
    st->issue_count = scan->critical + scan->warning;
    if (scan->critical)
        st->state = WV_ASSET_VAULT_CRITICAL;
    else if (scan->warning)
        st->state = WV_ASSET_VAULT_DEGRADED;
    else
        st->state = WV_ASSET_VAULT_HEALTHY;
}

/* One bounded, read-only look at the node's asset vault. */
static void wv_av_collect(struct wallet_view_asset_vault_status *st)
{
    struct wv_av_scan scan;
    bool protected_by_gc = false;
    memset(st, 0, sizeof(*st));
    memset(&scan, 0, sizeof(scan));
    st->state = WV_ASSET_VAULT_ABSENT;
    st->disk_free_bytes = -1;
    st->dedup_blob_bytes = -1;
    st->min_replicas = WV_AV_MIN_REPLICAS;
    scan.st = st;
    scan.budget = WV_AV_READ_BUDGET;
    scan.now = platform_time_wall_unix();
    if (!wv_av_vault_path(st->vault, sizeof(st->vault), &protected_by_gc))
        return; /* no home and no override: nothing to look at */
    if (platform_directory_probe_real(st->vault) != PLATFORM_DIRECTORY_PROBE_OK)
        return; /* absent: the card says "Not Configured" */
    st->protected_by_host_gc = protected_by_gc;
    wv_av_load_manifests(&scan);
    wv_av_load_peers(&scan);
    wv_av_load_telemetry(&scan);
    wv_av_measure_blobs(st, st->vault);
    wv_av_judge(&scan);
}

/* Asset vault card — gathered here, rendered by the view. */
static void render_node_asset_vault_section(char *buf, size_t size)
{
    struct wallet_view_asset_vault_status st;
    wv_av_collect(&st);
    wv_render_asset_vault_section(buf, size, &st);
}

size_t serve_node(uint8_t *r, size_t max) {
    sqlite3 *db = wv_open_db();

    int tip = -1, peers = 0, mempool = 0, utxo_count = 0;
    int64_t supply = 0;
    fetch_node_stats(db, &tip, &peers, &mempool, &utxo_count, &supply);

    const char *sync_raw = sync_state_name(sync_get_state());
    bool synced = (sync_get_state() == SYNC_AT_TIP);
    const char *sync_label = node_sync_label(sync_raw, synced);
    const char *sync_class = node_sync_class(sync_raw, synced);

    char height_s[20];
    format_node_height(height_s, sizeof(height_s), tip);

    char peers_s[16], mempool_s[16], utxo_s[16], supply_s[32];
    snprintf(peers_s, sizeof(peers_s), "%d", peers);
    snprintf(mempool_s, sizeof(mempool_s), "%d", mempool);
    snprintf(utxo_s, sizeof(utxo_s), "%d", utxo_count);
    snprintf(supply_s, sizeof(supply_s), "%.2f", (double)supply / 1e8);

    char diff_s[32] = "\xe2\x80\x94";
    format_node_difficulty(db, diff_s, sizeof(diff_s));

    char tor_section[2048] = "";
    render_node_tor_section(tor_section, sizeof(tor_section));

    char peer_table[8192];
    render_node_peer_table(db, peer_table, sizeof(peer_table));

    char asset_vault_section[WV_ASSET_VAULT_CARD] = "";
    render_node_asset_vault_section(asset_vault_section,
                                    sizeof(asset_vault_section));

    size_t off = wv_emit_header(r, max, "Node — Z23", "/wallet/node");

    struct template_var vars[] = {
        { "height",            height_s },
        { "peers",             peers_s },
        { "mempool",           mempool_s },
        { "difficulty",        diff_s },
        { "sync_class",        sync_class },
        { "sync_label",        sync_label },
        { "tor_section",       tor_section },
        { "asset_vault_section", asset_vault_section },
        { "peer_table",        peer_table },
        { "utxo_count",        utxo_s },
        { "supply",            supply_s },
        { "version",           msg_version_user_agent() },
    };
    off += template_render(TMPL_NODE_PAGE, vars,
        sizeof(vars) / sizeof(vars[0]), (char *)r + off, max - off);

    wv_emit_footer(r, max, &off);
    if (db) sqlite3_close(db);
    return off;
}

/* ── Router ─────────────────────────────────────────────────── */
