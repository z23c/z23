/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Native handlers for the slice-12 `zcode package` swarm leaves — the
 * authenticated package swarm's operator surface:
 *
 *   zcode package fetch    start (or resume) a swarm download of one
 *                          package root: `root` (64 hex) is identity;
 *                          optional `name` is a LOCAL library label from
 *                          the rebuildable store index (never ZNAM).
 *                          Against the live node-global engine when the
 *                          hosting node is running, otherwise a one-shot
 *                          engine over the datadir store persists the
 *                          resumable download record
 *                          (<datadir>/zcode/downloads/<root-hex>) for the
 *                          next hosting boot to resume
 *   zcode package peers    the live swarm's view of the peers advertising
 *                          one package root (tier, in-flight, verified
 *                          served/fetched bytes, allowance + offence
 *                          state, offer_expires_at=0 for a live ANNOUNCE
 *                          or its finite signed-offer Unix expiry) plus
 *                          THIS node's store-side possession:
 *                          complete, operator-pinned, public-serveable
 *                          (would_serve). Implicit input queries the selected
 *                          resident; explicit input datadir reads offline in
 *                          a separate process, or the matching resident.
 *                          Engine-down replies are
 *                          live:false with an empty peer list and still
 *                          report store facts, fail closed.
 *   zcode package offered  the live union of roots peers have ANNOUNCEd
 *                          this session (advertisers from the in-process
 *                          engine or its read-only daemon dumpstate,
 *                          have_local from the observed store). Engine-
 *                          down replies are live:false with an empty
 *                          list when no daemon answers — a successful read,
 *                          never a faked
 *                          catalog. Replica counts are never invented.
 *   zcode package pin      operator-pin a tracked package (PINS pool,
 *                          never evicted, never tier-gated)
 *   zcode package unpin    release an operator pin
 *   zcode package fastobj export  turn one VERIFIED zcl.fastobj.v1
 *                          compile cache into the store as a single
 *                          ordinary content.v2 carrier (the publish-here
 *                          half of the wire compile cache): deterministic
 *                          root, entry/byte counts, and the public-shape
 *                          verdict so the operator sees whether this node
 *                          would serve it
 *   zcode package fastobj admit   re-verify a carrier the store already
 *                          tracks and reconstruct the compile cache into
 *                          cache_dir (the consume-there half) in the
 *                          worker's own store-on-miss format. The swarm
 *                          fetch (zcode package fetch by root) moves the
 *                          carrier between nodes — never these leaves.
 *
 * LIVE VS ONE-SHOT (the same discipline as the publish branch): the CAS
 * bytes under <datadir>/zcode are the only package truth. fetch reads
 * the node-global engine (set by the boot glue when -packagehost=1) so a
 * running node downloads immediately; a one-shot CLI never fakes liveness
 * — it persists the download record and reports live:false, and the
 * engine's resume replay picks the record up at the next hosting boot.
 * The peers read separately forwards to the resident as described above.
 * Every rejection names the exact rule. */

#include "base/hex.h"
#include "base/log_macros.h"
#include "command/native_command.h"
#include "command/native_zcode_discovery.h"
#include "command/native_zcode_join.h"
#include "controllers/rpc_client.h"
#include "controllers/rpc_params.h"

#include "json/json.h"
#include "platform/time_compat.h"
#include "vcs/fastobj_carrier.h"
#include "vcs/package_index.h"
#include "vcs/package_public_shape.h"
#include "vcs/package_reward.h"
#include "vcs/package_service.h"
#include "vcs/package_store.h"
#include "vcs/package_swarm_node.h"
#include "vcs/package_swarm_status.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Render cap for peer rows (the LIST budget). */
#define ZW_MAX_PEERS 32u
#define ZW_DATADIR_MAX 4400u
#define ZW_SHELL_QUOTED_MAX (4u * ZW_DATADIR_MAX + 3u)

/* ── small input helpers (the native_zcode_* pattern) ───────────────── */

static const char *zw_input_str(const struct json_value *input,
                                const char *key)
{
    const struct json_value *v = json_get(input, key);
    return v ? json_get_str(v) : NULL;
}

static const char *zw_datadir(const struct zcl_command_request *request)
{
    const char *dd = zw_input_str(request->input, "datadir");
    if (dd && dd[0])
        return dd;
    dd = zcl_native_command_datadir();
    return (dd && dd[0]) ? dd : NULL;
}

/* Render one POSIX-shell argument. Single quotes preserve every byte except
 * NUL; an embedded quote becomes '\'' (close, escaped quote, reopen). */
static bool zw_shell_quote(const char *input, char *out, size_t out_cap)
{
    if (!input || !out || out_cap < 3)
        return false;
    size_t pos = 0;
    out[pos++] = '\'';
    for (const unsigned char *p = (const unsigned char *)input; *p; p++) {
        static const char escaped_quote[] = "'\\''";
        if (*p == '\'') {
            if (sizeof(escaped_quote) - 1u > out_cap - pos - 1u)
                return false;
            memcpy(out + pos, escaped_quote, sizeof(escaped_quote) - 1u);
            pos += sizeof(escaped_quote) - 1u;
        } else {
            if (pos + 2u > out_cap)
                return false;
            out[pos++] = (char)*p;
        }
    }
    if (pos + 2u > out_cap)
        return false;
    out[pos++] = '\'';
    out[pos] = '\0';
    return true;
}

static bool zw_zcode_dir(const struct zcl_command_request *request,
                         struct zcl_command_reply *reply,
                         const char *command, char out[4400])
{
    const char *datadir = zw_datadir(request);
    if (!datadir) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "MISSING_DATADIR",
                               "normalize", false, false,
                               "no datadir given (input datadir or --datadir)",
                               command);
        return false;
    }
    int n = snprintf(out, 4400, "%s/zcode", datadir);
    if (n < 0 || (size_t)n >= 4400) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "DATADIR_TOO_LONG",
                               "normalize", false, false,
                               "datadir path too long", datadir);
        return false;
    }
    return true;
}

/* Parse the required `root` input (64 lowercase hex). False with the
 * error body set on bad input. */
static bool zw_root(const struct zcl_command_request *request,
                    struct zcl_command_reply *reply, const char *command,
                    uint8_t out[32])
{
    const char *hex = zw_input_str(request->input, "root");
    if (!hex || !zcl_hex_decode(hex, out, 32)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "BAD_ROOT",
                               "normalize", false, false,
                               "root must be 64 lowercase hex chars (the "
                               "package root)", hex ? hex : "(missing)");
        return false;
    }
    (void)command;
    return true;
}

/* Look up a LOCAL library name in the rebuildable package index. False
 * with the error body set. */
static bool zw_resolve_fetch_name(struct zcl_command_reply *reply,
                                  const char *zcode_dir, const char *name,
                                  uint8_t from_name[32])
{
    struct vcs_package_index *index = vcs_package_index_build(zcode_dir);
    if (!index) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INTERNAL,
            "INDEX_OPEN", "normalize", false, false,
            "the local package index failed to rebuild", zcode_dir);
        return false;
    }
    const struct vcs_package_index_entry *found = NULL;
    bool ambiguous = false;
    for (size_t i = 0; i < vcs_package_index_count(index); i++) {
        const struct vcs_package_index_entry *e =
            vcs_package_index_at(index, i);
        if (!e || strcmp(e->name, name) != 0)
            continue;
        uint8_t candidate[32];
        if (!zcl_hex_decode_lower(e->package_root_hex, candidate, 32)) {
            vcs_package_index_free(index);
            zcl_command_reply_fail(
                reply, ZCL_COMMAND_STATUS_FAILED,
                ZCL_COMMAND_EXIT_INTERNAL, "BAD_ROOT", "normalize",
                false, false,
                "local library name maps to a non-hex package root",
                e->package_root_hex);
            return false;
        }
        if (!found) {
            memcpy(from_name, candidate, 32);
            found = e;
        } else if (memcmp(from_name, candidate, 32) != 0) {
            ambiguous = true;
            break;
        }
    }
    vcs_package_index_free(index);
    if (ambiguous) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "AMBIGUOUS_NAME", "normalize", false, false,
            "local library name maps to more than one package root",
            name);
        return false;
    }
    if (!found) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "UNKNOWN_NAME", "normalize", false, false,
            "no local library name matches (name is a store-index "
            "label, not ZNAM)", name);
        return false;
    }
    return true;
}

/* Resolve fetch identity: `root` (64 hex) and/or a LOCAL library `name`
 * from the rebuildable package index. Name is not ZNAM. False with the
 * error body set. */
static bool zw_resolve_fetch_root(const struct zcl_command_request *request,
                                  struct zcl_command_reply *reply,
                                  const char *zcode_dir, uint8_t out[32])
{
    const char *hex = zw_input_str(request->input, "root");
    const char *name = zw_input_str(request->input, "name");
    bool have_root = hex && hex[0];
    bool have_name = name && name[0];
    uint8_t from_root[32];
    uint8_t from_name[32];
    bool named = false;

    if (!have_root && !have_name) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "MISSING_ROOT_OR_NAME", "normalize", false, false,
            "supply root (64 hex package identity) or a local library name",
            "zcode.package.fetch");
        return false;
    }
    if (have_root && !zcl_hex_decode(hex, from_root, 32)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "BAD_ROOT",
                               "normalize", false, false,
                               "root must be 64 lowercase hex chars (the "
                               "package root)", hex);
        return false;
    }
    if (have_name) {
        if (!zw_resolve_fetch_name(reply, zcode_dir, name, from_name))
            return false;
        named = true;
    }
    if (have_root && named && memcmp(from_root, from_name, 32) != 0) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "NAME_ROOT_MISMATCH", "normalize", false, false,
            "name and root identify different 32-byte package roots",
            name);
        return false;
    }
    memcpy(out, named ? from_name : from_root, 32);
    return true;
}

/* Observe the datadir store without creating one as a READ side-effect
 * and without racing a resident daemon. Global handle first; otherwise
 * open only an already-present <datadir>/zcode. Implicit datadir with a
 * live cookie is the resident's store — a second recovery owner can
 * sweep CAS the daemon is writing. Explicit input datadir is the
 * offline/copy path. */
static struct vcs_package_store *zw_observe_store(
    const struct zcl_command_request *request, bool *own_out)
{
    if (own_out)
        *own_out = false;
    struct vcs_package_store *store = vcs_package_store_global();
    if (store)
        return store;
    const char *datadir = zw_datadir(request);
    if (!datadir || !datadir[0])
        return NULL;
    char zcode[4400];
    int n = snprintf(zcode, sizeof(zcode), "%s/zcode", datadir);
    if (n < 0 || (size_t)n >= sizeof(zcode) || access(zcode, F_OK) != 0)
        return NULL;
    if (!zw_input_str(request->input, "datadir")) {
        char cookie[4400];
        int cn = snprintf(cookie, sizeof(cookie), "%s/.cookie", datadir);
        if (cn > 0 && (size_t)cn < sizeof(cookie) &&
            access(cookie, F_OK) == 0)
            return NULL;
    }
    store = vcs_package_store_open(datadir, vcs_package_store_quota_bytes());
    if (!store) {
        LOG_ERROR("zcode.package.peers",
                  "package store failed to open under %s", zcode);
        return NULL;
    }
    if (own_out)
        *own_out = true;
    return store;
}

/* Store-side possession for one root. Missing store, untracked root, or
 * classify refusal all fail closed: would_serve is false and no replica
 * count is invented. */
static void zw_push_possession(struct json_value *obj,
                               struct vcs_package_store *store,
                               const uint8_t root[32],
                               struct vcs_package_store_status *snapshot)
{
    struct vcs_package_store_status st = {0};
    bool observed = false;
    bool tracked = false;
    bool complete = false;
    bool pinned = false;
    bool public_serveable = false;
    const char *shape =
        vcs_package_public_shape_string(VCS_PACKAGE_PUBLIC_REFUSED);
    const char *rule = "store-unobserved";
    int64_t present_bytes = 0;
    int64_t total_bytes = 0;

    if (store && root) {
        observed = true;
        if (vcs_package_store_package_status(store, root, &st) &&
            st.tracked) {
            tracked = true;
            complete = st.complete;
            pinned = st.pinned;
            present_bytes = (int64_t)st.present_bytes;
            total_bytes = (int64_t)st.total_bytes;
        }
        struct vcs_package_public_verdict verdict;
        memset(&verdict, 0, sizeof(verdict));
        enum vcs_package_public_shape ps =
            vcs_package_public_shape_classify(store, root, &verdict);
        public_serveable = ps != VCS_PACKAGE_PUBLIC_REFUSED;
        shape = vcs_package_public_shape_string(ps);
        rule = verdict.rule ? verdict.rule : "null-input";
    }

    if (snapshot)
        *snapshot = st;
    struct json_value local;
    json_init(&local);
    json_set_object(&local);
    (void)json_push_kv_bool(&local, "observed", observed);
    (void)json_push_kv_bool(&local, "tracked", tracked);
    (void)json_push_kv_bool(&local, "complete", complete);
    (void)json_push_kv_bool(&local, "pinned", pinned);
    (void)json_push_kv_bool(&local, "public_serveable", public_serveable);
    (void)json_push_kv_bool(&local, "would_serve",
                            tracked && complete && public_serveable);
    (void)json_push_kv_str(&local, "public_shape", shape);
    (void)json_push_kv_str(&local, "serve_rule", rule);
    (void)json_push_kv_int(&local, "present_bytes", present_bytes);
    (void)json_push_kv_int(&local, "total_bytes", total_bytes);
    (void)json_push_kv(obj, "possession", &local);
    json_free(&local);
}

static void zw_push_peer_transfer(struct json_value *row,
                                  const struct vcs_swarm_peer_info *p)
{
    struct json_value transfer;
    json_init(&transfer);
    json_set_object(&transfer);
    (void)json_push_kv_int(&transfer, "verified_bytes_served",
                           (int64_t)p->verified_served);
    (void)json_push_kv_int(&transfer, "verified_bytes_fetched",
                           (int64_t)p->verified_from);
    (void)json_push_kv(row, "transfer", &transfer);
    json_free(&transfer);
    (void)json_push_kv_int(row, "verified_bytes_served",
                           (int64_t)p->verified_served);
    (void)json_push_kv_int(row, "verified_bytes_received",
                           (int64_t)p->verified_from);
}

static bool zw_root_transfer_row(struct json_value *rows,
                                 const struct vcs_swarm_root_transfer *entry)
{
    struct json_value row;
    json_init(&row); json_set_object(&row);
    bool ok = json_push_kv_int(&row, "peer", (int64_t)entry->peer) &&
        json_push_kv_int(&row, "serialized_bytes_served", (int64_t)entry->serialized_bytes_served) &&
        json_push_kv_int(&row, "verified_bytes_fetched", (int64_t)entry->verified_bytes_fetched) &&
        json_push_back(rows, &row);
    json_free(&row);
    return ok;
}

static bool zw_push_root_transfers(struct zcl_command_reply *reply,
    struct vcs_swarm_engine *engine, const uint8_t root[32])
{
    struct vcs_swarm_root_transfer entries[ZW_MAX_PEERS];
    struct vcs_swarm_transfer_coverage coverage = {0};
    size_t count = engine ? vcs_swarm_engine_root_transfers(engine, root,
        entries, ZW_MAX_PEERS, &coverage) : 0;
    struct json_value observation, rows;
    json_init(&observation); json_set_object(&observation);
    json_init(&rows); json_set_array(&rows);
    bool ok = true;
    for (size_t i = 0; ok && i < count; i++) ok = zw_root_transfer_row(&rows, &entries[i]);
    ok = ok && json_push_kv_bool(&observation, "observed", engine != NULL) &&
        json_push_kv_int(&observation, "roots_per_peer", VCS_SWARM_TRANSFER_ROOTS_PER_PEER) &&
        json_push_kv_int(&observation, "live_peers", (int64_t)coverage.live_peers) &&
        json_push_kv_int(&observation, "matching_peers", (int64_t)coverage.matching_peers) &&
        json_push_kv_int(&observation, "evicted_root_entries", (int64_t)coverage.evicted_roots) &&
        json_push_kv_bool(&observation, "truncated", coverage.truncated) &&
        json_push_kv(&observation, "rows", &rows) &&
        json_push_kv_str(&observation, "note", "Live-session FIFO telemetry includes consumers without advertisements. Counters cover retained root intervals; missing rows are not zero-transfer evidence. Served bytes count serialized DATA, not delivery. Disconnected peers and evicted intervals are unavailable.") &&
        json_push_kv(&reply->data, "root_transfers", &observation);
    json_free(&rows); json_free(&observation);
    return ok;
}

/* ── zcode package fetch ────────────────────────────────────────────── */

/* Reply for a routed fetch that failed. Frees `routed`. */
static void zw_fetch_routed_refusal(struct zcl_command_reply *reply,
                                    struct json_value *routed,
                                    uint32_t records)
{
    /* Name the boundary that actually refused. Three unrelated facts
     * used to wear one coat here: nobody published a provider record,
     * the records name peers this node is not authenticated to right
     * now, or the routed carrier arrived and something further along
     * — the swarm fetch, the signed-release import — said no. Only
     * the first two are discovery, and each has a different next step
     * (wait, connect, change a policy rule, or stop retrying because
     * the carrier itself is wrong). A failed reply carries no data
     * object, so what the reader needs belongs in the message. */
    const char *route_code = json_get_str(json_get(routed, "code"));
    const char *route_error = json_get_str(json_get(routed, "error"));
    const char *fetch_result = json_get_str(
        json_get(routed, "fetch_result"));
    char detail[192];
    if (route_code && route_code[0]) {
        /* The node routed the root and then refused under its own
         * name. Pass that name through rather than blaming discovery
         * for a failure that happened after it succeeded. The routed
         * tree is freed before the reply is built, so the code must
         * be copied out first. */
        char code_copy[64];
        (void)snprintf(code_copy, sizeof(code_copy), "%s", route_code);
        bool transient = strcmp(code_copy, "FETCH_REFUSED") == 0;
        (void)snprintf(detail, sizeof(detail),
                       "%s: %s (fetch=%s, %lu provider record(s))",
                       code_copy,
                       route_error ? route_error : "no reason given",
                       fetch_result ? fetch_result : "none",
                       (unsigned long)records);
        json_free(routed);
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_BLOCKED,
            transient ? ZCL_COMMAND_EXIT_TRANSIENT
                      : ZCL_COMMAND_EXIT_BLOCKED,
            code_copy, "fetch", transient, false, detail,
            "zcode.package.fetch");
        return;
    }
    (void)snprintf(
        detail, sizeof(detail),
        "no authenticated DHT provider routed the root: "
        "records=%lu authenticated=%lld denied=%lld pending=%lld",
        (unsigned long)records,
        (long long)json_get_int(
            json_get(routed, "authenticated_providers")),
        (long long)json_get_int(json_get(routed, "policy_denied")),
        (long long)json_get_int(
            json_get(routed, "reachability_pending")));
    json_free(routed);
    zcl_command_reply_fail(
        reply, ZCL_COMMAND_STATUS_BLOCKED,
        ZCL_COMMAND_EXIT_TRANSIENT, "PROVIDER_DISCOVERY_FAILED",
        "discover", true, false, detail, "zcode.package.fetch");
}

/* Route the exact root through the running node's provider discovery and
 * reply with the outcome. */
static void zw_fetch_via_provider(const struct zcl_command_request *request,
                                  struct zcl_command_reply *reply,
                                  const uint8_t root[32],
                                  const char *namespace_name)
{
    struct json_value selector, routed;
    json_init(&selector);
    json_init(&routed);
    json_set_object(&selector);
    char root_hex[65];
    zcl_hex_encode(root, 32, root_hex);
    bool selector_ok =
        json_push_kv_str(&selector, "kind", "provider") &&
        json_push_kv_str(&selector, "namespace", namespace_name) &&
        json_push_kv_str(&selector, "transport_root", root_hex);
    const struct json_value *maximum =
        json_get(request->input, "maximum_bytes");
    if (selector_ok && maximum)
        selector_ok = maximum->type == JSON_INT &&
            json_push_kv_int(&selector, "maximum_bytes",
                             json_get_int(maximum));
    uint32_t records = 0;
    bool routed_ok = selector_ok &&
        zcl_native_zcode_provider_discover_and_route(
            &selector, &routed, &records);
    json_free(&selector);
    if (!routed_ok) {
        zw_fetch_routed_refusal(reply, &routed, records);
        return;
    }
    json_copy(&reply->data, &routed);
    json_free(&routed);
    (void)json_push_kv_str(&reply->data, "transport_root", root_hex);
    if (strcmp(namespace_name, "zclassic23.package") != 0)
        (void)json_push_kv_str(&reply->data, "package_root", root_hex);
    (void)json_push_kv_bool(&reply->data, "live", true);
    (void)json_push_kv_int(&reply->data, "provider_records", records);
}

/* Open the datadir store and service book and build the one-shot engine.
 * NULL with the error body set on failure. */
static struct vcs_swarm_engine *zw_fetch_open_oneshot(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply, const char *zcode_dir,
    struct vcs_package_store **store_out, struct vcs_service_book **book_out)
{
    struct vcs_package_store *store = vcs_package_store_open(
        zw_datadir(request), vcs_package_store_quota_bytes());
    if (!store) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "NO_STORE",
                               "execute", false, false,
                               "the package store failed to open",
                               zcode_dir);
        return NULL;
    }
    struct vcs_service_book *book = vcs_service_book_load(zcode_dir);
    struct vcs_swarm_engine *engine =
        vcs_swarm_engine_create(store, book, zcode_dir, NULL, NULL);
    if (!engine) {
        vcs_service_book_free(book);
        vcs_package_store_close(store);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "ENGINE",
                               "execute", false, false,
                               "the swarm engine failed to initialize",
                               zcode_dir);
        return NULL;
    }
    *store_out = store;
    *book_out = book;
    return engine;
}

static const char *zw_fetch_refusal_code(enum vcs_swarm_fetch_result r)
{
    const char *code = "FETCH_REFUSED";
    if (r == VCS_SWARM_FETCH_NO_STORE)
        code = "NO_STORE";
    else if (r == VCS_SWARM_FETCH_FULL)
        code = "DOWNLOAD_SLOTS_FULL";
    else if (r == VCS_SWARM_FETCH_RECORD_IO)
        code = "RECORD_IO";
    else if (r == VCS_SWARM_FETCH_BAD_INPUT)
        code = "BAD_ROOT";
    return code;
}

static bool zw_download_observation(struct zcl_command_reply *reply, bool observed,
                                    const struct vcs_swarm_download_status *st)
{
    if (!observed || vcs_swarm_download_push_json(&reply->data, st)) return true;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
        "DOWNLOAD_OBSERVATION_FAILED", "serialize", true, false,
        "cannot render package download observation", "download");
    return false;
}

static void zw_fetch_push_result(struct zcl_command_reply *reply,
                                 const uint8_t root[32], bool live,
                                 enum vcs_swarm_fetch_result r,
                                 const struct vcs_swarm_download_status *st,
                                 bool have_status)
{
    char hex[65];
    zcl_hex_encode(root, 32, hex);
    (void)json_push_kv_str(&reply->data, "transport_root", hex);
    (void)json_push_kv_str(&reply->data, "package_root", hex);
    (void)json_push_kv_bool(&reply->data, "live", live);
    (void)json_push_kv_bool(&reply->data, "already_complete",
                            r == VCS_SWARM_FETCH_ALREADY_COMPLETE);
    (void)json_push_kv_str(
        &reply->data, "result", vcs_swarm_fetch_result_string(r));
    (void)zw_download_observation(reply, have_status, st);
}

static void zw_fetch_push_inert_note(const struct zcl_command_request *request,
                                     struct zcl_command_reply *reply)
{
    /* The record is inert until a hosting node loads it. Name `z23 join`
     * (or the restart, once this process is already hosting) instead of
     * reciting `-packagehost=1` as the next boot action. */
    struct zcl_zcode_join_posture join;
    char note[ZW_SHELL_QUOTED_MAX + 1200u];
    char quoted_dd[ZW_SHELL_QUOTED_MAX];
    const char *dd = zw_datadir(request);
    bool have_quoted_dd = dd && dd[0] &&
        zw_shell_quote(dd, quoted_dd, sizeof(quoted_dd));
    if (!zcl_zcode_join_posture_fill(&join))
        join.package_hosting = false;
    int n;
    if (join.package_hosting)
        n = snprintf(
            note, sizeof(note),
            "no live hosting engine: the resumable download record is "
            "persisted under <datadir>/zcode/downloads; "
            "systemctl --user restart z23-node so the live engine "
            "resumes it (manifest-first, then chunks rarest-first from "
            "the peers advertising the root)");
    else if (have_quoted_dd)
        n = snprintf(
            note, sizeof(note),
            "no live hosting engine: the resumable download record is "
            "persisted under <datadir>/zcode/downloads; run "
            "z23 join -datadir=%s then restart so the live engine "
            "resumes it (manifest-first, then chunks rarest-first from "
            "the peers advertising the root)",
            quoted_dd);
    else
        n = snprintf(
            note, sizeof(note),
            "no live hosting engine: the resumable download record is "
            "persisted under <datadir>/zcode/downloads; run z23 join "
            "then restart so the live engine resumes it "
            "(manifest-first, then chunks rarest-first from the peers "
            "advertising the root)");
    if (n < 0 || (size_t)n >= sizeof(note))
        (void)snprintf(note, sizeof(note),
                       "no live hosting engine: run z23 join then restart");
    (void)json_push_kv_str(&reply->data, "note", note);
}

void zcl_native_handle_zcode_package_fetch(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
    char zcode_dir[4400];
    if (!zw_zcode_dir(request, reply, "zcode.package.fetch", zcode_dir))
        return;
    uint8_t root[32];
    if (!zw_resolve_fetch_root(request, reply, zcode_dir, root))
        return;
    /* Live engine first: a running hosting node downloads immediately. */
    struct vcs_swarm_engine *engine = vcs_swarm_engine_global();
    bool live = engine != NULL;

    /* A command process cannot share the daemon's node-global engine. When
     * the operator supplies a DHT namespace, route the exact root through
     * the running node: provider discovery selects authenticated live peers
     * and the daemon starts the bounded swarm fetch in-process. */
    const char *namespace_name = zw_input_str(request->input, "namespace");
    if (!live && namespace_name && namespace_name[0]) {
        zw_fetch_via_provider(request, reply, root, namespace_name);
        return;
    }

    /* One-shot fallback: open the datadir store + service book and build
     * a temporary engine whose ONLY lasting effect is the persisted,
     * resumable download record (the engine replays <zcode_dir>/
     * downloads at creation, so the next hosting boot resumes it). */
    struct vcs_package_store *store = NULL;
    struct vcs_service_book *book = NULL;
    if (!live) {
        engine = zw_fetch_open_oneshot(request, reply, zcode_dir, &store,
                                       &book);
        if (!engine)
            return;
    }

    int64_t day = (int64_t)platform_time_wall_unix() / 86400;
    const struct json_value *dv = json_get(request->input, "day");
    if (dv)
        day = json_get_int(dv);
    uint64_t now = (uint64_t)platform_time_wall_unix();
    enum vcs_swarm_fetch_result r =
        vcs_swarm_engine_fetch(engine, root, day, now);

    struct vcs_swarm_download_status st;
    memset(&st, 0, sizeof(st));
    bool have_status = vcs_swarm_engine_download_status(engine, root, &st);

    if (!live) {
        vcs_swarm_engine_free(engine);
        vcs_service_book_free(book);
        vcs_package_store_close(store);
    }

    if (r != VCS_SWARM_FETCH_OK && r != VCS_SWARM_FETCH_ALREADY_COMPLETE) {
        const char *code = zw_fetch_refusal_code(r);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, code, "execute",
                               false, true,
                               vcs_swarm_fetch_result_string(r),
                               "zcode.package.fetch");
        return;
    }

    zw_fetch_push_result(reply, root, live, r, &st, have_status);
    if (!live)
        zw_fetch_push_inert_note(request, reply);
}

/* ── zcode package peers ────────────────────────────────────────────── */

static bool zw_peers_field(const struct json_value *obj, const char *key, enum json_type type)
{
    const struct json_value *v = json_get(obj, key);
    return v && v->type == type;
}
static bool zw_peers_possession_valid(const struct json_value *p)
{
    static const char *const flags[] = {"observed", "tracked", "complete", "pinned", "public_serveable", "would_serve"};
    if (!p || p->type != JSON_OBJ) return false;
    for (size_t i = 0; i < sizeof(flags)/sizeof(flags[0]); ++i)
        if (!zw_peers_field(p, flags[i], JSON_BOOL)) return false;
    return zw_peers_field(p, "public_shape", JSON_STR) && zw_peers_field(p, "serve_rule", JSON_STR) &&
        zw_peers_field(p, "present_bytes", JSON_INT) && zw_peers_field(p, "total_bytes", JSON_INT);
}
static bool zw_peers_row_valid(const struct json_value *p)
{
    const struct json_value *transfer = json_get(p, "transfer");
    return p && p->type == JSON_OBJ && zw_peers_field(p, "peer", JSON_INT) &&
        zw_peers_field(p, "session_key", JSON_STR) && zw_peers_field(p, "tier", JSON_STR) &&
        zw_peers_field(p, "inflight", JSON_INT) &&
        zw_peers_field(p, "allowance_exhausted", JSON_BOOL) &&
        zw_peers_field(p, "offence_total", JSON_INT) && transfer && transfer->type == JSON_OBJ &&
        zw_peers_field(transfer, "verified_bytes_served", JSON_INT) &&
        zw_peers_field(transfer, "verified_bytes_fetched", JSON_INT) &&
        zw_peers_field(p, "verified_bytes_served", JSON_INT) &&
        zw_peers_field(p, "verified_bytes_received", JSON_INT);
}
static bool zw_peers_optional_expiry_valid(const struct json_value *p)
{
    const struct json_value *expiry = json_get(p, "offer_expires_at");
    return !expiry || expiry->type == JSON_INT;
}
static bool zw_peers_rows_valid(const struct json_value *rows)
{
    if (!rows || rows->type != JSON_ARR || json_size(rows) > ZW_MAX_PEERS) return false;
    for (size_t i = 0; i < json_size(rows); ++i) {
        const struct json_value *row = json_at(rows, i);
        if (!zw_peers_row_valid(row) || !zw_peers_optional_expiry_valid(row)) return false;
    }
    return true;
}
static bool zw_root_transfer_nonnegative(const struct json_value *value, const char *key)
{
    const struct json_value *field = json_get(value, key);
    return field && field->type == JSON_INT && json_get_int(field) >= 0;
}

static bool zw_root_transfer_counts_valid(const struct json_value *value, size_t rows)
{
    static const char *const integers[] = {"roots_per_peer", "live_peers", "matching_peers", "evicted_root_entries"};
    for (size_t i = 0; i < sizeof(integers) / sizeof(integers[0]); i++)
        if (!zw_root_transfer_nonnegative(value, integers[i])) return false;
    int64_t live = json_get_int(json_get(value, "live_peers"));
    int64_t matching = json_get_int(json_get(value, "matching_peers"));
    int64_t evicted = json_get_int(json_get(value, "evicted_root_entries"));
    return json_get_int(json_get(value, "roots_per_peer")) == VCS_SWARM_TRANSFER_ROOTS_PER_PEER &&
        live <= VCS_SWARM_MAX_PEERS && matching <= live && rows <= (size_t)matching &&
        evicted <= live * UINT32_MAX &&
        json_get_bool(json_get(value, "truncated")) == (rows < (size_t)matching) &&
        (json_get_bool(json_get(value, "observed")) || live == 0);
}

static bool zw_root_transfer_row_valid(const struct json_value *row)
{
    return zw_root_transfer_nonnegative(row, "peer") && json_get_int(json_get(row, "peer")) > 0 &&
        zw_root_transfer_nonnegative(row, "serialized_bytes_served") &&
        zw_root_transfer_nonnegative(row, "verified_bytes_fetched") &&
        (json_get_int(json_get(row, "serialized_bytes_served")) > 0 ||
         json_get_int(json_get(row, "verified_bytes_fetched")) > 0);
}

static bool zw_root_transfers_valid(const struct json_value *data)
{
    const struct json_value *value = json_get(data, "root_transfers");
    if (!value) return true; /* Older resident: no root-specific observation. */
    const struct json_value *rows = json_get(value, "rows");
    if (!zw_peers_field(value, "observed", JSON_BOOL) ||
        !zw_peers_field(value, "truncated", JSON_BOOL) || !rows ||
        rows->type != JSON_ARR || json_size(rows) > ZW_MAX_PEERS ||
        !zw_root_transfer_counts_valid(value, json_size(rows))) return false;
    for (size_t i = 0; i < json_size(rows); i++)
        if (!zw_root_transfer_row_valid(json_at(rows, i))) return false;
    return true;
}

static bool zw_announce_intent_valid(const struct json_value *data)
{
    const struct json_value *value = json_get(data, "announce_intent");
    if (!value) return true; /* Legacy resident: this observation is unknown. */
    const char *scope = json_get_str(json_get(value, "scope"));
    if (value->type != JSON_OBJ || !scope || strcmp(scope, "local_store_handle") ||
        !zw_peers_field(value, "observed", JSON_BOOL) ||
        !zw_peers_field(value, "note", JSON_STR)) return false;
    const struct json_value *pending = json_get(value, "pending");
    return json_get_bool(json_get(value, "observed"))
        ? pending && pending->type == JSON_BOOL : pending == NULL;
}

static bool zw_served_valid(const struct json_value *data)
{
    const struct json_value *count = json_get(data, "served_count");
    if (!count) return true; /* Older resident: no completion observation. */
    const char *peer = json_get_str(json_get(data, "last_served_peer"));
    int64_t n = count->type == JSON_INT ? json_get_int(count) : -1;
    int64_t at = json_get_int(json_get(data, "last_served_at"));
    return n >= 0 && peer && at >= 0 &&
        zw_root_transfer_nonnegative(data, "last_served_bytes") &&
        zw_root_transfer_nonnegative(data, "served_receipts_evicted") &&
        (n ? strlen(peer) == 16 && at > 0 : !*peer && at == 0);
}

static bool zw_peers_data_valid(const struct json_value *data, const char *root)
{
    const char *actual = data ? json_get_str(json_get(data, "package_root")) : NULL;
    const struct json_value *rows = data ? json_get(data, "peers") : NULL;
    return data && data->type == JSON_OBJ && actual && !strcmp(actual, root) &&
        zw_peers_field(data, "live", JSON_BOOL) && zw_peers_field(data, "peer_count", JSON_INT) &&
        zw_peers_field(data, "peers_truncated", JSON_BOOL) && zw_peers_rows_valid(rows) &&
        json_get_int(json_get(data, "peer_count")) == (int64_t)json_size(rows) &&
        zw_peers_possession_valid(json_get(data, "possession")) && zw_root_transfers_valid(data) &&
        zw_announce_intent_valid(data) && zw_served_valid(data);
}
static void zw_peers_refusal(struct zcl_command_reply *reply, const struct json_value *body, bool parsed)
{
    const char *code = parsed ? json_get_str(json_get(body, "code")) : NULL;
    const char *phase = parsed ? json_get_str(json_get(body, "phase")) : NULL;
    const char *message = parsed ? json_get_str(json_get(body, "message")) : NULL;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
        code && code[0] ? code : "PEERS_UNAVAILABLE", phase && phase[0] ? phase : "execute",
        true, false, message && message[0] ? message : "resident peer observation unavailable or malformed", "zcode.package.peers");
}
static bool zw_peers_remote(const struct zcl_command_request *request, struct zcl_command_reply *reply, const char *root)
{
    struct rpc_arg_builder args; rpc_arg_builder_init(&args);
    rpc_arg_builder_push_value(&args, request->input);
    char *params = rpc_arg_builder_to_json(&args);
    zcl_native_bridge_ensure_rpc();
    char *raw = params ? node_rpc_call("zcode_package_peers", params) : NULL;
    free(params);
    struct json_value body; json_init(&body);
    bool parsed = raw && json_read(&body, raw, strlen(raw)) && body.type == JSON_OBJ;
    free(raw);
    const struct json_value *ok = json_get(&body, "ok"), *data = json_get(&body, "data");
    bool valid = parsed && ok && ok->type == JSON_BOOL && json_get_bool(ok) && zw_peers_data_valid(data, root);
    if (valid) { json_free(&reply->data); json_init(&reply->data); valid = json_copy_checked(&reply->data, data) && zw_peers_data_valid(&reply->data, root); }
    if (!valid) zw_peers_refusal(reply, &body, parsed);
    json_free(&body);
    return valid;
}
static bool zw_push_announce_intent(struct zcl_command_reply *reply,
    const struct vcs_package_store_status *snapshot)
{
    struct json_value intent;
    json_init(&intent);
    json_set_object(&intent);
    bool ok = json_push_kv_bool(&intent, "observed", snapshot->announce_pending_observed) &&
        json_push_kv_str(&intent, "scope", "local_store_handle") &&
        (!snapshot->announce_pending_observed ||
         json_push_kv_bool(&intent, "pending", snapshot->announce_pending)) &&
        json_push_kv_str(&intent, "note",
            "Transient intent in this process; not evidence of delivery or receiver acknowledgement.") &&
        json_push_kv(&reply->data, "announce_intent", &intent);
    json_free(&intent);
    return ok;
}

static bool zw_push_served(struct zcl_command_reply *reply,
    struct vcs_swarm_engine *engine, const uint8_t root[32])
{
    struct vcs_swarm_served_status served;
    memset(&served, 0, sizeof(served));
    if (engine) (void)vcs_swarm_engine_served_status(engine, root, &served);
    char peer[17] = {0};
    if (served.served_count) zcl_hex_encode(served.last_served_peer, 8, peer);
    return json_push_kv_int(&reply->data, "served_count", (int64_t)served.served_count) &&
        json_push_kv_str(&reply->data, "last_served_peer", peer) &&
        json_push_kv_int(&reply->data, "last_served_at", (int64_t)served.last_served_at) &&
        json_push_kv_int(&reply->data, "last_served_bytes", (int64_t)served.last_served_bytes) &&
        json_push_kv_int(&reply->data, "served_receipts_evicted", (int64_t)served.evicted);
}

static bool zw_peers_observe(const struct zcl_command_request *request,
    struct zcl_command_reply *reply, struct vcs_swarm_engine *engine,
    const uint8_t root[32])
{
    bool own_store = false;
    struct vcs_package_store *store = zw_observe_store(request, &own_store);
    struct vcs_package_store_status snapshot = {0};
    zw_push_possession(&reply->data, store, root, &snapshot);
    bool intent_ok = zw_push_announce_intent(reply, &snapshot);
    bool served_ok = zw_push_served(reply, engine, root);
    if (own_store) vcs_package_store_close(store);
    if (!intent_ok || !served_ok) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "OBSERVATION_ALLOC_FAILED", "serialize", true, false,
            "cannot serialize local package observations", "zcode.package.peers");
        return false;
    }
    if (zw_push_root_transfers(reply, engine, root)) return true;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
        "ROOT_TRANSFERS_ALLOC_FAILED", "serialize", true, false,
        "cannot serialize root-specific transfer observations", "zcode.package.peers");
    return false;
}

static void zw_peers_local(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
    uint8_t root[32];
    if (!zw_root(request, reply, "zcode.package.peers", root))
        return;

    char hex[65];
    zcl_hex_encode(root, 32, hex);
    (void)json_push_kv_str(&reply->data, "package_root", hex);

    struct vcs_swarm_engine *engine = vcs_swarm_engine_global();
    bool live = engine != NULL;
    (void)json_push_kv_bool(&reply->data, "live", live);

    if (!zw_peers_observe(request, reply, engine, root)) return;

    if (!live) {
        struct json_value rows;
        json_init(&rows);
        json_set_array(&rows);
        (void)json_push_kv(&reply->data, "peers", &rows);
        json_free(&rows);
        (void)json_push_kv_int(&reply->data, "peer_count", 0);
        (void)json_push_kv_bool(&reply->data, "peers_truncated", false);
        {
            /* Session-scoped peer facts need a live engine. Name `z23 join`
             * (or the restart, once this process is already hosting) instead
             * of reciting `-packagehost=1` as the way to wire it. */
            struct zcl_zcode_join_posture join;
            char note[ZW_SHELL_QUOTED_MAX + 1200u];
            char quoted_dd[ZW_SHELL_QUOTED_MAX];
            const char *dd = zw_datadir(request);
            bool have_quoted_dd = dd && dd[0] &&
                zw_shell_quote(dd, quoted_dd, sizeof(quoted_dd));
            if (!zcl_zcode_join_posture_fill(&join))
                join.package_hosting = false;
            int n;
            if (join.package_hosting)
                n = snprintf(
                    note, sizeof(note),
                    "no live hosting engine on this process; "
                    "systemctl --user restart z23-node wires it. "
                    "peer facts are session-scoped and never persisted, so a "
                    "one-shot CLI has none to report. possession is "
                    "store-side and is still reported; missing store facts "
                    "fail closed and replica counts are never invented");
            else if (have_quoted_dd)
                n = snprintf(
                    note, sizeof(note),
                    "no live hosting engine on this process; run "
                    "z23 join -datadir=%s then restart to wire it. "
                    "peer facts are session-scoped and never persisted, so a "
                    "one-shot CLI has none to report. possession is "
                    "store-side and is still reported; missing store facts "
                    "fail closed and replica counts are never invented",
                    quoted_dd);
            else
                n = snprintf(
                    note, sizeof(note),
                    "no live hosting engine on this process; run z23 join "
                    "then restart to wire it. peer facts are session-scoped "
                    "and never persisted, so a one-shot CLI has none to "
                    "report. possession is store-side and is still reported; "
                    "missing store facts fail closed and replica counts are "
                    "never invented");
            if (n < 0 || (size_t)n >= sizeof(note))
                (void)snprintf(
                    note, sizeof(note),
                    "no live hosting engine: run z23 join then restart");
            (void)json_push_kv_str(&reply->data, "note", note);
        }
        return;
    }

    struct vcs_swarm_download_status st;
    memset(&st, 0, sizeof(st));
    bool observed = vcs_swarm_engine_download_status(engine, root, &st);
    if (!zw_download_observation(reply, observed, &st)) return;

    struct vcs_swarm_peer_info infos[ZW_MAX_PEERS];
    size_t count = vcs_swarm_engine_peers_for(engine, root, infos,
                                              ZW_MAX_PEERS);
    struct json_value rows;
    json_init(&rows);
    json_set_array(&rows);
    for (size_t i = 0; i < count; i++) {
        const struct vcs_swarm_peer_info *p = &infos[i];
        char key_hex[67];
        zcl_hex_encode(p->key, 33, key_hex);
        struct json_value row;
        json_init(&row);
        json_set_object(&row);
        (void)json_push_kv_int(&row, "peer", (int64_t)p->peer);
        (void)json_push_kv_str(&row, "session_key", key_hex);
        (void)json_push_kv_str(&row, "tier", vcs_policy_tier_string(p->tier));
        (void)json_push_kv_int(&row, "inflight", (int64_t)p->inflight);
        (void)json_push_kv_int(&row, "offer_expires_at",
                               (int64_t)p->offer_expires_at);
        zw_push_peer_transfer(&row, p);
        (void)json_push_kv_bool(&row, "allowance_exhausted",
                                p->allowance_exhausted);
        (void)json_push_kv_int(&row, "offence_total",
                               (int64_t)p->offence_total);
        (void)json_push_back(&rows, &row);
        json_free(&row);
    }
    (void)json_push_kv(&reply->data, "peers", &rows);
    json_free(&rows);
    (void)json_push_kv_int(&reply->data, "peer_count", (int64_t)count);
    (void)json_push_kv_bool(&reply->data, "peers_truncated",
                            count == ZW_MAX_PEERS);
    (void)json_push_kv_str(
        &reply->data, "note",
        "session_key is the LOCAL transport pseudo-key (0x02 || "
        "SHA3-256(domain || host identity)) — it scopes the service book "
        "to a transport session and is NOT a contributor identity");
}

void zcl_native_handle_zcode_package_peers(const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!request || !reply) return;
    const char *datadir = zw_input_str(request->input, "datadir");
    struct vcs_package_store *store = vcs_package_store_global();
    if (datadir && (store || vcs_swarm_engine_global())) {
        char path[4400];
        int n = snprintf(path, sizeof(path), "%s/zcode", datadir);
        const char *resident = store ? vcs_package_store_root_dir(store) : NULL;
        if (!resident || n <= 0 || (size_t)n >= sizeof(path) || strcmp(path, resident)) {
            zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "DATADIR_CONFLICT", "validate", false, false,
                "the requested datadir differs from the resident package store; query it in a separate process",
                "zcode.package.peers");
            return;
        }
    }
    if (!datadir && !store && !vcs_swarm_engine_global()) {
        uint8_t root[32]; char hex[65];
        if (!zw_root(request, reply, "zcode.package.peers", root)) return;
        zcl_hex_encode(root, 32, hex);
        (void)zw_peers_remote(request, reply, hex);
        return;
    }
    zw_peers_local(request, reply);
}

/* ── zcode package offered ──────────────────────────────────────────── */

/* True, with the error body set, when the manifests path exists and is
 * not a directory. */
static bool zw_offered_manifests_blocked(const char *datadir,
                                         struct zcl_command_reply *reply)
{
    if (datadir && datadir[0]) {
        char manifests[4400];
        int n = snprintf(manifests, sizeof(manifests), "%s/zcode/manifests",
                         datadir);
        struct stat st;
        if (n > 0 && (size_t)n < sizeof(manifests) &&
            stat(manifests, &st) == 0 && !S_ISDIR(st.st_mode)) {
            zcl_command_reply_fail(
                reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                "STORE_UNREADABLE", "execute", false, false,
                "package manifests path exists and is not enumerable",
                manifests);
            return true;
        }
    }
    return false;
}

static size_t zw_offered_peer_count(struct vcs_swarm_engine *engine,
                                    bool remote_status_read,
                                    const struct json_value *remote_status)
{
    uint64_t peer_ids[VCS_SWARM_MAX_PEERS];
    return engine ? vcs_swarm_engine_peer_ids(
                        engine, peer_ids, VCS_SWARM_MAX_PEERS)
                  : remote_status_read
                      ? (size_t)json_get_int(json_get(
                            remote_status, "peer_count"))
                      : 0;
}

/* Copy one remote advertised item into `row`. False to skip the item. */
static bool zw_offered_remote_row(const struct json_value *item,
                                  struct vcs_swarm_advertised *row)
{
    const char *root = item ? json_get_str(json_get(item, "root")) : NULL;
    int64_t advertisers = item
        ? json_get_int(json_get(item, "advertisers")) : 0;
    if (!root || strlen(root) != 64u || advertisers <= 0 ||
        advertisers > UINT32_MAX ||
        !zcl_hex_decode_lower(root, row->root, sizeof(row->root)))
        return false;
    row->advertisers = (uint32_t)advertisers;
    return true;
}

static size_t zw_offered_remote_rows(const struct json_value *remote_status,
                                     struct vcs_swarm_advertised *rows,
                                     bool *truncated)
{
    const struct json_value *advertised =
        json_get(remote_status, "advertised");
    size_t seen = advertised && advertised->type == JSON_ARR
        ? json_size(advertised) : 0;
    size_t n = 0;
    *truncated = seen > VCS_SWARM_MAX_LOCAL_ANNOUNCES;
    if (seen > VCS_SWARM_MAX_LOCAL_ANNOUNCES)
        seen = VCS_SWARM_MAX_LOCAL_ANNOUNCES;
    for (size_t i = 0; i < seen; i++) {
        if (zw_offered_remote_row(json_at(advertised, i), &rows[n]))
            n++;
    }
    return n;
}

static size_t zw_offered_gather(struct vcs_swarm_engine *engine,
                                const struct json_value *remote_status,
                                struct vcs_swarm_advertised *rows,
                                bool *truncated)
{
    size_t n = 0;
    if (engine) {
        n = vcs_swarm_engine_advertised(
            engine, rows, VCS_SWARM_MAX_LOCAL_ANNOUNCES + 1u);
    } else {
        n = zw_offered_remote_rows(remote_status, rows, truncated);
    }
    if (n > VCS_SWARM_MAX_LOCAL_ANNOUNCES) {
        *truncated = true;
        n = VCS_SWARM_MAX_LOCAL_ANNOUNCES;
    }
    return n;
}

static void zw_offered_push_row(struct json_value *items,
                                struct vcs_package_store *store,
                                struct vcs_swarm_advertised *src,
                                const char *hex)
{
    bool have_local = false;
    if (store) {
        struct vcs_package_store_status st;
        memset(&st, 0, sizeof(st));
        if (vcs_package_store_package_status(store, src->root, &st) &&
            st.tracked && st.complete)
            have_local = true;
    }

    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    (void)json_push_kv_str(&row, "root", hex);
    (void)json_push_kv_int(&row, "advertisers",
                           (int64_t)src->advertisers);
    (void)json_push_kv_bool(&row, "have_local", have_local);
    (void)json_push_back(items, &row);
    json_free(&row);
}

static void zw_offered_push_rows(const struct zcl_command_request *request,
                                 struct vcs_swarm_advertised *rows, size_t n,
                                 struct json_value *items, char *first_root)
{
    bool own_store = false;
    struct vcs_package_store *store =
        zw_observe_store(request, &own_store);
    for (size_t i = 0; i < n; i++) {
        char hex[65];
        zcl_hex_encode(rows[i].root, 32, hex);
        if (i == 0)
            memcpy(first_root, hex, 65u);
        zw_offered_push_row(items, store, &rows[i], hex);
    }
    if (own_store)
        vcs_package_store_close(store);
}

/* The next-step hint: the offline branch names how to join or restart; the
 * live branches name the next peer or the next fetch. */
static void zw_offered_next_command(char *next, size_t cap, bool live,
                                    size_t peer_count, size_t offered,
                                    const char *first_root,
                                    const char *datadir,
                                    const struct zcl_zcode_join_posture *join)
{
    if (!live) {
        char quoted_dd[ZW_SHELL_QUOTED_MAX];
        bool have_quoted_dd = datadir && datadir[0] &&
            zw_shell_quote(datadir, quoted_dd, sizeof(quoted_dd));
        int wn;
        if (join->package_hosting && have_quoted_dd)
            wn = snprintf(next, cap,
                          "systemctl --user restart z23-node, then "
                          "z23 zcode package offered -datadir=%s",
                          quoted_dd);
        else if (join->package_hosting)
            wn = snprintf(next, cap, "%s", join->offline_next_command);
        else if (have_quoted_dd)
            wn = snprintf(next, cap, "z23 join -datadir=%s", quoted_dd);
        else
            wn = snprintf(next, cap, "z23 join");
        if (wn < 0 || (size_t)wn >= cap)
            (void)snprintf(next, cap, "%s", join->offline_next_command);
    } else if (peer_count == 0) {
        (void)snprintf(next, cap, "wait for an eligible NODE_ZCL23 peer");
    } else if (offered == 0) {
        (void)snprintf(
            next, cap,
            "wait for ANNOUNCE / z23 zcode package peers "
            "--input='{\"root\":\"<64hex>\"}'");
    } else {
        (void)snprintf(
            next, cap,
            "z23 zcode package fetch --input='{\"root\":\"%s\"}'",
            first_root);
    }
}

void zcl_native_handle_zcode_package_offered(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;

    const char *datadir = zw_datadir(request);
    if (zw_offered_manifests_blocked(datadir, reply))
        return;

    struct vcs_swarm_engine *engine = vcs_swarm_engine_global();
    struct json_value remote_status;
    bool remote_status_read = false;
    if (!engine)
        remote_status_read =
            zcl_native_zcode_swarm_status_read(&remote_status);
    bool live = engine != NULL ||
        (remote_status_read &&
         json_get_bool_or(&remote_status, "enabled", false) &&
         json_get_bool_or(&remote_status, "present", false));
    size_t peer_count =
        zw_offered_peer_count(engine, remote_status_read, &remote_status);
    (void)json_push_kv_bool(&reply->data, "live", live);
    (void)json_push_kv_int(&reply->data, "peer_count",
                           (int64_t)peer_count);
    (void)json_push_kv_bool(&reply->data, "serving_ready",
                            live && peer_count > 0);
    struct zcl_zcode_join_posture join;
    if (!zcl_zcode_join_posture_fill(&join) ||
        !zcl_zcode_join_posture_push_json(&reply->data, &join)) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "JOIN_POSTURE_FAILED", "status", false, false,
            "the Commons join posture could not be rendered",
            "zcode.package.offered");
        return;
    }

    struct json_value items;
    json_init(&items);
    json_set_array(&items);

    size_t offered = 0;
    bool truncated = false;
    char first_root[65];
    first_root[0] = '\0';

    if (live) {
        struct vcs_swarm_advertised rows[VCS_SWARM_MAX_LOCAL_ANNOUNCES + 1u];
        size_t n = zw_offered_gather(engine, &remote_status, rows, &truncated);
        zw_offered_push_rows(request, rows, n, &items, first_root);
        offered = n;
    }
    if (remote_status_read)
        json_free(&remote_status);

    (void)json_push_kv_int(&reply->data, "offered_count", (int64_t)offered);
    (void)json_push_kv(&reply->data, "items", &items);
    json_free(&items);
    (void)json_push_kv_bool(&reply->data, "truncated", truncated);

    char next[ZW_SHELL_QUOTED_MAX + 384u];
    zw_offered_next_command(next, sizeof(next), live, peer_count, offered,
                            first_root, datadir, &join);
    (void)json_push_kv_str(&reply->data, "next_command", next);
}

/* ── zcode package pin / unpin ──────────────────────────────────────── */

/* True when `datadir` is set and a `.cookie` path exists under it. */
static bool zw_resident_cookie_present(const char *datadir)
{
    if (!datadir)
        return false;
    char cookie[4400];
    int n = snprintf(cookie, sizeof(cookie), "%s/.cookie", datadir);
    return n > 0 && (size_t)n < sizeof(cookie) && access(cookie, F_OK) == 0;
}

/* Relay the resident's RPC reply into `reply`. Frees `raw`. */
static void zw_resident_reply(struct zcl_command_reply *reply, char *raw,
                              const char *command, const char *unreadable,
                              const char *refused_code,
                              const char *refused_text)
{
    struct json_value body;
    json_init(&body);
    bool parsed = json_read(&body, raw, strlen(raw)) &&
                  body.type == JSON_OBJ;
    free(raw);
    if (!parsed) {
        json_free(&body);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "BAD_RPC_BODY",
                               "serialize", false, false, unreadable,
                               command);
        return;
    }
    const struct json_value *data = json_get(&body, "data");
    if (json_get_bool_or(&body, "ok", false) && data &&
        data->type == JSON_OBJ) {
        json_free(&reply->data);
        json_init(&reply->data);
        json_copy(&reply->data, data);
        json_free(&body);
        return;
    }
    const char *code = json_get_str(json_get(&body, "code"));
    const char *phase = json_get_str(json_get(&body, "phase"));
    const char *message = json_get_str(json_get(&body, "message"));
    zcl_command_reply_fail(
        reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
        code && code[0] ? code : refused_code,
        phase && phase[0] ? phase : "execute",
        json_get_bool_or(&body, "retryable", false),
        json_get_bool_or(&body, "mutated", false),
        message && message[0] ? message : refused_text,
        command);
    json_free(&body);
}

/* Mode must be exactly plan or commit. False with the error body set. */
static bool zw_pin_mode_ok(struct zcl_command_reply *reply, const char *mode,
                           const char *command)
{
    if (!mode || (strcmp(mode, "plan") != 0 && strcmp(mode, "commit") != 0)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "INVALID_MODE",
                               "normalize", false, false,
                               "mode must be exactly plan or commit", command);
        return false;
    }
    return true;
}

/* The store this pin works on, or NULL with the error body set. */
static struct vcs_package_store *zw_pin_open_store(
    const struct zcl_command_request *request, struct zcl_command_reply *reply,
    struct vcs_package_store *resident_store, const char *zcode_dir,
    bool *own_store)
{
    /* A live daemon owns one store and may be writing CAS temp files while
     * this status/plan runs. Borrow that handle for the node's implicit
     * datadir; opening a second recovery owner over the same files can sweep
     * or GC state that belongs to the live engine. Explicit offline datadirs
     * retain the one-shot owned-store path. */
    struct vcs_package_store *store =
        zw_input_str(request->input, "datadir")
            ? NULL : resident_store;
    if (!store) {
        store = vcs_package_store_open(
            zw_datadir(request), vcs_package_store_quota_bytes());
        *own_store = true;
    }
    if (!store) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "NO_STORE",
                               "execute", false, false,
                               "the package store failed to open", zcode_dir);
    }
    return store;
}

/* Check a commit's canonical plan_token against the plan. False with the
 * error body set and an owned store closed. */
static bool zw_pin_plan_token_ok(const struct zcl_command_request *request,
                                 struct zcl_command_reply *reply,
                                 const char *command,
                                 struct vcs_package_store *store,
                                 bool own_store, const uint8_t root[32],
                                 const uint8_t token[32])
{
    uint8_t supplied[32];
    const char *supplied_hex = zw_input_str(request->input, "plan_token");
    if (!supplied_hex || strlen(supplied_hex) != 64 ||
        !zcl_hex_decode_lower(supplied_hex, supplied, 32)) {
        if (own_store) vcs_package_store_close(store);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID,
                               "INVALID_PLAN_TOKEN", "commit", false,
                               false, "commit requires canonical plan_token",
                               command);
        return false;
    }
    uint8_t difference = 0;
    for (size_t i = 0; i < 32; i++)
        difference |= supplied[i] ^ token[i];
    if (difference) {
        if (own_store) vcs_package_store_close(store);
        char root_hex[65], next_input[160];
        zcl_hex_encode(root, 32, root_hex);
        (void)snprintf(next_input, sizeof(next_input),
                       "{\"root\":\"%s\",\"mode\":\"plan\"}", root_hex);
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "STALE_PLAN", "commit", true, false,
            "pin-relevant package state changed after plan; run zcode "
            "package pin mode=plan again",
            command);
        (void)zcl_command_reply_add_next(
            reply, "zcode.package.pin", next_input,
            "re-observe the exact pin plan");
        return false;
    }
    return true;
}

static void zw_pin_store_fail(struct zcl_command_reply *reply,
                              enum vcs_package_store_result r,
                              const char *command)
{
    const char *code = "STORE_IO";
    if (r == VCS_PACKAGE_STORE_ERR_UNKNOWN_PACKAGE)
        code = "UNKNOWN_PACKAGE";
    else if (r == VCS_PACKAGE_STORE_ERR_QUOTA)
        code = "PINS_POOL_FULL";
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "execute",
                           false, true,
                           vcs_package_store_result_string(r), command);
}

static void zw_pin_push_result(struct zcl_command_reply *reply,
                               const char *mode, bool pinned,
                               const uint8_t root[32], const uint8_t token[32],
                               const struct vcs_package_store_status *st,
                               bool have_status,
                               enum vcs_package_store_result r)
{
    char hex[65];
    char token_hex[65];
    zcl_hex_encode(root, 32, hex);
    zcl_hex_encode(token, 32, token_hex);
    (void)json_push_kv_str(&reply->data, "package_root", hex);
    (void)json_push_kv_str(&reply->data, "mode", mode);
    (void)json_push_kv_str(&reply->data, "plan_token", token_hex);
    (void)json_push_kv_bool(&reply->data, "committed",
                            strcmp(mode, "commit") == 0);
    (void)json_push_kv_bool(&reply->data, "pinned",
                            strcmp(mode, "commit") == 0 ? pinned : st->pinned);
    (void)json_push_kv_str(&reply->data, "result",
                           vcs_package_store_result_string(r));
    if (have_status) {
        struct json_value sj;
        json_init(&sj);
        json_set_object(&sj);
        (void)json_push_kv_bool(&sj, "tracked", st->tracked);
        (void)json_push_kv_bool(&sj, "pinned", st->pinned);
        (void)json_push_kv_bool(&sj, "complete", st->complete);
        (void)json_push_kv_str(&sj, "pool",
                               vcs_package_store_pool_string(st->pool));
        (void)json_push_kv_int(&sj, "present_bytes",
                               (int64_t)st->present_bytes);
        (void)json_push_kv_int(&sj, "total_bytes", (int64_t)st->total_bytes);
        (void)json_push_kv(&reply->data, "package", &sj);
        json_free(&sj);
    }
    (void)json_push_kv_str(
        &reply->data, "note",
        "operator pins are never tier-gated and the PINS pool is never "
        "evicted; contributor-requested pins (pin-allowance-exceeded, "
        "vcs_policy_check_pin) are a separate, earned allowance");
}

/* The one-shot CLI must never open the resident's package store: open runs
 * recovery + orphan GC and a second process can race the daemon between its
 * manifest and CAS writes. Route implicit-datadir pin work to the resident.
 * An explicit input datadir remains the deliberate offline/copy path. */
static bool zw_pin_via_resident(const struct zcl_command_request *request,
                                struct zcl_command_reply *reply, bool pinned,
                                const char *command)
{
    if (zw_input_str(request->input, "datadir") ||
        vcs_package_store_global())
        return false;
    const char *datadir = zw_datadir(request);
    if (!zw_resident_cookie_present(datadir))
        return false;

    struct rpc_arg_builder args;
    rpc_arg_builder_init(&args);
    rpc_arg_builder_push_value(&args, request->input);
    char *params = rpc_arg_builder_to_json(&args);
    zcl_native_bridge_ensure_rpc();
    char *raw = params ? node_rpc_call(
        pinned ? "zcode_package_pin" : "zcode_package_unpin", params) : NULL;
    free(params);
    if (!raw)
        return false; /* the exclusive store lock makes fallback fail safe */

    zw_resident_reply(reply, raw, command,
                      "resident returned an unreadable pin response",
                      "PIN_RPC_REFUSED", "resident refused pin operation");
    return true;
}

static void zw_handle_pin(const struct zcl_command_request *request,
                          struct zcl_command_reply *reply, bool pinned,
                          const char *command)
{
    if (!request || !reply)
        return;
    char zcode_dir[4400];
    struct vcs_package_store *resident_store = vcs_package_store_global();
    if (resident_store) {
        (void)snprintf(zcode_dir, sizeof(zcode_dir), "%s",
                       "resident-package-store");
    } else if (!zw_zcode_dir(request, reply, command, zcode_dir)) {
        return;
    }
    uint8_t root[32];
    if (!zw_root(request, reply, command, root))
        return;
    const char *mode = zw_input_str(request->input, "mode");
    if (!zw_pin_mode_ok(reply, mode, command))
        return;
    if (zw_pin_via_resident(request, reply, pinned, command))
        return;

    bool own_store = false;
    struct vcs_package_store *store = zw_pin_open_store(
        request, reply, resident_store, zcode_dir, &own_store);
    if (!store)
        return;
    struct vcs_package_store_status st;
    uint8_t token[32];
    bool have_status = vcs_package_store_pin_plan(
        store, root, pinned, &st, token);
    if (!have_status) {
        if (own_store) vcs_package_store_close(store);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "UNKNOWN_PACKAGE",
                               "plan", false, true,
                               "package root is not tracked", command);
        return;
    }
    enum vcs_package_store_result r = VCS_PACKAGE_STORE_OK;
    if (strcmp(mode, "commit") == 0) {
        if (!zw_pin_plan_token_ok(request, reply, command, store, own_store,
                                  root, token))
            return;
        r = vcs_package_store_pin(store, root, pinned);
        memset(&st, 0, sizeof(st));
        have_status = vcs_package_store_package_status(store, root, &st);
    }
    if (own_store) vcs_package_store_close(store);

    if (r != VCS_PACKAGE_STORE_OK) {
        zw_pin_store_fail(reply, r, command);
        return;
    }

    zw_pin_push_result(reply, mode, pinned, root, token, &st, have_status, r);
}

void zcl_native_handle_zcode_package_pin(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    zw_handle_pin(request, reply, true, "zcode.package.pin");
}

void zcl_native_handle_zcode_package_unpin(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    zw_handle_pin(request, reply, false, "zcode.package.unpin");
}

/* ── zcode package fastobj export / admit ───────────────────────────── */

/* One shared stats render: the carrier counts are the operator's proof
 * of what moved, in the same vocabulary the lib reports. */
static void zw_push_carrier_stats(struct json_value *obj,
                                  const struct vcs_fastobj_carrier_stats *st)
{
    (void)json_push_kv_int(obj, "entries", (int64_t)st->entries);
    (void)json_push_kv_int(obj, "object_bytes", (int64_t)st->object_bytes);
    (void)json_push_kv_int(obj, "files", (int64_t)st->files);
    (void)json_push_kv_int(obj, "chunks", (int64_t)st->chunks);
    (void)json_push_kv_int(obj, "total_bytes", (int64_t)st->total_bytes);
}

/* The resident datadir this export may route to, or NULL when the input
 * names a different datadir or none resolves. */
static const char *zw_export_resident_datadir(
    const struct zcl_command_request *request)
{
    const char *input_dd = zw_input_str(request->input, "datadir");
    const char *cli_dd = zcl_native_command_datadir();
    if (input_dd && input_dd[0]) {
        if (!cli_dd || !cli_dd[0] || strcmp(input_dd, cli_dd) != 0)
            return NULL;
    }
    const char *datadir = input_dd && input_dd[0] ? input_dd : cli_dd;
    if (!datadir || !datadir[0])
        return NULL;
    return datadir;
}

/* The export writes the store, and a serving engine answers wants from
 * the in-memory table of ITS store object. A one-shot CLI export opens a
 * second handle and the bytes land on disk where the resident never
 * looks — it would refuse the very root its own record advertises, as
 * "not-tracked", until restart. Route the export to the resident (same
 * rule as pin): no store in this process, a live cookie at the target
 * datadir, and the input datadir — if any — is that same datadir rather
 * than a deliberate offline copy. The forwarded input drops datadir; the
 * resident contributes its own. */
static bool zw_export_via_resident(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply,
                                   const char *cache_dir)
{
    if (vcs_package_store_global())
        return false;
    const char *datadir = zw_export_resident_datadir(request);
    if (!zw_resident_cookie_present(datadir))
        return false;

    struct json_value fwd;
    json_init(&fwd);
    json_set_object(&fwd);
    (void)json_push_kv_str(&fwd, "cache_dir", cache_dir);
    struct rpc_arg_builder args;
    rpc_arg_builder_init(&args);
    rpc_arg_builder_push_value(&args, &fwd);
    char *params = rpc_arg_builder_to_json(&args);
    json_free(&fwd);
    zcl_native_bridge_ensure_rpc();
    char *raw = params ? node_rpc_call(
        "zcode_package_fastobj_export", params) : NULL;
    free(params);
    if (!raw)
        return false; /* the exclusive store lock makes fallback fail safe */

    zw_resident_reply(reply, raw, "zcode.package.fastobj.export",
                      "resident returned an unreadable export response",
                      "EXPORT_RPC_REFUSED", "resident refused carrier export");
    return true;
}

/* The store directory a fastobj export writes to. False with the error
 * body set. */
static bool zw_fastobj_export_dir(const struct zcl_command_request *request,
                                  struct zcl_command_reply *reply,
                                  struct vcs_package_store *resident,
                                  const char *command, char *zcode_dir,
                                  size_t cap)
{
    /* A resident handler already owns its store directory; only a one-shot
     * CLI (or an explicit offline datadir) must spell it out — the bridge
     * datadir context does not exist inside the daemon. */
    if (resident) {
        const char *root_dir = vcs_package_store_root_dir(resident);
        (void)snprintf(zcode_dir, cap, "%s",
                       root_dir && root_dir[0] ? root_dir
                                               : "resident-package-store");
        return true;
    }
    return zw_zcode_dir(request, reply, command, zcode_dir);
}

/* The store a fastobj export writes through, or NULL with the error body
 * set. */
static struct vcs_package_store *zw_fastobj_export_store(
    const struct zcl_command_request *request, struct zcl_command_reply *reply,
    struct vcs_package_store *resident, const char *zcode_dir, bool *own_store)
{
    /* The publish-commit store rule: writes go through the resident
     * handle when it owns exactly this <datadir>/zcode — a running host
     * answers from that object, not from the bytes on disk, so publishing
     * through a second handle would leave its engine announcing a root it
     * cannot send until restart. Any other datadir keeps the one-shot
     * owned-store path (which may create the store). */
    const char *resident_root = vcs_package_store_root_dir(resident);
    *own_store = !(resident_root && strcmp(resident_root, zcode_dir) == 0);
    struct vcs_package_store *store = *own_store
        ? vcs_package_store_open(zw_datadir(request),
                                 vcs_package_store_quota_bytes())
        : resident;
    if (!store) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "NO_STORE",
                               "execute", false, false,
                               "the package store failed to open", zcode_dir);
    }
    return store;
}

void zcl_native_handle_zcode_package_fastobj_export(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
    static const char *const command = "zcode.package.fastobj.export";
    struct vcs_package_store *resident = vcs_package_store_global();
    char zcode_dir[4400];
    if (!zw_fastobj_export_dir(request, reply, resident, command, zcode_dir,
                               sizeof(zcode_dir)))
        return;
    const char *cache_dir = zw_input_str(request->input, "cache_dir");
    if (!cache_dir || !cache_dir[0]) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "MISSING_CACHE_DIR",
                               "normalize", false, false,
                               "cache_dir is required (the zcl.fastobj.v1 "
                               "compile-cache directory to export)",
                               command);
        return;
    }
    if (zw_export_via_resident(request, reply, cache_dir))
        return;

    bool own_store = false;
    struct vcs_package_store *store = zw_fastobj_export_store(
        request, reply, resident, zcode_dir, &own_store);
    if (!store)
        return;

    uint8_t root[32];
    struct vcs_fastobj_carrier_stats stats;
    char err[256] = "";
    bool ok = vcs_fastobj_carrier_export(cache_dir, store, root, &stats, err,
                                         sizeof(err));
    if (ok) {
        /* The operator's real question after publish-here: would this
         * node hand the carrier to a stranger? Render the same possession
         * block the peers leaf renders — one classifier, one vocabulary;
         * a refused shape is an honest verdict, never an error. */
        zw_push_possession(&reply->data, store, root, NULL);
    }
    if (own_store)
        vcs_package_store_close(store);
    if (!ok) {
        /* The lib refuses the WHOLE cache before any store write when an
         * entry fails verification; a mid-store failure leaves resumable
         * staging (the store never shows a partial package complete). */
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID,
                               "CARRIER_EXPORT_REFUSED", "verify", true, true,
                               err[0] ? err : "the cache refused export",
                               command);
        return;
    }

    char hex[65];
    zcl_hex_encode(root, 32, hex);
    (void)json_push_kv_str(&reply->data, "package_root", hex);
    (void)json_push_kv_str(&reply->data, "cache_dir", cache_dir);
    (void)json_push_kv_str(&reply->data, "carrier_prefix",
                           VCS_FASTOBJ_CARRIER_PREFIX);
    zw_push_carrier_stats(&reply->data, &stats);
    char pin_input[160];
    if (snprintf(pin_input, sizeof(pin_input),
                 "{\"root\":\"%s\",\"mode\":\"plan\"}", hex) > 0)
        (void)zcl_command_reply_add_next(
            reply, "zcode.package.pin", pin_input,
            "protect the carrier from eviction (the PINS pool is never "
            "evicted; the carrier itself lands in the evictable pool)");
    (void)json_push_kv_str(
        &reply->data, "note",
        "the carrier is an ORDINARY content.v2 package: cross-node "
        "transport is not this leaf (fetch the root with 'zcode package "
        "fetch' on the receiving node, then 'zcode package fastobj "
        "admit'); nothing was compiled, linked, executed or announced "
        "here, and possession.public_shape says whether this node would "
        "serve it publicly");
}

/* Read the carrier's package root into `root`. False with the error body
 * set. */
static bool zw_admit_decode_root(const struct zcl_command_request *request,
                                 struct zcl_command_reply *reply,
                                 uint8_t root[32])
{
    /* package_root is the documented field; root stays accepted because
     * every sibling leaf (and fetch's own reply) spells it that way. */
    const char *hex = zw_input_str(request->input, "package_root");
    if (!hex || !hex[0])
        hex = zw_input_str(request->input, "root");
    if (!hex || !zcl_hex_decode(hex, root, 32)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "BAD_ROOT",
                               "normalize", false, false,
                               "package_root must be 64 lowercase hex chars "
                               "(the carrier's package root)",
                               hex ? hex : "(missing)");
        return false;
    }
    return true;
}

/* The store admit reads from, or NULL when none is available. */
static struct vcs_package_store *zw_admit_open_store(
    const struct zcl_command_request *request, const char *zcode_dir,
    bool *own_store)
{
    /* The observe rule (the peers leaf): admit only READS the store — the
     * cache is what it writes — so it never creates <datadir>/zcode as a
     * read side-effect and never opens a second recovery owner behind a
     * live daemon's cookie. An explicit input datadir is the deliberate
     * offline/copy path and must already hold the carrier. When the
     * in-process resident owns exactly this store, borrowing its handle is
     * the only safe read — a second open of the same root would contend
     * with it on the store's own process lock. */
    struct vcs_package_store *store = NULL;
    struct vcs_package_store *resident = vcs_package_store_global();
    const char *resident_root = vcs_package_store_root_dir(resident);
    if (resident_root && strcmp(resident_root, zcode_dir) == 0) {
        store = resident;
    } else if (zw_input_str(request->input, "datadir")) {
        if (access(zcode_dir, F_OK) == 0) {
            store = vcs_package_store_open(
                zw_datadir(request), vcs_package_store_quota_bytes());
            *own_store = store != NULL;
        }
    } else {
        store = zw_observe_store(request, own_store);
    }
    return store;
}

void zcl_native_handle_zcode_package_fastobj_admit(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
    static const char *const command = "zcode.package.fastobj.admit";
    uint8_t root[32];
    if (!zw_admit_decode_root(request, reply, root))
        return;
    const char *cache_dir = zw_input_str(request->input, "cache_dir");
    if (!cache_dir || !cache_dir[0]) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "MISSING_CACHE_DIR",
                               "normalize", false, false,
                               "cache_dir is required (the compile cache to "
                               "reconstruct; it is created on demand)",
                               command);
        return;
    }
    char zcode_dir[4400];
    if (!zw_zcode_dir(request, reply, command, zcode_dir))
        return;

    bool own_store = false;
    struct vcs_package_store *store =
        zw_admit_open_store(request, zcode_dir, &own_store);
    if (!store) {
        zcl_command_reply_fail(
            reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
            "NO_STORE", "execute", false, false,
            "no package store to admit from (fetch the carrier root first: "
            "'zcode package fetch --input={\"root\":\"<64hex>\"}')",
            zcode_dir);
        return;
    }

    struct vcs_package_store_status st;
    memset(&st, 0, sizeof(st));
    if (!vcs_package_store_package_status(store, root, &st) || !st.tracked) {
        if (own_store)
            vcs_package_store_close(store);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "UNKNOWN_PACKAGE",
                               "execute", false, false,
                               "package root is not tracked by this store "
                               "(fetch it first: 'zcode package fetch')",
                               command);
        return;
    }

    struct vcs_fastobj_carrier_stats stats;
    char err[256] = "";
    bool ok = vcs_fastobj_carrier_admit(cache_dir, store, root, &stats, err,
                                        sizeof(err));
    if (own_store)
        vcs_package_store_close(store);
    if (!ok) {
        /* Admit writes entries as it verifies them, so a refusal can hold
         * a verified prefix — every landed entry was fully re-checked, and
         * the divergent entry itself never landed. */
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID,
                               "CARRIER_ADMIT_REFUSED", "verify", true, true,
                               err[0] ? err : "the carrier refused admit",
                               command);
        return;
    }

    /* hex aliases the request's input string; render into a local buffer
     * rather than mutating the caller's JSON. */
    char root_hex[65];
    zcl_hex_encode(root, 32, root_hex);
    (void)json_push_kv_str(&reply->data, "package_root", root_hex);
    (void)json_push_kv_str(&reply->data, "cache_dir", cache_dir);
    (void)json_push_kv_str(&reply->data, "carrier_prefix",
                           VCS_FASTOBJ_CARRIER_PREFIX);
    zw_push_carrier_stats(&reply->data, &stats);
    (void)json_push_kv_str(
        &reply->data, "note",
        "every entry re-verified (manifest re-rooted, chunks re-hashed, "
        "sidecar + key + object SHA3 re-checked) and landed in the "
        "confined build worker's own store-on-miss format, so its hit path "
        "re-verifies imported bytes unchanged; nothing was compiled, "
        "linked, executed or installed here. Cross-node transport happened "
        "before this leaf: 'zcode package fetch' by this root");
}
