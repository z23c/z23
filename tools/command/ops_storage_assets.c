/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: ops.storage.assets.* native command handlers (ingest, verify,
 *          status, record-peer, materialize) over ~/.z23/assets.
 */

#include "command/ops_storage_assets_priv.h"
#include "command/ops_storage_assets_swarm.h"

#include "base/hex.h"
#include "platform/directory_compat.h"
#include "platform/path_compat.h"
#include "platform/time_compat.h"
#include "util/path_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool av_write_manifest_doc(struct zcl_command_reply *reply,
                                  const char *vault, const char *collection,
                                  const char *merkle_hex,
                                  const struct av_catalog *cat)
{
    struct json_value doc, files_arr;
    json_init(&doc);
    json_set_object(&doc);
    json_init(&files_arr);
    json_set_array(&files_arr);
    bool ok = json_push_kv_str(&doc, "schema", "z23.asset_vault.manifest.v1") &&
              json_push_kv_str(&doc, "collection", collection) &&
              json_push_kv_str(&doc, "merkle_root", merkle_hex) &&
              json_push_kv_int(&doc, "file_count", (int64_t)cat->count) &&
              json_push_kv_int(&doc, "total_bytes", (int64_t)cat->total_bytes) &&
              json_push_kv_int(&doc, "created_at", platform_time_wall_unix());
    for (size_t i = 0; ok && i < cat->count; i++) {
        char sha_hex[65];
        zcl_hex_encode(cat->items[i].sha3, 32, sha_hex);
        struct json_value row;
        json_init(&row);
        json_set_object(&row);
        ok = json_push_kv_str(&row, "path", cat->items[i].rel_path) &&
             json_push_kv_str(&row, "sha3", sha_hex) &&
             json_push_kv_int(&row, "bytes", (int64_t)cat->items[i].bytes) &&
             json_push_back(&files_arr, &row);
        json_free(&row);
    }
    char mdir[AV_PATH_CAP], mpath[AV_PATH_CAP], leaf[AV_NAME_MAX + 16];
    snprintf(leaf, sizeof(leaf), "%s.json", collection);
    ok = ok && json_push_kv(&doc, "files", &files_arr) &&
         zcl_path_join(mdir, sizeof(mdir), vault, "manifests") &&
         zcl_path_join(mpath, sizeof(mpath), mdir, leaf) &&
         av_write_atomic_json(reply, mdir, mpath, &doc);
    json_free(&files_arr);
    json_free(&doc);
    return ok;
}

static bool av_write_optional_out(struct zcl_command_reply *reply,
                                  const char *out_path,
                                  const struct json_value *doc)
{
    if (!out_path)
        return true;
    const char *f = strrchr(out_path, '/');
    const char *b = strrchr(out_path, '\\');
    const char *sep = (!f || (b && b > f)) ? b : f;
    char odir[AV_PATH_CAP];
    if (!sep || sep == out_path || (size_t)(sep - out_path) >= sizeof(odir))
        return false;
    memcpy(odir, out_path, (size_t)(sep - out_path));
    odir[sep - out_path] = '\0';
    return platform_directory_ensure(odir, 0700) &&
           av_write_atomic_json(reply, odir, out_path, doc);
}

static void av_push_peer_array(struct json_value *arr,
                               const struct av_peer_summary *peers,
                               size_t peer_count)
{
    for (size_t i = 0; i < peer_count; i++) {
        struct json_value prow;
        json_init(&prow);
        json_set_object(&prow);
        (void)json_push_kv_str(&prow, "peer", peers[i].peer);
        (void)json_push_kv_str(&prow, "host", peers[i].host);
        (void)json_push_kv_int(&prow, "updated_at", peers[i].updated_at);
        (void)json_push_kv_int(&prow, "collections", (int64_t)peers[i].col_count);
        (void)json_push_back(arr, &prow);
        json_free(&prow);
    }
}

static size_t av_project_status_cols(const struct av_col_summary *cols,
                                     size_t col_count,
                                     const struct av_peer_summary *peers,
                                     size_t peer_count, int64_t min_replicas,
                                     struct json_value *col_arr,
                                     struct json_value *under_arr)
{
    size_t under_count = 0;
    for (size_t i = 0; i < col_count; i++) {
        struct json_value holders, row;
        json_init(&holders);
        json_set_array(&holders);
        size_t replicas =
            av_count_col_replicas(&cols[i], peers, peer_count, &holders);
        json_init(&row);
        json_set_object(&row);
        (void)json_push_kv_str(&row, "collection", cols[i].name);
        (void)json_push_kv_str(&row, "merkle_root", cols[i].merkle_hex);
        (void)json_push_kv_int(&row, "file_count", (int64_t)cols[i].file_count);
        (void)json_push_kv_int(&row, "total_bytes", (int64_t)cols[i].total_bytes);
        (void)json_push_kv_bool(&row, "local_valid", cols[i].valid);
        (void)json_push_kv_int(&row, "replicas", (int64_t)replicas);
        (void)json_push_kv(&row, "verified_peers", &holders);
        (void)json_push_back(col_arr, &row);
        json_free(&row);
        json_free(&holders);
        if ((int64_t)replicas < min_replicas || !cols[i].valid) {
            under_count++;
            struct json_value u;
            json_init(&u);
            json_set_str(&u, cols[i].name);
            (void)json_push_back(under_arr, &u);
            json_free(&u);
        }
    }
    return under_count;
}

static size_t av_build_peer_cols(const struct av_col_summary *cols,
                                 size_t col_count, struct json_value *cols_arr,
                                 uint64_t *bytes_out)
{
    size_t valid_cols = 0;
    *bytes_out = 0;
    for (size_t i = 0; i < col_count; i++) {
        if (!cols[i].valid || !av_add_bytes_checked(bytes_out, cols[i].total_bytes))
            continue;
        valid_cols++;
        struct json_value row;
        json_init(&row);
        json_set_object(&row);
        (void)json_push_kv_str(&row, "collection", cols[i].name);
        (void)json_push_kv_str(&row, "merkle_root", cols[i].merkle_hex);
        (void)json_push_kv_int(&row, "file_count", (int64_t)cols[i].file_count);
        (void)json_push_kv_int(&row, "total_bytes", (int64_t)cols[i].total_bytes);
        (void)json_push_back(cols_arr, &row);
        json_free(&row);
    }
    return valid_cols;
}

static bool av_commit_peer_receipt(struct zcl_command_reply *reply,
                                   const char *vault, const char *peer,
                                   const char *host, const char *endpoint,
                                   const char *out_path,
                                   int64_t now, const struct json_value *cols_arr,
                                   char *ppath, size_t ppath_cap)
{
    struct json_value doc;
    json_init(&doc);
    json_set_object(&doc);
    char pdir[AV_PATH_CAP], leaf[AV_NAME_MAX + 16];
    snprintf(leaf, sizeof(leaf), "%s.json", peer);
    bool ok = json_push_kv_str(&doc, "schema", "z23.asset_vault.peer.v1") &&
              json_push_kv_str(&doc, "peer", peer) &&
              json_push_kv_str(&doc, "host", host ? host : "") &&
              (!endpoint || json_push_kv_str(&doc, "endpoint", endpoint)) &&
              json_push_kv_int(&doc, "updated_at", now) &&
              json_push_kv(&doc, "collections", cols_arr) &&
              zcl_path_join(pdir, sizeof(pdir), vault, "peers") &&
              zcl_path_join(ppath, ppath_cap, pdir, leaf) &&
              av_write_atomic_json(reply, pdir, ppath, &doc) &&
              av_write_optional_out(reply, out_path, &doc);
    json_free(&doc);
    return ok;
}

void zcl_native_handle_ops_storage_assets_ingest(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const struct json_value *input = request ? request->input : NULL;
    const char *collection = av_opt_str(input, "collection");
    const char *source = av_opt_str(input, "source");
    char vault[AV_PATH_CAP];
    if (!collection || !av_valid_ident(collection)) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_INVALID,
                       "ASSET_VAULT_BAD_COLLECTION", "validate",
                       "collection must be 1..64 safe ASCII chars [a-zA-Z0-9._-]",
                       "collection");
        return;
    }
    if (!source || !platform_path_is_absolute(source) ||
        platform_directory_probe_real(source) != PLATFORM_DIRECTORY_PROBE_OK) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_INVALID,
                       "ASSET_VAULT_BAD_SOURCE", "validate",
                       "source must be an existing absolute non-symlink directory",
                       "source");
        return;
    }
    uint8_t *buf = av_resolve_vault(input, vault, sizeof(vault), NULL) &&
                           av_ensure_dirs(vault)
                       ? zcl_reply_alloc(reply, AV_CHUNK_BYTES, "av.chunk")
                       : NULL;
    if (!buf) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_VAULT_INIT_FAILED",
                       "prepare", "Cannot initialize asset vault or buffer",
                       "vault");
        return;
    }
    struct av_catalog cat = {0};
    uint8_t merkle[32];
    if (!av_walk_ingest(reply, vault, source, "", 0, buf, AV_CHUNK_BYTES, &cat)) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_VAULT_INGEST_FAILED",
                       "execute", "Failed while hashing or storing asset blobs",
                       source);
        return;
    }
    if (cat.count > 1)
        qsort(cat.items, cat.count, sizeof(*cat.items), av_entry_cmp);
    char merkle_hex[65];
    if (!av_compute_merkle(reply, cat.items, cat.count, merkle)) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_VAULT_MERKLE_FAILED",
                       "execute", "Failed to compute blobmerkle SHA3-256 root",
                       collection);
        return;
    }
    zcl_hex_encode(merkle, 32, merkle_hex);
    if (!av_write_manifest_doc(reply, vault, collection, merkle_hex, &cat)) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED,
                       "ASSET_VAULT_MANIFEST_WRITE_FAILED", "commit",
                       "Failed to atomically write collection manifest",
                       collection);
        return;
    }
    (void)json_push_kv_str(&reply->data, "vault", vault);
    (void)json_push_kv_str(&reply->data, "collection", collection);
    (void)json_push_kv_str(&reply->data, "merkle_root", merkle_hex);
    (void)json_push_kv_int(&reply->data, "file_count", (int64_t)cat.count);
    (void)json_push_kv_int(&reply->data, "total_bytes", (int64_t)cat.total_bytes);
    (void)json_push_kv_int(&reply->data, "new_blobs", (int64_t)cat.new_blobs);
    (void)json_push_kv_int(&reply->data, "reused_blobs", (int64_t)cat.reused_blobs);
    (void)json_push_kv_int(&reply->data, "stored_bytes", (int64_t)cat.stored_bytes);
    (void)json_push_kv_int(&reply->data, "skipped_non_regular",
                           (int64_t)cat.skipped_non_regular);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}

void zcl_native_handle_ops_storage_assets_verify(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const struct json_value *input = request ? request->input : NULL;
    const char *only_col = av_opt_str(input, "collection");
    bool deep = json_get_bool_or(input, "deep", true);
    char vault[AV_PATH_CAP];
    if (only_col && !av_valid_ident(only_col)) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_INVALID,
                       "ASSET_VAULT_BAD_COLLECTION", "validate",
                       "collection must be 1..64 safe ASCII chars [a-zA-Z0-9._-]",
                       "collection");
        return;
    }
    uint8_t *buf = av_resolve_vault(input, vault, sizeof(vault), NULL)
                       ? zcl_reply_alloc(reply, AV_CHUNK_BYTES, "av.vchunk")
                       : NULL;
    if (!buf) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_INVALID, "ASSET_VAULT_BAD_VAULT",
                       "validate", "Cannot resolve vault or allocate buffer",
                       "vault");
        return;
    }
    struct av_verify_counts vc = {0};
    struct json_value col_arr;
    json_init(&col_arr);
    json_set_array(&col_arr);
    bool scan_ok = true;
    if (only_col) {
        struct av_col_summary sum;
        (void)av_verify_one_manifest(reply, vault, only_col, deep, buf,
                                     AV_CHUNK_BYTES, &sum, &vc);
        vc.collections_checked = 1;
        vc.total_bytes = sum.total_bytes;
        av_push_verify_row(&col_arr, &sum);
    } else {
        (void)av_scan_local_manifests(reply, vault, deep, buf, AV_CHUNK_BYTES,
                                      NULL, AV_MAX_COLLECTIONS, &vc, &col_arr,
                                      &scan_ok, NULL);
    }
    if (!scan_ok) {
        json_free(&col_arr);
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_VAULT_SCAN_FAILED",
                       "verify",
                       "Vault manifests directory missing, unreadable, or over collection cap",
                       vault);
        return;
    }
    bool all_ok = vc.missing_blobs == 0 && vc.corrupt_blobs == 0 &&
                  vc.root_mismatches == 0;
    (void)json_push_kv_str(&reply->data, "vault", vault);
    (void)json_push_kv_bool(&reply->data, "deep", deep);
    (void)json_push_kv_bool(&reply->data, "verified", all_ok);
    (void)json_push_kv_int(&reply->data, "collections_checked",
                           (int64_t)vc.collections_checked);
    (void)json_push_kv_int(&reply->data, "blobs_checked",
                           (int64_t)vc.blobs_checked);
    (void)json_push_kv_int(&reply->data, "missing_blobs",
                           (int64_t)vc.missing_blobs);
    (void)json_push_kv_int(&reply->data, "corrupt_blobs",
                           (int64_t)vc.corrupt_blobs);
    (void)json_push_kv_int(&reply->data, "root_mismatches",
                           (int64_t)vc.root_mismatches);
    (void)json_push_kv_int(&reply->data, "total_bytes", (int64_t)vc.total_bytes);
    (void)json_push_kv(&reply->data, "collections", &col_arr);
    json_free(&col_arr);
    if (!all_ok) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_VAULT_CORRUPT",
                       "verify",
                       "One or more asset manifests or SHA3-256 blobs failed verification",
                       vault);
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}

void zcl_native_handle_ops_storage_assets_status(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const struct json_value *input = request ? request->input : NULL;
    int64_t min_replicas = json_get_int_or(input, "min_replicas", 2);
    char vault[AV_PATH_CAP];
    bool home_protected = false;
    if (min_replicas < 1 || min_replicas > 32 ||
        !av_resolve_vault(input, vault, sizeof(vault), &home_protected)) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_INVALID, "ASSET_VAULT_BAD_INPUT",
                       "validate", "Invalid vault or min_replicas (1..32)",
                       "min_replicas");
        return;
    }
    struct av_peer_summary *peers =
        zcl_reply_alloc(reply, AV_MAX_PEERS * sizeof(*peers), "av.peers");
    struct av_col_summary *cols =
        zcl_reply_alloc(reply, AV_MAX_COLLECTIONS * sizeof(*cols), "av.cols");
    uint8_t *buf = zcl_reply_alloc(reply, AV_CHUNK_BYTES, "av.schunk");
    if (!peers || !cols || !buf) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_VAULT_OOM",
                       "prepare", "Cannot allocate vault status tables",
                       "ops.storage.assets.status");
        return;
    }
    uint64_t unique_blobs = 0;
    uint64_t dedup_bytes = av_measure_blob_store(vault, &unique_blobs, NULL);
    size_t peer_count = av_load_peers(reply, vault, peers, AV_MAX_PEERS);
    struct av_verify_counts vc = {0};
    bool scan_ok = true;
    size_t col_count = av_scan_local_manifests(
        reply, vault, false, buf, AV_CHUNK_BYTES, cols, AV_MAX_COLLECTIONS,
        &vc, NULL, &scan_ok, NULL);

    struct json_value col_arr, under_arr, peer_arr;
    json_init(&col_arr); json_set_array(&col_arr);
    json_init(&under_arr); json_set_array(&under_arr);
    json_init(&peer_arr); json_set_array(&peer_arr);
    av_push_peer_array(&peer_arr, peers, peer_count);
    size_t under_count = av_project_status_cols(
        cols, col_count, peers, peer_count, min_replicas, &col_arr, &under_arr);

    (void)json_push_kv_str(&reply->data, "vault", vault);
    (void)json_push_kv_bool(&reply->data, "protected_by_host_gc", home_protected);
    (void)json_push_kv_bool(&reply->data, "scan_complete", scan_ok);
    (void)json_push_kv_int(&reply->data, "min_replicas", min_replicas);
    (void)json_push_kv_int(&reply->data, "collection_count", (int64_t)col_count);
    (void)json_push_kv_int(&reply->data, "unique_blobs", (int64_t)unique_blobs);
    (void)json_push_kv_int(&reply->data, "dedup_blob_bytes", (int64_t)dedup_bytes);
    (void)json_push_kv_int(&reply->data, "logical_bytes", (int64_t)vc.total_bytes);
    (void)json_push_kv_int(&reply->data, "peer_count", (int64_t)peer_count);
    (void)json_push_kv_int(&reply->data, "under_replicated_count",
                           (int64_t)under_count);
    (void)json_push_kv(&reply->data, "under_replicated", &under_arr);
    (void)json_push_kv(&reply->data, "peers", &peer_arr);
    (void)json_push_kv(&reply->data, "collections", &col_arr);
    json_free(&col_arr); json_free(&under_arr); json_free(&peer_arr);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}

void zcl_native_handle_ops_storage_assets_record_peer(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const struct json_value *input = request ? request->input : NULL;
    const char *peer = av_opt_str(input, "peer");
    const char *host = av_opt_str(input, "host");
    const char *endpoint = av_opt_str(input, "endpoint");
    const char *out_path = av_opt_str(input, "out");
    char vault[AV_PATH_CAP], ppath[AV_PATH_CAP];
    if (!peer || !av_valid_ident(peer) ||
        (json_get(input, "endpoint") && !av_sw_valid_endpoint(endpoint)) ||
        (out_path && !platform_path_is_absolute(out_path))) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_INVALID, "ASSET_VAULT_BAD_PEER",
                       "validate", "Invalid peer identifier, endpoint, or out path", "peer");
        return;
    }
    struct av_col_summary *cols =
        av_resolve_vault(input, vault, sizeof(vault), NULL) && av_ensure_dirs(vault)
            ? zcl_reply_alloc(reply, AV_MAX_COLLECTIONS * sizeof(*cols), "av.rc")
            : NULL;
    uint8_t *buf = cols ? zcl_reply_alloc(reply, AV_CHUNK_BYTES, "av.rchunk") : NULL;
    if (!buf) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_VAULT_INIT_FAILED",
                       "prepare", "Cannot initialize asset vault or buffers",
                       "vault");
        return;
    }
    struct av_verify_counts vc = {0};
    bool scan_ok = true;
    size_t col_count = av_scan_local_manifests(
        reply, vault, true, buf, AV_CHUNK_BYTES, cols, AV_MAX_COLLECTIONS,
        &vc, NULL, &scan_ok, NULL);
    if (!scan_ok) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED, "ASSET_VAULT_SCAN_FAILED",
                       "verify", "Cannot scan local vault manifests", vault);
        return;
    }
    struct json_value cols_arr;
    json_init(&cols_arr);
    json_set_array(&cols_arr);
    int64_t now = platform_time_wall_unix();
    uint64_t total_bytes = 0;
    size_t valid_cols = av_build_peer_cols(cols, col_count, &cols_arr, &total_bytes);
    bool ok = av_commit_peer_receipt(reply, vault, peer, host, endpoint, out_path, now,
                                     &cols_arr, ppath, sizeof(ppath));
    json_free(&cols_arr);
    if (!ok) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED,
                       "ASSET_VAULT_PEER_WRITE_FAILED", "commit",
                       "Cannot atomically write peer replica receipt", peer);
        return;
    }
    (void)json_push_kv_str(&reply->data, "vault", vault);
    (void)json_push_kv_str(&reply->data, "peer", peer);
    if (endpoint)
        (void)json_push_kv_str(&reply->data, "endpoint", endpoint);
    (void)json_push_kv_str(&reply->data, "receipt_path", ppath);
    (void)json_push_kv_int(&reply->data, "collections_verified",
                           (int64_t)valid_cols);
    (void)json_push_kv_int(&reply->data, "total_bytes", (int64_t)total_bytes);
    (void)json_push_kv_int(&reply->data, "updated_at", now);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}

void zcl_native_handle_ops_storage_assets_materialize(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const struct json_value *input = request ? request->input : NULL;
    const char *collection = av_opt_str(input, "collection");
    const char *out_dir = av_opt_str(input, "out");
    char vault[AV_PATH_CAP];
    if (!collection || !av_valid_ident(collection) || !out_dir ||
        !platform_path_is_absolute(out_dir) ||
        !av_resolve_vault(input, vault, sizeof(vault), NULL)) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_INVALID, "ASSET_VAULT_BAD_INPUT",
                       "validate", "Invalid collection, out, or vault argument",
                       "collection");
        return;
    }
    uint8_t *buf = zcl_reply_alloc(reply, AV_CHUNK_BYTES, "av.mchunk");
    struct json_value doc;
    json_init(&doc);
    struct av_col_summary sum;
    struct av_verify_counts vc = {0};
    if (!buf || !av_open_manifest_doc(reply, vault, collection, &doc) ||
        !av_verify_manifest_doc(reply, vault, collection, &doc, false, buf,
                                AV_CHUNK_BYTES, &sum, &vc)) {
        json_free(&doc);
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED,
                       "ASSET_VAULT_VERIFY_FAILED", "verify",
                       "Manifest verification failed before materialization",
                       collection);
        return;
    }
    const struct json_value *files = json_get(&doc, "files");
    size_t n = files ? json_size(files) : 0;
    bool ok = platform_directory_ensure(out_dir, 0700);
    uint64_t written_bytes = 0;
    for (size_t i = 0; ok && i < n; i++)
        ok = av_materialize_one_row(vault, out_dir, json_at(files, i), buf,
                                    AV_CHUNK_BYTES, &written_bytes);
    json_free(&doc);
    if (!ok) {
        av_reply_error(reply, ZCL_COMMAND_EXIT_FAILED,
                       "ASSET_VAULT_MATERIALIZE_FAILED", "execute",
                       "Blob verification or write failed while materializing collection",
                       collection);
        return;
    }
    (void)json_push_kv_str(&reply->data, "vault", vault);
    (void)json_push_kv_str(&reply->data, "collection", collection);
    (void)json_push_kv_str(&reply->data, "merkle_root", sum.merkle_hex);
    (void)json_push_kv_str(&reply->data, "out", out_dir);
    (void)json_push_kv_int(&reply->data, "files_restored", (int64_t)n);
    (void)json_push_kv_int(&reply->data, "bytes_restored",
                           (int64_t)written_bytes);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}
