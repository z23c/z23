/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: shared internal types and helpers for ops.storage.assets.*
 *          split across ops_storage_assets_io.c and ops_storage_assets.c.
 */

#ifndef ZCL_TOOLS_OPS_STORAGE_ASSETS_PRIV_H
#define ZCL_TOOLS_OPS_STORAGE_ASSETS_PRIV_H

#include "command/native_command.h"
#include "json/json.h"

#include <stdbool.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

enum {
    AV_PATH_CAP = 1024,
    AV_NAME_MAX = 64,
    AV_MAX_DEPTH = 32,
    AV_CHUNK_BYTES = 65536,
    AV_MAX_FILES = 16384,
    AV_MAX_JSON_BYTES = 16 * 1024 * 1024,
    AV_MAX_COLLECTIONS = 256,
    AV_MAX_PEERS = 64
};

struct av_entry {
    char *rel_path;
    char *bmerk_key;
    uint8_t sha3[32];
    uint64_t bytes;
};

struct av_catalog {
    struct av_entry *items;
    size_t count;
    size_t cap;
    uint64_t total_bytes;
    uint64_t new_blobs;
    uint64_t reused_blobs;
    uint64_t stored_bytes;
    uint64_t skipped_non_regular;
};

struct av_col_summary {
    char name[AV_NAME_MAX + 1];
    char merkle_hex[65];
    uint64_t file_count;
    uint64_t total_bytes;
    bool valid;
};

struct av_peer_summary {
    char peer[AV_NAME_MAX + 1];
    char host[128];
    char endpoint[256];
    int64_t updated_at;
    struct av_col_summary *cols;
    size_t col_count;
};

struct av_verify_counts {
    uint64_t collections_checked;
    uint64_t blobs_checked;
    uint64_t missing_blobs;
    uint64_t corrupt_blobs;
    uint64_t root_mismatches;
    uint64_t total_bytes;
};

void av_reply_error(struct zcl_command_reply *reply,
                    enum zcl_command_exit exit_code, const char *code,
                    const char *phase, const char *message,
                    const char *evidence);
const char *av_opt_str(const struct json_value *obj, const char *key);
bool av_add_bytes_checked(uint64_t *acc, uint64_t add);
bool av_valid_ident(const char *s);
bool av_valid_rel_path(const char *p);
bool av_resolve_vault_path(const char *override, char *out, size_t cap,
                           bool *is_home_protected_out);
bool av_resolve_vault(const struct json_value *input, char *out, size_t cap,
                      bool *is_home_protected_out);
bool av_ensure_dirs(const char *vault);
bool av_blob_path(const char *vault, const char *hex, char *dir_out,
                  size_t dir_cap, char *file_out, size_t file_cap);
bool av_parse_sha3_hex(const char *hex, uint8_t out[32]);
int av_entry_cmp(const void *a, const void *b);
bool av_walk_ingest(struct zcl_command_reply *reply, const char *vault,
                    const char *dir, const char *rel_prefix, int depth,
                    uint8_t *buf, size_t buf_cap, struct av_catalog *cat);
bool av_compute_merkle(struct zcl_command_reply *reply,
                       const struct av_entry *entries, size_t count,
                       uint8_t root_out[32]);
bool av_make_tmp_path(const char *dir, const char *prefix, char *out, size_t cap);
bool av_write_atomic_bytes(const char *dir, const char *dest_path,
                           const void *bytes, size_t len);
bool av_verify_existing_blob(const char *path, uint8_t *buf, size_t buf_cap,
                             const uint8_t sha[32], uint64_t expected_size);
bool av_write_atomic_json(struct zcl_command_reply *reply, const char *dir,
                          const char *dest_path, const struct json_value *doc);
/* Read one object document (<= AV_MAX_JSON_BYTES) into doc_out. False when the
 * file is absent, unreadable, empty, oversized or not a JSON object. */
bool av_read_json_file(struct zcl_command_reply *reply, const char *path,
                       struct json_value *doc_out);
bool av_open_manifest_doc(struct zcl_command_reply *reply, const char *vault,
                          const char *collection, struct json_value *doc);
/* Pass a null vault to validate the manifest structure and root before fetching. */
bool av_verify_manifest_doc(struct zcl_command_reply *reply, const char *vault,
                            const char *collection, const struct json_value *doc,
                            bool deep, uint8_t *buf, size_t buf_cap,
                            struct av_col_summary *sum_out,
                            struct av_verify_counts *vc);
bool av_verify_one_manifest(struct zcl_command_reply *reply, const char *vault,
                            const char *collection, bool deep, uint8_t *buf,
                            size_t buf_cap, struct av_col_summary *sum_out,
                            struct av_verify_counts *vc);
static inline bool av_scan_stopping(const volatile _Atomic bool *stop_requested)
{
    return stop_requested && atomic_load(stop_requested);
}

uint64_t av_measure_blob_store(const char *vault, uint64_t *blob_count,
                               const volatile _Atomic bool *stop_requested);
size_t av_load_peers(struct zcl_command_reply *reply, const char *vault,
                     struct av_peer_summary *peers, size_t max_peers);
size_t av_load_peer_endpoints(struct zcl_command_reply *reply, const char *vault,
                              char endpoints[][256], size_t max_endpoints);
/* Verified copies of one collection across the fleet; see its definition. */
size_t av_count_col_replicas(const struct av_col_summary *col,
                             const struct av_peer_summary *peers,
                             size_t peer_count,
                             struct json_value *holders_out);
size_t av_scan_local_manifests(struct zcl_command_reply *reply,
                               const char *vault, bool deep, uint8_t *buf,
                               size_t buf_cap, struct av_col_summary *cols,
                               size_t max_cols, struct av_verify_counts *vc,
                               struct json_value *rows_out, bool *scan_ok_out,
                               const volatile _Atomic bool *stop_requested);
bool av_materialize_one_row(const char *vault, const char *out_dir,
                            const struct json_value *row, uint8_t *buf,
                            size_t buf_cap, uint64_t *written_bytes);
void av_push_verify_row(struct json_value *arr,
                        const struct av_col_summary *sum);

#endif /* ZCL_TOOLS_OPS_STORAGE_ASSETS_PRIV_H */
