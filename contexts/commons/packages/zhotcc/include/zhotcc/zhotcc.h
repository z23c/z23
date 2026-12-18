/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHOTCC_H
#define ZHOTCC_H

#include <stddef.h>
#include <stdint.h>
#include "zcontract/zcontract.h"
#include "zgamemodule/zgamemodule.h"
#include "zsha256/zsha256.h"

#define ZHCC_ABI_VERSION 1u
#define ZHCC_WIRE_SCHEMA "zhotcc.stream.v1"
#define ZHCC_REQ_MAGIC "ZHCCREQ1"
#define ZHCC_BIN_MAGIC "ZHCCBIN1"
#define ZHCC_MAGIC_LEN 8u
#define ZHCC_DIGEST_LEN 32u
#define ZHCC_MODULE_NAME_MAX 48u

#define ZHCC_REQ_HEADER_BYTES 108u
#define ZHCC_REQ_OVERHEAD_BYTES 172u
#define ZHCC_BIN_HEADER_BYTES 144u
#define ZHCC_BIN_OVERHEAD_BYTES 176u

#define ZHCC_MAX_SOURCE_BYTES 1048576u
#define ZHCC_MAX_BINARY_BYTES 8388608u

#define ZHCC_ARGV_MAX 32u
#define ZHCC_ARG_STR_MAX 256u
#define ZHCC_COMPILER_ID_MAX 128u
#define ZHCC_DIAG_MAX 32u
#define ZHCC_DIAG_FILE_MAX 96u
#define ZHCC_DIAG_MSG_MAX 192u

#define ZHCC_CACHE_SLOTS 8u
#define ZHCC_TIER1_BUDGET_US 2000000ULL

enum zhcc_status {
    ZHCC_OK = 0,
    ZHCC_ERR_INVALID = 1,
    ZHCC_ERR_BOUNDS = 2,
    ZHCC_ERR_OVERFLOW = 3,
    ZHCC_ERR_MAGIC = 4,
    ZHCC_ERR_ABI = 5,
    ZHCC_ERR_TARGET = 6,
    ZHCC_ERR_DIGEST = 7,
    ZHCC_ERR_CORRUPT = 8,
    ZHCC_ERR_POLICY = 9,
    ZHCC_ERR_BUDGET = 10,
    ZHCC_ERR_NOT_FOUND = 11,
    ZHCC_ERR_CAPACITY = 12,
    ZHCC_ERR_STATE = 13
};

enum zhcc_target {
    ZHCC_TARGET_NONE = 0,
    ZHCC_TARGET_LINUX_X64_SO = 1,
    ZHCC_TARGET_WIN64_DLL = 2,
    ZHCC_TARGET_MACOS_DYLIB = 3
};

enum zhcc_opt_level {
    ZHCC_OPT_O0 = 0,
    ZHCC_OPT_O1 = 1,
    ZHCC_OPT_O2 = 2
};

enum zhcc_diag_severity {
    ZHCC_DIAG_NOTE = 0,
    ZHCC_DIAG_WARNING = 1,
    ZHCC_DIAG_ERROR = 2
};

enum zhcc_ingest_kind {
    ZHCC_INGEST_UNKNOWN = 0,
    ZHCC_INGEST_REQUEST = 1,
    ZHCC_INGEST_BINARY = 2
};

/* Compile Request Capsule (zhotcc.stream.v1, magic ZHCCREQ1). */
struct zhcc_req_capsule {
    uint32_t abi_version;
    enum zhcc_target target;
    uint64_t generation;
    uint8_t abi_hash[ZHCC_DIGEST_LEN];
    char module_name[ZHCC_MODULE_NAME_MAX];
    const uint8_t *source;
    uint32_t source_len;
    uint8_t source_digest[ZHCC_DIGEST_LEN];
    uint8_t frame_digest[ZHCC_DIGEST_LEN];
};

/* Binary Object Capsule (zhotcc.stream.v1, magic ZHCCBIN1). */
struct zhcc_bin_capsule {
    uint32_t abi_version;
    enum zhcc_target target;
    uint64_t generation;
    uint8_t abi_hash[ZHCC_DIGEST_LEN];
    uint8_t source_digest[ZHCC_DIGEST_LEN];
    uint8_t image_digest[ZHCC_DIGEST_LEN];
    uint64_t compile_us;
    uint64_t link_us;
    bool pch_hit;
    const uint8_t *binary;
    uint32_t binary_len;
    uint8_t capsule_digest[ZHCC_DIGEST_LEN];
};

/* Caller-owned incremental stream frame accumulator. */
struct zhcc_stream_ingest {
    uint8_t *buf;
    size_t cap;
    size_t len;
    size_t expected_len;
    enum zhcc_ingest_kind kind;
    bool header_parsed;
    bool finished;
    bool failed;
    enum zhcc_status last_err;
};

/* Deterministic PCH cache key input. */
struct zhcc_pch_key_input {
    const char *compiler_id;
    enum zhcc_target target;
    enum zhcc_opt_level opt_level;
    uint8_t abi_header_digest[ZHCC_DIGEST_LEN];
};

/* Fixed-capacity zero-shell argv vector. */
struct zhcc_argv_plan {
    uint32_t argc;
    char storage[ZHCC_ARGV_MAX][ZHCC_ARG_STR_MAX];
    const char *argv[ZHCC_ARGV_MAX + 1u];
};

struct zhcc_pch_spec {
    const char *compiler;
    enum zhcc_target target;
    enum zhcc_opt_level opt_level;
    const char *abi_header_path;
    const char *pch_out_path;
    const char *const *include_dirs;
    size_t include_dir_count;
    const char *const *extra_flags;
    size_t extra_flag_count;
};

struct zhcc_stream_spec {
    const char *compiler;
    enum zhcc_target target;
    enum zhcc_opt_level opt_level;
    const char *pch_path;
    const char *out_path;
    const char *const *include_dirs;
    size_t include_dir_count;
    const char *const *extra_flags;
    size_t extra_flag_count;
};

struct zhcc_diag {
    char file[ZHCC_DIAG_FILE_MAX];
    uint32_t line;
    uint32_t column;
    enum zhcc_diag_severity severity;
    char message[ZHCC_DIAG_MSG_MAX];
};

struct zhcc_diag_list {
    struct zhcc_diag items[ZHCC_DIAG_MAX];
    uint32_t count;
    uint32_t error_count;
    uint32_t warning_count;
    uint32_t note_count;
    uint32_t truncated_count;
};

struct zhcc_deploy_budget_result {
    struct zgm_deploy_receipt receipt;
    uint64_t total_tier1_us;
    uint32_t regression_flags;
    bool within_tier1_budget;
};

struct zhcc_cache_slot {
    bool occupied;
    enum zhcc_target target;
    uint64_t generation;
    uint64_t seq;
    uint8_t abi_hash[ZHCC_DIGEST_LEN];
    uint8_t source_digest[ZHCC_DIGEST_LEN];
    uint8_t image_digest[ZHCC_DIGEST_LEN];
    uint8_t capsule_digest[ZHCC_DIGEST_LEN];
    uint64_t compile_us;
    uint64_t link_us;
    bool pch_hit;
    uint32_t binary_len;
};

struct zhcc_cache {
    struct zhcc_cache_slot slots[ZHCC_CACHE_SLOTS];
    uint8_t *pool;
    size_t pool_cap;
    size_t slot_stride;
    uint64_t next_seq;
    uint32_t count;
};

/* Stream capsule serialization and chunked ingestion (src/zhcc_stream.c). */
enum zhcc_status zhcc_req_encode(const struct zhcc_req_capsule *req,
                                 uint8_t *out, size_t cap, size_t *out_len);
enum zhcc_status zhcc_req_decode(const uint8_t *wire, size_t wire_len,
                                 struct zhcc_req_capsule *out);
enum zhcc_status zhcc_bin_encode(const struct zhcc_bin_capsule *bin,
                                 uint8_t *out, size_t cap, size_t *out_len);
enum zhcc_status zhcc_bin_decode(const uint8_t *wire, size_t wire_len,
                                 struct zhcc_bin_capsule *out);

enum zhcc_status zhcc_stream_ingest_init(struct zhcc_stream_ingest *st,
                                         uint8_t *buf, size_t cap);
enum zhcc_status zhcc_stream_ingest_chunk(struct zhcc_stream_ingest *st,
                                          const uint8_t *chunk,
                                          size_t chunk_len);
enum zhcc_status zhcc_stream_ingest_finish(struct zhcc_stream_ingest *st,
                                           enum zhcc_ingest_kind *out_kind,
                                           struct zhcc_req_capsule *out_req,
                                           struct zhcc_bin_capsule *out_bin);

/* PCH key derivation, argv planning, and diagnostic parsing (src/zhcc_plan.c). */
enum zhcc_status zhcc_compute_pch_key(const struct zhcc_pch_key_input *in,
                                      uint8_t out_key[ZHCC_DIGEST_LEN]);
enum zhcc_status zhcc_build_pch_argv(const struct zhcc_pch_spec *spec,
                                     struct zhcc_argv_plan *out);
enum zhcc_status zhcc_build_stream_argv(const struct zhcc_stream_spec *spec,
                                        struct zhcc_argv_plan *out);
enum zhcc_status zhcc_parse_diagnostics(const char *stderr_text,
                                        size_t stderr_len,
                                        struct zhcc_diag_list *out);

/* Binary verification and Tier-1 budget evaluation (src/zhcc_verify.c). */
enum zhcc_status zhcc_verify_binary_format(enum zhcc_target target,
                                           const uint8_t *image,
                                           size_t image_len);
enum zhcc_status zhcc_verify_capsule(const struct zhcc_bin_capsule *capsule,
                                     const struct zgm_manifest *manifest);
enum zhcc_status zhcc_eval_deploy_receipt(
    const struct zhcc_bin_capsule *capsule,
    uint64_t request_ack_us,
    uint64_t shadow_verify_us,
    uint64_t swap_us,
    uint64_t frame_p95_us,
    uint64_t frame_p99_us,
    uint64_t dropped_frames,
    const struct zgm_deploy_receipt *baseline,
    double max_regression_ratio,
    struct zhcc_deploy_budget_result *out);

/* Content-addressed fixed-capacity artifact ring (src/zhcc_cache.c). */
enum zhcc_status zhcc_cache_init(struct zhcc_cache *cache,
                                 uint8_t *pool, size_t pool_cap);
enum zhcc_status zhcc_cache_store(struct zhcc_cache *cache,
                                  const struct zhcc_bin_capsule *capsule);
enum zhcc_status zhcc_cache_lookup(const struct zhcc_cache *cache,
                                   enum zhcc_target target,
                                   const uint8_t abi_hash[ZHCC_DIGEST_LEN],
                                   const uint8_t source_digest[ZHCC_DIGEST_LEN],
                                   struct zhcc_bin_capsule *out);
enum zhcc_status zhcc_cache_rollback(const struct zhcc_cache *cache,
                                     enum zhcc_target target,
                                     const uint8_t abi_hash[ZHCC_DIGEST_LEN],
                                     uint64_t current_generation,
                                     struct zhcc_bin_capsule *out);

/* Top-level helpers and deterministic state digests (src/zhotcc.c). */
const char *zhcc_status_str(enum zhcc_status status);
const char *zhcc_target_name(enum zhcc_target target);
uint64_t zhcc_cache_state_digest(const struct zhcc_cache *cache);
uint64_t zhcc_diag_digest(const struct zhcc_diag_list *diags);

#endif
