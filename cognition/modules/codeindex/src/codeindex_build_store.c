/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Assemble one deterministic codeindex generation in memory for a
 * platform publisher to commit through its retained directory capability. */

#include "codeindex_priv.h"

#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void ci_source_root_init(struct sha3_256_ctx *sha)
{
    /* v4 admits *.def registries into the exact indexed source universe. */
    static const char domain[] = "zcl.codeindex.source_root.v4";
    sha3_256_init(sha);
    sha3_256_write(sha, (const unsigned char *)domain, sizeof(domain));
}

void ci_source_root_add(struct sha3_256_ctx *sha, const char *relpath,
                        const uint8_t content_sha3[32])
{
    sha3_256_write(sha, (const unsigned char *)relpath, strlen(relpath) + 1);
    sha3_256_write(sha, content_sha3, 32);
}

struct idmap_ent { char path[256]; int64_t id; };
struct build_ctx {
    struct ci_store   *store;
    struct ci_scan_shard_writer shard;
    bool               err;
    struct idmap_ent  *ids;
    size_t             nids, cap_ids;
    struct sha3_256_ctx source_root;
    bool track_merkle_fast_path;
    struct sha3_256_ctx source_stat_root;
};

static void on_sym_cb(const struct ci_symbol *sym, void *user)
{
    struct build_ctx *b = user;
    if (!b->err && !ci_store_put_symbol(b->store, sym)) b->err = true;
}

static void ignore_sym_cb(const struct ci_symbol *sym, void *user)
{
    (void)sym;
    (void)user;
}

static void ignore_ref_cb(const char *callee, const char *ref_file,
                          int ref_line, const char *enclosing, void *user)
{
    (void)callee;
    (void)ref_file;
    (void)ref_line;
    (void)enclosing;
    (void)user;
}

static void on_ref_cb(const char *callee, const char *ref_file, int ref_line,
                      const char *enclosing, void *user)
{
    struct build_ctx *b = user;
    if (!b->err && !ci_store_put_ref(b->store, callee, ref_file, ref_line,
                                     enclosing))
        b->err = true;
}

static bool idmap_push(struct build_ctx *b, const char *path, int64_t id)
{
    if (b->nids == b->cap_ids) {
        size_t ncap = b->cap_ids ? b->cap_ids * 2 : 512;
        void *next = zcl_realloc(b->ids, ncap * sizeof(*b->ids), "ci_idmap");
        if (!next) return false;
        b->ids = next;
        b->cap_ids = ncap;
    }
    (void)snprintf(b->ids[b->nids].path, sizeof(b->ids[b->nids].path),
                   "%s", path);
    b->ids[b->nids].id = id;
    b->nids++;
    return true;
}

static int idmap_cmp(const void *left, const void *right)
{
    return strcmp(((const struct idmap_ent *)left)->path,
                  ((const struct idmap_ent *)right)->path);
}

/* qsort's base is declared nonnull; sorting 0 or 1 entries is a no-op. */
static void idmap_sort(struct build_ctx *b)
{
    if (b->nids > 1) qsort(b->ids, b->nids, sizeof(b->ids[0]), idmap_cmp);
}

static int64_t idmap_find(const struct build_ctx *b, const char *path)
{
    size_t lo = 0, hi = b->nids;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int cmp = strcmp(b->ids[mid].path, path);
        if (cmp == 0) return b->ids[mid].id;
        if (cmp < 0) lo = mid + 1;
        else hi = mid;
    }
    return -1;
}

struct build_file_env { struct build_ctx *build; const char *root; };

static bool build_file_cb(const char *relpath, const struct stat *file_st,
                          void *user)
{
    struct build_file_env *env = user;
    struct build_ctx *b = env->build;
    if (b->err) return false;

    uint8_t sha[32];
    char purpose[CI_FILE_PURPOSE_MAX] = "";
    int lines = 0;
    bool registry = ci_path_is_registry(relpath);
    struct platform_positioned_file_snapshot snap;
    if (!ci_scan_file_with_snapshot(env->root, relpath,
                                    registry ? ignore_sym_cb : on_sym_cb,
                                    registry ? ignore_ref_cb : on_ref_cb, b,
                                    sha, purpose, &lines, &snap)) {
        b->err = true;
        return false;
    }
    ci_source_root_add(&b->source_root, relpath, sha);
    if (b->track_merkle_fast_path) {
        ci_source_stat_root_add_snapshot(&b->source_stat_root, relpath, &snap);
        /* Count each cold source once, as the standalone verification pass
         * does. A fallback rebuild must still cost more than a local edit. */
        ci_test_note_exact_bytes(snap.size);
    }

    struct ci_file file;
    memset(&file, 0, sizeof(file));
    (void)snprintf(file.path, sizeof(file.path), "%s", relpath);
    ci_group_for_path(relpath, file.group);
    (void)snprintf(file.purpose, sizeof(file.purpose), "%s", purpose);
    file.line_count = lines;
    (void)file_st;
#if defined(_WIN32)
    int64_t mtime_ns = snap.modified_seconds * INT64_C(1000000000);
#else
    int64_t mtime_ns = snap.modified_seconds * INT64_C(1000000000) +
                       (int64_t)snap.modified_nanoseconds;
#endif
    int64_t id = -1;
    if (!ci_store_put_file(b->store, &file, sha, mtime_ns, &id) ||
        !idmap_push(b, relpath, id) ||
        !ci_scan_shard_writer_refresh(&b->shard, relpath)) {
        b->err = true;
        return false;
    }
    return true;
}

static void on_dep_cb(const char *source, const char *dependency, void *user)
{
    struct build_ctx *b = user;
    if (b->err) return;
    int64_t id = idmap_find(b, source);
    if (id >= 0 && !ci_store_put_include(b->store, id, dependency))
        b->err = true;
}

static bool build_source_root_match(const char *root,
                                    const struct ci_merkle *expected_merkle,
                                    struct build_ctx *state,
                                    const uint8_t built_source_root[32],
                                    uint8_t source_stat_out[32])
{
    uint8_t current_source_root[32];
    if (expected_merkle) {
        if (!ci_merkle_source_root_sha3(expected_merkle, current_source_root))
            LOG_FAIL("codeindex", "Cannot check source files in %s. Check that the checkout is readable and retry.", root);
        if (memcmp(built_source_root, current_source_root, 32) != 0)
            LOG_FAIL("codeindex", "Source files in %s changed while building the index. Retry after edits finish.",
                     root);
        sha3_256_finalize(&state->source_stat_root, source_stat_out);
        return true;
    }
    if (!ci_source_roots_sha3(root, current_source_root, source_stat_out))
        LOG_FAIL("codeindex", "Cannot check source files in %s. Check that the checkout is readable and retry.", root);
    if (memcmp(built_source_root, current_source_root, 32) != 0)
        LOG_FAIL("codeindex", "Source files in %s changed while building the index. Retry after edits finish.",
                 root);
    return true;
}

static bool build_roots_match(const char *root,
                              const struct ci_merkle *expected_merkle,
                              struct build_ctx *state,
                              const uint8_t built_source_root[32],
                              const uint8_t built_dep_root[32],
                              uint8_t source_stat_out[32],
                              uint8_t dep_stat_out[32])
{
    uint8_t current_dep_root[32];
    if (!build_source_root_match(root, expected_merkle, state,
                                 built_source_root, source_stat_out))
        return false;
    if (!ci_deps_scan_roots(root, NULL, NULL, current_dep_root, dep_stat_out))
        LOG_FAIL("codeindex", "Cannot check build dependencies in %s. Check that the checkout and build files are readable and retry.", root);
    if (memcmp(built_dep_root, current_dep_root, 32) != 0)
        LOG_FAIL("codeindex",
                 "Build dependencies in %s changed while building the index. Retry after the build finishes.", root);
    return true;
}

/* The edge root travels with the rows it describes, so an incremental
 * refresh can tell whether those rows still hold every current edge. */
bool ci_deps_include_edge_root(uint8_t out[32]);

static bool store_include_narrow_meta(struct ci_store *store)
{
    uint8_t edges[32];
    const char *bit = ci_deps_include_narrow_unsafe() ? "1" : "0";
    const char *cause = ci_deps_include_narrow_cause();
    return ci_deps_include_edge_root(edges) &&
           ci_store_meta_set(store, "include_edge_root_sha3", edges,
                             sizeof edges) &&
           ci_store_meta_set(store, "include_narrow_unsafe", bit, 1) &&
           ci_store_meta_set(store, "include_narrow_cause", cause,
                             strlen(cause));
}

static bool write_cold_receipt_and_counts(struct ci_store *store,
                                          int64_t build_start_ms,
                                          size_t nids)
{
    char cold_ms_text[24], cold_files_text[24];
    int64_t cold_ms = platform_time_monotonic_ms() - build_start_ms;
    if (cold_ms < 0) cold_ms = 0;
    int ms_n = snprintf(cold_ms_text, sizeof(cold_ms_text), "%lld",
                        (long long)cold_ms);
    int files_n = snprintf(cold_files_text, sizeof(cold_files_text),
                           "%llu", (unsigned long long)nids);
    return ms_n > 0 && (size_t)ms_n < sizeof(cold_ms_text) &&
           files_n > 0 && (size_t)files_n < sizeof(cold_files_text) &&
           ci_store_meta_set(store, "build_cold_ms", cold_ms_text,
                             (size_t)ms_n) &&
           ci_store_meta_set(store, "build_cold_files", cold_files_text,
                             (size_t)files_n) &&
           store_include_narrow_meta(store) &&
           ci_store_write_table_count_meta(store);
}

static bool build_files_with_shards(struct build_ctx *build, const char *root)
{
    if (!ci_scan_shard_writer_open(&build->shard, build->store, true))
        return false;
    if (build->track_merkle_fast_path)
        ci_source_stat_root_init(&build->source_stat_root);
    struct build_file_env env = { .build = build, .root = root };
    bool enumerated = ci_enumerate_sources(root, build_file_cb, &env);
    bool closed = ci_scan_shard_writer_close(&build->shard);
    return enumerated && closed && !build->err;
}

static bool build_files_and_docs(struct build_ctx *build, const char *root)
{
    return build_files_with_shards(build, root) &&
           ci_docs_refresh(build->store, root);
}

/* Preserve diagnostic origins across the extracted metadata publication. */
#define build (*build_state)
static bool ci_publish_guarded_build_roots_and_projection(
    bool ok, struct ci_store *store, struct build_ctx *build_state,
    const char *root, const struct ci_merkle *expected_merkle,
    uint8_t source_stat_out[32], uint8_t dep_stat_out[32])
{
    uint8_t built_source_root[32], built_dep_root[32];
    if (ok) {
        sha3_256_finalize(&build.source_root, built_source_root);
        ok = ci_store_meta_set(store, "source_root_sha3", built_source_root,
                               sizeof(built_source_root));
    }
    if (ok)
        ok = ci_deps_scan(root, on_dep_cb, &build, built_dep_root) &&
             !build.err &&
             ci_store_meta_set(store, "dep_root_sha3", built_dep_root,
                               sizeof(built_dep_root));

    if (ok)
        ok = build_roots_match(root, expected_merkle, &build,
                               built_source_root, built_dep_root,
                               source_stat_out, dep_stat_out);
    if (ok)
        ok = ci_store_meta_set(store, "source_stat_root_sha3",
                               source_stat_out, 32) &&
             ci_store_meta_set(store, "dep_stat_root_sha3", dep_stat_out, 32) &&
             ci_store_meta_set(store, "store_format", CI_STORE_FORMAT,
                               sizeof(CI_STORE_FORMAT) - 1) &&
             ci_store_meta_set(store, "ci_schema_version", CI_SCHEMA_VERSION,
                               sizeof(CI_SCHEMA_VERSION) - 1);

    uint8_t retrieval_projection_root[32];
    if (ok)
        ok = ci_store_retrieval_projection_root(
                 store, retrieval_projection_root) &&
             ci_store_meta_set(store, CI_RETRIEVAL_PROJECTION_META,
                               retrieval_projection_root,
                               sizeof(retrieval_projection_root));

    return ok;
}
#undef build

/* Only a fresh in-memory store defers these lookup indexes during bulk
 * insertion. The file-ordered index remains available to shard writers. */
static bool ci_defer_ref_indexes(struct ci_store *store)
{
    if (sqlite3_exec(ci_store_db(store),
            "DROP INDEX idx_refs_callee; DROP INDEX idx_refs_enclosing_ordered",
            NULL, NULL, NULL) != SQLITE_OK)
        LOG_FAIL("codeindex", "defer fresh reference indexes failed");
    return true;
}

#line 231
bool ci_build_store_memory_with_merkle(
    const char *root, int64_t build_start_ms,
    const struct ci_merkle *expected_merkle, struct ci_store **out_store,
    uint8_t source_stat_out[32], uint8_t dep_stat_out[32])
{
    if (!root || !out_store || !source_stat_out || !dep_stat_out)
        LOG_FAIL("codeindex", "null argument to memory store build");
    *out_store = NULL;
    /* The caller stamps the rebuild start when it takes the lock so the
     * self-receipt covers the whole cold build (freshness passes included),
     * not only this assembly phase. A nonpositive stamp means "unknown". */
    if (build_start_ms <= 0)
        build_start_ms = platform_time_monotonic_ms();

    struct ci_store *store = ci_store_open_path(":memory:");
    if (!store) LOG_FAIL("codeindex", "open in-memory staging store failed");
    struct build_ctx build;
    memset(&build, 0, sizeof(build));
    build.store = store;
    ci_source_root_init(&build.source_root);
    build.track_merkle_fast_path = expected_merkle != NULL;

    bool tx_open = ci_store_begin(store);
    bool ok = tx_open && ci_defer_ref_indexes(store) &&
              ci_group_emit_all(store) &&
              build_files_and_docs(&build, root);
    if (ok) {
        idmap_sort(&build);
        ok = ci_store_ensure_schema(ci_store_db(store));
    }

    ok = ci_publish_guarded_build_roots_and_projection(
        ok, store, &build, root, expected_merkle, source_stat_out, dep_stat_out);

#line 289
    /* The cold build's self-receipt: the whole-rebuild wall time (from the
     * rebuild-lock stamp the caller passed in) and how many files the exact
     * generation holds. Recorded only on this full-build path — the
     * incremental path clones a prior generation and never rewrites these
     * keys, so they always describe the last cold build. Additive meta keys
     * with a presence check: no store-format change. */
    if (ok)
        ok = write_cold_receipt_and_counts(store, build_start_ms, build.nids);

    if (!ok) {
        if (tx_open) (void)ci_store_rollback(store);
        ci_store_close(store);
        free(build.ids);
        LOG_FAIL("codeindex", "source scan or staging write failed");
    }
    if (!ci_store_commit(store)) {
        ci_store_close(store);
        free(build.ids);
        LOG_FAIL("codeindex", "commit staging store failed");
    }
    free(build.ids);
    *out_store = store;
    return true;
}

bool ci_build_store_memory(const char *root, int64_t build_start_ms,
                           struct ci_store **out_store,
                           uint8_t source_stat_out[32],
                           uint8_t dep_stat_out[32])
{
    return ci_build_store_memory_with_merkle(root, build_start_ms, NULL,
                                             out_store, source_stat_out,
                                             dep_stat_out);
}
