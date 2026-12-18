/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * codeindex_priv — private declarations shared across the cognition/modules/codeindex/
 * implementation translation units. NOT a public header: nothing outside
 * cognition/modules/codeindex/src/ includes this.
 *
 * Holds the store handle API (a dedicated derived SQLite store below the
 * AR layer, exactly like contexts/commons/modules/vcs's index.kv), the source enumerator, the C
 * scanner, the depfile parser, and the group taxonomy — the pieces the public
 * query/build surfaces are assembled from.
 */

#ifndef ZCL_CODEINDEX_PRIV_H
#define ZCL_CODEINDEX_PRIV_H

#include "platform/positioned_file.h"
#include "codeindex/codeindex.h"

#include "crypto/sha3.h"
#include "platform/directory_transaction.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

#define CI_PATH_MAX 4096
#define CI_SYM_COLS \
    "name,kind,def_path,def_line,decl_path,decl_line," \
    "signature,doc,guard,\"group\",partial,end_line,row_sha3"

/* Derived-schema generation tag. Bump on ANY change to the derived table
 * layout or the meaning of a derived column (recompute, never repair). It is
 * written to meta as "ci_schema_version" during rebuild and gated in the
 * staleness check: a store whose key is absent or mismatched is stale and gets
 * a full deterministic rebuild on open. "cg1" = the call-graph generation that
 * added refs.enclosing. "rev1" = the reverse-include generation: it adds the
 * includes(dep_path) index AND admits `.def` registries into the scanned file
 * set, so a store built by the previous generation both lacks the index and
 * cannot report a .def's content hash. "cap1" = the capability generation:
 * files.purpose is stored at CI_FILE_PURPOSE_MAX instead of 160, so a store
 * built by "rev1" holds purposes that were truncated mid-sentence. The bytes
 * are still valid text, which is exactly why this needs a version bump rather
 * than a lazy repair — a capability search ranks on that text, and a stale
 * generation would rank on the cut version without any signal that it had.
 * "ret1" = the retrieval-integrity generation: every consumer-visible group,
 * file, symbol, and reference row is sealed by one canonical logical root.
 * "ret2" adds content-addressed per-file scan shards so a changed source can
 * replace only its own derived rows without weakening that logical seal.
 * "ret3" invalidates generations seeded across different depfile graphs.
 * "ret4" keeps a depfile prerequisite the checkout no longer holds; a ret3
 * generation dropped that edge while its depfile bytes were unchanged.
 * "ret5" stores include_narrow_cause beside include_narrow_unsafe, so a
 * refused narrow include answer names the rule and file behind it.
 * "ret6" excludes assertion keywords from derived declared-symbol names.
 * "ret7" is the inventory-schema generation: symbols.end_line, files.line_count
 * and the docs table (prose of docs tree .md, AGENTS.md and README.md) join the
 * sealed rows, so a ret6 store lacks the lines and the prose a reader now
 * expects and must be recomputed, not read as if they were zero or absent. */
/* ret8 seals the unsigned, source-bound page-hint projection.
 * ret9 refuses scans that would silently omit symbols or references.
 * ret10 adds maintained apps to the physical source and context roots. */
#define CI_SCHEMA_VERSION "ret10"
#define CI_STORE_FORMAT "zcl.codeindex.store.v5"
#define CI_RETRIEVAL_PROJECTION_META "retrieval_projection_root_sha3"

/* ── the public handle (defined here so every TU can reach the store) ── */
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
struct ci_store;
struct ci_page;
bool ci_pages_validate_hints(const void *manifest, size_t size,
                             const struct ci_page *pages, size_t count);
bool ci_pages_stage_insert(struct ci_store *store, const struct ci_page *pages,
                           size_t count, const uint8_t artifact_root[32]);
bool ci_pages_copy(struct ci_store *from, struct ci_store *to);
bool ci_pages_set_state(struct ci_store *store, int state);
bool ci_pages_note_import(struct ci_store *store);
bool ci_pages_prior_is_empty(struct ci_store *store);
bool ci_pages_discard(struct ci_store *store);
/* True when both handles are the same canonical inode (no one republished). */
bool ci_store_same_inode(struct ci_store *a, struct ci_store *b);
struct ci_merkle;
struct ci_merkle_leaf;
struct zcl_retrieval;
struct codeindex {
    bool one_shot;
    struct ci_store *store;
    struct ci_merkle *pending_merkle;
    bool              pending_merkle_snapshot_used;
    bool              pending_merkle_full_rescan;
    bool              pending_merkle_inventory_changed;
    uint8_t           fresh_merkle[32]; /* live digests of the last fresh walk */
    uint8_t           fresh_dep[32];
    char             root[CI_PATH_MAX];
    struct codeindex *story_owner;
    struct ci_store *story_store;
    struct zcl_retrieval *story;
    size_t story_files;
};

void ci_story_cache_close(struct codeindex *ci);

static inline void ci_cpy(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    for (; i + 1 < cap && src[i]; i++) dst[i] = src[i];
    dst[i] = '\0';
}

/* ── store: derived SQLite DB at <root>/.codeindex/index.kv ───────────
 * Raw sqlite3_step in the store carries `// raw-sql-ok:codeindex-derived`. */
/* Canonical generations are query-only. NULL also means "not published yet";
 * only the rebuild path may create a writable staging database. */
struct ci_store *ci_store_open(const char *root);
struct ci_store *ci_store_open_path(const char *dbpath);/* an explicit path (tmp build) */
void             ci_store_close(struct ci_store *s);
sqlite3         *ci_store_db(struct ci_store *s);
#if defined(ZCL_TESTING) && !defined(_WIN32)
bool codeindex_test_patch_eligible(struct ci_store *store, bool snapshot,
                                   bool rescan, bool inventory_changed);
#endif
void             ci_store_lock(struct ci_store *s);
void             ci_store_unlock(struct ci_store *s);

/* Lazy-open refresh: coalesces concurrent stale opens under the cross-process
 * rebuild lock. Public codeindex_rebuild() remains a forced recompute. */
bool ci_codeindex_refresh(struct codeindex *ci);
bool ci_codeindex_source_view_is_stale(struct codeindex *ci, bool *stale);

/* Owner-marker seam (codeindex_owner.c). The refusal record is thread-local
 * so a leaf can explain the refusal it just got without any caller passing a
 * buffer down through every open. */
void ci_owner_clear_refusal(void);
void ci_owner_record_refusal(struct codeindex *ci, const char *root);

/* single-writer transaction control */
bool ci_store_begin(struct ci_store *s);
bool ci_store_commit(struct ci_store *s);
bool ci_store_rollback(struct ci_store *s);

/* writes (require an open txn) */
bool ci_store_clear(struct ci_store *s);
/* Rebuild the docs table from the prose files under `root` (inside the open
 * write transaction). ci_docs_hash_file hashes one prose file the same way. */
bool ci_docs_refresh(struct ci_store *store, const char *root);
/* Shared source/prose byte accounting; hashes use the file domain 0x02. */
void ci_scan_hash_contents(const char *buf, size_t len, uint8_t out_sha3[32]);
int ci_scan_count_lines(const char *buf, size_t len);
bool ci_docs_hash_file(const char *root, const char *relpath, uint8_t out[32]);
bool ci_store_put_file(struct ci_store *s, const struct ci_file *f,
                       const uint8_t content_sha3[32], int64_t mtime,
                       int64_t *out_file_id);
bool ci_store_put_symbol(struct ci_store *s, const struct ci_symbol *sym);
bool ci_store_put_include(struct ci_store *s, int64_t file_id,
                          const char *dep_path);
bool ci_store_put_ref(struct ci_store *s, const char *callee,
                      const char *ref_file, int ref_line,
                      const char *enclosing);
bool ci_store_put_group(struct ci_store *s, const struct ci_group *g);
bool ci_store_meta_set(struct ci_store *s, const char *k, const void *v,
                       size_t vlen);
/* Record COUNT(*) of files/symbols/refs/groups in meta so a warm metrics
 * read does not scan the 608k-row refs table. Written at generation
 * commit; readers fall back to COUNT(*) when a key is absent. */
bool ci_store_write_table_count_meta(struct ci_store *s);
/* Serialize a committed in-memory store directly into an already-open private
 * regular-file capability. No pathname is opened or followed. */
bool ci_store_write_image_fd(struct ci_store *s, int fd);
/* Clone a validated immutable generation into a private staging descriptor,
 * then open that exact descriptor for derived-row replacement. POSIX only;
 * callers retain and publish the descriptor. */
bool ci_store_copy_image_fd(struct ci_store *s, int fd);
/* The one fd-to-fd image copy for staging and seeding. */
bool ci_copy_image_fd(int source_fd, int fd);
struct ci_store *ci_store_open_rw_fd(int fd);
/* Bind an already-validated private store descriptor (ownership/mode/nlink
 * checked by the caller) into a read-only immutable handle — the exact
 * binding discipline ci_store_open applies after its own checks. Takes
 * ownership of the descriptor. POSIX only. */
struct ci_store *ci_store_open_readonly_fd(int fd);
/* Serialize a committed in-memory store through one retained child file.
 * Used by the native Windows publisher, where an integer CRT descriptor is
 * not the directory-relative authority. */
bool ci_store_write_image_child(struct ci_store *s,
                                struct platform_directory_child *child);
bool ci_merkle_snapshot_image_load_windows(
    const char *root, const char *leaf, size_t maximum,
    unsigned char **image_out, size_t *length_out, bool *found);
bool ci_merkle_snapshot_image_save_windows(
    const char *root, const char *leaf, const unsigned char *image,
    size_t length);
bool ci_merkle_snapshot_image_forget_windows(const char *root,
                                             const char *leaf);

/* The racy-clean rule for Merkle leaves (codeindex_merkle_settled.c): the
 * second a pass begins in, and the mtime nanoseconds such a pass may record
 * for a leaf it just read. */
uint64_t ci_merkle_capture_second(void);
uint64_t ci_merkle_settled_mtime_nsec(uint64_t mtime_sec, uint64_t mtime_nsec,
                                      uint64_t captured_sec);

/* reads (self-locking; no open txn required) */
bool ci_store_meta_get(struct ci_store *s, const char *k, void *buf,
                       size_t cap, size_t *outlen, bool *found);
bool ci_store_symbol_by_name(struct ci_store *s, const char *name,
                             struct ci_symbol *out, bool *found);
bool ci_store_fill_symbol(sqlite3_stmt *stmt, struct ci_symbol *out);
bool ci_store_symbol_by_name_path(struct ci_store *s, const char *name,
                                  const char *def_path,
                                  struct ci_symbol *out, bool *found);
int  ci_store_defs_by_name(struct ci_store *s, const char *name,
                           struct ci_symbol *out, int cap);
int ci_store_find_symbols_exact(struct ci_store *s, const char *name,
                                struct ci_symbol *out, int cap);
enum codeindex_exact_status ci_store_find_symbols_exact_checked(
    struct ci_store *s, const char *name, struct ci_symbol *out, int cap,
    int *count);
int  ci_store_find_symbols(struct ci_store *s, const char *q,
                           struct ci_symbol *out, int cap);
int  ci_store_search_text(struct ci_store *s, const char *q,
                          struct ci_search_hit *out, int cap);
int  ci_store_caller_edges(struct ci_store *s, const char *callee,
                           struct ci_ref *out, int cap);
/* caller_edges restricted to the refs a macro or declaration of the .c file
 * `scope_path` can bind when that file's includer set is complete (see
 * ci_macro_ref_binds in codeindex_impact.c); same row shape and order. */
int  ci_store_scoped_caller_edges(struct ci_store *s, const char *callee,
                                  const char *scope_path,
                                  struct ci_ref *out, int cap);
int  ci_store_refs_by_callee(struct ci_store *s, const char *callee,
                             struct ci_ref *out, int cap);
/* Refs whose enclosing function is `enclosing` (the callee side of the call
 * graph), ordered by (ref_file, ref_line). Fills up to `cap`, returns count. */
int  ci_store_refs_by_enclosing(struct ci_store *s, const char *enclosing,
                                struct ci_ref *out, int cap);
int  ci_store_refs_by_callee_file(struct ci_store *s, const char *callee,
                                  const char *ref_file,
                                  struct ci_ref *out, int cap);
int  ci_store_refs_by_enclosing_file(struct ci_store *s,
                                     const char *enclosing,
                                     const char *ref_file,
                                     struct ci_ref *out, int cap);
bool ci_store_file_by_path(struct ci_store *s, const char *path,
                           struct ci_file *out, bool *found);
int  ci_store_list_groups(struct ci_store *s, struct ci_group *out, int cap);
int  ci_store_files_in_group(struct ci_store *s, const char *group,
                             struct ci_file *out, int cap);
int  ci_store_file_count(struct ci_store *s);
int  ci_store_files_page(struct ci_store *s, int offset,
                         struct ci_file *out, int cap);
int  ci_store_count_files_in_group(struct ci_store *s, const char *group,
                                   bool recursive);
bool ci_store_source_file_counts(struct ci_store *s,
                                 struct ci_source_file_counts *out);
int  ci_store_symbols_in_file(struct ci_store *s, const char *path,
                              struct ci_symbol *out, int cap);
int  ci_store_symbols_in_file_total(struct ci_store *s, const char *path,
                                    struct ci_symbol *out, int cap, int *total);
int  ci_store_includes_of_file_page(struct ci_store *s, const char *path,
                                    int offset, char (*out)[256], int cap);
/* Reverse of the above: indexed files that list `dep_path` as a compiler
 * prerequisite, sorted by path. Returns the count (>=0), -1 on error. */
int  ci_store_dependents_of_file(struct ci_store *s, const char *dep_path,
                                 char (*out)[256], int cap);
/* Total include edges in the store. ZERO means the depfile graph was ABSENT
 * when the index was built — an availability fact, not an empty answer. */
int64_t ci_store_include_edge_count(struct ci_store *s);
int ci_store_has_includes(struct ci_store *s);
struct ci_row_counts;
bool ci_store_row_counts(struct ci_store *s, struct ci_row_counts *out);

/* Canonical per-symbol row hash used for verify-on-read. Deterministic over
 * all card fields. */
void ci_symbol_row_hash(const struct ci_symbol *sym, uint8_t out[32]);
/* Canonical logical root over every source-derived row consumed by retrieval.
 * The projector holds the immutable store handle's lock for one exact SQL
 * snapshot, rejects malformed types/widths, and touches out only on success. */
bool ci_store_retrieval_projection_root(struct ci_store *s, uint8_t out[32]);
/* Compare the recomputed logical root with the sealed meta record. Missing or
 * malformed records are valid observations of an invalid generation. */
bool ci_store_retrieval_projection_is_valid(struct ci_store *s, bool *valid);
/* One cold build writes many scan shards in one transaction. Reuse its SQL
 * statements for that pass; incremental callers keep the single-path API. */
struct ci_scan_shard_writer {
    sqlite3_stmt *file;
    sqlite3_stmt *symbols;
    sqlite3_stmt *refs;
    sqlite3_stmt *insert;
};
bool ci_scan_shard_writer_open(struct ci_scan_shard_writer *writer,
                               struct ci_store *store, bool writing);
bool ci_scan_shard_writer_refresh(struct ci_scan_shard_writer *writer,
                                  const char *path);
bool ci_scan_shard_writer_close(struct ci_scan_shard_writer *writer);
bool ci_store_scan_shard_refresh(struct ci_store *s, const char *path);
bool ci_store_scan_shards_are_valid(struct ci_store *s, bool *valid);
bool ci_store_apply_pragmas(sqlite3 *db);
bool ci_store_ensure_schema(sqlite3 *db);
bool ci_store_ensure_ordered_indexes(sqlite3 *db);

/* ── source enumeration ───────────────────────────────────────────────
 * Deterministic, sorted, repo-relative .c/.h and .def paths across the
 * maintained roots declared in codeindex/source_roots.def. cb returns false to
 * abort. */
typedef bool (*ci_enum_cb)(const char *relpath, const struct stat *st,
                           void *user);
bool ci_enumerate_sources(const char *root, ci_enum_cb cb, void *user);

#if !defined(_WIN32)
bool ci_enumerate_source_slice(const char *root, ci_enum_cb cb, void *user,
                               size_t first, size_t stride);
#endif

/* Native source identity used by the Merkle leaf cache on every host. */
struct ci_merkle_stat_key {
    uint64_t dev, ino, size, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
};
typedef bool (*ci_merkle_source_cb)(const char *relpath,
    const struct ci_merkle_stat_key *key, void *user);
bool ci_enumerate_merkle_sources(const char *root,
    ci_merkle_source_cb cb, void *user);
#if !defined(_WIN32)
bool ci_merkle_source_slice(const char *root, ci_merkle_source_cb cb,
                            void *user, size_t first, size_t stride);
#endif
#if defined(_WIN32)
/* Preserve native file identity and subsecond timestamps for freshness keys;
 * the CRT stat adapter narrows these fields and is unsuitable for reuse. */
struct platform_directory_entry;
typedef bool (*ci_windows_source_cb)(
    const char *relpath, const struct platform_directory_entry *snapshot,
    void *user);
bool ci_enumerate_source_snapshots_windows(
    const char *root, ci_windows_source_cb cb, void *user);
#endif
/* True iff `relpath` names an X-macro registry (`*.def`): an include-graph node
 * that is hashed and filed but never handed to the C scanner. */
bool ci_path_is_registry(const char *relpath);
/* Fast freshness key for an exact source root already sealed in a generation.
 * It binds path + inode + size + mtime + ctime and never reads file bytes. */
bool ci_source_stat_root_sha3(const char *root, uint8_t out[32]);
/* Exact bytes and their metadata cache key from the same opened inodes. */
bool ci_source_roots_sha3(const char *root, uint8_t exact_out[32],
                          uint8_t stat_out[32]);

/* Shared deterministic store assembly. Platform publishers supply only the
 * retained staging/lock/replace transaction; scanning, metadata binding and
 * the in-memory SQLite generation stay identical on every host. */
void ci_source_root_init(struct sha3_256_ctx *sha);
void ci_source_root_add(struct sha3_256_ctx *sha, const char *relpath,
                        const uint8_t content_sha3[32]);
bool ci_merkle_source_root_sha3(const struct ci_merkle *m, uint8_t out[32]);
void ci_source_stat_root_init(struct sha3_256_ctx *sha);
void ci_source_stat_root_add_snapshot(
    struct sha3_256_ctx *sha, const char *relpath,
    const struct platform_positioned_file_snapshot *snap);
bool ci_build_store_memory(const char *root, int64_t build_start_ms,
                           struct ci_store **out_store,
                           uint8_t source_stat_out[32],
                           uint8_t dep_stat_out[32]);
bool ci_build_store_memory_with_merkle(
    const char *root, int64_t build_start_ms,
    const struct ci_merkle *expected_merkle, struct ci_store **out_store,
    uint8_t source_stat_out[32], uint8_t dep_stat_out[32]);
/* Reconcile staged rows from one depfile scan; its stat root must match
 * expected_stat before the resulting roots can be sealed. */
struct ci_dep_stat_inventory;
bool ci_reconcile_includes_with_expected(
    const char *root, struct ci_store *staged, const uint8_t expected_stat[32],
    const struct ci_dep_stat_inventory *expected_inv);
bool ci_build_store_incremental_with_expected(
    const char *root, struct ci_store *store, const struct ci_merkle_leaf *changed,
    int changed_count, const uint8_t dep_stat[32], const uint8_t merkle_root[32],
    const struct ci_dep_stat_inventory *expected_inv);
bool ci_reconcile_includes(const char *root, struct ci_store *store,
                           const uint8_t expected_stat[32]);
bool ci_build_store_incremental(const char *root, struct ci_store *store,
                                const struct ci_merkle_leaf *changed,
                                int changed_count,
                                const uint8_t dep_stat[32],
                                const uint8_t merkle_root[32]);
/* Same, for a caller whose immediately preceding ci_deps_scan already set the
 * include edge root and narrow-safety state this update stamps; it skips the
 * second depfile scan. */
bool ci_build_store_incremental_scanned(const char *root, struct ci_store *store,
                                        const struct ci_merkle_leaf *changed,
                                        int changed_count,
                                        const uint8_t dep_stat[32],
                                        const uint8_t merkle_root[32]);
int ci_store_diff_merkle_leaves(struct ci_store *store,
                                const struct ci_merkle_leaf *current,
                                int current_count,
                                struct ci_merkle_leaf *changed, int cap,
                                bool *inventory_same, int *inventory_overlap);

/* ── seeding a cold index from a sibling checkout (codeindex_seed.c) ───
 * What a seeding attempt did, for the one diagnostic line the cold open
 * prints. `seeded` false means nothing was adopted and the caller owes the
 * tree a deterministic cold build. */
struct ci_seed_outcome {
    bool seeded;
    char donor_kind[32];
    int  files_refreshed;
};

/* Fill an already-created private staging inode with the nearest sibling
 * checkout's published generation, refreshed onto THIS checkout's exact
 * sources. `current`/`current_count` are this checkout's live Merkle leaves in
 * canonical path order; `dep_stat` and `merkle_root` are the local freshness
 * keys the refreshed generation must seal. Returns true iff the staging inode
 * now holds a generation the caller may publish. Fails closed: every refusal
 * leaves the caller its ordinary cold build, which then truncates the staging
 * inode before writing. */
bool ci_seed_stage_generation(const char *root, int stagefd,
                              const struct ci_merkle_leaf *current,
                              int current_count, const uint8_t dep_stat[32],
                              const uint8_t merkle_root[32],
                              struct ci_seed_outcome *outcome);
bool ci_seed_stage_generation_with_expected(
    const char *root, int stagefd, const struct ci_merkle_leaf *current,
    int current_count, const uint8_t dep_stat[32], const uint8_t merkle_root[32],
    const struct ci_dep_stat_inventory *expected_inv, struct ci_seed_outcome *outcome);

/* Drop the seeding receipt from a staging store that is being patched in
 * place, so the receipt always describes the publication that wrote it. */
void ci_seed_receipt_clear(struct ci_store *store);

/* ── the publication ritual (codeindex_build.c, POSIX) ────────────────
 * The one cross-process discipline for placing a generation at
 * <root>/.codeindex/index.kv: owner-controlled directory capability,
 * exclusive rebuild.lock flock, unique private staging inode, atomic renameat,
 * fsync of file and directory. codeindex_fetch.c installs a verified fetched
 * image through the SAME ritual — a second copy would drift. */
struct ci_stage_identity {
    dev_t dev;
    ino_t ino;
};
bool ci_rebuild_lock_open(const char *root, char dir[CI_PATH_MAX],
                          int *out_dirfd, int *out_lockfd);
void ci_rebuild_lock_close(int dirfd, int lockfd);
bool ci_cleanup_orphan_stages(int dirfd);
bool ci_create_unique_stage(int dirfd, char name[128],
                            struct ci_stage_identity *identity, int *out_fd);
/* One unused `index.kv.tmp.<pid>.<seq>` staging name. No file is created. */
bool ci_stage_reserve_name(char name[128]);
bool ci_remove_legacy_sidecars(int dirfd);

/* Retire the legacy staging spare while the rebuild lock is held. */
void ci_spare_discard(int dirfd);

/* ── the C scanner (codeindex_scan.c) ─────────────────────────────────
 * Scan one in-tree file's text. Emits symbols and refs through callbacks.
 * relpath is repo-relative; is_header selects DEFINITION vs DECLARATION
 * handling for prototypes. Never aborts on messy input — degrades to
 * partial=true. `content_sha3` of the scanned bytes is returned in out_sha3.
 * `purpose_out` (may be NULL) receives the file's one-line self-description
 * derived from its leading block comment (§1.1 of docs/dev/palace-design.md);
 * "" when no leading comment precedes the first code token. */
typedef void (*ci_sym_cb)(const struct ci_symbol *sym, void *user);
/* `enclosing` is the name of the function the call site sits inside — the
 * greatest function definition whose def_line <= ref_line in the same file (C
 * does not nest functions; best-effort). Empty string when unattributed. */
typedef void (*ci_ref_cb)(const char *callee, const char *ref_file,
                          int ref_line, const char *enclosing, void *user);
bool ci_scan_file(const char *root, const char *relpath,
                  ci_sym_cb on_sym, ci_ref_cb on_ref, void *user,
                  uint8_t out_sha3[32], char purpose_out[CI_FILE_PURPOSE_MAX],
                  int *lines_out);
bool ci_scan_file_with_snapshot(
    const char *root, const char *relpath, ci_sym_cb on_sym,
    ci_ref_cb on_ref, void *user, uint8_t out_sha3[32],
    char purpose_out[CI_FILE_PURPOSE_MAX], int *lines_out,
    struct platform_positioned_file_snapshot *snapshot_out);

/* Pure text scanner (no file I/O) — the testable core. `src`/`len` is the raw
 * file text; the group is stamped into every emitted symbol. `purpose_out`
 * (may be NULL) receives the derived file purpose (see ci_scan_file).
 * Returns false for invalid input or required setup allocation failure.
 * Valid empty input succeeds; optional doc/attribution capture is best-effort. */
bool ci_scan_text(const char *src, size_t len, const char *relpath,
                  bool is_header, const char *group,
                  ci_sym_cb on_sym, ci_ref_cb on_ref, void *user,
                  char purpose_out[CI_FILE_PURPOSE_MAX]);

/* ── depfile parsing (codeindex_deps.c) ───────────────────────────────
 * Parse one make depfile: yields (source_relpath, dep_relpath) edges for
 * in-tree prerequisites. */
typedef void (*ci_dep_cb)(const char *src_relpath, const char *dep_relpath,
                          void *user);
/* Deterministically scan sorted .d inputs below build/. `cb` may be NULL for a
 * digest-only freshness check. out_root binds the exact depfile bytes parsed,
 * including an explicit marker when build/ is absent. */
bool ci_deps_scan(const char *root, ci_dep_cb cb, void *user,
                  uint8_t out_root[32]);
/* True after the latest deps scan saw a depfile that must not be answered
 * as a complete narrow include closure. */
bool ci_deps_include_narrow_unsafe(void);
/* The first rule that set that bit and the file it fired on, "" when the bit
 * is clear. Stored beside the bit as meta "include_narrow_cause". */
const char *ci_deps_include_narrow_cause(void);
struct ci_dep_stat_entry {
    char *relpath;
    struct platform_positioned_file_snapshot snapshot;
};
struct ci_dep_stat_inventory {
    struct ci_dep_stat_entry *entries;
    size_t count;
    bool valid;
    bool build_present;
};

/* Capture initializes an empty output. Failed captures leave it invalid.
 * Free a populated inventory before reusing it. */
void ci_dep_stat_inventory_free(struct ci_dep_stat_inventory *inv);
void ci_dep_stat_inventory_init(struct ci_dep_stat_inventory *inv,
                                size_t count, bool build_present);
void ci_dep_stat_inventory_finish(struct ci_dep_stat_inventory *inv,
                                  char **paths, bool ok);
void ci_deps_stat_inventory_diff(const struct ci_dep_stat_inventory *expected,
                                 const struct ci_dep_stat_inventory *observed,
                                 char *out, size_t cap);
bool ci_deps_stat_root_capture(const char *root, uint8_t out_root[32],
                               struct ci_dep_stat_inventory *out_inv);
bool ci_deps_scan_roots_inventory(const char *root, ci_dep_cb cb, void *user,
                                  uint8_t exact_out[32], uint8_t stat_out[32],
                                  struct ci_dep_stat_inventory *out_inv);

bool ci_deps_scan_roots(const char *root, ci_dep_cb cb, void *user,
                        uint8_t exact_out[32], uint8_t stat_out[32]);
/* Metadata cache key for ci_deps_scan's exact root. Both functions read the
 * live compile epoch of each object root and nothing else; this path reads no
 * depfile content. */
bool ci_deps_stat_root_sha3(const char *root, uint8_t out_root[32]);
/* Per-depfile stat() keys of the active inventory (the same set the stat root
 * hashes), names in one arena. Fails (nothing held), and stops collecting, past `cap`
 * files (the memo uses CI_DEPS_KEY_MAX); a missing build/ is a valid empty set. */
enum { CI_DEPS_KEY_MAX = 32768 };
struct ci_deps_key_ent {
    uint32_t off;    /* name offset into the arena */
    uint32_t dirlen; /* bytes of the directory prefix (0: directly in root) */
    struct ci_merkle_stat_key key;
};
struct ci_deps_keys {
    char *names;
    size_t names_len;
    struct ci_deps_key_ent *ent;
    size_t count;
};
typedef bool (*ci_dep_directory_cb)(const char *relative_path, void *user);
/* Enroll each selected directory before reading its inventory. Epoch selector
 * parents are included even when no current epoch can be resolved. Failure
 * refuses the key set, so an incomplete watch always falls back to a walk. */
bool ci_deps_stat_keys_watched(const char *root, struct ci_deps_keys *out,
                              size_t cap, ci_dep_directory_cb visit, void *user);
bool ci_deps_stat_keys(const char *root, struct ci_deps_keys *out, size_t cap);
bool ci_deps_keys_fill(const char *root, char *const *paths, size_t count,
                       struct ci_deps_keys *out);
void ci_deps_keys_free(struct ci_deps_keys *keys);

int ci_seed_worktree_boundary(const char *root, const char *child);

/* ── change-watched freshness memo (codeindex_fresh_memo.c) ────────────
 * A fresh verdict proved by a full walk is held for the process together
 * with an inotify watch armed before that walk. A hit means: the watch saw
 * nothing relevant and the store still carries the verified digests. Every
 * doubt falls back to the walk. */
struct ci_fresh_watch;
struct merkle_snapshot;
struct platform_positioned_file_snapshot;
bool ci_dep_snapshot(const char *root, const char *path,
                     struct platform_positioned_file_snapshot *snapshot);
enum { CI_STAT_THREADS = 4, CI_STAT_PAR_MIN = 2048 };
#if !defined(_WIN32)
void ci_stat_ranges(void *(*run)(void *), void **jobs, size_t slices);
bool ci_dep_snapshots(const char *root, char *const *paths, size_t count,
                      struct platform_positioned_file_snapshot *out);
#endif
#if defined(_WIN32)
/* No change-watch seam on Windows: every check walks. */
static inline bool ci_fresh_memo_hit(struct codeindex *ci) { (void)ci; return false; }
static inline struct ci_fresh_watch *ci_fresh_arm(const char *root)
{
    (void)root;
    return NULL;
}
static inline void ci_fresh_finish(struct ci_fresh_watch *w, struct codeindex *ci,
                                   bool fresh, struct merkle_snapshot *capture)
{
    (void)w; (void)ci; (void)fresh; (void)capture;
}
#else
bool ci_fresh_memo_hit(struct codeindex *ci);
struct ci_fresh_watch *ci_fresh_arm(const char *root);
void ci_fresh_finish(struct ci_fresh_watch *w, struct codeindex *ci, bool fresh,
                     struct merkle_snapshot *capture);
#endif
#ifdef ZCL_TESTING
void ci_test_note_freshness_walk(void);
#else
#define ci_test_note_freshness_walk() ((void)0)
#endif

#ifdef ZCL_TESTING
void ci_test_note_exact_bytes(uint64_t bytes);
#else
#define ci_test_note_exact_bytes(...) ((void)0)
#endif

/* ── group taxonomy (codeindex_group.c) ───────────────────────────────*/
/* Map a repo-relative path to its group id (e.g. "core/modules/net", "app/services",
 * "core", "tools", "config"). Writes "" for an unclassified path. */
void ci_group_for_path(const char *relpath, char out[64]);
/* Human-readable one-liner for a known group ("" if none). */
const char *ci_group_purpose(const char *group);
/* Emit the full fixed hierarchy into an open store txn. */
bool ci_group_emit_all(struct ci_store *s);

#endif /* ZCL_CODEINDEX_PRIV_H */
