/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Contained, immutable full-history consensus-state exporter. */
#define _GNU_SOURCE
#include "config/consensus_state_snapshot_export.h"
#include "base/bytes.h"
#include "config/consensus_state_bundle_validate.h"
#include "platform/fd_path.h"
#include "consensus_state_snapshot_export_internal.h"
#include "storage/consensus_db.h"    /* CONSENSUS_DB_FILENAME + legacy name */
#include "storage/progress_store.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#define EXPORT_SUBSYS "consensus_bundle_export"
bool consensus_export_fail(struct consensus_state_export_result *result,
                           enum consensus_state_export_status status,
                           const char *fmt, ...)
{
    char reason[384];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(reason, sizeof(reason), fmt, ap);
    va_end(ap);
    if (result) {
        result->status = status;
        snprintf(result->reason, sizeof(result->reason), "%s", reason);
    }
    LOG_WARN(EXPORT_SUBSYS, "%s", reason);
    return false;
}

/* Cancel-poll cadence for the SQLite progress handler: the VDBE invokes the
 * callback once per this many evaluated opcodes on the handled connection.
 * 20000 opcodes is single-digit milliseconds of worst-case cancel latency on
 * any host and costs one relaxed atomic load per poll. */
#define CONSENSUS_EXPORT_CANCEL_POLL_OPS 20000

bool consensus_export_cancelled(const _Atomic bool *cancel)
{
    return cancel && atomic_load_explicit(cancel, memory_order_relaxed);
}

static int consensus_export_cancel_xprogress(void *arg)
{
    return consensus_export_cancelled((const _Atomic bool *)arg) ? 1 : 0;
}

void consensus_export_install_cancel_handler(sqlite3 *db,
                                             const _Atomic bool *cancel)
{
    if (!db || !cancel)
        return;
    sqlite3_progress_handler(db, CONSENSUS_EXPORT_CANCEL_POLL_OPS,
                             consensus_export_cancel_xprogress,
                             (void *)cancel);
}

/* Case-insensitive prefix test used to reject an export output name that would
 * collide with a live store family. */
static bool export_name_has_prefix_ci(const char *name, const char *prefix)
{
    for (size_t i = 0; prefix[i] != '\0'; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '\0')
            return false;
        if (c >= 'A' && c <= 'Z')
            c = (unsigned char)(c - 'A' + 'a');
        if (c != (unsigned char)prefix[i])
            return false;
    }
    return true;
}

static bool output_name_valid(const char *name)
{
    if (!name || !name[0] || strchr(name, '/') || strchr(name, '?') ||
        strchr(name, '#') || strchr(name, '%') || strcmp(name, ".") == 0 ||
        strcmp(name, "..") == 0)
        return false;
    /* Refuse a name that would clobber EITHER live store — the consensus.db
     * kernel authority (post-flip) or the progress.kv projection store. */
    if (export_name_has_prefix_ci(name, CONSENSUS_DB_FILENAME) ||
        export_name_has_prefix_ci(name, CONSENSUS_DB_LEGACY_KERNEL_FILENAME))
        return false;
    return strlen(name) < CONSENSUS_EXPORT_NAME_MAX - 48;
}
void consensus_export_output_init(struct consensus_export_output_binding *output)
{
    memset(output, 0, sizeof(*output));
    output->dirfd = -1;
    output->temp_fd = -1;
}

static bool output_name_absent(const struct consensus_export_output_binding *output,
                               const char *name, int *error)
{
    struct stat st;
    errno = 0;
    int rc = fstatat(output->dirfd, name, &st, AT_SYMLINK_NOFOLLOW);
    *error = rc == 0 ? 0 : errno;
    return rc != 0 && *error == ENOENT;
}

static bool output_name_refused(struct consensus_state_export_result *result,
                                enum consensus_state_export_status status,
                                int error)
{
    if (error)
        return consensus_export_fail(result, status,
            "output name is uninspectable: errno=%d (%s)",
            error, strerror(error));
    return consensus_export_fail(result, status,
                                 "output name already exists");
}

static bool output_final_identity_matches(
    const struct consensus_export_output_binding *output, struct stat *st_out)
{
    struct stat st;
    if (!output || output->dirfd < 0 || !output->final_name[0] ||
        fstatat(output->dirfd, output->final_name, &st,
                AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        st.st_dev != output->temp_dev ||
        st.st_ino != output->temp_ino ||
        (st.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) != 0)
        return false;
    if (st_out)
        *st_out = st;
    return true;
}

static bool output_sidecars_absent(
    const struct consensus_export_output_binding *output,
    struct consensus_state_export_result *result)
{
    static const char *const suffixes[] = {"-journal", "-wal", "-shm"};
    char sidecar[CONSENSUS_EXPORT_NAME_MAX + 16];
    for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
        int n = snprintf(sidecar, sizeof(sidecar), "%s%s", output->final_name,
                         suffixes[i]);
        if (n <= 0 || (size_t)n >= sizeof(sidecar))
            return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                         "output sidecar name is too long");
        struct stat st;
        errno = 0;
        int rc = fstatat(output->dirfd, sidecar, &st, AT_SYMLINK_NOFOLLOW);
        int error = rc == 0 ? 0 : errno;
        if (rc == 0 || error != ENOENT) {
            if (error)
                return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                    "output sidecar %s is uninspectable: errno=%d (%s)",
                    suffixes[i], error, strerror(error));
            return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                         "output sidecar %s already exists", suffixes[i]);
        }
    }
    return true;
}

static bool output_link_fd(int source_fd, int destination_dirfd,
                           const char *destination_name,
                           struct consensus_state_export_result *result)
{
    char source[PATH_MAX];
    if (!platform_fd_path(source, sizeof(source), source_fd, NULL))
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "bundle link descriptor path construction failed");
    if (linkat(AT_FDCWD, source, destination_dirfd, destination_name,
               AT_SYMLINK_FOLLOW) == 0)
        return true;
    int error = errno;
    return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
        "atomic no-replace bundle link failed: errno=%d (%s)",
        error, strerror(error));
}

void consensus_export_output_close(struct consensus_export_output_binding *output)
{
    if (!output || output->abandon_on_close)
        return;
    if (output->vfs_registered) {
        (void)sqlite3_vfs_unregister(&output->vfs);
        output->vfs_registered = false;
    }
    if (output->temp_fd >= 0) {
        (void)close(output->temp_fd);
        output->temp_fd = -1;
    }
    if (output->dirfd >= 0) {
        (void)close(output->dirfd);
        output->dirfd = -1;
    }
}

static bool output_sqlite_close_strict(
    struct consensus_export_output_binding *output, sqlite3 **db)
{
    if (!db || !*db)
        return true;
    bool clean = true;
    sqlite3_stmt *stmt;
    while ((stmt = sqlite3_next_stmt(*db, NULL)) != NULL) {
        if (sqlite3_finalize(stmt) != SQLITE_OK)
            clean = false;
    }
    int rc = sqlite3_close(*db);
    if (rc != SQLITE_OK) {
        /* The VFS and pAppData are stack-external only while the binding is
         * retained. The caller intentionally leaks a heap binding on this
         * impossible-to-prove-close path rather than unregistering live
         * callbacks or manufacturing success. */
        output->abandon_on_close = true;
        return false;
    }
    *db = NULL;
    return clean;
}

bool consensus_export_output_open(
    const struct consensus_state_snapshot_export_request *request,
    struct consensus_export_output_binding *output,
    struct consensus_state_export_result *result)
{
    if (request->output_dir_fd < 0 || !output_name_valid(request->output_name))
        return consensus_export_fail(result, CONSENSUS_EXPORT_REFUSED,
                                     "output directory/name is invalid");
    int fd = fcntl(request->output_dir_fd, F_DUPFD_CLOEXEC, 3);
    if (fd < 0)
        return consensus_export_fail(result, CONSENSUS_EXPORT_REFUSED,
                                     "output directory descriptor duplicate failed");
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        (void)close(fd);
        return consensus_export_fail(result, CONSENSUS_EXPORT_REFUSED,
                                     "output descriptor is not a directory");
    }
    output->dirfd = fd;
    snprintf(output->final_name, sizeof(output->final_name), "%s",
             request->output_name);
    int error;
    if (!output_name_absent(output, output->final_name, &error)) {
        consensus_export_output_close(output);
        return output_name_refused(result, CONSENSUS_EXPORT_REFUSED, error);
    }
    return true;
}

#ifdef ZCL_TESTING
static void (*g_after_output_bind_hook)(void *) = NULL;
static void *g_after_output_bind_ctx = NULL;
static void (*g_after_staging_create_hook)(void *, int) = NULL;
static void *g_after_staging_create_ctx = NULL;
static void (*g_before_link_hook)(void *) = NULL;
static void *g_before_link_ctx = NULL;

void consensus_state_snapshot_export_test_set_after_output_bind_hook(
    void (*hook)(void *), void *ctx)
{
    g_after_output_bind_hook = hook;
    g_after_output_bind_ctx = ctx;
}

void consensus_state_snapshot_export_test_set_after_staging_create_hook(
    void (*hook)(void *, int), void *ctx)
{
    g_after_staging_create_hook = hook;
    g_after_staging_create_ctx = ctx;
}

void consensus_export_run_after_bind_hook(void)
{
    void (*hook)(void *) = g_after_output_bind_hook;
    void *ctx = g_after_output_bind_ctx;
    g_after_output_bind_hook = NULL;
    g_after_output_bind_ctx = NULL;
    if (hook)
        hook(ctx);
}

[[maybe_unused]] static void output_run_after_staging_create_hook(int staging_fd)
{
    void (*hook)(void *, int) = g_after_staging_create_hook;
    void *ctx = g_after_staging_create_ctx;
    g_after_staging_create_hook = NULL;
    g_after_staging_create_ctx = NULL;
    if (hook)
        hook(ctx, staging_fd);
}

static void output_run_before_link_hook(void)
{
    void (*hook)(void *) = g_before_link_hook;
    void *ctx = g_before_link_ctx;
    g_before_link_hook = NULL;
    g_before_link_ctx = NULL;
    if (hook)
        hook(ctx);
}
#else
void consensus_export_run_after_bind_hook(void) { }
[[maybe_unused]] static void output_run_after_staging_create_hook(int staging_fd)
{
    (void)staging_fd;
}
static void output_run_before_link_hook(void) { }
#endif

/* Defensive mode plus the FULL-durable pragma set on the staging database. */
[[maybe_unused]] static bool output_destination_configure(sqlite3 *destination,
                                                          char **error)
{
    int defensive = 0;
    return sqlite3_db_config(destination, SQLITE_DBCONFIG_DEFENSIVE, 1,
                             &defensive) == SQLITE_OK &&
           defensive == 1 &&
           sqlite3_exec(destination,
               "PRAGMA journal_mode=MEMORY;"
               "PRAGMA synchronous=FULL;"
               "PRAGMA temp_store=MEMORY;"
               "PRAGMA foreign_keys=ON;"
               "PRAGMA locking_mode=EXCLUSIVE;",
               NULL, NULL, error) == SQLITE_OK;
}

bool consensus_export_open_temp(struct consensus_export_output_binding *output,
                                sqlite3 **destination,
                                struct consensus_state_export_result *result)
{
    *destination = NULL;
#if !defined(__linux__)
    (void)output;
    return consensus_export_fail(
        result, CONSENSUS_EXPORT_OUTPUT_ERROR,
        "anonymous no-replace output staging is unavailable on this platform");
#else
    int name_error;
    if (!output_name_absent(output, output->final_name, &name_error))
        return output_name_refused(result, CONSENSUS_EXPORT_REFUSED,
                                   name_error);

    output->temp_fd = openat(output->dirfd, ".",
        O_TMPFILE | O_RDWR | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (output->temp_fd < 0)
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "anonymous output staging create failed");
    struct stat created;
    if (fstat(output->temp_fd, &created) != 0 || !S_ISREG(created.st_mode) ||
        created.st_nlink != 0) {
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "output staging descriptor identity invalid");
    }
    output->temp_dev = created.st_dev;
    output->temp_ino = created.st_ino;
    output_run_after_staging_create_hook(output->temp_fd);

    if (!output_vfs_register(output))
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "descriptor SQLite VFS register failed");
    int rc = sqlite3_open_v2("zcl-export-main", destination,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, output->vfs_name);
    struct stat opened;
    if (rc != SQLITE_OK || fstat(output->temp_fd, &opened) != 0 ||
        opened.st_dev != output->temp_dev || opened.st_ino != output->temp_ino ||
        opened.st_nlink != 0) {
        (void)output_sqlite_close_strict(output, destination);
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "output SQLite descriptor open failed");
    }
    char *error = NULL;
    bool ok = output_destination_configure(*destination, &error);
    if (error) {
        LOG_WARN(EXPORT_SUBSYS, "output durability configuration failed: %s",
                 error);
        sqlite3_free(error);
    }
    if (!ok) {
        (void)output_sqlite_close_strict(output, destination);
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "FULL-durable output setup failed");
    }
    return true;
#endif
}

static bool manifests_state_equal(
    const struct consensus_state_bundle_manifest *a,
    const struct consensus_state_bundle_manifest *b)
{
    return a->format_version == b->format_version &&
           a->sprout_pool_total == b->sprout_pool_total &&
           a->sapling_pool_total == b->sapling_pool_total &&
           a->height == b->height &&
           a->history_complete == b->history_complete &&
           a->source_clean == b->source_clean &&
           a->validation_profile == b->validation_profile &&
           a->activation_boundary == b->activation_boundary &&
           a->utxo_count == b->utxo_count &&
           a->total_supply == b->total_supply &&
           a->anchor_count == b->anchor_count;
}

static bool manifests_cursors_equal(
    const struct consensus_state_bundle_manifest *a,
    const struct consensus_state_bundle_manifest *b)
{
    return a->sprout_frontier_height == b->sprout_frontier_height &&
           a->sapling_frontier_height == b->sapling_frontier_height &&
           a->nullifier_count == b->nullifier_count &&
           a->sprout_source_cursor == b->sprout_source_cursor &&
           a->sapling_source_cursor == b->sapling_source_cursor &&
           a->nullifier_source_cursor == b->nullifier_source_cursor &&
           a->source_fold_cursor == b->source_fold_cursor;
}

static bool manifests_digests_equal(
    const struct consensus_state_bundle_manifest *a,
    const struct consensus_state_bundle_manifest *b)
{
    return memcmp(a->block_hash, b->block_hash, 32) == 0 &&
           memcmp(a->utxo_root, b->utxo_root, 32) == 0 &&
           memcmp(a->anchor_digest, b->anchor_digest, 32) == 0 &&
           memcmp(a->sprout_frontier_root, b->sprout_frontier_root, 32) == 0 &&
           memcmp(a->sapling_frontier_root, b->sapling_frontier_root, 32) == 0 &&
           memcmp(a->nullifier_digest, b->nullifier_digest, 32) == 0 &&
           memcmp(a->proof_manifest_digest, b->proof_manifest_digest, 32) == 0 &&
           memcmp(a->source_digest, b->source_digest, 32) == 0 &&
           memcmp(a->artifact_digest, b->artifact_digest, 32) == 0;
}

static bool manifests_equal(
    const struct consensus_state_bundle_manifest *a,
    const struct consensus_state_bundle_manifest *b)
{
    return manifests_state_equal(a, b) && manifests_cursors_equal(a, b) &&
           manifests_digests_equal(a, b);
}

/* True when two fstat snapshots of the sealed staging inode agree on identity,
 * mode, size and both timestamps and neither is linked. */
static bool export_stat_sealed_same(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_nlink == 0 && b->st_nlink == 0 &&
           a->st_mode == b->st_mode &&
           a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static bool output_staged_identity_valid(
    const struct consensus_export_output_binding *output,
    const struct stat *before)
{
    return S_ISREG(before->st_mode) &&
           before->st_dev == output->temp_dev &&
           before->st_ino == output->temp_ino &&
           before->st_nlink == 0 &&
           (before->st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) == 0;
}

/* Hardened read-only configuration of the reopened immutable bundle. */
static bool output_reopened_configure(sqlite3 *check, const _Atomic bool *cancel)
{
    int defensive = 0;
    int trusted = 1;
    consensus_export_install_cancel_handler(check, cancel);
    return sqlite3_db_config(check, SQLITE_DBCONFIG_DEFENSIVE, 1,
                             &defensive) == SQLITE_OK &&
           sqlite3_db_config(check, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0,
                             &trusted) == SQLITE_OK &&
           defensive == 1 && trusted == 0 &&
           sqlite3_exec(check, "PRAGMA query_only=ON", NULL, NULL, NULL) ==
               SQLITE_OK;
}

/* Configure, validate and compare the reopened bundle against the manifest. */
static bool output_reopened_matches(
    sqlite3 *check, const struct consensus_state_bundle_manifest *manifest,
    const _Atomic bool *cancel)
{
    struct consensus_state_bundle_manifest reopened;
    struct consensus_state_install_result validation;
    bool ok = output_reopened_configure(check, cancel);
    memset(&reopened, 0, sizeof(reopened));
    memset(&validation, 0, sizeof(validation));
    if (ok)
        ok = consensus_state_bundle_validate(check, &reopened, &validation);
    if (ok)
        ok = manifests_equal(manifest, &reopened);
    return ok;
}

/* Stage one: sync, make immutable, reopen read-only and validate. On success
 * *after is the sealed stat the publish stage compares against. */
static bool finalize_seal_validate(
    struct consensus_export_output_binding *output,
    const struct consensus_state_bundle_manifest *manifest,
    const _Atomic bool *cancel,
    struct consensus_state_export_result *result, struct stat *after)
{
    if (!output || output->temp_fd < 0)
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "bundle staging identity/sidecar invalid");
    if (!output_sidecars_absent(output, result))
        return false;
    if (fsync(output->temp_fd) != 0 ||
        fchmod(output->temp_fd, S_IRUSR) != 0 ||
        fsync(output->temp_fd) != 0)
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "bundle fsync/immutable mode failed");

    struct stat before;
    if (!consensus_export_seal_readonly(output, &before))
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "bundle writable staging descriptor retained");
    if (!output_staged_identity_valid(output, &before))
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "staged bundle identity/mode invalid");
    sqlite3 *check = NULL;
    if (sqlite3_open_v2("zcl-export-main", &check,
            SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX,
            output->vfs_name) != SQLITE_OK) {
        (void)output_sqlite_close_strict(output, &check);
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "immutable bundle reopen failed");
    }
    bool ok = output_reopened_matches(check, manifest, cancel);
    if (!output_sqlite_close_strict(output, &check))
        ok = false;
    if (!ok || fstat(output->temp_fd, after) != 0 ||
        !export_stat_sealed_same(&before, after))
        return consensus_export_fail(
            result, CONSENSUS_EXPORT_OUTPUT_ERROR,
            "independent immutable bundle validation failed");
    return true;
}

/* True when the staging file still digests to sealed_digest and its stat is
 * unchanged from after, i.e. nothing touched it across the pre-link hook. */
static bool output_unchanged_after_hook(
    const struct consensus_export_output_binding *output,
    const struct stat *after, const uint8_t sealed_digest[32])
{
    uint8_t after_hook_digest[32];
    struct stat after_hook;
    return consensus_export_descriptor_digest(output->temp_fd,
                                              after_hook_digest) &&
           memcmp(sealed_digest, after_hook_digest, 32) == 0 &&
           fstat(output->temp_fd, &after_hook) == 0 &&
           export_stat_sealed_same(&after_hook, after);
}

/* True when the published name is the sealed inode with the same content and
 * a change time no earlier than the sealed one. */
static bool output_published_matches(
    const struct consensus_export_output_binding *output,
    const struct stat *after, const uint8_t sealed_digest[32])
{
    struct stat published;
    uint8_t published_digest[32];
    return output_final_identity_matches(output, &published) &&
           published.st_size == after->st_size &&
           published.st_mtim.tv_sec == after->st_mtim.tv_sec &&
           published.st_mtim.tv_nsec == after->st_mtim.tv_nsec &&
           published.st_ctim.tv_sec >= after->st_ctim.tv_sec &&
           (published.st_ctim.tv_sec != after->st_ctim.tv_sec ||
            published.st_ctim.tv_nsec >= after->st_ctim.tv_nsec) &&
           consensus_export_descriptor_digest(output->temp_fd,
                                              published_digest) &&
           memcmp(sealed_digest, published_digest, 32) == 0;
}

/* Stage two: digest the sealed file, link it no-replace and prove the link. */
static bool finalize_publish(
    struct consensus_export_output_binding *output, const struct stat *after,
    struct consensus_state_export_result *result)
{
    uint8_t sealed_digest[32];
    if (!consensus_export_descriptor_digest(output->temp_fd, sealed_digest))
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "sealed bundle complete-file digest failed");
    output_run_before_link_hook();
    if (!output_unchanged_after_hook(output, after, sealed_digest))
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "bundle changed after immutable validation");
    int error;
    if (!output_name_absent(output, output->final_name, &error))
        return output_name_refused(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                   error);
    if (!output_sidecars_absent(output, result))
        return false;
    if (!output_link_fd(output->temp_fd, output->dirfd, output->final_name, result))
        return false;
    if (!output_published_matches(output, after, sealed_digest) ||
        fsync(output->dirfd) != 0) {
        /* Never unlink after a separate identity check: a concurrent name
         * replacement could turn cleanup into deletion of an unrelated file.
         * The result remains refused and no activation caller exists; an
         * ambiguous fully-validated link is left for explicit inspection. */
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "bundle published identity/durability ambiguous");
    }
    return true;
}

bool consensus_export_finalize_temp(
    struct consensus_export_output_binding *output,
    const struct consensus_state_bundle_manifest *manifest,
    const _Atomic bool *cancel,
    struct consensus_state_export_result *result)
{
    struct stat after;
    return finalize_seal_validate(output, manifest, cancel, result, &after) &&
           finalize_publish(output, &after, result);
}

/* Shared derive+write core used by BOTH exporter entries. Runs the proof, opens
 * the anonymous staging inode, writes the bundle, and strictly closes the dest.
 * The CALLER owns the SOURCE read transaction (a held lock+BEGIN on the owned
 * handle for the offline mint, or a private WAL-snapshot BEGIN for the live
 * exporter). *manifest is filled for finalize_temp/result on success. */
bool consensus_export_prove_write(
    sqlite3 *source,
    const struct consensus_state_snapshot_export_request *request,
    struct consensus_export_output_binding *output,
    struct consensus_state_bundle_manifest *manifest,
    struct consensus_state_export_result *result)
{
    struct consensus_state_source_receipt receipt;
    memset(&receipt, 0, sizeof(receipt));
    struct consensus_state_bundle_proof_summary
        proofs[CONSENSUS_STATE_BUNDLE_PROOF_COUNT];
    memset(proofs, 0, sizeof(proofs));
    struct consensus_state_bundle_proof_parent parent;
    memset(&parent, 0, sizeof(parent));
    sqlite3 *destination = NULL;

    /* Entry gate: a cancel that landed before the walk starts must not launch
     * a multi-minute prove. Mid-walk cancels arrive through the progress
     * handlers (installed below and by the live entry on its snapshot). */
    if (consensus_export_cancelled(request->cancel_requested))
        return consensus_export_fail(result, CONSENSUS_EXPORT_CANCELLED,
                                     "export cancelled before the prove started");

    bool ok = consensus_export_prove_source(
        source, request, manifest, &receipt, proofs, &parent, result);
    if (ok)
        ok = consensus_export_open_temp(output, &destination, result);
    if (destination)
        consensus_export_install_cancel_handler(destination,
                                                request->cancel_requested);
    if (ok)
        ok = consensus_export_write_bundle(source, destination, manifest,
                                           &receipt, proofs, &parent, result);
    if (destination) {
        if (!output_sqlite_close_strict(output, &destination) && ok) {
            (void)consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                        "bundle close failed");
            ok = false;
        }
        destination = NULL;
    }
    /* An interrupted statement surfaces as an ordinary proof/output failure;
     * when the cancel flag is set, name it what it is so the caller never
     * accounts a shutdown abort as an export outage. */
    if (!ok && consensus_export_cancelled(request->cancel_requested))
        (void)consensus_export_fail(result, CONSENSUS_EXPORT_CANCELLED,
                                    "export cancelled by shutdown request");
    return ok;
}

/* Fill the EXPORTED result on success — identical for both entries. */
void consensus_export_fill_success(
    const struct consensus_state_bundle_manifest *manifest,
    struct consensus_state_export_result *result)
{
    if (!result)
        return;
    result->status = CONSENSUS_EXPORT_EXPORTED;
    result->history_complete = true;
    result->source_clean = manifest->source_clean;
    result->validation_profile = manifest->validation_profile;
    result->height = manifest->height;
    result->utxo_count = manifest->utxo_count;
    result->anchor_count = manifest->anchor_count;
    result->nullifier_count = manifest->nullifier_count;
    memcpy(result->artifact_digest, manifest->artifact_digest, 32);
    snprintf(result->reason, sizeof(result->reason),
             "exported immutable %s height=%d source=%s profile=%s",
             manifest->format_version == CONSENSUS_STATE_BUNDLE_V2
                 ? CONSENSUS_STATE_BUNDLE_SCHEMA_V2 : CONSENSUS_STATE_BUNDLE_SCHEMA_V1,
             manifest->height,
             manifest->source_clean ? "clean" : "dirty",
             manifest->validation_profile == CONSENSUS_STATE_VALIDATION_FULL
                 ? "full" : "checkpoint_fold");
}

/* Refuse a NULL, foreign-handle or out-of-range request before any output
 * descriptor is touched. */
static bool export_request_valid(
    sqlite3 *progress_db,
    const struct consensus_state_snapshot_export_request *request,
    struct consensus_state_export_result *result)
{
    if (!progress_db || !request)
        return consensus_export_fail(result, CONSENSUS_EXPORT_REFUSED,
                                     "NULL progress_db/request");
    if (progress_store_db() != progress_db)
        return consensus_export_fail(result, CONSENSUS_EXPORT_REFUSED,
                                     "source is not the owned progress.kv handle");
    if (request->expected_height < 0 ||
        request->expected_height >= INT32_MAX ||
        !zcl_bytes_any_set(request->expected_block_hash, 32))
        return consensus_export_fail(
            result, CONSENSUS_EXPORT_REFUSED,
            "invalid expected source height/hash (height=%d hash_nonzero=%d)",
            request->expected_height,
            zcl_bytes_any_set(request->expected_block_hash, 32)
                ? 1 : 0);
    return true;
}

/* Open the frozen source transaction; *source_tx is true only after BEGIN. */
static bool export_begin_source(
    sqlite3 *progress_db, struct consensus_state_export_result *result,
    bool *source_tx)
{
    *source_tx = false;
    if (sqlite3_get_autocommit(progress_db) == 0)
        return consensus_export_fail(result, CONSENSUS_EXPORT_REFUSED,
                                     "source already has an open transaction");
    if (sqlite3_exec(progress_db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK)
        return consensus_export_fail(result, CONSENSUS_EXPORT_STORE_ERROR,
                                     "frozen source transaction begin failed");
    *source_tx = true;
    return true;
}

/* Commit (ok) or roll back the frozen source transaction; returns the new ok. */
static bool export_end_source(
    sqlite3 *progress_db, bool ok,
    struct consensus_state_export_result *result)
{
    const char *finish = ok ? "COMMIT" : "ROLLBACK";
    if (sqlite3_exec(progress_db, finish, NULL, NULL, NULL) == SQLITE_OK)
        return ok;
    if (ok)
        (void)consensus_export_fail(
            result, CONSENSUS_EXPORT_STORE_ERROR,
            "frozen source transaction close failed");
    sqlite3_exec(progress_db, "ROLLBACK", NULL, NULL, NULL);
    return false;
}

/* Close the output binding and free it unless the close abandoned it. */
static void export_release_output(struct consensus_export_output_binding *output)
{
    consensus_export_output_close(output);
    if (!output->abandon_on_close)
        free(output);
}

bool consensus_state_snapshot_export(
    sqlite3 *progress_db,
    const struct consensus_state_snapshot_export_request *request,
    struct consensus_state_export_result *result)
{
    if (result)
        memset(result, 0, sizeof(*result));
    if (!export_request_valid(progress_db, request, result))
        return false;

    struct consensus_export_output_binding *output = zcl_calloc(
        1, sizeof(*output), "consensus_export_output_binding");
    if (!output)
        return consensus_export_fail(result, CONSENSUS_EXPORT_OUTPUT_ERROR,
                                     "output binding allocation failed");
    consensus_export_output_init(output);
    if (!consensus_export_output_open(request, output, result)) {
        free(output);
        return false;
    }
    consensus_export_run_after_bind_hook();

    struct consensus_state_bundle_manifest manifest;
    memset(&manifest, 0, sizeof(manifest));
    bool source_tx = false;

    progress_store_tx_lock();
    bool ok = export_begin_source(progress_db, result, &source_tx);
    if (ok)
        ok = consensus_export_prove_write(progress_db, request, output, &manifest,
                                result);
    if (source_tx)
        ok = export_end_source(progress_db, ok, result);
    progress_store_tx_unlock();

    if (ok)
        ok = consensus_export_finalize_temp(output, &manifest,
                                            request->cancel_requested, result);
    if (!ok) {
        export_release_output(output);
        return false;
    }
    consensus_export_fill_success(&manifest, result);
    export_release_output(output);
    return true;
}

#endif
