/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * PURPOSE: Inspect producer containment before mutating the node datadir,
 * including committed state that exists only in a kill-9-surviving WAL. */
#define _GNU_SOURCE
#include "config/boot.h"
#include "boot_timing_marks_internal.h"
#include "config/mint_anchor_progress.h"
#include "base/hex.h"
#include "chain/checkpoints.h"
#include "event/event.h"
#include "platform/system_memory.h"
#include "platform/temp_directory.h"
#include "services/disk_monitor.h"
#include "storage/consensus_db.h" /* consensus_db_kernel_store_path + names */
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "json/json.h"
#if defined(_WIN32)
#include "platform/directory_transaction.h"
#include "platform/private_directory.h"
#include "platform/rng.h"
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
struct windows_preflight_source {
    const char *leaf;
    struct platform_directory_child child;
    struct platform_directory_child_info identity;
    bool exists;
};
static bool windows_info_equal(const struct platform_directory_child_info *a, const struct platform_directory_child_info *b) {
    return a->size == b->size && a->volume == b->volume && a->file_low == b->file_low && a->file_high == b->file_high &&
           a->link_count == b->link_count && a->modified_seconds == b->modified_seconds &&
           a->modified_nanoseconds == b->modified_nanoseconds && a->changed_seconds == b->changed_seconds &&
           a->changed_nanoseconds == b->changed_nanoseconds && a->current_user_only == b->current_user_only;
}

static bool windows_source_open(struct platform_directory_transaction *dir, struct windows_preflight_source *source) {
    platform_directory_child_init(&source->child);
    enum platform_directory_result result = platform_directory_child_open_result(dir, source->leaf, false, false, &source->child, NULL);
    source->exists = result == PLATFORM_DIRECTORY_OK;
    return result == PLATFORM_DIRECTORY_MISSING ||
           (source->exists && platform_directory_child_info(&source->child, &source->identity) && source->identity.current_user_only);
}

static bool windows_source_unchanged(struct platform_directory_transaction *dir, struct windows_preflight_source *source) {
    struct platform_directory_child named;
    platform_directory_child_init(&named);
    enum platform_directory_result result = platform_directory_child_open_result(dir, source->leaf, false, false, &named, NULL);
    if (!source->exists)
        return result == PLATFORM_DIRECTORY_MISSING;
    struct platform_directory_child_info retained = {0}, current = {0};
    bool ok = result == PLATFORM_DIRECTORY_OK && platform_directory_child_info(&source->child, &retained) &&
              platform_directory_child_info(&named, &current) && windows_info_equal(&source->identity, &retained) &&
              windows_info_equal(&source->identity, &current);
    platform_directory_child_close(&named);
    return ok;
}

static bool windows_copy_source(struct platform_directory_transaction *destination, struct windows_preflight_source *source) {
    if (!source->exists)
        return true;
    struct platform_directory_child output;
    platform_directory_child_init(&output);
    if (!platform_directory_child_create(destination, source->leaf, &output))
        return false;
    uint8_t buffer[64u * 1024u];
    uint64_t offset = 0;
    bool ok = true;
    while (offset < source->identity.size) {
        size_t want = sizeof(buffer);
        uint64_t left = source->identity.size - offset;
        if (left < want)
            want = (size_t)left;
        int64_t got = platform_directory_child_read(&source->child, buffer, want, offset);
        if (got <= 0 || !platform_directory_child_write_exact(&output, buffer, (size_t)got, offset)) {
            ok = false;
            break;
        }
        offset += (uint64_t)got;
    }
    if (ok)
        ok = platform_directory_child_truncate(&output, offset) && platform_directory_child_flush(&output);
    platform_directory_child_close(&output);
    return ok;
}

static bool windows_temp_path(char out[32768]) {
    wchar_t wide[32768];
    DWORD length = GetTempPathW(32768, wide);
    uint8_t random[16];
    if (length == 0 || length >= 32768 || !rng_fill(random, sizeof(random)))
        return false;
    char suffix[33];
    zcl_hex_encode(random, sizeof(random), suffix);
    int utf8 = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, (int)length, out, 32768, NULL, NULL);
    int written = utf8 > 0 ? snprintf(out + utf8, 32768u - (size_t)utf8, "z23-preflight-%s", suffix) : -1;
    return utf8 > 0 && written > 0 && (size_t)written < 32768u - (size_t)utf8;
}

enum windows_preflight_family_kind {
    WINDOWS_PREFLIGHT_KERNEL,
    WINDOWS_PREFLIGHT_PROJECTION,
};

static bool windows_projection_table_allowed(const char *name) {
    static const char *const allowed[CONSENSUS_DB_PROJECTION_STAY_COUNT] = {
        CONSENSUS_DB_PROJECTION_STAY_NAMES,
    };
    if (!name)
        return false;
    for (size_t i = 0; i < CONSENSUS_DB_PROJECTION_STAY_COUNT; ++i)
        if (strcmp(name, allowed[i]) == 0)
            return true;
    return false;
}

static bool windows_projection_table_object(const char *type, const char *name, const char *table) {
    return type && strcmp(type, "table") == 0 && name &&
           table && strcmp(name, table) == 0 &&
           windows_projection_table_allowed(name);
}

static bool windows_projection_index_object(const char *type, const char *table) {
    return type && strcmp(type, "index") == 0 &&
           windows_projection_table_allowed(table);
}

static bool windows_projection_trigger_object(const char *type, const char *name,
                                              const char *table) {
    return type && strcmp(type, "trigger") == 0 &&
           name && strcmp(name, "address_index_save_spend") == 0 &&
           table && strcmp(table, "address_index") == 0;
}

static void windows_projection_db_error(char *reason, size_t reason_size, const char *what, sqlite3 *db) {
    if (reason && reason_size)
        snprintf(reason, reason_size,
                 "projection schema %s failed: %s", what,
                 sqlite3_errmsg(db));
}

static void windows_projection_reject_row(char *reason, size_t reason_size, const char *type,
                                          const char *name, const char *table) {
    if (reason && reason_size)
        snprintf(reason, reason_size,
                 "progress.kv is not projection-only: "
                 "type=%s name=%s table=%s",
                 type ? type : "(null)", name ? name : "(null)",
                 table ? table : "(null)");
}

/* Report whether a sqlite_schema row is an allowed projection-only object. */
static bool windows_projection_row_allowed(const char *type, const char *name, const char *table) {
    bool table_object = windows_projection_table_object(type, name, table);
    bool index_object = windows_projection_index_object(type, table);
    bool trigger_object = windows_projection_trigger_object(type, name, table);
    return table_object || index_object || trigger_object;
}

static bool windows_projection_snapshot_allowed(sqlite3 *db, char *reason,
                                                 size_t reason_size) {
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT type,name,tbl_name FROM sqlite_schema "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        windows_projection_db_error(reason, reason_size, "enumeration", db);
        return false;
    }
    bool ok = true;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) { // raw-sql-ok:boot-readonly-preflight
        const char *type = (const char *)sqlite3_column_text(stmt, 0);
        const char *name = (const char *)sqlite3_column_text(stmt, 1);
        const char *table = (const char *)sqlite3_column_text(stmt, 2);
        if (!windows_projection_row_allowed(type, name, table)) {
            windows_projection_reject_row(reason, reason_size, type, name, table);
            ok = false;
            break;
        }
    }
    if (ok && rc != SQLITE_DONE) {
        windows_projection_db_error(reason, reason_size, "read", db);
        ok = false;
    }
    sqlite3_finalize(stmt);
    return ok;
}

static bool windows_inspect_snapshot(const char *path,
                                     enum windows_preflight_family_kind kind,
                                     char *reason, size_t reason_size) {
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, NULL);
    bool ok = rc == SQLITE_OK && sqlite3_exec(db, "PRAGMA query_only=ON", NULL, NULL, NULL) == SQLITE_OK;
    if (ok && kind == WINDOWS_PREFLIGHT_KERNEL)
        ok = mint_anchor_normal_boot_allowed(db, reason, reason_size);
    if (ok && kind == WINDOWS_PREFLIGHT_PROJECTION)
        ok = windows_projection_snapshot_allowed(db, reason, reason_size);
    if (db && sqlite3_close(db) != SQLITE_OK)
        ok = false;
    return ok;
}

static void windows_sources_close(struct windows_preflight_source files[3]) {
    for (size_t i = 0; i < 3; ++i)
        platform_directory_child_close(&files[i].child);
}

static bool windows_family_names(const char *base, char wal[80], char shm[80]) {
    int nw = snprintf(wal, 80, "%s-wal", base);
    int ns = snprintf(shm, 80, "%s-shm", base);
    if (nw <= 0 || (size_t)nw >= 80 || ns <= 0 || (size_t)ns >= 80) {
        fprintf(stderr, "FATAL: normal node boot preflight failed "
                        "stage=family_names family=%s\n", base);
        return false;
    }
    return true;
}

static bool windows_family_open_sources(struct platform_directory_transaction *source_dir, const char *base,
                                        struct windows_preflight_source files[3], bool *present) {
    bool ok = true;
    for (size_t i = 0; ok && i < 3; ++i) {
        ok = windows_source_open(source_dir, &files[i]);
        if (!ok)
            fprintf(stderr, "FATAL: normal node boot preflight failed "
                            "stage=source_open family=%s leaf=%s "
                            "windows_error=%lu\n", base, files[i].leaf,
                    (unsigned long)GetLastError());
    }
    *present = ok && files[0].exists;
    if (ok && !files[0].exists) {
        ok = !files[1].exists && !files[2].exists;
        if (!ok)
            fprintf(stderr, "FATAL: normal node boot preflight failed "
                            "stage=orphan_sidecar family=%s wal=%s shm=%s\n",
                    base, files[1].exists ? "present" : "missing",
                    files[2].exists ? "present" : "missing");
    }
    return ok;
}

static bool windows_family_temp_create(const char *base, char temp[32768]) {
    bool created = false;
    for (unsigned attempt = 0; !created && attempt < 32u; ++attempt) {
        if (!windows_temp_path(temp))
            break;
        created = platform_private_directory_create(temp);
    }
    if (!created)
        fprintf(stderr, "FATAL: normal node boot preflight failed "
                        "stage=temp_create family=%s windows_error=%lu\n",
                base, (unsigned long)GetLastError());
    return created;
}

static bool windows_family_snapshot_copy(struct platform_directory_transaction *copy, const char *temp, bool created,
                                         const char *base, struct windows_preflight_source files[3]) {
    bool ok = created && platform_directory_transaction_open(copy, temp);
    if (created && !ok)
        fprintf(stderr, "FATAL: normal node boot preflight failed "
                        "stage=temp_open family=%s windows_error=%lu\n",
                base, (unsigned long)GetLastError());
    for (size_t i = 0; ok && i < 2; ++i) {
        ok = windows_copy_source(copy, &files[i]);
        if (!ok)
            fprintf(stderr, "FATAL: normal node boot preflight failed "
                            "stage=snapshot_copy family=%s leaf=%s "
                            "windows_error=%lu\n", base, files[i].leaf,
                    (unsigned long)GetLastError());
    }
    if (ok) {
        ok = platform_directory_transaction_flush(copy);
        if (!ok)
            fprintf(stderr, "FATAL: normal node boot preflight failed "
                            "stage=snapshot_flush family=%s "
                            "windows_error=%lu\n", base,
                    (unsigned long)GetLastError());
    }
    return ok;
}

static bool windows_family_sources_stable(struct platform_directory_transaction *source_dir, const char *base,
                                          struct windows_preflight_source files[3], const char *stage) {
    bool ok = true;
    for (size_t i = 0; ok && i < 3; ++i) {
        ok = windows_source_unchanged(source_dir, &files[i]);
        if (!ok)
            fprintf(stderr, "FATAL: normal node boot preflight failed "
                            "stage=%s family=%s "
                            "leaf=%s windows_error=%lu\n", stage, base,
                    files[i].leaf, (unsigned long)GetLastError());
    }
    return ok;
}

static bool windows_family_inspect_copy(const char *temp, const char *base, enum windows_preflight_family_kind kind) {
    char snapshot[32768];
    int n = snprintf(snapshot, sizeof(snapshot), "%s\\%s", temp, base);
    char reason[512] = {0};
    if (n <= 0 || (size_t)n >= sizeof(snapshot) ||
        !windows_inspect_snapshot(snapshot, kind, reason,
                                  sizeof(reason))) {
        fprintf(stderr, "FATAL: normal node boot refused before datadir mutation: %s\n",
                reason[0] ? reason : "kernel snapshot inspection failed");
        return false;
    }
    return true;
}

static bool windows_family_unlink_copy(struct platform_directory_transaction *copy, const char *base, bool created) {
    bool ok = true;
    static const char *const suffixes[] = {"", "-wal", "-shm", "-journal"};
    for (size_t i = 0; created && i < 4; ++i) {
        char leaf[80];
        int nl = snprintf(leaf, sizeof(leaf), "%s%s", base, suffixes[i]);
        enum platform_directory_result removed =
            nl > 0 && (size_t)nl < sizeof(leaf) ? platform_directory_child_unlink_result(copy, leaf) : PLATFORM_DIRECTORY_INVALID;
        if (removed != PLATFORM_DIRECTORY_OK && removed != PLATFORM_DIRECTORY_MISSING) {
            fprintf(stderr, "FATAL: normal node boot preflight failed "
                            "stage=temp_unlink family=%s leaf=%s result=%d\n",
                    base, leaf, (int)removed);
            ok = false;
        }
    }
    return ok;
}

static bool windows_family_cleanup(struct platform_directory_transaction *copy, const char *temp, const char *base,
                                   bool created) {
    bool ok = windows_family_unlink_copy(copy, base, created);
    platform_directory_transaction_close(copy);
    if (created && !platform_private_directory_remove_empty(temp)) {
        fprintf(stderr, "FATAL: normal node boot preflight failed "
                        "stage=temp_remove family=%s windows_error=%lu\n",
                base, (unsigned long)GetLastError());
        ok = false;
    }
    return ok;
}

/* Copy the family to a private temp directory, inspect the copy, and verify
 * source stability both before and after the inspection. */
static bool windows_family_copy_and_inspect(struct platform_directory_transaction *source_dir,
                                            struct platform_directory_transaction *copy, const char *temp,
                                            const char *base, bool created, enum windows_preflight_family_kind kind,
                                            struct windows_preflight_source files[3]) {
    bool ok = windows_family_snapshot_copy(copy, temp, created, base, files);
    if (ok)
        ok = windows_family_sources_stable(source_dir, base, files, "source_changed_before_inspect");
    if (ok)
        ok = windows_family_inspect_copy(temp, base, kind);
    if (ok)
        ok = windows_family_sources_stable(source_dir, base, files, "source_changed_after_inspect");
    return ok;
}

static bool windows_family_preflight(struct platform_directory_transaction *source_dir, const char *datadir, const char *base,
                                     enum windows_preflight_family_kind kind,
                                     bool *present) {
    char wal[80], shm[80];
    if (!windows_family_names(base, wal, shm))
        return false;
    struct windows_preflight_source files[3] = {{.leaf = base}, {.leaf = wal}, {.leaf = shm}};
    bool ok = windows_family_open_sources(source_dir, base, files, present);
    if (!ok || !*present) {
        windows_sources_close(files);
        return ok;
    }

    char temp[32768] = {0};
    bool created = windows_family_temp_create(base, temp);
    struct platform_directory_transaction copy;
    platform_directory_transaction_init(&copy);
    ok = windows_family_copy_and_inspect(source_dir, &copy, temp, base, created, kind, files);
    windows_sources_close(files);

    if (!windows_family_cleanup(&copy, temp, base, created))
        ok = false;
    (void)datadir;
    return ok;
}

/* Run the kernel and projection family preflights in order, stopping after
 * the first family that fails. */
static bool windows_run_family_preflights(struct platform_directory_transaction *source, const char *datadir,
                                          bool *consensus_present, bool *projection_present) {
    bool ok = windows_family_preflight(
        source, datadir, CONSENSUS_DB_FILENAME,
        WINDOWS_PREFLIGHT_KERNEL, consensus_present);
    if (ok)
        ok = windows_family_preflight(
            source, datadir, CONSENSUS_DB_LEGACY_KERNEL_FILENAME,
            WINDOWS_PREFLIGHT_PROJECTION, projection_present);
    return ok;
}

bool boot_mint_anchor_normal_boot_preflight(const char *datadir) {
    struct platform_directory_transaction source;
    platform_directory_transaction_init(&source);
    if (!datadir || !datadir[0] || !platform_directory_transaction_open(&source, datadir)) {
        fprintf(stderr, "FATAL: normal node boot preflight failed "
                        "stage=datadir_open datadir=%s windows_error=%lu\n",
                datadir ? datadir : "(null)",
                (unsigned long)GetLastError());
        return false;
    }
    bool consensus_present = false, projection_present = false;
    bool ok = windows_run_family_preflights(&source, datadir, &consensus_present, &projection_present);
    platform_directory_transaction_close(&source);
    (void)consensus_present;
    (void)projection_present;
    return ok;
}
#ifdef ZCL_TESTING
void boot_mint_anchor_preflight_stage_hook_for_test(void (*hook)(const char *stage, void *ctx), void *ctx) {
    (void)hook;
    (void)ctx;
}
#endif
bool boot_mint_anchor_preflight_dump_state_json(struct json_value *out, const char *key) {
    (void)out;
    (void)key;
    return false;
}
#else

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include "config/boot_error.h"
#define PREFLIGHT_SUBSYS "mint_anchor"

struct preflight_source_file {
    const char *name;
    int fd;
    bool exists;
    struct stat identity;
};

/* Record why the preflight is about to refuse, once: the first reason wins so
 * the root cause is never overwritten by a later knock-on failure, and every
 * failure is logged once here with its context. */
static void preflight_reason_set(char *reason, size_t cap, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
static void preflight_reason_set(char *reason, size_t cap, const char *fmt, ...) {
    char text[384];
    va_list args;
    va_start(args, fmt);
    (void)vsnprintf(text, sizeof(text), fmt, args);
    va_end(args);
    LOG_WARN(PREFLIGHT_SUBSYS, "preflight failed: %s", text);
    if (reason && cap && reason[0] == '\0')
        (void)snprintf(reason, cap, "%s", text);
}

/* The directory the private snapshot copy lands in; same rule as
 * platform_temp_directory_create (absolute TMPDIR, else /tmp). */
static const char *preflight_temp_base(void) {
    const char *base = getenv("TMPDIR");
    return (base && base[0] == '/') ? base : "/tmp";
}

#ifdef ZCL_TESTING
static void (*g_preflight_stage_hook)(const char *stage, void *ctx);
static void *g_preflight_stage_hook_ctx;

void boot_mint_anchor_preflight_stage_hook_for_test(void (*hook)(const char *stage, void *ctx), void *ctx) {
    g_preflight_stage_hook = hook;
    g_preflight_stage_hook_ctx = ctx;
}

static void preflight_stage_hook(const char *stage) {
    if (g_preflight_stage_hook)
        g_preflight_stage_hook(stage, g_preflight_stage_hook_ctx);
}
#else
/* Release builds carry no settable seam. */
static void preflight_stage_hook(const char *stage) {
    (void)stage;
}
#endif

/* Name the first stat field that differs, or NULL when identical. */
static const char *identity_diff_field(const struct stat *a, const struct stat *b) {
    if (a->st_dev != b->st_dev) return "dev";
    if (a->st_ino != b->st_ino) return "ino";
    if (a->st_nlink != b->st_nlink) return "nlink";
    if (a->st_size != b->st_size) return "size";
    if (a->st_mode != b->st_mode) return "mode";
    if (a->st_mtim.tv_sec != b->st_mtim.tv_sec || a->st_mtim.tv_nsec != b->st_mtim.tv_nsec) return "mtime";
    if (a->st_ctim.tv_sec != b->st_ctim.tv_sec || a->st_ctim.tv_nsec != b->st_ctim.tv_nsec) return "ctime";
    return NULL;
}

static bool identity_equal(const struct stat *a, const struct stat *b) {
    return identity_diff_field(a, b) == NULL;
}

static bool source_open(int dirfd, struct preflight_source_file *file, char *reason, size_t reason_size) {
    file->fd = -1;
    file->exists = false;
    struct stat named;
    errno = 0;
    if (fstatat(dirfd, file->name, &named, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT)
            return true;
        preflight_reason_set(reason, reason_size, "source_open_failed file=%s op=stat errno=%d", file->name, errno);
        return false;
    }
    if (!S_ISREG(named.st_mode)) {
        preflight_reason_set(reason, reason_size, "source_open_failed file=%s op=not_regular_file", file->name);
        return false;
    }
    file->fd = openat(dirfd, file->name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    int open_errno = errno;
    struct stat opened;
    if (file->fd < 0 || fstat(file->fd, &opened) != 0 || !identity_equal(&named, &opened)) {
        if (file->fd < 0)
            preflight_reason_set(reason, reason_size, "source_open_failed file=%s op=open errno=%d", file->name,
                                 open_errno);
        else
            preflight_reason_set(reason, reason_size, "source_open_failed file=%s op=identity_raced", file->name);
        if (file->fd >= 0)
            close(file->fd);
        file->fd = -1;
        return false;
    }
    file->exists = true;
    file->identity = opened;
    return true;
}

static bool source_unchanged(int dirfd, const struct preflight_source_file *file, const char *when, char *reason,
                             size_t reason_size) {
    struct stat named;
    errno = 0;
    if (!file->exists) {
        if (fstatat(dirfd, file->name, &named, AT_SYMLINK_NOFOLLOW) == 0) {
            preflight_reason_set(reason, reason_size, "source_changed stage=%s field=appeared file=%s", when, file->name);
            return false;
        }
        if (errno != ENOENT) {
            preflight_reason_set(reason, reason_size, "source_changed stage=%s field=stat_failed file=%s errno=%d", when,
                                 file->name, errno);
            return false;
        }
        return true;
    }
    struct stat opened;
    if (file->fd < 0 || fstat(file->fd, &opened) != 0) {
        preflight_reason_set(reason, reason_size, "source_changed stage=%s field=fstat_failed file=%s errno=%d", when,
                             file->name, errno);
        return false;
    }
    const char *field = identity_diff_field(&file->identity, &opened);
    if (field) {
        preflight_reason_set(reason, reason_size, "source_changed stage=%s field=%s file=%s", when, field, file->name);
        return false;
    }
    if (fstatat(dirfd, file->name, &named, AT_SYMLINK_NOFOLLOW) != 0) {
        preflight_reason_set(reason, reason_size, "source_changed stage=%s field=%s file=%s errno=%d", when,
                             errno == ENOENT ? "removed" : "stat_failed", file->name, errno);
        return false;
    }
    field = identity_diff_field(&file->identity, &named);
    if (field) {
        preflight_reason_set(reason, reason_size, "source_changed stage=%s field=%s via=name file=%s", when, field,
                             file->name);
        return false;
    }
    return true;
}

static bool preflight_write_all(int out, const uint8_t *buffer, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(out, buffer + written, len - written);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            if (n == 0)
                errno = EIO;
            return false;
        }
        written += (size_t)n;
    }
    return true;
}

/* Stream the source file to an open descriptor and record the copy timing
 * submark; returns false on any I/O failure and names it in reason. The copy is a private, short-lived
 * snapshot that this process reads back through the page cache and then
 * deletes, so it is deliberately NOT fsynced: forcing 1.7 GB of dirty pages to
 * disk cost 697 s of a 877 s warm restart under writeback pressure, for a file
 * whose durability nothing depends on. */
static bool copy_exact_stream_body(const struct preflight_source_file *source, int out,
                                   const char *copy_mark, char *reason, size_t reason_size) {
    uint8_t buffer[64u * 1024u];
    off_t offset = 0;
    bool ok = true;
    int64_t phase = boot_clock_ms();
    while (offset < source->identity.st_size) {
        size_t want = sizeof(buffer);
        off_t left = source->identity.st_size - offset;
        if (left < (off_t)want)
            want = (size_t)left;
        ssize_t got = pread(source->fd, buffer, want, offset);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            preflight_reason_set(reason, reason_size, "copy_failed file=%s op=read errno=%d offset=%lld%s", source->name,
                                 got < 0 ? errno : 0, (long long)offset, got == 0 ? " short=1" : "");
            ok = false;
            break;
        }
        ok = preflight_write_all(out, buffer, (size_t)got);
        if (!ok) {
            preflight_reason_set(reason, reason_size, "copy_failed file=%s op=write errno=%d offset=%lld dir=%s",
                                 source->name, errno, (long long)offset, preflight_temp_base());
            break;
        }
        offset += got;
    }
    (void)boot_submark(copy_mark, phase);
    return ok;
}

static bool copy_exact_file(const struct preflight_source_file *source, const char *destination,
                            const char *copy_mark, char *reason, size_t reason_size) {
    if (!source->exists)
        return true;
    int out = open(destination, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, S_IRUSR | S_IWUSR);
    if (out < 0) {
        preflight_reason_set(reason, reason_size, "copy_failed file=%s op=open errno=%d dir=%s", source->name, errno,
                             preflight_temp_base());
        return false;
    }
    bool ok = copy_exact_stream_body(source, out, copy_mark, reason, reason_size);
    if (close(out) != 0) {
        preflight_reason_set(reason, reason_size, "copy_failed file=%s op=close errno=%d dir=%s", source->name, errno,
                             preflight_temp_base());
        ok = false;
    }
    return ok;
}

static bool remove_temp_family(const char *dir, const char *main_path, char *reason, size_t reason_size) {
    static const char *const suffixes[] = {"", "-wal", "-shm", "-journal"};
    bool ok = true;
    char path[2304];
    for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
        int n = snprintf(path, sizeof(path), "%s%s", main_path, suffixes[i]);
        if (n <= 0 || (size_t)n >= sizeof(path)) {
            preflight_reason_set(reason, reason_size, "cleanup_failed op=path_too_long suffix=%s dir=%s", suffixes[i], dir);
            ok = false;
        } else if (unlink(path) != 0 && errno != ENOENT) {
            preflight_reason_set(reason, reason_size, "cleanup_failed op=unlink suffix=%s errno=%d dir=%s", suffixes[i],
                                 errno, dir);
            ok = false;
        }
    }
    if (rmdir(dir) != 0) {
        preflight_reason_set(reason, reason_size, "cleanup_failed op=rmdir errno=%d dir=%s", errno, dir);
        ok = false;
    }
    return ok;
}

static void snapshot_submark(bool snapshot, const char *name, int64_t start) {
    if (snapshot) (void)boot_submark(name, start);
}

/* Open an inspected database and run the gate; every failure that is not the
 * gate's own refusal is named in reason. */
static bool inspect_open_and_gate(const char *target, int flags, const char *what, char *reason, size_t reason_size) {
    sqlite3 *db = NULL;
    bool snapshot = strcmp(what, "snapshot") == 0;
    int64_t phase = boot_clock_ms();
    int rc = sqlite3_open_v2(target, &db, flags, NULL);
    snapshot_submark(snapshot, "mint_preflight.copy_open", phase);
    bool ok = rc == SQLITE_OK;
    if (!ok)
        preflight_reason_set(reason, reason_size, "inspect_read_failed what=%s_open rc=%d sqlite=%s", what, rc,
                             db ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
    if (ok) {
        phase = boot_clock_ms();
        rc = sqlite3_exec(db, "PRAGMA query_only=ON", NULL, NULL, NULL);
        snapshot_submark(snapshot, "mint_preflight.copy_query_only", phase);
        ok = rc == SQLITE_OK;
        if (!ok)
            preflight_reason_set(reason, reason_size, "inspect_read_failed what=%s_query_only rc=%d sqlite=%s", what, rc,
                                 sqlite3_errmsg(db));
    }
    if (ok) {
        phase = boot_clock_ms();
        ok = mint_anchor_normal_boot_allowed(db, reason, reason_size);
        snapshot_submark(snapshot, "mint_preflight.copy_gate", phase);
        if (!ok && reason && reason_size && reason[0] == '\0')
            preflight_reason_set(reason, reason_size, "inspect_read_failed what=%s_gate", what);
    }
    if (db) {
        phase = boot_clock_ms();
        rc = sqlite3_close(db);
        snapshot_submark(snapshot, "mint_preflight.copy_close", phase);
        if (rc != SQLITE_OK) {
            preflight_reason_set(reason, reason_size, "inspect_read_failed what=%s_close rc=%d", what, rc);
            ok = false;
        }
    }
    return ok;
}

static bool inspect_snapshot(const char *path, char *reason, size_t reason_size) {
    return inspect_open_and_gate(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, "snapshot", reason, reason_size);
}

static void preflight_kernel_basename(const char *datadir, char *out, size_t cap) {
    char kpath[PATH_MAX];
    if (consensus_db_kernel_store_path(datadir, kpath, sizeof(kpath))) {
        const char *slash = strrchr(kpath, '/');
        const char *base = slash ? slash + 1 : kpath;
        if (base[0] && (size_t)snprintf(out, cap, "%s", base) < cap)
            return;
    }
    (void)snprintf(out, cap, "%s", CONSENSUS_DB_LEGACY_KERNEL_FILENAME);
}

static bool datadir_is_not_tmp(int dirfd, char *reason, size_t reason_size) {
    const char *base = preflight_temp_base();
    struct stat datadir_identity;
    struct stat tmp_identity;
    if (fstat(dirfd, &datadir_identity) != 0) {
        preflight_reason_set(reason, reason_size, "temp_root_unusable op=fstat_datadir errno=%d", errno);
        return false;
    }
    if (stat(base, &tmp_identity) != 0) {
        preflight_reason_set(reason, reason_size, "temp_root_unusable op=stat errno=%d dir=%s", errno, base);
        return false;
    }
    if (datadir_identity.st_dev == tmp_identity.st_dev && datadir_identity.st_ino == tmp_identity.st_ino) {
        preflight_reason_set(reason, reason_size, "temp_root_unusable op=is_datadir dir=%s", base);
        return false;
    }
    return true;
}

/* Copy path: snapshot the whole family into a private temporary directory, inspect
 * the copy, and delete it. Used whenever the WAL holds frames, because only a
 * WAL-aware open can see committed state that has not been checkpointed. */
static bool copy_family_stable(int dirfd, const char *temp_dir, const char *kbase, struct preflight_source_file files[3],
                               char main_copy[2304], char *reason, size_t reason_size) {
    char wal_copy[2304];
    int n1 = snprintf(main_copy, 2304, "%s/%s", temp_dir, kbase);
    int n2 = snprintf(wal_copy, sizeof(wal_copy), "%s/%s-wal", temp_dir, kbase);
    if (n1 <= 0 || n1 >= 2304 || n2 <= 0 || (size_t)n2 >= sizeof(wal_copy)) {
        preflight_reason_set(reason, reason_size, "copy_failed file=%s op=path_too_long dir=%s", kbase, temp_dir);
        return false;
    }
    int64_t phase = boot_clock_ms();
    /* Distinct names preserve both files in the flight recorder, whose
     * repeated stage names replace the previous observation. */
    bool copied = copy_exact_file(&files[0], main_copy, "mint_preflight.main_copy", reason, reason_size) &&
                  copy_exact_file(&files[1], wal_copy, "mint_preflight.wal_copy", reason, reason_size);
    phase = boot_submark("mint_preflight.copy", phase);
    if (!copied) return false;
    preflight_stage_hook("copied");
    bool stable = true;
    for (size_t i = 0; stable && i < 3; i++)
        stable = source_unchanged(dirfd, &files[i], "copy", reason, reason_size);
    (void)boot_submark("mint_preflight.copy_stability", phase);
    return stable;
}

static bool inspect_via_copy(int dirfd, const char *kbase, struct preflight_source_file files[3], char *reason, size_t reason_size) {
    char temp_dir[PLATFORM_TEMP_PATH_MAX] = {0};
    char main_copy[2304] = {0};
    int64_t phase = boot_clock_ms();
    errno = 0;
    bool ok = platform_temp_directory_create("zcl-preflight-", temp_dir, sizeof(temp_dir));
    if (!ok)
        preflight_reason_set(reason, reason_size, "temp_create_failed errno=%d dir=%s", errno, preflight_temp_base());
    phase = boot_submark("mint_preflight.temp_create", phase);
    if (ok)
        ok = copy_family_stable(dirfd, temp_dir, kbase, files, main_copy, reason, reason_size);
    if (ok) {
        phase = boot_clock_ms();
        ok = inspect_snapshot(main_copy, reason, reason_size);
        phase = boot_submark("mint_preflight.copy_inspect", phase);
    }
    if (ok) {
        phase = boot_clock_ms();
        for (size_t i = 0; ok && i < 3; i++)
            ok = source_unchanged(dirfd, &files[i], "final", reason, reason_size);
        (void)boot_submark("mint_preflight.final_stability", phase);
    }
    phase = boot_clock_ms();
    bool cleanup_ok = temp_dir[0] && access(temp_dir, F_OK) == 0 ? remove_temp_family(temp_dir, main_copy, reason, reason_size) : true;
    (void)boot_submark("mint_preflight.cleanup_check", phase);
    return ok && cleanup_ok;
}

/* The live read-only path is only sound when the WAL cannot hold committed
 * frames: SQLite's immutable=1 open never looks at the -wal or -shm, so a
 * non-empty WAL (kill -9, unclean stop) takes the WAL-aware read-only open. */
static bool live_inspect_eligible(const struct preflight_source_file *wal) {
    return !wal->exists || wal->identity.st_size == 0;
}

/* Append the percent-escaped path to a SQLite file: URI (escapes % ? # and
 * every byte outside a conservative safe set). */
static bool uri_char_plain(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' || c == '.' || c == '_' || c == '-';
}

static bool live_uri_build(const char *datadir, const char *kbase, const char *query, char *out, size_t cap) {
    size_t len = (size_t)snprintf(out, cap, "file:");
    char raw[PATH_MAX + 128];
    int n = snprintf(raw, sizeof(raw), "%s/%s", datadir, kbase);
    if (n <= 0 || (size_t)n >= sizeof(raw))
        return false;
    for (const char *p = raw; *p; p++) {
        unsigned char c = (unsigned char)*p;
        bool plain = uri_char_plain(c);
        if (len + 4 >= cap)
            return false;
        if (plain)
            out[len++] = (char)c;
        else {
            (void)snprintf(out + len, 4, "%%%02X", c);
            len += 3;
        }
    }
    int tail = snprintf(out + len, cap - len, "%s", query);
    return tail >= 0 && (size_t)tail < cap - len;
}

static bool inspect_live_immutable(const char *datadir, const char *kbase, char *reason, size_t reason_size) {
    char uri[PATH_MAX * 3 + 256];
    if (!live_uri_build(datadir, kbase, "?immutable=1", uri, sizeof(uri))) {
        preflight_reason_set(reason, reason_size, "inspect_read_failed what=live_uri_build file=%s", kbase);
        return false;
    }
    return inspect_open_and_gate(uri, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NOMUTEX, "live", reason,
                                 reason_size);
}

/* WAL path: a non-empty -wal may hold committed state the main file lacks, so
 * the open must be WAL-aware. A READONLY connection with checkpoint-on-close
 * disabled never writes the main file or the -wal (no checkpoint, no truncate,
 * no restart); it only rebuilds the derived -shm wal-index. This replaces the
 * 1.7 GB private copy. *opened is false when the live open itself could not be
 * set up (for example an unwritable -shm), so the caller falls back to the
 * copy path; a refusal verdict is never retried. */
static bool inspect_live_wal(const char *datadir, const char *kbase, bool *opened, char *reason, size_t reason_size) {
    *opened = false;
    char uri[PATH_MAX * 3 + 256];
    if (!live_uri_build(datadir, kbase, "", uri, sizeof(uri)))
        return false;
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(uri, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NOMUTEX, NULL);
    bool ok = rc == SQLITE_OK && sqlite3_db_config(db, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, NULL) == SQLITE_OK &&
              sqlite3_exec(db, "PRAGMA query_only=ON", NULL, NULL, NULL) == SQLITE_OK &&
              sqlite3_exec(db, "SELECT count(*) FROM sqlite_schema", NULL, NULL, NULL) == SQLITE_OK;
    *opened = ok;
    if (!ok && db)
        LOG_WARN(PREFLIGHT_SUBSYS, "live WAL-aware open failed (%s); falling back to a private copy", sqlite3_errmsg(db));
    if (ok)
        ok = mint_anchor_normal_boot_allowed(db, reason, reason_size);
    if (db && sqlite3_close(db) != SQLITE_OK)
        ok = false;
    return ok;
}

static bool inspect_family(const char *datadir, int dirfd, const char *kbase, struct preflight_source_file files[3], char *reason,
                           size_t reason_size) {
    if (!datadir_is_not_tmp(dirfd, reason, reason_size))
        return false;
    bool wal_path = !live_inspect_eligible(&files[1]);
    /* A WAL with no -shm (rare: kill -9 normally leaves one) would make the live
     * open create a new file in the datadir; keep the copy for that case so a
     * refused preflight leaves the family exactly as found. */
    if (wal_path && !files[2].exists)
        return inspect_via_copy(dirfd, kbase, files, reason, reason_size);
    int64_t phase = boot_clock_ms();
    bool opened = true;
    bool ok = wal_path ? inspect_live_wal(datadir, kbase, &opened, reason, reason_size)
                       : inspect_live_immutable(datadir, kbase, reason, reason_size);
    phase = boot_submark("mint_preflight.live_inspect", phase);
    if (wal_path && !opened)
        return inspect_via_copy(dirfd, kbase, files, reason, reason_size);
    if (ok) {
        /* The WAL-aware open rebuilds the derived -shm, so its identity is
         * excluded; the main file and the -wal must be byte-identical. */
        for (size_t i = 0; ok && i < (wal_path ? 2u : 3u); i++)
            ok = source_unchanged(dirfd, &files[i], "live", reason, reason_size);
        (void)boot_submark("mint_preflight.live_stability", phase);
    }
    return ok;
}

static bool preflight_open_sources(int dirfd, struct preflight_source_file files[3], char *reason, size_t reason_size) {
    bool ok = true;
    for (size_t i = 0; ok && i < 3; i++)
        ok = source_open(dirfd, &files[i], reason, reason_size);
    return ok;
}

static bool preflight_close_sources(struct preflight_source_file files[3], char *reason, size_t reason_size) {
    bool ok = true;
    for (size_t i = 0; i < 3; i++)
        if (files[i].fd >= 0 && close(files[i].fd) != 0) {
            preflight_reason_set(reason, reason_size, "source_close_failed file=%s errno=%d", files[i].name, errno);
            ok = false;
        }
    return ok;
}

/* Report a failed preflight on stderr and emit the refusal event. */
static void preflight_report_refusal(const char *reason) {
    const char *why = reason[0] ? reason
                                : "producer evidence snapshot could not be proven stable";
    char message[640];
    (void)snprintf(message, sizeof(message),
                   "normal node boot refused before datadir mutation: %s", why);
    boot_error_report(BOOT_ERROR_FATAL, "BOOT_MINT_ANCHOR_PREFLIGHT_REFUSED",
                      "mint.preflight", message, NULL, 0, "stage=%s", why);
    /* The reason starts with the failing stage token (temp_create_failed,
     * copy_failed, source_changed, inspect_read_failed, cleanup_failed, ...). */
    event_emitf(EV_BOOT_VALIDATION_FAILED, 0, "producer_evidence_preflight_refused reason=%s",
                reason[0] ? reason : "stable_snapshot_inspection_failed");
}

static bool preflight_missing_main_result(int dirfd, struct preflight_source_file files[3], const char *kbase) {
    bool empty_family = !files[1].exists && !files[2].exists;
    (void)preflight_close_sources(files, NULL, 0);
    (void)close(dirfd);
    if (empty_family)
        return true;
    char orphan[160];
    (void)snprintf(orphan, sizeof(orphan),
                   "orphan %s WAL/SHM without a main database", kbase);
    preflight_report_refusal(orphan);
    return false;
}

bool boot_mint_anchor_normal_boot_preflight(const char *datadir) {
    char reason[512] = {0};
    if (!datadir || !datadir[0]) {
        preflight_reason_set(reason, sizeof(reason), "datadir_open_failed op=missing_path");
        preflight_report_refusal(reason);
        return false;
    }
    int dirfd = open(datadir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0) {
        preflight_reason_set(reason, sizeof(reason), "datadir_open_failed errno=%d datadir=%s", errno, datadir);
        preflight_report_refusal(reason);
        return false;
    }

    char kbase[64];
    char kmain[80], kwal[80], kshm[80];
    preflight_kernel_basename(datadir, kbase, sizeof(kbase));
    (void)snprintf(kmain, sizeof(kmain), "%s", kbase);
    (void)snprintf(kwal, sizeof(kwal), "%s-wal", kbase);
    (void)snprintf(kshm, sizeof(kshm), "%s-shm", kbase);
    struct preflight_source_file files[] = {
        {.name = kmain, .fd = -1},
        {.name = kwal, .fd = -1},
        {.name = kshm, .fd = -1},
    };
    bool ok = preflight_open_sources(dirfd, files, reason, sizeof(reason));
    if (ok && !files[0].exists)
        return preflight_missing_main_result(dirfd, files, kbase);
    if (ok)
        ok = inspect_family(datadir, dirfd, kbase, files, reason, sizeof(reason));
    if (!preflight_close_sources(files, reason, sizeof(reason)))
        ok = false;
    if (close(dirfd) != 0) {
        preflight_reason_set(reason, sizeof(reason), "datadir_close_failed errno=%d", errno);
        ok = false;
    }
    if (!ok)
        preflight_report_refusal(reason);
    return ok;
}

struct preflight_check {
    const char *name;
    bool (*check)(const char *datadir, char *why, size_t why_cap);
    const char *remedy;
};

struct preflight_result {
    const char *name;
    bool ok;
    char why[256];
    const char *remedy;
};

/* ── individual checks ──────────────────────────────────────────────── */

static bool preflight_check_datadir_lock(const char *datadir, char *why, size_t why_cap) {
    if (!datadir || !datadir[0]) {
        snprintf(why, why_cap, "datadir path is empty");
        return false;
    }
    int dirfd = open(datadir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0) {
        snprintf(why, why_cap, "cannot open datadir %s: %s", datadir, strerror(errno));
        return false;
    }
    int fd = openat(dirfd, "zclassic23.pid", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        int saved_errno = errno;
        close(dirfd);
        if (saved_errno == ENOENT) {
            snprintf(why, why_cap, "no existing lock file; acquirable");
            return true;
        }
        snprintf(why, why_cap, "cannot open %s/zclassic23.pid: %s", datadir, strerror(saved_errno));
        return false;
    }
    bool acquirable = flock(fd, LOCK_EX | LOCK_NB) == 0;
    int saved_errno = errno;
    if (acquirable)
        (void)flock(fd, LOCK_UN);
    close(fd);
    close(dirfd);
    if (!acquirable) {
        snprintf(why, why_cap, "datadir is locked by another process (flock: %s)", strerror(saved_errno));
        return false;
    }
    snprintf(why, why_cap, "lock file present but currently unheld; acquirable");
    return true;
}

static bool preflight_check_legacy_block_index(const char *datadir, char *why, size_t why_cap) {
    const struct sha3_utxo_checkpoint *cp = get_sha3_utxo_checkpoint();
    if (!cp) {
        snprintf(why, why_cap, "no compiled SHA3 UTXO checkpoint in this build");
        return false;
    }
    char path[1200];
    snprintf(path, sizeof(path), "%s/node.db", datadir ? datadir : ".");
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL);
    if (rc != SQLITE_OK) {
        snprintf(why, why_cap, "%s: %s (fresh datadir; no legacy block index imported yet)", path,
                 db ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
        if (db)
            sqlite3_close(db);
        return false;
    }
    sqlite3_stmt *stmt = NULL;
    int64_t max_height = -1;
    bool have_row = false;
    if (sqlite3_prepare_v2(db, "SELECT MAX(height) FROM blocks", -1, &stmt, NULL) == SQLITE_OK) {
        if (AR_STEP_ROW_READONLY(stmt) == SQLITE_ROW && sqlite3_column_type(stmt, 0) != SQLITE_NULL) {
            max_height = sqlite3_column_int64(stmt, 0);
            have_row = true;
        }
        sqlite3_finalize(stmt);
    }
    sqlite3_close(db);
    if (!have_row) {
        snprintf(why, why_cap,
                 "%s has no 'blocks' rows (fresh datadir; no legacy block "
                 "index imported yet)",
                 path);
        return false;
    }
    if (max_height < cp->height) {
        snprintf(why, why_cap,
                 "legacy block index only reaches height %lld, need >= "
                 "anchor height %d",
                 (long long)max_height, cp->height);
        return false;
    }
    snprintf(why, why_cap, "legacy block index reaches height %lld (>= anchor %d)", (long long)max_height, cp->height);
    return true;
}

static void preflight_scan_blk_dir(const char *blocks_dir, size_t *file_count, uint64_t *total_bytes) {
    *file_count = 0;
    *total_bytes = 0;
    DIR *d = opendir(blocks_dir);
    if (!d)
        return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        size_t len = strlen(ent->d_name);
        if (len < 8 || strncmp(ent->d_name, "blk", 3) != 0 || strcmp(ent->d_name + len - 4, ".dat") != 0)
            continue;
        char path[1200];
        snprintf(path, sizeof(path), "%s/%s", blocks_dir, ent->d_name);
        struct stat st;
        if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
            (*file_count)++;
            *total_bytes += (uint64_t)st.st_size;
        }
    }
    closedir(d);
}

static bool preflight_check_bodies_sampled(const char *datadir, char *why, size_t why_cap) {
    char blocks_dir[1100];
    snprintf(blocks_dir, sizeof(blocks_dir), "%s/blocks", datadir ? datadir : ".");
    size_t file_count = 0;
    uint64_t total_bytes = 0;
    preflight_scan_blk_dir(blocks_dir, &file_count, &total_bytes);
    if (file_count > 0 && total_bytes >= 1024) {
        snprintf(why, why_cap,
                 "%s has %zu blk*.dat file(s) totaling %llu bytes (sampled; "
                 "not proof of contiguous coverage to the anchor)",
                 blocks_dir, file_count, (unsigned long long)total_bytes);
        return true;
    }

    char legacy_dir[1100];
    const char *env_legacy = getenv("ZCL_MINT_PREFLIGHT_LEGACY_BLOCKS_DIR");
    const char *home = getenv("HOME");
    if (env_legacy && env_legacy[0])
        snprintf(legacy_dir, sizeof(legacy_dir), "%s", env_legacy);
    else if (home)
        snprintf(legacy_dir, sizeof(legacy_dir), "%s/.zclassic/blocks", home);
    else
        snprintf(legacy_dir, sizeof(legacy_dir), ".zclassic/blocks");
    size_t legacy_count = 0;
    uint64_t legacy_bytes = 0;
    preflight_scan_blk_dir(legacy_dir, &legacy_count, &legacy_bytes);
    if (legacy_count > 0 && legacy_bytes >= 1024) {
        snprintf(why, why_cap,
                 "%s is empty but legacy source %s has %zu blk*.dat file(s) "
                 "totaling %llu bytes; boot links them at start (sampled)",
                 blocks_dir, legacy_dir, legacy_count, (unsigned long long)legacy_bytes);
        return true;
    }

    snprintf(why, why_cap,
             "%s has %zu blk*.dat file(s) (%llu bytes) and legacy source %s "
             "has %zu; no block body data present (sampled check)",
             blocks_dir, file_count, (unsigned long long)total_bytes, legacy_dir, legacy_count);
    return false;
}

#define MINT_PREFLIGHT_DISK_FLOOR_BYTES (50ULL * 1024 * 1024 * 1024)
#define MINT_PREFLIGHT_DISK_COMFORT_BYTES (100ULL * 1024 * 1024 * 1024)

static bool preflight_check_disk_headroom(const char *datadir, char *why, size_t why_cap) {
    int64_t free_bytes = disk_monitor_free_bytes(datadir ? datadir : ".");
    if (free_bytes < 0) {
        snprintf(why, why_cap, "statvfs failed on %s; free space unknown", datadir ? datadir : ".");
        return false;
    }
    double free_gb = (double)free_bytes / (1024.0 * 1024.0 * 1024.0);
    if ((uint64_t)free_bytes < MINT_PREFLIGHT_DISK_FLOOR_BYTES) {
        snprintf(why, why_cap, "only %.1f GB free on the datadir filesystem (floor 50 GB)", free_gb);
        return false;
    }
    if ((uint64_t)free_bytes < MINT_PREFLIGHT_DISK_COMFORT_BYTES) {
        snprintf(why, why_cap,
                 "WARN: only %.1f GB free (recommend >= 100 GB for a full "
                 "historical mint fold)",
                 free_gb);
        return true;
    }
    snprintf(why, why_cap, "%.1f GB free", free_gb);
    return true;
}

static bool preflight_check_leftover_wal(const char *datadir, char *why, size_t why_cap) {
    const char *dir = datadir && datadir[0] ? datadir : ".";
    static const char *const bases[] = {CONSENSUS_DB_FILENAME, CONSENSUS_DB_LEGACY_KERNEL_FILENAME};
    for (size_t b = 0; b < sizeof(bases) / sizeof(bases[0]); b++) {
        char main_path[1100], wal_path[1100], shm_path[1100];
        snprintf(main_path, sizeof(main_path), "%s/%s", dir, bases[b]);
        snprintf(wal_path, sizeof(wal_path), "%s/%s-wal", dir, bases[b]);
        snprintf(shm_path, sizeof(shm_path), "%s/%s-shm", dir, bases[b]);
        bool main_exists = access(main_path, F_OK) == 0;
        bool wal_exists = access(wal_path, F_OK) == 0;
        bool shm_exists = access(shm_path, F_OK) == 0;
        if (!main_exists && (wal_exists || shm_exists)) {
            snprintf(why, why_cap,
                     "orphaned %s WAL/SHM (wal=%d shm=%d) without its main "
                     "database — a prior run was interrupted before the main "
                     "database was created",
                     bases[b], wal_exists, shm_exists);
            return false;
        }
    }
    snprintf(why, why_cap, "no orphaned kernel-store WAL/SHM family");
    return true;
}

#define MINT_PREFLIGHT_FOLD_INRAM_ESTIMATE_BYTES (576ULL * 1024 * 1024)

static bool preflight_check_fold_inram_ram(const char *datadir, char *why, size_t why_cap) {
    (void)datadir;
    const char *env = getenv("ZCL_FOLD_INRAM");
    bool inram_opted_out = env && env[0] && env[0] == '0';
    uint64_t total_ram = 0;
    if (!platform_system_memory_bytes(&total_ram)) {
        snprintf(why, why_cap, "system memory query failed: %s; cannot estimate RAM", strerror(errno));
        return true;
    }
    double total_gb = (double)total_ram / (1024.0 * 1024.0 * 1024.0);
    if (inram_opted_out) {
        snprintf(why, why_cap,
                 "ZCL_FOLD_INRAM=0: in-RAM hot store disabled; system has "
                 "%.1f GB RAM",
                 total_gb);
        return true;
    }
    if (total_ram < MINT_PREFLIGHT_FOLD_INRAM_ESTIMATE_BYTES * 2) {
        snprintf(why, why_cap,
                 "WARN: -mint-anchor defaults to the in-RAM UTXO hot store "
                 "(~%llu MB slot array); system has only %.1f GB RAM total — "
                 "consider ZCL_FOLD_INRAM=0",
                 (unsigned long long)(MINT_PREFLIGHT_FOLD_INRAM_ESTIMATE_BYTES / 1024 / 1024), total_gb);
        return true;
    }
    snprintf(why, why_cap, "in-RAM hot store estimate ~%llu MB vs %.1f GB system RAM",
             (unsigned long long)(MINT_PREFLIGHT_FOLD_INRAM_ESTIMATE_BYTES / 1024 / 1024), total_gb);
    return true;
}

static const struct preflight_check g_preflight_checks[] = {
    {"datadir_lock_acquirable", preflight_check_datadir_lock,
     "stop any other z23 process using this datadir before starting "
     "-mint-anchor"},
    {"legacy_block_index_covers_anchor", preflight_check_legacy_block_index,
     "run: z23 --importblockindex $HOME/.zclassic <datadir>/node.db "
     "(a zclassicd datadir with a header chain reaching the anchor height), "
     "then a normal boot before -mint-anchor"},
    {"bodies_present_sampled", preflight_check_bodies_sampled,
     "copy or fetch block body files (blk*.dat) into <datadir>/blocks "
     "before minting; a normal P2P boot (without -mint-anchor) fetches "
     "them lazily"},
    {"disk_headroom", preflight_check_disk_headroom,
     "free at least 50 GB on the datadir's filesystem before minting a "
     "full historical fold"},
    {"no_leftover_interrupted_run_artifacts", preflight_check_leftover_wal,
     "remove the orphaned kernel-store -wal/-shm files (consensus.db-* or "
     "legacy progress.kv-*), or restore the matching main database, before "
     "starting -mint-anchor"},
    {"fold_inram_memory_estimate", preflight_check_fold_inram_ram,
     "free memory, or pass ZCL_FOLD_INRAM=0 to fold through SQLite coins_kv "
     "instead of the in-RAM hot store"},
};
#define MINT_PREFLIGHT_NUM_CHECKS (sizeof(g_preflight_checks) / sizeof(g_preflight_checks[0]))

static void preflight_record_result(struct preflight_result *r, const struct preflight_check *c, bool ok, const char *why) {
    r->name = c->name;
    r->ok = ok;
    snprintf(r->why, sizeof(r->why), "%s", why);
    r->remedy = c->remedy;
}

static void preflight_push_report_row(struct json_value *checks_arr, const struct preflight_check *c, bool ok,
                                      const char *why) {
    struct json_value row = {0};
    json_set_object(&row);
    json_push_kv_str(&row, "name", c->name);
    json_push_kv_bool(&row, "ok", ok);
    json_push_kv_str(&row, "why", why);
    json_push_kv_str(&row, "remedy", c->remedy);
    json_push_back(checks_arr, &row);
    json_free(&row);
}

static void preflight_failed_summary(char *summary, size_t cap, const char *const *failed_names, size_t failed_count) {
    size_t pos = 0;
    for (size_t i = 0; i < failed_count && pos < cap; i++) {
        int n = snprintf(summary + pos, cap - pos, "%s%s", i ? "," : "", failed_names[i]);
        if (n > 0)
            pos += (size_t)n;
    }
}

static struct {
    bool valid;
    bool all_ok;
    size_t count;
    struct preflight_result results[MINT_PREFLIGHT_NUM_CHECKS];
} g_preflight_last;

/* Run one check, record and print its result, add its report row, and
 * capture its name on failure; returns the check's outcome. */
static bool preflight_run_one_check(size_t index, const char *datadir, struct json_value *checks_arr, bool emit_report,
                                    const char **failed_names, size_t *failed_count) {
    const struct preflight_check *c = &g_preflight_checks[index];
    char why[256] = {0};
    bool ok = c->check(datadir, why, sizeof(why));

    preflight_record_result(&g_preflight_last.results[index], c, ok, why);

    fprintf(stderr, "[mint-preflight] %-38s %-4s %s%s%s\n", c->name, ok ? "OK" : "FAIL", why,
            ok ? "" : " — remedy: ", ok ? "" : c->remedy);

    if (emit_report)
        preflight_push_report_row(checks_arr, c, ok, why);

    if (!ok)
        failed_names[(*failed_count)++] = c->name;
    return ok;
}

static bool preflight_run_all_checks(const char *datadir, struct json_value *report) {
    if (!datadir || !datadir[0])
        LOG_FAIL(PREFLIGHT_SUBSYS, "preflight run_all: missing datadir");
    struct json_value checks_arr = {0};
    if (report) {
        json_set_object(report);
        json_set_array(&checks_arr);
    }
    bool all_ok = true;
    size_t failed_count = 0;
    const char *failed_names[MINT_PREFLIGHT_NUM_CHECKS];
    g_preflight_last.count = MINT_PREFLIGHT_NUM_CHECKS;

    for (size_t i = 0; i < MINT_PREFLIGHT_NUM_CHECKS; i++) {
        bool ok = preflight_run_one_check(i, datadir, &checks_arr, report != NULL, failed_names, &failed_count);
        if (!ok)
            all_ok = false;
    }
    g_preflight_last.all_ok = all_ok;
    g_preflight_last.valid = true;

    if (report) {
        json_push_kv(report, "checks", &checks_arr);
        json_free(&checks_arr);
        json_push_kv_bool(report, "all_ok", all_ok);
    }

    if (!all_ok) {
        char summary[1024] = {0};
        char message[1280];
        preflight_failed_summary(summary, sizeof(summary), failed_names, failed_count);
        (void)snprintf(message, sizeof(message),
                       "-mint-anchor preflight found %zu unmet precondition(s) "
                       "before any datadir mutation: %s",
                       failed_count, summary);
        boot_error_report(BOOT_ERROR_FATAL,
                          "BOOT_MINT_ANCHOR_PREFLIGHT_CHECKS_REFUSED",
                          "mint.preflight.checks",
                          message,
                          NULL, 0,
                          "stage=unmet_preconditions failed_count=%zu",
                          failed_count);
        event_emitf(EV_BOOT_VALIDATION_FAILED, 0, "mint_anchor_preflight failed_checks=%s", summary);
    }
    return all_ok;
}

bool boot_mint_anchor_preflight_dump_state_json(struct json_value *out, const char *key) {
    (void)key;
    if (!out)
        return false;
    json_set_object(out);
    json_push_kv_bool(out, "have_report", g_preflight_last.valid);
    if (!g_preflight_last.valid)
        return true;
    json_push_kv_bool(out, "all_ok", g_preflight_last.all_ok);
    struct json_value arr = {0};
    json_set_array(&arr);
    for (size_t i = 0; i < g_preflight_last.count; i++) {
        struct json_value row = {0};
        json_set_object(&row);
        json_push_kv_str(&row, "name", g_preflight_last.results[i].name);
        json_push_kv_bool(&row, "ok", g_preflight_last.results[i].ok);
        json_push_kv_str(&row, "why", g_preflight_last.results[i].why);
        json_push_kv_str(&row, "remedy", g_preflight_last.results[i].remedy);
        json_push_back(&arr, &row);
        json_free(&row);
    }
    json_push_kv(out, "checks", &arr);
    json_free(&arr);
    return true;
}

#endif

/* One definition for both platforms: the Windows refusal and the POSIX
 * preflight are selected inside the body, so the symbol is not defined
 * in two preprocessor arms. */
bool boot_mint_anchor_preflight_run_all(const char *datadir, struct json_value *report) {
#if defined(_WIN32)
    (void)datadir;
    (void)report;
    fprintf(stderr, "REFUSED: -mint-anchor is unavailable on Windows until the "
                    "directory-handle-relative containment transaction is qualified\n");
    return false;
#else
    return preflight_run_all_checks(datadir, report);
#endif
}

