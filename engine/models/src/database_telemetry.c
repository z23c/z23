/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: Independent <datadir>/telemetry.db lifecycle, fail-closed recovery,
 * and shared auxiliary-database handle/file-family helpers.
 *
 * ar-validate-skip:connection-handle-not-a-row
 *   This unit manages SQLite database handles (telemetry.db and shared
 *   auxiliary-DB open primitives for mesh.db), not row records. Row-level
 *   ActiveRecord validation lives in peer_chain_observation.c. */

#include "base/utc_tm.h"
#include "models/database.h"
#include "models/database_internal.h"
#include "models/database_lifetime.h"
#include "models/database_owner_lease.h"
#include "models/database_validators.h"
#include "models/mesh_pairing.h"
#include "platform/time_compat.h"
#include "util/db_txn_trace.h"
#include "util/log_macros.h"

#include <errno.h>
#include <fcntl.h>
#ifdef _WIN32
#include <io.h>
#endif
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef _WIN32
static bool aux_private_file(const char *path, bool create)
{
    int flags = O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    int fd = open(path, create ? flags | O_CREAT : flags, 0600);
    if (fd < 0)
        return !create && errno == ENOENT;
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
              st.st_nlink == 1 &&
              ((st.st_mode & 0777) == 0600 || fchmod(fd, 0600) == 0);
    return close(fd) == 0 && ok;
}

static bool aux_inspect_existing_one(const char *path, bool *existed_out,
                                     int64_t *size_out)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            if (existed_out) *existed_out = false;
            if (size_out) *size_out = 0;
            return true;
        }
        return false;
    }
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1;
    if (ok) {
        if (existed_out) *existed_out = true;
        if (size_out) *size_out = (int64_t)st.st_size;
    }
    return close(fd) == 0 && ok;
}
#else
static bool aux_private_file(const char *path, bool create)
{
    int flags = _O_RDWR | _O_BINARY | _O_NOINHERIT;
    int fd = _open(path, create ? flags | _O_CREAT : flags, _S_IREAD | _S_IWRITE);
    if (fd < 0)
        return !create && errno == ENOENT;
    return _close(fd) == 0;
}

static bool aux_inspect_existing_one(const char *path, bool *existed_out,
                                     int64_t *size_out)
{
    struct node_db_file_stat st;
    if (node_db_stat_path(path, &st) != 0) {
        if (errno == ENOENT) {
            if (existed_out) *existed_out = false;
            if (size_out) *size_out = 0;
            return true;
        }
        return false;
    }
    if (!st.is_regular)
        return false;
    if (existed_out) *existed_out = true;
    if (size_out) *size_out = st.size;
    return true;
}
#endif

bool db_aux_private_family(const char *path, bool create)
{
    char sidecar[sizeof(((struct node_db *)0)->path) + 8];
    int len = snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
    if (len < 0 || (size_t)len >= sizeof(sidecar) || !aux_private_file(sidecar, false))
        return false; // raw-return-ok:caller logs the failed permission check
    len = snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
    if (len < 0 || (size_t)len >= sizeof(sidecar) || !aux_private_file(sidecar, false))
        return false; // raw-return-ok:caller logs the failed permission check
    return aux_private_file(path, create);
}

static bool aux_inspect_existing_family(const char *path, bool *existed_out,
                                        int64_t *size_out)
{
    char sidecar[sizeof(((struct node_db *)0)->path) + 8];
    int len = snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
    if (len < 0 || (size_t)len >= sizeof(sidecar) ||
        !aux_inspect_existing_one(sidecar, NULL, NULL))
        return false;
    len = snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
    if (len < 0 || (size_t)len >= sizeof(sidecar) ||
        !aux_inspect_existing_one(sidecar, NULL, NULL))
        return false;
    return aux_inspect_existing_one(path, existed_out, size_out);
}

bool db_aux_open_handle(struct node_db *adb, const char *path, bool create,
                        const char *owner, bool board_pq_storage)
{
    *adb = (struct node_db){
        .lifetime_owner_lease_slot = -1,
        .board_pq_storage = board_pq_storage,
    };
    if (!db_open_store_identity(adb, path))
        LOG_FAIL("db", "%s: invalid path", owner ? owner : "aux_db");
    node_db_state_init(adb);
    if (!db_open_join_owner_lease(adb, false, owner ? owner : "aux_db")) {
        LOG_WARN("db", "%s: cannot acquire owner lease for %s",
                 adb->lifetime_owner, adb->path);
        return node_db_open_abort(adb);
    }
    if (create && strcmp(path, ":memory:") != 0 && !db_aux_private_family(adb->path, true)) {
        LOG_WARN("db", "%s: cannot secure database family at %s",
                 adb->lifetime_owner, adb->path);
        return node_db_open_abort(adb);
    }
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW;
    if (create)
        flags |= SQLITE_OPEN_CREATE | SQLITE_OPEN_URI;
    struct db_lifetime_scope scope;
    db_lifetime_scope_enter(&scope, adb->lifetime_owner, DB_LIFETIME_HANDLE_OWNER, 0);
    int rc = sqlite3_open_v2(adb->path, &adb->db, flags, NULL);
    adb->lifetime_generation = db_lifetime_scope_generation();
    db_lifetime_scope_leave(&scope);
    if (rc != SQLITE_OK || !adb->db) {
        LOG_WARN("db", "%s: open failed (%d) at %s",
                 adb->lifetime_owner, rc, adb->path);
        return node_db_open_abort(adb);
    }
    adb->open = true;
    if (board_pq_storage)
        mesh_pairing_bump_mutation_epoch();
    return true;
}

static bool telemetry_path_is_owned(const char *path)
{
    if (!path || !path[0])
        return false;
    const char *base = strrchr(path, '/');
#ifdef _WIN32
    const char *bs = strrchr(path, '\\');
    if (!base || (bs && bs > base))
        base = bs;
#endif
    base = base ? base + 1 : path;
    return strcmp(base, "telemetry.db") == 0;
}

static bool telemetry_path_present(const char *path)
{
#ifndef _WIN32
    struct stat st;
    return lstat(path, &st) == 0;
#else
    return access(path, F_OK) == 0;
#endif
}

static bool telemetry_rename_one(const char *src, const char *dst,
                                 bool required, bool *moved_out)
{
    *moved_out = false;
    if (!telemetry_path_present(src)) {
        if (required)
            LOG_WARN("db", "telemetry database: missing quarantine source %s", src);
        return !required; // raw-return-ok:optional sidecar absence is normal
    }
    int rc = db_lifetime_rename_noreplace(src, dst, "telemetry_db.quarantine",
                                          DB_LIFETIME_HANDLE_OWNER, 0);
    if (rc == 0) {
        *moved_out = true;
        LOG_INFO("db", "telemetry database: quarantined %s -> %s", src, dst);
        return true;
    }
    if (!required && errno == ENOENT)
        return true;
    LOG_WARN("db", "telemetry database: failed to quarantine %s -> %s: %s",
             src, dst, strerror(errno));
    return false;
}

static void telemetry_rollback_rename(const char *dst, const char *src, bool moved)
{
    if (!moved)
        return;
    if (db_lifetime_rename_noreplace(dst, src, "telemetry_db.quarantine_rollback",
                                     DB_LIFETIME_HANDLE_OWNER, 0) != 0)
        LOG_WARN("db", "telemetry database: quarantine rollback %s -> %s failed: %s",
                 dst, src, strerror(errno));
}

struct telemetry_quarantine_set {
    char suffix[64];
    char wal[1200];
    char shm[1200];
    char dst_main[1400];
    char dst_wal[1400];
    char dst_shm[1400];
};

static bool telemetry_build_quarantine_set(const char *path,
                                           struct telemetry_quarantine_set *qs)
{
    time_t now = platform_time_wall_time_t();
    struct tm tmv;
    snprintf(qs->suffix, sizeof(qs->suffix), "corrupt-%lld", (long long)now);
    if (zcl_utc_tm(now, &tmv))
        strftime(qs->suffix, sizeof(qs->suffix), "corrupt-%Y%m%dT%H%M%SZ", &tmv);

    int n1 = snprintf(qs->wal, sizeof(qs->wal), "%s-wal", path);
    int n2 = snprintf(qs->shm, sizeof(qs->shm), "%s-shm", path);
    int n3 = snprintf(qs->dst_main, sizeof(qs->dst_main), "%s.%s", path, qs->suffix);
    int n4 = snprintf(qs->dst_wal, sizeof(qs->dst_wal), "%s.%s", qs->wal, qs->suffix);
    int n5 = snprintf(qs->dst_shm, sizeof(qs->dst_shm), "%s.%s", qs->shm, qs->suffix);
    bool fit = n1 > 0 && (size_t)n1 < sizeof(qs->wal) &&
               n2 > 0 && (size_t)n2 < sizeof(qs->shm) &&
               n3 > 0 && (size_t)n3 < sizeof(qs->dst_main) &&
               n4 > 0 && (size_t)n4 < sizeof(qs->dst_wal) &&
               n5 > 0 && (size_t)n5 < sizeof(qs->dst_shm);
    if (!fit)
        LOG_FAIL("db", "telemetry database: quarantine path too long for %s", path);
    return true;
}

static bool telemetry_quarantine_collides(const struct telemetry_quarantine_set *qs)
{
    return telemetry_path_present(qs->dst_main) ||
           (telemetry_path_present(qs->wal) && telemetry_path_present(qs->dst_wal)) ||
           (telemetry_path_present(qs->shm) && telemetry_path_present(qs->dst_shm));
}

bool db_quarantine_telemetry_files(const char *path)
{
    if (!telemetry_path_is_owned(path))
        LOG_FAIL("db", "telemetry quarantine refused non-telemetry path: %s",
                 path ? path : "(null)");
    struct telemetry_quarantine_set qs;
    if (!telemetry_build_quarantine_set(path, &qs))
        LOG_FAIL("db", "telemetry database: quarantine paths invalid for %s", path);
    if (telemetry_quarantine_collides(&qs))
        LOG_FAIL("db", "telemetry database: quarantine archive collision for %s (%s); "
                 "preserving original files unchanged", path, qs.suffix);

    bool moved_main = false, moved_wal = false, moved_shm = false;
    if (!telemetry_rename_one(path, qs.dst_main, true, &moved_main))
        LOG_FAIL("db", "telemetry database: main quarantine rename aborted for %s", path);
    if (!telemetry_rename_one(qs.wal, qs.dst_wal, false, &moved_wal)) {
        telemetry_rollback_rename(qs.dst_main, path, moved_main);
        LOG_FAIL("db", "telemetry database: wal quarantine rename aborted for %s", path);
    }
    if (!telemetry_rename_one(qs.shm, qs.dst_shm, false, &moved_shm)) {
        telemetry_rollback_rename(qs.dst_wal, qs.wal, moved_wal);
        telemetry_rollback_rename(qs.dst_main, path, moved_main);
        LOG_FAIL("db", "telemetry database: shm quarantine rename aborted for %s", path);
    }
    return true;
}

static bool telemetry_db_recover_once(struct node_db *tdb)
{
    if (!tdb || !telemetry_path_is_owned(tdb->path))
        LOG_FAIL("db", "telemetry database: recovery refused for non-telemetry path");
    LOG_WARN("db", "telemetry database: %s is corrupt; attempting single "
             "quarantine and fresh recreation", tdb->path);

    /* Close MUST settle cleanly before renaming the backing files. */
    if (tdb->db) {
        struct db_lifetime_scope close_scope;
        db_lifetime_scope_enter(&close_scope, tdb->lifetime_owner,
                                DB_LIFETIME_HANDLE_OWNER, tdb->lifetime_generation);
        int close_rc = node_db_close_runtime_handle(tdb, false);
        db_lifetime_scope_leave(&close_scope);
        if (close_rc != SQLITE_OK) {
            LOG_WARN("db", "telemetry database: close failed (%d) before "
                     "quarantine; preserving original files unchanged", close_rc);
            return false;
        }
        tdb->db = NULL;
    }
    tdb->open = false;

    if (!db_quarantine_telemetry_files(tdb->path))
        return false; // raw-return-ok:db_quarantine_telemetry_files-logs
    if (!node_db_owner_lease_rebind(tdb)) {
        LOG_WARN("db", "telemetry database: cannot rebind owner lease for %s",
                 tdb->path);
        return false;
    }
    if (!db_aux_private_family(tdb->path, true)) {
        LOG_WARN("db", "telemetry database: cannot secure recreated file at %s",
                 tdb->path);
        return false;
    }

    struct db_lifetime_scope open_scope;
    db_lifetime_scope_enter(&open_scope, tdb->lifetime_owner,
                            DB_LIFETIME_HANDLE_OWNER, 0);
    int rc = sqlite3_open_v2(tdb->path, &tdb->db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
        SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW, NULL);
    tdb->lifetime_generation = db_lifetime_scope_generation();
    db_lifetime_scope_leave(&open_scope);
    if (rc != SQLITE_OK || !tdb->db) {
        LOG_WARN("db", "telemetry database: recreated open failed (%d) at %s",
                 rc, tdb->path);
        return false;
    }
    tdb->open = true;

    if (!telemetry_db_configure(tdb, false) ||
        !create_telemetry_schema(tdb, true) ||
        db_quickcheck_run(tdb->db, tdb->path) != DB_QUICKCHECK_CLEAN) {
        LOG_WARN("db", "telemetry database: recreated store failed verification at %s",
                 tdb->path);
        return false;
    }
    tdb->telemetry_recovered = true;
    LOG_INFO("db", "telemetry database: recovered fresh store at %s", tdb->path);
    return true;
}

static bool telemetry_db_open_existing(struct node_db *tdb)
{
    enum telemetry_id_check id = telemetry_db_check_identity(tdb->db, tdb->path);
    if (id == TELEMETRY_ID_WRONG || id == TELEMETRY_ID_ERROR) {
        LOG_WARN("db", "telemetry database: refused %s (identity=%s); "
                 "preserving existing files unchanged",
                 tdb->path, id == TELEMETRY_ID_WRONG ? "wrong" : "error");
        return false;
    }
    if (id == TELEMETRY_ID_CORRUPT)
        return telemetry_db_recover_once(tdb);

    enum db_quickcheck_outcome qc = db_quickcheck_run(tdb->db, tdb->path);
    if (qc == DB_QUICKCHECK_INCOMPLETE) {
        LOG_WARN("db", "telemetry database: quick_check incomplete for %s; "
                 "preserving existing files unchanged", tdb->path);
        return false;
    }
    if (qc == DB_QUICKCHECK_CORRUPT)
        return telemetry_db_recover_once(tdb);

    if (!create_telemetry_schema(tdb, false)) {
        LOG_WARN("db", "telemetry database: schema mismatch for %s; "
                 "preserving existing files unchanged", tdb->path);
        return false;
    }
    return db_aux_private_family(tdb->path, false) &&
           telemetry_db_configure(tdb, false);
}

static bool telemetry_db_open_fresh(struct node_db *tdb, bool memory)
{
    return telemetry_db_configure(tdb, memory) &&
           create_telemetry_schema(tdb, true) &&
           db_quickcheck_run(tdb->db, tdb->path) == DB_QUICKCHECK_CLEAN;
}

bool telemetry_db_open(struct node_db *tdb, const char *datadir)
{
    if (!tdb || !datadir || !datadir[0])
        LOG_FAIL("db", "telemetry database: missing output handle or datadir");
    *tdb = (struct node_db){.lifetime_owner_lease_slot = -1};

    bool memory = strcmp(datadir, ":memory:") == 0;
    char path[sizeof(tdb->path)];
    int len = snprintf(path, sizeof(path), "%s%s",
                       datadir, memory ? "" : "/telemetry.db");
    if (len < 0 || (size_t)len >= sizeof(path))
        LOG_FAIL("db", "telemetry database: path too long");

    bool existed = false;
    int64_t existing_size = 0;
    if (!memory && !aux_inspect_existing_family(path, &existed, &existing_size))
        LOG_FAIL("db", "telemetry database: unsafe or inaccessible file family at %s",
                 path);
    bool fresh = memory || !existed || existing_size == 0;
    if (!db_aux_open_handle(tdb, path, fresh, "telemetry_db.canonical", false))
        return false; // raw-return-ok:db_aux_open_handle-logs

    bool ok = fresh ? telemetry_db_open_fresh(tdb, memory)
                    : telemetry_db_open_existing(tdb);
    if (!ok)
        return node_db_open_abort(tdb);

    db_register_all_validators();
    zcl_db_txn_trace_register(tdb->db, "telemetry_db");
    return true;
}

void telemetry_db_close(struct node_db *tdb)
{
    if (tdb && tdb->open && tdb->db) {
        int rc = sqlite3_wal_checkpoint_v2(tdb->db, NULL, SQLITE_CHECKPOINT_TRUNCATE,
                                           NULL, NULL);
        if (rc != SQLITE_OK)
            LOG_WARN("db", "telemetry database: truncate checkpoint failed (%d)", rc);
    }
    node_db_close(tdb);
}

bool telemetry_db_last_error_corrupt(const struct node_db *tdb)
{
    return tdb && tdb->db && db_error_is_corruption(tdb->db);
}
