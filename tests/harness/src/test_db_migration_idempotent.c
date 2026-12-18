/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Regression tests for database.c migration machinery.
 * Guards against silent migration failures: a failed CREATE TABLE or ALTER TABLE
 * inside `node_db_migrate` must not advance schema_version or be re-applied on
 * every boot.
 */

#include "test/test_core.h"
#include "models/database.h"
#include "platform/clock.h"
#include "models/database_internal.h"
#include "models/fleet_board_post.h"
#include "session/fleet_board_proto.h"
#include "crypto/ed25519.h"
#include "sha3/sha3.h"
#include "util/fleet_role_check.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(_WIN32)
#include "platform/windows_path.h"
#include <winioctl.h>
#endif

static int mkdir_p(const char *p)
{
    if (mkdir(p, 0700) == 0) return 0;
    if (errno == EEXIST) return 0;
    return -1;
}

static bool db_mig_hash_file(const char *path, uint8_t out[32],
                             off_t *size_out)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return false;
    }

    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    uint8_t buf[8192];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) {
            sha3_256_write(&sha, buf, (size_t)n);
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            close(fd);
            return false;
        }
        break;
    }
    close(fd);
    sha3_256_finalize(&sha, out);
    if (size_out)
        *size_out = st.st_size;
    return true;
}

#define DB_MIG_FAMILY_MAX 16

struct db_mig_family_file {
    char name[256];
    off_t size;
    mode_t mode;
    struct timespec mtime;
    struct timespec ctime;
    uint8_t sha3[32];
};

struct db_mig_family_snapshot {
    size_t count;
    struct timespec dir_mtime;
    struct timespec dir_ctime;
    struct db_mig_family_file files[DB_MIG_FAMILY_MAX];
};

static int db_mig_family_file_cmp(const void *a, const void *b)
{
    const struct db_mig_family_file *fa = a;
    const struct db_mig_family_file *fb = b;
    return strcmp(fa->name, fb->name);
}

/* UCRT struct stat carries second-resolution st_mtime/st_ctime and no
 * st_mtim/st_ctim; the comparison below only needs change detection, and a
 * same-second rewrite keeping the same hash is not a mutation this test is
 * trying to catch. */
static struct timespec db_mig_stat_mtime(const struct stat *st)
{
#if defined(_WIN32)
    struct timespec ts = { (time_t)st->st_mtime, 0 };
    return ts;
#else
    return st->st_mtim;
#endif
}
static struct timespec db_mig_stat_ctime(const struct stat *st)
{
#if defined(_WIN32)
    struct timespec ts = { (time_t)st->st_ctime, 0 };
    return ts;
#else
    return st->st_ctim;
#endif
}

/* Split dbpath into its parent directory (copied into dir) and a pointer to
 * its basename. Returns 0, or -1 when dbpath has no slash, its slash is
 * leading or trailing, or the parent directory will not fit in dir. */
static int db_mig_split_db_path(const char *dbpath, char *dir,
                                size_t dir_cap, const char **base)
{
    const char *slash = strrchr(dbpath, '/');
    if (!slash || slash == dbpath || slash[1] == '\0')
        return -1;
    size_t dir_len = (size_t)(slash - dbpath);
    if (dir_len >= dir_cap)
        return -1;
    memcpy(dir, dbpath, dir_len);
    dir[dir_len] = '\0';
    *base = slash + 1;
    return 0;
}

/* Record the database directory's own mtime/ctime in out; returns stat()'s
 * own result. */
static int db_mig_snapshot_dir_meta(const char *dir,
                                    struct db_mig_family_snapshot *out)
{
    struct stat dst;
    int rc = stat(dir, &dst);
    if (rc == 0) {
        out->dir_mtime = db_mig_stat_mtime(&dst);
        out->dir_ctime = db_mig_stat_ctime(&dst);
    }
    return rc;
}

/* True when a directory entry name is exactly base, or base followed by a
 * '-' or '.' — the node.db, node.db-wal, node.db-journal family shape. */
static bool db_mig_entry_in_family(const char *name, const char *base,
                                   size_t base_len)
{
    if (strncmp(name, base, base_len) != 0)
        return false;
    char next = name[base_len];
    return next == '\0' || next == '-' || next == '.';
}

/* Stat and hash dir/name into f; returns 0, or -1 when the joined path does
 * not fit, is not a regular file, or cannot be read. */
static int db_mig_fill_family_file(const char *dir, const char *name,
                                   struct db_mig_family_file *f)
{
    char path[800];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    struct stat st;
    if (n <= 0 || (size_t)n >= sizeof(path) || stat(path, &st) != 0 ||
        !S_ISREG(st.st_mode) ||
        !db_mig_hash_file(path, f->sha3, &f->size))
        return -1;
    f->mode = st.st_mode;
    f->mtime = db_mig_stat_mtime(&st);
    f->ctime = db_mig_stat_ctime(&st);
    return 0;
}

/* Snapshot every family member found in the already-open directory stream
 * into out. Returns 0, or -1 when an entry cannot be snapshotted or the
 * family outgrows DB_MIG_FAMILY_MAX. */
static int db_mig_scan_family_entries(DIR *d, const char *dir,
                                      const char *base, size_t base_len,
                                      struct db_mig_family_snapshot *out)
{
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        bool in_family = db_mig_entry_in_family(de->d_name, base, base_len);
        if (!in_family)
            continue;
        if (out->count >= DB_MIG_FAMILY_MAX)
            return -1;
        struct db_mig_family_file *f = &out->files[out->count];
        int name_len = snprintf(f->name, sizeof(f->name), "%s", de->d_name);
        if (name_len <= 0)
            return -1;
        int filled = db_mig_fill_family_file(dir, de->d_name, f);
        if (filled != 0)
            return filled;
        out->count++;
    }
    return 0;
}

/* Snapshot every directory entry in the SQLite database family, not merely
 * node.db.  A refusal that creates/deletes/changes WAL, SHM, rollback-journal
 * or master-journal state has mutated the database even when node.db itself
 * still hashes the same.  atime is deliberately excluded: hashing the input
 * is itself a read, while mtime/ctime and directory timestamps are avoidable. */
static bool db_mig_snapshot_family(const char *dbpath,
                                   struct db_mig_family_snapshot *out)
{
    if (!dbpath || !out)
        return false;
    memset(out, 0, sizeof(*out));

    char dir[512];
    const char *base = NULL;
    int split = db_mig_split_db_path(dbpath, dir, sizeof(dir), &base);
    if (split != 0)
        return false;
    size_t base_len = strlen(base);

    int meta = db_mig_snapshot_dir_meta(dir, out);
    if (meta != 0)
        return false;

    DIR *d = opendir(dir);
    if (!d)
        return false;
    bool ok = db_mig_scan_family_entries(d, dir, base, base_len, out) == 0;
    closedir(d);
    if (!ok)
        return false;
    qsort(out->files, out->count, sizeof(out->files[0]),
          db_mig_family_file_cmp);
    return true;
}

/* True when two snapshots' entry counts and directory timestamps match. */
static bool db_mig_family_meta_same(const struct db_mig_family_snapshot *a,
                                    const struct db_mig_family_snapshot *b)
{
    return a->count == b->count &&
           a->dir_mtime.tv_sec == b->dir_mtime.tv_sec &&
           a->dir_mtime.tv_nsec == b->dir_mtime.tv_nsec &&
           a->dir_ctime.tv_sec == b->dir_ctime.tv_sec &&
           a->dir_ctime.tv_nsec == b->dir_ctime.tv_nsec;
}

/* True when two family entries match in name, size, mode, timestamps and
 * hash. */
static bool db_mig_family_file_same(const struct db_mig_family_file *fa,
                                    const struct db_mig_family_file *fb)
{
    return strcmp(fa->name, fb->name) == 0 && fa->size == fb->size &&
           fa->mode == fb->mode &&
           fa->mtime.tv_sec == fb->mtime.tv_sec &&
           fa->mtime.tv_nsec == fb->mtime.tv_nsec &&
           fa->ctime.tv_sec == fb->ctime.tv_sec &&
           fa->ctime.tv_nsec == fb->ctime.tv_nsec &&
           memcmp(fa->sha3, fb->sha3, sizeof(fa->sha3)) == 0;
}

/* Print the family metadata "changed" line to stderr; a NULL snapshot
 * prints as zeros. */
static void db_mig_report_family_meta_change(
    const struct db_mig_family_snapshot *a,
    const struct db_mig_family_snapshot *b)
{
    fprintf(stderr,
            "db_mig family metadata changed count=%zu/%zu "
            "dir_mtime=%lld.%09ld/%lld.%09ld "
            "dir_ctime=%lld.%09ld/%lld.%09ld\n",
            a ? a->count : 0, b ? b->count : 0,
            a ? (long long)a->dir_mtime.tv_sec : 0,
            a ? a->dir_mtime.tv_nsec : 0,
            b ? (long long)b->dir_mtime.tv_sec : 0,
            b ? b->dir_mtime.tv_nsec : 0,
            a ? (long long)a->dir_ctime.tv_sec : 0,
            a ? a->dir_ctime.tv_nsec : 0,
            b ? (long long)b->dir_ctime.tv_sec : 0,
            b ? b->dir_ctime.tv_nsec : 0);
}

static bool db_mig_family_same(const struct db_mig_family_snapshot *a,
                               const struct db_mig_family_snapshot *b)
{
    if (!a || !b || !db_mig_family_meta_same(a, b)) {
        db_mig_report_family_meta_change(a, b);
        return false;
    }
    for (size_t i = 0; i < a->count; i++) {
        const struct db_mig_family_file *fa = &a->files[i];
        const struct db_mig_family_file *fb = &b->files[i];
        if (!db_mig_family_file_same(fa, fb)) {
            fprintf(stderr, "db_mig family file changed: %s/%s\n",
                    fa->name, fb->name);
            return false;
        }
    }
    return true;
}

static bool db_mig_refuse_close_twice(const char *dbpath)
{
    struct node_db rejected;
    bool opened = node_db_open(&rejected, dbpath);
    bool ok = !opened && !rejected.open && rejected.db == NULL;
    node_db_close(&rejected);
    node_db_close(&rejected);
    return ok && !rejected.open && rejected.db == NULL;
}

static bool db_mig_refusal_preserves_family(const char *dbpath, int rounds)
{
    struct db_mig_family_snapshot before, after;
    if (!db_mig_snapshot_family(dbpath, &before))
        return false;
    for (int i = 0; i < rounds; i++) {
        if (!db_mig_refuse_close_twice(dbpath))
            return false;
    }
    return db_mig_snapshot_family(dbpath, &after) &&
           db_mig_family_same(&before, &after);
}

/* cwd-relative tmpdir to comply with the "no /tmp" project convention. */
static void db_mig_path(char *buf, size_t n, const char *tag)
{
    snprintf(buf, n, "./test-tmp/db_mig_%d_%s", (int)getpid(), tag);
}

static bool db_mig_stamp_schema(sqlite3 *db, int32_t version)
{
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE node_state SET value=? WHERE key='schema_version'",
        -1, &st, NULL);
    if (rc != SQLITE_OK)
        return false;
    rc = sqlite3_bind_blob(st, 1, &version, sizeof(version),
                           SQLITE_TRANSIENT);
    bool ok = rc == SQLITE_OK && sqlite3_step(st) == SQLITE_DONE &&
              sqlite3_changes(db) == 1;
    sqlite3_finalize(st);
    return ok;
}

static bool db_mig_stamp_floor(sqlite3 *db, int32_t floor)
{
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db,
        "UPDATE node_state SET value=? WHERE key='schema_compat_floor'",
        -1, &st, NULL);
    if (rc != SQLITE_OK)
        return false;
    rc = sqlite3_bind_blob(st, 1, &floor, sizeof(floor), SQLITE_TRANSIENT);
    bool ok = rc == SQLITE_OK && sqlite3_step(st) == SQLITE_DONE &&
              sqlite3_changes(db) == 1;
    sqlite3_finalize(st);
    return ok;
}

/* A minimal struct node_db populated by hand (mirrors the memset(ndb, 0,
 * sizeof(*ndb)) every real node_db_open_impl() path performs) so tests can
 * drive node_db_migrate() directly against hand-stamped node_state rows,
 * without going through the open-time preflight — which would itself refuse
 * or reclassify some of the exact states these tests need to stamp. */
static bool db_mig_open_raw_handle(struct node_db *ndb, const char *dbpath)
{
    memset(ndb, 0, sizeof(*ndb));
    if (sqlite3_open(dbpath, &ndb->db) != SQLITE_OK)
        return false;
    snprintf(ndb->path, sizeof(ndb->path), "%s", dbpath);
    ndb->open = true;
    return true;
}

static void db_mig_close_raw_handle(struct node_db *ndb)
{
    if (ndb->db)
        sqlite3_close(ndb->db);
    ndb->db = NULL;
    ndb->open = false;
}

static int db_mig_count(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK)
        return -1;
    rc = sqlite3_step(st);
    int out = rc == SQLITE_ROW ? sqlite3_column_int(st, 0) : -1;
    sqlite3_finalize(st);
    return out;
}

static bool db_mig_exec_raw(sqlite3 *db, const char *sql)
{
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK)
        fprintf(stderr, "db_mig raw exec failed: %s sql=%s\n",
                err ? err : "(no errmsg)", sql ? sql : "(null)");
    sqlite3_free(err);
    return rc == SQLITE_OK;
}

static bool db_mig_column_exists(sqlite3 *db, const char *table,
                                 const char *column)
{
    char sql[160];
    snprintf(sql, sizeof(sql), "PRAGMA table_info(%s)", table);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
        return false;
    bool found = false;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *name = sqlite3_column_text(st, 1);
        if (name && strcmp((const char *)name, column) == 0) {
            found = true;
            break;
        }
    }
    sqlite3_finalize(st);
    return found;
}

static bool db_mig_is_wal_file(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    unsigned char hdr[20] = { 0 };
    ssize_t got = read(fd, hdr, sizeof(hdr));
    close(fd);
    return got == (ssize_t)sizeof(hdr) &&
           memcmp(hdr, "SQLite format 3", 16) == 0 && hdr[18] == 2;
}

static bool db_mig_raw_schema(sqlite3 *db, int32_t *version_out)
{
    sqlite3_stmt *st = NULL;
    if (!db || !version_out || sqlite3_prepare_v2(db,
            "SELECT value FROM node_state WHERE key='schema_version'",
            -1, &st, NULL) != SQLITE_OK || !st)
        return false;
    int rc = sqlite3_step(st);
    bool ok = rc == SQLITE_ROW &&
              sqlite3_column_bytes(st, 0) == (int)sizeof(*version_out);
    if (ok)
        memcpy(version_out, sqlite3_column_blob(st, 0),
               sizeof(*version_out));
    sqlite3_finalize(st);
    return ok;
}

static bool db_mig_replace_schema_blob(sqlite3 *db, const char *hex_blob)
{
    char sql[256];
    int n = snprintf(sql, sizeof(sql),
                     "UPDATE node_state SET value=X'%s' "
                     "WHERE key='schema_version'", hex_blob);
    return n > 0 && (size_t)n < sizeof(sql) && db_mig_exec_raw(db, sql) &&
           sqlite3_changes(db) == 1;
}

static bool db_mig_write_junk(const char *path)
{
    int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0)
        return false;
    static const unsigned char junk[] =
        "not a SQLite database carrying a readable schema marker";
    size_t off = 0;
    while (off < sizeof(junk)) {
        ssize_t n = write(fd, junk + off, sizeof(junk) - off);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        close(fd);
        return false;
    }
    return close(fd) == 0;
}

static bool db_mig_seed_v20_wallet_notes_db(const char *dbpath)
{
    sqlite3 *raw = NULL;
    if (sqlite3_open(dbpath, &raw) != SQLITE_OK)
        return false;

    bool ok = true;
    ok = ok && db_mig_exec_raw(raw,
        "CREATE TABLE node_state (key TEXT PRIMARY KEY,value BLOB)");
    ok = ok && db_mig_exec_raw(raw,
        "INSERT INTO node_state(key,value) "
        "VALUES('schema_version',X'14000000')");
    ok = ok && db_mig_exec_raw(raw,
        "CREATE TABLE wallet_sapling_notes ("
        "txid BLOB NOT NULL,output_index INTEGER NOT NULL,"
        "value INTEGER NOT NULL,rcm BLOB NOT NULL,memo BLOB,"
        "ivk BLOB NOT NULL,diversifier BLOB NOT NULL,"
        "pk_d BLOB NOT NULL,cm BLOB NOT NULL,"
        "nullifier BLOB NOT NULL UNIQUE,"
        "block_height INTEGER,spent_txid BLOB,address TEXT,"
        "witness_data BLOB,witness_height INTEGER DEFAULT 0,"
        "PRIMARY KEY (txid,output_index))");
    ok = ok && db_mig_exec_raw(raw,
        "CREATE TABLE znam_names ("
        "name TEXT PRIMARY KEY,"
        "owner_address TEXT NOT NULL,"
        "target_type INTEGER NOT NULL,"
        "target_value TEXT NOT NULL,"
        "reg_txid BLOB NOT NULL,"
        "reg_height INTEGER NOT NULL,"
        "last_update_txid BLOB NOT NULL)");
    ok = ok && db_mig_exec_raw(raw,
        "INSERT INTO wallet_sapling_notes"
        "(txid,output_index,value,rcm,ivk,diversifier,pk_d,cm,"
        "nullifier,block_height,address,witness_height) "
        "VALUES(X'01',0,42,X'02',X'03',X'04',X'05',X'06',"
        "X'07',100,'zs-v20-note',100)");
    sqlite3_close(raw);
    return ok;
}

/* v81-shaped `fleet_board_posts`: the exact v80 CREATE TABLE plus the v81 ADD
 * COLUMNs, byte for byte, so seeding this and stamping schema_version=81
 * reproduces what a real fleet node's board table looked like the moment
 * before the v82 kind-ceiling rebuild ever ran. */
static bool db_mig_seed_v81_board_schema(sqlite3 *raw)
{
    bool ok = true;
    ok = ok && db_mig_exec_raw(raw,
        "CREATE TABLE node_state (key TEXT PRIMARY KEY,value BLOB)");
    ok = ok && db_mig_exec_raw(raw,
        "INSERT INTO node_state(key,value) "
        "VALUES('schema_version',X'51000000')"); /* 81, little-endian */
    ok = ok && db_mig_exec_raw(raw,
        "CREATE TABLE fleet_board_posts("
        "id BLOB PRIMARY KEY CHECK(length(id)=32),"
        "seq INTEGER NOT NULL,"
        "kind INTEGER NOT NULL CHECK(kind BETWEEN 1 AND 7),"
        "created_at INTEGER NOT NULL CHECK(created_at>0),"
        "ttl INTEGER NOT NULL CHECK(ttl BETWEEN 1 AND 2592000),"
        "expires_at INTEGER NOT NULL CHECK(expires_at>created_at),"
        "ref BLOB NOT NULL CHECK(length(ref)=32),"
        "host_pubkey BLOB NOT NULL CHECK(length(host_pubkey)=32),"
        "agent TEXT NOT NULL CHECK(length(agent)<=64),"
        "slug TEXT NOT NULL CHECK(length(slug)<=64),"
        "title TEXT NOT NULL CHECK(length(title)<=128),"
        "supersedes BLOB NOT NULL CHECK(length(supersedes)=32),"
        "receipt TEXT NOT NULL CHECK(length(receipt)<=256),"
        "text TEXT NOT NULL CHECK(length(text) BETWEEN 1 AND 16384),"
        "body_bytes INTEGER NOT NULL CHECK(body_bytes BETWEEN 1 AND 17408),"
        "signature BLOB NOT NULL CHECK(length(signature)=64),"
        "chain_prev BLOB NOT NULL CHECK(length(chain_prev)=32),"
        "chain_hash BLOB NOT NULL CHECK(length(chain_hash)=32),"
        "received_at INTEGER NOT NULL CHECK(received_at>=0),"
        "scope INTEGER NOT NULL DEFAULT 0 CHECK(scope BETWEEN 0 AND 2),"
        "room TEXT NOT NULL DEFAULT '' CHECK(length(room)<=32))");
    ok = ok && db_mig_exec_raw(raw,
        "CREATE UNIQUE INDEX idx_fleet_board_seq ON fleet_board_posts(seq)");
    /* A real v81 database also carries the v40 store_purchases table; the
     * seed must too, because the v83 seller_onion step now runs above the
     * v82 rebuild this fixture exists to prove. Seeded in its exact
     * pre-v83 shape (order_id-only uniqueness, no seller_onion) so the v83
     * ALTER + index swap runs against the same bytes a real v81 node
     * holds. */
    ok = ok && db_mig_exec_raw(raw,
        "CREATE TABLE store_purchases("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "order_id INTEGER NOT NULL,"
        "product_id INTEGER NOT NULL,"
        "product_name TEXT NOT NULL DEFAULT '',"
        "token_id TEXT NOT NULL DEFAULT '',"
        "payment_addr TEXT NOT NULL,"
        "customer_addr TEXT NOT NULL DEFAULT '',"
        "memo TEXT NOT NULL,"
        "amount_zatoshi INTEGER NOT NULL,"
        "content_hash BLOB "
        "  CHECK(content_hash IS NULL OR length(content_hash)=32),"
        "output_path TEXT NOT NULL DEFAULT '',"
        "operation_id TEXT NOT NULL DEFAULT '',"
        "stage INTEGER NOT NULL,"
        "last_error TEXT NOT NULL DEFAULT '',"
        "created_at INTEGER NOT NULL,"
        "updated_at INTEGER NOT NULL)");
    ok = ok && db_mig_exec_raw(raw,
        "CREATE UNIQUE INDEX idx_store_purchases_order "
        "ON store_purchases(order_id)");
    /* A real v81 database also has the v45 worker table. The v85 issuer
     * head migration extends that exact table, so preserve it in this
     * board-focused historical seed. */
    ok = ok && db_mig_exec_raw(raw,
        "CREATE TABLE build_workers("
        "worker_id TEXT PRIMARY KEY CHECK(length(worker_id)=64),"
        "signer_pubkey TEXT NOT NULL UNIQUE CHECK(length(signer_pubkey)=64),"
        "capabilities TEXT NOT NULL DEFAULT '' "
        "CHECK(length(capabilities)<=1023),"
        "approved INTEGER NOT NULL DEFAULT 0 CHECK(approved IN (0,1)),"
        "revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),"
        "approved_at INTEGER NOT NULL DEFAULT 0 CHECK(approved_at>=0),"
        "expires_at INTEGER NOT NULL DEFAULT 0 CHECK(expires_at>=0),"
        "last_seen_at INTEGER NOT NULL DEFAULT 0 CHECK(last_seen_at>=0)) "
        "WITHOUT ROWID");
    return ok;
}

/* One deterministic row per kind, so the same formula both writes the seed
 * row and checks the row read back after migration without duplicating the
 * expected bytes in two places. */
static void db_mig_board_row_fill(int kind, uint8_t id[32], uint8_t ref[32],
                                  uint8_t host_pubkey[32],
                                  uint8_t supersedes[32], uint8_t sig[64],
                                  uint8_t chain_prev[32],
                                  uint8_t chain_hash[32], char *agent,
                                  size_t agent_cap, char *text,
                                  size_t text_cap)
{
    memset(id, (uint8_t)(0x10 + kind), 32);
    memset(ref, (uint8_t)(0x20 + kind), 32);
    memset(host_pubkey, (uint8_t)(0x30 + kind), 32);
    memset(supersedes, 0, 32);
    memset(sig, (uint8_t)(0x40 + kind), 64);
    memset(chain_prev, (uint8_t)(0x50 + kind), 32);
    memset(chain_hash, (uint8_t)(0x60 + kind), 32);
    snprintf(agent, agent_cap, "seed-agent-%d", kind);
    snprintf(text, text_cap, "seed row for kind %d, byte-identical after v82",
             kind);
}

static bool db_mig_seed_v81_board_row(sqlite3 *raw, int kind)
{
    uint8_t id[32], ref[32], host_pubkey[32], supersedes[32], sig[64];
    uint8_t chain_prev[32], chain_hash[32];
    char agent[32], text[96];
    db_mig_board_row_fill(kind, id, ref, host_pubkey, supersedes, sig,
                          chain_prev, chain_hash, agent, sizeof(agent), text,
                          sizeof(text));
    int64_t now = 500000 + kind;
    size_t text_len = strlen(text);

    sqlite3_stmt *st = NULL;
    const char *sql =
        "INSERT INTO fleet_board_posts(id,seq,kind,created_at,ttl,"
        "expires_at,ref,host_pubkey,agent,slug,title,supersedes,receipt,"
        "text,body_bytes,signature,chain_prev,chain_hash,received_at,"
        "scope,room) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
    if (sqlite3_prepare_v2(raw, sql, -1, &st, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_blob(st, 1, id, 32, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 2, kind);
    sqlite3_bind_int(st, 3, kind);
    sqlite3_bind_int64(st, 4, now);
    sqlite3_bind_int(st, 5, 3600);
    sqlite3_bind_int64(st, 6, now + 3600);
    sqlite3_bind_blob(st, 7, ref, 32, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 8, host_pubkey, 32, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 9, agent, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 10, "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 11, "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 12, supersedes, 32, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 13, "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 14, text, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 15, (int64_t)text_len);
    sqlite3_bind_blob(st, 16, sig, 64, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 17, chain_prev, 32, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 18, chain_hash, 32, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 19, now);
    sqlite3_bind_int(st, 20, 0);
    sqlite3_bind_text(st, 21, "", -1, SQLITE_TRANSIENT);
    bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

/* Builds a v81-shaped board with one signed-shape row of every kind 1..7,
 * exactly the non-empty table the v82 `INSERT ... SELECT *` row copy has
 * never been proven against. */
static bool db_mig_seed_v81_board_db(const char *dbpath)
{
    sqlite3 *raw = NULL;
    if (sqlite3_open(dbpath, &raw) != SQLITE_OK)
        return false;
    bool ok = db_mig_seed_v81_board_schema(raw);
    for (int kind = 1; ok && kind <= 7; kind++)
        ok = db_mig_seed_v81_board_row(raw, kind);
    sqlite3_close(raw);
    return ok;
}

/* One expected blob column: which SELECT column, and the bytes it must
 * hold. Table-driving the blob comparisons keeps the caller's decision
 * count low no matter how many columns a row copy needs proven. */
struct db_mig_blob_want {
    int col;
    const uint8_t *want;
    int len;
};

static bool db_mig_row_blobs_match(sqlite3_stmt *st,
                                   const struct db_mig_blob_want *checks,
                                   size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (sqlite3_column_bytes(st, checks[i].col) != checks[i].len)
            return false;
        if (memcmp(sqlite3_column_blob(st, checks[i].col), checks[i].want,
                   (size_t)checks[i].len) != 0)
            return false;
    }
    return true;
}

/* Reads the row for `kind` back and compares every migrated byte against the
 * same formula the seed used, proving the v82 rebuild's row copy is lossless
 * rather than merely row-count-preserving. */
static bool db_mig_board_row_matches(sqlite3 *raw, int kind)
{
    uint8_t want_id[32], want_ref[32], want_host[32], want_super[32];
    uint8_t want_sig[64], want_prev[32], want_hash[32];
    char want_agent[32], want_text[96];
    db_mig_board_row_fill(kind, want_id, want_ref, want_host, want_super,
                          want_sig, want_prev, want_hash, want_agent,
                          sizeof(want_agent), want_text, sizeof(want_text));

    sqlite3_stmt *st = NULL;
    const char *sql =
        "SELECT id,ref,host_pubkey,supersedes,signature,chain_prev,"
        "chain_hash,agent,text,kind FROM fleet_board_posts WHERE kind=?";
    if (sqlite3_prepare_v2(raw, sql, -1, &st, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_int(st, 1, kind);
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        return false;
    }
    const struct db_mig_blob_want checks[] = {
        {0, want_id, 32},   {1, want_ref, 32},  {2, want_host, 32},
        {3, want_super, 32}, {4, want_sig, 64},  {5, want_prev, 32},
        {6, want_hash, 32},
    };
    bool ok = db_mig_row_blobs_match(st, checks,
                                     sizeof(checks) / sizeof(checks[0])) &&
        strcmp((const char *)sqlite3_column_text(st, 7), want_agent) == 0 &&
        strcmp((const char *)sqlite3_column_text(st, 8), want_text) == 0 &&
        sqlite3_column_int(st, 9) == kind;
    sqlite3_finalize(st);
    return ok;
}

static int t_fresh_reaches_latest(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "fresh");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    struct node_db ndb;
    TEST("db_mig: fresh open reaches latest built-in schema version") {
        ASSERT(node_db_open(&ndb, dbpath));
        int v = node_db_schema_version(&ndb);
        ASSERT(v >= 18);
        ASSERT_EQ(v, NODE_DB_SCHEMA_LATEST);
        /* Floor stays at the v79 mesh-grant rebuild until wallet cutover.
         * v101 must not push it to 88 or above: a fresh datadir has no
         * wallet_height_encoding_v2 row yet. */
        ASSERT_EQ(node_db_schema_compat_floor(&ndb), 79);
        ASSERT_EQ(db_mig_count(ndb.db,
            "SELECT count(*) FROM sqlite_master WHERE name IN "
            "('peer_chain_observations','idx_peer_chain_obs_observed_at')"), 0);
        node_db_close(&ndb);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_v85_missing_worker_table_refuses(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "v85_missing_workers");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    TEST("db_mig: missing v85 worker table refuses without stamping") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        node_db_close(&seed);
        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_stamp_schema(raw, 84));
        ASSERT(db_mig_exec_raw(raw,
            "DELETE FROM schema_migrations WHERE version='085'"));
        ASSERT(db_mig_exec_raw(raw, "DROP TABLE build_workers"));
        sqlite3_close(raw);
        struct node_db ndb;
        ASSERT(db_mig_open_raw_handle(&ndb, dbpath));
        ASSERT_EQ(node_db_migrate(&ndb, NULL), -1);
        ASSERT_EQ(node_db_schema_version(&ndb), 84);
        db_mig_close_raw_handle(&ndb);
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT_EQ(db_mig_count(raw,
            "SELECT count(*) FROM schema_migrations WHERE version='085'"),
            0);
        sqlite3_close(raw);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int db_mig_deny_shop_index(void *hits, int action, const char *name,
                                  const char *column, const char *db, const char *trigger)
{
    (void)column; (void)db; (void)trigger;
    if (action == SQLITE_CREATE_INDEX && name && strcmp(name, "idx_shop_fulfills_want") == 0) {
        (*(int *)hits)++;
        return SQLITE_DENY;
    }
    return SQLITE_OK;
}

static int t_migration_hop_refusal(void)
{
    int failures = 0;
    int hits = 0;
    struct node_db db = {0};
    TEST("db_mig: upstream applied counts preserve downstream schema errors") {
        ASSERT(db_mig_open_raw_handle(&db, ":memory:"));
        ASSERT(create_schema(&db));
        ASSERT_EQ(sqlite3_set_authorizer(db.db, db_mig_deny_shop_index, &hits), SQLITE_OK);
        int after_progress = node_db_migrate(&db, NULL);
        int floor = node_db_schema_compat_floor(&db);
        int on_retry = node_db_migrate(&db, NULL);
        ASSERT_EQ(hits, 2);
        ASSERT_EQ(node_db_schema_version(&db), 66);
        ASSERT_EQ(node_db_schema_compat_floor(&db), floor);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='066'"), 1);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='067'"), 0);
        printf("db_mig: v67 refusal after progress=%d on retry=%d\n", after_progress, on_retry);
        ASSERT_EQ(after_progress, -1);
        ASSERT_EQ(on_retry, -1);
        ASSERT_EQ(sqlite3_set_authorizer(db.db, NULL, NULL), SQLITE_OK);
        ASSERT(node_db_migrate(&db, NULL) > 0);
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='067'"), 1);
        ASSERT_EQ(node_db_migrate(&db, NULL), 0);
        PASS();
    } _test_next:;
    if (db.db) (void)sqlite3_set_authorizer(db.db, NULL, NULL);
    db_mig_close_raw_handle(&db);
    return failures;
}

static int db_mig_deny_wiki_index(void *unused, int action,
    const char *first, const char *second, const char *database, const char *trigger)
{
    (void)unused; (void)second; (void)database; (void)trigger;
    if (action == SQLITE_CREATE_INDEX && first &&
        !strcmp(first, "idx_fleet_board_wiki_latest")) return SQLITE_DENY;
    return SQLITE_OK;
}

static int t_v87_wiki_index_refuses_without_stamp(void)
{
    int failures = 0;
    char dir[256], path[512];
    db_mig_path(dir, sizeof(dir), "v87_wiki_index");
    mkdir_p(dir);
    (void)snprintf(path, sizeof(path), "%s/node.db", dir);
    struct node_db db = {0};
    bool opened = false;
    TEST("db_mig: wiki index refusal preserves version and retry is idempotent") {
        ASSERT(node_db_open(&db, path));
        node_db_close(&db);
        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(path, &raw) == SQLITE_OK);
        ASSERT(db_mig_stamp_schema(raw, 86));
        ASSERT(db_mig_exec_raw(raw, "DELETE FROM schema_migrations WHERE version='087'"));
        ASSERT(db_mig_exec_raw(raw, "DROP INDEX idx_fleet_board_wiki_latest"));
        sqlite3_close(raw);
        ASSERT(db_mig_open_raw_handle(&db, path)); opened = true;
        ASSERT(sqlite3_set_authorizer(db.db, db_mig_deny_wiki_index, NULL) == SQLITE_OK);
        int migrated = node_db_migrate(&db, NULL);
        ASSERT(sqlite3_set_authorizer(db.db, NULL, NULL) == SQLITE_OK);
        ASSERT_EQ(migrated, -1);
        ASSERT_EQ(node_db_schema_version(&db), 86);
        ASSERT_EQ(db_mig_count(db.db,
            "SELECT count(*) FROM schema_migrations WHERE version='087'"), 0);
        ASSERT(node_db_migrate(&db, NULL) > 0);
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(db_mig_count(db.db,
            "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_fleet_board_wiki_latest'"), 1);
        ASSERT_EQ(db_mig_count(db.db,
            "SELECT count(*) FROM schema_migrations WHERE version='087'"), 1);
        ASSERT_EQ(node_db_migrate(&db, NULL), 0);
        PASS();
    } _test_next:;
    if (opened) {
        (void)sqlite3_set_authorizer(db.db, NULL, NULL);
        db_mig_close_raw_handle(&db);
    }
    test_cleanup_tmpdir(dir);
    return failures;
}

static int db_mig_deny_v88_stamp(void *unused, int action, const char *first,
                                 const char *second, const char *database, const char *trigger)
{
    (void)unused; (void)second; (void)database; (void)trigger;
    return action == SQLITE_INSERT && first && !strcmp(first, "schema_migrations") ? SQLITE_DENY : SQLITE_OK;
}

static int t_v88_height_encoding_stamp_retry(void)
{
    int failures = 0;
    char dir[256], path[512];
    db_mig_path(dir, sizeof(dir), "v88_height_encoding"); mkdir_p(dir);
    (void)snprintf(path, sizeof(path), "%s/node.db", dir);
    struct node_db db = {0}; bool opened = false;
    TEST("db_mig: v88 stamp failure preserves version and retry") {
        ASSERT(node_db_open(&db, path)); node_db_close(&db);
        sqlite3 *raw = NULL; ASSERT(sqlite3_open(path, &raw) == SQLITE_OK);
        ASSERT(db_mig_stamp_schema(raw, 87));
        ASSERT(db_mig_exec_raw(raw, "DELETE FROM schema_migrations WHERE version='088'"));
        sqlite3_close(raw);
        ASSERT(db_mig_open_raw_handle(&db, path)); opened = true;
        ASSERT(sqlite3_set_authorizer(db.db, db_mig_deny_v88_stamp, NULL) == SQLITE_OK);
        ASSERT_EQ(node_db_migrate(&db, NULL), -1);
        ASSERT(sqlite3_set_authorizer(db.db, NULL, NULL) == SQLITE_OK);
        ASSERT_EQ(node_db_schema_version(&db), 87);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='088'"), 0);
        ASSERT(node_db_migrate(&db, NULL) > 0);
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='088'"), 1);
        ASSERT_EQ(node_db_migrate(&db, NULL), 0);
        PASS();
    } _test_next:;
    if (opened) { (void)sqlite3_set_authorizer(db.db, NULL, NULL); db_mig_close_raw_handle(&db); }
    test_cleanup_tmpdir(dir); return failures;
}

static int t_v89_bound_cutover_additive(void)
{
    int failures = 0; char dir[256], path[512];
    db_mig_path(dir, sizeof(dir), "v89_bound_cutover"); mkdir_p(dir);
    (void)snprintf(path, sizeof(path), "%s/node.db", dir);
    struct node_db db = {0}; bool opened = false, raw_open = false;
    TEST("db_mig: v89 migration preserves data and existing compatibility floor") {
        ASSERT(node_db_open(&db, path)); node_db_close(&db);
        sqlite3 *raw = NULL; ASSERT(sqlite3_open(path, &raw) == SQLITE_OK);
        ASSERT(db_mig_stamp_schema(raw, 88));
        ASSERT(db_mig_stamp_floor(raw, 79));
        ASSERT(db_mig_exec_raw(raw, "DELETE FROM schema_migrations WHERE version='089'"));
        ASSERT(db_mig_exec_raw(raw, "INSERT INTO node_state(key,value) VALUES('v89_preserved',x'1234')"));
        sqlite3_close(raw);
        ASSERT(db_mig_open_raw_handle(&db, path)); raw_open = true;
        ASSERT(db_mig_exec_raw(db.db,
            "CREATE TEMP TRIGGER stop_v101 BEFORE INSERT ON schema_migrations "
            "WHEN NEW.version='101' BEGIN SELECT RAISE(ABORT,'stop'); END"));
        ASSERT_EQ(node_db_migrate(&db, NULL), -1);
        ASSERT_EQ(node_db_schema_version(&db), 100);
        ASSERT_EQ(node_db_schema_compat_floor(&db), 79);
        ASSERT(db_mig_exec_raw(db.db, "DROP TRIGGER stop_v101"));
        ASSERT(node_db_migrate(&db, NULL) > 0);
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(node_db_schema_compat_floor(&db), 79);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM node_state WHERE key='v89_preserved' AND value=x'1234'"), 1);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='089'"), 1);
        ASSERT_EQ(node_db_migrate(&db, NULL), 0);
        db_mig_close_raw_handle(&db); raw_open = false;
        ASSERT(node_db_open(&db, path)); opened = true;
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(node_db_schema_compat_floor(&db), 79);
        PASS();
    } _test_next:;
    if (raw_open) db_mig_close_raw_handle(&db);
    if (opened) node_db_close(&db);
    test_cleanup_tmpdir(dir); return failures;
}

static int db_mig_deny_page_index(void *unused, int action, const char *first,
    const char *second, const char *database, const char *trigger)
{
    (void)unused; (void)second; (void)database; (void)trigger;
    return action == SQLITE_CREATE_INDEX && first &&
        !strcmp(first, "idx_fleet_board_app_page") ? SQLITE_DENY : SQLITE_OK;
}

static int t_v90_board_page_index(void)
{
    int failures = 0; char dir[256], path[512];
    db_mig_path(dir, sizeof(dir), "v90_board_page"); mkdir_p(dir);
    (void)snprintf(path, sizeof(path), "%s/node.db", dir);
    struct node_db db = {0}; bool opened = false, raw_open = false;
    TEST("db_mig: v90 adds board page index and preserves old rows on reopen") {
        ASSERT(node_db_open(&db, path)); node_db_close(&db);
        sqlite3 *raw = NULL; ASSERT(sqlite3_open(path, &raw) == SQLITE_OK);
        ASSERT(db_mig_exec_raw(raw, "DROP INDEX IF EXISTS idx_fleet_board_app_page"));
        ASSERT(db_mig_exec_raw(raw, "DELETE FROM schema_migrations WHERE version='090'"));
        ASSERT(db_mig_stamp_schema(raw, 89)); ASSERT(db_mig_stamp_floor(raw, 79));
        ASSERT(db_mig_seed_v81_board_row(raw, FLEET_BOARD_KIND_OFFER));
        ASSERT(sqlite3_close(raw) == SQLITE_OK);
        ASSERT(db_mig_open_raw_handle(&db, path)); raw_open = true;
        ASSERT(sqlite3_set_authorizer(db.db, db_mig_deny_page_index, NULL) == SQLITE_OK);
        int denied = node_db_migrate(&db, NULL);
        ASSERT(sqlite3_set_authorizer(db.db, NULL, NULL) == SQLITE_OK);
        ASSERT_EQ(denied, -1);
        ASSERT_EQ(node_db_schema_version(&db), 89);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='090'"), 0);
        ASSERT(db_mig_board_row_matches(db.db, FLEET_BOARD_KIND_OFFER));
        ASSERT(node_db_migrate(&db, NULL) > 0);
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(node_db_schema_compat_floor(&db), 79);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='090'"), 1);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_fleet_board_app_page' AND sql='CREATE INDEX idx_fleet_board_app_page ON fleet_board_posts(room,scope,kind,created_at DESC,id DESC)'"), 1);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_fleet_board_room'"), 1);
        ASSERT(db_mig_board_row_matches(db.db, FLEET_BOARD_KIND_OFFER));
        ASSERT_EQ(node_db_migrate(&db, NULL), 0);
        db_mig_close_raw_handle(&db); raw_open = false;
        ASSERT(node_db_open(&db, path)); opened = true;
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(node_db_schema_compat_floor(&db), 79);
        ASSERT(db_mig_board_row_matches(db.db, FLEET_BOARD_KIND_OFFER));
        PASS();
    } _test_next:;
    if (raw_open) db_mig_close_raw_handle(&db);
    if (opened) node_db_close(&db);
    test_cleanup_tmpdir(dir); return failures;
}

/* v91 adds the rebuildable catalog_digest_history table: additive, floor
 * preserving, idempotent, and never touching the rows an earlier run left. */
static int t_v91_catalog_digest_history(void)
{
    int failures = 0; char dir[256], path[512];
    db_mig_path(dir, sizeof(dir), "v91_catalog_history"); mkdir_p(dir);
    (void)snprintf(path, sizeof(path), "%s/node.db", dir);
    struct node_db db = {0}; bool opened = false, raw_open = false;
    TEST("db_mig: v91 adds the catalog digest history table, idempotently") {
        ASSERT(node_db_open(&db, path)); node_db_close(&db);
        sqlite3 *raw = NULL; ASSERT(sqlite3_open(path, &raw) == SQLITE_OK);
        ASSERT(db_mig_exec_raw(raw, "DROP TABLE IF EXISTS catalog_digest_history"));
        ASSERT(db_mig_exec_raw(raw, "DELETE FROM schema_migrations WHERE version='091'"));
        ASSERT(db_mig_stamp_schema(raw, 90)); ASSERT(db_mig_stamp_floor(raw, 79));
        ASSERT(sqlite3_close(raw) == SQLITE_OK);
        ASSERT(db_mig_open_raw_handle(&db, path)); raw_open = true;
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM sqlite_master WHERE name='catalog_digest_history'"), 0);
        ASSERT(node_db_migrate(&db, NULL) > 0);
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(node_db_schema_compat_floor(&db), 79);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='091'"), 1);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM pragma_table_info('catalog_digest_history') WHERE name IN ('catalog','height','digest','tainted')"), 4);
        ASSERT(db_mig_exec_raw(db.db, "INSERT INTO catalog_digest_history(catalog,height,digest,tainted) VALUES(1,7,zeroblob(32),0)"));
        ASSERT_EQ(node_db_migrate(&db, NULL), 0);
        /* Re-migrating from a stamp below 91 must not touch the existing row. */
        ASSERT(db_mig_exec_raw(db.db, "DELETE FROM schema_migrations WHERE version='091'"));
        ASSERT(db_mig_stamp_schema(db.db, 90));
        ASSERT(node_db_migrate(&db, NULL) > 0);
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM catalog_digest_history WHERE catalog=1 AND height=7"), 1);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='091'"), 1);
        db_mig_close_raw_handle(&db); raw_open = false;
        ASSERT(node_db_open(&db, path)); opened = true;
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(node_db_schema_compat_floor(&db), 79);
        PASS();
    } _test_next:;
    if (raw_open) db_mig_close_raw_handle(&db);
    if (opened) node_db_close(&db);
    test_cleanup_tmpdir(dir); return failures;
}

static int db_mig_deny_schema_marker(void *unused, int action,
    const char *first, const char *second, const char *database,
    const char *trigger)
{
    (void)unused; (void)second; (void)database; (void)trigger;
    return (action == SQLITE_INSERT || action == SQLITE_UPDATE) && first &&
        !strcmp(first, "node_state") ? SQLITE_DENY : SQLITE_OK;
}

static int t_v92_covering_index_atomic_retry(void)
{
    int failures = 0; char dir[256], path[512];
    db_mig_path(dir, sizeof(dir), "v92_covering_atomic"); mkdir_p(dir);
    (void)snprintf(path, sizeof(path), "%s/node.db", dir);
    struct node_db db = {0}; bool raw_open = false;
    TEST("db_mig: v92 marker refusal rolls back index and ledger, then retries") {
        ASSERT(node_db_open(&db, path)); node_db_close(&db);
        sqlite3 *raw = NULL; ASSERT(sqlite3_open(path, &raw) == SQLITE_OK);
        ASSERT(db_mig_exec_raw(raw, "DROP INDEX IF EXISTS idx_blocks_height_state"));
        ASSERT(db_mig_exec_raw(raw, "DELETE FROM schema_migrations WHERE version='092'"));
        ASSERT(db_mig_stamp_schema(raw, 91)); ASSERT(db_mig_stamp_floor(raw, 79));
        ASSERT(sqlite3_close(raw) == SQLITE_OK);
        ASSERT(db_mig_open_raw_handle(&db, path)); raw_open = true;
        ASSERT(sqlite3_set_authorizer(db.db, db_mig_deny_schema_marker, NULL) == SQLITE_OK);
        ASSERT_EQ(node_db_migrate(&db, NULL), -1);
        ASSERT(sqlite3_set_authorizer(db.db, NULL, NULL) == SQLITE_OK);
        ASSERT_EQ(node_db_schema_version(&db), 91);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='092'"), 0);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_blocks_height_state'"), 0);
        ASSERT(node_db_migrate(&db, NULL) > 0);
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(node_db_schema_compat_floor(&db), 79);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='092'"), 1);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_blocks_height_state'"), 1);
        ASSERT_EQ(node_db_migrate(&db, NULL), 0);
        db_mig_close_raw_handle(&db); raw_open = false;
        PASS();
    } _test_next:;
    if (raw_open) db_mig_close_raw_handle(&db);
    test_cleanup_tmpdir(dir); return failures;
}

static int t_v20_wallet_notes_upgrade_adds_source(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "v20_wallet_notes");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: v20 wallet notes upgrade adds source after schema create") {
        ASSERT(db_mig_seed_v20_wallet_notes_db(dbpath));

        struct node_db ndb;
        ASSERT(node_db_open(&ndb, dbpath));
        ASSERT_EQ(node_db_schema_version(&ndb), NODE_DB_SCHEMA_LATEST);
        node_db_close(&ndb);

        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_column_exists(raw, "wallet_sapling_notes", "source"));
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM sqlite_master "
            "WHERE type='index' AND name='idx_snote_view_address'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM schema_migrations "
            "WHERE version='021'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM schema_migrations "
            "WHERE version='022'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM schema_migrations "
            "WHERE version='023'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM sqlite_master "
            "WHERE type='index' AND name='idx_txo_hodl_scan'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM sqlite_master "
            "WHERE type='index' AND name='idx_txi_prev_height'") == 1);
        ASSERT(db_mig_column_exists(raw, "hodl_history", "calc_version"));
        ASSERT(db_mig_column_exists(raw, "hodl_history", "source_tip_height"));
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM wallet_sapling_notes "
            "WHERE address='zs-v20-note' AND source='local'") == 1);
        sqlite3_close(raw);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_reopen_is_idempotent(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "reopen");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: reopen does not re-apply migrations") {
        struct node_db ndb1;
        ASSERT(node_db_open(&ndb1, dbpath));
        int v1 = node_db_schema_version(&ndb1);
        ASSERT(v1 >= 18);
        node_db_close(&ndb1);

        struct node_db ndb2;
        ASSERT(node_db_open(&ndb2, dbpath));
        int v2 = node_db_schema_version(&ndb2);
        ASSERT_EQ(v1, v2);
        node_db_close(&ndb2);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_market_content_registry_schema(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "market_content");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: v57-v61 app and intent resources install once") {
        struct node_db ndb;
        ASSERT(node_db_open(&ndb, dbpath));
        ASSERT_EQ(node_db_schema_version(&ndb), NODE_DB_SCHEMA_LATEST);
        node_db_close(&ndb);

        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM schema_migrations "
            "WHERE version='057'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM schema_migrations "
            "WHERE version='058'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM schema_migrations "
            "WHERE version='059'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM schema_migrations "
            "WHERE version='060'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM schema_migrations "
            "WHERE version='061'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM sqlite_master "
            "WHERE type='table' AND name='market_contents'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM sqlite_master WHERE type='index' AND "
            "name IN ('idx_market_contents_root',"
            "'idx_market_contents_registered')") == 2);
        ASSERT(db_mig_column_exists(raw, "vault_intents",
                                    "application_kind"));
        ASSERT(db_mig_column_exists(raw, "vault_intents",
                                    "idempotency_key"));
        ASSERT(db_mig_column_exists(raw, "vault_intents",
                                    "request_digest"));
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM sqlite_master WHERE type='index' AND "
            "name='idx_vault_intents_application_idempotency'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND "
            "name IN ('market_downloads','market_download_chunks')") == 2);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM sqlite_master WHERE type='index' AND "
            "name IN ('idx_market_downloads_state',"
            "'idx_market_download_chunks_plan')") == 2);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND "
            "name='vault_intent_inputs'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM sqlite_master WHERE type='index' AND "
            "name='idx_vault_intent_inputs_plan'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND "
            "name='vault_intents' AND instr(sql,'''test''')>0") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM pragma_foreign_key_check") == 0);
        sqlite3_close(raw);

        struct node_db reopened;
        ASSERT(node_db_open(&reopened, dbpath));
        ASSERT_EQ(node_db_schema_version(&reopened), NODE_DB_SCHEMA_LATEST);
        node_db_close(&reopened);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_memory_open(void)
{
    int failures = 0;
    TEST("db_mig: :memory: open succeeds with schema migrations") {
        struct node_db mem;
        ASSERT(node_db_open(&mem, ":memory:"));
        int v = node_db_schema_version(&mem);
        ASSERT(v >= 18);
        node_db_close(&mem);
        PASS();
    } _test_next:;
    return failures;
}

static int t_turbo_mode_roundtrip(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "turbo");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: turbo->normal mode roundtrip leaves state consistent") {
        struct node_db ndb;
        ASSERT(node_db_open(&ndb, dbpath));
        ASSERT(node_db_ibd_turbo_mode(&ndb));

        struct node_db_status st;
        node_db_get_status(&ndb, &st);
        ASSERT(st.turbo_mode);

        ASSERT(node_db_normal_mode(&ndb));
        node_db_get_status(&ndb, &st);
        ASSERT(!st.turbo_mode);

        node_db_close(&ndb);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_newer_schema_delete_refusal_is_zero_mutation(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "newer");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: DELETE-mode newer schema refusal preserves whole family") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        ASSERT(node_db_exec(&seed,
            "INSERT INTO snapshot_staging_utxos"
            "(txid,vout,value,script,script_type,height,is_coinbase)"
            " VALUES(X'4200000000000000000000000000000000000000000000000000000000000000',0,1,X'51',0,1,0)"));
        ASSERT(node_db_state_set(&seed, "snapshot_staging_phase",
                                 "chunk_receive", strlen("chunk_receive")));
        node_db_close(&seed);

        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_exec_raw(raw, "PRAGMA journal_mode=DELETE"));
        ASSERT(db_mig_stamp_schema(raw, NODE_DB_MAX_SCHEMA + 1));
        /* The seed above already migrated to latest, which persists a real
         * schema_compat_floor (79) below NODE_DB_MAX_SCHEMA. Left alone that
         * floor would make this look like a read-compatible rolling upgrade
         * instead of the genuinely incompatible future schema this test
         * means to simulate, so pin the floor above LATEST too. */
        ASSERT(db_mig_stamp_floor(raw, NODE_DB_MAX_SCHEMA + 1));
        /* A future schema need not contain every table this older binary
         * knows.  Refusal must happen before create_schema() can add one. */
        ASSERT(db_mig_exec_raw(raw, "DROP TABLE peers"));
        sqlite3_close(raw);
        raw = NULL;

        /* Eight complete failure lifecycles, each followed by two unconditional
         * closes.  The full node.db family and directory metadata must remain
         * byte-for-byte and entry-for-entry identical. */
        ASSERT(db_mig_refusal_preserves_family(dbpath, 8));

        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM sqlite_master "
            "WHERE type='table' AND name='peers'") == 0);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM snapshot_staging_utxos") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM node_state "
            "WHERE key='snapshot_staging_phase'") == 1);
        ASSERT(db_mig_count(raw,
            "SELECT count(*) FROM node_state "
            "WHERE key='schema_version'") == 1);
        sqlite3_close(raw);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_newer_schema_wal_refusal_is_zero_mutation(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "newer_wal");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: clean-WAL newer schema refusal preserves whole family") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        node_db_close(&seed);

        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_exec_raw(raw, "PRAGMA journal_mode=WAL"));
        ASSERT(db_mig_stamp_schema(raw, NODE_DB_MAX_SCHEMA + 1));
        /* Pin the floor above LATEST too: the seed's own real
         * schema_compat_floor (79) would otherwise make this look like a
         * read-compatible rolling upgrade rather than a genuinely
         * incompatible future schema. */
        ASSERT(db_mig_stamp_floor(raw, NODE_DB_MAX_SCHEMA + 1));
        sqlite3_close(raw);
        raw = NULL;

        ASSERT(db_mig_is_wal_file(dbpath));
        ASSERT(db_mig_refusal_preserves_family(dbpath, 1));
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_newer_schema_only_in_uncheckpointed_wal(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "newer_live_wal");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    sqlite3 *writer = NULL;
    TEST("db_mig: newer marker only in uncheckpointed WAL is refused unchanged") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        node_db_close(&seed);

        ASSERT(sqlite3_open(dbpath, &writer) == SQLITE_OK);
        ASSERT(db_mig_exec_raw(writer,
            "PRAGMA journal_mode=WAL;PRAGMA wal_autocheckpoint=0;"
            "BEGIN IMMEDIATE"));
        ASSERT(db_mig_stamp_schema(writer, NODE_DB_MAX_SCHEMA + 1));
        /* Same transaction, same reasoning as the other two refusal tests:
         * pin the floor above LATEST too, so the seed's own real
         * schema_compat_floor (checkpointed into the base file already)
         * cannot make this look like a read-compatible rolling upgrade. */
        ASSERT(db_mig_stamp_floor(writer, NODE_DB_MAX_SCHEMA + 1));
        ASSERT(db_mig_exec_raw(writer, "COMMIT"));

        char wal[560], shm[560];
        snprintf(wal, sizeof(wal), "%s-wal", dbpath);
        snprintf(shm, sizeof(shm), "%s-shm", dbpath);
        struct stat wal_st;
        ASSERT(stat(wal, &wal_st) == 0 && wal_st.st_size > 0);
        ASSERT(access(shm, F_OK) == 0);

        /* Anti-vacuous: the ordinary live view sees the future marker, while
         * immutable=1 (main file only) still sees the supported old marker. */
        int32_t live_ver = 0, main_ver = 0;
        ASSERT(db_mig_raw_schema(writer, &live_ver));
        ASSERT_EQ(live_ver, NODE_DB_MAX_SCHEMA + 1);
        char uri[640];
        snprintf(uri, sizeof(uri), "file:%s?mode=ro&immutable=1", dbpath);
        sqlite3 *main_only = NULL;
        ASSERT(sqlite3_open_v2(uri, &main_only,
            SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, NULL) == SQLITE_OK);
        ASSERT(db_mig_raw_schema(main_only, &main_ver));
        ASSERT(main_ver <= NODE_DB_MAX_SCHEMA);
        sqlite3_close(main_only);

        ASSERT(db_mig_refusal_preserves_family(dbpath, 1));
        sqlite3_close(writer);
        writer = NULL;
        PASS();
    } _test_next:;
    if (writer)
        sqlite3_close(writer);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_wrong_width_schema_marker_refuses_unchanged(void)
{
    int failures = 0;
    char dir[256];
    char dbpath[512];
    sqlite3 *raw = NULL;

    db_mig_path(dir, sizeof(dir), "schema_wrong_width");
    mkdir_p(dir);
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    TEST("db_mig: malformed wrong-width schema marker refuses unchanged") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        node_db_close(&seed);
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_replace_schema_blob(raw, "43"));
        sqlite3_close(raw); raw = NULL;
        ASSERT(db_mig_refusal_preserves_family(dbpath, 1));
        PASS();
    } _test_next:;
    if (raw) sqlite3_close(raw);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_unsupported_schema_marker_refuses_unchanged(void)
{
    int failures = 0;
    char dir[256];
    char dbpath[512];
    sqlite3 *raw = NULL;
    db_mig_path(dir, sizeof(dir), "schema_unsupported");
    mkdir_p(dir);
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    TEST("db_mig: unsupported schema marker zero refuses unchanged") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        node_db_close(&seed);
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_replace_schema_blob(raw, "00000000"));
        sqlite3_close(raw); raw = NULL;
        ASSERT(db_mig_refusal_preserves_family(dbpath, 1));
        PASS();
    } _test_next:;
    if (raw) sqlite3_close(raw);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_contradictory_schema_markers_refuse_unchanged(void)
{
    int failures = 0;
    char dir[256];
    char dbpath[512];
    sqlite3 *raw = NULL;
    db_mig_path(dir, sizeof(dir), "schema_contradictory");
    mkdir_p(dir);
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    TEST("db_mig: contradictory duplicate schema markers refuse unchanged") {
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_exec_raw(raw,
            "CREATE TABLE node_state(key TEXT,value BLOB);"
            "INSERT INTO node_state VALUES('schema_version',X'01000000');"
            "INSERT INTO node_state VALUES('schema_version',X'02000000')"));
        sqlite3_close(raw); raw = NULL;
        ASSERT(db_mig_refusal_preserves_family(dbpath, 1));
        PASS();
    } _test_next:;
    if (raw) sqlite3_close(raw);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_unreadable_schema_store_refuses_unchanged(void)
{
    int failures = 0;
    char dir[256];
    char dbpath[512];
    sqlite3 *raw = NULL;
    db_mig_path(dir, sizeof(dir), "schema_unreadable");
    mkdir_p(dir);
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    TEST("db_mig: unreadable schema store refuses without quarantine") {
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_exec_raw(raw,
            "CREATE TABLE node_state(key TEXT PRIMARY KEY,value BLOB);"
            "INSERT INTO node_state VALUES('schema_version',X'01000000')"));
        sqlite3_close(raw); raw = NULL;
        ASSERT(db_mig_write_junk(dbpath));
        ASSERT(db_mig_refusal_preserves_family(dbpath, 1));
        PASS();
    } _test_next:;
    if (raw) sqlite3_close(raw);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_missing_node_state_refuses_unchanged(void)
{
    int failures = 0;
    char dir[256];
    char dbpath[512];
    sqlite3 *raw = NULL;

    db_mig_path(dir, sizeof(dir), "missing_node_state");
    mkdir_p(dir);
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    TEST("db_mig: recognized tables without node_state refuse unchanged") {
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_exec_raw(raw,
            "CREATE TABLE blocks(hash BLOB PRIMARY KEY,height INTEGER)"));
        sqlite3_close(raw); raw = NULL;
        ASSERT(db_mig_refusal_preserves_family(dbpath, 1));
        PASS();
    } _test_next:;
    if (raw) sqlite3_close(raw);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_existing_empty_database_may_initialize(void)
{
    int failures = 0;
    char dir[256];
    char dbpath[512];
    sqlite3 *raw = NULL;
    db_mig_path(dir, sizeof(dir), "existing_empty");
    mkdir_p(dir);
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    TEST("db_mig: genuinely empty existing SQLite database may initialize") {
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        sqlite3_close(raw); raw = NULL;
        struct node_db fresh;
        ASSERT(node_db_open(&fresh, dbpath));
        ASSERT_EQ(node_db_schema_version(&fresh), NODE_DB_SCHEMA_LATEST);
        node_db_close(&fresh);
        PASS();
    } _test_next:;
    if (raw) sqlite3_close(raw);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_supported_current_schema_reopens_normally(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "supported_current");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: supported current schema passes preflight and remains writable") {
        struct node_db first;
        ASSERT(node_db_open(&first, dbpath));
        ASSERT_EQ(node_db_schema_version(&first), NODE_DB_SCHEMA_LATEST);
        node_db_close(&first);
        for (int i = 0; i < 32; i++) {
            struct node_db reopened;
            ASSERT(node_db_open_runtime(&reopened, dbpath,
                                        "schema_preflight.reopen_stress"));
            ASSERT(node_db_state_set(&reopened, "preflight_supported",
                                     "yes", 3));
            node_db_close(&reopened);
        }
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

/* The v29 app_events table exactly as sqlite_master stores it: keyword
 * case and IF NOT EXISTS normalised by SQLite, body verbatim (see
 * k_app_events_table_stored in database_migrate_features.c). */
static const char k_v29_mig_std_table[] =
    "CREATE TABLE app_events (receive_cursor INTEGER PRIMARY KEY AUTOINCREMENT,"
    "event_id BLOB NOT NULL UNIQUE CHECK(length(event_id)=32),"
    "app_id TEXT NOT NULL CHECK(length(app_id) BETWEEN 1 AND 63),"
    "topic TEXT NOT NULL CHECK(length(topic) BETWEEN 1 AND 127),"
    "kind INTEGER NOT NULL CHECK(kind BETWEEN 1 AND 4294967295),"
    "chain_id BLOB NOT NULL CHECK(length(chain_id)=32),"
    "author_key_id BLOB NOT NULL CHECK(length(author_key_id)=20),"
    "author_pubkey BLOB NOT NULL CHECK(length(author_pubkey)=33),"
    "sequence INTEGER NOT NULL CHECK(sequence>0),"
    "previous_event_id BLOB NOT NULL CHECK(length(previous_event_id)=32),"
    "created_at INTEGER NOT NULL CHECK(created_at>0),"
    "payload BLOB NOT NULL CHECK(length(payload)<=65536),"
    "signature BLOB NOT NULL CHECK(length(signature) BETWEEN 8 AND 72),"
    "signature_len INTEGER NOT NULL CHECK(signature_len=length(signature)),"
    "received_at INTEGER NOT NULL CHECK(received_at>0))";

/* One v29 schema-match case. prologue runs after the schema_migrations
 * '029' row is removed and before the schema is stamped back to 28. When
 * table_from is set, that text in k_v29_mig_std_table is replaced by
 * table_to and the result is run as the app_events DDL. expect_stamp is
 * the count of '029' rows after the open attempt. expect_open is 1 or 0,
 * or -1 when the open outcome is decided by later migration steps and is
 * not pinned here. */
struct v29_schema_row {
    const char *name;
    const char *prologue;
    const char *table_from;
    const char *table_to;
    int expect_stamp;
    int expect_open;
};

static bool db_mig_v29_replace(char *out, size_t n, const char *src,
                               const char *from, const char *to)
{
    const char *hit = strstr(src, from);
    if (!hit)
        return false;
    int w = snprintf(out, n, "%.*s%s%s", (int)(hit - src), src, to,
                     hit + strlen(from));
    return w >= 0 && (size_t)w < n;
}

static int db_mig_stop_at_v30(void *ctx, int action, const char *name,
                              const char *column, const char *db, const char *trigger)
{
    (void)column; (void)db; (void)trigger;
    bool *stopped = ctx;
    if (action == SQLITE_CREATE_TABLE && name && strcmp(name, "zanc_anchors") == 0)
        *stopped = true;
    return *stopped && action != SQLITE_TRANSACTION ? SQLITE_DENY : SQLITE_OK;
}

static bool db_mig_v29_seed(const char *dbpath, const char *prologue,
                            const char *table_sql)
{
    struct node_db seed = {0};
    if (!db_mig_open_raw_handle(&seed, dbpath))
        return false;
    bool stopped = false;
    sqlite3 *raw = seed.db;
    bool ok = db_mig_exec_raw(raw, "PRAGMA journal_mode=WAL") &&
              create_schema(&seed) &&
              sqlite3_set_authorizer(raw, db_mig_stop_at_v30, &stopped) == SQLITE_OK &&
              node_db_migrate(&seed, NULL) < 0 && stopped;
    sqlite3_set_authorizer(raw, NULL, NULL);
    ok = ok && node_db_schema_version(&seed) == 29 &&
         db_mig_count(raw, "SELECT count(*) FROM schema_migrations WHERE version='029'") == 1 &&
         db_mig_count(raw, "SELECT count(*) FROM schema_migrations WHERE version>='030'") == 0 &&
         db_mig_exec_raw(raw, "DELETE FROM schema_migrations WHERE version='029'") &&
         db_mig_exec_raw(raw, prologue) &&
         (!table_sql || db_mig_exec_raw(raw, table_sql)) &&
         db_mig_stamp_schema(raw, 28);
    db_mig_close_raw_handle(&seed);
    return ok;
}

static bool db_mig_v29_outcome(const char *dbpath, int *opened, int *stamp)
{
    struct node_db ndb;
    if (!db_mig_open_raw_handle(&ndb, dbpath))
        return false;
    *opened = node_db_migrate(&ndb, NULL) >= 0 &&
              node_db_schema_version(&ndb) == NODE_DB_SCHEMA_LATEST;
    db_mig_close_raw_handle(&ndb);

    sqlite3 *raw = NULL;
    if (sqlite3_open(dbpath, &raw) != SQLITE_OK) {
        sqlite3_close(raw);
        return false;
    }
    *stamp = db_mig_count(raw,
        "SELECT count(*) FROM schema_migrations WHERE version='029'");
    sqlite3_close(raw);
    return *stamp >= 0;
}

static int t_v29_schema_match_table(void)
{
    int failures = 0;
    static const struct v29_schema_row rows[] = {
        {"exact standard objects match",
         "", NULL, NULL, 1, 1},
        {"missing index is recreated by the v29 DDL",
         "DROP INDEX idx_app_events_previous;", NULL, NULL, 1, 1},
        {"missing table is recreated by the v29 DDL",
         "DROP TABLE app_events;", NULL, NULL, 1, 1},
        {"extra index with an unrelated name is tolerated",
         "CREATE INDEX idx_app_events_extra ON app_events(app_id);",
         NULL, NULL, 1, 1},
        {"extra unrelated table is tolerated",
         "CREATE TABLE app_events_extra(x INTEGER);", NULL, NULL, 1, 1},
        {"lower-case CREATE TABLE keywords normalise to the stored form",
         "DROP TABLE app_events;", "CREATE TABLE", "create table", 1, 1},
        {"extra spaces after the CREATE TABLE keywords normalise away",
         "DROP TABLE app_events;", "CREATE TABLE app_events",
         "CREATE  TABLE   app_events", 1, 1},
        {"column type difference fails the match",
         "DROP TABLE app_events;", "kind INTEGER", "kind TEXT", 0, -1},
        {"column order difference fails the match",
         "DROP TABLE app_events;",
         "app_id TEXT NOT NULL CHECK(length(app_id) BETWEEN 1 AND 63),"
         "topic TEXT NOT NULL CHECK(length(topic) BETWEEN 1 AND 127),",
         "topic TEXT NOT NULL CHECK(length(topic) BETWEEN 1 AND 127),"
         "app_id TEXT NOT NULL CHECK(length(app_id) BETWEEN 1 AND 63),",
         0, -1},
        {"column name case difference fails the match",
         "DROP TABLE app_events;", "receive_cursor INTEGER",
         "RECEIVE_CURSOR INTEGER", 0, -1},
        {"body whitespace difference fails the match (no normalisation)",
         "DROP TABLE app_events;", "receive_cursor INTEGER",
         "receive_cursor  INTEGER", 0, -1},
        {"extra table column fails the match",
         "DROP TABLE app_events;",
         "received_at INTEGER NOT NULL CHECK(received_at>0))",
         "received_at INTEGER NOT NULL CHECK(received_at>0),"
         "extra_col INTEGER)",
         0, -1},
        {"index column order difference fails the match",
         "DROP INDEX idx_app_events_previous;"
         "CREATE INDEX idx_app_events_previous "
         "ON app_events(app_id,event_id,previous_event_id);",
         NULL, NULL, 0, -1},
        {"index whitespace difference fails the match (no normalisation)",
         "DROP INDEX idx_app_events_previous;"
         "CREATE INDEX idx_app_events_previous "
         "ON app_events(app_id, previous_event_id, event_id);",
         NULL, NULL, 0, -1},
    };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        const struct v29_schema_row *row = &rows[i];
        char tag[32];
        snprintf(tag, sizeof(tag), "v29_row%zu", i);
        char dir[256];
        db_mig_path(dir, sizeof(dir), tag);
        mkdir_p(dir);
        char dbpath[512];
        snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

        TEST(row->name) {
            char table_sql[1200];
            const char *table = NULL;
            if (row->table_from) {
                ASSERT(db_mig_v29_replace(table_sql, sizeof(table_sql),
                                          k_v29_mig_std_table,
                                          row->table_from, row->table_to));
                table = table_sql;
            }
            ASSERT(db_mig_v29_seed(dbpath, row->prologue, table));
            int opened = 0;
            int stamp = -1;
            ASSERT(db_mig_v29_outcome(dbpath, &opened, &stamp));
            ASSERT_EQ(stamp, row->expect_stamp);
            ASSERT(row->expect_open < 0 || opened == row->expect_open);
            PASS();
        } _test_next:;
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

/* A kind-column type mismatch must preserve the incompatible table and
 * leave its v29 ledger entry absent. */
static int t_v29_incompatible_schema_fails_without_stamp(void)
{
    int failures = 0;
    struct node_db ndb = {0};
    char dir[256];
    db_mig_path(dir, sizeof(dir), "v29_incompatible");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: v29 incompatible AppEvent schema fails without stamp") {
        char table_sql[1200];
        ASSERT(db_mig_v29_replace(table_sql, sizeof(table_sql),
                                  k_v29_mig_std_table,
                                  "kind INTEGER", "kind TEXT"));
        ASSERT(db_mig_v29_seed(dbpath, "DROP TABLE app_events;", table_sql));

        ASSERT(db_mig_open_raw_handle(&ndb, dbpath));
        ASSERT(node_db_exec(&ndb, "CREATE TABLE v29_fixture_sentinel(value INTEGER);"
                                  "INSERT INTO v29_fixture_sentinel VALUES(37)"));
        int floor_before = node_db_schema_compat_floor(&ndb);
        int result = node_db_migrate(&ndb, NULL);
        int version_after = node_db_schema_version(&ndb);
        int floor_after = node_db_schema_compat_floor(&ndb);
        int autocommit = sqlite3_get_autocommit(ndb.db);
        int marker = db_mig_count(ndb.db,
            "SELECT count(*) FROM schema_migrations WHERE version='029'");
        int original = db_mig_count(ndb.db,
            "SELECT count(*) FROM sqlite_master WHERE type='table' "
            "AND name='app_events' AND sql LIKE '%kind TEXT%'");
        int sentinel = db_mig_count(ndb.db, "SELECT count(*) FROM v29_fixture_sentinel WHERE value=37");
        ASSERT_EQ(result, -1);
        ASSERT_EQ(version_after, 28);
        ASSERT_EQ(floor_after, floor_before);
        ASSERT(autocommit != 0);
        ASSERT_EQ(marker, 0);
        ASSERT_EQ(original, 1);
        ASSERT_EQ(sentinel, 1);
        ASSERT(node_db_exec(&ndb, "DROP TABLE app_events"));
        ASSERT(node_db_migrate(&ndb, NULL) > 0);
        ASSERT_EQ(node_db_schema_version(&ndb), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(db_mig_count(ndb.db, "SELECT count(*) FROM schema_migrations WHERE version='029'"), 1);
        ASSERT_EQ(db_mig_count(ndb.db, "SELECT count(*) FROM v29_fixture_sentinel WHERE value=37"), 1);
        db_mig_close_raw_handle(&ndb);
        PASS();
    } _test_next:;
    if (ndb.db) db_mig_close_raw_handle(&ndb);
    test_cleanup_tmpdir(dir);
    return failures;
}

struct db_mig_v82_fault { bool dropped; bool denied; };

static int db_mig_deny_v82_rename(void *ctx, int action, const char *first,
                                  const char *second, const char *db, const char *trigger)
{
    struct db_mig_v82_fault *fault = ctx;
    (void)db; (void)trigger;
    if (action == SQLITE_DROP_TABLE && first && !strcmp(first, "fleet_board_posts"))
        fault->dropped = true;
    if (action == SQLITE_ALTER_TABLE && second &&
        !strcmp(second, "fleet_board_posts_v82") && fault->dropped && !fault->denied) {
        fault->denied = true;
        return SQLITE_DENY;
    }
    return SQLITE_OK;
}

static bool db_mig_v82_rows_intact(sqlite3 *db)
{
    if (db_mig_count(db, "SELECT count(*) FROM fleet_board_posts") != 7)
        return false;
    for (int kind = 1; kind <= 7; kind++)
        if (!db_mig_board_row_matches(db, kind)) return false;
    return true;
}

static int t_v82_interrupted_rebuild(void)
{
    int failures = 0;
    char dir[256], path[512];
    struct node_db db = {0};
    bool opened = false;
    struct db_mig_v82_fault fault = {0};
    db_mig_path(dir, sizeof(dir), "v82_interrupted"); mkdir_p(dir);
    snprintf(path, sizeof(path), "%s/node.db", dir);
    TEST("db_mig: v82 interruption preserves v81 rows and retry") {
        ASSERT(db_mig_seed_v81_board_db(path));
        ASSERT(db_mig_open_raw_handle(&db, path)); opened = true;
        ASSERT(db_mig_v82_rows_intact(db.db));
        ASSERT(db_mig_exec_raw(db.db, "CREATE INDEX idx_fleet_board_created ON fleet_board_posts(created_at DESC,id); CREATE INDEX idx_fleet_board_ref ON fleet_board_posts(ref,kind); CREATE INDEX idx_fleet_board_slug ON fleet_board_posts(slug,created_at DESC,id); CREATE INDEX idx_fleet_board_room ON fleet_board_posts(room,created_at DESC,id)"));
        ASSERT(sqlite3_set_authorizer(db.db, db_mig_deny_v82_rename, &fault) == SQLITE_OK);
        int rc = node_db_migrate(&db, NULL);
        ASSERT(sqlite3_set_authorizer(db.db, NULL, NULL) == SQLITE_OK);
        printf("v82 witness: rc=%d version=%d canonical=%d staging=%d rows=%d seq_index=%d\n", rc, node_db_schema_version(&db), db_mig_count(db.db, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='fleet_board_posts'"), db_mig_count(db.db, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='fleet_board_posts_v82'"), db_mig_count(db.db, "SELECT count(*) FROM fleet_board_posts"), db_mig_count(db.db, "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_fleet_board_seq'"));
        ASSERT(fault.dropped && fault.denied);
        ASSERT_EQ(rc, -1);
        ASSERT_EQ(node_db_schema_version(&db), 81);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='082'"), 0);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='fleet_board_posts_v82'"), 0);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_fleet_board_seq'"), 1);
        ASSERT(db_mig_v82_rows_intact(db.db));
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN ('idx_fleet_board_seq','idx_fleet_board_created','idx_fleet_board_ref','idx_fleet_board_slug','idx_fleet_board_room')"), 5);
        ASSERT(sqlite3_get_autocommit(db.db));
        ASSERT(db_mig_exec_raw(db.db, "CREATE TABLE fleet_board_posts_v82(sentinel INTEGER); INSERT INTO fleet_board_posts_v82 VALUES(42)"));
        ASSERT_EQ(node_db_migrate(&db, NULL), -1);
        ASSERT_EQ(node_db_schema_version(&db), 81);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM fleet_board_posts_v82 WHERE sentinel=42"), 1);
        ASSERT(db_mig_v82_rows_intact(db.db));
        ASSERT(db_mig_exec_raw(db.db, "DROP TABLE fleet_board_posts_v82"));
        ASSERT(db_mig_exec_raw(db.db, "DROP INDEX idx_fleet_board_created; CREATE TABLE foreign_board_index(x); CREATE INDEX idx_fleet_board_created ON foreign_board_index(x)"));
        ASSERT_EQ(node_db_migrate(&db, NULL), -1);
        ASSERT_EQ(node_db_schema_version(&db), 81);
        ASSERT(db_mig_v82_rows_intact(db.db));
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM sqlite_master WHERE name='idx_fleet_board_created' AND tbl_name='foreign_board_index'"), 1);
        ASSERT(db_mig_exec_raw(db.db, "DROP INDEX idx_fleet_board_created; DROP TABLE foreign_board_index; CREATE INDEX idx_fleet_board_created ON fleet_board_posts(created_at DESC,id)"));
        db_mig_close_raw_handle(&db); opened = false;
        ASSERT(node_db_open(&db, path)); opened = true;
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT(db_mig_v82_rows_intact(db.db));
        node_db_close(&db); opened = false;
        PASS();
    } _test_next:;
    if (opened) { (void)sqlite3_set_authorizer(db.db, NULL, NULL); db_mig_close_raw_handle(&db); }
    test_cleanup_tmpdir(dir);
    return failures;
}


static bool db_mig_board_post(struct fleet_board_post *post, const char *text,
                              int64_t now);

static int t_v82_signed_post_survives(void)
{
    int failures = 0;
    char dir[256], path[512];
    struct node_db db = {0};
    struct fleet_board_post post;
    struct db_fleet_board_post row;
    struct db_mig_v82_fault fault = {0};
    bool opened = false, stored = false;
    db_mig_path(dir, sizeof(dir), "v82_signed"); mkdir_p(dir);
    snprintf(path, sizeof(path), "%s/node.db", dir);
    zcl_fleet_role_checker_install_permissive_for_testing();
    TEST("db_mig: v82 rollback and retry preserve a verified signed post") {
        ASSERT(node_db_open(&db, path)); opened = true;
        ASSERT(db_mig_board_post(&post, "v82 synthetic signed post", 600000));
        ASSERT_EQ(db_fleet_board_post_ingest(&db, &post, 600000, &stored), FLEET_BOARD_OK);
        ASSERT(stored);
        ASSERT(node_db_exec(&db, "UPDATE fleet_board_posts SET arrival=73"));
        ASSERT(db_fleet_board_post_find(&db, post.id, &row));
        ASSERT(row.seq != 73);
        int64_t prior_arrival = row.arrival;
        ASSERT(prior_arrival > 0);
        node_db_close(&db); opened = false;
        ASSERT(db_mig_open_raw_handle(&db, path)); opened = true;
        ASSERT(db_mig_stamp_schema(db.db, 81));
        ASSERT(db_mig_stamp_floor(db.db, 79));
        ASSERT(db_mig_exec_raw(db.db, "DELETE FROM schema_migrations WHERE CAST(version AS INTEGER)>=82"));
        ASSERT(db_mig_exec_raw(db.db, "ALTER TABLE fleet_board_posts RENAME COLUMN arrival TO ARRIVAL"));
        ASSERT(sqlite3_set_authorizer(db.db, db_mig_deny_v82_rename, &fault) == SQLITE_OK);
        int rc = node_db_migrate(&db, NULL);
        ASSERT(sqlite3_set_authorizer(db.db, NULL, NULL) == SQLITE_OK);
        ASSERT(fault.denied);
        ASSERT_EQ(rc, -1);
        ASSERT(db_fleet_board_post_find(&db, post.id, &row));
        ASSERT_EQ(row.arrival, prior_arrival);
        ASSERT(memcmp(row.post.signature, post.signature, sizeof(post.signature)) == 0);
        ASSERT_EQ(fleet_board_post_verify(&row.post), FLEET_BOARD_OK);
        db_mig_close_raw_handle(&db); opened = false;
        ASSERT(node_db_open(&db, path)); opened = true;
        ASSERT(db_fleet_board_post_find(&db, post.id, &row));
        ASSERT_EQ(row.arrival, prior_arrival);
        ASSERT(memcmp(row.post.signature, post.signature, sizeof(post.signature)) == 0);
        ASSERT_EQ(fleet_board_post_verify(&row.post), FLEET_BOARD_OK);
        node_db_close(&db); opened = false;
        PASS();
    } _test_next:;
    if (opened) { (void)sqlite3_set_authorizer(db.db, NULL, NULL); db_mig_close_raw_handle(&db); }
    zcl_fleet_role_checker_install(NULL);
    test_cleanup_tmpdir(dir);
    return failures;
}


static int t_v82_board_kind_ceiling_row_copy_is_lossless(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "v82_board_copy");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: v82 board rebuild copies every v81 row byte-identical") {
        ASSERT(db_mig_seed_v81_board_db(dbpath));

        sqlite3 *before = NULL;
        ASSERT(sqlite3_open(dbpath, &before) == SQLITE_OK);
        int before_count =
            db_mig_count(before, "SELECT count(*) FROM fleet_board_posts");
        sqlite3_close(before);
        printf("db_mig: v82 row copy before count = %d\n", before_count);
        ASSERT_EQ(before_count, 7);

        struct node_db ndb;
        ASSERT(node_db_open(&ndb, dbpath));
        ASSERT_EQ(node_db_schema_version(&ndb), NODE_DB_SCHEMA_LATEST);
        node_db_close(&ndb);

        sqlite3 *after = NULL;
        ASSERT(sqlite3_open(dbpath, &after) == SQLITE_OK);
        int after_count =
            db_mig_count(after, "SELECT count(*) FROM fleet_board_posts");
        printf("db_mig: v82 row copy after count = %d\n", after_count);
        ASSERT_EQ(after_count, 7);
        for (int kind = 1; kind <= 7; kind++)
            ASSERT(db_mig_board_row_matches(after, kind));
        sqlite3_close(after);

        /* Post-migration, a fresh kind-8 (`agents`) row must still write and
         * read back through the real ingest path: the widened CHECK admits
         * it, and fleet_board_post_validate() remains the actual gate. */
        struct node_db ndb2;
        ASSERT(node_db_open(&ndb2, dbpath));
        /* Ingest refuses a key that carries no role, and this group invents
         * its own key. The role gate itself is proven in fleet_roles and
         * fleet_role_enforcement; the question here is only whether the
         * widened v82 CHECK admits kind 8, so hold the gate open across the
         * ingest and shut it again once the block is done. */
        zcl_fleet_role_checker_install_permissive_for_testing();
        uint8_t seed[32], sk[32], pk[32];
        memset(seed, 0, sizeof(seed));
        seed[0] = 0x77;
        ed25519_keypair(pk, sk, seed);

        struct fleet_board_post agents_post;
        memset(&agents_post, 0, sizeof(agents_post));
        agents_post.kind = FLEET_BOARD_KIND_AGENTS;
        agents_post.created_at = 600000;
        agents_post.ttl = 3600;
        snprintf(agents_post.agent, sizeof(agents_post.agent), "node-x");
        const char *text = "v1|host=node-x|now=600000\n";
        size_t text_len = strlen(text);
        memcpy(agents_post.text, text, text_len);
        agents_post.text[text_len] = '\0';
        agents_post.text_len = (uint32_t)text_len;
        agents_post.scope = FLEET_BOARD_SCOPE_FLEET;
        ASSERT_EQ(fleet_board_post_sign(&agents_post, sk, pk), FLEET_BOARD_OK);

        bool stored = false;
        ASSERT_EQ(db_fleet_board_post_ingest(&ndb2, &agents_post, 600000,
                                             &stored),
                  FLEET_BOARD_OK);
        ASSERT(stored);

        struct fleet_board_filter filter;
        memset(&filter, 0, sizeof(filter));
        filter.kind = FLEET_BOARD_KIND_AGENTS;
        filter.scope_set = true;
        filter.scope = FLEET_BOARD_SCOPE_FLEET;
        struct db_fleet_board_post rows[2];
        ASSERT_EQ(db_fleet_board_list(&ndb2, &filter, 600000, rows, 2), 1);
        ASSERT(strcmp(rows[0].post.text, text) == 0);
        node_db_close(&ndb2);
        PASS();
    } _test_next:;
    /* Leave the process as this group found it: every other case in this
     * file proves a refusal against an empty seam. */
    zcl_fleet_role_checker_install(NULL);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* Sign one fleet-scope note from a fixed test key. */
static bool db_mig_board_post(struct fleet_board_post *post, const char *text,
                              int64_t now)
{
    uint8_t seed[32], sk[32], pk[32];
    memset(seed, 0, sizeof(seed));
    seed[0] = 0x84;
    ed25519_keypair(pk, sk, seed);
    memset(post, 0, sizeof(*post));
    post->kind = FLEET_BOARD_KIND_NOTE;
    post->created_at = (uint64_t)now;
    post->ttl = 3600;
    snprintf(post->agent, sizeof(post->agent), "node-x");
    size_t text_len = strlen(text);
    memcpy(post->text, text, text_len);
    post->text[text_len] = '\0';
    post->text_len = (uint32_t)text_len;
    post->scope = FLEET_BOARD_SCOPE_FLEET;
    return fleet_board_post_sign(post, sk, pk) == FLEET_BOARD_OK;
}

static int t_v84_board_arrival_survives_remigration(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "v84_board_arrival");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    zcl_fleet_role_checker_install_permissive_for_testing();

    TEST("db_mig: re-migrating a board that already carries arrival keeps "
         "every row and never hands an arrival number out twice") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        struct fleet_board_post first;
        ASSERT(db_mig_board_post(&first, "stored before the rollback",
                                 600000));
        ASSERT_EQ(db_fleet_board_post_ingest(&seed, &first, 600000, NULL),
                  FLEET_BOARD_OK);
        node_db_close(&seed);

        /* Stamped back below v82, so the v82 rebuild copies a table that
         * already has the v84 column, and v84 then runs again. */
        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_stamp_schema(raw, 79));
        ASSERT(db_mig_stamp_floor(raw, 79));
        sqlite3_close(raw);
        raw = NULL;

        struct node_db ndb;
        ASSERT(db_mig_open_raw_handle(&ndb, dbpath));
        ASSERT(node_db_migrate(&ndb, NULL) >= 0);
        ASSERT_EQ(node_db_schema_version(&ndb), NODE_DB_SCHEMA_LATEST);
        struct db_fleet_board_post row;
        ASSERT(db_fleet_board_post_find(&ndb, first.id, &row));
        ASSERT(row.arrival > 0);
        struct fleet_board_post second;
        ASSERT(db_mig_board_post(&second, "stored after the rollback",
                                 600001));
        ASSERT_EQ(db_fleet_board_post_ingest(&ndb, &second, 600001, NULL),
                  FLEET_BOARD_OK);
        struct db_fleet_board_post row2;
        ASSERT(db_fleet_board_post_find(&ndb, second.id, &row2));
        ASSERT(row2.arrival > row.arrival);
        db_mig_close_raw_handle(&ndb);

        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT_EQ(db_mig_count(raw, "SELECT count(*) FROM fleet_board_posts"),
                  2);
        ASSERT_EQ(db_mig_count(raw,
                      "SELECT count(*) FROM sqlite_master WHERE type='index' "
                      "AND name='idx_fleet_board_arrival'"),
                  1);
        sqlite3_close(raw);
        PASS();
    } _test_next:;
    zcl_fleet_role_checker_install(NULL);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_additive_migration_keeps_floor(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "additive_floor");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: an additive-only step leaves schema_compat_floor unchanged") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        node_db_close(&seed);

        /* v80 and every later step through the v101 telemetry drop are
         * ADDITIVE. Roll the database back to "just before v80, floor
         * already at 79" and confirm crossing them leaves
         * schema_compat_floor exactly where it was. */
        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_stamp_schema(raw, 79));
        ASSERT(db_mig_stamp_floor(raw, 79));
        sqlite3_close(raw);
        raw = NULL;

        struct node_db ndb;
        ASSERT(db_mig_open_raw_handle(&ndb, dbpath));
        ASSERT(db_mig_exec_raw(ndb.db,
            "CREATE TEMP TRIGGER stop_v101 BEFORE INSERT ON schema_migrations "
            "WHEN NEW.version='101' BEGIN SELECT RAISE(ABORT,'stop'); END"));
        int stopped = node_db_migrate(&ndb, NULL);
        ASSERT_EQ(stopped, -1);
        ASSERT_EQ(node_db_schema_version(&ndb), 100);
        ASSERT_EQ(node_db_schema_compat_floor(&ndb), 79);
        ASSERT(db_mig_exec_raw(ndb.db, "DROP TRIGGER stop_v101"));
        int rc = node_db_migrate(&ndb, NULL);
        ASSERT(rc >= 0);
        ASSERT_EQ(node_db_schema_version(&ndb), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(node_db_schema_compat_floor(&ndb), 79);
        db_mig_close_raw_handle(&ndb);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

/* ── The deferred-quick_check corruption heal ───────────────────────────
 *
 * A fleet node sat in systemd `activating (start)` for 15.9 h on this exact
 * shape. Its node.db held a damaged page; the fast-restart path had DEFERRED
 * `PRAGMA quick_check` to the background, so the open's own malformed-store
 * repair (quarantine the family, rebuild fresh) never ran. The corruption
 * instead surfaced from the first baseline DDL statement that had to read the
 * damaged table:
 *
 *   [db] schema[10] failed: database disk image is malformed
 *        (sql=CREATE INDEX IF NOT EXISTS idx_tx_block ON transactions(...))
 *
 * and that verdict must not abort the open (node_db_unopened) when the same
 * file can repair the store.
 *
 * The fixture reproduces it exactly and cheaply: build a normal store, put
 * rows in `transactions`, drop idx_tx_block so the DDL must SCAN that table,
 * fill the table's own root page with garbage, and arm a skip probe that
 * defers quick_check the way the fast restart does. */

static bool db_mig_skip_quick_check_always(const char *path)
{
    (void)path;
    return true;
}

/* Read one integer out of `sql`'s first column. False on any SQLite error. */
static bool db_mig_query_int(sqlite3 *db, const char *sql, int64_t *out)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
        return false;
    bool ok = sqlite3_step(st) == SQLITE_ROW;
    if (ok)
        *out = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return ok;
}

/* Overwrite the 1-based page `page` of the SQLite file at `path` with 0xA5.
 * Page 1 (the header + schema root) is deliberately left intact so the
 * store still passes the schema preflight — the damage has to be found by
 * the DDL, not by the marker read. */
static bool db_mig_scribble_page(const char *path, int64_t page,
                                 int64_t page_size)
{
    if (page < 2 || page_size < 512)
        return false;
    unsigned char *junk = malloc((size_t)page_size);
    if (!junk)
        return false;
    memset(junk, 0xA5, (size_t)page_size);
    FILE *f = fopen(path, "r+b");
    bool ok = f != NULL &&
              fseek(f, (long)((page - 1) * page_size), SEEK_SET) == 0 &&
              fwrite(junk, 1, (size_t)page_size, f) == (size_t)page_size;
    if (f && fclose(f) != 0)
        ok = false;
    free(junk);
    return ok;
}

/* True iff `dir` holds at least one quarantined `node.db.corrupt-*`. */
static bool db_mig_has_quarantined_family(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d)
        return false;
    bool found = false;
    const struct dirent *e;
    while (!found && (e = readdir(d)) != NULL)
        found = strncmp(e->d_name, "node.db.corrupt-", 16) == 0;
    closedir(d);
    return found;
}

static int db_mig_quickcheck_denied;

static int db_mig_deny_quickcheck(void *ctx, int action, const char *name,
                                  const char *arg, const char *db, const char *trigger)
{
    (void)ctx; (void)arg; (void)db; (void)trigger;
    if (action == SQLITE_PRAGMA && name && strcmp(name, "quick_check") == 0) {
        db_mig_quickcheck_denied++;
        return SQLITE_DENY;
    }
    return SQLITE_OK;
}

static int db_mig_quickcheck_authorizer(sqlite3 *db, char **error,
                                        const sqlite3_api_routines *api)
{
    (void)error; (void)api;
    return sqlite3_set_authorizer(db, db_mig_deny_quickcheck, NULL);
}

static int t_quickcheck_auth_refusal_preserves_store(void)
{
    int failures = 0;
    char dir[256], path[320];
    struct node_db db = {0};
    bool armed = false, opened = false;
    struct stat before, after;
    db_mig_path(dir, sizeof(dir), "quickcheck-denied");
    mkdir_p(dir);
    snprintf(path, sizeof(path), "%s/node.db", dir);
    TEST("db_mig: SQLITE_AUTH on quick_check refuses without replacing original") {
        ASSERT(node_db_open(&db, path));
        ASSERT(node_db_exec(&db, "CREATE TABLE qc_sentinel(v INTEGER NOT NULL)"));
        ASSERT(node_db_exec(&db, "INSERT INTO qc_sentinel VALUES(37)"));
        node_db_close(&db);
        ASSERT(stat(path, &before) == 0);
        db_mig_quickcheck_denied = 0;
        armed = sqlite3_auto_extension((void (*)(void))db_mig_quickcheck_authorizer) == SQLITE_OK;
        ASSERT(armed);
        opened = node_db_open(&db, path);
        if (opened) node_db_close(&db);
        ASSERT(sqlite3_cancel_auto_extension((void (*)(void))db_mig_quickcheck_authorizer) != 0);
        armed = false;
        ASSERT(db_mig_quickcheck_denied > 0);
        ASSERT(!opened);
        ASSERT(!db_mig_has_quarantined_family(dir));
        ASSERT(stat(path, &after) == 0);
        ASSERT(before.st_dev == after.st_dev && before.st_ino == after.st_ino);
        ASSERT(node_db_open(&db, path));
        int64_t value = 0;
        ASSERT(db_mig_query_int(db.db, "SELECT v FROM qc_sentinel", &value));
        ASSERT_EQ(value, 37);
        node_db_close(&db);
        PASS();
    } _test_next:;
    if (armed) (void)sqlite3_cancel_auto_extension((void (*)(void))db_mig_quickcheck_authorizer);
    if (db.open) node_db_close(&db);
    test_cleanup_tmpdir(dir);
    return failures;
}


static int t_malformed_store_heals(bool deferred)
{
    int failures = 0;
    char dir[256];
    char dbpath[512];
    db_mig_path(dir, sizeof(dir), deferred ? "malformed_deferred_qc" : "malformed_checked_qc");
    mkdir_p(dir);
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST(deferred ? "db_mig: malformed store heals when quick_check is deferred" :
                    "db_mig: quick_check corruption still triggers quarantine") {
        int64_t page_size = 0;
        int64_t rootpage = 0;
        {
            struct node_db seed;
            ASSERT(node_db_open(&seed, dbpath));
            for (int i = 0; i < 256; i++) {
                char sql[256];
                snprintf(sql, sizeof(sql),
                         "INSERT OR IGNORE INTO transactions"
                         "(txid,block_hash,block_height,tx_index,file_num,"
                         "file_pos,is_coinbase) VALUES"
                         "(randomblob(32),randomblob(32),%d,0,0,0,0)", i);
                ASSERT(node_db_exec(&seed, sql));
            }
            /* The DDL only scans the table when the index is missing — which
             * is precisely the state the fleet node's store was in. */
            ASSERT(node_db_exec(&seed, "DROP INDEX IF EXISTS idx_tx_block"));
            ASSERT(db_mig_query_int(seed.db, "PRAGMA page_size", &page_size));
            ASSERT(db_mig_query_int(seed.db,
                "SELECT rootpage FROM sqlite_master"
                " WHERE type='table' AND name='transactions'", &rootpage));
            node_db_close(&seed);
        }
        ASSERT(rootpage >= 2 && page_size >= 512);
        ASSERT(db_mig_scribble_page(dbpath, rootpage, page_size));
        ASSERT(!db_mig_has_quarantined_family(dir));

        node_db_set_quick_check_skip_probe(deferred ? db_mig_skip_quick_check_always : NULL);
        struct node_db healed;
        bool opened = node_db_open(&healed, dbpath);
        node_db_set_quick_check_skip_probe(NULL);

        /* The whole point: the boot open SUCCEEDS on a rebuilt store instead
         * of failing out to the node_db_unopened gate. */
        ASSERT(opened);
        ASSERT(healed.open);
        ASSERT_EQ(node_db_schema_version(&healed), NODE_DB_SCHEMA_LATEST);
        /* Copy-first: the damaged family was renamed aside, never deleted. */
        ASSERT(db_mig_has_quarantined_family(dir));
        /* The rebuilt store is writable, and empty of the seeded rows. */
        int64_t rows = -1;
        ASSERT(db_mig_query_int(healed.db,
                                "SELECT COUNT(*) FROM transactions", &rows));
        ASSERT_EQ(rows, 0);
        node_db_close(&healed);
        PASS();
    } _test_next:;
    node_db_set_quick_check_skip_probe(NULL);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_breaking_migration_raises_floor(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "breaking_floor");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: crossing a BREAKING step raises schema_compat_floor") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        node_db_close(&seed);

        /* v79 (mesh_capability_grants v2 rebuild) is the last BREAKING step.
         * Roll the database back to "just before v79, floor still at 78"
         * and confirm crossing it pulls the floor up to 79. v80 through v101
         * are additive, including the v101 telemetry drop, so the floor stays
         * 79 instead of rising to schema_version. */
        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_stamp_schema(raw, 78));
        ASSERT(db_mig_stamp_floor(raw, 78));
        sqlite3_close(raw);
        raw = NULL;

        struct node_db ndb;
        ASSERT(db_mig_open_raw_handle(&ndb, dbpath));
        int rc = node_db_migrate(&ndb, NULL);
        ASSERT(rc >= 0);
        ASSERT_EQ(node_db_schema_version(&ndb), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(node_db_schema_compat_floor(&ndb), 79);
        db_mig_close_raw_handle(&ndb);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_older_binary_within_floor_opens_read_compatible(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "read_compat");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: schema above LATEST with floor at/below LATEST opens read-compatible") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        node_db_close(&seed);

        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_stamp_schema(raw, NODE_DB_MAX_SCHEMA + 1));
        ASSERT(db_mig_stamp_floor(raw, NODE_DB_MAX_SCHEMA));
        int ledger_before = db_mig_count(raw,
            "SELECT count(*) FROM schema_migrations");
        sqlite3_close(raw);
        raw = NULL;

        /* This is the actual rollback scenario: an older binary (this
         * process, pinned at NODE_DB_MAX_SCHEMA) opens a database a newer
         * binary already migrated one step past it, but whose own
         * compat floor says nothing BREAKING happened above this binary's
         * ceiling. The open must succeed and must not touch the schema. */
        struct node_db reopened;
        ASSERT(node_db_open(&reopened, dbpath));
        ASSERT(reopened.open);
        ASSERT_EQ(node_db_schema_version(&reopened), NODE_DB_MAX_SCHEMA + 1);
        ASSERT_EQ(node_db_schema_compat_floor(&reopened), NODE_DB_MAX_SCHEMA);
        node_db_close(&reopened);

        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        int32_t stored_version = 0;
        ASSERT(db_mig_raw_schema(raw, &stored_version));
        ASSERT_EQ(stored_version, NODE_DB_MAX_SCHEMA + 1);
        int ledger_after = db_mig_count(raw,
            "SELECT count(*) FROM schema_migrations");
        ASSERT_EQ(ledger_after, ledger_before);
        sqlite3_close(raw);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

/* One node_state value as hex ("" when the key is absent). */
static void db_mig_state_hex(sqlite3 *db, const char *key, char *out,
                             size_t n)
{
    sqlite3_stmt *st = NULL;
    out[0] = '\0';
    if (sqlite3_prepare_v2(db,
            "SELECT hex(value) FROM node_state WHERE key=?",
            -1, &st, NULL) != SQLITE_OK || !st)
        return;
    sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_text(st, 0))
        snprintf(out, n, "%s", (const char *)sqlite3_column_text(st, 0));
    sqlite3_finalize(st);
}

struct db_mig_state_snap {
    char version[32];
    char floor[32];
    int ledger;
};

static bool db_mig_snap_take(const char *dbpath,
                             struct db_mig_state_snap *snap)
{
    sqlite3 *raw = NULL;
    if (sqlite3_open(dbpath, &raw) != SQLITE_OK) {
        sqlite3_close(raw);
        return false;
    }
    db_mig_state_hex(raw, "schema_version", snap->version,
                     sizeof(snap->version));
    db_mig_state_hex(raw, "schema_compat_floor", snap->floor,
                     sizeof(snap->floor));
    snap->ledger = db_mig_count(raw, "SELECT count(*) FROM schema_migrations");
    sqlite3_close(raw);
    return true;
}

/* Seed a database and raw-stamp version (floor < 0 deletes the floor key). */
static bool db_mig_seed_stamped(const char *dbpath, int32_t version,
                                int32_t floor)
{
    struct node_db seed;
    if (!node_db_open(&seed, dbpath))
        return false;
    node_db_close(&seed);
    sqlite3 *raw = NULL;
    bool ok = sqlite3_open(dbpath, &raw) == SQLITE_OK &&
              db_mig_stamp_schema(raw, version);
    if (ok && floor >= 0)
        ok = db_mig_stamp_floor(raw, floor);
    else if (ok)
        ok = sqlite3_exec(raw, "DELETE FROM node_state "
                          "WHERE key='schema_compat_floor'",
                          NULL, NULL, NULL) == SQLITE_OK;
    sqlite3_close(raw);
    return ok;
}

enum db_mig_mutation {
    DB_MIG_MUT_NONE = 0,
    DB_MIG_MUT_LEDGER_ABOVE,    /* ledger row above the schema marker */
    DB_MIG_MUT_FLOOR_BADLEN,    /* floor stored as a 2-byte blob */
    DB_MIG_MUT_SCHEMA_BADLEN,   /* schema marker stored as an 8-byte blob */
    DB_MIG_MUT_SCHEMA_SHORT,
    DB_MIG_MUT_SCHEMA_TEXT,
};

static bool db_mig_set_blob(sqlite3 *db, const char *key, const void *buf,
                            int len)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "UPDATE node_state SET value=? WHERE key=?", -1, &st, NULL) !=
        SQLITE_OK)
        return false;
    bool ok = sqlite3_bind_blob(st, 1, buf, len, SQLITE_TRANSIENT) ==
                  SQLITE_OK &&
              sqlite3_bind_text(st, 2, key, -1, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db) == 1;
    sqlite3_finalize(st);
    return ok;
}

static bool db_mig_apply_mutation(const char *dbpath, enum db_mig_mutation mut,
                                  int32_t version)
{
    if (mut == DB_MIG_MUT_NONE)
        return true;
    sqlite3 *raw = NULL;
    bool ok = sqlite3_open(dbpath, &raw) == SQLITE_OK;
    if (ok && mut == DB_MIG_MUT_LEDGER_ABOVE) {
        char sql[128];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO schema_migrations(version) VALUES('%03d')",
                 (int)version + 1);
        ok = sqlite3_exec(raw, sql, NULL, NULL, NULL) == SQLITE_OK;
    } else if (ok && mut == DB_MIG_MUT_FLOOR_BADLEN) {
        const unsigned char two[2] = { 1, 0 };
        ok = db_mig_set_blob(raw, "schema_compat_floor", two, sizeof(two));
    } else if (ok && mut == DB_MIG_MUT_SCHEMA_BADLEN) {
        unsigned char eight[8] = { 0 };
        memcpy(eight, &version, sizeof(version));
        ok = db_mig_set_blob(raw, "schema_version", eight, sizeof(eight));
    } else if (ok && mut == DB_MIG_MUT_SCHEMA_SHORT) {
        ok = db_mig_set_blob(raw, "schema_version", &version, 3);
    } else if (ok && mut == DB_MIG_MUT_SCHEMA_TEXT) {
        ok = sqlite3_exec(raw, "UPDATE node_state SET value=CAST(value AS TEXT) "
                         "WHERE key='schema_version'", NULL, NULL, NULL) == SQLITE_OK;
    }
    sqlite3_close(raw);
    return ok;
}

/* Seed, stamp, run the lightweight runtime reopen and check the verdict. An
 * accepted or refused reopen must leave version, floor and the ledger
 * unchanged. boot_state >= 0 additionally pins the boot open's read-only
 * preflight verdict for the same stamped database, so the two paths agree. */
static bool db_mig_runtime_floor_case(const char *tag, int32_t version,
                                      int32_t floor, enum db_mig_mutation mut,
                                      int boot_state, bool expect_open)
{
    char dir[256];
    char dbpath[512];
    db_mig_path(dir, sizeof(dir), tag);
    mkdir_p(dir);
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    struct db_mig_state_snap before, after;
    bool ok = db_mig_seed_stamped(dbpath, version, floor) &&
              db_mig_apply_mutation(dbpath, mut, version) &&
              db_mig_snap_take(dbpath, &before);
    if (ok && boot_state >= 0) {
        struct node_db_schema_preflight pf =
            node_db_schema_preflight_existing(dbpath);
        ok = (int)pf.state == boot_state;
        if (!ok)
            fprintf(stderr, "boot preflight state %d expected %d (%s)\n",
                    (int)pf.state, boot_state, pf.detail ? pf.detail : "");
    }
    if (ok) {
        struct node_db ndb;
        bool opened = node_db_open_existing_runtime(&ndb, dbpath,
                                                    "db_mig.floor");
        ok = opened == expect_open && ndb.open == expect_open;
        if (opened)
            node_db_close(&ndb);
    }
    ok = ok && db_mig_snap_take(dbpath, &after) &&
         strcmp(before.version, after.version) == 0 &&
         strcmp(before.floor, after.floor) == 0 &&
         before.ledger == after.ledger;
    test_cleanup_tmpdir(dir);
    return ok;
}

static int t_runtime_reopen_follows_compat_floor(void)
{
    int failures = 0;
    static const struct {
        const char *tag;
        int32_t version_delta;
        int32_t floor_delta;  /* INT32_MIN: no floor key */
        int32_t floor_abs;    /* >0: absolute floor, overrides floor_delta */
        enum db_mig_mutation mut;
        int boot_state;       /* -1: not pinned */
        bool expect_open;
    } cases[] = {
        {"rt_ahead1_floor_max", 1, 0, 0, DB_MIG_MUT_NONE,
         NODE_DB_SCHEMA_PREFLIGHT_READ_COMPATIBLE, true},
        {"rt_ahead2_floor_below", 2, -1, 0, DB_MIG_MUT_NONE, -1, true},
        {"rt_ahead1_floor_1", 1, 0, 1, DB_MIG_MUT_NONE,
         NODE_DB_SCHEMA_PREFLIGHT_READ_COMPATIBLE, true},
        {"rt_ahead1_floor_above", 1, 1, 0, DB_MIG_MUT_NONE, -1, false},
        {"rt_ahead1_no_floor", 1, INT32_MIN, 0, DB_MIG_MUT_NONE, -1, false},
        {"rt_ahead1_ledger_above", 1, 0, 0, DB_MIG_MUT_LEDGER_ABOVE,
         NODE_DB_SCHEMA_PREFLIGHT_UNKNOWN, false},
        {"rt_ahead1_floor_badlen", 1, 0, 0, DB_MIG_MUT_FLOOR_BADLEN,
         NODE_DB_SCHEMA_PREFLIGHT_UNKNOWN, false},
        {"rt_ahead1_schema_badlen", 1, 0, 0, DB_MIG_MUT_SCHEMA_BADLEN,
         NODE_DB_SCHEMA_PREFLIGHT_UNKNOWN, false},
        {"rt_exact_max", 0, 0, 0, DB_MIG_MUT_NONE, NODE_DB_SCHEMA_PREFLIGHT_SUPPORTED, true},
        {"rt_exact_ledger_above", 0, 0, 0, DB_MIG_MUT_LEDGER_ABOVE,
         NODE_DB_SCHEMA_PREFLIGHT_UNKNOWN, false},
        {"rt_exact_schema_badlen", 0, 0, 0, DB_MIG_MUT_SCHEMA_BADLEN,
         NODE_DB_SCHEMA_PREFLIGHT_UNKNOWN, false},
        {"rt_exact_schema_short", 0, 0, 0, DB_MIG_MUT_SCHEMA_SHORT,
         NODE_DB_SCHEMA_PREFLIGHT_UNKNOWN, false},
        {"rt_exact_schema_text", 0, 0, 0, DB_MIG_MUT_SCHEMA_TEXT,
         NODE_DB_SCHEMA_PREFLIGHT_UNKNOWN, false},
        {"rt_behind1", -1, 0, 0, DB_MIG_MUT_NONE, -1, false},
    };
    TEST("db_mig: runtime reopen follows the compat floor contract") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            int32_t floor = cases[i].floor_abs > 0 ? cases[i].floor_abs
                : cases[i].floor_delta == INT32_MIN
                ? -1 : NODE_DB_MAX_SCHEMA + cases[i].floor_delta;
            bool ok = db_mig_runtime_floor_case(cases[i].tag,
                    NODE_DB_MAX_SCHEMA + cases[i].version_delta, floor,
                    cases[i].mut, cases[i].boot_state,
                    cases[i].expect_open);
            if (!ok)
                fprintf(stderr, "runtime floor case failed: %s\n",
                        cases[i].tag);
            ASSERT(ok);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int t_malformed_store_repair_is_boot_only(void)
{
    int failures = 0;
    char dir[256];
    char dbpath[512];
    db_mig_path(dir, sizeof(dir), "malformed_runtime_reopen");
    mkdir_p(dir);
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: a runtime reopen never quarantines the canonical store") {
        int64_t page_size = 0;
        int64_t rootpage = 0;
        {
            struct node_db seed;
            ASSERT(node_db_open(&seed, dbpath));
            for (int i = 0; i < 256; i++) {
                char sql[256];
                snprintf(sql, sizeof(sql),
                         "INSERT OR IGNORE INTO transactions"
                         "(txid,block_hash,block_height,tx_index,file_num,"
                         "file_pos,is_coinbase) VALUES"
                         "(randomblob(32),randomblob(32),%d,0,0,0,0)", i);
                ASSERT(node_db_exec(&seed, sql));
            }
            ASSERT(node_db_exec(&seed, "DROP INDEX IF EXISTS idx_tx_block"));
            ASSERT(db_mig_query_int(seed.db, "PRAGMA page_size", &page_size));
            ASSERT(db_mig_query_int(seed.db,
                "SELECT rootpage FROM sqlite_master"
                " WHERE type='table' AND name='transactions'", &rootpage));
            node_db_close(&seed);
        }
        ASSERT(db_mig_scribble_page(dbpath, rootpage, page_size));

        struct node_db reopened;
        bool opened = node_db_open_runtime(&reopened, dbpath,
                                           "db_mig.malformed_runtime");
        node_db_close(&reopened);
        ASSERT(!opened);
        ASSERT(!db_mig_has_quarantined_family(dir));
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_floor_above_latest_refuses_with_typed_error(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "floor_refused");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: a compat floor above LATEST refuses even with a distinct newer version") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        node_db_close(&seed);

        /* floor is stamped ABOVE schema_version itself (which is already
         * above LATEST) to prove the refusal reads schema_compat_floor
         * specifically, not merely re-deriving a verdict from version. */
        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_exec_raw(raw, "PRAGMA journal_mode=DELETE"));
        ASSERT(db_mig_stamp_schema(raw, NODE_DB_MAX_SCHEMA + 1));
        ASSERT(db_mig_stamp_floor(raw, NODE_DB_MAX_SCHEMA + 5));
        sqlite3_close(raw);
        raw = NULL;

        ASSERT(db_mig_refusal_preserves_family(dbpath, 4));

        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        int32_t stored_version = 0;
        ASSERT(db_mig_raw_schema(raw, &stored_version));
        ASSERT_EQ(stored_version, NODE_DB_MAX_SCHEMA + 1);
        sqlite3_close(raw);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_backup_flag_writes_file_before_breaking_step(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "backup_writes");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: -db-backup-before-migrate writes node.db.schema<N>.bak before a BREAKING step") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        node_db_close(&seed);

        /* v75 (Yardsale plan state-CHECK rebuild) always runs its rebuild
         * unconditionally once current_ver < 75 — unlike v79, it has no
         * "already in the target shape" short-circuit, so this is a clean
         * BREAKING step to prove the backup guard against. */
        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_stamp_schema(raw, 74));
        ASSERT(db_mig_stamp_floor(raw, 74));
        sqlite3_close(raw);
        raw = NULL;

        ASSERT(setenv("ZCL_DB_BACKUP_BEFORE_MIGRATE", "1", 1) == 0);
        node_db_backup_set_free_bytes_override_for_test(
            (int64_t)16 * 1024 * 1024 * 1024);

        struct node_db ndb;
        ASSERT(db_mig_open_raw_handle(&ndb, dbpath));
        int rc = node_db_migrate(&ndb, NULL);
        db_mig_close_raw_handle(&ndb);

        node_db_backup_set_free_bytes_override_for_test(-1);
        unsetenv("ZCL_DB_BACKUP_BEFORE_MIGRATE");

        ASSERT(rc >= 0);

        /* current_ver was 74 at the moment the v75 BREAKING step's guard
         * ran, so the backup is named for the version it protected. */
        char bak_path[600];
        snprintf(bak_path, sizeof(bak_path), "%s.schema74.bak", dbpath);
        struct stat st;
        ASSERT(stat(bak_path, &st) == 0);
        ASSERT(st.st_size > 0);
        unlink(bak_path);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_backup_flag_refuses_on_insufficient_space(void)
{
    int failures = 0;
    char dir[256];
    db_mig_path(dir, sizeof(dir), "backup_refuses");
    mkdir_p(dir);
    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);

    TEST("db_mig: -db-backup-before-migrate refuses the BREAKING step when free space is short") {
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        node_db_close(&seed);

        /* Same v75 boundary as the write test: its rebuild runs
         * unconditionally, so the backup guard is guaranteed to fire. */
        sqlite3 *raw = NULL;
        ASSERT(sqlite3_open(dbpath, &raw) == SQLITE_OK);
        ASSERT(db_mig_stamp_schema(raw, 74));
        ASSERT(db_mig_stamp_floor(raw, 74));
        sqlite3_close(raw);
        raw = NULL;

        ASSERT(setenv("ZCL_DB_BACKUP_BEFORE_MIGRATE", "1", 1) == 0);
        node_db_backup_set_free_bytes_override_for_test(1024);

        struct node_db ndb;
        ASSERT(db_mig_open_raw_handle(&ndb, dbpath));
        int rc = node_db_migrate(&ndb, NULL);
        int32_t version_after = (int32_t)node_db_schema_version(&ndb);
        int32_t floor_after = (int32_t)node_db_schema_compat_floor(&ndb);
        db_mig_close_raw_handle(&ndb);

        node_db_backup_set_free_bytes_override_for_test(-1);
        unsetenv("ZCL_DB_BACKUP_BEFORE_MIGRATE");

        ASSERT_EQ(rc, NODE_DB_MIGRATE_ERR_BACKUP_FAILED);
        /* Zero mutation: the guard fires before any DDL or persist call. */
        ASSERT_EQ(version_after, 74);
        ASSERT_EQ(floor_after, 74);

        char bak_path[600];
        snprintf(bak_path, sizeof(bak_path), "%s.schema74.bak", dbpath);
        struct stat st;
        ASSERT(stat(bak_path, &st) != 0);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int64_t db_mig_fixed_wall(void *self)
{
    (void)self;
    return INT64_C(1700000000000);
}

static int t_quarantine_archive_collision(void)
{
    int failures = 0;
    char dir[256], dbpath[512], archive[640], wal_archive[640], shm_archive[640];
    const clock_iface_t *previous_clock = clock_default();
    clock_iface_t fixed_clock = *previous_clock;
    fixed_clock.now_wall_ms = db_mig_fixed_wall;
    db_mig_path(dir, sizeof(dir), "family_collision");
    mkdir_p(dir);
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    snprintf(archive, sizeof(archive), "%s.corrupt-20231114T221320Z", dbpath);
    snprintf(wal_archive, sizeof(wal_archive), "%s-wal.corrupt-20231114T221320Z", dbpath);
    snprintf(shm_archive, sizeof(shm_archive), "%s-shm.corrupt-20231114T221320Z", dbpath);
    TEST("db_mig: quarantine collision preserves the store and archive on retry") {
        int64_t page_size = 0, rootpage = 0;
        struct node_db seed;
        ASSERT(node_db_open(&seed, dbpath));
        ASSERT(node_db_exec(&seed, "DROP INDEX IF EXISTS idx_tx_block"));
        ASSERT(db_mig_query_int(seed.db, "PRAGMA page_size", &page_size));
        ASSERT(db_mig_query_int(seed.db,
            "SELECT rootpage FROM sqlite_master WHERE type='table' AND name='transactions'", &rootpage));
        node_db_close(&seed);
        ASSERT(db_mig_scribble_page(dbpath, rootpage, page_size));
        struct stat before, after1, after2, archive_before, archive_after;
        ASSERT(stat(dbpath, &before) == 0);
        FILE *reserved = fopen(archive, "wb");
        ASSERT(reserved != NULL);
        ASSERT(fwrite("SENTINEL37", 1, 10, reserved) == 10);
        ASSERT(fclose(reserved) == 0);
        ASSERT(stat(archive, &archive_before) == 0);
        clock_set_default(&fixed_clock);
        node_db_set_quick_check_skip_probe(db_mig_skip_quick_check_always);
        struct node_db first, second;
        bool open1 = node_db_open(&first, dbpath);
        if (open1) node_db_close(&first);
        int stat1 = stat(dbpath, &after1);
        bool open2 = node_db_open(&second, dbpath);
        if (open2) node_db_close(&second);
        int stat2 = stat(dbpath, &after2);
        node_db_set_quick_check_skip_probe(NULL);
        clock_set_default(previous_clock);
        ASSERT(stat(archive, &archive_after) == 0);
        char sentinel[10];
        reserved = fopen(archive, "rb");
        ASSERT(reserved != NULL);
        ASSERT(fread(sentinel, 1, sizeof(sentinel), reserved) == sizeof(sentinel));
        ASSERT(fgetc(reserved) == EOF);
        ASSERT(fclose(reserved) == 0);
        ASSERT(!open1 && !open2);
        ASSERT(stat1 == 0 && stat2 == 0);
        ASSERT(before.st_ino == after1.st_ino && before.st_ino == after2.st_ino);
        ASSERT(archive_before.st_ino == archive_after.st_ino);
        struct stat unused;
        ASSERT(stat(wal_archive, &unused) != 0 && errno == ENOENT);
        ASSERT(stat(shm_archive, &unused) != 0 && errno == ENOENT);
        ASSERT(memcmp(sentinel, "SENTINEL37", sizeof(sentinel)) == 0);
        PASS();
    } _test_next:;
    node_db_set_quick_check_skip_probe(NULL);
    clock_set_default(previous_clock);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_v40_duplicate_purchase_orders(void)
{
    int failures = 0;
    struct node_db db = {0};
    const char *preserved =
        "SELECT count(*) FROM store_purchases WHERE "
        "(id=1 AND operation_id='pending-a' AND amount_zatoshi=11 AND stage=1) OR "
        "(id=2 AND operation_id='pending-b' AND amount_zatoshi=22 AND stage=2)";
    const char *ledger = "SELECT count(*) FROM schema_migrations WHERE version='040'";
    TEST("db_mig: conflicting purchase orders survive a refused v40 unique index") {
        ASSERT(db_mig_open_raw_handle(&db, ":memory:"));
        ASSERT(create_schema(&db));
        /* Model a partially created v40 table before its unique index existed. */
        ASSERT(node_db_exec(&db,
            "CREATE TABLE IF NOT EXISTS store_purchases ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "order_id INTEGER NOT NULL,"
            "product_id INTEGER NOT NULL,"
            "product_name TEXT NOT NULL DEFAULT '',"
            "token_id TEXT NOT NULL DEFAULT '',"
            "payment_addr TEXT NOT NULL,"
            "customer_addr TEXT NOT NULL DEFAULT '',"
            "memo TEXT NOT NULL,"
            "amount_zatoshi INTEGER NOT NULL,"
            "content_hash BLOB "
            "  CHECK(content_hash IS NULL OR length(content_hash)=32),"
            "output_path TEXT NOT NULL DEFAULT '',"
            "operation_id TEXT NOT NULL DEFAULT '',"
            "stage INTEGER NOT NULL,"
            "last_error TEXT NOT NULL DEFAULT '',"
            "created_at INTEGER NOT NULL,"
            "updated_at INTEGER NOT NULL)"));
        ASSERT(node_db_exec(&db,
            "INSERT INTO store_purchases(order_id,product_id,payment_addr,memo,"
            "amount_zatoshi,operation_id,stage,created_at,updated_at) VALUES"
            "(7,9,'fixture','a',11,'pending-a',1,10,10),"
            "(7,9,'fixture','b',22,'pending-b',2,20,20)"));
        int rc = node_db_migrate(&db, NULL);
        printf("v40 duplicate order: rc=%d schema=%d ledger=%d records=%d\n",
               rc, node_db_schema_version(&db), db_mig_count(db.db, ledger),
               db_mig_count(db.db, preserved));
        ASSERT_EQ(rc, -1);
        ASSERT_EQ(node_db_schema_version(&db), 39);
        ASSERT_EQ(db_mig_count(db.db, ledger), 0);
        ASSERT_EQ(db_mig_count(db.db, preserved), 2);
        ASSERT_EQ(db_mig_count(db.db, "SELECT count(*) FROM store_purchases WHERE order_id=7"), 2);
        ASSERT(sqlite3_get_autocommit(db.db));
        ASSERT(node_db_exec(&db, "UPDATE store_purchases SET order_id=8 WHERE id=2"));
        ASSERT(node_db_migrate(&db, NULL) > 0);
        ASSERT_EQ(node_db_schema_version(&db), NODE_DB_SCHEMA_LATEST);
        ASSERT_EQ(db_mig_count(db.db, ledger), 1);
        ASSERT_EQ(db_mig_count(db.db, preserved), 2);
        ASSERT_EQ(db_mig_count(db.db,
            "SELECT count(*) FROM pragma_index_list('store_purchases') "
            "WHERE name='idx_store_purchases_order' AND \"unique\"=1"), 1);
        PASS();
    } _test_next:;
    db_mig_close_raw_handle(&db);
    return failures;
}

static int t_marker_failure_reopens_from_bootstrap(void)
{
    int failures = 0;
    for (int fault = 0; fault < 2; ++fault) {
        char dir[256], path[512];
        db_mig_path(dir, sizeof(dir), fault ? "marker_restart_fault" : "marker_restart_control");
        mkdir_p(dir);
        snprintf(path, sizeof(path), "%s/node.db", dir);
        struct node_db db;
        bool raw_open = false, normal_open = false;
        int rc = 0, version = 0, ledger = 0, sentinel = 0;
        TEST("db_mig: marker refusal permits clean bootstrap reopen") {
            ASSERT(db_mig_open_raw_handle(&db, path));
            raw_open = true;
            ASSERT(create_schema(&db));
            ASSERT(node_db_exec(&db, "CREATE TABLE marker_sentinel(n INTEGER); INSERT INTO marker_sentinel VALUES(42)"));
            if (fault) {
                ASSERT(node_db_exec(&db,
                    "CREATE TEMP TRIGGER refuse_floor BEFORE INSERT ON node_state "
                    "WHEN NEW.key='schema_compat_floor' BEGIN SELECT RAISE(ABORT,'fixture'); END"));
                rc = node_db_migrate(&db, NULL);
                ASSERT(node_db_exec(&db, "DROP TRIGGER refuse_floor"));
                version = node_db_schema_version(&db);
                ledger = db_mig_count(db.db, "SELECT count(*) FROM schema_migrations WHERE version='002'");
                ASSERT(sqlite3_get_autocommit(db.db) != 0);
            }
            db_mig_close_raw_handle(&db);
            raw_open = false;
            normal_open = node_db_open(&db, path);
            if (normal_open) {
                sentinel = db_mig_count(db.db, "SELECT count(*) FROM marker_sentinel WHERE n=42");
                version = fault ? version : node_db_schema_version(&db);
                ASSERT(node_db_schema_version(&db) == NODE_DB_SCHEMA_LATEST);
            }
            printf("marker restart fault=%d rc=%d before_version=%d ledger002=%d open=%d sentinel=%d\n",
                   fault, rc, version, ledger, normal_open, sentinel);
            if (fault) {
                ASSERT(rc == -1);
                ASSERT(version == 1);
                ASSERT(ledger == 0);
            }
            ASSERT(normal_open);
            ASSERT(sentinel == 1);
            PASS();
        } _test_next:;
        if (raw_open) db_mig_close_raw_handle(&db);
        if (normal_open) node_db_close(&db);
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

/* A minimal store isolates the ledger parser from migration execution. */
static bool db_mig_numeric_ledger_fixture(const char *path, const char *value)
{
    sqlite3 *raw = NULL;
    bool ok = sqlite3_open(path, &raw) == SQLITE_OK;
    if (ok)
        ok = db_mig_exec_raw(raw,
            "CREATE TABLE node_state(key TEXT PRIMARY KEY,value BLOB);"
            "INSERT INTO node_state VALUES('schema_version',X'00000000');"
            "CREATE TABLE schema_migrations(version TEXT)") &&
            db_mig_stamp_schema(raw, NODE_DB_SCHEMA_LATEST);
    char sql[256];
    int n = snprintf(sql, sizeof(sql),
        "INSERT INTO schema_migrations VALUES(%s)", value);
    if (ok)
        ok = n > 0 && (size_t)n < sizeof(sql) && db_mig_exec_raw(raw, sql);
    sqlite3_close(raw);
    return ok;
}

static int db_mig_numeric_ledger_case(const char *value, const char *detail)
{
    int failures = 0;
    char dir[256], path[512];
    db_mig_path(dir, sizeof(dir), "numeric_ledger");
    mkdir_p(dir);
    snprintf(path, sizeof(path), "%s/node.db", dir);
    TEST("db_mig: migration ledger numeric text is parsed exactly") {
        ASSERT(db_mig_numeric_ledger_fixture(path, value));
        struct db_mig_family_snapshot before, after;
        ASSERT(db_mig_snapshot_family(path, &before));
        struct node_db_schema_preflight pf =
            node_db_schema_preflight_existing(path);
        fprintf(stderr, "migration ledger value=%s detail=%s\n", value, pf.detail);
        ASSERT_EQ(pf.state, detail ? NODE_DB_SCHEMA_PREFLIGHT_UNKNOWN :
                                   NODE_DB_SCHEMA_PREFLIGHT_SUPPORTED);
        if (detail)
            ASSERT_STR_EQ(pf.detail, detail);
        ASSERT(db_mig_snapshot_family(path, &after));
        ASSERT(db_mig_family_same(&before, &after));
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_numeric_migration_ledger_preflight(void)
{
    int failures = 0;
    const char *malformed = "SCHEMA_VERSION_UNKNOWN: malformed migration ledger";
    static const char *invalid[] = {
        "''", "' 1'", "'1 '", "'+1'", "'-1'", "'1x'", "'1.0'",
        "'1e0'", "'0x1'", "'2147483648'", "'4294967296'",
        "'9999999999'", "'00000000000'", "'999999999999999999999999999999'",
        "CAST(X'310032' AS TEXT)", "CAST(X'FF' AS TEXT)"
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
        failures += db_mig_numeric_ledger_case(invalid[i], malformed);
    failures += db_mig_numeric_ledger_case("'0'", NULL);
    failures += db_mig_numeric_ledger_case("'0000000001'", NULL);
    /* INT_MAX parses successfully; it is refused only because it exceeds
     * the supported schema marker, with a distinct contradiction verdict. */
    failures += db_mig_numeric_ledger_case("'2147483647'",
        "SCHEMA_VERSION_UNKNOWN: marker contradicts migration ledger");
    return failures;
}

static bool db_mig_extend_sparse(const char *path, int64_t bytes)
{
#if defined(_WIN32)
    wchar_t wide[32768];
    if (!platform_windows_wide_path(path, wide))
        return false;
    HANDLE file = CreateFileW(wide, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return false;
    DWORD returned = 0;
    LARGE_INTEGER end = { .QuadPart = bytes };
    LARGE_INTEGER size;
    bool ok = DeviceIoControl(file, FSCTL_SET_SPARSE, NULL, 0, NULL, 0,
                              &returned, NULL) &&
              SetFilePointerEx(file, end, NULL, FILE_BEGIN) &&
              SetEndOfFile(file) && GetFileSizeEx(file, &size) &&
              size.QuadPart == bytes;
    return CloseHandle(file) && ok;
#else
    return truncate(path, (off_t)bytes) == 0;
#endif
}

#if defined(_WIN32)
static int t_sparse_database_preflight(const char *leaf)
{
    int failures = 0;
    char dir[] = "./test-tmp/db_mig_sparse_XXXXXX";
    char *tmp = mkdtemp(dir);
    wchar_t wide[32768] = {0};
    TEST("db_mig: Windows preflight accepts a sparse SQLite file above 2 GiB") {
        ASSERT(tmp);
        char path[256];
        int n = snprintf(path, sizeof(path), "%s/%s", tmp, leaf);
        ASSERT(n > 0 && (size_t)n < sizeof(path));
        ASSERT(platform_windows_wide_path(path, wide));
        ASSERT(db_mig_numeric_ledger_fixture(path, "'1'"));
        const int64_t bytes = 2200LL * 1024 * 1024;
        ASSERT(db_mig_extend_sparse(path, bytes));
        struct node_db_file_stat st;
        ASSERT_EQ(node_db_stat_path(path, &st), 0);
        ASSERT(st.is_regular);
        ASSERT_EQ(st.size, bytes);

        struct node_db_schema_preflight pf = node_db_schema_preflight_existing(path);
        fprintf(stderr, "sparse preflight: file=%s size=%lld detail=%s\n",
                leaf, (long long)bytes, pf.detail);
        ASSERT_EQ(pf.state, NODE_DB_SCHEMA_PREFLIGHT_SUPPORTED);
        ASSERT_EQ(pf.version, NODE_DB_SCHEMA_LATEST);
        PASS();
    } _test_next:;
    if (wide[0] && !DeleteFileW(wide) && GetLastError() != ERROR_FILE_NOT_FOUND) {
        fprintf(stderr, "sparse preflight fixture cleanup failed: %lu\n",
                (unsigned long)GetLastError());
        failures++;
    }
    if (tmp)
        test_cleanup_tmpdir(tmp);
    return failures;
}
#endif

static bool db_mig_sparse_mesh_fixture(const char *path, int64_t bytes)
{
    sqlite3 *source = NULL;
    bool ok = sqlite3_open(path, &source) == SQLITE_OK && db_mig_exec_raw(source,
        "CREATE TABLE fleet_board_threads(root_id,scope,room,reply_count,"
        "last_reply_at,updated_at);"
        "INSERT INTO fleet_board_threads VALUES(zeroblob(32),0,'',7,1,1)");
    return sqlite3_close(source) == SQLITE_OK && ok && db_mig_extend_sparse(path, bytes);
}

static int t_sparse_database_mesh_backfill(void)
{
    int failures = 0;
    char dir[512], path[sizeof(dir) + sizeof("/node.db")];
    char *tmp = test_mkdtemp(dir, sizeof(dir), "db_mig_sparse_mesh");
    struct node_db mesh = {0};
    TEST("db_mig: mesh backfills a sparse node.db above 2 GiB") {
        ASSERT(tmp);
        snprintf(path, sizeof(path), "%s/node.db", tmp);
        const int64_t bytes = 2200LL * 1024 * 1024;
        ASSERT(db_mig_sparse_mesh_fixture(path, bytes));
        struct node_db_file_stat st;
        ASSERT_EQ(node_db_stat_path(path, &st), 0);
        ASSERT(st.is_regular);
        ASSERT_EQ(st.size, bytes);
        ASSERT_EQ(sqlite3_open_v2(":memory:", &mesh.db, SQLITE_OPEN_READWRITE |
                                 SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL), SQLITE_OK);
        mesh.open = true;
        ASSERT(create_mesh_schema(&mesh));
        ASSERT(mesh_db_backfill_from_node_db(&mesh, tmp));
        ASSERT_EQ(db_mig_count(mesh.db, "SELECT reply_count FROM fleet_board_threads"), 7);
        PASS();
    } _test_next:;
    db_mig_close_raw_handle(&mesh);
    if (tmp)
        test_cleanup_tmpdir(tmp);
    return failures;
}

static bool db_mig_zero_page(const char *path, int64_t page, int64_t page_size)
{
    if (page < 2 || page_size < 512)
        return false;
    unsigned char *zeros = calloc(1, (size_t)page_size);
    if (!zeros)
        return false;
    FILE *f = fopen(path, "r+b");
    bool ok = f != NULL &&
              fseek(f, (long)((page - 1) * page_size), SEEK_SET) == 0 &&
              fwrite(zeros, 1, (size_t)page_size, f) == (size_t)page_size;
    if (f && fclose(f) != 0)
        ok = false;
    free(zeros);
    return ok;
}

/* Rewind a fully migrated node.db to `version` (98 or 100) with the legacy
 * observation table restored and schema_compat_floor left at `floor`.
 * Floor 88 also writes wallet_height_encoding_v2, the post-cutover marker
 * v101 must not remove. Version 98 drops the v100 relay columns so that
 * step's ALTER runs again. */
static bool db_mig_seed_legacy_telemetry(const char *dbpath, int32_t version,
                                         int32_t floor, int64_t *obs_root_out,
                                         int64_t *page_size_out)
{
    struct node_db seed = {0};
    if (version != 98 && version != 100)
        return false;
    if (!node_db_open(&seed, dbpath))
        return false;
    bool ok = node_db_exec(&seed,
        "CREATE TABLE peer_chain_observations ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "peer_id INTEGER NOT NULL,"
        "addr TEXT NOT NULL DEFAULT '',"
        "user_agent TEXT NOT NULL DEFAULT '',"
        "version INTEGER NOT NULL DEFAULT 0,"
        "best_height INTEGER NOT NULL DEFAULT -1,"
        "tip_hash TEXT NOT NULL DEFAULT '',"
        "latency_us INTEGER NOT NULL DEFAULT 0,"
        "inbound INTEGER NOT NULL DEFAULT 0,"
        "first_seen INTEGER NOT NULL DEFAULT 0,"
        "last_seen INTEGER NOT NULL DEFAULT 0,"
        "observed_at INTEGER NOT NULL);"
        "CREATE INDEX idx_peer_chain_obs_observed_at "
        "ON peer_chain_observations(observed_at DESC);"
        "INSERT INTO peer_chain_observations(peer_id,addr,best_height,observed_at) "
        "VALUES(1,'203.0.113.1:8033',3197000,1700000100);"
        "INSERT INTO blocks(hash,height,prev_hash,version,merkle_root,time,bits,"
        "nonce,solution,chain_work,status) VALUES"
        "(x'1111111111111111111111111111111111111111111111111111111111111111',42,"
        "zeroblob(32),4,zeroblob(32),1700000000,520159231,zeroblob(32),zeroblob(1344),"
        "zeroblob(32),3);"
        "INSERT INTO wallet_keys(pubkey_hash,pubkey,privkey,compressed,created_at) "
        "VALUES(x'0102030405060708090a0b0c0d0e0f1011121314',x'aabb',x'ccdd',1,1700000000);"
        "INSERT INTO mesh_pairings(pairing_id,network_genesis,peer_master_pubkey,"
        "peer_noise_pubkey,capability_mask,delegation_sequence,paired_at,expires_at) "
        "VALUES('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',"
        "zeroblob(32),randomblob(32),randomblob(32),1,1,1700000000,1800000000);"
        "DELETE FROM schema_migrations WHERE version='101'");
    if (ok && version < 100)
        ok = node_db_exec(&seed,
            "ALTER TABLE mesh_pairings DROP COLUMN relay_e2e_secret;"
            "ALTER TABLE mesh_pairings DROP COLUMN relay_e2e_pairing_id;"
            "DELETE FROM schema_migrations WHERE version IN ('099','100')");
    if (ok)
        ok = db_mig_stamp_schema(seed.db, version) &&
             db_mig_stamp_floor(seed.db, floor);
    if (ok && floor >= 88)
        ok = node_db_exec(&seed,
            "INSERT INTO node_state(key,value) VALUES("
            "'wallet_height_encoding_v2', x'5748543201000000')");
    if (ok)
        ok = node_db_wal_checkpoint(&seed);
    if (ok && page_size_out)
        ok = db_mig_query_int(seed.db, "PRAGMA page_size", page_size_out);
    if (ok && obs_root_out)
        ok = db_mig_query_int(seed.db,
            "SELECT rootpage FROM sqlite_master "
            "WHERE type='table' AND name='peer_chain_observations'", obs_root_out);
    node_db_close(&seed);
    return ok;
}

static bool db_mig_v100_sentinels_intact(sqlite3 *db)
{
    return db_mig_count(db, "SELECT count(*) FROM blocks WHERE height=42") == 1 &&
           db_mig_count(db, "SELECT count(*) FROM wallet_keys WHERE created_at=1700000000") == 1 &&
           db_mig_count(db, "SELECT count(*) FROM mesh_pairings "
                            "WHERE pairing_id='0123456789abcdef0123456789abcdef"
                            "0123456789abcdef0123456789abcdef'") == 1;
}

static int t_legacy_telemetry_upgrade(int from_ver, int32_t floor, bool skip_qc)
{
    int failures = 0;
    char tag[64], dir[256], dbpath[512], title[180];
    snprintf(tag, sizeof(tag), "v%d_f%d_%s", from_ver, (int)floor,
             skip_qc ? "skip" : "full");
    db_mig_path(dir, sizeof(dir), tag);
    mkdir_p(dir);
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    snprintf(title, sizeof(title),
             "db_mig: healthy v%d->v101 preserves floor %d and drops legacy telemetry (%s)",
             from_ver, (int)floor,
             skip_qc ? "quick_check skipped" : "quick_check inline");
    struct node_db ndb = {0};
    TEST(title) {
        ASSERT(db_mig_seed_legacy_telemetry(dbpath, from_ver, floor, NULL, NULL));
        node_db_set_quick_check_skip_probe(skip_qc ? db_mig_skip_quick_check_always : NULL);
        bool opened = node_db_open(&ndb, dbpath);
        node_db_set_quick_check_skip_probe(NULL);
        ASSERT(opened);
        ASSERT_EQ(node_db_schema_version(&ndb), 101);
        ASSERT_EQ(node_db_schema_compat_floor(&ndb), floor);
        ASSERT_EQ(db_mig_count(ndb.db,
            "SELECT count(*) FROM sqlite_master WHERE name IN "
            "('peer_chain_observations','idx_peer_chain_obs_observed_at')"), 0);
        ASSERT_EQ(db_mig_count(ndb.db,
            "SELECT count(*) FROM sqlite_sequence WHERE name='peer_chain_observations'"), 0);
        ASSERT_EQ(db_mig_count(ndb.db,
            "SELECT count(*) FROM pragma_table_info('mesh_pairings') "
            "WHERE name IN ('relay_e2e_pairing_id','relay_e2e_secret')"), 2);
        ASSERT_EQ(db_mig_count(ndb.db,
            "SELECT count(*) FROM node_state WHERE key='wallet_height_encoding_v2' "
            "AND value=x'5748543201000000'"), floor >= 88 ? 1 : 0);
        ASSERT_EQ(node_db_migrate(&ndb, NULL), 0);
        ASSERT(node_db_quick_check_ok(ndb.db, dbpath));
        ASSERT(db_mig_v100_sentinels_intact(ndb.db));
        ASSERT(!db_mig_has_quarantined_family(dir));
        node_db_close(&ndb);
        ASSERT(node_db_open(&ndb, dbpath));
        ASSERT_EQ(node_db_schema_version(&ndb), 101);
        ASSERT_EQ(node_db_schema_compat_floor(&ndb), floor);
        ASSERT_EQ(db_mig_count(ndb.db,
            "SELECT count(*) FROM sqlite_master WHERE type='table' "
            "AND name='peer_chain_observations'"), 0);
        node_db_close(&ndb);
        PASS();
    } _test_next:;
    node_db_set_quick_check_skip_probe(NULL);
    if (ndb.open) node_db_close(&ndb);
    test_cleanup_tmpdir(dir);
    return failures;
}

static int t_v100_corrupt_legacy_obs_refuses_without_quarantine(void)
{
    int failures = 0;
    char dir[256], dbpath[512];
    db_mig_path(dir, sizeof(dir), "v100_corrupt_obs_refuse");
    mkdir_p(dir);
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    struct node_db ndb = {0};
    sqlite3 *raw = NULL;
    TEST("db_mig: corrupt/all-zero legacy observation root refuses without quarantining node.db") {
        int64_t obs_root = 0, page_size = 0;
        ASSERT(db_mig_seed_legacy_telemetry(dbpath, 100, 79, &obs_root, &page_size));
        ASSERT(obs_root >= 2 && page_size >= 512);
        ASSERT(db_mig_zero_page(dbpath, obs_root, page_size));
        struct stat before, after;
        ASSERT(stat(dbpath, &before) == 0);
        bool opened = node_db_open(&ndb, dbpath);
        ASSERT(!opened);
        ASSERT(!ndb.open && ndb.db == NULL);
        ASSERT(!db_mig_has_quarantined_family(dir));
        ASSERT(stat(dbpath, &after) == 0);
        ASSERT(before.st_dev == after.st_dev && before.st_ino == after.st_ino);
        ASSERT(sqlite3_open_v2(dbpath, &raw, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
        ASSERT(db_mig_v100_sentinels_intact(raw));
        sqlite3_close(raw);
        raw = NULL;
        PASS();
    } _test_next:;
    if (raw) sqlite3_close(raw);
    if (ndb.open) node_db_close(&ndb);
    test_cleanup_tmpdir(dir);
    return failures;
}

int test_db_migration_idempotent(void);

int test_db_migration_idempotent(void)
{
    printf("\n=== db_migration_idempotent tests ===\n");
    int failures = 0;
    mkdir_p("./test-tmp");
    failures += t_legacy_telemetry_upgrade(100, 79, false);
    failures += t_legacy_telemetry_upgrade(100, 79, true);
    failures += t_legacy_telemetry_upgrade(100, 88, false);
    failures += t_legacy_telemetry_upgrade(98, 79, false);
    failures += t_legacy_telemetry_upgrade(98, 88, false);
    failures += t_v100_corrupt_legacy_obs_refuses_without_quarantine();
    failures += t_numeric_migration_ledger_preflight();
    failures += t_sparse_database_mesh_backfill();
#if defined(_WIN32)
    failures += t_sparse_database_preflight("node.db");
    failures += t_sparse_database_preflight("node-\xE7\xAF\x80.db");
#endif
    failures += t_marker_failure_reopens_from_bootstrap();
    failures += t_v40_duplicate_purchase_orders();
    failures += t_fresh_reaches_latest();
    failures += t_v85_missing_worker_table_refuses();
    failures += t_v87_wiki_index_refuses_without_stamp();
    failures += t_v88_height_encoding_stamp_retry();
    failures += t_v89_bound_cutover_additive();
    failures += t_v90_board_page_index();
    failures += t_v91_catalog_digest_history();
    failures += t_v92_covering_index_atomic_retry();
    failures += t_v20_wallet_notes_upgrade_adds_source();
    failures += t_reopen_is_idempotent();
    failures += t_market_content_registry_schema();
    failures += t_memory_open();
    failures += t_turbo_mode_roundtrip();
    failures += t_newer_schema_delete_refusal_is_zero_mutation();
    failures += t_newer_schema_wal_refusal_is_zero_mutation();
    failures += t_newer_schema_only_in_uncheckpointed_wal();
    failures += t_wrong_width_schema_marker_refuses_unchanged();
    failures += t_unsupported_schema_marker_refuses_unchanged();
    failures += t_contradictory_schema_markers_refuse_unchanged();
    failures += t_unreadable_schema_store_refuses_unchanged();
    failures += t_missing_node_state_refuses_unchanged();
    failures += t_existing_empty_database_may_initialize();
    failures += t_supported_current_schema_reopens_normally();
    failures += t_v29_incompatible_schema_fails_without_stamp();
    failures += t_v29_schema_match_table();
    failures += t_v82_interrupted_rebuild();
    failures += t_v82_signed_post_survives();
    failures += t_v82_board_kind_ceiling_row_copy_is_lossless();
    failures += t_v84_board_arrival_survives_remigration();
    failures += t_migration_hop_refusal();
    failures += t_additive_migration_keeps_floor();
    failures += t_breaking_migration_raises_floor();
    failures += t_older_binary_within_floor_opens_read_compatible();
    failures += t_runtime_reopen_follows_compat_floor();
    failures += t_floor_above_latest_refuses_with_typed_error();
    failures += t_backup_flag_writes_file_before_breaking_step();
    failures += t_backup_flag_refuses_on_insufficient_space();
    failures += t_quickcheck_auth_refusal_preserves_store();
    failures += t_malformed_store_heals(true);
    failures += t_malformed_store_heals(false);
    failures += t_quarantine_archive_collision();
    failures += t_malformed_store_repair_is_boot_only();
    return failures;
}
