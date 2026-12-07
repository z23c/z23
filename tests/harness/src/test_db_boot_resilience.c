/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: Storage fail-closed resilience and warm-restart regression for
 * node.db and mesh.db (Carbon Top-5 #1). Every case runs in its own isolated
 * temp datadir and cleans up all files it created:
 *
 *   1. warm close/reopen round-trips (node.db kv rows + mesh.db board rows),
 *      proving exact row and schema-version preservation across a clean
 *      checkpoint/close and a warm reopen;
 *   2. corrupt SQLite header refusal: node_db_open()/mesh_db_open() fail
 *      closed and never silently wipe or overwrite the corrupt file;
 *   3. truncated / garbage / committed-frames -wal refusal: node_db_open()
 *      refuses a non-empty write-ahead log with no wal-index (the models
 *      preflight, before SQLite is ever opened read-write), the main file
 *      and the log bytes stay untouched, and the durable committed row is
 *      still there once the foreign log is removed;
 *   4. zero-byte existing file opens as a fresh database, the shared
 *      read-only leaf open (zcl_native_node_db_open_readonly) answers reads,
 *      refuses writes with SQLITE_READONLY, and a missing datadir fails
 *      closed without creating a file;
 *   5. a READWRITE open on a read-only file (POSIX) and an uncreatable
 *      parent path both fail closed leaving db NULL, open false, and no
 *      side effects on disk.
 *
 * There is no node_db_open_readonly() in engine/models: the one read-only
 * <datadir>/node.db open shared by every READ leaf is
 * zcl_native_node_db_open_readonly() (tools/command/native_node_db_ro.c),
 * which is what case 4 exercises. */

#include "test/test_core.h"
#include "models/database.h"
#include "test/fleet_board_two_node_fixture.h"
#include "util/fleet_role_check.h"
#include "command/native_command.h"

#include <string.h>

/* Suffixes checked beside a database path. ".owner-lock" is the Darwin lease
 * sidecar; on Linux the lease locks the database inode itself. */
static const char *const k_dbbr_shm_lock[] = { "-shm", ".owner-lock" };
static const char *const k_dbbr_sidecars[] = { "-wal", "-shm", ".owner-lock" };

/* One case's cleanup: every stem this suite can create, each with its
 * SQLite family, then the directory itself. unlink() of an absent name is
 * the intended no-op, so a case that failed early still cleans up. */
static const char *const k_dbbr_stems[] = {
    "node.db", "mesh.db", "corrupt.db", "wal_test.db", "zero.db", "wal_copy",
};
static const char *const k_dbbr_suffixes[] = {
    "", "-wal", "-shm", ".owner-lock",
};

static bool dbbr_path_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

/* True when none of the suffixes exists beside db_path. */
static bool dbbr_suffixes_absent(const char *db_path,
                                 const char *const *suffixes, size_t n)
{
    char side[1100];
    for (size_t i = 0; i < n; i++) {
        snprintf(side, sizeof side, "%s%s", db_path, suffixes[i]);
        if (dbbr_path_exists(side))
            return false;
    }
    return true;
}

static void dbbr_cleanup_dir(const char *dir)
{
    char path[1100];
    if (!dir || !dir[0])
        return;
    for (size_t s = 0; s < sizeof k_dbbr_stems / sizeof k_dbbr_stems[0]; s++)
        for (size_t i = 0; i < sizeof k_dbbr_suffixes / sizeof k_dbbr_suffixes[0]; i++) {
            snprintf(path, sizeof path, "%s/%s%s", dir, k_dbbr_stems[s],
                     k_dbbr_suffixes[i]);
            unlink(path);
        }
    rmdir(dir);
}

static bool dbbr_write_file(const char *path, const void *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = fwrite(buf, 1, len, f) == len;
    if (fclose(f) != 0)
        ok = false;
    return ok;
}

static bool dbbr_read_file(const char *path, void *buf, size_t cap,
                           size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    size_t got = fread(buf, 1, cap, f);
    bool ok = ferror(f) == 0;
    if (fclose(f) != 0)
        ok = false;
    *len_out = got;
    return ok;
}

static bool dbbr_file_starts_with(const char *path, const char *prefix,
                                  size_t len)
{
    unsigned char head[64];
    size_t got = 0;
    return dbbr_read_file(path, head, sizeof head, &got) &&
        got >= len && memcmp(head, prefix, len) == 0;
}

/* FNV-1a 64 over a buffer. Not cryptography: a byte-level equality witness
 * for "the refusal changed nothing on disk". */
static uint64_t dbbr_buf_digest(const void *buf, size_t len)
{
    const unsigned char *p = buf;
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; i++)
        h = (h ^ p[i]) * UINT64_C(1099511628211);
    return h;
}

static bool dbbr_file_digest(const char *path, uint64_t *digest_out,
                             int64_t *size_out)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    uint64_t h = UINT64_C(14695981039346656037);
    int64_t total = 0;
    unsigned char chunk[4096];
    size_t n;
    while ((n = fread(chunk, 1, sizeof chunk, f)) > 0) {
        for (size_t i = 0; i < n; i++)
            h = (h ^ chunk[i]) * UINT64_C(1099511628211);
        total += (int64_t)n;
    }
    bool ok = ferror(f) == 0;
    if (fclose(f) != 0)
        ok = false;
    *digest_out = h;
    *size_out = total;
    return ok;
}

static bool dbbr_copy_file(const char *src, const char *dst)
{
    FILE *in = fopen(src, "rb");
    FILE *out = fopen(dst, "wb");
    unsigned char buf[4096];
    size_t n;
    bool ok = in && out;
    while (ok && (n = fread(buf, 1, sizeof buf, in)) > 0)
        ok = fwrite(buf, 1, n, out) == n;
    if (in && fclose(in) != 0)
        ok = false;
    if (out && fclose(out) != 0)
        ok = false;
    return ok;
}

/* Open a fresh WAL-mode node.db at db_path, commit one kv row, checkpoint it
 * into the main file, and close cleanly. *digest_out receives the main-file
 * digest as it rests on disk after the close. */
static bool dbbr_seed_durable_row(const char *db_path, uint64_t *digest_out)
{
    struct node_db ndb;
    int64_t size = 0;
    memset(&ndb, 0, sizeof ndb);
    bool ok = node_db_open(&ndb, db_path) &&
        node_db_state_set_int(&ndb, "dbbr_wal_row_a", 4242) &&
        node_db_wal_checkpoint(&ndb);
    node_db_close(&ndb);
    if (ok)
        ok = dbbr_file_digest(db_path, digest_out, &size) && size > 0;
    return ok;
}

/* Plant `garbage` as the -wal file of a database whose row A is durable in
 * the main file, then reopen. True only when the reopen was REFUSED
 * fail-closed (handle closed, db NULL), the main file is byte-identical,
 * the planted log is byte-identical, and no -shm or lease sidecar appeared.
 * This is the models-layer preflight verdict for a non-empty write-ahead
 * log with no wal-index: it never reaches a read-write SQLite open. */
static bool dbbr_garbage_wal_refused(const char *db_path, const void *garbage,
                                     size_t len, uint64_t *main_digest_out)
{
    char wal_path[1100];
    struct node_db ndb;
    uint64_t wal_digest = 0, main_after = 0, expect_wal = 0;
    int64_t wal_size = 0, main_size = 0;
    snprintf(wal_path, sizeof wal_path, "%s-wal", db_path);
    if (!dbbr_seed_durable_row(db_path, main_digest_out))
        return false;
    if (!dbbr_write_file(wal_path, garbage, len))
        return false;
    expect_wal = dbbr_buf_digest(garbage, len);
    memset(&ndb, 0, sizeof ndb);
    bool refused = !node_db_open(&ndb, db_path);
    bool closed_handle = !ndb.open && ndb.db == NULL;
    node_db_close(&ndb);
    bool wal_intact = dbbr_file_digest(wal_path, &wal_digest, &wal_size) &&
        wal_size == (int64_t)len && wal_digest == expect_wal;
    bool main_intact = dbbr_file_digest(db_path, &main_after, &main_size) &&
        main_after == *main_digest_out;
    return refused && closed_handle && wal_intact && main_intact &&
        dbbr_suffixes_absent(db_path, k_dbbr_shm_lock,
                             sizeof k_dbbr_shm_lock / sizeof k_dbbr_shm_lock[0]);
}

/* -- case 1: warm close/reopen round-trips -------------------------- */

static int dbbr_case_warm_node_roundtrip(void)
{
    int failures = 0;
    struct node_db ndb;
    struct node_db_status st;
    uint8_t blob[32], got_blob[32];
    size_t got_len = 0;
    int64_t got_int = 0;
    int version_before = 0;
    char dir[PATH_MAX];
    char db_path[1024];
    bool have_dir =
        test_mkdtemp(dir, sizeof dir, "zclassic23-dbbr-warm-node") != NULL;
    memset(blob, 0x5C, sizeof blob);
    memset(&ndb, 0, sizeof ndb);
    memset(&st, 0, sizeof st);

    TEST_CASE("db boot: node.db warm close/reopen preserves rows and schema") {
        ASSERT(have_dir);
        ASSERT(snprintf(db_path, sizeof db_path, "%s/node.db", dir) > 0);
        ASSERT(node_db_open(&ndb, db_path));
        version_before = node_db_schema_version(&ndb);
        ASSERT_EQ(version_before, NODE_DB_SCHEMA_LATEST);
        ASSERT(node_db_state_set_int(&ndb, "dbbr_warm_height", 314159));
        ASSERT(node_db_state_set(&ndb, "dbbr_warm_hash", blob, sizeof blob));
        ASSERT(node_db_wal_checkpoint(&ndb));
        node_db_get_status(&ndb, &st);
        ASSERT(st.open);
        node_db_close(&ndb);
        ASSERT(!ndb.open);
        /* warm reopen: same file, same schema, same rows */
        memset(&ndb, 0, sizeof ndb);
        ASSERT(node_db_open(&ndb, db_path));
        ASSERT(ndb.open);
        node_db_get_status(&ndb, &st);
        ASSERT(st.open);
        ASSERT_STR_EQ(st.last_op, "open");
        ASSERT_EQ(node_db_schema_version(&ndb), version_before);
        ASSERT(node_db_state_get_int(&ndb, "dbbr_warm_height", &got_int));
        ASSERT_EQ(got_int, 314159);
        ASSERT(node_db_state_get(&ndb, "dbbr_warm_hash", got_blob,
                                 sizeof got_blob, &got_len));
        ASSERT_EQ(got_len, sizeof blob);
        ASSERT(memcmp(got_blob, blob, sizeof blob) == 0);
        node_db_close(&ndb);
        ASSERT(!ndb.open);
    } TEST_END
    if (ndb.open)
        node_db_close(&ndb);
    if (have_dir)
        dbbr_cleanup_dir(dir);
    return failures;
}

static int dbbr_case_warm_mesh_roundtrip(void)
{
    int failures = 0;
    struct node_db mesh;
    struct fleet_board_post post;
    struct db_fleet_board_post row;
    uint8_t seed[32], pk[32];
    bool stored = false;
    char dir[PATH_MAX];
    bool have_dir =
        test_mkdtemp(dir, sizeof dir, "zclassic23-dbbr-warm-mesh") != NULL;
    memset(&mesh, 0, sizeof mesh);
    memset(&post, 0, sizeof post);
    memset(&row, 0, sizeof row);
    memset(seed, 0, sizeof seed);
    memset(pk, 0, sizeof pk);

    TEST_CASE("db boot: mesh.db warm close/reopen preserves board rows") {
        ASSERT(have_dir);
        zcl_fleet_role_checker_install_permissive_for_testing();
        ASSERT(mesh_db_open(&mesh, dir));
        fb_test_identity(3, seed, pk);
        fb_test_compose(&post, FLEET_BOARD_KIND_NOTE, "dbbr",
                        "mesh warm restart row", 1000, 600);
        fb_test_scope(&post, FLEET_BOARD_SCOPE_PUBLIC, "general");
        ASSERT_EQ(fleet_board_post_sign(&post, seed, pk), FLEET_BOARD_OK);
        ASSERT_EQ(db_fleet_board_post_ingest(&mesh, &post, 1000, &stored),
                  FLEET_BOARD_OK);
        ASSERT(stored);
        mesh_db_close(&mesh);
        ASSERT(!mesh.open);
        /* warm reopen: the signed board row is exactly where it was */
        memset(&mesh, 0, sizeof mesh);
        ASSERT(mesh_db_open(&mesh, dir));
        ASSERT(mesh.open);
        ASSERT(db_fleet_board_post_find(&mesh, post.id, &row));
        ASSERT_EQ(row.seq, 1);
        ASSERT(memcmp(row.post.id, post.id, sizeof post.id) == 0);
        ASSERT_EQ(row.post.kind, FLEET_BOARD_KIND_NOTE);
        ASSERT_STR_EQ(row.post.text, "mesh warm restart row");
        mesh_db_close(&mesh);
        ASSERT(!mesh.open);
    } TEST_END
    zcl_fleet_role_checker_install(NULL);
    if (mesh.open)
        mesh_db_close(&mesh);
    if (have_dir)
        dbbr_cleanup_dir(dir);
    return failures;
}

/* -- case 2: corrupt SQLite file header fail-closed refusal --------- */

static int dbbr_case_corrupt_header_refused(void)
{
    int failures = 0;
    static const char garbage[] = "NOT_A_VALID_SQLITE_HEADER_000000";
    struct node_db ndb;
    uint64_t digest_before = 0, digest_after = 0;
    int64_t size_before = 0, size_after = 0;
    char dir[PATH_MAX];
    char db_path[1024];
    bool have_dir =
        test_mkdtemp(dir, sizeof dir, "zclassic23-dbbr-corrupt") != NULL;
    memset(&ndb, 0, sizeof ndb);

    TEST_CASE("db boot: corrupt node.db header fails closed and is never overwritten") {
        ASSERT(have_dir);
        ASSERT(snprintf(db_path, sizeof db_path, "%s/corrupt.db", dir) > 0);
        ASSERT(dbbr_write_file(db_path, garbage, sizeof garbage - 1));
        ASSERT(dbbr_file_digest(db_path, &digest_before, &size_before));
        ASSERT_EQ(size_before, (int64_t)(sizeof garbage - 1));
        /* the preflight refusal happens before any read-write SQLite open,
         * so the open fails closed with no handle, no lease and no sidecar */
        ASSERT(!node_db_open(&ndb, db_path));
        ASSERT(!ndb.open);
        ASSERT(ndb.db == NULL);
        node_db_close(&ndb);
        ASSERT(!ndb.open);
        /* the corrupt bytes are still there, byte for byte: no silent wipe,
         * no rebuild, no quarantine rename of the family */
        ASSERT(dbbr_file_digest(db_path, &digest_after, &size_after));
        ASSERT_EQ(size_after, size_before);
        ASSERT_EQ(digest_after, digest_before);
        ASSERT(dbbr_file_starts_with(db_path, garbage, 16));
        ASSERT(dbbr_suffixes_absent(db_path, k_dbbr_sidecars,
                                    sizeof k_dbbr_sidecars / sizeof k_dbbr_sidecars[0]));
    } TEST_END
    if (ndb.open)
        node_db_close(&ndb);
    if (have_dir)
        dbbr_cleanup_dir(dir);
    return failures;
}

static int dbbr_case_corrupt_mesh_refused(void)
{
    int failures = 0;
    static const char garbage[] = "NOT_A_VALID_SQLITE_HEADER_000000";
    struct node_db mesh;
    uint64_t digest_before = 0, digest_after = 0;
    int64_t size_before = 0, size_after = 0;
    char dir[PATH_MAX];
    char db_path[1024];
    bool have_dir =
        test_mkdtemp(dir, sizeof dir, "zclassic23-dbbr-corrupt-mesh") != NULL;
    memset(&mesh, 0, sizeof mesh);

    TEST_CASE("db boot: corrupt mesh.db fails closed and is never overwritten") {
        ASSERT(have_dir);
        ASSERT(snprintf(db_path, sizeof db_path, "%s/mesh.db", dir) > 0);
        ASSERT(dbbr_write_file(db_path, garbage, sizeof garbage - 1));
        ASSERT(dbbr_file_digest(db_path, &digest_before, &size_before));
        ASSERT_EQ(size_before, (int64_t)(sizeof garbage - 1));
        /* mesh_db_open cannot establish journal_mode=WAL over a file that is
         * not a database, so it fails closed and releases the handle. (The
         * closed sqlite pointer itself is left set by node_db_close; the
         * handle is verifiably closed through mesh.open.) */
        ASSERT(!mesh_db_open(&mesh, dir));
        ASSERT(!mesh.open);
        /* the corrupt bytes are still there, byte for byte */
        ASSERT(dbbr_file_digest(db_path, &digest_after, &size_after));
        ASSERT_EQ(size_after, size_before);
        ASSERT_EQ(digest_after, digest_before);
    } TEST_END
    if (mesh.open)
        mesh_db_close(&mesh);
    if (have_dir)
        dbbr_cleanup_dir(dir);
    return failures;
}

/* -- case 3: truncated and garbage -wal recovery invariant ----------- */

static int dbbr_case_wal_partial_header_refused(void)
{
    int failures = 0;
    static const uint8_t partial[12] = {
        'P', 'A', 'R', 'T', 'I', 'A', 'L', 'W', 'A', 'L', '0', '1',
    };
    struct node_db ndb;
    uint64_t digest = 0;
    int64_t row_a = 0;
    char dir[PATH_MAX];
    char db_path[1024], wal_path[1100];
    bool have_dir =
        test_mkdtemp(dir, sizeof dir, "zclassic23-dbbr-wal-partial") != NULL;
    memset(&ndb, 0, sizeof ndb);

    TEST_CASE("db boot: truncated partial -wal header is refused without corruption") {
        ASSERT(have_dir);
        ASSERT(snprintf(db_path, sizeof db_path, "%s/wal_test.db", dir) > 0);
        ASSERT(snprintf(wal_path, sizeof wal_path, "%s-wal", db_path) > 0);
        ASSERT(dbbr_garbage_wal_refused(db_path, partial, sizeof partial,
                                        &digest));
        /* removing the foreign log is the recovery: the committed row that
         * was checkpointed into the main file is intact, not lost */
        ASSERT_EQ(unlink(wal_path), 0);
        ASSERT(node_db_open(&ndb, db_path));
        ASSERT(ndb.open);
        ASSERT(node_db_state_get_int(&ndb, "dbbr_wal_row_a", &row_a));
        ASSERT_EQ(row_a, 4242);
        ASSERT_EQ(node_db_schema_version(&ndb), NODE_DB_SCHEMA_LATEST);
        node_db_close(&ndb);
        ASSERT(!ndb.open);
    } TEST_END
    if (ndb.open)
        node_db_close(&ndb);
    if (have_dir)
        dbbr_cleanup_dir(dir);
    return failures;
}

static int dbbr_case_wal_garbage_bytes_refused(void)
{
    int failures = 0;
    uint8_t junk[48];
    struct node_db ndb;
    uint64_t digest = 0;
    int64_t row_a = 0;
    char dir[PATH_MAX];
    char db_path[1024], wal_path[1100];
    bool have_dir =
        test_mkdtemp(dir, sizeof dir, "zclassic23-dbbr-wal-garbage") != NULL;
    memset(&ndb, 0, sizeof ndb);
    for (size_t i = 0; i < sizeof junk; i++)
        junk[i] = (uint8_t)(0x5A ^ (i * 29));

    TEST_CASE("db boot: random corrupt -wal bytes are refused without corruption") {
        ASSERT(have_dir);
        ASSERT(snprintf(db_path, sizeof db_path, "%s/wal_test.db", dir) > 0);
        ASSERT(snprintf(wal_path, sizeof wal_path, "%s-wal", db_path) > 0);
        ASSERT(dbbr_garbage_wal_refused(db_path, junk, sizeof junk, &digest));
        /* recovery: drop the corrupt log, the durable row survives */
        ASSERT_EQ(unlink(wal_path), 0);
        ASSERT(node_db_open(&ndb, db_path));
        ASSERT(ndb.open);
        ASSERT(node_db_state_get_int(&ndb, "dbbr_wal_row_a", &row_a));
        ASSERT_EQ(row_a, 4242);
        node_db_close(&ndb);
        ASSERT(!ndb.open);
    } TEST_END
    if (ndb.open)
        node_db_close(&ndb);
    if (have_dir)
        dbbr_cleanup_dir(dir);
    return failures;
}

static int dbbr_case_wal_committed_frames_refused(void)
{
    int failures = 0;
    struct node_db ndb;
    uint64_t main_digest = 0, wal_digest = 0;
    uint64_t main_after = 0, wal_after = 0;
    int64_t main_size = 0, wal_size = 0, wal_after_size = 0;
    int64_t row_a = 0, row_b = 0;
    char dir[PATH_MAX];
    char db_path[1024], wal_path[1100], copy_path[1100];
    bool have_dir =
        test_mkdtemp(dir, sizeof dir, "zclassic23-dbbr-wal-frames") != NULL;
    memset(&ndb, 0, sizeof ndb);

    TEST_CASE("db boot: committed WAL frames with no wal-index are refused, not dropped") {
        ASSERT(have_dir);
        ASSERT(snprintf(db_path, sizeof db_path, "%s/wal_test.db", dir) > 0);
        ASSERT(snprintf(wal_path, sizeof wal_path, "%s-wal", db_path) > 0);
        ASSERT(snprintf(copy_path, sizeof copy_path, "%s/wal_copy", dir) > 0);
        /* row A durable in the main file */
        ASSERT(dbbr_seed_durable_row(db_path, &main_digest));
        /* row B: committed into the WAL while the writer connection lives */
        ASSERT(node_db_open(&ndb, db_path));
        ASSERT(node_db_state_set_int(&ndb, "dbbr_wal_row_b", 9292));
        ASSERT(dbbr_copy_file(wal_path, copy_path));
        node_db_close(&ndb);
        ASSERT(!ndb.open);
        /* the clean close folded B into the main file: snapshot that truth */
        ASSERT(dbbr_file_digest(db_path, &main_digest, &main_size));
        /* plant the log back as it was mid-life: committed frames, no
         * wal-index beside them */
        ASSERT(dbbr_copy_file(copy_path, wal_path));
        ASSERT(dbbr_file_digest(wal_path, &wal_digest, &wal_size));
        ASSERT(wal_size > 0);
        memset(&ndb, 0, sizeof ndb);
        ASSERT(!node_db_open(&ndb, db_path));
        ASSERT(!ndb.open);
        ASSERT(ndb.db == NULL);
        node_db_close(&ndb);
        /* the refusal recovered nothing and destroyed nothing: both files
         * are byte-identical to what was planted */
        ASSERT(dbbr_file_digest(db_path, &main_after, &main_size));
        ASSERT_EQ(main_after, main_digest);
        ASSERT(dbbr_file_digest(wal_path, &wal_after, &wal_after_size));
        ASSERT_EQ(wal_after, wal_digest);
        ASSERT_EQ(wal_after_size, wal_size);
        /* recovery: drop the log; both committed rows are durable in main */
        ASSERT_EQ(unlink(wal_path), 0);
        memset(&ndb, 0, sizeof ndb);
        ASSERT(node_db_open(&ndb, db_path));
        ASSERT(node_db_state_get_int(&ndb, "dbbr_wal_row_a", &row_a));
        ASSERT_EQ(row_a, 4242);
        ASSERT(node_db_state_get_int(&ndb, "dbbr_wal_row_b", &row_b));
        ASSERT_EQ(row_b, 9292);
        node_db_close(&ndb);
        ASSERT(!ndb.open);
    } TEST_END
    if (ndb.open)
        node_db_close(&ndb);
    if (have_dir)
        dbbr_cleanup_dir(dir);
    return failures;
}

/* -- case 4: zero-byte existing DB and read-only open safety -------- */

static int dbbr_case_zero_byte_fresh(void)
{
    int failures = 0;
    struct node_db ndb;
    uint64_t digest = 0;
    int64_t size = 0, got = 0;
    char dir[PATH_MAX];
    char db_path[1024];
    bool have_dir =
        test_mkdtemp(dir, sizeof dir, "zclassic23-dbbr-zero") != NULL;
    memset(&ndb, 0, sizeof ndb);

    TEST_CASE("db boot: zero-byte existing node.db opens as a fresh database") {
        ASSERT(have_dir);
        ASSERT(snprintf(db_path, sizeof db_path, "%s/zero.db", dir) > 0);
        ASSERT(dbbr_write_file(db_path, "", 0));
        ASSERT(dbbr_file_digest(db_path, &digest, &size));
        ASSERT_EQ(size, 0);
        /* an existing empty file is fresh state, not corruption: the open
         * builds the schema in place and the file becomes a database */
        ASSERT(node_db_open(&ndb, db_path));
        ASSERT(ndb.open);
        ASSERT_EQ(node_db_schema_version(&ndb), NODE_DB_SCHEMA_LATEST);
        ASSERT(dbbr_file_starts_with(db_path, "SQLite format 3", 16));
        ASSERT(node_db_state_set_int(&ndb, "dbbr_zero_row", 555));
        ASSERT(node_db_state_get_int(&ndb, "dbbr_zero_row", &got));
        ASSERT_EQ(got, 555);
        node_db_close(&ndb);
        ASSERT(!ndb.open);
    } TEST_END
    if (ndb.open)
        node_db_close(&ndb);
    if (have_dir)
        dbbr_cleanup_dir(dir);
    return failures;
}

static int dbbr_case_readonly_open_safety(void)
{
    int failures = 0;
    struct node_db ndb;
    struct node_db ro_ndb;
    sqlite3 *ro_db = NULL;
    sqlite3_stmt *stmt = NULL;
    char ro_path[1200] = "";
    char dir[PATH_MAX];
    char db_path[1024], absent_dir[1100], missing_path[1200];
    uint8_t blob[8];
    int64_t seeded = 0;
    bool have_dir =
        test_mkdtemp(dir, sizeof dir, "zclassic23-dbbr-readonly") != NULL;
    memset(&ndb, 0, sizeof ndb);
    memset(&ro_ndb, 0, sizeof ro_ndb);
    memset(blob, 0, sizeof blob);

    TEST_CASE("db boot: read-only open reads, refuses writes, never creates") {
        ASSERT(have_dir);
        ASSERT(snprintf(db_path, sizeof db_path, "%s/node.db", dir) > 0);
        /* seed one durable row through the writable model API */
        ASSERT(node_db_open(&ndb, db_path));
        ASSERT(node_db_state_set_int(&ndb, "dbbr_ro_row", 777));
        ASSERT(node_db_wal_checkpoint(&ndb));
        node_db_close(&ndb);
        ASSERT(!ndb.open);
        /* the shared read-only leaf open: reads answer through the immutable
         * snapshot, writes are refused by the connection itself */
        ASSERT_EQ(zcl_native_node_db_open_readonly(dir, &ro_db, &ro_ndb,
                     ro_path, sizeof ro_path), ZCL_NODE_DB_RO_OK);
        ASSERT(ro_db != NULL);
        ASSERT(ro_ndb.open);
        ASSERT_STR_EQ(ro_path, db_path);
        ASSERT_EQ(sqlite3_prepare_v2(ro_db,
                     "SELECT value FROM node_state WHERE key='dbbr_ro_row'",
                     -1, &stmt, NULL), SQLITE_OK);
        ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_bytes(stmt, 0), 8);
        const void *v = sqlite3_column_blob(stmt, 0);
        ASSERT(v != NULL);
        memcpy(blob, v, 8);
        ASSERT_EQ(sqlite3_finalize(stmt), SQLITE_OK);
        stmt = NULL;
        memcpy(&seeded, blob, 8);
        ASSERT_EQ(seeded, 777);
        int rc = sqlite3_exec(ro_db,
            "INSERT OR REPLACE INTO node_state(key,value)"
            " VALUES('dbbr_ro_write', X'01')", NULL, NULL, NULL);
        ASSERT_EQ(rc & 0xff, SQLITE_READONLY);
        zcl_native_node_db_close_readonly(&ro_db, &ro_ndb);
        ASSERT(ro_db == NULL);
        /* a missing datadir fails closed and creates nothing on disk */
        ASSERT(snprintf(absent_dir, sizeof absent_dir, "%s/absent", dir) > 0);
        ASSERT_EQ(zcl_native_node_db_open_readonly(absent_dir, &ro_db,
                     &ro_ndb, ro_path, sizeof ro_path),
                  ZCL_NODE_DB_RO_ABSENT);
        ASSERT(ro_db == NULL);
        ASSERT(!ro_ndb.open);
        ASSERT(snprintf(missing_path, sizeof missing_path, "%s/node.db",
                        absent_dir) > 0);
        ASSERT(!dbbr_path_exists(missing_path));
        ASSERT(!dbbr_path_exists(absent_dir));
    } TEST_END
    if (stmt)
        sqlite3_finalize(stmt);
    if (ro_db)
        zcl_native_node_db_close_readonly(&ro_db, &ro_ndb);
    if (ndb.open)
        node_db_close(&ndb);
    if (have_dir)
        dbbr_cleanup_dir(dir);
    return failures;
}

/* -- case 5: read-only permissions and uncreatable paths ------------ */

static int dbbr_case_write_open_refused_on_readonly_file(void)
{
    int failures = 0;
    struct node_db ndb;
    uint64_t digest = 0, after = 0;
    int64_t size = 0, after_size = 0, row_a = 0;
    char dir[PATH_MAX];
    char db_path[1024] = "";
    bool have_dir =
        test_mkdtemp(dir, sizeof dir, "zclassic23-dbbr-locked") != NULL;
    memset(&ndb, 0, sizeof ndb);

    TEST_CASE("db boot: READWRITE open on a read-only file fails closed") {
        ASSERT(have_dir);
        ASSERT(snprintf(db_path, sizeof db_path, "%s/node.db", dir) > 0);
        ASSERT(dbbr_seed_durable_row(db_path, &digest));
        ASSERT(dbbr_file_digest(db_path, &digest, &size));
#if !defined(_WIN32)
        if (geteuid() == 0) {
            printf("skipped: uid 0 ignores the permission bits under test\n");
        } else {
            ASSERT_EQ(chmod(db_path, 0400), 0);
            ASSERT(!node_db_open(&ndb, db_path));
            ASSERT(!ndb.open);
            ASSERT(ndb.db == NULL);
            node_db_close(&ndb);
            ASSERT_EQ(chmod(db_path, 0600), 0);
            /* the refusal never touched the file */
            ASSERT(dbbr_file_digest(db_path, &after, &after_size));
            ASSERT_EQ(after, digest);
            /* and the durable row is intact once the bits are restored */
            ASSERT(node_db_open(&ndb, db_path));
            ASSERT(node_db_state_get_int(&ndb, "dbbr_wal_row_a", &row_a));
            ASSERT_EQ(row_a, 4242);
            node_db_close(&ndb);
            ASSERT(!ndb.open);
        }
#else
        printf("skipped on Win32: no POSIX permission bits\n");
#endif
    } TEST_END
    if (ndb.open)
        node_db_close(&ndb);
#if !defined(_WIN32)
    if (db_path[0])
        chmod(db_path, 0600);
#endif
    if (have_dir)
        dbbr_cleanup_dir(dir);
    return failures;
}

static int dbbr_case_uncreatable_path_refused(void)
{
    int failures = 0;
    struct node_db ndb;
    char dir[PATH_MAX];
    char db_path[1100], parent_path[1100];
    bool have_dir =
        test_mkdtemp(dir, sizeof dir, "zclassic23-dbbr-noparent") != NULL;
    memset(&ndb, 0, sizeof ndb);

    TEST_CASE("db boot: uncreatable parent path fails closed with no side effects") {
        ASSERT(have_dir);
        ASSERT(snprintf(db_path, sizeof db_path,
                        "%s/no_such_parent/sub/node.db", dir) > 0);
        ASSERT(!node_db_open(&ndb, db_path));
        ASSERT(!ndb.open);
        ASSERT(ndb.db == NULL);
        node_db_close(&ndb);
        ASSERT(!ndb.open);
        /* nothing was created: no database, and not even the missing parent */
        ASSERT(!dbbr_path_exists(db_path));
        ASSERT(snprintf(parent_path, sizeof parent_path, "%s/no_such_parent",
                        dir) > 0);
        ASSERT(!dbbr_path_exists(parent_path));
    } TEST_END
    if (ndb.open)
        node_db_close(&ndb);
    if (have_dir)
        dbbr_cleanup_dir(dir);
    return failures;
}

int test_db_boot_resilience(void)
{
    int failures = 0;
    failures += dbbr_case_warm_node_roundtrip();
    failures += dbbr_case_warm_mesh_roundtrip();
    failures += dbbr_case_corrupt_header_refused();
    failures += dbbr_case_corrupt_mesh_refused();
    failures += dbbr_case_wal_partial_header_refused();
    failures += dbbr_case_wal_garbage_bytes_refused();
    failures += dbbr_case_wal_committed_frames_refused();
    failures += dbbr_case_zero_byte_fresh();
    failures += dbbr_case_readonly_open_safety();
    failures += dbbr_case_write_open_refused_on_readonly_file();
    failures += dbbr_case_uncreatable_path_refused();
    return failures;
}
