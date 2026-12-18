/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Test-suite core: assertion macros, temp-directory helpers, and the group
 * entry-point declarations. Includes NO node header, so editing a node header
 * never invalidates a test translation unit that only needs this file.
 *
 * Node-typed shared fixtures live in the facets beside it:
 *   test/block_fixtures.h      — test_block_copy (needs struct block)
 *   test/wallet_view_fixture.h — DEFINE_WALLET_VIEW_CLIENT
 * test/test_helpers.h remains the umbrella over this file, both facets, and
 * the node headers the unconverted test files still rely on transitively. */

#ifndef TEST_CORE_H
#define TEST_CORE_H

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <limits.h>
#include <sys/time.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <sys/un.h>
#endif
#include <sqlite3.h>
#include <dirent.h>
#include <unistd.h>
#include <errno.h>
#include "platform/file_metadata.h"
#if defined(_WIN32)
#include <direct.h>
/* Not every Windows CRT header set declares mkdtemp (the compiler that grades
 * this file from a Linux host has an older set). The shim owns the one
 * in-place implementation; test TUs get it force-included, and the node TUs
 * that reach this header through test_helpers.h get it here (idempotent). */
#include "windows_compat.h"
#endif

/* Only ever used through a pointer here — the definition stays in
 * consensus/params.h for the callers that fill one in. */
struct consensus_params;

#if !defined(_WIN32)
/* Do not follow the parent leaf or trust a directory writable by others. */
static inline bool test_tmpfs_parent_stat_safe(const struct stat *st, uid_t uid)
{
    return S_ISDIR(st->st_mode) && st->st_uid == uid && !(st->st_mode & 0022);
}

static inline bool test_tmpfs_parent_safe(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0 && test_tmpfs_parent_stat_safe(&st, geteuid());
}
#endif

#if defined(__linux__)
#include <sys/vfs.h>

/* Zero available blocks is definitive only when a filesystem reports a
 * finite block count. Do not interpret an unbounded inode count as full. */
static inline bool test_tmpfs_space_available(const struct statfs *fs)
{
    return fs->f_blocks == 0 || fs->f_bavail != 0;
}

static inline bool test_tmpfs_path_has_space(const char *path)
{
    struct statfs fs;
    return statfs(path, &fs) == 0 && test_tmpfs_space_available(&fs);
}

static inline bool test_tmpfs_size_at(const char *path, uint64_t *bytes, bool is_child);

static inline bool test_tmpfs_size_child(const char *path, const char *name,
                                         uint64_t *bytes)
{
    char child[PATH_MAX];
    int n = snprintf(child, sizeof(child), "%s/%s", path, name);
    return n >= 0 && (size_t)n < sizeof(child) &&
           test_tmpfs_size_at(child, bytes, true);
}

/* Another group may delete a child between readdir and lstat/opendir; for a
 * child (is_child) that vanished entry counts as zero bytes, not as an
 * unavailable usage. The root itself missing is still a refusal. */
static inline bool test_tmpfs_size_at(const char *path, uint64_t *bytes, bool is_child)
{
    struct stat st;
    if (lstat(path, &st) != 0) return is_child && errno == ENOENT;
    if (st.st_blocks > 0) {
        uint64_t blocks = (uint64_t)st.st_blocks;
        if (blocks > (UINT64_MAX - *bytes) / 512) return false;
        *bytes += blocks * 512;
    }
    if (!S_ISDIR(st.st_mode)) return true;
    DIR *dir = opendir(path);
    if (!dir) return is_child && errno == ENOENT;
    bool ok = true;
    struct dirent *entry;
    for (;;) {
        errno = 0;
        entry = readdir(dir);
        if (!entry) { if (errno) ok = false; break; }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        if (!test_tmpfs_size_child(path, entry->d_name, bytes)) {
            ok = false;
            break;
        }
    }
    if (closedir(dir) != 0) ok = false;
    return ok;
}

static inline void test_tmpfs_guard(void)
{
    const char *root = getenv("ZCL_TEST_TMPROOT");
    const char *active = getenv("ZCL_TEST_TMPFS_ACTIVE");
    if (!root || !*root || !active || strcmp(active, root)) return;
    uint64_t limit = UINT64_C(2048) * 1024 * 1024;
    const char *max = getenv("ZCL_TEST_TMPFS_MAX_MB");
    if (max && *max) {
        char *end;
        errno = 0;
        unsigned long long mb = strtoull(max, &end, 10);
        if (!errno && !*end && max[0] != '-' && mb <= UINT64_MAX / (1024 * 1024))
            limit = (uint64_t)mb * 1024 * 1024;
    }
    uint64_t bytes = 0;
    if (!test_tmpfs_path_has_space(root) ||
        !test_tmpfs_size_at(root, &bytes, false) || bytes >= limit) {
        fprintf(stderr, "test_parallel: tmpfs limit reached or usage unavailable; using test-tmp for new fixtures\n");
        (void)unsetenv("ZCL_TEST_TMPROOT");
        (void)unsetenv("ZCL_TEST_TMPFS_ACTIVE");
    }
}
#endif

/* Inspect the final component without resolving any filesystem path. */
static inline bool test_cleanup_leaf_valid(const char *normalized, int n)
{
    const char *leaf = normalized;
    for (const char *p = normalized; *p; ++p) {
        if (*p == '/'
#if defined(_WIN32)
            || *p == '\\' || *p == ':'
#endif
            ) leaf = p + 1;
    }
    return n != 0 && strcmp(leaf, ".") && strcmp(leaf, "..") &&
        !(n == 2 && normalized[1] == ':');
}

/* Normalize the final component before classifying its static link shape.
 * Ancestor links and concurrent pathname swaps are not qualified here. */
static inline bool test_cleanup_path(const char *path, char normalized[768])
{
    if (!path || !path[0]) { errno = EINVAL; return false; }
    /* Owned fixture cleanup excludes UNC, device and extended namespaces. */
    if ((path[0] == '/' || path[0] == '\\') &&
        (path[1] == '/' || path[1] == '\\')) {
        errno = EINVAL;
        return false;
    }
    int n = snprintf(normalized, 768, "%s", path);
    if (n < 0 || n >= 768) { errno = ENAMETOOLONG; return false; }
    while (n > 0 && (normalized[n - 1] == '/'
#if defined(_WIN32)
                     || normalized[n - 1] == '\\'
#endif
                     ))
        normalized[--n] = '\0';
    /* A drive-only Windows path names its current directory, not a leaf. */
    if (!test_cleanup_leaf_valid(normalized, n)) {
        errno = EINVAL;
        return false;
    }
    return true;
}

/* Flat owned-temp cleanup, also used by production sim fixtures. Keep this
 * header-only: production does not link tests/harness/src/test_helpers.c. */
static inline void test_cleanup_tmpdir(const char *path)
{
    char normalized[768];
    if (!test_cleanup_path(path, normalized)) return;
    enum platform_file_shape shape = platform_file_shape_read(normalized);
    if (shape == PLATFORM_FILE_SHAPE_SYMLINK) {
#if !defined(_WIN32)
        if (unlink(normalized) != 0)
            fprintf(stderr, "test flat cleanup unlink failed: %s\n", strerror(errno));
#endif
        /* Windows reparse points refuse; never enumerate their referent. */
        return;
    }
    if (shape != PLATFORM_FILE_SHAPE_OTHER) return;
    DIR *d = opendir(normalized);
    if (!d) return;
    struct dirent *ent;
    char child[768];
    while ((ent = readdir(d)) != NULL) {
        if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
        int n = snprintf(child, sizeof(child), "%s/%s", normalized, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(child)) {
            fprintf(stderr, "test flat cleanup path truncated\n");
            break;
        }
        if (unlink(child) != 0)
            fprintf(stderr, "test flat cleanup unlink failed: %s\n", strerror(errno));
    }
    if (closedir(d) != 0)
        fprintf(stderr, "test flat cleanup closedir failed: %s\n", strerror(errno));
    if (rmdir(normalized) != 0)
        fprintf(stderr, "test flat cleanup rmdir failed: %s\n", strerror(errno));
}

/* Write the fixture root into root: ZCL_TEST_TMPROOT when set (POSIX only;
 * the test runner points it at a per-worktree 0700 directory on tmpfs so
 * fixture and sqlite fsync traffic stays off the shared disk journal), else
 * "<cwd>/test-tmp". Returns the length, or -1 when the environment root is
 * not an absolute path, the cwd is unknown, or it does not fit. An invalid
 * environment root is never silently replaced by the cwd one. */
static inline int test_fmt_tmproot(char *root, size_t n)
{
#if defined(__linux__)
    test_tmpfs_guard();
#endif
#if !defined(_WIN32)
    const char *env = getenv("ZCL_TEST_TMPROOT");
    if (env && env[0]) {
        if (env[0] != '/') return -1;
        int w = snprintf(root, n, "%s", env);
        return (w < 0 || (size_t)w >= n) ? -1 : w;
    }
#endif
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd))) return -1;
    int w = snprintf(root, n, "%s/test-tmp", cwd);
    return (w < 0 || (size_t)w >= n) ? -1 : w;
}

/* Build "<cwd>/test-tmp/<prefix>_<pid>_<tag>" into buf (snprintf-only, no
 * directory creation). Shared by the per-stage *_tmpdir helpers.
 *
 * Absolute, not "./test-tmp/...": platform_private_path_resolve() refuses any
 * parent that is not absolute (platform/modules/platform/src/private_file.c), so every
 * production atomic write a fixture drives through this directory fails with
 * "destination parent is not a safe real directory" while the path is spelled
 * relatively. It names the same directory either way — cwd is the repo root
 * the suite already creates ./test-tmp under — so only the spelling changes. */
static inline void test_fmt_tmpdir(char *buf, size_t n,
                                   const char *prefix, const char *tag)
{
    char root[PATH_MAX];
    int wrote = test_fmt_tmproot(root, sizeof(root)) >= 0
                    ? snprintf(buf, n, "%s/%s_%d_%s", root, prefix,
                               (int)getpid(), tag)
                    : -1;
    /* A truncated tmpdir aliases two fixtures onto one path, or names a parent
     * that does not exist. Either way the group's assertions stop meaning
     * anything, so name the short caller and stop rather than grade it. */
    if (wrote < 0 || (size_t)wrote >= n) {
        fprintf(stderr, "test_fmt_tmpdir: no absolute path for %s_%s in a "
                        "%zu-byte buffer\n", prefix, tag, n);
        abort();
    }
}

/* Ensure "test-tmp" exists under the process cwd (the repo root every test
 * group runs from). 0700: a fixture directory it seeds stands in for a
 * datadir, and platform_private_directory_ensure() refuses any parent that
 * is not exactly 0700 — see the note on test_make_tmpdir's leaf below.
 * Returns false only when the directory could not be created AND does not
 * already exist. */
static inline bool test_ensure_tmproot(void)
{
#if !defined(_WIN32)
    const char *env = getenv("ZCL_TEST_TMPROOT");
    if (env && env[0]) {
        /* Environment root: absolute, a real directory (never a symlink,
         * production refuses symlinked datadirs), ours, exactly 0700. A
         * missing leaf is created 0700 (the parent must already exist); any
         * other state fails closed rather than falling back to the cwd. */
        struct stat st;
        if (env[0] != '/') return false;
        if (lstat(env, &st) != 0) {
            if (errno != ENOENT || mkdir(env, 0700) != 0) return false;
            if (lstat(env, &st) != 0) return false;
        }
        return S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
               (st.st_mode & 07777) == 0700;
    }
#endif
#if defined(_WIN32)
    /* Use the CRT spelling directly; the test shim maps POSIX mkdir(path,
     * mode) to this one-argument function. */
    if (_mkdir("test-tmp") == 0) return true;
#else
    if (mkdir("test-tmp", 0700) == 0) return true;
#endif
    return errno == EEXIST;
}

/* Format "<cwd>/test-tmp/<prefix>_XXXXXX" into buf, create test-tmp if
 * absent, then mkdtemp() it in place. This is the ONE place a harness
 * fixture should mint a fresh temp directory: never a bare "/tmp/..."
 * template, which piles up in the shared system /tmp across aborted runs
 * instead of living (and getting cleaned) under the repo's own test-tmp/.
 * Returns the mkdtemp() result: buf on success, NULL on failure. */
static inline char *test_mkdtemp(char *buf, size_t n, const char *prefix)
{
    char root[PATH_MAX];
    int wrote = test_fmt_tmproot(root, sizeof(root)) >= 0
                    ? snprintf(buf, n, "%s/%s_XXXXXX", root, prefix)
                    : -1;
    if (wrote < 0 || (size_t)wrote >= n) {
        fprintf(stderr, "test_mkdtemp: no absolute path for %s in a "
                        "%zu-byte buffer\n", prefix, n);
        abort();
    }
    if (!test_ensure_tmproot()) return NULL;
    return mkdtemp(buf);
}

/* Sibling of test_mkdtemp for a plain-file fixture: formats the same
 * "<cwd>/test-tmp/<prefix>_XXXXXX" template, ensures test-tmp exists, then
 * mkstemp()s it in place. Returns the open fd, or -1 on failure. */
static inline int test_mkstemp(char *buf, size_t n, const char *prefix)
{
    char root[PATH_MAX];
    int wrote = test_fmt_tmproot(root, sizeof(root)) >= 0
                    ? snprintf(buf, n, "%s/%s_XXXXXX", root, prefix)
                    : -1;
    if (wrote < 0 || (size_t)wrote >= n) {
        fprintf(stderr, "test_mkstemp: no absolute path for %s in a "
                        "%zu-byte buffer\n", prefix, n);
        abort();
    }
    if (!test_ensure_tmproot()) return -1;
    return mkstemp(buf);
}

/* AF_UNIX caps a bound path below sizeof(sun_path); agent_broker_listen()
 * refuses a longer one outright. Windows uses the same 108-byte limit. */
#if defined(_WIN32)
#define TEST_SUN_PATH_BYTES 108
#else
#define TEST_SUN_PATH_BYTES sizeof(((struct sockaddr_un *)0)->sun_path)
#endif

/* Format "<root>/<prefix>_XXXXXX" into buf only when that directory, plus
 * "/<leaf>" of leaf_len bytes, still fits the socket path limit. */
static inline bool test_sockdir_format(char *buf, size_t n, const char *root,
                                       const char *prefix, size_t leaf_len)
{
    int w = snprintf(buf, n, "%s/%s_XXXXXX", root, prefix);
    return w > 0 && (size_t)w < n &&
           (size_t)w + 1 + leaf_len < TEST_SUN_PATH_BYTES;
}

/* Make a fresh 0700 directory for a socket whose leaf is leaf_len bytes.
 * It goes under the normal test tmp root when "<dir>/<leaf>" fits, else under
 * /dev/shm (the harness's own short tmpfs scratch; the lint gate forbids a
 * bare /tmp fixture literal). Returns buf on success, NULL when no root fits
 * or mkdtemp fails. A too-long path is never truncated, and an invalid
 * ZCL_TEST_TMPROOT is never replaced by the short root. */
static inline char *test_mksockdir(char *buf, size_t n, const char *prefix,
                                   size_t leaf_len)
{
    char root[PATH_MAX];
    if (test_fmt_tmproot(root, sizeof(root)) < 0) return NULL;
    if (test_sockdir_format(buf, n, root, prefix, leaf_len)) {
        if (!test_ensure_tmproot()) return NULL;
        return mkdtemp(buf);
    }
    if (test_sockdir_format(buf, n, "/dev/shm", prefix, leaf_len) &&
        mkdtemp(buf))
        return buf;
#if defined(__APPLE__)
    /* macOS has no /dev/shm. Its per-user temp directory (a short
     * /var/folders path) is the equivalent short scratch root; the
     * lint-visible bare /tmp literal is not used. */
    char user_tmp[PATH_MAX];
    size_t len = confstr(_CS_DARWIN_USER_TEMP_DIR, user_tmp, sizeof(user_tmp));
    if (len == 0 || len > sizeof(user_tmp)) return NULL;
    while (len > 1 && user_tmp[len - 2] == '/') user_tmp[--len - 1] = '\0';
    if (user_tmp[0] != '/') return NULL;
    if (test_sockdir_format(buf, n, user_tmp, prefix, leaf_len))
        return mkdtemp(buf);
#endif
    return NULL;
}

/* Shared helper functions */
FILE *zcl_test_tmpfile(void);
#if !defined(_WIN32) && !defined(ZCL_TEST_TMPFILE_IMPL)
#if defined(ZCL_TESTING)
#define tmpfile() zcl_test_tmpfile()
#endif
#endif
int test_soak_runner(void);
int check_hex(const unsigned char *data, size_t len, const char *expected);
void test_hex_to_bytes(const char *hex, uint8_t *out, int len);
void test_hex_to_bytes_rev(const char *hex, uint8_t *out, int len);

/* Recursively delete a directory tree via system("rm -rf ..."). No-op
 * for NULL/empty input. */
void test_rm_rf(const char *dir);

/* Recursively delete a directory tree in pure C (opendir/unlink/rmdir).
 * Returns the rmdir/unlink result of the top-level path. */
int test_rm_rf_recursive(const char *path);

/* Remove this process's /dev/shm fixtures: every entry named exactly
 * "<prefix><pid>" or "<prefix><pid>_<tag>". Matching the pid as a whole
 * token keeps pid 12 from reaping pid 123's live tree. Callers run it at the
 * end of the group entry, after every case has ended (pass or fail). It
 * matches only the calling pid: a fixture created by a forked child under
 * the child's pid is not reaped by this call. */
static inline void test_shm_reap_own(const char *prefix)
{
#if !defined(_WIN32)
    char want[128];
    int wrote = snprintf(want, sizeof(want), "%s%d", prefix, (int)getpid());
    if (wrote <= 0 || (size_t)wrote >= sizeof(want)) return;
    DIR *d = opendir("/dev/shm");
    if (!d) return;
    size_t wl = strlen(want);
    for (struct dirent *e = readdir(d); e; e = readdir(d)) {
        if (strncmp(e->d_name, want, wl) != 0) continue;
        if (e->d_name[wl] != '\0' && e->d_name[wl] != '_') continue;
        char path[320];
        if (snprintf(path, sizeof(path), "/dev/shm/%s", e->d_name) > 0)
            (void)test_rm_rf_recursive(path);
    }
    (void)closedir(d);
#else
    (void)prefix;
#endif
}

/* Build "<cwd>/test-tmp/<prefix>_<pid>_<tag>" into buf, clean any stale
 * directory at that path, then mkdir test-tmp and the dir itself. */
void test_make_tmpdir(char *buf, size_t n, const char *prefix,
                      const char *tag);
/* Absolutize a fixture path against the process cwd — for paths that
 * cross the absolute-only platform_private_* destination seam. */
bool test_abs_path(const char *path, char *abs, size_t n);
/* RLIMIT_DATA, in MiB, for an executor child that is a fork of this test
 * image: `budget_mb` ABOVE the data the image has already committed
 * (VmData — the test binary's own .bss is ~900 MiB). A bare cap below that
 * leaves the child unable to map a single new page, so whether its
 * allocations succeed depends on the free heap it inherited through fork,
 * which varies with load. Without /proc the result is the bare budget. */
long long test_forked_exec_data_mb(long long budget_mb);

/* Failure flight recorder (test_helpers.c). TEST/TEST_CASE clear it; an
 * ASSERT failure prints what was noted, once, between
 * "--- evidence <file>:<line> ---" and "--- end evidence ---"; a pass prints
 * nothing. The record is capped at TEST_EVIDENCE_CAP bytes, keeping the head
 * and the tail. test_note: one formatted line (cut at ~1 KiB).
 * test_note_bytes: a labelled buffer, escaped, head+tail kept when long.
 * test_note_child: a child's exit status (negative: spawn/timeout failure)
 * and its captured output. test_note_response_body: the reply captured into
 * the caller's buffer. NULL or empty notes nothing. */
#define TEST_EVIDENCE_CAP 4096
void test_evidence_reset(void);
int test_case_begin(const char *name);
void test_case_summary(void);
#if defined(ZCL_TESTING)
void test_case_filter_seam(const char *filter);
void test_case_counts(unsigned *ran, unsigned *skipped);
#endif
void test_note(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void test_note_bytes(const char *label, const void *buf, size_t len);
void test_note_child(const char *label, int rc, const char *out);
void test_note_response_body(const void *body, size_t cap);

/* Last observed bytes of a merged child stream; not necessarily the final
 * child output unless the caller independently observed EOF. */
#define TEST_CHILD_MERGED_TAIL 512u
struct test_child_merged {
    unsigned char tail[TEST_CHILD_MERGED_TAIL];
    size_t len;
    uint64_t observed;
};
void test_child_merged_add(struct test_child_merged *capture, const void *bytes, size_t len);
void test_child_merged_note(const struct test_child_merged *capture, bool safe_bytes);
void test_evidence_dump(const char *file, int line);
size_t test_evidence_render(char *out, size_t cap, const char *file, int line);

/* Build the smallest exact bounded replay fixture (genesis only) and publish
 * shielded completeness through the production atomic completion API. */
bool test_complete_genesis_shielded_replay(sqlite3 *db);

/* Zero a consensus_params and set powLimit to all-ones (trivially-easy
 * target) for deterministic PoW in tests. */
void test_make_easy_consensus_params(struct consensus_params *p);

/* Build "<dir>/event_log.dat" and "<dir>/<name>_projection.db". */
void test_projection_paths(const char *dir, const char *name,
                           char *elog, size_t elog_n,
                           char *proj, size_t proj_n);

/* Reset process-global singletons that leak across groups in the
 * single-process monolith (test_zcl). Call at the TOP of any group whose
 * assertions read shared global state. See test_helpers.c for the rationale. */
void test_reset_shared_globals(void);

/* ── Windows child-process arm for fork-based tests ───────────────────────
 * Several tests fork() a child to prove a cross-PROCESS property (a second
 * process cannot take a live SQLite owner lease, a kill -9 mid-write leaves
 * the store recoverable, ...). Native Windows has no fork(). The port
 * re-executes the suite binary itself with two environment variables set:
 *
 *   ZCL_TEST_FORK_GROUP=<canonical group name, e.g. test_sqlite>
 *   ZCL_TEST_FORK_ROLE=<which child body to run>
 *
 * test_parallel.c's main() dispatches on those variables before any suite
 * machinery (single process layer, so a hard kill lands on the process doing
 * the work), runs the same chain_params/ecc/event setup the forked POSIX
 * child would have inherited, then calls the group entry, which MUST branch
 * on the role and execute only the child body. The suite exits 0 when the
 * body reports no failures.
 *
 * test_spawn_self_with_role() returns the child HANDLE (as void*), or NULL
 * with a diagnostic on stderr. The child's stdout/stderr are captured to
 * log_path. test_self_child_wait() blocks, closes the handle, and returns the
 * exit code (or -1 on harness error). test_self_child_kill() is the
 * TerminateProcess analogue of kill(pid, SIGKILL) for the kill9-recovery
 * tests. */
#if defined(_WIN32)
void *test_spawn_self_with_role(const char *group, const char *role,
                                const char *log_path);
int test_self_child_wait(void *handle);
void test_self_child_kill(void *handle);
/* fork()+execvp()+waitpid() analogue for test fixtures that drive external
 * tools (cc, fixture binaries). Runs argv synchronously — CreateProcess
 * searches PATH when the program is named without a directory, as execvp
 * does — and returns the exit code, or -1 on harness error. */
int test_spawn_argv_wait(const char *const argv[]);
/* fork()+execve()+pipe-capture analogue: runs argv synchronously with a
 * full custom environment (envp = "KEY=VALUE" strings, NULL to inherit),
 * captures stdout+stderr into out (NUL-terminated, truncated to cap), and
 * returns the child's exit code or -1 on harness error. */
int test_spawn_capture_env(const char *const argv[],
                           const char *const envp[],
                           char *out, size_t cap);
/* Byte evidence is opt-in only for caller-verified public fixture output. */
int test_spawn_capture_env_public(const char *const argv[],
                                  const char *const envp[], char *out, size_t cap);
/* Daemon-mode analogue of test_spawn_capture_env for a child that never
 * exits on its own: accumulates combined stdout+stderr until EVERY string
 * in needles is present or max_ms elapses, then TerminateProcess()es the
 * child (the SIGKILL analogue) and reaps it. Returns true iff all needles
 * appeared. */
bool test_spawn_capture_kill(const char *const argv[],
                             const char *const envp[],
                             const char *const *needles, int max_ms,
                             char *out, size_t cap);
#endif
/* True when every string in the NULL-terminated `needles` array occurs in
 * `out`. */
bool test_out_has_all_needles(const char *out, const char *const *needles);

/* Test group functions — each returns failure count */
int test_crypto(void);
int test_crypto_registry(void);
int test_encoding(void);
int test_sapling(void);
int test_script(void);
int test_chain(void);
int test_sqlite(void);
int test_keys(void);
int test_mempool(void);
int test_accept_to_mempool(void);
int test_wallet_private_relay(void);
int test_wallet_private_hold_db_proof(void);
int test_rpc(void);
int test_transaction(void);
int test_net(void);
/* ops.host.gc — the host janitor over dev-proof worktree pools. */
int test_host_gc(void);
int test_host_build(void);
int test_legacy_seed(void);
int test_ops_release_sign(void);
int test_ops_slot_install(void);
int release_threshold_suite(void);
int test_ops_slot_activate(void);
int test_ops_node_restart(void);
int test_netbase_split_host_port(void);
int test_nat_route_dump(void);
int test_peer_strategy_worker(void);
int test_activerecord(void);
int test_activerecord_query_builder(void);
int test_sapling_crypto(void);
int test_groth16_msm_parity(void);
int test_bls12_381_fp_addsub_parity(void);
int test_bls12_381_final_exp_parity(void);
int test_bls12_381_shared_miller(void);
int test_bls12_381_subgroup_parity(void);
int test_groth16_r1cs_oracle(void);
int test_native_spend_proof(void);
int test_sapling_tree(void);
int test_sapling_ckpt_persist(void);
int test_shutdown_marker(void);
int test_bn254(void);
int test_merkle_tree(void);
int test_merkle_malleability(void);
int test_slp(void);
int test_models(void);
int test_utxo_count_gauge(void);
int test_core(void);
int test_json(void);
int test_engine(void);
int test_validation(void);
int test_wallet(void);
int test_primitives(void);
int test_bloom(void);
int test_fingerprint(void);
int test_compact_blocks(void);
int test_dandelion(void);
int dandelion_mutation_gap_tests(void);
int test_addrman_rebalance(void);
int test_addrman_eclipse(void);
int test_coins(void);
int test_chainstate_legacy_reader(void);
int test_importblockindex_roundtrip(void);
int test_importblockindex_cli_dispatch(void);
int test_chainstate_sapling_anchor(void);
int test_utxo_import_pipeline(void);
int test_ccoins_decoder_kat(void);
int test_coins_record_codec(void);
int test_storage_coins_utxo(void);
int test_blob_read_bounds(void);
int test_boot_snapshot_drop_bodiless(void);
int test_tor(void);
int test_game(void);
int test_wordfreq(void);
int test_store(void);
int test_store_listing(void);
int test_store_buyer(void);
int test_store_transparent_pay(void);
int test_blog(void);
int test_robustness(void);
int test_api(void);
int test_explorer(void);
int test_explorer_rpc_call(void);
int test_explorer_index(void);
int test_zslp_ledger_saturation(void);
int test_explorer_index_unwind(void);
int explorer_unwind_catalog_suite(void);
int explorer_unwind_random_suite(void);
int test_mining(void);
int test_utxo_commitment(void);
int test_mmr(void);
int test_mmb(void);
int test_flyclient(void);
int test_scan_util(void);
int test_event(void);
int test_download(void);
int test_consensus(void);
int test_connman_addnode_fallback(void);
int test_peer_eviction(void);
int test_net_bootstrap(void);
int test_policy(void);
int test_wallet_view(void);
int test_fast_sync(void);
int test_fast_sync_coins_export(void);
int test_fast_sync_coins_artifact(void);
int test_block_scan(void);
int test_node_health_service(void);
int test_chain_state_repo(void);
int test_chain_evidence_controller(void);
int test_chain_evidence_live_advance(void);
int test_genesis_walk_earn_evidence(void);
int test_long_op(void);
int test_agent_copy_prove(void);
int test_agent_test(void);
int test_source_identity_authority(void);
int test_recovery_policy(void);
int test_crash_recovery(void);
int test_zcl_rpc(void);
int test_oracle_policy(void);
int test_quorum_oracle(void);
int test_db_txn(void);
int test_model_fields(void);
int test_sync_service(void);
int test_node_db_catchup_service(void);
int test_node_db_projection_heal(void);
int test_wallet_witness_advance(void);
int test_catchup_lifecycle_service(void);
int test_sync_state_fsm(void);
int test_heartbeat(void);
int test_memory_pressure(void);
int test_zmath(void);
int test_block_source_policy(void);
int test_block_source_policy_status_json(void);
int test_snapshot_sync_service(void);
int test_snapshot_serve_loopback(void);
int test_block_swarm_loopback(void);
int test_file_controller(void);
int test_file_ops(void);
int test_integrity(void);
int test_rolling_anchor_service(void);
int test_protocols(void);
int test_chain_restore_planner(void);
int test_chain_restore_service(void);
int test_chain_activation_controller(void);
int test_hotswap_loader(void);
int test_hotswap_simnet(void);
int test_hotswap_module(void);
int test_hotswap_module_v2(void);
int test_hotswap_policy_module(void);
int test_hotswap_service_registry(void);
int test_dev_platform(void);
int test_command_registry_catalog(void);
int test_command_registry_latency(void);
int test_metaverse_agent_broker(void);
int test_metaverse_broker_authority(void);
int test_metaverse_broker_idempotency(void);
int test_status_readiness_truth(void);
int test_native_api_contract(void);
int test_leaf_smoke(void);
int test_path_util(void);
int test_compiler_diag(void);
int test_source_edits(void);
bool native_contract_single_result(const char *wire);
int test_metric_alerts(void);
int test_db_validators(void);
int test_peer_scoring(void);
int test_peer_bandwidth(void);
int test_peer_lifecycle(void);
int test_peer_identity_hostkey(void);
int test_secrets_hygiene(void);
int test_block_index_integrity(void);
int test_block_map_grow_phashblock(void);
int test_block_successor(void);
int test_key_hostile_wif(void);
/* Subsection 5/6 finish-drive: defensive + consensus unit-test gaps. */
int test_block_locator_bounds(void);
int test_block_map_grow_collision(void);
int test_block_map_keyless(void);
int test_connect_node_locked(void);
int test_stream_read_no_overflow(void);
int test_transaction_deserialize_count_amplification(void);
int test_block_deserialize_txcount_amplification(void);
int test_fast_sync_serve_chunk_db_clamps(void);
int test_connman_node_count_locked(void);
int test_fees_oom(void);
int test_fees_oom_inject(void);
int test_multisig_consensus_branches(void);
int test_parse_script_oversize_hex(void);
int test_script_num_minimal_encoding(void);
/* Subsection 3 finish-drive: crypto KAT + consensus regression-seal tests. */
int test_domain_consensus_pow_seal_matrix(void);
int test_domain_consensus_pow_seal_powlimit_floor(void);
int test_domain_consensus_pow_seal_malformed_paths(void);
int test_domain_consensus_pow_seal_deterministic(void);
int test_checkpoints_progress_boundary_crossover(void);
int test_checkpoints_progress_zero_defenses(void);
int test_checkpoints_progress_sigcheck_factor(void);
int test_checkpoints_progress_regression_seal(void);
int test_equihash_null_guards(void);
int test_equihash_solution_size_demux(void);
int test_equihash_blake2b_state_seal(void);
int test_equihash_serialization_matches_independent_rebuild(void);
int test_equihash_legacy_wrapper_regression_seal(void);
int test_coins_amount_codec_roundtrip(void);
int test_coins_amount_codec_boundary_exponents(void);
int test_coins_amount_codec_digit_preservation(void);
int test_coins_amount_codec_regression_seal(void);
int test_hkdf_sha256_rfc5869(void);
int test_hkdf_sha3_256(void);
int test_x25519_safe(void);
int test_noise_nk_handshake(void);
int test_noise_xx_handshake(void);
int test_noise_xxhfs_handshake(void);
int test_session_transport(void);
int test_noise_transport_parity(void);
int test_hmac_sha512_kat_rfc4231_jefe(void);
int test_hmac_sha512_kat_oversized_key(void);
int test_hmac_sha512_empty_message(void);
int test_hmac_sha512_multiblock_stateful_write(void);
int test_hmac_sha512_key_len_128_boundary(void);
int test_pbkdf2_sha512_rfc_vector(void);
int test_pbkdf2_sha512_multiblock(void);
int test_pbkdf2_sha512_high_iterations(void);
int test_pbkdf2_sha512_empty_inputs(void);
int test_pbkdf2_sha512_one_byte_output(void);
/* Drive 4 finish-drive: sapling/script/wallet pedantic regression tests. */
int test_sapling_address_hash_fields(void);
int test_sprout_address_hash_fields(void);
int test_sapling_sprout_hash_idempotence_and_distinct(void);
int test_sprout_spending_key_viewing_key(void);
int test_note_encryption_kdf_domain_separation(void);
int test_note_encryption_prf_ock_known_answer(void);
int test_note_encryption_sapling_kdf_arg_order_distinct(void);
int test_note_encryption_sapling_kdf_avalanche(void);
int test_note_encryption_sapling_kdf_known_answer(void);
int test_note_encryption_sprout_kdf_avalanche(void);
int test_note_encryption_sprout_kdf_known_answer(void);
int test_note_encryption_sprout_kdf_nonce_sweep(void);
int test_zip32_default_diversifier_deterministic(void);
int test_zip32_default_diversifier_is_ff1_of_settled_index(void);
int test_zip32_diversifier_advances_index_in_place(void);
int test_zip32_diversifier_distinct_keys_distinct_output(void);
int test_zip32_diversifier_index_boundaries(void);
int test_zip32_diversifier_skips_invalid_indices(void);
int test_zip32_ff1_radix2_deterministic(void);
int test_script_interp_altstack_conditional(void);
int test_script_interp_op2rot_order(void);
int test_script_interp_oppick_bounds(void);
int test_script_interp_oproll_semantics(void);
int test_script_interp_optuck_insert(void);
int test_script_interp_overflow_boundary(void);
int test_wallet_backup(void);
int test_wallet_restore(void);
int test_wallet_destruction_drill(void);
int test_log_json(void);
int test_http_middleware(void);
int test_rpc_timeout(void);
int test_rpc_metrics(void);
int test_wallet_keystore(void);
int test_wallet_sqlite_enc(void);
int test_wallet_lock_shielded(void);
int test_wallet_diversified_receive(void);
int test_simnet_wallet_diversified_send(void);
int test_disk_monitor(void);
int test_binary_staleness(void);
int test_binary_ab_fallback(void);
int test_db_maintenance(void);
int test_mempool_limits(void);
int test_addrman_integrity(void);
int test_anchor_peers(void);
int test_zdir_selection(void);
int test_ibd_throttle(void);
int test_consensus_reject_events(void);
int test_consensus_reject_index(void);
int test_blocker_history(void);
int test_chain_rollback(void);
int test_alerts(void);
int test_ws_events(void);
int test_trace(void);
int test_phgr13_fix(void);
int test_sprout_phgr13_kat(void);
int test_sprout_groth16_kat(void);
int test_transaction_wire_evidence(void);
int test_rescanwitnesses_diverge_guard(void);
int test_gap_fill_frontier_window(void);
int test_snark_kat(void);
int test_bls12_381_adversarial(void);
int test_verify_bench_selftest(void);
int test_crypto_perf_selftest(void);
int test_unclean_shutdown_advance(void);
int test_cookie_rotation(void);
int test_reorg_safety(void);
int test_invalidateblock(void);
int test_most_work_selector(void);
int test_reorg_parity(void);
int test_stage_reorg_unwind_parity(void);
int test_coins_wipe_rebuild_reorg(void);
int test_coins_applied_frontier(void);
int test_utxo_apply_value_balance(void);
int test_utxo_apply_unspendable(void);
int test_reducer_ingest_e2e(void);
int test_reducer_step_drain_harness(void);
int test_reducer_ondemand_genesis_seed(void);
int test_mint_fold_livelock(void);
int test_mint_anchor_fresh_datadir(void);
int test_boot_matrix(void);
int test_reducer_drain_spin_contract(void);
int test_stage_reducer_unwedge(void);
int test_stage_repair_coin_backfill(void);
int test_reducer_frontier_reconcile_light(void);
int test_connect_block_self_write(void);
int test_simnet(void);
int test_simnet_cluster(void);
int test_simnet_cluster_reorg(void);
int test_simnet_wire(void);
int test_simnet_wire_ibd(void);
int test_simnet_wire_peer_malformed_frame(void);
int test_simnet_wire_peer_bad_handshake(void);
int test_simnet_wire_garbage_after_verack(void);
int test_simnet_wire_peer_flood(void);
int test_simnet_wire_peer_slowloris(void);
int test_simnet_wire_mixed_scenario(void);
int test_simnet_wire_bandwidth_cap(void);
int test_simnet_wire_peer_replay(void);
int test_simnet_wire_peer_reorder(void);
int test_simnet_wire_peer_invalid_block(void);
int test_simnet_wire_peer_invalid_header(void);
int test_simnet_wire_eclipse(void);
int test_simnet_txkit(void);
int test_simnet_contract(void);
int test_simnet_doublespend(void);
int test_simnet_chained_tx(void);
int test_simnet_mempool_adv(void);
int test_simnet_block_sigops(void);
int test_simnet_duplicate_input(void);
int test_simnet_value_inflation(void);
int test_simnet_fee_range(void);
int test_simnet_empty_vin_vout(void);
int test_simnet_input_value_range(void);
int test_simnet_sapling_activation(void);
int test_simnet_sapling_shielded_send(void);
int test_wallet_e2e_regtest(void);
int test_wallet_tx_matrix_regtest(void);
int test_simnet_wallet_import_backup(void);
int test_simnet_zmsg_onchain(void);
int test_coinbase_subsidy_adversarial(void);
int test_connect_block_sapling_root(void);
int test_connect_block_checkdatasig_sigops(void);
int test_utxo_apply_coinbase_maturity(void);
int test_pow_diffadj_precedence(void);
int test_difficulty_adjustment_adversarial(void);
int test_bip34_coinbase_height_parity(void);
int test_key_scrub(void);
int test_block_index_loader(void);
int block_index_snapshot_cases(void);
int test_wallet_history_export(void);
int test_wallet_history_capability(void);
int test_file_service_generation(void);
int test_wallet_history_provider(void);
int test_wallet_history_receive(void);
int test_chain_state_validator(void);
int test_utxo_recovery_service(void);
int test_utxo_reimport_flag(void);
int test_connect_tip_hot_loop_exit(void);
int test_self_heal_scan_fallback(void);
int test_utxo_audit(void);
int test_utxo_parity_service(void);
int test_rpc_error_envelope(void);
int test_tx_property(void);
int test_znam(void);
int test_zid(void);
int test_zid_identity(void);
int test_zid_seniority(void);
int test_zid_seniority_binding(void);
int test_zdir(void);
int test_zdir_write_path(void);
int test_zendp_records(void);
int test_identity_command(void);
int test_proof_chain(void);
int test_htlc(void);
int test_core_nullptr(void);
int test_swap_settlement(void);
int test_file_market(void);
int test_file_market_moderation(void);
int file_market_payment_tests(void);
int file_market_delivery_tests(void);
int file_market_content_tests(void);
int file_market_purchase_tests(void);
int file_market_offer_tests(void);
int test_strong_params(void);
int test_workpool(void);
int test_app_context(void);
int test_service_kernel(void);
int test_tor_watch(void);
int test_tor_stop(void);
int test_service_manifest(void);
int test_app_checkpoint_manifest(void);
int test_bip113_bip65(void);
int test_block_timestamp_adversarial(void);
int test_mempool_orphan(void);
int test_fee_estimation(void);
int test_header_sync(void);
int test_header_sync_stall(void);
int test_header_range_sched(void);
int test_sync_throughput(void);
int test_hd_keychain(void);
int test_mnemonic(void);
int test_bip44(void);
int test_block_pruning(void);
int test_schema_migration(void);
int test_db_migration_idempotent(void);
int test_coins_view_atomicity(void);
int test_coins_anchor_reconcile_all(void);
int test_coins_best_derivation(void);
int test_chain_stall_repro(void);
/* The make_lint_gates family — see tests/harness/src/test_make_lint_gates.c for the
 * lane split. test_make_lint_gates() is the exclusive lane; the shards and the
 * realroot lane are pool-eligible; the partition group proves every check is
 * owned by exactly one of them. */
int test_make_lint_gates(void);
int test_make_lint_gates_shard_01(void);
int test_make_lint_gates_shard_02(void);
int test_make_lint_gates_shard_03(void);
int test_make_lint_gates_shard_04(void);
int test_make_lint_gates_shard_05(void);
int test_make_lint_gates_shard_06(void);
int test_make_lint_gates_shard_07(void);
int test_make_lint_gates_shard_08(void);
int test_make_lint_gates_realroot(void);
int test_make_lint_gates_heavy_01(void);
int test_make_lint_gates_heavy_02(void);
int test_make_lint_gates_partition(void);

/* Scheduler policy owned by test_make_lint_gates.c: true only for the group
 * name whose checks plant into the live worktree and therefore must run
 * alone. test_parallel.c's group_requires_exclusive_repo() delegates here. */
bool lint_gates_group_is_exclusive(const char *group_name);
/* True for the eight private-sandbox scan shards that share one bounded
 * parallel quiet phase before unrelated suite workers. */
bool lint_gates_group_requires_quiet_pool(const char *group_name);

int test_multisig(void);
int test_rpc_auth_hardening(void);
int test_agent_rest_v1(void);
int test_disk_block_io(void);
int test_msg_handlers(void);
int test_process_headers_adversarial(void);
int test_getheaders_serve_fallback(void);
int test_getheaders_serve_pow_dedup(void);
int test_net_msg_dos(void);
int test_net_frame_hardening(void);
int test_net_handshake_adversarial(void);
int test_net_ban_persistence(void);
int test_net_census(void);
int test_zclassicd_oracle(void);
int test_header_probe(void);
int test_header_probe_p2p_fallback(void);
int test_syncdiag_rpc(void);
int test_rpc_safety(void);
int test_rpc_service_restart(void);
int test_rpc_readiness_classes(void);
int test_projection_warmup(void);
int test_frontend_async(void);
int test_boot_bundle_landed(void);
int test_failed_child_cap(void);
int test_power_node_contract_spec(void);
int test_boot_phase(void);
int test_boot_status(void);
int test_boot_odelta_scan(void);
int test_boot_datadir_lock(void);
int test_boot_shutdown_marker(void);
int test_boot_stale_locks(void);
int test_boot_blocktree_cleanup(void);
int test_boot_legacy_blocks(void);
int test_boot_flyclient(void);
int test_boot_memory_guard(void);
int test_boot_net_budgets(void);
int test_path_check(void);
int test_parse_num(void);
int test_boot_progress(void);
int test_supervisor(void);
int test_supervisor_domains(void);
int test_supervisor_backstop(void);
int test_sd_notify(void);
int test_self_heal_supervisor(void);
int test_condition_engine(void);
int test_block_failed_mask_conditions(void);
int test_sync_watchdog_conditions(void);
int test_peer_snapshot_conditions(void);
int test_snapshot_receive_stalled_condition(void);
int test_snapshot_negotiation_stalled_condition(void);
int test_snapshot_failed_reset_condition(void);
int test_snapshot_complete_resume_condition(void);
int test_chain_integrity_failed_condition(void);
int test_body_fetch_missing_have_data_condition(void);
int test_stale_validate_headers_repair_condition(void);
int test_reducer_drive_watchdog(void);
int test_orphan_utxo_above_tip(void);
int test_tip_fork_stale(void);
int test_tip_stall_oracle_rebuild_condition(void);
int test_block_height_census(void);
int test_active_chain_extend(void);
int test_rebuild_recent(void);
int test_torn_index_blocks_tip(void);
int test_have_data_unreadable(void);
int test_chain_tip_watchdog_bounded_restart(void);
int test_blocker(void);
int test_blocker_handoff(void);
int test_cpu_topology(void);
int test_runner_admission(void);
int test_hw_profile(void);
int test_hw_bench(void);
int test_log_level(void);
int test_operator_ux(void);
int test_cli_render(void);
int cli_render_bounds_cases(void);
int cli_render_wiki_cases(void);
int unknown_command_cases(void);
int test_service_state(void);
int test_service_state_driver(void);
int test_clock(void);
int test_time_authority(void);
int test_time_select(void);
int test_rvplat(void);
int test_rng(void);
int test_seed_tape(void);
int test_postmortem(void);
int test_postmortem_to_scenario(void);
int test_simnet_byzantine(void);
int test_simnet_fuzz(void);
int test_util_signal_handler(void);
int test_chaos_harness(void);
int test_simnet_trace(void);
int test_stage(void);
int test_stage_anchor(void);
int test_mailbox(void);
int test_mailbox_adoption(void);
int test_projection(void);
int test_projection_adoption(void);
int test_projection_receipt(void);
int test_projection_consumer(void);
int test_progress_store(void);
int test_progress_store_open_sizing(void);
int test_coins_kv_read_snapshot(void);
int test_event_log(void);
int test_event_log_kill9(void);
int test_event_log_benchmark(void);
int test_mempool_projection(void);
int test_peers_projection(void);
int test_znam_projection(void);
int test_wallet_projection(void);
int test_small_projections(void);
int test_block_index_projection(void);
int test_block_index_rebuild(void);
int test_block_index_topup(void);
int test_block_index_node_db_topup(void);
int test_block_index_parity_dump(void);
int test_projection_replay_invariant(void);
int test_block_status_event_restart_proof(void);
int test_header_admit_stage(void);
int test_header_probe_poll(void);
int test_validate_headers_stage(void);
int test_body_fetch_stage(void);
int test_body_persist_stage(void);
int test_created_outputs_index(void);
int test_coins_kv(void);
int test_coins_ram(void);
int test_seal_kv(void);
int test_sha3_sidecar_io(void);
int test_rvvirtio(void);
int test_seal_ratify(void);
int test_seal_rewind(void);
int test_nullifier_kv(void);
int test_nullifier_backfill_service(void);
int test_body_crosscheck(void);
int test_shielded_history_promote(void);
int test_shielded_import_cured_tip_anchor(void);
int test_utxo_recovery_shielded_backfill(void);
int test_reducer_drive_guard(void);
int test_sapling_nullifier_adversarial(void);
int test_stage_repair(void);
int test_script_validate_stage(void);
int test_script_validate_contextual_gate(void);
int test_proof_validate_stage(void);
int test_validate_parallel_determinism(void);
int test_mint_skip_crypto(void);
int test_mint_anchor_preflight(void);
int test_utxo_apply_stage(void);
int test_utxo_apply_crash_replay(void);
int test_tip_finalize_stage(void);
int test_tip_finalize_post_step(void);
int test_reducer_frontier(void);
int test_always_sync_chaos(void);
int test_waitforheight_provable(void);
int test_rpc_chaininfo_nodb(void);
int test_utxo_build_identity(void);
int test_refold_progress_floor(void);
int test_refold_cadence(void);
int test_refold_rate_verdict(void);
int test_validate_headers_tuning(void);
int test_catchup_cadence(void);
int test_refold_premature_clear(void);
int test_chain_linkage_check(void);
int test_invariant_sentinel(void);
int test_seed_integrity_gate(void);
int test_seed_torn_import_gate(void);
int test_mirror_divergence_locator(void);
int test_log_throttle(void);
int test_log_macros_in(void);
int test_log_macros_in_base(void);
int test_reducer_stage_fuzz(void);
int test_process_block_revalidate(void);
int test_domain_consensus_verify(void);
int test_domain_consensus_subsidy(void);
int test_domain_consensus_pow(void);
int test_domain_consensus_sigops(void);
int test_domain_consensus_script_standard(void);
int test_domain_consensus_tx_structural(void);
int test_domain_consensus_sapling_structural(void);
int test_domain_consensus_sighash(void);
int test_sighash_malleability(void);
int test_domain_consensus_check_block(void);
int test_domain_consensus_equihash(void);
int test_regtest_generate(void);
int test_domain_consensus_script_interp(void);
int test_domain_consensus_coins_math(void);
int test_domain_consensus_checkpoints(void);
int test_domain_consensus_locktime(void);
int test_tx_expiry_locktime_adversarial(void);
int test_domain_consensus_upgrades(void);
int test_domain_consensus_coinbase(void);
int test_domain_consensus_header_accept(void);
int test_domain_wallet_key_derivation(void);
int test_domain_wallet_mnemonic(void);
int test_domain_encoding_base58(void);
int test_domain_encoding_bech32(void);
int test_block_log_file(void);
int test_block_log_legacy(void);
int test_https_deferred_start(void);
int test_listener_bind(void);
int test_replay_verify(void);
int test_utxo_snapshot_inmem(void);
int test_snapshot_apply_coins_kv(void);
int test_consensus_state_snapshot_install(void);
int test_sqlite_pinned_reader(void);
int test_utxo_mirror_read_snapshot(void);
int test_checkpoint_rom_authority(void);
int test_consensus_state_install_runtime(void);
int test_boot_bundle_fetch(void);
int test_boot_header_seed_import(void);
int test_bundle_publish_serve(void);
int test_consensus_state_snapshot_export(void);
int test_consensus_state_producer_receipt(void);
int test_consensus_state_chain_binding(void);
int test_consensus_state_publication_cas(void);
int test_file_tree_ops(void);
int test_spawn(void);
int test_hodl_history_port(void);
int test_node_health_store_port(void);
int test_db_maintenance_port(void);
int test_wallet_backup_port(void);
int test_snapshot_store_port(void);
int test_block_index_sidecar_port(void);
int test_block_index_flat_inplace(void);
int test_wallet_view_port(void);
int test_bg_hash_verify_store_port(void);
int test_bg_validation_store_port(void);
int test_bg_validation_reverify(void);
int test_bg_validation_credit_retry(void);
int test_bg_validation_delta_undo(void);
int test_undo_rev_index(void);
int test_zslp_store_port(void);
int test_atomic_commit_ordering(void);
int test_shielded_spend_slice(void);
int test_coldimport_restart_fragility(void);
int test_territory(void);
/* Base-relative lint premise selection (tests/harness/src/test_lint_selection.c). */
int test_lint_selection(void);
/* z23-lint precheck on a fixture gate table (tests/harness/src/test_lint_precheck.c). */
int test_lint_precheck(void);
/* z23-lint run, the C23 lint driver, on fixture gates (tests/harness/src/test_lint_run.c). */
int test_lint_run(void);

/* Spec-based user story tests (one per feature area) */
int spec_wallet_dashboard(void);
int spec_wallet_send(void);
int spec_wallet_receive(void);
int spec_wallet_shield(void);
int spec_wallet_node(void);
int spec_wallet_history(void);
int spec_wallet_coins(void);
int spec_wallet_pulse(void);
int spec_wallet_tx_detail(void);
int spec_wallet_navigation(void);
int spec_wallet_errors(void);
int spec_wallet_privacy(void);
int spec_wallet_sovereignty(void);
int spec_wallet_celebration(void);
int spec_wallet_empowerment(void);
int spec_wallet_flow(void);
int spec_wallet_accessibility(void);
int spec_data_hooks(void);
int spec_event_observers(void);
int spec_state_machine(void);
int spec_ux_sierra(void);
int spec_html_quality(void);
int spec_user_journeys(void);
int spec_e2e_wallet(void);
int spec_render_audit(void);
int spec_smoke(void);
int spec_100_stories(void);
int spec_consensus_compat(void);

/* ── DRY test macros ─────────────────────────────────────── */

/* Run a named test. Usage:
 *   TEST("my test name") {
 *       bool ok = (1 + 1 == 2);
 *       ASSERT(ok);
 *   }
 * Automatically prints name, OK/FAIL, tracks failure count.
 * Requires `int failures = 0;` in scope. */

#define TEST(name) \
    for (int _t_once = (test_evidence_reset(), test_case_begin(name)); \
         _t_once; _t_once = 0)

/* ── Assertion failure reporting ──────────────────────────────────
 *
 * Every FAIL line carries __FILE__:__LINE__, and a value comparison
 * carries the ACTUAL values of both sides:
 *
 *   FAIL at tests/harness/src/test_foo.c:412 (got != want): 7 != 9
 *
 * The old macros printed `FAIL (got != want)` and nothing else, so the
 * only way to learn which case failed and what the numbers were was to
 * find the file, find the case, and add printf calls. With ~28,000
 * assertion sites in tests/harness/src that round trip was paid constantly.
 *
 * Two properties matter more than the formatting:
 *
 * 1. EACH OPERAND IS EVALUATED EXACTLY ONCE. The old ASSERT_EQ named
 *    (a) and (b) once in the comparison and ASSERT_STR_EQ named them
 *    again in the message, so a failing call site whose operand was a
 *    function call ran it twice and could report a value the predicate
 *    never saw. Both operands are now bound to temporaries first; the
 *    comparison and the message both read the temporaries.
 *
 * 2. THE COMPARISON IS UNCHANGED. The temporaries are declared with
 *    `typeof(1 ? (a) : (b))` — the composite type of the two operands,
 *    which is exactly the type `(a) != (b)` would have converted them
 *    to. `auto` per operand would have changed two things: a null
 *    pointer constant would stop being one (`ASSERT_EQ(p, 0)` becomes
 *    a pointer/int comparison error), and a constant operand would stop
 *    being a constant expression, so -Wsign-compare would fire under
 *    -Werror at every `ASSERT_EQ(size_t_thing, 0)`. Both would have been
 *    migrations across thousands of call sites. `typeof` is C23, like
 *    `auto`; the operands inside it are unevaluated.
 *
 *    The dead `if (0)` comparison below keeps the compiler diagnosing
 *    the ORIGINAL expression pair exactly as it does today (-Wsign-compare,
 *    distinct-pointer-types, and friends). It is never executed and
 *    generates no code, so it costs nothing at run time but a mixed-sign
 *    ASSERT_EQ still fails the build the way it does now.
 *
 * ZCL_TEST_PRINT_VALUE picks the printer from the ORIGINAL operand
 * expression and feeds it the temporary's value. The type has to come from
 * the original: `1 ? a : b` applies the usual arithmetic conversions, so a
 * `bool` or a `char` operand would reach the printer already promoted to
 * `int` and would render as 0/1 instead of false/true. A _Generic never
 * evaluates its controlling expression, so naming the operand there costs
 * no second evaluation.
 *
 * Every arm of a _Generic is type-checked even though only one is
 * evaluated, so each arm's cast must be valid for EVERY type an operand of
 * `!=` can have — that is, every scalar. Integer arms go through
 * (long long) / (unsigned long long), both legal from a pointer; the
 * fallback arm goes through (const void *)(uintptr_t), legal from any
 * integer or pointer. Pointer types cannot be enumerated in a _Generic, so
 * they land in the fallback and print as addresses, which is what a reader
 * wants anyway. */

static inline void zcl_test_print_signed(long long v) { printf("%lld", v); }
static inline void zcl_test_print_unsigned(unsigned long long v)
{
    printf("%llu", v);
}
static inline void zcl_test_print_bool(long long v)
{
    printf("%s", v ? "true" : "false");
}
static inline void zcl_test_print_char(long long v)
{
    if (v >= 32 && v < 127) printf("'%c' (%lld)", (int)v, v);
    else                    printf("%lld", v);
}
/* The fallback arm, which every pointer type lands in. A scalar that is
 * neither an enumerated integer type nor a pointer also arrives here and
 * prints as its uintptr_t value in hex — not an address, but printing
 * something beats printing nothing. glibc already prints NULL as (nil),
 * but other C libraries (e.g. Darwin) emit 0x0; normalize so failure
 * transcripts are platform-independent. */
static inline void zcl_test_print_opaque(const void *v)
{
    if (v == NULL) printf("(nil)");
    else           printf("%p", v);
}

/* `t` supplies the type (never evaluated), `v` supplies the value. */
#define ZCL_TEST_PRINT_VALUE(t, v) \
    _Generic((t), \
        _Bool:              zcl_test_print_bool((long long)(v)), \
        char:               zcl_test_print_char((long long)(v)), \
        signed char:        zcl_test_print_signed((long long)(v)), \
        unsigned char:      zcl_test_print_unsigned((unsigned long long)(v)), \
        short:              zcl_test_print_signed((long long)(v)), \
        unsigned short:     zcl_test_print_unsigned((unsigned long long)(v)), \
        int:                zcl_test_print_signed((long long)(v)), \
        unsigned int:       zcl_test_print_unsigned((unsigned long long)(v)), \
        long:               zcl_test_print_signed((long long)(v)), \
        unsigned long:      zcl_test_print_unsigned((unsigned long long)(v)), \
        long long:          zcl_test_print_signed((long long)(v)), \
        unsigned long long: zcl_test_print_unsigned((unsigned long long)(v)), \
        default:            zcl_test_print_opaque((const void *)(uintptr_t)(v)))

#define ASSERT(cond) do { \
    if (!(cond)) { \
        printf("FAIL at %s:%d (%s)\n", __FILE__, __LINE__, #cond); \
        test_evidence_dump(__FILE__, __LINE__); \
        failures++; goto _test_next; \
    } \
} while(0)

#define ASSERT_EQ(a, b) do { \
    if (0) { (void)((a) != (b)); } /* keeps today's compile diagnostics */ \
    typeof(1 ? (a) : (b)) zcl_assert_lhs_ = (a); \
    typeof(1 ? (a) : (b)) zcl_assert_rhs_ = (b); \
    if (zcl_assert_lhs_ != zcl_assert_rhs_) { \
        printf("FAIL at %s:%d (%s != %s): ", __FILE__, __LINE__, #a, #b); \
        ZCL_TEST_PRINT_VALUE((a), zcl_assert_lhs_); \
        printf(" != "); \
        ZCL_TEST_PRINT_VALUE((b), zcl_assert_rhs_); \
        printf("\n"); \
        test_evidence_dump(__FILE__, __LINE__); \
        failures++; goto _test_next; \
    } \
} while(0)

#define ASSERT_STR_EQ(a, b) do { \
    auto zcl_assert_lhs_ = (a); \
    auto zcl_assert_rhs_ = (b); \
    if (strcmp(zcl_assert_lhs_, zcl_assert_rhs_) != 0) { \
        printf("FAIL at %s:%d (%s != %s): \"%s\" != \"%s\"\n", \
               __FILE__, __LINE__, #a, #b, \
               zcl_assert_lhs_, zcl_assert_rhs_); \
        test_evidence_dump(__FILE__, __LINE__); \
        failures++; goto _test_next; \
    } \
} while(0)

/* Assert a `struct zcl_result` lvalue is ok, PRINTING its message.
 * `ASSERT(r.ok)` discards the one field that says what went wrong, so a
 * confinement wedge and a genuine defect reach the transcript as the same
 * bare line — which is how the build-sandbox process-budget defect survived
 * three gate cycles. Takes an lvalue (not a call) so the message is read
 * from the same evaluation the predicate tested. */
#define ASSERT_RESULT_OK(r) do { \
    if (!(r).ok) { \
        printf("FAIL at %s:%d (%s not ok): %s\n", \
               __FILE__, __LINE__, #r, (r).message); \
        test_evidence_dump(__FILE__, __LINE__); \
        failures++; goto _test_next; \
    } \
} while(0)

#define PASS() do { printf("OK\n"); } while(0)

/* Block-scoped test with automatic PASS at end and goto label.
 * Usage:
 *   TEST_CASE("name") {
 *       ASSERT(condition);
 *       // if we reach here, test passed
 *   } TEST_END */
#define TEST_CASE(name) \
    test_evidence_reset(); printf("%s... ", name); \
    {

#define TEST_END \
        printf("OK\n"); \
    } \
    if (0) { _test_next: ; }

/* Run a fixture call whose result the test deliberately ignores (cleanup,
 * forked children). A (void) cast does not silence warn_unused_result. */
#define TEST_DISCARD(call) \
    do { long test_discard_ = (long)(call); (void)test_discard_; } while (0)

/* SQLite fixture helpers for tests.
 * Keep setup code focused on the data being created rather than
 * repeating prepare/step/finalize boilerplate. */
#define TEST_DB_EXEC(db, sql) \
    sqlite3_exec((db), (sql), NULL, NULL, NULL)

#define TEST_DB_BEGIN(db) \
    TEST_DB_EXEC((db), "BEGIN")

#define TEST_DB_BEGIN_TXN(db) \
    TEST_DB_EXEC((db), "BEGIN TRANSACTION")

#define TEST_DB_COMMIT(db) \
    TEST_DB_EXEC((db), "COMMIT")

#define TEST_DB_RUN(db, stmt, sql, bind_code) do { \
    (stmt) = NULL; \
    if (sqlite3_prepare_v2((db), (sql), -1, &(stmt), NULL) == SQLITE_OK && \
        (stmt) != NULL) { \
        do { bind_code; } while (0); \
        sqlite3_step(stmt); \
    } \
    sqlite3_finalize(stmt); \
    (stmt) = NULL; \
} while (0)

#endif /* TEST_CORE_H */
