/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zcc — in-tree, content-addressed compile cache. A native replacement for
 * ccache/sccache that ships WITH the repository, so a developer who cloned
 * five minutes ago gets the same fast rebuilds as the maintainer without
 * installing anything. That is the same promise the node itself makes: stock
 * libc plus in-tree sources, no runtime dependency to fetch.
 *
 * WHY THIS EXISTS, measured. `check-standalone-tools-link` builds 47
 * standalone tool binaries. Each rule is ONE compile-and-link command over a
 * dozen or more lib sources, so every tool recompiles the same
 * sha3.c/safe_alloc.c/... from scratch: 11 m 29 s of CPU inside a 117 s wall,
 * and it goes cold whenever a timestamp moves rather than when a byte does.
 * A per-object cache would not touch it — those commands have no -c. This
 * cache is therefore keyed on ANY single-output compiler invocation, link
 * steps included.
 *
 * USAGE — transparent wrapper, exec-compatible with the compiler:
 *     zcc cc -O2 -c foo.c -o foo.o
 *     zcc cc -O2 a.c b.c -o build/bin/tool -lm
 *     zcc --epoch-object dep OUTPUT SOURCE SOURCE_ID COMPLETE MUTATION \
 *         EPOCH COMPILER_ID SESSION -- cc [args...]
 *     zcc --zcc-stats | --zcc-clear | --zcc-trim [MB]
 *
 * THE KEY. Two levels, both SHA3-256.
 *
 *   Level 1 (probe key + manifest) — compiler bytes, cwd, normalized argv,
 *   and byte digests of every command-line input. No preprocessing is needed
 *   on a hit. This is the level that
 *   makes "the Makefile timestamp moved but no source changed" free, which is
 *   the measured case above. It maps to a MANIFEST, not to an artifact: the
 *   manifest records the level-2 key plus a byte digest of every file that
 *   compile actually read, harvested for free from the `# 1 "..."` line
 *   markers already present in the level-2 preprocessor output. Serving from
 *   level 1 requires every one of those files to still match.
 *
 *   That manifest is not an optimization, it is the correctness of level 1.
 *   The first version of this cache keyed level 1 on the argv inputs alone
 *   and served a stale object after a header edit: the .c file's stat triple
 *   had not moved, so nothing noticed. The test suite now pins that case.
 *
 *   Level 2 (content key) — compiler identity, cwd, normalized argv, the
 *   PREPROCESSED text of every .c input (so headers, -I paths, -D macros and
 *   include order are all folded in exactly), and the raw bytes of every
 *   object/archive input. An @response-file is expanded
 *   first, so the objects one link names through it are keyed exactly like
 *   objects spelled on the command line.
 *
 * THE ENVIRONMENT IN THE KEY. By default the WHOLE environment (minus the
 * orchestration entries) is hashed. The narrower key_env_allowed() allowlist
 * applies ONLY when BOTH hold: (a) ZCC_PORTABLE_ENV=1 is set in zcc's own
 * environment (opt-in; the variable itself is part of the key), and (b) the
 * resolved driver's file name is exactly a stock driver name: cc, gcc, clang,
 * gcc-N, clang-N, or <triplet>-gcc, <triplet>-gcc-N, <triplet>-clang,
 * <triplet>-clang-N (plus Debian/Ubuntu <*-mingw32>-gcc[-N]-{win32,posix};
 * triplet = three or four [a-z0-9_]+ parts joined by '-', N = digits; no
 * substring match). Anything else — a script, a vendor wrapper
 * such as x-gcc, a plugin/specs/-wrapper invocation, a response file — keys
 * the whole environment. root_map() (cross-root sharing) declines, keeping raw
 * paths, for -fprofile*, -p, -pg, -fdump*, -fcallgraph-info*, -fstack-usage,
 * -save-temps*, --coverage, -ftest-coverage, depfiles, LTO and response files.
 *
 * ZCC_STRICT=1 skips level 1, and ZCC_AUDIT=1 checks it empirically: every
 * hit is recompiled
 * for real and byte-compared, and a divergence is reported loudly and served
 * from the fresh build. Run the audit after touching this file; that is what
 * makes the fast path believable rather than asserted.
 *
 * WHAT IS NEVER CACHED (bypass, exec the compiler unchanged):
 *   - no -o, or -o -            : no single artifact to store
 *   - -E, -M, -MM               : the output IS the preprocessor's
 *   - --coverage, -fprofile-*   : writes .gcno/.gcda beside the object
 *   - a -E probe that fails     : let the real compiler print the real error
 *   - an unusable cache dir     : never fail a build over a cache
 *   - an @response-file this cache cannot parse (quotes, escapes, or a
 *     token that names no readable file)
 *
 * DEPFILES. -MD/-MMD/-MF produce a second artifact. It is stored and restored
 * with the object; a hit that silently skipped the .d file would corrupt
 * make's header tracking, which is worse than a slow build. An entry that
 * cannot hand back a depfile the compile asked for is therefore not a hit at
 * all — see serve().
 *
 * `-MT`/`-MQ` name the make target written INSIDE that depfile. The node's
 * per-object publisher passes the final object path, which contains the
 * compile-epoch hash (`build/<profile>-obj/epochs/<64 hex>/...`). Hashing
 * that path verbatim made a new epoch a 100% miss of otherwise identical
 * objects — measured on this host: `make -j8 t-fast ONLY=hex_codec` cold
 * compiled 3239 objects at a 0.0% zcc hit rate after a fresh epoch, while
 * the same non-LTO flags with -ffile-prefix-map should have been shared.
 * The key now treats the -MT value like `-o` (a placeholder). The stored
 * depfile rewrites the target to a placeholder and serve() rewrites it
 * back to the CURRENT -MT, so make still sees the right object path.
 *
 * THE BOUND. This cache enforces its own size ceiling; nothing outside it has
 * to remember to. Left unbounded it reached 196 GB on the maintainer host and
 * 60 GB on the second one, because `make cc-cache-trim` was the only thing
 * that ever deleted anything and no build runs it. ZCC_MAX_MB sets the
 * ceiling (default ZCC_DEFAULT_MAX_MB below, justified there from measured
 * footprints); ZCC_MAX_MB=0 turns the bound off. See "THE BOUND" in the body
 * for what triggers a trim, why it is not a directory walk per compile, and
 * why an eviction interrupted at any point cannot produce a torn hit.
 *
 * A link step naming a system library (-lm, -lpthread) is keyed by resolving
 * it the way the linker would (see "named libraries without -L"); one this
 * cache cannot resolve, or whose link options alter the search, bypasses
 * reuse.
 * The hermetic goals (ci-reproducible, repro-verify) already force
 * ZCL_USE_CCACHE=0, so no reproducibility claim is ever served from here.
 */

#define _POSIX_C_SOURCE 200809L

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "platform/fd_path.h"
#include "sha3/sha3.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#if !defined(_WIN32)
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/utsname.h>
#endif
#if defined(__linux__) || defined(__APPLE__)
#include <sys/resource.h>
#define ZCC_HAVE_RUSAGE 1
#endif
#include <time.h>
#include <unistd.h>

extern char **environ;

/* v2 retires entries produced while cache controls were visible to compiler
 * children but absent from the key. The child environment is now filtered. */
#define ZCC_MAGIC "zcc.cache.v2"
#define HEXLEN (SHA3_256_OUTPUT_SIZE * 2u)
/* Stored in cached depfiles in place of the -MT path so two epochs of the
 * same flags share one entry. Must not appear in a real object path. */
#define ZCC_MT_PLACEHOLDER "__ZCC_DEP_TARGET__"

/* ── tiny growable buffer ────────────────────────────────────────────── */

struct buf {
    unsigned char *p;
    size_t len;
    size_t cap;
};

/* zcc is bootstrapped before the node platform library exists and links only
 * its hashing and allocation primitives. Keep its filesystem-age clock read
 * in one named boundary so cache eviction cannot acquire a hidden platform
 * link dependency. */
static time_t zcc_wall_time(void)
{
    return time(NULL); // platform-ok: standalone bootstrap filesystem clock
}

static bool buf_reserve(struct buf *b, size_t extra)
{
    if (b->len + extra <= b->cap)
        return true;
    size_t cap = b->cap ? b->cap : 4096;
    while (cap < b->len + extra) {
        if (cap > SIZE_MAX / 2)
            return false;
        cap *= 2;
    }
    unsigned char *np = zcl_realloc(b->p, cap, "zcc buffer");
    if (!np)
        return false;
    b->p = np;
    b->cap = cap;
    return true;
}

static bool buf_add(struct buf *b, const void *data, size_t len)
{
    if (!buf_reserve(b, len))
        return false;
    memcpy(b->p + b->len, data, len);
    b->len += len;
    return true;
}

static void buf_free(struct buf *b)
{
    free(b->p);
    b->p = NULL;
    b->len = b->cap = 0;
}

/* ── hashing ─────────────────────────────────────────────────────────── */

/* Every field is length-prefixed so no two different field sequences can
 * serialize to the same byte stream. */
static void hfield(struct sha3_256_ctx *h, const void *data, size_t len)
{
    uint8_t hdr[8];
    zcl_write_u64_le(hdr, (uint64_t)len);
    sha3_256_write(h, hdr, sizeof hdr);
    sha3_256_write(h, (const unsigned char *)data, len);
}

static void hstr(struct sha3_256_ctx *h, const char *s)
{
    hfield(h, s, s ? strlen(s) : 0u);
}

static void hu64(struct sha3_256_ctx *h, uint64_t v)
{
    uint8_t b[8];
    zcl_write_u64_le(b, v);
    hfield(h, b, sizeof b);
}

static void hex_of(const unsigned char d[SHA3_256_OUTPUT_SIZE],
                   char out[HEXLEN + 1u])
{
    zcl_hex_encode(d, SHA3_256_OUTPUT_SIZE, out);
}

static bool file_hex(const char *path, char out[HEXLEN + 1u])
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    unsigned char block[16384];
    ssize_t n;
    while ((n = read(fd, block, sizeof block)) > 0)
        sha3_256_write(&h, block, (size_t)n);
    int closed = close(fd);
    bool ok = n == 0 && closed == 0;
    if (!ok)
        return false;
    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    sha3_256_finalize(&h, digest);
    hex_of(digest, out);
    return true;
}

/* ── file helpers ────────────────────────────────────────────────────── */

static bool read_file(const char *path, struct buf *out)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
#if defined(__APPLE__)
    /* Opening /dev/fd/N duplicates the existing open-file description on
     * Darwin, including its current offset. Epoch compiler outputs therefore
     * need an explicit rewind before cache capture. */
    if (strncmp(path, "/dev/fd/", 8u) == 0 && lseek(fd, 0, SEEK_SET) < 0) {
        close(fd);
        return false;
    }
#endif
    unsigned char chunk[65536];
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return false;
        }
        if (n == 0)
            break;
        if (!buf_add(out, chunk, (size_t)n)) {
            close(fd);
            return false;
        }
    }
    close(fd);
    return true;
}

static bool write_all(int fd, const unsigned char *p, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        p += n;
        len -= (size_t)n;
    }
    return true;
}

static bool mkdir_p(const char *path)
{
    char tmp[PATH_MAX];
    if (snprintf(tmp, sizeof tmp, "%s", path) >= (int)sizeof tmp)
        return false;
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
            return false;
        *p = '/';
    }
    return mkdir(tmp, 0700) == 0 || errno == EEXIST;
}

/* Write through a temp file in the same directory, then rename: a parallel
 * make must never observe a half-written cache entry. */
static bool store_atomic(const char *dir, const char *final_path,
                         const unsigned char *data, size_t len, mode_t mode)
{
    char tmp[PATH_MAX];
    if (snprintf(tmp, sizeof tmp, "%s%s.zcc.XXXXXX", dir,
                 strcmp(dir, "/") == 0 ? "" : "/") >= (int)sizeof tmp)
        return false;
    int fd = mkstemp(tmp);
    if (fd < 0)
        return false;
    bool ok = write_all(fd, data, len);
    if (ok)
        ok = (fchmod(fd, mode) == 0);
    if (close(fd) != 0)
        ok = false;
    if (ok && rename(tmp, final_path) == 0)
        return true;
    unlink(tmp);
    return false;
}

static bool buf_replace_prefix(struct buf *b, const char *from, const char *to)
{
    size_t flen, tlen;

    if (!b || !from || !to || !from[0])
        return false;
    flen = strlen(from);
    tlen = strlen(to);
    if (b->len < flen || memcmp(b->p, from, flen) != 0)
        return false;
    if (tlen > flen) {
        size_t extra = tlen - flen;
        if (!buf_reserve(b, extra))
            return false;
        memmove(b->p + tlen, b->p + flen, b->len - flen);
        b->len += extra;
    } else if (tlen < flen) {
        memmove(b->p + tlen, b->p + flen, b->len - flen);
        b->len -= flen - tlen;
    }
    memcpy(b->p, to, tlen);
    return true;
}

static bool epoch_split_output(const char *output, char dir[PATH_MAX],
                               const char **base);

static bool write_buf_dest(struct buf *b, const char *dest, mode_t mode)
{
#if defined(__APPLE__)
    if (strncmp(dest, "/dev/fd/", 8u) == 0) {
        int fd = open(dest, O_WRONLY | O_TRUNC);
        bool ok = fd >= 0 && lseek(fd, 0, SEEK_SET) >= 0 &&
                  write_all(fd, b->p, b->len) &&
                  fchmod(fd, mode) == 0;
        if (fd >= 0 && close(fd) != 0)
            ok = false;
        return ok;
    }
#endif
    char dir[PATH_MAX];
    const char *base;
    if (!epoch_split_output(dest, dir, &base))
        return false;
    return store_atomic(dir, dest, b->p, b->len, mode);
}

/* Restore a depfile, rewriting a placeholder target to the current -MT path
 * so two compile epochs share one cache entry. An entry stored before this
 * rewrite (no placeholder) is copied through unchanged: those keys still
 * included the -MT path, so they cannot match a different epoch. */
/* ── process launch (no shell, ever) ─────────────────────────────────── */

/* Make's epoch and scheduling controls change between otherwise identical
 * compiles. Keep them out of the compiler CHILD as well as the cache key:
 * a child cannot read a value that the key intentionally ignores. All other
 * environment entries, including search paths and toolchain selectors,
 * remain in the child; the key binds the key_env_allowed() subset. */
static bool orchestration_env(const char *entry)
{
    static const char *const names[] = {
        /* Parent lint's read-only CFLAGS-query inputs, never compiler inputs. */
        "ZCL_CAP_CLOSURE_CFLAGS=",
        "ZCL_CAP_CLOSURE_SOURCE_RECORD=",
        "BUILD_SOURCE_RECORD=", "BUILD_COMPILER_ID=", "BUILD_SYSTEM_ID=",
        "BUILD_EPOCH_KEEP=", "ZCL_DEV_LINKER=", "MAKEFLAGS=", "MFLAGS=", "MAKELEVEL=",
        "ZCL_CHECKOUT_LOCK_HELD=", "ZCL_HOST_JOBS=", "PWD=",
        /* Per-session and per-job bookkeeping. Each of these differs between
         * two otherwise identical compiles (measured: 17,780 compiles in an
         * hour, 21 hits, because every agent session carried its own ids), and
         * no compiler driver reads any of them. */
        "ONLY=", "MAKEOVERRIDES=", "DEVBUILD_ACTIVE=", "DEVBUILD_CLASS=",
        "DEVBUILD_UNIT=", "DEVBUILD_Z23_JOB_TMPDIR=",
        "INVOCATION_ID=", "CODEX_TOOL_CALL_ID=",
        "JOURNAL_STREAM=", "SHLVL=", "OLDPWD=", "_=",
        "SSH_CONNECTION=", "SSH_CLIENT=", "SSH_TTY=", "XDG_SESSION_ID=",
        "CLAUDE_", "CLAUDECODE=", "AI_AGENT=",
        /* systemd gives every service its own values (2026-10-26: 0 hits in
         * 1161 compiles across 13 gate units, each with its own
         * MEMORY_PRESSURE_WATCH cgroup path), and the test fixture locators
         * are runtime inputs that only some runs export. */
        "MEMORY_PRESSURE_WATCH=", "MEMORY_PRESSURE_WRITE=",
        "SYSTEMD_EXEC_PID=", "MANAGERPID=", "SSH_AUTH_SOCK=",
        "EXACT_ONLY_MATCHED=", "ZCL_TEST_"
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (strncmp(entry, names[i], strlen(names[i])) == 0)
            return true;
    return false;
}

static bool child_env_excluded(const char *entry)
{
    if (orchestration_env(entry)) return true;
    static const char *const controls[] = {
        "ZCC_DIR=", "ZCC_LOG=", "ZCC_MAX_MB=", "ZCC_STRICT=",
        "ZCC_AUDIT=", "ZCC_DISABLE=", "ZCC_DISPATCH_TIMING=", "ZCC_OBSERVE_LEDGER=",
        "ZCL_DISTCC=", "ZCL_DISTCC_SOCK=", "ZCL_DISTCC_VERBOSE="
    };
    for (size_t i = 0; i < sizeof(controls) / sizeof(controls[0]); i++)
        if (strncmp(entry, controls[i], strlen(controls[i])) == 0)
            return true;
    return false;
}

static bool key_env_allowed(const char *entry, bool keep_tmp, bool with_path);

static bool child_env_keep(const char *entry, bool portable_child)
{
    if (child_env_excluded(entry))
        return false;
    if (!portable_child)
        return true;
    /* Under ZCC_PORTABLE_ENV=1 on a stock driver, strip every variable outside
     * the cache-modeled allowlist so the compiler child cannot observe unkeyed
     * environment state. PATH and TMPDIR/TMP/TEMP stay for tool lookup (hashed
     * via -print-prog-name / PATH) and sandboxed scratch files. */
    return key_env_allowed(entry, true, true);
}

static char **compiler_child_env(bool portable_child)
{
    size_t count = 0;
    for (char **ep = environ; ep && *ep; ep++)
        if (child_env_keep(*ep, portable_child)) count++;
    char **child_env = zcl_malloc((count + 1u) * sizeof(*child_env),
                                  "zcc child environment");
    if (!child_env) return NULL;
    size_t used = 0;
    for (char **ep = environ; ep && *ep; ep++)
        if (child_env_keep(*ep, portable_child)) child_env[used++] = *ep;
    child_env[used] = NULL;
    return child_env;
}

static pid_t run_argv_start(char *const argv[], const char *stdout_path,
                            const char *stderr_path, bool portable_child)
{
    char **child_env = compiler_child_env(portable_child);
    if (!child_env) return -1;
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        free(child_env);
        return -1;
    }
    int prep = 0;
    if (stdout_path)
        prep = posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO,
                 stdout_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (prep == 0 && stderr_path)
        prep = posix_spawn_file_actions_addopen(&actions, STDERR_FILENO,
                 stderr_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    pid_t pid = -1;
    int launched = prep == 0 ? posix_spawnp(&pid, argv[0], &actions, NULL,
                                            argv, child_env) : prep;
    (void)posix_spawn_file_actions_destroy(&actions);
    free(child_env);
    return launched == 0 ? pid : -1;
}

static int run_argv_wait(pid_t pid)
{
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}

static int run_argv(char *const argv[], const char *stdout_path,
                    const char *stderr_path, bool portable_child)
{
    pid_t pid = run_argv_start(argv, stdout_path, stderr_path, portable_child);
    return pid < 0 ? -1 : run_argv_wait(pid);
}

/* ── argv analysis ───────────────────────────────────────────────────── */

struct plan {
    char **argv;      /* the compiler command, NULL-terminated */
    int argc;
    int out_idx;      /* index of the -o VALUE, or -1 */
    const char *out_path;
    const char *diagnostic_out_path; /* borrowed canonical native target; log only */
    const char *dep_path;
    /* -MD/-MMD was asked for, so the compiler WILL write dep_path and a
     * complete cache entry owes one back. dep_path alone is not the same
     * question: a bare -MF names a file the compiler then never writes. */
    bool want_dep;
    bool side_outputs;
    bool portable_child;
    int dep_idx;          /* index of the -MF VALUE, or -1 */
    int dep_inline_idx;   /* index of a joined -MFvalue, or -1 */
    int mt_idx;           /* index of the -MT/-MQ VALUE, or -1 */
    int mt_inline_idx;    /* index of a joined -MTvalue/-MQvalue, or -1 */
    const char *mt_path;
    const char *distcc_sock; /* resolved once for both keying and dispatch */
    char dep_buf[PATH_MAX];
    int *src;         /* indexes of .c inputs */
    int src_n;
    int *blob;        /* indexes of existing non-source file inputs */
    int blob_n;
    char **libdir;    /* -L directories */
    int libdir_n;
    bool named_lib;
    /* Inputs named INSIDE an @response-file, plus the response file itself.
     * They are file inputs like any other; they simply are not spelled on
     * the command line. Owned strings, because nothing in argv points at
     * them. */
    char **rsp;
    int rsp_n;
    const char *bypass;
};

static bool has_suffix(const char *s, const char *suf)
{
    size_t ls = strlen(s), lf = strlen(suf);
    return ls >= lf && strcmp(s + ls - lf, suf) == 0;
}

static bool is_regular(const char *p)
{
    struct stat st;
    return stat(p, &st) == 0 && S_ISREG(st.st_mode);
}

/* Only these positional inputs are inert linker data. An unrecognized file
 * may be a compiler source selected by its suffix; hashing its raw bytes
 * without preprocessing would miss headers. */
static bool is_link_input(const char *p)
{
    return has_suffix(p, ".o") || has_suffix(p, ".a") ||
           has_suffix(p, ".so") || has_suffix(p, ".dylib") ||
           has_suffix(p, ".obj") || has_suffix(p, ".lib");
}

/* Grow-on-demand list of owned input paths harvested from response files. */
static bool plan_push_rsp(struct plan *pl, const char *path, size_t len)
{
    if (len == 0)
        return true;
    char *copy = zcl_malloc(len + 1u, "zcc response-file input");
    if (!copy) {
        pl->bypass = "out of memory";
        return false;
    }
    memcpy(copy, path, len);
    copy[len] = '\0';
    if (!is_regular(copy)) {
        /* A token that names no readable file cannot be keyed on, and
         * guessing what it meant is how a cache starts lying. */
        free(copy);
        pl->bypass = "response file names something this cache cannot stat";
        return false;
    }
    char **np = zcl_realloc(pl->rsp, ((size_t)pl->rsp_n + 1u) * sizeof *np,
                            "zcc response-file inputs");
    if (!np) {
        free(copy);
        pl->bypass = "out of memory";
        return false;
    }
    pl->rsp = np;
    pl->rsp[pl->rsp_n++] = copy;
    return true;
}

static bool plan_push_rsp_link(struct plan *pl, const unsigned char *bytes,
                               size_t len)
{
    char token[PATH_MAX];
    if (len == 0 || len >= sizeof token || memchr(bytes, '\0', len)) {
        pl->bypass = "response file input type not modeled";
        return false;
    }
    memcpy(token, bytes, len);
    token[len] = '\0';
    if (strpbrk(token, "\"'\\") != NULL) {
        pl->bypass = "response file uses quoting this cache does not parse";
        return false;
    }
    if (token[0] == '-' || token[0] == '@' || !is_link_input(token)) {
        pl->bypass = "response file input type not modeled";
        return false;
    }
    return plan_push_rsp(pl, (const char *)bytes, len);
}

/* A response file (`@path`) is how one link names thousands of objects
 * without overflowing ARG_MAX. Every one of those objects is an input, yet
 * none of them appears in argv — so a cache that keys only on what argv
 * names sees a link whose inputs never change. This tree hit exactly that:
 * an edited test object recompiled, relinked, and the resulting binary still
 * ran the OLD code, because the link was served from the cache on a key that
 * had not moved. A suite then reported results for a function that no longer
 * existed in the source. Absorb the listed files as the real inputs they
 * are, and hash the response file itself so a changed object LIST changes
 * the key too.
 *
 * Only whitespace-separated plain paths are understood. Quoting and
 * backslash escapes are legal in GNU response files; rather than key on a
 * guess about them, a response file that uses them bypasses the cache. */
static bool plan_absorb_response_file(struct plan *pl, const char *path)
{
    struct buf b = { 0 };
    if (!read_file(path, &b)) {
        buf_free(&b);
        pl->bypass = "response file could not be read";
        return false;
    }
    /* The list itself is an input: dropping one object changes nothing about
     * the remaining objects' bytes. */
    if (!plan_push_rsp(pl, path, strlen(path))) {
        buf_free(&b);
        return false;
    }
    size_t i = 0;
    while (i < b.len) {
        while (i < b.len && isspace((unsigned char)b.p[i]))
            i++;
        if (i >= b.len)
            break;
        if (b.p[i] == '"' || b.p[i] == '\'' || b.p[i] == '\\') {
            buf_free(&b);
            pl->bypass = "response file uses quoting this cache does not parse";
            return false;
        }
        size_t start = i;
        while (i < b.len && !isspace((unsigned char)b.p[i]))
            i++;
        if (!plan_push_rsp_link(pl, b.p + start, i - start)) {
            buf_free(&b);
            return false;
        }
    }
    buf_free(&b);
    return true;
}

static bool plan_parse_input(struct plan *pl, const char *a, int i)
{
    if (a[0] == '@' && a[1])
        return plan_absorb_response_file(pl, a + 1);
    if (strcmp(a, "-x") == 0 ||
        (strncmp(a, "-x", 2) == 0 && a[2]) ||
        strcmp(a, "-include") == 0 || strcmp(a, "-imacros") == 0) {
        pl->bypass = "explicit language or hidden include not modeled";
        return false;
    }
    if (a[0] == '-') {
        pl->named_lib |= strncmp(a, "-l", 2) == 0 && a[2] != '\0';
        return true;
    }
    if (has_suffix(a, ".c")) {
        pl->src[pl->src_n++] = i;
        return true;
    }
    if (is_regular(a)) {
        if (!is_link_input(a)) {
            pl->bypass = "input file type not modeled";
            return false;
        }
        pl->blob[pl->blob_n++] = i;
    }
    return true;
}

#if defined(__linux__)
/* Options that change WHICH file `-lX` names, or that this cache does not
 * model, so a link carrying one keeps bypassing. The -Wl, allowlist holds
 * only options that leave library selection alone; a second ",-" in the same
 * argument could smuggle -L or -Bstatic past the prefix, so it is refused. */
static bool linker_option_keeps_search(const char *a)
{
    static const char *const safe[] = {
        "-Wl,-z,", "-Wl,--gc-sections", "-Wl,--build-id", "-Wl,-rpath,",
        "-Wl,--as-needed", "-Wl,--no-as-needed", "-Wl,-Bsymbolic",
        "-Wl,--hash-style=", "-Wl,-O1", "-Wl,--export-dynamic",
        "-Wl,-export-dynamic", "-Wl,--unresolved-symbols=",
    };
    for (size_t i = 0; i < sizeof safe / sizeof safe[0]; i++)
        if (strncmp(a, safe[i], strlen(safe[i])) == 0)
            return strstr(a + 4, ",-") == NULL;
    return false;
}

static bool arg_blocks_library_search(const char *a)
{
    static const char *const exact[] = {
        "-static", "-static-pie", "-nostdlib", "-nodefaultlibs",
        "-Xlinker", "-m32", "-mx32", "-target", "-arch",
    };
    static const char *const prefix[] = {
        "--sysroot", "-isysroot", "-B", "-T", "-specs", "-fuse-ld",
        "--target", "-l:", "-Wl,-static", "-Wl,-Bstatic", "-Wl,-Bdynamic",
    };
    for (size_t i = 0; i < sizeof exact / sizeof exact[0]; i++)
        if (strcmp(a, exact[i]) == 0)
            return true;
    for (size_t i = 0; i < sizeof prefix / sizeof prefix[0]; i++)
        if (strncmp(a, prefix[i], strlen(prefix[i])) == 0)
            return true;
    return strncmp(a, "-Wl,", 4) == 0 && !linker_option_keeps_search(a);
}

/* True when the linker's default library search is the only thing that can
 * pick a `-lX` file, so hash_named_libs can replay it. Absorbed @response
 * files are restricted to plain link inputs (never flags). */
static bool named_lib_search_resolvable(const struct plan *pl)
{
    for (int i = 1; i < pl->argc; i++)
        if (arg_blocks_library_search(pl->argv[i]))
            return false;
    return true;
}
#else
static bool named_lib_search_resolvable(const struct plan *pl)
{
    (void)pl;
    return false;
}
#endif

/* Probe one library candidate path: 1 regular file exists, 0 provably absent
 * (ENOENT/ENOTDIR), -1 any other stat error, overflow, or non-regular entry. */
static int lib_stat_candidate(const char *dir, size_t dlen, const char *name,
                              const char *ext, char out[PATH_MAX])
{
    int n = snprintf(out, PATH_MAX, "%.*s/lib%s%s", (int)dlen, dir, name, ext);
    if (n <= 0 || n >= PATH_MAX)
        return -1;
    struct stat st;
    if (stat(out, &st) != 0)
        return (errno == ENOENT || errno == ENOTDIR) ? 0 : -1;
    return S_ISREG(st.st_mode) ? 1 : -1;
}

/* Used only when default library search is blocked (-static, -fuse-ld, etc.):
 * require an archive in -L and reject any .so candidate or stat error in -L so
 * ambiguous or unreadable resolution cleanly bypasses instead of unkeyable. */
static bool lib_in_libdirs(const struct plan *pl, const char *name)
{
    if (!name[0] || name[0] == ':' || strchr(name, '/'))
        return false;
    bool found_a = false;
    for (int d = 0; d < pl->libdir_n; d++) {
        char cand[PATH_MAX];
        size_t dlen = strlen(pl->libdir[d]);
#if defined(__linux__)
        if (lib_stat_candidate(pl->libdir[d], dlen, name, ".so", cand) != 0)
            return false;
#endif
        int ar = lib_stat_candidate(pl->libdir[d], dlen, name, ".a", cand);
        if (ar < 0)
            return false;
        found_a |= ar > 0;
    }
    return found_a;
}

static bool all_named_libs_in_libdirs(const struct plan *pl)
{
    if (pl->libdir_n == 0)
        return false;
    for (int i = 1; i < pl->argc; i++) {
        const char *a = pl->argv[i];
        if (strncmp(a, "-l", 2) == 0 && a[2] && !lib_in_libdirs(pl, a + 2))
            return false;
    }
    return true;
}

static void plan_named_library_bypass(struct plan *pl)
{
    /* Libraries under an explicit -L resolve in hash_named_libs by directory.
     * Remaining -lX entries resolve through the compiler's own search path,
     * which hash_named_libs replays when no option can alter it. Parse all
     * arguments first: a later -L still counts. */
    if (pl->named_lib && !named_lib_search_resolvable(pl) &&
        !all_named_libs_in_libdirs(pl))
        pl->bypass = "named library has no explicit search directory";
}

/* True, with the bypass reason set, for a flag that makes the invocation
 * something this cache never serves. */
static bool plan_flag_bypasses(struct plan *pl, const char *a)
{
    if (strcmp(a, "-E") == 0 || strcmp(a, "-M") == 0 ||
        strcmp(a, "-MM") == 0) {
        pl->bypass = "preprocessor-only invocation";
        return true;
    }
    if (!strcmp(a, "-fstack-usage") || !strncmp(a, "-save-temps", 11) ||
        !strncmp(a, "-fdump-", 7) || !strncmp(a, "-gsplit-dwarf", 13) ||
        !strncmp(a, "-fsave-optimization-record", 26) || !strncmp(a, "-fcallgraph-info", 16))
        pl->side_outputs = true;
    if (strcmp(a, "--coverage") == 0 || strncmp(a, "-fprofile", 9) == 0 ||
        strcmp(a, "-ftest-coverage") == 0) {
        pl->bypass = "coverage writes artifacts beside the object";
        return true;
    }
    return false;
}

/* -MT/-MQ in either spelling. True when `a` was one; `*ip` moves past a
 * separate value. */
static bool plan_parse_target_option(struct plan *pl, int argc, char **argv,
                                     int *ip)
{
    int i = *ip;
    const char *a = argv[i];
    if ((strcmp(a, "-MT") == 0 || strcmp(a, "-MQ") == 0) && i + 1 < argc) {
        /* -MT/-MQ NAME the make target in the depfile. Their value is an
         * object path, not an input. Leaving it unconsumed made it look
         * like a positional input, which broke the -E probe and silently
         * bypassed EVERY node object in this repository. The value is
         * recorded so the key can placeholder it and serve() can rewrite
         * the restored depfile onto the current target. */
        pl->mt_idx = ++i;
        pl->mt_path = argv[i];
    } else if ((strncmp(a, "-MT", 3) == 0 || strncmp(a, "-MQ", 3) == 0) &&
               a[3]) {
        pl->mt_inline_idx = i;
        pl->mt_path = a + 3;
    } else {
        return false;
    }
    *ip = i;
    return true;
}

/* The depfile options. True when `a` was one; `*ip` moves past a separate
 * value. */
static bool plan_parse_dep_option(struct plan *pl, int argc, char **argv,
                                  int *ip, bool *want_dep,
                                  const char **dep_explicit)
{
    int i = *ip;
    const char *a = argv[i];
    if (strcmp(a, "-MD") == 0 || strcmp(a, "-MMD") == 0) {
        *want_dep = true;
    } else if (strcmp(a, "-MF") == 0 && i + 1 < argc) {
        *dep_explicit = argv[++i];
        pl->dep_idx = i;
    } else if (strncmp(a, "-MF", 3) == 0 && a[3]) {
        *dep_explicit = a + 3;
        pl->dep_inline_idx = i;
    } else if (!plan_parse_target_option(pl, argc, argv, &i)) {
        return false;
    }
    *ip = i;
    return true;
}

/* -L in either spelling. True when `a` was one. */
static bool plan_parse_libdir(struct plan *pl, int argc, char **argv, int *ip)
{
    int i = *ip;
    const char *a = argv[i];
    if (strcmp(a, "-L") == 0 && i + 1 < argc)
        pl->libdir[pl->libdir_n++] = argv[++i];
    else if (strncmp(a, "-L", 2) == 0 && a[2])
        pl->libdir[pl->libdir_n++] = argv[i] + 2;
    else
        return false;
    *ip = i;
    return true;
}

/* One argument of the command line. False stops planning (the bypass reason
 * is set). */
static bool plan_parse_arg(struct plan *pl, int argc, char **argv, int *ip,
                           bool *want_dep, const char **dep_explicit)
{
    int i = *ip;
    const char *a = argv[i];
    if (strcmp(a, "-o") == 0 && i + 1 < argc) {
        pl->out_idx = ++i;
        pl->out_path = argv[i];
    } else if (plan_flag_bypasses(pl, a)) {
        return false;
    } else if (plan_parse_dep_option(pl, argc, argv, &i, want_dep,
                                     dep_explicit) ||
               plan_parse_libdir(pl, argc, argv, &i)) {
        /* consumed */
    } else if (!plan_parse_input(pl, a, i)) {
        return false;
    }
    *ip = i;
    return true;
}

/* Where the dependency file goes: the explicit -MF, else the output with its
 * suffix swapped when -MD/-MMD asked for one. */
static void plan_resolve_dep_path(struct plan *pl, bool want_dep,
                                  const char *dep_explicit)
{
    if (dep_explicit) {
        pl->dep_path = dep_explicit;
    } else if (want_dep) {
        /* gcc -MD without -MF writes <output-with-.d>. */
        snprintf(pl->dep_buf, sizeof pl->dep_buf, "%s", pl->out_path);
        char *dot = strrchr(pl->dep_buf, '.');
        char *slash = strrchr(pl->dep_buf, '/');
        if (dot && (!slash || dot > slash))
            *dot = '\0';
        size_t n = strlen(pl->dep_buf);
        if (n + 3u < sizeof pl->dep_buf) {
            memcpy(pl->dep_buf + n, ".d", 3);
            pl->dep_path = pl->dep_buf;
        }
    }
}

static void plan_check_destinations(struct plan *pl)
{
    if (pl->want_dep && (!pl->dep_path || !strcmp(pl->dep_path, "-")))
        pl->bypass = "no regular dependency destination";
    struct stat st;
    if ((lstat(pl->out_path, &st) == 0 && !S_ISREG(st.st_mode)) ||
        (pl->dep_path && lstat(pl->dep_path, &st) == 0 && !S_ISREG(st.st_mode)))
        pl->bypass = "non-regular output";
}

static void plan_build(struct plan *pl, int argc, char **argv)
{
    pl->argv = argv;
    pl->argc = argc;
    pl->out_idx = -1;
    pl->dep_idx = -1;
    pl->dep_inline_idx = -1;
    pl->mt_idx = -1;
    pl->mt_inline_idx = -1;
    pl->mt_path = NULL;
    pl->src = zcl_calloc((size_t)argc, sizeof *pl->src, "zcc sources");
    pl->blob = zcl_calloc((size_t)argc, sizeof *pl->blob, "zcc blob inputs");
    pl->libdir = zcl_calloc((size_t)argc, sizeof *pl->libdir, "zcc -L dirs");
    if (!pl->src || !pl->blob || !pl->libdir) {
        pl->bypass = "out of memory";
        return;
    }

    bool want_dep = false;
    const char *dep_explicit = NULL;

    for (int i = 1; i < argc; i++)
        if (!plan_parse_arg(pl, argc, argv, &i, &want_dep, &dep_explicit))
            return;

    if (!pl->out_path || strcmp(pl->out_path, "-") == 0) {
        pl->bypass = "no single -o artifact";
        return;
    }
    if (pl->src_n == 0 && pl->blob_n == 0 && pl->rsp_n == 0) {
        pl->bypass = "no file inputs to key on";
        return;
    }
    pl->want_dep = want_dep;
    plan_resolve_dep_path(pl, want_dep, dep_explicit);
    plan_check_destinations(pl);
    plan_named_library_bypass(pl);
}

static void plan_free(struct plan *pl)
{
    for (int i = 0; i < pl->rsp_n; i++)
        free(pl->rsp[i]);
    free(pl->rsp);
    free(pl->libdir);
    free(pl->blob);
    free(pl->src);
    memset(pl, 0, sizeof *pl);
}

/* ── keying ──────────────────────────────────────────────────────────── */

/* THE RECORDED WORKING DIRECTORY.
 *
 * -g writes the working directory into the object as DW_AT_comp_dir, so the
 * directory is part of the artifact's identity even though it appears in no
 * flag. It is the RECORDED directory that is part of that identity, though,
 * not the real one, and this repository compiles everything with
 * -ffile-prefix-map=$(CURDIR)=/zclassic23 (Makefile REPRO_CFLAGS) precisely
 * so the recorded one is a constant. Hashing the raw getcwd() therefore keyed
 * on a path the compiler had already erased: two checkouts produced
 * byte-identical objects and this cache called the second one a miss. Every
 * worktree got a 100% cold compile cache — measured 5.0% fleet hit rate with
 * 24 worktrees on one host, 195 GB of cache serving almost nothing.
 *
 * What goes in the key is therefore the directory the compiler will ACTUALLY
 * record: getcwd() with the prefix maps named in argv applied to it.
 *
 * GCC's parsing and matching rules, each VERIFIED on this toolchain rather
 * than assumed, because a wrong rule here serves a wrong object:
 *   - -ffile-prefix-map=ARG and -fdebug-prefix-map=ARG split ARG into OLD and
 *     NEW at the LAST '=', not the first. A build directory whose name
 *     contains '=' IS remapped by a map naming it, and a replacement that
 *     contains '=' is NOT parsed as one.
 *   - the match is a raw string prefix with no directory-boundary check:
 *     OLD=/a/plain rewrites /a/plainX to <NEW>X, so the remainder is appended
 *     verbatim.
 *   - when several maps match, the LAST one on the command line wins.
 *   - -fmacro-prefix-map moves __FILE__, never DW_AT_comp_dir, and is
 *     deliberately not consulted here.
 *
 * SAFETY DIRECTION. Every case this cannot model with certainty — no map, an
 * unparseable value, a getcwd() that failed — falls back to hashing the real
 * cwd exactly as before. This change may only ever make the key match MORE
 * builds that produce identical bytes; it must never make the key weaker in a
 * case that was not proven, so do not "simplify" a fallback away. */

/* The length of the prefix-map option name at the head of `a`, or 0 when `a`
 * is not one of the two options that can move DW_AT_comp_dir. */
static size_t prefix_map_opt(const char *a)
{
    static const char *const opt[] = { "-ffile-prefix-map=",
                                       "-fdebug-prefix-map=" };
    for (size_t i = 0; i < sizeof opt / sizeof opt[0]; i++) {
        size_t n = strlen(opt[i]);
        if (strncmp(a, opt[i], n) == 0)
            return n;
    }
    return 0;
}

/* Split a map's OLD=NEW value at the last '=' and report whether OLD is a
 * prefix of `cwd`, which is exactly when this map is the one that rewrites
 * the recorded directory. On a match `old_len` is OLD's length and `repl`
 * points at NEW inside `val`. */
static bool prefix_map_covers(const char *val, const char *cwd,
                              size_t *old_len, const char **repl)
{
    const char *eq = strrchr(val, '=');
    if (!eq)
        return false;
    size_t n = (size_t)(eq - val);
    /* An OLD of "", "/" or a relative path would rewrite paths this cache has
     * not reasoned about — every system header, for one. Decline to model it
     * and keep the raw cwd in the key. */
    if (n < 2u || val[0] != '/')
        return false;
    if (strncmp(cwd, val, n) != 0)
        return false;
    *old_len = n;
    *repl = eq + 1;
    return true;
}

/* Does this invocation write GCC LTO IR? MEASURED, and the reason this whole
 * mechanism has to be able to decline: a slim -flto object is NOT made
 * directory-independent by a prefix map. Same source, same pinned
 * -frandom-seed, two directories, the repository's release flag set with
 * -ffile-prefix-map pointing each one at /zclassic23 — the non-LTO objects
 * come out byte-identical and the LTO objects do not (they differ inside the
 * streamed .gnu.lto_* IR, which the map never touches). Sharing an LTO object
 * across directories would hand the linker IR carrying another checkout's
 * identity, so an -flto compile keeps the real cwd in its key and stays
 * unshared. -fno-lto later on the command line wins, as it does for GCC. */
static bool lto_in_effect(const struct plan *pl)
{
    bool lto = false;
    for (int i = 1; i < pl->argc; i++) {
        const char *a = pl->argv[i];
        if (strcmp(a, "-fno-lto") == 0)
            lto = false;
        else if (strcmp(a, "-flto") == 0 || strncmp(a, "-flto=", 6) == 0)
            lto = true;
    }
    return lto;
}

/* The directory the compiler will record, given the real one. False means no
 * map applies, or none can be trusted to, and the real cwd is the answer. */
static bool recorded_cwd(const struct plan *pl, const char *cwd,
                         char out[PATH_MAX])
{
    if (lto_in_effect(pl))
        return false;
    size_t old_len = 0;
    const char *repl = NULL;
    for (int i = 1; i < pl->argc; i++) {
        size_t opt = prefix_map_opt(pl->argv[i]);
        size_t n;
        const char *r;
        if (opt && prefix_map_covers(pl->argv[i] + opt, cwd, &n, &r)) {
            old_len = n; /* a later matching option overrides an earlier one */
            repl = r;
        }
    }
    if (!repl)
        return false;
    int w = snprintf(out, PATH_MAX, "%s%s", repl, cwd + old_len);
    return w > 0 && (size_t)w < PATH_MAX;
}

/* THE MAPPED ROOT, for paths other than the cwd.
 *
 * The recorded cwd above makes two checkouts share a key when every path in
 * the invocation is relative, which is how the Makefile spells it. A compile
 * that names an include directory or its source by ABSOLUTE path under the
 * checkout (a tool, an IDE, a fleet host that launches from another root)
 * still keyed on the checkout twice more: the -I/-iquote argv string, and the
 * `# N "/abs/header.h"` line markers cpp writes into the level-2 text. MEASURED
 * with the real flag set from two roots: relative -I shares a key and hits;
 * absolute -I produced two keys and two byte-IDENTICAL objects (cmp clean),
 * the markers and the argv strings being the only differing inputs.
 *
 * The prefix map proves that independence only when it is the whole story, so
 * this is deliberately narrower than recorded_cwd(): exactly ONE
 * -ffile-prefix-map option, no -fdebug-/-fmacro-prefix-map, no LTO and no
 * response file (whose flags this scan cannot see), and that one option must
 * cover the cwd. Then a path that starts with its OLD is hashed as the
 * NEW-rooted form GCC itself writes into the artifact (raw string prefix, the
 * remainder appended verbatim, exactly as for the cwd). Anything else — a path
 * outside the mapped root, a second map, a backslash-escaped marker — is
 * hashed raw, exactly as before. File CONTENT is never affected: the level-2
 * text still carries every header's bytes. */
struct rootmap {
    char old[PATH_MAX];
    size_t old_len;
    char repl[PATH_MAX];
};

/* Flags whose side files (profile data, dumps, call graphs, stack usage,
 * saved temporaries) are written beside the object and can name the root. */
static bool root_map_flag_declines(const char *a)
{
    return strncmp(a, "-fprofile", 9) == 0 || strcmp(a, "-p") == 0 ||
           strcmp(a, "-pg") == 0 || strncmp(a, "-fdump", 6) == 0 ||
           strncmp(a, "-fcallgraph-info", 16) == 0 ||
           strcmp(a, "-fstack-usage") == 0 ||
           strncmp(a, "-save-temps", 11) == 0 ||
           strcmp(a, "--coverage") == 0 || strcmp(a, "-ftest-coverage") == 0;
}

static bool root_map_eligible(const struct plan *pl)
{
    const char *portable = getenv("ZCC_PORTABLE_ENV");
    if (pl->dep_path && (!pl->want_dep || pl->src_n != 1 ||
                         !portable || strcmp(portable, "1") != 0))
        return false;
    return !lto_in_effect(pl) && pl->rsp_n == 0;
}

static bool root_map(const struct plan *pl, const char *cwd,
                     struct rootmap *rm)
{
    if (!root_map_eligible(pl))
        return false;
    int file_maps = 0;
    size_t old_len = 0;
    const char *repl = NULL;
    for (int i = 1; i < pl->argc; i++) {
        const char *a = pl->argv[i];
        if (strncmp(a, "-fdebug-prefix-map=", 19) == 0 ||
            strncmp(a, "-fmacro-prefix-map=", 19) == 0 ||
            root_map_flag_declines(a))
            return false;
        if (strncmp(a, "-ffile-prefix-map=", 18) != 0)
            continue;
        file_maps++;
        if (!prefix_map_covers(a + 18, cwd, &old_len, &repl))
            return false;
    }
    if (file_maps != 1 || !repl || old_len >= sizeof rm->old ||
        strlen(repl) >= sizeof rm->repl)
        return false;
    /* Depfile relocation needs a complete directory prefix. */
    if (pl->want_dep && old_len != strlen(cwd))
        return false;
    memcpy(rm->old, cwd, old_len);
    rm->old[old_len] = '\0';
    rm->old_len = old_len;
    snprintf(rm->repl, sizeof rm->repl, "%s", repl);
    return true;
}

/* Does `p` lie under the mapped root? Then `*rest` is what follows OLD. */
static bool root_map_covers(const struct rootmap *rm, const char *p,
                            const char **rest)
{
    if (!rm || strncmp(p, rm->old, rm->old_len) != 0)
        return false;
    *rest = p + rm->old_len;
    return true;
}

/* Hash one path-valued argument: the mapped form when a map covers it, raw
 * otherwise. `prefix_len` bytes of `a` (an option name such as "-I") precede
 * the path. */
static void hash_mapped_path(struct sha3_256_ctx *h, const struct rootmap *rm,
                             const char *a, size_t prefix_len)
{
    const char *rest;
    if (root_map_covers(rm, a + prefix_len, &rest)) {
        hstr(h, "zcc:root-path");
        hfield(h, a, prefix_len);
        hstr(h, rm->repl);
        hstr(h, rest);
    } else
        hstr(h, a);
}

/* Length of an include-directory option name at the head of `a` (0: not one),
 * and whether the path is the NEXT argument (`-isystem dir`) or glued on. */
static size_t dir_opt_len(const char *a, bool *separate)
{
    static const char *const opt[] = { "-I", "-iquote", "-isystem",
                                       "-idirafter" };
    for (size_t i = 0; i < sizeof opt / sizeof opt[0]; i++) {
        size_t n = strlen(opt[i]);
        if (strncmp(a, opt[i], n) == 0) {
            *separate = a[n] == '\0';
            return n;
        }
    }
    return 0;
}

static bool plan_src_index(const struct plan *pl, int idx)
{
    for (int i = 0; i < pl->src_n; i++)
        if (pl->src[i] == idx)
            return true;
    return false;
}

/* argv with the -o VALUE replaced by a fixed placeholder: the artifact's
 * destination must not change the key, but every other flag must. */
/* Where an artifact is WRITTEN does not change the bytes written, so the key
 * must not contain it. This is not a nicety: the node's per-object rule
 * compiles into a fresh mktemp staging directory and publishes atomically, so
 * `-o` and `-MF` both carry a random path on every single invocation. Hashing
 * them verbatim gave this cache a 0% hit rate on 1733 objects while looking
 * perfectly healthy.
 *
 * `-MT`/`-MQ` used to stay in the key because they appear inside the
 * depfile. That was correct for the depfile bytes and wrong for the object
 * bytes: the epoch publisher's -MT value is the epoch-qualified object path,
 * so a new compile epoch — including a Makefile comment that only changes
 * BUILD_SYSTEM_ID — missed every TU. The key now placeholders the value the
 * same way it placeholders `-o`. store()/serve() rewrite the depfile target
 * so make still receives the current path.
 *
 * A prefix map that covers `cwd` gets the same treatment for the same reason:
 * the flag spells out the very build directory the compiler is being told to
 * erase, so hashing it verbatim would reintroduce the path that the recorded
 * comp_dir above just took out, and the two halves have to agree or nothing
 * is shared. Its EFFECT is already in the key as that recorded directory;
 * what stays here is which option it was (-ffile- also moves __FILE__,
 * -fdebug- does not) and what it maps to. `cwd` is NULL — and every argument
 * hashed verbatim — whenever the caller could not model the maps. */
/* A path-valued argument under the mapped root, hashed in mapped form. False
 * when the argument is not one (the caller hashes it raw). */
static bool hash_arg_path(struct sha3_256_ctx *h, const struct plan *pl, int i,
                          const struct rootmap *rm, bool was_dir_next,
                          size_t dir_opt, bool sep)
{
    if (!rm)
        return false;
    if (was_dir_next || plan_src_index(pl, i))
        hash_mapped_path(h, rm, pl->argv[i], 0u);
    else if (dir_opt && !sep)
        hash_mapped_path(h, rm, pl->argv[i], dir_opt);
    else
        return false;
    return true;
}

static void hash_argv(struct sha3_256_ctx *h, const struct plan *pl,
                      const char *cwd, const struct rootmap *rm)
{
    bool dir_next = false; /* previous argument was a bare -I/-isystem/... */
    for (int i = 1; i < pl->argc; i++) {
        size_t opt = cwd ? prefix_map_opt(pl->argv[i]) : 0u;
        size_t old_len;
        const char *repl;
        const bool was_dir_next = dir_next;
        bool sep = false;
        size_t dir_opt = rm ? dir_opt_len(pl->argv[i], &sep) : 0u;
        dir_next = dir_opt && sep;
        if (i == pl->out_idx || i == pl->dep_idx || i == pl->mt_idx)
            hstr(h, "<output>");
        else if (i == pl->dep_inline_idx)
            hstr(h, "-MF<output>");
        else if (i == pl->mt_inline_idx)
            hstr(h, pl->argv[i][2] == 'Q' ? "-MQ<output>" : "-MT<output>");
        else if (opt && prefix_map_covers(pl->argv[i] + opt, cwd, &old_len,
                                          &repl)) {
            hstr(h, "zcc:cwd-prefix-map");
            hfield(h, pl->argv[i], opt);
            hstr(h, repl);
        } else if (!hash_arg_path(h, pl, i, rm, was_dir_next, dir_opt, sep))
            hstr(h, pl->argv[i]);
    }
}

static bool resolve_cc(const char *cc, char out[PATH_MAX])
{
    if (strchr(cc, '/')) {
        snprintf(out, PATH_MAX, "%s", cc);
        return is_regular(out);
    }
    const char *path = getenv("PATH");
    if (!path)
        path = "/usr/bin:/bin";
    const char *p = path;
    while (*p) {
        const char *sep = strchr(p, ':');
        size_t n = sep ? (size_t)(sep - p) : strlen(p);
        if (n > 0 && n + 1u + strlen(cc) < PATH_MAX) {
            snprintf(out, PATH_MAX, "%.*s/%s", (int)n, p, cc);
            if (access(out, X_OK) == 0)
                return true;
        }
        if (!sep)
            break;
        p = sep + 1;
    }
    return false;
}

static int env_entry_compare(const void *a, const void *b)
{
    const char *const *ea = a, *const *eb = b;
    return strcmp(*ea, *eb);
}

static bool env_same_name(const char *a, const char *b)
{
    const char *end = strchr(a, '=');
    return end && strncmp(a, b, (size_t)(end - a) + 1u) == 0;
}

/* Environment entries that name only WHERE this process runs or WHERE the
 * compiler puts scratch files, never WHAT it emits. Measured: devbuild gives
 * every job a fresh TMPDIR (same tree, two jobs, two MISSes) and PWD differs
 * per worktree (two worktrees at one commit shared 0 of 4122 keys; pinning
 * PWD alone made them equal).
 *  - PWD: the working directory is already keyed, through getcwd() with the
 *    argv prefix maps applied (recorded_cwd). The raw PWD value is the same
 *    fact spelled again, and it defeated that normalization. PWD is also
 *    stripped from the compiler's environment (orchestration_env), because
 *    GCC records $PWD in preference to getcwd() when both name the same
 *    directory: the child must see only the directory the key models.
 *  - TMPDIR, TMP, TEMP: select only the directory of the compiler's own
 *    temporary files (cc1 output, as input, LTO ltrans). Those files are
 *    deleted and their names reach a non-save-temps object nowhere. They stay
 *    in the child environment: a sandbox may have no writable /tmp.
 * keep_tmp restores TMPDIR, TMP and TEMP to the key for an invocation where a
 * temp name can reach the artifact: -save-temps, -dumpdir, -dumpbase, LTO,
 * or a response file whose flags this scan cannot see. -frandom-seed is NOT a
 * trigger: it pins the only seed a temp name could otherwise reach, and every
 * TU in this tree passes it (Makefile ZCL_TU_RANDOM_SEED). Entries outside
 * key_env_allowed()'s allowlist are not hashed at all. */
static bool key_env_ignored(const char *entry, bool keep_tmp)
{
    if (child_env_excluded(entry)) return true;
    if (keep_tmp) return false;
    static const char *const names[] = { "TMPDIR=", "TMP=", "TEMP=" };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        if (strncmp(entry, names[i], strlen(names[i])) == 0)
            return true;
    return false;
}

/* Can a compiler temp-file name reach this invocation's artifact? Absorbed
 * @response files contain only plain link input filenames, never flags. */
static bool tmpdir_may_reach_object(const struct plan *pl)
{
    if (lto_in_effect(pl)) return true;
    for (int i = 1; i < pl->argc; i++) {
        const char *a = pl->argv[i];
        if (strncmp(a, "-save-temps", 11) == 0 ||
            strncmp(a, "-dumpdir", 8) == 0 ||
            strncmp(a, "-dumpbase", 9) == 0)
            return true;
    }
    return false;
}

/* WHICH environment entries can change what the compiler writes.
 *
 * Hashing the whole environment made every host and account its own key space
 * (HOME, USER, LOGNAME, the per-session variables orchestration_env() lists
 * one at a time, and whatever a shell happens to export): a fleet host and a
 * lane could never share a compile result. When ZCC_PORTABLE_ENV=1 and the
 * driver is a stock one (see env_key_mode_for), the key binds an ALLOWLIST —
 * the variables a compiler driver, its preprocessor, assembler or linker
 * actually read — and compiler_child_env(true) strips every non-allowlisted
 * entry (retaining PATH and TMPDIR/TMP/TEMP) from the compiler child so it
 * cannot observe unkeyed environment state.
 *   exact names: CPATH, C_INCLUDE_PATH, CPLUS_INCLUDE_PATH, OBJC_INCLUDE_PATH,
 *     OBJCPLUS_INCLUDE_PATH, LIBRARY_PATH, COMPILER_PATH, SYSROOT (search
 *     paths and prefixes); DEPENDENCIES_OUTPUT, SUNPRO_DEPENDENCIES (extra
 *     depfile output); SOURCE_DATE_EPOCH, TZ (__DATE__/__TIME__); LANG,
 *     LANGUAGE, COLUMNS (diagnostic text and wrapping, which a hit replays);
 *     GNUTARGET, LDEMULATION (linker); SDKROOT, DEVELOPER_DIR, TOOLCHAINS,
 *     MACOSX_/IPHONEOS_/TVOS_/WATCHOS_DEPLOYMENT_TARGET, INCLUDE, LIB, LIBPATH,
 *     MSYSTEM (Apple and Windows toolchain selection).
 *   prefixes: LC_ (locale), LD_ (loader and linker: LD_PRELOAD,
 *     LD_LIBRARY_PATH, LD_RUN_PATH), GCC_ (GCC_EXEC_PREFIX, GCC_COLORS,
 *     GCC_COMPARE_DEBUG ...), COLLECT_, CCC_, CC_PRINT_, CLANG_, RC_.
 *   TMPDIR, TMP, TEMP only when keep_tmp says a temp name can reach the
 *     artifact (see key_env_ignored).
 *   PATH only when ENV_KEY_ALLOW_PATH: a compile-only run resolves cc1 and as
 *     through -print-prog-name (their bytes are hashed in hash_toolchain), but
 *     a link finds ld through PATH and nothing else hashes it. */
enum env_key_mode {
    ENV_KEY_FULL,           /* every entry not excluded from the child */
    ENV_KEY_ALLOW,          /* the allowlist above */
    ENV_KEY_ALLOW_PATH,     /* the allowlist plus PATH */
};

static bool key_env_allowed(const char *entry, bool keep_tmp, bool with_path)
{
    static const char *const names[] = {
        "CPATH=", "C_INCLUDE_PATH=", "CPLUS_INCLUDE_PATH=",
        "OBJC_INCLUDE_PATH=", "OBJCPLUS_INCLUDE_PATH=", "LIBRARY_PATH=",
        "COMPILER_PATH=", "SYSROOT=", "DEPENDENCIES_OUTPUT=",
        "SUNPRO_DEPENDENCIES=", "SOURCE_DATE_EPOCH=", "TZ=", "LANG=",
        "LANGUAGE=", "COLUMNS=", "GNUTARGET=", "LDEMULATION=", "SDKROOT=",
        "DEVELOPER_DIR=", "TOOLCHAINS=", "MACOSX_DEPLOYMENT_TARGET=",
        "IPHONEOS_DEPLOYMENT_TARGET=", "TVOS_DEPLOYMENT_TARGET=",
        "WATCHOS_DEPLOYMENT_TARGET=", "INCLUDE=", "LIB=", "LIBPATH=",
        "MSYSTEM=", "ZCC_PORTABLE_ENV=",
    };
    static const char *const prefixes[] = {
        "LC_", "LD_", "GCC_", "COLLECT_", "CCC_", "CC_PRINT_", "CLANG_", "RC_",
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        if (strncmp(entry, names[i], strlen(names[i])) == 0)
            return true;
    for (size_t i = 0; i < sizeof prefixes / sizeof prefixes[0]; i++)
        if (strncmp(entry, prefixes[i], strlen(prefixes[i])) == 0)
            return true;
    if (with_path && strncmp(entry, "PATH=", 5) == 0)
        return true;
    if (keep_tmp)
        return strncmp(entry, "TMPDIR=", 7) == 0 ||
               strncmp(entry, "TMP=", 4) == 0 ||
               strncmp(entry, "TEMP=", 5) == 0;
    return false;
}

/* Does this invocation run the linker? Anything not compile-only does, and an
 * @response file hides the flags, so it counts too. */
static bool link_may_run(const struct plan *pl)
{
    if (pl->rsp_n > 0)
        return true;
    for (int i = 1; i < pl->argc; i++)
        if (strcmp(pl->argv[i], "-c") == 0 || strcmp(pl->argv[i], "-S") == 0)
            return false;
    return true;
}

/* CPATH is an ordered colon-separated list on POSIX. Preserve empty and
 * outside-root components. The preprocessed text still binds each header and
 * its location, just as for an absolute -I under the same prefix map. */
static void hash_cpath(struct sha3_256_ctx *h, const char *path,
                       const struct rootmap *rm)
{
    hstr(h, "zcc:mapped-cpath");
    for (;;) {
        size_t n = strcspn(path, ":");
        if (n >= rm->old_len && memcmp(path, rm->old, rm->old_len) == 0 &&
            (n == rm->old_len || path[rm->old_len] == '/')) {
            hstr(h, "mapped");
            hstr(h, rm->repl);
            hfield(h, path + rm->old_len, n - rm->old_len);
        } else {
            hstr(h, "raw");
            hfield(h, path, n);
        }
        if (path[n] == '\0')
            break;
        path += n + 1u;
    }
}

static bool hash_environment(struct sha3_256_ctx *h, bool keep_tmp,
                             enum env_key_mode mode, const struct rootmap *rm)
{
    size_t n = 0;
    for (char **ep = environ; ep && *ep; ep++)
        n++;
    const char **items = zcl_malloc((n ? n : 1u) * sizeof *items,
                                    "zcc environment key");
    if (!items)
        return false;
    for (size_t i = 0; i < n; i++)
        items[i] = environ[i];
    qsort(items, n, sizeof *items, env_entry_compare);
    bool ok = true;
    for (size_t i = 0; i < n; i++) {
        const char *e = items[i];
        if (i > 0 && env_same_name(items[i - 1u], e)) {
            ok = false;
            break;
        }
        if (key_env_ignored(e, keep_tmp))
            continue;
        if (mode != ENV_KEY_FULL &&
            !key_env_allowed(e, keep_tmp, mode == ENV_KEY_ALLOW_PATH))
            continue;
        if (rm && strncmp(e, "CPATH=", 6u) == 0)
            hash_cpath(h, e + 6u, rm);
        else
            hstr(h, e);
    }
    free(items);
    return ok;
}

#if defined(__APPLE__)
/* Apple Clang normally assembles inside the driver. With external assembly,
 * the executable chosen through -B or COMPILER_PATH is another code producer.
 * Ask the same driver to resolve it, and refuse cache admission if that fact
 * is unavailable. Version output does not identify an in-place replacement. */
static bool apple_assembler_external(const struct plan *pl)
{
    bool external = false;
    bool has_search_override = false;
    for (int i = 1; i < pl->argc; i++) {
        const char *arg = pl->argv[i];
        if (strcmp(arg, "-fno-integrated-as") == 0 ||
            strcmp(arg, "-no-integrated-as") == 0)
            external = true;
        else if (strcmp(arg, "-fintegrated-as") == 0 ||
                 strcmp(arg, "-integrated-as") == 0)
            external = false;
        if (strcmp(arg, "-B") == 0 ||
            (strncmp(arg, "-B", 2) == 0 && arg[2]))
            has_search_override = true;
    }
    return external || has_search_override;
}
#endif

#if defined(__APPLE__) || defined(__linux__)
static char **apple_tool_query_argv(const struct plan *pl,
                                    const char *query_flag)
{
    char **query = zcl_calloc((size_t)pl->argc + 2u, sizeof(*query),
                              "zcc Apple tool query argv");
    if (!query) return NULL;
    int n = 0;
    query[n++] = pl->argv[0];
    for (int i = 1; i < pl->argc; i++) {
        const char *arg = pl->argv[i];
        bool value = strcmp(arg, "-B") == 0 ||
                     strcmp(arg, "-target") == 0 ||
                     strcmp(arg, "--target") == 0 ||
                     strcmp(arg, "-arch") == 0;
        if (value) {
            if (i + 1 >= pl->argc) { free(query); return NULL; }
            query[n++] = pl->argv[i];
            query[n++] = pl->argv[++i];
        } else if ((strncmp(arg, "-B", 2) == 0 && arg[2]) ||
                   strncmp(arg, "-target=", 8) == 0 ||
                   strncmp(arg, "--target=", 9) == 0) {
            query[n++] = pl->argv[i];
        }
    }
    query[n++] = (char *)query_flag;
    query[n] = NULL;
    return query;
}

static bool apple_tool_read_output(const char *scratch,
                                   char output[PATH_MAX])
{
    size_t output_len = 0;
    int fd = open(scratch, O_RDONLY | O_CLOEXEC);
    struct stat output_stat;
    bool ok = fd >= 0 && fstat(fd, &output_stat) == 0 &&
              S_ISREG(output_stat.st_mode) && output_stat.st_size >= 2 &&
              output_stat.st_size < PATH_MAX;
    if (ok) {
        while (output_len < (size_t)output_stat.st_size) {
            ssize_t got = read(fd, output + output_len,
                               (size_t)output_stat.st_size - output_len);
            if (got < 0 && errno == EINTR) continue;
            if (got <= 0) { ok = false; break; }
            output_len += (size_t)got;
        }
    }
    if (fd >= 0 && close(fd) != 0) ok = false;
    if (!ok || output[output_len - 1u] != '\n') return false;
    output[--output_len] = '\0';
    return !strchr(output, '\n') && !strchr(output, '\r');
}

static pid_t apple_tool_query_start(char *const query[], char scratch[PATH_MAX],
                                    bool portable_child)
{
    const char *temp = getenv("TMPDIR");
    if (!temp || !*temp) temp = "/tmp";
    int written = snprintf(scratch, PATH_MAX, "%s/zcc-tool.XXXXXX", temp);
    if (written < 0 || (size_t)written >= PATH_MAX) return -1;
    int fd = mkstemp(scratch);
    if (fd < 0) return -1;
    if (close(fd) != 0) {
        (void)unlink(scratch);
        return -1;
    }
    pid_t pid = run_argv_start(query, scratch, NULL, portable_child);
    if (pid < 0) (void)unlink(scratch);
    return pid;
}

static bool apple_tool_query_finish(pid_t pid, const char *scratch,
                                    char output[PATH_MAX])
{
    bool ok = run_argv_wait(pid) == 0;
    if (ok) ok = apple_tool_read_output(scratch, output);
    (void)unlink(scratch);
    return ok;
}

#if defined(__APPLE__)
static bool apple_tool_query_output(char *const query[],
                                    char output[PATH_MAX],
                                    bool portable_child)
{
    char scratch[PATH_MAX];
    pid_t pid = apple_tool_query_start(query, scratch, portable_child);
    return pid >= 0 && apple_tool_query_finish(pid, scratch, output);
}
#endif

/* The selected Clang is large (257 MiB in the CLT used for this probe).
 * Rehashing it for every object would turn a cold build into hours. Keep the
 * verified byte digest in zcc's existing private cache, keyed by path and by
 * the file identity/change stamp. ctime catches an in-place same-size edit
 * even when mtime is restored. A changed or unreadable stamp falls back to
 * hashing; it never admits an old digest. */
struct apple_tool_stamp {
    uint64_t dev, ino, size, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
};

struct apple_tool_digest_record {
    char magic[8];
    uint8_t path_root[SHA3_256_OUTPUT_SIZE];
    struct apple_tool_stamp stamp;
    char digest[HEXLEN + 1u];
};

#if defined(__APPLE__)
struct apple_tool_selection_record {
    char magic[8];
    uint8_t selector_root[SHA3_256_OUTPUT_SIZE];
    struct apple_tool_stamp tool_stamp;
    struct apple_tool_stamp parent_stamp;
    char selected[PATH_MAX];
};
#endif

static struct apple_tool_stamp apple_tool_stamp_of(const struct stat *st)
{
    return (struct apple_tool_stamp) {
        .dev = (uint64_t)st->st_dev, .ino = (uint64_t)st->st_ino,
        .size = (uint64_t)st->st_size,
#if defined(__APPLE__)
        .mtime_sec = (uint64_t)st->st_mtimespec.tv_sec,
        .mtime_nsec = (uint64_t)st->st_mtimespec.tv_nsec,
        .ctime_sec = (uint64_t)st->st_ctimespec.tv_sec,
        .ctime_nsec = (uint64_t)st->st_ctimespec.tv_nsec,
#else
        .mtime_sec = (uint64_t)st->st_mtim.tv_sec,
        .mtime_nsec = (uint64_t)st->st_mtim.tv_nsec,
        .ctime_sec = (uint64_t)st->st_ctim.tv_sec,
        .ctime_nsec = (uint64_t)st->st_ctim.tv_nsec,
#endif
    };
}

static bool apple_tool_stamp_equal(const struct stat *a,
                                   const struct stat *b)
{
    struct apple_tool_stamp x = apple_tool_stamp_of(a);
    struct apple_tool_stamp y = apple_tool_stamp_of(b);
    return memcmp(&x, &y, sizeof x) == 0;
}

#if defined(__APPLE__)
static bool apple_tool_parent_stat(const char *path, struct stat *out)
{
    char parent[PATH_MAX];
    size_t len = strlen(path);
    if (len >= sizeof parent) return false;
    memcpy(parent, path, len + 1u);
    char *slash = strrchr(parent, '/');
    if (!slash) return stat(".", out) == 0 && S_ISDIR(out->st_mode);
    if (slash == parent) slash[1] = '\0';
    else *slash = '\0';
    return stat(parent, out) == 0 && S_ISDIR(out->st_mode);
}

static void apple_hash_stamp(struct sha3_256_ctx *h, const struct stat *st)
{
    struct apple_tool_stamp s = apple_tool_stamp_of(st);
    hu64(h, s.dev); hu64(h, s.ino); hu64(h, s.size);
    hu64(h, s.mtime_sec); hu64(h, s.mtime_nsec);
    hu64(h, s.ctime_sec); hu64(h, s.ctime_nsec);
}

static bool apple_hash_search_dir(struct sha3_256_ctx *h, const char *dir)
{
    struct stat st;
    hstr(h, dir);
    if (stat(dir, &st) != 0) {
        if (errno != ENOENT) return false;
        hstr(h, "absent");
        char ancestor[PATH_MAX];
        memcpy(ancestor, dir, strlen(dir) + 1u);
        for (;;) {
            char *slash = strrchr(ancestor, '/');
            if (!slash) memcpy(ancestor, ".", 2u);
            else if (slash == ancestor) slash[1] = '\0';
            else *slash = '\0';
            if (stat(ancestor, &st) == 0) break;
            if (errno != ENOENT || strcmp(ancestor, ".") == 0 ||
                strcmp(ancestor, "/") == 0) return false;
        }
    }
    if (!S_ISDIR(st.st_mode)) return false;
    apple_hash_stamp(h, &st);
    return true;
}

static bool apple_hash_search_candidate(struct sha3_256_ctx *h,
                                        const char *dir, const char *name)
{
    char path[PATH_MAX];
    struct stat st;
    int n = snprintf(path, sizeof path, "%s/%s", dir, name);
    if (n <= 0 || (size_t)n >= sizeof path) return false;
    if (stat(path, &st) != 0) {
        if (errno != ENOENT) return false;
        hstr(h, "candidate-absent");
        return true;
    }
    hstr(h, "candidate-present");
    apple_hash_stamp(h, &st);
    return true;
}

/* A selector can change while its argv and environment stay fixed when a
 * tool appears earlier in PATH or COMPILER_PATH. Bind directory stamps as well
 * as the selected file; any unreadable directory refuses the memo. */
static bool apple_hash_search_dirs(struct sha3_256_ctx *h, const char *paths,
                                   const char *name)
{
    if (!paths) return true;
    const char *p = paths;
    for (;;) {
        const char *end = strchr(p, ':');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        char dir[PATH_MAX];
        if (len >= sizeof dir) return false;
        if (len) memcpy(dir, p, len);
        dir[len] = '\0';
        if (!len) memcpy(dir, ".", 2u);
        if (!apple_hash_search_dir(h, dir) ||
            !apple_hash_search_candidate(h, dir, name)) return false;
        if (!end) break;
        p = end + 1;
    }
    return true;
}

static bool apple_tool_selection_cacheable(char *const query[],
                                           const char *label)
{
    /* The driver can apply target prefixes and -B prefix rules that are not
     * a plain directory search. Query it on every request for those modes;
     * they still key the returned executable's path and bytes. The memo is
     * only for the default integrated Clang backend. */
    if (strcmp(label, "apple-backend") != 0 ||
        (getenv("COMPILER_PATH") && *getenv("COMPILER_PATH"))) return false;
    for (size_t i = 0; query[i]; i++)
        if (strcmp(query[i], "-B") == 0 ||
            strncmp(query[i], "-B", 2) == 0 ||
            strcmp(query[i], "-target") == 0 ||
            strncmp(query[i], "-target=", 8) == 0 ||
            strcmp(query[i], "--target") == 0 ||
            strncmp(query[i], "--target=", 9) == 0 ||
            strcmp(query[i], "-arch") == 0) return false;
    return true;
}

static bool apple_tool_selection_key(char *const query[],
                                     const char *label,
                                     uint8_t root[SHA3_256_OUTPUT_SIZE])
{
    if (!apple_tool_selection_cacheable(query, label)) return false;
    char driver[PATH_MAX], digest[HEXLEN + 1u], developer[PATH_MAX];
    char *const select_argv[] = { "/usr/bin/xcode-select", "-p", NULL };
    if (!resolve_cc(query[0], driver) || !file_hex(driver, digest) ||
        !apple_tool_query_output(select_argv, developer, false)) return false;
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    hstr(&h, "zcc.apple_tool_selection.v1");
    hstr(&h, label); hstr(&h, driver); hstr(&h, digest);
    hstr(&h, developer);
    for (size_t i = 0; query[i]; i++) hstr(&h, query[i]);
    if (!hash_environment(&h, true, ENV_KEY_FULL, NULL) ||
        !apple_hash_search_dirs(&h, getenv("PATH"), "clang")) return false;
    sha3_256_finalize(&h, root);
    return true;
}

static bool apple_tool_selection_path(const char *cache_root,
                                      const char *label,
                                      const uint8_t root[SHA3_256_OUTPUT_SIZE],
                                      char path[PATH_MAX])
{
    const char *name = strcmp(label, "apple-backend") == 0
        ? "apple-backend.selection" : "apple-assembler.selection";
    /* 256 bounded slots prevent a second compiler in the same build from
     * evicting the first. A collision only costs a fresh driver query. */
    int n = snprintf(path, PATH_MAX, "%s/%s.%02x", cache_root, name,
                     (unsigned)root[0]);
    return n > 0 && n < PATH_MAX;
}

static bool apple_tool_selection_load(const char *path,
                                      struct apple_tool_selection_record *record)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat cache_stat;
    bool ok = fstat(fd, &cache_stat) == 0 &&
              S_ISREG(cache_stat.st_mode) &&
              cache_stat.st_size == (off_t)sizeof *record;
    size_t done = 0;
    while (ok && done < sizeof *record) {
        ssize_t got = read(fd, (char *)record + done, sizeof *record - done);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) { ok = false; break; }
        done += (size_t)got;
    }
    if (close(fd) != 0) ok = false;
    return ok;
}

static bool apple_tool_selection_read(const char *path,
                                      const uint8_t root[SHA3_256_OUTPUT_SIZE],
                                      char selected[PATH_MAX])
{
    struct apple_tool_selection_record record;
    struct stat tool_stat, parent_stat;
    if (!apple_tool_selection_load(path, &record) ||
        memcmp(record.magic, "ZATS001", 8) != 0 ||
        memcmp(record.selector_root, root, SHA3_256_OUTPUT_SIZE) != 0 ||
        !memchr(record.selected, '\0', sizeof record.selected) ||
        stat(record.selected, &tool_stat) != 0 ||
        !S_ISREG(tool_stat.st_mode) ||
        !apple_tool_parent_stat(record.selected, &parent_stat)) return false;
    struct apple_tool_stamp tool = apple_tool_stamp_of(&tool_stat);
    struct apple_tool_stamp parent = apple_tool_stamp_of(&parent_stat);
    if (memcmp(&tool, &record.tool_stamp, sizeof tool) != 0 ||
        memcmp(&parent, &record.parent_stamp, sizeof parent) != 0) return false;
    memcpy(selected, record.selected, sizeof record.selected);
    return true;
}

static void apple_tool_selection_write(const char *cache_root,
                                       const char *path,
                                       const uint8_t root[SHA3_256_OUTPUT_SIZE],
                                       const char *selected)
{
    struct stat tool_stat, parent_stat;
    if (stat(selected, &tool_stat) != 0 ||
        !S_ISREG(tool_stat.st_mode) ||
        !apple_tool_parent_stat(selected, &parent_stat)) return;
    struct apple_tool_selection_record record = { 0 };
    memcpy(record.magic, "ZATS001", 8);
    memcpy(record.selector_root, root, SHA3_256_OUTPUT_SIZE);
    record.tool_stamp = apple_tool_stamp_of(&tool_stat);
    record.parent_stamp = apple_tool_stamp_of(&parent_stat);
    memcpy(record.selected, selected, strlen(selected) + 1u);
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof tmp, "%s/tmp", cache_root);
    if (n > 0 && (size_t)n < sizeof tmp)
        (void)store_atomic(tmp, path, (const uint8_t *)&record,
                           sizeof record, 0600);
}

#endif

static bool apple_tool_digest_path(const char *root, const char *tool,
                                   const char *slot,
                                   char path[PATH_MAX],
                                   uint8_t path_root[SHA3_256_OUTPUT_SIZE])
{
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    hstr(&sha, "zcc.apple_tool_digest_path.v1");
    hstr(&sha, tool);
    sha3_256_finalize(&sha, path_root);
    /* One slot bounds this memo even when many different toolchains are
     * selected. A path change causes a fresh byte hash and replaces it. */
    int n = snprintf(path, PATH_MAX, "%s/%s.digest", root, slot);
    return n > 0 && n < PATH_MAX;
}

static bool apple_tool_digest_record_valid(
    const struct apple_tool_digest_record *record,
    const struct stat *tool_stat,
    const uint8_t path_root[SHA3_256_OUTPUT_SIZE])
{
    struct apple_tool_stamp wanted = apple_tool_stamp_of(tool_stat);
    if (memcmp(record->magic, "ZATD001", 8) != 0 ||
        memcmp(record->path_root, path_root, SHA3_256_OUTPUT_SIZE) != 0 ||
        memcmp(&record->stamp, &wanted, sizeof wanted) != 0 ||
        record->digest[HEXLEN] != '\0') return false;
    for (size_t i = 0; i < HEXLEN; i++)
        if (!isxdigit((unsigned char)record->digest[i])) return false;
    return true;
}

static bool apple_tool_digest_read(const char *path,
                                   const struct stat *tool_stat,
                                   const uint8_t path_root[SHA3_256_OUTPUT_SIZE],
                                   char out[HEXLEN + 1u])
{
    struct apple_tool_digest_record record;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat cache_stat;
    bool ok = fstat(fd, &cache_stat) == 0 &&
              S_ISREG(cache_stat.st_mode) &&
              cache_stat.st_size == (off_t)sizeof record;
    size_t done = 0;
    while (ok && done < sizeof record) {
        ssize_t got = read(fd, (char *)&record + done,
                           sizeof record - done);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) { ok = false; break; }
        done += (size_t)got;
    }
    if (close(fd) != 0) ok = false;
    if (!ok || !apple_tool_digest_record_valid(&record, tool_stat,
                                               path_root)) return false;
    memcpy(out, record.digest, HEXLEN + 1u);
    return true;
}

static void apple_tool_digest_write(const char *root, const char *path,
                                    const struct stat *tool_stat,
                                    const uint8_t path_root[SHA3_256_OUTPUT_SIZE],
                                    const char digest[HEXLEN + 1u])
{
    struct apple_tool_digest_record record = { 0 };
    memcpy(record.magic, "ZATD001", 8);
    memcpy(record.path_root, path_root, SHA3_256_OUTPUT_SIZE);
    record.stamp = apple_tool_stamp_of(tool_stat);
    memcpy(record.digest, digest, HEXLEN + 1u);
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof tmp, "%s/tmp", root);
    if (n > 0 && (size_t)n < sizeof tmp)
        (void)store_atomic(tmp, path, (const uint8_t *)&record,
                           sizeof record, 0600);
}

static bool apple_tool_digest_cached(const char *tool, const char *root,
                                     const char *slot,
                                     char out[HEXLEN + 1u])
{
    struct stat before, after;
    char path[PATH_MAX];
    uint8_t path_root[SHA3_256_OUTPUT_SIZE];
    if (stat(tool, &before) != 0 || !S_ISREG(before.st_mode)) return false;
    bool cache_path = apple_tool_digest_path(root, tool, slot, path, path_root);
    if (cache_path && apple_tool_digest_read(path, &before, path_root, out) &&
        stat(tool, &after) == 0 && apple_tool_stamp_equal(&before, &after))
        return true;
    if (!file_hex(tool, out) || stat(tool, &after) != 0 ||
        !apple_tool_stamp_equal(&before, &after)) return false;
    if (cache_path) apple_tool_digest_write(root, path, &after,
                                            path_root, out);
    return true;
}

#if defined(__APPLE__)
static bool hash_apple_selected_tool(struct sha3_256_ctx *h,
                                     const struct plan *pl,
                                     const char *query_flag,
                                     const char *label,
                                     const char *cache_root)
{
    char **query = apple_tool_query_argv(pl, query_flag);
    if (!query) return false;
    char selected[PATH_MAX], selection_path[PATH_MAX];
    uint8_t selection_root[SHA3_256_OUTPUT_SIZE];
    bool memo = apple_tool_selection_key(query, label, selection_root) &&
                apple_tool_selection_path(cache_root, label, selection_root,
                                          selection_path);
    bool ok = memo && apple_tool_selection_read(selection_path,
                                                 selection_root, selected);
    if (!ok) {
        char output[PATH_MAX];
        ok = apple_tool_query_output(query, output, pl->portable_child) &&
             resolve_cc(output, selected);
        if (ok && memo) apple_tool_selection_write(cache_root, selection_path,
                                                    selection_root, selected);
    }
    free(query);
    if (!ok) return false;
    char digest[HEXLEN + 1u];
    ok = (strcmp(label, "apple-backend") == 0
              ? apple_tool_digest_cached(selected, cache_root, label, digest)
              : file_hex(selected, digest));
    if (ok) {
        hstr(h, label);
        hstr(h, selected);
        hstr(h, digest);
    }
    return ok;
}

static bool hash_apple_backend(struct sha3_256_ctx *h,
                               const struct plan *pl,
                               const char *cache_root)
{
    /* /usr/bin/cc is a launcher. -cc1 executes inside the Clang selected by
     * the driver, whose bytes can change while the launcher stays fixed. */
    return hash_apple_selected_tool(h, pl, "-print-prog-name=clang",
                                    "apple-backend", cache_root);
}

static bool hash_apple_assembler(struct sha3_256_ctx *h,
                                 const struct plan *pl,
                                 const char *cache_root)
{
    if (!apple_assembler_external(pl)) return true;
    return hash_apple_selected_tool(h, pl, "-print-prog-name=as",
                                    "apple-assembler", cache_root);
}
#endif
#endif

#if defined(__linux__)
/* GCC executes these producers outside its driver. Resolve them anew: a
 * previously absent earlier -B candidate can change selection. The private
 * development memo avoids rehashing an unchanged large frontend, while a
 * changed file identity or ctime forces a new byte digest. */
static bool hash_linux_selected_tools(struct sha3_256_ctx *h,
                                      const struct plan *pl,
                                      const char *cache_root,
                                      const char *driver_digest)
{
    static const char *const flags[] = {
        "-print-prog-name=cc1", "-print-prog-name=as",
    };
    static const char *const labels[] = { "linux-cc1", "linux-as" };
    char **query[] = {
        apple_tool_query_argv(pl, flags[0]),
        apple_tool_query_argv(pl, flags[1]),
    };
    if (!query[0] || !query[1]) {
        free(query[0]); free(query[1]);
        return false;
    }
    char scratch[2][PATH_MAX], output[2][PATH_MAX];
    pid_t pids[] = {
        apple_tool_query_start(query[0], scratch[0], pl->portable_child),
        apple_tool_query_start(query[1], scratch[1], pl->portable_child),
    };
    bool ok[2] = { false, false };
    for (size_t i = 0; i < 2; i++) {
        if (pids[i] >= 0)
            ok[i] = apple_tool_query_finish(pids[i], scratch[i], output[i]);
        free(query[i]);
    }
    if (!ok[0] || !ok[1]) return false;
    for (size_t i = 0; i < 2; i++) {
        char selected[PATH_MAX], digest[HEXLEN + 1u];
        if (!resolve_cc(output[i], selected)) {
            /* This exact pinned Linux x86-64 Clang ELF owns its cc1 frontend.
             * Unknown drivers and scripts still require a resolvable producer. */
            if (i != 0 || strcmp(output[i], "cc1") != 0 ||
                strcmp(driver_digest, "4332161e976982d32354fb2333c19100bfbff1f6523e8b96138c5f1289e1885f") != 0)
                return false;
            hstr(h, labels[i]);
            hstr(h, "integrated-clang-23.1.6");
            hstr(h, driver_digest);
            continue;
        }
        if (!apple_tool_digest_cached(selected, cache_root, labels[i], digest))
            return false;
        hstr(h, labels[i]);
        hstr(h, selected);
        hstr(h, digest);
    }
    return true;
}
#endif

/* The allowlist describes what a compiler DRIVER reads. A script in the
 * compiler's place (a wrapper, a test double, a launcher) can read anything,
 * so for one the whole environment stays in the key exactly as before. An
 * unreadable compiler counts as a script: fail toward more keying. */
static bool compiler_is_script(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return true;
    char magic[2];
    ssize_t n = read(fd, magic, sizeof magic);
    (void)close(fd);
    return n != (ssize_t)sizeof magic || (magic[0] == '#' && magic[1] == '!');
}

/* "gcc", "clang", optionally followed by "-" and digits (a version suffix). */
static bool stock_driver_tail(const char *s)
{
    size_t n = strncmp(s, "gcc", 3) == 0 ? 3u :
               strncmp(s, "clang", 5) == 0 ? 5u : 0u;
    if (n == 0)
        return false;
    if (s[n] == '\0')
        return true;
    if (s[n] != '-' || s[n + 1u] == '\0')
        return false;
    for (const char *p = s + n + 1u; *p; p++)
        if (*p < '0' || *p > '9')
            return false;
    return true;
}

/* A target triplet: three or four non-empty [a-z0-9_]+ parts joined by '-'. */
static bool stock_triplet(const char *s, size_t len)
{
    int parts = 0;
    size_t part_len = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i == len || s[i] == '-') {
            if (part_len == 0)
                return false;
            parts++;
            part_len = 0;
            continue;
        }
        bool ok = (s[i] >= 'a' && s[i] <= 'z') ||
                  (s[i] >= '0' && s[i] <= '9') || s[i] == '_';
        if (!ok)
            return false;
        part_len++;
    }
    return parts == 3 || parts == 4;
}

/* Debian/Ubuntu alternatives resolve <mingw-triplet>-gcc[-N] to the stock
 * thread-model driver <mingw-triplet>-gcc[-N]-win32 or ...-posix. */
static bool stock_mingw_driver_tail(const char *triplet, size_t tlen,
                                    const char *tail)
{
    static const char mingw[] = "-mingw32";
    const size_t mlen = sizeof mingw - 1u;
    if (tlen <= mlen || memcmp(triplet + tlen - mlen, mingw, mlen) != 0)
        return false;
    size_t len = strlen(tail);
    static const char *const models[] = { "-win32", "-posix" };
    for (size_t i = 0; i < sizeof models / sizeof models[0]; i++) {
        size_t slen = strlen(models[i]);
        if (len > slen && strcmp(tail + len - slen, models[i]) == 0 &&
            strncmp(tail, "gcc", 3) == 0) {
            char base[32];
            size_t blen = len - slen;
            if (blen < sizeof base) {
                memcpy(base, tail, blen);
                base[blen] = '\0';
                return stock_driver_tail(base);
            }
        }
    }
    return false;
}

/* EXACT stock driver file names: cc, gcc, clang, gcc-N, clang-N,
 * <triplet>-gcc / <triplet>-gcc-N / <triplet>-clang / <triplet>-clang-N, and
 * <*-mingw32>-gcc[-N]-{win32,posix}. No substring match: a vendor launcher
 * named x-gcc is not on this list. */
static bool stock_driver_name(const char *base)
{
    if (strcmp(base, "cc") == 0 || stock_driver_tail(base))
        return true;
    for (const char *p = strchr(base, '-'); p; p = strchr(p + 1, '-')) {
        size_t tlen = (size_t)(p - base);
        if (stock_triplet(base, tlen) &&
            (stock_driver_tail(p + 1) ||
             stock_mingw_driver_tail(base, tlen, p + 1)))
            return true;
    }
    return false;
}

/* Only a stock GCC or Clang driver is known to read just the allowlisted
 * names. A native launcher (ccache, distcc, a vendor wrapper) can read any
 * variable, so judge by the file the compiler path finally resolves to
 * (symlinks followed), and by its exact name. */
static bool compiler_is_known_driver(const char *path)
{
    char cur[PATH_MAX], next[PATH_MAX];
    if (snprintf(cur, sizeof cur, "%s", path) >= (int)sizeof cur)
        return false;
    for (int hops = 0; hops < 16; hops++) {
        ssize_t n = readlink(cur, next, sizeof next - 1u);
        if (n < 0)
            break; /* not a symlink: cur is the file itself */
        next[n] = '\0';
        if (next[0] == '/') {
            memcpy(cur, next, (size_t)n + 1u);
        } else {
            char *slash = strrchr(cur, '/');
            size_t dir = slash ? (size_t)(slash - cur) + 1u : 0u;
            if (dir + (size_t)n >= sizeof cur)
                return false;
            memcpy(cur + dir, next, (size_t)n + 1u);
        }
    }
    const char *base = strrchr(cur, '/');
    return stock_driver_name(base ? base + 1 : cur);
}

/* Does the invocation load code into the driver that could read anything: a
 * compiler plugin, a specs file, or a -wrapper program? */
static bool driver_extended(const struct plan *pl)
{
    for (int i = 1; i < pl->argc; i++) {
        const char *a = pl->argv[i];
        if (strncmp(a, "-fplugin", 8) == 0 || strncmp(a, "-specs", 6) == 0 ||
            strncmp(a, "-wrapper", 8) == 0)
            return true;
    }
    return false;
}

static enum env_key_mode env_key_mode_for(const struct plan *pl,
                                          const char *ccpath)
{
    const char *opt_in = getenv("ZCC_PORTABLE_ENV");
    if (!opt_in || strcmp(opt_in, "1") != 0 ||
        compiler_is_script(ccpath) || !compiler_is_known_driver(ccpath) ||
        driver_extended(pl))
        return ENV_KEY_FULL;
#if defined(__linux__)
    return link_may_run(pl) ? ENV_KEY_ALLOW_PATH : ENV_KEY_ALLOW;
#else
    (void)pl;
    return ENV_KEY_ALLOW_PATH;
#endif
}

static const struct rootmap *env_root_map(const struct plan *pl,
                                         enum env_key_mode mode,
                                         const struct rootmap *rm)
{
    /* Limit CPATH remapping to opted-in stock compiler invocations whose
     * outputs are covered by the same rules as mapped argv paths. */
    if (mode == ENV_KEY_FULL || link_may_run(pl) ||
        getenv("DEPENDENCIES_OUTPUT") || getenv("SUNPRO_DEPENDENCIES"))
        return NULL;
    return rm;
}

static bool dep_path_word(const unsigned char *s, size_t len);

/* Only substitute a single unescaped Make word. Other implicit targets
 * retain their output-specific key and the compiler's original escaping. */
static bool implicit_dep_target(const struct plan *pl)
{
    return pl->want_dep && !pl->mt_path && pl->src_n == 1 && !link_may_run(pl) &&
           dep_path_word((const unsigned char *)pl->out_path, strlen(pl->out_path));
}

static bool hash_execution_policy(struct sha3_256_ctx *h)
{
    /* Strict mode is stripped from the compiler environment. Architecture
     * flags are hashed with argv in addition to the native machine type. */
    /* The endpoint is bound after hashing all local inputs. */
    hstr(h, "zcc:policy-v2");
    hstr(h, "local");
    hstr(h, getenv("ZCC_STRICT") ? "strict" : "normal");
#if !defined(_WIN32)
    struct utsname host;
    if (uname(&host) != 0)
        return false;
    hstr(h, host.machine);
#endif
    return true;
}

static bool hash_compile_context(struct sha3_256_ctx *h, const struct plan *pl,
                                 const char *ccpath)
{
    /* The compiler-recorded directory determines artifact identity. See
     * "THE RECORDED WORKING DIRECTORY" above for why the difference is the
     * whole cross-worktree hit rate, and for the fallback rule. */
    char cwd[PATH_MAX], recorded[PATH_MAX];
    const char *real = getcwd(cwd, sizeof cwd) ? cwd : NULL;
    struct rootmap map;
    const struct rootmap *rm = NULL;
    if (real && recorded_cwd(pl, real, recorded)) {
        if (root_map(pl, real, &map))
            rm = &map;
        hstr(h, recorded);
        if (pl->want_dep && !rm)
            hstr(h, real);
        hash_argv(h, pl, real, rm);
    } else {
        hstr(h, real ? real : "<nocwd>");
        hash_argv(h, pl, NULL, NULL);
    }
    if (pl->want_dep) {
        hstr(h, rm ? "zcc:portable-dep-v1" : "zcc:local-dep-v1");
        if (!rm && implicit_dep_target(pl))
            hstr(h, "zcc:implicit-target-v1");
        else if (!rm && !pl->mt_path) {
            hstr(h, "zcc:fixed-target-v1");
            hstr(h, pl->out_path);
        }
    }
    /* Compiler drivers read CPATH, SDKROOT, LANG, and custom selectors; the
     * allowlist in key_env_allowed() names the ones that can change output.
     * Environment entry order is irrelevant unless a name is duplicated;
     * reject duplicates rather than guessing which value the compiler sees. */
    enum env_key_mode mode = env_key_mode_for(pl, ccpath);
    return hash_environment(h, tmpdir_may_reach_object(pl), mode,
                            env_root_map(pl, mode, rm));
}

static bool hash_toolchain(struct sha3_256_ctx *h, const struct plan *pl,
                           const char *cache_root)
{
    char ccpath[PATH_MAX];
    hstr(h, ZCC_MAGIC);
    char digest[HEXLEN + 1u];
    if (!resolve_cc(pl->argv[0], ccpath))
        return false;
#if defined(__APPLE__) || defined(__linux__)
    if (!apple_tool_digest_cached(ccpath, cache_root, "driver", digest))
        return false;
#else
    if (!file_hex(ccpath, digest))
        return false;
#endif
    hstr(h, ccpath);
    hstr(h, digest);
#if defined(__APPLE__)
    /* Exclude cached objects from workers using the old deployment or driver
     * defaults. */
    hstr(h, "zcc.apple.pinned-distcc-clt.v1");
    if (!hash_apple_backend(h, pl, cache_root) ||
        !hash_apple_assembler(h, pl, cache_root))
        return false;
#elif defined(__linux__)
    if (!hash_linux_selected_tools(h, pl, cache_root, digest))
        return false;
#else
    (void)cache_root;
#endif
    return hash_execution_policy(h) && hash_compile_context(h, pl, ccpath);
}

#if defined(__linux__)
/* ── named libraries without -L ──────────────────────────────────────────
 * `-lm` with no -L is the shape of nearly every standalone tool link. The
 * linker resolves it through the compiler's library search path, so that is
 * replayed here: ask the compiler once (-print-search-dirs, "libraries:"),
 * then take the first directory holding libX.so, else libX.a, as ld does.
 * The resolved file's path and bytes enter the key exactly like an -L
 * archive. A GNU ld script (libm.so is one on glibc) names the real files,
 * so each absolute path it names is hashed too, depth-bounded. Anything the
 * replay cannot prove (no directory line, an unparseable script, a relative
 * script path, a missing file) fails the key, which bypasses: never a hit.
 * Accepted limit: like the -L path, the implicit libc/crt files and a
 * wrong-architecture shadow earlier in the search path are not modeled. */
#define LIB_DIRS_MAX 16384u
#define LIB_SCRIPT_MAX 65536u
#define LIB_SCRIPT_DEPTH 4

struct libsearch {
    char dirs[LIB_DIRS_MAX];
    bool loaded;
};

static bool libdirs_memo_key(const struct plan *pl, const char *cache_root,
                             char *const query[], char key[HEXLEN + 1u])
{
    static const char *const env[] = {
        "LIBRARY_PATH", "COMPILER_PATH", "GCC_EXEC_PREFIX", "SYSROOT",
    };
    char ccpath[PATH_MAX], digest[HEXLEN + 1u];
    if (!resolve_cc(pl->argv[0], ccpath) ||
        !apple_tool_digest_cached(ccpath, cache_root, "linux-libcc", digest))
        return false;
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    hstr(&h, ZCC_MAGIC);
    hstr(&h, "libdirs");
    hstr(&h, ccpath);
    hstr(&h, digest);
    for (char *const *q = query; *q; q++)
        hstr(&h, *q);
    for (size_t i = 0; i < sizeof env / sizeof env[0]; i++) {
        hstr(&h, env[i]);
        hstr(&h, getenv(env[i]));
    }
    unsigned char d[SHA3_256_OUTPUT_SIZE];
    sha3_256_finalize(&h, d);
    hex_of(d, key);
    return true;
}

/* The "libraries: =" line, without the label or trailing newline. */
static bool libdirs_extract(const struct buf *b, char *line, size_t cap)
{
    static const char label[] = "libraries: =";
    const size_t lab = sizeof label - 1u;
    for (size_t i = 0; i + lab < b->len;) {
        const unsigned char *eol = memchr(b->p + i, '\n', b->len - i);
        size_t end = eol ? (size_t)(eol - b->p) : b->len;
        if (end - i > lab && memcmp(b->p + i, label, lab) == 0) {
            size_t n = end - i - lab;
            if (n >= cap || memchr(b->p + i + lab, '\r', n))
                return false;
            memcpy(line, b->p + i + lab, n);
            line[n] = '\0';
            return true;
        }
        i = end + 1u;
    }
    return false;
}

static bool libdirs_probe(char *const query[], char *line, size_t cap,
                          bool portable_child)
{
    char scratch[PATH_MAX];
    const char *temp = getenv("TMPDIR");
    if (!temp || !*temp)
        temp = "/tmp";
    int written = snprintf(scratch, sizeof scratch, "%s/zcc-libs.XXXXXX", temp);
    if (written < 0 || (size_t)written >= sizeof scratch)
        return false;
    int fd = mkstemp(scratch);
    if (fd < 0)
        return false;
    struct buf b = { 0 };
    bool ok = close(fd) == 0 &&
              run_argv(query, scratch, NULL, portable_child) == 0 &&
              read_file(scratch, &b) && libdirs_extract(&b, line, cap);
    buf_free(&b);
    (void)unlink(scratch);
    return ok && line[0] != '\0';
}

/* Memo file: key line, then the directory line. One slot, like the other
 * private tool memos; a different compiler identity simply replaces it. */
static bool libdirs_memo_read(const char *path, const char key[HEXLEN + 1u],
                              char *line, size_t cap)
{
    struct buf b = { 0 };
    bool ok = read_file(path, &b) && b.len > HEXLEN + 2u &&
              memcmp(b.p, key, HEXLEN) == 0 && b.p[HEXLEN] == '\n' &&
              b.p[b.len - 1u] == '\n' && b.len - HEXLEN - 2u < cap &&
              !memchr(b.p + HEXLEN + 1u, '\0', b.len - HEXLEN - 1u);
    if (ok) {
        size_t n = b.len - HEXLEN - 2u;
        memcpy(line, b.p + HEXLEN + 1u, n);
        line[n] = '\0';
    }
    buf_free(&b);
    return ok && line[0] != '\0';
}

static void libdirs_memo_write(const char *root, const char *path,
                               const char key[HEXLEN + 1u], const char *line)
{
    struct buf b = { 0 };
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof tmp, "%s/tmp", root);
    if (n > 0 && (size_t)n < sizeof tmp && buf_add(&b, key, HEXLEN) &&
        buf_add(&b, "\n", 1u) && buf_add(&b, line, strlen(line)) &&
        buf_add(&b, "\n", 1u))
        (void)store_atomic(tmp, path, b.p, b.len, 0600);
    buf_free(&b);
}

static bool libsearch_dirs(const struct plan *pl, const char *root,
                           char *line, size_t cap)
{
    char **query = apple_tool_query_argv(pl, "-print-search-dirs");
    if (!query)
        return false;
    char key[HEXLEN + 1u], memo[PATH_MAX];
    bool ok = libdirs_memo_key(pl, root, query, key) &&
              snprintf(memo, sizeof memo, "%s/linux-libdirs.memo", root) <
                  (int)sizeof memo;
    if (ok && libdirs_memo_read(memo, key, line, cap)) {
        free(query);
        return true;
    }
    ok = ok && libdirs_probe(query, line, cap, pl->portable_child);
    if (ok)
        libdirs_memo_write(root, memo, key, line);
    free(query);
    return ok;
}

static bool hash_lib_file(struct sha3_256_ctx *h, const char *path, int depth);

static int hash_lib_in_search_dir(struct sha3_256_ctx *h, const char *dir,
                                  size_t dlen, const char *name)
{
    static const char *const exts[] = { ".so", ".a" };
    int found = 0;
    for (size_t i = 0; i < 2u; i++) {
        char path[PATH_MAX];
        int st = lib_stat_candidate(dir, dlen, name, exts[i], path);
        if (st < 0)
            return -1;
        if (st == 0)
            continue;
        if (!hash_lib_file(h, path, 0))
            return -1;
        found = 1;
    }
    return found;
}

/* Hash every existing libX.so and libX.a across the compiler's library search
 * directories so an incompatible earlier candidate skipped by ld cannot hide
 * a later library. Returns 1 if any found, 0 if none, -1 on error. */
static int hash_lib_in_search_dirs(struct sha3_256_ctx *h, const char *dirs,
                                   const char *name)
{
    if (!name[0] || name[0] == ':' || strchr(name, '/'))
        return -1;
    int found = 0;
    for (const char *d = dirs; *d;) {
        const char *colon = strchr(d, ':');
        size_t n = colon ? (size_t)(colon - d) : strlen(d);
        if (n > 0) {
            if (d[0] != '/')
                return -1;
            int r = hash_lib_in_search_dir(h, d, n, name);
            if (r < 0)
                return -1;
            found |= r;
        }
        d += n;
        if (*d == ':')
            d++;
    }
    return found;
}

enum script_tok { SCRIPT_END, SCRIPT_ERR, SCRIPT_WORD, SCRIPT_OPEN,
                  SCRIPT_CLOSE };

static bool script_skip_comment(const char **pp, const char *end)
{
    const char *p = *pp + 2;
    while (p + 1 < end && !(p[0] == '*' && p[1] == '/'))
        p++;
    if (p + 1 >= end)
        return false;
    *pp = p + 2;
    return true;
}

/* Skip whitespace and comments; false on an unterminated comment. */
static bool script_skip_blank(const char **pp, const char *end)
{
    const char *p = *pp;
    for (;;) {
        while (p < end && isspace((unsigned char)*p))
            p++;
        if (end - p < 2 || p[0] != '/' || p[1] != '*')
            break;
        if (!script_skip_comment(&p, end))
            return false;
    }
    *pp = p;
    return true;
}

static enum script_tok script_token(const char **pp, const char *end,
                                    char out[PATH_MAX])
{
    if (!script_skip_blank(pp, end))
        return SCRIPT_ERR;
    const char *p = *pp;
    if (p >= end)
        return SCRIPT_END;
    if (*p == '(' || *p == ')') {
        (*pp)++;
        return *p == '(' ? SCRIPT_OPEN : SCRIPT_CLOSE;
    }
    size_t n = 0;
    while (p + n < end && !isspace((unsigned char)p[n]) &&
           p[n] != '(' && p[n] != ')')
        n++;
    if (n >= PATH_MAX)
        return SCRIPT_ERR;
    memcpy(out, p, n);
    out[n] = '\0';
    *pp = p + n;
    return SCRIPT_WORD;
}

static bool hash_lib_file(struct sha3_256_ctx *h, const char *path, int depth);

struct script_state {
    int paren;
    int skip_at;    /* paren depth of a directive group being skipped, or 0 */
    bool expect;    /* the next token must open a skipped group */
    int files;
};

static bool script_word(struct sha3_256_ctx *h, struct script_state *st,
                        const char *tok, int depth)
{
    if (st->skip_at > 0)
        return true;
    if (st->expect)
        return false;
    if (!strcmp(tok, "OUTPUT_FORMAT") || !strcmp(tok, "OUTPUT_ARCH") ||
        !strcmp(tok, "TARGET")) {
        st->expect = true;
        return true;
    }
    if (!strcmp(tok, "GROUP") || !strcmp(tok, "INPUT") ||
        !strcmp(tok, "AS_NEEDED"))
        return true;
    if (tok[0] != '/')
        return false;
    st->files++;
    return hash_lib_file(h, tok, depth + 1);
}

static bool script_paren(struct script_state *st, enum script_tok t)
{
    if (t == SCRIPT_OPEN) {
        st->paren++;
        if (st->expect) {
            st->skip_at = st->paren;
            st->expect = false;
        }
        return true;
    }
    if (st->paren == 0)
        return false;
    if (st->skip_at == st->paren)
        st->skip_at = 0;
    st->paren--;
    return true;
}

/* Hash every absolute path a GNU ld script names. */
static bool script_walk(struct sha3_256_ctx *h, const char *p,
                        const char *end, int depth)
{
    struct script_state st = { 0 };
    char tok[PATH_MAX];
    enum script_tok t;
    while ((t = script_token(&p, end, tok)) != SCRIPT_END) {
        bool ok = t == SCRIPT_WORD ? script_word(h, &st, tok, depth)
                : t == SCRIPT_ERR ? false
                                  : script_paren(&st, t);
        if (!ok)
            return false;
    }
    return st.paren == 0 && !st.expect && st.files > 0;
}

/* ELF objects and ar archives are hashed as bytes; any other file must be a
 * linker script this parser fully understands. */
static bool lib_is_binary(const char *path, bool *binary)
{
    unsigned char m[8];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    ssize_t n;
    while ((n = read(fd, m, sizeof m)) < 0 && errno == EINTR) {}
    bool closed = close(fd) == 0;
    if (n < 0 || !closed)
        return false;
    *binary = (n >= 4 && memcmp(m, "\177ELF", 4) == 0) ||
              (n >= 8 && memcmp(m, "!<arch>\n", 8) == 0);
    return true;
}

static bool hash_lib_file(struct sha3_256_ctx *h, const char *path, int depth)
{
    char digest[HEXLEN + 1u];
    bool binary = false;
    if (depth > LIB_SCRIPT_DEPTH || !lib_is_binary(path, &binary) ||
        !file_hex(path, digest))
        return false;
    hstr(h, path);
    hstr(h, digest);
    if (binary)
        return true;
    struct buf b = { 0 };
    bool ok = read_file(path, &b) && b.len > 0 && b.len <= LIB_SCRIPT_MAX &&
              script_walk(h, (const char *)b.p, (const char *)b.p + b.len,
                          depth);
    buf_free(&b);
    return ok;
}

static bool libsearch_load(const struct plan *pl, const char *cache_root,
                           struct libsearch *ls)
{
    if (ls->loaded)
        return true;
    if (!named_lib_search_resolvable(pl) ||
        !libsearch_dirs(pl, cache_root, ls->dirs, sizeof ls->dirs))
        return false;
    ls->loaded = true;
    return true;
}

static bool hash_lib_by_search(struct sha3_256_ctx *h, const struct plan *pl,
                               const char *cache_root,
                               struct libsearch *ls, const char *name)
{
    return libsearch_load(pl, cache_root, ls) &&
           hash_lib_in_search_dirs(h, ls->dirs, name) == 1;
}

/* When -L already supplied candidate(s), also hash every system fallback so an
 * ABI-incompatible -L or system candidate skipped by ld cannot alias a hit. */
static bool hash_optional_lib_by_search(struct sha3_256_ctx *h,
                                        const struct plan *pl,
                                        const char *cache_root,
                                        struct libsearch *ls, const char *name)
{
    if (!named_lib_search_resolvable(pl))
        return true;
    if (!libsearch_load(pl, cache_root, ls))
        return false;
    int r = hash_lib_in_search_dirs(h, ls->dirs, name);
    if (r < 0)
        return false;
    if (r == 0)
        hstr(h, "zcc:no-sys-lib");
    return true;
}
#else
struct libsearch {
    bool loaded;
};

static bool hash_lib_by_search(struct sha3_256_ctx *h, const struct plan *pl,
                               const char *cache_root,
                               struct libsearch *ls, const char *name)
{
    (void)h; (void)pl; (void)cache_root; (void)ls; (void)name;
    return false;
}

static bool hash_optional_lib_by_search(struct sha3_256_ctx *h,
                                        const struct plan *pl,
                                        const char *cache_root,
                                        struct libsearch *ls, const char *name)
{
    (void)h; (void)pl; (void)cache_root; (void)ls; (void)name;
    return true;
}
#endif

#if defined(__linux__)
static int hash_lib_so_in_dir(struct sha3_256_ctx *h, const struct plan *pl,
                              const char *dir, const char *name)
{
    char cand[PATH_MAX];
    int st = lib_stat_candidate(dir, strlen(dir), name, ".so", cand);
    if (st <= 0)
        return st;
    if (!named_lib_search_resolvable(pl))
        return -1;
    return hash_lib_file(h, cand, 0) ? 1 : -1;
}
#endif

static int hash_lib_a_in_dir(struct sha3_256_ctx *h, const char *dir,
                             const char *name)
{
    char cand[PATH_MAX];
    int st = lib_stat_candidate(dir, strlen(dir), name, ".a", cand);
    if (st <= 0)
        return st;
    char digest[HEXLEN + 1u];
    if (!file_hex(cand, digest))
        return -1;
    hstr(h, cand);
    hstr(h, digest);
    return 1;
}

/* Hash every existing libX.so and libX.a across all -L directories so an
 * ABI-incompatible earlier candidate skipped by ld cannot hide a later edit.
 * Returns 1 if at least one candidate was hashed, 0 if none, -1 on error. */
static int hash_lib_under_libdirs(struct sha3_256_ctx *h,
                                  const struct plan *pl, const char *name)
{
    if (!name[0] || name[0] == ':' || strchr(name, '/'))
        return -1;
    bool found = false;
    for (int d = 0; d < pl->libdir_n; d++) {
#if defined(__linux__)
        int so = hash_lib_so_in_dir(h, pl, pl->libdir[d], name);
        if (so < 0)
            return -1;
        found |= so > 0;
#endif
        int ar = hash_lib_a_in_dir(h, pl->libdir[d], name);
        if (ar < 0)
            return -1;
        found |= ar > 0;
    }
    return found ? 1 : 0;
}

/* Libraries named by -l are real inputs; fold in the ones we can resolve. */
static bool hash_named_libs(struct sha3_256_ctx *h, const struct plan *pl,
                            const char *cache_root)
{
    struct libsearch ls;
    ls.loaded = false;
    for (int i = 1; i < pl->argc; i++) {
        const char *a = pl->argv[i];
        if (strncmp(a, "-l", 2) != 0 || !a[2])
            continue;
        int under = hash_lib_under_libdirs(h, pl, a + 2);
        if (under < 0)
            return false;
        bool ok = under == 0
                      ? hash_lib_by_search(h, pl, cache_root, &ls, a + 2)
                      : hash_optional_lib_by_search(h, pl, cache_root, &ls, a + 2);
        if (!ok)
            return false;
    }
    return true;
}

static bool probe_key(const struct plan *pl, const char *cache_root,
                      char out[HEXLEN + 1u])
{
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    hstr(&h, "probe");
    if (!hash_toolchain(&h, pl, cache_root) ||
        !hash_named_libs(&h, pl, cache_root))
        return false;
    for (int i = 0; i < pl->src_n + pl->blob_n; i++) {
        int idx = i < pl->src_n ? pl->src[i] : pl->blob[i - pl->src_n];
        const char *p = pl->argv[idx];
        struct stat st;
        char digest[HEXLEN + 1u];
        if (stat(p, &st) != 0)
            return false;
        if (!file_hex(p, digest))
            return false;
        hstr(&h, p);
        hstr(&h, digest);
        hu64(&h, (uint64_t)st.st_size);
        hu64(&h, (uint64_t)st.st_mtim.tv_sec);
        hu64(&h, (uint64_t)st.st_mtim.tv_nsec);
        hu64(&h, (uint64_t)st.st_ino);
    }
    for (int i = 0; i < pl->rsp_n; i++) {
        struct stat st;
        char digest[HEXLEN + 1u];
        if (stat(pl->rsp[i], &st) != 0 ||
            !file_hex(pl->rsp[i], digest))
            return false;
        hstr(&h, pl->rsp[i]);
        hstr(&h, digest);
        hu64(&h, (uint64_t)st.st_size);
        hu64(&h, (uint64_t)st.st_mtim.tv_sec);
        hu64(&h, (uint64_t)st.st_mtim.tv_nsec);
        hu64(&h, (uint64_t)st.st_ino);
    }
    unsigned char d[SHA3_256_OUTPUT_SIZE];
    sha3_256_finalize(&h, d);
    hex_of(d, out);
    return true;
}

static bool probe_for_plan(const struct plan *pl, const char *cache_root,
                           bool strict,
                           char out[HEXLEN + 1u])
{
    /* A source compile can change when an earlier include-search candidate
     * appears, without changing the stat of any previously opened file. */
    return !strict && pl->src_n == 0 &&
           probe_key(pl, cache_root, out);
}

/* ── dependency set ──────────────────────────────────────────────────── */

/* The level-1 fast path is only sound if it can see EVERY file the compile
 * read, not just the ones named on the command line. A first version of this
 * cache keyed level 1 on the argv inputs alone and served a stale object
 * after a header edit — the source's stat triple had not moved, so nothing
 * noticed. The fix is to record the actual include set. It costs nothing to
 * collect: the -E output already carries a `# <line> "<file>"` marker for
 * every file the preprocessor entered. */

struct deps {
    char **path;
    size_t n;
    size_t cap;
    bool failed;
};

static void deps_free(struct deps *d)
{
    for (size_t i = 0; i < d->n; i++)
        free(d->path[i]);
    free(d->path);
    d->path = NULL;
    d->n = d->cap = 0;
    d->failed = false;
}

static void deps_add(struct deps *d, const char *p, size_t len)
{
    if (len == 0 || p[0] == '<')          /* <built-in>, <command-line> */
        return;
    for (size_t i = 0; i < d->n; i++)
        if (strncmp(d->path[i], p, len) == 0 && d->path[i][len] == '\0')
            return;
    if (d->n == d->cap) {
        size_t nc = d->cap ? d->cap * 2 : 128;
        char **np = zcl_realloc(d->path, nc * sizeof *np, "zcc dep set");
        if (!np) {
            d->failed = true;
            return;
        }
        d->path = np;
        d->cap = nc;
    }
    char *copy = zcl_malloc(len + 1u, "zcc dep path");
    if (!copy) {
        d->failed = true;
        return;
    }
    memcpy(copy, p, len);
    copy[len] = '\0';
    d->path[d->n++] = copy;
}

/* Harvest `# 1 "some/header.h"` line markers out of preprocessed text. */
static void deps_marker(struct deps *d, const unsigned char *p,
                        size_t start, size_t eol)
{
    if (eol - start <= 4 || p[start] != '#' || p[start + 1u] != ' ')
        return;
    size_t q = start + 2u;
    while (q < eol && p[q] != '"')
        q++;
    if (q == eol)
        return;
    q++;
    char unesc[PATH_MAX];
    size_t u = 0;
    while (q < eol && p[q] != '"' && u + 1u < sizeof unesc) {
        if (p[q] == '\\' && q + 1u < eol)
            q++;
        unesc[u++] = (char)p[q++];
    }
    if (q < eol && p[q] == '"' && u > 0)
        deps_add(d, unesc, u);
    else
        d->failed = true;
}

static void deps_scan(struct deps *d, const unsigned char *p, size_t len)
{
    size_t i = 0;
    while (i < len) {
        size_t eol = i;
        while (eol < len && p[eol] != '\n')
            eol++;
        deps_marker(d, p, i, eol);
        i = eol + 1u;
    }
}

/* Flags the -E run drops outright. */
static bool pp_flag_dropped(const char *a)
{
    return strcmp(a, "-o") == 0 || strcmp(a, "-c") == 0 ||
           strcmp(a, "-MD") == 0 || strcmp(a, "-MMD") == 0 ||
           strcmp(a, "-MP") == 0;
}

/* Flags whose value is the next argument, which goes with them. */
static bool pp_flag_takes_value(const char *a)
{
    return strcmp(a, "-MF") == 0 || strcmp(a, "-MT") == 0 ||
           strcmp(a, "-MQ") == 0;
}

/* -MF/-MT/-MQ with the value glued on. */
static bool pp_flag_inline_dep(const char *a)
{
    if (strncmp(a, "-MF", 3) == 0 && a[3])
        return true;
    return (strncmp(a, "-MT", 3) == 0 || strncmp(a, "-MQ", 3) == 0) && a[3];
}

/* True when argument `i` is an input other than the one being preprocessed. */
static bool pp_other_input(const struct plan *pl, int i, int src_idx)
{
    /* other inputs would only produce "linker input unused" noise */
    bool other_input = false;
    for (int s = 0; s < pl->src_n; s++)
        if (pl->src[s] == i && i != src_idx)
            other_input = true;
    for (int b = 0; b < pl->blob_n; b++)
        if (pl->blob[b] == i)
            other_input = true;
    return other_input;
}

struct preprocess_job {
    char **argv;
    char path[PATH_MAX];
    pid_t pid;
};

/* Level 2 can read larger inputs, but only retain payloads the RPC can send. */
#define ZCC_DISTCC_MAX_PREPROC (16u * 1024u * 1024u)

struct distcc_preprocessed {
    struct buf text;
    char dep[PATH_MAX];
    bool captured;
};

static void distcc_preprocessed_clear(struct distcc_preprocessed *pp)
{
    if (!pp)
        return;
    buf_free(&pp->text);
    if (pp->dep[0])
        unlink(pp->dep);
    pp->dep[0] = '\0';
    pp->captured = false;
}

static void pp_append_dep_target(const struct plan *pl, char **argv, int *n)
{
    if (pl->mt_idx < 0 && pl->mt_inline_idx < 0 && pl->out_path) {
        argv[(*n)++] = (char *)"-MQ";
        argv[(*n)++] = (char *)pl->out_path;
    }
}

/* The distcc driver writes dependencies alongside stdout. An explicit scratch
 * -MF overrides any user -MF while preserving -MT/-MQ (or the usual target). */
static void pp_distcc_dep_args(const struct plan *pl, const char *scratch,
                                char **argv, int *n)
{
    if (!pl->want_dep || !pl->dep_path)
        return;
    if (scratch || (pl->dep_idx < 0 && pl->dep_inline_idx < 0)) {
        argv[(*n)++] = (char *)"-MF";
        argv[(*n)++] = (char *)(scratch ? scratch : pl->dep_path);
    }
    pp_append_dep_target(pl, argv, n);
}

static char **pp_distcc_argv(const struct plan *pl, const char *scratch)
{
    char **argv = zcl_calloc((size_t)pl->argc + 6u, sizeof(*argv),
                             "zcc distcc -E argv");
    if (!argv)
        return NULL;
    int n = 0;
    argv[n++] = pl->argv[0];
    for (int i = 1; i < pl->argc; i++) {
        if (i == pl->out_idx || strcmp(pl->argv[i], "-c") == 0 ||
            strcmp(pl->argv[i], "-o") == 0)
            continue;
        argv[n++] = pl->argv[i];
    }
    pp_distcc_dep_args(pl, scratch, argv, &n);
    argv[n++] = (char *)"-E";
    argv[n] = NULL;
    return argv;
}

/* Preprocess one source for the content key. Output and dependency options
 * are removed, so this only writes preprocessed text to stdout. */
static char **pp_content_argv(const struct plan *pl, int src_idx)
{
    char **argv = zcl_calloc((size_t)pl->argc + 3u, sizeof(*argv), "zcc -E argv");
    if (!argv)
        return NULL;
    int n = 0;
    argv[n++] = pl->argv[0];
    for (int i = 1; i < pl->argc; i++) {
        if (i == pl->out_idx)
            continue;
        const char *a = pl->argv[i];
        if (pp_flag_dropped(a))
            continue;
        if (pp_flag_takes_value(a)) {
            i++;   /* also drop the value, or it becomes a phantom input */
            continue;
        }
        if (pp_flag_inline_dep(a))
            continue;
        if (pp_other_input(pl, i, src_idx))
            continue;
        if (strncmp(a, "-l", 2) == 0 && a[2])
            continue;
        argv[n++] = pl->argv[i];
    }
    argv[n++] = (char *)"-E";
    argv[n] = NULL;
    return argv;
}

static bool preprocess_start(const struct plan *pl, int src_idx,
                             const char *tmpdir, const char *dep,
                             struct preprocess_job *job)
{
    job->argv = dep ? pp_distcc_argv(pl, dep) : pp_content_argv(pl, src_idx);
    if (!job->argv)
        return false;
    snprintf(job->path, sizeof job->path, "%.3000s/pp.%d.%d", tmpdir,
             (int)getpid(), src_idx);
    job->pid = run_argv_start(job->argv, job->path, "/dev/null",
                              pl->portable_child);
    if (job->pid < 0) {
        unlink(job->path);
        free(job->argv);
        return false;
    }
    return true;
}

static bool preprocess_finish(struct preprocess_job *job, struct buf *out)
{
    int rc = run_argv_wait(job->pid);
    free(job->argv);
    if (rc != 0) {
        unlink(job->path);
        return false;
    }
    bool ok = read_file(job->path, out);
    unlink(job->path);
    return ok;
}

/* The SECOND half of keying on the recorded directory instead of the real
 * one. cpp announces its working directory to the compiler proper as a
 * `# 1 "<cwd>//"` line marker, the second line of every -E output, and
 * -ffile-prefix-map does NOT rewrite it — the map is applied later, by the
 * compiler, when it emits DW_AT_comp_dir. So the raw build directory rides
 * into the level-2 content key inside the preprocessed text even after the
 * toolchain hash has stopped keying on it, and two checkouts that produce
 * byte-identical objects still miss. Hash the text AROUND that one line: what
 * it announces is the working directory, and the working directory is already
 * in the key above, in the form the artifact actually carries.
 *
 * Only the marker's own line is skipped, and only when a prefix map really
 * covers this directory (`raw` is NULL otherwise, and the whole text is
 * hashed verbatim as before). Every other absolute path in the preprocessed
 * text — a header reached through an absolute -I, say — still keys the
 * compile to this checkout, which is the conservative answer: such a compile
 * simply is not shared. */
/* The quoted path of a `# N "<path>" ...` line marker spanning p[i..eol):
 * [*ps, *pe). False for any other line and for a path with a backslash escape. */
static bool marker_path_span(const unsigned char *p, size_t i, size_t eol,
                             size_t *ps, size_t *pe)
{
    if (eol - i <= 4u || p[i] != '#' || p[i + 1u] != ' ')
        return false;
    size_t q = i + 2u;
    while (q < eol && p[q] >= '0' && p[q] <= '9')
        q++;
    if (q == i + 2u || q + 1u >= eol || p[q] != ' ' || p[q + 1u] != '"')
        return false;
    *ps = *pe = q + 2u;
    while (*pe < eol && p[*pe] != '"' && p[*pe] != '\\')
        (*pe)++;
    return *pe < eol && p[*pe] == '"';
}

/* Hash preprocessed text with every `# N "<path>" ...` line marker whose path
 * lies under the mapped root hashed in its mapped form (see struct rootmap).
 * Only the marker's quoted path is touched; a marker whose path carries a
 * backslash escape, and every other byte of the text, is hashed verbatim. */
static void hash_pp_text(struct sha3_256_ctx *h, const unsigned char *p,
                         size_t len, const struct rootmap *rm)
{
    if (!rm) {
        hfield(h, p, len);
        return;
    }
    size_t seg = 0, i = 0;
    while (i < len) {
        size_t eol = i, ps, pe;
        while (eol < len && p[eol] != '\n')
            eol++;
        if (marker_path_span(p, i, eol, &ps, &pe) &&
            pe - ps >= rm->old_len && memcmp(p + ps, rm->old, rm->old_len) == 0) {
            hfield(h, p + seg, ps - seg);
            hstr(h, "zcc:root-marker");
            hstr(h, rm->repl);
            seg = ps + rm->old_len;
        }
        i = eol + 1u;
    }
    hfield(h, p + seg, len - seg);
}

static void hash_pp(struct sha3_256_ctx *h, const unsigned char *p, size_t len,
                    const char *raw, const struct rootmap *rm)
{
    char needle[PATH_MAX + 8u];
    int nw = raw ? snprintf(needle, sizeof needle, "\"%s//\"", raw) : -1;
    if (nw > 0 && (size_t)nw < sizeof needle) {
        size_t nl = (size_t)nw;
        size_t i = 0;
        /* cpp emits it immediately after `# 0 "<source>"`, before any text.
         * Bounding the search there keeps this off the hot path for the
         * multi-megabyte outputs this hashes, and keeps it from matching a
         * line marker deeper in the stream that means something else. */
        for (int line = 0; line < 4 && i < len; line++) {
            size_t eol = i;
            while (eol < len && p[eol] != '\n')
                eol++;
            if (eol - i > nl + 2u && p[i] == '#' && p[i + 1] == ' ' &&
                memcmp(p + eol - nl, needle, nl) == 0) {
                hash_pp_text(h, p, i, rm);
                hash_pp_text(h, p + eol, len - eol, rm);
                return;
            }
            i = eol + 1u;
        }
    }
    hash_pp_text(h, p, len, rm);
}

static bool content_first_start(const struct plan *pl, const char *tmpdir,
                                struct preprocess_job *first,
                                struct distcc_preprocessed *remote)
{
    distcc_preprocessed_clear(remote);
    const char *dep = NULL;
    if (remote && pl->want_dep) {
        snprintf(remote->dep, sizeof(remote->dep), "%.3000s/ppdep.%d", tmpdir,
                 (int)getpid());
        dep = remote->dep;
    }
    return pl->src_n == 0 ||
           preprocess_start(pl, pl->src[0], tmpdir, dep, first);
}

static void content_first_abort(const struct plan *pl,
                                struct preprocess_job *first)
{
    if (pl->src_n == 0)
        return;
    struct buf pp = { 0 };
    (void)preprocess_finish(first, &pp);
    buf_free(&pp);
}

static bool content_hash_sources(struct sha3_256_ctx *h, const struct plan *pl,
                                 const char *tmpdir,
                                 struct preprocess_job *first, struct deps *d,
                                 const char *raw, const struct rootmap *rm,
                                 struct distcc_preprocessed *remote)
{
    for (int i = 0; i < pl->src_n; i++) {
        struct preprocess_job job = *first;
        if (i > 0 && !preprocess_start(pl, pl->src[i], tmpdir, NULL, &job))
            return false;
        struct buf pp = { 0 };
        if (!preprocess_finish(&job, &pp)) {
            buf_free(&pp);
            return false;
        }
        deps_scan(d, pp.p, pp.len);
        hash_mapped_path(h, rm, pl->argv[pl->src[i]], 0u);
        hash_pp(h, pp.p, pp.len, raw, rm);
        if (remote) {
            remote->captured = true;
            if (pp.len <= ZCC_DISTCC_MAX_PREPROC) {
                remote->text = pp;
                pp = (struct buf){ 0 };
            }
        }
        buf_free(&pp);
        if (d->failed)
            return false;
    }
    return true;
}

/* The preprocessed text can stay identical after a comment-only or unused
 * macro edit. Bind the actual include bytes as well as the expanded text. */
static bool hash_dep_inputs(struct sha3_256_ctx *h, const struct deps *d,
                            const char *cwd, const struct rootmap *rm)
{
    char cwd_marker[PATH_MAX + 2u];
    snprintf(cwd_marker, sizeof cwd_marker, "%s//", cwd ? cwd : "");
    if (!d->n)
        return false;
    for (size_t i = 0; i < d->n; i++) {
        const char *path = d->path[i];
        if (strcmp(path, cwd_marker) == 0)
            continue;
        char digest[HEXLEN + 1u];
        if (!is_regular(path) || !file_hex(path, digest))
            return false;
        hash_mapped_path(h, rm, path, 0u);
        hstr(h, digest);
    }
    return true;
}

static bool content_hash_extra(struct sha3_256_ctx *h, const struct plan *pl,
                               const char *cache_root)
{
    if (!hash_named_libs(h, pl, cache_root))
        return false;
    for (int i = 0; i < pl->blob_n; i++) {
        struct buf b = { 0 };
        if (!read_file(pl->argv[pl->blob[i]], &b)) {
            buf_free(&b);
            return false;
        }
        hstr(h, pl->argv[pl->blob[i]]);
        hfield(h, b.p, b.len);
        buf_free(&b);
    }
    for (int i = 0; i < pl->rsp_n; i++) {
        struct buf b = { 0 };
        if (!read_file(pl->rsp[i], &b)) {
            buf_free(&b);
            return false;
        }
        hstr(h, pl->rsp[i]);
        hfield(h, b.p, b.len);
        buf_free(&b);
    }
    return true;
}

static bool content_key(const struct plan *pl, const char *tmpdir,
                        const char *cache_root,
                        struct deps *d,
                        char out[HEXLEN + 1u],
                        char *local_key,
                        struct distcc_preprocessed *remote)
{
    struct preprocess_job first;
    if (!content_first_start(pl, tmpdir, &first, remote))
        return false;
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    hstr(&h, "content");
    if (!hash_toolchain(&h, pl, cache_root)) {
        content_first_abort(pl, &first);
        return false;
    }
    char cwd[PATH_MAX], recorded[PATH_MAX];
    const char *real = getcwd(cwd, sizeof cwd) ? cwd : NULL;
    const char *raw = real && recorded_cwd(pl, real, recorded) ? real : NULL;
    struct rootmap rm_store;
    const struct rootmap *rm =
        real && root_map(pl, real, &rm_store) ? &rm_store : NULL;
    if (!content_hash_sources(&h, pl, tmpdir, &first, d, raw, rm, remote))
        return false;
    if (pl->want_dep && !hash_dep_inputs(&h, d, real, rm))
        return false;
    if (!content_hash_extra(&h, pl, cache_root))
        return false;
    unsigned char dg[SHA3_256_OUTPUT_SIZE];
    sha3_256_finalize(&h, dg);
    /* Derive both identities from one preprocessing pass. Only the
     * endpoint-specific key may coordinate a distcc flight. */
    if (pl->distcc_sock) {
        if (local_key)
            hex_of(dg, local_key);
        sha3_256_init(&h);
        hstr(&h, "zcc:distcc-v1");
        hstr(&h, pl->distcc_sock);
        hfield(&h, dg, sizeof dg);
        sha3_256_finalize(&h, dg);
    }
    hex_of(dg, out);
    return true;
}

/* ── cache layout ────────────────────────────────────────────────────── */

struct cache {
    char root[PATH_MAX];
    char tmp[PATH_MAX];
};

static bool cache_open(struct cache *c)
{
    const char *dir = getenv("ZCC_DIR");
    int n;
    if (dir && dir[0]) {
        n = snprintf(c->root, sizeof c->root, "%s", dir);
    } else {
        const char *xdg = getenv("XDG_CACHE_HOME");
        const char *home = getenv("HOME");
        if (xdg && xdg[0])
            n = snprintf(c->root, sizeof c->root, "%s/zcc", xdg);
        else if (home && home[0])
            n = snprintf(c->root, sizeof c->root, "%s/.cache/zcc", home);
        else
            return false;
    }
    if (n < 0 || (size_t)n >= sizeof c->root)
        return false;
    n = snprintf(c->tmp, sizeof c->tmp, "%s/tmp", c->root);
    /* Other cache paths bound the root and scratch prefixes at 3000 bytes. */
    if (n < 0 || (size_t)n >= sizeof c->tmp || n > 3000)
        return false;
    return mkdir_p(c->tmp);
}

static bool entry_path(const struct cache *c, const char *kind,
                       const char *key, const char *ext, char out[PATH_MAX])
{
    int n = snprintf(out, PATH_MAX, "%s/%s/%.2s/%s%s", c->root, kind,
                     key, key, ext);
    return n >= 0 && n < PATH_MAX;
}

static bool entry_dir(const struct cache *c, const char *kind,
                      const char *key, char out[PATH_MAX])
{
    snprintf(out, PATH_MAX, "%.3000s/%.16s/%.2s", c->root, kind, key);
    return mkdir_p(out);
}

static bool log_escape_path(const char *path, char *out, size_t capacity)
{
    size_t used = 0;
    for (const unsigned char *p = (const unsigned char *)path; *p; ++p) {
        size_t need = *p == '\\' ? 2u : (*p < 32u || *p == 127u) ? 4u : 1u;
        if (need >= capacity - used)
            return false;
        if (need == 4u) {
            out[used++] = '\\'; out[used++] = 'x';
            zcl_hex_encode(p, 1u, out + used);
            used += 2u;
        } else {
            if (need == 2u) out[used++] = '\\';
            out[used++] = (char)*p;
        }
    }
    out[used] = '\0';
    return true;
}

static void logline(const char *disposition, const char *detail,
                    const struct plan *pl);

/* One fixed inode keeps coordination storage bounded. A byte range selected
 * by the content key serializes only matching work (or a hash collision).
 * Ordinary obj/probe eviction never removes this inode. */
static bool flight_current(int fd, const char *path)
{
    struct stat opened, named;
    return fstat(fd, &opened) == 0 && S_ISREG(opened.st_mode) &&
           lstat(path, &named) == 0 && S_ISREG(named.st_mode) &&
           opened.st_dev == named.st_dev && opened.st_ino == named.st_ino;
}

static int64_t flight_clock_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) // platform-ok: standalone bootstrap deadline
        return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* The sink is bounded and contention drops a record rather than blocking. */
static void epoch_timing_append(const char *path, const char *line, int n)
{
    int fd = open(path, O_WRONLY | O_APPEND | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
            st.st_size >= 0 && st.st_size <= 8 * 1024 * 1024 - n)
            (void)!write(fd, line, (size_t)n);
        (void)flock(fd, LOCK_UN);
    }
    close(fd);
}

struct epoch_cpu_sample {
    int64_t self_user, self_system, children_user, children_system;
};

#if defined(ZCC_HAVE_RUSAGE)
static int64_t epoch_cpu_time(const struct timeval *tv)
{
    if (tv->tv_sec < 0 || tv->tv_usec < 0 || tv->tv_usec >= 1000000 ||
        (uint64_t)tv->tv_sec > (uint64_t)(INT64_MAX - tv->tv_usec) / 1000000u)
        return -1;
    return (int64_t)tv->tv_sec * 1000000 + tv->tv_usec;
}
#endif

static struct epoch_cpu_sample epoch_cpu_read(void)
{
    struct epoch_cpu_sample s = {-1, -1, -1, -1};
#if defined(ZCC_HAVE_RUSAGE)
    struct rusage r;
    if (getrusage(RUSAGE_SELF, &r) == 0) {
        s.self_user = epoch_cpu_time(&r.ru_utime);
        s.self_system = epoch_cpu_time(&r.ru_stime);
    }
    if (getrusage(RUSAGE_CHILDREN, &r) == 0) {
        s.children_user = epoch_cpu_time(&r.ru_utime);
        s.children_system = epoch_cpu_time(&r.ru_stime);
    }
#endif
    return s;
}

static void epoch_cpu_delta(char out[32], int64_t start, int64_t end)
{
    if (start < 0 || end < start) (void)snprintf(out, 32, "unknown");
    else (void)snprintf(out, 32, "%lld", (long long)(end - start));
}

/* Best-effort, non-authoritative measurements; contention drops a record. */
static void epoch_dispatch_timing(const char *source, const char *output,
                                  int rc, int64_t start, int64_t end,
                                  struct epoch_cpu_sample before,
                                  struct epoch_cpu_sample after)
{
    const char *path = getenv("ZCC_DISPATCH_TIMING");
    if (!path || !path[0]) return;
    char src[4u * PATH_MAX + 1u], obj[4u * PATH_MAX + 1u];
    if (!log_escape_path(source, src, sizeof src) ||
        !log_escape_path(output, obj, sizeof obj)) return;
    char line[8u * PATH_MAX + 384u], duration[32], cu[32], cs[32], su[32], ss[32];
    if (start < 0 || end < start) snprintf(duration, sizeof duration, "unknown");
    else snprintf(duration, sizeof duration, "%lld", (long long)(end - start));
    epoch_cpu_delta(cu, before.children_user, after.children_user);
    epoch_cpu_delta(cs, before.children_system, after.children_system);
    epoch_cpu_delta(su, before.self_user, after.self_user);
    epoch_cpu_delta(ss, before.self_system, after.self_system);
    int n = snprintf(line, sizeof line, "dispatch_wall_ms=%s rc=%d local_children_user_us=%s local_children_system_us=%s local_self_user_us=%s local_self_system_us=%s source=%s output=%s\n",
                     duration, rc, cu, cs, su, ss, src, obj);
    if (n <= 0 || (size_t)n >= sizeof line) return;
    epoch_timing_append(path, line, n);
}

static off_t flight_offset(const char *key)
{
    uint64_t offset = 0;
    size_t digits = sizeof(off_t) >= 8 ? 15 : 7;
    for (size_t i = 0; i < digits; i++) {
        int nibble = zcl_hex_nibble(key[i], false);
        if (nibble < 0)
            return (off_t)-1;
        offset = (offset << 4) | (unsigned)nibble;
    }
    return (off_t)offset;
}

static bool flight_wait(int fd, const char *path, struct flock *lock,
                        const struct plan *pl, bool *waited, bool allow_read)
{
    int64_t start = flight_clock_ms();
    while (start >= 0 && flight_current(fd, path)) {
        if (fcntl(fd, F_SETLK, lock) == 0)
            return flight_current(fd, path);
        if (errno != EACCES && errno != EAGAIN && errno != EINTR)
            break;
        if (!*waited)
            logline("WAIT", "concurrent content", pl);
        *waited = true;
        /* Once the publisher exits, subscribers can rehash inputs and
         * materialize verified bytes in parallel. Only a writer compiles. */
        if (allow_read)
            lock->l_type = F_RDLCK;
        int64_t now = flight_clock_ms();
        if (now < start || now - start >= 120000)
            break;
        struct timespec pause = { .tv_sec = 0, .tv_nsec = 20000000 };
        (void)nanosleep(&pause, NULL); // platform-ok: standalone bootstrap lock wait
    }
    return false;
}

static int flight_acquire(const struct cache *c, const char *key,
                           const struct plan *pl, bool *waited, bool allow_read)
{
    char path[PATH_MAX];
    off_t offset = flight_offset(key);
    if (offset < 0)
        return -1;
    snprintf(path, sizeof path, "%.3000s/flight.lock", c->root);
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET,
                          .l_start = offset, .l_len = 1 };
    if (flight_wait(fd, path, &lock, pl, waited, allow_read))
        return fd;
    close(fd);
    return -1;
}

static void flight_release(int fd)
{
    if (fd >= 0)
        close(fd);
}

/* One byte appended per event; the counter IS the file size, so concurrent
 * makes never need a lock and never lose a count. */
static void bump(const struct cache *c, const char *name)
{
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%.3000s/stat.%.16s", c->root, name);
    int fd = open(p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0)
        return;
    (void)!write(fd, "x", 1);
    close(fd);
}

static long counter(const struct cache *c, const char *name)
{
    char p[PATH_MAX];
    struct stat st;
    snprintf(p, sizeof p, "%.3000s/stat.%.16s", c->root, name);
    return stat(p, &st) == 0 ? (long)st.st_size : 0L;
}

/* ── the bound ───────────────────────────────────────────────────────── */

/* THE BOUND.
 *
 * WHY. Nothing ever reclaimed this cache. Eviction existed, but only as
 * `make cc-cache-trim`, which no build runs, so on the maintainer host it
 * reached 196 GB across 1 176 577 files and on the second host 60 GB. A cache
 * whose size depends on a human remembering a make target does not have a
 * size; it has a leak with a fast path attached. So the ceiling is enforced
 * here, by the same binary that does the storing.
 *
 * WHAT TRIGGERS A TRIM. Not a directory walk per compile: this sits on the
 * hot path of every compile in the tree, and the walk it guards was MEASURED
 * at 1.0 s over that 1 176 577-file cache (`find obj -type f -printf` on a
 * warm page cache). Instead every store adds to a byte counter — grow(), one
 * appended byte per ZCC_GROWTH_UNIT stored, the same lock-free trick bump()
 * uses for events — and a walk is paid for only once the cache has grown by
 * an eighth of its ceiling since the last trim. Reading "how much have we
 * grown" is a single stat(). A warm rebuild stores nothing and so triggers
 * nothing at all; a cold build of every profile stores ~8 GB and so pays for
 * two walks at the default ceiling.
 *
 * CONCURRENCY. flock() on one file, non-blocking, so the other 31 compiles of
 * a `make -j32` that arrive mid-trim find it taken and simply carry on. The
 * kernel drops that lock when the holder dies, which an O_EXCL sentinel would
 * not: a SIGKILL mid-trim cannot wedge the bound off. The lock file's mtime
 * is a second, independent floor, so even a growth counter that could not be
 * reset cannot turn every compile into a walk.
 *
 * WHY AN INTERRUPTED TRIM CANNOT SERVE HALF AN ENTRY. Two rules, and they are
 * the reason the deletion order in OBJ_EXT and the write order in store() are
 * both spelled out rather than incidental:
 *   1. store() publishes the .bin LAST and evict() deletes it FIRST. serve()
 *      decides an entry exists by the .bin, so a store or an eviction cut
 *      short at any instant — SIGKILL, ENOSPC, the OOM killer — leaves at
 *      worst an unservable remainder, never an entry that answers a hit with
 *      part of itself.
 *   2. Rule 1 orders one process against itself; it cannot order a trim
 *      against a concurrent store of the same key, whose unlinks and writes
 *      interleave freely. So serve() does not trust the entry at all: it
 *      requires the depfile to be there NOW, and restores it BEFORE the
 *      object, so a .dep that vanishes between the check and the copy is a
 *      miss rather than an object served without its dependencies.
 * A missing .err costs a replayed warning, not a wrong byte, and rule 1 is
 * what bounds that to the same-key store/trim interleaving.
 *
 * FAILURE IS NEVER FATAL. Every step here returns quietly on any error and
 * prints nothing: the artifact is already on disk and already handed to make
 * before any of this runs. A cache that can fail a build is not a speed aid. */

/* Bytes of cache per byte of the growth counter. */
#define ZCC_GROWTH_UNIT 65536LL

/* WHAT THE CEILING COUNTS: disk, not content. The complaint that produced
 * this bound was "196 GB on node1", which is what `du` says, so that is what
 * the ceiling has to mean. st_blocks is in 512-byte units by POSIX regardless
 * of the filesystem's block size, and it is already in the stat this walk
 * performs, so counting the real thing is free. On the live cache the two
 * differ by under 1% (193 GiB of blocks against 191.2 GiB of content), but on
 * a small one the 8.5 KB depfiles and 0-byte .err files round hard enough
 * that an apparent-size ceiling is not the ceiling the operator set. */
#define ZCC_DISK(st) ((long long)(st).st_blocks * 512LL)

/* THE DEFAULT CEILING, from measured footprints on the maintainer host rather
 * than a round number. One complete generation of everything this tree builds
 * is:
 *   objects  41 907 across the 8 profiles present in build/ (dev, dev-asan,
 *            dev-tsan, release, test, test-rel, test-tsan, fuzz), 6 273 MB on
 *            disk (du -sm per profile directory);
 *   sidecars 17.8 KB per entry — .dep mean 8.5 KB (3 401 096 610 B over
 *            390 753 files), manifest mean 9.3 KB (3.3 GB over 366 759), .err
 *            mean ~0 (38 019 B over 392 912) — so 746 MB;
 *   links    68 binaries in build/bin, 1 398 MB, cached like any other
 *            single-output invocation because this cache keys link steps too.
 * That is ~8.4 GB for one generation. The ceiling has to hold more than one
 * or it is a stopwatch, not a cache: the value of the thing is hitting on the
 * build you did before the branch switch, or before the edit you just
 * reverted. 24 GB is ~2.9 generations — the current build plus roughly two
 * more — and eight times smaller than what this host had accumulated. */
#define ZCC_DEFAULT_MAX_MB 24576LL

/* No trim may start within this many seconds of the last one, whatever the
 * growth counter says. This is a BACKSTOP, not the trigger — the growth
 * counter is the trigger, and at the default ceiling it fires once per 3 GB
 * stored, which the floor never even reaches. The floor only engages when the
 * ceiling is small enough that an eighth of it is a few hundred KB, and it
 * has to stay small because it is also the overshoot: a burst of -j32 stores
 * lands unbounded during it. MEASURED — at 10 s, a 200-object build against
 * a 4 MB ceiling trimmed once, too early to free anything, and finished at
 * 7 560 KB. At 1 s the same build holds the ceiling, and a walk once a second
 * on a cache small enough to need one is not a cost worth avoiding. */
#define ZCC_TRIM_FLOOR_SEC 1

/* A file in an entry directory that is not part of an entry is only swept
 * once it is older than any in-flight store could be. */
#define ZCC_STRAY_AGE_SEC 3600

/* A hit older than this refreshes the artifact's mtime — see touch_if_stale. */
#define ZCC_TOUCH_AFTER_SEC 3600

/* The sibling files one obj entry owns, in the order evict() must remove
 * them: .bin first and always, per rule 1 above. Keep in sync with store(). */
static const char *const OBJ_EXT[] = { ".bin", ".meta", ".dep", ".err" };

/* A ceiling in MB that cannot overflow when turned into bytes. Without the
 * clamp a large enough ZCC_MAX_MB wraps `mb * 1024 * 1024` NEGATIVE, every
 * total compares as "over the limit", and the bound deletes the entire cache
 * — the exact opposite of what the operator typed. 8 TB is past any real
 * ceiling and 1000× short of the wrap. */
#define ZCC_MAX_CEILING_MB (8LL * 1024LL * 1024LL)

static long long clamp_mb(long long v)
{
    if (v < 0)
        return 0;
    return v > ZCC_MAX_CEILING_MB ? ZCC_MAX_CEILING_MB : v;
}

static long long ceiling_mb(void)
{
    const char *s = getenv("ZCC_MAX_MB");
    if (!s || !s[0])
        return ZCC_DEFAULT_MAX_MB;
    errno = 0;
    char *end = NULL;
    long long v = strtoll(s, &end, 10);
    /* Anything unparseable falls back to the default rather than to "no
     * bound": a typo in an environment variable must not restore the leak. */
    if (errno != 0 || end == s || *end || v < 0)
        return ZCC_DEFAULT_MAX_MB;
    return clamp_mb(v);
}

/* One appended byte per ZCC_GROWTH_UNIT stored. The counter IS the file size,
 * so concurrent makes never need a lock and never lose a count. Rounded UP,
 * because an estimate that can run late is not a bound; the cost of running
 * early is one extra walk. */
static void grow(const struct cache *c, long long bytes)
{
    if (bytes <= 0)
        return;
    unsigned long long units =
        ((unsigned long long)bytes + (unsigned long long)ZCC_GROWTH_UNIT - 1u) /
        (unsigned long long)ZCC_GROWTH_UNIT;
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%.3000s/stat.grown", c->root);
    int fd = open(p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0)
        return;
    static const char pad[4096];
    while (units > 0) {
        size_t want = units > sizeof pad ? sizeof pad : (size_t)units;
        ssize_t n = write(fd, pad, want);
        if (n <= 0)
            break;
        units -= (unsigned long long)n;
    }
    close(fd);
}

/* AGE FOR EVICTION. Nothing else in this file ever writes to an entry after
 * it is stored, so eviction by mtime would be eviction by CREATION time: a
 * hot object built a month ago goes before a cold one built an hour ago, and
 * the bound would systematically discard exactly what the build keeps asking
 * for. A hit therefore refreshes the artifact, but only once it has gone
 * stale, so a fully warm rebuild of 41 907 objects performs zero writes. */
static void touch_if_stale(const struct cache *c, const char *kind,
                           const char *key, const char *ext, time_t mtime)
{
    time_t now = zcc_wall_time();
    if (now == (time_t)-1 || now - mtime < ZCC_TOUCH_AFTER_SEC)
        return;
    char path[PATH_MAX];
    if (entry_path(c, kind, key, ext, path))
        (void)utimensat(AT_FDCWD, path, NULL, AT_SYMLINK_NOFOLLOW);
}

/* One cache entry: every file sharing a key, treated as a unit. Compact on
 * purpose — the previous eviction list held a PATH_MAX string per FILE, which
 * on this host's cache is a 4.8 GB allocation inside a compile. This is 88
 * bytes per ENTRY, 35 MB for the same cache. */
struct entry {
    char kind;                 /* 'o' = obj, 'm' = man */
    char shard[3];             /* the 2-hex fan-out directory */
    char stem[HEXLEN + 1u];    /* the 64-hex key */
    long long size;            /* every sibling of this entry, summed */
    time_t mtime;              /* the newest sibling: this is its age */
};

struct filerec {
    char stem[HEXLEN + 1u];
    long long size;
    time_t mtime;
};

struct evict_list {
    struct entry *v;
    size_t n, cap;
};

static bool is_hex(const char *s, size_t n, size_t want)
{
    if (n != want)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!isxdigit((unsigned char)s[i]))
            return false;
    return true;
}

/* Is `name` a file this cache owns, and if so which entry? Anything else in
 * an entry directory is a stray. */
static bool entry_name(char kind, const char *name, char stem[HEXLEN + 1u])
{
    size_t n = strlen(name);
    if (kind == 'm') {
        if (!is_hex(name, n, HEXLEN))
            return false;
    } else {
        const char *dot = strrchr(name, '.');
        if (!dot || !is_hex(name, (size_t)(dot - name), HEXLEN))
            return false;
        bool known = false;
        for (size_t i = 0; i < sizeof OBJ_EXT / sizeof OBJ_EXT[0]; i++)
            if (strcmp(dot, OBJ_EXT[i]) == 0)
                known = true;
        if (!known)
            return false;
    }
    memcpy(stem, name, HEXLEN);
    stem[HEXLEN] = '\0';
    return true;
}

static bool ev_push(struct evict_list *l, const struct entry *e)
{
    if (l->n == l->cap) {
        size_t nc = l->cap ? l->cap * 2u : 4096u;
        struct entry *nv = zcl_realloc(l->v, nc * sizeof *nv, "zcc trim list");
        if (!nv)
            return false;
        l->v = nv;
        l->cap = nc;
    }
    l->v[l->n++] = *e;
    return true;
}

static int by_stem(const void *a, const void *b)
{
    return strcmp(((const struct filerec *)a)->stem,
                  ((const struct filerec *)b)->stem);
}

/* Oldest first, with a deterministic tie-break so two hosts (or two trims)
 * evict in the same order rather than in readdir order. */
static int by_age(const void *a, const void *b)
{
    const struct entry *x = a, *y = b;
    if (x->mtime != y->mtime)
        return x->mtime < y->mtime ? -1 : 1;
    return strcmp(x->stem, y->stem);
}

/* Sweep the staging directory of work nobody owns any more. main() unlinks
 * its own err.<pid>, but a compile killed before that point leaves one, and
 * nothing else ever removed them: MEASURED on this host, 30 of the 35 files
 * in tmp/ were over an hour old and the oldest was three days. Tiny, and
 * unbounded, which is the part that matters in a cache that now polices its
 * own size. The old eviction walked tmp/ as ordinary content and could unlink
 * a file a live compile was still writing; this one only touches what is too
 * old for any running store to own, and returns what it left behind. */
static long long sweep_tmp(const struct cache *c, time_t now)
{
    DIR *d = opendir(c->tmp);
    if (!d)
        return 0;
    long long kept = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        char p[PATH_MAX];
        if (snprintf(p, sizeof p, "%.4000s/%.80s", c->tmp, e->d_name) >=
            (int)sizeof p)
            continue;
        struct stat st;
        if (lstat(p, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        if (now != (time_t)-1 && now - st.st_mtime > ZCC_STRAY_AGE_SEC)
            unlink(p);
        else
            kept += ZCC_DISK(st);
    }
    closedir(d);
    return kept;
}

/* Reads one shard directory into `*fr`, adding the shard's own blocks and any
 * stray bytes to `*total`. False only when growing the record array failed. */
static bool scan_shard_files(DIR *sd, const char *sdir, char kind, time_t now,
                             struct filerec **fr, size_t *fr_cap, size_t *fn,
                             long long *total)
{
    struct dirent *fe;
    while ((fe = readdir(sd))) {
        char fp[PATH_MAX];
        if (snprintf(fp, sizeof fp, "%.4000s/%.80s", sdir, fe->d_name) >=
            (int)sizeof fp)
            continue;
        struct stat st;
        if (lstat(fp, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        char stem[HEXLEN + 1u];
        if (!entry_name(kind, fe->d_name, stem)) {
            /* A STRAY. store_atomic() stages through .zcc.XXXXXX in
             * this very directory, so a process killed between
             * mkstemp() and rename() leaves one here and nothing else
             * would ever remove it. A stray the bound can count but
             * never evict is how a self-bounding cache starves
             * itself: once strays alone exceed the ceiling, every
             * trim deletes every real entry and is STILL over. Sweep
             * the ones too old for any live store to own. */
            if (now != (time_t)-1 && now - st.st_mtime > ZCC_STRAY_AGE_SEC)
                unlink(fp);
            else
                *total += ZCC_DISK(st);
            continue;
        }
        if (*fn == *fr_cap) {
            size_t nc = *fr_cap ? *fr_cap * 2u : 8192u;
            struct filerec *nf =
                zcl_realloc(*fr, nc * sizeof *nf, "zcc shard scan");
            if (!nf)
                return false;
            *fr = nf;
            *fr_cap = nc;
        }
        memcpy((*fr)[*fn].stem, stem, HEXLEN + 1u);
        (*fr)[*fn].size = ZCC_DISK(st);
        (*fr)[*fn].mtime = st.st_mtime;
        (*fn)++;
    }
    return true;
}

/* Folds one shard's file records into entries on `l`. False when `l` could
 * not take one. */
static bool scan_shard_coalesce(struct filerec *fr, size_t fn, char kind,
                                const char *shard, struct evict_list *l,
                                long long *total)
{
    /* Coalesce this shard's files into entries before moving on, so
     * only entries are ever held in memory. */
    qsort(fr, fn, sizeof *fr, by_stem);
    for (size_t i = 0; i < fn;) {
        struct entry e = { .kind = kind, .size = 0, .mtime = 0 };
        snprintf(e.shard, sizeof e.shard, "%.2s", shard);
        memcpy(e.stem, fr[i].stem, HEXLEN + 1u);
        size_t j = i;
        while (j < fn && strcmp(fr[j].stem, e.stem) == 0) {
            e.size += fr[j].size;
            if (fr[j].mtime > e.mtime)
                e.mtime = fr[j].mtime;
            j++;
        }
        *total += e.size;
        if (!ev_push(l, &e))
            return false;
        i = j;
    }
    return true;
}

/* Total bytes held, and one record per entry into `l`. Returns -1 only when
 * it ran out of memory, which abandons the trim entirely: trimming against a
 * partial total would evict against a number that is not the cache's size.
 * A directory it cannot read contributes nothing and is not an error. */
static long long scan_entries(const struct cache *c, struct evict_list *l)
{
    static const char kinds[] = { 'o', 'm' };
    static const char *const dirs[] = { "obj", "man" };
    time_t now = zcc_wall_time();
    long long total = sweep_tmp(c, now);
    struct filerec *fr = NULL;
    size_t fr_cap = 0;
    bool oom = false;

    for (size_t k = 0; k < sizeof kinds && !oom; k++) {
        char kdir[PATH_MAX];
        snprintf(kdir, sizeof kdir, "%.3000s/%.8s", c->root, dirs[k]);
        DIR *kd = opendir(kdir);
        if (!kd)
            continue;
        struct dirent *se;
        while (!oom && (se = readdir(kd))) {
            if (!is_hex(se->d_name, strlen(se->d_name), 2u))
                continue;
            char sdir[PATH_MAX];
            if (snprintf(sdir, sizeof sdir, "%.4000s/%.2s", kdir, se->d_name) >=
                (int)sizeof sdir)
                continue;
            DIR *sd = opendir(sdir);
            if (!sd)
                continue;
            /* The fan-out directory's own blocks are part of what du reports,
             * and at a few thousand entries a shard they are not nothing. */
            struct stat dst;
            if (lstat(sdir, &dst) == 0)
                total += ZCC_DISK(dst);
            size_t fn = 0;
            oom = !scan_shard_files(sd, sdir, kinds[k], now, &fr, &fr_cap, &fn,
                                    &total);
            closedir(sd);
            if (oom)
                break;
            oom = !scan_shard_coalesce(fr, fn, kinds[k], se->d_name, l,
                                       &total);
        }
        closedir(kd);
    }
    free(fr);
    return oom ? -1 : total;
}

/* Remove one entry, .bin first. True when every file it owns is gone. */
static bool evict(const struct cache *c, const struct entry *e)
{
    char p[PATH_MAX];
    if (e->kind == 'm') {
        snprintf(p, sizeof p, "%.3000s/man/%.2s/%.64s", c->root, e->shard,
                 e->stem);
        return unlink(p) == 0 || errno == ENOENT;
    }
    bool gone = true;
    for (size_t i = 0; i < sizeof OBJ_EXT / sizeof OBJ_EXT[0]; i++) {
        snprintf(p, sizeof p, "%.3000s/obj/%.2s/%.64s%.8s", c->root, e->shard,
                 e->stem, OBJ_EXT[i]);
        if (unlink(p) != 0 && errno != ENOENT)
            gone = false;
    }
    return gone;
}

/* Bytes freed, or -1 when the scan could not run. Quiet by design: this runs
 * inside ordinary compiles, and a cache that prints into a build log is a
 * cache that gets switched off. */
static long long trim_to(const struct cache *c, long long limit,
                         long long *have_out)
{
    struct evict_list l = { 0 };
    long long have = scan_entries(c, &l);
    if (have_out)
        *have_out = have;
    if (have < 0) {
        free(l.v);
        return -1;
    }
    /* WHAT EVICTION CANNOT REACH. The fan-out directories themselves hold
     * disk, and ext4 never gives a directory's blocks back: MEASURED, the 512
     * shards on this host still hold 168.9 MB after the file count fell from
     * 392 912 to 174 628. That is 0.7% of the default ceiling and irrelevant
     * there — but a ceiling BELOW it can never be met, and a trim that chases
     * one deletes every entry, walks again a second later, and deletes
     * everything again forever. A ceiling that cannot be reached by evicting
     * is a misconfiguration, not an instruction to empty the cache; decline
     * it, leave the cache alone, and let cmd_trim say so. */
    long long evictable = 0;
    for (size_t i = 0; i < l.n; i++)
        evictable += l.v[i].size;
    long long freed = 0;
    if (have > limit && limit >= have - evictable) {
        qsort(l.v, l.n, sizeof *l.v, by_age);
        for (size_t i = 0; i < l.n && have - freed > limit; i++)
            if (evict(c, &l.v[i]))
                freed += l.v[i].size;
    }
    free(l.v);
    return freed;
}

/* The trim lock. `wait` blocks — an operator who asked for a trim gets one;
 * a compile never waits. -1 means "not now", never an error to report. */
static int trim_lock(const struct cache *c, bool wait)
{
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%.3000s/trim.lock", c->root);
    int fd = open(p, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    if (flock(fd, LOCK_EX | (wait ? 0 : LOCK_NB)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Stores that land while a trim runs belong to the NEXT interval, so the
 * counter is cleared BEFORE the walk, not after. truncate() rather than
 * unlink() so the other compiles keep appending to the same inode. */
static void reset_growth(const struct cache *c)
{
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%.3000s/stat.grown", c->root);
    (void)!truncate(p, 0);
}

/* Called wherever bytes were added to the cache. Cheap to decline: one stat.
 * Everything about it is best-effort — see "FAILURE IS NEVER FATAL" above. */
static void maybe_trim(const struct cache *c, const struct plan *pl)
{
    long long max_mb = ceiling_mb();
    if (max_mb <= 0)
        return; /* ZCC_MAX_MB=0: the operator owns the size */
    /* HOW FAR ABOVE THE CEILING THE CACHE MAY DRIFT between trims: an eighth
     * of it. Not a fixed floor in bytes — ZCC_TRIM_FLOOR_SEC already bounds
     * how OFTEN a walk can happen, which is the resource that matters, and a
     * byte floor on top of it just makes a small ceiling stop meaning what it
     * says. The 1 MB is only to keep a degenerate ceiling from trimming on
     * every single store. */
    long long limit = max_mb * 1024LL * 1024LL;
    long long slack = limit / 8LL;
    if (slack < 1024LL * 1024LL)
        slack = 1024LL * 1024LL;
    if ((long long)counter(c, "grown") * ZCC_GROWTH_UNIT < slack)
        return;

    int fd = trim_lock(c, false);
    if (fd < 0)
        return; /* another compile is already trimming */
    /* The floor is "not within N seconds of the LAST trim", and a lock file
     * that has never been used has no last trim — its mtime is the instant
     * open(O_CREAT) just made it, which would read as "trimmed a moment ago"
     * and suppress the first trim on every fresh cache. Measured: with the
     * floor applied unconditionally, a 200-object build against a 4 MB
     * ceiling finished at 7 560 KB having trimmed exactly zero times. One
     * byte of content is the difference between the two states. */
    struct stat st;
    time_t now = zcc_wall_time();
    bool stamped = fstat(fd, &st) == 0 && st.st_size > 0;
    if (stamped && now != (time_t)-1 &&
        now - st.st_mtime < ZCC_TRIM_FLOOR_SEC) {
        close(fd);
        return;
    }
    if (!stamped)
        (void)!write(fd, "1", 1);
    (void)futimens(fd, NULL);
    reset_growth(c);

    long long have = 0;
    long long freed = trim_to(c, limit, &have);
    /* A long scan must not consume the floor before it completes. Keep the
     * pre-scan stamp for crashes and leave concurrent growth for the next
     * interval; only a completed scan advances the floor again. */
    if (freed >= 0)
        (void)futimens(fd, NULL);
    if (freed > 0) {
        char detail[96];
        snprintf(detail, sizeof detail, "%lld MB freed, %lld MB ceiling",
                 freed / (1024 * 1024), max_mb);
        logline("TRIM", detail, pl);
    }
    close(fd);
}

/* ── serve / store ───────────────────────────────────────────────────── */

#define ZCC_RESULT_MAGIC "ZCCRES2\0"
#define ZCC_RESULT_DEP 0x01u
#define ZCC_RESULT_ERR 0x02u
struct zcc_result_meta {
    char magic[8];
    char key[HEXLEN];
    uint8_t flags;
    uint8_t reserved[7];
    uint8_t lengths_le[3][8];
    uint8_t hashes[3][SHA3_256_OUTPUT_SIZE];
};

static void result_hash(const struct buf *b, uint8_t out[SHA3_256_OUTPUT_SIZE])
{
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    sha3_256_write(&h, b->p, b->len);
    sha3_256_finalize(&h, out);
}

/* Inspect the descriptor that supplies the bytes and the output mode.
 * O_NONBLOCK also makes an unexpected FIFO a miss even without a writer. */
static int result_open(const char *path, struct stat *st)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;
    if (fstat(fd, st) == 0 && S_ISREG(st->st_mode) && st->st_size >= 0)
        return fd;
    close(fd);
    errno = EINVAL;
    return -1;
}

/* The descriptor may be modified in place after fstat. Bound the read to
 * the expected length and require EOF immediately after the last byte. */
static bool result_read_exact(int fd, void *out, size_t len)
{
    unsigned char *p = out;
    while (len > 0) {
        ssize_t n = read(fd, p, len > 65536u ? 65536u : len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        p += (size_t)n;
        len -= (size_t)n;
    }
    unsigned char extra;
    ssize_t n;
    do {
        n = read(fd, &extra, 1);
    } while (n < 0 && errno == EINTR);
    return n == 0;
}

static bool result_read_buf(int fd, struct buf *out, uint64_t len)
{
    if (len > SIZE_MAX || !buf_reserve(out, (size_t)len) ||
        !result_read_exact(fd, out->p, (size_t)len))
        return false;
    out->len = (size_t)len;
    return true;
}

static bool result_read_meta(const struct cache *c, const char *ckey,
                             const struct plan *pl,
                             struct zcc_result_meta *meta,
                             const char **reason)
{
    char path[PATH_MAX];
    *reason = "meta-unavailable";
    if (!entry_path(c, "obj", ckey, ".meta", path))
        return false;
    struct stat st;
    int fd = result_open(path, &st);
    if (fd < 0) {
        *reason = errno == ENOENT ? "meta-missing" : "meta-unavailable";
        return false;
    }
    *reason = "meta-invalid";
    bool ok = (uint64_t)st.st_size == sizeof *meta &&
              result_read_exact(fd, meta, sizeof *meta);
    return close(fd) == 0 && ok &&
           memcmp(meta->magic, ZCC_RESULT_MAGIC, sizeof meta->magic) == 0 &&
           memcmp(meta->key, ckey, HEXLEN) == 0 &&
           (meta->flags & ~(ZCC_RESULT_DEP | ZCC_RESULT_ERR)) == 0 &&
           (!pl->want_dep || (meta->flags & ZCC_RESULT_DEP));
}

static bool result_read_artifact(const struct cache *c, const char *ckey,
                                 const char *ext,
                                 const struct zcc_result_meta *meta,
                                 size_t slot, struct buf *out,
                                 struct stat *st, const char **reason)
{
    static const char *const unavailable[] = {
        "bin-unavailable", "dep-unavailable", "err-unavailable"
    };
    static const char *const integrity[] = {
        "bin-integrity", "dep-integrity", "err-integrity"
    };
    char path[PATH_MAX];
    *reason = unavailable[slot];
    if (!entry_path(c, "obj", ckey, ext, path))
        return false;
    int fd = result_open(path, st);
    if (fd < 0)
        return false;
    *reason = integrity[slot];
    uint64_t len = zcl_read_u64_le(meta->lengths_le[slot]);
    bool ok = (uint64_t)st->st_size == len && result_read_buf(fd, out, len);
    if (close(fd) != 0 || !ok)
        return false;
    uint8_t digest[SHA3_256_OUTPUT_SIZE];
    result_hash(out, digest);
    return memcmp(digest, meta->hashes[slot], sizeof digest) == 0;
}

static void log_lookup_failure(const char *reason, const char *ckey,
                               const struct plan *pl)
{
    if (!reason)
        return;
    char detail[128];
    snprintf(detail, sizeof detail, "reason=%s key=%.64s", reason, ckey);
    logline("LOOKUP", detail, pl);
}

/* A portable sidecar accepts only simple make paths, one ordinary rule,
 * and the empty rules emitted by -MP. Unsupported quoting or syntax is
 * left to the real compiler. '@' is reserved for cache-internal tokens. */
static bool dep_path_word(const unsigned char *s, size_t len)
{
    static const char allowed[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/._+-";
    if (!len || len >= PATH_MAX)
        return false;
    for (size_t i = 0; i < len; i++)
        if (!s[i] || !strchr(allowed, s[i]))
            return false;
    return true;
}

static size_t dep_word_end(const unsigned char *s, size_t len)
{
    size_t n = 0;
    while (n < len && s[n] != ':' && s[n] != ' ' && s[n] != '\t' &&
           s[n] != '\n' && s[n] != '\\')
        n++;
    return n;
}

static bool dep_relocatable_suffix(const unsigned char *s, size_t n)
{
    if (!dep_path_word(s, n))
        return false;
    for (size_t i = 0; i + 3u <= n; i++)
        if (memcmp(s + i, "/..", 3) == 0 &&
            (i + 3u == n || s[i + 3u] == '/'))
            return false;
    return true;
}

static bool dep_append_path(struct buf *out, const unsigned char *s, size_t n,
                            const struct rootmap *rm, bool replay)
{
    if (replay && n > 2u && s[0] == '@' && s[1] == '/')
        return dep_relocatable_suffix(s + 1, n - 1) &&
               buf_add(out, rm->old, rm->old_len) && buf_add(out, s + 1, n - 1);
    if (!dep_path_word(s, n))
        return false;
    if (n >= rm->old_len && memcmp(s, rm->old, rm->old_len) == 0) {
        /* The compiler prefix map also matches siblings with this prefix.
         * Such paths cannot be rebased as checkout prerequisites. */
        if (replay || n == rm->old_len || s[rm->old_len] != '/')
            return false;
        s += rm->old_len;
        n -= rm->old_len;
        if (!dep_relocatable_suffix(s, n) || !buf_add(out, "@", 1))
            return false;
    }
    return buf_add(out, s, n);
}

static size_t dep_space(const unsigned char *p, size_t left, bool main_rule)
{
    if (*p == ' ' || *p == '\t')
        return 1;
    return main_rule && left >= 2 && p[0] == '\\' && p[1] == '\n' ? 2u : 0u;
}

static bool dep_rule_tail(struct buf *out, const unsigned char **cursor,
                          const unsigned char *end, const struct rootmap *rm,
                          bool replay, bool main_rule)
{
    const unsigned char *p = *cursor;
    size_t words = 0;
    while (p < end && *p != '\n') {
        size_t n = dep_space(p, (size_t)(end - p), main_rule);
        if (n) {
            if (!buf_add(out, p, n))
                return false;
        } else {
            n = dep_word_end(p, (size_t)(end - p));
            if (!main_rule || !dep_append_path(out, p, n, rm, replay))
                return false;
            words++;
        }
        p += n;
    }
    if (p == end || (main_rule && !words) || !buf_add(out, p, 1))
        return false;
    *cursor = p + 1;
    return true;
}

static bool dep_rule_target(struct buf *out, const unsigned char *p, size_t n,
                            const struct rootmap *rm, bool replay,
                            const char *target)
{
    if (!target)
        return dep_append_path(out, p, n, rm, replay);
    size_t len = strlen(target);
    if (!dep_path_word((const unsigned char *)target, len))
        return false;
    if (replay)
        return n == 1 && p[0] == '@' && buf_add(out, target, len);
    return n == len && memcmp(p, target, n) == 0 && buf_add(out, "@", 1);
}

static bool dep_rules(struct buf *out, const struct buf *in,
                      const struct rootmap *rm, bool replay, const char *target)
{
    if (!in->len)
        return false;
    const unsigned char *p = in->p, *end = p + in->len;
    do {
        size_t n = dep_word_end(p, (size_t)(end - p));
        if (n == (size_t)(end - p) || p[n] != ':' ||
            !dep_rule_target(out, p, n, rm, replay, target) ||
            !buf_add(out, ":", 1))
            return false;
        p += n + 1;
        if (!dep_rule_tail(out, &p, end, rm, replay, target != NULL))
            return false;
        target = NULL;
    } while (p < end);
    return true;
}

static bool dep_sidecar(struct buf *data, const struct plan *pl, bool replay)
{
    char cwd[PATH_MAX];
    struct rootmap rm;
    if (!pl->want_dep || !getcwd(cwd, sizeof cwd) || !root_map(pl, cwd, &rm)) {
        if (implicit_dep_target(pl)) {
            const char *from = replay ? ZCC_MT_PLACEHOLDER : pl->out_path;
            size_t n = strlen(from);
            return data->len > n && data->p[n] == ':' &&
                   buf_replace_prefix(data, from, replay ? pl->out_path : ZCC_MT_PLACEHOLDER);
        }
        if (!pl->mt_path || !*pl->mt_path)
            return true;
        return replay ? buf_replace_prefix(data, ZCC_MT_PLACEHOLDER, pl->mt_path)
                      : buf_replace_prefix(data, pl->mt_path, ZCC_MT_PLACEHOLDER);
    }
    if (!dep_path_word((const unsigned char *)rm.old, rm.old_len))
        return false;
    struct buf rewritten = {0};
    const char *target = pl->mt_path ? pl->mt_path : pl->out_path;
    bool ok = dep_rules(&rewritten, data, &rm, replay, target);
    if (ok) {
        buf_free(data);
        *data = rewritten;
    } else {
        buf_free(&rewritten);
    }
    return ok;
}

/* Serialize paired installs across cache roots without creating lock files.
 * Some filesystems or directory permissions preclude flock. In that case
 * retain the usual per-file atomic renames. */
static int destination_lock(const char *output)
{
    char dir[PATH_MAX];
    const char *base;
    if (!epoch_split_output(output, dir, &base))
        return -1;
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd >= 0 && flock(fd, LOCK_EX) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool install_outputs(const struct plan *pl,
                            struct buf *bin, mode_t bin_mode,
                            struct buf *dep, mode_t dep_mode)
{
    int lock = destination_lock(pl->out_path);
    bool ok = (!dep || write_buf_dest(dep, pl->dep_path, dep_mode)) &&
              write_buf_dest(bin, pl->out_path, bin_mode);
    if (lock >= 0)
        close(lock);
    return ok;
}

static bool serve(const struct cache *c, const char *ckey,
                  const struct plan *pl)
{
    struct buf bin = { 0 }, dep = { 0 }, err = { 0 };
    struct zcc_result_meta meta;
    struct stat bin_st, dep_st = { 0 }, err_st;
    const char *reason = NULL;
    bool ok = false;
    if (!result_read_meta(c, ckey, pl, &meta, &reason))
        goto done;
    if (!result_read_artifact(c, ckey, ".bin", &meta, 0, &bin, &bin_st, &reason))
        goto done;
    if ((meta.flags & ZCC_RESULT_DEP) &&
        !result_read_artifact(c, ckey, ".dep", &meta, 1, &dep, &dep_st, &reason))
        goto done;
    if ((meta.flags & ZCC_RESULT_ERR) &&
        !result_read_artifact(c, ckey, ".err", &meta, 2, &err, &err_st, &reason))
        goto done;
    /* Verify all stored bytes before writing either output. The verified
     * buffers are also the bytes copied out, closing a cache-file swap race. */
    if (pl->dep_path && (meta.flags & ZCC_RESULT_DEP)) {
        reason = "dep-restore";
        if (!dep_sidecar(&dep, pl, true))
            goto done;
    }
    reason = "bin-restore";
    if (!install_outputs(pl, &bin, bin_st.st_mode & 07777u,
                         pl->dep_path && (meta.flags & ZCC_RESULT_DEP) ? &dep : NULL,
                         dep_st.st_mode & 07777u))
        goto done;
    if (err.len > 0)
        (void)!write(STDERR_FILENO, err.p, err.len);
    touch_if_stale(c, "obj", ckey, ".bin", bin_st.st_mtime);
    ok = true;
done:
    if (!ok)
        log_lookup_failure(reason, ckey, pl);
    buf_free(&bin);
    buf_free(&dep);
    buf_free(&err);
    return ok;
}

static bool store_sidecar(const struct cache *c, const char *ckey,
                          const char *dir, const char *ext,
                          const char *source, const struct plan *pl,
                          struct zcc_result_meta *meta, size_t slot,
                          struct buf *data, long long *added)
{
    char dst[PATH_MAX];
    if (!read_file(source, data))
        return false;
    if (slot == 1u && !dep_sidecar(data, pl, false))
        return false;
    meta->flags |= slot == 1u ? ZCC_RESULT_DEP : ZCC_RESULT_ERR;
    zcl_write_u64_le(meta->lengths_le[slot], (uint64_t)data->len);
    result_hash(data, meta->hashes[slot]);
    if (!entry_path(c, "obj", ckey, ext, dst) ||
        !store_atomic(dir, dst, data->p, data->len, 0600))
        return false;
    *added += (long long)data->len;
    return true;
}

/* A replayed diagnostic is stored text. When the key shares entries across
 * roots (struct rootmap), text that names this root would be replayed in
 * another root as a path that is not there, so such an entry is not stored.
 * Unreadable diagnostics count as naming it. */
static bool diagnostics_name_root(const struct plan *pl, const char *errfile)
{
    char cwd[PATH_MAX];
    struct rootmap rm;
    if (!errfile || !getcwd(cwd, sizeof cwd) || !root_map(pl, cwd, &rm))
        return false;
    struct buf b = { 0 };
    bool names = !read_file(errfile, &b);
    for (size_t i = 0; !names && i + rm.old_len <= b.len; i++)
        names = memcmp(b.p + i, rm.old, rm.old_len) == 0;
    buf_free(&b);
    return names;
}

static void store(const struct cache *c, const char *ckey,
                  const struct plan *pl, const struct plan *job, const char *errfile)
{
    char dir[PATH_MAX], dst[PATH_MAX];
    struct buf b = { 0 }, d = { 0 }, e = { 0 };
    struct zcc_result_meta meta = { 0 };
    struct stat st;
    if (!entry_dir(c, "obj", ckey, dir) || diagnostics_name_root(pl, errfile))
        return;
    /* Another policy can independently install to the same destination.
     * Read private bytes or hold the destination lock through publication. */
    if (stat(job->out_path, &st) != 0 || !read_file(job->out_path, &b)) {
        buf_free(&b);
        return;
    }
    memcpy(meta.magic, ZCC_RESULT_MAGIC, sizeof meta.magic);
    memcpy(meta.key, ckey, HEXLEN);
    zcl_write_u64_le(meta.lengths_le[0], (uint64_t)b.len);
    result_hash(&b, meta.hashes[0]);

    /* THE OBJECT IS PUBLISHED LAST. serve() decides an entry exists by the
     * presence of the .bin, so writing it first made every sibling a window:
     * a build interrupted in between — Ctrl-C on a -j32 make is the ordinary
     * case, not the exotic one — left a .bin with no .dep, and the next build
     * took it as a hit and restored no depfile. Sidecars first, artifact
     * last, and an interrupted store leaves nothing servable. evict() deletes
     * in the mirror order for the same reason.
     *
     * Sidecars orphaned by a .bin that then failed to store are deliberately
     * NOT cleaned up here: they are a well-formed entry with no artifact, the
     * bound below ages them out like anything else, and an extra unlink on an
     * error path is one more way to interfere with a concurrent store of the
     * same key. */
    long long added = 0;
    if (job->dep_path && is_regular(job->dep_path)) {
        if (!store_sidecar(c, ckey, dir, ".dep", job->dep_path, pl,
                           &meta, 1u, &d, &added))
            goto done;
    } else if (pl->want_dep) {
        goto done;
    }
    if (errfile && !store_sidecar(c, ckey, dir, ".err", errfile, pl,
                                  &meta, 2u, &e, &added))
        goto done;
    if (!entry_path(c, "obj", ckey, ".meta", dst) ||
        !store_atomic(dir, dst, (const unsigned char *)&meta,
                      sizeof meta, 0600))
        goto done;
    added += (long long)sizeof meta;
    if (entry_path(c, "obj", ckey, ".bin", dst) &&
        store_atomic(dir, dst, b.p, b.len, st.st_mode & 07777u))
        added += (long long)b.len;
done:
    buf_free(&b);
    buf_free(&d);
    buf_free(&e);
    grow(c, added);
}

/* ── level-1 manifest ────────────────────────────────────────────────── */

/* probe key -> { content key, the exact file set that compile read }.
 * A counted, digested manifest refuses a truncated or partially captured set.
 * Serving from level 1 requires every recorded file's bytes to match. */

static bool manifest_append_dep(struct buf *b, const char *path)
{
    struct stat st;
    char filehash[HEXLEN + 1u], line[PATH_MAX + 128];
    if (strchr(path, '\n') || strchr(path, '\r') ||
        stat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
        !file_hex(path, filehash))
        return false;
    int n = snprintf(line, sizeof line, "%lld %lld %lld %llu %s %s\n",
                     (long long)st.st_size, (long long)st.st_mtim.tv_sec,
                     (long long)st.st_mtim.tv_nsec,
                     (unsigned long long)st.st_ino, filehash, path);
    return n >= 0 && (size_t)n < sizeof line && buf_add(b, line, (size_t)n);
}

static bool manifest_append_checksum(struct buf *b)
{
    struct sha3_256_ctx h;
    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    char hex[HEXLEN + 1u], line[HEXLEN + 7u];
    sha3_256_init(&h);
    sha3_256_write(&h, b->p, b->len);
    sha3_256_finalize(&h, digest);
    hex_of(digest, hex);
    int n = snprintf(line, sizeof line, "sha3=%s\n", hex);
    return n >= 0 && (size_t)n < sizeof line && buf_add(b, line, (size_t)n);
}

static bool manifest_write(const struct cache *c, const char *pkey,
                           const char *ckey, const struct deps *d)
{
    char dir[PATH_MAX], dst[PATH_MAX];
    if (d->failed || d->n > 100000u ||
        !entry_path(c, "man", pkey, "", dst) || !entry_dir(c, "man", pkey, dir))
        return false;
    struct buf b = { 0 };
    char line[PATH_MAX + 128];
    int n = snprintf(line, sizeof line, "zcc.manifest.v3\n%s\n%zu\n",
                     ckey, d->n);
    if (n < 0 || (size_t)n >= sizeof line ||
        !buf_add(&b, line, (size_t)n)) {
        buf_free(&b);
        return false;
    }
    for (size_t i = 0; i < d->n; i++) {
        if (!manifest_append_dep(&b, d->path[i])) {
            buf_free(&b);
            return false;
        }
    }
    if (!manifest_append_checksum(&b)) {
        buf_free(&b);
        return false;
    }
    bool ok = store_atomic(dir, dst, b.p, b.len, 0600);
    if (ok)
        grow(c, (long long)b.len);
    buf_free(&b);
    return ok;
}

static bool manifest_payload_valid(const struct buf *b)
{
    if (b->len < 72u || b->p[b->len - 1u] != '\n')
        return false;
    size_t start = b->len - 1u;
    while (start > 0u && b->p[start - 1u] != '\n')
        start--;
    if (b->len - start != 70u || memcmp(b->p + start, "sha3=", 5u) != 0)
        return false;
    struct sha3_256_ctx h;
    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    char hex[HEXLEN + 1u];
    sha3_256_init(&h);
    sha3_256_write(&h, b->p, start);
    sha3_256_finalize(&h, digest);
    hex_of(digest, hex);
    return memcmp(b->p + start + 5u, hex, HEXLEN) == 0;
}

static bool manifest_dep_matches(char *line)
{
    long long size = 0, sec = 0, nsec = 0;
    unsigned long long ino = 0;
    int off = 0;
    if (sscanf(line, "%lld %lld %lld %llu %n", &size, &sec, &nsec, &ino,
               &off) != 4 || off <= 0 || !line[off] ||
        strlen(line + off) < HEXLEN + 2u || line[off + HEXLEN] != ' ')
        return false;
    const char *path = line + off + HEXLEN + 1u;
    char filehash[HEXLEN + 1u];
    struct stat st;
    return file_hex(path, filehash) &&
           memcmp(line + off, filehash, HEXLEN) == 0 &&
           stat(path, &st) == 0 &&
           (long long)st.st_size == size &&
           (long long)st.st_mtim.tv_sec == sec &&
           (long long)st.st_mtim.tv_nsec == nsec &&
           (unsigned long long)st.st_ino == ino;
}

static bool manifest_count(const char *line, unsigned long long *out)
{
    if (!line || !line[0])
        return false;
    char *end = NULL;
    errno = 0;
    *out = strtoull(line, &end, 10);
    return errno == 0 && end && *end == '\0' && *out <= 100000u;
}

static bool manifest_text_matches(char *text, char ckey[HEXLEN + 1u])
{
    char *save = NULL;
    char *line = strtok_r(text, "\n", &save);
    if (!line || strcmp(line, "zcc.manifest.v3") != 0)
        return false;
    line = strtok_r(NULL, "\n", &save);
    if (!line || strlen(line) != HEXLEN)
        return false;
    memcpy(ckey, line, HEXLEN + 1u);
    line = strtok_r(NULL, "\n", &save);
    unsigned long long expected = 0;
    if (!manifest_count(line, &expected))
        return false;
    for (unsigned long long i = 0; i < expected; i++) {
        line = strtok_r(NULL, "\n", &save);
        if (!line || !manifest_dep_matches(line))
            return false;
    }
    line = strtok_r(NULL, "\n", &save);
    return line && strncmp(line, "sha3=", 5u) == 0 &&
           strlen(line) == 5u + HEXLEN && !strtok_r(NULL, "\n", &save);
}

/* Any doubt about the manifest or its files is a miss. */
static bool manifest_verify(const struct cache *c, const char *pkey,
                            char ckey[HEXLEN + 1u])
{
    char p[PATH_MAX];
    struct buf b = { 0 };
    struct stat mst;
    if (!entry_path(c, "man", pkey, "", p))
        return false;
    if (stat(p, &mst) != 0 || !read_file(p, &b)) {
        buf_free(&b);
        return false;
    }
    bool ok = false;
    if (manifest_payload_valid(&b)) {
        char *text = zcl_malloc(b.len + 1u, "zcc manifest text");
        if (text) {
            memcpy(text, b.p, b.len);
            text[b.len] = '\0';
            ok = manifest_text_matches(text, ckey);
            free(text);
        }
    }
    buf_free(&b);
    if (ok)
        touch_if_stale(c, "man", pkey, "", mst.st_mtime);
    return ok;
}

/* ── maintenance ─────────────────────────────────────────────────────── */

static void rm_tree(const char *path)
{
    DIR *d = opendir(path);
    if (!d) {
        unlink(path);
        return;
    }
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        char sub[PATH_MAX];
        if (snprintf(sub, sizeof sub, "%s/%s", path, e->d_name) >=
            (int)sizeof sub)
            continue;
        struct stat st;
        if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode))
            rm_tree(sub);
        else
            unlink(sub);
    }
    closedir(d);
    rmdir(path);
}

static long long tree_bytes(const char *path)
{
    DIR *d = opendir(path);
    if (!d)
        return 0;
    long long total = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        char sub[PATH_MAX];
        if (snprintf(sub, sizeof sub, "%s/%s", path, e->d_name) >=
            (int)sizeof sub)
            continue;
        struct stat st;
        if (lstat(sub, &st) != 0)
            continue;
        /* Disk, in the same units as the ceiling — see ZCC_DISK. Directories
         * count too, or the reported size does not match `du` and the number
         * beside the ceiling means something slightly different from it. */
        total += ZCC_DISK(st);
        if (S_ISDIR(st.st_mode))
            total += tree_bytes(sub);
    }
    closedir(d);
    return total;
}

/* The manual trim. Same eviction the cache performs on itself — see "THE
 * BOUND" — but it waits for the lock instead of stepping aside, because an
 * operator who typed the command is owed the trim, and it says what it did. */
static int cmd_trim(struct cache *c, long long max_mb)
{
    if (max_mb < 0) {
        fprintf(stderr, "zcc: a negative ceiling is not a ceiling\n");
        return 2;
    }
    max_mb = clamp_mb(max_mb);
    int fd = trim_lock(c, true);
    long long have = 0;
    long long freed = trim_to(c, max_mb * 1024LL * 1024LL, &have);
    if (fd >= 0) {
        (void)futimens(fd, NULL);
        reset_growth(c);
        close(fd);
    }
    if (freed < 0) {
        fprintf(stderr, "zcc: could not scan %s\n", c->root);
        return 1;
    }
    printf("zcc: %lld MB held, %lld MB ceiling, %lld MB freed\n",
           have / (1024 * 1024), max_mb, freed / (1024 * 1024));
    if (freed == 0 && have > max_mb * 1024LL * 1024LL)
        printf("zcc: this ceiling cannot be reached by evicting entries — the "
               "directory skeleton alone exceeds it; nothing was deleted\n");
    return 0;
}

static int cmd_stats(struct cache *c)
{
    long hit = counter(c, "hit"), miss = counter(c, "miss");
    long bypass = counter(c, "bypass"), total = hit + miss;
    long unkeyable = counter(c, "unkeyable");
    long long max_mb = ceiling_mb();
    printf("zcc cache      %s\n", c->root);
    printf("  size         %lld MB\n", tree_bytes(c->root) / (1024 * 1024));
    /* The ceiling is not decoration: it is what this cache will hold itself
     * to without anyone running a make target, so it belongs next to the
     * size. "grown" is the trigger — a trim runs once it passes an eighth of
     * the ceiling. */
    if (max_mb > 0)
        printf("  ceiling      %lld MB  (ZCC_MAX_MB, self-enforced)\n", max_mb);
    else
        printf("  ceiling      off  (ZCC_MAX_MB=0)\n");
    printf("  grown        %lld MB since the last trim\n",
           (long long)counter(c, "grown") * ZCC_GROWTH_UNIT / (1024 * 1024));
    printf("  hits         %ld\n", hit);
    printf("  provenance   NON-AUTHORITATIVE DEV reuse (no isolated signer)\n");
    printf("  misses       %ld\n", miss);
    printf("  bypassed     %ld\n", bypass);
    /* Never hide this behind a zero: an unkeyable compile is a compile this
     * cache silently failed to speed up, and it is worth naming. */
    printf("  unkeyable    %ld%s\n", unkeyable,
           unkeyable > 0 ? "  (ZCC_LOG=<path> names them)" : "");
    if (total > 0)
        printf("  hit rate     %.1f%%\n", 100.0 * (double)hit / (double)total);
    return 0;
}

#define ZCC_LOG_MAX_BYTES (8u * 1024u * 1024u)

static int log_open_safe(const char *path, struct stat *st)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (fstat(fd, st) != 0 || !S_ISREG(st->st_mode) || st->st_uid != getuid() ||
        (st->st_mode & 077) != 0 || st->st_size < 0 || st->st_size >= ZCC_LOG_MAX_BYTES) {
        close(fd); return -1;
    }
    return fd;
}

/* ZCC_LOG=<path>: one line per invocation, appended with a single write() so
 * concurrent makes interleave whole lines. This is how you find out WHY a
 * build is not being cached — a bypass that nobody can see is a silent
 * performance bug, and this cache exists because of one. */
static void logline(const char *disposition, const char *detail,
                    const struct plan *pl)
{
    const char *path = getenv("ZCC_LOG");
    if (!path || !path[0])
        return;
    char escaped[4u * PATH_MAX + 1u];
    const char *output = pl->diagnostic_out_path ? pl->diagnostic_out_path :
                         (pl->out_path ? pl->out_path : "<none>");
    if (!log_escape_path(output, escaped, sizeof escaped)) return;
    struct stat st;
    int fd = log_open_safe(path, &st);
    if (fd < 0)
        return;
    char line[4u * PATH_MAX + 256u];
    int n = snprintf(line, sizeof line, "%-8s %-28s %s%s\n", disposition,
                     detail ? detail : "-",
                     strcmp(disposition, "HIT") == 0
                         ? "NON-AUTHORITATIVE DEV " : "",
                     escaped);
    /* Concurrent appenders may each pass the size check: overshoot is at
     * most one bounded record per concurrent writer. Drops are not counted. */
    if (n > 0 && (size_t)n < sizeof line && (uint64_t)st.st_size + (size_t)n <= ZCC_LOG_MAX_BYTES)
        (void)!write(fd, line, (size_t)n);
    close(fd);
}

/* ── native compile-epoch object publication ────────────────────────── */

struct epoch_authority {
    struct stat stamp;
    struct stat epoch_stamp;
    struct stat object_root_stamp;
    struct stat admission_dir_stamp;
    int epoch_fd;
    int object_root_fd;
    int admission_dir_fd;
    int session_parent_fd;
    int session_fd;
    char epoch_path[PATH_MAX];
    char object_root_path[PATH_MAX];
    char admission_lock_name[NAME_MAX + 1u];
    char session_leaf[NAME_MAX + 1u];
    char unverified[512];
    size_t unverified_len;
};

struct epoch_artifacts {
    struct stat parent_stamp;
    struct stat staging_stamp;
    int parent_fd;
    int staging_fd;
    int object_fd;
    int dep_fd;
    int note_fd;
    char parent_relative[PATH_MAX];
    char parent_path[PATH_MAX];
    char staging_name[NAME_MAX + 1u];
    char object_name[NAME_MAX + 1u];
    char dep_name[NAME_MAX + 1u];
    char note_name[NAME_MAX + 1u];
    char record_name[NAME_MAX + 1u];
    char lock_name[NAME_MAX + 1u];
    char depfile[PATH_MAX];
    char object[PATH_MAX];
    char note[PATH_MAX];
    char note_option[PATH_MAX + 32u];
    bool keep_system_deps;
};

static int epoch_fail(const char *message)
{
    fprintf(stderr, "zcc --epoch-object: %s\n", message);
    return 2;
}

static bool epoch_is_sha256(const char *value)
{
    if (!value || strlen(value) != 64u)
        return false;
    for (size_t i = 0; i < 64u; i++) {
        if (!((value[i] >= '0' && value[i] <= '9') ||
              (value[i] >= 'a' && value[i] <= 'f')))
            return false;
    }
    return true;
}

static bool epoch_same_stamp(const struct stat *a, const struct stat *b)
{
    bool same = a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
                a->st_size == b->st_size;
#if defined(__APPLE__)
    return same && a->st_mtimespec.tv_sec == b->st_mtimespec.tv_sec &&
           a->st_mtimespec.tv_nsec == b->st_mtimespec.tv_nsec &&
           a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec &&
           a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
#else
    return same && a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
#endif
}

static bool epoch_same_identity(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static bool epoch_session_bytes(const struct buf *text, const char *source_id,
                                const char *complete, const char *mutation,
                                const char *compiler_id, const char *epoch)
{
    char fixed[512];
    int n = snprintf(fixed, sizeof fixed,
                     "schema=zcl.build_epoch_session.v1\n"
                     "source_id=%s\ncomplete=%s\nmutation=%s\n"
                     "compiler_id=%s\nepoch=%s\nprofile=",
                     source_id, complete, mutation, compiler_id, epoch);
    if (n <= 0 || n >= (int)sizeof fixed || text->len <= (size_t)n ||
        memcmp(text->p, fixed, (size_t)n) != 0)
        return false;
    const unsigned char *profile = text->p + (size_t)n;
    const unsigned char *newline = memchr(profile, '\n',
                                           text->len - (size_t)n);
    if (!newline || newline == profile)
        return false;
    static const char flags[] = "flags_sha256=";
    const unsigned char *value = newline + 1u;
    size_t remaining = text->len - (size_t)(value - text->p);
    if (remaining != sizeof flags - 1u + 64u + 1u ||
        memcmp(value, flags, sizeof flags - 1u) != 0 ||
        value[remaining - 1u] != '\n')
        return false;
    char digest[65];
    memcpy(digest, value + sizeof flags - 1u, 64u);
    digest[64] = '\0';
    return epoch_is_sha256(digest);
}

static bool epoch_read_fd(int fd, struct buf *text, struct stat *stamp)
{
    struct stat before;
    bool ok = lseek(fd, 0, SEEK_SET) == 0 && fstat(fd, &before) == 0 &&
              S_ISREG(before.st_mode);
    unsigned char chunk[4096];
    while (ok) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            ok = false;
            break;
        }
        if (n == 0)
            break;
        ok = text->len + (size_t)n <= 65536u &&
             buf_add(text, chunk, (size_t)n);
    }
    struct stat after;
    ok = ok && fstat(fd, &after) == 0 && epoch_same_stamp(&before, &after);
    if (ok) {
        *stamp = after;
        return true;
    }
    return false;
}

static bool epoch_component(const char *part, size_t length,
                            char name[NAME_MAX + 1u])
{
    if (length == 0u || length > NAME_MAX ||
        (length == 1u && part[0] == '.') ||
        (length == 2u && part[0] == '.' && part[1] == '.'))
        return false;
    memcpy(name, part, length);
    name[length] = '\0';
    return true;
}

static int epoch_dup_cloexec(int fd)
{
    int copy = dup(fd);
    if (copy >= 0 && fcntl(copy, F_SETFD, FD_CLOEXEC) != 0) {
        close(copy);
        return -1;
    }
    return copy;
}

static int epoch_open_relative_dir(int root_fd, const char *relative,
                                   bool create)
{
    int current = epoch_dup_cloexec(root_fd);
    if (current < 0)
        return -1;
    const char *part = relative;
    while (*part) {
        const char *slash = strchr(part, '/');
        size_t length = slash ? (size_t)(slash - part) : strlen(part);
        char name[NAME_MAX + 1u];
        if (!epoch_component(part, length, name)) {
            close(current);
            errno = EINVAL;
            return -1;
        }
        int next = openat(current, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
                                          O_CLOEXEC);
        if (next < 0 && create && errno == ENOENT) {
            if (mkdirat(current, name, 0700) != 0 && errno != EEXIST) {
                close(current);
                return -1;
            }
            next = openat(current, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
                                          O_CLOEXEC);
        }
        close(current);
        if (next < 0)
            return -1;
        current = next;
        if (!slash)
            break;
        part = slash + 1u;
        if (!*part) {
            close(current);
            errno = EINVAL;
            return -1;
        }
    }
    return current;
}

static int epoch_open_path_dir(const char *path)
{
    int root = open(path[0] == '/' ? "/" : ".",
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0)
        return -1;
    const char *relative = path + (path[0] == '/');
    int result = epoch_open_relative_dir(root, relative, false);
    close(root);
    return result;
}

static bool epoch_path_root(const char *path, const char *epoch,
                            size_t *root_len)
{
    char needle[80];
    if (snprintf(needle, sizeof needle, "epochs/%s/", epoch) >=
        (int)sizeof needle)
        return false;
    const char *match = strstr(path, needle);
    while (match && match != path && match[-1] != '/')
        match = strstr(match + 1, needle);
    if (!match)
        return false;
    *root_len = (size_t)(match - path) + strlen(needle) - 1u;
    return path[*root_len] == '/';
}

static bool epoch_path_parts(const char *path)
{
    const char *part = path + (path[0] == '/');
    while (*part) {
        const char *slash = strchr(part, '/');
        size_t length = slash ? (size_t)(slash - part) : strlen(part);
        char name[NAME_MAX + 1u];
        if (!epoch_component(part, length, name))
            return false;
        if (!slash)
            return true;
        part = slash + 1u;
    }
    return false;
}

static bool epoch_paths_contained(const char *output, const char *session,
                                  const char *epoch)
{
    size_t output_root = 0, session_root = 0;
    return epoch_path_root(output, epoch, &output_root) &&
           epoch_path_root(session, epoch, &session_root) &&
           output_root == session_root &&
           memcmp(output, session, output_root) == 0 &&
           epoch_path_parts(output) && epoch_path_parts(session);
}

static bool epoch_split_output(const char *output, char dir[PATH_MAX],
                               const char **base)
{
    if (snprintf(dir, PATH_MAX, "%s", output) >= PATH_MAX)
        return false;
    char *slash = strrchr(dir, '/');
    if (!slash) {
        *base = output;
        snprintf(dir, PATH_MAX, ".");
        return output[0] != '\0';
    }
    *base = strrchr(output, '/') + 1;
    if (!(*base)[0])
        return false;
    if (slash == dir)
        slash[1] = '\0';
    else
        *slash = '\0';
    return true;
}

static bool epoch_split_relative(const char *path, char parent[PATH_MAX],
                                 char leaf[NAME_MAX + 1u])
{
    if (snprintf(parent, PATH_MAX, "%s", path) >= PATH_MAX)
        return false;
    char *slash = strrchr(parent, '/');
    const char *base = slash ? slash + 1u : parent;
    if (!epoch_component(base, strlen(base), leaf))
        return false;
    if (slash)
        *slash = '\0';
    else
        parent[0] = '\0';
    return true;
}

static void epoch_authority_close(struct epoch_authority *authority)
{
    if (authority->session_fd >= 0)
        close(authority->session_fd);
    if (authority->session_parent_fd >= 0)
        close(authority->session_parent_fd);
    if (authority->epoch_fd >= 0)
        close(authority->epoch_fd);
    if (authority->admission_dir_fd >= 0)
        close(authority->admission_dir_fd);
    if (authority->object_root_fd >= 0)
        close(authority->object_root_fd);
    authority->session_fd = -1;
    authority->session_parent_fd = authority->epoch_fd = -1;
    authority->admission_dir_fd = authority->object_root_fd = -1;
}

/* Marker bytes and the epoch and object-root path strings; no descriptor is
 * opened here, so a refusal needs no close. */
static bool epoch_authority_paths(const char *output, const char *source_id,
                                  const char *mutation,
                                  const char *compiler_id, const char *epoch,
                                  struct epoch_authority *authority,
                                  size_t *root_len_out)
{
    size_t root_len = 0;
    int marker_len = snprintf(
        authority->unverified, sizeof authority->unverified,
        "schema=zcl.build_epoch_unverified.v1\n"
        "source_id=%s\nmutation=%s\ncompiler_id=%s\nepoch=%s\n",
        source_id, mutation, compiler_id, epoch);
    if (marker_len <= 0 || marker_len >= (int)sizeof authority->unverified)
        return false;
    authority->unverified_len = (size_t)marker_len;
    if (!epoch_path_root(output, epoch, &root_len) || root_len >= PATH_MAX)
        return false;
    memcpy(authority->epoch_path, output, root_len);
    authority->epoch_path[root_len] = '\0';
    size_t epoch_suffix_len = strlen(epoch) + strlen("/epochs/");
    if (root_len < epoch_suffix_len)
        return false;
    size_t object_root_len = root_len - epoch_suffix_len;
    if (object_root_len == 0u) {
        if (output[0] == '/')
            memcpy(authority->object_root_path, "/", 2u);
        else
            memcpy(authority->object_root_path, ".", 2u);
    } else {
        memcpy(authority->object_root_path, output, object_root_len);
        authority->object_root_path[object_root_len] = '\0';
    }
    *root_len_out = root_len;
    return true;
}

/* Opens the session file under the epoch directory and checks its bytes. */
static bool epoch_authority_session(const char *session, size_t root_len,
                                    const char *source_id,
                                    const char *complete,
                                    const char *mutation,
                                    const char *compiler_id, const char *epoch,
                                    struct epoch_authority *authority)
{
    const char *session_relative = session + root_len + 1u;
    char session_parent[PATH_MAX];
    if (!epoch_split_relative(session_relative, session_parent,
                              authority->session_leaf))
        return false;
    authority->session_parent_fd = epoch_open_relative_dir(
        authority->epoch_fd, session_parent, false);
    if (authority->session_parent_fd < 0)
        return false;
    authority->session_fd = openat(authority->session_parent_fd,
                                    authority->session_leaf,
                                    O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (authority->session_fd < 0)
        return false;
    struct buf text = { 0 };
    bool ok = epoch_read_fd(authority->session_fd, &text, &authority->stamp) &&
              text.len != 0u && memchr(text.p, '\0', text.len) == NULL &&
              epoch_session_bytes(&text, source_id, complete, mutation,
                                  compiler_id, epoch);
    buf_free(&text);
    return ok;
}

static bool epoch_authority_open(const char *output, const char *session,
                                 const char *source_id, const char *complete,
                                 const char *mutation, const char *compiler_id,
                                 const char *epoch,
                                 struct epoch_authority *authority)
{
    size_t root_len = 0;
    memset(authority, 0, sizeof *authority);
    authority->epoch_fd = authority->session_parent_fd = -1;
    authority->session_fd = authority->object_root_fd = -1;
    authority->admission_dir_fd = -1;
    if (!epoch_authority_paths(output, source_id, mutation, compiler_id, epoch,
                               authority, &root_len))
        return false;
    authority->object_root_fd = epoch_open_path_dir(
        authority->object_root_path);
    char epoch_relative[NAME_MAX + 9u];
    if (snprintf(epoch_relative, sizeof epoch_relative, "epochs/%s", epoch) >=
        (int)sizeof epoch_relative || authority->object_root_fd < 0)
        goto fail;
    authority->epoch_fd = epoch_open_relative_dir(
        authority->object_root_fd, epoch_relative, false);
    authority->admission_dir_fd = epoch_open_relative_dir(
        authority->object_root_fd, ".epoch-admission", true);
    if (authority->epoch_fd < 0 || authority->admission_dir_fd < 0 ||
        fstat(authority->object_root_fd, &authority->object_root_stamp) != 0 ||
        fstat(authority->epoch_fd, &authority->epoch_stamp) != 0 ||
        fstat(authority->admission_dir_fd,
              &authority->admission_dir_stamp) != 0)
        goto fail;
    if (snprintf(authority->admission_lock_name,
                 sizeof authority->admission_lock_name, "%s.lock", epoch) >=
        (int)sizeof authority->admission_lock_name)
        goto fail;
    if (epoch_authority_session(session, root_len, source_id, complete,
                                mutation, compiler_id, epoch, authority))
        return true;
fail:
    epoch_authority_close(authority);
    return false;
}

static bool epoch_lookup_same(int parent_fd, const char *name,
                              const struct stat *expected)
{
    struct stat now;
    return fstatat(parent_fd, name, &now, AT_SYMLINK_NOFOLLOW) == 0 &&
           S_ISREG(now.st_mode) && epoch_same_stamp(expected, &now);
}

static const char *epoch_authority_roots_reason(
    const struct epoch_authority *authority)
{
    struct stat epoch_now, object_root_now, admission_now;
    int object_root = epoch_open_path_dir(authority->object_root_path);
    int root = epoch_open_path_dir(authority->epoch_path);
    int admission = epoch_open_relative_dir(authority->object_root_fd,
                                            ".epoch-admission", false);
    bool object_ok = object_root >= 0 &&
                   fstat(object_root, &object_root_now) == 0 &&
                   epoch_same_identity(&authority->object_root_stamp,
                                       &object_root_now);
    bool epoch_ok = object_ok && root >= 0 && fstat(root, &epoch_now) == 0 &&
                   epoch_same_identity(&authority->epoch_stamp, &epoch_now);
    bool admission_ok = epoch_ok && admission >= 0 && fstat(admission, &admission_now) == 0 &&
                   epoch_same_identity(&authority->admission_dir_stamp,
                                       &admission_now);
    if (object_root >= 0)
        close(object_root);
    if (root >= 0)
        close(root);
    if (admission >= 0)
        close(admission);
    if (!object_ok) return "object_root";
    if (!epoch_ok) return "epoch_root";
    if (!admission_ok) return "admission_directory";
    return NULL;
}

static const char *epoch_authority_reason(const struct epoch_authority *authority)
{
    struct stat session_now;
    const char *reason = epoch_authority_roots_reason(authority);
    if (reason) return reason;
    if (fstat(authority->session_fd, &session_now) != 0 ||
        !S_ISREG(session_now.st_mode) ||
        !epoch_same_stamp(&authority->stamp, &session_now)) return "session_stamp";
    if (!epoch_lookup_same(authority->session_parent_fd,
                           authority->session_leaf, &authority->stamp)) return "session_lookup";
    return NULL;
}

static bool epoch_names(const char *base, struct epoch_artifacts *artifacts)
{
    char stem[NAME_MAX + 1u];
    if (snprintf(stem, sizeof stem, "%s", base) >= (int)sizeof stem)
        return false;
    size_t n = strlen(stem);
    if (n >= 2u && strcmp(stem + n - 2u, ".o") == 0)
        stem[n - 2u] = '\0';
    return snprintf(artifacts->object_name, sizeof artifacts->object_name,
                    "%s", base) < (int)sizeof artifacts->object_name &&
           snprintf(artifacts->dep_name, sizeof artifacts->dep_name, "%s.d",
                    stem) < (int)sizeof artifacts->dep_name &&
           snprintf(artifacts->note_name, sizeof artifacts->note_name,
                    "%s.gcno", stem) < (int)sizeof artifacts->note_name &&
           snprintf(artifacts->record_name, sizeof artifacts->record_name,
                    "%s.gcno-path", stem) <
               (int)sizeof artifacts->record_name &&
           snprintf(artifacts->lock_name, sizeof artifacts->lock_name,
                    "%s.lock", base) < (int)sizeof artifacts->lock_name;
}

static bool epoch_artifact_path(const struct epoch_artifacts *artifacts,
                                const char *name, char path[PATH_MAX])
{
#if defined(__APPLE__)
    int fd = strcmp(name, artifacts->object_name) == 0
                 ? artifacts->object_fd
                 : strcmp(name, artifacts->dep_name) == 0
                       ? artifacts->dep_fd
                       : artifacts->note_fd;
    return fd >= 0 && snprintf(path, PATH_MAX, "/dev/fd/%d", fd) < PATH_MAX;
#else
    return platform_dirfd_child_path(path, PATH_MAX, artifacts->staging_fd,
                                     name);
#endif
}

static bool epoch_make_staging(struct epoch_artifacts *artifacts)
{
    for (unsigned int attempt = 0; attempt < 128u; attempt++) {
        if (snprintf(artifacts->staging_name, sizeof artifacts->staging_name,
                     ".zcc-epoch.%ld.%u", (long)getpid(), attempt) >=
            (int)sizeof artifacts->staging_name)
            return false;
        if (mkdirat(artifacts->parent_fd, artifacts->staging_name, 0700) == 0)
            break;
        if (errno != EEXIST || attempt == 127u)
            return false;
    }
    artifacts->staging_fd = openat(artifacts->parent_fd,
                                    artifacts->staging_name,
                                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    return artifacts->staging_fd >= 0 &&
           fstat(artifacts->staging_fd, &artifacts->staging_stamp) == 0;
}

static bool epoch_stage_prepare(const char *output,
                                const struct epoch_authority *authority,
                                struct epoch_artifacts *artifacts)
{
    memset(artifacts, 0, sizeof *artifacts);
    artifacts->parent_fd = artifacts->staging_fd = -1;
    artifacts->object_fd = artifacts->dep_fd = artifacts->note_fd = -1;
    size_t root_len = strlen(authority->epoch_path);
    const char *relative = output + root_len + 1u;
    char base[NAME_MAX + 1u];
    if (!epoch_split_relative(relative, artifacts->parent_relative, base) ||
        !epoch_names(base, artifacts))
        return false;
    artifacts->parent_fd = epoch_open_relative_dir(
        authority->epoch_fd, artifacts->parent_relative, true);
    if (artifacts->parent_fd < 0 || !epoch_make_staging(artifacts) ||
        fstat(artifacts->parent_fd, &artifacts->parent_stamp) != 0)
        return false;
#if defined(__APPLE__)
    artifacts->object_fd = openat(artifacts->staging_fd,
                                  artifacts->object_name,
                                  O_RDWR | O_CREAT | O_EXCL, 0600);
    artifacts->dep_fd = openat(artifacts->staging_fd, artifacts->dep_name,
                               O_RDWR | O_CREAT | O_EXCL, 0600);
    artifacts->note_fd = openat(artifacts->staging_fd, artifacts->note_name,
                                O_RDWR | O_CREAT | O_EXCL, 0600);
    if (artifacts->object_fd < 0 || artifacts->dep_fd < 0 ||
        artifacts->note_fd < 0)
        return false;
#endif
    const char *ignored_base = NULL;
    if (!epoch_split_output(output, artifacts->parent_path, &ignored_base) ||
        !epoch_artifact_path(artifacts, artifacts->dep_name,
                             artifacts->depfile) ||
        !epoch_artifact_path(artifacts, artifacts->object_name,
                             artifacts->object) ||
        !epoch_artifact_path(artifacts, artifacts->note_name,
                             artifacts->note))
        return false;
#if defined(__APPLE__)
    if (snprintf(artifacts->note_option, sizeof artifacts->note_option,
                 "-coverage-notes-file=%s", artifacts->note) >=
        (int)sizeof artifacts->note_option)
        return false;
#endif
    return true;
}

static int epoch_compiler_start(int argc, char **argv)
{
    if (argc < 14)
        return 12;
    struct stat self, wrapper;
    if (stat(argv[0], &self) != 0 || !S_ISREG(self.st_mode) ||
        stat(argv[12], &wrapper) != 0 || !S_ISREG(wrapper.st_mode))
        return 12;
    if (self.st_dev == wrapper.st_dev && self.st_ino == wrapper.st_ino)
        return 13;
    char self_digest[HEXLEN + 1u], wrapper_digest[HEXLEN + 1u];
    return self.st_size == wrapper.st_size &&
           file_hex(argv[0], self_digest) &&
           file_hex(argv[12], wrapper_digest) &&
           strcmp(self_digest, wrapper_digest) == 0 ? 13 : 12;
}

static bool epoch_option_has_operand(const char *arg)
{
    bool separate = false;
    (void)dir_opt_len(arg, &separate);
    return separate || pp_flag_takes_value(arg) || strcmp(arg, "-o") == 0 ||
           strcmp(arg, "-include") == 0 || strcmp(arg, "-imacros") == 0;
}

static bool epoch_keep_system_deps(int argc, char **argv, int compiler_start)
{
    const char *keep = getenv("ZCC_KEEP_SYSTEM_DEPS");
    if (keep && strcmp(keep, "1") == 0)
        return true;
    for (int i = compiler_start + 1; i < argc; i++) {
        if (strcmp(argv[i], "-MD") == 0)
            return true;
        if (epoch_option_has_operand(argv[i]))
            i++;
    }
    return false;
}

static char **epoch_compiler_argv(int argc, char **argv, const char *output,
                                  const char *source,
                                  struct epoch_artifacts *artifacts,
                                  bool coverage,
                                  int *compiler_argc)
{
    int input_start = epoch_compiler_start(argc, argv);
    int input_argc = argc - input_start;
    char **cc = zcl_calloc((size_t)input_argc + 14u, sizeof *cc,
                           "zcc epoch compiler argv");
    if (!cc)
        return NULL;
    cc[0] = (char *)"zcc:epoch-compiler";
    artifacts->keep_system_deps = epoch_keep_system_deps(argc, argv, input_start);
    int next = 1;
    cc[next++] = argv[input_start];
    for (int i = input_start + 1; i < argc; i++) {
        /* Clang prefers -MMD whenever both switches are present. */
        if (artifacts->keep_system_deps && strcmp(argv[i], "-MMD") == 0)
            continue;
        cc[next++] = argv[i];
        if (epoch_option_has_operand(argv[i]) && i + 1 < argc)
            cc[next++] = argv[++i];
    }
    /* Both cache keys hash this flag. Keep the default argv identical. */
    const char *extra[] = { artifacts->keep_system_deps ? "-MD" : "-MMD",
                            "-MP", "-MF", artifacts->depfile,
                            "-MT", output, "-c", "-o", artifacts->object };
    for (size_t i = 0; i < sizeof extra / sizeof extra[0]; i++)
        cc[next++] = (char *)extra[i];
#if defined(__APPLE__)
    if (coverage) {
        cc[next++] = (char *)"-Xclang";
        cc[next++] = (char *)artifacts->note_option;
    }
#else
    (void)coverage;
#endif
    cc[next++] = (char *)source;
    *compiler_argc = next;
    return cc;
}

static bool epoch_compile_complete(int rc, bool coverage,
                                   const struct epoch_artifacts *artifacts)
{
    struct stat object_st, dep_st, note_st;
    bool object_ok = fstatat(artifacts->staging_fd, artifacts->object_name,
                             &object_st, AT_SYMLINK_NOFOLLOW) == 0 &&
                     S_ISREG(object_st.st_mode) && object_st.st_size > 0;
    bool dep_ok = fstatat(artifacts->staging_fd, artifacts->dep_name, &dep_st,
                          AT_SYMLINK_NOFOLLOW) == 0 &&
                  S_ISREG(dep_st.st_mode) && dep_st.st_size > 0;
    bool note_ok = !coverage ||
                   (fstatat(artifacts->staging_fd, artifacts->note_name,
                            &note_st, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISREG(note_st.st_mode) && note_st.st_size > 0);
    if (rc == 0 && object_ok && dep_ok && note_ok)
        return true;
    fprintf(stderr,
            "zcc --epoch-object: incomplete compiler output rc=%d "
            "object=%d dep=%d note=%d coverage=%d\n",
            rc, object_ok, dep_ok, note_ok, coverage);
    return false;
}

static const char *epoch_stage_reason(const struct epoch_authority *authority,
                                      const struct epoch_artifacts *artifacts)
{
    struct stat parent_now, staging_now, named_staging;
    int parent = epoch_open_relative_dir(authority->epoch_fd,
                                         artifacts->parent_relative, false);
    bool parent_ok = fstat(artifacts->parent_fd, &parent_now) == 0 &&
              epoch_same_identity(&artifacts->parent_stamp, &parent_now) &&
              parent >= 0 && fstat(parent, &parent_now) == 0 &&
              epoch_same_identity(&artifacts->parent_stamp, &parent_now);
    bool staging_ok = parent_ok && fstat(artifacts->staging_fd, &staging_now) == 0 &&
              epoch_same_identity(&artifacts->staging_stamp, &staging_now) &&
              fstatat(artifacts->parent_fd, artifacts->staging_name,
                      &named_staging, AT_SYMLINK_NOFOLLOW) == 0 &&
              S_ISDIR(named_staging.st_mode) &&
              epoch_same_identity(&artifacts->staging_stamp, &named_staging);
    if (parent >= 0)
        close(parent);
    if (!parent_ok) return "object_parent";
    if (!staging_ok) return "staging_directory";
    return epoch_authority_reason(authority);
}

static bool epoch_stage_current(const struct epoch_authority *authority,
                                const struct epoch_artifacts *artifacts)
{
    return epoch_stage_reason(authority, artifacts) == NULL;
}

static int epoch_unverified_state(const struct epoch_authority *authority)
{
    struct stat st;
    if (fstatat(authority->epoch_fd, ".unverified", &st,
                AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT ? 0 : -1;
    if (!S_ISREG(st.st_mode))
        return -1;
    int fd = openat(authority->epoch_fd, ".unverified",
                    O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct buf text = { 0 };
    struct stat stamp;
    bool ok = fd >= 0 && epoch_read_fd(fd, &text, &stamp) &&
              text.len == authority->unverified_len &&
              memcmp(text.p, authority->unverified, text.len) == 0;
    if (fd >= 0)
        close(fd);
    buf_free(&text);
    return ok ? 1 : -1;
}

static bool epoch_write_unverified(const struct epoch_authority *authority)
{
    char temporary[NAME_MAX + 1u];
    int fd = -1;
    for (unsigned int attempt = 0; attempt < 128u; attempt++) {
        if (snprintf(temporary, sizeof temporary, ".unverified.%ld.%u",
                     (long)getpid(), attempt) >= (int)sizeof temporary)
            return false;
        fd = openat(authority->epoch_fd, temporary,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    0600);
        if (fd >= 0)
            break;
        if (errno != EEXIST)
            return false;
    }
    if (fd < 0)
        return false;
    bool ok = fd >= 0 &&
              write_all(fd, (const unsigned char *)authority->unverified,
                        authority->unverified_len) &&
              fsync(fd) == 0;
    if (fd >= 0 && close(fd) != 0)
        ok = false;
    if (ok)
        ok = renameat(authority->epoch_fd, temporary, authority->epoch_fd,
                      ".unverified") == 0;
    if (!ok)
        (void)unlinkat(authority->epoch_fd, temporary, 0);
    return ok;
}

static bool epoch_sync_unverified(const struct epoch_authority *authority)
{
    int fd = openat(authority->epoch_fd, ".unverified",
                    O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct buf text = { 0 };
    struct stat stamp;
    bool ok = fd >= 0 && epoch_read_fd(fd, &text, &stamp) &&
              text.len == authority->unverified_len &&
              memcmp(text.p, authority->unverified, text.len) == 0 &&
              epoch_lookup_same(authority->epoch_fd, ".unverified", &stamp) &&
              fsync(fd) == 0;
    if (fd >= 0 && close(fd) != 0)
        ok = false;
    buf_free(&text);
    return ok;
}

static bool epoch_ensure_unverified(const struct epoch_authority *authority)
{
    int state = epoch_unverified_state(authority);
    if (state != 0)
        return state > 0;
    return epoch_write_unverified(authority) &&
           epoch_sync_unverified(authority) &&
           fsync(authority->epoch_fd) == 0;
}

static bool epoch_admission_lock_current(
    const struct epoch_authority *authority, int lock_fd)
{
    struct stat opened, named;
    return fstat(lock_fd, &opened) == 0 && S_ISREG(opened.st_mode) &&
           fstatat(authority->admission_dir_fd,
                   authority->admission_lock_name, &named,
                   AT_SYMLINK_NOFOLLOW) == 0 &&
           S_ISREG(named.st_mode) && epoch_same_identity(&opened, &named);
}

static int epoch_admission_acquire(
    const struct epoch_authority *authority,
    const struct epoch_artifacts *artifacts)
{
    int lock_fd = openat(authority->admission_dir_fd,
                         authority->admission_lock_name,
                         O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    struct stat lock_st;
    if (lock_fd < 0 || fstat(lock_fd, &lock_st) != 0 ||
        !S_ISREG(lock_st.st_mode) || flock(lock_fd, LOCK_EX) != 0 ||
        !epoch_admission_lock_current(authority, lock_fd) ||
        !epoch_stage_current(authority, artifacts) ||
        !epoch_ensure_unverified(authority) ||
        !epoch_stage_current(authority, artifacts)) {
        if (lock_fd >= 0)
            close(lock_fd);
        return -1;
    }
    return lock_fd;
}

static void epoch_remove_staging(struct epoch_artifacts *artifacts)
{
    if (artifacts->object_fd >= 0)
        close(artifacts->object_fd);
    if (artifacts->dep_fd >= 0)
        close(artifacts->dep_fd);
    if (artifacts->note_fd >= 0)
        close(artifacts->note_fd);
    artifacts->object_fd = artifacts->dep_fd = artifacts->note_fd = -1;
    if (artifacts->staging_fd >= 0) {
        (void)unlinkat(artifacts->staging_fd, artifacts->object_name, 0);
        (void)unlinkat(artifacts->staging_fd, artifacts->dep_name, 0);
        (void)unlinkat(artifacts->staging_fd, artifacts->note_name, 0);
        close(artifacts->staging_fd);
        artifacts->staging_fd = -1;
    }
    if (artifacts->parent_fd >= 0 && artifacts->staging_name[0])
        (void)unlinkat(artifacts->parent_fd, artifacts->staging_name,
                       AT_REMOVEDIR);
}

static void epoch_artifacts_close(struct epoch_artifacts *artifacts,
                                  bool remove_staging)
{
    if (remove_staging)
        epoch_remove_staging(artifacts);
    else {
        if (artifacts->object_fd >= 0)
            close(artifacts->object_fd);
        if (artifacts->dep_fd >= 0)
            close(artifacts->dep_fd);
        if (artifacts->note_fd >= 0)
            close(artifacts->note_fd);
        if (artifacts->staging_fd >= 0)
            close(artifacts->staging_fd);
    }
    if (artifacts->parent_fd >= 0)
        close(artifacts->parent_fd);
    artifacts->staging_fd = artifacts->parent_fd = -1;
    artifacts->object_fd = artifacts->dep_fd = artifacts->note_fd = -1;
}

static bool epoch_prepare_record(const struct epoch_artifacts *artifacts,
                                 char temporary[NAME_MAX + 1u])
{
    char line[PATH_MAX + NAME_MAX + 3u];
    if (snprintf(temporary, NAME_MAX + 1u, ".zcc-record.%ld",
                 (long)getpid()) >= NAME_MAX + 1 ||
        snprintf(line, sizeof line, "%s/%s/%s\n", artifacts->parent_path,
                 artifacts->staging_name, artifacts->note_name) >=
            (int)sizeof line)
        return false;
    int fd = openat(artifacts->parent_fd, temporary,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    0600);
    bool ok = fd >= 0 &&
              write_all(fd, (const unsigned char *)line, strlen(line));
    if (fd >= 0 && close(fd) != 0)
        ok = false;
    if (!ok)
        (void)unlinkat(artifacts->parent_fd, temporary, 0);
    return ok;
}

static bool epoch_publish(bool coverage,
                          const struct epoch_artifacts *artifacts)
{
    char record_tmp[NAME_MAX + 1u] = { 0 };
    bool ready = !coverage ||
                 (epoch_prepare_record(artifacts, record_tmp) &&
                  (unlinkat(artifacts->parent_fd, artifacts->record_name, 0) ==
                       0 ||
                   errno == ENOENT));
    bool published = ready &&
                     renameat(artifacts->staging_fd, artifacts->dep_name,
                              artifacts->parent_fd, artifacts->dep_name) == 0 &&
                     renameat(artifacts->staging_fd, artifacts->object_name,
                              artifacts->parent_fd,
                              artifacts->object_name) == 0 &&
                     (!coverage ||
                      renameat(artifacts->parent_fd, record_tmp,
                               artifacts->parent_fd,
                               artifacts->record_name) == 0);
    if (ready && !published) {
        int error = errno;
        fprintf(stderr, "zcc --epoch-object: publication renameat failed errno=%d (%s)\n",
                error, strerror(error));
    }
    if (coverage && !published) {
        (void)unlinkat(artifacts->parent_fd, record_tmp, 0);
        (void)unlinkat(artifacts->parent_fd, artifacts->record_name, 0);
    }
    return published;
}

static void epoch_retract(bool coverage,
                          const struct epoch_artifacts *artifacts)
{
    (void)unlinkat(artifacts->parent_fd, artifacts->object_name, 0);
    (void)unlinkat(artifacts->parent_fd, artifacts->dep_name, 0);
    if (coverage)
        (void)unlinkat(artifacts->parent_fd, artifacts->record_name, 0);
}

static int zcc_dispatch_impl(int argc, char **argv, bool replace_on_bypass,
                             const char *diagnostic_output);
static void observe_epoch(int argc, char **argv, const char *output,
                          const char *source, const struct epoch_artifacts *artifacts);

/* ── Admitted verifier object (proof mode only) ─────────────────────────
 * A landing proof's driver -- the lander's pinned z23-dev, never this
 * candidate-built binary -- may admit one separate-account observation for
 * the fixed test-fast unit and name its private directory in ZCC_ADMITTED
 * (tools/dev/verify_receiver.h). zcc has no admission authority. It only
 * copies those bytes into this exact epoch target, and only when make's
 * compiler argv equals the driver's pinned-profile tokens exactly and its
 * cwd is the driver's generation root; the
 * depfile it writes is the driver's own, for this target. After make the
 * driver rehashes what was published. Every other case compiles for real
 * and logs why the admitted object was not used. */
#define ZCC_ADMITTED_SOURCE "platform/modules/base/src/result.c"
#define ZCC_ADMITTED_PREFIX "build/test-obj/epochs/"
#define ZCC_ADMITTED_SUFFIX "/platform/modules/base/src/result.o"
#define ZCC_ADMITTED_MAX (8u * 1024u * 1024u)

static void admitted_log(const char *disposition, const char *detail,
                         const char *output)
{
    const struct plan diagnostic = { .diagnostic_out_path = output };
    logline(disposition, detail, &diagnostic);
}

#if defined(__linux__)
/* Served-object admission is Linux-only; admitted_serve is the sole caller. */
static bool admitted_target(const char *output)
{
    size_t a = sizeof ZCC_ADMITTED_PREFIX - 1u;
    size_t b = sizeof ZCC_ADMITTED_SUFFIX - 1u;
    if (strlen(output) != a + 64u + b ||
        strncmp(output, ZCC_ADMITTED_PREFIX, a) != 0 ||
        strcmp(output + a + 64u, ZCC_ADMITTED_SUFFIX) != 0)
        return false;
    for (size_t i = a; i < a + 64u; i++)
        if (!((output[i] >= '0' && output[i] <= '9') ||
              (output[i] >= 'a' && output[i] <= 'f')))
            return false;
    return true;
}

/* One regular, single-link member of the admitted directory, no link
 * followed, read whole and checked against its size. */
static bool admitted_read(int dir, const char *name, struct buf *out)
{
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat st;
    bool ok = fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
              st.st_nlink == 1 && st.st_size >= 0 &&
              (uint64_t)st.st_size <= ZCC_ADMITTED_MAX;
    unsigned char chunk[65536];
    while (ok) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            ok = n == 0;
            break;
        }
        ok = buf_add(out, chunk, (size_t)n);
    }
    if (fd >= 0)
        close(fd);
    return ok && out->len == (size_t)st.st_size;
}

/* The driver's tokens are NUL-terminated, in order. */
static bool admitted_argv_equal(const struct buf *want, char **argv,
                                int from, int argc)
{
    size_t at = 0;
    for (int i = from; i < argc; i++) {
        size_t n = strlen(argv[i]) + 1u;
        if (n > want->len - at || memcmp(want->p + at, argv[i], n) != 0)
            return false;
        at += n;
    }
    return at == want->len;
}

static bool admitted_write(const char *path, const void *head, size_t head_len,
                           const struct buf *body)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                  0600);
    bool ok = fd >= 0 && write_all(fd, head, head_len) &&
              write_all(fd, body->p, body->len);
    return fd >= 0 && close(fd) == 0 && ok;
}

struct admitted_bytes {
    struct buf want, object, tail, err, root;
};

/* The driver's physical generation root must be this process's cwd, so a
 * sub-make run with -C in another tree is never served. */
static bool admitted_cwd(const struct buf *root)
{
    char cwd[PATH_MAX];
    return getcwd(cwd, sizeof cwd) && root->len == strlen(cwd) &&
           memcmp(root->p, cwd, root->len) == 0;
}

static const char *admitted_load(const char *dir_path, int argc, char **argv,
                                 struct admitted_bytes *a)
{
    int dir = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return "directory_unreadable";
    bool read_ok = admitted_read(dir, "argv", &a->want) &&
                   admitted_read(dir, "object.o", &a->object) &&
                   admitted_read(dir, "depfile.tail", &a->tail) &&
                   admitted_read(dir, "stderr.bin", &a->err) &&
                   admitted_read(dir, "root", &a->root);
    close(dir);
    if (!read_ok)
        return "artifact_unreadable";
    if (a->object.len == 0 || a->tail.len == 0 || a->tail.p[0] != ':')
        return "artifact_malformed";
    if (!admitted_argv_equal(&a->want, argv, epoch_compiler_start(argc, argv),
                             argc))
        return "argv_mismatch";
    return admitted_cwd(&a->root) ? NULL : "cwd_mismatch";
}
#endif /* __linux__ */

/* NULL when the admitted object was served; "" when no admission applies to
 * this compile; otherwise the reason it was not used. */
static const char *admitted_serve(int argc, char **argv, const char *mode,
                                  const char *output, const char *source,
                                  const struct epoch_artifacts *artifacts)
{
#if defined(__linux__)
    const char *dir_path = getenv("ZCC_ADMITTED");
    if (!getenv("ZCC_VERIFIED") || !dir_path || !dir_path[0] ||
        strcmp(source, ZCC_ADMITTED_SOURCE) != 0)
        return "";
    if (strcmp(mode, "dep") != 0)
        return "coverage_mode";
    if (artifacts->keep_system_deps)
        return "system_deps_required";
    if (dir_path[0] != '/' || !admitted_target(output))
        return "target_invalid";
    struct admitted_bytes a = { 0 };
    const char *why = admitted_load(dir_path, argc, argv, &a);
    if (!why && (!admitted_write(artifacts->object, "", 0u, &a.object) ||
                 !admitted_write(artifacts->depfile, output, strlen(output),
                                 &a.tail))) {
        (void)unlink(artifacts->object);
        (void)unlink(artifacts->depfile);
        why = "write_failed";
    }
    if (!why && a.err.len > 0)
        (void)write_all(STDERR_FILENO, a.err.p, a.err.len);
    buf_free(&a.want);
    buf_free(&a.object);
    buf_free(&a.tail);
    buf_free(&a.err);
    buf_free(&a.root);
    return why;
#else
    (void)argc; (void)argv; (void)mode; (void)output; (void)source;
    (void)artifacts;
    return "";
#endif
}

static int epoch_compile_or_serve(int argc, char **argv, const char *mode,
                                  const char *output, const char *source,
                                  const struct epoch_artifacts *artifacts,
                                  int compiler_argc, char **cc)
{
    const char *why = admitted_serve(argc, argv, mode, output, source,
                                     artifacts);
    if (!why) {
        admitted_log("VERIFIED", "admitted:fixed_result.v2", output);
        return 0;
    }
    if (why[0]) {
        char detail[64];
        (void)snprintf(detail, sizeof detail, "admitted:%s", why);
        admitted_log("MISS", detail, output);
    }
    return zcc_dispatch_impl(compiler_argc, cc, false, output);
}

static int epoch_compile_timed(int argc, char **argv, const char *mode,
                               const char *output, const char *source,
                               const struct epoch_artifacts *artifacts,
                               int compiler_argc, char **cc)
{
    const char *timing = getenv("ZCC_DISPATCH_TIMING");
    bool enabled = timing && timing[0];
    struct epoch_cpu_sample before = {-1, -1, -1, -1}, after = before;
    int64_t started = flight_clock_ms();
    if (enabled) before = epoch_cpu_read();
    int rc = epoch_compile_or_serve(argc, argv, mode, output, source,
                                    artifacts, compiler_argc, cc);
    if (enabled) after = epoch_cpu_read();
    int64_t finished = flight_clock_ms();
    epoch_dispatch_timing(source, output, rc, started, finished, before, after);
    return rc;
}

/* Drops the staged artifacts and the coverage lock, if one is held. */
static void epoch_abort_stage(struct epoch_artifacts *artifacts, int lock_fd)
{
    epoch_artifacts_close(artifacts, true);
    if (lock_fd >= 0)
        close(lock_fd);
}

/* Takes the coverage object's exclusive lock into `*lock_fd`. On false the
 * lock and the staged artifacts are already released. */
static bool epoch_coverage_lock(const struct epoch_authority *authority,
                                struct epoch_artifacts *artifacts,
                                int *lock_fd)
{
    *lock_fd = openat(artifacts->parent_fd, artifacts->lock_name,
                      O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (*lock_fd < 0 || flock(*lock_fd, LOCK_EX) != 0 ||
        !epoch_stage_current(authority, artifacts)) {
        if (*lock_fd >= 0)
            close(*lock_fd);
        epoch_artifacts_close(artifacts, true);
        return false;
    }
    return true;
}

/* Publishes the staged artifacts and takes them back when the authority moved
 * under the admission lock. True when they stand published. */
static bool epoch_publish_checked(const struct epoch_authority *authority,
                                  struct epoch_artifacts *artifacts,
                                  bool coverage, int admission_fd)
{
    bool published = epoch_publish(coverage, artifacts);
    if (published &&
        (!epoch_admission_lock_current(authority, admission_fd) ||
         !epoch_stage_current(authority, artifacts))) {
        epoch_retract(coverage, artifacts);
        published = false;
    }
    return published;
}

static int epoch_finish_compile(const struct epoch_authority *authority,
                                struct epoch_artifacts *artifacts,
                                bool coverage, int lock_fd, int rc)
{
    bool complete = epoch_compile_complete(rc, coverage, artifacts);
    const char *reason = complete ? epoch_stage_reason(authority, artifacts) : NULL;
    if (!complete || reason) {
        epoch_abort_stage(artifacts, lock_fd);
        if (rc != 0)
            return rc;
        if (reason)
            fprintf(stderr, "zcc --epoch-object: authority_reason=%s\n", reason);
        return epoch_fail(!complete ? "compiler did not create a complete object"
                                   : "compile authority changed during compilation");
    }
    int admission_fd = epoch_admission_acquire(authority, artifacts);
    if (admission_fd < 0) {
        epoch_abort_stage(artifacts, lock_fd);
        return epoch_fail("could not acquire stable-publication admission");
    }
    bool published = epoch_publish_checked(authority, artifacts, coverage,
                                           admission_fd);
    epoch_artifacts_close(artifacts, !coverage || !published);
    close(admission_fd);
    if (lock_fd >= 0)
        close(lock_fd);
    return published ? 0 : epoch_fail("atomic object publication failed");
}

static int epoch_compile_publish(int argc, char **argv, const char *mode,
                                 const char *output, const char *source,
                                 const struct epoch_authority *authority)
{
    struct epoch_artifacts artifacts = { 0 };
    int lock_fd = -1;
    if (!epoch_stage_prepare(output, authority, &artifacts)) {
        epoch_artifacts_close(&artifacts, true);
        return epoch_fail("could not create complete object staging paths");
    }
    bool coverage = strcmp(mode, "coverage") == 0;
    if (coverage && !epoch_coverage_lock(authority, &artifacts, &lock_fd))
        return epoch_fail("could not lock coverage object");
    int compiler_argc = 0;
    char **cc = epoch_compiler_argv(argc, argv, output, source, &artifacts,
                                    coverage, &compiler_argc);
    if (!cc) {
        epoch_abort_stage(&artifacts, lock_fd);
        return epoch_fail("could not allocate compiler argv");
    }
    int rc = epoch_compile_timed(argc, argv, mode, output, source,
                                 &artifacts, compiler_argc, cc);
    rc = epoch_finish_compile(authority, &artifacts, coverage, lock_fd, rc);
    if (rc == 0)
        observe_epoch(compiler_argc - 1, cc + 1, output, source, &artifacts);
    free(cc);
    return rc;
}

static int cmd_epoch_object(int argc, char **argv)
{
    if (argc < 13 || strcmp(argv[11], "--") != 0)
        return epoch_fail("usage: zcc --epoch-object dep|coverage OUTPUT "
                          "SOURCE SOURCE_ID COMPLETE MUTATION EPOCH "
                          "COMPILER_ID SESSION -- COMPILER [ARG...]");
    const char *mode = argv[2], *output = argv[3], *source = argv[4];
    const char *source_id = argv[5], *complete = argv[6], *mutation = argv[7];
    const char *epoch = argv[8], *compiler_id = argv[9], *session = argv[10];
    if (strcmp(mode, "dep") != 0 && strcmp(mode, "coverage") != 0)
        return epoch_fail("unknown compile mode");
    if (!epoch_is_sha256(source_id) || !epoch_is_sha256(mutation) ||
        !epoch_is_sha256(epoch) || !epoch_is_sha256(compiler_id))
        return epoch_fail("authority field is not lowercase SHA-256");
    if (strcmp(complete, "1") != 0)
        return epoch_fail("source capture is incomplete");
    struct stat source_st;
    if (lstat(source, &source_st) != 0 || !S_ISREG(source_st.st_mode))
        return epoch_fail("source is not a regular file");
    if (!epoch_paths_contained(output, session, epoch))
        return epoch_fail("object and session paths do not share compile epoch");
    struct epoch_authority authority;
    if (!epoch_authority_open(output, session, source_id, complete, mutation,
                              compiler_id, epoch, &authority))
        return epoch_fail("compile-session stamp does not match object authority");
    int result = epoch_compile_publish(argc, argv, mode, output, source,
                                       &authority);
    epoch_authority_close(&authority);
    return result;
}

/* ── main ────────────────────────────────────────────────────────────── */

static int exec_direct(char **argv)
{
    execvp(argv[0], argv);
    fprintf(stderr, "zcc: cannot execute %s: %s\n", argv[0], strerror(errno));
    return 127;
}

static bool flight_revalidate(const struct cache *c, const struct plan *pl,
                               const char *key, struct deps *deps,
                               struct distcc_preprocessed *remote, char *local_key)
{
    char fresh_key[HEXLEN + 1u];
    deps_free(deps);
    return content_key(pl, c->tmp, c->root, deps, fresh_key, local_key, remote) &&
           strcmp(key, fresh_key) == 0;
}

/* A nonnegative result owns the compile range; -2 already served the result;
 * -1 must compile without cache publication because coordination failed or
 * the caller's input key changed while it waited. */
static int flight_prepare(const struct cache *c, const struct plan *pl,
                           const char *key, struct deps *deps,
                           bool *have_deps, struct distcc_preprocessed *remote)
{
    bool waited = false;
    for (int attempt = 0; attempt < 2; attempt++) {
        bool allow_read = attempt == 0;
        int fd = flight_acquire(c, key, pl, &waited, allow_read);
        if (fd < 0)
            return -1;
        if (waited) {
            if (!flight_revalidate(c, pl, key, deps, remote, NULL)) {
                close(fd);
                return -1;
            }
            *have_deps = true;
        }
        if (serve(c, key, pl)) {
            close(fd);
            bump(c, "hit");
            logline("HIT", "concurrent content", pl);
            return -2;
        }
        if (!allow_read || !waited)
            return fd;
        /* No valid publication (e.g. SIGKILL). Drop the read lock before
         * competing for exclusive ownership, then recheck under it. */
        close(fd);
    }
    return -1;
}

static void audit_compare(bool audit, bool had_cached, const char *key,
                           const struct plan *pl, const struct buf *cached)
{
    if (!audit || !had_cached)
        return;
    struct buf fresh = { 0 };
    if (read_file(pl->out_path, &fresh)) {
        bool same = fresh.len == cached->len &&
                    memcmp(fresh.p, cached->p, fresh.len) == 0;
        fprintf(stderr, "zcc: AUDIT %s %s (%s)\n",
                same ? "MATCH" : "DIVERGENCE", key, pl->out_path);
        if (!same)
            fprintf(stderr,
                    "zcc: AUDIT the cached artifact did NOT match a "
                    "fresh build — the fresh one was kept; report "
                    "this and run --zcc-clear\n");
    } else {
        fprintf(stderr, "zcc: AUDIT cannot read fresh object %s\n",
                pl->out_path);
    }
    buf_free(&fresh);
}

static bool manifest_store(const struct cache *c, const char *pkey,
                            const char *ckey, const struct deps *deps,
                            bool have_pkey, bool have_deps)
{
    return have_pkey && have_deps && manifest_write(c, pkey, ckey, deps);
}

static void record_compilation(const struct cache *c, const struct plan *pl,
                               const struct plan *job, const char *errfile, bool audit,
                               bool had_cached, const struct buf *cached,
                               const char *ckey, struct deps *deps,
                               const char *pkey, bool have_pkey,
                               int *flight_fd, bool offloaded, bool used_snapshot)
{
    audit_compare(audit, had_cached, ckey, pl, cached);
    if (audit) {
        bump(c, "miss");
        logline("MISS", "audit: comparison only", pl);
        return;
    }
    /* The shared remote compile consumes the same frozen source as the
     * content key. A local compile or a separate remote -E can read newer
     * inputs and needs revalidation. Probe manifests also require live inputs. */
    char local_key[HEXLEN + 1u];
    bool stable = (offloaded && used_snapshot && !have_pkey) ||
                  flight_revalidate(c, pl, ckey, deps, NULL, local_key);
    if (stable) {
        store(c, ckey, pl, job, errfile);
        /* A separate remote -E also needs revalidation, but its object
         * must never become a local compiler result. */
        if (pl->distcc_sock && !offloaded)
            store(c, local_key, pl, job, errfile);
    }
    if (*flight_fd >= 0) {
        close(*flight_fd);
        *flight_fd = -1;
    }
    if (stable)
        (void)manifest_store(c, pkey, ckey, deps, have_pkey, true);
    bump(c, "miss");
    logline("MISS", stable ? "compiled and stored" :
            "compiled; inputs changed during compilation", pl);
    maybe_trim(c, pl);
}

static bool bootstrap_time_before(struct timespec input, struct timespec built)
{
    return input.tv_sec < built.tv_sec ||
           (input.tv_sec == built.tv_sec && input.tv_nsec < built.tv_nsec);
}

/* A stricter version of bootstrap's existing timestamp heuristic, not a
 * content or compiler-action receipt. Future-dated binary timestamps, concurrent
 * edits and compiler selector changes retain their existing limitations. */
static bool bootstrap_input_before(const struct stat *input,
                                    const struct stat *binary)
{
#if defined(__APPLE__)
    struct timespec mtime = input->st_mtimespec, ctime = input->st_ctimespec;
    struct timespec built = binary->st_mtimespec;
#else
    struct timespec mtime = input->st_mtim, ctime = input->st_ctim;
    struct timespec built = binary->st_mtim;
#endif
    return bootstrap_time_before(mtime, built) && bootstrap_time_before(ctime, built);
}

static int cmd_bootstrap_fresh(int argc, char **argv)
{
    if (argc < 4)
        return 2;
    struct stat binary;
    if (stat(argv[2], &binary) != 0 || !S_ISREG(binary.st_mode))
        return 1;
    for (int i = 3; i < argc; ++i) {
        struct stat input;
        if (stat(argv[i], &input) != 0 || !S_ISREG(input.st_mode) ||
            !bootstrap_input_before(&input, &binary))
            return 1;
    }
    return 0;
}

static int zcc_command_dispatch(int argc, char **argv)
{
    /* This bootstrap probe must not create cache state or launch a compiler. */
    if (strcmp(argv[1], "--zcc-bootstrap-fresh") == 0)
        return cmd_bootstrap_fresh(argc, argv);
    struct cache c;
    if (!cache_open(&c)) {
        fprintf(stderr, "zcc: no usable cache directory\n");
        return 1;
    }
    if (strcmp(argv[1], "--zcc-stats") == 0)
        return cmd_stats(&c);
    if (strcmp(argv[1], "--zcc-clear") == 0) {
        rm_tree(c.root);
        printf("zcc: cleared %s\n", c.root);
        return 0;
    }
    if (strcmp(argv[1], "--zcc-trim") == 0)
        return cmd_trim(&c, argc > 2 ? strtoll(argv[2], NULL, 10)
                                     : ceiling_mb());
    fprintf(stderr, "zcc: unknown option %s\n", argv[1]);
    return 2;
}

/* Releases the plan, then runs the compiler with no cache involved. */
static int zcc_run_uncached(struct plan *pl, char **cc_argv,
                            bool replace_on_bypass)
{
    plan_free(pl);
    if (!replace_on_bypass)
        return run_argv(cc_argv, NULL, NULL, false);
    const char *ledger = getenv("ZCC_OBSERVE_LEDGER");
    if (!ledger || ledger[0] != '/')
        return exec_direct(cc_argv);
    pid_t child = fork();
    if (child < 0)
        return exec_direct(cc_argv);
    if (child == 0) {
        (void)unsetenv("ZCC_OBSERVE_LEDGER");
        _exit(exec_direct(cc_argv));
    }
    return run_argv_wait(child);
}

/* True when this invocation must not use the cache: disabled, planned as a
 * bypass, or the cache would not open. The bypass is counted and logged when
 * the cache is there to count it in. */
static bool zcc_bypassed(struct cache *c, const struct plan *pl,
                         bool disabled)
{
    if (disabled || pl->bypass || !cache_open(c)) {
        if (!disabled && pl->bypass && cache_open(c)) {
            bump(c, "bypass");
            logline("BYPASS", pl->bypass, pl);
        }
        return true;
    }
    return false;
}

/* Level 2: key on the preprocessed content and try to serve it. Returns 1
 * when served, 0 on a miss, -1 when the key could not be computed (deps are
 * already released then). */
static int zcc_content_lookup(struct cache *c, const struct plan *pl,
                              const char *pkey, char ckey[HEXLEN + 1u],
                              bool have_pkey, bool audit, struct deps *deps,
                              bool *have_deps, struct distcc_preprocessed *remote)
{
    char local_key[HEXLEN + 1u];
    if (!content_key(pl, c->tmp, c->root, deps, ckey, local_key, remote)) {
        /* The -E probe did not work here. Run the real compiler, but say
         * so: an invocation that silently declines to be cached is a
         * performance bug nobody can see. A -MT value left unconsumed
         * once made EVERY node object take this path. */
        deps_free(deps);
        bump(c, "unkeyable");
        logline("UNKEY", "the -E probe failed", pl);
        return -1;
    }
    *have_deps = true;
    if (!audit && (serve(c, ckey, pl) ||
                   (pl->distcc_sock && serve(c, local_key, pl)))) {
        bool wrote = have_pkey && *have_deps &&
                     manifest_write(c, pkey, ckey, deps);
        deps_free(deps);
        bump(c, "hit");
        logline("HIT", "level 2 (content)", pl);
        /* A level-2 hit still ADDS a manifest, so it is one of the two
         * places bytes enter the cache and therefore one of the two that
         * has to check the bound. */
        if (wrote)
            maybe_trim(c, pl);
        return 1;
    }
    return 0;
}

/* Takes the single-flight slot into `*flight_fd`. Returns 0 to compile, 1
 * when another process already served the result, 2 to bypass the cache. */
static int zcc_flight_stage(const struct cache *c, const struct plan *pl,
                            const char *pkey, const char *ckey,
                            bool have_pkey, bool audit, struct deps *deps,
                            bool *have_deps, int *flight_fd,
                            struct distcc_preprocessed *remote)
{
    if (audit)
        return 0;
    *flight_fd = flight_prepare(c, pl, ckey, deps, have_deps, remote);
    if (*flight_fd >= 0)
        return 0;
    if (*flight_fd == -2) {
        if (manifest_store(c, pkey, ckey, deps, have_pkey, *have_deps))
            maybe_trim(c, pl);
        deps_free(deps);
        return 1;
    }
    deps_free(deps);
    bump(c, "bypass");
    logline("BYPASS", "content coordination unavailable or changed", pl);
    return 2;
}

static bool audit_read_cached(const struct cache *c, const char *ckey,
                              struct buf *cached)
{
    char path[PATH_MAX];
    if (!entry_path(c, "obj", ckey, ".bin", path)) {
        fprintf(stderr, "zcc: AUDIT cached object path too long for %s\n", ckey);
        return false;
    }
    struct stat st;
    int fd = result_open(path, &st);
    if (fd < 0) {
        if (errno != ENOENT)
            fprintf(stderr, "zcc: AUDIT cannot open cached object %s: %s\n",
                    path, strerror(errno));
        return false;
    }
    bool ok = result_read_buf(fd, cached, (uint64_t)st.st_size);
    if (!ok)
        fprintf(stderr, "zcc: AUDIT cannot read cached object %s\n", path);
    if (close(fd) != 0) {
        fprintf(stderr, "zcc: AUDIT cannot close cached object %s: %s\n",
                path, strerror(errno));
        return false;
    }
    return ok;
}

#if !defined(_WIN32)
#define ZCC_DISTCC_REQ_HDR_LEN 116u
#define ZCC_DISTCC_RESP_HDR_LEN 200u
#define ZCC_DISTCC_MAX_FLAGS 8192u
#define ZCC_DISTCC_MAX_OBJECT (16u * 1024u * 1024u)
#define ZCC_DISTCC_MAX_STDERR (256u * 1024u)

static bool zcc_distcc_verbose(void)
{
    const char *v = getenv("ZCL_DISTCC_VERBOSE");
    return v && strcmp(v, "1") == 0;
}

static bool zcc_distcc_read_exact(int fd, unsigned char *buf, size_t len)
{
    for (size_t off = 0; off < len; ) {
        ssize_t n = recv(fd, buf + off, len - off, MSG_WAITALL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        off += (size_t)n;
    }
    return true;
}

static bool zcc_distcc_object_magic_ok(const unsigned char *b, size_t len)
{
#if defined(__APPLE__)
#if defined(__aarch64__) || defined(__arm64__)
    static const unsigned char want_cpu[4] = { 0x0cu, 0x00u, 0x00u, 0x01u };
#elif defined(__x86_64__)
    static const unsigned char want_cpu[4] = { 0x07u, 0x00u, 0x00u, 0x01u };
#else
    (void)b;
    (void)len;
    return false;
#endif
    static const unsigned char want_magic[4] = { 0xcfu, 0xfau, 0xedu, 0xfeu };
    static const unsigned char want_type[4] = { 0x01u, 0x00u, 0x00u, 0x00u };
    return len >= 16u && memcmp(b, want_magic, 4) == 0 &&
           memcmp(b + 4, want_cpu, 4) == 0 &&
           memcmp(b + 12, want_type, 4) == 0;
#else
#if defined(__aarch64__)
    static const unsigned char want_rel[4] = { 1u, 0u, 183u, 0u };
#elif defined(__x86_64__)
    static const unsigned char want_rel[4] = { 1u, 0u, 62u, 0u };
#else
    (void)b;
    (void)len;
    return false;
#endif
    static const unsigned char want_elf[7] = {
        0x7fu, 'E', 'L', 'F', 2u, 1u, 1u
    };
    return len >= 20u && memcmp(b, want_elf, 7) == 0 &&
           memcmp(b + 16, want_rel, 4) == 0;
#endif
}

static bool zcc_distcc_flag_forbids(const char *a)
{
    static const char *const exact[] = {
        "-E", "-S", "-M", "-MM", "-", "-flto", "-x", "-include", "-imacros",
        "--coverage", "-ftest-coverage",
    };
    static const char *const prefix[] = {
        "-flto=", "-save-temps", "-fprofile", "-fplugin", "-specs",
        "-Wa,", "-Wp,", "-Wl,", "-B", "--sysroot", "-isysroot", "@",
    };
    for (size_t i = 0; i < sizeof(exact) / sizeof(exact[0]); i++)
        if (strcmp(a, exact[i]) == 0)
            return true;
    for (size_t i = 0; i < sizeof(prefix) / sizeof(prefix[0]); i++)
        if (strncmp(a, prefix[i], strlen(prefix[i])) == 0)
            return true;
    return false;
}

static int zcc_distcc_flag_skip(const char *a)
{
    static const char *const with_val[] = {
        "-o", "-MF", "-MT", "-MQ", "-I", "-isystem", "-iquote", "-idirafter",
        "-D", "-U",
    };
    static const char *const solo[] = {
        "-c", "-MD", "-MMD", "-MP", "-MG",
    };
    for (size_t i = 0; i < sizeof(with_val) / sizeof(with_val[0]); i++)
        if (strcmp(a, with_val[i]) == 0)
            return 2;
    for (size_t i = 0; i < sizeof(solo) / sizeof(solo[0]); i++)
        if (strcmp(a, solo[i]) == 0)
            return 1;
    if ((a[0] == '-' && (a[1] == 'I' || a[1] == 'D' || a[1] == 'U') && a[2]) ||
        strncmp(a, "-MF", 3) == 0 || strncmp(a, "-MT", 3) == 0 ||
        strncmp(a, "-MQ", 3) == 0)
        return 1;
    return 0;
}

static bool zcc_distcc_plan_ok(const struct plan *pl)
{
    return !pl->side_outputs && pl->src_n == 1 && pl->blob_n == 0 && pl->rsp_n == 0 &&
           pl->out_path && strcmp(pl->out_path, "-") != 0;
}

static bool zcc_distcc_append_flag(const char *a, char *out, size_t cap,
                                   size_t *len_io, size_t *count_io)
{
    size_t alen = strlen(a);
    if (a[0] != '-' || *count_io >= 96u || alen == 0 ||
        *len_io + alen + 1u >= cap)
        return false;
    memcpy(out + *len_io, a, alen);
    out[*len_io + alen] = '\n';
    *len_io += alen + 1u;
    (*count_io)++;
    return true;
}

static bool zcc_distcc_pmap_segment_ok(const char *s, size_t len)
{
    if (len == 0)
        return false;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '"' || s[i] == '\\' || s[i] == '\n' || s[i] == '\r')
            return false;
    }
    return true;
}

static bool zcc_distcc_parse_prefix_map_arg(const char *val,
                                            const char **old_out,
                                            size_t *old_len_out,
                                            const char **repl_out,
                                            size_t *repl_len_out)
{
    const char *eq = strchr(val, '=');
    if (!eq || strchr(eq + 1, '=') != NULL)
        return false;
    size_t olen = (size_t)(eq - val);
    const char *repl = eq + 1;
    size_t rlen = strlen(repl);
    if (olen <= 1u || val[0] != '/' || val[olen - 1u] == '/' ||
        rlen == 0u || repl[rlen - 1u] == '/' ||
        !zcc_distcc_pmap_segment_ok(val, olen) ||
        !zcc_distcc_pmap_segment_ok(repl, rlen))
        return false;
    if (olen == rlen && memcmp(val, repl, olen) == 0)
        return false;
    *old_out = val;
    *old_len_out = olen;
    *repl_out = repl;
    *repl_len_out = rlen;
    return true;
}

/* Extract a single unambiguous -ffile-prefix-map=<old>=<repl> rule so distcc
 * can normalize preprocessor linemarkers and canonicalize the wire flag across
 * distinct worktrees/machines without leaking host directory paths. */
static bool zcc_distcc_extract_prefix_map(const struct plan *pl,
                                          const char **old_out,
                                          size_t *old_len_out,
                                          const char **repl_out,
                                          size_t *repl_len_out)
{
    const char *found = NULL;
    for (int i = 1; i < pl->argc; i++) {
        if (i == pl->out_idx || i == pl->src[0])
            continue;
        const char *a = pl->argv[i];
        int skip = zcc_distcc_flag_skip(a);
        if (skip > 0) {
            i += (skip == 2) ? 1 : 0;
            continue;
        }
        if (strncmp(a, "-fdebug-prefix-map=", 19) == 0 ||
            strncmp(a, "-fmacro-prefix-map=", 19) == 0)
            return false;
        if (strncmp(a, "-ffile-prefix-map=", 18) != 0)
            continue;
        if (found != NULL)
            return false;
        found = a + 18;
    }
    if (!found)
        return false;
    return zcc_distcc_parse_prefix_map_arg(found, old_out, old_len_out,
                                           repl_out, repl_len_out);
}

static bool zcc_distcc_collect_flags(const struct plan *pl,
                                     const char *canon_pmap,
                                     char *out, size_t cap, size_t *len_out)
{
    if (!zcc_distcc_plan_ok(pl))
        return false;
    bool have_c = false;
    size_t len = 0;
    size_t count = 0;
    for (int i = 1; i < pl->argc; i++) {
        if (i == pl->out_idx || i == pl->src[0])
            continue;
        const char *a = pl->argv[i];
        if (strcmp(a, "-c") == 0)
            have_c = true;
        if (zcc_distcc_flag_forbids(a))
            return false;
        int skip = zcc_distcc_flag_skip(a);
        if (skip > 0) {
            i += (skip == 2) ? 1 : 0;
            continue;
        }
        const char *emit = (canon_pmap && strncmp(a, "-ffile-prefix-map=", 18) == 0)
                               ? canon_pmap
                               : a;
        if (!zcc_distcc_append_flag(emit, out, cap, &len, &count))
            return false;
    }
    if (!have_c)
        return false;
    out[len] = '\0';
    *len_out = len;
    return true;
}

static bool zcc_distcc_linemarker_match(const unsigned char *line,
                                        size_t line_len,
                                        const char *old, size_t old_len,
                                        size_t *path_off_out)
{
    if (line_len < 4u || line[0] != '#' || line[1] != ' ')
        return false;
    size_t pos = 2u;
    while (pos < line_len && line[pos] >= '0' && line[pos] <= '9')
        pos++;
    if (pos == 2u || pos + 2u >= line_len ||
        old_len >= line_len - pos - 2u ||
        line[pos] != ' ' || line[pos + 1u] != '"')
        return false;
    size_t poff = pos + 2u;
    if (memcmp(line + poff, old, old_len) != 0)
        return false;
    unsigned char boundary = line[poff + old_len];
    if (boundary != '/' && boundary != '"')
        return false;
    *path_off_out = poff;
    return true;
}

static bool zcc_distcc_normalize_preproc(struct buf *pp,
                                         const char *old, size_t old_len,
                                         const char *repl, size_t repl_len)
{
    struct buf norm = { 0 };
    if (!buf_reserve(&norm, pp->len)) {
        buf_free(&norm);
        return false;
    }
    size_t off = 0;
    while (off < pp->len) {
        const unsigned char *line = pp->p + off;
        const unsigned char *nl = memchr(line, '\n', pp->len - off);
        size_t line_len = nl ? (size_t)(nl - line) + 1u : (pp->len - off);
        size_t poff = 0;
        bool ok;
        if (zcc_distcc_linemarker_match(line, line_len, old, old_len, &poff)) {
            ok = buf_add(&norm, line, poff) &&
                 buf_add(&norm, repl, repl_len) &&
                 buf_add(&norm, line + poff + old_len,
                         line_len - poff - old_len);
        } else {
            ok = buf_add(&norm, line, line_len);
        }
        if (!ok || norm.len > ZCC_DISTCC_MAX_PREPROC) {
            buf_free(&norm);
            return false;
        }
        off += line_len;
    }
    buf_free(pp);
    *pp = norm;
    return true;
}

static bool zcc_distcc_preprocess(const struct cache *c, const struct plan *pl,
                                  struct buf *out)
{
    char **argv = pp_distcc_argv(pl, NULL);
    if (!argv)
        return false;
    char pp_path[PATH_MAX];
    snprintf(pp_path, sizeof(pp_path), "%.3000s/distpp.%d", c->tmp,
             (int)getpid());
    int rc = run_argv(argv, pp_path, "/dev/null", pl->portable_child);
    free(argv);
    if (rc != 0) {
        unlink(pp_path);
        return false;
    }
    bool ok = read_file(pp_path, out);
    unlink(pp_path);
    return ok && out->len > 0 && out->len <= ZCC_DISTCC_MAX_PREPROC;
}

static int zcc_distcc_connect(const char *sock_path)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path))
        return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
#ifdef SO_NOSIGPIPE
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) {
        close(fd);
        return -1;
    }
#endif
    struct timeval tv = { .tv_sec = 30, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool zcc_distcc_verify_resp(const unsigned char hdr[ZCC_DISTCC_RESP_HDR_LEN],
                                   const unsigned char *obj, size_t obj_len,
                                   const unsigned char *err, size_t err_len)
{
    unsigned char d_obj[32], d_err[32];
    zcl_sha3_256(obj, obj_len, d_obj);
    zcl_sha3_256(err_len ? err : (const unsigned char *)"", err_len, d_err);
    return memcmp(d_obj, hdr + 40, 32) == 0 &&
           memcmp(d_err, hdr + 72, 32) == 0 &&
           zcc_distcc_object_magic_ok(obj, obj_len);
}

static bool zcc_sock_write_all(int fd, const unsigned char *p, size_t len)
{
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    while (len > 0) {
        ssize_t n = send(fd, p, len, flags);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return true;
}

static bool zcc_distcc_send_req(int fd, const char *flags, size_t flags_len,
                                const struct buf *preproc)
{
    unsigned char req_hdr[ZCC_DISTCC_REQ_HDR_LEN];
    memset(req_hdr, 0, sizeof(req_hdr));
    memcpy(req_hdr, "Z23CC01", 8);
    zcl_write_u32_le(req_hdr + 8, 1u);
    zcl_write_u32_le(req_hdr + 12, (uint32_t)flags_len);
    zcl_write_u32_le(req_hdr + 16, (uint32_t)preproc->len);
    zcl_sha3_256(flags_len ? (const unsigned char *)flags
                           : (const unsigned char *)"",
                 flags_len, req_hdr + 52);
    zcl_sha3_256(preproc->p, preproc->len, req_hdr + 84);
    if (!zcc_sock_write_all(fd, req_hdr, sizeof(req_hdr)))
        return false;
    if (!zcc_sock_write_all(fd, (const unsigned char *)flags, flags_len))
        return false;
    return zcc_sock_write_all(fd, preproc->p, preproc->len);
}

static bool zcc_distcc_resp_hdr_ok(const unsigned char hdr[ZCC_DISTCC_RESP_HDR_LEN],
                                   uint32_t *obj_len, uint32_t *err_len,
                                   uint64_t *elapsed)
{
    if (memcmp(hdr, "Z23CO01", 8) != 0 || zcl_read_u32_le(hdr + 8) != 1u ||
        zcl_read_u32_le(hdr + 12) != 0u ||
        (int32_t)zcl_read_u32_le(hdr + 16) != 0)
        return false;
    uint32_t olen = zcl_read_u32_le(hdr + 32);
    uint32_t elen = zcl_read_u32_le(hdr + 36);
    if (olen == 0 || olen > ZCC_DISTCC_MAX_OBJECT || elen > ZCC_DISTCC_MAX_STDERR)
        return false;
    *obj_len = olen;
    *err_len = elen;
    *elapsed = zcl_read_u64_le(hdr + 20);
    return true;
}

static bool zcc_distcc_recv_resp(int fd, struct buf *obj_out,
                                 struct buf *err_out, uint64_t *elapsed_out)
{
    unsigned char hdr[ZCC_DISTCC_RESP_HDR_LEN];
    uint32_t obj_len = 0, err_len = 0;
    uint64_t elapsed = 0;
    if (!zcc_distcc_read_exact(fd, hdr, sizeof(hdr)) ||
        !zcc_distcc_resp_hdr_ok(hdr, &obj_len, &err_len, &elapsed))
        return false;
    if (!buf_reserve(obj_out, obj_len) ||
        !zcc_distcc_read_exact(fd, obj_out->p, obj_len))
        return false;
    if (err_len > 0 && (!buf_reserve(err_out, err_len) ||
                        !zcc_distcc_read_exact(fd, err_out->p, err_len)))
        return false;
    obj_out->len = obj_len;
    err_out->len = err_len;
    if (!zcc_distcc_verify_resp(hdr, obj_out->p, obj_out->len,
                                err_out->p, err_out->len))
        return false;
    *elapsed_out = elapsed;
    return true;
}

static bool zcc_distcc_rpc(const char *sock_path, const char *flags,
                           size_t flags_len, const struct buf *preproc,
                           struct buf *obj_out, struct buf *err_out,
                           uint64_t *elapsed_out)
{
    int fd = zcc_distcc_connect(sock_path);
    if (fd < 0)
        return false;
    bool ok = zcc_distcc_send_req(fd, flags, flags_len, preproc) &&
              zcc_distcc_recv_resp(fd, obj_out, err_out, elapsed_out);
    close(fd);
    return ok;
}

static bool zcc_distcc_sock_private_ok(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0 && S_ISSOCK(st.st_mode) &&
           st.st_uid == geteuid() && (st.st_mode & 077) == 0;
}

static bool zcc_distcc_probe_dir(const char *base, const char *suffix,
                                 char *out, size_t cap)
{
    if (!base || !base[0])
        return false;
    int n = snprintf(out, cap, "%s%s", base, suffix);
    return n > 0 && (size_t)n < cap && zcc_distcc_sock_private_ok(out);
}

static const char *zcc_distcc_resolve_sock(char *buf, size_t cap)
{
    const char *explicit_sock = getenv("ZCL_DISTCC_SOCK");
    if (explicit_sock && explicit_sock[0])
        return explicit_sock;
    const char *datadir = getenv("ZCL_DATADIR");
    if (datadir && datadir[0]) {
        return zcc_distcc_probe_dir(datadir, "/distcc.sock", buf, cap)
               ? buf : NULL;
    }
    return zcc_distcc_probe_dir(getenv("HOME"), "/.zclassic-c23/distcc.sock",
                                buf, cap)
           ? buf : NULL;
}

static const char *zcc_distcc_sock(char *buf, size_t cap)
{
    /* Hard trust guard: verified builds never dispatch remotely. */
    if (getenv("ZCC_VERIFIED") != NULL)
        return NULL;
    const char *en = getenv("ZCL_DISTCC");
    return en && strcmp(en, "1") == 0 ? zcc_distcc_resolve_sock(buf, cap) : NULL;
}

static bool zcc_distcc_share_flags(const struct plan *pl)
{
    for (int i = 1; i < pl->argc; i++) {
        const char *a = pl->argv[i];
        /* The cache strips named libraries. Driver/plugin forwarding and
         * missing-header dependency mode can also change the -E output. */
        if ((strncmp(a, "-l", 2) == 0 && a[2]) ||
            strcmp(a, "-Xpreprocessor") == 0 || strcmp(a, "-Xclang") == 0 ||
            strcmp(a, "-MG") == 0)
            return false;
        if (!pl->want_dep &&
            (pp_flag_takes_value(a) || pp_flag_inline_dep(a) ||
             strcmp(a, "-MP") == 0))
            return false;
        /* Ensure flags removed by the cache probe are actual options, not
         * operand spellings of an include path, macro, or similar option. */
        if (zcc_distcc_flag_skip(a) == 2 && i + 1 < pl->argc) {
            const char *value = pl->argv[++i];
            if (value[0] == '-')
                return false;
        }
    }
    return true;
}

static bool zcc_distcc_dep_path_ok(const char *path)
{
    if (!path || !path[0] || strcmp(path, "-") == 0)
        return false;
    struct stat st;
    return lstat(path, &st) == 0 ? S_ISREG(st.st_mode) : errno == ENOENT;
}

static bool zcc_distcc_share_preproc(const struct plan *pl, bool audit)
{
    char flags[ZCC_DISTCC_MAX_FLAGS];
    size_t len;
    if (audit || !pl->distcc_sock ||
        !zcc_distcc_collect_flags(pl, NULL, flags, sizeof(flags), &len) ||
        !zcc_distcc_share_flags(pl))
        return false;
    /* GCC can take dependency output instructions from these variables.
     * Leave such invocations to the separate preprocessing paths. */
    if (getenv("DEPENDENCIES_OUTPUT") || getenv("SUNPRO_DEPENDENCIES"))
        return false;
    return !pl->want_dep || zcc_distcc_dep_path_ok(pl->dep_path);
}

static bool zcc_distcc_install_dep(const struct distcc_preprocessed *remote,
                                  const struct plan *pl)
{
    if (!remote || !remote->dep[0])
        return true;
    struct buf dep = { 0 };
    bool ok = false;
    if (read_file(remote->dep, &dep) && dep.len > 0) {
        int fd = open(pl->dep_path,
                      O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0666);
        if (fd >= 0) {
            struct stat st;
            ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                 ftruncate(fd, 0) == 0 && write_all(fd, dep.p, dep.len);
            if (close(fd) != 0)
                ok = false;
        }
    }
    buf_free(&dep);
    return ok;
}

struct zcc_distcc_pmap {
    const char *old;
    size_t old_len;
    const char *repl;
    size_t repl_len;
    char canon[256];
    const char *canon_arg;
};

static bool zcc_distcc_prepare_inputs(const struct cache *c,
                                      const struct plan *pl,
                                      char *flags, size_t flags_cap,
                                      size_t *flags_len_out,
                                      struct buf *preproc_out,
                                      struct distcc_preprocessed *remote)
{
    struct zcc_distcc_pmap pm = { 0 };
    if (zcc_distcc_extract_prefix_map(pl, &pm.old, &pm.old_len,
                                      &pm.repl, &pm.repl_len)) {
        int cn = snprintf(pm.canon, sizeof(pm.canon),
                          "-ffile-prefix-map=%.*s=%.*s",
                          (int)pm.repl_len, pm.repl,
                          (int)pm.repl_len, pm.repl);
        if (cn > 0 && (size_t)cn < sizeof(pm.canon))
            pm.canon_arg = pm.canon;
    }
    if (!zcc_distcc_collect_flags(pl, pm.canon_arg, flags, flags_cap,
                                  flags_len_out))
        return false;
    if (remote && remote->captured) {
        *preproc_out = remote->text;
        remote->text = (struct buf){ 0 };
        if (!preproc_out->len) {
            buf_free(preproc_out);
            return false;
        }
    } else if (!zcc_distcc_preprocess(c, pl, preproc_out)) {
        buf_free(preproc_out);
        return false;
    }
    if (pm.canon_arg &&
        !zcc_distcc_normalize_preproc(preproc_out, pm.old, pm.old_len,
                                      pm.repl, pm.repl_len)) {
        buf_free(preproc_out);
        return false;
    }
    return true;
}

struct zcc_distcc_obs {
    char sock[256];
    size_t preproc_len;
};

static int zcc_distcc_connect_nonblock(const char *sock_path)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    if (strlen(sock_path) >= sizeof(addr.sun_path))
        return -1;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(fd);
        return -1;
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) < 0) {
        close(fd);
        return -1;
    }
#endif
    /* Drop observations when the connection cannot complete immediately. */
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void zcc_distcc_send_local_obs(const struct zcc_distcc_obs *obs,
                                      uint64_t elapsed_ms,
                                      uint32_t active_local)
{
    if (!obs || !obs->sock[0] || obs->preproc_len == 0)
        return;
    int fd = zcc_distcc_connect_nonblock(obs->sock);
    if (fd < 0)
        return;
    unsigned char pkt[24];
    memcpy(pkt, "Z23COBS", 8);
    uint32_t pp = obs->preproc_len > UINT32_MAX ? UINT32_MAX
                                                : (uint32_t)obs->preproc_len;
    uint32_t ms = elapsed_ms == 0 ? 1u
                  : (elapsed_ms > UINT32_MAX ? UINT32_MAX : (uint32_t)elapsed_ms);
    zcl_write_u32_le(pkt + 8, pp);
    zcl_write_u32_le(pkt + 12, ms);
    zcl_write_u32_le(pkt + 16, active_local);
    zcl_write_u32_le(pkt + 20, 0u);
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    (void)send(fd, pkt, sizeof(pkt), flags);
    close(fd);
}

static void zcc_distcc_log_result(bool ok, const char *out_path,
                                  size_t obj_len, uint64_t elapsed_ms)
{
    if (!zcc_distcc_verbose())
        return;
    if (ok)
        fprintf(stderr, "zcc: distcc remote ok %s (%zu bytes, %llu ms)\n",
                out_path, obj_len, (unsigned long long)elapsed_ms);
    else
        fprintf(stderr, "zcc: distcc fallback local %s\n", out_path);
}

static bool zcc_distcc_try_compile(const struct cache *c, const struct plan *pl,
                                   const char *errfile,
                                   struct zcc_distcc_obs *obs_out,
                                   struct distcc_preprocessed *remote)
{
    if (obs_out)
        memset(obs_out, 0, sizeof(*obs_out));
    const char *sock = pl->distcc_sock;
    if (!sock || !sock[0])
        return false;
    char flags[ZCC_DISTCC_MAX_FLAGS];
    size_t flags_len = 0;
    struct buf preproc = { 0 };
    if (!zcc_distcc_prepare_inputs(c, pl, flags, sizeof(flags),
                                   &flags_len, &preproc, remote))
        return false;
    size_t preproc_len = preproc.len;
    struct buf obj = { 0 }, err = { 0 };
    uint64_t elapsed_ms = 0;
    bool ok = zcc_distcc_rpc(sock, flags, flags_len, &preproc,
                             &obj, &err, &elapsed_ms);
    buf_free(&preproc);
    if (ok) {
        ok = zcc_distcc_install_dep(remote, pl) &&
             write_buf_dest(&obj, pl->out_path, 0644) &&
             write_buf_dest(&err, errfile, 0600);
    } else if (obs_out) {
        (void)snprintf(obs_out->sock, sizeof(obs_out->sock), "%s", sock);
        obs_out->preproc_len = preproc_len;
    }
    zcc_distcc_log_result(ok, pl->out_path, obj.len, elapsed_ms);
    buf_free(&obj);
    buf_free(&err);
    return ok;
}
#else
static bool zcc_distcc_share_preproc(const struct plan *pl, bool audit)
{
    (void)pl;
    (void)audit;
    return false;
}

struct zcc_distcc_obs {
    char sock[1];
    size_t preproc_len;
};

static void zcc_distcc_send_local_obs(const struct zcc_distcc_obs *obs,
                                      uint64_t elapsed_ms,
                                      uint32_t active_local)
{
    (void)obs;
    (void)elapsed_ms;
    (void)active_local;
}

static bool zcc_distcc_try_compile(const struct cache *c, const struct plan *pl,
                                   const char *errfile,
                                   struct zcc_distcc_obs *obs_out,
                                   struct distcc_preprocessed *remote)
{
    if (obs_out)
        memset(obs_out, 0, sizeof(*obs_out));
    (void)c;
    (void)pl;
    (void)errfile;
    (void)remote;
    return false;
}
#endif

static bool read_staged(const char *path, struct buf *bytes, mode_t *mode)
{
    struct stat st;
    int fd = result_open(path, &st);
    if (fd < 0)
        return false;
    *mode = st.st_mode & 0777u;
    bool ok = st.st_size > 0 && result_read_buf(fd, bytes, (uint64_t)st.st_size);
    return close(fd) == 0 && ok;
}

static bool install_staged(const struct plan *pl,
                           const struct plan *job)
{
    struct buf bin = { 0 }, dep = { 0 };
    mode_t bin_mode, dep_mode = 0;
    bool ok = read_staged(job->out_path, &bin, &bin_mode) &&
              (!pl->want_dep || read_staged(job->dep_path, &dep, &dep_mode)) &&
              install_outputs(pl, &bin, bin_mode, pl->want_dep ? &dep : NULL, dep_mode);
    buf_free(&bin);
    buf_free(&dep);
    return ok;
}

/* A killed lock owner may leave a compiler running. Give even the separate
 * distcc -E child private destinations. Only the parent installs results. */
static bool stage_outputs(struct plan *job, const struct plan *pl,
                          char *object, char *mf)
{
    job->argv = zcl_calloc((size_t)pl->argc + 5u, sizeof(char *), "zcc staged argv");
    if (!job->argv)
        return false;
    memcpy(job->argv, pl->argv, (size_t)pl->argc * sizeof(char *));
    job->argv[pl->out_idx] = object;
    job->out_path = object;
    if (pl->want_dep) {
        char *dep = mf + 3; /* skip the joined -MF prefix */
        job->dep_path = dep;
        if (pl->dep_idx > pl->dep_inline_idx)
            job->argv[pl->dep_idx] = dep;
        else if (pl->dep_inline_idx >= 0)
            job->argv[pl->dep_inline_idx] = mf;
        else {
            job->argv[job->argc++] = (char *)"-MF";
            job->dep_idx = job->argc;
            job->argv[job->argc++] = dep;
        }
        pp_append_dep_target(pl, job->argv, &job->argc);
        if (!pl->mt_path)
            job->mt_idx = job->argc - 1;
    }
    return true;
}

/* Lock the directory itself as the ownership marker. Serialize creation
 * with scans so a new job is never visible to a sweeper before flock.
 * The compiler inherits the lock across exec so a killed parent cannot
 * expose an active writer to the next sweep. */
static int lock_stage(const char *path)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void remove_stage(int fd, const char *path)
{
    DIR *files = fdopendir(fd);
    if (!files) {
        close(fd);
        return;
    }
    struct dirent *entry;
    while ((entry = readdir(files))) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, ".."))
            (void)unlinkat(fd, entry->d_name, 0);
    }
    (void)rmdir(path);
    closedir(files);
}

static int create_stage(const struct cache *c, char dir[PATH_MAX])
{
    DIR *tmp = opendir(c->tmp);
    if (!tmp)
        return -1;
    int owner = -1;
    if (flock(dirfd(tmp), LOCK_EX) == 0) {
        struct dirent *entry;
        while ((entry = readdir(tmp))) {
            if (strncmp(entry->d_name, "job.", 4) || strlen(entry->d_name) != 10)
                continue;
            snprintf(dir, PATH_MAX, "%.3000s/%.10s", c->tmp, entry->d_name);
            int stale = lock_stage(dir);
            if (stale >= 0)
                remove_stage(stale, dir);
        }
        snprintf(dir, PATH_MAX, "%.3000s/job.XXXXXX", c->tmp);
        if (mkdtemp(dir)) {
            owner = lock_stage(dir);
            if (owner < 0)
                rmdir(dir);
        }
    }
    closedir(tmp);
    return owner;
}

static int run_staged(const struct cache *c, const struct plan *job,
                      const char *errfile, bool audit, bool *offloaded,
                      struct distcc_preprocessed *remote)
{
    struct zcc_distcc_obs obs = { 0 };
    int rc = 0;
    *offloaded = !audit && zcc_distcc_try_compile(c, job, errfile, &obs, remote);
    if (!*offloaded) {
        int64_t t0 = obs.sock[0] ? flight_clock_ms() : -1;
        rc = run_argv(job->argv, NULL, errfile, job->portable_child);
        if (rc == 0 && t0 >= 0 && obs.preproc_len > 0) {
            int64_t t1 = flight_clock_ms();
            if (t1 >= t0)
                zcc_distcc_send_local_obs(&obs, (uint64_t)(t1 - t0), 0u);
        }
    }

    struct buf errbytes = { 0 };
    if (read_file(errfile, &errbytes) && errbytes.len > 0)
        (void)!write(STDERR_FILENO, errbytes.p, errbytes.len);
    buf_free(&errbytes);

    return rc;
}

#define ZCC_CACHE_BYPASS INT_MIN

/* Miss (or audit): run the real compiler, capturing stderr so a later
 * hit can reproduce the warnings the developer would have seen. */
static int zcc_compile_miss(const struct cache *c, const struct plan *pl,
                            const char *ckey,
                            const char *pkey, bool have_pkey, bool audit,
                            struct deps *deps, int flight_fd,
                            struct distcc_preprocessed *remote)
{
    char dir[PATH_MAX], object[PATH_MAX], mf[PATH_MAX], errfile[PATH_MAX];
    struct plan job = *pl;
    int owner = create_stage(c, dir);
    if (owner < 0) {
        logline("BYPASS", "staging unavailable", pl);
        flight_release(flight_fd);
        deps_free(deps);
        return ZCC_CACHE_BYPASS;
    }
    snprintf(object, sizeof object, "%.3020s/result.o", dir);
    snprintf(mf, sizeof mf, "-MF%.3020s/result.d", dir);
    snprintf(errfile, sizeof errfile, "%.3020s/err", dir);
    /* Auxiliary files follow -o. Keep the original argv and serialize direct
     * writes with installs, even if the compiler outlives this process. */
    int direct = -1;
    if (pl->side_outputs) {
        direct = destination_lock(pl->out_path);
        if (direct >= 0)
            (void)fcntl(direct, F_SETFD, 0);
    } else if (!stage_outputs(&job, pl, object, mf)) {
        remove_stage(owner, dir);
        flight_release(flight_fd);
        deps_free(deps);
        return ZCC_CACHE_BYPASS;
    }

    struct buf cached_before = { 0 };
    bool had_cached = audit && !pl->distcc_sock && audit_read_cached(c, ckey, &cached_before);

    bool offloaded;
    int rc = run_staged(c, &job, errfile, audit, &offloaded, remote);
    if (rc == 0 && !pl->side_outputs && !install_staged(pl, &job)) {
        fprintf(stderr, "zcc: cannot install compile outputs for %s\n", pl->out_path);
        rc = 1;
    }
    if (rc == 0) {
        record_compilation(c, pl, &job, errfile, audit, had_cached,
                           &cached_before, ckey, deps, pkey, have_pkey,
                           &flight_fd, offloaded, remote && remote->captured);
    }
    buf_free(&cached_before);
    flight_release(flight_fd);
    deps_free(deps);
    if (direct >= 0)
        close(direct);
    if (!pl->side_outputs)
        free(job.argv);
    remove_stage(owner, dir);
    return rc;
}

static bool zcc_job_scratch(void)
{
    const char *active = getenv("DEVBUILD_ACTIVE");
    const char *marked = getenv("DEVBUILD_Z23_JOB_TMPDIR");
    const char *temp = getenv("TMPDIR");
    return active && strcmp(active, "z23") == 0 && marked && *marked &&
           temp && strcmp(marked, temp) == 0;
}

/* Report the physical path and its digest as two Make words. The scheduler
 * marks only the disposable TMPDIR it supplies for this Z23 job. */
static int zcc_compiler_scratch(int argc)
{
    if (argc != 2)
        return 2;
    if (!zcc_job_scratch())
        return 0;

    static const char dir[] = "build/zcc-compiler-tmp";
    struct stat st;
    if (!mkdir_p(dir) || lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 07777) != 0700 ||
        access(dir, W_OK | X_OK) != 0 || chdir(dir) != 0)
        return 1;
    char path[PATH_MAX];
    static const char allowed[] =
        "/.-_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    if (!getcwd(path, sizeof path) || path[strspn(path, allowed)] != '\0')
        return 1;
    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    char hex[HEXLEN + 1u];
    zcl_sha3_256((const unsigned char *)path, strlen(path), digest);
    hex_of(digest, hex);
    return printf("%s %s\n", path, hex) < 0 ? 1 : 0;
}

/* The invocations that are not a compile: usage, the epoch publisher and the
 * --zcc-* commands. True with their result in `*rc`. */
static bool zcc_special_command(int argc, char **argv, int *rc)
{
    if (argc < 2) {
        fprintf(stderr,
                "usage: zcc <compiler> [args...]\n"
                "       zcc --epoch-object dep|coverage OUTPUT SOURCE ...\n"
                "       zcc --zcc-stats | --zcc-clear | --zcc-trim [MB]\n");
        *rc = 2;
        return true;
    }

    if (strcmp(argv[1], "--zcc-compiler-scratch") == 0) {
        *rc = zcc_compiler_scratch(argc);
        return true;
    }

    if (strcmp(argv[1], "--epoch-object") == 0) {
        *rc = cmd_epoch_object(argc, argv);
        return true;
    }

    if (strncmp(argv[1], "--zcc-", 6) == 0) {
        *rc = zcc_command_dispatch(argc, argv);
        return true;
    }
    return false;
}

/* ZCC_CACHE_BYPASS leaves the caller to run the compiler directly. */
static int zcc_cached_compile(struct cache *c, const struct plan *pl,
                               bool audit, struct distcc_preprocessed *remote)
{
    const bool strict = getenv("ZCC_STRICT") != NULL;

    /* Level 1 (probe): the argv inputs still carry the stat triples they had
     * last time AND every file that compile actually included still does.
     * Level 2 (content): preprocess and hash what the compiler would really
     * see. Level 1 is a shortcut past level 2, never past correctness — it
     * only ever serves a content key that level 2 previously computed. */
    char pkey[HEXLEN + 1u], ckey[HEXLEN + 1u];
    struct deps deps = { 0 };
    bool have_deps = false;
    /* Source compiles recompute the content key. Parsed link-only inputs may
     * still use the probe shortcut. */
    bool have_pkey = probe_for_plan(pl, c->root, strict, pkey);
    bool have_ckey = have_pkey && manifest_verify(c, pkey, ckey);

    if (have_ckey && !audit && serve(c, ckey, pl)) {
        bump(c, "hit");
        logline("HIT", "level 1 (probe manifest)", pl);
        return 0;
    }

    if (!have_ckey || audit) {
        int found = zcc_content_lookup(c, pl, pkey, ckey, have_pkey, audit,
                                       &deps, &have_deps, remote);
        if (found < 0)
            return ZCC_CACHE_BYPASS;
        if (found > 0)
            return 0;
    }

    int flight_fd = -1;
    int staged = zcc_flight_stage(c, pl, pkey, ckey, have_pkey, audit,
                                  &deps, &have_deps, &flight_fd, remote);
    if (staged == 1)
        return 0;
    if (staged == 2)
        return ZCC_CACHE_BYPASS;

    return zcc_compile_miss(c, pl, ckey, pkey, have_pkey, audit,
                            &deps, flight_fd, remote);
}

static int zcc_dispatch_impl(int argc, char **argv, bool replace_on_bypass,
                             const char *diagnostic_output)
{
    int special_rc = 0;
    if (zcc_special_command(argc, argv, &special_rc))
        return special_rc;

    struct cache c;
    char **cc_argv = argv + 1;
    struct plan pl = { 0 };
    plan_build(&pl, argc - 1, cc_argv);
    pl.diagnostic_out_path = diagnostic_output;
    bool disabled = getenv("ZCC_DISABLE") != NULL;

    /* Candidate proof code can write both cache levels. Compile from real
     * inputs until a separately owned verifier supplies an admitted object.
     * The epoch publisher also reaches this guard through nested dispatch. */
    if (getenv("ZCC_VERIFIED") != NULL) {
        logline("MISS", "verified:cache_bypassed", &pl);
        return zcc_run_uncached(&pl, cc_argv, replace_on_bypass);
    }
    if (zcc_bypassed(&c, &pl, disabled))
        return zcc_run_uncached(&pl, cc_argv, replace_on_bypass);

    char ccpath[PATH_MAX];
    if (resolve_cc(pl.argv[0], ccpath))
        pl.portable_child = env_key_mode_for(&pl, ccpath) != ENV_KEY_FULL;

    const bool audit = getenv("ZCC_AUDIT") != NULL;
#if !defined(_WIN32)
    char sock[sizeof(((struct sockaddr_un *)0)->sun_path)];
    if (zcc_distcc_plan_ok(&pl))
        pl.distcc_sock = zcc_distcc_sock(sock, sizeof sock);
#endif
    struct distcc_preprocessed saved = { 0 };
    struct distcc_preprocessed *remote =
        zcc_distcc_share_preproc(&pl, audit) ? &saved : NULL;
    int rc = zcc_cached_compile(&c, &pl, audit, remote);
    distcc_preprocessed_clear(remote);
    if (rc == ZCC_CACHE_BYPASS)
        return zcc_run_uncached(&pl, cc_argv, replace_on_bypass);
    plan_free(&pl);
    return rc;
}

/* Cache planning can stop early on valid uncached compiles. Read their
 * original arguments here too, without changing the cache's parsed plan. */
static bool observe_other_mode(const char *arg)
{
    return arg[0] == '@' || strcmp(arg, "-") == 0 ||
           strcmp(arg, "-fsyntax-only") == 0 || strcmp(arg, "-S") == 0 ||
           strcmp(arg, "-E") == 0 || strcmp(arg, "-M") == 0 || strcmp(arg, "-MM") == 0;
}

static bool observe_operand_option(const char *arg)
{
    static const char *const options[] = {
        "-x", "-Xclang", "-Xpreprocessor", "-Xassembler", "-L", "-D", "-U",
        "-include-pch", "-target", "--target", "-isysroot", "--sysroot",
        "-resource-dir", "-B", "-arch"
    };
    if (epoch_option_has_operand(arg))
        return true;
    for (size_t i = 0; i < sizeof options / sizeof options[0]; i++)
        if (strcmp(arg, options[i]) == 0)
            return true;
    return false;
}

static bool observe_file_operand(const char *arg)
{
    return arg[0] != '-' && is_regular(arg) && !is_link_input(arg);
}

static bool observe_outputs(struct plan *obs, bool want_dep, const char *explicit_dep)
{
    if (strlen(obs->out_path) >= sizeof obs->dep_buf)
        return false;
    plan_resolve_dep_path(obs, want_dep, explicit_dep);
    return obs->dep_path && is_regular(obs->out_path) && is_regular(obs->dep_path);
}

static bool observe_inputs(struct plan *obs, const char **source, bool *keep)
{
    bool compile = false, want_dep = false;
    bool omit_system = false;
    const char *explicit_dep = NULL;
    for (int i = 1; i < obs->argc; i++) {
        const char *arg = obs->argv[i];
        if (observe_other_mode(arg))
            return false;
        omit_system |= strcmp(arg, "-MMD") == 0;
        if (strcmp(arg, "-c") == 0)
            compile = true;
        else if (plan_parse_dep_option(obs, obs->argc, obs->argv, &i,
                                       &want_dep, &explicit_dep))
            continue;
        else if (strcmp(arg, "-o") == 0 && i + 1 < obs->argc)
            obs->out_path = obs->argv[++i];
        else if (observe_operand_option(arg))
            i++;
        else if (observe_file_operand(arg)) {
            if (*source)
                return false;
            *source = arg;
        }
    }
    *keep = !omit_system && epoch_keep_system_deps(obs->argc, obs->argv, 0);
    return compile && *source && obs->out_path &&
           observe_outputs(obs, want_dep, explicit_dep);
}

struct observation_line {
    char bytes[16u * 1024u];
    size_t len;
};

static bool observe_add(struct observation_line *line, const char *s, size_t len)
{
    if (len > sizeof line->bytes - line->len)
        return false;
    memcpy(line->bytes + line->len, s, len);
    line->len += len;
    return true;
}

static bool observe_text(struct observation_line *line, const char *s)
{
    return observe_add(line, s, strlen(s));
}

/* JSON strings are UTF-8. Unrepresentable filesystem bytes drop the record
 * rather than substituting characters in replay arguments. */
static size_t observe_utf8(const unsigned char *s)
{
    unsigned lead = s[0];
    if (lead < 0xc2u || lead > 0xf4u)
        return 0;
    size_t len = lead < 0xe0u ? 2u : (lead < 0xf0u ? 3u : 4u);
    unsigned scalar = lead & (0x7fu >> len);
    for (size_t i = 1; i < len; i++) {
        if ((s[i] & 0xc0u) != 0x80u)
            return 0;
        scalar = (scalar << 6) | (s[i] & 0x3fu);
    }
    static const unsigned minimum[] = { 0, 0, 0x80, 0x800, 0x10000 };
    if (scalar < minimum[len] || scalar > 0x10ffffu ||
        (scalar >= 0xd800u && scalar <= 0xdfffu))
        return 0;
    return len;
}

static bool observe_string(struct observation_line *line, const char *prefix,
                           const char *s)
{
    if (!observe_text(line, prefix) || !observe_add(line, "\"", 1))
        return false;
    for (; *s;) {
        unsigned char byte = (unsigned char)*s;
        char escape[7];
        const char *encoded = s;
        size_t len = 1;
        if (byte < 0x20u) {
            (void)snprintf(escape, sizeof escape, "\\u%04x", (unsigned)byte);
            encoded = escape;
            len = 6;
        } else if (byte == '"' || byte == '\\') {
            escape[0] = '\\';
            escape[1] = *s;
            encoded = escape;
            len = 2;
        } else if (byte >= 0x80u) {
            len = observe_utf8((const unsigned char *)s);
            if (!len)
                return false;
        }
        if (!observe_add(line, encoded, len))
            return false;
        s += encoded == s ? len : 1u;
    }
    return observe_add(line, "\"", 1);
}

static int observe_open(const char *path)
{
    char parent[PATH_MAX];
    const char *leaf = strrchr(path, '/');
    size_t len = (size_t)(leaf - path);
    if (len >= sizeof parent || !leaf[1])
        return -1;
    memcpy(parent, path, len ? len : 1);
    parent[len ? len : 1] = '\0';
    int dir = epoch_open_path_dir(parent);
    if (dir < 0)
        return -1;
    int fd = openat(dir, leaf + 1, O_CREAT | O_WRONLY | O_APPEND |
                    O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    close(dir);
    return fd;
}

static void observe_append(const char *path, const struct observation_line *line)
{
    int fd = observe_open(path);
    if (fd < 0)
        return;
    struct stat st;
    struct sigaction ignore = { .sa_handler = SIG_IGN }, previous;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        sigemptyset(&ignore.sa_mask) == 0 &&
        sigaction(SIGXFSZ, &ignore, &previous) == 0) {
        (void)!write(fd, line->bytes, line->len);
        (void)sigaction(SIGXFSZ, &previous, NULL);
    }
    close(fd);
}

struct observation_publication {
    const char *object;
    const char *depfile;
};

static bool observe_publication(struct observation_line *line,
                                const struct observation_publication *published)
{
    return !published ||
           (observe_string(line, ",\"published_object\":", published->object) &&
            observe_string(line, ",\"published_depfile\":", published->depfile));
}

static void observe_compile(const char *path, const struct plan *obs,
                            const char *source, bool keep,
                            const struct observation_publication *published)
{
    char cwd[PATH_MAX], compiler[PATH_MAX];
    if (!getcwd(cwd, sizeof cwd) || !resolve_cc(obs->argv[0], compiler))
        return;
    struct observation_line line = { 0 };
    if (!observe_string(&line, "{\"schema\":\"zcl.zcc_compile_obs.v1\",\"cwd\":", cwd) ||
        !observe_string(&line, ",\"compiler\":", compiler) ||
        !observe_string(&line, ",\"object\":", obs->out_path) ||
        !observe_string(&line, ",\"depfile\":", obs->dep_path) ||
        !observe_string(&line, ",\"source\":", source) ||
        !observe_publication(&line, published) ||
        !observe_text(&line, keep ? ",\"keep_system_deps\":true,\"argv\":["
                                  : ",\"keep_system_deps\":false,\"argv\":["))
        return;
    for (int i = 0; i < obs->argc; i++)
        if (!observe_string(&line, i ? "," : "", obs->argv[i]))
            return;
    if (observe_text(&line, "]}\n"))
        observe_append(path, &line);
}

static void observe_epoch(int argc, char **argv, const char *output,
                          const char *source, const struct epoch_artifacts *artifacts)
{
    const char *ledger = getenv("ZCC_OBSERVE_LEDGER");
    if (!ledger || ledger[0] != '/')
        return;
    /* Keep the actual staged argv and separately name the files available
     * to harvest after the epoch publisher returns. */
    char depfile[PATH_MAX];
    int n = snprintf(depfile, sizeof depfile, "%s/%s",
                     artifacts->parent_path, artifacts->dep_name);
    if (n < 0 || (size_t)n >= sizeof depfile)
        return;
    struct observation_publication published = { .object = output, .depfile = depfile };
    struct plan obs = { .argc = argc, .argv = argv, .out_path = artifacts->object,
                        .dep_path = artifacts->depfile };
    observe_compile(ledger, &obs, source, artifacts->keep_system_deps, &published);
}

static void observe_direct(const char *ledger, int argc, char **argv)
{
    struct plan obs = { .argc = argc, .argv = argv };
    const char *source = NULL;
    bool keep = false;
    if (observe_inputs(&obs, &source, &keep))
        observe_compile(ledger, &obs, source, keep, NULL);
}

static int zcc_dispatch(int argc, char **argv, bool replace_on_bypass,
                        const char *diagnostic_output)
{
    const char *ledger = getenv("ZCC_OBSERVE_LEDGER");
    if (!ledger || ledger[0] != '/' || argc < 2 || argv[1][0] == '-')
        return zcc_dispatch_impl(argc, argv, replace_on_bypass, diagnostic_output);
    int rc = zcc_dispatch_impl(argc, argv, replace_on_bypass, diagnostic_output);
    if (rc == 0)
        observe_direct(ledger, argc - 1, argv + 1);
    return rc;
}

int main(int argc, char **argv)
{
    return zcc_dispatch(argc, argv, true, NULL);
}
