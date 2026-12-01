/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Toolchain discovery, single-file compile and confined run for the
 * one-file lab. The compile child is confined with Landlock and a seccomp
 * deny-set (no network); the run child additionally has no fork and no
 * writable path outside a fresh private workdir. */
#define _GNU_SOURCE

#include "command/lab.h"

#include "base/safe_alloc.h"
#include "platform/os_proc.h"
#include "util/file_tree_ops.h"
#include "util/path_util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)

static size_t g_compiles;
static size_t g_runs;

size_t lab_compile_count(void)
{
    return g_compiles;
}

size_t lab_run_count(void)
{
    return g_runs;
}

/* ── state directory ────────────────────────────────────────────────── */

static bool lab_base_path(char *out, size_t cap)
{
    const char *over = getenv("Z23_LAB_DIR");
    const char *home = getenv("HOME");
    int n;
    if (over && over[0])
        n = snprintf(out, cap, "%s", over);
    else if (home && home[0])
        n = snprintf(out, cap, "%s/.z23/lab", home);
    else
        return false;
    return n > 0 && (size_t)n < cap;
}

enum lab_err lab_dirs_resolve(struct lab_dirs *d)
{
    memset(d, 0, sizeof(*d));
    if (!lab_base_path(d->base, sizeof(d->base)) ||
        !zcl_path_join(d->cc, sizeof(d->cc), d->base, "cc") ||
        !zcl_path_join(d->run, sizeof(d->run), d->base, "run") ||
        !zcl_path_join(d->receipts, sizeof(d->receipts), d->base, "receipts") ||
        !zcl_path_join(d->zcc, sizeof(d->zcc), d->base, "zcc"))
        return LAB_E_UNSUPPORTED;
    return LAB_OK;
}

static bool lab_ensure_dir(const char *path)
{
    struct stat st;
    if (stat(path, &st) == 0)
        return S_ISDIR(st.st_mode);
    if (errno != ENOENT || !zcl_result_is_ok(zcl_mkdir_p(path, 0700)))
        return false;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/* Prepare only the directory that owns private invocation workdirs. */
enum lab_err lab_dirs_open_run(struct lab_dirs *d)
{
    enum lab_err err = lab_dirs_resolve(d);
    if (err != LAB_OK)
        return err;
    return lab_ensure_dir(d->run) ? LAB_OK : LAB_E_STATE;
}


enum lab_err lab_dirs_open(struct lab_dirs *d)
{
    enum lab_err err = lab_dirs_resolve(d);
    if (err != LAB_OK)
        return err;
    const char *all[] = { d->base, d->cc, d->run, d->receipts, d->zcc };
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++)
        if (!lab_ensure_dir(all[i]))
            return LAB_E_STATE;
    return LAB_OK;
}

/* ── toolchain ──────────────────────────────────────────────────────── */

static bool lab_is_exec_file(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode) &&
           access(path, X_OK) == 0;
}

static bool lab_find_cc(char out[LAB_PATH])
{
    const char *path = getenv("PATH");
    char list[4096], cand[LAB_PATH], resolved[PATH_MAX];
    snprintf(list, sizeof(list), "%s", path && path[0] ? path : "/usr/bin:/bin");
    for (char *save = NULL, *dir = strtok_r(list, ":", &save); dir;
         dir = strtok_r(NULL, ":", &save)) {
        if (dir[0] != '/' || !zcl_path_join(cand, sizeof(cand), dir, "cc"))
            continue;
        /* realpath() may write PATH_MAX bytes: a symlinked cc resolves deeper
         * than its PATH entry. Resolve into a PATH_MAX buffer and keep only a
         * result that fits the caller's LAB_PATH contract; every consumer
         * joins cc into a LAB_PATH buffer, so a longer one is not usable. */
        if (!lab_is_exec_file(cand) || !realpath(cand, resolved))
            continue;
        size_t n = strlen(resolved);
        if (n < LAB_PATH) {
            memcpy(out, resolved, n + 1u);
            return true;
        }
    }
    return false;
}

/* The compile cache ships next to the node binary (build/bin/zcc). */
static void lab_find_zcc(char out[LAB_PATH])
{
    char exe[LAB_PATH], cand[LAB_PATH];
    out[0] = '\0';
    if (!os_proc_exe_path(exe, sizeof(exe)))
        return;
    char *slash = strrchr(exe, '/');
    for (int up = 0; slash && up < 3; up++) {
        *slash = '\0';
        if (zcl_path_join(cand, sizeof(cand), exe, "zcc") && lab_is_exec_file(cand)) {
            snprintf(out, LAB_PATH, "%s", cand);
            return;
        }
        slash = strrchr(exe, '/');
    }
}

static void lab_identity_of(struct lab_hasher *h, const char *tag,
                            const char *path)
{
    struct stat st;
    if (!path[0] || stat(path, &st) != 0) {
        lab_hasher_field(h, tag, "", 0);
        return;
    }
    lab_hasher_field(h, tag, path, strlen(path));
    lab_hasher_u64(h, "size", (uint64_t)st.st_size);
    lab_hasher_u64(h, "mtime_s", (uint64_t)st.st_mtim.tv_sec);
    lab_hasher_u64(h, "mtime_ns", (uint64_t)st.st_mtim.tv_nsec);
}

enum lab_err lab_toolchain_find(struct lab_toolchain *tc)
{
    memset(tc, 0, sizeof(*tc));
    if (!lab_find_cc(tc->cc))
        return LAB_E_NO_COMPILER;
    lab_find_zcc(tc->zcc);
    struct lab_hasher *h = lab_hasher_new("compiler");
    if (!h)
        return LAB_E_STATE;
    lab_identity_of(h, "cc", tc->cc);
    lab_identity_of(h, "zcc", tc->zcc);
    lab_hasher_finish(h, tc->identity);
    return LAB_OK;
}

/* ── source ─────────────────────────────────────────────────────────── */

static enum lab_err lab_read_fd(int fd, struct lab_source *src)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid())
        return LAB_E_BAD_FILE;
    if (st.st_size > LAB_SRC_MAX)
        return LAB_E_TOO_LARGE;
    src->bytes = zcl_malloc((size_t)st.st_size + 1, "lab.source");
    if (!src->bytes)
        return LAB_E_STATE;
    size_t got = 0;
    while (got < (size_t)st.st_size) {
        ssize_t n = read(fd, src->bytes + got, (size_t)st.st_size - got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        got += (size_t)n;
    }
    src->len = got;
    src->bytes[got] = '\0';
    return got == (size_t)st.st_size ? LAB_OK : LAB_E_BAD_FILE;
}

enum lab_err lab_source_load(const char *path, struct lab_source *src)
{
    memset(src, 0, sizeof(*src));
    size_t n = path ? strlen(path) : 0;
    if (n < 3 || n >= LAB_PATH || strcmp(path + n - 2, ".c") != 0)
        return LAB_E_BAD_FILE;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? LAB_E_NOT_FOUND : LAB_E_BAD_FILE;
    enum lab_err err = lab_read_fd(fd, src);
    close(fd);
    snprintf(src->path, sizeof(src->path), "%s", path);
    lab_base_name(path, src->base);
    if (err != LAB_OK)
        lab_source_free(src);
    return err;
}

/* A program that arrived as request text rather than a file: the same bytes
 * lab_source_load would hold, named <inline> in the receipt and inline.c to
 * the compiler, so nothing downstream learns where it came from. The text is
 * a C string, so it cannot carry a NUL; a file can, and the compiler would
 * stop there too. */
enum lab_err lab_source_inline(const char *text, struct lab_source *src)
{
    memset(src, 0, sizeof(*src));
    size_t n = text ? strlen(text) : 0;
    if (n == 0)
        return LAB_E_BAD_FILE;
    if (n > LAB_SRC_MAX)
        return LAB_E_TOO_LARGE;
    src->bytes = zcl_malloc(n + 1, "lab.source");
    if (!src->bytes)
        return LAB_E_STATE;
    memcpy(src->bytes, text, n + 1);
    src->len = n;
    snprintf(src->path, sizeof(src->path), "%s", LAB_SOURCE_INLINE);
    snprintf(src->base, sizeof(src->base), "%s", LAB_SOURCE_INLINE_BASE);
    return LAB_OK;
}

void lab_source_free(struct lab_source *src)
{
    free(src->bytes);
    src->bytes = NULL;
    src->len = 0;
}

/* ── diagnostics ────────────────────────────────────────────────────── */

static bool lab_severity(const char *p, char *sev, const char **rest)
{
    static const struct { const char *text; const char *name; } k[] = {
        { " fatal error: ", "error" }, { " error: ", "error" },
        { " warning: ", "warning" },   { " note: ", "note" },
    };
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        size_t n = strlen(k[i].text);
        if (strncmp(p, k[i].text, n) == 0) {
            snprintf(sev, 8, "%s", k[i].name);
            *rest = p + n;
            return true;
        }
    }
    return false;
}

/* GNU ld source locations carry a section offset instead of a column. */
static bool lab_linker_severity(const char *p, char *sev, const char **rest)
{
    static const char prefix[] = "(.text+0x";
    static const char marker[] = "): undefined reference to ";
    if (strncmp(p, prefix, sizeof(prefix) - 1) != 0)
        return false;
    p += sizeof(prefix) - 1;
    if (!isxdigit((unsigned char)*p))
        return false;
    while (isxdigit((unsigned char)*p))
        p++;
    if (strncmp(p, marker, sizeof(marker) - 1) != 0 || !p[sizeof(marker) - 1])
        return false;
    snprintf(sev, 8, "error");
    *rest = p + 3;
    return true;
}


/* Parse "file:line:col: severity: message" (column optional). */
static bool lab_parse_line(const char *line, size_t len, struct lab_diag *d)
{
    char buf[512];
    snprintf(buf, sizeof(buf), "%.*s", (int)(len < 511 ? len : 511), line);
    const char *p = strchr(buf, ':');
    char *end;
    while (p) {
        long ln = strtol(p + 1, &end, 10);
        if (end == p + 1) {
            p = strchr(p + 1, ':');
            continue;
        }
        long col = 0;
        bool has_col = *end == ':' && end[1] >= '0' && end[1] <= '9';
        if (has_col)
            col = strtol(end + 1, &end, 10);
        const char *msg;
        if (*end == ':' && (lab_severity(end + 1, d->severity, &msg) ||
                            lab_linker_severity(end + 1, d->severity, &msg))) {
            if (has_col && strncmp(end + 1, "(.text+0x", 9) == 0)
                return false;
            d->line = (int)ln;
            d->col = (int)col;
            snprintf(d->message, sizeof(d->message), "%s", msg);
            return true;
        }
        p = strchr(p + 1, ':');
    }
    return false;
}

static void lab_parse_diagnostics(const char *text, struct lab_compile *c)
{
    const char *line = text;
    while (*line && c->n_diag < LAB_DIAG_MAX) {
        const char *nl = strchr(line, '\n');
        size_t len = nl ? (size_t)(nl - line) : strlen(line);
        if (lab_parse_line(line, len, &c->diag[c->n_diag]))
            c->n_diag++;
        line = nl ? nl + 1 : line + len;
    }
}

static void lab_set_tail(const char *text, size_t len, struct lab_compile *c)
{
    size_t from = len > LAB_TAIL_MAX ? len - LAB_TAIL_MAX : 0;
    memcpy(c->tail, text + from, len - from);
    c->tail[len - from] = '\0';
}

/* ── compile ────────────────────────────────────────────────────────── */

static bool lab_write_source(const char *dir, const struct lab_source *src)
{
    char path[LAB_PATH];
    if (!zcl_path_join(path, sizeof(path), dir, src->base))
        return false;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    size_t off = 0;
    while (off < src->len) {
        ssize_t n = write(fd, src->bytes + off, src->len - off);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        off += (size_t)n;
    }
    return close(fd) == 0 && off == src->len;
}

struct lab_cc_args {
    const char *argv[LAB_CC_ARGS_MAX];
    char binary_rel[96];
};

/* zcc, cc, 7 flags, 2 sanitizer flags, -I and its path plus LAB_DEP_LIBS_MAX
 * archives per dependency, source, -o, binary, 2 group markers, -lm and the
 * NULL: 18 + 16 x (2 + 4) = 114 of LAB_CC_ARGS_MAX. */
static_assert(2u + 7u + 2u + LAB_DEP_ITEMS_MAX * (2u + LAB_DEP_LIBS_MAX) +
                  3u + 2u + 1u + 1u <= LAB_CC_ARGS_MAX,
              "the argument table holds every dependency path");

static void lab_cc_argv(const struct lab_toolchain *tc,
                        const struct lab_source *src, bool sanitize,
                        bool release, const struct lab_deps *deps,
                        struct lab_cc_args *a)
{
    size_t n = 0;
    if (tc->zcc[0]) {
        a->argv[n++] = tc->zcc;
        a->argv[n++] = tc->cc;
    } else {
        a->argv[n++] = tc->cc;
    }
    static const char *const flags[2][7] = {
        { "-std=c23", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-pedantic" },
        { "-std=c23", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic",
          "-static-pie" },
    };
    for (size_t i = 0; i < sizeof(flags[0]) / sizeof(flags[0][0]); i++)
        a->argv[n++] = flags[release][i];
    if (sanitize) {
        a->argv[n++] = "-fsanitize=address,undefined";
        a->argv[n++] = "-fno-omit-frame-pointer";
    }
    snprintf(a->binary_rel, sizeof(a->binary_rel), "%s.%ld.bin", src->base,
             (long)getpid());
    /* Every dependency's headers, ahead of the source. */
    size_t n_libs = 0;
    for (size_t i = 0; deps && i < deps->n; i++) {
        if (deps->items[i].include[0]) {
            a->argv[n++] = "-I";
            a->argv[n++] = deps->items[i].include;
        }
        n_libs += deps->items[i].n_libs;
    }
    a->argv[n++] = src->base;
    a->argv[n++] = "-o";
    a->argv[n++] = a->binary_rel;
    /* The archives in one linker group, so a dependency may need a symbol of
     * a package placed before it; then libm. */
    if (n_libs) {
        a->argv[n++] = "-Wl,--start-group";
        for (size_t i = 0; deps && i < deps->n; i++)
            for (size_t j = 0; j < deps->items[i].n_libs; j++)
                a->argv[n++] = deps->items[i].libs[j];
        a->argv[n++] = "-Wl,--end-group";
    }
    a->argv[n++] = "-lm";
    a->argv[n] = NULL;
}

static size_t lab_compile_rules(const struct lab_dirs *d,
                                const struct lab_toolchain *tc, const char *dir,
                                const struct lab_deps *deps,
                                struct os_sandbox_path_rule *r)
{
    size_t n = 0;
    struct stat st;
    r[n++] = (struct os_sandbox_path_rule){ .path = "/usr", .allow_read = true,
                                            .allow_execute = true };
    r[n++] = (struct os_sandbox_path_rule){ .path = "/lib", .allow_read = true,
                                            .allow_execute = true };
    if (stat("/lib64", &st) == 0)
        r[n++] = (struct os_sandbox_path_rule){ .path = "/lib64",
            .allow_read = true, .allow_execute = true };
    r[n++] = (struct os_sandbox_path_rule){ .path = "/etc/ld.so.cache",
                                            .allow_read = true };
    r[n++] = (struct os_sandbox_path_rule){ .path = "/dev/null",
        .allow_read = true, .allow_write = true };
    r[n++] = (struct os_sandbox_path_rule){ .path = dir, .allow_read = true,
        .allow_write = true, .allow_create = true };
    r[n++] = (struct os_sandbox_path_rule){ .path = d->zcc, .allow_read = true,
        .allow_write = true, .allow_create = true };
    if (tc->zcc[0])
        r[n++] = (struct os_sandbox_path_rule){ .path = tc->zcc,
            .allow_read = true, .allow_execute = true };
    /* Each install tree is read for its headers and archives, nothing more. */
    for (size_t i = 0; deps && i < deps->n; i++)
        r[n++] = (struct os_sandbox_path_rule){
            .path = deps->items[i].install_dir, .allow_read = true };
    return n;
}

static void lab_compile_finish(struct lab_proc *p, struct lab_compile *c,
                               const char *dir, const char *binary_rel)
{
    c->unconfined = p->launch == LAB_LAUNCH_UNCONFINED ||
                    p->launch == LAB_LAUNCH_UNSUPPORTED;
    if (p->launch != LAB_LAUNCHED) {
        snprintf(c->detail, sizeof(c->detail), "%s", p->detail);
        return;
    }
    char text[2 * LAB_CAPTURE_MAX + 2];
    int n = snprintf(text, sizeof(text), "%s%s", p->err, p->out);
    size_t len = n > 0 ? (size_t)n : 0;
    lab_set_tail(text, len, c);
    lab_parse_diagnostics(text, c);
    c->ok = !p->timed_out && p->term_signal == 0 && p->exit_code == 0;
    if (p->timed_out)
        snprintf(c->detail, sizeof(c->detail), "compile exceeded %d ms",
                 LAB_COMPILE_TIMEOUT_MS);
    if (c->ok && !zcl_path_join(c->binary, sizeof(c->binary), dir, binary_rel))
        c->ok = false;
}

static void lab_command_text(const struct lab_cc_args *a, char *out, size_t cap)
{
    size_t len = 0;
    out[0] = '\0';
    for (size_t i = 0; a->argv[i] && len < cap; i++) {
        int n = snprintf(out + len, cap - len, "%s%s", i ? " " : "", a->argv[i]);
        len += n > 0 ? (size_t)n : 0;
    }
}

static void lab_compile_once(const struct lab_dirs *d,
                             const struct lab_toolchain *tc,
                             const struct lab_source *src, const char *dir,
                             bool sanitize, bool release,
                             const struct lab_deps *deps, struct lab_compile *c)
{
    struct os_sandbox_path_rule rules[10 + LAB_DEP_ITEMS_MAX];
    struct lab_cc_args args;
    struct lab_proc proc;
    char tmpdir[LAB_PATH + 16], zdir[LAB_PATH + 16];
    snprintf(tmpdir, sizeof(tmpdir), "TMPDIR=%s", dir);
    snprintf(zdir, sizeof(zdir), "ZCC_DIR=%s", d->zcc);
    const char *env[] = { "PATH=/usr/bin:/bin", "LC_ALL=C", tmpdir, zdir,
                          "ZCC_MAX_MB=64", NULL };
    lab_cc_argv(tc, src, sanitize, release, deps, &args);
    struct lab_spawn spawn = {
        .profile = LAB_PROFILE_COMPILE, .confine = lab_sandbox_available(),
        .argv = args.argv, .env = env,
        .cwd = dir, .rules = rules,
        .n_rules = lab_compile_rules(d, tc, dir, deps, rules),
        .timeout_ms = LAB_COMPILE_TIMEOUT_MS,
        .as_bytes = OS_SANDBOX_RLIMIT_KEEP, .fsize_bytes = 256u << 20,
        .nofile = 256,
    };
    memset(c, 0, sizeof(*c));
    lab_command_text(&args, c->command, sizeof(c->command));
    if (!lab_proc_init(&proc)) {
        snprintf(c->detail, sizeof(c->detail), "allocation failed");
        return;
    }
    g_compiles++;
    lab_spawn_run(&spawn, &proc);
    c->wall_us = proc.wall_us;
    lab_compile_finish(&proc, c, dir, args.binary_rel);
    c->sanitized = c->ok && sanitize;
    lab_proc_free(&proc);
}

static bool lab_sanitizer_option(const char *line)
{
    return strstr(line, "-fsanitize") &&
        (strstr(line, "unrecognized command-line option") ||
         strstr(line, "unrecognized argument") || strstr(line, "not supported") ||
         strstr(line, "unsupported option") || strstr(line, "unsupported argument") ||
         strstr(line, "unknown argument") || strstr(line, "unknown option"));
}

static bool lab_sanitizer_runtime(const char *line)
{
    return (strstr(line, "-lasan") || strstr(line, "-lubsan") ||
            strstr(line, "libasan") || strstr(line, "libubsan")) &&
        (strstr(line, "cannot find") || strstr(line, "cannot open") ||
         strstr(line, "not found") || strstr(line, "No such file or directory"));
}

static bool lab_sanitizer_failure_line(const char *line)
{
    struct lab_diag diag;
    if (strstr(line, " | ") || lab_parse_line(line, strlen(line), &diag))
        return false;
    return lab_sanitizer_option(line) || lab_sanitizer_runtime(line);
}

static bool lab_sanitizer_missing(const struct lab_compile *c)
{
    const char *line = c->tail;
    while (*line) {
        const char *end = strchr(line, '\n');
        size_t n = end ? (size_t)(end - line) : strlen(line);
        char text[LAB_TAIL_MAX + 1];
        snprintf(text, sizeof(text), "%.*s", (int)(n < sizeof(text) - 1 ? n : sizeof(text) - 1), line);
        if (lab_sanitizer_failure_line(text))
            return true;
        line = end ? end + 1 : line + n;
    }
    return false;
}


static bool lab_compile_dir(const struct lab_dirs *d, const struct lab_source *src,
                            const char *name, char dir[LAB_PATH],
                            struct lab_compile *out)
{
    memset(out, 0, sizeof(*out));
    if (zcl_path_join(dir, LAB_PATH, d->cc, name) &&
        zcl_result_is_ok(zcl_mkdir_p(dir, 0700)) && lab_write_source(dir, src))
        return true;
    snprintf(out->detail, sizeof(out->detail), "compile directory failed");
    return false;
}

void lab_compile_source(const struct lab_dirs *d, const struct lab_toolchain *tc,
                        const struct lab_source *src, const char *name,
                        bool sanitize, const struct lab_deps *deps,
                        struct lab_compile *out)
{
    char dir[LAB_PATH];
    if (!lab_compile_dir(d, src, name, dir, out))
        return;
    lab_compile_once(d, tc, src, dir, sanitize, false, deps, out);
    if (sanitize && !out->ok && !out->unconfined && lab_sanitizer_missing(out)) {
        lab_compile_once(d, tc, src, dir, false, false, deps, out);
        out->sanitizers_unavailable = out->ok;
    }
}

void lab_compile_release(const struct lab_dirs *d, const struct lab_toolchain *tc,
                         const struct lab_source *src, const char *name,
                         struct lab_compile *out)
{
    char dir[LAB_PATH];
    if (lab_compile_dir(d, src, name, dir, out))
        lab_compile_once(d, tc, src, dir, false, true, NULL, out);
}

void lab_compile_cleanup(const struct lab_dirs *d, const char *name)
{
    char dir[LAB_PATH];
    if (zcl_path_join(dir, sizeof(dir), d->cc, name))
        (void)zcl_tree_remove(dir);
}

/* ── confined run ───────────────────────────────────────────────────── */

static size_t lab_run_rules(const char *workdir, const char *binary,
                            struct os_sandbox_path_rule *r)
{
    size_t n = 0;
    struct stat st;
    const char *libs[] = { "/lib", "/lib64", "/usr/lib" };
    for (size_t i = 0; i < 3; i++)
        if (stat(libs[i], &st) == 0)
            r[n++] = (struct os_sandbox_path_rule){ .path = libs[i],
                .allow_read = true, .allow_execute = true };
    r[n++] = (struct os_sandbox_path_rule){ .path = "/etc/ld.so.cache",
                                            .allow_read = true };
    r[n++] = (struct os_sandbox_path_rule){ .path = binary, .allow_read = true,
                                            .allow_execute = true };
    r[n++] = (struct os_sandbox_path_rule){ .path = workdir, .allow_read = true,
        .allow_write = true, .allow_create = true };
    r[n++] = (struct os_sandbox_path_rule){ .path = OS_SANDBOX_PROC_SELF_PATH,
                                            .allow_read = true };
    r[n++] = (struct os_sandbox_path_rule){ .path = "/dev/null",
        .allow_read = true, .allow_write = true };
    r[n++] = (struct os_sandbox_path_rule){ .path = "/dev/urandom",
                                            .allow_read = true };
    r[n++] = (struct os_sandbox_path_rule){ .path = "/dev/zero",
                                            .allow_read = true };
    return n;
}

static void lab_run_argv(const char *binary, const struct lab_inputs *in,
                         const char **argv)
{
    size_t n = 0;
    argv[n++] = binary;
    for (size_t i = 0; i < in->n_args && i < LAB_ARGS_MAX; i++)
        argv[n++] = in->args[i];
    argv[n] = NULL;
}

void lab_run_binary(const struct lab_dirs *d, const char *binary,
                    bool sanitized, const struct lab_inputs *in,
                    struct lab_proc *out)
{
    char workdir[LAB_PATH], asan[96];
    const char *argv[LAB_ARGS_MAX + 2];
    struct os_sandbox_path_rule rules[12];
    if (!zcl_path_join(workdir, sizeof(workdir), d->run, "XXXXXX") ||
        !mkdtemp(workdir)) {
        out->launch = LAB_LAUNCH_FAILED;
        snprintf(out->detail, sizeof(out->detail), "workdir could not be made");
        return;
    }
    snprintf(asan, sizeof(asan),
             "ASAN_OPTIONS=detect_leaks=0:symbolize=0:hard_rss_limit_mb=%u",
             (unsigned)in->mem_mb);
    const char *env[] = { "LC_ALL=C", asan,
                          "UBSAN_OPTIONS=symbolize=0:print_stacktrace=0", NULL };
    lab_run_argv(binary, in, argv);
    struct lab_spawn spawn = {
        .profile = LAB_PROFILE_RUN, .confine = true, .argv = argv, .env = env,
        .cwd = workdir,
        .rules = rules, .n_rules = lab_run_rules(workdir, binary, rules),
        .stdin_data = in->stdin_data, .stdin_len = in->stdin_len,
        .timeout_ms = in->timeout_ms,
        .as_bytes = sanitized ? OS_SANDBOX_RLIMIT_KEEP
                              : (uint64_t)in->mem_mb << 20,
        .fsize_bytes = 16u << 20, .nofile = 64, .watch_dir = workdir,
        .watch_max_bytes = LAB_WORKDIR_MAX,
    };
    g_runs++;
    lab_spawn_run(&spawn, out);
    (void)zcl_tree_remove(workdir);
}

#endif /* __linux__ */
