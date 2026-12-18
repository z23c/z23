/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: every Commons package builds with its own library sources and
 * passes its own tests/test_<pkg>.c or has a matching local PASS receipt.
 *
 * A package under contexts/commons/packages/ is a self-contained zcode
 * package: include/, src/ sources and tests/test_<pkg>.c. This group compiles
 * each one the way a package consumer would (-Iinclude, strict warnings,
 * nothing from the rest of the tree), runs the resulting binary and fails
 * if any package fails to build or its test exits nonzero. It is the land
 * proof for every package source, header, test and manifest. */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "test/windows_compat.h"
#include "test/test_core.h"

#include "dev/devloop.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#if !defined(_WIN32)
#include "platform/pipe_compat.h"
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <fcntl.h>
#endif

enum { CPT_NAME = 64, CPT_MAX_PKGS = 2048, CPT_MAX_SRC = 16,
       CPT_MAX_ARGV = 160, CPT_ARG = 1024, CPT_MAX_DEPS = 24, CPT_MANIFEST_MAX = 65536,
       CPT_BUILD_MS = 120000, CPT_RUN_MS = 60000 };

static const char k_cpt_root[] = "contexts/commons/packages";
static const char k_cpt_cc[] = "cc";

/* Packages whose test cannot build here, each with the reason. Never let a
 * package pass silently: an entry is printed as SKIP on every run. */
static const struct { const char *name; const char *why; } k_cpt_skip[] = {
    { NULL, NULL },
};

static struct zcl_devloop_process_result g_cpt_res;
static char g_cpt_why[320];

static const char *cpt_skip_reason(const char *pkg)
{
    for (size_t i = 0; k_cpt_skip[i].name; i++)
        if (strcmp(k_cpt_skip[i].name, pkg) == 0)
            return k_cpt_skip[i].why;
    return NULL;
}

#if !defined(_WIN32)
static bool cpt_is_c_file(const char *name)
{
    size_t n = strlen(name);
    return n > 2 && strcmp(name + n - 2, ".c") == 0;
}

static int cpt_name_cmp(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static bool cpt_read_names(DIR *d, bool want_dirs,
                            char names[][CPT_NAME], size_t cap, size_t *n)
{
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(d);
        if (!e) return errno == 0;
        if (e->d_name[0] == '.') continue;
        if (!want_dirs && !cpt_is_c_file(e->d_name)) continue;
        if (strlen(e->d_name) >= CPT_NAME) {
            errno = ENAMETOOLONG;
            return false;
        }
        if (*n == cap) {
            errno = EOVERFLOW;
            return false;
        }
        memcpy(names[*n], e->d_name, strlen(e->d_name) + 1);
        (*n)++;
    }
}

static size_t cpt_discovery_error(const char *dir, int error)
{
    (void)snprintf(g_cpt_why, sizeof g_cpt_why,
                   "discover %.180s: %s", dir, strerror(error));
    return SIZE_MAX;
}
#endif

/* Collect all entries, sorted. SIZE_MAX means discovery was incomplete. */
static size_t cpt_list(const char *dir, bool want_dirs,
                       char names[][CPT_NAME], size_t cap)
{
    size_t n = 0;
#if !defined(_WIN32)
    DIR *d = opendir(dir);
    if (!d) return cpt_discovery_error(dir, errno);
    bool complete = cpt_read_names(d, want_dirs, names, cap, &n);
    int error = complete ? 0 : errno;
    if (closedir(d) != 0 && complete) error = errno;
    if (error) return cpt_discovery_error(dir, error);
    qsort(names, n, CPT_NAME, cpt_name_cmp);
#else
    (void)dir; (void)want_dirs; (void)names; (void)cap;
    (void)snprintf(g_cpt_why, sizeof g_cpt_why,
                   "package discovery unsupported on this platform");
    return SIZE_MAX;
#endif
    return n;
}

static bool cpt_run(const char *cwd, const char *const argv[], int ms,
                    const char *pkg, const char *what)
{
    bool ok = zcl_devloop_process_run(cwd, argv, ms, &g_cpt_res) &&
              !g_cpt_res.timed_out && g_cpt_res.term_signal == 0 &&
              g_cpt_res.exit_code == 0;
    if (!ok) {
        /* One line, so the runner's failure excerpt carries the cause. */
        char first[160];
        size_t k = strcspn(g_cpt_res.output, "\n");
        (void)snprintf(first, sizeof first, "%.*s",
                       (int)(k < sizeof first - 1 ? k : sizeof first - 1),
                       g_cpt_res.output);
        (void)snprintf(g_cpt_why, sizeof g_cpt_why,
                       "%s exit=%d signal=%d: %s", what,
                       g_cpt_res.exit_code, g_cpt_res.term_signal, first);
        (void)pkg;
    }
    return ok;
}

/* The packages `pkg` depends on, transitively, read from the "dependencies"
 * array of each zcode-package.json (a dependency is spelled "name":
 * "<pkg>/<pkg>"). `deps` collects them in discovery order. */
static FILE *cpt_open_manifest(const char *path)
{
#if !defined(_WIN32)
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    FILE *fp = NULL;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) fp = fdopen(fd, "rb");
    if (fp) return fp;
    (void)close(fd);
    errno = EIO;
    return NULL;
#else
    return fopen(path, "rb");
#endif
}

static bool cpt_dep_manifest(const char *root, const char *pkg, char *text, size_t cap)
{
    char path[512];
    (void)snprintf(path, sizeof path, "%s/%s/zcode-package.json",
                   root, pkg);
    text[0] = '\0';
    FILE *fp = cpt_open_manifest(path);
    if (!fp) return errno == ENOENT;
    size_t len = fread(text, 1, cap - 1, fp);
    bool complete = feof(fp) && !ferror(fp);
    text[len] = '\0';
    return fclose(fp) == 0 && complete;
}

static bool cpt_deps(const char *root, const char *pkg,
                     char deps[][CPT_NAME], size_t *nd)
{
    static char text[CPT_MANIFEST_MAX];
    bool complete = cpt_dep_manifest(root, pkg, text, sizeof text);
    const char *p = strstr(text, "\"dependencies\"");
    char found[CPT_MAX_DEPS][CPT_NAME];
    size_t nf = 0;
    while (p && nf < CPT_MAX_DEPS && (p = strstr(p, "\"name\": \"")) != NULL) {
        p += strlen("\"name\": \"");
        size_t k = strcspn(p, "/\"");
        if (k > 0 && k < CPT_NAME) {
            memcpy(found[nf], p, k);
            found[nf++][k] = '\0';
        }
    }
    for (size_t i = 0; i < nf; i++) {
        bool seen = false;
        for (size_t j = 0; j < *nd; j++)
            seen |= strcmp(deps[j], found[i]) == 0;
        if (seen || *nd >= CPT_MAX_DEPS) continue;
        memcpy(deps[*nd], found[i], CPT_NAME);
        (*nd)++;
        if (!cpt_deps(root, found[i], deps, nd)) complete = false;
    }
    return complete;
}

struct cpt_argv {
    const char *v[CPT_MAX_ARGV];
    char pool[CPT_MAX_ARGV][CPT_ARG];
    int n;
    bool bad; /* an argument did not fit: the command is never run */
};

/* An argument that does not fit its slot is refused, never truncated: the
 * output path under a deep checkout is long, and a cut `-o` path would build
 * a binary where the run step does not look (exit 127 on the longest name). */
static void cpt_push(struct cpt_argv *a, const char *s)
{
    if (a->n >= CPT_MAX_ARGV - 1 || strlen(s) >= sizeof a->pool[0]) {
        a->bad = true;
        return;
    }
    (void)snprintf(a->pool[a->n], sizeof a->pool[0], "%s", s);
    a->v[a->n] = a->pool[a->n];
    a->n++;
}

#if !defined(_WIN32)
static bool cpt_dep_obj_path(const char *obj_dir, const char *pkg,
                             const char *src, char out[CPT_ARG])
{
    int n = snprintf(out, CPT_ARG, "%s/%s/%s.o", obj_dir, pkg, src);
    return n > 0 && n < CPT_ARG;
}

static bool cpt_dep_objs_ready(const char *obj_dir, const char *pkg,
                               char srcs[][CPT_NAME], size_t ns)
{
    if (!obj_dir || ns == 0) return false;
    char path[CPT_ARG];
    struct stat st;
    for (size_t i = 0; i < ns; i++) {
        if (!cpt_dep_obj_path(obj_dir, pkg, srcs[i], path) ||
            stat(path, &st) != 0 || !S_ISREG(st.st_mode))
            return false;
    }
    return true;
}
#endif

/* -I and every source file of one package, addressed from the package under
 * test (all packages are siblings). When dep_obj_dir is non-NULL and every
 * source of pkg has a precompiled object under dep_obj_dir/<pkg>/, link those
 * objects instead of recompiling the dependency sources. */
static bool cpt_push_pkg(struct cpt_argv *a, const char *root, const char *pkg,
                         const char *dep_obj_dir)
{
    static char srcs[CPT_MAX_SRC][CPT_NAME];
    char dir[512], arg[CPT_ARG];
    (void)snprintf(arg, sizeof arg, "-I../%s/include", pkg);
    cpt_push(a, arg);
    (void)snprintf(dir, sizeof dir, "%s/%s/src", root, pkg);
    size_t ns = cpt_list(dir, false, srcs, CPT_MAX_SRC);
    if (ns == SIZE_MAX) return false;
#if !defined(_WIN32)
    bool use_objs = cpt_dep_objs_ready(dep_obj_dir, pkg, srcs, ns);
#else
    (void)dep_obj_dir;
#endif
    for (size_t i = 0; i < ns; i++) {
#if !defined(_WIN32)
        if (use_objs) {
            if (!cpt_dep_obj_path(dep_obj_dir, pkg, srcs[i], arg)) {
                a->bad = true;
                return false;
            }
            cpt_push(a, arg);
            continue;
        }
#endif
        (void)snprintf(arg, sizeof arg, "../%s/src/%s", pkg, srcs[i]);
        cpt_push(a, arg);
    }
    return true;
}

/* cc <flags> include and source dirs of the package and its dependencies, its own test. */
static bool cpt_prepare(struct cpt_argv *a, const char *root, const char *pkg,
                        const char *out, char deps[][CPT_NAME], size_t nd,
                        const char *dep_obj_dir)
{
    char arg[160];
    static const char *const flags[] = {
        k_cpt_cc, "-std=c23", "-O1", "-Wall", "-Wextra", "-Werror", "-pedantic",
    };
    a->n = 0;
    a->bad = false;
    for (size_t i = 0; i < sizeof flags / sizeof flags[0]; i++)
        cpt_push(a, flags[i]);
    /* tests/test_zpem.c hands the CLI a stack object on a grow path that must
     * refuse before realloc; GCC -O1 sees the dead realloc call and warns.
     * The refusal is what the test proves, so only zpem drops the warning. */
    if (strcmp(pkg, "zpem") == 0)
        cpt_push(a, "-Wno-free-nonheap-object");
    /* Never skip compiling the package under test's own sources. */
    if (!cpt_push_pkg(a, root, pkg, NULL)) return false;
    for (size_t i = 0; i < nd; i++)
        if (!cpt_push_pkg(a, root, deps[i], dep_obj_dir)) return false;
    (void)snprintf(arg, sizeof arg, "tests/test_%s.c", pkg);
    cpt_push(a, arg);
    cpt_push(a, "-lm");
    cpt_push(a, "-o");
    cpt_push(a, out);
    a->v[a->n] = NULL;
    if (a->bad) {
        (void)snprintf(g_cpt_why, sizeof g_cpt_why,
                       "build argument over %d bytes or more than %d "
                       "arguments for %.60s", CPT_ARG - 1, CPT_MAX_ARGV - 1,
                       pkg);
        return false;
    }
    return true;
}

#if !defined(_WIN32)
#include "test_commons_package_cache.h"
#endif

enum cpt_status { CPT_FAIL, CPT_OK, CPT_SKIP, CPT_MISS };
struct cpt_result {
    enum cpt_status status;
    char why[sizeof g_cpt_why];
#if !defined(_WIN32)
    char probe_key[CPT_CACHE_KEY];
#endif
    bool cached;
};

static struct cpt_result cpt_failure(void)
{
    struct cpt_result result = { .status = CPT_FAIL };
    (void)snprintf(result.why, sizeof result.why, "%s", g_cpt_why);
    return result;
}

static struct cpt_result cpt_one_result(const char *dir, const char *pkg,
                                        const struct cpt_argv *args)
{
    const char *run_argv[] = { args->v[args->n - 1], NULL };
    if (cpt_run(dir, args->v, CPT_BUILD_MS, pkg, "build") &&
        cpt_run(dir, run_argv, CPT_RUN_MS, pkg, "test"))
        return (struct cpt_result){ .status = CPT_OK };
    return cpt_failure();
}

#if !defined(_WIN32)
static char g_cpt_compiler[sizeof g_cpt_res.output];
static struct cpt_cache g_cpt_cache = { .fd = -1, .compiler = g_cpt_compiler };

static void cpt_probe_compiler(const char *root, const char *pkg)
{
    char dir[512];
    const char *argv[] = { k_cpt_cc, "--version", NULL };
    g_cpt_compiler[0] = '\0';
    (void)snprintf(dir, sizeof dir, "%s/%s", root, pkg);
    if (cpt_run(dir, argv, CPT_BUILD_MS, pkg, "compiler identity") &&
        !g_cpt_res.output_truncated && g_cpt_res.output_len < sizeof g_cpt_compiler &&
        strlen(g_cpt_res.output) == g_cpt_res.output_len)
        memcpy(g_cpt_compiler, g_cpt_res.output, g_cpt_res.output_len + 1);
    g_cpt_why[0] = '\0';
}

static bool cpt_probe_key_matches(const char *probe_key, const char *key)
{
    return probe_key && probe_key[0] && strcmp(probe_key, key) == 0;
}

static struct cpt_result cpt_with_cache(const char *root, const char *dir,
                                        const char *pkg, const char *out,
                                        const struct cpt_argv *canonical,
                                        char deps[][CPT_NAME], size_t nd,
                                        const char *dep_obj_dir,
                                        const char *probe_key,
                                        const struct cpt_cache *cache)
{
    static struct cpt_argv build_args;
    char key[CPT_CACHE_KEY], after[CPT_CACHE_KEY];
    char sorted_deps[CPT_MAX_DEPS][CPT_NAME];
    if (nd > 0) memcpy(sorted_deps, deps, nd * CPT_NAME);
    qsort(sorted_deps, nd, CPT_NAME, cpt_name_cmp);
    size_t argc = (size_t)canonical->n - 1; /* exclude only the temporary output path */
    bool has_key = cpt_cache_key(root, pkg, cache->compiler, canonical->v,
                                 argc, sorted_deps, nd, key);
    if (has_key && cpt_cache_hit(cache, pkg, key))
        return (struct cpt_result){ .status = CPT_OK, .cached = true };
    const struct cpt_argv *run_args = canonical;
    if (has_key && dep_obj_dir && cpt_probe_key_matches(probe_key, key) &&
        cpt_prepare(&build_args, root, pkg, out, deps, nd, dep_obj_dir))
        run_args = &build_args;
    struct cpt_result result = cpt_one_result(dir, pkg, run_args);
    if (has_key && result.status == CPT_OK &&
        cpt_cache_key(root, pkg, cache->compiler, canonical->v,
                      argc, sorted_deps, nd, after) &&
        strcmp(key, after) == 0)
        cpt_cache_store_pass(cache, pkg, key);
    return result;
}

static struct cpt_result cpt_cache_check_only(const char *pkg, const char *tmp)
{
    static struct cpt_argv args;
    char deps[CPT_MAX_DEPS][CPT_NAME];
    char out[640], key[CPT_CACHE_KEY];
    if (cpt_skip_reason(pkg)) return (struct cpt_result){ .status = CPT_SKIP };
    (void)snprintf(out, sizeof out, "%s/%s.bin", tmp, pkg);
    size_t nd = 0;
    if (!cpt_deps(k_cpt_root, pkg, deps, &nd) ||
        !cpt_prepare(&args, k_cpt_root, pkg, out, deps, nd, NULL))
        return (struct cpt_result){ .status = CPT_MISS };
    qsort(deps, nd, CPT_NAME, cpt_name_cmp);
    size_t argc = (size_t)args.n - 1;
    struct cpt_result miss = { .status = CPT_MISS };
    if (cpt_cache_key(k_cpt_root, pkg, g_cpt_cache.compiler, args.v, argc,
                      deps, nd, key)) {
        if (cpt_cache_hit(&g_cpt_cache, pkg, key))
            return (struct cpt_result){ .status = CPT_OK, .cached = true };
        memcpy(miss.probe_key, key, sizeof miss.probe_key);
    }
    return miss;
}
#endif

static struct cpt_result cpt_package_result(const char *pkg, const char *tmp,
                                            const char *dep_obj_dir,
                                            const char *probe_key)
{
    static struct cpt_argv args;
    char deps[CPT_MAX_DEPS][CPT_NAME];
    char dir[512], out[640];
    if (cpt_skip_reason(pkg)) return (struct cpt_result){ .status = CPT_SKIP };
    (void)snprintf(dir, sizeof dir, "%s/%s", k_cpt_root, pkg);
    (void)snprintf(out, sizeof out, "%s/%s.bin", tmp, pkg);
    size_t nd = 0;
    bool deps_read = cpt_deps(k_cpt_root, pkg, deps, &nd);
    if (!cpt_prepare(&args, k_cpt_root, pkg, out, deps, nd, NULL))
        return cpt_failure();
#if !defined(_WIN32)
    if (deps_read && g_cpt_cache.fd >= 0 && g_cpt_compiler[0] != '\0')
        return cpt_with_cache(k_cpt_root, dir, pkg, out, &args, deps, nd,
                              dep_obj_dir, probe_key, &g_cpt_cache);
    if (dep_obj_dir && !cpt_prepare(&args, k_cpt_root, pkg, out, deps, nd, dep_obj_dir))
        return cpt_failure();
#else
    (void)deps_read;
    (void)dep_obj_dir;
    (void)probe_key;
#endif
    return cpt_one_result(dir, pkg, &args);
}

#if !defined(_WIN32)
enum { CPT_MAX_JOBS = 16 };

static int cpt_jobs(const char *value, long cpus)
{
    if (value && *value && value[strspn(value, "0123456789")] == '\0') {
        long jobs = strtol(value, NULL, 10);
        if (jobs >= 1 && jobs <= CPT_MAX_JOBS) return (int)jobs;
    }
    if (cpus < 4) return 2;
    return cpus >= 16 ? 8 : (int)(cpus / 2);
}

static int cpt_jobs_selftest(void)
{
    int failures = 0;
    TEST("commons package limits and worker selection") {
        ASSERT(CPT_MAX_PKGS >= 2048);
        ASSERT(cpt_jobs(NULL, -1) == 2);
        ASSERT(cpt_jobs("", 32) == 8);
        ASSERT(cpt_jobs("1", 32) == 1);
        ASSERT(cpt_jobs("16", 2) == 16);
        ASSERT(cpt_jobs("0", 11) == 5);
        ASSERT(cpt_jobs("17", 11) == 5);
        ASSERT(cpt_jobs("4x", 11) == 5);
        ASSERT(cpt_jobs("-1", 11) == 5);
        PASS();
    } _test_next:;
    return failures;
}

struct cpt_worker {
    pid_t pid;
    size_t index;
};

struct cpt_run_opts {
    const char *tmp;
    const char *dep_obj_dir;
    bool cache_only;
    bool only_misses;
};

enum { CPT_MAX_OBJ_UNITS = 4096 };

struct cpt_obj_unit {
    char pkg[CPT_NAME];
    char src[CPT_NAME];
};

static bool cpt_valid_pkg_name(const char *pkg)
{
    return pkg[0] != '\0' && pkg[0] != '.' &&
           pkg[strspn(pkg, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")] == '\0';
}

static bool cpt_prepare_obj(struct cpt_argv *a, const char *pkg, const char *src,
                            const char *out_tmp, char deps[][CPT_NAME], size_t nd)
{
    char arg[160];
    static const char *const flags[] = {
        k_cpt_cc, "-std=c23", "-O1", "-Wall", "-Wextra", "-Werror", "-pedantic",
    };
    a->n = 0;
    a->bad = false;
    for (size_t i = 0; i < sizeof flags / sizeof flags[0]; i++)
        cpt_push(a, flags[i]);
    (void)snprintf(arg, sizeof arg, "-I../%s/include", pkg);
    cpt_push(a, arg);
    for (size_t i = 0; i < nd; i++) {
        (void)snprintf(arg, sizeof arg, "-I../%s/include", deps[i]);
        cpt_push(a, arg);
    }
    cpt_push(a, "-c");
    (void)snprintf(arg, sizeof arg, "../%s/src/%s", pkg, src);
    cpt_push(a, arg);
    cpt_push(a, "-o");
    cpt_push(a, out_tmp);
    a->v[a->n] = NULL;
    return !a->bad;
}

static bool cpt_obj_paths(const char *root, const char *obj_dir, const char *pkg,
                          const char *src, char dir[512], char obj[CPT_ARG],
                          char tmp_obj[CPT_ARG])
{
    int dn = snprintf(dir, 512, "%s/%s", root, pkg);
    int tn = snprintf(tmp_obj, CPT_ARG, "%s/%s/%s.tmp", obj_dir, pkg, src);
    return dn > 0 && dn < 512 && tn > 0 && tn < CPT_ARG &&
           cpt_dep_obj_path(obj_dir, pkg, src, obj);
}

static bool cpt_precompile_one(const char *root, const char *pkg,
                               const char *src, const char *obj_dir)
{
    static struct cpt_argv args;
    char deps[CPT_MAX_DEPS][CPT_NAME];
    char dir[512], obj[CPT_ARG], tmp_obj[CPT_ARG];
    if (!cpt_obj_paths(root, obj_dir, pkg, src, dir, obj, tmp_obj))
        return false;
    size_t nd = 0;
    if (!cpt_deps(root, pkg, deps, &nd) ||
        !cpt_prepare_obj(&args, pkg, src, tmp_obj, deps, nd))
        return false;
    bool ok = zcl_devloop_process_run(dir, args.v, CPT_BUILD_MS, &g_cpt_res) &&
              !g_cpt_res.timed_out && g_cpt_res.term_signal == 0 &&
              g_cpt_res.exit_code == 0;
    if (ok && rename(tmp_obj, obj) == 0) return true;
    (void)unlink(tmp_obj);
    return false;
}

static void cpt_precompile_parallel(const char *root,
                                    const struct cpt_obj_unit *units,
                                    size_t n_units, const char *obj_dir,
                                    int jobs)
{
    int active = 0;
    size_t next = 0;
    while (next < n_units || active > 0) {
        while (next < n_units && active < jobs) {
            pid_t pid = fork();
            if (pid == 0) {
                (void)cpt_precompile_one(root, units[next].pkg, units[next].src, obj_dir);
                _exit(0);
            }
            if (pid > 0) active++;
            next++;
        }
        if (active == 0) break;
        int status;
        pid_t done = waitpid(-1, &status, 0);
        if (done > 0) active--;
        else if (done < 0 && errno != EINTR) break;
    }
}

static void cpt_count_dep(char names[][CPT_NAME], size_t counts[], size_t *n_deps,
                          const char *dep)
{
    for (size_t i = 0; i < *n_deps; i++) {
        if (strcmp(names[i], dep) == 0) {
            counts[i]++;
            return;
        }
    }
    if (*n_deps < CPT_MAX_PKGS) {
        memcpy(names[*n_deps], dep, CPT_NAME);
        counts[*n_deps] = 1;
        (*n_deps)++;
    }
}

static size_t cpt_collect_dep_counts(const char *root, char pkgs[][CPT_NAME],
                                     const struct cpt_result results[], size_t n,
                                     char dep_names[][CPT_NAME], size_t dep_counts[])
{
    char deps[CPT_MAX_DEPS][CPT_NAME];
    size_t n_deps = 0;
    for (size_t i = 0; i < n; i++) {
        if (results && results[i].status != CPT_MISS) continue;
        if (cpt_skip_reason(pkgs[i])) continue;
        size_t nd = 0;
        if (!cpt_deps(root, pkgs[i], deps, &nd)) continue;
        for (size_t j = 0; j < nd; j++)
            cpt_count_dep(dep_names, dep_counts, &n_deps, deps[j]);
    }
    return n_deps;
}

static size_t cpt_collect_obj_units(const char *root, const char *obj_dir,
                                    char dep_names[][CPT_NAME],
                                    const size_t dep_counts[], size_t n_deps,
                                    struct cpt_obj_unit units[], size_t cap)
{
    static char srcs[CPT_MAX_SRC][CPT_NAME];
    char dir[512], out_dir[CPT_ARG];
    size_t nu = 0;
    for (size_t i = 0; i < n_deps; i++) {
        if (dep_counts[i] < 2 || !cpt_valid_pkg_name(dep_names[i])) continue;
        int dn = snprintf(dir, sizeof dir, "%s/%s/src", root, dep_names[i]);
        if (dn <= 0 || (size_t)dn >= sizeof dir) continue;
        size_t ns = cpt_list(dir, false, srcs, CPT_MAX_SRC);
        if (ns == 0 || ns == SIZE_MAX || ns > cap - nu) continue;
        int n = snprintf(out_dir, sizeof out_dir, "%s/%s", obj_dir, dep_names[i]);
        if (n <= 0 || (size_t)n >= sizeof out_dir) continue;
        if (mkdir(out_dir, 0700) != 0 && errno != EEXIST) continue;
        for (size_t j = 0; j < ns; j++) {
            memcpy(units[nu].pkg, dep_names[i], CPT_NAME);
            memcpy(units[nu].src, srcs[j], CPT_NAME);
            nu++;
        }
    }
    g_cpt_why[0] = '\0';
    return nu;
}

static bool cpt_precompile_shared_deps(const char *root, char pkgs[][CPT_NAME],
                                       const struct cpt_result results[], size_t n,
                                       const char *tmp, int jobs,
                                       char obj_dir[CPT_ARG])
{
    static char dep_names[CPT_MAX_PKGS][CPT_NAME];
    static size_t dep_counts[CPT_MAX_PKGS];
    static struct cpt_obj_unit units[CPT_MAX_OBJ_UNITS];
    int dn = snprintf(obj_dir, CPT_ARG, "%s/dep_objs", tmp);
    if (dn <= 0 || dn >= CPT_ARG) return false;
    size_t n_deps = cpt_collect_dep_counts(root, pkgs, results, n, dep_names, dep_counts);
    if (n_deps == 0) return false;
    if (mkdir(obj_dir, 0700) != 0 && errno != EEXIST) return false;
    size_t nu = cpt_collect_obj_units(root, obj_dir, dep_names, dep_counts, n_deps,
                                      units, CPT_MAX_OBJ_UNITS);
    if (nu == 0) return false;
    if (jobs > 1) {
        cpt_precompile_parallel(root, units, nu, obj_dir, jobs);
    } else {
        for (size_t i = 0; i < nu; i++)
            (void)cpt_precompile_one(root, units[i].pkg, units[i].src, obj_dir);
    }
    return true;
}

/* One atomic record fits even the POSIX minimum pipe capacity. Only the
 * parent prints, after placing each result back in discovery order. */
static_assert(sizeof(struct cpt_result) <= 512);

static struct cpt_result cpt_run_one_pkg(const char *pkg, const char *probe_key,
                                         const struct cpt_run_opts *opts)
{
    if (opts->cache_only) return cpt_cache_check_only(pkg, opts->tmp);
    return cpt_package_result(pkg, opts->tmp, opts->dep_obj_dir, probe_key);
}

static bool cpt_start(struct cpt_worker *worker, struct pollfd *fd,
                      size_t index, const char *pkg, const char *probe_key,
                      const struct cpt_run_opts *opts)
{
    int ends[2];
    if (platform_pipe_cloexec_nonblock(ends) != 0) return false;
    pid_t pid = fork();
    if (pid == 0) {
        close(ends[0]);
        struct cpt_result result = cpt_run_one_pkg(pkg, probe_key, opts);
        ssize_t sent;
        do { sent = write(ends[1], &result, sizeof result); }
        while (sent < 0 && errno == EINTR);
        _exit(sent == sizeof result ? 0 : 1);
    }
    close(ends[1]);
    if (pid < 0) {
        close(ends[0]);
        return false;
    }
    *worker = (struct cpt_worker){ pid, index };
    *fd = (struct pollfd){ .fd = ends[0], .events = POLLIN };
    return true;
}

static struct cpt_result cpt_collect(pid_t pid, int fd)
{
    int status;
    pid_t got;
    do { got = waitpid(pid, &status, 0); } while (got < 0 && errno == EINTR);
    struct cpt_result result;
    ssize_t bytes;
    do { bytes = read(fd, &result, sizeof result); }
    while (bytes < 0 && errno == EINTR);
    close(fd);
    if (got != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        bytes != sizeof result)
        return (struct cpt_result){ .status = CPT_FAIL, .why = "worker failed to return a result" };
    return result;
}

static void cpt_reap_ready(struct cpt_worker workers[], struct pollfd fds[],
                           int *active, int ready, struct cpt_result results[])
{
    /* On poll error, reap the whole batch synchronously. */
    for (int i = *active - 1; i >= 0; i--) {
        if (ready > 0 && !fds[i].revents) continue;
        results[workers[i].index] = cpt_collect(workers[i].pid, fds[i].fd);
        (*active)--;
        workers[i] = workers[*active];
        fds[i] = fds[*active];
    }
}

static void cpt_parallel(char pkgs[][CPT_NAME], size_t n, int jobs,
                         const struct cpt_run_opts *opts,
                         struct cpt_result results[])
{
    struct cpt_worker workers[CPT_MAX_JOBS];
    struct pollfd fds[CPT_MAX_JOBS];
    int active = 0;
    size_t next = 0;
    while (next < n || active) {
        while (next < n && active < jobs) {
            if (opts->only_misses && results[next].status != CPT_MISS) {
                next++;
                continue;
            }
            const char *probe_key = opts->only_misses ? results[next].probe_key : NULL;
            if (cpt_start(&workers[active], &fds[active], next, pkgs[next], probe_key, opts))
                active++;
            else
                results[next] = (struct cpt_result){ .status = CPT_FAIL, .why = "cannot start worker" };
            next++;
        }
        if (!active) break;
        int ready = poll(fds, active, -1);
        if (ready < 0 && errno == EINTR) continue;
        cpt_reap_ready(workers, fds, &active, ready, results);
    }
}
static bool cpt_fixture_source(const char *dir, const char *name,
                                char *path, size_t cap)
{
    int n = snprintf(path, cap, "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= cap) return false;
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    bool ok = fputs("#error source must not be silently omitted\n", fp) >= 0;
    if (fclose(fp) != 0) ok = false;
    return ok;
}

static int cpt_discovery_selftest(void)
{
    int failures = 0;
    char dir[512], path[640], names[3][CPT_NAME];
    char long_name[CPT_NAME + 1];
    if (!test_mkdtemp(dir, sizeof dir, "commons_discovery")) return 1;
    TEST("commons discovery: complete lists or an explicit failure") {
        ASSERT(cpt_list(dir, false, names, 3) == 0);
        ASSERT(cpt_fixture_source(dir, "b.c", path, sizeof path));
        ASSERT(cpt_fixture_source(dir, "a.c", path, sizeof path));
        ASSERT(cpt_list(dir, false, names, 2) == 2);
        ASSERT(strcmp(names[0], "a.c") == 0);
        ASSERT(strcmp(names[1], "b.c") == 0);
        ASSERT(cpt_list(dir, false, names, 1) == SIZE_MAX);
        ASSERT(strstr(g_cpt_why, "discover") != NULL);
        ASSERT(cpt_list(path, false, names, 3) == SIZE_MAX);
        memset(long_name, 'x', sizeof long_name);
        memcpy(long_name + CPT_NAME - 2, ".c", 3);
        ASSERT(cpt_fixture_source(dir, long_name, path, sizeof path));
        ASSERT(cpt_list(dir, false, names, 3) == SIZE_MAX);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    if (cpt_list(dir, false, names, 3) != SIZE_MAX) failures++;
    g_cpt_why[0] = '\0';
    return failures;
}

static bool cpt_cache_fixture_file(const char *root, const char *relative,
                                   const char *text)
{
    char path[CPT_ARG];
    int n = snprintf(path, sizeof path, "%s/%s", root, relative);
    if (n <= 0 || (size_t)n >= sizeof path) return false;
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    bool ok = fputs(text, fp) >= 0;
    return fclose(fp) == 0 && ok;
}

static bool cpt_cache_fixture(const char *root)
{
    char path[CPT_ARG];
    (void)snprintf(path, sizeof path, "%s/pkg/src", root);
    if (!cpt_cache_mkdirs(path)) return false;
    (void)snprintf(path, sizeof path, "%s/pkg/tests", root);
    if (!cpt_cache_mkdirs(path)) return false;
    (void)snprintf(path, sizeof path, "%s/middle/src", root);
    if (!cpt_cache_mkdirs(path)) return false;
    (void)snprintf(path, sizeof path, "%s/leaf/src", root);
    if (!cpt_cache_mkdirs(path)) return false;
    return cpt_cache_fixture_file(root, "pkg/zcode-package.json",
                                  "{\"dependencies\":[{\"name\": \"middle/middle\"}]}") &&
           cpt_cache_fixture_file(root, "middle/zcode-package.json",
                                  "{\"dependencies\":[{\"name\": \"leaf/leaf\"}]}") &&
           cpt_cache_fixture_file(root, "pkg/tests/test_pkg.c",
                                  "int main(void) { return 1; }\n") &&
           cpt_cache_fixture_file(root, "leaf/settings.h", "#define FIXTURE 1\n");
}

static bool cpt_cache_fixture_receipts(const struct cpt_cache *cache, const char *root,
                                       const char *key)
{
    char path[CPT_ARG], relative[128], body[CPT_CACHE_BODY];
    (void)snprintf(relative, sizeof relative, "receipts/%.2s/%s.pass", key, key);
    (void)snprintf(path, sizeof path, "%s/%s", root, relative);
    const char *other_key = "0000000000000000000000000000000000000000000000000000000000000000";
    if (!cpt_cache_fixture_file(root, relative, CPT_CACHE_DOMAIN "\n") ||
        cpt_cache_hit(cache, "pkg", key)) return false;
    (void)cpt_cache_receipt(body, "wrong", key);
    if (!cpt_cache_fixture_file(root, relative, body) ||
        cpt_cache_hit(cache, "pkg", key)) return false;
    (void)cpt_cache_receipt(body, "pkg", other_key);
    if (!cpt_cache_fixture_file(root, relative, body) ||
        cpt_cache_hit(cache, "pkg", key)) return false;
    (void)cpt_cache_receipt(body, "pkg", key);
    body[0] = '!';
    if (!cpt_cache_fixture_file(root, relative, body) ||
        cpt_cache_hit(cache, "pkg", key)) return false;
    (void)cpt_cache_receipt(body, "pkg", key);
    char valid[CPT_ARG];
    (void)snprintf(valid, sizeof valid, "%s/valid.pass", root);
    return unlink(path) == 0 && cpt_cache_fixture_file(root, "valid.pass", body) &&
           chmod(valid, 0600) == 0 &&
           symlink("../../valid.pass", path) == 0 && !cpt_cache_hit(cache, "pkg", key);
}

static bool cpt_cache_fixture_open_matches(bool expected_open)
{
    int fd = cpt_cache_open();
    if (fd >= 0) (void)close(fd);
    return expected_open ? fd >= 0 : fd == -1;
}

static bool cpt_cache_fixture_proof_modes(const char *receipts)
{
    char path[] = "PATH=/usr/bin:/bin";
    char dir[CPT_ARG];
    int n = snprintf(dir, sizeof dir, "ZCL_COMMONS_PROOF_CACHE_DIR=%s", receipts);
    if (n < 0 || (size_t)n >= sizeof dir) return false;
    char stress[] = "ZCL_STRESS_TESTS=1", rootless[] = "ZCL_DEV_PROOF_ROOTLESS=1";
    char disabled[] = "ZCL_COMMONS_PROOF_CACHE=0";
    char *enabled_env[] = { path, dir, NULL };
    char *disabled_env[] = { path, dir, disabled, NULL };
    char *stress_env[] = { path, dir, stress, NULL };
    char *rootless_env[] = { path, dir, rootless, NULL };
    char **saved = environ;
    environ = enabled_env;
    bool enabled = cpt_cache_fixture_open_matches(true);
    environ = disabled_env;
    bool switch_disabled = cpt_cache_fixture_open_matches(false);
    environ = stress_env;
    bool stress_disabled = cpt_cache_fixture_open_matches(false);
    environ = rootless_env;
    bool rootless_disabled = cpt_cache_fixture_open_matches(false);
    environ = saved;
    return enabled && switch_disabled && stress_disabled && rootless_disabled;
}

static bool cpt_cache_fixture_miss(const char *root, const struct cpt_cache *cache,
                                   const char *key, const char *compiler, const char *flag,
                                   char deps[][CPT_NAME], size_t nd)
{
    char next[CPT_CACHE_KEY];
    const char *args[] = { flag };
    return cpt_cache_key(root, "pkg", compiler, args, 1, deps, nd, next) &&
           strcmp(key, next) != 0 && !cpt_cache_hit(cache, "pkg", next);
}

static bool cpt_cache_fixture_key_misses(const char *root, const struct cpt_cache *cache,
                                        const char *key, char deps[][CPT_NAME], size_t nd)
{
    char next[CPT_CACHE_KEY], path[CPT_ARG];
    const char *args[] = { "-O1" };
    if (!cpt_cache_fixture_file(root, "pkg/tests/test_pkg.c",
                                "int main(void) { return 2; }\n") ||
        !cpt_cache_fixture_miss(root, cache, key, cache->compiler, "-O1", deps, nd))
        return false;
    if (!cpt_cache_fixture_file(root, "pkg/tests/test_pkg.c",
                                "int main(void) { return 1; }\n") ||
        !cpt_cache_fixture_file(root, "leaf/settings.h", "#define FIXTURE 2\n") ||
        !cpt_cache_fixture_miss(root, cache, key, cache->compiler, "-O1", deps, nd))
        return false;
    if (!cpt_cache_fixture_file(root, "leaf/settings.h", "#define FIXTURE 1\n") ||
        !cpt_cache_fixture_miss(root, cache, key, "other cc", "-O1", deps, nd) ||
        !cpt_cache_fixture_miss(root, cache, key, cache->compiler, "-O2", deps, nd))
        return false;
    (void)snprintf(path, sizeof path, "%s/leaf/link.h", root);
    return symlink("settings.h", path) == 0 &&
           !cpt_cache_key(root, "pkg", cache->compiler, args, 1, deps, nd, next) &&
           unlink(path) == 0;
}

static bool cpt_cache_fixture_locale_open(const char *receipts)
{
    char path[] = "PATH=/usr/bin:/bin";
    char dir[CPT_ARG];
    int n = snprintf(dir, sizeof dir, "ZCL_COMMONS_PROOF_CACHE_DIR=%s", receipts);
    if (n < 0 || (size_t)n >= sizeof dir) return false;
    char lang_c[] = "LANG=C", lang_utf8[] = "LANG=en_US.UTF-8";
    char lang_bad[] = "LANG=invalid_locale_z23_999";
    char lc_all_c[] = "LC_ALL=C", lc_num_bad[] = "LC_NUMERIC=invalid_locale_z23_999";
    char *c_env[] = { path, dir, lang_c, NULL };
    char *utf8_env[] = { path, dir, lang_utf8, NULL };
    char *bad_env[] = { path, dir, lang_bad, NULL };
    char *mixed_bad_env[] = { path, dir, lc_all_c, lc_num_bad, NULL };
    char **saved = environ;
    environ = c_env;
    bool ok = cpt_cache_fixture_open_matches(true);
    if (ok && cpt_cache_valid_locale("en_US.UTF-8")) {
        environ = utf8_env;
        ok = cpt_cache_fixture_open_matches(true);
    }
    environ = bad_env;
    ok = ok && cpt_cache_fixture_open_matches(false);
    environ = mixed_bad_env;
    ok = ok && cpt_cache_fixture_open_matches(false);
    environ = saved;
    return ok;
}

static bool cpt_cache_fixture_locale_keys(const char *root, const struct cpt_cache *cache,
                                          const char *base_key, char deps[][CPT_NAME],
                                          size_t nd)
{
    char key_utf8[CPT_CACHE_KEY], key_c[CPT_CACHE_KEY];
    const char *args[] = { "-O1" };
    char process[] = "ZCL_DEVLOOP_TEST_PROCESS=1";
    char lang_utf8[] = "LANG=en_US.UTF-8", lang_c[] = "LANG=C";
    char *utf8_env[] = { process, lang_utf8, NULL };
    char *c_env[] = { process, lang_c, NULL };
    char **saved = environ;
    environ = utf8_env;
    bool ok = cpt_cache_key(root, "pkg", cache->compiler, args, 1, deps, nd, key_utf8) &&
              strcmp(key_utf8, base_key) != 0 && !cpt_cache_hit(cache, "pkg", key_utf8);
    if (ok) {
        cpt_cache_store_pass(cache, "pkg", key_utf8);
        ok = cpt_cache_hit(cache, "pkg", key_utf8);
    }
    environ = c_env;
    ok = ok && cpt_cache_key(root, "pkg", cache->compiler, args, 1, deps, nd, key_c) &&
         strcmp(key_c, base_key) != 0 && strcmp(key_c, key_utf8) != 0 &&
         !cpt_cache_hit(cache, "pkg", key_c);
    if (ok) {
        cpt_cache_store_pass(cache, "pkg", key_c);
        ok = cpt_cache_hit(cache, "pkg", key_c);
    }
    environ = saved;
    return ok;
}

static bool cpt_cache_fixture_harness_env(const char *root, const struct cpt_cache *cache,
                                          const char *base_key, char deps[][CPT_NAME],
                                          size_t nd)
{
    char key_a[CPT_CACHE_KEY], key_b[CPT_CACHE_KEY], path[CPT_ARG];
    const char *args[] = { "-O1" };
    char process[] = "ZCL_DEVLOOP_TEST_PROCESS=1";
    char sys_path[] = "PATH=/usr/bin:/bin";
    char tmproot_a[] = "ZCL_TEST_TMPROOT=/dev/shm/zcl-test-tmp-1001";
    char tmproot_b[] = "ZCL_TEST_TMPROOT=/dev/shm/zcl-test-tmp-2002";
    char active_a[] = "ZCL_TEST_TMPFS_ACTIVE=/dev/shm/zcl-test-tmp-1001";
    char active_b[] = "ZCL_TEST_TMPFS_ACTIVE=/dev/shm/zcl-test-tmp-2002";
    char scratch[] = "ZCL_TEST_DISK_SCRATCH_ROOT=/var/cache/z23-scratch";
    char rel_scratch[] = "ZCL_TEST_DISK_SCRATCH_ROOT=relative/scratch";
    char home[] = "HOME=/dev/shm/ephemeral-home";
    char *env_a[] = { process, tmproot_a, active_a, scratch, home, NULL };
    char *env_b[] = { process, tmproot_b, active_b, scratch, home, NULL };
    char *env_rel[] = { process, sys_path, rel_scratch, home, NULL };
    char **saved = environ;
    environ = env_a;
    bool ok = cpt_cache_path(path) &&
              strcmp(path, "/var/cache/z23-scratch/commons-pkg-proof-v1") == 0 &&
              cpt_cache_key(root, "pkg", cache->compiler, args, 1, deps, nd, key_a) &&
              strcmp(key_a, base_key) == 0;
    environ = env_b;
    ok = ok && cpt_cache_key(root, "pkg", cache->compiler, args, 1, deps, nd, key_b) &&
         strcmp(key_b, base_key) == 0;
    environ = env_rel;
    ok = ok && !cpt_cache_path(path) && cpt_cache_fixture_open_matches(false);
    environ = saved;
    return ok;
}

static bool cpt_cache_fixture_failure(const char *root, const struct cpt_cache *cache,
                                       char deps[][CPT_NAME], size_t nd)
{
    static struct cpt_argv args;
    char key[CPT_CACHE_KEY], dir[CPT_ARG], shard[3];
    (void)snprintf(dir, sizeof dir, "%s/pkg", root);
    /* Use real child exit statuses without compiling a fixture on warm runs. */
    const char *true_cmd = access("/usr/bin/true", X_OK) == 0 ? "/usr/bin/true" : "/bin/true";
    const char *false_cmd = access("/usr/bin/false", X_OK) == 0 ? "/usr/bin/false" : "/bin/false";
    args = (struct cpt_argv){ .v = { true_cmd, false_cmd, NULL }, .n = 2 };
    if (!cpt_cache_key(root, "pkg", cache->compiler, args.v, (size_t)args.n - 1,
                       deps, nd, key)) return false;
    struct cpt_result result = cpt_with_cache(root, dir, "pkg", NULL, &args, deps, nd,
                                              NULL, NULL, cache);
    if (result.status != CPT_FAIL || strncmp(result.why, "test exit=1 ", 12) != 0)
        return false;
    (void)snprintf(shard, sizeof shard, "%.2s", key);
    char name[CPT_CACHE_KEY + 5], path[sizeof name + sizeof shard];
    (void)snprintf(name, sizeof name, "%s.pass", key);
    (void)snprintf(path, sizeof path, "%s/%s", shard, name);
    struct stat st;
    return fstatat(cache->fd, path, &st, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
}

static int cpt_cache_selftest(void)
{
    int failures = 0;
    char root[384], receipts[512], key[CPT_CACHE_KEY], deps[CPT_MAX_DEPS][CPT_NAME];
    size_t nd = 0;
    struct cpt_cache cache = { .fd = -1, .compiler = "fixture cc" };
    const char *args[] = { "-O1" };
    char process[] = "ZCL_DEVLOOP_TEST_PROCESS=1";
    char extra[] = "ZCL_TEST_EXTRA_FLAG=1", disabled[] = "ZCL_COMMONS_PROOF_CACHE=0";
    char *fixture_env[] = { process, NULL };
    char *extra_env[] = { process, extra, NULL };
    char *disabled_env[] = { process, disabled, NULL };
    char **saved = environ;
    root[0] = '\0';
    TEST("commons proof cache: exact inputs, PASS receipts and fail-closed misses") {
        ASSERT(test_mkdtemp(root, sizeof root, "commons_proof"));
        /* The group owns its process. Replace the fixture environment as a
         * whole and restore it even if an assertion jumps to cleanup. */
        environ = fixture_env;
        ASSERT(cpt_cache_fixture(root));
        (void)snprintf(receipts, sizeof receipts, "%s/receipts", root);
        ASSERT(mkdir(receipts, 0700) == 0);
        cache.fd = cpt_cache_open_dir(AT_FDCWD, receipts);
        ASSERT(cache.fd >= 0);
        ASSERT(cpt_deps(root, "pkg", deps, &nd));
        qsort(deps, nd, CPT_NAME, cpt_name_cmp);
        ASSERT(nd == 2);
        ASSERT(strcmp(deps[0], "leaf") == 0 && strcmp(deps[1], "middle") == 0);
        ASSERT(cpt_cache_key(root, "pkg", cache.compiler, args, 1, deps, nd, key));
        ASSERT(!cpt_cache_hit(&cache, "pkg", key));
        cpt_cache_store_pass(&cache, "pkg", key);
        ASSERT(cpt_cache_hit(&cache, "pkg", key));
        ASSERT(cpt_cache_fixture_key_misses(root, &cache, key, deps, nd));
        ASSERT(cpt_cache_fixture_proof_modes(receipts));
        ASSERT(cpt_cache_fixture_locale_open(receipts));
        ASSERT(cpt_cache_fixture_locale_keys(root, &cache, key, deps, nd));
        ASSERT(cpt_cache_fixture_harness_env(root, &cache, key, deps, nd));
        environ = extra_env;
        ASSERT(cpt_cache_fixture_miss(root, &cache, key, cache.compiler, "-O1", deps, nd));
        environ = disabled_env;
        ASSERT(!cpt_cache_hit(&cache, "pkg", key));
        environ = fixture_env;
        ASSERT(cpt_cache_hit(&cache, "pkg", key));
        ASSERT(cpt_cache_fixture_receipts(&cache, root, key));
        ASSERT(cpt_cache_fixture_failure(root, &cache, deps, nd));
        PASS();
    } _test_next:;
    environ = saved;
    if (cache.fd >= 0) (void)close(cache.fd);
    if (root[0]) (void)test_rm_rf_recursive(root);
    g_cpt_why[0] = '\0';
    return failures;
}

static bool cpt_argv_contains(const struct cpt_argv *a, const char *needle)
{
    for (int i = 0; i < a->n; i++)
        if (strcmp(a->v[i], needle) == 0) return true;
    return false;
}

static bool cpt_dep_objs_fixture(const char *root)
{
    char path[CPT_ARG];
    static const char *const dirs[] = {
        "shared/include/shared", "shared/src", "shared/tests",
        "app_a/src", "app_a/tests", "app_b/src", "app_b/tests",
    };
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
        (void)snprintf(path, sizeof path, "%s/%s", root, dirs[i]);
        if (!cpt_cache_mkdirs(path)) return false;
    }
    return cpt_cache_fixture_file(root, "shared/include/shared/shared.h",
                                  "int shared_val(void);\n") &&
           cpt_cache_fixture_file(root, "shared/src/shared.c",
                                  "#include \"shared/shared.h\"\nint shared_val(void) { return 42; }\n") &&
           cpt_cache_fixture_file(root, "shared/tests/test_shared.c",
                                  "#include \"shared/shared.h\"\nint main(void) { return shared_val() == 42 ? 0 : 1; }\n") &&
           cpt_cache_fixture_file(root, "app_a/zcode-package.json",
                                  "{\"dependencies\":[{\"name\": \"shared/shared\"}]}") &&
           cpt_cache_fixture_file(root, "app_a/tests/test_app_a.c",
                                  "#include \"shared/shared.h\"\nint main(void) { return shared_val() == 42 ? 0 : 1; }\n") &&
           cpt_cache_fixture_file(root, "app_b/zcode-package.json",
                                  "{\"dependencies\":[{\"name\": \"shared/shared\"}]}") &&
           cpt_cache_fixture_file(root, "app_b/tests/test_app_b.c",
                                  "#include \"shared/shared.h\"\nint main(void) { return shared_val() == 42 ? 0 : 1; }\n");
}

static bool cpt_dep_objs_check_toctou(const char *root, const char *tmp,
                                      const char *obj_dir, const struct cpt_argv *canon,
                                      char deps[][CPT_NAME], size_t nd)
{
    char receipts[CPT_ARG], dir[512], out[640];
    char probe_key[CPT_CACHE_KEY], edited_key[CPT_CACHE_KEY];
    (void)snprintf(receipts, sizeof receipts, "%s/toctou_receipts", tmp);
    if (mkdir(receipts, 0700) != 0) return false;
    struct cpt_cache cache = {
        .fd = cpt_cache_open_dir(AT_FDCWD, receipts),
        .compiler = "toctou cc",
    };
    if (cache.fd < 0) return false;
    size_t argc = (size_t)canon->n - 1;
    bool ok = cpt_cache_key(root, "app_a", cache.compiler, canon->v, argc,
                            deps, nd, probe_key) &&
              cpt_cache_fixture_file(root, "shared/src/shared.c",
                                     "#include \"shared/shared.h\"\nint shared_val(void) { return 99; }\n") &&
              cpt_cache_key(root, "app_a", cache.compiler, canon->v, argc,
                            deps, nd, edited_key) &&
              strcmp(probe_key, edited_key) != 0;
    if (ok) {
        (void)snprintf(dir, sizeof dir, "%s/app_a", root);
        (void)snprintf(out, sizeof out, "%s/app_a_toctou.bin", tmp);
        struct cpt_result stale = cpt_with_cache(root, dir, "app_a", out, canon,
                                                 deps, nd, obj_dir, probe_key, &cache);
        struct cpt_result absent = cpt_with_cache(root, dir, "app_a", out, canon,
                                                  deps, nd, obj_dir, NULL, &cache);
        ok = stale.status == CPT_FAIL && strncmp(stale.why, "test exit=1 ", 12) == 0 &&
             absent.status == CPT_FAIL && strncmp(absent.why, "test exit=1 ", 12) == 0 &&
             !cpt_cache_hit(&cache, "app_a", edited_key);
    }
    (void)close(cache.fd);
    return ok;
}

static bool cpt_dep_objs_check_broken(const char *root, const char *tmp_bad,
                                      char pkgs[][CPT_NAME], char deps[][CPT_NAME],
                                      size_t nd)
{
    static struct cpt_argv args;
    char obj_dir[CPT_ARG], obj[CPT_ARG], dir[512], out[640];
    struct stat st;
    if (!cpt_cache_fixture_file(root, "shared/src/shared.c",
                                "#error broken shared dep\n"))
        return false;
    if (!cpt_precompile_shared_deps(root, pkgs, NULL, 3, tmp_bad, 2, obj_dir))
        return false;
    if (!cpt_dep_obj_path(obj_dir, "shared", "shared.c", obj) ||
        stat(obj, &st) == 0)
        return false;
    (void)snprintf(dir, sizeof dir, "%s/app_a", root);
    (void)snprintf(out, sizeof out, "%s/app_a.bin", tmp_bad);
    if (!cpt_prepare(&args, root, "app_a", out, deps, nd, obj_dir) ||
        !cpt_argv_contains(&args, "../shared/src/shared.c"))
        return false;
    struct cpt_result r = cpt_one_result(dir, "app_a", &args);
    return r.status == CPT_FAIL && strncmp(r.why, "build exit=", 11) == 0;
}

static int cpt_dep_objs_selftest(void)
{
    int failures = 0;
    static struct cpt_argv canon, with_obj, self_args;
    char root[384], tmp[384], tmp_bad[384], obj_dir[CPT_ARG], obj[CPT_ARG];
    char dir[512], out[640], deps[CPT_MAX_DEPS][CPT_NAME];
    char pkgs[3][CPT_NAME] = { "app_a", "app_b", "shared" };
    struct stat st;
    root[0] = tmp[0] = tmp_bad[0] = '\0';
    TEST("commons shared dep precompile: builds with .o and preserves error fallback") {
        ASSERT(test_mkdtemp(root, sizeof root, "commons_depobj_src"));
        ASSERT(test_mkdtemp(tmp, sizeof tmp, "commons_depobj_tmp"));
        ASSERT(test_mkdtemp(tmp_bad, sizeof tmp_bad, "commons_depobj_bad"));
        ASSERT(cpt_dep_objs_fixture(root));
        ASSERT(cpt_precompile_shared_deps(root, pkgs, NULL, 3, tmp, 2, obj_dir));
        ASSERT(cpt_dep_obj_path(obj_dir, "shared", "shared.c", obj));
        ASSERT(stat(obj, &st) == 0 && S_ISREG(st.st_mode));
        size_t nd = 0;
        ASSERT(cpt_deps(root, "app_a", deps, &nd) && nd == 1);
        (void)snprintf(out, sizeof out, "%s/app_a.bin", tmp);
        ASSERT(cpt_prepare(&canon, root, "app_a", out, deps, nd, NULL));
        ASSERT(cpt_argv_contains(&canon, "../shared/src/shared.c"));
        ASSERT(!cpt_argv_contains(&canon, obj));
        ASSERT(cpt_prepare(&with_obj, root, "app_a", out, deps, nd, obj_dir));
        ASSERT(cpt_argv_contains(&with_obj, "-I../shared/include"));
        ASSERT(cpt_argv_contains(&with_obj, obj));
        ASSERT(!cpt_argv_contains(&with_obj, "../shared/src/shared.c"));
        (void)snprintf(out, sizeof out, "%s/shared.bin", tmp);
        ASSERT(cpt_prepare(&self_args, root, "shared", out, deps, 0, obj_dir));
        ASSERT(cpt_argv_contains(&self_args, "../shared/src/shared.c"));
        (void)snprintf(dir, sizeof dir, "%s/app_a", root);
        ASSERT(cpt_one_result(dir, "app_a", &with_obj).status == CPT_OK);
        (void)snprintf(dir, sizeof dir, "%s/app_b", root);
        (void)snprintf(out, sizeof out, "%s/app_b.bin", tmp);
        ASSERT(cpt_prepare(&with_obj, root, "app_b", out, deps, nd, obj_dir));
        ASSERT(cpt_one_result(dir, "app_b", &with_obj).status == CPT_OK);
        ASSERT(cpt_dep_objs_check_toctou(root, tmp, obj_dir, &canon, deps, nd));
        ASSERT(cpt_dep_objs_check_broken(root, tmp_bad, pkgs, deps, nd));
        PASS();
    } _test_next:;
    if (root[0]) (void)test_rm_rf_recursive(root);
    if (tmp[0]) (void)test_rm_rf_recursive(tmp);
    if (tmp_bad[0]) (void)test_rm_rf_recursive(tmp_bad);
    g_cpt_why[0] = '\0';
    return failures;
}

static void cpt_run_batch(char pkgs[][CPT_NAME], size_t n, int jobs,
                          const struct cpt_run_opts *opts,
                          struct cpt_result results[])
{
    if (jobs > 1) {
        cpt_parallel(pkgs, n, jobs, opts, results);
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (opts->only_misses && results[i].status != CPT_MISS) continue;
        const char *probe_key = opts->only_misses ? results[i].probe_key : NULL;
        results[i] = cpt_run_one_pkg(pkgs[i], probe_key, opts);
    }
}

static size_t cpt_count_misses(const struct cpt_result results[], size_t n)
{
    size_t misses = 0;
    for (size_t i = 0; i < n; i++)
        if (results[i].status == CPT_MISS) misses++;
    return misses;
}
#endif

static void cpt_run_all(char pkgs[][CPT_NAME], size_t n, const char *tmp,
                        struct cpt_result results[])
{
#if !defined(_WIN32)
    int jobs = cpt_jobs(getenv("ZCL_COMMONS_TEST_JOBS"), sysconf(_SC_NPROCESSORS_ONLN));
    bool only_misses = false;
    if (g_cpt_cache.fd >= 0 && g_cpt_compiler[0] != '\0') {
        struct cpt_run_opts probe = { .tmp = tmp, .cache_only = true };
        cpt_run_batch(pkgs, n, jobs, &probe, results);
        if (cpt_count_misses(results, n) == 0) return;
        only_misses = true;
    }
    char obj_dir[CPT_ARG];
    bool has_objs = cpt_precompile_shared_deps(k_cpt_root, pkgs,
                                               only_misses ? results : NULL,
                                               n, tmp, jobs, obj_dir);
    struct cpt_run_opts build = {
        .tmp = tmp,
        .dep_obj_dir = has_objs ? obj_dir : NULL,
        .only_misses = only_misses,
    };
    cpt_run_batch(pkgs, n, jobs, &build, results);
#else
    for (size_t i = 0; i < n; i++)
        results[i] = cpt_package_result(pkgs[i], tmp, NULL, NULL);
#endif
}

static int cpt_report(char pkgs[][CPT_NAME], size_t n, const struct cpt_result results[])
{
    int failures = 0, ran = 0, cached = 0;
    for (size_t i = 0; i < n; i++) {
        const struct cpt_result *r = &results[i];
        if (r->status == CPT_SKIP) {
            printf("commons_package_tests: %s... SKIP (%s)\n",
                   pkgs[i], cpt_skip_reason(pkgs[i]));
        } else if (r->status == CPT_OK) {
            printf("commons_package_tests: %s... OK%s\n", pkgs[i],
                   r->cached ? " (cached)" : "");
            ran++;
            cached += r->cached;
        } else {
            printf("commons_package_tests: %s... FAIL %s\n", pkgs[i], r->why);
            failures++;
        }
    }
    printf("commons_package_tests: %d of %zu package(s) passed (%d cached, %d built), "
           "%d failure(s)\n", ran, n, cached, ran - cached, failures);
    return failures;
}

int test_commons_package_tests(void)
{
    static char pkgs[CPT_MAX_PKGS][CPT_NAME];
    static struct cpt_result results[CPT_MAX_PKGS];
    char tmp[512];

    /* The group runs in its own process. */
    (void)setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1);
#if !defined(_WIN32)
    if (cpt_jobs_selftest() != 0) return 1;
    if (cpt_discovery_selftest() != 0) return 1;
    if (cpt_cache_selftest() != 0) return 1;
    if (cpt_dep_objs_selftest() != 0) return 1;
#endif
    printf("\n=== commons_package_tests: every package builds and passes "
           "its own test ===\n");
    size_t n = cpt_list(k_cpt_root, true, pkgs, CPT_MAX_PKGS);
    if (n == SIZE_MAX || n == 0 || !test_mkdtemp(tmp, sizeof tmp, "commons_pkg")) {
        printf("commons_package_tests: discovery or tmpdir failure: %s... FAIL\n",
               g_cpt_why);
        return 1;
    }
#if !defined(_WIN32)
    g_cpt_cache.fd = cpt_cache_open();
    if (g_cpt_cache.fd >= 0) cpt_probe_compiler(k_cpt_root, pkgs[0]);
#endif
    cpt_run_all(pkgs, n, tmp, results);
#if !defined(_WIN32)
    if (g_cpt_cache.fd >= 0) (void)close(g_cpt_cache.fd);
#endif
    (void)test_rm_rf_recursive(tmp);
    return cpt_report(pkgs, n, results);
}
