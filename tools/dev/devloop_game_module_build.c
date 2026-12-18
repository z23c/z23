/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Execute a frozen game module build and atomically publish its image. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "devloop_game_module_build.h"
#include "base/hex.h"
#include "base/safe_alloc.h"

#if defined(ZCL_SKYCOMBAT_ABSENT) || !__has_include("game_module_abi.h")
#define ZGM_BUILD_ABI_V1 1u
#define ZGM_BUILD_SYMBOL "zgm_module_manifest"
struct zgm_build_manifest {
    uint32_t abi_version;
    uint32_t size;
    void (*bind_image)(const unsigned char measured[32], unsigned char image_digest[32]);
};
#else
#include "game_module_abi.h"
#endif
#include "hotswap/dev_library.h"
#include <dlfcn.h>
#ifdef __linux__
#include <link.h>
#endif
#include <stdatomic.h>
#include <sys/mman.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

enum { MAX_INCLUDES = 256, MAX_SOURCES = 256, FLAG_COUNT = 7, TU_HIT = 0, TU_MISS = 3, TU_FAILED = 1 };
static const char frozen_flags[] = "-std=c23 -O1 -fPIC -Wall -Wextra -Werror -pedantic";

struct build_plan {
    char text[16384];
    char *cc, *identity, *linker, *flags[FLAG_COUNT], *include[MAX_INCLUDES];
    size_t include_count;
    char *header, *pch_name;
    char pch[PATH_MAX];
    bool win64, clang;
    _Atomic size_t *makes;
};

struct translation_unit {
    char object[PATH_MAX];
    pid_t worker;
};

static bool fail(const char *message, const char *path)
{
    fprintf(stderr, "game-module: %s: %s\n", message, path);
    return false;
}

static bool plan_includes(struct build_plan *plan, char *includes)
{
    char *save = NULL;
    for (char *arg = strtok_r(includes, " \t", &save); arg;
         arg = strtok_r(NULL, " \t", &save)) {
        if (plan->include_count == MAX_INCLUDES || strncmp(arg, "-I", 2) || !arg[2])
            return fail("invalid include argument", arg);
        plan->include[plan->include_count++] = arg;
    }
    return true;
}

static bool plan_fields(struct build_plan *plan, const char *path)
{
    const char *fields[] = {
        "CC=", "C_STD=", "CFLAGS=", "INCLUDES=", "LINKER_FLAG=",
        "PCH_SRC=", "PCH_OUT=", "COMPILER_ID=",
    };
    char *value[sizeof fields / sizeof *fields], *line = plan->text;
    for (size_t i = 0; i < sizeof fields / sizeof *fields; ++i) {
        size_t len = strlen(fields[i]);
        char *end = strchr(line, '\n');
        if (!end || strncmp(line, fields[i], len))
            return fail("invalid build plan field", fields[i]);
        *end = '\0';
        value[i] = line + len;
        line = end + 1;
    }
    plan->cc = value[0];
    plan->linker = value[4];
    plan->identity = value[7];
    plan->header = value[5];
    plan->pch_name = value[6];
    if ((*value[5] != 0) != (*value[6] != 0) || strchr(value[6], '/'))
        return fail("invalid PCH plan", path);
    if (*line || value[0][0] != '/' || strcmp(value[1], "c23") ||
        strcmp(value[2], frozen_flags) ||
        !*value[7])
        return fail("unsupported build plan settings", path);
    if (*plan->linker && strcmp(plan->linker, "-fuse-ld=mold") &&
        strcmp(plan->linker, "-fuse-ld=lld"))
        return fail("unsupported linker flag", plan->linker);

    char *save = NULL;
    plan->flags[0] = strtok_r(value[2], " ", &save);
    for (size_t i = 1; i < FLAG_COUNT; ++i) plan->flags[i] = strtok_r(NULL, " ", &save);
    return plan_includes(plan, value[3]);
}

static bool read_plan(const char *path, struct build_plan *plan)
{
    FILE *file = fopen(path, "r");
    if (!file) return fail("cannot open build plan", path);
    size_t count = fread(plan->text, 1, sizeof plan->text, file);
    bool ok = feof(file) && !ferror(file) && !memchr(plan->text, 0, count);
    fclose(file);
    if (!ok) return fail("cannot read build plan", path);
    return plan_fields(plan, path);
}

int64_t zcl_game_module_monotonic_us(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) // platform-ok: standalone module builder links no platform clock
        return 0;
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static int child_status(pid_t pid)
{
    int status;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0 || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

static bool run_driver(const struct build_plan *plan, char *const argv[])
{
    pid_t pid = fork();
    if (pid == 0) {
        if (dup2(STDERR_FILENO, STDOUT_FILENO) >= 0)
            execv(argv[0], argv);
        _exit(127);
    }
    if (pid < 0) return false;
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    if (!strcmp(base, "make") || !strcmp(base, "gmake"))
        atomic_fetch_add(plan->makes, 1);
    return child_status(pid) == 0;
}

static const char *driver_prefix(const char *path)
{
    return path[0] == '-' || path[0] == '@' ? "./" : "";
}

static void key_text(struct sha3_256_ctx *hash, const char *value)
{
    sha3_256_write(hash, (const unsigned char *)value, strlen(value) + 1);
}

static bool run_compiler(const struct build_plan *plan, char *source, char *output,
                         char *depfile, bool header)
{
    char *argv[FLAG_COUNT + MAX_INCLUDES + 18];
    argv[0] = plan->cc;
    memcpy(argv + 1, plan->flags, sizeof plan->flags);
    memcpy(argv + FLAG_COUNT + 1, plan->include,
           plan->include_count * sizeof *plan->include);
    size_t n = FLAG_COUNT + 1 + plan->include_count;
    if (header) {
        argv[n++] = "-x";
        argv[n++] = "c-header";
    } else if (*plan->pch) {
        if (!plan->clang && depfile) argv[n++] = "-fpch-preprocess";
        argv[n++] = "-Werror=invalid-pch";
        argv[n++] = plan->clang ? "-include-pch" : "-include";
        argv[n++] = (char *)plan->pch;
    }
    argv[n++] = depfile ? "-E" : "-c";
    if (depfile) {
        argv[n++] = "-MD";
        argv[n++] = "-MF";
        argv[n++] = depfile;
        argv[n++] = "-MT";
        argv[n++] = "game-module";
    }
    argv[n++] = source;
    argv[n++] = "-o";
    argv[n++] = output;
    argv[n] = NULL;
    return run_driver(plan, argv);
}

static void object_key(const struct build_plan *plan, const char *source,
                       const unsigned char *digests, size_t digest_bytes, char key[65])
{
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    key_text(&hash, "zcl.game_mod_obj.v1");
    key_text(&hash, plan->identity);
    key_text(&hash, plan->cc);
    key_text(&hash, source);
    key_text(&hash, plan->pch);
    for (size_t i = 0; i < FLAG_COUNT; ++i) key_text(&hash, plan->flags[i]);
    for (size_t i = 0; i < plan->include_count; ++i) key_text(&hash, plan->include[i]);
    sha3_256_write(&hash, digests, digest_bytes);
    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    sha3_256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof digest, key);
}

static bool hash_inputs(const struct build_plan *plan, char *source, char *input,
                        char *depfile, char key[65], bool header)
{
    unsigned char digests[5][SHA3_256_OUTPUT_SIZE];
    if (!zcl_game_module_hash_compiler(plan->cc, digests[0]) ||
        !zcl_game_module_hash_file(source, digests[1], false) ||
        !run_compiler(plan, source, input, depfile, header) ||
        !zcl_game_module_hash_file(input, digests[2], false) ||
        !zcl_game_module_hash_file(depfile, digests[3], false))
        return false;
    key[0] = '\0';
    if (zcl_game_module_hash_deps(depfile, digests[4]))
        object_key(plan, source, (const unsigned char *)&digests, sizeof digests, key);
    return true;
}

static bool build_pch(const struct build_plan *plan, const char *file, char *temp,
                      char *input, char *deps, const char *key)
{
    char after[65];
    return run_compiler(plan, plan->header, temp, NULL, true) &&
           hash_inputs(plan, plan->header, input, deps, after, true) && !strcmp(key, after) &&
           (link(temp, file) == 0 || errno == EEXIST);
}

/* Use a cache-only include name. If GCC refuses the .gch it cannot
 * silently fall back to parsing the source header. Clang takes the PCH
 * explicitly. Both paths key the object on the frozen header closure. */
static bool prepare_pch(struct build_plan *plan, const char *cache, const char *scratch,
                        struct zcl_game_module_receipt *receipt)
{
    char input[PATH_MAX + 12], deps[PATH_MAX + 12], temp[PATH_MAX + 12], file[PATH_MAX];
    char key[65];
    if (!*plan->header || *driver_prefix(plan->header))
        return fail("missing or invalid PCH source", plan->header);
    snprintf(input, sizeof input, "%s/header.i", scratch);
    snprintf(deps, sizeof deps, "%s/header.d", scratch);
    snprintf(temp, sizeof temp, "%s/header.tmp", scratch);
    bool ok = hash_inputs(plan, plan->header, input, deps, key, true) && *key;
    int len = snprintf(file, sizeof file, "%s%s/%s-%s.%s", driver_prefix(cache), cache,
                       ok ? key : "", plan->pch_name, plan->clang ? "pch" : "gch");
    ok = ok && len > 0 && (size_t)len < sizeof file;
    struct stat st;
    if (ok && lstat(file, &st) == 0) {
        ok = S_ISREG(st.st_mode) && st.st_size > 0;
        receipt->pch_hit = ok;
    } else if (ok) {
        ok = errno == ENOENT && build_pch(plan, file, temp, input, deps, key);
    }
    (void)unlink(temp);
    (void)unlink(input);
    (void)unlink(deps);
    if (!ok) return fail("cannot prepare precompiled header", plan->header);
    if (!plan->clang) file[len - 4] = 0;
    memcpy(plan->pch, file, strlen(file) + 1);
    return true;
}

static int cache_lookup(const char *cached, const char *object)
{
    struct stat info;
    if (lstat(cached, &info) != 0) return errno == ENOENT ? TU_MISS : TU_FAILED;
    return S_ISREG(info.st_mode) && info.st_size > 0 && link(cached, object) == 0
        ? TU_HIT : TU_FAILED;
}

/* Compile the original input to preserve compiler macro diagnostics. Check
 * the closure again before atomically publishing the completed object. */
static int use_cache(const struct build_plan *plan, char *source, char *object,
                     char *input, char *depfile, const char *cache_dir)
{
    char cached[PATH_MAX], key[65], after[65];
    if (!hash_inputs(plan, source, input, depfile, key, false)) return TU_FAILED;
    if (!*key) return run_compiler(plan, source, object, NULL, false) ? TU_MISS : TU_FAILED;
    int len = snprintf(cached, sizeof cached, "%s/%s.o", cache_dir, key);
    if (len < 0 || (size_t)len >= sizeof cached) return TU_FAILED;
    int result = cache_lookup(cached, object);
    if (result != TU_MISS) return result;
    if (!run_compiler(plan, source, object, NULL, false)) return TU_FAILED;
    if (!hash_inputs(plan, source, input, depfile, after, false) || strcmp(key, after)) {
        fail("source or include closure changed during compilation", source);
        return TU_FAILED;
    }
    return link(object, cached) == 0 || errno == EEXIST ? TU_MISS : TU_FAILED;
}

static int cache_object(const struct build_plan *plan, const char *cache_dir,
                        char *source, char *object)
{
    char input[PATH_MAX + 2], depfile[PATH_MAX + 2], argument[PATH_MAX];
    int len = snprintf(argument, sizeof argument, "%s%s", driver_prefix(source), source);
    if (len < 0 || (size_t)len >= sizeof argument) {
        fail("source path too long", source);
        return TU_FAILED;
    }
    (void)snprintf(input, sizeof input, "%s.i", object);
    (void)snprintf(depfile, sizeof depfile, "%s.d", object);
    int result = use_cache(plan, argument, object, input, depfile, cache_dir);
    (void)unlink(input);
    (void)unlink(depfile);
    if (result == TU_FAILED) fail("cannot prepare object", source);
    return result;
}

static bool collect(struct translation_unit *tu, struct zcl_game_module_receipt *receipt)
{
    int status = child_status(tu->worker);
    tu->worker = 0;
    if (status == TU_HIT) ++receipt->cache_hits;
    if (status == TU_MISS) ++receipt->cache_misses;
    return status == TU_HIT || status == TU_MISS;
}

static bool compile_all(const struct build_plan *plan, const struct zcl_game_module_options *opt,
                        struct translation_unit *units, struct zcl_game_module_receipt *receipt)
{
    size_t launched = 0, collected = 0;
    bool ok = true;
    for (; ok && launched < opt->source_count; ++launched) {
        if (launched - collected == opt->jobs && !collect(&units[collected++], receipt))
            break;
        struct translation_unit *unit = &units[launched];
        unit->worker = fork();
        if (unit->worker == 0)
            _exit(cache_object(plan, opt->cache_dir, opt->sources[launched], unit->object));
        if (unit->worker < 0)
            ok = fail("cannot start compiler worker", opt->sources[launched]);
    }
    for (; collected < launched; ++collected)
        if (units[collected].worker > 0 && !collect(&units[collected], receipt)) ok = false;
    return ok && receipt->cache_hits + receipt->cache_misses == opt->source_count;
}

#ifdef __linux__
static bool own_descriptor(void *handle, const struct zgm_build_manifest *manifest)
{
    struct link_map *owner = NULL;
    Dl_info info;
    void *symbol = NULL;
    if (!manifest || dlinfo(handle, RTLD_DI_LINKMAP, &owner) != 0 ||
        !dladdr1(manifest, &info, &symbol, RTLD_DL_SYMENT) || !symbol)
        return false;
    const ElfW(Sym) *sym = symbol;
    return info.dli_fbase == (void *)owner->l_addr && info.dli_saddr == manifest &&
           ELF64_ST_TYPE(sym->st_info) == STT_OBJECT && sym->st_size == sizeof *manifest;
}

/* Local builds only. Keep constructors and ABI faults out of the builder.
 * A successful child exit alone is insufficient: require the bound digest. */
static void probe_manifest(const char *path, const unsigned char measured[32], int fd)
{
    alarm(5);
    void *handle = zcl_dev_library_open(path);
    if (!handle) _exit(1);
    const struct zgm_build_manifest *m = zcl_dev_library_symbol(handle, ZGM_BUILD_SYMBOL);
    if (!own_descriptor(handle, m) || m->abi_version != ZGM_BUILD_ABI_V1 ||
        m->size != sizeof *m || !m->bind_image)
        _exit(1);
    unsigned char bound[32] = {0};
    m->bind_image(measured, bound);
    _exit(write(fd, bound, sizeof bound) == sizeof bound ? 0 : 1);
}

static bool verify_manifest(const char *stage, const unsigned char measured[32])
{
    int pipefd[2];
    char absolute[PATH_MAX];
    if (!realpath(stage, absolute) || pipe2(pipefd, O_CLOEXEC | O_NONBLOCK)) return false;
    pid_t child = fork();
    if (child == 0) {
        close(pipefd[0]);
        probe_manifest(absolute, measured, pipefd[1]);
    }
    close(pipefd[1]);
    unsigned char bound[32], checked[32];
    bool ok = child > 0 && child_status(child) == 0 &&
              read(pipefd[0], bound, sizeof bound) == sizeof bound &&
              !memcmp(bound, measured, sizeof bound);
    close(pipefd[0]);
    return ok && zcl_game_module_hash_file(stage, checked, false) &&
           !memcmp(checked, measured, sizeof checked);
}
#else
static bool verify_manifest(const char *stage, const unsigned char measured[32])
{
    (void)measured;
    return fail("Linux manifest verification unavailable", stage);
}
#endif

static bool run_linker(const struct build_plan *plan, const struct zcl_game_module_options *opt,
                       struct translation_unit *units, char *stage)
{
    char *argv[MAX_SOURCES + 10];
    size_t n = 0;
    argv[n++] = plan->cc;
    argv[n++] = "-shared";
    if (plan->win64) {
        argv[n++] = "-nostdlib";
        argv[n++] = "-Wl,--require-defined," ZGM_BUILD_SYMBOL;
        argv[n++] = "-Wl,--entry,0,--no-insert-timestamp";
        argv[n++] = "-O1";
    } else if (*plan->linker) argv[n++] = plan->linker;
    for (size_t i = 0; i < opt->source_count; ++i) argv[n++] = units[i].object;
    argv[n++] = "-o";
    argv[n++] = stage;
    argv[n] = NULL;
    return run_driver(plan, argv);
}

static bool link_image(const struct build_plan *plan, const struct zcl_game_module_options *opt,
                       struct translation_unit *units, struct zcl_game_module_receipt *receipt)
{
    /* MinGW embeds the output basename in the export directory. Keep it
     * stable across edits and stage privately on the destination filesystem. */
    char dir[PATH_MAX], stage[PATH_MAX];
    int len = snprintf(dir, sizeof dir, "%s%s.tmp.XXXXXX", driver_prefix(opt->out), opt->out);
    if (len < 0 || (size_t)len >= sizeof dir) return fail("output path too long", opt->out);
    const char *leaf = strrchr(opt->out, '/');
    leaf = leaf ? leaf + 1 : opt->out;
    if (!mkdtemp(dir)) return fail("cannot reserve staging directory", dir);
    len = snprintf(stage, sizeof stage, "%s/%s", dir, leaf);
    if (len < 0 || (size_t)len >= sizeof stage) {
        (void)rmdir(dir);
        return fail("staged path too long", opt->out);
    }

    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    bool ok = run_linker(plan, opt, units, stage) &&
              zcl_game_module_hash_file(stage, digest, true) &&
              (plan->win64 || verify_manifest(stage, digest)) &&
              rename(stage, opt->out) == 0;
    if (!ok) (void)unlink(stage);
    (void)rmdir(dir);
    if (!ok) return fail("link, manifest verification or publication failed", opt->out);
    zcl_hex_encode(digest, sizeof digest, receipt->image_sha3);
    return true;
}

static bool run_build(const struct build_plan *plan, const struct zcl_game_module_options *opt,
                      const char *scratch, struct zcl_game_module_receipt *receipt)
{
    struct translation_unit *units = zcl_calloc(opt->source_count, sizeof *units,
                                                "game module translation units");
    if (!units) return fail("cannot allocate compiler workers", opt->out);
    for (size_t i = 0; i < opt->source_count; ++i) {
        int len = snprintf(units[i].object, sizeof units[i].object, "%s/%zu.o", scratch, i);
        if (len < 0 || (size_t)len >= sizeof units[i].object) {
            free(units);
            return fail("object path too long", scratch);
        }
    }
    int64_t started = zcl_game_module_monotonic_us();
    bool ok = compile_all(plan, opt, units, receipt);
    int64_t linked = zcl_game_module_monotonic_us();
    receipt->compile_us = linked - started;
    if (ok) ok = link_image(plan, opt, units, receipt);
    receipt->link_us = zcl_game_module_monotonic_us() - linked;
    for (size_t i = 0; i < opt->source_count; ++i) (void)unlink(units[i].object);
    free(units);
    return ok;
}

static bool mingw_driver(char path[PATH_MAX])
{
    const char *name = "x86_64-w64-mingw32-gcc";
    const char *dirs = getenv("PATH");
    while (dirs && *dirs) {
        size_t len = strcspn(dirs, ":");
        if (*dirs == '/' && len + strlen(name) + 2 <= PATH_MAX) {
            memcpy(path, dirs, len);
            path[len] = '/';
            memcpy(path + len + 1, name, strlen(name) + 1);
            if (access(path, X_OK) == 0) return true;
        }
        dirs += len;
        if (*dirs) ++dirs;
    }
    return fail("missing cross compiler", name);
}

bool zcl_game_module_build(const struct zcl_game_module_options *opt,
                           struct zcl_game_module_receipt *receipt)
{
    int64_t started = zcl_game_module_monotonic_us();
    *receipt = (struct zcl_game_module_receipt){0};
    if (!opt->source_count || opt->source_count > MAX_SOURCES || !opt->jobs)
        return fail("invalid source or job count", opt->out);
    if (!*opt->cache_dir || strlen(opt->cache_dir) >= PATH_MAX - 68)
        return fail("invalid object cache path", opt->cache_dir);
    struct build_plan plan = {0};
    if (!read_plan(opt->plan, &plan)) return false;
    char cross[PATH_MAX];
    plan.win64 = opt->win64;
    if (plan.win64) {
        if (!mingw_driver(cross)) return false;
        plan.cc = cross;
        plan.identity = "x86_64-w64-mingw32-gcc";
        plan.flags[0] = "-std=c2x";
        plan.flags[2] = "-ffreestanding";
    }
    plan.clang = strstr(plan.identity, "clang") != NULL;
    if (mkdir(opt->cache_dir, 0700) && errno != EEXIST)
        return fail("cannot create object cache", opt->cache_dir);
    char scratch[PATH_MAX];
    (void)snprintf(scratch, sizeof scratch, "%s%s/.game-module.XXXXXX",
                   driver_prefix(opt->cache_dir), opt->cache_dir);
    if (!mkdtemp(scratch)) return fail("cannot create private build directory", opt->cache_dir);
    /* Workers fork before launching drivers. Keep one counter across them. */
    plan.makes = mmap(NULL, sizeof *plan.makes, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    bool ok = plan.makes != MAP_FAILED;
    if (ok) {
        atomic_init(plan.makes, 0);
        ok = (!opt->pch || prepare_pch(&plan, opt->cache_dir, scratch, receipt)) &&
             run_build(&plan, opt, scratch, receipt);
        receipt->make_invocations = atomic_load(plan.makes);
        munmap(plan.makes, sizeof *plan.makes);
    } else fail("cannot allocate invocation counter", opt->out);
    (void)rmdir(scratch);
    receipt->total_us = zcl_game_module_monotonic_us() - started;
    return ok;
}

static bool valid_cache_dir(const char *cache_dir)
{
    return cache_dir && *cache_dir && strlen(cache_dir) < PATH_MAX - 68;
}

bool zcl_game_module_prepare_daemon(const char *plan_path, const char *cache_dir,
                                    bool warm_pch, bool *pch_warm_out)
{
    if (pch_warm_out) *pch_warm_out = false;
    if (!plan_path || !valid_cache_dir(cache_dir))
        return fail("invalid daemon plan or cache path", cache_dir ? cache_dir : "");
    struct build_plan plan = {0};
    if (!read_plan(plan_path, &plan)) return false;
    if (!warm_pch) return true;
    plan.clang = strstr(plan.identity, "clang") != NULL;
    if (mkdir(cache_dir, 0700) && errno != EEXIST)
        return fail("cannot create object cache", cache_dir);
    char scratch[PATH_MAX];
    (void)snprintf(scratch, sizeof scratch, "%s%s/.game-module.XXXXXX",
                   driver_prefix(cache_dir), cache_dir);
    if (!mkdtemp(scratch)) return fail("cannot create private build directory", cache_dir);
    _Atomic size_t makes = 0;
    plan.makes = &makes;
    struct zcl_game_module_receipt receipt = {0};
    bool ok = prepare_pch(&plan, cache_dir, scratch, &receipt);
    (void)rmdir(scratch);
    if (ok && pch_warm_out) *pch_warm_out = true;
    return ok;
}
