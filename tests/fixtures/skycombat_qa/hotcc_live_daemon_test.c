/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: End-to-end live running-game hot-swap proof for the streaming C23 daemon. */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "game_module_abi.h"
#include "json/json.h"
#include "pe_load.h"
#include "sha3/sha3.h"

#include <dlfcn.h>
#include <errno.h>
#include <ftw.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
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

enum { LINE_CAP = 16384, HASH_HEX_CAP = 65, LIVE_SHA_CAP = HASH_HEX_CAP + 4 };

struct live_world {
    double snow_cleared_m;
    int64_t score;
    uint32_t color_rgb;
    uint64_t ticks;
};

typedef void (*live_step_fn)(struct live_world *);

struct live_slot {
    void *handle;
    live_step_fn step;
    char path[PATH_MAX];
    char sha3[HASH_HEX_CAP];
    uint64_t generation;
};

struct daemon_proc {
    pid_t pid;
    int to_fd;
    FILE *from;
};

struct live_bench {
    double startup_ms;
    double v1_ms;
    double v2_hotswap_ms;
    double win64_dll_ms;
    bool has_mingw;
};

static const char k_mod_v1[] =
    "#include \"game_module_abi.h\"\n"
    "struct live_world {\n"
    "    double snow_cleared_m;\n"
    "    int64_t score;\n"
    "    uint32_t color_rgb;\n"
    "    uint64_t ticks;\n"
    "};\n"
    "static void bind_digest(const unsigned char measured[32], unsigned char out[32]) {\n"
    "    for (unsigned i = 0; i < 32; ++i) out[i] = measured[i];\n"
    "}\n"
    "ZGM_EXPORT const struct zgm_build_manifest zgm_module_manifest = {\n"
    "    ZGM_BUILD_ABI_V1, sizeof(struct zgm_build_manifest), bind_digest,\n"
    "};\n"
    "ZGM_EXPORT void live_step(struct live_world *w);\n"
    "ZGM_EXPORT void live_step(struct live_world *w) {\n"
    "    w->score += 1;\n"
    "    w->snow_cleared_m += 0.5;\n"
    "    w->color_rgb = 0xFF8800u;\n"
    "    w->ticks += 1u;\n"
    "}\n";

static const char k_mod_v2[] =
    "#include \"game_module_abi.h\"\n"
    "struct live_world {\n"
    "    double snow_cleared_m;\n"
    "    int64_t score;\n"
    "    uint32_t color_rgb;\n"
    "    uint64_t ticks;\n"
    "};\n"
    "static void bind_digest(const unsigned char measured[32], unsigned char out[32]) {\n"
    "    for (unsigned i = 0; i < 32; ++i) out[i] = measured[i];\n"
    "}\n"
    "ZGM_EXPORT const struct zgm_build_manifest zgm_module_manifest = {\n"
    "    ZGM_BUILD_ABI_V1, sizeof(struct zgm_build_manifest), bind_digest,\n"
    "};\n"
    "ZGM_EXPORT void live_step(struct live_world *w);\n"
    "ZGM_EXPORT void live_step(struct live_world *w) {\n"
    "    w->score += 10;\n"
    "    w->snow_cleared_m += 2.5;\n"
    "    w->color_rgb = 0x00FFAAu;\n"
    "    w->ticks += 1u;\n"
    "}\n";

static const char k_mod_broken[] = "this is not valid c23;;;\n";

static const char k_mod_win64[] =
    "#include \"game_module_abi.h\"\n"
    "static void bind_digest(const unsigned char measured[32], unsigned char out[32]) {\n"
    "    for (unsigned i = 0; i < 32; ++i) out[i] = measured[i] ^ 0u;\n"
    "}\n"
    "ZGM_EXPORT const struct zgm_build_manifest zgm_module_manifest = {\n"
    "    ZGM_BUILD_ABI_V1, sizeof(struct zgm_build_manifest), bind_digest,\n"
    "};\n"
    "ZGM_EXPORT uint64_t win_snow_bonus(uint64_t ticks);\n"
    "ZGM_EXPORT uint64_t win_snow_bonus(uint64_t ticks) { return ticks * 10u + 7u; }\n";

static int64_t monotonic_us(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) // platform-ok: standalone test fixture links no platform clock
        return 0;
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static bool write_all(int fd, const void *buf, size_t len)
{
    const unsigned char *p = (const unsigned char *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, p + sent, len - sent);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sent += (size_t)n;
    }
    return true;
}

static bool read_json_line(struct daemon_proc *dp, struct json_value *out, char raw[LINE_CAP])
{
    if (!fgets(raw, LINE_CAP, dp->from)) return false;
    size_t len = strlen(raw);
    if (!len || raw[len - 1] != '\n') return false;
    return json_read(out, raw, len);
}

static bool str_eq(const struct json_value *obj, const char *key, const char *want)
{
    const char *got = json_get_str(json_get(obj, key));
    return got && strcmp(got, want) == 0;
}

static int64_t int_field(const struct json_value *obj, const char *key)
{
    const struct json_value *v = json_get(obj, key);
    return v && v->type == JSON_INT ? v->val.i : -1;
}

static bool is_json_false(const struct json_value *obj, const char *key)
{
    const struct json_value *okv = json_get(obj, key);
    return okv && okv->type == JSON_BOOL && !okv->val.b;
}

static bool send_compile(struct daemon_proc *dp, const char *target, const char *module,
                         const char *src, size_t len)
{
    char hdr[160];
    int n = snprintf(hdr, sizeof hdr, "COMPILE %s %s %zu\n", target, module, len);
    if (n < 0 || (size_t)n >= sizeof hdr) return false;
    return write_all(dp->to_fd, hdr, (size_t)n) && write_all(dp->to_fd, src, len);
}

static bool hash_file_sha3(const char *path, unsigned char digest[SHA3_256_OUTPUT_SIZE],
                           char hex[HASH_HEX_CAP])
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    unsigned char buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) != 0)
        sha3_256_write(&ctx, buf, n);
    bool ok = !ferror(f);
    if (fclose(f) != 0 || !ok) return false;
    sha3_256_finalize(&ctx, digest);
    zcl_hex_encode(digest, SHA3_256_OUTPUT_SIZE, hex);
    return true;
}

static void trim_nl(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) s[--n] = '\0';
}

static bool read_live_file(const char *publish_dir, const char *module,
                           char path_out[PATH_MAX], char sha_out[LIVE_SHA_CAP],
                           uint64_t *gen_out)
{
    char live_path[PATH_MAX];
    int n = snprintf(live_path, sizeof live_path, "%s/%s.live", publish_dir, module);
    if (n < 0 || (size_t)n >= sizeof live_path) return false;
    FILE *f = fopen(live_path, "r");
    if (!f) return false;
    char gen_line[64] = {0};
    bool ok = fgets(path_out, PATH_MAX, f) != NULL &&
              fgets(sha_out, LIVE_SHA_CAP, f) != NULL &&
              fgets(gen_line, sizeof gen_line, f) != NULL;
    if (fclose(f) != 0 || !ok) return false;
    trim_nl(path_out);
    trim_nl(sha_out);
    trim_nl(gen_line);
    char *end = NULL;
    errno = 0;
    uintmax_t g = strtoumax(gen_line, &end, 10);
    if (errno || !end || *end != '\0' || !g) return false;
    *gen_out = (uint64_t)g;
    return true;
}

static bool load_and_verify_so(const char *so_path, const char *expected_sha,
                               uint64_t gen, struct live_slot *out)
{
    unsigned char measured[SHA3_256_OUTPUT_SIZE];
    char hex[HASH_HEX_CAP];
    if (!hash_file_sha3(so_path, measured, hex) || strcmp(hex, expected_sha) != 0)
        return false;
    void *handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "dlopen(%s): %s\n", so_path, dlerror());
        return false;
    }
    const struct zgm_build_manifest *m =
        (const struct zgm_build_manifest *)dlsym(handle, ZGM_BUILD_SYMBOL);
    unsigned char bound[32] = {0};
    bool ok = m && m->abi_version == ZGM_BUILD_ABI_V1 &&
              m->size == sizeof *m && m->bind_image;
    if (ok) {
        m->bind_image(measured, bound);
        ok = memcmp(bound, measured, sizeof bound) == 0;
    }
    void *sym = ok ? dlsym(handle, "live_step") : NULL;
    live_step_fn step = NULL;
    static_assert(sizeof step == sizeof sym, "POSIX dlsym function pointer size");
    memcpy(&step, &sym, sizeof step);
    if (!ok || !step) {
        dlclose(handle);
        return false;
    }
    out->handle = handle;
    out->step = step;
    snprintf(out->path, sizeof out->path, "%s", so_path);
    memcpy(out->sha3, hex, sizeof out->sha3);
    out->generation = gen;
    return true;
}

static bool has_mingw_on_path(void)
{
    const char *name = "x86_64-w64-mingw32-gcc";
    const char *dirs = getenv("PATH");
    char cand[PATH_MAX];
    while (dirs && *dirs) {
        size_t len = strcspn(dirs, ":");
        if (*dirs == '/' && len + strlen(name) + 2 <= sizeof cand) {
            memcpy(cand, dirs, len);
            cand[len] = '/';
            memcpy(cand + len + 1, name, strlen(name) + 1);
            if (access(cand, X_OK) == 0) return true;
        }
        dirs += len;
        if (*dirs) ++dirs;
    }
    return false;
}

static bool format_flag(char *dst, size_t cap, const char *flag, const char *val)
{
    int n = snprintf(dst, cap, "%s%s", flag, val);
    return n >= 0 && (size_t)n < cap;
}

static void reap_child(pid_t pid)
{
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
}

static bool spawn_daemon(const char *builder, const char *plan,
                         const char *cache_dir, const char *publish_dir,
                         struct daemon_proc *dp)
{
    char plan_arg[PATH_MAX + 16], cache_arg[PATH_MAX + 20], pub_arg[PATH_MAX + 24];
    if (!format_flag(plan_arg, sizeof plan_arg, "--plan=", plan) ||
        !format_flag(cache_arg, sizeof cache_arg, "--cache-dir=", cache_dir) ||
        !format_flag(pub_arg, sizeof pub_arg, "--publish-dir=", publish_dir))
        return false;
    int to_pipe[2], from_pipe[2];
    if (pipe(to_pipe) != 0) return false;
    if (pipe(from_pipe) != 0) {
        close(to_pipe[0]);
        close(to_pipe[1]);
        return false;
    }
    pid_t pid = fork();
    if (pid == 0) {
        close(to_pipe[1]);
        close(from_pipe[0]);
        if (dup2(to_pipe[0], STDIN_FILENO) < 0 || dup2(from_pipe[1], STDOUT_FILENO) < 0)
            _exit(126);
        close(to_pipe[0]);
        close(from_pipe[1]);
        char *argv[] = {
            (char *)builder, "--daemon", plan_arg, cache_arg, pub_arg, "--pch", "--jobs=4", NULL
        };
        execv(builder, argv);
        _exit(127);
    }
    close(to_pipe[0]);
    close(from_pipe[1]);
    if (pid < 0) {
        close(to_pipe[1]);
        close(from_pipe[0]);
        return false;
    }
    dp->pid = pid;
    dp->to_fd = to_pipe[1];
    dp->from = fdopen(from_pipe[0], "r");
    if (!dp->from) {
        close(to_pipe[1]);
        close(from_pipe[0]);
        reap_child(pid);
        return false;
    }
    return true;
}

static bool check_ready_and_ping(struct daemon_proc *dp, struct live_bench *bench)
{
    char raw[LINE_CAP];
    struct json_value j = {0};
    bool ok = read_json_line(dp, &j, raw) &&
              str_eq(&j, "schema", "zcl.hotcc_daemon.v1") &&
              str_eq(&j, "event", "ready") &&
              json_get_bool(json_get(&j, "pch_warm")) &&
              int_field(&j, "startup_us") >= 0;
    if (ok) bench->startup_ms = (double)int_field(&j, "startup_us") / 1000.0;
    json_free(&j);
    if (!ok) return false;

    if (!write_all(dp->to_fd, "PING\n", 5)) return false;
    j = (struct json_value){0};
    ok = read_json_line(dp, &j, raw) &&
         str_eq(&j, "schema", "zcl.hotcc_daemon.v1") &&
         json_get_bool(json_get(&j, "ok")) &&
         str_eq(&j, "event", "pong") &&
         int_field(&j, "requests") == 0 &&
         json_get_bool(json_get(&j, "pch_warm"));
    json_free(&j);
    return ok;
}

static bool check_compile_receipt(const struct json_value *j, const char *target,
                                  const char *module, int64_t expect_gen,
                                  bool require_pch_hit, const char **pub_out,
                                  const char **sha_out)
{
    bool ok = str_eq(j, "schema", "zcl.hotcc_daemon.v1") &&
              json_get_bool(json_get(j, "ok")) &&
              str_eq(j, "target", target) &&
              str_eq(j, "module", module) &&
              int_field(j, "generation") == expect_gen &&
              int_field(j, "make_invocations") == 0 &&
              int_field(j, "total_us") > 0;
    if (require_pch_hit && !json_get_bool(json_get(j, "pch_hit")))
        ok = false;
    *pub_out = json_get_str(json_get(j, "published_path"));
    *sha_out = json_get_str(json_get(j, "image_sha3"));
    return ok && *pub_out && *sha_out && strlen(*sha_out) == 64;
}

static bool verify_live_matches(const char *publish_dir, const char *module,
                                const char *expect_path, const char *expect_sha,
                                uint64_t expect_gen)
{
    char lp[PATH_MAX], ls[LIVE_SHA_CAP];
    uint64_t lg = 0;
    if (!read_live_file(publish_dir, module, lp, ls, &lg)) return false;
    return strcmp(lp, expect_path) == 0 && strcmp(ls, expect_sha) == 0 && lg == expect_gen;
}

static bool step_live_v1(struct daemon_proc *dp, const char *publish_dir,
                         struct live_world *world, struct live_slot *slot,
                         struct live_bench *bench)
{
    int64_t t0 = monotonic_us();
    if (!send_compile(dp, "linux", "snowplow_mod", k_mod_v1, sizeof k_mod_v1 - 1))
        return false;
    char raw[LINE_CAP];
    struct json_value j = {0};
    const char *pub = NULL, *sha = NULL;
    bool ok = read_json_line(dp, &j, raw) &&
              check_compile_receipt(&j, "linux", "snowplow_mod", 1, true, &pub, &sha) &&
              verify_live_matches(publish_dir, "snowplow_mod", pub, sha, 1) &&
              load_and_verify_so(pub, sha, 1, slot);
    json_free(&j);
    if (!ok) return false;
    bench->v1_ms = (double)(monotonic_us() - t0) / 1000.0;
    for (int i = 0; i < 10; ++i) slot->step(world);
    return world->score == 17 && world->snow_cleared_m == 255.0 &&
           world->color_rgb == 0xFF8800u && world->ticks == 10u;
}

static bool step_live_v2_hotswap(struct daemon_proc *dp, const char *publish_dir,
                                 struct live_world *world, struct live_slot *active,
                                 struct live_bench *bench)
{
    int64_t t0 = monotonic_us();
    if (!send_compile(dp, "linux", "snowplow_mod", k_mod_v2, sizeof k_mod_v2 - 1))
        return false;
    char raw[LINE_CAP];
    struct json_value j = {0};
    const char *pub = NULL, *sha = NULL;
    struct live_slot next = {0};
    bool ok = read_json_line(dp, &j, raw) &&
              check_compile_receipt(&j, "linux", "snowplow_mod", 2, true, &pub, &sha) &&
              strcmp(sha, active->sha3) != 0 &&
              verify_live_matches(publish_dir, "snowplow_mod", pub, sha, 2) &&
              load_and_verify_so(pub, sha, 2, &next);
    json_free(&j);
    if (!ok) return false;

    void *old_handle = active->handle;
    *active = next;
    if (old_handle) (void)dlclose(old_handle);

    active->step(world);
    int64_t elapsed_us = monotonic_us() - t0;
    bench->v2_hotswap_ms = (double)elapsed_us / 1000.0;
    return world->score == 27 && world->snow_cleared_m == 257.5 &&
           world->color_rgb == 0x00FFAAu && world->ticks == 11u &&
           elapsed_us < 500000;
}

static bool step_live_broken_c23(struct daemon_proc *dp, const char *publish_dir,
                                 struct live_world *world, const struct live_slot *active)
{
    if (!send_compile(dp, "linux", "snowplow_mod", k_mod_broken, sizeof k_mod_broken - 1))
        return false;
    char raw[LINE_CAP];
    struct json_value j = {0};
    bool ok = read_json_line(dp, &j, raw) &&
              str_eq(&j, "schema", "zcl.hotcc_daemon.v1") &&
              is_json_false(&j, "ok");
    const char *err = json_get_str(json_get(&j, "error_msg"));
    ok = ok && err && *err;
    json_free(&j);
    if (!ok) return false;
    if (!verify_live_matches(publish_dir, "snowplow_mod", active->path, active->sha3, 2))
        return false;
    active->step(world);
    return world->score == 37 && world->snow_cleared_m == 260.0 &&
           world->color_rgb == 0x00FFAAu && world->ticks == 12u;
}

static bool step_live_nul_payload(struct daemon_proc *dp, const char *publish_dir,
                                  const struct live_slot *active, int64_t expected_reqs)
{
    static const char nul_src[] = "int x = 1;\0int y = 2;\n";
    if (!send_compile(dp, "linux", "snowplow_mod", nul_src, sizeof nul_src - 1))
        return false;
    char raw[LINE_CAP];
    struct json_value j = {0};
    bool ok = read_json_line(dp, &j, raw) &&
              str_eq(&j, "schema", "zcl.hotcc_daemon.v1") &&
              is_json_false(&j, "ok") &&
              str_eq(&j, "error_msg", "NUL byte in source payload");
    json_free(&j);
    if (!ok || !verify_live_matches(publish_dir, "snowplow_mod", active->path, active->sha3, 2))
        return false;

    if (!write_all(dp->to_fd, "PING\n", 5)) return false;
    j = (struct json_value){0};
    ok = read_json_line(dp, &j, raw) &&
         str_eq(&j, "schema", "zcl.hotcc_daemon.v1") &&
         json_get_bool(json_get(&j, "ok")) &&
         str_eq(&j, "event", "pong") &&
         int_field(&j, "requests") == expected_reqs;
    json_free(&j);
    return ok;
}

static uint8_t *read_entire_file(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    long sz = fseek(f, 0, SEEK_END) == 0 ? ftell(f) : -1;
    if (sz <= 0 || (uint64_t)sz > SKY_PE_MAX_BYTES || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    size_t len = (size_t)sz;
    uint8_t *bytes = zcl_malloc(len, "pe dll admission bytes");
    if (!bytes) {
        fclose(f);
        return NULL;
    }
    bool read_ok = fread(bytes, 1, len, f) == len;
    if (fclose(f) != 0 || !read_ok) {
        free(bytes);
        return NULL;
    }
    *len_out = len;
    return bytes;
}

static bool validate_pe_dll_file(const char *path, const char *expected_sha)
{
    size_t len = 0;
    uint8_t *bytes = read_entire_file(path, &len);
    if (!bytes) return false;
    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    char hex[HASH_HEX_CAP];
    sha3_256(bytes, len, digest);
    zcl_hex_encode(digest, sizeof digest, hex);
    struct sky_pe_report report = {0};
    enum sky_pe_verdict v = sky_pe_validate(bytes, len, ZGM_BUILD_SYMBOL,
                                            SKY_PE_REQUIRE_ZERO_IMPORTS, &report);
    free(bytes);
    if (v != SKY_PE_OK) {
        fprintf(stderr, "sky_pe_validate failed: %s\n", sky_pe_verdict_name(v));
        return false;
    }
    return strcmp(hex, expected_sha) == 0 && report.import_dlls == 0 &&
           report.import_functions == 0 && report.export_rva != 0 && report.sections > 0;
}

static bool step_live_win64_dll(struct daemon_proc *dp, const char *publish_dir,
                                struct live_bench *bench)
{
    bench->has_mingw = has_mingw_on_path();
    if (!bench->has_mingw) {
        bench->win64_dll_ms = -1.0;
        return true;
    }
    int64_t t0 = monotonic_us();
    if (!send_compile(dp, "win64", "snowplow_win", k_mod_win64, sizeof k_mod_win64 - 1))
        return false;
    char raw[LINE_CAP];
    struct json_value j = {0};
    const char *pub = NULL, *sha = NULL;
    bool ok = read_json_line(dp, &j, raw) &&
              check_compile_receipt(&j, "win64", "snowplow_win", 1, false, &pub, &sha) &&
              verify_live_matches(publish_dir, "snowplow_win", pub, sha, 1) &&
              validate_pe_dll_file(pub, sha);
    json_free(&j);
    if (!ok) return false;
    bench->win64_dll_ms = (double)(monotonic_us() - t0) / 1000.0;
    return true;
}

static bool finish_daemon(struct daemon_proc *dp, int64_t expected_requests)
{
    bool ok = write_all(dp->to_fd, "QUIT\n", 5);
    char raw[LINE_CAP];
    struct json_value j = {0};
    ok = ok && read_json_line(dp, &j, raw) &&
         str_eq(&j, "schema", "zcl.hotcc_daemon.v1") &&
         str_eq(&j, "event", "bye") &&
         int_field(&j, "requests") == expected_requests;
    json_free(&j);
    close(dp->to_fd);
    fclose(dp->from);
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(dp->pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    return ok && waited == dp->pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int remove_entry(const char *path, const struct stat *st, int type, struct FTW *entry)
{
    (void)st;
    (void)type;
    (void)entry;
    return remove(path);
}

static bool make_work_root(char root[PATH_MAX])
{
    const char *base = getenv("TMPDIR");
    if (!base || !*base) {
        (void)mkdir("build", 0700);
        (void)mkdir("build/skycombat", 0700);
        base = "build/skycombat";
    }
    int n = snprintf(root, PATH_MAX, "%s/hotcc-live-test.XXXXXX", base);
    return n > 0 && (size_t)n < PATH_MAX && mkdtemp(root) != NULL;
}

static bool join_path(char out[PATH_MAX], const char *root, const char *leaf)
{
    int n = snprintf(out, PATH_MAX, "%s/%s", root, leaf);
    return n > 0 && (size_t)n < PATH_MAX;
}

static bool run_scenario(const char *builder, const char *plan, const char *root)
{
    char cache_dir[PATH_MAX], publish_dir[PATH_MAX];
    if (!join_path(cache_dir, root, "cache") || !join_path(publish_dir, root, "publish"))
        return false;
    struct daemon_proc dp = {0};
    if (!spawn_daemon(builder, plan, cache_dir, publish_dir, &dp))
        return false;

    struct live_world world = {.snow_cleared_m = 250.0, .score = 7, .color_rgb = 0, .ticks = 0};
    struct live_slot active = {0};
    struct live_bench bench = {0};

    bool ok = check_ready_and_ping(&dp, &bench) &&
              step_live_v1(&dp, publish_dir, &world, &active, &bench) &&
              step_live_v2_hotswap(&dp, publish_dir, &world, &active, &bench) &&
              step_live_broken_c23(&dp, publish_dir, &world, &active) &&
              step_live_win64_dll(&dp, publish_dir, &bench);
    int64_t expected_reqs = bench.has_mingw ? 4 : 3;
    ok = ok && step_live_nul_payload(&dp, publish_dir, &active, expected_reqs);
    if (active.handle) (void)dlclose(active.handle);
    if (!finish_daemon(&dp, expected_reqs)) ok = false;
    if (ok) {
        printf("HOTCC_LIVE_PROOF startup_ms=%.2f v1_ms=%.2f v2_hotswap_to_frame_ms=%.2f "
               "bad_c23_preserved=1 win64_dll_ms=%.2f pch_hit=true make_invocations=0\n",
               bench.startup_ms, bench.v1_ms, bench.v2_hotswap_ms, bench.win64_dll_ms);
    }
    return ok;
}

int main(int argc, char *argv[])
{
    signal(SIGPIPE, SIG_IGN);
    if (argc != 3) {
        fprintf(stderr, "usage: %s BUILDER PLAN\n", argv[0]);
        return 2;
    }
    char root[PATH_MAX];
    if (!make_work_root(root)) {
        fprintf(stderr, "cannot create hotcc live test directory\n");
        return 1;
    }
    bool ok = run_scenario(argv[1], argv[2], root);
    if (nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0) {
        perror(root);
        ok = false;
    }
    fprintf(stderr, "hotcc live daemon proof %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
