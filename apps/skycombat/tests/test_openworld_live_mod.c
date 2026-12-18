/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: End-to-end live-module host test proving daemon -> .so/.live -> ow_live_host_poll() hot-swap. */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include "sky_combat/openworld_live_mod.h"
#include "json/json.h"

#include <errno.h>
#include <ftw.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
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

enum { OW_TEST_LINE_CAP = 16384 };

struct ow_test_daemon {
    pid_t pid;
    int to_fd;
    FILE *from;
};

static const char k_ow_mod_v1[] =
    "#include \"sky_combat/openworld_live_mod.h\"\n"
    "static void ow_bind_v1(const unsigned char measured[32], unsigned char out[32]) {\n"
    "    for (unsigned i = 0; i < 32; ++i) out[i] = measured[i];\n"
    "}\n"
    "ZGM_EXPORT const struct zgm_build_manifest zgm_module_manifest = {\n"
    "    ZGM_BUILD_ABI_V1, sizeof(struct zgm_build_manifest), ow_bind_v1,\n"
    "};\n"
    "ZGM_EXPORT void ow_live_on_frame(struct ow_live_frame_state *s);\n"
    "ZGM_EXPORT void ow_live_on_frame(struct ow_live_frame_state *s) {\n"
    "    static const char msg[] = \"SUNNY CRUISE V1\";\n"
    "    for (unsigned i = 0; i < sizeof(msg); ++i) s->banner_text[i] = msg[i];\n"
    "    s->tint_rgb[0] = 64u; s->tint_rgb[1] = 224u; s->tint_rgb[2] = 128u;\n"
    "    s->speed_scale = 1.25f;\n"
    "    s->snow_boost = 0.10f;\n"
    "}\n";

static const char k_ow_mod_v2[] =
    "#include \"sky_combat/openworld_live_mod.h\"\n"
    "static void ow_bind_v2(const unsigned char measured[32], unsigned char out[32]) {\n"
    "    for (unsigned i = 0; i < 32; ++i) out[i] = measured[i];\n"
    "}\n"
    "ZGM_EXPORT const struct zgm_build_manifest zgm_module_manifest = {\n"
    "    ZGM_BUILD_ABI_V1, sizeof(struct zgm_build_manifest), ow_bind_v2,\n"
    "};\n"
    "ZGM_EXPORT void ow_live_on_frame(struct ow_live_frame_state *s);\n"
    "ZGM_EXPORT void ow_live_on_frame(struct ow_live_frame_state *s) {\n"
    "    static const char msg[] = \"BLIZZARD TURBO V2\";\n"
    "    for (unsigned i = 0; i < sizeof(msg); ++i) s->banner_text[i] = msg[i];\n"
    "    s->tint_rgb[0] = 110u; s->tint_rgb[1] = 255u; s->tint_rgb[2] = 180u;\n"
    "    s->speed_scale = 2.50f;\n"
    "    s->snow_boost = 0.75f;\n"
    "}\n";

static int64_t ow_test_now_us(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) // platform-ok: standalone OpenWorld test binary
        return 0;
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static bool ow_test_write_all(int fd, const void *buf, size_t len)
{
    const unsigned char *p = (const unsigned char *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, p + sent, len - sent);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        sent += (size_t)n;
    }
    return true;
}

static bool ow_test_read_json(struct ow_test_daemon *dp, struct json_value *out,
                              char raw[OW_TEST_LINE_CAP])
{
    if (!fgets(raw, OW_TEST_LINE_CAP, dp->from))
        return false;
    size_t len = strlen(raw);
    if (!len || raw[len - 1] != '\n')
        return false;
    return json_read(out, raw, len);
}

static bool ow_test_format_arg(char *dst, size_t cap, const char *flag,
                               const char *val)
{
    int n = snprintf(dst, cap, "%s%s", flag, val);
    return n > 0 && (size_t)n < cap;
}

static bool ow_test_spawn(const char *builder, const char *plan,
                          const char *cache_dir, const char *publish_dir,
                          struct ow_test_daemon *dp)
{
    char plan_arg[PATH_MAX + 16], cache_arg[PATH_MAX + 20],
        pub_arg[PATH_MAX + 24];
    if (!ow_test_format_arg(plan_arg, sizeof(plan_arg), "--plan=", plan) ||
        !ow_test_format_arg(cache_arg, sizeof(cache_arg), "--cache-dir=",
                            cache_dir) ||
        !ow_test_format_arg(pub_arg, sizeof(pub_arg), "--publish-dir=",
                            publish_dir))
        return false;

    int to_pipe[2], from_pipe[2];
    if (pipe(to_pipe) != 0)
        return false;
    if (pipe(from_pipe) != 0) {
        close(to_pipe[0]);
        close(to_pipe[1]);
        return false;
    }
    pid_t pid = fork();
    if (pid == 0) {
        close(to_pipe[1]);
        close(from_pipe[0]);
        if (dup2(to_pipe[0], STDIN_FILENO) < 0 ||
            dup2(from_pipe[1], STDOUT_FILENO) < 0)
            _exit(126);
        close(to_pipe[0]);
        close(from_pipe[1]);
        char *argv[] = {
            (char *)builder, "--daemon", plan_arg, cache_arg, pub_arg, "--pch",
            "--jobs=4", NULL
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
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return false;
    }
    return true;
}

static bool ow_test_send_compile(struct ow_test_daemon *dp, const char *module,
                                 const char *src, size_t len)
{
    char hdr[160];
    int n = snprintf(hdr, sizeof(hdr), "COMPILE linux %s %zu\n", module, len);
    if (n < 0 || (size_t)n >= sizeof(hdr))
        return false;
    return ow_test_write_all(dp->to_fd, hdr, (size_t)n) &&
           ow_test_write_all(dp->to_fd, src, len);
}

static bool ow_test_write_tampered_live_bytes(const char *publish_dir,
                                              const char *module,
                                              const void *body, size_t len)
{
    char tmp[PATH_MAX], dst[PATH_MAX];
    int n1 = snprintf(tmp, sizeof(tmp), "%s/.tamper.XXXXXX", publish_dir);
    int n2 = snprintf(dst, sizeof(dst), "%s/%s.live", publish_dir, module);
    if (n1 < 0 || (size_t)n1 >= sizeof(tmp) || n2 < 0 ||
        (size_t)n2 >= sizeof(dst))
        return false;
    int fd = mkstemp(tmp);
    if (fd < 0)
        return false;
    bool ok = ow_test_write_all(fd, body, len);
    if (close(fd) != 0)
        ok = false;
    if (ok && rename(tmp, dst) != 0)
        ok = false;
    if (!ok)
        (void)unlink(tmp);
    return ok;
}

static int ow_test_rm_cb(const char *path, const struct stat *st, int type,
                         struct FTW *entry)
{
    (void)st;
    (void)type;
    (void)entry;
    return remove(path);
}

static bool ow_test_compile_and_poll(struct ow_test_daemon *dp,
                                     struct ow_live_host *host,
                                     const char *src, size_t src_len,
                                     int64_t *elapsed_us)
{
    char raw[OW_TEST_LINE_CAP];
    struct json_value j = {0};
    int64_t t0 = ow_test_now_us();
    bool ok = ow_test_send_compile(dp, "openworld_live", src, src_len) &&
              ow_test_read_json(dp, &j, raw) &&
              json_get_bool(json_get(&j, "ok")) &&
              json_get_bool(json_get(&j, "pch_hit"));
    json_free(&j);
    ok = ok && ow_live_host_poll(host);
    *elapsed_us = ow_test_now_us() - t0;
    return ok && *elapsed_us < 500000;
}

static bool ow_test_step_v1(struct ow_test_daemon *dp,
                            struct ow_live_host *host,
                            struct ow_live_frame_state *fs,
                            int64_t *v1_us, double *noop_poll_us)
{
    if (!ow_test_compile_and_poll(dp, host, k_ow_mod_v1,
                                  sizeof(k_ow_mod_v1) - 1u, v1_us))
        return false;
    if (!host->active || host->active_generation != 1u ||
        host->swap_count != 1u || !ow_live_host_step(host, fs))
        return false;
    if (strcmp(fs->banner_text, "SUNNY CRUISE V1") != 0 ||
        fabsf(fs->speed_scale - 1.25f) >= 0.001f ||
        fabsf(fs->snow_boost - 0.10f) >= 0.001f || fs->generation != 1u)
        return false;
    int64_t pt0 = ow_test_now_us();
    for (int i = 0; i < 100; ++i) {
        if (ow_live_host_poll(host))
            return false;
    }
    *noop_poll_us = (double)(ow_test_now_us() - pt0) / 100.0;
    return true;
}

static bool ow_test_step_v2(struct ow_test_daemon *dp,
                            struct ow_live_host *host,
                            struct ow_live_frame_state *fs, int64_t *v2_us)
{
    if (!ow_test_compile_and_poll(dp, host, k_ow_mod_v2,
                                  sizeof(k_ow_mod_v2) - 1u, v2_us))
        return false;
    fs->tick = 2u;
    if (!host->active || host->active_generation != 2u ||
        host->swap_count != 2u || !ow_live_host_step(host, fs))
        return false;
    return strcmp(fs->banner_text, "BLIZZARD TURBO V2") == 0 &&
           fabsf(fs->speed_scale - 2.50f) < 0.001f &&
           fabsf(fs->snow_boost - 0.75f) < 0.001f && fs->generation == 2u &&
           fabsf(fs->player_x - 3.0f) < 0.001f &&
           fabsf(fs->player_z - 9.0f) < 0.001f;
}

static bool ow_test_expect_reject(const char *publish_dir,
                                  struct ow_live_host *host, const void *body,
                                  size_t len, uint64_t expect_rejects)
{
    return ow_test_write_tampered_live_bytes(publish_dir, "openworld_live",
                                             body, len) &&
           !ow_live_host_poll(host) && host->reject_count == expect_rejects &&
           host->active && host->active_generation == 2u;
}

static bool ow_test_reject_malformed(const char *publish_dir,
                                     struct ow_live_host *host)
{
    char buf[PATH_MAX + 256];
    int n = snprintf(buf, sizeof(buf), "%s\n%s\n5\nextra\n", host->active_path,
                     host->active_sha3);
    if (n <= 0 || (size_t)n >= sizeof(buf) ||
        !ow_test_expect_reject(publish_dir, host, buf, (size_t)n, 3u))
        return false;

    n = snprintf(buf, sizeof(buf), "%s\n%s\n6", host->active_path,
                 host->active_sha3);
    if (n <= 0 || (size_t)n >= sizeof(buf) ||
        !ow_test_expect_reject(publish_dir, host, buf, (size_t)n, 4u))
        return false;

    n = snprintf(buf, sizeof(buf), "%sX\n%s\n7\n", host->active_path,
                 host->active_sha3);
    if (n <= 0 || (size_t)n >= sizeof(buf))
        return false;
    buf[strlen(host->active_path)] = '\0';
    return ow_test_expect_reject(publish_dir, host, buf, (size_t)n, 5u);
}

static bool ow_test_reject_symlink(const char *root, const char *publish_dir,
                                   struct ow_live_host *host)
{
    char outside_so[PATH_MAX], link_inside[PATH_MAX], buf[PATH_MAX + 128];
    int o_len = snprintf(outside_so, sizeof(outside_so), "%s/outside_mod.so",
                         root);
    int l_len = snprintf(link_inside, sizeof(link_inside), "%s/escape_link.so",
                         publish_dir);
    if (o_len <= 0 || (size_t)o_len >= sizeof(outside_so) || l_len <= 0 ||
        (size_t)l_len >= sizeof(link_inside))
        return false;
    if (link(host->active_path, outside_so) != 0 ||
        symlink(outside_so, link_inside) != 0)
        return false;
    int n = snprintf(buf, sizeof(buf), "escape_link.so\n%s\n8\n",
                     host->active_sha3);
    return n > 0 && (size_t)n < sizeof(buf) &&
           ow_test_expect_reject(publish_dir, host, buf, (size_t)n, 6u);
}

static bool ow_test_step_rejects(const char *root, const char *publish_dir,
                                 struct ow_live_host *host,
                                 struct ow_live_frame_state *fs)
{
    const char *escape_live =
        "../outside.so\n"
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "3\n";
    char bad_sha[PATH_MAX + 128];
    int n = snprintf(bad_sha, sizeof(bad_sha),
                     "%s\n0000000000000000000000000000000000000000000000000000000000000000\n4\n",
                     host->active_path);
    if (!ow_test_expect_reject(publish_dir, host, escape_live,
                               strlen(escape_live), 1u) ||
        n <= 0 || (size_t)n >= sizeof(bad_sha) ||
        !ow_test_expect_reject(publish_dir, host, bad_sha, (size_t)n, 2u))
        return false;
    if (!ow_test_reject_malformed(publish_dir, host) ||
        !ow_test_reject_symlink(root, publish_dir, host))
        return false;
    return ow_live_host_step(host, fs) &&
           strcmp(fs->banner_text, "BLIZZARD TURBO V2") == 0;
}

static bool ow_test_finish_daemon(struct ow_test_daemon *dp)
{
    char raw[OW_TEST_LINE_CAP];
    struct json_value j = {0};
    bool ok = ow_test_write_all(dp->to_fd, "QUIT\n", 5u) &&
              ow_test_read_json(dp, &j, raw);
    json_free(&j);
    close(dp->to_fd);
    fclose(dp->from);
    int st = 0;
    while (waitpid(dp->pid, &st, 0) < 0 && errno == EINTR) {}
    return ok && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static bool ow_test_run(const char *builder, const char *plan, const char *root)
{
    char cache_dir[PATH_MAX], publish_dir[PATH_MAX];
    if (!ow_test_format_arg(cache_dir, sizeof(cache_dir), root, "/cache") ||
        !ow_test_format_arg(publish_dir, sizeof(publish_dir), root, "/publish"))
        return false;

    struct ow_test_daemon dp = {0};
    if (!ow_test_spawn(builder, plan, cache_dir, publish_dir, &dp))
        return false;

    char raw[OW_TEST_LINE_CAP];
    struct json_value j = {0};
    bool ok = ow_test_read_json(&dp, &j, raw) &&
              json_get_bool(json_get(&j, "pch_warm"));
    json_free(&j);

    struct ow_live_host host;
    struct ow_live_frame_state fs = {
        .tick = 1u, .dt = 1.0f / 60.0f, .player_x = 3.0f, .player_z = 9.0f,
        .speed_scale = 1.0f, .snow_boost = 0.0f,
    };
    int64_t v1_us = 0, v2_us = 0;
    double noop_poll_us = 0.0;
    ok = ok && ow_live_host_init(&host, publish_dir, "openworld_live") &&
         !ow_live_host_poll(&host) && !host.active &&
         ow_test_step_v1(&dp, &host, &fs, &v1_us, &noop_poll_us) &&
         ow_test_step_v2(&dp, &host, &fs, &v2_us) &&
         ow_test_step_rejects(root, publish_dir, &host, &fs);

    ow_live_host_shutdown(&host);
    ok = ok && !host.active && host.handle == NULL;
    if (!ow_test_finish_daemon(&dp))
        ok = false;

    if (ok) {
        printf("OPENWORLD_LIVE_MOD_PROOF v1_load_ms=%.2f v2_hotswap_ms=%.2f "
               "noop_poll_us=%.2f swaps=%" PRIu64 " rejects=%" PRIu64 "\n",
               (double)v1_us / 1000.0, (double)v2_us / 1000.0, noop_poll_us,
               host.swap_count, host.reject_count);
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
    const char *base = getenv("TMPDIR");
    if (!base || !base[0])
        base = "/tmp";
    char root[PATH_MAX];
    int n = snprintf(root, sizeof(root), "%s/ow-live-mod-test.XXXXXX", base);
    if (n <= 0 || (size_t)n >= sizeof(root) || !mkdtemp(root))
        return 1;
    bool ok = ow_test_run(argv[1], argv[2], root);
    if (nftw(root, ow_test_rm_cb, 16, FTW_DEPTH | FTW_PHYS) != 0)
        ok = false;
    fprintf(stderr, "openworld live module host test %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
