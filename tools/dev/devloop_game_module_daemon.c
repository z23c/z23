/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Run a persistent streaming C23 hot-compiler daemon over stdin/stdout. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "devloop_game_module_build.h"
#include "base/hex.h"
#include "base/safe_alloc.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

enum {
    HOTCC_MAX_STREAM_BYTES = 1048576,
    HOTCC_CMD_LINE_CAP = 512,
    HOTCC_ERR_BUF_CAP = 2048,
    HOTCC_MAX_MODULES = 64,
    HOTCC_MOD_NAME_MAX = 40,
};

struct module_gen_slot {
    char name[HOTCC_MOD_NAME_MAX + 1];
    uint64_t generation;
};

struct daemon_ctx {
    const struct zcl_game_module_daemon_options *opt;
    char stream_dir[PATH_MAX];
    bool pch_warm;
    uint64_t requests;
    uint64_t fallback_gen;
    struct module_gen_slot modules[HOTCC_MAX_MODULES];
    size_t module_count;
};

struct compile_req {
    char target[16];
    char module[64];
    size_t byte_len;
    bool win64;
    bool valid_target;
    bool valid_module;
};

static bool hotcc_has_dotdot(const char *path)
{
    const char *p = path;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len == 2 && p[0] == '.' && p[1] == '.')
            return true;
        if (!slash) break;
        p = slash + 1;
    }
    return false;
}

static bool valid_daemon_path(const char *path)
{
    if (!path || !*path) return false;
    size_t len = 0;
    for (; path[len] != '\0'; ++len) {
        unsigned char c = (unsigned char)path[len];
        if (c < 0x20u || c == 0x7fu) return false;
    }
    return len < PATH_MAX - 128 && !hotcc_has_dotdot(path);
}

static bool ensure_dir_0700(const char *path)
{
    char buf[PATH_MAX];
    size_t len = strlen(path);
    if (!len || len >= sizeof buf) return false;
    memcpy(buf, path, len + 1);
    for (size_t i = 1; i < len; ++i) {
        if (buf[i] != '/') continue;
        buf[i] = '\0';
        if (mkdir(buf, 0700) != 0 && errno != EEXIST) return false;
        buf[i] = '/';
    }
    if (mkdir(buf, 0700) != 0 && errno != EEXIST) return false;
    struct stat st;
    return stat(buf, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool is_mod_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-';
}

static bool hotcc_valid_module_name(const char *name)
{
    size_t len = strlen(name);
    if (len < 1 || len > HOTCC_MOD_NAME_MAX || name[0] == '-')
        return false;
    for (size_t i = 0; i < len; ++i) {
        if (!is_mod_char((unsigned char)name[i])) return false;
    }
    return true;
}

static void hotcc_write_json_str(const char *text)
{
    fputc('"', stdout);
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p == '"' || *p == '\\') {
            fputc('\\', stdout);
            fputc(*p, stdout);
        } else if (*p == '\n') {
            fputs("\\n", stdout);
        } else if (*p == '\r') {
            fputs("\\r", stdout);
        } else if (*p == '\t') {
            fputs("\\t", stdout);
        } else if (*p < 0x20) {
            printf("\\u%04x", (unsigned)*p);
        } else {
            fputc(*p, stdout);
        }
    }
    fputc('"', stdout);
}

static bool hotcc_emit_error(const char *target, const char *module, const char *msg)
{
    fputs("{\"schema\":\"zcl.hotcc_daemon.v1\",\"ok\":false", stdout);
    if (target && *target) {
        fputs(",\"target\":", stdout);
        hotcc_write_json_str(target);
    }
    if (module && *module) {
        fputs(",\"module\":", stdout);
        hotcc_write_json_str(module);
    }
    fputs(",\"error_msg\":", stdout);
    hotcc_write_json_str(msg && *msg ? msg : "compile failed");
    fputs("}\n", stdout);
    return fflush(stdout) == 0;
}

static bool hotcc_emit_success(const struct compile_req *req, uint64_t gen,
                               const char *published_path,
                               const struct zcl_game_module_receipt *receipt)
{
    fputs("{\"schema\":\"zcl.hotcc_daemon.v1\",\"ok\":true,\"target\":", stdout);
    hotcc_write_json_str(req->target);
    fputs(",\"module\":", stdout);
    hotcc_write_json_str(req->module);
    printf(",\"generation\":%" PRIu64 ",\"published_path\":", gen);
    hotcc_write_json_str(published_path);
    printf(",\"image_sha3\":\"%s\",\"pch_hit\":%s,\"compile_us\":%" PRId64
           ",\"link_us\":%" PRId64 ",\"total_us\":%" PRId64
           ",\"make_invocations\":%zu}\n",
           receipt->image_sha3, receipt->pch_hit ? "true" : "false",
           receipt->compile_us, receipt->link_us, receipt->total_us,
           receipt->make_invocations);
    return fflush(stdout) == 0;
}

static bool hotcc_write_all_fd(int fd, const unsigned char *data, size_t len)
{
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        written += (size_t)n;
    }
    return true;
}

static bool hotcc_write_file_atomic(const char *dir, const char *tag, const char *dest,
                                    const unsigned char *data, size_t len)
{
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof tmp, "%s/.%s.tmp.XXXXXX", dir, tag);
    if (n < 0 || (size_t)n >= sizeof tmp) return false;
    int fd = mkstemp(tmp);
    if (fd < 0) return false;
    bool ok = hotcc_write_all_fd(fd, data, len) && fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    if (ok && rename(tmp, dest) != 0) ok = false;
    if (!ok) (void)unlink(tmp);
    return ok;
}

static bool stage_stream_source(const struct daemon_ctx *ctx, const char *module,
                                const unsigned char *data, size_t len,
                                const unsigned char digest[SHA3_256_OUTPUT_SIZE],
                                const char src_hex[65], char out_path[PATH_MAX])
{
    int n = snprintf(out_path, PATH_MAX, "%s/%s_%.16s.c", ctx->stream_dir, module, src_hex);
    if (n < 0 || (size_t)n >= PATH_MAX) return false;
    struct stat st;
    if (lstat(out_path, &st) == 0 && S_ISREG(st.st_mode) &&
        (uintmax_t)st.st_size == (uintmax_t)len) {
        unsigned char existing[SHA3_256_OUTPUT_SIZE];
        if (zcl_game_module_hash_file(out_path, existing, false) &&
            memcmp(existing, digest, sizeof existing) == 0)
            return true;
    }
    return hotcc_write_file_atomic(ctx->stream_dir, "src", out_path, data, len);
}

static uint64_t module_next_gen(const struct daemon_ctx *ctx, const char *name)
{
    uint64_t cur = 0;
    bool found = false;
    for (size_t i = 0; i < ctx->module_count; ++i) {
        if (strcmp(ctx->modules[i].name, name) == 0) {
            cur = ctx->modules[i].generation;
            found = true;
            break;
        }
    }
    if (!found && ctx->module_count >= HOTCC_MAX_MODULES)
        cur = ctx->fallback_gen;
    if (cur == UINT64_MAX) return 0;
    return cur + 1;
}

static void module_commit_gen(struct daemon_ctx *ctx, const char *name, uint64_t gen)
{
    for (size_t i = 0; i < ctx->module_count; ++i) {
        if (strcmp(ctx->modules[i].name, name) == 0) {
            ctx->modules[i].generation = gen;
            return;
        }
    }
    if (ctx->module_count < HOTCC_MAX_MODULES) {
        size_t len = strlen(name);
        memcpy(ctx->modules[ctx->module_count].name, name, len + 1);
        ctx->modules[ctx->module_count].generation = gen;
        ctx->module_count++;
    } else {
        ctx->fallback_gen = gen;
    }
}

static void read_err_fd(int fd, char err_buf[HOTCC_ERR_BUF_CAP])
{
    err_buf[0] = '\0';
    if (lseek(fd, 0, SEEK_SET) < 0) return;
    size_t used = 0;
    while (used + 1 < HOTCC_ERR_BUF_CAP) {
        ssize_t n = read(fd, err_buf + used, HOTCC_ERR_BUF_CAP - 1 - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        used += (size_t)n;
    }
    err_buf[used] = '\0';
    while (used > 0 && (err_buf[used - 1] == '\n' || err_buf[used - 1] == '\r'))
        err_buf[--used] = '\0';
}

static bool run_build_capturing_stderr(const struct daemon_ctx *ctx,
                                       const struct zcl_game_module_options *opt,
                                       struct zcl_game_module_receipt *receipt,
                                       char err_buf[HOTCC_ERR_BUF_CAP])
{
    err_buf[0] = '\0';
    char err_path[PATH_MAX];
    int n = snprintf(err_path, sizeof err_path, "%s/.stderr.XXXXXX", ctx->stream_dir);
    if (n < 0 || (size_t)n >= sizeof err_path) return false;
    int err_fd = mkstemp(err_path);
    if (err_fd < 0) return false;
    (void)fcntl(err_fd, F_SETFD, FD_CLOEXEC);
    (void)unlink(err_path);
    int saved = dup(STDERR_FILENO);
    if (saved < 0) {
        close(err_fd);
        return false;
    }
    (void)fcntl(saved, F_SETFD, FD_CLOEXEC);
    fflush(stderr);
    bool ok = dup2(err_fd, STDERR_FILENO) >= 0 && zcl_game_module_build(opt, receipt);
    fflush(stderr);
    while (dup2(saved, STDERR_FILENO) < 0 && errno == EINTR) {}
    close(saved);
    if (!ok) read_err_fd(err_fd, err_buf);
    close(err_fd);
    return ok;
}

static bool write_live_pointer(const struct daemon_ctx *ctx, const char *module,
                               const char *published_path, const char *image_sha3,
                               uint64_t gen)
{
    char live_path[PATH_MAX];
    int n = snprintf(live_path, sizeof live_path, "%s/%s.live",
                     ctx->opt->publish_dir, module);
    if (n < 0 || (size_t)n >= sizeof live_path) return false;
    char body[PATH_MAX + 128];
    int blen = snprintf(body, sizeof body, "%s\n%s\n%" PRIu64 "\n",
                        published_path, image_sha3, gen);
    if (blen < 0 || (size_t)blen >= sizeof body) return false;
    return hotcc_write_file_atomic(ctx->opt->publish_dir, "live", live_path,
                                   (const unsigned char *)body, (size_t)blen);
}

static bool hotcc_parse_u64_strict(const char *s, size_t *out)
{
    if (!s || s[0] < '0' || s[0] > '9') return false;
    char *end = NULL;
    errno = 0;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno || !end || *end != '\0' || val > SIZE_MAX) return false;
    *out = (size_t)val;
    return true;
}

static bool is_nonspace_ws(unsigned char c)
{
    return c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r';
}

static bool split_three_tokens(const char *args, const char *tok[3], size_t len[3])
{
    if (!args || !*args || args[0] == ' ') return false;
    const char *p = args;
    for (int i = 0; i < 3; ++i) {
        tok[i] = p;
        while (*p && *p != ' ') {
            if (is_nonspace_ws((unsigned char)*p)) return false;
            ++p;
        }
        len[i] = (size_t)(p - tok[i]);
        if (len[i] == 0) return false;
        if (i < 2) {
            if (*p != ' ') return false;
            ++p;
        }
    }
    return *p == '\0';
}

static void copy_preview(char *dst, size_t cap, const char *src, size_t len)
{
    size_t n = len < cap - 1 ? len : cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool parse_compile_header(const char *args, struct compile_req *req)
{
    *req = (struct compile_req){0};
    const char *tok[3] = {0};
    size_t len[3] = {0};
    if (!split_three_tokens(args, tok, len) || len[2] >= 32)
        return false;

    char len_tok[32];
    memcpy(len_tok, tok[2], len[2]);
    len_tok[len[2]] = '\0';
    if (!hotcc_parse_u64_strict(len_tok, &req->byte_len))
        return false;

    copy_preview(req->target, sizeof req->target, tok[0], len[0]);
    copy_preview(req->module, sizeof req->module, tok[1], len[1]);

    bool target_fits = len[0] < sizeof req->target;
    bool module_fits = len[1] < sizeof req->module;
    req->valid_target = target_fits &&
                        (strcmp(req->target, "linux") == 0 ||
                         strcmp(req->target, "win64") == 0);
    req->win64 = target_fits && strcmp(req->target, "win64") == 0;
    req->valid_module = module_fits && hotcc_valid_module_name(req->module);
    return true;
}

static bool read_exact_stdin(unsigned char *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        size_t n = fread(buf + got, 1, len - got, stdin);
        if (n == 0) return false;
        got += n;
    }
    return true;
}

static bool execute_compile(struct daemon_ctx *ctx, const struct compile_req *req,
                            const unsigned char *payload)
{
    ctx->requests++;
    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    char src_hex[65];
    sha3_256(payload, req->byte_len, digest);
    zcl_hex_encode(digest, sizeof digest, src_hex);

    char src_path[PATH_MAX], out_path[PATH_MAX];
    if (!stage_stream_source(ctx, req->module, payload, req->byte_len, digest, src_hex, src_path))
        return hotcc_emit_error(req->target, req->module, "cannot stage streamed C23 source");

    uint64_t gen = module_next_gen(ctx, req->module);
    if (gen == 0)
        return hotcc_emit_error(req->target, req->module, "module generation overflow");
    int n = snprintf(out_path, sizeof out_path, "%s/%s_gen%" PRIu64 "_%.8s.%s",
                     ctx->opt->publish_dir, req->module, gen, src_hex,
                     req->win64 ? "dll" : "so");
    if (n < 0 || (size_t)n >= sizeof out_path)
        return hotcc_emit_error(req->target, req->module, "published path too long");

    char *sources[1] = {src_path};
    struct zcl_game_module_options bopt = {
        .plan = ctx->opt->plan,
        .out = out_path,
        .cache_dir = ctx->opt->cache_dir,
        .sources = sources,
        .source_count = 1,
        .jobs = ctx->opt->jobs,
        .pch = ctx->opt->pch,
        .win64 = req->win64,
    };
    struct zcl_game_module_receipt receipt = {0};
    char err_buf[HOTCC_ERR_BUF_CAP];
    if (!run_build_capturing_stderr(ctx, &bopt, &receipt, err_buf))
        return hotcc_emit_error(req->target, req->module, err_buf);
    if (!write_live_pointer(ctx, req->module, out_path, receipt.image_sha3, gen))
        return hotcc_emit_error(req->target, req->module, "cannot update live pointer");
    module_commit_gen(ctx, req->module, gen);
    return hotcc_emit_success(req, gen, out_path, &receipt);
}

static bool handle_compile(struct daemon_ctx *ctx, const char *args, bool *fatal)
{
    struct compile_req req;
    if (!parse_compile_header(args, &req)) {
        *fatal = true;
        return hotcc_emit_error(NULL, NULL, "malformed COMPILE command");
    }
    if (req.byte_len > HOTCC_MAX_STREAM_BYTES) {
        *fatal = true;
        return hotcc_emit_error(req.target, req.module, "source exceeds 1 MiB cap");
    }
    if (req.byte_len == 0) {
        *fatal = true;
        return hotcc_emit_error(req.target, req.module, "empty source payload");
    }

    unsigned char *payload = zcl_malloc(req.byte_len, "hotcc stream source");
    if (!payload) {
        *fatal = true;
        return hotcc_emit_error(req.target, req.module, "out of memory");
    }
    if (!read_exact_stdin(payload, req.byte_len)) {
        free(payload);
        *fatal = true;
        return hotcc_emit_error(req.target, req.module, "truncated source payload");
    }
    if (!req.valid_target || !req.valid_module) {
        free(payload);
        return hotcc_emit_error(req.target, req.module, "invalid target or module name");
    }
    if (memchr(payload, '\0', req.byte_len) != NULL) {
        free(payload);
        return hotcc_emit_error(req.target, req.module, "NUL byte in source payload");
    }
    bool ok = execute_compile(ctx, &req, payload);
    free(payload);
    return ok;
}

static int dispatch_command(struct daemon_ctx *ctx, const char *line, bool *done)
{
    if (strcmp(line, "PING") == 0) {
        printf("{\"schema\":\"zcl.hotcc_daemon.v1\",\"ok\":true,\"event\":\"pong\","
               "\"requests\":%" PRIu64 ",\"pch_warm\":%s}\n",
               ctx->requests, ctx->pch_warm ? "true" : "false");
        return fflush(stdout) == 0 ? 0 : 1;
    }
    if (strcmp(line, "QUIT") == 0) {
        *done = true;
        printf("{\"schema\":\"zcl.hotcc_daemon.v1\",\"event\":\"bye\","
               "\"requests\":%" PRIu64 "}\n", ctx->requests);
        return fflush(stdout) == 0 ? 0 : 1;
    }
    if (strncmp(line, "COMPILE ", 8) == 0) {
        bool fatal = false;
        return handle_compile(ctx, line + 8, &fatal) && !fatal ? 0 : 1;
    }
    return hotcc_emit_error(NULL, NULL, "unknown command") ? 0 : 1;
}

enum cmd_line_status {
    CMD_LINE_OK = 0,
    CMD_LINE_EOF = 1,
    CMD_LINE_ERR = -1,
};

static enum cmd_line_status read_cmd_line(char line[HOTCC_CMD_LINE_CAP], const char **err_out)
{
    size_t len = 0;
    for (;;) {
        int c = fgetc(stdin);
        if (c == EOF) {
            if (ferror(stdin)) {
                *err_out = "stdin read error";
                return CMD_LINE_ERR;
            }
            if (len == 0) return CMD_LINE_EOF;
            break;
        }
        if (c == '\0') {
            *err_out = "NUL byte in command line";
            return CMD_LINE_ERR;
        }
        if (c == '\n') {
            if (len > 0 && line[len - 1] == '\r') --len;
            break;
        }
        if (len == HOTCC_CMD_LINE_CAP - 1) {
            *err_out = "command line too long";
            return CMD_LINE_ERR;
        }
        line[len++] = (char)c;
    }
    line[len] = '\0';
    return CMD_LINE_OK;
}

static int serve_loop(struct daemon_ctx *ctx)
{
    char line[HOTCC_CMD_LINE_CAP];
    for (;;) {
        const char *err = NULL;
        enum cmd_line_status st = read_cmd_line(line, &err);
        if (st == CMD_LINE_EOF) return 0;
        if (st != CMD_LINE_OK) {
            (void)hotcc_emit_error(NULL, NULL, err);
            return 1;
        }
        bool done = false;
        int rc = dispatch_command(ctx, line, &done);
        if (rc != 0 || done) return rc;
    }
}

static bool init_daemon_dirs(struct daemon_ctx *ctx)
{
    int n = snprintf(ctx->stream_dir, sizeof ctx->stream_dir, "%s/stream", ctx->opt->cache_dir);
    if (n < 0 || (size_t)n >= sizeof ctx->stream_dir) return false;
    return ensure_dir_0700(ctx->opt->cache_dir) &&
           ensure_dir_0700(ctx->opt->publish_dir) &&
           ensure_dir_0700(ctx->stream_dir);
}

int zcl_game_module_daemon_run(const struct zcl_game_module_daemon_options *opt)
{
    int64_t started = zcl_game_module_monotonic_us();
    if (!opt || !valid_daemon_path(opt->plan) || !valid_daemon_path(opt->cache_dir) ||
        !valid_daemon_path(opt->publish_dir) || !opt->jobs) {
        fprintf(stderr, "game-module-daemon: invalid daemon paths or job count\n");
        return 2;
    }
    struct daemon_ctx ctx = {.opt = opt};
    if (!init_daemon_dirs(&ctx)) {
        fprintf(stderr, "game-module-daemon: cannot prepare cache or publish directory\n");
        return 1;
    }
    if (!zcl_game_module_prepare_daemon(opt->plan, opt->cache_dir, opt->pch, &ctx.pch_warm))
        return 1;
    int64_t startup_us = zcl_game_module_monotonic_us() - started;
    printf("{\"schema\":\"zcl.hotcc_daemon.v1\",\"event\":\"ready\",\"pch_warm\":%s,"
           "\"startup_us\":%" PRId64 "}\n",
           ctx.pch_warm ? "true" : "false", startup_us);
    if (fflush(stdout) != 0) return 1;
    return serve_loop(&ctx);
}
