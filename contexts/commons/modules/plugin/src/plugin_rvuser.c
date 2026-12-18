/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: deterministic interface-3 execution of a verified RV64 plugin. */

#include "plugin/plugin_run.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PRU_HANDLE UINT64_C(1)
#define PRU_WORK_PER_MS UINT64_C(10000)
#define PRU_SYSCALLS_PER_MS 4u
#define PRU_DEFAULT_TIMEOUT_MS 5000u

enum {
    PRU_EIO = 5,
    PRU_EBADF = 9,
    PRU_EACCES = 13,
    PRU_EBUSY = 16,
    PRU_EINVAL = 22
};

struct pru_ctx {
    const struct plugin_rvuser_options *options;
    struct plugin_rvuser_result *result;
    const struct plugin_hostcall_handlers *handlers;
    uint32_t grants;
    size_t stdin_off;
    bool channel_open;
    bool reply_pending;
    size_t reply_len;
    unsigned hostcalls;
    uint8_t reply[PLUGIN_HOSTCALL_MAX_FRAME];
};

static size_t pru_read(void *context, uint8_t *buf, size_t n)
{
    struct pru_ctx *ctx = context;
    const struct plugin_rvuser_options *o = ctx->options;
    if (ctx->stdin_off >= o->stdin_len)
        return 0;
    size_t left = o->stdin_len - ctx->stdin_off;
    if (n > left)
        n = left;
    memcpy(buf, o->stdin_data + ctx->stdin_off, n);
    ctx->stdin_off += n;
    return n;
}

static size_t pru_write(void *context, int fd, const uint8_t *buf, size_t n)
{
    struct pru_ctx *ctx = context;
    struct plugin_rvuser_result *r = ctx->result;
    if (fd != 1 && fd != 2)
        return 0;
    char *dst = fd == 1 ? r->out : r->err;
    size_t *used = fd == 1 ? &r->out_len : &r->err_len;
    bool *cut = fd == 1 ? &r->out_cut : &r->err_cut;
    size_t room = PLUGIN_RVUSER_CAPTURE_MAX - *used;
    size_t take = n < room ? n : room;
    if (take) {
        memcpy(dst + *used, buf, take);
        *used += take;
        dst[*used] = '\0';
    }
    if (take != n)
        *cut = true;
    return n;
}

static bool pru_has_clock(const struct plugin_rvuser_options *o)
{
    for (unsigned i = 0; plugin_capability_name(i); i++)
        if (strcmp(plugin_capability_name(i), "clock") == 0)
            return (o->capabilities & (1u << i)) != 0;
    return false;
}

static int pru_clock(void *context, uint32_t clock_id, uint64_t *ns)
{
    struct pru_ctx *ctx = context;
    if (!ns || !pru_has_clock(ctx->options) || (clock_id != 0 && clock_id != 4))
        return -1;
    *ns = 0;
    return 0;
}

static bool pru_channel(const struct pru_ctx *ctx, uint64_t handle)
{
    return ctx->channel_open && handle == PRU_HANDLE;
}

static int pru_open(void *context, const char *path,
                    const struct rvuser_open_req *req, uint64_t *handle)
{
    struct pru_ctx *ctx = context;
    if (!path || !req || !handle)
        return PRU_EINVAL;
    if (strcmp(path, PLUGIN_RVUSER_HOSTCALL_PATH) != 0)
        return PRU_EACCES;
    if (!req->read || !req->write || req->create || req->trunc || req->excl)
        return PRU_EACCES;
    if (ctx->channel_open)
        return PRU_EBUSY;
    ctx->channel_open = true;
    ctx->reply_pending = false;
    ctx->reply_len = 0;
    *handle = PRU_HANDLE;
    return 0;
}

static int64_t pru_hostcall(struct pru_ctx *ctx, const uint8_t *buf, size_t n)
{
    struct plugin_hostcall_frame request;
    size_t used = 0;
    enum plugin_hostcall_status st = plugin_hostcall_decode(buf, n, &request, &used);
    if (st != PLUGIN_HOSTCALL_OK || used != n ||
        request.kind != PLUGIN_HOSTCALL_KIND_REQUEST)
        return -PRU_EINVAL;
    size_t reply_len = 0;
    (void)plugin_hostcall_dispatch(&request, ctx->grants, ctx->handlers,
                                   ctx->reply, sizeof ctx->reply, &reply_len);
    if (reply_len == 0 || reply_len > sizeof ctx->reply)
        return -PRU_EIO;
    ctx->reply_len = reply_len;
    ctx->reply_pending = true;
    ctx->hostcalls++;
    ctx->result->hostcalls = ctx->hostcalls;
    return (int64_t)n;
}

static int64_t pru_pwrite(void *context, uint64_t handle, const uint8_t *buf,
                          size_t n, uint64_t off)
{
    struct pru_ctx *ctx = context;
    if (!pru_channel(ctx, handle))
        return -PRU_EBADF;
    if (off != 0 || n == 0 || n > PLUGIN_HOSTCALL_MAX_FRAME || ctx->reply_pending)
        return -PRU_EINVAL;
    if (ctx->hostcalls >= PLUGIN_RVUSER_HOSTCALL_MAX)
        return -PRU_EBUSY;
    return pru_hostcall(ctx, buf, n);
}

static int64_t pru_pread(void *context, uint64_t handle, uint8_t *buf,
                         size_t n, uint64_t off)
{
    struct pru_ctx *ctx = context;
    if (!pru_channel(ctx, handle))
        return -PRU_EBADF;
    if (!ctx->reply_pending || off > ctx->reply_len)
        return -PRU_EINVAL;
    size_t start = (size_t)off;
    size_t left = ctx->reply_len - start;
    if (n > left)
        n = left;
    memcpy(buf, ctx->reply + start, n);
    if (start + n == ctx->reply_len)
        ctx->reply_pending = false;
    return (int64_t)n;
}

static void pru_close(void *context, uint64_t handle)
{
    struct pru_ctx *ctx = context;
    if (!pru_channel(ctx, handle))
        return;
    ctx->channel_open = false;
    ctx->reply_pending = false;
    ctx->reply_len = 0;
}

static int64_t pru_fsize(void *context, uint64_t handle)
{
    struct pru_ctx *ctx = context;
    if (!pru_channel(ctx, handle))
        return -PRU_EBADF;
    return ctx->reply_pending ? (int64_t)ctx->reply_len : 0;
}

void plugin_rvuser_result_free(struct plugin_rvuser_result *result)
{
    if (!result)
        return;
    free(result->out);
    free(result->err);
    memset(result, 0, sizeof *result);
}

static bool pru_capture_init(struct plugin_rvuser_result *result)
{
    result->out = zcl_calloc(PLUGIN_RVUSER_CAPTURE_MAX + 1u, 1, "plugin-rv-out");
    result->err = zcl_calloc(PLUGIN_RVUSER_CAPTURE_MAX + 1u, 1, "plugin-rv-err");
    if (result->out && result->err)
        return true;
    plugin_rvuser_result_free(result);
    return false;
}

static bool pru_image_hash(const uint8_t *image, size_t len, const char *expected)
{
    uint8_t digest[64];
    char hex[PLUGIN_HEX_SHA3_512 + 1];
    zcl_sha3_512(image, len, digest);
    zcl_hex_encode(digest, sizeof digest, hex);
    return strcmp(hex, expected) == 0;
}

static enum plugin_rvuser_status pru_image_read(
    const char *path, const char *expected, uint8_t **image_out, size_t *len_out)
{
    *image_out = NULL;
    *len_out = 0;
    FILE *file = fopen(path, "rb");
    if (!file)
        return PLUGIN_RVUSER_IO;
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return PLUGIN_RVUSER_IO;
    }
    long end = ftell(file);
    if (end <= 0 || (unsigned long)end > PLUGIN_RVUSER_IMAGE_MAX ||
        fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return PLUGIN_RVUSER_IO;
    }
    size_t len = (size_t)end;
    uint8_t *image = zcl_malloc(len, "plugin-rv-image");
    if (!image) {
        fclose(file);
        return PLUGIN_RVUSER_NOMEM;
    }
    bool ok = fread(image, 1, len, file) == len && fgetc(file) == EOF;
    if (fclose(file) != 0)
        ok = false;
    if (!ok) {
        free(image);
        return PLUGIN_RVUSER_IO;
    }
    if (!pru_image_hash(image, len, expected)) {
        free(image);
        return PLUGIN_RVUSER_EXE_HASH;
    }
    *image_out = image;
    *len_out = len;
    return PLUGIN_RVUSER_OK;
}

static bool pru_options_valid(const struct plugin_rvuser_options *o)
{
    if (!o || !o->name || !o->name[0] || o->arg_count > PLUGIN_RVUSER_ARGS_MAX ||
        o->stdin_len > PLUGIN_RVUSER_STDIN_MAX ||
        (o->stdin_len && !o->stdin_data) || (o->arg_count && !o->args) ||
        o->timeout_ms > 60000)
        return false;
    for (size_t i = 0; i < o->arg_count; i++)
        if (!o->args[i])
            return false;
    return true;
}

static struct rvuser_limits pru_limits(const struct plugin_rvuser_options *o)
{
    uint32_t timeout = o->timeout_ms ? o->timeout_ms : PRU_DEFAULT_TIMEOUT_MS;
    return (struct rvuser_limits){
        .max_work = o->max_work ? o->max_work : (uint64_t)timeout * PRU_WORK_PER_MS,
        .max_syscalls = (uint64_t)timeout * PRU_SYSCALLS_PER_MS,
        .mem_bytes = o->mem_bytes ? o->mem_bytes : PLUGIN_RVUSER_MEMORY_BYTES,
        .stack_bytes = 0,
    };
}

static enum plugin_rvuser_status pru_execute(
    const uint8_t *image, size_t image_len,
    const struct plugin_rvuser_options *options,
    struct plugin_rvuser_result *result)
{
    static const struct plugin_hostcall_handlers none = {0};
    struct pru_ctx *ctx = zcl_calloc(1, sizeof *ctx, "plugin-rv-context");
    if (!ctx)
        return PLUGIN_RVUSER_NOMEM;
    ctx->options = options;
    ctx->result = result;
    ctx->handlers = options->hostcall ? options->hostcall : &none;
    ctx->grants = plugin_hostcall_grants_from_manifest(options->capabilities) &
                  ~(uint32_t)PLUGIN_HOSTCALL_CAP_WALLET;
    const char *argv[PLUGIN_RVUSER_ARGS_MAX + 2];
    argv[0] = options->name;
    for (size_t i = 0; i < options->arg_count; i++)
        argv[i + 1] = options->args[i];
    argv[options->arg_count + 1] = NULL;
    const char *envp[] = {NULL};
    struct rvuser_io io = {
        .ctx = ctx, .read = pru_read, .write = pru_write, .clock_ns = pru_clock,
        .open = pru_open, .pread = pru_pread, .pwrite = pru_pwrite,
        .close = pru_close, .fsize = pru_fsize,
    };
    int rc = rvuser_run(image, image_len, argv, envp, &io,
                        &result->limits, &result->vm);
    free(ctx);
    return rc == 0 ? PLUGIN_RVUSER_OK : PLUGIN_RVUSER_ARGUMENT;
}

enum plugin_rvuser_status plugin_rvuser_run_file(
    const char *path, const char *expected_sha3,
    const struct plugin_rvuser_options *options,
    struct plugin_rvuser_result *result)
{
    if (!result)
        return PLUGIN_RVUSER_ARGUMENT;
    memset(result, 0, sizeof *result);
    if (!path || !expected_sha3 || !pru_options_valid(options))
        return PLUGIN_RVUSER_ARGUMENT;
    uint8_t *image = NULL;
    size_t image_len = 0;
    enum plugin_rvuser_status st = pru_image_read(
        path, expected_sha3, &image, &image_len);
    if (st != PLUGIN_RVUSER_OK)
        return st;
    if (!pru_capture_init(result)) {
        free(image);
        return PLUGIN_RVUSER_NOMEM;
    }
    result->limits = pru_limits(options);
    st = pru_execute(image, image_len, options, result);
    free(image);
    return st;
}

const char *plugin_rvuser_status_code(enum plugin_rvuser_status status)
{
    static const char *const names[] = {
        "PLUGIN_RVUSER_OK", "PLUGIN_RVUSER_ARGUMENT", "PLUGIN_RVUSER_IO",
        "PLUGIN_RVUSER_EXE_HASH", "PLUGIN_RVUSER_NOMEM"
    };
    return (unsigned)status < sizeof names / sizeof names[0]
        ? names[status] : "PLUGIN_RVUSER_ARGUMENT";
}
