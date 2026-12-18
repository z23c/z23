/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: ops.release.index-verify — native read-only verifier for a signed
 *          z23-pindex-v1 multi-platform release index against a zrs1 owner pin
 *          file and detached z23-pindex-sig-v1 signatures (POSIX + Windows). */

#include "command/release_pindex_crypto.h"

#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/time_compat.h"

#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define OIV_CMD "ops.release.index-verify"
#define OIV_MAX_SIGS 8u
#define OIV_PATH_MAX 1024u

void release_pindex_cmd_fail(struct zcl_command_reply *reply, int exit_code,
                             const char *code, const char *phase,
                             const char *msg, const char *evidence)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, exit_code, code,
                           phase, false, false, msg, evidence);
}

const char *release_pindex_cmd_str(const struct zcl_command_request *req,
                                   const char *key)
{
    const struct json_value *v = req && req->input ? json_get(req->input, key) : NULL;
    const char *s = v && v->type == JSON_STR ? json_get_str(v) : NULL;
    return s && s[0] ? s : NULL;
}

#define oiv_fail release_pindex_cmd_fail
#define oiv_str release_pindex_cmd_str

static bool oiv_opt_u64(const struct zcl_command_request *req, const char *key,
                        uint64_t *out, bool *present)
{
    *present = false;
    const struct json_value *v = req && req->input ? json_get(req->input, key) : NULL;
    if (!v)
        return true;
    if (v->type != JSON_INT)
        return false;
    int64_t iv = json_get_int(v);
    if (iv < 0)
        return false;
    *out = (uint64_t)iv;
    *present = true;
    return true;
}

static FILE *oiv_open_regular(const char *path)
{
#if defined(_WIN32)
    return fopen(path, "rb");
#else
    struct stat st;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    FILE *fp = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
                   ? fdopen(fd, "rb")
                   : NULL;
    if (!fp)
        (void)close(fd);
    return fp;
#endif
}

static bool oiv_read_file(const char *path, char *buf, size_t cap,
                          size_t *out_len)
{
    *out_len = 0;
    if (!path || !*path || !buf || cap < 2u)
        return false;
    FILE *fp = oiv_open_regular(path);
    if (!fp)
        return false;
    size_t n = fread(buf, 1u, cap - 1u, fp);
    int extra = fgetc(fp);
    bool io_err = ferror(fp) != 0;
    (void)fclose(fp);
    if (io_err || extra != EOF || n == 0) {
        buf[0] = '\0';
        return false;
    }
    buf[n] = '\0';
    *out_len = n;
    return true;
}

static bool oiv_load_one_sig(const char *path, struct fd_pindex_sig *out_sig,
                             struct zcl_command_reply *reply, char *scratch,
                             size_t scratch_cap)
{
    size_t slen = 0;
    if (!oiv_read_file(path, scratch, scratch_cap, &slen)) {
        oiv_fail(reply, ZCL_COMMAND_EXIT_FAILED, "SIG_UNREADABLE", "read",
                 "signature file could not be read as a bounded regular file", path);
        return false;
    }
    enum fd_pindex_auth_err err = FD_PINDEX_AUTH_OK;
    if (!fd_pindex_sig_parse(scratch, slen, out_sig, &err)) {
        oiv_fail(reply, ZCL_COMMAND_EXIT_INVALID, "SIG_INVALID", "parse",
                 fd_pindex_auth_err_str(err), path);
        return false;
    }
    return true;
}

static bool oiv_load_sigs(const char *csv, struct fd_pindex_sig *sigs,
                          size_t *out_count, struct zcl_command_reply *reply,
                          char *scratch, size_t scratch_cap)
{
    *out_count = 0;
    const char *p = csv;
    while (*p) {
        if (*out_count >= OIV_MAX_SIGS) {
            oiv_fail(reply, ZCL_COMMAND_EXIT_INVALID, "TOO_MANY_SIGS",
                     "validate", "at most 8 signature files are supported", csv);
            return false;
        }
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == 0 || len >= OIV_PATH_MAX) {
            oiv_fail(reply, ZCL_COMMAND_EXIT_INVALID, "BAD_SIG_PATH",
                     "validate", "each sig_files entry must be a valid path", csv);
            return false;
        }
        char one_path[OIV_PATH_MAX];
        memcpy(one_path, p, len);
        one_path[len] = '\0';
        if (!oiv_load_one_sig(one_path, &sigs[*out_count], reply, scratch, scratch_cap))
            return false;
        (*out_count)++;
        if (!comma)
            break;
        p = comma + 1;
    }
    return *out_count > 0;
}

static bool oiv_append_mirrors(struct json_value *data,
                               const struct fd_platform_index *idx)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    bool ok = true;
    for (size_t i = 0; ok && i < idx->mirror_count; i++) {
        struct json_value item;
        json_init(&item);
        json_set_str(&item, idx->mirrors[i]);
        ok = json_push_back(&arr, &item);
        json_free(&item);
    }
    if (ok)
        ok = json_push_kv(data, "mirrors", &arr);
    json_free(&arr);
    return ok;
}

static bool oiv_append_platform(struct json_value *data,
                                const struct fd_platform_entry *pe)
{
    struct json_value obj;
    json_init(&obj);
    json_set_object(&obj);
    bool ok = json_push_kv_str(&obj, "triple", pe->triple) &&
              json_push_kv_str(&obj, "manifest_sha256", pe->manifest_sha256) &&
              json_push_kv_str(&obj, "installer_sha256", pe->installer_sha256) &&
              json_push_kv_str(&obj, "bootstrap_sha256", pe->bootstrap_sha256) &&
              json_push_kv(data, "platform", &obj);
    json_free(&obj);
    return ok;
}

static void oiv_render_ok(struct zcl_command_reply *reply,
                          const struct fd_platform_index *idx,
                          const struct fd_pindex_pin_set *pins,
                          size_t matched, const struct fd_platform_entry *pe)
{
    bool ok = json_push_kv_str(&reply->data, "schema", "zcl.ops_release_index_verify.v1") &&
              json_push_kv_str(&reply->data, "release_id", idx->release_id) &&
              json_push_kv_int(&reply->data, "seq", (int64_t)idx->seq) &&
              json_push_kv_int(&reply->data, "issued_at", (int64_t)idx->issued_at) &&
              json_push_kv_int(&reply->data, "expires_at", (int64_t)idx->expires_at) &&
              json_push_kv_int(&reply->data, "matched", (int64_t)matched) &&
              json_push_kv_int(&reply->data, "threshold", (int64_t)pins->threshold) &&
              json_push_kv_int(&reply->data, "platform_count", (int64_t)idx->platform_count) &&
              oiv_append_mirrors(&reply->data, idx) &&
              (!pe || oiv_append_platform(&reply->data, pe));
    if (!ok) {
        oiv_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "REPLY_RENDER_FAILED",
                 "render", "could not assemble index verification reply", OIV_CMD);
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
}

struct oiv_inputs {
    const char *index_file;
    const char *pin_file;
    const char *sig_files;
    const char *platform;
    uint64_t min_seq;
    uint64_t now_unix;
};

static bool oiv_parse_inputs(const struct zcl_command_request *req,
                             struct oiv_inputs *in,
                             struct zcl_command_reply *reply)
{
    memset(in, 0, sizeof(*in));
    in->index_file = oiv_str(req, "index_file");
    in->pin_file = oiv_str(req, "pin_file");
    in->sig_files = oiv_str(req, "sig_files");
    in->platform = oiv_str(req, "platform");
    if (!in->index_file || !in->pin_file || !in->sig_files) {
        oiv_fail(reply, ZCL_COMMAND_EXIT_INVALID, "MISSING_INPUT", "validate",
                 "index_file, pin_file, and sig_files are required", OIV_CMD);
        return false;
    }
    bool have_min = false, have_now = false;
    if (!oiv_opt_u64(req, "min_seq", &in->min_seq, &have_min) ||
        !oiv_opt_u64(req, "now_unix", &in->now_unix, &have_now)) {
        oiv_fail(reply, ZCL_COMMAND_EXIT_INVALID, "BAD_INPUT", "validate",
                 "min_seq and now_unix must be non-negative integers", OIV_CMD);
        return false;
    }
    if (!have_now || in->now_unix == 0)
        in->now_unix = (uint64_t)platform_time_wall_time_t();
    return true;
}

static bool oiv_load_index_and_pins(const struct oiv_inputs *in,
                                    char *index_buf, size_t *index_len,
                                    struct fd_pindex_pin_set *pins,
                                    struct zcl_command_reply *reply,
                                    char *scratch, size_t scratch_cap)
{
    if (!oiv_read_file(in->index_file, index_buf, FD_PINDEX_TEXT_MAX + 1u, index_len)) {
        oiv_fail(reply, ZCL_COMMAND_EXIT_FAILED, "INDEX_UNREADABLE", "read",
                 "platform index file could not be read", in->index_file);
        return false;
    }
    size_t pin_len = 0;
    if (!oiv_read_file(in->pin_file, scratch, scratch_cap, &pin_len)) {
        oiv_fail(reply, ZCL_COMMAND_EXIT_FAILED, "PINS_UNREADABLE", "read",
                 "owner pin file could not be read", in->pin_file);
        return false;
    }
    enum fd_pindex_auth_err err = FD_PINDEX_AUTH_OK;
    if (!fd_pindex_pins_parse(scratch, pin_len, pins, &err)) {
        oiv_fail(reply, ZCL_COMMAND_EXIT_INVALID, "PINS_INVALID", "parse",
                 fd_pindex_auth_err_str(err), in->pin_file);
        return false;
    }
    return true;
}

void zcl_native_handle_ops_release_index_verify(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
    struct oiv_inputs in;
    if (!oiv_parse_inputs(request, &in, reply))
        return;

    char *index_buf = zcl_reply_alloc(reply, FD_PINDEX_TEXT_MAX + 1u, "oiv.index");
    char *scratch = zcl_reply_alloc(reply, FD_PINDEX_SIG_TEXT_MAX + 1u, "oiv.scratch");
    struct fd_pindex_sig *sigs = zcl_reply_alloc(reply, sizeof(*sigs) * OIV_MAX_SIGS, "oiv.sigs");
    if (!index_buf || !scratch || !sigs) {
        oiv_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "OUT_OF_MEMORY", "alloc",
                 "could not allocate verification buffers", OIV_CMD);
        return;
    }

    size_t index_len = 0, sig_count = 0;
    struct fd_pindex_pin_set pins;
    if (!oiv_load_index_and_pins(&in, index_buf, &index_len, &pins, reply,
                                 scratch, FD_PINDEX_SIG_TEXT_MAX + 1u) ||
        !oiv_load_sigs(in.sig_files, sigs, &sig_count, reply,
                       scratch, FD_PINDEX_SIG_TEXT_MAX + 1u))
        return;

    struct fd_platform_index idx;
    size_t matched = 0;
    enum fd_pindex_auth_err aerr = FD_PINDEX_AUTH_OK;
    enum fd_pindex_err perr = FD_PINDEX_OK;
    if (!release_pindex_verify_real(index_buf, index_len, &pins, sigs, sig_count,
                                    in.now_unix, in.min_seq, &idx, &matched,
                                    &aerr, &perr)) {
        if (perr != FD_PINDEX_OK) {
            oiv_fail(reply, ZCL_COMMAND_EXIT_FAILED,
                     perr == FD_PINDEX_ERR_EXPIRED ? "INDEX_EXPIRED" : "INDEX_ROLLBACK",
                     "policy", fd_pindex_err_str(perr), in.index_file);
        } else {
            oiv_fail(reply, ZCL_COMMAND_EXIT_FAILED, "INDEX_AUTH_FAILED",
                     "verify", fd_pindex_auth_err_str(aerr), in.index_file);
        }
        return;
    }

    const struct fd_platform_entry *pe = NULL;
    if (in.platform) {
        pe = fd_pindex_find_platform(&idx, in.platform);
        if (!pe) {
            oiv_fail(reply, ZCL_COMMAND_EXIT_FAILED, "PLATFORM_MISSING",
                     "resolve", "requested platform triple is absent from index",
                     in.platform);
            return;
        }
    }
    oiv_render_ok(reply, &idx, &pins, matched, pe);
}
