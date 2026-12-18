/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: ops.release.index-sign — native POSIX HASH_PQ_ONLY signer for a
 *          canonical z23-pindex-v1 multi-platform release index using a
 *          0600/0400 SLH-DSA-SHAKE-128s seed file. */

#include "command/release_pindex_crypto.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <string.h>

#define OIS_CMD "ops.release.index-sign"

#if defined(_WIN32)
static void ois_execute(const struct zcl_command_request *request,
                        struct zcl_command_reply *reply)
{
    (void)request;
    if (reply)
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "UNSUPPORTED_PLATFORM",
                               "normalize", false, false,
                               "release index signing needs POSIX 0600 file semantics",
                               OIS_CMD);
}
#else

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#define ois_fail release_pindex_cmd_fail
#define ois_str release_pindex_cmd_str

static bool ois_read_regular(const char *path, char *buf, size_t cap,
                             size_t *out_len, bool require_private,
                             const char **err_code)
{
    *out_len = 0;
    *err_code = "READ_FAILED";
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return false;
    }
    if (require_private && (st.st_uid != geteuid() || (st.st_mode & 0177) != 0)) {
        (void)close(fd);
        *err_code = "SEED_PERMISSIONS";
        return false;
    }
    FILE *fp = fdopen(fd, "rb");
    if (!fp) {
        (void)close(fd);
        return false;
    }
    size_t n = fread(buf, 1u, cap - 1u, fp);
    int extra = fgetc(fp);
    bool io_err = ferror(fp) != 0;
    (void)fclose(fp);
    if (io_err || extra != EOF || n == 0) {
        memory_cleanse(buf, cap);
        return false;
    }
    buf[n] = '\0';
    *out_len = n;
    return true;
}

static bool ois_load_pq_seed(const char *path,
                             uint8_t seed_out[ZCL_SLHDSA_SHAKE_128S_KEYGEN_SEED_SIZE],
                             struct zcl_command_reply *reply)
{
    char raw[256];
    memset(raw, 0, sizeof(raw));
    size_t len = 0;
    const char *err_code = "SEED_UNREADABLE";
    if (!ois_read_regular(path, raw, sizeof(raw), &len, true, &err_code)) {
        memory_cleanse(raw, sizeof(raw));
        const char *code = strcmp(err_code, "SEED_PERMISSIONS") == 0
                               ? "SEED_PERMISSIONS"
                               : "SEED_UNREADABLE";
        ois_fail(reply, ZCL_COMMAND_EXIT_FAILED, code, "read",
                 "pq_seed_file must be an owner-only 0600/0400 regular file", path);
        return false;
    }
    while (len > 0 && (raw[len - 1] == '\n' || raw[len - 1] == '\r' ||
                       raw[len - 1] == ' ' || raw[len - 1] == '\t'))
        raw[--len] = '\0';
    bool ok = len == ZCL_SLHDSA_SHAKE_128S_KEYGEN_SEED_SIZE * 2u &&
              zcl_hex_decode_lower(raw, seed_out,
                                   ZCL_SLHDSA_SHAKE_128S_KEYGEN_SEED_SIZE);
    memory_cleanse(raw, sizeof(raw));
    if (!ok) {
        memory_cleanse(seed_out, ZCL_SLHDSA_SHAKE_128S_KEYGEN_SEED_SIZE);
        ois_fail(reply, ZCL_COMMAND_EXIT_INVALID, "BAD_SEED_HEX", "parse",
                 "pq_seed_file must contain exactly 96 lowercase hex chars", path);
        return false;
    }
    return true;
}

static bool ois_write_exclusive(const char *path, const char *data, size_t len,
                                struct zcl_command_reply *reply)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        const char *code = (errno == EEXIST) ? "SIG_EXISTS" : "WRITE_FAILED";
        ois_fail(reply, ZCL_COMMAND_EXIT_FAILED, code, "write",
                 errno == EEXIST ? "out_file already exists; refusing overwrite"
                                 : "could not create out_file", path);
        return false;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) {
            (void)close(fd);
            (void)unlink(path);
            ois_fail(reply, ZCL_COMMAND_EXIT_FAILED, "WRITE_FAILED", "write",
                     "short write to out_file", path);
            return false;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0) {
        (void)unlink(path);
        ois_fail(reply, ZCL_COMMAND_EXIT_FAILED, "WRITE_FAILED", "write",
                 "close failed on out_file", path);
        return false;
    }
    return true;
}

static void ois_render_ok(struct zcl_command_reply *reply, const char *out_file,
                          const struct fd_pindex_sig *sig, size_t written)
{
    char ed_hex[FD_PINDEX_ED_PK_LEN * 2u + 1u];
    char pq_hex[FD_PINDEX_PQ_PK_LEN * 2u + 1u];
    char pin_line[160];
    zcl_hex_encode(sig->ed_pk, FD_PINDEX_ED_PK_LEN, ed_hex);
    zcl_hex_encode(sig->pq_pk, FD_PINDEX_PQ_PK_LEN, pq_hex);
    int pn = snprintf(pin_line, sizeof(pin_line), "zrs1 %s 0 %s", ed_hex, pq_hex);
    bool ok = pn > 0 && (size_t)pn < sizeof(pin_line) &&
              json_push_kv_str(&reply->data, "schema", "zcl.ops_release_index_sign.v1") &&
              json_push_kv_str(&reply->data, "out_file", out_file) &&
              json_push_kv_str(&reply->data, "ed_pk", ed_hex) &&
              json_push_kv_str(&reply->data, "pq_pk", pq_hex) &&
              json_push_kv_str(&reply->data, "pin_line", pin_line) &&
              json_push_kv_int(&reply->data, "bytes_written", (int64_t)written);
    if (!ok) {
        ois_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "REPLY_RENDER_FAILED",
                 "render", "could not render index-sign reply", OIS_CMD);
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
}

struct ois_inputs {
    const char *index_file;
    const char *pair_key_id;
    const char *pq_seed_file;
    const char *out_file;
    uint8_t key_id[FD_PINDEX_ED_PK_LEN];
};

static bool ois_parse_inputs(const struct zcl_command_request *req,
                             struct ois_inputs *in,
                             struct zcl_command_reply *reply)
{
    memset(in, 0, sizeof(*in));
    in->index_file = ois_str(req, "index_file");
    in->pair_key_id = ois_str(req, "pair_key_id");
    in->pq_seed_file = ois_str(req, "pq_seed_file");
    in->out_file = ois_str(req, "out_file");
    if (!in->index_file || !in->pair_key_id || !in->pq_seed_file || !in->out_file) {
        ois_fail(reply, ZCL_COMMAND_EXIT_INVALID, "MISSING_INPUT", "validate",
                 "index_file, pair_key_id, pq_seed_file, and out_file are required",
                 OIS_CMD);
        return false;
    }
    if (!zcl_hex_decode_lower(in->pair_key_id, in->key_id, sizeof(in->key_id)) ||
        zcl_bytes_all_zero(in->key_id, sizeof(in->key_id))) {
        ois_fail(reply, ZCL_COMMAND_EXIT_INVALID, "BAD_PAIR_KEY_ID", "validate",
                 "pair_key_id must be 64 non-zero lowercase hex chars", OIS_CMD);
        return false;
    }
    return true;
}

static void ois_execute(const struct zcl_command_request *request,
                        struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
    struct ois_inputs in;
    if (!ois_parse_inputs(request, &in, reply))
        return;

    char *index_buf = zcl_reply_alloc(reply, FD_PINDEX_TEXT_MAX + 1u, "ois.index");
    char *sig_buf = zcl_reply_alloc(reply, FD_PINDEX_SIG_TEXT_MAX + 1u, "ois.sigtext");
    struct fd_pindex_sig *sig = zcl_reply_alloc(reply, sizeof(*sig), "ois.sig");
    if (!index_buf || !sig_buf || !sig) {
        ois_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "OUT_OF_MEMORY", "alloc",
                 "could not allocate index-sign buffers", OIS_CMD);
        return;
    }

    size_t index_len = 0;
    const char *rc_err = "INDEX_UNREADABLE";
    if (!ois_read_regular(in.index_file, index_buf, FD_PINDEX_TEXT_MAX + 1u,
                          &index_len, false, &rc_err)) {
        ois_fail(reply, ZCL_COMMAND_EXIT_FAILED, "INDEX_UNREADABLE", "read",
                 "platform index file could not be read", in.index_file);
        return;
    }

    uint8_t pq_seed[ZCL_SLHDSA_SHAKE_128S_KEYGEN_SEED_SIZE];
    if (!ois_load_pq_seed(in.pq_seed_file, pq_seed, reply))
        return;

    bool signed_ok = release_pindex_sign_pq(index_buf, index_len, in.key_id,
                                            pq_seed, sig);
    memory_cleanse(pq_seed, sizeof(pq_seed));
    if (!signed_ok) {
        ois_fail(reply, ZCL_COMMAND_EXIT_INVALID, "INDEX_SIGN_FAILED", "sign",
                 "index must be canonical z23-pindex-v1", in.index_file);
        return;
    }

    size_t sig_len = 0;
    if (!release_pindex_sig_format(sig, sig_buf, FD_PINDEX_SIG_TEXT_MAX + 1u, &sig_len)) {
        ois_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "SIG_FORMAT_FAILED", "format",
                 "could not format detached signature envelope", in.out_file);
        return;
    }
    if (!ois_write_exclusive(in.out_file, sig_buf, sig_len, reply))
        return;
    ois_render_ok(reply, in.out_file, sig, sig_len);
}
#endif

void zcl_native_handle_ops_release_index_sign(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    ois_execute(request, reply);
}
