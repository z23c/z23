/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: ops.release.index-build - native POSIX builder that assembles a
 *          canonical z23-pindex-v1 multi-platform release index from request
 *          input, validates it through the single canonical authority
 *          (fd_pindex_format in front_door_platform_index.c), round-trips it
 *          through fd_pindex_parse, and writes it once to out_file. */

#include "command/release_pindex_crypto.h"

#include "base/hex.h"
#include "crypto/sha256.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <string.h>

#define OIB_CMD "ops.release.index-build"

#if defined(_WIN32)
static void oib_execute(const struct zcl_command_request *request,
                        struct zcl_command_reply *reply)
{
    (void)request;
    if (reply)
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "UNSUPPORTED_PLATFORM",
                               "normalize", false, false,
                               "release index building needs POSIX file semantics",
                               OIB_CMD);
}
#else

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#define oib_fail release_pindex_cmd_fail
#define oib_str release_pindex_cmd_str

struct oib_inputs {
    const char *release_id;
    const char *mirrors;
    const char *platforms;
    const char *out_file;
    uint64_t seq;
    uint64_t issued;
    uint64_t expires;
};

/* seq / issued / expires arrive as a JSON string of decimal digits or a
 * non-negative JSON integer; anything else is refused. Zero is refused
 * later by the canonical authority. */
static bool oib_u64_field(const struct zcl_command_request *req, const char *key,
                          uint64_t *out, bool *present)
{
    *present = false;
    const struct json_value *v = req && req->input ? json_get(req->input, key) : NULL;
    if (!v)
        return true;
    if (v->type == JSON_INT) {
        int64_t iv = json_get_int(v);
        if (iv < 0)
            return false;
        *out = (uint64_t)iv;
        *present = true;
        return true;
    }
    if (v->type != JSON_STR)
        return false;
    const char *s = json_get_str(v);
    if (!s || !s[0])
        return false;
    uint64_t acc = 0;
    for (size_t i = 0; s[i]; i++) {
        if (s[i] < '0' || s[i] > '9' || acc > (UINT64_MAX - (uint64_t)(s[i] - '0')) / 10u)
            return false;
        acc = acc * 10u + (uint64_t)(s[i] - '0');
    }
    *out = acc;
    *present = true;
    return true;
}

static bool oib_parse_inputs(const struct zcl_command_request *req,
                             struct oib_inputs *in,
                             struct zcl_command_reply *reply)
{
    memset(in, 0, sizeof(*in));
    in->release_id = oib_str(req, "release_id");
    in->mirrors = oib_str(req, "mirrors");
    in->platforms = oib_str(req, "platforms");
    in->out_file = oib_str(req, "out_file");
    bool seq_ok = false, issued_ok = false, expires_ok = false;
    bool shapes_ok = oib_u64_field(req, "seq", &in->seq, &seq_ok) &&
                     oib_u64_field(req, "issued", &in->issued, &issued_ok) &&
                     oib_u64_field(req, "expires", &in->expires, &expires_ok);
    if (!in->release_id || !in->mirrors || !in->platforms || !in->out_file) {
        oib_fail(reply, ZCL_COMMAND_EXIT_INVALID, "MISSING_INPUT", "validate",
                 "release_id, seq, issued, expires, mirrors, platforms, and "
                 "out_file are required",
                 OIB_CMD);
        return false;
    }
    /* Length is bounded BEFORE the copy below: a truncated release_id could
     * otherwise pass canonical validation as a different, shorter id. */
    if (strlen(in->release_id) >= FD_PINDEX_RELEASE_MAX) {
        oib_fail(reply, ZCL_COMMAND_EXIT_INVALID, "BAD_RELEASE_ID", "validate",
                 "release_id must be under 64 bytes of [a-z0-9._-]",
                 in->release_id);
        return false;
    }
    if (!shapes_ok || !seq_ok || !issued_ok || !expires_ok) {
        oib_fail(reply, ZCL_COMMAND_EXIT_INVALID, "BAD_INPUT", "validate",
                 "seq, issued, and expires must be positive decimal integers",
                 OIB_CMD);
        return false;
    }
    return true;
}

/* Comma-separated mirror base URLs into idx->mirrors. Bounds are enforced
 * here so the copy cannot overflow; content (https://, uniqueness) is judged
 * by fd_pindex_format, the single canonical authority. */
static bool oib_store_mirrors(const char *csv, struct fd_platform_index *idx,
                              struct zcl_command_reply *reply)
{
    const char *cursor = csv;
    while (cursor && *cursor) {
        const char *comma = strchr(cursor, ',');
        size_t len = comma ? (size_t)(comma - cursor) : strlen(cursor);
        if (len == 0 || len >= FD_PINDEX_URL_MAX) {
            oib_fail(reply, ZCL_COMMAND_EXIT_INVALID, "BAD_MIRROR", "validate",
                     "each mirrors entry must be a non-empty URL under 192 bytes",
                     csv);
            return false;
        }
        if (idx->mirror_count >= FD_PINDEX_MAX_MIRRORS) {
            oib_fail(reply, ZCL_COMMAND_EXIT_INVALID, "BAD_MIRROR", "validate",
                     "at most 8 mirror base URLs are supported", csv);
            return false;
        }
        memcpy(idx->mirrors[idx->mirror_count], cursor, len);
        idx->mirrors[idx->mirror_count][len] = '\0';
        idx->mirror_count++;
        cursor = comma ? comma + 1 : NULL;
    }
    if (idx->mirror_count == 0) {
        oib_fail(reply, ZCL_COMMAND_EXIT_INVALID, "MISSING_INPUT", "validate",
                 "mirrors must list at least one https:// base URL", csv);
        return false;
    }
    return true;
}

/* One <triple>:<bootstrap>:<installer>:<manifest> tuple into idx->platforms.
 * Only shape and copy bounds live here; digests, uniqueness and the triple
 * charset are judged by fd_pindex_format. */
static bool oib_store_platform(struct fd_platform_index *idx, const char *entry,
                               size_t len)
{
    if (len == 0 || len > FD_TRIPLE_MAX - 1u + 3u * (FD_HEX_LEN + 1u))
        return false;
    const char *c1 = memchr(entry, ':', len);
    if (!c1)
        return false;
    const char *c2 = memchr(c1 + 1, ':', (size_t)(entry + len - c1 - 1));
    if (!c2)
        return false;
    const char *c3 = memchr(c2 + 1, ':', (size_t)(entry + len - c2 - 1));
    if (!c3)
        return false;
    size_t triple_len = (size_t)(c1 - entry);
    size_t boot_len = (size_t)(c2 - c1 - 1);
    size_t inst_len = (size_t)(c3 - c2 - 1);
    size_t mani_len = (size_t)(entry + len - c3 - 1);
    if (triple_len == 0 || triple_len >= FD_TRIPLE_MAX ||
        boot_len != FD_HEX_LEN || inst_len != FD_HEX_LEN ||
        mani_len != FD_HEX_LEN)
        return false;
    struct fd_platform_entry *e = &idx->platforms[idx->platform_count++];
    memcpy(e->triple, entry, triple_len);
    e->triple[triple_len] = '\0';
    memcpy(e->bootstrap_sha256, c1 + 1, FD_HEX_LEN);
    e->bootstrap_sha256[FD_HEX_LEN] = '\0';
    memcpy(e->installer_sha256, c2 + 1, FD_HEX_LEN);
    e->installer_sha256[FD_HEX_LEN] = '\0';
    memcpy(e->manifest_sha256, c3 + 1, FD_HEX_LEN);
    e->manifest_sha256[FD_HEX_LEN] = '\0';
    return true;
}

static bool oib_store_platforms(const char *csv, struct fd_platform_index *idx,
                                struct zcl_command_reply *reply)
{
    const char *cursor = csv;
    while (cursor && *cursor) {
        const char *comma = strchr(cursor, ',');
        size_t len = comma ? (size_t)(comma - cursor) : strlen(cursor);
        if (idx->platform_count >= FD_PINDEX_MAX_PLATFORMS) {
            oib_fail(reply, ZCL_COMMAND_EXIT_INVALID, "BAD_PLATFORM", "validate",
                     "at most 8 platform entries are supported", csv);
            return false;
        }
        if (!oib_store_platform(idx, cursor, len)) {
            oib_fail(reply, ZCL_COMMAND_EXIT_INVALID, "BAD_PLATFORM", "validate",
                     "each platforms entry must be "
                     "<triple>:<64hex>:<64hex>:<64hex>",
                     csv);
            return false;
        }
        cursor = comma ? comma + 1 : NULL;
    }
    if (idx->platform_count == 0) {
        oib_fail(reply, ZCL_COMMAND_EXIT_INVALID, "MISSING_INPUT", "validate",
                 "platforms must list at least one platform tuple", csv);
        return false;
    }
    return true;
}

/* A parsed copy must agree with the assembled index on every field the
 * canonical text carries. */
static bool oib_roundtrip_matches(const struct fd_platform_index *a,
                                  const struct fd_platform_index *b)
{
    if (strcmp(a->release_id, b->release_id) != 0 || a->seq != b->seq ||
        a->issued_at != b->issued_at || a->expires_at != b->expires_at ||
        a->mirror_count != b->mirror_count ||
        a->platform_count != b->platform_count)
        return false;
    for (size_t i = 0; i < a->mirror_count; i++)
        if (strcmp(a->mirrors[i], b->mirrors[i]) != 0)
            return false;
    for (size_t i = 0; i < a->platform_count; i++) {
        const struct fd_platform_entry *ea = &a->platforms[i];
        const struct fd_platform_entry *eb = &b->platforms[i];
        if (strcmp(ea->triple, eb->triple) != 0 ||
            strcmp(ea->manifest_sha256, eb->manifest_sha256) != 0 ||
            strcmp(ea->installer_sha256, eb->installer_sha256) != 0 ||
            strcmp(ea->bootstrap_sha256, eb->bootstrap_sha256) != 0)
            return false;
    }
    return true;
}

static void oib_sha256_hex(const char *bytes, size_t len,
                           char out[FD_HEX_LEN + 1])
{
    struct sha256_ctx ctx;
    unsigned char digest[SHA256_OUTPUT_SIZE];
    sha256_init(&ctx);
    sha256_write(&ctx, (const unsigned char *)bytes, len);
    sha256_finalize(&ctx, digest);
    zcl_hex_encode(digest, SHA256_OUTPUT_SIZE, out);
}

static bool oib_write_all(int fd, const char *bytes, size_t len,
                          const char *path, struct zcl_command_reply *reply)
{
    for (size_t off = 0; off < len;) {
        ssize_t w = write(fd, bytes + off, len - off);
        if (w < 1) {
            oib_fail(reply, ZCL_COMMAND_EXIT_FAILED, "WRITE_FAILED", "write",
                     "short write to out_file", path);
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

/* Create out_file exactly once: O_EXCL refuses an existing path with
 * INDEX_EXISTS (the same refusal index-sign spells SIG_EXISTS) and a failed
 * write removes the partial file. */
static bool oib_emit_file(const char *path, const char *bytes, size_t len,
                          struct zcl_command_reply *reply)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        bool exists = errno == EEXIST;
        oib_fail(reply, ZCL_COMMAND_EXIT_FAILED,
                 exists ? "INDEX_EXISTS" : "WRITE_FAILED", "write",
                 exists ? "out_file already exists; refusing overwrite"
                        : "could not create out_file",
                 path);
        return false;
    }
    bool ok = oib_write_all(fd, bytes, len, path, reply);
    if (close(fd) != 0 && ok) {
        oib_fail(reply, ZCL_COMMAND_EXIT_FAILED, "WRITE_FAILED", "write",
                 "close failed on out_file", path);
        ok = false;
    }
    if (!ok)
        (void)unlink(path);
    return ok;
}

static void oib_render_ok(struct zcl_command_reply *reply, const char *out_file,
                          const struct fd_platform_index *idx, size_t bytes,
                          const char *sha_hex)
{
    bool ok = json_push_kv_str(&reply->data, "schema", "zcl.release_index_build.v1") &&
              json_push_kv_str(&reply->data, "out_file", out_file) &&
              json_push_kv_str(&reply->data, "release_id", idx->release_id) &&
              json_push_kv_int(&reply->data, "seq", (int64_t)idx->seq) &&
              json_push_kv_int(&reply->data, "mirror_count",
                               (int64_t)idx->mirror_count) &&
              json_push_kv_int(&reply->data, "platform_count",
                               (int64_t)idx->platform_count) &&
              json_push_kv_int(&reply->data, "bytes", (int64_t)bytes) &&
              json_push_kv_str(&reply->data, "index_sha256", sha_hex);
    if (!ok) {
        oib_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "REPLY_RENDER_FAILED",
                 "render", "could not assemble index-build reply", OIB_CMD);
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
}

static void oib_execute(const struct zcl_command_request *request,
                        struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
    struct oib_inputs in;
    if (!oib_parse_inputs(request, &in, reply))
        return;

    char *text = zcl_reply_alloc(reply, FD_PINDEX_TEXT_MAX + 1u, "oib.text");
    struct fd_platform_index *idx = zcl_reply_alloc(reply, sizeof(*idx), "oib.index");
    struct fd_platform_index *rt = zcl_reply_alloc(reply, sizeof(*rt), "oib.roundtrip");
    if (!text || !idx || !rt) {
        oib_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "OUT_OF_MEMORY", "alloc",
                 "could not allocate index-build buffers", OIB_CMD);
        return;
    }
    memset(idx, 0, sizeof(*idx));
    snprintf(idx->release_id, sizeof(idx->release_id), "%s", in.release_id);
    idx->seq = in.seq;
    idx->issued_at = in.issued;
    idx->expires_at = in.expires;
    if (!oib_store_mirrors(in.mirrors, idx, reply) ||
        !oib_store_platforms(in.platforms, idx, reply))
        return;

    size_t written = 0;
    enum fd_pindex_err ferr = FD_PINDEX_OK;
    if (!fd_pindex_format(idx, text, FD_PINDEX_TEXT_MAX + 1u, &written, &ferr)) {
        oib_fail(reply, ZCL_COMMAND_EXIT_INVALID, "INDEX_INVALID", "validate",
                 "the assembled index is refused by the canonical authority",
                 fd_pindex_err_str(ferr));
        return;
    }
    enum fd_pindex_err perr = FD_PINDEX_OK;
    if (!fd_pindex_parse(text, written, rt, &perr) ||
        !oib_roundtrip_matches(idx, rt)) {
        oib_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "ROUNDTRIP_FAILED", "validate",
                 "formatted index does not parse back to the same fields",
                 fd_pindex_err_str(perr));
        return;
    }

    char sha_hex[FD_HEX_LEN + 1];
    oib_sha256_hex(text, written, sha_hex);
    if (!oib_emit_file(in.out_file, text, written, reply))
        return;
    oib_render_ok(reply, in.out_file, idx, written, sha_hex);
}
#endif

void zcl_native_handle_ops_release_index_build(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    oib_execute(request, reply);
}
