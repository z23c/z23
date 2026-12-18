/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: Portable SHA3-256 content-addressed blob I/O, canonical blobmerkle
 *          manifest verification, peer receipt loading, and safe directory
 *          walking for ops.storage.assets.*. Zero raw free(), zero OS #ifdefs.
 */

#include "command/ops_storage_assets_priv.h"
#include "command/ops_storage_assets_swarm.h"

#include "base/hex.h"
#include "blobmerkle/blobmerkle.h"
#include "platform/clock.h"
#include "platform/directory_compat.h"
#include "platform/environment_compat.h"
#include "platform/file_metadata.h"
#include "platform/path_compat.h"
#include "platform/private_file.h"
#include "sha3/sha3.h"
#include "util/path_util.h"

#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

static _Atomic uint64_t g_av_tmp_seq = 0;

void av_reply_error(struct zcl_command_reply *reply,
                    enum zcl_command_exit exit_code, const char *code,
                    const char *phase, const char *message,
                    const char *evidence)
{
    if (!reply)
        return;
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, exit_code, code,
                           phase, false, false, message, evidence);
}

const char *av_opt_str(const struct json_value *obj, const char *key)
{
    const struct json_value *v = json_get(obj, key);
    return v ? json_get_str(v) : NULL;
}

bool av_add_bytes_checked(uint64_t *acc, uint64_t add)
{
    if (add > (uint64_t)INT64_MAX - *acc)
        return false;
    *acc += add;
    return true;
}

static bool av_is_ident_char(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || strchr("-_.", (int)c) != NULL;
}

bool av_valid_ident(const char *s)
{
    if (!s || !s[0] || s[0] == '.')
        return false;
    size_t n = strlen(s);
    if (n > AV_NAME_MAX)
        return false;
    for (size_t i = 0; i < n; i++) {
        if (!av_is_ident_char((unsigned char)s[i]))
            return false;
        if (s[i] == '.' && s[i + 1] == '.')
            return false;
    }
    return true;
}

static bool av_valid_rel_seg(const char *seg, size_t len)
{
    if (len == 0)
        return false;
    return !(seg[0] == '.' && (len == 1 || (len == 2 && seg[1] == '.')));
}

static bool av_is_rel_char(unsigned char c)
{
    return c >= 0x20 && c != 0x7f && c != '\\' && c != ':';
}

bool av_valid_rel_path(const char *p)
{
    if (!p || !p[0] || p[0] == '/')
        return false;
    const char *seg = p;
    for (const char *q = p;; q++) {
        if (*q == '\0' || *q == '/') {
            if (!av_valid_rel_seg(seg, (size_t)(q - seg)))
                return false;
            if (*q == '\0')
                return true;
            seg = q + 1;
        } else if (!av_is_rel_char((unsigned char)*q)) {
            return false;
        }
    }
}

static bool av_env_abs_path(const char *name, char *out, size_t cap)
{
    bool present = false;
    if (platform_environment_get(name, out, cap, &present) != 0 || !present)
        return false;
    return platform_path_is_absolute(out);
}

static bool av_default_home_vault(char *out, size_t cap)
{
    char home[AV_PATH_CAP];
    if (!av_env_abs_path("HOME", home, sizeof(home)) &&
        !av_env_abs_path("USERPROFILE", home, sizeof(home)))
        return false;
    return zcl_path_join(out, cap, home, ".z23/assets");
}

static bool av_path_is_under_root(const char *root, const char *path)
{
    size_t n = strlen(root);
    return n > 0 && strncmp(path, root, n) == 0 &&
           (path[n] == '\0' || path[n] == '/');
}

bool av_resolve_vault_path(const char *v, char *out, size_t cap,
                           bool *is_home_protected_out)
{
    char home_vault[AV_PATH_CAP];
    bool has_home = av_default_home_vault(home_vault, sizeof(home_vault));
    bool ok = false;
    if (v) {
        int n = platform_path_is_absolute(v) ? snprintf(out, cap, "%s", v) : -1;
        ok = n > 0 && (size_t)n < cap;
    } else if (av_env_abs_path("ZCL_ASSET_VAULT_DIR", out, cap)) {
        ok = true;
    } else if (has_home) {
        int n = snprintf(out, cap, "%s", home_vault);
        ok = n > 0 && (size_t)n < cap;
    }
    if (is_home_protected_out)
        *is_home_protected_out = ok && has_home &&
                                 av_path_is_under_root(home_vault, out);
    return ok;
}

bool av_resolve_vault(const struct json_value *input, char *out, size_t cap,
                      bool *is_home_protected_out)
{
    return av_resolve_vault_path(av_opt_str(input, "vault"), out, cap,
                                is_home_protected_out);
}

static const char *av_last_sep(const char *path)
{
    const char *f = strrchr(path, '/');
    const char *b = strrchr(path, '\\');
    if (!f) return b;
    if (!b) return f;
    return f > b ? f : b;
}

bool av_ensure_dirs(const char *vault)
{
    static const char *const k_dirs[] = {
        "blobs", "blobs/.tmp", "manifests", "peers"
    };
    char parent[AV_PATH_CAP];
    const char *sep = av_last_sep(vault);
    if (sep && sep > vault && (size_t)(sep - vault) < sizeof(parent)) {
        memcpy(parent, vault, (size_t)(sep - vault));
        parent[sep - vault] = '\0';
        (void)platform_directory_ensure(parent, 0700);
    }
    if (!platform_directory_ensure(vault, 0700))
        return false;
    for (size_t i = 0; i < sizeof(k_dirs) / sizeof(k_dirs[0]); i++) {
        char sub[AV_PATH_CAP];
        if (!zcl_path_join(sub, sizeof(sub), vault, k_dirs[i]) ||
            !platform_directory_ensure(sub, 0700))
            return false;
    }
    return true;
}

bool av_blob_path(const char *vault, const char *hex, char *dir_out,
                  size_t dir_cap, char *file_out, size_t file_cap)
{
    if (!hex || strlen(hex) != 64)
        return false;
    char prefix[16];
    snprintf(prefix, sizeof(prefix), "blobs/%c%c", hex[0], hex[1]);
    return zcl_path_join(dir_out, dir_cap, vault, prefix) &&
           zcl_path_join(file_out, file_cap, dir_out, hex);
}

bool av_parse_sha3_hex(const char *hex, uint8_t out[32])
{
    return zcl_hex_decode_lower(hex, out, 32);
}

static bool av_is_bmerk_plain(unsigned char c)
{
    return c >= 0x21 && c <= 0x7e && c != '\\' && c != ':' && c != '%';
}

static char *av_encode_bmerk_key(struct zcl_command_reply *reply,
                                 const char *rel)
{
    size_t len = strlen(rel);
    size_t need = 0;
    for (size_t i = 0; i < len; i++)
        need += av_is_bmerk_plain((unsigned char)rel[i]) ? 1u : 3u;
    if (need == 0 || need > BMERK_MAX_PATH)
        return NULL;
    char *out = zcl_reply_alloc(reply, need + 1u, "av.bmerk_key");
    if (!out)
        return NULL;
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)rel[i];
        if (av_is_bmerk_plain(c)) {
            out[o++] = (char)c;
        } else {
            char pair[3];
            zcl_hex_encode(&c, 1, pair);
            out[o++] = '%';
            out[o++] = pair[0];
            out[o++] = pair[1];
        }
    }
    out[o] = '\0';
    return out;
}

static bool av_hash_file(const char *path, uint8_t *buf, size_t buf_cap,
                         uint8_t sha_out[32], uint64_t *size_out)
{
    struct platform_file_metadata meta;
    if (platform_file_metadata_read(path, &meta) != PLATFORM_FILE_METADATA_OK)
        return false;
    struct platform_private_file f;
    platform_private_file_init(&f);
    if (!platform_private_file_open_observation(path, &f))
        return false;
    uint64_t fsize = 0;
    bool ok = platform_private_file_size(&f, &fsize);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    for (uint64_t off = 0; ok && off < fsize;) {
        size_t want = (fsize - off > buf_cap) ? buf_cap : (size_t)(fsize - off);
        ok = platform_private_file_read_at(&f, buf, want, off);
        if (ok) {
            sha3_256_write(&ctx, buf, want);
            off += (uint64_t)want;
        }
    }
    platform_private_file_close(&f);
    if (!ok)
        return false;
    sha3_256_finalize(&ctx, sha_out);
    if (size_out)
        *size_out = fsize;
    return true;
}

bool av_make_tmp_path(const char *dir, const char *prefix, char *out,
                             size_t cap)
{
    char leaf[96];
    uint64_t seq = atomic_fetch_add_explicit(&g_av_tmp_seq, 1,
                                             memory_order_relaxed) + 1u;
    int64_t ns = clock_now_monotonic_ns();
    snprintf(leaf, sizeof(leaf), "%s.%" PRId64 ".%" PRIu64, prefix, ns, seq);
    return zcl_path_join(out, cap, dir, leaf);
}

static bool av_stream_copy_hash(struct platform_private_file *src,
                                struct platform_private_file *dst,
                                uint8_t *buf, size_t buf_cap,
                                uint64_t total_bytes, uint8_t sha_out[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    for (uint64_t off = 0; off < total_bytes;) {
        size_t want = (total_bytes - off > buf_cap)
                          ? buf_cap
                          : (size_t)(total_bytes - off);
        if (!platform_private_file_read_at(src, buf, want, off) ||
            !platform_private_file_write_at(dst, buf, want, off))
            return false;
        sha3_256_write(&ctx, buf, want);
        off += (uint64_t)want;
    }
    sha3_256_finalize(&ctx, sha_out);
    return true;
}

bool av_write_atomic_bytes(const char *dir, const char *dest_path,
                                  const void *bytes, size_t len)
{
    char tmp_path[AV_PATH_CAP];
    if (!av_make_tmp_path(dir, ".zavtmp", tmp_path, sizeof(tmp_path)))
        return false;
    struct platform_private_file f;
    platform_private_file_init(&f);
    if (!platform_private_file_create(tmp_path, &f))
        return false;
    bool ok = true;
    const uint8_t *p = (const uint8_t *)bytes;
    for (size_t off = 0; ok && off < len;) {
        size_t chunk = (len - off > AV_CHUNK_BYTES) ? AV_CHUNK_BYTES : (len - off);
        ok = platform_private_file_write_at(&f, p + off, chunk, (uint64_t)off);
        off += chunk;
    }
    ok = ok && platform_private_file_flush(&f) &&
         platform_private_file_replace(&f, tmp_path, dest_path);
    if (!ok)
        (void)platform_private_file_retire(&f, tmp_path);
    platform_private_file_close(&f);
    return ok;
}

bool av_write_atomic_json(struct zcl_command_reply *reply, const char *dir,
                          const char *dest_path, const struct json_value *doc)
{
    size_t need = json_write(doc, NULL, 0);
    if (need == 0 || need >= AV_MAX_JSON_BYTES)
        return false;
    struct zcl_frame_mark mark = zcl_frame_mark(&reply->scratch);
    char *buf = zcl_reply_alloc(reply, need + 2u, "av.json_out");
    bool ok = false;
    if (buf && json_write(doc, buf, need + 1u) == need) {
        buf[need] = '\n';
        ok = av_write_atomic_bytes(dir, dest_path, buf, need + 1u);
    }
    zcl_frame_release_to(&reply->scratch, mark);
    return ok;
}

bool av_read_json_file(struct zcl_command_reply *reply, const char *path,
                       struct json_value *doc_out)
{
    struct platform_private_file f;
    platform_private_file_init(&f);
    if (!platform_private_file_open_observation(path, &f))
        return false;
    uint64_t fsize = 0;
    if (!platform_private_file_size(&f, &fsize) || fsize == 0 ||
        fsize > AV_MAX_JSON_BYTES) {
        platform_private_file_close(&f);
        return false;
    }
    struct zcl_frame_mark mark = zcl_frame_mark(&reply->scratch);
    char *raw = zcl_reply_alloc(reply, (size_t)fsize + 1u, "av.json_in");
    bool ok = raw != NULL &&
              platform_private_file_read_at(&f, raw, (size_t)fsize, 0);
    platform_private_file_close(&f);
    if (ok) {
        raw[fsize] = '\0';
        ok = json_read(doc_out, raw, (size_t)fsize) && doc_out->type == JSON_OBJ;
    }
    zcl_frame_release_to(&reply->scratch, mark);
    return ok;
}

bool av_verify_existing_blob(const char *bpath, uint8_t *buf,
                                    size_t buf_cap, const uint8_t sha[32],
                                    uint64_t expected_size)
{
    uint8_t got_sha[32];
    uint64_t got_size = 0;
    return av_hash_file(bpath, buf, buf_cap, got_sha, &got_size) &&
           got_size == expected_size && memcmp(got_sha, sha, 32) == 0;
}

static bool av_stage_and_publish_blob(const char *src_path, const char *tmp_path,
                                      const char *bpath, uint8_t *buf,
                                      size_t buf_cap, const uint8_t sha[32],
                                      uint64_t expected_size,
                                      bool *was_new_out)
{
    struct platform_private_file src, dst;
    platform_private_file_init(&src);
    platform_private_file_init(&dst);
    if (!platform_private_file_open_observation(src_path, &src))
        return false;
    if (!platform_private_file_create(tmp_path, &dst)) {
        platform_private_file_close(&src);
        return false;
    }
    uint8_t verify_sha[32];
    bool ok = av_stream_copy_hash(&src, &dst, buf, buf_cap, expected_size,
                                  verify_sha) &&
              memcmp(verify_sha, sha, 32) == 0 &&
              platform_private_file_flush(&dst);
    platform_private_file_close(&src);

    bool already_exists = false;
    if (ok)
        ok = platform_private_file_publish_no_clobber(&dst, tmp_path, bpath,
                                                      &already_exists);
    if (!ok || already_exists)
        (void)platform_private_file_retire(&dst, tmp_path);
    platform_private_file_close(&dst);
    if (ok && already_exists &&
        !av_verify_existing_blob(bpath, buf, buf_cap, sha, expected_size))
        return false;
    if (ok)
        *was_new_out = !already_exists;
    return ok;
}

static bool av_store_blob(const char *vault, const char *src_path,
                          uint8_t *buf, size_t buf_cap,
                          const uint8_t sha[32], uint64_t expected_size,
                          bool *was_new_out)
{
    char hex[65], bdir[AV_PATH_CAP], bpath[AV_PATH_CAP];
    char tmp_dir[AV_PATH_CAP], tmp_path[AV_PATH_CAP];
    zcl_hex_encode(sha, 32, hex);
    if (!av_blob_path(vault, hex, bdir, sizeof(bdir), bpath, sizeof(bpath)))
        return false;

    struct platform_file_metadata existing;
    enum platform_file_metadata_result mr =
        platform_file_metadata_read(bpath, &existing);
    if (mr == PLATFORM_FILE_METADATA_OK) {
        *was_new_out = false;
        return existing.size == expected_size;
    }
    if (mr != PLATFORM_FILE_METADATA_MISSING ||
        !platform_directory_ensure(bdir, 0700) ||
        !zcl_path_join(tmp_dir, sizeof(tmp_dir), vault, "blobs/.tmp") ||
        !av_make_tmp_path(tmp_dir, "blob", tmp_path, sizeof(tmp_path)))
        return false;
    return av_stage_and_publish_blob(src_path, tmp_path, bpath, buf, buf_cap,
                                     sha, expected_size, was_new_out);
}

static bool av_catalog_push(struct zcl_command_reply *reply,
                            struct av_catalog *cat, const char *rel,
                            const uint8_t sha[32], uint64_t bytes)
{
    if (cat->count >= AV_MAX_FILES || !av_add_bytes_checked(&cat->total_bytes, bytes))
        return false;
    if (cat->count == cat->cap) {
        size_t new_cap = cat->cap ? cat->cap * 2u : 128u;
        if (new_cap > AV_MAX_FILES)
            new_cap = AV_MAX_FILES;
        struct av_entry *next =
            zcl_reply_alloc(reply, new_cap * sizeof(*next), "av.entries");
        if (!next)
            return false;
        if (cat->count > 0)
            memcpy(next, cat->items, cat->count * sizeof(*next));
        cat->items = next;
        cat->cap = new_cap;
    }
    size_t rlen = strlen(rel);
    char *rcopy = zcl_reply_alloc(reply, rlen + 1u, "av.rel");
    char *bkey = av_encode_bmerk_key(reply, rel);
    if (!rcopy || !bkey)
        return false;
    memcpy(rcopy, rel, rlen + 1u);
    struct av_entry *e = &cat->items[cat->count++];
    e->rel_path = rcopy;
    e->bmerk_key = bkey;
    memcpy(e->sha3, sha, 32);
    e->bytes = bytes;
    return true;
}

int av_entry_cmp(const void *a, const void *b)
{
    const unsigned char *pa =
        (const unsigned char *)((const struct av_entry *)a)->bmerk_key;
    const unsigned char *pb =
        (const unsigned char *)((const struct av_entry *)b)->bmerk_key;
    while (*pa && *pa == *pb) {
        pa++;
        pb++;
    }
    return (int)*pa - (int)*pb;
}

static bool av_join_rel(const char *prefix, const char *name, char *out,
                        size_t cap)
{
    int n = prefix[0] ? snprintf(out, cap, "%s/%s", prefix, name)
                      : snprintf(out, cap, "%s", name);
    return n > 0 && (size_t)n < cap;
}

static bool av_ingest_one_file(struct zcl_command_reply *reply,
                               const char *vault, const char *dir,
                               const char *rel_prefix, const char *name,
                               uint8_t *buf, size_t buf_cap,
                               struct av_catalog *cat)
{
    char full[AV_PATH_CAP], rel[AV_PATH_CAP];
    if (!zcl_path_join(full, sizeof(full), dir, name))
        return false;
    if (platform_file_shape_read(full) != PLATFORM_FILE_SHAPE_REGULAR) {
        cat->skipped_non_regular++;
        return true;
    }
    if (!av_join_rel(rel_prefix, name, rel, sizeof(rel)) ||
        !av_valid_rel_path(rel))
        return false;
    uint8_t sha[32];
    uint64_t fsize = 0;
    bool was_new = false;
    if (!av_hash_file(full, buf, buf_cap, sha, &fsize) ||
        !av_store_blob(vault, full, buf, buf_cap, sha, fsize, &was_new))
        return false;
    if (was_new) {
        cat->new_blobs++;
        if (!av_add_bytes_checked(&cat->stored_bytes, fsize))
            return false;
    } else {
        cat->reused_blobs++;
    }
    return av_catalog_push(reply, cat, rel, sha, fsize);
}

bool av_walk_ingest(struct zcl_command_reply *reply, const char *vault,
                    const char *dir, const char *rel_prefix, int depth,
                    uint8_t *buf, size_t buf_cap, struct av_catalog *cat)
{
    if (depth > AV_MAX_DEPTH)
        return false;
    struct platform_directory_list dirs = {0}, files = {0};
    if (!platform_directory_list_children_sorted(dir, &dirs, &files))
        return false;
    bool ok = true;
    for (size_t i = 0; ok && i < files.count; i++)
        ok = av_ingest_one_file(reply, vault, dir, rel_prefix,
                                files.entries[i].name, buf, buf_cap, cat);
    for (size_t i = 0; ok && i < dirs.count; i++) {
        const char *name = dirs.entries[i].name;
        char child_dir[AV_PATH_CAP], child_rel[AV_PATH_CAP];
        if (strcmp(name, ".git") == 0)
            continue;
        if (!zcl_path_join(child_dir, sizeof(child_dir), dir, name) ||
            !av_join_rel(rel_prefix, name, child_rel, sizeof(child_rel))) {
            ok = false;
            break;
        }
        if (platform_directory_probe_real(child_dir) != PLATFORM_DIRECTORY_PROBE_OK) {
            cat->skipped_non_regular++;
            continue;
        }
        ok = av_walk_ingest(reply, vault, child_dir, child_rel, depth + 1,
                            buf, buf_cap, cat);
    }
    platform_directory_list_free(&dirs);
    platform_directory_list_free(&files);
    return ok;
}

bool av_compute_merkle(struct zcl_command_reply *reply,
                       const struct av_entry *entries, size_t count,
                       uint8_t root_out[32])
{
    struct bmerk_result res;
    if (count == 0) {
        if (!bmerk_root(NULL, 0, NULL, 0, &res))
            return false;
        memcpy(root_out, res.root, 32);
        return true;
    }
    struct zcl_frame_mark mark = zcl_frame_mark(&reply->scratch);
    struct bmerk_item *items =
        zcl_reply_alloc(reply, count * sizeof(*items), "av.bmerk_items");
    uint8_t (*work)[32] = zcl_reply_alloc(reply, count * 32u, "av.bmerk_work");
    bool ok = false;
    if (items && work) {
        for (size_t i = 0; i < count; i++) {
            items[i].path = (const uint8_t *)entries[i].bmerk_key;
            items[i].path_len = strlen(entries[i].bmerk_key);
            memcpy(items[i].blob_sha3, entries[i].sha3, 32);
        }
        ok = bmerk_root(items, count, work, count, &res);
        if (ok)
            memcpy(root_out, res.root, 32);
    }
    zcl_frame_release_to(&reply->scratch, mark);
    return ok;
}

static void av_check_blob_disk(const char *vault, const char *sha_hex,
                               const uint8_t want_sha[32], uint64_t want_bytes,
                               bool deep, uint8_t *buf, size_t buf_cap,
                               uint64_t *checked, uint64_t *missing,
                               uint64_t *corrupt)
{
    char bdir[AV_PATH_CAP], bpath[AV_PATH_CAP];
    struct platform_file_metadata meta;
    if (!av_blob_path(vault, sha_hex, bdir, sizeof(bdir), bpath, sizeof(bpath))) {
        (*missing)++;
        return;
    }
    (*checked)++;
    if (platform_file_metadata_read(bpath, &meta) != PLATFORM_FILE_METADATA_OK) {
        (*missing)++;
        return;
    }
    if (meta.size != want_bytes) {
        (*corrupt)++;
        return;
    }
    if (deep && !av_verify_existing_blob(bpath, buf, buf_cap, want_sha, want_bytes))
        (*corrupt)++;
}

static bool av_parse_manifest_row(struct zcl_command_reply *reply,
                                  const struct json_value *row,
                                  struct av_entry *entry_out,
                                  const char **sha_hex_out)
{
    const char *rp = av_opt_str(row, "path");
    const char *sh = av_opt_str(row, "sha3");
    const struct json_value *bv = json_get(row, "bytes");
    if (!rp || !av_valid_rel_path(rp) || !sh || !bv || bv->type != JSON_INT)
        return false;
    int64_t sz = json_get_int(bv);
    if (sz < 0 || !av_parse_sha3_hex(sh, entry_out->sha3))
        return false;
    char *bkey = av_encode_bmerk_key(reply, rp);
    if (!bkey)
        return false;
    entry_out->rel_path = (char *)rp;
    entry_out->bmerk_key = bkey;
    entry_out->bytes = (uint64_t)sz;
    *sha_hex_out = sh;
    return true;
}

bool av_open_manifest_doc(struct zcl_command_reply *reply, const char *vault,
                          const char *collection, struct json_value *doc)
{
    char mdir[AV_PATH_CAP], mpath[AV_PATH_CAP], leaf[AV_NAME_MAX + 16];
    snprintf(leaf, sizeof(leaf), "%s.json", collection);
    return zcl_path_join(mdir, sizeof(mdir), vault, "manifests") &&
           zcl_path_join(mpath, sizeof(mpath), mdir, leaf) &&
           av_read_json_file(reply, mpath, doc);
}

static bool av_manifest_counts_ok(const struct json_value *doc, size_t n,
                                  int64_t *decl_bytes_out)
{
    const struct json_value *fc = json_get(doc, "file_count");
    const struct json_value *tb = json_get(doc, "total_bytes");
    if (!fc || fc->type != JSON_INT || !tb || tb->type != JSON_INT)
        return false;
    if (n > AV_MAX_FILES || json_get_int(fc) != (int64_t)n ||
        json_get_int(tb) < 0)
        return false;
    *decl_bytes_out = json_get_int(tb);
    return true;
}

static bool av_manifest_header_ok(const struct json_value *doc,
                                  const char *collection,
                                  const char **declared_root_out,
                                  uint8_t declared_bytes[32],
                                  const struct json_value **files_out,
                                  size_t *n_out, int64_t *decl_bytes_out)
{
    const char *schema = av_opt_str(doc, "schema");
    const char *col = av_opt_str(doc, "collection");
    const char *declared_root = av_opt_str(doc, "merkle_root");
    const struct json_value *files = json_get(doc, "files");
    if (!schema || strcmp(schema, "z23.asset_vault.manifest.v1") != 0 ||
        !col || strcmp(col, collection) != 0 ||
        !declared_root || !av_parse_sha3_hex(declared_root, declared_bytes) ||
        !files || files->type != JSON_ARR)
        return false;
    size_t n = json_size(files);
    if (!av_manifest_counts_ok(doc, n, decl_bytes_out))
        return false;
    *declared_root_out = declared_root;
    *files_out = files;
    *n_out = n;
    return true;
}

bool av_verify_manifest_doc(struct zcl_command_reply *reply, const char *vault,
                            const char *collection, const struct json_value *doc,
                            bool deep, uint8_t *buf, size_t buf_cap,
                            struct av_col_summary *sum_out,
                            struct av_verify_counts *vc)
{
    memset(sum_out, 0, sizeof(*sum_out));
    snprintf(sum_out->name, sizeof(sum_out->name), "%s", collection);

    const char *declared_root = NULL;
    const struct json_value *files = NULL;
    uint8_t declared_bytes[32];
    size_t n = 0;
    int64_t decl_bytes = 0;
    if (!av_manifest_header_ok(doc, collection, &declared_root, declared_bytes,
                               &files, &n, &decl_bytes)) {
        vc->root_mismatches++;
        return false;
    }

    struct zcl_frame_mark mark = zcl_frame_mark(&reply->scratch);
    struct av_entry *entries =
        n > 0 ? zcl_reply_alloc(reply, n * sizeof(*entries), "av.ver_entries")
              : NULL;
    bool parse_ok = (n == 0 || entries != NULL);
    uint64_t total_bytes = 0, local_missing = 0, local_corrupt = 0;
    for (size_t i = 0; parse_ok && i < n; i++) {
        const char *sh = NULL;
        parse_ok = av_parse_manifest_row(reply, json_at(files, i), &entries[i], &sh) &&
                   av_add_bytes_checked(&total_bytes, entries[i].bytes);
        if (parse_ok && vault)
            av_check_blob_disk(vault, sh, entries[i].sha3, entries[i].bytes,
                               deep, buf, buf_cap, &vc->blobs_checked,
                               &local_missing, &local_corrupt);
    }
    /* No pre-sort: bmerk_root() enforces strict canonical order and uniqueness. */
    uint8_t computed[32];
    bool root_ok = parse_ok && total_bytes == (uint64_t)decl_bytes &&
                   av_compute_merkle(reply, entries, n, computed) &&
                   memcmp(computed, declared_bytes, 32) == 0;
    if (!root_ok)
        vc->root_mismatches++;
    vc->missing_blobs += local_missing;
    vc->corrupt_blobs += local_corrupt;

    snprintf(sum_out->merkle_hex, sizeof(sum_out->merkle_hex), "%s", declared_root);
    sum_out->file_count = (uint64_t)n;
    sum_out->total_bytes = total_bytes;
    sum_out->valid = root_ok && local_missing == 0 && local_corrupt == 0;

    zcl_frame_release_to(&reply->scratch, mark);
    return sum_out->valid;
}

bool av_verify_one_manifest(struct zcl_command_reply *reply, const char *vault,
                            const char *collection, bool deep, uint8_t *buf,
                            size_t buf_cap, struct av_col_summary *sum_out,
                            struct av_verify_counts *vc)
{
    struct json_value doc;
    json_init(&doc);
    if (!av_open_manifest_doc(reply, vault, collection, &doc)) {
        memset(sum_out, 0, sizeof(*sum_out));
        snprintf(sum_out->name, sizeof(sum_out->name), "%s", collection);
        json_free(&doc);
        vc->root_mismatches++;
        return false;
    }
    bool ok = av_verify_manifest_doc(reply, vault, collection, &doc, deep, buf,
                                     buf_cap, sum_out, vc);
    json_free(&doc);
    return ok;
}

static bool av_strip_json_ext(const char *filename, char *out, size_t cap)
{
    size_t n = strlen(filename);
    if (n <= 5 || strcmp(filename + n - 5, ".json") != 0 || n - 5 >= cap)
        return false;
    memcpy(out, filename, n - 5);
    out[n - 5] = '\0';
    return av_valid_ident(out);
}

uint64_t av_measure_blob_store(const char *vault, uint64_t *blob_count,
                               const volatile _Atomic bool *stop_requested)
{
    char blobs_root[AV_PATH_CAP];
    *blob_count = 0;
    if (!zcl_path_join(blobs_root, sizeof(blobs_root), vault, "blobs"))
        return 0;
    struct platform_directory_list dirs = {0}, files = {0};
    if (!platform_directory_list_children_sorted(blobs_root, &dirs, &files))
        return 0;
    uint64_t total = 0;
    for (size_t i = 0; i < dirs.count && !av_scan_stopping(stop_requested); i++) {
        char shard[AV_PATH_CAP];
        struct platform_directory_list blobs = {0};
        if (strlen(dirs.entries[i].name) != 2 ||
            !zcl_path_join(shard, sizeof(shard), blobs_root, dirs.entries[i].name) ||
            !platform_directory_list_regular_sorted(shard, &blobs))
            continue;
        for (size_t j = 0; j < blobs.count && !av_scan_stopping(stop_requested); j++) {
            uint8_t tmp_sha[32];
            if (av_parse_sha3_hex(blobs.entries[j].name, tmp_sha) &&
                blobs.entries[j].snapshot_valid &&
                av_add_bytes_checked(&total, blobs.entries[j].size))
                (*blob_count)++;
        }
        platform_directory_list_free(&blobs);
    }
    platform_directory_list_free(&dirs);
    platform_directory_list_free(&files);
    return total;
}

static void av_parse_peer_col(const struct json_value *c,
                              struct av_peer_summary *ps)
{
    const char *cn = av_opt_str(c, "collection");
    const char *mr = av_opt_str(c, "merkle_root");
    uint8_t tmp_mr[32];
    if (!cn || !av_valid_ident(cn) || !mr || !av_parse_sha3_hex(mr, tmp_mr))
        return;
    struct av_col_summary *cs = &ps->cols[ps->col_count++];
    snprintf(cs->name, sizeof(cs->name), "%s", cn);
    snprintf(cs->merkle_hex, sizeof(cs->merkle_hex), "%s", mr);
    cs->file_count = (uint64_t)json_get_int_or(c, "file_count", 0);
    cs->total_bytes = (uint64_t)json_get_int_or(c, "total_bytes", 0);
    cs->valid = true;
}

static bool av_parse_peer_doc(struct zcl_command_reply *reply,
                              const char *expected_peer,
                              const struct json_value *doc,
                              struct av_peer_summary *ps, bool endpoints_only)
{
    const char *schema = av_opt_str(doc, "schema");
    const char *peer = av_opt_str(doc, "peer");
    const char *host = av_opt_str(doc, "host");
    const struct json_value *cols = json_get(doc, "collections");
    if (!schema || strcmp(schema, "z23.asset_vault.peer.v1") != 0 ||
        !peer || strcmp(peer, expected_peer) != 0 ||
        !cols || cols->type != JSON_ARR)
        return false;
    size_t nc = json_size(cols);
    if (nc > AV_MAX_COLLECTIONS)
        return false;
    memset(ps, 0, sizeof(*ps));
    snprintf(ps->peer, sizeof(ps->peer), "%s", peer);
    snprintf(ps->host, sizeof(ps->host), "%s", host ? host : "");
    const char *endpoint = av_opt_str(doc, "endpoint");
    if (av_sw_valid_endpoint(endpoint))
        snprintf(ps->endpoint, sizeof(ps->endpoint), "%s", endpoint);
    ps->updated_at = json_get_int_or(doc, "updated_at", 0);
    if (endpoints_only || nc == 0)
        return true;
    ps->cols = zcl_reply_alloc(reply, nc * sizeof(*ps->cols), "av.pcols");
    if (!ps->cols)
        return false;
    for (size_t j = 0; j < nc; j++)
        av_parse_peer_col(json_at(cols, j), ps);
    return true;
}

static bool av_append_peer_endpoint(char endpoints[][256], size_t count,
                                    const char *endpoint)
{
    if (!*endpoint)
        return false;
    for (size_t i = 0; i < count; i++)
        if (strcmp(endpoints[i], endpoint) == 0)
            return false;
    snprintf(endpoints[count], sizeof(endpoints[count]), "%s", endpoint);
    return true;
}

static size_t av_scan_peers(struct zcl_command_reply *reply, const char *vault,
                            struct av_peer_summary *peers, char endpoints[][256],
                            size_t limit)
{
    char pdir[AV_PATH_CAP];
    struct platform_directory_list files = {0};
    if (!zcl_path_join(pdir, sizeof(pdir), vault, "peers") ||
        !platform_directory_list_regular_sorted(pdir, &files))
        return 0;
    size_t count = 0;
    for (size_t i = 0; i < files.count && count < limit; i++) {
        char pname[AV_NAME_MAX + 1], ppath[AV_PATH_CAP];
        if (!av_strip_json_ext(files.entries[i].name, pname, sizeof(pname)) ||
            !zcl_path_join(ppath, sizeof(ppath), pdir, files.entries[i].name))
            continue;
        struct json_value doc;
        struct av_peer_summary tmp;
        json_init(&doc);
        struct av_peer_summary *peer = peers ? &peers[count] : &tmp;
        if (av_read_json_file(reply, ppath, &doc) &&
            av_parse_peer_doc(reply, pname, &doc, peer, endpoints != NULL) &&
            (!endpoints || av_append_peer_endpoint(endpoints, count, peer->endpoint)))
            count++;
        json_free(&doc);
    }
    platform_directory_list_free(&files);
    return count;
}

size_t av_load_peers(struct zcl_command_reply *reply, const char *vault,
                     struct av_peer_summary *peers, size_t max_peers)
{
    return av_scan_peers(reply, vault, peers, NULL, max_peers);
}

size_t av_load_peer_endpoints(struct zcl_command_reply *reply, const char *vault,
                              char endpoints[][256], size_t max_endpoints)
{
    return av_scan_peers(reply, vault, NULL, endpoints, max_endpoints);
}

static void av_push_peer_name(struct json_value *holders_out, const char *peer)
{
    if (!holders_out)
        return;
    struct json_value s;
    json_init(&s);
    json_set_str(&s, peer);
    (void)json_push_back(holders_out, &s);
    json_free(&s);
}

/* Verified copies of one collection across the fleet: every peer receipt
 * holding the same collection name under the same merkle root. A valid local
 * copy counts as one when no peer holds the collection. `holders_out` (an
 * array, or NULL) receives the name of each matching peer. */
size_t av_count_col_replicas(const struct av_col_summary *col,
                             const struct av_peer_summary *peers,
                             size_t peer_count,
                             struct json_value *holders_out)
{
    size_t replicas = 0;
    for (size_t p = 0; p < peer_count; p++) {
        for (size_t k = 0; k < peers[p].col_count; k++) {
            if (strcmp(peers[p].cols[k].name, col->name) != 0 ||
                strcmp(peers[p].cols[k].merkle_hex, col->merkle_hex) != 0)
                continue;
            replicas++;
            av_push_peer_name(holders_out, peers[p].peer);
            break;
        }
    }
    if (col->valid && replicas == 0)
        replicas = 1;
    return replicas;
}

static bool av_ensure_rel_parents(const char *root, const char *rel)
{
    char cur[AV_PATH_CAP];
    if (snprintf(cur, sizeof(cur), "%s", root) >= (int)sizeof(cur) ||
        !platform_directory_ensure(cur, 0700))
        return false;
    for (const char *p = rel;;) {
        const char *slash = strchr(p, '/');
        if (!slash)
            return true;
        char seg[AV_PATH_CAP], next[AV_PATH_CAP];
        size_t slen = (size_t)(slash - p);
        if (slen == 0 || slen >= sizeof(seg))
            return false;
        memcpy(seg, p, slen);
        seg[slen] = '\0';
        if (!zcl_path_join(next, sizeof(next), cur, seg) ||
            !platform_directory_ensure(next, 0700))
            return false;
        snprintf(cur, sizeof(cur), "%s", next);
        p = slash + 1;
    }
}

static bool av_copy_verified_blob(const char *blob_path, const char *dest_dir,
                                  const char *dest_path,
                                  const uint8_t want_sha[32],
                                  uint64_t want_bytes, uint8_t *buf,
                                  size_t buf_cap)
{
    char tmp_path[AV_PATH_CAP];
    if (!av_make_tmp_path(dest_dir, ".zavmat", tmp_path, sizeof(tmp_path)))
        return false;
    struct platform_private_file src, dst;
    platform_private_file_init(&src);
    platform_private_file_init(&dst);
    uint64_t fsize = 0;
    if (!platform_private_file_open_observation(blob_path, &src))
        return false;
    if (!platform_private_file_size(&src, &fsize) || fsize != want_bytes ||
        !platform_private_file_create(tmp_path, &dst)) {
        platform_private_file_close(&src);
        return false;
    }
    uint8_t got_sha[32];
    bool ok = av_stream_copy_hash(&src, &dst, buf, buf_cap, want_bytes,
                                  got_sha) &&
              memcmp(got_sha, want_sha, 32) == 0 &&
              platform_private_file_flush(&dst) &&
              platform_private_file_replace(&dst, tmp_path, dest_path);
    platform_private_file_close(&src);
    if (!ok)
        (void)platform_private_file_retire(&dst, tmp_path);
    platform_private_file_close(&dst);
    return ok;
}

bool av_materialize_one_row(const char *vault, const char *out_dir,
                            const struct json_value *row, uint8_t *buf,
                            size_t buf_cap, uint64_t *written_bytes)
{
    const char *rp = av_opt_str(row, "path");
    const char *sh = av_opt_str(row, "sha3");
    int64_t bsz = json_get_int_or(row, "bytes", -1);
    uint8_t want_sha[32];
    char bdir[AV_PATH_CAP], bpath[AV_PATH_CAP];
    char dest_path[AV_PATH_CAP], dest_parent[AV_PATH_CAP];
    if (!rp || !av_valid_rel_path(rp) || !sh || bsz < 0 ||
        !av_parse_sha3_hex(sh, want_sha) ||
        !av_blob_path(vault, sh, bdir, sizeof(bdir), bpath, sizeof(bpath)) ||
        !av_ensure_rel_parents(out_dir, rp) ||
        !zcl_path_join(dest_path, sizeof(dest_path), out_dir, rp))
        return false;
    const char *sep = av_last_sep(dest_path);
    if (!sep || (size_t)(sep - dest_path) >= sizeof(dest_parent))
        return false;
    memcpy(dest_parent, dest_path, (size_t)(sep - dest_path));
    dest_parent[sep - dest_path] = '\0';
    if (!av_copy_verified_blob(bpath, dest_parent, dest_path, want_sha,
                               (uint64_t)bsz, buf, buf_cap))
        return false;
    return av_add_bytes_checked(written_bytes, (uint64_t)bsz);
}

void av_push_verify_row(struct json_value *arr,
                        const struct av_col_summary *sum)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    (void)json_push_kv_str(&row, "collection", sum->name);
    (void)json_push_kv_str(&row, "merkle_root", sum->merkle_hex);
    (void)json_push_kv_int(&row, "file_count", (int64_t)sum->file_count);
    (void)json_push_kv_int(&row, "total_bytes", (int64_t)sum->total_bytes);
    (void)json_push_kv_bool(&row, "valid", sum->valid);
    (void)json_push_back(arr, &row);
    json_free(&row);
}

size_t av_scan_local_manifests(struct zcl_command_reply *reply,
                               const char *vault, bool deep, uint8_t *buf,
                               size_t buf_cap, struct av_col_summary *cols,
                               size_t max_cols, struct av_verify_counts *vc,
                               struct json_value *rows_out, bool *scan_ok_out,
                               const volatile _Atomic bool *stop_requested)
{
    char mdir[AV_PATH_CAP];
    struct platform_directory_list files = {0};
    if (!zcl_path_join(mdir, sizeof(mdir), vault, "manifests") ||
        !platform_directory_list_regular_sorted(mdir, &files)) {
        if (scan_ok_out)
            *scan_ok_out = false;
        return 0;
    }
    bool ok = true;
    size_t count = 0;
    for (size_t i = 0; i < files.count && !av_scan_stopping(stop_requested); i++) {
        char cname[AV_NAME_MAX + 1];
        if (!av_strip_json_ext(files.entries[i].name, cname, sizeof(cname)))
            continue;
        if (count >= max_cols) {
            ok = false;
            break;
        }
        struct av_col_summary tmp;
        struct av_col_summary *dst = cols ? &cols[count] : &tmp;
        (void)av_verify_one_manifest(reply, vault, cname, deep, buf, buf_cap,
                                     dst, vc);
        vc->collections_checked++;
        if (!av_add_bytes_checked(&vc->total_bytes, dst->total_bytes))
            ok = false;
        if (rows_out)
            av_push_verify_row(rows_out, dst);
        count++;
    }
    platform_directory_list_free(&files);
    if (scan_ok_out)
        *scan_ok_out = ok && !av_scan_stopping(stop_requested);
    return count;
}
