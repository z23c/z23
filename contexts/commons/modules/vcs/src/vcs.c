/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * vcs — the ZVCS façade implementation. See vcs/vcs.h. */

#if !defined(_WIN32)
#define _GNU_SOURCE
#endif
#include "vcs/vcs.h"
#include "vcs/vcs_object.h"
#include "vcs/vcs_seal.h"
#if !defined(_WIN32)
#include "vcs/package_manifest.h"
#endif

#include "vcs_priv.h"
#include "vcs_repo_priv.h"
#include "vcs_walk.h"

#include "platform/time_compat.h"
#include "storage/event_log.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#endif

/* ── small filesystem helpers ────────────────────────────────────── */

#if defined(_WIN32)
#define read_whole_file vcs_windows_read_worktree_file
#define ensure_repo_store vcs_windows_ensure_store
#else
#define ensure_repo_store vcs_object_store_init
static int read_whole_file(const char *repo, const char *relpath,
                           uint8_t **out, size_t *out_len)
{
    *out = NULL;
    *out_len = 0;
    char full[VCS_FA_PATH_MAX];
    int n = snprintf(full, sizeof(full), "%s/%s", repo, relpath);
    if (n <= 0 || (size_t)n >= sizeof(full))
        LOG_ERR("vcs", "path too long");
    int fd = open(full, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        LOG_ERR("vcs", "open %s: %s", full, strerror(errno));
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        close(fd);
        LOG_ERR("vcs", "fstat %s", full);
    }
    size_t len = (size_t)st.st_size;
    uint8_t *buf = NULL;
    if (len > 0) {
        buf = zcl_malloc(len, "vcs_read_file");
        if (!buf) { close(fd); LOG_ERR("vcs", "malloc %zu", len); }
        size_t off = 0;
        while (off < len) {
            ssize_t r = read(fd, buf + off, len - off);
            if (r < 0) { if (errno == EINTR) continue; free(buf); close(fd); LOG_ERR("vcs", "read"); }
            if (r == 0) break;
            off += (size_t)r;
        }
        if (off != len) { free(buf); close(fd); LOG_ERR("vcs", "short read"); }
    }
    close(fd);
    *out = buf;
    *out_len = len;
    return 0;
}
#endif

/* ── manifest object store (addressed by structural tree_hash) ───── */

static bool manifest_store(const char *repo, const struct vcs_manifest *m,
                           uint8_t out_tree_hash[32])
{
    if (!vcs_manifest_tree_hash(m, out_tree_hash))
        LOG_FAIL("vcs", "tree_hash");
    uint8_t *ser = NULL;
    size_t serlen = 0;
    if (!vcs_manifest_serialize(m, &ser, &serlen))
        LOG_FAIL("vcs", "serialize manifest");
    struct vcs_manifest existing;
    bool valid = vcs_object_has(repo, out_tree_hash) &&
        vcs_tree_load_bounded(repo, out_tree_hash, SIZE_MAX, SIZE_MAX,
                              &existing);
    if (valid) vcs_manifest_free(&existing);
    bool ok = valid || vcs_object_put_addressed_repair(
        repo, out_tree_hash, ser, serlen, NULL);
    free(ser);
    if (!ok)
        LOG_FAIL("vcs", "put manifest object");
    return true;
}

bool manifest_load(const char *repo, const uint8_t tree_hash[32],
                   struct vcs_manifest *out)
{
    return vcs_tree_load_bounded(repo, tree_hash, SIZE_MAX, SIZE_MAX, out);
}

bool vcs_tree_load(const char *repo_root, const uint8_t tree_hash[32],
                   struct vcs_manifest *out)
{
    if (!repo_root || !tree_hash || !out)
        LOG_FAIL("vcs", "null arg to tree_load");
    return manifest_load(repo_root, tree_hash, out);
}

#if !defined(_WIN32)
struct commit_recovery {
    const uint8_t *wanted;
    uint8_t preimage[VCS_COMMIT_PREIMAGE_BYTES];
    bool found;
    bool error;
};

static bool commit_recovery_cb(uint64_t offset, enum event_log_type type,
                               const void *payload, size_t len, void *user)
{
    (void)offset;
    struct commit_recovery *ctx = user;
    if (type != EV_VCS_COMMIT || len != VCS_COMMIT_RECORD_BYTES)
        return true;
    struct vcs_commit commit;
    bool self_ok = false;
    if (!vcs_commit_deserialize(payload, len, &commit, &self_ok) || !self_ok)
        return true;
    uint8_t id[32];
    if (!vcs_commit_id(&commit, id)) {
        ctx->error = true;
        return false;
    }
    if (memcmp(id, ctx->wanted, sizeof(id)) != 0)
        return true;
    memcpy(ctx->preimage, payload, sizeof(ctx->preimage));
    ctx->found = true;
    return false;
}

static bool repair_commit_from_log(const char *repo, event_log_t *log,
                                   const uint8_t id[32])
{
    if (!log)
        LOG_FAIL("vcs", "no open commit log for recovery");
    struct commit_recovery ctx = {.wanted = id};
    int streamed = event_log_stream(log, 0, commit_recovery_cb, &ctx);
    if (streamed != 0 || ctx.error || !ctx.found)
        LOG_FAIL("vcs", "no verified commit record for object");
    uint8_t repaired_id[32];
    if (!vcs_object_put_repair(repo, ctx.preimage, sizeof(ctx.preimage),
                               VCS_TAG_COMMIT, repaired_id, NULL) ||
        memcmp(repaired_id, id, sizeof(repaired_id)) != 0)
        LOG_FAIL("vcs", "repair exact commit object");
    return true;
}

static bool load_commit_with_log(const char *repo, event_log_t *log,
                                 const uint8_t commit_id[32],
                                 struct vcs_commit *out)
{
    uint8_t *pre = NULL;
    size_t prelen = 0;
    if (vcs_object_get(repo, commit_id, VCS_TAG_COMMIT, &pre, &prelen) != 0 &&
        (!repair_commit_from_log(repo, log, commit_id) ||
         vcs_object_get(repo, commit_id, VCS_TAG_COMMIT, &pre, &prelen) != 0))
        LOG_FAIL("vcs", "load or recover commit object");
    bool ok = vcs_commit_parse_preimage(pre, prelen, out);
    free(pre);
    if (!ok)
        LOG_FAIL("vcs", "parse commit preimage");
    return true;
}

bool load_commit_by_id(const char *repo, const uint8_t commit_id[32],
                       struct vcs_commit *out)
{
    return load_commit_with_log(repo, NULL, commit_id, out);
}
#endif

/* ── open / close ────────────────────────────────────────────────── */

struct vcs_repo *vcs_open(const char *repo_root)
{
    if (!repo_root || !repo_root[0])
        LOG_NULL("vcs", "null repo_root");
    if (!ensure_repo_store(repo_root))
        LOG_NULL("vcs", "object store init failed");

    struct vcs_repo *r = zcl_calloc(1, sizeof(*r), "vcs_repo");
    if (!r)
        LOG_NULL("vcs", "calloc vcs_repo");
    int n = snprintf(r->root, sizeof(r->root), "%s", repo_root);
    if (n <= 0 || (size_t)n >= sizeof(r->root)) { free(r); LOG_NULL("vcs", "root too long"); }

#if !defined(_WIN32)
    r->idx = vcs_index_open(repo_root);
    if (!r->idx) { free(r); LOG_NULL("vcs", "index open failed"); }
#endif

    char logpath[VCS_FA_PATH_MAX];
    int ln = snprintf(logpath, sizeof(logpath), "%s/.zvcs/commits.log", repo_root);
    if (ln <= 0 || (size_t)ln >= sizeof(logpath)) {
        vcs_index_close(r->idx); free(r); LOG_NULL("vcs", "log path too long");
    }
    r->log = event_log_open_keep_torn(logpath);
    if (!r->log) {
        vcs_index_close(r->idx); free(r);
        LOG_NULL("vcs", "commits.log open failed (a torn tail that could not "
                 "be quarantined is left uncut): %s", logpath);
    }
#if defined(_WIN32)
    /* Serialize SQLite setup and writes behind the retained log writer lock. */
    r->idx = vcs_index_open(repo_root);
    if (!r->idx) { vcs_close(r); LOG_NULL("vcs", "index open failed"); }
#endif
    return r;
}

struct vcs_repo *vcs_open_readonly_result(const char *repo_root, enum vcs_read_result *result)
{
    if (result) *result = VCS_READ_ERROR;
    if (!repo_root || !repo_root[0])
        LOG_NULL("vcs", "null repo_root");
    struct vcs_repo *r = zcl_calloc(1, sizeof(*r), "vcs_repo_readonly");
    if (!r)
        LOG_NULL("vcs", "calloc vcs_repo");
    char logpath[VCS_FA_PATH_MAX];
    int n = snprintf(r->root, sizeof(r->root), "%s", repo_root);
    int ln = snprintf(logpath, sizeof(logpath), "%s/.zvcs/commits.log",
                      repo_root);
    if (n <= 0 || (size_t)n >= sizeof(r->root) || ln <= 0 ||
        (size_t)ln >= sizeof(logpath)) {
        free(r);
        LOG_NULL("vcs", "repo path too long");
    }
#if defined(_WIN32)
    if (!vcs_windows_history_present(repo_root, logpath, result)) {
        free(r);
        return NULL;
    }
#endif
    enum event_log_read_result status;
    r->log = event_log_open_readonly_result(logpath, &status);
    if (result && status == EVENT_LOG_READ_BUSY) *result = VCS_READ_BUSY;
    if (!r->log) {
        free(r);
        LOG_NULL("vcs", "commits.log is absent, held or damaged (left "
                 "untouched; a damaged log needs repair): %s", logpath);
    }
    if (result) *result = VCS_READ_OK;
    return r;
}

struct vcs_repo *vcs_open_readonly(const char *repo_root)
{
    return vcs_open_readonly_result(repo_root, NULL);
}

void vcs_close(struct vcs_repo *r)
{
    if (!r) return;
#if defined(_WIN32)
    vcs_index_close(r->idx);
    if (r->log) event_log_close(r->log);
#else
    if (r->log) event_log_close(r->log);
    if (r->idx) vcs_index_close(r->idx);
#endif
    free(r);
}

struct vcs_index *vcs_repo_index(struct vcs_repo *r) { return r ? r->idx : NULL; }
const char *vcs_repo_root(struct vcs_repo *r) { return r ? r->root : NULL; }

/* ── snapshot ────────────────────────────────────────────────────── */

/* Ensure every blob referenced by the manifest is in the selected object
 * store, reading bytes only from the scanned source root. */
static bool put_manifest_blobs(const char *scan_root, const char *store_root,
                               const struct vcs_manifest *m)
{
    for (size_t i = 0; i < m->count; i++) {
        if (vcs_object_has(store_root, m->entries[i].blob)) {
            uint8_t *existing = NULL;
            size_t existing_len = 0;
            bool valid = vcs_object_get(store_root, m->entries[i].blob,
                                        VCS_TAG_BLOB, &existing,
                                        &existing_len) == 0;
            free(existing);
            if (valid) continue;
        }
        uint8_t *content = NULL;
        size_t clen = 0;
        if (read_whole_file(scan_root, m->entries[i].path, &content, &clen) != 0)
            LOG_FAIL("vcs", "read blob %s", m->entries[i].path);
        uint8_t got[32];
        bool ok = vcs_object_put_repair(store_root, content, clen,
                                        VCS_TAG_BLOB, got, NULL);
        free(content);
        if (!ok)
            LOG_FAIL("vcs", "put blob %s", m->entries[i].path);
        if (memcmp(got, m->entries[i].blob, 32) != 0)
            LOG_FAIL("vcs", "blob changed under snapshot: %s", m->entries[i].path);
    }
    return true;
}

static void fill_fixed(char *dst, size_t cap, const char *src)
{
    memset(dst, 0, cap);
    if (src) {
        size_t l = strlen(src);
        if (l >= cap) l = cap - 1;
        memcpy(dst, src, l);
    }
}

static int tree_capture_from(const char *scan_root, struct vcs_index *idx,
                             const char *store_root,
                             uint8_t out_tree_hash[32])
{
    if (!scan_root || !idx || !store_root || !out_tree_hash)
        LOG_ERR("vcs", "null arg to tree_capture");
    struct vcs_manifest first, second, checked;
    if (!vcs_manifest_build(scan_root, idx, &first))
        LOG_ERR("vcs", "build source manifest");
    if (!put_manifest_blobs(scan_root, store_root, &first)) {
        vcs_manifest_free(&first);
        LOG_ERR("vcs", "store source blobs");
    }
    uint8_t first_root[32], second_root[32];
    if (!manifest_store(store_root, &first, first_root)) {
        vcs_manifest_free(&first);
        LOG_ERR("vcs", "store source manifest");
    }
    vcs_manifest_free(&first);
    if (!vcs_manifest_build(scan_root, idx, &second))
        LOG_ERR("vcs", "rebuild source manifest");
    bool stable = vcs_manifest_tree_hash(&second, second_root) &&
                  memcmp(first_root, second_root, 32) == 0;
    vcs_manifest_free(&second);
    if (!stable)
        LOG_ERR("vcs", "source changed during tree capture");
    if (!manifest_load(store_root, first_root, &checked))
        LOG_ERR("vcs", "source manifest readback failed");
    vcs_manifest_free(&checked);
    memcpy(out_tree_hash, first_root, 32);
    return VCS_OK;
}
int vcs_tree_capture(struct vcs_repo *r, uint8_t out_tree_hash[32])
{
    if (!r || !r->idx || !out_tree_hash)
        LOG_ERR("vcs", "null arg or read-only repo to tree_capture");
    return tree_capture_from(r->root, r->idx, r->root, out_tree_hash);
}

int vcs_tree_capture_path(const char *repo_root, uint8_t out_tree_hash[32])
{
    return vcs_tree_capture_into(repo_root, repo_root, out_tree_hash);
}

int vcs_tree_capture_into(const char *scan_root, const char *object_store_root,
                          uint8_t out_tree_hash[32])
{
    if (!scan_root || !scan_root[0] || !object_store_root ||
        !object_store_root[0] || !out_tree_hash)
        LOG_ERR("vcs", "Source capture needs source and storage directory paths "
                "and a result buffer. Provide them, then retry.");
    if (!ensure_repo_store(scan_root) ||
        !ensure_repo_store(object_store_root))
        LOG_ERR("vcs", "Source capture could not prepare object storage. "
                "Check both directory paths, write permissions and free space.");
    struct vcs_index *idx = vcs_index_open(scan_root);
    if (!idx)
        LOG_ERR("vcs", "Source capture could not open the source index. "
                "Check that the source directory is accessible and writable.");
    int result = tree_capture_from(scan_root, idx, object_store_root,
                                   out_tree_hash);
    vcs_index_close(idx);
    return result;
}

static bool snapshot_args_ok(const struct vcs_repo *r,
                             const struct vcs_snapshot_meta *meta,
                             const uint8_t *out_commit_id)
{
    return r && r->idx && meta && out_commit_id;
}

/* Fill every commit field that does not come from the index (parent is
 * loaded separately). */
static void snapshot_fill_commit(struct vcs_commit *c,
                                 const struct vcs_snapshot_meta *meta,
                                 uint8_t tree_hash[32], uint8_t sealset[32])
{
    memset(c, 0, sizeof(*c));
    c->version = VCS_COMMIT_VERSION;
    memcpy(c->tree_hash, tree_hash, 32);
    memcpy(c->sealset_hash, sealset, 32);
    if (meta->generation_sha256) memcpy(c->generation_sha256, meta->generation_sha256, 32);
    c->verdict_status = meta->verdict_status;
    fill_fixed(c->phase, sizeof(c->phase), meta->phase);
    c->elapsed_ms = meta->elapsed_ms;
    if (meta->failure_hash) memcpy(c->failure_hash, meta->failure_hash, 32);
    fill_fixed(c->agent_id, sizeof(c->agent_id), meta->agent_id);
    fill_fixed(c->session_id, sizeof(c->session_id), meta->session_id);
    fill_fixed(c->task_ref, sizeof(c->task_ref), meta->task_ref);
    c->committed_at = platform_time_wall_unix();
}

static bool snapshot_load_parent(struct vcs_repo *r, struct vcs_commit *c)
{
    bool have_parent = false;
    if (!vcs_index_ref_get(r->idx, "HEAD", c->parent, &have_parent))
        return false;
    if (!have_parent)
        memset(c->parent, 0, 32);
    return true;
}

static bool snapshot_advance_refs(struct vcs_repo *r, const struct vcs_commit *c,
                                  uint8_t commit_id[32], uint8_t sealset[32])
{
    bool ok = vcs_index_ref_set_in_tx(r->idx, "HEAD", commit_id) &&
              vcs_index_anchor_put_in_tx(r->idx, commit_id, c->generation_sha256,
                                         c->verdict_status) &&
              vcs_index_seal_pin_set_in_tx(r->idx, sealset);
    if (ok) ok = vcs_index_commit(r->idx);
    else vcs_index_rollback(r->idx);
    return ok;
}

/* Hash the sealed-path set of the manifest into sealset. The manifest is
 * freed on every path. */
static int snapshot_sealset(struct vcs_repo *r, struct vcs_manifest *m,
                            uint8_t sealset[32])
{
    char **globs = NULL;
    size_t nglobs = 0;
    if (!vcs_seal_load_globs(r->root, &globs, &nglobs)) {
        vcs_manifest_free(m);
        LOG_ERROR_IN("vcs_snapshot", "vcs", "load globs");
        return -1;
    }
    bool sh = vcs_sealset_hash(m, globs, nglobs, sealset);
    vcs_seal_free_globs(globs, nglobs);
    vcs_manifest_free(m);
    if (!sh) {
        LOG_ERROR_IN("vcs_snapshot", "vcs", "sealset_hash");
        return -1;
    }
    return 0;
}

/* Serialize the commit, append its durable record, then store the by-id
 * object; commit_id receives the commit id. */
static int snapshot_write_commit(struct vcs_repo *r, struct vcs_commit *c,
                                 uint8_t commit_id[32], bool *attempted)
{
    uint8_t record[VCS_COMMIT_RECORD_BYTES];
    if (!vcs_commit_serialize(c, record)) {
        LOG_ERROR_IN("vcs_snapshot", "vcs", "serialize commit");
        return -1;
    }
    if (!vcs_commit_id(c, commit_id)) {
        LOG_ERROR_IN("vcs_snapshot", "vcs", "commit_id");
        return -1;
    }

    /* Append the durable commit record, then store the by-id object. */
    *attempted = true;
    if (event_log_append(r->log, EV_VCS_COMMIT, record, sizeof(record)) == UINT64_MAX) {
        LOG_ERROR_IN("vcs_snapshot", "vcs", "append commits.log");
        return -1;
    }
    uint8_t pre[VCS_COMMIT_PREIMAGE_BYTES];
    if (!vcs_commit_preimage(c, pre)) {
        LOG_ERROR_IN("vcs_snapshot", "vcs", "commit preimage");
        return -1;
    }
    uint8_t obj_id[32];
    if (!vcs_object_put(r->root, pre, sizeof(pre), VCS_TAG_COMMIT, obj_id)) {
        LOG_ERROR_IN("vcs_snapshot", "vcs", "put commit object");
        return -1;
    }
    if (memcmp(obj_id, commit_id, 32) != 0) {
        LOG_ERROR_IN("vcs_snapshot", "vcs", "commit id mismatch");
        return -1;
    }
    return 0;
}

/* Shared commit writer; ordinary snapshot retains its historical error code. */
static int snapshot_publish(struct vcs_repo *r, struct vcs_commit *c,
                            uint8_t sealset[32], uint8_t out[32], bool partial)
{
    uint8_t id[32] = {0};
    bool attempted = false;
    if (snapshot_write_commit(r, c, id, &attempted) != 0) {
        if (partial && attempted) memcpy(out, id, 32);
        return partial && attempted ? VCS_EPARTIAL : VCS_ERR;
    }
    if (partial) memcpy(out, id, 32);
    if (!vcs_index_begin(r->idx)) {
        LOG_ERROR_IN("vcs_snapshot", "vcs", "commit appended; index begin failed");
        return partial ? VCS_EPARTIAL : VCS_ERR;
    }
    if (!snapshot_advance_refs(r, c, id, sealset)) {
        LOG_ERROR_IN("vcs_snapshot", "vcs", "commit appended; index update failed");
        return partial ? VCS_EPARTIAL : VCS_ERR;
    }
    memcpy(out, id, 32);
    return VCS_OK;
}

struct snapshot_tip {
    uint8_t id[32];
    bool invalid;
};

static bool snapshot_tip_visit(uint64_t offset, enum event_log_type type,
    const void *bytes, size_t len, void *user)
{
    (void)offset;
    struct snapshot_tip *tip = user;
    if (type != EV_VCS_COMMIT) return true;
    struct vcs_commit c;
    bool self_ok = false;
    if (len != VCS_COMMIT_RECORD_BYTES ||
        !vcs_commit_deserialize(bytes, len, &c, &self_ok) || !self_ok ||
        memcmp(c.parent, tip->id, 32) || !vcs_commit_id(&c, tip->id)) {
        tip->invalid = true;
        return false;
    }
    return true;
}

static bool snapshot_expected_parent(struct vcs_repo *r,
    const uint8_t expected[32], struct vcs_commit *c)
{
    struct snapshot_tip tip = {0};
    return event_log_stream(r->log, 0, snapshot_tip_visit, &tip) == 0 &&
        !tip.invalid && snapshot_load_parent(r, c) &&
        !memcmp(tip.id, c->parent, 32) &&
        (!expected || !memcmp(expected, c->parent, 32));
}

#if !defined(_WIN32)
static bool snapshot_tree_blobs(struct vcs_repo *r, const struct vcs_manifest *m,
                                const struct vcs_snapshot_tree_limits *limits)
{
    uint64_t total = 0;
    for (size_t i = 0; i < m->count; ++i) {
        const struct vcs_entry *e = &m->entries[i];
        if (!S_ISREG(e->mode) || !vcs_package_path_valid(e->path) ||
            e->size > limits->blob_bytes || e->size > limits->total_bytes - total)
            return false;
        uint8_t *bytes = NULL;
        size_t len = 0;
        int rc = vcs_object_get_readonly_bounded(r->root, e->blob,
            VCS_TAG_BLOB, limits->blob_bytes, &bytes, &len);
        free(bytes);
        if (rc != 0 || len != e->size) return false;
        total += e->size;
    }
    return true;
}

int vcs_snapshot_from_tree(struct vcs_repo *r, const uint8_t tree[32],
    const uint8_t expected_head[32], const struct vcs_snapshot_meta *meta,
    const struct vcs_snapshot_tree_limits *limits, uint8_t out[32])
{
    if (out) memset(out, 0, 32);
    if (!snapshot_args_ok(r, meta, out) || !r->log || !tree ||
        !expected_head || !limits) return VCS_ERR;
    struct vcs_manifest m = {0};
    if (!vcs_tree_load_readonly_bounded(r->root, tree, limits->manifest_bytes,
                                       limits->entries, &m)) return VCS_ERR;
    if (!snapshot_tree_blobs(r, &m, limits)) {
        vcs_manifest_free(&m);
        return VCS_ERR;
    }
    uint8_t sealset[32];
    if (snapshot_sealset(r, &m, sealset) != 0) return VCS_ERR;
    struct vcs_commit c;
    uint8_t tree_copy[32];
    memcpy(tree_copy, tree, 32);
    snapshot_fill_commit(&c, meta, tree_copy, sealset);
    if (!snapshot_expected_parent(r, expected_head, &c)) return VCS_REFUSED;
    enum vcs_seal_result sr = vcs_seal_check(r->idx, sealset);
    if (sr == VCS_SEAL_REFUSED) return VCS_REFUSED;
    if (sr != VCS_SEAL_OK) return VCS_ERR;
    return snapshot_publish(r, &c, sealset, out, true);
}
#endif

#if defined(_WIN32)
static bool snapshot_worktree(struct vcs_repo *r, struct vcs_manifest *m,
                              uint8_t tree_hash[32])
{
    return vcs_tree_capture(r, tree_hash) == VCS_OK &&
        vcs_tree_load_readonly_bounded(r->root, tree_hash, SIZE_MAX, SIZE_MAX, m);
}
#endif

int vcs_snapshot(struct vcs_repo *r, const struct vcs_snapshot_meta *meta,
                 uint8_t out_commit_id[32])
{
#if defined(_WIN32)
    if (out_commit_id) memset(out_commit_id, 0, 32);
#endif
    if (!snapshot_args_ok(r, meta, out_commit_id))
        LOG_ERR("vcs", "null arg to snapshot");

    struct vcs_manifest m;
    uint8_t tree_hash[32];
#if defined(_WIN32)
    if (!snapshot_worktree(r, &m, tree_hash))
        return VCS_ERR;
#else
    if (!vcs_manifest_build(r->root, r->idx, &m))
        LOG_ERR("vcs", "build manifest");

    if (!put_manifest_blobs(r->root, r->root, &m)) {
        vcs_manifest_free(&m);
        LOG_ERR("vcs", "put blobs");
    }

    if (!manifest_store(r->root, &m, tree_hash)) { vcs_manifest_free(&m); LOG_ERR("vcs", "store manifest"); }
#endif

    /* Seal check over the sealed-path set. */
    uint8_t sealset[32];
    if (snapshot_sealset(r, &m, sealset) != 0)
        return -1;

    struct vcs_commit c;
#if defined(_WIN32)
    snapshot_fill_commit(&c, meta, tree_hash, sealset);
    if (!snapshot_expected_parent(r, NULL, &c))
        LOG_ERR("vcs", "commits.log and index HEAD must agree before snapshot");
#endif
    enum vcs_seal_result sr = vcs_seal_check(r->idx, sealset);
    if (sr == VCS_SEAL_REFUSED)
        return VCS_REFUSED;
    if (sr != VCS_SEAL_OK)
        LOG_ERR("vcs", "seal check error");

    /* Build the commit record. */
#if !defined(_WIN32)
    snapshot_fill_commit(&c, meta, tree_hash, sealset);
    if (!snapshot_load_parent(r, &c))
        LOG_ERR("vcs", "ref_get HEAD");
#endif

    return snapshot_publish(r, &c, sealset, out_commit_id, false);
}

/* ── status ──────────────────────────────────────────────────────── */

#if !defined(_WIN32)
struct status_ctx {
    vcs_diff_cb cb;
    void       *user;
    size_t      n;
};

static void status_diff_cb(enum vcs_diff_kind kind, const struct vcs_entry *a,
                           const struct vcs_entry *b, void *user)
{
    struct status_ctx *s = user;
    s->n++;
    if (s->cb) s->cb(kind, a, b, s->user);
}

int vcs_status(struct vcs_repo *r, vcs_diff_cb cb, void *user,
               size_t *out_nchanges)
{
    if (out_nchanges) *out_nchanges = 0;
    if (!r || !r->idx)
        LOG_ERR("vcs", "null or read-only repo");

    struct vcs_manifest cur;
    if (!vcs_manifest_build(r->root, r->idx, &cur))
        LOG_ERR("vcs", "build current manifest");

    struct vcs_manifest head;
    vcs_manifest_init(&head);
    uint8_t head_id[32];
    bool have_head = false;
    if (!vcs_index_ref_get(r->idx, "HEAD", head_id, &have_head)) {
        vcs_manifest_free(&cur);
        LOG_ERR("vcs", "ref_get HEAD");
    }
    if (have_head) {
        struct vcs_commit hc;
        if (!load_commit_with_log(r->root, r->log, head_id, &hc) ||
            !manifest_load(r->root, hc.tree_hash, &head)) {
            vcs_manifest_free(&cur);
            LOG_ERR("vcs", "load HEAD manifest");
        }
    }

    struct status_ctx s = { cb, user, 0 };
    vcs_manifest_diff(&head, &cur, status_diff_cb, &s);

    vcs_manifest_free(&head);
    vcs_manifest_free(&cur);
    if (out_nchanges) *out_nchanges = s.n;
    return VCS_OK;
}
#endif

/* ── log (newest-first) ──────────────────────────────────────────── */

struct log_collect {
    struct vcs_commit *cs;
    uint8_t (*ids)[32];
    size_t count;
    size_t cap;
    bool err;
};

static bool log_stream_cb(uint64_t offset, enum event_log_type type,
                          const void *payload, size_t len, void *user)
{
    (void)offset;
    struct log_collect *lc = user;
    if (type != EV_VCS_COMMIT || len != VCS_COMMIT_RECORD_BYTES)
        return true;
    struct vcs_commit c;
    bool self_ok = false;
    if (!vcs_commit_deserialize((const uint8_t *)payload, len, &c, &self_ok) ||
        !self_ok)
        return true;
    if (lc->count == lc->cap) {
        size_t ncap = lc->cap ? lc->cap * 2 : 64;
        struct vcs_commit *ncs = zcl_realloc(lc->cs, ncap * sizeof(*ncs), "vcs_log_cs");
        uint8_t (*nids)[32] = zcl_realloc(lc->ids, ncap * 32, "vcs_log_ids");
        if (!ncs || !nids) { lc->err = true; if (ncs) lc->cs = ncs; if (nids) lc->ids = nids; return false; }
        lc->cs = ncs;
        lc->ids = nids;
        lc->cap = ncap;
    }
    lc->cs[lc->count] = c;
    vcs_commit_id(&c, lc->ids[lc->count]);
    lc->count++;
    return true;
}

int vcs_log(struct vcs_repo *r, size_t limit, vcs_log_cb cb, void *user)
{
    if (!r || !cb)
        LOG_ERR("vcs", "null arg to log");
    struct log_collect lc = {0};
    if (event_log_stream(r->log, 0, log_stream_cb, &lc) != 0 || lc.err) {
        free(lc.cs); free(lc.ids);
        LOG_ERR("vcs", "stream commits.log");
    }
    size_t emitted = 0;
    for (size_t i = lc.count; i > 0; i--) {
        if (limit && emitted >= limit) break;
        if (!cb(&lc.cs[i - 1], lc.ids[i - 1], user)) break;
        emitted++;
    }
    free(lc.cs);
    free(lc.ids);
    return VCS_OK;
}
