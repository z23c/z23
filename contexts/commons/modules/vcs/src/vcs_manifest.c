/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * vcs_manifest — implementation. See vcs/vcs_manifest.h. */

#include "vcs/vcs_manifest.h"
#include "vcs/vcs.h"
#include "vcs/vcs_index.h"
#include "vcs/vcs_object.h"

#include "vcs_priv.h"
#include "vcs_walk.h"

#include "crypto/sha3.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <stdlib.h>
#include <string.h>

void vcs_manifest_init(struct vcs_manifest *m)
{
    if (!m) return;
    m->entries = NULL;
    m->count = 0;
    m->cap = 0;
}

void vcs_manifest_free(struct vcs_manifest *m)
{
    if (!m) return;
    for (size_t i = 0; i < m->count; i++)
        free(m->entries[i].path);
    free(m->entries);
    m->entries = NULL;
    m->count = 0;
    m->cap = 0;
}

static bool tree_load_bounded(const char *repo_root, const uint8_t tree_hash[32],
                           size_t maximum_bytes, size_t maximum_entries,
                           struct vcs_manifest *out, bool readonly)
{
    if (out) vcs_manifest_init(out);
    if (!repo_root || !tree_hash || !out)
        LOG_FAIL("vcs", "null argument to bounded tree load");
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    int result = readonly
        ? vcs_object_load_raw_readonly_bounded(repo_root, tree_hash, maximum_bytes, &wire, &wire_len)
        : vcs_object_load_raw_bounded(repo_root, tree_hash, maximum_bytes, &wire, &wire_len);
    if (result != 0)
        LOG_FAIL("vcs", "bounded manifest object read refused");
    if (wire_len < 9 || wire[0] != VCS_MANIFEST_VERSION ||
        vcs_rd_u64le(wire + 1) > maximum_entries) {
        free(wire);
        LOG_FAIL("vcs", "manifest header or entry budget refused");
    }
    bool parsed = vcs_manifest_parse(wire, wire_len, out);
    free(wire);
    if (!parsed)
        LOG_FAIL("vcs", "bounded manifest parse refused");
    uint8_t checked[32];
    if (!vcs_manifest_tree_hash(out, checked) || memcmp(checked, tree_hash, 32) != 0) {
        vcs_manifest_free(out);
        LOG_FAIL("vcs", "bounded manifest structural root mismatch");
    }
    return true;
}

bool vcs_tree_load_bounded(const char *repo_root, const uint8_t tree_hash[32],
    size_t maximum_bytes, size_t maximum_entries, struct vcs_manifest *out)
{
    return tree_load_bounded(repo_root, tree_hash, maximum_bytes, maximum_entries, out, false);
}

bool vcs_tree_load_readonly_bounded(const char *repo_root, const uint8_t tree_hash[32],
    size_t maximum_bytes, size_t maximum_entries, struct vcs_manifest *out)
{
    return tree_load_bounded(repo_root, tree_hash, maximum_bytes, maximum_entries, out, true);
}

bool vcs_manifest_add(struct vcs_manifest *m, const char *path, uint32_t mode,
                      uint64_t size, const uint8_t blob[32])
{
    if (!m || !path || !blob)
        LOG_FAIL("vcs", "null arg to manifest_add");
    size_t plen = strlen(path);
    if (plen == 0 || plen > VCS_PATH_MAX)
        LOG_FAIL("vcs", "bad path length %zu", plen);

    if (m->count == m->cap) {
        size_t ncap = m->cap ? m->cap * 2 : 64;
        struct vcs_entry *ne =
            zcl_realloc(m->entries, ncap * sizeof(*ne), "vcs_manifest_entries");
        if (!ne)
            LOG_FAIL("vcs", "realloc %zu entries", ncap);
        m->entries = ne;
        m->cap = ncap;
    }
    struct vcs_entry *e = &m->entries[m->count];
    e->path = zcl_strdup(path, "vcs_entry_path");
    if (!e->path)
        LOG_FAIL("vcs", "strdup path");
    e->mode = mode;
    e->size = size;
    memcpy(e->blob, blob, 32);
    m->count++;
    return true;
}

static int entry_cmp(const void *a, const void *b)
{
    const struct vcs_entry *ea = a, *eb = b;
    return strcmp(ea->path, eb->path);
}

/* Parsed manifests are already canonical. Equal paths still go through
 * qsort so its handling of ties is unchanged for caller-built manifests. */
static bool manifest_strictly_ordered(const struct vcs_manifest *m)
{
    for (size_t i = 1; i < m->count; i++) {
        if (entry_cmp(&m->entries[i - 1], &m->entries[i]) >= 0)
            return false;
    }
    return true;
}

void vcs_manifest_sort(struct vcs_manifest *m)
{
    if (!m || manifest_strictly_ordered(m)) return;
    qsort(m->entries, m->count, sizeof(m->entries[0]), entry_cmp);
}

enum { MANIFEST_ENTRY_FIELDS = 4 + 8 + 32 };

static void manifest_entry_fields(const struct vcs_entry *e, uint8_t out[MANIFEST_ENTRY_FIELDS])
{
    vcs_wr_u32le(out, e->mode);
    vcs_wr_u64le(out + 4, e->size);
    memcpy(out + 12, e->blob, 32);
}

bool vcs_manifest_entry_hash(const struct vcs_entry *e, uint8_t out[32])
{
    if (!e || !e->path || !out)
        LOG_FAIL("vcs", "null arg to entry_hash");
    uint8_t tag = VCS_TAG_ENTRY;
    uint8_t fields[MANIFEST_ENTRY_FIELDS];
    manifest_entry_fields(e, fields);

    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, &tag, 1);
    sha3_256_write(&ctx, (const uint8_t *)e->path, strlen(e->path) + 1);
    sha3_256_write(&ctx, fields, sizeof(fields));
    sha3_256_finalize(&ctx, out);
    return true;
}

/* Keep each independent entry in one SHA3 rate block, including padding.
 * A long path leaves the tree state untouched for the scalar path. */
static bool manifest_hash_four(struct sha3_256_ctx *tree, const struct vcs_entry entries[4])
{
    uint8_t bytes[4][SHA3_256_RATE_BITS / 8 - 1], digests[4][32];
    const uint8_t *messages[4];
    size_t lengths[4];
    for (size_t i = 0; i < 4; i++) {
        if (!entries[i].path) return false;
        size_t n = strlen(entries[i].path);
        if (n > sizeof(bytes[i]) - 2 - MANIFEST_ENTRY_FIELDS) return false;
        bytes[i][0] = VCS_TAG_ENTRY;
        memcpy(bytes[i] + 1, entries[i].path, n + 1);
        manifest_entry_fields(&entries[i], bytes[i] + 2 + n);
        messages[i] = bytes[i];
        lengths[i] = 2 + n + MANIFEST_ENTRY_FIELDS;
    }
    sha3_256_x4(messages, lengths, digests);
    sha3_256_write(tree, (const uint8_t *)digests, sizeof(digests));
    return true;
}

bool vcs_manifest_tree_hash(const struct vcs_manifest *m, uint8_t out[32])
{
    if (!m || !out)
        LOG_FAIL("vcs", "null arg to tree_hash");
    /* Only an out-of-order manifest needs a private copy for sorting. */
    struct vcs_manifest tmp = *m;
    struct vcs_entry *copy = NULL;
    if (!manifest_strictly_ordered(m)) {
        copy = zcl_malloc(m->count * sizeof(*copy), "vcs_tree_hash_copy");
        if (!copy)
            LOG_FAIL("vcs", "Not enough memory to verify the package file list. Close other applications and try again.");
        memcpy(copy, m->entries, m->count * sizeof(*copy));
        tmp.entries = copy;
        qsort(copy, tmp.count, sizeof(*copy), entry_cmp);
    }

    uint8_t tag = VCS_TAG_MANIFEST;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, &tag, 1);
    bool ok = true;
    for (size_t i = 0; i < tmp.count;) {
        if (tmp.count - i >= 4 && manifest_hash_four(&ctx, &tmp.entries[i])) {
            i += 4;
            continue;
        }
        uint8_t eh[32];
        if (!vcs_manifest_entry_hash(&tmp.entries[i], eh)) {
            ok = false;
            break;
        }
        sha3_256_write(&ctx, eh, 32);
        i++;
    }
    sha3_256_finalize(&ctx, out);
    free(copy);
    if (!ok)
        LOG_FAIL("vcs", "Could not verify an entry in the package file list. Check that each entry has a file path before retrying.");
    return true;
}

bool vcs_manifest_serialize(const struct vcs_manifest *m, uint8_t **out,
                            size_t *out_len)
{
    if (!m || !out || !out_len)
        LOG_FAIL("vcs", "null arg to serialize");
    *out = NULL;
    *out_len = 0;

    struct vcs_entry *copy = NULL;
    const struct vcs_entry *ents = m->entries;
    if (!manifest_strictly_ordered(m)) {
        copy = zcl_malloc(m->count * sizeof(*copy), "vcs_serialize_copy");
        if (!copy)
            LOG_FAIL("vcs", "malloc serialize copy");
        memcpy(copy, m->entries, m->count * sizeof(*copy));
        qsort(copy, m->count, sizeof(*copy), entry_cmp);
        ents = copy;
    }

    size_t total = 1 + 8;
    for (size_t i = 0; i < m->count; i++) {
        size_t plen = strlen(ents[i].path);
        if (plen == 0 || plen > VCS_PATH_MAX) {
            free(copy);
            LOG_FAIL("vcs", "bad path length in serialize");
        }
        total += 2 + plen + MANIFEST_ENTRY_FIELDS;
    }

    uint8_t *buf = zcl_malloc(total, "vcs_manifest_serialize");
    if (!buf) {
        free(copy);
        LOG_FAIL("vcs", "malloc %zu for serialize", total);
    }
    size_t off = 0;
    buf[off++] = (uint8_t)VCS_MANIFEST_VERSION;
    vcs_wr_u64le(buf + off, (uint64_t)m->count);
    off += 8;
    for (size_t i = 0; i < m->count; i++) {
        size_t plen = strlen(ents[i].path);
        vcs_wr_u16le(buf + off, (uint16_t)plen);
        off += 2;
        memcpy(buf + off, ents[i].path, plen);
        off += plen;
        manifest_entry_fields(&ents[i], buf + off);
        off += MANIFEST_ENTRY_FIELDS;
    }
    free(copy);
    *out = buf;
    *out_len = total;
    return true;
}

enum manifest_entry_header_result {
    MANIFEST_ENTRY_HEADER_OK,
    MANIFEST_ENTRY_HEADER_TRUNCATED,
    MANIFEST_ENTRY_HEADER_BAD_PATH,
};

static enum manifest_entry_header_result manifest_read_entry_header(
    const uint8_t *in, size_t len, size_t *off, uint16_t *plen_out)
{
    if (*off + 2 > len)
        return MANIFEST_ENTRY_HEADER_TRUNCATED;
    uint16_t plen = vcs_rd_u16le(in + *off);
    *off += 2;
    if (plen == 0 || plen > VCS_PATH_MAX)
        return MANIFEST_ENTRY_HEADER_BAD_PATH;
    if (*off + plen + MANIFEST_ENTRY_FIELDS > len)
        return MANIFEST_ENTRY_HEADER_TRUNCATED;
    *plen_out = plen;
    return MANIFEST_ENTRY_HEADER_OK;
}

bool vcs_manifest_parse(const uint8_t *in, size_t len, struct vcs_manifest *out)
{
    if (!in || !out)
        LOG_FAIL("vcs", "null arg to parse");
    vcs_manifest_init(out);
    if (len < 9)
        LOG_FAIL("vcs", "manifest too short: %zu", len);
    size_t off = 0;
    uint8_t ver = in[off++];
    if (ver != VCS_MANIFEST_VERSION)
        LOG_FAIL("vcs", "bad manifest version %u", ver);
    uint64_t count = vcs_rd_u64le(in + off);
    off += 8;

    for (uint64_t i = 0; i < count; i++) {
        uint16_t plen = 0;
        enum manifest_entry_header_result header =
            manifest_read_entry_header(in, len, &off, &plen);
        if (header == MANIFEST_ENTRY_HEADER_TRUNCATED) goto trunc;
        if (header == MANIFEST_ENTRY_HEADER_BAD_PATH) goto badpath;
        char *path = zcl_malloc((size_t)plen + 1, "vcs_parse_path");
        if (!path) {
            vcs_manifest_free(out);
            LOG_FAIL("vcs", "malloc path in parse");
        }
        memcpy(path, in + off, plen);
        path[plen] = '\0';
        if (memchr(path, '\0', plen) != NULL ||
            (out->count > 0 &&
             strcmp(out->entries[out->count - 1u].path, path) >= 0)) {
            free(path);
            goto badpath;
        }
        off += plen;
        uint32_t mode = vcs_rd_u32le(in + off);
        off += 4;
        uint64_t size = vcs_rd_u64le(in + off);
        off += 8;
        const uint8_t *blob = in + off;
        off += 32;
        bool ok = vcs_manifest_add(out, path, mode, size, blob);
        free(path);
        if (!ok) {
            vcs_manifest_free(out);
            LOG_FAIL("vcs", "manifest_add failed in parse");
        }
    }
    if (off != len) {
        vcs_manifest_free(out);
        LOG_FAIL("vcs", "trailing manifest bytes: off=%zu len=%zu", off, len);
    }
    return true;

trunc:
    vcs_manifest_free(out);
    LOG_FAIL("vcs", "truncated manifest at off=%zu len=%zu", off, len);
badpath:
    vcs_manifest_free(out);
    LOG_FAIL("vcs", "bad path length in parse");
}

void vcs_manifest_diff(struct vcs_manifest *a, struct vcs_manifest *b,
                       vcs_diff_cb cb, void *user)
{
    if (!a || !b || !cb) return;
    vcs_manifest_sort(a);
    vcs_manifest_sort(b);
    size_t i = 0, j = 0;
    while (i < a->count && j < b->count) {
        int c = strcmp(a->entries[i].path, b->entries[j].path);
        if (c == 0) {
            const struct vcs_entry *ea = &a->entries[i];
            const struct vcs_entry *eb = &b->entries[j];
            if (memcmp(ea->blob, eb->blob, 32) != 0 || ea->mode != eb->mode)
                cb(VCS_DIFF_MODIFIED, ea, eb, user);
            i++;
            j++;
        } else if (c < 0) {
            cb(VCS_DIFF_REMOVED, &a->entries[i], NULL, user);
            i++;
        } else {
            cb(VCS_DIFF_ADDED, NULL, &b->entries[j], user);
            j++;
        }
    }
    for (; i < a->count; i++)
        cb(VCS_DIFF_REMOVED, &a->entries[i], NULL, user);
    for (; j < b->count; j++)
        cb(VCS_DIFF_ADDED, NULL, &b->entries[j], user);
}

/* ── build-from-worktree ─────────────────────────────────────────── */

struct walked_file {
    char    *path;
    uint32_t mode;
    uint64_t size;
    int64_t  mtime_ns;
    int64_t  ctime_ns;
};

struct walk_list {
    struct walked_file *files;
    size_t              count;
    size_t              cap;
    bool                err;
};

static void walk_list_free(struct walk_list *wl)
{
    if (!wl) return;
    for (size_t i = 0; i < wl->count; i++)
        free(wl->files[i].path);
    free(wl->files);
    wl->files = NULL;
    wl->count = 0;
    wl->cap = 0;
}

static bool walk_collect_cb(const char *relpath, uint32_t mode, uint64_t size,
                            int64_t mtime_ns, int64_t ctime_ns, void *user)
{
    struct walk_list *wl = user;
    size_t plen = strlen(relpath);
    if (plen == 0 || plen > VCS_PATH_MAX) {
        wl->err = true;
        return false;
    }
    if (wl->count == wl->cap) {
        size_t ncap = wl->cap ? wl->cap * 2 : 64;
        struct walked_file *nf =
            zcl_realloc(wl->files, ncap * sizeof(*nf), "vcs_walk_files");
        if (!nf) {
            wl->err = true;
            return false;
        }
        wl->files = nf;
        wl->cap = ncap;
    }
    char *copy = zcl_strdup(relpath, "vcs_walk_file_path");
    if (!copy) {
        wl->err = true;
        return false;
    }
    wl->files[wl->count++] = (struct walked_file){
        .path = copy,
        .mode = mode,
        .size = size,
        .mtime_ns = mtime_ns,
        .ctime_ns = ctime_ns,
    };
    return true;
}

static int walked_file_cmp(const void *a, const void *b)
{
    const struct walked_file *wa = a, *wb = b;
    return strcmp(wa->path, wb->path);
}

static void walk_list_sort(struct walk_list *wl)
{
    for (size_t i = 1; i < wl->count; i++) {
        if (strcmp(wl->files[i - 1].path, wl->files[i].path) >= 0) {
            qsort(wl->files, wl->count, sizeof(wl->files[0]), walked_file_cmp);
            return;
        }
    }
}

static bool stat_cache_strictly_ordered(const struct vcs_stat_cache *sc)
{
    for (size_t i = 1; i < sc->count; i++) {
        if (strcmp(sc->rows[i - 1].path, sc->rows[i].path) >= 0)
            return false;
    }
    return true;
}

static bool append_idx(size_t **arr, size_t *count, size_t *cap,
                       size_t val, const char *tag)
{
    if (*count == *cap) {
        size_t ncap = *cap ? *cap * 2 : 64;
        size_t *na = zcl_realloc(*arr, ncap * sizeof(*na), tag);
        if (!na) return false;
        *arr = na;
        *cap = ncap;
    }
    (*arr)[(*count)++] = val;
    return true;
}

struct build_merge_ctx {
    const char                  *repo_root;
    const struct vcs_stat_cache *sc;        /* NULL if no index or unsorted */
    struct walk_list            *wl;
    struct vcs_manifest         *out;
    int64_t                      now_ns;
    bool                         have_now;
    bool                         use_index;
    bool                         force_full_prune;
    size_t                      *dirty_idx;
    size_t                       dirty_count;
    size_t                       dirty_cap;
    size_t                      *stale_idx;
    size_t                       stale_count;
    size_t                       stale_cap;
};

static bool manifest_resolve_file(struct build_merge_ctx *m, size_t wi,
                                  const struct vcs_stat_row *row)
{
    struct walked_file *wf = &m->wl->files[wi];
    uint8_t blob[32];
    /* A matching key is only evidence once the file has stopped moving: see
     * VCS_STAT_SETTLE_NS in vcs/vcs_index.h. Inside the tick that stamped
     * it, a same-length rewrite reproduces every field of the key. */
    bool settled = m->have_now &&
        vcs_stat_row_settled_at(m->now_ns, wf->mtime_ns, wf->ctime_ns);
    bool have_blob = false;

    if (row && settled && row->mtime_ns == wf->mtime_ns &&
        row->size == (int64_t)wf->size && row->ctime_ns == wf->ctime_ns) {
        memcpy(blob, row->blob, 32);
        have_blob = true;
    }
    if (!have_blob) {
        if (!vcs_blob_hash_file(m->repo_root, wf->path, blob))
            return false;
        /* Record for stat-cache write-back — but only a settled observation,
         * so the row cannot be contradicted by a write in the same tick. */
        if (m->use_index && settled &&
            !append_idx(&m->dirty_idx, &m->dirty_count, &m->dirty_cap,
                        wi, "vcs_build_dirty"))
            return false;
    }

    struct vcs_entry *e = &m->out->entries[m->out->count++];
    e->path = wf->path;
    wf->path = NULL;
    e->mode = wf->mode;
    e->size = wf->size;
    memcpy(e->blob, blob, 32);
    return true;
}

static bool manifest_merge_walk_and_cache(struct build_merge_ctx *m)
{
    if (m->wl->count > 0) {
        m->out->entries = zcl_calloc(m->wl->count, sizeof(*m->out->entries),
                                     "vcs_manifest_entries");
        if (!m->out->entries) return false;
        m->out->cap = m->wl->count;
    }

    size_t wi = 0, si = 0;
    size_t sc_count = m->sc ? m->sc->count : 0;

    while (wi < m->wl->count && si < sc_count) {
        int c = strcmp(m->wl->files[wi].path, m->sc->rows[si].path);
        if (c == 0) {
            if (!manifest_resolve_file(m, wi, &m->sc->rows[si]))
                return false;
            wi++;
            si++;
        } else if (c < 0) {
            if (!manifest_resolve_file(m, wi, NULL))
                return false;
            wi++;
        } else {
            if (!append_idx(&m->stale_idx, &m->stale_count, &m->stale_cap,
                            si, "vcs_build_stale"))
                return false;
            si++;
        }
    }
    for (; wi < m->wl->count; wi++) {
        if (!manifest_resolve_file(m, wi, NULL))
            return false;
    }
    for (; si < sc_count; si++) {
        if (!append_idx(&m->stale_idx, &m->stale_count, &m->stale_cap,
                        si, "vcs_build_stale"))
            return false;
    }
    return true;
}

static bool manifest_write_stat_cache(
    struct vcs_index *idx, struct vcs_manifest *out,
    const struct build_merge_ctx *m)
{
    if (!idx)
        return true;
    if (!m->force_full_prune && m->dirty_count == 0 && m->stale_count == 0)
        return true;
    if (!vcs_index_begin(idx))
        return false;

    bool ok = true;
    if (m->force_full_prune) {
        ok = vcs_index_stat_prune_in_tx(idx, out);
    } else {
        for (size_t i = 0; ok && i < m->stale_count; i++) {
            const struct vcs_stat_row *row = &m->sc->rows[m->stale_idx[i]];
            if (!vcs_index_stat_delete_in_tx(idx, row->path))
                ok = false;
        }
    }
    for (size_t i = 0; ok && i < m->dirty_count; i++) {
        size_t wi = m->dirty_idx[i];
        const struct vcs_entry *e = &out->entries[wi];
        const struct walked_file *wf = &m->wl->files[wi];
        if (!vcs_index_stat_put_in_tx(idx, e->path, wf->mtime_ns,
                                      (int64_t)e->size, wf->ctime_ns, e->blob))
            ok = false;
    }
    if (ok)
        ok = vcs_index_commit(idx);
    else
        vcs_index_rollback(idx);
    return ok;
}

static int manifest_merge_and_persist(
    const char *repo_root, struct vcs_index *idx, struct vcs_manifest *out,
    const struct vcs_stat_cache *sc, bool have_sc, struct walk_list *wl,
    int64_t now_ns, bool have_now)
{
    walk_list_sort(wl);
    bool sc_ordered = !have_sc || stat_cache_strictly_ordered(sc);
    struct build_merge_ctx m = {
        .repo_root = repo_root,
        .sc = (have_sc && sc_ordered) ? sc : NULL,
        .wl = wl,
        .out = out,
        .now_ns = now_ns,
        .have_now = have_now,
        .use_index = have_sc,
        .force_full_prune = have_sc && !sc_ordered,
    };

    bool merged = manifest_merge_walk_and_cache(&m);
    bool wrote = merged && manifest_write_stat_cache(idx, out, &m);
    free(m.dirty_idx);
    free(m.stale_idx);
    if (!merged) return -1;
    if (!wrote) return -2;
    return 0;
}

bool vcs_manifest_build(const char *repo_root, struct vcs_index *idx,
                        struct vcs_manifest *out)
{
    if (!repo_root || !out)
        LOG_FAIL("vcs", "null arg to manifest_build");
    vcs_manifest_init(out);

    struct vcs_stat_cache sc = {0};
    bool have_sc = (idx != NULL);
    if (have_sc && !vcs_stat_cache_load(idx, &sc))
        LOG_FAIL("vcs", "stat_cache_load failed");

    int64_t now_ns = 0;
    bool have_now = vcs_stat_now_ns(&now_ns);
    struct walk_list wl = {0};
    bool walked = vcs_walk_tracked(repo_root, walk_collect_cb, &wl);
    int rc = (walked && !wl.err)
        ? manifest_merge_and_persist(repo_root, idx, out, &sc, have_sc,
                                     &wl, now_ns, have_now)
        : -1;

    walk_list_free(&wl);
    vcs_stat_cache_free(&sc);

    if (rc == -1) {
        vcs_manifest_free(out);
        LOG_FAIL("vcs", "worktree walk failed");
    }
    if (rc == -2) {
        vcs_manifest_free(out);
        LOG_FAIL("vcs", "stat-cache write-back failed");
    }
    return true;
}
