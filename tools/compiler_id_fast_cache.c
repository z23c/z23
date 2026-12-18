/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 *
 * Checked buffers, string sets, and ABA-resistant stat-verified SHA-256 cache
 * for the native C23 compiler-id accelerator.
 */

#include "compiler_id_fast.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const unsigned char k_cache_magic[8] = {'Z', 'C', 'I', 'D', 'C', '1', 0, 0};
static constexpr uint32_t k_cache_version = 1u;
static constexpr size_t k_cache_max_bytes = 64u * 1024u * 1024u;
static constexpr uint32_t k_cache_max_entries = 1000000u;

/* ── Checked growable byte buffer ────────────────────────────────────────── */

void cid_buf_init(struct cid_buf *b)
{
    b->data = nullptr;
    b->len = 0;
    b->cap = 0;
    b->oom = false;
}

void cid_buf_free(struct cid_buf *b)
{
    free(b->data);
    b->data = nullptr;
    b->len = 0;
    b->cap = 0;
    b->oom = false;
}

bool cid_buf_reserve(struct cid_buf *b, size_t extra)
{
    if (b->oom)
        return false;
    if (extra > SIZE_MAX - b->len) {
        b->oom = true;
        return false;
    }
    size_t need = b->len + extra;
    if (need <= b->cap)
        return true;
    size_t next = b->cap == 0 ? 4096u : b->cap;
    while (next < need) {
        if (next > SIZE_MAX / 2u) {
            next = need;
            break;
        }
        next *= 2u;
    }
    unsigned char *grown = zcl_realloc(b->data, next, "cid_buf");
    if (grown == nullptr) {
        b->oom = true;
        return false;
    }
    b->data = grown;
    b->cap = next;
    return true;
}

bool cid_buf_append(struct cid_buf *b, const void *src, size_t n)
{
    if (n == 0)
        return !b->oom;
    if (!cid_buf_reserve(b, n))
        return false;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return true;
}

bool cid_buf_append_str0(struct cid_buf *b, const char *s)
{
    return cid_buf_append(b, s, strlen(s) + 1u);
}

bool cid_buf_append_c(struct cid_buf *b, unsigned char c)
{
    return cid_buf_append(b, &c, 1u);
}

char *cid_strndup(const char *s, size_t n, const char *label)
{
    if (n == SIZE_MAX)
        return nullptr;
    char *copy = zcl_malloc(n + 1u, label);
    if (copy == nullptr)
        return nullptr;
    if (n > 0)
        memcpy(copy, s, n);
    copy[n] = '\0';
    return copy;
}

char *cid_strdup(const char *s, const char *label)
{
    return cid_strndup(s, strlen(s), label);
}

/* ── Open-addressed string hash set ──────────────────────────────────────── */

static uint64_t fnv1a_str(const char *s)
{
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        h ^= (uint64_t)(*p);
        h *= 1099511628211ULL;
    }
    return h;
}

void cid_strset_init(struct cid_strset *s)
{
    s->keys = nullptr;
    s->cap = 0;
    s->len = 0;
}

void cid_strset_free(struct cid_strset *s)
{
    if (s->keys != nullptr) {
        for (size_t i = 0; i < s->cap; i++)
            free(s->keys[i]);
        free(s->keys);
    }
    s->keys = nullptr;
    s->cap = 0;
    s->len = 0;
}

static bool cid_strset_grow(struct cid_strset *s)
{
    size_t next_cap = s->cap == 0 ? 128u : s->cap * 2u;
    if (next_cap < s->cap || next_cap > SIZE_MAX / sizeof(char *))
        return false;
    char **next = zcl_calloc(next_cap, sizeof(char *), "cid_strset");
    if (next == nullptr)
        return false;
    size_t mask = next_cap - 1u;
    for (size_t i = 0; i < s->cap; i++) {
        if (s->keys[i] == nullptr)
            continue;
        size_t slot = (size_t)fnv1a_str(s->keys[i]) & mask;
        while (next[slot] != nullptr)
            slot = (slot + 1u) & mask;
        next[slot] = s->keys[i];
    }
    free(s->keys);
    s->keys = next;
    s->cap = next_cap;
    return true;
}

bool cid_strset_contains(const struct cid_strset *s, const char *key)
{
    if (s->cap == 0)
        return false;
    size_t mask = s->cap - 1u;
    size_t slot = (size_t)fnv1a_str(key) & mask;
    while (s->keys[slot] != nullptr) {
        if (strcmp(s->keys[slot], key) == 0)
            return true;
        slot = (slot + 1u) & mask;
    }
    return false;
}

int cid_strset_insert(struct cid_strset *s, const char *key)
{
    if (s->cap == 0 || (s->len + 1u) * 10u >= s->cap * 7u) {
        if (!cid_strset_grow(s))
            return -1;
    }
    size_t mask = s->cap - 1u;
    size_t slot = (size_t)fnv1a_str(key) & mask;
    while (s->keys[slot] != nullptr) {
        if (strcmp(s->keys[slot], key) == 0)
            return 0;
        slot = (slot + 1u) & mask;
    }
    char *copy = cid_strdup(key, "cid_strset_key");
    if (copy == nullptr)
        return -1;
    s->keys[slot] = copy;
    s->len++;
    return 1;
}

/* ── Lexicographic C-locale string sort ──────────────────────────────────── */

static int cid_lex_cstr_cmp(const void *left, const void *right)
{
    const char *a = *(const char *const *)left;
    const char *b = *(const char *const *)right;
    if (a == b)
        return 0;
    return strcmp(a, b);
}

void cid_sort_cstrs(const char **arr, size_t count)
{
    if (arr != nullptr && count > 1u)
        qsort(arr, count, sizeof(const char *), cid_lex_cstr_cmp);
}

/* ── ABA-resistant stat-verified tool digest cache ───────────────────────── */

static int entry_cmp(const void *left, const void *right)
{
    const struct cid_cache_entry *a = left;
    const struct cid_cache_entry *b = right;
    size_t min_len = a->path_len < b->path_len ? a->path_len : b->path_len;
    int rc = min_len > 0 ? memcmp(a->path, b->path, min_len) : 0;
    if (rc != 0)
        return rc;
    if (a->path_len < b->path_len)
        return -1;
    if (a->path_len > b->path_len)
        return 1;
    return 0;
}

static void cache_discard(struct cid_cache *c)
{
    for (size_t i = 0; i < c->count; i++)
        free(c->entries[i].path);
    free(c->entries);
    c->entries = nullptr;
    c->count = 0;
    c->cap = 0;
    c->loaded_count = 0;
}

static bool read_whole_fd(int fd, struct cid_buf *out, size_t limit)
{
    unsigned char chunk[32768];
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (n == 0)
            return true;
        if ((size_t)n > limit || out->len > limit - (size_t)n)
            return false;
        if (!cid_buf_append(out, chunk, (size_t)n))
            return false;
    }
}

static bool cache_verify_header(const struct cid_buf *raw, uint32_t *out_count,
                                size_t *out_payload_len)
{
    if (raw->len < 16u + ZSHA256_DIGEST_LEN)
        return false;
    size_t payload_len = raw->len - ZSHA256_DIGEST_LEN;
    uint8_t expected[ZSHA256_DIGEST_LEN];
    zsha256(raw->data, payload_len, expected);
    if (zsha256_compare(expected, raw->data + payload_len) != 0)
        return false;
    if (memcmp(raw->data, k_cache_magic, sizeof k_cache_magic) != 0)
        return false;
    uint32_t version = zcl_read_u32_le(raw->data + 8);
    uint32_t count = zcl_read_u32_le(raw->data + 12);
    if (version != k_cache_version || count == 0 ||
        count > k_cache_max_entries ||
        (size_t)count > (payload_len - 16u) / 97u)
        return false;
    *out_count = count;
    *out_payload_len = payload_len;
    return true;
}

static bool cache_parse_one_entry(const unsigned char *base, size_t payload_len,
                                  size_t *off, struct cid_cache_entry *e)
{
    if (payload_len - *off < 96u)
        return false;
    const unsigned char *p = base + *off;
    e->dev = zcl_read_u64_le(p + 0);
    e->ino = zcl_read_u64_le(p + 8);
    e->mode = zcl_read_u32_le(p + 16);
    e->size = zcl_read_u64_le(p + 20);
    e->mtime_sec = zcl_read_i64_le(p + 28);
    e->mtime_nsec = zcl_read_i64_le(p + 36);
    e->ctime_sec = zcl_read_i64_le(p + 44);
    e->ctime_nsec = zcl_read_i64_le(p + 52);
    memcpy(e->digest, p + 60, ZSHA256_DIGEST_LEN);
    e->path_len = zcl_read_u32_le(p + 92);
    *off += 96u;
    if (e->path_len == 0 || e->path_len > payload_len - *off)
        return false;
    e->path = cid_strndup((const char *)(base + *off), e->path_len,
                          "cid_cache_path");
    if (e->path == nullptr)
        return false;
    *off += e->path_len;
    return true;
}

static bool cache_decode_all_entries(const unsigned char *data, size_t payload_len,
                                     uint32_t count,
                                     struct cid_cache_entry *entries,
                                     bool *out_sorted)
{
    size_t off = 16u;
    bool sorted = true;
    for (uint32_t i = 0; i < count; i++) {
        if (!cache_parse_one_entry(data, payload_len, &off, &entries[i]))
            return false;
        if (i > 0 && entry_cmp(&entries[i - 1], &entries[i]) >= 0)
            sorted = false;
    }
    *out_sorted = sorted;
    return off == payload_len;
}

static bool cache_has_duplicate_paths(const struct cid_cache_entry *entries,
                                      uint32_t count)
{
    for (uint32_t i = 1u; i < count; i++) {
        if (entry_cmp(&entries[i - 1u], &entries[i]) == 0)
            return true;
    }
    return false;
}

static void cache_free_entries(struct cid_cache_entry *entries, uint32_t count)
{
    for (uint32_t i = 0; i < count; i++)
        free(entries[i].path);
    free(entries);
}

static void cache_load(struct cid_cache *c)
{
    if (!c->enabled || c->path[0] == '\0')
        return;
    int fd = open(c->path, O_RDONLY);
    if (fd < 0)
        return;
    struct cid_buf raw;
    cid_buf_init(&raw);
    bool ok = read_whole_fd(fd, &raw, k_cache_max_bytes);
    close(fd);
    uint32_t count = 0;
    size_t payload_len = 0;
    if (!ok || !cache_verify_header(&raw, &count, &payload_len)) {
        cid_buf_free(&raw);
        return;
    }
    struct cid_cache_entry *entries = zcl_calloc(count, sizeof(*entries),
                                                 "cid_cache_entries");
    if (entries == nullptr) {
        cid_buf_free(&raw);
        return;
    }
    bool sorted = true;
    ok = cache_decode_all_entries(raw.data, payload_len, count, entries, &sorted);
    cid_buf_free(&raw);
    if (!ok) {
        cache_free_entries(entries, count);
        return;
    }
    if (!sorted && count > 1u)
        qsort(entries, count, sizeof(*entries), entry_cmp);
    if (cache_has_duplicate_paths(entries, count)) {
        cache_free_entries(entries, count);
        return;
    }
    c->entries = entries;
    c->count = count;
    c->cap = count;
    c->loaded_count = count;
}

void cid_cache_init(struct cid_cache *c, const char *cache_path, bool enabled)
{
    memset(c, 0, sizeof(*c));
    c->enabled = enabled && cache_path != nullptr && cache_path[0] != '\0';
    if (c->enabled) {
        size_t n = strlen(cache_path);
        if (n < sizeof c->path)
            memcpy(c->path, cache_path, n + 1u);
        else
            c->enabled = false;
    }
    if (c->enabled)
        cache_load(c);
}

void cid_cache_free(struct cid_cache *c)
{
    cache_discard(c);
    c->enabled = false;
    c->dirty = false;
}

static struct cid_cache_entry *cache_find(struct cid_cache *c, const char *path)
{
    if (c->count == 0)
        return nullptr;
    size_t len = strlen(path);
    if (len > UINT32_MAX)
        return nullptr;
    struct cid_cache_entry key = {
        .path = (char *)path,
        .path_len = (uint32_t)len,
    };
    if (c->loaded_count > 0) {
        struct cid_cache_entry *hit = bsearch(&key, c->entries, c->loaded_count,
                                              sizeof(*c->entries), entry_cmp);
        if (hit != nullptr)
            return hit;
    }
    for (size_t i = c->loaded_count; i < c->count; i++) {
        if (entry_cmp(&c->entries[i], &key) == 0)
            return &c->entries[i];
    }
    return nullptr;
}

static bool entry_matches_stat(const struct cid_cache_entry *e,
                               const struct stat *st)
{
    return e->dev == (uint64_t)st->st_dev &&
           e->ino == (uint64_t)st->st_ino &&
           e->mode == (uint32_t)st->st_mode &&
           e->size == (uint64_t)st->st_size &&
           e->mtime_sec == cid_mtime_sec(st) &&
           e->mtime_nsec == cid_mtime_nsec(st) &&
           e->ctime_sec == cid_ctime_sec(st) &&
           e->ctime_nsec == cid_ctime_nsec(st);
}

static void entry_store_stat(struct cid_cache_entry *e, const struct stat *st,
                             const uint8_t digest[ZSHA256_DIGEST_LEN])
{
    e->dev = (uint64_t)st->st_dev;
    e->ino = (uint64_t)st->st_ino;
    e->mode = (uint32_t)st->st_mode;
    e->size = (uint64_t)st->st_size;
    e->mtime_sec = cid_mtime_sec(st);
    e->mtime_nsec = cid_mtime_nsec(st);
    e->ctime_sec = cid_ctime_sec(st);
    e->ctime_nsec = cid_ctime_nsec(st);
    memcpy(e->digest, digest, ZSHA256_DIGEST_LEN);
}

static void cache_remember(struct cid_cache *c, const char *path,
                           const struct stat *st,
                           const uint8_t digest[ZSHA256_DIGEST_LEN])
{
    if (!c->enabled)
        return;
    size_t len = strlen(path);
    if (len == 0 || len > UINT32_MAX)
        return;
    struct cid_cache_entry *existing = cache_find(c, path);
    if (existing != nullptr) {
        entry_store_stat(existing, st, digest);
        c->dirty = true;
        return;
    }
    if (c->count == c->cap) {
        size_t next = c->cap == 0 ? 64u : c->cap * 2u;
        if (next < c->cap || next > SIZE_MAX / sizeof(*c->entries))
            return;
        struct cid_cache_entry *grown = zcl_realloc(c->entries,
                                                    next * sizeof(*c->entries),
                                                    "cid_cache_grow");
        if (grown == nullptr)
            return;
        c->entries = grown;
        c->cap = next;
    }
    char *copy = cid_strndup(path, len, "cid_cache_new_path");
    if (copy == nullptr)
        return;
    struct cid_cache_entry *e = &c->entries[c->count++];
    memset(e, 0, sizeof(*e));
    e->path = copy;
    e->path_len = (uint32_t)len;
    entry_store_stat(e, st, digest);
    c->dirty = true;
}

static bool hash_fd_sha256(int fd, uint8_t digest[ZSHA256_DIGEST_LEN])
{
    unsigned char buf[65536];
    zsha256_ctx ctx;
    zsha256_init(&ctx);
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (n == 0)
            break;
        zsha256_update(&ctx, buf, (size_t)n);
    }
    zsha256_final(&ctx, digest);
    return true;
}

static bool hash_file_verified_once(const char *resolved_path,
                                    struct stat *out_st,
                                    uint8_t digest[ZSHA256_DIGEST_LEN])
{
    int fd = open(resolved_path, O_RDONLY);
    if (fd < 0)
        return false;
    struct stat before, after, after_path;
    if (fstat(fd, &before) != 0 || !S_ISREG(before.st_mode)) {
        close(fd);
        return false;
    }
    bool ok = hash_fd_sha256(fd, digest) && fstat(fd, &after) == 0;
    close(fd);
    if (!ok || stat(resolved_path, &after_path) != 0)
        return false;
    if (!cid_same_snapshot(&before, &after) ||
        !cid_same_snapshot(&before, &after_path))
        return false;
    *out_st = before;
    return true;
}

bool cid_cache_hash_file(struct cid_cache *c, const char *resolved_path,
                         char hex_out[ZSHA256_HEX_LEN])
{
    struct stat st;
    if (stat(resolved_path, &st) != 0 || !S_ISREG(st.st_mode))
        return false;
    if (c->enabled) {
        struct cid_cache_entry *hit = cache_find(c, resolved_path);
        if (hit != nullptr && entry_matches_stat(hit, &st)) {
            zcl_hex_encode(hit->digest, ZSHA256_DIGEST_LEN, hex_out);
            c->hits++;
            return true;
        }
    }
    c->misses++;
    for (int attempt = 0; attempt < 2; attempt++) {
        struct stat verified;
        uint8_t digest[ZSHA256_DIGEST_LEN];
        if (hash_file_verified_once(resolved_path, &verified, digest)) {
            cache_remember(c, resolved_path, &verified, digest);
            zcl_hex_encode(digest, ZSHA256_DIGEST_LEN, hex_out);
            return true;
        }
    }
    return false;
}

static void mkdir_parent_best_effort(const char *path)
{
    char buf[CID_PATH_CAP];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof buf)
        return;
    memcpy(buf, path, n + 1u);
    char *slash = strrchr(buf, '/');
    if (slash == nullptr || slash == buf)
        return;
    *slash = '\0';
    for (char *p = buf + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(buf, 0755);
            *p = '/';
        }
    }
    (void)mkdir(buf, 0755);
}

static bool cache_encode_payload(const struct cid_cache *c, struct cid_buf *out)
{
    unsigned char hdr[16];
    memcpy(hdr, k_cache_magic, sizeof k_cache_magic);
    zcl_write_u32_le(hdr + 8, k_cache_version);
    zcl_write_u32_le(hdr + 12, (uint32_t)c->count);
    if (!cid_buf_append(out, hdr, sizeof hdr))
        return false;
    for (size_t i = 0; i < c->count; i++) {
        const struct cid_cache_entry *e = &c->entries[i];
        unsigned char rec[96];
        zcl_write_u64_le(rec + 0, e->dev);
        zcl_write_u64_le(rec + 8, e->ino);
        zcl_write_u32_le(rec + 16, e->mode);
        zcl_write_u64_le(rec + 20, e->size);
        zcl_write_i64_le(rec + 28, e->mtime_sec);
        zcl_write_i64_le(rec + 36, e->mtime_nsec);
        zcl_write_i64_le(rec + 44, e->ctime_sec);
        zcl_write_i64_le(rec + 52, e->ctime_nsec);
        memcpy(rec + 60, e->digest, ZSHA256_DIGEST_LEN);
        zcl_write_u32_le(rec + 92, e->path_len);
        if (!cid_buf_append(out, rec, sizeof rec) ||
            !cid_buf_append(out, e->path, e->path_len))
            return false;
    }
    uint8_t tag[ZSHA256_DIGEST_LEN];
    zsha256(out->data, out->len, tag);
    return cid_buf_append(out, tag, sizeof tag);
}

static bool cache_write_atomic(const char *path, const struct cid_buf *out)
{
    mkdir_parent_best_effort(path);
    char tmp[CID_PATH_CAP];
    int n = snprintf(tmp, sizeof tmp, "%s.tmp.XXXXXX", path);
    if (n < 0 || (size_t)n >= sizeof tmp)
        return false;
    int fd = mkstemp(tmp);
    if (fd < 0)
        return false;
    FILE *fp = fdopen(fd, "wb");
    if (fp == nullptr) {
        close(fd);
        (void)unlink(tmp);
        return false;
    }
    bool ok = fwrite(out->data, 1u, out->len, fp) == out->len &&
              fflush(fp) == 0 && fsync(fileno(fp)) == 0;
    if (fclose(fp) != 0)
        ok = false;
    if (!ok || rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return false;
    }
    return true;
}

void cid_cache_save(struct cid_cache *c)
{
    if (!c->enabled || !c->dirty || c->path[0] == '\0' ||
        c->count > k_cache_max_entries)
        return;
    if (c->count > 1u)
        qsort(c->entries, c->count, sizeof(*c->entries), entry_cmp);
    c->loaded_count = c->count;

    struct cid_buf out;
    cid_buf_init(&out);
    if (cache_encode_payload(c, &out) && cache_write_atomic(c->path, &out))
        c->dirty = false;
    cid_buf_free(&out);
}

/* ── Self-verification & Clang compilation-dir normalization ─────────────── */

static const char *const k_cid_source_inputs[] = {
    "tools/compiler_id_fast.h",
    "tools/compiler_id_fast.c",
    "tools/compiler_id_fast_cache.c",
    "tools/compiler_id_fast_walk.c",
    "contexts/commons/packages/zsha256/src/zsha256.c",
    "contexts/commons/packages/zsha256/include/zsha256/zsha256.h",
    "platform/modules/base/src/safe_alloc.c",
    "platform/modules/base/include/base/safe_alloc.h",
    "platform/modules/base/include/base/hex.h",
    "platform/modules/base/include/base/serialize_le.h",
};

bool cid_verify_sources_fresh(const char *repo_root)
{
    zsha256_ctx ctx;
    zsha256_init(&ctx);
    unsigned char buf[16384];
    for (size_t i = 0; i < sizeof k_cid_source_inputs / sizeof k_cid_source_inputs[0]; i++) {
        const char *rel = k_cid_source_inputs[i];
        char path[CID_PATH_CAP];
        int n = snprintf(path, sizeof path, "%s/%s", repo_root, rel);
        if (n <= 0 || (size_t)n >= sizeof path)
            return false;
        int fd = open(path, O_RDONLY);
        if (fd < 0)
            return false;
        zsha256_update(&ctx, rel, strlen(rel) + 1u);
        for (;;) {
            ssize_t r = read(fd, buf, sizeof buf);
            if (r < 0) {
                if (errno == EINTR)
                    continue;
                close(fd);
                return false;
            }
            if (r == 0)
                break;
            zsha256_update(&ctx, buf, (size_t)r);
        }
        close(fd);
    }
    uint8_t digest[ZSHA256_DIGEST_LEN];
    char hex[ZSHA256_HEX_LEN];
    zsha256_final(&ctx, digest);
    zcl_hex_encode(digest, ZSHA256_DIGEST_LEN, hex);
    return strcmp(hex, ZCL_COMPILER_ID_FAST_INPUT_ID) == 0;
}

static bool pwd_has_dot_segment(const char *pwd)
{
    for (const char *p = pwd; *p != '\0'; p++) {
        if (*p != '/' || p[1] != '.')
            continue;
        if (p[2] == '\0' || p[2] == '/')
            return true;
        if (p[2] == '.' && (p[3] == '\0' || p[3] == '/'))
            return true;
    }
    return false;
}

bool cid_get_probe_cwds(char logical[CID_PATH_CAP], char physical[CID_PATH_CAP])
{
    if (getcwd(physical, CID_PATH_CAP) == nullptr)
        return false;
    const char *pwd = getenv("PWD");
    const char *src = physical;
    if (pwd != nullptr && pwd[0] == '/' && strlen(pwd) < CID_PATH_CAP &&
        !pwd_has_dot_segment(pwd)) {
        struct stat st_pwd, st_dot;
        if (stat(pwd, &st_pwd) == 0 && stat(".", &st_dot) == 0 &&
            st_pwd.st_dev == st_dot.st_dev && st_pwd.st_ino == st_dot.st_ino)
            src = pwd;
    }
    memcpy(logical, src, strlen(src) + 1u);
    return true;
}

static bool argv_has_explicit_dir_field(char **argv, size_t argc,
                                        const char *field)
{
    size_t flen = strlen(field);
    bool forwarded = false;
    for (size_t i = 0; i < argc; i++) {
        const char *tok = argv[i];
        if (forwarded) {
            forwarded = false;
            continue;
        }
        if (strcmp(tok, "-Xclang") == 0) {
            forwarded = true;
            continue;
        }
        if (strncmp(tok, "-Xclang=", 8) == 0)
            continue;
        if (tok[0] == '-' && strncmp(tok + 1, field, flen) == 0 &&
            (tok[1 + flen] == '\0' || tok[1 + flen] == '='))
            return true;
    }
    return false;
}

static int replace_first_pat(struct cid_buf *text, const char *pat,
                             size_t plen, const char *repl, size_t rlen)
{
    const char *pos = strstr((const char *)text->data, pat);
    if (pos == nullptr)
        return 0;
    size_t prefix = (size_t)(pos - (const char *)text->data);
    size_t suffix_off = prefix + plen;
    size_t suffix_len = text->len - suffix_off;
    struct cid_buf next;
    cid_buf_init(&next);
    if (!cid_buf_reserve(&next, prefix + rlen + suffix_len + 1u) ||
        !cid_buf_append(&next, text->data, prefix) ||
        !cid_buf_append(&next, repl, rlen) ||
        !cid_buf_append(&next, text->data + suffix_off, suffix_len) ||
        !cid_buf_append_c(&next, 0)) {
        cid_buf_free(&next);
        return -1;
    }
    next.len--;
    cid_buf_free(text);
    *text = next;
    return 1;
}

static bool normalize_one_dir_field(struct cid_buf *text, const char *field,
                                    const char *const dirs[2])
{
    char repl[128];
    int rlen = snprintf(repl, sizeof repl, " -%s=<compiler-probe> ", field);
    if (rlen <= 0 || (size_t)rlen >= sizeof repl)
        return true;
    for (int d = 0; d < 2; d++) {
        for (int quoted = 0; quoted < 2; quoted++) {
            char pat[CID_PATH_CAP + 64];
            int plen = quoted == 0
                ? snprintf(pat, sizeof pat, " -%s=%s ", field, dirs[d])
                : snprintf(pat, sizeof pat, " \"-%s=%s\" ", field, dirs[d]);
            if (plen <= 0 || (size_t)plen >= sizeof pat)
                continue;
            int rc = replace_first_pat(text, pat, (size_t)plen, repl, (size_t)rlen);
            if (rc < 0)
                return false;
            if (rc > 0)
                return true;
        }
    }
    return true;
}

bool cid_canonical_probe_directory(struct cid_buf *text, char **argv,
                                   size_t argc, const char *cwd_logical,
                                   const char *cwd_physical)
{
    static const char *const k_fields[2] = {
        "fdebug-compilation-dir", "fcoverage-compilation-dir",
    };
    const char *dirs[2] = {cwd_logical, cwd_physical};
    if (text->len == 0)
        return true;
    for (int f = 0; f < 2; f++) {
        if (argv_has_explicit_dir_field(argv, argc, k_fields[f]))
            continue;
        if (!normalize_one_dir_field(text, k_fields[f], dirs))
            return false;
    }
    return true;
}
