/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: pure C23, zero-I/O parser, canonical serializer, and expiry/rollback
 * policy judge for the z23-pindex-v1 multi-platform release index.
 */

#include "install/front_door.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

static bool pindex_reject(enum fd_pindex_err *err, enum fd_pindex_err code)
{
    if (err)
        *err = code;
    return false;
}

static bool pindex_hex_nonzero(const char *s, size_t n)
{
    bool nonzero = false;
    if (!s || n != FD_HEX_LEN)
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok)
            return false;
        if (c != '0')
            nonzero = true;
    }
    return nonzero;
}

static bool pindex_release_id_ok(const char *s, size_t n)
{
    if (!s || n == 0 || n >= FD_PINDEX_RELEASE_MAX)
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

static bool pindex_triple_ok(const char *s, size_t n)
{
    bool has_dash = false;
    if (!s || n < 3 || n >= FD_TRIPLE_MAX || s[0] == '-' || s[n - 1] == '-')
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok)
            return false;
        if (c == '-')
            has_dash = true;
    }
    return has_dash;
}

static bool pindex_mirror_url_ok(const char *s, size_t n)
{
    if (!s || n <= 8 || n >= FD_PINDEX_URL_MAX)
        return false;
    if (memcmp(s, "https://", 8) != 0)
        return false;
    if (s[8] == '/' || s[8] == '.' || s[n - 1] == '/')
        return false;
    for (size_t i = 8; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20u || c >= 0x7fu || c == '?' || c == '#' || c == '\\')
            return false;
    }
    return true;
}

static bool pindex_decode_u64(const char *s, size_t n, uint64_t *out)
{
    uint64_t v = 0;
    if (!s || n == 0 || !out)
        return false;
    if (n > 1 && s[0] == '0')
        return false;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        uint64_t d = (uint64_t)(s[i] - '0');
        if (v > (UINT64_MAX - d) / 10u)
            return false;
        v = v * 10u + d;
    }
    *out = v;
    return true;
}

static bool pindex_store_mirror(struct fd_platform_index *idx, const char *val,
                                size_t n, enum fd_pindex_err *err)
{
    if (!pindex_mirror_url_ok(val, n))
        return pindex_reject(err, FD_PINDEX_ERR_BAD_VALUE);
    if (idx->mirror_count >= FD_PINDEX_MAX_MIRRORS)
        return pindex_reject(err, FD_PINDEX_ERR_LIMIT);
    for (size_t i = 0; i < idx->mirror_count; i++) {
        if (strlen(idx->mirrors[i]) == n &&
            memcmp(idx->mirrors[i], val, n) == 0)
            return pindex_reject(err, FD_PINDEX_ERR_DUPLICATE);
    }
    memcpy(idx->mirrors[idx->mirror_count], val, n);
    idx->mirrors[idx->mirror_count][n] = '\0';
    idx->mirror_count++;
    return true;
}

static bool pindex_split_entry_parts(const char *val, size_t n,
                                     const char *parts[4], size_t lens[4])
{
    const char *p = val;
    const char *end = val + n;
    for (size_t i = 0; i < 3; i++) {
        const char *sep = memchr(p, ':', (size_t)(end - p));
        if (!sep)
            return false;
        parts[i] = p;
        lens[i] = (size_t)(sep - p);
        p = sep + 1;
    }
    if (memchr(p, ':', (size_t)(end - p)) != NULL)
        return false;
    parts[3] = p;
    lens[3] = (size_t)(end - p);
    return true;
}

static bool pindex_store_entry(struct fd_platform_index *idx, const char *val,
                               size_t n, enum fd_pindex_err *err)
{
    const char *parts[4];
    size_t lens[4];
    if (!pindex_split_entry_parts(val, n, parts, lens))
        return pindex_reject(err, FD_PINDEX_ERR_SYNTAX);
    if (!pindex_triple_ok(parts[0], lens[0]) ||
        !pindex_hex_nonzero(parts[1], lens[1]) ||
        !pindex_hex_nonzero(parts[2], lens[2]) ||
        !pindex_hex_nonzero(parts[3], lens[3]))
        return pindex_reject(err, FD_PINDEX_ERR_BAD_VALUE);
    if (idx->platform_count >= FD_PINDEX_MAX_PLATFORMS)
        return pindex_reject(err, FD_PINDEX_ERR_LIMIT);
    for (size_t i = 0; i < idx->platform_count; i++) {
        if (strlen(idx->platforms[i].triple) == lens[0] &&
            memcmp(idx->platforms[i].triple, parts[0], lens[0]) == 0)
            return pindex_reject(err, FD_PINDEX_ERR_DUPLICATE);
    }
    struct fd_platform_entry *e = &idx->platforms[idx->platform_count++];
    memcpy(e->triple, parts[0], lens[0]);
    e->triple[lens[0]] = '\0';
    memcpy(e->manifest_sha256, parts[1], FD_HEX_LEN);
    e->manifest_sha256[FD_HEX_LEN] = '\0';
    memcpy(e->installer_sha256, parts[2], FD_HEX_LEN);
    e->installer_sha256[FD_HEX_LEN] = '\0';
    memcpy(e->bootstrap_sha256, parts[3], FD_HEX_LEN);
    e->bootstrap_sha256[FD_HEX_LEN] = '\0';
    return true;
}

struct pindex_seen {
    bool release;
    bool seq;
    bool issued;
    bool expires;
};

static bool pindex_decode_u64_field(const char *val, size_t vlen, bool *seen,
                                    uint64_t *dst, enum fd_pindex_err *err)
{
    if (*seen)
        return pindex_reject(err, FD_PINDEX_ERR_DUPLICATE);
    if (!pindex_decode_u64(val, vlen, dst) || *dst == 0)
        return pindex_reject(err, FD_PINDEX_ERR_BAD_VALUE);
    *seen = true;
    return true;
}

static bool pindex_decode_release(const char *val, size_t vlen,
                                  struct fd_platform_index *idx,
                                  struct pindex_seen *seen,
                                  enum fd_pindex_err *err)
{
    if (seen->release)
        return pindex_reject(err, FD_PINDEX_ERR_DUPLICATE);
    if (!pindex_release_id_ok(val, vlen))
        return pindex_reject(err, FD_PINDEX_ERR_BAD_VALUE);
    memcpy(idx->release_id, val, vlen);
    idx->release_id[vlen] = '\0';
    seen->release = true;
    return true;
}

static bool pindex_decode_record(const char *line, size_t len,
                                 struct fd_platform_index *idx,
                                 struct pindex_seen *seen,
                                 enum fd_pindex_err *err)
{
    const char *eq = memchr(line, '=', len);
    if (!eq || eq == line)
        return pindex_reject(err, FD_PINDEX_ERR_SYNTAX);
    size_t klen = (size_t)(eq - line);
    const char *val = eq + 1;
    size_t vlen = len - klen - 1u;

    if (klen == 7 && memcmp(line, "release", 7) == 0)
        return pindex_decode_release(val, vlen, idx, seen, err);
    if (klen == 3 && memcmp(line, "seq", 3) == 0)
        return pindex_decode_u64_field(val, vlen, &seen->seq, &idx->seq, err);
    if (klen == 6 && memcmp(line, "issued", 6) == 0)
        return pindex_decode_u64_field(val, vlen, &seen->issued, &idx->issued_at, err);
    if (klen == 7 && memcmp(line, "expires", 7) == 0)
        return pindex_decode_u64_field(val, vlen, &seen->expires, &idx->expires_at, err);
    if (klen == 6 && memcmp(line, "mirror", 6) == 0)
        return pindex_store_mirror(idx, val, vlen, err);
    if (klen == 8 && memcmp(line, "platform", 8) == 0)
        return pindex_store_entry(idx, val, vlen, err);
    return pindex_reject(err, FD_PINDEX_ERR_SYNTAX);
}

static bool pindex_require_fields(const struct fd_platform_index *idx,
                                  const struct pindex_seen *seen,
                                  enum fd_pindex_err *err)
{
    if (!seen->release || !seen->seq || !seen->issued || !seen->expires ||
        idx->mirror_count == 0 || idx->platform_count == 0)
        return pindex_reject(err, FD_PINDEX_ERR_MISSING);
    if (idx->expires_at <= idx->issued_at)
        return pindex_reject(err, FD_PINDEX_ERR_BAD_VALUE);
    return true;
}

static const char *pindex_check_frame(const char *text, size_t len,
                                      enum fd_pindex_err *err)
{
    if (len == 0 || len > FD_PINDEX_TEXT_MAX) {
        (void)pindex_reject(err, len == 0 ? FD_PINDEX_ERR_SYNTAX
                                          : FD_PINDEX_ERR_TOO_LARGE);
        return NULL;
    }
    if (memchr(text, '\0', len) != NULL || memchr(text, '\r', len) != NULL ||
        text[len - 1] != '\n') {
        (void)pindex_reject(err, FD_PINDEX_ERR_SYNTAX);
        return NULL;
    }
    const char *nl = memchr(text, '\n', len);
    size_t vlen = strlen(FD_PINDEX_VERSION);
    if (!nl || (size_t)(nl - text) != vlen ||
        memcmp(text, FD_PINDEX_VERSION, vlen) != 0) {
        (void)pindex_reject(err, FD_PINDEX_ERR_VERSION);
        return NULL;
    }
    return nl + 1;
}

bool fd_pindex_parse(const char *text, size_t len,
                     struct fd_platform_index *out, enum fd_pindex_err *err)
{
    if (err)
        *err = FD_PINDEX_OK;
    if (!text || !out)
        return pindex_reject(err, FD_PINDEX_ERR_ARGS);
    memset(out, 0, sizeof(*out));
    const char *p = pindex_check_frame(text, len, err);
    if (!p)
        return false;

    const char *end = text + len;
    struct pindex_seen seen = {0};
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        if (!nl || nl == p ||
            !pindex_decode_record(p, (size_t)(nl - p), out, &seen, err)) {
            memset(out, 0, sizeof(*out));
            if (err && *err == FD_PINDEX_OK)
                *err = FD_PINDEX_ERR_SYNTAX;
            return false;
        }
        p = nl + 1;
    }
    if (!pindex_require_fields(out, &seen, err)) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    return true;
}

static bool pindex_verify_mirrors(const struct fd_platform_index *idx,
                                  enum fd_pindex_err *err)
{
    for (size_t i = 0; i < idx->mirror_count; i++) {
        size_t mlen = strlen(idx->mirrors[i]);
        if (!pindex_mirror_url_ok(idx->mirrors[i], mlen))
            return pindex_reject(err, FD_PINDEX_ERR_BAD_VALUE);
        for (size_t j = 0; j < i; j++) {
            if (strcmp(idx->mirrors[i], idx->mirrors[j]) == 0)
                return pindex_reject(err, FD_PINDEX_ERR_DUPLICATE);
        }
    }
    return true;
}

static bool pindex_verify_entries(const struct fd_platform_index *idx,
                                  enum fd_pindex_err *err)
{
    for (size_t i = 0; i < idx->platform_count; i++) {
        const struct fd_platform_entry *e = &idx->platforms[i];
        if (!pindex_triple_ok(e->triple, strlen(e->triple)) ||
            !pindex_hex_nonzero(e->manifest_sha256, strlen(e->manifest_sha256)) ||
            !pindex_hex_nonzero(e->installer_sha256, strlen(e->installer_sha256)) ||
            !pindex_hex_nonzero(e->bootstrap_sha256, strlen(e->bootstrap_sha256)))
            return pindex_reject(err, FD_PINDEX_ERR_BAD_VALUE);
        for (size_t j = 0; j < i; j++) {
            if (strcmp(e->triple, idx->platforms[j].triple) == 0)
                return pindex_reject(err, FD_PINDEX_ERR_DUPLICATE);
        }
    }
    return true;
}

static bool pindex_verify_doc(const struct fd_platform_index *idx,
                              enum fd_pindex_err *err)
{
    if (!pindex_release_id_ok(idx->release_id, strlen(idx->release_id)) ||
        idx->seq == 0 || idx->issued_at == 0 ||
        idx->expires_at <= idx->issued_at)
        return pindex_reject(err, FD_PINDEX_ERR_BAD_VALUE);
    if (idx->mirror_count == 0 || idx->platform_count == 0)
        return pindex_reject(err, FD_PINDEX_ERR_MISSING);
    if (idx->mirror_count > FD_PINDEX_MAX_MIRRORS ||
        idx->platform_count > FD_PINDEX_MAX_PLATFORMS)
        return pindex_reject(err, FD_PINDEX_ERR_LIMIT);
    return pindex_verify_mirrors(idx, err) && pindex_verify_entries(idx, err);
}

static bool pindex_emit_advance(char *out, size_t cap, size_t *off, int n,
                                enum fd_pindex_err *err)
{
    if (n < 0 || (size_t)n >= cap - *off) {
        if (cap > 0)
            out[0] = '\0';
        return pindex_reject(err, FD_PINDEX_ERR_TOO_LARGE);
    }
    *off += (size_t)n;
    return true;
}

bool fd_pindex_format(const struct fd_platform_index *idx,
                      char *out, size_t cap, size_t *written,
                      enum fd_pindex_err *err)
{
    if (err)
        *err = FD_PINDEX_OK;
    if (written)
        *written = 0;
    if (!idx || !out || cap == 0)
        return pindex_reject(err, FD_PINDEX_ERR_ARGS);
    out[0] = '\0';
    if (!pindex_verify_doc(idx, err))
        return false;

    size_t off = 0;
    int n = snprintf(out + off, cap - off,
                     "%s\nrelease=%s\nseq=%llu\nissued=%llu\nexpires=%llu\n",
                     FD_PINDEX_VERSION, idx->release_id,
                     (unsigned long long)idx->seq,
                     (unsigned long long)idx->issued_at,
                     (unsigned long long)idx->expires_at);
    if (!pindex_emit_advance(out, cap, &off, n, err))
        return false;
    for (size_t i = 0; i < idx->mirror_count; i++) {
        n = snprintf(out + off, cap - off, "mirror=%s\n", idx->mirrors[i]);
        if (!pindex_emit_advance(out, cap, &off, n, err))
            return false;
    }
    for (size_t i = 0; i < idx->platform_count; i++) {
        const struct fd_platform_entry *e = &idx->platforms[i];
        n = snprintf(out + off, cap - off, "platform=%s:%s:%s:%s\n",
                     e->triple, e->manifest_sha256,
                     e->installer_sha256, e->bootstrap_sha256);
        if (!pindex_emit_advance(out, cap, &off, n, err))
            return false;
    }
    if (off > FD_PINDEX_TEXT_MAX) {
        out[0] = '\0';
        return pindex_reject(err, FD_PINDEX_ERR_TOO_LARGE);
    }
    if (written)
        *written = off;
    return true;
}

bool fd_pindex_check_policy(const struct fd_platform_index *idx,
                            uint64_t now_unix, uint64_t min_seq,
                            enum fd_pindex_err *err)
{
    if (err)
        *err = FD_PINDEX_OK;
    if (!idx || now_unix == 0)
        return pindex_reject(err, FD_PINDEX_ERR_ARGS);
    if (idx->seq == 0 || idx->issued_at == 0 || idx->expires_at <= idx->issued_at)
        return pindex_reject(err, FD_PINDEX_ERR_BAD_VALUE);
    if (now_unix > idx->expires_at)
        return pindex_reject(err, FD_PINDEX_ERR_EXPIRED);
    if (idx->seq < min_seq)
        return pindex_reject(err, FD_PINDEX_ERR_ROLLBACK);
    return true;
}

const struct fd_platform_entry *fd_pindex_find_platform(
    const struct fd_platform_index *idx, const char *triple)
{
    if (!idx || !triple || !*triple || idx->platform_count > FD_PINDEX_MAX_PLATFORMS)
        return NULL;
    for (size_t i = 0; i < idx->platform_count; i++) {
        if (strcmp(idx->platforms[i].triple, triple) == 0)
            return &idx->platforms[i];
    }
    return NULL;
}

const char *fd_pindex_err_str(enum fd_pindex_err err)
{
    static const char *const k_names[] = {
        [FD_PINDEX_OK] = "ok",
        [FD_PINDEX_ERR_ARGS] = "invalid-arguments",
        [FD_PINDEX_ERR_TOO_LARGE] = "index-too-large",
        [FD_PINDEX_ERR_VERSION] = "unsupported-index-version",
        [FD_PINDEX_ERR_SYNTAX] = "malformed-index-syntax",
        [FD_PINDEX_ERR_DUPLICATE] = "duplicate-index-entry",
        [FD_PINDEX_ERR_MISSING] = "missing-required-field",
        [FD_PINDEX_ERR_BAD_VALUE] = "invalid-field-value",
        [FD_PINDEX_ERR_LIMIT] = "entry-limit-exceeded",
        [FD_PINDEX_ERR_EXPIRED] = "index-expired",
        [FD_PINDEX_ERR_ROLLBACK] = "index-rollback-refused",
        [FD_PINDEX_ERR_PLATFORM_MISSING] = "platform-not-in-index",
    };
    size_t idx = (size_t)err;
    if ((int)err < 0 || idx >= sizeof(k_names) / sizeof(k_names[0]) ||
        !k_names[idx])
        return "unknown-index-error";
    return k_names[idx];
}

static uint64_t pindex_splitmix64(uint64_t *state)
{
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

size_t fd_pindex_mirror_order(const struct fd_platform_index *idx, uint64_t seed,
                              size_t order[FD_PINDEX_MAX_MIRRORS])
{
    if (!idx || !order || idx->mirror_count == 0 ||
        idx->mirror_count > FD_PINDEX_MAX_MIRRORS)
        return 0;
    size_t n = idx->mirror_count;
    for (size_t i = 0; i < n; i++)
        order[i] = i;
    if (seed == 0 || n < 2)
        return n;
    uint64_t st = seed;
    for (size_t i = n - 1; i > 0; i--) {
        size_t j = (size_t)(pindex_splitmix64(&st) % (uint64_t)(i + 1u));
        size_t tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
    }
    return n;
}

static enum fd_mirror_outcome pindex_try_one_mirror(
    const char *url, const char *rel_path, const char *expected_sha256,
    fd_mirror_fetch_fn fetch_fn, void *fetch_ctx,
    fd_mirror_sha256_fn hash_fn, void *hash_ctx,
    uint8_t *buf, size_t cap, size_t *out_len)
{
    size_t got_len = 0;
    enum fd_mirror_outcome rc = fetch_fn(url, rel_path, buf, cap, &got_len, fetch_ctx);
    if (rc != FD_MIRROR_OK)
        return rc;
    if (got_len > cap)
        return FD_MIRROR_TOO_LARGE;
    char digest[FD_HEX_LEN + 1];
    memset(digest, 0, sizeof(digest));
    hash_fn(buf, got_len, digest, hash_ctx);
    if (memcmp(digest, expected_sha256, FD_HEX_LEN) != 0)
        return FD_MIRROR_DIGEST_MISMATCH;
    *out_len = got_len;
    return FD_MIRROR_OK;
}

static bool pindex_mirror_args_ok(const struct fd_platform_index *idx,
                                  const char *rel_path,
                                  const char *expected_sha256,
                                  fd_mirror_fetch_fn fetch_fn,
                                  fd_mirror_sha256_fn hash_fn,
                                  const uint8_t *buf, size_t cap)
{
    if (!idx || !rel_path || !*rel_path || !fetch_fn || !hash_fn ||
        !buf || cap == 0 || !expected_sha256)
        return false;
    return pindex_hex_nonzero(expected_sha256, strlen(expected_sha256));
}

bool fd_pindex_mirror_fetch(const struct fd_platform_index *idx, uint64_t seed,
                            const char *rel_path, const char *expected_sha256,
                            fd_mirror_fetch_fn fetch_fn, void *fetch_ctx,
                            fd_mirror_sha256_fn hash_fn, void *hash_ctx,
                            uint8_t *buf, size_t cap,
                            struct fd_mirror_result *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    if (!pindex_mirror_args_ok(idx, rel_path, expected_sha256, fetch_fn,
                               hash_fn, buf, cap))
        return false;
    size_t order[FD_PINDEX_MAX_MIRRORS];
    size_t n = fd_pindex_mirror_order(idx, seed, order);
    if (n == 0)
        return false;

    for (size_t i = 0; i < n; i++) {
        size_t mi = order[i];
        size_t got_len = 0;
        enum fd_mirror_outcome rc = pindex_try_one_mirror(
            idx->mirrors[mi], rel_path, expected_sha256,
            fetch_fn, fetch_ctx, hash_fn, hash_ctx, buf, cap, &got_len);
        if (rc == FD_MIRROR_UNUSED)
            rc = FD_MIRROR_UNREACHABLE;
        out->attempts[out->attempts_count].mirror_index = mi;
        out->attempts[out->attempts_count].outcome = rc;
        out->attempts_count++;
        if (rc == FD_MIRROR_OK) {
            out->accepted = true;
            out->chosen_mirror = mi;
            out->body_len = got_len;
            return true;
        }
        memset(buf, 0, cap);
    }
    return false;
}
