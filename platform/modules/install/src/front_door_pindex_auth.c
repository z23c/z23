/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: pure, zero-I/O external PQ-hybrid release authority over canonical
 *          z23-pindex-v1 multi-platform release indices (Step 3 of
 *          docs/work/BOOTSTRAP_PLAN.md). Reuses the zrs1 Ed25519 +
 *          SLH-DSA-SHAKE-128s pin-file contract (z23-release-pins*.txt). */

#include "install/front_door.h"
#include "base/hex.h"

#include <string.h>

static bool pauth_fail(enum fd_pindex_auth_err *err, enum fd_pindex_auth_err code)
{
    if (err)
        *err = code;
    return false;
}

static bool pauth_all_zero(const uint8_t *buf, size_t len)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++)
        acc |= buf[i];
    return acc == 0;
}

static bool pauth_hex_field(const char *val, size_t vlen,
                            uint8_t *out, size_t out_len, bool reject_zero)
{
    if (!val || !out || vlen != out_len * 2u)
        return false;
    char tmp_small[129];
    if (vlen < sizeof(tmp_small)) {
        memcpy(tmp_small, val, vlen);
        tmp_small[vlen] = '\0';
        if (!zcl_hex_decode_lower(tmp_small, out, out_len))
            return false;
        return !reject_zero || !pauth_all_zero(out, out_len);
    }
    /* Chunked decode for large fields (e.g., 7856-byte SLH-DSA signature)
     * without allocating or copying a second 16 KiB buffer on the stack. */
    size_t off = 0;
    while (off < out_len) {
        size_t chunk = out_len - off;
        if (chunk > 64u)
            chunk = 64u;
        memcpy(tmp_small, val + off * 2u, chunk * 2u);
        tmp_small[chunk * 2u] = '\0';
        if (!zcl_hex_decode_lower(tmp_small, out + off, chunk)) {
            memset(out, 0, out_len);
            return false;
        }
        off += chunk;
    }
    return !reject_zero || !pauth_all_zero(out, out_len);
}

static size_t pauth_trim(const char *s, size_t len, const char **start_out)
{
    size_t a = 0;
    while (a < len && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r'))
        a++;
    size_t b = len;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r'))
        b--;
    *start_out = s + a;
    return b - a;
}

static size_t pauth_split_ws(const char *line, size_t len,
                             const char *tok[5], size_t tlen[5])
{
    size_t n = 0;
    size_t i = 0;
    while (i < len && n < 5u) {
        while (i < len && (line[i] == ' ' || line[i] == '\t'))
            i++;
        if (i >= len)
            break;
        size_t start = i;
        while (i < len && line[i] != ' ' && line[i] != '\t')
            i++;
        tok[n] = line + start;
        tlen[n] = i - start;
        n++;
    }
    return n;
}

static bool pauth_parse_u64_small(const char *s, size_t len, size_t *out)
{
    if (len == 0 || len > 4u)
        return false;
    size_t v = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10u + (size_t)(s[i] - '0');
    }
    *out = v;
    return true;
}

static bool pauth_parse_zrs1_line(const char *const tok[5], const size_t tlen[5],
                                  size_t ntok, struct fd_pindex_pin_set *out,
                                  enum fd_pindex_auth_err *err)
{
    if (ntok != 4u || tlen[2] != 1u || tok[2][0] != '0')
        return pauth_fail(err, FD_PINDEX_AUTH_BAD_VALUE);
    if (out->pair_count >= FD_PINDEX_MAX_PINS)
        return pauth_fail(err, FD_PINDEX_AUTH_BAD_VALUE);
    struct fd_pindex_pin_pair pair;
    if (!pauth_hex_field(tok[1], tlen[1], pair.ed_pk, FD_PINDEX_ED_PK_LEN, true) ||
        !pauth_hex_field(tok[3], tlen[3], pair.pq_pk, FD_PINDEX_PQ_PK_LEN, true))
        return pauth_fail(err, FD_PINDEX_AUTH_BAD_VALUE);
    for (size_t i = 0; i < out->pair_count; i++) {
        if (memcmp(&out->pairs[i], &pair, sizeof(pair)) == 0)
            return pauth_fail(err, FD_PINDEX_AUTH_DUPLICATE);
    }
    out->pairs[out->pair_count++] = pair;
    return true;
}

static bool pauth_parse_pin_line(const char *raw, size_t raw_len,
                                 struct fd_pindex_pin_set *out,
                                 bool *threshold_seen,
                                 enum fd_pindex_auth_err *err)
{
    const char *line = NULL;
    size_t len = pauth_trim(raw, raw_len, &line);
    if (len == 0 || line[0] == '#')
        return true;

    const char *tok[5];
    size_t tlen[5];
    size_t n = pauth_split_ws(line, len, tok, tlen);
    if (n == 1u && tlen[0] == 10u && memcmp(tok[0], "require-pq", 10u) == 0) {
        out->require_pq = true;
        return true;
    }
    if (n == 2u && tlen[0] == 9u && memcmp(tok[0], "threshold", 9u) == 0) {
        if (*threshold_seen)
            return pauth_fail(err, FD_PINDEX_AUTH_DUPLICATE);
        size_t k = 0;
        if (!pauth_parse_u64_small(tok[1], tlen[1], &k) || k < 1u)
            return pauth_fail(err, FD_PINDEX_AUTH_BAD_THRESHOLD);
        *threshold_seen = true;
        out->threshold = k;
        out->require_pq = true;
        return true;
    }
    if (n >= 1u && tlen[0] == 4u && memcmp(tok[0], "zrs1", 4u) == 0)
        return pauth_parse_zrs1_line(tok, tlen, n, out, err);
    return pauth_fail(err, FD_PINDEX_AUTH_SYNTAX);
}

bool fd_pindex_pins_parse(const char *text, size_t len,
                          struct fd_pindex_pin_set *out,
                          enum fd_pindex_auth_err *err)
{
    if (err)
        *err = FD_PINDEX_AUTH_OK;
    if (!text || !out)
        return pauth_fail(err, FD_PINDEX_AUTH_ARGS);
    memset(out, 0, sizeof(*out));
    if (len == 0 || len > FD_PINDEX_PINS_TEXT_MAX ||
        memchr(text, '\0', len) != NULL)
        return pauth_fail(err, FD_PINDEX_AUTH_SYNTAX);

    bool threshold_seen = false;
    const char *p = text;
    const char *end = text + len;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t line_len = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (!pauth_parse_pin_line(p, line_len, out, &threshold_seen, err)) {
            memset(out, 0, sizeof(*out));
            return false;
        }
        p = nl ? nl + 1 : end;
    }
    if (out->pair_count == 0) {
        memset(out, 0, sizeof(*out));
        return pauth_fail(err, FD_PINDEX_AUTH_EMPTY_PINS);
    }
    if (!threshold_seen)
        out->threshold = 1u;
    out->require_pq = true;
    if (out->threshold > out->pair_count) {
        memset(out, 0, sizeof(*out));
        return pauth_fail(err, FD_PINDEX_AUTH_BAD_THRESHOLD);
    }
    return true;
}

struct pauth_sig_seen {
    bool param;
    bool ed_pk;
    bool pq_pk;
    bool ed_sig;
    bool pq_sig;
};

static bool pauth_sig_field_key(const char *key, size_t klen,
                                const char *val, size_t vlen,
                                struct fd_pindex_sig *out,
                                struct pauth_sig_seen *seen,
                                enum fd_pindex_auth_err *err)
{
    if (klen == 5u && memcmp(key, "param", 5u) == 0) {
        if (seen->param)
            return pauth_fail(err, FD_PINDEX_AUTH_DUPLICATE);
        seen->param = true;
        return (vlen == 1u && val[0] == '0')
                   ? true
                   : pauth_fail(err, FD_PINDEX_AUTH_BAD_VALUE);
    }
    if (klen == 5u && memcmp(key, "ed_pk", 5u) == 0) {
        if (seen->ed_pk)
            return pauth_fail(err, FD_PINDEX_AUTH_DUPLICATE);
        seen->ed_pk = true;
        return pauth_hex_field(val, vlen, out->ed_pk, FD_PINDEX_ED_PK_LEN, true)
                   ? true
                   : pauth_fail(err, FD_PINDEX_AUTH_BAD_VALUE);
    }
    if (klen == 5u && memcmp(key, "pq_pk", 5u) == 0) {
        if (seen->pq_pk)
            return pauth_fail(err, FD_PINDEX_AUTH_DUPLICATE);
        seen->pq_pk = true;
        return pauth_hex_field(val, vlen, out->pq_pk, FD_PINDEX_PQ_PK_LEN, true)
                   ? true
                   : pauth_fail(err, FD_PINDEX_AUTH_BAD_VALUE);
    }
    return pauth_fail(err, FD_PINDEX_AUTH_SYNTAX);
}

static bool pauth_sig_field(const char *line, size_t len,
                            struct fd_pindex_sig *out,
                            struct pauth_sig_seen *seen,
                            enum fd_pindex_auth_err *err)
{
    const char *eq = memchr(line, '=', len);
    if (!eq || eq == line)
        return pauth_fail(err, FD_PINDEX_AUTH_SYNTAX);
    size_t klen = (size_t)(eq - line);
    const char *val = eq + 1;
    size_t vlen = len - klen - 1u;

    if (klen == 6u && memcmp(line, "ed_sig", 6u) == 0) {
        if (seen->ed_sig)
            return pauth_fail(err, FD_PINDEX_AUTH_DUPLICATE);
        seen->ed_sig = true;
        return pauth_hex_field(val, vlen, out->ed_sig, FD_PINDEX_ED_SIG_LEN, true)
                   ? true
                   : pauth_fail(err, FD_PINDEX_AUTH_BAD_VALUE);
    }
    if (klen == 6u && memcmp(line, "pq_sig", 6u) == 0) {
        if (seen->pq_sig)
            return pauth_fail(err, FD_PINDEX_AUTH_DUPLICATE);
        seen->pq_sig = true;
        return pauth_hex_field(val, vlen, out->pq_sig, FD_PINDEX_PQ_SIG_LEN, true)
                   ? true
                   : pauth_fail(err, FD_PINDEX_AUTH_BAD_VALUE);
    }
    return pauth_sig_field_key(line, klen, val, vlen, out, seen, err);
}

static const char *pauth_sig_check_header(const char *text, size_t len,
                                          enum fd_pindex_auth_err *err)
{
    if (len == 0 || len > FD_PINDEX_SIG_TEXT_MAX ||
        memchr(text, '\0', len) != NULL || memchr(text, '\r', len) != NULL ||
        text[len - 1] != '\n') {
        (void)pauth_fail(err, FD_PINDEX_AUTH_SYNTAX);
        return NULL;
    }
    const char *nl = memchr(text, '\n', len);
    size_t vlen = strlen(FD_PINDEX_SIG_VERSION);
    if (!nl || (size_t)(nl - text) != vlen ||
        memcmp(text, FD_PINDEX_SIG_VERSION, vlen) != 0) {
        (void)pauth_fail(err, FD_PINDEX_AUTH_VERSION);
        return NULL;
    }
    return nl + 1;
}

static bool pauth_sig_all_seen(const struct pauth_sig_seen *seen)
{
    return seen->param && seen->ed_pk && seen->pq_pk &&
           seen->ed_sig && seen->pq_sig;
}

bool fd_pindex_sig_parse(const char *text, size_t len,
                         struct fd_pindex_sig *out,
                         enum fd_pindex_auth_err *err)
{
    if (err)
        *err = FD_PINDEX_AUTH_OK;
    if (!text || !out)
        return pauth_fail(err, FD_PINDEX_AUTH_ARGS);
    memset(out, 0, sizeof(*out));
    const char *p = pauth_sig_check_header(text, len, err);
    if (!p)
        return false;

    struct pauth_sig_seen seen = {0};
    const char *end = text + len;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        if (!nl || nl == p ||
            !pauth_sig_field(p, (size_t)(nl - p), out, &seen, err)) {
            memset(out, 0, sizeof(*out));
            if (err && *err == FD_PINDEX_AUTH_OK)
                *err = FD_PINDEX_AUTH_SYNTAX;
            return false;
        }
        p = nl + 1;
    }
    if (!pauth_sig_all_seen(&seen)) {
        memset(out, 0, sizeof(*out));
        return pauth_fail(err, FD_PINDEX_AUTH_SYNTAX);
    }
    return true;
}

static bool pauth_index_is_canonical(const char *text, size_t len,
                                     struct fd_platform_index *out)
{
    enum fd_pindex_err perr = FD_PINDEX_OK;
    if (!fd_pindex_parse(text, len, out, &perr))
        return false;
    char canon[FD_PINDEX_TEXT_MAX];
    size_t clen = 0;
    if (!fd_pindex_format(out, canon, sizeof(canon), &clen, &perr))
        return false;
    return clen == len && memcmp(canon, text, len) == 0;
}

static int pauth_find_pin(const struct fd_pindex_pin_set *pins,
                          const struct fd_pindex_sig *sig)
{
    for (size_t i = 0; i < pins->pair_count; i++) {
        if (memcmp(pins->pairs[i].ed_pk, sig->ed_pk, FD_PINDEX_ED_PK_LEN) == 0 &&
            memcmp(pins->pairs[i].pq_pk, sig->pq_pk, FD_PINDEX_PQ_PK_LEN) == 0)
            return (int)i;
    }
    return -1;
}

static bool pauth_verify_one(const uint8_t *msg, size_t msg_len,
                             const struct fd_pindex_pin_set *pins,
                             const struct fd_pindex_sig *sig,
                             fd_pindex_ed_verify_fn ed_fn, void *ed_ctx,
                             fd_pindex_pq_verify_fn pq_fn, void *pq_ctx,
                             bool used_pins[FD_PINDEX_MAX_PINS],
                             enum fd_pindex_auth_err *err)
{
    int idx = pauth_find_pin(pins, sig);
    if (idx < 0)
        return pauth_fail(err, FD_PINDEX_AUTH_UNPINNED);
    if (used_pins[idx])
        return pauth_fail(err, FD_PINDEX_AUTH_DUPLICATE_SIGNER);
    if (!ed_fn(FD_PINDEX_SIG_DOMAIN, msg, msg_len, sig->ed_pk, sig->ed_sig, ed_ctx))
        return pauth_fail(err, FD_PINDEX_AUTH_BAD_ED_SIG);
    if (!pq_fn(FD_PINDEX_SIG_DOMAIN, msg, msg_len, sig->pq_pk, sig->pq_sig, pq_ctx))
        return pauth_fail(err, FD_PINDEX_AUTH_BAD_PQ_SIG);
    used_pins[idx] = true;
    return true;
}

static bool pauth_verify_args_ok(const char *index_text, size_t index_len,
                                 const struct fd_pindex_pin_set *pins,
                                 const struct fd_pindex_sig *sigs,
                                 size_t sig_count,
                                 fd_pindex_ed_verify_fn ed_fn,
                                 fd_pindex_pq_verify_fn pq_fn)
{
    if (!index_text || index_len == 0 || !pins || !sigs || sig_count == 0 ||
        !ed_fn || !pq_fn)
        return false;
    return pins->pair_count > 0 && pins->pair_count <= FD_PINDEX_MAX_PINS &&
           pins->threshold > 0 && pins->threshold <= pins->pair_count;
}

bool fd_pindex_verify_authority(const char *index_text, size_t index_len,
                                const struct fd_pindex_pin_set *pins,
                                const struct fd_pindex_sig *sigs,
                                size_t sig_count,
                                fd_pindex_ed_verify_fn ed_fn, void *ed_ctx,
                                fd_pindex_pq_verify_fn pq_fn, void *pq_ctx,
                                struct fd_platform_index *out_index,
                                size_t *out_matched,
                                enum fd_pindex_auth_err *err)
{
    if (err)
        *err = FD_PINDEX_AUTH_OK;
    if (out_matched)
        *out_matched = 0;
    if (out_index)
        memset(out_index, 0, sizeof(*out_index));
    if (!pauth_verify_args_ok(index_text, index_len, pins, sigs, sig_count,
                              ed_fn, pq_fn))
        return pauth_fail(err, FD_PINDEX_AUTH_ARGS);

    struct fd_platform_index parsed;
    if (!pauth_index_is_canonical(index_text, index_len, &parsed))
        return pauth_fail(err, FD_PINDEX_AUTH_NON_CANONICAL);

    bool used_pins[FD_PINDEX_MAX_PINS] = {false};
    size_t matched = 0;
    const uint8_t *msg = (const uint8_t *)index_text;
    for (size_t i = 0; i < sig_count; i++) {
        if (!pauth_verify_one(msg, index_len, pins, &sigs[i], ed_fn, ed_ctx,
                              pq_fn, pq_ctx, used_pins, err))
            return false;
        matched++;
    }
    if (out_matched)
        *out_matched = matched;
    if (matched < pins->threshold)
        return pauth_fail(err, FD_PINDEX_AUTH_THRESHOLD_NOT_MET);
    if (out_index)
        *out_index = parsed;
    return true;
}

const char *fd_pindex_auth_err_str(enum fd_pindex_auth_err err)
{
    static const char *const k_auth_names[] = {
        [FD_PINDEX_AUTH_OK] = "ok",
        [FD_PINDEX_AUTH_ARGS] = "invalid-arguments",
        [FD_PINDEX_AUTH_SYNTAX] = "malformed-authority-syntax",
        [FD_PINDEX_AUTH_VERSION] = "unsupported-sig-version",
        [FD_PINDEX_AUTH_BAD_VALUE] = "invalid-authority-value",
        [FD_PINDEX_AUTH_DUPLICATE] = "duplicate-authority-entry",
        [FD_PINDEX_AUTH_EMPTY_PINS] = "empty-pin-set",
        [FD_PINDEX_AUTH_BAD_THRESHOLD] = "invalid-threshold",
        [FD_PINDEX_AUTH_NON_CANONICAL] = "non-canonical-platform-index",
        [FD_PINDEX_AUTH_UNPINNED] = "unpinned-release-signer",
        [FD_PINDEX_AUTH_BAD_ED_SIG] = "bad-ed25519-signature",
        [FD_PINDEX_AUTH_BAD_PQ_SIG] = "bad-slhdsa-signature",
        [FD_PINDEX_AUTH_DUPLICATE_SIGNER] = "duplicate-cosigner",
        [FD_PINDEX_AUTH_THRESHOLD_NOT_MET] = "threshold-not-met",
    };
    size_t idx = (size_t)err;
    if ((int)err < 0 || idx >= sizeof(k_auth_names) / sizeof(k_auth_names[0]) ||
        !k_auth_names[idx])
        return "unknown-authority-error";
    return k_auth_names[idx];
}
