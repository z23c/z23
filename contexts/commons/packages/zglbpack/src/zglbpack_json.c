/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zglbpack_internal.h"

static int jws(const uint8_t **q, const uint8_t *end)
{
    while (*q < end) {
        uint8_t c = **q;
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') return ZGLBPACK_OK;
        (*q)++;
    }
    return ZGLBPACK_OK;
}

static int jword(const uint8_t *p, const uint8_t *end, const char *w, size_t n, const uint8_t **out)
{
    size_t i;
    if (n > (size_t)(end - p)) return ZGLBPACK_ERR_TRUNC;
    for (i = 0; i < n; i++) {
        if ((char)p[i] != w[i]) return ZGLBPACK_ERR_CHUNK;
    }
    *out = p + n;
    return ZGLBPACK_OK;
}

static int jesc(uint8_t e)
{
    const char *ok = "\"\\/bfnrt";
    size_t i;
    for (i = 0; ok[i] != 0; i++) {
        if ((uint8_t)ok[i] == e) return 1;
    }
    return 0;
}

static int is_hex(uint8_t c)
{
    if (c >= '0' && c <= '9') return 1;
    if (c >= 'a' && c <= 'f') return 1;
    if (c >= 'A' && c <= 'F') return 1;
    return 0;
}

static int hex4(const uint8_t **q, const uint8_t *end)
{
    int i;
    for (i = 0; i < 4; i++) {
        if (*q >= end) return ZGLBPACK_ERR_TRUNC;
        if (!is_hex(**q)) return ZGLBPACK_ERR_CHUNK;
        (*q)++;
    }
    return ZGLBPACK_OK;
}

static int jstring(const uint8_t *p, const uint8_t *end, const uint8_t **out)
{
    const uint8_t *q;
    if (p >= end) return ZGLBPACK_ERR_TRUNC;
    if (*p != '"') return ZGLBPACK_ERR_CHUNK;
    q = p + 1;
    while (q < end) {
        uint8_t c = *q++;
        if (c == '"') {
            *out = q;
            return ZGLBPACK_OK;
        }
        if (c == '\\') {
            uint8_t e;
            if (q >= end) return ZGLBPACK_ERR_TRUNC;
            e = *q++;
            if (e == 'u') {
                int rc = hex4(&q, end);
                if (rc) return rc;
            } else if (!jesc(e)) {
                return ZGLBPACK_ERR_CHUNK;
            }
        } else if (c < 0x20) {
            return ZGLBPACK_ERR_CHUNK;
        }
    }
    return ZGLBPACK_ERR_TRUNC;
}

static int jdigits(const uint8_t **q, const uint8_t *end, int need)
{
    const uint8_t *s = *q;
    while (*q < end) {
        uint8_t c = **q;
        if (c < '0' || c > '9') break;
        (*q)++;
    }
    if (need && *q == s) return ZGLBPACK_ERR_CHUNK;
    return ZGLBPACK_OK;
}

static int jfrac(const uint8_t **q, const uint8_t *end)
{
    if (*q >= end) return ZGLBPACK_OK;
    if (**q != '.') return ZGLBPACK_OK;
    (*q)++;
    return jdigits(q, end, 1);
}

static int jexp(const uint8_t **q, const uint8_t *end)
{
    uint8_t c;
    if (*q >= end) return ZGLBPACK_OK;
    c = **q;
    if (c != 'e') {
        if (c != 'E') return ZGLBPACK_OK;
    }
    (*q)++;
    if (*q < end) {
        c = **q;
        if (c == '+' || c == '-') (*q)++;
    }
    return jdigits(q, end, 1);
}

static int jnumber(const uint8_t *p, const uint8_t *end, const uint8_t **out)
{
    const uint8_t *q = p;
    int rc;
    if (q < end && *q == '-') q++;
    if (q >= end) return ZGLBPACK_ERR_TRUNC;
    if (*q == '0') {
        q++;
    } else {
        if (*q < '1' || *q > '9') return ZGLBPACK_ERR_CHUNK;
        q++;
        rc = jdigits(&q, end, 0);
        if (rc) return rc;
    }
    rc = jfrac(&q, end);
    if (rc) return rc;
    rc = jexp(&q, end);
    if (rc) return rc;
    *out = q;
    return ZGLBPACK_OK;
}

static int jvalue(const uint8_t *p, const uint8_t *end, uint32_t depth, const uint8_t **out);

static int jcomma(const uint8_t **q, const uint8_t *end, uint32_t n)
{
    int rc = jws(q, end);
    if (rc) return rc;
    if (n == 0) return ZGLBPACK_OK;
    if (*q >= end) return ZGLBPACK_ERR_TRUNC;
    if (**q != ',') return ZGLBPACK_ERR_CHUNK;
    (*q)++;
    return jws(q, end);
}

static int jmember(const uint8_t **q, const uint8_t *end, uint32_t depth, int object)
{
    int rc;
    if (object) {
        rc = jstring(*q, end, q);
        if (rc) return rc;
        rc = jws(q, end);
        if (rc) return rc;
        if (*q >= end) return ZGLBPACK_ERR_TRUNC;
        if (**q != ':') return ZGLBPACK_ERR_CHUNK;
        (*q)++;
        rc = jws(q, end);
        if (rc) return rc;
    }
    return jvalue(*q, end, depth, q);
}

static int jcontainer(const uint8_t *p, const uint8_t *end, uint32_t depth, uint8_t close,
                      const uint8_t **out)
{
    const uint8_t *q = p + 1;
    uint32_t n = 0;
    if (depth >= 32u) return ZGLBPACK_ERR_CHUNK;
    for (;;) {
        int rc = jws(&q, end);
        const uint8_t *next;
        if (rc) return rc;
        if (q < end) {
            if (*q == close) {
                *out = q + 1;
                return ZGLBPACK_OK;
            }
        }
        rc = jcomma(&q, end, n);
        if (rc) return rc;
        next = q;
        rc = jmember(&next, end, depth + 1u, close == '}');
        if (rc) return rc;
        if (next <= q) return ZGLBPACK_ERR_CHUNK;
        q = next;
        n++;
        if (n == 0) return ZGLBPACK_ERR_CHUNK;
    }
}

static int jvalue(const uint8_t *p, const uint8_t *end, uint32_t depth, const uint8_t **out)
{
    uint8_t c;
    if (p >= end) return ZGLBPACK_ERR_TRUNC;
    if (depth > 32u) return ZGLBPACK_ERR_CHUNK;
    c = *p;
    if (c == '"') return jstring(p, end, out);
    if (c == '{') return jcontainer(p, end, depth, '}', out);
    if (c == '[') return jcontainer(p, end, depth, ']', out);
    if (c == 't') return jword(p, end, "true", 4, out);
    if (c == 'f') return jword(p, end, "false", 5, out);
    if (c == 'n') return jword(p, end, "null", 4, out);
    if (c == '-') return jnumber(p, end, out);
    if (c >= '0') {
        if (c <= '9') return jnumber(p, end, out);
    }
    return ZGLBPACK_ERR_CHUNK;
}

static int tail_spaces(const uint8_t *v, const uint8_t *end)
{
    const uint8_t *q;
    for (q = v; q < end; q++) {
        if (*q == 0x20) continue;
        if ((size_t)(end - q) <= 3u) return ZGLBPACK_ERR_PAD;
        return ZGLBPACK_ERR_CHUNK;
    }
    return ZGLBPACK_OK;
}

int zglbpack_json_payload(const uint8_t *data, size_t len, size_t *payload)
{
    const uint8_t *p;
    const uint8_t *end;
    const uint8_t *after = 0;
    size_t k = 0;
    int rc;
    if (!data || !payload) return ZGLBPACK_ERR_ARG;
    if (len == 0) return ZGLBPACK_ERR_CHUNK;
    if ((len & 3u) != 0) return ZGLBPACK_ERR_ALIGN;
    p = data;
    end = data + len;
    rc = jws(&p, end);
    if (rc) return rc;
    if (p >= end) return ZGLBPACK_ERR_CHUNK;
    if (*p != '{') return ZGLBPACK_ERR_CHUNK;
    rc = jvalue(p, end, 0, &after);
    if (rc) return rc;
    rc = tail_spaces(after, end);
    if (rc) return rc;
    while (k < 3 && k < len && data[len - 1u - k] == 0x20) k++;
    *payload = len - k;
    return ZGLBPACK_OK;
}

/* Keys have already passed jstring. Only unicode escapes can spell
 * letters in either of the two ASCII names we look up. */
static int key_matches(const uint8_t *p, const uint8_t *end, const char *name)
{
    while (p < end && *name) {
        unsigned c = *p++;
        if (c == '\\') {
            if (*p++ != 'u') return 0;
            c = 0;
            for (int i = 0; i < 4; i++) {
                unsigned h = *p++;
                c = c * 16u + (h <= '9' ? h - '0' : (h | 32u) - 'a' + 10u);
            }
        }
        if (c != (unsigned)*name++) return 0;
    }
    return p == end && *name == 0;
}

/* Walk direct members of a validated object. Skip each entire value,
 * including any nested objects, before considering the next key. */
static int member_span(const uint8_t *p, const uint8_t *end, const char *name,
                       const uint8_t **start, const uint8_t **stop)
{
    *start = 0;
    if (p == end || *p != '{') return ZGLBPACK_OK;
    p++;
    jws(&p, end);
    while (p < end && *p != '}') {
        const uint8_t *key = p;
        int rc = jstring(p, end, &p);
        if (rc) return rc;
        int match = key_matches(key + 1, p - 1, name);
        jws(&p, end);
        if (p == end || *p++ != ':') return ZGLBPACK_ERR_CHUNK;
        jws(&p, end);
        const uint8_t *value = p;
        rc = jvalue(p, end, 0, &p);
        if (rc) return rc;
        if (match) {
            if (*start) return ZGLBPACK_ERR_CHUNK;
            *start = value;
            *stop = p;
        }
        jws(&p, end);
        if (p == end || *p != ',') break;
        p++;
        jws(&p, end);
    }
    return ZGLBPACK_OK;
}

/* Leave the caller's full chunk length intact when the path is absent. */
int zglbpack_buffer_length(const uint8_t *json, size_t len, size_t *payload)
{
    const uint8_t *end = json + len;
    const uint8_t *p = 0;
    const uint8_t *stop = 0;
    size_t value = 0;
    jws(&json, end);
    int rc = member_span(json, end, "buffers", &p, &stop);
    if (rc || !p || *p != '[') return rc;
    p++;
    jws(&p, stop);
    rc = member_span(p, stop, "byteLength", &p, &stop);
    if (rc || !p) return rc;
    while (p < stop) {
        if (*p < '0' || *p > '9') return ZGLBPACK_ERR_CHUNK;
        unsigned digit = *p++ - '0';
        if (value > (SIZE_MAX - digit) / 10u) return ZGLBPACK_ERR_OVERFLOW;
        value = value * 10u + digit;
    }
    *payload = value;
    return ZGLBPACK_OK;
}
