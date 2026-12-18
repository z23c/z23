/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Allocation-free strict SemVer parsing, precedence and range evaluation.
 */
#include "util/semver.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static bool digit(char c) { return c >= '0' && c <= '9'; }
static bool ident_char(char c)
{
    return digit(c) || (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') || c == '-';
}

static bool number(const char **cursor, uint32_t *out)
{
    const char *p = *cursor;
    const char *start = p;
    uint32_t n = 0;
    if (!digit(*p)) return false;
    while (digit(*p)) {
        unsigned d = (unsigned)(*p - '0');
        if (n > (UINT32_MAX - d) / 10u) return false;
        n = n * 10u + d;
        ++p;
    }
    if (p - start > 1 && *start == '0') return false;
    *cursor = p;
    *out = n;
    return true;
}

static bool identifier(const char *p, size_t n, bool pre)
{
    bool numeric = true;
    if (!n) return false;
    for (size_t i = 0; i < n; ++i) {
        if (!ident_char(p[i])) return false;
        if (!digit(p[i])) numeric = false;
    }
    return !(pre && numeric && n > 1 && *p == '0');
}

static bool metadata(const char *p, size_t n, bool pre)
{
    size_t start = 0;
    if (!n) return false;
    for (size_t i = 0; i <= n; ++i) {
        if (i != n && p[i] != '.') continue;
        if (!identifier(p + start, i - start, pre)) return false;
        start = i + 1;
    }
    return true;
}

static bool read_metadata(const char **cursor, char out[64], bool pre)
{
    const char *p = *cursor;
    size_t n = 0;
    while (p[n] && !(pre && p[n] == '+')) {
        if (n == 63) return false;
        ++n;
    }
    if (!metadata(p, n, pre)) return false;
    memcpy(out, p, n);
    out[n] = '\0';
    *cursor = p + n;
    return true;
}

static bool parse_inner(const char *p, struct zcl_semver *v)
{
    if (!number(&p, &v->major)) return false;
    if (*p++ != '.') return false;
    if (!number(&p, &v->minor)) return false;
    if (*p++ != '.') return false;
    if (!number(&p, &v->patch)) return false;
    if (*p == '-') {
        ++p;
        if (!read_metadata(&p, v->prerelease, true)) return false;
    }
    if (*p == '+') {
        ++p;
        if (!read_metadata(&p, v->build, false)) return false;
    }
    return *p == '\0';
}

bool zcl_semver_parse(const char *str, struct zcl_semver *out)
{
    struct zcl_semver v = {0};
    if (!out) return false;
    if (!str || !parse_inner(str, &v)) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    *out = v;
    return true;
}

static int order_u32(uint32_t a, uint32_t b) { return (a > b) - (a < b); }
static bool numeric_id(const char *p, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (!digit(p[i])) return false;
    return true;
}

static int compare_id(const char *a, size_t na, const char *b, size_t nb)
{
    bool an = numeric_id(a, na), bn = numeric_id(b, nb);
    if (an != bn) return an ? -1 : 1;
    if (an && na != nb) return na > nb ? 1 : -1;
    size_t n = na < nb ? na : nb;
    int c = memcmp(a, b, n);
    if (c) return c > 0 ? 1 : -1;
    return (na > nb) - (na < nb);
}

static int compare_pre(const char *a, const char *b)
{
    if (!*a || !*b) return (*a == '\0') - (*b == '\0');
    for (;;) {
        size_t na = strcspn(a, "."), nb = strcspn(b, ".");
        int c = compare_id(a, na, b, nb);
        if (c) return c;
        a += na;
        b += nb;
        if (!*a || !*b) return (*a != '\0') - (*b != '\0');
        ++a;
        ++b;
    }
}

int zcl_semver_compare(const struct zcl_semver *a, const struct zcl_semver *b)
{
    int c = order_u32(a->major, b->major);
    if (!c) c = order_u32(a->minor, b->minor);
    if (!c) c = order_u32(a->patch, b->patch);
    return c ? c : compare_pre(a->prerelease, b->prerelease);
}

static bool valid_metadata(const char p[64], bool pre)
{
    const char *end = memchr(p, '\0', 64);
    if (!end) return false;
    return end == p || metadata(p, (size_t)(end - p), pre);
}

static bool valid_version(const struct zcl_semver *v)
{
    return v && valid_metadata(v->prerelease, true) &&
           valid_metadata(v->build, false);
}

static bool format_failure(char *out, size_t cap)
{
    if (out && cap) *out = '\0';
    return false;
}

static int format_text(const struct zcl_semver *v, char *buf, size_t cap)
{
    return snprintf(buf, cap, "%" PRIu32 ".%" PRIu32 ".%" PRIu32
                    "%s%s%s%s", v->major, v->minor, v->patch,
                    *v->prerelease ? "-" : "", v->prerelease,
                    *v->build ? "+" : "", v->build);
}

bool zcl_semver_format(const struct zcl_semver *v, char *out, size_t cap,
                       size_t *out_len)
{
    char buf[164];
    if (out_len) *out_len = 0;
    if (!valid_version(v)) return format_failure(out, cap);
    int n = format_text(v, buf, sizeof(buf));
    if (!out || n < 0 || (size_t)n >= sizeof(buf) || (size_t)n >= cap)
        return format_failure(out, cap);
    memcpy(out, buf, (size_t)n + 1);
    if (out_len) *out_len = (size_t)n;
    return true;
}

enum range_op { EXACT, GT, GE, LT, LE, CARET, TILDE };
static enum range_op read_op(const char **p)
{
    char c = **p;
    enum range_op op = EXACT;
    if (c == '^' || c == '~') {
        ++*p;
        return c == '^' ? CARET : TILDE;
    }
    if (c != '=' && c != '<' && c != '>') return EXACT;
    ++*p;
    if (c == '<') op = LT;
    if (c == '>') op = GT;
    if (**p == '=') {
        ++*p;
        if (op == LT) op = LE;
        if (op == GT) op = GE;
    }
    return op;
}

static bool upper_bound(const struct zcl_semver *t, enum range_op op,
                        struct zcl_semver *upper)
{
    *upper = (struct zcl_semver){.major=t->major, .minor=t->minor,
                                 .patch=t->patch};
    uint32_t *part = &upper->patch;
    if (op == TILDE || t->minor) {
        part = &upper->minor;
        upper->patch = 0;
    }
    if (op == CARET && t->major) {
        part = &upper->major;
        upper->minor = 0;
        upper->patch = 0;
    }
    if (*part == UINT32_MAX) return false;
    ++*part;
    return true;
}

static bool same_core(const struct zcl_semver *a, const struct zcl_semver *b)
{
    return a->major == b->major && a->minor == b->minor && a->patch == b->patch;
}

static bool match_op(int c, enum range_op op)
{
    switch (op) {
    case EXACT: return c == 0;
    case GT: return c > 0;
    case GE: return c >= 0;
    case LT: return c < 0;
    case LE: return c <= 0;
    default: return c >= 0;
    }
}

static bool clause(const struct zcl_semver *v, char *text, bool *match)
{
    const char *p = text;
    enum range_op op = read_op(&p);
    struct zcl_semver t, upper;
    if (!zcl_semver_parse(p, &t)) return false;
    int c = zcl_semver_compare(v, &t);
    bool result = match_op(c, op);
    if (op == CARET || op == TILDE) {
        if (!upper_bound(&t, op, &upper)) return false;
        result = result && zcl_semver_compare(v, &upper) < 0;
    }
    if (*v->prerelease && !(op == EXACT && c == 0))
        result = result && *t.prerelease && same_core(v, &t);
    *match = result;
    return true;
}

static bool space(char c) { return c == ' ' || c == '\t'; }
static bool clause_span(const struct zcl_semver *v, const char *p, size_t n,
                        bool *match)
{
    char text[168];
    while (n && space(*p)) { ++p; --n; }
    while (n && space(p[n - 1])) --n;
    if (!n || n >= sizeof(text)) return false;
    memcpy(text, p, n);
    text[n] = '\0';
    return clause(v, text, match);
}

bool zcl_semver_satisfies(const struct zcl_semver *v, const char *expr,
                          bool *out_match)
{
    if (!out_match) return false;
    *out_match = false;
    if (!valid_version(v) || !expr) return false;
    bool all = true;
    const char *p = expr;
    for (;;) {
        size_t n = strcspn(p, ",");
        bool match;
        if (!clause_span(v, p, n, &match)) return false;
        all = all && match;
        p += n;
        if (!*p) break;
        ++p;
    }
    *out_match = all;
    return true;
}
