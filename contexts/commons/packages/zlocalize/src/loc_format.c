/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zlocalize: CLDR integer plural rules and the {name} formatter.
 */
#include "zloc_internal.h"

#include <string.h>

typedef zloc_plural (*zloc_rule)(uint64_t n);

static zloc_plural rule_germanic(uint64_t n)
{
    return n == 1 ? ZLOC_ONE : ZLOC_OTHER;
}

static bool whole_millions(uint64_t n)
{
    return n != 0 && n % 1000000u == 0;
}

static zloc_plural rule_romance(uint64_t n)
{
    if (n == 1)
        return ZLOC_ONE;
    return whole_millions(n) ? ZLOC_MANY : ZLOC_OTHER;
}

static zloc_plural rule_french(uint64_t n)
{
    if (n <= 1)
        return ZLOC_ONE;
    return whole_millions(n) ? ZLOC_MANY : ZLOC_OTHER;
}

/* Ends in 2..4 but not in 12..14. */
static bool slavic_few(uint64_t n)
{
    uint64_t d = n % 10, h = n % 100;
    return d >= 2 && d <= 4 && (h < 12 || h > 14);
}

static zloc_plural rule_east_slavic(uint64_t n)
{
    if (n % 10 == 1 && n % 100 != 11)
        return ZLOC_ONE;
    return slavic_few(n) ? ZLOC_FEW : ZLOC_MANY;
}

static zloc_plural rule_polish(uint64_t n)
{
    if (n == 1)
        return ZLOC_ONE;
    return slavic_few(n) ? ZLOC_FEW : ZLOC_MANY;
}

static zloc_plural rule_arabic(uint64_t n)
{
    if (n < 3) {
        static const zloc_plural small[] = {ZLOC_ZERO, ZLOC_ONE, ZLOC_TWO};
        return small[n];
    }
    uint64_t h = n % 100;
    if (h >= 3 && h <= 10)
        return ZLOC_FEW;
    return h >= 11 ? ZLOC_MANY : ZLOC_OTHER;
}

static zloc_plural rule_invariant(uint64_t n)
{
    (void)n;
    return ZLOC_OTHER;
}

static zloc_rule rule_for(const char *lang, size_t len)
{
    static const struct {
        char lang[3];
        zloc_rule rule;
    } table[] = {
        {"en", rule_germanic},    {"de", rule_germanic},
        {"nl", rule_germanic},    {"sv", rule_germanic},
        {"nb", rule_germanic},    {"da", rule_germanic},
        {"es", rule_romance},     {"it", rule_romance},
        {"ca", rule_romance},     {"fr", rule_french},
        {"ru", rule_east_slavic}, {"uk", rule_east_slavic},
        {"be", rule_east_slavic}, {"pl", rule_polish},
        {"ar", rule_arabic},      {"ja", rule_invariant},
        {"zh", rule_invariant},   {"ko", rule_invariant}
    };
    if (len != 2)
        return NULL;
    for (size_t i = 0; i < sizeof table / sizeof table[0]; i++)
        if (memcmp(table[i].lang, lang, 2) == 0)
            return table[i].rule;
    return NULL;
}

zloc_status zloc_plural_select(const char *locale, int64_t quantity,
                               zloc_plural *out)
{
    char tag[ZLOC_TAG_CAP];
    if (!out)
        return ZLOC_E_ARG;
    zloc_status st = zloc_locale_canonical(locale, tag);
    if (st != ZLOC_OK)
        return st;
    zloc_rule rule = rule_for(tag, strcspn(tag, "-"));
    if (!rule)
        return ZLOC_E_LOCALE;
    /* Unsigned negation is defined for INT64_MIN. */
    uint64_t n = quantity < 0 ? 0u - (uint64_t)quantity : (uint64_t)quantity;
    *out = rule(n);
    return ZLOC_OK;
}

typedef struct {
    const char *tmpl;
    const zloc_param *params;
    size_t count;
    unsigned flags;
    char *out; /* NULL during the measuring pass */
    size_t len;
} zloc_fmt;

static bool name_start(char c)
{
    return zloc_ascii_alpha(c) || c == '_';
}

static bool name_char(char c)
{
    return zloc_ascii_alnum(c) || c == '_' || c == '.';
}

/* Length of the valid name at s, or 0. */
static size_t name_len(const char *s)
{
    if (!name_start(s[0]))
        return 0;
    size_t n = 1;
    while (n <= ZLOC_NAME_MAX && name_char(s[n]))
        n++;
    return n <= ZLOC_NAME_MAX ? n : 0;
}

static zloc_status emit(zloc_fmt *f, const char *s, size_t n)
{
    if (n > SIZE_MAX - 1 - f->len)
        return ZLOC_E_SPACE;
    if (f->out)
        memcpy(f->out + f->len, s, n);
    f->len += n;
    return ZLOC_OK;
}

static const zloc_param *find_param(const zloc_fmt *f, const char *name,
                                    size_t n)
{
    for (size_t i = 0; i < f->count; i++)
        if (strlen(f->params[i].name) == n &&
            memcmp(f->params[i].name, name, n) == 0)
            return &f->params[i];
    return NULL;
}

/* s starts at a single '{'. Sets *used to the template bytes consumed. */
static zloc_status placeholder(zloc_fmt *f, const char *s, size_t *used)
{
    size_t n = name_len(s + 1);
    if (n == 0 || s[n + 1] != '}')
        return ZLOC_E_TEMPLATE;
    *used = n + 2;
    const zloc_param *p = find_param(f, s + 1, n);
    if (p)
        return emit(f, p->value, strlen(p->value));
    if (f->flags & ZLOC_FMT_STRICT)
        return ZLOC_E_UNKNOWN_PARAM;
    return emit(f, s, n + 2);
}

static zloc_status expand(zloc_fmt *f)
{
    const char *s = f->tmpl;
    f->len = 0;
    while (*s) {
        size_t used = strcspn(s, "{}");
        zloc_status st;
        if (used > 0) {
            st = emit(f, s, used);
        } else if (s[0] == s[1]) {
            used = 2;
            st = emit(f, s, 1);
        } else if (s[0] == '{') {
            st = placeholder(f, s, &used);
        } else {
            st = ZLOC_E_TEMPLATE;
        }
        if (st != ZLOC_OK)
            return st;
        s += used;
    }
    return ZLOC_OK;
}

/* Integer comparison: relating pointers into distinct objects is UB. */
static bool overlaps(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (an == 0 || bn == 0)
        return false;
    return x <= y ? y - x < an : x - y < bn;
}

static bool param_aliases(const zloc_param *p, const char *out, size_t cap)
{
    return overlaps(out, cap, p->name, strlen(p->name) + 1) ||
           overlaps(out, cap, p->value, strlen(p->value) + 1);
}

/* out_len is cleared before the inputs are read, so it must miss them. */
static bool len_aliases(const zloc_fmt *f, const size_t *out_len)
{
    const char *len = (const char *)out_len;
    size_t n = sizeof *out_len;
    if (overlaps(len, n, f->tmpl, strlen(f->tmpl) + 1) ||
        overlaps(len, n, f->params, f->count * sizeof *f->params))
        return true;
    for (size_t i = 0; i < f->count; i++)
        if (param_aliases(&f->params[i], len, n))
            return true;
    return false;
}

static zloc_status check_alias(const zloc_fmt *f, const char *out, size_t cap,
                               const size_t *out_len)
{
    if (overlaps(out, cap, f->tmpl, strlen(f->tmpl) + 1) ||
        overlaps(out, cap, f->params, f->count * sizeof *f->params) ||
        overlaps(out, cap, out_len, sizeof *out_len) ||
        len_aliases(f, out_len))
        return ZLOC_E_ALIAS;
    for (size_t i = 0; i < f->count; i++)
        if (param_aliases(&f->params[i], out, cap))
            return ZLOC_E_ALIAS;
    return ZLOC_OK;
}

/* Every parameter has a well-formed name and a value. */
static zloc_status check_params(const zloc_fmt *f)
{
    for (size_t i = 0; i < f->count; i++) {
        const zloc_param *p = &f->params[i];
        if (!p->name || !p->value)
            return ZLOC_E_ARG;
        size_t n = name_len(p->name);
        if (n == 0 || p->name[n] != '\0')
            return ZLOC_E_ARG;
    }
    return ZLOC_OK;
}

static zloc_status check_unique(const zloc_fmt *f)
{
    for (size_t i = 1; i < f->count; i++)
        for (size_t j = 0; j < i; j++)
            if (strcmp(f->params[j].name, f->params[i].name) == 0)
                return ZLOC_E_DUPLICATE;
    return ZLOC_OK;
}

static zloc_status check_text(const zloc_fmt *f)
{
    if (zloc_utf8_validate(f->tmpl, strlen(f->tmpl)) != ZLOC_OK)
        return ZLOC_E_UTF8;
    for (size_t i = 0; i < f->count; i++) {
        const char *v = f->params[i].value;
        if (zloc_utf8_validate(v, strlen(v)) != ZLOC_OK)
            return ZLOC_E_UTF8;
    }
    return ZLOC_OK;
}

/* Argument and overlap checks; nothing is written until these pass. */
static zloc_status preflight(const zloc_fmt *f, const char *out, size_t cap,
                             const size_t *out_len)
{
    if (!f->tmpl || !out_len || (!out && cap) || (!f->params && f->count) ||
        f->count > SIZE_MAX / sizeof *f->params ||
        (f->flags & ~(unsigned)ZLOC_FMT_STRICT))
        return ZLOC_E_ARG;
    zloc_status st = check_params(f);
    /* Duplicates are reported only once the output is known disjoint. */
    if (st == ZLOC_OK)
        st = check_alias(f, out, cap, out_len);
    return st == ZLOC_OK ? check_unique(f) : st;
}

zloc_status zloc_format(const char *tmpl, const zloc_param *params,
                        size_t param_count, unsigned flags, char *out,
                        size_t out_cap, size_t *out_len)
{
    zloc_fmt f = { .tmpl = tmpl, .params = params, .count = param_count,
                   .flags = flags };
    zloc_status st = preflight(&f, out, out_cap, out_len);
    if (st == ZLOC_E_ARG || st == ZLOC_E_ALIAS)
        return st;
    if (out_cap)
        out[0] = '\0';
    *out_len = 0;
    if (st == ZLOC_OK)
        st = check_text(&f);
    if (st == ZLOC_OK)
        st = expand(&f); /* measuring pass */
    if (st != ZLOC_OK)
        return st;
    *out_len = f.len;
    if (f.len >= out_cap)
        return ZLOC_E_SPACE;
    f.out = out;
    st = expand(&f);
    out[f.len] = '\0';
    return st;
}
