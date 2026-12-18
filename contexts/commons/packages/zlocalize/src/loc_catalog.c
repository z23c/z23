/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zlocalize: locale tags, the string catalog, and fallback resolution.
 */
#include "zloc_internal.h"

#include <string.h>

static char ascii_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static char ascii_upper(char c)
{
    return (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c;
}

static bool all_alpha(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (!zloc_ascii_alpha(s[i]))
            return false;
    return true;
}

/* Apply BCP 47 casing to one subtag already copied into out. */
static void case_subtag(char *s, size_t n, bool first, bool after_singleton)
{
    for (size_t i = 0; i < n; i++)
        s[i] = ascii_lower(s[i]);
    if (first || after_singleton || !all_alpha(s, n))
        return;
    if (n == 4)
        s[0] = ascii_upper(s[0]);
    if (n == 2) {
        s[0] = ascii_upper(s[0]);
        s[1] = ascii_upper(s[1]);
    }
}

static size_t subtag_len(const char *s)
{
    size_t n = 0;
    while (n <= 8 && zloc_ascii_alnum(s[n]))
        n++;
    return n;
}

static bool subtag_ok(const char *s, size_t n, bool first)
{
    if (n < 1 || n > 8 || (s[n] != '-' && s[n] != '\0'))
        return false;
    return !first || (n >= 2 && n <= 3 && all_alpha(s, n));
}

/* A singleton needs a following subtag: 2..8 bytes for an extension, any
 * length after the private-use "x", inside which singletons are ordinary. */
typedef struct {
    bool open;    /* the last singleton has no subtag yet */
    bool private; /* past "x" */
} zloc_ext;

static bool ext_step(zloc_ext *ext, const char *s, size_t n)
{
    if (n > 1 || ext->private) {
        ext->open = false;
        return true;
    }
    if (ext->open)
        return false;
    ext->open = true;
    ext->private = ascii_lower(s[0]) == 'x';
    return true;
}

zloc_status zloc_locale_canonical(const char *tag, char out[ZLOC_TAG_CAP])
{
    if (!tag || !out)
        return ZLOC_E_ARG;
    char buf[ZLOC_TAG_CAP];
    size_t used = 0;
    bool first = true;
    bool singleton = false;
    zloc_ext ext = {0};
    for (;;) {
        size_t n = subtag_len(tag + used);
        if (!subtag_ok(tag + used, n, first) || used + n >= ZLOC_TAG_CAP ||
            !ext_step(&ext, tag + used, n))
            return ZLOC_E_LOCALE;
        memcpy(buf + used, tag + used, n);
        case_subtag(buf + used, n, first, singleton);
        singleton = singleton || n == 1;
        first = false;
        used += n;
        if (tag[used] == '\0')
            break;
        if (used + 1 >= ZLOC_TAG_CAP)
            return ZLOC_E_LOCALE;
        buf[used++] = '-';
    }
    if (ext.open)
        return ZLOC_E_LOCALE;
    buf[used] = '\0';
    memcpy(out, buf, used + 1);
    return ZLOC_OK;
}

/* Drop the last subtag, plus any singleton it leaves dangling. */
static bool truncate_tag(char *tag)
{
    char *dash = strrchr(tag, '-');
    if (!dash)
        return false;
    *dash = '\0';
    size_t n = strlen(tag);
    if (n >= 2 && tag[n - 2] == '-')
        tag[n - 2] = '\0';
    return true;
}

zloc_status zloc_catalog_init(zloc_catalog *cat, zloc_entry *entries,
                              size_t entry_cap, char *arena,
                              size_t arena_cap)
{
    if (!cat || !entries || !arena || entry_cap == 0 || arena_cap == 0)
        return ZLOC_E_ARG;
    *cat = (zloc_catalog){ .entries = entries, .entry_cap = entry_cap,
                           .arena = arena, .arena_cap = arena_cap };
    return ZLOC_OK;
}

static bool key_ok(const char *key, size_t *len)
{
    size_t n = 0;
    while (n <= ZLOC_KEY_MAX && key[n] != '\0')
        n++;
    *len = n;
    return n > 0 && n <= ZLOC_KEY_MAX &&
           zloc_utf8_validate(key, n) == ZLOC_OK;
}

static const zloc_entry *find_entry(const zloc_catalog *cat,
                                    const char *locale, const char *key,
                                    uint64_t hash, zloc_plural form)
{
    for (size_t i = 0; i < cat->count; i++) {
        const zloc_entry *e = &cat->entries[i];
        if (e->key_hash == hash && e->form == form &&
            strcmp(e->locale, locale) == 0 &&
            strcmp(cat->arena + e->key_off, key) == 0)
            return e;
    }
    return NULL;
}

static size_t arena_put(zloc_catalog *cat, const char *s, size_t n)
{
    size_t off = cat->arena_used;
    memcpy(cat->arena + off, s, n);
    cat->arena[off + n] = '\0';
    cat->arena_used = off + n + 1;
    return off;
}

zloc_status zloc_catalog_add(zloc_catalog *cat, const char *locale,
                             const char *key, zloc_plural form,
                             const char *text)
{
    size_t key_len;
    char tag[ZLOC_TAG_CAP];
    if (!cat || !key || !text || (unsigned)form >= ZLOC_FORM_COUNT)
        return ZLOC_E_ARG;
    zloc_status st = zloc_locale_canonical(locale, tag);
    if (st != ZLOC_OK)
        return st;
    if (!key_ok(key, &key_len))
        return ZLOC_E_ARG;
    size_t text_len = strlen(text);
    if (zloc_utf8_validate(text, text_len) != ZLOC_OK)
        return ZLOC_E_UTF8;
    uint64_t hash = zloc_fnv(ZLOC_FNV_BASIS, key, key_len);
    if (find_entry(cat, tag, key, hash, form))
        return ZLOC_E_DUPLICATE;
    size_t room = cat->arena_cap - cat->arena_used;
    if (cat->count >= cat->entry_cap || text_len >= room ||
        key_len + 1 > room - text_len - 1)
        return ZLOC_E_FULL;
    zloc_entry *e = &cat->entries[cat->count];
    *e = (zloc_entry){ .form = form, .key_hash = hash, .text_len = text_len };
    memcpy(e->locale, tag, sizeof tag);
    e->key_off = arena_put(cat, key, key_len);
    e->text_off = arena_put(cat, text, text_len);
    cat->count++;
    return ZLOC_OK;
}

typedef struct {
    const zloc_catalog *cat;
    const char *key;
    uint64_t hash;
    zloc_plural form;
    const int64_t *quantity; /* NULL: use form as given */
    zloc_result *out;
} zloc_query;

static bool locale_has_key(const zloc_query *q, const char *tag)
{
    for (int f = 0; f < ZLOC_FORM_COUNT; f++)
        if (find_entry(q->cat, tag, q->key, q->hash, (zloc_plural)f))
            return true;
    return false;
}

/* Look in exactly one locale: the wanted form, then ZLOC_OTHER. */
static zloc_status try_locale(const zloc_query *q, const char *tag)
{
    zloc_plural form = q->form;
    if (q->quantity) {
        if (!locale_has_key(q, tag))
            return ZLOC_E_MISSING_KEY;
        zloc_status st = zloc_plural_select(tag, *q->quantity, &form);
        if (st != ZLOC_OK)
            return st;
    }
    const zloc_entry *e = find_entry(q->cat, tag, q->key, q->hash, form);
    if (!e)
        e = find_entry(q->cat, tag, q->key, q->hash, ZLOC_OTHER);
    if (!e)
        return ZLOC_E_MISSING_KEY;
    q->out->text = q->cat->arena + e->text_off;
    q->out->len = e->text_len;
    q->out->form = e->form;
    memcpy(q->out->locale, e->locale, sizeof e->locale);
    return ZLOC_OK;
}

static zloc_status try_chain(const zloc_query *q, const char *start)
{
    char tag[ZLOC_TAG_CAP];
    memcpy(tag, start, sizeof tag);
    do {
        zloc_status st = try_locale(q, tag);
        if (st != ZLOC_E_MISSING_KEY)
            return st;
    } while (truncate_tag(tag));
    return ZLOC_E_MISSING_KEY;
}

static zloc_status resolve(zloc_query *q, const char *locale,
                           const char *default_locale)
{
    char wanted[ZLOC_TAG_CAP];
    char fallback[ZLOC_TAG_CAP] = "";
    size_t key_len;
    if (!q->cat || !q->key || !q->out || !key_ok(q->key, &key_len))
        return ZLOC_E_ARG;
    zloc_status st = zloc_locale_canonical(locale, wanted);
    if (st == ZLOC_OK && default_locale)
        st = zloc_locale_canonical(default_locale, fallback);
    if (st != ZLOC_OK)
        return st;
    q->hash = zloc_fnv(ZLOC_FNV_BASIS, q->key, key_len);
    st = try_chain(q, wanted);
    if (st == ZLOC_E_MISSING_KEY && default_locale)
        st = try_chain(q, fallback);
    return st;
}

zloc_status zloc_catalog_lookup(const zloc_catalog *cat, const char *locale,
                                const char *default_locale, const char *key,
                                zloc_plural form, zloc_result *out)
{
    if ((unsigned)form >= ZLOC_FORM_COUNT)
        return ZLOC_E_ARG;
    zloc_query q = { .cat = cat, .key = key, .form = form, .out = out };
    return resolve(&q, locale, default_locale);
}

zloc_status zloc_catalog_lookup_count(const zloc_catalog *cat,
                                      const char *locale,
                                      const char *default_locale,
                                      const char *key, int64_t quantity,
                                      zloc_result *out)
{
    zloc_query q = { .cat = cat, .key = key, .form = ZLOC_OTHER,
                     .quantity = &quantity, .out = out };
    return resolve(&q, locale, default_locale);
}
