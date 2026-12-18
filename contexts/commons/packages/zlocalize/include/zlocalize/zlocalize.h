/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zlocalize: game and UI localization over caller-owned storage.
 *
 *   1. Strict RFC 3629 UTF-8 validation, code point iteration, and
 *      approximate grapheme and display-column counts.
 *   2. A multi-locale string catalog with BCP 47 style fallback.
 *   3. CLDR cardinal plural categories for integer quantities, and a
 *      {name} template formatter.
 *
 * Nothing allocates. Serialize access to each catalog. Functions return
 * ZLOC_OK (0) or a nonzero zloc_status. A failing call leaves catalogs
 * unchanged. Strings passed as const char * are NUL-terminated.
 */
#ifndef ZLOCALIZE_H
#define ZLOCALIZE_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    ZLOC_OK = 0,
    ZLOC_E_ARG,           /* NULL, malformed name or key, bad enum value */
    ZLOC_E_UTF8,          /* ill-formed UTF-8 */
    ZLOC_E_LOCALE,        /* malformed tag, or no plural rule for it */
    ZLOC_E_FULL,          /* entry table or text arena exhausted */
    ZLOC_E_DUPLICATE,     /* (locale, key, form) or parameter repeated */
    ZLOC_E_MISSING_KEY,   /* no text anywhere in the fallback chain */
    ZLOC_E_SPACE,         /* output buffer too small */
    ZLOC_E_ALIAS,         /* out or out_len overlaps an input */
    ZLOC_E_TEMPLATE,      /* unmatched brace or bad placeholder name */
    ZLOC_E_UNKNOWN_PARAM  /* placeholder with no parameter (strict) */
} zloc_status;

typedef enum {
    ZLOC_ZERO = 0,
    ZLOC_ONE,
    ZLOC_TWO,
    ZLOC_FEW,
    ZLOC_MANY,
    ZLOC_OTHER,
    ZLOC_FORM_COUNT
} zloc_plural;

enum {
    ZLOC_TAG_CAP = 36,   /* canonical locale tag including NUL */
    ZLOC_KEY_MAX = 127,  /* key bytes */
    ZLOC_NAME_MAX = 32   /* placeholder name bytes */
};

enum { ZLOC_FMT_STRICT = 1u };

typedef struct {
    size_t codepoints;
    size_t graphemes; /* approximation of extended grapheme clusters */
    size_t columns;   /* approximation of monospace display columns */
} zloc_measure;

typedef struct {
    char locale[ZLOC_TAG_CAP];
    zloc_plural form;
    uint64_t key_hash;
    size_t key_off;
    size_t text_off;
    size_t text_len;
} zloc_entry;

typedef struct {
    zloc_entry *entries;
    size_t entry_cap;
    size_t count;
    char *arena;
    size_t arena_cap;
    size_t arena_used;
} zloc_catalog;

typedef struct {
    const char *text; /* NUL-terminated, points into the catalog arena */
    size_t len;
    char locale[ZLOC_TAG_CAP]; /* locale that supplied the text */
    zloc_plural form;          /* form that supplied the text */
} zloc_result;

typedef struct {
    const char *name;
    const char *value;
} zloc_param;

const char *zloc_status_name(zloc_status status);

/* Decode one scalar value at s[*pos] and advance *pos. Requires
 * *pos < len. On failure *pos and *codepoint are unchanged. */
zloc_status zloc_utf8_next(const char *s, size_t len, size_t *pos,
                           uint32_t *codepoint);
zloc_status zloc_utf8_validate(const char *s, size_t len);
/* Grapheme and column counts cover combining marks, variation selectors,
 * emoji modifiers, ZWJ sequences, flag pairs, CR LF, and the common East
 * Asian wide ranges. They are not full UAX 29 or UAX 11. */
zloc_status zloc_utf8_measure(const char *s, size_t len, zloc_measure *out);

/* Canonicalize a language tag: "ZH-hant-tw" becomes "zh-Hant-TW". */
zloc_status zloc_locale_canonical(const char *tag, char out[ZLOC_TAG_CAP]);

zloc_status zloc_catalog_init(zloc_catalog *cat, zloc_entry *entries,
                              size_t entry_cap, char *arena,
                              size_t arena_cap);
zloc_status zloc_catalog_add(zloc_catalog *cat, const char *locale,
                             const char *key, zloc_plural form,
                             const char *text);
/* Search locale, then each shorter prefix of it, then default_locale and
 * its prefixes. default_locale may be NULL. Within one locale the wanted
 * form is tried first, then ZLOC_OTHER. */
zloc_status zloc_catalog_lookup(const zloc_catalog *cat, const char *locale,
                                const char *default_locale, const char *key,
                                zloc_plural form, zloc_result *out);
/* As above, but the plural category of quantity is recomputed for each
 * locale in the chain, so fallback text uses its own language's rule.
 * Returns ZLOC_E_LOCALE if a locale that has the key has no rule. */
zloc_status zloc_catalog_lookup_count(const zloc_catalog *cat,
                                      const char *locale,
                                      const char *default_locale,
                                      const char *key, int64_t quantity,
                                      zloc_result *out);
/* FNV-1a 64 over the catalog content, independent of insertion order.
 * It detects drift between builds; it is not a cryptographic hash. */
zloc_status zloc_digest(const zloc_catalog *cat, uint64_t *out);

/* Integer cardinal category, from the absolute value of quantity.
 * Languages: en de nl sv nb da, es it ca, fr, ru uk be, pl, ar,
 * ja zh ko. Others return ZLOC_E_LOCALE. */
zloc_status zloc_plural_select(const char *locale, int64_t quantity,
                               zloc_plural *out);

/* Expand {name} from params; {{ and }} are literal braces. Values are
 * copied verbatim and never re-expanded. Without ZLOC_FMT_STRICT an
 * unknown placeholder is copied through unchanged.
 * out_len receives the expanded length, excluding NUL, on ZLOC_OK and
 * ZLOC_E_SPACE, else 0. On failure out holds "" when out_cap > 0, except
 * ZLOC_E_ARG and ZLOC_E_ALIAS, which write nothing. */
zloc_status zloc_format(const char *tmpl, const zloc_param *params,
                        size_t param_count, unsigned flags, char *out,
                        size_t out_cap, size_t *out_len);

#endif /* ZLOCALIZE_H */
