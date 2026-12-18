/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zlocalize: status names, shared helpers, and the catalog digest.
 */
#include "zloc_internal.h"

#include <string.h>

const char *zloc_status_name(zloc_status status)
{
    static const char *const names[] = {
        "ok",        "argument", "utf8",     "locale",
        "full",      "duplicate", "missing-key", "space",
        "alias",     "template", "unknown-param"
    };
    if ((unsigned)status >= sizeof names / sizeof names[0])
        return "invalid-status";
    return names[status];
}

uint64_t zloc_fnv(uint64_t h, const void *data, size_t n)
{
    const unsigned char *p = data;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 0x100000001b3u;
    }
    return h;
}

bool zloc_ascii_alpha(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool zloc_ascii_alnum(char c)
{
    return zloc_ascii_alpha(c) || (c >= '0' && c <= '9');
}

/* Total order on the unique (locale, key, form) triple. */
static int entry_order(const zloc_catalog *cat, const zloc_entry *a,
                       const zloc_entry *b)
{
    int c = strcmp(a->locale, b->locale);
    if (c == 0)
        c = strcmp(cat->arena + a->key_off, cat->arena + b->key_off);
    if (c == 0)
        c = (int)a->form - (int)b->form;
    return c;
}

/* Smallest entry strictly after prev, or NULL. prev NULL means first. */
static const zloc_entry *entry_after(const zloc_catalog *cat,
                                     const zloc_entry *prev)
{
    const zloc_entry *best = NULL;
    for (size_t i = 0; i < cat->count; i++) {
        const zloc_entry *e = &cat->entries[i];
        if (prev && entry_order(cat, e, prev) <= 0)
            continue;
        if (!best || entry_order(cat, e, best) < 0)
            best = e;
    }
    return best;
}

/* Quadratic in the entry count; meant for build and load time checks. */
zloc_status zloc_digest(const zloc_catalog *cat, uint64_t *out)
{
    if (!cat || !out || !cat->entries || !cat->arena)
        return ZLOC_E_ARG;
    uint64_t h = ZLOC_FNV_BASIS;
    const zloc_entry *e = NULL;
    while ((e = entry_after(cat, e)) != NULL) {
        const char *key = cat->arena + e->key_off;
        unsigned char form = (unsigned char)e->form;
        /* NUL terminators keep the three fields unambiguous. */
        h = zloc_fnv(h, e->locale, strlen(e->locale) + 1);
        h = zloc_fnv(h, key, strlen(key) + 1);
        h = zloc_fnv(h, &form, 1);
        h = zloc_fnv(h, cat->arena + e->text_off, e->text_len + 1);
    }
    *out = h;
    return ZLOC_OK;
}
