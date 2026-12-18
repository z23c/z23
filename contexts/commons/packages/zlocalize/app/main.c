/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Demo: one message in several locales, resolved by quantity.
 */
#include "zlocalize/zlocalize.h"

#include <inttypes.h>
#include <stdio.h>

typedef struct {
    const char *locale;
    zloc_plural form;
    const char *text;
} demo_row;

static const demo_row rows[] = {
    {"en", ZLOC_ONE, "{player} has {n} coin"},
    {"en", ZLOC_OTHER, "{player} has {n} coins"},
    {"fr", ZLOC_ONE, "{player} a {n} pi\xC3\xA8""ce"},
    {"fr", ZLOC_OTHER, "{player} a {n} pi\xC3\xA8""ces"},
    {"ja", ZLOC_OTHER,
     "{player}: \xE3\x82\xB3\xE3\x82\xA4\xE3\x83\xB3 {n}"},
};

static int show(const zloc_catalog *cat, const char *locale, int n)
{
    zloc_result r;
    if (zloc_catalog_lookup_count(cat, locale, "en-US", "coins", n, &r) !=
        ZLOC_OK)
        return 1;
    char number[16];
    snprintf(number, sizeof number, "%d", n);
    const zloc_param params[] = {{"player", "Player1"}, {"n", number}};
    char line[128];
    size_t len;
    zloc_measure m;
    if (zloc_format(r.text, params, 2, ZLOC_FMT_STRICT, line, sizeof line,
                    &len) != ZLOC_OK ||
        zloc_utf8_measure(line, len, &m) != ZLOC_OK)
        return 1;
    printf("%-5s -> %-3s columns=%2zu  %s\n", locale, r.locale, m.columns,
           line);
    return 0;
}

int main(void)
{
    zloc_entry entries[8];
    char arena[512];
    zloc_catalog cat;
    if (zloc_catalog_init(&cat, entries, 8, arena, sizeof arena) != ZLOC_OK)
        return 1;
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++)
        if (zloc_catalog_add(&cat, rows[i].locale, "coins", rows[i].form,
                             rows[i].text) != ZLOC_OK)
            return 1;
    int rc = show(&cat, "en-GB", 1) | show(&cat, "fr-CA", 0) |
             show(&cat, "fr-CA", 2) | show(&cat, "ja-JP", 3) |
             show(&cat, "de-DE", 1);
    uint64_t digest;
    if (rc || zloc_digest(&cat, &digest) != ZLOC_OK)
        return 1;
    printf("zloc_digest=%016" PRIx64 "\n", digest);
    return 0;
}
