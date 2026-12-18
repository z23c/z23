/* SPDX-License-Identifier: Apache-2.0 */
#include "zgamestarter/zgamestarter.h"
#include <stdio.h>
#include <string.h>

static int list(bool json)
{
    puts(json ? "[" : "Template          Category      Files  Description");
    for (size_t i = 0; i < zgs_template_count(); ++i) {
        struct zgs_template_info t;
        if (!zgs_template_get(i, &t)) return 1;
        if (json) {
            /* Catalog strings are fixed plain text. */
            printf("  {\"slug\":\"%s\",\"category\":\"%s\",\"file_count\":%zu,"
                   "\"description\":\"%s\"}%s\n", t.slug, t.category, t.file_count,
                   t.description, i + 1 == zgs_template_count() ? "" : ",");
        } else {
            printf("%-17s %-13s %5zu  %s\n", t.slug, t.category, t.file_count, t.description);
        }
    }
    if (json) puts("]");
    return 0;
}

static int info(const char *slug)
{
    struct zgs_template_info t;
    if (!zgs_template_find(slug, &t)) {
        fputs("Unknown template. Run zgamestarter list.\n", stderr);
        return 2;
    }
    printf("%s (%s)\n%s\n", t.slug, t.category, t.description);
    puts("Standalone C23, 60 Hz simulation, JSON frames, --ticks=N and --selftest\n"
         "Includes src/main.c, Makefile, assets.json, README.md and LICENSE");
    return 0;
}

static void next_steps(const char *dir)
{
    const char *safe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_.-";
    fputs("cd ", stdout);
    if (*dir == '-') fputs("./", stdout);
    if (dir[strspn(dir, safe)]) {
        putchar('\'');
        for (; *dir; ++dir) {
            if (*dir == '\'') fputs("'\\''", stdout);
            else putchar(*dir);
        }
        putchar('\'');
    } else {
        fputs(dir, stdout);
    }
    puts(" && make test && make run");
}

static int create(const char *dir, const char *a, const char *b)
{
    if (!strncmp(a, "--template=", 11)) {
        const char *tmp = a;
        a = b;
        b = tmp;
    }
    struct zgs_template_info t;
    if (strncmp(a, "--name=", 7) || !zgs_validate_project_name(a + 7)) {
        fputs("Expected --name matching [a-z0-9][a-z0-9_-]{0,47}\n", stderr);
        return 2;
    }
    if (strncmp(b, "--template=", 11) || !zgs_template_find(b + 11, &t)) {
        fputs("Expected --template with a slug from zgamestarter list.\n", stderr);
        return 2;
    }
    struct zgs_scaffold_result result;
    enum zgs_status status = zgs_scaffold_project(dir, a + 7, t.id, &result);
    if (status != ZGS_OK) {
        fprintf(stderr, "Cannot create project (%zu files written). "
                "Use an empty or new writable directory without links.\n", result.files_written);
        return 1;
    }
    next_steps(dir);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "list")) return list(false);
    if (argc == 3 && !strcmp(argv[1], "list") && !strcmp(argv[2], "--json")) return list(true);
    if (argc == 3 && !strcmp(argv[1], "info")) return info(argv[2]);
    if (argc == 5 && !strcmp(argv[1], "new")) return create(argv[2], argv[3], argv[4]);
    fputs("usage: zgamestarter list [--json] | info SLUG | "
          "new DIR --name=NAME --template=SLUG\n", stderr);
    return 2;
}
