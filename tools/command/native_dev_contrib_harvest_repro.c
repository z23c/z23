/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: emit Tier-0 pure-CPU cards for Commons package manifests.
 *          One regular zcode-package.json per package directory. Symlinks
 *          and reparse points are refused. No file body is parsed. */
#include "command/native_dev_contrib_harvest_priv.h"

#include "platform/directory_compat.h"
#include "platform/private_file.h"

#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#endif

static int hv_join(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s/%s", a, b);
    if (n < 0 || (size_t)n >= cap) return 0;
    return 1;
}

static int hv_pkg_ok(const char *name)
{
    size_t i;
    size_t n = name ? strlen(name) : 0;
    if (n < 1 || n > 63) return 0;
    for (i = 0; i < n; i++) {
        char c = name[i];
        if (c >= 'a' && c <= 'z') continue;
        if (c >= '0' && c <= '9') continue;
        if (c == '-' || c == '_') continue;
        return 0;
    }
    return 1;
}

/* Refuse a symlink before opening. Same final-component check as the walk. */
static int hv_real_dir(const char *full)
{
#if !defined(_WIN32)
    struct stat st;
    if (lstat(full, &st) != 0) return 0;
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) return 0;
#else
    (void)full;
#endif
    return 1;
}

static int hv_regular(const char *full)
{
    struct platform_private_file file;
#if !defined(_WIN32)
    struct stat st;
    if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) return 0;
#endif
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(full, &file)) return 0;
    platform_private_file_close(&file);
    return 1;
}

static void hv_offer_pkg(struct zcl_hv_acc *a, const char *name)
{
    char rel[256];
    char full[512];
    int n;
    if (!hv_pkg_ok(name)) return;
    n = snprintf(rel, sizeof rel,
                 "contexts/commons/packages/%s/zcode-package.json", name);
    if (n < 0 || (size_t)n >= sizeof rel) return;
    if (!hv_rel_safe(rel)) return;
    if (!hv_join(full, sizeof full, a->root, rel)) return;
    if (!hv_regular(full)) return;
    zcl_hv_emit_repro(a, rel, name);
}

static void hv_offer_dir(struct zcl_hv_acc *a, const char *root_full,
                         const char *name)
{
    char child[512];
    if (!name || !name[0]) return;
    if (!hv_join(child, sizeof child, root_full, name)) return;
    if (!hv_real_dir(child)) return;
    hv_offer_pkg(a, name);
}

void zcl_hv_scan_repro(struct zcl_hv_acc *a)
{
    static const char rel[] = "contexts/commons/packages";
    char full[512];
    struct platform_directory_list dirs = {0};
    struct platform_directory_list files = {0};
    size_t i;
    int ok;
    if (!a || !a->root || !a->root[0]) return;
    if (!hv_rel_safe(rel)) return;
    if (!hv_join(full, sizeof full, a->root, rel)) return;
    if (!hv_real_dir(full)) return;
    ok = platform_directory_list_children_sorted(full, &dirs, &files);
    if (ok) {
        for (i = 0; i < dirs.count; i++)
            hv_offer_dir(a, full, dirs.entries[i].name);
    }
    platform_directory_list_free(&dirs);
    platform_directory_list_free(&files);
}
