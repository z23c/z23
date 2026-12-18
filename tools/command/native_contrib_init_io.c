/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: owner-only path publish and read for contributor worker files. */
#include "native_contrib_init.h"
#include "native_contrib_init_priv.h"

#include "platform/private_directory.h"
#include "platform/private_file.h"

#include <stdio.h>
#include <string.h>

bool zcl_contrib_init_copy(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (n == 0 || n >= cap) return false;
    memcpy(dst, src, n + 1);
    return true;
}

static bool ci_copy_span(char *dst, size_t cap, const char *src, size_t n)
{
    if (n >= cap) return false;
    memcpy(dst, src, n);
    dst[n] = '\0';
    return dst[0] != '\0';
}

static const char *ci_last_sep(const char *path)
{
    const char *slash = strrchr(path, '/');
    const char *back = strrchr(path, '\\');
    if (!slash) return back;
    if (!back || back < slash) return slash;
    return back;
}

static char ci_sep_of(const char *parent)
{
    if (strchr(parent, '\\') && !strchr(parent, '/')) return '\\';
    return '/';
}

static bool ci_parent_of(const char *path, char *parent, size_t cap)
{
    const char *sep = ci_last_sep(path);
    if (!sep) return ci_copy_span(parent, cap, ".", 1);
    if (sep == path) return ci_copy_span(parent, cap, path, 1);
    return ci_copy_span(parent, cap, path, (size_t)(sep - path));
}

static const char *ci_leaf(const char *path)
{
    const char *sep = ci_last_sep(path);
    const char *leaf = sep ? sep + 1 : path;
    if (!leaf[0] || strchr(leaf, '/') || strchr(leaf, '\\')) return NULL;
    return leaf;
}

static bool ci_path_chars(const char *path)
{
    size_t i, n;
    if (!path || !path[0]) return false;
    n = strlen(path);
    if (n >= 4096) return false;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

static bool ci_dotdot(const char *path)
{
    size_t n = strlen(path);
    if (strcmp(path, "..") == 0) return true;
    if (strstr(path, "/../") || strstr(path, "\\..\\")) return true;
    if (strncmp(path, "../", 3) == 0 || strncmp(path, "..\\", 3) == 0)
        return true;
    if (n >= 3 && strcmp(path + n - 3, "/..") == 0) return true;
    if (n >= 3 && strcmp(path + n - 3, "\\..") == 0) return true;
    return false;
}

static bool ci_missing(const char *dir)
{
    if (!dir[0] || strcmp(dir, ".") == 0) return false;
    return platform_private_path_absent(dir);
}

static bool ci_ensure_one(char *buf, size_t at)
{
    char save = buf[at];
    bool ok = true;
    buf[at] = '\0';
    if (ci_missing(buf)) ok = platform_private_directory_ensure(buf);
    buf[at] = save;
    return ok;
}

static bool ci_ensure_chain(const char *dir)
{
    char buf[4096];
    size_t n, i;
    if (!dir || !dir[0] || strcmp(dir, ".") == 0) return true;
    n = strlen(dir);
    if (n >= sizeof buf) return false;
    memcpy(buf, dir, n + 1);
    i = (buf[0] == '/' || buf[0] == '\\') ? 1 : 0;
    for (; i <= n; i++) {
        if (i != n && buf[i] != '/' && buf[i] != '\\') continue;
        if (!ci_ensure_one(buf, i)) return false;
    }
    return true;
}

static bool ci_prepare_dest(const char *path, char *resolved, size_t rcap,
                            char *parent, size_t pcap, const char **leaf)
{
    char pre[4096];
    if (!ci_path_chars(path) || ci_dotdot(path)) return false;
    if (!ci_parent_of(path, pre, sizeof pre)) return false;
    if (!ci_ensure_chain(pre)) return false;
    if (!platform_private_destination_resolve(path, resolved, rcap, parent, pcap))
        return false;
    *leaf = ci_leaf(resolved);
    return *leaf != NULL;
}

static bool ci_regular(const char *path)
{
    struct platform_private_file file;
    if (!platform_private_file_open_observation(path, &file)) return false;
    platform_private_file_close(&file);
    return true;
}

static int ci_dest_gate(const char *resolved, bool replace, bool *occupied)
{
    if (platform_private_path_absent(resolved)) return 1;
    if (!replace) {
        if (occupied) *occupied = true;
        return 0;
    }
    return ci_regular(resolved) ? 1 : 0;
}

static bool ci_publish(struct platform_private_staging *staging,
                       const char *parent, const char *resolved, bool *occupied)
{
    char staged[4096];
    bool exists = false;
    int n = snprintf(staged, sizeof staged, "%s%c%s", parent, ci_sep_of(parent),
                     ".z23-contrib.staging");
    if (n <= 0 || (size_t)n >= sizeof staged) return false;
    if (!platform_private_file_publish_no_clobber(&staging->file, staged, resolved,
                                                  &exists))
        return false;
    if (exists) {
        if (occupied) *occupied = true;
        return false;
    }
    return platform_private_parent_flush(parent);
}

bool zcl_contrib_init_resolve(const char *path, char *resolved, size_t cap)
{
    char parent[4096];
    const char *leaf = NULL;
    return ci_prepare_dest(path, resolved, cap, parent, sizeof parent, &leaf);
}

int zcl_contrib_init_slot(const char *resolved, bool force)
{
    bool occupied = false;
    if (ci_dest_gate(resolved, force, &occupied)) return 1;
    return occupied ? 0 : -1;
}

static bool ci_payload(const void *raw, size_t len)
{
    return raw && len > 0 && len <= 1024u * 1024u;
}

bool zcl_contrib_init_write(const char *path, const void *raw, size_t len,
                            bool replace, bool *occupied, char *resolved,
                            size_t resolved_cap)
{
    char resolved_buf[4096], parent[4096];
    const char *leaf = NULL;
    struct platform_private_staging staging;
    bool ok;
    if (occupied) *occupied = false;
    if (!ci_payload(raw, len)) return false;
    if (!ci_prepare_dest(path, resolved_buf, sizeof resolved_buf, parent,
                         sizeof parent, &leaf))
        return false;
    if (!ci_dest_gate(resolved_buf, replace, occupied)) return false;
    platform_private_staging_init(&staging);
    if (!platform_private_staging_create(&staging, parent, ".z23-contrib.staging"))
        return false;
    ok = platform_private_file_write_at(&staging.file, raw, len, 0) &&
         platform_private_file_flush(&staging.file);
    if (ok && replace)
        ok = platform_private_staging_replace(&staging, leaf);
    else if (ok)
        ok = ci_publish(&staging, parent, resolved_buf, occupied);
    if (!ok) (void)platform_private_staging_retire(&staging);
    platform_private_staging_close(&staging);
    if (ok && resolved && resolved_cap)
        ok = zcl_contrib_init_copy(resolved, resolved_cap, resolved_buf);
    return ok;
}

bool zcl_contrib_init_read(const char *path, void *raw, size_t cap, size_t *len,
                           bool require_private)
{
    struct platform_private_file file;
    uint64_t size = 0;
    bool ok;
    if (!path || !raw || !len || cap < 2) return false;
    if (!platform_private_file_open_observation(path, &file)) return false;
    ok = (!require_private ||
          platform_private_file_validate_owner_private(&file)) &&
         platform_private_file_size(&file, &size) && size > 0 && size < cap &&
         platform_private_file_read_at(&file, raw, (size_t)size, 0);
    platform_private_file_close(&file);
    if (!ok) return false;
    ((char *)raw)[size] = '\0';
    *len = (size_t)size;
    return true;
}
