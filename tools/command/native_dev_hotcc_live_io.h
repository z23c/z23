/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Filesystem helpers for the live source and generation commands. */
#ifndef ZCL_NATIVE_DEV_HOTCC_LIVE_IO_H
#define ZCL_NATIVE_DEV_HOTCC_LIVE_IO_H

#include "base/hex.h"
#include "platform/directory_compat.h"
#include "platform/file_metadata.h"
#include "platform/path_compat.h"
#include "platform/positioned_file.h"
#include "platform/private_file.h"
#include "platform/rng.h"
#include "sha3/sha3.h"

#include <inttypes.h>

enum { HOTCC_PATH = 4096, HOTCC_TEXT = 32768, HOTCC_STATUS = 65536,
       HOTCC_PUBLISHED_PATH = 1024, HOTCC_POINTER = HOTCC_PUBLISHED_PATH + 128 };

enum hotcc_read_result { HOTCC_MISSING, HOTCC_READ, HOTCC_UNREADABLE };

struct hotcc_file {
    char *text;
    size_t size;
    char sha[65];
    struct platform_positioned_file_snapshot snapshot;
};

struct hotcc_source {
    char root[HOTCC_PATH];
    const char *relative;
    const char *leaf;
    char parent[HOTCC_PATH];
    char backup[256];
    char failed[256];
};

static bool hotcc_fits(int n, size_t cap)
{
    return n >= 0 && (size_t)n < cap;
}

static const char *hotcc_string(const struct json_value *in, const char *key,
                                const char *fallback)
{
    const struct json_value *value = json_get(in, key);
    return !value ? fallback : value->type == JSON_STR ? json_get_str(value) : NULL;
}

static bool hotcc_path_ok(const char *path)
{
    return path && *path && !strstr(path, "..") &&
           !platform_path_has_control_bytes(path);
}

static bool hotcc_directory_path(char out[HOTCC_PATH], const char *path)
{
    if (!hotcc_path_ok(path))
        return false;
    size_t len = strlen(path);
    if (len >= HOTCC_PATH)
        return false;
    size_t root = 1;
#if defined(_WIN32)
    if (platform_path_drive_absolute(path))
        root = 3;
    while (len > root && platform_path_separator(path[len - 1]))
#else
    while (len > root && path[len - 1] == '/')
#endif
        len--;
    memcpy(out, path, len);
    out[len] = '\0';
    return true;
}

static bool hotcc_source_component(const char *part, size_t len)
{
    return len && part[len - 1] != '.' && part[len - 1] != ' ' &&
           strcspn(part, ":*?\"<>|") >= len;
}

static bool hotcc_source_allowed(const char *path)
{
    if (!hotcc_path_ok(path) || strchr(path, '\\'))
        return false;
    if (strncmp(path, "examples/live/", 14) != 0 &&
                     strncmp(path, "apps/skycombat/examples/", 24) != 0)
        return false;
    const char *ext = strrchr(path, '.');
    if (!ext || (strcmp(ext, ".c") != 0 && strcmp(ext, ".h") != 0))
        return false;
    for (const char *part = path; part; ) {
        const char *slash = strchr(part, '/');
        size_t len = slash ? (size_t)(slash - part) : strlen(part);
        if (!hotcc_source_component(part, len))
            return false;
        part = slash ? slash + 1 : NULL;
    }
    return true;
}

static bool hotcc_source_paths(const struct json_value *in, struct hotcc_source *s)
{
    s->relative = hotcc_string(in, "source", "examples/live/flight_rules.c");
    if (!hotcc_directory_path(s->root, hotcc_string(in, "root", ".")) ||
        !hotcc_source_allowed(s->relative))
        return false;
    const char *slash = strrchr(s->relative, '/');
    if (slash - s->relative >= HOTCC_PATH)
        return false;
    s->leaf = slash + 1;
    return hotcc_fits(snprintf(s->parent, sizeof(s->parent), "%s/%.*s",
                               s->root, (int)(slash - s->relative), s->relative),
                      sizeof(s->parent)) &&
           hotcc_fits(snprintf(s->backup, sizeof(s->backup), ".%s.last-valid.c",
                               s->leaf), sizeof(s->backup)) &&
           hotcc_fits(snprintf(s->failed, sizeof(s->failed), ".%s.last-failed.c",
                               s->leaf), sizeof(s->failed));
}

/* Check each source directory, including the root itself. A refusal must
 * stay distinguishable from an absent source even when the leaf is missing. */
static enum platform_directory_probe_result hotcc_source_parent(struct hotcc_source *s)
{
    size_t start = strlen(s->root);
    for (char *slash = s->parent + start; slash; slash = strchr(slash + 1, '/')) {
        *slash = '\0';
        enum platform_directory_probe_result result = platform_directory_probe_real(s->parent);
        *slash = '/';
        if (result != PLATFORM_DIRECTORY_PROBE_OK)
            return result;
    }
    return platform_directory_probe_real(s->parent);
}

static void hotcc_digest(const char *data, size_t size, char hex[65])
{
    uint8_t digest[32];
    sha3_256((const uint8_t *)data, size, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
}

static uint64_t hotcc_lines(const char *data, size_t size)
{
    uint64_t count = 0;
    for (size_t i = 0; i < size; i++)
        count += data[i] == '\n';
    return count + (size != 0 && data[size - 1] != '\n');
}

static enum hotcc_read_result hotcc_open(struct platform_positioned_file *file,
    const char *path, const char *root, const char *relative)
{
    platform_positioned_file_init(file);
    if (root ? platform_positioned_file_open_beneath(file, root, relative)
             : platform_positioned_file_open(file, path))
        return HOTCC_READ;
    return platform_file_shape_read(path) == PLATFORM_FILE_SHAPE_MISSING
        ? HOTCC_MISSING : HOTCC_UNREADABLE;
}

static bool hotcc_stable(const struct platform_positioned_file *file,
    const struct platform_positioned_file_snapshot *original)
{
    struct platform_positioned_file_snapshot now;
    return platform_positioned_file_snapshot(file, &now) &&
           platform_positioned_file_snapshot_equal(original, &now);
}

static enum hotcc_read_result hotcc_read_text(struct zcl_command_reply *reply,
    const char *path, const char *root, const char *relative, size_t limit,
    struct hotcc_file *out)
{
    struct platform_positioned_file file;
    enum hotcc_read_result result = hotcc_open(&file, path, root, relative);
    if (result != HOTCC_READ)
        return result;
    bool ok = platform_positioned_file_snapshot(&file, &out->snapshot) &&
              out->snapshot.size <= limit;
    if (ok) {
        out->size = (size_t)out->snapshot.size;
        out->text = zcl_reply_alloc(reply, out->size + 1, "hotcc file text");
        ok = out->text &&
             platform_positioned_file_read(&file, out->text, out->size, 0) ==
                (int64_t)out->size &&
             !memchr(out->text, '\0', out->size) &&
             hotcc_stable(&file, &out->snapshot);
    }
    platform_positioned_file_close(&file);
    return ok ? HOTCC_READ : HOTCC_UNREADABLE;
}

static enum hotcc_read_result hotcc_read_source(struct zcl_command_reply *reply,
    struct hotcc_source *s, const char *leaf, size_t limit, struct hotcc_file *out)
{
    enum platform_directory_probe_result parent = hotcc_source_parent(s);
    if (parent != PLATFORM_DIRECTORY_PROBE_OK)
        return parent == PLATFORM_DIRECTORY_PROBE_MISSING ? HOTCC_MISSING : HOTCC_UNREADABLE;
    char path[HOTCC_PATH], relative[HOTCC_PATH];
    int n = snprintf(path, sizeof(path), "%s/%s", s->parent, leaf);
    int r = snprintf(relative, sizeof(relative), "%s", path + strlen(s->root) + 1);
    if (!hotcc_fits(n, sizeof(path)) || !hotcc_fits(r, sizeof(relative)))
        return HOTCC_UNREADABLE;
    enum hotcc_read_result result = hotcc_read_text(reply, path, s->root, relative, limit, out);
    if (result == HOTCC_READ)
        hotcc_digest(out->text, out->size, out->sha);
    return result;
}

static bool hotcc_source_current(struct hotcc_source *s, const char *leaf,
    const struct hotcc_file *prior)
{
    char path[HOTCC_PATH];
    if (hotcc_source_parent(s) != PLATFORM_DIRECTORY_PROBE_OK ||
        !hotcc_fits(snprintf(path, sizeof(path), "%s/%s", s->parent, leaf),
                    sizeof(path)))
        return false;
    struct platform_positioned_file file;
    enum hotcc_read_result result = hotcc_open(&file, path, s->root, path + strlen(s->root) + 1);
    if (result != HOTCC_READ)
        return result == HOTCC_MISSING && !prior->text;
    bool same = prior->text && hotcc_stable(&file, &prior->snapshot);
    platform_positioned_file_close(&file);
    return same;
}

static void hotcc_discard(struct platform_private_staging *stage)
{
    (void)platform_private_staging_retire(stage);
    platform_private_staging_close(stage);
}

static bool hotcc_stage(struct platform_private_staging *stage,
    const char *parent, const char *data, size_t len)
{
    uint8_t nonce[12];
    char temp[sizeof(".hotcc-") + 2 * sizeof(nonce)] = ".hotcc-";
    platform_private_staging_init(stage);
    if (!rng_host_fill(nonce, sizeof(nonce)))
        return false;
    zcl_hex_encode(nonce, sizeof(nonce), temp + sizeof(".hotcc-") - 1);
    if (!platform_private_staging_create(stage, parent, temp))
        return false;
    if (platform_private_file_write_at(&stage->file, data, len, 0) &&
        platform_private_file_flush(&stage->file))
        return true;
    hotcc_discard(stage);
    return false;
}

static bool hotcc_replace(struct zcl_command_reply *reply,
    struct platform_private_staging *stage, const char *parent, const char *leaf)
{
    char path[HOTCC_PATH];
    enum platform_file_shape shape = PLATFORM_FILE_SHAPE_UNREADABLE;
    if (hotcc_fits(snprintf(path, sizeof(path), "%s/%s", parent, leaf), sizeof(path)))
        shape = platform_file_shape_read(path);
    bool ok = (shape == PLATFORM_FILE_SHAPE_MISSING || shape == PLATFORM_FILE_SHAPE_REGULAR) &&
              platform_private_staging_replace(stage, leaf);
    /* The platform consumes the staged handle after rename, including when
     * a subsequent directory sync or identity check reports failure. */
    reply->error.mutated |= stage->file.native == UINTPTR_MAX;
    hotcc_discard(stage);
    return ok;
}

static bool hotcc_write(struct zcl_command_reply *reply, const char *parent,
    const char *leaf, const char *data, size_t len)
{
    struct platform_private_staging stage;
    return hotcc_stage(&stage, parent, data, len) && hotcc_replace(reply, &stage, parent, leaf);
}

/* Keep a stable lock name so competing commands use the same kernel lock
 * even across processes. The lock is released on close and on process exit. */
static bool hotcc_lock_source(struct hotcc_source *s, struct platform_private_file *lock)
{
    char path[HOTCC_PATH];
    if (hotcc_source_parent(s) != PLATFORM_DIRECTORY_PROBE_OK ||
        !hotcc_fits(snprintf(path, sizeof(path), "%s/.hotcc-write.lock", s->parent), sizeof(path)))
        return false;
    enum platform_file_shape shape = platform_file_shape_read(path);
    if (shape != PLATFORM_FILE_SHAPE_REGULAR && shape != PLATFORM_FILE_SHAPE_MISSING)
        return false;
    platform_private_file_init(lock);
    return platform_private_file_open_locked_create_wait(path, lock);
}
static bool hotcc_hash_image(const struct platform_positioned_file *file, char hex[65])
{
    struct platform_positioned_file_snapshot before;
    if (!platform_positioned_file_snapshot(file, &before))
        return false;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    uint8_t chunk[16384], digest[32];
    for (uint64_t at = 0; at < before.size; ) {
        uint64_t remaining = before.size - at;
        size_t count = remaining < sizeof(chunk) ? (size_t)remaining : sizeof(chunk);
        if (platform_positioned_file_read(file, chunk, count, at) != (int64_t)count)
            return false;
        sha3_256_write(&sha, chunk, count);
        at += count;
    }
    if (!hotcc_stable(file, &before))
        return false;
    sha3_256_finalize(&sha, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
    return true;
}

static bool hotcc_match_gen_name(const char *name, const char *exact,
                                 const char *prefix, size_t plen,
                                 const char *suffix, size_t slen)
{
    if (strcmp(name, exact) == 0)
        return true;
    size_t nlen = strlen(name);
    if (nlen != plen + 8u + 1u + slen || strncmp(name, prefix, plen) != 0)
        return false;
    if (name[plen + 8u] != '.' || strcmp(name + plen + 9u, suffix) != 0)
        return false;
    return strspn(name + plen, "0123456789abcdef") >= 8u;
}

static bool hotcc_find_gen_image(const char *dir, const char *module,
                                 uint64_t gen, const char *suffix,
                                 char out[HOTCC_PUBLISHED_PATH],
                                 bool *ambiguous)
{
    *ambiguous = false;
    char exact[128], prefix[128];
    int en = snprintf(exact, sizeof(exact), "%s-gen%" PRIu64 ".%s", module, gen, suffix);
    int pn = snprintf(prefix, sizeof(prefix), "%s_gen%" PRIu64 "_", module, gen);
    if (!hotcc_fits(en, sizeof(exact)) || !hotcc_fits(pn, sizeof(prefix)))
        return false;
    struct platform_directory_list files = {0};
    if (!platform_directory_list_regular_sorted(dir, &files))
        return false;
    size_t slen = strlen(suffix), matches = 0;
    for (size_t i = 0; i < files.count; i++) {
        const char *name = files.entries[i].name;
        if (!name || !hotcc_match_gen_name(name, exact, prefix, (size_t)pn, suffix, slen))
            continue;
        if (matches == 0 && strlen(name) < HOTCC_PUBLISHED_PATH)
            memcpy(out, name, strlen(name) + 1u);
        matches++;
    }
    platform_directory_list_free(&files);
    if (matches > 1) {
        *ambiguous = true;
        out[0] = '\0';
        return false;
    }
    return matches == 1 && out[0] != '\0';
}

#endif
