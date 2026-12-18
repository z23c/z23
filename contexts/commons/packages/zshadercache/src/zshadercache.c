/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zshadercache/zshadercache.h"
#include <stdio.h>
#include <string.h>

enum { PATH_CAP = 4096, HEADER = 76 };

static bool same(zsh_key a, zsh_key b)
{
    return memcmp(a.bytes, b.bytes, 32) == 0;
}

bool zsh_path(char *path, size_t capacity, const char *directory, zsh_key key)
{
    static const char hex[] = "0123456789abcdef";
    if (!directory || !*directory || !path)
        return false;
    char id[65] = {0};
    for (unsigned i = 0; i < 32; ++i) {
        id[2*i] = hex[key.bytes[i] >> 4];
        id[2*i+1] = hex[key.bytes[i] & 15];
    }
    int n = snprintf(path, capacity, "%s/%s.zsh", directory, id);
    return n > 0 && (size_t)n < capacity;
}

static FILE *temporary(const char *path, char *tmp)
{
    for (unsigned i = 0; i < 32; ++i) {
        int n = snprintf(tmp, PATH_CAP, "%s.%u.tmp", path, i);
        if (n < 0 || n >= PATH_CAP)
            return NULL;
        FILE *file = fopen(tmp, "wbx");
        if (file)
            return file;
    }
    return NULL;
}

bool zsh_save(const char *directory, zsh_key key, zsh_blob blob)
{
    char path[PATH_CAP], tmp[PATH_CAP];
    if (!blob.data || !blob.size || !zsh_path(path, sizeof path, directory, key))
        return false;
    FILE *file = temporary(path, tmp);
    if (!file)
        return false;
    uint8_t header[HEADER] = {'Z','S','B','1'};
    memcpy(header + 4, key.bytes, 32);
    for (unsigned i = 0; i < 8; ++i)
        header[36+i] = (uint64_t)blob.size >> (8*i);
    zsh_key digest = zsh_hash(blob.data, blob.size);
    memcpy(header + 44, digest.bytes, 32);
    bool ok = fwrite(header, 1, HEADER, file) == HEADER &&
              fwrite(blob.data, 1, blob.size, file) == blob.size;
    if (fclose(file) == 0 && ok && rename(tmp, path) == 0)
        return true;
    remove(tmp);
    return false;
}

static size_t read_blob(FILE *file, zsh_key key, void *buf, size_t cap, bool *corrupt)
{
    uint8_t header[HEADER];
    *corrupt = true;
    if (fread(header, 1, HEADER, file) != HEADER || memcmp(header, "ZSB1", 4) ||
        memcmp(header + 4, key.bytes, 32))
        return 0;
    uint64_t n = 0;
    for (unsigned i = 0; i < 8; ++i)
        n |= (uint64_t)header[36+i] << (8*i);
    if (n > cap) {
        *corrupt = false;
        return 0;
    }
    if (!n || fread(buf, 1, n, file) != n || fgetc(file) != EOF || ferror(file))
        return 0;
    zsh_key digest = zsh_hash(buf, n);
    if (memcmp(header + 44, digest.bytes, 32))
        return 0;
    *corrupt = false;
    return n;
}

static void count(zsh_stats *stats, bool hit, bool corrupt)
{
    if (stats) {
        stats->hits += hit;
        stats->misses += !hit;
        stats->corrupt += corrupt;
    }
}

zsh_entry zsh_load(const char *directory, zsh_key key, void *scratch, size_t capacity,
                   zsh_stats *stats)
{
    char path[PATH_CAP];
    size_t n = 0;
    bool corrupt = false;
    if (scratch && capacity && zsh_path(path, sizeof path, directory, key)) {
        FILE *file = fopen(path, "rb");
        if (file) {
            n = read_blob(file, key, scratch, capacity, &corrupt);
            if (fclose(file))
                n = 0;
        }
    }
    count(stats, n != 0, corrupt);
    return (zsh_entry){key, {n ? scratch : NULL, n}};
}

zsh_blob zsh_lookup(const zsh_entry *resident, zsh_key key, zsh_blob fallback,
                    zsh_stats *stats)
{
    bool hit = resident && resident->blob.data && resident->blob.size && same(resident->key, key);
    count(stats, hit, false);
    return hit ? resident->blob : fallback;
}
