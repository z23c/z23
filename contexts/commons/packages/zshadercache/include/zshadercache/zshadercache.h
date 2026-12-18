/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSHADERCACHE_H
#define ZSHADERCACHE_H
#include <stddef.h>
#include <stdint.h>

typedef struct { uint8_t bytes[32]; } zsh_key;
typedef struct {
    zsh_key source, defines;
    uint32_t vendor, device;
    uint64_t driver;
    bool pipeline;
} zsh_descriptor;
typedef struct { uint64_t hits, misses, corrupt; } zsh_stats;
typedef struct { const void *data; size_t size; } zsh_blob;
typedef struct { zsh_key key; zsh_blob blob; } zsh_entry;

zsh_key zsh_hash(const void *data, size_t size); /* non-null for nonzero size */
zsh_key zsh_address(zsh_descriptor desc);
bool zsh_path(char *path, size_t capacity, const char *directory, zsh_key key);
bool zsh_save(const char *directory, zsh_key key, zsh_blob blob);
/* Worker thread. Scratch may be overwritten on failure. Empty result on miss. */
zsh_entry zsh_load(const char *directory, zsh_key key, void *scratch, size_t capacity,
                   zsh_stats *stats);
/* Render thread. No allocation, I/O or waiting. Stats optional and thread-local. */
zsh_blob zsh_lookup(const zsh_entry *resident, zsh_key key, zsh_blob fallback,
                    zsh_stats *stats);
#endif
