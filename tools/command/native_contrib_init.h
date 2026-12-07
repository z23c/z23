/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: owner-only read and write helpers shared by contrib init and next.
 *          The command handlers are bound from engine/composition/commands/fleet.def. */
#ifndef ZCL_NATIVE_CONTRIB_INIT_H
#define ZCL_NATIVE_CONTRIB_INIT_H

#include <stdbool.h>
#include <stddef.h>

/* Publish raw[0..len) at path through platform_private_file (mode 0600,
 * symlink refused). replace false leaves an existing path untouched and sets
 * *occupied. On success, resolved receives the canonical absolute path. */
bool zcl_contrib_init_write(const char *path, const void *raw, size_t len,
                            bool replace, bool *occupied, char *resolved,
                            size_t resolved_cap);

/* Read a regular no-follow file into raw. require_private demands mode 0600.
 * raw is NUL-terminated when cap allows. */
bool zcl_contrib_init_read(const char *path, void *raw, size_t cap, size_t *len,
                           bool require_private);

#endif
