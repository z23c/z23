/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: bounded read-only projection of OpenCode assistant-message usage. */
#ifndef ZCL_NATIVE_DEVAGENT_OPENCODE_H
#define ZCL_NATIVE_DEVAGENT_OPENCODE_H
#include <stdbool.h>
#include <stdint.h>

struct dvu_oc_message {
    char key[258];
    const char *model;
    int64_t created_ms, input, output, cache_read, cache_write, reasoning;
};
struct dvu_oc_counts { int64_t rows, assistants, unkeyed; bool truncated; };
typedef void (*dvu_oc_visit)(void *, const struct dvu_oc_message *);

/* Observe the newest 2048 inserted message rows, including failures and open
 * attempts. Only the fixed accounting projection is exposed to the callback. */
bool dvu_oc_read(const char *path, dvu_oc_visit visit, void *ctx,
                 struct dvu_oc_counts *counts);
#endif
