/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Large gate workspaces have static lifetime, but only the gates actually
 * invoked in this process need storage. Each declaration owns one zeroed
 * object. Like a static array, it retains its contents between calls. */
#ifndef LINTC_STORAGE_H
#define LINTC_STORAGE_H
#include <stdatomic.h>
#include <stddef.h>

void *lint_storage_init(_Atomic(void *) *slot, size_t bytes, const char *name);

static inline void *lint_storage(_Atomic(void *) *slot, size_t bytes, const char *name)
{
    void *p = atomic_load_explicit(slot, memory_order_acquire);
    return p ? p : lint_storage_init(slot, bytes, name);
}

#define LINT_LOCAL(name, type) \
    static _Atomic(void *) name##_storage; \
    type *const name = lint_storage(&name##_storage, sizeof(type), #name)

#define LINT_ARRAY(name, type, count, ...) \
    static _Atomic(void *) name##_storage; \
    type (*const name) __VA_ARGS__ = \
        lint_storage(&name##_storage, sizeof(type[count] __VA_ARGS__), #name)

/* Return a pointer to the entire object, preserving sizeof for arrays. */
#define LINT_STORE(name, type) \
    static inline typeof(type) *name##_store(void) \
    { \
        static _Atomic(void *) slot; \
        return lint_storage(&slot, sizeof(type), #name); \
    }
#endif
