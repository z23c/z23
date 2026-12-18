/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZRELOAD_H
#define ZRELOAD_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;
    size_t offset;
    size_t size;
    uint32_t type;
    const void *defaults;
} zreload_field;

typedef struct {
    uint64_t revision;
    size_t size;
    const zreload_field *fields;
    size_t count;
} zreload_schema;

typedef struct {
    zreload_schema schema;
    const unsigned char *bytes;
    size_t length;
    uint64_t digest;
} zreload_snapshot;

bool zreload_validate(const zreload_schema *schema);
bool zreload_checkpoint(zreload_snapshot *out, const zreload_schema *schema,
                        const void *live, size_t capacity, void *backup, size_t space);
bool zreload_migrate(const zreload_snapshot *old, const zreload_schema *next,
                     void *destination, size_t capacity);

typedef bool (*zreload_invariant)(const void *live, const zreload_schema *schema,
                                  void *context);

typedef enum {
    ZRELOAD_IDLE,
    ZRELOAD_STAGE_FAILED,
    ZRELOAD_MIGRATION_FAILED,
    ZRELOAD_INVARIANT_FAILED,
    ZRELOAD_COMMITTED
} zreload_result;

typedef struct {
    uint64_t commits;
    uint64_t rollbacks;
    uint64_t last_digest;
    zreload_result last;
} zreload_telemetry;

typedef struct {
    zreload_schema active;
    void *live;
    size_t capacity;
    void *backup;
    size_t space;
    zreload_telemetry stats;
} zreload_supervisor;

/* Exclusive access required through callback return. Backup covers capacity. */
zreload_result zreload_apply(zreload_supervisor *owner, const zreload_schema *next,
                             zreload_invariant verify, void *context);

#endif
