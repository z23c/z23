/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zreload/zreload.h"

#include <string.h>

static bool conflicts(const zreload_field *a, const zreload_field *b)
{
    return strcmp(a->name, b->name) == 0 ||
           (a->offset < b->offset + b->size && b->offset < a->offset + a->size);
}

bool zreload_validate(const zreload_schema *schema)
{
    if (!schema || !schema->size || schema->count > schema->size ||
        (schema->count && !schema->fields))
        return false;
    for (size_t i = 0; i < schema->count; ++i) {
        const zreload_field *f = &schema->fields[i];
        if (!f->name || !*f->name || !f->size || f->offset >= schema->size ||
            f->size > schema->size - f->offset)
            return false;
        for (size_t j = 0; j < i; ++j)
            if (conflicts(f, &schema->fields[j]))
                return false;
    }
    return true;
}

static uint64_t digest(const unsigned char *data, size_t length)
{
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0; i < length; ++i)
        hash = (hash ^ data[i]) * 1099511628211ULL;
    return hash;
}

/* Equality works across distinct objects without ordering unrelated pointers. */
static bool contains(const unsigned char *data, size_t length, const void *start)
{
    for (size_t i = 0; i < length; ++i)
        if (data + i == start)
            return true;
    return false;
}

static bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    return contains(a, n, b) || contains(b, m, a);
}

bool zreload_checkpoint(zreload_snapshot *out, const zreload_schema *schema,
                        const void *live, size_t capacity, void *backup, size_t space)
{
    if (!out || !live || !backup || !zreload_validate(schema) ||
        schema->size > capacity || schema->size > space ||
        overlaps(live, capacity, backup, schema->size))
        return false;
    memcpy(backup, live, schema->size);
    *out = (zreload_snapshot){*schema, backup, schema->size, digest(backup, schema->size)};
    return true;
}

static const zreload_field *find_field(const zreload_schema *schema, const char *name)
{
    for (size_t i = 0; i < schema->count; ++i)
        if (strcmp(schema->fields[i].name, name) == 0)
            return &schema->fields[i];
    return NULL;
}

static bool compatible(const zreload_schema *old, const zreload_schema *next)
{
    if (old->revision == UINT64_MAX || next->revision != old->revision + 1)
        return false;
    for (size_t i = 0; i < next->count; ++i) {
        const zreload_field *to = &next->fields[i];
        const zreload_field *from = find_field(old, to->name);
        if (from && (from->type != to->type || from->size != to->size))
            return false;
    }
    return true;
}

bool zreload_migrate(const zreload_snapshot *old, const zreload_schema *next,
                     void *destination, size_t capacity)
{
    if (!old || !old->bytes || !destination || !zreload_validate(&old->schema) ||
        old->length != old->schema.size || !zreload_validate(next) ||
        next->size > capacity || !compatible(&old->schema, next) ||
        overlaps(old->bytes, old->length, destination, next->size) ||
        digest(old->bytes, old->length) != old->digest)
        return false;

    unsigned char *bytes = memset(destination, 0, next->size);
    for (size_t i = 0; i < next->count; ++i) {
        const zreload_field *to = &next->fields[i];
        const zreload_field *from = find_field(&old->schema, to->name);
        const void *value = from ? old->bytes + from->offset : to->defaults;
        if (value)
            memcpy(bytes + to->offset, value, to->size);
    }
    return true;
}

static void increment(uint64_t *count)
{
    if (*count != UINT64_MAX)
        ++*count;
}

static bool stage(zreload_supervisor *owner, zreload_snapshot *old)
{
    if (!owner->live || !owner->backup || owner->space < owner->capacity ||
        overlaps(owner->live, owner->capacity, owner->backup, owner->capacity) ||
        !zreload_checkpoint(old, &owner->active, owner->live, owner->capacity,
                            owner->backup, owner->space))
        return false;

    /* Growth may temporarily overwrite bytes beyond the old schema. */
    unsigned char *backup = owner->backup;
    const unsigned char *live = owner->live;
    memcpy(backup + old->length, live + old->length, owner->capacity - old->length);
    owner->stats.last_digest = old->digest;
    return true;
}

zreload_result zreload_apply(zreload_supervisor *owner, const zreload_schema *next,
                             zreload_invariant verify, void *context)
{
    zreload_snapshot old;
    if (!owner)
        return ZRELOAD_STAGE_FAILED;
    if (!verify || !stage(owner, &old)) {
        owner->stats.last = ZRELOAD_STAGE_FAILED;
        return owner->stats.last;
    }

    if (!zreload_migrate(&old, next, owner->live, owner->capacity)) {
        owner->stats.last = ZRELOAD_MIGRATION_FAILED;
    } else {
        owner->active = *next;
        if (verify(owner->live, &owner->active, context)) {
            increment(&owner->stats.commits);
            owner->stats.last = ZRELOAD_COMMITTED;
            return owner->stats.last;
        }
        owner->stats.last = ZRELOAD_INVARIANT_FAILED;
    }

    memcpy(owner->live, old.bytes, owner->capacity);
    owner->active = old.schema;
    increment(&owner->stats.rollbacks);
    return owner->stats.last;
}
