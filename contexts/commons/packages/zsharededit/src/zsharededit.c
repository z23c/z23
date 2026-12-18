/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

zse_status zse_status_from_zwe(zwe_status status)
{
    switch (status) {
    case ZWE_OK: return ZSE_OK;
    case ZWE_ACTIVE: return ZSE_ACTIVE;
    case ZWE_NOT_ACTIVE: return ZSE_NOT_ACTIVE;
    case ZWE_STALE_HANDLE: return ZSE_STALE_HANDLE;
    case ZWE_CAPACITY: return ZSE_CAPACITY;
    case ZWE_EMPTY: return ZSE_EMPTY;
    case ZWE_INVALID_TRANSFORM: return ZSE_INVALID_TRANSFORM;
    case ZWE_OVERFLOW: return ZSE_OVERFLOW;
    case ZWE_NO_UNDO: return ZSE_NO_UNDO;
    case ZWE_NO_REDO: return ZSE_NO_REDO;
    default: return ZSE_INVALID_STATE;
    }
}

zse_status zse_status_from_zcrdt(zcrdt_status status)
{
    switch (status) {
    case ZCRDT_OK: return ZSE_OK;
    case ZCRDT_DRIFT: return ZSE_DRIFT;
    case ZCRDT_OVERFLOW: return ZSE_OVERFLOW;
    case ZCRDT_FULL:
    case ZCRDT_BACKPRESSURE: return ZSE_CAPACITY;
    default: return ZSE_INVALID_ARGUMENT;
    }
}

static void digest_word(struct zcontract_digest *digest, uint64_t value)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < 8; ++i) bytes[i] = (uint8_t)(value >> (8 * i));
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

static void digest_double(struct zcontract_digest *digest, double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    digest_word(digest, bits);
}

uint64_t zse_entities_digest(const zse_entity *entities, size_t count)
{
    if (!entities && count) return 0;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (size_t i = 0; i < count; ++i) {
        const zse_entity *entity = &entities[i];
        if (!entity->live) continue;
        digest_word(&digest, entity->id);
        digest_word(&digest, entity->cell);
        digest_word(&digest, entity->property);
        digest_word(&digest, entity->lock_owner);
        digest_word(&digest, entity->locked);
        for (unsigned j = 0; j < 3; ++j)
            digest_double(&digest, entity->transform.position[j]);
        for (unsigned j = 0; j < 4; ++j)
            digest_double(&digest, entity->transform.quaternion[j]);
        for (unsigned j = 0; j < 3; ++j)
            digest_double(&digest, entity->transform.scale[j]);
    }
    return zcontract_digest_finish(&digest);
}

uint64_t zse_world_digest(const zse_replica *replica)
{
    return zse_runtime_ok(replica) ?
        zse_entities_digest(replica->storage.entities, replica->entity_slots) : 0;
}

const char *zse_status_string(zse_status status)
{
    static const char *const names[] = {
        "OK", "INVALID_ARGUMENT", "ACTIVE", "NOT_ACTIVE", "STALE_HANDLE",
        "NOT_FOUND", "CAPACITY", "EMPTY", "INVALID_TRANSFORM", "POLICY_REJECTED",
        "DRIFT", "OVERFLOW", "NO_UNDO", "NO_REDO", "INVALID_STATE"
    };
    return (unsigned)status < sizeof names / sizeof names[0] ? names[status] : "UNKNOWN";
}
