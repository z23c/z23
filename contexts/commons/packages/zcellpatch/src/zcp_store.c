/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcp_internal.h"

#include <string.h>

enum { ZCP_D_BANK = 1, ZCP_D_LENGTH = 2, ZCP_D_DIGEST = 3, ZCP_D_ENCODING = 4 };

typedef struct zcp_descriptor {
    unsigned slot;
    unsigned bank;
    size_t length;
} zcp_descriptor;

static bool upgrade_v1(zpers_record *record)
{
    if (zpers_get(record, ZCP_D_ENCODING)) return false;
    return zpers_put(record, (zpers_field){.key = ZCP_D_ENCODING,
                     .type = ZPERS_U64, .u64 = ZCP_OVERLAY_VERSION});
}

void zcp_migrator_init(zpers_migrator *migrator)
{
    if (!migrator) return;
    *migrator = (zpers_migrator){0};
    (void)zpers_register(migrator,
                        (zpers_step){1, ZCP_SCHEMA_VERSION, upgrade_v1});
}

static bool storage_empty(const zcp_storage *storage)
{
    const uint8_t *bytes = (const uint8_t *)&storage->descriptor;
    for (size_t i = 0; i < sizeof storage->descriptor; ++i) {
        if (bytes[i]) return false;
    }
    return true;
}

static bool u64_field(const zpers_record *record, uint32_t key, uint64_t *value)
{
    const zpers_field *field = zpers_get(record, key);
    if (!field || field->type != ZPERS_U64) return false;
    *value = field->u64;
    return true;
}

static zcp_status migrate_descriptor(zpers_snapshot *snapshot)
{
    if (snapshot->schema_version == ZCP_SCHEMA_VERSION) return ZCP_OK;
    if (snapshot->schema_version > ZCP_SCHEMA_VERSION) return ZCP_ERR_UNSUPPORTED;
    zpers_migrator migrator;
    zcp_migrator_init(&migrator);
    return zpers_migrate(&migrator, &snapshot->record, snapshot->schema_version,
                         ZCP_SCHEMA_VERSION) ? ZCP_OK : ZCP_ERR_UNSUPPORTED;
}

static zcp_status zcp_read_descriptor(const zcp_storage *storage,
                                      const zpers_record *record, unsigned slot,
                                      zcp_descriptor *descriptor)
{
    uint64_t bank, length, encoding;
    const zpers_field *digest = zpers_get(record, ZCP_D_DIGEST);
    if (record->count != 4 ||
        !u64_field(record, ZCP_D_BANK, &bank) || bank > 1 ||
        !u64_field(record, ZCP_D_LENGTH, &length) ||
        length < ZCP_WIRE_HEADER + ZAG_HASH_LEN || length > ZCP_WIRE_BYTES ||
        !u64_field(record, ZCP_D_ENCODING, &encoding) ||
        encoding != ZCP_OVERLAY_VERSION || !digest || digest->type != ZPERS_BYTES ||
        digest->bytes.len != ZAG_HASH_LEN) return ZCP_ERR_CORRUPT;
    uint8_t actual[ZAG_HASH_LEN];
    if (zag_sha3_256(storage->payload[bank], length, actual) != ZAG_OK)
        return ZCP_ERR_ASSET;
    if (memcmp(actual, digest->bytes.data, ZAG_HASH_LEN)) return ZCP_ERR_CORRUPT;
    *descriptor = (zcp_descriptor){.slot = slot, .bank = (unsigned)bank,
                                    .length = (size_t)length};
    return ZCP_OK;
}

static uint64_t header_word(const uint8_t *bytes)
{
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i) value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}

static bool active_compatible(const zcp_overlay *o, const zcp_storage *storage,
                              const zcp_descriptor *descriptor)
{
    const uint8_t *bytes = storage->payload[descriptor->bank];
    if (descriptor->length < ZCP_WIRE_HEADER + ZAG_HASH_LEN ||
        memcmp(bytes, "ZCP1", 4)) return false;
    zcell_coord coord = {.x = (int64_t)header_word(bytes + 24),
                         .y = (int64_t)header_word(bytes + 32),
                         .z = (int64_t)header_word(bytes + 40)};
    return zcp_coord_equal(coord, o->coord) &&
           !memcmp(bytes + 48, o->base_hash, ZAG_HASH_LEN);
}

static bool read_slot(const zpers_slot *slot, unsigned index, zpers_snapshot *out)
{
    zpers_slot isolated = {0};
    memcpy(isolated.bank[0], slot->bank[index], ZPERS_BANK);
    return zpers_load(&isolated, out);
}

static zcp_status read_candidate(const zcp_storage *storage, zpers_snapshot *snapshot,
                                 unsigned slot, zcp_descriptor *descriptor)
{
    zcp_status status = migrate_descriptor(snapshot);
    if (status != ZCP_OK) return status;
    return zcp_read_descriptor(storage, &snapshot->record, slot, descriptor);
}

static zcp_status read_latest(const zcp_storage *storage, zcp_descriptor *descriptor)
{
    zpers_snapshot candidates[2] = {0};
    bool first = read_slot(&storage->descriptor, 0, &candidates[0]);
    bool second = read_slot(&storage->descriptor, 1, &candidates[1]);
    if (!first && !second) return ZCP_ERR_PERSIST;
    unsigned latest = candidates[1].generation > candidates[0].generation;
    if (!first) latest = 1;
    if (!second) latest = 0;
    zcp_status status = read_candidate(storage, &candidates[latest], latest, descriptor);
    if (status != ZCP_ERR_CORRUPT || !first || !second) return status;
    unsigned previous = latest ^ 1u;
    return read_candidate(storage, &candidates[previous], previous, descriptor);
}

static bool put_u64(zpers_record *record, uint32_t key, uint64_t value)
{
    return zpers_put(record, (zpers_field){.key = key, .type = ZPERS_U64, .u64 = value});
}

static bool write_descriptor(void *context, unsigned bank, size_t offset,
                              const uint8_t *bytes, size_t length)
{
    (void)bank;
    memcpy((uint8_t *)context + offset, bytes, length);
    return true;
}

static zcp_status publish(zcp_storage *storage, unsigned slot, unsigned bank,
                           size_t length)
{
    zpers_record record = {0};
    uint8_t digest[ZAG_HASH_LEN];
    if (zag_sha3_256(storage->payload[bank], length, digest) != ZAG_OK)
        return ZCP_ERR_ASSET;
    zpers_field field = {.key = ZCP_D_DIGEST, .type = ZPERS_BYTES};
    field.bytes.len = ZAG_HASH_LEN;
    memcpy(field.bytes.data, digest, ZAG_HASH_LEN);
    if (!put_u64(&record, ZCP_D_BANK, bank) ||
        !put_u64(&record, ZCP_D_LENGTH, length) || !zpers_put(&record, field) ||
        !put_u64(&record, ZCP_D_ENCODING, ZCP_OVERLAY_VERSION))
        return ZCP_ERR_PERSIST;
    /* Keep the latest generation for numbering. Direct marker-last writes to
     * the slot opposite the last verified payload, including after fallback. */
    zpers_slot staged = storage->descriptor;
    return zpers_commit(&staged, ZCP_SCHEMA_VERSION, &record, write_descriptor,
                        storage->descriptor.bank[slot]) ? ZCP_OK : ZCP_ERR_PERSIST;
}

static zcp_status save_overlay(const zcp_overlay *o, zcp_storage *storage)
{
    zcp_descriptor old;
    zcp_status status = read_latest(storage, &old);
    unsigned slot = 0, bank = 0;
    if (status == ZCP_OK) {
        if (!active_compatible(o, storage, &old)) return ZCP_ERR_STALE_BASE;
        slot = old.slot ^ 1u;
        bank = old.bank ^ 1u;
    } else if (!storage_empty(storage)) {
        return status;
    }
    size_t length = zcp_encode(o, storage->payload[bank], ZCP_WIRE_BYTES);
    if (!length) return ZCP_ERR_FULL;
    return publish(storage, slot, bank, length);
}

zcp_status zcp_flush(zcp_overlay *o, zcp_storage *storage)
{
    if (!zcp_overlay_valid(o) || !storage) return ZCP_ERR_ARG;
    const zcell_record *cell = zcell_find(o->cells, o->coord);
    if (!cell || cell->state < ZCELL_RESIDENT || cell->state > ZCELL_DORMANT)
        return ZCP_ERR_STATE;
    if (!o->dirty && !cell->dirty) return ZCP_OK;
    zcp_status status = save_overlay(o, storage);
    if (status != ZCP_OK) return status;
    status = zcp_from_cell(zcell_flush(o->cells, o->coord));
    if (status != ZCP_OK) return status;
    o->dirty = false;
    o->saved_digest = zcp_overlay_digest(o);
    return ZCP_OK;
}

zcp_status zcp_reload(zcp_overlay *o, zcp_patch *patches, size_t capacity,
                      zcell_world *cells, const zcp_base_cell *base,
                      zcp_storage *storage, uint64_t peer_id,
                      uint64_t max_drift_ms, uint64_t now_ms)
{
    if (!o || !patches || !storage || !cells || !base || !capacity ||
        capacity > ZCP_MAX_PATCHES) return ZCP_ERR_ARG;
    const zcell_record *cell = zcell_find(cells, base->coord);
    if (cell && cell->dirty) return ZCP_ERR_DIRTY;
    zcp_descriptor descriptor;
    zcp_status status = read_latest(storage, &descriptor);
    if (status != ZCP_OK) return status;
    zcp_patch decoded[ZCP_MAX_PATCHES];
    zcp_overlay next;
    status = zcp_overlay_init(&next, decoded, capacity, cells, base,
                              peer_id, max_drift_ms);
    if (status != ZCP_OK) return status;
    status = zcp_decode(&next, storage->payload[descriptor.bank],
                        descriptor.length, now_ms);
    if (status != ZCP_OK) return status;
    status = zcp_from_cell(zcell_flush(cells, base->coord));
    if (status != ZCP_OK) return status;
    memcpy(patches, decoded, next.count * sizeof *decoded);
    next.patches = patches;
    next.saved_digest = zcp_overlay_digest(&next);
    next.dirty = false;
    *o = next;
    return ZCP_OK;
}
