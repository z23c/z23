/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

enum {
    SNAP_VERSION = 1, SNAP_MAGIC = 0x4245575a,
    SNAP_HEADER = 24, SNAP_EVENT = 128, SNAP_TRANSITION = 32,
    SNAP_BASE = SNAP_HEADER + ZWEB_EVENTS * SNAP_EVENT,
    MANIFEST_BANK = 1, MANIFEST_LENGTH, MANIFEST_DIGEST
};
static_assert(SNAP_BASE + ZWEB_LOG * SNAP_TRANSITION == ZWEB_BLOB_MAX);

static void put(uint8_t **cursor, uint64_t value, unsigned width)
{
    for (unsigned i = 0; i < width; ++i)
        *(*cursor)++ = (uint8_t)(value >> (i * 8));
}

static uint64_t take(const uint8_t **cursor, unsigned width)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i)
        value |= (uint64_t)*(*cursor)++ << (i * 8);
    return value;
}

static int64_t signed_coord(uint64_t bits)
{
    if (bits <= INT64_MAX)
        return (int64_t)bits;
    return -1 - (int64_t)(UINT64_MAX - bits);
}

static bool zero_bytes(const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        if (bytes[i])
            return false;
    return true;
}

static void event_write(uint8_t **cursor, uint32_t generation, const zweb_event *e)
{
    put(cursor, generation, 4);
    if (!e->handle) {
        memset(*cursor, 0, SNAP_EVENT - 4);
        *cursor += SNAP_EVENT - 4;
        return;
    }
    put(cursor, e->handle, 8);
    put(cursor, (uint64_t)e->spec.center.x, 8);
    put(cursor, (uint64_t)e->spec.center.y, 8);
    put(cursor, (uint64_t)e->spec.center.z, 8);
    put(cursor, e->spec.radius, 8);
    put(cursor, e->spec.start, 8);
    put(cursor, e->spec.period, 8);
    put(cursor, (uint64_t)e->spec.duration, 8);
    put(cursor, e->spec.prerequisite, 8);
    put(cursor, e->spec.priority, 4);
    put(cursor, e->spec.exclusive_group, 4);
    put(cursor, e->spec.phases, 4);
    put(cursor, (uint32_t)e->spec.archetype, 4);
    put(cursor, (uint32_t)e->spec.scope, 4);
    put(cursor, e->window, 8);
    put(cursor, e->recurrence, 8);
    put(cursor, e->completions, 8);
    put(cursor, e->phase, 4);
    put(cursor, (uint32_t)e->state, 4);
}

static bool event_read(const uint8_t **cursor, uint32_t *generation, zweb_event *e)
{
    *generation = (uint32_t)take(cursor, 4);
    e->handle = take(cursor, 8);
    if (!e->handle) {
        bool empty = zero_bytes(*cursor, SNAP_EVENT - 12);
        *cursor += SNAP_EVENT - 12;
        return empty;
    }
    e->spec.center.x = signed_coord(take(cursor, 8));
    e->spec.center.y = signed_coord(take(cursor, 8));
    e->spec.center.z = signed_coord(take(cursor, 8));
    e->spec.radius = take(cursor, 8);
    e->spec.start = take(cursor, 8);
    e->spec.period = take(cursor, 8);
    uint64_t duration = take(cursor, 8);
    e->spec.duration = (double)duration;
    e->spec.prerequisite = take(cursor, 8);
    e->spec.priority = (uint32_t)take(cursor, 4);
    e->spec.exclusive_group = (uint32_t)take(cursor, 4);
    e->spec.phases = (uint32_t)take(cursor, 4);
    uint64_t archetype = take(cursor, 4);
    uint64_t scope = take(cursor, 4);
    e->window = take(cursor, 8);
    e->recurrence = take(cursor, 8);
    e->completions = take(cursor, 8);
    e->phase = (uint32_t)take(cursor, 4);
    uint64_t state = take(cursor, 4);
    if (archetype >= ZWEB_ARCHETYPES || scope > ZWEB_GLOBAL || state > ZWEB_EXPIRED)
        return false;
    e->spec.archetype = (zweb_archetype)archetype;
    e->spec.scope = (zweb_scope)scope;
    e->state = (zweb_state)state;
    return e->spec.duration < 0x1p64 && (uint64_t)e->spec.duration == duration;
}

static void transition_write(uint8_t **cursor, const zweb_transition *t)
{
    put(cursor, t->at, 8);
    put(cursor, t->handle, 8);
    put(cursor, t->recurrence, 8);
    put(cursor, t->phase, 4);
    put(cursor, (uint32_t)t->state, 4);
}

static bool transition_read(const uint8_t **cursor, zweb_transition *t)
{
    t->at = take(cursor, 8);
    t->handle = take(cursor, 8);
    t->recurrence = take(cursor, 8);
    t->phase = (uint32_t)take(cursor, 4);
    uint64_t state = take(cursor, 4);
    if (state > ZWEB_EXPIRED)
        return false;
    t->state = (zweb_state)state;
    return true;
}

static bool valid_window(const zweb_event *e)
{
    if (!e->spec.period)
        return e->recurrence == 0 && e->window == e->spec.start;
    if (e->window < e->spec.start)
        return false;
    zweb_time elapsed = e->window - e->spec.start;
    return elapsed % e->spec.period == 0 && elapsed / e->spec.period == e->recurrence;
}

static bool valid_position(const zweb_scheduler *world, const zweb_event *e)
{
    zweb_time duration = (zweb_time)e->spec.duration;
    if (e->window > UINT64_MAX - duration)
        return false;
    zweb_time end = e->window + duration;
    switch (e->state) {
    case ZWEB_SCHEDULED:
        return world->now < end;
    case ZWEB_ACTIVE:
        return e->window <= world->now && world->now < end &&
               e->phase == zweb_phase_at(e, world->now);
    case ZWEB_COMPLETED:
    case ZWEB_EXPIRED: {
        zweb_time next;
        return world->now >= end && (!zweb_next_window(e, &next) || world->now < next);
    }
    case ZWEB_CANCELLED:
        return true;
    }
    return false;
}

static bool valid_progress(const zweb_scheduler *world, const zweb_event *e)
{
    if ((unsigned)e->state > ZWEB_EXPIRED || e->phase > e->spec.phases)
        return false;
    if ((e->state == ZWEB_SCHEDULED || e->state == ZWEB_EXPIRED) && e->phase)
        return false;
    if (!valid_position(world, e))
        return false;
    if (e->state == ZWEB_COMPLETED && (e->phase != e->spec.phases || !e->completions))
        return false;
    return e->completions <= e->recurrence ||
           ((e->state == ZWEB_COMPLETED || e->state == ZWEB_CANCELLED) &&
            e->phase == e->spec.phases && e->completions - e->recurrence == 1);
}

static bool valid_event(const zweb_scheduler *world, size_t index)
{
    const zweb_event *e = &world->events[index];
    uint32_t generation = world->generation[index];
    if (generation > ZCONTRACT_GENERATION_MAX)
        return false;
    if (!e->handle)
        return true;
    return e->handle == zcontract_handle_pack((uint32_t)index, generation, ZWEB_HANDLE_TAG) &&
           zweb_valid_spec(&e->spec) && valid_window(e) && valid_progress(world, e) &&
           zweb_valid_chain(world, e->handle, e->spec.prerequisite);
}

static bool valid_dependencies(const zweb_scheduler *world, const zweb_event *e)
{
    if (e->state == ZWEB_ACTIVE && zweb_blocked(world, e))
        return false;
    if (!e->spec.prerequisite || (!e->phase && !e->completions))
        return true;
    const zweb_event *parent = zweb_lookup(world, e->spec.prerequisite);
    return parent && parent->completions > 0;
}

static bool valid_transition(const zweb_scheduler *world, const zweb_transition *t,
                             zweb_time previous)
{
    struct zcontract_parts h = zcontract_handle_unpack(t->handle);
    if (h.type_tag != ZWEB_HANDLE_TAG || !h.generation || h.index >= ZWEB_EVENTS ||
        t->at < previous || t->at > world->now || (unsigned)t->state > ZWEB_EXPIRED)
        return false;
    uint32_t generation = world->generation[h.index];
    if (!generation || h.generation < generation)
        return true;
    const zweb_event *e = &world->events[h.index];
    return e->handle == t->handle && t->recurrence <= e->recurrence &&
           t->phase <= e->spec.phases;
}

static size_t log_start(const zweb_scheduler *world)
{
    return (world->log_next + ZWEB_LOG - world->log_count) % ZWEB_LOG;
}

static bool valid_snapshot(const zweb_scheduler *world)
{
    if (world->log_count > ZWEB_LOG || world->log_next >= ZWEB_LOG)
        return false;
    for (size_t i = 0; i < ZWEB_EVENTS; ++i)
        if (!valid_event(world, i) || !valid_dependencies(world, &world->events[i]))
            return false;
    zweb_time previous = 0;
    size_t start = log_start(world);
    for (size_t i = 0; i < world->log_count; ++i) {
        const zweb_transition *t = &world->log[(start + i) % ZWEB_LOG];
        if (!valid_transition(world, t, previous))
            return false;
        previous = t->at;
    }
    return true;
}

static size_t snapshot_write(const zweb_scheduler *world, uint8_t *blob)
{
    uint8_t *cursor = blob;
    put(&cursor, SNAP_MAGIC, 4);
    put(&cursor, SNAP_VERSION, 4);
    put(&cursor, world->now, 8);
    put(&cursor, world->log_count, 4);
    put(&cursor, 0, 4);
    for (size_t i = 0; i < ZWEB_EVENTS; ++i)
        event_write(&cursor, world->generation[i], &world->events[i]);
    size_t start = log_start(world);
    for (size_t i = 0; i < world->log_count; ++i)
        transition_write(&cursor, &world->log[(start + i) % ZWEB_LOG]);
    return (size_t)(cursor - blob);
}

static bool snapshot_read(zweb_scheduler *staged, const uint8_t *blob, size_t len)
{
    const uint8_t *cursor = blob;
    if (len < SNAP_BASE || take(&cursor, 4) != SNAP_MAGIC || take(&cursor, 4) != SNAP_VERSION)
        return false;
    staged->now = take(&cursor, 8);
    uint64_t count = take(&cursor, 4);
    if (take(&cursor, 4) || count > ZWEB_LOG || len != SNAP_BASE + count * SNAP_TRANSITION)
        return false;
    for (size_t i = 0; i < ZWEB_EVENTS; ++i)
        if (!event_read(&cursor, &staged->generation[i], &staged->events[i]))
            return false;
    for (size_t i = 0; i < count; ++i)
        if (!transition_read(&cursor, &staged->log[i]))
            return false;
    staged->log_count = (size_t)count;
    staged->log_next = (size_t)count % ZWEB_LOG;
    return valid_snapshot(staged);
}

static uint64_t snapshot_digest(const uint8_t *blob, size_t len)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    zcontract_digest_update(&digest, blob, len);
    return zcontract_digest_finish(&digest);
}

static bool manifest_field(const zpers_record *record, uint32_t key, uint64_t *out)
{
    const zpers_field *field = zpers_get(record, key);
    if (!field || field->type != ZPERS_U64)
        return false;
    *out = field->u64;
    return true;
}

static bool manifest_read(const zpers_snapshot *manifest, uint64_t *bank,
                          uint64_t *length, uint64_t *digest)
{
    return manifest->record.count == 3 &&
           manifest_field(&manifest->record, MANIFEST_BANK, bank) && *bank <= 1 &&
           *bank == (manifest->generation - 1) % 2 &&
           manifest_field(&manifest->record, MANIFEST_LENGTH, length) &&
           *length >= SNAP_BASE && *length <= ZWEB_BLOB_MAX &&
           manifest_field(&manifest->record, MANIFEST_DIGEST, digest);
}

static bool manifest_write(zpers_record *record, unsigned bank, size_t len, uint64_t digest)
{
    return zpers_put(record, (zpers_field){.key = MANIFEST_BANK, .type = ZPERS_U64, .u64 = bank}) &&
           zpers_put(record, (zpers_field){.key = MANIFEST_LENGTH, .type = ZPERS_U64, .u64 = len}) &&
           zpers_put(record, (zpers_field){.key = MANIFEST_DIGEST, .type = ZPERS_U64, .u64 = digest});
}

static bool read_committed(const zweb_store *store, const zpers_snapshot *manifest,
                           zweb_scheduler *staged, uint64_t *bank)
{
    uint64_t length, digest;
    return manifest_read(manifest, bank, &length, &digest) &&
           snapshot_digest(store->blob[*bank], (size_t)length) == digest &&
           snapshot_read(staged, store->blob[*bank], (size_t)length);
}

enum zcontract_err zweb_save(const zweb_scheduler *world, zweb_store *store,
                            zpers_write write, void *context)
{
    if (!world || !store)
        return ZCONTRACT_INVALID_ARG;
    if (!valid_snapshot(world))
        return ZCONTRACT_CORRUPT;
    zpers_snapshot current;
    unsigned bank = 0;
    if (zpers_load(&store->manifest, &current)) {
        uint64_t active;
        zweb_scheduler staged = {0};
        if (current.schema_version != SNAP_VERSION)
            return ZCONTRACT_UNSUPPORTED;
        if (current.generation == UINT64_MAX)
            return ZCONTRACT_OVERFLOW;
        if (!read_committed(store, &current, &staged, &active))
            return ZCONTRACT_CORRUPT;
        bank = (unsigned)active ^ 1u;
    }
    uint8_t blob[ZWEB_BLOB_MAX];
    size_t len = snapshot_write(world, blob);
    zpers_record record = {0};
    if (!manifest_write(&record, bank, len, snapshot_digest(blob, len)))
        return ZCONTRACT_CORRUPT;
    /* Until the manifest commit succeeds, the selected snapshot stays intact. */
    if (write && !write(context, bank + 2, 0, blob, len))
        return ZCONTRACT_DEVICE_LOST;
    memcpy(store->blob[bank], blob, len);
    if (!zpers_commit(&store->manifest, SNAP_VERSION, &record, write, context))
        return ZCONTRACT_DEVICE_LOST;
    return ZCONTRACT_OK;
}

enum zcontract_err zweb_load(zweb_scheduler *world, const zweb_store *store)
{
    if (!world || !store)
        return ZCONTRACT_INVALID_ARG;
    zpers_snapshot current;
    if (!zpers_load(&store->manifest, &current))
        return ZCONTRACT_NOT_FOUND;
    if (current.schema_version != SNAP_VERSION)
        return ZCONTRACT_UNSUPPORTED;
    uint64_t bank;
    zweb_scheduler staged = {0};
    if (!read_committed(store, &current, &staged, &bank))
        return ZCONTRACT_CORRUPT;
    *world = staged;
    return ZCONTRACT_OK;
}

enum zcontract_err zweb_digest(const zweb_scheduler *world, uint64_t *out)
{
    if (!world || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!valid_snapshot(world))
        return ZCONTRACT_CORRUPT;
    uint8_t blob[ZWEB_BLOB_MAX];
    size_t len = snapshot_write(world, blob);
    *out = snapshot_digest(blob, len);
    return ZCONTRACT_OK;
}
