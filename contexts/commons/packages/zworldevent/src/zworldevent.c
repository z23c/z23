/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zweb_valid_spec(const zweb_spec *spec)
{
    if (spec->archetype < ZWEB_WEATHER_SHIFT || spec->archetype >= ZWEB_ARCHETYPES ||
        spec->scope < ZWEB_LOCAL || spec->scope > ZWEB_GLOBAL ||
        (spec->scope == ZWEB_LOCAL && spec->radius) ||
        !(spec->duration >= 1.0 && spec->duration < 0x1p64))
        return false;
    zweb_time duration = (zweb_time)spec->duration;
    return (double)duration == spec->duration && spec->phases && spec->phases <= duration &&
           (!spec->period || spec->period >= duration) && duration <= UINT64_MAX - spec->start;
}

const zweb_event *zweb_lookup(const zweb_scheduler *world, zcontract_handle handle)
{
    if (!zcontract_handle_is_valid(handle))
        return NULL;
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    if (parts.index >= ZWEB_EVENTS || world->events[parts.index].handle != handle)
        return NULL;
    return &world->events[parts.index];
}

bool zweb_valid_chain(const zweb_scheduler *world, zcontract_handle event,
                      zcontract_handle prerequisite)
{
    for (size_t i = 0; prerequisite && i < ZWEB_EVENTS; ++i) {
        const zweb_event *parent = zweb_lookup(world, prerequisite);
        if (!parent || prerequisite == event)
            return false;
        prerequisite = parent->spec.prerequisite;
    }
    return prerequisite == 0;
}

enum zcontract_err zweb_init(zweb_scheduler *world, zweb_time now)
{
    if (!world)
        return ZCONTRACT_INVALID_ARG;
    *world = (zweb_scheduler){.now = now};
    for (size_t i = 0; i < ZWEB_EVENTS; ++i)
        world->generation[i] = 1;
    return ZCONTRACT_OK;
}

enum zcontract_err zweb_schedule(zweb_scheduler *world, const zweb_spec *spec,
                                 zcontract_handle *handle)
{
    if (!world || !spec || !handle || !zweb_valid_spec(spec))
        return ZCONTRACT_INVALID_ARG;
    if (spec->start < world->now)
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zweb_valid_chain(world, 0, spec->prerequisite))
        return ZCONTRACT_STALE_HANDLE;
    for (uint32_t i = 0; i < ZWEB_EVENTS; ++i) {
        if (world->events[i].handle || !world->generation[i])
            continue;
        zcontract_handle id = zcontract_handle_pack(i, world->generation[i], ZWEB_HANDLE_TAG);
        world->events[i] = (zweb_event){
            .spec = *spec, .handle = id, .window = spec->start, .state = ZWEB_SCHEDULED
        };
        *handle = id;
        return ZCONTRACT_OK;
    }
    return ZCONTRACT_CAPACITY;
}

enum zcontract_err zweb_set_prerequisite(zweb_scheduler *world,
                                        zcontract_handle event, zcontract_handle prerequisite)
{
    if (!world)
        return ZCONTRACT_INVALID_ARG;
    const zweb_event *entry = zweb_lookup(world, event);
    if (!entry || (prerequisite && !zweb_lookup(world, prerequisite)))
        return ZCONTRACT_STALE_HANDLE;
    if (entry->state != ZWEB_SCHEDULED || entry->recurrence || world->now > entry->window)
        return ZCONTRACT_DENIED;
    if (!zweb_valid_chain(world, event, prerequisite))
        return ZCONTRACT_INVALID_ARG;
    world->events[zcontract_handle_unpack(event).index].spec.prerequisite = prerequisite;
    zweb_settle(world);
    return ZCONTRACT_OK;
}

void zweb_record(zweb_scheduler *world, const zweb_event *event)
{
    world->log[world->log_next] = (zweb_transition){
        .at = world->now, .handle = event->handle, .recurrence = event->recurrence,
        .phase = event->phase, .state = event->state
    };
    world->log_next = (world->log_next + 1) % ZWEB_LOG;
    if (world->log_count < ZWEB_LOG)
        ++world->log_count;
}

bool zweb_next_window(const zweb_event *event, zweb_time *next)
{
    uint64_t period = event->spec.period;
    uint64_t remaining = UINT64_MAX - event->window - (zweb_time)event->spec.duration;
    if (!period || period > remaining || event->state == ZWEB_CANCELLED)
        return false;
    *next = event->window + period;
    return true;
}

static bool upcoming(const zweb_event *event)
{
    zweb_time next;
    return event->state == ZWEB_SCHEDULED || zweb_next_window(event, &next);
}

enum zcontract_err zweb_cancel(zweb_scheduler *world, zcontract_handle event)
{
    if (!world)
        return ZCONTRACT_INVALID_ARG;
    const zweb_event *entry = zweb_lookup(world, event);
    if (!entry)
        return ZCONTRACT_STALE_HANDLE;
    if (entry->state != ZWEB_ACTIVE && !upcoming(entry))
        return ZCONTRACT_DENIED;
    zweb_event *slot = &world->events[zcontract_handle_unpack(event).index];
    slot->state = ZWEB_CANCELLED;
    zweb_record(world, slot);
    zweb_settle(world);
    return ZCONTRACT_OK;
}

enum zcontract_err zweb_remove(zweb_scheduler *world, zcontract_handle event)
{
    if (!world)
        return ZCONTRACT_INVALID_ARG;
    const zweb_event *entry = zweb_lookup(world, event);
    if (!entry)
        return ZCONTRACT_STALE_HANDLE;
    if (entry->state == ZWEB_ACTIVE || upcoming(entry))
        return ZCONTRACT_DENIED;
    for (size_t i = 0; i < ZWEB_EVENTS; ++i)
        if (world->events[i].spec.prerequisite == event)
            return ZCONTRACT_DENIED;
    uint32_t i = zcontract_handle_unpack(event).index;
    world->generation[i] = zcontract_handle_must_retire(event) ? 0 : world->generation[i] + 1;
    world->events[i] = (zweb_event){0};
    return ZCONTRACT_OK;
}

enum zcontract_err zweb_get(const zweb_scheduler *world, zcontract_handle handle, zweb_event *out)
{
    if (!world || !out)
        return ZCONTRACT_INVALID_ARG;
    const zweb_event *entry = zweb_lookup(world, handle);
    if (!entry)
        return ZCONTRACT_STALE_HANDLE;
    *out = *entry;
    return ZCONTRACT_OK;
}

static bool axis_overlap(int64_t a, int64_t b, uint64_t a_radius, uint64_t b_radius)
{
    uint64_t distance = a >= b ? (uint64_t)a - (uint64_t)b : (uint64_t)b - (uint64_t)a;
    return distance <= a_radius || distance - a_radius <= b_radius;
}

bool zweb_overlap(const zweb_spec *a, const zweb_spec *b)
{
    return a->scope == ZWEB_GLOBAL || b->scope == ZWEB_GLOBAL ||
           (axis_overlap(a->center.x, b->center.x, a->radius, b->radius) &&
            axis_overlap(a->center.y, b->center.y, a->radius, b->radius) &&
            axis_overlap(a->center.z, b->center.z, a->radius, b->radius));
}

enum zcontract_err zweb_query(const zweb_scheduler *world, zcell_coord center, uint64_t radius,
                              zweb_event *out, size_t capacity, size_t *count)
{
    if (!world || !count || (!out && capacity))
        return ZCONTRACT_INVALID_ARG;
    zweb_spec area = {.center = center, .radius = radius, .scope = ZWEB_REGIONAL};
    size_t found = 0;
    for (size_t i = 0; i < ZWEB_EVENTS; ++i) {
        const zweb_event *event = &world->events[i];
        if (!event->handle || (event->state != ZWEB_ACTIVE && !upcoming(event)) ||
            !zweb_overlap(&area, &event->spec))
            continue;
        if (found < capacity)
            out[found] = *event;
        ++found;
    }
    *count = found;
    return ZCONTRACT_OK;
}

enum zcontract_err zweb_read_log(const zweb_scheduler *world, zweb_transition *out,
                                 size_t capacity, size_t *count)
{
    if (!world || !count || (!out && capacity))
        return ZCONTRACT_INVALID_ARG;
    size_t copied = capacity < world->log_count ? capacity : world->log_count;
    size_t first = (world->log_next + ZWEB_LOG - copied) % ZWEB_LOG;
    for (size_t i = 0; i < copied; ++i)
        out[i] = world->log[(first + i) % ZWEB_LOG];
    *count = world->log_count;
    return ZCONTRACT_OK;
}
