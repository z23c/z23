/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static zweb_time end_of(const zweb_event *event)
{
    return event->window + (zweb_time)event->spec.duration;
}

/* Give the first remainder phases one extra tick. */
static zweb_time phase_offset(const zweb_event *event, uint32_t finished)
{
    zweb_time duration = (zweb_time)event->spec.duration;
    zweb_time extra = duration % event->spec.phases;
    return (duration / event->spec.phases) * finished + (finished < extra ? finished : extra);
}

uint32_t zweb_phase_at(const zweb_event *event, zweb_time now)
{
    zweb_time duration = (zweb_time)event->spec.duration;
    zweb_time base = duration / event->spec.phases;
    zweb_time extra = duration % event->spec.phases;
    zweb_time elapsed = now - event->window;
    zweb_time split = base * extra + extra;
    if (elapsed < split)
        return (uint32_t)(elapsed / (base + 1) + 1);
    return (uint32_t)(extra + (elapsed - split) / base + 1);
}

static void update_window(zweb_scheduler *world, zweb_event *event)
{
    zweb_time now = world->now, next;
    if (event->state == ZWEB_ACTIVE) {
        if (now >= end_of(event)) {
            event->state = ZWEB_COMPLETED;
            ++event->completions;
            zweb_record(world, event);
        } else {
            uint32_t phase = zweb_phase_at(event, now);
            if (phase != event->phase) {
                event->phase = phase;
                zweb_record(world, event);
            }
        }
    }
    if ((event->state == ZWEB_COMPLETED || event->state == ZWEB_EXPIRED) &&
        zweb_next_window(event, &next) && now >= next) {
        event->window = next;
        ++event->recurrence;
        event->phase = 0;
        event->state = ZWEB_SCHEDULED;
        zweb_record(world, event);
    }
    if (event->state == ZWEB_SCHEDULED && now >= end_of(event)) {
        event->state = ZWEB_EXPIRED;
        zweb_record(world, event);
    }
}

static bool eligible(const zweb_scheduler *world, const zweb_event *event)
{
    if (!event->handle || event->state != ZWEB_SCHEDULED || event->window > world->now)
        return false;
    if (event->spec.prerequisite) {
        const zweb_event *parent = zweb_lookup(world, event->spec.prerequisite);
        if (!parent || !parent->completions)
            return false;
    }
    return true;
}

bool zweb_blocked(const zweb_scheduler *world, const zweb_event *event)
{
    if (!event->spec.exclusive_group)
        return false;
    for (size_t i = 0; i < ZWEB_EVENTS; ++i) {
        const zweb_event *other = &world->events[i];
        if (other != event && other->state == ZWEB_ACTIVE &&
            other->spec.exclusive_group == event->spec.exclusive_group &&
            zweb_overlap(&other->spec, &event->spec))
            return true;
    }
    return false;
}

static zweb_event *next_activation(zweb_scheduler *world)
{
    zweb_event *best = NULL;
    for (size_t i = 0; i < ZWEB_EVENTS; ++i) {
        zweb_event *candidate = &world->events[i];
        if (eligible(world, candidate) && (!best || candidate->spec.priority > best->spec.priority) &&
            !zweb_blocked(world, candidate))
            best = candidate;
    }
    return best;
}

void zweb_settle(zweb_scheduler *world)
{
    for (size_t i = 0; i < ZWEB_EVENTS; ++i)
        if (world->events[i].handle)
            update_window(world, &world->events[i]);
    for (zweb_event *event = next_activation(world); event; event = next_activation(world)) {
        event->state = ZWEB_ACTIVE;
        event->phase = zweb_phase_at(event, world->now);
        zweb_record(world, event);
    }
}

static zweb_time next_boundary(const zweb_scheduler *world, zweb_time target)
{
    zweb_time next = target;
    for (size_t i = 0; i < ZWEB_EVENTS; ++i) {
        const zweb_event *event = &world->events[i];
        zweb_time due;
        if (!event->handle)
            continue;
        switch (event->state) {
        case ZWEB_SCHEDULED:
            due = event->window > world->now ? event->window : end_of(event);
            break;
        case ZWEB_ACTIVE:
            due = event->window + phase_offset(event, event->phase);
            break;
        default:
            if (!zweb_next_window(event, &due))
                continue;
            break;
        }
        if (due < next)
            next = due;
    }
    return next;
}

enum zcontract_err zweb_advance_to(zweb_scheduler *world, zweb_time target)
{
    if (!world)
        return ZCONTRACT_INVALID_ARG;
    if (target < world->now)
        return ZCONTRACT_OUT_OF_RANGE;
    zweb_settle(world);
    while (world->now < target) {
        world->now = next_boundary(world, target);
        zweb_settle(world);
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zweb_step(zweb_scheduler *world, zweb_time dt)
{
    if (!world)
        return ZCONTRACT_INVALID_ARG;
    if (dt > UINT64_MAX - world->now)
        return ZCONTRACT_OVERFLOW;
    return zweb_advance_to(world, world->now + dt);
}

enum zcontract_err zweb_fast_forward(zweb_scheduler *world, zweb_time target)
{
    return zweb_advance_to(world, target);
}
