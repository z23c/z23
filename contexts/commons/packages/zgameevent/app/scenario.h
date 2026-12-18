/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGE_SCENARIO_H
#define ZGE_SCENARIO_H

#include "zgameevent/zgameevent.h"
#include "zscene/zscene.h"

#include <string.h>

enum { door_type = 1, trigger_type = 2, follow_type = 3, delayed_type = 4 };

struct scenario_storage {
    struct zge_bus bus;
    struct zge_event a[16], b[16];
    struct zge_subscription subscriptions[4];
};

struct scenario {
    struct scenario_storage fixture;
    zcontract_handle target;
    zcontract_handle one_shot;
    uint64_t order[16];
    uint64_t delayed_tick;
    size_t order_count;
    unsigned audio_calls, filtered_calls, one_shot_calls, delayed_calls;
    enum zcontract_err callback_error;
};

static struct zge_event make_event(uint32_t type, uint8_t priority,
                                   zcontract_handle source, zcontract_handle target,
                                   uint8_t value)
{
    struct zge_event result = {
        .event_type = type, .priority = priority, .source = source,
        .target = target, .payload_size = 1, .payload = {value}
    };
    return result;
}

static void audio(void *user, const struct zge_event *event)
{
    struct scenario *s = user;
    ++s->audio_calls;
    if (s->callback_error == ZCONTRACT_OK &&
        (event->event_type != door_type || event->payload_size != 1))
        s->callback_error = ZCONTRACT_CORRUPT;
}

static void logger(void *user, const struct zge_event *event)
{
    struct scenario *s = user;
    if (s->order_count == sizeof s->order / sizeof s->order[0]) {
        if (s->callback_error == ZCONTRACT_OK)
            s->callback_error = ZCONTRACT_CAPACITY;
        return;
    }
    s->order[s->order_count++] = event->seq;
    if (event->event_type == delayed_type) {
        ++s->delayed_calls;
        s->delayed_tick = event->tick;
    }
    if (event->event_type == door_type && event->priority == ZGE_HIGH) {
        struct zge_event follow = make_event(follow_type, ZGE_NORMAL,
                                             event->source, event->target, 90);
        enum zcontract_err err = zge_emit(&s->fixture.bus, &follow);
        if (s->callback_error == ZCONTRACT_OK)
            s->callback_error = err;
    }
}

static void filtered(void *user, const struct zge_event *event)
{
    struct scenario *s = user;
    if (event->target == s->target)
        ++s->filtered_calls;
    else if (s->callback_error == ZCONTRACT_OK)
        s->callback_error = ZCONTRACT_CORRUPT;
}

static void one_shot(void *user, const struct zge_event *event)
{
    struct scenario *s = user;
    (void)event;
    ++s->one_shot_calls;
    enum zcontract_err err = zge_unsubscribe(&s->fixture.bus, s->one_shot);
    if (s->callback_error == ZCONTRACT_OK)
        s->callback_error = err;
}

static int subscribe_all(struct scenario *s)
{
    zcontract_handle handle;
    if (zge_subscribe(&s->fixture.bus, UINT32_C(1) << door_type, 0, 0,
                      audio, s, &handle) != ZCONTRACT_OK)
        return 1;
    if (zge_subscribe(&s->fixture.bus, UINT32_MAX, 0, 0,
                      logger, s, &handle) != ZCONTRACT_OK)
        return 2;
    if (zge_subscribe(&s->fixture.bus, UINT32_MAX, 0, s->target,
                      filtered, s, &handle) != ZCONTRACT_OK)
        return 3;
    return zge_subscribe(&s->fixture.bus, UINT32_C(1) << trigger_type, 0, 0,
                         one_shot, s, &s->one_shot) == ZCONTRACT_OK ? 0 : 4;
}

static int post_initial(struct scenario *s, zcontract_handle source,
                        zcontract_handle other)
{
    const struct zge_event events[] = {
        make_event(door_type, ZGE_LOW, source, s->target, 10),
        make_event(trigger_type, ZGE_NORMAL, source, other, 20),
        make_event(door_type, ZGE_HIGH, source, s->target, 30),
        make_event(5, ZGE_CRITICAL, source, other, 40),
        make_event(door_type, ZGE_NORMAL, source, other, 50)
    };
    struct zge_event delayed = make_event(delayed_type, ZGE_NORMAL, source,
                                          s->target, 60);
    for (size_t i = 0; i < sizeof events / sizeof events[0]; ++i) {
        if (zge_emit(&s->fixture.bus, &events[i]) != ZCONTRACT_OK)
            return 10 + (int)i;
    }
    return zge_emit_at(&s->fixture.bus, 3, &delayed) == ZCONTRACT_OK ? 0 : 15;
}

static bool dispatch_step(struct scenario *s, uint64_t tick, uint64_t count,
                          unsigned delayed_calls)
{
    uint64_t dispatched;
    return zge_dispatch(&s->fixture.bus, tick, &dispatched) == ZCONTRACT_OK &&
           dispatched == count && s->delayed_calls == delayed_calls &&
           s->one_shot_calls == 1;
}

static int run_events(struct scenario *s, zcontract_handle source,
                      zcontract_handle other)
{
    int result = post_initial(s, source, other);
    if (result)
        return result;
    if (!dispatch_step(s, 0, 6, 0) || zge_pending_count(&s->fixture.bus) != 1)
        return 16;
    if (!dispatch_step(s, 1, 0, 0))
        return 17;
    struct zge_event trigger = make_event(trigger_type, ZGE_NORMAL, source, other, 70);
    if (zge_emit(&s->fixture.bus, &trigger) != ZCONTRACT_OK)
        return 18;
    if (!dispatch_step(s, 2, 1, 0))
        return 19;
    if (!dispatch_step(s, 3, 1, 1) || s->delayed_tick != 3)
        return 20;
    return 0;
}

static int check_scenario(struct scenario *s)
{
    static const uint64_t expected[] = {4, 3, 2, 5, 1, 7, 8, 6};
    if (s->order_count != sizeof expected / sizeof expected[0] ||
        memcmp(s->order, expected, sizeof expected) != 0)
        return 21;
    if (s->audio_calls != 3 || s->filtered_calls != 4 ||
        s->callback_error != ZCONTRACT_OK)
        return 22;
    if (zge_dispatched_count(&s->fixture.bus) != 8 ||
        zge_pending_count(&s->fixture.bus) != 0 ||
        zge_unsubscribe(&s->fixture.bus, s->one_shot) != ZCONTRACT_STALE_HANDLE)
        return 23;
    return 0;
}

static int run_scenario(uint64_t *digest)
{
    struct scenario s = {0};
    max_align_t scene_memory[64];
    struct zscene scene;
    size_t bytes = zscene_bytes_needed(2, 0, 0);
    if (!bytes || bytes > sizeof scene_memory ||
        !zscene_init(&scene, scene_memory, sizeof scene_memory, 2, 0, 0))
        return 1;
    zscene_node_t source = zscene_node_create(&scene, "source", ZSCENE_NODE_NULL);
    s.target = zscene_node_create(&scene, "target", ZSCENE_NODE_NULL);
    if (!source || !s.target)
        return 2;
    if (zge_init(&s.fixture.bus, s.fixture.a, s.fixture.b, 16,
                 s.fixture.subscriptions, 4, 2) != ZCONTRACT_OK)
        return 3;
    int result = subscribe_all(&s);
    if (!result)
        result = run_events(&s, source, zcontract_handle_pack(9, 1, 2));
    if (!result)
        result = check_scenario(&s);
    if (!result)
        *digest = zge_replay_digest(&s.fixture.bus);
    return result;
}

#endif
