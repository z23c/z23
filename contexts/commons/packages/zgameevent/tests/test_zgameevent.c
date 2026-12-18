/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { cap = 16, sub_cap = 8 };
#define ZGE_GOLDEN UINT64_C(0x9f4afc92fe20d7fa)

struct fixture {
    struct zge_bus bus;
    struct zge_event a[cap], b[cap];
    struct zge_subscription subscriptions[sub_cap];
};

static void init_fixture(struct fixture *f, size_t events, size_t subscriptions,
                         uint32_t depth)
{
    assert(zge_init(&f->bus, f->a, f->b, events, f->subscriptions,
                    subscriptions, depth) == ZCONTRACT_OK);
}

struct runaway {
    struct fixture f;
    unsigned calls;
    enum zcontract_err last_emit;
};

static void runaway_handler(void *user, const struct zge_event *e)
{
    struct runaway *r = user;
    size_t pending = zge_pending_count(&r->f.bus);
    uint64_t next_seq = r->f.bus.next_seq;
    ++r->calls;
    enum zcontract_err err = zge_emit(&r->f.bus, e);
    if (r->last_emit == ZCONTRACT_OK)
        r->last_emit = err;
    if (err == ZCONTRACT_DENIED) {
        assert(zge_pending_count(&r->f.bus) == pending);
        assert(r->f.bus.next_seq == next_seq);
    }
}

static void test_cascade_guard(uint32_t depth)
{
    struct runaway r = {0};
    zcontract_handle h;
    uint64_t n;
    init_fixture(&r.f, 4, 2, depth);
    assert(zge_subscribe(&r.f.bus, 1, 0, 0, runaway_handler, &r, &h) == ZCONTRACT_OK);
    assert(zge_emit(&r.f.bus, &((struct zge_event){
        .event_type = 0, .priority = ZGE_NORMAL
    })) == ZCONTRACT_OK);
    assert(zge_dispatch(&r.f.bus, 0, &n) == ZCONTRACT_OK);
    assert(n == depth + 1 && r.calls == n && r.last_emit == ZCONTRACT_DENIED);
    assert(zge_pending_count(&r.f.bus) == 0);
    assert(r.f.bus.next_seq == n + 1);
    assert(zge_dispatch(&r.f.bus, 1, &n) == ZCONTRACT_OK && n == 0);
}

static void assert_event(const struct zge_event *actual,
                         const struct zge_event *expected)
{
    assert(actual->event_type == expected->event_type);
    assert(actual->priority == expected->priority);
    assert(actual->tick == expected->tick);
    assert(actual->seq == expected->seq);
    assert(actual->source == expected->source);
    assert(actual->target == expected->target);
    assert(actual->payload_size == expected->payload_size);
    assert(memcmp(actual->payload, expected->payload, sizeof actual->payload) == 0);
}

static void assert_small_state(const struct fixture *f,
                               const struct zge_bus *before_bus,
                               const struct zge_event *before_events)
{
    const struct zge_bus *bus = &f->bus;
    for (size_t i = 0; i < 2; ++i) {
        assert(bus->queues[i] == before_bus->queues[i]);
        assert(bus->queue_count[i] == before_bus->queue_count[i]);
        assert_event(&f->a[i], &before_events[i]);
    }
    assert(bus->queue_capacity == before_bus->queue_capacity);
    assert(bus->subscriptions == before_bus->subscriptions);
    assert(bus->subscription_capacity == before_bus->subscription_capacity);
    assert(bus->tick == before_bus->tick);
    assert(bus->next_seq == before_bus->next_seq);
    assert(bus->dispatched_count == before_bus->dispatched_count);
    assert(bus->replay.value == before_bus->replay.value);
    assert(bus->subscription_generation == before_bus->subscription_generation);
    assert(bus->max_cascade_depth == before_bus->max_cascade_depth);
    assert(bus->cascade_depth == before_bus->cascade_depth);
    assert(bus->active == before_bus->active);
    assert(bus->magic == before_bus->magic);
    assert(bus->dispatching == before_bus->dispatching);
}

static void test_fail_closed(void)
{
    struct fixture f = {0};
    struct zge_bus before_bus;
    struct zge_event before_events[2];
    struct zge_event e = {.event_type = 0, .priority = ZGE_NORMAL};
    zcontract_handle first, second, sentinel = UINT64_C(0xabcdef);
    uint64_t n;
    init_fixture(&f, 2, 2, 1);
    assert(zge_subscribe(&f.bus, 1, 0, 0, runaway_handler, NULL, &first) == ZCONTRACT_OK);
    assert(zge_unsubscribe(&f.bus, first) == ZCONTRACT_OK);
    assert(zge_unsubscribe(&f.bus, first) == ZCONTRACT_STALE_HANDLE);
    assert(zge_subscribe(&f.bus, 1, 0, 0, runaway_handler, NULL, &second) == ZCONTRACT_OK);
    assert(second != first && zge_unsubscribe(&f.bus, first) == ZCONTRACT_STALE_HANDLE);
    struct zcontract_parts parts = zcontract_handle_unpack(second);
    zcontract_handle wrong_tag = zcontract_handle_pack(parts.index, parts.generation,
                                                        (uint8_t)(parts.type_tag ^ 1u));
    assert(zge_unsubscribe(&f.bus, 0) == ZCONTRACT_STALE_HANDLE);
    assert(zge_unsubscribe(&f.bus, wrong_tag) == ZCONTRACT_STALE_HANDLE);
    assert(zge_subscribe(&f.bus, 2, 0, 0, runaway_handler, NULL, &first) == ZCONTRACT_OK);
    assert(zge_subscribe(&f.bus, 4, 0, 0, runaway_handler, NULL,
                         &sentinel) == ZCONTRACT_CAPACITY);
    assert(sentinel == UINT64_C(0xabcdef));
    assert(zge_emit(&f.bus, &e) == ZCONTRACT_OK);
    assert(zge_emit(&f.bus, &e) == ZCONTRACT_OK);
    before_bus = f.bus;
    before_events[0] = f.a[0];
    before_events[1] = f.a[1];
    assert(zge_emit(&f.bus, &e) == ZCONTRACT_CAPACITY);
    assert_small_state(&f, &before_bus, before_events);
    e.payload_size = ZGE_PAYLOAD_MAX + 1;
    assert(zge_emit(&f.bus, &e) == ZCONTRACT_OUT_OF_RANGE);
    assert_small_state(&f, &before_bus, before_events);
    e.payload_size = 0;
    assert(zge_emit(&f.bus, &f.a[0]) == ZCONTRACT_INVALID_ARG);
    assert_small_state(&f, &before_bus, before_events);
    assert(zge_emit_at(&f.bus, 0, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zge_dispatch(NULL, 0, &n) == ZCONTRACT_INVALID_ARG);
    assert(zge_dispatch(&f.bus, 0, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zge_dispatch(&f.bus, 0, (uint64_t *)&f.bus) == ZCONTRACT_INVALID_ARG);
    assert_small_state(&f, &before_bus, before_events);
}

static void test_event_bounds(void)
{
    struct fixture f = {0};
    struct zge_event e = {.event_type = ZGE_EVENT_TYPE_MAX, .priority = ZGE_CRITICAL};
    uint64_t n;
    init_fixture(&f, 2, 2, 1);
    assert(zge_dispatch(&f.bus, 2, &n) == ZCONTRACT_OK && n == 0);
    assert(zge_emit_at(&f.bus, 1, &e) == ZCONTRACT_OUT_OF_RANGE);
    n = 44;
    assert(zge_dispatch(&f.bus, 1, &n) == ZCONTRACT_OUT_OF_RANGE);
    assert(n == 44 && zge_tick(&f.bus) == 2);
    ++e.event_type;
    assert(zge_emit(&f.bus, &e) == ZCONTRACT_OUT_OF_RANGE);
    --e.event_type;
    ++e.priority;
    assert(zge_emit(&f.bus, &e) == ZCONTRACT_OUT_OF_RANGE);
    assert(zge_pending_count(&f.bus) == 0 && f.bus.next_seq == 1);
    --e.priority;
    assert(zge_emit_at(&f.bus, 2, &e) == ZCONTRACT_OK);
    assert(zge_dispatch(&f.bus, 2, &n) == ZCONTRACT_OK && n == 1);
}

static void reentrant_handler(void *user, const struct zge_event *e)
{
    struct fixture *f = user;
    uint64_t tick = zge_tick(&f->bus);
    uint64_t n = 44;
    (void)e;
    assert(zge_dispatch(&f->bus, tick + 1, &n) == ZCONTRACT_DENIED);
    assert(n == 44 && zge_tick(&f->bus) == tick);
    assert(zge_init(&f->bus, f->a, f->b, cap, f->subscriptions,
                    sub_cap, 0) == ZCONTRACT_DENIED);
}

static void test_reentrant(void)
{
    struct fixture f = {0};
    struct zge_event e = {0};
    zcontract_handle h;
    uint64_t n;
    init_fixture(&f, cap, sub_cap, 1);
    assert(zge_subscribe(&f.bus, 1, 0, 0, reentrant_handler, &f, &h) == ZCONTRACT_OK);
    assert(zge_emit(&f.bus, &e) == ZCONTRACT_OK);
    assert(zge_dispatch(&f.bus, 5, &n) == ZCONTRACT_OK && n == 1);
    assert(zge_tick(&f.bus) == 5 && zge_dispatched_count(&f.bus) == 1);
    assert(zge_unsubscribe(&f.bus, h) == ZCONTRACT_OK);
}

static void test_reinit_handles(void)
{
    struct fixture f = {0};
    zcontract_handle old, latest, current;
    init_fixture(&f, 2, 1, 1);
    assert(zge_subscribe(&f.bus, 1, 0, 0, runaway_handler, NULL, &old) == ZCONTRACT_OK);
    assert(zge_unsubscribe(&f.bus, old) == ZCONTRACT_OK);
    assert(zge_subscribe(&f.bus, 1, 0, 0, runaway_handler, NULL, &latest) == ZCONTRACT_OK);
    init_fixture(&f, 2, 1, 1);
    assert(zge_subscribe(&f.bus, 1, 0, 0, runaway_handler, NULL, &current) == ZCONTRACT_OK);
    assert(zcontract_handle_unpack(current).generation >
           zcontract_handle_unpack(latest).generation);
    assert(zge_unsubscribe(&f.bus, old) == ZCONTRACT_STALE_HANDLE);
    assert(zge_unsubscribe(&f.bus, latest) == ZCONTRACT_STALE_HANDLE);
    assert(zge_unsubscribe(&f.bus, current) == ZCONTRACT_OK);
}

static void test_generation_exhaustion(void)
{
    struct fixture f = {0};
    zcontract_handle last;
    zcontract_handle sentinel = UINT64_C(0xabcdef);
    init_fixture(&f, 2, 1, 0);
    f.bus.subscription_generation = ZCONTRACT_GENERATION_MAX - 1;
    assert(zge_subscribe(&f.bus, 1, 0, 0, runaway_handler, NULL, &last) == ZCONTRACT_OK);
    assert(zcontract_handle_unpack(last).generation == ZCONTRACT_GENERATION_MAX);
    init_fixture(&f, 2, 1, 0);
    assert(zge_subscribe(&f.bus, 1, 0, 0, runaway_handler, NULL,
                         &sentinel) == ZCONTRACT_OVERFLOW);
    assert(sentinel == UINT64_C(0xabcdef));
    assert(zge_unsubscribe(&f.bus, last) == ZCONTRACT_STALE_HANDLE);
}

struct add_context {
    struct fixture *f;
    zcontract_handle added;
    unsigned late_calls;
};

static void late_handler(void *user, const struct zge_event *e)
{
    struct add_context *ctx = user;
    (void)e;
    ++ctx->late_calls;
}

static void add_handler(void *user, const struct zge_event *e)
{
    struct add_context *ctx = user;
    (void)e;
    if (!ctx->added)
        assert(zge_subscribe(&ctx->f->bus, 1, 0, 0, late_handler,
                             ctx, &ctx->added) == ZCONTRACT_OK);
}

static void test_callback_subscription(void)
{
    struct fixture f = {0};
    struct add_context ctx = {.f = &f};
    zcontract_handle h;
    struct zge_event e = {.event_type = 0, .priority = ZGE_NORMAL};
    uint64_t n;
    init_fixture(&f, 4, 2, 1);
    assert(zge_subscribe(&f.bus, 1, 0, 0, add_handler, &ctx, &h) == ZCONTRACT_OK);
    assert(zge_emit(&f.bus, &e) == ZCONTRACT_OK && zge_emit(&f.bus, &e) == ZCONTRACT_OK);
    assert(zge_dispatch(&f.bus, 0, &n) == ZCONTRACT_OK && n == 2);
    assert(ctx.late_calls == 1 && zge_unsubscribe(&f.bus, ctx.added) == ZCONTRACT_OK);
}

static void test_source_filter(void)
{
    struct fixture f = {0};
    struct add_context ctx = {.f = &f};
    const zcontract_handle source = zcontract_handle_pack(7, 1, 2);
    struct zge_event e = {.source = zcontract_handle_pack(7, 2, 2)};
    zcontract_handle h;
    uint64_t n;
    init_fixture(&f, 4, 2, 1);
    assert(zge_subscribe(&f.bus, 1, source, 0, late_handler, &ctx, &h) == ZCONTRACT_OK);
    assert(zge_emit(&f.bus, &e) == ZCONTRACT_OK);
    assert(zge_dispatch(&f.bus, 0, &n) == ZCONTRACT_OK && n == 1);
    assert(ctx.late_calls == 0);
    e.source = source;
    assert(zge_emit(&f.bus, &e) == ZCONTRACT_OK);
    assert(zge_dispatch(&f.bus, 0, &n) == ZCONTRACT_OK && n == 1);
    assert(ctx.late_calls == 1);
}

static void remove_later(void *user, const struct zge_event *e)
{
    struct add_context *ctx = user;
    (void)e;
    assert(zge_unsubscribe(&ctx->f->bus, ctx->added) == ZCONTRACT_OK);
}

static void test_callback_removal(void)
{
    struct fixture f = {0};
    struct add_context ctx = {.f = &f};
    struct zge_event e = {0};
    zcontract_handle first;
    uint64_t n;
    init_fixture(&f, 2, 2, 1);
    assert(zge_subscribe(&f.bus, 1, 0, 0, remove_later, &ctx, &first) == ZCONTRACT_OK);
    assert(zge_subscribe(&f.bus, 1, 0, 0, late_handler, &ctx, &ctx.added) == ZCONTRACT_OK);
    assert(zge_emit(&f.bus, &e) == ZCONTRACT_OK);
    assert(zge_dispatch(&f.bus, 0, &n) == ZCONTRACT_OK && n == 1);
    assert(ctx.late_calls == 0);
    assert(zge_unsubscribe(&f.bus, ctx.added) == ZCONTRACT_STALE_HANDLE);
}

int main(void)
{
    uint64_t digest;
    assert(zge_init(NULL, NULL, NULL, 0, NULL, 0, 0) == ZCONTRACT_INVALID_ARG);
    test_fail_closed();
    test_cascade_guard(0);
    test_cascade_guard(3);
    test_event_bounds();
    test_reentrant();
    test_reinit_handles();
    test_generation_exhaustion();
    test_callback_subscription();
    test_source_filter();
    test_callback_removal();
    assert(run_scenario(&digest) == 0);
    printf("zgameevent digest %016" PRIx64 "\n", digest);
    assert(digest == ZGE_GOLDEN);
    return 0;
}
