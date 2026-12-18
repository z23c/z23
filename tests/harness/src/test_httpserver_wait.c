/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: exercise HTTP waiter capacity, scheduling and retirement. */
#include "rpc/httpserver_wait.h"
#include <stdio.h>

#define HSW_WAIT_CHECK(expr) do { if (!(expr)) {                         \
    fprintf(stderr, "httpserver_wait:%d: %s\n", __LINE__, #expr);        \
    return 1;                                                            \
} } while (0)

static int hsw_wait_capacity_case(void)
{
    struct hsw_wait_table t = {0};
    struct hsw_wait_id id, retired[ZCL_HTTP_WAIT_SLOTS];
    unsigned seen = 0;
    for (unsigned i = 0; i < ZCL_HTTP_WAIT_SLOTS; ++i) {
        char key[16];
        snprintf(key, sizeof(key), "agent-%u", i);
        HSW_WAIT_CHECK(hsw_wait_admit(&t, key, 100, 9000, &id) == HSW_WAIT_OK);
    }
    HSW_WAIT_CHECK(hsw_wait_admit(&t, "extra", 101, 10, &id) == HSW_WAIT_BUSY);
    HSW_WAIT_CHECK(hsw_wait_admit(&t, "agent-0", 101, 10, &id) == HSW_WAIT_DUPLICATE);
    for (unsigned i = 0; i < ZCL_HTTP_WAIT_SLOTS; ++i) {
        HSW_WAIT_CHECK(hsw_wait_claim(&t, 102, &id));
        HSW_WAIT_CHECK(hsw_wait_complete(&t, id, 103, HSW_WAIT_EMPTY));
    }
    HSW_WAIT_CHECK(!hsw_wait_claim(&t, 104, &id));
    hsw_wait_broadcast(&t);
    for (unsigned i = 0; i < ZCL_HTTP_WAIT_SLOTS; ++i) {
        HSW_WAIT_CHECK(hsw_wait_claim(&t, 105, &id));
        seen |= 1u << id.slot;
        HSW_WAIT_CHECK(hsw_wait_complete(&t, id, 106, HSW_WAIT_EMPTY));
    }
    HSW_WAIT_CHECK(seen == UINT32_MAX);
    HSW_WAIT_CHECK(hsw_wait_stop(&t, retired) == ZCL_HTTP_WAIT_SLOTS);
    HSW_WAIT_CHECK(hsw_wait_poll_ms(&t, 107) == -1);
    HSW_WAIT_CHECK(hsw_wait_stop(&t, retired) == 0);
    HSW_WAIT_CHECK(hsw_wait_admit(&t, "late", 108, 1, &id) == HSW_WAIT_STOPPED);
    return 0;
}

static int hsw_wait_reuse_case(void)
{
    struct hsw_wait_table t = {0};
    struct hsw_wait_id old, fresh, job;
    HSW_WAIT_CHECK(hsw_wait_admit(&t, "a", 0, 50, &old) == HSW_WAIT_OK);
    HSW_WAIT_CHECK(hsw_wait_claim(&t, 1, &job));
    HSW_WAIT_CHECK(hsw_wait_cancel(&t, old));
    HSW_WAIT_CHECK(hsw_wait_admit(&t, "b", 2, 50, &fresh) == HSW_WAIT_OK);
    HSW_WAIT_CHECK(fresh.slot == old.slot);
    HSW_WAIT_CHECK(fresh.incarnation != old.incarnation);
    HSW_WAIT_CHECK(hsw_wait_claim(&t, 3, &job));
    HSW_WAIT_CHECK(!hsw_wait_complete(&t, old, 4, HSW_WAIT_REPLY));
    HSW_WAIT_CHECK(!hsw_wait_cancel(&t, old));
    HSW_WAIT_CHECK(hsw_wait_complete(&t, job, 5, HSW_WAIT_REPLY));
    HSW_WAIT_CHECK(t.slots[fresh.slot].phase == HSW_WAIT_SENDING);
    return 0;
}

static int hsw_wait_deadline_case(void)
{
    struct hsw_wait_table t = {0};
    struct hsw_wait_id id, retired[ZCL_HTTP_WAIT_SLOTS];
    HSW_WAIT_CHECK(hsw_wait_admit(&t, "a", 100, 6000, &id) == HSW_WAIT_OK);
    for (int now = 100; now < 5100; now += 100) {
        HSW_WAIT_CHECK(hsw_wait_claim(&t, now, &id));
        hsw_wait_broadcast(&t);
        HSW_WAIT_CHECK(hsw_wait_complete(&t, id, now, HSW_WAIT_EMPTY));
        HSW_WAIT_CHECK(hsw_wait_poll_ms(&t, now) == 5100 - now);
    }
    HSW_WAIT_CHECK(hsw_wait_claim(&t, 5099, &id));
    HSW_WAIT_CHECK(hsw_wait_expire(&t, 5099, retired) == 0);
    HSW_WAIT_CHECK(!hsw_wait_complete(&t, id, 5100, HSW_WAIT_REPLY));
    HSW_WAIT_CHECK(hsw_wait_expire(&t, 5100, retired) == 1);
    HSW_WAIT_CHECK(retired[0].slot == id.slot);
    HSW_WAIT_CHECK(retired[0].incarnation == id.incarnation);
    return 0;
}

static int hsw_wait_exhaustion_case(void)
{
    struct hsw_wait_table t = {0};
    struct hsw_wait_id last, job, fresh;
    for (unsigned i = 0; i < ZCL_HTTP_WAIT_SLOTS; ++i)
        t.slots[i].incarnation = UINT64_MAX - 1;
    HSW_WAIT_CHECK(hsw_wait_admit(&t, "last", 0, 50, &last) == HSW_WAIT_OK);
    HSW_WAIT_CHECK(last.incarnation == UINT64_MAX);
    HSW_WAIT_CHECK(hsw_wait_claim(&t, 1, &job));
    struct hsw_wait_id zero = {last.slot, 0};
    HSW_WAIT_CHECK(!hsw_wait_complete(&t, zero, 1, HSW_WAIT_REPLY));
    HSW_WAIT_CHECK(!hsw_wait_cancel(&t, zero));
    HSW_WAIT_CHECK(hsw_wait_cancel(&t, last));
    HSW_WAIT_CHECK(hsw_wait_admit(&t, "fresh", 2, 50, &fresh) == HSW_WAIT_OK);
    HSW_WAIT_CHECK(fresh.slot != last.slot);
    HSW_WAIT_CHECK(hsw_wait_claim(&t, 3, &job));
    HSW_WAIT_CHECK(!hsw_wait_complete(&t, last, 3, HSW_WAIT_REPLY));
    HSW_WAIT_CHECK(!hsw_wait_cancel(&t, last));
    HSW_WAIT_CHECK(hsw_wait_complete(&t, fresh, 4, HSW_WAIT_REPLY));
    for (unsigned i = 0; i < ZCL_HTTP_WAIT_SLOTS; ++i)
        if (i != last.slot) t.slots[i].incarnation = UINT64_MAX;
    HSW_WAIT_CHECK(hsw_wait_admit(&t, "overflow", 5, 50, &job) == HSW_WAIT_BUSY);
    return 0;
}

static int hsw_wait_shutdown_case(void)
{
    struct hsw_wait_table t = {0};
    struct hsw_wait_id expected[4], retired[ZCL_HTTP_WAIT_SLOTS], job;
    const char *keys[] = {"parked", "sending", "reading", "dirty"};
    for (unsigned i = 0; i < 4; ++i) {
        HSW_WAIT_CHECK(hsw_wait_admit(&t, keys[i], 0, 50, &expected[i]) == HSW_WAIT_OK);
        if (i < 3) {
            HSW_WAIT_CHECK(hsw_wait_claim(&t, 1, &job));
            HSW_WAIT_CHECK(job.slot == expected[i].slot);
        }
        if (i < 2)
            HSW_WAIT_CHECK(hsw_wait_complete(&t, job, 1, i == 0 ? HSW_WAIT_EMPTY : HSW_WAIT_REPLY));
    }
    const enum hsw_wait_phase phases[] = {
        HSW_WAIT_PARKED, HSW_WAIT_SENDING, HSW_WAIT_READING, HSW_WAIT_DIRTY
    };
    for (unsigned i = 0; i < 4; ++i)
        HSW_WAIT_CHECK(t.slots[expected[i].slot].phase == phases[i]);
    HSW_WAIT_CHECK(hsw_wait_stop(&t, retired) == 4);
    unsigned seen = 0;
    for (unsigned i = 0; i < 4; ++i) {
        for (unsigned j = 0; j < 4; ++j)
            if (retired[i].slot == expected[j].slot &&
                retired[i].incarnation == expected[j].incarnation)
                seen |= 1u << j;
        HSW_WAIT_CHECK(!hsw_wait_complete(&t, expected[i], 2, HSW_WAIT_REPLY));
        HSW_WAIT_CHECK(!hsw_wait_cancel(&t, expected[i]));
    }
    HSW_WAIT_CHECK(seen == 15);
    HSW_WAIT_CHECK(!hsw_wait_claim(&t, 2, &job));
    HSW_WAIT_CHECK(hsw_wait_poll_ms(&t, 2) == -1);
    HSW_WAIT_CHECK(hsw_wait_stop(&t, retired) == 0);
    HSW_WAIT_CHECK(hsw_wait_admit(&t, "late", 2, 50, &job) == HSW_WAIT_STOPPED);
    return 0;
}

static int hsw_wait_limit_case(void)
{
    struct hsw_wait_table t = {0};
    struct hsw_wait_id id, retired[ZCL_HTTP_WAIT_SLOTS];
    HSW_WAIT_CHECK(hsw_wait_admit(&t, "limit", INT64_MAX - 2, 5000, &id) == HSW_WAIT_OK);
    HSW_WAIT_CHECK(hsw_wait_poll_ms(&t, INT64_MAX - 2) == 2);
    HSW_WAIT_CHECK(hsw_wait_expire(&t, INT64_MAX - 1, retired) == 0);
    HSW_WAIT_CHECK(hsw_wait_expire(&t, INT64_MAX, retired) == 1);
    HSW_WAIT_CHECK(hsw_wait_admit(&t, "zero", 0, 0, &id) == HSW_WAIT_OK);
    HSW_WAIT_CHECK(!hsw_wait_claim(&t, 0, &id));
    HSW_WAIT_CHECK(hsw_wait_poll_ms(&t, 0) == 0);
    HSW_WAIT_CHECK(hsw_wait_expire(&t, 0, retired) == 1);
    return 0;
}

static bool hsw_wait_pair_open(platform_socket_t pair[2])
{
    if (!platform_socket_runtime_init() || !platform_socket_pair(pair)) return false;
    if (platform_socket_set_nonblocking(pair[0], true) &&
        platform_socket_set_nonblocking(pair[1], true)) return true;
    platform_socket_close(pair[0]);
    platform_socket_close(pair[1]);
    return false;
}

static int hsw_wait_socket_case(void)
{
    platform_socket_t pair[2];
    HSW_WAIT_CHECK(hsw_wait_pair_open(pair));
    bool empty = hsw_wait_consume(pair[1]);
    bool sent = hsw_wait_notify(pair[0]);
    platform_socket_pollfd p = {.fd = pair[1], .events = PLATFORM_SOCKET_POLL_READ};
    int ready = platform_socket_poll(&p, 1, 1000);
    bool consumed = hsw_wait_consume(pair[1]);
    int quiet = platform_socket_poll(&p, 1, 0);
    bool drained = hsw_wait_consume(pair[1]);
    platform_socket_close(pair[1]);
    /* Windows uses loopback TCP: local shutdown avoids racing peer FIN. */
    bool shut = platform_socket_shutdown_both(pair[0]) == 0;
    /* A broken wakeup channel must report failure without raising SIGPIPE. */
    bool closed = hsw_wait_notify(pair[0]);
    platform_socket_close(pair[0]);
    HSW_WAIT_CHECK(empty);
    HSW_WAIT_CHECK(sent);
    HSW_WAIT_CHECK(ready == 1);
    HSW_WAIT_CHECK(consumed);
    HSW_WAIT_CHECK(quiet == 0);
    HSW_WAIT_CHECK(drained);
    HSW_WAIT_CHECK(shut);
    HSW_WAIT_CHECK(!closed);
    return 0;
}

int test_httpserver_wait(void);
int test_httpserver_wait(void)
{
    int failures = hsw_wait_capacity_case();
    failures += hsw_wait_reuse_case();
    failures += hsw_wait_deadline_case();
    failures += hsw_wait_exhaustion_case();
    failures += hsw_wait_shutdown_case();
    failures += hsw_wait_limit_case();
    return failures + hsw_wait_socket_case();
}
