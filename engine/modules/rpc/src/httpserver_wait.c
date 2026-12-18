/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: admit, schedule and retire bounded HTTP waits on the reactor. */
#include "rpc/httpserver_wait.h"
#include <string.h>

static inline bool hsw_wait_live(const struct hsw_wait_slot *s)
{
    return s->phase != HSW_WAIT_FREE;
}

static inline struct hsw_wait_slot *hsw_wait_lookup(struct hsw_wait_table *t,
                                                     struct hsw_wait_id id)
{
    if (id.slot >= ZCL_HTTP_WAIT_SLOTS) return NULL;
    struct hsw_wait_slot *s = &t->slots[id.slot];
    if (!hsw_wait_live(s) || s->incarnation != id.incarnation) return NULL;
    return s;
}

static inline size_t hsw_wait_key_length(const char *agent)
{
    size_t n = 0;
    if (agent)
        while (n <= HSW_WAIT_AGENT_MAX && agent[n]) ++n;
    return n;
}

enum hsw_wait_status hsw_wait_admit(struct hsw_wait_table *t, const char *agent,
    int64_t now, unsigned duration, struct hsw_wait_id *id)
{
    if (t->stopped) return HSW_WAIT_STOPPED;
    size_t n = hsw_wait_key_length(agent);
    if (!n || n > HSW_WAIT_AGENT_MAX) return HSW_WAIT_INVALID;
    unsigned free_slot = ZCL_HTTP_WAIT_SLOTS;
    for (unsigned i = 0; i < ZCL_HTTP_WAIT_SLOTS; ++i) {
        struct hsw_wait_slot *s = &t->slots[i];
        if (hsw_wait_live(s)) {
            if (strcmp(agent, s->agent) == 0) return HSW_WAIT_DUPLICATE;
        } else if (s->incarnation != UINT64_MAX) {
            free_slot = i;
        }
    }
    if (free_slot == ZCL_HTTP_WAIT_SLOTS) return HSW_WAIT_BUSY;
    duration = duration > HSW_WAIT_MAX_MS ? HSW_WAIT_MAX_MS : duration;
    struct hsw_wait_slot *s = &t->slots[free_slot];
    s->deadline_ms = now > INT64_MAX - duration ? INT64_MAX : now + duration;
    s->phase = HSW_WAIT_DIRTY;
    s->again = false;
    memcpy(s->agent, agent, n + 1);
    *id = (struct hsw_wait_id){free_slot, ++s->incarnation};
    return HSW_WAIT_OK;
}

bool hsw_wait_claim(struct hsw_wait_table *t, int64_t now, struct hsw_wait_id *id)
{
    for (unsigned n = 0; n < ZCL_HTTP_WAIT_SLOTS; ++n) {
        unsigned i = (t->next + n) % ZCL_HTTP_WAIT_SLOTS;
        struct hsw_wait_slot *s = &t->slots[i];
        if (s->phase != HSW_WAIT_DIRTY || now >= s->deadline_ms) continue;
        s->phase = HSW_WAIT_READING;
        s->again = false;
        t->next = (i + 1) % ZCL_HTTP_WAIT_SLOTS;
        *id = (struct hsw_wait_id){i, s->incarnation};
        return true;
    }
    return false;
}

bool hsw_wait_complete(struct hsw_wait_table *t, struct hsw_wait_id id,
    int64_t now, enum hsw_wait_result result)
{
    struct hsw_wait_slot *s = hsw_wait_lookup(t, id);
    if (!s || s->phase != HSW_WAIT_READING || now >= s->deadline_ms)
        return false;
    if (result == HSW_WAIT_REPLY)
        s->phase = HSW_WAIT_SENDING;
    else if (result == HSW_WAIT_MORE || s->again)
        s->phase = HSW_WAIT_DIRTY;
    else
        s->phase = HSW_WAIT_PARKED;
    return true;
}

void hsw_wait_broadcast(struct hsw_wait_table *t)
{
    for (unsigned i = 0; i < ZCL_HTTP_WAIT_SLOTS; ++i) {
        struct hsw_wait_slot *s = &t->slots[i];
        if (s->phase == HSW_WAIT_READING) s->again = true;
        if (s->phase == HSW_WAIT_PARKED) s->phase = HSW_WAIT_DIRTY;
    }
}

bool hsw_wait_cancel(struct hsw_wait_table *t, struct hsw_wait_id id)
{
    struct hsw_wait_slot *s = hsw_wait_lookup(t, id);
    if (!s) return false;
    s->phase = HSW_WAIT_FREE;
    return true;
}

unsigned hsw_wait_expire(struct hsw_wait_table *t, int64_t now,
    struct hsw_wait_id retired[static ZCL_HTTP_WAIT_SLOTS])
{
    unsigned count = 0;
    for (unsigned i = 0; i < ZCL_HTTP_WAIT_SLOTS; ++i) {
        struct hsw_wait_slot *s = &t->slots[i];
        if (!hsw_wait_live(s) || s->deadline_ms > now) continue;
        retired[count++] = (struct hsw_wait_id){i, s->incarnation};
        s->phase = HSW_WAIT_FREE;
    }
    return count;
}

unsigned hsw_wait_stop(struct hsw_wait_table *t,
    struct hsw_wait_id retired[static ZCL_HTTP_WAIT_SLOTS])
{
    t->stopped = true;
    return hsw_wait_expire(t, INT64_MAX, retired);
}

int hsw_wait_poll_ms(const struct hsw_wait_table *t, int64_t now)
{
    int delay = -1;
    for (unsigned i = 0; i < ZCL_HTTP_WAIT_SLOTS; ++i) {
        const struct hsw_wait_slot *s = &t->slots[i];
        if (!hsw_wait_live(s)) continue;
        if (s->deadline_ms <= now) return 0;
        int left = (int)(s->deadline_ms - now);
        if (delay < 0 || left < delay) delay = left;
    }
    return delay;
}

bool hsw_wait_notify(platform_socket_t write_end)
{
    const unsigned char byte = 1;
    for (;;) {
        if (platform_socket_send(write_end, &byte, 1) == 1) return true;
        int error = platform_socket_last_error();
        if (!platform_socket_error_interrupted(error))
            return platform_socket_error_would_block(error);
    }
}

bool hsw_wait_consume(platform_socket_t read_end)
{
    unsigned char bytes[256];
    int n = platform_socket_receive(read_end, bytes, sizeof(bytes));
    if (n >= 0) return n != 0;
    int error = platform_socket_last_error();
    return platform_socket_error_interrupted(error) || platform_socket_error_would_block(error);
}
