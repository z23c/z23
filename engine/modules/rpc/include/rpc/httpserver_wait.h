/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: bounded, single-reactor bookkeeping for suspended HTTP requests. */
#ifndef ZCL_RPC_HTTPSERVER_WAIT_H
#define ZCL_RPC_HTTPSERVER_WAIT_H

#include "platform/socket_compat.h"
#include <stdint.h>

enum { ZCL_HTTP_WAIT_SLOTS = 32, HSW_WAIT_AGENT_MAX = 64,
       HSW_WAIT_MAX_MS = 5000 };

enum hsw_wait_status {
    HSW_WAIT_OK, HSW_WAIT_BUSY, HSW_WAIT_DUPLICATE, HSW_WAIT_STOPPED,
    HSW_WAIT_INVALID
};
enum hsw_wait_phase {
    HSW_WAIT_FREE, HSW_WAIT_DIRTY, HSW_WAIT_READING, HSW_WAIT_PARKED,
    HSW_WAIT_SENDING
};
enum hsw_wait_result { HSW_WAIT_EMPTY, HSW_WAIT_MORE, HSW_WAIT_REPLY };

struct hsw_wait_id {
    unsigned slot;
    uint64_t incarnation;
};
struct hsw_wait_slot {
    uint64_t incarnation;
    int64_t deadline_ms;
    enum hsw_wait_phase phase;
    bool again;
    char agent[HSW_WAIT_AGENT_MAX + 1];
};
/* Zero-initialize once. Only the reactor accesses this object. The evaluator
 * receives a value copy of its job and returns exactly one completion. */
struct hsw_wait_table {
    struct hsw_wait_slot slots[ZCL_HTTP_WAIT_SLOTS];
    unsigned next;
    bool stopped;
};

/* now is a fresh nonnegative monotonic millisecond sample at each call.
 * agent is a validated, canonical, NUL-terminated key. */
enum hsw_wait_status hsw_wait_admit(struct hsw_wait_table *t, const char *agent,
    int64_t now, unsigned duration, struct hsw_wait_id *id);
bool hsw_wait_claim(struct hsw_wait_table *t, int64_t now, struct hsw_wait_id *id);
bool hsw_wait_complete(struct hsw_wait_table *t, struct hsw_wait_id id,
    int64_t now, enum hsw_wait_result result);
void hsw_wait_broadcast(struct hsw_wait_table *t);
bool hsw_wait_cancel(struct hsw_wait_table *t, struct hsw_wait_id id);

/* Retirements return transport cleanup tokens. Process them on the reactor
 * before accepting another request. poll_ms returns -1 for an empty table. */
unsigned hsw_wait_expire(struct hsw_wait_table *t, int64_t now,
    struct hsw_wait_id retired[static ZCL_HTTP_WAIT_SLOTS]);
unsigned hsw_wait_stop(struct hsw_wait_table *t,
    struct hsw_wait_id retired[static ZCL_HTTP_WAIT_SLOTS]);
int hsw_wait_poll_ms(const struct hsw_wait_table *t, int64_t now);

/* write_end and read_end belong to one nonblocking platform socket pair.
 * Keep both ends live until all producers have detached. A false result
 * requires reactor shutdown/error handling. One consume per readiness turn. */
bool hsw_wait_notify(platform_socket_t write_end);
bool hsw_wait_consume(platform_socket_t read_end);
#endif
