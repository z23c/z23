/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the error accumulator — a small fixed ring that keeps the most
 * recent error events so status callers can say what went wrong without
 * walking the whole event log. Split out of event.c, which owns the log
 * itself; the two share only the observer signature. */

#include "platform/time_compat.h"
#include "event/event.h"
#include "json/json.h"
#include "zutf8/zutf8.h"
#include <stdio.h>
#include <string.h>
#include <limits.h>

static struct error_ring g_error_ring;

/* The ring has ten slots, so wrapping an unsigned counter would shift its
 * phase. Normalize before arithmetic and keep newly reserved cursors bounded. */
static unsigned int error_ring_index(int pos)
{
    return (unsigned int)pos % (unsigned int)ERROR_RING_SIZE;
}

static unsigned int error_ring_reserve(struct error_ring *r)
{
    int pos = atomic_load(&r->write_pos);
    unsigned int index;
    do {
        index = error_ring_index(pos);
    } while (!atomic_compare_exchange_weak(&r->write_pos, &pos,
                 (int)((index + 1u) % ERROR_RING_SIZE)));
    return index;
}

static void error_ring_increment(struct error_ring *r)
{
    int total = atomic_load(&r->total_count);
    while (total < INT_MAX &&
           !atomic_compare_exchange_weak(&r->total_count, &total, total + 1)) {}
}

void error_ring_init(struct error_ring *r)
{
    if (!r) return;
    memset(r, 0, sizeof(*r));
    atomic_store(&r->write_pos, 0);
    atomic_store(&r->total_count, 0);
}

void error_ring_observer(enum event_type type, uint32_t peer_id,
                         const void *payload, uint32_t payload_len, void *ctx)
{
    (void)peer_id;
    struct error_ring *r = (struct error_ring *)ctx;
    if (!r) return;
    unsigned int pos = error_ring_reserve(r);
    struct error_entry *e = &r->entries[pos];

    e->timestamp_us = platform_time_realtime_us();
    e->type = type;
    if (payload && payload_len > 0) {
        size_t copy = payload_len < sizeof(e->message) - 1
                      ? payload_len : sizeof(e->message) - 1;
        memcpy(e->message, payload, copy);
        e->message[copy] = '\0';
    } else {
        e->message[0] = '\0';
    }
    error_ring_increment(r);
}

int error_ring_total(const struct error_ring *r)
{
    return r ? atomic_load(&r->total_count) : 0;
}

const struct error_entry *error_ring_last(const struct error_ring *r)
{
    if (!r) return NULL;
    int total = atomic_load(&r->total_count);
    if (total == 0) return NULL;
    unsigned int pos = (error_ring_index(atomic_load(&r->write_pos)) +
                        ERROR_RING_SIZE - 1u) % ERROR_RING_SIZE;
    return &r->entries[pos];
}

/* Advance only after a complete write, including room for its terminator. */
static bool error_json_advance(int written, size_t capacity, size_t *offset)
{
    if (written < 0 || (size_t)written >= capacity - *offset)
        return false;
    *offset += (size_t)written;
    return true;
}

static bool error_json_entry(const struct error_entry *e, char *buf,
                             size_t capacity, size_t *offset)
{
    size_t message_len = 0;
    while (message_len < sizeof(e->message) && e->message[message_len])
        message_len++;
    if (message_len == sizeof(e->message) ||
        !zutf8_validate_n(e->message, message_len))
        return false;

    /* Borrow terminated storage synchronously; do not free it as owned JSON.
     * Each retained byte needs at most six JSON bytes, plus quotes and NUL. */
    const struct json_value message = {
        .type = JSON_STR, .val.s = (char *)e->message
    };
    char escaped[6 * (sizeof(e->message) - 1) + 3];
    size_t escaped_len = json_write(&message, escaped, sizeof(escaped));
    if (escaped_len >= sizeof(escaped))
        return false;
    int written = snprintf(buf + *offset, capacity - *offset,
        "{\"type\":\"%s\",\"time\":%lld,\"msg\":%s}",
        event_type_name(e->type),
        (long long)(e->timestamp_us / 1000000), escaped);
    return error_json_advance(written, capacity, offset);
}

size_t error_ring_dump_json(const struct error_ring *r, char *buf, size_t sz)
{
    /* Preserve the existing no-write contract for invalid/tiny buffers. */
    if (!r || !buf || sz < 3) return 0;

    int total = atomic_load(&r->total_count);
    int count = total < ERROR_RING_SIZE ? total : ERROR_RING_SIZE;
    unsigned int wp = error_ring_index(atomic_load(&r->write_pos));

    /* snprintf reports the would-be length. Never advance on truncation. */
    size_t off = 0;
    int wr = snprintf(buf, sz, "{\"total\":%d,\"errors\":[", total);
    if (!error_json_advance(wr, sz, &off)) goto refused;

    for (int i = 0; i < count; i++) {
        unsigned int idx = (wp + ERROR_RING_SIZE - (unsigned int)count +
                            (unsigned int)i) % ERROR_RING_SIZE;
        const struct error_entry *e = &r->entries[idx];
        /* Separator only BETWEEN entries: an unconditional comma here
         * emits {"errors":[,{...}]}, which is not JSON, and the one
         * consumer (api_json_push_recent_errors) silently falls back to
         * an empty array on a parse failure -- so the field would read
         * as "no recent errors" in exactly the case it exists for. */
        if (i > 0) {
            wr = snprintf(buf + off, sz - off, ",");
            if (!error_json_advance(wr, sz, &off)) goto refused;
        }

        if (!error_json_entry(e, buf, sz, &off)) goto refused;
    }

    wr = snprintf(buf + off, sz - off, "]}");
    if (!error_json_advance(wr, sz, &off)) goto refused;
    return off;

refused:
    buf[0] = '\0';
    return 0;
}

struct error_ring *error_ring_global(void)
{
    return &g_error_ring;
}
