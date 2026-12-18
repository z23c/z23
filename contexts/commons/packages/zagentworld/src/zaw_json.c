/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaw_internal.h"

#include <stdarg.h>
#include <stdio.h>

struct zaw_buf {
    char *p;
    size_t n, i;
    int bad;
};

static void zaw_add(struct zaw_buf *b, const char *fmt, ...)
{
    va_list ap;
    int wrote;
    if (b->bad)
        return;
    if (b->i >= b->n) {
        b->bad = 1;
        return;
    }
    va_start(ap, fmt);
    wrote = vsnprintf(b->p + b->i, b->n - b->i, fmt, ap);
    va_end(ap);
    if (wrote < 0 || (size_t)wrote >= b->n - b->i) {
        b->bad = 1;
        return;
    }
    b->i += (size_t)wrote;
}

static void zaw_json_body(struct zaw_buf *b, const zaw_result *r)
{
    const char *op = zaw_op_name(r->op);
    zaw_add(b, "{\"err\":%u,\"op\":\"%s\",\"err_name\":\"%s\"",
            (unsigned)r->err, op, zaw_err_name(r->err));
    zaw_add(b, ",\"handle\":\"%016llx\"", (unsigned long long)r->handle);
    zaw_add(b, ",\"count\":%u,\"created\":%u,\"modified\":%u,\"deleted\":%u",
            r->count, r->created, r->modified, r->deleted);
    zaw_add(b, ",\"entities\":%u,\"digest\":\"%016llx\"",
            r->entities, (unsigned long long)r->digest);
    zaw_add(b, ",\"checksum\":\"%016llx\",\"visible\":%u,\"tx\":%u",
            (unsigned long long)r->checksum, r->visible, r->tx);
    zaw_add(b, ",\"terrain_dirty\":%u,\"weather_dirty\":%u",
            r->terrain_dirty, r->weather_dirty);
    zaw_add(b, ",\"delta_entities\":%d,\"snap\":%u,\"pose_sum\":%u,\"match_milli\":%u}",
            r->delta_entities, r->snap, r->pose_sum, r->match_milli);
}

zaw_err zaw_result_json(const zaw_result *result, char *buf, size_t cap, size_t *out_len)
{
    struct zaw_buf body;
    if (!result || !buf || !cap)
        return ZAW_ERR_ARG;
    buf[0] = '\0';
    if (out_len)
        *out_len = 0;
    body = (struct zaw_buf){buf, cap, 0, 0};
    zaw_json_body(&body, result);
    if (body.bad) {
        buf[0] = '\0';
        return ZAW_ERR_CAPACITY;
    }
    if (out_len)
        *out_len = body.i;
    return ZAW_OK;
}
