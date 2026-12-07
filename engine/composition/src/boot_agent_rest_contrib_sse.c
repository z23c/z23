/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Publish contributor verdicts and tail them into the SSE ring. */

#include "config/boot_agent_rest_contrib_sse.h"

#include "json/json.h"
#include "platform/private_file.h"
#include "util/sync.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { SSE_CAP = 256, SSE_LINE = 2048, SSE_CHUNK = 1024, SSE_PATH = 768 };

struct sse_tail {
    struct platform_private_file_identity id;
    char path[SSE_PATH];
    uint64_t offset;
    uint64_t size;
    bool have;
};

static zcl_once_t g_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_mu;
static zcl_mutex_t g_poll_mu;
static struct boot_contrib_verdict_frame g_ring[SSE_CAP];
static uint64_t g_next;
static struct sse_tail g_tail;

static void sse_init(void)
{
    zcl_mutex_init(&g_mu);
    zcl_mutex_init(&g_poll_mu);
    g_next = 1;
}

static void sse_ready(void)
{
    zcl_once_call(&g_once, sse_init);
}

static void sse_lock(void)
{
    sse_ready();
    zcl_mutex_lock(&g_mu);
}

static void sse_ascii(char *text)
{
    size_t j = 0;
    for (size_t i = 0; text[i]; i++) {
        unsigned char c = (unsigned char)text[i];
        if (c >= 0x20 && c < 0x7f)
            text[j++] = (char)c;
    }
    text[j] = '\0';
}

static void sse_clean(struct boot_contrib_verdict_frame *frame)
{
    sse_ascii(frame->card_id);
    sse_ascii(frame->contributor_key);
    sse_ascii(frame->outcome);
    sse_ascii(frame->reason_code);
    sse_ascii(frame->landed_commit);
}

static void sse_store(struct boot_contrib_verdict_frame *slot)
{
    if (g_next == 0)
        g_next = 1;
    slot->seq = g_next++;
    g_ring[(slot->seq - 1) % SSE_CAP] = *slot;
}

bool boot_contrib_sse_publish(const struct boot_contrib_verdict_frame *frame)
{
    if (!frame)
        return false;
    struct boot_contrib_verdict_frame slot = *frame;
    sse_clean(&slot);
    sse_lock();
    sse_store(&slot);
    zcl_mutex_unlock(&g_mu);
    return true;
}

static uint64_t sse_oldest(void)
{
    if (g_next <= 1)
        return 0;
    uint64_t published = g_next - 1;
    if (published <= SSE_CAP)
        return 1;
    return published - (SSE_CAP - 1);
}

static bool sse_key_ok(const struct boot_contrib_verdict_frame *frame, const char *key)
{
    return !key || !key[0] || strcmp(frame->contributor_key, key) == 0;
}

static void sse_copy_matches(uint64_t after_seq, const char *key,
                             struct boot_contrib_verdict_frame *out, size_t max_out,
                             size_t *count_out)
{
    *count_out = 0;
    if (g_next <= 1 || max_out == 0)
        return;
    uint64_t newest = g_next - 1;
    if (after_seq >= newest)
        return;
    uint64_t seq = after_seq + 1;
    uint64_t oldest = sse_oldest();
    if (seq < oldest)
        seq = oldest;
    size_t n = 0;
    while (seq <= newest && n < max_out) {
        const struct boot_contrib_verdict_frame *frame = &g_ring[(seq - 1) % SSE_CAP];
        if (frame->seq == seq && sse_key_ok(frame, key))
            out[n++] = *frame;
        seq++;
    }
    *count_out = n;
}

bool boot_contrib_sse_drain(uint64_t after_seq, const char *key_filter_64hex,
                            struct boot_contrib_verdict_frame *out, size_t max_out,
                            size_t *count_out)
{
    if (!out || !count_out)
        return false;
    sse_lock();
    sse_copy_matches(after_seq, key_filter_64hex, out, max_out, count_out);
    zcl_mutex_unlock(&g_mu);
    return true;
}

static void sse_copy_str(char *dst, size_t cap, const char *src)
{
    size_t i = 0;
    if (!src)
        src = "";
    while (src[i] && i + 1 < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static int64_t sse_field_int(const struct json_value *obj, const char *key)
{
    const struct json_value *value = json_get(obj, key);
    if (!value || value->type != JSON_INT)
        return 0;
    return json_get_int(value);
}

static int sse_field_int32(const struct json_value *obj, const char *key)
{
    int64_t value = sse_field_int(obj, key);
    if (value > INT32_MAX || value < INT32_MIN)
        return 0;
    return (int)value;
}

static bool sse_frame_from_json(const char *text, size_t len,
                                struct boot_contrib_verdict_frame *frame)
{
    struct json_value obj;
    json_init(&obj);
    bool ok = json_read(&obj, text, len) && obj.type == JSON_OBJ;
    if (ok) {
        memset(frame, 0, sizeof *frame);
        sse_copy_str(frame->card_id, sizeof frame->card_id,
                     json_get_str(json_get(&obj, "card_id")));
        sse_copy_str(frame->contributor_key, sizeof frame->contributor_key,
                     json_get_str(json_get(&obj, "contributor_key")));
        sse_copy_str(frame->outcome, sizeof frame->outcome,
                     json_get_str(json_get(&obj, "outcome")));
        sse_copy_str(frame->reason_code, sizeof frame->reason_code,
                     json_get_str(json_get(&obj, "reason_code")));
        sse_copy_str(frame->landed_commit, sizeof frame->landed_commit,
                     json_get_str(json_get(&obj, "landed_commit")));
        frame->decided_at_unix = sse_field_int(&obj, "decided_at_unix");
        frame->tier = sse_field_int32(&obj, "tier");
        frame->rank = sse_field_int32(&obj, "rank");
    }
    json_free(&obj);
    return ok;
}

static bool sse_push_fields(struct json_value *obj,
                            const struct boot_contrib_verdict_frame *frame)
{
    return json_push_kv_str(obj, "schema", "zcl.contrib_verdict_sse.v1")
        && json_push_kv_int(obj, "seq", (int64_t)frame->seq)
        && json_push_kv_int(obj, "decided_at_unix", frame->decided_at_unix)
        && json_push_kv_str(obj, "card_id", frame->card_id)
        && json_push_kv_str(obj, "contributor_key", frame->contributor_key)
        && json_push_kv_str(obj, "outcome", frame->outcome)
        && json_push_kv_str(obj, "reason_code", frame->reason_code)
        && json_push_kv_str(obj, "landed_commit", frame->landed_commit)
        && json_push_kv_int(obj, "tier", frame->tier)
        && json_push_kv_int(obj, "rank", frame->rank);
}

bool boot_contrib_sse_format_data(const struct boot_contrib_verdict_frame *frame,
                                  char *out, size_t cap)
{
    if (!frame || !out || cap == 0 || frame->seq > (uint64_t)INT64_MAX)
        return false;
    struct json_value obj;
    json_init(&obj);
    json_set_object(&obj);
    bool ok = sse_push_fields(&obj, frame);
    size_t n = ok ? json_write(&obj, out, cap) : cap;
    json_free(&obj);
    return ok && n < cap;
}

static bool sse_take_line(const char *line, size_t len)
{
    struct boot_contrib_verdict_frame frame;
    if (memchr(line, '\0', len) || !sse_frame_from_json(line, len, &frame))
        return memchr(line, '\0', len) == NULL;
    return boot_contrib_sse_publish(&frame);
}

struct sse_feed {
    char line[SSE_LINE];
    size_t len;
    uint64_t pos;
    uint64_t line_at;
    bool bad;
};

static bool sse_feed_byte(struct sse_feed *feed, unsigned char c)
{
    if (c == 0 || (c != '\n' && feed->len + 1 >= sizeof feed->line)) {
        feed->bad = true;
        feed->pos = feed->line_at;
        return false;
    }
    feed->pos++;
    if (c != '\n') {
        feed->line[feed->len++] = (char)c;
        return true;
    }
    if (!sse_take_line(feed->line, feed->len)) {
        feed->bad = true;
        feed->pos = feed->line_at;
        return false;
    }
    feed->len = 0;
    feed->line_at = feed->pos;
    return true;
}

static bool sse_feed(struct sse_feed *feed, const char *data, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (!sse_feed_byte(feed, (unsigned char)data[i]))
            return false;
    }
    return true;
}

static bool sse_pull(struct platform_private_file *file, uint64_t *offset, uint64_t size)
{
    struct sse_feed feed = { .pos = *offset, .line_at = *offset };
    char chunk[SSE_CHUNK];
    bool read_ok = true;
    while (read_ok && !feed.bad && feed.pos < size) {
        uint64_t n = size - feed.pos;
        if (n > sizeof chunk)
            n = sizeof chunk;
        if (!platform_private_file_read_at(file, chunk, (size_t)n, feed.pos))
            read_ok = false;
        else if (!sse_feed(&feed, chunk, (size_t)n))
            break;
    }
    if (!read_ok || feed.bad || feed.len)
        *offset = feed.line_at;
    else
        *offset = feed.pos;
    return read_ok && !feed.bad;
}

static bool sse_note(const char *path, const struct platform_private_file_identity *id,
                     uint64_t size, bool *rotated)
{
    size_t n = strlen(path);
    bool same;
    bool shrunk;
    *rotated = false;
    if (n + 1 >= sizeof g_tail.path)
        return false;
    same = g_tail.have && strcmp(g_tail.path, path) == 0;
    if (same && (g_tail.id.volume != id->volume || g_tail.id.file != id->file))
        *rotated = true;
    shrunk = same && size < g_tail.size;
    if (!same || *rotated || shrunk || g_tail.offset > size)
        g_tail.offset = 0;
    memcpy(g_tail.path, path, n + 1);
    g_tail.id = *id;
    g_tail.size = size;
    g_tail.have = true;
    return true;
}

static bool sse_prepare(const char *path, struct platform_private_file *file,
                        uint64_t size, uint64_t *offset, bool global)
{
    struct platform_private_file_identity id;
    bool rotated = false;
    bool remembered;
    if (!platform_private_file_identity(file, &id))
        return false;
    sse_lock();
    remembered = sse_note(path, &id, size, &rotated);
    if (remembered && global)
        *offset = g_tail.offset;
    zcl_mutex_unlock(&g_mu);
    if (!remembered)
        return false;
    if (!global && (rotated || *offset > size))
        *offset = 0;
    return true;
}

static bool sse_poll_open(const char *path, uint64_t *offset, bool global, bool *moved)
{
    struct platform_private_file file;
    uint64_t size = 0;
    bool ok;
    *moved = false;
    platform_private_file_init(&file);
    errno = 0;
    if (!platform_private_file_open_observation(path, &file))
        return errno == ENOENT;
    if (!platform_private_file_size(&file, &size) ||
        !sse_prepare(path, &file, size, offset, global)) {
        platform_private_file_close(&file);
        return false;
    }
    *moved = true;
    ok = *offset >= size || sse_pull(&file, offset, size);
    platform_private_file_close(&file);
    return ok;
}

static void sse_save_offset(uint64_t offset)
{
    sse_lock();
    g_tail.offset = offset;
    zcl_mutex_unlock(&g_mu);
}

bool boot_contrib_sse_poll_verdicts_file(const char *path, uint64_t *offset_in_out)
{
    bool moved = false;
    bool ok;
    uint64_t owned = 0;
    if (!path)
        return false;
    /* One tail at a time. g_mu stays free during the read so publish can take it. */
    sse_ready();
    zcl_mutex_lock(&g_poll_mu);
    if (offset_in_out)
        ok = sse_poll_open(path, offset_in_out, false, &moved);
    else {
        ok = sse_poll_open(path, &owned, true, &moved);
        if (moved)
            sse_save_offset(owned);
    }
    zcl_mutex_unlock(&g_poll_mu);
    return ok;
}

#ifdef ZCL_TESTING
void boot_contrib_sse_test_reset(void)
{
    sse_ready();
    zcl_mutex_lock(&g_poll_mu);
    zcl_mutex_lock(&g_mu);
    memset(g_ring, 0, sizeof g_ring);
    memset(&g_tail, 0, sizeof g_tail);
    g_next = 1;
    zcl_mutex_unlock(&g_mu);
    zcl_mutex_unlock(&g_poll_mu);
}
#endif
