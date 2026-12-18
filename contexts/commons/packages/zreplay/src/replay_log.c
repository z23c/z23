/* SPDX-License-Identifier: Apache-2.0 */
#include "zrep_internal.h"

#include <string.h>

enum { header = 24, trailer = 8 };
#define ZRP_MAGIC UINT32_C(0x314b525a)

bool zrp_append(zrp_log *log, uint32_t input, const void *state)
{
    if (!log || !state || log->ticks == UINT32_MAX)
        return false;
    uint32_t tick = log->ticks, n = log->run_count;
    zrp_storage s = log->storage;
    bool changed = !n || s.runs[n - 1].input != input;
    if (!zrp_fits(log, tick + 1, n + changed))
        return false;
    if (changed)
        s.runs[log->run_count++] = (zrp_run){tick, input};
    s.hashes[tick] = zrp_fold(ZRP_SEED, state, log->state_bytes);
    if (tick % log->interval == 0) {
        size_t offset = (size_t)(tick / log->interval) * log->state_bytes;
        memmove(s.frames + offset, state, log->state_bytes);
    }
    ++log->ticks;
    return true;
}

static size_t frame_size(const zrp_log *log)
{
    return zrp_frames(log->ticks, log->interval) * log->state_bytes;
}

size_t zrp_wire_size(const zrp_log *log)
{
    if (!log || !zrp_fits(log, log->ticks, log->run_count))
        return 0;
    size_t bytes = frame_size(log);
    uint64_t meta = header + trailer + 8 * ((uint64_t)log->run_count + log->ticks);
    return meta > SIZE_MAX - bytes ? 0 : (size_t)meta + bytes;
}

typedef struct {
    uint8_t *out;
    uint64_t hash;
} writer;

static void emit(writer *w, const uint8_t *p, size_t n)
{
    w->hash = zrp_fold(w->hash, p, n);
    if (w->out) {
        memcpy(w->out, p, n);
        w->out += n;
    }
}

static void number(writer *w, uint64_t value, unsigned width)
{
    uint8_t buf[8];
    for (unsigned i = 0; i < width; ++i)
        buf[i] = (uint8_t)(value >> (8 * i));
    emit(w, buf, width);
}

static uint64_t encode(const zrp_log *log, uint8_t *out)
{
    writer w = {out, ZRP_SEED};
    number(&w, ZRP_MAGIC, 4);
    number(&w, 1, 4);
    number(&w, log->interval, 4);
    number(&w, log->state_bytes, 4);
    number(&w, log->ticks, 4);
    number(&w, log->run_count, 4);
    for (uint32_t i = 0; i < log->run_count; ++i) {
        number(&w, log->storage.runs[i].start, 4);
        number(&w, log->storage.runs[i].input, 4);
    }
    for (uint32_t i = 0; i < log->ticks; ++i)
        number(&w, log->storage.hashes[i], 8);
    emit(&w, log->storage.frames, frame_size(log));
    uint64_t digest = w.hash;
    if (out)
        number(&w, digest, 8);
    return digest;
}

uint64_t zrp_digest(const zrp_log *log)
{
    return zrp_wire_size(log) ? encode(log, NULL) : 0;
}

bool zrp_serialize(const zrp_log *log, uint8_t *out, size_t capacity)
{
    size_t bytes = zrp_wire_size(log);
    if (!bytes || !out || capacity < bytes)
        return false;
    encode(log, out);
    return true;
}

static uint64_t read_le(const uint8_t *p, unsigned width)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static zrp_run read_run(const uint8_t *p)
{
    return (zrp_run){(uint32_t)read_le(p, 4), (uint32_t)read_le(p + 4, 4)};
}

static bool valid_runs(const zrp_log *log, const uint8_t *p)
{
    if ((!log->ticks) != (!log->run_count) || log->run_count > log->ticks)
        return false;
    zrp_run prev = {0};
    for (uint32_t i = 0; i < log->run_count; ++i, p += 8) {
        zrp_run r = read_run(p);
        if (r.start >= log->ticks || (!i && r.start != 0))
            return false;
        if (i && (r.start <= prev.start || r.input == prev.input))
            return false;
        prev = r;
    }
    return true;
}

static bool valid_frames(const zrp_log *log, const uint8_t *hashes)
{
    const uint8_t *frames = hashes + (size_t)log->ticks * 8;
    size_t count = zrp_frames(log->ticks, log->interval);
    for (size_t i = 0; i < count; ++i) {
        uint64_t expected = read_le(hashes + i * log->interval * 8, 8);
        if (expected != zrp_fold(ZRP_SEED, frames + i * log->state_bytes, log->state_bytes))
            return false;
    }
    return true;
}

bool zrp_deserialize(zrp_log *log, const uint8_t *data, size_t size)
{
    if (!log || !data || size < header + trailer || read_le(data, 4) != ZRP_MAGIC ||
        read_le(data + 4, 4) != 1 || read_le(data + 8, 4) != log->interval ||
        read_le(data + 12, 4) != log->state_bytes)
        return false;
    zrp_log next = *log;
    next.ticks = (uint32_t)read_le(data + 16, 4);
    next.run_count = (uint32_t)read_le(data + 20, 4);
    if (zrp_wire_size(&next) != size ||
        zrp_fold(ZRP_SEED, data, size - trailer) != read_le(data + size - trailer, 8))
        return false;
    const uint8_t *runs = data + header;
    const uint8_t *hashes = runs + (size_t)next.run_count * 8;
    if (!valid_runs(&next, runs) || !valid_frames(&next, hashes))
        return false;
    for (size_t i = 0; i < next.run_count; ++i)
        next.storage.runs[i] = read_run(runs + i * 8);
    for (size_t i = 0; i < next.ticks; ++i)
        next.storage.hashes[i] = read_le(hashes + i * 8, 8);
    memcpy(next.storage.frames, hashes + (size_t)next.ticks * 8, frame_size(&next));
    *log = next;
    return true;
}
