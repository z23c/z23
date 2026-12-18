/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdelta/zdelta.h"

#include <string.h>

enum { HEADER = 36, BASE_LEN = 8, TARGET_LEN = 12, BASE_HASH = 16, TARGET_HASH = 24, COUNT = 32 };
static const uint8_t prefix[] = { 'Z', 'D', 'L', 'T', 1, 0, 0, 0 };

struct span {
    const void *data;
    uint32_t len;
};

/* Writable entries come first. Compare address differences without adding lengths. */
static bool separate(const struct span *s, unsigned writes, unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        if (!s[i].len)
            continue;
        uintptr_t a = (uintptr_t)s[i].data;
        if (!s[i].data || s[i].len - 1 > UINTPTR_MAX - a)
            return false;
        for (unsigned j = 0; j < i && j < writes; ++j) {
            if (!s[j].len)
                continue;
            uintptr_t b = (uintptr_t)s[j].data;
            if (a >= b ? a - b < s[j].len : b - a < s[i].len)
                return false;
        }
    }
    return true;
}

static uint64_t digest(const uint8_t *p, uint32_t n)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (uint32_t i = 0; i < n; ++i)
        h = (h ^ p[i]) * UINT64_C(1099511628211);
    return h;
}

static uint64_t read_le(const uint8_t *p, unsigned width)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static void write_le(uint8_t *p, uint64_t value, unsigned width)
{
    for (unsigned i = 0; i < width; ++i)
        p[i] = (uint8_t)(value >> (8 * i));
}

static void emit(uint8_t *p, bool copy, const uint8_t *target, uint32_t start, uint32_t n)
{
    if (copy) {
        p[0] = ZDL_OP_COPY;
        write_le(p + 1, start, 4);
        write_le(p + 5, n, 4);
    } else {
        p[0] = ZDL_OP_LIT;
        write_le(p + 1, n, 4);
        memcpy(p + 5, target + start, n);
    }
}

/* The writing pass follows a successful sizing pass over the same inputs. */
static bool runs(const uint8_t *base, uint32_t bn, const uint8_t *target, uint32_t tn,
                 uint8_t *out, uint32_t *size)
{
    uint32_t pos = 0, count = 0;
    uint64_t bytes = HEADER;
    while (pos < tn) {
        uint32_t start = pos;
        bool copy = pos < bn && base[pos] == target[pos];
        do {
            ++pos;
        } while (pos < tn && (pos < bn && base[pos] == target[pos]) == copy);
        uint32_t n = pos - start;
        uint64_t cost = copy ? 9 : UINT64_C(5) + n;
        if (cost > UINT32_MAX - bytes)
            return false;
        if (out)
            emit(out + bytes, copy, target, start, n);
        bytes += cost;
        ++count;
    }
    if (out)
        write_le(out + COUNT, count, 4);
    *size = (uint32_t)bytes;
    return true;
}

bool zdelta_measure(const uint8_t *base, uint32_t bn, const uint8_t *target, uint32_t tn,
                    uint32_t *size)
{
    const struct span s[] = { { size, sizeof *size }, { base, bn }, { target, tn } };
    return separate(s, 1, 3) && runs(base, bn, target, tn, NULL, size);
}

bool zdelta_compute(const uint8_t *base, uint32_t bn, const uint8_t *target, uint32_t tn,
                    uint8_t *out, uint32_t cap, uint32_t *size)
{
    const struct span s[] = {
        { size, sizeof *size }, { out, cap }, { base, bn }, { target, tn }
    };
    uint32_t needed;
    if (!separate(s, 2, 4) || !zdelta_measure(base, bn, target, tn, &needed) || cap < needed)
        return false;
    memcpy(out, prefix, sizeof prefix);
    write_le(out + BASE_LEN, bn, 4);
    write_le(out + TARGET_LEN, tn, 4);
    write_le(out + BASE_HASH, digest(base, bn), 8);
    write_le(out + TARGET_HASH, digest(target, tn), 8);
    return runs(base, bn, target, tn, out, size) && *size == needed;
}

struct operation {
    uint32_t offset, len, bytes;
};

static bool decode(const uint8_t *p, uint32_t left, uint32_t bn, struct operation *op)
{
    if (left < 5)
        return false;
    op->offset = 0;
    if (*p == ZDL_OP_COPY) {
        if (left < 9)
            return false;
        op->offset = read_le(p + 1, 4);
        op->len = read_le(p + 5, 4);
        op->bytes = 9;
        return op->len && op->offset <= bn && op->len <= bn - op->offset;
    }
    if (*p != ZDL_OP_LIT)
        return false;
    op->len = read_le(p + 1, 4);
    if (!op->len || op->len > left - 5)
        return false;
    op->bytes = 5 + op->len;
    return true;
}

static bool stream(const uint8_t *d, uint32_t len, uint32_t bn, uint32_t tn,
                   const uint8_t *base, uint8_t *out)
{
    uint32_t count = read_le(d + COUNT, 4);
    uint32_t pos = HEADER, written = 0;
    for (uint32_t i = 0; i < count; ++i) {
        struct operation op;
        if (!decode(d + pos, len - pos, bn, &op) || op.len > tn - written)
            return false;
        if (out) {
            const uint8_t *src = d[pos] == ZDL_OP_COPY ? base + op.offset : d + pos + 5;
            memcpy(out + written, src, op.len);
        }
        pos += op.bytes;
        written += op.len;
    }
    return pos == len && written == tn;
}

bool zdelta_validate(const uint8_t *d, uint32_t len, uint32_t *bn, uint32_t *tn)
{
    const struct span s[] = { { bn, sizeof *bn }, { tn, sizeof *tn }, { d, len } };
    if (!separate(s, 2, 3) || len < HEADER || memcmp(d, prefix, sizeof prefix))
        return false;
    uint32_t b = read_le(d + BASE_LEN, 4), t = read_le(d + TARGET_LEN, 4);
    if (!stream(d, len, b, t, NULL, NULL))
        return false;
    *bn = b;
    *tn = t;
    return true;
}

bool zdelta_apply(const uint8_t *base, uint32_t bn, const uint8_t *d, uint32_t len,
                  uint8_t *out, uint32_t cap, uint32_t *size)
{
    const struct span s[] = { { size, sizeof *size }, { out, cap }, { base, bn }, { d, len } };
    uint32_t b, t;
    if (!separate(s, 2, 4) || !zdelta_validate(d, len, &b, &t) || b != bn || t > cap)
        return false;
    if (digest(base, bn) != read_le(d + BASE_HASH, 8))
        return false;
    if (!stream(d, len, b, t, base, out) || digest(out, t) != read_le(d + TARGET_HASH, 8)) {
        if (t)
            memset(out, 0, t);
        return false;
    }
    *size = t;
    return true;
}

bool zdelta_compose(const uint8_t *base, uint32_t bn,
                    const uint8_t *d1, uint32_t n1, const uint8_t *d2, uint32_t n2,
                    uint8_t *scratch, uint32_t room, uint8_t *out, uint32_t cap, uint32_t *size)
{
    const struct span s[] = {
        { size, sizeof *size }, { scratch, room }, { out, cap },
        { base, bn }, { d1, n1 }, { d2, n2 }
    };
    uint32_t b, m, m2, t;
    if (!separate(s, 3, 6) || !zdelta_validate(d1, n1, &b, &m) || b != bn ||
        !zdelta_validate(d2, n2, &m2, &t) || m != m2 || m > room || t > room - m)
        return false;
    uint8_t *final = m ? scratch + m : scratch;
    return zdelta_apply(base, bn, d1, n1, scratch, m, &m) &&
           zdelta_apply(scratch, m, d2, n2, final, t, &t) &&
           zdelta_compute(base, bn, final, t, out, cap, size);
}
