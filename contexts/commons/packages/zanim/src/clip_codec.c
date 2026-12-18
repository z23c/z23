/* SPDX-License-Identifier: Apache-2.0 */
#include "zanim_internal.h"
#include <float.h>

static_assert(sizeof(float) == 4 && FLT_RADIX == 2 && FLT_MANT_DIG == 24 &&
              FLT_MAX_EXP == 128, "binary32 track bounds required");

enum { header = 12, bounds = 24, sample = 12, trailer = 4 };
typedef struct { float lo[3], hi[3]; } box;

uint32_t zanim_digest(const uint8_t *bytes, size_t length)
{
    uint32_t crc = UINT32_MAX;
    if (!bytes)
        return 0;
    for (size_t i = 0; i < length; ++i) {
        crc ^= bytes[i];
        for (int j = 0; j < 8; ++j)
            crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0u);
    }
    return ~crc;
}

size_t zanim_clip_size(uint32_t bones, uint32_t frames)
{
    if (!bones || !frames || (uint64_t)bones * frames > SIZE_MAX / sizeof(zanim_trs))
        return 0;
    return header + bones * (bounds + sample * (size_t)frames) + trailer;
}

static void put(uint8_t *p, uint64_t value, unsigned n)
{
    for (unsigned i = 0; i < n; ++i)
        p[i] = (uint8_t)(value >> (8*i));
}

static uint64_t get(const uint8_t *p, unsigned n)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < n; ++i)
        value |= (uint64_t)p[i] << (8*i);
    return value;
}

static void put_float(uint8_t *p, float f)
{
    uint32_t u;
    memcpy(&u, &f, sizeof u);
    put(p, u, 4);
}

static float get_float(const uint8_t *p)
{
    uint32_t u = (uint32_t)get(p, 4);
    float f;
    memcpy(&f, &u, sizeof f);
    return f;
}

/* Symmetric codes 0..32766 represent [-1/sqrt(2), 1/sqrt(2)].
 * Omitting the largest magnitude bounds the reconstruction condition. */
static const double factor = 16383 * 1.4142135623730951;

static void pack_rotation(uint8_t *p, zanim_quat q)
{
    q = qnorm(q);
    double v[] = {q.x, q.y, q.z, q.w};
    unsigned k = 0;
    for (unsigned i = 1; i < 4; ++i)
        if (fabs(v[i]) > fabs(v[k]))
            k = i;
    uint64_t bits = k;
    unsigned shift = 2;
    for (unsigned i = 0; i < 4; ++i) {
        if (i == k)
            continue;
        double x = v[k] < 0 ? -v[i] : v[i];
        bits |= (uint64_t)(16383 + lround(x * factor)) << shift;
        shift += 15;
    }
    put(p, bits, 6);
}

static int unpack_rotation(const uint8_t *p, zanim_quat *q)
{
    uint64_t bits = get(p, 6);
    unsigned k = bits & 3;
    bits >>= 2;
    double v[4], sum = 0, largest = 0;
    for (unsigned i = 0; i < 4; ++i) {
        if (i == k)
            continue;
        int code = bits & 32767;
        if (code == 32767)
            return -1;
        bits >>= 15;
        v[i] = (code - 16383) / factor;
        sum += v[i]*v[i];
        largest = fmax(largest, fabs(v[i]));
    }
    if (bits || sum > 1)
        return -1;
    v[k] = sqrt(1 - sum);
    if (largest > v[k] + 0.0001)
        return -1;
    *q = qnorm((zanim_quat){v[0], v[1], v[2], v[3]});
    return 0;
}

static box track_bounds(const zanim_trs *track, size_t stride, uint32_t frames)
{
    box b = {{FLT_MAX, FLT_MAX, FLT_MAX}, {-FLT_MAX, -FLT_MAX, -FLT_MAX}};
    for (uint32_t i = 0; i < frames; ++i) {
        zanim_vec3 t = track[i*stride].t;
        float x[] = {t.x, t.y, t.z};
        for (int j = 0; j < 3; ++j) {
            b.lo[j] = fminf(b.lo[j], x[j]);
            b.hi[j] = fmaxf(b.hi[j], x[j]);
        }
    }
    return b;
}

static void pack_sample(uint8_t *p, const box *b, zanim_trs pose)
{
    pack_rotation(p, pose.r);
    double x[] = {pose.t.x, pose.t.y, pose.t.z};
    for (int j = 0; j < 3; ++j) {
        double span = (double)b->hi[j] - b->lo[j];
        double u = span ? (x[j] - b->lo[j]) / span : 0;
        put(p + 6 + 2*j, lround(u * 65535), 2);
    }
}

int zanim_encode(const zanim_trs *poses, uint32_t bones, uint32_t frames,
                 uint8_t *blob, size_t capacity)
{
    size_t n = zanim_clip_size(bones, frames);
    if (!poses || !blob || !n || capacity < n)
        return -1;
    for (size_t i = 0; i < (size_t)bones * frames; ++i)
        if (!rigid(poses[i]))
            return -1;
    memcpy(blob, "ZAN1", 4);
    put(blob + 4, bones, 4);
    put(blob + 8, frames, 4);
    uint8_t *p = blob + header;
    for (uint32_t i = 0; i < bones; ++i) {
        box b = track_bounds(poses+i, bones, frames);
        for (int j = 0; j < 3; ++j) {
            put_float(p + 4*j, b.lo[j]);
            put_float(p + 12 + 4*j, b.hi[j]);
        }
        p += bounds;
        for (size_t f = 0; f < frames; ++f, p += sample)
            pack_sample(p, &b, poses[f*bones+i]);
    }
    put(p, zanim_digest(blob, n-trailer), trailer);
    return 0;
}

static int read_bounds(const uint8_t *p, box *b)
{
    for (int j = 0; j < 3; ++j) {
        b->lo[j] = get_float(p + 4*j);
        b->hi[j] = get_float(p + 12 + 4*j);
        if (!finf(b->lo[j]) || !finf(b->hi[j]) || b->lo[j] > b->hi[j])
            return -1;
    }
    return 0;
}

static int unpack_sample(const uint8_t *p, const box *b, zanim_trs *out)
{
    zanim_quat r;
    if (unpack_rotation(p, &r))
        return -1;
    float t[3];
    for (int j = 0; j < 3; ++j) {
        unsigned code = (unsigned)get(p + 6 + 2*j, 2);
        if (b->hi[j] == b->lo[j] && code)
            return -1;
        t[j] = ((65535 - code)*(double)b->lo[j] + code*(double)b->hi[j]) / 65535;
    }
    *out = (zanim_trs){{t[0], t[1], t[2]}, r, {1, 1, 1}};
    return 0;
}

int zanim_decode(const uint8_t *blob, size_t length, uint32_t bones,
                 uint32_t frames, zanim_trs *poses)
{
    size_t n = zanim_clip_size(bones, frames);
    if (!blob || !poses || !n || length != n)
        return -1;
    if (memcmp(blob, "ZAN1", 4) || get(blob+4, 4) != bones || get(blob+8, 4) != frames)
        return -1;
    if (get(blob+n-trailer, trailer) != zanim_digest(blob, n-trailer))
        return -1;
    const uint8_t *p = blob + header;
    for (uint32_t i = 0; i < bones; ++i) {
        box b;
        if (read_bounds(p, &b))
            return -1;
        p += bounds;
        for (size_t f = 0; f < frames; ++f, p += sample)
            if (unpack_sample(p, &b, &poses[f*bones+i]))
                return -1;
    }
    return 0;
}
