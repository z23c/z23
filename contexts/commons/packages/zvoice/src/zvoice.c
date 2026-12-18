/* SPDX-License-Identifier: Apache-2.0 */
#include "zvoice_internal.h"

#include <math.h>

uint8_t zvoice_mulaw_encode(int16_t sample)
{
    int32_t magnitude = sample < 0 ? -(int32_t)sample : sample;
    magnitude = (magnitude > 32635 ? 32635 : magnitude) + 132;
    unsigned exponent = 0;
    while (magnitude >= (256L << exponent)) ++exponent;
    unsigned fraction = (magnitude >> (exponent + 3)) & 15;
    return (uint8_t)((sample < 0 ? 0x7f : 0xff) ^ (exponent << 4) ^ fraction);
}

int16_t zvoice_mulaw_decode(uint8_t code)
{
    unsigned bits = code ^ 0xff;
    int32_t value = ((132L + 8 * (bits & 15)) << ((bits >> 4) & 7)) - 132;
    return (int16_t)((bits & 128) ? -value : value);
}

bool zvoice_vad_frame(zvoice_vad *vad, const zvoice_frame *frame)
{
    uint64_t energy = 0;
    unsigned crossings = 0;
    for (int i = 0; i < ZVOICE_SAMPLES; ++i) {
        int32_t x = frame->pcm[i];
        energy += (uint64_t)(x * x);
        if (i && (x < 0) != (frame->pcm[i-1] < 0)) ++crossings;
    }
    // Squaring the threshold gives the same comparison as integer RMS.
    uint64_t threshold = vad->min_rms;
    if (energy >= threshold * threshold * ZVOICE_SAMPLES && crossings <= vad->max_crossings) {
        vad->remaining = vad->hangover;
        return true;
    }
    if (!vad->remaining) return false;
    --vad->remaining;
    return true;
}

bool zvoice_jitter_push(zvoice_jitter_buf *b, uint16_t seq, const zvoice_frame *in)
{
    if (!b->started) {
        b->started = true;
        b->next = seq;
        b->target = 2;
        b->delay = 1;
    }
    unsigned slot = seq % ZVOICE_RING;
    if ((uint16_t)(seq - b->next) >= ZVOICE_RING || b->present[slot]) return false;
    b->slots[slot] = *in;
    b->present[slot] = true;
    return true;
}

static void conceal(zvoice_jitter_buf *b, zvoice_frame *out)
{
    for (int i = 0; i < ZVOICE_SAMPLES; ++i)
        out->pcm[i] = (int16_t)((int32_t)b->last.pcm[i] * (ZVOICE_SAMPLES-1-i)
                                / (ZVOICE_SAMPLES-1));
    b->last = (zvoice_frame){0};
    b->stable = 0;
    if (b->target < 5) {
        ++b->target;
        b->delay = 1;
    }
}

zvoice_result zvoice_jitter_pop(zvoice_jitter_buf *b, zvoice_frame *out)
{
    if (!b->started || b->delay) {
        if (b->delay) --b->delay;
        *out = (zvoice_frame){0};
        return ZVOICE_WAIT;
    }
    unsigned slot = b->next++ % ZVOICE_RING;
    if (!b->present[slot]) {
        conceal(b, out);
        return ZVOICE_PLC;
    }
    b->present[slot] = false;
    *out = b->last = b->slots[slot];
    // Remove one buffered frame after a sustained clean run.
    if (b->stable < 64) ++b->stable;
    if (b->stable == 64 && b->target > 1 && b->present[b->next % ZVOICE_RING]) {
        b->present[b->next++ % ZVOICE_RING] = false;
        --b->target;
        b->stable = 0;
    }
    return ZVOICE_AUDIO;
}

void zvoice_spatial_mix(const zvoice_frame *in, zvoice_position p,
                        int16_t stereo[2 * ZVOICE_SAMPLES])
{
    double distance = hypot(hypot(p.x, p.y), p.z);
    if (!isfinite(distance)) return;
    double scale = fmax(1.0, distance);
    double pan = fmax(-1.0, fmin(1.0, p.x / scale));
    double left = (1.0 - fmax(0.0, pan)) / scale;
    double right = (1.0 + fmin(0.0, pan)) / scale;
    for (int i = 0; i < ZVOICE_SAMPLES; ++i) {
        stereo[2*i] = clip(stereo[2*i] + (int32_t)round(in->pcm[i] * left));
        stereo[2*i+1] = clip(stereo[2*i+1] + (int32_t)round(in->pcm[i] * right));
    }
}

bool zvc_spatial_mix(const int16_t *mono, size_t n, double distance,
                     double azimuth, int16_t *stereo, size_t capacity)
{
    if (!mono || !stereo || !valid_count(n) || capacity < 2*n ||
        !isfinite(distance) || distance < 0 || !isfinite(azimuth)) return false;
    double pan = sin(azimuth);
    double gain = 1 / (1 + distance);
    double left = gain * sqrt((1 - pan) / 2);
    double right = gain * sqrt((1 + pan) / 2);
    for (size_t i = 0; i < n; ++i) {
        stereo[2*i] = clip(stereo[2*i] + (int)(mono[i] * left));
        stereo[2*i+1] = clip(stereo[2*i+1] + (int)(mono[i] * right));
    }
    return true;
}

static uint64_t rotate(uint64_t x, unsigned k)
{
    return (x << k) | (x >> (64 - k));
}

static void permute(uint64_t a[25])
{
    static const unsigned offsets[] = {
        1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44
    };
    static const unsigned lanes[] = {
        10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1
    };
    uint8_t rc = 1;
    for (int round = 0; round < 24; ++round) {
        uint64_t c[5];
        for (int i = 0; i < 5; ++i)
            c[i] = a[i] ^ a[i+5] ^ a[i+10] ^ a[i+15] ^ a[i+20];
        for (int i = 0; i < 25; ++i)
            a[i] ^= c[(i+4)%5] ^ rotate(c[(i+1)%5], 1);
        uint64_t t = a[1];
        for (int i = 0; i < 24; ++i) {
            uint64_t next = a[lanes[i]];
            a[lanes[i]] = rotate(t, offsets[i]);
            t = next;
        }
        for (int y = 0; y < 25; y += 5) {
            for (int i = 0; i < 5; ++i) c[i] = a[y+i];
            for (int i = 0; i < 5; ++i)
                a[y+i] = c[i] ^ (~c[(i+1)%5] & c[(i+2)%5]);
        }
        for (int j = 0; j < 7; ++j) {
            a[0] ^= (uint64_t)(rc & 1) << ((1 << j) - 1);
            rc = (uint8_t)((rc << 1) ^ ((rc & 128) ? 0x71 : 0));
        }
    }
}

/* SHA3-256, little-endian rate lanes. */
bool zvc_digest(const uint8_t *data, size_t bytes, uint8_t out[32])
{
    if ((!data && bytes) || !out) return false;
    uint64_t a[25] = {0};
    unsigned pos = 0;
    for (size_t i = 0; i < bytes; ++i) {
        a[pos/8] ^= (uint64_t)data[i] << (8 * (pos % 8));
        if (++pos == 136) {
            permute(a);
            pos = 0;
        }
    }
    a[pos/8] ^= UINT64_C(6) << (8 * (pos % 8));
    a[16] ^= UINT64_C(1) << 63;
    permute(a);
    for (int i = 0; i < 32; ++i) out[i] = (uint8_t)(a[i/8] >> (8 * (i % 8)));
    return true;
}
