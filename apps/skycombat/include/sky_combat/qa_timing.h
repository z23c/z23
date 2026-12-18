/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* purpose: allocation-free per-frame timing summary for --qa-frames runs. */
#ifndef SKY_COMBAT_QA_TIMING_H
#define SKY_COMBAT_QA_TIMING_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "sky_combat/qa_frames.h"
#include "zplaytest/zplaytest.h"

/* Monotonic microseconds; the origin is arbitrary, only differences matter.
 * Defined in qa_timing.c, which includes no raylib (windows.h clashes with it). */
uint64_t sky_qa_now_us(void);

/* Fixed storage sized for the QA frame ceiling: recording never allocates. */
struct sky_qa_timing {
    uint64_t start_us;       /* sampled at main entry */
    uint64_t first_frame_us; /* start to the end of the first presented frame */
    struct zplaytest_tape tape;
    struct zprofile_ring profile;
    struct zplaytest_frame frames[SKY_COMBAT_QA_FRAMES_MAX];
    struct zprofile_sample samples[SKY_COMBAT_QA_FRAMES_MAX];
};

struct sky_qa_summary {
    unsigned frames;
    uint64_t first_frame_us;
    uint32_t min_us, median_us, p95_us, p99_us, max_us;
    uint64_t state_digest;   /* simulation state at the last frame (see the game) */
    uint32_t tape_frames;
    uint64_t tape_digest;
};

static inline void sky_qa_timing_begin(struct sky_qa_timing *timing, uint64_t now_us)
{
    timing->start_us = now_us;
    timing->first_frame_us = 0;
    zplaytest_tape_init(&timing->tape, timing->frames, SKY_COMBAT_QA_FRAMES_MAX);
    zprofile_ring_init(&timing->profile, timing->samples, SKY_COMBAT_QA_FRAMES_MAX);
}

/* Keep the tape and profile aligned, even at the QA ceiling. */
static inline void sky_qa_timing_record(struct sky_qa_timing *timing,
                                        uint64_t began_us, uint64_t ended_us,
                                        struct zplaytest_frame input)
{
    input.tick = timing->tape.count;
    if (!zplaytest_tape_append(&timing->tape, &input)) return;
    uint64_t span = ended_us >= began_us ? ended_us - began_us : 0;
    if (span > UINT32_MAX) span = UINT32_MAX;
    if (input.tick == 0)
        timing->first_frame_us = ended_us >= timing->start_us ? ended_us - timing->start_us : 0;
    struct zprofile_sample sample = {.frame_us = (uint32_t)span};
    zprofile_ring_push(&timing->profile, &sample);
}

static inline bool sky_qa_timing_summarize(const struct sky_qa_timing *timing,
                                           struct sky_qa_summary *out)
{
    uint32_t scratch[SKY_COMBAT_QA_FRAMES_MAX];
    struct zprofile_stats stats;
    if (!timing || !out || !zprofile_ring_stats(&timing->profile, scratch,
            SKY_COMBAT_QA_FRAMES_MAX, 16667u, &stats)) return false;
    /* Hash the SDK wire representation, independent of padding and byte order. */
    unsigned char wire[ZPLAYTEST_TAPE_HEADER + SKY_COMBAT_QA_FRAMES_MAX * ZPLAYTEST_FRAME_BYTES];
    size_t size = zplaytest_tape_serialize(&timing->tape, wire, sizeof(wire));
    if (!size || timing->tape.count != stats.n) return false;
    *out = (struct sky_qa_summary){
        .frames = stats.n, .first_frame_us = timing->first_frame_us,
        .min_us = stats.min_us, .median_us = stats.p50_us, .p95_us = stats.p95_us,
        .p99_us = stats.p99_us, .max_us = stats.max_us,
        .tape_frames = timing->tape.count,
        .tape_digest = zplaytest_digest_step(0, timing->tape.count, wire, size)
    };
    return true;
}

/* FNV-1a over fixed-width values: stable across runs and platforms. */
#define SKY_QA_DIGEST_SEED UINT64_C(0xcbf29ce484222325)
static inline uint64_t sky_qa_digest_u32(uint64_t digest, uint32_t value)
{
    for (unsigned shift = 0; shift < 32; shift += 8)
        digest = (digest ^ ((value >> shift) & 0xffu)) * UINT64_C(0x100000001b3);
    return digest;
}
static inline uint64_t sky_qa_digest_i32(uint64_t digest, int value)
{
    return sky_qa_digest_u32(digest, (uint32_t)value);
}
static inline uint64_t sky_qa_digest_f32(uint64_t digest, float value)
{
    uint32_t bits;
    memcpy(&bits, &value, sizeof(bits));
    return sky_qa_digest_u32(digest, bits);
}

/* The one machine-readable line: key=value pairs, space separated, no newline. */
static inline bool sky_qa_summary_format(const struct sky_qa_summary *s, char *buffer, size_t capacity)
{
    int n = snprintf(buffer, capacity,
        "QA_FRAME_TIMES frames=%u first_frame_us=%llu min_us=%u median_us=%u p95_us=%u p99_us=%u max_us=%u state_digest=%016llx",
        s->frames, (unsigned long long)s->first_frame_us, s->min_us, s->median_us,
        s->p95_us, s->p99_us, s->max_us, (unsigned long long)s->state_digest);
    return n > 0 && (size_t)n < capacity;
}
/* Strings are borrowed from the current GL context until the report is written. */
struct sky_qa_gpu_info {
    const char *api, *vendor, *renderer, *version;
    bool software_renderer, hardware_verified;
};

static inline bool sky_qa_contains_lower(const char *text, const char *lower)
{
    if (!text) return false;
    for (; *text; ++text) {
        size_t i = 0;
        while (lower[i]) {
            unsigned char c = (unsigned char)text[i];
            if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
            if (c != lower[i]) break;
            ++i;
        }
        if (!lower[i]) return true;
    }
    return false;
}

static inline bool sky_qa_renderer_is_software(const char *vendor, const char *renderer)
{
    static const char *const markers[] = {
        "llvmpipe", "softpipe", "swrast", "swiftshader", "lavapipe",
        "microsoft basic render", "gdi generic", "mesa offscreen", "apple software",
        "software rasterizer"
    };
    if (!renderer || !*renderer) return true;
    for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); ++i)
        if (sky_qa_contains_lower(renderer, markers[i]) ||
            sky_qa_contains_lower(vendor, markers[i])) return true;
    return false;
}

static inline void sky_qa_gpu_info_populate(struct sky_qa_gpu_info *out, const char *api,
    const char *vendor, const char *renderer, const char *version, unsigned frames)
{
    if (!out) return;
    bool software = sky_qa_renderer_is_software(vendor, renderer);
    *out = (struct sky_qa_gpu_info){
        .api = api ? api : "", .vendor = vendor ? vendor : "",
        .renderer = renderer ? renderer : "", .version = version ? version : "",
        .software_renderer = software,
        .hardware_verified = frames > 0 && !software && vendor && *vendor && renderer && *renderer
    };
}

static inline bool sky_qa_json_string(const char *text, char *buffer, size_t capacity, size_t *used)
{
    static const char hex[] = "0123456789abcdef";
    if (!text || capacity - *used < 2) return false;
    buffer[(*used)++] = '"';
    for (; *text; ++text) {
        unsigned char c = (unsigned char)*text;
        size_t width = c < 0x20 ? 6 : (c == '"' || c == '\\') ? 2 : 1;
        if (capacity - *used <= width) return false;
        if (width == 6) {
            memcpy(buffer + *used, "\\u00", 4);
            *used += 4;
            buffer[(*used)++] = hex[c >> 4];
            buffer[(*used)++] = hex[c & 15];
        } else {
            if (width == 2) buffer[(*used)++] = '\\';
            buffer[(*used)++] = *text;
        }
    }
    buffer[(*used)++] = '"';
    return true;
}

static inline bool sky_qa_gpu_report_format(const struct sky_qa_gpu_info *gpu,
    const struct sky_qa_summary *s, char *buffer, size_t capacity)
{
    if (!gpu || !s || !buffer || !capacity) return false;
    const char *values[] = {gpu->api, gpu->vendor, gpu->renderer, gpu->version};
    static const char *const keys[] = {
        "QA_GPU_REPORT {\"api\":", ",\"vendor\":", ",\"renderer\":", ",\"version\":"
    };
    size_t used = 0;
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
        size_t length = strlen(keys[i]);
        if (capacity - used < length) return false;
        memcpy(buffer + used, keys[i], length);
        used += length;
        if (!sky_qa_json_string(values[i], buffer, capacity, &used)) return false;
    }
    int n = snprintf(buffer + used, capacity - used,
        ",\"software_renderer\":%s,\"hardware_verified\":%s,\"frames\":%u,"
        "\"first_frame_us\":%llu,\"min_us\":%u,\"median_us\":%u,\"p95_us\":%u,"
        "\"p99_us\":%u,\"max_us\":%u,\"state_digest\":\"%016llx\","
        "\"frame_min_us\":%u,\"frame_p50_us\":%u,\"frame_p95_us\":%u,"
        "\"frame_max_us\":%u,\"tape_frames\":%u,\"tape_digest\":\"%016llx\"}",
        gpu->software_renderer ? "true" : "false",
        gpu->hardware_verified && s->frames && !gpu->software_renderer ? "true" : "false",
        s->frames, (unsigned long long)s->first_frame_us, s->min_us, s->median_us,
        s->p95_us, s->p99_us, s->max_us, (unsigned long long)s->state_digest,
        s->min_us, s->median_us, s->p95_us, s->max_us, s->tape_frames,
        (unsigned long long)s->tape_digest);
    return n > 0 && (size_t)n < capacity - used;
}

#endif
