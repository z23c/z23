/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: damped parallel-comb and all-pass room reverberation. */

#include "zaudio/zaudio.h"
#include "zaudio_internal.h"

#include <math.h>
#include <string.h>

#define ZAUD_MAX_FEEDBACK 0.97
#define ZAUD_DIFFUSION 0.5f
#define ZAUD_TINY 1.0e-20f

struct room_preset {
    double comb_ms[ZAUD_COMBS];
    double diffuser_ms[ZAUD_DIFFUSERS];
    double rt60_s;
    float damping;
    float wet;
};

static const struct room_preset rooms[ZAUD_ROOM_COUNT] = {
    [ZAUD_ROOM_LIVING_ROOM] = {{17.3, 19.1, 21.7, 23.9}, {5.1, 1.7},
                               0.45, 0.45f, 0.20f},
    [ZAUD_ROOM_BOWLING_HALL] = {{29.7, 37.1, 41.1, 43.7}, {5.0, 1.7},
                                1.40, 0.25f, 0.30f},
    [ZAUD_ROOM_HANGAR] = {{50.3, 56.9, 64.1, 70.3}, {12.7, 4.1},
                          2.80, 0.20f, 0.35f},
    [ZAUD_ROOM_OPEN_SKY] = {{23.3, 29.9, 31.3, 35.9}, {3.1, 1.1},
                            0.12, 0.70f, 0.05f},
};

static bool valid_room(zaud_room room, uint32_t rate)
{
    return (unsigned)room < ZAUD_ROOM_COUNT && valid_rate(rate);
}

static size_t delay_length(double ms, uint32_t rate)
{
    size_t length = (size_t)(ms * 0.001 * rate + 0.5);
    return length ? length : 1u;
}

size_t zaud_reverb_size(zaud_room room, uint32_t sample_rate_hz)
{
    if (!valid_room(room, sample_rate_hz))
        return 0;
    size_t total = 0;
    for (int i = 0; i < ZAUD_COMBS; i++)
        total += delay_length(rooms[room].comb_ms[i], sample_rate_hz);
    for (int i = 0; i < ZAUD_DIFFUSERS; i++)
        total += delay_length(rooms[room].diffuser_ms[i], sample_rate_hz);
    return total;
}

static float *carve(zaud_delay *line, float *memory, size_t length,
                    float feedback)
{
    *line = (zaud_delay){.data = memory, .length = length,
                         .feedback = feedback};
    return memory + length;
}

bool zaud_reverb_init(zaud_reverb *reverb, zaud_room room,
                      uint32_t sample_rate_hz, float *memory, size_t capacity)
{
    if (!reverb)
        return false;
    *reverb = (zaud_reverb){0};
    size_t need = zaud_reverb_size(room, sample_rate_hz);
    if (!need || !memory || capacity < need)
        return false;
    const struct room_preset *p = &rooms[room];
    memset(memory, 0, need * sizeof(*memory));
    for (int i = 0; i < ZAUD_COMBS; i++) {
        /* -60 dB after rt60 seconds of round trips. */
        double g = pow(10.0, -3.0 * p->comb_ms[i] * 0.001 / p->rt60_s);
        memory = carve(&reverb->comb[i], memory,
                       delay_length(p->comb_ms[i], sample_rate_hz),
                       (float)fmin(g, ZAUD_MAX_FEEDBACK));
    }
    for (int i = 0; i < ZAUD_DIFFUSERS; i++)
        memory = carve(&reverb->diffuser[i], memory,
                       delay_length(p->diffuser_ms[i], sample_rate_hz),
                       ZAUD_DIFFUSION);
    reverb->damping = p->damping;
    reverb->wet = p->wet;
    reverb->sample_rate_hz = sample_rate_hz;
    return true;
}

static float flush(float value)
{
    return fabsf(value) < ZAUD_TINY ? 0.0f : value;
}

static void advance(zaud_delay *line)
{
    if (++line->index >= line->length)
        line->index = 0;
}

static float comb_tick(zaud_delay *line, float input, float damping)
{
    float out = line->data[line->index];
    line->store = flush(out * (1.0f - damping) + line->store * damping);
    line->data[line->index] = flush(input + line->store * line->feedback);
    advance(line);
    return out;
}

static float diffuser_tick(zaud_delay *line, float input)
{
    float delayed = line->data[line->index];
    float v = flush(input + line->feedback * delayed);
    line->data[line->index] = v;
    advance(line);
    return delayed - line->feedback * v;
}

float zaud_reverb_tick(zaud_reverb *reverb, float input)
{
    if (!reverb || !reverb->sample_rate_hz)
        return 0.0f;
    input = isfinite(input) ? fminf(fmaxf(input, -16.0f), 16.0f) : 0.0f;
    float sum = 0.0f;
    for (int i = 0; i < ZAUD_COMBS; i++)
        sum += comb_tick(&reverb->comb[i], input, reverb->damping);
    sum /= (float)ZAUD_COMBS;
    for (int i = 0; i < ZAUD_DIFFUSERS; i++)
        sum = diffuser_tick(&reverb->diffuser[i], sum);
    return sum * reverb->wet;
}

bool zaud_reverb_process(zaud_reverb *reverb, const float *in, float *out,
                         size_t frames)
{
    if (!reverb || !reverb->sample_rate_hz || !in || !out)
        return false;
    for (size_t i = 0; i < frames; i++) {
        if (!isfinite(in[i]))
            return false;
    }
    for (size_t i = 0; i < frames; i++)
        out[i] = zaud_reverb_tick(reverb, in[i]);
    return true;
}
