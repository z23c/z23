/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: 32-voice spatial stereo bus, soft limiter and replay digest. */

#include "zaudio/zaudio.h"
#include "zaudio_internal.h"

#include <math.h>
#include <string.h>

#define ZAUD_MAX_GAIN 16.0f

/* Per-frame ramp toward the geometry evaluated for this block. */
struct ramp {
    double step; /* source frames per output frame */
    float gain_left, gain_right, delay_left, delay_right;
};

bool zaud_bus_init(zaud_bus *bus, uint32_t sample_rate_hz,
                   float *delay_memory, size_t capacity)
{
    if (!bus)
        return false;
    memset(bus, 0, sizeof(*bus));
    size_t ring = zaud_itd_ring_size(sample_rate_hz);
    if (!ring || !delay_memory || capacity / ZAUD_MAX_VOICES < ring)
        return false;
    bus->listener.forward = (zaud_vec3){0.0f, 0.0f, -1.0f};
    bus->listener.up = (zaud_vec3){0.0f, 1.0f, 0.0f};
    bus->ring_size = ring;
    bus->sample_rate_hz = sample_rate_hz;
    for (size_t i = 0; i < ZAUD_MAX_VOICES; i++)
        bus->voices[i].ring = delay_memory + i * ring;
    return true;
}

bool zaud_bus_set_listener(zaud_bus *bus, const zaud_listener *listener)
{
    zaud_basis basis;
    if (!bus || !bus->sample_rate_hz ||
        !zaud_listener_basis(listener, &basis))
        return false;
    bus->listener = *listener;
    return true;
}

bool zaud_bus_set_reverb(zaud_bus *bus, zaud_reverb *reverb, float send)
{
    if (!bus || !bus->sample_rate_hz || !(send >= 0.0f && send <= 1.0f))
        return false;
    if (reverb && reverb->sample_rate_hz != bus->sample_rate_hz)
        return false;
    bus->reverb = reverb;
    bus->reverb_send = send;
    return true;
}

static bool valid_source(const zaud_bus *bus, const zaud_source *s)
{
    zaud_spatial cues;
    if (!s || !s->pcm || !s->frames || !valid_rate(s->sample_rate_hz))
        return false;
    if (!(s->gain >= 0.0f && s->gain <= ZAUD_MAX_GAIN) ||
        !zaud_finite3(s->velocity) ||
        !zaud_spatialize(&bus->listener, s->position, &s->distance,
                         bus->sample_rate_hz, &cues))
        return false;
    for (size_t i = 0; i < s->frames; i++) {
        if (!isfinite(s->pcm[i]))
            return false;
    }
    return true;
}

uint32_t zaud_bus_start(zaud_bus *bus, const zaud_source *source)
{
    if (!bus || !bus->sample_rate_hz || !valid_source(bus, source))
        return 0;
    for (uint32_t i = 0; i < ZAUD_MAX_VOICES; i++) {
        zaud_voice *v = &bus->voices[i];
        if (v->active)
            continue;
        float *ring = v->ring;
        uint32_t generation = (v->generation + 1u) & 0xffffffu;
        *v = (zaud_voice){.source = *source, .ring = ring,
                          .drain = bus->ring_size,
                          .generation = generation, .active = true};
        memset(ring, 0, bus->ring_size * sizeof(*ring));
        return (generation << 8) | (i + 1u);
    }
    return 0;
}

static zaud_voice *find(const zaud_bus *bus, uint32_t handle)
{
    uint32_t slot = handle & 0xffu;
    if (!bus || !slot || slot > ZAUD_MAX_VOICES)
        return NULL;
    const zaud_voice *v = &bus->voices[slot - 1u];
    if (!v->active || v->generation != handle >> 8)
        return NULL;
    return (zaud_voice *)v;
}

bool zaud_bus_move(zaud_bus *bus, uint32_t voice, zaud_vec3 position,
                   zaud_vec3 velocity)
{
    zaud_voice *v = find(bus, voice);
    if (!v || !zaud_finite3(position) || !zaud_finite3(velocity))
        return false;
    v->source.position = position;
    v->source.velocity = velocity;
    return true;
}

bool zaud_bus_stop(zaud_bus *bus, uint32_t voice)
{
    zaud_voice *v = find(bus, voice);
    if (!v)
        return false;
    v->active = false;
    return true;
}

bool zaud_bus_active(const zaud_bus *bus, uint32_t voice)
{
    return find(bus, voice) != NULL;
}

/* Evaluate geometry for one block; the first block starts at its target. */
static void prepare(const zaud_bus *bus, zaud_voice *v, size_t frames,
                    struct ramp *r)
{
    const zaud_source *s = &v->source;
    zaud_spatial c;
    float ratio = 1.0f;
    *r = (struct ramp){0};
    if (!zaud_spatialize(&bus->listener, s->position, &s->distance,
                         bus->sample_rate_hz, &c) ||
        !zaud_doppler_ratio(bus->listener.position, bus->listener.velocity,
                            s->position, s->velocity, &ratio)) {
        v->active = false;
        return;
    }
    float itd = c.itd_seconds * (float)bus->sample_rate_hz;
    float delay_left = itd > 0.0f ? itd : 0.0f;
    float delay_right = itd < 0.0f ? -itd : 0.0f;
    if (!v->primed) {
        v->gain_left = c.gain_left * s->gain;
        v->gain_right = c.gain_right * s->gain;
        v->delay_left = delay_left;
        v->delay_right = delay_right;
        v->primed = true;
    }
    v->alpha_left = c.alpha_left;
    v->alpha_right = c.alpha_right;
    r->step = (double)ratio * s->sample_rate_hz / bus->sample_rate_hz;
    r->gain_left = (c.gain_left * s->gain - v->gain_left) / (float)frames;
    r->gain_right = (c.gain_right * s->gain - v->gain_right) / (float)frames;
    r->delay_left = (delay_left - v->delay_left) / (float)frames;
    r->delay_right = (delay_right - v->delay_right) / (float)frames;
}

static float next_dry(zaud_voice *v, double step)
{
    const zaud_source *s = &v->source;
    if (!s->loop && v->phase >= (double)s->frames) {
        if (v->drain)
            v->drain--;
        else
            v->active = false;
        return 0.0f;
    }
    float x = zaud_sample_cubic(s->pcm, s->frames, v->phase, s->loop);
    v->phase += step;
    if (s->loop && v->phase >= (double)s->frames)
        v->phase = fmod(v->phase, (double)s->frames);
    return fminf(fmaxf(x, -ZAUD_MAX_GAIN), ZAUD_MAX_GAIN);
}

static float ring_read(const zaud_voice *v, size_t size, float delay)
{
    delay = fminf(fmaxf(delay, 0.0f), (float)(size - 2u));
    size_t whole = (size_t)delay;
    float t = delay - (float)whole;
    float a = v->ring[(v->write + size - whole) % size];
    float b = v->ring[(v->write + size - whole - 1u) % size];
    return a + (b - a) * t;
}

/* Adds one frame of a voice and returns its reverb contribution. */
static float voice_frame(zaud_voice *v, size_t size, const struct ramp *r,
                         float *left, float *right)
{
    float dry = next_dry(v, r->step);
    v->ring[v->write] = dry;
    v->gain_left += r->gain_left;
    v->gain_right += r->gain_right;
    v->delay_left += r->delay_left;
    v->delay_right += r->delay_right;
    v->low_left += v->alpha_left *
                   (ring_read(v, size, v->delay_left) - v->low_left);
    v->low_right += v->alpha_right *
                    (ring_read(v, size, v->delay_right) - v->low_right);
    *left += v->gain_left * v->low_left;
    *right += v->gain_right * v->low_right;
    v->write = (v->write + 1u) % size;
    return dry * fmaxf(v->gain_left, v->gain_right);
}

static float limit(float value)
{
    if (!isfinite(value))
        return 0.0f;
    return tanhf(fminf(fmaxf(value, -16.0f), 16.0f));
}

bool zaud_bus_render(zaud_bus *bus, float *out_lr, size_t frames)
{
    struct ramp ramps[ZAUD_MAX_VOICES];
    if (!bus || !bus->sample_rate_hz || !out_lr ||
        frames > SIZE_MAX / (2u * sizeof(*out_lr)))
        return false;
    if (!frames)
        return true;
    for (size_t i = 0; i < ZAUD_MAX_VOICES; i++) {
        if (bus->voices[i].active)
            prepare(bus, &bus->voices[i], frames, &ramps[i]);
    }
    for (size_t n = 0; n < frames; n++) {
        float left = 0.0f, right = 0.0f, send = 0.0f;
        for (size_t i = 0; i < ZAUD_MAX_VOICES; i++) {
            if (bus->voices[i].active)
                send += voice_frame(&bus->voices[i], bus->ring_size,
                                    &ramps[i], &left, &right);
        }
        if (bus->reverb) {
            float wet = zaud_reverb_tick(bus->reverb, send * bus->reverb_send);
            left += wet;
            right += wet;
        }
        out_lr[2u * n] = limit(left);
        out_lr[2u * n + 1u] = limit(right);
    }
    return true;
}

uint64_t zaud_digest(const float *samples, size_t count)
{
    if (!samples && count)
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count; i++) {
        uint32_t bits;
        memcpy(&bits, &samples[i], sizeof(bits));
        for (uint32_t b = 0; b < 32; b += 8) {
            hash ^= (uint8_t)(bits >> b);
            hash *= UINT64_C(1099511628211);
        }
    }
    return hash;
}
