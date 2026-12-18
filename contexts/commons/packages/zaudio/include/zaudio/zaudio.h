/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Fixed-capacity spatial audio mixing, 3D acoustics and deterministic
 * action-map input.
 * Every object and sample buffer is owned by the caller.
 */
#ifndef ZAUDIO_H
#define ZAUDIO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZAUDIO_MAX_VOICES = 64,
    ZAUDIO_MAX_CLIPS = 32,
    ZINPUT_MAX_ACTIONS = 32,
    ZINPUT_MAX_KEYS = 256,
    ZINPUT_MAX_AXES = 16
};

typedef uint32_t zaudio_clip_t;
typedef uint64_t zaudio_voice_t;

typedef struct zaudio_mixer zaudio_mixer;

struct zaudio_clip {
    const float *samples;
    size_t frame_count;
    uint32_t channels;
    uint32_t sample_rate_hz;
};

struct zaudio_voice {
    double position;
    float gain;
    float pitch;
    float x;
    float y;
    float z;
    float min_dist;
    float max_dist;
    uint32_t clip_id;
    uint32_t generation;
    bool active;
    bool looping;
    bool spatial;
};

struct zaudio_mixer {
    struct zaudio_clip clips[ZAUDIO_MAX_CLIPS];
    struct zaudio_voice voices[ZAUDIO_MAX_VOICES];
    float listener_pos[3];
    float listener_forward[3];
    float listener_right[3];
    uint32_t sample_rate_hz;
};

/* Initialize an empty mixer. The output rate must be 8000..192000 Hz. */
bool zaudio_mixer_init(zaudio_mixer *mixer, uint32_t sample_rate_hz);

/* Register caller-owned interleaved mono or stereo samples. The returned
 * clip id is nonzero, or zero when an argument is invalid, a sample is
 * non-finite, or all clip slots are occupied. */
zaudio_clip_t zaudio_add_clip(zaudio_mixer *mixer, const float *samples,
                              size_t frame_count, uint32_t channels,
                              uint32_t sample_rate_hz);

/* Start a voice. Gain must be finite and nonnegative; pitch must be finite
 * and positive. Zero is an invalid voice handle. */
zaudio_voice_t zaudio_play(zaudio_mixer *mixer, zaudio_clip_t clip,
                           float gain, float pitch, bool looping);

bool zaudio_stop(zaudio_mixer *mixer, zaudio_voice_t voice);
bool zaudio_voice_active(const zaudio_mixer *mixer, zaudio_voice_t voice);
bool zaudio_voice_set_gain(zaudio_mixer *mixer, zaudio_voice_t voice,
                           float gain);
bool zaudio_voice_set_spatial(zaudio_mixer *mixer, zaudio_voice_t voice,
                              float x, float y, float z,
                              float min_dist, float max_dist);

/* Set the listener pose. Forward and right are normalized internally and
 * must be finite and nonzero. Sources are non-spatial until configured. */
bool zaudio_listener_set(zaudio_mixer *mixer, const float pos[3],
                         const float forward[3], const float right[3]);

/* Mix into caller-owned interleaved stereo storage. One-shot voices stop
 * immediately after their final source frame. Every output is finite and
 * passes through a bounded soft clipper. */
bool zaudio_mix_stereo(zaudio_mixer *mixer, float *out_interleaved_lr,
                       size_t frames);

/* Generate mono procedural audio into caller-owned storage. */
bool zaudio_gen_sine(float *out, size_t frames, uint32_t sample_rate_hz,
                     float frequency_hz, float amplitude);
bool zaudio_gen_square(float *out, size_t frames, uint32_t sample_rate_hz,
                       float frequency_hz, float amplitude);
bool zaudio_gen_noise_seeded(float *out, size_t frames, float amplitude,
                             uint64_t seed);

typedef struct zinput_state zinput_state;
typedef struct zinput_recorder zinput_recorder;

struct zinput_state {
    int16_t action_key[ZINPUT_MAX_ACTIONS];
    int16_t action_axis[ZINPUT_MAX_ACTIONS];
    float action_deadzone[ZINPUT_MAX_ACTIONS];
    float action_scale[ZINPUT_MAX_ACTIONS];
    bool keys[ZINPUT_MAX_KEYS];
    bool previous_down[ZINPUT_MAX_ACTIONS];
    float axes[ZINPUT_MAX_AXES];
};

/* A complete input snapshot. Including edge history makes replay of any
 * recorded tick produce the same queries as the original tick. */
struct zinput_frame {
    uint64_t tick;
    bool keys[ZINPUT_MAX_KEYS];
    bool previous_down[ZINPUT_MAX_ACTIONS];
    float axes[ZINPUT_MAX_AXES];
};

struct zinput_recorder {
    struct zinput_frame *events;
    size_t count;
    size_t capacity;
};

bool zinput_init(zinput_state *state);
bool zinput_bind_key(zinput_state *state, uint32_t action_id,
                     uint32_t key_code);
bool zinput_bind_axis(zinput_state *state, uint32_t action_id,
                      uint32_t axis_id, float deadzone, float scale);

/* Snapshot digital action history before feeding the next frame's events. */
void zinput_begin_frame(zinput_state *state);
bool zinput_feed_key(zinput_state *state, uint32_t key_code, bool down);
bool zinput_feed_axis(zinput_state *state, uint32_t axis_id, float value);

bool zinput_down(const zinput_state *state, uint32_t action_id);
bool zinput_pressed(const zinput_state *state, uint32_t action_id);
bool zinput_released(const zinput_state *state, uint32_t action_id);
float zinput_axis(const zinput_state *state, uint32_t action_id);

/* Record snapshots with strictly increasing ticks into caller storage. */
bool zinput_recorder_init(zinput_recorder *recorder,
                          struct zinput_frame *events, size_t capacity);
bool zinput_record_frame(zinput_recorder *recorder, uint64_t tick,
                         const zinput_state *state);
/* Restore raw keys, axes, and edge history from the recorded tick onto
 * destination. destination must already carry the matching action map
 * (key and axis bindings, deadzones, and scales). Replay does not copy
 * bindings; zinput_down, zinput_pressed, zinput_released, and zinput_axis
 * evaluate the restored raw snapshot through that existing map. Configure the matching
 * bindings on the destination before replay when the destination is fresh. */
bool zinput_replay_tick(const zinput_recorder *recorder, uint64_t tick,
                        zinput_state *state);

/* FNV-1a 64-bit over canonical little-endian ticks and state snapshots. */
uint64_t zinput_log_checksum(const zinput_recorder *recorder);

/* ---- 3D spatial acoustics (`zaud_*`) -------------------------------------
 * Right-handed coordinates, +Y up, metres and metres per second. A listener
 * facing -Z has +X on its right. Every function fails closed on NULL,
 * non-finite or out-of-range arguments and never allocates. */

#define ZAUD_SPEED_OF_SOUND 343.0
#define ZAUD_HEAD_RADIUS 0.0875
#define ZAUD_MAX_VOICES 32
#define ZAUD_COMBS 4
#define ZAUD_DIFFUSERS 2

typedef struct {
    float x, y, z;
} zaud_vec3;

typedef struct {
    zaud_vec3 position;
    zaud_vec3 velocity;
    zaud_vec3 forward; /* need not be unit length */
    zaud_vec3 up;      /* must not be parallel to forward */
} zaud_listener;

/* Inverse distance law with the distance clamped to [ref_dist, max_dist]:
 * gain = ref / (ref + rolloff * (d - ref)). */
typedef struct {
    float ref_dist;
    float max_dist;
    float rolloff;
} zaud_distance;

typedef struct {
    float azimuth;   /* radians, positive toward the listener's right */
    float elevation; /* radians, positive upward */
    float distance;
    float itd_seconds; /* positive: the right ear hears first */
    float gain_left;   /* distance and level difference combined */
    float gain_right;
    float alpha_left; /* head-shadow one-pole coefficient; 1 is bypass */
    float alpha_right;
} zaud_spatial;

/* Azimuth, elevation, spherical-head interaural delay (at most about
 * 0.66 ms), level difference, far-ear shadow and distance rolloff. */
bool zaud_spatialize(const zaud_listener *listener, zaud_vec3 source,
                     const zaud_distance *model, uint32_t sample_rate_hz,
                     zaud_spatial *out);

/* Samples of delay line one voice needs at this rate, or 0 if invalid. */
size_t zaud_itd_ring_size(uint32_t sample_rate_hz);

/* Observed/source frequency ratio (c + v_listener) / (c - v_source), each
 * velocity measured along the line toward the other end, clamped to
 * [0.25, 4]. Sources at or above the speed of sound clamp; none divides by
 * zero. Coincident positions give 1. */
bool zaud_doppler_ratio(zaud_vec3 listener_pos, zaud_vec3 listener_vel,
                        zaud_vec3 source_pos, zaud_vec3 source_vel,
                        float *ratio);

/* Four-point cubic read at a fractional position. Returns 0 for invalid
 * arguments, for positions past the end of a one-shot, and when a sample it
 * reads is non-finite or the interpolated value does not fit a float. */
float zaud_sample_cubic(const float *pcm, size_t frames, double position,
                        bool loop);

/* Resample mono PCM with fractional phase. `step` is in (0, 16]. Returns the
 * frames read from the source into `out`; the rest of `out` is zeroed. If a
 * read would touch a non-finite sample or overflow a float, returns 0 and
 * leaves `out` and `*phase` unchanged. */
size_t zaud_resample(const float *pcm, size_t frames, double *phase,
                     double step, bool loop, float *out, size_t out_frames);

typedef enum {
    ZAUD_ROOM_LIVING_ROOM,
    ZAUD_ROOM_BOWLING_HALL,
    ZAUD_ROOM_HANGAR,
    ZAUD_ROOM_OPEN_SKY,
    ZAUD_ROOM_COUNT
} zaud_room;

typedef struct {
    float *data;
    size_t length;
    size_t index;
    float feedback;
    float store; /* damping low-pass state */
} zaud_delay;

/* Parallel damped combs followed by series all-pass diffusers. */
typedef struct {
    zaud_delay comb[ZAUD_COMBS];
    zaud_delay diffuser[ZAUD_DIFFUSERS];
    float damping;
    float wet;
    uint32_t sample_rate_hz; /* 0 until initialized */
} zaud_reverb;

/* Floats of caller storage a preset needs at this rate, or 0 if invalid. */
size_t zaud_reverb_size(zaud_room room, uint32_t sample_rate_hz);
bool zaud_reverb_init(zaud_reverb *reverb, zaud_room room,
                      uint32_t sample_rate_hz, float *memory, size_t capacity);
/* One wet sample. Input is clamped to [-16, 16]; non-finite reads as 0. */
float zaud_reverb_tick(zaud_reverb *reverb, float input);
/* Wet-only block. Any non-finite input rejects the block, state unchanged. */
bool zaud_reverb_process(zaud_reverb *reverb, const float *in, float *out,
                         size_t frames);

typedef struct {
    const float *pcm; /* caller-owned mono samples, all finite */
    size_t frames;
    uint32_t sample_rate_hz;
    zaud_vec3 position;
    zaud_vec3 velocity;
    zaud_distance distance;
    float gain; /* [0, 16] */
    bool loop;
} zaud_source;

typedef struct {
    zaud_source source;
    double phase;
    float *ring;
    size_t write;
    size_t drain; /* frames left to flush the delayed ear */
    float gain_left, gain_right, delay_left, delay_right;
    float alpha_left, alpha_right, low_left, low_right;
    uint32_t generation;
    bool active;
    bool primed;
} zaud_voice;

/* Stereo bus of up to 32 spatialized voices. */
typedef struct {
    zaud_voice voices[ZAUD_MAX_VOICES];
    zaud_listener listener;
    zaud_reverb *reverb;
    float reverb_send;
    size_t ring_size;
    uint32_t sample_rate_hz;
} zaud_bus;

/* `delay_memory` needs ZAUD_MAX_VOICES * zaud_itd_ring_size(rate) floats.
 * The listener starts at the origin facing -Z. */
bool zaud_bus_init(zaud_bus *bus, uint32_t sample_rate_hz,
                   float *delay_memory, size_t capacity);
bool zaud_bus_set_listener(zaud_bus *bus, const zaud_listener *listener);
/* Attach an initialized reverb of the same rate, or NULL to detach.
 * `send` is in [0, 1]. */
bool zaud_bus_set_reverb(zaud_bus *bus, zaud_reverb *reverb, float send);
/* Returns a nonzero handle, or 0 when rejected or all voices are busy. */
uint32_t zaud_bus_start(zaud_bus *bus, const zaud_source *source);
bool zaud_bus_move(zaud_bus *bus, uint32_t voice, zaud_vec3 position,
                   zaud_vec3 velocity);
bool zaud_bus_stop(zaud_bus *bus, uint32_t voice);
bool zaud_bus_active(const zaud_bus *bus, uint32_t voice);
/* Interleaved stereo, soft-limited to |sample| <= 1. Geometry is evaluated
 * once per call and gains and delays ramp across the block. */
bool zaud_bus_render(zaud_bus *bus, float *out_lr, size_t frames);

/* FNV-1a 64 over sample bit patterns: a replay checksum for one build and
 * libm, not an authentication hash. */
uint64_t zaud_digest(const float *samples, size_t count);

#ifdef __cplusplus
}
#endif

#endif
