/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSEQUENCER_H
#define ZSEQUENCER_H

/* Cinematic timeline: keyframe curves, camera cuts, performance and dialogue
 * events, deterministic playback and multi-sequence blending.
 * All storage belongs to the caller and nothing is allocated. Track data is
 * read-only during playback. On any error, outputs and player state are left
 * unchanged. Output buffers must not overlap the player or the track data. */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZSEQ_MAX_KEYS     4096u
#define ZSEQ_MAX_TRACKS   64u
#define ZSEQ_MAX_EVENTS   1024u
#define ZSEQ_MAX_LAYERS   8u
#define ZSEQ_TEXT_BYTES   96u
#define ZSEQ_MAX_SPEED    1000.0
#define ZSEQ_MAX_PASSES   8u     /* loop or ping-pong edges per update */

typedef enum {
    ZSEQ_OK = 0,
    ZSEQ_ERR_ARGS = -1,      /* NULL, uninitialised or bad enum */
    ZSEQ_ERR_VALUE = -2,     /* NaN, infinity or out of domain */
    ZSEQ_ERR_ORDER = -3,     /* times must never decrease */
    ZSEQ_ERR_CAPACITY = -4,  /* a count limit or output buffer is too small */
    ZSEQ_ERR_ALIAS = -5      /* an output overlaps an input */
} zseq_status;

typedef enum { ZSEQ_STEP = 0, ZSEQ_LINEAR = 1, ZSEQ_HERMITE = 2 } zseq_interp;

/* Tangents are slopes (value per second); used only by ZSEQ_HERMITE. */
typedef struct {
    double time, value, tan_in, tan_out;
} zseq_key;

/* Rotation is a unit quaternion (x, y, z, w). */
typedef struct {
    double time;
    double position[3];
    double rotation[4];
} zseq_xform_key;

typedef struct {
    const zseq_key *keys;
    uint32_t count;
    zseq_interp interp;
} zseq_curve;

/* ZSEQ_STEP or ZSEQ_LINEAR (position lerp, shortest-arc rotation slerp). */
typedef struct {
    const zseq_xform_key *keys;
    uint32_t count;
    zseq_interp interp;
} zseq_xform_track;

typedef struct {
    double position[3];
    double rotation[4];
} zseq_xform;

typedef enum {
    ZSEQ_CAMERA_CUT = 0,  /* value = camera id; holds until the next cut */
    ZSEQ_PLAY_ANIM = 1,   /* value = clip id */
    ZSEQ_SET_EMOTION = 2, /* value = emotion id */
    ZSEQ_BUBBLE_TEXT = 3, /* text = the line to show */
    ZSEQ_PLAY_SOUND = 4,  /* value = sound id */
    ZSEQ_TRIGGER_FX = 5   /* value = effect id */
} zseq_event_kind;

/* duration == 0 is an impulse; otherwise active on [start, start+duration). */
typedef struct {
    double start;
    double duration;
    double fade;          /* camera cut cross-fade seconds, else 0 */
    zseq_event_kind kind;
    uint32_t actor;
    uint32_t value;
    char text[ZSEQ_TEXT_BYTES]; /* NUL-terminated */
} zseq_event;

typedef struct {
    double duration;      /* > 0; event starts lie in [0, duration) */
    const zseq_curve *curves;
    uint32_t curve_count;
    const zseq_xform_track *xforms;
    uint32_t xform_count;
    const zseq_event *events; /* ascending by start */
    uint32_t event_count;
    uint32_t default_camera;
} zseq_sequence;

typedef struct {
    uint32_t camera;
    uint32_t prev_camera;
    double blend;         /* 0 = previous shot, 1 = current shot */
    int32_t event_index;  /* -1 before the first cut */
} zseq_shot;

typedef struct {
    uint32_t event_index;
    double time;
} zseq_fired;

typedef enum { ZSEQ_ONCE = 0, ZSEQ_LOOP = 1, ZSEQ_PING_PONG = 2 } zseq_mode;

/* Initialise with zseq_player_init; treat the fields as read-only. */
typedef struct {
    const zseq_sequence *sequence;
    double time;
    double speed;         /* negative plays backwards */
    zseq_mode mode;
    int32_t bounce;       /* +1, or -1 on a ping-pong return pass */
    uint32_t playing;
    uint32_t start_pending; /* events at t == 0 are still owed */
    double time_error;    /* rounding remainder of time */
} zseq_player;

typedef struct {
    const zseq_player *player;
    double weight;        /* >= 0; the weights must not all be zero */
} zseq_layer;

/* Curves. init validates every key; eval is O(log count) and clamps. */
int zseq_curve_init(zseq_curve *curve, const zseq_key *keys, uint32_t count,
                    zseq_interp interp);
int zseq_curve_eval(const zseq_curve *curve, double time, double *out);
int zseq_xform_init(zseq_xform_track *track, const zseq_xform_key *keys,
                    uint32_t count, zseq_interp interp);
int zseq_xform_eval(const zseq_xform_track *track, double time,
                    zseq_xform *out);

/* Full validation of every track and event. */
int zseq_sequence_validate(const zseq_sequence *sequence);

/* Instant scrub queries at any time in [0, duration]. `indices` receives the
 * current camera cut plus every active interval, in event order. */
int zseq_events_active(const zseq_sequence *sequence, double time,
                       uint32_t *indices, uint32_t capacity, uint32_t *count);
int zseq_camera_at(const zseq_sequence *sequence, double time, zseq_shot *out);

/* Playback. A new player is paused at t = 0, speed 1, ZSEQ_ONCE. */
int zseq_player_init(zseq_player *player, const zseq_sequence *sequence);
int zseq_play(zseq_player *player);
int zseq_pause(zseq_player *player);
int zseq_set_mode(zseq_player *player, zseq_mode mode);
int zseq_set_speed(zseq_player *player, double speed);
/* Move the playhead without firing anything. */
int zseq_seek(zseq_player *player, double time);
/* Advance by dt seconds, reporting each event start crossed, in play order:
 * (previous, current] forwards, [current, previous) backwards. */
int zseq_update(zseq_player *player, double dt, zseq_fired *fired,
                uint32_t capacity, uint32_t *count);

/* Weighted blend of the same track index across players, each at its time. */
int zseq_blend_scalar(const zseq_layer *layers, uint32_t layer_count,
                      uint32_t curve_index, double *out);
int zseq_blend_xform(const zseq_layer *layers, uint32_t layer_count,
                     uint32_t xform_index, zseq_xform *out);

/* Non-cryptographic 64-bit digest of the sequence data and player state. */
int zseq_digest(const zseq_player *player, uint64_t *out);

#ifdef __cplusplus
}
#endif

#endif
