/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zinput: action-mapped input with dead zones, response curves, context
 * layers, chords and press buffering.
 *
 * All state lives in caller-provided objects; nothing allocates. Serialize
 * access to each object. A function that returns a nonzero zin_status has
 * changed no state; output parameters are zeroed.
 */
#ifndef ZINPUT_H
#define ZINPUT_H

#include <stdbool.h>
#include <stdint.h>

#define ZIN_BUTTON_MAX 128u /* physical digital controls */
#define ZIN_AXIS_MAX 8u     /* physical analog axes */
#define ZIN_ACTION_MAX 64u  /* logical actions, one bit each */
#define ZIN_BIND_MAX 128u   /* bindings per map */
#define ZIN_CURVE_MAX 8u    /* response curves per map */
#define ZIN_QUEUE_MAX 32u   /* buffered presses; oldest is overwritten */
#define ZIN_BUFFER_US UINT64_C(120000) /* default press buffer window */

typedef enum {
    ZIN_OK = 0,
    ZIN_ERR_ARGS = 1,      /* NULL pointer or out-of-range field */
    ZIN_ERR_NONFINITE = 2, /* NaN or infinity in analog data */
    ZIN_ERR_FULL = 3,      /* no free binding or curve slot */
    ZIN_ERR_TIME = 4       /* time went backwards */
} zin_status;

/* Context layers; the lower value has the higher priority. */
typedef enum {
    ZIN_CTX_GLOBAL_UI = 0,
    ZIN_CTX_MINIGAME = 1,
    ZIN_CTX_VEHICLE_CAR = 2,
    ZIN_CTX_AIRCRAFT_VTOL = 3,
    ZIN_CTX_ON_FOOT = 4,
    ZIN_CTX_COUNT = 5
} zin_context;

/* Mask bit of one context, for zin_map_set_active. */
uint32_t zin_ctx_bit(zin_context ctx);

/* Analog response. Requires 0 <= inner_dz < outer_dz <= 1,
 * 0.25 <= gamma <= 8, 0 <= s_curve <= 1 and 0 <= snap <= 0.9. */
typedef struct {
    float inner_dz; /* magnitude at or below this reads zero */
    float outer_dz; /* magnitude at or above this reads one */
    float gamma;    /* power curve exponent, rounded to 1/256 */
    float s_curve;  /* blend toward smoothstep for fine aiming */
    float snap;     /* pull toward the nearest axis; 0 disables */
} zin_curve;

/* Radial response for a stick: |(*ox, *oy)| <= 1. */
zin_status zin_stick_apply(const zin_curve *c, float x, float y, float *ox,
                           float *oy);
/* The same response for one signed axis or trigger: |*out| <= 1. */
zin_status zin_axis_apply(const zin_curve *c, float v, float *out);
/* True when every field of the curve is finite and in range. */
bool zin_curve_valid(const zin_curve *c);

typedef enum {
    ZIN_BIND_BUTTON = 0, /* code = button */
    ZIN_BIND_CHORD = 1,  /* modifier held, then code pressed */
    ZIN_BIND_AXIS = 2,   /* code = axis */
    ZIN_BIND_STICK = 3   /* code = x axis, modifier = y axis */
} zin_bind_kind;

typedef struct {
    uint8_t context;  /* zin_context */
    uint8_t kind;     /* zin_bind_kind */
    uint8_t action;   /* < ZIN_ACTION_MAX */
    uint8_t code;     /* button or axis */
    uint8_t modifier; /* chord modifier button, or stick y axis */
    uint8_t curve;    /* curve index for axis and stick bindings */
} zin_binding;

/* Physical state sampled for one frame. */
typedef struct {
    uint64_t buttons[2]; /* bit n of the pair is button n */
    float axes[ZIN_AXIS_MAX];
} zin_raw;

/* Logical state for one frame. */
typedef struct {
    uint64_t down;    /* actions currently active */
    uint64_t blocked; /* actions with a control held but claimed away */
    float x[ZIN_ACTION_MAX];
    float y[ZIN_ACTION_MAX];
} zin_frame;

typedef struct {
    zin_binding binds[ZIN_BIND_MAX];
    zin_curve curves[ZIN_CURVE_MAX];
    uint64_t prev[2];              /* buttons of the last frame */
    uint16_t owner[ZIN_BUTTON_MAX]; /* claim taken when the button went down */
    uint32_t bind_count;
    uint32_t curve_count;
    uint32_t active;               /* zin_ctx_bit mask */
    uint64_t armed[2];             /* bit n: chord binding n is engaged */
} zin_map;

/* Empty map; ZIN_CTX_GLOBAL_UI and ZIN_CTX_ON_FOOT start active. */
zin_status zin_map_init(zin_map *m);
/* Add a curve and return its index in *index. */
zin_status zin_map_add_curve(zin_map *m, const zin_curve *c, uint8_t *index);
/* Add a binding; axis and stick bindings need an existing curve. */
zin_status zin_map_bind(zin_map *m, const zin_binding *b);
/* Replace the active context mask. */
zin_status zin_map_set_active(zin_map *m, uint32_t mask);
/* Resolve raw controls into actions through the context layers. Several
 * bindings of one action combine: the largest value wins. */
zin_status zin_map_evaluate(zin_map *m, const zin_raw *raw, zin_frame *out);
/* Set or clear one button in a raw sample. */
zin_status zin_raw_set(zin_raw *raw, unsigned button, bool down);

typedef struct {
    uint64_t time_us;
    uint8_t action;
    uint8_t live;
} zin_event;

typedef struct {
    uint64_t now_us;
    uint64_t window_us;
    uint64_t down;
    uint64_t pressed;   /* went down this update */
    uint64_t released;  /* let go this update */
    uint64_t cancelled; /* taken away this update while still held */
    uint64_t since_us[ZIN_ACTION_MAX]; /* time of the last press */
    uint64_t held_us[ZIN_ACTION_MAX];  /* hold length, kept on release */
    float x[ZIN_ACTION_MAX];
    float y[ZIN_ACTION_MAX];
    zin_event queue[ZIN_QUEUE_MAX];
    uint32_t head; /* next queue slot to write */
} zin_tracker;

/* window_us is the press buffer window; ZIN_BUFFER_US is the usual value. */
zin_status zin_tracker_init(zin_tracker *t, uint64_t window_us);
/* Advance edges, hold times and the press queue. A cancelled action also
 * drops its buffered presses. */
zin_status zin_tracker_update(zin_tracker *t, const zin_frame *f,
                              uint64_t now_us);
/* Take the oldest unused press of action no older than the window. */
bool zin_buffer_consume(zin_tracker *t, unsigned action, uint64_t now_us);
/* Drop buffered presses of every action in the mask. */
void zin_buffer_flush(zin_tracker *t, uint64_t action_mask);
/* FNV-1a-64 over the tracker fields; 0 for NULL. */
uint64_t zin_digest(const zin_tracker *t);

/* Grace timer: mark while a condition holds, take once shortly after. */
typedef struct {
    uint64_t mark_us;
    bool armed;
} zin_coyote;

void zin_coyote_mark(zin_coyote *c, uint64_t now_us);
bool zin_coyote_take(zin_coyote *c, uint64_t now_us, uint64_t window_us);

#endif /* ZINPUT_H */
