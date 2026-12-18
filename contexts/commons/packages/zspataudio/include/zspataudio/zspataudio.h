/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPATAUDIO_H
#define ZSPATAUDIO_H

/* Caller-owned value types. The library asks for no heap storage. */

#include <stddef.h>
#include <stdint.h>

enum {
    ZSPA_DELAY = 256,
    ZSPA_MAX_SOURCES = 8,
    ZSPA_MAX_FRAMES = 2048
};

typedef enum {
    ZSPA_INVERSE = 0,
    ZSPA_LINEAR = 1,
    ZSPA_EXPONENTIAL = 2
} zspa_model;

enum {
    ZSPA_CARPET = 0,
    ZSPA_WOOD = 1,
    ZSPA_STONE = 2,
    ZSPA_TILE = 3
};

typedef struct {
    double x, y, z;
} zspa_v3;

typedef struct {
    zspa_v3 pos;
    zspa_v3 vel;
    zspa_v3 forward;
    zspa_v3 up;
} zspa_ear;

typedef struct {
    zspa_model model;
    double ref_m;
    double max_m;
    double rolloff;
    double min_gain;
    double inner_rad;
    double outer_rad;
    double outer_gain;
    zspa_v3 aim;
    int cone;
    double air_per_m;
    double air_hz;
} zspa_spread;

typedef struct {
    zspa_v3 pos;
    zspa_v3 vel;
    zspa_spread spread;
    double gain;
    double bandwidth_hz;
    int active;
    int use_surface;
    int surface;
} zspa_source;

typedef struct {
    double rate;
    double sound_mps;
    double head_m;
    double blend;
    double occ_hz;
    int use_room;
    int from_mat;
    int to_mat;
    zspa_ear ear;
} zspa_scene;

typedef struct {
    double left[ZSPA_DELAY];
    double right[ZSPA_DELAY];
    unsigned head;
    double air;
    double room_a;
    double room_b;
} zspa_voice;

typedef struct {
    double gain;
    double db;
    double distance_m;
    double cone;
    double air_hz;
} zspa_loud;

typedef struct {
    double left_gain;
    double right_gain;
    double left_delay;
    double right_delay;
    double azimuth;
} zspa_ears;

/* Metres, seconds, radians, hertz. False leaves outputs unchanged.
 * Right axis is up cross forward. Azimuth 0 is forward, positive is right.
 * Doppler: (c + v_listener_proj) / (c - v_source_proj), subsonic clamp. */

bool zspa_basis_ok(const zspa_ear *ear);
bool zspa_level(const zspa_spread *spread, zspa_v3 source, zspa_v3 listener,
                zspa_loud *out);
bool zspa_doppler(const zspa_scene *scene, const zspa_source *src, double *ratio);
bool zspa_alias_ok(double rate, double bandwidth_hz, double ratio);
bool zspa_pan(const zspa_scene *scene, zspa_v3 source, zspa_ears *out);
bool zspa_lowpass_coeff(double cutoff_hz, double rate, double *coeff);
bool zspa_lowpass(double coeff, double *state, double sample, double *out);
bool zspa_limit(double sample, double *out);
bool zspa_surface(int id, double *gain, double *cutoff_hz);
bool zspa_transition(int from, int to, double blend, double *gain, double *cutoff_hz);
bool zspa_footstep(int surface, double rate, float *mono, size_t frames);
bool zspa_mix(const zspa_scene *scene, const zspa_source *sources, zspa_voice *voices,
              size_t count, const float *mono, size_t in_frames, float *interleaved,
              size_t out_frames, uint64_t *digest);
bool zspa_digest(const float *samples, size_t count, uint64_t *out);

#endif
