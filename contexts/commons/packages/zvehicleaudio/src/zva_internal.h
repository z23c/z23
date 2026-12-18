/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVA_INTERNAL_H
#define ZVA_INTERNAL_H

#include "zvehicleaudio/zvehicleaudio.h"

enum { ZVA_MAGIC = 0x7A564131u, ZVA_IDLE_GEAR = 99 };
#define ZVA_TURN 0x1.921fb54442d18p+2

typedef struct {
    int cabin;
    int limiter;
    int gear;
    double doppler;
    double gain;
    double left_gain;
    double right_gain;
    double throttle;
    double eng_target;
    double eng_alpha;
    double shift_attack;
    double shift_decay;
    double crank_step;
    double order;
    double limiter_step;
    double whine_step;
    double whine_amp;
    double pop_alpha;
    double pop_decay;
    double squeal_amp;
    double squeal_step;
    double crunch_amp;
    double rumble_amp;
    double crunch_alpha;
    double rumble_alpha;
    double wind_amp;
    double wind_f;
    double lp_a;
    ztire_state tire_next[ZVA_WHEELS];
} zva_block;

int zva_finite(double x);
double zva_clamp(double x, double lo, double hi);
double zva_wrap(double phase, double period);
double zva_smoothing(double alpha_48k, double rate);
double zva_noise(uint32_t *state);
double zva_pi(void);

enum zcontract_err zva_check(const zva_synth *synth, const zva_drive *drive,
                             const float *pcm, size_t frames,
                             const zva_meters *meters);
enum zcontract_err zva_prepare_space(const zva_drive *drive, zva_block *block);
enum zcontract_err zva_prepare_engine(const zva_drive *drive, zva_block *block);
enum zcontract_err zva_prepare_drive(const zva_drive *drive, zva_block *block);
enum zcontract_err zva_prepare_tire(const zva_synth *synth, const zva_drive *drive,
                                    zva_block *block);
void zva_prepare_wind(const zva_drive *drive, zva_block *block);
enum zcontract_err zva_prepare_lp(const zva_drive *drive, zva_block *block);
enum zcontract_err zva_prepare(const zva_synth *synth, const zva_drive *drive,
                               zva_block *block);
void zva_note_gear(zva_synth *synth, int gear);
double zva_engine(zva_synth *synth, const zva_block *block);
double zva_trans(zva_synth *synth, const zva_block *block);
double zva_tire(zva_synth *synth, const zva_block *block);
double zva_wind(zva_synth *synth, const zva_block *block);
void zva_emit(zva_synth *synth, const zva_block *block, double engine,
              double trans, double tire, double wind, float *left, float *right);

#endif
