/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zva_internal.h"

#include "zchassis/zchassis.h"

#include <math.h>

static double harmonics(double phase, double order, double throttle)
{
    double h = 0.32 * sin(phase);
    h += (0.50 + 0.22 * throttle) * sin(phase * order);
    h += 0.20 * sin(phase * order * 2);
    h += 0.10 * throttle * sin(phase * order * 3);
    h += 0.28 * throttle * sin(phase * 0.5);
    return h;
}

static double shift_gain(zva_synth *synth, const zva_block *block)
{
    if (synth->shift_arm) {
        synth->shift_env += block->shift_attack;
        if (synth->shift_env >= 1) {
            synth->shift_env = 1;
            synth->shift_arm = 0;
            synth->pop_env = 1;
        }
    } else if (synth->shift_env > 0) {
        synth->shift_env *= block->shift_decay;
        if (synth->shift_env < 1e-4) synth->shift_env = 0;
    }
    return 1 - 0.58 * synth->shift_env;
}

enum zcontract_err zva_prepare_engine(const zva_drive *drive, zva_block *block)
{
    struct zchassis_coupe coupe = zchassis_sports_coupe();
    double rpm_n = drive->rpm / 7000.0;
    double rate = drive->sample_rate;
    if (rpm_n > 1.4) rpm_n = 1.4;
    block->throttle = drive->throttle;
    block->order = 0.5 * (double)drive->cylinders;
    block->crank_step = zva_pi() * 2 * (drive->rpm / 60.0) / rate;
    block->eng_alpha = zva_smoothing(0.0035, rate);
    block->shift_attack = 1.0 / ((25.0 / 48000.0) * rate);
    block->shift_decay = 1.0 - zva_smoothing(1.0 - 0.9992, rate);
    block->eng_target = (0.045 + 0.13 * drive->throttle + 0.07 * drive->engine_load) *
                        (0.22 + 0.78 * rpm_n);
    block->limiter = drive->rpm >= coupe.redline_rpm;
    block->limiter_step = zva_pi() * 2 * 14.0 / rate;
    return ZCONTRACT_OK;
}

double zva_engine(zva_synth *synth, const zva_block *block)
{
    double tone;
    double lim = 1;
    synth->eng_env += block->eng_alpha * (block->eng_target - synth->eng_env);
    /* The exhaust harmonic completes one cycle every two crank turns. */
    synth->engine_phase = zva_wrap(synth->engine_phase + block->crank_step * block->doppler,
                                  2 * ZVA_TURN);
    tone = harmonics(synth->engine_phase, block->order, block->throttle);
    if (block->limiter) {
        synth->limiter_phase = zva_wrap(synth->limiter_phase + block->limiter_step, ZVA_TURN);
        lim = 0.62 + 0.38 * sin(synth->limiter_phase);
    }
    return synth->eng_env * tone * shift_gain(synth, block) * lim;
}
