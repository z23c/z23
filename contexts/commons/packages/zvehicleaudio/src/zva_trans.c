/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zva_internal.h"

#include "zchassis/zchassis.h"

#include <math.h>

void zva_note_gear(zva_synth *synth, int gear)
{
    if (synth->gear != ZVA_IDLE_GEAR && synth->gear != gear) synth->shift_arm = 1;
    synth->gear = gear;
}

enum zcontract_err zva_prepare_drive(const zva_drive *drive, zva_block *block)
{
    static const double loud[8] = {1.65, 0, 1.40, 1.05, 0.80, 0.65, 0.55, 0.50};
    struct zchassis_car car = zchassis_default();
    double rps = drive->speed_mps / (zva_pi() * 2 * car.radius);
    int index = drive->gear + 1;
    block->gear = drive->gear;
    block->whine_step = zva_pi() * 2 * rps * drive->gear_ratio * 8.0 / drive->sample_rate;
    block->whine_amp = 0.012 * drive->engine_load * loud[index];
    block->pop_alpha = zva_smoothing(0.12, drive->sample_rate);
    block->pop_decay = 1.0 - zva_smoothing(1.0 - 0.9975, drive->sample_rate);
    return ZCONTRACT_OK;
}

double zva_trans(zva_synth *synth, const zva_block *block)
{
    double n;
    double pop;
    synth->whine_phase = zva_wrap(synth->whine_phase + block->whine_step * block->doppler,
                                 ZVA_TURN);
    n = zva_noise(&synth->noise);
    synth->pop_lp += block->pop_alpha * (n - synth->pop_lp);
    pop = (n - synth->pop_lp) * synth->pop_env * 0.06;
    synth->pop_env *= block->pop_decay;
    return sin(synth->whine_phase) * block->whine_amp + pop;
}
