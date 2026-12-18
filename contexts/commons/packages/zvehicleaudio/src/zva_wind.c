/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zva_internal.h"

#include <math.h>

void zva_prepare_wind(const zva_drive *drive, zva_block *block)
{
    double amp = 0;
    if (drive->speed_mps > 15) amp = 0.00020 * drive->speed_mps * drive->speed_mps;
    if (block->cabin) amp *= 0.30;
    double f = 2 * sin(zva_pi() * 820.0 / drive->sample_rate);
    double f48 = 2 * sin(zva_pi() * 820.0 / 48000.0);
    double gain = (drive->sample_rate == 48000.0)
        ? 1.0
        : sqrt(((2.0 - f) * f48) / (f * (2.0 - f48)));
    block->wind_amp = amp * gain;
    block->wind_f = f;
}

double zva_wind(zva_synth *synth, const zva_block *block)
{
    double n = zva_noise(&synth->noise);
    double hp = n - synth->wind_lp - synth->wind_bp;
    synth->wind_bp += block->wind_f * hp;
    synth->wind_lp += block->wind_f * synth->wind_bp;
    return synth->wind_bp * block->wind_amp;
}
