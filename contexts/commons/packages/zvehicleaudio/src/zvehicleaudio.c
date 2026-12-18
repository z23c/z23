/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zva_internal.h"

#include <math.h>
#include <string.h>

static void commit_tires(zva_synth *synth, const zva_block *block)
{
    int i;
    for (i = 0; i < ZVA_WHEELS; ++i) synth->tire_state[i] = block->tire_next[i];
}

static double taller(double peak, float sample)
{
    double a = sample < 0 ? -(double)sample : (double)sample;
    if (a > peak) return a;
    return peak;
}

static void finish_meters(zva_meters *meters, double engine, double trans, double tire,
                          double wind, size_t frames, double peak, double doppler)
{
    double inv = 1.0 / (double)frames;
    meters->engine_rms = (float)sqrt(engine * inv);
    meters->transmission_rms = (float)sqrt(trans * inv);
    meters->tire_rms = (float)sqrt(tire * inv);
    meters->wind_rms = (float)sqrt(wind * inv);
    meters->master_peak = (float)peak;
    meters->doppler_ratio = (float)doppler;
}

enum zcontract_err zva_prepare(const zva_synth *synth, const zva_drive *drive, zva_block *block)
{
    enum zcontract_err err;
    memset(block, 0, sizeof *block);
    err = zva_prepare_space(drive, block);
    if (err != ZCONTRACT_OK) return err;
    err = zva_prepare_engine(drive, block);
    if (err != ZCONTRACT_OK) return err;
    err = zva_prepare_drive(drive, block);
    if (err != ZCONTRACT_OK) return err;
    err = zva_prepare_tire(synth, drive, block);
    if (err != ZCONTRACT_OK) return err;
    zva_prepare_wind(drive, block);
    return zva_prepare_lp(drive, block);
}

typedef struct {
    double low;
    double high;
    zreverb_matrix matrix;
    double early;
} zva_room_preset;

static bool room_preset_ok(const zva_room_preset *room)
{
    return room->high >= 0.01 && room->high <= room->low && room->low <= 3600 &&
           room->early >= 0 && room->early <= 1 &&
           (room->matrix == ZREVERB_HADAMARD || room->matrix == ZREVERB_HOUSEHOLDER);
}

enum zcontract_err zvehicleaudio_init(zva_synth *synth, double sample_rate)
{
    static const zva_room_preset cabin = {0.22, 0.08, ZREVERB_HADAMARD, 0.45};
    static const zva_room_preset road = {1.80, 1.05, ZREVERB_HOUSEHOLDER, 0.50};
    unsigned rate;
    if (!synth) return ZCONTRACT_INVALID_ARG;
    if (!zva_finite(sample_rate)) return ZCONTRACT_INVALID_ARG;
    if (sample_rate < 8000 || sample_rate > 192000) return ZCONTRACT_OUT_OF_RANGE;
    rate = (unsigned)sample_rate;
    if ((double)rate != sample_rate) return ZCONTRACT_OUT_OF_RANGE;
    if (!room_preset_ok(&cabin) || !room_preset_ok(&road))
        return ZCONTRACT_OUT_OF_RANGE;
    /* With the rate and presets checked, zreverb_init only resets and tunes. */
    memset(synth, 0, offsetof(zva_synth, cabin));
    (void)zreverb_init(&synth->cabin, rate, cabin.low, cabin.high, cabin.matrix, cabin.early);
    (void)zreverb_init(&synth->road, rate, road.low, road.high, road.matrix, road.early);
    synth->rate = rate;
    synth->noise = 0xC0FFEEu;
    synth->gear = ZVA_IDLE_GEAR;
    synth->magic = ZVA_MAGIC;
    return ZCONTRACT_OK;
}

enum zcontract_err zvehicleaudio_render(zva_synth *synth, const zva_drive *drive,
                                       float *interleaved, size_t frames,
                                       zva_meters *meters)
{
    zva_block block;
    enum zcontract_err err;
    size_t i;
    double se = 0;
    double st = 0;
    double sr = 0;
    double sw = 0;
    double peak = 0;
    err = zva_check(synth, drive, interleaved, frames, meters);
    if (err != ZCONTRACT_OK) return err;
    err = zva_prepare(synth, drive, &block);
    if (err != ZCONTRACT_OK) return err;
    zva_note_gear(synth, block.gear);
    commit_tires(synth, &block);
    for (i = 0; i < frames; ++i) {
        double engine = zva_engine(synth, &block);
        double trans = zva_trans(synth, &block);
        double tire = zva_tire(synth, &block);
        double wind = zva_wind(synth, &block);
        float left;
        float right;
        zva_emit(synth, &block, engine, trans, tire, wind, &left, &right);
        interleaved[2 * i] = left;
        interleaved[2 * i + 1] = right;
        se += engine * engine;
        st += trans * trans;
        sr += tire * tire;
        sw += wind * wind;
        peak = taller(peak, left);
        peak = taller(peak, right);
    }
    finish_meters(meters, se, st, sr, sw, frames, peak, block.doppler);
    return ZCONTRACT_OK;
}
