/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zva_internal.h"

#include <string.h>

static void fill_scene(const zva_drive *drive, zspa_scene *scene, zspa_source *src)
{
    memset(scene, 0, sizeof *scene);
    memset(src, 0, sizeof *src);
    scene->rate = drive->sample_rate;
    scene->sound_mps = 343;
    scene->head_m = 0.18;
    scene->ear = drive->ear;
    src->pos = drive->vehicle_pos;
    src->vel = drive->vehicle_vel;
    src->gain = 1;
    src->bandwidth_hz = 2000;
    src->active = 1;
    src->spread.model = ZSPA_INVERSE;
    src->spread.ref_m = 1;
    src->spread.max_m = 250;
    src->spread.rolloff = 1;
}

static int near_field(const zva_drive *drive)
{
    double dx = drive->ear.pos.x - drive->vehicle_pos.x;
    double dy = drive->ear.pos.y - drive->vehicle_pos.y;
    double dz = drive->ear.pos.z - drive->vehicle_pos.z;
    return dx * dx + dy * dy + dz * dz < 1e-8;
}

static void unit_gain(zva_block *block)
{
    block->doppler = 1;
    block->gain = 1;
    block->left_gain = 0.7071067811865476;
    block->right_gain = 0.7071067811865476;
}

enum zcontract_err zva_prepare_space(const zva_drive *drive, zva_block *block)
{
    zspa_scene scene;
    zspa_source src;
    zspa_loud loud;
    zspa_ears ears;
    double ratio = 1;
    block->cabin = drive->place == ZVA_CABIN_INTERIOR;
    unit_gain(block);
    if (block->cabin || near_field(drive)) return ZCONTRACT_OK;
    fill_scene(drive, &scene, &src);
    if (!zspa_doppler(&scene, &src, &ratio)) return ZCONTRACT_INVALID_ARG;
    if (!zspa_level(&src.spread, src.pos, scene.ear.pos, &loud)) return ZCONTRACT_INVALID_ARG;
    if (!zspa_pan(&scene, src.pos, &ears)) return ZCONTRACT_INVALID_ARG;
    if (!zva_finite(ratio) || !zva_finite(loud.gain)) return ZCONTRACT_INVALID_ARG;
    if (!zva_finite(ears.left_gain) || !zva_finite(ears.right_gain)) return ZCONTRACT_INVALID_ARG;
    block->doppler = ratio;
    block->gain = loud.gain;
    block->left_gain = ears.left_gain;
    block->right_gain = ears.right_gain;
    return ZCONTRACT_OK;
}

enum zcontract_err zva_prepare_lp(const zva_drive *drive, zva_block *block)
{
    double cut = 850;
    double cap = 0.45 * drive->sample_rate;
    if (!block->cabin) cut = 14000;
    if (cut > cap) cut = cap;
    if (!zspa_lowpass_coeff(cut, drive->sample_rate, &block->lp_a)) return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static double body_of(zva_synth *synth, const zva_block *block, double engine,
                      double tire, double wind)
{
    double body = engine + tire + wind;
    double y;
    if (!block->cabin) return body;
    if (!zspa_lowpass(block->lp_a, &synth->body_lp, body, &y)) return body;
    return y;
}

static float pcm_of(double sample)
{
    double y;
    if (!zspa_limit(sample, &y)) return 0;
    if (!zva_finite(y)) return 0;
    return (float)y;
}

void zva_emit(zva_synth *synth, const zva_block *block, double engine, double trans,
              double tire, double wind, float *left, float *right)
{
    zreverb *room = block->cabin ? &synth->cabin : &synth->road;
    double wet_gain = block->cabin ? 0.16 : 0.12;
    double wet[2];
    double body = body_of(synth, block, engine, tire, wind) + trans;
    double in = zva_clamp(body * 0.12, -1, 1);
    zreverb_late(room, zreverb_diffuse(room, in), wet);
    *left = pcm_of(body * block->gain * block->left_gain + wet[0] * wet_gain);
    *right = pcm_of(body * block->gain * block->right_gain + wet[1] * wet_gain);
}
