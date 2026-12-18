/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zva_internal.h"

#include "zchassis/zchassis.h"

#include <math.h>
#include <string.h>

static const double k_squeal[5] = {1.00, 0.12, 0.40, 0.22, 0.04};
static const double k_crunch[5] = {0.08, 1.00, 0.25, 0.90, 0.45};
static const double k_rumble[5] = {1.00, 1.30, 0.70, 1.10, 0.50};

static enum zchassis_surface road_of(zva_surface surface)
{
    static const enum zchassis_surface map[5] = {
        ZC_DRY, ZC_GRAVEL, ZC_WET, ZC_GRAVEL, ZC_ICE
    };
    return map[surface];
}

static double slip_of(const zva_wheel *wheel)
{
    double k = wheel->kappa;
    double a = wheel->alpha_rad;
    if (k < 0) k = -k;
    if (a < 0) a = -a;
    return k + a;
}

static void fill_input(const zva_drive *drive, int index, ztire_input *in)
{
    memset(in, 0, sizeof *in);
    in->kappa = drive->wheel[index].kappa;
    in->alpha_rad = drive->wheel[index].alpha_rad;
    in->load_n = 4200;
    in->speed_m_s = drive->speed_mps;
    in->dt_s = 1.0 / drive->sample_rate;
    in->tread_c = 58;
    in->pressure_kpa = 230;
    if (drive->surface == ZVA_WET_ASPHALT) in->wet_fraction = 0.60;
    if (drive->surface == ZVA_SNOW) in->wet_fraction = 0.25;
}

static int wheel_work(const zva_synth *synth, const zva_drive *drive, int index,
                      ztire_state *state, double *work)
{
    ztire_model model = ztire_default();
    ztire_input in;
    ztire_output out;
    struct zchassis_contact contact;
    struct zchassis_tread tread;
    double peak;
    double force;
    double gpeak;
    double grip;
    fill_input(drive, index, &in);
    *state = synth->tire_state[index];
    state->kappa = in.kappa;
    state->alpha_rad = in.alpha_rad;
    if (!ztire_run(&model, state, &in, 1, &out, 1)) return 0;
    tread.temperature = 60;
    tread.wear = 0.01;
    if (!zchassis_combined(in.kappa, in.alpha_rad, in.load_n, road_of(drive->surface),
                           tread, &contact))
        return 0;
    peak = hypot(out.fx_max, out.fy_max);
    force = hypot(out.fx, out.fy);
    gpeak = hypot(contact.limit_x, contact.limit_y);
    grip = hypot(contact.fx, contact.fy);
    *work = 0;
    if (peak > 1) *work += force / peak;
    if (gpeak > 1) *work += grip / gpeak;
    *work *= 0.5;
    return 1;
}

enum zcontract_err zva_prepare_tire(const zva_synth *synth, const zva_drive *drive,
                                    zva_block *block)
{
    int i;
    double squeal = 0;
    double crunch = 0;
    double rumble = 0;
    int surf = (int)drive->surface;
    for (i = 0; i < ZVA_WHEELS; ++i) {
        double work = 0;
        double slip;
        double excess;
        if (!wheel_work(synth, drive, i, &block->tire_next[i], &work))
            return ZCONTRACT_INVALID_ARG;
        slip = slip_of(&drive->wheel[i]);
        excess = slip - 0.12;
        if (excess < 0) excess = 0;
        squeal += excess * k_squeal[surf] * (0.40 + work);
        crunch += (0.05 + slip) * k_crunch[surf] * (0.35 + 0.01 * drive->speed_mps);
        rumble += (0.010 + 0.0012 * drive->speed_mps) * k_rumble[surf];
    }
    if (block->cabin) {
        squeal *= 0.42;
        crunch *= 0.48;
        rumble *= 0.55;
    }
    double noise_gain = sqrt((double)drive->sample_rate / 48000.0);
    block->squeal_amp = zva_clamp(squeal * 0.22, 0, 0.40);
    block->crunch_amp = zva_clamp(crunch * 0.08, 0, 0.35) * noise_gain;
    block->rumble_amp = zva_clamp(rumble * 0.35, 0, 0.12) * noise_gain;
    block->crunch_alpha = zva_smoothing(0.18, drive->sample_rate);
    block->rumble_alpha = zva_smoothing(0.02, drive->sample_rate);
    block->squeal_step = zva_pi() * 2 * 1680.0 / drive->sample_rate;
    return ZCONTRACT_OK;
}

double zva_tire(zva_synth *synth, const zva_block *block)
{
    double n = zva_noise(&synth->noise);
    double squeal;
    synth->squeal_phase = zva_wrap(synth->squeal_phase + block->squeal_step * block->doppler,
                                  ZVA_TURN);
    squeal = sin(synth->squeal_phase) * block->squeal_amp;
    synth->crunch_lp += block->crunch_alpha * (n - synth->crunch_lp);
    synth->rumble_lp += block->rumble_alpha * (n - synth->rumble_lp);
    return squeal + synth->crunch_lp * block->crunch_amp + synth->rumble_lp * block->rumble_amp;
}
