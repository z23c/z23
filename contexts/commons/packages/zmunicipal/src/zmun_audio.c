/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmun_internal.h"

#include <math.h>
#include <string.h>

static double next_noise(uint32_t *st)
{
    *st = (*st) * 1664525u + 1013904223u;
    return ((double)((*st) >> 8) / 8388608.0) - 1.0;
}

static double soft_limit(double x)
{
    return tanh(x);
}

static enum zcontract_err init_soundworld_scene(zmun_audio *a)
{
    zsw_room_desc cab, street;
    zsw_portal_desc window_door;
    zsw_listener ear;
    zsw_emitter_desc eng, storm;
    uint32_t r0 = 0, r1 = 0;

    memset(&cab, 0, sizeof cab);
    cab.min_pt = (zsw_v3){-2.0, -2.0, 0.0};
    cab.max_pt = (zsw_v3){2.0, 2.0, 3.0};
    cab.surface = ZSW_CARPET;
    cab.outdoor = 0.0;

    memset(&street, 0, sizeof street);
    street.min_pt = (zsw_v3){2.0, -30.0, 0.0};
    street.max_pt = (zsw_v3){60.0, 30.0, 20.0};
    street.surface = ZSW_GRAVEL;
    street.outdoor = 1.0;

    if (zsw_add_room(&a->sw, &cab, &r0) != ZSW_OK) return ZCONTRACT_DEVICE_LOST;
    if (zsw_add_room(&a->sw, &street, &r1) != ZSW_OK) return ZCONTRACT_DEVICE_LOST;

    memset(&window_door, 0, sizeof window_door);
    window_door.room_a = r0;
    window_door.room_b = r1;
    window_door.axis = 0;
    window_door.plane = 2.0;
    window_door.u0 = -0.8;
    window_door.u1 = 0.8;
    window_door.v0 = 1.0;
    window_door.v1 = 2.2;
    window_door.aperture = 0.08;
    window_door.wall_gain[0] = 0.45;
    window_door.wall_gain[1] = 0.22;
    window_door.wall_gain[2] = 0.08;
    window_door.wall_gain[3] = 0.03;
    if (zsw_add_portal(&a->sw, &window_door, &a->sw_portal_id) != ZSW_OK)
        return ZCONTRACT_DEVICE_LOST;

    memset(&ear, 0, sizeof ear);
    ear.pos = (zsw_v3){0.0, 0.0, 1.6};
    ear.forward = (zsw_v3){1.0, 0.0, 0.0};
    ear.up = (zsw_v3){0.0, 0.0, 1.0};
    if (zsw_set_listener(&a->sw, &ear) != ZSW_OK) return ZCONTRACT_DEVICE_LOST;

    memset(&eng, 0, sizeof eng);
    eng.active = 1;
    eng.kind = ZSW_ENGINE;
    eng.pos = (zsw_v3){3.8, 0.0, 1.1};
    eng.rpm = 750.0;
    eng.throttle = 0.1;
    eng.gain = 0.45;
    if (zsw_add_emitter(&a->sw, &eng, &a->sw_engine_id) != ZSW_OK)
        return ZCONTRACT_DEVICE_LOST;

    memset(&storm, 0, sizeof storm);
    storm.active = 1;
    storm.kind = ZSW_AMBIENT;
    storm.pos = (zsw_v3){12.0, 0.0, 3.0};
    storm.gain = 0.35;
    if (zsw_add_emitter(&a->sw, &storm, &a->sw_storm_id) != ZSW_OK)
        return ZCONTRACT_DEVICE_LOST;

    return ZCONTRACT_OK;
}

enum zcontract_err zmun_audio_init(zmun_audio *audio, double sample_rate)
{
    enum zcontract_err err;
    if (!audio || !isfinite(sample_rate)) return ZCONTRACT_INVALID_ARG;
    if (sample_rate < 8000.0 || sample_rate > 192000.0 || sample_rate != floor(sample_rate))
        return ZCONTRACT_OUT_OF_RANGE;
    memset(audio, 0, sizeof *audio);
    err = zvehicleaudio_init(&audio->va, sample_rate);
    if (err != ZCONTRACT_OK) return err;
    if (zsw_init(&audio->sw, sample_rate) != ZSW_OK) return ZCONTRACT_DEVICE_LOST;
    err = init_soundworld_scene(audio);
    if (err != ZCONTRACT_OK) return err;
    audio->sample_rate = sample_rate;
    audio->noise_state = UINT32_C(0x5A4D554E);
    audio->magic = ZMUN_AUDIO_MAGIC;
    return ZCONTRACT_OK;
}

static bool in_range(double v, double lo, double hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

static bool audio_input_finite(const zmun_audio_input *in)
{
    const double vals[] = {
        in->diesel_rpm, in->throttle, in->engine_load, in->turbo_boost,
        in->gear_ratio, in->speed_mps, in->hydraulic_demand, in->blade_contact,
        in->blade_downforce, in->slush_depth, in->storm_wind_mps,
        in->wind_gust, in->cab_window_open, in->wheel_slip[0],
        in->wheel_slip[1], in->wheel_slip[2], in->wheel_slip[3]
    };
    for (size_t i = 0; i < sizeof vals / sizeof vals[0]; ++i)
        if (!isfinite(vals[i])) return false;
    return true;
}

static bool drive_ranges_ok(const zmun_audio_input *in)
{
    bool ok = in_range(in->diesel_rpm, 0.0, 5000.0);
    ok = ok && in_range(in->throttle, 0.0, 1.0);
    ok = ok && in_range(in->engine_load, 0.0, 1.0);
    ok = ok && in_range(in->turbo_boost, 0.0, 1.0);
    ok = ok && in->gear >= -1 && in->gear <= 6;
    ok = ok && in->gear_ratio > 0.0 && in->gear_ratio <= 40.0;
    return ok && in_range(in->speed_mps, 0.0, 80.0);
}

static bool winter_ranges_ok(const zmun_audio_input *in)
{
    bool ok = in_range(in->hydraulic_demand, 0.0, 1.0);
    ok = ok && in_range(in->blade_contact, 0.0, 1.0);
    ok = ok && in_range(in->blade_downforce, 0.0, 1.0);
    ok = ok && (unsigned)in->blade_type <= (unsigned)ZMUN_BLADE_UNDERBODY;
    ok = ok && in_range(in->slush_depth, 0.0, 1.0);
    ok = ok && in_range(in->storm_wind_mps, 0.0, 60.0);
    ok = ok && in_range(in->wind_gust, 0.0, 1.0);
    ok = ok && in_range(in->cab_window_open, 0.0, 1.0);
    return ok && (unsigned)in->listen_place <= (unsigned)ZVA_EXTERIOR_PASSBY;
}

static enum zcontract_err validate_audio_input(const zmun_audio_input *in)
{
    if (!in || !audio_input_finite(in)) return ZCONTRACT_INVALID_ARG;
    if (!drive_ranges_ok(in) || !winter_ranges_ok(in)) return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static void build_va_drive(const zmun_audio *a, const zmun_audio_input *in, zva_drive *d)
{
    memset(d, 0, sizeof *d);
    d->sample_rate = a->sample_rate;
    d->rpm = in->diesel_rpm;
    d->throttle = in->throttle;
    d->engine_load = in->engine_load;
    d->cylinders = 6;
    d->gear = in->gear;
    d->gear_ratio = in->gear_ratio;
    d->speed_mps = in->speed_mps;
    d->surface = (in->slush_depth > 0.05) ? ZVA_SNOW : ZVA_ASPHALT;
    d->place = in->listen_place;
    for (int i = 0; i < ZVA_WHEELS; ++i)
        d->wheel[i].kappa = zmun_clamp(in->wheel_slip[i], -1.5, 1.5);
    d->ear.forward = (zspa_v3){0.0, 0.0, 1.0};
    d->ear.up = (zspa_v3){0.0, 1.0, 0.0};
    if (in->listen_place == ZVA_EXTERIOR_PASSBY) {
        d->vehicle_pos = (zspa_v3){-4.0, 0.0, 6.0};
        d->vehicle_vel = (zspa_v3){in->speed_mps, 0.0, 0.0};
    }
}

static enum zcontract_err update_soundworld(zmun_audio *a, const zmun_audio_input *in)
{
    zsw_listener ear;
    zsw_emitter_desc eng, storm;
    double ap = (in->listen_place == ZVA_EXTERIOR_PASSBY) ? 1.0 : in->cab_window_open;
    if (zsw_set_aperture(&a->sw, a->sw_portal_id, ap) != ZSW_OK)
        return ZCONTRACT_DEVICE_LOST;

    memset(&ear, 0, sizeof ear);
    ear.pos = (in->listen_place == ZVA_EXTERIOR_PASSBY)
                  ? (zsw_v3){8.0, 0.0, 1.7}
                  : (zsw_v3){0.0, 0.0, 1.6};
    ear.forward = (zsw_v3){1.0, 0.0, 0.0};
    ear.up = (zsw_v3){0.0, 0.0, 1.0};
    if (zsw_set_listener(&a->sw, &ear) != ZSW_OK) return ZCONTRACT_DEVICE_LOST;

    memset(&eng, 0, sizeof eng);
    eng.active = 1;
    eng.kind = ZSW_ENGINE;
    eng.pos = (zsw_v3){3.8, 0.0, 1.1};
    eng.rpm = (in->diesel_rpm < 300.0) ? 300.0 : in->diesel_rpm;
    eng.throttle = in->throttle;
    eng.gain = 0.25 + 0.35 * in->engine_load;
    if (zsw_set_emitter(&a->sw, a->sw_engine_id, &eng) != ZSW_OK)
        return ZCONTRACT_DEVICE_LOST;

    memset(&storm, 0, sizeof storm);
    storm.active = 1;
    storm.kind = ZSW_AMBIENT;
    storm.pos = (zsw_v3){12.0, 0.0, 3.0};
    storm.gain = zmun_clamp(0.10 + (in->storm_wind_mps / 40.0) * (0.65 + 0.35 * in->wind_gust),
                            0.05, 1.0);
    if (zsw_set_emitter(&a->sw, a->sw_storm_id, &storm) != ZSW_OK)
        return ZCONTRACT_DEVICE_LOST;
    return ZCONTRACT_OK;
}

struct zmun_stem_sums {
    double turbo;
    double hyd;
    double scrape;
    double beeper;
    double slush;
    double wind;
    double peak;
};

static double step_phase(double *p, double hz, double inv_sr)
{
    *p += hz * inv_sr;
    if (*p >= 1.0) *p -= floor(*p);
    return *p;
}

static void render_winter_sample(zmun_audio *a, const zmun_audio_input *in,
                                 double scrape_fac, double inv_sr,
                                 double *out_l, double *out_r,
                                 struct zmun_stem_sums *sums)
{
    double n = next_noise(&a->noise_state);
    double turbo_hz = 950.0 + 2600.0 * in->turbo_boost + 0.25 * in->diesel_rpm;
    double turbo = 0.09 * in->turbo_boost *
                   sin(ZMUN_PI2 * step_phase(&a->turbo_phase, turbo_hz, inv_sr));

    double hyd_hz = 290.0 + 480.0 * in->hydraulic_demand + 0.08 * in->diesel_rpm;
    double hyd_sig = sin(ZMUN_PI2 * step_phase(&a->hyd_phase, hyd_hz, inv_sr)) + 0.22 * n;
    double hyd = 0.14 * in->hydraulic_demand * hyd_sig;

    double sp_norm = zmun_clamp(in->speed_mps / 14.0, 0.0, 1.4);
    double asf = in->blade_on_asphalt ? 1.0 : 0.38;
    double scrape_lvl = in->blade_contact * (0.25 + 0.75 * in->blade_downforce) *
                        sp_norm * asf * scrape_fac;
    a->scrape_lp += 0.14 * (n - a->scrape_lp);
    a->scrape_bp += 0.28 * ((n - a->scrape_lp) - a->scrape_bp);
    double ring = 0.45 * sin(ZMUN_PI2 * step_phase(&a->scrape_phase_a, 620.0 + 95.0 * sp_norm, inv_sr)) +
                  0.30 * sin(ZMUN_PI2 * step_phase(&a->scrape_phase_b, 1480.0 + 180.0 * sp_norm, inv_sr));
    double scrape = 0.26 * scrape_lvl * (0.65 * a->scrape_bp + 0.35 * ring * (0.5 + 0.5 * fabs(n)));

    bool beep_on = (in->gear == -1) || in->backup_alarm_force;
    double gate = step_phase(&a->beep_gate_phase, 1.35, inv_sr);
    double tone = sin(ZMUN_PI2 * step_phase(&a->beep_tone_phase, 1020.0, inv_sr));
    double beeper = (beep_on && gate < 0.48) ? (0.24 * (tone + 0.25 * tone * tone * tone)) : 0.0;

    a->slush_hp = 0.72 * (a->slush_hp + n - a->slush_prev);
    a->slush_prev = n;
    double slush = 0.19 * in->slush_depth * sp_norm * a->slush_hp;

    double wind_norm = zmun_clamp(in->storm_wind_mps / 35.0, 0.0, 1.5);
    a->wind_lp += 0.035 * (n - a->wind_lp);
    double howl = sin(ZMUN_PI2 * step_phase(&a->wind_phase, 165.0 + 140.0 * in->wind_gust, inv_sr));
    double wind = 0.20 * wind_norm * (0.60 * a->wind_lp + 0.40 * howl * (0.3 + 0.7 * in->wind_gust));

    sums->turbo += turbo * turbo;
    sums->hyd += hyd * hyd;
    sums->scrape += scrape * scrape;
    sums->beeper += beeper * beeper;
    sums->slush += slush * slush;
    sums->wind += wind * wind;

    double ext_scale = (in->listen_place == ZVA_CABIN_INTERIOR)
                           ? (0.45 + 0.55 * in->cab_window_open)
                           : 1.0;
    double mono_in = turbo + hyd + (scrape + slush + wind) * ext_scale;
    *out_l = mono_in + beeper * ext_scale * 0.85;
    *out_r = mono_in + beeper * ext_scale * 1.15;
}

static void digest_f32_le(struct zcontract_digest *d, float v)
{
    uint32_t bits = 0;
    uint8_t b[4];
    float norm = (v == 0.0f) ? 0.0f : v;
    memcpy(&bits, &norm, sizeof bits);
    for (int i = 0; i < 4; ++i) b[i] = (uint8_t)((bits >> (i * 8)) & 0xffu);
    (void)zcontract_digest_update(d, b, sizeof b);
}

static void fill_meters(zmun_audio_meters *m, const struct zmun_stem_sums *s,
                        size_t frames, const float *pcm)
{
    double inv_n = 1.0 / (double)frames;
    struct zcontract_digest d;
    m->turbo_rms = (float)sqrt(s->turbo * inv_n);
    m->hydraulic_rms = (float)sqrt(s->hyd * inv_n);
    m->scrape_rms = (float)sqrt(s->scrape * inv_n);
    m->beeper_rms = (float)sqrt(s->beeper * inv_n);
    m->slush_hiss_rms = (float)sqrt(s->slush * inv_n);
    m->storm_wind_rms = (float)sqrt(s->wind * inv_n);
    m->master_peak = (float)s->peak;
    zcontract_digest_init(&d);
    for (size_t i = 0; i < frames * 2u; ++i)
        digest_f32_le(&d, pcm[i]);
    m->digest = zcontract_digest_finish(&d);
}

static void mix_frames(zmun_audio *audio, const zmun_audio_input *in,
                       double scrape_fac, float *interleaved, size_t frames,
                       struct zmun_stem_sums *sums)
{
    double inv_sr = 1.0 / audio->sample_rate;
    double cab_alpha = (in->listen_place == ZVA_CABIN_INTERIOR)
                           ? (0.28 + 0.52 * in->cab_window_open)
                           : 1.0;
    for (size_t i = 0; i < frames; ++i) {
        double wl = 0.0, wr = 0.0;
        render_winter_sample(audio, in, scrape_fac, inv_sr, &wl, &wr, sums);
        double l = 0.55 * (double)audio->va_buf[i * 2u] + 0.30 * audio->sw_buf[i * 2u] + wl;
        double r = 0.55 * (double)audio->va_buf[i * 2u + 1u] +
                   0.30 * audio->sw_buf[i * 2u + 1u] + wr;
        audio->cab_lp_l += cab_alpha * (l - audio->cab_lp_l);
        audio->cab_lp_r += cab_alpha * (r - audio->cab_lp_r);
        double fl = soft_limit(audio->cab_lp_l);
        double fr = soft_limit(audio->cab_lp_r);
        interleaved[i * 2u] = (float)fl;
        interleaved[i * 2u + 1u] = (float)fr;
        if (fabs(fl) > sums->peak) sums->peak = fabs(fl);
        if (fabs(fr) > sums->peak) sums->peak = fabs(fr);
    }
}

static enum zcontract_err check_render_args(const zmun_audio *audio,
                                            const zmun_audio_input *in,
                                            const float *interleaved,
                                            size_t frames,
                                            const zmun_audio_meters *meters)
{
    if (!audio || !in || !interleaved || !meters) return ZCONTRACT_INVALID_ARG;
    if (audio->magic != ZMUN_AUDIO_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (frames == 0u) return ZCONTRACT_INVALID_ARG;
    if (frames > ZMUN_AUDIO_MAX_FRAMES) return ZCONTRACT_CAPACITY;
    return validate_audio_input(in);
}

enum zcontract_err zmun_audio_render(zmun_audio *audio, const zmun_audio_input *in,
                                     float *interleaved, size_t frames,
                                     zmun_audio_meters *meters)
{
    zva_drive drive;
    zmun_blade_profile prof;
    zmun_audio_meters m;
    struct zmun_stem_sums sums;
    enum zcontract_err err;

    err = check_render_args(audio, in, interleaved, frames, meters);
    if (err != ZCONTRACT_OK) return err;

    memset(&m, 0, sizeof m);
    memset(&sums, 0, sizeof sums);
    err = zmun_blade_spec(in->blade_type, &prof);
    if (err != ZCONTRACT_OK) return err;
    build_va_drive(audio, in, &drive);

    err = zvehicleaudio_render(&audio->va, &drive, audio->va_buf, frames, &m.vehicle);
    if (err != ZCONTRACT_OK) return err;
    err = update_soundworld(audio, in);
    if (err != ZCONTRACT_OK) return err;
    if (zsw_render(&audio->sw, audio->sw_buf, frames, &m.world) != ZSW_OK)
        return ZCONTRACT_DEVICE_LOST;

    mix_frames(audio, in, prof.scrape_factor, interleaved, frames, &sums);
    fill_meters(&m, &sums, frames, interleaved);
    *meters = m;
    return ZCONTRACT_OK;
}
