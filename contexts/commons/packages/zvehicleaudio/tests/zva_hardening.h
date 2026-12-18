/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
static double render_span(zva_synth *synth, const zva_drive *d, float *capture, size_t frames)
{
    float scratch[2 * ZVA_MAX_FRAMES];
    double engine_energy = 0;
    for (size_t offset = 0; offset < frames;) {
        size_t chunk = frames - offset;
        if (chunk > ZVA_MAX_FRAMES) chunk = ZVA_MAX_FRAMES;
        float *pcm = capture ? capture + 2 * offset : scratch;
        zva_meters m;
        assert(zvehicleaudio_render(synth, d, pcm, chunk, &m) == ZCONTRACT_OK);
        assert(bounded(pcm, chunk));
        engine_energy += (double)m.engine_rms * m.engine_rms * (double)chunk;
        offset += chunk;
    }
    return sqrt(engine_energy / (double)frames);
}

static void check_half_order(unsigned rate)
{
    static zva_synth synth;
    static float pcm[2 * (192000 / 5)];
    zva_drive d = drive();
    size_t frames = rate / 5;
    double mean = 0;
    d.sample_rate = rate;
    d.rpm = 4800;
    d.throttle = 1;
    d.engine_load = 1;
    d.speed_mps = 0;
    d.gear = 0;
    d.place = ZVA_EXTERIOR_PASSBY;
    d.vehicle_pos.x = d.ear.pos.x;
    assert(zvehicleaudio_init(&synth, rate) == ZCONTRACT_OK);

    render_span(&synth, &d, NULL, rate / 1000);
    double target = (0.045 + 0.13 + 0.07) * (0.22 + 0.78 * (d.rpm / 7000));
    double expected = target * (1 - pow(1 - 0.0035, 48));
    assert(fabs(synth.eng_env - expected) < 1e-10);

    /* Let the envelope settle, then measure eight complete exhaust cycles. */
    render_span(&synth, &d, NULL, frames);
    render_span(&synth, &d, pcm, frames);
    for (size_t i = 0; i < frames; ++i) mean += pcm[2 * i];
    assert(fabs(mean / (double)frames) < 0.02);
    double energy = goertzel_at_rate(pcm, frames, d.rpm / 120, rate);
    assert(2 * sqrt(energy) / (double)frames > 0.025);
}

static void check_shift(unsigned rate)
{
    static zva_synth shifted, steady;
    float pcm[2 * ZVA_MAX_FRAMES];
    zva_drive d = drive();
    zva_meters control, m;
    size_t frames = rate / 1000;
    size_t attack_frames = rate / 4000;
    d.sample_rate = rate;
    d.speed_mps = 0;
    assert(zvehicleaudio_init(&shifted, rate) == ZCONTRACT_OK);
    render_span(&shifted, &d, NULL, rate / 20);
    memcpy(&steady, &shifted, sizeof steady);

    d.gear = 0;
    assert(zvehicleaudio_render(&shifted, &d, pcm, attack_frames, &m) == ZCONTRACT_OK);
    assert(shifted.shift_arm && fabs(shifted.shift_env - 0.48) < 1e-10);
    assert(m.transmission_rms == 0);
    assert(zvehicleaudio_render(&shifted, &d, pcm, frames - attack_frames, &m) == ZCONTRACT_OK);
    assert(shifted.shift_arm == 0 && shifted.shift_env > 0.95);
    assert(m.transmission_rms > 0.01f);
    assert(zvehicleaudio_render(&shifted, &d, pcm, frames, &m) == ZCONTRACT_OK);
    d.gear = 2;
    render_span(&steady, &d, NULL, frames);
    assert(zvehicleaudio_render(&steady, &d, pcm, frames, &control) == ZCONTRACT_OK);
    assert(m.engine_rms < 0.55f * control.engine_rms);
    assert(control.transmission_rms == 0);

    d.gear = 0;
    render_span(&shifted, &d, NULL, rate / 40);
    assert(shifted.shift_env > 0.34 && shifted.shift_env < 0.38);
    assert(shifted.pop_env > 0.035 && shifted.pop_env < 0.05);
}

static void check_limiter(void)
{
    static zva_synth synth;
    zva_drive d = drive();
    double redline = zchassis_sports_coupe().redline_rpm;
    d.rpm = redline - 1;
    assert(zvehicleaudio_init(&synth, d.sample_rate) == ZCONTRACT_OK);
    double steady = render_span(&synth, &d, NULL, 24000);
    assert(synth.limiter_phase == 0);
    d.rpm = redline;
    double limited = render_span(&synth, &d, NULL, 24000);
    assert(limited > steady * 0.60 && limited < steady * 0.75);
    render_span(&synth, &d, NULL, 1200);
    assert(fabs(synth.limiter_phase - 0.35 * 2 * acos(-1.0)) < 1e-8);
}

static void check_neutral_whine(void)
{
    static zva_synth synth;
    float pcm[2 * ZVA_MAX_FRAMES];
    zva_drive d = drive();
    zva_meters m;
    assert(play(&synth, &d, pcm, ZVA_MAX_FRAMES, &m));
    assert(m.transmission_rms > 0.002f);
    d.gear = 0;
    assert(play(&synth, &d, pcm, ZVA_MAX_FRAMES, &m));
    assert(m.transmission_rms == 0);
}

static void measure_noise_rms(unsigned rate, double *tire_rms, double *wind_rms)
{
    static zva_synth synth;
    float pcm[2 * ZVA_MAX_FRAMES];
    zva_drive d = drive();
    zva_meters m;
    unsigned total = rate / 2;
    unsigned done = 0;
    double tire_sq = 0, wind_sq = 0;
    d.sample_rate = rate;
    d.speed_mps = 35.0;
    d.surface = ZVA_GRAVEL;
    d.place = ZVA_EXTERIOR_PASSBY;
    d.wheel[0].kappa = 0.05;
    d.wheel[1].kappa = 0.05;
    assert(zvehicleaudio_init(&synth, rate) == ZCONTRACT_OK);
    while (done < total) {
        unsigned n = total - done;
        if (n > ZVA_MAX_FRAMES) n = ZVA_MAX_FRAMES;
        assert(zvehicleaudio_render(&synth, &d, pcm, n, &m) == ZCONTRACT_OK);
        assert(bounded(pcm, n));
        if (done >= total / 4) {
            tire_sq += (double)m.tire_rms * (double)m.tire_rms * n;
            wind_sq += (double)m.wind_rms * (double)m.wind_rms * n;
        }
        done += n;
    }
    double span = (double)(total - total / 4);
    *tire_rms = sqrt(tire_sq / span);
    *wind_rms = sqrt(wind_sq / span);
}

static void check_noise_rates(void)
{
    double tire48 = 0, wind48 = 0, tire = 0, wind = 0;
    const unsigned rates[] = {8000, 192000};
    measure_noise_rms(48000, &tire48, &wind48);
    assert(tire48 > 0.005 && wind48 > 0.01);
    for (size_t i = 0; i < sizeof rates / sizeof rates[0]; ++i) {
        measure_noise_rms(rates[i], &tire, &wind);
        assert(tire >= tire48 * 0.80 && tire <= tire48 * 1.25);
        assert(wind >= wind48 * 0.80 && wind <= wind48 * 1.25);
    }
}

static void check_hardening(void)
{
    const unsigned rates[] = {8000, 48000, 192000};
    for (size_t i = 0; i < sizeof rates / sizeof rates[0]; ++i) {
        check_half_order(rates[i]);
        check_shift(rates[i]);
    }
    check_noise_rates();
    check_limiter();
    check_neutral_whine();
}
