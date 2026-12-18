/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
static void reject_render(zva_synth *synth, const zva_drive *d, float *pcm,
                          size_t frames, zva_meters *meters, enum zcontract_err expected)
{
    static zva_synth saved_synth;
    float saved_pcm[2 * ZVA_MAX_FRAMES];
    zva_meters saved_meters;
    if (synth) memcpy(&saved_synth, synth, sizeof saved_synth);
    if (pcm) memcpy(saved_pcm, pcm, sizeof saved_pcm);
    if (meters) memcpy(&saved_meters, meters, sizeof saved_meters);

    assert(zvehicleaudio_render(synth, d, pcm, frames, meters) == expected);
    if (synth) assert(memcmp(synth, &saved_synth, sizeof saved_synth) == 0);
    if (pcm) assert(memcmp(pcm, saved_pcm, sizeof saved_pcm) == 0);
    if (meters) assert(memcmp(meters, &saved_meters, sizeof saved_meters) == 0);
}

static void fail_render_inputs(zva_synth *synth, float *pcm, zva_meters *m)
{
    zva_drive d = drive();
    reject_render(NULL, &d, pcm, 256, m, ZCONTRACT_INVALID_ARG);
    reject_render(synth, NULL, pcm, 256, m, ZCONTRACT_INVALID_ARG);
    reject_render(synth, &d, NULL, 256, m, ZCONTRACT_INVALID_ARG);
    reject_render(synth, &d, pcm, 256, NULL, ZCONTRACT_INVALID_ARG);
    reject_render(synth, &d, pcm, 0, m, ZCONTRACT_INVALID_ARG);
    reject_render(synth, &d, pcm, ZVA_MAX_FRAMES + 1, m, ZCONTRACT_CAPACITY);

    d.rpm = NAN;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_INVALID_ARG);
    d.rpm = -20;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_OUT_OF_RANGE);
    d = drive();
    d.speed_mps = INFINITY;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_INVALID_ARG);
    d.speed_mps = -0.5;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_OUT_OF_RANGE);
    d = drive();
    d.throttle = NAN;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_INVALID_ARG);
    d = drive();
    d.sample_rate = 0;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_OUT_OF_RANGE);
    d.sample_rate = 44100;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_OUT_OF_RANGE);
}

static void fail_render_shape(zva_synth *synth, float *pcm, zva_meters *m)
{
    zva_drive d = drive();
    d.cylinders = 3;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_OUT_OF_RANGE);
    d.cylinders = 0;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_OUT_OF_RANGE);
    d = drive();
    d.surface = (zva_surface)9;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_OUT_OF_RANGE);
    d = drive();
    d.gear = 8;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_OUT_OF_RANGE);
    d = drive();
    d.vehicle_pos.y = NAN;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_INVALID_ARG);

    /* The spatial model rejects a source directly overhead during preparation. */
    d = drive();
    d.place = ZVA_EXTERIOR_PASSBY;
    d.vehicle_pos.x = 0;
    d.vehicle_pos.y = 1;
    d.gear = 0;
    reject_render(synth, &d, pcm, 256, m, ZCONTRACT_INVALID_ARG);
}

static void reject_init(zva_synth *synth, double rate, enum zcontract_err expected)
{
    static zva_synth saved;
    memcpy(&saved, synth, sizeof saved);
    assert(zvehicleaudio_init(synth, rate) == expected);
    assert(memcmp(synth, &saved, sizeof saved) == 0);
}

static void fail_closed(void)
{
    static zva_synth synth;
    static float pcm[2 * ZVA_MAX_FRAMES];
    zva_drive d = drive();
    zva_meters m = {.engine_rms = 4};
    for (size_t i = 0; i < 2 * ZVA_MAX_FRAMES; ++i) pcm[i] = (float)i / 2048.f;
    reject_render(&synth, &d, pcm, 256, &m, ZCONTRACT_STALE_HANDLE);
    assert(zvehicleaudio_init(NULL, 48000) == ZCONTRACT_INVALID_ARG);
    memset(&synth, 0x5a, sizeof synth);
    reject_init(&synth, NAN, ZCONTRACT_INVALID_ARG);
    reject_init(&synth, -48000, ZCONTRACT_OUT_OF_RANGE);
    reject_init(&synth, 0, ZCONTRACT_OUT_OF_RANGE);
    reject_init(&synth, 48000.5, ZCONTRACT_OUT_OF_RANGE);
    reject_init(&synth, 192001, ZCONTRACT_OUT_OF_RANGE);

    assert(play(&synth, &d, pcm, 256, &m));
    fail_render_inputs(&synth, pcm, &m);
    fail_render_shape(&synth, pcm, &m);
    reject_init(&synth, 7999, ZCONTRACT_OUT_OF_RANGE);
}
