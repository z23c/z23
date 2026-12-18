/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: clip mixer behavior cases, included by test_zaudio.c. */

static void test_generators(void)
{
    float sine[256], sine_again[256], square[256];
    float noise[256], noise_again[256], different[256];
    expect(zaudio_gen_sine(sine, 256, 48000, 440.0f, 0.5f),
           "sine generation");
    expect(zaudio_gen_sine(sine_again, 256, 48000, 440.0f, 0.5f),
           "repeated sine generation");
    expect(memcmp(sine, sine_again, sizeof(sine)) == 0,
           "sine is deterministic");
    expect(fabsf(sine[0]) < 1.0e-7f, "sine starts at zero phase");
    expect(zaudio_gen_square(square, 256, 48000, 12000.0f, 0.25f),
           "square generation");
    expect(square[0] == 0.25f && square[2] == -0.25f,
           "square half periods");
    expect(zaudio_gen_noise_seeded(noise, 256, 0.75f, 1234),
           "noise generation");
    expect(zaudio_gen_noise_seeded(noise_again, 256, 0.75f, 1234),
           "repeated noise generation");
    expect(zaudio_gen_noise_seeded(different, 256, 0.75f, 5678),
           "different noise seed");
    expect(memcmp(noise, noise_again, sizeof(noise)) == 0,
           "seeded noise is deterministic");
    expect(memcmp(noise, different, sizeof(noise)) != 0,
           "noise seed changes sequence");
    for (size_t i = 0; i < 256; i++) {
        expect(isfinite(noise[i]) && fabsf(noise[i]) <= 0.75f,
               "noise sample bounded");
    }
    expect(!zaudio_gen_sine(NULL, 256, 48000, 440.0f, 1.0f),
           "sine rejects null output");
    expect(!zaudio_gen_sine(sine, 0, 48000, 440.0f, 1.0f),
           "sine rejects empty output");
    expect(!zaudio_gen_sine(sine, 256, 7999, 440.0f, 1.0f),
           "sine rejects bad rate");
    expect(!zaudio_gen_sine(sine, 256, 48000, NAN, 1.0f),
           "sine rejects NaN frequency");
    expect(!zaudio_gen_sine(sine, 256, 48000, 24001.0f, 1.0f),
           "sine rejects frequency above Nyquist");
    expect(!zaudio_gen_square(square, 256, 48000, 440.0f, INFINITY),
           "square rejects infinite amplitude");
    expect(!zaudio_gen_noise_seeded(noise, 256, NAN, 1),
           "noise rejects NaN amplitude");
}

static void test_clip_validation(void)
{
    zaudio_mixer mixer;
    float samples[16] = {0};
    expect(!zaudio_mixer_init(NULL, 48000), "null mixer init rejected");
    expect(!zaudio_mixer_init(&mixer, 7999), "low mixer rate rejected");
    expect(!zaudio_mixer_init(&mixer, 192001), "high mixer rate rejected");
    expect(zaudio_mixer_init(&mixer, 48000), "mixer init");
    expect(zaudio_add_clip(&mixer, samples, 16, 1, 48000) == 1,
           "first clip id");
    expect(zaudio_add_clip(NULL, samples, 16, 1, 48000) == 0,
           "null clip mixer rejected");
    expect(zaudio_add_clip(&mixer, NULL, 16, 1, 48000) == 0,
           "null samples rejected");
    expect(zaudio_add_clip(&mixer, samples, 0, 1, 48000) == 0,
           "empty clip rejected");
    expect(zaudio_add_clip(&mixer, samples, 16, 0, 48000) == 0,
           "zero channels rejected");
    expect(zaudio_add_clip(&mixer, samples, 16, 3, 48000) == 0,
           "three channels rejected");
    expect(zaudio_add_clip(&mixer, samples, 16, 1, 7999) == 0,
           "bad clip rate rejected");
    samples[7] = NAN;
    expect(zaudio_add_clip(&mixer, samples, 16, 1, 48000) == 0,
           "NaN clip sample rejected");
    samples[7] = INFINITY;
    expect(zaudio_add_clip(&mixer, samples, 16, 1, 48000) == 0,
           "infinite clip sample rejected");
    samples[7] = 0.0f;
    expect(zaudio_play(&mixer, 0, 1.0f, 1.0f, false) == 0,
           "invalid clip voice rejected");
    expect(zaudio_play(&mixer, 1, NAN, 1.0f, false) == 0,
           "NaN gain rejected");
    expect(zaudio_play(&mixer, 1, INFINITY, 1.0f, false) == 0,
           "infinite gain rejected");
    expect(zaudio_play(&mixer, 1, -1.0f, 1.0f, false) == 0,
           "negative gain rejected");
    expect(zaudio_play(&mixer, 1, 1.0f, NAN, false) == 0,
           "NaN pitch rejected");
    expect(zaudio_play(&mixer, 1, 1.0f, INFINITY, false) == 0,
           "infinite pitch rejected");
    expect(zaudio_play(&mixer, 1, 1.0f, 0.0f, false) == 0,
           "zero pitch rejected");

    zaudio_mixer full;
    expect(zaudio_mixer_init(&full, 48000), "full clip mixer init");
    for (uint32_t i = 0; i < ZAUDIO_MAX_CLIPS; i++)
        expect(zaudio_add_clip(&full, samples, 16, 1, 48000) == i + 1u,
               "fill clip slots");
    expect(zaudio_add_clip(&full, samples, 16, 1, 48000) == 0,
           "clip capacity enforced");
}

static void test_voice_lifetime_and_handles(void)
{
    zaudio_mixer mixer;
    float samples[4] = {0.25f, 0.25f, 0.25f, 0.25f};
    float output[32];
    expect(zaudio_mixer_init(&mixer, 8000), "voice mixer init");
    zaudio_clip_t clip = zaudio_add_clip(&mixer, samples, 4, 1, 8000);
    zaudio_voice_t one_shot = zaudio_play(&mixer, clip, 1.0f, 1.0f, false);
    expect(one_shot != 0, "one-shot starts");
    expect(zaudio_voice_active(&mixer, one_shot), "one-shot initially active");
    expect(zaudio_mix_stereo(&mixer, output, 4), "one-shot final mix");
    expect(!zaudio_voice_active(&mixer, one_shot), "one-shot expires at EOF");
    expect(!zaudio_stop(&mixer, one_shot), "expired voice cannot stop");
    expect(!zaudio_voice_set_gain(&mixer, one_shot, 0.2f),
           "expired voice rejects gain");

    zaudio_voice_t looping = zaudio_play(&mixer, clip, 1.0f, 1.0f, true);
    expect(looping != 0 && looping != one_shot, "loop gets new generation");
    expect((uint32_t)looping == (uint32_t)one_shot, "voice slot reused");
    expect(zaudio_mix_stereo(&mixer, output, 9), "loop wraps repeatedly");
    expect(zaudio_voice_active(&mixer, looping), "loop remains active");
    expect(zaudio_voice_set_gain(&mixer, looping, 0.5f), "set live gain");
    expect(!zaudio_voice_set_gain(&mixer, looping, NAN),
           "live gain rejects NaN");
    expect(zaudio_stop(&mixer, looping), "stop live loop");
    expect(!zaudio_voice_active(&mixer, looping), "stopped loop inactive");
    expect(!zaudio_voice_active(&mixer, one_shot), "stale handle stays invalid");
    {
        zaudio_voice_t replaced = zaudio_play(&mixer, clip, 1.0f, 1.0f, true);
        expect(replaced != 0, "replacement voice starts");
        expect((uint32_t)replaced == (uint32_t)looping, "replacement reuses slot");
        expect(zaudio_voice_active(&mixer, replaced),
               "replacement stays active");
        expect(!zaudio_voice_active(&mixer, looping),
               "stale handle rejected while replacement is active");
        expect(!zaudio_stop(&mixer, looping),
               "stale handle cannot stop the replacement");
        expect(zaudio_voice_active(&mixer, replaced),
               "replacement survives stale stop");
        expect(zaudio_stop(&mixer, replaced), "stop replacement");
    }
    expect(!zaudio_voice_active(NULL, looping), "null active query");
    expect(!zaudio_stop(&mixer, 0), "zero handle rejected");

    for (uint32_t i = 0; i < ZAUDIO_MAX_VOICES; i++)
        expect(zaudio_play(&mixer, clip, 0.1f, 1.0f, true) != 0,
               "fill all voice slots");
    expect(zaudio_play(&mixer, clip, 0.1f, 1.0f, true) == 0,
           "voice capacity enforced");
}

static void test_spatial_and_stereo(void)
{
    zaudio_mixer mixer;
    float samples[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    float output[8];
    expect(zaudio_mixer_init(&mixer, 48000), "spatial mixer init");
    zaudio_clip_t clip = zaudio_add_clip(&mixer, samples, 4, 1, 48000);
    zaudio_voice_t voice = zaudio_play(&mixer, clip, 1.0f, 1.0f, true);
    expect(zaudio_voice_set_spatial(&mixer, voice, -1.0f, 0.0f, 0.0f,
                                    1.0f, 10.0f), "place left source");
    expect(zaudio_mix_stereo(&mixer, output, 1), "mix left source");
    expect(output[0] > output[1] && output[1] == 0.0f,
           "left source louder in left channel");
    expect(zaudio_voice_set_spatial(&mixer, voice, 1.0f, 0.0f, 0.0f,
                                    1.0f, 10.0f), "place right source");
    expect(zaudio_mix_stereo(&mixer, output, 1), "mix right source");
    expect(output[1] > output[0] && output[0] == 0.0f,
           "right source louder in right channel");

    float near_level = 0.0f;
    float middle_level = 0.0f;
    float far_level = 0.0f;
    expect(zaudio_voice_set_spatial(&mixer, voice, 0.0f, 0.0f, -1.0f,
                                    1.0f, 10.0f), "place near source");
    expect(zaudio_mix_stereo(&mixer, output, 1), "mix near source");
    near_level = output[0];
    expect(zaudio_voice_set_spatial(&mixer, voice, 0.0f, 0.0f, -2.0f,
                                    1.0f, 10.0f), "place middle source");
    expect(zaudio_mix_stereo(&mixer, output, 1), "mix middle source");
    middle_level = output[0];
    expect(zaudio_voice_set_spatial(&mixer, voice, 0.0f, 0.0f, -4.0f,
                                    1.0f, 10.0f), "place far source");
    expect(zaudio_mix_stereo(&mixer, output, 1), "mix far source");
    far_level = output[0];
    expect(near_level > middle_level && middle_level > far_level,
           "distance attenuation is monotonic");
    expect(zaudio_voice_set_spatial(&mixer, voice, 0.0f, 0.0f, -10.0f,
                                    1.0f, 10.0f), "place source at max distance");
    expect(zaudio_mix_stereo(&mixer, output, 1), "mix max-distance source");
    expect(output[0] == 0.0f && output[1] == 0.0f,
           "maximum distance is silent");
    expect(!zaudio_voice_set_spatial(&mixer, voice, NAN, 0.0f, 0.0f, 1, 2),
           "spatial NaN rejected");
    expect(!zaudio_voice_set_spatial(&mixer, voice, 0, 0, 0, 0, 2),
           "zero minimum distance rejected");
    expect(!zaudio_voice_set_spatial(&mixer, voice, 0, 0, 0, 2, 1),
           "reversed distances rejected");

    float position[3] = {0.0f, 0.0f, 0.0f};
    float forward[3] = {0.0f, 0.0f, -2.0f};
    float right[3] = {3.0f, 0.0f, 0.0f};
    float zero[3] = {0.0f, 0.0f, 0.0f};
    expect(zaudio_listener_set(&mixer, position, forward, right),
           "listener normalizes basis vectors");
    expect(zaudio_voice_set_spatial(&mixer, voice, 1.0e20f, 0.0f, 0.0f,
                                    1.0e20f, 2.0e20f),
           "place extreme right source");
    expect(zaudio_mix_stereo(&mixer, output, 1), "mix extreme right source");
    expect(output[0] == 0.0f && output[1] > 0.7f && isfinite(output[1]),
           "extreme coordinate pans right");
    expect(!zaudio_listener_set(&mixer, position, zero, right),
           "listener rejects zero forward");
    forward[1] = NAN;
    expect(!zaudio_listener_set(&mixer, position, forward, right),
           "listener rejects non-finite basis");

    zaudio_mixer stereo_mixer;
    float stereo[8] = {0.1f, 0.8f, 0.1f, 0.8f,
                       0.1f, 0.8f, 0.1f, 0.8f};
    expect(zaudio_mixer_init(&stereo_mixer, 48000), "stereo mixer init");
    zaudio_clip_t stereo_clip = zaudio_add_clip(&stereo_mixer, stereo, 4, 2,
                                                 48000);
    expect(zaudio_play(&stereo_mixer, stereo_clip, 1.0f, 1.0f, false) != 0,
           "stereo voice starts");
    expect(zaudio_mix_stereo(&stereo_mixer, output, 1), "mix stereo clip");
    expect(output[1] > output[0], "non-spatial stereo channels preserved");

    /* Two stereo frames. Pitch 1.5 lands on the last frame with fraction
     * 0.5: a loop wraps to frame 0, a one-shot holds the last frame then
     * reaches EOF and stops. */
    {
        float boundary[4] = {0.0f, 1.0f, 0.5f, -1.0f};
        float loop_out[4];
        float shot_out[4];
        zaudio_mixer loop_mixer;
        zaudio_mixer shot_mixer;
        zaudio_voice_t loop_voice;
        zaudio_voice_t shot_voice;
        expect(zaudio_mixer_init(&loop_mixer, 48000), "loop boundary mixer");
        expect(zaudio_mixer_init(&shot_mixer, 48000), "eof boundary mixer");
        zaudio_clip_t boundary_loop = zaudio_add_clip(&loop_mixer, boundary, 2,
                                                      2, 48000);
        zaudio_clip_t boundary_shot = zaudio_add_clip(&shot_mixer, boundary, 2,
                                                      2, 48000);
        loop_voice = zaudio_play(&loop_mixer, boundary_loop, 1.0f, 1.5f, true);
        shot_voice = zaudio_play(&shot_mixer, boundary_shot, 1.0f, 1.5f, false);
        expect(loop_voice != 0 && shot_voice != 0, "boundary voices start");
        expect(zaudio_mix_stereo(&loop_mixer, loop_out, 2), "fractional loop mix");
        expect(zaudio_mix_stereo(&shot_mixer, shot_out, 2), "fractional eof mix");
        expect(fabsf(loop_out[0] - tanhf(0.0f)) < 1.0e-6f &&
               fabsf(loop_out[1] - tanhf(1.0f)) < 1.0e-6f,
               "loop starts on first stereo frame");
        expect(fabsf(loop_out[2] - tanhf(0.25f)) < 1.0e-6f &&
               fabsf(loop_out[3] - tanhf(0.0f)) < 1.0e-6f,
               "fractional loop wraps to frame zero");
        expect(zaudio_voice_active(&loop_mixer, loop_voice),
               "fractional loop stays active");
        expect(fabsf(shot_out[2] - tanhf(0.5f)) < 1.0e-6f &&
               fabsf(shot_out[3] - tanhf(-1.0f)) < 1.0e-6f,
               "fractional one-shot holds the last stereo frame");
        expect(!zaudio_voice_active(&shot_mixer, shot_voice),
               "fractional one-shot stops at stereo EOF");
    }
}

static void test_resampling_and_limiter(void)
{
    zaudio_mixer mixer;
    float samples[4] = {0.0f, 1.0f, 0.0f, -1.0f};
    float output[16];
    expect(zaudio_mixer_init(&mixer, 48000), "resampling mixer init");
    zaudio_clip_t clip = zaudio_add_clip(&mixer, samples, 4, 1, 48000);
    zaudio_voice_t voice = zaudio_play(&mixer, clip, 1.0f, 0.5f, false);
    expect(voice != 0, "half-speed voice starts");
    expect(zaudio_mix_stereo(&mixer, output, 3), "half-speed mix");
    expect(fabsf(output[0]) < 1.0e-6f, "resample first source sample");
    expect(fabsf(output[2] - tanhf(0.5f)) < 1.0e-6f,
           "linear interpolation midpoint");
    expect(fabsf(output[4] - tanhf(1.0f)) < 1.0e-6f,
           "resample second source sample");
    expect(zaudio_mix_stereo(&mixer, output, 5), "finish half-speed voice");
    expect(!zaudio_voice_active(&mixer, voice), "resampled one-shot expires");

    float loud[2] = {4.0f, 4.0f};
    expect(zaudio_mixer_init(&mixer, 48000), "limiter mixer init");
    clip = zaudio_add_clip(&mixer, loud, 2, 1, 48000);
    expect(zaudio_play(&mixer, clip, 4.0f, 1.0f, false) != 0,
           "loud voice starts");
    expect(zaudio_mix_stereo(&mixer, output, 2), "limiter mix");
    for (size_t i = 0; i < 4; i++) {
        expect(isfinite(output[i]), "limiter output finite");
        expect(output[i] >= -1.0f && output[i] <= 1.0f,
               "limiter output bounded");
        expect(output[i] > 0.99f, "limiter saturates cleanly");
    }
    expect(!zaudio_mix_stereo(NULL, output, 2), "null mix mixer rejected");
    expect(!zaudio_mix_stereo(&mixer, NULL, 2), "null mix output rejected");

    /* Opposite float extremes cancel in double before the soft clip. */
    {
        float positive[1] = {FLT_MAX};
        float negative[1] = {-FLT_MAX};
        float small[1] = {0.5f};
        float mixed[2];
        zaudio_mixer sum;
        expect(zaudio_mixer_init(&sum, 48000), "overflow mix init");
        expect(zaudio_play(&sum, zaudio_add_clip(&sum, positive, 1, 1, 48000),
                           2.0f, 1.0f, false) != 0,
               "positive extreme voice");
        expect(zaudio_play(&sum, zaudio_add_clip(&sum, negative, 1, 1, 48000),
                           2.0f, 1.0f, false) != 0,
               "negative extreme voice");
        expect(zaudio_play(&sum, zaudio_add_clip(&sum, small, 1, 1, 48000),
                           1.0f, 1.0f, false) != 0,
               "finite remainder voice");
        expect(zaudio_mix_stereo(&sum, mixed, 1), "overflow mix");
        expect(fabsf(mixed[0] - tanhf(0.5f)) < 1.0e-6f &&
               fabsf(mixed[1] - tanhf(0.5f)) < 1.0e-6f &&
               isfinite(mixed[0]) && isfinite(mixed[1]),
               "extreme voices preserve the 0.5 sum");
    }
}

