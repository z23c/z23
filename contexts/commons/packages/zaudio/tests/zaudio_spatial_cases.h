/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: 3D spatial, Doppler, reverb and bus cases for test_zaudio.c. */

#define RATE 48000u

static float tone[RATE];
static float stereo_out[RATE * 2u];
static float bus_memory[ZAUD_MAX_VOICES * 64];
static float room_memory[16384];
static zaud_bus bus;

static const zaud_distance near_model = {1.0f, 100.0f, 1.0f};

static zaud_source tone_source(zaud_vec3 position, zaud_vec3 velocity)
{
    return (zaud_source){.pcm = tone, .frames = RATE, .sample_rate_hz = RATE,
                         .position = position, .velocity = velocity,
                         .distance = near_model, .gain = 0.5f, .loop = true};
}

static void render_one(zaud_vec3 position, zaud_vec3 velocity, size_t frames)
{
    zaud_source s = tone_source(position, velocity);
    expect(zaud_bus_init(&bus, RATE, bus_memory,
                         sizeof bus_memory / sizeof *bus_memory), "bus init");
    expect(zaud_bus_start(&bus, &s) != 0, "bus start");
    expect(zaud_bus_render(&bus, stereo_out, frames), "bus render");
}

static double ear_rms(int ear, size_t frames)
{
    double sum = 0.0;
    for (size_t i = 0; i < frames; i++) {
        double x = stereo_out[2 * i + ear];
        sum += x * x;
    }
    return sqrt(sum / (double)frames);
}

static size_t first_arrival(int ear, size_t frames)
{
    for (size_t i = 0; i < frames; i++) {
        if (fabsf(stereo_out[2 * i + ear]) > 1.0e-5f)
            return i;
    }
    return frames;
}

static void test_cues(void)
{
    zaud_listener l = {.forward = {0, 0, -1}, .up = {0, 1, 0}};
    zaud_spatial c;
    expect(zaud_spatialize(&l, (zaud_vec3){5, 0, 0}, &near_model, RATE, &c),
           "right cue");
    expect(c.azimuth > 1.56f && c.azimuth < 1.58f, "right azimuth");
    expect(c.itd_seconds > 0.00064f && c.itd_seconds < 0.00067f,
           "maximum interaural delay");
    expect(c.gain_right > c.gain_left && c.alpha_left < c.alpha_right,
           "far ear is quieter and darker");
    expect(fabsf(c.gain_right - 0.2f) < 1.0e-6f, "inverse distance gain");
    expect(zaud_spatialize(&l, (zaud_vec3){0, 3, -3}, &near_model, RATE, &c),
           "elevated cue");
    expect(c.elevation > 0.78f && c.elevation < 0.79f &&
           c.itd_seconds == 0.0f, "median-plane elevation");
    expect(zaud_spatialize(&l, (zaud_vec3){0, 0, -1000}, &near_model, RATE,
                           &c) &&
           fabsf(c.gain_left - 0.01f) < 1.0e-6f, "distance clamps at max");
}

static void test_right_ear_leads(void)
{
    for (size_t i = 0; i < RATE; i++)
        tone[i] = 0.5f;
    render_one((zaud_vec3){2, 0, 0}, (zaud_vec3){0, 0, 0}, 4800);
    size_t left = first_arrival(0, 4800), right = first_arrival(1, 4800);
    expect(right < left && left - right >= 30 && left - right <= 33,
           "right ear arrives first by the interaural delay");
    expect(ear_rms(1, 4800) > ear_rms(0, 4800), "right ear is louder");
    render_one((zaud_vec3){-2, 0, 0}, (zaud_vec3){0, 0, 0}, 4800);
    expect(first_arrival(0, 4800) < first_arrival(1, 4800) &&
           ear_rms(0, 4800) > ear_rms(1, 4800), "mirrored to the left");
}

/* Frequency from interpolated rising zero crossings of the left ear. */
static double measured_hz(size_t frames)
{
    double first = -1.0, last = 0.0;
    size_t cycles = 0;
    for (size_t i = 1000; i < frames; i++) {
        double a = stereo_out[2 * (i - 1)], b = stereo_out[2 * i];
        if (!(a < 0.0 && b >= 0.0))
            continue;
        double at = (double)(i - 1) + a / (a - b);
        if (first < 0.0)
            first = at;
        else
            cycles++;
        last = at;
    }
    return cycles ? (double)cycles * RATE / (last - first) : 0.0;
}

static void test_doppler(void)
{
    zaud_vec3 zero = {0, 0, 0}, ahead = {0, 0, -100};
    float ratio = 0.0f;
    expect(zaudio_gen_sine(tone, RATE, RATE, 440.0f, 0.5f), "440 Hz tone");
    render_one(ahead, (zaud_vec3){0, 0, 100}, RATE);
    double up = measured_hz(RATE), want = 440.0 * 343.0 / 243.0;
    expect(fabs(up - want) < want * 0.01, "approaching pitch rises exactly");
    render_one(ahead, (zaud_vec3){0, 0, -100}, RATE);
    double down = measured_hz(RATE), low = 440.0 * 343.0 / 443.0;
    expect(fabs(down - low) < low * 0.01, "receding pitch falls");
    expect(zaud_doppler_ratio(zero, (zaud_vec3){0, 0, -34.3f}, ahead, zero,
                              &ratio) && fabsf(ratio - 1.1f) < 1.0e-5f,
           "moving listener");
    expect(zaud_doppler_ratio(zero, zero, ahead, (zaud_vec3){0, 0, 343},
                              &ratio) && ratio == 4.0f, "Mach 1 clamps high");
    expect(zaud_doppler_ratio(zero, zero, ahead, (zaud_vec3){0, 0, 900},
                              &ratio) && ratio == 4.0f, "supersonic clamps");
    expect(zaud_doppler_ratio(zero, (zaud_vec3){0, 0, 500}, ahead, zero,
                              &ratio) && ratio == 0.25f, "fleeing clamps low");
    expect(zaud_doppler_ratio(zero, zero, zero, ahead, &ratio) &&
           ratio == 1.0f, "coincident positions");
}

static void test_resampler(void)
{
    static const float ramp[4] = {0.0f, 0.25f, 0.5f, 0.75f};
    float out[8];
    double phase = 0.0;
    expect(zaud_sample_cubic(ramp, 4, 1.5, false) == 0.375f,
           "cubic keeps a ramp linear");
    expect(zaud_resample(ramp, 4, &phase, 1.0, false, out, 8) == 4 &&
           out[3] == 0.75f && out[4] == 0.0f, "one-shot ends and zero fills");
    phase = 0.0;
    expect(zaud_resample(ramp, 4, &phase, 2.0, true, out, 8) == 8 &&
           out[2] == out[0], "loop wraps");
    expect(zaud_resample(ramp, 4, &phase, NAN, true, out, 8) == 0 &&
           zaud_resample(ramp, 4, &phase, 0.0, true, out, 8) == 0,
           "bad step rejected");
}

static void test_reverb(zaud_room room)
{
    static float in[RATE], out[RATE];
    zaud_reverb rv;
    size_t need = zaud_reverb_size(room, RATE);
    size_t cap = sizeof room_memory / sizeof *room_memory;
    expect(need && need <= cap, "preset storage");
    expect(!zaud_reverb_init(&rv, room, RATE, room_memory, need - 1),
           "short reverb buffer rejected");
    expect(zaud_reverb_init(&rv, room, RATE, room_memory, need), "reverb init");
    for (int i = 0; i < ZAUD_COMBS; i++)
        expect(fabsf(rv.comb[i].feedback) < 0.98f, "stable comb feedback");
    memset(in, 0, sizeof in);
    in[0] = 1.0f;
    expect(zaud_reverb_process(&rv, in, out, RATE), "impulse response");
    double energy[10] = {0};
    for (size_t i = 0; i < RATE; i++) {
        expect(isfinite(out[i]) && fabsf(out[i]) <= 1.0f, "bounded tail");
        energy[i / 4800] += (double)out[i] * out[i];
    }
    for (int i = 1; i < 10; i++)
        expect(energy[i] <= energy[i - 1], "tail energy decays");
    expect(energy[0] > 0.0 && energy[9] < energy[0] * 0.05, "finite RT60");
    in[0] = INFINITY;
    expect(!zaud_reverb_process(&rv, in, out, RATE), "Inf block rejected");
}

static void test_bus_limits(void)
{
    zaud_source s = tone_source((zaud_vec3){0, 0, -1}, (zaud_vec3){0, 0, 0});
    zaud_reverb rv;
    size_t cap = sizeof bus_memory / sizeof *bus_memory;
    size_t ring = zaud_itd_ring_size(RATE);
    s.gain = 16.0f;
    expect(zaud_reverb_init(&rv, ZAUD_ROOM_HANGAR, RATE, room_memory, 16384),
           "hangar");
    expect(zaud_bus_init(&bus, RATE, bus_memory, cap) &&
           zaud_bus_set_reverb(&bus, &rv, 1.0f), "bus with reverb");
    for (int i = 0; i < ZAUD_MAX_VOICES; i++)
        expect(zaud_bus_start(&bus, &s) != 0, "32 voices");
    expect(zaud_bus_start(&bus, &s) == 0, "33rd voice rejected");
    expect(zaud_bus_render(&bus, stereo_out, 4800), "full render");
    for (size_t i = 0; i < 9600; i++)
        expect(fabsf(stereo_out[i]) <= 1.0f, "limiter bound");
    s.loop = false;
    s.frames = 100;
    expect(zaud_bus_init(&bus, RATE, bus_memory, cap), "reinit");
    uint32_t one = zaud_bus_start(&bus, &s);
    expect(zaud_bus_active(&bus, one) && zaud_bus_render(&bus, stereo_out, 400)
           && !zaud_bus_active(&bus, one) && !zaud_bus_stop(&bus, one),
           "one-shot drains and retires its handle");
    expect(!zaud_bus_init(&bus, RATE, bus_memory, ZAUD_MAX_VOICES * ring - 1),
           "short delay buffer rejected");
    expect(!zaud_bus_init(&bus, 0, bus_memory, cap), "zero rate rejected");
    expect(zaud_bus_start(&bus, &s) == 0 &&
           !zaud_bus_render(&bus, stereo_out, 1), "failed bus stays closed");
}

static void test_fail_closed(void)
{
    zaud_source s = tone_source((zaud_vec3){0, 0, -1}, (zaud_vec3){0, 0, 0});
    zaud_listener l = {.forward = {0, 0, -1}, .up = {0, 1, 0}};
    zaud_spatial c;
    float ratio;
    expect(zaud_bus_init(&bus, RATE, bus_memory,
                         sizeof bus_memory / sizeof *bus_memory), "init");
    uint32_t v = zaud_bus_start(&bus, &s);
    expect(!zaud_bus_move(&bus, v, (zaud_vec3){NAN, 0, 0}, s.velocity) &&
           !zaud_bus_move(&bus, v, s.position, (zaud_vec3){0, INFINITY, 0}),
           "non-finite move rejected");
    s.position.x = INFINITY;
    expect(zaud_bus_start(&bus, &s) == 0, "Inf position rejected");
    s.position.x = 0;
    s.velocity.z = NAN;
    expect(zaud_bus_start(&bus, &s) == 0, "NaN velocity rejected");
    expect(!zaud_doppler_ratio(s.position, s.position, s.position, s.velocity,
                               &ratio), "NaN Doppler rejected");
    l.up = l.forward;
    expect(!zaud_bus_set_listener(&bus, &l), "degenerate listener rejected");
    l.up = (zaud_vec3){0, 1, 0};
    expect(!zaud_spatialize(&l, l.position, &near_model, 0, &c) &&
           zaud_itd_ring_size(0) == 0 &&
           zaud_reverb_size(ZAUD_ROOM_HANGAR, 0) == 0, "zero rate");
}

static void test_digest(void)
{
    zaud_vec3 where = {3, 1, -2}, speed = {-20, 0, 5};
    expect(zaudio_gen_sine(tone, RATE, RATE, 440.0f, 0.5f), "tone");
    render_one(where, speed, 4800);
    uint64_t first = zaud_digest(stereo_out, 9600);
    render_one(where, speed, 4800);
    expect(first == zaud_digest(stereo_out, 9600), "replay digest");
    stereo_out[9599] = -stereo_out[9599] + 0.5f;
    expect(first != zaud_digest(stereo_out, 9600), "digest sees one sample");
}

static void test_extreme_coordinates(void)
{
    zaud_listener l = {.position = {-FLT_MAX, -FLT_MAX, -FLT_MAX},
                       .forward = {0, 0, -1}, .up = {0, 1, 0}};
    zaud_vec3 far = {FLT_MAX, FLT_MAX, FLT_MAX};
    zaud_spatial c = {.distance = -1.0f};
    expect(!zaud_spatialize(&l, far, &near_model, RATE, &c) &&
           c.distance == -1.0f, "opposite FLT_MAX corners rejected");
    l.position = (zaud_vec3){-FLT_MAX, 0, 0};
    expect(!zaud_spatialize(&l, (zaud_vec3){FLT_MAX, 0, 0}, &near_model, RATE,
                            &c) && c.distance == -1.0f,
           "opposite FLT_MAX axis rejected");
    l.position = (zaud_vec3){0, 0, 0};
    expect(zaud_spatialize(&l, (zaud_vec3){FLT_MAX, 0, 0}, &near_model, RATE,
                           &c) && c.distance == FLT_MAX,
           "largest representable distance stays finite");
}

static void test_extreme_pcm(void)
{
    static const float peak[4] = {-FLT_MAX, FLT_MAX, FLT_MAX, -FLT_MAX};
    float out[2] = {7.0f, 7.0f};
    double phase = 1.0;
    expect(zaud_sample_cubic(peak, 4, 1.0, false) == FLT_MAX,
           "extreme sample reads exactly");
    expect(zaud_sample_cubic(peak, 4, 1.5, false) == 0.0f,
           "cubic overshoot past float range fails closed");
    expect(zaud_resample(peak, 4, &phase, 0.5, false, out, 2) == 0 &&
           phase == 1.0 && out[0] == 7.0f && out[1] == 7.0f,
           "overflowing block writes nothing");
}

static void test_non_finite_pcm(void)
{
    const float bad[2] = {NAN, INFINITY};
    for (int k = 0; k < 2; k++) {
        float pcm[8] = {0};
        float out[8] = {7.0f, 7.0f, 7.0f, 7.0f, 7.0f, 7.0f, 7.0f, 7.0f};
        double phase = 0.0;
        pcm[6] = bad[k];
        expect(zaud_sample_cubic(pcm, 8, 5.0, false) == 0.0f,
               "non-finite tap reads as silence");
        expect(zaud_resample(pcm, 8, &phase, 1.0, false, out, 8) == 0 &&
               phase == 0.0, "non-finite PCM rejects the block");
        for (size_t i = 0; i < 8; i++)
            expect(out[i] == 7.0f, "rejected block leaves output untouched");
        expect(zaud_resample(pcm, 8, &phase, 1.0, false, out, 3) == 3,
               "unreferenced samples do not reject");
    }
}

static void test_spatial_engine(void)
{
    test_cues();
    test_right_ear_leads();
    test_doppler();
    test_resampler();
    for (int room = 0; room < ZAUD_ROOM_COUNT; room++)
        test_reverb((zaud_room)room);
    test_bus_limits();
    test_fail_closed();
    test_extreme_coordinates();
    test_extreme_pcm();
    test_non_finite_pcm();
    test_digest();
}
