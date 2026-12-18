/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/openworld_redshift.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    AUDIO_RATE = 48000,
    SAMPLES_PER_TICK = AUDIO_RATE / RS_SIM_HZ,
    TICKS_PER_FRAME = RS_SIM_HZ / RS_RENDER_FPS,
    ARCH_HISTORY = 3072,
    RING_SAMPLES = AUDIO_RATE * 18 / 100,
};
static const double tau = 6.2831853071795864769;
static const double peak_limit = .8413951416451951; /* -1.5 dBFS */

struct audio_mix {
    float (*samples)[2];
    int frames;
    uint32_t seed;
};

struct stereo {
    double left;
    double right;
};

struct wav_loop {
    float *pcm;
    int frames;
    int crossfade;
    double position;
    double rate;
};

struct recordings {
    struct wav_loop engine;
    struct wav_loop wind;
    struct wav_loop train;
};

static double clamp(double x, double lo, double hi)
{
    return fmin(hi, fmax(lo, x));
}

static double lerp(double a, double b, double x)
{
    return a + (b - a) * x;
}

static double smooth(double x)
{
    return x * x * (3 - 2 * x);
}

static double ramp(double t, double from, double to)
{
    return smooth(clamp((t - from) / (to - from), 0, 1));
}

static double pulse(double t, double a, double b, double c, double d)
{
    return ramp(t, a, b) * (1 - ramp(t, c, d));
}

static double wave(double phase)
{
    return sin(tau * phase);
}

static double noise(struct audio_mix *mix)
{
    mix->seed = mix->seed * UINT32_C(1664525) + UINT32_C(1013904223);
    return (double)mix->seed / 2147483648.0 - 1.0;
}

static double lowpass(double *state, double sample, double coefficient)
{
    *state += coefficient * (sample - *state);
    return *state;
}

static struct wav_loop load_loop(const char *name)
{
    struct wav_loop loop = {0};
    int rate = 0;
    if (!rs_vault_load_wav_pcm("redshift-audio-v2", name, &loop.pcm, &loop.frames, &rate) ||
        !loop.pcm || loop.frames < 8 || rate <= 0) {
        free(loop.pcm);
        return (struct wav_loop){0};
    }
    /* Overlap up to 40 ms. The first sample after wrapping continues the head
     * of the recording at the point where the overlap finished. */
    loop.crossfade = (int)clamp(rate * .040, 2, loop.frames / 4);
    loop.position = loop.crossfade;
    loop.rate = (double)rate / AUDIO_RATE;
    return loop;
}

static struct recordings load_recordings(void)
{
    struct recordings clips;
    clips.engine = load_loop("engine_loop.wav");
    clips.wind = load_loop("wind_loop.wav");
    clips.train = load_loop("train_loop.wav");
    return clips;
}

static struct stereo read_pcm(const struct wav_loop *loop, double position)
{
    size_t frame = (size_t)position;
    size_t next = frame + (frame + 1 < (size_t)loop->frames);
    double x = position - (double)frame;
    return (struct stereo){
        lerp((double)loop->pcm[2 * frame], (double)loop->pcm[2 * next], x),
        lerp((double)loop->pcm[2 * frame + 1], (double)loop->pcm[2 * next + 1], x),
    };
}

static struct stereo play_loop(struct wav_loop *loop, double pitch)
{
    struct stereo sample = read_pcm(loop, loop->position);
    double overlap = loop->position - (loop->frames - loop->crossfade);
    if (overlap > 0) {
        struct stereo head = read_pcm(loop, overlap);
        double envelope = smooth(overlap / loop->crossfade);
        sample.left = lerp(sample.left, head.left, envelope);
        sample.right = lerp(sample.right, head.right, envelope);
    }
    loop->position += loop->rate * pitch;
    if (loop->position >= loop->frames)
        loop->position = loop->crossfade +
            fmod(loop->position - loop->frames, loop->frames - loop->crossfade);
    return sample;
}

struct sound_source {
    double distance;
    double pan;
    double gain;
};

struct audio_scene {
    double time;
    double speed;
    double throttle;
    double density;
    double dive;
    double cockpit;
    double arch;
    double boost;
    double prop_turns;
    struct sound_source rival;
    struct sound_source crossing;
    struct sound_source train;
};

static struct sound_source position_source(struct rs_vec3 point, struct rs_vec3 ear,
                                           struct rs_vec3 right, double reach, double level)
{
    struct rs_vec3 offset = rs_v3_sub(point, ear);
    double distance = (double)rs_v3_len(offset);
    double range = distance / reach;
    return (struct sound_source){
        .distance = distance,
        .pan = clamp((double)rs_v3_dot(right, offset) / (distance + 3), -.94, .94),
        .gain = level / (1 + range * range),
    };
}

static double audio_frame_flight(struct rs_session *view, const struct rs_session *s,
                                 const struct rs_audio_frame *frames, int tick)
{
    view->tick = tick + (frames ? RS_GAMEPLAY_START : 0);
    if (!frames) {
        view->pilot = s->path[tick];
        if (s->manual) return (double)s->cmd_power;
        return (double)rs_sim_pilot_program((float)tick / RS_SIM_HZ, s->duration_secs).power;
    }
    int frame = tick / TICKS_PER_FRAME;
    float fraction = (float)(tick % TICKS_PER_FRAME) / TICKS_PER_FRAME;
    view->cam_mode = frames[frame].camera;
    view->pilot = frames[frame].flight;
    if (fraction == 0) return (double)frames[frame].throttle;
    view->prev_pilot = view->pilot;
    view->pilot = frames[frame + 1].flight;
    view->pilot = rs_sim_interp_pilot(view, fraction);
    return lerp((double)frames[frame].throttle, (double)frames[frame + 1].throttle, (double)fraction);
}

static double arch_reflection(const struct rs_session *s, struct rs_vec3 pilot)
{
    struct rs_vec3 offset = rs_v3_sub(pilot, s->viaduct.o);
    double along = fabs((double)rs_v3_dot(offset, s->viaduct.z));
    double span = fabs((double)rs_v3_dot(offset, s->viaduct.x));
    return (1 - ramp(along, 4, 25)) * (1 - ramp(span, 8, 17)) *
           pulse((double)pilot.y, 1, 5, 21, 27);
}

static double scripted_prop_turns(double t, double throttle, bool manual)
{
    /* Continuous form of the simulation's wrapped cinematic prop angle. */
    if (manual) return t * (10 + 5.78 * throttle);
    return 15.78 * t + .33 * sin(2.16 * t);
}

static struct audio_scene sample_scene(const struct rs_session *s, struct rs_session *view,
                                       const struct rs_audio_frame *frames, int tick)
{
    double throttle = audio_frame_flight(view, s, frames, tick);
    const struct rs_audio_frame *frame = frames ? &frames[tick / TICKS_PER_FRAME] : NULL;
    double t = (double)view->tick / RS_SIM_HZ;
    struct rs_camera_state camera = {0};
    rs_director_eval_camera(view, 1, &camera);
    struct rs_vec3 right = rs_v3_norm(rs_v3_cross(rs_v3_sub(camera.target, camera.eye), camera.up));
    struct rs_vec3 pilot = view->pilot.pos;
    struct rs_vec3 ear = s->manual ? pilot : camera.eye;
    double era = s->manual ? 1 : 1 - ramp(t, s->duration_secs - 3.4, s->duration_secs - 2.57);
    double rival_level = .46 * pulse(t, 3, 3.4, 28.3, 30.9) + .34 * ramp(t, 46, 52);
    double pass = t < 20 ? 8.93 : 30.53;
    int direction = t < 20 ? 1 : -1;
    struct rs_vec3 crossing = rs_sim_crossing_basis(view, (float)t, (float)pass, direction).o;
    double crossing_level = .70 * pulse(t - pass, -1.8, -.62, .62, 1.8);
    struct rs_vec3 train = rs_basis_local(s->viaduct, (float)(8 + (t - 15.9) * 16), 39.3f, 0);
    return (struct audio_scene){
        .time = t,
        .speed = clamp((double)view->pilot.speed, 0, 150),
        .throttle = clamp(throttle, 0, 1),
        .density = exp(-clamp((double)pilot.y, 0, 8000) / 8400),
        .dive = clamp(-(double)view->pilot.flight, 0, 1),
        .cockpit = view->cam_mode == RS_CAM_COCKPIT || camera.cockpit,
        .arch = frame && frame->in_arch ? 1 : arch_reflection(s, pilot),
        .boost = clamp(frame ? (double)frame->boost : s->manual && s->boosting, 0, 1),
        .prop_turns = scripted_prop_turns(t, throttle, s->manual),
        .rival = position_source(rs_sim_rival_pos(view, (float)t), ear, right, 28, rival_level * era),
        .crossing = position_source(crossing, ear, right, 30, crossing_level * era),
        .train = position_source(train, ear, right, 75, .85 * pulse(t, 12.5, 14.5, 18, 21)),
    };
}

struct bandpass {
    double b;
    double a1;
    double a2;
    double z1;
    double z2;
};

static struct bandpass make_bandpass(double hz, double q)
{
    double w = tau * hz / AUDIO_RATE;
    double alpha = sin(w) / (2 * q);
    return (struct bandpass){
        .b = alpha / (1 + alpha),
        .a1 = -2 * cos(w) / (1 + alpha),
        .a2 = (1 - alpha) / (1 + alpha),
    };
}

static double band_sample(struct bandpass *band, double input)
{
    double output = band->b * input + band->z1;
    band->z1 = band->z2 - band->a1 * output;
    band->z2 = -band->b * input - band->a2 * output;
    return output;
}

struct radial {
    double crank;
    unsigned stroke;
    double next_fire;
    double pending;
    double pressure;
    double attack;
    double chest;
    double chest_dc;
    struct bandpass manifold;
    struct bandpass valves;
};

static struct radial make_radial(double crank)
{
    return (struct radial){
        .crank = crank,
        .next_fire = crank,
        .manifold = make_bandpass(110, .68),
        .valves = make_bandpass(915, 1.1),
    };
}

static double radial_sample(struct radial *engine, double hz, double power, double n)
{
    /* Firing order is 1-3-5-7-9-2-4-6-8. Each cylinder fires once per
     * two crank revolutions. Perturbations are indexed by firing order. */
    static const double timing[] = {0, .009, -.013, .007, -.004, .014, -.008, .005, -.011};
    static const double strength[] = {1.12, .92, 1.04, .81, 1.16, .96, 1.08, .86, 1.02};
    double advance = hz / AUDIO_RATE;
    double strike = engine->pending;
    engine->pending = 0;
    if (engine->crank + advance > engine->next_fire) {
        unsigned cylinder = engine->stroke % 9;
        double impulse = strength[cylinder] * (.61 + .68 * power) * (1 + .055 * n);
        double fraction = clamp((engine->next_fire - engine->crank) / advance, 0, 1);
        strike += impulse * (1 - fraction);
        engine->pending = impulse * fraction;
        ++engine->stroke;
        engine->next_fire += 2.0 / 9 + timing[engine->stroke % 9] - timing[cylinder];
    }
    engine->crank += advance;
    engine->pressure = .985 * engine->pressure + strike;
    engine->attack = .77 * engine->attack + strike;
    double exhaust = engine->pressure - engine->attack;
    double chest = lowpass(&engine->chest, exhaust, .0084);
    double rumble = chest - lowpass(&engine->chest_dc, exhaust, .0013);
    double manifold = band_sample(&engine->manifold, exhaust + .16 * n * exhaust);
    double tappets = band_sample(&engine->valves, strike + .070 * exhaust * n);
    return .76 * manifold + .68 * rumble + .27 * tappets;
}

struct airflow {
    double low;
    double middle;
    double upper;
};

static double wind_band(struct airflow *air, double n)
{
    double low = lowpass(&air->low, n, .007);
    double middle = lowpass(&air->middle, n, .043);
    double upper = lowpass(&air->upper, n, .15);
    return .77 * (middle - low) + .20 * (upper - middle);
}

struct airframe {
    struct radial radial;
    struct airflow wind[2];
    double wire_phase;
    double cockpit;
    double arch;
    double rpm;
    double speed;
    double power;
    double boost;
    double stone[2];
    float history[ARCH_HISTORY][2];
    int cursor;
};

static struct stereo airframe_sample(struct audio_mix *mix, struct airframe *air,
                                     struct recordings *clips, const struct audio_scene *a,
                                     const struct audio_scene *b, double x, double prop_hz)
{
    double n = noise(mix);
    double power = lowpass(&air->power, lerp(a->throttle, b->throttle, x), .004);
    double boost = lowpass(&air->boost, lerp(a->boost, b->boost, x), .003);
    double speed = lowpass(&air->speed, lerp(a->speed, b->speed, x), .004);
    double rpm = lowpass(&air->rpm, prop_hz, .003);
    double cockpit = lowpass(&air->cockpit, lerp(a->cockpit, b->cockpit, x), .001);
    double prop = wave(2 * air->radial.crank);
    double blade = .5 + .5 * prop;
    double chop = (.42 * prop + .67 * blade * blade * blade - .21) *
                  (.21 + .25 * power) * (.65 + .85 * cockpit + .65 * boost);

    double flow = speed / 65;
    double dive = lerp(a->dive, b->dive, x);
    double slip = flow * flow * lerp(a->density, b->density, x) * (1 + .5 * dive);
    double wire = ramp(speed, 55, 86) * (.30 + .70 * dive) + .52 * boost;
    double wire_hz = lerp(420, 780, clamp((speed - 55) / 65 + .24 * boost, 0, 1));
    air->wire_phase += wire_hz / AUDIO_RATE;
    double rigging = .048 * wire * wave(air->wire_phase);
    double engine = radial_sample(&air->radial, prop_hz, power, n);
    struct stereo wind = {wind_band(&air->wind[0], n), wind_band(&air->wind[1], noise(mix))};
    struct stereo recording = {0};
    if (clips->engine.pcm) {
        double pitch = rpm / 24 * (.85 + .15 * power + .07 * flow + .06 * boost);
        recording = play_loop(&clips->engine, clamp(pitch, .35, 2.4));
        double level = .92 + .66 * power + .22 * boost;
        recording.left *= level;
        recording.right *= level;
        engine *= .27;
    }
    if (clips->wind.pcm) {
        struct stereo loop = play_loop(&clips->wind, clamp(.56 + speed / 141 + .16 * boost, .55, 1.9));
        wind.left = .32 * wind.left + .65 * loop.left;
        wind.right = .32 * wind.right + .65 * loop.right;
    }
    double flow_level = slip * (.57 + .64 * cockpit + .35 * boost);
    double wash = .12 * (1 + cockpit + boost) * blade * blade;
    double center = engine + chop + rigging * (.8 + .2 * n);
    return (struct stereo){
        center + recording.left + (flow_level + wash) * wind.left,
        center + recording.right + (flow_level + wash) * wind.right,
    };
}

static void add_positioned(struct stereo *mix, struct sound_source src, double sample)
{
    double left = .5 * (1 - src.pan);
    double right = .5 * (1 + src.pan);
    mix->left += sample * src.gain * sqrt(left);
    mix->right += sample * src.gain * sqrt(right);
}

static struct sound_source source_at(const struct sound_source *a,
                                     const struct sound_source *b, double x)
{
    return (struct sound_source){
        .distance = lerp(a->distance, b->distance, x),
        .pan = lerp(a->pan, b->pan, x),
        .gain = lerp(a->gain, b->gain, x),
    };
}

static double doppler_target(const struct sound_source *a, const struct sound_source *b)
{
    double radial_velocity = (b->distance - a->distance) * RS_SIM_HZ;
    /* A cut can move the listener across the scene in one tick. */
    if (fabs(radial_velocity) > 200) return 1;
    return 343.0 / (343.0 + radial_velocity);
}

struct pass_audio {
    struct radial engine;
    double doppler;
    double pan;
    double gain;
    double rush;
};

static void passing_aircraft(struct stereo *mix, struct pass_audio *aircraft,
                             struct sound_source src, double shift, double hz, double n)
{
    double doppler = lowpass(&aircraft->doppler, shift, .003);
    src.pan = lowpass(&aircraft->pan, src.pan, .004);
    src.gain = lowpass(&aircraft->gain, src.gain, .004);
    double roar = radial_sample(&aircraft->engine, hz * doppler, .86, n);
    double blade = wave(2 * aircraft->engine.crank);
    double wash = lowpass(&aircraft->rush, n, .045);
    double near = 1 - ramp(src.distance, 8, 100);
    add_positioned(mix, src, .79 * roar + .22 * blade + near * wash * (.55 + .21 * blade));
}

struct steam_audio {
    double time;
    double doppler;
    double pan;
    double gain;
    struct airflow exhaust;
    struct bandpass chest;
};

static void locomotive(struct stereo *mix, struct steam_audio *train, struct wav_loop *loop,
                        struct sound_source src, double shift, double now, double n)
{
    double doppler = lowpass(&train->doppler, shift, .003);
    train->time += doppler / AUDIO_RATE;
    src.pan = lowpass(&train->pan, src.pan, .004);
    src.gain = lowpass(&train->gain, src.gain, .004);
    double wheel = train->time * 1.92;
    double beat = .5 + .5 * wave(4 * wheel + .031 * wave(wheel));
    double chuff = beat * beat * beat * (1 + .24 * wave(wheel));
    double steam = wind_band(&train->exhaust, n);
    double bed = chuff * (1.7 * steam + 1.8 * band_sample(&train->chest, n));
    if (loop->pcm) {
        struct stereo recorded = play_loop(loop, doppler);
        bed = .27 * bed + .65 * (recorded.left + recorded.right);
    }
    double envelope = pulse(now, 14.51, 14.88, 16.52, 17.02);
    double pipe = wave(281 * train->time) + .71 * wave(352 * train->time) +
                  .13 * wave(562 * train->time) + .10 * wave(704 * train->time);
    add_positioned(mix, src, bed + .31 * envelope * (pipe + steam));
}

static void masonry(struct airframe *air, struct stereo *mix, double arch)
{
    double wet = lowpass(&air->arch, arch, .002);
    int pos = air->cursor;
    /* 19/27 ms side walls, 37/49 ms far wall, and a darker diffuse return. */
    int left = (pos + ARCH_HISTORY - 912) % ARCH_HISTORY;
    int right = (pos + ARCH_HISTORY - 1296) % ARCH_HISTORY;
    int far_left = (pos + ARCH_HISTORY - 1776) % ARCH_HISTORY;
    int far_right = (pos + ARCH_HISTORY - 2352) % ARCH_HISTORY;
    double echo_left = .64 * (double)air->history[left][0] + .36 * (double)air->history[far_right][1];
    double echo_right = .64 * (double)air->history[right][1] + .36 * (double)air->history[far_left][0];
    double stone_left = lowpass(&air->stone[0], echo_left, .17);
    double stone_right = lowpass(&air->stone[1], echo_right, .17);
    air->history[pos][0] = (float)(mix->left + .30 * wet * stone_right);
    air->history[pos][1] = (float)(mix->right + .30 * wet * stone_left);
    mix->left += .52 * wet * stone_left;
    mix->right += .52 * wet * stone_right;
    air->cursor = (pos + 1) % ARCH_HISTORY;
}

struct ring_audio {
    int remaining;
    int next_ring;
    bool recorded_events;
    double low;
    double high;
};

static bool ring_intersection(const struct rs_ring *ring, struct rs_vec3 a, struct rs_vec3 b)
{
    if (ring->radius <= 0) return false;
    struct rs_vec3 from = rs_v3_sub(a, ring->pos);
    struct rs_vec3 to = rs_v3_sub(b, ring->pos);
    double before = (double)rs_v3_dot(from, ring->fwd);
    double after = (double)rs_v3_dot(to, ring->fwd);
    if (before >= 0 || after < 0) return false;
    struct rs_vec3 point = rs_v3_mix(from, to, (float)(before / (before - after)));
    return rs_v3_dot(point, point) <= ring->radius * ring->radius;
}

static bool has_ring_events(const struct rs_audio_frame *frames, int duration)
{
    if (!frames) return false;
    for (int i = 0; i <= duration * RS_RENDER_FPS; ++i)
        if (frames[i].ring_passed) return true;
    return false;
}

static bool ring_crossed(struct ring_audio *ring, const struct rs_session *s, int frame,
                         const struct rs_audio_frame *frames)
{
    if (!s->ring_race || frame == 0 || ring->next_ring >= s->ring_count ||
        ring->next_ring >= RS_MAX_RINGS)
        return false;
    if (!ring_intersection(&s->rings[ring->next_ring],
                           frames[frame - 1].flight.pos, frames[frame].flight.pos))
        return false;
    ++ring->next_ring;
    return true;
}

static void ring_events(struct ring_audio *ring, const struct rs_session *s, int tick,
                        const struct rs_audio_frame *frames)
{
    if (!frames || tick % TICKS_PER_FRAME != 0) return;
    int frame = tick / TICKS_PER_FRAME;
    /* New recordings carry the credited event. Older captures have only the flight path. */
    bool passed = ring->recorded_events ? frames[frame].ring_passed :
                  ring_crossed(ring, s, frame, frames);
    if (passed && ring->remaining == 0) ring->remaining = RING_SAMPLES;
}

static void ring_sample(struct stereo *mix, struct ring_audio *ring, double n)
{
    if (ring->remaining == 0) return;
    double t = (double)(RING_SAMPLES - ring->remaining) / AUDIO_RATE;
    double tail = 1 - ramp(t, .032, .18);
    double air = lowpass(&ring->high, n, .18) - lowpass(&ring->low, n, .025);
    double bell = wave(512 * t) + .35 * wave(1089 * t) + .15 * wave(1461 * t);
    double chime = .10 * bell * tail * tail * ramp(t, .010, .023);
    double pass = 1.03 * air * tail * ramp(t, 0, .014);
    double sweep = .21 * (1 - 2 * t / .18);
    mix->left += pass * (1 + sweep) + chime;
    mix->right += pass * (1 - sweep) + chime;
    --ring->remaining;
}

static double interval_prop_hz(const struct rs_audio_frame *frames, int tick,
                               const struct audio_scene *a, const struct audio_scene *b)
{
    if (!frames) return (b->prop_turns - a->prop_turns) * RS_SIM_HZ;
    int i = tick / TICKS_PER_FRAME;
    double delta = (double)frames[i + 1].prop_angle - (double)frames[i].prop_angle;
    if (delta < 0) delta += tau;
    return clamp(delta * RS_RENDER_FPS / tau, 0, RS_RENDER_FPS);
}

struct flight_mix {
    struct airframe player;
    struct pass_audio rival;
    struct pass_audio crossing;
    struct steam_audio train;
    struct ring_audio ring;
};

static void flight_interval(struct audio_mix *mix, struct flight_mix *flight,
                            struct recordings *clips, const struct rs_audio_frame *frames, int tick,
                            const struct audio_scene *a, const struct audio_scene *b)
{
    double rival_shift = doppler_target(&a->rival, &b->rival);
    double crossing_shift = doppler_target(&a->crossing, &b->crossing);
    double train_shift = doppler_target(&a->train, &b->train);
    double prop_hz = interval_prop_hz(frames, tick, a, b);

    for (int j = 0; j < SAMPLES_PER_TICK; ++j) {
        double x = (double)j / SAMPLES_PER_TICK;
        struct stereo bus = airframe_sample(mix, &flight->player, clips, a, b, x, prop_hz);
        double n = noise(mix);
        passing_aircraft(&bus, &flight->rival, source_at(&a->rival, &b->rival, x), rival_shift, 28, n);
        passing_aircraft(&bus, &flight->crossing, source_at(&a->crossing, &b->crossing, x), crossing_shift, 31, n);
        locomotive(&bus, &flight->train, &clips->train, source_at(&a->train, &b->train, x),
                   train_shift, lerp(a->time, b->time, x), n);
        masonry(&flight->player, &bus, lerp(a->arch, b->arch, x));
        ring_sample(&bus, &flight->ring, n);
        int i = tick * SAMPLES_PER_TICK + j;
        mix->samples[i][0] = (float)bus.left;
        mix->samples[i][1] = (float)bus.right;
    }
}

static void flight_sound(struct audio_mix *mix, const struct rs_session *s, struct rs_session *view,
                         int duration, const struct rs_audio_frame *frames, struct recordings *clips)
{
    struct audio_scene a = sample_scene(s, view, frames, 0);
    double crank = frames ? (double)frames[0].prop_angle / tau : a.prop_turns;
    struct flight_mix flight = {
        .player = {
            .radial = make_radial(crank),
            .rpm = frames ? interval_prop_hz(frames, 0, &a, &a) : 15.78,
            .speed = a.speed,
            .power = a.throttle,
            .boost = a.boost,
            .cockpit = a.cockpit,
        },
        .rival = {.engine = make_radial(0), .doppler = 1, .pan = a.rival.pan},
        .crossing = {.engine = make_radial(0), .doppler = 1, .pan = a.crossing.pan},
        .train = {.doppler = 1, .pan = a.train.pan, .chest = make_bandpass(78, .74)},
        .ring = {.recorded_events = has_ring_events(frames, duration)},
    };
    for (int tick = 0; tick < duration * RS_SIM_HZ; ++tick) {
        struct audio_scene b = sample_scene(s, view, frames, tick + 1);
        ring_events(&flight.ring, s, tick, frames);
        flight_interval(mix, &flight, clips, frames, tick, &a, &b);
        a = b;
    }
}

static void rift(struct audio_mix *mix, double at, double direction)
{
    int start = (int)fmax(0, (at - 1.24) * AUDIO_RATE);
    int end = (int)fmin(mix->frames, (at + 2.45) * AUDIO_RATE);
    double low = 0, middle = 0;
    for (int i = start; i < end; ++i) {
        double t = (double)i / AUDIO_RATE - at;
        double n = noise(mix);
        double rumble = lowpass(&low, n, .007);
        double air = lowpass(&middle, n, .085) - rumble;
        double sweep = pulse(t, -1.24, -.32, .19, 1.05) * 1.30 * air;
        double tail = fmax(t, 0);
        double thunder = pulse(t, 0, .028, 1.65, 2.45) *
                         (3.2 * rumble * exp(-2.7 * tail) + 1.35 * air * exp(-7 * tail));
        double pan = direction * (2 * ramp(t, -.70, .45) - 1);
        mix->samples[i][0] += (float)(sweep * (1 - .70 * pan) + thunder);
        mix->samples[i][1] += (float)(sweep * (1 + .70 * pan) + thunder);
    }
}

static double edge_fade(int frame, int total)
{
    return ramp(frame, 0, AUDIO_RATE * .030) *
           ramp(total - 1 - frame, 0, AUDIO_RATE * .095);
}

struct master_gain {
    double dc[2];
    double scale;
};

static struct master_gain master_audio(struct audio_mix *mix)
{
    struct master_gain gain = {0};
    double baseline[2] = {0};
    double weight = 0;
    double peak = 0;
    for (int i = 0; i < mix->frames; ++i) {
        double fade = edge_fade(i, mix->frames);
        weight += fade;
        for (int ch = 0; ch < 2; ++ch) {
            double raw = (double)mix->samples[i][ch];
            double centered = raw - lowpass(&baseline[ch], raw, .002);
            float sample = (float)(peak_limit * tanh(1.55 * centered) * fade);
            gain.dc[ch] += (double)sample;
            peak = fmax(peak, fabs((double)sample));
            mix->samples[i][ch] = sample;
        }
    }
    gain.dc[0] /= weight;
    gain.dc[1] /= weight;
    double corrected_peak = peak + fmax(fabs(gain.dc[0]), fabs(gain.dc[1]));
    double ceiling = (floor(peak_limit * 32767) - 1) / 32767;
    gain.scale = corrected_peak > ceiling ? ceiling / corrected_peak : 1;
    return gain;
}

static void put_le(unsigned char *out, uint32_t value, unsigned bytes)
{
    for (unsigned j = 0; j < bytes; ++j) out[j] = (unsigned char)(value >> (8 * j));
}

static bool write_wav(FILE *out, struct audio_mix *mix)
{
    uint32_t data_bytes = (uint32_t)mix->frames * 4;
    unsigned char header[44] = {0};
    memcpy(header, "RIFF", 4);
    put_le(header + 4, 36 + data_bytes, 4);
    memcpy(header + 8, "WAVEfmt ", 8);
    put_le(header + 16, 16, 4);
    put_le(header + 20, 1, 2);
    put_le(header + 22, 2, 2);
    put_le(header + 24, AUDIO_RATE, 4);
    put_le(header + 28, AUDIO_RATE * 4, 4);
    put_le(header + 32, 4, 2);
    put_le(header + 34, 16, 2);
    memcpy(header + 36, "data", 4);
    put_le(header + 40, data_bytes, 4);
    if (fwrite(header, sizeof header, 1, out) != 1) return false;

    struct master_gain gain = master_audio(mix);
    double error[2] = {0};
    unsigned char block[4096];
    for (int start = 0; start < mix->frames; start += 1024) {
        int frames = mix->frames - start;
        if (frames > 1024) frames = 1024;
        for (int i = 0; i < frames; ++i) {
            double fade = edge_fade(start + i, mix->frames);
            for (int ch = 0; ch < 2; ++ch) {
                double sample = (double)mix->samples[start + i][ch] - gain.dc[ch] * fade;
                double target = sample * gain.scale * 32767 + error[ch];
                long pcm = lround(target);
                error[ch] = target - pcm;
                put_le(block + i * 4 + ch * 2, (uint16_t)pcm, 2);
            }
        }
        if (fwrite(block, 4, (size_t)frames, out) != (size_t)frames) return false;
    }
    return true;
}

static bool render_wav(const struct rs_session *s, const char *wav_path, int duration_secs,
                       const struct rs_audio_frame *frames, struct recordings *clips)
{
    if (!s || !wav_path || !*wav_path || duration_secs <= 0 ||
        duration_secs > RS_EXT_SECS || (!frames && duration_secs > s->duration_secs))
        return false;

    struct audio_mix mix = {.frames = duration_secs * AUDIO_RATE, .seed = 237};
    mix.samples = calloc((size_t)mix.frames, sizeof *mix.samples);
    struct rs_session *view = malloc(sizeof *view);
    if (!mix.samples || !view) {
        free(mix.samples);
        free(view);
        return false;
    }

    *view = *s;
    flight_sound(&mix, s, view, duration_secs, frames, clips);
    if (!s->manual && duration_secs >= 6) {
        rift(&mix, 2.77, 1);
        rift(&mix, duration_secs - 2.57, -1);
    }

    FILE *out = fopen(wav_path, "wb");
    bool ok = out && write_wav(out, &mix);
    if (out && fclose(out) != 0) ok = false;
    free(view);
    free(mix.samples);
    return ok;
}

static void free_recordings(struct recordings *clips)
{
    free(clips->engine.pcm);
    free(clips->wind.pcm);
    free(clips->train.pcm);
}

bool rs_audio_render_wav(const struct rs_session *s, const char *wav_path, int duration_secs)
{
    struct recordings clips = load_recordings();
    bool ok = render_wav(s, wav_path, duration_secs, NULL, &clips);
    free_recordings(&clips);
    return ok;
}

bool rs_audio_render_gameplay(const struct rs_session *s, const char *wav_path,
                              int duration_secs, const struct rs_audio_frame *frames)
{
    struct recordings clips = load_recordings();
    bool ok = s && s->gameplay_demo && frames && render_wav(s, wav_path, duration_secs, frames, &clips);
    free_recordings(&clips);
    return ok;
}
