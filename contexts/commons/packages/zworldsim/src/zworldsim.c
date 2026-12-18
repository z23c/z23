/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <zworldsim/zworldsim.h>
#include <zaudio/zaudio.h>
#include <math.h>
#include <string.h>
#include <time.h>

typedef zphysics_body Body;
typedef zphysics_vec3 Vec;
static_assert(sizeof(double) == 8 && sizeof(float) == 4);
static const uint64_t basis = UINT64_C(14695981039346656037);
static const zphysics_settings settings = {
    .dt = 1.0 / ZWS_HZ, .gravity = {0, -9.81, 0},
    .damping = .35, .baumgarte = 1, .iterations = 4
};
static const char *const names[] = {
    "player", "vehicle", "crate-a", "crate-b", "ground", "east", "west"
};
static const Vec spawn[] = {
    {0, 1, 3}, {-4, .5, 0}, {2, 4, -2}, {-2, 7, -4},
    {0, -1, 0}, {7, 6, 0}, {-7, 6, 0}
};

static uint64_t feed(uint64_t hash, uint64_t bits, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; ++i) {
        hash ^= bits & 255;
        hash *= UINT64_C(1099511628211);
        bits >>= 8;
    }
    return hash;
}

static Body make_body(unsigned i)
{
    Body b = {.position = spawn[i], .shape = ZPHYSICS_AABB,
              .half_extents = {.5, .5, .5}, .restitution = .35};
    if (i >= ZWS_GROUND) {
        b.half_extents = i == ZWS_GROUND ? (Vec){8,1,6} : (Vec){1,6,6};
        return b;
    }
    b.motion = ZPHYSICS_DYNAMIC;
    b.inv_mass = i == ZWS_VEHICLE ? .25 : 1;
    if (i == ZWS_PLAYER)
        b.half_extents.y = 1;
    if (i == ZWS_VEHICLE)
        b.velocity.x = 12;
    return b;
}

static bool sync_scene(zws_world *w)
{
    for (unsigned i = 0; i < ZWS_COUNT; ++i) {
        Vec p = w->bodies[i].position, h = w->bodies[i].half_extents;
        float pos[] = {(float)p.x, (float)p.y, (float)p.z};
        float scale[] = {(float)(2*h.x), (float)(2*h.y), (float)(2*h.z)};
        if (!zscene_node_set_local_trs(&w->scene, w->nodes[i], pos,
                                       (float[]){0,0,0,1}, scale))
            return false;
    }
    return zscene_update_world_transforms(&w->scene);
}

static bool setup(zws_world *w)
{
    if (!zscene_init(&w->scene, w->storage, sizeof w->storage, ZWS_COUNT+1, 0, 0))
        return false;
    w->root = zscene_node_create(&w->scene, "world", ZSCENE_NODE_NULL);
    if (!w->root)
        return false;
    for (unsigned i = 0; i < ZWS_COUNT; ++i) {
        w->nodes[i] = zscene_node_create(&w->scene, names[i], w->root);
        if (!w->nodes[i])
            return false;
        w->bodies[i] = make_body(i);
    }
    w->audio_digest = basis;
    return sync_scene(w);
}

bool zws_world_init(zws_world *w)
{
    if (!w)
        return false;
    memset(w, 0, sizeof *w);
    if (setup(w))
        return true;
    memset(w, 0, sizeof *w);
    return false;
}

/* Separate Z lanes and speed limits make each barrier thicker than a
 * full tick of travel. Reject even an endpoint beyond its inner face. */
static bool in_lane(const Body *b, unsigned i)
{
    Vec p = b->position, v = b->velocity;
    return fabs(p.x) <= 5.5 + 1e-10 && p.y >= b->half_extents.y - 1e-10
        && p.y <= 10 && p.z == spawn[i].z && fabs(v.x) <= 20
        && fabs(v.y) <= 20 && v.z == 0;
}

static bool same_vec(Vec a, Vec b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static bool body_valid(const Body *b, unsigned i)
{
    Body expected = make_body(i);
    if (b->motion != expected.motion || b->shape != expected.shape
        || b->inv_mass != expected.inv_mass || b->sleeping
        || b->friction != 0 || b->restitution != expected.restitution
        || !same_vec(b->half_extents, expected.half_extents))
        return false;
    if (i < ZWS_GROUND)
        return in_lane(b, i);
    return same_vec(b->position, expected.position)
        && same_vec(b->velocity, expected.velocity);
}

static bool valid(const zws_world *w)
{
    if (!w || w->scene.storage != w->storage ||
        zscene_node_count(&w->scene) != ZWS_COUNT+1)
        return false;
    for (unsigned i = 0; i < ZWS_COUNT; ++i)
        if (!body_valid(&w->bodies[i], i))
            return false;
    return true;
}

enum { CHECK = 4 + 6 * ZWS_GROUND };

static uint64_t checksum(const zws_snapshot *s)
{
    uint64_t hash = basis;
    for (unsigned i = 0; i < CHECK; ++i)
        hash = feed(hash, s->words[i], 8);
    return hash;
}

bool zws_snapshot_save(const zws_world *w, zws_snapshot *s)
{
    if (!s)
        return false;
    memset(s, 0, sizeof *s);
    if (!valid(w))
        return false;
    s->words[0] = w->tick;
    s->words[1] = w->audio_digest;
    s->words[2] = w->ground_hits;
    s->words[3] = w->building_hits;
    for (unsigned i = 0; i < ZWS_GROUND; ++i) {
        Vec p = w->bodies[i].position, v = w->bodies[i].velocity;
        double values[] = {p.x,p.y,p.z,v.x,v.y,v.z};
        memcpy(s->words + 4 + 6*i, values, sizeof values);
    }
    s->words[CHECK] = checksum(s);
    return true;
}

bool zws_snapshot_restore(zws_world *w, const zws_snapshot *s)
{
    if (!w)
        return false;
    memset(w, 0, sizeof *w);
    if (!s || checksum(s) != s->words[CHECK] || !zws_world_init(w))
        return false;
    w->tick = s->words[0];
    w->audio_digest = s->words[1];
    w->ground_hits = s->words[2];
    w->building_hits = s->words[3];
    for (unsigned i = 0; i < ZWS_GROUND; ++i) {
        double d[6];
        memcpy(d, s->words + 4 + 6*i, sizeof d);
        w->bodies[i].position = (Vec){d[0],d[1],d[2]};
        w->bodies[i].velocity = (Vec){d[3],d[4],d[5]};
    }
    if (valid(w) && sync_scene(w))
        return true;
    memset(w, 0, sizeof *w);
    return false;
}

/* Compare the solver result to the same integrator in free flight.
 * With frictionless orthogonal faces the normal components are independent. */
static void impacts(zws_world *w, zws_frame *f, unsigned i, Body free_body)
{
    zphysics_step(&free_body, 1, NULL, 0, settings);
    Vec v = w->bodies[i].velocity, u = free_body.velocity;
    for (unsigned j = ZWS_GROUND; j < ZWS_COUNT; ++j) {
        zphysics_contact c;
        if (!zphysics_collide_pair(&w->bodies[j], &free_body, &c))
            continue;
        double delta = (v.x-u.x)*c.normal.x + (v.y-u.y)*c.normal.y;
        if (delta <= .5)
            continue; /* Ignore gravity-supported resting contacts. */
        f->contacts[f->count++] = (zws_contact){i,j,delta/free_body.inv_mass};
        if (j == ZWS_GROUND)
            ++w->ground_hits;
        else
            ++w->building_hits;
    }
}

static bool position(const zws_world *w, unsigned i, float p[3])
{
    float q[4], scale[3];
    return zscene_node_get_world_trs(&w->scene, w->nodes[i], p, q, scale);
}

static bool play(const zws_world *w, zaudio_mixer *m, zaudio_clip_t clip,
                 unsigned i, float gain)
{
    float p[3];
    zaudio_voice_t voice = zaudio_play(m, clip, gain, 1, false);
    return voice && position(w, i, p)
        && zaudio_voice_set_spatial(m, voice, p[0], p[1], p[2], 1, 24);
}

static bool mix(zws_world *w, zws_frame *f)
{
    zaudio_mixer m;
    float engine[ZWS_FRAMES], hit[ZWS_FRAMES], p[3];
    const unsigned rate = ZWS_FRAMES * ZWS_HZ;
    if (!zaudio_mixer_init(&m, rate) || !position(w, ZWS_PLAYER, p)
        || !zaudio_listener_set(&m, p, (float[]){0,0,-1}, (float[]){1,0,0})
        || !zaudio_gen_sine(engine, ZWS_FRAMES, rate, 120, .25f)
        || !zaudio_gen_noise_seeded(hit, ZWS_FRAMES, .8f, 357))
        return false;
    for (unsigned i = 0; i < ZWS_FRAMES; ++i)
        hit[i] *= 1 - (float)i/ZWS_FRAMES;
    zaudio_clip_t hum = zaudio_add_clip(&m, engine, ZWS_FRAMES, 1, rate);
    zaudio_clip_t bang = zaudio_add_clip(&m, hit, ZWS_FRAMES, 1, rate);
    float speed = (float)fabs(w->bodies[ZWS_VEHICLE].velocity.x);
    if (!play(w, &m, hum, ZWS_VEHICLE, .1f + speed/20))
        return false;
    for (unsigned i = 0; i < f->count; ++i) {
        zws_contact c = f->contacts[i];
        if (!play(w, &m, bang, c.body, (float)fmin(1, c.impulse/10)))
            return false;
    }
    return zaudio_mix_stereo(&m, f->stereo, ZWS_FRAMES);
}

static bool advance(zws_world *w, zws_frame *f)
{
    Body before[ZWS_GROUND];
    memcpy(before, w->bodies, sizeof before);
    zphysics_step(w->bodies, ZWS_COUNT, NULL, 0, settings);
    if (!valid(w) || !sync_scene(w))
        return false;
    for (unsigned i = 0; i < ZWS_GROUND; ++i)
        impacts(w, f, i, before[i]);
    if (!mix(w, f))
        return false;
    for (unsigned i = 0; i < 2*ZWS_FRAMES; ++i) {
        uint32_t bits;
        if (!isfinite(f->stereo[i]))
            return false;
        memcpy(&bits, &f->stereo[i], sizeof bits);
        w->audio_digest = feed(w->audio_digest, bits, 4);
    }
    ++w->tick;
    return true;
}

bool zws_world_step(zws_world *w, zws_frame *f)
{
    if (f)
        memset(f, 0, sizeof *f);
    if (f && valid(w) && w->tick < UINT64_MAX && advance(w, f))
        return true;
    if (w)
        memset(w, 0, sizeof *w);
    if (f)
        memset(f, 0, sizeof *f);
    return false;
}

static double energy(const zws_world *w)
{
    double total = 0;
    for (unsigned i = 0; i < ZWS_GROUND; ++i) {
        const Body *b = &w->bodies[i];
        Vec v = b->velocity;
        double height = b->position.y - b->half_extents.y;
        total += (.5*(v.x*v.x + v.y*v.y) + 9.81*height)/b->inv_mass;
    }
    return total;
}

static bool timed_tick(zws_world *w, zws_report *r)
{
    struct timespec a, b;
    zws_frame f;
    if (!timespec_get(&a, TIME_UTC) || !zws_world_step(w, &f)
        || !timespec_get(&b, TIME_UTC))
        return false;
    double dt = ((double)b.tv_sec - (double)a.tv_sec) + (b.tv_nsec-a.tv_nsec)*1e-9;
    r->worst_seconds = fmax(r->worst_seconds, dt);
    r->final_energy = energy(w);
    return dt >= 0 && dt <= settings.dt && r->final_energy <= r->initial_energy
        && (!f.count || fabsf(f.stereo[0]) + fabsf(f.stereo[1]) > 0);
}

bool zws_qualify_60hz(zws_report *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    zws_world w;
    zws_snapshot s;
    if (!zws_world_init(&w))
        return false;
    zws_report r = {.initial_energy = energy(&w)};
    for (unsigned i = 0; i < ZWS_TICKS; ++i)
        if (!timed_tick(&w, &r))
            return false;
    if (!w.ground_hits || !w.building_hits || r.final_energy >= r.initial_energy
        || !zws_snapshot_save(&w, &s))
        return false;
    r.ticks = w.tick;
    r.ground_hits = w.ground_hits;
    r.building_hits = w.building_hits;
    r.audio_digest = w.audio_digest;
    r.digest = s.words[CHECK];
    *out = r;
    return true;
}
