/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/room.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return false; } \
} while (0)

typedef struct zcontract_vec3d vec;
struct run {
    const struct zcol_aabb *boxes;
    struct zcamrig_config config;
    struct zcamrig_state state;
    struct zcamrig_input in;
    struct zcamrig_pose pose;
    struct zcontract_digest digest;
};
static double dot(vec a, vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static vec cross(vec a, vec b)
{
    return (vec){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static double signed_distance(vec p, struct zcol_aabb b)
{
    double x = fmax((double)b.min.x - p.x, p.x - b.max.x);
    double y = fmax((double)b.min.y - p.y, p.y - b.max.y);
    double z = fmax((double)b.min.z - p.z, p.z - b.max.z);
    return hypot(hypot(fmax(x, 0), fmax(y, 0)), fmax(z, 0))
         + fmin(0, fmax(x, fmax(y, z)));
}

static bool basis(const struct zcamrig_pose *p)
{
    const double tol = 1e-10;
    CHECK(fabs(dot(p->right, p->up)) < tol);
    CHECK(fabs(dot(p->right, p->forward)) < tol);
    CHECK(fabs(dot(p->up, p->forward)) < tol);
    CHECK(fabs(dot(p->right, p->right) - 1) < tol);
    CHECK(fabs(dot(p->up, p->up) - 1) < tol);
    CHECK(fabs(dot(p->forward, p->forward) - 1) < tol);
    CHECK(fabs(dot(cross(p->right, p->up), p->forward) + 1) < tol);
    CHECK(fabs(p->pitch) <= ZCAMRIG_PITCH_LIMIT);
    CHECK(fabs(p->forward.y - sin(p->pitch)) < tol);
    CHECK(zcontract_si_quat_unit(p->orientation));
    return true;
}

static bool view(const struct zcamrig_pose *p)
{
    const vec axes[] = {p->right, p->up, {-p->forward.x, -p->forward.y, -p->forward.z}};
    for (size_t i = 0; i < 3; ++i) {
        const double *row = p->view + 4 * i;
        CHECK(dot((vec){row[0], row[1], row[2]}, axes[i]) > 1 - 1e-10);
        CHECK(fabs(dot((vec){row[0], row[1], row[2]}, p->position) + row[3]) < 1e-10);
    }
    CHECK(p->view[12] == 0 && p->view[13] == 0 && p->view[14] == 0 && p->view[15] == 1);
    struct zcontract_quatd q = p->orientation;
    CHECK(fabs(-2 * (q.x*q.z + q.w*q.y) - p->forward.x) < 1e-10);
    CHECK(fabs(-2 * (q.y*q.z - q.w*q.x) - p->forward.y) < 1e-10);
    CHECK(fabs(2 * (q.x*q.x + q.y*q.y) - 1 - p->forward.z) < 1e-10);
    return true;
}

static void hash_pose(struct run *r)
{
    struct zcamrig_pose p = r->pose;
    const double samples[] = {
        p.position.x, p.position.y, p.position.z, p.forward.x, p.forward.y,
        p.forward.z, p.fov, p.effective_arm, p.obstruction_ratio, p.camera_cut
    };
    for (size_t i = 0; i < sizeof(samples) / sizeof(samples[0]); ++i) {
        uint32_t q = (uint32_t)llround(samples[i] * 1000);
        uint8_t bytes[4] = {(uint8_t)q, (uint8_t)(q >> 8), (uint8_t)(q >> 16), (uint8_t)(q >> 24)};
        zcontract_digest_update(&r->digest, bytes, sizeof(bytes));
    }
}

static bool tick(struct run *r)
{
    CHECK(zcamrig_step(&r->state, &r->config, &r->in, r->boxes, ROOM_COUNT, 1.0/60,
                       &r->pose) == ZCONTRACT_OK);
    CHECK(basis(&r->pose) && view(&r->pose));
    CHECK(r->pose.obstruction_ratio >= 0 && r->pose.obstruction_ratio <= 1);
    for (size_t i = 0; i < ROOM_COUNT; ++i)
        CHECK(signed_distance(r->pose.position, r->boxes[i]) >= r->config.probe_radius - 1e-10);
    hash_pose(r);
    return true;
}

static bool indoor(struct run *r, float x, float z)
{
    r->in = (struct zcamrig_input){.mode = ZCAMRIG_THIRD_PERSON_ORBIT, .eye = {x, 1.65f, z}};
    int blocked = 0;
    for (int i = 0; i <= 360; ++i) {
        r->in.yaw = ROOM_PI * i / 180;
        r->in.pitch = -0.3 + 0.3 * sin(r->in.yaw);
        CHECK(tick(r));
        blocked += r->pose.obstruction_ratio > 0.05;
    }
    CHECK(blocked > 250);
    r->in.yaw = ROOM_PI / 2;
    r->in.pitch = 0;
    r->in.eye.z = z + 9;
    r->in.cut = true;
    CHECK(tick(r));
    CHECK(r->pose.effective_arm > 4);
    r->in.cut = false;
    r->in.eye.z = z + 7;
    CHECK(tick(r)); /* The corridor wall enters the sweep on this frame. */
    CHECK(r->pose.effective_arm < 0.9 && r->pose.obstruction_ratio > 0.7);
    CHECK(!r->pose.camera_cut);
    r->in.eye.z = z + 7.2f;
    CHECK(tick(r));
    for (int i = 0; i < 210; ++i) {
        double before = r->pose.effective_arm;
        r->in.eye.z = z + (float)fmin(12, 7.6 + i * 0.04);
        CHECK(tick(r));
        CHECK(r->pose.effective_arm >= before);
        CHECK(r->pose.effective_arm <= before + r->config.recovery_speed / 60.0 + 1e-12);
        if (i < 40) CHECK(r->pose.effective_arm > before);
    }
    CHECK(r->pose.obstruction_ratio == 0 && r->pose.effective_arm > 4);
    return true;
}

static bool translated_room(struct zcamrig_config config)
{
    const float x = 200, z = -250;
    struct zcol_aabb boxes[ROOM_COUNT];
    memcpy(boxes, room, sizeof(boxes));
    for (size_t i = 0; i < ROOM_COUNT; ++i) {
        boxes[i].min.x += x; boxes[i].max.x += x;
        boxes[i].min.z += z; boxes[i].max.z += z;
    }
    struct run r = {.boxes = boxes, .config = config};
    zcontract_digest_init(&r.digest);
    return indoor(&r, x, z);
}

static bool transition(struct run *r)
{
    double before = r->pose.effective_arm;
    r->in.mode = ZCAMRIG_FIRST_PERSON;
    r->in.pitch = 20;
    CHECK(tick(r));
    CHECK(r->pose.effective_arm > 0 && r->pose.effective_arm < before);
    CHECK(!r->pose.camera_cut);
    for (int i = 0; i < 150; ++i) CHECK(tick(r));
    CHECK(r->pose.effective_arm == 0 && r->pose.position.y == r->in.eye.y);
    CHECK(fabs(r->pose.pitch - ZCAMRIG_PITCH_LIMIT) < 1e-9);
    r->in.pitch = -20;
    r->in.head_bob = 0.04f;
    for (int i = 0; i < 150; ++i) CHECK(tick(r));
    CHECK(fabs(r->pose.pitch + ZCAMRIG_PITCH_LIMIT) < 1e-9);
    CHECK(fabs(r->pose.position.y - r->in.eye.y - r->in.head_bob) < 1e-10);
    r->in.mode = ZCAMRIG_THIRD_PERSON_ORBIT;
    CHECK(tick(r));
    CHECK(r->pose.effective_arm > 0 && r->pose.effective_arm < 0.1 && !r->pose.camera_cut);
    return true;
}

static bool chase_and_cut(struct run *r)
{
    r->in.mode = ZCAMRIG_VEHICLE_CHASE;
    r->in.pitch = 0;
    for (int i = 0; i <= 210; ++i) {
        double fov = r->pose.fov;
        r->in.velocity.z = (float)i / 6;
        r->in.eye.z += r->in.velocity.z / 60;
        CHECK(tick(r));
        CHECK(r->pose.look_ahead.z >= 0 && r->pose.look_ahead.z <= r->config.max_look_ahead + 1e-12);
        if (i > 0) CHECK(r->pose.fov > fov);
    }
    CHECK(r->pose.forward.z > 0.9999 && r->pose.look_ahead.z > 1.99);
    CHECK(r->pose.fov > 1.52 && r->pose.fov < r->config.chase_fov);
    CHECK(r->pose.position.z < r->in.eye.z - r->config.desired_arm);
    r->in.cut = true;
    r->in.eye.z = 90;
    CHECK(tick(r) && r->pose.camera_cut);
    r->in.cut = false;
    CHECK(tick(r) && !r->pose.camera_cut);
    r->in.mode = ZCAMRIG_CINEMATIC_CUT;
    r->in.eye = (struct zcol_vec3){4, 2, 100};
    CHECK(tick(r) && r->pose.camera_cut);
    CHECK(r->pose.position.x == 4 && r->pose.position.y == 2 && r->pose.position.z == 100);
    CHECK(tick(r) && !r->pose.camera_cut);
    return true;
}

static bool rejected(struct run *r, const struct zcamrig_config *c,
                     const struct zcamrig_input *in, const struct zcol_aabb *boxes,
                     size_t count, double dt, enum zcontract_err expected)
{
    unsigned char state[sizeof(r->state)], pose[sizeof(r->pose)];
    memcpy(state, &r->state, sizeof(state));
    memcpy(pose, &r->pose, sizeof(pose));
    CHECK(zcamrig_step(&r->state, c, in, boxes, count, dt, &r->pose) == expected);
    CHECK(!memcmp(state, &r->state, sizeof(state)) && !memcmp(pose, &r->pose, sizeof(pose)));
    return true;
}

static bool invalid_config(struct run *r)
{
    struct zcamrig_config bad[8];
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) bad[i] = r->config;
    bad[0].base_fov = 0;
    bad[1].probe_radius = -1;
    bad[2].desired_arm = NAN;
    bad[3].desired_arm = 0;
    bad[4].min_pitch = 1; bad[4].max_pitch = -1;
    bad[5].chase_fov = r->config.base_fov / 2;
    bad[6].look_ahead_seconds = -0.1f;
    bad[7].shoulder_offset = NAN;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        CHECK(rejected(r, &bad[i], &r->in, NULL, 0, 1, ZCONTRACT_INVALID_ARG));
    struct zcamrig_config huge = r->config;
    huge.desired_arm = huge.shoulder_offset = FLT_MAX;
    const struct zcamrig_input orbit = {.mode = ZCAMRIG_THIRD_PERSON_ORBIT,
                                      .eye = {0, 2, 9}, .cut = true};
    CHECK(rejected(r, &huge, &orbit, room, ROOM_COUNT, 1, ZCONTRACT_OVERFLOW));
    return true;
}

static bool invalid_inputs(struct run *r)
{
    CHECK(invalid_config(r));
    CHECK(rejected(r, NULL, &r->in, NULL, 0, 1, ZCONTRACT_INVALID_ARG));
    CHECK(rejected(r, &r->config, NULL, NULL, 0, 1, ZCONTRACT_INVALID_ARG));
    CHECK(rejected(r, &r->config, &r->in, NULL, 1, 1, ZCONTRACT_INVALID_ARG));
    CHECK(zcamrig_step(NULL, &r->config, &r->in, NULL, 0, 1, &r->pose) == ZCONTRACT_INVALID_ARG);
    CHECK(zcamrig_step(&r->state, &r->config, &r->in, NULL, 0, 1, NULL) == ZCONTRACT_INVALID_ARG);
    const double bad_dt[] = {-1, 0, INFINITY, NAN};
    for (size_t i = 0; i < sizeof(bad_dt) / sizeof(bad_dt[0]); ++i)
        CHECK(rejected(r, &r->config, &r->in, NULL, 0, bad_dt[i], ZCONTRACT_INVALID_ARG));
    const struct zcamrig_input bad[] = {{.eye.x = INFINITY}, {.yaw = NAN},
        {.velocity.x = NAN}, {.head_bob = NAN}, {.mode = ZCAMRIG_CINEMATIC_CUT + 1}};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        CHECK(rejected(r, &r->config, &bad[i], NULL, 0, 1, ZCONTRACT_INVALID_ARG));
    struct zcamrig_input in = r->in;
    in.eye = room[0].min;
    CHECK(rejected(r, &r->config, &in, room, ROOM_COUNT, 1, ZCONTRACT_DENIED));
    const struct zcol_aabb malformed = {{-1, -1, 2}, {1, 1, 2}};
    CHECK(rejected(r, &r->config, &r->in, &malformed, 1, 1, ZCONTRACT_INVALID_ARG));
    return true;
}

static bool frame_rate(const struct zcamrig_config *config, bool moving)
{
    struct zcamrig_pose reference = {0};
    for (int hz = 30; hz <= 120; hz *= 2) {
        struct zcamrig_state state = {0};
        struct zcamrig_pose pose;
        struct zcamrig_input in = {.mode = ZCAMRIG_VEHICLE_CHASE, .eye.y = moving ? 0 : 3,
                                   .velocity.z = moving ? -5 : 0};
        CHECK(zcamrig_step(&state, config, &in, NULL, 0, 1.0/hz, &pose) == ZCONTRACT_OK);
        in.velocity = (struct zcol_vec3){moving ? 0 : 10, 0, -5};
        const int steps = moving ? hz : hz / 2;
        for (int i = 1; i <= steps; ++i) {
            if (moving) in.eye.z = -5.0f * (float)i / (float)hz;
            CHECK(zcamrig_step(&state, config, &in, NULL, 0, 1.0/hz, &pose) == ZCONTRACT_OK);
        }
        if (hz == 30) reference = pose;
        if (moving) {
            CHECK(pose.position.z > in.eye.z + config->desired_arm + 0.9);
            CHECK(fabs(reference.position.z - pose.position.z) < 5e-7);
            continue;
        }
        CHECK(fabs(reference.fov - pose.fov) < 1e-12);
        CHECK(fabs(reference.forward.x - pose.forward.x) < 1e-12);
        CHECK(fabs(reference.position.x - pose.position.x) < 1e-12);
    }
    return true;
}

static bool thin_wall_recovery(const struct zcamrig_config *config)
{
    const struct zcol_aabb wall = {{-1, -1, 2}, {1, 1, 2.001f}};
    const struct zcamrig_input in = {.mode = ZCAMRIG_THIRD_PERSON_ORBIT};
    double reference = 0;
    for (int hz = 30; hz <= 120; hz *= 2) {
        struct zcamrig_state state = {0};
        struct zcamrig_pose pose;
        CHECK(zcamrig_step(&state, config, &in, &wall, 1, 1.0/hz, &pose) == ZCONTRACT_OK);
        CHECK(pose.position.z < 1.83 && pose.position.z > 1.81);
        CHECK(signed_distance(pose.position, wall) >= config->probe_radius);
        for (int i = 0; i < hz; ++i) {
            double before = pose.effective_arm;
            CHECK(zcamrig_step(&state, config, &in, NULL, 0, 1.0/hz, &pose) == ZCONTRACT_OK);
            CHECK(pose.effective_arm > before);
            CHECK(pose.effective_arm - before <= config->recovery_speed / (double)hz + 1e-12);
        }
        if (hz == 30) reference = pose.effective_arm;
        CHECK(fabs(reference - pose.effective_arm) < 1e-12);
    }
    return true;
}

static bool distant_thin_wall(struct zcamrig_config c)
{
    const struct zcol_aabb wall = {{-1, -1, -1}, {0, 1, 1}};
    const struct zcamrig_input in = {.mode = ZCAMRIG_THIRD_PERSON_ORBIT,
                                    .eye.x = 0x1p25f, .yaw = ROOM_PI / 2};
    c.desired_arm = 0x1p26f; c.shoulder_offset = 0;
    struct zcamrig_state state = {0};
    struct zcamrig_pose pose;
    CHECK(zcamrig_step(&state, &c, &in, &wall, 1, 1.0/60, &pose) == ZCONTRACT_OK);
    CHECK(pose.obstruction_ratio > 0.49 && pose.position.x >= c.probe_radius);
    return true;
}

static bool custom_pitch_and_bob(struct zcamrig_config c)
{
    struct zcamrig_state state = {0};
    struct zcamrig_pose pose;
    struct zcamrig_input in = {.pitch = -20, .head_bob = 0.04f};
    c.min_pitch = -0.25; c.max_pitch = 0.5;
    CHECK(zcamrig_step(&state, &c, &in, NULL, 0, 1, &pose) == ZCONTRACT_OK);
    CHECK(pose.pitch == c.min_pitch);
    in.pitch = 20;
    CHECK(zcamrig_step(&state, &c, &in, NULL, 0, 4, &pose) == ZCONTRACT_OK);
    CHECK(pose.pitch == c.max_pitch);
    in.pitch = 0;
    CHECK(zcamrig_step(&state, &c, &in, NULL, 0, 4, &pose) == ZCONTRACT_OK);
    CHECK(pose.position.y == in.head_bob);
    /* Let the arm follow the blend to isolate the bob's vertical motion. */
    c.recovery_rate = c.recovery_speed = 10000;
    in.mode = ZCAMRIG_THIRD_PERSON_ORBIT;
    for (int i = 0; i < 60; ++i) {
        double before = pose.position.y;
        CHECK(zcamrig_step(&state, &c, &in, NULL, 0, 1.0/60, &pose) == ZCONTRACT_OK);
        CHECK(pose.position.y >= 0 && pose.position.y < before && before - pose.position.y < 0.007);
    }
    CHECK(pose.position.y < 0.00001);
    return true;
}

static bool scene_sync(const struct zcamrig_pose *pose)
{
    unsigned char storage[4096];
    struct zscene scene;
    CHECK(zscene_init(&scene, storage, sizeof(storage), 2, 0, 1));
    zscene_node_t root = zscene_node_create(&scene, "camera", ZSCENE_NODE_NULL);
    zscene_node_t child = zscene_node_create(&scene, "child", root);
    CHECK(root && child);
    CHECK(zcamrig_sync_scene(pose, &scene, root) == ZCONTRACT_OK);
    struct zcamrig_pose moved = *pose; moved.position.x += 1;
    CHECK(zcamrig_sync_scene(&moved, &scene, root) == ZCONTRACT_CAPACITY);
    CHECK(zcamrig_sync_scene(pose, &scene, child) == ZCONTRACT_UNSUPPORTED);
    CHECK(zcamrig_sync_scene(pose, &scene, ZSCENE_NODE_NULL) == ZCONTRACT_STALE_HANDLE);
    CHECK(zscene_update_world_transforms(&scene));
    float p[3], q[4], s[3];
    CHECK(zscene_node_get_world_trs(&scene, root, p, q, s));
    CHECK(p[0] == (float)pose->position.x && p[1] == (float)pose->position.y
          && p[2] == (float)pose->position.z && s[0] == 1);
    CHECK(fabs(q[1] - pose->orientation.y) < 1e-6);
    return true;
}

int main(void)
{
    struct run r = {.boxes = room, .config = zcamrig_defaults()};
    zcontract_digest_init(&r.digest);
    if (!indoor(&r, 0, 0) || !translated_room(r.config) || !transition(&r)
        || !chase_and_cut(&r) || !invalid_inputs(&r) || !custom_pitch_and_bob(r.config)
        || !frame_rate(&r.config, false) || !frame_rate(&r.config, true)
        || !thin_wall_recovery(&r.config) || !distant_thin_wall(r.config) || !scene_sync(&r.pose))
        return 1;
    uint64_t digest = zcontract_digest_finish(&r.digest);
    printf("%016" PRIx64 "\n", digest);
    return digest == UINT64_C(0xb9cded73d5b922a3) ? 0 : 1;
}
