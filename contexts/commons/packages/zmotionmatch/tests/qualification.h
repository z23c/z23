/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
static const float test_scales[ZMM_FEATURE_COUNT] = {
    0.35f, 0.35f, 0.35f, 0.35f, 0.35f, 0.35f,
    1.0f, 1.0f, 1.0f, 1.0f, 1.0f, 1.0f,
    0.75f, 0.75f, 0.75f,
    1.0f, 1.0f, 1.5f, 1.0f, 1.0f, 1.5f, 1.0f, 1.0f, 1.5f
};

static const float test_weights[ZMM_FEATURE_COUNT] = {
    2.0f, 2.0f, 2.0f, 2.0f, 2.0f, 2.0f,
    1.5f, 1.5f, 1.5f, 1.5f, 1.5f, 1.5f,
    1.0f, 1.0f, 1.0f,
    1.25f, 1.25f, 1.25f, 1.25f, 1.25f, 1.25f,
    1.25f, 1.25f, 1.25f
};

static float test_length(zmm_vec3 v)
{
    return sqrtf(v.x * v.x + v.y * v.y + v.z * v.z);
}

static float test_distance(zmm_vec3 a, zmm_vec3 b)
{
    return test_length((zmm_vec3){a.x - b.x, a.y - b.y, a.z - b.z});
}

static float test_terrain(float x, float z)
{
    return 0.06f * sinf(3.1f * x) + 0.04f * cosf(4.3f * z);
}

static float test_approach(float value, float target, float amount)
{
    if (value < target) return fminf(value + amount, target);
    return fmaxf(value - amount, target);
}

static void test_pose_raw(float phase, float speed, float turn, float *raw)
{
    float s = sinf(phase);
    float c = cosf(phase);
    unsigned future;

    memset(raw, 0, ZMM_FEATURE_COUNT * sizeof(*raw));
    raw[0] = -0.16f;
    raw[1] = fmaxf(0.0f, s) * 0.08f;
    raw[2] = 0.11f * s;
    raw[3] = 0.16f;
    raw[4] = fmaxf(0.0f, -s) * 0.08f;
    raw[5] = -0.11f * s;
    raw[7] = 0.08f * c;
    raw[8] = 0.11f * c;
    raw[10] = -0.08f * c;
    raw[11] = -0.11f * c;
    raw[12] = speed * sinf(turn);
    raw[14] = speed * cosf(turn);
    for (future = 1; future <= 3; ++future) {
        float distance = 0.05f * (float)future + speed * 0.18f * (float)future;
        float heading = turn * (float)future;
        unsigned base = 12u + 3u * future;
        raw[base] = distance * sinf(heading);
        raw[base + 1] = distance * cosf(heading);
        raw[base + 2] = heading;
    }
}

static int test_make_database(zmm_features *poses)
{
    float raw[ZMM_FEATURE_COUNT];
    unsigned p;

    for (p = 0; p < 8; ++p) {
        float phase = 2.0f * ZMM_TEST_PI * (float)p / 8.0f;
        float turn = ((float)(p % 4u) - 1.5f) * 0.2f;
        test_pose_raw(phase, 0.05f * (float)p, turn, raw);
        if (!zmm_feature_normalize(raw, test_scales, &poses[p])) return 0;
    }
    return 1;
}

static int test_search(void)
{
    zmm_features poses[8];
    zmm_features query;
    zmm_features normalized;
    float raw[ZMM_FEATURE_COUNT];
    float scales[ZMM_FEATURE_COUNT];
    float bad_weights[ZMM_FEATURE_COUNT];
    size_t best = 99;
    double cost = 99.0;

    CHECK(test_make_database(poses));
    test_pose_raw(2.0f * ZMM_TEST_PI * 3.0f / 8.0f, 0.15f,
        0.3f, raw);
    CHECK(zmm_feature_normalize(raw, test_scales, &query));
    CHECK(zmm_search_pose(poses, 8, &query, test_weights, ZMM_NO_POSE,
        0.0f, &best, &cost));
    CHECK(best == 3);
    CHECK(fabs(cost) < 1e-9);
    CHECK(zmm_search_pose(poses, 8, &query, test_weights, 4,
        100.0f, &best, &cost));
    CHECK(best == 4 && cost < 0.0);
    memcpy(bad_weights, test_weights, sizeof(bad_weights));
    bad_weights[0] = -1.0f;
    CHECK(!zmm_search_pose(poses, 8, &query, bad_weights, ZMM_NO_POSE,
        0.0f, &best, &cost));
    CHECK(best == 0 && cost == 0.0);
    memcpy(scales, test_scales, sizeof(scales));
    scales[0] = 0.0f;
    CHECK(!zmm_feature_normalize(raw, scales, &normalized));
    CHECK(normalized.v[0] == 0.0f && normalized.v[23] == 0.0f);
    return 1;
}

static int test_spring(void)
{
    zmm_inertializer state = {{1.0f, -0.5f, 0.25f}, {0.2f, 0.0f, -0.1f}};
    unsigned tick;

    for (tick = 0; tick < 240; ++tick)
        CHECK(zmm_inertialize_step(&state, 1.0f / 120.0f, 12.0f));
    CHECK(test_length(state.offset) < 1e-4f);
    CHECK(test_length(state.velocity) < 1e-3f);
    CHECK(!zmm_inertialize_step(&state, -1.0f, 12.0f));
    CHECK(state.offset.x == 0.0f && state.velocity.z == 0.0f);
    return 1;
}

static void test_chain(zmm_chain *chain, float x)
{
    memset(chain, 0, sizeof(*chain));
    chain->joint_count = 3;
    chain->bone_lengths[0] = 0.45f;
    chain->bone_lengths[1] = 0.45f;
    chain->joints[0] = (zmm_vec3){x, 0.9f, 0.0f};
    chain->joints[1] = (zmm_vec3){x, 0.5f, 0.08f};
    chain->joints[2] = (zmm_vec3){x, 0.1f, 0.0f};
}

static int test_chain_valid(const zmm_chain *chain)
{
    size_t i;

    for (i = 0; i < chain->joint_count; ++i) {
        const zmm_vec3 p = chain->joints[i];
        if (!isfinite(p.x) || !isfinite(p.y) || !isfinite(p.z)) return 0;
        if (i > 0 && fabsf(test_distance(chain->joints[i - 1], p) -
            chain->bone_lengths[i - 1]) > 1e-4f) return 0;
    }
    return 1;
}

static int test_fabrik(void)
{
    zmm_chain chains[2];
    zmm_vec3 targets[2] = {{-0.2f, 0.1f, 0.05f}, {0.2f, 0.12f, -0.04f}};
    size_t i;

    test_chain(&chains[0], -0.2f);
    test_chain(&chains[1], 0.2f);
    CHECK(zmm_fabrik_solve(chains, 2, targets, 1e-6f, 48));
    for (i = 0; i < 2; ++i) {
        CHECK(test_chain_valid(&chains[i]));
        CHECK(test_distance(chains[i].joints[2], targets[i]) < 2e-5f);
    }
    CHECK(chains[0].joints[0].x == -0.2f && chains[0].joints[0].y == 0.9f);
    targets[1] = (zmm_vec3){4.0f, 0.0f, 0.0f};
    CHECK(!zmm_fabrik_solve(chains, 2, targets, 1e-6f, 48));
    CHECK(chains[0].joint_count == 0 && chains[1].joint_count == 0);
    CHECK(chains[0].joints[0].x == 0.0f);
    return 1;
}

static int test_lock(void)
{
    zmm_foot_lock_state state = {{0.0f, 0.0f, 0.0f}, 0.0f, 0};
    zmm_vec3 desired = {0.0f, 0.2f, 0.0f};
    zmm_vec3 solved;
    zmm_vec3 plant;

    CHECK(zmm_foot_lock(&state, 1, -0.1f, &desired, 0.1f, 10.0f, &solved));
    CHECK(state.blend == 1.0f && solved.y == -0.1f);
    plant = solved;
    desired.x = 1.0f;
    CHECK(zmm_foot_lock(&state, 1, -0.1f, &desired, 0.01f, 10.0f, &solved));
    CHECK(solved.x == plant.x && solved.y == plant.y && solved.z == plant.z);
    CHECK(zmm_foot_lock(&state, 0, -0.1f, &desired, 0.05f, 10.0f, &solved));
    CHECK(state.blend == 0.5f && solved.x > plant.x && solved.x < desired.x);
    CHECK(zmm_foot_lock(&state, 0, -0.1f, &desired, 0.05f, 10.0f, &solved));
    CHECK(state.blend == 0.0f && solved.x == desired.x);
    CHECK(!zmm_foot_lock(&state, 0, -0.1f, &desired, -1.0f, 10.0f, &solved));
    CHECK(solved.x == 0.0f && solved.y == 0.0f && solved.z == 0.0f);
    return 1;
}
static uint64_t test_hash_byte(uint64_t digest, uint8_t byte)
{
    return (digest ^ byte) * UINT64_C(1099511628211);
}

static uint64_t test_hash_u32(uint64_t digest, uint32_t value)
{
    unsigned shift;

    for (shift = 0; shift < 32; shift += 8)
        digest = test_hash_byte(digest, (uint8_t)(value >> shift));
    return digest;
}

static uint64_t test_hash_vec(uint64_t digest, zmm_vec3 v)
{
    int32_t x = (int32_t)lroundf(v.x * 1000000.0f);
    int32_t y = (int32_t)lroundf(v.y * 1000000.0f);
    int32_t z = (int32_t)lroundf(v.z * 1000000.0f);

    digest = test_hash_u32(digest, (uint32_t)x);
    digest = test_hash_u32(digest, (uint32_t)y);
    return test_hash_u32(digest, (uint32_t)z);
}

static void test_motion(unsigned tick, float *desired_speed, float *turn)
{
    *desired_speed = tick < 30 ? 0.35f :
        (tick < 60 ? 0.25f : (tick < 80 ? 0.0f :
        (tick < 100 ? 0.4f : 0.15f)));
    *turn = tick >= 30 && tick < 60 ? 0.8f :
        (tick >= 80 && tick < 100 ? -0.65f : 0.0f);
}

static int test_feet(zmm_chain *chains, zmm_foot_lock_state *locks,
    zmm_vec3 *previous_feet, unsigned *previous_planted, zmm_vec3 root,
    float heading, float phase, float dt, uint64_t *digest)
{
    unsigned foot;
    zmm_vec3 targets[2];
    for (foot = 0; foot < 2; ++foot) {
        float side = foot == 0 ? -0.16f : 0.16f;
        float gait = phase + (foot == 0 ? 0.0f : ZMM_TEST_PI);
        float stride = 0.09f * sinf(gait);
        float lift = fmaxf(0.0f, sinf(gait)) * 0.07f;
        unsigned stance = sinf(gait) <= 0.0f;
        zmm_vec3 desired;
        zmm_vec3 hip;
        zmm_vec3 knee;

        hip = (zmm_vec3){root.x + cosf(heading) * side,
            root.y + 0.78f, root.z - sinf(heading) * side};
        desired.x = hip.x + sinf(heading) * stride;
        desired.z = hip.z + cosf(heading) * stride;
        desired.y = test_terrain(desired.x, desired.z) + lift;
        CHECK(zmm_foot_lock(&locks[foot], stance,
            test_terrain(desired.x, desired.z), &desired, dt,
            10.0f, &chains[foot].joints[2]));
        targets[foot] = chains[foot].joints[2];
        knee = (zmm_vec3){(hip.x + targets[foot].x) * 0.5f +
            sinf(heading) * 0.1f, (hip.y + targets[foot].y) * 0.5f,
            (hip.z + targets[foot].z) * 0.5f + cosf(heading) * 0.1f};
        chains[foot].joint_count = 3;
        chains[foot].bone_lengths[0] = 0.52f;
        chains[foot].bone_lengths[1] = 0.52f;
        chains[foot].joints[0] = hip;
        chains[foot].joints[1] = knee;
        if (foot == 1) {
            CHECK(zmm_fabrik_solve(chains, 2, targets, 1e-5f, 48));
            CHECK(test_chain_valid(&chains[0]));
            CHECK(test_chain_valid(&chains[1]));
        }
    }
    for (foot = 0; foot < 2; ++foot) {
        unsigned planted = locks[foot].active && locks[foot].blend == 1.0f;
        zmm_vec3 solved = chains[foot].joints[2];
        if (planted && previous_planted[foot]) {
            CHECK(solved.x == previous_feet[foot].x);
            CHECK(solved.y == previous_feet[foot].y);
            CHECK(solved.z == previous_feet[foot].z);
        }
        if (planted)
            CHECK(solved.y == locks[foot].locked_position.y);
        previous_planted[foot] = planted;
        previous_feet[foot] = solved;
        *digest = test_hash_vec(*digest, solved);
        *digest = test_hash_vec(*digest, chains[foot].joints[0]);
        *digest = test_hash_vec(*digest, chains[foot].joints[1]);
    }
    return 1;
}

static int test_qualification(uint64_t *out_digest)
{
    const float dt = 1.0f / 120.0f;
    zmm_features poses[8];
    zmm_features query;
    zmm_chain chains[2];
    zmm_foot_lock_state locks[2] = {
        {{0.0f, 0.0f, 0.0f}, 0.0f, 0},
        {{0.0f, 0.0f, 0.0f}, 0.0f, 0}
    };
    zmm_inertializer spring = {{0.0f, 0.0f, 0.0f}, {0.0f, 0.0f, 0.0f}};
    zmm_vec3 previous_feet[2] = {{0.0f, 0.0f, 0.0f}, {0.0f, 0.0f, 0.0f}};
    zmm_vec3 root = {0.0f, 0.0f, 0.0f};
    unsigned previous_planted[2] = {0, 0};
    float raw[ZMM_FEATURE_COUNT];
    uint64_t digest = UINT64_C(14695981039346656037);
    size_t continuing = ZMM_NO_POSE;
    float heading = 0.0f;
    float speed = 0.0f;
    float phase = 0.0f;
    float min_ground = 0.0f;
    float max_ground = 0.0f;
    unsigned cuts = 0;
    int stopped = 0;
    unsigned tick;

    CHECK(test_make_database(poses));
    for (tick = 0; tick < 120; ++tick) {
        float desired_speed, turn;
        test_motion(tick, &desired_speed, &turn);
        size_t pose;
        double cost;

        speed = test_approach(speed, desired_speed,
            (desired_speed > speed ? 1.4f : 2.4f) * dt);
        heading += turn * dt;
        root.x += sinf(heading) * speed * dt;
        root.z += cosf(heading) * speed * dt;
        root.y = test_terrain(root.x, root.z);
        min_ground = fminf(min_ground, root.y);
        max_ground = fmaxf(max_ground, root.y);
        phase = fmodf(phase + dt * (1.1f + speed * 1.5f),
            2.0f * ZMM_TEST_PI);
        test_pose_raw(phase, speed, turn, raw);
        CHECK(zmm_feature_normalize(raw, test_scales, &query));
        CHECK(zmm_search_pose(poses, 8, &query, test_weights, continuing,
            0.003f, &pose, &cost));
        if (continuing != ZMM_NO_POSE && pose != continuing) {
            spring.offset.x += (pose & 1u) ? 0.025f : -0.025f;
            ++cuts;
        }
        continuing = pose;
        CHECK(zmm_inertialize_step(&spring, dt, 14.0f));
        digest = test_hash_u32(digest, (uint32_t)pose);
        digest = test_hash_vec(digest, spring.offset);
        digest = test_hash_vec(digest, spring.velocity);
        CHECK(test_feet(chains, locks, previous_feet, previous_planted,
            root, heading, phase, dt, &digest));
        if (tick >= 70 && tick < 80 && speed == 0.0f) stopped = 1;
    }
    CHECK(stopped);
    CHECK(cuts >= 2 && cuts <= 24);
    CHECK(max_ground - min_ground > 0.005f);
    *out_digest = digest;
    return 1;
}
