/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcharacter/zcharacter.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void expect(bool condition, const char *what)
{
    if (condition)
        return;
    fprintf(stderr, "FAIL: %s\n", what);
    ++failures;
}

static bool close_enough(double a, double b, double tolerance)
{
    return fabs(a - b) <= tolerance;
}

static struct zchar_controller standing_controller(void)
{
    struct zchar_controller c;
    zchar_controller_init(&c, 0.35, 1.8);
    return c;
}

static struct zchar_world flat_world(void)
{
    static const struct zchar_plane floor = {{0.0, 1.0, 0.0}, 0.0};
    struct zchar_world world = {NULL, 0, &floor, 1};
    return world;
}

static struct zchar_input horizontal_input(double x, bool run)
{
    struct zchar_input input = {0};
    input.move[0] = x;
    input.run = run;
    return input;
}

static void test_ground_locomotion(void)
{
    struct zchar_controller c = standing_controller();
    struct zchar_world world = flat_world();
    struct zchar_input input = {0};
    expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "idle tick");
    expect(c.grounded && c.state == ZCHAR_IDLE, "idle on floor");
    expect(close_enough(c.position[1], 0.0, 1e-9), "floor height");

    input = horizontal_input(1.0, false);
    for (int i = 0; i < 40; ++i)
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "walk tick");
    expect(c.state == ZCHAR_WALK && c.position[0] > 0.5, "walk locomotion");
    expect(close_enough(c.velocity[0], 2.0, 1e-9), "walk speed");

    input.run = true;
    for (int i = 0; i < 60; ++i)
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "run tick");
    expect(c.state == ZCHAR_RUN && c.velocity[0] > 2.0, "run locomotion");
    expect(close_enough(c.velocity[0], 6.0, 1e-9), "run speed");

    input.run = false;
    input.crouch = true;
    for (int i = 0; i < 50; ++i)
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "crouch tick");
    expect(c.state == ZCHAR_CROUCH, "crouch state");
    expect(close_enough(c.velocity[0], 1.0, 1e-9), "crouch speed");

    input = (struct zchar_input){0};
    for (int i = 0; i < 60; ++i)
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "stop tick");
    expect(c.state == ZCHAR_IDLE && close_enough(c.velocity[0], 0.0, 1e-9),
           "return to idle");
}

static void test_jump_and_landing(void)
{
    struct zchar_controller c = standing_controller();
    struct zchar_world world = flat_world();
    struct zchar_input input = {0};
    expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "jump settle");
    input.jump = true;
    expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "jump tick");
    expect(c.state == ZCHAR_JUMP && !c.grounded, "jump state");
    expect(c.velocity[1] > 6.0 && c.position[1] > 0.0, "jump impulse");
    expect(c.jump_buffer_remaining == 0.0, "jump consumes buffer");

    input.jump = false;
    bool saw_fall = false;
    bool landed = false;
    for (int i = 0; i < 120 && !landed; ++i) {
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "air tick");
        if (c.state == ZCHAR_FALL)
            saw_fall = true;
        landed = c.grounded;
    }
    expect(saw_fall && landed, "fall and landing states");
    expect(close_enough(c.position[1], 0.0, 1e-8), "landing height");
}

static void test_ceiling_bonk(void)
{
    static const struct zchar_aabb ceiling = {
        {-2.0, 2.4, -2.0}, {2.0, 2.7, 2.0}
    };
    static const struct zchar_plane floor = {{0.0, 1.0, 0.0}, 0.0};
    struct zchar_world world = {&ceiling, 1, &floor, 1};
    struct zchar_controller c = standing_controller();
    struct zchar_input input = {0};
    expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "ceiling settle");
    input.jump = true;
    bool bonked = false;
    for (int i = 0; i < 120 && !bonked; ++i) {
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "ceiling air tick");
        input.jump = false;
        if (c.ceiling_hit) {
            bonked = true;
            expect(c.velocity[1] <= 0.0, "bonk removes upward speed");
            expect(c.position[1] <= 0.600001, "bonk capsule clearance");
        }
    }
    expect(bonked, "ceiling bonk observed");
    for (int i = 0; i < 120 && !c.grounded; ++i)
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "bonk landing tick");
    expect(c.grounded, "grounded after bonk");
}

static void test_walls_and_substeps(void)
{
    static const struct zchar_aabb wall = {
        {1.0, 0.0, -1.0}, {1.05, 3.0, 1.0}
    };
    static const struct zchar_plane floor = {{0.0, 1.0, 0.0}, 0.0};
    struct zchar_world world = {&wall, 1, &floor, 1};
    struct zchar_controller c = standing_controller();
    struct zchar_input input = horizontal_input(1.0, true);
    for (int i = 0; i < 120; ++i)
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "wall tick");
    expect(c.position[0] <= 0.650001 && c.position[0] >= 0.64,
           "wall stops capsule");
    expect(close_enough(c.velocity[0], 0.0, 1e-8), "wall removes into velocity");

    c = standing_controller();
    c.run_speed = 100.0;
    c.acceleration = 10000.0;
    expect(zchar_step(&c, &input, &world, 0.1), "fast thin-wall tick");
    expect(c.position[0] <= 0.650001, "substeps prevent wall tunneling");

    c = standing_controller();
    c.position[1] = 1.0;
    c.velocity[0] = 1e9;
    c.state = ZCHAR_FALL;
    struct zchar_controller before = c;
    input = (struct zchar_input){0};
    expect(!zchar_step(&c, &input, &world, 0.1), "excessive motion rejected");
    expect(memcmp(&c, &before, sizeof(c)) == 0, "rejection preserves controller");
}

static void test_step_up(void)
{
    static const struct zchar_plane floor = {{0.0, 1.0, 0.0}, 0.0};
    struct zchar_aabb step = {{1.0, 0.0, -1.0}, {20.0, 0.25, 1.0}};
    struct zchar_world world = {&step, 1, &floor, 1};
    struct zchar_controller c = standing_controller();
    struct zchar_input input = horizontal_input(1.0, true);
    for (int i = 0; i < 120; ++i)
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "step-up tick");
    expect(c.position[0] > 1.5, "step-up crossed riser");
    expect(close_enough(c.position[1], 0.25, 1e-8), "step-up top height");
    expect(c.grounded, "grounded on step");

    step.max[1] = 0.8;
    c = standing_controller();
    for (int i = 0; i < 100; ++i)
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "tall-step tick");
    expect(c.position[0] <= 0.650001 && close_enough(c.position[1], 0.0, 1e-8),
           "tall step remains a wall");
}

static void test_step_clearance(void)
{
    static const struct zchar_plane floor = {{0.0, 1.0, 0.0}, 0.0};
    static const struct zchar_aabb boxes[] = {
        {{1.0, 0.0, -1.0}, {20.0, 0.25, 1.0}},
        {{0.0, 1.95, -1.0}, {20.0, 2.2, 1.0}}
    };
    struct zchar_world world = {boxes, 2, &floor, 1};
    struct zchar_controller c = standing_controller();
    struct zchar_input input = horizontal_input(1.0, true);
    for (int i = 0; i < 100; ++i)
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "low-ceiling tick");
    expect(c.position[0] <= 0.650001, "blocked step lacks capsule clearance");
    expect(close_enough(c.position[1], 0.0, 1e-8), "blocked step stays low");
}

static void test_slopes(void)
{
    struct zchar_plane slope = {{-0.5, 0.8660254037844386, 0.0}, 0.0};
    struct zchar_world world = {NULL, 0, &slope, 1};
    struct zchar_controller c = standing_controller();
    struct zchar_input input = horizontal_input(1.0, false);
    for (int i = 0; i < 90; ++i)
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "slope walk tick");
    double plane_distance = -0.5 * c.position[0] +
                            0.8660254037844386 * c.position[1];
    double support_offset = c.radius * (1.0 - 0.8660254037844386);
    expect(c.grounded && c.position[1] > 0.2, "walkable slope climbed");
    expect(close_enough(plane_distance, support_offset, 1e-7),
           "capsule follows slope");

    slope.normal[0] = -0.8660254037844386;
    slope.normal[1] = 0.5;
    c = standing_controller();
    input = (struct zchar_input){0};
    for (int i = 0; i < 60; ++i)
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "steep slope tick");
    expect(c.state == ZCHAR_SLIDE && !c.grounded, "steep slope slide state");
    expect(c.position[0] < 0.0 && c.position[1] < 0.0, "slide moves downhill");
}

static void test_equivalent_plane_height(void)
{
    struct zchar_plane unit = {{0.0, 1.0, 0.0}, 1.0};
    struct zchar_plane scaled = {{0.0, 2.0, 0.0}, 2.0};
    struct zchar_world unit_world = {NULL, 0, &unit, 1};
    struct zchar_world scaled_world = {NULL, 0, &scaled, 1};
    struct zchar_controller a = standing_controller();
    struct zchar_controller b = standing_controller();
    struct zchar_input input = {0};
    a.position[1] = 3.0;
    b.position[1] = 3.0;
    a.state = ZCHAR_FALL;
    b.state = ZCHAR_FALL;
    for (int i = 0; i < 180; ++i) {
        expect(zchar_step(&a, &input, &unit_world, 1.0 / 60.0),
               "unit plane settle");
        expect(zchar_step(&b, &input, &scaled_world, 1.0 / 60.0),
               "scaled plane settle");
    }
    expect(a.grounded && b.grounded, "equivalent planes both support");
    expect(close_enough(a.position[1], 1.0, 1e-8), "unit plane grounds at y = 1");
    expect(close_enough(a.position[1], b.position[1], 1e-9),
           "scaled plane grounds at the same height");
}

static void test_timer_expiry_boundaries(void)
{
    const double window = 0.125;
    const double just_before = nextafter(window, 0.0);
    const double just_after = nextafter(window, 1.0);
    struct zchar_world world = flat_world();
    struct zchar_input idle = {0};
    struct zchar_controller settled = standing_controller();
    expect(zchar_step(&settled, &idle, &world, 1.0 / 60.0), "expiry settle");
    expect(settled.grounded, "expiry subject is grounded");

    struct zchar_controller early = settled;
    early.jump_buffer = window;
    early.jump_buffer_remaining = window;
    expect(zchar_step(&early, &idle, &world, just_before),
           "buffer tick before expiry");
    expect(early.state == ZCHAR_JUMP && early.velocity[1] > 0.0,
           "jump buffer succeeds immediately before expiry");

    struct zchar_controller exact = settled;
    exact.jump_buffer = window;
    exact.jump_buffer_remaining = window;
    expect(zchar_step(&exact, &idle, &world, window), "buffer tick at expiry");
    expect(exact.grounded && exact.state != ZCHAR_JUMP && exact.velocity[1] <= 0.0,
           "jump buffer fails at exact expiry");

    struct zchar_controller late = settled;
    late.jump_buffer = window;
    late.jump_buffer_remaining = window;
    expect(zchar_step(&late, &idle, &world, just_after),
           "buffer tick after expiry");
    expect(late.grounded && late.state != ZCHAR_JUMP,
           "jump buffer fails immediately after expiry");

    struct zchar_input jump = {0};
    jump.jump = true;
    struct zchar_controller coyote_early = standing_controller();
    coyote_early.position[1] = 2.0;
    coyote_early.state = ZCHAR_FALL;
    coyote_early.coyote_time = window;
    coyote_early.coyote_remaining = window;
    expect(zchar_step(&coyote_early, &jump, &world, just_before),
           "coyote tick before expiry");
    expect(coyote_early.state == ZCHAR_JUMP && coyote_early.velocity[1] > 0.0,
           "coyote jump succeeds immediately before expiry");

    struct zchar_controller coyote_exact = standing_controller();
    coyote_exact.position[1] = 2.0;
    coyote_exact.state = ZCHAR_FALL;
    coyote_exact.coyote_time = window;
    coyote_exact.coyote_remaining = window;
    expect(zchar_step(&coyote_exact, &jump, &world, window),
           "coyote tick at expiry");
    expect(coyote_exact.state == ZCHAR_FALL && coyote_exact.velocity[1] < 0.0 &&
               coyote_exact.coyote_remaining == 0.0,
           "coyote jump fails at exact expiry");

    struct zchar_controller coyote_late = standing_controller();
    coyote_late.position[1] = 2.0;
    coyote_late.state = ZCHAR_FALL;
    coyote_late.coyote_time = window;
    coyote_late.coyote_remaining = window;
    expect(zchar_step(&coyote_late, &jump, &world, just_after),
           "coyote tick after expiry");
    expect(coyote_late.state == ZCHAR_FALL && coyote_late.velocity[1] < 0.0,
           "coyote jump fails immediately after expiry");
}

static void test_coyote_time(void)
{
    static const struct zchar_aabb platform = {
        {-2.0, -1.0, -2.0}, {2.0, 0.0, 2.0}
    };
    struct zchar_world world = {&platform, 1, NULL, 0};
    struct zchar_controller c = standing_controller();
    struct zchar_input input = horizontal_input(1.0, true);
    bool left_ledge = false;
    for (int i = 0; i < 240 && !left_ledge; ++i) {
        expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "ledge tick");
        left_ledge = !c.grounded;
    }
    expect(left_ledge && c.coyote_remaining > 0.0, "coyote armed at ledge");
    input = (struct zchar_input){0};
    input.jump = true;
    expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "coyote jump tick");
    expect(c.state == ZCHAR_JUMP && c.velocity[1] > 6.0, "coyote jump works");

    c = standing_controller();
    c.position[0] = 3.0;
    c.state = ZCHAR_FALL;
    expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "expired coyote tick");
    expect(c.state == ZCHAR_FALL && c.velocity[1] < 0.0,
           "expired coyote refuses jump");
}

static void test_jump_buffer(void)
{
    struct zchar_controller c = standing_controller();
    struct zchar_world world = flat_world();
    struct zchar_input input = {0};
    c.position[1] = 0.2;
    c.velocity[1] = -10.0;
    c.state = ZCHAR_FALL;
    input.jump = true;
    expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "buffered landing tick");
    expect(c.state == ZCHAR_JUMP && !c.grounded, "buffer fires on landing");
    expect(close_enough(c.position[1], 0.0, 1e-8), "buffer landing position");
    expect(close_enough(c.velocity[1], c.jump_speed, 1e-9), "buffer jump speed");

    c = standing_controller();
    c.position[1] = 0.2;
    c.velocity[1] = -10.0;
    c.state = ZCHAR_FALL;
    c.jump_buffer = 0.0;
    input.jump = true;
    expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "zero buffer landing");
    expect(c.grounded && c.state != ZCHAR_JUMP, "zero buffer does not jump");

    c = standing_controller();
    c.position[1] = 1.0;
    c.state = ZCHAR_FALL;
    c.coyote_time = 0.0;
    c.coyote_remaining = 0.0;
    input.jump = true;
    expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "zero coyote tick");
    expect(c.state == ZCHAR_FALL && c.velocity[1] < 0.0,
           "zero coyote refuses jump");
}

static void expect_rejected(struct zchar_controller *c,
                            const struct zchar_input *input,
                            const struct zchar_world *world, double dt,
                            const char *what)
{
    struct zchar_controller before = *c;
    expect(!zchar_step(c, input, world, dt), what);
    expect(memcmp(c, &before, sizeof(*c)) == 0, "invalid input changes nothing");
}

static void test_validation(void)
{
    struct zchar_controller c = standing_controller();
    struct zchar_world world = flat_world();
    struct zchar_input input = {0};
    expect(!zchar_step(NULL, &input, &world, 0.1), "null controller rejected");
    expect(!zchar_step(&c, NULL, &world, 0.1), "null input rejected");
    expect(!zchar_step(&c, &input, NULL, 0.1), "null world rejected");
    expect_rejected(&c, &input, &world, 0.0, "zero dt rejected");
    expect_rejected(&c, &input, &world, -1.0, "negative dt rejected");
    expect_rejected(&c, &input, &world, 0.26, "large dt rejected");
    expect_rejected(&c, &input, &world, NAN, "non-finite dt rejected");
    expect_rejected(&c, &input, &world, INFINITY, "infinite dt rejected");
    expect_rejected(&c, &input, &world, 1e-320, "subnormal dt rejected");
    expect(zchar_step(&c, &input, &world, DBL_MIN), "smallest normal dt accepted");

    input.move[0] = NAN;
    expect_rejected(&c, &input, &world, 0.1, "non-finite move rejected");
    input.move[0] = 0.0;
    c.radius = 0.0;
    expect_rejected(&c, &input, &world, 0.1, "zero radius rejected");
    c = standing_controller();
    c.radius = DBL_MIN;
    c.height = 1.8;
    expect_rejected(&c, &input, &world, 0.1, "subnormal radius rejected");
    c = standing_controller();
    c.radius = 1e-320;
    c.height = 1.8;
    expect_rejected(&c, &input, &world, 0.1, "tiny radius rejected");
    c = standing_controller();
    c.radius = 1e-6;
    c.height = 2e-6;
    expect(zchar_step(&c, &input, &world, 0.1), "minimum radius accepted");
    c = standing_controller();
    c.height = 0.5;
    expect_rejected(&c, &input, &world, 0.1, "short capsule rejected");
    c = standing_controller();
    c.air_control = 1.1;
    expect_rejected(&c, &input, &world, 0.1, "air control range rejected");
    c = standing_controller();
    c.state = (enum zchar_state)99;
    expect_rejected(&c, &input, &world, 0.1, "invalid state rejected");
    zchar_controller_init(NULL, 0.35, 1.8);
}

static void test_world_validation(void)
{
    struct zchar_controller c = standing_controller();
    struct zchar_input input = {0};
    struct zchar_world world = flat_world();
    world.aabb_count = 1;
    expect_rejected(&c, &input, &world, 0.1, "missing box array rejected");
    world = flat_world();
    world.planes = NULL;
    expect_rejected(&c, &input, &world, 0.1, "missing plane array rejected");
    world.aabb_count = ZCHAR_MAX_OBSTACLES + 1;
    world.aabbs = (const struct zchar_aabb *)&world;
    expect_rejected(&c, &input, &world, 0.1, "box bound rejected");

    struct zchar_aabb box = {{1.0, 0.0, 0.0}, {0.0, 1.0, 1.0}};
    world = (struct zchar_world){&box, 1, NULL, 0};
    expect_rejected(&c, &input, &world, 0.1, "inverted box rejected");
    box = (struct zchar_aabb){{0.0, 0.5, 0.0}, {0.0, 0.5, 0.0}};
    world = (struct zchar_world){&box, 1, NULL, 0};
    c = standing_controller();
    expect(zchar_step(&c, &input, &world, 1.0 / 60.0), "degenerate box tick");
    expect(isfinite(c.position[0]) && isfinite(c.position[1]) &&
               isfinite(c.position[2]),
           "degenerate box keeps a finite pose");
    box.min[0] = 2.0;
    box.max[0] = 1.0;
    box.min[1] = 0.0;
    box.max[1] = 1.0;
    expect_rejected(&c, &input, &world, 0.1, "partially inverted box rejected");
    struct zchar_plane plane = {{0.0, 0.0, 0.0}, 0.0};
    world = (struct zchar_world){NULL, 0, &plane, 1};
    c = standing_controller();
    expect_rejected(&c, &input, &world, 0.1, "zero plane normal rejected");
    plane.normal[1] = DBL_MIN;
    expect_rejected(&c, &input, &world, 0.1, "subnormal plane normal rejected");
    plane.normal[1] = 1e-320;
    expect_rejected(&c, &input, &world, 0.1, "tiny plane normal rejected");
    plane.normal[1] = 2.0;
    expect(zchar_step(&c, &input, &world, 1.0 / 60.0),
           "plane normal is normalized");
    expect(c.grounded, "unnormalized plane still supports");
}

static void test_deterministic_replay(void)
{
    static const struct zchar_plane floor = {{0.0, 1.0, 0.0}, 0.0};
    static const struct zchar_aabb boxes[] = {
        {{1.0, 0.0, -2.0}, {3.0, 0.25, 2.0}},
        {{-2.0, 2.4, -2.0}, {8.0, 2.7, 2.0}}
    };
    struct zchar_world world = {boxes, 2, &floor, 1};
    struct zchar_controller a = standing_controller();
    struct zchar_controller b = a;
    bool same = true;
    for (int tick = 0; tick < 180; ++tick) {
        struct zchar_input input = horizontal_input(1.0, tick >= 30);
        input.jump = tick == 75;
        bool ok_a = zchar_step(&a, &input, &world, 1.0 / 60.0);
        bool ok_b = zchar_step(&b, &input, &world, 1.0 / 60.0);
        if (!ok_a || !ok_b || memcmp(&a, &b, sizeof(a)) != 0)
            same = false;
    }
    expect(same, "identical inputs replay identically");
}

static void fill_avatar(struct zchar_avatar *avatar, bool reverse)
{
    static const double scale[] = {1.0, 1.0, 1.0};
    static const uint8_t color[] = {20, 40, 60, 255};
    zchar_avatar_init(avatar);
    expect(zchar_avatar_set_traits(avatar, scale, color), "avatar traits");
    if (reverse) {
        expect(zchar_avatar_set_slot(avatar, "head", "visor", ZCHAR_EQUIPMENT,
                                     scale, color), "reverse head slot");
        expect(zchar_avatar_set_slot(avatar, "backpack", "cape", ZCHAR_COSMETIC,
                                     scale, color), "reverse backpack slot");
    } else {
        expect(zchar_avatar_set_slot(avatar, "backpack", "cape", ZCHAR_COSMETIC,
                                     scale, color), "backpack slot");
        expect(zchar_avatar_set_slot(avatar, "head", "visor", ZCHAR_EQUIPMENT,
                                     scale, color), "head slot");
    }
}

static void test_avatar_order_and_digest(void)
{
    struct zchar_avatar a;
    struct zchar_avatar b;
    fill_avatar(&a, false);
    fill_avatar(&b, true);
    expect(a.slot_count == 2, "avatar slot count");
    expect(strcmp(a.slots[0].slot, "backpack") == 0 &&
           strcmp(a.slots[1].slot, "head") == 0, "avatar slots sorted");
    expect(zchar_avatar_digest(&a) != 0, "avatar digest nonzero");
    expect(zchar_avatar_digest(&a) == zchar_avatar_digest(&b),
           "digest independent of insertion order");

    const struct zchar_avatar_slot *head = zchar_avatar_get_slot(&a, "head");
    expect(head && strcmp(head->item, "visor") == 0 &&
           head->kind == ZCHAR_EQUIPMENT, "avatar slot lookup");
    expect(zchar_avatar_get_slot(&a, "missing") == NULL, "missing slot lookup");
    uint64_t before = zchar_avatar_digest(&a);
    static const double scale[] = {1.0, 1.0, 1.0};
    static const uint8_t color[] = {20, 40, 60, 255};
    expect(zchar_avatar_set_slot(&a, "head", "helmet", ZCHAR_EQUIPMENT,
                                 scale, color), "replace avatar slot");
    expect(a.slot_count == 2 && zchar_avatar_digest(&a) != before,
           "replacement changes digest only");
    expect(!zchar_avatar_clear_slot(&a, "missing"), "clear missing slot rejected");
    expect(zchar_avatar_clear_slot(&a, "head"), "clear avatar slot");
    expect(a.slot_count == 1 && zchar_avatar_get_slot(&a, "head") == NULL,
           "slot removed");
}

static void test_avatar_capacity(void)
{
    static const char *const names[] = {
        "slot0", "slot1", "slot2", "slot3", "slot4", "slot5", "slot6", "slot7"
    };
    static const double scale[] = {1.0, 1.0, 1.0};
    static const uint8_t color[] = {255, 255, 255, 255};
    struct zchar_avatar avatar;
    zchar_avatar_init(&avatar);
    for (size_t i = 0; i < ZCHAR_AVATAR_MAX_SLOTS; ++i)
        expect(zchar_avatar_set_slot(&avatar, names[i], "item", ZCHAR_COSMETIC,
                                     scale, color), "fill avatar capacity");
    uint64_t before = zchar_avatar_digest(&avatar);
    expect(!zchar_avatar_set_slot(&avatar, "slot8", "item", ZCHAR_COSMETIC,
                                  scale, color), "ninth slot rejected");
    expect(zchar_avatar_digest(&avatar) == before, "full avatar unchanged");
    expect(zchar_avatar_set_slot(&avatar, "slot3", "new_item", ZCHAR_EQUIPMENT,
                                 scale, color), "full avatar replacement allowed");
    expect(avatar.slot_count == ZCHAR_AVATAR_MAX_SLOTS, "replacement keeps bound");
}

static void test_avatar_validation(void)
{
    static const double scale[] = {1.0, 1.0, 1.0};
    static const uint8_t color[] = {1, 2, 3, 4};
    struct zchar_avatar avatar;
    zchar_avatar_init(&avatar);
    uint64_t before = zchar_avatar_digest(&avatar);
    expect(!zchar_avatar_set_slot(&avatar, "", "item", ZCHAR_EQUIPMENT,
                                  scale, color), "empty slot name rejected");
    expect(!zchar_avatar_set_slot(&avatar, "bad name", "item", ZCHAR_EQUIPMENT,
                                  scale, color), "space in name rejected");
    expect(!zchar_avatar_set_slot(&avatar, "abcdefghijklmnopqrstuvwx", "item",
                                  ZCHAR_EQUIPMENT, scale, color),
           "long slot name rejected");
    expect(!zchar_avatar_set_slot(&avatar, "head", NULL, ZCHAR_EQUIPMENT,
                                  scale, color), "null item rejected");
    expect(!zchar_avatar_set_slot(&avatar, "head", "item",
                                  (enum zchar_slot_kind)0, scale, color),
           "invalid slot kind rejected");
    expect(!zchar_avatar_set_slot(&avatar, "head", "item", ZCHAR_EQUIPMENT,
                                  NULL, color), "null slot scale rejected");
    expect(zchar_avatar_digest(&avatar) == before, "invalid slots change nothing");

    double bad_scale[] = {1.0, 0.0, 1.0};
    expect(!zchar_avatar_set_traits(&avatar, bad_scale, color),
           "zero avatar scale rejected");
    bad_scale[1] = NAN;
    expect(!zchar_avatar_set_traits(&avatar, bad_scale, color),
           "non-finite avatar scale rejected");
    expect(zchar_avatar_digest(&avatar) == before, "invalid traits change nothing");
    avatar.slot_count = ZCHAR_AVATAR_MAX_SLOTS + 1;
    expect(zchar_avatar_digest(&avatar) == 0, "corrupt avatar digest refused");
    expect(zchar_avatar_get_slot(&avatar, "head") == NULL,
           "corrupt avatar lookup refused");
    zchar_avatar_init(NULL);
}

int main(void)
{
    test_ground_locomotion();
    test_jump_and_landing();
    test_ceiling_bonk();
    test_walls_and_substeps();
    test_step_up();
    test_step_clearance();
    test_slopes();
    test_equivalent_plane_height();
    test_timer_expiry_boundaries();
    test_coyote_time();
    test_jump_buffer();
    test_validation();
    test_world_validation();
    test_deterministic_replay();
    test_avatar_order_and_digest();
    test_avatar_capacity();
    test_avatar_validation();
    if (failures) {
        fprintf(stderr, "zcharacter: %d failure(s)\n", failures);
        return 1;
    }
    puts("zcharacter: all tests passed");
    return 0;
}
