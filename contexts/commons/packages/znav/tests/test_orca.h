/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Half-plane crowd suite; included by test_znav.c. */

enum { PLAZA_AGENTS = 64, PLAZA_STEPS = 2000 };

struct plaza {
    struct znav_agent agents[PLAZA_AGENTS];
    struct znav_agent next[PLAZA_AGENTS];
    struct znav_vec2 goals[PLAZA_AGENTS];
};

/* Two 4 by 8 blocks facing each other, each bound for the other's side. */
static void plaza_init(struct plaza *plaza)
{
    int i;
    memset(plaza, 0, sizeof *plaza);
    for (i = 0; i < PLAZA_AGENTS; i++) {
        int k = i % 32;
        double side = i < 32 ? -1.0 : 1.0;
        struct znav_agent *a = &plaza->agents[i];
        a->position = (struct znav_vec2){side * (7.0 + k % 4),
                                         -3.5 + k / 4};
        a->radius = 0.3;
        a->max_speed = 1.5;
        plaza->goals[i] = (struct znav_vec2){-a->position.x, a->position.y};
    }
}

static int plaza_safe(const struct plaza *plaza)
{
    int i;
    int j;
    for (i = 0; i < PLAZA_AGENTS; i++) {
        const struct znav_agent *a = &plaza->agents[i];
        if (!isfinite(a->position.x + a->position.y + a->velocity.x +
                      a->velocity.y))
            return 0;
        for (j = i + 1; j < PLAZA_AGENTS; j++) {
            if (point_distance(a->position, plaza->agents[j].position) <
                0.95 * (a->radius + plaza->agents[j].radius))
                return 0;
        }
    }
    return 1;
}

static int plaza_at_goals(const struct plaza *plaza)
{
    int i;
    for (i = 0; i < PLAZA_AGENTS; i++) {
        if (!(point_distance(plaza->agents[i].position,
                             plaza->goals[i]) < 0.25))
            return 0;
    }
    return 1;
}

/* First step with every agent on its goal at once, or -1. */
static int plaza_run(struct plaza *plaza)
{
    struct znav_crowd_config config = crowd_config();
    int step;
    for (step = 0; step < PLAZA_STEPS; step++) {
        int i;
        for (i = 0; i < PLAZA_AGENTS; i++)
            seek(&plaza->agents[i], plaza->goals[i]);
        if (!znav_crowd_step_orca(plaza->agents, PLAZA_AGENTS, NULL, 0,
                                  &config, plaza->next) ||
            !plaza_safe(plaza))
            return -1;
        if (plaza_at_goals(plaza))
            return step;
    }
    return -1;
}

static void test_orca_plaza(void)
{
    static struct plaza first;
    static struct plaza second;
    int a;
    int b;
    plaza_init(&first);
    plaza_init(&second);
    a = plaza_run(&first);
    b = plaza_run(&second);
    expect(a >= 0, "64 agents cross without overlap");
    expect(a == b && memcmp(first.agents, second.agents,
                            sizeof first.agents) == 0, "crowd bit-exact");
}

/* Overlap projection alone leaves a pair exactly touching. Only avoidance
 * keeps the planned clearance. */
static void test_orca_keeps_clearance(void)
{
    struct znav_agent agents[2];
    struct znav_agent next[2];
    struct znav_crowd_config config = crowd_config();
    double closest = INFINITY;
    int step;
    int i;
    memset(agents, 0, sizeof agents);
    for (i = 0; i < 2; i++) {
        agents[i].position.x = i == 0 ? -2.0 : 2.0;
        agents[i].radius = 0.3;
        agents[i].max_speed = 1.5;
    }
    for (step = 0; step < 150; step++) {
        double distance;
        for (i = 0; i < 2; i++)
            seek(&agents[i], (struct znav_vec2){i == 0 ? 2.0 : -2.0, 0.0});
        expect(znav_crowd_step_orca(agents, 2, NULL, 0, &config, next),
               "clearance step");
        distance = point_distance(agents[0].position, agents[1].position);
        if (distance < closest)
            closest = distance;
    }
    expect(closest > 1.02 * 0.6, "avoidance keeps clearance");
    expect(agents[0].position.x > 1.8 && agents[1].position.x < -1.8,
           "clearance pair passed");
}

static void test_orca_doorway(void)
{
    struct znav_obstacle jambs[2] = {{{0.0, 1.6}, 1.0}, {{0.0, -1.6}, 1.0}};
    struct znav_agent agents[6];
    struct znav_agent next[6];
    struct znav_crowd_config config = crowd_config();
    int step;
    int i;
    int crossed = 0;
    memset(agents, 0, sizeof agents);
    for (i = 0; i < 6; i++) {
        double side = i < 3 ? -1.0 : 1.0;
        agents[i].position = (struct znav_vec2){side * 3.0, 0.8 * (i % 3 - 1)};
        agents[i].radius = 0.25;
        agents[i].max_speed = 1.2;
    }
    for (step = 0; step < 1500; step++) {
        for (i = 0; i < 6; i++) {
            double side = i < 3 ? 1.0 : -1.0;
            struct znav_vec2 target = {side * 4.0, agents[i].position.y};
            if (side * agents[i].position.x < -0.3)
                target = (struct znav_vec2){0.0, 0.0};
            else
                target.y = 1.5 * (i % 3 - 1);
            seek(&agents[i], target);
        }
        expect(znav_crowd_step_orca(agents, 6, jambs, 2, &config, next),
               "doorway step");
    }
    for (i = 0; i < 6; i++)
        crossed += (i < 3 ? 1.0 : -1.0) * agents[i].position.x > 2.0;
    expect(crossed == 6, "doorway crossed both ways");
}

static void test_orca_obstacle(void)
{
    struct znav_agent agent = {.radius = 0.2, .max_speed = 1.2};
    struct znav_agent next[1];
    struct znav_obstacle obstacle = {{2.0, 0.0}, 0.5};
    struct znav_vec2 target = {4.0, 0.0};
    struct znav_crowd_config config = crowd_config();
    int step;
    int clear = 1;
    for (step = 0; step < 200; step++) {
        seek(&agent, target);
        expect(znav_crowd_step_orca(&agent, 1, &obstacle, 1, &config, next),
               "orca obstacle step");
        if (point_distance(agent.position, obstacle.center) < 0.7 - 1.0e-5)
            clear = 0;
    }
    expect(clear && point_distance(agent.position, target) < 0.1,
           "orca rounds a dead-centre obstacle");
}

static void test_orca_invalid(void)
{
    static struct znav_agent agents[ZNAV_CROWD_MAX_AGENTS + 1];
    static struct znav_agent next[ZNAV_CROWD_MAX_AGENTS + 1];
    struct znav_crowd_config config = crowd_config();
    struct znav_obstacle pinch[2] = {{{-0.75, 0.0}, 0.5}, {{0.75, 0.0}, 0.5}};
    struct znav_agent saved;
    size_t i;
    for (i = 0; i <= ZNAV_CROWD_MAX_AGENTS; i++) {
        agents[i] = (struct znav_agent){.radius = 0.5, .max_speed = 1.0};
        agents[i].position.x = 2.0 * (double)i;
    }
    expect(!znav_crowd_step_orca(agents, ZNAV_CROWD_MAX_AGENTS + 1, NULL, 0,
                                 &config, next), "orca agent limit");
    expect(znav_crowd_step_orca(agents, ZNAV_CROWD_MAX_AGENTS, NULL, 0,
                                &config, next), "orca at limit");
    saved = agents[0];
    expect(!znav_crowd_step_orca(agents, 1, pinch, 2, &config, next) &&
           memcmp(&agents[0], &saved, sizeof saved) == 0,
           "orca pinch unchanged");
    expect(!znav_crowd_step_orca(agents, 1, NULL, 0, &config, agents),
           "orca aliased scratch");
}

static void test_orca_suite(void)
{
    test_orca_plaza();
    test_orca_keeps_clearance();
    test_orca_doorway();
    test_orca_obstacle();
    test_orca_invalid();
}
