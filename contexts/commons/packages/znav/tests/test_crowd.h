/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Sampling crowd suite; included by test_znav.c. */
static struct znav_crowd_config crowd_config(void)
{
    struct znav_crowd_config config;
    config.dt = 0.05;
    config.max_accel = 8.0;
    config.neighbor_distance = 5.0;
    config.time_horizon = 2.0;
    config.separation = 4.0;
    return config;
}

static void seek(struct znav_agent *agent, struct znav_vec2 target)
{
    double dx = target.x - agent->position.x;
    double dy = target.y - agent->position.y;
    double distance = hypot(dx, dy);
    if (distance < 0.05) {
        agent->preferred_velocity.x = 0.0;
        agent->preferred_velocity.y = 0.0;
        return;
    }
    agent->preferred_velocity.x = dx / distance * agent->max_speed;
    agent->preferred_velocity.y = dy / distance * agent->max_speed;
}

static void test_crowd_head_on(void)
{
    struct znav_agent agents[2];
    struct znav_agent next[2];
    struct znav_crowd_config config = crowd_config();
    struct znav_vec2 targets[2] = {{1.8, 0.0}, {-1.8, 0.0}};
    int step;
    int separated = 1;
    double max_side = 0.0;
    memset(agents, 0, sizeof agents);
    agents[0].position.x = -1.5;
    agents[1].position.x = 1.5;
    agents[0].velocity.x = 1.0;
    agents[1].velocity.x = -1.0;
    for (step = 0; step < 2; step++) {
        agents[step].radius = 0.25;
        agents[step].max_speed = 1.5;
    }
    for (step = 0; step < 100; step++) {
        double distance;
        seek(&agents[0], targets[0]);
        seek(&agents[1], targets[1]);
        expect(znav_crowd_step(agents, 2, NULL, 0, &config, next),
               "head-on step");
        distance = point_distance(agents[0].position, agents[1].position);
        if (distance + 1.0e-9 < agents[0].radius + agents[1].radius)
            separated = 0;
        if (fabs(agents[0].position.y) > max_side)
            max_side = fabs(agents[0].position.y);
        if (fabs(agents[1].position.y) > max_side)
            max_side = fabs(agents[1].position.y);
    }
    expect(separated, "head-on no overlap");
    expect(agents[0].position.x > 1.0 && agents[1].position.x < -1.0,
           "head-on agents pass");
    expect(max_side > 0.1, "head-on sidestep");
}

static void test_crowd_obstacle(void)
{
    struct znav_agent agent;
    struct znav_agent next[1];
    struct znav_obstacle obstacle = {{2.0, 0.0}, 0.5};
    struct znav_vec2 target = {3.0, 0.0};
    struct znav_crowd_config config = crowd_config();
    int step;
    int clear = 1;
    double max_side = 0.0;
    memset(&agent, 0, sizeof agent);
    agent.radius = 0.2;
    agent.max_speed = 1.2;
    for (step = 0; step < 120; step++) {
        seek(&agent, target);
        expect(znav_crowd_step(&agent, 1, &obstacle, 1, &config, next),
               "obstacle step");
        if (point_distance(agent.position, obstacle.center) + 1.0e-9 <
            agent.radius + obstacle.radius)
            clear = 0;
        if (fabs(agent.position.y) > max_side)
            max_side = fabs(agent.position.y);
    }
    expect(clear, "obstacle no penetration");
    expect(agent.position.x > 2.5, "obstacle reached target");
    expect(max_side > 0.2, "obstacle steered around");
}

static void test_crowd_coincident(void)
{
    struct znav_agent agents[3];
    struct znav_agent next[3];
    struct znav_crowd_config config = crowd_config();
    size_t i;
    size_t j;
    int separated = 1;
    memset(agents, 0, sizeof agents);
    for (i = 0; i < 3; i++) {
        agents[i].radius = 0.5;
        agents[i].max_speed = 1.0;
    }
    expect(znav_crowd_step(agents, 3, NULL, 0, &config, next),
           "coincident crowd step");
    for (i = 0; i < 3; i++) {
        for (j = i + 1; j < 3; j++) {
            if (point_distance(agents[i].position, agents[j].position) <
                1.0 - 1.0e-4)
                separated = 0;
        }
    }
    expect(separated, "coincident crowd separation");
}

static void test_crowd_obstacle_pinch(void)
{
    struct znav_agent agent;
    struct znav_agent saved;
    struct znav_agent next[1];
    struct znav_obstacle obstacles[2] = {
        {{-0.75, 0.0}, 0.5},
        {{0.75, 0.0}, 0.5},
    };
    struct znav_crowd_config config = crowd_config();
    memset(&agent, 0, sizeof agent);
    agent.radius = 0.5;
    agent.max_speed = 1.0;
    saved = agent;
    expect(!znav_crowd_step(&agent, 1, obstacles, 2, &config, next),
           "obstacle pinch rejects overlap");
    expect(memcmp(&agent, &saved, sizeof agent) == 0,
           "obstacle pinch unchanged");
}

static void test_crowd_invalid(void)
{
    struct znav_agent agent;
    struct znav_agent saved;
    struct znav_agent next[1];
    struct znav_crowd_config config = crowd_config();
    memset(&agent, 0, sizeof agent);
    agent.radius = 0.2;
    agent.max_speed = 1.0;
    agent.preferred_velocity.x = NAN;
    saved = agent;
    expect(!znav_crowd_step(&agent, 1, NULL, 0, &config, next),
           "crowd nonfinite input");
    expect(memcmp(&agent, &saved, sizeof agent) == 0,
           "crowd invalid unchanged");
    agent.preferred_velocity.x = 0.0;
    expect(!znav_crowd_step(&agent, 1, NULL, 0, &config, &agent),
           "crowd aliases scratch");
    config.dt = 0.0;
    expect(!znav_crowd_step(&agent, 1, NULL, 0, &config, next),
           "crowd zero dt");
}
