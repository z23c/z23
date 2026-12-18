/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* Share the command line and fixed-tick loop across standalone sources. */
#define PRELUDE \
    "/* SPDX-License-Identifier: Apache-2.0 */\n" \
    "#include <math.h>\n" \
    "#include <stdbool.h>\n" \
    "#include <stdio.h>\n" \
    "#include <string.h>\n" \
    "\n"

#define DRIVER \
    "\n" \
    "/* Accept only decimal tick counts from 1 to one million. */\n" \
    "static int ticks(const char *arg)\n" \
    "{\n" \
    "    if (strncmp(arg, \"--ticks=\", 8)) return 0;\n" \
    "    int n = 0;\n" \
    "    for (const char *p = arg + 8; *p; ++p) {\n" \
    "        if (*p < '0' || *p > '9') return 0;\n" \
    "        n = 10 * n + (*p - '0');\n" \
    "        if (n > 1000000) return 0;\n" \
    "    }\n" \
    "    return n;\n" \
    "}\n" \
    "\n" \
    "int main(int argc, char **argv)\n" \
    "{\n" \
    "    if (argc == 2 && !strcmp(argv[1], \"--selftest\")) {\n" \
    "        bool ok = selftest();\n" \
    "        puts(ok ? \"selftest passed\" : \"selftest failed\");\n" \
    "        return ok ? 0 : 1;\n" \
    "    }\n" \
    "\n" \
    "    int count = argc == 1 ? 120 : ticks(argv[1]);\n" \
    "    if (argc > 2 || !count) {\n" \
    "        fputs(\"usage: game [--selftest | --ticks=1..1000000]\\n\", stderr);\n" \
    "        return 2;\n" \
    "    }\n" \
    "\n" \
    "    /* Fixed simulation steps are independent of rendering speed. */\n" \
    "    Game game = start();\n" \
    "    for (int i = 0; i < count; ++i) {\n" \
    "        step(&game, i);\n" \
    "        frame(&game, i);\n" \
    "        if (fflush(stdout)) return 1;\n" \
    "    }\n" \
    "    return 0;\n" \
    "}\n"

const char *const zgs_games[4] = {
    PRELUDE
    "typedef struct { double x, y, z; } Vec;\n"
    "typedef struct {\n"
    "    Vec player, camera;\n"
    "    double rise, orbit;\n"
    "} Game;\n"
    "\n"
    "static Game start(void)\n"
    "{\n"
    "    return (Game){0};\n"
    "}\n"
    "\n"
    "static double bound(double x)\n"
    "{\n"
    "    return fmax(-8, fmin(x, 8));\n"
    "}\n"
    "\n"
    "static void step(Game *g, int tick)\n"
    "{\n"
    "    const double dt = 1.0 / 60;\n"
    "    Vec *p = &g->player;\n"
    "\n"
    "    /* Walk diagonally, reversing every three seconds. */\n"
    "    double forward = tick / 180 % 2 ? -1 : 1;\n"
    "    p->x = bound(p->x + forward * 4 * dt);\n"
    "    p->z = bound(p->z + forward * 2 * dt);\n"
    "\n"
    "    /* Jump only when grounded, then integrate gravity. */\n"
    "    if (tick % 90 == 0 && p->y == 0) g->rise = 5;\n"
    "    g->rise -= 9.8 * dt;\n"
    "    p->y = fmax(0, p->y + g->rise * dt);\n"
    "    if (p->y == 0) g->rise = 0;\n"
    "\n"
    "    /* Keep a five-unit horizontal camera boom. */\n"
    "    g->orbit += dt;\n"
    "    g->camera = (Vec){p->x + 5 * cos(g->orbit), p->y + 2,\n"
    "                      p->z + 5 * sin(g->orbit)};\n"
    "}\n"
    "\n"
    "static void frame(const Game *g, int tick)\n"
    "{\n"
    "    Vec p = g->player, c = g->camera;\n"
    "    printf(\"{\\\"tick\\\":%d,\\\"player\\\":[%.3f,%.3f,%.3f],\"\n"
    "           \"\\\"camera\\\":[%.3f,%.3f,%.3f]}\\n\",\n"
    "           tick, p.x, p.y, p.z, c.x, c.y, c.z);\n"
    "}\n"
    "\n"
    "static bool selftest(void)\n"
    "{\n"
    "    Game g = start();\n"
    "    step(&g, 0);\n"
    "    if (g.player.y <= 0) return false;\n"
    "    for (int i = 1; i < 179; ++i) step(&g, i);\n"
    "    Vec p = g.player, c = g.camera;\n"
    "    return p.x == 8 && p.y == 0 && p.z > 0 &&\n"
    "           fabs(hypot(c.x - p.x, c.z - p.z) - 5) < 1e-9;\n"
    "}\n"
    DRIVER,

    PRELUDE
    "/* Two unit-mass spheres of radius 0.5 inside an axis-aligned box. */\n"
    "typedef struct { double p[3], v[3]; } Ball;\n"
    "typedef struct { Ball a, b; int score; } Game;\n"
    "\n"
    "static Game start(void)\n"
    "{\n"
    "    return (Game){.a = {{-2, 2, 0}, {4, 1, 1}},\n"
    "                  .b = {{ 2, 2, 0}, {-4, 1, 1}}};\n"
    "}\n"
    "\n"
    "static void move(Ball *b, int *score)\n"
    "{\n"
    "    b->v[1] -= 9.8 / 60;\n"
    "    for (int i = 0; i < 3; ++i) {\n"
    "        b->p[i] += b->v[i] / 60;\n"
    "        if (fabs(b->p[i]) <= 4.5) continue;\n"
    "        /* Reflect overshoot. Each end wall is a goal. */\n"
    "        b->p[i] = copysign(9, b->p[i]) - b->p[i];\n"
    "        b->v[i] *= -1;\n"
    "        if (i == 0) ++*score;\n"
    "    }\n"
    "}\n"
    "\n"
    "static void collide(Ball *a, Ball *b)\n"
    "{\n"
    "    double d[3], r2 = 0, dot = 0;\n"
    "    for (int i = 0; i < 3; ++i) {\n"
    "        d[i] = b->p[i] - a->p[i];\n"
    "        r2 += d[i] * d[i];\n"
    "        dot += (b->v[i] - a->v[i]) * d[i];\n"
    "    }\n"
    "    if (r2 > 1 || r2 == 0 || dot >= 0) return;\n"
    "\n"
    "    /* Restitution one: exchange normal velocity, keep tangent velocity. */\n"
    "    for (int i = 0; i < 3; ++i) {\n"
    "        double impulse = dot * d[i] / r2;\n"
    "        a->v[i] += impulse;\n"
    "        b->v[i] -= impulse;\n"
    "    }\n"
    "}\n"
    "\n"
    "static void step(Game *g, int tick)\n"
    "{\n"
    "    (void)tick;\n"
    "    move(&g->a, &g->score);\n"
    "    move(&g->b, &g->score);\n"
    "    collide(&g->a, &g->b);\n"
    "}\n"
    "\n"
    "static void frame(const Game *g, int tick)\n"
    "{\n"
    "    const double *a = g->a.p, *b = g->b.p;\n"
    "    printf(\"{\\\"tick\\\":%d,\\\"score\\\":%d,\\\"a\\\":[%.3f,%.3f,%.3f],\"\n"
    "           \"\\\"b\\\":[%.3f,%.3f,%.3f]}\\n\",\n"
    "           tick, g->score, a[0], a[1], a[2], b[0], b[1], b[2]);\n"
    "}\n"
    "\n"
    "static bool selftest(void)\n"
    "{\n"
    "    Game g = start();\n"
    "    for (int i = 0; i < 30; ++i) step(&g, i);\n"
    "    double a = g.a.v[0], b = g.b.v[0];\n"
    "    if (a >= 0 || fabs(a+b) > 1e-9 || fabs(a*a+b*b-32) > 1e-9) return false;\n"
    "    for (int i = 30; i < 120; ++i) step(&g, i);\n"
    "    return g.score == 2 && fabs(g.a.p[1]) <= 4.5;\n"
    "}\n"
    DRIVER,

    PRELUDE
    "typedef struct {\n"
    "    double x, y, z, vx, vy, vz;\n"
    "    double yaw, pitch, roll;\n"
    "} Game;\n"
    "\n"
    "static Game start(void)\n"
    "{\n"
    "    return (Game){0};\n"
    "}\n"
    "\n"
    "static void step(Game *g, int tick)\n"
    "{\n"
    "    const double dt = 1.0 / 60;\n"
    "    /* Drive on the runway, climb, then hold vertical speed at zero. */\n"
    "    bool flying = tick >= 30;\n"
    "    bool hover = tick >= 90;\n"
    "    double thrust = hover ? 0 : 6;\n"
    "    g->yaw += 0.6 * dt;\n"
    "    if (flying) {\n"
    "        g->pitch += 0.4 * cos(tick * dt) * dt;\n"
    "        g->roll += 0.3 * sin(tick * dt) * dt;\n"
    "    }\n"
    "\n"
    "    /* Rotate forward and lateral thrust into world space. Y points up. */\n"
    "    double forward = thrust * cos(g->pitch);\n"
    "    double side = 3 * sin(g->roll);\n"
    "    double lift = flying ? 9.8 + thrust * sin(g->pitch) : 0;\n"
    "    double c = cos(g->yaw), s = sin(g->yaw);\n"
    "    g->vx += (forward * c - side * s) * dt;\n"
    "    g->vz += (forward * s + side * c) * dt;\n"
    "    g->vy += (lift - 9.8) * dt;\n"
    "    if (hover) g->vy = 0;\n"
    "\n"
    "    /* Linear drag and a hard ground constraint. */\n"
    "    g->vx *= 1 - dt;\n"
    "    g->vz *= 1 - dt;\n"
    "    g->vy *= 1 - dt;\n"
    "    g->x += g->vx * dt;\n"
    "    g->z += g->vz * dt;\n"
    "    g->y = fmax(0, g->y + g->vy * dt);\n"
    "    if (!g->y) g->vy = 0;\n"
    "}\n"
    "\n"
    "static void frame(const Game *g, int tick)\n"
    "{\n"
    "    printf(\"{\\\"tick\\\":%d,\\\"position\\\":[%.3f,%.3f,%.3f],\"\n"
    "           \"\\\"speed\\\":%.3f,\\\"yaw\\\":%.3f,\\\"pitch\\\":%.3f,\\\"roll\\\":%.3f}\\n\",\n"
    "           tick, g->x, g->y, g->z, hypot(hypot(g->vx, g->vz), g->vy),\n"
    "           g->yaw, g->pitch, g->roll);\n"
    "}\n"
    "\n"
    "static bool selftest(void)\n"
    "{\n"
    "    Game g = start();\n"
    "    for (int i = 0; i < 30; ++i) step(&g, i);\n"
    "    if (g.y != 0 || g.x <= 0) return false;\n"
    "    for (int i = 30; i < 90; ++i) step(&g, i);\n"
    "    double altitude = g.y;\n"
    "    step(&g, 90);\n"
    "    return altitude > 0 && g.y == altitude && g.roll > 0 && g.z > 0;\n"
    "}\n"
    DRIVER,

    PRELUDE
    "/* Local loopback: replace the delayed packet with your peer transport.\n"
    " * Exchange assets.json digests before starting the fixed-tick session. */\n"
    "typedef struct { int tick, move; } Input;\n"
    "typedef struct { int tick, x; } Snapshot;\n"
    "typedef struct {\n"
    "    Input history[8];\n"
    "    Snapshot packet;\n"
    "    int peer, predicted, corrections;\n"
    "} Game;\n"
    "\n"
    "static Game start(void)\n"
    "{\n"
    "    return (Game){0};\n"
    "}\n"
    "\n"
    "/* Restore the peer's position and replay only newer input. */\n"
    "static bool reconcile(Game *g, Snapshot state, int now)\n"
    "{\n"
    "    if (state.tick < 0 || state.tick > now || now - state.tick > 8)\n"
    "        return false;\n"
    "    int x = state.x;\n"
    "    for (int i = state.tick + 1; i <= now; ++i) {\n"
    "        Input in = g->history[i % 8];\n"
    "        if (in.tick != i) return false;\n"
    "        x += in.move;\n"
    "    }\n"
    "    if (g->predicted != x) ++g->corrections;\n"
    "    g->predicted = x;\n"
    "    return true;\n"
    "}\n"
    "\n"
    "static void step(Game *g, int tick)\n"
    "{\n"
    "    Input in = {tick, tick / 60 % 2 ? -1 : 1};\n"
    "    g->history[tick % 8] = in;\n"
    "    g->predicted += in.move;\n"
    "\n"
    "    /* A blocked move on the remote peer causes prediction error.\n"
    "     * Send the authoritative snapshot with three ticks of latency. */\n"
    "    if (tick % 8 == 0)\n"
    "        g->packet = (Snapshot){tick, g->peer};\n"
    "    else\n"
    "        g->peer += in.move;\n"
    "    if (tick % 8 == 3) reconcile(g, g->packet, tick);\n"
    "}\n"
    "\n"
    "static void frame(const Game *g, int tick)\n"
    "{\n"
    "    printf(\"{\\\"tick\\\":%d,\\\"peer\\\":%d,\\\"predicted\\\":%d,\\\"corrections\\\":%d}\\n\",\n"
    "           tick, g->peer, g->predicted, g->corrections);\n"
    "}\n"
    "\n"
    "static bool selftest(void)\n"
    "{\n"
    "    Game g = start();\n"
    "    step(&g, 0);\n"
    "    if (g.predicted == g.peer) return false;\n"
    "    for (int i = 1; i < 120; ++i) step(&g, i);\n"
    "    if (reconcile(&g, (Snapshot){0, 99}, 119)) return false;\n"
    "    return g.predicted == g.peer && g.corrections == 15;\n"
    "}\n"
    DRIVER,
};
