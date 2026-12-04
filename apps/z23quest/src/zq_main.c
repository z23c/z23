/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zq_types.h"
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
struct options {
    const char *repo, *lanes, *state, *hero, *order, *complete, *steer;
    bool demo, watch, json, next;
    enum zq_view view;
};
static const char credits[] =
"Progress Quest by Eric Fredricksen (2002), http://progressquest.com/\n"
"pq-cli by Marcin Kurczewski (rr-), https://github.com/rr-/pq-cli (MIT License)\n"
"This work includes material taken from the System Reference Document 5.1\n"
"(\"SRD 5.1\") by Wizards of the Coast LLC and available at\n"
"https://dnd.wizards.com/resources/systems-reference-document. The SRD 5.1 is\n"
"licensed under the Creative Commons Attribution 4.0 International License\n"
"available at https://creativecommons.org/licenses/by/4.0/legalcode.\n"
"Uses six ability names, floor((score - 10) / 2), and fixed 72-point total.\n"
"No non-SRD Product Identity. Local XP grants no node authority.\n";
static void help(void)
{
    puts("z23-quest [--repo PATH] [--state PATH] [--lanes PATH] [--hero NAME]\n"
         "  --demo       Deterministic preview; does not read or write state\n"
         "  --sheet      Character sheet     --board       Default dashboard\n"
         "  --watch      Refresh every 2s; q exits; drift accepts 1/2/3 steering\n"
         "  --boss       Boss raid           --drift       Anti-drift crossroads\n"
         "  --party      Fleet party & loot  --steer 1|2|3 Record steering (+5 XP)\n"
         "  --order GOAL Add priority order  --complete TEXT Complete unique match\n"
         "  --autopilot  JSON recommendation --next-action Plain recommendation\n"
         "  --no-color   Plain terminal output (default)\n"
         "  --credits    Attributions        --help        This help\n"
         "Autopilot recommends actions; it never runs builds or deployments.");
}
static const char **value_slot(struct options *o, const char *arg)
{
    if (!strcmp(arg, "--repo")) return &o->repo;
    if (!strcmp(arg, "--state")) return &o->state;
    if (!strcmp(arg, "--lanes")) return &o->lanes;
    if (!strcmp(arg, "--hero")) return &o->hero;
    if (!strcmp(arg, "--order")) return &o->order;
    if (!strcmp(arg, "--complete")) return &o->complete;
    if (!strcmp(arg, "--steer")) return &o->steer;
    return NULL;
}
static int flag(struct options *o, const char *arg)
{
    static const char *const views[] = {"--board", "--sheet", "--boss", "--drift", "--party"};
    for (unsigned i = 0; i < sizeof views / sizeof views[0]; ++i) {
        if (strcmp(arg, views[i])) continue;
        o->view = (enum zq_view)i;
        return 0;
    }
    if (!strcmp(arg, "--demo")) o->demo = true;
    else if (!strcmp(arg, "--watch")) o->watch = true;
    else if (!strcmp(arg, "--autopilot")) o->json = true;
    else if (!strcmp(arg, "--next-action")) o->next = true;
    else if (!strcmp(arg, "--no-color")) return 0;
    else return -1;
    return 0;
}
static int parse(struct options *o, int argc, char **argv)
{
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--help")) { help(); return 1; }
        if (!strcmp(argv[i], "--credits")) { fputs(credits, stdout); return 1; }
        const char **slot = value_slot(o, argv[i]);
        if (slot) {
            if (++i == argc || !argv[i][0]) return -1;
            *slot = argv[i];
        } else if (flag(o, argv[i])) return -1;
    }
    return 0;
}
static void demo_state(struct zq_state *s)
{
        memcpy(s->hero, "Rhett", sizeof "Rhett"); s->xp = 240;
        s->count = 4;
        memcpy(s->orders[0].text, "LAUNCH NEW z23.sh CITADEL", sizeof "LAUNCH NEW z23.sh CITADEL");
        memcpy(s->orders[1].text, "Verify the next C23 app", sizeof "Verify the next C23 app");
        memcpy(s->orders[2].text, "Forge the pure C23 full node", sizeof "Forge the pure C23 full node");
        memcpy(s->orders[3].text, "Unlock embedded Tor & sync", sizeof "Unlock embedded Tor & sync");
        s->orders[2].done = s->orders[3].done = true;
}
static bool apply_steer(struct zq_state *s, const char *choice)
{
    if (!choice) return true;
    if (strlen(choice) != 1 || choice[0] < '1' || choice[0] > '3') return false;
    return zq_steer(s, (unsigned)(choice[0] - '0'));
}
static bool mutate(struct zq_state *s, const struct options *o)
{
    if (o->demo && (o->order || o->complete || o->steer)) return false;
    if (!apply_steer(s, o->steer)) return false;
    if (o->order && !zq_order_add(s, o->order, o->state)) return false;
    if (o->complete && !zq_complete(s, o->complete)) return false;
    return o->demo || zq_save(o->state, s);
}
static bool prepare(struct zq_state *s, const struct options *o)
{
    if (o->demo) demo_state(s);
    else if (!zq_load(o->state, s)) return false;
    if (o->hero) {
        if (strlen(o->hero) >= sizeof s->hero) return false;
        memcpy(s->hero, o->hero, strlen(o->hero) + 1);
    }
    if (!zq_derive(s)) return false;
    return mutate(s, o);
}
static bool locked_prepare(struct zq_state *s, const struct options *o)
{
    int lock = o->demo ? -1 : zq_lock(o->state);
    if (!o->demo && lock < 0) return false;
    bool ok = prepare(s, o);
    if (lock >= 0) close(lock);
    return ok;
}
static volatile sig_atomic_t stopped;
static void stop(int signo) { (void)signo; stopped = 1; }
static int wait_key(void)
{
    struct pollfd fd = {.fd = STDIN_FILENO, .events = POLLIN};
    int n = poll(&fd, 1, 2000);
    if (n < 0 && errno != EINTR) return -1;
    if (n > 0) {
        char c;
        if (read(STDIN_FILENO, &c, 1) != 1 || c == 'q') return 1;
        if (c >= '1' && c <= '3') return c;
    }
    return 0;
}
static bool watch_steer(struct zq_state *s, const struct options *o, int key)
{
    if (key < '1' || o->view != ZQ_DRIFT || o->demo) return true;
    char choice[] = {(char)key, 0};
    struct options steering = *o;
    steering.hero = steering.order = steering.complete = NULL;
    steering.steer = choice;
    return locked_prepare(s, &steering);
}

static int watch_loop(struct zq_state *s, const struct options *o)
{
    while (!stopped) {
        struct zq_scan scan;
        zq_scan_host(&scan, o->repo, o->lanes, o->demo); zq_next(&scan, s);
        fputs("\033[H\033[2J", stdout);
        zq_render(stdout, s, &scan, o->demo ? "demo (not saved)" : o->state, o->view);
        fflush(stdout);
        int key = wait_key();
        if (key == 1 || key < 0) return key < 0;
        if (!watch_steer(s, o, key)) return 1;
        if (!o->demo && !zq_load(o->state, s)) return 1;
    }
    return 0;
}
static int watch_board(struct zq_state *s, const struct options *o)
{
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        fputs("--watch requires a terminal\n", stderr); return 1;
    }
    struct termios old, raw;
    if (tcgetattr(STDIN_FILENO, &old)) return 1;
    raw = old; raw.c_lflag &= (tcflag_t)~(ICANON | ECHO);
    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw)) return 1;
    signal(SIGINT, stop); signal(SIGTERM, stop); signal(SIGHUP, stop);
    fputs("\033[?25l", stdout);
    int result = watch_loop(s, o);
    (void)tcsetattr(STDIN_FILENO, TCSANOW, &old);
    fputs("\033[?25h\n", stdout);
    return result;
}
static bool defaults(struct options *o, char *state, char *lanes, size_t cap)
{
    const char *home = getenv("HOME");
    if (!home) home = ".";
    int a = snprintf(state, cap, "%s/.z23/quest/character.json", home);
    int b = snprintf(lanes, cap, "%s/.z23/lanes", home);
    if (a < 0 || (size_t)a >= cap || b < 0 || (size_t)b >= cap) return false;
    if (!o->state) o->state = state;
    if (!o->lanes) o->lanes = lanes;
    if (!o->repo) o->repo = ".";
    return true;
}
int main(int argc, char **argv)
{
    struct options o = {0};
    int parsed = parse(&o, argc, argv);
    if (parsed > 0) return 0;
    if (parsed < 0) { fputs("Invalid option or missing value; use --help\n", stderr); return 2; }
    char state[4096], lanes[4096];
    if (!defaults(&o, state, lanes, sizeof state)) return 1;
    struct zq_state s = {0};
    if (!locked_prepare(&s, &o)) {
        fputs("Cannot load/save character or apply order; check state, name and unique quest match.\n", stderr); return 1;
    }
    if (o.watch) return watch_board(&s, &o);
    struct zq_scan scan;
    zq_scan_host(&scan, o.repo, o.lanes, o.demo); zq_next(&scan, &s);
    if (o.json || o.next) zq_report(stdout, &s, &scan, o.json);
    else zq_render(stdout, &s, &scan, o.demo ? "demo (not saved)" : o.state, o.view);
    return ferror(stdout) ? 1 : 0;
}
