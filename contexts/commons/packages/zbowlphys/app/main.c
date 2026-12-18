/* SPDX-License-Identifier: Apache-2.0 */
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zbowlphys/zbowlphys.h>

struct options {
    struct zbp_release shot;
    enum zbp_oil_preset oil;
    double mass;
};

static void usage(FILE *out)
{
    fputs("Usage: zbowlphys [--oil house|sport|short|long|dry] [--board N]\n"
          "  [--speed M/S] [--rpm N] [--axis DEG] [--launch DEG] [--tilt DEG]\n"
          "  [--loft METRES] [--elevation DEG] [--core DEG] [--mass KG]\n", out);
}

static bool parse_oil(const char *value, enum zbp_oil_preset *out)
{
    static const char *const names[] = {"house", "sport", "short", "long", "dry"};
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        if (strcmp(value, names[i]) != 0) continue;
        *out = (enum zbp_oil_preset)i;
        return true;
    }
    return false;
}

static bool parse_value(struct options *options, const char *name, const char *value)
{
    struct zbp_release *shot = &options->shot;
    const struct { const char *name; double *target; } fields[] = {
        {"--board",&shot->start_board}, {"--speed",&shot->speed_mps},
        {"--rpm",&shot->rev_rpm}, {"--axis",&shot->axis_rotation_deg},
        {"--launch",&shot->launch_deg}, {"--tilt",&shot->axis_tilt_deg},
        {"--loft",&shot->loft_height_m}, {"--elevation",&shot->loft_deg},
        {"--core",&shot->core_pin_angle_deg}, {"--mass",&options->mass}
    };
    if (strcmp(name, "--oil") == 0) return parse_oil(value, &options->oil);

    char *end;
    double x = strtod(value, &end);
    if (end == value || *end || !isfinite(x)) return false;
    for (unsigned i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        if (strcmp(name, fields[i].name) != 0) continue;
        *fields[i].target = x;
        return true;
    }
    return false;
}

static void shot_summary(const struct zbp_world *w, const unsigned counts[6])
{
    const struct zbp_ball_state *b = &w->ball;
    const struct zbp_lane_oil *o = &w->oil;
    printf("Distance (m)  airborne %.3f | skid %.3f | hook %.3f | roll %.3f | gutter %.3f\n",
           b->phase_distance_m[ZBP_PHASE_AIRBORNE], b->phase_distance_m[ZBP_PHASE_SKID],
           b->phase_distance_m[ZBP_PHASE_HOOK], b->phase_distance_m[ZBP_PHASE_ROLL],
           b->phase_distance_m[ZBP_PHASE_GUTTER]);
    printf("Oil (cell-equivalent µm)  lane delta %+.4f | absorbed %.4f | carried %.4f\n",
           o->total_oil_lane - o->total_oil_initial, o->total_oil_absorbed, b->carried_oil_um);
    printf("Spin (degrees)  tilt %.3f | rotation %.3f | peak flare %.3f\n",
           b->axis_tilt_deg, b->axis_rotation_deg, b->flare_deg);
    printf("Contacts  bounce %u | gutter %u | ball-pin %u | pin-pin %u | kickback %u\n",
           counts[ZBP_EVT_BOUNCE], counts[ZBP_EVT_GUTTER], counts[ZBP_EVT_PIN_HIT],
           counts[ZBP_EVT_PIN_PIN], counts[ZBP_EVT_KICKBACK]);
    printf("Pins  %u down | %u standing | mask %03x\n",
           ZBP_PIN_COUNT-zbp_world_standing(w), zbp_world_standing(w), w->knocked_mask);
    printf("State  %s | digest %016" PRIx64 "\n",
           zbp_world_settled(w) ? "settled" : "time limit", zbp_world_digest(w));
}

static enum zcontract_err simulate(struct zbp_world *w)
{
    unsigned counts[6] = {0};
    for (unsigned i = 0; i < 7*480u; ++i) {
        struct zbp_event events[64];
        size_t n;
        enum zcontract_err err = zbp_world_step(w, ZBP_SUBSTEP_S, events, 64, &n);
        if (err != ZCONTRACT_OK) return err;
        for (size_t j = 0; j < n; ++j) {
            struct zbp_event e = events[j];
            ++counts[e.type];
            if (e.type == ZBP_EVT_BOUNCE)
                printf("Bounce at %.3f s  board %.2f | z %.3f m | %.4f N*s\n",
                       e.time_s, e.board, e.pos[2], e.impulse_ns);
        }
        if (zbp_world_settled(w)) break;
    }
    shot_summary(w, counts);
    return ZCONTRACT_OK;
}

static enum zcontract_err run(const struct options *options)
{
    struct zbp_world world;
    struct zbp_ball_spec spec;
    zbp_ball_spec_default(&spec);
    spec.mass_kg = options->mass;
    enum zcontract_err err = zbp_ball_spec_inertia(&spec);
    if (err == ZCONTRACT_OK) err = zbp_world_init(&world, options->oil);
    if (err == ZCONTRACT_OK) err = zbp_ball_release(&world, &spec, &options->shot);
    if (err != ZCONTRACT_OK) return err;
    return simulate(&world);
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        usage(stdout);
        return 0;
    }
    struct options options = {
        .shot = {10,0,8,2.3,0,350,46,8,35}, .oil = ZBP_OIL_HOUSE_40FT, .mass = 6.804
    };
    for (int i = 1; i < argc; i += 2) {
        if (i+1 < argc && parse_value(&options, argv[i], argv[i+1])) continue;
        fprintf(stderr, "Invalid option or value for %s\n", argv[i]);
        usage(stderr);
        return 2;
    }
    enum zcontract_err err = run(&options);
    if (err == ZCONTRACT_OK) return 0;
    fprintf(stderr, "Simulation failed (%s)\n", zcontract_err_str(err));
    return 1;
}
