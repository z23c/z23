/* zaoi CLI: replay a deterministic crowd through one observer's budget.
 *
 *   zaoi simulate <entities> <ticks> [bytes_per_sec]
 *
 * Entities sit in a fixed pseudo-random cube around the observer and are
 * all dirty every tick. The output reports bytes sent against the token
 * bucket allowance, which is the bound the scheduler must keep.
 */
#include "zaoi/zaoi.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SIM_TICK_HZ 60.0
#define SIM_PAYLOAD_BYTES 96u
#define SIM_MAX_PACKET_BYTES 1500u

static int usage(void)
{
    fprintf(stderr, "usage: zaoi simulate <entities> <ticks> [bytes_per_sec]\n");
    return 2;
}

static int parse_count(const char *s, unsigned long lo, unsigned long hi,
                       unsigned long *out)
{
    if (!s || !*s || !out) return 0;
    for (const char *p = s; *p; p++)
        if (*p < '0' || *p > '9') return 0;
    errno = 0;
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (errno == ERANGE || !end || *end != '\0' || v < lo || v > hi) return 0;
    *out = v;
    return 1;
}

/* Deterministic coordinate in [-200, 200) from a 32-bit LCG state. */
static double coord(uint32_t *state)
{
    *state = *state * 1664525u + 1013904223u;
    return ((double)(*state >> 8) / (double)(1u << 24)) * 400.0 - 200.0;
}

static int simulate(unsigned long entities, unsigned long ticks, double bps)
{
    zaoi_observer obs = {
        .pos = {0.0, 0.0, 0.0},
        .forward = {1.0, 0.0, 0.0},
        .view_radius = 150.0,
        .bytes_per_sec = bps,
        .burst_bytes = 4.0 * SIM_MAX_PACKET_BYTES,
    };
    static zaoi_scheduler scheduler;
    static zaoi_packet packet;
    zaoi_scheduler *s = &scheduler;
    zaoi_packet *pkt = &packet;
    if (!zaoi_scheduler_init(s, &obs)) {
        fprintf(stderr, "zaoi: invalid observer budget\n");
        return 1;
    }

    uint32_t rng = 42u;
    static zaoi_entity crowd[ZAOI_MAX_ENTITIES];
    for (uint32_t i = 0; i < entities; i++) {
        double x = coord(&rng);
        double y = coord(&rng);
        double z = coord(&rng);
        crowd[i] = (zaoi_entity){
            .id = i + 1,
            .pos = {x, y, z},
            .velocity = {0.0, 0.0, 0.0},
            .interacting = (i % 97u) == 0u,
            .dirty_mask = 1u,
            .payload_bytes = SIM_PAYLOAD_BYTES,
        };
    }

    const double dt = 1.0 / SIM_TICK_HZ;
    size_t total_bytes = 0, total_sent = 0, total_dropped = 0;
    for (unsigned long t = 0; t < ticks; t++) {
        /* Every entity changes each tick: the worst case for the budget. */
        for (uint32_t i = 0; i < entities; i++) {
            if (!zaoi_upsert(s, &crowd[i])) {
                fprintf(stderr, "zaoi: upsert refused for entity %u\n", i + 1);
                return 1;
            }
        }
        if (!zaoi_schedule_packet(s, dt, SIM_MAX_PACKET_BYTES, pkt)) {
            fprintf(stderr, "zaoi: schedule refused at tick %lu\n", t);
            return 1;
        }
        total_bytes += pkt->bytes;
        total_sent += pkt->count;
        total_dropped += pkt->dropped_count;
    }

    double elapsed = (double)ticks * dt;
    double allowance = obs.burst_bytes + bps * elapsed;
    printf("entities=%lu ticks=%lu elapsed_s=%.3f\n", entities, ticks, elapsed);
    printf("bytes_sent=%zu allowance_bytes=%.0f\n", total_bytes, allowance);
    printf("entries_sent=%zu deferred_entries=%zu\n", total_sent, total_dropped);
    printf("within_budget=%s\n", (double)total_bytes <= allowance ? "yes" : "no");

    return (double)total_bytes <= allowance ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc < 4 || argc > 5) return usage();
    if (strcmp(argv[1], "simulate") != 0) return usage();

    unsigned long entities = 0, ticks = 0, bps_whole = 16384;
    if (!parse_count(argv[2], 1, ZAOI_MAX_ENTITIES, &entities)) return usage();
    if (!parse_count(argv[3], 1, 1000000, &ticks)) return usage();
    if (argc == 5 && !parse_count(argv[4], 1, 1000000000, &bps_whole))
        return usage();
    return simulate(entities, ticks, (double)bps_whole);
}
