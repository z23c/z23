/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: command-line driver. Replays a policy script, one command per
 *          input line, over a fixed table and prints every outcome.
 *
 *   zevict [byte-budget] [slots]      defaults: 1024 bytes, 64 slots
 *   admit ID BYTES [TIER]             insert; may evict to make room
 *   touch ID                          look up; promotes or reports a ghost
 *   pin ID / unpin ID                 reference counting
 *   evict BYTES                       free at least BYTES
 *   digest / stats                    state digest, telemetry
 */
#include "zevict/zevict.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { MAX_SLOTS = 256, LINE = 128 };

static zevict_slot g_slots[MAX_SLOTS];
static zevict g_cache;

/* Decimal reader: advances *text past the digits; false on no digits or
 * a value beyond uint64_t. */
static bool parse_u64(const char **text, uint64_t *out)
{
    const char *p = *text;
    uint64_t value = 0;
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p < '0' || *p > '9')
        return false;
    while (*p >= '0' && *p <= '9') {
        unsigned digit = (unsigned)(*p - '0');
        if (value > (UINT64_MAX - digit) / 10)
            return false;
        value = value * 10 + digit;
        p++;
    }
    *text = p;
    *out = value;
    return true;
}

static bool at_end(const char *text)
{
    while (*text == ' ' || *text == '\t')
        text++;
    return *text == '\0';
}

/* Exactly one number and nothing else. */
static bool one_number(const char *text, uint64_t *out)
{
    return parse_u64(&text, out) && at_end(text);
}

static void report(const char *op, zevict_status status)
{
    printf("%s -> %s\n", op, zevict_status_name(status));
}

static void print_stats(void)
{
    zevict_stats st;
    zevict_telemetry(&g_cache, &st);
    printf("stats hits %" PRIu64 " misses %" PRIu64 " ghost_b1 %" PRIu64
           " ghost_b2 %" PRIu64 "\n",
           st.hits_t1 + st.hits_t2, st.misses, st.ghost_hits_b1,
           st.ghost_hits_b2);
    printf("stats admitted %" PRIu64 " evicted %" PRIu64 " evicted_bytes %"
           PRIu64 " ghosts_dropped %" PRIu64 "\n",
           st.admitted_t1 + st.admitted_t2, st.evicted_t1 + st.evicted_t2,
           st.evicted_bytes, st.ghosts_dropped);
    printf("stats adapted_up %" PRIu64 " adapted_down %" PRIu64 " pins %" PRIu64
           " unpins %" PRIu64 "\n",
           st.adapted_up, st.adapted_down, st.pins, st.unpins);
    printf("stats target %" PRIu64 " resident %" PRIu64 " pinned %" PRIu64
           " free %" PRIu64 "\n",
           zevict_target(&g_cache), g_cache.resident_bytes, g_cache.pinned_bytes,
           zevict_free_bytes(&g_cache));
}

static void run_admit(const char *args)
{
    uint64_t id, bytes, tier = 0;
    if (!parse_u64(&args, &id) || !parse_u64(&args, &bytes) ||
        (!at_end(args) && !one_number(args, &tier)) || tier > 255) {
        puts("admit -> usage: admit ID BYTES [TIER]");
        return;
    }
    report("admit", zevict_admit(&g_cache, id, bytes, (uint8_t)tier));
}

static void run_evict(const char *args)
{
    uint64_t request, freed = 0;
    zevict_status status;
    if (!one_number(args, &request)) {
        puts("evict -> usage: evict BYTES");
        return;
    }
    status = zevict_evict_for_bytes(&g_cache, request, &freed);
    printf("evict -> %s freed %" PRIu64 "\n", zevict_status_name(status), freed);
}

typedef struct {
    const char *name;
    zevict_status (*fn)(zevict *, uint64_t);
} id_op;

static const id_op k_id_ops[] = {
    {"touch", zevict_touch},
    {"pin", zevict_pin},
    {"unpin", zevict_unpin},
};

static bool run_id_op(const char *line)
{
    size_t i;
    for (i = 0; i < sizeof k_id_ops / sizeof k_id_ops[0]; i++) {
        size_t n = strlen(k_id_ops[i].name);
        uint64_t id;
        if (strncmp(line, k_id_ops[i].name, n) != 0 || line[n] != ' ' ||
            !one_number(line + n + 1, &id))
            continue;
        report(k_id_ops[i].name, k_id_ops[i].fn(&g_cache, id));
        return true;
    }
    return false;
}

static void run_line(char *line)
{
    line[strcspn(line, "\r\n")] = '\0';
    if (strcmp(line, "digest") == 0) {
        printf("digest -> %016" PRIx64 "\n", zevict_digest(&g_cache));
    } else if (strcmp(line, "stats") == 0) {
        print_stats();
    } else if (strncmp(line, "admit ", 6) == 0) {
        run_admit(line + 6);
    } else if (strncmp(line, "evict ", 6) == 0) {
        run_evict(line + 6);
    } else if (!run_id_op(line)) {
        puts("usage: admit ID BYTES [TIER] | touch ID | pin ID | unpin ID"
             " | evict BYTES | digest | stats");
    }
}

int main(int argc, char **argv)
{
    char line[LINE];
    uint64_t budget = 1024, slots = 64;
    zevict_status status;
    if (argc > 3 || (argc > 1 && !one_number(argv[1], &budget)) ||
        (argc > 2 && !one_number(argv[2], &slots)) || slots == 0 ||
        slots > MAX_SLOTS) {
        fprintf(stderr, "usage: %s [byte-budget] [slots 1..%d]\n", argv[0],
                MAX_SLOTS);
        return 2;
    }
    status = zevict_init(&g_cache, g_slots, (uint32_t)slots, budget);
    if (status != ZEVICT_OK) {
        report("init", status);
        return 2;
    }
    while (fgets(line, sizeof line, stdin) != NULL)
        run_line(line);
    printf("digest -> %016" PRIx64 "\n", zevict_digest(&g_cache));
    printf("check -> %s\n", zevict_check(&g_cache) ? "ok" : "broken");
    return ferror(stdout) != 0 ? 2 : 0;
}
