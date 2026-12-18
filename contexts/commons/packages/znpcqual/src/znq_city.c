/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znpcqual/znpcqual.h"

#include <math.h>
#include <string.h>

enum phase { HOME, TRANSIT, WORK, COMMERCE, PHASES };
enum {
    cell_mm = 1000, phase_mm = 16000, loop_mm = (unsigned)PHASES * phase_mm,
    cells = loop_mm / cell_mm, slots_per_phase = 8,
    corridors = (ZNQ_CITY_MAX_ACTIVE + slots_per_phase - 1) / slots_per_phase,
    clearance_mm = 600, collision_mm = 400, sweep_ticks = 256
};

struct city {
    uint32_t distant[ZNQ_CITY_DISTRICTS][PHASES];
    uint32_t initial[ZNQ_CITY_DISTRICTS];
    uint16_t heads[corridors][cells];
    uint16_t ahead[ZNQ_CITY_MAX_ACTIVE];
    uint32_t gap[ZNQ_CITY_MAX_ACTIVE];
    uint32_t peak_step_mm, closest_mm;
    unsigned district;
};

static uint64_t hash_word(uint64_t hash, uint64_t word)
{
    for (unsigned byte = 0; byte < 8; ++byte) {
        hash = (hash ^ (word & 255u)) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return hash;
}

static uint32_t population(const uint32_t counts[PHASES])
{
    uint32_t sum = 0;
    for (unsigned phase = 0; phase < PHASES; ++phase)
        sum += counts[phase];
    return sum;
}

static unsigned phase_of(const struct znq_city_agent *agent)
{
    return agent->position_mm / phase_mm;
}

static void materialize(struct znq_city_agent *agents,
                        const uint32_t counts[PHASES], unsigned district)
{
    for (unsigned phase = 0; phase < PHASES; ++phase) {
        for (uint32_t i = 0; i < counts[phase]; ++i) {
            *agents++ = (struct znq_city_agent){
                .position_mm = phase * phase_mm + i % slots_per_phase * 1200u,
                .corridor = (uint16_t)(i / slots_per_phase),
                .district = (uint8_t)district
            };
        }
    }
}

static void initialize(struct city *city, const struct znq_city_cfg *cfg,
                       struct znq_city_agent *agents)
{
    const uint32_t quotient = cfg->distant_resident_count / ZNQ_CITY_DISTRICTS;
    const uint32_t remainder = cfg->distant_resident_count % ZNQ_CITY_DISTRICTS;
    for (unsigned d = 0; d < ZNQ_CITY_DISTRICTS; ++d) {
        uint32_t residents = quotient + (d < remainder);
        city->initial[d] = residents;
        for (unsigned phase = 0; phase < PHASES; ++phase)
            city->distant[d][phase] = residents / PHASES + (phase < residents % PHASES);
    }
    city->initial[0] += cfg->active_agent_count;
    const uint32_t home[PHASES] = {cfg->active_agent_count};
    materialize(agents, home, 0);
}

static void evolve(uint32_t counts[PHASES], uint32_t tick, unsigned district)
{
    uint32_t next[PHASES];
    memcpy(next, counts, sizeof next);
    /* Both directions use the same pre-tick counts. Vary the dominant flow
     * with the schedule and district so each cohort experiences a cycle. */
    unsigned commute = (tick / 64u + district) % PHASES;
    for (unsigned phase = 0; phase < COMMERCE; ++phase) {
        uint32_t forward = counts[phase] / (commute == phase ? 8u : 64u);
        uint32_t back = counts[phase + 1] / (commute == phase + 1u ? 8u : 64u);
        next[phase] = next[phase] - forward + back;
        next[phase + 1] = next[phase + 1] - back + forward;
    }
    memcpy(counts, next, sizeof next);
}

static void handoff(struct city *city, struct znq_city_agent *agents,
                    uint32_t count, unsigned incoming, struct znq_city_report *out)
{
    uint32_t *nearby = city->distant[incoming];
    uint32_t available = population(nearby);
    if (incoming == city->district || available < count)
        return;

    uint32_t *outgoing = city->distant[city->district];
    uint32_t promoted[PHASES] = {0}, demoted_total[PHASES];
    uint32_t before[PHASES], observed[PHASES] = {0};
    uint32_t remaining = count, pool = available;
    for (unsigned phase = 0; phase < PHASES; ++phase) {
        demoted_total[phase] = outgoing[phase];
        before[phase] = nearby[phase];
        if (nearby[phase])
            promoted[phase] = (uint32_t)((uint64_t)remaining * nearby[phase] / pool);
        remaining -= promoted[phase];
        pool -= nearby[phase];
        nearby[phase] -= promoted[phase];
    }
    for (uint32_t i = 0; i < count; ++i)
        ++demoted_total[phase_of(&agents[i])];
    for (uint32_t i = 0; i < count; ++i) {
        struct znq_city_agent *agent = &agents[i];
        ++city->distant[agent->district][phase_of(agent)];
        ++out->demotions;
    }
    materialize(agents, promoted, incoming);
    for (uint32_t i = 0; i < count; ++i) {
        ++observed[phase_of(&agents[i])];
        ++out->promotions;
    }
    for (unsigned phase = 0; phase < PHASES; ++phase) {
        out->conservation_errors += outgoing[phase] != demoted_total[phase];
        out->conservation_errors += nearby[phase] + observed[phase] != before[phase];
    }
    city->district = incoming;
}

static void build_grid(struct city *city, struct znq_city_agent *agents, uint32_t count)
{
    memset(city->heads, 0, sizeof city->heads);
    for (uint32_t i = 0; i < count; ++i) {
        struct znq_city_agent *agent = &agents[i];
        uint16_t *head = &city->heads[agent->corridor][agent->position_mm / cell_mm];
        agent->next_in_cell = *head;
        *head = (uint16_t)(i + 1);
    }
}

/* The first occupied cell ahead contains the next agent on the loop.
 * Resolve agents sharing one cell by position and then by array index. */
static uint16_t next_agent(const struct city *city, const struct znq_city_agent *agents,
                           uint16_t index)
{
    const struct znq_city_agent *agent = &agents[index - 1];
    const uint16_t *heads = city->heads[agent->corridor];
    unsigned cell = agent->position_mm / cell_mm;
    for (unsigned offset = 0; offset <= cells; ++offset) {
        uint16_t best = 0;
        for (uint16_t id = heads[(cell + offset) % cells]; id;
             id = agents[id - 1].next_in_cell) {
            uint32_t position = agents[id - 1].position_mm;
            if (id == index)
                continue;
            if (!offset && (position < agent->position_mm ||
                            (position == agent->position_mm && id < index)))
                continue;
            if (!best || position < agents[best - 1].position_mm ||
                (position == agents[best - 1].position_mm && id < best))
                best = id;
        }
        if (best)
            return best;
    }
    return 0;
}

static void steer(struct city *city, struct znq_city_agent *agents, uint32_t count,
                  struct znq_city_report *out)
{
    build_grid(city, agents, count);
    for (uint32_t i = 0; i < count; ++i) {
        struct znq_city_agent *agent = &agents[i];
        uint16_t ahead = next_agent(city, agents, (uint16_t)(i + 1));
        uint32_t desired = i % 2u ? city->peak_step_mm : city->peak_step_mm / 2u;
        uint32_t gap = loop_mm;
        if (ahead) {
            uint32_t next = agents[ahead - 1].position_mm;
            gap = (next + loop_mm - agent->position_mm) % loop_mm;
            if (next == agent->position_mm && ahead < i + 1u)
                gap = loop_mm;
        }
        uint32_t safe = gap > clearance_mm ? gap - clearance_mm : 0;
        agent->step_mm = desired < safe ? desired : safe;
        city->ahead[i] = ahead;
        city->gap[i] = gap;
        out->avoidance_maneuvers += agent->step_mm < desired;
    }
}

static void measure(struct city *city, const struct znq_city_agent *agents,
                    uint32_t count, struct znq_city_report *out)
{
    for (uint32_t i = 0; i < count; ++i) {
        uint16_t ahead = city->ahead[i];
        if (!ahead)
            continue;
        uint32_t start = city->gap[i];
        int32_t end = (int32_t)start + (int32_t)agents[ahead - 1].step_mm -
                      (int32_t)agents[i].step_mm;
        /* Relative motion is linear during the tick, including across the seam. */
        uint32_t swept = end <= 0 ? 0 : (uint32_t)end;
        if (start < swept)
            swept = start;
        if (swept < city->closest_mm)
            city->closest_mm = swept;
        out->collision_count += swept <= collision_mm;
    }
}

static void advance(struct znq_city_agent *agents, uint32_t count,
                    struct znq_city_report *out)
{
    for (uint32_t i = 0; i < count; ++i) {
        struct znq_city_agent *agent = &agents[i];
        unsigned previous = phase_of(agent);
        agent->position_mm = (agent->position_mm + agent->step_mm) % loop_mm;
        unsigned phase = phase_of(agent);
        out->schedule_arrivals += phase != previous && phase != TRANSIT;
        out->digest = hash_word(out->digest, agent->district);
        out->digest = hash_word(out->digest, agent->corridor);
        out->digest = hash_word(out->digest, agent->position_mm);
        out->digest = hash_word(out->digest, agent->step_mm);
    }
}

static void check_population(const struct city *city, const struct znq_city_agent *agents,
                             struct znq_city_report *out)
{
    uint32_t active[ZNQ_CITY_DISTRICTS] = {0};
    uint64_t distant = 0;
    for (uint32_t i = 0; i < out->active_agents; ++i)
        ++active[agents[i].district];
    for (unsigned d = 0; d < ZNQ_CITY_DISTRICTS; ++d) {
        uint32_t district_count = population(city->distant[d]);
        distant += district_count;
        out->conservation_errors += district_count + active[d] != city->initial[d];
        for (unsigned phase = 0; phase < PHASES; ++phase)
            out->digest = hash_word(out->digest, city->distant[d][phase]);
    }
    out->conservation_errors += distant != out->distant_residents;
    out->conservation_errors += distant + out->active_agents != out->total_population;
}

static void finish(const struct city *city, struct znq_city_report *out)
{
    if (city->closest_mm != UINT32_MAX)
        out->min_separation_m = city->closest_mm / 1000.0;
    if (out->collision_count)
        out->fault_flags |= ZNQ_CITY_COLLISION;
    if (out->conservation_errors)
        out->fault_flags |= ZNQ_CITY_CONSERVATION;
    if (!out->promotions || !out->demotions ||
        !out->schedule_arrivals || !out->avoidance_maneuvers)
        out->fault_flags |= ZNQ_CITY_COVERAGE;
    out->passed = out->fault_flags == 0;
    out->digest = hash_word(out->digest, city->closest_mm);
    out->digest = hash_word(out->digest, out->collision_count);
    out->digest = hash_word(out->digest, out->schedule_arrivals);
    out->digest = hash_word(out->digest, out->avoidance_maneuvers);
    out->digest = hash_word(out->digest, out->promotions);
    out->digest = hash_word(out->digest, out->demotions);
    out->digest = hash_word(out->digest, out->conservation_errors);
    out->digest = hash_word(out->digest, out->fault_flags);
}

bool znq_run_city_scale(const struct znq_city_cfg *cfg,
                        struct znq_city_workspace *ws, struct znq_city_report *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!cfg || !ws || !ws->agents || !cfg->active_agent_count ||
        cfg->active_agent_count > ZNQ_CITY_MAX_ACTIVE ||
        ws->agent_cap < cfg->active_agent_count || !cfg->ticks ||
        !isfinite(cfg->dt_s) || cfg->dt_s <= 0.0)
        return false;

    struct city city = {.peak_step_mm = (uint32_t)(fmin(cfg->dt_s, 0.125) * 2000.0),
                        .closest_mm = UINT32_MAX};
    out->active_agents = cfg->active_agent_count;
    out->distant_residents = cfg->distant_resident_count;
    out->total_population = (uint64_t)out->active_agents + out->distant_residents;
    out->digest = hash_word(UINT64_C(14695981039346656037), out->active_agents);
    out->digest = hash_word(out->digest, out->distant_residents);
    out->digest = hash_word(out->digest, cfg->ticks);
    out->digest = hash_word(out->digest, city.peak_step_mm);
    initialize(&city, cfg, ws->agents);
    for (uint32_t tick = 0; tick < cfg->ticks; ++tick) {
        if (tick && tick % sweep_ticks == 0)
            handoff(&city, ws->agents, out->active_agents,
                    (tick / sweep_ticks) % ZNQ_CITY_DISTRICTS, out);
        for (unsigned district = 0; district < ZNQ_CITY_DISTRICTS; ++district)
            evolve(city.distant[district], tick, district);
        steer(&city, ws->agents, out->active_agents, out);
        measure(&city, ws->agents, out->active_agents, out);
        advance(ws->agents, out->active_agents, out);
        check_population(&city, ws->agents, out);
    }
    finish(&city, out);
    return out->passed;
}
