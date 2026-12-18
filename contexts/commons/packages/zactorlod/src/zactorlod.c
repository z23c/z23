/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>
#include <string.h>

bool zactorlod_init(zactorlod *city, const zactorlod_config *config,
                    const zactorlod_world *world)
{
    uint64_t total;
    if (!lod_check_init(city, config, world, &total)) return false;
    *city = (zactorlod){.config = *config, .world = *world, .total = total,
                      .frame = {.stat = total, .hero_cap = config->hero_cap,
                                .mid_cap = config->mid_cap, .min_hero_clearance = DBL_MAX}};
    memset(world->actors, 0, world->actor_capacity * sizeof *world->actors);
    uint64_t id = 1;
    for (size_t i = 0; i < world->district_count; ++i) {
        for (unsigned a = 0; a < ZACTORLOD_ARCHETYPES; ++a) {
            uint32_t n = world->districts[i].population[a];
            world->ledger[i].cohort[a].first_id = id;
            world->ledger[i].cohort[a].stat = n;
            id += n;
        }
    }
    lod_tally(city, 0);
    return true;
}

static size_t pressure_cap(size_t cap, unsigned divisor)
{
    return 1 + (cap - 1) / divisor;
}

static void rank_actor(zactorlod *city, const zactorlod_input *input, size_t i)
{
    const zactorlod_actor *a = &city->world.actors[i];
    zcrowdsim_vec *rank = &city->world.crowd[i].position;
    *rank = (zcrowdsim_vec){DBL_MAX, DBL_MAX};
    if (!a->id) return;

    const double band = 1e14;
    zactorlod_config c = city->config;
    zactorlod_vec delta = lod_sub(a->position, input->player);
    double dist = lod_dot(delta, delta);
    bool hero = a->tier == ZACTORLOD_HERO;
    bool engaged = a->id == input->interaction_id;
    bool visible = lod_in_view(delta, input->view);
    bool eligible = hero ? dist <= c.hero_exit * c.hero_exit :
                           lod_near_hero(city, input, a->position);
    if (engaged || eligible)
        rank->x = engaged ? 0 : dist + band * (hero ? 1 : 2);
    if (engaged || dist <= c.mid_exit * c.mid_exit)
        rank->y = engaged ? 0 : dist + band * (visible ? 1 : 2);
    else if (hero)
        rank->y = dist + 3 * band;
}

static void select_tier(zactorlod *city, size_t cap, zactorlod_tier tier)
{
    zactorlod_world *w = &city->world;
    for (size_t selected = 0; selected < cap; ++selected) {
        size_t best = w->actor_capacity;
        double score = DBL_MAX;
        for (size_t i = 0; i < w->actor_capacity; ++i) {
            zcrowdsim_vec rank = w->crowd[i].position;
            double value = tier == ZACTORLOD_HERO ? rank.x : rank.y;
            if (value >= score || rank.x < 0 || rank.y < 0) continue;
            score = value;
            best = i;
        }
        if (best == w->actor_capacity) break;
        zcrowdsim_vec *rank = &w->crowd[best].position;
        if (tier == ZACTORLOD_HERO) rank->x = -1;
        else rank->y = -1;
    }
}

static void apply_tier(zactorlod *city, size_t i)
{
    zactorlod_actor *a = &city->world.actors[i];
    if (!a->id) return;
    zcrowdsim_vec rank = city->world.crowd[i].position;
    bool was_hero = a->tier == ZACTORLOD_HERO;
    if (rank.x < 0) {
        if (!was_hero) ++city->frame.promoted_hero;
        a->tier = ZACTORLOD_HERO;
        ++city->frame.hero;
        return;
    }

    if (was_hero) {
        ++city->frame.demoted_hero;
        a->preferred = a->velocity;
    }
    a->tier = ZACTORLOD_MID;
    a->sensed = 0;
    a->action = ZACTORLOD_FOLLOW;
    if (rank.y < 0) ++city->frame.mid;
    else lod_dematerialize(city, a);
}

bool zactorlod_step(zactorlod *city, const zactorlod_input *input)
{
    zss_shed_plan plan;
    if (!lod_check_step(city, input, &plan)) return false;
    city->frame = (zactorlod_frame){
        .hero_cap = pressure_cap(city->config.hero_cap, 1 + plan.distant_lod_bias),
        .mid_cap = pressure_cap(city->config.mid_cap, 60 / plan.npc_hz),
        .min_hero_clearance = DBL_MAX
    };
    for (size_t i = 0; i < city->world.actor_capacity; ++i) rank_actor(city, input, i);
    select_tier(city, city->frame.hero_cap, ZACTORLOD_HERO);
    select_tier(city, city->frame.mid_cap, ZACTORLOD_MID);
    for (size_t i = 0; i < city->world.actor_capacity; ++i) apply_tier(city, i);

    lod_move(city, input, plan.npc_hz >= 15 ? 4 : 6);
    lod_materialize(city, input);
    city->frame.stat = lod_tally(city, input->minute);
    ++city->tick;
    return true;
}
