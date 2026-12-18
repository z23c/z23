/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldjoin_internal.h"

static zrep_state predicted_state(const struct zworldjoin_client *client)
{
    return client->prediction.frames[client->prediction.tick % ZREP_HISTORY].state;
}

static double state_distance(zrep_state a, zrep_state b)
{
    double result = 0;
    for (unsigned i = 0; i < 3; ++i) {
        double p = a.position.v[i] - b.position.v[i];
        double v = a.velocity.v[i] - b.velocity.v[i];
        result = hypot(result, p);
        result = hypot(result, v);
    }
    for (unsigned i = 0; i < 4; ++i)
        result += fabs(a.rotation.v[i] - b.rotation.v[i]);
    if (a.flags != b.flags) result += 1;
    return result;
}

static void begin_correction(struct zworldjoin_client *client, zrep_state before,
                             zrep_state corrected)
{
    double distance = state_distance(before, corrected);
    if (distance == 0) {
        client->render_state = corrected;
        client->render_target = corrected;
        return;
    }
    client->render_from = before;
    client->render_target = corrected;
    client->render_state = before;
    client->correction_step = 0;
    client->correcting = true;
    ++client->corrections;
    if (client->config.snap_distance > 0 &&
        distance >= client->config.snap_distance) {
        client->correcting = false;
        client->render_from = corrected;
        client->render_state = corrected;
        ++client->snaps;
    }
}

const zrep_state *zworldjoin_predict(struct zworldjoin_client *client,
                                     zrep_vec input)
{
    if (!client || client->phase != ZWORLDJOIN_SYNCHRONIZED ||
        !client->prediction_active)
        return NULL;
    const zrep_state *state = zrep_predict(&client->prediction, input,
                                           client->config.step);
    if (!state) return NULL;
    client->render_target = *state;
    if (!client->correcting) client->render_state = *state;
    zworldjoin_smooth(client);
    return state;
}

int zworldjoin_reconcile(struct zworldjoin_client *client, uint32_t ack,
                         zrep_state authority)
{
    if (!client || client->phase != ZWORLDJOIN_SYNCHRONIZED ||
        !client->prediction_active)
        return -1;
    zrep_state before = predicted_state(client);
    int replayed = zrep_reconcile(&client->prediction, ack, authority,
                                  client->config.epsilon, client->config.step);
    if (replayed < 0) return -1;
    client->last_replay = replayed;
    begin_correction(client, before, predicted_state(client));
    return replayed;
}

void zworldjoin_smooth(struct zworldjoin_client *client)
{
    if (!client || !client->prediction_active) return;
    if (!client->correcting) {
        client->render_state = predicted_state(client);
        return;
    }
    ++client->correction_step;
    double fraction = (double)client->correction_step / ZWORLDJOIN_SMOOTH_TICKS;
    if (fraction > 1) fraction = 1;
    zrep_state rendered;
    if (zrep_interpolate(client->render_from, client->render_target,
                         1.0 / ZWORLDJOIN_SMOOTH_TICKS, fraction, &rendered))
        client->render_state = rendered;
    if (client->correction_step >= ZWORLDJOIN_SMOOTH_TICKS) {
        client->correcting = false;
        client->render_state = client->render_target;
    }
}

const zrep_state *zworldjoin_render_state(const struct zworldjoin_client *client)
{
    if (!client) return NULL;
    if (client->prediction_active) return &client->render_state;
    if (client->local_slot < client->entity_count)
        return client->world + client->local_slot;
    return NULL;
}

void zwj_authoritative_pose(struct zworldjoin_client *client, uint32_t tick,
                            zrep_state authority)
{
    if (tick > client->prediction.tick) {
        zrep_init(&client->prediction, tick, authority);
        client->render_from = authority;
        client->render_target = authority;
        client->render_state = authority;
        client->correcting = false;
        client->last_replay = 0;
        return;
    }
    (void)zworldjoin_reconcile(client, tick, authority);
}
