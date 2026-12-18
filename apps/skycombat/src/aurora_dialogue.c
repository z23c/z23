/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/aurora_dialogue.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

const aurora_guide aurora_guides[AURORA_GUIDES] = {
    {"PIP", "NPC_PIP", "Head_PIP", {-1.024,0,7.91}, {-1.024,1.5,7.91}, {0,0,9.43}, .51, 2.5,
     "Welcome to the Z23 Command Center. The left edge of the wall is mine. It tells us how far the local Zclassic node has advanced.",
     {"Is my node caught up?",
      "How do I read the wall?",
      "Where should I go next?"}},
    {"ASTRA", "NPC_ASTRA", "Head_ASTRA", {1.025,0,4.19}, {1.025,1.5,4.19}, {0,0,5.71}, -.57, 2.5,
     "I'm watching the build queue. A change can pass a test and still be waiting for review. I count it as landed only after it reaches the main branch.",
     {"What shipped today?",
      "How are the tests going?",
      "Which station shows reviews?"}},
    {"SOL", "NPC_SOL", "Head_SOL", {-1.025,0,.59}, {-1.025,1.5,.59}, {0,0,2.11}, .59, 2.5,
     "I track which machines are reporting. I can show you where there's room to take another build.",
     {"How many hosts are online?",
      "Which host is busiest?",
      "Where can I see the machines?"}},
    {"TERRA", "NPC_TERRA", "Head_TERRA", {1.025,0,-3}, {1.025,1.5,-3}, {0,0,-1.48}, -.54, 2.5,
     "I watch the peer links. On this deck the number of connections and the time it takes to get a response are separate readings.",
     {"Who is connected?",
      "Is traffic moving?",
      "Are the arcs real peer locations?"}}
};

int aurora_guide_nearest(double px, double pz, double yaw, double max_dist)
{
    int best = -1;
    for (int i = 0; i < AURORA_GUIDES; ++i) {
        const aurora_guide *g = &aurora_guides[i];
        double x = px-g->anchor.x, z = pz-g->anchor.z, d = hypot(x,z);
        if (d <= g->radius && d <= max_dist && sin(yaw)*x + cos(yaw)*z > .37*d) {
            best = i;
            max_dist = d;
        }
    }
    return best;
}

aurora_pose aurora_guide_pose(int id, aurora_vec3 eye, double seconds)
{
    if (id < 0 || id >= AURORA_GUIDES) return (aurora_pose){0};
    const aurora_guide *g = &aurora_guides[id];
    double x = eye.x-g->focus.x, z = eye.z-g->focus.z, d = hypot(x,z);
    double bob = .033*sin(seconds*1.4 + id*2.2);
    double yaw = remainder(atan2(x,z)-g->yaw, 2*acos(-1));
    double pitch = atan2(eye.y-g->focus.y-bob, d);
    double weight = fmin(1, fmax(0, (3.35-d)/.85));
    return (aurora_pose){bob, weight*fmax(-1, fmin(1,yaw)),
                         weight*fmax(-.6, fmin(.6,pitch))};
}

static void host_details(const aurora_snapshot *s, char offline[static 192], char busy[static 128])
{
    const aurora_host *top = NULL;
    int count = 0;
    bool incomplete = false;
    offline[0] = 0;
    for (int i = 0; i < s->fields[AU_TOTAL].value; ++i) {
        const aurora_host *h = &s->fleet[i];
        if (!h->online.source) { incomplete = true; continue; }
        if (!h->online.value) {
            /* Four 32-byte names plus prefix, separators and period fit in 192. */
            size_t used = strlen(offline);
            snprintf(offline + used, 192 - used, "%s%s",
                     count++ ? ", " : "Offline in this reading: ", h->label);
        } else if (!h->cpu_pct.source) incomplete = true;
        else if (!top || top->cpu_pct.value < h->cpu_pct.value) top = h;
    }
    if (count) {
        size_t used = strlen(offline);
        snprintf(offline + used, 192 - used, ".");
    }
    else if (!s->fields[AU_ONLINE].source) snprintf(offline, 192, "%s", "Host status is unavailable.");
    else snprintf(offline, 192, "%s", s->fields[AU_TOTAL].value ?
                "All listed hosts are online." : "No hosts are listed.");
    if (incomplete) snprintf(busy, 128, "%s", "The busiest host is unavailable.");
    else if (!top) snprintf(busy, 128, "%s", "No online hosts reported CPU usage.");
    else {
        char cpu[32];
        aurora_format(top->cpu_pct, cpu);
        snprintf(busy, 128, "%s had the highest CPU usage at %s%%.", top->label, cpu);
    }
}

static void response(int id, int q, const aurora_snapshot *s, char reply[static 512])
{
    char v[AU_FIELD_COUNT][32], offline[192], busy[128];
    for (int i = 0; i < AU_FIELD_COUNT; ++i) aurora_format(s->fields[i], v[i]);
    const char *sync = !s->fields[AU_SYNCED].source ? "unavailable" :
                       s->fields[AU_SYNCED].value ? "in sync" : "still syncing";
    switch (id*3+q) {
    case 0:
        snprintf(reply, 512, "The local block height is %s. The node reports %s. Its tip was %s seconds old at observation. Check the timestamp before relying on that reading.",
                 v[AU_HEIGHT], sync, v[AU_TIP_SECONDS]);
        break;
    case 1: snprintf(reply, 512, "%s", "Start with the chain at left. Peer activity runs through the middle. Look right for host availability and the development queue. The amber label tells you when you're viewing sample data."); break;
    case 2: snprintf(reply, 512, "%s", "Head down the centre aisle to the purple beacon. Astra can walk you through builds and reviews."); break;
    case 3:
        snprintf(reply, 512, "%s changes landed today. %s jobs are in continuous integration and %s items await review. These counts describe different stages.",
                 v[AU_LANDED], v[AU_CI], v[AU_WAITING]);
        break;
    case 4:
        snprintf(reply, 512, "%s%% passed their first gate on the first attempt. A high pass rate still leaves room for a long review queue. I'd check the oldest waiting item next.", v[AU_PASS_PCT]);
        break;
    case 5: snprintf(reply, 512, "%s", "Check row C on the west side. It pairs a development history with a first-pass view. Sol, beside the next row, tracks the hosts running those jobs."); break;
    case 6:
        host_details(s, offline, busy);
        snprintf(reply, 512, "%s of %s hosts report online. %s", v[AU_ONLINE], v[AU_TOTAL], offline);
        break;
    case 7:
        host_details(s, offline, busy);
        snprintf(reply, 512, "%s CPU use alone can't tell us how quickly a build will finish. Check available memory and the job queue too.", busy);
        break;
    case 8: snprintf(reply, 512, "%s", "Look for the mint band on row B. The list on the main wall is a quick summary. The rack lights along the sides are decorative."); break;
    case 9:
        snprintf(reply, 512, "There are %s peer connections. %s came in and %s went out. This view intentionally leaves out individual addresses.",
                 v[AU_PEERS], v[AU_IN], v[AU_OUT]);
        break;
    case 10:
        snprintf(reply, 512, "Receive throughput was %s MiB/s. The 95th percentile round-trip time was %s ms. That means 95%% of the measured round trips took at most that long.", v[AU_RX_MIBPS], v[AU_P95_MS]);
        break;
    default: snprintf(reply, 512, "%s", "The arcs illustrate the layout in simulation. A real snapshot shows aggregate counts only. You won't see anyone's private address on the wall."); break;
    }
}

bool aurora_dialogue_answer(int id, int q, const aurora_snapshot *s,
                            int64_t now, char *out, size_t cap)
{
    if (!out || !cap) return false;
    out[0] = 0;
    if (!s || !s->mode || id < 0 || id >= AURORA_GUIDES || q < -1 || q > 2) return false;
    char reply[512], warning[80] = "";
    if (q == -1) snprintf(reply, 512, "%s", aurora_guides[id].intro);
    else response(id, q, s, reply);
    aurora_status status = aurora_snapshot_status(s, now);
    if (status.is_stale)
        snprintf(warning, sizeof warning, " STALE SNAPSHOT (%llu seconds old).",
                 (unsigned long long)status.age_sec);
    int n = snprintf(out, cap, "%s%s", reply, warning);
    if (n >= 0 && (size_t)n < cap) return true;
    out[0] = 0;
    return false;
}
