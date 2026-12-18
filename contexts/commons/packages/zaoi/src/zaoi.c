#include "zaoi/zaoi.h"

#include <float.h>
#include <math.h>
#include <string.h>

/* Sentinel age for an entity that has never been sent: immediately eligible. */
#define ZAOI_NEVER_SENT_S 1.0e9
/* Slack on the tier-interval gate, absorbs float error in dt sums. */
#define ZAOI_AGE_EPSILON_S 1.0e-9

/* Distance thresholds as fractions of view_radius. Beyond it: HORIZON. */
#define ZAOI_HERO_FRACTION 0.10
#define ZAOI_NEAR_FRACTION 0.35

/* Boosts applied to the tier rate. All are multiplicative, all >= 1. */
#define ZAOI_CONE_BOOST 0.5      /* up to +50% when facing the entity */
#define ZAOI_SPEED_BOOST 0.5     /* up to +50% at or above the speed reference */
#define ZAOI_SPEED_REF_SQ 400.0  /* (20 units/s)^2 */
#define ZAOI_INTERACT_BOOST 2.0

static const double zaoi_hz[4] = {60.0, 15.0, 2.0, 0.2};

static double dot3(zaoi_vec3 a, zaoi_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static zaoi_vec3 sub3(zaoi_vec3 a, zaoi_vec3 b)
{
    return (zaoi_vec3){a.x - b.x, a.y - b.y, a.z - b.z};
}

static bool vec3_finite(zaoi_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

/* The "> 0" tests also reject NaN, since every comparison with NaN is false. */
static bool observer_valid(const zaoi_observer *o)
{
    return o && vec3_finite(o->pos) && vec3_finite(o->forward)
        && isfinite(o->view_radius) && o->view_radius > 0.0
        && isfinite(o->bytes_per_sec) && o->bytes_per_sec > 0.0
        && isfinite(o->burst_bytes) && o->burst_bytes > 0.0;
}

static bool entity_valid(const zaoi_entity *e)
{
    return e && vec3_finite(e->pos) && vec3_finite(e->velocity)
        && e->payload_bytes > 0;
}

static double max_component(zaoi_vec3 v)
{
    double m = fabs(v.x);
    if (fabs(v.y) > m) m = fabs(v.y);
    if (fabs(v.z) > m) m = fabs(v.z);
    return m;
}

static zaoi_vec3 divided(zaoi_vec3 v, double scale)
{
    return (zaoi_vec3){v.x / scale, v.y / scale, v.z / scale};
}

static bool needs_halving(double a, double b)
{
    return (a > 0) != (b > 0) && (fabs(a) > DBL_MAX / 2 || fabs(b) > DBL_MAX / 2);
}

/* Scale before subtracting opposite extremes, then compare distances in
 * units of the radius. Keep the bearing for the cone calculation. */
static zaoi_tier distance_tier(const zaoi_observer *o, const zaoi_entity *e,
                               zaoi_vec3 *to)
{
    zaoi_vec3 a = e->pos, b = o->pos;
    double r = o->view_radius;
    if (needs_halving(a.x, b.x) || needs_halving(a.y, b.y)
        || needs_halving(a.z, b.z)) {
        a = divided(a, 2);
        b = divided(b, 2);
        r /= 2;
    }
    *to = sub3(a, b);
    double m = max_component(*to);
    if (e->interacting || m == 0) return ZAOI_TIER_HERO;
    if (m > r) return ZAOI_TIER_HORIZON;
    zaoi_vec3 relative = divided(*to, r);
    double sq = dot3(relative, relative);
    if (sq <= ZAOI_HERO_FRACTION * ZAOI_HERO_FRACTION) return ZAOI_TIER_HERO;
    if (sq <= ZAOI_NEAR_FRACTION * ZAOI_NEAR_FRACTION) return ZAOI_TIER_NEAR;
    return sq <= 1 ? ZAOI_TIER_FAR : ZAOI_TIER_HORIZON;
}

/* Positive part of squared cosine, independent of vector magnitudes. */
static double alignment(zaoi_vec3 forward, zaoi_vec3 to)
{
    double f = max_component(forward), m = max_component(to);
    if (f == 0 || m == 0) return 0;
    forward = divided(forward, f);
    to = divided(to, m);
    double d = dot3(forward, to);
    if (d <= 0) return 0;
    double sq = d * d / (dot3(forward, forward) * dot3(to, to));
    return sq < 1 ? sq : 1;
}

static double speed_factor(zaoi_vec3 v)
{
    if (max_component(v) >= 20.0) return 1.0;
    double ratio = dot3(v, v) / ZAOI_SPEED_REF_SQ;
    return ratio < 1 ? ratio : 1;
}

double zaoi_tier_hz(zaoi_tier tier)
{
    return (unsigned)tier < 4u ? zaoi_hz[tier] : 0.0;
}

zaoi_tier zaoi_classify(const zaoi_observer *obs, const zaoi_entity *e,
                        double *rate_hz)
{
    if (rate_hz) *rate_hz = 0.0;
    if (!observer_valid(obs) || !entity_valid(e)) return ZAOI_TIER_HORIZON;
    zaoi_vec3 to;
    zaoi_tier tier = distance_tier(obs, e, &to);
    if (rate_hz) {
        double cone = 1.0 + ZAOI_CONE_BOOST * alignment(obs->forward, to);
        double speed = 1.0 + ZAOI_SPEED_BOOST * speed_factor(e->velocity);
        double interact = e->interacting ? ZAOI_INTERACT_BOOST : 1.0;
        *rate_hz = zaoi_hz[tier] * cone * speed * interact;
    }
    return tier;
}

bool zaoi_scheduler_init(zaoi_scheduler *s, const zaoi_observer *obs)
{
    if (!s || !observer_valid(obs)) return false;
    zaoi_observer copy = *obs;
    memset(s, 0, sizeof *s);
    s->observer = copy;
    s->tokens = copy.burst_bytes;
    return true;
}

bool zaoi_scheduler_set_observer(zaoi_scheduler *s, const zaoi_observer *obs)
{
    if (!s || !observer_valid(obs)) return false;
    s->observer = *obs;
    if (s->tokens > obs->burst_bytes) s->tokens = obs->burst_bytes;
    return true;
}

size_t zaoi_tracked(const zaoi_scheduler *s)
{
    return s ? s->count : 0;
}

static zaoi_slot *find_slot(zaoi_scheduler *s, uint32_t id)
{
    for (size_t i = 0; i < s->count; i++)
        if (s->slots[i].e.id == id) return &s->slots[i];
    return NULL;
}

bool zaoi_upsert(zaoi_scheduler *s, const zaoi_entity *e)
{
    if (!s || !entity_valid(e)) return false;
    zaoi_slot *slot = find_slot(s, e->id);
    if (!slot) {
        if (s->count == ZAOI_MAX_ENTITIES) return false;
        slot = &s->slots[s->count++];
        memset(slot, 0, sizeof *slot);
        slot->age_s = ZAOI_NEVER_SENT_S;
    }
    slot->e = *e;
    slot->e.dirty_mask = 0;
    slot->pending_mask |= e->dirty_mask;
    return true;
}

bool zaoi_remove(zaoi_scheduler *s, uint32_t id)
{
    if (!s) return false;
    zaoi_slot *slot = find_slot(s, id);
    if (!slot) return false;
    *slot = s->slots[--s->count];  /* swap-remove keeps the array dense */
    return true;
}

static bool schedule_args_valid(const zaoi_scheduler *s, double dt,
                                size_t max_bytes, const zaoi_packet *out)
{
    return s && out && isfinite(dt) && dt >= 0.0 && max_bytes > 0;
}

static void refill(zaoi_scheduler *s, double dt)
{
    double rate = s->observer.bytes_per_sec;
    double burst = s->observer.burst_bytes;
    if (dt > 1 && rate >= DBL_MAX / dt) {
        s->tokens = burst;
        return;
    }
    double credit = rate * dt;
    s->tokens = credit >= burst - s->tokens ? burst : s->tokens + credit;
}

/* Accumulate priority for dirty entities and collect the ones whose tier
 * interval has elapsed. Returns how many were collected into ready[]. */
static size_t accumulate(zaoi_scheduler *s, double dt, uint16_t *ready)
{
    size_t n = 0;
    for (size_t i = 0; i < s->count; i++) {
        zaoi_slot *slot = &s->slots[i];
        if (slot->age_s < 5.0) slot->age_s += dt;
        if (slot->pending_mask == 0) continue;

        double rate = 0.0;
        zaoi_tier tier = zaoi_classify(&s->observer, &slot->e, &rate);
        /* Even a maximal tick leaves room for a full queue of updates. */
        double cap = DBL_MAX / (270.0 * ZAOI_MAX_ENTITIES * 2);
        double gain = rate * (dt < cap ? dt : cap);
        slot->priority = slot->priority >= DBL_MAX - gain
            ? DBL_MAX : slot->priority + gain;
        double interval = 1.0 / zaoi_hz[tier];
        if (slot->age_s + ZAOI_AGE_EPSILON_S >= interval)
            ready[n++] = (uint16_t)i;
    }
    return n;
}

/* True when slot a ranks strictly before slot b: higher priority first, then
 * lower id. The order is total, so the selection is deterministic. */
static bool ranks_before(const zaoi_scheduler *s, uint16_t a, uint16_t b)
{
    const zaoi_slot *x = &s->slots[a], *y = &s->slots[b];
    if (x->priority != y->priority) return x->priority > y->priority;
    return x->e.id < y->e.id;
}

/* Max-heap keyed on "worst first", so repeated extraction leaves the best
 * entry at index 0. Heapsort is in place and allocates nothing. */
static void sift_down(const zaoi_scheduler *s, uint16_t *v, size_t n, size_t i)
{
    for (;;) {
        size_t top = i, l = 2 * i + 1, r = l + 1;
        if (l < n && ranks_before(s, v[top], v[l])) top = l;
        if (r < n && ranks_before(s, v[top], v[r])) top = r;
        if (top == i) return;
        uint16_t tmp = v[i];
        v[i] = v[top];
        v[top] = tmp;
        i = top;
    }
}

static void rank_sort(const zaoi_scheduler *s, uint16_t *v, size_t n)
{
    for (size_t i = n / 2; i-- > 0;) sift_down(s, v, n, i);
    for (size_t end = n; end-- > 1;) {
        uint16_t tmp = v[0];
        v[0] = v[end];
        v[end] = tmp;
        sift_down(s, v, end, 0);
    }
}

/* Pack ranked entries greedily while they fit in limit. Returns bytes used. */
static size_t emit_ranked(zaoi_scheduler *s, const uint16_t *v, size_t n,
                          size_t limit, size_t packet_cap, zaoi_packet *out)
{
    size_t bytes = 0, dropped = 0;
    for (size_t k = 0; k < n; k++) {
        zaoi_slot *slot = &s->slots[v[k]];
        uint64_t cost = (uint64_t)slot->e.payload_bytes + ZAOI_ENTRY_HEADER_BYTES;
        if (cost > packet_cap || (double)cost > s->observer.burst_bytes) {
            dropped++;
            continue;
        }
        if (cost > limit - bytes) {
            /* Save refills for the highest-ranked sendable entry. */
            if (bytes == 0) {
                dropped += n - k;
                break;
            }
            dropped++;
            continue;
        }
        out->ids[out->count] = slot->e.id;
        out->dirty_masks[out->count] = slot->pending_mask;
        out->count++;
        bytes += (size_t)cost;
        slot->pending_mask = 0;
        slot->priority = 0.0;
        slot->age_s = 0.0;
    }
    out->dropped_count = dropped;
    return bytes;
}

/* Whole bytes available this tick, capped at the packet limit. */
static size_t tick_limit(double tokens, size_t max_bytes)
{
    if (tokens >= (double)max_bytes) return max_bytes;
    return (size_t)tokens;
}

bool zaoi_schedule_packet(zaoi_scheduler *s, double dt, size_t max_packet_bytes,
                          zaoi_packet *out)
{
    if (!schedule_args_valid(s, dt, max_packet_bytes, out)) return false;
    memset(out, 0, sizeof *out);

    refill(s, dt);
    size_t limit = tick_limit(s->tokens, max_packet_bytes);

    uint16_t ready[ZAOI_MAX_ENTITIES];
    size_t n = accumulate(s, dt, ready);
    rank_sort(s, ready, n);

    size_t bytes = emit_ranked(s, ready, n, limit, max_packet_bytes, out);
    s->tokens -= (double)bytes;
    out->bytes = bytes;
    out->budget_utilization = limit ? (double)bytes / (double)limit : 0.0;
    return true;
}
