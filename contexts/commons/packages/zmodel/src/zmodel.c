/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: physical model contract, typed port compatibility, fidelity
 * selection, and the RC-thermal DC-actuator sample.
 */
#include "zmodel/zmodel.h"

#include <stddef.h>
#include <string.h>

static_assert(sizeof(struct zmod_sample_state) == ZMOD_SAMPLE_STATE_BYTES,
              "sample state is 56 bytes");
static_assert(offsetof(struct zmod_sample_state, logic) == 48,
              "sample state has no padding before logic");

enum {
    ZMOD_SNAP_HEAD = 32,
    ZMOD_SNAP_TAIL = 8,
    SM_RC_US = 100000,
    SM_LA_DIV = 50000,
    SM_KE_DIV = 10,
    SM_RA = 2,
    SM_KT_DIV = 10,
    SM_B_DIV = 1000,
    SM_J_DIV = 10000,
    SM_L1_GAIN = 2,
    SM_L1_TAU_US = 50000,
    SM_TH_DEN = 50000000,
    SM_COOL = 1000,
    SM_I_CAP = 100000000,
    SM_V_CAP = 100000000,
    SM_W_CAP_HI = 1000000000000LL,
    SM_TEMP0_MK = 293150,
    SM_LOGIC_RUN = 1,
    SM_LOGIC_HOLD = 3,
    SM_EV_LOGIC = 1
};

static bool zmod_finite(double v)
{
    if (v != v)
        return false;
    if (v > 1.0e300)
        return false;
    if (v < -1.0e300)
        return false;
    return true;
}

uint64_t zmod_fnv1a64(const void *data, uint32_t n)
{
    const uint8_t *p = data;
    uint64_t h = UINT64_C(14695981039346656037);
    uint32_t i;

    if (p == NULL)
        return h;
    for (i = 0; i < n; i++) {
        h ^= p[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

uint32_t zmod_fidelity_edge_bit(enum zmod_fidelity from_fid,
                                enum zmod_fidelity to_fid)
{
    int from_i = (int)from_fid;
    int to_i = (int)to_fid;
    int idx;

    if (from_i < 0 || from_i >= ZMOD_FIDELITY_COUNT)
        return 0;
    if (to_i < 0 || to_i >= ZMOD_FIDELITY_COUNT)
        return 0;
    idx = from_i * ZMOD_FIDELITY_COUNT + to_i;
    return 1u << idx;
}

static bool zmod_name_ok(const char *name)
{
    int i;

    if (name[0] == '\0')
        return false;
    for (i = 0; i < ZMOD_NAME_CAP; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '\0')
            return true;
        if (c < 0x20 || c > 0x7e)
            return false;
    }
    return false;
}

static bool zmod_profile_ok(enum zmod_profile profile)
{
    if (profile == ZMOD_PROFILE_DETERMINISTIC)
        return true;
    if (profile == ZMOD_PROFILE_INTERACTIVE)
        return true;
    if (profile == ZMOD_PROFILE_ENGINEERING)
        return true;
    return false;
}

static bool zmod_mask_ok(uint32_t mask)
{
    if (mask == 0)
        return false;
    if ((mask & ~0x1fu) != 0)
        return false;
    return true;
}

static bool zmod_state_bytes_ok(uint32_t n)
{
    if (n == 0)
        return false;
    if (n > 65536u)
        return false;
    return true;
}

static bool zmod_range_ok(const struct zmod_desc *d)
{
    if (!zmod_finite(d->min_dt_s))
        return false;
    if (!zmod_finite(d->max_dt_s))
        return false;
    if (d->min_dt_s <= 0.0)
        return false;
    if (d->max_dt_s < d->min_dt_s)
        return false;
    if (!zmod_finite(d->valid_min))
        return false;
    if (!zmod_finite(d->valid_max))
        return false;
    if (d->valid_min > d->valid_max)
        return false;
    return true;
}

static bool zmod_port_one(const struct zmod_port *port)
{
    if ((unsigned)port->domain > (unsigned)ZMOD_DOM_ACOUSTIC)
        return false;
    if ((unsigned)port->dir > (unsigned)ZMOD_PORT_BIDIR)
        return false;
    return true;
}

static bool zmod_ports_ok(const struct zmod_desc *d)
{
    uint32_t i;
    uint32_t j;

    if (d->port_count > ZMOD_PORT_CAP)
        return false;
    if (d->port_count > 0 && d->ports == NULL)
        return false;
    for (i = 0; i < d->port_count; i++) {
        if (!zmod_port_one(&d->ports[i]))
            return false;
        for (j = 0; j < i; j++) {
            if (d->ports[j].id == d->ports[i].id)
                return false;
        }
    }
    return true;
}

bool zmod_validate_desc(const struct zmod_desc *d)
{
    if (d == NULL)
        return false;
    if (d->version == 0)
        return false;
    if (!zmod_name_ok(d->name))
        return false;
    if (!zmod_state_bytes_ok(d->state_bytes))
        return false;
    if (!zmod_profile_ok(d->required_profile))
        return false;
    if (!zmod_mask_ok(d->supported_fidelity_mask))
        return false;
    if (!zmod_range_ok(d))
        return false;
    if (!zmod_ports_ok(d))
        return false;
    return true;
}

static bool zmod_si_eq(const int8_t *a, const int8_t *b)
{
    int i;

    for (i = 0; i < ZMOD_SI_BASES; i++) {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

static bool zmod_dir_ok(enum zmod_port_dir a, enum zmod_port_dir b)
{
    if (a == ZMOD_PORT_BIDIR)
        return true;
    if (b == ZMOD_PORT_BIDIR)
        return true;
    if (a == ZMOD_PORT_OUT && b == ZMOD_PORT_IN)
        return true;
    if (a == ZMOD_PORT_IN && b == ZMOD_PORT_OUT)
        return true;
    return false;
}

static bool zmod_ports_match(const struct zmod_port *a, const struct zmod_port *b)
{
    if (a->domain != b->domain)
        return false;
    if (!zmod_si_eq(a->si_exp, b->si_exp))
        return false;
    if (!zmod_dir_ok(a->dir, b->dir))
        return false;
    return true;
}

bool zmod_port_can_connect(const struct zmod_port *a, const struct zmod_port *b,
                           bool *out_ok)
{
    if (a == NULL || b == NULL || out_ok == NULL)
        return false;
    if (!zmod_port_one(a) || !zmod_port_one(b))
        return false;
    *out_ok = zmod_ports_match(a, b);
    return true;
}

static bool zmod_fid_supported(const struct zmod_desc *d, int fid)
{
    if (fid < 0 || fid >= ZMOD_FIDELITY_COUNT)
        return false;
    if ((d->supported_fidelity_mask & (1u << fid)) == 0)
        return false;
    return true;
}

bool zmod_estimate_cost_us(const struct zmod_desc *d, enum zmod_fidelity fid,
                           uint32_t steps, double *out_us)
{
    uint32_t unit;
    uint64_t prod;

    if (out_us == NULL)
        return false;
    if (!zmod_validate_desc(d))
        return false;
    if (!zmod_fid_supported(d, (int)fid))
        return false;
    unit = d->cost_us_per_step[fid];
    if (unit != 0 && (uint64_t)steps > (UINT64_C(1) << 53) / unit)
        return false;
    prod = (uint64_t)unit * (uint64_t)steps;
    *out_us = (double)prod;
    return true;
}

static bool zmod_radii_ok(const struct zmod_fid_policy *pol)
{
    if (!zmod_finite(pol->radius_l1_m))
        return false;
    if (!zmod_finite(pol->radius_l2_m))
        return false;
    if (!zmod_finite(pol->radius_l3_m))
        return false;
    if (pol->radius_l3_m < 0.0)
        return false;
    if (pol->radius_l3_m > pol->radius_l2_m)
        return false;
    if (pol->radius_l2_m > pol->radius_l1_m)
        return false;
    return true;
}

static bool zmod_dwell_ok(double dwell, double min_dwell)
{
    if (!zmod_finite(dwell) || dwell < 0.0)
        return false;
    if (!zmod_finite(min_dwell) || min_dwell < 0.0)
        return false;
    return true;
}

static int zmod_band(const struct zmod_fid_policy *pol, double dist)
{
    int target = (int)ZMOD_FID_L0_DORMANT;

    if (dist <= pol->radius_l1_m)
        target = (int)ZMOD_FID_L1_BEHAVIORAL;
    if (dist <= pol->radius_l2_m)
        target = (int)ZMOD_FID_L2_COMPONENT;
    if (dist <= pol->radius_l3_m)
        target = (int)ZMOD_FID_L3_ENGINEERING;
    return target;
}

static int zmod_apply_flags(int target, bool interacting, bool eng_req)
{
    if (interacting && target < (int)ZMOD_FID_L1_BEHAVIORAL)
        target = (int)ZMOD_FID_L1_BEHAVIORAL;
    if (eng_req && target < (int)ZMOD_FID_L3_ENGINEERING)
        target = (int)ZMOD_FID_L3_ENGINEERING;
    return target;
}

static int zmod_clamp_supported(const struct zmod_desc *d, int target, int floor)
{
    int cursor = target;

    if (cursor > (int)ZMOD_FID_L4_SCIENTIFIC)
        cursor = (int)ZMOD_FID_L4_SCIENTIFIC;
    while (cursor >= floor) {
        if (zmod_fid_supported(d, cursor))
            return cursor;
        cursor--;
    }
    return -1;
}

static int zmod_toward(int cur, int target)
{
    if (target > cur)
        return cur + 1;
    if (target < cur)
        return cur - 1;
    return cur;
}

static int zmod_hold_dwell(int cur, int next, double dwell, double min_dwell)
{
    if (next == cur)
        return cur;
    if (dwell < min_dwell)
        return cur;
    return next;
}

static bool zmod_edge_ok(const struct zmod_fid_policy *pol, int cur, int next)
{
    uint32_t bit;

    if (next == cur)
        return true;
    bit = zmod_fidelity_edge_bit((enum zmod_fidelity)cur, (enum zmod_fidelity)next);
    if (bit == 0)
        return false;
    if ((pol->allowed_transitions & bit) == 0)
        return false;
    return true;
}

static bool zmod_select_ready(const struct zmod_desc *d,
                              const struct zmod_fid_policy *pol,
                              enum zmod_fidelity cur, double dwell_s,
                              double dist_m, enum zmod_fidelity *out_next)
{
    if (out_next == NULL || pol == NULL)
        return false;
    if (!zmod_validate_desc(d))
        return false;
    if (!zmod_fid_supported(d, (int)cur))
        return false;
    if (!zmod_finite(dist_m) || dist_m < 0.0)
        return false;
    if (!zmod_dwell_ok(dwell_s, pol->min_dwell_s))
        return false;
    if (!zmod_radii_ok(pol))
        return false;
    return true;
}

bool zmod_fidelity_select(const struct zmod_desc *d,
                          const struct zmod_fid_policy *pol,
                          enum zmod_fidelity cur, double dwell_s, double dist_m,
                          bool interacting, bool eng_req,
                          enum zmod_fidelity *out_next)
{
    int cur_i;
    int target;
    int stepped;
    int next;
    int floor;

    if (!zmod_select_ready(d, pol, cur, dwell_s, dist_m, out_next))
        return false;
    if (eng_req && !zmod_fid_supported(d, (int)ZMOD_FID_L3_ENGINEERING))
        return false;
    cur_i = (int)cur;
    target = zmod_apply_flags(zmod_band(pol, dist_m), interacting, eng_req);
    floor = 0;
    if (eng_req)
        floor = (int)ZMOD_FID_L3_ENGINEERING;
    target = zmod_clamp_supported(d, target, floor);
    if (target < 0)
        return false;
    stepped = zmod_toward(cur_i, target);
    if (!zmod_edge_ok(pol, cur_i, stepped) || !zmod_fid_supported(d, stepped))
        stepped = cur_i;
    next = zmod_hold_dwell(cur_i, stepped, dwell_s, pol->min_dwell_s);
    /* Engineering work reports L3 or higher. Distance, a missing edge,
     * and a short dwell must not keep or demote below that floor.
     * L3 support was refused above. */
    if (eng_req && next < (int)ZMOD_FID_L3_ENGINEERING)
        next = (int)ZMOD_FID_L3_ENGINEERING;
    *out_next = (enum zmod_fidelity)next;
    return true;
}

static bool zmod_dt_ok(const struct zmod_desc *d, double dt)
{
    if (!zmod_finite(dt))
        return false;
    if (dt < d->min_dt_s)
        return false;
    if (dt > d->max_dt_s)
        return false;
    return true;
}

static bool zmod_efforts_ok(const struct zmod_desc *d, const double *effort_in)
{
    uint32_t i;

    if (d->port_count == 0)
        return true;
    if (effort_in == NULL)
        return false;
    for (i = 0; i < d->port_count; i++) {
        if (!zmod_finite(effort_in[i]))
            return false;
    }
    return true;
}

static bool zmod_ops_ready(const struct zmod_ops *ops)
{
    if (ops == NULL)
        return false;
    if (ops->init == NULL || ops->step == NULL)
        return false;
    if (ops->event == NULL || ops->snapshot == NULL)
        return false;
    if (ops->restore == NULL)
        return false;
    return true;
}

static bool zmod_init_ready(const struct zmod_instance *inst,
                            const struct zmod_desc *desc,
                            const struct zmod_ops *ops, void *state,
                            uint32_t state_cap, enum zmod_fidelity fidelity)
{
    if (inst == NULL || state == NULL)
        return false;
    if (!zmod_ops_ready(ops))
        return false;
    if (!zmod_validate_desc(desc))
        return false;
    if (state_cap < desc->state_bytes)
        return false;
    if (!zmod_fid_supported(desc, (int)fidelity))
        return false;
    return true;
}

bool zmod_instance_init(struct zmod_instance *inst, const struct zmod_desc *desc,
                        const struct zmod_ops *ops, void *state,
                        uint32_t state_cap, enum zmod_fidelity fidelity)
{
    struct zmod_instance built;

    if (!zmod_init_ready(inst, desc, ops, state, state_cap, fidelity))
        return false;
    if (!ops->init(state, desc->state_bytes, desc, fidelity))
        return false;
    built.desc = desc;
    built.ops = ops;
    built.state = state;
    built.state_cap = state_cap;
    built.fidelity = fidelity;
    built.revision = 1;
    built.state_hash = zmod_fnv1a64(state, desc->state_bytes);
    built.time_s = 0.0;
    *inst = built;
    return true;
}

static bool zmod_time_advance(double time_s, double dt, double *out_time)
{
    volatile double sum = time_s + dt;

    if (!zmod_finite(sum))
        return false;
    *out_time = sum;
    return true;
}

bool zmod_instance_step(struct zmod_instance *inst, double dt,
                        const double *effort_in, double *effort_out)
{
    double next_time;

    if (inst == NULL || inst->desc == NULL || inst->ops == NULL)
        return false;
    if (inst->state == NULL || inst->ops->step == NULL)
        return false;
    if (inst->state_cap < inst->desc->state_bytes)
        return false;
    if (inst->revision == UINT64_MAX)
        return false;
    if (!zmod_dt_ok(inst->desc, dt))
        return false;
    if (!zmod_efforts_ok(inst->desc, effort_in))
        return false;
    if (!zmod_time_advance(inst->time_s, dt, &next_time))
        return false;
    if (!inst->ops->step(inst->state, inst->desc->state_bytes, inst->desc,
                         inst->fidelity, dt, effort_in, effort_out))
        return false;
    inst->time_s = next_time;
    inst->revision += 1;
    inst->state_hash = zmod_fnv1a64(inst->state, inst->desc->state_bytes);
    return true;
}

bool zmod_instance_event(struct zmod_instance *inst, uint32_t code,
                         const void *payload, uint32_t payload_bytes)
{
    if (inst == NULL || inst->desc == NULL || inst->ops == NULL)
        return false;
    if (inst->state == NULL || inst->ops->event == NULL)
        return false;
    if (inst->state_cap < inst->desc->state_bytes)
        return false;
    if (payload_bytes > 0 && payload == NULL)
        return false;
    if (inst->revision == UINT64_MAX)
        return false;
    if (!inst->ops->event(inst->state, inst->desc->state_bytes, code, payload,
                          payload_bytes))
        return false;
    inst->revision += 1;
    inst->state_hash = zmod_fnv1a64(inst->state, inst->desc->state_bytes);
    return true;
}

static void zmod_wr_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void zmod_wr_u64(uint8_t *p, uint64_t v)
{
    uint32_t i;

    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static uint32_t zmod_rd_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t zmod_rd_u64(const uint8_t *p)
{
    uint64_t v = 0;
    uint32_t i;

    for (i = 0; i < 8; i++)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static uint32_t zmod_snap_need(uint32_t state_bytes)
{
    return ZMOD_SNAP_HEAD + state_bytes + ZMOD_SNAP_TAIL;
}

static bool zmod_magic_ok(const uint8_t *p)
{
    if (p[0] != (uint8_t)'Z')
        return false;
    if (p[1] != (uint8_t)'M')
        return false;
    if (p[2] != (uint8_t)'D')
        return false;
    if (p[3] != (uint8_t)'1')
        return false;
    return true;
}

bool zmod_instance_snapshot(const struct zmod_instance *inst, void *buf,
                            uint32_t buf_bytes, uint32_t *out_bytes)
{
    uint8_t *raw;
    uint32_t n;
    uint32_t need;
    uint64_t hash;
    uint64_t time_bits;

    if (inst == NULL || inst->desc == NULL || inst->ops == NULL)
        return false;
    if (inst->state == NULL || buf == NULL || out_bytes == NULL)
        return false;
    if (inst->ops->snapshot == NULL)
        return false;
    if (inst->state_cap < inst->desc->state_bytes)
        return false;
    n = inst->desc->state_bytes;
    need = zmod_snap_need(n);
    if (buf_bytes < need)
        return false;
    raw = buf;
    if (!inst->ops->snapshot(inst->state, n, raw + ZMOD_SNAP_HEAD, n))
        return false;
    hash = zmod_fnv1a64(raw + ZMOD_SNAP_HEAD, n);
    memcpy(&time_bits, &inst->time_s, sizeof time_bits);
    raw[0] = (uint8_t)'Z';
    raw[1] = (uint8_t)'M';
    raw[2] = (uint8_t)'D';
    raw[3] = (uint8_t)'1';
    zmod_wr_u32(raw + 4, (uint32_t)inst->fidelity);
    zmod_wr_u64(raw + 8, inst->revision);
    zmod_wr_u64(raw + 16, time_bits);
    zmod_wr_u32(raw + 24, n);
    zmod_wr_u32(raw + 28, 0);
    zmod_wr_u64(raw + ZMOD_SNAP_HEAD + n, hash);
    *out_bytes = need;
    return true;
}

static bool zmod_snap_parse(const struct zmod_instance *inst, const uint8_t *raw,
                            uint32_t buf_bytes, uint32_t *fid, uint64_t *rev,
                            uint64_t *time_bits)
{
    uint32_t n;
    uint32_t got;
    uint64_t hash;

    n = inst->desc->state_bytes;
    if (buf_bytes != zmod_snap_need(n))
        return false;
    if (!zmod_magic_ok(raw))
        return false;
    got = zmod_rd_u32(raw + 24);
    if (got != n)
        return false;
    if (zmod_rd_u32(raw + 28) != 0)
        return false;
    *fid = zmod_rd_u32(raw + 4);
    if (!zmod_fid_supported(inst->desc, (int)*fid))
        return false;
    hash = zmod_fnv1a64(raw + ZMOD_SNAP_HEAD, n);
    if (hash != zmod_rd_u64(raw + ZMOD_SNAP_HEAD + n))
        return false;
    *rev = zmod_rd_u64(raw + 8);
    *time_bits = zmod_rd_u64(raw + 16);
    return true;
}

bool zmod_instance_restore(struct zmod_instance *inst, const void *buf,
                           uint32_t buf_bytes)
{
    const uint8_t *raw;
    uint32_t fid = 0;
    uint64_t rev = 0;
    uint64_t time_bits = 0;
    uint32_t n;
    double time_s;

    if (inst == NULL || inst->desc == NULL || inst->ops == NULL)
        return false;
    if (inst->state == NULL || buf == NULL || inst->ops->restore == NULL)
        return false;
    if (inst->state_cap < inst->desc->state_bytes)
        return false;
    raw = buf;
    if (!zmod_snap_parse(inst, raw, buf_bytes, &fid, &rev, &time_bits))
        return false;
    memcpy(&time_s, &time_bits, sizeof time_s);
    if (!zmod_finite(time_s))
        return false;
    n = inst->desc->state_bytes;
    if (!inst->ops->restore(inst->state, n, raw + ZMOD_SNAP_HEAD, n))
        return false;
    inst->fidelity = (enum zmod_fidelity)fid;
    inst->revision = rev;
    inst->time_s = time_s;
    inst->state_hash = zmod_fnv1a64(inst->state, n);
    return true;
}

static bool zmod_xfer_apply(struct zmod_instance *inst, enum zmod_fidelity prev,
                            enum zmod_fidelity next, const struct zmod_xfer *xfer)
{
    if ((int)next >= (int)prev)
        return true;
    if (xfer == NULL || xfer->fn == NULL)
        return false;
    return xfer->fn(inst->state, inst->desc->state_bytes, prev, next, xfer->user);
}

static bool zmod_xition_ready(const struct zmod_instance *inst,
                              enum zmod_fidelity next, double dwell_s,
                              const struct zmod_fid_policy *pol)
{
    if (inst == NULL || inst->desc == NULL || pol == NULL)
        return false;
    if (inst->state == NULL)
        return false;
    if (inst->state_cap < inst->desc->state_bytes)
        return false;
    if (!zmod_validate_desc(inst->desc))
        return false;
    if (!zmod_fid_supported(inst->desc, (int)inst->fidelity))
        return false;
    if (!zmod_fid_supported(inst->desc, (int)next))
        return false;
    if (!zmod_dwell_ok(dwell_s, pol->min_dwell_s))
        return false;
    return true;
}

bool zmod_fidelity_transition(struct zmod_instance *inst, enum zmod_fidelity next,
                              double dwell_s, const struct zmod_fid_policy *pol,
                              const struct zmod_xfer *xfer)
{
    enum zmod_fidelity prev;

    if (!zmod_xition_ready(inst, next, dwell_s, pol))
        return false;
    prev = inst->fidelity;
    if (next == prev)
        return true;
    if (dwell_s < pol->min_dwell_s)
        return false;
    if (!zmod_edge_ok(pol, (int)prev, (int)next))
        return false;
    if (inst->revision == UINT64_MAX)
        return false;
    if (!zmod_xfer_apply(inst, prev, next, xfer))
        return false;
    if (xfer != NULL && xfer->fn != NULL && (int)next > (int)prev) {
        if (!xfer->fn(inst->state, inst->desc->state_bytes, prev, next,
                      xfer->user))
            return false;
    }
    inst->fidelity = next;
    inst->revision += 1;
    inst->state_hash = zmod_fnv1a64(inst->state, inst->desc->state_bytes);
    return true;
}

static const struct zmod_port zmod_sample_ports[4] = {
    {.id = 1,
     .domain = ZMOD_DOM_ELECTRICAL,
     .dir = ZMOD_PORT_IN,
     .si_exp = {2, 1, -3, -1, 0, 0, 0}},
    {.id = 2,
     .domain = ZMOD_DOM_ROTATIONAL,
     .dir = ZMOD_PORT_OUT,
     .si_exp = {2, 1, -2, 0, 0, 0, 0}},
    {.id = 3,
     .domain = ZMOD_DOM_THERMAL,
     .dir = ZMOD_PORT_IN,
     .si_exp = {0, 0, 0, 0, 1, 0, 0}},
    {.id = 4,
     .domain = ZMOD_DOM_THERMAL,
     .dir = ZMOD_PORT_OUT,
     .si_exp = {0, 0, 0, 0, 1, 0, 0}},
};

static const struct zmod_desc zmod_sample_desc_value = {
    .id = UINT64_C(0x52435441),
    .name = "rc-thermal-dc-actuator",
    .version = 1,
    .state_bytes = ZMOD_SAMPLE_STATE_BYTES,
    .required_profile = ZMOD_PROFILE_ENGINEERING,
    .supported_fidelity_mask = 0x0fu,
    .min_dt_s = 1.0e-4,
    .max_dt_s = 0.05,
    .valid_min = 0.0,
    .valid_max = 1000.0,
    .cost_us_per_step = {2, 8, 25, 90, 0},
    .ports = zmod_sample_ports,
    .port_count = 4,
};

const struct zmod_desc *zmod_sample_desc(void)
{
    return &zmod_sample_desc_value;
}

static bool sm_is_sample(const void *state, uint32_t state_bytes)
{
    if (state == NULL)
        return false;
    if (state_bytes != sizeof(struct zmod_sample_state))
        return false;
    return true;
}

static bool sm_init(void *state, uint32_t state_bytes, const struct zmod_desc *desc,
                    enum zmod_fidelity fidelity)
{
    struct zmod_sample_state st;

    (void)desc;
    if (!sm_is_sample(state, state_bytes))
        return false;
    if ((unsigned)fidelity > (unsigned)ZMOD_FID_L3_ENGINEERING)
        return false;
    memset(&st, 0, sizeof st);
    st.temp_mK = SM_TEMP0_MK;
    st.logic = SM_LOGIC_RUN;
    memcpy(state, &st, sizeof st);
    return true;
}

static bool sm_round(double v, double scale, int64_t *out)
{
    volatile double scaled;
    volatile double bumped;

    if (!zmod_finite(v) || !zmod_finite(scale))
        return false;
    scaled = v * scale;
    if (!zmod_finite(scaled))
        return false;
    if (scaled >= 0.0)
        bumped = scaled + 0.5;
    else
        bumped = scaled - 0.5;
    if (bumped > 9.0e18 || bumped < -9.0e18)
        return false;
    *out = (int64_t)bumped;
    return true;
}

static int64_t sm_muldiv(int64_t num, int64_t factor, int64_t den)
{
    int neg = 0;
    int64_t q;
    int64_t r;

    if (den <= 0)
        return 0;
    if (num == INT64_MIN || factor == INT64_MIN)
        return 0;
    if (factor < 0) {
        neg = 1;
        factor = -factor;
    }
    if (num < 0) {
        neg ^= 1;
        num = -num;
    }
    q = num / den;
    r = num % den;
    q = q * factor + (r * factor) / den;
    if (neg)
        return -q;
    return q;
}

static int64_t sm_clamp(int64_t v, int64_t lo, int64_t hi)
{
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
}

static bool sm_dt_us(double dt, int64_t *us)
{
    if (!sm_round(dt, 1000000.0, us))
        return false;
    if (*us <= 0 || *us > 1000000)
        return false;
    return true;
}

static bool sm_inputs(const double *effort_in, int64_t *vin, int64_t *load,
                      int64_t *tamb)
{
    if (effort_in == NULL)
        return false;
    if (!sm_round(effort_in[0], 1000000.0, vin))
        return false;
    if (!sm_round(effort_in[1], 1000000.0, load))
        return false;
    if (!sm_round(effort_in[2], 1000.0, tamb))
        return false;
    *vin = sm_clamp(*vin, -SM_V_CAP, SM_V_CAP);
    *load = sm_clamp(*load, -10000000, 10000000);
    *tamb = sm_clamp(*tamb, 0, 1000000);
    return true;
}

static void sm_behavioral(struct zmod_sample_state *st, int64_t vin, int64_t dt)
{
    int64_t target;
    int64_t dw;

    if (st->logic == 0 || st->logic == 2)
        vin = 0;
    target = sm_clamp(vin * SM_L1_GAIN, -SM_W_CAP_HI, SM_W_CAP_HI);
    if (st->logic == SM_LOGIC_HOLD)
        return;
    dw = sm_muldiv(target - st->w_urad_s, dt, SM_L1_TAU_US);
    st->w_urad_s = sm_clamp(st->w_urad_s + dw, -SM_W_CAP_HI, SM_W_CAP_HI);
    st->th_urad += sm_muldiv(st->w_urad_s, dt, 1000000);
}

static void sm_electrical(struct zmod_sample_state *st, int64_t vin, int64_t dt)
{
    int64_t dv;
    int64_t back;
    int64_t verr;
    int64_t di;

    if (st->logic == 0 || st->logic == 2)
        vin = 0;
    dv = sm_muldiv(vin - st->v_uV, dt, SM_RC_US);
    st->v_uV = sm_clamp(st->v_uV + dv, -SM_V_CAP, SM_V_CAP);
    back = sm_muldiv(st->w_urad_s, 1, SM_KE_DIV);
    verr = st->v_uV - SM_RA * st->i_uA - back;
    di = sm_muldiv(verr, dt, SM_LA_DIV);
    st->i_uA = sm_clamp(st->i_uA + di, -SM_I_CAP, SM_I_CAP);
}

static void sm_mechanical(struct zmod_sample_state *st, int64_t load, int64_t dt)
{
    int64_t torque;
    int64_t drag;
    int64_t net;
    int64_t dw;

    if (st->logic == SM_LOGIC_HOLD)
        return;
    torque = sm_muldiv(st->i_uA, 1, SM_KT_DIV);
    drag = sm_muldiv(st->w_urad_s, 1, SM_B_DIV);
    net = torque - drag - load;
    dw = sm_muldiv(net, dt, SM_J_DIV);
    st->w_urad_s = sm_clamp(st->w_urad_s + dw, -SM_W_CAP_HI, SM_W_CAP_HI);
    st->th_urad += sm_muldiv(st->w_urad_s, dt, 1000000);
}

static void sm_thermal(struct zmod_sample_state *st, int64_t tamb, int64_t dt)
{
    int64_t loss;
    int64_t cool;
    int64_t net;
    int64_t dtemp;

    loss = sm_muldiv(st->i_uA, st->i_uA, 1000000) * SM_RA;
    cool = (st->temp_mK - tamb) * SM_COOL;
    net = loss - cool;
    dtemp = sm_muldiv(net, dt, SM_TH_DEN);
    st->temp_mK = sm_clamp(st->temp_mK + dtemp, 0, 1000000);
}

static void sm_stamp(struct zmod_sample_state *st, int64_t dt)
{
    if (dt > 0 && st->t_us > INT64_MAX - dt)
        st->t_us = INT64_MAX;
    else
        st->t_us += dt;
    st->nstep += 1;
}

static void sm_write_out(const struct zmod_sample_state *st, double *effort_out)
{
    volatile double v;
    volatile double torque;
    volatile double temp;
    volatile double heat;
    int64_t loss;

    if (effort_out == NULL)
        return;
    loss = sm_muldiv(st->i_uA, st->i_uA, 1000000) * SM_RA;
    v = (double)st->v_uV / 1000000.0;
    torque = (double)sm_muldiv(st->i_uA, 1, SM_KT_DIV) / 1000000.0;
    temp = (double)st->temp_mK / 1000.0;
    heat = (double)loss / 1000000.0;
    /* Caller buffers need not be aligned; store the IEEE bits with memcpy. */
    {
        unsigned char *raw = (unsigned char *)effort_out;
        double slot[4];

        slot[0] = v;
        slot[1] = torque;
        slot[2] = temp;
        slot[3] = heat;
        memcpy(raw, slot, sizeof slot);
    }
}

static bool sm_step_copy(struct zmod_sample_state *st, enum zmod_fidelity fidelity,
                         int64_t vin, int64_t load, int64_t tamb, int64_t dt)
{
    if (fidelity == ZMOD_FID_L0_DORMANT)
        return true;
    if (fidelity == ZMOD_FID_L1_BEHAVIORAL) {
        sm_behavioral(st, vin, dt);
        sm_stamp(st, dt);
        return true;
    }
    if (fidelity == ZMOD_FID_L2_COMPONENT || fidelity == ZMOD_FID_L3_ENGINEERING) {
        sm_electrical(st, vin, dt);
        sm_mechanical(st, load, dt);
        if (fidelity == ZMOD_FID_L3_ENGINEERING)
            sm_thermal(st, tamb, dt);
        sm_stamp(st, dt);
        return true;
    }
    return false;
}

static bool sm_step(void *state, uint32_t state_bytes, const struct zmod_desc *desc,
                    enum zmod_fidelity fidelity, double dt, const double *effort_in,
                    double *effort_out)
{
    struct zmod_sample_state nxt;
    int64_t vin = 0;
    int64_t load = 0;
    int64_t tamb = 0;
    int64_t us = 0;

    (void)desc;
    if (!sm_is_sample(state, state_bytes))
        return false;
    if (!sm_dt_us(dt, &us))
        return false;
    if (!sm_inputs(effort_in, &vin, &load, &tamb))
        return false;
    memcpy(&nxt, state, sizeof nxt);
    if (!sm_step_copy(&nxt, fidelity, vin, load, tamb, us))
        return false;
    sm_write_out(&nxt, effort_out);
    memcpy(state, &nxt, sizeof nxt);
    return true;
}

static bool sm_event(void *state, uint32_t state_bytes, uint32_t code,
                     const void *payload, uint32_t payload_bytes)
{
    struct zmod_sample_state nxt;
    const uint8_t *raw;
    uint32_t logic;

    if (!sm_is_sample(state, state_bytes))
        return false;
    if (code != SM_EV_LOGIC)
        return false;
    if (payload == NULL || payload_bytes != 4)
        return false;
    raw = payload;
    logic = (uint32_t)raw[0] | ((uint32_t)raw[1] << 8) | ((uint32_t)raw[2] << 16) |
            ((uint32_t)raw[3] << 24);
    if (logic > 3)
        return false;
    memcpy(&nxt, state, sizeof nxt);
    nxt.logic = logic;
    memcpy(state, &nxt, sizeof nxt);
    return true;
}

static bool sm_snapshot(const void *state, uint32_t state_bytes, void *dst,
                        uint32_t dst_bytes)
{
    if (!sm_is_sample(state, state_bytes) || dst == NULL)
        return false;
    if (dst_bytes < state_bytes)
        return false;
    memcpy(dst, state, state_bytes);
    return true;
}

static bool sm_restore(void *state, uint32_t state_bytes, const void *src,
                       uint32_t src_bytes)
{
    if (!sm_is_sample(state, state_bytes) || src == NULL)
        return false;
    if (src_bytes < state_bytes)
        return false;
    memcpy(state, src, state_bytes);
    return true;
}

static const struct zmod_ops zmod_sample_ops_value = {
    .init = sm_init,
    .step = sm_step,
    .event = sm_event,
    .snapshot = sm_snapshot,
    .restore = sm_restore,
};

const struct zmod_ops *zmod_sample_ops(void)
{
    return &zmod_sample_ops_value;
}
