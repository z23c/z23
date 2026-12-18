/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcenter/zcenter.h"

#include <math.h>
#include <stdio.h>

static const struct zct_knowledge aero_items[] = {
    {1, ZCT_DOM_MATH, ZCT_EV_ANALYTICAL, 0, "Kinematics",
     "Position, velocity, and acceleration relationships for flight.",
     {.sha3_256 = {0}}},
    {2, ZCT_DOM_AEROSPACE, ZCT_EV_ANALYTICAL, 1, "Aerodynamics",
     "Airflow and pressure forces around a moving wing.",
     {.sha3_256 = {0}}},
    {3, ZCT_DOM_AEROSPACE, ZCT_EV_REPRODUCED, 2, "Lift_Equation",
     "Lift from air density, true airspeed, wing area, and lift coefficient.",
     {.sha3_256 = {0xa1}}}
};

static const struct zct_exhibit aero_exhibits[] = {
    {10, 3, 14.0, 5.0, 2.0, 1.225, 50.0, 9922.5, 0.000001}
};

static const struct zct_knowledge electronics_items[] = {
    {101, ZCT_DOM_ELECTRONICS, ZCT_EV_ANALYTICAL, 0, "Ohms_Law",
     "Voltage, current, and resistance in a linear circuit element.",
     {.sha3_256 = {0}}},
    {102, ZCT_DOM_ELECTRONICS, ZCT_EV_ANALYTICAL, 101, "Kirchhoff",
     "Conservation of charge and energy around circuit nodes and loops.",
     {.sha3_256 = {0}}},
    {103, ZCT_DOM_ELECTRONICS, ZCT_EV_REPRODUCED, 102, "RC_Transient",
     "Capacitor voltage in a series RC divider after elapsed time constants.",
     {.sha3_256 = {0xe1}}},
    {104, ZCT_DOM_ELECTRONICS, ZCT_EV_UNVERIFIED, 103, "Generated_RC_Claim",
     "A model-generated circuit assertion awaiting independent reproduction.",
     {.sha3_256 = {0}}}
};

static const struct zct_exhibit electronics_exhibits[] = {
    {110, 103, -6.0, 4.0, 1.5, 5.0, 1.0, 3.1606027941427883, 0.000000000001}
};

static const struct zct_center aerospace = {
    1, ZCT_DOM_AEROSPACE, "Aerospace Learning Center", 12.0, 4.0, 0.0,
    aero_items, 3, aero_exhibits, 1
};

static const struct zct_center electronics = {
    2, ZCT_DOM_ELECTRONICS, "Electronics Learning Center", -8.0, 3.0, 1.0,
    electronics_items, 4, electronics_exhibits, 1
};

struct lift_context {
    double wing_area;
    double lift_coefficient;
    double offset;
};

struct rc_context {
    double offset;
};

static bool lift_experiment(double rho, double velocity, double *out_val, void *ctx)
{
    if (!out_val || !ctx)
        return false;
    const struct lift_context *lift = ctx;
    *out_val = 0.5 * rho * velocity * velocity * lift->wing_area *
               lift->lift_coefficient + lift->offset;
    return true;
}

static bool rc_experiment(double supply, double time_constants, double *out_val, void *ctx)
{
    if (!out_val || !ctx)
        return false;
    const struct rc_context *rc = ctx;
    *out_val = supply * (1.0 - exp(-time_constants)) + rc->offset;
    return true;
}

static uint64_t fnv1a64(uint64_t hash, const char *text, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        hash ^= (unsigned char)text[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

static bool demonstrate(const struct zct_center *c, uint32_t target, uint32_t exhibit_id,
                        zct_exp_fn fn, void *ctx, uint64_t *digest)
{
    uint32_t order[4];
    uint32_t count = 0;
    struct zct_exp_result result;
    char json[4096];
    size_t json_len = 0;
    if (!zct_validate(c) ||
        !zct_resolve_prereqs(c, target, order, 4, &count) ||
        !zct_run_exhibit(c, exhibit_id, fn, ctx, &result) || !result.within_tol ||
        !zct_export_manifest_json(c, json, sizeof json, &json_len))
        return false;
    printf("%s study_order=", c->name);
    for (uint32_t i = 0; i < count; ++i)
        printf("%s%u", i ? "->" : "", order[i]);
    printf(" observed=%.17g abs_err=%.17g manifest_bytes=%llu\n",
           result.observed_val, result.abs_err, (unsigned long long)json_len);
    *digest = fnv1a64(*digest, json, json_len);
    return true;
}

int main(void)
{
    struct lift_context lift = {16.2, 0.4, 0.0};
    struct rc_context rc = {0.0};
    uint64_t digest = 14695981039346656037ULL;
    if (!demonstrate(&aerospace, 3, 10, lift_experiment, &lift, &digest) ||
        !demonstrate(&electronics, 103, 110, rc_experiment, &rc, &digest))
        return 1;
    printf("fnv1a64=%016llx\n", (unsigned long long)digest);
    return 0;
}
