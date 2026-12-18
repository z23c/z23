/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcenter/zcenter.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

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

static unsigned failures;

static void expect(bool condition, const char *label)
{
    if (!condition) {
        fprintf(stderr, "zcenter test: %s\n", label);
        ++failures;
    }
}

static bool ids_zero(const uint32_t *ids, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i) {
        if (ids[i] != 0)
            return false;
    }
    return true;
}

static bool bytes_zero(const char *bytes, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (bytes[i] != 0)
            return false;
    }
    return true;
}

static bool result_zero(const struct zct_exp_result *result)
{
    return result->exhibit_id == 0 && result->observed_val == 0.0 &&
           result->abs_err == 0.0 && !result->within_tol;
}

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

static bool nan_experiment(double param_a, double param_b, double *out_val, void *ctx)
{
    (void)param_a;
    (void)param_b;
    (void)ctx;
    *out_val = NAN;
    return true;
}

static bool reject_experiment(double param_a, double param_b, double *out_val, void *ctx)
{
    (void)param_a;
    (void)param_b;
    (void)ctx;
    *out_val = 123.0;
    return false;
}

static uint64_t fnv1a64(uint64_t hash, const char *text, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        hash ^= (unsigned char)text[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

static void test_valid_centers(void)
{
    const struct zct_center empty = {
        .center_id = 9, .domain = ZCT_DOM_MATH, .name = "Empty Center"
    };
    expect(zct_validate(&aerospace), "aerospace manifest validates");
    expect(zct_validate(&electronics), "electronics manifest validates");
    expect(zct_validate(&empty), "empty center validates");
    expect(!zct_validate(NULL), "null center rejected");
}

static void test_invalid_ids_and_references(void)
{
    struct zct_knowledge items[4];
    struct zct_exhibit exhibits[2];
    struct zct_center c = aerospace;

    c.center_id = 0;
    expect(!zct_validate(&c), "zero center id rejected");
    c = aerospace;
    c.domain = (enum zct_domain)0;
    expect(!zct_validate(&c), "invalid center domain rejected");
    c = aerospace;
    c.item_count = 1;
    c.items = NULL;
    expect(!zct_validate(&c), "null item storage rejected");
    c = aerospace;
    c.exhibits = NULL;
    expect(!zct_validate(&c), "null exhibit storage rejected");

    memcpy(items, aero_items, sizeof aero_items);
    c = aerospace;
    c.items = items;
    items[0].id = 0;
    expect(!zct_validate(&c), "zero knowledge id rejected");
    memcpy(items, aero_items, sizeof aero_items);
    items[1].id = items[0].id;
    expect(!zct_validate(&c), "duplicate knowledge id rejected");
    memcpy(items, aero_items, sizeof aero_items);
    items[0].domain = (enum zct_domain)99;
    expect(!zct_validate(&c), "invalid knowledge domain rejected");
    memcpy(items, aero_items, sizeof aero_items);
    items[0].evidence = (enum zct_evidence_level)-1;
    expect(!zct_validate(&c), "negative evidence rejected");
    memcpy(items, aero_items, sizeof aero_items);
    items[0].evidence = (enum zct_evidence_level)3;
    expect(!zct_validate(&c), "unknown evidence rejected");
    memcpy(items, aero_items, sizeof aero_items);
    items[0].prereq_id = 999;
    expect(!zct_validate(&c), "missing prerequisite rejected");

    exhibits[0] = aero_exhibits[0];
    c = aerospace;
    c.exhibits = exhibits;
    exhibits[0].id = 0;
    expect(!zct_validate(&c), "zero exhibit id rejected");
    exhibits[0] = aero_exhibits[0];
    exhibits[0].knowledge_id = 999;
    expect(!zct_validate(&c), "exhibit knowledge reference rejected");
    exhibits[0] = aero_exhibits[0];
    exhibits[1] = aero_exhibits[0];
    c.exhibit_count = 2;
    expect(!zct_validate(&c), "duplicate exhibit id rejected");
}

static void test_cycles_and_roots(void)
{
    struct zct_knowledge items[3];
    struct zct_center c = aerospace;
    c.items = items;

    memcpy(items, aero_items, sizeof items);
    items[0].prereq_id = 1;
    expect(!zct_validate(&c), "self prerequisite rejected");
    memcpy(items, aero_items, sizeof items);
    items[0].prereq_id = 2;
    items[1].prereq_id = 1;
    expect(!zct_validate(&c), "two-node prerequisite cycle rejected");
    memcpy(items, aero_items, sizeof items);
    items[0].prereq_id = 2;
    items[1].prereq_id = 3;
    items[2].prereq_id = 1;
    expect(!zct_validate(&c), "three-node prerequisite cycle rejected");
    memcpy(items, aero_items, sizeof items);
    memset(&items[2].pkg_root, 0, sizeof items[2].pkg_root);
    expect(!zct_validate(&c), "zero reproduced package root rejected");
    items[2].pkg_root.sha3_256[31] = 1;
    expect(zct_validate(&c), "nonzero reproduced package root accepted");
}

static void test_strings_and_numbers(void)
{
    struct zct_knowledge items[3];
    struct zct_exhibit exhibit;
    struct zct_center c = aerospace;
    c.items = items;

    memcpy(items, aero_items, sizeof items);
    items[0].title[4] = '\n';
    expect(!zct_validate(&c), "control character rejected");
    memcpy(items, aero_items, sizeof items);
    items[0].summary[3] = (char)0x80;
    expect(!zct_validate(&c), "non-ASCII summary rejected");
    memcpy(items, aero_items, sizeof items);
    memset(items[0].title, 'A', sizeof items[0].title);
    expect(!zct_validate(&c), "unterminated title rejected");
    c = aerospace;
    c.name[0] = '\t';
    expect(!zct_validate(&c), "control character in center name rejected");
    c = aerospace;
    c.anchor_y_m = NAN;
    expect(!zct_validate(&c), "NaN center anchor rejected");
    c = aerospace;
    c.anchor_z_m = INFINITY;
    expect(!zct_validate(&c), "infinite center anchor rejected");

    exhibit = aero_exhibits[0];
    c = aerospace;
    c.exhibits = &exhibit;
    exhibit.world_z_m = NAN;
    expect(!zct_validate(&c), "NaN exhibit coordinate rejected");
    exhibit = aero_exhibits[0];
    exhibit.param_a = INFINITY;
    expect(!zct_validate(&c), "infinite experiment parameter rejected");
    exhibit = aero_exhibits[0];
    exhibit.expected_val = NAN;
    expect(!zct_validate(&c), "NaN expected value rejected");
    exhibit = aero_exhibits[0];
    exhibit.abs_tol = NAN;
    expect(!zct_validate(&c), "NaN tolerance rejected");
    exhibit = aero_exhibits[0];
    exhibit.abs_tol = -0.01;
    expect(!zct_validate(&c), "negative tolerance rejected");
}

static void test_domain_queries(void)
{
    const struct zct_center centers[] = {electronics, aerospace};
    const uint32_t all_electronics[] = {101, 102, 103, 104};
    uint32_t ids[4] = {9, 9, 9, 9};
    uint32_t count = 9;

    expect(zct_query_domain(centers, 2, ZCT_DOM_ELECTRONICS, ZCT_EV_REPRODUCED,
                            ids, 4, &count), "reproduced electronics query succeeds");
    expect(count == 1 && ids[0] == 103 && ids_zero(ids + 1, 3),
           "reproduced query filters analytical and unverified claims");
    expect(zct_query_domain(centers, 2, ZCT_DOM_ELECTRONICS, ZCT_EV_UNVERIFIED,
                            ids, 4, &count), "all electronics query succeeds");
    expect(count == 4 && memcmp(ids, all_electronics, sizeof ids) == 0,
           "query emits ascending knowledge ids");
    expect(zct_query_domain(centers, 2, ZCT_DOM_AEROSPACE, ZCT_EV_ANALYTICAL,
                            ids, 4, &count), "aerospace query succeeds");
    expect(count == 2 && ids[0] == 2 && ids[1] == 3 && ids[2] == 0,
           "domain and minimum evidence combine");
    expect(zct_query_domain(centers, 2, ZCT_DOM_AI, ZCT_EV_UNVERIFIED,
                            NULL, 0, &count), "empty query succeeds");
    expect(count == 0, "empty query count is zero");
    expect(zct_query_domain(NULL, 0, ZCT_DOM_AI, ZCT_EV_UNVERIFIED,
                            NULL, 0, &count), "empty center array succeeds");

    count = 9;
    expect(!zct_query_domain(centers, 2, ZCT_DOM_ELECTRONICS, ZCT_EV_UNVERIFIED,
                             ids, 2, &count), "short query storage rejected");
    expect(count == 0 && ids_zero(ids, 2), "short query clears outputs");
    count = 9;
    expect(!zct_query_domain(centers, 2, ZCT_DOM_ELECTRONICS, ZCT_EV_UNVERIFIED,
                             ids, 4, NULL), "null query count rejected");
    expect(ids_zero(ids, 4), "null query count still clears ids");
    count = 9;
    expect(!zct_query_domain(NULL, 1, ZCT_DOM_AI, ZCT_EV_UNVERIFIED,
                             NULL, 0, &count), "null centers rejected");
    expect(count == 0, "null centers clear count");
    expect(!zct_query_domain(centers, 2, (enum zct_domain)0, ZCT_EV_UNVERIFIED,
                             ids, 4, &count), "invalid query domain rejected");
    expect(!zct_query_domain(centers, 2, ZCT_DOM_AI, (enum zct_evidence_level)-1,
                             ids, 4, &count), "invalid query evidence rejected");
}

static void test_prerequisite_resolution(void)
{
    const uint32_t aero_order[] = {1, 2, 3};
    const uint32_t rc_order[] = {101, 102, 103};
    const uint32_t generated_order[] = {101, 102, 103, 104};
    uint32_t order[4] = {9, 9, 9, 9};
    uint32_t count = 0;

    expect(zct_resolve_prereqs(&aerospace, 3, order, 4, &count),
           "aerospace prerequisite resolution succeeds");
    expect(count == 3 && memcmp(order, aero_order, sizeof aero_order) == 0,
           "aerospace study order is root first and target last");
    expect(zct_resolve_prereqs(&electronics, 103, order, 4, &count),
           "electronics prerequisite resolution succeeds");
    expect(count == 3 && memcmp(order, rc_order, sizeof rc_order) == 0,
           "electronics study order is exact");
    expect(zct_resolve_prereqs(&electronics, 104, order, 4, &count),
           "unverified target can be studied");
    expect(count == 4 && memcmp(order, generated_order, sizeof generated_order) == 0,
           "four-node study order is exact");
    expect(zct_resolve_prereqs(&aerospace, 1, order, 4, &count) &&
           count == 1 && order[0] == 1 && ids_zero(order + 1, 3),
           "root prerequisite resolves to itself");

    count = 9;
    expect(!zct_resolve_prereqs(&aerospace, 999, order, 4, &count),
           "unknown prerequisite target rejected");
    expect(count == 0 && ids_zero(order, 4), "unknown target clears outputs");
    count = 9;
    expect(!zct_resolve_prereqs(&aerospace, 3, order, 2, &count),
           "short prerequisite storage rejected");
    expect(count == 0 && ids_zero(order, 2), "short prerequisite outputs cleared");
    expect(!zct_resolve_prereqs(&aerospace, 0, order, 4, &count),
           "zero prerequisite target rejected");
    expect(!zct_resolve_prereqs(&aerospace, 3, NULL, 4, &count),
           "null prerequisite storage rejected");
    expect(!zct_resolve_prereqs(&aerospace, 3, order, 4, NULL),
           "null prerequisite count rejected");
    expect(ids_zero(order, 4), "null prerequisite count clears order");
}

static void test_experiments(void)
{
    struct lift_context lift = {16.2, 0.4, 0.0};
    struct rc_context rc = {0.0};
    struct zct_exp_result result;

    expect(zct_run_exhibit(&aerospace, 10, lift_experiment, &lift, &result),
           "lift experiment executes");
    expect(result.exhibit_id == 10 && fabs(result.observed_val - 9922.5) < 0.00000001 &&
           result.abs_err <= 0.000001 && result.within_tol,
           "analytical lift reproduces within tolerance");
    lift.offset = 0.25;
    expect(zct_run_exhibit(&aerospace, 10, lift_experiment, &lift, &result),
           "drifted lift experiment still executes");
    expect(!result.within_tol && fabs(result.abs_err - 0.25) < 0.00000001,
           "drifted lift cleanly reports tolerance miss");

    expect(zct_run_exhibit(&electronics, 110, rc_experiment, &rc, &result),
           "RC divider experiment executes");
    expect(result.exhibit_id == 110 &&
           fabs(result.observed_val - 3.1606027941427883) < 0.00000000000001 &&
           result.abs_err <= 0.000000000001 && result.within_tol,
           "RC capacitor voltage reproduces within tolerance");
    rc.offset = -0.5;
    expect(zct_run_exhibit(&electronics, 110, rc_experiment, &rc, &result) &&
           !result.within_tol && fabs(result.abs_err - 0.5) < 0.000000000001,
           "drifted RC experiment reports tolerance miss");

    memset(&result, 0x5a, sizeof result);
    expect(!zct_run_exhibit(&aerospace, 999, lift_experiment, &lift, &result) &&
           result_zero(&result), "missing exhibit clears result");
    memset(&result, 0x5a, sizeof result);
    expect(!zct_run_exhibit(&aerospace, 10, NULL, &lift, &result) &&
           result_zero(&result), "null experiment callback clears result");
    expect(!zct_run_exhibit(&aerospace, 10, lift_experiment, &lift, NULL),
           "null experiment result rejected");
    memset(&result, 0x5a, sizeof result);
    expect(!zct_run_exhibit(&aerospace, 10, nan_experiment, NULL, &result) &&
           result_zero(&result), "NaN observation rejected and cleared");
    memset(&result, 0x5a, sizeof result);
    expect(!zct_run_exhibit(&aerospace, 10, reject_experiment, NULL, &result) &&
           result_zero(&result), "callback refusal rejected and cleared");
}

static void test_json_content(void)
{
    char aero_json[4096];
    char second[4096];
    char electronics_json[4096];
    size_t aero_len = 0;
    size_t second_len = 0;
    size_t electronics_len = 0;

    expect(zct_export_manifest_json(&aerospace, aero_json, sizeof aero_json, &aero_len),
           "aerospace JSON export succeeds");
    expect(aero_len == 1028 && strlen(aero_json) == aero_len,
           "aerospace canonical byte count");
    expect(zct_export_manifest_json(&aerospace, second, sizeof second, &second_len) &&
           second_len == aero_len && memcmp(second, aero_json, aero_len) == 0,
           "repeated JSON export is byte-identical");
    expect(zct_export_manifest_json(&electronics, electronics_json,
                                    sizeof electronics_json, &electronics_len),
           "electronics JSON export succeeds");
    expect(electronics_len == 1325 && strlen(electronics_json) == electronics_len,
           "electronics canonical byte count");
    expect(strstr(aero_json, "\"center_id\":1") != NULL &&
           strstr(aero_json, "\"domain\":\"aerospace\"") != NULL &&
           strstr(aero_json, "\"evidence\":\"reproduced\"") != NULL,
           "JSON includes center, domain, and evidence fields");
    expect(strstr(aero_json,
                  "a100000000000000000000000000000000000000000000000000000000000000") != NULL,
           "JSON package root is 64 lowercase hex characters");
    expect(strstr(electronics_json, "\"evidence\":\"unverified\"") != NULL &&
           strstr(electronics_json, "\"world_x_m\":-6") != NULL,
           "JSON includes unverified evidence and world coordinates");
    expect(strchr(aero_json, '\n') == NULL, "canonical JSON has no formatting whitespace");

    uint64_t digest = 14695981039346656037ULL;
    digest = fnv1a64(digest, aero_json, aero_len);
    digest = fnv1a64(digest, electronics_json, electronics_len);
    expect(digest == 0x1caa654fd0616d1dULL, "canonical FNV-1a-64 known answer");
}

static void test_json_buffers(void)
{
    char second[4096];
    size_t second_len = 0;
    char exact[1029];
    expect(zct_export_manifest_json(&aerospace, exact, sizeof exact, &second_len) &&
           second_len == 1028 && exact[1028] == '\0',
           "exact-size JSON storage succeeds");
    char short_buf[1028];
    memset(short_buf, 0x5a, sizeof short_buf);
    second_len = 9;
    expect(!zct_export_manifest_json(&aerospace, short_buf, sizeof short_buf, &second_len) &&
           second_len == 0 && bytes_zero(short_buf, sizeof short_buf),
           "short JSON storage refuses and clears");
    char tiny[8];
    memset(tiny, 0x5a, sizeof tiny);
    expect(!zct_export_manifest_json(&aerospace, tiny, sizeof tiny, NULL) &&
           bytes_zero(tiny, sizeof tiny), "null JSON length clears available storage");
    second_len = 9;
    expect(!zct_export_manifest_json(&aerospace, NULL, 10, &second_len) &&
           second_len == 0, "null JSON storage rejected");
    second_len = 9;
    expect(!zct_export_manifest_json(NULL, second, sizeof second, &second_len) &&
           second_len == 0 && bytes_zero(second, sizeof second),
           "null JSON center rejected and cleared");
}

static void test_json_strings(void)
{
    char second[4096];
    size_t second_len = 0;
    struct zct_center changed = aerospace;
    memcpy(changed.name, "Air \"Lab\" \\ Path", sizeof "Air \"Lab\" \\ Path");
    expect(zct_validate(&changed), "printable quotes and backslash validate");
    expect(zct_export_manifest_json(&changed, second, sizeof second, &second_len) &&
           strstr(second, "Air \\\"Lab\\\" \\\\ Path") != NULL,
           "JSON strings escape quotes and backslashes");
    changed = aerospace;
    changed.anchor_x_m = -0.0;
    expect(zct_export_manifest_json(&changed, second, sizeof second, &second_len) &&
           strstr(second, "\"anchor_x_m\":0,") != NULL,
           "canonical JSON normalizes negative zero");
}

int main(void)
{
    test_valid_centers();
    test_invalid_ids_and_references();
    test_cycles_and_roots();
    test_strings_and_numbers();
    test_domain_queries();
    test_prerequisite_resolution();
    test_experiments();
    test_json_content();
    test_json_buffers();
    test_json_strings();
    if (failures) {
        fprintf(stderr, "zcenter tests: %u failed\n", failures);
        return 1;
    }
    puts("zcenter tests passed fnv1a64=1caa654fd0616d1d");
    return 0;
}
