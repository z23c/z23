/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcircuit/zcircuit.h"

#include <locale.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static size_t pin_count(const struct zcir_component *comp)
{
    return comp->pin_count <= ZCIR_PIN_CAP ? comp->pin_count : 0;
}

static bool kind_valid(const struct zcir_component *comp)
{
    return comp->kind >= ZCIR_RES && comp->kind < ZCIR_KIND_COUNT;
}

static bool pins_valid(const struct zcir_component *comp)
{
    static const uint8_t minimum[ZCIR_KIND_COUNT] = {2, 2, 2, 2, 2, 2, 3, 3, 2, 2};
    static const uint8_t maximum[ZCIR_KIND_COUNT] = {2, 2, 2, 2, 2, 2, 4, 4, 3, 4};
    if (!kind_valid(comp))
        return false;
    if (comp->pin_count < minimum[comp->kind] || comp->pin_count > maximum[comp->kind])
        return false;
    return comp->kind != ZCIR_SWITCH || comp->pin_count != 3;
}

static bool refdes_valid(const char refdes[ZCIR_REFDES_CAP])
{
    size_t i;
    if (refdes[0] == '\0')
        return false;
    for (i = 0; i < ZCIR_REFDES_CAP; ++i) {
        unsigned char c = (unsigned char)refdes[i];
        if (c == '\0')
            return true;
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')
            || (c >= 'a' && c <= 'z') || c == '_')
            continue;
        return false;
    }
    return false;
}

static int refdes_compare(const char a[ZCIR_REFDES_CAP],
                          const char b[ZCIR_REFDES_CAP])
{
    size_t i;
    for (i = 0; i < ZCIR_REFDES_CAP; ++i) {
        unsigned char ac = (unsigned char)a[i];
        unsigned char bc = (unsigned char)b[i];
        if (ac != bc)
            return ac < bc ? -1 : 1;
        if (ac == '\0')
            return 0;
    }
    return 0;
}

static int component_compare(const struct zcir_netlist *netlist, size_t a, size_t b)
{
    const struct zcir_component *ac = &netlist->components[a];
    const struct zcir_component *bc = &netlist->components[b];
    int order = refdes_compare(ac->refdes, bc->refdes);
    if (order != 0)
        return order;
    if (ac->id != bc->id)
        return ac->id < bc->id ? -1 : 1;
    if (a != b)
        return a < b ? -1 : 1;
    return 0;
}

static bool next_component(const struct zcir_netlist *netlist, size_t after,
                           bool has_after, size_t *out_index)
{
    size_t i;
    size_t best = 0;
    bool found = false;
    for (i = 0; i < netlist->component_count; ++i) {
        if (has_after && component_compare(netlist, i, after) <= 0)
            continue;
        if (!found || component_compare(netlist, i, best) < 0) {
            best = i;
            found = true;
        }
    }
    if (found)
        *out_index = best;
    return found;
}

static bool next_net(const struct zcir_netlist *netlist, uint32_t after,
                     uint32_t *out_net)
{
    size_t i;
    size_t p;
    uint32_t best = 0;
    bool found = false;
    for (i = 0; i < netlist->component_count; ++i) {
        const struct zcir_component *comp = &netlist->components[i];
        for (p = 0; p < pin_count(comp); ++p) {
            uint32_t net = comp->pins[p];
            if (net > after && (!found || net < best)) {
                best = net;
                found = true;
            }
        }
    }
    if (found)
        *out_net = best;
    return found;
}

static bool numeric_valid(const struct zcir_component *comp)
{
    if (!isfinite(comp->value) || !isfinite(comp->tempco_ppm_per_k)
        || !isfinite(comp->max_rating_val))
        return false;
    if (comp->kind >= ZCIR_RES && comp->kind <= ZCIR_IND)
        return comp->value > 0.0;
    return true;
}

static bool tolerance_valid(const struct zcir_component *comp)
{
    return isfinite(comp->tolerance_frac) && comp->tolerance_frac >= 0.0;
}

static void record_error(struct zcir_erc_error *errors, size_t cap, size_t *total,
                         zcir_erc_code code, uint32_t component_id,
                         uint32_t other_component_id, uint32_t net)
{
    if (errors && *total < cap) {
        errors[*total] = (struct zcir_erc_error){
            .code = code,
            .component_id = component_id,
            .other_component_id = other_component_id,
            .net = net
        };
    }
    ++*total;
}

static void erc_components(const struct zcir_netlist *netlist,
                           struct zcir_erc_error *errors, size_t cap, size_t *total)
{
    size_t previous = 0;
    size_t emitted;
    bool have_previous = false;
    for (emitted = 0; emitted < netlist->component_count; ++emitted) {
        size_t index = 0;
        const struct zcir_component *comp;
        (void)next_component(netlist, previous, have_previous, &index);
        comp = &netlist->components[index];
        if (!refdes_valid(comp->refdes))
            record_error(errors, cap, total, ZCIR_ERC_INVALID_REFDES, comp->id, 0, 0);
        if (!pins_valid(comp))
            record_error(errors, cap, total, ZCIR_ERC_INVALID_PIN_COUNT, comp->id, 0, 0);
        if (!numeric_valid(comp))
            record_error(errors, cap, total, ZCIR_ERC_INVALID_VALUE, comp->id, 0, 0);
        if (!tolerance_valid(comp))
            record_error(errors, cap, total, ZCIR_ERC_NEGATIVE_TOLERANCE, comp->id, 0, 0);
        if (comp->kind == ZCIR_VSRC && pin_count(comp) == 2
            && comp->pins[0] == comp->pins[1]) {
            record_error(errors, cap, total, ZCIR_ERC_SHORTED_VSRC, comp->id, 0,
                         comp->pins[0]);
        }
        previous = index;
        have_previous = true;
    }
}

static bool parallel_sources(const struct zcir_component *a,
                             const struct zcir_component *b)
{
    bool forward;
    bool reverse;
    if (a->kind != ZCIR_VSRC || b->kind != ZCIR_VSRC)
        return false;
    if (pin_count(a) != 2 || pin_count(b) != 2)
        return false;
    forward = a->pins[0] == b->pins[0] && a->pins[1] == b->pins[1];
    reverse = a->pins[0] == b->pins[1] && a->pins[1] == b->pins[0];
    return forward || reverse;
}

static void erc_pairs(const struct zcir_netlist *netlist,
                      struct zcir_erc_error *errors, size_t cap, size_t *total)
{
    size_t previous = 0;
    size_t i;
    bool have_previous = false;
    for (i = 0; i < netlist->component_count; ++i) {
        size_t a = 0;
        size_t j;
        const struct zcir_component *ac;
        (void)next_component(netlist, previous, have_previous, &a);
        ac = &netlist->components[a];
        previous = a;
        have_previous = true;
        for (j = i + 1; j < netlist->component_count; ++j) {
            size_t b = 0;
            const struct zcir_component *bc;
            (void)next_component(netlist, a, true, &b);
            bc = &netlist->components[b];
            if (refdes_compare(ac->refdes, bc->refdes) == 0) {
                record_error(errors, cap, total, ZCIR_ERC_DUPLICATE_REFDES,
                             ac->id, bc->id, 0);
            }
            if (parallel_sources(ac, bc)) {
                record_error(errors, cap, total, ZCIR_ERC_PARALLEL_VSRC,
                             ac->id, bc->id, ac->pins[0]);
            }
            a = b;
        }
    }
}

static bool has_ground_pin(const struct zcir_netlist *netlist)
{
    size_t i;
    size_t p;
    for (i = 0; i < netlist->component_count; ++i) {
        const struct zcir_component *comp = &netlist->components[i];
        for (p = 0; p < pin_count(comp); ++p) {
            if (comp->pins[p] == ZCIR_GROUND_NET)
                return true;
        }
    }
    return false;
}

static size_t net_degree(const struct zcir_netlist *netlist, uint32_t net)
{
    size_t degree = 0;
    size_t i;
    size_t p;
    for (i = 0; i < netlist->component_count; ++i) {
        const struct zcir_component *comp = &netlist->components[i];
        for (p = 0; p < pin_count(comp); ++p) {
            if (comp->pins[p] == net)
                ++degree;
        }
    }
    return degree;
}

static void erc_ground(const struct zcir_netlist *netlist,
                       struct zcir_erc_error *errors, size_t cap, size_t *total)
{
    bool grounded = netlist->ground_net == ZCIR_GROUND_NET && has_ground_pin(netlist);
    if (!grounded)
        record_error(errors, cap, total, ZCIR_ERC_MISSING_GROUND, 0, 0,
                     netlist->ground_net);
}

static void erc_all_nets(const struct zcir_netlist *netlist,
                         struct zcir_erc_error *errors, size_t cap, size_t *total)
{
    uint32_t previous = ZCIR_GROUND_NET;
    uint32_t net;
    while (next_net(netlist, previous, &net)) {
        if (net_degree(netlist, net) < 2)
            record_error(errors, cap, total, ZCIR_ERC_FLOATING_NET, 0, 0, net);
        previous = net;
    }
}

size_t zcir_erc(const struct zcir_netlist *netlist,
                struct zcir_erc_error *errors, size_t error_cap)
{
    size_t total = 0;
    if (!netlist || (netlist->component_count > 0 && !netlist->components)) {
        record_error(errors, error_cap, &total, ZCIR_ERC_INVALID_NETLIST, 0, 0, 0);
        return total;
    }
    erc_components(netlist, errors, error_cap, &total);
    erc_pairs(netlist, errors, error_cap, &total);
    erc_ground(netlist, errors, error_cap, &total);
    erc_all_nets(netlist, errors, error_cap, &total);
    return total;
}

bool zcir_value_at_temp(const struct zcir_component *comp, double temp_k,
                        double *out_val)
{
    double factor;
    double drifted;
    if (out_val)
        *out_val = 0.0;
    if (!comp || !out_val || !isfinite(temp_k) || temp_k < 0.0
        || !numeric_valid(comp) || !tolerance_valid(comp))
        return false;
    factor = 1.0 + comp->tempco_ppm_per_k * 1.0e-6 * (temp_k - 298.15);
    if (!isfinite(factor))
        return false;
    drifted = comp->value * factor;
    if (!isfinite(drifted))
        return false;
    *out_val = drifted;
    return true;
}

bool zcir_tolerance_bounds_at_temp(const struct zcir_component *comp,
                                   double temp_k, double *out_min, double *out_max)
{
    double value;
    double first;
    double second;
    if (out_min)
        *out_min = 0.0;
    if (out_max)
        *out_max = 0.0;
    if (!out_min || !out_max || out_min == out_max)
        return false;
    if (!zcir_value_at_temp(comp, temp_k, &value))
        return false;
    first = value * (1.0 - comp->tolerance_frac);
    second = value * (1.0 + comp->tolerance_frac);
    if (!isfinite(first) || !isfinite(second))
        return false;
    *out_min = fmin(first, second);
    *out_max = fmax(first, second);
    return true;
}

bool zcir_tolerance_bounds(const struct zcir_component *comp,
                           double *out_min, double *out_max)
{
    return zcir_tolerance_bounds_at_temp(comp, 298.15, out_min, out_max);
}

struct zcir_output {
    char *text;
    size_t cap;
    size_t len;
    bool failed;
};

static void output_bytes(struct zcir_output *out, const char *bytes, size_t count)
{
    if (out->failed)
        return;
    if (count >= out->cap - out->len) {
        out->failed = true;
        return;
    }
    memcpy(out->text + out->len, bytes, count);
    out->len += count;
}

static void output_literal(struct zcir_output *out, const char *text)
{
    output_bytes(out, text, strlen(text));
}

static void output_char(struct zcir_output *out, char c)
{
    output_bytes(out, &c, 1);
}

static void output_u32(struct zcir_output *out, uint32_t value)
{
    char digits[10];
    size_t count = 0;
    do {
        digits[count++] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value != 0);
    while (count > 0)
        output_char(out, digits[--count]);
}

static int normalize_radix(char *text, int count)
{
    struct lconv *info = localeconv();
    size_t at;
    size_t radix;
    if (!info || !info->decimal_point || !info->decimal_point[0])
        return -1;
    at = text[0] == '-' ? 1u : 0u;
    while (at < (size_t)count && text[at] >= '0' && text[at] <= '9')
        ++at;
    radix = strlen(info->decimal_point);
    if (radix < (size_t)count - at
        && memcmp(text + at, info->decimal_point, radix) == 0
        && text[at + radix] >= '0' && text[at + radix] <= '9') {
        text[at] = '.';
        memmove(text + at + 1, text + at + radix,
                (size_t)count - at - radix + 1);
        count -= (int)radix - 1;
    }
    return count;
}

static void output_double(struct zcir_output *out, double value)
{
    char text[32];
    int count = snprintf(text, sizeof text, "%.17g", value);
    if (count <= 0 || (size_t)count >= sizeof text) {
        out->failed = true;
        return;
    }
    count = normalize_radix(text, count);
    if (count <= 0) {
        out->failed = true;
        return;
    }
    output_bytes(out, text, (size_t)count);
}

static char kind_prefix(const struct zcir_component *comp)
{
    static const char prefixes[ZCIR_KIND_COUNT] = {'R', 'C', 'L', 'V', 'I',
                                                   'D', 'M', 'E', 'V', 'S'};
    if (comp->kind == ZCIR_SWITCH && comp->pin_count == 2)
        return 'R';
    return prefixes[comp->kind];
}

static void output_name(struct zcir_output *out, const struct zcir_component *comp)
{
    char prefix = kind_prefix(comp);
    if (comp->refdes[0] != prefix && comp->refdes[0] != prefix - 'A' + 'a')
        output_char(out, prefix);
    output_literal(out, comp->refdes);
}

static void output_net(struct zcir_output *out, uint32_t net)
{
    output_char(out, ' ');
    output_u32(out, net);
}

static void output_value(struct zcir_output *out, double value)
{
    output_char(out, ' ');
    output_double(out, value);
    output_char(out, '\n');
}

static void output_basic(struct zcir_output *out, const struct zcir_component *comp)
{
    output_name(out, comp);
    output_net(out, comp->pins[0]);
    output_net(out, comp->pins[1]);
    output_value(out, comp->value);
}

static void output_model_name(struct zcir_output *out, const char *prefix,
                              const struct zcir_component *comp)
{
    output_literal(out, prefix);
    output_literal(out, comp->refdes);
}

static void output_diode(struct zcir_output *out, const struct zcir_component *comp)
{
    output_name(out, comp);
    output_net(out, comp->pins[0]);
    output_net(out, comp->pins[1]);
    output_char(out, ' ');
    output_model_name(out, "ZCIR_D_", comp);
    output_char(out, '\n');
}

static void output_mosfet(struct zcir_output *out, const struct zcir_component *comp)
{
    output_name(out, comp);
    output_net(out, comp->pins[0]);
    output_net(out, comp->pins[1]);
    output_net(out, comp->pins[2]);
    output_net(out, comp->pin_count == 4 ? comp->pins[3] : comp->pins[2]);
    output_char(out, ' ');
    output_model_name(out, "ZCIR_M_", comp);
    output_char(out, '\n');
}

static void output_opamp(struct zcir_output *out, const struct zcir_component *comp)
{
    output_name(out, comp);
    output_net(out, comp->pins[0]);
    if (comp->pin_count == 3) {
        output_net(out, ZCIR_GROUND_NET);
        output_net(out, comp->pins[1]);
        output_net(out, comp->pins[2]);
    } else {
        output_net(out, comp->pins[1]);
        output_net(out, comp->pins[2]);
        output_net(out, comp->pins[3]);
    }
    output_value(out, comp->value);
}

static void output_regulator(struct zcir_output *out, const struct zcir_component *comp)
{
    size_t first = comp->pin_count == 2 ? 0u : 1u;
    output_name(out, comp);
    output_net(out, comp->pins[first]);
    output_net(out, comp->pins[first + 1]);
    output_value(out, comp->value);
}

static void output_switch(struct zcir_output *out, const struct zcir_component *comp)
{
    size_t i;
    if (comp->pin_count == 2) {
        output_basic(out, comp);
        return;
    }
    output_name(out, comp);
    for (i = 0; i < 4; ++i)
        output_net(out, comp->pins[i]);
    output_char(out, ' ');
    output_model_name(out, "ZCIR_S_", comp);
    output_char(out, '\n');
}

static void output_component(struct zcir_output *out, const struct zcir_component *comp)
{
    switch (comp->kind) {
    case ZCIR_RES:
    case ZCIR_CAP:
    case ZCIR_IND:
    case ZCIR_VSRC:
    case ZCIR_ISRC:
        output_basic(out, comp);
        break;
    case ZCIR_DIODE:
        output_diode(out, comp);
        break;
    case ZCIR_MOSFET:
        output_mosfet(out, comp);
        break;
    case ZCIR_OPAMP:
        output_opamp(out, comp);
        break;
    case ZCIR_REGULATOR:
        output_regulator(out, comp);
        break;
    case ZCIR_SWITCH:
        output_switch(out, comp);
        break;
    default:
        out->failed = true;
        break;
    }
}

static void output_net_comment(struct zcir_output *out,
                               const struct zcir_netlist *netlist)
{
    uint32_t previous = ZCIR_GROUND_NET;
    uint32_t net;
    output_literal(out, "* nets: 0");
    while (next_net(netlist, previous, &net)) {
        output_net(out, net);
        previous = net;
    }
    output_char(out, '\n');
}

static void output_components(struct zcir_output *out,
                              const struct zcir_netlist *netlist)
{
    size_t previous = 0;
    size_t emitted;
    bool have_previous = false;
    for (emitted = 0; emitted < netlist->component_count; ++emitted) {
        size_t index = 0;
        (void)next_component(netlist, previous, have_previous, &index);
        output_component(out, &netlist->components[index]);
        previous = index;
        have_previous = true;
    }
}

static void output_model(struct zcir_output *out, const struct zcir_component *comp)
{
    if (comp->kind == ZCIR_DIODE) {
        output_literal(out, ".model ");
        output_model_name(out, "ZCIR_D_", comp);
        output_literal(out, " D\n* ");
        output_literal(out, comp->refdes);
        output_literal(out, " Vf ");
        output_double(out, comp->value);
        output_char(out, '\n');
    } else if (comp->kind == ZCIR_MOSFET) {
        output_literal(out, ".model ");
        output_model_name(out, "ZCIR_M_", comp);
        output_literal(out, " NMOS (VTO=");
        output_double(out, comp->value);
        output_literal(out, ")\n");
    } else if (comp->kind == ZCIR_SWITCH && comp->pin_count == 4) {
        output_literal(out, ".model ");
        output_model_name(out, "ZCIR_S_", comp);
        output_literal(out, " SW (RON=");
        output_double(out, comp->value);
        output_literal(out, ")\n");
    }
}

static void output_models(struct zcir_output *out, const struct zcir_netlist *netlist)
{
    size_t previous = 0;
    size_t emitted;
    bool have_previous = false;
    for (emitted = 0; emitted < netlist->component_count; ++emitted) {
        size_t index = 0;
        (void)next_component(netlist, previous, have_previous, &index);
        output_model(out, &netlist->components[index]);
        previous = index;
        have_previous = true;
    }
}

size_t zcir_export_spice(const struct zcir_netlist *netlist, char *out,
                         size_t out_cap)
{
    struct zcir_output writer;
    if (out && out_cap > 0)
        out[0] = '\0';
    if (!netlist || !out || out_cap == 0 || zcir_erc(netlist, NULL, 0) != 0)
        return 0;
    writer = (struct zcir_output){.text = out, .cap = out_cap};
    output_literal(&writer, "* zcircuit canonical netlist\n");
    output_net_comment(&writer, netlist);
    output_components(&writer, netlist);
    output_models(&writer, netlist);
    output_literal(&writer, ".END\n");
    if (writer.failed) {
        out[0] = '\0';
        return 0;
    }
    out[writer.len] = '\0';
    return writer.len;
}
