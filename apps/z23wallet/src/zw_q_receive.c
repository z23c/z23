/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Receive screen's node queries, run while that screen is shown.
 * An owned Sapling address can receive its first payment with no balance row. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "zw.h"
#include "zw_send.h"

static const struct { const char *chain, *prefix; } networks[] = {
    {"main", "zs1"}, {"test", "ztestsapling1"}, {"regtest", "zregtestsapling1"},
    {"ironwood-rel2", "ziron1"}
};
static_assert(sizeof(networks) / sizeof(networks[0]) == ZW_RECEIVE_NETWORKS);

int zw_receive_network_index(const char *chain)
{
    for (int i = 0; i < ZW_RECEIVE_NETWORKS; i++)
        if (!strcmp(chain, networks[i].chain)) return (int)i;
    return -1;
}

int zw_receive_chain_index(const struct zw_model *m)
{
    return m->have_chain ? zw_receive_network_index(m->chain.chain) : -1;
}

int zw_receive_address_index(const char *addr)
{
    if (zw_addr_check(addr) != ZW_AT_SAPLING) return -1;
    for (int i = 0; i < ZW_RECEIVE_NETWORKS; i++)
        if (!strncmp(addr, networks[i].prefix, strlen(networks[i].prefix))) return (int)i;
    return -1;
}

bool zw_receive_owner_mode(const struct zw_options *o)
{
    return o && o->backend != GUI_BACKEND_HEADLESS && !getenv("ZCL_AGENT_SESSION") &&
           !o->script[0] && !o->shot[0] && !o->bench[0] && o->qa_frames <= 0;
}

static bool receive_wallet_ready(const struct zw_model *m)
{
    return m->have_wallet && m->wallet.known && !m->wallet_cached && !m->wallet.locked &&
           !zw_beta15_locked(m, m->now_s) && !m->rcv.creating;
}

/* zclassicd and native Z23 can mint a receive address. Ironwood stays read-only. */
static bool receive_profile_issues(enum zw_profile profile)
{
    return profile == ZW_PROFILE_ZCLASSICD || profile == ZW_PROFILE_Z23;
}

bool zw_receive_can_issue(const struct zw_model *m)
{
    const char *expected = m && m->regtest ? "regtest" :
                           m && m->requested == ZW_PROFILE_RELEASE2 ? "ironwood-rel2" :
                           m && m->testnet ? "test" : "main";
    return m && m->owner_interactive && receive_profile_issues(m->profile) &&
           m->conn == ZW_CONN_ONLINE && m->port && m->datadir[0] &&
           receive_wallet_ready(m) && zw_receive_chain_index(m) >= 0 &&
           !strcmp(m->chain.chain, expected);
}

bool zw_receive_can_create(const struct zw_model *m)
{
    return zw_receive_can_issue(m) && (m->rcv.transparent ||
           (m->rcv.lookup_done && !m->rcv.lookup_failed && !m->rcv.count &&
            !m->rcv.selected[0] && !zw_receive_address(m)));
}

static int compare_address(const void *left, const void *right)
{
    return strcmp(left, right);
}

bool zw_receive_can_add_private(const struct zw_model *m)
{
    return zw_receive_can_issue(m) && !m->rcv.transparent && !m->rcv.lookup_failed &&
           zw_receive_roster_has(&m->rcv, zw_receive_address(m));
}

static bool contains_address(const zw_receive_addr *rows, size_t count, const char *address)
{
    return count && address && *address && bsearch(address, rows, count, sizeof(*rows), compare_address);
}

bool zw_receive_result_has(const struct zw_result *r, const char *address)
{
    return contains_address(r->receive_roster, r->receive_count, address);
}

bool zw_receive_roster_has(const struct zw_receive *r, const char *address)
{
    return contains_address(r->roster, r->count, address);
}

void zw_receive_forget(struct zw_receive *r, bool keep_choice)
{
    free(r->roster);
    r->roster = NULL;
    r->count = 0;
    r->listed_z[0] = 0;
    r->fresh_z[0] = 0;
    r->fresh = false;
    r->transparent_confirmed = false;
    r->creating = r->create_failed = r->lookup_done = r->lookup_failed = false;
    if (!keep_choice) {
        r->transparent = false;
        r->transparent_address[0] = 0;
        r->page = 0;
        r->choosing = false;
        r->selected[0] = 0;
    }
    r->revision++;
}

/* The worker has validated each Sapling checksum and sorted raw addresses.
 * Keep a compact, unique set for the independently observed chain. */
static size_t filter_addresses(struct zw_result *result, int network)
{
    const char *prefix = networks[network].prefix;
    size_t count = 0;
    for (size_t i = 0; i < result->receive_count; i++) {
        const char *addr = result->receive_roster[i];
        if (strncmp(addr, prefix, strlen(prefix))) continue;
        if (count && !strcmp(result->receive_roster[count - 1], addr)) continue;
        if (count != i) memcpy(result->receive_roster[count], addr, sizeof(*result->receive_roster));
        count++;
    }
    return count;
}

bool zw_receive_apply_roster(struct zw_receive *r, struct zw_result *result, int network)
{
    size_t count = result->err == ZW_OK ? filter_addresses(result, network) : 0;
    bool changed = count != r->count || (count && memcmp(r->roster, result->receive_roster, count * sizeof(*r->roster)));
    free(r->roster);
    r->roster = result->receive_roster;
    result->receive_roster = NULL;
    r->count = count;
    if (result->err == ZW_OK && !zw_receive_roster_has(r, r->selected)) r->selected[0] = 0;
    size_t last = count ? (count - 1) / ZW_RECEIVE_PAGE : 0;
    if (r->page > last) r->page = last;
    if (result->err == ZW_OK && count < 2) r->choosing = false;
    if (changed) r->revision++;
    return changed;
}

static enum zw_err record_address(struct zw_result *out, const struct json_value *item, int required_network)
{
    const char *addr = json_get_str(item);
    int network = zw_receive_address_index(addr);
    if (required_network == 3 && network < 0 &&
        addr && !strncmp(addr, "zironsapling1", 13) && zw_addr_check(addr) == ZW_AT_SAPLING)
        return ZW_OK;
    if (required_network >= 0 && network != required_network && zw_addr_check(addr) != ZW_AT_SPROUT)
        return ZW_ERR_BAD_REPLY;
    if (network >= 0) {
        if (out->receive_roster)
            zw_copy(out->receive_roster[out->receive_count++], sizeof(*out->receive_roster), addr);
        if (!out->receive_addresses[network][0])
            zw_copy(out->receive_addresses[network], sizeof(out->receive_addresses[network]), addr);
    }
    return ZW_OK;
}

static enum zw_err receive_list(struct zw_rpc *r, int required_network, bool keep_roster, struct zw_result *out)
{
    struct json_value v;
    enum zw_err e = zw_rpc_call_init(r, "z_listaddresses", "[]", &v, &out->rpc);
    free(out->receive_roster);
    out->receive_roster = NULL;
    memset(out->receive_addresses, 0, sizeof(out->receive_addresses));
    if (e == ZW_OK && v.type != JSON_ARR) e = ZW_ERR_BAD_REPLY;
    if (e == ZW_OK && keep_roster && json_size(&v)) {
        out->receive_roster = calloc(json_size(&v), sizeof(*out->receive_roster));
        if (!out->receive_roster) e = ZW_ERR_NOMEM;
    }
    out->receive_count = 0;
    for (size_t i = 0; e == ZW_OK && i < json_size(&v); i++)
        e = record_address(out, json_at(&v, i), required_network);
    if (out->receive_count > 1)
        qsort(out->receive_roster, out->receive_count, sizeof(*out->receive_roster), compare_address);
    json_free(&v);
    return e;
}

static void own_legacy_transparent(struct zw_rpc *r, struct zw_result *out)
{
    struct json_value addresses;
    struct zw_rpc_error error = {0};
    enum zw_err e = zw_rpc_call_init(r, "getaddressesbyaccount", "[\"\"]", &addresses, &error);
    out->public_list_read = e == ZW_OK && addresses.type == JSON_ARR;
    out->public_address_owned = false;
    for (size_t i = 0; out->public_list_read && i < json_size(&addresses); i++) {
        const char *address = json_get_str(json_at(&addresses, i));
        if (!address) out->public_list_read = false;
        else if (!strcmp(address, out->checked_transparent)) out->public_address_owned = true;
    }
    json_free(&addresses);
}

/* Z23 has no getaddressesbyaccount. validateaddress reports ismine for one address. */
static void own_native_transparent(struct zw_rpc *r, struct zw_result *out)
{
    struct json_value v;
    struct zw_rpc_error error = {0};
    char params[48];
    bool testnet = r->ep.testnet || r->ep.regtest;
    out->public_list_read = false;
    out->public_address_owned = false;
    if (!zw_receive_transparent_valid(out->checked_transparent, testnet)) return;
    snprintf(params, sizeof(params), "[\"%s\"]", out->checked_transparent);
    enum zw_err e = zw_rpc_call_init(r, "validateaddress", params, &v, &error);
    out->public_list_read = e == ZW_OK && v.type == JSON_OBJ;
    out->public_address_owned = out->public_list_read && json_get_bool(json_get(&v, "isvalid")) &&
                                json_get_bool(json_get(&v, "ismine"));
    json_free(&v);
}

enum zw_err zw_q_receive_run(struct zw_rpc *r, struct zw_result *out)
{
    enum zw_err roster = receive_list(r, -1, true, out);
    if (out->checked_transparent[0] && r->ep.profile == ZW_PROFILE_ZCLASSICD)
        own_legacy_transparent(r, out);
    else if (out->checked_transparent[0] && r->ep.profile == ZW_PROFILE_Z23)
        own_native_transparent(r, out);
    return roster;
}

enum zw_err zw_q_receive_before_create(struct zw_rpc *r, int network, const char *previous, struct zw_result *out)
{
    enum zw_err e = receive_list(r, network, previous[0] != 0, out);
    if (e == ZW_OK && previous[0] && !zw_receive_result_has(out, previous)) return ZW_ERR_BAD_REPLY;
    return e;
}
