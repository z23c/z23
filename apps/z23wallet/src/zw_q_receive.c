/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Receive screen's node queries, run while that screen is shown.
 * An owned Sapling address can receive its first payment with no balance row. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "zw.h"
#include "zw_send.h"

static const struct { const char *chain, *prefix; } networks[] = {
    {"main", "zs1"}, {"test", "ztestsapling1"}, {"regtest", "zregtestsapling1"}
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
    return m->have_chain && m->requested != ZW_PROFILE_RELEASE2 ? zw_receive_network_index(m->chain.chain) : -1;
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
    return o && o->backend != GUI_BACKEND_HEADLESS && o->profile != ZW_PROFILE_RELEASE2 && !getenv("ZCL_AGENT_SESSION") &&
           !o->script[0] && !o->shot[0] && !o->bench[0] && o->qa_frames <= 0;
}

static bool receive_wallet_ready(const struct zw_model *m)
{
    return m->have_wallet && m->wallet.known && !m->wallet_cached && !m->wallet.locked &&
           m->rcv.lookup_done && !m->rcv.lookup_failed && !m->rcv.creating;
}

bool zw_receive_can_create(const struct zw_model *m)
{
    return m && m->owner_interactive && m->profile == ZW_PROFILE_ZCLASSICD &&
           m->conn == ZW_CONN_ONLINE && m->port && m->datadir[0] &&
           receive_wallet_ready(m) && zw_receive_chain_index(m) >= 0 &&
           !strcmp(m->chain.chain, m->regtest ? "regtest" : m->testnet ? "test" : "main") &&
           !zw_receive_address(m);
}

void zw_q_receive_poll(struct zw_worker *w, const struct zw_model *m)
{
    if (m->conn == ZW_CONN_ONLINE && zw_receive_chain_index(m) >= 0)
        zw_worker_enqueue(w, ZW_Q_RECEIVE, m->generation);
}

static enum zw_err receive_list(struct zw_rpc *r, int required_network, struct zw_result *out)
{
    struct json_value v;
    json_init(&v);
    enum zw_err e = zw_rpc_call(r, "z_listaddresses", "[]", &v, &out->rpc);
    memset(out->receive_addresses, 0, sizeof(out->receive_addresses));
    if (e == ZW_OK && v.type != JSON_ARR) e = ZW_ERR_BAD_REPLY;
    for (size_t i = 0; e == ZW_OK && i < json_size(&v); i++) {
        const struct json_value *item = json_at(&v, i);
        const char *addr = item && item->type == JSON_STR ? json_get_str(item) : NULL;
        int network = zw_receive_address_index(addr);
        if (required_network >= 0 && network != required_network && zw_addr_check(addr) != ZW_AT_SPROUT) {
            e = ZW_ERR_BAD_REPLY;
            break;
        }
        if (network >= 0 && !out->receive_addresses[network][0])
            snprintf(out->receive_addresses[network], sizeof(out->receive_addresses[network]), "%s", addr);
    }
    json_free(&v);
    return e;
}

enum zw_err zw_q_receive_run(struct zw_rpc *r, struct zw_result *out)
{
    return receive_list(r, -1, out);
}

enum zw_err zw_q_receive_before_create(struct zw_rpc *r, int network, struct zw_result *out)
{
    return receive_list(r, network, out);
}
