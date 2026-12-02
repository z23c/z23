/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Receive screen's node queries, run while that screen is shown.
 * An owned Sapling address can receive its first payment with no balance row. */
#include <stdio.h>
#include <string.h>
#include "zw.h"
#include "zw_send.h"

static const struct { const char *chain, *prefix; } networks[] = {
    {"main", "zs1"}, {"test", "ztestsapling1"}, {"regtest", "zregtestsapling1"}
};
static_assert(sizeof(networks) / sizeof(networks[0]) == ZW_RECEIVE_NETWORKS);

int zw_receive_chain_index(const struct zw_model *m)
{
    if (!m->have_chain || m->requested == ZW_PROFILE_RELEASE2) return -1;
    for (int i = 0; i < ZW_RECEIVE_NETWORKS; i++)
        if (!strcmp(m->chain.chain, networks[i].chain)) return (int)i;
    return -1;
}

int zw_receive_address_index(const char *addr)
{
    if (zw_addr_check(addr) != ZW_AT_SAPLING) return -1;
    for (int i = 0; i < ZW_RECEIVE_NETWORKS; i++)
        if (!strncmp(addr, networks[i].prefix, strlen(networks[i].prefix))) return (int)i;
    return -1;
}

void zw_q_receive_poll(struct zw_worker *w, const struct zw_model *m)
{
    if (m->conn == ZW_CONN_ONLINE && zw_receive_chain_index(m) >= 0)
        zw_worker_enqueue(w, ZW_Q_RECEIVE, m->generation);
}

enum zw_err zw_q_receive_run(struct zw_rpc *r, struct zw_result *out)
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
        if (network >= 0 && !out->receive_addresses[network][0])
            snprintf(out->receive_addresses[network], sizeof(out->receive_addresses[network]), "%s", addr);
    }
    json_free(&v);
    return e;
}
