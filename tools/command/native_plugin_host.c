/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: command-owned read-only connection and canonical RPC authority. */

#include "native_plugin_host.h"

#include "base/hex.h"
#include "base/log_macros.h"
#include "command/native_command.h"
#include "controllers/rpc_client.h"
#include "json/json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PHR_REPLY_MAX 4096u

static bool phr_result(const char *method, const char *params,
                       struct json_value *out)
{
    char *raw = node_rpc_call(method, params);
    size_t len = raw ? strnlen(raw, PHR_REPLY_MAX + 1u) : 0;
    json_init(out);
    bool ok = raw && len > 0 && len <= PHR_REPLY_MAX &&
              json_read(out, raw, len);
    node_rpc_call_free(raw);
    return ok;
}

static bool phr_hash_text(const struct json_value *doc, uint8_t out[32])
{
    const char *hex = doc && doc->type == JSON_STR ? json_get_str(doc) : NULL;
    uint8_t display[32];
    if (!hex || strlen(hex) != 64 || !zcl_hex_decode_lower(hex, display, 32))
        return false;
    for (size_t i = 0; i < 32; i++)
        out[i] = display[31 - i];
    return true;
}

static bool phr_hash_height(int height, uint8_t out[32])
{
    char params[32];
    int n = snprintf(params, sizeof params, "[%d]", height);
    if (n <= 0 || (size_t)n >= sizeof params)
        return false; // raw-return-ok:the caller returns a typed hostcall error
    struct json_value doc;
    bool ok = phr_result("getblockhash", params, &doc) &&
              phr_hash_text(&doc, out);
    json_free(&doc);
    return ok; // raw-return-ok:RPC or shape failure becomes a typed hostcall error
}

static bool phr_authority(void *context, int64_t *height, uint8_t hash[32])
{
    (void)context;
    struct json_value doc;
    if (!height || !phr_result("getchaintip", NULL, &doc))
        return false;
    const struct json_value *h = json_get(&doc, "height");
    const struct json_value *hash_value = json_get(&doc, "hash");
    bool ok = doc.type == JSON_OBJ && h && h->type == JSON_INT &&
              json_get_int(h) >= 0 && json_get_int(h) <= INT32_MAX &&
              phr_hash_text(hash_value, hash);
    if (ok)
        *height = json_get_int(h);
    json_free(&doc);
    return ok;
}

static bool phr_canonical(void *context, int height, int64_t tip_height,
                          const uint8_t tip_hash[32], uint8_t out[32])
{
    (void)context;
    uint8_t current_tip[32];
    if (height < 0 || tip_height < height || tip_height > INT32_MAX ||
        !tip_hash || !phr_hash_height((int)tip_height, current_tip) ||
        memcmp(current_tip, tip_hash, 32) != 0)
        return false;
    if (height == tip_height) {
        memcpy(out, tip_hash, 32);
        return true;
    }
    if (!phr_hash_height(height, out))
        return false; // raw-return-ok:a missing canonical hash is a clean not-found reply
    return phr_hash_height((int)tip_height, current_tip) &&
           memcmp(current_tip, tip_hash, 32) == 0;
}

static struct zcl_result plg_live_init_rpc(struct plugin_host_node *node,
                                           struct node_db *ro_ndb,
                                           const char *plugin_name)
{
    return plugin_host_node_init_external(node, ro_ndb, plugin_name,
                                          phr_authority, NULL,
                                          phr_canonical, NULL);
}

/* The node side: the read-only connection plus the canonical RPC authority.
 * False leaves the host without chain methods. */
static bool plg_live_node_open(struct plg_live_host *host, const char *datadir,
                               const char *plugin_name)
{
    zcl_native_bridge_ensure_rpc();
    if (zcl_native_node_db_open_readonly(datadir, &host->db, &host->ndb, NULL, 0) !=
        ZCL_NODE_DB_RO_OK)
        return false;
    if (!plg_live_init_rpc(&host->node, &host->ndb, plugin_name).ok ||
        !plugin_host_node_handlers(&host->node_handlers, &host->node).ok) {
        zcl_native_node_db_close_readonly(&host->db, &host->ndb);
        return false;
    }
    return true;
}

bool plg_live_host_open(struct plg_live_host *host, const char *datadir,
                        const char *plugin_root, const char *plugin_name)
{
    if (!host)
        return false;
    memset(host, 0, sizeof *host);
    plugin_host_store_init(&host->store);
    if (!plugin_name)
        return false;
    /* No datadir configured: no node, so no chain methods; the confined
     * state store does not need one. */
    bool node_ok = datadir != nullptr && datadir[0] != '\0' &&
                   plg_live_node_open(host, datadir, plugin_name);
    bool store_ok = plugin_root != nullptr && plugin_root[0] != '\0' &&
                    plugin_host_store_open(&host->store, plugin_root,
                                           plugin_name).ok;
    if (!store_ok && plugin_root != nullptr && plugin_root[0] != '\0')
        LOG_WARN("plugin", "plugin state store unavailable: host calls for state "
                           "and events will answer unavailable");
    if (node_ok && store_ok)
        (void)plugin_host_store_attach(&host->store, &host->node_handlers);
    if (store_ok)
        (void)plugin_host_store_handlers(&host->handlers, &host->store);
    else if (node_ok)
        host->handlers = host->node_handlers;
    host->ready = node_ok || store_ok;
    return host->ready;
}

void plg_live_host_close(struct plg_live_host *host)
{
    if (!host)
        return;
    plugin_host_store_close(&host->store);
    zcl_native_node_db_close_readonly(&host->db, &host->ndb);
    memset(host, 0, sizeof *host);
}

const struct plugin_hostcall_handlers *plg_live_host_handlers(
    const struct plg_live_host *host)
{
    return host && host->ready ? &host->handlers : NULL;
}
