/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: command-owned read-only connection, canonical RPC authority and
 * confined per-plugin state store for live plugin host calls. */
#ifndef ZCL_NATIVE_PLUGIN_HOST_H
#define ZCL_NATIVE_PLUGIN_HOST_H

#include "models/database.h"
#include "services/plugin_host_handlers.h"

#include <stdbool.h>

struct sqlite3;

struct plg_live_host {
    struct sqlite3 *db;
    struct node_db ndb;
    struct plugin_host_node node;
    struct plugin_hostcall_handlers node_handlers;
    struct plugin_host_store store;
    struct plugin_hostcall_handlers handlers;
    bool ready;
};

/* Open the configured node's database read-only, bind canonical RPC reads,
 * and open the plugin's confined state store under plugin_root. Either side
 * may be absent: a datadir without a node leaves chain methods unavailable,
 * a plugin_root that does not hold the plugin leaves state and events
 * unavailable, and false means no host call is served at all. The store
 * forwards the node methods, so `handlers` is the one table a run serves. */
bool plg_live_host_open(struct plg_live_host *host, const char *datadir,
                        const char *plugin_root, const char *plugin_name);
void plg_live_host_close(struct plg_live_host *host);
const struct plugin_hostcall_handlers *plg_live_host_handlers(
    const struct plg_live_host *host);

#endif
