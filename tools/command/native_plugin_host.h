/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: command-owned read-only connection for live plugin host calls. */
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
    struct plugin_hostcall_handlers handlers;
    bool ready;
};

/* Open the configured node's database read-only and bind canonical RPC reads.
 * False leaves no live handlers available; it never selects an offline chain. */
bool plg_live_host_open(struct plg_live_host *host, const char *datadir,
                        const char *plugin_name);
void plg_live_host_close(struct plg_live_host *host);
const struct plugin_hostcall_handlers *plg_live_host_handlers(
    const struct plg_live_host *host);

#endif
