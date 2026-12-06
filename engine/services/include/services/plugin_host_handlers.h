/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: node-backed READ-ONLY handlers for the plugin host-call protocol
 * (plugin/plugin_hostcall.h), plus the confined per-plugin state and event
 * handlers of plugin_host_store.c. plugin_host_node_handlers fills
 * chain.tip, chain.header_by_height and log.write; state.get, state.put and
 * event.append stay NULL there and answer UNAVAILABLE. The store table
 * (plugin_host_store_handlers) fills those three and optionally forwards the
 * node methods, so one table can serve a whole run; wallet.request stays
 * PLANNED everywhere.
 *
 * Reads reuse existing paths only: the served authority pair or canonical RPC,
 * plus the block model's hash-and-height header read. Nothing here writes
 * chain or wallet state, takes cs_main or holds a lock across a reply.
 *
 * Reply layouts (big-endian, as the frame):
 *   chain.tip              height u32, block hash 32, block time u32 (40 bytes)
 *   chain.header_by_height canonical header serialization (140+ bytes), or an
 *                          EMPTY OK reply when no canonical header exists at
 *                          that height or it is past the served tip (a real
 *                          header is never empty, so empty means not found)
 *   log.write              empty
 *
 * Threading (enforced at construction, not just documented): the node is bound
 * to the thread that calls plugin_host_node_init, with a DEDICATED READ-ONLY
 * node_db connection that thread owns. No cached statement of the node's
 * main connection is touched, and every handler refuses when called from any
 * other thread. Header reads use per-call prepared statements on that
 * connection; canonical heights come from the lock-free active chain index and
 * must agree with the authority tip, so a stored fork block is never served.
 * log.write drops C0/DEL/C1 controls and malformed UTF-8; it keeps valid
 * UTF-8 text.
 *
 * The confined store (plugin_host_store, below) follows the same owner-thread
 * rule: plugin_host_store_open binds the calling thread, and every store
 * handler refuses on any other.
 *
 * Confined per-plugin state and events (plugin_host_store.c):
 *   state.get     klen u8, key            -> value bytes; an EMPTY OK reply
 *                                           means no value is stored
 *   state.put     klen u8, key, value     -> empty; an empty value is refused
 *   event.append  tlen u8, topic, event   -> empty; an empty topic or event is
 *                                           refused
 *
 * Isolation: the store is rooted at ROOT/NAME (the signed plugin store's own
 * per-plugin directory), and every file it touches lives under the reserved
 * NAME/state directory the plugin store's uninstall never removes. All file
 * access is through retained, owner-verified directory handles
 * (platform/directory_transaction.h): no path is re-resolved after the open,
 * so a key is never a filename. A key's file name is the lowercase hex
 * SHA3-256 of a domain-separated digest of the key bytes, so no key can
 * traverse out of the state directory and no two plugins share a directory.
 *
 * Durability: values are written to an exclusive staging file, fsynced and
 * atomically renamed over the destination, then the directory is flushed.
 * Events are appended to NAME/state/events.log as a hash chain: each record
 * carries a domain-separated SHA3-512 digest ("z23.plugin.event.v1", the
 * plugin name, sequence, topic, event bytes and the previous record's
 * digest), which attributes the record to the plugin identity and makes the
 * log tamper-evident without new classical crypto (tools/lint/hash_pq_only).
 * Each append fsyncs the log. At open the log is walked: the longest
 * digest-valid prefix is kept, a torn trailing record (a crashed append) is
 * truncated, and a complete record that fails verification marks the log
 * corrupt and event.append refuses from then on while state keeps working.
 *
 * Quotas (defaults in the constants below; the struct fields may only be
 * lowered by the embedding host, never raised above the defaults): bounded
 * key count, bounded value size, bounded total state bytes, bounded event
 * count, bounded event size and bounded total event bytes. A put or append
 * past a quota is refused. The counters are re-read from the directory at
 * open, so they survive restarts; one supervisor per plugin is enforced by
 * the store's run registration, and a concurrent one-shot writer can at most
 * overshoot a quota by one value. */
#ifndef ZCL_SERVICES_PLUGIN_HOST_HANDLERS_H
#define ZCL_SERVICES_PLUGIN_HOST_HANDLERS_H

#include "base/result.h"
#include "platform/directory_transaction.h"
#include "plugin/plugin_hostcall.h"

#include <stdbool.h>
#include <stddef.h>
#include <pthread.h>
#include <stdint.h>

struct node_db;
struct active_chain;
struct block_index;

#define PLUGIN_HOST_NAME_MAX 48u      /* plugin name bytes kept in a log prefix */
#define PLUGIN_HOST_LOG_TEXT_MAX 256u /* log text bytes accepted per line */
#define PLUGIN_HOST_LOG_LINE_MAX 384u /* "[plugin NAME] " plus text, with NUL */
#define PLUGIN_HOST_LOG_BURST 20u     /* lines accepted per rate window */
#define PLUGIN_HOST_LOG_WINDOW_MS 1000 /* rate window length */
#define PLUGIN_HOST_TIP_REPLY_BYTES 40u

enum plugin_host_log_level {
    PLUGIN_HOST_LOG_DEBUG = 0,
    PLUGIN_HOST_LOG_INFO = 1,
    PLUGIN_HOST_LOG_WARN = 2,
    PLUGIN_HOST_LOG_ERROR = 3
};

/* Served authority source: fills the tip height and hash, false when none is
 * published. NULL in the node means the reducer's served authority pair. */
typedef bool (*plugin_host_authority_fn)(void *context, int64_t *height,
                                         uint8_t hash[32]);
/* Monotonic milliseconds for the log rate window; NULL means the node clock. */
typedef int64_t (*plugin_host_now_ms_fn)(void *context);
/* One slot of the active chain index; NULL in the node means active_chain_at
 * on the node's chain. A test seam for a reorg between two slot reads. */
typedef const struct block_index *(*plugin_host_slot_fn)(void *context,
                                                         const struct active_chain *chain,
                                                         int height);
/* Receives one sanitized log line; NULL means the node log. */
typedef void (*plugin_host_log_sink_fn)(void *context, unsigned level,
                                        const char *line);
/* Resolve height on the chain ending at the supplied authority tip. */
typedef bool (*plugin_host_canonical_hash_fn)(void *context, int height,
                                              int64_t tip_height,
                                              const uint8_t tip_hash[32],
                                              uint8_t out[32]);

struct plugin_host_node {
    struct node_db *ndb;               /* read-only, owned by the serving thread */
    const struct active_chain *chain;  /* canonical height -> hash index */
    pthread_t owner;                   /* the thread that called init */
    char plugin[PLUGIN_HOST_NAME_MAX + 1]; /* sanitized by plugin_host_node_init */
    plugin_host_authority_fn authority;
    void *authority_context;
    plugin_host_now_ms_fn now_ms;
    void *now_context;
    plugin_host_slot_fn slot;
    void *slot_context;
    plugin_host_log_sink_fn log_sink;
    void *log_context;
    int64_t window_start_ms; /* rate window, owned by log.write */
    unsigned window_lines;
    uint64_t log_dropped;    /* lines refused by the rate limit */
    plugin_host_canonical_hash_fn canonical_hash;
    void *canonical_context;
};

/* Prepare a node for one plugin on the CALLING thread, which becomes the only
 * thread allowed to run its handlers (each handler refuses on any other).
 * ro_ndb must be an open, strictly read-only connection that this thread owns
 * (for example from zcl_native_node_db_open_readonly); a writable or closed
 * connection is refused (sqlite3_db_readonly). chain is the node's active
 * chain index (&ms->chain_active), read lock-free. The plugin name has control
 * bytes stripped and is cut at PLUGIN_HOST_NAME_MAX; an empty result is
 * refused. */
struct zcl_result plugin_host_node_init(struct plugin_host_node *node,
                                        struct node_db *ro_ndb,
                                        const struct active_chain *chain,
                                        const char *plugin_name);

/* External canonical source variant. The same read-only database and owner
 * thread rules apply. Both callbacks are required; chain remains NULL. */
struct zcl_result plugin_host_node_init_external(
    struct plugin_host_node *node, struct node_db *ro_ndb,
    const char *plugin_name, plugin_host_authority_fn authority,
    void *authority_context, plugin_host_canonical_hash_fn canonical_hash,
    void *canonical_context);

/* Fill out with the node-backed handlers (context = node) and leave every
 * other method NULL. Refuses a null argument without writing. */
struct zcl_result plugin_host_node_handlers(struct plugin_hostcall_handlers *out,
                               struct plugin_host_node *node);

/* ---- Confined per-plugin state and events (plugin_host_store.c) ---- */

/* Quota defaults. The struct fields start at these values and may only be
 * lowered; the handler treats anything above a default as the default. */
#define PLUGIN_HOST_STATE_ENTRIES_MAX 1024u
#define PLUGIN_HOST_STATE_VALUE_MAX 65536u
#define PLUGIN_HOST_STATE_TOTAL_MAX 1048576u
#define PLUGIN_HOST_EVENTS_MAX 4096u
#define PLUGIN_HOST_EVENT_BYTES_MAX 65536u
#define PLUGIN_HOST_EVENTS_TOTAL_MAX 4194304u
/* Fixed leaves inside NAME/state: values are 64 lowercase hex characters, the
 * log name is not valid hex of that length, so the two never collide. */
#define PLUGIN_HOST_EVENTS_LEAF "events.log"

struct plugin_host_store {
    struct platform_directory_transaction plugdir; /* ROOT/NAME, retained */
    struct platform_directory_transaction state;   /* NAME/state, lazy */
    struct platform_directory_child log;           /* events.log, lazy */
    const struct plugin_hostcall_handlers *base;   /* optional node table */
    char plugin[PLUGIN_HOST_NAME_MAX + 1];
    pthread_t owner;
    uint64_t next_seq;      /* one past the last verified event */
    uint8_t last_digest[64]; /* digest of the last verified event, zeros when none */
    size_t state_entries;   /* hex-named value files seen or written */
    size_t state_bytes;     /* their total bytes */
    size_t event_count;     /* verified records in the log */
    size_t event_bytes;     /* verified log bytes, the append offset */
    bool log_bad;           /* a complete record failed verification */
    unsigned long stage;    /* staging-file counter */
    size_t max_state_entries, max_state_value, max_state_total;
    size_t max_events, max_event_bytes, max_events_total;
};

/* Zero the store and release its retained handles; safe on any store the
 * inits below have touched, and on one whose open refused. */
void plugin_host_store_init(struct plugin_host_store *st);

/* Bind the store to ROOT/NAME on the CALLING thread, which becomes the only
 * thread allowed to run its handlers. ROOT must be absolute and NAME must
 * match the plugin store grammar (lowercase letters, digits and hyphens, at
 * most PLUGIN_NAME_MAX bytes). The plugin directory must already exist as a
 * real owner-private directory; nothing is created here. Quotas start at the
 * defaults above. The state directory is created lazily by the first
 * successful state.put or event.append. */
struct zcl_result plugin_host_store_open(struct plugin_host_store *st,
                                         const char *root, const char *name);
void plugin_host_store_close(struct plugin_host_store *st);

/* Forward the node table's methods through the store table (see below). The
 * table is borrowed and must outlive the store. */
struct zcl_result plugin_host_store_attach(struct plugin_host_store *st,
                              const struct plugin_hostcall_handlers *base);

/* Fill out with state.get, state.put and event.append (context = st) and,
 * when a base table was attached, forwarders for its chain.tip,
 * chain.header_by_height and log.write. Every other method stays NULL.
 * Refuses a null argument or an unopened store without writing. */
struct zcl_result plugin_host_store_handlers(struct plugin_hostcall_handlers *out,
                              struct plugin_host_store *st);

#endif
