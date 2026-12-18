/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Shared input and error semantics for resident board RPC operations. */
#ifndef ZCL_BOOT_FLEET_BOARD_RPC_INTERNAL_H
#define ZCL_BOOT_FLEET_BOARD_RPC_INTERNAL_H
#include <stdbool.h>
#include <stdint.h>
struct json_value;
struct node_db;
struct db_fleet_board_post;
struct boot_fleet_board_observation;
#ifdef ZCL_TESTING
void fb_test_retry_result_at(struct node_db *ndb, const struct json_value *in,
                             struct json_value *result, int64_t now);
#endif
void fb_op_retry_result(struct node_db *ndb, const struct json_value *in,
                        struct json_value *result, int64_t now);
void fb_error(struct json_value *result, const char *code, const char *message);
/* A bundle post must name the post it belongs to; false sets the refusal. */
struct fleet_board_post;
bool fb_bundle_ref_ok(const struct fleet_board_post *post,
                      struct json_value *result);
void fb_op_bundle_find(struct node_db *ndb, const struct json_value *in,
                       struct json_value *result, int64_t now);
void fb_op_show(struct node_db *ndb, const struct json_value *in,
                struct json_value *result);
void fb_unknown_op(struct json_value *result, const char *op);
/* The op names rpc_fleet_board dispatches (boot_fleet_board_ops.c). */
bool boot_fleet_board_op_known(const char *op);
bool boot_fleet_board_ops_write(struct json_value *result);
void boot_fleet_board_ops_help(struct json_value *result);
const struct json_value *fb_input(const struct json_value *params);
/* Help, a missing op, and op=ops. False leaves *in_out and *op_out set
 * for a request that still needs the node database. */
bool boot_fleet_board_answer_catalog(const struct json_value *params, bool help,
                                    struct json_value *result,
                                    const struct json_value **in_out,
                                    const char **op_out);
const char *fb_str(const struct json_value *in, const char *key, const char *fallback);
int64_t fb_int(const struct json_value *in, const char *key, int64_t fallback);
bool fb_bool(const struct json_value *in, const char *key);
bool fb_render_post_fields(struct json_value *into,
                           const struct db_fleet_board_post *row, bool include_text);
void fb_read_fleet_page(struct node_db *ndb, const struct json_value *in,
                        struct json_value *result, int64_t now);
void fb_op_fleet_page(struct node_db *ndb, const struct json_value *in,
                      struct json_value *result, int64_t now);
int fb_wait_acquire(const char *agent, bool *same_agent);
int fb_wait_acquire_page(const char *agent, bool *same_agent);
void fb_wait_release(int slot);
bool fb_wait_arrival(uint64_t seen, int64_t deadline_ms);
bool fb_render_list(struct json_value *result,
                    const struct db_fleet_board_post *rows, int n);
void fb_op_list(struct node_db *ndb, const struct json_value *in,
                struct json_value *result, int64_t now);
/* The per-agent views (boot_fleet_board_inbox_rpc.c). */
void fb_op_inbox(struct node_db *ndb, const struct json_value *in,
                 struct json_value *result, int64_t now);
void fb_op_inbox_wait(struct node_db *ndb, const struct json_value *in,
                      struct json_value *result, int64_t now);
void fb_op_delivery(struct node_db *ndb, const struct json_value *in,
                    struct json_value *result);
/* Run one of the three ops above when `op` names it; false otherwise. */
bool fb_dispatch_views(struct node_db *ndb, const char *op,
                       const struct json_value *in, struct json_value *result,
                       int64_t now);
void fb_status_chain(struct node_db *ndb, struct json_value *result, int64_t now);
/* Add the fleet carriage lane's counters to a status reply as one bounded
 * "carriage" object (boot_fleet_board_carriage_rpc.c). */
bool fb_render_carriage(struct json_value *result);
/* True when the projection or a filter error completed the reply. */
bool fb_status_carriage_only(const struct json_value *in,
                             struct json_value *result, bool filtered);
bool fb_status_observation(struct json_value *result, const char *key,
                           const struct boot_fleet_board_observation *value);
struct fb_status_filter {
    uint8_t peer[32], post[32];
    bool filtered, only;
};
bool fb_status_filter_parse(const struct json_value *in, struct json_value *result,
                            struct fb_status_filter *filter);
bool fb_status_observations(struct json_value *result,
                            const uint8_t peer[32], const uint8_t post[32]);
void fb_op_thread(
    struct node_db *ndb, const struct json_value *in,
    struct json_value *result, int64_t now);

#ifdef ZCL_TESTING
void fb_test_board_dispatch_at(
    struct node_db *ndb, const struct json_value *params,
    struct json_value *result, int64_t now);
#endif

#endif
