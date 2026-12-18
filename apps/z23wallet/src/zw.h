/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the single internal header of the z23-wallet GUI program. */
#ifndef ZW_H
#define ZW_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "gui/ui.h"
#include "gui/window.h"
#include "json/json.h"
#include "zw_node_history.h"
#include "zw_node_blocks.h"

#define ZW_PATH 512
#define ZW_MAX_MONEY INT64_C(2100000000000000) /* 21e6 ZCL in zatoshi */
#define ZW_VERSION "0.2"
#define ZW_RELEASE_DATE "Nov 23 2026"
#define ZW_CRED_MAX 1024 /* rpcuser / rpcpassword bytes accepted from zclassic.conf */

enum zw_err {
    ZW_OK = 0, ZW_ERR_REFUSED, ZW_ERR_TIMEOUT, ZW_ERR_AUTH, ZW_ERR_BAD_REPLY,
    ZW_ERR_RPC, ZW_ERR_NOMEM, ZW_ERR_IO, ZW_ERR_SEARCHING
};

enum zw_profile { ZW_PROFILE_AUTO, ZW_PROFILE_Z23, ZW_PROFILE_ZCLASSICD, ZW_PROFILE_RELEASE2, ZW_PROFILE_TESTNET };
static inline bool zw_profile_testnet(enum zw_profile profile)
{
    return profile == ZW_PROFILE_TESTNET || profile == ZW_PROFILE_RELEASE2;
}

enum zw_connection_choice {
    ZW_CONNECTION_LAUNCH, ZW_CONNECTION_ALTERNATE, ZW_CONNECTION_LOCAL_ZCLASSICD,
    ZW_CONNECTION_PUBLIC_TESTNET, ZW_CONNECTION_MAINNET
};

struct zw_options {
    char datadir[ZW_PATH];
    uint16_t rpcport;
    uint16_t faucet_port;
    char faucet_host[254];
    enum zw_profile profile;
    enum gui_backend_kind backend;
    int32_t width, height;
    float scale;
    char script[ZW_PATH], shot[ZW_PATH], shot_dir[ZW_PATH], bench[ZW_PATH],
        log[ZW_PATH], z23[ZW_PATH];
    const char *payment_uri; /* Borrowed UTF-8 argv for this launch only. */
    int32_t shot_after_ms, qa_frames;
    bool exit_after_shot, version, help;
    bool export_history; /* The independent CSV worker uses strict, uncached Activity reads. */
    bool public_testnet; /* A separate worker pinned to the discovered node kind. */
};

static inline bool zw_public_testnet(const struct zw_options *o)
{
    return o->profile == ZW_PROFILE_TESTNET || o->public_testnet;
}

/* ---- log ---- */
void zw_log_open(const char *path);
void zw_log_close(void);
void zw_log_secret(const char *secret); /* any line containing it is dropped */
void zw_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* ---- args ---- */
void zw_copy(char *dst, size_t cap, const char *src);
int zw_choice(const char *s, const char *const choices[], size_t count);
bool zw_args_parse(int argc, char **argv, struct zw_options *o, char *err, size_t cap);
const char *zw_args_help(void);

/* NULL paths select the running wallet and OS install root. */
bool zw_autoboot_find(const struct zw_options *o, const char *wallet, const char *root, char out[ZW_PATH]);
typedef bool (*zw_autoboot_spawn_fn)(char *const argv[]);
typedef bool (*zw_autoboot_stop_fn)(const struct zw_options *o);
bool zw_autoboot_start(const struct zw_options *o, zw_autoboot_spawn_fn spawn);
bool zw_autoboot_stop(const struct zw_options *o, zw_autoboot_stop_fn stop_fn);
#define ZW_AUTOBOOT_STATUS "Starting Z23 node..."

/* ---- amounts (integer zatoshi) ---- */
bool zw_amount_parse(const char *s, size_t len, int64_t *zat);
bool zw_amount_from_json(const struct json_value *v, int64_t *zat);
/* Legacy display format: up to 8 decimals, trailing zeros stripped, no
 * thousands separators; unit appends " ZCL" (" ZCT" when testnet). */
size_t zw_amount_format(int64_t zat, char *buf, size_t cap, bool unit);
size_t zw_amount_format_net(int64_t zat, char *buf, size_t cap, bool testnet);
void zw_decimal(int64_t zat, char *buf, size_t cap);
void zw_money(int64_t zat, bool testnet, char *buf, size_t cap);
void zw_fmt_int(int64_t v, char *buf, size_t cap); /* heights: 1,234,567 */
void zw_fmt_age(int64_t seconds, char *buf, size_t cap); /* "16 s", "3 min", "2 h", "5 days" */

/* ---- locate ---- */
FILE *zw_fopen_read(const char *path_utf8);
FILE *zw_fopen_append_private(const char *path_utf8);
FILE *zw_fopen_binary(const char *path_utf8, char access);
#if defined(_WIN32)
bool zw_widen(const char *utf8, wchar_t *wide, int cap, bool strict);
bool zw_narrow(const wchar_t *wide, char *utf8, int cap, bool strict);
#endif
bool zw_default_testnet_dir(char dir[ZW_PATH]);
/* Environment variable as UTF-8; empty string when unset or too long. */
const char *zw_env_utf8(const char *name, char *buf, size_t cap);
enum zw_cred { ZW_CRED_NONE, ZW_CRED_COOKIE, ZW_CRED_CONF };
struct zw_endpoint {
    char host[16];
    uint16_t port;
    char datadir[ZW_PATH];    /* the node's data folder */
    char cookie_dir[ZW_PATH]; /* where .cookie lives (datadir=, testnet3/, regtest/) */
    char conf_path[ZW_PATH];  /* zclassic.conf that supplied credentials, if any */
    char auth[2800]; /* full "Authorization" header value; cleansed on replace */
    enum zw_profile profile;
    enum zw_cred cred_src;
    bool testnet, regtest, valid;
};
#define ZW_TRIED_MAX 10
struct zw_tried { char path[ZW_PATH]; char reason[48]; };
struct zw_locate_report {
    struct zw_tried tried[ZW_TRIED_MAX];
    size_t ntried;
};
bool zw_locate(const struct zw_options *o, struct zw_endpoint *ep, struct zw_locate_report *rep);
/* Default zclassicd datadir has a readable .cookie. File check only. */
bool zw_zclassicd_local_present(void);
size_t zw_z23_candidates(const struct zw_options *o, char dirs[6][ZW_PATH]);
bool zw_endpoint_matches(const struct zw_endpoint *ep, enum zw_profile profile, uint16_t port, const char *datadir);
size_t zw_hex_span(const char *s);
/* 64 hex characters: the only txid the wallet shows, copies or links. */
bool zw_txid_ok(const char *s);
bool zw_cookie_load(struct zw_endpoint *ep);
void zw_endpoint_wipe(struct zw_endpoint *ep);
bool zw_base64(const unsigned char *in, size_t n, char *out, size_t cap);

/* ---- http / rpc ---- */
/* Aborts requests from another thread: fire is permanent (shutdown), abort ends
 * only the request in flight and is cleared before the next job (watchdog). */
struct zw_cancel;
struct zw_cancel *zw_cancel_new(void);
void zw_cancel_free(struct zw_cancel *c);
void zw_cancel_fire(struct zw_cancel *c);
void zw_cancel_abort(struct zw_cancel *c);
void zw_cancel_clear_abort(struct zw_cancel *c);
bool zw_cancelled(struct zw_cancel *c);
enum zw_phase { ZW_PHASE_IDLE, ZW_PHASE_LOCATE, ZW_PHASE_CONNECT, ZW_PHASE_SEND, ZW_PHASE_RECV };
const char *zw_phase_name(int phase);
struct zw_buf { char *data; size_t len, cap; bool sensitive; };
void zw_buf_free(struct zw_buf *b);
char *zw_http_reply_body(char *raw, size_t *len, int *status);
struct sockaddr_in;
enum zw_err zw_http_public(const struct sockaddr_in *addr, const char *request, size_t limit,
                           uint64_t deadline, struct zw_cancel *cancel, struct zw_buf *raw);
/* One request; deadline_ms bounds connect + send + every receive together. */
enum zw_err zw_http_post(const struct zw_endpoint *ep, const char *body, size_t len,
                         struct zw_buf *reply, uint32_t deadline_ms, int *http_status,
                         atomic_int *phase, struct zw_cancel *cancel);

struct zw_rpc_error { int code; enum zw_err kind; char message[160]; };
#define RPC_WARMING (-28)
struct zw_rpc {
    struct zw_endpoint ep;
    struct zw_history_cache *history_cache;
    const struct zw_options *opt;
    struct zw_cancel *cancel; /* may be NULL */
    struct zw_locate_report report;
    bool missing_walletsummary, missing_getwalletsummary, z23_refused;
    bool chain_has_sse;
    bool may_send;  /* only the Send runner's client may call z_sendmany */
    bool send_flow; /* the Send runner and its "Check again": the send's status reads */
    uint32_t next_id;
    uint32_t deadline_ms; /* 0 = 5000 */
    atomic_int phase;
    atomic_llong progress_ms; /* monotonic ms of the last finished node call (the watchdog measures from it) */
};
/* Against zclassicd only the allowlisted reads are sent (R5). */
bool zw_rpc_legacy_allowed(const char *method);
/* The Send page's own calls, outside the read allowlist and refused to any
 * other client on any node: z_sendmany only with may_send (the runner of a
 * payment confirmed in its dialog), its status, journal and mempool reads
 * only with send_flow (that runner and its "Check again"). */
bool zw_rpc_send_flow_method(const char *method);
bool zw_rpc_send_flow_allowed(const char *method, bool may_send, bool send_flow);
/* Locate the node now if needed; false when none was found. */
bool zw_rpc_ensure(struct zw_rpc *r);
/* REFUSED, or a TIMEOUT while connecting: nothing listens on the port. */
bool zw_rpc_unreachable(enum zw_err err, int fail_phase);
/* Stamp progress: one node call (or locate) finished, whatever its outcome. */
void zw_rpc_progress(struct zw_rpc *r);
enum zw_err zw_rpc_call(struct zw_rpc *r, const char *method, const char *params_json,
                        struct json_value *result, struct zw_rpc_error *e);
/* Initialize a fresh result before the call, including on early failures. */
enum zw_err zw_rpc_call_init(struct zw_rpc *r, const char *method, const char *params_json,
                             struct json_value *result, struct zw_rpc_error *e);

/* ---- activity rows (lane P3): beta13's TransactionItem, integer zatoshi ---- */
#define ZW_ACT_MAX 20000u    /* rows kept in memory; the table is virtual on top of them */
#define ZW_ACT_PAGE 100u     /* rows asked of a legacy node per call */
#define ZW_ACT_GROW 200u     /* rows added by one "load more" when the user nears the end */
#define ZW_TXID_MAX 68
#define ZW_ACT_ADDR 256
#define ZW_ACT_MEMO_TEXT 1100
enum zw_tx_kind { ZW_TX_SENT, ZW_TX_RECEIVED, ZW_TX_MINED, ZW_TX_MATURING, ZW_TX_OTHER };
struct zw_tx {
    int64_t time;      /* unix seconds; 0 when the node gave none */
    int64_t zat;       /* signed: amount plus fee, as beta13 shows it */
    int64_t confs;     /* never negative: the node's -1 counts as 0 */
    uint32_t memo_off; /* offset into zw_activity.pool; 0 = no memo */
    uint8_t kind;      /* enum zw_tx_kind */
    char cat[12];      /* the node's own category word, shown only for ZW_TX_OTHER */
    bool expired, memo_hex, from_known, from_shielded, public_hint, privacy_unknown;
    char txid[ZW_TXID_MAX];
    char addr[ZW_ACT_ADDR]; /* empty when no address is reported */
};
struct zw_activity {
    size_t n;
    size_t scanned;     /* history entries covered by this read, including filtered legacy rows */
    size_t cap;         /* rows allocated */
    struct zw_tx *rows; /* newest first */
    uint16_t *matches;  /* Activity view's filtered row indices, in display order */
    size_t nmatch;
    char *pool;         /* memo text, NUL separated; pool[0] is a reserved NUL */
    size_t pool_used, pool_cap;
    bool more;          /* the node has older history than what is loaded */
    bool cut;           /* a bounded read stopped before the requested row count */
    bool shielded_unavailable;
    bool partial;       /* some rows still wait for a lookup: ask again at once */
    uint64_t fp;
};
const char *zw_act_memo(const struct zw_activity *a, const struct zw_tx *t);
/* Beta13 wording: Type column text, privacy pill, cell strings. */
const char *zw_tx_type_word(const struct zw_tx *t);
enum gui_style zw_tx_pill(const struct zw_tx *t, const char **label);
void zw_tx_date(int64_t time, char *buf, size_t cap);        /* "yyyy-MM-dd hh:mm" local time */
void zw_tx_date_long(int64_t time, char *buf, size_t cap);   /* "Tue Nov 14 22:13:20 2023" */
bool zw_tx_memo_reply(const char *memo, char *addr, size_t cap); /* last line is a z-address */
size_t zw_activity_csv(const struct zw_activity *a, bool testnet, char *buf, size_t cap);
struct platform_private_file;
struct zw_model;
bool zw_activity_complete(const struct zw_activity *a);
bool zw_activity_csv_write(struct platform_private_file *file, const struct zw_model *report);
bool zw_activity_export_name(char *name, size_t cap);
bool zw_activity_export_selected(const struct zw_model *report, const char *path, bool create_only,
                                 bool (*before_replace)(void *), void *ctx);
enum zw_csv_selection { ZW_CSV_CANCELLED, ZW_CSV_SELECTED, ZW_CSV_ERROR };
#define ZW_CSV_PATH 4096
struct zw_csv_destination { char path[ZW_CSV_PATH]; void *held; };
enum zw_csv_selection zw_export_csv_dialog(struct gui_window *win, struct zw_csv_destination *dst);
void zw_export_close(struct zw_csv_destination *dst);
bool zw_export_publish(struct zw_csv_destination *dst, const struct zw_model *active, struct zw_activity *history);
void zw_activity_free(struct zw_activity *a);
bool zw_activity_push(struct zw_activity *a, const struct zw_tx *t, const char *memo);
uint32_t zw_activity_memo_add(struct zw_activity *a, const char *s); /* offset of a stored memo; 0 on failure */
void zw_q_activity_force(void);
void zw_q_activity_done(uint32_t generation);
void zw_q_activity_want(size_t n);
void zw_q_activity_sync_want(size_t n);
void zw_activity_cache_free(struct zw_rpc *r);
void zw_q_activity_limits(int lookups, uint32_t job_ms);
void zw_activity_finish(struct zw_activity *a); /* newest first, stable; sets fp */
bool zw_act_signed_amount(const struct json_value *v, int64_t *zat);
bool zw_act_decode_memo(const char *hex, char *out, size_t cap, bool *is_hex);

/* ---- queries, worker, model ---- */
enum zw_query { ZW_Q_CHAIN, ZW_Q_NET, ZW_Q_WALLET, ZW_Q_BALANCES, ZW_Q_INFO, ZW_Q_ACTIVITY,
                ZW_Q_RECEIVE, ZW_Q_NAMES, ZW_Q_COUNT, ZW_Q_TOKEN_INDEX = ZW_Q_COUNT,
                ZW_Q_TOKENS, ZW_Q_CREATE_ADDRESS, ZW_Q_NODE_LOOKUP,
                ZW_Q_NODE_BLOCK, ZW_Q_NODE_SAMPLE, ZW_Q_PHRASE, ZW_Q_FAUCET };

struct zw_faucet_job {
    char address[48], datadir[ZW_PATH];
    enum zw_profile profile;
    uint16_t port;
    bool regtest, ironwood;
};

enum zw_phrase_op { ZW_PHRASE_IDLE, ZW_PHRASE_INFO, ZW_PHRASE_SHOW, ZW_PHRASE_RESTORE,
                    ZW_LOCK_NOW, ZW_LOCK_UNLOCK, ZW_LOCK_ENCRYPT, ZW_BACKUP_FILE, ZW_BACKUP_MANAGED };
#define ZW_PASS_CAP 512
#define ZW_PASS_PARAMS_CAP (6 * ZW_PASS_CAP + 16)
#define ZW_PASS_INPUT "lk_pass"
#define ZW_PASS_CONFIRM "lk_confirm"
#define ZW_PHRASE_CAP 513
#define ZW_PHRASE_INPUT "phrase_input"
enum { ZW_BACKUP_WORDS = 24, ZW_BACKUP_CHECKS = 3, ZW_BACKUP_FUNDED = 32 };

struct zw_node_scan {
    struct zw_node_history draft;
    uint32_t generation, ticket;
    unsigned next;
    uint8_t tip_hash[32];
    bool started, waiting, completed, have_tip_hash;
};

struct zw_chain {
    uint8_t tip_hash[32];
    bool have_tip_hash;
    int64_t blocks, headers, tiptime;
    int32_t progress_permille;
    bool application_held;
    char chain[16];
    bool provisional, ibd, reports_genesis;
};
struct zw_net { int64_t connections, inbound, outbound, version; char subversion[64]; };
struct zw_info {
    int64_t connections, version, solps, unlocked_until, paytxfee;
    bool has_solps, has_paytxfee, reports_encryption, lock_known, names_enabled, names_synced;
};
enum zw_ownership_coverage { ZW_OWNERSHIP_UNKNOWN, ZW_OWNERSHIP_UNOBSERVED, ZW_OWNERSHIP_OBSERVED };
struct zw_wallet {
    int64_t spendable, pending, publicf, immature, total, scanned, behind;
    int64_t private_reported; /* -1 for an incomplete ownership report */
    int pending_blocks;
    enum zw_ownership_coverage ironwood_ownership;
    bool send_allowed, current, locked, encrypted, lock_known, known, legacy;
    char reason[112];
};

enum { ZW_SSE_STATUS = 1, ZW_SSE_CHAIN = 2, ZW_SSE_WALLET = 4, ZW_SSE_TX = 8 };
struct zw_sse_batch {
    unsigned events;
    bool serving, phrase_avail;
    int percent;
    char phase[160], fingerprint[65];
    struct zw_chain chain;
    int64_t peers, tx_count;
    double solps, difficulty;
    struct zw_wallet wallet;
};

struct zw_sse_parser {
    uint64_t id, last_id;
    unsigned event;
    size_t used;
    bool headers_done, dropped;
    char line[1024], data[1024];
};

bool zw_sse_feed(struct zw_sse_parser *p, struct zw_sse_batch *batch, const char *bytes, size_t len);
struct zw_sse;
struct zw_sse *zw_sse_start(struct gui_window *win, const struct zw_options *o);
bool zw_sse_set_datadir(struct zw_sse *s, const char *dir); /* NULL disables, empty searches defaults. */
void zw_sse_take(struct zw_sse *s, struct zw_sse_batch *batch);
bool zw_sse_connected(struct zw_sse *s);
void zw_sse_stop(struct zw_sse *s);

#define ZW_BAL_MAX 512
enum zw_addr_kind { ZW_ADDR_SAPLING, ZW_ADDR_SPROUT, ZW_ADDR_PUBLIC };
struct zw_bal_row { char addr[100]; int64_t zat, confirmed_zat; bool unconfirmed; uint8_t kind; };
struct zw_balances {
    size_t n, more; /* more: addresses beyond ZW_BAL_MAX (footer row) */
    bool any_unconfirmed;
    struct zw_bal_row rows[ZW_BAL_MAX];
};
enum zw_addr_kind zw_addr_kind_of(const char *addr);

enum { ZW_RECEIVE_NETWORKS = 4, ZW_RECEIVE_PAGE = 5 };
typedef char zw_receive_addr[100];

struct zw_phrase_job {
    enum zw_phrase_op op;
    enum zw_profile profile;
    uint16_t port;
    char datadir[ZW_PATH], params[ZW_PASS_PARAMS_CAP];
};

struct zw_backup_coverage {
    size_t n;
    bool more;
    zw_receive_addr addresses[ZW_BACKUP_FUNDED];
};
struct zw_receive_request {
    char datadir[ZW_PATH], chain[16];
    char previous_private[100]; /* selected address when requesting another one */
    uint16_t port;
    bool testnet, regtest, transparent;
    enum zw_profile profile; /* node kind captured when the owner clicks */
};
struct zw_result {
    struct zw_tokens *tokens; /* owned until accepted by the model */
    bool token_index_enabled;
    int64_t sample_height;
    char block_query[ZW_BLOCK_HASH];
    uint32_t block_ticket;
    struct zw_block block;
    bool have_node_rate;
    double node_rate;
    enum zw_query kind;
    uint32_t generation;
    enum zw_err err;
    struct zw_rpc_error rpc;
    int warmup_progress;
    char warmup_phase[160];
    enum zw_profile profile;
    enum zw_cred cred_src;
    struct zw_chain chain;
    struct zw_net net;
    struct zw_info info;
    struct json_value name_rows; /* owned until accepted by the model */
    struct zw_wallet wallet;
    struct zw_balances *bal; /* heap; ownership moves to the model on apply */
    struct zw_activity *act; /* heap; ownership moves to the model on apply (lane P3) */
    bool act_same;           /* the Activity fingerprint did not change: no rows sent */
    enum zw_phrase_op phrase_op;
    bool phrase_available;
    size_t phrase_count;
    char phrase_text[ZW_PHRASE_CAP];
    char phrase_fingerprint[65];
    struct json_value phrase_uncovered; /* owned address list from phrase info */
    zw_receive_addr *receive_roster; /* owned by the result until the model accepts it */
    size_t receive_count;
    char receive_addresses[ZW_RECEIVE_NETWORKS][100]; /* first owned Sapling address per network */
    char issued_transparent[48];
    char faucet_status[128];
    bool transparent_request;
    bool additional_private;
    char checked_transparent[48];
    bool public_list_read, public_address_owned;
    struct zw_locate_report report;
    uint16_t port;
    bool testnet, regtest; /* testnet includes regtest for display */
    char datadir[ZW_PATH], conf_path[ZW_PATH];
};
void zw_http_warmup(struct zw_rpc *rpc, struct zw_result *out);

int64_t zw_geti(const struct json_value *obj, const char *key, int64_t dflt);
void zw_json_copy(char *dst, size_t cap, const struct json_value *obj, const char *key);
bool zw_json_flag(const struct json_value *obj, const char *key);
bool zw_rpc_int_in_range(const struct json_value *v, int64_t min, int64_t max);
void zw_phrase_rpc(struct zw_rpc *r, const struct zw_phrase_job *job, struct zw_result *out);
enum zw_err zw_query_run(struct zw_rpc *r, enum zw_query q, struct zw_result *out);
void zw_result_release(struct zw_result *r);
enum zw_err zw_q_activity_run(struct zw_rpc *r, struct zw_result *out);

struct zw_worker;
struct zw_worker *zw_worker_start(struct gui_window *win, const struct zw_options *o);
bool zw_worker_enqueue(struct zw_worker *w, enum zw_query q, uint32_t generation);
void zw_worker_enqueue_chain(struct zw_worker *w, uint32_t generation, bool has_sse);
void zw_worker_enqueue_sample(struct zw_worker *w, uint32_t generation, uint32_t ticket, int64_t height);
bool zw_node_result_current(const struct zw_model *m, const struct zw_result *r);
bool zw_result_same_endpoint(const struct zw_model *m, const struct zw_result *r);
bool zw_node_read_number(const struct json_value *v, double *out);
enum zw_err zw_q_block(struct zw_rpc *rpc, struct zw_result *out);
void zw_worker_enqueue_block(struct zw_worker *w, enum zw_query kind, uint32_t generation, uint32_t ticket, const char *query);
bool zw_worker_drop_node_reads(struct zw_worker *w);
enum zw_err zw_node_query(struct zw_rpc *rpc, struct zw_result *out);
size_t zw_worker_drain(struct zw_worker *w, struct zw_result *out, size_t cap);
bool zw_worker_busy(struct zw_worker *w);
/* ms since the worker last made progress (a finished call or a job start); 0 when idle. */
uint64_t zw_worker_stall_ms(struct zw_worker *w);
/* How long the watchdog still waits: 0 = restart now, else the ms left of limit_ms. */
uint32_t zw_watchdog_remaining_ms(uint64_t stall_ms, uint32_t limit_ms);
int zw_worker_phase(struct zw_worker *w);
uint16_t zw_worker_port(struct zw_worker *w);
void zw_worker_reset_auth(struct zw_worker *w);
void zw_worker_restart(struct zw_worker *w); /* watchdog: abort the request in flight, locate afresh */
bool zw_worker_reset_pending(struct zw_worker *w);
void zw_worker_stop(struct zw_worker *w);
void zw_worker_phrase(struct zw_worker *w, const struct zw_model *m, enum zw_phrase_op op, const char *params);
void zw_worker_phrase_close(struct zw_worker *w);
bool zw_worker_faucet(struct zw_worker *w, const struct zw_model *m);
bool zw_faucet_visible(const struct zw_model *m);
bool zw_faucet_parse(const char *url, struct zw_options *o);
bool zw_faucet_solve(const char *challenge, const char *address, unsigned bits,
                     struct zw_cancel *cancel, uint64_t *nonce);
bool zw_faucet_address(struct zw_rpc *r, struct zw_faucet_job *job, struct zw_result *out);
void zw_faucet_run(struct zw_rpc *r, struct zw_faucet_job *job, struct zw_result *out);
/* "worker: no reply after 6 s (phase=recv, 127.0.0.1:8023)" */
void zw_watchdog_line(int phase, uint16_t port, char *buf, size_t cap);

enum zw_conn { ZW_CONN_STARTING, ZW_CONN_NOT_FOUND, ZW_CONN_REFUSED, ZW_CONN_WARMING,
               ZW_CONN_AUTH, ZW_CONN_BAD_REPLY, ZW_CONN_ONLINE };
enum zw_sync { ZW_SYNC_CONNECTING, ZW_SYNC_SYNCED, ZW_SYNC_SYNCING, ZW_SYNC_FINDING,
               ZW_SYNC_STALE, ZW_SYNC_PEERLESS, ZW_SYNC_SKEW, ZW_SYNC_LOCAL, ZW_SYNC_HELD };
enum zw_menu { ZW_MENU_NONE, ZW_MENU_FILE, ZW_MENU_EDIT, ZW_MENU_HELP, ZW_MENU_MORE, ZW_MENU_ROW,
               ZW_MENU_CONNECTION, ZW_MENU_TXROW, ZW_MENU_STATUS, ZW_MENU_SHORTCUTS, ZW_MENU_PHRASE, ZW_MENU_RESTORE,
               ZW_MENU_UNLOCK, ZW_MENU_ENCRYPT, ZW_MENU_BOOK };
extern const char *const zw_top_menu_ids[3], *const zw_top_menu_actions[3];
extern const char zw_unlock_label[], zw_unlock_action[];
extern const char *const zw_lock_actions[];
enum zw_phrase_op zw_lock_operation(const struct zw_model *m);
void zw_lock_apply_legacy(struct zw_wallet *w, const struct zw_info *info);

struct zw_phrase_view {
    enum zw_phrase_op pending;
    bool probed, available, verified, info_due, wait_balances, checking, success;
    bool sse_known, sse_available;
    unsigned restore_words;
    uint8_t asked[ZW_BACKUP_CHECKS];
    char fingerprint[65], words[ZW_BACKUP_WORDS][16];
    const char *check_error;
    char message[128], file_message[ZW_PATH + 40];
    char sse_fingerprint[65];
    struct json_value uncovered;
    struct zw_backup_coverage coverage;
};

extern const char zw_backup_unsupported[];
extern const char *const zw_backup_quiz_ids[ZW_BACKUP_CHECKS];
bool zw_backup_fingerprint(const char *text);
bool zw_backup_read_written(const char *dir, const char *fingerprint);
bool zw_backup_save_written(const char *dir, const char *fingerprint);
const struct zw_bal_row *zw_backup_balance(const struct zw_balances *b, const char *addr);
bool zw_backup_coverage_update(struct zw_phrase_view *p, const struct zw_balances *b);
bool zw_backup_file_available(const struct zw_model *m);
enum zw_csv_selection zw_backup_file_dialog(struct gui_window *win, char path[ZW_PATH]);
const char *zw_backup_next_word(const char *s, size_t *n);
bool zw_backup_reminder(const struct zw_model *m);
void zw_backup_reminder_build(struct gui_tree *t, const struct zw_model *m);
void zw_backup_dialog(struct gui_tree *t, const struct zw_model *m);
void zw_screen_backup_build(struct gui_tree *t, const struct zw_model *m);

struct zw_receive {
    struct zw_balances *list; /* Home's shield-target snapshot; owned by its caller */
    bool fresh;               /* model.bal was accepted for the current node generation */
    bool creating, create_failed, create_locked;
    bool transparent, transparent_confirmed;
    char transparent_address[48];
    char fresh_z[100];
    char listed_z[100];
    bool lookup_done, lookup_failed, choosing, request_ready;
    zw_receive_addr *roster;
    size_t count, page;
    uint32_t revision;
    zw_receive_addr selected;
};

struct zw_send; /* the Send page state (zw_send.h) */
/* What the Activity page is doing; the data itself is model.act. */
enum zw_act_dialog { ZW_ACT_DLG_NONE, ZW_ACT_DLG_DETAILS, ZW_ACT_DLG_MEMO };
struct zw_act_view {
    bool loaded, loading, failed;
    bool search_open;
    uint8_t dialog;             /* enum zw_act_dialog */
    struct zw_tx selected;      /* output facts at the click, independent of live history */
    char selected_memo[ZW_ACT_MEMO_TEXT];
    char err[160];
    char reply[ZW_ACT_ADDR];    /* recipient supplied by the selected memo */
    size_t want;                /* rows the user has asked to have loaded */
    size_t search_grow_at;      /* scanned + 1 when search last asked for older rows */
    char search[ZW_ACT_MEMO_TEXT];
};

struct zw_submitted_tx {
    char txid[65], chain[16], endpoint[65];
};

struct zw_model {
    struct zw_tokens *tokens;
    uint32_t tokens_revision;
    bool tokens_enabled, tokens_read;
    bool can_save_report, exporting;
    struct zw_node_history node_history;
    struct zw_node_scan node_scan;
    struct zw_node_blocks node_blocks;
    bool node_blocks_open;
    bool node_short_window, node_chart_open;
    enum zw_conn conn;
    bool auto_boot_warming, node_busy;
    enum zw_profile requested; /* --node, for wording before anything answers */
    enum zw_profile launch_profile;
    enum zw_connection_choice connection_choice;
    char conn_msg[160];
    int fail_count;
    uint32_t generation;
    bool owner_interactive;
    bool names_failed;
    bool have_chain, have_net, have_wallet, have_info, wallet_cached, local_zclassicd;
    struct zw_chain chain;
    struct zw_net net;
    struct zw_info info;
    struct json_value name_rows; /* owned rows from the current local index */
    struct zw_wallet wallet;
    struct zw_balances *bal; /* owned; NULL until both unspent lists answered */
    struct zw_receive rcv;   /* Private addresses already known; Receive does not create one */
    enum zw_profile profile;
    enum zw_cred cred_src;
    uint16_t port;
    bool testnet, regtest;
    char datadir[ZW_PATH], conf_path[ZW_PATH];
    struct zw_locate_report report;
    int64_t last_update_s;    /* wall clock of the last good reply */
    int64_t now_s;            /* wall clock the view is built for */
    int warm_percent;
    char warm_phase[160];
    int sse_percent;
    unsigned sse_fields;
    bool sse_serving;
    char sse_phase[160];
    int64_t sse_peers, sse_tx_count;
    double sse_solps, sse_difficulty;
    int peerless_polls;
    bool ever_synced;
    /* view state the screens depend on */
    bool narrow, about_open;
    enum zw_menu menu;
    unsigned lock_timeout;
    const char *lock_error;
    bool phrase_supported;
    bool faucet_pending;
    char faucet_status[128];
    const struct zw_phrase_view *phrase;
    int64_t menu_row;
    char msg[120];            /* transient status-bar message */
    struct zw_submitted_tx submitted;
    struct zw_send *send;     /* owned by the app; NULL when it could not be allocated */
    struct zw_activity *act;  /* owned; NULL until the first history answers */
    struct zw_act_view av;
};

void zw_model_init(struct zw_model *m, enum zw_profile requested);
void zw_node_poll(struct zw_worker *w, struct zw_model *m);
bool zw_node_apply(struct zw_worker *w, struct zw_model *m, const struct zw_result *r, bool visible);
void zw_model_free(struct zw_model *m);
void zw_model_watchdog(struct zw_model *m, uint16_t port);
/* Returns true when the model changed. Takes r->bal either way. */
bool zw_model_apply(struct zw_model *m, struct zw_result *r);
unsigned zw_model_sse(struct zw_model *m, const struct zw_sse_batch *b);
enum zw_conn zw_display_connection(const struct zw_model *m);
int zw_display_progress(const struct zw_model *m);
int zw_connect_progress(const struct zw_model *m);
void zw_model_publish(const struct zw_model *m, struct gui_ui *ui, int64_t now_s);
uint32_t zw_backoff_s(int fail_count);
bool zw_test_coin_units(const struct zw_model *m);
bool zw_mainnet_explorer(const struct zw_model *m);
void zw_status_message(struct zw_model *m, const char *text);
bool zw_status_tx_current(const struct zw_model *m);
bool zw_home_send_limit_visible(const struct zw_model *m);
bool zw_ironwood_chain(const struct zw_model *m);
/* Display and Sapling availability on reported research networks. */
bool zw_ironwood_release2_chain(const struct zw_model *m);
bool zw_model_can_export(const struct zw_model *m);
const char *zw_ironwood_network_name(const struct zw_model *m);
uint64_t zw_structure_key(const struct zw_model *m, size_t screen);
void zw_diagnostics(const struct zw_model *m, char *buf, size_t cap);
enum zw_sync zw_sync_classify(const struct zw_model *m, int64_t now_s);
bool zw_beta15_locked(const struct zw_model *m, int64_t now_s);
bool zw_model_synced(const struct zw_model *m, int64_t now_s);
const char *zw_node_kind(const struct zw_model *m); /* "zclassicd" or "Z23" */
void zw_node_line(const struct zw_model *m, char *buf, size_t cap);
void zw_node_about(const struct zw_model *m, char *buf, size_t cap);
void zw_version_decode(int64_t v, char *buf, size_t cap); /* 2010212 -> v2.1.2-beta13 */
void zw_connect_text(const struct zw_model *m, char *buf, size_t cap);
extern const char zw_node_busy_text[];
size_t zw_connect_paths(const struct zw_model *m, const char *dash, char *buf, size_t cap);

/* ---- shell and screens (rows come from zw_screens.def) ---- */
enum {
#define ZW_SCREEN(id, name, label, build) ZW_SCREEN_##id,
#include "zw_screens.def"
#undef ZW_SCREEN
    ZW_SCREEN_COUNT
};
struct zw_screen_row { const char *name, *label; void (*build)(struct gui_tree *, const struct zw_model *); };
extern const struct zw_screen_row zw_screens[ZW_SCREEN_COUNT];
size_t zw_screen_by_name(const char *name);

void zw_shell_build(struct gui_tree *t, const struct zw_model *m, size_t screen);
void zw_group_begin(struct gui_tree *t, const char *id, const char *title, int inset_x, int inset_top, bool grow);
void zw_group_end(struct gui_tree *t, int inset_right, int inset_bottom);
void zw_box_inset(struct gui_tree *t, const char *id, enum gui_dir dir,
                  enum gui_style style, int pad, int gap);
void zw_fixed_spacer(struct gui_tree *t, enum gui_attr axis, int px);
void zw_body_row(struct gui_tree *t, const char *id, int gap);
void zw_grow_box(struct gui_tree *t, const char *id, enum gui_dir dir, enum gui_style style);
void zw_scroll_column(struct gui_tree *t, const char *id, enum gui_style style, int gap);
void zw_digit_id(char id[GUI_ID_MAX], const char *first, char digit, size_t index);
void zw_suffix_id(char id[GUI_ID_MAX], const char *base, const char *suffix);
void zw_button_height(struct gui_tree *t, const char *id, enum gui_style style,
                      const char *text, const char *action, int height);
void zw_text_wrap(struct gui_tree *t, const char *id, enum gui_style style, const char *text);
void zw_text_bind_wrap(struct gui_tree *t, const char *id, enum gui_style style, const char *binding);
void zw_publish_text(struct gui_ui *ui, const char *key, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
bool zw_local_switch_visible(const struct zw_model *m);
void zw_screen_connect_build(struct gui_tree *t, const struct zw_model *m);
void zw_screen_home_build(struct gui_tree *t, const struct zw_model *m);
void zw_screen_send_build(struct gui_tree *t, const struct zw_model *m);
void zw_screen_receive_build(struct gui_tree *t, const struct zw_model *m);
/* Sapling address already on the model, or NULL when none can be shared. */
const char *zw_receive_address(const struct zw_model *m);
void zw_receive_request_clear(struct gui_ui *ui);
bool zw_receive_request_publish(const struct zw_model *m, struct gui_ui *ui);
void zw_receive_publish(const struct zw_model *m, struct gui_ui *ui);
void zw_screen_activity_build(struct gui_tree *t, const struct zw_model *m);
void zw_screen_advanced_build(struct gui_tree *t, const struct zw_model *m);
void zw_screen_names_build(struct gui_tree *t, const struct zw_model *m);
void zw_names_source(struct gui_ui *ui, struct gui_table_source *source, const struct zw_model *m);
const char *zw_name_row_text(const struct zw_model *m, int64_t row, bool *has_target);
void zw_names_probe(struct zw_rpc *r, struct zw_info *info);
enum zw_err zw_names_read(struct zw_rpc *r, struct zw_result *out);
bool zw_names_available(const struct zw_model *m);
bool zw_names_apply(struct zw_model *m, struct zw_result *r);
void zw_names_clear(struct zw_model *m);
void zw_screen_tokens_build(struct gui_tree *t, const struct zw_model *m);
void zw_tokens_source(struct gui_ui *ui, struct gui_table_source *source, const struct zw_model *m);
const char *zw_token_row_id(const struct zw_model *m, int64_t row);
void zw_token_output_source(struct gui_ui *ui, struct gui_table_source *source, const struct zw_model *m);
bool zw_tokens_available(const struct zw_model *m);
bool zw_optional_screen_available(const struct zw_model *m, size_t screen);
bool zw_tokens_connected(const struct zw_model *m);
bool zw_tokens_apply(struct zw_model *m, struct zw_result *r);
void zw_tokens_clear(struct zw_model *m);
void zw_tokens_tip_changed(struct zw_model *m, const struct zw_chain *chain);
enum zw_err zw_tokens_query(struct zw_rpc *r, struct zw_result *out);
enum zw_err zw_rpc_inventory_read(struct zw_rpc *r, const char *method, const char *params,
                                  struct json_value *v, struct zw_rpc_error *e);
void zw_screen_soon(struct gui_tree *t, const char *prefix, const char *title, const char *body);
/* Bound text for each part of the window (zw_model_publish calls all). */
void zw_shell_publish(const struct zw_model *m, struct gui_ui *ui, int64_t now_s);
void zw_home_publish(const struct zw_model *m, struct gui_ui *ui, int64_t now_s);
void zw_advanced_publish(const struct zw_model *m, struct gui_ui *ui);
/* Table sources (virtual rows) the Home screen binds. */
void zw_home_sources(struct gui_ui *ui, const struct zw_model *m);
bool zw_home_row_address(const struct zw_model *m, int64_t row, char *buf, size_t cap);

/* Per-page query hooks; later lanes fill them. */
void zw_q_send_poll(struct zw_worker *w, const struct zw_model *m);
void zw_receive_forget(struct zw_receive *r, bool keep_choice);
bool zw_receive_apply_roster(struct zw_receive *r, struct zw_result *result, int network);
bool zw_receive_inventory_action(struct zw_model *m, struct gui_ui *ui, const struct gui_action *action);
bool zw_receive_roster_has(const struct zw_receive *r, const char *address);
bool zw_receive_can_create(const struct zw_model *m);
bool zw_receive_can_add_private(const struct zw_model *m);
bool zw_receive_can_issue(const struct zw_model *m);
bool zw_receive_transparent_valid(const char *address, bool testnet);
bool zw_receive_owner_mode(const struct zw_options *o);
bool zw_worker_create_address(struct zw_worker *w, const struct zw_model *m, bool additional);
void zw_create_address_run(struct zw_rpc *r, const struct zw_receive_request *request, struct zw_result *out);
void zw_q_receive_poll(struct zw_worker *w, const struct zw_model *m);
enum zw_err zw_q_receive_before_create(struct zw_rpc *r, int network, const char *previous, struct zw_result *out);
bool zw_receive_result_has(const struct zw_result *r, const char *address);
enum zw_err zw_q_receive_run(struct zw_rpc *r, struct zw_result *out);
int zw_receive_network_index(const char *chain);
int zw_receive_chain_index(const struct zw_model *m);
int zw_receive_address_index(const char *addr);
void zw_q_activity_poll(struct zw_worker *w, const struct zw_model *m);
/* Activity screen (lane P3): table source, popup menu, boxes, actions. */
struct zw_act_effect { char copy[1200]; char msg[120]; bool dirty, open_send; };
void zw_activity_sources(struct gui_ui *ui, const struct zw_model *m);
void zw_activity_menu(struct gui_tree *t, const struct zw_model *m);
void zw_activity_dialogs(struct gui_tree *t, const struct zw_model *m);
void zw_activity_publish(const struct zw_model *m, struct gui_ui *ui);
const char *zw_activity_row_txid(const struct zw_model *m, int64_t row);
uint32_t zw_activity_key_bits(const struct zw_model *m);
void zw_activity_refilter(struct zw_model *m);
void zw_activity_search_reset_table(struct gui_ui *ui);
bool zw_activity_search_sync(struct zw_model *m, struct gui_ui *ui);
bool zw_activity_search_key(struct zw_model *m, struct gui_ui *ui, const struct gui_event *ev);
bool zw_activity_search_action(struct zw_model *m, struct gui_ui *ui, const char *name);
void zw_activity_search_close(struct zw_model *m, struct gui_ui *ui);
bool zw_activity_action(struct zw_model *m, const struct gui_action *act, struct zw_act_effect *fx);
bool zw_activity_grow(struct zw_model *m, struct gui_ui *ui); /* true: ask the worker for more rows */
bool zw_activity_apply(struct zw_model *m, struct zw_result *r); /* true when the view changed */

/* ---- bench ---- */
struct zw_bench { int64_t first_frame_ms, first_data_ms, first_balance_ms; };
bool zw_bench_write(const char *path, const struct zw_bench *b);
int64_t zw_process_age_ms(void);
/* Real monotonic milliseconds for network deadlines: never the UI clock,
 * which is virtual under the headless backend. */
uint64_t zw_monotonic_ms(void);

/* ---- app ---- */
int zw_app_run(const struct zw_options *o);

#endif
