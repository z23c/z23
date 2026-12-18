/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the Send page of z23-wallet, ZclWallet beta13 sendtab.cpp parity.
 * zw_send_plan.c is the pure plan (address checksums, amount text, the four
 * privacy categories, doSendTxValidations, z_sendmany params);
 * zw_send_flow.c is the pure send-flow verdict (beta13 sendflow.h);
 * zw_q_send.c is the background send runner; zw_send_ui.c and
 * zw_screen_send.c are the page state, its actions and its widgets.
 * Amounts are integer zatoshi end to end; nothing here uses floating point. */
#ifndef ZW_SEND_H
#define ZW_SEND_H

#include "zw.h"
#include "../../z23android/payment_code.h"

#define ZW_URI_INPUT_CAP (ZAPP_PAY_INPUT_MAX + 1) /* distinguish a truncated paste from a usable link */

#define ZW_SEND_RCPT_MAX 3     /* recipient boxes the page shows (the page scrolls) */
extern const char zw_send_addr_ids[ZW_SEND_RCPT_MAX][8];
extern const char zw_send_amt_ids[ZW_SEND_RCPT_MAX][7];
#define ZW_MEMO_MAX 512        /* memo bytes (UTF-8), beta13's memo dialog limit */
#define ZW_REVIEW_MEMO_BYTES 32 /* bound escaped lines in the confirmation viewport */
#define ZW_MEMO_EDIT_MAX 1024  /* the memo editor holds more, so the counter can go red (beta13) */
#define ZW_ADDR_MAX 128        /* address field bytes; a valid address is at most 95 */
#define ZW_PAY_TO_MAX ZW_ADDR_MAX
#define ZW_AMOUNT_TEXT 24      /* [0-9]{0,8}.[0-9]{0,8} plus slack */
#define ZW_DEFAULT_FEE INT64_C(10000) /* Settings::getMinerFee(): 0.0001 ZCL */
#define ZW_SEND_KEY_MAX 40     /* "zq-" + 32 base62 + NUL */
#define ZW_LOOKALIKE_EDGE 5    /* first and last characters compared */

/* ---- addresses (Settings::isValidAddress) ---- */
enum zw_addr_type { ZW_AT_INVALID, ZW_AT_SAPLING, ZW_AT_SPROUT, ZW_AT_TRANSPARENT };
enum zw_addr_type zw_addr_check(const char *addr);
/* A NULL chain uses the native wallet's format check. */
bool zw_send_address_valid(const char *address, const char *chain);
bool zw_addr_is_z(const char *addr); /* valid and a z-address (Sapling or Sprout) */
bool zw_addr_is_t(const char *addr); /* valid and transparent */
void zw_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
/* Same first and last ZW_LOOKALIKE_EDGE characters as known, different middle. */
bool zw_addr_lookalike(const char *addr, const char *known);

/* ---- amount text: the [0-9]{0,8}\.?[0-9]{0,8} validator of beta13 ---- */
enum zw_amt { ZW_AMT_EMPTY, ZW_AMT_ZERO, ZW_AMT_OK, ZW_AMT_BAD };
enum zw_amt zw_amount_text(const char *s, int64_t *zat);
/* Settings::getDecimalString: 8 decimals, trailing zeros and "." stripped. */
/* getZCLDisplayFormat: the decimal string and " ZCL" (" ZCT" on testnet). */

/* ---- the plan of one send ---- */
enum zw_send_cat { ZW_CAT_PRIVATE, ZW_CAT_SHIELDING, ZW_CAT_DESHIELD, ZW_CAT_PUBLIC };
struct zw_rcpt {
    char addr[ZW_ADDR_MAX];
    char amount[ZW_AMOUNT_TEXT];
    char memo[ZW_MEMO_MAX + 1];
};
struct zw_send_plan {
    char from[ZW_ADDR_MAX];
    size_t n;
    struct zw_rcpt to[ZW_SEND_RCPT_MAX];
    int64_t fee;
    bool explicit_fee; /* Send the reviewed fee even if the node lacks keyed sends. */
};
/* Balance of the from-address: displayed is the minconf=0 total, confirmed the
 * confirmed spendable part; known is false when the address has no row. */
struct zw_funds { bool known; int64_t displayed, confirmed; };

/* Bounded string copy: at most cap - 1 bytes, always terminated. */
/* QString::trimmed of a field: leading/trailing white space (UTF-8 aware). */
size_t zw_trimmed(const char *s, const char **start);
void zw_trimmed_copy(const char *s, char *out, size_t cap);
/* sendCategoryOf: any recipient that is not a valid z-address makes it public. */
enum zw_send_cat zw_send_category(const struct zw_send_plan *p);
/* doSendTxValidations, in beta13's order. False with the first message. */
bool zw_send_validate(const struct zw_send_plan *p, const struct zw_funds *f, bool syncing, bool testnet,
                      const char *chain, char *err, size_t cap);
/* Sum of the recipients' amounts (zatoshi); false when one is not a number. */
bool zw_send_amounts(const struct zw_send_plan *p, int64_t *sum);
/* z_sendmany params as beta13 sends them: [from,[{address,amount,memo}]] and,
 * with an explicit fee or key, append minconf 1 and the fee, then the key if present. */
bool zw_send_params(const struct zw_send_plan *p, const char *key, char *out, size_t cap);
bool zw_send_params_for(const struct zw_send_plan *p, const char *key, bool z23, char *out, size_t cap);
/* The memo of recipient i as hex of its trimmed UTF-8; empty when none is sent. */
bool zw_memo_hex(const struct zw_rcpt *r, char *out, size_t cap);
/* "You'll send A + F fee = T", or "" when no amount is entered. */
void zw_send_totals(const struct zw_send_plan *p, bool testnet, char *buf, size_t cap);
/* The live privacy badge; style is the colour token for it. */
const char *zw_send_badge(const struct zw_send_plan *p, enum gui_style *style);
/* Confirm-dialog title per category. */
const char *zw_send_confirm_title(enum zw_send_cat c);

/* ---- send flow verdicts (beta13 sendflow.h) ---- */
#define ZW_TXT_SENDING "Sending... your wallet is building the transaction (private sends can take up to a minute)."
#define ZW_TXT_UNKNOWN "Outcome unknown: the wallet will not send again; checking"
enum zw_call_class { ZW_CALL_DEFINITIVE, ZW_CALL_KEY_UNSUPPORTED, ZW_CALL_AMBIGUOUS };
enum zw_flow_state { ZW_FLOW_SENDING, ZW_FLOW_SENT, ZW_FLOW_UNKNOWN, ZW_FLOW_EXPIRED, ZW_FLOW_FAILED,
                     ZW_FLOW_LOST };
struct zw_queue_entry { bool present, has_last_error; char status[16], txid[80], error[256]; };
struct zw_journal_entry { bool present; char state[24], txid[80]; };
struct zw_verdict { enum zw_flow_state state; char txid[80]; char text[400]; };

/* Classify a failed z_sendmany call. first: no earlier attempt was made. The
 * key is dropped (KEY_UNSUPPORTED) only on the first attempt: after an
 * unanswered keyed call the usage text says nothing about that call. */
enum zw_call_class zw_flow_classify(enum zw_err err, const struct zw_rpc_error *e, bool keyed, bool first,
                                    char *msg, size_t cap);
bool zw_flow_queue_find(const struct json_value *reply, const char *opid, struct zw_queue_entry *q);
bool zw_flow_journal_find(const struct json_value *reply, const char *opid, struct zw_journal_entry *j);
bool zw_flow_needs_journal(bool keyed, const struct zw_queue_entry *q, bool unknown);
/* FAILED only when the node proves nothing was broadcast; any reply the
 * wallet cannot classify that way is UNKNOWN (or LOST, also unknown). */
void zw_flow_resolve(bool keyed, const struct zw_queue_entry *q, bool journal_known,
                     const struct zw_journal_entry *j, struct zw_verdict *v);
/* The same verdict for "Check again" on a stored record: a missing queue
 * entry or journal row is never proof that nothing was sent (a restarted
 * node forgets operation ids, a pruned or restored journal has no row, a
 * node without the journal has no rows). FAILED only from a journal row that
 * says released or expired, or from the queue's own "cancelled" or
 * pre-broadcast failure of that operation. */
void zw_flow_resolve_check(const struct zw_queue_entry *q, bool journal_known, const struct zw_journal_entry *j,
                           struct zw_verdict *v);
/* A keyed Z23 z_sendmany answers {"state","txid","replayed"}. A state the
 * wallet does not know, or committed without a txid, is UNKNOWN. */
void zw_flow_z23_state(const struct json_value *body, struct zw_verdict *v);
/* A failed operation's error that comes before anything is broadcast
 * (funds, inputs, parameters, locked wallet, building or signing). */
bool zw_flow_error_before_broadcast(const char *raw);
/* An operation id as the node returns it: 1..119 of [A-Za-z0-9._:-]. */
bool zw_opid_ok(const char *s);
/* humaneSendError: a plain headline for a raw node error. */
const char *zw_flow_humane(const char *raw);
extern const char zw_send_locked_message[];
bool zw_flow_is_flow_text(const char *s);
const char *zw_flow_text(enum zw_flow_state s); /* the fixed text of a state */
const char *zw_flow_gave_up_text(void);
const char *zw_flow_still_working_text(void); /* a node that answered in_progress every time */
const char *zw_flow_old_node_text(void);
const char *zw_flow_not_understood_text(void);
const char *zw_flow_z23_unknown_text(void);
void zw_flow_retry_refused(const char *reason, char *buf, size_t cap);
/* "zq-" + 32 characters of [A-Za-z0-9] from the system CSPRNG. */
bool zw_flow_new_key(char out[ZW_SEND_KEY_MAX]);
uint32_t zw_flow_retry_delay_ms(int attempt, uint32_t base_ms);
#define ZW_SEND_MAX_ATTEMPTS 40

/* ---- background runner: one send, its retries and its status polling ---- */
/* FAILED means the node proved nothing was sent. UNKNOWN means the payment
 * may have been sent: the page never offers to send it again from there. */
enum zw_send_phase { ZW_SP_SUBMITTING, ZW_SP_PROGRESS, ZW_SP_SENT, ZW_SP_FAILED, ZW_SP_UNKNOWN };
struct zw_send_status {
    enum zw_send_phase phase;
    uint32_t seq;
    bool keyed; /* the call that decided it carried the key */
    char opid[128], txid[80], text[400], raw[400];
};
struct zw_sender_timing { uint32_t retry_base_ms, poll_ms, legacy_deadline_ms, z23_deadline_ms; };

/* A payment whose outcome the page does not know yet: the one being sent, or
 * one that ended UNKNOWN. It is kept on disk (zw_send_store.c) until it is
 * resolved, so a restart still shows it. Amounts are zatoshi. */
#define ZW_NODE_ID_MAX 300
/* Preview records may include a fourth, wallet-owned change output. */
#define ZW_PENDING_RCPT_MAX (ZW_SEND_RCPT_MAX + 1)
struct zw_pending {
    bool active, keyed, finished; /* finished: the runner ended (false: it was cut off mid-send) */
    char chain[16];               /* the network it was sent on ("main", "test", "regtest") */
    char node[ZW_NODE_ID_MAX];    /* the node it was sent through (zw_send_node_identity) */
    char endpoint[65];           /* Full endpoint digest. Older records omit it. */
    char key[ZW_SEND_KEY_MAX], opid[128], txid[80];
    char from[ZW_ADDR_MAX];
    size_t n;
    char to[ZW_PENDING_RCPT_MAX][ZW_ADDR_MAX];
    int64_t amount[ZW_PENDING_RCPT_MAX], fee, started_s;
    char reason[400];
};

struct zw_sender;
/* params_keyed carries the key; params_plain is the form for a node that does
 * not take one. The runner owns copies of both.  */
struct zw_sender *zw_sender_start(struct gui_window *win, const struct zw_options *o, const struct zw_model *m,
                                  const char *params_keyed, const char *params_plain);
/* Check the accepted operation or its saved txid on the original endpoint.
 * A block or mempool entry for that txid proves it left the wallet. */
struct zw_sender *zw_sender_check(struct gui_window *win, const struct zw_options *o, const struct zw_model *m,
                                  const struct zw_pending *p);
/* Copies the latest status; true when it changed since the last call. */
bool zw_sender_poll(struct zw_sender *s, struct zw_send_status *out);
bool zw_sender_finished(struct zw_sender *s);
void zw_sender_free(struct zw_sender *s); /* aborts the request in flight and joins */
void zw_sender_set_timing(const struct zw_sender_timing *t); /* tests */
/* Status polls of an operation: the first at once, then 250, 500, 1000 ms...
 * up to poll_ms (beta13 quickUpdateSpeed). n counts the polls already made. */
uint32_t zw_send_poll_delay_ms(int n, uint32_t poll_ms);
/* A new block: refetch the wallet and balances now, not at the next poll, so
 * a payment shows as confirmed as soon as the node has the block. */
void zw_q_send_on_block(struct zw_worker *w, const struct zw_model *m);

/* ---- page state and actions (UI thread only) ---- */
#define ZW_FROM_ITEMS 16 /* pay-from choices listed; the rest are counted */
enum zw_field { ZW_FIELD_EMPTY, ZW_FIELD_VALID, ZW_FIELD_INVALID };
enum zw_send_dlg { ZW_DLG_NONE, ZW_DLG_ERROR, ZW_DLG_INFO, ZW_DLG_SYNC_GATE, ZW_DLG_CONFIRM, ZW_DLG_DESHIELD,
                   ZW_DLG_URI, ZW_DLG_MEMO, ZW_DLG_DISCARD, ZW_DLG_FAILED, ZW_DLG_UNKNOWN, ZW_DLG_ACK, ZW_DLG_QUIT };
/* Everything the page shows, derived from the fields and the model by
 * zw_send_sync. It is plain data: its bytes are the page's structure key. */
struct zw_send_view {
    char badge[160], from_label[160], avail[128], totals[160], fee[24];
    uint8_t badge_style, nrcpt, max_on, from_open, can_add, card, connected, card_explorer;
    uint8_t addr_state[ZW_SEND_RCPT_MAX], amt_state[ZW_SEND_RCPT_MAX], memo_on[ZW_SEND_RCPT_MAX];
    bool custom_fee;
    uint8_t memo_dropped[ZW_SEND_RCPT_MAX]; /* a memo typed for a z-address, now under a t-address */
    char memo_preview[ZW_SEND_RCPT_MAX][160];
    char look[ZW_SEND_RCPT_MAX][160];
    uint16_t nfrom, from_more;
    char from_items[ZW_FROM_ITEMS][160];
    uint8_t unknown, checking, memo_over; /* the UNKNOWN banner; a check running; memo above 512 */
    uint16_t memo_len;                    /* bytes in the memo editor (the N / 512 counter) */
    char unit[4];                         /* "ZCL", or "ZCT" on testnet and regtest */
    char other[400];                      /* a record of another node's payment: not checked here */
};
struct zw_send {
    struct zw_send_plan form;   /* mirror of the page's fields */
    int64_t default_fee;        /* node-reported default fee (fallback ZW_DEFAULT_FEE) */
    size_t shown;               /* recipient boxes on the page */
    bool from_user, from_open, max_on, reveal_open, reply_warned, details_open, fail_pending;
    enum zw_send_dlg dlg;
    bool reply_after_discard;
    struct zw_rcpt uri_draft;
    bool shield_draft;
    size_t memo_for;
    char dlg_title[96], dlg_body[1200], dlg_detail[700];
    struct zw_send_plan pending; /* the plan the confirm dialog shows and commits */
    uint8_t memo_page[ZW_SEND_RCPT_MAX];
    uint8_t review_recipient;
    enum zw_send_cat pending_cat;
    char pending_look[400];
    bool review_bound;
    uint32_t review_generation;
    enum zw_profile review_profile;
    uint16_t review_port;
    char review_datadir[ZW_PATH];
    struct zw_sender *runner;
    struct zw_send_status st;
    struct zw_pending pend;      /* the payment being sent, or of unknown outcome */
    struct zw_sender *checker;   /* "Check again" in flight */
    struct zw_send_status chk;
    /* The record store: one file per node in store_dir, bound once the node
     * and its chain are known. Nothing is sent before the record is on disk. */
    char store_dir[ZW_PATH];     /* "" until zw_send_open_store, or no home folder */
    char store[ZW_PATH];         /* the bound node's record file; "" until bound */
    char bound[ZW_NODE_ID_MAX];  /* the node the store is bound to */
    char bound_endpoint[65], bound_datadir[ZW_PATH];
    uint16_t bound_port;
    bool store_open, locked_out, focus_unknown, pending_save_failed;
    intptr_t lock;               /* the bound node's lock (zw_send_store.c) */
    struct zw_send_plan sent_form; /* the fields of the payment in flight, put back if it fails */
    size_t sent_shown;
    char other_note[400];         /* zw_send_other_records of the bound node's folder */
    char held_note[300];          /* the node changed while a payment was being sent: the binding waits */
    bool card, card_mainnet;
    char card_title[64], card_text[96], card_info[320], card_txid[80];
    char from_addr[ZW_FROM_ITEMS][100];
    struct zw_send_view view;
    uint32_t key;
};
struct zw_send *zw_send_new(void);
void zw_send_cancel_review(struct zw_send *s, struct gui_ui *ui);
bool zw_send_review_current(const struct zw_send *s, const struct zw_model *m);
/* Stops a runner; a payment still being sent stays in the store (and the log
 * says so), so the next start shows it as of unknown outcome. */
void zw_send_free(struct zw_send *s);

struct zw_send_env;
/* ---- the pending-payment store (zw_send_store.c) ---- */
/* The per-user folder: %LOCALAPPDATA%\z23-wallet, ~/Library/Application
 * Support/z23-wallet, or $XDG_STATE_HOME (else ~/.local/state)/z23-wallet;
 * false when no home folder is known. */
bool zw_send_store_default(char *dir, size_t cap);
/* Load owner preferences from dir (NULL: the default). Payment records are
 * loaded by zw_send_bind once the node is known. */
void zw_send_open_store(struct zw_send *s, const char *dir);
enum { ZW_VIEW_CACHE_CAP = 192 };
bool zw_view_cache_network_matches(const struct zw_model *m);
void zw_view_cache_load(const char *dir, struct zw_model *m, char last[ZW_VIEW_CACHE_CAP]);
void zw_view_cache_save(const char *dir, const struct zw_model *m, char last[ZW_VIEW_CACHE_CAP]);
bool zw_send_set_custom_fees(struct zw_send *s, bool enabled);
int64_t zw_send_default_fee(const struct zw_model *m);
const struct zw_bal_row *zw_send_bal_row(const struct zw_model *m, const char *addr);
int64_t zw_row_spendable(const struct zw_model *m, const struct zw_bal_row *r);
bool zw_ironwood_private_funds(const struct zw_model *m, int64_t *total_out, int64_t *conf_out);
void zw_send_reset_fee(struct zw_send *s, struct gui_ui *ui);
void zw_send_sync_fee(struct zw_send *s, const struct zw_send_env *env);
/* The node a payment goes through: profile, chain and data folder (or port). */
void zw_send_endpoint_identity(const struct zw_model *m, char out[65]);
void zw_send_node_identity(const struct zw_model *m, char *out, size_t cap);
/* dir/send_pending_<16 hex of SHA-256(identity)>.txt */
bool zw_send_store_path(const char *dir, const char *identity, char *out, size_t cap);
/* Bind the store to the node the model shows, once it is online and its
 * chain is known: take the node's lock (a second wallet window on the same
 * node may look but not send), load its record (an unreadable record still
 * opens the UNKNOWN state, because it can only be a payment) and note the
 * records of other nodes, which are left alone. True when a record of this
 * node was loaded. Called on every frame; cheap when nothing changed. While
 * a payment is being sent (zw_send_busy) the binding never changes: a node
 * change then only sets held_note, and the record is not touched. */
bool zw_send_bind(struct zw_send *s, const struct zw_send_env *env);
bool zw_pending_save(const struct zw_pending *p, const char *path);   /* owner-only, synced, replaced whole */
/* False: no file. A file that exists but cannot be opened or parsed loads as
 * an unreadable record of unknown outcome. */
bool zw_pending_load(struct zw_pending *p, const char *path);
bool zw_pending_erase(const char *path);
/* The node's lock: false when another wallet window holds it. */
bool zw_send_lock_take(const char *path, intptr_t *lock, bool *held_elsewhere);
void zw_send_lock_drop(intptr_t *lock, const char *path);
/* The first record in dir that is not this_path, as text for the page; "" none. */
void zw_send_other_records(const char *dir, const char *this_path, char *out, size_t cap);
struct zw_send_env {
    struct gui_window *win;
    struct gui_ui *ui;
    struct zw_model *m;
    const struct zw_options *o;
    int64_t now_s;
};
/* What the app does after a send action or status change. */
struct zw_send_out {
    bool dirty;
    bool refresh; /* a send went out: refetch balances */
    bool msg_set;
    bool quit;    /* "Close anyway" in the close warning */
    uint32_t msg_ms; /* 0: the message stays */
    char msg[120];
    struct zw_submitted_tx submitted;
};
/* Mirror the page's fields into the state; true when the page must rebuild. */
bool zw_send_sync(struct zw_send *s, const struct zw_send_env *env);
void zw_send_action(struct zw_send *s, const struct zw_send_env *env, const char *name, struct zw_send_out *out);
/* Edit > Address book: rebuild Send and run the first recipient's fill. */
bool zw_send_menu_book(struct zw_model *m, struct gui_tree *t, struct gui_ui *ui,
                       struct gui_window *win, const struct zw_options *o,
                       const char *action, struct zw_send_out *out);
void zw_send_wake(struct zw_send *s, const struct zw_send_env *env, struct zw_send_out *out);
/* The window's close button: true when a payment is being sent or of unknown
 * outcome and the warning was opened instead (show the Send page). A second
 * close while it is open closes; the record stays in the store either way. */
bool zw_send_close_requested(struct zw_send *s, const struct zw_send_env *env);
/* The UNKNOWN OUTCOME state is open: a fresh send waits for "Check again" to
 * resolve it or for the separate acknowledgement. */
bool zw_send_unknown(const struct zw_send *s);
/* is_syncing of the sync gate (also the confirm dialog's syncing warning). */
bool zw_send_syncing(const struct zw_model *m, int64_t now_s);
void zw_send_show_failure(struct zw_send *s, struct gui_ui *ui); /* the "Couldn't send" box */
/* The unknown-outcome box (also opened by the store at start, filled here). */
void zw_send_show_unknown(struct zw_send *s, const struct zw_send_env *env);
void zw_send_unknown_text(struct zw_send *s, bool testnet); /* the same box, without moving the focus */
/* s whole when short, else its first and last keep bytes around an ellipsis. */
void zw_send_elide(const char *s, size_t keep, char *out, size_t cap);
/* A t-address whose balance is only confirmed mined (coinbase) coins. */
void zw_send_seed(struct gui_ui *ui, const char *id, const char *text, size_t cap);
/* Home's "Send from <address>": preselect the pay-from address. */
void zw_send_prefill_from(struct zw_send *s, const char *addr);
enum zw_shield_choice { ZW_SHIELD_READY, ZW_SHIELD_EMPTY, ZW_SHIELD_WAIT, ZW_SHIELD_READ,
                        ZW_SHIELD_CREATE, ZW_SHIELD_BUSY, ZW_SHIELD_UNAVAILABLE };
const char *zw_shield_source(const struct zw_balances *bal);
enum zw_shield_choice zw_send_home_shield(struct zw_send *s, const struct zw_send_env *env, const char *issued);
void zw_send_clear_form(struct zw_send *s, struct gui_ui *ui);
bool zw_send_uri_ready(const struct zw_model *m);
bool zw_send_open_uri(struct zw_send *s, const struct zw_send_env *env);
bool zw_send_activity_reply(struct zw_send *s, const struct zw_send_env *env);
uint32_t zw_send_structure_key(const struct zw_send *s);
bool zw_send_card_explorer(const struct zw_send *s, const struct zw_model *m);
void zw_open_tx_explorer(const char *txid, bool mainnet_origin, const struct zw_send_env *env, struct zw_send_out *out);
void zw_send_build(struct gui_tree *t, const struct zw_model *m, const struct zw_send *s);
/* Test hooks: the plan the page would confirm, and the dialog shown. */
const struct zw_send_plan *zw_send_form(const struct zw_send *s);
const char *zw_send_dialog_title(const struct zw_send *s);
/* A payment is being sent: confirmed, and its runner's end not yet handled on
 * the UI thread (pend.active && !pend.finished). Never the runner's own flag,
 * so it stays true until the wake that resolves the payment is handled. */
bool zw_send_busy(const struct zw_send *s);

#endif
