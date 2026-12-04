/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Store BUYER service, part 2 of 2: paying a placed order, polling the
 * merchant's verdict on it, and collecting the bytes. Browsing and ordering
 * live in store_buyer.c. See services/store_buyer.h for what this is.
 *
 * The two upward includes below are the shape of the thing on purpose: a
 * buyer is a CLIENT of the store's request handler and of the node's spend
 * guard. Reaching around either — writing the order row directly, or paying
 * without asking the guard — is exactly what this service must not do. */

#include "services/store_buyer_internal.h"

#include "controllers/store_controller.h" // shape-layer-ok:buyer-is-a-store-client
#include "controllers/sovereignty_controller.h" // shape-layer-ok:buyer-asks-the-spend-guard
#include "controllers/wallet_shielded_controller.h" // shape-layer-ok:buyer-classifies-an-address
#include "controllers/wallet_helpers.h" // shape-layer-ok:buyer-classifies-an-address
#include "script/standard.h"
#include "chain/chainparams.h"
#include "config/runtime.h"
#include "crypto/sha3.h"
#include "models/store.h"
#include "models/wallet_tx.h" // shape-layer-ok:buyer-reads-the-durable-shielded-balance
#include "net/tor_integration.h" // shape-layer-ok:remote-buyer-rides-the-onion-fetch
#include "platform/private_file.h"
#include "sapling/sapling_prover.h"
#include "sapling/params_init.h"
#include "util/safe_alloc.h"
#include "wallet/sapling_keys.h"
#include "wallet/wallet.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ── shared preconditions ───────────────────────────────────────────── */

/* Refuse mainnet. A scripted buyer that mints orders and submits shielded
 * sends is a development and proof surface, and the cost of it running
 * against the real chain is real value leaving a wallet with no human in the
 * loop. This is checked before any payment is prepared — and since
 * store_buyer_prepare_payment is the only path from this service to
 * z_sendmany, there is nothing to route around. Browsing, ordering and
 * collecting move no value and are deliberately not gated: gating them would
 * only stop an operator seeing their own store. */
static bool sb_network_allows_spend(void)
{
    const struct chain_params *cp = chain_params_get();
    return cp && strcmp(cp->strNetworkID, "main") != 0;
}

/* Whether a refusal means "stuck" (retrying cannot change the answer without
 * an operator changing something first) or "not yet".
 *
 * Static on purpose, and deliberately not in the header: a "not yet" must
 * NEVER bury the row in FAILED. A purchase that is paid but not collected —
 * no prover, no funds, guard closed, merchant has not credited yet — is
 * still resumable, and losing its stage is the exact outcome this service
 * exists to prevent. */
static bool sb_status_is_terminal(int why)
{
    switch ((enum store_buyer_status)why) {
    case STORE_BUYER_ERR_HASH_MISMATCH:
    case STORE_BUYER_ERR_DELIVERY_FAILED:
    case STORE_BUYER_ERR_UNKNOWN_PRODUCT:
        return true;
    default:
        return false;
    }
}

/* A purchase records the address under the chain that minted the order. Test
 * and recovery callers can inspect that durable row after selecting another
 * chain, so the active-HRP router alone is not enough for preflight: it would
 * mistake a real mainnet Sapling address for transparent on regtest and skip
 * the proving-backend refusal. Decoding validates the Bech32 payload while
 * deliberately ignoring HRP; here that is the wanted, read-only historical
 * classification. The actual send still uses wallet_addr_is_sapling() against
 * the active chain and therefore cannot route a cross-chain address to spend. */
static bool sb_purchase_addr_is_sapling(const char *addr)
{
    uint8_t diversifier[11], pk_d[32];
    return wallet_addr_is_sapling(addr) ||
           sapling_decode_payment_address(addr, diversifier, pk_d);
}

bool store_buyer_remote_addr_matches(const char *addr, bool transparent)
{
    struct tx_destination dest;
    if (!addr || !addr[0])
        return false; // raw-return-ok:an empty seller address is refused by the caller by name
    if (!transparent)
        return wallet_addr_is_sapling(addr);
    if (wallet_addr_is_sapling(addr))
        return false; // raw-return-ok:a shielded address for a transparent order is a mismatch the caller names
    return wallet_decode_address(addr, &dest) &&
           tx_destination_is_valid(&dest);
}

/* Open the buyer's database, load one purchase row, and close the handle
 * again — the read pattern the pay and collect paths both start from.
 * `label` names the caller in the open failure's context. */
static struct zcl_result sb_open_and_load_purchase(const char *datadir,
                                                   int64_t purchase_id,
                                                   struct db_store_purchase *purchase,
                                                   const char *label)
{
    struct node_db ndb;
    struct zcl_result r;

    r = sb_open_db(datadir, &ndb, label);
    if (!r.ok)
        return r;
    r = sb_load_purchase(&ndb, purchase_id, purchase);
    node_db_close(&ndb);
    return r;
}

/* ── pay ────────────────────────────────────────────────────────────── */

/* A purchase already paying, paid or delivered must never be paid a second
 * time; refusing here by name is what keeps prepare idempotent per row. */
static struct zcl_result sb_pay_refuse_if_already_paid(
    const struct db_store_purchase *purchase, int64_t purchase_id)
{
    if (purchase->stage == STORE_PURCHASE_PAYING ||
        purchase->stage == STORE_PURCHASE_PAID ||
        purchase->stage == STORE_PURCHASE_DELIVERED)
        return SB_FAILF(STORE_BUYER_ERR_ALREADY_PAID,
                        "Purchase %lld already has a payment in progress or completed (status: %s). Check its status before trying to pay again.",
                        (long long)purchase_id,
                        store_purchase_stage_name(purchase->stage));
    return ZCL_OK;
}

/* No proving backend ⇒ no shielded output can be built at all. Refuse
 * here, loudly and by name, rather than letting the send fail hundreds
 * of lines later inside coin selection — and never silently no-op.
 *
 * Only a SHIELDED order address needs it. A transparent order is paid by
 * an ordinary signed t->t spend with no zk-proof anywhere in it, so
 * demanding a prover for one would refuse a payment this build can
 * actually make. The order's address type is the merchant's choice, not
 * the buyer's, so this asks the address rather than a flag. */
static struct zcl_result sb_pay_refuse_without_prover(
    const struct db_store_purchase *purchase, int64_t purchase_id)
{
    if (sb_purchase_addr_is_sapling(purchase->payment_addr) &&
        !sapling_proving_available()) {
        LOG_WARN(SB_TAG, "pay: refusing purchase %lld — no Sapling proving "
                 "backend (backend=%s status=%s); native C23 proving remains "
                 "disabled until its full self-test passes",
                 (long long)purchase_id, zclassic_sapling_prover_backend(),
                 zclassic_sapling_prover_status());
        return SB_FAILF(STORE_BUYER_ERR_PROVER_UNAVAILABLE,
                        "no Sapling proving backend (backend=%s status=%s); "
                        "native C23 Spend, Output, and binding proofs must "
                        "pass the full self-test",
                        zclassic_sapling_prover_backend(),
                        zclassic_sapling_prover_status());
    }
    return ZCL_OK;
}

/* The balance of the pool the funding address draws on. The shielded pool
 * is read from the wallet database (z_gettotalbalance's source): the
 * in-memory note array only holds notes seen since this process started, so
 * after a restart it would understate the pool and refuse a payable order.
 * A failed read is an explicit error, never a smaller number. */
struct zcl_result sb_pay_pool_balance(const char *datadir,
                                      const char *from_addr,
                                      const struct wallet *w, int64_t *pool)
{
    if (!wallet_addr_is_sapling(from_addr)) {
        *pool = wallet_get_balance(w);
        return ZCL_OK;
    }
    struct node_db ndb;
    struct zcl_result r = sb_open_db(datadir, &ndb, "store_buyer.pay_floor");
    if (!r.ok)
        return r;
    *pool = db_sapling_note_balance(&ndb);
    node_db_close(&ndb);
    if (*pool < 0)
        return SB_FAILF(STORE_BUYER_ERR_DB,
                        "cannot read the shielded balance from %s/node.db",
                        datadir);
    return ZCL_OK;
}

/* Both spend-side refusals a payment must survive before any bytes of it
 * are built: the node's guard, then the whole-wallet floor. */
static struct zcl_result sb_pay_check_spend_readiness(
    const char *datadir, const char *from_addr,
    const struct db_store_purchase *purchase, int64_t purchase_id)
{
    /* The node's own spend guard. Never weakened here: if it refuses, the
     * purchase stays unpaid and says so. */
    char reason[96] = {0};
    if (!sovereignty_guard_allow("wallet_spend", reason, sizeof(reason))) {
        LOG_WARN(SB_TAG, "pay: refusing purchase %lld — spend guard: %s",
                 (long long)purchase_id, reason);
        return SB_FAILF(STORE_BUYER_ERR_SPEND_REFUSED,
                        "the node refuses to spend from this tip: %s",
                        reason[0] ? reason : "(no reason given)");
    }

    /* Whole-wallet floor. Coin selection is z_sendmany's job; this only
     * refuses the case where no selection could possibly succeed. */
    const struct wallet *w = app_runtime_wallet();
    if (w) {
        /* Which balance pool the FUNDING address draws on (t->z and z->z
         * are both allowed; this only picks the floor to check). */
        int64_t pool = 0;
        struct zcl_result r = sb_pay_pool_balance(datadir, from_addr, w, &pool);
        if (!r.ok)
            return r;
        if (pool < purchase->amount_zatoshi) {
            LOG_WARN(SB_TAG, "pay: refusing purchase %lld — wallet holds "
                     "%lld zatoshi, order needs %lld",
                     (long long)purchase_id, (long long)pool,
                     (long long)purchase->amount_zatoshi);
            return SB_FAILF(STORE_BUYER_ERR_INSUFFICIENT_FUNDS,
                            "wallet holds %lld zatoshi, order %lld needs "
                            "%lld", (long long)pool,
                            (long long)purchase->order_id,
                            (long long)purchase->amount_zatoshi);
        }
    }
    return ZCL_OK;
}

/* Hex-encode the memo and append an explicit 00 terminator. The
 * merchant credits an order only when the byte after
 * "ZCL23ORDER:<id>" is NUL or ';' — a memo that merely starts with the
 * token and runs into padding is not credited. Emitting the terminator
 * here means the buyer never depends on which padding byte the sender
 * happens to use. */
static struct zcl_result sb_pay_encode_memo(
    const struct db_store_purchase *purchase, int64_t purchase_id,
    struct store_buyer_payment *out)
{
    size_t memo_len = strlen(purchase->memo);
    size_t need = memo_len * 2 + 2 + 1;
    if (need > sizeof(out->memo_hex))
        return SB_FAILF(STORE_BUYER_ERR_INTERNAL,
                        "memo for purchase %lld does not fit the hex "
                        "buffer (%zu bytes needed, %zu available)",
                        (long long)purchase_id, need,
                        sizeof(out->memo_hex));
    for (size_t i = 0; i < memo_len; i++)
        (void)snprintf(out->memo_hex + i * 2, 3, "%02x",
                       (unsigned char)purchase->memo[i]);
    (void)snprintf(out->memo_hex + memo_len * 2, 3, "00");
    return ZCL_OK;
}

struct zcl_result store_buyer_prepare_payment(const char *datadir,
                                              int64_t purchase_id,
                                              const char *from_addr,
                                              struct store_buyer_payment *out)
{
    struct db_store_purchase purchase;
    struct zcl_result r;

    if (!datadir || !from_addr || !from_addr[0] || !out)
        return SB_FAIL(STORE_BUYER_ERR_ARGS);
    memset(out, 0, sizeof(*out));
    if (!sb_network_allows_spend())
        return SB_FAIL(STORE_BUYER_ERR_MAINNET_REFUSED);

    r = sb_open_and_load_purchase(datadir, purchase_id, &purchase,
                                  "store_buyer.prepare_payment");
    if (!r.ok)
        return r;

    r = sb_pay_refuse_if_already_paid(&purchase, purchase_id);
    if (!r.ok)
        return r;

    r = sb_pay_refuse_without_prover(&purchase, purchase_id);
    if (!r.ok)
        return r;

    r = sb_pay_check_spend_readiness(datadir, from_addr, &purchase,
                                     purchase_id);
    if (!r.ok)
        return r;

    (void)snprintf(out->from_addr, sizeof(out->from_addr), "%s", from_addr);
    (void)snprintf(out->to_addr, sizeof(out->to_addr), "%s",
                   purchase.payment_addr);
    out->amount_zatoshi = purchase.amount_zatoshi;

    r = sb_pay_encode_memo(&purchase, purchase_id, out);
    if (!r.ok)
        return r;
    return ZCL_OK;
}

struct zcl_result store_buyer_record_payment(const char *datadir,
                                             int64_t purchase_id,
                                             const char *operation_id)
{
    struct node_db ndb;
    struct db_store_purchase purchase;
    struct zcl_result r;
    bool ok;

    if (!datadir)
        return SB_FAIL(STORE_BUYER_ERR_ARGS);
    r = sb_open_db(datadir, &ndb, "store_buyer.record_payment");
    if (!r.ok)
        return r;
    r = sb_load_purchase(&ndb, purchase_id, &purchase);
    if (!r.ok) {
        node_db_close(&ndb);
        return r;
    }
    purchase.stage = STORE_PURCHASE_PAYING;
    purchase.last_error[0] = '\0';
    (void)snprintf(purchase.operation_id, sizeof(purchase.operation_id), "%s",
                   operation_id ? operation_id : "");
    ok = db_store_purchase_save(&ndb, &purchase);
    node_db_close(&ndb);
    if (!ok) {
        LOG_WARN(SB_TAG, "pay: payment submitted for purchase %lld but the "
                 "row would not persist — operation id %s",
                 (long long)purchase_id,
                 operation_id && operation_id[0] ? operation_id : "(none)");
        return SB_FAILF(STORE_BUYER_ERR_DB,
                        "payment for purchase %lld was submitted but the "
                        "purchase row would not persist — operation id %s",
                        (long long)purchase_id,
                        operation_id && operation_id[0] ? operation_id
                                                        : "(none)");
    }
    return ZCL_OK;
}

struct zcl_result store_buyer_fail(const char *datadir, int64_t purchase_id,
                                   int why, const char *detail)
{
    struct node_db ndb;
    struct db_store_purchase purchase;
    struct zcl_result r;
    bool ok;

    if (!datadir)
        return SB_FAIL(STORE_BUYER_ERR_ARGS);
    r = sb_open_db(datadir, &ndb, "store_buyer.fail");
    if (!r.ok)
        return r;
    r = sb_load_purchase(&ndb, purchase_id, &purchase);
    if (!r.ok) {
        node_db_close(&ndb);
        return r;
    }
    (void)snprintf(purchase.last_error, sizeof(purchase.last_error), "%s: %s",
                   store_buyer_status_code(why),
                   detail && detail[0] ? detail
                                       : store_buyer_status_message(why));
    if (sb_status_is_terminal(why))
        purchase.stage = STORE_PURCHASE_FAILED;
    ok = db_store_purchase_save(&ndb, &purchase);
    node_db_close(&ndb);
    if (!ok)
        return SB_FAILF(STORE_BUYER_ERR_DB,
                        "could not record the failure reason on purchase %lld",
                        (long long)purchase_id);
    return ZCL_OK;
}

/* ── poll ───────────────────────────────────────────────────────────── */

/* Read the merchant's order-page status div back onto the store order
 * status vocabulary. The strings are store_order_status_text()'s — the
 * exact rendering a browser reads — scoped to the <div class='status …'>
 * element so a phrase elsewhere in the page chrome cannot impersonate a
 * verdict. Returns -1 when the page carries no recognizable status. */
static int sb_remote_order_status(const char *page)
{
    const char *p = page ? strstr(page, "class='status ") : NULL;
    const char *end;

    if (!p)
        return -1;
    p = strchr(p, '>');
    if (!p)
        return -1;
    p++;
    end = strchr(p, '<');
    if (!end)
        return -1;
    if ((size_t)(end - p) == strlen("Pending Payment") &&
        memcmp(p, "Pending Payment", (size_t)(end - p)) == 0)
        return STORE_ORDER_PENDING;
    if ((size_t)(end - p) == strlen("Payment Received") &&
        memcmp(p, "Payment Received", (size_t)(end - p)) == 0)
        return STORE_ORDER_PAID;
    if ((size_t)(end - p) == strlen("Tokens Sent") &&
        memcmp(p, "Tokens Sent", (size_t)(end - p)) == 0)
        return STORE_ORDER_SENT;
    if ((size_t)(end - p) > 0 && memcmp(p, "Mint Failed", 11) == 0)
        return STORE_ORDER_FAILED;
    return -1;
}

/* The remote twin of the local re-read below: the merchant's view comes
 * from ITS order page over Tor, not from a local orders table that does
 * not exist for a stranger's store. The stage-advance rule is identical:
 * PAID only on the merchant's own "Tokens Sent", never on our opinion of
 * the payment, and a recorded failure reason is never cleared. */
static struct zcl_result sb_remote_refresh(struct node_db *ndb,
                                           struct db_store_purchase *purchase,
                                           struct store_buyer_state *out)
{
    struct onion_fetch_result res;
    char path[128];
    int status;

    (void)snprintf(path, sizeof(path), "/store/orders/%lld",
                   (long long)purchase->order_id);
    memset(&res, 0, sizeof(res));
    (void)tor_integration_fetch_onion_blocking(purchase->seller_onion, path,
                                               &res, SB_ONION_TIMEOUT_SECS);
    /* The merchant's chain tip is not ours to report; a remote poll cannot
     * measure confirmation depth against its own view of the chain. */
    out->tip_height = 0;
    if (res.status == 404) {
        free(res.body);
        out->merchant_order_found = false;
        out->purchase = *purchase;
        return ZCL_OK;
    }
    if (res.status != 200 || !res.body) {
        free(res.body);
        return SB_FAILF(STORE_BUYER_ERR_DELIVERY_FAILED,
                        "the store at %s did not answer the status poll for "
                        "order %lld (HTTP %d) — is this node running -tor?",
                        purchase->seller_onion,
                        (long long)purchase->order_id, res.status);
    }
    status = sb_remote_order_status((const char *)res.body);
    free(res.body);
    if (status < 0)
        return SB_FAILF(STORE_BUYER_ERR_DELIVERY_FAILED,
                        "the order page at %s for order %lld carried no "
                        "recognisable status", purchase->seller_onion,
                        (long long)purchase->order_id);

    out->merchant_order_found = true;
    out->merchant_order_status = status;
    /* The merchant's own verdict, not a local chain observation: PAID/SENT
     * on its order page means its reconcile credited this order, so the
     * full order amount is what it confirms. Nothing else is claimed. */
    out->confirmed_zatoshi =
        (status == STORE_ORDER_PAID || status == STORE_ORDER_SENT)
            ? purchase->amount_zatoshi : 0;

    if (purchase->stage != STORE_PURCHASE_DELIVERED &&
        status == STORE_ORDER_SENT &&
        purchase->stage != STORE_PURCHASE_PAID) {
        purchase->stage = STORE_PURCHASE_PAID;
        (void)db_store_purchase_save(ndb, purchase);
    }
    out->purchase = *purchase;
    out->ready_to_collect = (purchase->stage == STORE_PURCHASE_PAID);
    return ZCL_OK;
}

struct zcl_result store_buyer_refresh(const char *datadir,
                                      int64_t purchase_id,
                                      struct store_buyer_state *out)
{
    struct node_db ndb;
    struct db_store_purchase purchase;
    struct db_store_order_view order_view;
    struct zcl_result r;

    if (!datadir || !out)
        return SB_FAIL(STORE_BUYER_ERR_ARGS);
    memset(out, 0, sizeof(*out));
    r = sb_open_db(datadir, &ndb, "store_buyer.refresh");
    if (!r.ok)
        return r;
    r = sb_load_purchase(&ndb, purchase_id, &purchase);
    if (!r.ok) {
        node_db_close(&ndb);
        return r;
    }

    /* A purchase from ANOTHER node's store has no local merchant row to
     * re-read; its merchant lives behind the recorded onion address. */
    if (purchase.seller_onion[0]) {
        r = sb_remote_refresh(&ndb, &purchase, out);
        node_db_close(&ndb);
        return r;
    }

    out->tip_height = db_store_chain_tip_height(&ndb);
    out->merchant_order_found =
        db_store_order_find_view(&ndb, purchase.order_id, &order_view);
    if (out->merchant_order_found)
        out->merchant_order_status = order_view.status;

    /* The SAME reconcile the merchant's payment processor uses — one function,
     * so a buyer can never believe an order paid that the merchant will never
     * credit. It picks the memo bind or the address bind from the order
     * address type; there is deliberately no second payment finder here.
     * Confirmation depth mirrors the merchant's (tip - 3). */
    out->confirmed_zatoshi = store_confirmed_payment(
        &ndb, purchase.payment_addr, purchase.order_id, out->tip_height - 3);

    /* Advance the stage on the merchant's verdict, never on our own opinion
     * of the payment: STORE_ORDER_SENT means the merchant credited the order
     * AND minted the access tokens, which is exactly the precondition the
     * gated download checks. */
    if (purchase.stage != STORE_PURCHASE_DELIVERED &&
        out->merchant_order_found &&
        order_view.status == STORE_ORDER_SENT) {
        if (purchase.stage != STORE_PURCHASE_PAID) {
            /* Advance the stage, but NEVER clear last_error. A collect that
             * refused — a hash mismatch, an unwritable path — parks the row
             * at FAILED with the reason on it, and the merchant's verdict is
             * still SENT, so this is exactly the path that would erase it.
             * The stage going back to `paid` is right (the merchant WAS paid,
             * so a retry is owed); telling the operator the purchase is fine
             * when its bytes were wrong is not. */
            purchase.stage = STORE_PURCHASE_PAID;
            if (order_view.payment_txid[0])
                (void)snprintf(purchase.operation_id,
                               sizeof(purchase.operation_id), "%s",
                               order_view.payment_txid);
            (void)db_store_purchase_save(&ndb, &purchase);
        }
    }

    out->purchase = purchase;
    out->ready_to_collect = (purchase.stage == STORE_PURCHASE_PAID);
    node_db_close(&ndb);
    return ZCL_OK;
}

struct zcl_result store_buyer_list(const char *datadir,
                                   struct db_store_purchase *out,
                                   size_t max, size_t *n_out)
{
    struct node_db ndb;
    struct zcl_result r;
    int count;

    if (n_out)
        *n_out = 0;
    if (!datadir || !out || max == 0 || !n_out)
        return SB_FAIL(STORE_BUYER_ERR_ARGS);
    r = sb_open_db(datadir, &ndb, "store_buyer.list");
    if (!r.ok)
        return r;
    count = db_store_purchase_list(&ndb, out, max);
    node_db_close(&ndb);
    *n_out = (size_t)(count > 0 ? count : 0);
    return ZCL_OK;
}

/* ── collect ────────────────────────────────────────────────────────── */

/* Locate the body of an HTTP response already in memory. Returns NULL when
 * the response carries no header terminator (which is itself a refusal —
 * we never guess where a body starts). */
static const uint8_t *sb_http_body(const uint8_t *resp, size_t n,
                                   size_t *body_len)
{
    for (size_t i = 0; i + 4 <= n; i++) {
        if (memcmp(resp + i, "\r\n\r\n", 4) == 0) {
            *body_len = n - (i + 4);
            return resp + i + 4;
        }
    }
    return NULL;
}

/* The platform write helpers refuse through errno without always setting
 * it; give such a refusal a reason instead of leaking a stale success. */
static void sb_errno_default_eio(void)
{
    if (errno == 0)
        errno = EIO;
}

/* Retire a staging file that refused to be written or renamed, keeping the
 * refusal's errno across the cleanup calls. */
static void sb_write_retire_staging(struct platform_private_file *staging,
                                    const char *tmp)
{
    int saved_errno = errno ? errno : EIO;
    (void)platform_private_file_retire(staging, tmp);
    platform_private_file_close(staging);
    errno = saved_errno;
}

/* Write `len` bytes through an already-created staging file and rename it
 * over the installed path. On any failure the temporary is retired and
 * errno carries the refusal. */
static bool sb_write_staging_file(struct platform_private_file *staging,
                                  const uint8_t *data, size_t len,
                                  const char *tmp, const char *installed)
{
    if ((len != 0 &&
         !platform_private_file_write_at(staging, data, len, 0)) ||
        !platform_private_file_flush(staging)) {
        sb_write_retire_staging(staging, tmp);
        return false;
    }
    if (!platform_private_file_replace(staging, tmp, installed)) {
        sb_write_retire_staging(staging, tmp);
        return false;
    }
    return true;
}

/* Write `len` bytes to `path` atomically: a sibling temporary in the same
 * directory, fsync, rename. A caller that dies mid-write leaves the target
 * either absent or complete — never a truncated file that hashes to nothing
 * and looks like a delivered purchase. On any failure the temporary is
 * removed, so a failed collect leaves no debris either. */
static bool sb_write_atomic(const char *path, const uint8_t *data, size_t len)
{
    errno = 0;
    char installed[STORE_PURCHASE_PATH_MAX + 1];
    char parent[STORE_PURCHASE_PATH_MAX + 1];
    if (!platform_private_destination_resolve(
            path, installed, sizeof(installed), parent, sizeof(parent))) {
        errno = EINVAL;
        return false;
    }

    char tmp[STORE_PURCHASE_PATH_MAX + 16];
    int n = snprintf(tmp, sizeof(tmp), "%s.part", installed);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return false;
    }

    if (!platform_private_file_unlink_missing_ok(tmp)) {
        sb_errno_default_eio();
        return false;
    }

    struct platform_private_file staging;
    platform_private_file_init(&staging);
    if (!platform_private_file_create(tmp, &staging)) {
        sb_errno_default_eio();
        return false;
    }

    if (!sb_write_staging_file(&staging, data, len, tmp, installed))
        return false; // raw-return-ok:refusal travels in errno; sb_write_atomic's caller logs it (collect LOG_WARN)
    if (!platform_private_parent_flush(parent)) {
        sb_errno_default_eio();
        return false;
    }
    return true;
}

/* Fetches the token-gated payload for a paid purchase: over Tor from the
 * seller's onion service when the purchase is remote, or in-process from
 * this node's own store handler when it is local. On success *resp_out owns
 * exactly one heap buffer the caller frees, and *body_out + *body_len_out
 * name the payload inside it (the dynhost client strips headers, so for a
 * remote fetch the buffer IS the body). */
static struct zcl_result sb_collect_fetch(const char *datadir,
                                          const struct db_store_purchase *purchase,
                                          int64_t purchase_id,
                                          uint8_t **resp_out,
                                          const uint8_t **body_out,
                                          size_t *body_len_out)
{
    char path[512];
    (void)snprintf(path, sizeof(path), "/store/access?addr=%s&token=%s",
                   purchase->customer_addr, purchase->token_id);

    if (purchase->seller_onion[0]) {
        /* Remote collect: the same token gate, served by the seller's
         * onion service. The dynhost client answers with headers already
         * stripped, so the body IS the payload; ownership of res.body
         * moves into *resp_out so every exit frees exactly one buffer. */
        struct onion_fetch_result res;
        memset(&res, 0, sizeof(res));
        (void)tor_integration_fetch_onion_blocking(purchase->seller_onion,
                                                   path, &res,
                                                   SB_ONION_TIMEOUT_SECS);
        if (!res.body || res.status != 200 || res.body_len == 0) {
            int got_status = res.status;
            free(res.body);
            LOG_WARN(SB_TAG, "collect: remote token gate did not serve "
                     "purchase %lld from %s (HTTP %d)",
                     (long long)purchase_id, purchase->seller_onion,
                     got_status);
            return SB_FAILF(STORE_BUYER_ERR_DELIVERY_FAILED,
                            "the token gate at %s did not serve purchase "
                            "%lld (HTTP %d; token=%s addr=%s)",
                            purchase->seller_onion, (long long)purchase_id,
                            got_status, purchase->token_id,
                            purchase->customer_addr);
        }
        *resp_out = res.body;
        *body_out = res.body;
        *body_len_out = res.body_len;
        return ZCL_OK;
    }

    uint8_t *resp = zcl_malloc(SB_RESP_MAX, "store_buyer_collect_resp");
    if (!resp)
        return SB_FAILF(STORE_BUYER_ERR_INTERNAL,
                        "could not allocate the %d-byte response buffer",
                        (int)SB_RESP_MAX);

    size_t n = store_handle_request("GET", path, NULL, 0, resp, SB_RESP_MAX,
                                    datadir);
    if (n == 0 || !strstr((const char *)resp, "HTTP/1.1 200 OK")) {
        free(resp);
        LOG_WARN(SB_TAG, "collect: token gate did not serve purchase %lld "
                 "(token=%s addr=%s)", (long long)purchase_id,
                 purchase->token_id, purchase->customer_addr);
        return SB_FAILF(STORE_BUYER_ERR_DELIVERY_FAILED,
                        "the token gate did not serve purchase %lld "
                        "(token=%s addr=%s)", (long long)purchase_id,
                        purchase->token_id, purchase->customer_addr);
    }

    const uint8_t *body = sb_http_body(resp, n, body_len_out);
    if (!body || *body_len_out == 0) {
        free(resp);
        LOG_WARN(SB_TAG, "collect: purchase %lld got a response with no body",
                 (long long)purchase_id);
        return SB_FAILF(STORE_BUYER_ERR_DELIVERY_FAILED,
                        "the store answered purchase %lld with no body",
                        (long long)purchase_id);
    }
    *resp_out = resp;
    *body_out = body;
    return ZCL_OK;
}

/* Gate a collect against the reloaded row before any bytes move: the
 * merchant must have credited the order, a target path must be resolvable,
 * and the product must actually carry a payload. `target` receives the
 * path the bytes will be written to. */
static struct zcl_result sb_collect_preflight(
    const struct db_store_purchase *purchase, const char *output_path,
    int64_t purchase_id, char *target, size_t target_size)
{
    const char *want_path;

    if (purchase->stage != STORE_PURCHASE_PAID &&
        purchase->stage != STORE_PURCHASE_DELIVERED)
        return SB_FAILF(STORE_BUYER_ERR_PAYMENT_NOT_CONFIRMED,
                        "purchase %lld is at stage %s; the merchant has not "
                        "credited order %lld yet", (long long)purchase_id,
                        store_purchase_stage_name(purchase->stage),
                        (long long)purchase->order_id);

    want_path = (output_path && output_path[0]) ? output_path
                                                : purchase->output_path;
    if (!want_path || !want_path[0])
        return SB_FAILF(STORE_BUYER_ERR_ARGS,
                        "purchase %lld has no output path, and none was "
                        "supplied", (long long)purchase_id);
    if (strlen(want_path) > STORE_PURCHASE_PATH_MAX)
        return SB_FAILF(STORE_BUYER_ERR_ARGS,
                        "output path is %zu bytes, the limit is %d",
                        strlen(want_path), STORE_PURCHASE_PATH_MAX);
    (void)snprintf(target, target_size, "%s", want_path);

    /* A product with no attached payload has nothing to verify and nothing
     * to write; the store answers with an HTML access page. Refusing here
     * is the honest answer — there is no file to deliver. */
    if (!purchase->has_content_hash) {
        LOG_WARN(SB_TAG, "collect: purchase %lld is for a product with no "
                 "file payload; there is nothing to download",
                 (long long)purchase_id);
        return SB_FAILF(STORE_BUYER_ERR_DELIVERY_FAILED,
                        "purchase %lld is for a product with no file payload",
                        (long long)purchase_id);
    }
    return ZCL_OK;
}

/* Fetch the gated payload, verify it, and write it: the fetch buffer is
 * freed on every exit, `*len_out` receives the delivered size and `got`
 * the 32-byte SHA3-256 digest, exactly as the caller records them. */
static struct zcl_result sb_collect_deliver(const char *datadir,
                                            const struct db_store_purchase *purchase,
                                            int64_t purchase_id,
                                            const char *target,
                                            size_t *len_out, uint8_t *got)
{
    struct zcl_result r;
    uint8_t *resp = NULL;
    const uint8_t *body = NULL;
    size_t body_len = 0;

    r = sb_collect_fetch(datadir, purchase, purchase_id, &resp, &body,
                         &body_len);
    if (!r.ok)
        return r;

    /* Verify BEFORE writing. The hash is the product's content hash recorded
     * when the order was placed, so this also catches a merchant that swapped
     * the payload after the sale — not just a corrupted transfer. */
    zcl_sha3_256(body, body_len, got);
    if (memcmp(got, purchase->content_hash, 32) != 0) {
        free(resp);
        LOG_WARN(SB_TAG, "collect: purchase %lld delivered %zu bytes whose "
                 "SHA3-256 does not match the product content hash — "
                 "nothing written", (long long)purchase_id, body_len);
        ZCL_IGNORE_RESULT(store_buyer_fail(datadir, purchase_id,
                                       STORE_BUYER_ERR_HASH_MISMATCH, NULL),
                      "the mismatch is already the returned failure; a row "
                      "that will not take the note must not mask it");
        return SB_FAILF(STORE_BUYER_ERR_HASH_MISMATCH,
                        "purchase %lld delivered %zu bytes whose SHA3-256 is "
                        "not the product content hash; nothing was written",
                        (long long)purchase_id, body_len);
    }

    if (!sb_write_atomic(target, body, body_len)) {
        int werr = errno;
        free(resp);
        LOG_WARN(SB_TAG, "collect: purchase %lld verified %zu bytes but they "
                 "could not be written to %s (%s)", (long long)purchase_id,
                 body_len, target, strerror(werr));
        ZCL_IGNORE_RESULT(store_buyer_fail(datadir, purchase_id,
                                       STORE_BUYER_ERR_WRITE_FAILED, target),
                      "the write failure is already the returned failure; a "
                      "row that will not take the note must not mask it");
        return SB_FAILF(STORE_BUYER_ERR_WRITE_FAILED,
                        "verified %zu bytes for purchase %lld could not be "
                        "written to %s (%s)", body_len,
                        (long long)purchase_id, target, strerror(werr));
    }
    free(resp);
    *len_out = body_len;
    return ZCL_OK;
}

struct zcl_result store_buyer_collect(const char *datadir,
                                      int64_t purchase_id,
                                      const char *output_path,
                                      struct store_buyer_delivery *out)
{
    struct node_db ndb;
    struct db_store_purchase purchase;
    struct zcl_result r;
    uint8_t got[32];
    size_t body_len = 0;
    char target[STORE_PURCHASE_PATH_MAX + 1];

    if (!datadir || !out)
        return SB_FAIL(STORE_BUYER_ERR_ARGS);
    memset(out, 0, sizeof(*out));

    /* Re-poll the merchant first. This is what makes a collect a RESUME: a
     * node that paid, then restarted, comes back with the row still at
     * "paying" — the credit happened while it was gone. Asking the merchant
     * before refusing means the operator does not have to know to run a
     * status call first. */
    {
        struct store_buyer_state state;
        r = store_buyer_refresh(datadir, purchase_id, &state);
        if (!r.ok)
            return r;
    }

    r = sb_open_and_load_purchase(datadir, purchase_id, &purchase,
                                  "store_buyer.collect");
    if (!r.ok)
        return r;

    r = sb_collect_preflight(&purchase, output_path, purchase_id, target,
                             sizeof(target));
    if (!r.ok)
        return r;

    r = sb_collect_deliver(datadir, &purchase, purchase_id, target,
                           &body_len, got);
    if (!r.ok)
        return r;

    r = sb_open_db(datadir, &ndb, "store_buyer.collect_record");
    if (!r.ok)
        return r;
    if (sb_load_purchase(&ndb, purchase_id, &purchase).ok) {
        purchase.stage = STORE_PURCHASE_DELIVERED;
        purchase.last_error[0] = '\0';
        (void)snprintf(purchase.output_path, sizeof(purchase.output_path),
                       "%s", target);
        (void)db_store_purchase_save(&ndb, &purchase);
    }
    node_db_close(&ndb);

    (void)snprintf(out->output_path, sizeof(out->output_path), "%s", target);
    out->bytes = (int64_t)body_len;
    memcpy(out->content_hash, got, sizeof(out->content_hash));
    out->hash_verified = true;
    return ZCL_OK;
}
