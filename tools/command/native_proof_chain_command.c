/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * `zcode proof walk` — the light-client proof-chain walker
 * (docs/spec/sovereign-identity-layer.md, "Light-client proof chain").
 *
 * The spec's chain — FlyClient header proof -> anchor tx's block
 * inclusion -> domain MMR root -> record inclusion proof -> zid
 * signature -> master-key anchor — existed only as prose, with each rung
 * verified by a different command in a different place, if at all. This
 * is that chain as ONE read-only command over evidence the caller hands
 * in: no node contact, no 10 GB of blocks.
 *
 * Rungs 1-6 are node-free by construction — every input is evidence in
 * the caller's hand. Rung 7 is the exception and cannot be otherwise:
 * "is this key anchored on-chain and still active" is a question only a
 * folded chain answers, and no document can carry its own answer to it.
 * So rung 7 is opt-in on an explicit `datadir`, reads the zid_identities
 * projection READONLY, and stays not_checked without one. `node_free` in
 * the report says which of the two happened.
 *
 * THE OUTPUT IS THE PRODUCT. Each rung reports independently as
 * passed / failed / not_checked, and `not_checked` ALWAYS carries a
 * `reason`. Three properties make the report un-cheatable:
 *
 *   - `verified_prefix` counts only CONSECUTIVE passed rungs from 1. A
 *     later rung still states its own honest verdict, but it can never
 *     lift the prefix past an earlier break — the mechanical encoding of
 *     "never report a later rung as passing on the strength of a broken
 *     earlier one".
 *   - `chain_complete` is true only when all seven rungs passed — which
 *     requires the caller to have supplied a `datadir` for rung 7, since
 *     without one that rung is not_checked. `chain_complete_reason` says
 *     which.
 *   - `report[]` renders `PASS` / `FAIL` / `-- SKIP` so a skipped rung is
 *     never mistaken for a passing one at a glance.
 *
 * WHY A BROKEN CHAIN STILL RETURNS status=PASSED. serialize_reply() in
 * engine/modules/kernel/src/command_registry.c emits `data` only for PASSED /
 * ACCEPTED and drops it entirely on any other status. Returning FAILED on
 * a broken rung would therefore delete the seven-rung report — the whole
 * product — and collapse it to one error code, which is exactly the lie
 * this command exists to prevent. So: a walk that RAN always returns
 * PASSED with every verdict in `data`; zcl_command_reply_fail() is
 * reserved for input that makes a walk impossible at all (no document),
 * where there is no report to lose. Read `verdict` / `first_break` /
 * `chain_complete`, never the exit code, as the answer.
 *
 * Layering: this consumes contexts/wallet/modules/zid (rung 5-6), contexts/commons/modules/zanc (rung 3),
 * core/modules/bloom + core/modules/primitives (rung 2), core/chainparams (rung 1) and
 * app/models' zid_identities read API (rung 7).
 * contexts/wallet/modules/zid ranks BELOW bloom/chain/script in engine/composition/lib_module_order.def,
 * so a walker inside contexts/wallet/modules/zid would be an upward reference; tools/ sits at
 * the top of the graph and this is an operator diagnostic, so it lives
 * here. Frozen wire formats (zid_proof, zid_doc, ZANC OP_RETURN) are
 * consumed, never re-implemented: zid_tree_verify() is THE verifier-side
 * function and is called, not copied. */

#include "command/native_command.h"
#include "base/format_attribute.h"

#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "bloom/merkle.h"
#include "chain/chainparams.h"
#include "chain/equihash.h"
#include "chain/pow.h"
#include "core/serialize.h"
#include "core/uint256.h"
#include "encoding/utilstrencodings.h"
#include "json/json.h"
#include "models/database.h"
#include "models/zid_identity.h"
#include "platform/time_compat.h"
#include "platform/positioned_file.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "zanc/zanc.h"
#include "zid/zid.h"

#include <sqlite3.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PCW_LOG "zcode.proof.walk"

#define PCW_RUNGS 7
#define PCW_DETAIL_MAX 240
/* Ancestor headers and merkle siblings are caller-supplied; bound both. */
#define PCW_MAX_ANCESTORS 64
#define PCW_MAX_BRANCH 64
/* A raw anchoring tx: generous for an OP_RETURN carrier, still bounded. */
#define PCW_TX_MAX 200000

enum pcw_result {
    PCW_NOT_CHECKED = 0,
    PCW_PASSED,
    PCW_FAILED
};

struct pcw_rung {
    int n;
    const char *id;
    const char *title;
    const char *proves;
    enum pcw_result result;
    char detail[PCW_DETAIL_MAX];
    struct json_value fields; /* object; flattened into the rung row */
};

struct pcw_walk {
    struct pcw_rung rung[PCW_RUNGS];

    /* Carried between rungs. Every `have_*` flag is set ONLY where the
     * corresponding artefact actually verified out; a later rung reads
     * the flag, never the buffer, so nothing downstream can be built on
     * an artefact that failed upstream. */
    bool have_header;
    struct block_header header;

    bool have_tx;
    struct transaction tx;

    bool have_anchor;
    struct zanc_message anchor;

    bool have_doc;
    uint8_t doc_wire[ZID_DOC_MAX];
    size_t doc_wire_len;
    struct zid_doc doc;

    bool have_root;         /* an effective domain root is available */
    uint8_t root[32];
    bool root_from_chain;   /* the root byte-equals the on-chain anchor */

    /* Set ONLY by rung 7, and only when it actually opened a node.db —
     * `node_free` in the report is this bit inverted, never a constant, so
     * the report cannot claim a property the walk did not have. */
    bool used_db;
};

/* ── rung plumbing ─────────────────────────────────────────────────── */

static const char *pcw_result_name(enum pcw_result r)
{
    switch (r) {
    case PCW_PASSED:      return "passed";
    case PCW_FAILED:      return "failed";
    case PCW_NOT_CHECKED: break;
    }
    return "not_checked";
}

static const char *pcw_result_tag(enum pcw_result r)
{
    switch (r) {
    case PCW_PASSED:      return "PASS   ";
    case PCW_FAILED:      return "FAIL   ";
    case PCW_NOT_CHECKED: break;
    }
    return "-- SKIP";
}

ZCL_PRINTF_LIKE(3, 4)
static void pcw_set(struct pcw_rung *r, enum pcw_result result,
                    const char *fmt, ...)
{
    r->result = result;
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(r->detail, sizeof(r->detail), fmt, ap);
    va_end(ap);
}

static void pcw_field_str(struct pcw_rung *r, const char *key, const char *v)
{
    (void)json_push_kv_str(&r->fields, key, v);
}

static void pcw_field_int(struct pcw_rung *r, const char *key, int64_t v)
{
    (void)json_push_kv_int(&r->fields, key, v);
}

static void pcw_field_hash(struct pcw_rung *r, const char *key,
                           const uint8_t *bytes, size_t len)
{
    char hex[2 * 64 + 1];
    if (len > 64)
        len = 64;
    HexStr(bytes, len, false, hex, sizeof(hex));
    (void)json_push_kv_str(&r->fields, key, hex);
}

/* uint256 is stored little-endian internally; uint256_get_hex renders the
 * usual big-endian display form (what block explorers and the RPCs show). */
static void pcw_field_uint256(struct pcw_rung *r, const char *key,
                              const struct uint256 *h)
{
    char hex[65];
    uint256_get_hex(h, hex);
    (void)json_push_kv_str(&r->fields, key, hex);
}

static void pcw_walk_init(struct pcw_walk *w)
{
    memset(w, 0, sizeof(*w));
    transaction_init(&w->tx);
    static const struct {
        const char *id;
        const char *title;
        const char *proves;
    } spec[PCW_RUNGS] = {
        { "header_pow", "header + proof-of-work",
          "work was done on this exact header (and any supplied ancestors "
          "chain into it) — NOT that it is the most-work chain" },
        { "tx_inclusion", "anchor tx is in that block",
          "the anchoring transaction is committed by the header's merkle "
          "root, so it is bound to the work proven at rung 1" },
        { "anchor_decode", "OP_RETURN parses as ZANC",
          "the transaction really carries a well-formed anchor and yields "
          "the digest that was committed on-chain" },
        { "domain_root", "domain root matches the anchored digest",
          "the root rung 5 verifies against came off the chain, not from "
          "whoever handed you the record" },
        { "record_proof", "record inclusion proof",
          "this exact record is a leaf of the tree that produced the "
          "anchored root (zid_tree_verify — the frozen verifier)" },
        { "signature", "zid signature over the document",
          "the document was authored by the holder of master_pubkey and is "
          "not expired at the given clock" },
        { "identity_anchor", "master key is anchored and active",
          "the signing key itself is registered on-chain and has not been "
          "revoked or superseded" },
    };
    for (int i = 0; i < PCW_RUNGS; i++) {
        w->rung[i].n = i + 1;
        w->rung[i].id = spec[i].id;
        w->rung[i].title = spec[i].title;
        w->rung[i].proves = spec[i].proves;
        w->rung[i].result = PCW_NOT_CHECKED;
        (void)snprintf(w->rung[i].detail, sizeof(w->rung[i].detail),
                       "not checked");
        json_init(&w->rung[i].fields);
        json_set_object(&w->rung[i].fields);
    }
}

static void pcw_walk_free(struct pcw_walk *w)
{
    for (int i = 0; i < PCW_RUNGS; i++)
        json_free(&w->rung[i].fields);
    transaction_free(&w->tx);
}

/* ── input helpers ─────────────────────────────────────────────────── */

static const char *pcw_input_str(const struct json_value *input,
                                 const char *key)
{
    const struct json_value *v = json_get(input, key);
    if (!v || v->type != JSON_STR)
        return NULL;
    const char *s = json_get_str(v);
    return (s && s[0]) ? s : NULL;
}

/* Decode an even-length hex string into `out`. Returns the byte count, or
 * 0 on any malformation (odd length, non-hex, oversize, empty). */
static size_t pcw_unhex(const char *hex, uint8_t *out, size_t out_len)
{
    if (!hex || !hex[0])
        return 0;
    size_t n = strlen(hex);
    if ((n & 1u) != 0 || n / 2 > out_len || !IsHex(hex))
        return 0;
    return (size_t)ParseHex(hex, out, out_len);
}

/* ── rung 1: header + proof-of-work ────────────────────────────────── */

static bool pcw_decode_header(const char *hex, struct block_header *out)
{
    uint8_t buf[BLOCK_HEADER_SIZE + 3 + MAX_SOLUTION_SIZE];
    size_t len = pcw_unhex(hex, buf, sizeof(buf));
    if (len == 0)
        return false;
    struct byte_stream s;
    stream_init_from_data(&s, buf, len);
    block_header_init(out);
    bool ok = block_header_deserialize(out, &s);
    /* Trailing bytes mean the caller pasted something that is not exactly
     * one header; refuse rather than verify a prefix. */
    if (ok && stream_remaining(&s) != 0)
        ok = false;
    stream_free(&s);
    return ok;
}

/* Both PoW halves for one header: a real Equihash witness AND a hash at or
 * under the nBits target. They are separate checks in consensus and stay
 * separate here so the detail can name which half failed. */
static bool pcw_header_pow_ok(const struct block_header *h,
                              const struct chain_params *cp,
                              struct uint256 *hash_out, const char **why)
{
    block_header_get_hash(h, hash_out);
    if (!check_equihash_solution(h, cp)) {
        *why = "the Equihash solution is not a valid witness for this header";
        return false;
    }
    if (!CheckProofOfWork(*hash_out, h->nBits, &cp->consensus)) {
        *why = "the block hash is above the target encoded by nBits (or "
               "nBits is out of range)";
        return false;
    }
    *why = NULL;
    return true;
}

/* Check one supplied ancestor (index `i`, oldest-first) for a well-formed
 * header, valid work, and a link to the previous ancestor. On failure the
 * rung is already marked FAILED and false is returned. */
static bool pcw_rung1_ancestor_step(struct pcw_rung *r,
                                    const struct chain_params *cp,
                                    const struct json_value *e, size_t i,
                                    struct uint256 *prev_hash, int *linked)
{
    const char *ehex = (e && e->type == JSON_STR) ? json_get_str(e)
                                                  : NULL;
    struct block_header ah;
    if (!ehex || !pcw_decode_header(ehex, &ah)) {
        pcw_field_int(r, "headers_linked", *linked);
        pcw_set(r, PCW_FAILED,
                "ancestor header %zu (oldest-first) is not a "
                "well-formed header", i);
        return false;
    }
    struct uint256 ahash;
    const char *awhy = NULL;
    if (!pcw_header_pow_ok(&ah, cp, &ahash, &awhy)) {
        pcw_field_int(r, "headers_linked", *linked);
        pcw_set(r, PCW_FAILED, "ancestor header %zu: %s", i, awhy);
        return false;
    }
    if (i > 0 && memcmp(ah.hashPrevBlock.data, prev_hash->data,
                        32) != 0) {
        pcw_field_int(r, "headers_linked", *linked);
        pcw_set(r, PCW_FAILED,
                "ancestor header %zu does not build on ancestor "
                "%zu — the supplied chain is broken", i, i - 1);
        return false;
    }
    *prev_hash = ahash;
    (*linked)++;
    return true;
}

/* On failure the rung is already marked FAILED and false is returned. */
/* Optional ancestors, oldest-first, each linking into the next and the
 * last into `header`. Every ancestor must itself carry valid work. */
static bool pcw_rung1_ancestors(struct pcw_walk *w,
                                const struct json_value *input,
                                const struct chain_params *cp, int *linked)
{
    struct pcw_rung *r = &w->rung[0];
    const struct json_value *anc = json_get(input, "headers");
    *linked = 0;
    if (anc && anc->type == JSON_ARR) {
        size_t n = json_size(anc);
        if (n > PCW_MAX_ANCESTORS) {
            pcw_field_int(r, "headers_linked", 0);
            pcw_set(r, PCW_FAILED,
                    "`headers` carries %zu ancestors, over the %d cap",
                    n, PCW_MAX_ANCESTORS);
            return false;
        }
        struct uint256 prev_hash;
        uint256_set_null(&prev_hash);
        for (size_t i = 0; i < n; i++) {
            if (!pcw_rung1_ancestor_step(r, cp, json_at(anc, i), i,
                                         &prev_hash, linked))
                return false;
        }
        if (n > 0 && memcmp(w->header.hashPrevBlock.data, prev_hash.data,
                            32) != 0) {
            pcw_field_int(r, "headers_linked", *linked);
            pcw_set(r, PCW_FAILED,
                    "the anchoring header does not build on the newest "
                    "supplied ancestor — the supplied chain is broken");
            return false;
        }
    }
    return true;
}

/* Decode the supplied header into w->header and run both PoW halves on
 * it, recording the header fields on the rung; the final PASSED verdict
 * is the caller's, set only after the ancestors check. On failure the
 * rung is already marked FAILED and false is returned. */
static bool pcw_rung1_check_header(struct pcw_walk *w, struct pcw_rung *r,
                                   const char *hdr_hex,
                                   const struct chain_params *cp)
{
    if (!pcw_decode_header(hdr_hex, &w->header)) {
        pcw_set(r, PCW_FAILED,
                "`header` is not exactly one well-formed block header "
                "(wire layout, solution length, or trailing bytes)");
        return false;
    }

    struct uint256 hash;
    const char *why = NULL;
    bool ok = pcw_header_pow_ok(&w->header, cp, &hash, &why);
    pcw_field_uint256(r, "block_hash", &hash);
    pcw_field_int(r, "nbits", (int64_t)w->header.nBits);
    pcw_field_int(r, "ntime", (int64_t)w->header.nTime);
    pcw_field_int(r, "solution_size", (int64_t)w->header.nSolutionSize);
    /* The header decoded, so rung 2 has a merkle root to compare against
     * even when the work itself is bad — the rungs stay independent. */
    w->have_header = true;
    if (!ok) {
        pcw_field_int(r, "headers_linked", 0);
        pcw_set(r, PCW_FAILED, "%s", why);
        return false;
    }
    return true;
}

static void pcw_rung1_header_pow(struct pcw_walk *w,
                                 const struct json_value *input)
{
    struct pcw_rung *r = &w->rung[0];
    const char *hdr_hex = pcw_input_str(input, "header");
    if (!hdr_hex) {
        pcw_set(r, PCW_NOT_CHECKED,
                "no `header` supplied — pass the anchoring block's raw "
                "header hex to check the work behind the anchor");
        return;
    }

    const struct chain_params *cp = chain_params_get();
    if (!cp) {
        pcw_set(r, PCW_NOT_CHECKED,
                "chain parameters are not selected in this process, so "
                "there is no target or Equihash (N,K) to check against");
        return;
    }

    if (!pcw_rung1_check_header(w, r, hdr_hex, cp))
        return;

    int linked = 0;
    if (!pcw_rung1_ancestors(w, input, cp, &linked))
        return;

    pcw_field_int(r, "headers_linked", linked);
    if (linked > 0)
        pcw_set(r, PCW_PASSED,
                "valid Equihash witness, hash <= target, and %d supplied "
                "ancestor header(s) chain into it", linked);
    else
        pcw_set(r, PCW_PASSED,
                "valid Equihash witness and hash <= target; no ancestor "
                "headers were supplied, so only this header is proven");
}

/* ── rung 2: tx inclusion (merkle path) ────────────────────────────── */

enum pcw_tx_decode {
    PCW_TX_DECODE_OK,
    PCW_TX_DECODE_NOMEM,
    PCW_TX_DECODE_BAD_HEX,
    PCW_TX_DECODE_BAD_TX,
};

/* Decode `tx_hex` into w->tx; exactly one transaction, no trailing bytes. */
static enum pcw_tx_decode pcw_decode_tx(struct pcw_walk *w, const char *tx_hex)
{
    uint8_t *buf = zcl_malloc(PCW_TX_MAX, "proof_chain.tx");
    if (!buf)
        return PCW_TX_DECODE_NOMEM;
    size_t len = pcw_unhex(tx_hex, buf, PCW_TX_MAX);
    if (len == 0) {
        free(buf);
        return PCW_TX_DECODE_BAD_HEX;
    }
    struct byte_stream s;
    stream_init_from_data(&s, buf, len);
    bool ok = transaction_deserialize(&w->tx, &s);
    if (ok && stream_remaining(&s) != 0)
        ok = false;
    stream_free(&s);
    free(buf);
    return ok ? PCW_TX_DECODE_OK : PCW_TX_DECODE_BAD_TX;
}

/* Parse the optional hex sibling list; false when it is malformed. */
static bool pcw_parse_branch(const char *branch_hex,
                             uint8_t sib[][32], size_t *branch_len)
{
    *branch_len = 0;
    if (branch_hex && branch_hex[0]) {
        uint8_t raw[PCW_MAX_BRANCH * 32];
        size_t n = pcw_unhex(branch_hex, raw, sizeof(raw));
        if (n == 0 || (n % 32) != 0)
            return false;
        *branch_len = n / 32;
        memcpy(sib, raw, n);
    }
    return true;
}

static struct uint256 pcw_merkle_fold(struct uint256 acc, int64_t index,
                                      uint8_t sib[][32], size_t branch_len)
{
    for (size_t i = 0; i < branch_len; i++) {
        struct uint256 other;
        memcpy(other.data, sib[i], 32);
        struct uint256 next;
        if (((index >> (int)i) & 1) == 0)
            merkle_hash_pair(&acc, &other, &next);
        else
            merkle_hash_pair(&other, &acc, &next);
        acc = next;
    }
    return acc;
}

/* Validate the merkle index, branch and fold against the header's merkle
 * root, recording the verdict on the rung. On failure the rung is already
 * marked FAILED (or not_checked never happens here) and false is
 * returned. */
static bool pcw_rung2_check_merkle(struct pcw_walk *w, struct pcw_rung *r,
                                   const struct json_value *input)
{
    int64_t index = 0;
    const struct json_value *iv = json_get(input, "merkle_index");
    if (iv && iv->type == JSON_INT)
        index = json_get_int(iv);
    if (index < 0) {
        pcw_set(r, PCW_FAILED,
                "`merkle_index` is %lld; a transaction's position in a block "
                "counts from 0", (long long)index);
        return false;
    }
    pcw_field_int(r, "merkle_index", index);

    uint8_t sib[PCW_MAX_BRANCH][32];
    size_t branch_len = 0;
    const char *branch_hex = json_get_str(json_get(input, "merkle_branch"));
    if (!pcw_parse_branch(branch_hex, sib, &branch_len)) {
        pcw_set(r, PCW_FAILED,
                "`merkle_branch` must be whole 32-byte siblings as hex (64 "
                "characters each, at most %d)", PCW_MAX_BRANCH);
        return false;
    }
    pcw_field_int(r, "branch_len", (int64_t)branch_len);

    /* A branch of length k can only address 2^k leaf positions. */
    if (branch_len < 63 && index >= ((int64_t)1 << branch_len)) {
        pcw_set(r, PCW_FAILED,
                "merkle_index %lld is outside the %lld positions a "
                "%zu-sibling branch can address",
                (long long)index, (long long)((int64_t)1 << branch_len),
                branch_len);
        return false;
    }

    struct uint256 acc = pcw_merkle_fold(w->tx.hash, index, sib, branch_len);
    pcw_field_uint256(r, "computed_root", &acc);

    if (memcmp(acc.data, w->header.hashMerkleRoot.data, 32) != 0) {
        pcw_set(r, PCW_FAILED,
                "the merkle path folds to a different root than the "
                "header commits — wrong branch, wrong index, or wrong "
                "block for this transaction");
        return false;
    }
    pcw_set(r, PCW_PASSED,
            "the transaction folds to the header's merkle root through "
            "%zu sibling(s) at position %lld",
            branch_len, (long long)index);
    return true;
}

static void pcw_rung2_tx_inclusion(struct pcw_walk *w,
                                   const struct json_value *input)
{
    struct pcw_rung *r = &w->rung[1];
    const char *tx_hex = pcw_input_str(input, "tx");
    if (!tx_hex) {
        pcw_set(r, PCW_NOT_CHECKED,
                "no `tx` supplied — pass the raw anchoring transaction hex "
                "to check it is committed by the block");
        return;
    }

    enum pcw_tx_decode dec = pcw_decode_tx(w, tx_hex);
    if (dec == PCW_TX_DECODE_NOMEM) {
        pcw_set(r, PCW_NOT_CHECKED,
                "out of memory decoding the anchoring transaction");
        LOG_ERROR(PCW_LOG, "tx buffer allocation failed (%d bytes)",
                  PCW_TX_MAX);
        return;
    }
    if (dec == PCW_TX_DECODE_BAD_HEX) {
        pcw_set(r, PCW_FAILED,
                "`tx` is not valid hex: hex digits only, an even count of "
                "them, and at most %d bytes", PCW_TX_MAX);
        return;
    }
    if (dec != PCW_TX_DECODE_OK) {
        pcw_set(r, PCW_FAILED,
                "`tx` is not exactly one well-formed transaction (wire "
                "layout or trailing bytes)");
        return;
    }
    w->have_tx = true;
    pcw_field_uint256(r, "txid", &w->tx.hash);

    if (!w->have_header) {
        pcw_set(r, PCW_NOT_CHECKED,
                "no usable block header (none was supplied, or rung 1 could "
                "not decode it), so there is no merkle root to check against");
        return;
    }
    pcw_field_uint256(r, "merkle_root", &w->header.hashMerkleRoot);

    (void)pcw_rung2_check_merkle(w, r, input);
}

/* ── rung 3: anchor decode (first OP_RETURN parses as ZANC) ────────── */

static void pcw_rung3_anchor_decode(struct pcw_walk *w)
{
    struct pcw_rung *r = &w->rung[2];
    if (!w->have_tx) {
        pcw_set(r, PCW_NOT_CHECKED,
                "the anchoring transaction is absent or did not decode at "
                "rung 2, so there is no output to parse");
        return;
    }

    /* ZANC is defined as the tx's FIRST OP_RETURN output — scanning past
     * it would let a later output override the anchor. */
    size_t vout = 0;
    bool found = false;
    for (size_t i = 0; i < w->tx.num_vout; i++) {
        const struct script *sp = &w->tx.vout[i].script_pub_key;
        if (sp->size > 0 && sp->data[0] == OP_RETURN) {
            vout = i;
            found = true;
            break;
        }
    }
    if (!found) {
        pcw_set(r, PCW_FAILED,
                "the transaction has no OP_RETURN output, so it anchors "
                "nothing (%zu output(s) scanned)", w->tx.num_vout);
        return;
    }
    pcw_field_int(r, "vout", (int64_t)vout);

    const struct script *sp = &w->tx.vout[vout].script_pub_key;
    if (!zanc_parse(sp->data, sp->size, &w->anchor)) {
        pcw_set(r, PCW_FAILED,
                "the first OP_RETURN (vout %zu) is not a well-formed ZANC "
                "anchor — lokad id, version, hash type, label, or trailing "
                "bytes", vout);
        return;
    }
    w->have_anchor = true;
    pcw_field_hash(r, "anchored_digest", w->anchor.digest, ZANC_DIGEST_LEN);
    pcw_field_int(r, "zanc_version", (int64_t)w->anchor.version);
    pcw_field_str(r, "hash_type", zanc_hash_type_name(w->anchor.hash_type));
    pcw_field_str(r, "label", w->anchor.label);
    pcw_set(r, PCW_PASSED,
            "vout %zu is a ZANC v%u anchor over a %s digest, label \"%s\"",
            vout, (unsigned)w->anchor.version,
            zanc_hash_type_name(w->anchor.hash_type), w->anchor.label);
}

/* ── rung 4: the supplied root IS the anchored digest ──────────────── */

static void pcw_rung4_domain_root(struct pcw_walk *w,
                                  const struct json_value *input)
{
    struct pcw_rung *r = &w->rung[3];
    const char *root_hex = pcw_input_str(input, "root");
    uint8_t supplied[32];
    bool have_supplied = false;
    if (root_hex) {
        if (strlen(root_hex) != 64 || pcw_unhex(root_hex, supplied, 32) != 32) {
            pcw_set(r, PCW_FAILED,
                    "`root` must be exactly 64 hex characters (a 32-byte "
                    "domain root)");
            return;
        }
        have_supplied = true;
        pcw_field_hash(r, "supplied_root", supplied, 32);
        /* Available to rung 5 even if it does not match the chain — rung 5
         * then says so in root_source rather than silently skipping. */
        memcpy(w->root, supplied, 32);
        w->have_root = true;
    }

    if (!w->have_anchor) {
        pcw_set(r, PCW_NOT_CHECKED,
                "no on-chain anchor was decoded at rung 3, so the supplied "
                "root cannot be tied to anything the chain committed");
        return;
    }
    pcw_field_hash(r, "anchored_digest", w->anchor.digest, ZANC_DIGEST_LEN);

    /* A zid domain root is SHA3-256. A SHA2 anchor over the same bytes is
     * a different commitment and must not be accepted as one. */
    if (w->anchor.hash_type != ZANC_HASH_SHA3_256) {
        pcw_set(r, PCW_FAILED,
                "the anchor commits a %s digest, but a zid domain root is "
                "SHA3-256 — this anchor is not a domain root",
                zanc_hash_type_name(w->anchor.hash_type));
        return;
    }

    if (!have_supplied) {
        /* Nothing to contradict the chain: adopt the anchored digest as
         * the root rung 5 verifies against. */
        memcpy(w->root, w->anchor.digest, 32);
        w->have_root = true;
        w->root_from_chain = true;
        pcw_set(r, PCW_PASSED,
                "no `root` was supplied, so the on-chain anchored SHA3-256 "
                "digest is used as the domain root");
        return;
    }

    if (memcmp(supplied, w->anchor.digest, 32) != 0) {
        pcw_set(r, PCW_FAILED,
                "the supplied root is NOT the digest this transaction "
                "anchored — stale root, wrong batch, or a root that was "
                "never put on-chain");
        return;
    }
    w->root_from_chain = true;
    pcw_set(r, PCW_PASSED,
            "the supplied domain root byte-equals the SHA3-256 digest "
            "anchored on-chain by this transaction");
}

/* ── rung 5: record inclusion proof (zid_tree_verify) ──────────────── */

static void pcw_rung5_record_proof(struct pcw_walk *w,
                                   const struct json_value *input)
{
    struct pcw_rung *r = &w->rung[4];

    /* Stated on every outcome: whether the root this rung verified against
     * came off the chain or from whoever handed you the record. */
    pcw_field_str(r, "root_source",
                  w->root_from_chain
                      ? "on-chain anchored digest (confirmed at rung 4)"
                      : "supplied `root`, NOT confirmed against the "
                        "on-chain anchor (see rung 4)");

    if (!w->have_doc) {
        pcw_set(r, PCW_NOT_CHECKED,
                "no document, so there is no record digest to prove "
                "inclusion of");
        return;
    }
    uint8_t rec[32];
    zid_record_digest(rec, w->doc_wire, w->doc_wire_len);
    pcw_field_hash(r, "record_digest", rec, 32);

    const char *proof_hex = pcw_input_str(input, "proof");
    if (!proof_hex) {
        pcw_set(r, PCW_NOT_CHECKED,
                "no `proof` supplied — pass the zid_proof wire hex from "
                "`zcode release prove` to check batch inclusion");
        return;
    }
    if (!w->have_root) {
        pcw_set(r, PCW_NOT_CHECKED,
                "no domain root is available (none supplied and none "
                "decoded from the chain at rungs 3-4), so a proof cannot "
                "be checked against anything");
        return;
    }
    pcw_field_hash(r, "root", w->root, 32);

    uint8_t wire[ZID_PROOF_WIRE_MAX];
    size_t wire_len = pcw_unhex(proof_hex, wire, sizeof(wire));
    if (wire_len == 0) {
        pcw_set(r, PCW_FAILED,
                "`proof` is not valid hex: hex digits only, an even count "
                "of them, and at most %d bytes", (int)ZID_PROOF_WIRE_MAX);
        return;
    }
    /* Pre-reads for a precise detail ONLY — zid_proof_decode below is the
     * authority and re-checks all of this. Evidence that was supplied but
     * is unusable is a FAILURE, never a skip. */
    if (wire[0] != ZID_PROOF_VERSION) {
        pcw_field_int(r, "proof_version", (int64_t)wire[0]);
        pcw_set(r, PCW_FAILED,
                "proof wire version %u is unknown (this verifier pins "
                "version %d) — an unknown version is rejected, never "
                "skipped", (unsigned)wire[0], ZID_PROOF_VERSION);
        return;
    }
    if (wire_len < 19) {
        pcw_set(r, PCW_FAILED,
                "proof wire is %zu bytes — truncated below the 19-byte "
                "fixed header (version, index, num_leaves, proof_len)",
                wire_len);
        return;
    }

    uint64_t index = 0, num_leaves = 0;
    uint8_t sibs[ZID_TREE_MAX_PEAKS][32];
    uint32_t proof_len = 0;
    if (!zid_proof_decode(&index, &num_leaves, sibs, &proof_len, wire,
                          wire_len)) {
        uint16_t claimed = (uint16_t)(wire[17] | ((uint16_t)wire[18] << 8));
        pcw_set(r, PCW_FAILED,
                "proof wire is %zu bytes but declares %u siblings "
                "(expected %zu bytes) — truncated or malformed",
                wire_len, (unsigned)claimed,
                (size_t)19 + (size_t)32 * claimed);
        return;
    }
    pcw_field_int(r, "index", (int64_t)index);
    pcw_field_int(r, "num_leaves", (int64_t)num_leaves);
    pcw_field_int(r, "proof_len", (int64_t)proof_len);
    if (index >= num_leaves) {
        pcw_set(r, PCW_FAILED,
                "the proof claims leaf %llu of a tree with only %llu "
                "leaves — no such leaf exists",
                (unsigned long long)index,
                (unsigned long long)num_leaves);
        return;
    }

    /* THE frozen verifier. Never reimplemented, never second-guessed. */
    if (!zid_tree_verify(w->root, rec, index, num_leaves,
                         (const uint8_t (*)[32])sibs, proof_len)) {
        pcw_set(r, PCW_FAILED,
                "zid_tree_verify rejects this proof: the record digest is "
                "not leaf %llu of the tree that produced this root",
                (unsigned long long)index);
        return;
    }
    pcw_set(r, PCW_PASSED,
            "zid_tree_verify accepts: the record is leaf %llu of %llu in "
            "the tree that produced this root",
            (unsigned long long)index, (unsigned long long)num_leaves);
}

/* ── rung 6: zid signature over the document ───────────────────────── */

static void pcw_rung6_signature(struct pcw_walk *w, int64_t now)
{
    struct pcw_rung *r = &w->rung[5];
    if (!w->have_doc) {
        pcw_set(r, PCW_NOT_CHECKED,
                "no document decoded, so there is no signature to verify");
        return;
    }
    pcw_field_hash(r, "master_pubkey", w->doc.master_pubkey, 32);
    pcw_field_int(r, "seq", (int64_t)w->doc.seq);
    pcw_field_int(r, "expiry", (int64_t)w->doc.expiry);
    pcw_field_int(r, "now", now);

    if (zid_doc_verify(&w->doc, (uint64_t)now)) {
        pcw_set(r, PCW_PASSED,
                "the ed25519 signature verifies against the document's "
                "master_pubkey and the document is unexpired at now=%lld",
                (long long)now);
        return;
    }
    /* Disambiguate the way zcode.release.verify already does: expiry is a
     * clock verdict, a bad signature is a forgery verdict. */
    if ((uint64_t)now >= w->doc.expiry)
        pcw_set(r, PCW_FAILED,
                "the document is expired: expiry=%llu, now=%lld — ask the "
                "publisher for a re-signed document with a higher seq",
                (unsigned long long)w->doc.expiry, (long long)now);
    else
        pcw_set(r, PCW_FAILED,
                "the ed25519 signature does not verify against the "
                "document's own master_pubkey — the document was tampered "
                "with or corrupted");
}

/* ── rung 7: identity anchor ───────────────────────────────────────── */

/* The read-only open itself is zcl_native_node_db_open_readonly
 * (command/native_command.h): SQLITE_OPEN_READONLY + PRAGMA query_only +
 * a bounded busy timeout, so pointing it at a RUNNING node's datadir
 * cannot write and a locked WAL gives up rather than parking a cursor on
 * the shared connection. This wrapper only turns the status into rung 7's
 * `why` sentence, and it says WHICH failure it was — "no node.db here" and
 * "node.db is there and I could not read it" are different facts, and
 * neither may be reported as a rung-7 verdict. */
static bool pcw_open_identity_db(const char *datadir, sqlite3 **db_out,
                                 struct node_db *ndb_out, char *why,
                                 size_t why_size)
{
    enum zcl_node_db_ro_status st = zcl_native_node_db_open_readonly(
        datadir, db_out, ndb_out, NULL, 0);
    switch (st) {
    case ZCL_NODE_DB_RO_OK:
        return true;
    case ZCL_NODE_DB_RO_NO_DATADIR:
    case ZCL_NODE_DB_RO_PATH_TOO_LONG:
        (void)snprintf(why, why_size,
                       "the `datadir` value is empty or too long");
        return false;
    case ZCL_NODE_DB_RO_ABSENT:
        (void)snprintf(why, why_size,
                       "there is no node.db under `datadir`, so there was "
                       "nothing to read here: this rung needs the database "
                       "a node builds while it syncs. Check the path, or "
                       "start the node once so it creates node.db");
        return false;
    case ZCL_NODE_DB_RO_UNRECOVERED_LOG:
        (void)snprintf(why, why_size,
                       "node.db under `datadir` has a node.db-wal with no "
                       "node.db-shm beside it, so it was not read: reading "
                       "the log would create a file in your datadir. Copy "
                       "node.db-shm alongside, or let the owning node "
                       "recover the log once");
        return false;
    case ZCL_NODE_DB_RO_UNREADABLE:
    default:
        (void)snprintf(why, why_size,
                       "node.db exists under `datadir` but could not be "
                       "opened read-only, so this rung read nothing. Check "
                       "that it is an intact SQLite database you can read; "
                       "this says nothing about whether the key is anchored");
        return false;
    }
}

/* The anchor row's facts, published before the verdict so that a failing
 * rung shows the height, txid and status it read. */
static void pcw_rung7_show_anchor(struct pcw_rung *r,
                                  const struct zid_identity *row)
{
    pcw_field_int(r, "anchor_height", (int64_t)row->anchor_height);
    pcw_field_hash(r, "anchor_txid", row->anchor_txid, 32);
    pcw_field_str(r, "anchor_status", row->status);
    pcw_field_str(r, "anchor_source", row->source);
    if (row->name[0])
        pcw_field_str(r, "anchor_name", row->name);
    if (row->owner_address[0])
        pcw_field_str(r, "anchor_owner_address", row->owner_address);
    if (row->has_successor)
        pcw_field_hash(r, "successor", row->successor_pubkey, 32);
}

/* Rung 7 is the ONE rung that cannot be answered from caller-supplied
 * evidence: "is this key anchored on-chain, and is it still active" is a
 * question only a folded chain can answer, and a document cannot carry
 * its own answer to it — a self-asserted anchor is worth nothing.
 *
 * So it is EXPLICITLY opt-in on `datadir` supplied as an input key (a
 * `--datadir=<dir>` typed on THIS command line arrives as that key; the
 * CLI-bound default does not, unlike zcode.release.verify), because
 * node-freeness is this command's headline property and a chain read must
 * be something the caller asked for. With no `datadir` the rung stays
 * not_checked and says exactly what to pass.
 *
 * NEVER infer this rung from rungs 1-6: a valid signature proves the
 * document came from that key, not that the key is anchored on-chain or
 * still active. `w->have_doc` alone gates it, so a document whose
 * signature FAILED at rung 6 still gets an independent rung 7 verdict —
 * `verified_prefix` is what refuses to carry a later pass over an earlier
 * break, not this function.
 *
 * The verdict follows the rung's own contract, "the signing key itself is
 * registered on-chain and has not been revoked or superseded":
 *   active  -> passed;
 *   rotated -> FAILED, naming the successor. This is deliberately STRICTER
 *              than `zcode release verify --anchored`, which downgrades
 *              rotation to a note: that command answers "is this document
 *              genuine", which a rotated key still satisfies, while this
 *              rung answers "is this key the current one", which it does
 *              not. Both facts stay available — rung 6 is the authorship
 *              verdict and is untouched by this.
 *   revoked -> FAILED;
 *   absent  -> FAILED, and the detail says the answer is scoped to what
 *              THIS datadir has folded, so a behind node reads as an
 *              honest "I have no anchor for this key" rather than a
 *              proven "no anchor exists". */
static void pcw_rung7_identity_anchor(struct pcw_walk *w,
                                      const struct json_value *input)
{
    struct pcw_rung *r = &w->rung[6];

    if (!w->have_doc) {
        pcw_set(r, PCW_NOT_CHECKED,
                "no document decoded, so there is no master_pubkey to "
                "resolve against the chain");
        return;
    }
    pcw_field_hash(r, "master_pubkey", w->doc.master_pubkey, 32);

    const char *datadir = pcw_input_str(input, "datadir");
    if (!datadir) {
        pcw_set(r, PCW_NOT_CHECKED,
                "no `datadir` supplied. This rung needs the database of a "
                "node that has synced: add \"datadir\":\"<dir>\" to --input "
                "JSON and this walk reads it to say "
                "whether the key is anchored and still active");
        return;
    }

    sqlite3 *db = NULL;
    struct node_db ndb;
    char why[PCW_DETAIL_MAX];
    if (!pcw_open_identity_db(datadir, &db, &ndb, why, sizeof(why))) {
        pcw_set(r, PCW_NOT_CHECKED, "%s", why);
        return;
    }
    w->used_db = true;

    struct zid_identity row;
    bool found = db_zid_identity_find(&ndb, w->doc.master_pubkey, &row);
    sqlite3_close(db);

    if (!found) {
        pcw_set(r, PCW_FAILED,
                "this master key has no anchor row in the database of the "
                "node at `datadir`, so for now you would be trusting the "
                "key on the publisher's word alone (a node behind the "
                "anchor height reads the same way)");
        return;
    }

    pcw_rung7_show_anchor(r, &row);

    if (strcmp(row.status, ZID_IDENTITY_STATUS_REVOKED) == 0) {
        pcw_set(r, PCW_FAILED,
                "the publisher REVOKED this master key on-chain (height "
                "%lld) — a revoked key has no successor and nothing it "
                "signed is current",
                (long long)row.updated_height);
        return;
    }
    if (strcmp(row.status, ZID_IDENTITY_STATUS_ROTATED) == 0) {
        pcw_set(r, PCW_FAILED,
                "this master key was ROTATED on-chain (height %lld) — it is "
                "anchored but superseded, so it is no longer the active "
                "key; `successor` is the key the publisher signs with now "
                "(rung 6 still stands: the document is genuine)",
                (long long)row.updated_height);
        return;
    }
    if (strcmp(row.status, ZID_IDENTITY_STATUS_ACTIVE) != 0) {
        pcw_set(r, PCW_FAILED,
                "the anchor row carries an unknown status '%s' — this "
                "verifier only treats '%s' as active and refuses to guess",
                row.status, ZID_IDENTITY_STATUS_ACTIVE);
        return;
    }
    pcw_set(r, PCW_PASSED,
            "the master key is anchored on-chain at height %lld and is "
            "still active (source %s%s%s)",
            (long long)row.anchor_height, row.source,
            row.name[0] ? ", name " : "", row.name[0] ? row.name : "");
}

/* ── document intake ───────────────────────────────────────────────── */

static bool pcw_snapshot_same(const struct platform_positioned_file_snapshot *a,
                              const struct platform_positioned_file_snapshot *b)
{
    return a->size == b->size && a->volume == b->volume &&
           a->file_low == b->file_low && a->file_high == b->file_high &&
           a->modified_seconds == b->modified_seconds &&
           a->modified_nanoseconds == b->modified_nanoseconds &&
           a->changed_seconds == b->changed_seconds &&
           a->changed_nanoseconds == b->changed_nanoseconds;
}

/* `text`'s first `n` bytes with trailing whitespace removed: the length
 * that remains. */
static int64_t pcw_trim_trailing_ws(char *text, int64_t n)
{
    while (n > 0 && (text[n - 1] == '\n' || text[n - 1] == '\r' ||
                     text[n - 1] == ' ' || text[n - 1] == '\t'))
        n--;
    return n;
}

/* Read `doc_file` into `file_hex` (capacity `cap`), trimming trailing
 * whitespace and NUL-terminating. Fills why/why_size and returns false on
 * any failure. */
static bool pcw_read_doc_file(const char *doc_file, char *file_hex, size_t cap,
                              char *why, size_t why_size)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot snapshot;
    platform_positioned_file_init(&file);
    bool opened = platform_positioned_file_open(&file, doc_file) &&
                  platform_positioned_file_snapshot(&file, &snapshot);
    if (!opened) {
        (void)snprintf(why, why_size, "cannot open the `doc_file` path: %s",
                       strerror(errno));
        return false;
    }
    if (snapshot.size == 0 || snapshot.size >= cap) {
        platform_positioned_file_close(&file);
        (void)snprintf(why, why_size,
                       "`doc_file` is %s: it should hold one zid document "
                       "of at most %d bytes, as hex",
                       snapshot.size == 0 ? "empty" : "too large",
                       (int)ZID_DOC_MAX);
        return false;
    }
    int64_t n = platform_positioned_file_read(
        &file, file_hex, (size_t)snapshot.size, 0);
    struct platform_positioned_file_snapshot after;
    bool stable = platform_positioned_file_snapshot(&file, &after) &&
        pcw_snapshot_same(&snapshot, &after);
    platform_positioned_file_close(&file);
    if (!stable || (n >= 0 && (uint64_t)n != snapshot.size)) n = -1;
    if (n <= 0) {
        (void)snprintf(why, why_size,
                       "`doc_file` could not be read in full, or it changed "
                       "while being read; let it settle and try again");
        return false;
    }
    n = pcw_trim_trailing_ws(file_hex, n);
    file_hex[n] = '\0';
    return true;
}

/* Resolve the document hex from `doc`, or by reading `doc_file` into
 * `file_hex`. Returns NULL after filling why/why_size on failure. */
static const char *pcw_doc_hex_source(const struct json_value *input,
                                      char *file_hex, char *why,
                                      size_t why_size)
{
    const char *doc_hex = pcw_input_str(input, "doc");
    const char *doc_file = pcw_input_str(input, "doc_file");
    if (doc_hex)
        return doc_hex;
    if (!doc_file) {
        (void)snprintf(why, why_size,
                       "no document to walk. Give one as `doc` (hex, e.g. "
                       "from `zcode release sign`) or `doc_file` (a saved "
                       ".zid path), in --input or as --doc=<hex> / "
                       "--doc_file=<path>");
        return NULL;
    }
    return pcw_read_doc_file(doc_file, file_hex, ZID_DOC_MAX * 2 + 2, why,
                             why_size)
               ? file_hex
               : NULL;
}

/* Load the document wire bytes from `doc` hex or `doc_file`. Fills
 * why/why_size on any failure and returns false. */
static bool pcw_load_doc(const struct json_value *input, struct pcw_walk *w,
                         char *why, size_t why_size)
{
    char file_hex[ZID_DOC_MAX * 2 + 2];
    const char *doc_hex = pcw_doc_hex_source(input, file_hex, why, why_size);
    if (!doc_hex)
        return false;

    size_t len = pcw_unhex(doc_hex, w->doc_wire, sizeof(w->doc_wire));
    if (len == 0) {
        (void)snprintf(why, why_size,
                       "the document must be valid hex (hex digits only, an "
                       "even count of them), at most %d bytes",
                       (int)ZID_DOC_MAX);
        return false;
    }
    if (!zid_doc_decode(&w->doc, w->doc_wire, len)) {
        (void)snprintf(why, why_size,
                       "not a well-formed zid document (version byte or "
                       "wire layout) — check the hex was not truncated");
        return false;
    }
    w->doc_wire_len = len;
    w->have_doc = true;
    return true;
}

/* ── report assembly ───────────────────────────────────────────────── */

struct pcw_tally {
    int passed, failed, skipped;
    int prefix;
    int first_break;
    int first_gap;
};

static void pcw_tally_rungs(const struct pcw_walk *w, struct pcw_tally *t)
{
    bool prefix_open = true;
    t->passed = 0;
    t->failed = 0;
    t->skipped = 0;
    t->prefix = 0;
    /* `first_break` names the first rung that actually FAILED — a rung
     * that was merely not checked is a gap, not a break, and calling it
     * one would blame the wrong link. `first_gap` is the first rung that
     * did not pass for any reason, which is exactly where the verified
     * prefix stops. */
    t->first_break = 0;
    t->first_gap = 0;
    for (int i = 0; i < PCW_RUNGS; i++) {
        switch (w->rung[i].result) {
        case PCW_PASSED:      t->passed++;  break;
        case PCW_FAILED:      t->failed++;  break;
        case PCW_NOT_CHECKED: t->skipped++; break;
        }
        if (w->rung[i].result == PCW_FAILED && t->first_break == 0)
            t->first_break = w->rung[i].n;
        if (prefix_open) {
            if (w->rung[i].result == PCW_PASSED) {
                t->prefix++;
            } else {
                prefix_open = false;
                t->first_gap = w->rung[i].n;
            }
        }
    }
}

static void pcw_format_verdict(const struct pcw_walk *w,
                               const struct pcw_tally *t, char *verdict,
                               size_t verdict_size)
{
    if (t->failed > 0)
        (void)snprintf(verdict, verdict_size,
                       "BROKEN — rung %d (%s) failed; %d passed, %d failed, "
                       "%d not checked",
                       t->first_break, w->rung[t->first_break - 1].id,
                       t->passed, t->failed, t->skipped);
    else if (t->passed == PCW_RUNGS)
        (void)snprintf(verdict, verdict_size,
                       "COMPLETE — all %d rungs passed: this record is bound "
                       "to proof-of-work and signed by a key anchored and "
                       "active on-chain",
                       PCW_RUNGS);
    else
        (void)snprintf(verdict, verdict_size,
                       "INCOMPLETE — %d/%d rungs passed, %d not checked "
                       "(nothing failed)",
                       t->passed, PCW_RUNGS, t->skipped);
}

static void pcw_emit_break_gap(const struct pcw_walk *w,
                               const struct pcw_tally *t,
                               struct json_value *data)
{
    if (t->first_break > 0) {
        (void)json_push_kv_int(data, "first_break", t->first_break);
        (void)json_push_kv_str(data, "first_break_id",
                               w->rung[t->first_break - 1].id);
    } else {
        struct json_value nul;
        json_init(&nul);
        json_set_null(&nul);
        (void)json_push_kv(data, "first_break", &nul);
        json_free(&nul);
    }
    if (t->first_gap > 0) {
        (void)json_push_kv_int(data, "first_gap", t->first_gap);
        (void)json_push_kv_str(data, "first_gap_id",
                               w->rung[t->first_gap - 1].id);
        (void)json_push_kv_str(data, "first_gap_detail",
                               w->rung[t->first_gap - 1].detail);
    }
}

static void pcw_emit_rung_entry(const struct pcw_rung *r,
                                struct json_value *report,
                                struct json_value *rungs)
{
    char line[PCW_DETAIL_MAX + 80];
    (void)snprintf(line, sizeof(line), "%s %d/%d %-15s %s",
                   pcw_result_tag(r->result), r->n, PCW_RUNGS, r->id,
                   r->detail);
    struct json_value lv;
    json_init(&lv);
    json_set_str(&lv, line);
    (void)json_push_back(report, &lv);
    json_free(&lv);

    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    (void)json_push_kv_int(&row, "n", r->n);
    (void)json_push_kv_str(&row, "id", r->id);
    (void)json_push_kv_str(&row, "title", r->title);
    (void)json_push_kv_str(&row, "result", pcw_result_name(r->result));
    (void)json_push_kv_str(&row, "detail", r->detail);
    /* `reason` exists ONLY on not_checked rows: a passing rung never
     * carries one, so the two can never be confused. */
    if (r->result == PCW_NOT_CHECKED)
        (void)json_push_kv_str(&row, "reason", r->detail);
    (void)json_push_kv_str(&row, "proves", r->proves);
    for (size_t k = 0; k < r->fields.num_children; k++)
        (void)json_push_kv(&row, r->fields.keys[k],
                           &r->fields.children[k]);
    (void)json_push_back(rungs, &row);
    json_free(&row);
}

/* Emit the human-readable label and meaning of the verified prefix. */
static void pcw_emit_prefix_label(const struct pcw_walk *w, int prefix,
                                  struct json_value *data)
{
    char plabel[128];
    if (prefix == 0)
        (void)snprintf(plabel, sizeof(plabel),
                       "none — rung 1 (%s) did not pass", w->rung[0].id);
    else
        (void)snprintf(plabel, sizeof(plabel), "rungs 1-%d (%s .. %s)",
                       prefix, w->rung[0].id, w->rung[prefix - 1].id);
    (void)json_push_kv_str(data, "verified_prefix_label", plabel);
    (void)json_push_kv_str(data, "verified_prefix_meaning",
                           "consecutive passing rungs from 1; a later rung "
                           "reports its own honest verdict but can never "
                           "lift this past an earlier break");
}

/* Emit the passed/failed/not_checked summary object. */
static void pcw_emit_summary(int passed, int failed, int skipped,
                             struct json_value *data)
{
    struct json_value summary;
    json_init(&summary);
    json_set_object(&summary);
    (void)json_push_kv_int(&summary, "passed", passed);
    (void)json_push_kv_int(&summary, "failed", failed);
    (void)json_push_kv_int(&summary, "not_checked", skipped);
    (void)json_push_kv(data, "summary", &summary);
    json_free(&summary);
}

/* Emit the per-rung report lines and rung rows. */
static void pcw_emit_report_rows(const struct pcw_walk *w,
                                 struct json_value *data)
{
    struct json_value report;
    json_init(&report);
    json_set_array(&report);
    struct json_value rungs;
    json_init(&rungs);
    json_set_array(&rungs);

    for (int i = 0; i < PCW_RUNGS; i++)
        pcw_emit_rung_entry(&w->rung[i], &report, &rungs);
    (void)json_push_kv(data, "report", &report);
    json_free(&report);
    (void)json_push_kv(data, "rungs", &rungs);
    json_free(&rungs);
}

static void pcw_emit(const struct pcw_walk *w, struct json_value *data)
{
    struct pcw_tally t;
    pcw_tally_rungs(w, &t);
    const int passed = t.passed, skipped = t.skipped;
    const int prefix = t.prefix;

    /* Honest, not constant: true exactly when no rung opened a database.
     * Only rung 7 ever can, and only when the caller passed `datadir`. */
    (void)json_push_kv_bool(data, "node_free", !w->used_db);
    (void)json_push_kv_bool(data, "chain_complete", passed == PCW_RUNGS);
    (void)json_push_kv_str(data, "chain_complete_reason",
                           passed == PCW_RUNGS
                               ? "every rung passed"
                               : "not every rung passed — `first_break` names "
                                 "the first rung that FAILED (null if none) "
                                 "and `first_gap` the first that was not "
                                 "checked; rung 7 (identity_anchor) needs a "
                                 "`datadir` to resolve the key's on-chain "
                                 "anchor, so a node-free walk stops at 6");

    char verdict[192];
    pcw_format_verdict(w, &t, verdict, sizeof(verdict));
    (void)json_push_kv_str(data, "verdict", verdict);

    (void)json_push_kv_int(data, "verified_prefix", prefix);
    pcw_emit_prefix_label(w, prefix, data);

    pcw_emit_break_gap(w, &t, data);

    pcw_emit_summary(passed, t.failed, skipped, data);

    pcw_emit_report_rows(w, data);
}

/* ── zcode.proof.walk ──────────────────────────────────────────────── */

void zcl_native_handle_proof_chain_walk(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;

    struct pcw_walk w;
    pcw_walk_init(&w);

    char why[256] = {0};
    if (!pcw_load_doc(request->input, &w, why, sizeof(why))) {
        /* The ONLY failure path: with no document there is no chain to
         * walk and therefore no report to lose to the envelope's
         * data-drop-on-error rule. */
        pcw_walk_free(&w);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "NO_DOCUMENT",
                               "normalize", false, false, why,
                               "zcode.proof.walk");
        return;
    }

    int64_t now = platform_time_wall_unix();
    const struct json_value *nv = json_get(request->input, "now");
    if (nv && nv->type == JSON_INT)
        now = json_get_int(nv);

    pcw_rung1_header_pow(&w, request->input);
    pcw_rung2_tx_inclusion(&w, request->input);
    pcw_rung3_anchor_decode(&w);
    pcw_rung4_domain_root(&w, request->input);
    pcw_rung5_record_proof(&w, request->input);
    pcw_rung6_signature(&w, now);
    pcw_rung7_identity_anchor(&w, request->input);

    pcw_emit(&w, &reply->data);
    pcw_walk_free(&w);

    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
}
