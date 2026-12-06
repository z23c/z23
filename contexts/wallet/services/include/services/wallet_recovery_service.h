/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Wallet Recovery Service — rebuild a wallet from its recovery phrase alone.
 *
 * What it is for
 * --------------
 * The disaster this answers is the total one: the machine is gone, the
 * backup file is gone with it, and all the user has is the twelve words
 * they wrote on paper when the wallet was created. Those words determine
 * the wallet's single 32-byte seed (mnemonic_to_wallet_seed), and that seed
 * determines every key the wallet ever mints — the transparent chain
 * through BIP32/BIP44 and the shielded chain through ZIP32. So the words
 * are enough, and this service is what turns them back into a datadir.
 *
 * It runs OFFLINE, in-process, against a datadir on disk. Asking the user
 * to start a node first would ask them to boot the very wallet they are
 * trying to put back.
 *
 * The three things it refuses to do
 * ---------------------------------
 * 1. Touch a datadir a node is holding — the same <datadir>/zclassic23.pid
 *    single-writer proof wallet_restore_datadir_free() applies.
 * 2. Recover into a datadir that already holds a wallet. Keys already there
 *    were minted from some other seed; installing a second seed over them
 *    would leave a wallet whose keys half descend from the phrase and half
 *    do not, and whose owner has no way to tell which. Recover into an
 *    empty datadir.
 * 3. Store, log, echo or return the phrase. The report carries only public
 *    addresses. The phrase is cleansed out of every buffer this service
 *    touches before it returns.
 *
 * What comes back, and what does not
 * ----------------------------------
 * The keys come back — the same addresses, the same spending authority.
 * The HISTORY does not: balances, transactions and shielded note witnesses
 * are chain state, and the node rebuilds them by scanning the chain after
 * the wallet is in place. next_steps in the command output names that.
 */

#ifndef ZCL_SERVICES_WALLET_RECOVERY_SERVICE_H
#define ZCL_SERVICES_WALLET_RECOVERY_SERVICE_H

#include "util/result.h"
#include "wallet/wallet_sqlite.h"   /* enum wallet_seed_state */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct node_db;

struct wallet_recovery_request {
    const char *phrase;    /* BIP39 recovery phrase; required. Never stored. */
    const char *datadir;   /* target datadir; required */
    bool        dry_run;   /* derive and report, write nothing */
    /* Wallet creation (wallet_create_service) drives this same writer. */
    const char *passphrase;     /* at-rest passphrase; NULL = environment policy */
    bool        shielded_only;  /* mint no transparent key */
    /* A phrase made now: store a birthday no higher than the highest of the
     * datadir's connected tip, the shipped anchor and its best header, never
     * a height a peer only claims (wallet_recovery_service.c). With no floor
     * above genesis nothing is stored and the first scan starts at genesis. */
    bool        record_birthday;
    /* A restore of a phrase made just now: the birthday its create reply
     * named. height is the birthday, hash the block WALLET_BIRTHDAY_MARGIN
     * below it. Honoured only when this datadir holds that block; otherwise
     * the wallet is marked unread from height 0. */
    bool        has_birthday;
    int64_t     birthday_height;
    uint8_t     birthday_hash[32];
    /* Only for a phrase generated after the running release was built. The
     * birthday uses its shipped mainnet anchor, never
     * mutable chain data, so retries remain safe after payments arrive. With
     * no usable anchor the wallet reads from genesis. Old phrases must use an
     * ordinary restore. Refused with -71 when has_birthday is also set. */
    bool        birthday_at_local_tip;
};

/* Why a rebuild did not ask this datadir's chain which addresses were used.
 * Meaningful only when chain_history_consulted is false. */
enum wallet_recovery_history_skip {
    WALLET_RECOVERY_HISTORY_NO_CHAIN = 0, /* no address history here to ask */
    WALLET_RECOVERY_HISTORY_NEW_PHRASE,   /* record_birthday: a phrase made
                                           * just now, none below the tip */
    WALLET_RECOVERY_HISTORY_SHIELDED_ONLY /* no transparent key to look up */
};

enum wallet_phrase_coverage {
    WALLET_PHRASE_COVERAGE_UNKNOWN,
    WALLET_PHRASE_COVERAGE_COMPLETE,
    WALLET_PHRASE_COVERAGE_INCOMPLETE,
};

struct wallet_recovery_report {
    char    datadir[1024];
    char    target_db[1024];
    bool    dry_run;
    bool    datadir_created;      /* the directory did not exist */
    bool    target_created;       /* node.db did not exist */
    bool    phrase_valid;
    int     word_count;
    int64_t keys_before;          /* wallet_keys rows in the target */
    int64_t keys_after;
    bool    seed_present_before;  /* target already had a wallet_seed row */
    /* WHICH kind of seed row, so "there is none" is never confused with "I
     * could not decrypt it". seed_present_before is the ROW question and is
     * true for LOCKED and MALFORMED too — those must block a write exactly
     * as a readable seed does. */
    enum wallet_seed_state seed_state_before;
    bool    seed_installed;       /* restore: seed installed; status: complete coverage */
    enum wallet_phrase_coverage phrase_coverage; /* status: verified coverage */
    bool    creation_replayed;    /* successful no-write creation receipt verification */
    bool    creation_write_attempted; /* writable-open attempted; mutation possible */
    /* PUBLIC addresses the phrase reproduces — safe to print, and the one
     * thing a user can check against what they remember. */
    char    first_address[128];
    char    first_shielded_address[160];
    char    persisted_shielded_address[160];
    bool    persisted_address_unavailable;
    bool    inspect_persisted_address;
    int     keys_minted;

    /* ── Gap-limit scan (wallet_derive_gap_limited) ────────────────
     * How far the rebuild actually reached, so the caller can tell the
     * user what was and was not recovered instead of implying "all of it".
     * transparent_scan_truncated means the per-chain ceiling stopped the
     * scan with history still showing — addresses past it are NOT back. */
    uint32_t receiving_keys;        /* external chain indices 0..n-1 */
    uint32_t change_keys;           /* internal chain indices 0..n-1 */
    uint32_t receiving_keys_used;   /* of those, seen on the local chain */
    uint32_t change_keys_used;
    uint32_t shielded_children;     /* ZIP32 children 0..n-1 */
    bool     chain_history_consulted; /* the scan asked this datadir's chain */
    enum wallet_recovery_history_skip history_skip; /* why it did not */
    bool     transparent_scan_truncated;
    bool     birthday_recorded;
    bool     encrypted_at_rest;     /* a committed run wrapped the keys; on a
                                     * dry run, what a commit would do */
    bool     commit_refused_at_rest; /* dry run only: a commit would refuse
                                      * (WALLET_AT_REST_UNDECIDED) */
    int64_t  birthday_height;       /* valid when birthday_recorded */
    uint8_t  birthday_hash[32];     /* floor block hash, when birthday_recorded */
    bool     birthday_rejected;     /* a birthday was supplied and not honoured */
    /* The chain this datadir was seeded from holds no connected block below
     * seed_floor_height, so coins received below it cannot be read here.
     * history_below_seed_hidden is true when the wallet has no verified
     * birthday and the datadir is seeded: the phrase may be older than the
     * seed. */
    int32_t  seed_floor_height;     /* 0 when the datadir is not seeded */
    bool     history_below_seed_hidden;
    int64_t  sapling_keys_before;   /* wallet_sapling_keys rows in the target */
    int64_t  notes_before;          /* wallet_sapling_notes rows in the target */
};

/* Recover a wallet from `req->phrase` into `req->datadir`.
 *
 * A dry run writes NOTHING — not the datadir, not node.db, not a scratch
 * file. It derives the addresses, reads the target through a READ-ONLY
 * handle if one already exists, and reports every refusal it would hit, so
 * the plan a caller shows is exactly what the commit will do and the
 * sentence "nothing has been written yet" is true when it is printed. (It
 * was not: the plan path used to mkdir the datadir and leave an 864 KB
 * node.db behind while saying so.)
 *
 * A committed run rebuilds the keys with the BIP44 gap-limit scan —
 * wallet_derive_gap_limited(), using this datadir's own chain as the "has
 * this address been used" oracle where one exists — and flushes them
 * through the wallet's single writer. A phrase made just now
 * (record_birthday, which birthday_at_local_tip implies) has no history to
 * find and a shielded-only rebuild has no transparent key to look up, so
 * neither reads the chain: the transparent side is the standard floor,
 * chain_history_consulted is false and history_skip names which of the two
 * it was, on a plan as on a commit. It does NOT mint a fixed keypool:
 * a created wallet hands out index 100 first, so a fixed 100 keys rebuilt
 * every address the user never saw and none of the one they published.
 *
 * Both paths inspect an existing target through a READ-ONLY handle and
 * refuse on anything but a clean open — never node_db_open(), whose failed
 * quick_check renames the operator's node.db aside to node.db.corrupt-<ts>
 * and installs an empty one. A write handle is opened only after the target
 * is proven readable AND wallet-free.
 *
 * An existing node.db is read in full at most once per run: the read-only
 * PRAGMA quick_check, which a committed run skips when the node's last clean
 * shutdown bound this exact file (boot_shutdown_marker_peek_verified_clean).
 * The write handle on an existing target is a runtime open, which neither
 * repeats the check nor renames anything aside.
 *
 * A committed run also obeys the SAME at-rest policy boot obeys
 * (wallet_at_rest_creation_policy): no plaintext keys on disk without
 * ZCL_WALLET_PASSPHRASE or an explicit ZCL_ALLOW_PLAINTEXT_WALLET opt-in,
 * and node.db/-wal/-shm are tightened to 0600.
 *
 * A committed run holds <datadir>/wallet-recovery.lock exclusively across
 * the whole check-then-write, so two concurrent recoveries cannot both pass
 * the "already holds a wallet" check and both write.
 *
 * Fills `out` on every path, including failures, so a refusal is still
 * informative. Returns ZCL_OK on success; on refusal the code is
 *   -60 invalid or missing phrase        -64 key derivation failed
 *   -61 datadir held (a running node,    -65 flush failed
 *       or another recovery writing it)  -66 target node.db unreadable
 *   -62 datadir already holds a wallet       or damaged — NOT touched
 *   -63 cannot open the target db        -67 at-rest policy refuses
 *   -68 passphrase shorter than the minimum
 *   -70 this process already serves a wallet (a commit refuses; a plan answers)
 *   -71 birthday and birthday_at_local_tip were both given
 */
/* Creation-only entry: generates fresh entropy internally, ignores supplied
 * phrase and birthday flags, and returns the new phrase to its caller. The
 * caller must cleanse that buffer; ordinary recovery never returns a phrase. */
struct zcl_result wallet_creation_preflight(const char *datadir);
struct zcl_result wallet_creation_prepare(const char *datadir, char *phrase, size_t phrase_cap, uint8_t nonce[32]);
struct zcl_result wallet_creation_cancel(const char *datadir, const uint8_t nonce[32]);
struct zcl_result wallet_creation_commit(const char *datadir, const char *words,
    const uint8_t nonce[32], const char *passphrase, struct wallet_recovery_report *out);

struct zcl_result wallet_recovery_create_fresh(const struct wallet_recovery_request *req, struct wallet_recovery_report *out, char *phrase, size_t cap);

struct zcl_result wallet_recovery_run(const struct wallet_recovery_request *req,
                                      struct wallet_recovery_report *out);

/* ZCL_OK, or -70 when boot has marked this process as serving a wallet. A
 * commit-mode create or restore calls it before it reads or writes anything. */
struct zcl_result wallet_recovery_refuse_live_process(void);

#ifdef ZCL_TESTING
void wallet_recovery_test_history_hook(void (*hook)(sqlite3 *, bool, void *), void *ctx);
struct zcl_result wallet_recovery_test_ensure_datadir(
    const char *datadir, struct wallet_recovery_report *out);
#endif

/* ── status: a strictly READ-ONLY question, in two halves ───────────
 *
 * `core.wallet.recovery.status` is declared a READ leaf, and its `datadir`
 * defaults to the operator's LIVE one when the caller names none. So the
 * answer has to come out of node.db without the file being able to change:
 * the caller opens the database READ-ONLY itself
 * (zcl_native_node_db_open_readonly, tools/command/native_node_db_ro.c —
 * SQLITE_OPEN_READONLY + PRAGMA query_only=ON, no CREATE, no migrate, no
 * quarantine) and hands the handle in. This service no longer opens
 * anything, which is what keeps the boot ceremony — and its
 * node.db.corrupt-<ts> rename — off a read path for good.
 *
 * Splitting the call in two is not decoration: the preflight has to run
 * BEFORE anything opens the datadir, and the open belongs to the caller. */

/* Half one — refuse before the datadir is opened at all. Resets `out` and
 * fills its datadir/target_db paths, then proves no node holds the datadir
 * (-61 if one does). Kept even though the read is now read-only: a node
 * mid-migration is rewriting the very wallet tables this answer is read
 * out of, and "your wallet cannot be rebuilt from words" is not a sentence
 * to derive from a half-written schema. */
struct zcl_result wallet_recovery_status_preflight(
    const char *datadir, struct wallet_recovery_report *out);

/* Half two — answer from an ALREADY-OPEN, read-only node.db. `ndb` must be
 * open; this call writes nothing to it and does not close it.
 *
 * This is the honest answer to "can I restore this wallet from words?" — a
 * wallet created before recovery phrases has independently random
 * transparent keys and the answer is no, use a file backup.
 *
 * Fills `out`; `phrase_valid` is unused here.
 * `seed_installed` reports whether the wallet's keys descend from its seed,
 * i.e. whether a recovery phrase would bring them back.
 *
 * `seed_state_before` is the part a caller must not flatten. An encrypted
 * wallet whose seed cannot be decrypted here comes back WALLET_SEED_LOCKED
 * with seed_installed=false — that is "unlock it and ask again", NOT "this
 * wallet has no recovery phrase", and the two get different answers.
 *
 * Codes: -63 no usable handle / unreadable wallet tables. */
struct zcl_result wallet_recovery_status(const char *datadir,
                                         struct node_db *ndb,
                                         struct wallet_recovery_report *out);


/* Boot's brand-new wallet only (boot_wallet_create_new, after its keys are
 * flushed): store a birthday at the height this datadir proves, so the first
 * scan has no earlier block to read. Keys drawn now cannot have been paid in a
 * block that already exists. The floor is the highest of the connected tip,
 * the best header and every checkpoint compiled into this binary (sha3 UTXO
 * checkpoint, ROM keystone, baked ROM rungs), each less the margin, as in
 * wallet_recovery_run's record_birthday. Never replaces a stored birthday.
 * Returns false and stores nothing when no floor above genesis is known, when
 * a birthday is already stored, or when the write fails; *birthday_out (if
 * non-NULL) is the stored birthday or 0. Never call it for a restored,
 * imported or loaded wallet. */
bool wallet_recovery_record_fresh_birthday(const char *datadir,
                                           struct node_db *ndb,
                                           int64_t *birthday_out);

#endif /* ZCL_SERVICES_WALLET_RECOVERY_SERVICE_H */
