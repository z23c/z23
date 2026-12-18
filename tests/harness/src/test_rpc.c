/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "test/test_core.h"
#include "keys/key.h"
#include "storage/dbwrapper.h"
#include "core/core_io.h"
#include "rpc/async_rpc_queue.h"
#include "validation/main_state.h"
#include "controllers/diagnostics_controller.h"
#include "controllers/diagnostics_internal.h"
#include "controllers/rpc_client.h"
#include "platform/clock.h"
#include "rpc/client.h"
#include "rpc/httpserver.h"
#include "rpc/legacy_rpc_client.h"
#include "services/legacy_balance_observer.h"
#include "util/ere_match.h"
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include "platform/socket_compat.h"
#include <unistd.h>
#include "test/test_rpc_priv.h"
#include "rpc/async_rpc_operation.h"

#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>

/* async_op cancel vs worker start. Each round a parked worker runs
 * async_op_default_main while this thread cancels the same READY op.
 * Exactly one may win: an op that reads CANCELLED once cancel returns must
 * stay CANCELLED and never produce a result. With a check-then-store
 * transition, cancel could overwrite EXECUTING (the work then finishes
 * SUCCESS) or the worker could overwrite CANCELLED with EXECUTING. */
#define RPC_CANCEL_RACE_ROUNDS 20000

struct rpc_cancel_race {
    struct async_rpc_operation op;
    _Atomic int go;
    _Atomic int done;
    _Atomic bool quit;
};

static void *rpc_cancel_race_worker(void *arg)
{
    struct rpc_cancel_race *r = arg;
    for (int seen = 0;;) {
        int go;
        while ((go = atomic_load(&r->go)) == seen) {
            if (atomic_load(&r->quit)) return NULL;
            sched_yield();
        }
        seen = go;
        async_op_default_main(&r->op);
        atomic_store(&r->done, go);
    }
}

/* One race round; true when the cancel/start outcome is consistent. */
static bool rpc_cancel_race_round(struct rpc_cancel_race *r, int round)
{
    async_op_init(&r->op);
    atomic_store(&r->go, round);
    async_op_cancel(&r->op);
    enum async_op_status after_cancel = async_op_get_state(&r->op);
    while (atomic_load(&r->done) != round) sched_yield();
    enum async_op_status final = async_op_get_state(&r->op);
    bool ok = final == ASYNC_OP_CANCELLED || final == ASYNC_OP_SUCCESS;
    if (after_cancel == ASYNC_OP_CANCELLED)
        ok = ok && final == ASYNC_OP_CANCELLED;
    if (final == ASYNC_OP_CANCELLED)
        ok = ok && r->op.result.type == JSON_NULL;
    async_op_free(&r->op);
    return ok;
}

static int check_rpc_async_op_cancel_start_race(void)
{
    int failures = 0;
    printf("async_op cancel/start race has one winner... ");
    static struct rpc_cancel_race r;
    memset(&r, 0, sizeof(r));
    pthread_t worker;
    if (pthread_create(&worker, NULL, rpc_cancel_race_worker, &r) != 0) {
        printf("FAIL (worker thread)\n");
        return 1;
    }
    int bad = 0;
    for (int round = 1; round <= RPC_CANCEL_RACE_ROUNDS; round++)
        if (!rpc_cancel_race_round(&r, round)) bad++;
    atomic_store(&r.quit, true);
    pthread_join(worker, NULL);
    if (bad == 0) printf("OK\n");
    else { printf("FAIL (%d inconsistent rounds)\n", bad); failures++; }
    return failures;
}

/* Every on-disk and on-network resource this group touches must be unique to
 * this process. Two copies of the suite run concurrently (and each worktree
 * runs its own), so a fixed /tmp path or a fixed port is a cross-run
 * collision: a LevelDB LOCK held by the other run, or an EADDRINUSE from its
 * listener, fails a test that has nothing wrong with it. */
int test_rpc(void) {
    int failures = 0;
    failures += check_rpc_legacy_balance_observer_parse();
    failures += check_rpc_legacy_balance_observer_timeout();
    failures += check_rpc_json_null_bool_int_str();
    failures += check_rpc_json_object_write();
    failures += check_rpc_json_array_write();
    failures += check_rpc_json_read_object();
    failures += check_rpc_json_read_array();
    failures += check_rpc_json_roundtrip();
    failures += check_rpc_json_rpc_request_and_error();
    failures += check_rpc_diagnostics_registry_catalog();
    failures += check_rpc_dumpstate_unknown_subsystem();
    failures += check_rpc_dumpstate_help();
    failures += check_rpc_dumpstate_block_intake();
    failures += check_rpc_dumpstate_block_index();
    failures += check_rpc_legacy_rpc_parse_results();
    failures += check_rpc_legacy_rpc_timeout_table_warmup();
    failures += check_rpc_getnodelog_since_secs();
    failures += check_rpc_getnodelog_level_filter();
    failures += check_rpc_ere_matcher();
    failures += check_rpc_getnodelog_regex();
    failures += check_rpc_value_from_amount();
    failures += check_rpc_dbwrapper_open_write_read();
    failures += check_rpc_dbwrapper_batch_and_iterator();
#if defined(ZCL_TESTING)
    failures += check_rpc_dbwrapper_deobf_growth_guard();
#endif
    failures += check_rpc_convert_values();
    failures += check_rpc_convert_values_msg_send_inbox();
    failures += check_rpc_convert_msg_send_non_numeric();
    failures += check_rpc_cli_print_json_result();
    failures += check_rpc_ecc_init_sanity_check();
    failures += check_rpc_parse_script();
    failures += check_rpc_script_to_asm_str();
    failures += check_rpc_decode_hex_tx_and_parse_hash();
    failures += check_rpc_tx_to_json();
    failures += check_rpc_async_op_init_state();
    failures += check_rpc_async_op_execute_result();
    failures += check_rpc_async_op_cancel_start_race();
    failures += check_rpc_async_op_error();
    failures += check_rpc_async_op_status_json();
    failures += check_rpc_async_queue();
    failures += check_rpc_http_tls_inactive();
    failures += check_rpc_tls_start_self_signed();
    failures += check_rpc_tls_worker_handshake();
    failures += check_rpc_tls_without_env_and_port_oracle();
    failures += check_rpc_node_client_rejects_oversized_request();
    failures += check_rpc_node_client_sends_max_sized_request();
    return failures;
}
