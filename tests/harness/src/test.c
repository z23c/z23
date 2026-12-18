/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Main test runner for ZClassic C23 test suite. */

#include "test/test_core.h"
#include "keys/key.h"
#include "chain/chainparams.h"
#include "devloop_reflex_runner.h"
#include "test/test_home_isolation.h"
#include <signal.h>

/* This ISA oracle is registered as its own proof group.  Keep its serial-runner
 * declaration local so adding the oracle does not invalidate every translation
 * unit that includes the shared test catalog. */
extern int test_sha512_isa_parity(void);
extern int test_bech32m(void);
extern int test_make_lint_gates_heavy_03(void);
#if defined(__linux__)
extern int test_make_lint_gates_heavy_04(void);
#endif
extern int test_chain_reorg_adoption(void);
extern int test_json_pointer(void);
extern int test_chain_reorg_projection_unwind(void);
extern int test_tar_header(void);
extern int test_build_node_tool_shared_objs(void);

/* Same default-datadir containment as test_parallel's child_run: this
 * sequential runner executes the very same groups in one process. */
static void test_zcl_isolate_home(void)
{
    char iso_root[] = "test-tmp/zcl-test-home-XXXXXX";
    if (mkdir("test-tmp", 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "test_zcl: cannot create test-tmp: %s\n",
                strerror(errno));
        exit(2);
    }
    if (!mkdtemp(iso_root)) {
        fprintf(stderr, "test_zcl: cannot create private root: %s\n",
                strerror(errno));
        exit(2);
    }
    zcl_test_isolate_or_exit("test_zcl", iso_root);
}

/* Required by process_block.c (normally in main.c) */
volatile sig_atomic_t g_shutdown_requested = 0;

/* The lint-gate self-tests are split across several parallel groups (see
 * tests/harness/src/test_make_lint_gates.c). test_make_lint_gates() alone is now
 * just the exclusive lane — two checks — so this serial runner would silently
 * cover 2 of ~116 if it kept calling it directly. Run the whole family. */
static int test_make_lint_gates_family(void)
{
    int failures = 0;
    failures += test_make_lint_gates();
    failures += test_make_lint_gates_realroot();
    failures += test_make_lint_gates_heavy_01();
    failures += test_make_lint_gates_heavy_02();
    failures += test_make_lint_gates_heavy_03();
#if defined(__linux__)
    failures += test_make_lint_gates_heavy_04();
#endif
    failures += test_make_lint_gates_shard_01();
    failures += test_make_lint_gates_shard_02();
    failures += test_make_lint_gates_shard_03();
    failures += test_make_lint_gates_shard_04();
    failures += test_make_lint_gates_shard_05();
    failures += test_make_lint_gates_shard_06();
    failures += test_make_lint_gates_shard_07();
    failures += test_make_lint_gates_shard_08();
    failures += test_make_lint_gates_partition();
    return failures;
}

extern int test_simnet_wire_peer_malformed_frame(void);
extern int test_simnet_wire_peer_bad_handshake(void);
extern int test_simnet_wire_garbage_after_verack(void);
extern int test_simnet_wire_peer_flood(void);
extern int test_simnet_wire_peer_slowloris(void);
extern int test_simnet_wire_mixed_scenario(void);
extern int test_simnet_wire_bandwidth_cap(void);
extern int test_simnet_wire_peer_replay(void);
extern int test_simnet_wire_peer_reorder(void);
extern int test_simnet_wire_peer_invalid_block(void);
extern int test_simnet_wire_peer_invalid_header(void);
extern int test_simnet_wire_partition_recovery(void);
extern int test_simnet_wire_partition_survivor(void);
extern int test_simnet_wire_eclipse(void);

/* simnet_wire per-scenario argv dispatch table: name -> test function. */
static const struct simnet_wire_case {
    const char *name;
    int (*fn)(void);
} simnet_wire_cases[] = {
    { "simnet_wire_peer_malformed_frame", test_simnet_wire_peer_malformed_frame },
    { "simnet_wire_peer_bad_handshake", test_simnet_wire_peer_bad_handshake },
    { "simnet_wire_garbage_after_verack", test_simnet_wire_garbage_after_verack },
    { "simnet_wire_peer_flood", test_simnet_wire_peer_flood },
    { "simnet_wire_peer_slowloris", test_simnet_wire_peer_slowloris },
    { "simnet_wire_mixed_scenario", test_simnet_wire_mixed_scenario },
    { "simnet_wire_bandwidth_cap", test_simnet_wire_bandwidth_cap },
    { "simnet_wire_peer_replay", test_simnet_wire_peer_replay },
    { "simnet_wire_peer_reorder", test_simnet_wire_peer_reorder },
    { "simnet_wire_peer_invalid_block", test_simnet_wire_peer_invalid_block },
    { "simnet_wire_peer_invalid_header", test_simnet_wire_peer_invalid_header },
    { "simnet_wire_partition_recovery", test_simnet_wire_partition_recovery },
    { "simnet_wire_partition_survivor", test_simnet_wire_partition_survivor },
    { "simnet_wire_eclipse", test_simnet_wire_eclipse },
};

/* True when name is one of the per-scenario simnet_wire argv targets. */
static bool simnet_wire_suite_member(const char *name)
{
    for (size_t i = 0; i < sizeof simnet_wire_cases / sizeof simnet_wire_cases[0]; i++)
        if (strcmp(name, simnet_wire_cases[i].name) == 0)
            return true;
    return false;
}

/* Runs the simnet_wire argv subset when every argv entry targets it;
 * returns true when the subset ran. */
static bool run_simnet_wire_argv_suite(int argc, char **argv, int *failures)
{
    bool simnet_wire_args = true;
    bool saw_simnet_wire_group = false;
    for (int i = 1; i < argc; i++) {
        const char *name = argv[i];
        if (strncmp(name, "test_", 5) == 0)
            name += 5;
        if (strcmp(name, "simnet_wire") == 0) {
            saw_simnet_wire_group = true;
            continue;
        }
        if (simnet_wire_suite_member(name))
            continue;
        simnet_wire_args = false;
        break;
    }
    if (!simnet_wire_args)
        return false;
    if (saw_simnet_wire_group) {
        printf("[test] argv simnet_wire suite — running simnet wire only\n");
        *failures += test_simnet_wire();
    } else {
        for (int i = 1; i < argc; i++) {
            const char *name = argv[i];
            if (strncmp(name, "test_", 5) == 0)
                name += 5;
            for (size_t c = 0; c < sizeof simnet_wire_cases / sizeof simnet_wire_cases[0]; c++) {
                if (strcmp(name, simnet_wire_cases[c].name) == 0) {
                    *failures += simnet_wire_cases[c].fn();
                    break;
                }
            }
        }
    }
    printf("\n=== simnet_wire argv subset complete: %d failure(s) ===\n",
           *failures);
    return true;
}

/* ZCL_TEST_ONLY subsets: header probe variants, rpc and registries. */
static bool run_only_rpc_and_registry(const char *only, int *failures)
{
    if (strcmp(only, "header_probe_p2p_fallback") == 0) {
        printf("[test] ZCL_TEST_ONLY=header_probe_p2p_fallback — running "
               "Detective A2 P2P header-repair fallback only\n");
        *failures += test_header_probe_p2p_fallback();
        printf("\n=== header_probe_p2p_fallback subset complete: %d "
               "failure(s) ===\n", *failures);
        return true;
    }
    if (strcmp(only, "header_probe_poll") == 0) {
        printf("[test] ZCL_TEST_ONLY=header_probe_poll — running header probe poll only\n");
        *failures += test_header_probe_poll();
        printf("\n=== header_probe_poll subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "rpc") == 0) {
        printf("[test] ZCL_TEST_ONLY=rpc — running rpc only\n");
        *failures += test_rpc();
        printf("\n=== rpc subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "peer_scoring") == 0) {
        printf("[test] ZCL_TEST_ONLY=peer_scoring — running peer scoring only\n");
        *failures += test_peer_scoring();
        printf("\n=== peer_scoring subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "snapshot_sync") == 0) {
        printf("[test] ZCL_TEST_ONLY=snapshot_sync - running snapshot sync subset\n");
        *failures += test_snapshot_sync_service();
        printf("\n=== snapshot_sync subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "hotswap_service_registry") == 0) {
        printf("[test] ZCL_TEST_ONLY=hotswap_service_registry — running pure service registry only\n");
        *failures += test_hotswap_service_registry();
        printf("\n=== hotswap_service_registry subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return false;
}

/* ZCL_TEST_ONLY subsets: explorer, mmb, net, headers and integrity. */
static bool run_only_net_headers_and_mmb(const char *only, int *failures)
{
    if (strcmp(only, "explorer") == 0) {
        printf("[test] ZCL_TEST_ONLY=explorer — running explorer subset\n");
        *failures += test_explorer();
        *failures += test_explorer_rpc_call();
        *failures += test_explorer_index();
        *failures += test_explorer_index_unwind();
        printf("\n=== explorer subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "mmb") == 0) {
        printf("[test] ZCL_TEST_ONLY=mmb - running MMB subset\n");
        *failures += test_mmb();
        { extern int test_keystone_utxo_binding(void);
          *failures += test_keystone_utxo_binding(); }
        printf("\n=== mmb subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "addrman") == 0) {
        printf("[test] ZCL_TEST_ONLY=addrman — running addrman subset\n");
        *failures += test_addrman_rebalance();
        printf("\n=== addrman subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "integrity") == 0) {
        printf("[test] ZCL_TEST_ONLY=integrity — running integrity subset\n");
        *failures += test_integrity();
        printf("\n=== integrity subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "rolling_anchor") == 0) {
        printf("[test] ZCL_TEST_ONLY=rolling_anchor — running rolling anchor subset\n");
        *failures += test_rolling_anchor_service();
        printf("\n=== rolling_anchor subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "net") == 0) {
        printf("[test] ZCL_TEST_ONLY=net — running net subset\n");
        *failures += test_net();
        *failures += test_peer_lifecycle();
        printf("\n=== net subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "peer_lifecycle") == 0) {
        printf("[test] ZCL_TEST_ONLY=peer_lifecycle — running peer lifecycle subset\n");
        *failures += test_peer_lifecycle();
        printf("\n=== peer_lifecycle subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "header_sync") == 0) {
        printf("[test] ZCL_TEST_ONLY=header_sync — running header sync subset\n");
        *failures += test_header_sync();
        *failures += test_header_sync_stall();
        printf("\n=== header_sync subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "header_probe") == 0) {
        printf("[test] ZCL_TEST_ONLY=header_probe — running header probe service only\n");
        *failures += test_header_probe();
        printf("\n=== header_probe subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return run_only_rpc_and_registry(only, failures);
}

/* ZCL_TEST_ONLY subsets: fast-sync artifacts, boot gates, explorer and mmb. */
static bool run_only_boot_and_explorer(const char *only, int *failures)
{
    if (strcmp(only, "fast_sync_coins_export") == 0) {
        printf("[test] ZCL_TEST_ONLY=fast_sync_coins_export - running only\n");
        *failures += test_fast_sync_coins_export();
        printf("\n=== fast_sync_coins_export subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "fast_sync_coins_artifact") == 0) {
        printf("[test] ZCL_TEST_ONLY=fast_sync_coins_artifact - running only\n");
        *failures += test_fast_sync_coins_artifact();
        printf("\n=== fast_sync_coins_artifact subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "boot_snapshot_failure_memory") == 0) {
        printf("[test] ZCL_TEST_ONLY=boot_snapshot_failure_memory - running only\n");
        { extern int test_boot_snapshot_failure_memory(void);
          *failures += test_boot_snapshot_failure_memory(); }
        printf("\n=== boot_snapshot_failure_memory subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "boot_datadir_lock") == 0) {
        printf("[test] ZCL_TEST_ONLY=boot_datadir_lock - running only\n");
        *failures += test_boot_datadir_lock();
        printf("\n=== boot_datadir_lock subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "boot_shutdown_marker") == 0) {
        printf("[test] ZCL_TEST_ONLY=boot_shutdown_marker - running only\n");
        *failures += test_boot_shutdown_marker();
        printf("\n=== boot_shutdown_marker subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "boot_stale_locks") == 0) {
        printf("[test] ZCL_TEST_ONLY=boot_stale_locks - running only\n");
        *failures += test_boot_stale_locks();
        printf("\n=== boot_stale_locks subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "boot_blocktree_cleanup") == 0) {
        printf("[test] ZCL_TEST_ONLY=boot_blocktree_cleanup - running only\n");
        *failures += test_boot_blocktree_cleanup();
        printf("\n=== boot_blocktree_cleanup subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "boot_legacy_blocks") == 0) {
        printf("[test] ZCL_TEST_ONLY=boot_legacy_blocks - running only\n");
        *failures += test_boot_legacy_blocks();
        printf("\n=== boot_legacy_blocks subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "boot_flyclient") == 0) {
        printf("[test] ZCL_TEST_ONLY=boot_flyclient - running only\n");
        *failures += test_boot_flyclient();
        printf("\n=== boot_flyclient subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "boot_memory_guard") == 0) {
        printf("[test] ZCL_TEST_ONLY=boot_memory_guard - running only\n");
        *failures += test_boot_memory_guard();
        printf("\n=== boot_memory_guard subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return run_only_net_headers_and_mmb(only, failures);
}

/* ZCL_TEST_ONLY subsets: service kernel, onion, shop and fast sync. */
static bool run_only_kernel_onion_shop_fast_sync(const char *only, int *failures)
{
    if (strcmp(only, "service_kernel") == 0) {
        printf("[test] ZCL_TEST_ONLY=service_kernel - running service kernel subset\n");
        *failures += test_service_kernel();
        printf("\n=== service_kernel subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "app_context") == 0) {
        printf("[test] ZCL_TEST_ONLY=app_context - running only\n");
        *failures += test_app_context();
        printf("\n=== app_context subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "tor") == 0) {
        printf("[test] ZCL_TEST_ONLY=tor - running Tor integration subset\n");
        *failures += test_tor();
        printf("\n=== tor subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "onion_persistence") == 0) {
        printf("[test] ZCL_TEST_ONLY=onion_persistence - running persistent "
               "onion identity subset\n");
        { extern int test_onion_persistence(void);
          *failures += test_onion_persistence(); }
        printf("\n=== onion_persistence subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "shop") == 0) {
        printf("[test] ZCL_TEST_ONLY=shop - running shop command subset\n");
        { extern int test_shop(void);
          *failures += test_shop(); }
        printf("\n=== shop subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "shop_reputation") == 0) {
        printf("[test] ZCL_TEST_ONLY=shop_reputation - running shop "
               "reputation readout subset\n");
        { extern int test_shop_reputation(void);
          *failures += test_shop_reputation(); }
        printf("\n=== shop_reputation subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "shop_want") == 0) {
        printf("[test] ZCL_TEST_ONLY=shop_want - running shop want board "
               "subset\n");
        { extern int test_shop_want(void);
          *failures += test_shop_want(); }
        printf("\n=== shop_want subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "shop_fulfill") == 0) {
        printf("[test] ZCL_TEST_ONLY=shop_fulfill - running shop "
               "fulfillment subset\n");
        { extern int test_shop_fulfill(void);
          *failures += test_shop_fulfill(); }
        printf("\n=== shop_fulfill subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "fast_sync") == 0) {
        printf("[test] ZCL_TEST_ONLY=fast_sync — running fast sync subset\n");
        *failures += test_fast_sync();
        printf("\n=== fast_sync subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return run_only_boot_and_explorer(only, failures);
}

/* ZCL_TEST_ONLY subsets: snapshot/chain conditions and RPC diagnostics. */
static bool run_only_condition_and_rpc_subsets(const char *only, int *failures)
{
    if (strcmp(only, "snapshot_receive_stalled_condition") == 0) {
        printf("[test] ZCL_TEST_ONLY=snapshot_receive_stalled_condition — running only\n");
        *failures += test_snapshot_receive_stalled_condition();
        printf("\n=== snapshot_receive_stalled_condition subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "snapshot_negotiation_stalled_condition") == 0) {
        printf("[test] ZCL_TEST_ONLY=snapshot_negotiation_stalled_condition — running only\n");
        *failures += test_snapshot_negotiation_stalled_condition();
        printf("\n=== snapshot_negotiation_stalled_condition subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "snapshot_failed_reset_condition") == 0) {
        printf("[test] ZCL_TEST_ONLY=snapshot_failed_reset_condition — running only\n");
        *failures += test_snapshot_failed_reset_condition();
        printf("\n=== snapshot_failed_reset_condition subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "snapshot_complete_resume_condition") == 0) {
        printf("[test] ZCL_TEST_ONLY=snapshot_complete_resume_condition — running only\n");
        *failures += test_snapshot_complete_resume_condition();
        printf("\n=== snapshot_complete_resume_condition subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "chain_integrity_failed_condition") == 0) {
        printf("[test] ZCL_TEST_ONLY=chain_integrity_failed_condition — running only\n");
        *failures += test_chain_integrity_failed_condition();
        printf("\n=== chain_integrity_failed_condition subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "body_fetch_missing_have_data_condition") == 0) {
        printf("[test] ZCL_TEST_ONLY=body_fetch_missing_have_data_condition — running only\n");
        *failures += test_body_fetch_missing_have_data_condition();
        printf("\n=== body_fetch_missing_have_data_condition subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "stale_validate_headers_repair_condition") == 0) {
        printf("[test] ZCL_TEST_ONLY=stale_validate_headers_repair_condition — running only\n");
        *failures += test_stale_validate_headers_repair_condition();
        printf("\n=== stale_validate_headers_repair_condition subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "zclassicd_oracle") == 0) {
        printf("[test] ZCL_TEST_ONLY=zclassicd_oracle — running oracle subset\n");
        *failures += test_zclassicd_oracle();
        printf("\n=== zclassicd_oracle subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "syncdiag_rpc") == 0) {
        printf("[test] ZCL_TEST_ONLY=syncdiag_rpc — running sync RPC diagnostics subset\n");
        *failures += test_syncdiag_rpc();
        printf("\n=== syncdiag_rpc subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "api") == 0) {
        printf("[test] ZCL_TEST_ONLY=api — running REST/API contract subset\n");
        *failures += test_api();
        printf("\n=== api subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return run_only_kernel_onion_shop_fast_sync(only, failures);
}

/* ZCL_TEST_ONLY subsets: UTXO parity, lint gates and sync conditions. */
static bool run_only_sync_conditions(const char *only, int *failures)
{
    if (strcmp(only, "utxo_parity") == 0) {
        printf("[test] ZCL_TEST_ONLY=utxo_parity — running only\n");
        *failures += test_utxo_parity_service();
        printf("\n=== utxo_parity subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "make_lint_gates") == 0) {
        printf("[test] ZCL_TEST_ONLY=make_lint_gates — running lint gate subset\n");
        *failures += test_make_lint_gates_family();
        printf("\n=== make_lint_gates subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "mailbox_adoption") == 0) {
        printf("[test] ZCL_TEST_ONLY=mailbox_adoption — running only\n");
        *failures += test_mailbox_adoption();
        printf("\n=== mailbox_adoption subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "projection_adoption") == 0) {
        printf("[test] ZCL_TEST_ONLY=projection_adoption — running only\n");
        *failures += test_projection_adoption();
        printf("\n=== projection_adoption subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "projection_consumer") == 0) {
        printf("[test] ZCL_TEST_ONLY=projection_consumer — running only\n");
        *failures += test_projection_consumer();
        printf("\n=== projection_consumer subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "block_failed_mask_conditions") == 0) {
        printf("[test] ZCL_TEST_ONLY=block_failed_mask_conditions — running only\n");
        *failures += test_block_failed_mask_conditions();
        printf("\n=== block_failed_mask_conditions subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "condition_engine") == 0) {
        printf("[test] ZCL_TEST_ONLY=condition_engine - running only\n");
        *failures += test_condition_engine();
        printf("\n=== condition_engine subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "sync_watchdog_conditions") == 0) {
        printf("[test] ZCL_TEST_ONLY=sync_watchdog_conditions - running only\n");
        *failures += test_sync_watchdog_conditions();
        printf("\n=== sync_watchdog_conditions subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "chain_tip_watchdog_bounded_restart") == 0) {
        printf("[test] ZCL_TEST_ONLY=chain_tip_watchdog_bounded_restart — running only\n");
        *failures += test_chain_tip_watchdog_bounded_restart();
        printf("\n=== chain_tip_watchdog_bounded_restart subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "peer_snapshot_conditions") == 0) {
        printf("[test] ZCL_TEST_ONLY=peer_snapshot_conditions - running only\n");
        *failures += test_peer_snapshot_conditions();
        printf("\n=== peer_snapshot_conditions subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return run_only_condition_and_rpc_subsets(only, failures);
}

static bool run_only_history_services(const char *only, int *failures)
{
    if (strcmp(only, "wallet_history_capability") == 0) {
        *failures += test_wallet_history_capability(); return true;
    }
    if (strcmp(only, "wallet_history_receive") == 0) {
        *failures += test_wallet_history_receive(); return true;
    }
    if (strcmp(only, "wallet_history_provider") == 0) {
        *failures += test_wallet_history_provider(); return true;
    }
    if (strcmp(only, "file_service_generation") == 0) {
        *failures += test_file_service_generation(); return true;
    }
    if (strcmp(only, "wallet_history_export") == 0) {
        *failures += test_wallet_history_export(); return true;
    }
    return false;
}

/* ZCL_TEST_ONLY subsets: chain restore, evidence and UTXO services. */
static bool run_only_chain_services(const char *only, int *failures)
{
    if (run_only_history_services(only, failures)) return true;
    if (strcmp(only, "chain_restore_planner") == 0) {
        printf("[test] ZCL_TEST_ONLY=chain_restore_planner — running chain restore planner only\n");
        *failures += test_chain_restore_planner();
        printf("\n=== chain_restore_planner subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "block_index_loader") == 0) {
        printf("[test] ZCL_TEST_ONLY=block_index_loader — running block index loader only\n");
        *failures += test_block_index_loader();
        printf("\n=== block_index_loader subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "utxo_recovery") == 0) {
        printf("[test] ZCL_TEST_ONLY=utxo_recovery — running UTXO recovery only\n");
        *failures += test_utxo_recovery_service();
        printf("\n=== utxo_recovery subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "chain_evidence_controller") == 0) {
        printf("[test] ZCL_TEST_ONLY=chain_evidence_controller — running chain evidence controller only\n");
        *failures += test_chain_evidence_controller();
        printf("\n=== chain_evidence_controller subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "chain_evidence_live_advance") == 0) {
        printf("[test] ZCL_TEST_ONLY=chain_evidence_live_advance — running chain evidence live advance only\n");
        *failures += test_chain_evidence_live_advance();
        printf("\n=== chain_evidence_live_advance subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "chain_evidence_controller_live") == 0) {
        printf("[test] ZCL_TEST_ONLY=chain_evidence_controller_live — running chain evidence controller then live advance\n");
        *failures += test_chain_evidence_controller();
        *failures += test_chain_evidence_live_advance();
        printf("\n=== chain_evidence_controller_live subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "chain_state_repo") == 0) {
        printf("[test] ZCL_TEST_ONLY=chain_state_repo — running chain state repository only\n");
        *failures += test_chain_state_repo();
        printf("\n=== chain_state_repo subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "sync_service") == 0) {
        printf("[test] ZCL_TEST_ONLY=sync_service — running sync service only\n");
        *failures += test_sync_service();
        printf("\n=== sync_service subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "utxo_audit") == 0) {
        printf("[test] ZCL_TEST_ONLY=utxo_audit — running only\n");
        *failures += test_utxo_audit();
        printf("\n=== utxo_audit subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "utxo_mirror_sync") == 0) {
        printf("[test] ZCL_TEST_ONLY=utxo_mirror_sync — running only\n");
        { extern int test_utxo_mirror_sync(void);
          *failures += test_utxo_mirror_sync(); }
        printf("\n=== utxo_mirror_sync subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return run_only_sync_conditions(only, failures);
}

/* ZCL_TEST_ONLY subsets: seed, wire and chain recovery gates. */
static bool run_only_chain_recovery(const char *only, int *failures)
{
    if (strcmp(only, "seed_tape") == 0) {
        printf("[test] ZCL_TEST_ONLY=seed_tape — running seed tape only\n");
        *failures += test_seed_tape();
        printf("\n=== seed_tape subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "simnet_wire") == 0) {
        printf("[test] ZCL_TEST_ONLY=simnet_wire — running simnet wire only\n");
        *failures += test_simnet_wire();
        printf("\n=== simnet_wire subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "seed_torn_import") == 0) {
        printf("[test] ZCL_TEST_ONLY=seed_torn_import — running torn-import gate only\n");
        *failures += test_seed_torn_import_gate();
        printf("\n=== seed_torn_import subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "coin_backfill") == 0) {
        printf("[test] ZCL_TEST_ONLY=coin_backfill — running coin_backfill + torn-import gate only\n");
        *failures += test_stage_repair_coin_backfill();
        *failures += test_seed_torn_import_gate();
        printf("\n=== coin_backfill subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "chaos_harness") == 0) {
        printf("[test] ZCL_TEST_ONLY=chaos_harness — running chaos harness only\n");
        *failures += test_chaos_harness();
        printf("\n=== chaos_harness subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "rpc_safety") == 0) {
        printf("[test] ZCL_TEST_ONLY=rpc_safety — running RPC safety subset\n");
        *failures += test_rpc_safety();
        *failures += test_make_lint_gates_family();
        printf("\n=== RPC safety subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "power_node_contract") == 0) {
        printf("[test] ZCL_TEST_ONLY=power_node_contract — running doc contract only\n");
        *failures += test_power_node_contract_spec();
        printf("\n=== power_node_contract subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "self_heal_scan") == 0) {
        printf("[test] ZCL_TEST_ONLY=self_heal_scan — running only\n");
        *failures += test_self_heal_scan_fallback();
        printf("\n=== self_heal_scan subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "hot_loop_exit") == 0) {
        printf("[test] ZCL_TEST_ONLY=hot_loop_exit — running UTXO hot-loop exit only\n");
        *failures += test_connect_tip_hot_loop_exit();
        printf("\n=== hot_loop_exit subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "chain_restore") == 0) {
        printf("[test] ZCL_TEST_ONLY=chain_restore — running chain restore only\n");
        *failures += test_chain_restore_service();
        printf("\n=== chain_restore subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return run_only_chain_services(only, failures);
}

/* ZCL_TEST_ONLY subsets: header and validation stage gates. */
static bool run_only_stage_gates(const char *only, int *failures)
{
    if (strcmp(only, "header_admit") == 0 ||
        strcmp(only, "header_admit_stage") == 0) {
        printf("[test] ZCL_TEST_ONLY=header_admit — running header_admit stage only\n");
        *failures += test_header_admit_stage();
        printf("\n=== header_admit subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "validate_headers") == 0 ||
        strcmp(only, "validate_headers_stage") == 0) {
        printf("[test] ZCL_TEST_ONLY=validate_headers — running validate_headers stage only\n");
        *failures += test_validate_headers_stage();
        printf("\n=== validate_headers subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "header_validate_sequence") == 0 ||
        strcmp(only, "header_admit_validate_headers") == 0) {
        printf("[test] ZCL_TEST_ONLY=header_validate_sequence — running header_admit then validate_headers\n");
        *failures += test_header_admit_stage();
        *failures += test_validate_headers_stage();
        printf("\n=== header_validate_sequence subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "proof_validate") == 0) {
        printf("[test] ZCL_TEST_ONLY=proof_validate — running proof_validate stage only\n");
        *failures += test_proof_validate_stage();
        printf("\n=== proof_validate subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "utxo_apply") == 0) {
        printf("[test] ZCL_TEST_ONLY=utxo_apply — running utxo_apply stage only\n");
        *failures += test_utxo_apply_stage();
        printf("\n=== utxo_apply subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "tip_finalize") == 0) {
        printf("[test] ZCL_TEST_ONLY=tip_finalize — running tip_finalize stage only\n");
        *failures += test_tip_finalize_stage();
        printf("\n=== tip_finalize subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "crypto_registry") == 0) {
        printf("[test] ZCL_TEST_ONLY=crypto_registry — running crypto registry only\n");
        *failures += test_crypto_registry();
        printf("\n=== crypto_registry subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "postmortem") == 0) {
        printf("[test] ZCL_TEST_ONLY=postmortem — running postmortem only\n");
        *failures += test_postmortem();
        printf("\n=== postmortem subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return run_only_chain_recovery(only, failures);
}

/* ZCL_TEST_ONLY subsets: wallet safety and projections. */
static bool run_only_projections_and_script(const char *only, int *failures)
{
    if (strcmp(only, "wallet_funds_safety") == 0) {
        printf("[test] ZCL_TEST_ONLY=wallet_funds_safety — running wallet funds-safety only\n");
        { extern int test_wallet_funds_safety(void);
          *failures += test_wallet_funds_safety(); }
        printf("\n=== wallet_funds_safety subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "waitforheight_provable") == 0) {
        printf("[test] ZCL_TEST_ONLY=waitforheight_provable — running waitforheight provable only\n");
        *failures += test_waitforheight_provable();
        printf("\n=== waitforheight_provable subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "peers_projection") == 0) {
        printf("[test] ZCL_TEST_ONLY=peers_projection — running peers projection only\n");
        *failures += test_peers_projection();
        printf("\n=== peers_projection subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "mempool_projection") == 0) {
        printf("[test] ZCL_TEST_ONLY=mempool_projection — running mempool projection only\n");
        *failures += test_mempool_projection();
        printf("\n=== mempool_projection subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "znam_projection") == 0) {
        printf("[test] ZCL_TEST_ONLY=znam_projection — running znam projection only\n");
        *failures += test_znam_projection();
        printf("\n=== znam_projection subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "wallet_projection") == 0) {
        printf("[test] ZCL_TEST_ONLY=wallet_projection — running wallet projection only\n");
        *failures += test_wallet_projection();
        printf("\n=== wallet_projection subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "small_projections") == 0) {
        printf("[test] ZCL_TEST_ONLY=small_projections — running small projections only\n");
        *failures += test_small_projections();
        printf("\n=== small_projections subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "script_validate") == 0) {
        printf("[test] ZCL_TEST_ONLY=script_validate — running script_validate stage only\n");
        *failures += test_script_validate_stage();
        printf("\n=== script_validate subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return run_only_stage_gates(only, failures);
}

/* ZCL_TEST_ONLY subsets: hermetic slices, stores and persistence. */
static bool run_only_slice_gates(const char *only, int *failures)
{
    if (strcmp(only, "shielded_receive_persist") == 0) {
        printf("[test] ZCL_TEST_ONLY=shielded_receive_persist — "
               "running the durable-receive gate only\n");
        { extern int test_shielded_receive_persist(void);
          *failures += test_shielded_receive_persist(); }
        printf("\n=== shielded_receive_persist subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "reducer_forward") == 0) {
        printf("[test] ZCL_TEST_ONLY=reducer_forward — running the forward-progress gate only\n");
        { extern int test_reducer_forward_progress_gate(void);
          *failures += test_reducer_forward_progress_gate(); }
        printf("\n=== reducer-forward subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "parity_slice") == 0) {
        printf("[test] ZCL_TEST_ONLY=parity_slice — running the MVP C8 hermetic parity slice only\n");
        { extern int test_parity_slice(void);
          *failures += test_parity_slice(); }
        printf("\n=== parity_slice subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "store_e2e") == 0) {
        printf("[test] ZCL_TEST_ONLY=store_e2e — running store e2e gate only\n");
        { extern int test_store_e2e_gate(void);
          *failures += test_store_e2e_gate(); }
        printf("\n=== store e2e subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "store_e2e_shielded") == 0) {
        printf("[test] ZCL_TEST_ONLY=store_e2e_shielded — "
               "running store e2e SHIELDED gate only\n");
        { extern int test_store_e2e_shielded(void);
          *failures += test_store_e2e_shielded(); }
        printf("\n=== store e2e shielded subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "parity_diff") == 0) {
        printf("[test] ZCL_TEST_ONLY=parity_diff — running parity-diff gate only\n");
        *failures += test_reorg_parity();
        *failures += test_projection_replay_invariant();
        printf("\n=== parity_diff subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "event") == 0) {
        printf("[test] ZCL_TEST_ONLY=event — running event subset\n");
        *failures += test_event();
        printf("\n=== event subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "event_log") == 0) {
        printf("[test] ZCL_TEST_ONLY=event_log — running event-log subset\n");
        *failures += test_event_log();
        printf("\n=== event_log subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "persistence") == 0) {
        printf("[test] ZCL_TEST_ONLY=persistence — running persistence subset\n");
        *failures += test_schema_migration();
        *failures += test_db_migration_idempotent();
        *failures += test_coins_view_atomicity();
        *failures += test_coins_anchor_reconcile_all();
        *failures += test_coins_best_derivation();
        { extern int test_boot_coins_anchor_dual_store_recovery(void);
          *failures += test_boot_coins_anchor_dual_store_recovery(); }
        *failures += test_make_lint_gates_family();
        *failures += test_wallet_sqlite_enc();
        *failures += test_wallet_keystore();
        { extern int test_wallet_persistence_cycle(void);
          *failures += test_wallet_persistence_cycle(); }
        { extern int test_wallet_flush_rollback(void);
          *failures += test_wallet_flush_rollback(); }
        { extern int test_wallet_sqlite_open_errors(void);
          *failures += test_wallet_sqlite_open_errors(); }
        { extern int test_watch_only(void); *failures += test_watch_only(); }
        { extern int test_wallet_canary(void); *failures += test_wallet_canary(); }
        *failures += test_unclean_shutdown_advance();
        printf("\n=== Persistence subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "sqlite") == 0) {
        printf("[test] ZCL_TEST_ONLY=sqlite — running SQLite model subset\n");
        *failures += test_sqlite();
        printf("\n=== sqlite subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "db_boot_resilience") == 0) {
        printf("[test] ZCL_TEST_ONLY=db_boot_resilience - running the storage"
               " boot resilience subset\n");
        { extern int test_db_boot_resilience(void);
          *failures += test_db_boot_resilience(); }
        printf("\n=== db_boot_resilience subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return run_only_projections_and_script(only, failures);
}

/* ZCL_TEST_ONLY subsets: node, wire and shielded gates. */
static bool run_only_node_and_wire_gates(const char *only, int *failures)
{
    if (strcmp(only, "block_source_policy") == 0) {
        printf("[test] ZCL_TEST_ONLY=block_source_policy — running source policy only\n");
        *failures += test_block_source_policy();
        printf("\n=== block_source_policy subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "block_index_node_db_topup") == 0) {
        printf("[test] ZCL_TEST_ONLY=block_index_node_db_topup — running node.db top-up only\n");
        *failures += test_block_index_node_db_topup();
        printf("\n=== block_index_node_db_topup subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "connman_addnode") == 0) {
        printf("[test] ZCL_TEST_ONLY=connman_addnode — running addnode fallback only\n");
        *failures += test_connman_addnode_fallback();
        printf("\n=== connman_addnode subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "node_health") == 0) {
        printf("[test] ZCL_TEST_ONLY=node_health — running node health only\n");
        *failures += test_node_health_service();
        printf("\n=== node_health subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "node_health_syncdiag") == 0) {
        printf("[test] ZCL_TEST_ONLY=node_health_syncdiag — running node health then sync RPC diagnostics\n");
        *failures += test_node_health_service();
        *failures += test_syncdiag_rpc();
        printf("\n=== node_health_syncdiag subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "shielded_payment") == 0) {
        printf("[test] ZCL_TEST_ONLY=shielded_payment — running shielded-payment gate only\n");
        { extern int test_shielded_payment_gate(void);
          *failures += test_shielded_payment_gate(); }
        printf("\n=== shielded-payment subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "reducer_ingest") == 0) {
        printf("[test] ZCL_TEST_ONLY=reducer_ingest — running the MVP it-works gate only\n");
        { extern int test_reducer_block_ingest_gate(void);
          *failures += test_reducer_block_ingest_gate(); }
        printf("\n=== reducer-ingest subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "seal_rewind") == 0) {
        printf("[test] ZCL_TEST_ONLY=seal_rewind — running the seal-ring rewind consumer only\n");
        { extern int test_seal_rewind(void); *failures += test_seal_rewind(); }
        printf("\n=== seal_rewind subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "onion_slice") == 0) {
        printf("[test] ZCL_TEST_ONLY=onion_slice — running the MVP #2 hermetic onion slice only\n");
        { extern int test_onion_bootstrap_slice(void);
          *failures += test_onion_bootstrap_slice(); }
        printf("\n=== onion_bootstrap_slice subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "shielded_receive") == 0) {
        printf("[test] ZCL_TEST_ONLY=shielded_receive — running the shielded-receive slice gate only\n");
        { extern int test_shielded_receive_slice(void);
          *failures += test_shielded_receive_slice(); }
        printf("\n=== shielded_receive subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return run_only_slice_gates(only, failures);
}

/* ZCL_TEST_ONLY subsets: recovery drills and proving gates (lcc..groth16). */
static bool run_only_recovery_and_proving(const char *only, int *failures)
{
    if (strcmp(only, "lcc") == 0) {
        printf("[test] ZCL_TEST_ONLY=lcc — running Log-Cursor Contiguity write rules only\n");
        { extern int test_lcc_write_rules(void);
          *failures += test_lcc_write_rules(); }
        printf("\n=== LCC write-rules subset complete: %d failure(s) ===\n", *failures);
        return true;
    }
    if (strcmp(only, "onion") == 0) {
        printf("[test] ZCL_TEST_ONLY=onion — running onion bootstrap only\n");
        { extern int test_onion_bootstrap(void);
          *failures += test_onion_bootstrap(); }
        printf("\n=== Onion subset complete: %d failure(s) ===\n", *failures);
        return true;
    }
    if (strcmp(only, "cold_start") == 0) {
        printf("[test] ZCL_TEST_ONLY=cold_start — running cold-start sync only\n");
        { extern int test_cold_start_sync(void);
          *failures += test_cold_start_sync(); }
        printf("\n=== Cold-start subset complete: %d failure(s) ===\n", *failures);
        return true;
    }
    if (strcmp(only, "kill9") == 0) {
        printf("[test] ZCL_TEST_ONLY=kill9 — running kill -9 recovery only\n");
        { extern int test_kill9_recovery(void);
          *failures += test_kill9_recovery(); }
        printf("\n=== kill9 subset complete: %d failure(s) ===\n", *failures);
        return true;
    }
    if (strcmp(only, "destruction_drill") == 0) {
        printf("[test] ZCL_TEST_ONLY=destruction_drill — running the wallet "
               "destruction-and-restore drill only\n");
        { extern int test_wallet_destruction_drill(void);
          *failures += test_wallet_destruction_drill(); }
        printf("\n=== destruction_drill subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "chain_advance_atomicity") == 0) {
        printf("[test] ZCL_TEST_ONLY=chain_advance_atomicity — running Move 2 / A5 only\n");
        { extern int test_chain_advance_atomicity(void);
          *failures += test_chain_advance_atomicity(); }
        printf("\n=== chain_advance_atomicity subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "chain_stall_repro") == 0) {
        printf("[test] ZCL_TEST_ONLY=chain_stall_repro — running chain-stall regressions only\n");
        { extern int test_chain_stall_repro(void);
          *failures += test_chain_stall_repro(); }
        printf("\n=== chain_stall_repro subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "snark_kat") == 0) {
        printf("[test] ZCL_TEST_ONLY=snark_kat — running SNARK KAT only\n");
        *failures += test_snark_kat();
        printf("\n=== snark_kat subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "groth16_selfverify") == 0) {
        extern int test_groth16_selfverify(void);
        printf("[test] ZCL_TEST_ONLY=groth16_selfverify — running self-verify only\n");
        *failures += test_groth16_selfverify();
        printf("\n=== groth16_selfverify subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    if (strcmp(only, "groth16_r1cs_oracle") == 0) {
        printf("[test] ZCL_TEST_ONLY=groth16_r1cs_oracle — running the "
               "canonical R1CS transcript oracle only\n");
        *failures += test_groth16_r1cs_oracle();
        printf("\n=== groth16_r1cs_oracle subset complete: %d failure(s) ===\n",
               *failures);
        return true;
    }
    return run_only_node_and_wire_gates(only, failures);
}

/* Fall back to argv[1] (with optional test_ prefix) as the ZCL_TEST_ONLY
 * selector when no env filter is set. */
static const char *test_only_from_argv(int argc, char **argv)
{
    const char *only = argv[1];
    if (argc > 1 && strncmp(only, "test_", 5) == 0)
        only += 5;
    return only;
}

/* Full-suite part 1: foundation tests through the soak harness. */
static void run_full_suite_foundation(int *failures)
{
    { extern int test_crc32c(void); *failures += test_crc32c(); }
    { extern int test_base_foundation(void);
      *failures += test_base_foundation(); }
    { extern int test_codec_cursor(void); *failures += test_codec_cursor(); }
    { extern int test_varint_codec(void); *failures += test_varint_codec(); }
    { extern int test_factoryproof(void); *failures += test_factoryproof(); }
    { extern int test_rvemu(void); *failures += test_rvemu(); }
    { extern int test_rvemu_chunk_gate(void); *failures += test_rvemu_chunk_gate(); }
    { extern int test_plugin_chunk_cli_e2e(void); *failures += test_plugin_chunk_cli_e2e(); }
    { extern int test_rvuser(void); *failures += test_rvuser(); }
    { extern int test_test_fdt(void); *failures += test_test_fdt(); }
    { extern int test_mlkem(void); *failures += test_mlkem(); }
    { extern int test_slhdsa(void); *failures += test_slhdsa(); }
    { extern int test_slhdsa_envelope(void); *failures += test_slhdsa_envelope(); }
    { extern int test_onion_vanity(void); *failures += test_onion_vanity(); }
    *failures += test_rvvirtio();
    { extern int test_zcode_creation_attribution(void);
      *failures += test_zcode_creation_attribution(); }
    { extern int test_zcode_shadow_policy(void);
      *failures += test_zcode_shadow_policy(); }
    { extern int test_zcode_score_receipt(void);
      *failures += test_zcode_score_receipt(); }
    { extern int test_zcode_score_receipt_packages(void);
      *failures += test_zcode_score_receipt_packages(); }
    { extern int test_zcode_score_receipt_rejections(void);
      *failures += test_zcode_score_receipt_rejections(); }
    { extern int test_zcode_score_receipt_creation(void);
      *failures += test_zcode_score_receipt_creation(); }
    { extern int test_zcode_score_receipt_patronage(void);
      *failures += test_zcode_score_receipt_patronage(); }
    { extern int test_zcode_score_receipt_reproduction(void);
      *failures += test_zcode_score_receipt_reproduction(); }
    { extern int test_zcode_score_receipt_shadow(void);
      *failures += test_zcode_score_receipt_shadow(); }
    { extern int test_zcode_package_registry(void);
      *failures += test_zcode_package_registry(); }
    *failures += test_game();
    *failures += test_crypto();
    *failures += test_crypto_registry();
    *failures += test_encoding();
    { extern int test_test_str_money_codecs(void);
      *failures += test_test_str_money_codecs(); }
    *failures += test_chain();
    { extern int test_pprev_walk(void); *failures += test_pprev_walk(); }
    { extern int test_chain_tip(void); *failures += test_chain_tip(); }
    { extern int test_checkpoint(void); *failures += test_checkpoint(); }
    { extern int test_anchor_finality(void);
      *failures += test_anchor_finality(); }
    *failures += test_keys();
    { extern int test_test_key_io_codec(void);
      *failures += test_test_key_io_codec(); }
    { extern int test_test_png_writer(void);
      *failures += test_test_png_writer(); }
    { extern int test_arena_view(void); *failures += test_arena_view(); }
#if !defined(ZCL_SKYCOMBAT_ABSENT)
    { extern int test_openworld_tv(void); *failures += test_openworld_tv(); }
    { extern int test_skycombat_models(void); *failures += test_skycombat_models(); }
    { extern int test_skycombat_world_scene_part(void); *failures += test_skycombat_world_scene_part(); }
    { extern int test_skycombat_expr(void); *failures += test_skycombat_expr(); }
    { extern int test_skycombat_node_telemetry(void);
      *failures += test_skycombat_node_telemetry(); }
#endif
    { extern int test_gui(void); *failures += test_gui(); }
    { extern int test_gui_backend_contract(void); *failures += test_gui_backend_contract(); }
    { extern int test_z23wallet(void); *failures += test_z23wallet(); }
    { extern int test_z23wallet_send(void); *failures += test_z23wallet_send(); }
    { extern int test_z23wallet_activity(void); *failures += test_z23wallet_activity(); }
    { extern int test_z23android(void); *failures += test_z23android(); }
    { extern int test_qr(void); *failures += test_qr(); }
    { extern int test_canvas_chart(void); *failures += test_canvas_chart(); }
    { extern int test_presentation(void); *failures += test_presentation(); }
    { extern int test_shared_validators_zcl_address(void);
      *failures += test_shared_validators_zcl_address(); }
    *failures += test_script();
    *failures += test_net();
    { extern int test_portfwd(void); *failures += test_portfwd(); }
    *failures += test_netbase_split_host_port();
    *failures += test_nat_route_dump();
    *failures += test_peer_strategy_worker();
    *failures += test_connman_addnode_fallback();
    *failures += test_transaction();
    *failures += test_mempool();
    *failures += test_accept_to_mempool();
    *failures += test_wallet_private_relay();
    *failures += test_wallet_private_hold_db_proof();
    *failures += test_rpc();
    *failures += test_sqlite();
    *failures += test_activerecord();
    { extern int test_engine_rules(void); *failures += test_engine_rules(); }
    { extern int test_engine_escalate(void); *failures += test_engine_escalate(); }
    { extern int test_engine_claude(void); *failures += test_engine_claude(); }
    { extern int test_loop_tick(void); *failures += test_loop_tick(); }
    { extern int test_contrib_impact_delta(void); *failures += test_contrib_impact_delta(); }
    { extern int test_contrib_inbox(void); *failures += test_contrib_inbox(); }
    { extern int test_contrib_probe(void); *failures += test_contrib_probe(); }
    { extern int test_contrib_init(void); *failures += test_contrib_init(); }
    { extern int test_contrib_autopilot(void); *failures += test_contrib_autopilot(); }
    { extern int test_contrib_schema(void); *failures += test_contrib_schema(); }
    { extern int test_contrib_next(void); *failures += test_contrib_next(); }
    { extern int test_contrib_area_router(void); *failures += test_contrib_area_router(); }
    { extern int test_contrib_verify_sandbox(void); *failures += test_contrib_verify_sandbox(); }
    { extern int test_contrib_v3_flywheel(void); *failures += test_contrib_v3_flywheel(); }
    { extern int test_contrib_feed_verify(void); *failures += test_contrib_feed_verify(); }
    { extern int test_contrib_feeder(void); *failures += test_contrib_feeder(); }
    { extern int test_contrib_stats(void); *failures += test_contrib_stats(); }
    { extern int test_contrib_digest(void); *failures += test_contrib_digest(); }
    { extern int test_contrib_card(void); *failures += test_contrib_card(); }
    { extern int test_contrib_role_market(void);
      *failures += test_contrib_role_market(); }
    { extern int test_contrib_brief(void); *failures += test_contrib_brief(); }
    { extern int test_contrib_lesson_memory(void); *failures += test_contrib_lesson_memory(); }
    { extern int test_contrib_lesson_store(void); *failures += test_contrib_lesson_store(); }
    { extern int test_contrib_telemetry(void); *failures += test_contrib_telemetry(); }
    { extern int test_contrib_receipt(void); *failures += test_contrib_receipt(); }
    { extern int test_contrib_host_guard(void); *failures += test_contrib_host_guard(); }
    { extern int test_dev_job_cancel_policy(void);
      *failures += test_dev_job_cancel_policy(); }
    { extern int test_dev_fleet_fanout(void);
      *failures += test_dev_fleet_fanout(); }
    { extern int test_contrib_propose(void); *failures += test_contrib_propose(); }
    { extern int test_contrib_mission_catalog(void); *failures += test_contrib_mission_catalog(); }
    { extern int test_contrib_policy_cli(void); *failures += test_contrib_policy_cli(); }
    { extern int test_lab_peer(void); *failures += test_lab_peer(); }
    *failures += test_validation();
    { extern int test_consensus_parity(void); *failures += test_consensus_parity(); }
    { extern int test_rom_state_checkpoint(void); *failures += test_rom_state_checkpoint(); }
    { extern int test_sapling_lazy_init(void);
      *failures += test_sapling_lazy_init(); }
    *failures += test_sapling();
    *failures += test_sapling_crypto();
    *failures += test_groth16_msm_parity();
    *failures += test_bls12_381_fp_addsub_parity();
    *failures += test_bls12_381_final_exp_parity();
    *failures += test_bls12_381_shared_miller();
    *failures += test_bls12_381_subgroup_parity();
    *failures += test_groth16_r1cs_oracle();
    *failures += test_sapling_tree();
    *failures += test_bn254();
    *failures += test_merkle_tree();
    { extern int test_merkle_malleability(void); *failures += test_merkle_malleability(); }
    *failures += test_slp();
    *failures += test_models();
    *failures += test_utxo_count_gauge();
    *failures += test_core();
    *failures += test_znam();
    *failures += test_zid();
    { extern int test_epoch(void); *failures += test_epoch(); }
    { extern int test_zcode_release(void); *failures += test_zcode_release(); }
    *failures += test_zid_identity();
    *failures += test_zid_seniority();
    *failures += test_zid_seniority_binding();
    *failures += test_zdir();
    *failures += test_zdir_write_path();
    *failures += test_identity_command();
    { extern int test_zdesc(void); *failures += test_zdesc(); }
    { extern int test_zendp(void); *failures += test_zendp(); }
    *failures += test_zendp_records();
    { extern int test_zendp_revocation(void);
      *failures += test_zendp_revocation(); }
    { extern int test_zendp_window(void);
      *failures += test_zendp_window(); }
    *failures += test_proof_chain();
    { extern int test_znam_site(void); *failures += test_znam_site(); }
    *failures += test_htlc();
    *failures += test_core_nullptr();
    *failures += test_swap_settlement();
    *failures += test_file_market();
    *failures += test_file_market_moderation();
    *failures += test_strong_params();
    { extern int test_wallet_funds_safety(void);
      *failures += test_wallet_funds_safety(); }
    { extern int test_wallet_summary_history(void);
      *failures += test_wallet_summary_history(); }
    *failures += test_json();
    *failures += test_json_pointer();
    *failures += test_robustness();
    *failures += test_wallet();
    *failures += test_primitives();
    *failures += test_bloom();
    *failures += test_coins();
    *failures += test_chainstate_legacy_reader();
    *failures += test_chainstate_sapling_anchor();
    *failures += test_utxo_import_pipeline();
    { extern int test_utxo_import_reject(void);
      *failures += test_utxo_import_reject(); }
    *failures += test_ccoins_decoder_kat();
    *failures += test_coins_record_codec();
    *failures += test_blob_read_bounds();
    { extern int test_ldb_snapshot(void);
      *failures += test_ldb_snapshot(); }
    { extern int test_ldb_reader(void);
      *failures += test_ldb_reader(); }
    { extern int test_utxo_snapshot_loader(void);
      *failures += test_utxo_snapshot_loader(); }
    *failures += test_snapshot_apply_coins_kv();
    *failures += test_consensus_state_snapshot_install();
#if !defined(_WIN32)
    { extern int test_snapshot_install_recovery(void);
      *failures += test_snapshot_install_recovery(); }
#endif
    *failures += test_sqlite_pinned_reader();
    *failures += test_utxo_mirror_read_snapshot();
    *failures += test_checkpoint_rom_authority();
    *failures += test_consensus_state_install_runtime();
    *failures += test_consensus_state_snapshot_export();
    { extern int test_consensus_state_bundle_codec(void);
      *failures += test_consensus_state_bundle_codec(); }
    { extern int test_checkpoint_rung_v2(void);
      *failures += test_checkpoint_rung_v2(); }
    { extern int test_ratify_mint_anchor(void);
      *failures += test_ratify_mint_anchor(); }
    { extern int test_sovereign_promotion(void);
      *failures += test_sovereign_promotion(); }
    *failures += test_consensus_state_producer_receipt();
    { extern int test_authority_receipt(void);
      *failures += test_authority_receipt(); }
    *failures += test_consensus_state_chain_binding();
    *failures += test_consensus_state_publication_cas();
    { extern int test_snapshot_shielded(void);
      *failures += test_snapshot_shielded(); }
    { extern int test_load_verify_boot(void);
      *failures += test_load_verify_boot(); }
    { extern int test_boot_snapshot_failure_memory(void);
      *failures += test_boot_snapshot_failure_memory(); }
    *failures += test_boot_snapshot_drop_bodiless();
    *failures += test_boot_datadir_lock();
    *failures += test_boot_shutdown_marker();
    *failures += test_boot_stale_locks();
    *failures += test_boot_blocktree_cleanup();
    *failures += test_boot_legacy_blocks();
    *failures += test_boot_flyclient();
    *failures += test_boot_memory_guard();
    *failures += test_boot_net_budgets();
    *failures += test_store();
    *failures += test_store_listing();
    *failures += test_store_buyer();
    *failures += test_store_transparent_pay();
    { extern int test_shop(void);
      *failures += test_shop(); }
    { extern int test_shop_reputation(void);
      *failures += test_shop_reputation(); }
    { extern int test_shop_want(void);
      *failures += test_shop_want(); }
    { extern int test_shop_fulfill(void);
      *failures += test_shop_fulfill(); }
    *failures += test_blog();
    *failures += test_api();
    *failures += test_explorer();
    *failures += test_explorer_rpc_call();
    *failures += test_explorer_index();
    *failures += test_zslp_ledger_saturation();
    *failures += test_explorer_index_unwind();
    { extern int test_format_helpers_codec(void);
      *failures += test_format_helpers_codec(); }
    *failures += test_mining();
    { extern int test_ironwood_node_e2e(void);
      *failures += test_ironwood_node_e2e(); }
    { extern int test_migration_activation(void);
      *failures += test_migration_activation(); }
    *failures += test_regtest_generate();
    *failures += test_utxo_commitment();
    *failures += test_mmr();
    *failures += test_mmb();
    { extern int test_keystone_utxo_binding(void);
      *failures += test_keystone_utxo_binding(); }
    { extern int test_self_folded_anchor(void);
      *failures += test_self_folded_anchor(); }
    { extern int test_self_folded_anchor_heavy(void);
      *failures += test_self_folded_anchor_heavy(); }
    { extern int test_sha3_windows(void);
      *failures += test_sha3_windows(); }
    { extern int test_sha3_stream(void);
      *failures += test_sha3_stream(); }
    { extern int test_blobmerkle(void);
      *failures += test_blobmerkle(); }
    { extern int test_zchk(void);
      *failures += test_zchk(); }
    { extern int test_znetplay(void);
      *failures += test_znetplay(); }
    { extern int test_utxo_root_ladder(void);
      *failures += test_utxo_root_ladder(); }
    { extern int test_utxo_root_ladder_tripwire(void);
      *failures += test_utxo_root_ladder_tripwire(); }
    { extern int test_golden_staleness_canary(void);
      *failures += test_golden_staleness_canary(); }
    *failures += test_flyclient();
    { extern int test_flyclient_chainwork_floor(void);
      *failures += test_flyclient_chainwork_floor(); }
    { extern int test_snapshot_offer_e2e(void);
      *failures += test_snapshot_offer_e2e(); }
    { extern int test_snapshot_fc_binding(void);
      *failures += test_snapshot_fc_binding(); }
    { extern int test_test_zmsg_memo_codec(void);
      *failures += test_test_zmsg_memo_codec(); }
    { extern int test_zpay(void);
      *failures += test_zpay(); }
    { extern int test_zses(void);
      *failures += test_zses(); }
    { extern int test_mesh_pairing(void);
      *failures += test_mesh_pairing(); }
    { extern int test_mesh_overlay_addr(void);
      *failures += test_mesh_overlay_addr(); }
    { extern int test_mesh_vpn(void);
      *failures += test_mesh_vpn(); }
    { extern int test_mesh_relay(void);
      *failures += test_mesh_relay(); }
    { extern int test_device_pairing(void);
      *failures += test_device_pairing(); }
    { extern int test_device_host_key(void);
      *failures += test_device_host_key(); }
    { extern int test_device_host_bridge(void);
      *failures += test_device_host_bridge(); }
    { extern int test_shake_wrap(void);
      *failures += test_shake_wrap(); }
    { extern int test_shake_kdf(void);
      *failures += test_shake_kdf(); }
    { extern int test_device_host_psk(void);
      *failures += test_device_host_psk(); }
    { extern int test_device_host_shell(void);
      *failures += test_device_host_shell(); }
    { extern int test_device_host_ssh_run(void);
      *failures += test_device_host_ssh_run(); }
    { extern int test_pair_renew(void);
      *failures += test_pair_renew(); }
    { extern int test_pair_epoch(void);
      *failures += test_pair_epoch(); }
    { extern int test_telegram(void);
      *failures += test_telegram(); }
    { extern int test_native_rest_cli(void);
      *failures += test_native_rest_cli(); }
    { extern int test_device_host_runtime(void);
      *failures += test_device_host_runtime(); }
    { extern int test_native_tunnel_export(void);
      *failures += test_native_tunnel_export(); }
    { extern int test_supervised_process(void);
      *failures += test_supervised_process(); }
    { extern int test_device_channel(void);
      *failures += test_device_channel(); }
    { extern int test_device_connection(void);
      *failures += test_device_connection(); }
    { extern int test_device_identity(void);
      *failures += test_device_identity(); }
    { extern int test_device_command(void);
      *failures += test_device_command(); }
    { extern int test_mesh_pairing_list(void);
      *failures += test_mesh_pairing_list(); }
    { extern int test_mesh_route(void);
      *failures += test_mesh_route(); }
    { extern int test_mesh_capability_grant(void);
      *failures += test_mesh_capability_grant(); }
    { extern int test_mesh_capability_proto(void);
      *failures += test_mesh_capability_proto(); }
    { extern int test_mesh_pairing_controller(void);
      *failures += test_mesh_pairing_controller(); }
    { extern int test_mesh_status_proto(void);
      *failures += test_mesh_status_proto(); }
    { extern int test_net_perf_lab(void);
      *failures += test_net_perf_lab(); }
    { extern int test_mesh_status_compute(void);
      *failures += test_mesh_status_compute(); }
    { extern int test_state_offer(void);
      *failures += test_state_offer(); }
    { extern int test_state_offer_store(void);
      *failures += test_state_offer_store(); }
    { extern int test_state_offer_fresh_bootstrap(void);
      *failures += test_state_offer_fresh_bootstrap(); }
    { extern int test_stale_offers_only(void);
      *failures += test_stale_offers_only(); }
    { extern int test_mesh_private_object_proto(void);
      *failures += test_mesh_private_object_proto(); }
    { extern int test_mesh_private_object_crypto(void);
      *failures += test_mesh_private_object_crypto(); }
    { extern int test_mesh_private_object_grant_pipeline(void);
      *failures += test_mesh_private_object_grant_pipeline(); }
    { extern int test_mesh_private_object_root(void);
      *failures += test_mesh_private_object_root(); }
    { extern int test_mesh_private_object_frame(void);
      *failures += test_mesh_private_object_frame(); }
    { extern int test_mesh_private_object_stage(void);
      *failures += test_mesh_private_object_stage(); }
    { extern int test_mesh_private_object_schedule(void);
      *failures += test_mesh_private_object_schedule(); }
    { extern int test_mesh_private_object_receiver(void);
      *failures += test_mesh_private_object_receiver(); }
    { extern int test_mesh_private_object_admission(void);
      *failures += test_mesh_private_object_admission(); }
    { extern int test_wallet_metadata_encryption(void);
      *failures += test_wallet_metadata_encryption(); }
    { extern int test_transaction_intent(void);
      *failures += test_transaction_intent(); }
    { extern int test_node_config_file(void);
      *failures += test_node_config_file(); }
    *failures += test_scan_util();
    *failures += test_tor();
    { extern int test_onion_bootstrap(void);
      *failures += test_onion_bootstrap(); }
    { extern int test_onion_directory(void);
      *failures += test_onion_directory(); }
    { extern int test_onion_persistence(void);
      *failures += test_onion_persistence(); }
    { extern int test_onion_stream(void);
      *failures += test_onion_stream(); }
    { extern int test_onion_stop(void);
      *failures += test_onion_stop(); }
    { extern int test_onion_bridge(void);
      *failures += test_onion_bridge(); }
    { extern int test_cold_start_sync(void);
      *failures += test_cold_start_sync(); }
    { extern int test_kill9_recovery(void);
      *failures += test_kill9_recovery(); }
    { extern int test_shielded_payment_gate(void);
      *failures += test_shielded_payment_gate(); }
    { extern int test_store_e2e_gate(void);
      *failures += test_store_e2e_gate(); }
    { extern int test_store_e2e_shielded(void);
      *failures += test_store_e2e_shielded(); }
    { extern int test_soak_harness(void);
      *failures += test_soak_harness(); }
}

/* Full-suite part 2: consensus edge cases and defensive gap finish-drives. */
static void run_full_suite_consensus_edges(int *failures)
{
    /* Consensus edge-case coverage (boundary / overflow / known-CVE patterns) */
    { extern int test_script_interp_edge(void);  *failures += test_script_interp_edge(); }
    { extern int test_script_interp_edges(void); *failures += test_script_interp_edges(); }
    { extern int test_sighash_edge(void);         *failures += test_sighash_edge(); }
    { extern int test_sighash_malleability(void); *failures += test_sighash_malleability(); }
    { extern int test_sigops_edge(void);          *failures += test_sigops_edge(); }
    { extern int test_check_tx_edge(void);        *failures += test_check_tx_edge(); }
    { extern int test_check_block_edge(void);     *failures += test_check_block_edge(); }
    { extern int test_amount_subsidy_edge(void);  *failures += test_amount_subsidy_edge(); }
    /* Forward-facing schedule digest: catches a rule gated on a height we
     * have not reached, which every past-facing check passes by construction. */
    { extern int test_consensus_rule_sweep(void); *failures += test_consensus_rule_sweep(); }
    { extern int test_clientversion_format(void); *failures += test_clientversion_format(); }
    { extern int test_locktime_edge(void);        *failures += test_locktime_edge(); }
    /* Consensus-parity round-3 lock-in pins (assert CURRENT zcl23-vs-zclassicd
     * behavior so a future tightening flips a test deliberately). */
    { extern int test_pow_diffadj_precedence(void);       *failures += test_pow_diffadj_precedence(); }
    { extern int test_difficulty_adjustment_adversarial(void); *failures += test_difficulty_adjustment_adversarial(); }
    { extern int test_bip34_coinbase_height_parity(void); *failures += test_bip34_coinbase_height_parity(); }
    /* MVP "it works" gate: one mined block through the reducer front door */
    { extern int test_reducer_block_ingest_gate(void); *failures += test_reducer_block_ingest_gate(); }
    /* MVP C2/C4 hermetic slices (self-skip without ZCL_STRESS_TESTS) */
    { extern int test_onion_bootstrap_slice(void);  *failures += test_onion_bootstrap_slice(); }
    { extern int test_shielded_receive_slice(void); *failures += test_shielded_receive_slice(); }
    { extern int test_shielded_receive_persist(void); *failures += test_shielded_receive_persist(); }
    { extern int test_reducer_forward_progress_gate(void); *failures += test_reducer_forward_progress_gate(); }
    { extern int test_parity_slice(void);           *failures += test_parity_slice(); }
    *failures += test_event();
    *failures += test_download();
    *failures += test_consensus();
    *failures += test_policy();
    *failures += test_wallet_view();
    *failures += test_fast_sync();
    *failures += test_fast_sync_coins_export();
    *failures += test_fast_sync_coins_artifact();
    *failures += test_block_scan();
    *failures += test_node_health_service();
    *failures += test_syncdiag_rpc();
    *failures += test_rpc_safety();
    *failures += test_rpc_service_restart();
    *failures += test_rpc_readiness_classes();
    *failures += test_projection_warmup();
    *failures += test_frontend_async();
    *failures += test_boot_bundle_landed();
    *failures += test_chain_state_repo();
    *failures += test_chain_evidence_controller();
    { extern int test_chain_evidence_store_load(void);
      *failures += test_chain_evidence_store_load(); }
    *failures += test_chain_evidence_live_advance();
    *failures += test_long_op();
    *failures += test_agent_copy_prove();
    *failures += test_agent_test();
    *failures += test_source_identity_authority();
    *failures += test_recovery_policy();
    *failures += test_oracle_policy();
    *failures += test_quorum_oracle();
    *failures += test_db_txn();
    { extern int test_model_capability(void); *failures += test_model_capability(); }
    *failures += test_model_fields();
    *failures += test_sync_service();
    *failures += test_node_db_catchup_service();
    { extern int test_catchup_parallel_cold(void);
      *failures += test_catchup_parallel_cold(); }
    *failures += test_node_db_projection_heal();
    *failures += test_wallet_witness_advance();
    *failures += test_catchup_lifecycle_service();
    *failures += test_sync_state_fsm();
    *failures += test_heartbeat();
    *failures += test_memory_pressure();
    *failures += test_zmath();
    *failures += test_block_source_policy();
    { extern int test_chain_advance_atomicity(void);
      *failures += test_chain_advance_atomicity(); }
    *failures += test_block_source_policy_status_json();
    *failures += test_snapshot_sync_service();
    *failures += test_snapshot_serve_loopback();
    *failures += test_block_swarm_loopback();
    *failures += test_file_controller();
    *failures += test_file_ops();
    *failures += test_file_tree_ops();
    *failures += test_spawn();
    *failures += test_integrity();
    *failures += test_rolling_anchor_service();
    *failures += test_protocols();
    *failures += test_chain_restore_planner();
    *failures += test_chain_restore_service();
    *failures += test_chain_activation_controller();
    *failures += test_hotswap_loader();
    *failures += test_hotswap_simnet();
    *failures += test_hotswap_module();
    *failures += test_hotswap_module_v2();
    *failures += test_hotswap_policy_module();
    *failures += test_hotswap_service_registry();
    { extern int test_hotswap_shelf(void); *failures += test_hotswap_shelf(); }
    { extern int test_hotswap_rollback(void); *failures += test_hotswap_rollback(); }
    { extern int test_reflex_runner(void); *failures += test_reflex_runner(); }
    *failures += test_dev_platform();
    { extern int test_contrib_harvest(void);
      *failures += test_contrib_harvest(); }
    { extern int test_contrib_roi_freshness(void); *failures += test_contrib_roi_freshness(); }
    { extern int test_dev_contrib_qualify(void);
      *failures += test_dev_contrib_qualify(); }
    { extern int test_dev_contrib_verdict_cmd(void);
      *failures += test_dev_contrib_verdict_cmd(); }
    { extern int test_dev_contrib_sync_cmd(void);
      *failures += test_dev_contrib_sync_cmd(); }
    { extern int test_dev_contrib_qualify_cmd(void);
      *failures += test_dev_contrib_qualify_cmd(); }
    { extern int test_dev_platform_shard_01(void);
      extern int test_dev_platform_shard_02(void);
      extern int test_dev_platform_shard_03(void);
      extern int test_dev_platform_shard_04(void);
      extern int test_dev_platform_shard_05(void);
      extern int test_dev_platform_shard_06(void);
      extern int test_dev_platform_shard_07(void);
      extern int test_dev_platform_shard_08(void);
      *failures += test_dev_platform_shard_01();
      *failures += test_dev_platform_shard_02();
      *failures += test_dev_platform_shard_03();
      *failures += test_dev_platform_shard_04();
      *failures += test_dev_platform_shard_05();
      *failures += test_dev_platform_shard_06();
      *failures += test_dev_platform_shard_07();
      *failures += test_dev_platform_shard_08();
    }
    *failures += test_command_registry_catalog();
    { extern int test_command_outcome(void); *failures += test_command_outcome(); }
    *failures += test_command_registry_latency();
    *failures += test_native_api_contract();
    *failures += test_leaf_smoke();
    *failures += test_path_util();
    { extern int test_path_norm(void); *failures += test_path_norm(); }
    *failures += test_compiler_diag();
    *failures += test_source_edits();
    *failures += test_tar_header();
    *failures += test_build_node_tool_shared_objs();
    *failures += test_metric_alerts();
    *failures += test_db_validators();
    *failures += test_peer_scoring();
    *failures += test_peer_bandwidth();
    *failures += test_peer_lifecycle();
    *failures += test_peer_identity_hostkey();
    *failures += test_secrets_hygiene();
    *failures += test_block_index_integrity();
    *failures += test_block_map_grow_phashblock();
    *failures += test_block_successor();
    *failures += test_key_hostile_wif();
}

/* Full-suite part 3: defensive and consensus-regression tests. */
static void run_full_suite_defensive_gaps(int *failures)
{
    /* Subsection 5/6 finish-drive: defensive + consensus unit-test gaps. */
    *failures += test_block_locator_bounds();
    *failures += test_block_map_grow_collision();
    *failures += test_block_map_keyless();
    *failures += test_connect_node_locked();
    *failures += test_stream_read_no_overflow();
    *failures += test_transaction_deserialize_count_amplification();
    *failures += test_block_deserialize_txcount_amplification();
    *failures += test_fast_sync_serve_chunk_db_clamps();
    *failures += test_connman_node_count_locked();
    *failures += test_fees_oom();
    *failures += test_fees_oom_inject();
    *failures += test_multisig_consensus_branches();
    *failures += test_parse_script_oversize_hex();
    *failures += test_script_num_minimal_encoding();
    /* Subsection 3 finish-drive: crypto KAT + consensus regression-seal tests. */
    *failures += test_domain_consensus_pow_seal_matrix();
    *failures += test_domain_consensus_pow_seal_powlimit_floor();
    *failures += test_domain_consensus_pow_seal_malformed_paths();
    *failures += test_domain_consensus_pow_seal_deterministic();
    *failures += test_checkpoints_progress_boundary_crossover();
    *failures += test_checkpoints_progress_zero_defenses();
    *failures += test_checkpoints_progress_sigcheck_factor();
    *failures += test_checkpoints_progress_regression_seal();
    *failures += test_equihash_null_guards();
    *failures += test_equihash_solution_size_demux();
    *failures += test_equihash_blake2b_state_seal();
    *failures += test_equihash_serialization_matches_independent_rebuild();
    *failures += test_equihash_legacy_wrapper_regression_seal();
    *failures += test_coins_amount_codec_roundtrip();
    *failures += test_coins_amount_codec_boundary_exponents();
    *failures += test_coins_amount_codec_digit_preservation();
    *failures += test_coins_amount_codec_regression_seal();
    *failures += test_hkdf_sha256_rfc5869();
    *failures += test_hkdf_sha3_256();
    { extern int test_sponge_aead(void);
      *failures += test_sponge_aead(); }
    *failures += test_x25519_safe();
    *failures += test_noise_nk_handshake();
    *failures += test_noise_xx_handshake();
    *failures += test_noise_xxhfs_handshake();
    *failures += test_session_transport();
    *failures += test_noise_transport_parity();
    *failures += test_hmac_sha512_kat_rfc4231_jefe();
    *failures += test_hmac_sha512_kat_oversized_key();
    *failures += test_hmac_sha512_empty_message();
    *failures += test_hmac_sha512_multiblock_stateful_write();
    *failures += test_hmac_sha512_key_len_128_boundary();
    *failures += test_pbkdf2_sha512_rfc_vector();
    *failures += test_pbkdf2_sha512_multiblock();
    *failures += test_pbkdf2_sha512_high_iterations();
    *failures += test_pbkdf2_sha512_empty_inputs();
    *failures += test_pbkdf2_sha512_one_byte_output();
    *failures += test_sha512_isa_parity();
}

/* Full-suite part 4: sapling/script/wallet regressions, simnet, domain
 * consensus and later integration tests. */
static void run_full_suite_crypto_and_wallet(int *failures)
{
    /* Drive 4 finish-drive: sapling/script/wallet pedantic regression tests. */
    *failures += test_sapling_address_hash_fields();
    *failures += test_sprout_address_hash_fields();
    *failures += test_sapling_sprout_hash_idempotence_and_distinct();
    *failures += test_sprout_spending_key_viewing_key();
    *failures += test_note_encryption_kdf_domain_separation();
    *failures += test_note_encryption_prf_ock_known_answer();
    *failures += test_note_encryption_sapling_kdf_arg_order_distinct();
    *failures += test_note_encryption_sapling_kdf_avalanche();
    *failures += test_note_encryption_sapling_kdf_known_answer();
    *failures += test_note_encryption_sprout_kdf_avalanche();
    *failures += test_note_encryption_sprout_kdf_known_answer();
    *failures += test_note_encryption_sprout_kdf_nonce_sweep();
    *failures += test_zip32_default_diversifier_deterministic();
    *failures += test_zip32_default_diversifier_is_ff1_of_settled_index();
    *failures += test_zip32_diversifier_advances_index_in_place();
    *failures += test_zip32_diversifier_distinct_keys_distinct_output();
    *failures += test_zip32_diversifier_index_boundaries();
    *failures += test_zip32_diversifier_skips_invalid_indices();
    *failures += test_zip32_ff1_radix2_deterministic();
    *failures += test_script_interp_altstack_conditional();
    *failures += test_script_interp_op2rot_order();
    *failures += test_script_interp_oppick_bounds();
    *failures += test_script_interp_oproll_semantics();
    *failures += test_script_interp_optuck_insert();
    *failures += test_script_interp_overflow_boundary();
    *failures += test_wallet_backup();
    { extern int test_wallet_canary(void); *failures += test_wallet_canary(); }
    { extern int test_wallet_db_cli(void);
      *failures += test_wallet_db_cli(); }
    { extern int test_wallet_db_separation(void);
      *failures += test_wallet_db_separation(); }
    { extern int test_wallet_persistence_cycle(void);
      *failures += test_wallet_persistence_cycle(); }
    { extern int test_wallet_flush_rollback(void);
      *failures += test_wallet_flush_rollback(); }
    { extern int test_dep_audit_target(void);
      *failures += test_dep_audit_target(); }
    { extern int test_dbquery_secret_denylist(void);
      *failures += test_dbquery_secret_denylist(); }
    *failures += test_log_json();
    *failures += test_http_middleware();
    *failures += test_rpc_timeout();
    *failures += test_rpc_metrics();
    *failures += test_wallet_keystore();
    *failures += test_wallet_sqlite_enc();
    { extern int test_zcl_result(void); *failures += test_zcl_result(); }
    { extern int test_netaddr_classify(void);
      *failures += test_netaddr_classify(); }
    { extern int test_wallet_sqlite_open_errors(void);
      *failures += test_wallet_sqlite_open_errors(); }
    { extern int test_watch_only(void); *failures += test_watch_only(); }
    { extern int test_coin_selection(void); *failures += test_coin_selection(); }
    *failures += test_disk_monitor();
    *failures += test_binary_staleness();
    *failures += test_binary_ab_fallback();
    { extern int test_network_monitor(void); *failures += test_network_monitor(); }
    { extern int test_netsplit_detector(void); *failures += test_netsplit_detector(); }
    { extern int test_directory_influence_policy(void); *failures += test_directory_influence_policy(); }
    { extern int test_network_crawler(void); *failures += test_network_crawler(); }
    { extern int test_onion_remote_status(void); *failures += test_onion_remote_status(); }
    *failures += test_db_maintenance();
    { extern int test_storage_housekeeping(void); *failures += test_storage_housekeeping(); }
    *failures += test_mempool_limits();
    *failures += test_addrman_integrity();
    *failures += test_zdir_selection();
    *failures += test_ibd_throttle();
    *failures += test_consensus_reject_events();
    *failures += test_consensus_reject_index();
    *failures += test_blocker_history();
    *failures += test_chain_rollback();
    *failures += test_alerts();
    *failures += test_ws_events();
    *failures += test_trace();
    *failures += test_phgr13_fix();
    *failures += test_sprout_phgr13_kat();
    *failures += test_sprout_groth16_kat();
    *failures += test_transaction_wire_evidence();
    { extern int test_ironwood_spend_auth(void); *failures += test_ironwood_spend_auth(); }
    { extern int test_ironwood_keys(void); *failures += test_ironwood_keys(); }
    { extern int test_wallet_ironwood(void); *failures += test_wallet_ironwood(); }
    { extern int test_ironwood_prover_math(void); *failures += test_ironwood_prover_math(); }
    { extern int test_v6_transparent(void); *failures += test_v6_transparent(); }
    { extern int test_ironwood_merkle_crh(void); *failures += test_ironwood_merkle_crh(); }
    { extern int test_ironwood_note_commitment(void); *failures += test_ironwood_note_commitment(); }
    { extern int test_ironwood_note_frontier(void); *failures += test_ironwood_note_frontier(); }
    { extern int test_ironwood_pallas_field(void); *failures += test_ironwood_pallas_field(); }
    { extern int test_ironwood_pallas_point(void); *failures += test_ironwood_pallas_point(); }
    { extern int test_pallas_constant_time(void); *failures += test_pallas_constant_time(); }
    { extern int test_ironwood_pallas_agreement(void); *failures += test_ironwood_pallas_agreement(); }
    { extern int test_ironwood_public_outgoing(void); *failures += test_ironwood_public_outgoing(); }
    { extern int test_ironwood_frontier_store(void); *failures += test_ironwood_frontier_store(); }
    { extern int test_utxo_apply_ironwood(void); *failures += test_utxo_apply_ironwood(); }
    { extern int test_utxo_apply_ironwood_session(void); *failures += test_utxo_apply_ironwood_session(); }
    { extern int test_utxo_apply_ironwood_history(void); *failures += test_utxo_apply_ironwood_history(); }
    { extern int test_transaction_v6_inspect(void); *failures += test_transaction_v6_inspect(); }
    { extern int test_ironwood_checked_wire(void); *failures += test_ironwood_checked_wire(); }
    { extern int test_ironwood_auth_data_root(void); *failures += test_ironwood_auth_data_root(); }
    { extern int test_ironwood_context_auth(void); *failures += test_ironwood_context_auth(); }
    { extern int test_ironwood_context_domain_matrix(void); *failures += test_ironwood_context_domain_matrix(); }
    *failures += test_rescanwitnesses_diverge_guard();
    *failures += test_gap_fill_frontier_window();
    *failures += test_snark_kat();
    { extern int test_sapling_prover_rng_determinism(void);
      *failures += test_sapling_prover_rng_determinism(); }
    *failures += test_unclean_shutdown_advance();
    { extern int test_no_hardcoded_home(void);
      *failures += test_no_hardcoded_home(); }
    *failures += test_cookie_rotation();
    *failures += test_reorg_safety();
    *failures += test_invalidateblock();
    *failures += test_most_work_selector();
    *failures += test_reorg_parity();
    *failures += test_stage_reorg_unwind_parity();
    *failures += test_coins_wipe_rebuild_reorg();
    *failures += test_utxo_apply_value_balance();
    *failures += test_utxo_apply_unspendable();
    *failures += test_coins_applied_frontier();
    *failures += test_reducer_ingest_e2e();
    *failures += test_reducer_step_drain_harness();
    *failures += test_reducer_ondemand_genesis_seed();
    *failures += test_chain_reorg_adoption();
    *failures += test_chain_reorg_projection_unwind();
    *failures += test_mint_fold_livelock();
    *failures += test_reducer_drain_spin_contract();
    *failures += test_connect_block_self_write();
    *failures += test_simnet_doublespend();
    *failures += test_simnet_chained_tx();
    *failures += test_simnet_block_sigops();
    *failures += test_simnet_duplicate_input();
    *failures += test_simnet_value_inflation();
    *failures += test_simnet_fee_range();
    *failures += test_simnet_empty_vin_vout();
    *failures += test_simnet_input_value_range();
    *failures += test_simnet_sapling_activation();
    *failures += test_simnet_sapling_shielded_send();
    *failures += test_wallet_e2e_regtest();
    *failures += test_wallet_tx_matrix_regtest();
    { extern int test_research_freeze_node(void); *failures += test_research_freeze_node(); }
    { extern int test_research_maturity_node(void); *failures += test_research_maturity_node(); }
    { extern int test_ironwood_template_worker(void); *failures += test_ironwood_template_worker(); }
    *failures += test_simnet_wallet_import_backup();
    *failures += test_simnet_zmsg_onchain();
    *failures += test_coinbase_subsidy_adversarial();
    *failures += test_simnet_fuzz();
    *failures += test_connect_block_sapling_root();
    *failures += test_connect_block_checkdatasig_sigops();
    { extern int test_core_oom_verdicts(void); *failures += test_core_oom_verdicts(); }
    *failures += test_utxo_apply_coinbase_maturity();
    *failures += test_key_scrub();
    *failures += test_block_index_loader();
    *failures += test_wallet_history_export();
    *failures += test_wallet_history_capability();
    *failures += test_file_service_generation();
    *failures += test_wallet_history_provider();
    *failures += test_wallet_history_receive();
    *failures += test_chain_state_validator();
    *failures += test_utxo_recovery_service();
    *failures += test_utxo_reimport_flag();
    *failures += test_connect_tip_hot_loop_exit();
    *failures += test_self_heal_scan_fallback();
    *failures += test_utxo_audit();
    { extern int test_supply_accounting(void);
      *failures += test_supply_accounting(); }
    *failures += test_utxo_parity_service();
    *failures += test_rpc_error_envelope();
    { extern int test_rpc_frontdoor_slots(void);
      *failures += test_rpc_frontdoor_slots(); }
    { extern int test_httpserver_wait(void);
      *failures += test_httpserver_wait(); }
    *failures += test_tx_property();
    *failures += test_workpool();
    *failures += test_app_context();
    *failures += test_service_kernel();
    *failures += test_service_manifest();
    *failures += test_app_checkpoint_manifest();
    { extern int test_thread_registry(void);
      *failures += test_thread_registry(); }
    { extern int test_thread_qos(void);
      *failures += test_thread_qos(); }
    *failures += test_bip113_bip65();
    *failures += test_block_timestamp_adversarial();
    *failures += test_mempool_orphan();
    *failures += test_fee_estimation();
    *failures += test_header_sync();
    *failures += test_header_sync_stall();
    *failures += test_header_range_sched();
    *failures += test_sync_throughput();
    *failures += test_hd_keychain();
    *failures += test_mnemonic();
    *failures += test_bip44();
    *failures += test_compact_blocks();
    *failures += test_dandelion();
    *failures += test_addrman_rebalance();
    *failures += test_block_pruning();
    *failures += test_schema_migration();
    *failures += test_db_migration_idempotent();
    *failures += test_coins_view_atomicity();
    *failures += test_coins_anchor_reconcile_all();
    *failures += test_coins_best_derivation();
    { extern int test_boot_coins_anchor_dual_store_recovery(void);
      *failures += test_boot_coins_anchor_dual_store_recovery(); }
    *failures += test_chain_stall_repro();
    *failures += test_failed_child_cap();
    *failures += test_power_node_contract_spec();
    *failures += test_boot_phase();
    *failures += test_boot_status();
    *failures += test_boot_odelta_scan();
    *failures += test_path_check();
    *failures += test_parse_num();
    { extern int test_duration_parse(void);
      *failures += test_duration_parse(); }
    *failures += test_boot_progress();
    *failures += test_supervisor();
    *failures += test_supervisor_domains();
    *failures += test_supervisor_backstop();
    *failures += test_sd_notify();
    *failures += test_self_heal_supervisor();
    *failures += test_condition_engine();
    *failures += test_block_failed_mask_conditions();
    *failures += test_sync_watchdog_conditions();
    { extern int test_sticky_conditions(void);
      *failures += test_sticky_conditions(); }
    { extern int test_semver(void);
      *failures += test_semver(); }
    { extern int test_mem_pressure(void);
      *failures += test_mem_pressure(); }
    { extern int test_rss_trim(void);
      *failures += test_rss_trim(); }
    { extern int test_token_bucket(void);
      *failures += test_token_bucket(); }
    { extern int test_validation_pack_conditions(void);
      *failures += test_validation_pack_conditions(); }
    { extern int test_sticky_escalator(void);
      *failures += test_sticky_escalator(); }
    { extern int test_stall_totality_matrix(void);
      *failures += test_stall_totality_matrix(); }
    *failures += test_peer_snapshot_conditions();
    *failures += test_snapshot_receive_stalled_condition();
    *failures += test_snapshot_negotiation_stalled_condition();
    *failures += test_snapshot_failed_reset_condition();
    *failures += test_snapshot_complete_resume_condition();
    *failures += test_chain_integrity_failed_condition();
    *failures += test_body_fetch_missing_have_data_condition();
    *failures += test_stale_validate_headers_repair_condition();
    *failures += test_orphan_utxo_above_tip();
    *failures += test_tip_fork_stale();
    *failures += test_block_height_census();
    *failures += test_tip_stall_oracle_rebuild_condition();
    *failures += test_active_chain_extend();
    *failures += test_rebuild_recent();
    *failures += test_torn_index_blocks_tip();
    *failures += test_have_data_unreadable();
    *failures += test_chain_tip_watchdog_bounded_restart();
    *failures += test_blocker();
    *failures += test_cpu_topology();
    *failures += test_runner_admission();
    *failures += test_hw_profile();
    { extern int test_platform_toolchain(void);
      *failures += test_platform_toolchain(); }
    { extern int test_watcher_lease(void);
      *failures += test_watcher_lease(); }
    { extern int test_resident_launch(void);
      *failures += test_resident_launch(); }
    { extern int test_app_playtest_session(void);
      *failures += test_app_playtest_session(); }
    { extern int test_app_preview(void);
      *failures += test_app_preview(); }
    { extern int test_resident_launch_contract(void);
      *failures += test_resident_launch_contract(); }
    { extern int test_resident_confined_run(void);
      *failures += test_resident_confined_run(); }
    { extern int test_package_resident_record(void);
      *failures += test_package_resident_record(); }
    { extern int test_app_image_build(void);
      *failures += test_app_image_build(); }
    { extern int test_app_build_copy(void);
      *failures += test_app_build_copy(); }
    { extern int test_app_receive(void);
      *failures += test_app_receive(); }
    { extern int test_app_receive_ui(void);
      *failures += test_app_receive_ui(); }
    { extern int test_app_host_worker(void);
      *failures += test_app_host_worker(); }
    { extern int test_app_adopt(void);
      *failures += test_app_adopt(); }
    { extern int test_app_kept_journey(void);
      *failures += test_app_kept_journey(); }
    { extern int test_app_open_selected(void);
      *failures += test_app_open_selected(); }
    { extern int test_app_share(void);
      *failures += test_app_share(); }
    { extern int test_app_personalize(void);
      *failures += test_app_personalize(); }
    { extern int test_app_edit(void);
      *failures += test_app_edit(); }
    { extern int test_app_customize(void);
      *failures += test_app_customize(); }
    { extern int test_app_selection(void);
      *failures += test_app_selection(); }
    { extern int test_app_front_door(void);
      *failures += test_app_front_door(); }
    { extern int test_app_front_door_qr(void);
      *failures += test_app_front_door_qr(); }
    { extern int test_app_seed(void);
      *failures += test_app_seed(); }
    { extern int test_app_journey(void);
      *failures += test_app_journey(); }
    { extern int test_app_get(void);
      *failures += test_app_get(); }
    { extern int test_app_offer_v2(void);
      *failures += test_app_offer_v2(); }
    { extern int test_package_local(void);
      *failures += test_package_local(); }
    *failures += test_hw_bench();
    { extern int test_storage_pacing(void);
      *failures += test_storage_pacing(); }
    *failures += test_log_level();
    *failures += test_operator_ux();
    *failures += test_cli_render();
    *failures += test_cli_render_rest();
    { extern int test_cli_render_board(void);
      *failures += test_cli_render_board(); }
    { extern int test_cli_render_work(void);
      *failures += test_cli_render_work(); }
    { extern int test_cli_render_fleet(void);
      *failures += test_cli_render_fleet(); }
    { extern int test_cli_render_wallet(void);
      *failures += test_cli_render_wallet(); }
    { extern int test_cli_render_net(void);
      *failures += test_cli_render_net(); }
    *failures += test_service_state();
    *failures += test_service_state_driver();
    *failures += test_clock();
    *failures += test_time_authority();
    *failures += test_time_select();
    *failures += test_rvplat();
    *failures += test_rng();
    { extern int test_os_proc(void);
      *failures += test_os_proc(); }
    *failures += test_seed_tape();
    *failures += test_postmortem();
    *failures += test_chaos_harness();
    *failures += test_stage();
    *failures += test_stage_anchor();
    *failures += test_mailbox();
    *failures += test_mailbox_adoption();
    *failures += test_projection();
    *failures += test_projection_adoption();
    *failures += test_projection_receipt();
    *failures += test_projection_consumer();
    *failures += test_progress_store();
    *failures += test_progress_store_open_sizing();
    { extern int test_storage_memory_profile(void);
      *failures += test_storage_memory_profile(); }
    *failures += test_coins_kv_read_snapshot();
    *failures += test_event_log();
    *failures += test_event_log_kill9();
    *failures += test_event_log_benchmark();
    *failures += test_mempool_projection();
    *failures += test_peers_projection();
    { extern int test_topology_store(void);
      *failures += test_topology_store(); }
    *failures += test_wallet_projection();
    *failures += test_small_projections();
    { extern int test_coins_view_kv(void);
      *failures += test_coins_view_kv(); }
    *failures += test_block_index_projection();
    { extern int test_block_index_projection_shard_01(void);
      extern int test_block_index_projection_shard_02(void);
      extern int test_block_index_projection_shard_03(void);
      extern int test_block_index_projection_shard_04(void);
      extern int test_block_index_projection_shard_05(void);
      extern int test_block_index_projection_shard_06(void);
      extern int test_block_index_projection_shard_07(void);
      extern int test_block_index_projection_shard_08(void);
    *failures += test_block_index_projection_shard_01();
    *failures += test_block_index_projection_shard_02();
    *failures += test_block_index_projection_shard_03();
    *failures += test_block_index_projection_shard_04();
    *failures += test_block_index_projection_shard_05();
    *failures += test_block_index_projection_shard_06();
    *failures += test_block_index_projection_shard_07();
    *failures += test_block_index_projection_shard_08();
    }
    *failures += test_block_index_rebuild();
    *failures += test_block_index_topup();
    *failures += test_block_index_node_db_topup();
    *failures += test_block_index_parity_dump();
    *failures += test_projection_replay_invariant();
    *failures += test_block_status_event_restart_proof();
    *failures += test_header_admit_stage();
    *failures += test_header_probe_poll();
    *failures += test_validate_headers_stage();
    *failures += test_body_fetch_stage();
    *failures += test_body_persist_stage();
    *failures += test_created_outputs_index();
    *failures += test_coins_kv();
    { extern int test_coins_kv_reset_for_reseed(void);
      *failures += test_coins_kv_reset_for_reseed(); }
    { extern int test_utxo_mirror_sync(void);
      *failures += test_utxo_mirror_sync(); }
    { extern int test_utxo_mirror_rewind(void); *failures += test_utxo_mirror_rewind(); }
    *failures += test_seal_kv();
    *failures += test_sha3_sidecar_io();
    *failures += test_seal_ratify();
    { extern int test_seal_rewind(void); *failures += test_seal_rewind(); }
    { extern int test_appb_bundle(void);
      *failures += test_appb_bundle(); }
    { extern int test_package_release_pq(void); *failures += test_package_release_pq(); }
    { extern int test_vcs_core(void); *failures += test_vcs_core(); }
    { extern int test_vcs_release(void); *failures += test_vcs_release(); }
    { extern int test_vcs_accept(void); *failures += test_vcs_accept(); }
    { extern int test_dist_compile(void); *failures += test_dist_compile(); }
    { extern int test_mesh_distcc(void); *failures += test_mesh_distcc(); }
    { extern int test_package_capability_claim(void);
      *failures += test_package_capability_claim(); }
    { extern int test_zcode_store(void); *failures += test_zcode_store(); }
    { extern int test_zcode_publish(void); *failures += test_zcode_publish(); }
    { extern int test_zcode_package_fork(void);
      *failures += test_zcode_package_fork(); }
    { extern int test_zcode_package_receive(void);
      *failures += test_zcode_package_receive(); }
    { extern int test_zcode_package_bundle(void);
      *failures += test_zcode_package_bundle(); }
    { extern int test_zcode_package_dev(void); *failures += test_zcode_package_dev(); }
    { extern int test_zcode_package_dev_prepare_budget(void);
      *failures += test_zcode_package_dev_prepare_budget(); }
    { extern int test_zcode_node_command(void);
      *failures += test_zcode_node_command(); }
    { extern int test_peer_dos_fairness(void);
      *failures += test_peer_dos_fairness(); }
    { extern int test_zcode_dev_product(void); *failures += test_zcode_dev_product(); }
    { extern int test_zcode_recipe(void); *failures += test_zcode_recipe(); }
    { extern int test_zcode_contributor(void); *failures += test_zcode_contributor(); }
    { extern int test_zcode_verify(void); *failures += test_zcode_verify(); }
    { extern int test_zcode_attest_transport(void);
      *failures += test_zcode_attest_transport(); }
    { extern int test_zcode_score(void); *failures += test_zcode_score(); }
    { extern int test_zcode_reward(void); *failures += test_zcode_reward(); }
    { extern int test_zcode_rank(void); *failures += test_zcode_rank(); }
    { extern int test_zcode_discovery_rank(void);
      *failures += test_zcode_discovery_rank(); }
    { extern int test_zcode_seed_election(void);
      *failures += test_zcode_seed_election(); }
    { extern int test_zcode_dht(void); *failures += test_zcode_dht(); }
    { extern int test_zcode_dht_delegation(void);
      *failures += test_zcode_dht_delegation(); }
    { extern int test_zcode_dht_msgs(void); *failures += test_zcode_dht_msgs(); }
    { extern int test_peer_wire_canonical(void);
      *failures += test_peer_wire_canonical(); }
    { extern int test_zcode_dht_record(void);
      *failures += test_zcode_dht_record(); }
    { extern int test_zcode_sovereignty_policy(void);
      *failures += test_zcode_sovereignty_policy(); }
    { extern int test_zcode_dht_service(void);
      *failures += test_zcode_dht_service(); }
    { extern int test_zcode_dht_lookup(void);
      *failures += test_zcode_dht_lookup(); }
    { extern int test_zcode_dht_model(void);
      *failures += test_zcode_dht_model(); }
    { extern int test_zcode_dht_frame_auth(void);
      *failures += test_zcode_dht_frame_auth(); }
    { extern int test_zcode_badge(void); *failures += test_zcode_badge(); }
    { extern int test_zcode_policy(void); *failures += test_zcode_policy(); }
    { extern int test_zcode_public_shape(void);
      *failures += test_zcode_public_shape(); }
    { extern int test_zcode_swarm(void); *failures += test_zcode_swarm(); }
    { extern int test_zcode_swarm_net(void); *failures += test_zcode_swarm_net(); }
    { extern int test_zcode_swarm_complete(void);
      *failures += test_zcode_swarm_complete(); }
    { extern int test_zcode_swarm_dht(void); *failures += test_zcode_swarm_dht(); }
    { extern int test_zcode_fetch(void); *failures += test_zcode_fetch(); }
    { extern int test_zcode_site(void); *failures += test_zcode_site(); }
    { extern int test_zcode_add(void); *failures += test_zcode_add(); }
    { extern int test_fastobj_carrier(void);
      *failures += test_fastobj_carrier(); }
    { extern int test_zcode_science(void); *failures += test_zcode_science(); }
    { extern int test_zcode_science_store(void);
      *failures += test_zcode_science_store(); }
    { extern int test_ontology(void); *failures += test_ontology(); }
    { extern int test_story_graph(void); *failures += test_story_graph(); }
    { extern int test_ontology_manifest_rules(void);
      *failures += test_ontology_manifest_rules(); }
    { extern int test_ontology_vocabulary(void);
      *failures += test_ontology_vocabulary(); }
    { extern int test_fleet_facts(void); *failures += test_fleet_facts(); }
    { extern int test_fleet_roles(void); *failures += test_fleet_roles(); }
    { extern int test_fleet_role_enforcement(void);
      *failures += test_fleet_role_enforcement(); }
    { extern int test_zcode_benchmark_exec(void);
      *failures += test_zcode_benchmark_exec(); }
    { extern int test_zcode_discovery_projection(void);
      *failures += test_zcode_discovery_projection(); }
    { extern int test_metaverse_catalog(void); *failures += test_metaverse_catalog(); }
    { extern int test_metaverse_view_state(void); *failures += test_metaverse_view_state(); }
    { extern int test_site_routes(void); *failures += test_site_routes(); }
    { extern int test_install_sh_site(void); *failures += test_install_sh_site(); }
    { extern int test_mesh_observation(void); *failures += test_mesh_observation(); }
    { extern int test_mind(void); *failures += test_mind(); }
    { extern int test_mesh_observation_compose(void); *failures += test_mesh_observation_compose(); }
    { extern int test_space(void); *failures += test_space(); }
    { extern int test_space_scout(void); *failures += test_space_scout(); }
    { extern int test_vcs_devloop(void); *failures += test_vcs_devloop(); }
    { extern int test_testcache(void); *failures += test_testcache(); }
    *failures += test_nullifier_kv();
    *failures += test_sapling_nullifier_adversarial();
    *failures += test_stage_repair();
    { extern int test_always_sync_selfheal(void);
      *failures += test_always_sync_selfheal(); }
    *failures += test_script_validate_stage();
    *failures += test_script_validate_contextual_gate();
    *failures += test_proof_validate_stage();
    *failures += test_mint_skip_crypto();
    *failures += test_mint_anchor_preflight();
    *failures += test_utxo_apply_stage();
    *failures += test_utxo_apply_crash_replay();
    *failures += test_tip_finalize_stage();
    *failures += test_tip_finalize_post_step();
    *failures += test_reducer_frontier();
    { extern int test_offline_datadir_query(void);
      *failures += test_offline_datadir_query(); }
    { extern int test_read_leaf_no_datadir_write(void);
      *failures += test_read_leaf_no_datadir_write(); }
    { extern int test_wallet_boot_birthday(void);
      *failures += test_wallet_boot_birthday(); }
    { extern int test_wallet_phrase_never_logged(void);
      *failures += test_wallet_phrase_never_logged(); }
    { extern int test_wallet_phrase_rpc(void);
      *failures += test_wallet_phrase_rpc(); }
    { extern int test_wallet_recovery_safety(void);
      *failures += test_wallet_recovery_safety(); }
    *failures += test_wallet_lock_shielded();
    *failures += test_wallet_diversified_receive();
    *failures += test_simnet_wallet_diversified_send();
    { extern int test_wallet_create(void);
      extern int test_wallet_create_shard_01(void);
      extern int test_wallet_create_shard_02(void);
      extern int test_wallet_create_shard_03(void);
      extern int test_wallet_create_shard_04(void);
      *failures += test_wallet_create();
      *failures += test_wallet_create_shard_01();
      *failures += test_wallet_create_shard_02();
      *failures += test_wallet_create_shard_03();
      *failures += test_wallet_create_shard_04(); }
    { extern int test_hstar_integrity(void);
      *failures += test_hstar_integrity(); }
    { extern int test_install_verb_warm(void);
      *failures += test_install_verb_warm(); }
    *failures += test_always_sync_chaos();
    { extern int test_always_sync_lifecycle(void);
      *failures += test_always_sync_lifecycle(); }
    { extern int test_reindex_sparse_bodies(void);
      *failures += test_reindex_sparse_bodies(); }
    *failures += test_waitforheight_provable();
    *failures += test_rpc_chaininfo_nodb();
    *failures += test_utxo_build_identity();
    *failures += test_refold_progress_floor();
    *failures += test_refold_cadence();
    *failures += test_refold_rate_verdict();
    *failures += test_catchup_cadence();
    { extern int test_stage_dump_trylock(void);
      *failures += test_stage_dump_trylock(); }
    { extern int test_agent_posture_trylock(void);
      *failures += test_agent_posture_trylock(); }
    { extern int test_operator_needed_policy(void);
      *failures += test_operator_needed_policy(); }
    { extern int test_subsystem_snapshot(void);
      *failures += test_subsystem_snapshot(); }
    { extern int test_rom_compile_status(void);
      *failures += test_rom_compile_status(); }
    { extern int test_rom_watch_loop(void);
      *failures += test_rom_watch_loop(); }
    { extern int test_mesh_terminal_attach(void);
      *failures += test_mesh_terminal_attach(); }
    { extern int test_reindex_epilogue(void);
      *failures += test_reindex_epilogue(); }
    { extern int test_snapshot_boot_seed(void);
      *failures += test_snapshot_boot_seed(); }
    *failures += test_chain_linkage_check();
    *failures += test_invariant_sentinel();
    *failures += test_seed_integrity_gate();
    *failures += test_seed_torn_import_gate();
    *failures += test_mirror_divergence_locator();
    *failures += test_log_throttle();
    *failures += test_log_macros_in();
    *failures += test_log_macros_in_base();
    *failures += test_reducer_frontier_reconcile_light();
    *failures += test_reducer_stage_fuzz();
    *failures += test_reducer_ingest_e2e();
    *failures += test_reducer_step_drain_harness();
    *failures += test_reducer_ondemand_genesis_seed();
    *failures += test_mint_fold_livelock();
    *failures += test_reducer_drain_spin_contract();
    *failures += test_stage_reducer_unwedge();
    { extern int test_repair_marker(void);
      *failures += test_repair_marker(); }
    *failures += test_stage_repair_coin_backfill();
    { extern int test_stage_anchor_frontier_cap(void);
      *failures += test_stage_anchor_frontier_cap(); }
    { extern int test_sapling_anchor_frontier_condition(void);
      *failures += test_sapling_anchor_frontier_condition(); }
    { extern int test_shielded_sync_strength(void);
      *failures += test_shielded_sync_strength(); }
    { extern int test_stage_repair_script_refill(void);
      *failures += test_stage_repair_script_refill(); }
    { extern int test_stage_repair_tipfin_backfill(void);
      *failures += test_stage_repair_tipfin_backfill(); }
    { extern int test_reorg_residue_tipfin_replace(void);
      *failures += test_reorg_residue_tipfin_replace(); }
    { extern int test_stage_rederive_range(void);
      *failures += test_stage_rederive_range(); }
    { extern int test_utxo_apply_upstream_hole(void);
      *failures += test_utxo_apply_upstream_hole(); }
    { extern int test_lcc_write_rules(void);
      *failures += test_lcc_write_rules(); }
    { extern int test_reducer_reconcile_witness(void);
      *failures += test_reducer_reconcile_witness(); }
    { extern int test_recovery_no_worse(void);
      *failures += test_recovery_no_worse(); }
    *failures += test_process_block_revalidate();
    *failures += test_domain_consensus_verify();
    *failures += test_domain_consensus_subsidy();
    *failures += test_domain_consensus_pow();
    *failures += test_domain_consensus_sigops();
    *failures += test_domain_consensus_script_standard();
    *failures += test_domain_consensus_tx_structural();
    *failures += test_domain_consensus_sapling_structural();
    *failures += test_domain_consensus_sighash();
    *failures += test_domain_consensus_check_block();
    *failures += test_domain_consensus_equihash();
    *failures += test_domain_consensus_script_interp();
    *failures += test_domain_consensus_coins_math();
    *failures += test_domain_consensus_checkpoints();
    *failures += test_domain_consensus_locktime();
    *failures += test_tx_expiry_locktime_adversarial();
    *failures += test_domain_consensus_upgrades();
    *failures += test_domain_consensus_coinbase();
    *failures += test_domain_consensus_header_accept();
    *failures += test_domain_wallet_key_derivation();
    *failures += test_domain_wallet_mnemonic();
    *failures += test_domain_encoding_base58();
    *failures += test_domain_encoding_bech32();
    *failures += test_bech32m();
    *failures += test_block_log_file();
    *failures += test_block_log_legacy();
    { extern int test_mesh_tun_device_port(void); *failures += test_mesh_tun_device_port(); }
    *failures += test_https_deferred_start();
    *failures += test_listener_bind();
    *failures += test_replay_verify();
    *failures += test_utxo_snapshot_inmem();
    *failures += test_hodl_history_port();
    *failures += test_node_health_store_port();
    *failures += test_db_maintenance_port();
    *failures += test_wallet_backup_port();
    *failures += test_snapshot_store_port();
    *failures += test_block_index_sidecar_port();
    *failures += test_block_index_flat_inplace();
    *failures += test_wallet_view_port();
    *failures += test_bg_hash_verify_store_port();
    *failures += test_bg_validation_store_port();
    { extern int test_bg_validation_script_pool(void);
      *failures += test_bg_validation_script_pool(); }
    *failures += test_zslp_store_port();
    { extern int test_zswap_quote(void); *failures += test_zswap_quote(); }
    { extern int test_zswap_yardsale(void); *failures += test_zswap_yardsale(); }
    { extern int test_zswap_ceremony(void); *failures += test_zswap_ceremony(); }
    { extern int test_yardsale_app(void); *failures += test_yardsale_app(); }
    { extern int test_yardsale_wallet(void); *failures += test_yardsale_wallet(); }
    *failures += test_make_lint_gates_family();
    *failures += test_multisig();
    *failures += test_rpc_auth_hardening();
    *failures += test_agent_rest_v1();
    { extern int test_agent_rest_blocks(void); *failures += test_agent_rest_blocks(); }
    { extern int test_agent_rest_contrib_sse(void); *failures += test_agent_rest_contrib_sse(); }
    { extern int test_agent_rest_contrib_stats(void); *failures += test_agent_rest_contrib_stats(); }
    { extern int test_agent_rest_contrib_badge(void); *failures += test_agent_rest_contrib_badge(); }
    { extern int test_agent_rest_contrib_missions(void); *failures += test_agent_rest_contrib_missions(); }
    *failures += test_disk_block_io();
    *failures += test_msg_handlers();
    *failures += test_process_headers_adversarial();
    *failures += test_getheaders_serve_fallback();
    { extern int test_legacy_serve_gaps(void); *failures += test_legacy_serve_gaps(); }
    *failures += test_net_handshake_adversarial();
    *failures += test_net_frame_hardening();
    *failures += test_net_ban_persistence();
    *failures += test_net_census();
    { extern int test_peer_disconnect_log(void); *failures += test_peer_disconnect_log(); }
    *failures += test_zclassicd_oracle();
    *failures += test_header_probe();
    *failures += test_header_probe_p2p_fallback();
    { extern int test_lag_slo(void); *failures += test_lag_slo(); }
    { extern int test_soak_attestation(void); *failures += test_soak_attestation(); }
    { extern int test_replay_canary_verdict(void); *failures += test_replay_canary_verdict(); }
    { extern int test_canary_sentinel_watch(void); *failures += test_canary_sentinel_watch(); }
    *failures += test_shielded_spend_slice();
    *failures += test_atomic_commit_ordering();
    *failures += test_coldimport_restart_fragility();
}

/* Full-suite part 5: agent sync architecture contracts and spec stories. */
static void run_full_suite_late_and_specs(int *failures)
{
    { extern int test_onboarding_ux(void); *failures += test_onboarding_ux(); }
    /* Step-0 contracts commit — agent-oriented sync architecture (tidy-fog). */
    { extern int test_sync_reduce(void); *failures += test_sync_reduce(); }
    { extern int test_sync_reduce_invariants(void); *failures += test_sync_reduce_invariants(); }
    { extern int test_sync_reduce_fuzz(void); *failures += test_sync_reduce_fuzz(); }
    { extern int test_sync_reduce_adapter(void); *failures += test_sync_reduce_adapter(); }
    { extern int test_sync_shadow(void); *failures += test_sync_shadow(); }
    { extern int test_zcl_ids(void); *failures += test_zcl_ids(); }
    { extern int test_rom_manifest(void); *failures += test_rom_manifest(); }
    { extern int test_rom_journal_resume(void); *failures += test_rom_journal_resume(); }
    { extern int test_wallet_send_once(void); *failures += test_wallet_send_once(); }
    { extern int test_sync_trust_policy(void); *failures += test_sync_trust_policy(); }
    { extern int test_wallet_spend_rule(void); *failures += test_wallet_spend_rule(); }
    { extern int test_wallet_shield_address(void); *failures += test_wallet_shield_address(); }
    { extern int test_code_capsule(void); *failures += test_code_capsule(); }
    { extern int test_code_packet(void); *failures += test_code_packet(); }
    { extern int test_code_impact(void); *failures += test_code_impact(); }
    { extern int test_code_count(void); *failures += test_code_count(); }
    { extern int test_code_ontology(void); *failures += test_code_ontology(); }
    { extern int test_code_semantic_candidate(void);
      *failures += test_code_semantic_candidate(); }
    { extern int test_code_vector_hint(void); *failures += test_code_vector_hint(); }
    { extern int test_code_merkle(void); *failures += test_code_merkle(); }
    { extern int test_code_closure(void); *failures += test_code_closure(); }
    { extern int test_code_merkle_proof(void);
      *failures += test_code_merkle_proof(); }
    { extern int test_dev_proof_doc_fastpath(void);
      *failures += test_dev_proof_doc_fastpath(); }
    { extern int test_core_seal(void); *failures += test_core_seal(); }
    { extern int test_core_seal_interop(void); *failures += test_core_seal_interop(); }
    { extern int test_code_emitter(void); *failures += test_code_emitter(); }
    { extern int test_fact_writers(void); *failures += test_fact_writers(); }
    { extern int test_fleet_board(void); *failures += test_fleet_board(); }
    { extern int test_fleet_roster_scan(void); *failures += test_fleet_roster_scan(); }
    { extern int test_wallet_note_db_truth(void); *failures += test_wallet_note_db_truth(); }
    { extern int test_wiki_runtime(void); *failures += test_wiki_runtime(); }
    { extern int test_work_card(void); *failures += test_work_card(); }
    { extern int test_lab(void); *failures += test_lab(); }
    { extern int test_wiki_tree(void); *failures += test_wiki_tree(); }
    { extern int test_wiki_code(void); *failures += test_wiki_code(); }
    { extern int test_wiki_docs_install(void); *failures += test_wiki_docs_install(); }
    { extern int test_fleet_wiki_mutation(void); *failures += test_fleet_wiki_mutation(); }
    { extern int test_fleet_wiki_scope(void); *failures += test_fleet_wiki_scope(); }
    { extern int test_fleet_board_bridge(void); *failures += test_fleet_board_bridge(); }
    { extern int test_fleet_board_carriage(void); *failures += test_fleet_board_carriage(); }
    { extern int test_fleet_board_inbox(void); *failures += test_fleet_board_inbox(); }
    { extern int test_fleet_board_thread(void); *failures += test_fleet_board_thread(); }
    { extern int test_fleet_board_prefix(void); *failures += test_fleet_board_prefix(); }
    { extern int test_fleet_board_replication(void); *failures += test_fleet_board_replication(); }
    { extern int test_board_site(void); *failures += test_board_site(); }

    /* Spec-based user story tests */
    *failures += spec_wallet_dashboard();
    *failures += spec_wallet_send();
    *failures += spec_wallet_receive();
    *failures += spec_wallet_shield();
    *failures += spec_wallet_node();
    *failures += spec_wallet_history();
    *failures += spec_wallet_coins();
    *failures += spec_wallet_pulse();
    *failures += spec_wallet_tx_detail();
    *failures += spec_wallet_navigation();
    *failures += spec_wallet_errors();
    *failures += spec_wallet_privacy();
    *failures += spec_wallet_sovereignty();
    *failures += spec_wallet_celebration();
    *failures += spec_wallet_empowerment();
    *failures += spec_wallet_flow();
    *failures += spec_wallet_accessibility();
    *failures += spec_data_hooks();
    *failures += spec_event_observers();
    *failures += spec_state_machine();
    *failures += spec_ux_sierra();
    *failures += spec_html_quality();
    *failures += spec_user_journeys();
    *failures += spec_e2e_wallet();
    *failures += spec_render_audit();
    *failures += spec_smoke();
    *failures += spec_100_stories();
    *failures += spec_consensus_compat();
}

static bool run_only_ironwood_node_e2e(const char *only, int *failures)
{
    if (strcmp(only, "ironwood_node_e2e") != 0) return false;
    extern int test_ironwood_node_e2e(void);
    *failures += test_ironwood_node_e2e();
    return true;
}

int main(int argc, char **argv)
{
    extern void onion_stop_child_exit_if_requested(int, char **);
    onion_stop_child_exit_if_requested(argc, argv);
    /* Narrow sealed-image process fixture dispatch, before global test init. */
    extern void supervised_fixture_exit_if_requested(int argc, char **argv);
    supervised_fixture_exit_if_requested(argc, argv);
    /* Clean-zygote reflex runner re-exec of this binary (exact argv shape),
     * dispatched before any global test init. */
    zcl_reflex_runner_exit_if_requested(argc, argv);
    extern void dlx_selfupgrade_child_exit_if_requested(int, char **);
    dlx_selfupgrade_child_exit_if_requested(argc, argv);
    setbuf(stdout, NULL); /* Unbuffered for test progress visibility */
    int failures = 0;

    test_zcl_isolate_home();

    /* Global init required by many test groups */
    chain_params_select(CHAIN_MAIN);
    ecc_start();
    ecc_verify_init();

    if (argc > 1 && run_simnet_wire_argv_suite(argc, argv, &failures))
        return failures ? 1 : 0;

    /* Developer-only fast loop: ZCL_TEST_ONLY=persistence runs only the
     * persistence-layer regression tests (agent-2 scope) so an iteration
     * doesn't have to wait for the entire 1500-test suite.  Unset or
     * unknown value runs the full suite unchanged. */
    const char *only = getenv("ZCL_TEST_ONLY");
    if ((!only || !*only) && argc > 1)
        only = test_only_from_argv(argc, argv);
    if (only && run_only_ironwood_node_e2e(only, &failures))
        return failures ? 1 : 0;
    if (only && run_only_recovery_and_proving(only, &failures))
        return failures ? 1 : 0;

    run_full_suite_foundation(&failures);
    run_full_suite_consensus_edges(&failures);
    run_full_suite_defensive_gaps(&failures);
    run_full_suite_crypto_and_wallet(&failures);
    run_full_suite_late_and_specs(&failures);

    ecc_verify_destroy();
    ecc_stop();

    printf("\n%s (%d failures)\n",
           failures ? "SOME TESTS FAILED" : "ALL TESTS PASSED", failures);
    return failures ? 1 : 0;
}
