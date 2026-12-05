/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Shared surface of the `make_lint_gates` self-test group: the fixture and
 * gate-script path constants every check plants or execs, plus the
 * declarations of every check function and shared helper.
 *
 * The group is one test — `test_make_lint_gates()` in test_make_lint_gates.c,
 * which owns the entry table and the sandbox worker pool — whose checks are
 * split across lint_gate_*.c by gate family:
 *
 *   lint_gate_helpers.c               file/exec plumbing every check reuses
 *   lint_gate_defensive_selftests.c   raw sqlite3_step, raw malloc, coins
 *                                     lookup guard, observability pairing
 *   lint_gate_shape_selftests.c       file size and long function ratchets,
 *                                     the shape purity gates (E1, E3-E7, E12)
 *   lint_gate_quality_selftests.c     doc, comment and result-type gates
 *                                     (E2, E10, E11, E13, E14, P1-P3, gate 22)
 *   lint_gate_supervision_selftests.c thread and supervisor registration
 *                                     ratchets, hot-swap manifests, blocker
 *                                     escape, the empty-scan meta gate
 *   lint_gate_git_hooks_selftests.c   hook installer scope, refresh, quiet
 *                                     post-commit, bootstrap goal filter
 *   lint_gate_hygiene_selftests.c     git hooks, memory budget, ephemeral
 *                                     fixture filtering, dev-history and
 *                                     uncited-victory prose gates
 *   lint_gate_deploy_contracts.c      deploy proof binding, dev-lane deploy,
 *                                     agent fast CI
 *   lint_gate_native_api_contract.c   the native agent API surface contract
 *   lint_gate_operator_contracts.c    operator diagnostics, operator docs,
 *                                     remote node update, MVP reporters
 *   lint_gate_boot_contracts.c        boot ordering and persistence-ownership
 *                                     contracts
 *   lint_gate_chain_contracts.c       repair-ladder, borrowed-seed, writer
 *                                     frontier and chain-index contracts
 *   lint_gate_receipt_selftests.c     signal contract of the receipt wrapper
 *
 * Internal to that group: only tests/harness/src/lint_gate_*.c and
 * test_make_lint_gates.c include this file. */

#ifndef ZCL_LINT_GATE_SELFTESTS_H
#define ZCL_LINT_GATE_SELFTESTS_H

#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ── fixture and gate-script paths ───────────────────────────────────── */

#define FIXTURE_SRC_REL "tests/harness/fixtures/raw_sqlite_step_fixture.c"
#define FIXTURE_DST_REL "engine/controllers/src/_lint_gate_fixture_tmp.c"
#define NODE_DB_EXEC_FIXTURE_SRC_REL "tests/harness/fixtures/raw_sqlite_exec_node_db_fixture.c"
/* Direct self-test script calls leave ZCL_LINT_PRODUCTION_SCAN unset, so this
 * fixture stays visible to its own gate while production scans and the live
 * dev watcher ignore it. */
#define NODE_DB_EXEC_FIXTURE_DST_REL \
    "engine/controllers/src/_node_db_exec_lint_fixture_probe_tmp.c"
#define COINS_FIXTURE_SRC_REL "tests/harness/fixtures/coins_lookup_guard_fixture.c"
#define COINS_FIXTURE_DST_REL "engine/controllers/src/_coins_lookup_guard_fixture_tmp.c"
#define OBS_FIXTURE_SRC_REL "tests/harness/fixtures/observability_unpaired_stderr_fixture.c"
#define OBS_FIXTURE_DST_REL "engine/controllers/src/_observability_lint_fixture_tmp.c"
#define OBS_OK_FIXTURE_SRC_REL "tests/harness/fixtures/observability_paired_stderr_fixture.c"
#define OBS_OK_FIXTURE_DST_REL "engine/controllers/src/_observability_ok_lint_fixture_tmp.c"
#define RAW_MALLOC_FIXTURE_DST_REL "engine/controllers/src/_raw_malloc_lint_fixture_tmp.c"
#define RAW_MALLOC_OK_FIXTURE_DST_REL "engine/controllers/src/_raw_malloc_ok_lint_fixture_tmp.c"
#define RAW_SQLITE_SCRIPT_REL "build/bin/z23-lint check-raw-sqlite"
#define RAW_MALLOC_SCRIPT_REL "build/bin/z23-lint check-raw-malloc"
#define HOTSWAP_SCOPE_SCRIPT_REL  "build/bin/z23-lint check-hotswap-eligible-scope"
#define HOTSWAP_STATIC_SCRIPT_REL "build/bin/z23-lint check-hotswap-static-state"
#define HOTSWAP_SERVICE_SCRIPT_REL \
    "build/bin/z23-lint check-hotswap-service-islands"
#define HOTSWAP_SERVICE_BAD_MANIFEST_REL \
    "tests/harness/fixtures/hotswap_services_bad.def"
#define HOTSWAP_SERVICE_STALE_CONTRACT_REL \
    "tests/harness/fixtures/hotswap_services_stale_contract.def"
#define HOTSWAP_MANIFEST_REL "engine/composition/hotswap_eligible.def"
#define HOTSWAP_BAD_SCOPE_MANIFEST_REL \
    "tests/harness/fixtures/hotswap_manifest_bad_scope.def"
#define HOTSWAP_BAD_STATIC_MANIFEST_REL \
    "tests/harness/fixtures/hotswap_manifest_bad_static.def"
#define HOTSWAP_NO_MACRO_MANIFEST_REL \
    "tests/harness/fixtures/hotswap_manifest_no_macro.def"
#define HOTSWAP_SWAPPABLE_SCRIPT_REL \
    "build/bin/z23-lint check-hotswap-swappable-shape"
#define HOTSWAP_SWAPPABLE_MANIFEST_REL "engine/composition/hotswap_swappable.def"
#define HOTSWAP_SWAPPABLE_BAD_MANIFEST_REL \
    "tests/harness/fixtures/hotswap_swappable_bad_shape.def"
#define HOTSWAP_SWAPPABLE_NOT_READY_READ_REL \
    "tests/harness/fixtures/hotswap_swappable_not_ready_read.def"
#define HOTSWAP_SWAPPABLE_DUP_LEAF_REL \
    "tests/harness/fixtures/hotswap_swappable_dup_leaf.def"
#define HOTSWAP_SWAPPABLE_BAD_STATIC_REL \
    "tests/harness/fixtures/hotswap_swappable_bad_static.def"
#define HOTSWAP_ISLAND_BAD_SCOPE_REL \
    "tests/harness/fixtures/hotswap_islands_bad_scope.def"
#define HOTSWAP_ISLAND_BAD_STATIC_REL \
    "tests/harness/fixtures/hotswap_islands_bad_static.def"
#define GIT_HOOKS_SCRIPT_REL "build/bin/z23-lint check-git-hooks-installed"
#define PRIV_RECEIPT_SCRIPT_REL \
    "build/bin/z23-lint check-privileged-transition-receipt"
/* Gate — no ordinal comparison of enum sync_trust_state. The gate owns a
 * private Git fixture repo for its trip/recover selftest. */
#define TRUST_ORDER_SCRIPT_REL \
    "build/bin/z23-lint check-sync-state-no-ordinal"
#define GIT_HOOKS_PRE_PUSH_REL "tools/dev/z23_git_hook.c"
/* Fixture path prefixes, not whole paths: these two checks run in the
 * REALROOT lane inside the worker pool and are resolved via repo_path_pid()
 * with the pid. */
#define GIT_HOOKS_PRE_PUSH_FIXTURE_REL \
    "test-tmp/_pre_push_hook_fixture_tmp.c"
#define GIT_HOOKS_PRECOMMIT_REL "tools/githooks/pre-commit"
#define GIT_HOOKS_PRECOMMIT_FIXTURE_REL \
    "test-tmp/_pre_commit_hook_fixture_tmp"
/* Gate — the lint umbrella's two files (Makefile LINT_GATES and gate_commands.def's
 * gate_command() case table) must agree in both directions. Hermetic: its
 * --selftest builds fixture trees under TMPDIR, so it belongs to the REALROOT
 * lane. */
#define LINT_GATE_WIRING_SCRIPT_REL \
    "build/bin/z23-lint check-lint-gate-wiring"
#define NO_DEV_HISTORY_SCRIPT_REL \
    "build/bin/z23-lint check-no-dev-history-in-contracts"
#define NO_DEV_HISTORY_FIXTURE_DST \
    "platform/modules/util/include/util/_dev_history_lint_fixture_tmp.h"
#define NO_DEV_HISTORY_ALLOWLIST_FIXTURE_DST \
    "platform/modules/util/include/util/_dev_history_lint_fixture_test.h"
/* Gate — no uncited victory claim in docs/agent/HANDOFF.md. The scanned doc is
 * overridden via ZCL_LINT_MODE (run_gate_script's 2nd arg), pointing at a
 * planted fixture .md. */
#define NO_UNCITED_VICTORY_SCRIPT_REL \
    "build/bin/z23-lint check-no-uncited-victory"
#define NO_UNCITED_VICTORY_FIXTURE_REL \
    "test-tmp/_uncited_victory_fixture_tmp.md"
#define NO_UNCITED_VICTORY_CITED_FIXTURE_REL \
    "test-tmp/_uncited_victory_cited_fixture_tmp.md"

/* Gate E1 — the file-size policy, a C23 binary (tools/file_size_policy.c).
 * Bands: 800 is the advisory target (silent), 801..1500 an allowed buffer, and
 * over 1500 fails unless carried in the shrink-only legacy baseline. The
 * self-tests pin: buffer-band allowed, over-limit fails, a baselined file that
 * grows fails, and a zero-file scan refuses. */
#define E1_GATE_REL      "build/bin/file_size_policy"
/* Buffer band: planted at 900 lines into app/, this must not fail. */
#define E1_BUFFER_FIXTURE_DST \
    "engine/controllers/src/_e1_size_buffer_fixture_tmp.c"
/* Over the hard limit: planted at 1600 lines into lib/, not in any baseline,
 * this must fail (app/ and lib/ share one policy). */
#define E1_OVER_LIMIT_FIXTURE_DST \
    "engine/modules/storage/src/_e1_size_over_limit_fixture_tmp.c"
/* Baseline-growth and hollow-scan cases run against isolated scan roots and an
 * isolated baseline (SVC_CONV / LONGFN convention). */
#define E1_BASELINE_ENV  "ZCL_FILE_SIZE_POLICY_BASELINE"
#define E1_SCAN_ROOTS_ENV "ZCL_FILE_SIZE_POLICY_SCAN_ROOTS"
#define E1_ISO_SCAN_DIR_REL "test-tmp/_e1_size_iso_scan_dir_tmp"
#define E1_ISO_LEGACY_REL   "test-tmp/_e1_size_iso_scan_dir_tmp/legacy.c"
#define E1_ISO_BASELINE_REL "test-tmp/_e1_size_iso_baseline_tmp.txt"
#define E1_EMPTY_SCAN_DIR_REL "test-tmp/_e1_size_empty_scan_dir_tmp"
#define E1_MISSING_SCAN_DIR_REL "test-tmp/_e1_size_missing_scan_dir_tmp"
/* Gate #12 — check_long_functions.sh over engine/composition/src/ (enforced,
 * ratchet-baselined) and lib/ excl. tests/harness/include/test/ (warn). Both
 * tiers run against an isolated test-tmp/ scan dir + baseline
 * (ZCL_LONGFN_ENFORCED_ROOTS/_BASELINE, ZCL_LONGFN_LIB_ROOTS/_LIB_BASELINE),
 * as SVC_CONV above. */
#define LONGFN_SCRIPT_REL          "build/bin/z23-lint check-long-functions"
#define LONGFN_ENFORCED_DIR_REL    "test-tmp/_longfn_enforced_scan_dir_tmp"
#define LONGFN_ENFORCED_FIXTURE_REL \
    "test-tmp/_longfn_enforced_scan_dir_tmp/fixture.c"
/* A permanent clean sibling file keeps the gate's non-empty-scan floor
 * satisfied once fixture.c is removed during recovery (as SVC_CONV_KEEP_REL). */
#define LONGFN_ENFORCED_KEEP_REL \
    "test-tmp/_longfn_enforced_scan_dir_tmp/keep.c"
#define LONGFN_ENFORCED_BASELINE_REL "test-tmp/_longfn_enforced_baseline_tmp.txt"
#define LONGFN_LIB_DIR_REL         "test-tmp/_longfn_lib_scan_dir_tmp"
#define LONGFN_LIB_FIXTURE_REL     "test-tmp/_longfn_lib_scan_dir_tmp/fixture.c"
#define LONGFN_LIB_KEEP_REL        "test-tmp/_longfn_lib_scan_dir_tmp/keep.c"
#define LONGFN_LIB_BASELINE_REL    "test-tmp/_longfn_lib_baseline_tmp.txt"
#define E9_SCRIPT_REL    "build/bin/z23-lint check-operator-needed-sink"
#define SYSMEM_SCRIPT_REL "build/bin/z23-lint check-systemd-memory-budget"
#define QUALITY_GUARD_TEST_REL "tools/scripts/test_quality_job_guard.sh"
/* ── the two hermetic copy-prove selftests, and how their bound is derived ──
 * Both run through run_gate_script_watched(), whose bound is on SILENCE, not
 * runtime. Neither number below is a runtime budget and neither may be raised
 * to make a failing assertion pass; a failure is a logic verdict with its own
 * exit status.
 *
 * Derivation: each script prints a line per assertion, so the only silent
 * stretches are polling windows, the longest a 20 s sample/deadline window
 * (fresh-boot-weld --deadline=20; import-copy-prove --deadline=15 with 5 s
 * polls). Silences are `sleep N`, which does not stretch under load. 120 s =
 * 6x the longest deliberate silence. Raise it only if a script gains a longer
 * silent poll, and prefer making that poll emit progress. */
#define GATE_SELFTEST_MAX_SILENT_SECS 120
#define GATE_SELFTEST_SILENCE_DERIVATION \
    "Derivation: the script prints a line per assertion; its longest " \
    "deliberate silent window is a ~20s poll loop, so the bound is 6x that. " \
    "It is a silence bound, never a runtime budget."
#define IMPORT_COPY_PROVE_SELFTEST_REL \
    "tools/scripts/import-copy-prove-selftest.sh"
#define FRESH_BOOT_WELD_PROVE_SELFTEST_REL \
    "tools/scripts/fresh-boot-weld-prove-selftest.sh"
/* Gate E14 — condition cooldown re-arm. The script's selftest plants an
 * isolated tmp-dir fixture: a network-dependent COND_CRITICAL condition
 * without cooldown_secs trips exit 2; cooldown-bearing, .progressing-exempt,
 * local-only, WARN-severity and hollow-scan cases stay clean. */
#define CONDITION_COOLDOWN_SCRIPT_REL "build/bin/z23-lint check-condition-cooldown"
#define MARKDOWN_LINK_GATE_BIN "build/bin/z23-lint"
#define FUZZ_ARTIFACT_REPLAY_SCRIPT_REL "build/bin/z23-lint check-fuzz-artifact-ledger"
#define E10_SHAPE_SCRIPT_REL "build/bin/z23-lint check-framework-shape"
/* Same direct-selftest convention as NODE_DB_EXEC_FIXTURE_DST_REL. */
#define E10_SHAPE_FIXTURE_DST \
    "engine/_e10_offshape_fixture_probe_tmp.c"
/* check-telemetry-ontology: the fixture pair is checked in (a .fixture suffix
 * keeps it out of source globs), so the trip case runs against the real
 * ontology and floors. */
#define TELEMETRY_ONTOLOGY_SCRIPT_REL "build/bin/z23-lint check-telemetry-ontology"
#define TELEMETRY_ONTOLOGY_EXTRA_ENV "ZCL_TELEMETRY_SCAN_EXTRA_MANIFEST"
#define TELEMETRY_ONTOLOGY_EXTRA_REL "tools/lint/fixtures/telemetry_scan_extra.txt"
#define TELEMETRY_ONTOLOGY_MANIFEST_ENV "ZCL_TELEMETRY_SCAN_MANIFEST"
/* check-dumper-never-blocks: the script owns its fixture sandbox behind
 * `--selftest`, so this side only dispatches the flag and asserts 0. Covers a
 * blocking primitive inside a `*_dump_state_fill` provider. */
#define DUMPER_BLOCKING_SCRIPT_REL "build/bin/z23-lint check-dumper-never-blocks"
#define E10_SQL_SCRIPT_REL "build/bin/z23-lint check-no-raw-sqlite-in-controllers"
#define E10_SQL_FIXTURE_DST \
    "engine/controllers/src/sync_controller_e10_rawsql_fixture_tmp.c"
#define E10_SQL_SERVICE_FIXTURE_DST \
    "engine/services/src/_e10_receipt_sql_fixture_tmp.c"
#define E11_SCRIPT_REL   "build/bin/z23-lint check-doc-accuracy"
/* Not gitignored: E11's repo-wide prong scans tracked and non-ignored files,
 * so an ignored path would make the trip case vacuous. */
#define E11_FIXTURE_DST  "docs/_e11_doc_count_fixture_tmp.md"
#define MODEL_AR_SCRIPT_REL "build/bin/z23-lint check-model-ar-lifecycle"
#define MODEL_AR_FIXTURE_DST "engine/models/src/_model_ar_lifecycle_fixture_tmp.c"
#define E2_SCRIPT_REL    "build/bin/z23-lint check-one-result-type"
#define E2_FIXTURE_DST   "engine/services/src/_e2_one_result_fixture_tmp.c"
/* Phase 3 shrinking-floor ratchet (sibling to E2): counts exported bool
 * definitions per file. Runs against an isolated test-tmp/ scan dir and
 * baseline (ZCL_SERVICE_RESULT_CONVERGENCE_SCAN_DIR / _BASELINE). */
#define SVC_CONV_SCRIPT_REL   "build/bin/z23-lint check-service-result-convergence"
#define SVC_CONV_SCAN_DIR_REL "test-tmp/_svc_conv_scan_dir_tmp"
#define SVC_CONV_KEEP_REL     "test-tmp/_svc_conv_scan_dir_tmp/keep.c"
#define SVC_CONV_FIXTURE_REL  "test-tmp/_svc_conv_scan_dir_tmp/fixture.c"
#define SVC_CONV_BASELINE_REL "test-tmp/_svc_conv_baseline_tmp.txt"
#define E3_SCRIPT_REL    "build/bin/z23-lint check-shape-includes-header"
#define E3_FIXTURE_DST   "engine/conditions/src/_e3_shape_include_fixture_tmp.c"
#define E4_SCRIPT_REL    "build/bin/z23-lint check-projections-pure"
#define E4_FIXTURE_DST   "engine/modules/storage/src/_e4_pure_fixture_projection.c"
/* Gate #45 — domain/ source purity (hard). The fixture is a domain/ src file
 * with a forbidden include; clean tree exits 0, fixture non-zero. */
#define DOMAIN_PURITY_SCRIPT_REL  "build/bin/z23-lint check-domain-purity"
#define DOMAIN_PURITY_FIXTURE_DST "contexts/wallet/domain/src/_domain_purity_fixture_tmp.c"
/* Gate #49 — inter-shape include direction (ratchet). The fixture is an
 * engine/models/src/ file with an upward #include "services/..."; the clean
 * tree (grandfathered baseline entries) exits 0, the fixture non-zero. */
#define SHAPE_DIR_SCRIPT_REL  "build/bin/z23-lint check-shape-include-direction"
#define SHAPE_DIR_FIXTURE_DST "engine/models/src/_shape_dir_fixture_tmp.c"
#define E5_SCRIPT_REL    "build/bin/z23-lint check-stage-advances-or-blocks"
#define E5_FIXTURE_DST   "engine/jobs/src/_e5_stage_fixture_tmp_stage.c"
#define E6_SCRIPT_REL    "build/bin/z23-lint check-one-write-path"
#define E6_FIXTURE_DST   "engine/services/src/_e6_write_path_fixture_tmp.c"
#define E7_SCRIPT_REL    "build/bin/z23-lint check-no-authoritative-ram-state"
#define E7_FIXTURE_DST   "engine/services/src/_e7_ram_state_fixture_tmp.c"
#define FSUF_SCRIPT_REL  "build/bin/z23-lint check-framework-filename-suffix"
/* A foreign-shape suffix (*_controller) planted under engine/services/src. */
#define FSUF_FIXTURE_DST "engine/services/src/_fsuf_fixture_tmp_controller.c"
/* Gate E13 — check-consensus-parity (hard, no baseline). Scans the consensus
 * trees for a forbidden miner-signaled/versionbits token; the fixture plants
 * the verbatim identifier VersionBitsState. */
#define CONSENSUS_PARITY_SCRIPT_REL "build/bin/z23-lint check-consensus-parity"
#define CONSENSUS_PARITY_FIXTURE_DST \
    "core/modules/validation/src/_consensus_parity_fixture_tmp.c"
/* Gate check-silent-errors-bool — ratchet (shrink-only
 * silent_bool_errors_baseline.txt). Flags a swallowed call-guard failure
 * `if (!some_call(...)) return false;` with no LOG_* and no
 * `// raw-return-ok:` marker. */
#define SILENT_BOOL_SCRIPT_REL "build/bin/z23-lint check-silent-errors-bool"
#define SILENT_BOOL_FIXTURE_DST \
    "engine/services/src/_silent_bool_fixture_tmp.c"
/* Gate P2 (docs/dev/palace-design.md §3) — check-group-purpose. Runs against
 * a test-tmp/ copy of codeindex_group.c (ZCL_GROUP_PURPOSE_SRC). */
#define GRPPURPOSE_SCRIPT_REL      "build/bin/z23-lint check-group-purpose"
#define GRPPURPOSE_REAL_SRC_REL    "cognition/modules/codeindex/src/codeindex_group.c"
#define GRPPURPOSE_OK_FIXTURE_REL  "test-tmp/_group_purpose_fixture_ok_tmp.c"
#define GRPPURPOSE_BAD_FIXTURE_REL "test-tmp/_group_purpose_fixture_bad_tmp.c"
/* Gate P1 (docs/dev/palace-design.md §3) — check-file-purpose. Scans an
 * isolated fixture tree under test-tmp/ (ZCL_FILE_PURPOSE_ROOT); the two
 * canned fixtures live in tests/harness/fixtures/. */
#define FILEPURPOSE_SCRIPT_REL      "build/bin/z23-lint check-file-purpose"
#define FILEPURPOSE_ROOT_REL        "test-tmp/_file_purpose_root_tmp"
#define FILEPURPOSE_PLANT_REL       "test-tmp/_file_purpose_root_tmp/engine/" \
                                    "services/src/_file_purpose_lint_fixture_tmp.c"
#define FILEPURPOSE_BAD_FIXTURE_REL "tests/harness/fixtures/file_purpose_missing_fixture.c"
#define FILEPURPOSE_OK_FIXTURE_REL  "tests/harness/fixtures/file_purpose_present_fixture.c"
/* Gate P3 (docs/dev/palace-design.md §3) — check-no-orphan-placement. Judges
 * an explicit path list (ZCL_ORPHAN_PLACEMENT_FILES) from the path alone, so
 * no file needs to exist on disk. */
#define ORPHAN_SCRIPT_REL "build/bin/z23-lint check-no-orphan-placement"
#define LOG_MACRO_RETURN_SCRIPT_REL \
    "build/bin/z23-lint check-log-macro-return-type"
#define LOG_MACRO_RETURN_FIXTURE_DST \
    "engine/services/src/_log_macro_return_type_fixture_tmp.c"
#define E12_SCRIPT_REL   "build/bin/z23-lint check-honest-witness"
/* A condition .c with a pure-inverse witness ("return !detect_x()") planted
 * under engine/conditions/src. */
#define E12_FIXTURE_DST  "engine/conditions/src/_e12_honest_witness_fixture_tmp.c"
/* Gate #21 background-worker lock-in: check_supervisor_domain.sh also scans
 * boot_background_workers.c and fails any spawn (pthread_create /
 * thread_registry_spawn) not paired with a supervisor_register_in_domain.
 * Fixtures under test-tmp/ are fed via ZCL_SUPERVISOR_WORKER_FILES. */
#define SUPDOM_SCRIPT_REL     "build/bin/z23-lint check-supervisor-domain"
/* A worker that spawns a thread with no domain contract (an unsupervised
 * background worker); the widened gate must catch it. */
#define SUPDOM_BAD_WORKER_REL "test-tmp/_supdom_unsupervised_worker_fixture_tmp.c"
/* The same worker WITH a supervisor_register_in_domain pairing — passes. */
#define SUPDOM_OK_WORKER_REL  "test-tmp/_supdom_supervised_worker_fixture_tmp.c"

/* ── shared helpers, then every check in the group ───────────────────── */

void repo_root_set_override(const char *path);
const char *repo_root(void);
int repo_path(char *out, size_t outsz, const char *rel);
int repo_path_pid(char *out, size_t outsz, const char *rel_prefix,
                  const char *suffix);
int lint_gate_out_path(char *out, size_t outsz);
int copy_file(const char *src, const char *dst);
char *str_replace_once(const char *hay, const char *needle,
                              const char *repl);
bool has_c_suffix(const char *path);
bool has_ch_suffix(const char *path);
int read_entire_file(const char *path, char **out_buf);
size_t count_occurrences(const char *haystack, const char *needle);
int check_coins_guard_file(const char *path);
bool line_has_obs_ok(const char *line);
bool line_has_event_emit(const char *line);
bool line_has_terminal_propagation(const char *line);
bool observability_line_allowed(char lines[][4096], size_t count,
                                       size_t idx);
int check_observability_file(const char *path);
bool active_chain_set_tip_file_allowed(const char *path);
int check_active_chain_set_tip_file(const char *path);
int walk_c_files(const char *dirpath,
                        int (*check_file)(const char *path));
int walk_ch_files(const char *dirpath,
                         int (*check_file)(const char *path));
int check_deleted_engine_names_file(const char *path);
bool build_commit_macro_file_allowed(const char *path);
int check_build_commit_macro_file(const char *path);
int run_check_build_commit_macro_contract(void);
int run_check_raw_sqlite(void);
int run_check_coins_lookup_nullcheck(void);
int run_check_service_tip_mutation_gate(void);
int run_check_deleted_engine_names(void);
int t_observability_fixture_trips_gate(void);
int t_observability_positive_controls_pass(void);
int t_baseline_passes(void);
int t_fixture_trips_gate(void);
int t_node_db_exec_fixture_trips_gate(void);
int t_gate_recovers_after_removal(void);
int t_coins_guard_baseline_passes(void);
int t_coins_guard_fixture_trips_gate(void);
int write_file(const char *path, const char *contents);
pid_t fork_with_retry(void);
int run_check_raw_malloc_script(void);
int run_gate_script(const char *script_rel, const char *mode);
void gate_exec(const char *rel, const char *arg);
int run_gate_script_arg(const char *script_rel, const char *mode,
                        const char *arg);
int run_gate_script_selftest(const char *script_rel);
int run_gate_script_with_worker_files(const char *script_rel,
                                             const char *mode,
                                             const char *worker_files_rel);
int run_gate_script_with_env(const char *script_rel,
                                    const char *env_name,
                                    const char *env_value);
int run_gate_script_with_env2(const char *script_rel,
                                     const char *env_name1,
                                     const char *env_value1,
                                     const char *env_name2,
                                     const char *env_value2);
int run_gate_script_with_env3(const char *script_rel,
                                     const char *env_name1,
                                     const char *env_value1,
                                     const char *env_name2,
                                     const char *env_value2,
                                     const char *env_name3,
                                     const char *env_value3);
int run_git_hooks_gate_with_path(const char *hooks_path);
int run_git_hooks_gate_with_path_root(const char *hooks_path,
                                             const char *root);
int run_git_hooks_gate_with_file(const char *hook_path, const char *root);
int run_git_hooks_gate_with_precommit_file(const char *hook_path,
                                                  const char *root);
int t_git_hooks_gate_enforces_tracked_pre_push(void);
int t_git_hooks_gate_rejects_noop_pre_push(void);
int t_git_hooks_gate_rejects_noop_pre_commit(void);
int t_git_hooks_installer_scope(void);
int t_git_hooks_installer_relative_hooks_path(void);
int t_git_hooks_installer_idempotent(void);
#if defined(__linux__)
int t_git_hooks_rootless_checkout(void);
#endif
int t_git_hooks_refresh_updates_armed_only(void);
int t_git_hooks_quiet_stale_residue(void);
int t_git_hooks_quiet_env_suppresses(void);
int t_git_hooks_quiet_held_ready_notifies(void);
int t_git_hooks_bootstrap_goal_filter(void);
int plant_oversized_file(const char *rel, int n_lines);
void unlink_rel(const char *rel);
int plant_long_function_file(const char *rel, const char *func_name,
                                    int target_len, const char *tag);
int t_long_functions_enforced_ratchet(void);
int t_long_functions_lib_warn_tier(void);
int t_e1_file_size_bands(void);
int t_e1_file_size_baseline_and_hollow_scan(void);
int t_no_new_repair_rung(void);
int t_no_new_coordination_shell(void);
int t_no_new_borrowed_seed_caller(void);
int t_no_new_coin_backfill_caller(void);
int t_no_writer_below_sealed_frontier(void);
int t_e9_operator_needed_sink(void);
int t_systemd_memory_budget(void);
int t_quality_job_guard(void);
/* Returned by run_gate_script_watched when the script was killed for making no
 * progress; distinct from any exit status a gate script produces, so a hang is
 * distinguishable from a failed assertion. */
#define GATE_SCRIPT_WEDGED (-2)
void lint_gate_loadavg(char *out, size_t outsz);
int run_gate_script_watched(const char *script_rel, int max_silent_secs,
                            const char *why_bound);
int t_import_copy_prove_selftest(void);
int t_fresh_boot_weld_prove_selftest(void);
int t_e14_condition_cooldown_gate(void);
int t_markdown_links_gate(void);
int t_fuzz_artifact_ledger_gate(void);
int t_e10_framework_shape_ratchet(void);
int t_telemetry_ontology_gate(void);
int t_e10_no_raw_sqlite_ratchet(void);
int t_gate22_framework_filename_suffix(void);
int t_gate_p2_group_purpose(void);
int t_gate_p1_file_purpose(void);
int t_gate_p3_orphan_placement(void);
int t_e13_consensus_parity_fixture(void);
int t_silent_errors_bool_fixture(void);
int t_log_macro_return_type_gate(void);
int t_e11_doc_accuracy(void);
int t_model_ar_lifecycle_gate(void);
int t_e2_one_result_type(void);
int t_service_result_convergence_ratchet(void);
int t_thread_supervision_ratchet(void);
int t_supervisor_registration_widened_ratchet(void);
int t_e3_shape_includes_header(void);
int t_e4_projections_pure(void);
int t_domain_purity(void);
int t_shape_include_direction(void);
int t_e5_stage_advances_or_blocks(void);
int t_e6_one_write_path(void);
int t_e7_no_authoritative_ram_state(void);
int t_e12_honest_witness(void);
int t_gate21_supervisor_worker_lockin(void);
int t_coins_guard_gate_fails_loud_on_no_lookup_surface(void);
int meta_gate_empty_scan_trips(const char *script_rel,
                                      const char *env_name,
                                      const char *empty_value);
int run_hotswap_gate_with_manifest(const char *script_rel,
                                          const char *manifest_rel);
int t_hotswap_eligible_scope_gate(void);
int run_hotswap_swappable_gate(const char *manifest_rel);
int t_hotswap_swappable_shape_gate(void);
int t_hotswap_swappable_leaf_contract_gate(void);
int t_hotswap_static_state_gate(void);
int t_hotswap_static_state_covers_swappable(void);
int t_hotswap_service_island_gate(void);
int t_privileged_transition_receipt_gate(void);
int t_dumper_never_blocks_gate(void);
int t_sync_state_no_ordinal_gate(void);
int t_blocker_escape_registered_gate(void);
int t_lint_gates_fail_loud_on_empty_scan(void);
int t_lint_gate_wiring_gate(void);
int t_lint_umbrellas_share_built_prereqs(void);
int t_lint_explicit_gates_run_once(void);
int t_dev_proof_helpers_include_lint_tool(void);
int t_dev_proof_prefork_runs_before_the_dimensions(void);
void unlink_lint_fixtures(void);
int t_raw_malloc_fixture_trips_gate(void);
int t_raw_malloc_zcl_fixture_passes(void);
int t_raw_malloc_gate_recovers(void);
int t_coins_guard_gate_recovers(void);
int tracked_active_tree_has_no_tools_z_reference(void);
int t_deprecated_tools_z_is_absent(void);
int t_canonical_operator_diagnostics_contract(void);
int t_service_tip_mutation_gate(void);
int t_legacy_candidate_source_has_no_override_scope(void);
int t_canonical_deploy_proof_binding_contract(void);
/* lint_gate_receipt_selftests.c: the receipt wrapper signal contract. */
int t_receipt_signals(void);
int t_legacy_unit_guard_contract(void);
int t_dev_lane_deploy_contract(void);
int t_agent_fast_ci_contract(void);
int t_slow_disk_progress_verdicts_contract(void);
int t_native_operator_docs_contract(void);
int t_remote_node_update_contract(void);
int t_native_agent_api_contract(void);
int t_mvp_reporters_resolve_live_service_rpc_contract(void);
int t_soak_assert_requires_known_mirror_lag(void);
int t_boot_chain_advance_diagnostics_contract(void);
int t_boot_core_liveness_precedes_frontend_contract(void);
int t_boot_addrman_persistence_contract(void);
int t_lib_runtime_gauges_are_callback_injected(void);
int t_boot_shutdown_persistence_order_contract(void);
int t_boot_shutdown_connman_holders_stop_first(void);
int t_hodl_history_uses_runtime_db_service(void);
int t_db_service_query_handle_is_canonical(void);
int t_txindex_releases_node_db_between_batches(void);
int t_peer_save_busy_reports_db_error(void);
int t_handshake_peer_save_is_async(void);
int t_p2p_app_persistence_is_callback_injected(void);
int t_tx_wallet_sync_is_callback_injected(void);
int t_p2p_block_submit_is_callback_injected(void);
int t_flyclient_proof_builder_is_callback_injected(void);
int t_fast_sync_uses_lib_sqlite_helpers(void);
int t_framework_reexport_headers_stay_deleted(void);
int t_utxo_reimport_flag_is_storage_owned(void);
int t_boot_progress_store_step_is_timed(void);
int t_net_sync_planners_are_lib_owned(void);
int t_header_peer_votes_are_callback_injected(void);
int t_process_block_node_db_access_is_runtime_owned(void);
int t_boot_repaired_index_persistence_contract(void);
int t_chain_evidence_reconstruct_uses_retry_persistence(void);
int t_boot_genesis_init_preserves_restored_authority_contract(void);
int t_refold_from_anchor_explicit_span_gate_contract(void);
int t_sha3_window_tool_check_contract(void);
int t_make_ignores_ephemeral_lint_fixture_sources(void);
int t_make_recipes_never_name_a_fixed_tmp_output(void);
int t_block_index_flat_atomic_save_contract(void);
int t_process_block_split_uses_reducer_language(void);
int t_production_comments_do_not_carry_refactor_scaffold_labels(void);
int t_wallet_view_never_invents_rpc_credentials(void);
int t_deleted_engine_names_absent_from_production_sources(void);
int t_build_commit_macro_stays_behind_getter(void);
int t_fortify_combined_measurement(void);
int t_lint_fast_changed_files(void);
int t_projection_deferral_is_not_block_rejected_contract(void);
int t_trusted_peer_stall_guard_contract(void);
int t_gap_fill_wakes_connman_dispatch_contract(void);
int t_msg_process_yields_to_send_phase_contract(void);
int t_no_dev_history_in_contracts(void);
int t_no_uncited_victory(void);
int t_no_stray_root_files(void);

#endif /* ZCL_LINT_GATE_SELFTESTS_H */
