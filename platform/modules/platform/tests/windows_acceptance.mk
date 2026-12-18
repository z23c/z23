# Copyright 2026 Rhett Creighton - Apache License 2.0
# Canonical strict-C23 Windows acceptance catalog.

# MinGW supplies pthread entry points for acceptance programs that need them.
ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB := -l:libwinpthread.a
ZCL_WINDOWS_ACCEPTANCE_KEY_EXCHANGE_SRC := core/modules/crypto/src/curve25519.c

ZCL_WINDOWS_ACCEPTANCE_TESTS := \
	agent_lanes \
	app_launch_record \
	app_launch_process \
	app_launch_registry \
	app_share_copy \
	appb_bundle \
	app_receive \
	fleet_bundle \
	fleet_job_rpc \
	block_swarm_scale \
	blobmerkle_sha3_simd \
	boot_auto_install_bundle_refusal \
	boot_export_refusal \
	build_fabric_worker_refusal \
	bundle_exporter_refusal \
	cli_render_env \
	clock_win \
	codeindex_freshness \
	consensus_bundle_marker \
	consensus_export_fd_io_refusal \
	consensus_export_output_seal_refusal \
	consensus_install_refusal \
	consensus_state_install_runtime_refusal \
	consensus_state_publication_cas_refusal \
	contrib_v3_windows \
	cpu_topology \
	crc32c_hw \
	database_lifetime \
	datadir_privacy \
	dev_agent_claim \
	dev_agent_mail \
	dev_fleet_capture \
	dev_train_keep \
	devagent_worker_confine \
	directory_compat \
	directory_transaction \
	directory_watcher \
	disk_space \
	event_log \
	export_snapshot \
	file_metadata \
	file_ops_copy \
	file_stream \
	file_service_transport \
	fleet_fanout_plan \
	pair_state_epoch \
	format_attribute \
	glob_match \
	gui_backend_contract \
	gui_gl_smoke \
	gui_window \
	headless_run \
	hotswap_elf_probe_refusal \
	logical_cpu \
	log_level \
	media_hw \
	mesh_distcc_toolchain \
	mesh_status_compute \
	mesh_terminal_hub_key \
	mesh_terminal_hub_key_reparse \
	mesh_terminal_worker \
	mesh_tun_wintun \
	mind_state \
	mint_anchor_export_refusal \
	mint_anchor_preflight_refusal \
	nat_gateway \
	native_optimal \
	package_checkout \
	network_change \
	package_lifecycle_store_refusal \
	package_prepare \
	path_replace \
	plugin_store \
	os_binary_slots_refusal \
	os_proc_pid_image \
	os_proc_self_image \
	pagelocker \
	positioned_file \
	positioned_file_overlapped \
	positioned_io \
	private_directory \
	private_file \
	private_file_path_swap \
	process_group_exec \
	process_lifecycle \
	progress_store_refusal \
	read_mapping \
	rom_bundle_admission_refusal \
	rpc_client_transport \
	rng \
	safe_root_read \
	sd_notify_unsupported \
	semantic_manifest \
	snapshot_candidate_output_refusal \
	snapshot_export_refusal \
	snapshot_install_activate_refusal \
	socket_compat \
	socket_events_batch \
	socket_io_iocp \
	sqlite_vfs_dir \
	spawn_capture \
	stale_lock_capability \
	state_root \
	thread_join \
	thread_qos_win \
	tor_stub_stream \
	ui_host_transport \
	utxo_recovery_ldb_copy_refusal \
	vcs_windows \
	wallet_recovery_directory \
	wallet_restore_refusal \
	watcher_lease \
	watcher_store \
	win_mem_storage \
	workpool \
	z23wallet_headless \
	zcode_benchmark_executor_refusal

ZCL_WINDOWS_ACCEPTANCE_blobmerkle_sha3_simd_SOURCES := \
	platform/modules/platform/tests/blobmerkle_sha3_simd_windows_acceptance.c \
	platform/modules/blobmerkle/src/blobmerkle.c \
	platform/modules/codec/src/cursor.c \
	platform/modules/sha3/src/sha3.c \
	platform/modules/sha3/src/keccak_p1600_dispatch.c \
	platform/modules/sha3/src/keccak_p1600_x86.c \
	platform/modules/sha3/src/keccak_p1600_arm.c \
	platform/modules/sha3/src/keccak_xof.c \
	platform/modules/base/src/cleanse.c
ZCL_WINDOWS_ACCEPTANCE_blobmerkle_sha3_simd_FLAGS := -march=x86-64

ZCL_WINDOWS_ACCEPTANCE_app_launch_record_SOURCES := \
	platform/modules/platform/tests/app_launch_record_windows_acceptance.c \
	tools/command/native_app_launch_record.c \
	engine/models/src/ar_after_commit.c \
	engine/modules/event/src/event.c \
	platform/modules/platform/src/clock.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/directory_transaction.c \
	platform/modules/platform/src/directory_path_pin.c \
	platform/modules/platform/src/directory_transaction_bootstrap.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_app_launch_record_FLAGS := \
	-Itools -ffunction-sections -fdata-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_app_launch_record_LIBS := \
	-Wl,--gc-sections -Wl,--exclude-all-symbols -ladvapi32 \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_app_launch_process_SOURCES := \
	platform/modules/platform/tests/app_launch_process_windows_acceptance.c \
	tools/command/native_app_launch_process.c
ZCL_WINDOWS_ACCEPTANCE_app_launch_process_FLAGS := \
	-Itools -ffunction-sections -fdata-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_app_launch_process_LIBS := -Wl,--gc-sections -ladvapi32
ZCL_WINDOWS_ACCEPTANCE_app_launch_registry_SOURCES := \
	platform/modules/platform/tests/app_launch_registry_windows_acceptance.c \
	tools/command/native_app_launch_registry.c \
	tools/command/app_selection.c \
	platform/modules/platform/src/os_proc.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_app_launch_registry_FLAGS := \
	-Itools -flto -ffunction-sections -fdata-sections
ZCL_WINDOWS_ACCEPTANCE_app_launch_registry_LIBS := \
	-Wl,--gc-sections -ladvapi32 -lpsapi -lshell32

ZCL_WINDOWS_ACCEPTANCE_block_swarm_scale_SOURCES := \
	tests/harness/src/block_swarm_scale_windows_acceptance.c \
	core/modules/net/src/fast_sync_block_swarm.c \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_block_swarm_scale_LIBS := \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

ZCL_WINDOWS_ACCEPTANCE_boot_auto_install_bundle_refusal_SOURCES := \
	tests/harness/src/boot_auto_install_bundle_windows_refusal_acceptance.c \
	engine/composition/src/boot_auto_install_bundle.c \
	engine/composition/src/boot_error.c \
	platform/modules/codec/src/cursor.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/file_metadata.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_boot_auto_install_bundle_refusal_LIBS := -ladvapi32

ZCL_WINDOWS_ACCEPTANCE_boot_export_refusal_SOURCES := \
	tests/harness/src/boot_export_windows_refusal_acceptance.c \
	engine/composition/src/boot_export_consensus_bundle.c \
	platform/modules/base/src/log_level.c

ZCL_WINDOWS_ACCEPTANCE_fleet_fanout_plan_SOURCES := \
	platform/modules/platform/tests/fleet_fanout_plan_windows_acceptance.c \
	tools/dev/fleet_fanout_plan.c
ZCL_WINDOWS_ACCEPTANCE_fleet_fanout_plan_FLAGS := -Itools/dev

ZCL_WINDOWS_ACCEPTANCE_build_fabric_worker_refusal_SOURCES := \
	tests/harness/src/build_fabric_worker_windows_refusal_acceptance.c \
	engine/services/src/build_fabric_worker_windows.c \
	platform/modules/base/src/result.c
ZCL_WINDOWS_ACCEPTANCE_bundle_exporter_refusal_SOURCES := \
	tests/harness/src/bundle_exporter_windows_refusal_acceptance.c \
	engine/composition/src/bundle_exporter.c \
	engine/modules/kernel/src/service_kernel.c \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/log_level.c \
	platform/modules/json/src/json.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_bundle_exporter_refusal_FLAGS := -DZCL_TESTING
ZCL_WINDOWS_ACCEPTANCE_bundle_exporter_refusal_LIBS := -l:libwinpthread.a
ZCL_WINDOWS_ACCEPTANCE_cli_render_env_SOURCES := \
	platform/modules/platform/tests/cli_render_env_windows_acceptance.c \
	tools/command/cli_render.c \
	tools/command/cli_render_wiki.c \
	tools/command/cli_render_pcn.c \
	tools/command/cli_render_bundle_handoff.c \
	tools/command/cli_render_contrib.c \
	tools/command/cli_render_contrib_ux.c \
	tools/command/cli_render_contrib_ux_extra.c \
    tools/command/cli_render_enrol.c \
    tools/command/cli_render_api.c \
    tools/command/cli_render_board.c \
    tools/command/cli_render_supply.c \
    tools/command/cli_render_wallet.c \
    tools/command/cli_render_work.c \
    tools/command/cli_render_fleet.c \
    tools/command/cli_render_net.c \
    tools/command/cli_render_fallback.c \
    tools/command/cli_render_status.c \
	platform/modules/json/src/json.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/platform/src/clock.c
ZCL_WINDOWS_ACCEPTANCE_cli_render_env_FLAGS := -Itools
ZCL_WINDOWS_ACCEPTANCE_clock_win_SOURCES := \
	platform/modules/platform/tests/clock_windows_acceptance.c \
	platform/modules/platform/src/clock.c
ZCL_WINDOWS_ACCEPTANCE_consensus_bundle_marker_SOURCES := \
	tests/harness/src/consensus_bundle_marker_windows_acceptance.c \
	engine/composition/src/boot_consensus_bundle_marker.c \
	platform/modules/platform/src/private_destination.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/file_metadata.c \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_consensus_bundle_marker_LIBS := \
	-ladvapi32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_consensus_export_fd_io_refusal_SOURCES := \
	tests/harness/src/consensus_export_fd_io_refusal_acceptance.c \
	engine/composition/src/consensus_state_snapshot_export_fd_io.c \
	platform/modules/platform/src/positioned_io.c
ZCL_WINDOWS_ACCEPTANCE_consensus_export_fd_io_refusal_FLAGS := \
	-Iengine/composition/src
ZCL_WINDOWS_ACCEPTANCE_consensus_export_fd_io_refusal_LIBDEPS := \
	$(ZCL_WINDOWS_ACCEPTANCE_SQLITE)
ZCL_WINDOWS_ACCEPTANCE_consensus_export_fd_io_refusal_LIBS := \
	$(ZCL_WINDOWS_ACCEPTANCE_SQLITE)
ZCL_WINDOWS_ACCEPTANCE_consensus_export_output_seal_refusal_SOURCES := \
	tests/harness/src/consensus_export_output_seal_refusal_acceptance.c \
	engine/composition/src/consensus_state_snapshot_output_seal.c
ZCL_WINDOWS_ACCEPTANCE_consensus_export_output_seal_refusal_FLAGS := \
	-Iengine/composition/src
ZCL_WINDOWS_ACCEPTANCE_consensus_install_refusal_SOURCES := \
	tests/harness/src/consensus_install_windows_refusal_acceptance.c \
	engine/composition/src/consensus_state_snapshot_install.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/result.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_consensus_install_refusal_FLAGS := \
	-Iengine/composition/src
ZCL_WINDOWS_ACCEPTANCE_consensus_install_refusal_LIBS := -ladvapi32
ZCL_WINDOWS_ACCEPTANCE_consensus_state_install_runtime_refusal_SOURCES := \
	tests/harness/src/consensus_state_install_runtime_windows_refusal_acceptance.c \
	engine/composition/src/consensus_state_install_runtime.c \
	platform/modules/base/src/result.c
ZCL_WINDOWS_ACCEPTANCE_consensus_state_publication_cas_refusal_SOURCES := \
	tests/harness/src/consensus_state_publication_cas_windows_refusal_acceptance.c \
	engine/services/src/consensus_state_publication_cas.c \
	engine/services/src/consensus_state_publication_cas_windows.c \
	platform/modules/sha3/src/sha3.c \
	engine/modules/storage/src/consensus_state_bundle_codec.c \
	platform/modules/json/src/json.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/result.c
ZCL_WINDOWS_ACCEPTANCE_CHAIN_PARAMS := \
	core/chainparams/src/chainparamsbase.c \
	core/chainparams/src/chainparams.c \
	core/params/src/upgrades.c \
	core/consensus/src/upgrades.c \
	core/math/src/uint256.c \
	platform/modules/encoding/src/utilstrencodings.c \
	platform/modules/base/src/result.c
ZCL_WINDOWS_ACCEPTANCE_DIRECTORY_TXN := \
	platform/modules/platform/src/directory_path_pin.c \
	platform/modules/platform/src/directory_transaction.c \
	platform/modules/platform/src/directory_transaction_bootstrap.c
ZCL_WINDOWS_ACCEPTANCE_app_receive_SOURCES := \
	platform/modules/platform/tests/app_receive_windows_acceptance.c \
	tools/command/native_app_receive_command.c \
	tools/command/native_app_confirm.c \
	tools/command/native_zcode_package_fork_command.c \
	engine/modules/kernel/src/command_registry.c \
	engine/modules/kernel/src/command_registry_path.c \
	platform/modules/json/src/json.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/file_metadata.c \
	$(ZCL_WINDOWS_ACCEPTANCE_DIRECTORY_TXN) \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/frame.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_app_receive_FLAGS := \
	-Itools -DZCL_TESTING -flto -fwhole-program -ffunction-sections -fdata-sections
ZCL_WINDOWS_ACCEPTANCE_app_receive_LIBDEPS := \
	tools/command/native_app_receive_command.h \
	tools/command/native_app_receive_path.h
ZCL_WINDOWS_ACCEPTANCE_app_receive_LIBS := -Wl,--gc-sections -ladvapi32
ZCL_WINDOWS_ACCEPTANCE_datadir_privacy_SOURCES := \
	platform/modules/platform/tests/datadir_privacy_windows_acceptance.c \
	engine/entry/main_cli_dispatch.c \
	engine/composition/src/args.c \
	engine/entry/main_research.c \
	platform/modules/platform/src/os_proc.c \
	platform/modules/platform/src/os_proc_windows_relaunch.c \
	platform/modules/util/src/util.c \
	platform/modules/platform/src/directory_compat.c \
	$(ZCL_WINDOWS_ACCEPTANCE_DIRECTORY_TXN) \
	platform/modules/platform/src/file_stream.c \
	$(ZCL_WINDOWS_ACCEPTANCE_CHAIN_PARAMS) \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c
ZCL_WINDOWS_ACCEPTANCE_datadir_privacy_FLAGS := \
	-Iengine/entry -Itools -ffunction-sections -fdata-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_datadir_privacy_LIBS := \
	-Wl,--gc-sections -ladvapi32
ZCL_WINDOWS_ACCEPTANCE_consensus_state_publication_cas_refusal_FLAGS := \
	-DZCL_TESTING
ZCL_WINDOWS_ACCEPTANCE_consensus_state_publication_cas_refusal_LIBS := \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

# RFC v3 volunteer catalog, policy compile, next-10 rank, Task Scheduler
# XML, and the 74-column impact receipt, linked as one static exe.
ZCL_WINDOWS_ACCEPTANCE_contrib_v3_windows_SOURCES := \
	platform/modules/platform/tests/contrib_v3_windows_windows_acceptance.c \
	tools/command/native_contrib_mission_catalog.c \
	tools/command/native_contrib_policy_rank.c \
	tools/command/native_contrib_policy_sim.c \
	tools/command/native_contrib_roi_freshness.c \
	tools/command/native_contrib_init_wintask.c \
	tools/command/native_contrib_receipt.c \
	tools/command/cli_render_contrib_ux_extra.c \
	tools/command/cli_render_contrib_ux.c \
	tools/command/cli_render_fallback.c \
	platform/modules/json/src/json.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_contrib_v3_windows_FLAGS := \
	-Itools -ffunction-sections -fdata-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_contrib_v3_windows_LIBS := \
	-Wl,--gc-sections -Wl,--exclude-all-symbols \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

ZCL_WINDOWS_ACCEPTANCE_cpu_topology_SOURCES := \
	platform/modules/platform/tests/cpu_topology_windows_acceptance.c \
	platform/modules/util/src/cpu_topology.c \
	platform/modules/platform/src/logical_cpu.c \
	platform/modules/platform/src/os_proc_mem.c \
	platform/modules/json/src/json.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_cpu_topology_FLAGS := -DZCL_TESTING
ZCL_WINDOWS_ACCEPTANCE_cpu_topology_LIBS := -lpsapi $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

ZCL_WINDOWS_ACCEPTANCE_database_lifetime_SOURCES := \
	platform/modules/platform/tests/database_lifetime_windows_acceptance.c \
	engine/models/src/database_lifetime.c \
	platform/modules/platform/src/clock.c
ZCL_WINDOWS_ACCEPTANCE_database_lifetime_LIBDEPS := \
	$(ZCL_WINDOWS_ACCEPTANCE_SQLITE)
ZCL_WINDOWS_ACCEPTANCE_database_lifetime_LIBS := \
	$(ZCL_WINDOWS_ACCEPTANCE_SQLITE) $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

# This main-bearing fixture stays outside the harness src wildcard on every
# platform. The exporter is included, so track it without compiling it twice.
ZCL_WINDOWS_ACCEPTANCE_export_snapshot_SOURCES := \
	tests/harness/fixtures/export_snapshot_windows_acceptance.c \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/log_level.c
ZCL_WINDOWS_ACCEPTANCE_export_snapshot_LIBDEPS := \
	tools/export_snapshot.c \
	platform/modules/platform/include/platform/time_compat.h \
	platform/modules/platform/include/platform/windows_path.h \
	$(ZCL_WINDOWS_ACCEPTANCE_SQLITE)
ZCL_WINDOWS_ACCEPTANCE_export_snapshot_LIBS := \
	$(ZCL_WINDOWS_ACCEPTANCE_SQLITE) $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB) -lshell32

ZCL_WINDOWS_ACCEPTANCE_codeindex_freshness_SOURCES := \
	tests/harness/src/codeindex_freshness_windows_acceptance.c \
	cognition/modules/codeindex/src/codeindex_build_windows.c \
	cognition/modules/codeindex/src/codeindex_merkle.c \
	cognition/modules/codeindex/src/codeindex_merkle_inventory.c \
	cognition/modules/codeindex/src/codeindex_merkle_sources.c \
	cognition/modules/codeindex/src/codeindex_merkle_settled.c \
	cognition/modules/codeindex/src/codeindex_merkle_snapshot.c \
	cognition/modules/codeindex/src/codeindex_merkle_snapshot_windows.c \
	platform/modules/platform/src/directory_compat.c \
	$(ZCL_WINDOWS_ACCEPTANCE_DIRECTORY_TXN) \
	platform/modules/platform/src/positioned_file.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c \
	platform/modules/sha3/src/sha3.c
ZCL_WINDOWS_ACCEPTANCE_codeindex_freshness_FLAGS := \
	-DCI_WINDOWS_FRESHNESS_ONLY -Icognition/modules/codeindex/src
ZCL_WINDOWS_ACCEPTANCE_codeindex_freshness_LIBS := \
	-ladvapi32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

# Typed job RPC over real WinSock and read-only paired PSK authority.
ZCL_WINDOWS_ACCEPTANCE_fleet_job_rpc_SOURCES := \
	platform/modules/platform/tests/fleet_job_rpc_windows_acceptance.c \
	tools/command/native_dev_job_adapter.c \
	tools/command/native_dev_job_adapter_cli.c \
	tools/command/native_dev_job_adapter_win.c \
	cognition/modules/session/src/mesh_terminal_hub.c \
	engine/services/src/device_host_psk.c \
	engine/services/src/device_host_runtime_entry.c \
	engine/services/src/device_identity.c \
	engine/models/src/device_pairing.c \
	engine/models/src/device_profile.c \
	$(ZCL_WINDOWS_ACCEPTANCE_KEY_EXCHANGE_SRC) \
	core/modules/crypto/src/hkdf_sha3.c \
	core/modules/crypto/src/hmac_sha3.c \
	platform/modules/sha3/src/sha3.c \
	platform/modules/sha3/src/shake_wrap.c \
	platform/modules/json/src/json.c \
	platform/modules/platform/src/clock.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/positioned_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/private_destination.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_file_state.c \
	platform/modules/platform/src/rng.c \
	platform/modules/platform/src/temp_directory.c \
	platform/modules/util/src/signal_handler.c \
	platform/modules/util/src/thread_registry.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/result.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_fleet_job_rpc_FLAGS := \
	-DZCL_TESTING -Itools -ffunction-sections -fdata-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_fleet_job_rpc_LIBS := \
	-Wl,--gc-sections -Wl,--exclude-all-symbols -ladvapi32 -lws2_32 -lbcrypt \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

# Key lifecycle only: Windows serving/connecting still explicitly refuse.
ZCL_WINDOWS_ACCEPTANCE_mesh_distcc_toolchain_SOURCES := \
	platform/modules/platform/tests/mesh_distcc_toolchain_windows_acceptance.c \
	engine/composition/src/mesh_distcc_toolchain.c \
	contexts/commons/modules/vcs/src/dist_compile.c \
	platform/modules/platform/src/toolchain.c \
	platform/modules/platform/src/file_stream.c \
	platform/modules/sha3/src/sha3.c \
	$(SPAWN_SRCS) $(SPAWN_WINDOWS_SRCS) \
	platform/modules/platform/src/os_proc.c \
	platform/modules/base/src/result.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c
ZCL_WINDOWS_ACCEPTANCE_mesh_distcc_toolchain_FLAGS := -DZCL_TESTING
ZCL_WINDOWS_ACCEPTANCE_mesh_status_compute_SOURCES := \
	platform/modules/platform/tests/mesh_status_compute_windows_acceptance.c \
	$(filter-out %/mesh_distcc_toolchain_windows_acceptance.c,$(ZCL_WINDOWS_ACCEPTANCE_mesh_distcc_toolchain_SOURCES)) \
	$(if $(SPAWN_SRCS),,platform/modules/util/src/spawn.c) \
	engine/composition/src/boot_mesh_status_compute.c \
	engine/composition/src/boot_mesh_machines_rpc.c \
	engine/services/src/mesh_observation_json.c \
	tools/command/native_dev_fleet_fanout_pool.c \
	tools/dev/fleet_fanout_plan.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/platform/src/clock.c \
	platform/modules/platform/src/disk_space.c \
	platform/modules/platform/src/logical_cpu.c \
	platform/modules/platform/src/os_proc_mem.c \
	platform/modules/util/src/cpu_topology.c \
	platform/modules/util/src/hw_profile.c \
	platform/modules/json/src/json.c
ZCL_WINDOWS_ACCEPTANCE_mesh_status_compute_FLAGS := \
	-DZCL_TESTING -Itools -Itools/mind -Icontexts/commons/packages/zutf8/include \
	-ffunction-sections -fdata-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_mesh_status_compute_LIBS := \
	-Wl,--gc-sections -lpsapi -lshell32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_win_mem_storage_SOURCES := \
	platform/modules/platform/tests/win_mem_storage_windows_acceptance.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/platform/src/allocator_compat.c \
	platform/modules/platform/src/file_clone.c \
	platform/modules/platform/src/logical_cpu.c \
	platform/modules/platform/src/os_proc_mem.c \
	platform/modules/util/src/cpu_topology.c \
	platform/modules/util/src/hw_profile.c
ZCL_WINDOWS_ACCEPTANCE_win_mem_storage_FLAGS := \
	-DZCL_TESTING -ffunction-sections -fdata-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_win_mem_storage_LIBS := \
	-Wl,--gc-sections -lpsapi -lshell32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_mesh_terminal_hub_key_SOURCES := \
	tests/harness/src/mesh_terminal_hub_key_windows_acceptance.c \
	cognition/modules/session/src/mesh_terminal_hub.c \
	cognition/modules/session/src/mesh_terminal_shell_policy.c \
	tools/command/native_mesh_terminal_hub_command.c \
	tools/command/native_mesh_terminal_hub_connect.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/rng.c \
	platform/modules/sha3/src/sha3.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c
ZCL_WINDOWS_ACCEPTANCE_mesh_terminal_hub_key_FLAGS := -Itools -Itools/command
ZCL_WINDOWS_ACCEPTANCE_mesh_terminal_hub_key_LIBS := -ladvapi32 -lbcrypt

# Same lifecycle checks; only the real reparse constructor differs. Keep the
# original file-symlink target independent (it may refuse for missing privilege).
ZCL_WINDOWS_ACCEPTANCE_mesh_terminal_hub_key_reparse_SOURCES := $(ZCL_WINDOWS_ACCEPTANCE_mesh_terminal_hub_key_SOURCES)
ZCL_WINDOWS_ACCEPTANCE_mesh_terminal_hub_key_reparse_FLAGS := \
	$(ZCL_WINDOWS_ACCEPTANCE_mesh_terminal_hub_key_FLAGS) -DMESH_TERMINAL_HUB_KEY_GUID_REPARSE
ZCL_WINDOWS_ACCEPTANCE_mesh_terminal_hub_key_reparse_LIBS := $(ZCL_WINDOWS_ACCEPTANCE_mesh_terminal_hub_key_LIBS)
ZCL_WINDOWS_ACCEPTANCE_mesh_terminal_worker_SOURCES := \
	tests/harness/src/mesh_terminal_worker_windows_acceptance.c \
	cognition/modules/session/src/mesh_terminal_worker.c \
	cognition/modules/session/src/mesh_terminal_worker_windows.c \
	cognition/modules/session/src/mesh_terminal_shell_policy.c \
	platform/modules/platform/src/process_lifecycle.c \
	platform/modules/platform/src/os_proc.c \
	platform/modules/base/src/result.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_mesh_terminal_worker_FLAGS := -DZCL_TESTING -DMESH_TERMINAL_WORKER_CLOSE_FAILURE_FIXTURE
ZCL_WINDOWS_ACCEPTANCE_mesh_terminal_worker_LIBS := -ladvapi32 -lbcrypt -lpsapi -lshell32

ZCL_WINDOWS_ACCEPTANCE_mesh_tun_wintun_SOURCES := \
	platform/modules/platform/tests/mesh_tun_wintun_windows_acceptance.c \
	platform/adapters/outbound/network/src/mesh_tun_wintun.c \
	platform/adapters/outbound/network/src/mesh_tun_device.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_mesh_tun_wintun_FLAGS := -DZCL_TESTING
ZCL_WINDOWS_ACCEPTANCE_mesh_tun_wintun_LIBS := -Wl,--wrap=__imp_LoadLibraryExW \
	-Wl,--wrap=__imp_WaitForMultipleObjects -liphlpapi -lbcrypt

ZCL_WINDOWS_ACCEPTANCE_mind_state_SOURCES := \
	tests/harness/src/mind_state_windows_acceptance.c \
	tools/mind/mind_state.c \
	cognition/modules/codeindex/src/codeindex_owner.c \
	platform/modules/json/src/json.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/platform/src/path_replace.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/state_root.c \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c
ZCL_WINDOWS_ACCEPTANCE_mind_state_FLAGS := -Itools/mind
ZCL_WINDOWS_ACCEPTANCE_mind_state_LIBS := \
	-ladvapi32 -lshell32 -lole32 -luuid $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

ZCL_WINDOWS_ACCEPTANCE_dev_fleet_capture_SOURCES := \
	tests/harness/src/dev_fleet_capture_windows_acceptance.c \
	tools/command/native_dev_fleet_process.c

# Real claim handler and persistence with a minimal reply-envelope adapter.
ZCL_WINDOWS_ACCEPTANCE_dev_agent_claim_SOURCES := \
	tests/harness/src/dev_agent_claim_windows_acceptance.c \
	tools/command/native_devagent_claim.c \
	contexts/commons/packages/zutf8/src/zutf8.c \
	platform/modules/json/src/json.c \
	platform/modules/util/src/file_io.c \
	platform/modules/util/src/path_util.c \
	$(SPAWN_SRCS) $(SPAWN_WINDOWS_SRCS) \
	platform/modules/platform/src/file_stream.c \
	platform/modules/platform/src/os_proc.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/positioned_file.c \
	platform/modules/platform/src/clock.c \
	platform/modules/platform/src/rng.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/result.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c \
	core/modules/crypto/src/sha256.c
ZCL_WINDOWS_ACCEPTANCE_dev_agent_claim_FLAGS := \
	-Itools -Icontexts/commons/packages/zutf8/include \
	-ffunction-sections -fdata-sections -fno-unwind-tables -fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_dev_agent_claim_LIBS := \
	-Wl,--gc-sections -ladvapi32 -lbcrypt -lpsapi -lshell32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

ZCL_WINDOWS_ACCEPTANCE_file_stream_SOURCES := \
	platform/modules/platform/tests/file_stream_windows_acceptance.c \
	platform/modules/platform/src/file_stream.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_dev_agent_mail_SOURCES := \
	tests/harness/src/dev_agent_mail_windows_acceptance.c \
	tools/command/native_devagent_mail.c \
	contexts/commons/packages/zutf8/src/zutf8.c \
	platform/modules/json/src/json.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/frame.c \
	$(ZCL_WINDOWS_ACCEPTANCE_DIRECTORY_TXN) \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/state_root.c \
	platform/modules/platform/src/clock.c \
	platform/modules/sha3/src/sha3.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c
ZCL_WINDOWS_ACCEPTANCE_dev_agent_mail_FLAGS := \
	-Itools -Icontexts/commons/packages/zutf8/include
ZCL_WINDOWS_ACCEPTANCE_dev_agent_mail_LIBS := \
	-ladvapi32 -lshell32 -lole32 -luuid $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

# dev.agent.worker's Windows confinement backend, natively: write scope,
# job memory cap, whole-tree wall kill, job CPU cap, failed-verdict
# mapping, and the child entry's refusal outside its confinement. The
# program is its own confined child (it re-enters with the worker's child
# flag), so it links the real spawn and receipt mapping, not a copy.
# Keep the node's real folder helpers in this selfexec fixture. Their eager
# GUI imports can prevent a confined child reaching main even if not called.
ZCL_WINDOWS_ACCEPTANCE_devagent_worker_confine_SOURCES := \
	tests/harness/src/devagent_worker_confine_windows_acceptance.c \
	tools/command/native_devagent_worker_run.c \
	contexts/commons/packages/zutf8/src/zutf8.c \
	platform/modules/platform/src/confined_process.c \
	platform/modules/platform/src/process_lifecycle.c \
	platform/modules/platform/src/os_proc.c \
	platform/modules/platform/src/clock.c \
	platform/modules/platform/src/state_root.c \
	platform/modules/util/src/util.c \
	platform/modules/platform/src/file_stream.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	$(ZCL_WINDOWS_ACCEPTANCE_CHAIN_PARAMS) \
	platform/modules/json/src/json.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c
ZCL_WINDOWS_ACCEPTANCE_devagent_worker_confine_FLAGS := \
	-Itools -Icontexts/commons/packages/zutf8/include
ZCL_WINDOWS_ACCEPTANCE_devagent_worker_confine_LIBS := \
	-Wl,--undefined=GetDefaultDataDir \
	-Wl,--undefined=platform_state_root_existing \
	-ladvapi32 -lpsapi -lshell32 -lole32 -luuid $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

ZCL_WINDOWS_ACCEPTANCE_dev_train_keep_SOURCES := \
	tests/harness/src/dev_train_keep_windows_acceptance.c \
	tools/command/native_dev_train_keep.c \
	tools/command/native_dev_train_shared.c \
	$(SPAWN_SRCS) $(SPAWN_WINDOWS_SRCS) \
	platform/modules/platform/src/os_proc.c \
	platform/modules/json/src/json.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/path_replace.c \
	platform/modules/platform/src/process_lock.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/state_root.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/logical_cpu.c \
	platform/modules/platform/src/os_proc_mem.c \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/result.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c
ZCL_WINDOWS_ACCEPTANCE_dev_train_keep_FLAGS := \
	-DZCL_TESTING -Itools -Itools/dev -ffunction-sections -fdata-sections
ZCL_WINDOWS_ACCEPTANCE_dev_train_keep_LIBS := \
	-Wl,--gc-sections -ladvapi32 -lpsapi -lshell32 -lole32 -luuid \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

ZCL_WINDOWS_ACCEPTANCE_agent_lanes_SOURCES := \
	tests/harness/src/agent_lanes_windows_acceptance.c \
	tools/command/native_fleet_objectives_lanes.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/file_metadata.c \
	platform/modules/json/src/json.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_agent_lanes_FLAGS := -Itools
ZCL_WINDOWS_ACCEPTANCE_directory_compat_SOURCES := \
	platform/modules/platform/tests/directory_compat_windows_acceptance.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_directory_transaction_SOURCES := \
	platform/modules/platform/tests/directory_transaction_windows_acceptance.c \
	platform/modules/platform/src/directory_compat.c \
	$(ZCL_WINDOWS_ACCEPTANCE_DIRECTORY_TXN) \
	platform/modules/platform/src/private_destination.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_directory_transaction_FLAGS := -DZCL_TESTING
ZCL_WINDOWS_ACCEPTANCE_directory_transaction_LIBS := -ladvapi32
ZCL_WINDOWS_ACCEPTANCE_directory_watcher_SOURCES := \
	platform/modules/platform/tests/directory_watcher_windows_acceptance.c \
	platform/modules/platform/src/directory_watcher.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_disk_space_SOURCES := \
	platform/modules/platform/tests/disk_space_windows_acceptance.c \
	platform/modules/platform/src/disk_space.c
ZCL_WINDOWS_ACCEPTANCE_file_metadata_SOURCES := \
	platform/modules/platform/tests/file_metadata_windows_acceptance.c \
	platform/modules/platform/src/file_metadata.c
ZCL_WINDOWS_ACCEPTANCE_file_ops_copy_SOURCES := \
	tests/harness/src/file_ops_copy_windows_acceptance.c \
	engine/composition/src/file_ops.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/positioned_file.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/file_metadata.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/util/src/path_util.c
ZCL_WINDOWS_ACCEPTANCE_file_ops_copy_LIBS := -ladvapi32
ZCL_WINDOWS_ACCEPTANCE_file_service_transport_SOURCES := \
	platform/modules/platform/tests/file_service_transport_windows_acceptance.c \
	core/modules/net/src/file_service_transport.c \
	core/modules/crypto/src/sha3_avx512.c \
	core/modules/crypto/src/keccak_x4.c \
	core/modules/crypto/src/simd_dispatch.c \
	platform/modules/sha3/src/sha3.c \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_file_service_transport_LIBS := \
	-lws2_32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_format_attribute_SOURCES := \
	platform/modules/base/tests/format_attribute_windows_acceptance.c
ZCL_WINDOWS_ACCEPTANCE_glob_match_SOURCES := \
	platform/modules/platform/tests/glob_match_windows_acceptance.c
# ── GUI window layer (platform/modules/gui) ─────────────────────────────────
# The real Win32 CPU window and the optional GL smoke test. user32/gdi32 are
# linked directly; opengl32 is loaded at run time and the smoke test prints
# "SKIP gui_gl_smoke: <reason>" (exit 0) where no GL is available.
ZCL_WINDOWS_ACCEPTANCE_GUI_DEPS := \
	$(filter-out platform/modules/gui/src/window_x11%.c,$(wildcard platform/modules/gui/src/*.c)) \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/safe_alloc.c platform/modules/base/src/cleanse.c \
	platform/modules/json/src/json.c platform/modules/util/src/png_writer.c \
	platform/modules/sha3/src/sha3.c
ZCL_WINDOWS_ACCEPTANCE_GUI_HEADERS := \
	platform/modules/gui/src/gui_internal.h \
	platform/modules/gui/include/gui/backend_contract.h \
	platform/modules/gui/include/gui/window.h \
	platform/modules/gui/include/gui/draw.h
ZCL_WINDOWS_ACCEPTANCE_gui_backend_contract_SOURCES := \
	platform/modules/gui/tests/gui_backend_contract_windows_acceptance.c \
	tests/harness/src/test_gui_backend_contract.c \
	$(ZCL_WINDOWS_ACCEPTANCE_GUI_DEPS)
ZCL_WINDOWS_ACCEPTANCE_gui_backend_contract_FLAGS := -Iplatform/modules/gui/include
ZCL_WINDOWS_ACCEPTANCE_gui_backend_contract_LIBDEPS := $(ZCL_WINDOWS_ACCEPTANCE_GUI_HEADERS)
ZCL_WINDOWS_ACCEPTANCE_gui_backend_contract_LIBS := -luser32 -lgdi32 -lshell32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_gui_window_SOURCES := \
	platform/modules/gui/tests/gui_window_windows_acceptance.c \
	$(ZCL_WINDOWS_ACCEPTANCE_GUI_DEPS)
ZCL_WINDOWS_ACCEPTANCE_gui_window_LIBS := -luser32 -lgdi32 -lshell32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_gui_window_LIBDEPS := $(ZCL_WINDOWS_ACCEPTANCE_GUI_HEADERS)
ZCL_WINDOWS_ACCEPTANCE_gui_gl_smoke_SOURCES := \
	platform/modules/gui/tests/gui_gl_windows_acceptance.c \
	$(ZCL_WINDOWS_ACCEPTANCE_GUI_DEPS)
ZCL_WINDOWS_ACCEPTANCE_gui_gl_smoke_LIBS := -luser32 -lgdi32 -lshell32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_gui_gl_smoke_LIBDEPS := $(ZCL_WINDOWS_ACCEPTANCE_GUI_HEADERS)
# The whole z23-wallet pipeline on the headless backend against a fixture node on
# loopback: real Winsock, worker thread, model, layout, paint and a PNG shot.
ZCL_WINDOWS_ACCEPTANCE_z23wallet_headless_SOURCES := \
	tests/harness/src/z23wallet_headless_windows_acceptance.c \
	tests/harness/src/z23wallet_mock_node.c \
	$(filter-out apps/z23wallet/src/main.c,$(wildcard apps/z23wallet/src/*.c)) \
	apps/z23android/payment_code.c contexts/commons/packages/zutf8/src/zutf8.c \
	platform/modules/encoding/src/qr.c platform/modules/encoding/src/qrcodegen_backend.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/private_destination.c \
	platform/modules/platform/src/private_file.c \
	$(ZCL_WINDOWS_ACCEPTANCE_GUI_DEPS)
ZCL_WINDOWS_ACCEPTANCE_z23wallet_headless_FLAGS := -Icontexts/commons/packages/zutf8/include
ZCL_WINDOWS_ACCEPTANCE_z23wallet_headless_LIBS := -luser32 -lgdi32 -lshell32 -lcomdlg32 -ladvapi32 -lws2_32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_z23wallet_headless_LIBDEPS := $(ZCL_WINDOWS_ACCEPTANCE_GUI_HEADERS)
# ── The Windows-only headless process launcher ──────────────────────────────
# tools/dev/windows_headless_run.c is NOT a platform-seam acceptance program
# like every other row here: it is a standalone TOOL. Its
# $(BIN_DIR)/z23-headless-run.exe rule in the top-level Makefile is written
# entirely inside `ifeq ($(ZCL_HOST_WINDOWS),1)` -- the else arm defines only
# phony goals that print "windows headless runner requires native Windows" and
# fail -- so on a POSIX host make has NO RULE for that target at all, and
# check-standalone-tools-link (the gate whose whole point is "a Makefile tool
# rule that nothing else builds rots silently") cannot build it.
#
# That gate therefore host-exempts the target and points HERE for the
# replacement evidence. This row is the ONLY thing on a POSIX host that proves
# the source still compiles and links for Windows; delete it and the exemption
# over there becomes exactly the rot the gate exists to stop. The coupling is
# not a comment: the check-standalone-tools-link gate reads this file and refuses
# (exit 2) if it stops naming tools/dev/windows_headless_run.c.
#
# STANDARD NOTE -- deliberate, not a silent divergence. The native Makefile
# rule compiles this file with -std=c23. This catalog compiles every row with
# -std=c2x (ZCL_WINDOWS_ACCEPTANCE_FLAGS) because the mingw driver installed
# as x86_64-w64-mingw32-gcc (GCC 13) rejects -std=c23 outright with
# "unrecognized command-line option '-std=c23'". c2x is that same language
# under its pre-ratification spelling, so this is one compiler driver's
# spelling, not a weaker standard. -municode is required and not optional: the
# program's entry point is wmain(), and without it the link has no entry.
# The launcher stopped being a single self-contained translation unit when
# its allocations moved onto the shared wrappers, so it needs their
# definition. Compiled at -std=c2x because the mingw here rejects -std=c23;
# the native Windows rule in the top-level Makefile uses -std=c23.
ZCL_WINDOWS_ACCEPTANCE_headless_run_SOURCES := \
	tools/dev/windows_headless_run.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_headless_run_LIBDEPS := tools/dev/windows_tool_argv.h
ZCL_WINDOWS_ACCEPTANCE_headless_run_FLAGS := -municode
ZCL_WINDOWS_ACCEPTANCE_hotswap_elf_probe_refusal_SOURCES := \
	tests/harness/src/hotswap_elf_probe_refusal_acceptance.c \
	engine/modules/hotswap/src/hotswap_elf_probe.c \
	engine/modules/hotswap/src/hotswap_elf_probe_windows.c
ZCL_WINDOWS_ACCEPTANCE_media_hw_SOURCES := \
	platform/modules/platform/tests/media_hw_windows_acceptance.c \
	platform/adapters/outbound/media/src/media_hw.c \
	platform/adapters/outbound/media/src/media_hw_windows.c
ZCL_WINDOWS_ACCEPTANCE_media_hw_FLAGS := -Iplatform/adapters/outbound/media/include -Iplatform/adapters/outbound/media/src -DZCL_TESTING
ZCL_WINDOWS_ACCEPTANCE_media_hw_LIBS := -lole32

ZCL_WINDOWS_ACCEPTANCE_logical_cpu_SOURCES := \
	platform/modules/platform/tests/logical_cpu_windows_acceptance.c \
	platform/modules/platform/src/logical_cpu.c \
	platform/modules/platform/src/os_proc_mem.c
ZCL_WINDOWS_ACCEPTANCE_logical_cpu_LIBS := -lpsapi
ZCL_WINDOWS_ACCEPTANCE_logical_cpu_FLAGS := \
	-U_WIN32_WINNT -D_WIN32_WINNT=0x0601
ZCL_WINDOWS_ACCEPTANCE_log_level_SOURCES := \
	tests/harness/src/log_level_acceptance.c \
	platform/modules/base/src/log_level.c
# The subject moved: boot_mint_anchor_export_bundle() and its _WIN32 refusal
# arm were split out of boot_mint_anchor.c along the E1 file-size seam, and
# this row was not updated, so the cross-link failed with an undefined
# reference. Nothing caught it because nothing ran the compile step.
ZCL_WINDOWS_ACCEPTANCE_mint_anchor_export_refusal_SOURCES := \
	tests/harness/src/mint_anchor_export_windows_refusal_acceptance.c \
	engine/composition/src/boot_mint_anchor_bundle_export.c
ZCL_WINDOWS_ACCEPTANCE_mint_anchor_export_refusal_FLAGS := \
	-ffunction-sections -fno-unwind-tables -fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_mint_anchor_export_refusal_LIBS := \
	-Wl,--gc-sections
ZCL_WINDOWS_ACCEPTANCE_mint_anchor_preflight_refusal_SOURCES := \
	tests/harness/src/mint_anchor_preflight_windows_refusal_acceptance.c \
	engine/composition/src/boot_mint_anchor_preflight.c \
	$(ZCL_WINDOWS_ACCEPTANCE_DIRECTORY_TXN) \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/rng.c \
	platform/modules/base/src/cleanse.c platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_mint_anchor_preflight_refusal_FLAGS := \
	-ffunction-sections -fno-unwind-tables -fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_mint_anchor_preflight_refusal_LIBDEPS := \
	$(ZCL_WINDOWS_ACCEPTANCE_SQLITE)
ZCL_WINDOWS_ACCEPTANCE_mint_anchor_preflight_refusal_LIBS := \
	-Wl,--gc-sections $(ZCL_WINDOWS_ACCEPTANCE_SQLITE) -ladvapi32 -lbcrypt

ZCL_WINDOWS_ACCEPTANCE_nat_gateway_SOURCES := \
	platform/modules/platform/tests/nat_gateway_windows_acceptance.c \
	core/modules/net/src/nat.c \
	platform/modules/util/src/log_json.c \
	platform/modules/util/src/util.c \
	platform/modules/platform/src/file_stream.c \
	$(ZCL_WINDOWS_ACCEPTANCE_CHAIN_PARAMS) \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_nat_gateway_FLAGS := \
	-ffunction-sections -fdata-sections
ZCL_WINDOWS_ACCEPTANCE_nat_gateway_LIBS := \
	-Wl,--gc-sections -ladvapi32 -lws2_32 -liphlpapi \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

ZCL_WINDOWS_ACCEPTANCE_network_change_SOURCES := \
	platform/modules/platform/tests/network_change_windows_acceptance.c \
	platform/adapters/outbound/network/src/network_change_win.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/safe_alloc.c \
	engine/composition/src/boot_mesh_route.c
ZCL_WINDOWS_ACCEPTANCE_network_change_FLAGS := \
	-DNTDDI_VERSION=0x0A000000 -DZCL_NETWORK_CHANGE_ACCEPTANCE -DZCL_TESTING \
	-flto -ffunction-sections -fdata-sections
ZCL_WINDOWS_ACCEPTANCE_network_change_LIBS := -Wl,--gc-sections -liphlpapi -lpowrprof

# Shipped Noise_XXhfs over a real WinSock loopback pair, plus the production
# block, datadir, RPC-cookie, and RPC-client opens on short, long, and
# non-ASCII paths. Section GC keeps the node translation units down to the
# functions this program actually calls.
ZCL_WINDOWS_ACCEPTANCE_native_optimal_SOURCES := \
	tests/harness/src/native_optimal_windows_acceptance.c \
	engine/modules/storage/src/disk_block_io.c \
	engine/controllers/src/rpc_client.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/clock.c \
	platform/modules/platform/src/rng.c \
	platform/modules/support/src/log_throttle.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/json/src/json.c \
	platform/modules/encoding/src/utilstrencodings.c \
	platform/modules/sha3/src/sha3.c \
	core/modules/net/src/noise_transport.c \
	core/modules/noise/src/noise_handshake.c \
	core/modules/noise/src/session_transport.c \
	core/modules/crypto/src/sha256.c \
	core/modules/crypto/src/hkdf_sha256.c \
	core/modules/crypto/src/hmac_sha256.c \
	core/modules/crypto/src/x25519_safe.c \
	$(ZCL_WINDOWS_ACCEPTANCE_KEY_EXCHANGE_SRC) \
	core/modules/crypto/src/chacha20poly1305.c \
	core/modules/crypto/src/simd_dispatch.c \
	core/modules/crypto/src/random_secret.c \
	core/modules/core/src/random.c \
	core/modules/core/src/utiltime.c \
	platform/modules/mlkem/src/mlkem.c \
	platform/modules/mlkem/src/kpke.c \
	platform/modules/mlkem/src/poly.c \
	platform/modules/mlkem/src/sample.c
ZCL_WINDOWS_ACCEPTANCE_native_optimal_FLAGS := \
	-ffunction-sections -fdata-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables \
	-Wno-unused-but-set-variable -Wno-unused-parameter
ZCL_WINDOWS_ACCEPTANCE_native_optimal_LIBS := \
	-Wl,--gc-sections -Wl,--exclude-all-symbols \
	-ladvapi32 -lws2_32 -lbcrypt \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

ZCL_WINDOWS_ACCEPTANCE_package_checkout_SOURCES := \
	platform/modules/platform/tests/package_checkout_windows_acceptance.c \
	contexts/commons/modules/vcs/src/package_checkout.c \
	contexts/commons/modules/vcs/src/package_manifest.c \
	contexts/commons/modules/vcs/src/package_store.c \
	contexts/commons/modules/vcs/src/package_store_catalog.c \
	contexts/commons/modules/vcs/src/package_store_fs.c \
	contexts/commons/modules/vcs/src/package_store_io.c \
	contexts/commons/modules/vcs/src/package_accept.c \
	$(ZCL_WINDOWS_ACCEPTANCE_CHAIN_PARAMS) \
	$(ZCL_WINDOWS_ACCEPTANCE_DIRECTORY_TXN) \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_destination.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/file_metadata.c \
	platform/modules/platform/src/positioned_file.c \
	platform/modules/platform/src/rng.c \
	platform/modules/platform/src/clock.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/sha3/src/sha3.c
# The standalone test links the existing package store, whose path builders
# use the product's format-truncation warning profile.
ZCL_WINDOWS_ACCEPTANCE_package_checkout_FLAGS = \
	-DZCL_TESTING -ffunction-sections -fdata-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables \
	$(ZCL_WINDOWS_ACCEPTANCE_WARN_FORMAT_TRUNCATION)
ZCL_WINDOWS_ACCEPTANCE_package_checkout_LIBDEPS := \
	contexts/commons/modules/vcs/include/vcs/package_checkout.h \
	platform/modules/platform/include/platform/directory_transaction.h \
	platform/modules/platform/include/platform/windows_path.h
ZCL_WINDOWS_ACCEPTANCE_package_checkout_LIBS := \
	-Wl,--gc-sections -ladvapi32 -lbcrypt $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_package_lifecycle_store_refusal_SOURCES := \
	tests/harness/src/package_lifecycle_store_windows_refusal_acceptance.c \
	contexts/commons/services/src/package_lifecycle_store.c \
	platform/modules/base/src/result.c
ZCL_WINDOWS_ACCEPTANCE_package_lifecycle_store_refusal_FLAGS := \
	-Iengine/services/src -ffunction-sections -fno-unwind-tables \
	-fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_package_lifecycle_store_refusal_LIBS := \
	-Wl,--gc-sections
ZCL_WINDOWS_ACCEPTANCE_appb_bundle_SOURCES := \
	tests/harness/src/test_appb_bundle.c \
	contexts/commons/modules/vcs/src/app_bundle_pq.c \
	platform/modules/slhdsa/src/slhdsa_envelope.c \
	contexts/commons/modules/vcs/src/package_manifest.c \
	platform/modules/codec/src/cursor.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c \
	$(ZCL_SHA3_KECCAK_SRCS) \
	platform/modules/slhdsa/src/fors.c \
	platform/modules/slhdsa/src/hash.c \
	platform/modules/slhdsa/src/params.c \
	platform/modules/slhdsa/src/slhdsa.c \
	platform/modules/slhdsa/src/tree.c \
	platform/modules/slhdsa/src/wots.c
ZCL_WINDOWS_ACCEPTANCE_appb_bundle_FLAGS := \
	-Dtest_appb_bundle=main -ffunction-sections -fdata-sections
ZCL_WINDOWS_ACCEPTANCE_appb_bundle_LIBDEPS := \
	contexts/commons/modules/vcs/include/vcs/app_bundle_pq.h \
	contexts/commons/modules/vcs/include/vcs/package_manifest.h \
	platform/modules/base/include/base/cleanse.h \
	platform/modules/base/include/base/hex.h \
	platform/modules/base/include/base/serialize_le.h \
	platform/modules/codec/include/codec/cursor.h \
	platform/modules/sha3/include/sha3/sha3.h \
	platform/modules/slhdsa/include/slhdsa/slhdsa.h \
	platform/modules/slhdsa/include/slhdsa/slhdsa_envelope.h \
	platform/modules/slhdsa/include/slhdsa/slhdsa_kat.h \
	platform/modules/slhdsa/src/slhdsa_internal.h
ZCL_WINDOWS_ACCEPTANCE_appb_bundle_LIBS := -Wl,--gc-sections

ZCL_WINDOWS_ACCEPTANCE_package_prepare_SOURCES := \
	platform/modules/platform/tests/package_prepare_windows_acceptance.c \
	contexts/commons/modules/vcs/src/package_prepare.c \
	contexts/commons/modules/vcs/src/package_prepare_schema.c \
	contexts/commons/modules/vcs/src/package_manifest.c \
	contexts/commons/modules/vcs/src/package_recipe.c \
	platform/modules/json/src/json.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/codec/src/cursor.c \
	platform/modules/sha3/src/sha3.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c
ZCL_WINDOWS_ACCEPTANCE_package_prepare_FLAGS := \
	-ffunction-sections -fdata-sections
ZCL_WINDOWS_ACCEPTANCE_package_prepare_LIBS := -Wl,--gc-sections
ZCL_WINDOWS_ACCEPTANCE_path_replace_SOURCES := \
	platform/modules/platform/tests/path_replace_windows_acceptance.c \
	platform/modules/platform/src/path_replace.c
ZCL_WINDOWS_ACCEPTANCE_os_binary_slots_refusal_SOURCES := \
	tests/harness/src/os_binary_slots_refusal_acceptance.c \
	platform/modules/platform/src/os_binary_slots.c
ZCL_WINDOWS_ACCEPTANCE_os_proc_pid_image_SOURCES := \
	platform/modules/platform/tests/os_proc_pid_image_windows_acceptance.c \
	platform/modules/platform/src/os_proc.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_os_proc_pid_image_LIBS := -ladvapi32 -lpsapi
# The SELF-image row, separate from the pid-image row above on purpose: this
# one is the only reader in the tree of the _WIN32 arm of
# os_proc_open_self_exe(), and a POSIX gcc/clang cannot see inside that arm at
# all. Deleting this row does not fail anything -- it silently returns the
# Windows running-image read to being compiled by nothing.
ZCL_WINDOWS_ACCEPTANCE_os_proc_self_image_SOURCES := \
	platform/modules/platform/tests/os_proc_self_image_windows_acceptance.c \
	platform/modules/platform/src/os_proc.c
ZCL_WINDOWS_ACCEPTANCE_os_proc_self_image_LIBS := -ladvapi32 -lpsapi -lshell32
ZCL_WINDOWS_ACCEPTANCE_pagelocker_SOURCES := \
	tests/harness/src/pagelocker_acceptance.c \
	platform/modules/support/src/pagelocker.c \
	platform/modules/base/src/cleanse.c
ZCL_WINDOWS_ACCEPTANCE_positioned_file_SOURCES := \
	platform/modules/platform/tests/positioned_file_windows_acceptance.c \
	platform/modules/platform/src/positioned_file.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_positioned_file_overlapped_SOURCES := \
	platform/modules/platform/tests/positioned_file_overlapped_windows_acceptance.c \
	platform/modules/platform/src/positioned_file.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_positioned_file_overlapped_LIBS := -ladvapi32 -lbcrypt
ZCL_WINDOWS_ACCEPTANCE_positioned_file_overlapped_FLAGS := -DZCL_TESTING
ZCL_WINDOWS_ACCEPTANCE_positioned_io_SOURCES := \
	platform/modules/platform/tests/positioned_io_windows_acceptance.c \
	platform/modules/platform/src/positioned_io.c
ZCL_WINDOWS_ACCEPTANCE_private_directory_SOURCES := \
	platform/modules/platform/tests/private_directory_windows_acceptance.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_private_directory_LIBS := -ladvapi32
ZCL_WINDOWS_ACCEPTANCE_crc32c_hw_SOURCES := \
	platform/modules/platform/tests/crc32c_hw_windows_acceptance.c \
	platform/modules/util/src/crc32c.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_crc32c_hw_LIBS := $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_event_log_SOURCES := \
	tests/harness/src/event_log_windows_acceptance.c \
	engine/modules/storage/src/event_log.c \
	engine/modules/storage/src/event_log_fingerprint.c \
	engine/modules/storage/src/event_log_pending.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/clock.c \
	platform/modules/util/src/crc32c.c \
	platform/modules/sha3/src/sha3.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_event_log_LIBS := \
	-ladvapi32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_vcs_windows_SOURCES := \
	platform/modules/platform/tests/vcs_windows_acceptance.c \
	contexts/commons/modules/vcs/src/vcs.c \
	contexts/commons/modules/vcs/src/vcs_windows.c \
	contexts/commons/modules/vcs/src/vcs_commit.c \
	contexts/commons/modules/vcs/src/vcs_index.c \
	contexts/commons/modules/vcs/src/vcs_manifest.c \
	contexts/commons/modules/vcs/src/vcs_object.c \
	contexts/commons/modules/vcs/src/vcs_path_policy.c \
	contexts/commons/modules/vcs/src/vcs_seal.c \
	contexts/commons/modules/vcs/src/vcs_walk.c \
	core/modules/crypto/src/keccak_x4.c \
	core/modules/crypto/src/sha3_256_x4.c \
	core/modules/crypto/src/simd_dispatch.c \
	engine/modules/storage/src/event_log.c \
	engine/modules/storage/src/event_log_fingerprint.c \
	engine/modules/storage/src/event_log_pending.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/log_level.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/platform/src/clock.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/file_metadata.c \
	platform/modules/platform/src/file_stream.c \
	platform/modules/platform/src/os_proc.c \
	platform/modules/platform/src/positioned_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_file.c \
	$(ZCL_SHA3_KECCAK_SRCS) \
	platform/modules/slhdsa/src/fors.c \
	platform/modules/slhdsa/src/hash.c \
	platform/modules/slhdsa/src/params.c \
	platform/modules/slhdsa/src/slhdsa.c \
	platform/modules/slhdsa/src/slhdsa_envelope.c \
	platform/modules/slhdsa/src/tree.c \
	platform/modules/slhdsa/src/wots.c \
	platform/modules/util/src/crc32c.c
ZCL_WINDOWS_ACCEPTANCE_vcs_windows_LIBDEPS := \
	$(wildcard contexts/commons/modules/vcs/include/vcs/vcs*.h) \
	contexts/commons/modules/vcs/src/vcs_priv.h \
	contexts/commons/modules/vcs/src/vcs_repo_priv.h \
	contexts/commons/modules/vcs/src/vcs_walk.h \
	$(ZCL_WINDOWS_ACCEPTANCE_SQLITE)
ZCL_WINDOWS_ACCEPTANCE_vcs_windows_LIBS := \
	$(ZCL_WINDOWS_ACCEPTANCE_SQLITE) -ladvapi32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
# Link the real save, signing, publication and verification leaves. LTO
# keeps unrelated commands in those translation units out of this standalone binary.
ZCL_WINDOWS_ACCEPTANCE_app_share_copy_SOURCES := \
	platform/modules/platform/tests/app_share_copy_windows_acceptance.c \
	contexts/commons/modules/plugin/src/plugin_dist.c \
	contexts/commons/modules/plugin/src/plugin_key.c \
	contexts/commons/modules/plugin/src/plugin_manifest.c \
	contexts/commons/modules/vcs/src/app_bundle_pq.c \
	contexts/commons/modules/vcs/src/app_offer.c \
	contexts/commons/modules/vcs/src/package_accept.c \
	contexts/commons/modules/vcs/src/package_capsule.c \
	contexts/commons/modules/vcs/src/package_content.c \
	contexts/commons/modules/vcs/src/package_deps.c \
	contexts/commons/modules/vcs/src/package_directory.c \
	contexts/commons/modules/vcs/src/package_file_io.c \
	contexts/commons/modules/vcs/src/package_manifest.c \
	contexts/commons/modules/vcs/src/package_policy.c \
	contexts/commons/modules/vcs/src/package_prepare_schema.c \
	contexts/commons/modules/vcs/src/package_prepare.c \
	contexts/commons/modules/vcs/src/package_publish.c \
	contexts/commons/modules/vcs/src/package_rank.c \
	contexts/commons/modules/vcs/src/package_recipe.c \
	contexts/commons/modules/vcs/src/package_release_pq.c \
	contexts/commons/modules/vcs/src/package_release.c \
	contexts/commons/modules/vcs/src/package_reward.c \
	contexts/commons/modules/vcs/src/package_service_windows.c \
	contexts/commons/modules/vcs/src/package_share.c \
	contexts/commons/modules/vcs/src/package_store_catalog.c \
	contexts/commons/modules/vcs/src/package_store_fs.c \
	contexts/commons/modules/vcs/src/package_store_io.c \
	contexts/commons/modules/vcs/src/package_store_possession.c \
	contexts/commons/modules/vcs/src/package_store.c \
	contexts/commons/modules/vcs/src/package_transport.c \
	contexts/commons/modules/vcs/src/source_bundle.c \
	contexts/commons/modules/vcs/src/vcs_materialize.c \
	contexts/commons/packages/zutf8/src/zutf8.c \
	contexts/commons/services/src/package_lifecycle_store.c \
	contexts/commons/services/src/package_lifecycle.c \
	contexts/wallet/modules/keys/src/key_io.c \
	contexts/wallet/modules/keys/src/key.c \
	contexts/wallet/modules/keys/src/pubkey.c \
	core/chainparams/src/chainparams.c \
	core/chainparams/src/chainparamsbase.c \
	core/math/src/hash.c \
	core/math/src/uint256.c \
	core/modules/core/src/random.c \
	$(ZCL_WINDOWS_ACCEPTANCE_KEY_EXCHANGE_SRC) \
	$(ZCL_BOX_SIGNER_CRYPTO_SRCS) \
	core/modules/crypto/src/random_secret.c \
	core/modules/crypto/src/sha256.c \
	engine/modules/kernel/src/command_registry_devagent_input.c \
	engine/modules/kernel/src/command_registry_input_budget.c \
	engine/modules/kernel/src/command_registry_input_types.c \
	engine/modules/kernel/src/command_registry_input_validate.c \
	engine/modules/kernel/src/command_registry_mcp_telemetry_input.c \
	engine/modules/kernel/src/command_registry_path.c \
	engine/modules/kernel/src/command_registry_reply.c \
	engine/modules/kernel/src/command_registry.c \
	platform/domain/encoding/src/base58.c \
	platform/modules/base/src/frame.c \
	platform/modules/base/src/result.c \
	platform/modules/codec/src/cursor.c \
	platform/modules/encoding/src/utilstrencodings.c \
	platform/modules/json/src/json.c \
	platform/modules/platform/src/directory_transaction_paths.c \
	$(ZCL_WINDOWS_ACCEPTANCE_DIRECTORY_TXN) \
	platform/modules/platform/src/disk_space.c \
	platform/modules/platform/src/private_destination.c \
	platform/modules/platform/src/rng.c \
	platform/modules/platform/src/temp_directory.c \
	platform/modules/sha3/src/shake_wrap.c \
	platform/modules/util/src/authority_receipt.c \
	platform/modules/util/src/file_io.c \
	platform/modules/util/src/file_tree_ops.c \
	platform/modules/util/src/path_util.c \
	platform/modules/util/src/util.c \
	platform/modules/util/src/write_all.c \
	tools/command/app_copy_build.c \
	tools/command/native_app_compose.c \
	tools/command/native_app_front_door.c \
	tools/command/native_app_personalize_command.c \
	tools/command/native_app_share_copy_command.c \
	tools/command/native_zcode_command.c \
	tools/command/native_zcode_package_adopt_command.c \
	tools/command/native_zcode_package_bundle_command.c \
	tools/command/native_zcode_package_fork_command.c \
	tools/command/native_zcode_package_share_command.c \
	tools/command/native_zcode_source_bundle_command.c \
	$(filter-out platform/modules/platform/tests/vcs_windows_acceptance.c,$(ZCL_WINDOWS_ACCEPTANCE_vcs_windows_SOURCES))
ZCL_WINDOWS_ACCEPTANCE_app_share_copy_FLAGS := \
	-Itools -Icontexts/commons/packages/zutf8/include -I$(ZCL_WINDOWS_ACCEPTANCE_VENDOR)/include \
	-DZCL_TESTING $(ZCL_SECP_STATIC_FLAG) -flto=1 -flto-partition=one -fwhole-program -fno-inline \
	-ffunction-sections -fdata-sections
ZCL_WINDOWS_ACCEPTANCE_app_share_copy_LIBDEPS := \
	$(ZCL_WINDOWS_ACCEPTANCE_SQLITE) $(ZCL_WINDOWS_ACCEPTANCE_VENDOR)/lib/$(ZCL_WINDOWS_SECP_ARCHIVE_NAME) \
	$(ZCL_WINDOWS_ACCEPTANCE_VENDOR)/lib/libz.a $(ZCL_WINDOWS_ACCEPTANCE_VENDOR)/include/zlib.h \
	$(ZCL_WINDOWS_ACCEPTANCE_VENDOR)/include/zconf.h
ZCL_WINDOWS_ACCEPTANCE_app_share_copy_LIBS := \
	$(filter %.a,$(ZCL_WINDOWS_ACCEPTANCE_app_share_copy_LIBDEPS)) \
	-Wl,--gc-sections -Wl,--exclude-all-symbols -ladvapi32 -lbcrypt \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)

ZCL_WINDOWS_ACCEPTANCE_fleet_bundle_SOURCES := \
	platform/modules/platform/tests/fleet_bundle_windows_acceptance.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/file_metadata.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_fleet_bundle_FLAGS := \
	-Itools -O2 -flto -ffunction-sections -fdata-sections
# Included production source must invalidate the standalone fixture too.
ZCL_WINDOWS_ACCEPTANCE_fleet_bundle_LIBDEPS := tools/command/native_fleet_bundle.c
ZCL_WINDOWS_ACCEPTANCE_fleet_bundle_LIBS := -Wl,--gc-sections -ladvapi32
ZCL_WINDOWS_ACCEPTANCE_pair_state_epoch_SOURCES := \
	platform/modules/platform/tests/pair_state_epoch_windows_acceptance.c \
	tools/command/native_pair_state.c \
	tools/command/native_dev_fleet_job_tunnel.c \
	tools/command/native_device_psk_command.c \
	$(ZCL_WINDOWS_ACCEPTANCE_KEY_EXCHANGE_SRC) \
	engine/services/src/device_identity.c \
	engine/models/src/device_pairing.c \
	engine/models/src/device_profile.c \
	contexts/commons/packages/zutf8/src/zutf8.c \
	platform/modules/json/src/json.c \
	platform/modules/sha3/src/sha3.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/result.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/log_level.c \
	platform/modules/platform/src/clock.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/directory_path_pin.c \
	platform/modules/platform/src/os_proc.c \
	platform/modules/platform/src/positioned_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/private_destination.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/rng.c \
	platform/modules/platform/src/temp_directory.c
# Discard unrelated command entry points from the standalone requester link.
ZCL_WINDOWS_ACCEPTANCE_pair_state_epoch_FLAGS := \
	-Itools -Icontexts/commons/packages/zutf8/include -ffunction-sections -fdata-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_pair_state_epoch_LIBS := \
	-Wl,--gc-sections -ladvapi32 -lpsapi -lshell32 -lbcrypt \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_private_file_SOURCES := \
	platform/modules/platform/tests/private_file_windows_acceptance.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/positioned_file.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_private_file_LIBS := -ladvapi32
ZCL_WINDOWS_ACCEPTANCE_private_file_path_swap_SOURCES := \
	platform/modules/platform/tests/private_file_path_swap_acceptance.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_private_file_path_swap_LIBS := -ladvapi32
ZCL_WINDOWS_ACCEPTANCE_process_group_exec_SOURCES := \
	tests/harness/src/process_group_exec_windows_acceptance.c
ZCL_WINDOWS_ACCEPTANCE_process_lifecycle_SOURCES := \
	platform/modules/platform/tests/process_lifecycle_windows_acceptance.c \
	platform/modules/platform/src/process_lifecycle.c \
	platform/modules/platform/src/os_proc.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_process_lifecycle_LIBS := -lpsapi -lshell32
ZCL_WINDOWS_ACCEPTANCE_process_lifecycle_FLAGS := -DZCL_TESTING
ZCL_WINDOWS_ACCEPTANCE_progress_store_refusal_SOURCES := \
	tests/harness/src/progress_store_windows_refusal_acceptance.c \
	engine/modules/storage/src/progress_store.c \
	engine/modules/storage/src/progress_store_directory.c \
	$(ZCL_WINDOWS_ACCEPTANCE_DIRECTORY_TXN) \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c
ZCL_WINDOWS_ACCEPTANCE_progress_store_refusal_FLAGS := \
	-DZCL_PROGRESS_STORE_LEGACY_REFUSAL_ACCEPTANCE \
	-ffunction-sections -fdata-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables
# COFF unwind records retain unused progress-store entry points and their node
# dependencies. This C-only refusal fixture needs no unwinding: section GC can
# then retain the real pre-mutation path without GCC-only whole-program LTO.
ZCL_WINDOWS_ACCEPTANCE_progress_store_refusal_LIBS := \
	-Wl,--gc-sections -ladvapi32 \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_read_mapping_SOURCES := \
	platform/modules/platform/tests/read_mapping_windows_acceptance.c \
	platform/modules/platform/src/read_mapping.c
ZCL_WINDOWS_ACCEPTANCE_rom_bundle_admission_refusal_SOURCES := \
	tests/harness/src/rom_bundle_admission_refusal_acceptance.c \
	engine/composition/src/rom_bundle_admission.c
ZCL_WINDOWS_ACCEPTANCE_rom_bundle_admission_refusal_LIBS := \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_rpc_client_transport_SOURCES := \
	platform/modules/platform/tests/rpc_client_transport_windows_acceptance.c \
	engine/controllers/src/rpc_client.c \
	platform/modules/json/src/json.c \
	platform/modules/encoding/src/utilstrencodings.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/platform/src/clock.c
ZCL_WINDOWS_ACCEPTANCE_rpc_client_transport_LIBS := \
	-lws2_32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_rng_SOURCES := \
	tests/harness/src/rng_acceptance.c \
	platform/modules/platform/src/rng.c \
	platform/modules/base/src/cleanse.c
ZCL_WINDOWS_ACCEPTANCE_rng_LIBS := -lbcrypt
ZCL_WINDOWS_ACCEPTANCE_safe_root_read_SOURCES := \
	platform/modules/platform/tests/safe_root_read_windows_acceptance.c \
	platform/modules/platform/src/safe_root_read.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_sd_notify_unsupported_SOURCES := \
	tests/harness/src/sd_notify_unsupported_acceptance.c \
	platform/modules/util/src/sd_notify.c

# The canonical semantic manifest reader (docs/work/SEMANTIC_MANIFEST.md):
# golden vector, every checked-in fixture (embedded at compile time, see
# tests/harness/src/semantic_manifest_windows_fixtures.h) folded into one
# pinned SHA3 ledger digest, and the decoder's refusal set. No Windows API
# is used, so this row is also the program tests/harness/src/
# test_semantic_manifest.c smt_t_ledger recomputes the identical ledger
# digest for, natively, from the live fixture files.
ZCL_WINDOWS_ACCEPTANCE_semantic_manifest_SOURCES := \
	tests/harness/src/semantic_manifest_windows_acceptance.c \
	contexts/commons/modules/vcs/src/semantic_manifest.c \
	contexts/commons/modules/vcs/src/semantic_manifest_build.c \
	platform/modules/sha3/src/sha3.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_snapshot_candidate_output_refusal_SOURCES := \
	tests/harness/src/snapshot_candidate_output_refusal_acceptance.c \
	engine/composition/src/consensus_state_snapshot_candidate_output.c
ZCL_WINDOWS_ACCEPTANCE_snapshot_candidate_output_refusal_FLAGS := -Iengine/composition/src
ZCL_WINDOWS_ACCEPTANCE_snapshot_export_refusal_SOURCES := \
	tests/harness/src/snapshot_export_refusal_acceptance.c \
	engine/composition/src/consensus_state_snapshot_export_windows.c
ZCL_WINDOWS_ACCEPTANCE_snapshot_export_refusal_FLAGS := -Iengine/composition/src
ZCL_WINDOWS_ACCEPTANCE_snapshot_install_activate_refusal_SOURCES := \
	tests/harness/src/snapshot_install_activate_refusal_acceptance.c \
	engine/composition/src/consensus_state_snapshot_install_activate_windows.c
ZCL_WINDOWS_ACCEPTANCE_snapshot_install_activate_refusal_FLAGS := -Iengine/composition/src
ZCL_WINDOWS_ACCEPTANCE_socket_compat_SOURCES := \
	platform/modules/platform/tests/socket_compat_windows_acceptance.c \
	platform/modules/platform/src/socket_batch.c \
	platform/modules/platform/src/socket_events.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_socket_compat_LIBS := -lws2_32
ZCL_WINDOWS_ACCEPTANCE_socket_events_batch_SOURCES := \
	platform/modules/platform/tests/socket_events_batch_windows_acceptance.c \
	platform/modules/platform/src/socket_batch.c \
	platform/modules/platform/src/socket_events.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_socket_events_batch_LIBS := -lws2_32
ZCL_WINDOWS_ACCEPTANCE_socket_io_iocp_SOURCES := \
	platform/modules/platform/tests/socket_io_iocp_windows_acceptance.c \
	platform/modules/platform/src/socket_io.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_socket_io_iocp_LIBS := -lws2_32
# The retained-directory SQLite VFS proof binds its source-local private ACL
# header by relative include, so this row does not broaden the include search
# path to all of platform/modules/platform/src. The vendored amalgamation links from the
# private acceptance archive ($(ZCL_WINDOWS_ACCEPTANCE_SQLITE) in the top
# Makefile), keeping the strict flags on our own sources only.
ZCL_WINDOWS_ACCEPTANCE_sqlite_vfs_dir_SOURCES := \
	tests/harness/src/sqlite_vfs_dir_windows_acceptance.c \
	engine/modules/storage/src/sqlite_vfs_dir_windows.c \
	engine/modules/storage/src/sqlite_vfs_dir_windows_registration.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_sqlite_vfs_dir_LIBDEPS := \
	engine/modules/storage/src/sqlite_vfs_dir_windows_internal.h \
	$(ZCL_WINDOWS_ACCEPTANCE_SQLITE)
ZCL_WINDOWS_ACCEPTANCE_sqlite_vfs_dir_LIBS := \
	$(ZCL_WINDOWS_ACCEPTANCE_SQLITE) -ladvapi32
ZCL_WINDOWS_ACCEPTANCE_spawn_capture_SOURCES := \
	platform/modules/platform/tests/spawn_capture_windows_acceptance.c \
	$(SPAWN_SRCS) $(SPAWN_WINDOWS_SRCS) \
	platform/modules/platform/src/os_proc.c \
	platform/modules/base/src/result.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/log_level.c
ZCL_WINDOWS_ACCEPTANCE_stale_lock_capability_SOURCES := \
	tests/harness/src/stale_lock_capability_acceptance.c \
	platform/modules/platform/src/os_proc.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_stale_lock_capability_LIBS := -ladvapi32 -lpsapi
ZCL_WINDOWS_ACCEPTANCE_state_root_SOURCES := \
	platform/modules/platform/tests/state_root_windows_acceptance.c \
	platform/modules/platform/src/state_root.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_state_root_LIBS := -ladvapi32 -lshell32 -lole32 -luuid
ZCL_WINDOWS_ACCEPTANCE_thread_join_SOURCES := \
	platform/modules/platform/tests/thread_join_windows_acceptance.c
ZCL_WINDOWS_ACCEPTANCE_thread_join_LIBS := \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_thread_qos_win_SOURCES := \
	platform/modules/platform/tests/thread_qos_windows_acceptance.c \
	platform/modules/util/src/thread_qos.c \
	platform/modules/platform/src/logical_cpu.c \
	platform/modules/platform/src/os_proc_mem.c \
	platform/modules/base/src/log_level.c
ZCL_WINDOWS_ACCEPTANCE_thread_qos_win_FLAGS := -DZCL_TESTING
ZCL_WINDOWS_ACCEPTANCE_thread_qos_win_LIBS := -lntdll -lpsapi
ZCL_WINDOWS_ACCEPTANCE_ui_host_transport_SOURCES := \
	tests/harness/src/ui_host_transport_windows_acceptance.c \
	contexts/explorer/views/src/ui_present_host_transport.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/platform/src/clock.c
ZCL_WINDOWS_ACCEPTANCE_ui_host_transport_LIBS := \
	-ladvapi32 $(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_utxo_recovery_ldb_copy_refusal_SOURCES := \
	tests/harness/src/utxo_recovery_ldb_copy_windows_refusal_acceptance.c \
	engine/services/src/utxo_recovery_ldb_copy.c \
	platform/modules/base/src/result.c
ZCL_WINDOWS_ACCEPTANCE_wallet_recovery_directory_SOURCES := \
	tests/harness/src/wallet_recovery_directory_windows_acceptance.c \
	contexts/wallet/services/src/wallet_recovery_service.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/result.c
ZCL_WINDOWS_ACCEPTANCE_wallet_recovery_directory_FLAGS := \
	-DZCL_TESTING -Itools -ffunction-sections \
	-fno-unwind-tables -fno-asynchronous-unwind-tables
ZCL_WINDOWS_ACCEPTANCE_wallet_recovery_directory_LIBS := \
	-Wl,--gc-sections -ladvapi32
ZCL_WINDOWS_ACCEPTANCE_wallet_restore_refusal_SOURCES := \
	tests/harness/src/wallet_restore_windows_refusal_acceptance.c \
	contexts/wallet/services/src/wallet_restore_service.c \
	platform/modules/base/src/result.c
ZCL_WINDOWS_ACCEPTANCE_wallet_restore_refusal_FLAGS := -Itests/harness/include
ZCL_WINDOWS_ACCEPTANCE_watcher_lease_SOURCES := \
	platform/modules/platform/tests/watcher_lease_windows_acceptance.c \
	platform/modules/platform/src/watcher_lease.c \
	platform/modules/platform/src/process_lifecycle.c \
	platform/modules/platform/src/current_identity.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/os_proc.c \
	platform/modules/platform/src/positioned_file.c \
	platform/modules/platform/src/rng.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_watcher_lease_LIBS := \
	-ladvapi32 -lpsapi -lshell32 -lbcrypt
ZCL_WINDOWS_ACCEPTANCE_watcher_store_SOURCES := \
	platform/modules/platform/tests/watcher_store_windows_acceptance.c \
	platform/modules/platform/src/watcher_store.c \
	$(ZCL_WINDOWS_ACCEPTANCE_DIRECTORY_TXN) \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/rng.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_watcher_store_LIBS := -ladvapi32 -lbcrypt
ZCL_WINDOWS_ACCEPTANCE_workpool_SOURCES := \
	tests/harness/src/workpool_windows_acceptance.c \
	platform/modules/util/src/workpool.c \
	platform/modules/base/src/safe_alloc.c
ZCL_WINDOWS_ACCEPTANCE_workpool_LIBS := \
	$(ZCL_WINDOWS_ACCEPTANCE_PTHREAD_LIB)
ZCL_WINDOWS_ACCEPTANCE_zcode_benchmark_executor_refusal_SOURCES := \
	tests/harness/src/zcode_benchmark_executor_windows_refusal_acceptance.c \
	contexts/commons/services/src/zcode_benchmark_executor_windows.c \
	platform/modules/base/src/result.c

ZCL_WINDOWS_ACCEPTANCE_plugin_store_SOURCES := \
	tests/harness/src/plugin_store_windows_acceptance.c \
	contexts/commons/modules/plugin/src/plugin_key.c \
	contexts/commons/modules/plugin/src/plugin_pack.c \
	contexts/commons/modules/plugin/src/plugin_fs.c \
	contexts/commons/modules/plugin/src/plugin_store.c \
	contexts/commons/modules/plugin/src/plugin_attest.c \
	contexts/commons/modules/plugin/src/plugin_attest_verify.c \
	contexts/commons/modules/plugin/src/plugin_manifest.c \
	$(ZCL_WINDOWS_ACCEPTANCE_DIRECTORY_TXN) \
	platform/modules/platform/src/directory_transaction_paths.c \
	platform/modules/platform/src/private_file.c \
	platform/modules/platform/src/private_destination.c \
	platform/modules/platform/src/private_directory.c \
	platform/modules/platform/src/private_acl_internal.c \
	platform/modules/platform/src/directory_compat.c \
	platform/modules/platform/src/rng.c \
	platform/modules/base/src/safe_alloc.c \
	platform/modules/base/src/cleanse.c \
	platform/modules/base/src/log_level.c \
	platform/modules/json/src/json.c \
	platform/modules/sha3/src/sha3.c \
	core/modules/crypto/src/ed25519.c \
	core/modules/crypto/src/random_secret.c \
	core/modules/core/src/random.c \
	core/modules/crypto/src/sha512.c
ZCL_WINDOWS_ACCEPTANCE_plugin_store_FLAGS := \
	-DZCL_TESTING -Icontexts/commons/modules/plugin/src \
	-ffunction-sections -fdata-sections
ZCL_WINDOWS_ACCEPTANCE_plugin_store_LIBS := \
	-Wl,--gc-sections -ladvapi32 -lbcrypt

# Link guard for vendor/tor_stub.c: the offline stub must define the raw
# stream write/close symbols that failed to link with MinGW gcc 16 under LTO,
# and must leave dynhost_stream_open undefined (see the program header).
ZCL_WINDOWS_ACCEPTANCE_tor_stub_stream_SOURCES := \
	tests/harness/src/tor_stub_stream_windows_acceptance.c \
	vendor/tor_stub.c
