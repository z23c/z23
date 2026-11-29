# Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.22)
project(z23android LANGUAGES C)

if(NOT ANDROID OR NOT ANDROID_ABI STREQUAL "arm64-v8a")
    message(FATAL_ERROR "z23android requires the Android NDK arm64-v8a toolchain")
endif()
get_filename_component(Z23_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(Z23_ANDROID_API "35" CACHE STRING "API used to build the bundled crypto archive")
set(Z23_CRYPTO "${Z23_ROOT}/vendor/cross/aarch64-linux-android${Z23_ANDROID_API}/lib/libcrypto.a" CACHE FILEPATH "Pinned Android crypto archive")
if(NOT EXISTS "${Z23_CRYPTO}")
    message(FATAL_ERROR "Build the pinned Android vendor archives before z23android")
endif()
set(Z23_QUIRC_DIR "" CACHE PATH "Prepared quirc sources from make prepare-quirc")
if(NOT EXISTS "${Z23_QUIRC_DIR}/quirc.c")
    message(FATAL_ERROR "Run make apk to prepare the pinned quirc sources")
endif()

add_library(z23android SHARED
    android_main.c node_service.c node_watch.c node_notice.c node_restart.c action_text.c camera.c camera_access.c native_ui.c jni_util.c view_hit.c shell.c surface.c launcher.c layout.c home.c game.c game_view.c controller.c conversation.c bridge_client.c bridge_auth.c operations.c startup_auth.c rpc.c fleet.c
    device_key.c device_key_jni.c payment_code.c wallet_view.c secure_window.c share.c review.c wallet_send.c wallet_send_screen.c wallet_send_node.c wallet_sweep.c wallet_send_device.c wallet_send_keeper.c wallet_send_ui.c wallet_reveal.c pay_stash.c send_key.c payment_notice.c
    setup_words.c setup_wordlist.c setup_state.c setup_node.c wallet_setup.c wallet_setup_ui.c
    audio.c speech_client.c voice.c hosts.c private.c pairing.c scan.c thermal.c nodelog.c params.c params_install.c params_job.c params_android.c
    wallet_screens.c wallet_ui.c
    "${Z23_ROOT}/platform/domain/encoding/src/bech32.c"
    "${Z23_ROOT}/platform/modules/sha3/src/sha3.c"
    "${Z23_ROOT}/contexts/commons/packages/zutf8/src/zutf8.c"
    "${Z23_ROOT}/contexts/commons/packages/zsha256/src/zsha256.c"
    "${Z23_ROOT}/vendor/qrcodegen/qrcodegen.c"
    "${Z23_QUIRC_DIR}/quirc.c" "${Z23_QUIRC_DIR}/decode.c"
    "${Z23_QUIRC_DIR}/identify.c" "${Z23_QUIRC_DIR}/version_db.c"
    "${Z23_ROOT}/platform/modules/json/src/json.c"
    "${Z23_ROOT}/platform/modules/base/src/safe_alloc.c"
    "${Z23_ROOT}/platform/modules/base/src/cleanse.c")
target_include_directories(z23android PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${Z23_ROOT}/contexts/commons/packages/zutf8/include"
    "${Z23_ROOT}/contexts/commons/packages/zsha256/include"
    "${Z23_QUIRC_DIR}"
    "${Z23_ROOT}/vendor/qrcodegen"
    "${Z23_ROOT}/platform/domain/encoding/include"
    "${Z23_ROOT}/platform/adapters/outbound/audio/include"
    "${Z23_ROOT}/platform/modules/json/include"
    "${Z23_ROOT}/platform/modules/base/include"
    "${Z23_ROOT}/platform/modules/platform/include"
    "${Z23_ROOT}/platform/modules/sha3/include"
    "${Z23_ROOT}/vendor/cross/aarch64-linux-android${Z23_ANDROID_API}/include"
    "${Z23_ROOT}/vendor/include")
target_compile_options(z23android PRIVATE -std=c23 -Wall -Wextra -Werror -pedantic
    -fstack-protector-strong -fvisibility=hidden -ffunction-sections -fdata-sections)
option(Z23_PREVIEW_PARAMS "Build a preview with proving parameters" OFF)
target_compile_definitions(z23android PRIVATE _POSIX_C_SOURCE=200809L QUIRC_MAX_REGIONS=65534
    Z23_PREVIEW_PARAMS=$<BOOL:${Z23_PREVIEW_PARAMS}>)
option(Z23_DEVKEY_PROBE "Build the device key phone probe (preview package only)" OFF)
if(Z23_DEVKEY_PROBE)
    target_sources(z23android PRIVATE device_key_probe.c)
    target_compile_definitions(z23android PRIVATE ZAPP_DEVKEY_PROBE=1)
endif()
option(ZAPP_SHARE_FIXTURE "Use a regtest payment request when ShareActivity starts" OFF)
if(ZAPP_SHARE_FIXTURE)
    target_compile_definitions(z23android PRIVATE ZAPP_SHARE_FIXTURE=1)
endif()
target_link_options(z23android PRIVATE -Wl,--no-undefined -Wl,--gc-sections
    -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,max-page-size=16384)
target_link_libraries(z23android PRIVATE "${Z23_CRYPTO}" android log dl m camera2ndk mediandk aaudio)
