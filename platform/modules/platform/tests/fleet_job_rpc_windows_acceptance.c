/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Exercise the typed job client over native loopback TCP and real PSK authority. */
#if defined(_WIN32)
#include "platform/socket_compat.h"
#include "command/native_dev_job_adapter.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "platform/clock.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/rng.h"
#include "platform/temp_directory.h"
#include "platform/windows_path.h"
#include "services/device_host_psk.h"
#include "services/device_identity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Public fixture bytes from the production profile, pairing and credential
 * encoders. Windows can reopen these stores; publication requires directory
 * durability that Windows has yet to qualify. Private scalars are repeated
 * 0x11 and 0x22, the PSK is repeated 0x44, and the grant is valid at wall
 * time 150. Only the early-poll case scales the live monotonic clock. */
static const char fixture_credential_id[] =
    "3333333333333333333333333333333333333333333333333333333333333333";
static const char fixture_psk[] =
    "5a323350534b433100010000000000d83e50c8c4ad2d360b4f48aae7be0c0b36"
    "72f5f985e3a53dec89908003ca83c7ec33333333333333333333333333333333"
    "3333333333333333333333333333333300000000000000010faa684ed28867b9"
    "7f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f207b4e909bbe7ffe44"
    "c465a220037d608ee35897d31ef972f07f74892cb0f73f134444444444444444"
    "444444444444444444444444444444444444444444444444788391c46849efae"
    "156321d958bdd9938f6997bc3c32feec9929be6e070360ba";
static const char fixture_client_public[] =
    "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13";
static const char fixture_client_profile[] =
    "5a32334f574e01007b4e909bbe7ffe44c465a220037d608ee35897d31ef972f0"
    "7f74892cb0f73f13";
static const char fixture_client_grant[] =
    "5a323344455605003e50c8c4ad2d360b4f48aae7be0c0b3672f5f985e3a53dec"
    "89908003ca83c7ec7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f0"
    "7f74892cb0f73f130faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22"
    "a1c4cf2678570f206400000000000000c8000000000000000000000000000000"
    "00000000000000000800000000000000ae08ae08000000000200000000000000"
    "3333333333333333333333333333333333333333333333333333333333333333"
    "01000000000000000faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22"
    "a1c4cf2678570f207b4e909bbe7ffe44c465a220037d608ee35897d31ef972f0"
    "7f74892cb0f73f130000000000000000e73e9df1e1ebea2f42d5307c1be10ad1"
    "09ece8363aecde5991b887d00be067a1";
static const char fixture_server_public[] =
    "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20";
static const char fixture_server_profile[] =
    "5a32334f574e01000faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22"
    "a1c4cf2678570f20";
static const char fixture_server_grant[] =
    "5a323344455605003e50c8c4ad2d360b4f48aae7be0c0b3672f5f985e3a53dec"
    "89908003ca83c7ec0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22"
    "a1c4cf2678570f207b4e909bbe7ffe44c465a220037d608ee35897d31ef972f0"
    "7f74892cb0f73f136400000000000000c8000000000000000000000000000000"
    "00000000000000000800000000000000ae08ae08000000000200000000000000"
    "3333333333333333333333333333333333333333333333333333333333333333"
    "01000000000000000faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22"
    "a1c4cf2678570f207b4e909bbe7ffe44c465a220037d608ee35897d31ef972f0"
    "7f74892cb0f73f1300000000000000000d015dba3bf0b243f4b115a2e44b56d7"
    "b6aac95d30bc72c497cb36c28e9f4676";

enum { FIXTURE_PORT = 2222, SERVER_MS = 5000, STALL_MS = 250, SLICED_STALL_MS = 35000,
       PATH_CAP = 1024 };
static const uint8_t job_key[FJ_SVC_KEY_BYTES] = {0x55};
static const uint8_t wrong_key[FJ_SVC_KEY_BYTES] = {0x56};
static const char happy[] = "{\"ok\":true,\"data\":{\"state\":\"exited\",\"exit_code\":0}}";
static const char busy[] = "{\"ok\":false,\"error\":{\"code\":\"BUSY\"}}";
static const char running[] = "{\"ok\":true,\"data\":{\"state\":\"running\"}}";
static const char exited[] = "{\"ok\":true,\"data\":{\"state\":\"exited\"}}";
static const char job_request[] = "{\"operation\":\"wait\",\"job_id\":\"fixture\",\"timeout_s\":2}";

struct fixture_peer {
    char directory[PATH_CAP];
    struct device_pairing_store store;
    uint8_t peer[32], root[32];
};

struct fixture {
    char root[PLATFORM_TEMP_PATH_MAX];
    char route[PATH_CAP], key[PATH_CAP], wrong_key[PATH_CAP];
    struct fixture_peer client, server;
};

static bool fixture_path(char out[PATH_CAP], const char *root, const char *leaf)
{
    int n = snprintf(out, PATH_CAP, "%s/%s", root, leaf);
    return n > 0 && n < PATH_CAP;
}

static bool fixture_write(const char *path, const void *bytes, size_t len)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    bool ok = platform_private_file_create(path, &file);
    if (ok && len) ok = platform_private_file_write_at(&file, bytes, len, 0);
    platform_private_file_close(&file);
    return ok;
}

static bool fixture_write_hex(const char *directory, const char *leaf, const char *hex)
{
    char path[PATH_CAP];
    uint8_t bytes[512];
    size_t len = strlen(hex) / 2;
    bool ok = len <= sizeof bytes && zcl_hex_decode(hex, bytes, len) &&
              fixture_path(path, directory, leaf) && fixture_write(path, bytes, len);
    memory_cleanse(bytes, sizeof bytes);
    return ok;
}

static void fixture_grant_name(char leaf[71], const char *peer)
{
    (void)snprintf(leaf, 71, "%s.grant", peer);
}

static void fixture_psk_name(char leaf[69])
{
    (void)snprintf(leaf, 69, "%s.psk", fixture_credential_id);
}

static bool fixture_peer_files(struct fixture_peer *peer, bool client, const char *peer_hex)
{
    char grant_leaf[71], psk_leaf[69], lock[PATH_CAP], path[PATH_CAP];
    uint8_t private_key[32];
    memset(private_key, client ? 0x11 : 0x22, sizeof private_key);
    fixture_grant_name(grant_leaf, peer_hex);
    fixture_psk_name(psk_leaf);
    bool ok = fixture_path(path, peer->directory, "v2_identity.key") &&
              fixture_write(path, private_key, sizeof private_key) &&
              fixture_write_hex(peer->directory, "owner-device.profile",
                                 client ? fixture_client_profile : fixture_server_profile) &&
              fixture_write_hex(peer->directory, grant_leaf,
                                 client ? fixture_client_grant : fixture_server_grant) &&
              fixture_write_hex(peer->directory, psk_leaf, fixture_psk) &&
              fixture_path(lock, peer->directory, "authority.lock") &&
              fixture_write(lock, NULL, 0);
    memory_cleanse(private_key, sizeof private_key);
    return ok;
}

static bool fixture_peer_open(struct fixture_peer *peer, const char *root, bool client)
{
    const char *peer_hex = client ? fixture_server_public : fixture_client_public;
    struct device_identity identity = {0};
    struct device_identity_publication_report report;
    struct db_device_pairing row;
    bool ok = fixture_path(peer->directory, root, client ? "client" : "server") &&
              platform_private_directory_create(peer->directory) &&
              fixture_peer_files(peer, client, peer_hex) &&
              zcl_hex_decode(peer_hex, peer->peer, sizeof peer->peer) &&
              device_identity_open(&identity, peer->directory, false, &report).ok &&
              device_identity_pair_store(&identity, peer->peer, &peer->store).ok &&
              db_device_pairing_inspect(&peer->store, peer->peer, &row, peer->root);
    device_identity_close(&identity);
    return ok;
}

static bool fixture_open(struct fixture *fixture)
{
    return platform_temp_directory_create("z23-fleet-job-rpc-", fixture->root, sizeof fixture->root) &&
           fixture_peer_open(&fixture->client, fixture->root, true) &&
           fixture_peer_open(&fixture->server, fixture->root, false) &&
           fixture_path(fixture->route, fixture->client.directory, "route.json") &&
           fixture_path(fixture->key, fixture->client.directory, "job.key") &&
           fixture_path(fixture->wrong_key, fixture->root, "wrong.key") &&
           fixture_write(fixture->key, job_key, sizeof job_key) &&
           fixture_write(fixture->wrong_key, wrong_key, sizeof wrong_key);
}

static bool fixture_rmdir(const char *path)
{
    wchar_t wide[32768];
    if (!platform_windows_wide_path(path, wide)) return false;
    if (RemoveDirectoryW(wide)) return true;
    DWORD error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

static bool fixture_unlink(const char *path)
{
    return !*path || platform_private_file_unlink_missing_ok(path);
}

static bool fixture_peer_remove(const struct fixture_peer *peer, const char *peer_hex)
{
    if (!*peer->directory) return true;
    char grant[71], psk[69], path[PATH_CAP];
    fixture_grant_name(grant, peer_hex);
    fixture_psk_name(psk);
    const char *const leaves[] = {grant, psk, "v2_identity.key", "owner-device.profile", "authority.lock"};
    bool ok = true;
    for (size_t i = 0; i < sizeof leaves / sizeof *leaves; ++i)
        ok = (fixture_path(path, peer->directory, leaves[i]) && fixture_unlink(path)) && ok;
    return fixture_rmdir(peer->directory) && ok;
}

static bool fixture_remove(const struct fixture *fixture)
{
    if (!*fixture->root) return true;
    char junction[PATH_CAP];
    bool ok = fixture_path(junction, fixture->root, "junction") && fixture_rmdir(junction);
    ok = fixture_unlink(fixture->key) && ok;
    ok = fixture_unlink(fixture->wrong_key) && ok;
    ok = fixture_unlink(fixture->route) && ok;
    ok = fixture_peer_remove(&fixture->client, fixture_server_public) && ok;
    ok = fixture_peer_remove(&fixture->server, fixture_client_public) && ok;
    return fixture_rmdir(fixture->root) && ok;
}

static bool fixture_route_network(struct json_value *json, uint16_t port, int session_ms)
{
    return json_push_kv_str(json, "route_address", "127.0.0.1") &&
           json_push_kv_int(json, "route_port", port) &&
           json_push_kv_int(json, "connect_ms", 1000) &&
           json_push_kv_int(json, "handshake_ms", 2000) &&
           json_push_kv_int(json, "session_ms", session_ms) &&
           json_push_kv_int(json, "idle_ms", session_ms);
}

static bool fixture_route(const struct fixture *fixture, uint16_t port, bool wrong_root,
                          int session_ms)
{
    uint8_t root[32];
    char root_hex[65], text[4096];
    memcpy(root, fixture->client.root, sizeof root);
    if (wrong_root) root[0] ^= 1;
    zcl_hex_encode(root, sizeof root, root_hex);
    struct json_value json;
    json_init(&json);
    json_set_object(&json);
    bool ok = json_push_kv_str(&json, "directory", fixture->client.directory) &&
              json_push_kv_str(&json, "peer_key", fixture_server_public) &&
              json_push_kv_str(&json, "expected_root", root_hex) &&
              json_push_kv_str(&json, "route_id", "fixture") &&
              json_push_kv_bool(&json, "confirm", true) &&
              json_push_kv_int(&json, "target_port", FIXTURE_PORT) &&
              fixture_route_network(&json, port, session_ms);
    size_t len = ok ? json_write(&json, text, sizeof text) : 0;
    json_free(&json);
    return len && len < sizeof text && fixture_write(fixture->route, text, len);
}

static platform_socket_t fixture_listen(uint16_t *port)
{
    platform_socket_t sock = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (sock == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int size = sizeof address;
    if (bind(sock, (const struct sockaddr *)&address, sizeof address) == 0 &&
        listen(sock, 2) == 0 && getsockname(sock, (struct sockaddr *)&address, &size) == 0) {
        *port = ntohs(address.sin_port);
        return sock;
    }
    platform_socket_close(sock);
    return INVALID_SOCKET;
}

static bool fixture_flush(platform_socket_t sock, struct device_host_psk_session *psk)
{
    while (psk->pending_used) {
        struct device_pairing_guard guard = {0};
        enum device_host_psk_result status;
        const uint8_t *bytes;
        size_t len;
        platform_socket_pollfd fd = {.fd = sock, .events = POLLWRNORM};
        if (platform_socket_poll(&fd, 1, SERVER_MS) <= 0 || !(fd.revents & POLLWRNORM))
            return false;
        if (!device_host_psk_pending_acquire(psk, &guard, &bytes, &len, &status).ok || !len)
            return false;
        int n = platform_socket_send_nonblocking(sock, bytes, len);
        if (!device_host_psk_pending_written(psk, &guard, n > 0 ? (size_t)n : 0, &status).ok ||
            n <= 0) return false;
    }
    return true;
}

/* Read tiny pieces so the fixture independently exercises exact PSK feeding
 * without assuming how TCP delivers the client's writes. */
static bool fixture_feed(platform_socket_t sock, struct device_host_psk_session *psk)
{
    uint8_t bytes[97];
    size_t need = psk->incoming_expected ? psk->incoming_expected : DEVICE_HOST_PSK_HEADER;
    need -= psk->incoming_used;
    if (need > sizeof bytes) need = sizeof bytes;
    int n = recv(sock, (char *)bytes, (int)need, 0);
    size_t used = 0;
    enum device_host_psk_result status;
    return n > 0 && device_host_psk_receive_bytes(psk, bytes, (size_t)n, &used, &status).ok &&
           used == (size_t)n;
}

static bool fixture_target(struct device_host_psk_session *psk)
{
    struct device_pairing_guard guard = {0};
    enum device_host_psk_result status;
    bool held = device_pairing_guard_acquire_host_psk(psk->spec.store, psk->spec.peer,
        psk->spec.approved_root, (uint64_t)(clock_now_wall_ms() / 1000),
        &psk->snapshot.row.host_scope.binding.psk, DEVICE_PAIRING_HOST_INBOUND, FIXTURE_PORT, &guard);
    bool ok = held && device_host_psk_target_admitted(psk, &guard, &status).ok;
    device_pairing_guard_release(&guard);
    return ok;
}

static bool fixture_handshake(platform_socket_t sock, struct device_host_psk_session *psk)
{
    while (psk->phase != DEVICE_HOST_PSK_ESTABLISHED) {
        if (!fixture_flush(sock, psk)) return false;
        if (psk->phase == DEVICE_HOST_PSK_ESTABLISHED) break;
        if (!fixture_feed(sock, psk)) return false;
        if (psk->phase == DEVICE_HOST_PSK_NEED_TARGET && !fixture_target(psk)) return false;
    }
    return true;
}

static bool fixture_read(platform_socket_t sock, struct device_host_psk_session *psk,
                          uint8_t *out, size_t len)
{
    while (len) {
        if (!psk->plaintext_used) {
            if (psk->receive_fin || !fixture_feed(sock, psk)) return false;
            continue;
        }
        struct device_pairing_guard guard = {0};
        enum device_host_psk_result status;
        const uint8_t *bytes;
        size_t available;
        if (!device_host_psk_plaintext_acquire(psk, &guard, &bytes, &available, &status).ok ||
            !available) return false;
        size_t n = available < len ? available : len;
        memcpy(out, bytes, n);
        if (!device_host_psk_plaintext_released(psk, &guard, n, &status).ok) return false;
        out += n;
        len -= n;
    }
    return true;
}

static bool fixture_send(platform_socket_t sock, struct device_host_psk_session *psk,
                          uint8_t type, const uint8_t *payload, size_t len)
{
    uint8_t frame[FJ_SVC_HDR_BYTES + 128];
    if (len > sizeof frame - FJ_SVC_HDR_BYTES) return false;
    zcl_fj_svc_frame_header(frame, type, (uint32_t)len);
    memcpy(frame + FJ_SVC_HDR_BYTES, payload, len);
    /* Split both the five-byte header and its payload across PSK records. */
    const size_t starts[] = {0, 2, FJ_SVC_HDR_BYTES + 3, FJ_SVC_HDR_BYTES + len};
    for (size_t i = 0; i < 3; ++i) {
        enum device_host_psk_result status;
        if (!device_host_psk_queue_data(psk, frame + starts[i], starts[i + 1] - starts[i],
                                        &status).ok || !fixture_flush(sock, psk)) return false;
    }
    return true;
}

static bool fixture_request_json(const uint8_t *bytes, size_t len)
{
    struct json_value request;
    json_init(&request);
    bool parsed = json_read(&request, (const char *)bytes, len);
    const char *op = parsed ? json_get_str(json_get(&request, "operation")) : NULL;
    const char *id = parsed ? json_get_str(json_get(&request, "job_id")) : NULL;
    int64_t slice = parsed ? json_get_int(json_get(&request, "timeout_s")) : 0;
    bool valid = op && id && !strcmp(op, "wait") && !strcmp(id, "fixture") &&
                 slice >= 1 && slice <= FJ_SVC_WAIT_SLICE_MAX_S;
    json_free(&request);
    return valid;
}

static bool fixture_request(platform_socket_t sock, struct device_host_psk_session *psk,
                             const uint8_t nonce[FJ_SVC_NONCE_BYTES], bool *auth)
{
    uint8_t hdr[FJ_SVC_HDR_BYTES], req[FJ_SVC_REQUEST_MAX], mac[FJ_SVC_MAC_BYTES];
    if (!fixture_read(sock, psk, hdr, sizeof hdr) || hdr[0] != FJ_SVC_FRAME_REQUEST)
        return false;
    size_t len = zcl_fj_svc_frame_length(hdr);
    if (len <= FJ_SVC_MAC_BYTES || len > sizeof req || !fixture_read(sock, psk, req, len))
        return false;
    zcl_fj_svc_mac(job_key, nonce, req + FJ_SVC_MAC_BYTES, len - FJ_SVC_MAC_BYTES, mac);
    *auth = memcmp(req, mac, sizeof mac) == 0;
    memory_cleanse(mac, sizeof mac);
    bool ok = fixture_request_json(req + FJ_SVC_MAC_BYTES, len - FJ_SVC_MAC_BYTES);
    memory_cleanse(req, sizeof req);
    return ok;
}

enum fixture_case { HAPPY, BUSY, SLICED, BAD_MAC, BAD_ROOT, STALL, SLICED_STALL,
                    ROUTE_JUNCTION, KEY_JUNCTION };

static int fixture_session_ms(enum fixture_case test)
{
    /* Let the old 30s slice transport deadline expire before the fixture does. */
    return test == SLICED_STALL ? SLICED_STALL_MS : SERVER_MS;
}

struct fixture_server {
    platform_socket_t listener;
    struct fixture_peer *peer;
    enum fixture_case test;
    const char *failed;
};

static const char *fixture_response(enum fixture_case test, size_t slice)
{
    switch (test) {
    case BUSY: return busy;
    case SLICED: return slice ? exited : running;
    default: return happy;
    }
}

static bool fixture_clean_eof(platform_socket_t sock)
{
    char byte;
    return recv(sock, &byte, 1, 0) == 0;
}

static const char *fixture_job(platform_socket_t sock, struct device_host_psk_session *psk,
                               enum fixture_case test, size_t slice)
{
    uint8_t nonce[FJ_SVC_NONCE_BYTES];
    bool auth;
    if (!rng_host_fill(nonce, sizeof nonce) ||
        !fixture_send(sock, psk, FJ_SVC_FRAME_CHALLENGE, nonce, sizeof nonce) ||
        !fixture_request(sock, psk, nonce, &auth)) return "challenge or request";
    if (test == BAD_MAC) return auth ? "invalid MAC accepted" : NULL;
    if (!auth) return "valid MAC refused";
    if (test == STALL || test == SLICED_STALL)
        return fixture_clean_eof(sock) ? NULL : "stalled client did not close";
    const char *response = fixture_response(test, slice);
    if (!fixture_send(sock, psk, FJ_SVC_FRAME_RESPONSE, (const uint8_t *)response, strlen(response)))
        return "response write";
    while (!psk->receive_fin)
        if (!fixture_feed(sock, psk)) return "missing authenticated client FIN";
    return NULL;
}

static const char *fixture_connection(platform_socket_t sock, struct fixture_peer *peer,
                                      enum fixture_case test, size_t slice)
{
    if (test == BAD_ROOT) return fixture_clean_eof(sock) ? NULL : "unapproved root sent handshake bytes";
    struct device_host_psk_session psk;
    device_host_psk_init(&psk);
    struct device_host_psk_spec spec = {.store = &peer->store, .direction = DEVICE_PAIRING_HOST_INBOUND,
        .port = FIXTURE_PORT,
        .deadline_ns = clock_now_monotonic_ns() + fixture_session_ms(test) * INT64_C(1000000)};
    memcpy(spec.peer, peer->peer, sizeof spec.peer);
    memcpy(spec.approved_root, peer->root, sizeof spec.approved_root);
    /* A fixed test nonce without the large-record flag qualifies legacy
     * request chunking. Use ordinary negotiation for the other cases. */
    const uint8_t legacy_nonce[32] = {0x51};
    if (test == HAPPY) device_host_psk_test_nonce(legacy_nonce, false);
    enum device_host_psk_result status;
    bool ready = device_host_psk_start(&psk, &spec, &status).ok && fixture_handshake(sock, &psk);
    const char *failed = ready ? fixture_job(sock, &psk, test, slice) : "PSK handshake";
    device_host_psk_destroy(&psk);
    return failed;
}

static DWORD WINAPI fixture_serve(LPVOID arg)
{
    struct fixture_server *server = arg;
    size_t sessions = server->test == SLICED ? 2u : 1u;
    for (size_t i = 0; i < sessions; ++i) {
        if (platform_socket_wait_readable(server->listener, SERVER_MS) <= 0) {
            server->failed = "accept deadline";
            break;
        }
        platform_socket_t sock = accept(server->listener, NULL, NULL);
        if (sock == INVALID_SOCKET) {
            server->failed = "accept";
            break;
        }
        bool ready = platform_socket_set_receive_timeout(sock, fixture_session_ms(server->test)) == 0 &&
                     platform_socket_set_no_delay(sock, true) == 0;
        server->failed = ready ? fixture_connection(sock, server->peer, server->test, i)
                               : "socket options";
        platform_socket_close(sock);
        if (server->failed) break;
    }
    return 0;
}

static bool fixture_make_junction(const char *root)
{
    wchar_t directory[PLATFORM_TEMP_PATH_MAX], cmd[MAX_PATH];
    wchar_t arguments[] = L"cmd.exe /d /v:off /c mklink /J junction client";
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, root, -1, directory, PLATFORM_TEMP_PATH_MAX))
        return false;
    UINT len = GetSystemDirectoryW(cmd, MAX_PATH);
    static const wchar_t suffix[] = L"\\cmd.exe";
    if (!len || len + sizeof suffix / sizeof *suffix > MAX_PATH) return false;
    wcscpy(cmd + len, suffix);
    STARTUPINFOW startup = {.cb = sizeof startup};
    PROCESS_INFORMATION child;
    if (!CreateProcessW(cmd, arguments, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL,
                        directory, &startup, &child)) return false;
    DWORD code = 1;
    DWORD wait = WaitForSingleObject(child.hProcess, SERVER_MS);
    if (wait == WAIT_TIMEOUT) {
        (void)TerminateProcess(child.hProcess, 1);
        (void)WaitForSingleObject(child.hProcess, SERVER_MS);
    }
    bool ok = wait == WAIT_OBJECT_0 && GetExitCodeProcess(child.hProcess, &code) && !code;
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return ok;
}

static bool fixture_junction(const struct fixture *fixture, platform_socket_t listener,
                             bool junction_key)
{
    char path[PATH_CAP], response[128];
    wchar_t wide[32768];
    bool timeout = true;
    const char *leaf = junction_key ? "junction/job.key" : "junction/route.json";
    if (!fixture_path(path, fixture->root, leaf) || !platform_windows_wide_path(path, wide) ||
        GetFileAttributesW(wide) == INVALID_FILE_ATTRIBUTES) return false;
    /* With no accept thread, every completed connection stays in the listener backlog. */
    platform_socket_pollfd fd = {.fd = listener, .events = POLLRDNORM};
    if (platform_socket_poll(&fd, 1, 0) != 0) return false;
    int result = zcl_fj_svc_tunnel_rpc(NULL, junction_key ? fixture->route : path,
                                      junction_key ? path : fixture->key, job_request,
                                      response, sizeof response, 1000, &timeout);
    return result == -1 && !timeout && !response[0] && platform_socket_poll(&fd, 1, 0) == 0;
}

static int fixture_rpc(const struct fixture *fixture, enum fixture_case test,
                       char response[128], bool *timeout)
{
    if (test == SLICED || test == SLICED_STALL)
        return zcl_fj_svc_tunnel_wait_rpc(NULL, fixture->route, fixture->key, "fixture",
                                         test == SLICED_STALL ? 1 : 10, response, 128, timeout);
    char request[FJ_SVC_REQUEST_MAX - FJ_SVC_MAC_BYTES + 1];
    const char *json = job_request;
    if (test == HAPPY) {
        memcpy(request, job_request, sizeof job_request - 1);
        memset(request + sizeof job_request - 1, ' ', sizeof request - sizeof job_request);
        request[sizeof request - 1] = '\0';
        json = request;
    }
    const char *key = test == BAD_MAC ? fixture->wrong_key : fixture->key;
    return zcl_fj_svc_tunnel_rpc(NULL, fixture->route, key, json, response, 128,
                                  test == STALL ? STALL_MS : SERVER_MS, timeout);
}

static bool fixture_timed_out(int result, bool timeout, const char *response)
{
    return result == -1 && timeout && !response[0];
}

static bool fixture_expect_result(enum fixture_case test, int result, bool timeout,
                                  const char *response, int64_t elapsed_ms)
{
    if (test == SLICED_STALL) {
        printf("stalled 1s slice elapsed = %lld ms\n", (long long)elapsed_ms);
        return fixture_timed_out(result, timeout, response) && elapsed_ms < SERVER_MS;
    }
    if (test == STALL) {
        printf("response stall elapsed = %lld ms, timed out = %d\n", (long long)elapsed_ms, timeout);
        return fixture_timed_out(result, timeout, response) && elapsed_ms >= STALL_MS;
    }
    if (test == BAD_MAC || test == BAD_ROOT)
        return result == -1 && !timeout && !response[0];
    return result == (test == BUSY ? 1 : 0) && !timeout &&
           !strcmp(response, fixture_response(test, 1));
}

static bool fixture_round_trip(struct fixture *fixture, struct fixture_server *server)
{
    /* Winpthreads can retain a process-wide event on first contention.
     * Own this fixture thread directly so the handle check measures the RPC. */
    HANDLE thread = CreateThread(NULL, 0, fixture_serve, server, 0, NULL);
    if (!thread) {
        fprintf(stderr, "server thread creation failed (win32=%lu)\n", GetLastError());
        return false;
    }
    char response[128];
    bool timeout = true;
    enum fixture_case test = server->test;
    int64_t start = clock_now_monotonic_ns();
    int result = fixture_rpc(fixture, test, response, &timeout);
    int64_t elapsed_ms = (clock_now_monotonic_ns() - start) / 1000000;
    DWORD wait = WaitForSingleObject(thread, (DWORD)fixture_session_ms(test));
    DWORD code = 1;
    bool exited = wait == WAIT_OBJECT_0 && GetExitCodeThread(thread, &code);
    bool closed = CloseHandle(thread) != 0;
    if (wait != WAIT_OBJECT_0) {
        /* The worker may still be using the caller's stack and listener. */
        fprintf(stderr, "server thread wait failed (wait=%lu, closed=%d)\n", wait, closed);
        exit(EXIT_FAILURE);
    }
    if (!exited || code || !closed) {
        fprintf(stderr, "server thread failed (status=%lu, closed=%d)\n", code, closed);
        return false;
    }
    if (server->failed) {
        fprintf(stderr, "server failed at %s (client result %d, timeout %d)\n",
                server->failed, result, timeout);
        return false;
    }
    return fixture_expect_result(test, result, timeout, response, elapsed_ms);
}

static bool fixture_case_run(struct fixture *fixture, enum fixture_case test)
{
    uint16_t port;
    struct fixture_server server = { .listener = fixture_listen(&port), .peer = &fixture->server,
                                     .test = test };
    if (server.listener == INVALID_SOCKET) return false;
    bool junction = test == ROUTE_JUNCTION || test == KEY_JUNCTION;
    bool ok = fixture_route(fixture, port, test == BAD_ROOT, fixture_session_ms(test)) &&
              (junction ? fixture_junction(fixture, server.listener, test == KEY_JUNCTION)
                        : fixture_round_trip(fixture, &server));
    platform_socket_close(server.listener);
    return fixture_unlink(fixture->route) && ok;
}

/* WSAPoll uses real milliseconds. With the client clock at half speed its
 * first empty poll returns well before the absolute response deadline. */
static int64_t fixture_half_speed(void *self)
{
    const clock_iface_t *clock = self;
    return clock->now_monotonic_ns(clock->self) / 2;
}

static bool fixture_early_poll(struct fixture *fixture)
{
    const clock_iface_t *prior = clock_default();
    clock_iface_t native = *prior;
    clock_iface_t slow = {.now_monotonic_ns = fixture_half_speed,
                          .now_wall_ms = native.now_wall_ms, .self = &native};
    clock_set_default(&slow);
    bool ok = fixture_case_run(fixture, STALL);
    clock_set_default(prior);
    printf("%s empty poll before response deadline\n", ok ? "PASS" : "FAIL");
    return ok;
}

static bool fixture_run(bool warmup)
{
    static const char *const names[] = {"happy path and legacy record chunking", "application BUSY",
        "sliced wait", "wrong MAC", "wrong approved root", "response timeout", "stalled sliced wait",
        "route junction refusal before dialing", "key junction refusal before dialing"};
    struct fixture fixture = {0};
    bool ok = fixture_open(&fixture) && fixture_make_junction(fixture.root);
    if (!ok) fputs("FAIL fixture setup\n", stderr);
    if (warmup) {
        ok = ok && fixture_case_run(&fixture, HAPPY) && fixture_case_run(&fixture, ROUTE_JUNCTION);
    } else {
        for (size_t i = 0; ok && i < sizeof names / sizeof *names; ++i) {
            ok = fixture_case_run(&fixture, (enum fixture_case)i);
            printf("%s %s\n", ok ? "PASS" : "FAIL", names[i]);
        }
        if (ok) ok = fixture_early_poll(&fixture);
    }
    bool clean = fixture_remove(&fixture);
    if (!warmup || !clean) printf("temp leftovers = %d\n", clean ? 0 : 1);
    return ok && clean;
}

static int64_t fixture_wall(void *unused)
{
    (void)unused;
    return 150000;
}

int main(void)
{
    const clock_iface_t *native = clock_default();
    clock_iface_t fixture_clock = *native;
    fixture_clock.now_wall_ms = fixture_wall;
    clock_set_default(&fixture_clock);
    /* Warm up WinSock, the server thread and the first CreateProcessW before measuring. */
    bool warmed = fixture_run(true);
    if (!warmed) fputs("FAIL one-shot fixture warmup\n", stderr);
    DWORD before = 0, after = 0;
    bool measured = GetProcessHandleCount(GetCurrentProcess(), &before);
    bool ok = warmed && measured && fixture_run(false);
    measured = GetProcessHandleCount(GetCurrentProcess(), &after) && measured;
    if (measured) printf("handle delta = %lld\n", (long long)after - (long long)before);
    clock_set_default(native);
    return ok && measured && before == after ? 0 : 1;
}
#else
typedef int fleet_job_rpc_windows_acceptance_not_built;
#endif
