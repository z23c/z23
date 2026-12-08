/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * API controller unit tests — routing, input validation, edge cases,
 * and supply calculation correctness.
 *
 * The cases live in test_api_*.c, one file per API area, and share the
 * fixtures declared in test/api_test_fixtures.h. This file only runs them,
 * in the order they were written in: the areas exercise process-global
 * controller state (api_set_state, the progress store, the error ring), so
 * the sequence is part of the contract. */

#include "test/api_test_fixtures.h"
#include "config/boot_internal.h"
#include "rpc/protocol.h"
#include "services/chain_state_service.h"
#include "services/chain_evidence_authority_service.h"
#include "../../../engine/controllers/src/api_controller_internal.h"

#include <stdio.h>
#include <string.h>

static bool api_rpc_probe(const struct json_value *params, bool help,
                          struct json_value *result)
{
    (void)help;
    json_set_int(result, json_get_int(json_at(params, 0)));
    return true;
}

static bool api_rpc_error_matches(const char *body, int code)
{
    struct json_value response = {0};
    if (!json_read(&response, body, strlen(body)))
        return false;
    const struct json_value *error = json_get(&response, "error");
    const struct json_value *result = json_get(&response, "result");
    const char *method = json_get_str(json_get(error, "method"));
    bool ok = result && json_is_null(result) && method &&
              strcmp(method, "missing") == 0 &&
              json_get_int(json_get(error, "code")) == code &&
              json_get_int(json_get(&response, "id")) == 1;
    json_free(&response);
    return ok;
}

static int api_test_inproc_rpc(void)
{
    struct rpc_table table;
    rpc_table_init(&table);
    const struct rpc_command probe = { "test", "probe", api_rpc_probe, true };
    if (!rpc_table_append(&table, &probe)) {
        printf("api: could not register in-process RPC probe\n");
        return 1;
    }
    char warmup_status[256];
    bool was_warming_up = rpc_is_in_warmup(warmup_status, sizeof(warmup_status));
    if (was_warming_up)
        set_rpc_warmup_finished();

    struct api_rpc_backend saved = g_api_rpc;
    api_set_rpc_backend("", "", 0);
    struct boot_svc_ctx svc = { .rpc_table = &table };
    boot_configure_frontend_rpc(&svc);

    char body[256];
    const char expected[] = "{\"result\":42,\"error\":null,\"id\":1}";
    int len = api_rpc_call("probe", "[42]", body, sizeof(body));
    bool success = len == sizeof(expected) - 1 && strcmp(body, expected) == 0;
    len = api_rpc_call("missing", "[]", body, sizeof(body));
    bool error = len > 0 && api_rpc_error_matches(body, RPC_METHOD_NOT_FOUND);
    len = api_rpc_call("probe", "[42]", body, 8);
    bool bounded = len < 0 && body[0] == '\0';

    api_set_inproc_rpc(NULL, NULL);
    bool refused = api_rpc_call("probe", "[42]", body, sizeof(body)) < 0;
    boot_configure_frontend_rpc(NULL);
    g_api_rpc = saved;
    if (was_warming_up)
        set_rpc_warmup_started(warmup_status);

    printf("api: cookie-free in-process RPC success envelope... %s\n",
           success ? "OK" : "FAIL");
    printf("api: in-process RPC error envelope... %s\n", error ? "OK" : "FAIL");
    printf("api: oversized in-process RPC response refused... %s\n",
           bounded ? "OK" : "FAIL");
    printf("api: clearing in-process RPC restores credential refusal... %s\n",
           refused ? "OK" : "FAIL");
    return !success + !error + !bounded + !refused;
}

int test_api(void)
{
    int failures = 0;

    /* The monolithic coverage runner may inherit a singleton repository bound
     * to stack-owned state from an earlier group. Detach it before the first
     * API case starts cache/lookup threads; the reset is a
     * deliberately quiescent test-only operation. */
    csr_test_reset_singleton();

    failures += api_test_inproc_rpc();
    failures += api_query_filters_focused_tests();
    failures += api_controller_supervision_focused_tests();
    failures += api_http_contract_focused_tests();
    failures += api_znam_routes_focused_tests();
    failures += api_directory_store_status_focused_tests();
    failures += api_msg_send_size_focused_tests();
    failures += api_msg_routes_focused_tests();
    failures += api_rest_index_focused_tests();
    failures += api_catalog_focused_tests();
    failures += api_transaction_type_focused_tests();
    failures += api_openapi_focused_tests();
    failures += api_route_table_focused_tests();
    failures += api_status_focused_tests();
    failures += api_health_gate_focused_tests();
    failures += api_supply_focused_tests();
    failures += api_resource_reads_focused_tests();
    failures += api_access_focused_tests();
    failures += api_contrib_focused_tests();
    failures += api_contrib_missions_focused_tests();

    /* Reap the one-shot evidence-maintenance thread health reads spawn. */
    chain_evidence_maintain_quiesce();
    bool workers_stopped = api_test_stop_background_workers();
    printf("api: detached background workers stop before group return... %s\n",
           workers_stopped ? "OK" : "FAIL");
    if (!workers_stopped)
        failures++;
    /* No worker can observe the singleton after a successful stop proof. */
    if (workers_stopped)
        csr_test_reset_singleton();

    return failures;
}
