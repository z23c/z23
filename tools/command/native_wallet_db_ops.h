/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Offline operator commands for a standalone wallet.db:
 * core.wallet.db.extract and core.wallet.db.verify.
 */
#ifndef ZCL_COMMAND_NATIVE_WALLET_DB_OPS_H
#define ZCL_COMMAND_NATIVE_WALLET_DB_OPS_H

struct zcl_command_request;
struct zcl_command_reply;

void zcl_native_handle_core_wallet_db_extract(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply);
void zcl_native_handle_core_wallet_db_verify(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply);

#endif
