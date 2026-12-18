/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Local AF_UNIX game bridge frame transport. */
#ifndef ZCL_BOOT_MESH_GAME_BRIDGE_H
#define ZCL_BOOT_MESH_GAME_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MESH_GAME_BRIDGE_BODY_MAX 2048u

enum mesh_game_bridge_kind {
    MESH_GAME_BRIDGE_HELLO = 0x01,
    MESH_GAME_BRIDGE_LIST = 0x02,
    MESH_GAME_BRIDGE_PEERS = 0x03,
    MESH_GAME_BRIDGE_HOST = 0x04,
    MESH_GAME_BRIDGE_INVITE = 0x05,
    MESH_GAME_BRIDGE_INCOMING = 0x06,
    MESH_GAME_BRIDGE_RESPOND = 0x07,
    MESH_GAME_BRIDGE_READY = 0x08,
    MESH_GAME_BRIDGE_TX = 0x09,
    MESH_GAME_BRIDGE_RX = 0x0a,
    MESH_GAME_BRIDGE_CLOSE = 0x0b,
    MESH_GAME_BRIDGE_STATS = 0x0c,
};

struct mesh_game_bridge;

/* An existing path is preserved and makes open fail. Poll owns the client
 * and dispatches callbacks; a false receive result closes that client. */
struct mesh_game_bridge *mesh_game_bridge_open(
    const char *path,
    bool (*receive)(void *, uint8_t, const uint8_t *, size_t),
    void (*disconnect)(void *), void *ctx);
void mesh_game_bridge_poll(struct mesh_game_bridge *bridge);

/* Concurrent producers may enqueue frames. Only unreliable RX can be
 * discarded to make room. Quiesce producers before closing the bridge. */
bool mesh_game_bridge_send(struct mesh_game_bridge *bridge, uint8_t kind,
                           const uint8_t *body, size_t len, bool unreliable);
void mesh_game_bridge_close(struct mesh_game_bridge *bridge);

#endif
