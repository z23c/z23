/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: carry optional caller-supplied engine receipt references on the
 * original immutable land row. References never decide proof or admission. */
#ifndef ZCL_NATIVE_DEV_LAND_ENGINE_H
#define ZCL_NATIVE_DEV_LAND_ENGINE_H
#include "json/json.h"
#define DL_ENGINE_REFS_CAP 1024u
bool dl_engine_refs_pack(const struct json_value *field, char out[DL_ENGINE_REFS_CAP]);
bool dl_engine_refs_render(struct json_value *out, const char *packed);
bool dl_engine_refs_member(const char *packed, char *out, size_t cap);
#endif
