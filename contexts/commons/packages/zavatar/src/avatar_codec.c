/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Portable profile rules and the canonical "ZAV1" wire envelope. */
#include "zavt_internal.h"

#include <string.h>

enum {
    OFF_VERSION = 4,
    OFF_IDENTITY = 8,
    OFF_MORPH = 40,
    OFF_MESH = 88,
    OFF_SKIN = 120,
    OFF_VOICE = 152,
    OFF_PERSONA = 156,
    OFF_ATTACH_COUNT = 160,
    OFF_ATTACH = 164,
    ATTACH_BYTES = 100,
    OFF_LAYER_COUNT = 764,
    OFF_LAYERS = 768,
    LAYER_BYTES = 40,
    OFF_CHECKSUM = 1088,
    MORPH_FIELDS = 6,
    TRANSFORM_FIELDS = 8
};

_Static_assert(OFF_ATTACH + ZAVT_SOCKET_COUNT * ATTACH_BYTES == OFF_LAYER_COUNT
                   && OFF_LAYERS + ZAVT_LAYER_LIMIT * LAYER_BYTES
                          == OFF_CHECKSUM
                   && OFF_CHECKSUM + 8 == ZAVT_WIRE_BYTES,
               "ZAV1 layout");

static bool attachment_empty(const struct zavt_attachment *a)
{
    const struct zavt_transform *t = &a->local;
    const double v[TRANSFORM_FIELDS] = {t->pos.x, t->pos.y, t->pos.z,
                                        t->rot.x, t->rot.y, t->rot.z,
                                        t->rot.w, t->scale};
    for (size_t i = 0; i < TRANSFORM_FIELDS; ++i) {
        if (v[i] != 0.0 || !zavt_canonical(v[i]))
            return false;
    }
    return a->socket == 0 && !zavt_root_ok(a->item_hash);
}

static bool layer_ok(const struct zavt_layer *layer)
{
    return layer->slot < ZAVT_LAYER_LIMIT && layer->flags <= ZAVT_FULL_COVERAGE
           && zavt_root_ok(layer->layer_hash);
}

static bool attachments_ok(const struct zavt_profile *p)
{
    if (p->attachment_count > ZAVT_SOCKET_COUNT)
        return false;
    for (size_t i = 0; i < ZAVT_SOCKET_COUNT; ++i) {
        const struct zavt_attachment *a = &p->attachments[i];
        if (i >= p->attachment_count) {
            if (!attachment_empty(a))
                return false;
        } else if (!zavt_attachment_ok(a)
                   || (i > 0 && a->socket <= p->attachments[i - 1].socket)) {
            return false;
        }
    }
    return true;
}

static bool layers_ok(const struct zavt_profile *p)
{
    if (p->layer_count > ZAVT_LAYER_LIMIT)
        return false;
    for (size_t i = 0; i < ZAVT_LAYER_LIMIT; ++i) {
        const struct zavt_layer *l = &p->layers[i];
        if (i >= p->layer_count) {
            if (l->slot != 0 || l->flags != 0 || zavt_root_ok(l->layer_hash))
                return false;
        } else if (!layer_ok(l) || (i > 0 && l->slot <= p->layers[i - 1].slot)) {
            return false;
        }
    }
    return true;
}

bool zavt_profile_validate(const struct zavt_profile *p)
{
    return p && zavt_root_ok(p->identity) && zavt_morph_validate(&p->morph)
           && zavt_root_ok(p->mesh_hash) && zavt_root_ok(p->skin_hash)
           && attachments_ok(p) && layers_ok(p);
}

bool zavt_profile_init(struct zavt_profile *profile,
                       const uint8_t identity[ZAVT_HASH_BYTES],
                       const struct zavt_morph *morph,
                       const uint8_t mesh_hash[ZAVT_HASH_BYTES],
                       const uint8_t skin_hash[ZAVT_HASH_BYTES])
{
    size_t n = sizeof *profile;
    if (!profile || zavt_overlaps(identity, ZAVT_HASH_BYTES, profile, n)
        || zavt_overlaps(morph, sizeof *morph, profile, n)
        || zavt_overlaps(mesh_hash, ZAVT_HASH_BYTES, profile, n)
        || zavt_overlaps(skin_hash, ZAVT_HASH_BYTES, profile, n))
        return false;
    memset(profile, 0, n);
    if (!zavt_root_ok(identity) || !zavt_morph_validate(morph)
        || !zavt_root_ok(mesh_hash) || !zavt_root_ok(skin_hash))
        return false;
    memcpy(profile->identity, identity, ZAVT_HASH_BYTES);
    profile->morph = *morph;
    memcpy(profile->mesh_hash, mesh_hash, ZAVT_HASH_BYTES);
    memcpy(profile->skin_hash, skin_hash, ZAVT_HASH_BYTES);
    return true;
}

bool zavt_profile_attach(struct zavt_profile *profile,
                         const struct zavt_attachment *attachment)
{
    size_t i = 0;
    if (!attachment || !zavt_profile_validate(profile)
        || zavt_overlaps(attachment, sizeof *attachment, profile,
                         sizeof *profile)
        || !zavt_attachment_ok(attachment))
        return false;
    while (i < profile->attachment_count
           && profile->attachments[i].socket < attachment->socket)
        ++i;
    if (i == profile->attachment_count
        || profile->attachments[i].socket != attachment->socket) {
        /* A new socket implies a free entry: sockets are unique. */
        for (size_t j = profile->attachment_count; j > i; --j)
            profile->attachments[j] = profile->attachments[j - 1];
        ++profile->attachment_count;
    }
    profile->attachments[i] = *attachment;
    return true;
}

bool zavt_profile_wear(struct zavt_profile *profile,
                       const struct zavt_layer *layer)
{
    size_t i = 0;
    if (!layer || !zavt_profile_validate(profile)
        || zavt_overlaps(layer, sizeof *layer, profile, sizeof *profile)
        || !layer_ok(layer))
        return false;
    while (i < profile->layer_count && profile->layers[i].slot < layer->slot)
        ++i;
    if (i == profile->layer_count || profile->layers[i].slot != layer->slot) {
        for (size_t j = profile->layer_count; j > i; --j)
            profile->layers[j] = profile->layers[j - 1];
        ++profile->layer_count;
    }
    profile->layers[i] = *layer;
    return true;
}

static void encode_morph(const struct zavt_morph *m, uint8_t *out)
{
    const double v[MORPH_FIELDS] = {m->height_m, m->shoulder_ratio,
                                    m->torso_ratio, m->arm_ratio,
                                    m->leg_ratio, m->head_ratio};
    for (size_t i = 0; i < MORPH_FIELDS; ++i)
        zavt_put_double(out + i * 8, v[i]);
}

static void decode_morph(struct zavt_morph *m, const uint8_t *in)
{
    m->height_m = zavt_get_double(in);
    m->shoulder_ratio = zavt_get_double(in + 8);
    m->torso_ratio = zavt_get_double(in + 16);
    m->arm_ratio = zavt_get_double(in + 24);
    m->leg_ratio = zavt_get_double(in + 32);
    m->head_ratio = zavt_get_double(in + 40);
}

static void encode_attachment(const struct zavt_attachment *a, uint8_t *out)
{
    const struct zavt_transform *t = &a->local;
    const double v[TRANSFORM_FIELDS] = {t->pos.x, t->pos.y, t->pos.z,
                                        t->rot.x, t->rot.y, t->rot.z,
                                        t->rot.w, t->scale};
    zavt_put_u32(out, a->socket);
    memcpy(out + 4, a->item_hash, ZAVT_HASH_BYTES);
    for (size_t i = 0; i < TRANSFORM_FIELDS; ++i)
        zavt_put_double(out + 36 + i * 8, v[i]);
}

static void decode_attachment(struct zavt_attachment *a, const uint8_t *in)
{
    struct zavt_transform *t = &a->local;
    double *v[TRANSFORM_FIELDS] = {&t->pos.x, &t->pos.y, &t->pos.z,
                                   &t->rot.x, &t->rot.y, &t->rot.z,
                                   &t->rot.w, &t->scale};
    a->socket = zavt_get_u32(in);
    memcpy(a->item_hash, in + 4, ZAVT_HASH_BYTES);
    for (size_t i = 0; i < TRANSFORM_FIELDS; ++i)
        *v[i] = zavt_get_double(in + 36 + i * 8);
}

static void encode_fields(const struct zavt_profile *p, uint8_t *out)
{
    memset(out, 0, ZAVT_WIRE_BYTES);
    memcpy(out, "ZAV1", 4);
    zavt_put_u32(out + OFF_VERSION, ZAVT_WIRE_VERSION);
    memcpy(out + OFF_IDENTITY, p->identity, ZAVT_HASH_BYTES);
    encode_morph(&p->morph, out + OFF_MORPH);
    memcpy(out + OFF_MESH, p->mesh_hash, ZAVT_HASH_BYTES);
    memcpy(out + OFF_SKIN, p->skin_hash, ZAVT_HASH_BYTES);
    zavt_put_u32(out + OFF_VOICE, p->voice_id);
    zavt_put_u32(out + OFF_PERSONA, p->persona_id);
    zavt_put_u32(out + OFF_ATTACH_COUNT, p->attachment_count);
    for (size_t i = 0; i < ZAVT_SOCKET_COUNT; ++i)
        encode_attachment(&p->attachments[i],
                          out + OFF_ATTACH + i * ATTACH_BYTES);
    zavt_put_u32(out + OFF_LAYER_COUNT, p->layer_count);
    for (size_t i = 0; i < ZAVT_LAYER_LIMIT; ++i) {
        uint8_t *layer = out + OFF_LAYERS + i * LAYER_BYTES;
        zavt_put_u32(layer, p->layers[i].slot);
        zavt_put_u32(layer + 4, p->layers[i].flags);
        memcpy(layer + 8, p->layers[i].layer_hash, ZAVT_HASH_BYTES);
    }
    zavt_put_u64(out + OFF_CHECKSUM, zavt_fnv1a64(out, OFF_CHECKSUM));
}

static void decode_fields(struct zavt_profile *p, const uint8_t *in)
{
    memcpy(p->identity, in + OFF_IDENTITY, ZAVT_HASH_BYTES);
    decode_morph(&p->morph, in + OFF_MORPH);
    memcpy(p->mesh_hash, in + OFF_MESH, ZAVT_HASH_BYTES);
    memcpy(p->skin_hash, in + OFF_SKIN, ZAVT_HASH_BYTES);
    p->voice_id = zavt_get_u32(in + OFF_VOICE);
    p->persona_id = zavt_get_u32(in + OFF_PERSONA);
    p->attachment_count = zavt_get_u32(in + OFF_ATTACH_COUNT);
    for (size_t i = 0; i < ZAVT_SOCKET_COUNT; ++i)
        decode_attachment(&p->attachments[i],
                          in + OFF_ATTACH + i * ATTACH_BYTES);
    p->layer_count = zavt_get_u32(in + OFF_LAYER_COUNT);
    for (size_t i = 0; i < ZAVT_LAYER_LIMIT; ++i) {
        const uint8_t *layer = in + OFF_LAYERS + i * LAYER_BYTES;
        p->layers[i].slot = zavt_get_u32(layer);
        p->layers[i].flags = zavt_get_u32(layer + 4);
        memcpy(p->layers[i].layer_hash, layer + 8, ZAVT_HASH_BYTES);
    }
}

size_t zavt_encode(const struct zavt_profile *profile, uint8_t *out,
                   size_t cap)
{
    if (!out || cap == 0
        || zavt_overlaps(profile, sizeof *profile, out, cap))
        return 0;
    if (cap < ZAVT_WIRE_BYTES || !zavt_profile_validate(profile)) {
        memset(out, 0, cap);
        return 0;
    }
    encode_fields(profile, out);
    return ZAVT_WIRE_BYTES;
}

bool zavt_decode(struct zavt_profile *profile, const uint8_t *bytes,
                 size_t len)
{
    struct zavt_profile next;
    uint8_t canonical[ZAVT_WIRE_BYTES];
    if (!profile || zavt_overlaps(bytes, len, profile, sizeof *profile))
        return false;
    memset(profile, 0, sizeof *profile);
    if (!bytes || len != ZAVT_WIRE_BYTES)
        return false;
    memset(&next, 0, sizeof next);
    decode_fields(&next, bytes);
    /* Re-encoding rejects a bad magic, version or checksum and any
     * noncanonical byte. */
    if (zavt_encode(&next, canonical, sizeof canonical) != ZAVT_WIRE_BYTES
        || memcmp(canonical, bytes, ZAVT_WIRE_BYTES) != 0)
        return false;
    *profile = next;
    return true;
}

uint64_t zavt_digest(const struct zavt_profile *profile)
{
    uint8_t wire[ZAVT_WIRE_BYTES];
    uint8_t bits[8];
    struct zavt_rig rig;
    uint64_t hash;
    if (zavt_encode(profile, wire, sizeof wire) != ZAVT_WIRE_BYTES
        || !zavt_solve_rig(&profile->morph, &rig))
        return 0;
    hash = zavt_fnv1a64(wire, OFF_CHECKSUM);
    for (size_t i = 0; i < ZAVT_JOINT_COUNT; ++i) {
        const double v[4] = {rig.joint[i].x, rig.joint[i].y, rig.joint[i].z,
                             rig.bone_scale[i]};
        for (size_t j = 0; j < 4; ++j) {
            zavt_put_double(bits, v[j]);
            hash = zavt_fnv1a64_from(hash, bits, sizeof bits);
        }
    }
    zavt_put_double(bits, rig.crown_y);
    return zavt_fnv1a64_from(hash, bits, sizeof bits);
}
