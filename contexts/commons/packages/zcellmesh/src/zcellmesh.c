#include "zcellmesh/zcellmesh.h"
#include <math.h>
#include <string.h>
static bool geometry_valid(const zcm_config *cfg)
{
    return cfg && isfinite(cfg->cell_size_m) && cfg->cell_size_m > 0.0
        && isfinite(cfg->halo_width_m) && cfg->halo_width_m >= 0.0
        && cfg->halo_width_m <= cfg->cell_size_m - cfg->halo_width_m;
}
/* Binary long division keeps the remainder exact even when the quotient
 * exceeds the precision of double. Each subtraction is between values
 * within a factor of two. At most 64 quotient bits can fit. */
static bool axis_cell(double position, double size, int64_t *out)
{
    double rest = fabs(position);
    uint64_t quotient = 0;
    if (rest >= size) {
        int a, b;
        double numerator = frexp(rest, &a);
        double divisor = frexp(size, &b);
        int bit = a - b - (numerator < divisor);
        if (bit > 63)
            return false;
        for (; bit >= 0; --bit) {
            double step = ldexp(size, bit);
            if (rest >= step) {
                rest -= step;
                quotient |= UINT64_C(1) << bit;
            }
        }
    }
    if (position < 0 && rest != 0) {
        if (quotient > INT64_MAX)
            return false;
        *out = -1 - (int64_t)quotient;
    } else if (position < 0 && quotient == (UINT64_C(1) << 63)) {
        *out = INT64_MIN;
    } else {
        if (quotient > INT64_MAX)
            return false;
        *out = position < 0 ? -(int64_t)quotient : (int64_t)quotient;
    }
    return true;
}
bool zcm_world_to_cell(const zcm_config *cfg, double x, double y, double z,
                       zcm_cell *out)
{
    if (!out || !geometry_valid(cfg) || !isfinite(x) || !isfinite(y)
        || !isfinite(z))
        return false;
    zcm_cell cell;
    if (!axis_cell(x, cfg->cell_size_m, &cell.cx)
        || !axis_cell(y, cfg->cell_size_m, &cell.cy)
        || !axis_cell(z, cfg->cell_size_m, &cell.cz))
        return false;
    *out = cell;
    return true;
}
static void halo_axis(double position, double size, double halo,
                      bool *lower, bool *upper)
{
    double distance = fmod(fabs(position), size);
    bool reverse = position < 0 && distance != 0;
    *lower = (reverse ? size - distance : distance) < halo;
    *upper = (reverse ? distance : size - distance) < halo;
}
static bool offset_axis(int64_t *value, int delta)
{
    if ((*value == INT64_MIN && delta < 0)
        || (*value == INT64_MAX && delta > 0))
        return false;
    *value += delta;
    return true;
}
static bool cell_offset(zcm_cell base, int dx, int dy, int dz, zcm_cell *out)
{
    zcm_cell cell = base;
    if (!offset_axis(&cell.cx, dx) || !offset_axis(&cell.cy, dy)
        || !offset_axis(&cell.cz, dz))
        return false;
    *out = cell;
    return true;
}
static zcm_status halo_enumerate(const zcm_config *cfg, double x, double y,
                                 double z, zcm_cell home, zcm_cell *found,
                                 size_t *count)
{
    bool lx, hx, ly, hy, lz, hz;
    halo_axis(x, cfg->cell_size_m, cfg->halo_width_m, &lx, &hx);
    halo_axis(y, cfg->cell_size_m, cfg->halo_width_m, &ly, &hy);
    halo_axis(z, cfg->cell_size_m, cfg->halo_width_m, &lz, &hz);
    *count = 0;
    for (int dx = lx ? -1 : 0; dx <= (hx ? 1 : 0); dx++) {
        for (int dy = ly ? -1 : 0; dy <= (hy ? 1 : 0); dy++) {
            for (int dz = lz ? -1 : 0; dz <= (hz ? 1 : 0); dz++) {
                if (dx == 0 && dy == 0 && dz == 0)
                    continue;
                if (*count == ZCM_HALO_CAPACITY)
                    return ZCM_INVALID;
                if (cell_offset(home, dx, dy, dz, &found[*count]))
                    (*count)++;
            }
        }
    }
    return ZCM_OK;
}
zcm_status zcm_halo_neighbors(const zcm_config *cfg, double x, double y,
                              double z, zcm_cell *out, size_t capacity,
                              size_t *out_count)
{
    if (!out_count)
        return ZCM_INVALID;
    *out_count = 0;
    zcm_cell home;
    if (!out || !zcm_world_to_cell(cfg, x, y, z, &home))
        return ZCM_INVALID;
    zcm_cell found[ZCM_HALO_CAPACITY];
    zcm_status status = halo_enumerate(cfg, x, y, z, home, found, out_count);
    if (status != ZCM_OK)
        return status;
    if (capacity < *out_count)
        return ZCM_FULL;
    memcpy(out, found, *out_count * sizeof *out);
    return ZCM_OK;
}
static uint64_t load64(const unsigned char *p)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; i++)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}
static void store64(unsigned char *p, uint64_t value)
{
    for (unsigned i = 0; i < 8; i++)
        p[i] = (unsigned char)(value >> (8 * i));
}
static uint64_t rotate64(uint64_t value, unsigned shift)
{
    return shift ? (value << shift) | (value >> (64 - shift)) : value;
}
static void keccak_f1600(uint64_t state[25])
{
    static const uint64_t constants[24] = {
        0x0000000000000001ull, 0x0000000000008082ull,
        0x800000000000808aull, 0x8000000080008000ull,
        0x000000000000808bull, 0x0000000080000001ull,
        0x8000000080008081ull, 0x8000000000008009ull,
        0x000000000000008aull, 0x0000000000000088ull,
        0x0000000080008009ull, 0x000000008000000aull,
        0x000000008000808bull, 0x800000000000008bull,
        0x8000000000008089ull, 0x8000000000008003ull,
        0x8000000000008002ull, 0x8000000000000080ull,
        0x000000000000800aull, 0x800000008000000aull,
        0x8000000080008081ull, 0x8000000000008080ull,
        0x0000000080000001ull, 0x8000000080008008ull
    };
    static const unsigned rotation[25] = {
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
        25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14
    };
    for (unsigned round = 0; round < 24; round++) {
        uint64_t c[5], b[25];
        for (unsigned x = 0; x < 5; x++)
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10]
                 ^ state[x + 15] ^ state[x + 20];
        for (unsigned x = 0; x < 5; x++) {
            uint64_t d = c[(x + 4) % 5] ^ rotate64(c[(x + 1) % 5], 1);
            for (unsigned y = 0; y < 5; y++)
                state[x + 5 * y] ^= d;
        }
        for (unsigned y = 0; y < 5; y++)
            for (unsigned x = 0; x < 5; x++)
                b[y + 5 * ((2 * x + 3 * y) % 5)] =
                    rotate64(state[x + 5 * y], rotation[x + 5 * y]);
        for (unsigned y = 0; y < 5; y++)
            for (unsigned x = 0; x < 5; x++)
                state[x + 5 * y] = b[x + 5 * y]
                    ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
        state[0] ^= constants[round];
    }
}
static void sha3_256(const unsigned char *data, size_t length,
                     unsigned char digest[32])
{
    uint64_t state[25] = {0};
    while (length >= 136) {
        for (unsigned i = 0; i < 17; i++)
            state[i] ^= load64(data + 8 * i);
        keccak_f1600(state);
        data += 136;
        length -= 136;
    }
    unsigned char block[136] = {0};
    memcpy(block, data, length);
    block[length] = 0x06;
    block[135] |= 0x80;
    for (unsigned i = 0; i < 17; i++)
        state[i] ^= load64(block + 8 * i);
    keccak_f1600(state);
    for (unsigned i = 0; i < 32; i++)
        digest[i] = (unsigned char)(state[i / 8] >> (8 * (i % 8)));
}
static uint64_t authority_hash(zcm_cell cell, uint64_t peer_id)
{
    unsigned char input[48], digest[32];
    memcpy(input, "zcm.authority.v1", 16);
    store64(input + 16, (uint64_t)cell.cx);
    store64(input + 24, (uint64_t)cell.cy);
    store64(input + 32, (uint64_t)cell.cz);
    store64(input + 40, peer_id);
    sha3_256(input, sizeof input, digest);
    return load64(digest);
}
static uint64_t authority_score(zcm_cell cell, const zcm_peer *peer)
{
    uint64_t random = authority_hash(cell, peer->peer_id) >> 32;
    uint64_t divisor = peer->rtt_ms == UINT32_MAX
        ? UINT32_MAX : (uint64_t)peer->rtt_ms + 1;
    return random * peer->capacity / divisor;
}
static bool elect(zcm_cell cell, const zcm_peer *peers, size_t count,
                  uint64_t excluded, uint64_t *out)
{
    if (!out || (count && !peers))
        return false;
    bool found = false;
    uint64_t best_id = 0, best_score = 0;
    for (size_t i = 0; i < count; i++) {
        const zcm_peer *peer = &peers[i];
        if (!peer->peer_id || !peer->capacity || peer->peer_id == excluded)
            continue;
        uint64_t score = authority_score(cell, peer);
        if (!found || score > best_score
            || (score == best_score && peer->peer_id < best_id)) {
            found = true;
            best_id = peer->peer_id;
            best_score = score;
        }
    }
    if (!found)
        return false;
    *out = best_id;
    return true;
}
bool zcm_elect_authority(zcm_cell cell, const zcm_peer *peers, size_t count,
                         uint64_t *out_peer_id)
{
    return elect(cell, peers, count, 0, out_peer_id);
}
bool zcm_lease_is_active(const zcm_lease *lease, uint64_t now_ms)
{
    return lease && lease->active && lease->authority_id
        && now_ms < lease->expires_at_ms;
}
static bool lease_expiry(const zcm_config *cfg, uint64_t now, uint64_t *out)
{
    if (!cfg || !out || !cfg->lease_duration_ms
        || now > UINT64_MAX - cfg->lease_duration_ms)
        return false;
    *out = now + cfg->lease_duration_ms;
    return true;
}
zcm_status zcm_lease_renew(zcm_lease *lease, const zcm_config *cfg,
                           uint64_t authority_id, uint64_t now_ms)
{
    if (!lease || !cfg)
        return ZCM_INVALID;
    if (!zcm_lease_is_active(lease, now_ms))
        return ZCM_EXPIRED;
    if (!authority_id || authority_id != lease->authority_id)
        return ZCM_STALE;
    uint64_t expiry;
    if (!lease_expiry(cfg, now_ms, &expiry))
        return ZCM_INVALID;
    if (expiry > lease->expires_at_ms)
        lease->expires_at_ms = expiry;
    return ZCM_OK;
}
zcm_status zcm_lease_promote(zcm_lease *lease, const zcm_config *cfg,
                             zcm_cell cell, const zcm_peer *peers,
                             size_t count, uint64_t now_ms)
{
    if (!lease || !cfg)
        return ZCM_INVALID;
    if (zcm_lease_is_active(lease, now_ms))
        return ZCM_STATE;
    if (lease->epoch == UINT64_MAX)
        return ZCM_INVALID;
    uint64_t expiry, authority;
    if (!lease_expiry(cfg, now_ms, &expiry))
        return ZCM_INVALID;
    if (!elect(cell, peers, count, lease->authority_id, &authority))
        return ZCM_NO_AUTHORITY;
    lease->authority_id = authority;
    lease->epoch++;
    lease->expires_at_ms = expiry;
    lease->active = true;
    return ZCM_OK;
}
static uint32_t next_run(uint32_t current, uint32_t limit)
{
    return current < limit ? current + 1 : current;
}
zcm_status zcm_cell_advice(const zcm_config *cfg, zcm_load_state *state,
                           uint32_t entity_count, zcm_advice *out)
{
    if (!cfg || !state || !out || !cfg->advice_windows
        || cfg->split_load <= cfg->merge_load)
        return ZCM_INVALID;
    *out = ZCM_ADVICE_HOLD;
    if (entity_count >= cfg->split_load) {
        state->split_run = next_run(state->split_run, cfg->advice_windows);
        state->merge_run = 0;
        if (state->split_run >= cfg->advice_windows)
            *out = ZCM_ADVICE_SPLIT;
    } else if (entity_count <= cfg->merge_load) {
        state->merge_run = next_run(state->merge_run, cfg->advice_windows);
        state->split_run = 0;
        if (state->merge_run >= cfg->advice_windows)
            *out = ZCM_ADVICE_MERGE;
    } else {
        state->split_run = 0;
        state->merge_run = 0;
    }
    return ZCM_OK;
}
static bool same_cell(zcm_cell a, zcm_cell b)
{
    return a.cx == b.cx && a.cy == b.cy && a.cz == b.cz;
}
zcm_status zcm_handoff_begin(zcm_handoff *handoff, uint64_t entity_id,
                             zcm_cell from, zcm_cell to, uint64_t handoff_seq)
{
    if (!handoff || !entity_id || !handoff_seq || same_cell(from, to))
        return ZCM_INVALID;
    if (handoff->entity_id && handoff->entity_id != entity_id)
        return ZCM_INVALID;
    if (handoff_seq <= handoff->handoff_seq)
        return ZCM_STALE;
    if (handoff->state != ZCM_HANDOFF_IDLE
        && handoff->state != ZCM_HANDOFF_COMMITTED
        && handoff->state != ZCM_HANDOFF_ABORTED)
        return ZCM_STATE;
    zcm_cell owner;
    if (zcm_handoff_owner(handoff, &owner) && !same_cell(owner, from))
        return ZCM_STATE;
    handoff->entity_id = entity_id;
    handoff->handoff_seq = handoff_seq;
    handoff->from = from;
    handoff->to = to;
    handoff->state = ZCM_HANDOFF_PREPARED;
    return ZCM_OK;
}
static zcm_status sequence_current(const zcm_handoff *handoff, uint64_t seq)
{
    if (!handoff)
        return ZCM_INVALID;
    if (!seq || seq != handoff->handoff_seq)
        return ZCM_STALE;
    return ZCM_OK;
}
zcm_status zcm_handoff_ack(zcm_handoff *handoff, uint64_t handoff_seq)
{
    zcm_status status = sequence_current(handoff, handoff_seq);
    if (status != ZCM_OK)
        return status;
    if (handoff->state != ZCM_HANDOFF_PREPARED)
        return ZCM_STATE;
    handoff->state = ZCM_HANDOFF_ACKED;
    return ZCM_OK;
}
zcm_status zcm_handoff_commit(zcm_handoff *handoff, uint64_t handoff_seq)
{
    zcm_status status = sequence_current(handoff, handoff_seq);
    if (status != ZCM_OK)
        return status;
    if (handoff->state != ZCM_HANDOFF_ACKED)
        return ZCM_STATE;
    handoff->state = ZCM_HANDOFF_COMMITTED;
    return ZCM_OK;
}
zcm_status zcm_handoff_abort(zcm_handoff *handoff, uint64_t handoff_seq)
{
    zcm_status status = sequence_current(handoff, handoff_seq);
    if (status != ZCM_OK)
        return status;
    if (handoff->state != ZCM_HANDOFF_PREPARED
        && handoff->state != ZCM_HANDOFF_ACKED)
        return ZCM_STATE;
    handoff->state = ZCM_HANDOFF_ABORTED;
    return ZCM_OK;
}
bool zcm_handoff_owner(const zcm_handoff *handoff, zcm_cell *out)
{
    if (!handoff || !out || handoff->state <= ZCM_HANDOFF_IDLE
        || handoff->state > ZCM_HANDOFF_ABORTED)
        return false;
    *out = handoff->state == ZCM_HANDOFF_COMMITTED ? handoff->to : handoff->from;
    return true;
}
