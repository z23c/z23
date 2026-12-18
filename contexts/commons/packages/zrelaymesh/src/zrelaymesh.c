#include "zrelaymesh/zrelaymesh.h"

#include <string.h>

zrm_nat zrm_classify(bool publicly_reachable, bool mapping_changed)
{
    if (publicly_reachable) return ZRM_OPEN;
    return mapping_changed ? ZRM_SYMMETRIC : ZRM_CONE;
}

bool zrm_init(zrm_mesh *m, uint32_t rate, uint32_t cost)
{
    if (!m || !rate || !cost) return false;
    memset(m, 0, sizeof *m);
    m->bytes_per_sec = rate;
    m->cost = cost;
    return true;
}

static zrm_account *account(zrm_mesh *m, uint32_t id)
{
    if (!m || !id || m->count > ZRM_PEERS) return NULL;
    for (size_t i = 0; i < m->count; ++i)
        if (m->peers[i].peer.id == id) return &m->peers[i];
    return NULL;
}

static bool valid_address(const zrm_peer *p)
{
    static const uint8_t mapped[12] = {[10] = 255, [11] = 255};
    static const uint8_t zero[16] = {0};
    if (p->family == 4) return memcmp(p->address, zero, 4) != 0;
    return p->family == 6 && memcmp(p->address, zero, 16) != 0 &&
           memcmp(p->address, mapped, 12) != 0;
}

bool zrm_register(zrm_mesh *m, const zrm_peer *p)
{
    if (!m || !p || !m->cost || m->count >= ZRM_PEERS) return false;
    if (!p->id || !p->asn || p->uptime_pct > 100 || (unsigned)p->nat > ZRM_SYMMETRIC)
        return false;
    if (!valid_address(p) || account(m, p->id)) return false;
    m->peers[m->count++] = (zrm_account){
        .peer = *p, .tokens_milli = (uint64_t)m->bytes_per_sec * 1000
    };
    return true;
}

bool zrm_contribute(zrm_mesh *m, uint32_t id, uint64_t bytes)
{
    zrm_account *p = account(m, id);
    if (!p || !bytes || bytes > UINT64_MAX - p->credit) return false;
    p->credit += bytes;
    return true;
}

static zrm_session *session(zrm_mesh *m, uint64_t handle)
{
    if (!m || !handle) return NULL;
    for (size_t i = 0; i < ZRM_SESSIONS; ++i)
        if (m->sessions[i].handle == handle) return &m->sessions[i];
    return NULL;
}

static zrm_session *vacancy(zrm_mesh *m, uint32_t a, uint32_t b)
{
    zrm_session *slot = NULL;
    for (size_t i = 0; i < ZRM_SESSIONS; ++i) {
        zrm_session *s = &m->sessions[i];
        if (!s->handle) slot = s;
        else if ((s->a == a && s->b == b) || (s->a == b && s->b == a))
            return NULL;
    }
    return slot;
}

uint64_t zrm_punch_begin(zrm_mesh *m, uint32_t a, uint32_t b, uint64_t now)
{
    zrm_account *x = account(m, a), *y = account(m, b);
    if (!x || !y || a == b || m->serial == UINT64_MAX) return 0;
    zrm_session *s = vacancy(m, a, b);
    if (!s) return 0;
    bool hard = x->peer.nat == ZRM_SYMMETRIC && y->peer.nat == ZRM_SYMMETRIC;
    *s = (zrm_session){.handle = ++m->serial, .a = a, .b = b,
                       .start_ms = now, .last_ms = now, .limit = hard ? 2 : 4,
                       .state = ZRM_PUNCHING};
    return s->handle;
}

zrm_action zrm_punch_step(zrm_mesh *m, uint64_t handle, uint64_t now)
{
    zrm_session *s = session(m, handle);
    if (!s || now < s->last_ms) return (zrm_action){ZRM_INVALID, false};
    s->last_ms = now;
    bool probe = false;
    if (s->state == ZRM_PUNCHING) {
        if (now - s->start_ms >= s->limit * ZRM_RETRY_MS) {
            s->state = ZRM_RELAY;
            s->probe_ms = now;
        } else if (!s->probed || now - s->probe_ms >= ZRM_RETRY_MS) {
            probe = true;
        }
    } else if (s->state == ZRM_RELAY && now - s->probe_ms >= ZRM_PROBE_MS) {
        probe = true;
    }
    if (probe) {
        s->probed = true;
        s->probe_ms = now;
    }
    return (zrm_action){s->state, probe};
}

bool zrm_punch_ack(zrm_mesh *m, uint64_t handle, uint64_t now)
{
    zrm_session *s = session(m, handle);
    if (!s || !s->probed || s->state == ZRM_DIRECT || now < s->last_ms)
        return false;
    s->last_ms = now;
    s->state = ZRM_DIRECT;
    return true;
}

bool zrm_close(zrm_mesh *m, uint64_t handle)
{
    zrm_session *s = session(m, handle);
    if (!s) return false;
    *s = (zrm_session){0};
    return true;
}

static bool debit(zrm_mesh *m, zrm_account *p, uint64_t bytes, uint64_t now)
{
    if (!p || now < p->refill_ms || !bytes || bytes > m->bytes_per_sec)
        return false;
    uint64_t charge = bytes * m->cost;
    if (charge > p->credit) return false;
    uint64_t elapsed = now - p->refill_ms;
    uint64_t capacity = (uint64_t)m->bytes_per_sec * 1000;
    uint64_t available = p->tokens_milli + (elapsed < 1000 ? elapsed : 1000) * m->bytes_per_sec;
    if (available > capacity) available = capacity;
    if (available < bytes * 1000) return false;
    p->tokens_milli = available - bytes * 1000;
    p->refill_ms = now;
    p->credit -= charge;
    return true;
}

bool zrm_relay_admit_bytes(zrm_mesh *m, uint64_t handle, uint32_t sender,
                           uint64_t bytes, uint64_t now)
{
    zrm_session *s = session(m, handle);
    if (!s || s->state != ZRM_RELAY || now < s->last_ms) return false;
    if (sender != s->a && sender != s->b) return false;
    if (!debit(m, account(m, sender), bytes, now)) return false;
    s->last_ms = now;
    return true;
}

/* Each peer is a unit edge from a subnet to an ASN. Representatives are
 * indices in the ranked array. A selected edge can be traversed in reverse
 * to free either bucket while increasing the total number selected. */
enum { SIDE = ZRM_PEERS, NODES = 2 * SIDE };
static_assert(SIDE <= INT16_MAX && NODES - 1 <= UINT16_MAX,
              "matching edge indices, node indices and bucket counts fit");
typedef struct {
    const zrm_peer *peer;
    uint16_t subnet, asn;
    bool selected;
} edge;

static int64_t penalty(const zrm_peer *p)
{
    return (int64_t)p->rtt_ms + 10 * (100 - p->uptime_pct);
}

static bool better(const zrm_peer *p, const zrm_peer *q)
{
    if (penalty(p) == penalty(q)) return p->id < q->id;
    return penalty(p) < penalty(q);
}

static int rank_peers(const zrm_mesh *m, uint32_t region, edge edges[])
{
    int n = 0;
    for (size_t i = 0; i < m->count; ++i) {
        const zrm_peer *p = &m->peers[i].peer;
        if (p->region != region) continue;
        int j = n++;
        while (j && better(p, edges[j - 1].peer)) {
            edges[j] = edges[j - 1];
            --j;
        }
        edges[j] = (edge){.peer = p};
    }
    return n;
}

static void buckets(edge edges[], int n)
{
    for (int i = 0; i < n; ++i) {
        const zrm_peer *p = edges[i].peer;
        size_t width = p->family == 4 ? 2 : 4;
        edges[i].subnet = (uint16_t)i;
        edges[i].asn = (uint16_t)(SIDE + i);
        for (int j = 0; j < i; ++j) {
            const zrm_peer *q = edges[j].peer;
            if (p->asn == q->asn) edges[i].asn = edges[j].asn;
            if (p->family == q->family && !memcmp(p->address, q->address, width))
                edges[i].subnet = edges[j].subnet;
        }
    }
}

/* Shortest alternating paths. Reverse edges refund their penalty, so
 * distances may be negative. At most n edges occur in a simple path. */
static void paths(const edge edges[], int n, int64_t dist[], int16_t via[])
{
    for (int pass = 0; pass < n; ++pass) {
        bool changed = false;
        for (int i = 0; i < n; ++i) {
            const edge *e = &edges[i];
            int from = e->selected ? e->asn : e->subnet;
            int to = e->selected ? e->subnet : e->asn;
            int64_t cost = penalty(e->peer);
            if (e->selected) cost = -cost;
            if (dist[from] == INT64_MAX || dist[from] + cost >= dist[to]) continue;
            dist[to] = dist[from] + cost;
            via[to] = i;
            changed = true;
        }
        if (!changed) break;
    }
}

static bool augment(edge edges[], int n, size_t cap)
{
    uint16_t used[NODES] = {0};
    int16_t via[NODES];
    int64_t dist[NODES];
    for (int i = 0; i < n; ++i) {
        if (!edges[i].selected) continue;
        ++used[edges[i].subnet];
        ++used[edges[i].asn];
    }
    for (int i = 0; i < NODES; ++i) {
        via[i] = -1;
        dist[i] = i < SIDE && used[i] < cap ? 0 : INT64_MAX;
    }
    paths(edges, n, dist, via);
    int end = -1;
    for (int i = SIDE; i < SIDE + n; ++i) {
        if (used[i] >= cap || dist[i] == INT64_MAX) continue;
        if (end < 0 || dist[i] < dist[end]) end = i;
    }
    if (end < 0) return false;
    while (via[end] >= 0) {
        edge *e = &edges[via[end]];
        end = e->selected ? e->asn : e->subnet;
        e->selected = !e->selected;
    }
    return true;
}

size_t zrm_select_diverse_peers(const zrm_mesh *m, uint32_t region, size_t k,
                                size_t max_per_bucket, uint32_t *ids)
{
    if (!m || !ids || !k || !max_per_bucket || m->count > ZRM_PEERS) return 0;
    edge edges[ZRM_PEERS];
    int n = rank_peers(m, region, edges);
    buckets(edges, n);
    for (size_t i = 0; i < k && i < (size_t)n; ++i)
        if (!augment(edges, n, max_per_bucket)) break;
    size_t count = 0;
    for (int i = 0; i < n; ++i)
        if (edges[i].selected) ids[count++] = edges[i].peer->id;
    return count;
}
