/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Enforce payout cooldowns and the rolling budget and persist reservations.
 */
#include "zf.h"

#include <errno.h>
#include <string.h>

static int64_t zf_rate_now(const struct zf_rate *rate, int64_t now)
{
    if (now < rate->latest) now = rate->latest;
    return now > INT64_MAX - ZF_SECS_PER_DAY ? INT64_MAX - ZF_SECS_PER_DAY : now;
}

static void zf_rate_prune(struct zf_rate *rate, int64_t now)
{
    while (rate->count && rate->events[rate->head].at + ZF_SECS_PER_DAY <= now) {
        rate->total -= rate->events[rate->head].amount;
        rate->head = (rate->head + 1) % ZF_RATE_EVENTS;
        --rate->count;
    }
}

static struct zf_rate_key *zf_rate_key(struct zf_rate_key *keys, const char *key,
                                      int64_t now, int64_t *retry)
{
    int64_t earliest = INT64_MAX;
    struct zf_rate_key *open = NULL;
    for (size_t i = 0; i < ZF_RATE_KEYS; ++i) {
        if (keys[i].until <= now) {
            open = &keys[i];
        } else if (!strcmp(keys[i].key, key)) {
            *retry = keys[i].until - now;
            return &keys[i];
        } else if (keys[i].until < earliest) {
            earliest = keys[i].until;
        }
    }
    *retry = open ? 0 : earliest - now;
    return open;
}

static int64_t zf_rate_budget_retry(const struct zf_rate *rate, int64_t amount, int64_t now)
{
    if (amount <= 0 || amount > rate->budget) return ZF_SECS_PER_DAY;
    int64_t excess = rate->total - (rate->budget - amount);
    if (excess <= 0 && rate->count < ZF_RATE_EVENTS) return 0;
    for (size_t i = 0; i < rate->count; ++i) {
        const struct zf_drip *event = &rate->events[(rate->head + i) % ZF_RATE_EVENTS];
        excess -= event->amount;
        if (excess <= 0) return (event->at + ZF_SECS_PER_DAY) - now;
    }
    return ZF_SECS_PER_DAY;
}

int64_t zf_rate_check(struct zf_rate *rate, const char *address, const char *ip,
                      int64_t amount, int64_t now)
{
    now = zf_rate_now(rate, now);
    zf_rate_prune(rate, now);
    int64_t addr_retry, ip_retry;
    zf_rate_key(rate->addresses, address, now, &addr_retry);
    zf_rate_key(rate->ips, ip, now, &ip_retry);
    int64_t budget_retry = zf_rate_budget_retry(rate, amount, now);
    int64_t cooldown = addr_retry > ip_retry ? addr_retry : ip_retry;
    return budget_retry > cooldown ? budget_retry : cooldown;
}

static void zf_rate_recent(struct zf_rate *rate, const struct zf_drip *event)
{
    rate->recent[rate->recent_next] = *event;
    rate->recent_next = (rate->recent_next + 1) % ZF_RECENT_DRIPS;
    if (rate->recent_count < ZF_RECENT_DRIPS) ++rate->recent_count;
}

static bool zf_rate_index(struct zf_rate *rate, const struct zf_drip *event)
{
    int64_t ignored;
    struct zf_rate_key *addr = zf_rate_key(rate->addresses, event->address, event->at, &ignored);
    struct zf_rate_key *ip = zf_rate_key(rate->ips, event->ip, event->at, &ignored);
    if (!addr || !ip) return false;
    snprintf(addr->key, sizeof(addr->key), "%s", event->address);
    snprintf(ip->key, sizeof(ip->key), "%s", event->ip);
    addr->until = event->at + rate->address_cooldown;
    ip->until = event->at + rate->ip_cooldown;
    return true;
}

static bool zf_rate_append(struct zf_rate *rate, const struct zf_drip *event)
{
    zf_rate_prune(rate, event->at);
    if (rate->count == ZF_RATE_EVENTS || event->amount > INT64_MAX - rate->total ||
        !zf_rate_index(rate, event)) return false;
    rate->events[(rate->head + rate->count) % ZF_RATE_EVENTS] = *event;
    ++rate->count;
    rate->total += event->amount;
    rate->latest = event->at;
    if (*event->txid) zf_rate_recent(rate, event);
    return true;
}

static bool zf_rate_write(FILE *file, const void *context)
{
    const struct zf_rate *rate = context;
    if (fputs("zf-rate-v1\n", file) == EOF) return false;
    for (size_t i = 0; i < rate->count; ++i) {
        const struct zf_drip *event = &rate->events[(rate->head + i) % ZF_RATE_EVENTS];
        if (fprintf(file, "%" PRId64 " %" PRId64 " %s %s %s\n",
                    event->at, event->amount, event->address, event->ip,
                    *event->txid ? event->txid : "-") < 0) return false;
    }
    return true;
}

static bool zf_rate_save(const struct zf_rate *rate)
{
    return !*rate->path || zf_atomic_write(rate->path, zf_rate_write, rate, true);
}

static bool zf_drip_fields(struct zf_drip *event, const char *address, const char *ip,
                           const char *txid)
{
    struct zf_endpoint ep;
    return zf_addr_classify(address) != ZF_ADDR_INVALID && zf_endpoint_parse(&ep, ip, 0) &&
           (!*txid || zf_txid_valid(txid)) &&
           zf_copy(event->address, sizeof(event->address), address, strlen(address)) &&
           zf_copy(event->ip, sizeof(event->ip), ip, strlen(ip)) &&
           zf_copy(event->txid, sizeof(event->txid), txid, strlen(txid));
}

static bool zf_rate_parse_line(char *line, struct zf_drip *event)
{
    size_t len = strlen(line);
    if (!len || line[len - 1] != '\n') return false;
    line[len - 1] = '\0';
    char *fields[5] = { line };
    for (size_t i = 1; i < 5; ++i) {
        char *space = strchr(fields[i - 1], ' ');
        if (!space) return false;
        *space = '\0';
        fields[i] = space + 1;
    }
    uint64_t at, amount;
    if (!zf_parse_u64(fields[0], INT64_MAX - ZF_SECS_PER_DAY, &at) ||
        !zf_parse_u64(fields[1], INT64_MAX, &amount) || !amount) return false;
    event->at = (int64_t)at;
    event->amount = (int64_t)amount;
    return zf_drip_fields(event, fields[2], fields[3], !strcmp(fields[4], "-") ? "" : fields[4]);
}

static bool zf_rate_load(struct zf_rate *rate, FILE *file)
{
    char line[300];
    if (!fgets(line, sizeof(line), file) || strcmp(line, "zf-rate-v1\n")) return false;
    size_t records = 0;
    while (fgets(line, sizeof(line), file)) {
        struct zf_drip event;
        if (++records > ZF_RATE_EVENTS || !zf_rate_parse_line(line, &event) ||
            event.at < rate->latest || !zf_rate_append(rate, &event)) return false;
    }
    return feof(file) && !ferror(file);
}

bool zf_rate_init(struct zf_rate *rate, const char *dir, int64_t budget,
                  int address_cooldown, int ip_cooldown, int64_t now)
{
    memset(rate, 0, sizeof(*rate));
    if (budget <= 0 || address_cooldown < 1 || address_cooldown > ZF_SECS_PER_DAY ||
        ip_cooldown < 1 || ip_cooldown > ZF_SECS_PER_DAY) return false;
    rate->budget = budget;
    rate->address_cooldown = address_cooldown;
    rate->ip_cooldown = ip_cooldown;
    if (!dir) return true;
    if (!zf_state_path(rate->path, dir, "faucet_rate.state")) return false;
    FILE *file = fopen(rate->path, "rb");
    if (!file) return errno == ENOENT && zf_rate_save(rate);
    bool ok = zf_rate_load(rate, file);
    if (fclose(file)) ok = false;
    zf_rate_prune(rate, zf_rate_now(rate, now));
    return ok;
}

bool zf_rate_record(struct zf_rate *rate, const char *address, const char *ip,
                    int64_t amount, const char *txid, int64_t now)
{
    struct zf_drip entry = { .at = zf_rate_now(rate, now), .amount = amount };
    return zf_drip_fields(&entry, address, ip, txid) &&
           !zf_rate_check(rate, address, ip, amount, now) &&
           zf_rate_append(rate, &entry) && zf_rate_save(rate);
}

static bool zf_rate_rollback(struct zf_rate *rate, const struct zf_drip *last)
{
    --rate->count;
    rate->total -= last->amount;
    memset(rate->addresses, 0, sizeof(rate->addresses));
    memset(rate->ips, 0, sizeof(rate->ips));
    for (size_t i = 0; i < rate->count; ++i) {
        if (!zf_rate_index(rate, &rate->events[(rate->head + i) % ZF_RATE_EVENTS])) return false;
    }
    return zf_rate_save(rate);
}

bool zf_rate_finish(struct zf_rate *rate, enum zf_send_result result, const char *txid, int64_t now)
{
    if (!rate->count) return false;
    struct zf_drip *last = &rate->events[(rate->head + rate->count - 1) % ZF_RATE_EVENTS];
    if (*last->txid) return false;
    if (result == ZF_SEND_FAILED) return zf_rate_rollback(rate, last);
    last->at = zf_rate_now(rate, now);
    rate->latest = last->at;
    if (!zf_rate_index(rate, last)) return false;
    if (result == ZF_SEND_OK) {
        if (!zf_txid_valid(txid)) return false;
        memcpy(last->txid, txid, ZF_TXID_CAP);
        zf_rate_recent(rate, last);
    }
    return zf_rate_save(rate);
}
