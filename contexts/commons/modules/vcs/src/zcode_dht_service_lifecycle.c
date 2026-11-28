/* purpose: Expire a live local DHT delegation and warn before its deadline. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "zcode_dht_service_internal.h"
#include "util/log_macros.h"
#include "vcs/zcode_dht_identity.h"

#include <string.h>

bool vcs_zcode_dht_service_load_delegation(
    struct vcs_zcode_dht_service *s, const char *datadir,
    char *error, size_t error_capacity) {
  s->delegation_loaded = vcs_zcode_dht_delegation_load(
      datadir, &s->delegation, error, error_capacity);
  return s->delegation_loaded;
}

static void expire_all_deadlines(struct vcs_zcode_dht_service *s,
                                 struct vcs_zcode_dht_time now) {
  for (size_t i = 0; i < VCS_ZCODE_DHT_SERVICE_MAX_ACTIVE_QUERIES; i++)
    if (s->queries[i].used)
      s->queries[i].deadline_mono = now.monotonic_s;
  for (size_t i = 0; i < VCS_ZCODE_DHT_MAX_PENDING; i++)
    if (s->table->pending[i].active)
      s->table->pending[i].deadline_mono = (int64_t)now.monotonic_s;
}

static void expire_lookups(struct vcs_zcode_dht_service *s) {
  for (size_t i = 0; i < VCS_ZCODE_DHT_SERVICE_MAX_LOOKUPS; i++)
    if (s->lookups[i].used && !s->lookups[i].completed)
      vcs_zcode_dht_lookup_terminate(
          s, &s->lookups[i], VCS_ZCODE_DHT_TERMINATION_NO_AUTHENTICATED_RESULT);
}

static void warn_deadline(struct vcs_zcode_dht_service *s, uint64_t remaining) {
  if (remaining <= 86400 && !s->delegation_warned_day) {
    s->delegation_warned_day = true;
    LOG_WARN("vcs.zcode_dht",
             "delegation expires at %llu within 24h; run zcode.network.delegate",
             (unsigned long long)s->delegation.doc.expiry);
  }
  if (remaining <= 3600 && !s->delegation_warned_hour) {
    s->delegation_warned_hour = true;
    LOG_WARN("vcs.zcode_dht",
             "delegation expires at %llu within 1h; run zcode.network.delegate",
             (unsigned long long)s->delegation.doc.expiry);
  }
}

void vcs_zcode_dht_service_lifecycle_tick(
    struct vcs_zcode_dht_service *s, struct vcs_zcode_dht_time now,
    void (*expire_queries)(struct vcs_zcode_dht_service *,
                           struct vcs_zcode_dht_time),
    size_t (*expire_pending)(struct vcs_zcode_dht_service *,
                             struct vcs_zcode_dht_time),
    bool (*verify)(struct vcs_zcode_dht_service *,
                   const struct vcs_zcode_dht_service_params *)) {
  if (!s || !s->enabled || !s->delegation_loaded)
    return;
  uint64_t expiry = s->delegation.doc.expiry;
  if (now.wall_unix < expiry) {
    warn_deadline(s, expiry - now.wall_unix);
    return;
  }
  s->delegation_stopping = true;
  expire_all_deadlines(s, now);
  expire_queries(s, now);
  if (expire_pending(s, now)) {
    if (!s->persistence_dirty)
      s->dirty_since_mono = now.monotonic_s;
    s->persistence_dirty = true;
    s->persistence_generation++;
  }
  expire_lookups(s);
  struct vcs_zcode_dht_service_params params = {.now = now};
  memcpy(params.local_noise_static, s->local_noise_static, 32);
  (void)verify(s, &params);
  s->enabled = false;
  memset(s->outbound, 0, sizeof(s->outbound));
  s->outbound_count = 0;
  LOG_WARN("vcs.zcode_dht",
           "delegation expired at %llu; run zcode.network.delegate",
           (unsigned long long)expiry);
}
