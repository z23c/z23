# znpcmemory

Bounded episodic memory for living-world residents. Each resident owns a fixed-capacity bank of typed events, conversations, favors, offenses, trades, location facts, rumors, and core facts. The C23 implementation uses only caller-provided storage and has no package dependencies.

## Memory model

`znm_store_init` connects a `znm_store` to a caller-provided `znm_episode` array. Episode identifiers are unique within a bank. Every episode records its subject, location, event time, last access, valence, salience, half-life, confidence, rehearsal count, kind, and optional core pin.

Current strength is:

```
salience * 2^(-max(0, now_s - last_access_s) /
              (half_life_s * (1 + rehearsals)))
```

`znm_rehearse` refreshes access time, raises salience by one quarter of the distance to one, and increments rehearsals. Longer effective half-lives make rehearsed memories decay more slowly. `znm_consolidate` removes non-pinned memories below a chosen current-strength floor.

## Bounded insertion and rumors

`znm_record` uses a free slot while one exists. In a full bank it evicts the weakest non-pinned episode, choosing the largest episode identifier among episodes tied for weakest. An incoming episode that is not stronger than the weakest evictable episode is dropped. A bank containing only pinned episodes also drops new arrivals. Core pins always protect existing episodes. The store exposes recorded, evicted, low-salience drop, rumor reinforcement, and consolidation counters.

`znm_share_rumor` converts an episode to a rumor, halves confidence and valence, and clears its core pin. Repeating the same episode identifier reinforces the existing rumor rather than creating another slot. Directly recorded rumors have confidence capped at `0.5`. Rumors always have `pinned_core = false`. Recording a pinned rumor returns `ZNM_INVALID_ARG` without changing the store.

## Retrieval and sentiment

`znm_query` returns the strongest matches ranked by `strength * confidence`, then ascending episode identifier. Zero subject, location, or kind mask disables that filter. Query output and its count are caller-provided, and queries do not mutate the bank.

`znm_subject_sentiment` matches subject identifiers literally, so `subject_id == 0` selects only episodes with subject zero. It sums each matching valence weighted by current strength and confidence, then clamps the net result to `[-1, 1]`. Isolated sentiments fade toward zero, while reinforcing experiences accumulate. No matching episodes produce zero.

## Persistence and validation

`znm_encode` writes a versioned little-endian image with a 64-bit FNV-1a checksum. `znm_encoded_size` returns the exact required size. `znm_decode` requires the complete image and enough caller-provided episode storage, then restores episodes and telemetry. It returns `ZNM_CORRUPT` for an image containing a pinned rumor, leaving the destination store and episode bank unchanged. Re-encoding a restored bank reproduces the same bytes.

Null inputs, non-finite numbers, out-of-range values, non-positive half-lives, malformed images, unsupported versions, duplicate identifiers, insufficient capacity, and overlapping input/output storage are refused. Failures leave state and outputs unchanged, except that a valid insertion dropped by the full-bank policy advances only `dropped_low_salience`.
