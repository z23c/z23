# zpeerratio

Reciprocal P2P upload/download ratio reputation, tit-for-tat unchoking, optimistic newcomer slots, anti-DDoS rate limiting, and user storage quota engine

One ledger tracks up to 256 peers (`ZPR_MAX_PEERS`) and one store holds 64 objects (`ZPR_MAX_OBJECTS`), with no heap: all storage is caller-owned. A ledger is about 24 KiB, so keep it in static or other long-lived storage, not on a stack frame. A full peer table reclaims the oldest peer that has no history and otherwise rejects the newcomer.
