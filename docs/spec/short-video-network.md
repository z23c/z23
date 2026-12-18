<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Clips codecs and rating decisions

The Clips network and application are not being developed further. The tree
retains pure record and manifest codecs and rating decision functions; they do
not implement a network, feed, publication, media serving, or moderation
service. This page describes those retained components. The original network
proposal is recoverable from Git history.
For layout changes, run `make check-architecture-tree` and follow [the development loop](../THE_Z23_WAY.md).

<!-- claim: file-present contexts/clips/modules/clips_codec/include/clips_codec/clips_codec.h # record and manifest codec API -->
<!-- claim: file-present contexts/clips/modules/clips_rating/include/clips_rating/clips_rating.h # pure rating decision API -->

## 2. Record and manifest codecs

All integers are little-endian. The codec exposes separate calls for decoding,
body validation, signature verification, time checks and chain checks; a
successful decode alone does not perform the others.

### 2.2 Signed record envelope

```text
offset  size  field
0       4     magic "ZCLR"
4       1     version 1
5       1     kind
6       1     lane
7       1     algorithm 1 (Ed25519)
8       32    author public key
40      8     sequence number
48      64    previous record id
112     8     signed creation time, Unix seconds
120     8     stamp
128     2     body length N, at most 1024
130     N     body
130+N   64    signature over record id
```

The id is `SHA3-512("z23.clips.record.id.v1" NUL || bytes[0..130+N))`;
fixed overhead is 194 bytes and the maximum record is 1,218 bytes. The first
chain record has sequence 1 and a zero previous id; subsequent records use the
same author and lane, the previous id, and the next sequence number. The time
check rejects timestamps more than 600 seconds ahead of the supplied time.
Fork checking detects distinct ids with the same author, lane and sequence.
These are explicit checks, not automatic consequences of decoding.

### 2.3 Record kinds
| kind | lane | name | body |
|---|---|---|---|
| 1 | 0 | post | clip, caption, tags, reply or reshare links |
| 2 | 0 | profile | name, bio, avatar object, tip address |
| 3 | 0 | tombstone | target id, reason |
| 4 | 0 | list | published block or allow list |
| 5 | 2 | rating | target id, level, descriptors, method |
| 10 | 1 | reaction | target id, code |
| 11 | 1 | comment | target post, parent comment, text |
| 12 | 1 | follow | target author, unfollow flag |
| 13 | 1 | block | target type, target, unblock flag |
| 14 | 1 | report | target id, reason, note |

Kinds 6..9 and 15..255 are reserved and refused in version 1.
**Post (kind 1).**

```
flags         1     bit0 has_manifest, bit1 has_reply_to, bit2 has_reshare_of;
                    bits 3..7 zero; bit0 or bit2 must be set
level         1     the author's declared content level, 1..5 (6.6); 0 refused
descriptors   2     what the level is for (6.6); unknown bits refused
manifest_id   64    iff bit0: the video manifest (2.4)
reply_to      64    iff bit1: the post this clip answers
reshare_of    64    iff bit2: the post being reshared
caption_len   2     0..500
caption       N     well-formed UTF-8, no control characters except LF
tag_count     1     0..8
tags          ...   each: len u8 (1..32) then bytes [a-z0-9_]
```

Worst case 1 + 1 + 2 + 3 x 64 + 2 + 500 + 1 + 8 x 33 = 963 bytes, under the
1,024-byte body limit.

Other bodies, in serialized order:

- Profile: level u8; name length u8 and up to 48 bytes; bio length u8 and up to
  160 bytes; avatar flag u8 and, when set, 64-byte avatar id; tip length u8 and
  up to 128 bytes.
- Tombstone: 64-byte target and reason u8 (1–4).
- List: 64-byte object id, entry count u32 (at most 4000), title length u8 and
  up to 64 bytes, list kind u8 (1 block, 2 allow).
- Rating: 64-byte target, level u8 (0 retracts, 1–5 rates), descriptors u16,
  method u8 (1–3), note length u8 and up to 120 bytes.
- Reaction: 64-byte target and reaction u8 (0–5).
- Comment: 64-byte target, 64-byte parent, text length u16 and 1–280 bytes.
- Follow: 32-byte target author and flags u8 (bit 0 unfollows).
- Block: target type u8 (1 author, 2 content), 64-byte target and flags u8
  (bit 0 unblocks). An author target uses the first 32 bytes and zeroes the rest.
- Report: 64-byte target, reason u8 (1–7), note length u16 and up to 280 bytes.

Text fields must be well-formed UTF-8 without control characters other than LF.
For exact validation and bounds use `clips_body_encode` and `clips_body_decode`.

### 2.4 Video manifest

The ZCLM codec encodes a metadata file; its existence does not imply a package
store or media transport. A post's `manifest_id` is a package root, not the
hash of this metadata file.
```
offset  size  field
0       4     magic            "ZCLM"
4       1     version          1
5       1     container        1 = MP4
6       1     video_codec      1 = H.264; 2 HEVC and 3 AV1 reserved
7       1     audio_codec      0 none, 1 AAC-LC
8       2     width            16..1920
10      2     height           16..1920
12      4     duration_ms      1..60000
16      2     bitrate_kbps     nominal total, 1..8000
18      1     fps              1..60
19      1     rotation         0..3 = 0, 90, 180, 270 degrees clockwise
20      1     chunk_size_log2  18; anything else refused
21      4     total_size       1..25,165,824 (24 MiB)
25      2     chunk_count      1..96, equals ceil(total_size / 262144)
27      64    thumb_id         thumbnail object
91      2     thumb_width      16..1080
93      2     thumb_height     16..1920
95      64*k  chunk_ids        k = chunk_count, in order
```

Fixed header 95 bytes; ceiling 95 + 96 x 64 = **6,239 bytes**.

## 5.4 Layout recipes

The Android Home layout is independent of the discontinued Clips application.
See the [Android guide](../../apps/z23android/README.md) and the implementation
in `apps/z23android/layout.c` for the supported `zcl.layout_recipe.v1` layout.

## 6.6 Content levels and moderation

The pure rating functions accept caller-supplied evidence and settings. They do
not fetch content, evaluate text, maintain lists, or enforce network or UI
policy. Level values are General 1, Mild 2, Sensitive 3, Mature 4 and Explicit
5. Descriptor bits 0–6 mean nudity, sexual content, violence, language, drugs,
self-harm and hate. The caller supplies at most 32 rater levels; zero denotes
no rating or a retraction. Effective level is the maximum of the declared,
text and rater levels. Evidence precedence is a valid rater level, accepted
author, nonzero text level for a comment, then none.

For `clips_rating_decide`, the first applicable row decides:

0. A comment or reshare whose target is not shown is hidden.
1. An illegal-content match is hidden.
2. An owner-blocked item is hidden.
3. An item signed by the owner's key is shown, flagged own.
4. An explicitly allowed item is shown, flagged owner allowed.
5. An item on a block list is hidden, flagged blocked by list.
6. A held report is hidden, flagged reported.
7. An effective level above the viewer level is hidden, flagged above level.
8. Missing evidence with show-unrated false is hidden, flagged unverified.
9. Otherwise the item is shown.

An invalid viewer level defaults to General and show-unrated false. The serve
decision applies rows 1, 2, 5 and 7 using the supplied serve level; an invalid
serve level defaults to General. For either function a missing argument, a
declared level outside 1–5 or more than 32 raters returns false; for invalid
declared level or rater count, the supplied output is cleared. Caller responsibilities and the
precise returned flags are defined in `clips_rating.h`.
