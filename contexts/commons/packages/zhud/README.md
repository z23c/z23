# zhud

Zero-heap game HUD: anchor/stack layout, 3D-to-screen bubble projection with UTF-8 word-wrap, minimap radar and floating popups. Lengths are design units on a 1280x720 reference, so one layout serves 720p through ultrawide and 4K. All storage is caller-owned; `zhud_digest` folds quantized output for replay checks (not a cryptographic hash).
