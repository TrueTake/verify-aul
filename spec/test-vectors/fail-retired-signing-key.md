# `fail-retired-signing-key.json`

**Expected verdict:** `fail` (when verified with the fixtures signing keys)

**Exercises:** Check 6 — `signing_key_validity` (§ 4.6).

This is `tier1-pass.json` re-signed by the fixtures **retired** key. That key is in the fixtures trusted set, with the window `2025-01-01 → 2026-01-01`. The bundle's anchors are real FreeTSA and DigiCert tokens whose `genTime` is 2026-04-17 — after the key was retired.

The signature is valid and the key is trusted, so `server_signature` passes. What fails is the timing: an Ed25519 signature carries no date, so the only evidence of *when* the key was used is the CA-signed timestamp over the Merkle root, and that timestamp falls outside the key's validity window. This is the leaked-retired-key case — whoever holds an old key can still sign, but cannot obtain a public timestamp from before the key was retired.

**Expected check records (with the fixtures signing keys supplied):**

- `bundle_schema_version` → `pass`
- `server_signature` → `pass` (key `MYTe3_KS3x8ZB49Q`)
- `merkle_inclusion` → `pass`
- `anchor:tsa_freetsa` → `pass`
- `anchor:tsa_digicert` → `pass`
- `signing_key_validity` → `fail` (no verified TSA timestamp falls within the key's validity window)

**Verdict:** `fail`. `signing_key_validity` is the only failing check.

Verified with no additional keys, the vector fails earlier, on `server_signature`, like every other fixtures-signed vector.

**Generation:** derived from `tier1-pass.json` by the signing phase of `npm run fixtures:generate:offline`. Deterministic.
