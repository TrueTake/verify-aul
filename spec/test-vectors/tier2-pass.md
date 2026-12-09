# `tier2-pass.json`

**Expected verdict:** `pass`

**Exercises:** the end-to-end success path for a Tier 2 bundle — every check fires and returns `pass`.

- Check 1 — `bundle_schema_version` → pass.
- Check 2 — `canonical_recompute` → pass. `SHA-256(canonicalize(event)) === event_hash`.
- Check 3 — `server_signature` → pass. The fixtures active key signs `hex_decode(event_hash)`. The same key is embedded in `signing_keys[0]`, as the platform does, but the verifier uses its own trusted copy and only cross-checks the embedded bytes.
- Check 4 — `merkle_inclusion` → pass.
- Check 5 — per-anchor → pass on both FreeTSA and DigiCert tokens.
- Check 6 — `signing_key_validity` → pass.

**Signature.** Signed by the fixtures active key (`i49Lt9OxooyeuOyg`, `spec/fixtures-trust-anchors/signing-keys.ts`). The expected verdict above holds when the fixtures signing keys are supplied as additional trusted keys; with none, the vector fails on `server_signature` (§ 7).

**Generation:** `npm run fixtures:generate` runs:

1. `canonicalize(event)` → SHA-256 → `event_hash`.
2. FreeTSA + DigiCert TSA requests against the Merkle root.
3. Signing phase: `signAsync(hex_decode(event_hash), fixturesActiveKey)` → `server_signature`; `signing_key_id` is `base64url(SHA-256(publicKey)).slice(0, 16)`.

**Why this is `pass` without a Solana anchor.** `pass` normally requires a Solana anchor sent by one of the ledger's known anchoring wallets (spec § 5, "issuer-bound anchor"). The fixtures keys are supplied with no anchoring wallets, which is the one case with no such requirement. Supply any anchoring wallet alongside the fixtures keys and this vector's verdict is `partial`, with an `issuer_anchor` record and no failing check (§ 7).
