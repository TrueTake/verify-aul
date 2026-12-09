# `tier1-pass.json`

**Expected verdict:** `pass`

**Exercises:** the end-to-end success path for a Tier 1 proof.

- Check 1 — `bundle_schema_version` → pass.
- Check 3 — `server_signature` → pass. A Tier 1 proof omits `event`, not the signature: the signature is over `event_hash` and is what ties the proof to the ledger.
- Check 4 — `merkle_inclusion` → pass (single-leaf tree; `root = SHA-256(0x00 || hex_decode(event_hash))`).
- Check 5 — `anchor:tsa_freetsa` → pass (real RFC 3161 TimeStampToken from FreeTSA).
- Check 5 — `anchor:tsa_digicert` → pass (real RFC 3161 TimeStampToken from DigiCert).
- Check 6 — `signing_key_validity` → pass (TSA `genTime` 2026-04-17 is inside the key's window).

**Signature.** Signed by the fixtures active key (`i49Lt9OxooyeuOyg`, `spec/fixtures-trust-anchors/signing-keys.ts`). The expected verdict above holds when the fixtures signing keys are supplied as additional trusted keys; with none, the vector fails on `server_signature` (§ 7).

**Generation:** `npm run fixtures:generate` contacts FreeTSA and DigiCert and mints fresh tokens over this vector's Merkle root; the signing phase then signs `event_hash`. Both TSAs' certificates chain to CAs pinned in `src/trust-anchors/`, so the tokens verify against the same trust set an end user has bundled with the package.

**Solana anchors are intentionally omitted.** Static vectors can't include real Solana transactions without devnet round-trips. The Solana code path is covered by unit tests under `src/core.test.ts` with mocked `fetch`.

**Why this is still `pass` without a Solana anchor.** `pass` normally requires a Solana anchor sent by one of the ledger's known anchoring wallets (spec § 5, "issuer-bound anchor"). The fixtures keys are supplied with no anchoring wallets, which is the one case with no such requirement. Supply any anchoring wallet alongside the fixtures keys and this vector's verdict is `partial`, with an `issuer_anchor` record and no failing check (§ 7).
